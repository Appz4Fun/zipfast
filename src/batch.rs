// Copyright (C) 2026 xbmc4lyfe
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license,
// the contents of this file are subject to the Reciprocal Public License
// ("RPL") Version 1.5, or subsequent versions as allowed by the RPL, and You
// may not copy or use this file in either source code or executable form,
// except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS"
// basis, WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR
// HEREBY DISCLAIMS ALL SUCH WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY
// WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, QUIET
// ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing
// rights and limitations under the RPL.

//! Work spread over threads for RAR archives that aren't solid, where every file stands alone.
//!
//! Small files are read whole on the main thread and handed to workers, which decode, check and write them while
//! the next ones are read. Big stored files are checked and copied in pieces on several threads at once. Results
//! come back in archive order, so reports read the same as from a single thread.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use crate::blake2sp::Blake2sp;
use crate::error::{
    Error, IoOperation, RarFailure, RarFault, RarIntegrityReason, RarPasswordEvidence, RarResult, RarScope, Result,
};
use crate::extract::{Cancellation, EntryContext, Meta, Place, RunResult, create_target_detailed, finish_file};
use crate::rar5::unpack::{Sink, Unpacker, window_for_detailed};

/// Files up to this size, packed and unpacked, go to the workers whole.
pub(crate) const JOB_MAX: u64 = 16 << 20;
/// Stored data from this size up is copied on several threads.
pub(crate) const STORED_PARALLEL_MIN: u64 = 64 << 20;
/// A BLAKE2sp file's stored data from this size up is copied on several threads, with its hashes taken on the side:
/// copied on one thread, the hashing (two hashes for a volume part with a continuation) holds the copy up, so a
/// volume set of ordinary part sizes (15 to 100 MB) goes this way too.
pub(crate) const STORED_PARALLEL_BLAKE2SP_MIN: u64 = 4 << 20;
/// The piece of stored data one thread checks and copies at a time.
const PIECE: u64 = 1 << 20;
/// Threads stored data is copied on at most. The copy waits on memory, not on the processor: past this many threads
/// it goes no faster, and the extra ones only spend time in the kernel contending for the same pages.
const STORED_THREADS: usize = 6;
/// Bytes of files read ahead of the workers. Enough that the main thread gets well ahead of them: a file too big to
/// hand them, which it decodes itself, then overlaps with theirs instead of being left to the end.
const BYTES_IN_FLIGHT: usize = 256 << 20;
/// Small files go to a worker in groups of up to this many bytes (packed and unpacked)...
const GROUP_BYTES: usize = 256 << 10;
/// ...or this many files, so that handing them over, which wakes a thread, costs little next to the work.
const GROUP_FILES: usize = 64;

/// One file, read whole, to be decoded, checked and written.
pub(crate) struct Job {
    pub context: EntryContext,
    pub data: JobData,
}

pub(crate) struct JobData {
    pub packed: Vec<u8>,
    /// 0 for stored
    pub method: u8,
    pub dictionary: u64,
    /// [`crate::extract::UnverifiedOutput::Emit`]: a match reaching outside the history writes zeros, as UnRAR decodes
    /// it, and the file fails
    pub zero_fill: bool,
    pub size: u64,
    pub size_checked: bool,
    pub crc32: Option<u32>,
    pub blake2sp: Option<[u8; 32]>,
    /// where it is written, created by the worker
    pub out: Option<Place>,
    pub meta: Meta,
    /// [`crate::extract::Options::keep_broken`]: a file that fails keeps what was written
    pub keep: bool,
    /// a RAR 3.x/4.x file's decoder settings (a compressed one goes to that decoder); None for RAR 5.0
    pub rar4: Option<Rar4Job>,
    /// an encrypted file's cipher, set up (and its password checked, where it can be) by the main thread; the
    /// worker decrypts the file whole before it decodes it
    pub cipher: Option<BatchCipher>,
}

/// How an encrypted file on a worker is decrypted and checked.
pub(crate) struct BatchCipher {
    pub cipher: crate::rar5::member::PendingCipher,
    /// RAR 5.0: its checksums are keyed with the password ([`crate::crypto::Rar5CryptParams::tweaked_crc`])
    pub keyed: bool,
}

/// How a RAR 3.x/4.x file on a worker is decoded, as the main thread would set its decoder up.
#[derive(Clone, Copy)]
pub(crate) struct Rar4Job {
    /// the member's unpack version, which picks the engine
    pub version: u8,
    /// [`crate::extract::Options::seven_zip_strict`]
    pub strict_end: bool,
}

/// How a file went.
pub(crate) enum Outcome {
    /// checked (and written), this many bytes
    Done { bytes: u64, size_checked: bool, crc32_checked: bool, blake2sp_checked: bool },
    /// this file failed, for this reason; the run goes on
    Failed { reason: Box<RarFailure>, legacy: LegacyFailure },
    /// writing failed: the run stops
    Fatal(RarFault),
    /// the run was canceled before the file was published: nothing of it is left
    Canceled,
}

pub(crate) enum LegacyFailure {
    Decoder(Error),
    Checksum,
    Size { expected: u64, actual: u64 },
}

impl std::fmt::Display for LegacyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decoder(error) => error.fmt(f),
            Self::Checksum => f.write_str("checksum error"),
            Self::Size { expected, actual } => write!(f, "{actual} bytes where the header says {expected}"),
        }
    }
}

pub(crate) struct Done {
    pub context: EntryContext,
    pub outcome: Outcome,
}

pub(crate) struct Batch {
    tx: Option<Sender<Vec<(u64, Job)>>>,
    /// files handed over but not yet sent, with their weight
    group: Vec<(u64, Job)>,
    group_bytes: usize,
    rx: Receiver<Vec<(u64, Done, usize)>>,
    handles: Vec<JoinHandle<()>>,
    workers: usize,
    next: u64,
    applied: u64,
    bytes: usize,
    ready: BTreeMap<u64, (Done, usize)>,
}

impl Batch {
    pub(crate) fn new(workers: usize, cancel: Option<Cancellation>) -> Batch {
        let (tx, jobs) = mpsc::channel::<Vec<(u64, Job)>>();
        let (done_tx, rx) = mpsc::channel();
        let jobs = Arc::new(Mutex::new(jobs));
        let handles = (0..workers)
            .filter_map(|i| {
                let jobs = Arc::clone(&jobs);
                let done_tx = done_tx.clone();
                let cancel = cancel.clone();
                thread::Builder::new()
                    .name(format!("zipfast-file-{i}"))
                    .spawn(move || {
                        let mut unpacker: Option<Unpacker> = None;
                        loop {
                            let next = jobs.lock().map(|rx| rx.recv());
                            let Ok(Ok(group)) = next else { break };
                            // results go back as a group too, so the main thread wakes once for it
                            let mut dones = Vec::with_capacity(group.len());
                            for (seq, job) in group {
                                let weight = weight(&job);
                                dones.push((seq, run(job, &mut unpacker, cancel.as_ref()), weight));
                            }
                            if done_tx.send(dones).is_err() {
                                break;
                            }
                        }
                    })
                    .ok()
            })
            .collect::<Vec<_>>();
        let workers = handles.len();
        Batch {
            tx: Some(tx),
            group: Vec::new(),
            group_bytes: 0,
            rx,
            handles,
            workers,
            next: 0,
            applied: 0,
            bytes: 0,
            ready: BTreeMap::new(),
        }
    }

    /// Whether any worker started.
    pub(crate) fn usable(&self) -> bool {
        self.workers > 0
    }

    /// Hands `job` over, first taking back finished files while too much is waiting. Finished files go to `apply`
    /// in archive order.
    /// Small files wait to be sent in a group; [`Self::send`] sends what is waiting.
    pub(crate) fn submit(&mut self, job: Job, apply: &mut dyn FnMut(Done) -> RunResult<()>) -> RunResult<()> {
        let weight = weight(&job);
        while self.next - self.applied >= (4 * self.workers * GROUP_FILES) as u64
            || (self.next > self.applied && self.bytes + weight > BYTES_IN_FLIGHT)
        {
            if let Err(e) = self.take_one(apply) {
                discard(job);
                return Err(e);
            }
        }
        if self.tx.is_none() {
            discard(job);
            return Err(stopped().into());
        }
        self.group.push((self.next, job));
        self.group_bytes += weight;
        self.bytes += weight;
        self.next += 1;
        if self.group_bytes >= GROUP_BYTES || self.group.len() >= GROUP_FILES {
            self.send()?;
        }
        Ok(())
    }

    /// Sends the files waiting in a group to the workers.
    pub(crate) fn send(&mut self) -> RunResult<()> {
        if self.group.is_empty() {
            return Ok(());
        }
        let group = std::mem::take(&mut self.group);
        self.group_bytes = 0;
        let Some(tx) = self.tx.as_ref() else { return Err(stopped().into()) };
        if let Err(mpsc::SendError(group)) = tx.send(group) {
            // every worker is gone; can't happen while one is alive
            group.into_iter().for_each(|(_, job)| discard(job));
            return Err(stopped().into());
        }
        Ok(())
    }

    /// Waits for every file handed over, applying them in order.
    pub(crate) fn drain(&mut self, apply: &mut dyn FnMut(Done) -> RunResult<()>) -> RunResult<()> {
        while self.applied < self.next {
            self.take_one(apply)?;
        }
        Ok(())
    }

    fn take_one(&mut self, apply: &mut dyn FnMut(Done) -> RunResult<()>) -> RunResult<()> {
        // the file waited for may still be in the group
        self.send()?;
        while !self.ready.contains_key(&self.applied) {
            let Ok(dones) = self.rx.recv() else { return Err(stopped().into()) };
            for (seq, done, weight) in dones {
                self.ready.insert(seq, (done, weight));
            }
        }
        let (done, weight) = self.ready.remove(&self.applied).unwrap();
        self.applied += 1;
        self.bytes -= weight;
        apply(done)
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.tx = None;
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

/// Drops a job no worker will see. Its file was never created.
fn discard(job: Job) {
    drop(job);
}

/// What a job counts for against [`BYTES_IN_FLIGHT`] and [`GROUP_BYTES`].
fn weight(job: &Job) -> usize {
    job.data.packed.len() + job.data.size as usize
}

fn stopped() -> RarFault {
    RarFault::new(
        RarFailure::Internal(crate::error::RarInternal::WorkerStopped),
        Error::Io(std::io::Error::other("file workers stopped")),
    )
}

fn run(job: Job, unpacker: &mut Option<Unpacker>, cancel: Option<&Cancellation>) -> Done {
    let Job { context, data } = job;
    if cancel.is_some_and(Cancellation::is_canceled) {
        // Its file was never created.
        return Done { context, outcome: Outcome::Canceled };
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_job(&context, data, unpacker, cancel)))
        .unwrap_or_else(|_| {
            *unpacker = None;
            Outcome::Fatal(RarFault::new(
                RarFailure::Internal(crate::error::RarInternal::WorkerPanic),
                Error::Io(std::io::Error::other("file workers stopped")),
            ))
        });
    Done { context, outcome }
}

fn run_job(
    context: &EntryContext,
    data: JobData,
    unpacker: &mut Option<Unpacker>,
    cancel: Option<&Cancellation>,
) -> Outcome {
    let canceled = || cancel.is_some_and(Cancellation::is_canceled);
    let JobData {
        mut packed,
        method,
        dictionary,
        zero_fill,
        size,
        size_checked,
        crc32,
        blake2sp,
        out,
        meta,
        keep,
        rar4,
        mut cipher,
    } = data;
    let evidence = context.password;
    let scope = context.scope();
    if let Some(c) = cipher.as_mut() {
        // extract sends only whole AES blocks here (Run::batch_decrypts); anything else fails as the main thread fails it
        if !packed.len().is_multiple_of(16) {
            return Outcome::Failed {
                reason: Box::new(context.integrity(RarIntegrityReason::IncompleteCipherBlock, false)),
                legacy: LegacyFailure::Decoder(Error::Truncated),
            };
        }
        let mut iv = c.cipher.iv;
        c.cipher.aes.decrypt_cbc_in_place(&mut iv, &mut packed);
    }
    let mut hasher = crate::crc32::Hasher::new();
    let mut blake = blake2sp.map(|_| Blake2sp::new());
    let mut out = match out.map(|place| create_target_detailed(place, Some(size))).transpose() {
        Ok(out) => out,
        Err(e) => return Outcome::Fatal(e),
    };
    let mut bytes = 0u64;
    let mut output_fault = None;
    let mut sink = |chunk: &[u8]| -> Result<()> {
        hasher.update(chunk);
        if let Some(b) = blake.as_mut() {
            b.update(chunk);
        }
        if output_fault.is_some() {
            return Err(Error::Corrupt("RAR output stopped"));
        }
        if canceled() {
            return Err(crate::extract::canceled_error());
        }
        if let Some(o) = out.as_mut()
            && let Err(e) = o.write_detailed(chunk)
        {
            output_fault = Some(e.detailed(true));
            return Err(Error::Corrupt("RAR output stopped"));
        }
        bytes += chunk.len() as u64;
        Ok(())
    };
    let mut blocks = cipher.as_mut().and_then(|c| c.cipher.take_blocks());
    let decoded = if method == 0 {
        // an encrypted file's padding is trimmed from its output, as the main thread trims it: what comes before is
        // written first, so a file with more padding than a cipher block's keeps it (Options::keep_broken)
        let limit = cipher.as_ref().and_then(|c| c.cipher.stored_padding.as_ref()).map(|padding| padding.size);
        let count = limit.map_or(packed.len(), |limit| clamp_len(limit, packed.len()));
        sink(&packed[..count])
            .and_then(|()| {
                if packed.len() - count > 15 { Err(Error::Corrupt("excess encrypted RAR5 padding")) } else { Ok(()) }
            })
            .map_err(|e| decoder_failure(e, scope.clone(), evidence))
    } else if let Some(job) = rar4 {
        decode_rar4(&packed, dictionary, size, job, &mut sink, scope.clone())
    } else {
        decode(&packed, dictionary, zero_fill, size, unpacker, blocks.as_mut(), &mut sink, scope.clone(), evidence)
    };
    if let Some(fault) = output_fault {
        return Outcome::Fatal(fault);
    }
    if canceled() {
        // Dropped unfinished, the staged output is removed: nothing is published after the cancellation.
        drop(out);
        return Outcome::Canceled;
    }
    // Options::keep_broken: a file that fails keeps what was written (dropped unfinished, it is removed)
    let mut out = out;
    let keep_broken = |out: &mut Option<crate::output::Output>| {
        if let Some(o) = out.take().filter(|_| keep) {
            let _ = o.finish_detailed(|file| crate::extract::keep_written(file, &meta, Some(size)));
        }
    };
    if let Err(fault) = decoded {
        keep_broken(&mut out);
        let (reason, legacy) = fault.into_parts();
        return Outcome::Failed { reason, legacy: LegacyFailure::Decoder(legacy) };
    }
    let hash_key = cipher.as_ref().filter(|c| c.keyed).and_then(|c| c.cipher.checksum_key());
    let crc_bad = crc32.is_some_and(|want| {
        let got = hasher.finalize();
        hash_key.map_or(got, |key| crate::crypto::rar5_tweak_crc32(got, key)) != want
    });
    let blake_bad = blake2sp.zip(blake).is_some_and(|(want, got)| {
        let digest = got.finish();
        hash_key.map_or(digest, |key| crate::crypto::rar5_tweak_blake2sp(&digest, key)) != want
    });
    if crc_bad || blake_bad || bytes != size {
        keep_broken(&mut out);
    }
    if crc_bad || blake_bad {
        let reason = RarIntegrityReason::FinalChecks { crc32: crc_bad, blake2sp: blake_bad };
        return Outcome::Failed {
            reason: Box::new(RarFailure::integrity(scope, reason, evidence, true)),
            legacy: LegacyFailure::Checksum,
        };
    }
    if bytes != size {
        let reason = RarIntegrityReason::DecodedSize { expected: size, actual: bytes };
        return Outcome::Failed {
            reason: Box::new(RarFailure::integrity(scope, reason, evidence, true)),
            legacy: LegacyFailure::Size { expected: size, actual: bytes },
        };
    }
    if canceled() {
        drop(out);
        return Outcome::Canceled;
    }
    if let Some(o) = out
        && let Err(e) = o.finish_detailed(|file| finish_file(file, &meta))
    {
        return Outcome::Fatal(e.detailed(true));
    }
    Outcome::Done { bytes, size_checked, crc32_checked: crc32.is_some(), blake2sp_checked: blake2sp.is_some() }
}

pub(crate) fn decoder_failure(e: Error, scope: RarScope, evidence: RarPasswordEvidence) -> RarFault {
    decoder_failure_with_size(e, scope, evidence, None)
}

pub(crate) fn decoder_failure_with_size(
    e: Error,
    scope: RarScope,
    evidence: RarPasswordEvidence,
    size: Option<(u64, u64)>,
) -> RarFault {
    if let Some((expected, actual)) = size {
        let reason = RarIntegrityReason::DecodedSize { expected, actual };
        return RarFault::new(RarFailure::integrity(scope, reason, evidence, true), e);
    }
    use crate::error::{RarInternal, RarUnsupported};
    let reason = match e {
        Error::Corrupt(reason) => RarIntegrityReason::Decoder(reason),
        Error::Truncated => RarIntegrityReason::TruncatedData,
        Error::Unsupported(ref reason) => {
            return RarFault::new(RarFailure::Unsupported(RarUnsupported::Decoder(reason.clone())), e);
        }
        _ => return RarFault::new(RarFailure::Internal(RarInternal::Invariant("unexpected RAR decoder error")), e),
    };
    RarFault::new(RarFailure::integrity(scope, reason, evidence, true), e)
}

/// A whole RAR 5.0 file. An encrypted compressed one comes in its cipher's `blocks`, which read its blocks apart from
/// the padding after the last.
#[allow(clippy::too_many_arguments)]
fn decode(
    packed: &[u8],
    dictionary: u64,
    zero_fill: bool,
    size: u64,
    unpacker: &mut Option<Unpacker>,
    blocks: Option<&mut crate::rar5::member::CipherBlocks>,
    sink: &mut dyn Sink,
    scope: RarScope,
    evidence: RarPasswordEvidence,
) -> RarResult<()> {
    let dictionary = if zero_fill { crate::rar5::unpack::zero_fill_dictionary(dictionary) } else { dictionary };
    let window = window_for_detailed(dictionary, Some(size), false).map_err(|e| e.detailed(scope.clone()))?;
    let u = match unpacker.as_mut().filter(|u| u.fits(window)) {
        Some(u) => u,
        None => {
            let mut u = Unpacker::new_detailed(window).map_err(|e| e.detailed(scope.clone()))?;
            // the files themselves are the parallel work; each decodes on its own thread
            u.set_threads(0, u64::MAX);
            unpacker.insert(u)
        }
    };
    u.restart(window, Some(size));
    u.set_zero_fill(zero_fill);
    // a file running past its declared size is written to it first: kept (Options::keep_broken), it holds what UnRAR
    // 7.30 `x -kb` and 7-Zip 26.06 `x` keep; otherwise it is removed as before
    u.write_to_size(true);
    let fed = match blocks {
        // its padding is checked before the decoder finishes, as the main thread checks it
        Some(blocks) => blocks.feed(packed, u, sink).and_then(|()| blocks.finish()),
        None => u.feed(packed, sink),
    };
    fed.and_then(|()| u.finish(sink))
        .and_then(|()| {
            // zero-filled: written as UnRAR decodes it, and failed as it was before it was decoded on
            if u.take_zero_filled() { Err(Error::Corrupt(crate::rar5::unpack::ZERO_FILLED)) } else { Ok(()) }
        })
        .map_err(|e| decoder_failure_with_size(e, scope, evidence, u.take_size_failure()))
}

/// A whole RAR 3.x/4.x file through its own decoder, set up as [`crate::extract`] sets one up for a file standing
/// alone in a volume of an archive that isn't solid (window limit, version, strict end), and finished the same way.
fn decode_rar4(
    packed: &[u8],
    dictionary: u64,
    size: u64,
    job: Rar4Job,
    sink: &mut dyn Sink,
    scope: RarScope,
) -> RarResult<()> {
    use crate::rar5::unpack::rar4::Rar4Decoder;
    let fault = |e: crate::rar5::unpack::rar4::Rar4DecodeError| e.detailed(scope.clone());
    let mut decoder =
        Rar4Decoder::new_with_cancel(dictionary, packed.len() as u64, size, 4 << 20, None).map_err(fault)?;
    decoder.set_version(job.version).map_err(fault)?;
    decoder.set_strict_end(job.strict_end);
    decoder.feed(packed, sink).map_err(fault)?;
    decoder.finish_logical(sink).map_err(fault)?;
    Ok(())
}

/// Pieces the copying threads may get ahead of the BLAKE2sp hashing, which takes them in order, per copying thread.
const HASH_AHEAD: usize = 2;

/// The copied pieces BLAKE2sp hashing takes in order: the copying threads leave each piece's buffer here, and the
/// hashing thread takes them by index and gives the buffers back.
struct HashOrder {
    /// Copied pieces not yet hashed, by index, with their length.
    ready: BTreeMap<usize, (Vec<u8>, usize)>,
    /// Buffers hashed and free for another piece.
    free: Vec<Vec<u8>>,
    /// Pieces hashed so far (the next one to hash).
    hashed: usize,
}

/// Hashes `bytes` into every one of `hashes`, two of them side by side (a split file's part and whole-file hashes).
/// `limit` bytes, or all `len` when there are fewer.
fn clamp_len(limit: u64, len: usize) -> usize {
    usize::try_from(limit).map_or(len, |limit| limit.min(len))
}

fn hash_all(hashes: &mut [&mut Blake2sp], bytes: &[u8]) {
    match hashes {
        [] => {}
        [one] => one.update(bytes),
        [first, rest @ ..] => {
            // When no thread can be started, `first` takes the bytes here afterwards instead.
            let started = thread::scope(|s| {
                let started = thread::Builder::new().spawn_scoped(s, || first.update(bytes)).is_ok();
                hash_all(rest, bytes);
                started
            });
            if !started {
                first.update(bytes);
            }
        }
    }
}

/// Checks (and, given `out`, copies to `out` from `out_at` on) `len` stored bytes at `at` in the open `volume`, on
/// `threads` threads (no more than [`STORED_THREADS`]). Returns the CRC32 of the bytes; every hash in `blakes` takes
/// the bytes too, in order, on the calling thread, which the copying threads hand their pieces to (and wait for when
/// they get [`HASH_AHEAD`] pieces each ahead of it), so a BLAKE2sp file copies on all the threads as a CRC32 one does.
///
/// `head` is the range's first bytes, read already (no more than `len` of them count): they are checked and copied
/// first, and only the rest is read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stored_detailed(
    (volume, volume_path): (&File, Option<&Path>),
    head: &[u8],
    at: u64,
    len: u64,
    out: Option<(&File, Option<&Path>)>,
    out_at: u64,
    threads: usize,
    cancel: Option<&Cancellation>,
    blakes: &mut [&mut Blake2sp],
) -> RarResult<crate::crc32::Hasher> {
    let head = &head[..usize::try_from(len).map_or(head.len(), |len| len.min(head.len()))];
    let mut total = crate::crc32::Hasher::new();
    total.update(head);
    hash_all(blakes, head);
    if let Some((out, path)) = out {
        write_at(out, head, out_at, path)?;
    }
    let skip = head.len() as u64;
    let (at, len, out_at) = (at.saturating_add(skip), len - skip, out_at.saturating_add(skip));
    let pieces = len.div_ceil(PIECE) as usize;
    let crcs: Vec<Mutex<Option<crate::crc32::Hasher>>> = (0..pieces).map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let first_error: Mutex<Option<RarFault>> = Mutex::new(None);
    let flusher = out.map(|(file, _)| file).filter(|f| defers_to_close(f)).map(Flusher::new);
    let workers = threads.min(STORED_THREADS).min(pieces).max(1);
    let hashing = !blakes.is_empty();
    let order = Mutex::new(HashOrder { ready: BTreeMap::new(), free: Vec::new(), hashed: 0 });
    let moved = Condvar::new();
    // wakes whoever waits on the hashing order once a copying thread fails
    let stopped = || {
        stop.store(true, Ordering::Relaxed);
        let _guard = order.lock().unwrap();
        moved.notify_all();
    };
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                let result = (|| -> RarResult<()> {
                    let mut buf = vec![0u8; PIECE as usize];
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                        if cancel.is_some_and(Cancellation::is_canceled) {
                            return Err(RarFault::new(RarFailure::Canceled, crate::extract::canceled_error()));
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= pieces {
                            return Ok(());
                        }
                        if hashing {
                            // no further ahead of the hashing than the window; the lowest piece still out never
                            // waits, so the hashing always has its next piece coming
                            let mut o = order.lock().unwrap();
                            while i >= o.hashed + HASH_AHEAD * workers && !stop.load(Ordering::Relaxed) {
                                o = moved.wait(o).unwrap();
                            }
                            if stop.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            if buf.is_empty() {
                                buf = o.free.pop().unwrap_or_else(|| vec![0u8; PIECE as usize]);
                            }
                        }
                        let off = i as u64 * PIECE;
                        let n = PIECE.min(len - off) as usize;
                        crate::rar5::reader::read_volume(volume, &mut buf[..n], at + off).map_err(|e| match e {
                            PositionReadError::Eof => RarFault::new(
                                RarFailure::integrity(
                                    RarScope::Header {
                                        volume: volume_path.unwrap_or_else(|| Path::new("")).to_path_buf(),
                                    },
                                    RarIntegrityReason::TruncatedData,
                                    RarPasswordEvidence::NotEncrypted,
                                    false,
                                ),
                                Error::Truncated,
                            ),
                            PositionReadError::Io { offset, source } => RarFault::input(
                                IoOperation::Read,
                                volume_path.map(Path::to_path_buf),
                                Some(offset),
                                source,
                            ),
                        })?;
                        let mut h = crate::crc32::Hasher::new();
                        h.update(&buf[..n]);
                        if let Some((out, path)) = out {
                            write_at(out, &buf[..n], out_at + off, path)?;
                            if let Some(f) = &flusher {
                                f.wrote(n as u64);
                            }
                        }
                        *crcs[i].lock().unwrap() = Some(h);
                        if hashing {
                            let mut o = order.lock().unwrap();
                            o.ready.insert(i, (std::mem::take(&mut buf), n));
                            moved.notify_all();
                        }
                    }
                })();
                if let Err(e) = result {
                    first_error.lock().unwrap().get_or_insert(e);
                    stopped();
                }
            });
        }
        // this thread hashes the copied pieces, in order, while the workers copy
        if hashing {
            for i in 0..pieces {
                let (buf, n) = {
                    let mut o = order.lock().unwrap();
                    loop {
                        if let Some(piece) = o.ready.remove(&i) {
                            break piece;
                        }
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        o = moved.wait(o).unwrap();
                    }
                };
                hash_all(blakes, &buf[..n]);
                let mut o = order.lock().unwrap();
                o.free.push(buf);
                o.hashed = i + 1;
                moved.notify_all();
            }
        }
    });
    if let Some(e) = first_error.into_inner().unwrap() {
        return Err(e);
    }
    for c in crcs {
        total.combine(&c.into_inner().unwrap().expect("every piece was done"));
    }
    Ok(total)
}

/// A big stored file's copy pushes what it has written to the disk every this many bytes. Its pieces land out of
/// order, and APFS then holds them all in memory until the file is closed, where the close spends as long writing
/// them as the copy spent reading the archive. Pushed out on the way, they are written while the reading goes on.
const FLUSH_EVERY: u64 = 64 << 20;

/// Pushes a file's data to the disk as the copy into it goes on (see [`FLUSH_EVERY`]). One copying thread at a time
/// does it, and waits for it, while the others go on copying.
struct Flusher<'a> {
    file: &'a File,
    written: AtomicU64,
    due: AtomicU64,
    busy: AtomicBool,
}

impl<'a> Flusher<'a> {
    fn new(file: &'a File) -> Self {
        Flusher { file, written: AtomicU64::new(0), due: AtomicU64::new(FLUSH_EVERY), busy: AtomicBool::new(false) }
    }

    /// `n` more bytes were written.
    fn wrote(&self, n: u64) {
        let written = self.written.fetch_add(n, Ordering::Relaxed) + n;
        if written < self.due.load(Ordering::Relaxed) || self.busy.swap(true, Ordering::Acquire) {
            return;
        }
        self.due.store(written + FLUSH_EVERY, Ordering::Relaxed);
        flush_data(self.file);
        self.busy.store(false, Ordering::Release);
    }
}

/// Whether `file` is on a file system that keeps data written out of order until the file is closed: APFS.
#[cfg(target_os = "macos")]
fn defers_to_close(file: &File) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: statfs is plain data, which fstatfs fills in for an open descriptor
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 {
        return false;
    }
    let name = fs.f_fstypename.map(|c| c as u8);
    name.starts_with(b"apfs\0")
}

#[cfg(not(target_os = "macos"))]
fn defers_to_close(_file: &File) -> bool {
    false
}

/// Writes `file`'s data out now, waiting until it is on the disk; best effort.
#[cfg(target_os = "macos")]
fn flush_data(file: &File) {
    use std::os::fd::AsRawFd;
    const F_FLUSH_DATA: libc::c_int = 40;
    // SAFETY: fcntl on an open descriptor, with no argument to point at anything
    unsafe { libc::fcntl(file.as_raw_fd(), F_FLUSH_DATA) };
}

#[cfg(not(target_os = "macos"))]
fn flush_data(_file: &File) {}

#[derive(Debug)]
pub(crate) enum PositionReadError {
    Eof,
    Io { offset: u64, source: std::io::Error },
}

pub(crate) fn read_at_detailed(file: &File, buf: &mut [u8], mut at: u64) -> std::result::Result<(), PositionReadError> {
    let mut done = 0;
    while done < buf.len() {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(file, &mut buf[done..], at);
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, &mut buf[done..], at);
        let n = n.map_err(|source| PositionReadError::Io { offset: at, source })?;
        if n == 0 {
            return Err(PositionReadError::Eof);
        }
        done += n;
        at += n as u64;
    }
    Ok(())
}

fn write_at(file: &File, mut buf: &[u8], mut at: u64, path: Option<&Path>) -> RarResult<()> {
    let fault = |at, e| RarFault::output(IoOperation::Write, path.map(Path::to_path_buf), Some(at), e, false);
    while !buf.is_empty() {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::write_at(file, buf, at).map_err(|e| fault(at, e))?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(file, buf, at).map_err(|e| fault(at, e))?;
        if n == 0 {
            return Err(fault(at, std::io::ErrorKind::WriteZero.into()));
        }
        buf = &buf[n..];
        at += n as u64;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod positional_tests {
    use super::*;
    use std::fs::{self, OpenOptions};

    #[test]
    fn positional_read_and_write_keep_their_direction_and_os_code() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        let output = dir.path().join("output");
        fs::write(&input, b"abcd").unwrap();
        fs::write(&output, b"keep").unwrap();
        let write_only = OpenOptions::new().write(true).open(&input).unwrap();
        let read_only = File::open(&output).unwrap();
        let fault = stored_detailed((&write_only, Some(&input)), &[], 1, 1, None, 0, 2, None, &mut []).err().unwrap();
        assert!(matches!(fault.failure.as_ref(), RarFailure::Input {
            operation: IoOperation::Read, path: Some(path), offset: Some(1), source, ..
        } if path == &input && source.raw_os_error() == Some(libc::EBADF)));
        let source_file = File::open(&input).unwrap();
        let fault = stored_detailed(
            (&source_file, Some(&input)),
            &[],
            1,
            1,
            Some((&read_only, Some(&output))),
            2,
            2,
            None,
            &mut [],
        )
        .err()
        .unwrap();
        assert!(matches!(fault.failure.as_ref(), RarFailure::Output {
            operation: IoOperation::Write, path: Some(path), offset: Some(2), source, ..
        } if path == &output && source.raw_os_error() == Some(libc::EBADF)));
        assert_eq!(fs::read(input).unwrap(), b"abcd");
        assert_eq!(fs::read(output).unwrap(), b"keep");
    }

    /// The bytes a volume read already with the headers are taken, not read again: only the rest comes from the file,
    /// and the CRC covers both, in order.
    #[test]
    fn a_held_head_is_copied_and_only_the_rest_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        let data: Vec<u8> = (0..3 * PIECE + 17).map(|i| (i * 7) as u8).collect();
        fs::write(&input, [b"head".as_slice(), &data].concat()).unwrap();
        let source = File::open(&input).unwrap();
        for held in [0, 1, 4096, PIECE as usize + 3, data.len(), data.len() + 9] {
            // the held bytes differ from the file's, so they show where each byte came from
            let head: Vec<u8> = (0..held).map(|i| !data.get(i).copied().unwrap_or(0)).collect();
            let mut want = data.clone();
            let taken = held.min(data.len());
            want[..taken].copy_from_slice(&head[..taken]);
            let output = dir.path().join(format!("out{held}"));
            let out = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&output).unwrap();
            let crc =
                stored_detailed((&source, None), &head, 4, data.len() as u64, Some((&out, None)), 0, 3, None, &mut [])
                    .unwrap();
            assert_eq!(fs::read(&output).unwrap(), want, "held {held}");
            assert_eq!(crc.finalize(), crate::crc32::hash(&want), "held {held}");
        }
    }

    /// BLAKE2sp hashes take the pieces in order however the threads finish them, one hash or two side by side,
    /// with or without a held head and an output; a failed copy stops the hashing too, without hanging.
    #[test]
    fn blake2sp_hashes_take_the_copied_pieces_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        let data: Vec<u8> = (0..37 * PIECE + 4321).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        fs::write(&input, [b"head".as_slice(), &data].concat()).unwrap();
        let source = File::open(&input).unwrap();
        let mut whole = Blake2sp::new();
        whole.update(&data);
        let want = whole.finish();
        for threads in [1, 2, 6] {
            for held in [0, 5000] {
                for hashes in [1, 2] {
                    let output = dir.path().join(format!("out{threads}-{held}-{hashes}"));
                    let out = OpenOptions::new().create(true).truncate(true).write(true).open(&output).unwrap();
                    let mut first = Blake2sp::new();
                    let mut second = Blake2sp::new();
                    let mut blakes: Vec<&mut Blake2sp> = vec![&mut first, &mut second];
                    blakes.truncate(hashes);
                    let head = &data[..held];
                    let crc = stored_detailed(
                        (&source, None),
                        head,
                        4,
                        data.len() as u64,
                        (held == 0).then_some((&out, None)),
                        0,
                        threads,
                        None,
                        &mut blakes,
                    )
                    .unwrap();
                    assert_eq!(crc.finalize(), crate::crc32::hash(&data));
                    assert_eq!(first.finish(), want, "threads {threads} held {held} hashes {hashes}");
                    if hashes == 2 {
                        assert_eq!(second.finish(), want, "threads {threads} held {held}: second hash");
                    }
                }
            }
        }
        // the volume ends early: a copying thread fails and the hashing thread is let go
        let mut hash = Blake2sp::new();
        let short =
            stored_detailed((&source, None), &[], 4, data.len() as u64 + PIECE, None, 0, 4, None, &mut [&mut hash]);
        assert!(short.is_err());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn only_apfs_is_taken_to_hold_writes_until_close() {
        // the system volume is APFS on any macOS this builds for; /dev is never
        assert!(defers_to_close(&File::open("/").unwrap()));
        assert!(!defers_to_close(&File::open("/dev").unwrap()));
    }

    #[test]
    fn a_copy_is_pushed_to_the_disk_every_so_often() {
        let path = std::env::temp_dir().join(format!("zipfast-flush-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        let f = Flusher::new(&file);
        f.wrote(FLUSH_EVERY - 1);
        assert_eq!(f.due.load(Ordering::Relaxed), FLUSH_EVERY);
        f.wrote(2);
        assert_eq!(f.due.load(Ordering::Relaxed), 2 * FLUSH_EVERY + 1);
        assert!(!f.busy.load(Ordering::Relaxed));
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
