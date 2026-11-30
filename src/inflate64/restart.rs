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

//! Restarting a raw Deflate stream (ZIP method 8) near an output offset, from the caller's known plaintext before
//! it. Written from RFC 1951 and observed behaviour. See `docs/open-at.md` ("ZIP Deflate").
//!
//! A handover holds an entry's plaintext up to `target` and wants the rest from another copy, fetching as few packed
//! bytes as it can. Deflate blocks start at any bit and nothing indexes them, so [`restart`]:
//!
//! 1. **estimates** the target's packed offset (the entry's average ratio, or a caller's estimate) and reads packed
//!    bytes from a search region before it ([`plan`]);
//! 2. **looks for block headers** at every bit offset of the region, latest first: stored (LEN and NLEN agree after
//!    byte alignment), dynamic (a complete code-length code, then literal/length and distance codes this decoder
//!    accepts, with an end-of-block code) and, in a second pass, fixed. Block type 3 is never a header;
//! 3. **decodes each survivor without a window** for up to [`ALIGN_CELLS`] output bytes, across the blocks that
//!    follow: every output byte is either known (a literal, or a copy of one) or a reference to a byte a given
//!    distance before the candidate's start. Any decode error rejects the candidate;
//! 4. **finds the candidate's output offset** `o`: every `o` in the known plaintext where all those bytes agree
//!    (known bytes equal the plaintext there, references equal the plaintext that distance back) and the window and
//!    the overlap fit inside it. More than [`RestartOptions::max_alignments`] such offsets: ambiguous, skipped;
//! 5. **proves it by overlap**: for each such `o`, an [`Inflater`] seeded with the 32 KiB of plaintext before `o`
//!    decodes from the candidate and must reproduce the plaintext byte for byte from `o` to the target, which is at
//!    least [`RestartOptions::min_overlap`] (more than a window) away. Exactly one `o` must pass; two passing is
//!    ambiguous (the content repeats), and the candidate is skipped;
//! 6. **decodes the rest** of the entry from the target into the caller's sink. Its size must come out exactly, and
//!    the CRC32 of the known prefix and the decoded rest must equal the entry's.
//!
//! No proven candidate gives [`RestartError::NotFound`] with a widened plan to retry with, never a guess. All work is
//! bounded ([`RestartOptions::work`]), allocations are bounded by the options, and no input panics.

use super::{CL_ORDER, DIST_BASE, DIST_EXTRA, Huffman, Inflater, Kind, LEN_BASE, LEN_EXTRA, Variant, mask};
use std::io::{self, Read, Write};
use std::ops::Range;

/// Deflate's window: a match reaches at most this far back.
pub const WINDOW: u64 = 32 * 1024;
/// The default [`RestartOptions::min_overlap`]: two windows.
pub const MIN_OVERLAP: u64 = 2 * WINDOW;
/// The default [`RestartOptions::search`]: packed bytes before the estimate to search for a block start.
pub const SEARCH: u64 = 1 << 20;
/// Output bytes a candidate is decoded without a window to find its output offset.
pub const ALIGN_CELLS: usize = 8 * 1024;
/// Packed bytes past the search region read before the search, so a candidate near its end decodes far enough.
const LOOKAHEAD: u64 = 256 * 1024;
/// The largest search region held, whatever the plan or the budget says.
pub const MAX_SEARCH: u64 = 256 << 20;
/// Blocks in a row with no output that a candidate may decode: encoders write one or two (a flush), never a run.
const MAX_EMPTY_BLOCKS: u64 = 8;
/// Packed bytes read at a time.
const CHUNK: usize = 64 * 1024;
/// Output bytes a fixed-block probe decodes before it takes a symbol boundary as settled on the true code stream.
const PROBE_SETTLE: usize = 64;

/// What [`restart`] needs to know of the entry, from its directory record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeflateEntry {
    /// The entry's packed (compressed) size.
    pub packed_size: u64,
    /// The entry's output size.
    pub size: u64,
    /// The entry's CRC32, when known: it proves the restarted output.
    pub crc32: Option<u32>,
}

/// Bounds and hints for [`plan`] and [`restart`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartOptions {
    /// Where in the packed stream the target's output is thought to lie, when the caller knows better than the
    /// entry's average packing ratio (an earlier copy's position of the target).
    pub estimate: Option<u64>,
    /// Packed bytes before the estimate to search for a block start (default [`SEARCH`]).
    pub search: u64,
    /// Output a candidate must reproduce from its restart to the target (default [`MIN_OVERLAP`]; at least
    /// [`WINDOW`] + 1 is used, so the decoder's whole window is proven output before the target).
    pub min_overlap: u64,
    /// Output decoded again at most: a candidate whose output offset lies further before the target than this is
    /// not tried (default 8 MiB). It bounds each overlap proof and the plaintext scanned per candidate.
    pub max_redecode: u64,
    /// Output offsets a candidate may fit before it counts as ambiguous (default 16).
    pub max_alignments: usize,
    /// Work units for the whole search (about one per bit offset scanned, plaintext byte compared and byte decoded;
    /// default 2^31). Running out gives [`RestartError::NotFound`] with `exhausted` set.
    pub work: u64,
    /// Packed bytes past the search region that may be held while searching (default 16 MiB): an overlap proof that
    /// needs more fails.
    pub ahead: u64,
    /// The CRC32 of the entry's output before `known_base`, when `known_base` is not 0: with it the whole entry is
    /// proven by its CRC32.
    pub prefix_crc: Option<u32>,
    /// Accept a restart the entry's CRC32 cannot prove (the entry's CRC32 unknown, or `known_base` above 0 without
    /// `prefix_crc`): the result is then [`CrcProof::Unproven`], proven only by the overlap and the stream ending at
    /// the entry's size. Off by default: such a request is refused as [`RestartError::Unproven`] before anything is
    /// read.
    pub allow_unproven: bool,
}

impl Default for RestartOptions {
    fn default() -> Self {
        Self {
            estimate: None,
            search: SEARCH,
            min_overlap: MIN_OVERLAP,
            max_redecode: 8 << 20,
            max_alignments: 16,
            work: 1 << 31,
            ahead: 16 << 20,
            prefix_crc: None,
            allow_unproven: false,
        }
    }
}

/// Where a restart search reads; see [`plan`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeflatePlan {
    /// The output offset to restart at: the known plaintext ends here and the sink is given the output from here.
    pub target: u64,
    /// The estimated packed offset of the target.
    pub estimate: u64,
    /// The packed offset to read from: the reader given to [`restart`] starts here and runs to the entry's end.
    pub fetch_from: u64,
}

impl DeflatePlan {
    /// The packed bytes searched for block starts: `fetch_from` to the estimate.
    pub fn search(&self) -> Range<u64> {
        self.fetch_from..self.estimate.max(self.fetch_from)
    }

    /// The same plan with a search region four times as large (from the entry's start at most); `None` when it
    /// already starts there.
    pub fn widened(&self) -> Option<DeflatePlan> {
        if self.fetch_from == 0 {
            return None;
        }
        let len = self.estimate.saturating_sub(self.fetch_from).max(4096);
        Some(DeflatePlan { fetch_from: self.estimate.saturating_sub(len.saturating_mul(4)), ..*self })
    }
}

/// Plans a restart of `entry` at output offset `target`: the packed estimate of the target and where to start
/// reading. A target within [`RestartOptions::min_overlap`] of the entry's start reads from the start.
pub fn plan(entry: &DeflateEntry, target: u64, options: &RestartOptions) -> DeflatePlan {
    let packed = entry.packed_size;
    let estimate = options
        .estimate
        .unwrap_or_else(|| (u128::from(target) * u128::from(packed) / u128::from(entry.size.max(1))) as u64)
        .min(packed);
    let fetch_from = if target <= min_overlap(options) {
        0
    } else {
        estimate.saturating_sub(options.search.min(search_cap(options)))
    };
    DeflatePlan { target, estimate, fetch_from }
}

/// The most packed bytes one search holds and scans: what the work budget can scan (one unit per bit offset), and
/// at most [`MAX_SEARCH`].
fn search_cap(options: &RestartOptions) -> u64 {
    (options.work / 8).clamp(4096, MAX_SEARCH)
}

/// The plan to retry with after `NotFound`: the widened region, cut to what one search holds, so a caller following
/// retries never fetches bytes no search scans. `None` when the region searched (from `search_from`) cannot grow.
fn capped_retry(plan: &DeflatePlan, search_from: u64, cap: u64) -> Option<DeflatePlan> {
    let wider = plan.widened()?;
    let fetch_from = wider.fetch_from.max(plan.estimate.saturating_sub(cap));
    (fetch_from < search_from).then_some(DeflatePlan { fetch_from, ..wider })
}

fn min_overlap(options: &RestartOptions) -> u64 {
    options.min_overlap.max(WINDOW + 1)
}

/// A Deflate block type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BlockKind {
    Stored,
    Fixed,
    Dynamic,
}

/// Whether the restarted entry's CRC32 was checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CrcProof {
    /// The CRC32 of the known prefix and the decoded rest equals the entry's.
    Proven,
    /// The entry's CRC32 is unknown, or the known plaintext starts after 0 without
    /// [`RestartOptions::prefix_crc`]: only the overlap and the size prove the output.
    Unproven,
}

/// A restart that held; see [`restart`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DeflateRestart {
    /// The restart's packed bit offset in the entry's packed stream: the block header decoding started at.
    pub restart_bit: u64,
    /// The output offset that block starts at.
    pub output: u64,
    /// Output decoded again before the target (`target - output`), all of it equal to the known plaintext.
    pub redecode: u64,
    /// The restart block's type.
    pub block: BlockKind,
    /// The restart is the entry's first block (its position is known without an overlap proof).
    pub entry_start: bool,
    /// The packed bytes read: from the plan's `fetch_from`, each once.
    pub fetched: Range<u64>,
    /// Output bytes given to the sink: the entry's output from the target to its end.
    pub written: u64,
    pub crc: CrcProof,
    /// Bit offsets whose block header passed the cheap checks.
    pub candidates: u64,
    /// Candidates skipped as ambiguous (they fit several output offsets).
    pub ambiguous: u64,
    /// Overlap proofs run.
    pub trials: u64,
    /// Overlap proofs that failed (the candidate's output stopped matching the plaintext, or it decoded badly).
    pub rejected: u64,
    /// Work units spent.
    pub work: u64,
    /// Time spent finding and proving the restart (everything before the rest is decoded).
    pub search_time: std::time::Duration,
}

/// Why no restart was accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RestartError {
    /// The target is not inside the entry, or the plan is not for it.
    Target { target: u64, size: u64 },
    /// The known plaintext does not cover what the restart needs: plaintext over `needed`.
    NeedMore { needed: Range<u64> },
    /// The entry's CRC32 could not prove the restart (it is unknown, or the known plaintext starts after 0 without
    /// [`RestartOptions::prefix_crc`]) and [`RestartOptions::allow_unproven`] is off. Nothing was read.
    Unproven,
    /// No candidate in the searched packed bytes was proven. `exhausted`: the work budget ran out first. `retry` is
    /// the plan widened ([`DeflatePlan::widened`]) and cut to what one search holds ([`MAX_SEARCH`], or a work
    /// budget's worth), so following it never fetches bytes no search scans; `None` when the region searched cannot
    /// grow (it starts at the entry's start, or is that large already). `searched` is the region actually searched.
    NotFound { searched: Range<u64>, candidates: u64, ambiguous: u64, exhausted: bool, retry: Option<DeflatePlan> },
    /// Decoding after the accepted restart failed at output offset `output`.
    Decode { output: u64, error: super::Error },
    /// The packed bytes ended before the stream did.
    Truncated { output: u64 },
    /// The stream decoded to another size than the entry's.
    Size { expected: u64, got: u64 },
    /// The CRC32 of the known prefix and the decoded rest is not the entry's: no restart is accepted, and what the
    /// sink was given must be discarded.
    Crc { expected: u32, got: u32 },
    /// Reading the packed bytes or writing the output failed.
    Io { kind: io::ErrorKind, message: String },
}

impl std::fmt::Display for RestartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Target { target, size } => write!(f, "target {target} is not inside the entry ({size} bytes)"),
            Self::NeedMore { needed } => write!(f, "known plaintext over {}..{} is needed", needed.start, needed.end),
            Self::Unproven => write!(f, "the entry's CRC32 cannot prove a restart (no CRC32, or no prefix CRC32)"),
            Self::NotFound { searched, exhausted, .. } => write!(
                f,
                "no proven Deflate restart in packed bytes {}..{}{}",
                searched.start,
                searched.end,
                if *exhausted { " (work budget spent)" } else { "" }
            ),
            Self::Decode { output, error } => write!(f, "at output {output}: {error}"),
            Self::Truncated { output } => write!(f, "the packed bytes end at output {output}, before the stream"),
            Self::Size { expected, got } => write!(f, "the stream decodes to {got} bytes, not {expected}"),
            Self::Crc { expected, got } => write!(f, "CRC32 {got:08x} is not the entry's {expected:08x}"),
            Self::Io { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for RestartError {}

impl From<io::Error> for RestartError {
    fn from(e: io::Error) -> Self {
        Self::Io { kind: e.kind(), message: e.to_string() }
    }
}

/// Restarts `entry` near `plan.target` and writes its output from the target to the end into `sink`.
///
/// `reader` gives the entry's packed bytes from `plan.fetch_from` (it is read sequentially, each byte once, and
/// never past the entry's packed end). `known` is the entry's output from `known_base`, covering at least the
/// target's window and overlap: ideally everything before the target from 0, which also lets the CRC32 prove the
/// result. Bytes of `known` past the target are ignored.
///
/// On `Err` after output was written ([`RestartError::Crc`], [`RestartError::Size`], [`RestartError::Decode`],
/// [`RestartError::Truncated`]) the sink's bytes must be discarded.
pub fn restart<R: Read, W: Write>(
    entry: &DeflateEntry,
    plan: &DeflatePlan,
    reader: R,
    known_base: u64,
    known: &[u8],
    sink: &mut W,
    options: &RestartOptions,
) -> Result<DeflateRestart, RestartError> {
    let target = plan.target;
    if target >= entry.size || plan.fetch_from > plan.estimate || plan.estimate > entry.packed_size {
        return Err(RestartError::Target { target, size: entry.size });
    }
    let known_end = known_base.saturating_add(known.len() as u64);
    if known_base > target || known_end < target {
        return Err(RestartError::NeedMore { needed: known_base.min(target)..target });
    }
    let provable = entry.crc32.is_some() && (known_base == 0 || options.prefix_crc.is_some());
    if !provable && !options.allow_unproven {
        return Err(RestartError::Unproven);
    }
    let known = &known[..(target - known_base) as usize];
    let started = std::time::Instant::now();
    // the region searched: the plan's, cut to what one search holds (the bytes before it are read and dropped)
    let search_from = plan.fetch_from.max(plan.estimate.saturating_sub(search_cap(options)));
    let searched = DeflatePlan { fetch_from: search_from, ..*plan };
    let search_len = plan.estimate - search_from;
    let cap = search_len.saturating_add(LOOKAHEAD.max(options.ahead));
    let mut s = Search {
        held: Held {
            buf: Vec::new(),
            reader: reader.take(entry.packed_size - plan.fetch_from),
            eof: false,
            cap: usize::try_from(cap).unwrap_or(usize::MAX),
            read: 0,
            scratch: vec![0; CHUNK].into_boxed_slice(),
        },
        known,
        known_base,
        target,
        options,
        overlap: min_overlap(options),
        work: 0,
        tables: Box::new(Tables::new()),
        cells: Vec::with_capacity(ALIGN_CELLS + PROBE_SETTLE),
        marks: Vec::with_capacity(ALIGN_CELLS + PROBE_SETTLE),
        out: vec![0; CHUNK],
        hist: [0; 256],
        stats: Stats::default(),
    };
    s.held.skip(search_from - plan.fetch_from)?;
    s.held.fill(usize::try_from(search_len.saturating_add(LOOKAHEAD)).unwrap_or(usize::MAX))?;
    let found = match s.find(&searched) {
        Ok(Some(found)) => found,
        Ok(None) | Err(Halt::Budget) => {
            return Err(RestartError::NotFound {
                searched: searched.search(),
                candidates: s.stats.candidates,
                ambiguous: s.stats.ambiguous,
                exhausted: s.work > options.work,
                retry: capped_retry(plan, search_from, search_cap(options)),
            });
        }
        Err(Halt::Io(e)) => return Err(e.into()),
    };
    let search_time = started.elapsed();
    // decode the rest into the sink
    let Found { bit, output, block, entry_start, mut inf, mut at } = found;
    let mut pos = target;
    let mut crc = crate::crc32::Hasher::new();
    let mut stalled = false;
    loop {
        let step =
            inf.step(&s.held.buf[at..], &mut s.out).map_err(|error| RestartError::Decode { output: pos, error })?;
        at += step.consumed;
        let produced = &s.out[..step.produced];
        pos = pos.saturating_add(produced.len() as u64);
        if pos > entry.size {
            return Err(RestartError::Size { expected: entry.size, got: pos });
        }
        sink.write_all(produced)?;
        crc.update(produced);
        if step.done || pos == entry.size {
            if pos != entry.size {
                return Err(RestartError::Size { expected: entry.size, got: pos });
            }
            if !step.done {
                let borrowed = block == BlockKind::Fixed && !entry_start;
                end_of_stream(&mut inf, &mut s.held, &mut at, pos, borrowed)?;
            }
            break;
        }
        if inf.blocks() >= 1 {
            // only a probe's first block is stopped at (see `prove`)
            inf.set_block_stops(false);
        }
        if step.produced == 0 && step.consumed == 0 && !s.held.stream(&mut at)? {
            if stalled {
                return Err(RestartError::Truncated { output: pos });
            }
            stalled = true;
        } else {
            stalled = false;
        }
    }
    let written = pos - target;
    let prefix = match (known_base, options.prefix_crc) {
        (0, _) => Some(crate::crc32::hash(known)),
        (_, Some(p)) => Some(crate::crc32::combine(p, crate::crc32::hash(known), known.len() as u64)),
        _ => None,
    };
    let proof = match (prefix, entry.crc32) {
        (Some(p), Some(expected)) => {
            let got = crate::crc32::combine(p, crc.finalize(), written);
            if got != expected {
                return Err(RestartError::Crc { expected, got });
            }
            CrcProof::Proven
        }
        _ => CrcProof::Unproven,
    };
    Ok(DeflateRestart {
        restart_bit: search_from.saturating_mul(8).saturating_add(bit),
        output,
        redecode: target - output,
        block,
        entry_start,
        fetched: plan.fetch_from..plan.fetch_from + s.held.read,
        written,
        crc: proof,
        candidates: s.stats.candidates,
        ambiguous: s.stats.ambiguous,
        trials: s.stats.trials,
        rejected: s.stats.rejected,
        work: s.work,
        search_time,
    })
}

/// At the entry's size the stream must end: nothing more decodes, and the block holding the size is the final one.
/// The one exception is a fixed-block probe's first block (`borrowed`): its "final" bit was borrowed from the bits
/// before, so it may end the stream at the size by just ending there, but only with no packed byte left after it
/// (beyond the partial byte its last bits are in). Anything after it must decode to a real end with no output.
fn end_of_stream<R: Read>(
    inf: &mut Inflater,
    held: &mut Held<R>,
    at: &mut usize,
    pos: u64,
    borrowed: bool,
) -> Result<(), RestartError> {
    inf.set_block_stops(true);
    let mut one = [0u8; 1];
    let mut stalled = false;
    loop {
        if borrowed && inf.blocks() == 1 {
            // The first block just ended at the size. With no whole byte left unread (in the bit buffer, the held
            // bytes or the reader) that is the stream's end; otherwise the stream goes on and must end for real.
            if inf.boundary().is_some_and(|extra| extra < 8) && *at == held.buf.len() && !held.stream(at)? {
                return Ok(());
            }
        }
        let step = inf.step(&held.buf[*at..], &mut one).map_err(|error| RestartError::Decode { output: pos, error })?;
        *at += step.consumed;
        if step.produced != 0 {
            return Err(RestartError::Size { expected: pos, got: pos + 1 });
        }
        if step.done {
            return Ok(());
        }
        if step.consumed == 0 && !held.stream(at)? {
            // no input left: one more step may still finish from the bits held, a second one cannot
            if stalled {
                return Err(RestartError::Truncated { output: pos });
            }
            stalled = true;
        } else {
            stalled = false;
        }
    }
}

/// The packed bytes read so far, from the plan's `fetch_from`.
struct Held<R> {
    buf: Vec<u8>,
    reader: io::Take<R>,
    eof: bool,
    /// The most `buf` may hold while searching.
    cap: usize,
    /// Bytes read in all.
    read: u64,
    scratch: Box<[u8]>,
}

impl<R: Read> Held<R> {
    /// Reads until `buf` holds `len` bytes (at most `cap`) or the entry's packed bytes end.
    fn fill(&mut self, len: usize) -> io::Result<()> {
        let len = len.min(self.cap);
        while self.buf.len() < len && self.read_chunk(len - self.buf.len())? {}
        Ok(())
    }

    /// Reads and drops `n` bytes (a region cut to what one search holds).
    fn skip(&mut self, mut n: u64) -> io::Result<()> {
        while n > 0 {
            let want = usize::try_from(n).unwrap_or(usize::MAX).min(self.scratch.len());
            match self.reader.read(&mut self.scratch[..want]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(());
                }
                Ok(got) => {
                    let got = got.min(want);
                    self.read += got as u64;
                    n -= got as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Reads another chunk; false at the end (or with `buf` at `cap`).
    fn more(&mut self) -> io::Result<bool> {
        if self.buf.len() >= self.cap {
            return Ok(false);
        }
        self.read_chunk(CHUNK.min(self.cap - self.buf.len()))
    }

    /// While decoding the rest: drops what was consumed and reads another chunk.
    fn stream(&mut self, at: &mut usize) -> io::Result<bool> {
        if *at > 0 {
            self.buf.drain(..*at);
            *at = 0;
        }
        self.read_chunk(CHUNK)
    }

    fn read_chunk(&mut self, want: usize) -> io::Result<bool> {
        if self.eof || want == 0 {
            return Ok(false);
        }
        let want = want.min(self.scratch.len());
        loop {
            match self.reader.read(&mut self.scratch[..want]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    let n = n.min(want);
                    self.buf.extend_from_slice(&self.scratch[..n]);
                    self.read += n as u64;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// Why the search stopped early.
enum Halt {
    Budget,
    Io(io::Error),
}

impl From<io::Error> for Halt {
    fn from(e: io::Error) -> Self {
        Halt::Io(e)
    }
}

#[derive(Default)]
struct Stats {
    candidates: u64,
    ambiguous: u64,
    trials: u64,
    rejected: u64,
}

/// A proven restart, with its decoder stopped at the target.
struct Found {
    /// Bit offset from `fetch_from`.
    bit: u64,
    output: u64,
    block: BlockKind,
    entry_start: bool,
    inf: Box<Inflater>,
    /// Where in the held bytes the decoder's input goes on.
    at: usize,
}

struct Tables {
    codes: Huffman,
    lit: Huffman,
    dist: Huffman,
    fixed_lit: Huffman,
    fixed_dist: Huffman,
}

impl Tables {
    fn new() -> Self {
        let mut t = Self {
            codes: Huffman::new(),
            lit: Huffman::new(),
            dist: Huffman::new(),
            fixed_lit: Huffman::new(),
            fixed_dist: Huffman::new(),
        };
        let mut lens = [8u8; 288];
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        // both fixed codes are complete, so these builds cannot fail
        let _ = t.fixed_lit.build(&lens, Kind::Symbols);
        let _ = t.fixed_dist.build(&[5; 32], Kind::Symbols);
        t
    }
}

/// Up to 64 bits from bit `pos` of `data`, and how many of them are real.
#[inline(always)]
fn peek(data: &[u8], pos: u64) -> (u64, u32) {
    let Ok(byte) = usize::try_from(pos >> 3) else { return (0, 0) };
    let shift = (pos & 7) as u32;
    if let Some(w) = data.get(byte..byte.saturating_add(8))
        && let Ok(w) = <[u8; 8]>::try_from(w)
    {
        return (u64::from_le_bytes(w) >> shift, 64 - shift);
    }
    let rest = data.get(byte..).unwrap_or(&[]);
    let mut word = 0u64;
    for (i, &b) in rest.iter().enumerate().take(8) {
        word |= u64::from(b) << (8 * i);
    }
    (word >> shift, (rest.len().min(8) as u32 * 8).saturating_sub(shift))
}

/// A bit cursor over the held packed bytes.
struct Bits<'a> {
    data: &'a [u8],
    pos: u64,
}

impl Bits<'_> {
    #[inline(always)]
    fn take(&mut self, n: u32) -> Option<u32> {
        let (bits, avail) = peek(self.data, self.pos);
        if avail < n {
            return None;
        }
        self.pos += u64::from(n);
        Some((bits & mask(n)) as u32)
    }

    #[inline(always)]
    fn symbol(&mut self, code: &Huffman) -> Option<usize> {
        let (bits, avail) = peek(self.data, self.pos);
        let (symbol, n) = code.decode(bits, avail.min(57)).ok()??;
        self.pos += u64::from(n);
        Some(symbol)
    }
}

/// Reads a dynamic block's code descriptions (after its 3-bit header) into `t.lit` and `t.dist`, accepting what
/// [`Inflater`] accepts for raw Deflate. The code-length code must be complete (checked before any table is built).
/// `cost` grows with the work done: the code-length table, each length decoded, and the two code tables.
fn read_dynamic(r: &mut Bits, t: &mut Tables, cost: &mut u64) -> Option<()> {
    let hlit = 257 + r.take(5)? as usize;
    let hdist = 1 + r.take(5)? as usize;
    let hclen = 4 + r.take(4)? as usize;
    if hlit > 286 || hdist > 30 {
        return None;
    }
    let mut cl = [0u8; 19];
    let mut kraft = 0u32;
    for &slot in &CL_ORDER[..hclen] {
        let len = r.take(3)?;
        cl[slot] = len as u8;
        if len != 0 {
            kraft += 1 << (7 - len);
        }
    }
    if kraft != 128 {
        return None;
    }
    *cost += 1024;
    t.codes.build(&cl, Kind::CodeLengths).ok()?;
    *cost += (hlit + hdist) as u64;
    let mut lengths = [0u8; 316];
    let end = hlit + hdist;
    let mut i = 0;
    while i < end {
        let symbol = r.symbol(&t.codes)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 => (*lengths.get(i.checked_sub(1)?)?, 3 + r.take(2)? as usize),
            17 => (0, 3 + r.take(3)? as usize),
            18 => (0, 11 + r.take(7)? as usize),
            _ => return None,
        };
        if i + repeat > end {
            return None;
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return None;
    }
    *cost += 2048;
    t.lit.build(&lengths[..hlit], Kind::Symbols).ok()?;
    t.dist.build(&lengths[hlit..end], Kind::Symbols).ok()?;
    Some(())
}

/// The block type at bit `pos` when its header passes the cheap checks (a stored block's LEN and NLEN agree and it
/// fits in `room` bytes; a dynamic block's codes are valid). With `fixed`, only fixed blocks (which have no header
/// to check); without, only stored and dynamic ones.
fn header(data: &[u8], pos: u64, room: u64, fixed: bool, t: &mut Tables, cost: &mut u64) -> Option<BlockKind> {
    let (bits, avail) = peek(data, pos);
    if avail < 3 {
        return None;
    }
    if fixed {
        return ((bits >> 1) & 3 == 1).then_some(BlockKind::Fixed);
    }
    match (bits >> 1) & 3 {
        0 => {
            let aligned = (pos + 3).div_ceil(8);
            let (word, avail) = peek(data, aligned * 8);
            let (len, nlen) = (word & 0xFFFF, (word >> 16) & 0xFFFF);
            (avail >= 32 && len == !nlen & 0xFFFF && aligned + 4 + len <= room).then_some(BlockKind::Stored)
        }
        2 => {
            // HLIT and HDIST in range before anything is built
            if (bits >> 3) & 31 > 29 || (bits >> 8) & 31 > 29 {
                return None;
            }
            let mut r = Bits { data, pos: pos + 3 };
            read_dynamic(&mut r, t, cost).map(|()| BlockKind::Dynamic)
        }
        _ => None,
    }
}

/// Decodes from bit `pos` without a window into `cells`, up to `max` output bytes or the final block's end: a cell
/// `>= 0` is a known byte, `-k` is the byte `k` (1 to 32768) before the start. `marks` gets the bit offset and cell
/// count at each symbol of the first block. The bit offset reached; `None` on anything invalid, input that ends
/// first, or more than [`MAX_EMPTY_BLOCKS`] blocks in a row with no output. `work` grows by the packed bytes read,
/// the blocks begun, the code tables built and the cells written, whatever the outcome.
fn windowless(
    data: &[u8],
    pos: u64,
    t: &mut Tables,
    cells: &mut Vec<i32>,
    max: usize,
    marks: &mut Vec<(u64, usize)>,
    work: &mut u64,
) -> Option<u64> {
    cells.clear();
    marks.clear();
    let mut r = Bits { data, pos };
    let mut cost = 0u64;
    let got = windowless_blocks(&mut r, t, cells, max, marks, &mut cost);
    *work = work.saturating_add((r.pos - pos) / 8 + cost + cells.len() as u64);
    got
}

fn windowless_blocks(
    r: &mut Bits,
    t: &mut Tables,
    cells: &mut Vec<i32>,
    max: usize,
    marks: &mut Vec<(u64, usize)>,
    cost: &mut u64,
) -> Option<u64> {
    let data = r.data;
    let mut first = true;
    let mut empty = 0u64;
    loop {
        *cost += 32;
        let before = cells.len();
        let head = r.take(3)?;
        // A fixed first header is a probe's, borrowed from the symbol before: its "final" bit is not trusted (see
        // `Inflater::ignore_final`). A stored or dynamic header's is real.
        let last = head & 1 != 0 && !(first && head >> 1 == 1);
        let marking = first;
        first = false;
        match head >> 1 {
            0 => {
                let aligned = r.pos.div_ceil(8);
                r.pos = aligned * 8;
                let len = r.take(16)?;
                if len != !r.take(16)? & 0xFFFF {
                    return None;
                }
                let from = usize::try_from(r.pos / 8).ok()?;
                let n = (len as usize).min(max - cells.len());
                let bytes = data.get(from..from.checked_add(n)?)?;
                cells.extend(bytes.iter().map(|&b| i32::from(b)));
                if cells.len() >= max {
                    return Some(r.pos + n as u64 * 8);
                }
                r.pos += u64::from(len) * 8;
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 {
                    (&t.fixed_lit, &t.fixed_dist)
                } else {
                    read_dynamic(r, t, cost)?;
                    (&t.lit, &t.dist)
                };
                loop {
                    if cells.len() >= max {
                        return Some(r.pos);
                    }
                    if marking {
                        marks.push((r.pos, cells.len()));
                    }
                    let symbol = r.symbol(lit)?;
                    if symbol < 256 {
                        cells.push(symbol as i32);
                        continue;
                    }
                    if symbol == 256 {
                        break;
                    }
                    let index = symbol - 257;
                    if index >= 29 {
                        return None;
                    }
                    let len = u32::from(LEN_BASE[index]) + r.take(u32::from(LEN_EXTRA[index]))?;
                    let code = r.symbol(dist)?;
                    if code >= 30 {
                        return None;
                    }
                    let d = (DIST_BASE[code] + r.take(u32::from(DIST_EXTRA[code]))?) as usize;
                    for _ in 0..len {
                        if cells.len() >= max {
                            return Some(r.pos);
                        }
                        let n = cells.len();
                        let cell = if d <= n { cells[n - d] } else { -((d - n) as i32) };
                        cells.push(cell);
                    }
                }
            }
            _ => return None,
        }
        if last {
            return Some(r.pos);
        }
        empty = if cells.len() == before { empty + 1 } else { 0 };
        if empty > MAX_EMPTY_BLOCKS {
            return None;
        }
    }
}

/// What trying one candidate showed.
enum Outcome {
    Proven(Found),
    /// Its output starts at `o`, after the last offset that leaves the overlap before the target.
    Late(u64),
    /// No usable output offset (nothing fits, it decodes badly, it is ambiguous, or the proof failed).
    Miss,
}

/// What aligning a candidate's windowless output showed.
enum Align {
    Late(u64),
    Offsets(Vec<u64>),
}

/// The last index of `b` in `hay`, eight bytes at a time.
fn rfind_byte(hay: &[u8], b: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let rep = u64::from(b) * LO;
    let mut end = hay.len();
    while end >= 8 {
        let chunk = &hay[end - 8..end];
        let w = u64::from_le_bytes(<[u8; 8]>::try_from(chunk).unwrap_or([0; 8])) ^ rep;
        if w.wrapping_sub(LO) & !w & HI != 0
            && let Some(i) = chunk.iter().rposition(|&x| x == b)
        {
            return Some(end - 8 + i);
        }
        end -= 8;
    }
    hay[..end].iter().rposition(|&x| x == b)
}

struct Search<'a, R> {
    held: Held<R>,
    /// The known plaintext, ending at the target.
    known: &'a [u8],
    known_base: u64,
    target: u64,
    options: &'a RestartOptions,
    overlap: u64,
    work: u64,
    tables: Box<Tables>,
    cells: Vec<i32>,
    marks: Vec<(u64, usize)>,
    out: Vec<u8>,
    /// Byte counts of the plaintext near the target, to pick a rare byte to scan for.
    hist: [u32; 256],
    stats: Stats,
}

impl<R: Read> Search<'_, R> {
    fn spend(&mut self, n: u64) -> Result<(), Halt> {
        self.work = self.work.saturating_add(n);
        if self.work > self.options.work { Err(Halt::Budget) } else { Ok(()) }
    }

    /// The candidate output offsets: from the first whose window lies in the known plaintext (or 0) to the last
    /// that leaves the overlap before the target, and no further back than `max_redecode`.
    fn offsets(&self) -> Option<(u64, u64)> {
        let hi = self.target.checked_sub(self.overlap)?;
        let lo = if self.known_base == 0 { 0 } else { self.known_base.checked_add(WINDOW)? };
        let lo = lo.max(self.target.saturating_sub(self.options.max_redecode));
        (lo <= hi).then_some((lo, hi))
    }

    /// Searches the plan's region, latest bit first: stored and dynamic headers, then fixed ones, then the entry's
    /// start when the region begins there.
    fn find(&mut self, plan: &DeflatePlan) -> Result<Option<Found>, Halt> {
        let room = self.held.reader.limit() + self.held.buf.len() as u64;
        let end_bit = (plan.estimate - plan.fetch_from).saturating_mul(8).min(room.saturating_mul(8));
        if let Some((lo, hi)) = self.offsets() {
            let from = (hi - self.known_base) as usize;
            let sample = &self.known[from.saturating_sub(1 << 16)..(from + 1).min(self.known.len())];
            for &b in sample {
                self.hist[usize::from(b)] += 1;
            }
            // the entry's first block is tried last, on its own terms
            let first = u64::from(plan.fetch_from == 0);
            // pass 1: stored and dynamic block headers at every bit
            let mut last_stored = None;
            for bit in (first..=end_bit).rev() {
                let mut cost = 1;
                let data = &self.held.buf[..];
                let kind = header(data, bit, room, false, &mut self.tables, &mut cost);
                self.spend(cost)?;
                let Some(kind) = kind else { continue };
                if kind == BlockKind::Stored {
                    // every bit offset that aligns to the same LEN decodes the same way
                    let key = ((bit + 3).div_ceil(8), (peek(&self.held.buf, bit).0 & 1) as u8);
                    if last_stored == Some(key) {
                        continue;
                    }
                    last_stored = Some(key);
                }
                self.stats.candidates += 1;
                if let Outcome::Proven(found) = self.try_candidate(bit, kind, lo, hi)? {
                    return Ok(Some(found));
                }
            }
            // pass 2: fixed blocks, probed
            if let Some(found) = self.probe_fixed(first, end_bit, lo, hi)? {
                return Ok(Some(found));
            }
        }
        if plan.fetch_from == 0 && self.target <= self.options.max_redecode {
            let data = &self.held.buf[..];
            let (bits, avail) = peek(data, 0);
            let block = match (bits >> 1) & 3 {
                0 => BlockKind::Stored,
                1 => BlockKind::Fixed,
                _ => BlockKind::Dynamic,
            };
            if avail >= 3 {
                self.stats.trials += 1;
                if let Some((inf, at)) = self.prove(0, 0, false)? {
                    return Ok(Some(Found { bit: 0, output: 0, block, entry_start: true, inf, at }));
                }
            }
        }
        Ok(None)
    }

    /// Fixed blocks have no header to check, and inside one nearly every bit offset decodes: a false start falls into
    /// step with the true code stream within a few symbols. So instead of trying every bit, a probe decodes from a
    /// bit whose next three bits read as a fixed header, takes the first symbol boundary [`PROBE_SETTLE`] output
    /// bytes on whose three bits before it read as a fixed header too (they belong to the symbol before, which does
    /// not matter: the codes are fixed), and tries that. A late result moves the probe back by the output it is late
    /// at the probe's own bits per byte; output beyond the plaintext moves it back by the overlap.
    fn probe_fixed(&mut self, first: u64, end_bit: u64, lo: u64, hi: u64) -> Result<Option<Found>, Halt> {
        let mut probe = end_bit;
        let mut last_tried = u64::MAX;
        while probe >= first {
            self.spend(1)?;
            let bit = probe;
            probe = match probe.checked_sub(1) {
                Some(p) => p,
                None => break,
            };
            if (peek(&self.held.buf, bit).0 >> 1) & 3 != 1 {
                continue;
            }
            let mut cost = 16;
            let end = windowless(
                &self.held.buf,
                bit,
                &mut self.tables,
                &mut self.cells,
                ALIGN_CELLS + PROBE_SETTLE,
                &mut self.marks,
                &mut cost,
            );
            self.spend(cost)?;
            let Some(end) = end.filter(|_| self.cells.len() >= ALIGN_CELLS + PROBE_SETTLE) else { continue };
            // bits per output byte along the probe
            let ratio = (end - bit) as f64 / self.cells.len() as f64;
            let data = &self.held.buf[..];
            let limit = end_bit.min(last_tried.saturating_sub(1));
            let Some(cand) = self
                .marks
                .iter()
                .filter(|&&(_, j)| j >= PROBE_SETTLE)
                .map(|&(s, _)| s.wrapping_sub(3))
                .find(|&c| c >= first && c <= limit && (peek(data, c).0 >> 1) & 3 == 1)
            else {
                // the settled boundaries lie past the region (or were tried): probe further back
                probe = bit.saturating_sub(256).min(probe);
                continue;
            };
            last_tried = cand;
            self.stats.candidates += 1;
            let back = |output: u64| (output as f64 * ratio) as u64;
            match self.try_candidate(cand, BlockKind::Fixed, lo, hi)? {
                Outcome::Proven(found) => return Ok(Some(found)),
                Outcome::Late(o) => probe = probe.min(cand.saturating_sub(back(o - hi + 1024).max(8))),
                Outcome::Miss if self.cells.len() >= ALIGN_CELLS => {
                    // decoded well but fits nowhere: most likely output past the plaintext's end
                    probe = probe.min(cand.saturating_sub(back(self.overlap).max(8)));
                }
                Outcome::Miss => {}
            }
        }
        Ok(None)
    }

    fn try_candidate(&mut self, bit: u64, block: BlockKind, lo: u64, hi: u64) -> Result<Outcome, Halt> {
        let max = ALIGN_CELLS.min(usize::try_from(self.overlap).unwrap_or(usize::MAX));
        let mut cost = 64;
        let ok = windowless(&self.held.buf, bit, &mut self.tables, &mut self.cells, max, &mut self.marks, &mut cost);
        self.spend(cost)?;
        // A decode that ends the stream before `max` bytes ends it before the target (the restart lies at least the
        // overlap, more than `max`, before it): no restart. Such short decodes would also fit many offsets.
        if ok.is_none() || self.cells.len() < max {
            self.cells.clear();
            return Ok(Outcome::Miss);
        }
        let offsets = match self.align(lo, hi)? {
            Align::Late(o) => return Ok(Outcome::Late(o)),
            Align::Offsets(offsets) => offsets,
        };
        if offsets.len() > self.options.max_alignments {
            self.stats.ambiguous += 1;
            self.cells.clear();
            return Ok(Outcome::Miss);
        }
        let mut winner = None;
        for o in offsets {
            self.stats.trials += 1;
            if let Some(proven) = self.prove(bit, o, block == BlockKind::Fixed)? {
                if winner.is_some() {
                    self.stats.ambiguous += 1;
                    self.cells.clear();
                    return Ok(Outcome::Miss);
                }
                winner = Some((o, proven));
            } else {
                self.stats.rejected += 1;
            }
        }
        // The plaintext before `lo` is outside the offsets tried (no window there, or past `max_redecode`), but the
        // true offset may lie there: a fit there makes the winner ambiguous.
        if winner.is_some() && self.fits_below(lo)? {
            self.stats.ambiguous += 1;
            self.cells.clear();
            return Ok(Outcome::Miss);
        }
        Ok(match winner {
            Some((output, (inf, at))) => Outcome::Proven(Found { bit, output, block, entry_start: false, inf, at }),
            None => Outcome::Miss,
        })
    }

    /// Every output offset in `lo..=hi` (latest first, at most `max_alignments + 1`) where the windowless cells agree
    /// with the known plaintext, or the late offset it fits at.
    fn align(&mut self, lo: u64, hi: u64) -> Result<Align, Halt> {
        let cells = std::mem::take(&mut self.cells);
        let r = self.align_cells(&cells, lo, hi);
        self.cells = cells;
        r
    }

    /// The rarest known byte among the first few cells and its index: the one to scan the plaintext for.
    fn anchor(&self, cells: &[i32]) -> Option<(usize, u8)> {
        cells
            .iter()
            .enumerate()
            .filter(|&(_, &c)| c >= 0)
            .take(64)
            .min_by_key(|&(_, &c)| self.hist[c as usize])
            .map(|(i, &c)| (i, c as u8))
    }

    /// Whether the first `limit` cells agree with the plaintext at offset `o` (relative to it), charging each cell
    /// compared, up to the first that disagrees. With `lenient`, a reference before the plaintext's start agrees (it
    /// cannot be checked).
    fn agree(&mut self, cells: &[i32], o: usize, limit: usize, lenient: bool) -> Result<bool, Halt> {
        let known = self.known;
        let mut compared = 0u64;
        let mut ok = true;
        for (i, &c) in cells.iter().take(limit).enumerate() {
            compared += 1;
            let Some(&got) = known.get(o + i) else {
                ok = false;
                break;
            };
            let same = if c >= 0 {
                i32::from(got) == c
            } else {
                match o.checked_sub(c.unsigned_abs() as usize) {
                    Some(src) => known.get(src) == Some(&got),
                    None => lenient,
                }
            };
            if !same {
                ok = false;
                break;
            }
        }
        self.spend(compared)?;
        Ok(ok)
    }

    /// Offsets `o` in `floor_o..=top_o` (relative to the plaintext), latest first, where the first `limit(o)` cells
    /// agree; at most `max` of them.
    fn scan(
        &mut self,
        cells: &[i32],
        floor_o: usize,
        top_o: usize,
        max: usize,
        lenient: bool,
        limit: impl Fn(usize) -> usize,
    ) -> Result<Vec<usize>, Halt> {
        let mut found = Vec::new();
        if floor_o > top_o {
            return Ok(found);
        }
        match self.anchor(cells) {
            Some((a, byte)) => {
                // positions `p = o + a`, scanned down
                let (floor, mut upper) = (floor_o + a, top_o + a + 1);
                while upper > floor {
                    let Some(i) = rfind_byte(&self.known[floor..upper], byte) else {
                        self.spend(((upper - floor) / 8) as u64 + 1)?;
                        break;
                    };
                    let p = floor + i;
                    self.spend(((upper - p) / 8) as u64 + 1)?;
                    upper = p;
                    let o = p - a;
                    if self.agree(cells, o, limit(o), lenient)? {
                        found.push(o);
                        if found.len() >= max {
                            break;
                        }
                    }
                }
            }
            None => {
                // nothing but references: check every offset
                for o in (floor_o..=top_o).rev() {
                    if self.agree(cells, o, limit(o), lenient)? {
                        found.push(o);
                        if found.len() >= max {
                            break;
                        }
                    }
                }
            }
        }
        Ok(found)
    }

    fn align_cells(&mut self, cells: &[i32], lo: u64, hi: u64) -> Result<Align, Halt> {
        let len = self.known.len();
        let base = self.known_base;
        let (lo, hi) = ((lo - base) as usize, (hi - base) as usize);
        // Late: a candidate whose output starts after `hi`, up to where its first 64 bytes still lie in the
        // plaintext, is found in a short scan; then it lies too close to (or past) the target. Checked with the cells
        // that lie inside the plaintext only.
        let reach = self.anchor(cells).map_or(0, |(a, _)| a).max(63) + 1;
        if let Some(top) = len.checked_sub(reach).filter(|&t| t > hi) {
            let late = self.scan(cells, hi + 1, top, 1, false, |o| len - o)?;
            if let Some(&o) = late.first() {
                return Ok(Align::Late(base + o as u64));
            }
        }
        let max = self.options.max_alignments.saturating_add(1);
        let found = self.scan(cells, lo, hi, max, false, |_| usize::MAX)?;
        Ok(Align::Offsets(found.into_iter().map(|o| base + o as u64).collect()))
    }

    /// Whether the cells (the winner's) also fit somewhere in the plaintext before `lo`, where no offset was tried.
    /// References before the plaintext's start count as fitting when it does not start at the entry's start.
    fn fits_below(&mut self, lo: u64) -> Result<bool, Halt> {
        let rel = lo.saturating_sub(self.known_base) as usize;
        if rel == 0 {
            return Ok(false);
        }
        let cells = std::mem::take(&mut self.cells);
        let lenient = self.known_base > 0;
        let r = self.scan(&cells, 0, rel - 1, 1, lenient, |_| usize::MAX);
        self.cells = cells;
        Ok(!r?.is_empty())
    }

    /// The overlap proof: decodes from `bit` with the window seeded from the plaintext before output offset `o`, and
    /// checks every byte against the known plaintext up to the target. The decoder, stopped at the target, and where
    /// its input goes on, when it holds. Each step is charged for the bytes it read and wrote; more than
    /// [`MAX_EMPTY_BLOCKS`] blocks in a row without output fail it.
    /// `borrowed`: the first header is a fixed-block probe's, its "final" bit borrowed from the symbol before.
    fn prove(&mut self, bit: u64, o: u64, borrowed: bool) -> Result<Option<(Box<Inflater>, usize)>, Halt> {
        let base = self.known_base;
        let history: &[u8] = if o == 0 || o < base {
            &[]
        } else {
            let from = o.saturating_sub(WINDOW).max(base);
            &self.known[(from - base) as usize..(o - base) as usize]
        };
        let mut inf = Inflater::seeded(Variant::Deflate, history);
        if borrowed {
            // its first block may end the stream at the entry's size by just ending: stop at its end, before the
            // padding after it reads as another header (see `end_of_stream`)
            inf.ignore_final();
            inf.set_block_stops(true);
        }
        let Ok(byte) = usize::try_from(bit / 8) else { return Ok(None) };
        let used = (bit % 8) as u32;
        let Some(&first) = self.held.buf.get(byte) else { return Ok(None) };
        let mut at = byte;
        if used > 0 {
            inf.skip_bits(first, used);
            at += 1;
        }
        let mut pos = o;
        let mut blocks_at_output = 0;
        let mut stalled = false;
        while pos < self.target {
            let room = (self.target - pos).min(self.out.len() as u64) as usize;
            let step = match inf.step(&self.held.buf[at..], &mut self.out[..room]) {
                Ok(step) => step,
                Err(_) => return Ok(None),
            };
            at += step.consumed;
            self.spend(step.produced as u64 + step.consumed as u64 + 1)?;
            let produced = &self.out[..step.produced];
            // only output inside the known plaintext is compared (the entry's start may lie before it)
            let skip = base.saturating_sub(pos).min(produced.len() as u64) as usize;
            if skip < produced.len() {
                let from = (pos + skip as u64 - base) as usize;
                if self.known.get(from..from + produced.len() - skip) != Some(&produced[skip..]) {
                    return Ok(None);
                }
            }
            pos += produced.len() as u64;
            if !produced.is_empty() {
                blocks_at_output = inf.blocks();
            } else if inf.blocks() - blocks_at_output > MAX_EMPTY_BLOCKS {
                return Ok(None);
            }
            if step.done {
                return Ok(None);
            }
            if step.produced == 0 && step.consumed == 0 && !self.held.more()? {
                // a step stopped at a block's end may make no progress once; a second one is out of input
                if stalled {
                    return Ok(None);
                }
                stalled = true;
            } else {
                stalled = false;
            }
        }
        Ok(Some((inf, at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfind_byte_finds_the_last_match() {
        let hay: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        for b in [0u8, 1, 7, 250, 255] {
            assert_eq!(rfind_byte(&hay, b), hay.iter().rposition(|&x| x == b), "{b}");
            for end in [0, 1, 7, 8, 9, 63, 64, 65, 999] {
                assert_eq!(rfind_byte(&hay[..end], b), hay[..end].iter().rposition(|&x| x == b), "{b} {end}");
            }
        }
        // a zero byte below a one byte: the borrow must not report the one
        assert_eq!(rfind_byte(&[1, 0, 1, 1, 1, 1, 1, 1], 0), Some(1));
        assert_eq!(rfind_byte(&[0, 1, 0, 0, 0, 0, 0, 0], 1), Some(1));
    }

    #[test]
    fn peek_reads_past_the_end_as_missing_bits() {
        assert_eq!(peek(&[0xFF], 0), (0xFF, 8));
        assert_eq!(peek(&[0xFF], 3), (0x1F, 5));
        assert_eq!(peek(&[0xFF], 8), (0, 0));
        assert_eq!(peek(&[], u64::MAX), (0, 0));
        assert_eq!(peek(&[1, 2, 3, 4, 5, 6, 7, 8, 9], 8).1, 64);
    }

    /// The windowless decoder marks copies from before the start with their distance back.
    #[test]
    fn windowless_cells_reference_bytes_before_the_start() {
        // a fixed block: literal 'a', then a match of length 3 at distance 5 (before the start), then end of block
        let mut w = BitWriter::default();
        w.put(1, 1); // final, but a restart's first header is not trusted on that
        w.put(1, 2); // fixed
        fixed(&mut w, u32::from(b'a'));
        fixed(&mut w, 257); // length 3
        w.put_rev(4, 5); // distance code 4: 5..6, one extra bit
        w.put(0, 1);
        fixed(&mut w, 256);
        // the final block: empty
        w.put(1, 1);
        w.put(1, 2);
        fixed(&mut w, 256);
        let data = w.finish();
        let mut t = Tables::new();
        let mut cells = Vec::new();
        let mut marks = Vec::new();
        windowless(&data, 0, &mut t, &mut cells, 100, &mut marks, &mut 0).unwrap();
        assert_eq!(cells, vec![i32::from(b'a'), -4, -3, -2]);
        assert_eq!(marks, vec![(3, 0), (11, 1), (24, 4)]);
        // over-long input never panics and stops at `max`
        windowless(&data, 0, &mut t, &mut cells, 2, &mut marks, &mut 0).unwrap();
        assert_eq!(cells.len(), 2);
    }

    /// At the size the stream must end. A fixed-block probe's first block may end it by just ending, with nothing
    /// after it; a stored or dynamic block's real "final" bit is trusted; whatever follows must decode to a real end.
    #[test]
    fn the_stream_ends_at_the_size() {
        // a non-final fixed block "ab", then `tail`
        let stream = |tail: &dyn Fn(&mut BitWriter)| {
            let mut w = BitWriter::default();
            w.put(0, 1);
            w.put(1, 2);
            fixed(&mut w, u32::from(b'a'));
            fixed(&mut w, u32::from(b'b'));
            fixed(&mut w, 256);
            tail(&mut w);
            w.finish()
        };
        let run = |data: &[u8], borrowed: bool| {
            let mut inf = Inflater::new(Variant::Deflate);
            inf.set_block_stops(borrowed);
            let mut out = [0u8; 2];
            let step = inf.step(data, &mut out).unwrap();
            assert_eq!((step.produced, &out), (2, b"ab"));
            let mut held = Held {
                buf: data.to_vec(),
                reader: io::empty().take(0),
                eof: false,
                cap: usize::MAX,
                read: 0,
                scratch: vec![0; 64].into_boxed_slice(),
            };
            let mut at = step.consumed;
            if step.done { Ok(()) } else { end_of_stream(&mut inf, &mut held, &mut at, 2, borrowed) }
        };
        let nothing = stream(&|_| {});
        let r = run(&nothing, true);
        assert!(r.is_ok(), "{r:?}");
        assert!(matches!(run(&nothing, false), Err(RestartError::Truncated { output: 2 })));
        // an empty final block after it (a sync flush, then the end): a real end either way
        let empty_final = stream(&|w| {
            w.put(1, 1);
            w.put(1, 2);
            fixed(w, 256);
        });
        assert!(run(&empty_final, true).is_ok());
        assert!(run(&empty_final, false).is_ok());
        // more output after it: the stream goes on past the size
        let more = stream(&|w| {
            w.put(1, 1);
            w.put(1, 2);
            fixed(w, u32::from(b'c'));
            fixed(w, 256);
        });
        assert!(matches!(run(&more, true), Err(RestartError::Size { expected: 2, got: 3 })));
        // whole bytes after it that do not end the stream: not an end, even for a probe's first block
        let trailing = stream(&|w| w.put(0, 16));
        assert!(run(&trailing, true).is_err());
        assert!(run(&trailing, false).is_err());
    }

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        acc: u64,
        n: u32,
    }

    impl BitWriter {
        fn put(&mut self, v: u32, n: u32) {
            self.acc |= u64::from(v) << self.n;
            self.n += n;
            while self.n >= 8 {
                self.bytes.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }
        fn put_rev(&mut self, code: u32, len: u32) {
            self.put(code.reverse_bits() >> (32 - len), len);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.bytes.push(self.acc as u8);
            }
            self.bytes
        }
    }

    fn fixed(w: &mut BitWriter, s: u32) {
        match s {
            0..=143 => w.put_rev(0x30 + s, 8),
            144..=255 => w.put_rev(0x190 + s - 144, 9),
            256..=279 => w.put_rev(s - 256, 7),
            _ => w.put_rev(0xC0 + s - 280, 8),
        }
    }
}
