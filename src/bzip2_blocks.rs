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

//! zipfast's own BZip2 block decoder, for restarting a damaged stream at its next intact block.
//!
//! A BZip2 stream is a 4-byte header (`BZh` and a level digit `1`-`9`), then blocks, then an end-of-stream marker.
//! Blocks are not byte-aligned: each starts with the 48-bit magic `0x314159265359` at whatever bit the previous one
//! ended on, and the end marker is the 48-bit magic `0x177245385090` followed by the 32-bit stream CRC, padded to a
//! byte. Each block is self-contained (its own Huffman tables, move-to-front state and BWT), so after a hole decoding
//! can restart at the next block magic: [`next_block`] scans for one at any bit offset, decodes it with fresh state and
//! keeps it only if its output matches the CRC the block stores. A candidate that fails to decode or fails its CRC is
//! taken for a false positive and the scan moves on one bit.
//!
//! The stream CRC is folded from the block CRCs in order (`combined = combined.rotate_left(1) ^ block_crc`);
//! [`StreamCrc`] does that fold, so a caller that accounts for every block from the stream's start (decoded, or only
//! their stored CRCs read with [`peek_block_crc`]) can check the end marker's CRC.
//!
//! Blocks with the randomised bit set (written only by bzip2 releases before 0.9.5) are refused with
//! [`Bzip2BlockError::Randomised`]; the scan passes over them like any other block that does not decode.
//!
//! Written from the public format descriptions; see `docs/bzip2-block-restart.md`.

use std::fmt;

/// The 48-bit magic that starts every block.
pub const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
/// The 48-bit magic that starts the end-of-stream marker.
pub const END_MAGIC: u64 = 0x1772_4538_5090;
/// The bit at which a stream's first block starts, after the 4-byte `BZh?` header.
pub const FIRST_BLOCK_BIT: u64 = 32;
/// The default for [`ScanOptions::max_candidates`].
pub const DEFAULT_MAX_CANDIDATES: u32 = 1024;
/// The most work one block can take, in [`ScanOptions::max_work`] units: one per BWT entry (at most 900,000) plus one
/// per output byte (the final RLE stage turns every 5 entries into at most 259 bytes).
pub const MAX_BLOCK_WORK: u64 = 900_000 + 900_000 / 5 * 259 + 259;
/// The default for [`ScanOptions::max_work`]: four of the largest blocks.
pub const DEFAULT_MAX_WORK: u64 = 4 * MAX_BLOCK_WORK;
/// What every rejected candidate costs at least, on top of the bits it read and the work it did.
pub const CANDIDATE_COST: u64 = 256;

const MAGIC_MASK: u64 = (1 << 48) - 1;
const GROUP_SIZE: usize = 50;
const MAX_CODE_LEN: u32 = 20;
const MAX_ALPHA: usize = 258;
const LUT_BITS: u32 = 10;
/// Delta steps one code length may take: a real encoder needs at most 19 to go from any length to any other.
const MAX_LEN_STEPS: u32 = 64;

/// Why a block, marker or stream did not decode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Bzip2BlockError {
    /// The data ends inside the block, marker or header.
    Truncated,
    /// There is no block magic (or end magic, for [`read_end_at`]) at the given bit.
    NotMagic,
    /// The stream header is not `BZh1`-`BZh9`, or a level argument is outside 1..=9.
    Level,
    /// The block has the randomised bit set; this decoder does not support it.
    Randomised,
    /// The block's fields or coded data are invalid.
    Corrupt(&'static str),
    /// The block decodes but its output does not match the CRC it stores.
    Crc { stored: u32, computed: u32 },
    /// The scan reached the end of the data without an intact block or an end marker.
    NotFound,
    /// The scanner's [`Budget`] passed [`ScanOptions::max_candidates`] net false candidates (rejected, less one for
    /// each block accepted). The budget is now spent. `next_bit` is just past the last one rejected, where a caller
    /// that deliberately starts a new [`Bzip2Scanner`] would go on.
    TooManyCandidates { tried: u32, next_bit: u64 },
    /// The scanner's [`Budget`] ran out: the work charged for rejected candidates and failed blocks, less the credit
    /// of the blocks accepted, reached [`ScanOptions::max_work`]. The budget is now spent. `next_bit` is the candidate
    /// that was being decoded (or just past the last one rejected), where a caller that deliberately starts a new
    /// scanner would go on.
    WorkLimit { next_bit: u64 },
    /// The scanner's budget was already spent by an earlier call ([`Bzip2BlockError::WorkLimit`] or
    /// [`Bzip2BlockError::TooManyCandidates`]): nothing was scanned. A repair loop ends here.
    BudgetSpent,
    /// The output would pass the caller's [`ScanOptions::max_output`] (`limit`).
    OutputLimit { limit: u64 },
    /// The result would hold more entries (block spans plus streams) than [`ScanOptions::max_entries`] (`limit`).
    EntryLimit { limit: u64 },
    /// Memory for the block could not be had.
    Allocation,
    /// [`Bzip2Scanner::extend`] was given data that is shorter than, or does not start with, the data it had.
    NotExtension,
}

impl fmt::Display for Bzip2BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated BZip2 data"),
            Self::NotMagic => f.write_str("no BZip2 block or end magic at this bit"),
            Self::Level => f.write_str("invalid BZip2 stream header or level"),
            Self::Randomised => f.write_str("randomised BZip2 blocks are not supported"),
            Self::Corrupt(what) => write!(f, "corrupt BZip2 block: {what}"),
            Self::Crc { stored, computed } => {
                write!(f, "BZip2 block CRC mismatch: stored {stored:08x}, computed {computed:08x}")
            }
            Self::NotFound => f.write_str("no intact BZip2 block found"),
            Self::TooManyCandidates { tried, next_bit } => {
                write!(f, "gave up after {tried} false BZip2 block candidates, at bit {next_bit}")
            }
            Self::WorkLimit { next_bit } => write!(f, "BZip2 scan work budget spent, at bit {next_bit}"),
            Self::OutputLimit { limit } => write!(f, "BZip2 output passes the {limit}-byte limit"),
            Self::EntryLimit { limit } => write!(f, "BZip2 result passes the {limit}-entry limit"),
            Self::BudgetSpent => f.write_str("BZip2 scan budget already spent"),
            Self::Allocation => f.write_str("BZip2 block allocation failed"),
            Self::NotExtension => f.write_str("BZip2 scanner data replaced by data that does not extend it"),
        }
    }
}

impl std::error::Error for Bzip2BlockError {}

/// One decoded block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    /// The block's output (after every RLE stage), checked against [`Block::crc`].
    pub data: Vec<u8>,
    /// The CRC the block stores, which its output matches.
    pub crc: u32,
    /// The bit at which the block's magic starts.
    pub start_bit: u64,
    /// The bit just past the block: where the next block's magic (or the end marker) starts.
    pub end_bit: u64,
}

/// An end-of-stream marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamEnd {
    /// The bit at which the end magic starts.
    pub start_bit: u64,
    /// The stream CRC the marker stores.
    pub stream_crc: u32,
    /// The bit just past the stored CRC (before the padding to a byte).
    pub end_bit: u64,
}

impl StreamEnd {
    /// The byte just past the stream, after the padding.
    pub fn end_byte(&self) -> u64 {
        self.end_bit.div_ceil(8)
    }
}

/// What [`next_block`] found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Found {
    /// An intact block (it decoded and matched its CRC).
    Block(Block),
    /// An end-of-stream marker. It carries no check of its own: a false one in damaged data is possible (one chance in
    /// 2^48 per bit), and a caller that doubts it scans on from `start_bit + 1`.
    End(StreamEnd),
}

/// The stream CRC, folded from the block CRCs in stream order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamCrc {
    value: u32,
    blocks: u64,
}

impl StreamCrc {
    /// The fold before any block (also the CRC of a stream with no blocks).
    pub const fn new() -> Self {
        Self { value: 0, blocks: 0 }
    }

    /// Folds in the next block's CRC.
    pub fn push(&mut self, block_crc: u32) {
        self.value = self.value.rotate_left(1) ^ block_crc;
        self.blocks += 1;
    }

    /// The fold so far.
    pub fn value(&self) -> u32 {
        self.value
    }

    /// How many block CRCs have been folded in.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Whether the fold equals `stream_crc`. Meaningful only once every block from the stream's start is folded in.
    pub fn matches(&self, stream_crc: u32) -> bool {
        self.value == stream_crc
    }
}

/// How a [`Bzip2Scanner`] scans, and its bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
///
/// A scanner always decodes candidates with the level-9 bound (900,000 bytes before the final RLE stage): a stream
/// header's level digit is one damaged byte away from losing every block, so it is not trusted to lower the bound.
/// Only [`decode_stream`] and [`decode_block_at`] apply a level strictly.
pub struct ScanOptions {
    /// How many net false candidates (magics whose block does not decode or fails its CRC, less one for each block
    /// accepted) a scanner's [`Budget`] allows before it is spent with [`Bzip2BlockError::TooManyCandidates`]. Real
    /// damage almost never yields one; this bounds what crafted data can cost.
    pub max_candidates: u32,
    /// The scanner's work budget. While any is left, a candidate is decoded to the end (no block can take more than
    /// [`MAX_BLOCK_WORK`], plus the bits it reads), so a real block is never cut off by what is left. A rejected
    /// candidate, or a block that fails after a restart, is then charged one unit per bit it read, per BWT entry and
    /// per output byte, plus [`CANDIDATE_COST`]; a block that is accepted gives its work back as credit, up to
    /// `max_work + MAX_BLOCK_WORK` in hand. So the work a scanner does is at most `max_work + MAX_BLOCK_WORK` plus the
    /// work of the blocks it accepts, and every intact block pays for a damaged neighbour. Running out spends the
    /// budget with [`Bzip2BlockError::WorkLimit`]. Values below [`MAX_BLOCK_WORK`] count as [`MAX_BLOCK_WORK`].
    ///
    /// A candidate the data ends inside ([`Bzip2BlockError::Truncated`]) is charged too, but refunded (work and
    /// candidate count) when it is decoded again after [`Bzip2Scanner::extend`] gave the scanner more data, so a
    /// file read as it grows is charged each block once.
    pub max_work: u64,
    /// The most output bytes one call returns: [`Bzip2Scanner::next_block`]'s block, or everything
    /// [`Bzip2Scanner::resume`] or [`Bzip2Scanner::resume_streams`] decodes. Output past it is never stored; a
    /// candidate that passes it still has its CRC taken over the rest (charged as work), and only one whose CRC
    /// matches stops the call with [`Bzip2BlockError::OutputLimit`]. One that fails is passed over as false.
    pub max_output: u64,
    /// The most entries one call returns: each [`BlockSpan`] and each [`Resumed`] of
    /// [`Bzip2Scanner::resume_streams`] is one. This bounds the result's bookkeeping apart from `max_output`;
    /// passing it stops the call with [`Bzip2BlockError::EntryLimit`].
    pub max_entries: u64,
}

/// The default for [`ScanOptions::max_entries`]: 2^18, about 60 MB of bookkeeping at most.
pub const DEFAULT_MAX_ENTRIES: u64 = 1 << 18;

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_candidates: DEFAULT_MAX_CANDIDATES,
            max_work: DEFAULT_MAX_WORK,
            max_output: u64::MAX,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// The level of the stream whose 4-byte header starts `data`.
pub fn stream_level(data: &[u8]) -> Result<u8, Bzip2BlockError> {
    match data {
        [b'B', b'Z', b'h', d @ b'1'..=b'9', ..] => Ok(d - b'0'),
        [b'B', b'Z', b'h'] | [b'B', b'Z'] | [b'B'] | [] => Err(Bzip2BlockError::Truncated),
        _ => Err(Bzip2BlockError::Level),
    }
}

/// The largest block (before the final RLE stage) a stream of `level` may hold.
pub fn max_block_len(level: u8) -> Result<usize, Bzip2BlockError> {
    match level {
        1..=9 => Ok(usize::from(level) * 100_000),
        _ => Err(Bzip2BlockError::Level),
    }
}

/// Which magic a marker is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarkerKind {
    /// A block magic.
    Block,
    /// An end-of-stream magic.
    End,
}

/// The first block or end magic that starts at or after `from_bit` and lies wholly inside `data`, as its kind and
/// starting bit. Each call looks only forward, so a caller that rescans from the returned bit plus one always
/// progresses.
pub fn find_marker(data: &[u8], from_bit: u64) -> Option<(MarkerKind, u64)> {
    let total = (data.len() as u64).checked_mul(8)?;
    if from_bit.checked_add(48)? > total {
        return None;
    }
    let mut byte = (from_bit / 8) as usize;
    let last = ((total - 48) / 8) as usize;
    while byte <= last {
        let mut window = [0u8; 8];
        let avail = data.len() - byte;
        window[..avail.min(8)].copy_from_slice(&data[byte..byte + avail.min(8)]);
        let window = u64::from_be_bytes(window);
        for shift in 0..8u64 {
            let bit = byte as u64 * 8 + shift;
            if bit < from_bit {
                continue;
            }
            if bit + 48 > total {
                return None;
            }
            let value = (window >> (16 - shift)) & MAGIC_MASK;
            if value == BLOCK_MAGIC {
                return Some((MarkerKind::Block, bit));
            }
            if value == END_MAGIC {
                return Some((MarkerKind::End, bit));
            }
        }
        byte += 1;
    }
    None
}

/// Scans from `from_bit` for the next intact block or end marker, with a scanner of its own: see
/// [`Bzip2Scanner::next_block`]. A single-call convenience; a repair loop over one member uses one [`Bzip2Scanner`],
/// whose budget lasts across calls.
pub fn next_block(data: &[u8], from_bit: u64, options: &ScanOptions) -> Result<Found, Bzip2BlockError> {
    Bzip2Scanner::new(data, *options).next_block(from_bit)
}

/// What a [`Bzip2Scanner`] may still spend. Rejected candidates and blocks that fail after a restart are charged to
/// it; accepted blocks give their work back (up to `max_work + MAX_BLOCK_WORK` in hand) and lower the false-candidate
/// count by one. Once spent (by [`Bzip2BlockError::WorkLimit`] or [`Bzip2BlockError::TooManyCandidates`]) it stays
/// spent, and every later call returns [`Bzip2BlockError::BudgetSpent`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    work: u64,
    cap: u64,
    tried: u32,
    max_candidates: u32,
    /// The last candidate charged because the data ended inside it: start bit, charge, and the data's length then.
    /// Only one is kept: honest data that is still arriving ends inside one block at most, and remembering more
    /// would let overlapping false candidates be re-decoded free on every extension.
    pending: Option<(u64, u64, usize)>,
}

impl Budget {
    /// A full budget for `options`: its `max_work` (at least [`MAX_BLOCK_WORK`]) and `max_candidates`, fixed for the
    /// budget's life.
    pub fn new(options: &ScanOptions) -> Self {
        let work = options.max_work.max(MAX_BLOCK_WORK);
        Self {
            work,
            cap: work.saturating_add(MAX_BLOCK_WORK),
            tried: 0,
            max_candidates: options.max_candidates,
            pending: None,
        }
    }

    /// The work left.
    pub fn remaining(&self) -> u64 {
        self.work
    }

    /// The net false candidates so far (rejected, streams that yielded nothing included, less one per accepted block).
    pub fn tried(&self) -> u32 {
        self.tried
    }

    /// Whether the budget is spent.
    pub fn is_spent(&self) -> bool {
        self.work == 0 || self.tried > self.max_candidates
    }

    /// Counts one more rejected candidate (or stream that yielded nothing), ending at `next_bit`, and its cost.
    fn reject(&mut self, cost: u64, next_bit: u64) -> Result<(), Bzip2BlockError> {
        self.work = self.work.saturating_sub(cost.saturating_add(CANDIDATE_COST));
        self.tried = self.tried.saturating_add(1);
        if self.tried > self.max_candidates {
            return Err(Bzip2BlockError::TooManyCandidates { tried: self.tried, next_bit });
        }
        if self.work == 0 {
            return Err(Bzip2BlockError::WorkLimit { next_bit });
        }
        Ok(())
    }

    /// [`Budget::reject`] for the candidate at `bit` that `len` bytes of data end inside, remembered so that it is
    /// refunded if more data lets it be decoded again.
    fn reject_truncated(&mut self, bit: u64, cost: u64, len: usize) -> Result<(), Bzip2BlockError> {
        let result = self.reject(cost, bit + 1);
        if result.is_ok() {
            self.pending = Some((bit, cost.saturating_add(CANDIDATE_COST), len));
        }
        result
    }

    /// Before the candidate at `bit` is decoded from `len` bytes: gives back what it was charged when the data ended
    /// inside it, if the data has grown since (on the same data it is simply charged again).
    fn refund(&mut self, bit: u64, len: usize) {
        if let Some((at, cost, then)) = self.pending
            && at == bit
        {
            self.pending = None;
            if len > then && !self.is_spent() {
                self.work = self.work.saturating_add(cost).min(self.cap);
                self.tried = self.tried.saturating_sub(1);
            }
        }
    }

    /// Gives back an accepted block's work, up to the cap.
    fn accept(&mut self, work: u64) {
        self.work = self.work.saturating_add(work).min(self.cap);
        self.tried = self.tried.saturating_sub(1);
    }
}

/// A scanner over one member's packed bytes, owning the options and the [`Budget`] so that the bounds last across
/// every call: a repair loop keeps one scanner for the whole member and calls it again from each result's resume
/// point ([`Resumed::rescan_bit`], or the `next_bit` of a block or marker found) until it reaches the end or a
/// call fails with an error that ends the loop ([`Bzip2BlockError::BudgetSpent`], [`Bzip2BlockError::WorkLimit`],
/// [`Bzip2BlockError::TooManyCandidates`], [`Bzip2BlockError::NotFound`]). A member that is still arriving keeps the
/// same scanner too: [`Bzip2Scanner::extend`] hands it a longer view of a buffer that already exists, and
/// [`Bzip2Scanner::into_state`] then [`ScanState::rebind`] carry it across a buffer that grows (a `Vec` pushed to,
/// perhaps reallocated). Call again when an article or segment has arrived, not after every read: each call after
/// an extension decodes the block the data ended in again from its start.
#[derive(Clone, Debug)]
pub struct Bzip2Scanner<'a> {
    data: &'a [u8],
    state: ScanState,
}

/// A [`Bzip2Scanner`] without its data: the options, the [`Budget`] (with its pending refund) and a fingerprint of
/// the data it had, so that it can be rebound to that data grown while the buffer is being written to.
#[derive(Clone, Debug)]
pub struct ScanState {
    options: ScanOptions,
    budget: Budget,
    print: Fingerprint,
}

impl ScanState {
    /// A scanner over `longer`, the data this state was taken from with more of it arrived, keeping the budget and
    /// its pending refund. The check is cheap and cannot be exhaustive: `longer` must be longer (or the very same
    /// slice), and must agree with the old data at sampled offsets (its first and last 64 bytes and 63 evenly spaced
    /// ones). Different data that happens to match those samples is not caught; the caller must pass the same buffer
    /// grown. Anything else is refused with [`Bzip2BlockError::NotExtension`]. A new member needs a new scanner.
    pub fn rebind<'b>(self, longer: &'b [u8]) -> Result<Bzip2Scanner<'b>, Bzip2BlockError> {
        if !self.print.extended_by(longer) {
            return Err(Bzip2BlockError::NotExtension);
        }
        Ok(Bzip2Scanner { data: longer, state: ScanState { print: Fingerprint::of(longer), ..self } })
    }

    /// What is left of the budget.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }
}

/// What [`ScanState::rebind`] checks a longer buffer against: the old data's length, address and sampled bytes.
#[derive(Clone, Debug)]
struct Fingerprint {
    len: usize,
    addr: usize,
    samples: Vec<(usize, u8)>,
}

impl Fingerprint {
    fn of(data: &[u8]) -> Self {
        let n = data.len();
        let mut at: Vec<usize> =
            (0..n.min(64)).chain(n.saturating_sub(64)..n).chain((1..64).map(|k| n / 64 * k)).collect();
        at.sort_unstable();
        at.dedup();
        at.retain(|&i| i < n);
        Self { len: n, addr: data.as_ptr() as usize, samples: at.into_iter().map(|i| (i, data[i])).collect() }
    }

    /// Whether `longer` passes for the fingerprinted data grown: longer, or the same slice, and the samples agree.
    fn extended_by(&self, longer: &[u8]) -> bool {
        let same = longer.len() == self.len && longer.as_ptr() as usize == self.addr;
        (longer.len() > self.len || same) && self.samples.iter().all(|&(i, b)| longer[i] == b)
    }
}

impl<'a> Bzip2Scanner<'a> {
    /// A scanner over `data` with a full budget.
    pub fn new(data: &'a [u8], options: ScanOptions) -> Self {
        Self { data, state: ScanState { options, budget: Budget::new(&options), print: Fingerprint::of(data) } }
    }

    /// Goes on with `longer`, the same member's data with more of it arrived, keeping the budget: [`ScanState::rebind`]
    /// for a buffer that outlives the scanner. Checked as that is; a slice that fails is refused with
    /// [`Bzip2BlockError::NotExtension`] and the scanner is unchanged.
    pub fn extend(&mut self, longer: &'a [u8]) -> Result<(), Bzip2BlockError> {
        *self = self.state.clone().rebind(longer)?;
        Ok(())
    }

    /// [`ScanState::rebind`] on this scanner's state: consumes the scanner (a refusal drops it, budget and all).
    pub fn rebind<'b>(self, longer: &'b [u8]) -> Result<Bzip2Scanner<'b>, Bzip2BlockError> {
        self.state.rebind(longer)
    }

    /// The scanner's options, budget and data fingerprint, freeing its borrow of the data so the buffer can grow;
    /// [`ScanState::rebind`] makes a scanner again.
    pub fn into_state(self) -> ScanState {
        self.state
    }

    /// The data scanned.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The options.
    pub fn options(&self) -> &ScanOptions {
        &self.state.options
    }

    /// What is left of the budget.
    pub fn budget(&self) -> &Budget {
        &self.state.budget
    }

    /// The next intact block or end marker at or after `from_bit`. Candidate blocks that do not decode, or fail their
    /// CRC, are passed over and charged to the budget.
    ///
    /// When nothing is found, the error is [`Bzip2BlockError::Truncated`] if the last candidate ran off the end of
    /// the data (so more data may complete it), else [`Bzip2BlockError::NotFound`].
    pub fn next_block(&mut self, from_bit: u64) -> Result<Found, Bzip2BlockError> {
        scan(self.data, from_bit, &self.state.options, self.state.options.max_output, &mut self.state.budget)
    }

    /// Restarts decoding at the first intact block at or after `from_bit`, then decodes each following block where
    /// the last ended, up to the end marker. A block after the first that does not decode stops decoding (see
    /// [`Resumed::stopped`]) and is charged; the next call goes on from [`Resumed::rescan_bit`], past it, so each
    /// block is decoded once. When the scan finds an end marker before any intact block, the result has no blocks
    /// and [`Resumed::end`] set. Errors only when the scan finds neither, the budget is spent, or `max_entries` is 0.
    pub fn resume(&mut self, from_bit: u64) -> Result<Resumed, Bzip2BlockError> {
        let options = self.state.options;
        let mut entries = options.max_entries;
        resume_in(self.data, from_bit, &options, options.max_output, &mut entries, &mut self.state.budget)
    }

    /// [`Bzip2Scanner::resume`] that reads on across concatenated streams, as a 7z BZip2 coder's output may span
    /// several (7-Zip's decoder reads on into the next): after each end marker, decoding goes on into a stream whose
    /// header starts at the next byte. One [`Resumed`] per stream reached, bits relative to the data.
    ///
    /// Decoding stops at the first stream that stops early, so only the last entry can be partial. A later stream
    /// whose first block is damaged restarts at its next intact block; the only sign of the blocks skipped is that
    /// entry's `from_stream_start` being false (its first [`BlockSpan::start_bit`] is past the header); a later
    /// stream that yields nothing (its header cut short, no block found after it, or a bound reached) is a last entry
    /// with no blocks, `stopped` saying why and `next_bit` at its header. The only quiet stop is bytes after an end
    /// marker that do not start `BZh1`-`BZh9`: data after the end. A stream that yields no block, followed by
    /// another, counts as a false candidate. `max_output` and `max_entries` bound the whole call; the first stream
    /// takes an entry and its first block another, so a `max_entries` below 2 is refused with
    /// [`Bzip2BlockError::EntryLimit`].
    pub fn resume_streams(&mut self, from_bit: u64) -> Result<Vec<Resumed>, Bzip2BlockError> {
        let failed = |e: Bzip2BlockError, next_bit: u64| Resumed {
            data: Vec::new(),
            blocks: Vec::new(),
            crc: StreamCrc::new(),
            end: None,
            stopped: Some(e),
            next_bit,
            rescan_bit: next_bit,
            from_stream_start: false,
        };
        let options = self.state.options;
        // the first stream's entry
        let Some(mut entries) = options.max_entries.checked_sub(1) else {
            return Err(Bzip2BlockError::EntryLimit { limit: options.max_entries });
        };
        let first = resume_in(self.data, from_bit, &options, options.max_output, &mut entries, &mut self.state.budget)?;
        let mut left = options.max_output - first.data.len() as u64;
        let mut streams = vec![first];
        while let Some(last) = streams.last()
            && last.stopped.is_none()
            && let Some(end) = last.end
        {
            let empty = last.blocks.is_empty();
            let byte = end.end_byte();
            let rest = usize::try_from(byte).ok().and_then(|b| self.data.get(b..)).unwrap_or_default();
            if rest.is_empty() {
                break;
            }
            match stream_level(rest) {
                Ok(_) => {}
                // data after the end
                Err(Bzip2BlockError::Level) => break,
                Err(e) => {
                    streams.push(failed(e, byte * 8));
                    break;
                }
            }
            // another stream follows: an empty one before it counts as a false candidate
            if empty && let Err(e) = self.state.budget.reject(0, byte * 8) {
                streams.push(failed(e, byte * 8));
                break;
            }
            // the entry for this stream
            if entries == 0 {
                streams.push(failed(Bzip2BlockError::EntryLimit { limit: options.max_entries }, byte * 8));
                break;
            }
            entries -= 1;
            let start = byte * 8 + FIRST_BLOCK_BIT;
            // a following stream with a damaged first block restarts at its next intact block, as the first did
            match resume_in(self.data, start, &options, left, &mut entries, &mut self.state.budget) {
                Ok(next) => {
                    left -= next.data.len() as u64;
                    streams.push(next);
                }
                Err(e) => {
                    streams.push(failed(e, byte * 8));
                    break;
                }
            }
        }
        Ok(streams)
    }
}

/// Whether a block or marker at `bit` is a stream's first: byte-aligned, just after a valid `BZh1`-`BZh9` header.
fn at_stream_start(data: &[u8], bit: u64) -> bool {
    bit.is_multiple_of(8)
        && bit >= FIRST_BLOCK_BIT
        && usize::try_from((bit - FIRST_BLOCK_BIT) / 8)
            .ok()
            .and_then(|b| data.get(b..))
            .is_some_and(|rest| stream_level(rest).is_ok())
}

/// The level a scanner decodes with: the largest, whatever a header says (see [`ScanOptions`]).
const SCAN_LEVEL: u8 = 9;

/// [`Bzip2Scanner::next_block`], spending from `budget`, with `room` bytes of output.
fn scan(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    room: u64,
    budget: &mut Budget,
) -> Result<Found, Bzip2BlockError> {
    if budget.is_spent() {
        return Err(Bzip2BlockError::BudgetSpent);
    }
    let mut at = from_bit;
    let mut truncated = false;
    while let Some((kind, bit)) = find_marker(data, at) {
        budget.refund(bit, data.len());
        let mut used = 48;
        // while any budget is left a candidate runs to the end: no block takes more than MAX_BLOCK_WORK
        let result = match kind {
            MarkerKind::Block => {
                decode_block(data, bit, SCAN_LEVEL, room, MAX_BLOCK_WORK, true, &mut used).map(Found::Block)
            }
            MarkerKind::End => read_end_at(data, bit).map(Found::End),
        };
        match result {
            Ok(found) => {
                if matches!(found, Found::Block(_)) {
                    budget.accept(used);
                }
                return Ok(found);
            }
            Err(Bzip2BlockError::OutputLimit { .. }) => {
                return Err(Bzip2BlockError::OutputLimit { limit: options.max_output });
            }
            Err(Bzip2BlockError::Allocation) => return Err(Bzip2BlockError::Allocation),
            Err(Bzip2BlockError::Truncated) => {
                truncated = true;
                budget.reject_truncated(bit, used, data.len())?;
            }
            Err(_) => {
                truncated = false;
                budget.reject(used, bit + 1)?;
            }
        }
        at = bit + 1;
    }
    Err(if truncated { Bzip2BlockError::Truncated } else { Bzip2BlockError::NotFound })
}

/// Reads the end-of-stream marker whose magic starts at `bit`.
pub fn read_end_at(data: &[u8], bit: u64) -> Result<StreamEnd, Bzip2BlockError> {
    let mut r = Bits::at(data, bit)?;
    let magic = r.magic();
    let stream_crc = r.read(32);
    r.check()?;
    if magic != END_MAGIC {
        return Err(Bzip2BlockError::NotMagic);
    }
    Ok(StreamEnd { start_bit: bit, stream_crc, end_bit: r.pos() })
}

/// The CRC a block stores, read from its header at `bit` without decoding it: lets a caller fold in the CRC of a block
/// whose body is damaged but whose header survived. Unverified, of course.
pub fn peek_block_crc(data: &[u8], bit: u64) -> Result<u32, Bzip2BlockError> {
    let mut r = Bits::at(data, bit)?;
    let magic = r.magic();
    let crc = r.read(32);
    r.check()?;
    if magic != BLOCK_MAGIC {
        return Err(Bzip2BlockError::NotMagic);
    }
    Ok(crc)
}

/// Decodes the block whose magic starts at `bit`, with fresh state, and checks its output against its stored CRC.
/// `level` (1..=9) bounds the block: at most `level * 100_000` bytes before the final RLE stage, which is also the
/// most this allocates for the BWT. The output can be larger (the final RLE stage expands up to 259 bytes for every
/// 5); it grows as it is produced, and a block whose output would pass `max_output` fails with
/// [`Bzip2BlockError::OutputLimit`] as soon as it does.
pub fn decode_block_at(data: &[u8], bit: u64, level: u8, max_output: u64) -> Result<Block, Bzip2BlockError> {
    decode_block(data, bit, level, max_output, u64::MAX, false, &mut 0)
}

/// [`decode_block_at`], failing with [`Bzip2BlockError::WorkLimit`] once its BWT entries plus output bytes pass
/// `max_work`; `used` gets the work spent (those, plus the bits read), whatever the outcome. With `near_end`, a block
/// that fails as corrupt or on its CRC within [`TRUNCATION_SLACK`] bits of the end of the data is
/// [`Bzip2BlockError::Truncated`] (for the scanner, which retries it when more data arrives).
#[allow(clippy::too_many_arguments)]
fn decode_block(
    data: &[u8],
    bit: u64,
    level: u8,
    max_output: u64,
    max_work: u64,
    near_end: bool,
    used: &mut u64,
) -> Result<Block, Bzip2BlockError> {
    *used = 0;
    let mut r = Bits::at(data, bit)?;
    let mut work = 0;
    let result = decode_block_from(&mut r, bit, level, max_output, max_work, &mut work);
    *used = work.saturating_add(r.pos().saturating_sub(bit));
    match result {
        // Bits past the end read as zeros, and a Huffman code may look 20 bits ahead: a block that fails that near
        // the end may only be cut short, so more data must be able to retry it.
        Err(Bzip2BlockError::Corrupt(_) | Bzip2BlockError::Crc { .. })
            if near_end && r.pos().saturating_add(TRUNCATION_SLACK) > data.len() as u64 * 8 =>
        {
            Err(Bzip2BlockError::Truncated)
        }
        other => other,
    }
}

/// How near the end of the data a block's failure counts as the data being cut short: more than a Huffman code's
/// look-ahead.
const TRUNCATION_SLACK: u64 = 32;

/// [`decode_block`] with its reader at `bit`; `used` gets the BWT entries plus output bytes.
fn decode_block_from(
    r: &mut Bits<'_>,
    bit: u64,
    level: u8,
    max_output: u64,
    max_work: u64,
    used: &mut u64,
) -> Result<Block, Bzip2BlockError> {
    let max_len = max_block_len(level)?;
    let magic = r.magic();
    let stored = r.read(32);
    let randomised = r.read(1);
    r.check()?;
    if magic != BLOCK_MAGIC {
        return Err(Bzip2BlockError::NotMagic);
    }
    if randomised != 0 {
        return Err(Bzip2BlockError::Randomised);
    }
    let orig = r.read(24) as usize;

    // the byte values in use, as 16 ranges of 16
    let mut seq = [0u8; 256];
    let mut in_use = 0usize;
    let ranges = r.read(16);
    for i in 0..16 {
        if ranges & (0x8000 >> i) != 0 {
            let bits = r.read(16);
            for j in 0..16 {
                if bits & (0x8000 >> j) != 0 {
                    seq[in_use] = (i * 16 + j) as u8;
                    in_use += 1;
                }
            }
        }
    }
    r.check()?;
    if in_use == 0 {
        return Err(Bzip2BlockError::Corrupt("no byte values in use"));
    }
    let alpha = in_use + 2;

    let groups = r.read(3) as usize;
    if !(2..=6).contains(&groups) {
        return Err(Bzip2BlockError::Corrupt("Huffman table count outside 2..=6"));
    }
    let selector_count = r.read(15) as usize;
    if selector_count == 0 {
        return Err(Bzip2BlockError::Corrupt("no selectors"));
    }
    // Every symbol but the end of block yields at least one byte, and selectors cover 50 symbols each, so no more
    // than this many can be used. Some encoders write more; those are read and dropped (the count field is 15 bits,
    // so that work is bounded too).
    let max_selectors = (max_len + 1).div_ceil(GROUP_SIZE) + 1;
    let mut selectors = Vec::new();
    selectors.try_reserve_exact(selector_count.min(max_selectors)).map_err(|_| Bzip2BlockError::Allocation)?;
    let mut order = [0u8, 1, 2, 3, 4, 5];
    for _ in 0..selector_count {
        let mut j = 0usize;
        while r.read(1) == 1 {
            j += 1;
            if j >= groups {
                return Err(Bzip2BlockError::Corrupt("selector past the table count"));
            }
        }
        let v = order[j];
        order.copy_within(0..j, 1);
        order[0] = v;
        if selectors.len() < max_selectors {
            selectors.push(v);
        }
    }
    r.check()?;

    let mut tables = Vec::with_capacity(groups);
    for _ in 0..groups {
        let mut lens = [0u8; MAX_ALPHA];
        let mut len = r.read(5);
        for slot in lens.iter_mut().take(alpha) {
            let mut steps = 0;
            loop {
                if !(1..=MAX_CODE_LEN).contains(&len) {
                    return Err(Bzip2BlockError::Corrupt("Huffman code length outside 1..=20"));
                }
                if r.read(1) == 0 {
                    break;
                }
                steps += 1;
                if steps > MAX_LEN_STEPS {
                    return Err(Bzip2BlockError::Corrupt("Huffman code length deltas"));
                }
                if r.read(1) == 0 {
                    len += 1;
                } else {
                    len -= 1;
                }
            }
            *slot = len as u8;
        }
        r.check()?;
        tables.push(Table::new(&lens[..alpha])?);
    }

    // Huffman, run lengths (RUNA/RUNB) and move-to-front, into the BWT's last column
    let mut links: Vec<u32> = Vec::new();
    links.try_reserve_exact(max_len).map_err(|_| Bzip2BlockError::Allocation)?;
    let mut counts = [0u32; 256];
    let decoded = decode_symbols(r, &tables, &selectors, &seq[..in_use], max_len, max_work, &mut links, &mut counts);
    *used = links.len() as u64;
    match decoded {
        Err(Bzip2BlockError::WorkLimit { .. }) => return Err(Bzip2BlockError::WorkLimit { next_bit: bit }),
        other => other?,
    }
    let end_bit = r.pos();
    let n = links.len();
    if orig >= n {
        return Err(Bzip2BlockError::Corrupt("BWT origin outside the block"));
    }

    // Inverse BWT through the last-to-first mapping (Burrows and Wheeler, 1994): the k-th occurrence of a byte in the
    // last column is the k-th occurrence of that byte in the sorted first column. links[i] keeps the last column's
    // byte in its low 8 bits; the high bits get the row that follows row i in the original order.
    let mut start = [0u32; 256];
    let mut sum = 0u32;
    for (s, &c) in start.iter_mut().zip(&counts) {
        *s = sum;
        sum += c;
    }
    for i in 0..n {
        let b = (links[i] & 0xff) as usize;
        let at = start[b] as usize;
        links[at] |= (i as u32) << 8;
        start[b] += 1;
    }

    // Walk the rows, undoing the first RLE stage (4 equal bytes, then a count of more). Output past the caller's room
    // is not stored, but its CRC is still taken, so a false candidate that would pass the room is told from a real
    // block that does; all of it counts as work.
    let work_room = max_work.saturating_sub(n as u64);
    let mut sink = Sink::new(n, max_output)?;
    let mut pos = (links[orig] >> 8) as usize;
    let mut last = u16::MAX;
    let mut same = 0u32;
    for _ in 0..n {
        let e = links[pos];
        pos = (e >> 8) as usize;
        let b = e as u8;
        if same == 4 {
            sink.run(last as u8, usize::from(b))?;
            same = 0;
        } else {
            if u16::from(b) == last {
                same += 1;
            } else {
                last = u16::from(b);
                same = 1;
            }
            sink.byte(b);
        }
        if sink.produced() > work_room {
            *used = (n as u64).saturating_add(sink.produced());
            return Err(Bzip2BlockError::WorkLimit { next_bit: bit });
        }
    }
    *used = (n as u64).saturating_add(sink.produced());

    match sink.past {
        Some(state) => {
            let computed = !state;
            if computed == stored {
                Err(Bzip2BlockError::OutputLimit { limit: max_output })
            } else {
                Err(Bzip2BlockError::Crc { stored, computed })
            }
        }
        None => {
            let computed = crc(&sink.out);
            if computed != stored {
                return Err(Bzip2BlockError::Crc { stored, computed });
            }
            Ok(Block { data: sink.out, crc: stored, start_bit: bit, end_bit })
        }
    }
}

/// A block's output: stored up to the room the caller left, then only folded into a running CRC.
struct Sink {
    out: Vec<u8>,
    room: usize,
    /// Once past the room: the CRC state over everything produced.
    past: Option<u32>,
    /// Bytes produced past the room.
    extra: u64,
}

impl Sink {
    fn new(n: usize, max_output: u64) -> Result<Self, Bzip2BlockError> {
        let room = usize::try_from(max_output).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        out.try_reserve(n.min(room)).map_err(|_| Bzip2BlockError::Allocation)?;
        Ok(Self { out, room, past: None, extra: 0 })
    }

    fn produced(&self) -> u64 {
        (self.out.len() as u64).saturating_add(self.extra)
    }

    /// The CRC state over everything so far, switching to it if need be.
    fn state(&mut self) -> &mut u32 {
        let out = &self.out;
        self.past.get_or_insert_with(|| crc_update(u32::MAX, out))
    }

    #[inline]
    fn byte(&mut self, b: u8) {
        if self.past.is_none() && self.out.len() < self.room {
            self.out.push(b);
        } else {
            let state = self.state();
            *state = crc_update(*state, &[b]);
            self.extra += 1;
        }
    }

    fn run(&mut self, b: u8, count: usize) -> Result<(), Bzip2BlockError> {
        let fit = if self.past.is_none() { count.min(self.room - self.out.len()) } else { 0 };
        self.out.try_reserve(fit).map_err(|_| Bzip2BlockError::Allocation)?;
        self.out.resize(self.out.len() + fit, b);
        let rest = count - fit;
        if rest > 0 {
            let state = self.state();
            *state = crc_update(*state, &[b; 255][..rest]);
            self.extra += rest as u64;
        }
        Ok(())
    }
}

/// A whole stream, decoded by [`decode_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedStream {
    /// The stream's output.
    pub data: Vec<u8>,
    /// The end marker (its CRC matched the blocks').
    pub end: StreamEnd,
    /// The number of blocks.
    pub blocks: u64,
}

/// Decodes one whole stream that starts `data`: the header, every block in turn (each where the last ended), and the
/// end marker, whose CRC must match the blocks'. At most `max_output` bytes are produced.
pub fn decode_stream(data: &[u8], max_output: u64) -> Result<DecodedStream, Bzip2BlockError> {
    let level = stream_level(data)?;
    let mut out = Vec::new();
    let mut crc = StreamCrc::new();
    let mut bit = FIRST_BLOCK_BIT;
    loop {
        match marker_at(data, bit)? {
            MarkerKind::End => {
                let end = read_end_at(data, bit)?;
                if !crc.matches(end.stream_crc) {
                    return Err(Bzip2BlockError::Crc { stored: end.stream_crc, computed: crc.value() });
                }
                return Ok(DecodedStream { data: out, end, blocks: crc.blocks() });
            }
            MarkerKind::Block => {
                let block = decode_block_at(data, bit, level, max_output - out.len() as u64)?;
                append(&mut out, &block.data, max_output)?;
                crc.push(block.crc);
                bit = block.end_bit;
            }
        }
    }
}

/// Where a block in [`Resumed`] sits, in the input and in the output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockSpan {
    /// The bit at which the block's magic starts.
    pub start_bit: u64,
    /// The bit just past the block.
    pub end_bit: u64,
    /// The block's CRC.
    pub crc: u32,
    /// Where the block's output starts in [`Resumed::data`].
    pub output_offset: u64,
    /// The block's output length.
    pub output_len: u64,
}

/// What [`Bzip2Scanner::resume`] decoded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resumed {
    /// The output of every block decoded, in order.
    pub data: Vec<u8>,
    /// The blocks decoded, in order: the first found by the scan, each later one where the last ended.
    pub blocks: Vec<BlockSpan>,
    /// The CRCs of [`Resumed::blocks`], folded.
    pub crc: StreamCrc,
    /// The end marker, when decoding reached it.
    pub end: Option<StreamEnd>,
    /// Why decoding stopped before an end marker: a later block that did not decode, the data running out, or a
    /// bound.
    pub stopped: Option<Bzip2BlockError>,
    /// The bit where decoding stopped: just past the last block decoded (where the block that stopped it starts), or
    /// past the end marker.
    pub next_bit: u64,
    /// Where the next call goes on from. Past a block that was decoded and failed (it starts at `next_bit`, and is
    /// not decoded again); at `next_bit` when decoding stopped for want of data, room or entries (so more retries
    /// it); past the end marker when decoding reached it.
    pub rescan_bit: u64,
    /// Whether the first block decoded is the stream's first (it starts at [`FIRST_BLOCK_BIT`] after a valid header
    /// at the start of the stream), so the end marker's CRC can be checked.
    pub from_stream_start: bool,
}

impl Resumed {
    /// Whether the end marker's CRC matches the decoded blocks: `None` when that can't be told (decoding did not start
    /// at the stream's first block, or did not reach the end marker).
    pub fn stream_crc_verified(&self) -> Option<bool> {
        match self.end {
            Some(end) if self.from_stream_start => Some(self.crc.matches(end.stream_crc)),
            _ => None,
        }
    }
}

/// Restarts decoding at the first intact block at or after `from_bit`, with a scanner of its own: see
/// [`Bzip2Scanner::resume`]. A single-call convenience; a repair loop over one member uses one [`Bzip2Scanner`],
/// whose budget lasts across calls.
pub fn resume(data: &[u8], from_bit: u64, options: &ScanOptions) -> Result<Resumed, Bzip2BlockError> {
    Bzip2Scanner::new(data, *options).resume(from_bit)
}

/// [`Bzip2Scanner::resume`], with `room` output bytes and `entries` entries left, and the scan's candidates and work
/// spent from `budget`.
fn resume_in(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    room: u64,
    entries: &mut u64,
    budget: &mut Budget,
) -> Result<Resumed, Bzip2BlockError> {
    if *entries == 0 {
        return Err(Bzip2BlockError::EntryLimit { limit: options.max_entries });
    }
    let first = match scan(data, from_bit, options, room, budget)? {
        Found::Block(block) => block,
        Found::End(end) => {
            return Ok(Resumed {
                data: Vec::new(),
                blocks: Vec::new(),
                crc: StreamCrc::new(),
                end: Some(end),
                stopped: None,
                next_bit: end.end_bit,
                rescan_bit: end.end_bit,
                from_stream_start: at_stream_start(data, end.start_bit),
            });
        }
    };
    let mut resumed = Resumed {
        data: Vec::new(),
        blocks: Vec::new(),
        crc: StreamCrc::new(),
        end: None,
        stopped: None,
        next_bit: first.start_bit,
        rescan_bit: first.start_bit,
        from_stream_start: at_stream_start(data, first.start_bit),
    };
    let stop = |resumed: &mut Resumed, e: Bzip2BlockError, past: bool| {
        resumed.stopped = Some(e);
        resumed.rescan_bit = if past { resumed.next_bit + 1 } else { resumed.next_bit };
    };
    let mut block = first;
    loop {
        let offset = resumed.data.len() as u64;
        if append(&mut resumed.data, &block.data, room).is_err() {
            stop(&mut resumed, Bzip2BlockError::OutputLimit { limit: options.max_output }, false);
            return Ok(resumed);
        }
        *entries -= 1;
        resumed.blocks.push(BlockSpan {
            start_bit: block.start_bit,
            end_bit: block.end_bit,
            crc: block.crc,
            output_offset: offset,
            output_len: block.data.len() as u64,
        });
        resumed.crc.push(block.crc);
        resumed.next_bit = block.end_bit;
        resumed.rescan_bit = block.end_bit;
        let bit = block.end_bit;
        let left = room - resumed.data.len() as u64;
        let mut used = 0;
        let next = match marker_at(data, bit) {
            Ok(MarkerKind::End) => read_end_at(data, bit).map(Found::End),
            // no room for its entry: the next call decodes it, so it is decoded once
            Ok(MarkerKind::Block) if *entries == 0 => {
                stop(&mut resumed, Bzip2BlockError::EntryLimit { limit: options.max_entries }, false);
                return Ok(resumed);
            }
            Ok(MarkerKind::Block) => {
                budget.refund(bit, data.len());
                decode_block(data, bit, SCAN_LEVEL, left, MAX_BLOCK_WORK, true, &mut used).map(Found::Block)
            }
            Err(e) => Err(e),
        };
        match next {
            Ok(Found::Block(b)) => {
                budget.accept(used);
                block = b;
            }
            Ok(Found::End(end)) => {
                resumed.next_bit = end.end_bit;
                resumed.rescan_bit = end.end_bit;
                resumed.end = Some(end);
                return Ok(resumed);
            }
            Err(e) => {
                match e {
                    Bzip2BlockError::OutputLimit { .. } => {
                        stop(&mut resumed, Bzip2BlockError::OutputLimit { limit: options.max_output }, false);
                    }
                    Bzip2BlockError::Allocation => stop(&mut resumed, e, false),
                    // more data retries it, and refunds this charge
                    Bzip2BlockError::Truncated => {
                        let charged = if used > 0 { budget.reject_truncated(bit, used, data.len()) } else { Ok(()) };
                        stop(&mut resumed, charged.err().unwrap_or(e), false);
                    }
                    // decoded and failed (or no magic there): charged once, and the next call goes on past it; a
                    // charge that spends the budget is what is reported
                    _ => {
                        let charged = budget.reject(used, bit + 1);
                        stop(&mut resumed, charged.err().unwrap_or(e), true);
                    }
                }
                return Ok(resumed);
            }
        }
    }
}

/// Huffman, run lengths (RUNA/RUNB) and move-to-front: the block's symbols into the BWT's last column (`links`, one
/// byte per entry) and its byte counts. Stops at the end-of-block symbol.
#[allow(clippy::too_many_arguments)]
fn decode_symbols(
    r: &mut Bits<'_>,
    tables: &[Table],
    selectors: &[u8],
    seq: &[u8],
    max_len: usize,
    max_work: u64,
    links: &mut Vec<u32>,
    counts: &mut [u32; 256],
) -> Result<(), Bzip2BlockError> {
    let mut mtf: [u8; 256] = std::array::from_fn(|i| i as u8);
    let eob = (seq.len() + 1) as u16;
    let cap = max_len.min(usize::try_from(max_work).unwrap_or(usize::MAX));
    let mut next_selector = 0usize;
    let mut left = 0usize;
    let mut table = &tables[0];
    let mut run = 0usize;
    let mut weight = 1usize;
    loop {
        if left == 0 {
            let Some(&s) = selectors.get(next_selector) else {
                return Err(Bzip2BlockError::Corrupt("data runs past the selectors"));
            };
            r.check()?;
            table = &tables[usize::from(s)];
            next_selector += 1;
            left = GROUP_SIZE;
        }
        left -= 1;
        let sym = table.decode(r)?;
        if sym <= 1 {
            run += (usize::from(sym) + 1) * weight;
            weight <<= 1;
            if run > max_len {
                return Err(Bzip2BlockError::Corrupt("run passes the block size"));
            }
            continue;
        }
        if run > 0 {
            if links.len() + run > cap {
                return Err(past(links.len() + run, max_len));
            }
            let b = seq[usize::from(mtf[0])];
            counts[usize::from(b)] += run as u32;
            links.resize(links.len() + run, u32::from(b));
            run = 0;
            weight = 1;
        }
        if sym == eob {
            return r.check();
        }
        let idx = usize::from(sym - 1);
        let v = mtf[idx];
        mtf.copy_within(0..idx, 1);
        mtf[0] = v;
        if links.len() >= cap {
            return Err(past(links.len() + 1, max_len));
        }
        let b = seq[usize::from(v)];
        counts[usize::from(b)] += 1;
        links.push(u32::from(b));
    }
}

/// The error for a block that grows to `len` entries past what is allowed: its size, else the work budget.
fn past(len: usize, max_len: usize) -> Bzip2BlockError {
    if len > max_len {
        Bzip2BlockError::Corrupt("block passes its size")
    } else {
        Bzip2BlockError::WorkLimit { next_bit: 0 }
    }
}

/// Which magic starts exactly at `bit`.
fn marker_at(data: &[u8], bit: u64) -> Result<MarkerKind, Bzip2BlockError> {
    let mut r = Bits::at(data, bit)?;
    let magic = r.magic();
    r.check()?;
    match magic {
        BLOCK_MAGIC => Ok(MarkerKind::Block),
        END_MAGIC => Ok(MarkerKind::End),
        _ => Err(Bzip2BlockError::NotMagic),
    }
}

fn append(out: &mut Vec<u8>, data: &[u8], max_output: u64) -> Result<(), Bzip2BlockError> {
    if (out.len() as u64).saturating_add(data.len() as u64) > max_output {
        return Err(Bzip2BlockError::OutputLimit { limit: max_output });
    }
    out.try_reserve(data.len()).map_err(|_| Bzip2BlockError::Allocation)?;
    out.extend_from_slice(data);
    Ok(())
}

/// A big-endian bit reader over a slice. Past the end it reads zeros; [`Bits::check`] tells whether it went there.
struct Bits<'a> {
    data: &'a [u8],
    /// The next byte to load (may pass the end, which loads zeros).
    next: usize,
    /// The unread bits, left-aligned; bits below `have` are either zero or the true next bits.
    buf: u64,
    have: u32,
}

impl<'a> Bits<'a> {
    fn at(data: &'a [u8], bit: u64) -> Result<Self, Bzip2BlockError> {
        let byte = usize::try_from(bit / 8).map_err(|_| Bzip2BlockError::Truncated)?;
        if byte >= data.len() {
            return Err(Bzip2BlockError::Truncated);
        }
        let mut r = Self { data, next: byte, buf: 0, have: 0 };
        r.refill();
        r.consume((bit % 8) as u32);
        Ok(r)
    }

    #[inline]
    fn refill(&mut self) {
        if let Some(word) = self.data.get(self.next..self.next + 8) {
            let word = u64::from_be_bytes(word.try_into().expect("eight bytes"));
            self.buf |= word >> self.have;
            let bytes = (63 - self.have) / 8;
            self.next += bytes as usize;
            self.have += bytes * 8;
        } else {
            while self.have <= 56 {
                let byte = self.data.get(self.next).copied().unwrap_or(0);
                self.buf |= u64::from(byte) << (56 - self.have);
                self.next += 1;
                self.have += 8;
            }
        }
    }

    #[inline]
    fn consume(&mut self, n: u32) {
        self.buf <<= n;
        self.have -= n;
    }

    /// The next `n` (1..=32) bits.
    #[inline]
    fn read(&mut self, n: u32) -> u32 {
        if self.have < n {
            self.refill();
        }
        let v = (self.buf >> (64 - n)) as u32;
        self.consume(n);
        v
    }

    /// The next 48 bits.
    fn magic(&mut self) -> u64 {
        let high = u64::from(self.read(24));
        high << 24 | u64::from(self.read(24))
    }

    /// The bit position of the next unread bit.
    fn pos(&self) -> u64 {
        self.next as u64 * 8 - u64::from(self.have)
    }

    /// Fails when reading has gone past the end of the data.
    fn check(&self) -> Result<(), Bzip2BlockError> {
        if self.pos() > self.data.len() as u64 * 8 { Err(Bzip2BlockError::Truncated) } else { Ok(()) }
    }
}

/// One Huffman table: canonical codes (shorter first, then by symbol), decoded by a lookup on the first `LUT_BITS`
/// bits and, for longer codes, by comparing left-aligned limits.
struct Table {
    /// `symbol << 5 | length` for codes of at most `LUT_BITS`, else 0.
    lut: Vec<u16>,
    /// For each length, the left-aligned (to 20 bits) end of the codes of that length or shorter.
    limit: [u32; MAX_CODE_LEN as usize + 1],
    /// For each length, its first code value.
    first: [u32; MAX_CODE_LEN as usize + 1],
    /// For each length, where its symbols start in `perm`.
    start: [u32; MAX_CODE_LEN as usize + 1],
    perm: [u16; MAX_ALPHA],
    max_len: u32,
}

impl Table {
    fn new(lens: &[u8]) -> Result<Self, Bzip2BlockError> {
        let mut count = [0u32; MAX_CODE_LEN as usize + 1];
        for &l in lens {
            count[usize::from(l)] += 1;
        }
        let mut t = Table {
            lut: vec![0; 1 << LUT_BITS],
            limit: [0; MAX_CODE_LEN as usize + 1],
            first: [0; MAX_CODE_LEN as usize + 1],
            start: [0; MAX_CODE_LEN as usize + 1],
            perm: [0; MAX_ALPHA],
            max_len: 0,
        };
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=MAX_CODE_LEN as usize {
            t.first[len] = code;
            t.start[len] = index;
            if code + count[len] > 1 << len {
                return Err(Bzip2BlockError::Corrupt("Huffman code lengths oversubscribed"));
            }
            code += count[len];
            index += count[len];
            t.limit[len] = code << (MAX_CODE_LEN as usize - len);
            if count[len] > 0 {
                t.max_len = len as u32;
            }
            code <<= 1;
        }
        let mut next = t.first;
        let mut slot = t.start;
        for (sym, &l) in lens.iter().enumerate() {
            let l = usize::from(l);
            t.perm[slot[l] as usize] = sym as u16;
            slot[l] += 1;
            let c = next[l];
            next[l] += 1;
            if l as u32 <= LUT_BITS {
                let shift = LUT_BITS - l as u32;
                let base = (c << shift) as usize;
                t.lut[base..base + (1 << shift)].fill((sym as u16) << 5 | l as u16);
            }
        }
        Ok(t)
    }

    #[inline]
    fn decode(&self, r: &mut Bits<'_>) -> Result<u16, Bzip2BlockError> {
        if r.have < MAX_CODE_LEN {
            r.refill();
        }
        let code = (r.buf >> (64 - MAX_CODE_LEN)) as u32;
        let e = self.lut[(code >> (MAX_CODE_LEN - LUT_BITS)) as usize];
        if e != 0 {
            r.consume(u32::from(e & 31));
            return Ok(e >> 5);
        }
        for len in LUT_BITS as usize + 1..=self.max_len as usize {
            if code < self.limit[len] {
                let v = code >> (MAX_CODE_LEN as usize - len);
                let idx = (v - self.first[len] + self.start[len]) as usize;
                r.consume(len as u32);
                return Ok(self.perm[idx]);
            }
        }
        Err(Bzip2BlockError::Corrupt("invalid Huffman code"))
    }
}

/// BZip2's CRC-32: polynomial 0x04C11DB7 fed most significant bit first, starting at all ones and inverted at the end.
pub fn crc(data: &[u8]) -> u32 {
    !crc_update(u32::MAX, data)
}

/// The CRC state `c` (not inverted) after `data`.
fn crc_update(mut c: u32, data: &[u8]) -> u32 {
    let t = &CRC_TABLES;
    let (chunks, rest) = data.as_chunks::<8>();
    for b in chunks {
        let a = c ^ u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let d = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        c = t[7][(a >> 24) as usize]
            ^ t[6][(a >> 16 & 0xff) as usize]
            ^ t[5][(a >> 8 & 0xff) as usize]
            ^ t[4][(a & 0xff) as usize]
            ^ t[3][(d >> 24) as usize]
            ^ t[2][(d >> 16 & 0xff) as usize]
            ^ t[1][(d >> 8 & 0xff) as usize]
            ^ t[0][(d & 0xff) as usize];
    }
    for &b in rest {
        c = c << 8 ^ t[0][((c >> 24) ^ u32::from(b)) as usize];
    }
    c
}

static CRC_TABLES: [[u32; 256]; 8] = crc_tables();

const fn crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 { c << 1 ^ 0x04C1_1DB7 } else { c << 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < 8 {
        let mut i = 0;
        while i < 256 {
            let p = t[s - 1][i];
            t[s][i] = p << 8 ^ t[0][(p >> 24) as usize];
            i += 1;
        }
        s += 1;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_of_check_string() {
        // CRC-32/BZIP2 check value
        assert_eq!(crc(b"123456789"), 0xFC89_1918);
        assert_eq!(crc(b""), 0);
    }

    #[test]
    fn stream_crc_fold() {
        let mut s = StreamCrc::new();
        s.push(0x8000_0001);
        s.push(1);
        assert_eq!(s.value(), 0x0000_0003 ^ 1);
        assert_eq!(s.blocks(), 2);
    }

    #[test]
    fn bit_reader_reads_across_refills() {
        let data: Vec<u8> = (0..40u8).collect();
        let mut r = Bits::at(&data, 3).unwrap();
        let mut bit = 3u64;
        while bit + 13 <= 40 * 8 {
            let want = (0..13).fold(0u32, |v, k| {
                let b = bit + k;
                v << 1 | u32::from(data[(b / 8) as usize] >> (7 - b % 8) & 1)
            });
            assert_eq!(r.read(13), want, "at bit {bit}");
            bit += 13;
            assert_eq!(r.pos(), bit);
        }
        assert!(r.check().is_ok());
        r.read(32);
        assert_eq!(r.check(), Err(Bzip2BlockError::Truncated));
    }
}
