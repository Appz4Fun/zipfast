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
    /// The scan rejected more candidates than [`ScanOptions::max_candidates`] allows. `next_bit` is just past the
    /// last one rejected: a new scan from there goes on where this one stopped.
    TooManyCandidates { tried: u32, next_bit: u64 },
    /// The work spent on rejected candidates reached [`ScanOptions::max_work`] while the candidate at `next_bit` was
    /// being decoded. A new scan from `next_bit` with a fresh budget of at least [`MAX_BLOCK_WORK`] decides that
    /// candidate; one from `next_bit + 1` skips it.
    WorkLimit { next_bit: u64 },
    /// The output would pass the room the caller left (`limit` bytes).
    OutputLimit { limit: u64 },
    /// Memory for the block could not be had.
    Allocation,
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
            Self::Allocation => f.write_str("BZip2 block allocation failed"),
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

/// How [`next_block`] scans.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanOptions {
    /// The stream's level (1..=9): blocks may hold at most `level * 100_000` bytes before the final RLE stage. Use 9
    /// when the stream header is lost. A scan that crosses a byte-aligned `BZh1`-`BZh9` header with a higher level
    /// (a later stream's) uses that level from there on; it never lowers it.
    pub level: u8,
    /// How many false candidates (magics whose block does not decode or fails its CRC) the scan rejects before giving
    /// up with [`Bzip2BlockError::TooManyCandidates`]. Real damage almost never yields one; this bounds the work
    /// crafted data can cause.
    pub max_candidates: u32,
    /// How much work the candidates a scan rejects may cost in all, before it gives up with
    /// [`Bzip2BlockError::WorkLimit`]. A rejected candidate costs one unit per bit it read, per BWT entry and per
    /// output byte, plus [`CANDIDATE_COST`]. A block that is accepted is not charged (its cost is bounded by its
    /// output, which `max_output` bounds). Values below [`MAX_BLOCK_WORK`] count as [`MAX_BLOCK_WORK`], so a fresh
    /// budget always decides at least one candidate. [`crate::codec::bzip2_resume_with`] carries one budget, and one
    /// candidate count, across streams.
    pub max_work: u64,
    /// The most output one call produces: [`next_block`]'s block, or everything [`resume`] decodes. Output past it is
    /// never stored; a candidate that passes it still has its CRC taken over the rest (charged as work), and only one
    /// whose CRC matches stops the call with [`Bzip2BlockError::OutputLimit`]. One that fails is passed over as false.
    pub max_output: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self { level: 9, max_candidates: DEFAULT_MAX_CANDIDATES, max_work: DEFAULT_MAX_WORK, max_output: u64::MAX }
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

/// Scans from `from_bit` for the next intact block or end marker. Candidate blocks that do not decode, or fail their
/// CRC, are passed over; see [`ScanOptions`] for the bounds on how many and how much work they may cost.
///
/// When nothing is found, the error is [`Bzip2BlockError::Truncated`] if the last candidate ran off the end of
/// `data` (so more data may complete it), else [`Bzip2BlockError::NotFound`]. Every error that stops a scan early
/// ([`Bzip2BlockError::TooManyCandidates`], [`Bzip2BlockError::WorkLimit`]) says where it stopped.
///
/// This call has a budget of its own. A repair loop that scans again and again over one member must not use it: each
/// call would start a fresh budget, and crafted data could make the loop cost a full budget per call. Such a loop
/// uses [`next_block_with`] and one [`Budget`] for the whole member.
pub fn next_block(data: &[u8], from_bit: u64, options: &ScanOptions) -> Result<Found, Bzip2BlockError> {
    next_block_with(data, from_bit, options, &mut Budget::new(options))
}

/// [`next_block`], spending from a caller-owned `budget`. Keep one budget for every scan of a member: once it is
/// spent, every call returns [`Bzip2BlockError::WorkLimit`] or [`Bzip2BlockError::TooManyCandidates`] at once, at
/// `from_bit`, and the loop ends there.
pub fn next_block_with(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    budget: &mut Budget,
) -> Result<Found, Bzip2BlockError> {
    scan(data, from_bit, options, options.max_output, budget).map(|(found, _)| found)
}

/// What the scans over one member may still spend: work, and how many candidates may still be rejected. It is owned
/// by the caller so that it lasts across calls: [`next_block_with`], [`resume_with`] and
/// [`crate::codec::bzip2_resume_with`] spend from it, and a repair loop keeps one for the whole member.
///
/// Rejected candidates, and blocks that fail after a restart, are charged (see [`ScanOptions::max_work`]); blocks
/// that are accepted are not, since their output bounds them. Once spent, a budget stays spent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    work: u64,
    tried: u32,
}

impl Budget {
    /// A full budget: `options.max_work` (at least [`MAX_BLOCK_WORK`]) and no candidates rejected yet.
    pub fn new(options: &ScanOptions) -> Self {
        Self { work: options.max_work.max(MAX_BLOCK_WORK), tried: 0 }
    }

    /// The work left.
    pub fn remaining(&self) -> u64 {
        self.work
    }

    /// The candidates rejected so far (streams that yielded nothing included).
    pub fn tried(&self) -> u32 {
        self.tried
    }

    /// The error a spent budget gives, for a scan from `from_bit`.
    fn spent(&self, options: &ScanOptions, from_bit: u64) -> Option<Bzip2BlockError> {
        if self.tried > options.max_candidates {
            Some(Bzip2BlockError::TooManyCandidates { tried: self.tried, next_bit: from_bit })
        } else if self.work == 0 {
            Some(Bzip2BlockError::WorkLimit { next_bit: from_bit })
        } else {
            None
        }
    }

    /// Charges work that was spent on something rejected, without counting a candidate.
    fn charge(&mut self, cost: u64) {
        self.work = self.work.saturating_sub(cost.saturating_add(CANDIDATE_COST));
    }

    /// Counts one more rejected candidate (or stream that yielded nothing), ending at `next_bit`, and its cost.
    pub(crate) fn reject(&mut self, options: &ScanOptions, cost: u64, next_bit: u64) -> Result<(), Bzip2BlockError> {
        self.work = self.work.saturating_sub(cost.saturating_add(CANDIDATE_COST));
        self.tried = self.tried.saturating_add(1);
        if self.tried > options.max_candidates {
            return Err(Bzip2BlockError::TooManyCandidates { tried: self.tried, next_bit });
        }
        if self.work == 0 {
            return Err(Bzip2BlockError::WorkLimit { next_bit });
        }
        Ok(())
    }
}

/// [`next_block`], spending from `budget`, with `room` bytes of output; also gives the level the found block was
/// decoded with.
fn scan(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    room: u64,
    budget: &mut Budget,
) -> Result<(Found, u8), Bzip2BlockError> {
    let mut level = options.level;
    max_block_len(level)?;
    if let Some(e) = budget.spent(options, from_bit) {
        return Err(e);
    }
    let mut at = from_bit;
    let mut truncated = false;
    // headers are looked for from the one whose first block could be at `from_bit`
    let mut header = usize::try_from(from_bit.saturating_sub(FIRST_BLOCK_BIT) / 8).unwrap_or(usize::MAX);
    while let Some((kind, bit)) = find_marker(data, at) {
        while header < data.len() && header as u64 * 8 + FIRST_BLOCK_BIT <= bit {
            if let Ok(l) = stream_level(&data[header..]) {
                level = level.max(l);
            }
            header += 1;
        }
        let mut used = 48;
        let result = match kind {
            MarkerKind::Block => decode_block(data, bit, level, room, budget.work, &mut used).map(Found::Block),
            MarkerKind::End => read_end_at(data, bit).map(Found::End),
        };
        match result {
            Ok(found) => return Ok((found, level)),
            Err(e @ Bzip2BlockError::WorkLimit { .. }) => {
                // the candidate was cut off by the budget, which is now spent
                budget.work = 0;
                return Err(e);
            }
            Err(e @ Bzip2BlockError::OutputLimit { .. }) => return Err(e),
            Err(Bzip2BlockError::Allocation) => return Err(Bzip2BlockError::Allocation),
            Err(e) => {
                truncated = e == Bzip2BlockError::Truncated;
                budget.reject(options, used, bit + 1)?;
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
    decode_block(data, bit, level, max_output, u64::MAX, &mut 0)
}

/// [`decode_block_at`], failing with [`Bzip2BlockError::WorkLimit`] once its BWT entries plus output bytes pass
/// `max_work`; `used` gets the work spent (those, plus the bits read), whatever the outcome.
fn decode_block(
    data: &[u8],
    bit: u64,
    level: u8,
    max_output: u64,
    max_work: u64,
    used: &mut u64,
) -> Result<Block, Bzip2BlockError> {
    *used = 0;
    let mut r = Bits::at(data, bit)?;
    let mut work = 0;
    let result = decode_block_from(&mut r, bit, level, max_output, max_work, &mut work);
    *used = work.saturating_add(r.pos().saturating_sub(bit));
    result
}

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

/// What [`resume`] decoded.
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
    /// Why decoding stopped before an end marker: a later block that did not decode (the next scan can start at
    /// [`Resumed::next_bit`]), the data running out, or the output limit.
    pub stopped: Option<Bzip2BlockError>,
    /// The bit where decoding stopped: just past the last block decoded (or the end marker).
    pub next_bit: u64,
    /// Whether the first block decoded is the stream's first (it starts at [`FIRST_BLOCK_BIT`] after a valid header
    /// at the start of `data`), so the end marker's CRC can be checked.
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

/// Restarts decoding at the first intact block at or after `from_bit`, then decodes each following block where the
/// last ended, up to the end marker. A block after the first that does not decode stops decoding (see
/// [`Resumed::stopped`]); the caller may scan on from [`Resumed::next_bit`]. When the scan finds an end marker before
/// any intact block, the result has no blocks and [`Resumed::end`] set. Errors only when the scan finds neither (see
/// [`next_block`]). At most [`ScanOptions::max_output`] bytes are produced.
///
/// Each block decoded counts [`BLOCK_SPAN_COST`] bytes against `max_output` besides its output, for its
/// [`BlockSpan`]. Like [`next_block`], this call has a budget of its own; a repair loop uses [`resume_with`].
pub fn resume(data: &[u8], from_bit: u64, options: &ScanOptions) -> Result<Resumed, Bzip2BlockError> {
    resume_with(data, from_bit, options, &mut Budget::new(options))
}

/// [`resume`], spending from a caller-owned `budget` (see [`Budget`]). Blocks after the first that fail are charged to
/// it too.
pub fn resume_with(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    budget: &mut Budget,
) -> Result<Resumed, Bzip2BlockError> {
    let header = stream_level(data).is_ok().then_some(0);
    resume_in(data, from_bit, options, options.max_output, header, budget)
}

/// What each [`BlockSpan`] in a [`Resumed`] counts against the output room, besides the block's output.
pub const BLOCK_SPAN_COST: u64 = std::mem::size_of::<BlockSpan>() as u64 + 64;
/// What each [`Resumed`] entry [`crate::codec::bzip2_resume_with`] returns counts against the output room.
pub const RESUMED_COST: u64 = std::mem::size_of::<Resumed>() as u64 + 64;

impl Resumed {
    /// What this entry counts against the output room: its output, its spans, and the entry itself.
    pub(crate) fn cost(&self) -> u64 {
        (self.data.len() as u64)
            .saturating_add((self.blocks.len() as u64).saturating_mul(BLOCK_SPAN_COST))
            .saturating_add(RESUMED_COST)
    }
}

/// [`resume`], for a stream whose header (when known valid) starts at byte `header` of `data`, with `room` bytes of
/// output and the scan's candidates and work spent from `budget`.
pub(crate) fn resume_in(
    data: &[u8],
    from_bit: u64,
    options: &ScanOptions,
    room: u64,
    header: Option<u64>,
    budget: &mut Budget,
) -> Result<Resumed, Bzip2BlockError> {
    let first_bit = header.map(|byte| byte * 8 + FIRST_BLOCK_BIT);
    let (first, level) = match scan(data, from_bit, options, room.saturating_sub(BLOCK_SPAN_COST), budget)? {
        (Found::Block(block), level) => (block, level),
        (Found::End(end), _) => {
            return Ok(Resumed {
                data: Vec::new(),
                blocks: Vec::new(),
                crc: StreamCrc::new(),
                end: Some(end),
                stopped: None,
                next_bit: end.end_bit,
                from_stream_start: first_bit == Some(end.start_bit),
            });
        }
    };
    let from_stream_start = first_bit == Some(first.start_bit);
    let mut resumed = Resumed {
        data: Vec::new(),
        blocks: Vec::new(),
        crc: StreamCrc::new(),
        end: None,
        stopped: None,
        next_bit: first.start_bit,
        from_stream_start,
    };
    let mut block = first;
    // the output room, less what every span decoded so far counts
    let mut spans_cost = 0u64;
    loop {
        let offset = resumed.data.len() as u64;
        spans_cost = spans_cost.saturating_add(BLOCK_SPAN_COST);
        if let Err(e) = append(&mut resumed.data, &block.data, room.saturating_sub(spans_cost)) {
            resumed.stopped = Some(match e {
                Bzip2BlockError::OutputLimit { .. } => Bzip2BlockError::OutputLimit { limit: room },
                e => e,
            });
            return Ok(resumed);
        }
        resumed.blocks.push(BlockSpan {
            start_bit: block.start_bit,
            end_bit: block.end_bit,
            crc: block.crc,
            output_offset: offset,
            output_len: block.data.len() as u64,
        });
        resumed.crc.push(block.crc);
        resumed.next_bit = block.end_bit;
        let bit = block.end_bit;
        let left = room.saturating_sub(spans_cost + BLOCK_SPAN_COST).saturating_sub(resumed.data.len() as u64);
        let mut used = 0;
        let next = marker_at(data, bit).and_then(|kind| match kind {
            MarkerKind::End => read_end_at(data, bit).map(Found::End),
            // the work of a block that fails is charged like a rejected candidate's
            MarkerKind::Block => decode_block(data, bit, level, left, budget.work, &mut used).map(Found::Block),
        });
        match next {
            Ok(Found::Block(b)) => block = b,
            Ok(Found::End(end)) => {
                resumed.next_bit = end.end_bit;
                resumed.end = Some(end);
                return Ok(resumed);
            }
            Err(e) => {
                match e {
                    Bzip2BlockError::WorkLimit { .. } => budget.work = 0,
                    Bzip2BlockError::OutputLimit { .. } => {}
                    _ => budget.charge(used),
                }
                resumed.stopped = Some(e);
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
