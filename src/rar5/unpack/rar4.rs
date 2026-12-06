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

//! Bounded, serial RAR4 version-29 LZ core, continuing across the parts of a split member and the members of a
//! solid stream.
//! Original implementation from the SDD factual worksheet and independent vectors.
//! No external decoder implementation was copied or translated.

use super::{LenientCode, Sink};
use crate::extract::Cancellation;

mod filters;
mod legacy;
pub(crate) mod lifecycle;
pub(crate) mod ppm;
use lifecycle::Lifecycle;
pub(crate) use lifecycle::{CoreBinding, CoreFrame};

#[derive(Debug, PartialEq)]
pub(crate) enum Rar4FeedState {
    NeedInput,
    Complete,
}
#[derive(Debug, PartialEq)]
pub(crate) enum Rar4UnsupportedMode {
    VmFilter,
}
#[derive(Debug)]
pub(crate) enum Rar4DecodeError {
    Unsupported(Rar4UnsupportedMode),
    Malformed(&'static str),
    DecodedSize { expected: u64, actual: u64 },
    PackedSize { expected: u64, actual: u64 },
    InvalidDictionary { requested: u64 },
    WindowLimit { requested: u64, allowed: u64 },
    Allocation { requested: u64 },
    CounterOverflow,
    Canceled,
    Sink(crate::error::Error),
    State,
    Binding,
}

const CHUNK: usize = 65536;
const OUTPUT: usize = 32768;
/// The window UnRAR 7.30 decodes RAR 2.x and 5.0 in when the header's dictionary is smaller: how far back a match may
/// reach before it writes zeros ([`Rar4Decoder::zero_fill_history`]).
pub(crate) const ZERO_FILL_WINDOW: u64 = 256 << 10;
/// The reason a match reaching outside the history fails a member, also when it was zero-filled
/// ([`Rar4Decoder::zero_fill_history`]).
pub(crate) const ZERO_FILLED: &str = "match distance outside initialized history";
// Output not yet handed to the sink is read back from the window, which must not wrap onto it first.
const _: () = assert!(2 * OUTPUT <= 65536, "the smallest RAR4 window holds two output buffers");
/// Input [`Rar4Decoder::fast_tokens`] keeps in hand: the longest LZ token (a 15-bit code, 5 length bits, a 15-bit
/// distance code, 14 distance bits and a 15-bit low distance code) takes 64 bits, past any buffered in `Bits`.
const FAST_INPUT: usize = 16;
/// PPM input decoded only while this much is buffered, until the member's data is all in: one character never
/// reads more (a model of order 64 escapes at most 64 times, each normalizing at most 4 bytes).
const PPM_LOOKAHEAD: usize = 4096;
/// The most memory a PPM block can ask for, 256 MiB, plus the VM's filter memory.
const PPM_MEMORY_MAX: u64 = (256 << 20) + filters::VM_MEM as u64;

impl Rar4DecodeError {
    pub(crate) fn detailed(self, scope: crate::error::RarScope) -> crate::error::RarFault {
        use crate::error::{
            Error, IoOperation, RarFailure, RarFault, RarIntegrityReason, RarPasswordEvidence, RarResource,
            RarUnsupported,
        };
        let integrity = |reason| RarFailure::integrity(scope.clone(), reason, RarPasswordEvidence::NotEncrypted, false);
        let (failure, legacy) = match self {
            Self::Unsupported(mode) => {
                let label = match mode {
                    Rar4UnsupportedMode::VmFilter => "VM/filter payload",
                };
                // This optional legacy label is bounded (at most 17 bytes) and
                // allocated only in the consumer adaptation, never core decoding.
                let mut message = String::new();
                let legacy = if message.try_reserve_exact(label.len()).is_ok() {
                    message.push_str(label);
                    Error::Unsupported(message)
                } else {
                    Error::Io(std::io::ErrorKind::OutOfMemory.into())
                };
                (RarFailure::Unsupported(RarUnsupported::Rar4Feature(label)), legacy)
            }
            Self::State | Self::Binding => (
                RarFailure::Internal(crate::error::RarInternal::Invariant("RAR4 completion/source binding")),
                Error::Corrupt("RAR4 completion/source binding"),
            ),
            Self::Malformed(reason) => (integrity(RarIntegrityReason::Decoder(reason)), Error::Corrupt(reason)),
            Self::DecodedSize { expected, actual } => {
                (integrity(RarIntegrityReason::DecodedSize { expected, actual }), Error::Corrupt("RAR4 decoded size"))
            }
            Self::PackedSize { expected, actual } if actual < expected => {
                (integrity(RarIntegrityReason::TruncatedData), Error::Truncated)
            }
            Self::PackedSize { .. } => (
                integrity(RarIntegrityReason::Decoder("RAR4 packed extent exceeded")),
                Error::Corrupt("RAR4 packed extent exceeded"),
            ),
            Self::InvalidDictionary { requested } => {
                (integrity(RarIntegrityReason::InvalidDictionary { requested }), Error::Corrupt("RAR4 dictionary"))
            }
            Self::WindowLimit { requested, allowed } => (
                RarFailure::Limit {
                    resource: RarResource::DictionarySize,
                    requested: Some(requested),
                    allowed: Some(allowed),
                },
                Error::Corrupt("RAR4 dictionary limit"),
            ),
            Self::Allocation { requested } => (
                RarFailure::Limit {
                    resource: RarResource::DictionaryAllocation,
                    requested: Some(requested),
                    allowed: None,
                },
                Error::Corrupt("RAR4 dictionary allocation"),
            ),
            Self::CounterOverflow => (
                RarFailure::Limit { resource: RarResource::Counter, requested: None, allowed: Some(u64::MAX) },
                Error::Corrupt("RAR4 work counter overflow"),
            ),
            Self::Canceled => (RarFailure::Canceled, Error::Io(std::io::Error::from(std::io::ErrorKind::Interrupted))),
            Self::Sink(Error::Io(source)) => return RarFault::output(IoOperation::Write, None, None, source, true),
            Self::Sink(error) => return crate::batch::decoder_failure(error, scope, RarPasswordEvidence::NotEncrypted),
        };
        RarFault::new(failure, legacy)
    }
}

type DecodeResult<T> = Result<T, Rar4DecodeError>;

struct Work {
    operations: u64,
    cancel: Option<Cancellation>,
    #[cfg(test)]
    cancel_at: Option<u64>,
}
impl Work {
    fn check(&self) -> DecodeResult<()> {
        if self.cancel.as_ref().is_some_and(Cancellation::is_canceled) {
            Err(Rar4DecodeError::Canceled)
        } else {
            Ok(())
        }
    }
    fn tick(&mut self, amount: u64) -> DecodeResult<()> {
        let before = self.operations;
        self.operations = self.operations.checked_add(amount).ok_or(Rar4DecodeError::CounterOverflow)?;
        #[cfg(test)]
        if self.cancel_at.is_some_and(|at| self.operations >= at) {
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            self.cancel_at = None;
        }
        if self.operations / 256 != before / 256 {
            self.check()?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Bits {
    acc: u64,
    count: u8,
    #[cfg(test)]
    read_bytes: u64,
    #[cfg(test)]
    last_value: u32,
}
impl Bits {
    fn take(&mut self, n: u8, input: &mut &[u8]) -> Option<u32> {
        debug_assert!(n <= 18);
        while self.count < n {
            let (&byte, tail) = input.split_first()?;
            *input = tail;
            self.acc = (self.acc << 8) | u64::from(byte);
            self.count += 8;
            #[cfg(test)]
            {
                self.read_bytes += 1;
            }
        }
        self.count -= n;
        let value = (self.acc >> self.count) as u32;
        self.acc &= (1u64 << self.count) - 1;
        #[cfg(test)]
        {
            self.last_value = value;
        }
        Some(value)
    }
    /// The next 15 bits, MSB first, without taking them or any byte from `input`: `None` when fewer remain.
    #[inline(always)]
    fn peek15(&self, input: &[u8]) -> Option<u32> {
        let (mut acc, mut count) = (self.acc, self.count);
        let mut next = input.iter();
        while count < 15 {
            acc = (acc << 8) | u64::from(*next.next()?);
            count += 8;
        }
        Some((acc >> (count - 15)) as u32 & 0x7fff)
    }
    fn align(&mut self) {
        let discard = self.count % 8;
        self.count -= discard;
        self.acc &= (1u64 << self.count) - 1;
    }
}

/// How many bits [`Huff::quick`] looks at.
const QUICK_BITS: u32 = 10;

/// [`Rar4Decoder::fast_tokens`]' bit reader: the bits [`Bits`] holds, then the input, read eight bytes at a time
/// into a left-aligned register. Handing back ([`Window::store`]) returns every whole byte it read ahead and took
/// no bit of, so the input is consumed as [`Bits::take`] consumes it, a byte only when a bit of it is taken.
struct Window<'a> {
    /// the next bits from the top down; past `count`, either zero or the stream's next bits
    acc: u64,
    count: u32,
    input: &'a [u8],
    /// how many bytes of `input` are in `acc` (or were and are taken)
    next: usize,
    #[cfg(test)]
    read_bytes: u64,
}
impl<'a> Window<'a> {
    fn new(bits: &Bits, input: &'a [u8]) -> Self {
        let count = u32::from(bits.count);
        debug_assert!(count <= 56);
        Self {
            acc: if count == 0 { 0 } else { bits.acc << (64 - count) },
            count,
            input,
            next: 0,
            #[cfg(test)]
            read_bytes: bits.read_bytes,
        }
    }
    /// Input bytes not read into the register yet.
    #[inline(always)]
    fn left(&self) -> usize {
        self.input.len() - self.next
    }
    /// At least 57 bits in the register, unless the input runs out first (which the caller rules out).
    #[inline(always)]
    fn fill(&mut self) {
        if self.count > 56 {
            return;
        }
        if let Some(bytes) = self.input.get(self.next..self.next + 8) {
            // whole bytes up to 57 bits or more, and the start of the next byte (bits it reads again later)
            let ahead = u64::from_be_bytes(bytes.try_into().unwrap_or([0; 8]));
            self.acc |= ahead >> self.count;
            let whole = (63 - self.count) / 8;
            self.next += whole as usize;
            self.count += 8 * whole;
        } else {
            while self.count <= 56
                && let Some(&byte) = self.input.get(self.next)
            {
                self.acc |= u64::from(byte) << (56 - self.count);
                self.next += 1;
                self.count += 8;
            }
        }
    }
    #[inline(always)]
    fn peek15(&self) -> u32 {
        (self.acc >> 49) as u32
    }
    #[inline(always)]
    fn skip(&mut self, n: u8) {
        let n = u32::from(n).min(self.count);
        self.acc = self.acc.checked_shl(n).unwrap_or(0);
        self.count -= n;
    }
    /// The next `n` (at most 18) bits.
    #[inline(always)]
    fn get(&mut self, n: u8) -> u32 {
        let value = if n == 0 { 0 } else { (self.acc >> (64 - u32::from(n))) as u32 };
        self.skip(n);
        value
    }
    /// What [`Bits`] would hold after taking the same bits, and how many bytes of `input` it would have read.
    fn settled(&self) -> (u64, u8, usize) {
        let unread = (self.count as usize / 8).min(self.next);
        let count = self.count - 8 * unread as u32;
        let acc = if count == 0 { 0 } else { self.acc >> (64 - count) };
        (acc, count as u8, self.next - unread)
    }
    /// Hands the bits back to `bits` and consumes what was read of `input`.
    fn store(&self, bits: &mut Bits, input: &mut &[u8]) {
        let (acc, count, read) = self.settled();
        (bits.acc, bits.count) = (acc, count);
        #[cfg(test)]
        {
            bits.read_bytes = self.read_bytes + read as u64;
        }
        *input = &input[read..];
    }
    /// Under test: `bits` as [`Window::store`] would leave it, for observers that read the bit position.
    #[cfg(test)]
    fn store_copy(&self, bits: &mut Bits) {
        let (acc, count, read) = self.settled();
        (bits.acc, bits.count, bits.read_bytes) = (acc, count, self.read_bytes + read as u64);
    }
}

struct Huff {
    count: [u16; 16],
    first: [u32; 16],
    offset: [usize; 16],
    symbols: [u16; 299],
    used: usize,
    /// By the next [`QUICK_BITS`] bits: `symbol << 4 | length` of the code they start with when it is that short, else
    /// 0 (a longer code, or none)
    quick: [u16; 1 << QUICK_BITS],
    /// Set before [`Self::build`] for a member the archive cuts short ([`Rar4Decoder::set_lenient`]): the table is
    /// built whatever its code lengths, as UnRAR 7.30 builds it ([`LenientCode`]).
    lenient: bool,
    /// the code a lenient build made, which every code is read with
    loose: Option<Box<LenientCode>>,
}
impl Huff {
    fn empty() -> Self {
        Self {
            count: [0; 16],
            first: [0; 16],
            offset: [0; 16],
            symbols: [0; 299],
            used: 0,
            quick: [0; 1 << QUICK_BITS],
            lenient: false,
            loose: None,
        }
    }
    /// The symbol a code longer than [`QUICK_BITS`] at the start of `window` (the next 15 bits) stands for, and the
    /// code's length; `None` when no code starts it.
    #[inline]
    fn long(&self, window: u32) -> Option<(u16, u8)> {
        if let Some(code) = self.loose.as_deref() {
            let (symbol, length) = code.decode(window);
            return Some((symbol, length as u8));
        }
        for n in QUICK_BITS as usize + 1..16 {
            let prefix = window >> (15 - n);
            if let Some(relative) = prefix.checked_sub(self.first[n])
                && relative < u32::from(self.count[n])
            {
                return Some((self.symbols[self.offset[n] + relative as usize], n as u8));
            }
        }
        None
    }
    fn build(&mut self, lengths: &[u8], work: &mut Work) -> DecodeResult<()> {
        self.count = [0; 16];
        self.used = 0;
        for &length in lengths {
            work.tick(1)?;
            if length > 15 {
                return Err(Rar4DecodeError::Malformed("code length"));
            }
            if length != 0 {
                self.count[length as usize] += 1;
                self.used += 1;
            }
        }
        let mut offset = 0;
        let mut code = 0;
        for n in 1..16 {
            work.tick(1)?;
            code = (code + u32::from(self.count[n - 1])) << 1;
            if code + u32::from(self.count[n]) > 1 << n && !self.lenient {
                return Err(Rar4DecodeError::Malformed("oversubscribed Huffman table"));
            }
            self.first[n] = code;
            self.offset[n] = offset;
            offset += self.count[n] as usize;
        }
        let mut next = self.offset;
        for (symbol, &length) in lengths.iter().enumerate() {
            work.tick(1)?;
            if length != 0 {
                self.symbols[next[length as usize]] = symbol as u16;
                next[length as usize] += 1;
            }
        }
        if self.lenient {
            work.tick(1 << QUICK_BITS)?;
            self.make_lenient(lengths.len());
            return work.check();
        }
        self.loose = None;
        // Canonical codes of each length are consecutive and fit the code space (checked above), so a code of length
        // n <= QUICK_BITS owns the 2^(QUICK_BITS - n) entries its bits start.
        self.quick.fill(0);
        for n in 1..=QUICK_BITS as usize {
            let shift = QUICK_BITS as usize - n;
            for k in 0..usize::from(self.count[n]) {
                let code = self.first[n] as usize + k;
                let entry = (self.symbols[self.offset[n] + k] << 4) | n as u16;
                self.quick[code << shift..(code + 1) << shift].fill(entry);
            }
        }
        work.check()
    }
}

impl Huff {
    /// Reads this table as UnRAR 7.30 reads one whatever its code lengths ([`LenientCode`]), from the symbols
    /// [`Self::build`] sorted by length, of an alphabet of `alphabet` symbols.
    fn make_lenient(&mut self, alphabet: usize) {
        let mut lengths = [0u8; 299];
        for n in 1..16 {
            let from = self.offset[n];
            for &symbol in self.symbols.get(from..from + usize::from(self.count[n])).unwrap_or(&[]) {
                if let Some(length) = lengths.get_mut(usize::from(symbol)) {
                    *length = n as u8;
                }
            }
        }
        let alphabet = alphabet.min(lengths.len());
        let code = LenientCode::new(lengths[..alphabet].iter().copied(), alphabet);
        for (q, slot) in self.quick.iter_mut().enumerate() {
            let (symbol, length) = code.decode((q << (15 - QUICK_BITS)) as u32);
            *slot = if length <= QUICK_BITS { (symbol << 4) | length as u16 } else { 0 };
        }
        self.lenient = true;
        self.loose = Some(Box::new(code));
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Align,
    Mode,
    Retain,
    Bc {
        index: usize,
    },
    BcRun {
        index: usize,
    },
    BuildBc,
    Lengths {
        index: usize,
    },
    LengthRun {
        index: usize,
        kind: u16,
    },
    BuildTables,
    Token,
    End,
    EndHint,
    Length {
        index: usize,
        recent: Option<usize>,
    },
    LengthExtra {
        base: u64,
        bits: u8,
        recent: Option<usize>,
    },
    RecentLength {
        slot: usize,
    },
    Distance {
        length: u64,
    },
    DistanceBits {
        length: u64,
        index: usize,
    },
    Low {
        length: u64,
        base: u64,
    },
    Short {
        index: usize,
    },
    Copy {
        distance: u64,
        left: u64,
    },
    /// symbol 257: a filter record follows
    VmFirst,
    VmLength {
        first: u32,
        wide: bool,
    },
    VmCode {
        first: u32,
        left: usize,
    },
    /// a PPM block's header
    PpmInit,
    PpmChar,
    /// after the escape character
    PpmEscape,
    /// a filter record inside a PPM block
    PpmVmCode {
        first: u32,
        left: usize,
    },
    /// a RAR 1.5 or 2.0 engine's next code
    Legacy,
    Complete,
}

impl Phase {
    fn ppm(self) -> bool {
        matches!(self, Phase::PpmInit | Phase::PpmChar | Phase::PpmEscape | Phase::PpmVmCode { .. })
    }
}

pub(crate) struct Rar4Decoder {
    work: Work,
    dictionary: Vec<u8>,
    packed: u64,
    fed: u64,
    expected: u64,
    produced: u64,
    bits: Bits,
    phase: Phase,
    saved_phase: Phase,
    chain_base: u64,
    fetched: u64,
    binding: CoreBinding,
    lifecycle: Lifecycle,
    poisoned: bool,
    finished: bool,
    old: [u8; 404],
    lengths: [u8; 404],
    bc_lengths: [u8; 20],
    tables: [Huff; 5], // BC, LD, DD, LDD, RD
    prefix: u32,
    depth: usize,
    recent: [u64; 4], // zero explicitly means unavailable
    last_length: u64,
    low: u64,
    low_repeats: u8,
    /// Decoded bytes not handed to the sink yet: `filled` of them in the window from cursor `out_start` on
    out_start: u64,
    filled: usize,
    table_builds: u64,
    /// [`Self::set_strict_end`]: past a PPM member's output, decode on to its end-of-file marker
    strict_end: bool,
    /// Solid chaining: past a member's last byte, read its end-of-file marker for the next member's start.
    track_boundary: bool,
    /// Reading the end-of-file marker after the member's output is complete.
    in_tail: bool,
    /// Where the next solid member starts: at a token, or at new tables.
    boundary: Option<Phase>,
    /// the PPMd model, once a PPM block has started one; a solid stream keeps it
    ppm: Option<Box<ppm::Ppm>>,
    /// in PPM blocks, the byte that says what follows isn't a literal
    esc: u8,
    /// PPM input not decoded yet, and how much of it is
    ppm_in: Vec<u8>,
    ppm_pos: usize,
    /// input a PPM block left when LZ blocks follow: read before any more is fed
    carry: Vec<u8>,
    /// the member's data is all in: PPM decodes to its end
    finishing: bool,
    /// the filters defined, and blocks waiting for their bytes
    filters: filters::Filters,
    /// a filter record's bytes as they arrive
    vm_code: Vec<u8>,
    /// decoded bytes held from the first waiting block's start until it can be filtered
    hold: Vec<u8>,
    /// [`crate::extract::UnsupportedFilters::WriteUnfiltered`]: a block an unrecognised VM program filters is
    /// written as decoded, instead of failing the member
    write_unfiltered: bool,
    /// a block of this member was written unfiltered
    unfiltered: bool,
    /// [`crate::extract::UnverifiedOutput::Emit`] ([`Self::zero_fill_history`]): an LZ match reaching outside the
    /// history writes zeros, as UnRAR 7.30 decodes it, instead of failing
    zero_fill: bool,
    /// an LZ match of this member was zero-filled ([`Self::take_zero_filled`])
    zero_filled: bool,
    /// [`crate::extract::UnverifiedOutput::Emit`]: where the latest LZ tokens started, for [`Self::flush_decoded`]
    starts: Option<Box<TokenStarts>>,
    /// [`Self::cut_short`]: the bytes of real data fed, and how far before their end a token is left out
    data_end: Option<(u64, u64)>,
    /// [`Self::set_lenient`]
    lenient: bool,
    /// [`Self::cut_short`]: a PPM or RAR 1.5/2.0 code starting at or past this bit of the member's data is not decoded
    stop_at: Option<u64>,
    /// [`Self::cut_short`]: a match reaching before the history copies the zeros there, as UnRAR 7.30's window holds
    /// (seen as the zeros UnRAR writes at the end of a member cut short), instead of failing the member
    zero_window: bool,
    hold_start: u64,
    /// how many of the held bytes are plain output that was waiting when the first block's bytes began
    hold_plain: usize,
    /// the member's unpack version, and the RAR 1.5 or 2.0 engine that decodes it
    version: u8,
    /// memory beyond the window a PPM model and a held filter block may take
    memory_limit: u64,
    legacy: Option<Box<legacy::Engine>>,
    /// the bit within the next buffered byte where the legacy engine reads on
    legacy_bit: u32,
    #[cfg(test)]
    first_cross: Option<(u64, u64, u64)>,
    #[cfg(test)]
    trace: Option<tests::BoundaryTrace>,
    #[cfg(test)]
    successor_trace: Option<tests::successor::SuccessorTrace>,
}

impl Rar4Decoder {
    pub(crate) fn new(
        dictionary: u64,
        packed: u64,
        unpacked: u64,
        window_limit: u64,
        cancel: Cancellation,
    ) -> DecodeResult<Self> {
        Self::new_with_cancel(dictionary, packed, unpacked, window_limit, Some(cancel))
    }
    /// Cancels this decoder through `cancel` from now on (a decoder handed to another session's member).
    pub(crate) fn set_cancel(&mut self, cancel: Option<Cancellation>) {
        self.work.cancel = cancel;
    }
    pub(crate) fn new_with_cancel(
        dictionary: u64,
        packed: u64,
        unpacked: u64,
        window_limit: u64,
        cancel: Option<Cancellation>,
    ) -> DecodeResult<Self> {
        let mut work = Work {
            operations: 0,
            cancel,
            #[cfg(test)]
            cancel_at: tests::take_init_cancel(),
        };
        work.check()?;
        if !(65536..=4194304).contains(&dictionary) || !dictionary.is_power_of_two() {
            return Err(Rar4DecodeError::InvalidDictionary { requested: dictionary });
        }
        if dictionary > window_limit {
            return Err(Rar4DecodeError::WindowLimit { requested: dictionary, allowed: window_limit });
        }
        let mut history = Vec::new();
        work.check()?;
        history
            .try_reserve_exact(dictionary as usize)
            .map_err(|_| Rar4DecodeError::Allocation { requested: dictionary })?;
        let actual = history.capacity() as u64;
        if actual > window_limit.min(4194304) {
            return Err(Rar4DecodeError::WindowLimit { requested: actual, allowed: window_limit.min(4194304) });
        }
        while history.len() < dictionary as usize {
            work.check()?;
            let next = (history.len() + CHUNK).min(dictionary as usize);
            let work_bytes = next - history.len();
            history.resize(next, 0);
            work.tick(work_bytes as u64)?;
        }
        let binding =
            CoreBinding::new(CoreFrame { ordinal: 0, packed, unpacked, unpack_version: 29, method: 0x33, dictionary })?;
        let mut decoder = Self {
            work,
            dictionary: history,
            packed,
            fed: 0,
            expected: unpacked,
            produced: 0,
            bits: Bits::default(),
            phase: if unpacked == 0 { Phase::Complete } else { Phase::Align },
            saved_phase: Phase::Align,
            chain_base: 0,
            fetched: 0,
            binding,
            lifecycle: Lifecycle::Active,
            poisoned: false,
            finished: false,
            old: [0; 404],
            lengths: [0; 404],
            bc_lengths: [0; 20],
            tables: std::array::from_fn(|_| Huff::empty()),
            prefix: 0,
            depth: 0,
            recent: [0; 4],
            last_length: 0,
            low: 0,
            low_repeats: 0,
            out_start: 0,
            filled: 0,
            table_builds: 0,
            track_boundary: false,
            strict_end: false,
            in_tail: false,
            boundary: None,
            ppm: None,
            esc: 2,
            ppm_in: Vec::new(),
            ppm_pos: 0,
            carry: Vec::new(),
            finishing: false,
            filters: filters::Filters::default(),
            vm_code: Vec::new(),
            hold: Vec::new(),
            write_unfiltered: false,
            unfiltered: false,
            zero_fill: false,
            zero_filled: false,
            starts: None,
            data_end: None,
            lenient: false,
            stop_at: None,
            zero_window: false,
            hold_start: 0,
            hold_plain: 0,
            version: 29,
            memory_limit: PPM_MEMORY_MAX,
            legacy: None,
            legacy_bit: 0,
            #[cfg(test)]
            first_cross: None,
            #[cfg(test)]
            trace: None,
            #[cfg(test)]
            successor_trace: None,
        };
        decoder.work.tick(std::mem::size_of::<Self>() as u64)?;
        decoder.work.check()?;
        Ok(decoder)
    }
    pub(crate) fn feed(&mut self, bytes: &[u8], sink: &mut dyn Sink) -> DecodeResult<Rar4FeedState> {
        if self.poisoned || self.finished {
            return Err(Rar4DecodeError::Malformed("decoder is no longer usable"));
        }
        if self.lifecycle != Lifecycle::Active {
            return Err(Rar4DecodeError::State);
        }
        let result = (|| {
            self.work.check()?;
            self.fed = self.fed.checked_add(bytes.len() as u64).ok_or(Rar4DecodeError::CounterOverflow)?;
            if self.fed > self.packed {
                return Err(Rar4DecodeError::PackedSize { expected: self.packed, actual: self.fed });
            }
            self.pump(bytes, sink)?;
            self.work.check()?;
            Ok(if matches!(self.phase, Phase::Complete) { Rar4FeedState::Complete } else { Rar4FeedState::NeedInput })
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    /// Finishes a member and closes the decoder: no solid successor can follow.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn finish(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        if self.poisoned || self.finished {
            return Err(Rar4DecodeError::Malformed("decoder is no longer usable"));
        }
        self.finish_logical(sink)?;
        self.lifecycle = Lifecycle::Closed;
        self.finished = true;
        Ok(())
    }
    /// Decodes as far as `bytes` (after anything a PPM block left) allows.
    fn pump(&mut self, bytes: &[u8], sink: &mut dyn Sink) -> DecodeResult<()> {
        let mut input = bytes;
        loop {
            self.run(&mut input, sink)?;
            if self.carry.is_empty() || matches!(self.phase, Phase::Complete) {
                self.carry.clear();
                return Ok(());
            }
            // a PPM block ended: the LZ blocks after it read what it left, before anything fed later
            let carry = std::mem::take(&mut self.carry);
            let mut rest = carry.as_slice();
            self.run(&mut rest, sink)?;
            if !self.carry.is_empty() {
                continue;
            }
            if !rest.is_empty() && !matches!(self.phase, Phase::Complete) {
                return Err(Rar4DecodeError::State);
            }
            return Ok(());
        }
    }
    fn run(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<()> {
        loop {
            if let Some(starts) = self.starts.as_mut()
                && matches!(self.phase, Phase::Token)
            {
                // the bits fetched so far, less those still buffered: where this token's first bit is
                let at = self.fetched.saturating_mul(8).saturating_sub(u64::from(self.bits.count));
                starts.push(at, self.produced);
            }
            match self.step_counted(input, sink) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error) if self.in_tail && !self.strict_end && Self::tail_tolerates(&error) => self.end_tail(),
                Err(error) => return Err(error),
            }
        }
    }
    /// The member's data is all in: decodes what PPM held back for lookahead.
    pub(super) fn drain_input(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        self.finishing = true;
        if self.phase.ppm() || matches!(self.phase, Phase::Legacy) || !self.carry.is_empty() {
            self.pump(&[], sink)?;
        }
        Ok(())
    }
    fn step_counted(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<bool> {
        // Even a partly assembled field owns the bytes fetched into Bits.
        // Check the prospective cursor before any parser mutation.
        self.fetched
            .checked_add(input.len() as u64)
            .and_then(|n| n.checked_mul(8))
            .ok_or(Rar4DecodeError::CounterOverflow)?;
        let before = input.len();
        let result = self.step(input, sink);
        self.fetched =
            self.fetched.checked_add((before - input.len()) as u64).ok_or(Rar4DecodeError::CounterOverflow)?;
        result
    }
    fn flush(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        self.work.check()?;
        if self.filled != 0 {
            // the window is at least twice OUTPUT, so nothing has overwritten these bytes
            let start = (self.out_start & (self.dictionary.len() as u64 - 1)) as usize;
            let first = self.filled.min(self.dictionary.len() - start);
            sink.put(&self.dictionary[start..start + first]).map_err(Rar4DecodeError::Sink)?;
            if first < self.filled {
                sink.put(&self.dictionary[..self.filled - first]).map_err(Rar4DecodeError::Sink)?;
            }
            self.filled = 0;
        }
        self.work.check()
    }
    fn emit(&mut self, byte: u8, sink: &mut dyn Sink) -> DecodeResult<()> {
        let next = self.produced.checked_add(1).ok_or(Rar4DecodeError::CounterOverflow)?;
        if next > self.expected {
            return Err(Rar4DecodeError::DecodedSize { expected: self.expected, actual: next });
        }
        let cursor = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        cursor.checked_add(1).ok_or(Rar4DecodeError::CounterOverflow)?;
        let index = (cursor & (self.dictionary.len() as u64 - 1)) as usize;
        self.dictionary[index] = byte;
        self.produced = next;
        if let Some(block_end) = self.filters.pending.front().filter(|block| cursor >= block.start).map(|b| b.end()) {
            // held until the block can be filtered
            self.start_hold(cursor);
            self.hold.push(byte);
            if cursor + 1 >= block_end {
                self.run_filters(sink)?;
            }
            return Ok(());
        }
        if self.filled == 0 {
            self.out_start = cursor;
        }
        debug_assert_eq!(self.out_start + self.filled as u64, cursor);
        self.filled += 1;
        if self.filled >= OUTPUT {
            self.flush(sink)?;
        }
        Ok(())
    }
    /// The first byte of a waiting block's bytes is at `cursor`: with nothing held yet, holding starts there.
    #[inline]
    fn start_hold(&mut self, cursor: u64) {
        if self.hold.is_empty() {
            self.hold_start = cursor;
            if self.filled != 0 {
                // Output still to go out lives in the window, which a long block would wrap onto: it waits
                // ahead of the block's bytes instead, and goes out first as it would have.
                debug_assert_eq!(self.out_start + self.filled as u64, cursor);
                let start = (self.out_start & (self.dictionary.len() as u64 - 1)) as usize;
                let first = self.filled.min(self.dictionary.len() - start);
                self.hold.extend_from_slice(&self.dictionary[start..start + first]);
                self.hold.extend_from_slice(&self.dictionary[..self.filled - first]);
                (self.hold_start, self.hold_plain, self.filled) = (self.out_start, self.filled, 0);
            }
        }
    }
    /// Copies `len` bytes inside the window from `src` to `dst` (both already masked), a byte at a time where they
    /// overlap, so a byte the copy just wrote is read again as it would be one by one.
    #[inline]
    fn window_copy(&mut self, src: usize, dst: usize, len: usize) {
        let mask = self.dictionary.len() - 1;
        let window = self.dictionary.as_mut_slice();
        if src + len <= window.len() && dst + len <= window.len() {
            if dst >= src + 8 {
                // Eight bytes at a time, front to back: with the source at least eight bytes behind, every byte a
                // word reads is one written before it (or never written by this copy), as one by one.
                let load = |w: &[u8], at: usize| u64::from_le_bytes(w[at..at + 8].try_into().unwrap_or_default());
                let mut k = 0;
                while k + 8 <= len {
                    let word = load(window, src + k);
                    window[dst + k..dst + k + 8].copy_from_slice(&word.to_le_bytes());
                    k += 8;
                }
                let rest = len - k;
                if rest != 0 {
                    if dst + k + 8 <= window.len() {
                        // the last few bytes as one word, the bytes after them written back as they were
                        let keep = u64::MAX << (8 * rest);
                        let word = (load(window, src + k) & !keep) | (load(window, dst + k) & keep);
                        window[dst + k..dst + k + 8].copy_from_slice(&word.to_le_bytes());
                    } else {
                        for j in k..len {
                            window[dst + j] = window[src + j];
                        }
                    }
                }
            } else if len <= 32 {
                // short: a byte at a time beats a call, and is right for overlapping copies too
                for k in 0..len {
                    window[dst + k] = window[src + k];
                }
            } else if src + len <= dst || dst + len <= src {
                window.copy_within(src..src + len, dst);
            } else {
                // overlapping: each byte may be one this copy just wrote
                for k in 0..len {
                    window[dst + k] = window[src + k];
                }
            }
        } else {
            for k in 0..len {
                window[(dst + k) & mask] = window[(src + k) & mask];
            }
        }
    }
    /// [`Self::copy_plain`] for a match inside the first waiting filter block (`to` at or past its start): copies as
    /// much of the next `left` bytes as fall inside that block into the window and the bytes held for it, exactly
    /// as [`Self::emit`] would one by one, and filters the block once its last byte is in. Copies nothing when fewer
    /// than two bytes could go, leaving those to `emit`. One unit of work a byte, as for `copy_plain`.
    fn copy_held(&mut self, from: u64, to: u64, left: u64, sink: &mut dyn Sink) -> DecodeResult<u64> {
        let Some(block) = self.filters.pending.front() else { return Ok(0) };
        if to < block.start {
            return Ok(0);
        }
        let block_end = block.end();
        let n = left.min(block_end.saturating_sub(to));
        let end = self.produced.checked_add(n).ok_or(Rar4DecodeError::CounterOverflow)?;
        if n < 2 || end > self.expected {
            return Ok(0);
        }
        to.checked_add(n).ok_or(Rar4DecodeError::CounterOverflow)?;
        self.work.tick(n - 1)?;
        self.start_hold(to);
        let mask = self.dictionary.len() - 1;
        let (src, dst, len) = (from as usize & mask, to as usize & mask, n as usize);
        self.window_copy(src, dst, len);
        let first = len.min(self.dictionary.len() - dst);
        self.hold.extend_from_slice(&self.dictionary[dst..dst + first]);
        self.hold.extend_from_slice(&self.dictionary[..len - first]);
        self.produced = end;
        if to + n >= block_end {
            self.run_filters(sink)?;
        }
        Ok(n)
    }
    /// A match just started (`Phase::Copy`) copied whole into the output buffer, when it fits there, ends short of
    /// the member's size and of any waiting filter block: what the copy steps would do for it, in one go, with the
    /// same work charged (one unit a byte). Anything else is left to the steps.
    #[inline]
    fn copy_whole(&mut self, distance: u64, left: u64) -> DecodeResult<()> {
        let Some(to) = self.chain_base.checked_add(self.produced) else { return Ok(()) };
        let Some(from) = to.checked_sub(distance) else { return Ok(()) };
        if distance == 0
            || left < 2
            || self.filled as u64 + left >= OUTPUT as u64
            || self.produced + left >= self.expected
            || to.checked_add(left).is_none()
            || self.filters.pending.front().is_some_and(|block| to + left > block.start)
        {
            return Ok(());
        }
        self.work.tick(left)?;
        let mask = self.dictionary.len() - 1;
        self.window_copy(from as usize & mask, to as usize & mask, left as usize);
        if self.filled == 0 {
            self.out_start = to;
        }
        self.filled += left as usize;
        self.produced += left;
        self.phase = Phase::Token;
        Ok(())
    }
    /// Copies as much of a match's next `left` bytes (from cursor `from` to cursor `to`) as can go straight to the
    /// output buffer: as [`Self::emit`] would one by one, short of a waiting filter block's bytes and of a full
    /// buffer. Copies nothing when fewer than two bytes could go, leaving those to `emit`. The work is one unit a
    /// byte, as `emit` a byte at a time charges it (the step charged one already).
    fn copy_plain(&mut self, from: u64, to: u64, left: u64) -> DecodeResult<u64> {
        let mut n = left.min(OUTPUT.saturating_sub(self.filled) as u64);
        if let Some(block) = self.filters.pending.front() {
            n = n.min(block.start.saturating_sub(to));
        }
        let end = self.produced.checked_add(n).ok_or(Rar4DecodeError::CounterOverflow)?;
        if n < 2 || end > self.expected {
            return Ok(0);
        }
        to.checked_add(n).ok_or(Rar4DecodeError::CounterOverflow)?;
        self.work.tick(n - 1)?;
        let mask = self.dictionary.len() - 1;
        let (src, dst, len) = (from as usize & mask, to as usize & mask, n as usize);
        self.window_copy(src, dst, len);
        if self.filled == 0 {
            self.out_start = to;
        }
        debug_assert_eq!(self.out_start + self.filled as u64, to);
        self.filled += len;
        self.produced = end;
        Ok(n)
    }
    /// Filters every waiting block whose bytes are all decoded and writes it, with what lies between blocks.
    fn run_filters(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        let held_end = self.hold_start + self.hold.len() as u64;
        while let Some(block) = self.filters.pending.front()
            && block.end() <= held_end
        {
            let block = block.clone();
            self.flush(sink)?;
            if block.start < self.hold_start {
                return Err(Rar4DecodeError::Malformed("RAR4 filter blocks overlap"));
            }
            let from = (block.start - self.hold_start) as usize;
            if from != 0 {
                sink.put(&self.hold[..from]).map_err(Rar4DecodeError::Sink)?;
            }
            let offset =
                block.start.checked_sub(self.chain_base).ok_or(Rar4DecodeError::Malformed("RAR4 filter block"))?;
            let mut data = self.hold[from..from + block.len].to_vec();
            self.work.tick(block.len as u64)?;
            self.unfiltered |= block.kind == filters::Kind::Other;
            data = filters::run(&block, data, offset).map_err(Rar4DecodeError::Malformed)?;
            self.filters.pending.pop_front();
            // a block filtered again in place runs the next filter on the first's output
            while let Some(next) = self.filters.pending.front()
                && next.start == block.start
                && next.len == data.len()
            {
                let next = next.clone();
                self.work.tick(next.len as u64)?;
                self.unfiltered |= next.kind == filters::Kind::Other;
                data = filters::run(&next, data, offset).map_err(Rar4DecodeError::Malformed)?;
                self.filters.pending.pop_front();
            }
            sink.put(&data).map_err(Rar4DecodeError::Sink)?;
            self.hold.drain(..from + block.len);
            self.hold_plain = 0;
            self.hold_start = block.end();
        }
        // what is held before the next block (or all of it, when none waits) goes out plain
        let plain = match self.filters.pending.front() {
            Some(next) => next.start.saturating_sub(self.hold_start).min(self.hold.len() as u64) as usize,
            None => self.hold.len(),
        };
        if plain != 0 {
            self.flush(sink)?;
            sink.put(&self.hold[..plain]).map_err(Rar4DecodeError::Sink)?;
            self.hold.drain(..plain);
            self.hold_start += plain as u64;
            self.hold_plain = self.hold_plain.saturating_sub(plain);
        }
        Ok(())
    }
    fn add_filter(&mut self, first: u32) -> DecodeResult<()> {
        let at = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        let code = std::mem::take(&mut self.vm_code);
        self.work.tick(code.len() as u64)?;
        self.filters.add(first, &code, at, self.write_unfiltered).map_err(|reason| {
            if reason.contains("other than") {
                Rar4DecodeError::Unsupported(Rar4UnsupportedMode::VmFilter)
            } else {
                Rar4DecodeError::Malformed(reason)
            }
        })?;
        // a block's bytes are held until it can be filtered
        let held = self.filters.pending.back().map_or(0, |block| block.len as u64);
        if held > self.memory_limit {
            return Err(Rar4DecodeError::WindowLimit { requested: held, allowed: self.memory_limit });
        }
        Ok(())
    }
    /// What becomes of a block an unrecognised VM program filters (see [`crate::extract::UnsupportedFilters`]):
    /// the member fails (`false`, the default), or the block is written as decoded, as 7-Zip writes it.
    pub(crate) fn set_write_unfiltered(&mut self, on: bool) {
        self.write_unfiltered = on;
    }
    /// Hands `sink` every decoded byte still buffered, short of the bytes a filter block holds until it is whole: a
    /// member cut off by a missing volume ([`crate::extract::UnverifiedOutput::Emit`]) gets what its present
    /// volumes decoded. The decoder is not to be fed again after this.
    ///
    /// As UnRAR 7.30 does when the data ends (observed on `multi_broken.part1.rar` and two RAR 3.00 sets cut after
    /// their first volume), an LZ token whose first bit lies in the last [`TAIL_MARGIN`] bytes of what was fed is not
    /// taken: its bytes, and every later one, are left out. That needs [`Self::track_starts`] from the member's
    /// start; without it, or in a PPM block or a RAR 1.5/2.0 stream, every decoded byte is handed over.
    pub(crate) fn flush_decoded(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        let cut = self.cut_point();
        // the output waiting goes just before the first held byte (or is the newest, when nothing is held)
        if self.hold_plain != 0 {
            // it waits ahead of a held block (see emit)
            let start = self.hold_start.saturating_sub(self.chain_base).min(self.produced);
            let end = start.saturating_add(self.hold_plain as u64).min(self.produced);
            let keep = ((cut.clamp(start, end) - start) as usize).min(self.hold_plain);
            self.work.check()?;
            if keep != 0 {
                sink.put(&self.hold[..keep]).map_err(Rar4DecodeError::Sink)?;
            }
            return self.work.check();
        }
        let end = if self.hold.is_empty() {
            self.produced
        } else {
            self.hold_start.saturating_sub(self.chain_base).min(self.produced)
        };
        let start = end.saturating_sub(self.filled as u64);
        let keep = cut.clamp(start, end) - start;
        self.filled = (keep as usize).min(self.filled);
        self.flush(sink)
    }
    /// The member is one the archive cuts short, decoded from here on as UnRAR 7.30 decodes the bytes past the end
    /// that decryption or the cut leaves meaningless, without the checks real data meets: its tables are read and
    /// built whatever they hold (a code-length run stops at the table's end, a run repeating the length before the
    /// first repeats 0, and a code that overfills or underfills the code space still decodes, [`LenientCode`]); a
    /// match is copied no further than the member's size, and one reaching before what was decoded (or with no
    /// distance yet) copies zeros.
    pub(crate) fn set_lenient(&mut self) {
        self.lenient = true;
        // the tables already built (from real data) go on as UnRAR's would
        for (table, alphabet) in self.tables.iter_mut().zip([20, 299, 60, 17, 28]) {
            table.make_lenient(alphabet);
        }
    }
    /// The output position [`Self::flush_decoded`] stops at: before the first LZ token starting within the margin
    /// of the data's end ([`TAIL_MARGIN`] before what was fed, or the end itself after [`Self::cut_short`]), or
    /// everything produced.
    pub(crate) fn cut_point(&self) -> u64 {
        let lz = !self.phase.ppm() && !matches!(self.phase, Phase::Legacy) && self.legacy.is_none();
        let (end, margin) = self.data_end.unwrap_or((self.fetched, TAIL_MARGIN));
        match self.starts.as_deref().filter(|_| lz) {
            Some(starts) => starts.cut(end, margin, self.produced),
            None => self.produced,
        }
    }
    /// The archive is cut short at the end of the data fed so far, as UnRAR sees it: it reads zeros past the end, so a
    /// code starting before the byte after the data decodes (one straddling the end over zeros) and a later one does
    /// not. Up to [`CUT_PAD`] zero bytes are fed after this, then [`Self::drain`], and [`Self::cut_point`] says
    /// where the output ends.
    pub(crate) fn cut_short(&mut self) {
        self.zero_window = true;
        self.data_end = Some((self.fetched, 0));
        self.stop_at = Some(self.fetched.saturating_add(1).saturating_mul(8));
    }
    /// Decodes what PPM or a RAR 1.5/2.0 engine held back for lookahead, as at the end of the member's data.
    pub(crate) fn drain(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        if self.poisoned || self.finished {
            return Ok(());
        }
        self.drain_input(sink)
    }
    /// Where the next PPM or RAR 1.5/2.0 code starts, in bits from the member's first packed byte; whether it is at
    /// or past where [`Self::cut_short`] stops.
    fn stopped(&self, bit: u32) -> bool {
        let Some(stop) = self.stop_at else { return false };
        let waiting = (self.ppm_in.len() as u64).saturating_sub(self.ppm_pos as u64);
        let at = self.fetched.saturating_sub(waiting).saturating_mul(8).saturating_add(u64::from(bit));
        at >= stop
    }
    /// Records where each LZ token starts, so that [`Self::flush_decoded`] can leave out the tail UnRAR leaves out.
    pub(crate) fn track_starts(&mut self) {
        self.starts.get_or_insert_with(Default::default);
    }
    /// Whether a block of the member just decoded was written unfiltered, clearing it for the next member.
    pub(crate) fn take_unfiltered(&mut self) -> bool {
        std::mem::take(&mut self.unfiltered)
    }
    /// [`crate::extract::UnverifiedOutput::Emit`]: an LZ match (RAR 2.0 and 2.9) whose distance reaches past the
    /// history decoded so far, or past [`ZERO_FILL_WINDOW`] or the dictionary if larger, writes as many zeros as it is
    /// long and decoding goes on, as UnRAR 7.30 decodes it; a match up to that far back copies as usual, though it
    /// reaches past the header's dictionary. The member is then never good ([`Self::take_zero_filled`]). Call it before
    /// the decoder's first byte: it widens a fresh window to that size, as far as `window_limit` allows.
    pub(crate) fn zero_fill_history(&mut self, window_limit: u64) -> DecodeResult<()> {
        self.zero_fill = true;
        let want = ZERO_FILL_WINDOW.min(window_limit) as usize;
        if self.chain_base != 0 || self.produced != 0 || self.dictionary.len() >= want {
            return Ok(());
        }
        // a power of two, as the window's masks need: ZERO_FILL_WINDOW is, and a smaller limit rounds down
        let want = if want.is_power_of_two() { want } else { want.next_power_of_two() / 2 };
        if want <= self.dictionary.len() {
            return Ok(());
        }
        self.dictionary
            .try_reserve_exact(want - self.dictionary.len())
            .map_err(|_| Rar4DecodeError::Allocation { requested: want as u64 })?;
        self.work.tick((want - self.dictionary.len()) as u64)?;
        self.dictionary.resize(want, 0);
        Ok(())
    }
    /// Whether an LZ match of the member just decoded was zero-filled ([`Self::zero_fill_history`]), clearing it for
    /// the next member.
    pub(crate) fn take_zero_filled(&mut self) -> bool {
        std::mem::take(&mut self.zero_filled)
    }
    /// `Options::seven_zip_strict`: a member whose output ends in a PPM block is decoded on, as 7-Zip 26.06 decodes
    /// it, to its end-of-file marker (an escape then 2). Whatever lies between is decoded and dropped. A code that
    /// fails to decode there, or data ending before the marker, fails the member, and the output held since the
    /// last flush is never written. Off, only a marker right after the output is read, and nothing there fails.
    pub(crate) fn set_strict_end(&mut self, on: bool) {
        self.strict_end = on;
    }
    /// Bounds what the decoder takes beyond its window: a PPM model and the block a filter holds back. At most
    /// the 256 MiB a PPM block may ask for.
    pub(crate) fn set_memory_limit(&mut self, limit: u64) {
        self.memory_limit = limit.min(PPM_MEMORY_MAX);
    }
    /// Copies a match inside a PPM block, as far as the member's output goes.
    fn ppm_copy(&mut self, distance: u64, length: u64, sink: &mut dyn Sink) -> DecodeResult<()> {
        let history = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        if distance == 0 || distance > self.dictionary.len() as u64 || distance > history {
            return Err(Rar4DecodeError::Malformed("match distance outside initialized history"));
        }
        let length = length.min(self.expected - self.produced);
        self.work.tick(length)?;
        for _ in 0..length {
            let cursor = self.chain_base + self.produced;
            let index = ((cursor - distance) & (self.dictionary.len() as u64 - 1)) as usize;
            self.emit(self.dictionary[index], sink)?;
        }
        Ok(())
    }
    /// Past the member's last output byte in a PPM block.
    fn ppm_output_done(&mut self, sink: &mut dyn Sink) -> DecodeResult<()> {
        if self.produced == self.expected && !self.in_tail && self.lifecycle == Lifecycle::Active {
            // in strict mode the output waits for the marker, and is dropped if it isn't reached
            if !self.strict_end {
                self.flush(sink)?;
            }
            if self.track_boundary || self.strict_end {
                self.in_tail = true;
            } else {
                self.saved_phase = Phase::Align;
                self.phase = Phase::Complete;
            }
        }
        Ok(())
    }
    /// One PPM step: a character, an escape, or a filter byte. False: more input is needed first.
    /// Buffers `input` for a byte-reading engine. How much is buffered and not read yet.
    fn absorb(&mut self, input: &mut &[u8]) -> DecodeResult<usize> {
        if !input.is_empty() {
            if self.ppm_pos > CHUNK && self.ppm_pos <= self.ppm_in.len() {
                self.ppm_in.drain(..self.ppm_pos);
                self.ppm_pos = 0;
            }
            self.ppm_in
                .try_reserve(input.len())
                .map_err(|_| Rar4DecodeError::Allocation { requested: input.len() as u64 })?;
            self.ppm_in.extend_from_slice(input);
            *input = &[];
        }
        Ok(self.ppm_in.len() - self.ppm_pos.min(self.ppm_in.len()))
    }
    /// The unpack version decides the engine: RAR 1.5 and 2.0 decode with their own, 2.9 with this one.
    pub(crate) fn set_version(&mut self, version: u8) -> DecodeResult<()> {
        if !matches!(version, 15 | 20 | 26 | 29) {
            return Err(Rar4DecodeError::Binding);
        }
        self.version = version;
        self.legacy = legacy::Engine::new(version).map(Box::new);
        if let Some(engine) = &mut self.legacy {
            engine.start_member(self.expected);
            self.saved_phase = Phase::Legacy;
            if !matches!(self.phase, Phase::Complete) || self.in_tail {
                self.phase = Phase::Legacy;
            }
        }
        Ok(())
    }
    /// One code of a RAR 1.5 or 2.0 engine.
    fn legacy_step(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<bool> {
        let available = self.absorb(input)?;
        if available < PPM_LOOKAHEAD && !self.finishing || self.stopped(self.legacy_bit) {
            return Ok(false);
        }
        if self.ppm_pos > self.ppm_in.len() + 8 {
            return Err(Rar4DecodeError::Malformed("RAR 1.5/2.0 data ends early"));
        }
        let mut engine = self.legacy.take().ok_or(Rar4DecodeError::State)?;
        let data = std::mem::take(&mut self.ppm_in);
        let mut bits = ppm::Bits { data: &data, addr: self.ppm_pos, bit: self.legacy_bit };
        let result = if self.in_tail {
            engine.member_end(&mut bits);
            Ok(())
        } else {
            self.work.tick(1).and_then(|()| engine.step(&mut bits, &mut LegacyOut { decoder: self, sink }))
        };
        let (addr, bit) = (bits.addr, bits.bit);
        // Reads past the input give zeros only as lookahead: a code whose bits run past the end of the member's
        // last input was never in the data.
        let past_end = self.finishing && !self.in_tail && bits.past_end();
        self.ppm_in = data;
        self.ppm_pos = addr;
        self.legacy_bit = bit;
        self.legacy = Some(engine);
        result?;
        if past_end {
            return Err(Rar4DecodeError::Malformed("RAR 1.5/2.0 data ends early"));
        }
        if self.in_tail {
            self.finish_tail(Phase::Legacy);
        } else if self.produced == self.expected && self.lifecycle == Lifecycle::Active {
            self.flush(sink)?;
            if self.track_boundary {
                self.in_tail = true;
            } else {
                self.saved_phase = Phase::Legacy;
                self.phase = Phase::Complete;
            }
        }
        Ok(true)
    }
    fn ppm_step(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<bool> {
        let available = self.absorb(input)?;
        if available < PPM_LOOKAHEAD && !self.finishing || self.stopped(0) {
            return Ok(false);
        }
        if self.ppm_pos > self.ppm_in.len() + 8 {
            return Err(Rar4DecodeError::Malformed("PPM data ends early"));
        }
        if available == 0 && self.in_tail {
            if self.strict_end {
                return Err(Rar4DecodeError::Malformed("PPM data ends before the end-of-file marker"));
            }
            self.end_tail();
            return Ok(true);
        }
        let model = self.ppm.get_or_insert_with(Box::default);
        let mut bits = ppm::Bits { data: &self.ppm_in, addr: self.ppm_pos, bit: 0 };
        let mut esc = self.esc;
        let mut next = || model.decode_char(&mut bits).ok_or(Rar4DecodeError::Malformed("PPM data"));
        enum Then {
            Byte(u8),
            Escape,
            Copy(u64, u64),
            Vm(u32, usize),
            VmByte(u8),
            Tables,
            FileEnd,
            Nothing,
        }
        let then = match self.phase {
            Phase::PpmInit => {
                drop(next);
                // A block that starts a model says how much memory it takes, before the model takes any.
                let flags = self.ppm_in.get(self.ppm_pos).copied().unwrap_or(0);
                if flags & 0x20 != 0 {
                    let megabytes = u64::from(self.ppm_in.get(self.ppm_pos + 1).copied().unwrap_or(0)) + 1;
                    // the model alone: a held filter block is bounded on its own when one is defined
                    let requested = megabytes << 20;
                    if requested > self.memory_limit {
                        return Err(Rar4DecodeError::WindowLimit { requested, allowed: self.memory_limit });
                    }
                }
                if !model.init(&mut bits, &mut esc) {
                    return Err(Rar4DecodeError::Malformed("PPM block header"));
                }
                Then::Nothing
            }
            Phase::PpmChar => {
                let ch = next()?;
                if ch == esc { Then::Escape } else { Then::Byte(ch) }
            }
            Phase::PpmEscape => match next()? {
                0 => Then::Tables,
                2 => Then::FileEnd,
                3 => {
                    let first = u32::from(next()?);
                    let len = match (first & 7) + 1 {
                        7 => usize::from(next()?) + 7,
                        8 => usize::from(next()?) * 256 + usize::from(next()?),
                        n => n as usize,
                    };
                    Then::Vm(first, len)
                }
                4 => {
                    let mut distance = 0u64;
                    for _ in 0..3 {
                        distance = (distance << 8) | u64::from(next()?);
                    }
                    let length = u64::from(next()?);
                    Then::Copy(distance + 2, length + 32)
                }
                5 => Then::Copy(1, u64::from(next()?) + 4),
                _ => Then::Byte(esc),
            },
            Phase::PpmVmCode { .. } => Then::VmByte(next()?),
            _ => return Err(Rar4DecodeError::State),
        };
        if self.strict_end && self.finishing && bits.addr > self.ppm_in.len() {
            // Options::seven_zip_strict: 7-Zip reads no byte past the member's data
            return Err(Rar4DecodeError::Malformed("PPM data ends before the end-of-file marker"));
        }
        self.ppm_pos = bits.addr;
        self.esc = esc;
        self.work.tick(1)?;
        if self.in_tail && self.strict_end {
            // Options::seven_zip_strict: decoded on to the end-of-file marker; nothing is written
            match then {
                Then::Escape => self.phase = Phase::PpmEscape,
                Then::Tables => self.leave_ppm(),
                Then::FileEnd => self.finish_tail(Phase::Align),
                Then::Nothing | Then::Byte(_) => self.phase = Phase::PpmChar,
                Then::Copy(distance, _) => {
                    let history = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
                    if distance == 0 || distance > self.dictionary.len() as u64 || distance > history {
                        return Err(Rar4DecodeError::Malformed("match distance outside initialized history"));
                    }
                    self.phase = Phase::PpmChar;
                }
                Then::Vm(first, len) => {
                    if len == 0 {
                        return Err(Rar4DecodeError::Malformed("empty RAR4 filter record"));
                    }
                    self.phase = Phase::PpmVmCode { first, left: len };
                }
                Then::VmByte(_) => {
                    let Phase::PpmVmCode { first, left } = self.phase else { return Err(Rar4DecodeError::State) };
                    self.phase = if left == 1 { Phase::PpmChar } else { Phase::PpmVmCode { first, left: left - 1 } };
                }
            }
            return Ok(true);
        }
        if self.in_tail {
            // past the output only the end-of-file escape belongs to the member
            match then {
                Then::Escape => self.phase = Phase::PpmEscape,
                Then::Tables => self.leave_ppm(),
                Then::Nothing => self.phase = Phase::PpmChar,
                _ => self.finish_tail(Phase::Align),
            }
            return Ok(true);
        }
        match then {
            Then::Nothing => self.phase = Phase::PpmChar,
            Then::Byte(byte) => {
                self.emit(byte, sink)?;
                self.phase = Phase::PpmChar;
            }
            Then::Escape => self.phase = Phase::PpmEscape,
            Then::Copy(distance, length) => {
                self.ppm_copy(distance, length, sink)?;
                self.phase = Phase::PpmChar;
            }
            Then::Vm(first, len) => {
                self.vm_code.clear();
                self.vm_code
                    .try_reserve_exact(len)
                    .map_err(|_| Rar4DecodeError::Allocation { requested: len as u64 })?;
                self.phase = Phase::PpmVmCode { first, left: len };
                if len == 0 {
                    return Err(Rar4DecodeError::Malformed("empty RAR4 filter record"));
                }
            }
            Then::VmByte(byte) => {
                let Phase::PpmVmCode { first, left } = self.phase else { return Err(Rar4DecodeError::State) };
                self.vm_code.push(byte);
                if left == 1 {
                    self.add_filter(first)?;
                    self.phase = Phase::PpmChar;
                } else {
                    self.phase = Phase::PpmVmCode { first, left: left - 1 };
                }
            }
            Then::Tables => self.leave_ppm(),
            Then::FileEnd => {
                // the member ends in PPM: the next one starts on new tables (or a new PPM block)
                if self.produced != self.expected {
                    return Err(Rar4DecodeError::DecodedSize { expected: self.expected, actual: self.produced });
                }
            }
        }
        self.ppm_output_done(sink)?;
        if matches!(then, Then::FileEnd)
            && self.lifecycle == Lifecycle::Active
            && !matches!(self.phase, Phase::Complete)
        {
            self.finish_tail(Phase::Align);
        }
        Ok(true)
    }
    /// A PPM block ends: new LZ tables follow, read from where the PPM decoder stopped.
    fn leave_ppm(&mut self) {
        let start = self.ppm_pos.min(self.ppm_in.len());
        self.carry.clear();
        self.carry.extend_from_slice(&self.ppm_in[start..]);
        self.ppm_in.clear();
        self.ppm_pos = 0;
        self.bits = Bits::default();
        self.phase = Phase::Align;
    }
    fn symbol(&mut self, table: usize, input: &mut &[u8]) -> DecodeResult<Option<u16>> {
        if self.tables[table].used == 0 && !self.lenient {
            return Err(Rar4DecodeError::Malformed("empty Huffman table"));
        }
        // With 15 bits at hand (the longest code), look the code up; take only its bits, so the input is consumed
        // exactly as reading it a bit at a time would. Near the end of the input, read it a bit at a time.
        if self.depth == 0
            && let Some(window) = self.bits.peek15(input)
        {
            let h = &self.tables[table];
            let entry = h.quick[(window >> (15 - QUICK_BITS)) as usize];
            let found = if entry != 0 { Some((entry >> 4, (entry & 15) as u8)) } else { h.long(window) };
            let Some((symbol, length)) = found else {
                // the bit-by-bit search gave up after 15 bits
                self.bits.take(15, input);
                return Err(Rar4DecodeError::Malformed("undefined Huffman code"));
            };
            self.bits.take(length, input);
            self.work.tick(1)?;
            return Ok(Some(symbol));
        }
        while self.depth < 15 {
            let Some(bit) = self.bits.take(1, input) else { return Ok(None) };
            self.work.tick(1)?;
            self.prefix = (self.prefix << 1) | bit;
            self.depth += 1;
            let h = &self.tables[table];
            if let Some(code) = h.loose.as_deref() {
                // a code of this many bits starts every window these bits start, or none does
                let (symbol, length) = code.decode(self.prefix << (15 - self.depth));
                if length as usize == self.depth {
                    self.prefix = 0;
                    self.depth = 0;
                    return Ok(Some(symbol));
                }
                continue;
            }
            if let Some(relative) = self.prefix.checked_sub(h.first[self.depth])
                && relative < u32::from(h.count[self.depth])
            {
                let symbol = h.symbols[h.offset[self.depth] + relative as usize];
                self.prefix = 0;
                self.depth = 0;
                return Ok(Some(symbol));
            }
        }
        Err(Rar4DecodeError::Malformed("undefined Huffman code"))
    }
    fn vm_record(&mut self, first: u32, len: usize) -> DecodeResult<Phase> {
        if len == 0 {
            return Err(Rar4DecodeError::Malformed("empty RAR4 filter record"));
        }
        self.vm_code.clear();
        self.vm_code.try_reserve_exact(len).map_err(|_| Rar4DecodeError::Allocation { requested: len as u64 })?;
        Ok(Phase::VmCode { first, left: len })
    }
    fn insert(&mut self, distance: u64) {
        self.recent.copy_within(0..3, 1);
        self.recent[0] = distance;
    }
    fn start_copy(&mut self, length: u64, distance: u64) -> DecodeResult<()> {
        let history = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        if self.lenient {
            return self.lenient_copy(length, distance);
        }
        // past a cut (zero_window): a match reaching before the history copies the zeros there
        if distance == 0 || distance > self.binding.frame.dictionary || (distance > history && !self.zero_window) {
            if self.zero_fill {
                return self.start_zero_fill(length, distance, history);
            }
            return Err(Rar4DecodeError::Malformed("match distance outside initialized history"));
        }
        let end = self.produced.checked_add(length).ok_or(Rar4DecodeError::CounterOverflow)?;
        if end > self.expected {
            return Err(Rar4DecodeError::DecodedSize { expected: self.expected, actual: end });
        }
        #[cfg(test)]
        {
            if self.chain_base != 0 && distance > self.produced && self.first_cross.is_none() {
                self.first_cross = Some((self.produced, distance, length));
            }
            self.observe_successor_match(length, distance);
        }
        self.last_length = length;
        self.phase = Phase::Copy { distance, left: length };
        Ok(())
    }
    /// [`Self::start_copy`] for the end of a member the archive cuts short ([`Self::set_lenient`]), as UnRAR 7.30
    /// copies there: no further than the member's size, and a match reaching before what was decoded (or with no
    /// distance yet) copies zeros, the whole of it.
    fn lenient_copy(&mut self, length: u64, distance: u64) -> DecodeResult<()> {
        let length = length.min(self.expected.saturating_sub(self.produced));
        self.last_length = length;
        if length == 0 {
            self.phase = Phase::Token;
            return Ok(());
        }
        let history = self.chain_base.saturating_add(self.produced);
        let reachable = distance != 0 && distance <= self.binding.frame.dictionary && distance <= history;
        // a match reaching before what was decoded (or with no distance) copies zeros, the whole of it: distance 0
        // marks that for copy_step
        self.phase = Phase::Copy { distance: if reachable { distance } else { 0 }, left: length };
        Ok(())
    }
    /// [`Self::zero_fill_history`]: a match [`Self::start_copy`] would refuse. One that reaches no farther than the
    /// window and the history copies; any other writes zeros (`Phase::Copy` with distance 0).
    #[cold]
    fn start_zero_fill(&mut self, length: u64, distance: u64, history: u64) -> DecodeResult<()> {
        let end = self.produced.checked_add(length).ok_or(Rar4DecodeError::CounterOverflow)?;
        if end > self.expected {
            return Err(Rar4DecodeError::DecodedSize { expected: self.expected, actual: end });
        }
        let copies = distance != 0 && distance <= history && distance <= self.dictionary.len() as u64;
        if !copies {
            self.zero_filled = true;
        }
        self.last_length = length;
        self.phase = Phase::Copy { distance: if copies { distance } else { 0 }, left: length };
        Ok(())
    }
    fn length(index: usize) -> (u64, u8) {
        if index < 8 {
            (index as u64, 0)
        } else {
            let bits = ((index - 4) / 4) as u8;
            (((4 + index % 4) as u64) << bits, bits)
        }
    }
    fn distance(index: usize) -> (u64, u8) {
        match index {
            0..=3 => (index as u64, 0),
            4..=33 => {
                let bits = ((index - 2) / 2) as u8;
                (((2 + index % 2) as u64) << bits, bits)
            }
            34..=47 => (((index - 32) as u64) << 16, 16),
            48..=59 => (((index - 44) as u64) << 18, 18),
            _ => unreachable!(),
        }
    }
    /// The next bytes of a match (`Phase::Copy`): as many as go straight to the output, else one through
    /// [`Self::emit`] (a zero, for distance 0: [`Self::start_zero_fill`]). The caller charged one unit of work.
    #[inline]
    fn copy_step(&mut self, distance: u64, left: u64, sink: &mut dyn Sink) -> DecodeResult<()> {
        let cursor = self.chain_base.checked_add(self.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        let done = if distance == 0 {
            // a member the archive cuts short (lenient) or a zero-filled match before history: copies zeros
            self.emit(0, sink)?;
            1
        } else {
            // before the history, past a cut (zero_window): a zero
            let from = cursor.checked_sub(distance);
            let copied = match from {
                Some(from) => match self.copy_plain(from, cursor, left)? {
                    0 => self.copy_held(from, cursor, left, sink)?,
                    n => n,
                },
                None => 0,
            };
            if copied == 0 {
                let byte = from.map_or(0, |from| self.dictionary[(from & (self.dictionary.len() as u64 - 1)) as usize]);
                self.emit(byte, sink)?;
            } else if self.filled >= OUTPUT {
                self.flush(sink)?;
            }
            copied.max(1)
        };
        self.phase = if left == done { Phase::Token } else { Phase::Copy { distance, left: left - done } };
        if self.produced == self.expected && left == done && self.lifecycle == Lifecycle::Active {
            self.flush(sink)?;
            if self.track_boundary {
                self.in_tail = true;
            } else {
                self.saved_phase = self.phase;
                self.phase = Phase::Complete;
            }
        }
        Ok(())
    }
    /// Decodes whole LZ tokens, each with its length and distance fields and its copy, while [`FAST_INPUT`] bytes of
    /// input remain: more than the longest token takes, so no field runs out of bits half read. Each field is taken
    /// in the order, and each failure raised at the point, that the one-phase-per-step path takes and raises them,
    /// so the input is consumed and the output made exactly as there. Stops at any token that path handles with
    /// more than a copy or a literal (end of block, filter record), having set the phase as it would.
    ///
    /// Only for a member's own data (not its end-of-file tail), and between symbols. With [`Self::track_starts`] it
    /// records each token's start as [`Self::run`] does before each step.
    fn fast_tokens(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<()> {
        let data: &[u8] = input;
        let mut window = Window::new(&self.bits, data);
        let result = self.fast_loop(&mut window, sink);
        window.store(&mut self.bits, input);
        match result? {
            Some(256) => {
                #[cfg(test)]
                self.observe(tests::TraceKind::EndSymbol);
                self.phase = Phase::End;
            }
            Some(_) => {
                #[cfg(test)]
                self.observe(tests::TraceKind::VmFilter);
                self.phase = Phase::VmFirst;
            }
            None => {}
        }
        Ok(())
    }
    /// A code from `table` read through `window`, as [`Self::symbol`] reads it.
    #[inline(always)]
    fn fast_symbol(&mut self, table: usize, window: &mut Window<'_>) -> DecodeResult<u16> {
        let h = &self.tables[table];
        if h.used == 0 && h.loose.is_none() {
            return Err(Rar4DecodeError::Malformed("empty Huffman table"));
        }
        window.fill();
        let bits = window.peek15();
        let entry = h.quick[(bits >> (15 - QUICK_BITS)) as usize];
        let found = if entry != 0 { Some((entry >> 4, (entry & 15) as u8)) } else { h.long(bits) };
        let Some((symbol, length)) = found else {
            window.skip(15);
            return Err(Rar4DecodeError::Malformed("undefined Huffman code"));
        };
        window.skip(length);
        self.work.tick(1)?;
        Ok(symbol)
    }
    /// [`Self::fast_tokens`]' loop: the end-of-block or filter token it stopped at, if any, read but not acted on.
    fn fast_loop(&mut self, w: &mut Window<'_>, sink: &mut dyn Sink) -> DecodeResult<Option<u16>> {
        macro_rules! take {
            ($bits:expr) => {{
                w.fill();
                w.get($bits)
            }};
        }
        // Under test, the bit position and the phase the stepped path would have are set before each copy starts,
        // for the successor trace, which reads both.
        macro_rules! before_copy {
            ($phase:expr) => {
                #[cfg(test)]
                {
                    w.store_copy(&mut self.bits);
                    self.phase = $phase;
                }
            };
        }
        let mut first = true;
        // (a copy that ends the member starts its end-of-file tail: the stepped path reads that)
        while w.left() >= FAST_INPUT && matches!(self.phase, Phase::Token) && !self.in_tail {
            // (run recorded the first token's start)
            if !first && let Some(starts) = self.starts.as_mut() {
                let at =
                    self.fetched.saturating_add(w.next as u64).saturating_mul(8).saturating_sub(u64::from(w.count));
                starts.push(at, self.produced);
            }
            first = false;
            let token = self.fast_symbol(1, w)?;
            match token {
                0..=255 => {
                    // what emit does for a byte that goes to a started, not yet full output buffer
                    let cursor = self.out_start + self.filled as u64;
                    if self.filled != 0
                        && self.filled < OUTPUT
                        && self.produced < self.expected
                        && cursor < u64::MAX
                        && self.filters.pending.front().is_none_or(|block| cursor < block.start)
                    {
                        debug_assert_eq!(cursor, self.chain_base + self.produced);
                        let mask = self.dictionary.len() - 1;
                        self.dictionary[cursor as usize & mask] = token as u8;
                        self.filled += 1;
                        self.produced += 1;
                        if self.filled >= OUTPUT {
                            self.flush(sink)?;
                        }
                    } else if let Some(cursor) = self.chain_base.checked_add(self.produced).filter(|&at| {
                        self.produced < self.expected
                            && at < u64::MAX
                            && self
                                .filters
                                .pending
                                .front()
                                .is_some_and(|block| at >= block.start && at + 1 < block.end())
                    }) {
                        // what emit does for a byte inside a waiting filter block, short of its last
                        let mask = self.dictionary.len() - 1;
                        self.dictionary[cursor as usize & mask] = token as u8;
                        self.produced += 1;
                        self.start_hold(cursor);
                        self.hold.push(token as u8);
                    } else {
                        self.emit(token as u8, sink)?;
                    }
                    if self.produced == self.expected && self.lifecycle == Lifecycle::Active {
                        self.flush(sink)?;
                        if self.track_boundary {
                            self.in_tail = true;
                            return Ok(None);
                        }
                        self.saved_phase = self.phase;
                        self.phase = Phase::Complete;
                    }
                    continue;
                }
                256 | 257 => return Ok(Some(token)),
                258 => {
                    if self.last_length == 0 && !self.lenient {
                        return Err(Rar4DecodeError::Malformed("repeat before a match"));
                    }
                    before_copy!(Phase::Token);
                    self.start_copy(self.last_length, self.recent[0])?;
                }
                259..=262 => {
                    let slot = (token - 259) as usize;
                    if self.recent[slot] == 0 && !self.lenient {
                        return Err(Rar4DecodeError::Malformed("recent distance unavailable"));
                    }
                    let (base, bits) = Self::length(self.fast_symbol(4, w)? as usize);
                    let length = base + u64::from(take!(bits)) + 2;
                    let distance = self.recent[slot];
                    self.recent.copy_within(0..slot, 1);
                    self.recent[0] = distance;
                    before_copy!(Phase::LengthExtra { base, bits, recent: Some(slot) });
                    self.start_copy(length, distance)?;
                }
                263..=270 => {
                    let (base, bits) = match token - 263 {
                        0 => (0, 2),
                        1 => (4, 2),
                        2 => (8, 3),
                        3 => (16, 4),
                        4 => (32, 5),
                        5 => (64, 6),
                        6 => (128, 6),
                        _ => (192, 6),
                    };
                    let distance = base + 1 + u64::from(take!(bits));
                    self.insert(distance);
                    before_copy!(Phase::Short { index: (token - 263) as usize });
                    self.start_copy(2, distance)?;
                }
                271..=298 => {
                    let (base, bits) = Self::length((token - 271) as usize);
                    let length = base + u64::from(take!(bits)) + 3;
                    let index = self.fast_symbol(2, w)? as usize;
                    let (base, bits) = Self::distance(index);
                    if index <= 9 {
                        let distance = base + 1 + u64::from(take!(bits));
                        self.insert(distance);
                        before_copy!(Phase::DistanceBits { length, index });
                        self.start_copy(length, distance)?;
                    } else {
                        let base = base + 1 + (u64::from(take!(bits - 4)) << 4);
                        let low = if self.low_repeats != 0 {
                            self.low_repeats -= 1;
                            self.low
                        } else {
                            let value = self.fast_symbol(3, w)?;
                            if value == 16 {
                                self.low_repeats = 15;
                            } else {
                                self.low = u64::from(value);
                            }
                            self.low
                        };
                        let distance = base + low;
                        before_copy!(Phase::Low { length, base });
                        let length = length + u64::from(distance >= 0x2000) + u64::from(distance >= 0x40000);
                        self.insert(distance);
                        self.start_copy(length, distance)?;
                    }
                }
                _ => return Err(Rar4DecodeError::Malformed("literal alphabet")),
            }
            if let Phase::Copy { distance, left } = self.phase {
                self.copy_whole(distance, left)?;
            }
            while let Phase::Copy { distance, left } = self.phase {
                self.work.tick(1)?;
                self.copy_step(distance, left, sink)?;
            }
        }
        Ok(None)
    }
    fn step(&mut self, input: &mut &[u8], sink: &mut dyn Sink) -> DecodeResult<bool> {
        if self.phase.ppm() {
            return self.ppm_step(input, sink);
        }
        if matches!(self.phase, Phase::Legacy) {
            return self.legacy_step(input, sink);
        }
        self.work.tick(1)?;
        macro_rules! take {
            ($bits:expr) => {
                match self.bits.take($bits, input) {
                    Some(n) => n,
                    None => return Ok(false),
                }
            };
        }
        macro_rules! symbol {
            ($table:expr) => {
                match self.symbol($table, input)? {
                    Some(n) => n,
                    None => return Ok(false),
                }
            };
        }
        match self.phase {
            Phase::Align => {
                self.bits.align();
                self.phase = Phase::Mode;
            }
            Phase::Mode => {
                // the block type bit belongs to a PPM block's own first byte: look, don't take
                if self.bits.count == 0 {
                    let Some((&byte, tail)) = input.split_first() else { return Ok(false) };
                    *input = tail;
                    self.bits.acc = u64::from(byte);
                    self.bits.count = 8;
                    #[cfg(test)]
                    {
                        self.bits.read_bytes += 1;
                    }
                }
                if (self.bits.acc >> (self.bits.count - 1)) & 1 != 0 {
                    #[cfg(test)]
                    self.observe(tests::TraceKind::Mode { ppm: true });
                    // the whole bytes the bit reader holds go back to the PPM decoder
                    self.ppm_in.clear();
                    self.ppm_pos = 0;
                    for k in (0..self.bits.count / 8).rev() {
                        self.ppm_in.push((self.bits.acc >> (8 * k)) as u8);
                    }
                    self.bits = Bits::default();
                    self.phase = Phase::PpmInit;
                    return Ok(true);
                }
                take!(1);
                #[cfg(test)]
                self.observe(tests::TraceKind::Mode { ppm: false });
                self.phase = Phase::Retain;
            }
            Phase::Retain => {
                if take!(1) == 0 {
                    self.old = [0; 404];
                }
                #[cfg(test)]
                self.observe(tests::TraceKind::Retain { delta: self.bits.last_value != 0 });
                self.phase = Phase::Bc { index: 0 };
            }
            Phase::Bc { index } => {
                let value = take!(4) as u8;
                if value == 15 {
                    self.phase = Phase::BcRun { index };
                } else {
                    self.bc_lengths[index] = value;
                    self.phase = if index + 1 == 20 { Phase::BuildBc } else { Phase::Bc { index: index + 1 } };
                }
            }
            Phase::BcRun { index } => {
                let value = take!(4) as usize;
                let count = if value == 0 { 1 } else { value + 2 };
                let count = if self.lenient { count.min(20 - index) } else { count };
                if index + count > 20 {
                    return Err(Rar4DecodeError::Malformed("BC run exceeds table"));
                }
                self.bc_lengths[index..index + count].fill(if value == 0 { 15 } else { 0 });
                self.phase = if index + count == 20 { Phase::BuildBc } else { Phase::Bc { index: index + count } };
            }
            Phase::BuildBc => {
                self.tables[0].lenient = self.lenient;
                self.tables[0].build(&self.bc_lengths, &mut self.work)?;
                if self.tables[0].used == 0 && !self.lenient {
                    return Err(Rar4DecodeError::Malformed("empty code-length table"));
                }
                self.phase = Phase::Lengths { index: 0 };
            }
            Phase::Lengths { index } => {
                let value = symbol!(0);
                if value < 16 {
                    self.lengths[index] = (value as u8 + self.old[index]) & 15;
                    self.phase =
                        if index + 1 == 404 { Phase::BuildTables } else { Phase::Lengths { index: index + 1 } };
                } else {
                    self.phase = Phase::LengthRun { index, kind: value };
                }
            }
            Phase::LengthRun { index, kind } => {
                let count = if kind == 16 || kind == 18 { take!(3) as usize + 3 } else { take!(7) as usize + 11 };
                let count = if self.lenient { count.min(404 - index) } else { count };
                if index + count > 404 || (kind < 18 && index == 0 && !self.lenient) {
                    return Err(Rar4DecodeError::Malformed("invalid code-length run"));
                }
                let value = match index.checked_sub(1) {
                    Some(prev) if kind < 18 => self.lengths[prev],
                    _ => 0,
                };
                self.lengths[index..index + count].fill(value);
                self.work.tick(count as u64)?;
                self.phase =
                    if index + count == 404 { Phase::BuildTables } else { Phase::Lengths { index: index + count } };
            }
            Phase::BuildTables => {
                for (table, range) in [0..299, 299..359, 359..376, 376..404].into_iter().enumerate() {
                    self.tables[table + 1].lenient = self.lenient;
                    self.tables[table + 1].build(&self.lengths[range], &mut self.work)?;
                }
                if self.tables[1].used == 0 && !self.lenient {
                    return Err(Rar4DecodeError::Malformed("empty literal table"));
                }
                self.old = self.lengths;
                self.low = 0;
                self.low_repeats = 0;
                self.table_builds = self.table_builds.checked_add(1).ok_or(Rar4DecodeError::CounterOverflow)?;
                #[cfg(test)]
                self.observe(tests::TraceKind::Tables);
                self.phase = Phase::Token;
            }
            Phase::Token => {
                if input.len() >= FAST_INPUT && self.depth == 0 && !self.in_tail {
                    self.fast_tokens(input, sink)?;
                    return Ok(true);
                }
                let token = symbol!(1);
                if self.in_tail {
                    // Past the member's output only the end-of-file marker belongs to it. Anything else is
                    // read as UnRAR does: the next member goes on with the tables in force.
                    if token == 256 {
                        self.phase = Phase::End;
                    } else {
                        self.finish_tail(Phase::Token);
                    }
                    return Ok(true);
                }
                #[cfg(test)]
                match token {
                    256 => self.observe(tests::TraceKind::EndSymbol),
                    257 => self.observe(tests::TraceKind::VmFilter),
                    _ => {}
                }
                self.phase = match token {
                    0..=255 => {
                        self.emit(token as u8, sink)?;
                        Phase::Token
                    }
                    256 => Phase::End,
                    257 => Phase::VmFirst,
                    258 => {
                        if self.last_length == 0 && !self.lenient {
                            return Err(Rar4DecodeError::Malformed("repeat before a match"));
                        }
                        self.start_copy(self.last_length, self.recent[0])?;
                        self.phase
                    }
                    259..=262 => Phase::RecentLength { slot: (token - 259) as usize },
                    263..=270 => Phase::Short { index: (token - 263) as usize },
                    271..=298 => Phase::Length { index: (token - 271) as usize, recent: None },
                    _ => return Err(Rar4DecodeError::Malformed("literal alphabet")),
                };
                if self.produced == self.expected
                    && matches!(self.phase, Phase::Token)
                    && self.lifecycle == Lifecycle::Active
                {
                    self.flush(sink)?;
                    if self.track_boundary {
                        self.in_tail = true;
                    } else {
                        self.saved_phase = self.phase;
                        self.phase = Phase::Complete;
                    }
                }
            }
            Phase::End => {
                self.phase = if take!(1) != 0 { Phase::Align } else { Phase::EndHint };
                #[cfg(test)]
                self.observe(tests::TraceKind::EndBit { same_file: self.bits.last_value != 0 });
            }
            Phase::EndHint => {
                let _hint = take!(1);
                #[cfg(test)]
                self.observe(tests::TraceKind::EndHint { read_tables_next: _hint != 0 });
                if self.in_tail {
                    self.finish_tail(if _hint == 0 { Phase::Token } else { Phase::Align });
                    return Ok(true);
                }
                if self.lifecycle == Lifecycle::Deferred {
                    self.lifecycle = Lifecycle::BoundaryReady;
                    self.saved_phase = if _hint == 0 { Phase::Token } else { Phase::Align };
                    return Ok(false);
                }
                return Err(Rar4DecodeError::DecodedSize { expected: self.expected, actual: self.produced });
            }
            Phase::Length { index, recent } => {
                let (base, bits) = Self::length(index);
                self.phase = Phase::LengthExtra { base, bits, recent };
            }
            Phase::RecentLength { slot } => {
                if self.recent[slot] == 0 && !self.lenient {
                    return Err(Rar4DecodeError::Malformed("recent distance unavailable"));
                }
                self.phase = Phase::Length { index: symbol!(4) as usize, recent: Some(slot) };
            }
            Phase::LengthExtra { base, bits, recent } => {
                let length = base + u64::from(take!(bits)) + if recent.is_some() { 2 } else { 3 };
                if let Some(slot) = recent {
                    let distance = self.recent[slot];
                    self.recent.copy_within(0..slot, 1);
                    self.recent[0] = distance;
                    self.start_copy(length, distance)?;
                } else {
                    self.phase = Phase::Distance { length };
                }
            }
            Phase::Distance { length } => {
                self.phase = Phase::DistanceBits { length, index: symbol!(2) as usize };
            }
            Phase::DistanceBits { length, index } => {
                let (base, bits) = Self::distance(index);
                if index <= 9 {
                    let distance = base + 1 + u64::from(take!(bits));
                    self.insert(distance);
                    self.start_copy(length, distance)?;
                } else {
                    let high = u64::from(take!(bits - 4)) << 4;
                    self.phase = Phase::Low { length, base: base + 1 + high };
                }
            }
            Phase::Low { length, base } => {
                let low = if self.low_repeats != 0 {
                    self.low_repeats -= 1;
                    self.low
                } else {
                    let value = symbol!(3);
                    if value == 16 {
                        self.low_repeats = 15;
                        self.low
                    } else {
                        self.low = u64::from(value);
                        self.low
                    }
                };
                let distance = base + low;
                let length = length + u64::from(distance >= 0x2000) + u64::from(distance >= 0x40000);
                self.insert(distance);
                self.start_copy(length, distance)?;
            }
            Phase::Short { index } => {
                let (base, bits) = match index {
                    0 => (0, 2),
                    1 => (4, 2),
                    2 => (8, 3),
                    3 => (16, 4),
                    4 => (32, 5),
                    5 => (64, 6),
                    6 => (128, 6),
                    7 => (192, 6),
                    _ => unreachable!(),
                };
                let distance = base + 1 + u64::from(take!(bits));
                self.insert(distance);
                self.start_copy(2, distance)?;
            }
            Phase::Copy { distance, left } => self.copy_step(distance, left, sink)?,
            Phase::VmFirst => {
                let first = take!(8);
                self.phase = match (first & 7) + 1 {
                    7 => Phase::VmLength { first, wide: false },
                    8 => Phase::VmLength { first, wide: true },
                    n => self.vm_record(first, n as usize)?,
                };
            }
            Phase::VmLength { first, wide } => {
                let len = if wide { take!(16) as usize } else { take!(8) as usize + 7 };
                self.phase = self.vm_record(first, len)?;
            }
            Phase::VmCode { first, left } => {
                self.vm_code.push(take!(8) as u8);
                self.phase = if left == 1 {
                    self.add_filter(first)?;
                    Phase::Token
                } else {
                    Phase::VmCode { first, left: left - 1 }
                };
            }
            Phase::PpmInit | Phase::PpmChar | Phase::PpmEscape | Phase::PpmVmCode { .. } | Phase::Legacy => {
                return Err(Rar4DecodeError::State);
            }
            Phase::Complete => return Ok(false),
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;

/// How far before the end of the data UnRAR 7.30 stops taking LZ tokens when a RAR 3.x/4.x member's data ends early
/// (a missing volume): a token starting in the last 30 bytes is not decoded. Found by observation (see
/// [`Rar4Decoder::flush_decoded`]).
pub(crate) const TAIL_MARGIN: u64 = 30;

/// How many zero bytes go after the data of a member cut by the archive's end ([`Rar4Decoder::cut_short`]): enough for
/// the longest LZ token or legacy code straddling the end to decode, as UnRAR's zero fill lets it.
pub(crate) const CUT_PAD: usize = 16;

/// The most a member cut short may decode from the zeros it is read on with ([`CUT_PAD`]) before what came of them is
/// cut where UnRAR stops: past it the rest is left out. Both the whole-archive runner and a `RarSession` hold no more
/// than this, nor more than the member's declared size still allows.
pub(crate) const CUT_HELD_MAX: u64 = 64 << 20;

/// The start (in bits from the member's first packed byte) and the bytes produced before each of the latest LZ tokens:
/// enough of them to reach [`TAIL_MARGIN`] bytes back, since a token takes at least one bit.
struct TokenStarts {
    ring: [(u64, u64); 256],
    next: usize,
    len: usize,
}

impl Default for TokenStarts {
    fn default() -> Self {
        Self { ring: [(0, 0); 256], next: 0, len: 0 }
    }
}

impl TokenStarts {
    fn push(&mut self, at: u64, produced: u64) {
        self.ring[self.next] = (at, produced);
        self.next = (self.next + 1) % self.ring.len();
        self.len = (self.len + 1).min(self.ring.len());
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    /// The bytes produced before the first token that starts within [`TAIL_MARGIN`] bytes of `fetched`, the bytes fed
    /// so far; `produced` when there is none.
    fn cut(&self, fetched: u64, margin: u64, produced: u64) -> u64 {
        let size = self.ring.len();
        (0..self.len)
            .map(|back| self.ring[(self.next + size - self.len + back) % size])
            .find(|&(at, _)| (at / 8).saturating_add(margin) > fetched)
            .map_or(produced, |(_, before)| before.min(produced))
    }
}

/// A legacy engine's output: the decoder's window and sink, up to the member's end.
struct LegacyOut<'a> {
    decoder: &'a mut Rar4Decoder,
    sink: &'a mut dyn Sink,
}
impl legacy::Out for LegacyOut<'_> {
    fn put(&mut self, byte: u8) -> DecodeResult<()> {
        self.decoder.emit(byte, self.sink)
    }
    fn copy(&mut self, dist: u32, len: u32, lenient: bool) -> DecodeResult<()> {
        let d = &mut *self.decoder;
        let len = u64::from(len).min(d.expected - d.produced);
        let history = d.chain_base.checked_add(d.produced).ok_or(Rar4DecodeError::CounterOverflow)?;
        let dist = u64::from(dist);
        let reachable = dist != 0 && dist <= history && dist <= d.dictionary.len() as u64;
        if !reachable && !lenient {
            if !d.zero_fill {
                return Err(Rar4DecodeError::Malformed("match distance outside initialized history"));
            }
            // Rar4Decoder::zero_fill_history: zeros, as for RAR 1.5, but the member is never good
            d.zero_filled = true;
        }
        d.work.tick(len)?;
        for _ in 0..len {
            let byte = if reachable {
                let cursor = d.chain_base + d.produced;
                d.dictionary[((cursor - dist) & (d.dictionary.len() as u64 - 1)) as usize]
            } else {
                0
            };
            d.emit(byte, self.sink)?;
        }
        Ok(())
    }
}

/// Wrap the immutable literal vector for source/output ownership unit tests.
/// This helper cannot compress data and is absent from normal builds.
#[cfg(test)]
pub(crate) fn fixed_fixture() -> Vec<u8> {
    fn block(kind: u8, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 0, kind];
        bytes.extend(flags.to_le_bytes());
        bytes.extend(((body.len() + 7) as u16).to_le_bytes());
        bytes.extend(body);
        let crc = crate::crc32::hash(&bytes[2..]) as u16;
        bytes[..2].copy_from_slice(&crc.to_le_bytes());
        bytes
    }
    let packed = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rar4-lz/literal-a.packed"));
    let mut body = Vec::new();
    body.extend((packed.len() as u32).to_le_bytes());
    body.extend(1u32.to_le_bytes());
    body.push(3);
    body.extend(crate::crc32::hash(b"A").to_le_bytes());
    body.extend(0x50221884u32.to_le_bytes());
    body.extend([29, 0x33]);
    body.extend(1u16.to_le_bytes());
    body.extend(0o100644u32.to_le_bytes());
    body.push(b'x');
    [
        b"Rar!\x1a\x07\0".as_slice(),
        &block(0x73, 0, &[0; 6]),
        &block(0x74, 0x8000, &body),
        packed,
        &block(0x7b, 0x4000, &[]),
    ]
    .concat()
}

#[cfg(test)]
#[path = "rar4/deferred_tests.rs"]
mod deferred_tests;

#[cfg(test)]
#[path = "rar4/golden_tests.rs"]
mod golden_tests;
