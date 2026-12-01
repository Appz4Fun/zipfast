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

//! RAR 5.0 decompression (algorithm version 0), written from a behavioural specification of the format.
//!
//! The decoder is fed a file's packed bytes in whatever pieces they arrive in (one volume's part at a time) and
//! decodes every compressed block as soon as all of it is in. Decoded bytes go to a sink in file order, after any
//! filters over them have run.

use crate::error::{Error, Result};
use std::alloc::{Layout, alloc_zeroed};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::ptr;
use std::sync::Arc;

mod crc;
mod parallel;
mod resync;
use super::reader::Piece;
use parallel::{Boundary, Done, Job, OWN, Packed, Part, Pool, Slot, block_bytes};
pub(crate) use resync::resync_near_or_unguarded;
pub use resync::{NearError, NearOptions, Resync, ResyncError, ResyncNear, resync, resync_near};

/// Where decoded output goes.
pub trait Sink {
    /// The next bytes of the current file. An empty slice ends a queued file (see [`Unpacker::queue_file`]).
    fn put(&mut self, bytes: &[u8]) -> Result<()>;

    /// Whether the decoder is to work out the CRC32 of the current file's bytes and hand it to [`Sink::crc`], so
    /// that `put` needn't. The answer must not change while a file's bytes are being put.
    fn wants_crc(&self) -> bool {
        false
    }

    /// The CRC32 of all the current file's bytes, when [`Sink::wants_crc`] says so: after the last of them are put,
    /// before the empty slice that ends a queued file, and before [`Unpacker::finish`] returns.
    fn crc(&mut self, _crc: u32) {}
}

impl<F: FnMut(&[u8]) -> Result<()>> Sink for F {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self(bytes)
    }
}

pub(crate) const NC: usize = 306;
pub(crate) const DC: usize = 64;
pub(crate) const LDC: usize = 16;
pub(crate) const RC: usize = 44;
pub(crate) const BC: usize = 20;
const TABLES: usize = NC + DC + LDC + RC;
/// Zero bytes after a block's payload, so reads near its end never need a bounds check.
const PAD: usize = 32;
/// How close to the end of the data UnRAR 7.30 stops decoding a RAR 5.0 block the data ends inside (see
/// [`Unpacker::flush_cut`]); found by observation (`textvol.part1.rar`, and `text.rar` made into a first volume cut
/// at a dozen places). 7-Zip 26.06 `x -so` decodes to the end: a margin of 0.
const TAIL_MARGIN_BITS: usize = 128;
/// The least of a block (header and payload) UnRAR 7.30 decodes anything of when the data ends inside it; observed
/// as [`TAIL_MARGIN_BITS`] was.
const TAIL_BLOCK_MIN: usize = 1024;
const MAX_FILTERS: usize = 8192;
const MAX_FILTER_LEN: u64 = 0x40_0000;

/// Output is emitted at least this often (see [`Unpacker::flush_at`]). It must not be less than [`MAX_FILTER_LEN`].
const FLUSH_EVERY: u64 = MAX_FILTER_LEN;
/// How far past [`Unpacker::flush_at`] unemitted bytes the window may be written before output is emitted again:
/// the longest match, with the 32 bytes a short copy rewrites, and room to spare.
const WRITE_SLACK: u64 = 64 << 10;
/// How far past its end a short write may spill (see [`Win::spills`]).
const SPILL: u64 = 32;
/// Dictionaries up to this size get a window twice as big, so that short writes may spill (see [`window_for`]).
const ROOMY_MAX: u64 = 32 << 20;
/// Output is hashed on a helper thread straight from windows of this size up, where a stretch emitted stays in
/// place for a while: other windows are reused too soon after.
const HAND_OVER_WINDOW: usize = 4 * FLUSH_EVERY as usize;
/// The shortest stretch of a file's output that starts handing its hashing to the helper.
const HAND_OVER_MIN: usize = 64 << 10;
/// Quick literals gathered before they go to the window.
const STAGE: usize = 1024;
/// Bits of a code looked up in one step; longer codes take the slow path.
const LUT_BITS: u32 = 11;
/// The share of the main code's space (out of 1 << 16) the literals of one length must take for [`Huff::quick`].
const QUICK_SPACE: u32 = 13 << 12;
/// Codes [`Huff::run8`] reads in one round, and the bits from where a round starts to the end of the last byte it
/// reads: a round's codes and one more byte.
#[cfg(target_arch = "aarch64")]
const RUN8_ROUND: usize = 16;
#[cfg(target_arch = "x86_64")]
const RUN8_ROUND: usize = 32;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const RUN8_REACH: usize = 8 * RUN8_ROUND + 8;

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt(what)
}

/// MSB-first bits over one block's payload, followed by [`PAD`] zero bytes. Bits are taken from a 64-bit
/// accumulator that [`Bits::refill`] tops up to at least 56 bits; every read must fit in what a refill guarantees.
///
/// The decoding loops keep one in a local that nothing takes the address of, so that it lives in registers: what isn't
/// inlined takes and gives back a copy (see [`read_filter`], [`Huff::decode_slow`]).
#[derive(Clone, Copy)]
struct Bits<'a> {
    buf: &'a [u8],
    /// the next byte not yet in `acc`
    next: usize,
    /// unread bits, left-aligned; everything below the top `cnt` bits is zero
    acc: u64,
    cnt: u32,
}

impl<'a> Bits<'a> {
    fn new(buf: &'a [u8]) -> Self {
        let mut b = Bits { buf, next: 0, acc: 0, cnt: 0 };
        b.refill();
        b
    }

    /// Bits from bit `bit` of `buf` on.
    fn at(buf: &'a [u8], bit: usize) -> Self {
        let mut b = Bits { buf, next: bit / 8, acc: 0, cnt: 0 };
        b.refill();
        b.skip((bit % 8) as u32);
        b
    }

    /// At least 56 bits in the accumulator afterwards.
    #[inline(always)]
    fn refill(&mut self) {
        // the padding keeps `next + 8` inside the buffer while the position is within a symbol of the payload's end
        let bytes: [u8; 8] = self.buf[self.next..self.next + 8].try_into().unwrap();
        self.acc |= u64::from_be_bytes(bytes) >> self.cnt;
        self.next += ((63 - self.cnt) >> 3) as usize;
        self.cnt |= 56;
    }

    /// [`Self::refill`] without the bounds check, for a caller that knows at least eight bytes follow `next`.
    ///
    /// # Safety
    ///
    /// `next + 8` must not pass the end of `buf`.
    #[inline(always)]
    unsafe fn refill_inside(&mut self) {
        debug_assert!(self.next + 8 <= self.buf.len());
        // SAFETY: as the caller promises
        let bytes = unsafe { self.buf.as_ptr().add(self.next).cast::<[u8; 8]>().read_unaligned() };
        self.acc |= u64::from_be_bytes(bytes) >> self.cnt;
        self.next += ((63 - self.cnt) >> 3) as usize;
        self.cnt |= 56;
    }

    /// Bits read so far.
    #[inline(always)]
    fn pos(&self) -> usize {
        self.next * 8 - self.cnt as usize
    }

    #[inline(always)]
    fn peek16(&self) -> u32 {
        (self.acc >> 48) as u32
    }

    #[inline(always)]
    fn skip(&mut self, n: u32) {
        self.acc <<= n;
        self.cnt -= n;
    }

    /// Up to 32 bits.
    #[inline(always)]
    fn get(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = (self.acc >> (64 - n)) as u32;
        self.skip(n);
        v
    }
}

/// A canonical prefix code with a lookup table for short codes.
#[derive(Clone)]
struct Huff {
    /// symbol << 4 | length, or 0 when the code is longer than the table
    lut: Box<[u16; 1 << LUT_BITS]>,
    /// for each length, the first 16-bit left-aligned value past every code of that length or shorter
    limit: [u32; 16],
    /// for each length, the left-aligned first code of that length
    first: [u32; 16],
    /// for each length, where its symbols start in `sorted`
    start: [u16; 16],
    sorted: Vec<u16>,
    /// no codes at all
    empty: bool,
    /// the length most literals have, when it is short enough for [`Huff::quick`]; 0 otherwise
    common: u32,
    /// entries of `lut` past this are zero already
    dirty: usize,
    /// when the common length is 8: the literals of length 8 in code order, from code `first8` on. Canonical codes
    /// of one length go in symbol order, so they are the first `nlit8` codes of that length.
    lit8: Box<[u8; 256]>,
    first8: u8,
    nlit8: u16,
    /// Set before [`Self::build`] for the end of a member the archive cuts short ([`Unpacker::set_lenient`]): the code
    /// is built whatever its lengths, as UnRAR 7.30 builds it ([`LenientCode`]).
    lenient: bool,
    /// the code a lenient build made, which every code longer than the table is read with
    loose: Option<Box<LenientCode>>,
}

impl Huff {
    fn new() -> Self {
        Huff {
            lut: Box::new([0; 1 << LUT_BITS]),
            limit: [0; 16],
            first: [0; 16],
            start: [0; 16],
            sorted: Vec::new(),
            empty: true,
            common: 0,
            dirty: 1 << LUT_BITS,
            lit8: Box::new([0; 256]),
            first8: 0,
            nlit8: 0,
            lenient: false,
            loose: None,
        }
    }

    #[allow(clippy::needless_range_loop)]
    fn build(&mut self, lengths: &[u8]) -> Result<()> {
        // (a length is at most 15) the literals are counted apart too, for the guess at their common length below
        let lits = if lengths.len() >= 256 { &lengths[..256] } else { &[][..] };
        let mut by_len = [0u32; 16];
        for &l in lits {
            by_len[usize::from(l & 15)] += 1;
        }
        let mut count = by_len;
        for &l in &lengths[lits.len()..] {
            count[usize::from(l & 15)] += 1;
        }
        count[0] = 0;
        let mut kraft = 0u32;
        for (l, &c) in count.iter().enumerate().skip(1) {
            kraft += c << (16 - l);
        }
        if self.lenient {
            self.build_lenient(lengths);
            return Ok(());
        }
        self.loose = None;
        if kraft > 1 << 16 {
            return Err(corrupt("over-subscribed prefix code"));
        }
        let mut code = 0u32;
        let mut index = 0u32;
        for l in 1..16 {
            self.first[l] = code << (16 - l);
            self.start[l] = index as u16;
            code += count[l];
            index += count[l];
            self.limit[l] = code << (16 - l);
            code <<= 1;
        }
        // symbols in (length, symbol) order
        let mut next = self.start;
        self.sorted.clear();
        self.sorted.resize(index as usize, 0);
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                self.sorted[next[l as usize] as usize] = sym as u16;
                next[l as usize] += 1;
            }
        }
        self.empty = index == 0;
        // incompressible data comes out as literals nearly all of one length: worth guessing at
        by_len[0] = 0;
        let (len, n) = by_len.iter().enumerate().max_by_key(|&(l, &n)| (n, std::cmp::Reverse(l))).unwrap();
        // and worth it only when that length's literals take most of the code space, so runs of them are long: the
        // quick reads stop with a mispredicted branch at every other code, and below about four literals a run
        // (13/16 of the space) decoding codes one by one is faster
        let space = if len == 0 { 0 } else { *n << (16 - len) };
        self.common = if !lits.is_empty() && *n >= 160 && len <= LUT_BITS as usize && space >= QUICK_SPACE {
            len as u32
        } else {
            0
        };
        // canonical codes up to the table's width fill it from the start, in order; the rest belongs to longer codes
        // or to none, and is marked for the slow path
        let mut covered = 0;
        for l in 1..=LUT_BITS as usize {
            let n = count[l] as usize;
            if n == 0 {
                continue;
            }
            let from = self.start[l] as usize;
            let syms = &self.sorted[from..from + n];
            let shift = LUT_BITS as usize - l;
            let lut = &mut self.lut[covered..covered + (n << shift)];
            let tag = l as u16;
            // a code of length l covers 2^shift entries; the common spans get loops of their own
            match shift {
                0 => fill::<1>(lut, syms, tag),
                1 => fill::<2>(lut, syms, tag),
                2 => fill::<4>(lut, syms, tag),
                3 => fill::<8>(lut, syms, tag),
                4 => fill::<16>(lut, syms, tag),
                5 => fill::<32>(lut, syms, tag),
                _ => {
                    for (d, &sym) in lut.chunks_exact_mut(1 << shift).zip(syms) {
                        d.fill((sym << 4) | tag);
                    }
                }
            }
            covered += n << shift;
        }
        if covered < self.dirty {
            self.lut[covered..self.dirty].fill(0);
        }
        self.dirty = covered;
        // the literals of length 8, by their codes
        if self.common == 8 {
            let from = self.start[8] as usize;
            let n = by_len[8] as usize;
            for (slot, &sym) in self.lit8.iter_mut().zip(&self.sorted[from..from + n]) {
                *slot = sym as u8;
            }
            self.first8 = (self.first[8] >> 8) as u8;
            self.nlit8 = n as u16;
        }
        Ok(())
    }

    #[inline(always)]
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        let peek = bits.peek16();
        let entry = self.lut[(peek >> (16 - LUT_BITS)) as usize];
        if entry != 0 {
            bits.skip(u32::from(entry & 15));
            return Ok(entry >> 4);
        }
        let (sym, len) = self.decode_slow(peek)?;
        bits.skip(len);
        Ok(sym)
    }

    /// Up to six literals of the common length from one refill (seven when it is 8). All the lookups are made at once, as if every
    /// code had that length, and kept for as long as that holds. Returns them with how many there are (none when
    /// the first code isn't such a literal). Needs 56 bits in the accumulator.
    #[inline(always)]
    fn quick(&self, bits: &mut Bits<'_>) -> ([u8; 8], usize) {
        let g = self.common;
        if g == 8 {
            return self.quick8(bits);
        }
        let a = bits.acc;
        let sh = 64 - LUT_BITS;
        let at = |k: u32| self.lut[((a << (k * g)) >> sh) as usize];
        // a literal (symbol below 256, so the top four bits clear) of length g
        let hit = |e: u16| u32::from(e & 0xF00F) == g;
        let e = [at(0), at(1), at(2), at(3), at(4), at(5), 0, 0];
        let lits = e.map(|e| (e >> 4) as u8);
        if g == 0 || !hit(e[0]) {
            return (lits, 0);
        }
        // six codes fit in a refill only when they are short; four always do
        let most = if g <= 9 { 6 } else { 4 };
        let mut n = 1;
        while n < most && hit(e[n]) {
            n += 1;
        }
        bits.skip(n as u32 * g);
        (lits, n)
    }

    /// [`Huff::quick`] when the common length is 8, as it is for incompressible data: the next codes are the
    /// accumulator's top bytes, and a byte is the code of a literal of length 8 when it falls in their range. Up to
    /// seven.
    #[inline(always)]
    fn quick8(&self, bits: &mut Bits<'_>) -> ([u8; 8], usize) {
        let c = bits.acc.to_be_bytes();
        let mut lits = [0u8; 8];
        let mut n = 0;
        while n < 7 {
            let i = c[n].wrapping_sub(self.first8);
            if u16::from(i) >= self.nlit8 {
                break;
            }
            lits[n] = self.lit8[usize::from(i)];
            n += 1;
        }
        bits.skip(n as u32 * 8);
        (lits, n)
    }

    /// Literals of length 8, [`RUN8_ROUND`] at a time. Within a run of such codes the bit offset in each byte stays
    /// the same, so the next codes are the payload's bytes shifted by it; each is checked against the range of literal
    /// codes and looked up in [`Huff::lit8`] in one go. Stops before the first code that isn't one, or when the bits
    /// come within [`RUN8_REACH`] of `end_bits` or fewer than a round of `room` is left. Returns how many.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    fn run8(&self, bits: &mut Bits<'_>, end_bits: usize, out: &mut [u8], room: usize) -> usize {
        use std::arch::aarch64::*;
        let room = room.min(out.len());
        let start = bits.pos();
        let mut pos = start;
        let mut k = 0;
        if self.common != 8 || pos + RUN8_REACH > end_bits || room < RUN8_ROUND {
            return 0;
        }
        // SAFETY: round r reads 17 bytes from byte `pos / 8 + 16 r`, all before byte `end_bits / 8`, which the
        // buffer holds, and writes 16 bytes at `16 r`, inside `room`, which `out` holds
        unsafe {
            let t = self.lit8.as_ptr();
            let tables = [vld1q_u8_x4(t), vld1q_u8_x4(t.add(64)), vld1q_u8_x4(t.add(128)), vld1q_u8_x4(t.add(192))];
            let first = vdupq_n_u8(self.first8);
            let last = vdupq_n_u8((self.nlit8 - 1) as u8);
            let shift = (pos & 7) as i8;
            let (left, right) = (vdupq_n_s8(shift), vdupq_n_s8(shift - 8));
            let quarter = vdupq_n_u8(64);
            let from = bits.buf.as_ptr().add(pos / 8);
            // rounds go at fixed places, as if every code so far was a literal: nothing a round needs waits on the
            // round before, and the first that finds another code ends the run
            let rounds = ((end_bits - pos - RUN8_REACH) / (8 * RUN8_ROUND) + 1).min(room / RUN8_ROUND);
            for r in 0..rounds {
                let at = from.add(16 * r);
                let codes = vorrq_u8(vshlq_u8(vld1q_u8(at), left), vshlq_u8(vld1q_u8(at.add(1)), right));
                let i = vsubq_u8(codes, first);
                // a table of 64 entries leaves an index past it alone, so each quarter fills in only its own
                let mut lits = vqtbl4q_u8(tables[0], i);
                let i1 = vsubq_u8(i, quarter);
                lits = vqtbx4q_u8(lits, tables[1], i1);
                let i2 = vsubq_u8(i1, quarter);
                lits = vqtbx4q_u8(lits, tables[2], i2);
                lits = vqtbx4q_u8(lits, tables[3], vsubq_u8(i2, quarter));
                vst1q_u8(out.as_mut_ptr().add(16 * r), lits);
                // four bits per code, set while it is a literal's
                let ok = vcleq_u8(i, last);
                let mask = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(ok), 4)), 0);
                if mask != u64::MAX {
                    k = 16 * r + ((!mask).trailing_zeros() / 4) as usize;
                    break;
                }
                k = 16 * (r + 1);
            }
            pos += 8 * k;
        }
        if pos != start {
            *bits = Bits::at(bits.buf, pos);
        }
        k
    }

    /// [`Huff::run8`] on x86-64: with AVX2, when the processor has it, 32 codes a round; without, none.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn run8(&self, bits: &mut Bits<'_>, end_bits: usize, out: &mut [u8], room: usize) -> usize {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return 0;
        }
        // SAFETY: the processor has AVX2
        unsafe { self.run8_avx2(bits, end_bits, out, room) }
    }

    /// The rounds of [`Huff::run8`] with AVX2. There are no shifts of single bytes, so the codes come from 16-bit
    /// shifts with the bits from the neighbouring byte masked off; and no lookup in 256 bytes, so the table goes in
    /// sixteen pieces of sixteen, and each code takes its literal from the piece its high four bits name.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn run8_avx2(&self, bits: &mut Bits<'_>, end_bits: usize, out: &mut [u8], room: usize) -> usize {
        use std::arch::x86_64::*;
        let room = room.min(out.len());
        let start = bits.pos();
        let mut pos = start;
        let mut k = 0;
        if self.common != 8 || pos + RUN8_REACH > end_bits || room < RUN8_ROUND {
            return 0;
        }
        // SAFETY: round r reads 33 bytes from byte `pos / 8 + 32 r`, all before byte `end_bits / 8`, which the
        // buffer holds, and writes 32 bytes at `32 r`, inside `room`, which `out` holds; the pieces of the table are
        // inside its 256 bytes
        unsafe {
            let mut pieces = [_mm256_setzero_si256(); 16];
            for (j, piece) in pieces.iter_mut().enumerate() {
                // in both halves, since a byte shuffle stays within its half
                *piece = _mm256_broadcastsi128_si256(_mm_loadu_si128(self.lit8.as_ptr().add(16 * j).cast()));
            }
            let first = _mm256_set1_epi8(self.first8 as i8);
            let last = _mm256_set1_epi8((self.nlit8 - 1) as u8 as i8);
            let shift = (pos & 7) as u32;
            let (left, right) = (_mm_cvtsi32_si128(shift as i32), _mm_cvtsi32_si128(8 - shift as i32));
            // each byte shifted left keeps its own high bits; the next byte, shifted right, gives the low ones
            let own = _mm256_set1_epi8(((0xffu32 << shift) & 0xff) as u8 as i8);
            let next = _mm256_set1_epi8((0xffu32 >> (8 - shift)) as u8 as i8);
            let nibble = _mm256_set1_epi8(0x0f);
            let from = bits.buf.as_ptr().add(pos / 8);
            // rounds go at fixed places, as if every code so far was a literal: nothing a round needs waits on the
            // round before, and the first that finds another code ends the run
            let rounds = ((end_bits - pos - RUN8_REACH) / (8 * RUN8_ROUND) + 1).min(room / RUN8_ROUND);
            for r in 0..rounds {
                let at = from.add(RUN8_ROUND * r);
                let a = _mm256_loadu_si256(at.cast());
                let b = _mm256_loadu_si256(at.add(1).cast());
                let codes = _mm256_or_si256(
                    _mm256_and_si256(_mm256_sll_epi16(a, left), own),
                    _mm256_and_si256(_mm256_srl_epi16(b, right), next),
                );
                let i = _mm256_sub_epi8(codes, first);
                let low = _mm256_and_si256(i, nibble);
                let high = _mm256_and_si256(_mm256_srli_epi16(i, 4), nibble);
                let mut lits = _mm256_setzero_si256();
                for (j, piece) in pieces.iter().enumerate() {
                    let mine = _mm256_cmpeq_epi8(high, _mm256_set1_epi8(j as i8));
                    lits = _mm256_or_si256(lits, _mm256_and_si256(_mm256_shuffle_epi8(*piece, low), mine));
                }
                _mm256_storeu_si256(out.as_mut_ptr().add(RUN8_ROUND * r).cast(), lits);
                // a bit per code, set while it is a literal's: i no more than the last, unsigned
                let ok = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_min_epu8(i, last), i)) as u32;
                if ok != u32::MAX {
                    k = RUN8_ROUND * r + (!ok).trailing_zeros() as usize;
                    break;
                }
                k = RUN8_ROUND * (r + 1);
            }
            pos += 8 * k;
        }
        if pos != start {
            *bits = Bits::at(bits.buf, pos);
        }
        k
    }

    /// Quick literals for as long as they keep coming, into `stage`, while the bits stay at least 128 short of
    /// `end_bits` and fewer than `room` are out. Returns how many.
    #[inline(always)]
    fn quick_run(&self, bits: &mut Bits<'_>, end_bits: usize, stage: &mut [u8; STAGE + 8], room: usize) -> usize {
        let room = room.min(STAGE);
        let mut k = 0;
        if self.common == 0 {
            return 0;
        }
        let mut streak = 0u32;
        while k < room && bits.pos() + 128 <= end_bits {
            // SAFETY: 128 bits before the block's end (checked by the loop), and a block's bytes go on for PAD past it
            unsafe { bits.refill_inside() };
            let (lits, n) = self.quick(bits);
            stage[k..k + 8].copy_from_slice(&lits);
            k += n;
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            if n == 7 {
                streak += 1;
                if streak < 2 {
                    continue;
                }
                // fourteen literals of length 8 in a row, over two quick reads: a run likely long enough to be worth
                // the rounds, which cost more to start than a few quick literals do. Data where other codes come
                // every few literals loses more to rounds that end early than long runs gain.
                k += self.run8(bits, end_bits, &mut stage[k..], room.saturating_sub(k));
                streak = 0;
                continue;
            }
            streak = 0;
            if n < 5 {
                // a code of some other kind stopped them, with at least the table's width of bits still in the
                // accumulator: a literal of another length joins them, anything else ends the run
                let entry = self.lut[(bits.acc >> (64 - LUT_BITS)) as usize];
                if entry == 0 || entry >> 4 >= 256 {
                    break;
                }
                stage[k] = (entry >> 4) as u8;
                k += 1;
                bits.skip(u32::from(entry & 15));
            }
        }
        k
    }

    /// [`Self::build`] for a lenient code: the short-code table agrees with [`LenientCode`], and the literal
    /// shortcuts are off.
    fn build_lenient(&mut self, lengths: &[u8]) {
        let code = LenientCode::new(lengths.iter().map(|&l| l & 15), lengths.len());
        for (i, slot) in self.lut.iter_mut().enumerate() {
            let (sym, len) = code.decode((i << (15 - LUT_BITS)) as u32);
            *slot = if len <= LUT_BITS { (sym << 4) | len as u16 } else { 0 };
        }
        self.dirty = 1 << LUT_BITS;
        self.empty = false;
        self.common = 0;
        self.loose = Some(Box::new(code));
    }

    /// A code longer than the table, from the next 16 bits: its symbol and length.
    #[cold]
    fn decode_slow(&self, peek: u32) -> Result<(u16, u32)> {
        if let Some(code) = self.loose.as_deref() {
            return Ok(code.decode(peek >> 1));
        }
        for l in LUT_BITS as usize + 1..16 {
            if peek < self.limit[l] && peek >= self.first[l] {
                let idx = self.start[l] as u32 + ((peek - self.first[l]) >> (16 - l));
                let sym = self.sorted.get(idx as usize).copied().ok_or(corrupt("prefix code"))?;
                return Ok((sym, l as u32));
            }
        }
        Err(corrupt(if self.empty { "symbol from an empty prefix code" } else { "bit pattern matches no code" }))
    }
}

/// A prefix code as UnRAR 7.30 reads one whatever its code lengths, observed on members an archive cuts short (whose
/// last bytes decryption or the cut leaves meaningless): codes that overfill or underfill the code space still decode.
/// The codes are canonical, counted from 0 for each length whether or not they fit; the next 15 bits `w` read the
/// shortest length `n` whose codes (with every shorter one) reach past `w`, or 15 when none does, and the symbol at
/// that code's place among the symbols sorted by length and value. A place past the alphabet reads the first place,
/// and a place past the symbols there are reads symbol 0.
#[derive(Clone)]
pub(super) struct LenientCode {
    /// for each length, the first 15-bit left-aligned value past every code of that length or shorter
    limit: [u64; 16],
    /// for each length, where its symbols start in `sorted`
    start: [usize; 16],
    /// the symbols in (length, symbol) order, then zeros up to the alphabet's size
    sorted: Vec<u16>,
}

impl LenientCode {
    /// The code for `lengths` (each at most 15; 0 for a symbol without a code) of an alphabet of `alphabet` symbols.
    pub(super) fn new(lengths: impl Iterator<Item = u8> + Clone, alphabet: usize) -> Self {
        let mut count = [0usize; 16];
        for l in lengths.clone() {
            count[usize::from(l & 15)] += 1;
        }
        let (mut limit, mut start) = ([0u64; 16], [0usize; 16]);
        let (mut code, mut index) = (0u64, 0usize);
        for n in 1..16 {
            start[n] = index;
            index += count[n];
            code += count[n] as u64;
            limit[n] = code << (15 - n);
            code <<= 1;
        }
        let mut sorted = vec![0u16; alphabet.max(index).max(1)];
        let mut next = start;
        for (sym, l) in lengths.enumerate() {
            let l = usize::from(l & 15);
            if l != 0 {
                sorted[next[l]] = sym as u16;
                next[l] += 1;
            }
        }
        sorted.truncate(alphabet.max(1));
        LenientCode { limit, start, sorted }
    }

    /// The symbol and the length of the code the next 15 bits `w` start with.
    pub(super) fn decode(&self, w: u32) -> (u16, u32) {
        let w = u64::from(w & 0x7fff);
        let n = (1..15).find(|&n| w < self.limit[n]).unwrap_or(15);
        let place = self.start[n] as u64 + (w.saturating_sub(self.limit[n - 1]) >> (15 - n));
        let place = usize::try_from(place).ok().filter(|&p| p < self.sorted.len()).unwrap_or(0);
        (self.sorted[place], n as u32)
    }
}

/// Each symbol's entry, `SPAN` times over, in order.
#[inline(always)]
fn fill<const SPAN: usize>(lut: &mut [u16], syms: &[u16], tag: u16) {
    for (d, &sym) in lut.as_chunks_mut::<SPAN>().0.iter_mut().zip(syms) {
        *d = [(sym << 4) | tag; SPAN];
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterKind {
    Delta(u8),
    E8,
    E8E9,
    Arm,
}

#[derive(Clone, Copy, Debug)]
struct Filter {
    /// file-relative output position
    start: u64,
    len: u64,
    kind: FilterKind,
}

/// The four prefix codes a block's symbols are read with.
#[derive(Clone)]
struct Tables {
    main: Huff,
    dist: Huff,
    low: Huff,
    rep: Huff,
}

/// Every code length a block's tables give, main table first.
type Lengths = [u8; TABLES];

impl Tables {
    fn empty() -> Tables {
        Tables { main: Huff::new(), dist: Huff::new(), low: Huff::new(), rep: Huff::new() }
    }

    fn build(&mut self, lens: &Lengths) -> Result<()> {
        self.build_as(lens, false)
    }

    /// [`Self::build`], lenient as [`Huff::lenient`] says when `lenient`.
    fn build_as(&mut self, lens: &Lengths, lenient: bool) -> Result<()> {
        for huff in [&mut self.main, &mut self.dist, &mut self.low, &mut self.rep] {
            huff.lenient = lenient;
        }
        self.main.build(&lens[..NC])?;
        self.dist.build(&lens[NC..NC + DC])?;
        self.low.build(&lens[NC + DC..NC + DC + LDC])?;
        self.rep.build(&lens[NC + DC + LDC..])
    }
}

/// A decoded operation. Literals travel separately; `Lits` says how many come next.
#[derive(Clone, Copy, Debug)]
enum Tok {
    Lits(u32),
    /// `offset` is from the file position the filter record was read at
    Filter {
        offset: u64,
        len: u64,
        kind: FilterKind,
    },
    Last,
    Rep {
        k: u8,
        len: u32,
    },
    Match {
        len: u32,
        dist: u64,
    },
}

/// Packed bytes that may wait with the workers before the calling thread stops handing them more. A worker's
/// tokens for a block stay within [`parallel::BUDGET`] times its packed size, so this also bounds their memory.
const MAX_QUEUED: usize = 32 << 20;

/// Blocks are handed to workers in runs of about this many packed bytes.
const JOB_BYTES: usize = 256 << 10;

/// Big files are decoded on worker threads from this size up, unless told otherwise.
const PARALLEL_MIN: u64 = 4 << 20;

/// The decoder's state. A solid stream keeps one of these across files.
pub struct Unpacker {
    window: Vec<u8>,
    mask: u64,
    /// the farthest back a match may reach
    reach: u64,
    /// bytes decoded in the whole stream
    sp: u64,
    /// `sp` when the current file started
    file_base: u64,
    /// bytes of the current file emitted to the sink
    emitted: u64,
    /// the current file's declared size, None when unknown
    size: Option<u64>,
    size_failure: Option<(u64, u64)>,
    /// [`Self::set_zero_fill`]: a match reaching past the history writes zeros instead of failing
    zero_fill: bool,
    /// a match of the current file was zero-filled ([`Self::take_zero_filled`])
    zero_filled: bool,
    /// [`Self::write_to_size`]: a file found running past its declared size first has its output up to that size
    /// emitted
    write_to_size: bool,
    tables_ready: bool,
    /// the code lengths the next block without tables is read with, which a worker may still be reading, and the
    /// lengths `tables` was last built from
    slot: Arc<Slot>,
    built: Option<Arc<Slot>>,
    /// the code the lengths themselves are read with, kept so each block needn't allocate one
    pre: Huff,
    tables: Arc<Tables>,
    history: [u64; 4],
    last_len: u32,
    filters: Vec<Filter>,
    /// filtered output for one filter at a time, and the delta filter's second buffer
    scratch: Vec<u8>,
    scratch_delta: Vec<u8>,
    /// packed bytes not yet decoded: always the start of a block
    input: Vec<u8>,
    /// a whole block copied out with zero padding after it, when nothing follows it to pad it
    padded: Vec<u8>,
    /// set by [`Unpacker::resume_at`]: the bytes after the block flagged last are the encrypted stream's padding, not
    /// packed data, so feeding stops there
    stop_at_last: bool,
    /// set by [`Unpacker::resume_in_stream`]: matches with any output at or past `floor_from` may not copy from before
    /// `floor`, where the window may hold output a filter the restart never saw changed (0: no floor)
    floor: u64,
    floor_from: u64,
    /// set by [`Unpacker::resume_seeded`]: the window was seeded from held plaintext; a match the floor refuses is
    /// noted and decoded anyway (unless strict), and so is the first filter met
    seed: Option<Box<SeedState>>,
    /// the block flagged last has been decoded and `stop_at_last` is set: later bytes are dropped
    ended: bool,
    /// set by [`Unpacker::resume_at`]: known plaintext the output must equal until it is past the reach of any filter
    /// declared before the restart; a difference is an error before the bytes reach the sink
    verify: Option<Box<Verify>>,
    /// worker threads for big files; 0 decodes everything on the calling thread
    threads: usize,
    /// the smallest file decoded on workers
    parallel_min: u64,
    /// whether the current file's blocks go to workers
    parallel: bool,
    pool: Option<Pool>,
    /// blocks gathered for the next job
    batch: Job,
    /// jobs handed to workers, and jobs applied to the window, both counted over the decoder's life
    submitted: u64,
    applied: u64,
    /// packed bytes of the jobs not yet applied
    queued: usize,
    /// blocks a worker stopped early on, at its memory budget, and this thread finished
    resumed: u64,
    /// finished jobs waiting for the ones before them
    ready: BTreeMap<u64, Done>,
    /// finished jobs, for their buffers
    spare: Vec<Job>,
    /// files queued behind the one before, and how many of those have begun in the window, both over the decoder's
    /// life
    files_queued: u64,
    files_begun: u64,
    /// [`Self::settle`] waits for the workers until this many queued files have begun
    files_goal: u64,
    /// the current file's CRC32, when the sink wants it
    crc: crc::FileCrc,
    /// the smallest window, and the shortest stretch, whose hashing goes to the helper ([`HAND_OVER_WINDOW`],
    /// [`HAND_OVER_MIN`])
    hand_over_window: usize,
    hand_over_min: usize,
    /// filters run so far whose output the window may still hold, when a feed decoder wants checkpoints
    /// ([`Self::record_filters`]): stream offsets
    seen: Option<Vec<SeenFilterRec>>,
    /// [`crate::extract::UnverifiedOutput::Emit`] ([`Self::track_tail`]): the symbols in the last
    /// [`TAIL_MARGIN_BITS`] of the latest block decoded (on this thread, or marked by a worker: `Job::marks`), as
    /// (bits from the symbol's start to the end of the block's payload, output position before it), and that block's
    /// payload bits
    tail: Option<Box<TailSymbols>>,
    /// [`Self::flush_cut`]'s rule: symbols starting within this many bits of the data's end are left out, and a
    /// block of which fewer bytes came is not decoded ([`TAIL_MARGIN_BITS`] and [`TAIL_BLOCK_MIN`], or none of either
    /// after [`Self::set_cut_short`])
    cut_rule: (usize, usize),
    /// [`Self::set_lenient`]
    lenient: bool,
}

/// See `Unpacker::tail`.
type TailSymbols = (Vec<(usize, u64)>, usize);

impl Drop for Unpacker {
    fn drop(&mut self) {
        // the helper is done with the window before it goes
        self.crc.reset();
    }
}

/// A stream's window: its size (a power of two), and how far back into it a match may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub size: u64,
    pub reach: u64,
}

impl Window {
    /// A window of `size` bytes that matches may reach all the way back into.
    pub fn full(size: u64) -> Self {
        Window { size, reach: size }
    }
}

#[derive(Debug)]
pub(crate) enum WindowError {
    InvalidDictionary(u64),
    Size(u64),
    Capacity(u64),
    Allocation(u64),
}

impl WindowError {
    pub(crate) fn into_legacy(self) -> Error {
        Error::Unsupported(match self {
            Self::InvalidDictionary(dictionary) => format!("dictionary size {dictionary}"),
            Self::Size(_) => "dictionary too large".into(),
            Self::Capacity(window) | Self::Allocation(window) => format!("can't allocate a {window} byte window"),
        })
    }

    pub(crate) fn detailed(self, scope: crate::error::RarScope) -> crate::error::RarFault {
        use crate::error::{RarFailure, RarFault, RarIntegrityReason, RarPasswordEvidence, RarResource};
        let failure = match self {
            Self::InvalidDictionary(requested) => RarFailure::integrity(
                scope,
                RarIntegrityReason::InvalidDictionary { requested },
                RarPasswordEvidence::NotEncrypted,
                false,
            ),
            Self::Size(requested) | Self::Capacity(requested) => RarFailure::Limit {
                resource: RarResource::DictionarySize,
                requested: Some(requested),
                allowed: Some(isize::MAX as u64),
            },
            Self::Allocation(requested) => RarFailure::Limit {
                resource: RarResource::DictionaryAllocation,
                requested: Some(requested),
                allowed: None,
            },
        };
        RarFault::new(failure, self.into_legacy())
    }
}

/// The window a file needs. Matches reach back as far as its declared dictionary, or no further than the file when
/// nothing before or after it can refer back into it. Short writes may spill (`Win::spills`) where the window is
/// longer than that reach by `SPILL` (32) or more: a file on its own gets twice its size anyway, because a filter may
/// cover up to half the window and a filter may cover the whole file, and one of up to the dictionary gets that
/// much. Longer streams get twice the dictionary, where that costs no more than `ROOMY_MAX` (32 MiB) extra.
pub fn window_for(dictionary: u64, unpacked: Option<u64>, solid_stream: bool) -> Result<Window> {
    window_for_detailed(dictionary, unpacked, solid_stream).map_err(WindowError::into_legacy)
}

pub(crate) fn window_for_detailed(
    dictionary: u64,
    unpacked: Option<u64>,
    solid_stream: bool,
) -> std::result::Result<Window, WindowError> {
    if dictionary == 0 || !dictionary.is_power_of_two() {
        return Err(WindowError::InvalidDictionary(dictionary));
    }
    if let Some(size) = unpacked
        && !solid_stream
    {
        // bounded by the dictionary first, so an absurd stated size can't overflow the rounding
        if let Some(need) = size
            .min(dictionary)
            .max(1)
            .checked_mul(2)
            .and_then(u64::checked_next_power_of_two)
            .map(|need| need.max(128 * 1024))
            .filter(|&need| need <= dictionary)
        {
            return Ok(Window { size: need, reach: need / 2 });
        }
        if dictionary.checked_sub(SPILL).is_some_and(|reach| size <= reach) {
            return Ok(Window { size: dictionary, reach: size });
        }
    }
    let size = if dictionary <= ROOMY_MAX { dictionary * 2 } else { dictionary };
    Ok(Window { size, reach: dictionary })
}

impl Unpacker {
    /// A fresh stream with the window `window`.
    pub fn new(window: Window) -> Result<Self> {
        Self::new_detailed(window).map_err(WindowError::into_legacy)
    }

    pub(crate) fn new_detailed(window: Window) -> std::result::Result<Self, WindowError> {
        let Window { size: window, reach } = window;
        assert!(window.is_power_of_two() && reach <= window, "window {window}, reach {reach}");
        let size = usize::try_from(window).map_err(|_| WindowError::Size(window))?;
        let layout = Layout::array::<u8>(size).map_err(|_| WindowError::Capacity(window))?;
        // The allocator can supply zeroed pages without the decoder touching every page up front.
        // SAFETY: The power-of-two window size is nonzero and the layout passed its size check.
        let allocation = unsafe { alloc_zeroed(layout) };
        if allocation.is_null() {
            return Err(WindowError::Allocation(window));
        }
        // SAFETY: The global allocator returned size initialized bytes with u8 alignment.
        // Vec takes ownership and uses the same layout when it frees the allocation.
        let window_bytes = unsafe { Vec::from_raw_parts(allocation, size, size) };
        Ok(Unpacker {
            window: window_bytes,
            mask: window - 1,
            reach,
            sp: 0,
            file_base: 0,
            emitted: 0,
            size: None,
            size_failure: None,
            zero_fill: false,
            zero_filled: false,
            write_to_size: false,
            tables_ready: false,
            slot: Slot::filled(None),
            built: None,
            pre: Huff::new(),
            tables: Arc::new(Tables::empty()),
            history: [0; 4],
            last_len: 0,
            filters: Vec::new(),
            scratch: Vec::new(),
            scratch_delta: Vec::new(),
            input: Vec::new(),
            padded: Vec::new(),
            stop_at_last: false,
            floor: 0,
            floor_from: u64::MAX,
            seed: None,
            ended: false,
            verify: None,
            threads: default_threads(),
            parallel_min: PARALLEL_MIN,
            parallel: false,
            pool: None,
            batch: Job::default(),
            submitted: 0,
            applied: 0,
            queued: 0,
            resumed: 0,
            ready: BTreeMap::new(),
            spare: Vec::new(),
            files_queued: 0,
            files_begun: 0,
            files_goal: 0,
            crc: crc::FileCrc::with_helper(default_threads() > 0),
            hand_over_window: HAND_OVER_WINDOW,
            hand_over_min: HAND_OVER_MIN,
            seen: None,
            tail: None,
            cut_rule: (TAIL_MARGIN_BITS, TAIL_BLOCK_MIN),
            lenient: false,
        })
    }

    /// How many worker threads big files are decoded on (0 for none), and from what file size.
    pub fn set_threads(&mut self, threads: usize, min_size: u64) {
        self.discard_in_flight();
        // the CRC helper is one more thread at work beside the decoder's, so it goes with them
        self.crc.reset();
        self.crc.helper = if threads > 0 { crc::Helper::Thread } else { crc::Helper::Off };
        if threads != self.threads {
            self.pool = None;
        }
        self.threads = threads;
        self.parallel_min = min_size;
        self.parallel = self.wants_parallel();
    }

    /// Worker threads big files are decoded on.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// The smallest file decoded on workers.
    pub fn parallel_min(&self) -> u64 {
        self.parallel_min
    }

    fn wants_parallel(&self) -> bool {
        self.threads > 0 && self.size.is_none_or(|s| s >= self.parallel_min)
    }

    pub fn window_size(&self) -> u64 {
        self.mask + 1
    }

    /// The farthest back a match may reach.
    pub fn reach(&self) -> u64 {
        self.reach
    }

    /// Whether this decoder can take a stream that needs the window `window` (see [`Self::restart`]): its own is big
    /// enough, and not so much bigger that keeping it wastes memory. Reusing one saves allocating a window for every
    /// file.
    pub fn fits(&self, window: Window) -> bool {
        let have = self.window_size();
        have >= window.size && have <= window.size.saturating_mul(4).max(4 << 20)
    }

    /// Decodes the current file's blocks on the workers whatever its size, when there are any: for a file that
    /// [`Self::queue_file`] will follow.
    pub fn force_parallel(&mut self) {
        self.parallel = self.threads > 0;
    }

    /// Decodes the current file on the calling thread whatever its size: for a file whose blocks
    /// [`Self::track_tail`] must follow. Call it before the file's first byte is fed ([`Self::reset`],
    /// [`Self::restart`] and [`Self::next_file`] leave nothing with the workers); the next file decides again.
    pub(crate) fn serial_file(&mut self) {
        self.parallel = false;
    }

    /// Starts the next file of a solid stream without waiting for the one before: its blocks may still be with the
    /// workers. Where the files meet, the earlier one is checked as [`Self::finish`] would, then the sink is called
    /// with an empty slice; the sink is never called with one otherwise. The earlier file's errors come out of later
    /// calls, in stream order, and a caller tells whose they are by the empty slices it has seen. The blocks before
    /// must have gone to the workers ([`Self::force_parallel`]), and so do this file's.
    pub fn queue_file(&mut self, size: Option<u64>) {
        debug_assert!(self.parallel, "queued files are decoded on the workers");
        let boundary = Boundary { size, truncated: !self.input.is_empty() };
        self.input.clear();
        // a resumed file stopped taking input at its last block; this file's blocks come next
        self.ended = false;
        let at = self.batch.buf.len();
        self.batch.parts.push(Part {
            at,
            src: OWN,
            end_bits: 0,
            read_tables: false,
            slot: Arc::clone(&self.slot),
            boundary: Some(boundary),
        });
        self.files_queued += 1;
        self.parallel = self.threads > 0;
    }

    /// Decodes until no more than `behind` queued files are still waiting for the ones before them to end.
    pub fn catch_up(&mut self, behind: u64, sink: &mut dyn Sink) -> Result<()> {
        self.files_goal = self.files_queued.saturating_sub(behind);
        if self.files_begun < self.files_goal {
            self.send_batch();
        }
        let r = self.settle(u64::MAX, sink);
        self.files_goal = 0;
        self.flush_to_size(r, sink)
    }

    /// Starts the next file of a solid stream: the window, tables and history carry on.
    pub fn next_file(&mut self, size: Option<u64>) {
        self.discard_in_flight();
        self.crc.reset();
        self.file_base = self.sp;
        self.emitted = 0;
        self.size = size;
        self.size_failure = None;
        self.zero_filled = false;
        self.filters.clear();
        self.input.clear();
        // a resumed member ended at its last block; the next file of the solid stream has its own blocks, and the
        // known plaintext was the earlier file's
        self.ended = false;
        self.verify = None;
        self.parallel = self.wants_parallel();
    }

    /// Stops decoding at the block flagged last, dropping later bytes: an encrypted member's packed stream runs on
    /// to its cipher block's end, past the last block. [`Self::reset`] turns this off again.
    pub(crate) fn stop_at_last_block(&mut self) {
        self.stop_at_last = true;
    }

    /// For a decoder from [`Self::resume_seeded`]: the most telling sign so far that its output may be wrong (a copy
    /// from before the held plaintext, then an unguarded restart, then a filter met, then a copy from unproven
    /// output); None while there is
    /// none, and for any other decoder. See [`Self::seed_suspects`] for the first of each kind.
    pub fn seed_suspect(&self) -> Option<SeedSuspect> {
        self.seed.as_deref().and_then(|s| s.suspects().next())
    }

    /// For a decoder from [`Self::resume_seeded`]: the first suspect of each kind, the most telling first.
    pub fn seed_suspects(&self) -> Vec<SeedSuspect> {
        self.seed.as_deref().map(|s| s.suspects().collect()).unwrap_or_default()
    }

    /// For a decoder from [`Self::resume_seeded`]: whether its window was proven to need no filter it did not see, so
    /// its output is as checked as a [`Self::resume_in_stream`] decoder's. None for any other decoder.
    pub fn seed_checked(&self) -> Option<bool> {
        self.seed.as_deref().map(|s| s.checked)
    }

    /// [`Self::reset`] for a stream that needs the window `window`, which this decoder [`fits`](Self::fits).
    pub fn restart(&mut self, window: Window, size: Option<u64>) {
        assert!(self.fits(window), "{window:?} in a window of {}", self.window_size());
        self.reset(size);
        self.reach = window.reach;
    }

    /// Starts a file that stands alone in a stream this decoder already decoded into: everything resets.
    pub fn reset(&mut self, size: Option<u64>) {
        // no match may reach before the stream's first byte, so old window contents are never read
        self.sp = 0;
        self.tables_ready = false;
        self.history = [0; 4];
        self.last_len = 0;
        // ordinary decoding again, until resume_at says otherwise
        self.stop_at_last = false;
        self.floor = 0;
        self.floor_from = u64::MAX;
        self.seed = None;
        self.next_file(size);
    }

    /// How much unemitted output the window may hold before it is emitted. No more than half the window, so a
    /// match never overwrites output not yet emitted, and no more than [`FLUSH_EVERY`], so the output is still in
    /// cache when the sink reads it. Never less than a filter's longest range, which is emitted only once it is
    /// whole, so decoding can always reach the end of one.
    fn flush_at(&self) -> u64 {
        (self.window_size() / 2).min(FLUSH_EVERY)
    }

    fn op(&self) -> u64 {
        self.sp - self.file_base
    }

    /// Hands a block to the workers. A worker reads its code lengths, builds the tables and reads its symbols; the
    /// tokens are applied to the window in order by [`Self::settle`]. Later blocks without tables of their own wait
    /// for the lengths, on the worker that has them.
    fn submit(
        &mut self,
        buf: &[u8],
        shared: Option<(&Arc<Piece>, usize)>,
        payload: usize,
        flags: u8,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        let valid_bits = usize::from(flags & 7) + 1;
        let end_bits = if payload == 0 { 0 } else { (payload - 1) * 8 + valid_bits };
        let read_tables = flags & 0x80 != 0;
        if !read_tables {
            if payload == 0 {
                return Ok(());
            }
            if !self.tables_ready {
                // an earlier block's error comes first
                self.settle(0, sink)?;
                return Err(corrupt("block without tables at the start of a stream"));
            }
        }
        if read_tables {
            self.slot = Slot::pending();
            self.tables_ready = true;
        }
        // a block in a shared piece stays there; any other is copied in
        let (src, at) = match shared {
            Some((piece, at)) => (self.batch.share(piece), at),
            None => {
                let at = self.batch.buf.len();
                self.batch.buf.extend_from_slice(&buf[..payload + PAD]);
                (OWN, at)
            }
        };
        self.batch.packed += payload + PAD;
        self.batch.parts.push(Part { at, src, end_bits, read_tables, slot: Arc::clone(&self.slot), boundary: None });
        if self.batch.packed >= JOB_BYTES {
            self.send_batch();
            self.settle(4 * self.threads as u64, sink)?;
        }
        Ok(())
    }

    /// Hands the blocks gathered so far to a worker.
    fn send_batch(&mut self) {
        if self.batch.parts.is_empty() {
            return;
        }
        let pool = self.pool.get_or_insert_with(|| Pool::new(self.threads));
        let mut job = std::mem::replace(&mut self.batch, self.spare.pop().unwrap_or_default());
        self.batch.clear();
        job.seq = self.submitted;
        job.tails = self.tail.is_some();
        self.queued += job.packed;
        pool.submit(job);
        self.submitted += 1;
    }

    /// Applies finished jobs in order until no more than `max` are still with the workers; with `max` 0 the blocks
    /// still being gathered go first. The first error in stream order is returned; after one, the rest are collected
    /// and dropped.
    fn settle(&mut self, max: u64, sink: &mut dyn Sink) -> Result<()> {
        if max == 0 {
            self.send_batch();
        }
        let mut max = max;
        let mut failed = None;
        loop {
            while let Some(done) = self.ready.remove(&self.applied) {
                self.applied += 1;
                let Done { mut job, result, tables } = done;
                self.queued -= job.packed;
                if failed.is_none() {
                    let mut applied = self.apply_job(&job, sink).and(result);
                    // the worker stopped at its memory budget: the rest of the job is decoded here
                    if let Ok(Some((part, bit))) = applied {
                        self.resumed += 1;
                        applied = self.resume(&job, part, bit, tables, sink).map(|()| None);
                    }
                    if let Err(e) = applied {
                        failed = Some(e);
                        max = 0;
                    }
                }
                // the pieces it shares go back to be read into again
                job.clear();
                self.spare.push(job);
            }
            let in_flight = self.submitted - self.applied;
            if in_flight == 0 {
                break;
            }
            let Some(pool) = self.pool.as_ref() else { break };
            let done = if in_flight <= max && self.queued <= MAX_QUEUED && self.files_begun >= self.files_goal {
                // take what's finished, but don't wait
                match pool.try_next() {
                    Some(done) => done,
                    None => break,
                }
            } else {
                pool.next()
            };
            self.ready.insert(done.job.seq, done);
        }
        failed.map_or(Ok(()), Err)
    }

    /// Decodes the rest of a job a worker stopped at its budget: block `part` from `bit` on, with `tables`, then the
    /// blocks after it.
    fn resume(
        &mut self,
        job: &Job,
        part: usize,
        bit: usize,
        mut tables: Arc<Tables>,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        for (i, p) in job.parts.iter().enumerate().skip(part) {
            if let Some(b) = p.boundary {
                self.end_file(b, sink)?;
                continue;
            }
            let buf = block_bytes(&job.buf, &job.shared, p);
            let mut bits = if i == part { Bits::at(buf, bit) } else { Bits::new(buf) };
            if let Some(tail) = self.tail.as_mut().filter(|_| i > part) {
                // a block the worker didn't reach: its last symbols are noted here (the one it stopped in keeps the
                // marks it made, see apply_job)
                tail.0.clear();
                tail.1 = p.end_bits.div_ceil(8) * 8;
            }
            if i > part && p.read_tables {
                let lens = read_lengths(&mut self.pre, &mut bits, p.end_bits)?;
                let mut t = Tables::empty();
                t.build(&lens)?;
                tables = Arc::new(t);
            }
            self.decode_rest(&mut bits, p.end_bits, &tables, sink)?;
        }
        Ok(())
    }

    /// An error found reading ahead of the workers waits for theirs: an earlier block's error comes first.
    fn ordered<T>(&mut self, r: Result<T>, sink: &mut dyn Sink) -> Result<T> {
        if r.is_err() && (self.submitted > self.applied || !self.batch.parts.is_empty()) {
            self.settle(0, sink)?;
        }
        r
    }

    /// Waits out blocks still with the workers and drops them: the file they belong to was abandoned. The blocks
    /// being gathered go to the workers too, since later blocks may wait on the lengths they carry.
    fn discard_in_flight(&mut self) {
        self.send_batch();
        while self.applied < self.submitted {
            if !self.ready.contains_key(&self.applied) {
                let Some(pool) = self.pool.as_ref() else { break };
                let done = pool.next();
                self.ready.insert(done.job.seq, done);
                continue;
            }
            if let Some(Done { mut job, .. }) = self.ready.remove(&self.applied) {
                self.queued -= job.packed;
                job.clear();
                self.spare.push(job);
            }
            self.applied += 1;
        }
        self.applied = self.submitted;
        self.ready.clear();
        self.queued = 0;
    }

    /// A job's tokens, part by part, with the file boundaries between them, as far as the worker got.
    fn apply_job(&mut self, job: &Job, sink: &mut dyn Sink) -> Result<()> {
        let mut from = (0, 0);
        let mut marks = job.marks.iter().peekable();
        for (i, (p, &to)) in job.parts.iter().zip(&job.ends).enumerate() {
            if let Some(b) = p.boundary {
                self.end_file(b, sink)?;
            }
            if let Some(tail) = self.tail.as_mut()
                && p.boundary.is_none()
            {
                // Self::track_tail: the symbols the worker marked near the block's end, with the output before each
                tail.0.clear();
                tail.1 = p.end_bits.div_ceil(8) * 8;
                while let Some(&&(_, (left, tok, lit))) = marks.peek().filter(|&&&(part, _)| part == i) {
                    marks.next();
                    // a mark lies within the part's tokens; a damaged job's marks are only checked, not trusted
                    if !(from.0 <= tok && tok <= to.0 && from.1 <= lit && lit <= to.1) {
                        continue;
                    }
                    self.apply(&job.toks[from.0..tok], &job.filters, &job.lits[from.1..lit], sink)?;
                    from = (tok, lit);
                    if let Some(tail) = self.tail.as_mut() {
                        tail.0.push((left, self.sp));
                    }
                }
            }
            self.apply(&job.toks[from.0..to.0], &job.filters, &job.lits[from.1..to.1], sink)?;
            from = to;
        }
        Ok(())
    }

    /// Where one queued file ends and the next begins: the first is checked and done with.
    fn end_file(&mut self, b: Boundary, sink: &mut dyn Sink) -> Result<()> {
        if b.truncated {
            return Err(Error::Truncated);
        }
        self.check_end(sink)?;
        sink.put(&[])?;
        // the known plaintext a resumed file was checked against was that file's
        self.verify = None;
        self.crc.reset();
        self.files_begun += 1;
        self.file_base = self.sp;
        self.emitted = 0;
        self.size = b.size;
        Ok(())
    }

    pub(crate) fn take_size_failure(&mut self) -> Option<(u64, u64)> {
        self.size_failure.take()
    }

    /// [`crate::extract::UnverifiedOutput::Emit`]: a match whose distance reaches past the stream's start (the
    /// history decoded so far) or past the window's reach writes as many zeros as it is long and decoding goes on, as
    /// UnRAR 7.30 decodes it, instead of failing; the file is then never good ([`Self::take_zero_filled`]). UnRAR
    /// reaches [`zero_fill_dictionary`] back: give the decoder a window for that ([`window_for`]).
    pub(crate) fn set_zero_fill(&mut self, on: bool) {
        self.zero_fill = on;
    }

    /// Whether a match of the current file was zero-filled ([`Self::set_zero_fill`]), clearing it.
    pub(crate) fn take_zero_filled(&mut self) -> bool {
        std::mem::take(&mut self.zero_filled)
    }

    /// Emits the rest of the current file and checks it ended where it should, then hands the sink the file's
    /// CRC32 if it wants it.
    fn check_end(&mut self, sink: &mut dyn Sink) -> Result<()> {
        // what is left is hashed here, since the CRC is needed now
        let ended = self.flush_to(false, sink).and_then(|()| {
            if !self.filters.is_empty() {
                return Err(corrupt("a filter runs past the end of the file"));
            }
            match self.size {
                Some(size) if self.emitted != size => {
                    self.size_failure = Some((size, self.emitted));
                    Err(corrupt("decoded size differs from the header"))
                }
                _ => Ok(()),
            }
        });
        if ended.is_ok() && sink.wants_crc() {
            sink.crc(self.crc.finish());
        } else {
            // nothing of this file's is hashed into the next's, even if decoding goes on after a failure
            self.crc.reset();
        }
        ended
    }

    /// Whether short writes may spill (see [`Win::spills`]).
    fn spills(&self) -> bool {
        self.window_size() - self.reach >= SPILL
    }

    /// Some of a block's tokens, applied to the window with the same checks the decoding loop makes.
    fn apply(
        &mut self,
        toks: &[Packed],
        filters: &[parallel::FilterFields],
        lits: &[u8],
        sink: &mut dyn Sink,
    ) -> Result<()> {
        // the loop is built for each, so it doesn't ask on every write
        if self.spills() {
            self.apply_with::<true>(toks, filters, lits, sink)
        } else {
            self.apply_with::<false>(toks, filters, lits, sink)
        }
    }

    /// [`Self::apply`], with short writes spilling if `SPILLS`.
    fn apply_with<const SPILLS: bool>(
        &mut self,
        toks: &[Packed],
        filters: &[parallel::FilterFields],
        lits: &[u8],
        sink: &mut dyn Sink,
    ) -> Result<()> {
        let flush_at = self.flush_at();
        let size_end = self.size.map_or(u64::MAX, |s| self.file_base.saturating_add(s));
        // The stream position, the distance history and the window are kept in locals: any write into the window
        // might be to a field of `self` as far as the compiler knows, so read through `self` they would be loaded
        // again after every write. They go back before a flush, which reads them, and at the end.
        let (mut sp, mut history, mut last_len) = (self.sp, self.history, self.last_len);
        // SAFETY: the window is neither resized nor freed while this runs, and the pointer is taken again after
        // every flush, which reads the window through `self`
        let (mut floor, mut floor_from) = (self.floor, self.floor_from);
        let mut win = unsafe { Win::detached(&mut self.window) }.reaching(self.reach).floored(floor, floor_from);
        // output past this is emitted before more is decoded
        let mut stop = self.file_base + self.emitted + flush_at;
        let mut li = 0usize;
        let ended = 'apply: {
            for &packed in toks {
                let tok = packed.get(filters);
                if sp > stop {
                    self.sp = sp;
                    if let Err(e) = self.flush(sink) {
                        break 'apply Err(e);
                    }
                    stop = self.file_base + self.emitted + flush_at;
                    // SAFETY: as above
                    win = unsafe { Win::detached(&mut self.window) }.reaching(self.reach).floored(floor, floor_from);
                }
                match tok {
                    Tok::Lits(n) if sp + u64::from(n) <= (stop + 1).min(size_end) => {
                        // the common case: the run fits before the next flush and the file's end
                        put_from::<SPILLS>(win, sp, lits, li, n as usize);
                        sp += u64::from(n);
                        li += n as usize;
                    }
                    Tok::Lits(n) => {
                        let mut n = n as usize;
                        while n > 0 {
                            if sp > stop {
                                self.sp = sp;
                                if let Err(e) = self.flush(sink) {
                                    break 'apply Err(e);
                                }
                                stop = self.file_base + self.emitted + flush_at;
                                // SAFETY: as above
                                win = unsafe { Win::detached(&mut self.window) }
                                    .reaching(self.reach)
                                    .floored(floor, floor_from);
                            }
                            if sp >= size_end {
                                self.size_failure =
                                    self.size.map(|size| (size, (sp - self.file_base).saturating_add(n as u64)));
                                break 'apply Err(corrupt("more data than the header says"));
                            }
                            let room = (stop + 1).min(size_end).saturating_sub(sp);
                            let take = n.min(usize::try_from(room).unwrap_or(usize::MAX));
                            if take == 0 {
                                break 'apply Err(corrupt("the window can't hold the pending output"));
                            }
                            put_from::<SPILLS>(win, sp, lits, li, take);
                            sp += take as u64;
                            li += take;
                            n -= take;
                        }
                    }
                    Tok::Filter { offset, len, kind } => {
                        let window = self.window_size();
                        if let Some(seed) = self.seed.as_deref_mut() {
                            seed.note_filter(sp - self.file_base);
                        }
                        if let Err(e) = add_filter(&mut self.filters, sp - self.file_base, offset, len, kind, window) {
                            break 'apply Err(e);
                        }
                    }
                    _ => {
                        if let Some((len, d)) = resolve(tok, &mut history, &mut last_len) {
                            let mut copied = copy::<SPILLS>(win, sp, len, d, size_end);
                            if matches!(copied, Err(MatchCopyError::Distance)) && self.zero_fill {
                                self.zero_filled = true;
                                let end = fill_zeros(win, sp, len, size_end);
                                if end == sp + u64::from(len) {
                                    sp = end;
                                    continue;
                                }
                                self.size_failure =
                                    self.size.map(|size| (size, (sp - self.file_base).saturating_add(u64::from(len))));
                                sp = end;
                                break 'apply Err(MatchCopyError::Size.into_legacy());
                            }
                            if matches!(copied, Err(MatchCopyError::Floor))
                                && let Some(seed) = self.seed.as_deref_mut().filter(|s| !s.strict)
                            {
                                // a seeded decoder notes the copy and goes on: the member's checksum decides
                                let next = seed.note_copy(sp - self.file_base, sp - d);
                                (floor, floor_from) = if next == 0 { (0, u64::MAX) } else { (next, floor_from) };
                                (self.floor, self.floor_from) = (floor, floor_from);
                                win = win.floored(floor, floor_from);
                                copied = copy::<SPILLS>(win, sp, len, d, size_end);
                            }
                            if let Err(e) = copied {
                                if matches!(e, MatchCopyError::Size) {
                                    self.size_failure = self
                                        .size
                                        .map(|size| (size, (sp - self.file_base).saturating_add(u64::from(len))));
                                    sp = copy_to_end::<SPILLS>(win, sp, d, size_end);
                                }
                                break 'apply Err(e.into_legacy());
                            }
                            sp += u64::from(len);
                        }
                    }
                }
            }
            Ok(())
        };
        (self.sp, self.history, self.last_len) = (sp, history, last_len);
        ended
    }

    /// More of the file's packed bytes. Every block that is now complete is decoded and its output emitted. Blocks
    /// that arrive whole are decoded where they lie; only a block split across calls is gathered first.
    pub fn feed(&mut self, data: &[u8], sink: &mut dyn Sink) -> Result<()> {
        let r = self.feed_from(data, None, sink);
        self.flush_to_size(r, sink)
    }

    /// [`Self::feed`] with the bytes in `range` of `piece`. Blocks that lie whole in it, with their padding, go to the
    /// workers as they lie, without being copied.
    pub fn feed_shared(
        &mut self,
        piece: &Arc<Piece>,
        range: std::ops::Range<usize>,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        let from = range.start;
        let r = self.feed_from(&piece.bytes()[range], Some((piece, from)), sink);
        self.flush_to_size(r, sink)
    }

    /// `data` is at `base` in `piece`, given one.
    fn feed_from(
        &mut self,
        mut data: &[u8],
        mut piece: Option<(&Arc<Piece>, usize)>,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        // finish the block an earlier call left incomplete
        while !self.input.is_empty() {
            let flags = self.input[0];
            let header_len = 2 + usize::from((flags >> 3) & 7) + 1;
            let header = block_header(&self.input);
            let need = match self.ordered(header, sink)? {
                Some((header_len, payload, _)) => header_len + payload,
                None => header_len,
            };
            let take = need.saturating_sub(self.input.len()).min(data.len());
            self.input.extend_from_slice(&data[..take]);
            data = &data[take..];
            if let Some((_, base)) = piece.as_mut() {
                *base += take;
            }
            if self.input.len() < need {
                return Ok(());
            }
            let header = block_header(&self.input);
            if let Some((header_len, payload, flags)) = self.ordered(header, sink)?
                && self.input.len() == header_len + payload
            {
                let mut block = std::mem::take(&mut self.input);
                block.resize(header_len + payload + PAD, 0);
                let result = self.block(&block[header_len..], None, payload, flags, sink);
                block.clear();
                self.input = block;
                result?;
                if self.stop_at_last && flags & 0x40 != 0 {
                    self.ended = true;
                    self.input.clear();
                    return Ok(());
                }
            }
        }
        let mut at = 0;
        loop {
            let rest = &data[at..];
            let header = block_header(rest);
            let Some((header_len, payload, flags)) = self.ordered(header, sink)? else { break };
            if rest.len() < header_len + payload {
                break;
            }
            let start = at + header_len;
            let end = start + payload;
            if data.len() >= end + PAD {
                // the bytes after the block serve as its padding
                let shared = piece.map(|(piece, base)| (piece, base + start));
                self.block(&data[start..end + PAD], shared, payload, flags, sink)?;
            } else {
                let mut padded = std::mem::take(&mut self.padded);
                padded.clear();
                padded.extend_from_slice(&data[start..end]);
                padded.resize(payload + PAD, 0);
                let result = self.block(&padded, None, payload, flags, sink);
                self.padded = padded;
                result?;
            }
            if self.stop_at_last && flags & 0x40 != 0 {
                self.ended = true;
                self.input.clear();
                return Ok(());
            }
            at = end;
        }
        self.input.extend_from_slice(&data[at..]);
        Ok(())
    }

    /// Applies everything handed to the workers so far, leaving a block still coming in as it is.
    pub fn wait(&mut self, sink: &mut dyn Sink) -> Result<()> {
        let r = self.settle(0, sink);
        self.flush_to_size(r, sink)
    }

    /// The file's packed bytes are all in. Emits what is left and checks the stream ended where it should.
    pub fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        let r = self.settle(0, sink).and_then(|()| {
            if !self.input.is_empty() {
                return Err(Error::Truncated);
            }
            self.check_end(sink)
        });
        self.flush_to_size(r, sink)
    }

    /// Off by default. On, a file found running past its declared size (a "more data than the header says"
    /// failure) first has its output up to that size emitted, as UnRAR 7.30 (`x -kb`, `p`) and 7-Zip 26.06 (`x`,
    /// `x -so`) write it, for a caller keeping or handing over a failing member's bytes; the failure is returned all
    /// the same.
    pub(crate) fn write_to_size(&mut self, on: bool) {
        self.write_to_size = on;
    }

    /// [`Self::write_to_size`] after `result`.
    fn flush_to_size(&mut self, result: Result<()>, sink: &mut dyn Sink) -> Result<()> {
        if result.is_err() && self.write_to_size && self.size_failure.is_some() {
            // the window holds the file up to its declared end; a pending filter may still hold some of it back
            self.flush(sink)?;
        }
        result
    }

    /// A whole block, `buf` being its payload and padding; `shared` says where it lies in a piece the workers may
    /// keep instead of a copy.
    fn block(
        &mut self,
        buf: &[u8],
        shared: Option<(&Arc<Piece>, usize)>,
        payload: usize,
        flags: u8,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        if self.parallel {
            if let Some(tail) = self.tail.as_mut() {
                // a block on the workers: no symbols noted for it
                tail.0.clear();
            }
            return self.submit(buf, shared, payload, flags, sink);
        }
        let valid_bits = usize::from(flags & 7) + 1;
        let end_bits = if payload == 0 { 0 } else { (payload - 1) * 8 + valid_bits };
        if let Some(tail) = self.tail.as_mut() {
            tail.0.clear();
            tail.1 = payload * 8;
        }
        self.block_to(buf, end_bits, flags, sink)
    }

    /// A block's symbols on this thread, up to `end_bits` into `buf` (which goes on for [`PAD`] bytes past them).
    fn block_to(&mut self, buf: &[u8], end_bits: usize, flags: u8, sink: &mut dyn Sink) -> Result<()> {
        let mut bits = Bits::new(buf);
        if flags & 0x80 != 0 {
            self.pre.lenient = self.lenient;
            let lens = read_lengths(&mut self.pre, &mut bits, end_bits)?;
            self.slot = Slot::filled(Some(lens));
            self.tables_ready = true;
        } else if !self.tables_ready && end_bits > 0 {
            return Err(corrupt("block without tables at the start of a stream"));
        }
        // after blocks on workers, the tables here may lag behind the lengths last read
        if self.tables_ready && !self.built.as_ref().is_some_and(|b| Arc::ptr_eq(b, &self.slot)) {
            let lens = self.slot.wait().ok_or_else(|| corrupt("the tables before this block were damaged"))?;
            // blocks still decoding on the main thread's behalf keep the tables they were handed
            Arc::make_mut(&mut self.tables).build_as(&lens, self.lenient)?;
            self.built = Some(Arc::clone(&self.slot));
        }
        let tables = Arc::clone(&self.tables);
        self.decode_rest(&mut bits, end_bits, &tables, sink)
    }

    /// Decodes a block's symbols from where `bits` stands to its end on this thread.
    fn decode_rest(
        &mut self,
        bits: &mut Bits<'_>,
        end_bits: usize,
        tables: &Tables,
        sink: &mut dyn Sink,
    ) -> Result<()> {
        let flush_at = self.flush_at();
        // Self::track_tail: the last symbols one by one, noting where each starts
        let bulk_end = if self.tail.is_some() { end_bits.saturating_sub(TAIL_MARGIN_BITS) } else { end_bits };
        while bits.pos() < bulk_end {
            if self.sp - self.file_base - self.emitted > flush_at {
                self.flush(sink)?;
            }
            // decode until the block ends or the window holds as much unflushed output as it may
            let stop = self.file_base + self.emitted + flush_at + 1;
            self.run(bits, bulk_end, stop, tables)?;
        }
        while bits.pos() < end_bits {
            if self.sp - self.file_base - self.emitted > flush_at {
                self.flush(sink)?;
            }
            let stop = self.file_base + self.emitted + flush_at + 1;
            let (at, sp) = (bits.pos(), self.sp);
            if let Some(tail) = self.tail.as_mut() {
                tail.0.push((tail.1.saturating_sub(at), sp));
            }
            self.run(bits, at + 1, stop, tables)?;
        }
        // the end of a member the archive cuts short decodes as UnRAR 7.30 decodes it: a block's last symbol may run
        // past it
        if bits.pos() > end_bits && !self.lenient {
            return Err(corrupt("a symbol runs past the end of its block"));
        }
        Ok(())
    }

    /// The decoding loop: symbols until the block's bits run out or the stream position reaches `stop`. The state
    /// it touches on every symbol lives in locals, so the window writes can't make the compiler reload it.
    fn run(&mut self, bits_at: &mut Bits<'_>, end_bits: usize, stop: u64, t: &Tables) -> Result<()> {
        // built for each, as `apply` is
        if self.spills() {
            self.run_with::<true>(bits_at, end_bits, stop, t)
        } else {
            self.run_with::<false>(bits_at, end_bits, stop, t)
        }
    }

    /// [`Self::run`], with short writes spilling if `SPILLS`.
    fn run_with<const SPILLS: bool>(
        &mut self,
        bits_at: &mut Bits<'_>,
        end_bits: usize,
        stop: u64,
        t: &Tables,
    ) -> Result<()> {
        // a copy, so that it can live in registers
        let mut local = *bits_at;
        let bits = &mut local;
        let Unpacker {
            window,
            mask,
            reach,
            sp: sp_ref,
            file_base,
            size,
            size_failure,
            history,
            last_len,
            filters,
            floor,
            floor_from,
            seed,
            zero_fill,
            zero_filled,
            ..
        } = self;
        let mask = *mask;
        let file_base = *file_base;
        let size_end = size.map_or(u64::MAX, |s| file_base.saturating_add(s));
        let limit = stop.min(size_end);
        let mut sp = *sp_ref;
        let mut hist = *history;
        let mut last = *last_len;
        let mut window = Win::of(window).reaching(*reach).floored(*floor, *floor_from);
        let main = &t.main;
        macro_rules! decode {
            ($table:expr) => {
                match $table.decode(bits) {
                    Ok(sym) => sym,
                    Err(e) => break Err(e),
                }
            };
        }
        macro_rules! put {
            ($sym:expr) => {
                window.set(sp, $sym as u8);
                sp += 1;
            };
        }
        // a run of quick literals is gathered here, where whole groups can be written past the ones kept, and then
        // copied to the window in one go
        let mut stage = [0u8; STAGE + 8];
        let result = loop {
            let sym;
            if bits.pos() + 128 <= end_bits && sp + 7 <= limit {
                // room for every literal the stage can take, each run of quick ones ending at most seven past it
                let room = usize::try_from(limit - sp - 6).unwrap_or(usize::MAX);
                // a table with no common literal length (text, mostly) has no quick literals to try for
                let k = if main.common == 0 { 0 } else { main.quick_run(bits, end_bits, &mut stage, room) };
                if k > 0 {
                    window.write(sp, &stage[..k]);
                    sp += k as u64;
                    continue;
                }
                // SAFETY: 128 bits before the block's end, and a block's bytes go on for PAD past it
                unsafe { bits.refill_inside() };
                // well inside the block and the output limits: a refill holds at least 56 bits and a code is at
                // most 15, so up to three literals go without another refill or any limit check
                let s1 = decode!(main);
                if s1 >= 256 {
                    sym = s1;
                } else {
                    put!(s1);
                    let s2 = decode!(main);
                    if s2 >= 256 {
                        sym = s2;
                    } else {
                        put!(s2);
                        let s3 = decode!(main);
                        if s3 >= 256 {
                            sym = s3;
                        } else {
                            put!(s3);
                            continue;
                        }
                    }
                }
                // SAFETY: as above: at most 45 bits have gone since the check, well inside PAD's 256
                unsafe { bits.refill_inside() };
            } else {
                if bits.pos() >= end_bits || sp >= stop {
                    break Ok(());
                }
                bits.refill();
                let s = decode!(main);
                if s < 256 {
                    if sp >= size_end {
                        *size_failure = size.map(|size| (size, (sp - file_base).saturating_add(1)));
                        break Err(corrupt("more data than the header says"));
                    }
                    put!(s);
                    continue;
                }
                sym = s;
                bits.refill();
            }
            let tok = match read_op(sym, bits, t) {
                Ok(tok) => tok,
                Err(e) => break Err(e),
            };
            if let Tok::Filter { offset, len, kind } = tok {
                if let Some(seed) = seed.as_deref_mut() {
                    seed.note_filter(sp - file_base);
                }
                if let Err(e) = add_filter(filters, sp - file_base, offset, len, kind, mask + 1) {
                    break Err(e);
                }
                continue;
            }
            let Some((len, d)) = resolve(tok, &mut hist, &mut last) else { continue };
            let mut copied = copy::<SPILLS>(window, sp, len, d, size_end);
            if matches!(copied, Err(MatchCopyError::Distance)) && *zero_fill {
                *zero_filled = true;
                let end = fill_zeros(window, sp, len, size_end);
                if end == sp + u64::from(len) {
                    sp = end;
                    continue;
                }
                *size_failure = size.map(|size| (size, (sp - file_base).saturating_add(u64::from(len))));
                sp = end;
                break Err(MatchCopyError::Size.into_legacy());
            }
            if matches!(copied, Err(MatchCopyError::Floor))
                && let Some(s) = seed.as_deref_mut().filter(|s| !s.strict)
            {
                // a seeded decoder notes the copy and goes on: the member's checksum decides
                let next = s.note_copy(sp - file_base, sp - d);
                if next == 0 {
                    (*floor, *floor_from) = (0, u64::MAX);
                } else {
                    *floor = next;
                }
                window = window.floored(*floor, *floor_from);
                copied = copy::<SPILLS>(window, sp, len, d, size_end);
            }
            if let Err(e) = copied {
                if matches!(e, MatchCopyError::Size) {
                    *size_failure = size.map(|size| (size, (sp - file_base).saturating_add(u64::from(len))));
                    sp = copy_to_end::<SPILLS>(window, sp, d, size_end);
                }
                break Err(e.into_legacy());
            }
            sp += u64::from(len);
        };
        *sp_ref = sp;
        *history = hist;
        *last_len = last;
        *bits_at = local;
        result
    }

    /// Emits everything decoded so far that no pending filter still needs, running filters whose input is complete.
    fn flush(&mut self, sink: &mut dyn Sink) -> Result<()> {
        self.flush_to(true, sink)
    }

    /// [`Self::flush`], handing the hashing of long stretches to the helper if `hand_over`.
    fn flush_to(&mut self, hand_over: bool, sink: &mut dyn Sink) -> Result<()> {
        let mut done = 0;
        loop {
            let op = self.op();
            let Some(f) = self.filters.get(done).copied() else {
                self.emit(op, hand_over, sink)?;
                break;
            };
            if self.emitted < f.start {
                self.emit(f.start.min(op), hand_over, sink)?;
            }
            if self.emitted != f.start || op < f.start + f.len {
                break;
            }
            self.run_filter(f, sink)?;
            done += 1;
        }
        self.filters.drain(..done);
        Ok(())
    }

    /// Unfiltered window bytes from `emitted` up to file position `to`. With `hand_over`, long stretches of them
    /// are hashed on the helper, if the sink wants them hashed.
    fn emit(&mut self, to: u64, hand_over: bool, sink: &mut dyn Sink) -> Result<()> {
        if self.emitted >= to {
            return Ok(());
        }
        let hashing = sink.wants_crc();
        let hand_over = hand_over && self.window.len() >= self.hand_over_window;
        while self.emitted < to {
            let at = ((self.file_base + self.emitted) & self.mask) as usize;
            let n = ((to - self.emitted) as usize).min(self.window.len() - at);
            let bytes = &self.window[at..at + n];
            check_known(self.verify.as_deref(), self.emitted, bytes)?;
            sink.put(bytes)?;
            if hashing {
                // SAFETY: what goes to the helper stays in place until it is hashed: `keep_clear` waits for a
                // stretch before decoding can reach it again, and `crc.reset` before the window is reused from its
                // start or let go
                unsafe { self.crc.window(self.file_base + self.emitted, bytes, hand_over && n >= self.hand_over_min) };
            }
            self.emitted += n as u64;
        }
        self.drop_verified();
        self.keep_clear();
        Ok(())
    }

    /// Lets go of the known plaintext once the output is past it.
    fn drop_verified(&mut self) {
        if self.verify.as_ref().is_some_and(|v| self.emitted >= v.end) {
            self.verify = None;
        }
    }

    /// Waits for the hashing of output that decoding up to the next emit could write over. Up to then, nothing is
    /// written as far as [`Self::flush_at`] plus [`WRITE_SLACK`] past what is emitted.
    fn keep_clear(&mut self) {
        if self.crc.out() {
            let window = self.window_size();
            let reach = self.file_base + self.emitted + self.flush_at() + WRITE_SLACK;
            // a short copy may have rewritten (or spilled over) the bytes just past the stream position
            self.crc.clear_before(reach.saturating_sub(window), (self.sp + SPILL).saturating_sub(window));
        }
    }

    fn run_filter(&mut self, f: Filter, sink: &mut dyn Sink) -> Result<()> {
        if let Some(seen) = &mut self.seen {
            seen.push(SeenFilterRec {
                start: self.file_base + f.start,
                len: f.len,
                kind: f.kind,
                base: self.file_base,
            });
        }
        let n = f.len as usize;
        let mut data = std::mem::take(&mut self.scratch);
        data.clear();
        let mut at = ((self.file_base + f.start) & self.mask) as usize;
        while data.len() < n {
            let take = (n - data.len()).min(self.window.len() - at);
            data.extend_from_slice(&self.window[at..at + take]);
            at = 0;
        }
        apply_filter(f, &mut data, &mut self.scratch_delta);
        let sent = check_known(self.verify.as_deref(), f.start, &data).and_then(|()| sink.put(&data));
        if sent.is_ok() && sink.wants_crc() {
            data = self.crc.owned(self.file_base + f.start, data);
        }
        self.scratch = data;
        sent?;
        self.emitted += f.len;
        self.drop_verified();
        self.keep_clear();
        Ok(())
    }
}

/// A filter a decoder ran: stream offsets `start..start + len`, in the file that starts at stream offset `base` (a
/// filter addresses relative to its file's start, and never covers output of another file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SeenFilterRec {
    pub(crate) start: u64,
    pub(crate) len: u64,
    kind: FilterKind,
    pub(crate) base: u64,
}

impl SeenFilterRec {
    /// The filter kind as one byte: 1 E8, 2 E8E9, 3 ARM, 0x40 + channels for delta.
    pub(crate) fn code(&self) -> u8 {
        match self.kind {
            FilterKind::E8 => 1,
            FilterKind::E8E9 => 2,
            FilterKind::Arm => 3,
            FilterKind::Delta(c) => 0x40u8.wrapping_add(c),
        }
    }

    pub(crate) fn from_code(start: u64, len: u64, code: u8, base: u64) -> Option<Self> {
        let kind = match code {
            1 => FilterKind::E8,
            2 => FilterKind::E8E9,
            3 => FilterKind::Arm,
            0x40..=0x7F => FilterKind::Delta(code - 0x40),
            _ => return None,
        };
        (len > 0 && len <= MAX_FILTER_LEN && base <= start).then_some(Self { start, len, kind, base })
    }
}

/// A decoder's state between two blocks, from [`Unpacker::checkpoint`]: what [`Unpacker::from_checkpoint`] needs,
/// besides the output before it, to decode on from the next block exactly as the decoder would have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnpackCheckpoint {
    /// stream output offset of the next block's first byte
    pub(crate) sp: u64,
    pub(crate) history: [u64; 4],
    pub(crate) last_len: u32,
    /// the code lengths a block without tables would be read with; None before the first tables
    pub(crate) lens: Option<Box<Lengths>>,
    /// filters run whose output the window still holds (unfiltered there)
    pub(crate) filters: Vec<SeenFilterRec>,
}

/// Every code length a block's tables give.
pub(crate) const CHECKPOINT_LENS: usize = TABLES;

impl Unpacker {
    /// Records the filters this decoder runs, so [`Self::checkpoint`] can say which ones the window holds unfiltered.
    pub(crate) fn record_filters(&mut self) {
        self.seen.get_or_insert_with(Vec::new);
    }

    /// Packed bytes taken but not decoded yet: the start of a block still coming in.
    pub(crate) fn pending_input(&self) -> usize {
        self.input.len()
    }

    /// Whether the block flagged last was decoded on a decoder that stops there.
    pub(crate) fn ended(&self) -> bool {
        self.ended
    }

    /// [`crate::extract::UnverifiedOutput::Emit`]: the member's data stopped inside a block (a missing volume). Decodes
    /// what came of that block, then emits everything decoded that no pending filter holds back, as UnRAR 7.30 `p`
    /// and `x -kb` write it: a block of which fewer than [`TAIL_BLOCK_MIN`] bytes (its header included) came is not
    /// decoded at all, and in one that is, a symbol starting in the last [`TAIL_MARGIN_BITS`] bits of what came is
    /// left out, with everything after it. (UnRAR also leaves out the symbols in the last bits of the block before
    /// when fewer than 16 bytes of the next came; those stay here.) The decoder is not to be fed again after this.
    pub(crate) fn flush_cut(&mut self, sink: &mut dyn Sink) -> Result<()> {
        self.settle(0, sink)?;
        if !self.ended
            && let Ok(Some((header_len, payload, flags))) = block_header(&self.input)
            && self.input.len() >= self.cut_rule.1
            && self.input.len() - header_len < payload
        {
            let have = self.input.len() - header_len;
            let mut block = std::mem::take(&mut self.input);
            block.drain(..header_len);
            block.resize(have + PAD, 0);
            let end_bits = (have * 8).saturating_sub(self.cut_rule.0);
            let parallel = std::mem::replace(&mut self.parallel, false);
            // what decodes before a damaged or cut symbol stands: the member fails anyway
            let _ = self.block_to(&block, end_bits, flags, sink);
            self.parallel = parallel;
        } else if let Some(tail) = self.tail.take() {
            // the block before ends within the margin of the data's end: its last symbols are left out too
            let after = self.input.len().saturating_mul(8);
            if let Some(&(_, before)) = tail.0.iter().find(|&&(left, _)| left + after <= self.cut_rule.0)
                && before >= self.emitted.max(self.file_base)
                && before <= self.sp
            {
                self.sp = before;
            }
        }
        self.ended = true;
        self.flush(sink)?;
        // what came out is checked as a whole file is (a member an archive cut short can pass), so a sink taking the
        // file's CRC32 from the decoder gets it
        if sink.wants_crc() {
            sink.crc(self.crc.finish());
        }
        Ok(())
    }

    /// The data ends because the archive is cut short there, not at a missing volume: UnRAR reads on past the end
    /// (zeros, as far as the length of what it prints shows), so [`Self::flush_cut`] decodes every symbol starting
    /// before the end, and the start of a block however little of it came.
    pub(crate) fn set_cut_short(&mut self, cut_short: bool) {
        self.cut_rule = if cut_short { (0, 0) } else { (TAIL_MARGIN_BITS, TAIL_BLOCK_MIN) };
        self.lenient = false;
    }

    /// The rest of a member the archive cuts short (after [`Self::set_cut_short`]): the bytes past the last whole
    /// cipher block, which UnRAR 7.30 hands on undecrypted, then zeros, or the zeros past the end of an unencrypted
    /// member. They decode as UnRAR decodes them, without the checks real data meets: tables are read and built
    /// whatever they hold (a run repeating the length before the first repeats 0, and a code that overfills or
    /// underfills the code space still decodes, [`LenientCode`]), and a block's last symbol may run past its end.
    pub(crate) fn set_lenient(&mut self) {
        self.lenient = true;
        // the tables in force, read from real data, go on as UnRAR's would: built again before the next block
        self.built = None;
    }

    /// Notes where the last symbols of each block start, so that [`Self::flush_cut`] can leave out what UnRAR leaves
    /// out when the data ends just past a block. Workers mark them in the blocks they decode, and the calling thread
    /// notes the output before each as it applies their tokens.
    pub(crate) fn track_tail(&mut self) {
        self.tail.get_or_insert_with(Default::default);
    }

    /// Emits everything decoded that no pending filter holds back.
    pub(crate) fn flush_now(&mut self, sink: &mut dyn Sink) -> Result<()> {
        self.settle(0, sink)?;
        self.flush(sink)
    }

    /// The decoder's state after the last whole block, when it can be restored: decoded on this thread, everything
    /// emitted, no filter pending, not strictly seeded. A decoder restored from it decodes the same bytes; the checks
    /// a resumed decoder makes (known plaintext it compares, a floor it refuses copies below) are not carried over,
    /// since the output they guard is what the restore reads back. Needs [`Self::record_filters`] from the start.
    pub(crate) fn checkpoint(&mut self) -> Option<UnpackCheckpoint> {
        let seen = self.seen.as_mut()?;
        let quiet = !self.parallel && self.submitted == self.applied && self.batch.parts.is_empty();
        let strict = self.seed.as_ref().is_some_and(|s| s.strict);
        if !quiet || !self.filters.is_empty() || self.emitted != self.sp - self.file_base || strict || self.ended {
            return None;
        }
        let from = self.sp.saturating_sub(self.reach);
        seen.retain(|f| f.start + f.len > from);
        let lens = if self.tables_ready { Some(Box::new(self.slot.wait()?)) } else { None };
        Some(UnpackCheckpoint {
            sp: self.sp,
            history: self.history,
            last_len: self.last_len,
            lens,
            filters: seen.clone(),
        })
    }

    /// A decoder of a member (of output size `size`, starting at stream offset `member_start` of its solid stream, 0
    /// when it stands alone) restarted at `cp`, recording filters. `known` is the stream's output from `known_base`,
    /// covering `cp.sp - reach` (or 0) to `cp.sp` and every recorded filter's output, which may lie in earlier files
    /// of a solid stream; filtered bytes are undone into the window, as the decoder held them. Feed it the packed
    /// bytes from the block after the checkpoint on.
    pub(crate) fn from_checkpoint(
        window: Window,
        cp: &UnpackCheckpoint,
        member_start: u64,
        size: Option<u64>,
        known_base: u64,
        known: &[u8],
    ) -> Result<Self> {
        let offset = cp.sp;
        let mut u = Unpacker::new(window)?;
        u.set_threads(0, u64::MAX);
        u.reset(size);
        let from = offset.saturating_sub(u.reach);
        let known_end = known_base.saturating_add(known.len() as u64);
        let need_from = cp.filters.iter().map(|f| f.start).fold(from, u64::min);
        if known_base > need_from || known_end < offset {
            return Err(Error::Unsupported(format!(
                "restoring a RAR 5.0 checkpoint at {offset} needs output {need_from}..{offset}; given \
                 {known_base}..{known_end}"
            )));
        }
        for f in from..offset {
            u.window[(f & u.mask) as usize] = known[(f - known_base) as usize];
        }
        for f in &cp.filters {
            let end = (f.start + f.len).min(offset);
            if end <= from {
                continue;
            }
            let mut bytes = known[(f.start - known_base) as usize..(end - known_base) as usize].to_vec();
            unapply_filter(f.kind, f.start - f.base, &mut bytes);
            for (i, &b) in bytes.iter().enumerate() {
                let at = f.start + i as u64;
                if at >= from {
                    u.window[(at & u.mask) as usize] = b;
                }
            }
        }
        if member_start > offset {
            return Err(Error::Unsupported(format!(
                "a RAR 5.0 checkpoint at stream offset {offset} inside a member that starts later, at {member_start}"
            )));
        }
        u.sp = offset;
        u.file_base = member_start;
        u.emitted = offset - member_start;
        u.history = cp.history;
        u.last_len = cp.last_len;
        match &cp.lens {
            Some(lens) => {
                u.slot = Slot::filled(Some(**lens));
                u.tables_ready = true;
            }
            None => u.tables_ready = false,
        }
        u.built = None;
        u.stop_at_last = true;
        u.seen = Some(cp.filters.clone());
        Ok(u)
    }
}

/// Known plaintext a resumed decoder's output is checked against: output offsets `end - bytes.len()..end`.
pub(crate) struct Verify {
    pub(crate) end: u64,
    pub(crate) bytes: Vec<u8>,
}

/// Checks output `bytes` at output offset `at` against the known plaintext, where they overlap.
fn check_known(verify: Option<&Verify>, at: u64, bytes: &[u8]) -> Result<()> {
    let Some(v) = verify else { return Ok(()) };
    let start = v.end - v.bytes.len() as u64;
    let (lo, hi) = (at.max(start), (at + bytes.len() as u64).min(v.end));
    if lo >= hi {
        return Ok(());
    }
    let out = &bytes[(lo - at) as usize..(hi - at) as usize];
    let known = &v.bytes[(lo - start) as usize..(hi - start) as usize];
    match out.iter().zip(known).position(|(a, b)| a != b) {
        None => Ok(()),
        Some(i) => Err(Error::BadChecksum(format!(
            "resumed RAR 5.0 output differs from the known plaintext at output offset {} (a filter declared before \
             the restart covers it: resync again from later packed bytes)",
            lo + i as u64
        ))),
    }
}

/// A block's code lengths, read with the precode, which `pre` is rebuilt as.
fn read_lengths(pre: &mut Huff, bits: &mut Bits<'_>, end: usize) -> Result<Lengths> {
    let mut bl = [0u8; BC];
    let mut i = 0;
    while i < BC {
        bits.refill();
        if bits.pos() + 4 > end {
            return Err(corrupt("table runs past its block"));
        }
        let n = bits.get(4) as u8;
        if n == 15 {
            if bits.pos() + 4 > end {
                return Err(corrupt("table runs past its block"));
            }
            let z = bits.get(4) as usize;
            if z == 0 {
                bl[i] = 15;
                i += 1;
            } else {
                let run = (z + 2).min(BC - i);
                i += run;
            }
        } else {
            bl[i] = n;
            i += 1;
        }
    }
    pre.build(&bl)?;
    let mut lens = [0u8; TABLES];
    let mut i = 0;
    while i < TABLES {
        bits.refill();
        if bits.pos() >= end {
            return Err(corrupt("table runs past its block"));
        }
        let sym = pre.decode(bits)?;
        match sym {
            0..=15 => {
                lens[i] = sym as u8;
                i += 1;
            }
            16 | 17 => {
                if i == 0 && !pre.lenient {
                    return Err(corrupt("table repeats a length before the first"));
                }
                let n = if sym == 16 { 3 + bits.get(3) } else { 11 + bits.get(7) } as usize;
                let prev = i.checked_sub(1).map_or(0, |prev| lens[prev]);
                let run = n.min(TABLES - i);
                lens[i..i + run].fill(prev);
                i += run;
            }
            _ => {
                let n = if sym == 18 { 3 + bits.get(3) } else { 11 + bits.get(7) } as usize;
                let run = n.min(TABLES - i);
                lens[i..i + run].fill(0);
                i += run;
            }
        }
    }
    if bits.pos() > end {
        return Err(corrupt("table runs past its block"));
    }
    Ok(lens)
}

/// A block header at the start of `b`: its length, its payload's length and its flags. None until all of the
/// header is there.
pub(crate) fn block_header(b: &[u8]) -> Result<Option<(usize, usize, u8)>> {
    let Some(&flags) = b.first() else { return Ok(None) };
    let size_len = usize::from((flags >> 3) & 7) + 1;
    if size_len > 3 {
        return Err(corrupt("block size field"));
    }
    if b.len() < 2 + size_len {
        return Ok(None);
    }
    let mut size = 0usize;
    for i in 0..size_len {
        size |= usize::from(b[2 + i]) << (8 * i);
    }
    let check = 0x5a ^ flags ^ (size as u8) ^ ((size >> 8) as u8) ^ ((size >> 16) as u8);
    if check != b[1] {
        return Err(corrupt("block header checksum"));
    }
    Ok(Some((2 + size_len, size, flags)))
}

/// The window as the decoder writes it: through a pointer that makes no reference to its bytes, never through a
/// `&mut` to all of them, since the CRC helper may be reading stretches of output from it meanwhile (see [`crc`]).
/// Positions are stream positions, taken modulo the window's size, so every access is inside it.
#[derive(Clone, Copy)]
struct Win<'a> {
    ptr: *mut u8,
    mask: usize,
    /// the farthest back a match may reach
    reach: u64,
    /// matches with output at or past `floor_from` may not copy from before `floor` (see [`Unpacker::floor`])
    floor: u64,
    floor_from: u64,
    _window: PhantomData<&'a mut Vec<u8>>,
}

impl<'a> Win<'a> {
    /// `window`'s length must be a power of two.
    #[inline(always)]
    fn of(window: &'a mut Vec<u8>) -> Self {
        debug_assert!(window.len().is_power_of_two());
        let len = window.len();
        Win {
            ptr: window.as_mut_ptr(),
            mask: len - 1,
            reach: len as u64,
            floor: 0,
            floor_from: u64::MAX,
            _window: PhantomData,
        }
    }

    /// A `Win` over `window` that doesn't keep it borrowed.
    ///
    /// # Safety
    ///
    /// While the `Win` is used, `window` must not be resized or freed, and no reference to its bytes may be live.
    #[inline(always)]
    unsafe fn detached(window: &mut Vec<u8>) -> Win<'a> {
        debug_assert!(window.len().is_power_of_two());
        let len = window.len();
        Win {
            ptr: window.as_mut_ptr(),
            mask: len - 1,
            reach: len as u64,
            floor: 0,
            floor_from: u64::MAX,
            _window: PhantomData,
        }
    }

    /// This window with matches reaching no farther back than `reach`.
    #[inline(always)]
    fn reaching(self, reach: u64) -> Self {
        debug_assert!(reach <= self.len() as u64);
        Win { reach, ..self }
    }

    /// This window with matches that write at or past `floor_from` copying from no earlier than `floor`.
    #[inline(always)]
    fn floored(self, floor: u64, floor_from: u64) -> Self {
        Win { floor, floor_from, ..self }
    }

    /// Whether short writes may spill: write up to [`SPILL`] bytes past their end, which hold nothing yet, rather
    /// than keep those bytes as they are. That holds when no match reaches back within [`SPILL`] of the window's
    /// size, so the bytes past the stream position are never ones a match may still read: they are written again
    /// before anything reads them.
    #[inline(always)]
    fn spills(self) -> bool {
        self.len() as u64 - self.reach >= SPILL
    }

    #[inline(always)]
    fn len(self) -> usize {
        self.mask + 1
    }

    /// The byte at stream position `pos`.
    #[inline(always)]
    fn set(self, pos: u64, b: u8) {
        // SAFETY: masked to the window
        unsafe { *self.ptr.add(pos as usize & self.mask) = b };
    }

    /// `bytes`, no more than the window holds, from stream position `pos` on.
    #[inline(always)]
    fn write(self, pos: u64, bytes: &[u8]) {
        assert!(bytes.len() <= self.len());
        let at = pos as usize & self.mask;
        let first = bytes.len().min(self.len() - at);
        // SAFETY: `first` bytes from `at` and the rest from the start are inside the window, which `bytes` (a
        // shared slice) can't overlap while this holds it mutably
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(at), first);
            ptr::copy_nonoverlapping(bytes.as_ptr().add(first), self.ptr, bytes.len() - first);
        }
    }
}

/// `lits[at..at + n]` into the window at stream position `sp`. A short run whose word fits on both sides goes in
/// as two 16-byte words, without a call to copy it: blended in, or with `SPILLS` (which `window` must allow, see
/// [`Win::spills`]) spilling the literals after it.
#[inline(always)]
fn put_from<const SPILLS: bool>(window: Win<'_>, sp: u64, lits: &[u8], at: usize, n: usize) {
    debug_assert!(!SPILLS || window.spills());
    let dst = sp as usize & window.mask;
    if n <= 32 && at + 32 <= lits.len() && dst + 32 <= window.len() {
        // SAFETY: the 32 bytes at `at` in `lits` and at `dst` in the window are there, and n <= 32; `lits` is a shared
        // slice, so it isn't the window. Both words are always written, as in `copy`.
        unsafe {
            let (s, d) = (lits.as_ptr().add(at), window.ptr.add(dst));
            if SPILLS {
                word16(s, d);
                word16(s.add(16), d.add(16));
            } else {
                blend16p(s, d, n.min(16));
                blend16p(s.add(16), d.add(16), n.saturating_sub(16));
            }
        }
    } else {
        window.write(sp, &lits[at..at + n]);
    }
}

/// What a decoder seeded from held plaintext ([`Unpacker::resume_seeded`]) noted.
#[derive(Debug)]
pub(crate) struct SeedState {
    /// refuse a suspect copy (as a checked decoder does) instead of noting it
    pub(crate) strict: bool,
    /// the stream offset the held plaintext starts at: earlier window bytes were never seeded
    pub(crate) seeded_from: u64,
    /// whether no filter the follow did not see can have changed a seeded byte a match may copy
    pub(crate) checked: bool,
    before_seed: Option<SeedSuspect>,
    unguarded: Option<SeedSuspect>,
    unchecked: Option<SeedSuspect>,
    filter: Option<SeedSuspect>,
}

impl SeedState {
    pub(crate) fn new(strict: bool, seeded_from: u64, checked: bool) -> Self {
        SeedState { strict, seeded_from, checked, before_seed: None, unguarded: None, unchecked: None, filter: None }
    }

    /// Notes a copy the floor refused and gives the floor to go on with: the held plaintext's start while copies
    /// from before it are still worth noting, else none.
    fn note_copy(&mut self, at: u64, source: u64) -> u64 {
        if source < self.seeded_from {
            self.before_seed.get_or_insert(SeedSuspect { at, reason: SeedReason::BeforeSeed { source } });
            0
        } else {
            self.unchecked.get_or_insert(SeedSuspect { at, reason: SeedReason::UncheckedCopy { source } });
            if self.before_seed.is_none() { self.seeded_from } else { 0 }
        }
    }

    pub(crate) fn note_unguarded(&mut self, at: u64) {
        self.unguarded.get_or_insert(SeedSuspect { at, reason: SeedReason::Unguarded });
    }

    fn note_filter(&mut self, at: u64) {
        self.filter.get_or_insert(SeedSuspect { at, reason: SeedReason::Filter });
    }

    /// The first suspect of each kind, the most telling first.
    fn suspects(&self) -> impl Iterator<Item = SeedSuspect> + '_ {
        [self.before_seed, self.unguarded, self.filter, self.unchecked].into_iter().flatten()
    }
}

/// A sign that a decoder seeded from held plaintext ([`Unpacker::resume_seeded`]) may write wrong output, noted the
/// first time it happens, while decoding goes on. The member's checksum is the proof either way; a suspect lets a
/// caller start fetching the packed bytes for a checked restart before the member ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedSuspect {
    /// The member output offset where it happened.
    pub at: u64,
    pub reason: SeedReason,
}

/// Why a seeded decoder's output is suspect; see [`SeedSuspect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeedReason {
    /// A match copied from stream offset `source`, before the window was ever seeded: those bytes are zeros, not
    /// output, so the copy is wrong unless the bytes it wrote happen to be overwritten.
    BeforeSeed { source: u64 },
    /// A match copied from seeded output at stream offset `source` that a filter declared before the restart, which
    /// the decoder never saw, may have changed: held plaintext is filtered output, while the window should hold it
    /// as it was before the filter ran.
    UncheckedCopy { source: u64 },
    /// The restart is not guarded (noted at the restart, before anything is decoded): a filter declared before it,
    /// which the decoder never saw, may cover output after it, and the held plaintext ends before such a filter's
    /// longest reach could.
    Unguarded,
    /// The decoder met a filter record. That filter itself is decoded right, but filters come where the content
    /// suits them (x86 code, tables), so earlier ones may have changed seeded bytes a later match copies.
    Filter,
}

#[derive(Debug)]
enum MatchCopyError {
    Distance,
    Size,
    /// A resumed decoder's match copies from before its floor.
    Floor,
}

impl MatchCopyError {
    fn into_legacy(self) -> Error {
        match self {
            Self::Distance => corrupt(ZERO_FILLED),
            Self::Size => corrupt("more data than the header says"),
            Self::Floor => Error::BadChecksum(
                "resumed RAR 5.0 output copies from output before the window checked from the restart's anchor \
                 (a filter declared before the anchor may have changed it): restart from earlier packed bytes"
                    .into(),
            ),
        }
    }
}

/// [`Unpacker::set_zero_fill`]: the zeros a match [`copy`] refused for its distance writes, no further than
/// `size_end`. Returns the stream position after them.
#[cold]
fn fill_zeros(window: Win<'_>, sp: u64, len: u32, size_end: u64) -> u64 {
    let end = sp.saturating_add(u64::from(len)).min(size_end).max(sp);
    for at in sp..end {
        window.set(at, 0);
    }
    end
}

/// The reason a match reaching outside the history fails a file, also when it was zero-filled
/// ([`Unpacker::set_zero_fill`]).
pub(crate) const ZERO_FILLED: &str = "match reaches before the start of the data";

/// The dictionary UnRAR 7.30 decodes a stream with under [`Unpacker::set_zero_fill`]: the declared one, but at least
/// 256 KiB, how far back a match then reaches before it writes zeros.
pub(crate) fn zero_fill_dictionary(dictionary: u64) -> u64 {
    dictionary.max(crate::rar5::unpack::rar4::ZERO_FILL_WINDOW)
}

/// A match running past the file's declared end: the part before it goes into the window (UnRAR 7.30 and 7-Zip
/// 26.06 write a file to its declared size and no further). Returns the stream position after it.
#[cold]
fn copy_to_end<const SPILLS: bool>(window: Win<'_>, sp: u64, dist: u64, size_end: u64) -> u64 {
    let room = size_end.saturating_sub(sp);
    // the whole match didn't fit, so what does is shorter than it (a u32)
    match u32::try_from(room) {
        Ok(room) if room != 0 && copy::<SPILLS>(window, sp, room, dist, size_end).is_ok() => sp + u64::from(room),
        _ => sp,
    }
}

/// Copies a match inside the window. `sp` is the stream position the copy starts at; nothing may land at or past
/// `size_end`. With `SPILLS` (which `window` must allow, see [`Win::spills`]) a short copy spills.
#[inline(always)]
fn copy<const SPILLS: bool>(
    window: Win<'_>,
    sp: u64,
    len: u32,
    dist: u64,
    size_end: u64,
) -> std::result::Result<(), MatchCopyError> {
    debug_assert!(!SPILLS || window.spills());
    let mask = window.mask as u64;
    if dist == 0 || dist > sp - window.floor || dist > window.reach {
        if dist == 0 || dist > sp || dist > window.reach {
            return Err(MatchCopyError::Distance);
        }
        // Any of its output past where known plaintext checks it: a copy that starts before that boundary and ends
        // after it would carry unchecked bytes past it.
        if sp + u64::from(len) > window.floor_from {
            return Err(MatchCopyError::Floor);
        }
    }
    if u64::from(len) > size_end - sp {
        return Err(MatchCopyError::Size);
    }
    let n = len as usize;
    let dst = (sp & mask) as usize;
    let src = ((sp - dist) & mask) as usize;
    let w = window.len();
    let p = window.ptr;
    if n <= 32 && dist >= n as u64 && dst + 32 <= w && src + 32 <= w {
        // a short copy whose source ends before it: whole 16-byte words, which spill where they may and otherwise
        // keep the destination's bytes past the match, which a match from nearly a window back may still read.
        // Spilling saves reading back bytes the copy before has only just written, which stalls.
        // SAFETY: the 32 bytes at `src` and at `dst` are inside the window, and 1 <= n <= 32. Both words are always
        // written, the second keeping all its bytes for a match of 16 or less, so no branch hangs on the length.
        unsafe {
            if SPILLS {
                word16(p.add(src), p.add(dst));
                word16(p.add(src + 16), p.add(dst + 16));
            } else {
                blend16(p, src, dst, n.min(16));
                blend16(p, src + 16, dst + 16, n.saturating_sub(16));
            }
        }
        return Ok(());
    }
    if dist >= 16 && (n <= LONG_COPY || dist < n as u64) && dst + n + 16 <= w && src + n + 16 <= w {
        // 16 bytes at a time and the last few blended. With the source at least 16 behind, each word reads only
        // finished bytes; with it ahead (a match from nearly a window back), only bytes not yet written over.
        // SAFETY: the `n + 16` bytes at `src` and at `dst` are inside the window
        unsafe {
            let mut i = 0;
            while i + 16 <= n {
                word16(p.add(src + i), p.add(dst + i));
                i += 16;
            }
            if i < n {
                if SPILLS {
                    word16(p.add(src + i), p.add(dst + i));
                } else {
                    blend16(p, src + i, dst + i, n - i);
                }
            }
        }
        return Ok(());
    }
    if dst + n <= w && src + n <= w {
        // SAFETY (all of this branch): the `n` bytes at `src` and at `dst` are inside the window
        if dist >= 8 {
            if dist >= n as u64 {
                unsafe { ptr::copy(p.add(src), p.add(dst), n) };
                return Ok(());
            }
            // eight bytes at a time: with the source at least eight behind, each chunk reads only finished bytes
            let mut i = 0;
            while i + 8 <= n {
                unsafe { p.add(dst + i).cast::<u64>().write_unaligned(p.add(src + i).cast::<u64>().read_unaligned()) };
                i += 8;
            }
            while i < n {
                unsafe { *p.add(dst + i) = *p.add(src + i) };
                i += 1;
            }
        } else if dist == 1 {
            unsafe { ptr::write_bytes(p.add(dst), *p.add(src), n) };
        } else {
            for i in 0..n {
                unsafe { *p.add(dst + i) = *p.add(src + i) };
            }
        }
    } else {
        let m = window.mask;
        for i in 0..n {
            // SAFETY: masked to the window
            unsafe { *p.add((dst + i) & m) = *p.add((src + i) & m) };
        }
    }
    Ok(())
}

/// 16 bytes of 0xFF then 16 of zero: the 16 bytes from `16 - k` on select the first `k` of a word.
static FIRST: [u8; 32] = {
    let mut m = [0u8; 32];
    let mut i = 0;
    while i < 16 {
        m[i] = 0xff;
        i += 1;
    }
    m
};

/// Matches longer than this whose source ends before them are copied with a call, not 16 bytes at a time.
const LONG_COPY: usize = 256;

/// The 16 bytes at `s` written at `d`, read before any is written, so the two may overlap.
///
/// # Safety
///
/// The 16 bytes at `s` must be valid to read and those at `d` to write.
#[inline(always)]
unsafe fn word16(s: *const u8, d: *mut u8) {
    // SAFETY: as the caller promises
    unsafe { d.cast::<[u8; 16]>().write_unaligned(s.cast::<[u8; 16]>().read_unaligned()) };
}

/// The first `k` of the 16 bytes at `w + src` written over those at `w + dst`, the rest of `dst` kept.
///
/// # Safety
///
/// The 16 bytes at `w + src` and at `w + dst` must be valid to read and write, and `k` must be 0 to 16.
#[inline(always)]
unsafe fn blend16(w: *mut u8, src: usize, dst: usize, k: usize) {
    // SAFETY: as the caller promises
    unsafe { blend16p(w.add(src), w.add(dst), k) }
}

/// The first `k` of the 16 bytes at `s` written over those at `d`, the rest of `d` kept (all of it for `k` 0).
///
/// # Safety
///
/// The 16 bytes at `s` must be valid to read and those at `d` to read and write, and `k` must be 0 to 16.
#[inline(always)]
unsafe fn blend16p(s: *const u8, d: *mut u8, k: usize) {
    debug_assert!(k <= 16);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as the caller promises; the 16 bytes at `16 - k` are inside `FIRST`
    unsafe {
        use std::arch::aarch64::*;
        let pick = vld1q_u8(FIRST.as_ptr().add(16 - k));
        vst1q_u8(d, vbslq_u8(pick, vld1q_u8(s), vld1q_u8(d)));
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: as the caller promises; the 16 bytes at `16 - k` are inside `FIRST`. SSE2 is part of x86-64.
    unsafe {
        use std::arch::x86_64::*;
        let pick = _mm_loadu_si128(FIRST.as_ptr().add(16 - k).cast());
        let (from, to) = (_mm_loadu_si128(s.cast()), _mm_loadu_si128(d.cast()));
        #[cfg(target_feature = "sse4.1")]
        let out = _mm_blendv_epi8(to, from, pick);
        #[cfg(not(target_feature = "sse4.1"))]
        let out = _mm_or_si128(_mm_and_si128(pick, from), _mm_andnot_si128(pick, to));
        _mm_storeu_si128(d.cast(), out);
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    // SAFETY: as the caller promises
    unsafe {
        blend16_words(s, d, k)
    }
}

/// [`blend16p`] with plain 128-bit words, where there is neither NEON nor SSE.
///
/// # Safety
///
/// As for [`blend16p`].
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
#[inline(always)]
unsafe fn blend16_words(s: *const u8, d: *mut u8, k: usize) {
    // SAFETY: as the caller promises
    unsafe {
        let from = s.cast::<u128>().read_unaligned();
        let to = d.cast::<u128>().read_unaligned();
        // in the reads' own byte order, so each mask byte lines up with the window byte it picks
        let pick = u128::from_ne_bytes(FIRST[16 - k..32 - k].try_into().unwrap());
        d.cast::<u128>().write_unaligned((from & pick) | (to & !pick));
    }
}

/// What follows a main-table symbol of 256 or more, read right after a refill.
#[inline(always)]
fn read_op(sym: u16, bits: &mut Bits<'_>, t: &Tables) -> Result<Tok> {
    Ok(match sym {
        256 => {
            let (after, tok) = read_filter(*bits);
            *bits = after;
            tok?
        }
        257 => Tok::Last,
        258..=261 => {
            let slot = t.rep.decode(bits)?;
            Tok::Rep { k: (sym - 258) as u8, len: length(u32::from(slot), bits) }
        }
        _ => {
            let len = length(u32::from(sym - 262), bits);
            let slot = u32::from(t.dist.decode(bits)?);
            let dist = if slot < 4 {
                1 + u64::from(slot)
            } else {
                let n = slot / 2 - 1;
                let base = 1 + ((2 + u64::from(slot & 1)) << n);
                if n < 4 {
                    base + u64::from(bits.get(n))
                } else {
                    bits.refill();
                    let high = if n > 4 { u64::from(bits.get(n - 4)) << 4 } else { 0 };
                    base + high + u64::from(t.low.decode(bits)?)
                }
            };
            let len = len + u32::from(dist > 0x100) + u32::from(dist > 0x2000) + u32::from(dist > 0x40000);
            Tok::Match { len, dist }
        }
    })
}

/// Applies a token to the distance history and last length; the copy it asks for, if any.
#[inline(always)]
fn resolve(tok: Tok, hist: &mut [u64; 4], last: &mut u32) -> Option<(u32, u64)> {
    match tok {
        Tok::Last => (*last != 0).then(|| (*last, hist[0])),
        Tok::Rep { k, len } => {
            // the distance used moves to the front and the ones before it back one; spelled out, since shifting a
            // run of variable length calls memmove
            let k = usize::from(k) & 3;
            // picked by cases, not by index, so the history can stay in registers
            let d = match k {
                0 => hist[0],
                1 => hist[1],
                2 => hist[2],
                _ => hist[3],
            };
            if k >= 3 {
                hist[3] = hist[2];
            }
            if k >= 2 {
                hist[2] = hist[1];
            }
            if k >= 1 {
                hist[1] = hist[0];
            }
            hist[0] = d;
            *last = len;
            Some((len, d))
        }
        Tok::Match { len, dist } => {
            hist.copy_within(0..3, 1);
            hist[0] = dist;
            *last = len;
            Some((len, dist))
        }
        Tok::Lits(_) | Tok::Filter { .. } => None,
    }
}

/// A filter record's fields, with the bits after it.
fn read_filter(mut bits: Bits<'_>) -> (Bits<'_>, Result<Tok>) {
    let tok = read_filter_fields(&mut bits);
    (bits, tok)
}

fn read_filter_fields(bits: &mut Bits<'_>) -> Result<Tok> {
    let number = |bits: &mut Bits<'_>| -> u64 {
        bits.refill();
        let n = bits.get(2) + 1;
        let mut v = 0u64;
        for i in 0..n {
            v |= u64::from(bits.get(8)) << (8 * i);
        }
        v
    };
    let offset = number(bits);
    let len = number(bits);
    bits.refill();
    let kind = match bits.get(3) {
        0 => FilterKind::Delta(bits.get(5) as u8 + 1),
        1 => FilterKind::E8,
        2 => FilterKind::E8E9,
        3 => FilterKind::Arm,
        _ => return Err(corrupt("unknown filter type")),
    };
    Ok(Tok::Filter { offset, len, kind })
}

/// Queues a filter read at file position `op`.
fn add_filter(filters: &mut Vec<Filter>, op: u64, offset: u64, len: u64, kind: FilterKind, window: u64) -> Result<()> {
    let start = op + offset;
    if !(4..=MAX_FILTER_LEN).contains(&len) || len > window / 2 {
        return Err(corrupt("filter length"));
    }
    if let Some(prev) = filters.last()
        && start < prev.start + prev.len
    {
        return Err(corrupt("filters overlap"));
    }
    if filters.len() >= MAX_FILTERS {
        return Err(corrupt("too many filters"));
    }
    filters.push(Filter { start, len, kind });
    Ok(())
}

/// Workers to decode big files on: one fewer than the cores, so the calling thread keeps one for the window and
/// the output.
fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).saturating_sub(1).min(16)
}

/// A length from its slot and extra bits: 2 to 4097.
#[inline(always)]
fn length(slot: u32, bits: &mut Bits<'_>) -> u32 {
    if slot < 8 {
        2 + slot
    } else {
        let e = slot / 4 - 1;
        2 + ((4 + (slot & 3)) << e) + bits.get(e)
    }
}

/// Runs a filter over `data`. The address filters work in place; delta reads its input out of order, so it writes
/// to `spare`, and the two are swapped after. The result is in `data`.
fn apply_filter(f: Filter, data: &mut Vec<u8>, spare: &mut Vec<u8>) {
    let n = data.len();
    match f.kind {
        FilterKind::Delta(channels) => {
            spare.clear();
            spare.resize(n, 0);
            let mut s = 0;
            for c in 0..usize::from(channels) {
                let mut acc = 0u8;
                for out in spare.iter_mut().skip(c).step_by(usize::from(channels)) {
                    acc = acc.wrapping_sub(data[s]);
                    *out = acc;
                    s += 1;
                }
            }
            std::mem::swap(data, spare);
        }
        FilterKind::E8 | FilterKind::E8E9 => {
            let e9 = f.kind == FilterKind::E8E9;
            // the four address bytes after an opcode are never scanned for one, so they can be rewritten in place
            let mut j = 0;
            while j + 4 < n {
                j = find_call(data, j, n - 4, e9);
                if j + 4 >= n {
                    break;
                }
                let p = j + 1;
                let pos = ((f.start + p as u64) % 0x100_0000) as u32;
                let a = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
                let new = if a & 0x8000_0000 != 0 {
                    if a.wrapping_add(pos) & 0x8000_0000 == 0 { Some(a.wrapping_add(0x100_0000)) } else { None }
                } else if a < 0x100_0000 {
                    Some(a.wrapping_sub(pos))
                } else {
                    None
                };
                if let Some(v) = new {
                    data[p..p + 4].copy_from_slice(&v.to_le_bytes());
                }
                j = p + 4;
            }
        }
        FilterKind::Arm => {
            let mut j = 0;
            while j + 3 < n {
                if data[j + 3] == 0xeb {
                    let v = u32::from_le_bytes(data[j..j + 4].try_into().unwrap()) & 0x00ff_ffff;
                    let q = ((f.start + j as u64) / 4) as u32;
                    let v = (v.wrapping_sub(q) & 0x00ff_ffff) | 0xeb00_0000;
                    data[j..j + 4].copy_from_slice(&v.to_le_bytes());
                }
                j += 4;
            }
        }
    }
}

/// Undoes `apply_filter` on `data`, the output of a filter of `kind` at file-relative output position `start`:
/// gives back the bytes the decoder's window held. Where E8 operands could come from more than one stored value
/// (which rar never writes), the bytes are left as they are.
fn unapply_filter(kind: FilterKind, start: u64, data: &mut [u8]) {
    let n = data.len();
    match kind {
        FilterKind::Delta(channels) => {
            let channels = usize::from(channels.max(1));
            let mut stored = vec![0u8; n];
            let mut s = 0;
            for c in 0..channels {
                let mut acc = 0u8;
                for &out in data.iter().skip(c).step_by(channels) {
                    stored[s] = acc.wrapping_sub(out);
                    acc = out;
                    s += 1;
                }
            }
            data.copy_from_slice(&stored);
        }
        FilterKind::E8 | FilterKind::E8E9 => {
            let e9 = kind == FilterKind::E8E9;
            let forward = |a: u32, pos: u32| {
                if a & 0x8000_0000 != 0 {
                    if a.wrapping_add(pos) & 0x8000_0000 == 0 { a.wrapping_add(0x100_0000) } else { a }
                } else if a < 0x100_0000 {
                    a.wrapping_sub(pos)
                } else {
                    a
                }
            };
            let mut j = 0;
            while j + 4 < n {
                j = find_call(data, j, n - 4, e9);
                if j + 4 >= n {
                    break;
                }
                let p = j + 1;
                let pos = ((start + p as u64) % 0x100_0000) as u32;
                let v = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
                let mut found = None;
                let mut many = false;
                for a in [v.wrapping_add(pos), v.wrapping_sub(0x100_0000), v] {
                    if forward(a, pos) == v && found != Some(a) {
                        many |= found.is_some();
                        found = Some(a);
                    }
                }
                if let (Some(a), false) = (found, many) {
                    data[p..p + 4].copy_from_slice(&a.to_le_bytes());
                }
                j = p + 4;
            }
        }
        FilterKind::Arm => {
            let mut j = 0;
            while j + 3 < n {
                if data[j + 3] == 0xeb {
                    let v = u32::from_le_bytes(data[j..j + 4].try_into().unwrap()) & 0x00ff_ffff;
                    let q = ((start + j as u64) / 4) as u32;
                    let a = (v.wrapping_add(q) & 0x00ff_ffff) | 0xeb00_0000;
                    data[j..j + 4].copy_from_slice(&a.to_le_bytes());
                }
                j += 4;
            }
        }
    }
}

/// The first place from `j` on, before `end`, that holds 0xE8 (or 0xE9, when `e9`); `end` when there is none. Eight
/// bytes are checked at a time: with the low bit set in each, both opcodes read 0xE9, and a byte that matches comes
/// out zero, which the borrow trick finds (any byte it flags above the first true zero is ignored).
fn find_call(data: &[u8], mut j: usize, end: usize, e9: bool) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let (fold, want) = if e9 { (ONES, 0xe9 * ONES) } else { (0, 0xe8 * ONES) };
    while j + 8 <= end {
        let t = (u64::from_le_bytes(data[j..j + 8].try_into().unwrap()) | fold) ^ want;
        let zero = t.wrapping_sub(ONES) & !t & (ONES << 7);
        if zero != 0 {
            return j + (zero.trailing_zeros() / 8) as usize;
        }
        j += 8;
    }
    while j < end && data[j] | fold as u8 != want as u8 {
        j += 1;
    }
    j
}

#[cfg(test)]
mod tests;

pub(crate) mod rar4;
