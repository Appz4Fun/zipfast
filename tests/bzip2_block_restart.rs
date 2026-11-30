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

//! zipfast's own BZip2 block decoder and restart scan, checked against streams the `bzip2` crate writes.

use std::io::{Read, Write};

use zipfast::bzip2_blocks::{
    BLOCK_MAGIC, Bzip2BlockError, Bzip2Scanner, DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_WORK, FIRST_BLOCK_BIT, Found,
    MAX_BLOCK_WORK, MarkerKind, ScanOptions, StreamCrc, decode_block_at, decode_stream, find_marker, next_block,
    peek_block_crc, read_end_at, resume, stream_level,
};

const MAX: u64 = 1 << 30;

fn compress(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(level));
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn oracle(packed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    bzip2::read::BzDecoder::new(packed).read_to_end(&mut out).unwrap();
    out
}

/// A deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Mixed data: text-like runs, random bytes, long runs of one byte and a repeating pattern.
fn mixed(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    let words: [&[u8]; 6] = [b"archive ", b"block ", b"restart ", b"zipfast ", b"\n", b"bzip2 "];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        match rng.below(4) {
            0 => {
                for _ in 0..rng.below(200) {
                    out.extend_from_slice(words[rng.below(6) as usize]);
                }
            }
            1 => {
                for _ in 0..rng.below(3000) {
                    out.push(rng.next() as u8);
                }
            }
            2 => {
                let b = rng.next() as u8;
                out.extend(std::iter::repeat_n(b, rng.below(2000) as usize));
            }
            _ => {
                let n = 1 + rng.below(7) as usize;
                let pat: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                for _ in 0..rng.below(500) {
                    out.extend_from_slice(&pat);
                }
            }
        }
    }
    out.truncate(len);
    out
}

/// Every block in turn, as (start bit, end bit, output range in the original).
fn spans(packed: &[u8]) -> Vec<(u64, u64, std::ops::Range<usize>)> {
    let level = stream_level(packed).unwrap();
    let mut bit = FIRST_BLOCK_BIT;
    let mut at = 0;
    let mut out = Vec::new();
    while find_marker(packed, bit) == Some((MarkerKind::Block, bit)) {
        let b = decode_block_at(packed, bit, level, MAX).unwrap();
        out.push((b.start_bit, b.end_bit, at..at + b.data.len()));
        at += b.data.len();
        bit = b.end_bit;
    }
    out
}

/// Copies bits `from..to` of `src` to the end of the bit string held in `dst` (`dst_bits` long).
fn push_bits(dst: &mut Vec<u8>, dst_bits: &mut u64, src: &[u8], from: u64, to: u64) {
    for b in from..to {
        let bit = src[(b / 8) as usize] >> (7 - b % 8) & 1;
        if dst_bits.is_multiple_of(8) {
            dst.push(0);
        }
        let last = dst.len() - 1;
        dst[last] |= bit << (7 - *dst_bits % 8);
        *dst_bits += 1;
    }
}

#[test]
fn every_block_in_turn_reproduces_the_input_at_level_1() {
    let input = mixed(700_000, 1);
    let packed = compress(&input, 1);
    let level = stream_level(&packed).unwrap();
    assert_eq!(level, 1);
    let mut out = Vec::new();
    let mut crc = StreamCrc::new();
    let mut bit = FIRST_BLOCK_BIT;
    loop {
        match next_block(&packed, bit, &ScanOptions::default()).unwrap() {
            Found::Block(b) => {
                assert_eq!(b.start_bit, bit, "blocks follow each other");
                out.extend_from_slice(&b.data);
                crc.push(b.crc);
                bit = b.end_bit;
            }
            Found::End(end) => {
                assert_eq!(end.start_bit, bit);
                assert!(crc.matches(end.stream_crc));
                assert_eq!(end.end_byte(), packed.len() as u64);
                break;
            }
        }
    }
    assert!(crc.blocks() >= 5, "{} blocks", crc.blocks());
    assert_eq!(out, input);
    let whole = decode_stream(&packed, MAX).unwrap();
    assert_eq!(whole.data, input);
    assert_eq!(whole.blocks, crc.blocks());
}

#[test]
fn all_levels_decode_like_the_oracle() {
    let input = mixed(1_000_000, 9);
    for level in 1..=9 {
        let packed = compress(&input, level);
        assert_eq!(stream_level(&packed).unwrap(), level as u8);
        let whole = decode_stream(&packed, MAX).unwrap();
        assert_eq!(whole.data, input, "level {level}");
        // the first RLE stage shortens runs before the block size counts them, so this bounds the count from above
        assert!(whole.blocks <= (input.len() as u64).div_ceil(level as u64 * 100_000 - 19), "level {level}");
        assert!(level > 5 || whole.blocks >= 2, "level {level}");
        let r = resume(&packed, 0, &ScanOptions::default()).unwrap();
        assert_eq!(r.data, input);
        assert_eq!(r.stream_crc_verified(), Some(true));
    }
}

#[test]
fn small_and_repetitive_inputs() {
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x42],
        vec![7; 3],
        vec![7; 4],
        vec![7; 5],
        vec![7; 8],
        vec![7; 259],
        vec![7; 260],
        vec![7; 263],
        vec![7; 264],
        vec![0; 1_000_000],
        (0..=255u8).collect(),
        (0..300_000u32).map(|i| (i % 2) as u8).collect(),
        (0..300_000u32).map(|i| (i / 300) as u8).collect(),
    ];
    // runs of every length around the 4-byte and 255-count edges, between other bytes
    let mut edges = Vec::new();
    for n in 1..=270 {
        edges.extend(std::iter::repeat_n(b'x', n));
        edges.push(b'y');
    }
    cases.push(edges);
    for input in &cases {
        for level in [1, 9] {
            let packed = compress(input, level);
            let whole = decode_stream(&packed, MAX).unwrap();
            assert_eq!(whole.data, *input, "len {} level {level}", input.len());
            assert_eq!(whole.data, oracle(&packed));
        }
    }
    // the empty stream has no blocks and an end CRC of 0
    let empty = compress(&[], 9);
    let whole = decode_stream(&empty, MAX).unwrap();
    assert_eq!((whole.blocks, whole.end.stream_crc), (0, 0));
    match next_block(&empty, 0, &ScanOptions::default()).unwrap() {
        Found::End(end) => assert_eq!(end.start_bit, FIRST_BLOCK_BIT),
        other => panic!("{other:?}"),
    }
}

#[test]
fn restart_after_corruption_in_block_1() {
    let input = mixed(600_000, 2);
    let packed = compress(&input, 1);
    let sp = spans(&packed);
    assert!(sp.len() >= 4, "{} blocks", sp.len());
    let (b1_start, b1_end, _) = sp[0].clone();
    let (b2_start, _, ref b2_out) = sp[1];
    let options = ScanOptions::default();

    // bytes in the middle of block 1 overwritten
    let mut bad = packed.clone();
    let mid = ((b1_start + b1_end) / 16) as usize;
    for (i, b) in bad[mid..mid + 64].iter_mut().enumerate() {
        *b ^= 0x5a ^ i as u8;
    }
    assert!(decode_block_at(&bad, b1_start, 1, MAX).is_err());
    for from in [0, b1_start, b1_start + 1, b1_start + 12_345] {
        match next_block(&bad, from, &options).unwrap() {
            Found::Block(b) => {
                assert_eq!(b.start_bit, b2_start, "from {from}");
                assert_eq!(b.data, input[b2_out.clone()]);
            }
            other => panic!("{other:?}"),
        }
    }

    // resume decodes to the end; block 1's stored CRC still reads, so the stream CRC can be checked
    let r = resume(&bad, 0, &options).unwrap();
    assert_eq!(r.data, input[b2_out.start..]);
    assert_eq!(r.blocks[0].start_bit, b2_start);
    assert_eq!(r.blocks.len(), sp.len() - 1);
    assert!(!r.from_stream_start);
    assert_eq!(r.stream_crc_verified(), None);
    let end = r.end.unwrap();
    let mut crc = StreamCrc::new();
    crc.push(peek_block_crc(&bad, b1_start).unwrap());
    for b in &r.blocks {
        crc.push(b.crc);
    }
    assert!(crc.matches(end.stream_crc));
    assert!(r.stopped.is_none());
    assert_eq!(r.next_bit, end.end_bit);

    // block 1's magic itself destroyed
    let mut bad = packed.clone();
    bad[4] ^= 0xff;
    match next_block(&bad, 0, &options).unwrap() {
        Found::Block(b) => assert_eq!(b.start_bit, b2_start),
        other => panic!("{other:?}"),
    }
}

#[test]
fn restart_after_the_start_is_cut() {
    let input = mixed(600_000, 3);
    let packed = compress(&input, 1);
    let sp = spans(&packed);
    let (b1_start, b1_end, _) = sp[0].clone();
    let (b2_start, _, ref b2_out) = sp[1];
    // from byte 5 on, block 1's magic (bytes 4-9) is cut
    for cut in [5, 9, 10, ((b1_start + b1_end) / 16) as usize, (b2_start / 8) as usize] {
        let tail = &packed[cut..];
        let shifted = b2_start - cut as u64 * 8;
        // level unknown after the cut: scan with the default (9)
        match next_block(tail, 0, &ScanOptions::default()).unwrap() {
            Found::Block(b) => {
                assert_eq!(b.start_bit, shifted, "cut {cut}");
                assert_eq!(b.data, input[b2_out.clone()]);
            }
            other => panic!("{other:?}"),
        }
        let r = resume(tail, 0, &ScanOptions::default()).unwrap();
        assert_eq!(r.data, input[b2_out.start..]);
        assert!(r.end.is_some());
    }
    // a later block, from mid-stream, every block's start bit found exactly
    for (i, (start, _, out)) in sp.iter().enumerate().skip(1) {
        let from = sp[i - 1].0 + 1;
        match next_block(&packed, from, &ScanOptions::default()).unwrap() {
            Found::Block(b) => {
                assert_eq!(b.start_bit, *start);
                assert_eq!(b.data, input[out.clone()]);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn planted_magic_fails_its_crc_and_is_passed_over() {
    let input = mixed(300_000, 4);
    let packed = compress(&input, 1);
    let sp = spans(&packed);
    let (s, e, ref out) = sp[1];
    let mut rng = Rng(77);

    // garbage, then a copy of block 2 with its stored CRC altered at an odd bit, then garbage, then block 2 intact
    let mut buf: Vec<u8> = (0..1000).map(|_| rng.next() as u8).collect();
    let mut bits = buf.len() as u64 * 8;
    push_bits(&mut buf, &mut bits, &[0], 0, 5);
    let fake = bits;
    push_bits(&mut buf, &mut bits, &packed, s, e);
    let flip = (fake + 48 + 7) as usize; // a bit inside the stored CRC
    buf[flip / 8] ^= 0x80 >> (flip % 8);
    for _ in 0..77 {
        let b = rng.next() as u8;
        push_bits(&mut buf, &mut bits, &[b], 0, 8);
    }
    let real = bits;
    push_bits(&mut buf, &mut bits, &packed, s, e);

    assert!(matches!(decode_block_at(&buf, fake, 1, MAX), Err(Bzip2BlockError::Crc { .. })));
    match next_block(&buf, 0, &ScanOptions::default()).unwrap() {
        Found::Block(b) => {
            assert_eq!(b.start_bit, real);
            assert_eq!(b.end_bit, bits);
            assert_eq!(b.data, input[out.clone()]);
        }
        other => panic!("{other:?}"),
    }

    // a bare magic in random bits
    let mut buf: Vec<u8> = (0..4000).map(|_| rng.next() as u8).collect();
    let mut bits = 0;
    let mut planted = Vec::new();
    let mut rebuilt = Vec::new();
    for k in 0..20u64 {
        push_bits(&mut rebuilt, &mut bits, &buf, k * 1600, k * 1600 + 3 + k);
        planted.push(bits);
        push_bits(&mut rebuilt, &mut bits, &BLOCK_MAGIC.to_be_bytes(), 16, 64);
    }
    buf = rebuilt;
    for _ in 0..200 {
        let b = rng.next() as u8;
        push_bits(&mut buf, &mut bits, &[b], 0, 8);
    }
    for &p in &planted {
        assert_eq!(find_marker(&buf, p), Some((MarkerKind::Block, p)));
        assert!(decode_block_at(&buf, p, 9, MAX).is_err());
    }
    let err = next_block(&buf, 0, &ScanOptions::default()).unwrap_err();
    assert!(matches!(err, Bzip2BlockError::NotFound | Bzip2BlockError::Truncated), "{err:?}");
    // the cap says where the scan stopped, so a new scan goes on past the planted candidates
    let few = ScanOptions { max_candidates: 5, ..Default::default() };
    let err = next_block(&buf, 0, &few).unwrap_err();
    assert_eq!(err, Bzip2BlockError::TooManyCandidates { tried: 6, next_bit: planted[5] + 1 });
    let err = next_block(&buf, planted[5] + 1, &few).unwrap_err();
    assert_eq!(err, Bzip2BlockError::TooManyCandidates { tried: 6, next_bit: planted[11] + 1 });
}

#[test]
fn randomised_blocks_are_refused_and_level_bounds_the_block() {
    let input = mixed(250_000, 5);
    let packed = compress(&input, 9);
    let mut bad = packed.clone();
    // the randomised bit follows the 48-bit magic and 32-bit CRC
    let bit = FIRST_BLOCK_BIT + 80;
    bad[(bit / 8) as usize] |= 0x80 >> (bit % 8);
    assert_eq!(decode_block_at(&bad, FIRST_BLOCK_BIT, 9, MAX), Err(Bzip2BlockError::Randomised));
    // a 250 KB block passes the 100 KB a level-1 header allows
    assert!(matches!(decode_block_at(&packed, FIRST_BLOCK_BIT, 1, MAX), Err(Bzip2BlockError::Corrupt(_))));
    assert_eq!(decode_block_at(&packed, FIRST_BLOCK_BIT, 0, MAX), Err(Bzip2BlockError::Level));
    assert_eq!(decode_block_at(&packed, FIRST_BLOCK_BIT, 10, MAX), Err(Bzip2BlockError::Level));
    assert_eq!(decode_block_at(&packed, 0, 9, MAX), Err(Bzip2BlockError::NotMagic));
    assert!(decode_block_at(&packed, FIRST_BLOCK_BIT, 2, MAX).is_ok_and(|b| b.data == input[..]));
    // the output limit
    assert_eq!(decode_stream(&packed, 1000), Err(Bzip2BlockError::OutputLimit { limit: 1000 }));
    assert_eq!(stream_level(b"BZh0"), Err(Bzip2BlockError::Level));
    assert_eq!(stream_level(b"BZ"), Err(Bzip2BlockError::Truncated));
    assert_eq!(read_end_at(&packed, FIRST_BLOCK_BIT), Err(Bzip2BlockError::NotMagic));
}

#[test]
fn truncation_at_every_byte_is_an_error() {
    let input = mixed(20_000, 6);
    let packed = compress(&input, 1);
    for cut in 0..packed.len() {
        let part = &packed[..cut];
        assert!(decode_stream(part, MAX).is_err(), "cut {cut}");
        if let Ok(r) = resume(part, 0, &ScanOptions::default()) {
            assert!(r.end.is_none() && r.stopped.is_some(), "cut {cut}");
        }
    }
    // a multi-block stream at a sample of cuts
    let input = mixed(400_000, 7);
    let packed = compress(&input, 1);
    for cut in (0..packed.len()).step_by(997) {
        let part = &packed[..cut];
        assert!(decode_stream(part, MAX).is_err(), "cut {cut}");
        let _ = resume(part, 0, &ScanOptions::default());
        let _ = zipfast::codec::bzip2_resume_once(part, 0, MAX);
    }
}

#[test]
fn random_mutations_never_panic() {
    let input = mixed(30_000, 8);
    let packed = compress(&input, 1);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..1500 {
        let mut bad = packed.clone();
        for _ in 0..1 + rng.below(4) {
            match rng.below(3) {
                0 => {
                    let i = rng.below(bad.len() as u64) as usize;
                    bad[i] ^= 1 << rng.below(8);
                }
                1 => {
                    let i = rng.below(bad.len() as u64) as usize;
                    bad[i] = rng.next() as u8;
                }
                _ => {
                    let i = rng.below(bad.len() as u64) as usize;
                    let n = (rng.below(64) as usize).min(bad.len() - i);
                    for b in &mut bad[i..i + n] {
                        *b = rng.next() as u8;
                    }
                }
            }
        }
        // a mutation can still decode (a flipped padding bit); then the output must be right
        if let Ok(d) = decode_stream(&bad, MAX) {
            assert_eq!(d.data, input, "round {round}");
        }
        if let Ok(r) = resume(&bad, rng.below(bad.len() as u64 * 8), &ScanOptions::default()) {
            for b in &r.blocks {
                assert_eq!(b.output_len, r.data[b.output_offset as usize..][..b.output_len as usize].len() as u64);
            }
        }
    }
    // pure garbage
    for _ in 0..200 {
        let len = rng.below(5000) as usize;
        let mut junk: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len > 10 {
            junk[..4].copy_from_slice(b"BZh9");
            let at = 32 + rng.below((len as u64 - 10) * 8 - 32);
            let mut magic = Vec::new();
            let mut n = 0;
            push_bits(&mut magic, &mut n, &BLOCK_MAGIC.to_be_bytes(), 16, 64);
            for k in 0..48u64.min(len as u64 * 8 - at) {
                let bit = magic[(k / 8) as usize] >> (7 - k % 8) & 1;
                let to = at + k;
                let i = (to / 8) as usize;
                junk[i] = junk[i] & !(0x80 >> (to % 8)) | bit << (7 - to % 8);
            }
        }
        assert!(decode_stream(&junk, MAX).is_err());
        let _ = next_block(&junk, 0, &ScanOptions::default());
        let _ = zipfast::codec::bzip2_resume_once(&junk, 0, MAX);
    }
}

#[test]
fn codec_hook_reads_concatenated_streams_and_restarts() {
    let a = mixed(250_000, 10);
    let b = mixed(150_000, 11);
    let pa = compress(&a, 1);
    let pb = compress(&b, 3);
    let mut both = pa.clone();
    both.extend_from_slice(&pb);
    let streams = zipfast::codec::bzip2_resume_once(&both, 0, MAX).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].data, a);
    assert_eq!(streams[1].data, b);
    assert!(streams.iter().all(|s| s.stream_crc_verified() == Some(true)));
    assert_eq!(streams[1].blocks[0].start_bit, pa.len() as u64 * 8 + FIRST_BLOCK_BIT);

    // damage in the first stream's first block: restart at its second, then on through the second stream
    let sp = spans(&pa);
    let mut bad = both.clone();
    let mid = ((sp[0].0 + sp[0].1) / 16) as usize;
    bad[mid] ^= 0xff;
    bad[mid + 1] ^= 0xff;
    let streams = zipfast::codec::bzip2_resume_once(&bad, 0, MAX).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].data, a[sp[1].2.start..]);
    assert_eq!(streams[0].stream_crc_verified(), None);
    assert_eq!(streams[1].data, b);

    // the limit counts both streams
    let limit = a.len() as u64 + 1000;
    let streams = zipfast::codec::bzip2_resume_once(&both, 0, limit).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].data, a);
    assert_eq!(streams[1].stopped, Some(Bzip2BlockError::OutputLimit { limit }));
}

/// The first block of the `bzip2` crate's level-9 stream of 46,600,000 zero bytes: 32 bytes that expand to
/// 45,899,235. Captured once so the test doesn't compress 46 MB in a debug build.
const ZERO_BLOCK: [u8; 32] = [
    0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x0e, 0x09, 0xe2, 0xdf, 0x01, 0x5f, 0x8e, 0x40, 0x00, 0xc0, 0x00, 0x00, 0x08,
    0x20, 0x00, 0x30, 0x80, 0x4d, 0x46, 0x42, 0xa0, 0x25, 0xa9, 0x0a, 0x80, 0x97,
];

#[test]
fn a_flood_of_expanding_false_candidates_stops_quickly() {
    // the block is genuine
    let mut stream = b"BZh9".to_vec();
    stream.extend_from_slice(&ZERO_BLOCK);
    assert_eq!(decode_block_at(&stream, FIRST_BLOCK_BIT, 9, MAX).unwrap().data.len(), 45_899_235);
    // 1025 copies with a stored CRC bit flipped: each would expand to 46 MB and then fail its CRC
    let mut bad = ZERO_BLOCK;
    bad[6] ^= 1;
    let buf: Vec<u8> = bad.iter().copied().cycle().take(32 * 1025).collect();
    assert_eq!(buf.len(), 32_800);

    // Past a 1000-byte room each candidate's CRC is still taken, unstored, so each is told false and charged its
    // expansion: with the smallest budget, one candidate is decided and leaves a little; a candidate always runs to
    // its end while any is left, so the second is decided too, and its charge spends the budget.
    let one = ScanOptions { max_output: 1000, max_work: MAX_BLOCK_WORK, ..Default::default() };
    let t = std::time::Instant::now();
    let budget_out = Bzip2BlockError::WorkLimit { next_bit: 257 };
    assert_eq!(Bzip2Scanner::new(&buf, one).resume_streams(0), Err(budget_out));
    // a budget below one block's counts as one block's
    let tiny = ScanOptions { max_work: 1, ..Default::default() };
    assert_eq!(next_block(&buf, 0, &tiny).err(), Some(budget_out));
    eprintln!("smallest budget: {:?}", t.elapsed());

    // the default budget (four blocks' work) and output limit, through the 7z hook, in bounded time: four candidates
    // leave a little, the fifth spends it (the bound is max_work + MAX_BLOCK_WORK)
    let t = std::time::Instant::now();
    assert_eq!(
        zipfast::codec::bzip2_resume_once(&buf, 0, 1000),
        Err(Bzip2BlockError::WorkLimit { next_bit: 4 * 256 + 1 })
    );
    eprintln!("default budget: {:?}", t.elapsed());
}

#[test]
fn a_false_candidate_past_the_room_is_passed_over_for_a_real_block() {
    // a real block whose output passes the room is the limit, told by its CRC matching
    let mut stream = b"BZh9".to_vec();
    stream.extend_from_slice(&ZERO_BLOCK);
    assert_eq!(decode_block_at(&stream, FIRST_BLOCK_BIT, 9, 1000), Err(Bzip2BlockError::OutputLimit { limit: 1000 }));

    // one false copy of it, then a small real block: the false one fails its CRC and the scan reaches the real one
    let small = mixed(500, 16);
    let packed = compress(&small, 9);
    let sp = spans(&packed);
    let mut bad = ZERO_BLOCK;
    bad[6] ^= 1;
    let mut buf = bad.to_vec();
    let mut bits = buf.len() as u64 * 8;
    push_bits(&mut buf, &mut bits, &packed, sp[0].0, sp[0].1);
    let options = ScanOptions { max_output: 1000, ..Default::default() };
    match next_block(&buf, 0, &options).unwrap() {
        Found::Block(b) => {
            assert_eq!(b.start_bit, 256);
            assert_eq!(b.data, small);
        }
        other => panic!("{other:?}"),
    }
    // the smallest budget still decides the false candidate and leaves room for the small block
    let options = ScanOptions { max_output: 1000, max_work: 1, ..Default::default() };
    assert!(matches!(next_block(&buf, 0, &options), Ok(Found::Block(b)) if b.start_bit == 256));
}

/// A stream of `candidates` false blocks that each make the selector loop read about 131,000 bits before failing:
/// six tables and 21,845 selectors, over a filler of `111110` (selector 5) and an end marker.
fn selector_flood(w: &mut W, candidates: usize) {
    while !w.bits.is_multiple_of(8) {
        w.put(0, 1);
    }
    w.put(u64::from(u32::from_be_bytes(*b"BZh9")), 32);
    for _ in 0..candidates {
        w.header(0, 0, &[0]);
        w.put(6, 3);
        w.put(21_845, 15);
    }
    for _ in 0..21_845 {
        w.put(0b111110, 6);
    }
    w.put(zipfast::bzip2_blocks::END_MAGIC, 48);
    w.put(0, 32);
}

#[test]
fn candidates_rejected_while_parsing_are_charged_across_streams() {
    let mut w = W::default();
    for _ in 0..50 {
        selector_flood(&mut w, 1000);
    }
    let buf = w.done();
    assert!(buf.len() > 1_500_000, "{}", buf.len());
    let t = std::time::Instant::now();
    let last_error = |options: &ScanOptions| match Bzip2Scanner::new(&buf, *options).resume_streams(32) {
        Err(e) => e,
        Ok(streams) => streams.last().unwrap().stopped.unwrap(),
    };
    // the bits each candidate read are charged: with no cap on the count, the work budget stops the flood
    let err = last_error(&ScanOptions { max_work: MAX_BLOCK_WORK, max_candidates: u32::MAX, ..Default::default() });
    assert!(matches!(err, Bzip2BlockError::WorkLimit { .. }), "{err:?}");
    // and one count covers every stream: with the default bounds, the count stops it, in the first streams
    let err = last_error(&ScanOptions::default());
    assert!(matches!(err, Bzip2BlockError::TooManyCandidates { tried: 1025, .. }), "{err:?}");
    let elapsed = t.elapsed();
    eprintln!("selector flood: {elapsed:?}");
    // the unoptimised test build reads bits far slower; the bound is for a runaway, not a benchmark
    let bound = if cfg!(debug_assertions) { 40 } else { 3 };
    assert!(elapsed < std::time::Duration::from_secs(bound), "{elapsed:?}");

    // the count is not reset for each stream: 10 streams of 100 candidates, stopped in the second
    let mut w = W::default();
    for _ in 0..10 {
        selector_flood(&mut w, 100);
    }
    let buf = w.done();
    let stream_bits = buf.len() as u64 * 8 / 10;
    let options = ScanOptions { max_candidates: 150, max_work: u64::MAX, ..Default::default() };
    let err = match Bzip2Scanner::new(&buf, options).resume_streams(32) {
        Err(e) => e,
        Ok(streams) => streams.last().unwrap().stopped.unwrap(),
    };
    let Bzip2BlockError::TooManyCandidates { tried: 151, next_bit } = err else { panic!("{err:?}") };
    assert!((stream_bits..2 * stream_bits).contains(&next_bit), "{next_bit} vs {stream_bits}");
}

#[test]
fn a_run_of_empty_streams_adds_a_bounded_number_of_entries() {
    let empty = compress(&[], 9);
    assert_eq!(empty.len(), 14);
    let buf: Vec<u8> = empty.iter().copied().cycle().take(14 * 100_000).collect();
    let streams = zipfast::codec::bzip2_resume_once(&buf, 0, MAX).unwrap();
    // the empty streams the count allows, then the entry that says it ran out
    assert_eq!(streams.len() as u32, DEFAULT_MAX_CANDIDATES + 2);
    let last = streams.last().unwrap();
    assert!(
        matches!(last.stopped, Some(Bzip2BlockError::TooManyCandidates { tried, next_bit })
            if tried == DEFAULT_MAX_CANDIDATES + 1 && next_bit == 14 * 8 * u64::from(DEFAULT_MAX_CANDIDATES + 1)),
        "{last:?}"
    );
    // a few are fine
    let few: Vec<u8> = empty.iter().copied().cycle().take(14 * 5).collect();
    let streams = zipfast::codec::bzip2_resume_once(&few, 0, MAX).unwrap();
    assert_eq!(streams.len(), 5);
    assert!(streams.iter().all(|s| s.stream_crc_verified() == Some(true) && s.data.is_empty()));
    // resume on an empty stream: an end marker before any block is a result with no blocks
    let r = resume(&empty, 0, &ScanOptions::default()).unwrap();
    assert!(r.blocks.is_empty() && r.end.is_some() && r.stopped.is_none());
    assert_eq!(r.stream_crc_verified(), Some(true));
}

#[test]
fn a_cut_second_stream_is_reported_not_dropped() {
    let a = mixed(20_000, 12);
    let b = mixed(6_000, 13);
    let pa = compress(&a, 1);
    let pb = compress(&b, 1);
    for cut in 0..=pb.len() {
        let mut both = pa.clone();
        both.extend_from_slice(&pb[..cut]);
        let streams = zipfast::codec::bzip2_resume_once(&both, 0, MAX).unwrap();
        assert_eq!(streams[0].data, a);
        assert_eq!(streams[0].stream_crc_verified(), Some(true));
        if cut == 0 {
            assert_eq!(streams.len(), 1);
            continue;
        }
        assert_eq!(streams.len(), 2, "cut {cut}");
        let s = &streams[1];
        if cut == pb.len() {
            assert_eq!(s.data, b);
            assert_eq!(s.stream_crc_verified(), Some(true));
            continue;
        }
        let stopped = s.stopped.unwrap_or_else(|| panic!("cut {cut}: {s:?}"));
        assert!(s.end.is_none(), "cut {cut}");
        if s.blocks.is_empty() {
            assert_eq!(s.next_bit, pa.len() as u64 * 8, "cut {cut}: {stopped:?}");
        }
    }
    // bytes after the end that are no stream header end the output quietly
    let mut tail = pa.clone();
    tail.extend_from_slice(b"BZx garbage");
    assert_eq!(zipfast::codec::bzip2_resume_once(&tail, 0, MAX).unwrap().len(), 1);
}

#[test]
fn the_scan_decodes_a_bzh1_streams_neighbour_with_the_level_9_bound() {
    let a = mixed(300_000, 14);
    let mut rng = Rng(15);
    // little to shorten, so the level-9 block holds far more than a level-1 one may
    let b: Vec<u8> = (0..400_000).map(|_| (rng.next() % 16) as u8 + b'a').collect();
    let pa = compress(&a, 1);
    let pb = compress(&b, 9);
    let sp = spans(&pa);
    let last = sp.last().unwrap();
    // the BZh1 stream's tail (its last block and end marker) lost in a hole
    let mut buf = pa.clone();
    let hole = (last.0 / 8 + 2) as usize;
    for byte in &mut buf[hole..] {
        *byte = rng.next() as u8;
    }
    buf.extend_from_slice(&pb);
    let from = hole as u64 * 8;
    let start = pa.len() as u64 * 8 + FIRST_BLOCK_BIT;

    let r = resume(&buf, from, &ScanOptions::default()).unwrap();
    assert_eq!(r.blocks[0].start_bit, start);
    assert_eq!(r.data, b);
    let streams = zipfast::codec::bzip2_resume_once(&buf, from, MAX).unwrap();
    assert_eq!(streams[0].blocks[0].start_bit, start);
    assert_eq!(streams[0].data, b);
}

/// A bit writer for hand-built blocks.
#[derive(Default)]
struct W {
    buf: Vec<u8>,
    bits: u64,
}

impl W {
    fn put(&mut self, value: u64, n: u32) {
        for i in (0..n).rev() {
            push_bits(&mut self.buf, &mut self.bits, &[((value >> i & 1) as u8) << 7], 0, 1);
        }
    }

    /// The block's magic, CRC, randomised bit (0), origin and byte-usage bitmap.
    fn header(&mut self, crc: u32, orig: u32, used: &[u8]) {
        self.put(BLOCK_MAGIC, 48);
        self.put(u64::from(crc), 32);
        self.put(0, 1);
        self.put(u64::from(orig), 24);
        let mut ranges = 0u64;
        for &b in used {
            ranges |= 0x8000 >> (b / 16);
        }
        self.put(ranges, 16);
        for r in 0..16u8 {
            if ranges & (0x8000 >> r) != 0 {
                let mut bits = 0u64;
                for &b in used.iter().filter(|&&b| b / 16 == r) {
                    bits |= 0x8000 >> (b % 16);
                }
                self.put(bits, 16);
            }
        }
    }

    /// The table count, selector count and the selectors as unary MTF indexes.
    fn selectors(&mut self, groups: u64, unary: &[u32]) {
        self.put(groups, 3);
        self.put(unary.len() as u64, 15);
        for &j in unary {
            for _ in 0..j {
                self.put(1, 1);
            }
            self.put(0, 1);
        }
    }

    /// One table's code lengths, delta-coded from the first.
    fn table(&mut self, lens: &[u32]) {
        let mut cur = lens[0];
        self.put(u64::from(cur), 5);
        for &l in lens {
            while cur < l {
                self.put(0b10, 2);
                cur += 1;
            }
            while cur > l {
                self.put(0b11, 2);
                cur -= 1;
            }
            self.put(0, 1);
        }
    }

    /// Symbols, in the canonical code `lens` gives.
    fn symbols(&mut self, lens: &[u32], syms: &[u16]) {
        for &s in syms {
            let (mut code, mut at) = (0u64, 0u32);
            'found: for len in 1..=20 {
                for (sym, &l) in lens.iter().enumerate() {
                    if l == len {
                        if sym == usize::from(s) {
                            at = len;
                            break 'found;
                        }
                        code += 1;
                    }
                }
                code <<= 1;
            }
            self.put(code, at);
        }
    }

    fn done(mut self) -> Vec<u8> {
        self.put(0, 64);
        self.buf
    }
}

/// A block over bytes `a` and `b`: two identical tables of four 2-bit codes (RUNA, RUNB, MTF index 1, end of block),
/// one selector per 50 symbols.
fn two_byte_block(crc: u32, orig: u32, syms: &[u16]) -> Vec<u8> {
    let lens = [2, 2, 2, 2];
    let mut w = W::default();
    w.header(crc, orig, b"ab");
    w.selectors(2, &vec![0; syms.len().div_ceil(50).max(1)]);
    w.table(&lens);
    w.table(&lens);
    w.symbols(&lens, syms);
    w.done()
}

/// The RUNA (0) / RUNB (1) digits of a run of `n`.
fn run_symbols(mut n: u32) -> Vec<u16> {
    let mut out = Vec::new();
    while n > 0 {
        if n % 2 == 1 {
            out.push(0);
            n = (n - 1) / 2;
        } else {
            out.push(1);
            n = (n - 2) / 2;
        }
    }
    out
}

#[test]
fn hand_built_blocks_hit_each_rejection() {
    let corrupt = |block: &[u8], level: u8| match decode_block_at(block, 0, level, MAX) {
        Err(Bzip2BlockError::Corrupt(what)) => what,
        other => panic!("{other:?}"),
    };

    // the builder makes blocks that decode: "b", a run of one more "b", then "a"
    let syms = [2, 0, 2, 3];
    let Err(Bzip2BlockError::Crc { computed, .. }) = decode_block_at(&two_byte_block(0, 0, &syms), 0, 9, MAX) else {
        panic!()
    };
    let ok = decode_block_at(&two_byte_block(computed, 0, &syms), 0, 9, MAX).unwrap();
    assert_eq!(ok.data.len(), 3);

    // no byte values in use
    let mut w = W::default();
    w.header(0, 0, b"");
    assert_eq!(corrupt(&w.done(), 9), "no byte values in use");

    // table counts outside 2..=6
    for groups in [0, 1, 7] {
        let mut w = W::default();
        w.header(0, 0, b"ab");
        w.selectors(groups, &[0]);
        assert_eq!(corrupt(&w.done(), 9), "Huffman table count outside 2..=6");
    }

    // no selectors; a selector that reaches the table count
    let mut w = W::default();
    w.header(0, 0, b"ab");
    w.selectors(2, &[]);
    assert_eq!(corrupt(&w.done(), 9), "no selectors");
    let mut w = W::default();
    w.header(0, 0, b"ab");
    w.selectors(2, &[0, 2]);
    assert_eq!(corrupt(&w.done(), 9), "selector past the table count");

    // code lengths: past 20, at 0, and too many delta steps
    for (start, deltas) in [(20u64, vec![0b10u64]), (1, vec![0b11]), (0, vec![])] {
        let mut w = W::default();
        w.header(0, 0, b"ab");
        w.selectors(2, &[0]);
        w.put(start, 5);
        for d in deltas {
            w.put(d, 2);
        }
        w.put(0, 1);
        assert_eq!(corrupt(&w.done(), 9), "Huffman code length outside 1..=20");
    }
    let mut w = W::default();
    w.header(0, 0, b"ab");
    w.selectors(2, &[0]);
    w.put(5, 5);
    for _ in 0..33 {
        w.put(0b10, 2);
        w.put(0b11, 2);
    }
    assert_eq!(corrupt(&w.done(), 9), "Huffman code length deltas");

    // oversubscribed lengths (three 1-bit codes)
    let mut w = W::default();
    w.header(0, 0, b"a");
    w.selectors(2, &[0]);
    w.table(&[1, 1, 1]);
    assert_eq!(corrupt(&w.done(), 9), "Huffman code lengths oversubscribed");

    // an incomplete table (three 2-bit codes) and the code it leaves out
    let lens = [2, 2, 2];
    let mut w = W::default();
    w.header(0, 0, b"a");
    w.selectors(2, &[0]);
    w.table(&lens);
    w.table(&lens);
    w.put(0b11, 2);
    assert_eq!(corrupt(&w.done(), 9), "invalid Huffman code");

    // the origin at the block's length
    assert_eq!(corrupt(&two_byte_block(0, 1, &[2, 3]), 9), "BWT origin outside the block");
    // a run past the block size (level 1: 100,000), and a block that grows past it
    assert_eq!(corrupt(&two_byte_block(0, 0, &[1; 17]), 1), "run passes the block size");
    let mut syms = run_symbols(100_000);
    syms.extend([2, 2, 3]);
    assert_eq!(corrupt(&two_byte_block(0, 0, &syms), 1), "block passes its size");
    // symbols past the last selector's 50
    let mut w = W::default();
    let lens = [2, 2, 2, 2];
    w.header(0, 0, b"ab");
    w.selectors(2, &[0]);
    w.table(&lens);
    w.table(&lens);
    w.symbols(&lens, &[2; 51]);
    assert_eq!(corrupt(&w.done(), 9), "data runs past the selectors");
}

/// `n` copies of the false 46 MB block (stored CRC bit flipped), each 32 bytes.
fn false_zero_blocks(n: usize) -> Vec<u8> {
    let mut bad = ZERO_BLOCK;
    bad[6] ^= 1;
    bad.iter().copied().cycle().take(32 * n).collect()
}

#[test]
fn one_scanner_bounds_a_rescan_loop_over_the_whole_member() {
    let buf = false_zero_blocks(1025);
    let options = ScanOptions { max_output: 1000, max_work: MAX_BLOCK_WORK, ..Default::default() };
    let mut scanner = Bzip2Scanner::new(&buf, options);
    let t = std::time::Instant::now();
    // the documented loop: go on from each resume point until an error that ends it
    let (mut from, mut calls) = (0u64, 0);
    let stop = loop {
        calls += 1;
        assert!(calls < 100, "the loop runs on");
        match scanner.next_block(from) {
            Ok(Found::Block(b)) => from = b.end_bit,
            Ok(Found::End(e)) => from = e.end_bit,
            Err(e) => break e,
        }
    };
    // the first false candidate is decided; the second runs to its end (budget was left) and spends the rest
    assert_eq!(stop, Bzip2BlockError::WorkLimit { next_bit: 257 });
    assert!(scanner.budget().is_spent());
    // and then the loop can't go on, anywhere, at no cost
    let quick = std::time::Instant::now();
    assert_eq!(scanner.next_block(5000), Err(Bzip2BlockError::BudgetSpent));
    assert_eq!(scanner.resume(0), Err(Bzip2BlockError::BudgetSpent));
    assert_eq!(zipfast::codec::bzip2_resume(&mut scanner, 0), Err(Bzip2BlockError::BudgetSpent));
    assert!(quick.elapsed() < std::time::Duration::from_millis(50));
    eprintln!("rescan loop: {calls} calls, {:?}", t.elapsed());
    assert!(t.elapsed() < std::time::Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 2 }));
}

#[test]
fn a_failed_follow_on_block_is_decoded_and_charged_once() {
    // [a real 1-byte block][a false 46 MB block], 20 times over, bit-contiguous
    let one = compress(b"a", 9);
    let sp = spans(&one);
    let bad = false_zero_blocks(1);
    let mut buf = Vec::new();
    let mut bits = 0;
    let mut starts = Vec::new();
    for _ in 0..20 {
        starts.push(bits);
        push_bits(&mut buf, &mut bits, &one, sp[0].0, sp[0].1);
        push_bits(&mut buf, &mut bits, &bad, 0, 256);
    }
    let options = ScanOptions { max_work: MAX_BLOCK_WORK, ..Default::default() };
    let mut scanner = Bzip2Scanner::new(&buf, options);
    // the first call: the real block, then the false one decoded, charged, and stepped past
    let r = scanner.resume(0).unwrap();
    assert_eq!(r.data, b"a");
    assert!(matches!(r.stopped, Some(Bzip2BlockError::Crc { .. })), "{:?}", r.stopped);
    assert_eq!(r.next_bit, starts[0] + (sp[0].1 - sp[0].0));
    assert_eq!(r.rescan_bit, r.next_bit + 1);
    let left = scanner.budget().remaining();
    assert!(left < MAX_BLOCK_WORK / 10, "the false block's expansion was charged: {left} left");
    // the second call starts past it, at the next real block: the false one is not decoded again
    let r = scanner.resume(r.rescan_bit).unwrap();
    assert_eq!(r.blocks[0].start_bit, starts[1]);
    assert_eq!(r.data, b"a");
    // its own false follow-on spends what was left: that is the reported stop, and the loop ends
    assert_eq!(r.stopped, Some(Bzip2BlockError::WorkLimit { next_bit: r.next_bit + 1 }));
    assert!(scanner.budget().is_spent());
    assert_eq!(scanner.resume(r.rescan_bit), Err(Bzip2BlockError::BudgetSpent));
}

/// A level-9 stream of `n` copies of [`ZERO_BLOCK`] (45,899,235 zero bytes each), its end marker, and each block's
/// start bit.
fn zero_stream(n: usize) -> (Vec<u8>, Vec<u64>) {
    let mut out = b"BZh9".to_vec();
    out.extend(ZERO_BLOCK.iter().copied().cycle().take(32 * n));
    let block_crc = peek_block_crc(&out, FIRST_BLOCK_BIT).unwrap();
    let mut crc = StreamCrc::new();
    for _ in 0..n {
        crc.push(block_crc);
    }
    out.extend_from_slice(&zipfast::bzip2_blocks::END_MAGIC.to_be_bytes()[2..]);
    out.extend_from_slice(&crc.value().to_be_bytes());
    let starts = (0..n as u64).map(|i| FIRST_BLOCK_BIT + i * 256).collect();
    (out, starts)
}

#[test]
fn accepted_blocks_pay_for_damaged_neighbours() {
    // 11 blocks of near-zero data, every damaged one costing about one full block to reject; damage in 1, 3, 5, 7
    let (clean, starts) = zero_stream(11);
    assert_eq!(decode_stream(&clean, MAX).unwrap().blocks, 11);
    for frac in [0.5, 0.9, 0.99] {
        let mut data = clean.clone();
        for i in [1usize, 3, 5, 7] {
            let byte = ((starts[i] as f64 + 256.0 * frac) / 8.0) as usize;
            data[byte] ^= 0x10;
        }
        // the smallest budget: a fixed pot would cover about one damaged block
        let options = ScanOptions { max_work: MAX_BLOCK_WORK, ..Default::default() };
        let mut scanner = Bzip2Scanner::new(&data, options);
        let (mut from, mut found, mut calls) = (0u64, Vec::new(), 0);
        loop {
            calls += 1;
            assert!(calls < 50, "the loop runs on");
            match scanner.resume(from) {
                Ok(r) => {
                    found.extend(r.blocks.iter().map(|b| b.start_bit));
                    assert!(r.data.iter().all(|&b| b == 0));
                    assert_eq!(r.data.len(), r.blocks.len() * 45_899_235);
                    if r.end.is_some() {
                        break;
                    }
                    from = r.rescan_bit;
                }
                Err(e) => panic!("at {frac}: {e:?} after {found:?}"),
            }
        }
        let intact: Vec<u64> = [0usize, 2, 4, 6, 8, 9, 10].iter().map(|&i| starts[i]).collect();
        assert_eq!(found, intact, "at {frac}");
    }
}

#[test]
fn an_exact_output_limit_keeps_every_block() {
    let input = mixed(350_000, 17);
    let packed = compress(&input, 1);
    let n = input.len() as u64;
    let streams = zipfast::codec::bzip2_resume_once(&packed, 0, n).unwrap();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].data, input);
    assert_eq!(streams[0].stream_crc_verified(), Some(true));
    let r = resume(&packed, 0, &ScanOptions { max_output: n, ..Default::default() }).unwrap();
    assert_eq!(r.data, input);
    // one byte less: every block that fits, then the limit, reported as the caller's
    let r = resume(&packed, 0, &ScanOptions { max_output: n - 1, ..Default::default() }).unwrap();
    assert_eq!(r.stopped, Some(Bzip2BlockError::OutputLimit { limit: n - 1 }));
    assert_eq!(r.data, input[..r.data.len()]);
    assert_eq!(r.rescan_bit, r.next_bit, "more room retries the block");
    // a 1000-byte file with a 1000-byte limit
    let small = mixed(1000, 18);
    let streams = zipfast::codec::bzip2_resume_once(&compress(&small, 9), 0, 1000).unwrap();
    assert_eq!(streams[0].data, small);
}

#[test]
fn entries_are_bounded_apart_from_the_output() {
    let one = compress(b"a", 9);
    let buf: Vec<u8> = one.iter().copied().cycle().take(one.len() * 10_000).collect();
    // each one-block stream is two entries (its Resumed and its block); 100 entries hold 50 streams
    let options = ScanOptions { max_entries: 100, ..Default::default() };
    let streams = Bzip2Scanner::new(&buf, options).resume_streams(0).unwrap();
    assert_eq!(streams.len(), 51, "50 that fit, then the one that says the limit was reached");
    assert!(streams[..50].iter().all(|s| s.data == b"a" && s.stream_crc_verified() == Some(true)));
    assert_eq!(streams[50].stopped, Some(Bzip2BlockError::EntryLimit { limit: 100 }));
    assert_eq!(streams[50].next_bit, 50 * one.len() as u64 * 8);
    // the default holds all 10,000
    assert_eq!(zipfast::codec::bzip2_resume_once(&buf, 0, MAX).unwrap().len(), 10_000);
    // and the output limit is output only
    assert_eq!(zipfast::codec::bzip2_resume_once(&buf, 0, 10_000).unwrap().len(), 10_000);
}

#[test]
fn an_empty_stream_counts_only_when_another_follows() {
    let empty = compress(&[], 9);
    let options = ScanOptions { max_candidates: 0, ..Default::default() };
    let streams = Bzip2Scanner::new(&empty, options).resume_streams(0).unwrap();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].stopped, None);
    assert_eq!(streams[0].stream_crc_verified(), Some(true));
    // data after the end isn't another stream either
    let mut tail = empty.clone();
    tail.extend_from_slice(b"junk");
    assert_eq!(Bzip2Scanner::new(&tail, options).resume_streams(0).unwrap().len(), 1);
    // a second stream: the first, empty, is charged, and the stop is at the second's header
    let two = [empty.clone(), empty.clone()].concat();
    let streams = Bzip2Scanner::new(&two, options).resume_streams(0).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[1].stopped, Some(Bzip2BlockError::TooManyCandidates { tried: 1, next_bit: 14 * 8 }));
    assert_eq!(streams[1].next_bit, 14 * 8);
}

#[test]
fn a_damaged_level_digit_loses_no_block() {
    // "BZh9" read as "BZh1": the level-9 blocks would all pass a level-1 bound
    let (mut data, starts) = zero_stream(3);
    data[3] = b'1';
    assert!(matches!(decode_stream(&data, MAX), Err(Bzip2BlockError::Corrupt(_))), "strict where it is asked for");
    let mut scanner = Bzip2Scanner::new(&data, ScanOptions::default());
    let r = scanner.resume(0).unwrap();
    assert_eq!(r.blocks.iter().map(|b| b.start_bit).collect::<Vec<_>>(), starts);
    assert_eq!(r.data.len(), 3 * 45_899_235);
    assert_eq!(r.stopped, None);
    assert_eq!(r.stream_crc_verified(), Some(true));
    // the credit the accepted blocks gave back is capped at max_work + MAX_BLOCK_WORK in hand
    assert_eq!(scanner.budget().remaining(), DEFAULT_MAX_WORK + MAX_BLOCK_WORK);
    let streams = zipfast::codec::bzip2_resume_once(&data, 0, MAX).unwrap();
    assert_eq!(streams[0].blocks.len(), 3);
}

#[test]
fn a_bzh1_stream_does_not_bound_a_damaged_bzh9_stream_after_it() {
    let small = mixed(600_000, 19);
    let first = compress(&small, 1);
    assert!(spans(&first).len() >= 3);
    let (mut second, starts) = zero_stream(4);
    // block 1 of the level-9 stream fails its CRC
    second[(starts[1] / 8) as usize + 6] ^= 1;
    let data = [first.clone(), second].concat();
    let base = first.len() as u64 * 8;
    let mut scanner = Bzip2Scanner::new(&data, ScanOptions::default());
    let (mut from, mut found, mut calls) = (0u64, Vec::new(), 0);
    loop {
        calls += 1;
        assert!(calls < 10, "the loop runs on");
        let streams = zipfast::codec::bzip2_resume(&mut scanner, from).unwrap();
        found.extend(streams.iter().flat_map(|s| s.blocks.iter().map(|b| b.start_bit)));
        let last = streams.last().unwrap();
        if last.stopped.is_none() {
            break;
        }
        from = last.rescan_bit;
    }
    let level9: Vec<u64> = found.into_iter().filter(|&b| b >= base).collect();
    assert_eq!(level9, [0usize, 2, 3].map(|i| base + starts[i]), "every intact level-9 block, after the damage too");
}

#[test]
fn a_last_candidate_is_never_cut_short_by_what_is_left() {
    // four blocks that decode in full and then fail their CRC (damage at the very end: the costliest kind), then
    // intact ones. The default budget covers four rejections with a little left; the first intact block after them
    // still runs to its end and is accepted, and its credit pays for the rest.
    let (mut data, starts) = zero_stream(8);
    for &start in &starts[..4] {
        data[(start / 8) as usize + 6] ^= 1;
    }
    let mut scanner = Bzip2Scanner::new(&data, ScanOptions::default());
    let r = scanner.resume(0).unwrap();
    assert_eq!(r.blocks.iter().map(|b| b.start_bit).collect::<Vec<_>>(), starts[4..]);
    assert!(r.end.is_some() && r.stopped.is_none());
    assert_eq!(r.data.len(), 4 * 45_899_235);
    // a fifth damaged block in a row is one past the bound, and spends the budget
    let (mut data, starts) = zero_stream(6);
    for &start in &starts[..5] {
        data[(start / 8) as usize + 6] ^= 1;
    }
    assert_eq!(resume(&data, 0, &ScanOptions::default()), Err(Bzip2BlockError::WorkLimit { next_bit: starts[4] + 1 }));
}

#[test]
fn a_member_read_as_it_grows_loses_nothing() {
    let input = mixed(1_300_000, 20);
    let packed = compress(&input, 1);
    let blocks = spans(&packed).len();
    assert!(blocks >= 10, "{blocks} blocks");
    // far more calls end inside a block than the candidate count allows, and the work they did adds up past the
    // budget: each charge for a cut-off candidate is refunded once more data decodes it again
    let step = packed.len() / 400;
    let options = ScanOptions { max_candidates: 4, max_work: MAX_BLOCK_WORK, ..Default::default() };
    let mut scanner = Bzip2Scanner::new(&packed[..0], options);
    let (mut from, mut out, mut truncated, mut done) = (0u64, Vec::new(), 0, false);
    let mut len = 0;
    while !done {
        len = (len + step).min(packed.len());
        scanner.extend(&packed[..len]).unwrap();
        // every call either reaches the end or stops where the data does
        match scanner.resume(from) {
            Ok(r) => {
                out.extend_from_slice(&r.data);
                from = r.rescan_bit;
                match r.stopped {
                    None if r.end.is_some() => done = true,
                    Some(Bzip2BlockError::Truncated) => truncated += 1,
                    other => panic!("at {len}: {other:?}"),
                }
            }
            Err(Bzip2BlockError::Truncated) => truncated += 1,
            Err(Bzip2BlockError::NotFound) if len < 16 => {}
            Err(e) => panic!("at {len} of {}: {e:?}", packed.len()),
        }
    }
    assert!(truncated > 300, "{truncated}");
    assert_eq!(out, input);
    assert_eq!(scanner.budget().tried(), 0);

    // the same buffer, not grown: no refund, so a caller that keeps asking spends the budget
    let cut = &packed[..packed.len() / 2];
    let mut scanner = Bzip2Scanner::new(cut, options);
    let mut from = 0;
    let stop = (0..20)
        .find_map(|_| match scanner.resume(from) {
            Ok(r) => {
                from = r.rescan_bit;
                None
            }
            Err(Bzip2BlockError::Truncated) => {
                scanner.extend(cut).unwrap();
                None
            }
            Err(e) => Some(e),
        })
        .unwrap();
    assert!(matches!(stop, Bzip2BlockError::TooManyCandidates { tried: 5, .. }), "{stop:?}");
}

#[test]
fn extend_takes_only_the_same_data_grown() {
    let packed = compress(&mixed(10_000, 21), 9);
    let mut scanner = Bzip2Scanner::new(&packed[..100], ScanOptions::default());
    assert_eq!(scanner.extend(&packed[..99]), Err(Bzip2BlockError::NotExtension));
    let (mut head, mut tail) = (packed.clone(), packed.clone());
    head[0] ^= 1;
    tail[99] ^= 1;
    assert_eq!(scanner.extend(&head), Err(Bzip2BlockError::NotExtension));
    assert_eq!(scanner.extend(&tail), Err(Bzip2BlockError::NotExtension));
    assert_eq!(scanner.data().len(), 100, "unchanged");
    scanner.extend(&packed[..100]).unwrap();
    scanner.extend(&packed).unwrap();
    assert_eq!(scanner.resume(0).unwrap().stream_crc_verified(), Some(true));
    // from nothing
    let mut scanner = Bzip2Scanner::new(&[], ScanOptions::default());
    scanner.extend(&packed).unwrap();
    assert_eq!(scanner.resume_streams(0).unwrap()[0].stream_crc_verified(), Some(true));
}

#[test]
fn paging_by_entries_keeps_the_stream_crc_checks() {
    let one = compress(&mixed(3000, 22), 9);
    let k = 12;
    let buf: Vec<u8> = one.iter().copied().cycle().take(one.len() * k).collect();
    let mut scanner = Bzip2Scanner::new(&buf, ScanOptions { max_entries: 5, ..Default::default() });
    let (mut from, mut verified, mut calls) = (0u64, 0, 0);
    loop {
        calls += 1;
        assert!(calls < 50, "the loop runs on");
        let streams = scanner.resume_streams(from).unwrap();
        verified += streams.iter().filter(|s| s.stream_crc_verified() == Some(true)).count();
        let last = streams.last().unwrap();
        match last.stopped {
            None => break,
            Some(Bzip2BlockError::EntryLimit { limit: 5 }) => from = last.rescan_bit,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(verified, k, "every stream checked against its end marker, across pages");

    // within a stream, the block past the entry limit is not decoded until the next call
    let input = mixed(500_000, 23);
    let packed = compress(&input, 1);
    let sp = spans(&packed);
    let mut scanner = Bzip2Scanner::new(&packed, ScanOptions { max_entries: 1, ..Default::default() });
    let (mut from, mut out) = (0u64, Vec::new());
    for (i, span) in sp.iter().enumerate() {
        let r = scanner.resume(from).unwrap();
        assert_eq!(r.blocks.len(), 1);
        assert_eq!(r.blocks[0].start_bit, span.0);
        assert_eq!(r.from_stream_start, i == 0);
        out.extend_from_slice(&r.data);
        if i + 1 < sp.len() {
            assert_eq!(r.stopped, Some(Bzip2BlockError::EntryLimit { limit: 1 }));
            assert_eq!(r.rescan_bit, span.1, "at the next block, which was not decoded");
        } else {
            assert!(r.end.is_some());
        }
        from = r.rescan_bit;
    }
    assert_eq!(out, input);
}

#[test]
fn no_entries_is_an_error_not_a_spin() {
    let packed = compress(b"abc", 9);
    let none = ScanOptions { max_entries: 0, ..Default::default() };
    assert_eq!(resume(&packed, 0, &none), Err(Bzip2BlockError::EntryLimit { limit: 0 }));
    assert_eq!(Bzip2Scanner::new(&packed, none).resume_streams(0), Err(Bzip2BlockError::EntryLimit { limit: 0 }));
    let one = ScanOptions { max_entries: 1, ..Default::default() };
    assert_eq!(Bzip2Scanner::new(&packed, one).resume_streams(0), Err(Bzip2BlockError::EntryLimit { limit: 1 }));
    assert_eq!(resume(&packed, 0, &one).unwrap().data, b"abc");
}

/// A false block header whose data never ends inside 675 KB: 64 byte values in use, two tables whose codes cover
/// every 6-bit window but `111111` (so zeros decode as symbols forever), and 18,001 selectors.
fn endless_candidate(w: &mut W) {
    w.put(BLOCK_MAGIC, 48);
    w.put(0, 32);
    w.put(0, 1);
    w.put(0, 24);
    w.put(0x5555, 16);
    for _ in 0..8 {
        w.put(0x5555, 16);
    }
    w.put(2, 3);
    w.put(18_001, 15);
    for _ in 0..18_001 {
        w.put(0, 1);
    }
    for _ in 0..2 {
        // RUNA 7, RUNB 8, 63 MTF symbols 6, EOB 8
        w.put(7, 5);
        w.put(0, 1);
        w.put(0b10, 2);
        w.put(0, 1);
        w.put(0b1111, 4);
        w.put(0, 1);
        for _ in 0..62 {
            w.put(0, 1);
        }
        w.put(0b1010, 4);
        w.put(0, 1);
    }
}

#[test]
fn overlapping_cut_off_candidates_are_not_refunded_on_every_extension() {
    let mut w = W::default();
    w.put(u64::from(u32::from_be_bytes(*b"BZh9")), 32);
    for _ in 0..64 {
        endless_candidate(&mut w);
    }
    let mut full = w.done();
    let headers = full.len();
    full.resize(headers + 800_000, 0);
    // grown 16 KB at a time, every call ends inside the 64 candidates; only the last is refunded, so the other 63
    // are charged on each call and the budget runs out within a few extensions
    let step = 16 << 10;
    let mut len = headers + step;
    let mut scanner = Bzip2Scanner::new(&full[..len], ScanOptions::default());
    let t = std::time::Instant::now();
    let mut extends = 0;
    let stop = loop {
        match scanner.resume(0) {
            Err(Bzip2BlockError::Truncated) if len < full.len() => {}
            other => break other,
        }
        extends += 1;
        assert!(extends < 20, "the budget never ran out: {:?}", scanner.budget());
        len = (len + step).min(full.len());
        scanner.extend(&full[..len]).unwrap();
    };
    eprintln!("cut-off candidates: {extends} extensions, {:?}, {stop:?}", t.elapsed());
    assert!(
        matches!(stop, Err(Bzip2BlockError::WorkLimit { .. } | Bzip2BlockError::BudgetSpent)),
        "{stop:?} after {extends}"
    );
}

#[test]
fn a_block_failing_just_before_the_end_is_retried_when_more_arrives() {
    let input = mixed(5000, 24);
    let mut packed = compress(&input, 9);
    let sp = spans(&packed);
    assert_eq!(sp.len(), 1);
    // the first block's stored CRC (bits 80..112) flipped
    packed[10] ^= 1;
    let end = sp[0].1;
    for extra in 1..=3u64 {
        let cut = &packed[..(end.div_ceil(8) + extra) as usize];
        // the strict decoder reports the failure as it is
        assert!(matches!(decode_block_at(cut, FIRST_BLOCK_BIT, 9, MAX), Err(Bzip2BlockError::Crc { .. })));
        // the scanner can't tell it from a block cut short: Truncated, retried when more arrives
        let mut scanner = Bzip2Scanner::new(cut, ScanOptions::default());
        assert_eq!(scanner.next_block(0).err(), Some(Bzip2BlockError::Truncated), "{extra} bytes past it");
        let r = Bzip2Scanner::new(cut, ScanOptions::default()).resume(0);
        assert_eq!(r.err(), Some(Bzip2BlockError::Truncated));
        // with the rest, it is a CRC failure, charged
        scanner.extend(&packed).unwrap();
        match scanner.next_block(0).unwrap() {
            Found::End(e) => assert_eq!(e.start_bit, end),
            other => panic!("{other:?}"),
        }
        assert_eq!(scanner.budget().tried(), 1, "charged once: the cut-off charge was refunded");
    }
}

#[test]
fn a_scanner_follows_a_vec_as_it_grows() {
    let input = mixed(400_000, 25);
    let packed = compress(&input, 1);
    let mut buf: Vec<u8> = Vec::with_capacity(16);
    let mut state = Bzip2Scanner::new(&buf, ScanOptions::default()).into_state();
    let (mut from, mut out) = (0u64, Vec::new());
    for chunk in packed.chunks(50_000) {
        // the buffer is written to (and reallocated) while no scanner borrows it
        buf.extend_from_slice(chunk);
        let mut scanner = state.rebind(&buf).unwrap();
        match scanner.resume(from) {
            Ok(r) => {
                out.extend_from_slice(&r.data);
                from = r.rescan_bit;
            }
            Err(Bzip2BlockError::Truncated) => {}
            Err(e) => panic!("{e:?}"),
        }
        state = scanner.into_state();
    }
    assert_eq!(out, input);
    assert_eq!(state.budget().tried(), 0);
    // a different buffer, or the same length again from elsewhere, is refused
    let copy = buf.clone();
    assert_eq!(state.clone().rebind(&copy).err(), Some(Bzip2BlockError::NotExtension));
    let mut other = buf.clone();
    other.push(0);
    other[0] ^= 1;
    assert_eq!(state.clone().rebind(&other).err(), Some(Bzip2BlockError::NotExtension));
    // the very same slice is fine, and so is the scanner's own rebind
    let scanner = state.rebind(&buf).unwrap();
    assert!(scanner.rebind(&buf).is_ok());
}
