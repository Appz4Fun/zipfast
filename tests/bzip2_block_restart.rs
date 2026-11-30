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
    BLOCK_MAGIC, Bzip2BlockError, FIRST_BLOCK_BIT, Found, MarkerKind, ScanOptions, StreamCrc, decode_block_at,
    decode_stream, find_marker, next_block, peek_block_crc, read_end_at, resume, stream_level,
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
        let b = decode_block_at(packed, bit, level).unwrap();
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
        match next_block(&packed, bit, &ScanOptions { level, ..Default::default() }).unwrap() {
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
        let r = resume(&packed, 0, &ScanOptions::default(), MAX).unwrap();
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
    let options = ScanOptions { level: 1, ..Default::default() };

    // bytes in the middle of block 1 overwritten
    let mut bad = packed.clone();
    let mid = ((b1_start + b1_end) / 16) as usize;
    for (i, b) in bad[mid..mid + 64].iter_mut().enumerate() {
        *b ^= 0x5a ^ i as u8;
    }
    assert!(decode_block_at(&bad, b1_start, 1).is_err());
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
    let r = resume(&bad, 0, &options, MAX).unwrap();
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
        let r = resume(tail, 0, &ScanOptions::default(), MAX).unwrap();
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

    assert!(matches!(decode_block_at(&buf, fake, 1), Err(Bzip2BlockError::Crc { .. })));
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
        assert!(decode_block_at(&buf, p, 9).is_err());
    }
    let err = next_block(&buf, 0, &ScanOptions::default()).unwrap_err();
    assert!(matches!(err, Bzip2BlockError::NotFound | Bzip2BlockError::Truncated), "{err:?}");
    let err = next_block(&buf, 0, &ScanOptions { max_candidates: 5, ..Default::default() }).unwrap_err();
    assert_eq!(err, Bzip2BlockError::TooManyCandidates { tried: 6 });
}

#[test]
fn randomised_blocks_are_refused_and_level_bounds_the_block() {
    let input = mixed(250_000, 5);
    let packed = compress(&input, 9);
    let mut bad = packed.clone();
    // the randomised bit follows the 48-bit magic and 32-bit CRC
    let bit = FIRST_BLOCK_BIT + 80;
    bad[(bit / 8) as usize] |= 0x80 >> (bit % 8);
    assert_eq!(decode_block_at(&bad, FIRST_BLOCK_BIT, 9), Err(Bzip2BlockError::Randomised));
    // a 250 KB block passes the 100 KB a level-1 header allows
    assert!(matches!(decode_block_at(&packed, FIRST_BLOCK_BIT, 1), Err(Bzip2BlockError::Corrupt(_))));
    assert_eq!(decode_block_at(&packed, FIRST_BLOCK_BIT, 0), Err(Bzip2BlockError::Level));
    assert_eq!(decode_block_at(&packed, FIRST_BLOCK_BIT, 10), Err(Bzip2BlockError::Level));
    assert_eq!(decode_block_at(&packed, 0, 9), Err(Bzip2BlockError::NotMagic));
    assert!(decode_block_at(&packed, FIRST_BLOCK_BIT, 2).is_ok_and(|b| b.data == input[..]));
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
        if let Ok(r) = resume(part, 0, &ScanOptions::default(), MAX) {
            assert!(r.end.is_none() && r.stopped.is_some(), "cut {cut}");
        }
    }
    // a multi-block stream at a sample of cuts
    let input = mixed(400_000, 7);
    let packed = compress(&input, 1);
    for cut in (0..packed.len()).step_by(997) {
        let part = &packed[..cut];
        assert!(decode_stream(part, MAX).is_err(), "cut {cut}");
        let _ = resume(part, 0, &ScanOptions::default(), MAX);
        let _ = zipfast::codec::bzip2_resume(part, 0, MAX);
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
        if let Ok(r) = resume(&bad, rng.below(bad.len() as u64 * 8), &ScanOptions::default(), MAX) {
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
        let _ = zipfast::codec::bzip2_resume(&junk, 0, MAX);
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
    let streams = zipfast::codec::bzip2_resume(&both, 0, MAX).unwrap();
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
    let streams = zipfast::codec::bzip2_resume(&bad, 0, MAX).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].data, a[sp[1].2.start..]);
    assert_eq!(streams[0].stream_crc_verified(), None);
    assert_eq!(streams[1].data, b);

    // the limit counts both streams
    let streams = zipfast::codec::bzip2_resume(&both, 0, a.len() as u64 + 1000).unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[1].stopped, Some(Bzip2BlockError::OutputLimit { limit: 1000 }));
}
