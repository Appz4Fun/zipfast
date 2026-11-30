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

//! Restarting a ZIP Deflate entry near a target (`zipfast::inflate64::restart`, `zipfast::map::complete_deflate`):
//! byte-exact restarts in flate2 streams at levels 1, 6 and 9 (with stored blocks, sync flushes and matches at the
//! window's edge) and in hand-built fixed-block streams, planted block-like patterns, no-candidate reporting with a
//! widened retry, a counting reader bounding the packed bytes read, and hostile input.

use std::io::{Read, Write};
use zipfast::inflate64::restart::{
    BlockKind, CrcProof, DeflateEntry, DeflatePlan, DeflateRestart, MIN_OVERLAP, RestartError, RestartOptions, plan,
    restart,
};
use zipfast::inflate64::{Error as InflateError, Inflater, Variant};

// ---- content ----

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

fn noise(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| rng.next() as u8).collect()
}

fn words(rng: &mut Rng, n: usize) -> Vec<u8> {
    const W: [&str; 24] = [
        "archive", "volume", "block", "header", "window", "match", "literal", "stream", "deflate", "restart", "offset",
        "packed", "output", "known", "plain", "text", "the", "of", "and", "a", "to", "in", "is", "zip",
    ];
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        out.extend_from_slice(W[rng.below(24) as usize].as_bytes());
        out.push(if rng.below(11) == 0 { b'\n' } else { b' ' });
        if rng.below(17) == 0 {
            out.extend_from_slice(format!("{}", rng.below(100_000)).as_bytes());
        }
    }
    out.truncate(n);
    out
}

/// Text, incompressible runs (stored blocks), and stretches whose nearest repeat is exactly a window back, so long
/// matches reach the window's edge.
fn mixed(seed: u64, n: usize) -> Vec<u8> {
    let mut rng = Rng(seed);
    let mut out = Vec::with_capacity(n + 70_000);
    while out.len() < n {
        match rng.below(5) {
            0 => {
                let n = 20_000 + rng.below(80_000) as usize;
                out.extend(noise(&mut rng, n))
            }
            1 if out.len() > 40_000 => {
                // a run copied from exactly 32 KiB back: the encoder's matches reach the window's edge
                let len = 300 + rng.below(3_000) as usize;
                for _ in 0..len {
                    let b = out[out.len() - 32_768];
                    out.push(b);
                }
            }
            _ => {
                let n = 30_000 + rng.below(120_000) as usize;
                out.extend(words(&mut rng, n))
            }
        }
    }
    out.truncate(n);
    out
}

fn deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Deflate with a sync flush every `every` bytes (each adds an empty stored block and ends the block before it).
fn deflate_flushed(data: &[u8], level: u32, every: usize) -> Vec<u8> {
    let mut c = flate2::Compress::new(flate2::Compression::new(level), false);
    let mut out = Vec::with_capacity(data.len() + 1024);
    for (i, chunk) in data.chunks(every).enumerate() {
        let last = (i + 1) * every >= data.len();
        let flush = if last { flate2::FlushCompress::Finish } else { flate2::FlushCompress::Sync };
        let start = c.total_in();
        loop {
            out.reserve(64 * 1024);
            let used = (c.total_in() - start) as usize;
            let status = c.compress_vec(&chunk[used..], &mut out, flush).unwrap();
            let used = (c.total_in() - start) as usize;
            if used == chunk.len() && (!last && out.capacity() > out.len() || status == flate2::Status::StreamEnd) {
                break;
            }
        }
    }
    out
}

// ---- a hand-built fixed-Huffman encoder (blocks of literals and greedy matches) ----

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
    fn code(&mut self, code: u32, len: u32) {
        self.put(code.reverse_bits() >> (32 - len), len);
    }
    fn fixed(&mut self, s: u32) {
        match s {
            0..=143 => self.code(0x30 + s, 8),
            144..=255 => self.code(0x190 + s - 144, 9),
            256..=279 => self.code(s - 256, 7),
            _ => self.code(0xC0 + s - 280, 8),
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.bytes.push(self.acc as u8);
        }
        self.bytes
    }
}

const LEN_BASE: [u32; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// Fixed-Huffman blocks of about `per_block` output bytes each, with greedy matches up to a window back.
fn fixed_stream(data: &[u8], per_block: usize) -> Vec<u8> {
    let mut w = BitWriter::default();
    let mut last_at: std::collections::HashMap<[u8; 4], usize> = std::collections::HashMap::new();
    let mut i = 0;
    let mut block_end = 0;
    let mut open = false;
    while i < data.len() {
        if !open {
            block_end = (i + per_block).min(data.len());
            w.put(u32::from(block_end == data.len()), 1);
            w.put(1, 2);
            open = true;
        }
        let mut emitted = 1;
        if i + 4 <= data.len() {
            let key: [u8; 4] = data[i..i + 4].try_into().unwrap();
            let cand = last_at.insert(key, i);
            if let Some(c) = cand
                && i - c <= 32_768
            {
                let mut len = 0;
                while len < 258 && i + len < data.len() && data[c + len] == data[i + len] {
                    len += 1;
                }
                if len >= 4 {
                    let li = LEN_BASE.iter().rposition(|&b| b as usize <= len).unwrap();
                    w.fixed(257 + li as u32);
                    w.put(len as u32 - LEN_BASE[li], LEN_EXTRA[li]);
                    let d = (i - c) as u32;
                    let di = DIST_BASE.iter().rposition(|&b| b <= d).unwrap();
                    w.code(di as u32, 5);
                    w.put(d - DIST_BASE[di], DIST_EXTRA[di]);
                    emitted = len;
                }
            }
        }
        if emitted == 1 {
            w.fixed(u32::from(data[i]));
        }
        i += emitted;
        if i >= block_end {
            w.fixed(256);
            open = false;
        }
    }
    w.finish()
}

// ---- running a restart ----

/// A reader that counts the bytes it hands out.
struct Counting<R> {
    inner: R,
    count: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

fn entry(packed: &[u8], plain: &[u8]) -> DeflateEntry {
    DeflateEntry { packed_size: packed.len() as u64, size: plain.len() as u64, crc32: Some(crc32fast::hash(plain)) }
}

struct Run {
    result: Result<DeflateRestart, RestartError>,
    out: Vec<u8>,
    read: u64,
    plan: DeflatePlan,
}

fn run_with(packed: &[u8], plain: &[u8], known: &[u8], target: u64, options: &RestartOptions) -> Run {
    let e = entry(packed, plain);
    let p = plan(&e, target, options);
    run_plan(packed, &e, known, &p, options)
}

fn run_plan(packed: &[u8], e: &DeflateEntry, known: &[u8], p: &DeflatePlan, options: &RestartOptions) -> Run {
    let mut reader = Counting { inner: &packed[p.fetch_from as usize..], count: 0 };
    let mut out = Vec::new();
    let result = restart(e, p, &mut reader, 0, &known[..p.target as usize], &mut out, options);
    Run { result, out, read: reader.count, plan: *p }
}

/// Restarts at `target`, widening the search as a caller would when a region holds no proven restart (the average
/// packing ratio can put the estimate past the target on mixed content), and checks everything a good restart
/// promises.
fn exact(packed: &[u8], plain: &[u8], target: u64, options: &RestartOptions, what: &str) -> DeflateRestart {
    let e = entry(packed, plain);
    let mut p = plan(&e, target, options);
    let mut tries = 0;
    let (run, r) = loop {
        tries += 1;
        let run = run_plan(packed, &e, plain, &p, options);
        match &run.result {
            Ok(r) => {
                let r = r.clone();
                break (run, r);
            }
            Err(RestartError::NotFound { retry: Some(wider), .. }) if tries < 12 => p = *wider,
            Err(err) => panic!("{what}, target {target}, try {tries}: {err:?}"),
        }
    };
    assert!(run.out == plain[target as usize..], "{what}, target {target}: output differs");
    assert_eq!(r.written, plain.len() as u64 - target, "{what}");
    assert_eq!(r.crc, CrcProof::Proven, "{what}");
    assert_eq!(r.redecode, target - r.output, "{what}");
    if !r.entry_start {
        assert!(r.redecode >= MIN_OVERLAP, "{what}, target {target}: overlap {}", r.redecode);
        assert!(r.restart_bit >= run.plan.fetch_from * 8 && r.restart_bit <= run.plan.estimate * 8 + 7, "{what}");
    }
    // every packed byte from fetch_from to the entry's end is read once, and nothing else
    assert_eq!(run.read, packed.len() as u64 - run.plan.fetch_from, "{what}");
    assert_eq!(r.fetched, run.plan.fetch_from..packed.len() as u64, "{what}");
    r
}

fn small_search() -> RestartOptions {
    RestartOptions { search: 96 * 1024, ..RestartOptions::default() }
}

fn targets(len: usize, n: usize) -> Vec<u64> {
    (1..=n).map(|k| (len as u64 * k as u64 / (n as u64 + 1)).max(MIN_OVERLAP + 1)).collect()
}

// ---- tests ----

#[test]
fn flate2_levels_1_6_9_restart_byte_exact_at_many_offsets() {
    let plain = mixed(0x5EED_0001, 2_500_000);
    for level in [1, 6, 9] {
        let packed = deflate(&plain, level);
        let mut kinds = std::collections::HashSet::new();
        for target in targets(plain.len(), 9) {
            let r = exact(&packed, &plain, target, &small_search(), &format!("level {level}"));
            kinds.insert(r.block);
            assert!(!r.entry_start, "level {level}, target {target}: restarted at the entry's start");
        }
        // (flate2's fastest level may write one long fixed-code block)
        assert!(level == 1 || kinds.contains(&BlockKind::Dynamic), "level {level}: {kinds:?}");
    }
}

#[test]
fn stored_blocks_and_sync_flushes_restart_byte_exact() {
    let plain = mixed(0x5EED_0002, 1_500_000);
    // level 0: nothing but stored blocks
    let stored = deflate(&plain, 0);
    for target in targets(plain.len(), 6) {
        let r = exact(&stored, &plain, target, &small_search(), "level 0");
        assert_eq!(r.block, BlockKind::Stored);
    }
    // sync flushes every 40 000 bytes: block ends and empty stored blocks everywhere
    for level in [1, 6, 9] {
        let packed = deflate_flushed(&plain, level, 40_000);
        for target in targets(plain.len(), 6) {
            exact(&packed, &plain, target, &small_search(), &format!("flushed level {level}"));
        }
    }
    // a stream where noise forces stored blocks among compressed ones: some restart lands on a stored block
    let mut rng = Rng(7);
    let mut alt = Vec::new();
    while alt.len() < 1_200_000 {
        alt.extend(words(&mut rng, 70_000));
        alt.extend(noise(&mut rng, 70_000));
    }
    let packed = deflate(&alt, 6);
    let kinds: std::collections::HashSet<_> = targets(alt.len(), 12)
        .into_iter()
        .map(|t| exact(&packed, &alt, t, &small_search(), "alternating").block)
        .collect();
    assert!(kinds.contains(&BlockKind::Stored), "{kinds:?}");
}

#[test]
fn matches_at_the_window_edge_restart_byte_exact() {
    // content whose every repeat is exactly 32 KiB back
    let mut rng = Rng(11);
    let mut plain = words(&mut rng, 32_768);
    let unique = noise(&mut rng, 32_768);
    plain.extend(&unique);
    while plain.len() < 900_000 {
        let b = plain[plain.len() - 32_768];
        plain.push(b);
        if plain.len().is_multiple_of(5000) {
            plain.push(rng.next() as u8);
        }
    }
    for level in [1, 6, 9] {
        let packed = deflate(&plain, level);
        for target in targets(plain.len(), 5) {
            exact(&packed, &plain, target, &small_search(), &format!("window edge, level {level}"));
        }
    }
}

#[test]
fn fixed_block_streams_restart_in_the_second_pass() {
    let plain = mixed(0x5EED_0003, 700_000);
    let packed = fixed_stream(&plain, 20_000);
    // the stream decodes as written
    let mut check = Vec::new();
    flate2::read::DeflateDecoder::new(&packed[..]).read_to_end(&mut check).unwrap();
    assert!(check == plain);
    for target in targets(plain.len(), 6) {
        let r = exact(&packed, &plain, target, &small_search(), "fixed blocks");
        assert_eq!(r.block, BlockKind::Fixed);
    }
}

/// A raw Deflate part of a longer stream: a fresh compressor (its matches reach only its own data), ended by a sync
/// flush (byte aligned, not final) or, with `last`, the final block.
fn deflate_part(data: &[u8], level: u32, last: bool) -> Vec<u8> {
    let mut c = flate2::Compress::new(flate2::Compression::new(level), false);
    let flush = if last { flate2::FlushCompress::Finish } else { flate2::FlushCompress::Sync };
    let mut out = Vec::with_capacity(data.len() + 1024);
    loop {
        out.reserve(64 * 1024);
        let used = c.total_in() as usize;
        let status = c.compress_vec(&data[used..], &mut out, flush).unwrap();
        if c.total_in() as usize == data.len()
            && (status == flate2::Status::StreamEnd || !last && out.capacity() > out.len())
        {
            return out;
        }
    }
}

/// Stored blocks (not final) carrying `data` verbatim.
fn stored_blocks(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(65_535) {
        out.push(0);
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Valid Deflate streams planted in stored blocks: their headers pass every cheap check, decode without a window, and
/// decode to text found earlier in the plaintext, but their output stops matching before the target, so the overlap
/// proof rejects them. The restart found is exact and never at a plant's header.
#[test]
fn planted_block_streams_are_rejected_by_the_overlap_proof() {
    let mut rng = Rng(21);
    let text = words(&mut rng, 400_000);
    let mut region = Vec::new();
    let mut plants = Vec::new();
    for k in 0..24 {
        region.extend(noise(&mut rng, 3_000));
        // a stream decoding to 40 KB of the earlier text (found there: the alignment holds, the overlap does not)
        let from = 20_000 + k * 13_000;
        let planted = deflate(&text[from..from + 40_000], 9);
        plants.push((region.len(), planted.len()));
        region.extend(&planted);
    }
    region.extend(noise(&mut rng, 3_000));
    let tail = words(&mut rng, 300_000);
    let plain = [&text[..], &region, &tail].concat();
    let head = deflate_part(&text, 6, false);
    let carried = stored_blocks(&region);
    let packed = [&head[..], &carried, &deflate_part(&tail, 6, true)].concat();
    let mut check = Vec::new();
    flate2::read::DeflateDecoder::new(&packed[..]).read_to_end(&mut check).unwrap();
    assert!(check == plain);
    // where each plant's first header lies in the packed stream (5 header bytes per 65535 carried)
    let headers: Vec<u64> =
        plants.iter().map(|&(at, _)| (head.len() + 5 * (at / 65_535 + 1) + at) as u64 * 8).collect();
    for (&h, &(at, n)) in headers.iter().zip(&plants) {
        let h = (h / 8) as usize;
        assert_eq!(&packed[h..h + 16.min(n)], &region[at..at + 16.min(n)], "plant at {at}");
    }
    let start = text.len() as u64;
    let end = start + region.len() as u64;
    let mut rejected = 0;
    for target in [start + 80_000, start + 120_000, end, end + 30_000, end + 100_000] {
        let options = RestartOptions { search: 256 * 1024, ..Default::default() };
        let r = exact(&packed, &plain, target, &options, "plants");
        rejected += r.rejected;
        assert!(!headers.contains(&r.restart_bit), "target {target}: restarted at a plant's header");
        assert!(r.candidates > 0);
    }
    // the plants decode to text found earlier, so they reach the overlap proof, and fail it there
    assert!(rejected >= 5, "plants never reached the overlap proof ({rejected} proofs rejected)");
}

/// Known plaintext that is not the entry's: no restart is ever accepted, wherever the difference lies.
#[test]
fn no_false_restart_is_ever_accepted() {
    let plain = mixed(0x5EED_0004, 1_200_000);
    let packed = deflate(&plain, 6);
    let other = mixed(0x5EED_9999, 1_200_000);
    for target in targets(plain.len(), 5) {
        // another file's plaintext
        let run = run_with(&packed, &plain, &other, target, &small_search());
        assert!(matches!(run.result, Err(RestartError::NotFound { .. })), "{:?}", run.result);
        // one byte changed inside the overlap, just before the target
        let mut bad = plain.clone();
        bad[target as usize - 100] ^= 0x40;
        let run = run_with(&packed, &plain, &bad, target, &small_search());
        assert!(run.result.is_err(), "target {target}: {:?}", run.result);
        // one byte changed long before any window: the overlap holds, the CRC32 of the whole entry does not
        let mut bad = plain.clone();
        bad[10] ^= 0x40;
        let run = run_with(&packed, &plain, &bad, target, &small_search());
        assert!(matches!(run.result, Err(RestartError::Crc { .. })), "target {target}: {:?}", run.result);
    }
}

/// A search region holding no block start reports so with a wider plan; retrying with it finds the restart.
#[test]
fn no_candidate_reports_and_the_widened_retry_finds_one() {
    let plain = mixed(0x5EED_0005, 1_500_000);
    let packed = deflate(&plain, 9);
    let e = entry(&packed, &plain);
    let mut not_found = 0;
    for target in targets(plain.len(), 5) {
        let options = RestartOptions { search: 64, ..Default::default() };
        let mut p = plan(&e, target, &options);
        let mut tries = 0;
        let r = loop {
            tries += 1;
            assert!(tries < 20, "target {target}: never found");
            let run = run_plan(&packed, &e, &plain, &p, &options);
            match run.result {
                Ok(r) => break (r, run.out),
                Err(RestartError::NotFound { searched, retry, exhausted, .. }) => {
                    assert!(!exhausted);
                    assert_eq!(searched, p.search());
                    assert!(run.out.is_empty(), "nothing is written before a restart is proven");
                    let wider = retry.expect("a wider plan while the region does not start at 0");
                    assert!(wider.fetch_from < p.fetch_from && wider.estimate == p.estimate && wider.target == target);
                    not_found += 1;
                    p = wider;
                }
                Err(e) => panic!("target {target}: {e:?}"),
            }
        };
        assert!(r.1 == plain[target as usize..]);
    }
    assert!(not_found >= 5, "{not_found}");
    // a region at the entry's start has nothing wider: known plaintext of another file is never matched there
    let p = DeflatePlan { target: 100_000, estimate: 64, fetch_from: 0 };
    let other = mixed(0x5EED_7777, 100_000);
    let run = run_plan(&packed, &e, &other, &p, &RestartOptions::default());
    assert!(matches!(run.result, Err(RestartError::NotFound { retry: None, .. })), "{:?}", run.result);
}

/// The packed bytes read are exactly the search region plus the rest of the entry, read once.
#[test]
fn a_counting_reader_sees_only_the_search_region_and_the_rest() {
    let plain = mixed(0x5EED_0006, 2_000_000);
    let packed = deflate(&plain, 6);
    for search in [32 * 1024u64, 128 * 1024, 512 * 1024] {
        for target in targets(plain.len(), 4) {
            let options = RestartOptions { search, ..Default::default() };
            let e = entry(&packed, &plain);
            let mut p = plan(&e, target, &options);
            let first_region = p.estimate - p.fetch_from;
            let mut retries = 0u32;
            // a region holding no block start is widened, as a caller would
            let (run, r) = loop {
                let run = run_plan(&packed, &e, &plain, &p, &options);
                match &run.result {
                    Ok(r) => {
                        let r = r.clone();
                        break (run, r);
                    }
                    Err(RestartError::NotFound { retry: Some(wider), .. }) => {
                        p = *wider;
                        retries += 1;
                    }
                    Err(e) => panic!("search {search}, target {target}: {e:?}"),
                }
            };
            assert!(run.out == plain[target as usize..]);
            let region = run.plan.estimate - run.plan.fetch_from;
            let rest = packed.len() as u64 - run.plan.estimate;
            // each widening multiplies the region by four (from at least 4 KiB)
            assert!(first_region <= search);
            assert!(region <= first_region.max(4096) * 4u64.pow(retries), "search {search}, {retries} retries");
            assert_eq!(run.read, region + rest, "search {search}, target {target}");
            assert_eq!(r.fetched.end - r.fetched.start, run.read);
        }
    }
}

/// A target near the start restarts at the entry's first block; known plaintext short of the target is asked for.
#[test]
fn near_the_start_and_short_plaintext() {
    let plain = mixed(0x5EED_0007, 400_000);
    let packed = deflate(&plain, 6);
    let r = exact(&packed, &plain, 1_000, &RestartOptions::default(), "near the start");
    assert!(r.entry_start);
    assert_eq!((r.output, r.restart_bit), (0, 0));
    let e = entry(&packed, &plain);
    let p = plan(&e, 300_000, &RestartOptions::default());
    let mut out = Vec::new();
    let r = restart(&e, &p, &packed[p.fetch_from as usize..], 0, &plain[..200_000], &mut out, &Default::default());
    assert!(matches!(r, Err(RestartError::NeedMore { ref needed }) if *needed == (0..300_000)), "{r:?}");
    let p = DeflatePlan { target: plain.len() as u64, ..p };
    let r = restart(&e, &p, &packed[..], 0, &plain, &mut out, &Default::default());
    assert!(matches!(r, Err(RestartError::Target { .. })), "{r:?}");
}

/// Hostile input: random bytes, truncation, damage after the restart, a size that lies, tiny budgets. Every case is
/// a typed error, nothing past the declared size reaches the sink, and the work stays within the budget.
#[test]
fn hostile_streams_are_typed_errors_with_bounded_work() {
    let plain = mixed(0x5EED_0008, 900_000);
    let packed = deflate(&plain, 6);
    let target = 600_000u64;
    let opts = small_search();
    // random packed bytes, all zeros, all ones
    let mut rng = Rng(99);
    for junk in [noise(&mut rng, packed.len()), vec![0; packed.len()], vec![0xFF; packed.len()]] {
        let run = run_with(&junk, &plain, &plain, target, &opts);
        assert!(run.result.is_err(), "{:?}", run.result);
        assert!(run.out.len() as u64 <= plain.len() as u64 - target);
    }
    // a tiny budget runs out, reported as such
    let tiny = RestartOptions { work: 10_000, ..small_search() };
    let run = run_with(&packed, &plain, &plain, target, &tiny);
    assert!(matches!(run.result, Err(RestartError::NotFound { exhausted: true, .. })), "{:?}", run.result);
    // truncated: the entry's packed bytes end early
    let cut = &packed[..packed.len() - 5_000];
    let e = DeflateEntry { packed_size: cut.len() as u64, ..entry(&packed, &plain) };
    let p = plan(&e, target, &opts);
    let run = run_plan(cut, &e, &plain, &p, &opts);
    assert!(
        matches!(run.result, Err(RestartError::Truncated { .. } | RestartError::Decode { .. })),
        "{:?}",
        run.result
    );
    // damage well after the target
    let mut bad = packed.clone();
    let at = packed.len() - 20_000;
    for b in &mut bad[at..at + 64] {
        *b ^= 0x5A;
    }
    let run = run_with(&bad, &plain, &plain, target, &opts);
    assert!(
        matches!(run.result, Err(RestartError::Decode { .. } | RestartError::Crc { .. } | RestartError::Size { .. })),
        "{:?}",
        run.result
    );
    // a size that lies: decoding stops at the declared size, writing nothing past it
    let short = plain.len() as u64 - 50_000;
    let e = DeflateEntry { size: short, ..entry(&packed, &plain) };
    let p = plan(&e, target, &opts);
    let run = run_plan(&packed, &e, &plain, &p, &opts);
    assert!(matches!(run.result, Err(RestartError::Size { expected, .. }) if expected == short), "{:?}", run.result);
    assert!(run.out.len() as u64 <= short - target);
    // block-like junk planted at every byte of the search region, with a budget: bounded, never accepted
    let mut planted = packed.clone();
    let p = plan(&entry(&packed, &plain), target, &opts);
    for i in (p.fetch_from as usize..p.estimate as usize).step_by(3) {
        planted[i] = [0x04, 0x05, 0xED][i % 3]; // dynamic headers, fixed headers, anything
    }
    let budget = RestartOptions { work: 50_000_000, ..small_search() };
    let run = run_with(&planted, &plain, &plain, target, &budget);
    match run.result {
        Ok(r) => {
            assert!(run.out == plain[target as usize..]);
            assert!(r.work <= budget.work);
        }
        Err(RestartError::NotFound { .. }) => {}
        Err(e) => panic!("{e:?}"),
    }
}

/// The seeded decoder refuses a match reaching past its seeded window instead of reading zeros.
#[test]
fn a_seeded_inflater_refuses_distances_past_its_window() {
    // "abcabc..." as a match of distance 3 from a block start, with only 2 bytes of history
    let mut w = BitWriter::default();
    w.put(1, 1);
    w.put(1, 2);
    w.fixed(257);
    w.code(2, 5); // distance 3
    w.fixed(256);
    let block = w.finish();
    let mut out = [0u8; 16];
    let mut short = Inflater::seeded(Variant::Deflate, b"bc");
    assert_eq!(short.step(&block, &mut out), Err(InflateError::Distance));
    let mut full = Inflater::seeded(Variant::Deflate, b"xabc");
    let step = full.step(&block, &mut out).unwrap();
    assert!(step.done);
    assert_eq!(&out[..step.produced], b"abc");
    // a block that starts 5 bits into a byte
    let shifted: Vec<u8> = {
        let mut w = BitWriter::default();
        w.put(0b10110, 5);
        for &b in &block {
            w.put(u32::from(b), 8);
        }
        w.finish()
    };
    let mut inf = Inflater::seeded(Variant::Deflate, b"xabc");
    assert!(!inf.skip_bits(shifted[0], 0) && !inf.skip_bits(shifted[0], 8));
    assert!(inf.skip_bits(shifted[0], 5));
    let step = inf.step(&shifted[1..], &mut out).unwrap();
    assert_eq!(&out[..step.produced], b"abc");
    assert!(!inf.skip_bits(shifted[0], 5), "only before input");
}

// ---- through the member map: open_at and complete_deflate ----

fn raw_zip(packed: &[u8], plain: &[u8]) -> Vec<u8> {
    let name = b"m.bin";
    let crc = crc32fast::hash(plain);
    let mut z = Vec::new();
    let le16 = |z: &mut Vec<u8>, v: u16| z.extend_from_slice(&v.to_le_bytes());
    let le32 = |z: &mut Vec<u8>, v: u32| z.extend_from_slice(&v.to_le_bytes());
    le32(&mut z, 0x0403_4b50);
    for v in [20, 0, 8, 0, 0x21] {
        le16(&mut z, v);
    }
    for v in [crc, packed.len() as u32, plain.len() as u32] {
        le32(&mut z, v);
    }
    le16(&mut z, name.len() as u16);
    le16(&mut z, 0);
    z.extend_from_slice(name);
    z.extend_from_slice(packed);
    let cd = z.len();
    le32(&mut z, 0x0201_4b50);
    for v in [20, 20, 0, 8, 0, 0x21] {
        le16(&mut z, v);
    }
    for v in [crc, packed.len() as u32, plain.len() as u32] {
        le32(&mut z, v);
    }
    for v in [name.len() as u16, 0, 0, 0, 0] {
        le16(&mut z, v);
    }
    le32(&mut z, 0);
    le32(&mut z, 0);
    z.extend_from_slice(name);
    let cd_len = z.len() - cd;
    le32(&mut z, 0x0605_4b50);
    for v in [0, 0, 1, 1] {
        le16(&mut z, v);
    }
    le32(&mut z, cd_len as u32);
    le32(&mut z, cd as u32);
    le16(&mut z, 0);
    z
}

#[test]
fn a_zip_deflate_member_hands_over_through_open_at() {
    use zipfast::map::{
        Layer, MemberMap, OpenAtError, OpenAtOptions, RestartGrain, Start, complete_deflate, member_restart, open_at,
    };
    let plain = mixed(0x5EED_0009, 1_600_000);
    let packed = deflate(&plain, 6);
    let zip = raw_zip(&packed, &plain);
    let map = MemberMap::from_memory(&[&zip], "m.zip", None).unwrap();
    let restart_info = member_restart(&map, 0).unwrap();
    assert_eq!((restart_info.layer, restart_info.grain), (Layer::ZipDeflate, RestartGrain::DeflateBlocks));
    for target in targets(plain.len(), 4) {
        let options = OpenAtOptions { search: Some(128 * 1024), ..Default::default() };
        let plan = open_at(&map, 0, target, &options).unwrap();
        let Start::Deflate { plan: p, ref donor } = plan.start else { panic!("{:?}", plan.start) };
        assert_eq!(*donor, 0..target);
        assert_eq!(plan.fetch_from, p.fetch_from);
        // the spans are the member's packed bytes from fetch_from to its end
        let held: Vec<u8> =
            plan.spans.iter().flat_map(|s| zip[s.packed.start as usize..s.packed.end as usize].to_vec()).collect();
        assert!(held == packed[p.fetch_from as usize..]);
        let mut out = Vec::new();
        let r = complete_deflate(&map, &plan, &held[..], 0, &plain[..target as usize], &mut out, &Default::default());
        let r = match r {
            Ok(r) => r,
            // the average ratio put the estimate past the target: retry with the wider plan, as a caller would
            Err(OpenAtError::Deflate(RestartError::NotFound { retry: Some(wider), .. })) => {
                let estimate = Some(wider.estimate);
                let search = Some((wider.estimate - wider.fetch_from) * 4);
                let plan = open_at(&map, 0, target, &OpenAtOptions { estimate, search, ..Default::default() }).unwrap();
                let held: Vec<u8> = plan
                    .spans
                    .iter()
                    .flat_map(|s| zip[s.packed.start as usize..s.packed.end as usize].to_vec())
                    .collect();
                out.clear();
                complete_deflate(&map, &plan, &held[..], 0, &plain[..target as usize], &mut out, &Default::default())
                    .unwrap()
            }
            Err(e) => panic!("target {target}: {e:?}"),
        };
        assert!(out == plain[target as usize..], "target {target}");
        assert_eq!(r.crc, CrcProof::Proven);
        assert!(r.output <= target - MIN_OVERLAP);
    }
    // the whole plaintext known but the wrong bytes held: typed, never a guess
    let plan = open_at(&map, 0, 1_000_000, &OpenAtOptions { search: Some(4096), ..Default::default() }).unwrap();
    let junk = vec![0u8; packed.len() - plan.fetch_from as usize];
    let r = complete_deflate(&map, &plan, &junk[..], 0, &plain[..1_000_000], &mut Vec::new(), &Default::default());
    assert!(matches!(r, Err(OpenAtError::Deflate(RestartError::NotFound { .. }))), "{r:?}");
}

// ---- review findings: misaligned repeats, known_base above 0, unbudgeted work ----

/// Plaintext R repeated 400 KB later (beyond any window, so compressed afresh): a block start inside the first copy
/// fits the second copy too. With the plaintext known only from inside the second copy (or the offsets limited to
/// it), the second copy's offset passes the overlap proof. No such restart may be accepted: the stream must end at
/// the entry's size, a fit below the offsets tried makes the candidate ambiguous, and an unprovable CRC32 is refused.
#[test]
fn a_block_that_fits_a_later_repeat_is_never_accepted() {
    let mut rng = Rng(1);
    let w1 = words(&mut rng, 200_000);
    let rr = words(&mut Rng(2), 300_000);
    let n = noise(&mut rng, 100_000);
    let t = words(&mut rng, 150_000);
    let plain = [&w1[..], &rr, &n, &rr, &t].concat();
    let packed = deflate(&plain, 6);
    // where each output offset lies in the packed stream, roughly (flate2's progress in 4 KiB steps)
    let mut d = flate2::Decompress::new(false);
    let mut pos_of = Vec::new();
    let mut buf = vec![0u8; 4096];
    let mut inp = 0usize;
    loop {
        let before = d.total_in();
        let st = d.decompress(&packed[inp..], &mut buf, flate2::FlushDecompress::None).unwrap();
        inp += (d.total_in() - before) as usize;
        pos_of.push((d.total_out(), d.total_in()));
        if st == flate2::Status::StreamEnd {
            break;
        }
    }
    let packed_at = |o: u64| pos_of.iter().find(|&&(out, _)| out >= o).unwrap().1;
    let (s1, s2, size) = (200_000u64, 600_000u64, plain.len() as u64);
    let e = entry(&packed, &plain);
    let mut accepted = 0;
    let mut below = 0;
    for (kb, target, crc_known, allow) in [
        (s2, size - 3 * 65_536, true, false),
        (s2, size - 4 * 65_536, true, true),
        (s2, size - 3 * 65_536, false, true),
        (0, size - 3 * 65_536, false, true),
        (0, size - 3 * 65_536, true, false),
    ] {
        for est_out in (s1 + 100_000..s1 + 300_000).step_by(20_000) {
            let mut opts = RestartOptions {
                estimate: Some(packed_at(est_out)),
                search: 60_000,
                allow_unproven: allow,
                ..Default::default()
            };
            if kb == 0 {
                // offsets limited to inside the second copy, as a known_base there does
                opts.max_redecode = target - (s2 + 32_768);
            }
            let p = plan(&e, target, &opts);
            let e2 = DeflateEntry { crc32: if crc_known { e.crc32 } else { None }, ..e };
            let mut out = Vec::new();
            let r = restart(
                &e2,
                &p,
                &packed[p.fetch_from as usize..],
                kb,
                &plain[kb as usize..target as usize],
                &mut out,
                &opts,
            );
            if kb > 0 && !allow {
                assert!(matches!(r, Err(RestartError::Unproven)), "{r:?}");
                assert!(out.is_empty());
                continue;
            }
            if kb == 0 {
                // the first copy's fit lies below the offsets tried: the candidate is ambiguous, refused while
                // searching (without that check it was accepted, then failed the size at the end)
                match &r {
                    Err(RestartError::NotFound { ambiguous, .. }) => below += ambiguous,
                    other => panic!("kb 0 est_out {est_out}: {other:?}"),
                }
            }
            if let Ok(r) = r {
                assert!(out == plain[target as usize..], "kb {kb} est_out {est_out}: wrong restart at {}", r.output);
                accepted += 1;
            }
        }
    }
    // (every candidate here lies in the first copy: none is a usable restart for these targets)
    assert_eq!(accepted, 0);
    assert!(below > 0, "no candidate was found ambiguous below the offsets tried");
}

/// Known plaintext from above 0: with the prefix's CRC32 the entry is proven; without it the restart is refused
/// unless explicitly allowed, and then reported unproven. A fallback to the entry's first block compares only the
/// output inside the known plaintext (it once underflowed there).
#[test]
fn known_plaintext_from_above_zero_needs_the_prefix_crc() {
    let plain = mixed(0x5EED_000A, 1_200_000);
    let packed = deflate(&plain, 6);
    let e = entry(&packed, &plain);
    let (kb, target) = (300_000u64, 900_000u64);
    let known = &plain[kb as usize..target as usize];
    let widen = |opts: &RestartOptions, out: &mut Vec<u8>| {
        let mut p = plan(&e, target, opts);
        loop {
            out.clear();
            match restart(&e, &p, &packed[p.fetch_from as usize..], kb, known, out, opts) {
                Err(RestartError::NotFound { retry: Some(wider), .. }) => p = wider,
                other => return other,
            }
        }
    };
    let mut out = Vec::new();
    let with = RestartOptions { prefix_crc: Some(crc32fast::hash(&plain[..kb as usize])), ..small_search() };
    let r = widen(&with, &mut out).unwrap();
    assert_eq!(r.crc, CrcProof::Proven);
    assert!(out == plain[target as usize..]);
    assert!(r.output >= kb + 32_768);
    // a wrong prefix CRC32: refused
    let wrong = RestartOptions { prefix_crc: Some(1), ..small_search() };
    assert!(matches!(widen(&wrong, &mut out), Err(RestartError::Crc { .. })));
    // without it: refused before reading anything, unless allowed
    let mut reader = Counting { inner: &packed[..], count: 0 };
    let p = plan(&e, target, &small_search());
    let r = restart(&e, &p, &mut reader, kb, known, &mut out, &small_search());
    assert!(matches!(r, Err(RestartError::Unproven)), "{r:?}");
    assert_eq!(reader.count, 0);
    let allowed = RestartOptions { allow_unproven: true, ..small_search() };
    let r = widen(&allowed, &mut out).unwrap();
    assert_eq!(r.crc, CrcProof::Unproven);
    assert!(out == plain[target as usize..]);
    // the entry's first block as the fallback, with the known plaintext from above 0 (a 300 KB stream)
    let small = mixed(0x5EED_000B, 300_000);
    let packed = deflate(&small, 6);
    let e = entry(&packed, &small);
    let opts = RestartOptions { prefix_crc: Some(crc32fast::hash(&small[..110_000])), ..RestartOptions::default() };
    let p = plan(&e, 200_000, &opts);
    assert_eq!(p.fetch_from, 0);
    let mut out = Vec::new();
    // (no offset has both its window in the plaintext and the overlap before the target: only the fallback is left)
    let r = restart(&e, &p, &packed[..], 110_000, &small[110_000..200_000], &mut out, &opts).unwrap();
    assert!(r.entry_start);
    assert_eq!((r.output, r.crc), (0, CrcProof::Proven));
    assert!(out == small[200_000..]);
}

/// A search region of nothing but empty fixed blocks (each only an end-of-block code) is charged for the packed
/// bytes and blocks it decodes: it ends within its budget instead of decoding the region again from every bit.
#[test]
fn empty_blocks_are_charged_and_capped() {
    let region = 64 * 1024;
    let mut w = BitWriter::default();
    while w.bytes.len() < region + 300_000 {
        w.put(0, 1);
        w.put(1, 2);
        w.put(0, 7);
    }
    let packed = w.finish();
    let size = 100_000_000u64;
    let e = DeflateEntry { packed_size: packed.len() as u64, size, crc32: Some(0) };
    let known = vec![0u8; 1_000_000];
    for work in [RestartOptions::default().work, 20_000_000] {
        let o = RestartOptions { estimate: Some(region as u64), search: region as u64, work, ..Default::default() };
        let p = plan(&e, 1_000_000, &o);
        let started = std::time::Instant::now();
        let r = restart(&e, &p, &packed[p.fetch_from as usize..], 0, &known, &mut Vec::new(), &o);
        assert!(matches!(r, Err(RestartError::NotFound { .. })), "{r:?}");
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }
}

/// Plaintext of zeros with sparse ones, and a stored block that nearly fits it everywhere: every near fit is charged
/// for the bytes compared, so a small budget runs out instead of comparing for seconds.
#[test]
fn failed_fits_are_charged() {
    let n = 9usize << 20;
    let mut plain = vec![0u8; n];
    for i in (0..n).step_by(4096) {
        plain[i] = 1;
    }
    for i in (n - 70_000..n).step_by(32) {
        plain[i] = 1;
    }
    // one stored block: 8191 zeros then a 1 (not final), then zero filler
    let mut packed = vec![0u8];
    packed.extend_from_slice(&8192u16.to_le_bytes());
    packed.extend_from_slice(&(!8192u16).to_le_bytes());
    packed.extend(std::iter::repeat_n(0u8, 8191));
    packed.push(1);
    packed.extend(std::iter::repeat_n(0u8, 20_000));
    let e = DeflateEntry { packed_size: packed.len() as u64, size: n as u64 + 100, crc32: Some(0) };
    let o = RestartOptions { estimate: Some(4096), search: 4096, work: 20_000_000, ..Default::default() };
    let p = plan(&e, n as u64, &o);
    let started = std::time::Instant::now();
    let r = restart(&e, &p, &packed[p.fetch_from as usize..], 0, &plain, &mut Vec::new(), &o);
    assert!(matches!(r, Err(RestartError::NotFound { exhausted: true, .. })), "{r:?}");
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// A caller-built plan whose fetch_from lies past its estimate widens without underflow, and a region larger than
/// one search holds is cut (and reported as cut, with no wider retry).
#[test]
fn plans_are_checked_and_regions_capped() {
    let odd = DeflatePlan { target: 10, estimate: 5, fetch_from: 9 };
    assert!(odd.widened().is_some());
    let plain = mixed(0x5EED_000C, 1_000_000);
    let packed = deflate(&plain, 6);
    let e = entry(&packed, &plain);
    let target = 900_000;
    // a work budget of 64 Ki units scans at most 8 KiB of packed bytes
    let o = RestartOptions { search: 1 << 30, work: 1 << 16, ..Default::default() };
    let mut p = plan(&e, target, &o);
    p.fetch_from = 0; // as a caller might build it
    let mut reader = Counting { inner: &packed[..], count: 0 };
    let r = restart(&e, &p, &mut reader, 0, &plain[..target as usize], &mut Vec::new(), &o);
    let Err(RestartError::NotFound { searched, retry, .. }) = r else { panic!("{r:?}") };
    assert!(searched.end - searched.start <= 8192, "{searched:?}");
    assert!(retry.is_none());
}

/// A caller following `retry` until `None` never fetches packed bytes no search scans: each retry starts where its
/// search does, and the chain stops once the region reaches what one search holds (`work / 8`).
#[test]
fn retries_never_fetch_bytes_no_search_scans() {
    let plain = mixed(0x5EED_000D, 4_000_000);
    let packed = deflate(&plain, 6);
    let e = entry(&packed, &plain);
    let target = 3_500_000u64;
    // plaintext that fits nowhere: every search ends NotFound
    let known = mixed(0x5EED_000E, target as usize);
    let o = RestartOptions { search: 4096, work: 1 << 20, ..Default::default() };
    let cap = (1u64 << 20) / 8;
    let mut p = plan(&e, target, &o);
    let mut attempts = 0;
    let last = loop {
        attempts += 1;
        assert!(attempts < 20);
        let mut reader = Counting { inner: &packed[p.fetch_from as usize..], count: 0 };
        let r = restart(&e, &p, &mut reader, 0, &known, &mut Vec::new(), &o);
        let Err(RestartError::NotFound { searched, retry, .. }) = r else { panic!("{r:?}") };
        assert_eq!(searched.start, p.fetch_from, "attempt {attempts}: bytes fetched before the search");
        assert!(searched.end - searched.start <= cap, "{searched:?}");
        assert!(reader.count <= e.packed_size - searched.start);
        match retry {
            Some(wider) => {
                assert!(wider.fetch_from < p.fetch_from);
                p = wider;
            }
            None => break searched,
        }
    };
    assert!(attempts >= 3, "{attempts}");
    assert_eq!(last.end - last.start, cap, "{last:?}");
}
