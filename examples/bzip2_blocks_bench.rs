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
//! BZip2 full-stream decode throughput: zipfast's own block decoder (`zipfast::bzip2_blocks`) against the `bzip2`
//! crate, on the same stream. For information only: extraction still decodes BZip2 through the `bzip2` crate.
//!
//! `cargo run --release --example bzip2_blocks_bench [FILE] [level] [runs]` compresses FILE (default: 8 MiB of
//! generated mixed data) at `level` (default 9) with the `bzip2` crate, then decodes it with both, best of `runs`
//! (default 5). It also times a restart scan that starts one bit past the first block.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use zipfast::bzip2_blocks::{Found, ScanOptions, decode_stream, next_block};

fn best(runs: usize, mut f: impl FnMut() -> usize) -> Duration {
    (0..runs)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(f());
            t.elapsed()
        })
        .min()
        .unwrap()
}

/// Text-like words, random bytes and runs, from a fixed seed.
fn generated(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let words: [&[u8]; 8] = [b"the ", b"archive ", b"block ", b"stream ", b"of ", b"data\n", b"and ", b"bits "];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        match next() % 8 {
            0 => out.extend((0..next() % 512).map(|_| next() as u8)),
            1 => out.extend(std::iter::repeat_n(next() as u8, (next() % 64) as usize)),
            _ => out.extend_from_slice(words[(next() % 8) as usize]),
        }
    }
    out.truncate(len);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = match args.get(1) {
        Some(path) => std::fs::read(path).expect("input file"),
        None => generated(8 << 20),
    };
    let level: u32 = args.get(2).map_or(9, |s| s.parse().unwrap());
    let runs: usize = args.get(3).map_or(5, |s| s.parse().unwrap());
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(level));
    e.write_all(&data).unwrap();
    let packed = e.finish().unwrap();
    println!("input {} bytes, packed {} bytes at level {level}", data.len(), packed.len());

    let ours = decode_stream(&packed, u64::MAX).expect("decodes");
    assert_eq!(ours.data, data);
    let own = best(runs, || decode_stream(&packed, u64::MAX).unwrap().data.len());
    let crate_ = best(runs, || {
        let mut out = Vec::with_capacity(data.len());
        bzip2::read::BzDecoder::new(&packed[..]).read_to_end(&mut out).unwrap();
        out.len()
    });
    let mbs = |d: Duration| data.len() as f64 / d.as_secs_f64() / 1e6;
    println!("zipfast bzip2_blocks  {:>8.1} ms  {:>7.1} MB/s", own.as_secs_f64() * 1e3, mbs(own));
    println!("bzip2 crate           {:>8.1} ms  {:>7.1} MB/s", crate_.as_secs_f64() * 1e3, mbs(crate_));
    println!("ratio (zipfast / crate time) {:.2}", own.as_secs_f64() / crate_.as_secs_f64());

    if ours.blocks > 1 {
        let options = ScanOptions { level: level as u8, ..ScanOptions::default() };
        let scan = best(runs, || match next_block(&packed, 33, &options).unwrap() {
            Found::Block(b) => b.data.len(),
            Found::End(_) => 0,
        });
        println!("restart scan past block 1 + decode of block 2: {:.1} ms", scan.as_secs_f64() * 1e3);
    }
}
