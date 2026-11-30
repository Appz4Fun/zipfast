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
//! The cost of restarting a raw Deflate stream near a target (`zipfast::inflate64::restart`): the block search and
//! overlap proof, against inflating the whole entry from its start.
//!
//! `cargo run --release --example deflate_restart_bench [FILE] [search KiB]` compresses FILE (default: 32 MiB of
//! generated text with incompressible runs) with flate2 at levels 1, 6 and 9, restarts at targets at 10% to 90% of
//! it with the plaintext before each known, and prints per target the search time, the candidates whose headers
//! passed the cheap checks, the overlap proofs run, the output decoded again and the packed bytes read.

use std::io::{Read, Write};
use std::time::Instant;
use zipfast::inflate64::restart::{DeflateEntry, RestartOptions, plan, restart};

fn generated(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    const W: [&str; 16] = [
        "archive", "volume", "block", "header", "window", "match", "literal", "stream", "the", "of", "and", "a", "to",
        "in", "is", "zip",
    ];
    let mut out = Vec::with_capacity(n + (1 << 16));
    while out.len() < n {
        if next() % 6 == 0 {
            let len = 20_000 + (next() % 60_000) as usize;
            out.extend((0..len).map(|_| next() as u8));
        } else {
            let end = out.len() + 50_000 + (next() % 150_000) as usize;
            while out.len() < end {
                out.extend_from_slice(W[(next() % 16) as usize].as_bytes());
                out.push(if next() % 9 == 0 { b'\n' } else { b' ' });
            }
        }
    }
    out.truncate(n);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let plain = match args.get(1).filter(|a| !a.is_empty() && *a != "-") {
        Some(path) => std::fs::read(path).expect("read FILE"),
        None => generated(32 << 20),
    };
    let search: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1024) * 1024;
    let crc = crc32fast::hash(&plain);
    for level in [1, 6, 9] {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
        e.write_all(&plain).unwrap();
        let packed = e.finish().unwrap();
        let started = Instant::now();
        let mut whole = Vec::with_capacity(plain.len());
        zipfast::inflate64::Inflate64Reader::with_variant(&packed[..], zipfast::inflate64::Variant::Deflate)
            .read_to_end(&mut whole)
            .unwrap();
        let full = started.elapsed();
        assert!(whole == plain);
        println!(
            "level {level}: {} -> {} bytes, full inflate {:.1} ms, search region {} KiB",
            plain.len(),
            packed.len(),
            full.as_secs_f64() * 1e3,
            search / 1024
        );
        let entry = DeflateEntry { packed_size: packed.len() as u64, size: plain.len() as u64, crc32: Some(crc) };
        let options = RestartOptions { search, ..RestartOptions::default() };
        for pct in [10u64, 30, 50, 70, 90] {
            let target = plain.len() as u64 * pct / 100;
            let p = plan(&entry, target, &options);
            let mut out = Vec::with_capacity(plain.len() - target as usize);
            let started = Instant::now();
            let r =
                restart(&entry, &p, &packed[p.fetch_from as usize..], 0, &plain[..target as usize], &mut out, &options);
            let total = started.elapsed();
            match r {
                Ok(r) => {
                    assert!(out == plain[target as usize..]);
                    println!(
                        "  {pct:>2}%: search {:>7.1} ms (total {:>7.1} ms), {:>5} candidates, {:>3} proofs, \
                         {:>8} redecoded, {:>9} packed read, {:?} block",
                        r.search_time.as_secs_f64() * 1e3,
                        total.as_secs_f64() * 1e3,
                        r.candidates,
                        r.trials,
                        r.redecode,
                        r.fetched.end - r.fetched.start,
                        r.block
                    );
                }
                Err(e) => println!("  {pct:>2}%: {e} ({:.1} ms)", total.as_secs_f64() * 1e3),
            }
        }
    }
}
