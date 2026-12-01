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

//! LZ matches that reach outside the history a RAR decoder has made, under `UnverifiedOutput::Emit`. The archives
//! are written here, token by token, with first-party bit writers; the expected bytes are what UnRAR 7.30 prints for
//! them (`p`, and `x -kb` keeps the same bytes).

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use zipfast::error::{RarFailure, RarIntegrityReason};
use zipfast::extract::{self, Mode, Options, Overwrite, RarOutcome, UnverifiedOutput};
use zipfast::rar5::session::{RarDecodeLimits, RarPrintOptions, RarSession, RarSessionOptions};
use zipfast::rar5::testenc::Op;

// ---- bits and canonical codes

#[derive(Default)]
struct Bits {
    bits: Vec<bool>,
}

impl Bits {
    fn number(&mut self, value: u32, width: u32) {
        for bit in (0..width).rev() {
            self.bits.push(value >> bit & 1 != 0);
        }
    }
    /// `symbol`'s code in `codes` ([`canonical`]).
    fn symbol(&mut self, codes: &[(u32, u8)], symbol: usize) {
        let (code, length) = codes[symbol];
        assert!(length > 0, "symbol {symbol} has no code");
        self.number(code, u32::from(length));
    }
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0; self.bits.len().div_ceil(8)];
        for (i, bit) in self.bits.iter().enumerate() {
            if *bit {
                bytes[i / 8] |= 1 << (7 - i % 8);
            }
        }
        bytes
    }
}

/// Each symbol's canonical code under `lengths` (shorter codes first, then by symbol), and its length.
fn canonical(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut first = [0u32; 17];
    let mut code = 0u32;
    for (width, slot) in first.iter_mut().enumerate().skip(1) {
        *slot = code;
        code = (code + lengths.iter().filter(|&&l| usize::from(l) == width).count() as u32) << 1;
    }
    let mut next = first;
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                return (0, 0);
            }
            let code = next[usize::from(l)];
            next[usize::from(l)] += 1;
            (code, l)
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Tok {
    Lit(u8),
    /// length, distance
    Match(u32, u32),
}

fn bonus(dist: u32) -> u32 {
    u32::from(dist >= 0x2000) + u32::from(dist >= 0x40000)
}

// ---- RAR 2.9 (unpack version 29) LZ

const NC29: usize = 299;
const DC29: usize = 60;
const LDC29: usize = 17;
const RC29: usize = 28;

fn lengths29() -> Vec<u8> {
    let mut l = vec![0u8; NC29 + DC29 + LDC29 + RC29];
    l[..256].fill(9); // literals: half the code space
    l[256] = 2; // end of block: a quarter
    l[271..279].fill(5); // matches of 3 to 10 bytes: the last quarter
    let dist = NC29;
    l[dist..dist + 4].fill(5);
    l[dist + 4..dist + DC29].fill(6);
    let low = dist + DC29;
    l[low..low + 16].fill(4);
    let rep = low + LDC29;
    l[rep..rep + 16].fill(4);
    l
}

fn dist29(index: usize) -> (u32, u32) {
    match index {
        0..=3 => (index as u32, 0),
        4..=33 => {
            let bits = ((index - 2) / 2) as u32;
            ((2 + index as u32 % 2) << bits, bits)
        }
        34..=47 => (((index - 32) as u32) << 16, 16),
        _ => (((index - 44) as u32) << 18, 18),
    }
}

/// One RAR 2.9 LZ stream holding `toks`, then an end of block (no new tables: a solid successor goes on with
/// these). `tables`: whether it starts with its code lengths (a solid successor's need not).
fn stream29(toks: &[Tok], tables: bool) -> Vec<u8> {
    let lengths = lengths29();
    let main = canonical(&lengths[..NC29]);
    let dist = canonical(&lengths[NC29..NC29 + DC29]);
    let low = canonical(&lengths[NC29 + DC29..NC29 + DC29 + LDC29]);
    let lengths_code = canonical(&[4; 16]);
    let mut b = Bits::default();
    if tables {
        b.number(0, 1); // LZ, not PPMd
        b.number(0, 1); // fresh tables
        for symbol in 0..20 {
            b.number(if symbol < 16 { 4 } else { 0 }, 4);
        }
        for &l in &lengths {
            b.symbol(&lengths_code, usize::from(l));
        }
    }
    for &t in toks {
        match t {
            Tok::Lit(byte) => b.symbol(&main, usize::from(byte)),
            Tok::Match(len, d) => {
                let len = len - bonus(d);
                assert!((3..=10).contains(&len), "length {len}");
                b.symbol(&main, 271 + (len - 3) as usize);
                let v = d - 1;
                let index = (0..DC29).rev().find(|&i| dist29(i).0 <= v).unwrap();
                let (base, bits) = dist29(index);
                let extra = v - base;
                b.symbol(&dist, index);
                if index <= 9 {
                    b.number(extra, bits);
                } else {
                    b.number(extra >> 4, bits - 4);
                    b.symbol(&low, (extra & 15) as usize);
                }
            }
        }
    }
    b.symbol(&main, 256);
    b.number(0, 1);
    b.number(0, 1);
    b.bytes()
}

// ---- RAR 2.0 (unpack version 20) LZ

const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const DDECODE20: [u32; DC20] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
    8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288,
    589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS20: [u32; DC20] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

fn lengths20() -> Vec<u8> {
    let mut l = vec![0u8; NC20 + DC20 + RC20];
    l[..256].fill(9);
    l[269] = 2; // new tables
    l[270..278].fill(5); // matches of 3 to 10 bytes
    let dist = NC20;
    l[dist..dist + 16].fill(5);
    l[dist + 16..dist + DC20].fill(6);
    let rep = dist + DC20;
    l[rep..rep + 16].fill(4);
    l
}

/// One RAR 2.0 LZ stream holding `toks`; `tables` as for [`stream29`].
fn stream20(toks: &[Tok], tables: bool) -> Vec<u8> {
    let lengths = lengths20();
    let main = canonical(&lengths[..NC20]);
    let dist = canonical(&lengths[NC20..NC20 + DC20]);
    let lengths_code = canonical(&[4; 16]);
    let mut b = Bits::default();
    if tables {
        b.number(0, 1); // LZ, not audio
        b.number(0, 1); // fresh tables
        for symbol in 0..19 {
            b.number(if symbol < 16 { 4 } else { 0 }, 4);
        }
        for &l in &lengths {
            b.symbol(&lengths_code, usize::from(l));
        }
    }
    for &t in toks {
        match t {
            Tok::Lit(byte) => b.symbol(&main, usize::from(byte)),
            Tok::Match(len, d) => {
                let len = len - bonus(d);
                assert!((3..=10).contains(&len), "length {len}");
                b.symbol(&main, 270 + (len - 3) as usize);
                let v = d - 1;
                let slot = (0..DC20).rev().find(|&i| DDECODE20[i] <= v).unwrap();
                b.symbol(&dist, slot);
                assert!(v - DDECODE20[slot] < 1 << DBITS20[slot], "distance {d}");
                b.number(v - DDECODE20[slot], DBITS20[slot]);
            }
        }
    }
    b.bytes()
}

// ---- RAR 1.5 to 2.9 container

fn block4(kind: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, kind];
    bytes.extend(flags.to_le_bytes());
    bytes.extend(((body.len() + 7) as u16).to_le_bytes());
    bytes.extend(body);
    let crc = crc32fast::hash(&bytes[2..]) as u16;
    bytes[..2].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// A RAR 4.x member: `dict` is the dictionary size's code (64 KiB << dict), `crc` the CRC32 its header claims.
fn member4(name: &str, packed: &[u8], size: usize, crc: u32, version: u8, dict: u16, solid: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend((packed.len() as u32).to_le_bytes());
    body.extend((size as u32).to_le_bytes());
    body.push(3);
    body.extend(crc.to_le_bytes());
    body.extend(0x50221884u32.to_le_bytes());
    body.extend([version, 0x33]);
    body.extend((name.len() as u16).to_le_bytes());
    body.extend(0o100644u32.to_le_bytes());
    body.extend(name.as_bytes());
    let mut bytes = block4(0x74, 0x8000 | dict << 5 | if solid { 0x10 } else { 0 }, &body);
    bytes.extend(packed);
    bytes
}

fn archive4(solid: bool, members: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"Rar!\x1a\x07\0".to_vec();
    bytes.extend(block4(0x73, if solid { 0x0008 } else { 0 }, &[0; 6]));
    for m in members {
        bytes.extend(m);
    }
    bytes.extend(block4(0x7b, 0x4000, &[]));
    bytes
}

// ---- the cases

fn lits(text: &[u8]) -> Vec<Tok> {
    text.iter().map(|&b| Tok::Lit(b)).collect()
}

/// A match partly before the start of the output, then one wholly before it.
fn before() -> Vec<Tok> {
    let mut t = lits(b"ABCDEFGH");
    t.extend([Tok::Match(8, 10), Tok::Match(4, 1000)]);
    t.extend(lits(b"XY"));
    t
}

/// 600,000 bytes, then matches reaching past a 64 or 128 KiB dictionary, past 256 KiB, past 512 KiB and past the
/// history.
fn reach() -> Vec<Tok> {
    let mut t: Vec<Tok> = (0..600_000).map(|i| Tok::Lit((i % 251) as u8)).collect();
    for d in [65_541, 131_073, 262_144, 262_145, 524_288, 524_289, 600_100] {
        t.push(Tok::Match(8, d));
    }
    t.extend(lits(b"XY"));
    t
}

/// A solid archive's second member (after `ABCDEFGH`): a match reaching before the first member, one copying the
/// zeros it wrote, then ones reaching into the first member.
fn solid_second() -> Vec<Tok> {
    let mut t = vec![Tok::Match(8, 12), Tok::Match(3, 5), Tok::Match(3, 14), Tok::Match(3, 22)];
    t.extend(lits(b"Z"));
    t
}

/// What UnRAR 7.30 decodes `toks` to, after `prefix` (a solid predecessor's output), with the header's dictionary
/// `dictionary`: a match reaching past what was decoded before it, or past the dictionary or 256 KiB if larger,
/// writes as many zeros as it is long (all of them, even when only part of it reaches back too far); any other copies.
/// The cases check this against the bytes UnRAR printed (their SHA-256), so it describes UnRAR, not zipfast.
fn unrar_model(prefix: &[u8], toks: &[Tok], dictionary: u64) -> Vec<u8> {
    let window = dictionary.max(256 << 10) as usize;
    let mut out = prefix.to_vec();
    for &t in toks {
        match t {
            Tok::Lit(b) => out.push(b),
            Tok::Match(len, d) => {
                let d = d as usize;
                if d > out.len() || d > window {
                    out.resize(out.len() + len as usize, 0);
                } else {
                    for _ in 0..len {
                        out.push(out[out.len() - d]);
                    }
                }
            }
        }
    }
    out.split_off(prefix.len())
}

/// One archive and what UnRAR 7.30 `p` prints of each member (`x -kb` keeps the same bytes). The headers' CRC32s are
/// of those bytes, so UnRAR finds every member good (`t` exits 0), and zipfast must still fail the zero-filled ones.
struct Case {
    name: String,
    archive: Vec<u8>,
    /// member name, UnRAR's bytes, and whether a match of it was zero-filled
    members: Vec<(&'static str, Vec<u8>, bool)>,
}

const UNRAR_BEFORE: &str = "ecde4ee95dc17bffb32254f8183bb2123f2f954063df6248853308381a191fbf";
const UNRAR_REACH_SMALL: &str = "e4dd839567ae30227f097c96300ff34e5f42bda88e00cfdea97922f7d02a74a8";
const UNRAR_REACH_512K: &str = "0de28e5191d8a307fc14e54ead5382ec4798678689ae891c042f6f5291e5f730";
const UNRAR_SOLID: &str = "3f89b731e29e11450530c0c3bd12aa51daf71e598b9e5bc676b6a7fa1295af5a";

fn sha256(bytes: &[u8]) -> String {
    zipfast::crypto::sha256(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn rar4_cases(version: u8, enc: fn(&[Tok], bool) -> Vec<u8>) -> Vec<Case> {
    let mut cases = Vec::new();
    for (name, toks, dict, sha) in [
        ("before", before(), 0, UNRAR_BEFORE),
        ("reach-64k", reach(), 0, UNRAR_REACH_SMALL),
        ("reach-512k", reach(), 3, UNRAR_REACH_512K),
    ] {
        let out = unrar_model(&[], &toks, 65536 << dict);
        assert_eq!(sha256(&out), sha, "v{version}-{name}: the model gives what UnRAR printed");
        let member = member4("m", &enc(&toks, true), out.len(), crc32fast::hash(&out), version, dict, false);
        cases.push(Case {
            name: format!("v{version}-{name}"),
            archive: archive4(false, &[member]),
            members: vec![("m", out, true)],
        });
    }
    let first = lits(b"ABCDEFGH");
    let first_out = unrar_model(&[], &first, 65536);
    let second = solid_second();
    let second_out = unrar_model(&first_out, &second, 65536);
    assert_eq!(sha256(&[first_out.as_slice(), &second_out].concat()), UNRAR_SOLID);
    let a = member4("a", &enc(&first, true), 8, crc32fast::hash(&first_out), version, 0, false);
    let b = member4("b", &enc(&second, false), second_out.len(), crc32fast::hash(&second_out), version, 0, true);
    cases.push(Case {
        name: format!("v{version}-solid"),
        archive: archive4(true, &[a, b]),
        members: vec![("a", first_out, false), ("b", second_out, true)],
    });
    cases
}

fn ops5(toks: &[Tok]) -> Vec<Op> {
    toks.iter()
        .map(|&t| match t {
            Tok::Lit(b) => Op::Lit(b),
            Tok::Match(len, d) => Op::Match(len, u64::from(d)),
        })
        .collect()
}

fn rar5_cases() -> Vec<Case> {
    use common::{FileSpec, archive_with};
    let mut cases = Vec::new();
    // compression info: method 3 and the dictionary, 128 KiB << dict
    for (name, toks, dict, sha) in [
        ("before", before(), 0, UNRAR_BEFORE),
        ("reach-128k", reach(), 0, UNRAR_REACH_SMALL),
        ("reach-512k", reach(), 2, UNRAR_REACH_512K),
    ] {
        let out = unrar_model(&[], &toks, 131072 << dict);
        assert_eq!(sha256(&out), sha, "v50-{name}: the model gives what UnRAR printed");
        let packed = zipfast::rar5::testenc::block(&ops5(&toks), true, true);
        let spec = FileSpec { method: 3 | dict << 3, size: Some(out.len() as u64), ..FileSpec::new("m", &packed) };
        let archive = archive_with(&[(spec, crc32fast::hash(&out))], false);
        cases.push(Case { name: format!("v50-{name}"), archive, members: vec![("m", out, true)] });
    }
    let first = lits(b"ABCDEFGH");
    let first_out = unrar_model(&[], &first, 131072);
    let second = solid_second();
    let second_out = unrar_model(&first_out, &second, 131072);
    let p1 = zipfast::rar5::testenc::block(&ops5(&first), true, true);
    let p2 = zipfast::rar5::testenc::block(&ops5(&second), true, true);
    let a = FileSpec { method: 3, size: Some(8), ..FileSpec::new("a", &p1) };
    let b = FileSpec { method: 3, size: Some(second_out.len() as u64), solid: true, ..FileSpec::new("b", &p2) };
    let archive = archive_with(&[(a, crc32fast::hash(&first_out)), (b, crc32fast::hash(&second_out))], true);
    cases.push(Case {
        name: "v50-solid".to_owned(),
        archive,
        members: vec![("a", first_out, false), ("b", second_out, true)],
    });
    cases
}

fn all_cases() -> &'static [Case] {
    static CASES: std::sync::OnceLock<Vec<Case>> = std::sync::OnceLock::new();
    CASES.get_or_init(|| {
        let mut cases = rar4_cases(29, stream29);
        cases.extend(rar4_cases(20, stream20));
        cases.extend(rar5_cases());
        cases
    })
}

fn options(dest: &Path, keep: bool, unverified: UnverifiedOutput, threads: usize) -> Options {
    Options {
        mode: Mode::Extract,
        dest: dest.to_path_buf(),
        overwrite: Overwrite::Always,
        flatten: false,
        threads: Some(threads),
        protected_paths: Default::default(),
        parallel_min: None,
        select: None,
        windows_safe_names: false,
        special_entries: Default::default(),
        fallback_mtime: None,
        compressed_tar: Default::default(),
        version_naming: Default::default(),
        preexisting_links: Default::default(),
        refused_link_placeholder: false,
        restart_from_first_volume: false,
        replace_placed_links: false,
        keep_broken: keep,
        attempt_continued_members: false,
        encrypted_links: Default::default(),
        damaged_input: Default::default(),
        unsupported_filters: Default::default(),
        unverified_output: unverified,
        salvage_truncated_zip: false,
        seven_zip_strict: false,
        rar4_raw_names: false,
        folder_times: Default::default(),
        unix_modes: Default::default(),
        backslashes: Default::default(),
        hard_link_targets: Default::default(),
    }
}

fn write_case(dir: &Path, case: &Case) -> PathBuf {
    let path = dir.join(format!("{}.rar", case.name));
    fs::write(&path, &case.archive).unwrap();
    path
}

fn reason(name: &str) -> &'static str {
    if name.starts_with("v50") {
        "match reaches before the start of the data"
    } else {
        "match distance outside initialized history"
    }
}

/// `unrar x -kb`: with `keep_broken` and `UnverifiedOutput::Emit` a whole-archive run writes each member as UnRAR
/// decodes it, zeros for a match reaching outside the history, and goes on decoding (a solid successor's matches
/// copy those zeros and the member before). A zero-filled member is still failed, as before, though its CRC matches.
/// RAR 2.0, 2.9 and 5.0, on one thread and on workers.
#[test]
fn whole_archive_runs_write_zeros_for_matches_outside_the_history_as_unrar_does() {
    let dir = tempfile::tempdir().unwrap();
    for case in all_cases() {
        let path = write_case(dir.path(), case);
        for threads in [1, 4] {
            for parallel_min in [None, Some(0)] {
                let what = format!("{} threads {threads} parallel_min {parallel_min:?}", case.name);
                let out = dir.path().join(format!("out-{}-{threads}-{parallel_min:?}", case.name));
                let mut opts = options(&out, true, UnverifiedOutput::Emit, threads);
                opts.parallel_min = parallel_min;
                let summary = extract::run(&path, &opts, |_| {}).unwrap();
                for (name, bytes, zero_filled) in &case.members {
                    assert_eq!(fs::read(out.join(name)).unwrap(), *bytes, "{what}: {name}");
                    let failed = summary.errors.iter().any(|e| e.starts_with(name) && e.contains(reason(&case.name)));
                    assert_eq!(failed, *zero_filled, "{what}: {name}: {:?}", summary.errors);
                }
                assert_eq!(summary.errors.len(), case.members.iter().filter(|m| m.2).count(), "{what}");
            }
        }
    }
}

/// Without `UnverifiedOutput::Emit` nothing changes: the member fails at the match, a kept file holding what came
/// before it, and a solid successor fails with it.
#[test]
fn other_runs_still_refuse_matches_outside_the_history() {
    let dir = tempfile::tempdir().unwrap();
    for case in all_cases() {
        let path = write_case(dir.path(), case);
        for (keep, unverified) in [(false, UnverifiedOutput::Withhold), (true, UnverifiedOutput::Withhold)] {
            let what = format!("{} keep {keep}", case.name);
            let out = dir.path().join(format!("plain-{}-{keep}", case.name));
            let summary = extract::run(&path, &options(&out, keep, unverified, 1), |_| {}).unwrap();
            for (name, bytes, zero_filled) in &case.members {
                let written = fs::read(out.join(name));
                if *zero_filled {
                    assert!(summary.errors.iter().any(|e| e.starts_with(name)), "{what}: {name}: {:?}", summary.errors);
                    if keep {
                        let written = written.unwrap();
                        assert!(written.len() < bytes.len() && bytes.starts_with(&written), "{what}: {name}");
                    } else {
                        assert!(written.is_err(), "{what}: {name}");
                    }
                } else {
                    assert_eq!(written.unwrap(), *bytes, "{what}: {name}");
                }
            }
        }
    }
}

/// `unrar p`: `RarSession::print_selected` with `UnverifiedOutput::Emit` prints what UnRAR prints, and reports each
/// zero-filled member failed with its bytes gone out unverified; `RarSession::extract_selected` with `keep_broken`
/// keeps the same bytes.
#[test]
fn rar_session_prints_and_keeps_zeros_for_matches_outside_the_history_as_unrar_does() {
    let dir = tempfile::tempdir().unwrap();
    for case in all_cases() {
        let path = write_case(dir.path(), case);
        let what = &case.name;
        let mut session = RarSession::open(&path, None, RarSessionOptions::default()).unwrap();
        let all = session.select(|_| true).unwrap();
        let options_print = RarPrintOptions { unverified_output: UnverifiedOutput::Emit, ..RarPrintOptions::default() };
        let mut printed = Vec::new();
        let mut events = Vec::new();
        session
            .print_selected(&all, &mut printed, &options_print, |event| {
                let failure = match &event.outcome {
                    RarOutcome::Failed(failure) => Some(format!("{failure:?}")),
                    _ => None,
                };
                events.push((failure, event.unverified_bytes));
            })
            .unwrap();
        let expected: Vec<u8> = case.members.iter().flat_map(|m| m.1.clone()).collect();
        assert_eq!(printed, expected, "{what}");
        assert_eq!(events.len(), case.members.len(), "{what}");
        for ((failure, unverified), (name, bytes, zero_filled)) in events.iter().zip(&case.members) {
            if *zero_filled {
                assert!(failure.as_deref().is_some_and(|f| f.contains(reason(what))), "{what}: {name}: {failure:?}");
                assert_eq!(*unverified, Some(bytes.len() as u64), "{what}: {name}");
            } else {
                assert_eq!((failure, unverified), (&None, &None), "{what}: {name}");
            }
        }
        let out = dir.path().join(format!("session-{what}"));
        fs::create_dir_all(&out).unwrap();
        let mut session = RarSession::open(&path, None, RarSessionOptions::default()).unwrap();
        let all = session.select(|_| true).unwrap();
        let summary = session
            .extract_selected(&all, &options(&out, true, UnverifiedOutput::Emit, 1), RarDecodeLimits::default(), |_| {})
            .unwrap();
        assert_eq!(summary.failed as usize, case.members.iter().filter(|m| m.2).count(), "{what}");
        for (name, bytes, _) in &case.members {
            assert_eq!(fs::read(out.join(name)).unwrap(), *bytes, "{what}: {name}");
        }
        // by default the session prints nothing of a zero-filled member
        let mut session = RarSession::open(&path, None, RarSessionOptions::default()).unwrap();
        let all = session.select(|_| true).unwrap();
        let mut printed = Vec::new();
        let mut failures = Vec::new();
        session
            .print_selected(&all, &mut printed, &RarPrintOptions::default(), |event| {
                if let RarOutcome::Failed(failure) = &event.outcome {
                    failures.push(Some(failure.clone()));
                }
            })
            .unwrap();
        let good: Vec<u8> = case.members.iter().filter(|m| !m.2).flat_map(|m| m.1.clone()).collect();
        assert_eq!(printed, good, "{what}: by default");
        assert!(
            failures.iter().all(|f| matches!(
                f.as_deref(),
                Some(
                    RarFailure::Integrity { reason: RarIntegrityReason::Decoder(_), .. }
                        | RarFailure::SolidHistoryUnavailable { .. }
                )
            )),
            "{what}: {failures:?}"
        );
    }
}

/// Writes every case to `$ZIPFAST_DUMP_ZERO_FILL`, to run the reference tool on.
#[test]
#[ignore]
fn dump_cases() {
    let dir = std::env::var("ZIPFAST_DUMP_ZERO_FILL").expect("ZIPFAST_DUMP_ZERO_FILL");
    for case in all_cases() {
        fs::write(Path::new(&dir).join(format!("{}.rar", case.name)), &case.archive).unwrap();
    }
}
