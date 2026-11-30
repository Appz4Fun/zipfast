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

//! Restarting a stored ZipCrypto member mid-member from known plaintext (`zipfast::map::{open_at,
//! resume_zipcrypto, complete_zipcrypto}`), against archives written by Info-ZIP and 7-Zip
//! (`tests/fixtures/zip-crypto-restart`).

// lists of byte ranges, some of one range
#![allow(clippy::single_range_in_vec_init)]

use std::cell::RefCell;
use std::io::Read;
use std::ops::Range;
use std::rc::Rc;
use zipfast::map::{
    Layer, MemberMap, OpenAt, OpenAtError, OpenAtOptions, RestartGrain, Start, ZipCryptoEntry, ZipCryptoError,
    ZipCryptoResume, complete_zipcrypto, member_restart, open_at, resume_zipcrypto, skipped_spans, zipcrypto_entry,
};

const PASSWORD: &str = "s3cret pw";

struct Fixture {
    bytes: Vec<u8>,
    map: MemberMap,
    payload: Vec<u8>,
}

fn fixture(name: &str) -> Fixture {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/zip-crypto-restart");
    let bytes = std::fs::read(format!("{dir}/{name}")).unwrap();
    let payload = std::fs::read(format!("{dir}/payload.bin")).unwrap();
    let map = MemberMap::from_memory(&[&bytes], name, None).unwrap();
    Fixture { bytes, map, payload }
}

/// Every packed byte range read from the archive, in order.
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<Range<u64>>>>);

impl Log {
    fn read_at(&self, bytes: &[u8], range: Range<u64>) -> Vec<u8> {
        self.0.borrow_mut().push(range.clone());
        bytes[range.start as usize..range.end as usize].to_vec()
    }
    /// The bytes read, merged into ranges.
    fn merged(&self) -> Vec<Range<u64>> {
        let mut v = self.0.borrow().clone();
        v.sort_by_key(|r| r.start);
        let mut out: Vec<Range<u64>> = Vec::new();
        for r in v.into_iter().filter(|r| r.start < r.end) {
            match out.last_mut() {
                Some(last) if last.end >= r.start => last.end = last.end.max(r.end),
                _ => out.push(r),
            }
        }
        out
    }
}

/// A reader over the archive from `pos`, logging every byte range it hands out.
struct Counting<'a> {
    bytes: &'a [u8],
    pos: u64,
    log: Log,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = (self.pos + buf.len() as u64).min(self.bytes.len() as u64);
        let got = self.log.read_at(self.bytes, self.pos..end);
        buf[..got.len()].copy_from_slice(&got);
        self.pos = end;
        Ok(got.len())
    }
}

/// The plan's header bytes (its spans over packed stream `0..12`), read through `log`.
fn header(f: &Fixture, plan: &OpenAt, log: &Log) -> Vec<u8> {
    plan.spans.iter().filter(|s| s.stream.end <= 12).flat_map(|s| log.read_at(&f.bytes, s.packed.clone())).collect()
}

/// Where the plan's bulk (packed stream from `fetch_from`) begins in the archive.
fn bulk_start(f: &Fixture, plan: &OpenAt) -> u64 {
    let m = &f.map.members[0];
    m.pieces[0].packed.start + plan.fetch_from
}

fn targets(size: u64) -> Vec<u64> {
    vec![0, 1, 11, 12, 13, size / 2 + 3, size - 1, size]
}

/// The member's output from a full decrypt from its start.
fn full_decrypt(f: &Fixture) -> Vec<u8> {
    let m = &f.map.members[0];
    let entry = zipcrypto_entry(&f.map, 0).unwrap();
    let packed = &f.bytes[m.pieces[0].packed.start as usize..m.pieces[0].packed.end as usize];
    zipfast::crypto::decrypt_zipcrypto(PASSWORD, entry.check, packed).unwrap()
}

fn restarts_are_exact(name: &str, descriptor: bool) {
    let f = fixture(name);
    let m = &f.map.members[0];
    assert_eq!(m.zip_local.as_ref().unwrap().flags & 8 != 0, descriptor, "{name}");
    let r = member_restart(&f.map, 0).unwrap();
    assert_eq!((r.layer, r.grain), (Layer::StoredSequential, RestartGrain::KnownPlaintext));
    let full = full_decrypt(&f);
    assert_eq!(full, f.payload, "{name}: the full decrypt is the writer's input");
    let size = f.payload.len() as u64;
    let piece = m.pieces[0].packed.clone();
    for t in targets(size) {
        let plan = open_at(&f.map, 0, t, &OpenAtOptions::default()).unwrap();
        assert!(matches!(plan.start, Start::ZipCrypto { ref donor } if *donor == (0..t)), "{name} at {t}");
        assert_eq!(plan.fetch_from, 12 + t);
        // the spans: the header, then 12 + t to the end
        let streams: Vec<Range<u64>> = plan.spans.iter().map(|s| s.stream.clone()).collect();
        let want: Vec<Range<u64>> = if t == size { vec![0..12] } else { vec![0..12, 12 + t..12 + size] };
        assert_eq!(streams, want, "{name} at {t}");
        // what the plan never needs: the packed bytes between the header and the target
        let skipped: Vec<Range<u64>> = skipped_spans(&f.map, &plan).iter().map(|s| s.stream.clone()).collect();
        assert_eq!(skipped, if t == 0 { vec![] } else { vec![12..12 + t] }, "{name} at {t}");

        let log = Log::default();
        let head = header(&f, &plan, &log);
        let reader = Counting { bytes: &f.bytes, pos: bulk_start(&f, &plan), log: log.clone() };
        let mut out = Vec::new();
        let done = complete_zipcrypto(&f.map, &plan, PASSWORD, &head, &f.payload[..t as usize], None, reader, &mut out)
            .unwrap();
        assert_eq!(out, full[t as usize..], "{name} at {t}");
        assert_eq!((done.target, done.decrypted, done.crc32), (t, size - t, crc32fast::hash(&f.payload)));
        // only the header and the packed bytes from the target on were read, each once
        // (merged: at 0 the two are one range, at the size the rest is empty)
        let want_read = match t {
            0 => vec![piece.clone()],
            t if t == size => vec![piece.start..piece.start + 12],
            t => vec![piece.start..piece.start + 12, piece.start + 12 + t..piece.end],
        };
        assert_eq!(log.merged(), want_read, "{name} at {t}");
        let total: u64 = log.0.borrow().iter().map(|r| r.end - r.start).sum();
        assert_eq!(total, 12 + (size - t), "{name} at {t}");

        // the same through the decryptor, fed piecewise, with the prefix CRC given
        let mut r = resume_zipcrypto(
            &f.map,
            &plan,
            PASSWORD,
            &head,
            &f.payload[..t as usize],
            Some(crc32fast::hash(&f.payload[..t as usize])),
        )
        .unwrap();
        assert_eq!((r.output(), r.remaining()), (t, size - t));
        let mut rest = f.bytes[(piece.start + 12 + t) as usize..piece.end as usize].to_vec();
        for chunk in rest.chunks_mut(777) {
            r.decrypt(chunk).unwrap();
        }
        assert_eq!(rest, full[t as usize..]);
        assert_eq!(r.finish().unwrap().crc32, crc32fast::hash(&f.payload));
    }
}

#[test]
fn restarts_without_a_data_descriptor_are_byte_exact() {
    restarts_are_exact("7z_no_descriptor.zip", false);
}

#[test]
fn restarts_with_a_data_descriptor_are_byte_exact() {
    restarts_are_exact("infozip_descriptor.zip", true);
}

/// With a data descriptor the check byte is the DOS time's high byte, not the CRC32's: the two differ here, so a
/// restart that checked the CRC32's would refuse the right password.
#[test]
fn the_check_byte_follows_the_data_descriptor_flag() {
    for (name, check) in [("infozip_descriptor.zip", 0x9f), ("7z_no_descriptor.zip", 0xba)] {
        let f = fixture(name);
        let entry = zipcrypto_entry(&f.map, 0).unwrap();
        assert_eq!(entry.check, check, "{name}");
        assert_eq!(entry.crc32 >> 24, 0xba);
    }
}

#[test]
fn a_wrong_password_fails_at_the_check_byte() {
    for name in ["infozip_descriptor.zip", "7z_no_descriptor.zip"] {
        let f = fixture(name);
        let size = f.payload.len() as u64;
        for t in [0, 13, size / 2] {
            let plan = open_at(&f.map, 0, t, &OpenAtOptions::default()).unwrap();
            let log = Log::default();
            let head = header(&f, &plan, &log);
            let reader = Counting { bytes: &f.bytes, pos: bulk_start(&f, &plan), log: log.clone() };
            let r = complete_zipcrypto(
                &f.map,
                &plan,
                "wrong password",
                &head,
                &f.payload[..t as usize],
                None,
                reader,
                &mut Vec::new(),
            );
            assert_eq!(r.unwrap_err(), OpenAtError::ZipCrypto(ZipCryptoError::WrongPassword), "{name} at {t}");
            // refused before any packed byte after the header was read
            let header_only =
                vec![f.map.members[0].pieces[0].packed.start..f.map.members[0].pieces[0].packed.start + 12];
            assert_eq!(log.merged(), header_only, "{name} at {t}");
        }
    }
}

#[test]
fn a_corrupted_known_prefix_fails_the_crc() {
    for name in ["infozip_descriptor.zip", "7z_no_descriptor.zip"] {
        let f = fixture(name);
        let size = f.payload.len() as u64;
        let crc = crc32fast::hash(&f.payload);
        for t in [1, 12, 13, size / 2, size - 1, size] {
            let plan = open_at(&f.map, 0, t, &OpenAtOptions::default()).unwrap();
            let head = header(&f, &plan, &Log::default());
            for flip in [0, t as usize / 2, t as usize - 1] {
                let mut known = f.payload[..t as usize].to_vec();
                known[flip] ^= 0x20;
                let rest = &f.bytes[bulk_start(&f, &plan) as usize..f.map.members[0].pieces[0].packed.end as usize];
                // the corrupted prefix's own CRC, and the right prefix's CRC with the corrupted bytes
                for prefix_crc in [None, Some(crc32fast::hash(&f.payload[..t as usize]))] {
                    let r =
                        complete_zipcrypto(&f.map, &plan, PASSWORD, &head, &known, prefix_crc, rest, &mut Vec::new());
                    // a CRC32 given for the right prefix does not hide the corrupted bytes the keys were moved over
                    let refused = match (prefix_crc, &r) {
                        (None, Err(OpenAtError::ZipCrypto(ZipCryptoError::Crc { expected, .. }))) => *expected == crc,
                        (Some(given), Err(OpenAtError::ZipCrypto(ZipCryptoError::PrefixCrc { given: g, .. }))) => {
                            *g == given
                        }
                        _ => false,
                    };
                    assert!(refused, "{name} at {t}, byte {flip} flipped, {prefix_crc:?}: {r:?}");
                }
            }
        }
    }
}

#[test]
fn hostile_inputs_are_refused_without_panics() {
    let f = fixture("7z_no_descriptor.zip");
    let size = f.payload.len() as u64;
    let plan = open_at(&f.map, 0, 100, &OpenAtOptions::default()).unwrap();
    let head = header(&f, &plan, &Log::default());
    let resume = |header: &[u8], known: &[u8]| resume_zipcrypto(&f.map, &plan, PASSWORD, header, known, None);
    // a short header, a long one, none
    assert_eq!(
        resume(&head[..11], &f.payload[..100]).unwrap_err(),
        OpenAtError::ZipCrypto(ZipCryptoError::Header { len: 11 })
    );
    let mut long = head.clone();
    long.push(0);
    assert!(matches!(
        resume(&long, &f.payload[..100]),
        Err(OpenAtError::ZipCrypto(ZipCryptoError::Header { len: 13 }))
    ));
    assert!(matches!(resume(&[], &f.payload[..100]), Err(OpenAtError::ZipCrypto(ZipCryptoError::Header { len: 0 }))));
    // known plaintext longer or shorter than the target, or past the size
    for known in [&f.payload[..101], &f.payload[..99], &f.payload[..], &[][..]] {
        assert!(
            matches!(resume(&head, known), Err(OpenAtError::ZipCrypto(ZipCryptoError::Known { target: 100, .. }))),
            "{}",
            known.len()
        );
    }
    // a target past the end, at u64::MAX
    for t in [size + 1, u64::MAX] {
        assert!(matches!(open_at(&f.map, 0, t, &OpenAtOptions::default()), Err(OpenAtError::PastEnd { .. })));
    }
    let entry = zipcrypto_entry(&f.map, 0).unwrap();
    let mut big = vec![0u8; size as usize + 1];
    big[..size as usize].copy_from_slice(&f.payload);
    assert!(matches!(
        ZipCryptoResume::new(&entry, PASSWORD, &head, size + 1, &big, None),
        Err(ZipCryptoError::Target { .. })
    ));
    assert!(matches!(
        ZipCryptoResume::new(&entry, PASSWORD, &head, u64::MAX, &f.payload, None),
        Err(ZipCryptoError::Target { .. })
    ));
    let overflow = ZipCryptoEntry { size: u64::MAX, ..entry };
    assert!(matches!(
        ZipCryptoResume::new(&overflow, PASSWORD, &head, u64::MAX, &f.payload, None),
        Err(ZipCryptoError::Known { .. })
    ));
    // packed bytes ending early, or a reader giving more than the member has
    let rest = &f.bytes[bulk_start(&f, &plan) as usize..f.map.members[0].pieces[0].packed.end as usize];
    let r = complete_zipcrypto(&f.map, &plan, PASSWORD, &head, &f.payload[..100], None, &rest[..10], &mut Vec::new());
    assert!(matches!(r, Err(OpenAtError::ZipCrypto(ZipCryptoError::Truncated { output: 110 }))));
    let tail = &f.bytes[bulk_start(&f, &plan) as usize..];
    let mut out = Vec::new();
    complete_zipcrypto(&f.map, &plan, PASSWORD, &head, &f.payload[..100], None, tail, &mut out).unwrap();
    assert_eq!(out, f.payload[100..]);
    // a decryptor refuses ciphertext past the end
    let mut r = resume(&head, &f.payload[..100]).unwrap();
    let mut extra = vec![0u8; (size - 100 + 1) as usize];
    assert!(matches!(r.decrypt(&mut extra), Err(ZipCryptoError::TooLong { output: 100, .. })));
    assert!(matches!(r.finish(), Err(ZipCryptoError::Truncated { output: 100 })));
    // another layer's plan
    let mut wrong = open_at(&f.map, 0, 5, &OpenAtOptions::default()).unwrap();
    wrong.start = Start::At { output: 5 };
    assert!(matches!(
        resume_zipcrypto(&f.map, &wrong, PASSWORD, &head, &f.payload[..5], None),
        Err(OpenAtError::WrongPlan)
    ));
}

/// An empty stored ZipCrypto member (12 packed bytes, the header alone) plans and proves a target of 0 = size.
#[test]
fn an_empty_member_restarts_at_zero() {
    let f = fixture("7z_no_descriptor.zip");
    let entry = zipcrypto_entry(&f.map, 0).unwrap();
    let head = header(&f, &open_at(&f.map, 0, 0, &OpenAtOptions::default()).unwrap(), &Log::default());
    // the member's header with the empty member's CRC32 (0) and check byte: the check is the password's, the CRC
    // over no bytes must be 0
    let empty = ZipCryptoEntry { size: 0, crc32: 0, check: entry.check };
    let r = ZipCryptoResume::new(&empty, PASSWORD, &head, 0, &[], None).unwrap();
    assert_eq!(r.remaining(), 0);
    assert_eq!(r.run(&[][..], &mut Vec::new()).unwrap().decrypted, 0);
}
