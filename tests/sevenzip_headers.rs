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

//! `zipfast::sevenzip::header`: the 7z signature header and the next header it points at, read and checked on their
//! own, over 7-Zip-written fixtures and crafted hostile headers, and the borrow of a lost next header from another
//! copy of the archive. See `docs/7z-headers.md`.

use std::path::PathBuf;

use zipfast::map::{MapOptions, MemberMap};
use zipfast::progressive::ProgressiveLimits;
use zipfast::sevenzip::header::{
    CatalogueError, EncodedHeader, HeaderError, NextHeaderKind, SIGNATURE, START_HEADER_LEN, StartHeader,
    VerifiedNextHeader, VolumeSpan, borrow_next_header, verify_next_header, verify_next_header_with_password,
    volume_spans,
};

const CAP: u64 = 64 << 20;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/7z").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A signature header stating the given next header, with a correct `StartHeaderCRC`.
fn start_bytes(offset: u64, size: u64, crc: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..6].copy_from_slice(&SIGNATURE);
    b[7] = 4;
    b[12..20].copy_from_slice(&offset.to_le_bytes());
    b[20..28].copy_from_slice(&size.to_le_bytes());
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    let start_crc = zipfast::crc32::hash(&b[12..32]);
    b[8..12].copy_from_slice(&start_crc.to_le_bytes());
    b
}

/// An archive of `gap` filler bytes followed by `next` as its next header.
fn archive_with(gap: &[u8], next: &[u8]) -> Vec<u8> {
    let mut a = start_bytes(gap.len() as u64, next.len() as u64, zipfast::crc32::hash(next)).to_vec();
    a.extend_from_slice(gap);
    a.extend_from_slice(next);
    a
}

/// Parses an archive's signature header and returns it with its next header's bytes.
fn split(archive: &[u8]) -> (StartHeader, Vec<u8>) {
    let start = StartHeader::parse(archive).expect("start header");
    let range = start.next_header_within(archive.len() as u64, CAP).expect("next header range");
    (start, archive[range.start as usize..range.end as usize].to_vec())
}

fn names(map: &MemberMap) -> Vec<Option<String>> {
    map.members.iter().map(|m| m.name.clone()).collect()
}

#[test]
fn a_plain_header_is_found_and_checked() {
    for name in ["store_method.7z", "store_with_directories.7z", "solid_lzma_multi.7z", "encrypted_files.7z"] {
        let archive = fixture(name);
        let (start, next) = split(&archive);
        assert_eq!(start.major, 0, "{name}");
        assert!(!start.is_empty(), "{name}");
        let range = start.next_header().unwrap();
        assert_eq!(range.start, 32 + start.next_header_offset, "{name}");
        assert_eq!(range.end, archive.len() as u64, "{name}: 7-Zip writes the header last");
        assert_eq!(start.check_next_header(&next), Ok(NextHeaderKind::Plain), "{name}");
    }
}

#[test]
fn an_encoded_header_reports_its_packed_stream() {
    for (name, encrypted) in [("store_method_enc_headers.7z", false), ("encrypted_headers.7z", true)] {
        let archive = fixture(name);
        let (start, next) = split(&archive);
        let NextHeaderKind::Encoded(encoded) = start.check_next_header(&next).unwrap() else {
            panic!("{name}: not an encoded header");
        };
        assert_eq!(encoded.encrypted, encrypted, "{name}");
        assert!(encoded.packed.start >= START_HEADER_LEN as u64, "{name}");
        assert!(encoded.packed.end <= start.next_header().unwrap().start, "{name}");
        assert!(encoded.unpacked_crc.is_some(), "{name}: 7-Zip states the decoded header's CRC");
        assert!(encoded.unpacked_size > 0, "{name}");
        let packed = &archive[encoded.packed.start as usize..encoded.packed.end as usize];
        encoded.check_packed(packed).unwrap();
        let with_crc = EncodedHeader { packed_crc: Some(zipfast::crc32::hash(packed)), ..encoded.clone() };
        with_crc.check_packed(packed).unwrap();
        let mut bad = packed.to_vec();
        bad[0] ^= 1;
        assert!(matches!(with_crc.check_packed(&bad), Err(HeaderError::PackedCrc { .. })), "{name}");
        assert!(matches!(encoded.check_packed(&packed[1..]), Err(HeaderError::PackedLength { .. })), "{name}");
        // A hand-built reversed range (the fields are public) is refused, not underflowed.
        let reversed = EncodedHeader { packed: encoded.packed.end..encoded.packed.start, ..encoded.clone() };
        if reversed.packed.start > reversed.packed.end {
            assert_eq!(reversed.check_packed(packed), Err(HeaderError::PackedOutOfRange), "{name}");
        }
    }
}

#[test]
fn an_empty_archive_has_no_next_header() {
    let archive = start_bytes(0, 0, 0);
    let start = StartHeader::parse(&archive).unwrap();
    assert!(start.is_empty());
    assert_eq!(start.next_header_within(32, 0), Ok(32..32));
    assert_eq!(start.check_next_header(&[]), Ok(NextHeaderKind::Empty));
}

#[test]
fn a_start_header_crc_mismatch_is_refused() {
    let archive = fixture("store_method.7z");
    // Each of the 20 checked bytes, and the stored CRC itself.
    for at in 8..32 {
        let mut bad = archive.clone();
        bad[at] ^= 0x40;
        assert!(
            matches!(StartHeader::parse(&bad), Err(HeaderError::StartHeaderCrc { .. })),
            "byte {at}: {:?}",
            StartHeader::parse(&bad)
        );
    }
}

#[test]
fn a_next_header_crc_mismatch_is_refused() {
    for name in ["store_method.7z", "store_method_enc_headers.7z"] {
        let (start, next) = split(&fixture(name));
        for at in [0, next.len() / 2, next.len() - 1] {
            let mut bad = next.clone();
            bad[at] ^= 0x01;
            assert!(
                matches!(start.check_next_header(&bad), Err(HeaderError::NextHeaderCrc { .. })),
                "{name} byte {at}"
            );
        }
        assert!(matches!(start.check_next_header(&next[..next.len() - 1]), Err(HeaderError::NextHeaderLength { .. })));
    }
}

#[test]
fn truncated_and_foreign_input_is_refused() {
    let archive = fixture("store_method.7z");
    for n in [0, 1, 5, 6, 7, 12, 31] {
        assert_eq!(
            StartHeader::parse(&archive[..n]),
            Err(HeaderError::Truncated { needed: 32, available: n as u64 }),
            "{n} bytes"
        );
    }
    assert!(StartHeader::parse(&archive[..32]).is_ok());
    assert_eq!(StartHeader::parse(b"PK\x03\x04 not a 7z archive at all, no"), Err(HeaderError::NotSevenZip));
    assert_eq!(StartHeader::parse(b"Rar!"), Err(HeaderError::NotSevenZip));
    let mut v1 = archive[..32].to_vec();
    v1[6] = 1;
    assert_eq!(StartHeader::parse(&v1), Err(HeaderError::UnsupportedVersion { major: 1, minor: v1[7] }));
    // The archive cut inside its next header: the range is past the end.
    let start = StartHeader::parse(&archive).unwrap();
    let cut = archive.len() as u64 - 1;
    assert!(matches!(start.next_header_within(cut, CAP), Err(HeaderError::NextHeaderPastEnd { .. })));
}

#[test]
fn offset_and_size_overflow_is_refused() {
    for (offset, size) in [(u64::MAX, 0), (u64::MAX - 31, 0), (u64::MAX - 32, 1), (0, u64::MAX), (100, u64::MAX - 100)]
    {
        let start = StartHeader::parse(&start_bytes(offset, size, 0)).unwrap();
        assert_eq!(start.next_header(), Err(HeaderError::NextHeaderOverflow), "{offset} {size}");
        assert_eq!(start.next_header_within(u64::MAX, u64::MAX), Err(HeaderError::NextHeaderOverflow));
        assert!(start.check_next_header(&[0x01]).is_err());
    }
    // The largest range that fits.
    let start = StartHeader::parse(&start_bytes(u64::MAX - 33, 1, 0)).unwrap();
    assert_eq!(start.next_header(), Ok(u64::MAX - 1..u64::MAX));
}

#[test]
fn a_huge_next_header_size_is_bounded_before_any_read() {
    let start = StartHeader::parse(&start_bytes(0, u64::MAX - 32, 0xDEAD_BEEF)).unwrap();
    assert_eq!(start.next_header(), Ok(32..u64::MAX));
    assert_eq!(
        start.next_header_within(u64::MAX, CAP),
        Err(HeaderError::NextHeaderTooLarge { size: u64::MAX - 32, max: CAP })
    );
    // Under the cap but past the archive.
    let start = StartHeader::parse(&start_bytes(10, 1 << 20, 0)).unwrap();
    assert_eq!(
        start.next_header_within(4096, CAP),
        Err(HeaderError::NextHeaderPastEnd { end: 42 + (1 << 20), archive_len: 4096 })
    );
    // Checking a short buffer against a huge stated size neither allocates nor panics.
    let start = StartHeader::parse(&start_bytes(0, u64::MAX - 32, 0)).unwrap();
    assert_eq!(
        start.check_next_header(&[0x01, 0x00]),
        Err(HeaderError::NextHeaderLength { expected: u64::MAX - 32, actual: 2 })
    );
}

#[test]
fn unknown_and_malformed_next_headers_are_typed() {
    let unknown = archive_with(&[], &[0x05, 0x00]);
    let (start, next) = split(&unknown);
    assert_eq!(start.check_next_header(&next), Err(HeaderError::UnknownNextHeader { id: 0x05 }));

    for body in [&[0x17][..], &[0x17, 0x06], &[0x17, 0x06, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]] {
        let archive = archive_with(&[], body);
        let (start, next) = split(&archive);
        assert!(
            matches!(start.check_next_header(&next), Err(HeaderError::MalformedEncodedHeader(_))),
            "{body:?}: {:?}",
            start.check_next_header(&next)
        );
    }
}

/// An encoded header whose one Copy folder reads `size` packed bytes from `pack_pos`.
fn encoded_copy_header(pack_pos: u8, size: u8) -> Vec<u8> {
    vec![
        0x17, // kEncodedHeader
        0x06, pack_pos, 0x01, 0x09, size, 0x00, // pack info: one stream
        0x07, 0x0B, 0x01, 0x00, // unpack info: one folder, inline
        0x01, 0x01, 0x00, // one coder, 1-byte id: Copy
        0x0C, size, 0x00, // its unpack size, end of unpack info
        0x00, // end of streams info
    ]
}

#[test]
fn an_encoded_headers_packed_stream_must_lie_before_it() {
    let gap = [0xAAu8; 16];
    let archive = archive_with(&gap, &encoded_copy_header(0, 16));
    let (start, next) = split(&archive);
    assert_eq!(
        start.check_next_header(&next),
        Ok(NextHeaderKind::Encoded(EncodedHeader {
            packed: 32..48,
            packed_crc: None,
            unpacked_size: 16,
            unpacked_crc: None,
            encrypted: false
        }))
    );
    // One byte too far: the packed stream would overlap the next header.
    let archive = archive_with(&gap, &encoded_copy_header(1, 16));
    let (start, next) = split(&archive);
    assert_eq!(start.check_next_header(&next), Err(HeaderError::PackedOutOfRange));
}

#[test]
fn a_lost_next_header_is_borrowed_from_a_matching_copy() {
    for name in ["store_method.7z", "store_method_enc_headers.7z", "solid_lzma_multi.7z"] {
        let good = fixture(name);
        let (donor, donor_next) = split(&good);
        // The other copy lost its next header: the bytes are zeroed (as a missing Usenet article is filled).
        let mut damaged = good.clone();
        let range = donor.next_header().unwrap();
        damaged[range.start as usize..range.end as usize].fill(0);
        let target = StartHeader::parse(&damaged).unwrap();
        assert!(target.check_next_header(&damaged[range.start as usize..range.end as usize]).is_err());
        assert!(target.same_next_header(&donor));
        let kind = borrow_next_header(&target, &donor, &donor_next).unwrap();
        if let NextHeaderKind::Encoded(encoded) = &kind {
            encoded.check_packed(&damaged[encoded.packed.start as usize..encoded.packed.end as usize]).unwrap();
        }
        damaged[range.start as usize..range.end as usize].copy_from_slice(&donor_next);
        // The full parse of the repaired copy is the full parse of the good one.
        let repaired = MemberMap::from_memory_with(&[&damaged], MapOptions::new(name)).unwrap();
        let original = MemberMap::from_memory_with(&[&good], MapOptions::new(name)).unwrap();
        assert!(repaired.complete, "{name}");
        assert_eq!(names(&repaired), names(&original), "{name}");
        assert_eq!(repaired, original, "{name}");
    }
}

#[test]
fn a_next_header_is_not_borrowed_from_a_different_archive() {
    let (a, a_next) = split(&fixture("store_method.7z"));
    let (b, b_next) = split(&fixture("solid_lzma_single.7z"));
    assert!(!a.same_next_header(&b));
    assert_eq!(borrow_next_header(&a, &b, &b_next), Err(HeaderError::StartHeadersDiffer));
    assert_eq!(borrow_next_header(&b, &a, &a_next), Err(HeaderError::StartHeadersDiffer));
    // Matching start headers but damaged donor bytes: the CRC check catches it.
    let mut bad = a_next.clone();
    bad[3] ^= 0x80;
    assert!(matches!(borrow_next_header(&a, &a, &bad), Err(HeaderError::NextHeaderCrc { .. })));
    // A hand-built start header (the fields are public) that vouches for the damaged bytes is not trusted: its
    // StartHeaderCRC no longer covers its fields, whether it is the donor or the target.
    let forged = StartHeader { next_header_crc: zipfast::crc32::hash(&bad), ..a };
    assert!(forged.check_seal().is_err());
    assert!(a.check_seal().is_ok());
    assert!(matches!(borrow_next_header(&forged, &forged, &bad), Err(HeaderError::StartHeaderCrc { .. })));
    assert!(matches!(borrow_next_header(&a, &forged, &bad), Err(HeaderError::StartHeaderCrc { .. })));
    // A start header differing in any one of offset, size or CRC does not match.
    let base = start_bytes(100, 50, 7);
    let base = StartHeader::parse(&base).unwrap();
    for other in [start_bytes(101, 50, 7), start_bytes(100, 51, 7), start_bytes(100, 50, 8)] {
        assert!(!base.same_next_header(&StartHeader::parse(&other).unwrap()));
    }
    assert!(base.same_next_header(&StartHeader::parse(&start_bytes(100, 50, 7)).unwrap()));
}

#[test]
fn a_split_sets_next_header_maps_onto_its_volumes() {
    let v1 = fixture("multi_volume.7z.001");
    let v2 = fixture("multi_volume.7z.002");
    let whole: Vec<u8> = v1.iter().chain(&v2).copied().collect();
    let lens = [v1.len() as u64, v2.len() as u64];
    let start = StartHeader::parse(&v1).unwrap();
    let range = start.next_header_within(lens.iter().sum(), CAP).unwrap();
    let spans = volume_spans(range.clone(), &lens).unwrap();
    let mut bytes = Vec::new();
    for span in &spans {
        let volume = [&v1, &v2][span.volume];
        bytes.extend_from_slice(&volume[span.range.start as usize..span.range.end as usize]);
    }
    assert_eq!(bytes, &whole[range.start as usize..range.end as usize]);
    assert_eq!(start.check_next_header(&bytes), Ok(NextHeaderKind::Plain));
}

#[test]
fn volume_spans_cut_at_boundaries() {
    let lens = [10, 0, 5, 20];
    assert_eq!(
        volume_spans(8..17, &lens).unwrap(),
        vec![
            VolumeSpan { volume: 0, range: 8..10 },
            VolumeSpan { volume: 2, range: 0..5 },
            VolumeSpan { volume: 3, range: 0..2 },
        ]
    );
    assert_eq!(volume_spans(10..15, &lens).unwrap(), vec![VolumeSpan { volume: 2, range: 0..5 }]);
    assert_eq!(volume_spans(12..12, &lens).unwrap(), vec![]);
    assert_eq!(volume_spans(0..35, &lens).unwrap().len(), 3);
    assert_eq!(volume_spans(30..36, &lens), Err(HeaderError::NextHeaderPastEnd { end: 36, archive_len: 35 }));
    assert_eq!(volume_spans(0..1, &[u64::MAX, 1]), Err(HeaderError::NextHeaderOverflow));
    assert!(volume_spans(0..1, &[]).is_err());
    #[allow(clippy::reversed_empty_ranges)]
    let backwards = 5..3;
    assert!(volume_spans(backwards, &lens).is_err());
}

/// Every single-byte change of a real archive's two headers gives a result or a typed error, never a panic, and a
/// change to a checked byte is never accepted.
#[test]
fn mutated_headers_never_panic() {
    for name in ["store_method.7z", "store_method_enc_headers.7z", "encrypted_headers.7z"] {
        let archive = fixture(name);
        let (start, next) = split(&archive);
        // Byte 7 (the minor version) is the one byte the start header CRC does not cover.
        for at in (0..START_HEADER_LEN).filter(|&at| at != 7) {
            for x in [0x01u8, 0x80, 0xFF] {
                let mut bad = archive[..START_HEADER_LEN].to_vec();
                bad[at] ^= x;
                if let Ok(s) = StartHeader::parse(&bad) {
                    panic!("{name}: byte {at} ^ {x:#x} accepted as {s:?}");
                }
            }
        }
        for at in 0..next.len() {
            for x in [0x01u8, 0x80, 0xFF] {
                let mut bad = next.clone();
                bad[at] ^= x;
                assert!(start.check_next_header(&bad).is_err(), "{name}: next header byte {at}");
                // The same bytes under a start header that vouches for them: shape errors only, no panic.
                let forged = StartHeader { next_header_crc: zipfast::crc32::hash(&bad), ..start };
                let _ = forged.check_next_header(&bad);
            }
        }
    }
}

// ---- verify_next_header ----

/// A 7z NUMBER: one byte below 0x80, else 0xFF and the full eight little-endian bytes.
fn number(v: u64) -> Vec<u8> {
    if v < 0x80 {
        vec![v as u8]
    } else {
        let mut b = vec![0xFF];
        b.extend_from_slice(&v.to_le_bytes());
        b
    }
}

/// `archive` with its next header `inner` stored, through one Copy folder, as the packed stream of a new encoded
/// header that states `unpacked_size` and, when given, `crc` for the decoded header. The member data is kept, so a
/// plain `inner` from `archive` itself lists the same members. Returns the new archive.
fn copy_encoded(archive: &[u8], inner: &[u8], unpacked_size: u64, crc: Option<u32>) -> Vec<u8> {
    let start = StartHeader::parse(archive).unwrap();
    let header_at = start.next_header().unwrap().start as usize;
    let mut next = vec![0x17, 0x06];
    next.extend(number(header_at as u64 - 32));
    next.extend([0x01, 0x09]);
    next.extend(number(inner.len() as u64));
    next.extend([0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    next.extend(number(unpacked_size));
    if let Some(crc) = crc {
        next.extend([0x0A, 0x01]);
        next.extend(crc.to_le_bytes());
    }
    next.extend([0x00, 0x00]);
    let gap = archive[32..header_at].iter().chain(inner).copied().collect::<Vec<u8>>();
    archive_with(&gap, &next)
}

/// [`copy_encoded`] over `name`'s own plain header, with its true size and CRC.
fn copy_encoded_fixture(name: &str) -> Vec<u8> {
    let archive = fixture(name);
    let (_, plain) = split(&archive);
    copy_encoded(&archive, &plain, plain.len() as u64, Some(zipfast::crc32::hash(&plain)))
}

/// An archive's signature header, next header and (for an encoded header) packed stream.
fn parts(archive: &[u8]) -> (StartHeader, Vec<u8>, Option<Vec<u8>>) {
    let (start, next) = split(archive);
    let packed = match start.check_next_header(&next).unwrap() {
        NextHeaderKind::Encoded(e) => Some(archive[e.packed.start as usize..e.packed.end as usize].to_vec()),
        _ => None,
    };
    (start, next, packed)
}

fn verify(archive: &[u8]) -> Result<VerifiedNextHeader, HeaderError> {
    let (start, next, packed) = parts(archive);
    verify_next_header(&start, &next, packed.as_deref(), ProgressiveLimits::default())
}

fn is_decode_failure(r: &Result<VerifiedNextHeader, HeaderError>) -> bool {
    matches!(r, Err(HeaderError::HeaderUndecodable | HeaderError::DecodedHeaderCrc { .. }))
}

#[test]
fn verify_passes_real_plain_and_encoded_headers() {
    let cases = [
        ("store_method.7z", fixture("store_method.7z"), false),
        ("store_with_directories.7z", fixture("store_with_directories.7z"), false),
        ("solid_lzma_multi.7z", fixture("solid_lzma_multi.7z"), false),
        ("encrypted_files.7z", fixture("encrypted_files.7z"), false),
        ("store_method_enc_headers.7z", fixture("store_method_enc_headers.7z"), true),
        ("copy-encoded store_method.7z", copy_encoded_fixture("store_method.7z"), true),
        ("copy-encoded solid_lzma_multi.7z", copy_encoded_fixture("solid_lzma_multi.7z"), true),
    ];
    for (name, archive, encoded) in cases {
        let verified = verify(&archive).unwrap_or_else(|e| panic!("{name}: {e}"));
        let map = MemberMap::from_memory_with(&[&archive], MapOptions::new("a.7z")).unwrap();
        assert!(map.complete, "{name}");
        assert!(verified.members > 0, "{name}");
        assert_eq!(verified.members, map.members.len(), "{name}");
        assert_eq!(verified.folders, map.folders.len(), "{name}");
        assert_eq!(matches!(verified.kind, NextHeaderKind::Encoded(_)), encoded, "{name}");
        assert_eq!(matches!(verified.kind, NextHeaderKind::Plain), !encoded, "{name}");
    }
    // A packed stream given for a plain header is ignored; an empty archive verifies as empty.
    let (start, next) = split(&fixture("store_method.7z"));
    assert!(verify_next_header(&start, &next, Some(b"junk"), ProgressiveLimits::default()).is_ok());
    // A next header over the header-bytes cap is refused, as the member map would refuse it once written.
    let small = ProgressiveLimits { header_bytes: next.len() as u64 - 1, ..ProgressiveLimits::default() };
    let got = verify_next_header(&start, &next, None, small);
    assert!(matches!(got, Err(HeaderError::NextHeaderTooLarge { .. })), "{got:?}");
    let empty = StartHeader::parse(&start_bytes(0, 0, 0)).unwrap();
    let verified = verify_next_header(&empty, &[], None, ProgressiveLimits::default()).unwrap();
    assert_eq!((verified.kind, verified.members, verified.folders), (NextHeaderKind::Empty, 0, 0));
}

#[test]
fn a_flipped_packed_byte_never_verifies() {
    // An LZMA-packed header: the flip fails the decode or the decoded CRC, unless it lands in bytes the decoder
    // never uses (the range coder's last bytes), when the decoded header is the true one: the CRC proves it, and
    // the archive with those bytes lists the same members.
    let archive = fixture("store_method_enc_headers.7z");
    let original = MemberMap::from_memory_with(&[&archive], MapOptions::new("a.7z")).unwrap();
    let (start, next, packed) = parts(&archive);
    let NextHeaderKind::Encoded(encoded) = start.check_next_header(&next).unwrap() else { panic!("not encoded") };
    let packed = packed.unwrap();
    let mut refused = 0;
    for at in 0..packed.len() {
        let mut bad = packed.clone();
        bad[at] ^= 0x01;
        match verify_next_header(&start, &next, Some(&bad), ProgressiveLimits::default()) {
            Ok(_) => {
                let mut copy = archive.clone();
                copy[encoded.packed.start as usize..encoded.packed.end as usize].copy_from_slice(&bad);
                let map = MemberMap::from_memory_with(&[&copy], MapOptions::new("a.7z")).unwrap();
                assert_eq!(map, original, "byte {at}");
            }
            r => {
                assert!(is_decode_failure(&r), "byte {at}: {r:?}");
                refused += 1;
            }
        }
    }
    assert!(refused * 10 > packed.len() * 9, "{refused} of {}", packed.len());
    // A Copy-packed header decodes whatever its bytes: only the decoded CRC catches the flip.
    let archive = copy_encoded_fixture("store_method.7z");
    let (start, next, packed) = parts(&archive);
    let packed = packed.unwrap();
    for at in 0..packed.len() {
        let mut bad = packed.clone();
        bad[at] ^= 0x01;
        let r = verify_next_header(&start, &next, Some(&bad), ProgressiveLimits::default());
        let actual = zipfast::crc32::hash(&bad);
        assert_eq!(
            r,
            Err(HeaderError::DecodedHeaderCrc { stored: zipfast::crc32::hash(&packed), actual }),
            "byte {at}"
        );
    }
}

#[test]
fn a_wrong_decoded_crc_is_refused() {
    let archive = fixture("store_method.7z");
    let (_, plain) = split(&archive);
    let crc = zipfast::crc32::hash(&plain);
    let forged = copy_encoded(&archive, &plain, plain.len() as u64, Some(crc ^ 1));
    assert_eq!(verify(&forged), Err(HeaderError::DecodedHeaderCrc { stored: crc ^ 1, actual: crc }));
}

#[test]
fn a_header_with_a_forged_crc_and_a_bad_catalogue_is_refused() {
    let archive = fixture("store_method.7z");
    let (start, plain) = split(&archive);
    let header_at = start.next_header().unwrap().start as usize;
    // Cut short (the reader runs out), or a property id no header has where the end marker was.
    let mut wrong_end = plain.clone();
    *wrong_end.last_mut().unwrap() = 0x55;
    for bad in [plain[..plain.len() - 1].to_vec(), plain[..plain.len() / 2].to_vec(), wrong_end] {
        // Plain: the forged signature header vouches for the bad bytes, so only the catalogue parse refuses them.
        let forged = archive_with(&archive[32..header_at], &bad);
        let (start, next) = split(&forged);
        assert_eq!(start.check_next_header(&next), Ok(NextHeaderKind::Plain));
        let r = verify_next_header(&start, &next, None, ProgressiveLimits::default());
        assert!(matches!(r, Err(HeaderError::Catalogue(CatalogueError::Malformed(_)))), "{r:?}");
        // Encoded: the decoded CRC is right too.
        let encoded = copy_encoded(&archive, &bad, bad.len() as u64, Some(zipfast::crc32::hash(&bad)));
        let r = verify(&encoded);
        assert!(matches!(r, Err(HeaderError::Catalogue(CatalogueError::Malformed(_)))), "{r:?}");
    }
    // An encoded header that decodes to another (valid) encoded header, whose packed stream is not given.
    let once = copy_encoded_fixture("store_method.7z");
    let (_, inner) = split(&once);
    let nested = copy_encoded(&once, &inner, inner.len() as u64, Some(zipfast::crc32::hash(&inner)));
    assert!(
        matches!(verify(&nested), Err(HeaderError::Catalogue(CatalogueError::Unsupported(_)))),
        "{:?}",
        verify(&nested)
    );
}

#[test]
fn an_encoded_header_without_a_decoded_crc_is_refused() {
    let archive = fixture("store_method.7z");
    let (_, plain) = split(&archive);
    let unproved = copy_encoded(&archive, &plain, plain.len() as u64, None);
    // The walk itself accepts it (the CRC is optional in 7z), but nothing proves a borrowed packed stream.
    let map = MemberMap::from_memory_with(&[&unproved], MapOptions::new("a.7z")).unwrap();
    assert!(map.complete);
    assert_eq!(verify(&unproved), Err(HeaderError::MissingDecodedCrc));
}

#[test]
fn an_encoded_header_needs_its_packed_stream() {
    let archive = fixture("store_method_enc_headers.7z");
    let (start, next, packed) = parts(&archive);
    let packed = packed.unwrap();
    let limits = ProgressiveLimits::default;
    assert_eq!(verify_next_header(&start, &next, None, limits()), Err(HeaderError::PackedMissing));
    assert!(matches!(
        verify_next_header(&start, &next, Some(&packed[1..]), limits()),
        Err(HeaderError::PackedLength { .. })
    ));
    // The existing checks run first: a damaged next header, or a hand-built start header whose seal is broken.
    let mut bad = next.clone();
    bad[1] ^= 1;
    assert!(matches!(
        verify_next_header(&start, &bad, Some(&packed), limits()),
        Err(HeaderError::NextHeaderCrc { .. })
    ));
    let forged = StartHeader { next_header_crc: zipfast::crc32::hash(&bad), ..start };
    assert!(matches!(
        verify_next_header(&forged, &bad, Some(&packed), limits()),
        Err(HeaderError::StartHeaderCrc { .. })
    ));
    // A Copy folder stating more output than its packed stream holds does not decode.
    let plain_archive = fixture("store_method.7z");
    let (_, plain) = split(&plain_archive);
    let short = copy_encoded(&plain_archive, &plain, plain.len() as u64 + 1, Some(zipfast::crc32::hash(&plain)));
    assert_eq!(verify(&short), Err(HeaderError::HeaderUndecodable));
}

#[test]
fn an_encrypted_header_needs_its_password() {
    let archive = fixture("encrypted_headers.7z");
    let (start, next, packed) = parts(&archive);
    let packed = packed.as_deref();
    let limits = ProgressiveLimits::default;
    assert_eq!(verify_next_header(&start, &next, packed, limits()), Err(HeaderError::EncryptedHeader));
    assert_eq!(
        verify_next_header_with_password(&start, &next, packed, limits(), ""),
        Err(HeaderError::EncryptedHeader)
    );
    let verified = verify_next_header_with_password(&start, &next, packed, limits(), "password").unwrap();
    let map = MemberMap::from_memory_with(&[&archive], MapOptions::new("a.7z").password(Some("password"))).unwrap();
    assert_eq!(verified.members, map.members.len());
    assert_eq!(verified.folders, map.folders.len());
    let NextHeaderKind::Encoded(encoded) = &verified.kind else { panic!("not encoded: {:?}", verified.kind) };
    assert!(encoded.encrypted);
    let r = verify_next_header_with_password(&start, &next, packed, limits(), "wrong");
    assert!(is_decode_failure(&r), "{r:?}");
}

#[test]
fn a_huge_decoded_size_is_refused_before_decoding() {
    let archive = fixture("store_method.7z");
    let (_, plain) = split(&archive);
    let crc = Some(zipfast::crc32::hash(&plain));
    let max = ProgressiveLimits::default().header_bytes;
    for size in [u64::MAX, 1 << 62, max + 1] {
        let huge = copy_encoded(&archive, &plain, size, crc);
        assert_eq!(verify(&huge), Err(HeaderError::DecodedHeaderTooLarge { size, max }), "{size}");
    }
    // A real LZMA-packed header under a cap one byte short of its decoded size.
    let archive = fixture("store_method_enc_headers.7z");
    let (start, next, packed) = parts(&archive);
    let NextHeaderKind::Encoded(encoded) = start.check_next_header(&next).unwrap() else { panic!("not encoded") };
    let limits = ProgressiveLimits { header_bytes: encoded.unpacked_size - 1, ..ProgressiveLimits::default() };
    assert_eq!(
        verify_next_header(&start, &next, packed.as_deref(), limits),
        Err(HeaderError::DecodedHeaderTooLarge { size: encoded.unpacked_size, max: encoded.unpacked_size - 1 })
    );
}

#[test]
fn a_borrowed_header_is_verified_then_written_into_the_damaged_copy() {
    let cases = [
        ("store_method.7z", fixture("store_method.7z")),
        ("solid_lzma_multi.7z", fixture("solid_lzma_multi.7z")),
        ("store_method_enc_headers.7z", fixture("store_method_enc_headers.7z")),
        ("copy-encoded solid_lzma_multi.7z", copy_encoded_fixture("solid_lzma_multi.7z")),
    ];
    for (name, good) in cases {
        let (donor, donor_next, _) = parts(&good);
        let range = donor.next_header().unwrap();
        let (lo, hi) = (range.start as usize, range.end as usize);
        // The damaged copy lost its tail: the next header and, for an encoded header, the packed stream before it.
        let mut damaged = good.clone();
        damaged[lo..hi].fill(0);
        let target = StartHeader::parse(&damaged).unwrap();
        let kind = borrow_next_header(&target, &donor, &donor_next).unwrap();
        let packed_range = match &kind {
            NextHeaderKind::Encoded(e) => Some(e.packed.start as usize..e.packed.end as usize),
            _ => None,
        };
        if let Some(r) = &packed_range {
            damaged[r.clone()].fill(0);
            // The target's own (zeroed) packed stream passes the length check but not the verify.
            encoded_of(&kind).check_packed(&damaged[r.clone()]).unwrap();
            let r = verify_next_header(&target, &donor_next, Some(&damaged[r.clone()]), ProgressiveLimits::default());
            assert!(r.is_err(), "{name}: {r:?}");
        }
        assert!(MemberMap::from_memory_with(&[&damaged], MapOptions::new(name)).is_err(), "{name}");
        // Verify the donor's bytes, then write them.
        let donor_packed = packed_range.clone().map(|r| good[r].to_vec());
        let verified =
            verify_next_header(&target, &donor_next, donor_packed.as_deref(), ProgressiveLimits::default()).unwrap();
        assert_eq!(verified.kind, kind, "{name}");
        damaged[lo..hi].copy_from_slice(&donor_next);
        if let (Some(r), Some(p)) = (packed_range, donor_packed) {
            damaged[r].copy_from_slice(&p);
        }
        let repaired = MemberMap::from_memory_with(&[&damaged], MapOptions::new(name)).unwrap();
        let original = MemberMap::from_memory_with(&[&good], MapOptions::new(name)).unwrap();
        assert!(repaired.complete, "{name}");
        assert_eq!(names(&repaired), names(&original), "{name}");
        assert_eq!(repaired, original, "{name}");
        assert_eq!(verified.members, repaired.members.len(), "{name}");
        assert_eq!(verified.folders, repaired.folders.len(), "{name}");
    }
}

fn encoded_of(kind: &NextHeaderKind) -> &EncodedHeader {
    match kind {
        NextHeaderKind::Encoded(e) => e,
        other => panic!("not encoded: {other:?}"),
    }
}

/// Single-byte changes of a real encoded header's packed stream and of a forged plain header give typed errors,
/// never a panic.
#[test]
fn verify_never_panics_on_mutations() {
    let archive = fixture("store_method.7z");
    let (start, plain) = split(&archive);
    let header_at = start.next_header().unwrap().start as usize;
    for at in 0..plain.len() {
        for x in [0x01u8, 0x80, 0xFF] {
            let mut bad = plain.clone();
            bad[at] ^= x;
            let forged = archive_with(&archive[32..header_at], &bad);
            let (start, next) = split(&forged);
            let _ = verify_next_header(&start, &next, None, ProgressiveLimits::default());
        }
    }
}

/// The header-bytes budget is charged as the member map charges it (the signature header, the next header, an
/// encoded header's packed stream and its decoded output): at the smallest limit the map accepts, the header
/// verifies; one byte under it, both refuse it. Plain and encoded.
#[test]
fn verify_and_the_member_map_agree_on_the_header_bytes_limit() {
    for name in ["store_method.7z", "store_method_enc_headers.7z"] {
        let archive = fixture(name);
        let (start, next, packed) = parts(&archive);
        let at = |header_bytes: u64| ProgressiveLimits { header_bytes, ..ProgressiveLimits::default() };
        let map_accepts = |header_bytes: u64| {
            let mut options = MapOptions::new("a.7z");
            options.limits = at(header_bytes);
            MemberMap::from_memory_with(&[&archive], options).is_ok_and(|map| map.complete)
        };
        let min = (0..=archive.len() as u64 * 4).find(|&n| map_accepts(n)).unwrap_or_else(|| panic!("{name}"));
        // more than the next header alone, which the cap check before the parse already covered
        let read = 32 + next.len() as u64 + packed.as_ref().map_or(0, |p| p.len() as u64);
        assert!(min >= read && min > next.len() as u64, "{name}: {min}");
        let verified = verify_next_header(&start, &next, packed.as_deref(), at(min));
        assert!(verified.is_ok(), "{name} at {min}: {verified:?}");
        let refused = verify_next_header(&start, &next, packed.as_deref(), at(min - 1));
        assert!(refused.is_err(), "{name} at {}: {refused:?}", min - 1);
    }
}
