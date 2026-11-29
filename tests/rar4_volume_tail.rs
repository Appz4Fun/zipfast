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

//! RAR 1.5-4.x volume tails rebuilt byte for byte, and RAR 4.x sets read up to a lost end, on volumes made by
//! RARLAB rar 6.24 (`tests/fixtures/rar4-tail`) and WinRAR (`rar4-volumes`, `rar4-archiver`).

use std::path::Path;
use zipfast::Error;
use zipfast::map::{ExtractFromError, MapEnd, MapOptions, MemberMap, extract_member_from, extract_member_from_with};
use zipfast::rar5::{Rar4TailOptions, RebuiltTail, TailDoubt, rebuild_rar4_volume_tail};

fn read(dir: &str, name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn set(dir: &str, names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|n| read(dir, n)).collect()
}

fn refs(volumes: &[Vec<u8>]) -> Vec<&[u8]> {
    volumes.iter().map(Vec::as_slice).collect()
}

const STORED: [&str; 4] = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
const AES: [&str; 4] = ["aes.part1.rar", "aes.part2.rar", "aes.part3.rar", "aes.part4.rar"];
const LZ: [&str; 2] = ["lz.part1.rar", "lz.part2.rar"];

/// The volume's bytes up to the end of its last file header, with every file's packed data zeroed (only headers
/// are read), from the map of the volume.
fn headers_only(volume: &[u8], name: &str) -> (Vec<u8>, u64) {
    let map =
        zipfast::map::MemberMap::from_volume(volume, zipfast::map::MapOptions::new(name).password(Some("testpw")))
            .expect("volume map");
    let last = map.members.last().expect("a file header");
    let mut head = volume[..last.header.end as usize].to_vec();
    for member in &map.members {
        let end = (member.packed.end as usize).min(head.len());
        head[member.packed.start as usize..end].fill(0);
    }
    (head, last.packed.end)
}

fn rebuild(head: &[u8], volume: &[u8], options: Rar4TailOptions<'_>) -> zipfast::Result<RebuiltTail> {
    rebuild_rar4_volume_tail(head, volume.len() as u64, options, &mut |offset| {
        Some(crc32fast::hash(&volume[..offset as usize]))
    })
}

fn whole(tail: &RebuiltTail) -> Vec<u8> {
    let mut bytes = tail.bytes.clone();
    bytes.resize(bytes.len() + tail.padding as usize, 0);
    bytes
}

#[test]
fn every_volume_of_the_rar_and_winrar_sets_rebuilds_byte_for_byte() {
    let sets: [(&str, Vec<&str>); 6] = [
        ("rar4-tail", STORED.to_vec()),
        ("rar4-tail", AES.to_vec()),
        ("rar4-tail", LZ.to_vec()),
        ("rar4-volumes", vec!["multi.part1.rar", "multi.part2.rar", "multi.part3.rar"]),
        ("rar4-archiver", vec!["mac-oldvol.rar", "mac-oldvol.r00", "mac-oldvol.r01", "mac-oldvol.r02"]),
        ("rar4-archiver", vec!["win-encvol.rar", "win-encvol.r00", "win-encvol.r01", "win-encvol.r02"]),
    ];
    let mut rebuilt = 0;
    for (dir, names) in sets {
        let volumes = set(dir, &names);
        for (i, volume) in volumes.iter().enumerate() {
            let (head, data_end) = headers_only(volume, names[i]);
            let more = i + 1 < volumes.len();
            let sibling = &volumes[(i + 1) % volumes.len()];
            let options =
                Rar4TailOptions { more_volumes: Some(more), volume_number: Some(i as u32), sibling: Some(sibling) };
            let tail = rebuild(&head, volume, options).unwrap();
            assert!(tail.exact, "{} {:?}", names[i], tail.doubt);
            assert_eq!(tail.offset, data_end, "{}", names[i]);
            assert_eq!(whole(&tail), &volume[data_end as usize..], "{}", names[i]);

            // From the whole volume: what follows the data is compared, and agrees.
            let again = rebuild(volume, volume, options).unwrap();
            assert_eq!(again, tail, "{}", names[i]);

            // Without the sibling the layout rar 3.0+ writes is assumed, and holds for all of them.
            let assumed = rebuild(&head, volume, Rar4TailOptions { sibling: None, ..options }).unwrap();
            assert_eq!(assumed.bytes, tail.bytes, "{}", names[i]);
            assert_eq!(assumed.doubt, Some(TailDoubt::EndLayoutAssumed));

            // Without "more volumes", a last file that continues says so; one that ends leaves a doubt.
            let inferred = rebuild(&head, volume, Rar4TailOptions { more_volumes: None, ..options }).unwrap();
            assert_eq!(inferred.bytes, tail.bytes, "{}", names[i]);
            if !inferred.exact {
                assert_eq!(inferred.doubt, Some(TailDoubt::MoreVolumesInferred), "{}", names[i]);
            }
            rebuilt += 1;
        }
    }
    assert_eq!(rebuilt, 21);
}

#[test]
fn doubts_and_refusals() {
    let volumes = set("rar4-tail", &STORED);
    let (head, data_end) = headers_only(&volumes[3], STORED[3]);
    let options = Rar4TailOptions { more_volumes: Some(false), volume_number: Some(3), sibling: Some(&volumes[0]) };

    // a volume longer than its end block: a doubt, the zeros counted
    let longer = rebuild_rar4_volume_tail(&head, volumes[3].len() as u64 + 5, options, &mut |o| {
        Some(crc32fast::hash(&volumes[3][..o as usize]))
    })
    .unwrap();
    assert_eq!((longer.padding, longer.doubt), (5, Some(TailDoubt::UnexpectedPadding)));
    // shorter: refused
    let short = rebuild_rar4_volume_tail(&head, data_end + 19, options, &mut |_| Some(0));
    assert!(matches!(short, Err(Error::Corrupt(_))), "{short:?}");

    // "more volumes" against the last file
    let more = rebuild(&head, &volumes[3], Rar4TailOptions { more_volumes: Some(true), ..options }).unwrap();
    assert_eq!(more.doubt, Some(TailDoubt::LastFileEnds));
    let (middle, _) = headers_only(&volumes[1], STORED[1]);
    let none = Rar4TailOptions { more_volumes: Some(false), volume_number: Some(1), sibling: None };
    let contradicted = rebuild(&middle, &volumes[1], none).unwrap();
    assert_eq!(contradicted.doubt, Some(TailDoubt::MoreVolumesContradicted));

    // supplied bytes past the data that differ
    let mut wrong = volumes[3].clone();
    let at = wrong.len() - 3;
    wrong[at] ^= 1;
    let differs = rebuild(&wrong, &volumes[3], options).unwrap();
    assert_eq!(differs.doubt, Some(TailDoubt::DiffersFromSupplied));

    // the data CRC and the volume number are needed
    let no_crc = rebuild_rar4_volume_tail(&head, volumes[3].len() as u64, options, &mut |_| None);
    assert!(matches!(no_crc, Err(Error::Unsupported(_))), "{no_crc:?}");
    let no_number = rebuild(&head, &volumes[3], Rar4TailOptions { volume_number: None, ..options });
    assert!(matches!(no_number, Err(Error::Unsupported(_))), "{no_number:?}");
    // a first volume's number is its main header's
    let (first, _) = headers_only(&volumes[0], STORED[0]);
    let first_options = Rar4TailOptions { more_volumes: Some(true), volume_number: None, sibling: Some(&volumes[1]) };
    assert!(rebuild(&first, &volumes[0], first_options).unwrap().exact);

    // a sibling without an end block, a recovery record, encrypted headers, not RAR 4.x, too short
    let cut = &volumes[0][..volumes[0].len() - 1];
    let bad_sibling = rebuild(&head, &volumes[3], Rar4TailOptions { sibling: Some(cut), ..options });
    assert!(matches!(bad_sibling, Err(Error::Corrupt(_))), "{bad_sibling:?}");
    for name in ["rr.part1.rar", "rr.part4.rar", "hp.part1.rar"] {
        let volume = read("rar4-tail", name);
        let refused = rebuild(&volume, &volume, Rar4TailOptions { volume_number: Some(0), ..Default::default() });
        assert!(matches!(refused, Err(Error::Unsupported(_))), "{name}: {refused:?}");
    }
    let rar5 = read("rar5-compat", "rar5-psw.rar");
    assert!(matches!(rebuild(&rar5, &rar5, Default::default()), Err(Error::NotAnArchive)));
    assert!(matches!(rebuild(&head[..40], &volumes[3], options), Err(Error::Truncated)));
}

#[test]
fn a_set_read_up_to_a_lost_last_volume_and_up_to_a_lost_end_block() {
    for (names, password) in [(STORED, None), (AES, Some("testpw"))] {
        let volumes = set("rar4-tail", &names);
        let full = MemberMap::from_memory(&refs(&volumes), names[0], password).unwrap();
        assert_eq!(full.end, MapEnd::Complete);
        let mut gold = Vec::new();
        extract_member_from(&refs(&volumes), &full, 0, 0, password, &mut gold).unwrap();
        assert_eq!(gold.len(), 32_000);
        assert_eq!(full.members[0].checks.and_then(|c| c.crc32), Some(crc32fast::hash(&gold)));

        // The last volume lost: the map lists what the first three hold, and the member reads up to there.
        let three = refs(&volumes[..3]);
        let map = MemberMap::from_memory(&three, names[0], password).unwrap();
        assert_eq!(map.end, MapEnd::MissingVolume { volume: 3 });
        assert_eq!(map.members.len(), 1);
        let mut out = Vec::new();
        let error = extract_member_from(&three, &map, 0, 0, password, &mut out).unwrap_err();
        let listed: u64 = map.members[0].pieces.iter().map(|p| p.packed.end - p.packed.start).sum();
        assert!(matches!(error, ExtractFromError::IncompleteMember { out } if out == listed), "{error:?}");
        assert!(out.is_empty(), "refused before any read");
        // stored: every listed byte; AES: every whole block
        let readable = if password.is_some() { listed & !15 } else { listed } as usize;
        // With `read_listed`, the read runs to the end of what the map lists, every part check passing.
        let options = MapOptions::new(names[0]).password(password);
        let options = MapOptions { read_listed: true, ..options };
        let error = extract_member_from_with(&three, &map, 0, 0, options.clone(), &mut out).unwrap_err();
        assert!(matches!(error, ExtractFromError::IncompleteMember { out } if out == readable as u64), "{error:?}");
        assert_eq!(out, &gold[..readable]);
        // ... from an offset too
        let mut tail = Vec::new();
        let error = extract_member_from_with(&three, &map, 0, 25_001, options, &mut tail).unwrap_err();
        assert!(matches!(error, ExtractFromError::IncompleteMember { out } if out == readable as u64), "{error:?}");
        assert_eq!(tail, &gold[25_001..readable]);
        // With the set's full map (a copy mapped earlier), the read says which volume it lacks.
        let mut out = Vec::new();
        let error = extract_member_from(&three, &full, 0, 0, password, &mut out).unwrap_err();
        assert!(
            matches!(error, ExtractFromError::MissingVolume { out, volume: 3 } if out == readable as u64),
            "{error:?}"
        );
        assert_eq!(out, &gold[..readable]);

        // The last volume's end block lost: both members map complete and read whole.
        let mut cut = volumes.clone();
        let last = cut[3].len() - 20;
        cut[3].truncate(last);
        let map = MemberMap::from_memory(&refs(&cut), names[0], password).unwrap();
        assert!(matches!(map.end, MapEnd::Truncated { volume: 3, .. }), "{:?}", map.end);
        assert!(map.members.iter().all(|m| m.complete));
        for (i, member) in full.members.iter().enumerate() {
            let mut out = Vec::new();
            extract_member_from(&refs(&cut), &map, i, 0, password, &mut out).unwrap();
            assert_eq!(member.checks.and_then(|c| c.crc32), Some(crc32fast::hash(&out)));
        }

        // ... and its end block rebuilds from what is left: the volume is rar's again.
        let options = Rar4TailOptions { more_volumes: Some(false), volume_number: Some(3), sibling: Some(&volumes[0]) };
        let tail = rebuild_rar4_volume_tail(&cut[3], volumes[3].len() as u64, options, &mut |o| {
            Some(crc32fast::hash(&cut[3][..o as usize]))
        })
        .unwrap();
        assert!(tail.exact);
        cut[3].extend_from_slice(&whole(&tail));
        assert_eq!(cut[3], volumes[3]);
    }
}
