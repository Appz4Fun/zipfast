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

//! `MemberMap::from_volume_head`, `derive_uniform_rar`, `derive_uniform_split` and `rar5_last_volume_len`
//! (`docs/uniform-volumes.md`), on the heads of rar 7.30 sets (`tests/fixtures/uniform-volumes`), the committed split
//! 7z and ZIP sets, and, when present, the full local corpora.

use std::path::{Path, PathBuf};
use zipfast::map::{
    DeriveRefusal, LastVolumeFit, MapOptions, MemberMap, SplitKind, UniformRarSet, VolumeEnd, VolumeMap,
    derive_uniform_rar, derive_uniform_split, rar5_last_volume_len, seven_zip_archive_len,
};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(rel)
}

/// A set's volumes: each volume's length and first bytes.
fn heads(name: &str) -> Vec<(u64, Vec<u8>)> {
    let text = std::fs::read_to_string(fixture(&format!("uniform-volumes/{name}.heads"))).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (len, hex) = l.split_once(' ').unwrap();
            let bytes = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            (len.parse().unwrap(), bytes)
        })
        .collect()
}

fn options() -> MapOptions {
    MapOptions::new("set.rar")
}

fn head_map(bytes: &[u8]) -> VolumeMap {
    MemberMap::from_volume(bytes, options()).unwrap()
}

/// Derives every middle volume of `vols` from the first and last heads (and the middle volumes in `read`), and checks
/// each derived map against the volume's own head: same part, same ranges, same length.
fn derive_and_compare(vols: &[(u64, Vec<u8>)], read: &[u32]) -> Result<usize, DeriveRefusal> {
    let (len0, head0) = &vols[0];
    let first = MemberMap::from_volume_head(head0, *len0, options()).unwrap().expect("first head is enough");
    let last = head_map(&vols[vols.len() - 1].1);
    let read_maps: Vec<(u32, VolumeMap)> = read.iter().map(|&i| (i, head_map(&vols[i as usize].1))).collect();
    let read_refs: Vec<(u32, &VolumeMap)> = read_maps.iter().map(|(i, m)| (*i, m)).collect();
    let set =
        UniformRarSet { first: &first, volume_len: *len0, last: &last, count: vols.len() as u32, read: &read_refs };
    let derived = derive_uniform_rar(&set)?;
    assert_eq!(derived.len(), vols.len() - 2 - read.len());
    for d in &derived {
        let (len, head) = &vols[d.volume as usize];
        let truth = head_map(head);
        assert_eq!(d.len, *len, "volume {} length", d.volume);
        assert_eq!(d.map.volume_number, truth.volume_number);
        assert_eq!(d.map.members.len(), 1);
        let (got, want) = (&d.map.members[0], &truth.members[0]);
        assert_eq!(got.raw_name, want.raw_name);
        assert_eq!(got.packed, want.packed, "volume {} data", d.volume);
        assert_eq!(got.packed_size, want.packed_size);
        assert_eq!(got.header, want.header, "volume {} header", d.volume);
        assert_eq!((got.split_before, got.split_after), (want.split_before, want.split_after));
        assert_eq!((got.method, got.encrypted, &got.cipher), (want.method, want.encrypted, &want.cipher));
        assert_eq!(got.unpacked_size, want.unpacked_size);
        assert!(matches!(d.map.end, VolumeEnd::Truncated { offset } if offset == want.packed.end));
        assert!(d.map.lists_every_part(got.packed.start));
    }
    Ok(derived.len())
}

#[test]
fn stored_sets_derive_every_middle_volume_exactly() {
    // stored, a comment in volume 1 only, a recovery record in each, no quick open record, -p, a short last part
    for name in ["stored", "cmt", "rr", "qominus", "pass", "small-last"] {
        let vols = heads(name);
        assert_eq!(derive_and_compare(&vols, &[]), Ok(vols.len() - 2), "{name}");
        assert_eq!(derive_and_compare(&vols, &[1]), Ok(vols.len() - 3), "{name} with volume 1 read");
    }
}

#[test]
fn volume_number_length_changes_at_128() {
    let vols = heads("many");
    assert_eq!(vols.len(), 175);
    assert_eq!(derive_and_compare(&vols, &[]), Ok(173));
    assert_eq!(derive_and_compare(&vols, &[128, 130]), Ok(171));
}

#[test]
fn compressed_member_needs_a_middle_volume_read() {
    let vols = heads("comp");
    assert_eq!(derive_and_compare(&vols, &[]), Err(DeriveRefusal::Unprovable));
    assert_eq!(derive_and_compare(&vols, &[1]), Ok(vols.len() - 3));
}

#[test]
fn first_volume_with_a_longer_quick_open_record() {
    // The first volume's quick open record caches the nfo's header too: its data ends earlier than a middle one's.
    let vols = heads("nfo-first-qoplus");
    assert!(matches!(derive_and_compare(&vols, &[]), Err(DeriveRefusal::PackedSum { expected: 250000, .. })));
    assert_eq!(derive_and_compare(&vols, &[1]), Ok(0));
}

#[test]
fn several_members_are_refused() {
    let vols = heads("multi");
    assert!(matches!(derive_and_compare(&vols, &[]), Err(DeriveRefusal::Shape(_))));
}

#[test]
fn wrong_lengths_and_counts_are_refused() {
    let vols = heads("stored");
    let first = MemberMap::from_volume_head(&vols[0].1, vols[0].0, options()).unwrap().unwrap();
    let last = head_map(&vols[vols.len() - 1].1);
    let count = vols.len() as u32;
    let set = |volume_len, count| UniformRarSet { first: &first, volume_len, last: &last, count, read: &[] };
    assert!(matches!(derive_uniform_rar(&set(vols[0].0, count + 1)), Err(DeriveRefusal::VolumeNumber { .. })));
    // A volume shorter than the first volume's part data.
    assert!(matches!(derive_uniform_rar(&set(first.members[0].packed.end - 1, count)), Err(DeriveRefusal::Shape(_))));
    assert_eq!(derive_uniform_rar(&set(vols[0].0, 2)), Err(DeriveRefusal::TooFewVolumes));
    // The last volume as the first, and a middle one as the last.
    let middle = head_map(&vols[3].1);
    let swapped = UniformRarSet { first: &last, volume_len: vols[0].0, last: &first, count, read: &[] };
    assert!(matches!(derive_uniform_rar(&swapped), Err(DeriveRefusal::Shape(_))));
    let short = UniformRarSet { first: &first, volume_len: vols[0].0, last: &middle, count: 4, read: &[] };
    assert!(matches!(derive_uniform_rar(&short), Err(DeriveRefusal::Shape(_))));
    // A middle volume read that is not where the rule puts it: a set with recovery records.
    let other = heads("rr");
    let foreign = head_map(&other[2].1);
    let read = [(2u32, &foreign)];
    let set = UniformRarSet { first: &first, volume_len: vols[0].0, last: &last, count, read: &read };
    let refused = derive_uniform_rar(&set);
    assert!(
        matches!(refused, Err(DeriveRefusal::PackedSum { .. } | DeriveRefusal::ReadDisagrees { .. })),
        "{refused:?}"
    );
}

#[test]
fn head_only_maps() {
    let vols = heads("stored");
    let (len, head) = &vols[1];
    let map = MemberMap::from_volume_head(head, *len, options()).unwrap().unwrap();
    assert!(map.lists_every_part(head.len() as u64));
    assert_eq!(map.members.len(), 1);
    assert!(map.members[0].split_after && map.members[0].packed.end > head.len() as u64);
    // The last volume's part ends inside it: its end header must be read.
    let (len, head) = &vols[vols.len() - 1];
    assert_eq!(MemberMap::from_volume_head(head, *len, options()).unwrap(), None);
    // Bytes that end inside the headers.
    assert_eq!(MemberMap::from_volume_head(&vols[1].1[..40], vols[1].0, options()).unwrap(), None);
    // A head holding a whole volume.
    let whole = std::fs::read(fixture("rar4-volumes/multi.part1.rar")).unwrap();
    let map = MemberMap::from_volume_head(&whole, whole.len() as u64, options()).unwrap().unwrap();
    assert_eq!(map.end, VolumeEnd::Complete);
    // A whole volume missing its end header.
    let cut = &whole[..whole.len() - 4];
    assert_eq!(MemberMap::from_volume_head(cut, cut.len() as u64, options()).unwrap(), None);
    // The nfo's header comes first: a head that stops before the movie's header lists only the nfo.
    let nfo = heads("nfo-first-qoplus");
    assert_eq!(MemberMap::from_volume_head(&nfo[0].1[..3000], nfo[0].0, options()).unwrap(), None);
    assert!(MemberMap::from_volume_head(&nfo[0].1, nfo[0].0, options()).unwrap().is_some());
    assert!(MemberMap::from_volume_head(b"not an archive", 1 << 20, options()).is_err());
}

#[test]
fn rar4_set_with_its_middle_volume_read() {
    let vols: Vec<(u64, Vec<u8>)> = (1..=3)
        .map(|i| {
            let b = std::fs::read(fixture(&format!("rar4-volumes/multi.part{i}.rar"))).unwrap();
            (b.len() as u64, b)
        })
        .collect();
    assert_eq!(derive_and_compare(&vols, &[]), Err(DeriveRefusal::Unprovable));
    assert_eq!(derive_and_compare(&vols, &[1]), Ok(0));
}

fn split(bytes: &[u8], size: usize) -> Vec<&[u8]> {
    bytes.chunks(size).collect()
}

#[test]
fn seven_zip_split_lengths() {
    let whole = std::fs::read(fixture("7z/store_method.7z")).unwrap();
    assert_eq!(seven_zip_archive_len(&whole), Some(whole.len() as u64));
    let parts = split(&whole, 3000);
    let (count, last) = (parts.len() as u32, parts[parts.len() - 1].len() as u64);
    let kind = SplitKind::SevenZip { first_head: parts[0] };
    let got = derive_uniform_split(kind, 3000, last, count).unwrap();
    assert!(got.confirmed);
    let mut at = 0u64;
    for (range, part) in got.volumes.iter().zip(&parts) {
        assert_eq!(*range, at..at + part.len() as u64);
        at = range.end;
    }
    assert_eq!(at, whole.len() as u64);
    // One volume more, or another length, does not add up to the archive.
    assert!(derive_uniform_split(kind, 3000, last, count + 1).is_err());
    assert!(derive_uniform_split(kind, 2999, last, count).is_err());
    // The committed two-volume split.
    let a = std::fs::read(fixture("7z/multi_volume.7z.001")).unwrap();
    let b = std::fs::read(fixture("7z/multi_volume.7z.002")).unwrap();
    let got = derive_uniform_split(SplitKind::SevenZip { first_head: &a }, a.len() as u64, b.len() as u64, 2).unwrap();
    assert_eq!(got.volumes, vec![0..a.len() as u64, a.len() as u64..(a.len() + b.len()) as u64]);
    // A damaged start header.
    let mut bad = a.clone();
    bad[13] ^= 1;
    assert_eq!(seven_zip_archive_len(&bad), None);
    assert!(derive_uniform_split(SplitKind::SevenZip { first_head: &bad }, a.len() as u64, b.len() as u64, 2).is_err());
}

#[test]
fn zip_and_bare_split_lengths() {
    let z01 = std::fs::read(fixture("zip-split/stored.z01")).unwrap();
    let z02 = std::fs::read(fixture("zip-split/stored.z02")).unwrap();
    let zip = std::fs::read(fixture("zip-split/stored.zip")).unwrap();
    assert_eq!(z01.len(), z02.len());
    let (l, last) = (z01.len() as u64, zip.len() as u64);
    let got = derive_uniform_split(SplitKind::Zip { last_tail: &zip }, l, last, 3).unwrap();
    assert!(got.confirmed);
    assert_eq!(got.volumes, vec![0..l, l..2 * l, 2 * l..2 * l + last]);
    assert!(derive_uniform_split(SplitKind::Zip { last_tail: &zip }, l, last, 4).is_err());
    assert!(derive_uniform_split(SplitKind::Zip { last_tail: &z02 }, l, l, 3).is_err());
    let bare = derive_uniform_split(SplitKind::Bare, 100, 30, 4).unwrap();
    assert!(!bare.confirmed);
    assert_eq!(bare.volumes, vec![0..100, 100..200, 200..300, 300..330]);
    assert!(derive_uniform_split(SplitKind::Bare, 100, 130, 4).is_err());
    assert!(derive_uniform_split(SplitKind::Bare, 100, 0, 4).is_err());
    assert_eq!(derive_uniform_split(SplitKind::Bare, 100, 30, 1), Err(DeriveRefusal::TooFewVolumes));
    assert!(derive_uniform_split(SplitKind::Bare, u64::MAX, 1, 3).is_err());
}

#[test]
fn last_volume_length_fits() {
    // Soak r0002 (RustyGet): rebuilt from a middle sibling 685343, par2 685335.
    let len = rar5_last_volume_len(72, 685343 - 72 - 98, 98);
    assert_eq!(len.framed, 685343);
    assert_eq!(len.bare, 685343 - 98 + 8);
    assert_eq!(len.fit(685335), Some(LastVolumeFit::Framed));
    assert_eq!(len.fit(685343 + 8), Some(LastVolumeFit::Framed));
    assert_eq!(len.fit(685343 + 9), None);
    assert_eq!(len.fit(685343 - 11), None);
    assert_eq!(len.fit(len.bare), Some(LastVolumeFit::Bare));
    assert_eq!(len.fit(len.bare - 2), Some(LastVolumeFit::Bare));
    assert_eq!(len.fit(len.bare - 3), None);
    assert_eq!(len.fit(len.bare + 1), None);
    // The rar 7.30 sets: each last volume's length from its middle sibling, with and without the padding.
    for name in ["stored", "cmt", "pass", "many", "small-last", "rr"] {
        let vols = heads(name);
        let n = vols.len();
        let (mid_len, mid_head) = &vols[n - 2];
        let mid = head_map(mid_head);
        let last = head_map(&vols[n - 1].1);
        let part = &mid.members[0];
        let shift = |i: u64| if i == 0 { 0 } else { zipfast::rar5::frame::vint_len(i) as u64 };
        let data_offset = part.packed.start + shift(n as u64 - 1) - shift(n as u64 - 2);
        let got = rar5_last_volume_len(data_offset, last.members[0].packed_size, mid_len - part.packed.end);
        // A recovery record's size follows the volume's: a short last volume's is shorter, and no length fits.
        let fits = got.fit(vols[n - 1].0);
        assert_eq!(fits.is_some(), name != "rr", "{name}: {got:?} vs {}", vols[n - 1].0);
    }
}

/// The full local corpora (`~/git.xbmc4lyfe/zipfast-test-fixtures`): every set either derives exactly or is
/// refused, never mapped wrong.
#[test]
fn local_corpora_never_derive_wrong() {
    let Some(home) = std::env::var_os("HOME") else { return };
    let root = Path::new(&home).join("git.xbmc4lyfe/zipfast-test-fixtures");
    let mut derived_total = 0;
    for group in ["rar5-tail", "rar5-volume-headers"] {
        let Ok(dirs) = std::fs::read_dir(root.join(group)) else { continue };
        for dir in dirs.flatten() {
            let mut names: Vec<PathBuf> = std::fs::read_dir(dir.path())
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "rar"))
                .collect();
            names.sort();
            if names.len() < 3 {
                continue;
            }
            let vols: Vec<(u64, Vec<u8>)> = names
                .iter()
                .map(|p| {
                    let b = std::fs::read(p).unwrap();
                    (b.len() as u64, b[..b.len().min(4096)].to_vec())
                })
                .collect();
            if !matches!(MemberMap::from_volume_head(&vols[0].1, vols[0].0, options()), Ok(Some(_))) {
                continue;
            }
            for read in [&[][..], &[1][..]] {
                if let Ok(n) = derive_and_compare(&vols, read) {
                    derived_total += n;
                }
            }
        }
    }
    eprintln!("local corpora: {derived_total} middle volumes derived exactly");
}
