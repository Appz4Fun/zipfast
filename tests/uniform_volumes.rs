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

//! `MemberMap::from_volume_head`, `derive_uniform_rar`, `derive_uniform_split`, `derive_split_from_first` and
//! `rar5_last_volume_len`
//! (`docs/uniform-volumes.md`), on the heads of rar 7.30 sets (`tests/fixtures/uniform-volumes`), the committed split
//! 7z and ZIP sets, and, when present, the full local corpora.

use std::path::{Path, PathBuf};
use zipfast::map::{
    DeriveRefusal, FirstVolume, LastVolumeFit, MapOptions, MemberMap, SplitFromFirst, SplitKind, SplitLayout,
    UniformRarSet, VolumeEnd, VolumeMap, derive_split_from_first, derive_uniform_rar, derive_uniform_split,
    rar5_last_volume_len, seven_zip_archive_len,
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

fn from_first(
    first: FirstVolume<'_>,
    sizes: &[Option<u64>],
    first_held_len: Option<u64>,
) -> Result<SplitLayout, DeriveRefusal> {
    derive_split_from_first(&SplitFromFirst { first, count: sizes.len() as u32, sizes, first_held_len })
}

/// The sizes an NZB gives for `parts`, the last one lost (`None`).
fn sizes_without_last(parts: &[&[u8]]) -> Vec<Option<u64>> {
    let mut sizes: Vec<_> = parts.iter().map(|p| Some(p.len() as u64)).collect();
    *sizes.last_mut().unwrap() = None;
    sizes
}

/// A valid 7z start header whose next header lies at `offset` and is `size` bytes long.
fn seven_zip_head(offset: u64, size: u64) -> Vec<u8> {
    let mut head = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 0, 0, 0, 0];
    head.extend_from_slice(&offset.to_le_bytes());
    head.extend_from_slice(&size.to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    let crc = zipfast::crc32::hash(&head[12..32]);
    head[8..12].copy_from_slice(&crc.to_le_bytes());
    head
}

#[test]
fn seven_zip_split_without_its_last_volume() {
    let whole = std::fs::read(fixture("7z/store_method.7z")).unwrap();
    for size in [1000usize, 2048, 3000] {
        let parts = split(&whole, size);
        let count = parts.len() as u32;
        assert!(count >= 3, "{size}: want middle volumes");
        let sizes = sizes_without_last(&parts);
        let got = from_first(FirstVolume::SevenZip { head: parts[0] }, &sizes, Some(size as u64)).unwrap();
        assert!(got.confirmed);
        assert_eq!((got.volume_len, got.count), (size as u64, count));
        assert_eq!(got.last_len, Some(parts[parts.len() - 1].len() as u64));
        assert_eq!(got.total(), Some(whole.len() as u64));
        assert_eq!(got.middles(), 1..count - 1);
        let mut at = 0u64;
        for (i, part) in parts.iter().enumerate() {
            let range = got.volume(i as u32).unwrap();
            assert_eq!(range, at..at + part.len() as u64);
            assert_eq!(&whole[range.start as usize..range.end as usize], *part);
            at = range.end;
        }
        assert_eq!(got.volume(count), None);
        // Every byte is located in the volume that holds it.
        for offset in [0, size as u64 - 1, size as u64, whole.len() as u64 - 1] {
            let (v, within) = got.locate(offset).unwrap();
            assert_eq!(whole[offset as usize], parts[v as usize][within as usize]);
        }
        assert_eq!(got.locate(whole.len() as u64), None);
        // The same layout as the last-volume path, which needs the last volume's length.
        let last = parts[parts.len() - 1].len() as u64;
        let old = derive_uniform_split(SplitKind::SevenZip { first_head: parts[0] }, size as u64, last, count).unwrap();
        assert_eq!(got.to_uniform_split(), Some(old));
        // With the last size known as well, it must agree.
        let mut all = sizes.clone();
        *all.last_mut().unwrap() = Some(last);
        assert_eq!(from_first(FirstVolume::SevenZip { head: parts[0] }, &all, None), Ok(got));
        if last > 1 {
            *all.last_mut().unwrap() = Some(last - 1);
            assert!(matches!(
                from_first(FirstVolume::SevenZip { head: parts[0] }, &all, None),
                Err(DeriveRefusal::SplitMismatch(_))
            ));
        }
        // Only the start header is needed: a 32-byte head is enough.
        assert_eq!(from_first(FirstVolume::SevenZip { head: &parts[0][..32] }, &sizes, None), Ok(got));
    }
    // The committed two-volume split, its second volume lost.
    let a = std::fs::read(fixture("7z/multi_volume.7z.001")).unwrap();
    let b = std::fs::read(fixture("7z/multi_volume.7z.002")).unwrap();
    let got = from_first(FirstVolume::SevenZip { head: &a }, &[Some(a.len() as u64), None], None).unwrap();
    assert_eq!(got.last_len, Some(b.len() as u64));
    assert_eq!(got.middles(), 1..1);
}

#[test]
fn bare_split_without_its_last_volume() {
    let sizes = [Some(100), Some(100), Some(100), None];
    let got = from_first(FirstVolume::Bare, &sizes, Some(100)).unwrap();
    assert!(!got.confirmed);
    assert_eq!(got.last_len, None);
    assert_eq!(got.last_start(), 300);
    assert_eq!(got.total(), None);
    assert_eq!((got.volume(1), got.volume(2), got.volume(3)), (Some(100..200), Some(200..300), None));
    assert_eq!(got.locate(250), Some((2, 50)));
    assert_eq!(got.locate(300), None);
    assert_eq!(got.to_uniform_split(), None);
    // The last size known: the same as the last-volume path.
    let got = from_first(FirstVolume::Bare, &[Some(100), Some(100), Some(100), Some(30)], None).unwrap();
    assert_eq!(got.to_uniform_split(), Some(derive_uniform_split(SplitKind::Bare, 100, 30, 4).unwrap()));
    assert_eq!(got.locate(329), Some((3, 29)));
    assert_eq!(got.locate(330), None);
    // A split ZIP's first volume says nothing about the whole: bare, and the same layout as the end record's.
    let z01 = std::fs::read(fixture("zip-split/stored.z01")).unwrap();
    let zip = std::fs::read(fixture("zip-split/stored.zip")).unwrap();
    let (l, last) = (z01.len() as u64, zip.len() as u64);
    let got = from_first(FirstVolume::Bare, &[Some(l), Some(l), Some(last)], Some(l)).unwrap();
    let old = derive_uniform_split(SplitKind::Zip { last_tail: &zip }, l, last, 3).unwrap();
    assert_eq!(got.to_uniform_split().unwrap().volumes, old.volumes);
}

#[test]
fn split_layout_unknown_when_not_provable() {
    let unknown = |r: Result<SplitLayout, DeriveRefusal>| matches!(r, Err(DeriveRefusal::SplitUnknown(_)));
    // The first volume's size, or a middle one's, not known.
    assert!(unknown(from_first(FirstVolume::Bare, &[None, Some(100), Some(30)], None)));
    assert!(unknown(from_first(FirstVolume::Bare, &[Some(100), None, Some(100), Some(30)], None)));
    assert!(unknown(from_first(FirstVolume::Bare, &[Some(100), Some(100), None, None], None)));
    // A 7z head shorter than its start header.
    let whole = std::fs::read(fixture("7z/store_method.7z")).unwrap();
    let parts = split(&whole, 3000);
    let sizes = sizes_without_last(&parts);
    assert!(unknown(from_first(FirstVolume::SevenZip { head: &parts[0][..31] }, &sizes, None)));
    assert!(unknown(from_first(FirstVolume::SevenZip { head: &[] }, &sizes, None)));
    let err = from_first(FirstVolume::SevenZip { head: &[] }, &sizes, None).unwrap_err();
    assert!(err.to_string().contains("not provable"));
}

#[test]
fn split_layout_inconsistent_inputs_are_refused() {
    let mismatch = |r: Result<SplitLayout, DeriveRefusal>| matches!(r, Err(DeriveRefusal::SplitMismatch(_)));
    let whole = std::fs::read(fixture("7z/store_method.7z")).unwrap();
    let parts = split(&whole, 3000);
    let sizes = sizes_without_last(&parts);
    fn seven(head: &[u8]) -> FirstVolume<'_> {
        FirstVolume::SevenZip { head }
    }
    // Too few volumes.
    for sizes in [&[][..], &[Some(100)][..]] {
        assert_eq!(from_first(FirstVolume::Bare, sizes, None), Err(DeriveRefusal::TooFewVolumes));
    }
    // A count other than the sizes given (and a huge one: nothing is allocated for it).
    for count in [3, 5, u32::MAX] {
        let set = SplitFromFirst { first: FirstVolume::Bare, count, sizes: &[Some(100); 4], first_held_len: None };
        assert!(mismatch(derive_split_from_first(&set)));
    }
    // Zero sizes, a longer last, non-uniform middles.
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(0), Some(0), None], None)));
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(100), Some(100), Some(0)], None)));
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(100), Some(100), Some(101)], None)));
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(100), Some(99), Some(100), None], None)));
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(100), Some(101), None], None)));
    // The first volume held is shorter or longer than its size.
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(100), Some(100), None], Some(99))));
    assert!(mismatch(from_first(seven(parts[0]), &sizes, Some(2999))));
    let mut short = sizes.clone();
    short[0] = Some(2999);
    assert!(mismatch(from_first(seven(parts[0]), &short, None)));
    // Overflow.
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(u64::MAX), Some(u64::MAX), None], None)));
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(u64::MAX / 2 + 1), Some(u64::MAX / 2 + 1), Some(1)], None)));
    let big = u64::MAX / 2;
    assert!(mismatch(from_first(FirstVolume::Bare, &[Some(big), Some(big), Some(big)], None)));
    let huge = from_first(FirstVolume::Bare, &[Some(big), Some(big), Some(1)], None).unwrap();
    // Indexes and offsets past the end of a layout this large answer None rather than overflow.
    assert_eq!(huge.volume(3), None);
    assert_eq!(huge.volume(u32::MAX), None);
    assert_eq!(huge.locate(u64::MAX), None);
    // A layout the caller changed afterwards (the fields are public) must not panic either.
    let mut changed = huge;
    changed.count = 0;
    changed.volume_len = 0;
    assert_eq!(changed.volume(0), None);
    assert_eq!(changed.locate(5), None);
    assert_eq!(changed.last_start(), 0);
    assert!(changed.middles().is_empty());
    // A damaged 7z start header.
    let mut bad = parts[0].to_vec();
    bad[13] ^= 1;
    assert!(mismatch(from_first(seven(&bad), &sizes, None)));
    // A count that does not fit the archive length: one volume more leaves the last empty, one fewer too long.
    let mut more = sizes.clone();
    *more.last_mut().unwrap() = Some(3000);
    more.push(None);
    assert!(mismatch(from_first(seven(parts[0]), &more, None)));
    let mut fewer = sizes.clone();
    fewer.pop();
    *fewer.last_mut().unwrap() = None;
    assert!(mismatch(from_first(seven(parts[0]), &fewer, None)));
    // Hostile start headers: an archive length that overflows, or far past what the count allows.
    for (offset, size) in [(u64::MAX, 1), (u64::MAX - 40, 0), (1 << 40, 0), (0, 0)] {
        let head = seven_zip_head(offset, size);
        assert!(mismatch(from_first(seven(&head), &[Some(100), Some(100), None], None)), "{offset} {size}");
    }
    // A crafted header whose length fits: 32 + 168 = 200 bytes over volumes of 100, 80 and 20.
    let head = seven_zip_head(160, 8);
    let got = from_first(seven(&head), &[Some(80), Some(80), None], None).unwrap();
    assert_eq!(got.last_len, Some(40));
    assert!(mismatch(from_first(seven(&head), &[Some(80), Some(80), Some(41)], None)));
}

#[test]
fn split_layout_on_a_large_set_allocates_nothing_per_volume() {
    // Many volumes of the largest length that does not overflow: each answer is arithmetic, no list is built.
    let count = 200_000u32;
    let len = u64::MAX / u64::from(count);
    let mut sizes = vec![Some(len); count as usize];
    *sizes.last_mut().unwrap() = None;
    let got = from_first(FirstVolume::Bare, &sizes, None).unwrap();
    assert_eq!(got.volume(count - 2), Some(u64::from(count - 2) * len..u64::from(count - 1) * len));
    assert_eq!(got.locate(u64::from(count - 2) * len + 5), Some((count - 2, 5)));
    assert_eq!(got.locate(u64::MAX), None);
    *sizes.last_mut().unwrap() = Some(len);
    let got = from_first(FirstVolume::Bare, &sizes, None).unwrap();
    assert_eq!(got.total(), Some(u64::from(count) * len));
    assert_eq!(got.locate(u64::from(count) * len - 1), Some((count - 1, len - 1)));
}
