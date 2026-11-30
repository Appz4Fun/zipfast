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

//! `map::ContainerRebuilder` with `RebuildOptions::siblings`: every volume of RAR 4.x, ZIP and 7z sets rebuilt as a
//! dead volume, from the held output and only the header bytes of the other volumes (their data left out), and
//! compared byte for byte with the real volume. Rebuilt bytes must be exact; what is not certain must say so.

use std::ops::Range;
use std::path::{Path, PathBuf};
use zipfast::crypto::{decrypt_cbc, derive_7z_key, derive_rar4_key_iv};
use zipfast::map::{
    ByteState, CipherParams, ContainerRebuilder, HeaderDoubt, HeaderGap, HeaderSource, HeldMembers, KnownBytes,
    MapChecks, MemberMap, Missing, RebuildOptions, Rebuilt, RebuiltRange, SiblingDoubt, SiblingHeaders,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn read_set(dir: &str, names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|n| std::fs::read(fixture(dir).join(n)).unwrap()).collect()
}

fn refs(volumes: &[Vec<u8>]) -> Vec<&[u8]> {
    volumes.iter().map(Vec::as_slice).collect()
}

/// What a rebuild reported, by bytes.
#[derive(Debug, Default)]
struct Tally {
    rebuilt: u64,
    doubtful: u64,
    doubtful_right: u64,
    missing: Vec<(Range<u64>, Missing)>,
}

/// Checks every rebuilt byte against the real volume and tallies the rest.
fn tally(got: &RebuiltRange, volume: &[u8]) -> Tally {
    let mut t = Tally::default();
    let mut at = got.range.start;
    for r in &got.regions {
        assert_eq!(r.range.start, at, "regions back to back");
        at = r.range.end;
        let bytes = &got.bytes[(r.range.start - got.range.start) as usize..(r.range.end - got.range.start) as usize];
        let real = &volume[r.range.start as usize..r.range.end as usize];
        match &r.state {
            ByteState::Rebuilt(how) => {
                assert_eq!(bytes, real, "volume {} bytes {:?} ({how:?}) rebuilt wrong", got.volume, r.range);
                t.rebuilt += r.range.end - r.range.start;
            }
            ByteState::Missing(Missing::Header(HeaderGap::Doubtful(_))) => {
                t.doubtful += r.range.end - r.range.start;
                t.doubtful_right += bytes.iter().zip(real).filter(|(a, b)| a == b).count() as u64;
            }
            ByteState::Missing(m) => t.missing.push((r.range.clone(), m.clone())),
            ByteState::Unneeded { .. } => {}
            other => panic!("unexpected state {other:?}"),
        }
    }
    assert_eq!(at, got.range.end);
    t
}

/// The bytes of volume `v` around its member data: what a dead volume's siblings give (their data left out).
fn header_parts<'a>(map: &MemberMap, vols: &'a [Vec<u8>], v: u32) -> Vec<KnownBytes<'a>> {
    let mut data: Vec<Range<u64>> =
        map.members.iter().flat_map(|m| m.pieces.iter()).filter(|p| p.volume == v).map(|p| p.packed.clone()).collect();
    data.sort_by_key(|r| r.start);
    let vol = &vols[v as usize];
    let mut out = Vec::new();
    let mut at = 0u64;
    for d in data.iter().chain(std::iter::once(&(vol.len() as u64..vol.len() as u64))) {
        if d.start > at {
            out.push(KnownBytes { volume: v, offset: at, bytes: &vol[at as usize..d.start as usize] });
        }
        at = at.max(d.end);
    }
    out
}

/// Every other volume's header parts.
fn siblings<'a>(map: &MemberMap, vols: &'a [Vec<u8>], v: u32) -> Vec<KnownBytes<'a>> {
    (0..vols.len() as u32).filter(|&j| j != v).flat_map(|j| header_parts(map, vols, j)).collect()
}

/// Each member's output: its stored packed bytes, decrypted with `key_iv` when given.
fn outputs(
    map: &MemberMap,
    vols: &[Vec<u8>],
    key_iv: impl Fn(&CipherParams) -> Option<([u8; 16], [u8; 16])>,
) -> Vec<Vec<u8>> {
    map.members
        .iter()
        .map(|m| {
            let mut stream = Vec::new();
            for p in &m.pieces {
                stream.extend_from_slice(&vols[p.volume as usize][p.packed.start as usize..p.packed.end as usize]);
            }
            match m.cipher.as_ref().and_then(&key_iv) {
                Some((key, iv)) => {
                    let mut plain = decrypt_cbc(&key, &iv, &stream).unwrap();
                    plain.truncate(m.unpacked_size.unwrap() as usize);
                    plain
                }
                None => stream,
            }
        })
        .collect()
}

fn held_of(outputs: &[Vec<u8>]) -> HeldMembers<'_> {
    outputs.iter().enumerate().fold(HeldMembers::new(), |h, (i, o)| h.with(i, o, None))
}

fn rebuild(
    map: &MemberMap,
    password: Option<&str>,
    outputs: &[Vec<u8>],
    vol: &[u8],
    v: u32,
    sib: SiblingHeaders<'_>,
) -> RebuiltRange {
    let mut rb = ContainerRebuilder::new(map, password);
    let mut held = held_of(outputs);
    let mut options = RebuildOptions { siblings: Some(sib), ..RebuildOptions::default() };
    rb.rebuild(v, 0..vol.len() as u64, &mut held, &mut options).unwrap()
}

fn sib_of<'a>(held: Vec<KnownBytes<'a>>, len: usize) -> SiblingHeaders<'a> {
    SiblingHeaders { volume_len: Some(len as u64), held, ..SiblingHeaders::default() }
}

fn header_missing(t: &Tally) -> Vec<(Range<u64>, HeaderGap)> {
    t.missing
        .iter()
        .filter_map(|(r, m)| match m {
            Missing::Header(g) => Some((r.clone(), g.clone())),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// RAR 4.x

fn rar4_key(password: &str) -> impl Fn(&CipherParams) -> Option<([u8; 16], [u8; 16])> + '_ {
    move |c| match c {
        CipherParams::Rar4 { salt } => Some(derive_rar4_key_iv(password, salt)),
        _ => None,
    }
}

/// Rebuilds every volume of a RAR 4.x set from its siblings' header parts and checks it. Returns each volume's tally.
fn rar4_set(dir: &str, names: &[&str], password: Option<&str>, clear_checks: bool) -> Vec<Tally> {
    let vols = read_set(dir, names);
    let mut map = MemberMap::from_memory(&refs(&vols), names[0], password).unwrap();
    assert!(map.complete);
    let outs = outputs(&map, &vols, rar4_key(password.unwrap_or("")));
    if clear_checks {
        // as a map derived without the volume's own header knows it: no part checks
        for m in &mut map.members {
            for p in &mut m.pieces {
                if !p.final_part {
                    p.checks = MapChecks::default();
                }
            }
        }
    }
    (0..vols.len() as u32)
        .map(|v| {
            let vol = &vols[v as usize];
            let got = rebuild(&map, password, &outs, vol, v, sib_of(siblings(&map, &vols, v), vol.len()));
            tally(&got, vol)
        })
        .collect()
}

#[test]
fn rar4_stored_set_rebuilds_every_volume_from_its_siblings() {
    let names = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
    for clear in [false, true] {
        let t = rar4_set("rar4-tail", &names, None, clear);
        for (v, t) in t.iter().enumerate().take(3) {
            assert!(t.missing.is_empty() && t.doubtful == 0, "volume {v} (clear {clear}): {t:?}");
        }
        // the last volume holds info.nfo whole: no sibling has its header (59 bytes), and the end block's data CRC
        // covers it
        let last = header_missing(&t[3]);
        assert_eq!(last.len(), 3, "{last:?}");
        assert_eq!(last[0], (1660..1719, HeaderGap::NotCovered));
        assert_eq!(last[1], (3819..3821, HeaderGap::NeedsData));
        assert_eq!(last[2], (3826..3830, HeaderGap::NeedsData));
        assert_eq!(t[3].rebuilt, 3839 - 59 - 6);
    }
}

#[test]
fn rar4_old_style_names_rebuild_byte_for_byte() {
    let names = ["mac-oldvol.rar", "mac-oldvol.r00", "mac-oldvol.r01", "mac-oldvol.r02"];
    for clear in [false, true] {
        for (v, t) in rar4_set("rar4-archiver", &names, None, clear).iter().enumerate() {
            assert!(t.missing.is_empty() && t.doubtful == 0, "volume {v}: {t:?}");
        }
    }
}

#[test]
fn rar4_aes_sets_rebuild_their_headers_and_part_crcs_from_ciphertext() {
    let names = ["win-encvol.rar", "win-encvol.r00", "win-encvol.r01", "win-encvol.r02"];
    for clear in [false, true] {
        for (v, t) in rar4_set("rar4-archiver", &names, Some("testpw123"), clear).iter().enumerate() {
            assert!(t.missing.is_empty() && t.doubtful == 0, "volume {v}: {t:?}");
        }
    }
    let names = ["aes.part1.rar", "aes.part2.rar", "aes.part3.rar", "aes.part4.rar"];
    let t = rar4_set("rar4-tail", &names, Some("testpw"), true);
    for (v, t) in t.iter().enumerate().take(3) {
        assert!(t.missing.is_empty() && t.doubtful == 0, "volume {v}: {t:?}");
    }
    // info.nfo: its header has no sibling, its final block has 12 random padding bytes, and the end block's CRC
    // covers both
    let gaps: Vec<&Missing> = t[3].missing.iter().map(|(_, m)| m).collect();
    assert!(gaps.iter().any(|m| matches!(m, Missing::FinalPadding { pad: 12, .. })), "{gaps:?}");
    assert!(gaps.contains(&&Missing::Header(HeaderGap::NotCovered)));
    assert!(gaps.contains(&&Missing::Header(HeaderGap::NeedsData)));
}

#[test]
fn rar4_compressed_member_headers_rebuild_but_its_crcs_need_its_data() {
    let names = ["multi.part1.rar", "multi.part2.rar", "multi.part3.rar"];
    let t = rar4_set("rar4-volumes", &names, None, false);
    // file2.txt is compressed: its data is missing; its headers are rebuilt with the part CRCs the map read. The end
    // blocks' data CRCs need the compressed bytes. file1.txt and file3.txt lie whole in one volume each.
    for (v, t) in t.iter().enumerate() {
        let gaps = header_missing(t);
        assert!(gaps.iter().all(|(_, g)| matches!(g, HeaderGap::NeedsData | HeaderGap::NotCovered)), "{v}: {gaps:?}");
        assert_eq!(gaps.iter().filter(|(_, g)| *g == HeaderGap::NeedsData).count(), 2, "{v}: {gaps:?}");
        assert!(t.missing.iter().any(|(_, m)| matches!(m, Missing::Compressed(_))));
    }
    assert_eq!(header_missing(&t[0])[0], (20..66, HeaderGap::NotCovered));
    assert_eq!(header_missing(&t[1]).len(), 2);
    // without the part checks, the compressed part's header CRC needs its data too
    let t = rar4_set("rar4-volumes", &names, None, true);
    assert_eq!(header_missing(&t[1]).iter().filter(|(_, g)| *g == HeaderGap::NeedsData).count(), 4);
}

#[test]
fn rar4_first_volume_from_a_later_sibling_needs_rar3_evidence() {
    let names = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
    let vols = read_set("rar4-tail", &names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], None).unwrap();
    let outs = outputs(&map, &vols, |_| None);
    // only volume 1's head: no end block shows the set is RAR 3.0 or later, so the first volume flag is a guess
    let head = &vols[1][..80];
    let got =
        rebuild(&map, None, &outs, &vols[0], 0, sib_of(vec![KnownBytes { volume: 1, offset: 0, bytes: head }], 10240));
    let t = tally(&got, &vols[0]);
    // the main header, and the end block but for its data CRC, which covers the doubted main header
    assert_eq!(t.doubtful, 20 + 14);
    assert_eq!(t.doubtful_right, 20 + 14, "the guess is right for rar's sets");
    let main = got.regions.iter().find(|r| r.range.start == 0).unwrap();
    assert_eq!(
        main.state,
        ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(SiblingDoubt::FirstVolumeFlag))))
    );
    // its end block's layout is assumed without a sibling's
    let end = got.regions.iter().find(|r| r.range.contains(&10223)).unwrap();
    assert_eq!(
        end.state,
        ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(SiblingDoubt::Layout))))
    );
    // with volume 1's end block too, all of it is certain
    let tail = &vols[1][10220..];
    let held =
        vec![KnownBytes { volume: 1, offset: 0, bytes: head }, KnownBytes { volume: 1, offset: 10220, bytes: tail }];
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(held, 10240));
    assert!(got.complete(), "{:?}", got.missing().collect::<Vec<_>>());
    // a wrong volume length doubts the end block
    let held =
        vec![KnownBytes { volume: 1, offset: 0, bytes: head }, KnownBytes { volume: 1, offset: 10220, bytes: tail }];
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(held, 10241));
    let end = got.regions.iter().find(|r| r.range.contains(&10223)).unwrap();
    assert_eq!(
        end.state,
        ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(SiblingDoubt::VolumeLength))))
    );
}

#[test]
fn rar4_without_siblings_reports_no_source_and_encrypted_headers_stay_encrypted() {
    let names = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
    let vols = read_set("rar4-tail", &names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], None).unwrap();
    let outs = outputs(&map, &vols, |_| None);
    let mut rb = ContainerRebuilder::new(&map, None);
    let got = rb.rebuild(1, 0..10240, &mut held_of(&outs), &mut RebuildOptions::default()).unwrap();
    assert!(got.missing().all(|r| r.state == ByteState::Missing(Missing::Header(HeaderGap::NoSource))));
    assert_eq!(got.rebuilt_len(), 10140);

    let hp = std::fs::read(fixture("rar4-tail/hp.part1.rar")).unwrap();
    let map = MemberMap::from_memory(&[&hp], "hp.part1.rar", Some("testpw")).unwrap();
    let mut rb = ContainerRebuilder::new(&map, Some("testpw"));
    let held = vec![KnownBytes { volume: 1, offset: 0, bytes: &hp[..200] }];
    let mut options = RebuildOptions { siblings: Some(sib_of(held, hp.len())), ..RebuildOptions::default() };
    let got = rb.rebuild(0, 0..hp.len() as u64, &mut HeldMembers::new(), &mut options).unwrap();
    assert!(
        got.missing()
            .filter(|r| r.member.is_none())
            .all(|r| r.state == ByteState::Missing(Missing::Header(HeaderGap::Encrypted)))
    );
}

/// Seals a RAR 4.x block's header CRC after a change.
fn reseal(block: &mut [u8]) {
    let crc = crc32fast::hash(&block[2..]) as u16;
    block[..2].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn rar4_hostile_siblings_never_rebuild_wrong_bytes() {
    let names = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
    let vols = read_set("rar4-tail", &names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], None).unwrap();
    let outs = outputs(&map, &vols, |_| None);
    let target = 1u32;
    let vol = &vols[target as usize];
    // every single-byte change of every sibling's head and tail: `tally` checks each rebuilt byte
    for j in [0usize, 2, 3] {
        let parts: Vec<(u64, Vec<u8>)> =
            header_parts(&map, &vols, j as u32).iter().map(|k| (k.offset, k.bytes.to_vec())).collect();
        for (pi, (offset, bytes)) in parts.iter().enumerate() {
            for i in 0..bytes.len() {
                for x in [0x01u8, 0x80] {
                    let mut bad = bytes.clone();
                    bad[i] ^= x;
                    let mut held: Vec<KnownBytes<'_>> = Vec::new();
                    for (k, (o, b)) in parts.iter().enumerate() {
                        held.push(KnownBytes { volume: j as u32, offset: *o, bytes: if k == pi { &bad } else { b } });
                    }
                    let _ = offset;
                    let got = rebuild(&map, None, &outs, vol, target, sib_of(held, vol.len()));
                    tally(&got, vol);
                }
            }
        }
    }
    // resealed changes to fields the map knows are refused
    let mut head = vols[2][..80].to_vec();
    head[20 + 28] ^= 1; // attributes
    reseal(&mut head[20..80]);
    let got = rebuild(
        &map,
        None,
        &outs,
        vol,
        target,
        sib_of(vec![KnownBytes { volume: 2, offset: 0, bytes: &head }], vol.len()),
    );
    let t = tally(&got, vol);
    assert!(
        header_missing(&t)
            .iter()
            .any(|(r, g)| r.start == 20 && matches!(g, HeaderGap::Refused(why) if why.contains("member"))),
        "{t:?}"
    );
    // a resealed change the map cannot see (the host OS byte), against an intact sibling: they disagree
    let mut head = vols[2][..80].to_vec();
    head[20 + 15] ^= 1;
    reseal(&mut head[20..80]);
    let held = vec![
        KnownBytes { volume: 2, offset: 0, bytes: &head },
        KnownBytes { volume: 3, offset: 0, bytes: &vols[3][..80] },
    ];
    let got = rebuild(&map, None, &outs, vol, target, sib_of(held, vol.len()));
    let t = tally(&got, vol);
    assert!(header_missing(&t).iter().any(|(_, g)| matches!(g, HeaderGap::Refused(why) if why.contains("disagree"))));
    // garbage and truncated siblings
    for n in [0usize, 1, 7, 19, 20, 21, 79] {
        let held = vec![KnownBytes { volume: 2, offset: 0, bytes: &vols[2][..n] }];
        tally(&rebuild(&map, None, &outs, vol, target, sib_of(held, vol.len())), vol);
    }
    let noise: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let held = vec![
        KnownBytes { volume: 2, offset: 0, bytes: &noise },
        KnownBytes { volume: 3, offset: u64::MAX - 10, bytes: &noise[..100] },
        KnownBytes { volume: 99, offset: 0, bytes: &noise },
    ];
    tally(&rebuild(&map, None, &outs, vol, target, sib_of(held, vol.len())), vol);
}

// ---------------------------------------------------------------------------------------------------------------
// ZIP

fn zip_set(dir: &str, names: &[&str], password: Option<&str>) -> (Vec<Vec<u8>>, MemberMap, Vec<Vec<u8>>) {
    let vols = read_set(dir, names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], password).unwrap();
    assert!(map.complete);
    let outs = outputs(&map, &vols, |_| None);
    (vols, map, outs)
}

/// The volume's bytes from the central directory on: what a caller holds when it read the directory.
fn directory_part<'a>(map: &MemberMap, vols: &'a [Vec<u8>]) -> KnownBytes<'a> {
    let v = map.volumes - 1;
    let vol = &vols[v as usize];
    let end = map.members.iter().flat_map(|m| m.pieces.iter()).filter(|p| p.volume == v).map(|p| p.packed.end).max();
    let from = end.unwrap_or(0) as usize;
    // past any data descriptor: the directory's signature
    let at = (from..vol.len()).find(|&i| vol[i..].starts_with(b"PK\x01\x02")).unwrap();
    KnownBytes { volume: v, offset: at as u64, bytes: &vol[at..] }
}

#[test]
fn split_zip_local_headers_rebuild_from_the_central_directory() {
    let (vols, map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    for v in 0..vols.len() as u32 {
        let vol = &vols[v as usize];
        let mut held = siblings(&map, &vols, v);
        held.push(directory_part(&map, &vols));
        let got = rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len()));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, 0, "{v}: {t:?}");
        if v < 2 {
            assert!(got.complete(), "{v}: {t:?}");
        } else {
            // the directory and end record are not rebuilt
            let gaps = header_missing(&t);
            assert_eq!(gaps.len(), 1, "{gaps:?}");
            assert_eq!(gaps[0].1, HeaderGap::NotCovered);
            assert_eq!(gaps[0].0.end, vol.len() as u64);
        }
    }
    // the spanning signature and a.bin's local header, from the directory alone
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(vec![directory_part(&map, &vols)], vols[0].len()));
    assert!(got.complete());
    let first = &got.regions[0];
    assert_eq!(
        (first.range.clone(), first.state.clone()),
        (0..4, ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Fixed)))
    );
    // without the directory, nothing
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(siblings(&map, &vols, 0), vols[0].len()));
    assert!(got.missing().all(|r| matches!(&r.state, ByteState::Missing(Missing::Header(HeaderGap::Refused(_))))));
}

#[test]
fn split_zip_descriptors_rebuild_and_described_local_fields_are_doubted() {
    let (vols, map, outs) = zip_set("zip-split", &["crypt.z01", "crypt.zip"], Some("password"));
    for v in 0..vols.len() as u32 {
        let vol = &vols[v as usize];
        let mut held = siblings(&map, &vols, v);
        held.push(directory_part(&map, &vols));
        let got = rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len()));
        let t = tally(&got, vol);
        if v == 0 {
            // the CRC and sizes of a described entry: no other member shows how this writer fills them
            assert_eq!(t.doubtful, 12, "{t:?}");
        } else {
            // the 16-byte signed descriptor before the directory is certain
            let data_end = map.members[0].pieces.last().unwrap().packed.end;
            let d = got.regions.iter().find(|r| r.range.start == data_end).unwrap();
            assert_eq!(d.range.end - d.range.start, 16);
            assert_eq!(d.state, ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Directory)));
        }
    }
    let (vols, map, outs) = zip_set("zip-split", &["deflated.z01", "deflated.zip"], None);
    for v in 0..vols.len() as u32 {
        let vol = &vols[v as usize];
        let mut held = siblings(&map, &vols, v);
        held.push(directory_part(&map, &vols));
        let t = tally(&rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len())), vol);
        assert_eq!(t.doubtful, 0);
        assert!(header_missing(&t).iter().all(|(_, g)| *g == HeaderGap::NotCovered));
    }
}

#[test]
fn byte_split_and_single_zips_rebuild_their_local_headers() {
    let names = ["bytesplit.zip.001", "bytesplit.zip.002", "bytesplit.zip.003", "bytesplit.zip.004"];
    let (vols, map, outs) = zip_set("zip-bytesplit", &names, None);
    let mut rebuilt = 0;
    for v in 0..vols.len() as u32 {
        let vol = &vols[v as usize];
        let mut held = siblings(&map, &vols, v);
        held.push(directory_part(&map, &vols));
        let t = tally(&rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len())), vol);
        rebuilt += t.rebuilt;
    }
    let data: u64 = map.members.iter().flat_map(|m| m.pieces.iter()).map(|p| p.packed.end - p.packed.start).sum();
    // noise.bin's local header (39 bytes); tiny.txt's starts at the end of volume 2 and ends in volume 3, and the
    // volume lengths before it are not known, so its 5 bytes there are not covered
    assert_eq!(rebuilt, data + 39);
    let held = siblings(&map, &vols, 3).into_iter().chain([directory_part(&map, &vols)]).collect();
    let got = rebuild(&map, None, &outs, &vols[3], 3, sib_of(held, vols[3].len()));
    assert_eq!(header_missing(&tally(&got, &vols[3]))[0], (0..5, HeaderGap::NotCovered));
}

#[test]
fn single_zips_rebuild_their_local_headers_from_their_own_directory() {
    // a stored and a deflated member; an Info-ZIP Unicode path extra field, stored alike in both headers
    for (name, compressed) in [("plain.zip", 1), ("uextra.zip", 0)] {
        let (vols, map, outs) = zip_set("zip-rename", &[name], None);
        let vol = &vols[0];
        let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![directory_part(&map, &vols)], vol.len()));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, 0, "{name}: {t:?}");
        let locals: u64 = map.members.iter().map(|m| m.pieces[0].header.end - m.pieces[0].header.start).sum();
        let stored: u64 = map
            .members
            .iter()
            .filter(|m| m.method == zipfast::map::MapMethod::Stored)
            .map(|m| m.pieces[0].packed.end - m.pieces[0].packed.start)
            .sum();
        assert_eq!(t.rebuilt, locals + stored, "{name}: {t:?}");
        assert_eq!(t.missing.iter().filter(|(_, m)| matches!(m, Missing::Compressed(_))).count(), compressed);
    }
}

#[test]
fn zip_hostile_directories_never_rebuild_wrong_bytes() {
    let (vols, map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    let dir = directory_part(&map, &vols);
    let vol = &vols[0];
    // The directory has no checksum. A record's version needed, flags and DOS time and date are trusted as held;
    // every other field a local header takes is checked against the map, so a change there is never rebuilt.
    let mut trusted = vec![false; dir.bytes.len()];
    let mut at = 0;
    while dir.bytes[at..].starts_with(b"PK\x01\x02") {
        for i in (6..10).chain(12..16) {
            trusted[at + i] = true;
        }
        let n = |o: usize| u16::from_le_bytes([dir.bytes[at + o], dir.bytes[at + o + 1]]) as usize;
        at += 46 + n(28) + n(30) + n(32);
    }
    for i in 0..dir.bytes.len() {
        for x in [0x01u8, 0x41, 0x80] {
            let mut bad = dir.bytes.to_vec();
            bad[i] ^= x;
            let held = vec![KnownBytes { volume: dir.volume, offset: dir.offset, bytes: &bad }];
            let got = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
            if !trusted[i] {
                tally(&got, vol);
            }
        }
    }
    for n in 0..dir.bytes.len() {
        let held = vec![KnownBytes { volume: dir.volume, offset: dir.offset, bytes: &dir.bytes[n..] }];
        let _ = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 7z

fn sevenzip_set(names: &[&str], dir: &str, password: Option<&str>) -> (Vec<Vec<u8>>, MemberMap, Vec<Vec<u8>>) {
    let vols = read_set(dir, names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], password).unwrap();
    assert!(map.complete);
    // Copy folders: a member's output is its folder bytes at its slot; 7zAES over Copy: decrypted
    let mut outs = Vec::new();
    for m in &map.members {
        let Some(slot) = m.folder else {
            outs.push(Vec::new());
            continue;
        };
        let folder = &map.folders[slot.index as usize];
        let mut stream = Vec::new();
        for s in &folder.packed {
            stream.extend_from_slice(&vols[s.volume as usize][s.packed.start as usize..s.packed.end as usize]);
        }
        if let Some(CipherParams::SevenZipAes { num_cycles_power, salt, iv }) = &folder.cipher {
            let key = derive_7z_key(password.unwrap(), salt, *num_cycles_power).unwrap();
            stream = decrypt_cbc(&key, iv, &stream).unwrap();
        }
        let size = m.unpacked_size.unwrap() as usize;
        outs.push(stream[slot.offset as usize..slot.offset as usize + size].to_vec());
    }
    (vols, map, outs)
}

/// Where the folders' packed data ends, as an archive offset.
fn data_end_archive(map: &MemberMap, vols: &[Vec<u8>]) -> u64 {
    let base = |v: u32| vols[..v as usize].iter().map(|x| x.len() as u64).sum::<u64>();
    map.folders.iter().flat_map(|f| f.packed.iter()).map(|s| base(s.volume) + s.packed.end).max().unwrap()
}

/// The archive's next header and an encoded header's packed stream, as another copy gives them.
fn next_header_bytes(vols: &[Vec<u8>]) -> (Vec<u8>, u64) {
    let all: Vec<u8> = vols.concat();
    let off = u64::from_le_bytes(all[12..20].try_into().unwrap()) + 32;
    let size = u64::from_le_bytes(all[20..28].try_into().unwrap());
    (all[off as usize..(off + size) as usize].to_vec(), off)
}

#[test]
fn sevenzip_start_header_rebuilds_from_the_map_and_the_next_header_is_copy_verified() {
    let names = ["multi_volume.7z.001", "multi_volume.7z.002"];
    let (vols, map, outs) = sevenzip_set(&names, "7z", None);
    let (next, _) = next_header_bytes(&vols);
    for v in 0..2u32 {
        let vol = &vols[v as usize];
        let sib = SiblingHeaders { next_header: Some(&next), ..sib_of(Vec::new(), vol.len()) };
        let got = rebuild(&map, None, &outs, vol, v, sib);
        let t = tally(&got, vol);
        assert!(got.complete(), "{v}: {t:?}");
    }
    // a changed byte in the donor's next header fails its CRC: not rebuilt
    let mut bad = next.clone();
    bad[5] ^= 1;
    let sib = SiblingHeaders { next_header: Some(&bad), ..sib_of(Vec::new(), vols[1].len()) };
    let got = rebuild(&map, None, &outs, &vols[1], 1, sib);
    let t = tally(&got, &vols[1]);
    assert!(
        header_missing(&t).iter().all(|(_, g)| matches!(g, HeaderGap::Refused(why) if why.contains("next header")))
    );
}

#[test]
fn sevenzip_encoded_headers_verify_their_packed_streams() {
    let names = ["enc.7z.001", "enc.7z.002", "enc.7z.003", "enc.7z.004", "enc.7z.005"];
    let (vols, map, outs) = sevenzip_set(&names, "7z-header-rebuild", None);
    let (next, _) = next_header_bytes(&vols);
    let last = vols.len() as u32 - 1;
    let all = vols.concat();
    let lens: Vec<u64> = vols.iter().map(|v| v.len() as u64).collect();
    let base: u64 = lens[..last as usize].iter().sum();
    // the encoded header's packed stream from another copy: everything between the folder data and the next header
    let data_end = data_end_archive(&map, &vols);
    let next_at = base + vols[last as usize].len() as u64 - next.len() as u64;
    let packed = &all[data_end as usize..next_at as usize];
    let mut doubted = 0;
    for v in 0..=last {
        let vol = &vols[v as usize];
        let sib =
            SiblingHeaders { next_header: Some(&next), encoded_packed: Some(packed), ..sib_of(Vec::new(), vol.len()) };
        let got = rebuild(&map, None, &outs, vol, v, sib);
        let t = tally(&got, vol);
        assert!(t.missing.is_empty() && t.doubtful == t.doubtful_right, "{v}: {t:?}");
        doubted += t.doubtful;
    }
    // the LZMA stream's first byte and last 8 bytes are doubted: its decode may not read them
    assert_eq!(doubted, 9);
    // a changed packed byte does not decode to the stated header CRC
    let mut changed = 0;
    for i in 0..packed.len() {
        let mut bad = packed.to_vec();
        bad[i] ^= 0x10;
        let sib = SiblingHeaders {
            next_header: Some(&next),
            encoded_packed: Some(&bad),
            ..sib_of(Vec::new(), vols[last as usize].len())
        };
        let got = rebuild(&map, None, &outs, &vols[last as usize], last, sib);
        let t = tally(&got, &vols[last as usize]);
        changed += u64::from(t.rebuilt < vols[last as usize].len() as u64);
    }
    assert!(changed > 0);

    // the encrypted header: verified with the password, doubted without it
    let names = ["hdrenc.7z.001", "hdrenc.7z.002", "hdrenc.7z.003", "hdrenc.7z.004", "hdrenc.7z.005"];
    let (vols, map, outs) = sevenzip_set(&names, "7z-header-rebuild", Some("password"));
    let (next, _) = next_header_bytes(&vols);
    let last = vols.len() as u32 - 1;
    let all = vols.concat();
    let base: u64 = vols[..last as usize].iter().map(|v| v.len() as u64).sum();
    let data_end = data_end_archive(&map, &vols);
    let next_at = base + vols[last as usize].len() as u64 - next.len() as u64;
    let packed = &all[data_end as usize..next_at as usize];
    let vol = &vols[last as usize];
    let sib =
        SiblingHeaders { next_header: Some(&next), encoded_packed: Some(packed), ..sib_of(Vec::new(), vol.len()) };
    let got = rebuild(&map, Some("password"), &outs, vol, last, sib.clone());
    let t = tally(&got, vol);
    // the last two cipher blocks are doubted (the packed stream may start in the volume before)
    assert!(t.missing.is_empty() && t.doubtful == 32 && t.doubtful_right == 32, "{t:?}");
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions { siblings: Some(sib), ..RebuildOptions::default() };
    let got = rb.rebuild(last, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    let t = tally(&got, vol);
    // without the password, the packed stream's bytes in this volume are a guess (right, here)
    let in_last = next_at - data_end.max(base);
    assert_eq!((t.doubtful, t.doubtful_right), (in_last, in_last));
    assert!(t.missing.is_empty());
}
