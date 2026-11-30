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
    ByteState, CipherParams, ContainerRebuilder, Crc32Check, HeaderDoubt, HeaderGap, HeaderSource, HeldMembers,
    Inferred, KnownBytes, MapChecks, MemberMap, Missing, RebuildOptions, Rebuilt, RebuiltRange, SiblingDoubt,
    SiblingHeaders,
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
    /// Inferred bytes: every one right in these honest sets.
    inferred: u64,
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
            ByteState::Inferred(how) => {
                assert_eq!(bytes, real, "volume {} bytes {:?} ({how:?}) inferred wrong", got.volume, r.range);
                t.inferred += r.range.end - r.range.start;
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
    let mut options = RebuildOptions::new().siblings(sib);
    rb.rebuild(v, 0..vol.len() as u64, &mut held, &mut options).unwrap()
}

/// The volume's article CRC32s (as yEnc gives them), `size` bytes each.
fn article_checks(vol: &[u8], v: u32, size: usize) -> Vec<Crc32Check> {
    (0..vol.len())
        .step_by(size)
        .map(|a| {
            let b = (a + size).min(vol.len());
            Crc32Check { volume: v, range: a as u64..b as u64, crc32: crc32fast::hash(&vol[a..b]) }
        })
        .collect()
}

/// CRC32s over these ranges of the volume.
fn checks_over(vol: &[u8], v: u32, ranges: &[Range<u64>]) -> Vec<Crc32Check> {
    ranges
        .iter()
        .map(|r| Crc32Check {
            volume: v,
            range: r.clone(),
            crc32: crc32fast::hash(&vol[r.start as usize..r.end as usize]),
        })
        .collect()
}

/// A CRC32 over one range of the volume.
fn check_over(vol: &[u8], v: u32, range: Range<u64>) -> Vec<Crc32Check> {
    checks_over(vol, v, std::slice::from_ref(&range))
}

/// [`rebuild`] with article checks.
fn rebuild_checked(
    map: &MemberMap,
    outputs: &[Vec<u8>],
    vol: &[u8],
    v: u32,
    sib: SiblingHeaders<'_>,
    checks: Vec<Crc32Check>,
) -> RebuiltRange {
    let mut rb = ContainerRebuilder::new(map, None);
    let mut held = held_of(outputs);
    let mut options = RebuildOptions::new().siblings(sib).checks(checks);
    rb.rebuild(v, 0..vol.len() as u64, &mut held, &mut options).unwrap()
}

/// The local header ranges of the members whose header starts in volume `v`.
fn local_ranges(map: &MemberMap, v: u32) -> Vec<Range<u64>> {
    map.members
        .iter()
        .map(|m| &m.pieces[0])
        .filter(|p| p.volume == v && !p.header.is_empty())
        .map(|p| p.header.clone())
        .collect()
}

/// From the first doubtful byte of a rebuild to the last.
fn doubt_extent(got: &RebuiltRange) -> Option<Range<u64>> {
    let d: Vec<&Range<u64>> = got
        .regions
        .iter()
        .filter(|r| matches!(r.state, ByteState::Missing(Missing::Header(HeaderGap::Doubtful(_)))))
        .map(|r| &r.range)
        .collect();
    Some(d.first()?.start..d.last()?.end)
}

/// The doubts a ZIP local header guess may carry.
fn local_doubt(d: &SiblingDoubt) -> bool {
    matches!(d, SiblingDoubt::LocalFields | SiblingDoubt::LocalExtra | SiblingDoubt::Zip64 | SiblingDoubt::Descriptor)
}

fn sib_of<'a>(held: Vec<KnownBytes<'a>>, len: usize) -> SiblingHeaders<'a> {
    SiblingHeaders::new().volume_len(len as u64).held(held)
}

/// The sibling doubts of a rebuild's regions.
fn doubts(got: &RebuiltRange) -> Vec<SiblingDoubt> {
    got.regions
        .iter()
        .filter_map(|r| match r.state {
            ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(d)))) => Some(d),
            _ => None,
        })
        .collect()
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
        assert_eq!(t[3].rebuilt + t[3].inferred, 3839 - 59 - 6);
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
    assert!(got.complete_with_inferred(), "{:?}", got.missing().collect::<Vec<_>>());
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
    let mut options = RebuildOptions::new().siblings(sib_of(held, hp.len()));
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
            .any(|(r, g)| r.contains(&20) && matches!(g, HeaderGap::Refused(why) if why.contains("member"))),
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
    let mut map = MemberMap::from_memory(&refs(&vols), names[0], password).unwrap();
    assert!(map.complete);
    let outs = outputs(&map, &vols, |_| None);
    unread_locals(&mut map);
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
        // the local fields APPNOTE does not make repeat the directory are guesses (right, here)
        let got = rebuild(&map, None, &outs, vol, v, sib_of(held.clone(), vol.len()));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, t.doubtful_right, "{v}: {t:?}");
        assert!(doubts(&got).iter().all(local_doubt), "{v}: {:?}", doubts(&got));
        // the article CRC32s confirm them
        let got = rebuild_checked(&map, &outs, vol, v, sib_of(held, vol.len()), article_checks(vol, v, 256));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, 0, "{v}: {t:?}");
        if v < 2 {
            assert!(got.complete_with_inferred(), "{v}: {t:?}");
        } else {
            // the directory and end record are not rebuilt
            let gaps = header_missing(&t);
            assert_eq!(gaps.len(), 1, "{gaps:?}");
            assert_eq!(gaps[0].1, HeaderGap::NotCovered);
            assert_eq!(gaps[0].0.end, vol.len() as u64);
        }
    }
    // the spanning signature and a.bin's local header, from the directory alone and the article CRCs
    let vol = &vols[0];
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![directory_part(&map, &vols)], vol.len()));
    let t = tally(&got, vol);
    assert!(t.missing.is_empty() && t.doubtful > 0 && t.doubtful == t.doubtful_right, "{t:?}");
    // the spanning signature, as the walk read it: the format's; the local header's signature, which only the
    // directory places here (the map forgot its walk), inferred
    let first = &got.regions[0];
    assert_eq!(
        (first.range.clone(), first.state.clone()),
        (0..4, ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Fixed)))
    );
    assert_eq!(got.regions[1].range.start, 4);
    assert_eq!(state_at(&got, 4), ByteState::Inferred(Inferred::Header(HeaderSource::Directory)));
    let got = rebuild_checked(
        &map,
        &outs,
        vol,
        0,
        sib_of(vec![directory_part(&map, &vols)], vol.len()),
        article_checks(vol, 0, 256),
    );
    assert!(got.complete_with_inferred(), "{:?}", got.missing().collect::<Vec<_>>());
    assert!(crc_confirmed(&state_at(&got, 4 + 6)).is_some(), "{:?}", state_at(&got, 4 + 6));
    // without the directory (the other volumes' bytes up to it), nothing
    let dir = directory_part(&map, &vols);
    let before: Vec<KnownBytes<'_>> = siblings(&map, &vols, 0)
        .into_iter()
        .filter(|k| k.volume != dir.volume || k.offset + (k.bytes.len() as u64) <= dir.offset)
        .collect();
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(before, vol.len()));
    assert!(
        got.missing().all(|r| matches!(&r.state, ByteState::Missing(Missing::Header(HeaderGap::Refused(_))))),
        "{:?}",
        got.missing().collect::<Vec<_>>()
    );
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
            // the CRC and sizes of a described entry, and the fields a writer may write otherwise: no other member
            // shows how this writer fills them
            assert!(t.doubtful >= 12, "{t:?}");
            let d = doubts(&got);
            assert!(d.contains(&SiblingDoubt::Descriptor), "{d:?}");
            assert!(d.iter().all(local_doubt), "{d:?}");
        } else {
            // the 16-byte signed descriptor before the directory is certain
            let data_end = map.members[0].pieces.last().unwrap().packed.end;
            let d = got.regions.iter().find(|r| r.range.start == data_end).unwrap();
            assert_eq!(d.range.end - d.range.start, 16);
            assert_eq!(d.state, ByteState::Inferred(Inferred::Header(HeaderSource::Directory)));
        }
    }
    let (vols, map, outs) = zip_set("zip-split", &["deflated.z01", "deflated.zip"], None);
    for v in 0..vols.len() as u32 {
        let vol = &vols[v as usize];
        let mut held = siblings(&map, &vols, v);
        held.push(directory_part(&map, &vols));
        let got = rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len()));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, t.doubtful_right);
        assert!(doubts(&got).iter().all(local_doubt));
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
        let got = rebuild(&map, None, &outs, vol, v, sib_of(held.clone(), vol.len()));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, t.doubtful_right);
        // a CRC32 over the header's bytes in this volume confirms the guesses
        let checks = doubt_extent(&got).map(|r| checks_over(vol, v, &[r])).unwrap_or_default();
        let t = tally(&rebuild_checked(&map, &outs, vol, v, sib_of(held, vol.len()), checks), vol);
        assert_eq!(t.doubtful, 0, "{v}: {t:?}");
        rebuilt += t.rebuilt + t.inferred;
    }
    let data: u64 = map.members.iter().flat_map(|m| m.pieces.iter()).map(|p| p.packed.end - p.packed.start).sum();
    // noise.bin's local header (39 bytes), and tiny.txt's (38 bytes), which starts at the end of volume 2 and ends
    // in volume 3: the map keeps its archive offset and the volume lengths
    assert_eq!(rebuilt, data + 39 + 38);
    let held = siblings(&map, &vols, 3).into_iter().chain([directory_part(&map, &vols)]).collect();
    let got = rebuild(&map, None, &outs, &vols[3], 3, sib_of(held, vols[3].len()));
    tally(&got, &vols[3]);
    assert!(!matches!(
        state_at(&got, 0),
        ByteState::Missing(Missing::Header(HeaderGap::NotCovered | HeaderGap::Refused(_)))
    ));
}

#[test]
fn single_zips_rebuild_their_local_headers_from_their_own_directory() {
    // a stored and a deflated member; an Info-ZIP Unicode path extra field
    for (name, compressed) in [("plain.zip", 1), ("uextra.zip", 0)] {
        let (vols, map, outs) = zip_set("zip-rename", &[name], None);
        let vol = &vols[0];
        let held = || sib_of(vec![directory_part(&map, &vols)], vol.len());
        // the directory alone: the local fields APPNOTE does not make repeat the directory are guesses (right, here)
        let got = rebuild(&map, None, &outs, vol, 0, held());
        let t = tally(&got, vol);
        assert!(t.doubtful > 0 && t.doubtful == t.doubtful_right, "{name}: {t:?}");
        assert!(doubts(&got).iter().all(local_doubt));
        // CRC32s over the local headers confirm them
        let got = rebuild_checked(&map, &outs, vol, 0, held(), checks_over(vol, 0, &local_ranges(&map, 0)));
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, 0, "{name}: {t:?}");
        let locals: u64 = map.members.iter().map(|m| m.pieces[0].header.end - m.pieces[0].header.start).sum();
        let stored: u64 = map
            .members
            .iter()
            .filter(|m| m.method == zipfast::map::MapMethod::Stored)
            .map(|m| m.pieces[0].packed.end - m.pieces[0].packed.start)
            .sum();
        assert_eq!(t.rebuilt + t.inferred, locals + stored, "{name}: {t:?}");
        assert_eq!(t.missing.iter().filter(|(_, m)| matches!(m, Missing::Compressed(_))).count(), compressed);
    }
}

#[test]
fn zip_hostile_directories_never_rebuild_wrong_bytes() {
    let (vols, map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    let dir = directory_part(&map, &vols);
    let vol = &vols[0];
    // The directory has no checksum. Every field a local header takes from it is either checked against the map or
    // doubted (no other member's local header is held to vouch for the writer), so no change is rebuilt wrong.
    for i in 0..dir.bytes.len() {
        for x in [0x01u8, 0x41, 0x80] {
            let mut bad = dir.bytes.to_vec();
            bad[i] ^= x;
            let held = vec![KnownBytes { volume: dir.volume, offset: dir.offset, bytes: &bad }];
            tally(&rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len())), vol);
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
    let (next, next_at) = next_header_bytes(&vols);
    for v in 0..2u32 {
        let vol = &vols[v as usize];
        // a donor's next header passes its CRC but is doubted until the caller confirms it
        let sib = sib_of(Vec::new(), vol.len()).next_header(&next);
        let got = rebuild(&map, None, &outs, vol, v, sib);
        let t = tally(&got, vol);
        assert!(t.missing.is_empty() && t.doubtful == t.doubtful_right, "{v}: {t:?}");
        assert!(doubts(&got).iter().all(|d| *d == SiblingDoubt::Donor));
        let sib = sib_of(Vec::new(), vol.len()).next_header(&next).donor_confirmed(true);
        let got = rebuild(&map, None, &outs, vol, v, sib);
        let t = tally(&got, vol);
        assert!(got.complete_with_inferred(), "{v}: {t:?}");
    }
    // the set's own held bytes of the next header need no confirmation
    let base = vols[0].len() as u64;
    let own = KnownBytes { volume: 1, offset: next_at - base, bytes: &vols[1][(next_at - base) as usize..] };
    let got = rebuild(&map, None, &outs, &vols[1], 1, sib_of(vec![own], vols[1].len()));
    assert!(got.complete_with_inferred());
    // a changed byte in the donor's next header fails its CRC: not rebuilt
    let mut bad = next.clone();
    bad[5] ^= 1;
    let sib = sib_of(Vec::new(), vols[1].len()).next_header(&bad).donor_confirmed(true);
    let got = rebuild(&map, None, &outs, &vols[1], 1, sib);
    let t = tally(&got, &vols[1]);
    assert!(
        header_missing(&t).iter().all(|(_, g)| matches!(g, HeaderGap::Refused(why) if why.contains("next header")))
    );
}

/// An encoded 7z set: its volumes, map, outputs, next header, and the packed stream's bytes and archive offset.
#[allow(clippy::type_complexity)]
fn encoded_set(
    stem: &str,
    password: Option<&str>,
) -> (Vec<Vec<u8>>, MemberMap, Vec<Vec<u8>>, Vec<u8>, Vec<u8>, Range<u64>) {
    let names: Vec<String> = (1..=5).map(|i| format!("{stem}.7z.{i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let (vols, map, outs) = sevenzip_set(&names, "7z-header-rebuild", password);
    let (next, next_at) = next_header_bytes(&vols);
    let all = vols.concat();
    // the encoded header's packed stream: everything between the folder data and the next header
    let data_end = data_end_archive(&map, &vols);
    let packed = all[data_end as usize..next_at as usize].to_vec();
    (vols, map, outs, next, packed, data_end..next_at)
}

#[test]
fn sevenzip_encoded_headers_verify_their_packed_streams() {
    let (vols, map, outs, next, packed, _) = encoded_set("enc", None);
    let last = vols.len() as u32 - 1;
    let last_vol = &vols[last as usize];
    for v in 0..=last {
        let vol = &vols[v as usize];
        let sib = sib_of(Vec::new(), vol.len()).next_header(&next).encoded_packed(&packed);
        // a donor's packed stream decodes to the stated header, which proves the header, not each byte: doubted
        let got = rebuild(&map, None, &outs, vol, v, sib.clone());
        let t = tally(&got, vol);
        assert!(t.missing.is_empty() && t.doubtful == t.doubtful_right, "{v}: {t:?}");
        assert!(doubts(&got).iter().all(|d| *d == SiblingDoubt::Donor));
        // confirmed by the caller: rebuilt
        let got = rebuild(&map, None, &outs, vol, v, sib.donor_confirmed(true));
        assert!(got.complete_with_inferred(), "{v}: {:?}", tally(&got, vol));
    }
    // trailing junk after a donor's packed stream: its length is wrong, refused even when confirmed
    let mut junk = packed.clone();
    junk.extend_from_slice(&[0x5a; 7]);
    let sib = sib_of(Vec::new(), last_vol.len()).next_header(&next).encoded_packed(&junk).donor_confirmed(true);
    let t = tally(&rebuild(&map, None, &outs, last_vol, last, sib), last_vol);
    assert!(header_missing(&t).iter().any(|(_, g)| matches!(g, HeaderGap::Refused(why) if why.contains("encoded"))));
    // a changed packed byte: refused where it does not decode to the stated header CRC, and never rebuilt (an LZMA
    // decode does not read every byte: some changes still decode)
    let mut refused = 0;
    for i in 0..packed.len() {
        let mut bad = packed.clone();
        bad[i] ^= 0x10;
        let sib = sib_of(Vec::new(), last_vol.len()).next_header(&next).encoded_packed(&bad);
        let t = tally(&rebuild(&map, None, &outs, last_vol, last, sib), last_vol);
        refused += u64::from(header_missing(&t).iter().any(|(_, g)| matches!(g, HeaderGap::Refused(_))));
    }
    assert!(refused > 0);

    // the encrypted header: verified with the password, doubted without it
    let (vols, map, outs, next, packed, packed_at) = encoded_set("hdrenc", Some("password"));
    let last = vols.len() as u32 - 1;
    let vol = &vols[last as usize];
    let base: u64 = vols[..last as usize].iter().map(|v| v.len() as u64).sum();
    let sib = sib_of(Vec::new(), vol.len()).next_header(&next).encoded_packed(&packed);
    let got = rebuild(&map, Some("password"), &outs, vol, last, sib.clone().donor_confirmed(true));
    assert!(got.complete_with_inferred(), "{:?}", tally(&got, vol));
    let got = rebuild(&map, Some("password"), &outs, vol, last, sib.clone());
    let t = tally(&got, vol);
    let in_last = packed_at.end - packed_at.start.max(base) + next.len() as u64;
    assert_eq!((t.doubtful, t.doubtful_right), (in_last, in_last), "{t:?}");
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib);
    let got = rb.rebuild(last, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    let t = tally(&got, vol);
    // without the password, the packed stream's bytes in this volume are a guess (right, here)
    assert_eq!((t.doubtful, t.doubtful_right), (in_last, in_last));
    assert!(doubts(&got).contains(&SiblingDoubt::Unverified));
    assert!(t.missing.is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// Review cases: positions, vouching, ZIP64, nested directories, byte-split descriptors, CRC caching

/// The state of the byte at `offset` of a rebuild.
fn state_at(got: &RebuiltRange, offset: u64) -> ByteState {
    got.regions.iter().find(|r| r.range.contains(&offset)).unwrap().state.clone()
}

/// The number of choices a check weighed, when its CRC32 picked the byte.
fn crc_confirmed(state: &ByteState) -> Option<u32> {
    match state {
        ByteState::Inferred(Inferred::Crc { candidates }) => Some(*candidates),
        _ => None,
    }
}

/// Rebuilt, or inferred (right in these honest sets).
fn written(state: &ByteState) -> bool {
    matches!(state, ByteState::Rebuilt(_) | ByteState::Inferred(_))
}

/// As the map of a dead volume has it: the walk read none of its local headers.
fn unread_locals(map: &mut MemberMap) {
    for m in &mut map.members {
        m.zip_local = None;
    }
}

fn sibling(d: SiblingDoubt) -> ByteState {
    ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(d))))
}

fn stored_rar4() -> (Vec<Vec<u8>>, MemberMap, Vec<Vec<u8>>) {
    let names = ["stored.part1.rar", "stored.part2.rar", "stored.part3.rar", "stored.part4.rar"];
    let vols = read_set("rar4-tail", &names);
    let map = MemberMap::from_memory(&refs(&vols), names[0], None).unwrap();
    let outs = outputs(&map, &vols, |_| None);
    (vols, map, outs)
}

fn data_end_of(map: &MemberMap, v: u32) -> u64 {
    map.members.iter().flat_map(|m| m.pieces.iter()).filter(|p| p.volume == v).map(|p| p.packed.end).max().unwrap()
}

#[test]
fn rar4_end_block_position_needs_the_volume_length_the_map_or_an_article_crc() {
    let (vols, map, outs) = stored_rar4();
    let vol = &vols[1];
    let end = data_end_of(&map, 1);
    let held = || SiblingHeaders::new().held(siblings(&map, &vols, 1));
    // the walk recorded where the volume's end block is: certain without the volume's length
    assert_eq!(map.end_blocks.get(1).copied().flatten().map(|e| e.offset), Some(end));
    let got = rebuild(&map, None, &outs, vol, 1, held());
    assert!(got.complete_with_inferred(), "{:?}", tally(&got, vol));
    // a map without it (a service block, which the walk does not list, may lie after the data): a guess, even
    // with the map complete
    let mut unrecorded = map.clone();
    unrecorded.end_blocks.clear();
    let got = rebuild(&unrecorded, None, &outs, vol, 1, held());
    tally(&got, vol);
    assert_eq!(state_at(&got, end + 3), sibling(SiblingDoubt::Layout));
    // the volume's length, or the article's CRC32, confirms it
    let got = rebuild(&unrecorded, None, &outs, vol, 1, held().volume_len(vol.len() as u64));
    assert!(got.complete_with_inferred(), "{:?}", tally(&got, vol));
    let got = rebuild_checked(&unrecorded, &outs, vol, 1, held(), article_checks(vol, 1, 4096));
    assert!(got.complete_with_inferred(), "{:?}", tally(&got, vol));
    assert!(crc_confirmed(&state_at(&got, end + 3)).is_some(), "{:?}", state_at(&got, end + 3));
    // a wrong CRC32 leaves it doubtful
    let mut checks = article_checks(vol, 1, 4096);
    for c in &mut checks {
        c.crc32 ^= 1;
    }
    let got = rebuild_checked(&unrecorded, &outs, vol, 1, held(), checks);
    tally(&got, vol);
    assert_eq!(state_at(&got, end + 3), sibling(SiblingDoubt::Layout));
}

#[test]
fn rar4_more_volumes_with_a_truncated_map_is_doubted_unless_given() {
    let (vols, map, outs) = stored_rar4();
    let v = 3u32;
    let vol = &vols[v as usize];
    let end = data_end_of(&map, v);
    let mut cut = map.clone();
    cut.complete = false;
    // the last member ends in the volume and the map does not say whether volumes follow
    let got = rebuild(&cut, None, &outs, vol, v, sib_of(siblings(&map, &vols, v), vol.len()));
    tally(&got, vol);
    assert_eq!(state_at(&got, end + 3), sibling(SiblingDoubt::MoreVolumes));
    for more in [false, true] {
        let sib = sib_of(siblings(&map, &vols, v), vol.len()).more_volumes(more);
        let got = rebuild(&cut, None, &outs, vol, v, sib);
        if more {
            // the caller says wrong: the end block's flags differ from those the walk read, refused
            let state = state_at(&got, end + 3);
            let refused = matches!(
                &state,
                ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("walk read")
            );
            assert!(refused, "{state:?}");
        } else {
            tally(&got, vol);
            assert_eq!(state_at(&got, end + 3), ByteState::Inferred(Inferred::Header(HeaderSource::Sibling)));
        }
    }
}

#[test]
fn rar4_main_header_and_end_block_come_only_from_vouched_siblings() {
    let (vols, map, outs) = stored_rar4();
    let vol = &vols[1];
    let tail_of = |j: usize| {
        let end = data_end_of(&map, j as u32);
        (end, vols[j][end as usize..].to_vec())
    };
    // volume 2's main header changed (a reserved byte) and its file header changed (attributes), both resealed:
    // volume 2 does not vouch for its main header, which is not used
    let mut head = vols[2][..80].to_vec();
    head[7 + 8] ^= 1;
    reseal(&mut head[7..20]);
    head[20 + 28] ^= 1;
    reseal(&mut head[20..80]);
    let got =
        rebuild(&map, None, &outs, vol, 1, sib_of(vec![KnownBytes { volume: 2, offset: 0, bytes: &head }], 10240));
    tally(&got, vol);
    assert!(!written(&state_at(&got, 7)));

    // the authenticity flag doubts the main header (and a block may follow the data, so the end block is refused)
    let mut head = vols[2][..80].to_vec();
    head[7 + 3] |= 0x20;
    reseal(&mut head[7..20]);
    let got =
        rebuild(&map, None, &outs, vol, 1, sib_of(vec![KnownBytes { volume: 2, offset: 0, bytes: &head }], 10240));
    tally(&got, vol);
    assert_eq!(state_at(&got, 0), sibling(SiblingDoubt::Authenticity));
    let end = data_end_of(&map, 1);
    assert!(matches!(state_at(&got, end), ByteState::Missing(Missing::Header(HeaderGap::Refused(_)))));

    // the end block's reserved bytes are the siblings', and siblings that differ there are refused
    let (end2, mut tail2) = tail_of(2);
    let (end3, tail3) = tail_of(3);
    let n = tail2.len();
    tail2[n - 1] ^= 1;
    reseal(&mut tail2[..20]);
    let held = vec![
        KnownBytes { volume: 2, offset: 0, bytes: &vols[2][..80] },
        KnownBytes { volume: 2, offset: end2, bytes: &tail2 },
        KnownBytes { volume: 3, offset: 0, bytes: &vols[3][..80] },
        KnownBytes { volume: 3, offset: end3, bytes: &tail3 },
    ];
    let got = rebuild(&map, None, &outs, vol, 1, sib_of(held, 10240));
    tally(&got, vol);
    assert!(
        matches!(state_at(&got, end), ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("disagree"))
    );
}

/// A stored member of a ZIP built by hand.
#[derive(Clone, Copy)]
struct Entry<'a> {
    name: &'a [u8],
    data: &'a [u8],
    /// A data descriptor, signed or not.
    descriptor: Option<bool>,
    /// As Python's zipfile writes a member it expects to be large: version 4.5, saturated sizes and a ZIP64 extra
    /// field in the local header; the directory record has plain sizes and no extra field.
    python64: bool,
    /// Extra fields of the local header (after a Python ZIP64 field) and of the directory record.
    local_extra: &'a [u8],
    central_extra: &'a [u8],
    /// The local header says a signed data descriptor follows (zero CRC and sizes), the record does not.
    local_streamed: bool,
    /// The local header's version needed, when not the record's.
    local_version: Option<u16>,
}

impl<'a> Entry<'a> {
    fn new(name: &'a [u8], data: &'a [u8]) -> Self {
        Self {
            name,
            data,
            descriptor: None,
            python64: false,
            local_extra: &[],
            central_extra: &[],
            local_streamed: false,
            local_version: None,
        }
    }
}

/// A member's local header, data and descriptor, and its directory record (local header at `disk`, `offset`).
fn zip_member(e: &Entry<'_>, disk: u16, offset: u32) -> (Vec<u8>, Vec<u8>) {
    let crc = crc32fast::hash(e.data);
    let n = e.data.len() as u32;
    let flags: u16 = if e.descriptor.is_some() { 8 } else { 0 };
    let vneed: u16 = if e.python64 { 45 } else { 20 };
    let mut extra = Vec::new();
    if e.python64 {
        extra.extend_from_slice(&1u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&u64::from(n).to_le_bytes());
        extra.extend_from_slice(&u64::from(n).to_le_bytes());
    }
    extra.extend_from_slice(e.local_extra);
    let mut local = b"PK\x03\x04".to_vec();
    let local_flags = if e.local_streamed { flags | 8 } else { flags };
    for f in [e.local_version.unwrap_or(vneed), local_flags, 0, 0x6000, 0x5821] {
        local.extend_from_slice(&f.to_le_bytes());
    }
    let sizes = match (e.descriptor, e.python64) {
        _ if e.local_streamed => [0, 0, 0],
        (Some(_), _) => [0, 0, 0],
        (None, true) => [crc, u32::MAX, u32::MAX],
        (None, false) => [crc, n, n],
    };
    for f in sizes {
        local.extend_from_slice(&f.to_le_bytes());
    }
    local.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
    local.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    local.extend_from_slice(e.name);
    local.extend_from_slice(&extra);
    local.extend_from_slice(e.data);
    if let Some(signed) = e.descriptor.or(e.local_streamed.then_some(true)) {
        if signed {
            local.extend_from_slice(b"PK\x07\x08");
        }
        for f in [crc, n, n] {
            local.extend_from_slice(&f.to_le_bytes());
        }
    }
    let mut record = b"PK\x01\x02".to_vec();
    for f in [0x031e, vneed, flags, 0, 0x6000, 0x5821] {
        record.extend_from_slice(&f.to_le_bytes());
    }
    for f in [crc, n, n] {
        record.extend_from_slice(&f.to_le_bytes());
    }
    for f in [e.name.len() as u16, e.central_extra.len() as u16, 0, disk, 0] {
        record.extend_from_slice(&f.to_le_bytes());
    }
    record.extend_from_slice(&0x81a4_0000u32.to_le_bytes());
    record.extend_from_slice(&offset.to_le_bytes());
    record.extend_from_slice(e.name);
    record.extend_from_slice(e.central_extra);
    (local, record)
}

fn end_record(disk: u16, cd_disk: u16, disk_entries: u16, entries: u16, size: u32, offset: u32) -> Vec<u8> {
    let mut out = b"PK\x05\x06".to_vec();
    for f in [disk, cd_disk, disk_entries, entries] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// A one-file ZIP of stored members (a ZIP64 end record past 65534 of them).
fn build_zip(entries: &[Entry<'_>]) -> Vec<u8> {
    let (mut out, mut cd) = (Vec::new(), Vec::new());
    for e in entries {
        let (local, record) = zip_member(e, 0, out.len() as u32);
        out.extend_from_slice(&local);
        cd.extend_from_slice(&record);
    }
    let cd_at = out.len() as u64;
    out.extend_from_slice(&cd);
    let n = entries.len() as u64;
    if n > 0xfffe {
        let rec_at = out.len() as u64;
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&[45, 0, 45, 0]);
        out.extend_from_slice(&[0; 8]);
        for f in [n, n, cd.len() as u64, cd_at] {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&rec_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&end_record(0, 0, 0xffff, 0xffff, cd.len() as u32, cd_at as u32));
    } else {
        out.extend_from_slice(&end_record(0, 0, n as u16, n as u16, cd.len() as u32, cd_at as u32));
    }
    out
}

fn header_of<'a>(map: &MemberMap, vols: &'a [Vec<u8>], m: usize) -> KnownBytes<'a> {
    let p = &map.members[m].pieces[0];
    KnownBytes {
        volume: p.volume,
        offset: p.header.start,
        bytes: &vols[p.volume as usize][p.header.start as usize..p.header.end as usize],
    }
}

#[test]
fn zip_python_style_zip64_local_header_is_doubted() {
    let big = [7u8; 100];
    let zip =
        build_zip(&[Entry { python64: true, ..Entry::new(b"big.bin", &big) }, Entry::new(b"small.txt", b"hello")]);
    let vols = vec![zip];
    let mut map = MemberMap::from_memory(&refs(&vols), "py.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    // the directory, and small.txt's local header (it vouches for nothing: no field is inferred from another member)
    let held = vec![directory_part(&map, &vols), header_of(&map, &vols, 1)];
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
    let t = tally(&got, vol);
    assert!(t.doubtful > 0, "{t:?}");
    // big.bin: version needed and sizes ZIP64 (its local extra field is longer than the record's), the extra field
    // and the other fields guesses, its CRC too (the local flags may differ from the record's); its method inferred
    assert_eq!(state_at(&got, 4), sibling(SiblingDoubt::Zip64));
    assert_eq!(state_at(&got, 18), sibling(SiblingDoubt::Zip64));
    assert_eq!(state_at(&got, 22), sibling(SiblingDoubt::Zip64));
    assert_eq!(state_at(&got, 6), sibling(SiblingDoubt::LocalFields));
    assert_eq!(state_at(&got, 30), sibling(SiblingDoubt::LocalFields));
    assert_eq!(state_at(&got, 30 + 7), sibling(SiblingDoubt::LocalExtra));
    assert_eq!(state_at(&got, 14), sibling(SiblingDoubt::LocalFields));
    assert_eq!(state_at(&got, 8), ByteState::Inferred(Inferred::Header(HeaderSource::Directory)));
    // small.txt: no ZIP64, but its sizes too are a guess until checked
    let small = map.members[1].pieces[0].header.start;
    assert_eq!(state_at(&got, small + 4), sibling(SiblingDoubt::LocalFields));
    assert_eq!(state_at(&got, small + 18), sibling(SiblingDoubt::LocalFields));
    // the map's walk read the local headers: their fixed fields are certain, only the names and extra fields guesses
    let map = MemberMap::from_memory(&refs(&vols), "py.zip", None).unwrap();
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![directory_part(&map, &vols)], vol.len()));
    tally(&got, vol);
    for o in [4, 14, 18, 26] {
        assert_eq!(state_at(&got, o), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Map)), "{o}");
    }
    assert_eq!(state_at(&got, 30), sibling(SiblingDoubt::LocalFields));
    assert_eq!(state_at(&got, 30 + 7), sibling(SiblingDoubt::LocalExtra));
}

#[test]
fn zip_nested_zip_in_a_held_piece_is_not_taken_for_the_directory() {
    let inner = build_zip(&[Entry::new(b"in.txt", b"inner data")]);
    let outer = build_zip(&[Entry::new(b"a.txt", b"first"), Entry::new(b"inner.zip", &inner)]);
    let vols = vec![outer];
    let mut map = MemberMap::from_memory(&refs(&vols), "outer.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let p = &map.members[1].pieces[0];
    let inner_piece =
        KnownBytes { volume: 0, offset: p.packed.start, bytes: &vol[p.packed.start as usize..p.packed.end as usize] };
    // the inner archive alone: its end record does not place its directory where it lies in the outer one
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![inner_piece], vol.len()));
    tally(&got, vol);
    assert!(
        matches!(state_at(&got, 0), ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("no central"))
    );
    // with the outer directory, or one piece holding both, the outer one is used
    let whole = KnownBytes { volume: 0, offset: p.packed.start, bytes: &vol[p.packed.start as usize..] };
    for held in [vec![inner_piece, directory_part(&map, &vols)], vec![whole]] {
        let got = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
        let t = tally(&got, vol);
        assert!(header_missing(&t).iter().all(|(_, g)| !matches!(g, HeaderGap::Refused(_))), "{t:?}");
        assert!(!matches!(state_at(&got, 0), ByteState::Missing(_)));
    }
    // two directories that both place themselves where they lie: refused
    let mut forged = vol.clone();
    let cd_at = directory_part(&map, &vols).offset as usize;
    let copy = forged[cd_at..].to_vec();
    forged.truncate(cd_at);
    forged.extend_from_slice(&copy);
    let second_at = forged.len();
    let mut again = copy.clone();
    let n = again.len();
    again[n - 6..n - 2].copy_from_slice(&(second_at as u32).to_le_bytes());
    forged.extend_from_slice(&again);
    let held = vec![KnownBytes { volume: 0, offset: cd_at as u64, bytes: &forged[cd_at..] }];
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
    assert!(
        matches!(state_at(&got, 0), ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("several"))
    );
}

#[test]
fn byte_split_descriptor_straddling_a_boundary_is_placed_by_the_next_header() {
    let a = [1u8; 50];
    let zip = build_zip(&[Entry { descriptor: Some(true), ..Entry::new(b"a.bin", &a) }, Entry::new(b"b.txt", b"bee")]);
    let desc = (30 + 5 + 50) as usize;
    // the 16-byte signed descriptor: 12 bytes at the end of volume 0 (as long as an unsigned one), or all in volume 1
    for cut in [desc + 12, desc] {
        let vols = vec![zip[..cut].to_vec(), zip[cut..].to_vec()];
        let mut map = MemberMap::from_memory(&refs(&vols), "x.zip.001", None).unwrap();
        unread_locals(&mut map);
        assert!(matches!(map.zip_layout, Some(zipfast::map::ZipLayout::ByteSplit { .. })));
        let outs = outputs(&map, &vols, |_| None);
        for v in 0..2u32 {
            let vol = &vols[v as usize];
            let mut held = siblings(&map, &vols, v);
            held.push(directory_part(&map, &vols));
            let got = rebuild(&map, None, &outs, vol, v, sib_of(held, vol.len()));
            tally(&got, vol);
            let at = if v == 0 { desc as u64 } else { 0 };
            if (v == 0 && cut > desc) || v == 1 {
                assert_eq!(
                    state_at(&got, at),
                    ByteState::Inferred(Inferred::Header(HeaderSource::Directory)),
                    "{cut} {v}"
                );
            }
        }
    }
}

#[test]
fn spanned_descriptor_at_a_volume_end_needs_the_next_volume_to_start_with_a_header() {
    let a = [3u8; 40];
    let (local_a, rec_a) = zip_member(&Entry { descriptor: Some(true), ..Entry::new(b"a.bin", &a) }, 0, 4);
    let (local_b, rec_b) = zip_member(&Entry::new(b"b.txt", b"bee"), 1, 0);
    let mut disk0 = b"PK\x07\x08".to_vec();
    disk0.extend_from_slice(&local_a);
    let mut disk1 = local_b.clone();
    let cd_at = disk1.len() as u32;
    let cd = [rec_a, rec_b].concat();
    disk1.extend_from_slice(&cd);
    disk1.extend_from_slice(&end_record(1, 1, 2, 2, cd.len() as u32, cd_at));
    let vols = vec![disk0, disk1];
    let mut map = MemberMap::from_memory(&refs(&vols), "s.z01", None).unwrap();
    unread_locals(&mut map);
    assert_eq!(map.volumes, 2);
    assert_eq!(map.zip_layout, Some(zipfast::map::ZipLayout::Spanned { marker: true }));
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let desc = vol.len() as u64 - 16;
    let dir = KnownBytes { volume: 1, offset: u64::from(cd_at), bytes: &vols[1][cd_at as usize..] };
    // the volume's length, and the map places b.txt's local header at the next disk's start: the descriptor ends
    // the volume
    assert!(map.members[1].pieces[0].volume == 1 && map.members[1].pieces[0].header.start == 0);
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![dir], vol.len()));
    tally(&got, vol);
    assert_eq!(state_at(&got, desc), ByteState::Inferred(Inferred::Header(HeaderSource::Directory)));
    // without the length, the volume's end is no structure boundary
    let got = rebuild(&map, None, &outs, vol, 0, SiblingHeaders::new().held(vec![dir]));
    tally(&got, vol);
    assert_eq!(state_at(&got, desc), sibling(SiblingDoubt::DescriptorLayout));
    // nor is it when the map places no structure at the next disk's start
    let mut moved = map.clone();
    moved.members[1].pieces[0].header = 0..0;
    let got = rebuild(&moved, None, &outs, vol, 0, sib_of(vec![dir], vol.len()));
    tally(&got, vol);
    assert_eq!(state_at(&got, desc), sibling(SiblingDoubt::DescriptorLayout));
}

#[test]
fn small_per_article_ranges_match_a_whole_volume_rebuild_and_reuse_crcs() {
    let (vols, mut map, outs) = stored_rar4();
    // no part checks: every part header's CRC needs a pass over its data, and the end block's the volume's
    for m in &mut map.members {
        for p in &mut m.pieces {
            if !p.final_part {
                p.checks = MapChecks::default();
            }
        }
    }
    for v in [1u32, 3] {
        let vol = &vols[v as usize];
        let sib = sib_of(siblings(&map, &vols, v), vol.len());
        let reads = std::cell::Cell::new(0u64);
        let mut inner = held_of(&outs);
        let mut counting = |m: usize, o: u64, buf: &mut [u8]| {
            reads.set(reads.get() + 1);
            zipfast::map::HeldOutput::read_held(&mut inner, m, o, buf)
        };
        let mut rb = ContainerRebuilder::new(&map, None);
        let mut options = RebuildOptions::new().siblings(sib.clone());
        let whole = rb.rebuild(v, 0..vol.len() as u64, &mut counting, &mut options).unwrap();
        let whole_reads = reads.replace(0);
        let mut rb = ContainerRebuilder::new(&map, None);
        let mut bytes = Vec::new();
        let mut states = Vec::new();
        let article = 500u64;
        let mut at = 0;
        while at < vol.len() as u64 {
            let to = (at + article).min(vol.len() as u64);
            let got = rb.rebuild(v, at..to, &mut counting, &mut options).unwrap();
            tally(&got, vol);
            bytes.extend_from_slice(&got.bytes);
            for r in &got.regions {
                states.extend(std::iter::repeat_n(r.state.clone(), (r.range.end - r.range.start) as usize));
            }
            at = to;
        }
        let whole_states: Vec<ByteState> = whole
            .regions
            .iter()
            .flat_map(|r| std::iter::repeat_n(r.state.clone(), (r.range.end - r.range.start) as usize))
            .collect();
        assert_eq!(bytes, whole.bytes, "{v}");
        assert_eq!(states, whole_states, "{v}");
        let articles = vol.len() as u64 / article + 1;
        // each article reads its own data once, and the CRC passes run once for the set of calls, not per article
        assert!(reads.get() <= articles + 2 * whole_reads, "{v}: {} reads, whole {whole_reads}", reads.get());
    }
}

#[test]
fn zip_local_header_in_a_dead_volume_is_confirmed_by_its_article_crc() {
    let (vols, map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    let vol = &vols[0];
    let held = || sib_of(vec![directory_part(&map, &vols)], vol.len());
    let header = map.members[0].pieces[0].header.clone();
    // the article holding the local header: its CRC32 picks the one right guess
    let got = rebuild_checked(&map, &outs, vol, 0, held(), article_checks(vol, 0, 750));
    tally(&got, vol);
    for o in header.clone() {
        assert!(written(&state_at(&got, o)), "{o}");
    }
    assert!(crc_confirmed(&state_at(&got, header.start + 6)).is_some(), "{:?}", state_at(&got, header.start + 6));
    // a check that fails leaves the guesses doubtful
    let mut bad = article_checks(vol, 0, 750);
    bad[0].crc32 ^= 0x8000_0000;
    let got = rebuild_checked(&map, &outs, vol, 0, held(), bad);
    tally(&got, vol);
    assert_eq!(state_at(&got, header.start + 6), sibling(SiblingDoubt::LocalFields));
    // an article reaching past the call's range: confirmed by a pass over all of it
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(held()).checks(article_checks(vol, 0, 750));
    let got = rb.rebuild(0, 0..20, &mut held_of(&outs), &mut options).unwrap();
    assert!(got.complete_with_inferred(), "{:?}", got.missing().collect::<Vec<_>>());
    assert_eq!(&got.bytes[..], &vol[..20]);
    // an article with a byte neither rebuilt nor known cannot confirm
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(held()).checks(article_checks(vol, 0, 750));
    let got = rb.rebuild(0, 0..750, &mut HeldMembers::new(), &mut options).unwrap();
    assert_eq!(state_at(&got, header.start + 6), sibling(SiblingDoubt::LocalFields));
    // the caller's own test (a par2 slice hash) over the call's range
    let range = 0..header.end + 100;
    let real = vol[range.start as usize..range.end as usize].to_vec();
    for accept_real in [true, false] {
        let mut calls = 0;
        let mut test = |c: &zipfast::map::Candidate<'_>| {
            calls += 1;
            accept_real && c.bytes == real.as_slice()
        };
        let mut rb = ContainerRebuilder::new(&map, None);
        let mut options = RebuildOptions::new().siblings(held()).confirm(&mut test);
        let got = rb.rebuild(0, range.clone(), &mut held_of(&outs), &mut options).unwrap();
        tally(&got, vol);
        if accept_real {
            assert!(got.complete_with_inferred());
        } else {
            assert_eq!(state_at(&got, header.start + 6), sibling(SiblingDoubt::LocalFields));
        }
        assert!(calls > 0);
    }
}

#[test]
fn zip_python_style_zip64_guesses_are_confirmed_by_a_crc() {
    let big = [7u8; 100];
    let zip =
        build_zip(&[Entry { python64: true, ..Entry::new(b"big.bin", &big) }, Entry::new(b"small.txt", b"hello")]);
    let vols = vec![zip];
    let mut map = MemberMap::from_memory(&refs(&vols), "py.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    // the first candidate for the sizes is the record's (no ZIP64 in it); the check picks the saturated ones
    let got = rebuild_checked(
        &map,
        &outs,
        vol,
        0,
        sib_of(vec![directory_part(&map, &vols)], vol.len()),
        checks_over(vol, 0, &local_ranges(&map, 0)),
    );
    let t = tally(&got, vol);
    assert_eq!(t.doubtful, 0, "{t:?}");
    assert!(crc_confirmed(&state_at(&got, 18)).is_some(), "{:?}", state_at(&got, 18));
}

#[test]
fn crcs_computed_from_known_bytes_are_not_kept_for_later_calls() {
    let (vols, map, outs) = stored_rar4();
    let v = 3u32;
    let vol = &vols[v as usize];
    // info.nfo's header (no sibling has it) is known in the first call only: the end block's data CRC covers it
    let header = map.members.iter().map(|m| &m.pieces[0]).find(|p| p.volume == v && p.stream_offset == 0).unwrap();
    let known = KnownBytes {
        volume: v,
        offset: header.header.start,
        bytes: &vol[header.header.start as usize..header.header.end as usize],
    };
    let end = data_end_of(&map, v);
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib_of(siblings(&map, &vols, v), vol.len())).known(vec![known]);
    let got = rb.rebuild(v, end..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    assert!(got.complete_with_inferred(), "{:?}", got.missing().collect::<Vec<_>>());
    let mut options = RebuildOptions::new().siblings(sib_of(siblings(&map, &vols, v), vol.len()));
    let got = rb.rebuild(v, end..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    assert!(got.missing().any(|r| r.state == ByteState::Missing(Missing::Header(HeaderGap::NeedsData))));
}

#[test]
fn zip_directory_with_one_record_placing_its_header_elsewhere_is_not_used() {
    let names = ["bytesplit.zip.001", "bytesplit.zip.002", "bytesplit.zip.003", "bytesplit.zip.004"];
    let (vols, map, outs) = zip_set("zip-bytesplit", &names, None);
    let dir = directory_part(&map, &vols);
    // tiny.txt's record (the second) says its local header starts one byte later: noise.bin's header, in another
    // volume, is not rebuilt from this directory either
    let mut bad = dir.bytes.to_vec();
    let second = 46
        + u16::from_le_bytes([bad[28], bad[29]]) as usize
        + u16::from_le_bytes([bad[30], bad[31]]) as usize
        + u16::from_le_bytes([bad[32], bad[33]]) as usize;
    let off = u32::from_le_bytes(bad[second + 42..second + 46].try_into().unwrap());
    bad[second + 42..second + 46].copy_from_slice(&(off + 1).to_le_bytes());
    let held = vec![KnownBytes { volume: dir.volume, offset: dir.offset, bytes: &bad }];
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(held, vols[0].len()));
    tally(&got, &vols[0]);
    assert!(matches!(
        state_at(&got, 0),
        ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("elsewhere")
    ));
}

/// Changes byte `p` of `data` and makes up for it in the 4 bytes at `q`, so its CRC32 stays the same: CRC32 is
/// affine, and 4 bytes reach every CRC32.
fn forge_crc(data: &mut [u8], p: usize, q: usize) {
    let target = crc32fast::hash(data);
    data[p] ^= 0x01;
    data[q..q + 4].fill(0);
    let c0 = crc32fast::hash(data);
    // pivots by highest bit: (column combination, which of the 32 bits it is made of)
    let mut pivots: [Option<(u32, u32)>; 32] = [None; 32];
    for i in 0..32 {
        data[q + i / 8] ^= 1 << (i % 8);
        let (mut v, mut c) = (crc32fast::hash(data) ^ c0, 1u32 << i);
        data[q + i / 8] ^= 1 << (i % 8);
        for b in (0..32).rev() {
            if v >> b & 1 == 0 {
                continue;
            }
            match pivots[b] {
                Some((pv, pc)) => {
                    v ^= pv;
                    c ^= pc;
                }
                None => {
                    pivots[b] = Some((v, c));
                    break;
                }
            }
        }
    }
    let (mut v, mut x) = (target ^ c0, 0u32);
    for b in (0..32).rev() {
        if v >> b & 1 == 1 {
            let (pv, pc) = pivots[b].unwrap();
            v ^= pv;
            x ^= pc;
        }
    }
    data[q..q + 4].copy_from_slice(&x.to_le_bytes());
    assert_eq!(crc32fast::hash(data), target);
}

#[test]
fn sevenzip_donor_headers_are_never_confirmed_by_article_crcs() {
    // the encoded header: neither its next header (the encoded header) nor its packed stream from a donor is
    // confirmed by an article CRC32; the caller's test confirms them
    let (vols, map, outs, next, packed, packed_at) = encoded_set("enc", None);
    let last = vols.len() as u32 - 1;
    let vol = &vols[last as usize];
    let base: u64 = vols[..last as usize].iter().map(|v| v.len() as u64).sum();
    let next_at = packed_at.end - base;
    let sib = sib_of(Vec::new(), vol.len()).next_header(&next).encoded_packed(&packed);
    let packed_here = packed_at.start.max(base) - base..next_at;
    let next_here = next_at..next_at + next.len() as u64;
    for checks in [
        checks_over(vol, last, &[packed_here.clone(), next_here.clone()]),
        check_over(vol, last, packed_here.start..next_here.end),
    ] {
        let got = rebuild_checked(&map, &outs, vol, last, sib.clone(), checks);
        tally(&got, vol);
        for o in packed_here.start..next_here.end {
            assert_eq!(state_at(&got, o), sibling(SiblingDoubt::Donor), "{o}");
        }
    }
    let range = packed_here.start..next_here.end;
    let real = vol[range.start as usize..range.end as usize].to_vec();
    let mut test = |c: &zipfast::map::Candidate<'_>| c.bytes == real.as_slice();
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib.clone()).confirm(&mut test);
    let got = rb.rebuild(last, range.clone(), &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    assert!(got.complete(), "{:?}", got.regions);
    assert_eq!(state_at(&got, range.start), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)));

    // a donor packed stream changed where the decode does not look, with the article CRC32 fitted to it (the author
    // reads the public yEnc CRC32 and solves 4 bytes): still a guess
    let mut forged_any = false;
    for i in 0..packed.len() {
        let mut bad = packed.clone();
        bad[i] ^= 0x10;
        let sib = sib_of(Vec::new(), vol.len()).next_header(&next).encoded_packed(&bad);
        let at = packed_at.start + i as u64;
        if at < base {
            continue;
        }
        let o = at - base;
        let got = rebuild(&map, None, &outs, vol, last, sib.clone());
        if state_at(&got, o) != sibling(SiblingDoubt::Donor) {
            continue; // it does not decode to the stated header: refused
        }
        forged_any = true;
        let mut posted = vol.clone();
        posted[o as usize] ^= 0x10;
        let checks = check_over(&posted, last, packed_here.start..next_here.end);
        let got = rebuild_checked(&map, &outs, vol, last, sib, checks);
        assert_eq!(state_at(&got, o), sibling(SiblingDoubt::Donor), "{i}");
    }
    assert!(forged_any);
    // a wrong check confirms nothing
    let mut checks = article_checks(vol, last, 128);
    for c in &mut checks {
        c.crc32 = !c.crc32;
    }
    let got = rebuild_checked(&map, &outs, vol, last, sib, checks);
    let t = tally(&got, vol);
    assert!(t.doubtful > 0);
    assert!(doubts(&got).iter().all(|d| *d == SiblingDoubt::Donor));

    // a plain next header forged with its CRC32 kept passes the signature header, and every article CRC32 of the
    // real volume: it stays a guess
    let names = ["multi_volume.7z.001", "multi_volume.7z.002"];
    let (vols, map, outs) = sevenzip_set(&names, "7z", None);
    let (next, next_at) = next_header_bytes(&vols);
    let v = 1u32;
    let vol = &vols[1];
    let at = next_at - vols[0].len() as u64;
    let mut forged_any = false;
    for p in 1..next.len().saturating_sub(5) {
        let mut forged = next.clone();
        forge_crc(&mut forged, p, p + 1);
        let sib = sib_of(Vec::new(), vol.len()).next_header(&forged);
        let got = rebuild(&map, None, &outs, vol, v, sib.clone());
        if state_at(&got, at + p as u64) != sibling(SiblingDoubt::Donor) {
            continue; // it does not parse: refused
        }
        forged_any = true;
        assert_ne!(&got.bytes[at as usize..at as usize + next.len()], &vol[at as usize..at as usize + next.len()]);
        for size in [64usize, 512, 4096] {
            let got = rebuild_checked(&map, &outs, vol, v, sib.clone(), article_checks(vol, v, size));
            tally(&got, vol);
            assert_eq!(state_at(&got, at + p as u64), sibling(SiblingDoubt::Donor), "{p} {size}");
        }
    }
    assert!(forged_any);
    // the real next header from a donor too: an article CRC32 does not tell it from a forged one
    let sib = sib_of(Vec::new(), vol.len()).next_header(&next);
    let got = rebuild_checked(&map, &outs, vol, v, sib, article_checks(vol, v, 64));
    tally(&got, vol);
    assert_eq!(state_at(&got, at), sibling(SiblingDoubt::Donor));
}

/// Whether a check's CRC32 confirmed any byte of a rebuild.
fn any_crc_confirmed(got: &RebuiltRange) -> bool {
    got.regions.iter().any(|r| crc_confirmed(&r.state).is_some())
}

#[test]
fn zip_info_zip_extra_fields_are_never_confirmed_by_a_crc_alone() {
    // Info-ZIP's default extended timestamp and Unix ID fields: 28 bytes in the local header (13 + 15), 24 in the
    // record (9 + 15). No layout of the record's fields has the local length: the extra field is unknown
    let mut ut_local = vec![0x55, 0x54, 9, 0, 3];
    ut_local.extend_from_slice(&0x6000_0000u32.to_le_bytes());
    ut_local.extend_from_slice(&0x6000_0001u32.to_le_bytes());
    let mut ut_central = vec![0x55, 0x54, 5, 0, 3];
    ut_central.extend_from_slice(&0x6000_0000u32.to_le_bytes());
    let ux = [0x75, 0x78, 11, 0, 1, 4, 0xe8, 3, 0, 0, 4, 0xe8, 3, 0, 0];
    let local = [ut_local.as_slice(), &ux].concat();
    let central = [ut_central.as_slice(), &ux].concat();
    let names: Vec<String> = (0..8).map(|i| format!("file{i}.txt")).collect();
    let entries: Vec<Entry<'_>> = names
        .iter()
        .map(|n| Entry { local_extra: &local, central_extra: &central, ..Entry::new(n.as_bytes(), b"some data") })
        .collect();
    let vols = vec![build_zip(&entries)];
    let mut map = MemberMap::from_memory(&refs(&vols), "infozip.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let sib = || sib_of(vec![directory_part(&map, &vols)], vol.len());
    for size in [64usize, 200, 700, 4096, vol.len()] {
        let got = rebuild_checked(&map, &outs, vol, 0, sib(), article_checks(vol, 0, size));
        let t = tally(&got, vol);
        assert!(t.doubtful > 0, "{size}");
        assert!(!any_crc_confirmed(&got), "{size}: {:?}", got.regions);
    }
    // the caller's own test sees the bytes: the unknown extra field fails it
    let mut test = |c: &zipfast::map::Candidate<'_>| c.bytes == &vol[c.range.start as usize..c.range.end as usize];
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib()).confirm(&mut test);
    let got = rb.rebuild(0, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    assert!(tally(&got, vol).doubtful > 0);

    // a record with a 20-byte extra field the local header lacks, and a local ZIP64 field with saturated sizes: the
    // lengths agree by chance, and the sizes are a guess
    let other = [0x99, 0x99, 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let vols =
        vec![build_zip(&[Entry { python64: true, central_extra: &other, ..Entry::new(b"big.bin", &[7u8; 100]) }])];
    let mut map = MemberMap::from_memory(&refs(&vols), "chance.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![directory_part(&map, &vols)], vol.len()));
    tally(&got, vol);
    assert_eq!(state_at(&got, 18), sibling(SiblingDoubt::Zip64));
}

#[test]
fn zip_guess_choices_are_shared_by_every_header_of_a_check() {
    // eight Python-style ZIP64 members in one article: each header's sizes are the record's or saturated, but one
    // writer chose for all of them: 2 choices, not 2^8
    let data: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 40 + usize::from(i)]).collect();
    let names: Vec<String> = (0..8).map(|i| format!("big{i}.bin")).collect();
    let entries: Vec<Entry<'_>> =
        names.iter().zip(&data).map(|(n, d)| Entry { python64: true, ..Entry::new(n.as_bytes(), d) }).collect();
    let vols = vec![build_zip(&entries)];
    let mut map = MemberMap::from_memory(&refs(&vols), "py8.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = directory_part(&map, &vols);
    let got = rebuild_checked(&map, &outs, vol, 0, sib_of(vec![dir], vol.len()), check_over(vol, 0, 0..dir.offset));
    let t = tally(&got, vol);
    assert_eq!(t.doubtful, 0, "{t:?}");
    for m in &map.members {
        assert_eq!(crc_confirmed(&state_at(&got, m.pieces[0].header.start + 18)), Some(2));
    }
    // known bytes over one header's sizes rule out the other choice for every header
    let known = KnownBytes { volume: 0, offset: 18, bytes: &vol[18..26] };
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new()
        .siblings(sib_of(vec![dir], vol.len()))
        .checks(check_over(vol, 0, 0..dir.offset))
        .known(vec![known]);
    let got = rb.rebuild(0, 0..dir.offset, &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    let second = map.members[1].pieces[0].header.start;
    assert_eq!(crc_confirmed(&state_at(&got, second + 18)), Some(1));
    // with a described member too, its CRC32 (zeros or the value) doubles them, and the sizes take a third choice
    // (zeros): 2 x 3 = 6, still at most 16
    let mut with = entries.clone();
    with.push(Entry { descriptor: Some(true), ..Entry::new(b"streamed.txt", b"streamed data") });
    let vols = vec![build_zip(&with)];
    let mut map = MemberMap::from_memory(&refs(&vols), "py9.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = directory_part(&map, &vols);
    let got = rebuild_checked(&map, &outs, vol, 0, sib_of(vec![dir], vol.len()), check_over(vol, 0, 0..dir.offset));
    let t = tally(&got, vol);
    assert_eq!(t.doubtful, 0, "{t:?}");
    assert_eq!(crc_confirmed(&state_at(&got, 18)), Some(6));
    // the caller's test: reported as such
    let mut test = |c: &zipfast::map::Candidate<'_>| c.bytes == &vol[c.range.start as usize..c.range.end as usize];
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib_of(vec![dir], vol.len())).confirm(&mut test);
    let got = rb.rebuild(0, 0..dir.offset, &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    assert_eq!(state_at(&got, 18), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)));
}

#[test]
fn zip_many_empty_members_rebuild_over_articles_in_bounded_time() {
    // 50,000 stored members of one byte (and a few Python-style ZIP64 ones): a local header every ~40 bytes, each
    // with its own data, rebuilt over calls the article checks do not line up with. Nothing in the rebuild may be
    // quadratic in the members.
    let names: Vec<String> = (0..50_000).map(|i| format!("e{i:06}")).collect();
    let big = [9u8; 30];
    let entries: Vec<Entry<'_>> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if i % 10_000 == 5 {
                Entry { python64: true, ..Entry::new(n.as_bytes(), &big) }
            } else {
                Entry::new(n.as_bytes(), b"x")
            }
        })
        .collect();
    let vols = vec![build_zip(&entries)];
    let mut map = MemberMap::from_memory(&refs(&vols), "many.zip", None).unwrap();
    unread_locals(&mut map);
    assert_eq!(map.members.len(), 50_000);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = directory_part(&map, &vols);
    let started = std::time::Instant::now();
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib_of(vec![dir], vol.len())).checks(article_checks(
        &vol[..dir.offset as usize],
        0,
        16_000,
    ));
    let article = 384 * 1024u64;
    let mut at = 0;
    let mut confirmed = 0u64;
    while at < dir.offset {
        let to = (at + article).min(dir.offset);
        let got = rb.rebuild(0, at..to, &mut held_of(&outs), &mut options).unwrap();
        let t = tally(&got, vol);
        assert_eq!(t.doubtful, 0, "{at}: {t:?}");
        confirmed += got.len_where(|s| crc_confirmed(s).is_some());
        at = to;
    }
    let took = started.elapsed();
    assert!(confirmed > 0);
    assert!(took < std::time::Duration::from_secs(60), "{took:?}");
}

#[test]
fn zip_local_flags_that_differ_from_the_record_are_never_taken_from_it() {
    // the local header says a descriptor follows, with zero CRC and sizes; the record has flags 0 and the values.
    // Extractors read it fine.
    let vols = vec![build_zip(&[Entry { local_streamed: true, ..Entry::new(b"a.txt", b"local and record differ") }])];
    let map = MemberMap::from_memory(&refs(&vols), "mismatch.zip", None).unwrap();
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = directory_part(&map, &vols);
    let header = map.members[0].pieces[0].header.clone();
    // the walk read the local header: its fields are the local header's, certain
    assert_eq!(map.members[0].zip_local.map(|l| l.flags), Some(8));
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![dir], vol.len()));
    tally(&got, vol);
    for o in [6, 14, 18] {
        assert_eq!(state_at(&got, o), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Map)), "{o}");
    }
    // unread: the record's flags, CRC and sizes are guesses, and no check confirms them (the truth is not among
    // the choices)
    let mut unread = map.clone();
    unread_locals(&mut unread);
    for checks in [Vec::new(), check_over(vol, 0, 0..dir.offset), check_over(vol, 0, header.clone())] {
        let got = rebuild_checked(&unread, &outs, vol, 0, sib_of(vec![dir], vol.len()), checks);
        let t = tally(&got, vol);
        for o in [6, 14, 18, 22] {
            assert!(!written(&state_at(&got, o)), "{o}: {:?}", state_at(&got, o));
        }
        assert!(t.doubtful > t.doubtful_right);
    }
}

#[test]
fn two_records_that_disagree_over_one_place_are_both_refused() {
    // two directory records of one described local header with different CRC32s: the data descriptor each gives
    // differs, and neither is taken
    let e = Entry { descriptor: Some(true), ..Entry::new(b"a.bin", b"shared data") };
    let (local, rec) = zip_member(&e, 0, 0);
    let mut other = rec.clone();
    other[16] ^= 0x5a;
    let cd = [rec.clone(), other].concat();
    let mut zip = local.clone();
    let cd_at = zip.len() as u32;
    zip.extend_from_slice(&cd);
    zip.extend_from_slice(&end_record(0, 0, 2, 2, cd.len() as u32, cd_at));
    let vols = vec![zip];
    let mut map = MemberMap::from_memory(&refs(&vols), "twice.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = KnownBytes { volume: 0, offset: u64::from(cd_at), bytes: &vol[cd_at as usize..] };
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(vec![dir], vol.len()));
    tally(&got, vol);
    let desc = u64::from(cd_at) - 16;
    for o in desc..u64::from(cd_at) {
        assert!(
            matches!(&state_at(&got, o), ByteState::Missing(Missing::Header(HeaderGap::Refused(why))) if why.contains("disagree")),
            "{o}: {:?}",
            state_at(&got, o)
        );
    }
}

#[test]
fn confirmations_that_known_bytes_made_possible_are_not_kept() {
    // a described member with a ZIP64 field appended to its local extra field and its own version needed: 2 x 2 x 3
    // x 2 = 24 choices, more than a CRC32 alone may decide. Known bytes over the version needed rule one out: 12.
    let data = b"described member data";
    let cd_extra = [0x99, 0x99, 4, 0, 1, 2, 3, 4];
    let mut local_extra = cd_extra.to_vec();
    local_extra.extend_from_slice(&1u16.to_le_bytes());
    local_extra.extend_from_slice(&16u16.to_le_bytes());
    local_extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
    local_extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
    let e = Entry {
        descriptor: Some(true),
        local_extra: &local_extra,
        central_extra: &cd_extra,
        ..Entry::new(b"d.bin", data)
    };
    let vols = vec![build_zip(&[e])];
    let mut map = MemberMap::from_memory(&refs(&vols), "known.zip", None).unwrap();
    unread_locals(&mut map);
    let outs = outputs(&map, &vols, |_| None);
    let vol = &vols[0];
    let dir = directory_part(&map, &vols);
    let checks = check_over(vol, 0, 0..dir.offset);
    let sib = || sib_of(vec![dir], vol.len());
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib()).checks(checks.clone());
    let got = rb.rebuild(0, 0..dir.offset, &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    assert_eq!(state_at(&got, 14), sibling(SiblingDoubt::Descriptor), "24 choices");
    let known = KnownBytes { volume: 0, offset: 4, bytes: &vol[4..6] };
    let mut options = RebuildOptions::new().siblings(sib()).checks(checks.clone()).known(vec![known]);
    let got = rb.rebuild(0, 0..dir.offset, &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    assert_eq!(crc_confirmed(&state_at(&got, 14)), Some(12));
    // the same check in a later call without the known bytes: 24 choices again
    let mut options = RebuildOptions::new().siblings(sib()).checks(checks);
    let got = rb.rebuild(0, 0..dir.offset, &mut held_of(&outs), &mut options).unwrap();
    tally(&got, vol);
    assert_eq!(state_at(&got, 14), sibling(SiblingDoubt::Descriptor));
}

#[test]
fn inferred_bytes_are_written_but_not_counted_rebuilt() {
    let (vols, map, outs) = stored_rar4();
    let vol = &vols[1];
    let got = rebuild(&map, None, &outs, vol, 1, sib_of(siblings(&map, &vols, 1), vol.len()));
    let t = tally(&got, vol);
    // the signature is the format's; the main, file and end headers are the siblings'
    assert_eq!(state_at(&got, 0), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Fixed)));
    assert_eq!(state_at(&got, 7), ByteState::Inferred(Inferred::Header(HeaderSource::Sibling)));
    assert!(t.inferred > 0);
    assert!(!got.complete() && got.complete_with_inferred());
    assert_eq!(got.inferred_len(), t.inferred);
    assert_eq!(got.rebuilt_len(), t.rebuilt);
    assert_eq!(got.written_len(), t.rebuilt + t.inferred);
    // the caller's test passes the range: every inferred byte is rebuilt
    let real = vol.clone();
    let mut test = |c: &zipfast::map::Candidate<'_>| c.bytes == &real[c.range.start as usize..c.range.end as usize];
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib_of(siblings(&map, &vols, 1), vol.len())).confirm(&mut test);
    let got = rb.rebuild(1, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    let t = tally(&got, vol);
    assert_eq!((t.inferred, t.doubtful), (0, 0), "{t:?}");
    assert_eq!(t.rebuilt, vol.len() as u64);
    assert!(got.complete());
    assert_eq!(state_at(&got, 7), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)));
    // a test that passes nothing leaves them inferred
    let mut reject = |_: &zipfast::map::Candidate<'_>| false;
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options = RebuildOptions::new().siblings(sib_of(siblings(&map, &vols, 1), vol.len())).confirm(&mut reject);
    let got = rb.rebuild(1, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    assert_eq!(tally(&got, vol).inferred, t_inferred_before(&map, &vols, &outs));
}

/// How many bytes of `stored_rar4`'s volume 1 are inferred without a test.
fn t_inferred_before(map: &MemberMap, vols: &[Vec<u8>], outs: &[Vec<u8>]) -> u64 {
    let vol = &vols[1];
    tally(&rebuild(map, None, outs, vol, 1, sib_of(siblings(map, vols, 1), vol.len())), vol).inferred
}

/// Checks only that no rebuilt byte differs from the volume: in a hostile set inferred bytes may.
fn rebuilt_right(got: &RebuiltRange, volume: &[u8]) {
    for r in &got.regions {
        if let ByteState::Rebuilt(how) = &r.state {
            let bytes =
                &got.bytes[(r.range.start - got.range.start) as usize..(r.range.end - got.range.start) as usize];
            assert_eq!(bytes, &volume[r.range.start as usize..r.range.end as usize], "{:?} ({how:?})", r.range);
        }
    }
}

#[test]
fn a_rar4_signature_the_walk_found_past_the_start_is_never_rebuilt() {
    let (vols, honest, _) = stored_rar4();
    assert!(honest.signatures.iter().all(|s| *s == Some(0)), "{:?}", honest.signatures);
    // A hostile set: the siblings' main headers 7 bytes longer (left-over bytes inside their declared size), and
    // volume 1 with 7 junk bytes before its signature, so its first file header lies where the siblings' main
    // header ends.
    let k = 7usize;
    let mut hostile = vols.clone();
    for (j, vol) in hostile.iter_mut().enumerate() {
        if j == 1 {
            let mut x = vec![0x55u8; k];
            x.extend_from_slice(vol);
            *vol = x;
            continue;
        }
        let mut main = vol[7..20].to_vec();
        let size = u16::from_le_bytes([main[5], main[6]]) + k as u16;
        main[5..7].copy_from_slice(&size.to_le_bytes());
        main.extend(vec![0; k]);
        reseal(&mut main);
        let mut x = vol[..7].to_vec();
        x.extend(main);
        x.extend_from_slice(&vol[20..]);
        *vol = x;
    }
    let map = MemberMap::from_memory(&refs(&hostile), "stored.part1.rar", None).unwrap();
    assert_eq!(map.signatures.get(1), Some(&Some(k as u64)));
    assert_eq!(map.signatures.first(), Some(&Some(0)));
    let outs = outputs(&map, &hostile, |_| None);
    let vol = &hostile[1];
    let got = rebuild(&map, None, &outs, vol, 1, sib_of(siblings(&map, &hostile, 1), vol.len()));
    rebuilt_right(&got, vol);
    // the signature and main header are written where the siblings' layout puts them, as inferred bytes only
    assert_eq!(state_at(&got, 0), ByteState::Inferred(Inferred::Header(HeaderSource::Sibling)));
    assert_ne!(&got.bytes[..k], &vol[..k]);
}

#[test]
fn a_spanning_signature_the_walk_did_not_read_is_inferred() {
    let (vols, mut map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    assert_eq!(map.zip_layout, Some(zipfast::map::ZipLayout::Spanned { marker: true }));
    let vol = &vols[0];
    let held = || {
        let mut held = siblings(&map, &vols, 0);
        held.push(directory_part(&map, &vols));
        held
    };
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(held(), vol.len()));
    assert_eq!(state_at(&got, 0), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Fixed)));
    // as a map would have it whose walk did not see the marker: the layout alone implies it
    let held = held();
    map.zip_layout = Some(zipfast::map::ZipLayout::Spanned { marker: false });
    let got = rebuild(&map, None, &outs, vol, 0, sib_of(held, vol.len()));
    tally(&got, vol);
    assert_eq!(state_at(&got, 0), ByteState::Inferred(Inferred::Header(HeaderSource::Fixed)));
}

/// A live map of a whole set: every volume's bytes given at once, with their lengths.
fn live_map(vols: &[Vec<u8>]) -> MemberMap {
    use zipfast::map::{ArticleBuffer, ZipLiveMap, ZipLiveOptions, ZipLiveWait};
    let mut articles = ArticleBuffer::new(1 << 30);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    for (v, b) in vols.iter().enumerate() {
        articles.insert(v as u32, 0, b).unwrap();
        live.set_volume_len(v as u32, b.len() as u64).unwrap();
    }
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done, "{status:?}");
    live.map()
}

#[test]
fn a_live_zip_map_rebuilds_headers_as_the_directory_walk_does() {
    let sets: [(&str, &[&str]); 3] = [
        ("zip-split", &["stored.z01", "stored.z02", "stored.zip"]),
        ("zip-bytesplit", &["bytesplit.zip.001", "bytesplit.zip.002", "bytesplit.zip.003", "bytesplit.zip.004"]),
        ("zip-rename", &["plain.zip"]),
    ];
    for (dir, names) in sets {
        let vols = read_set(dir, names);
        let walked = MemberMap::from_memory(&refs(&vols), names[0], None).unwrap();
        let live = live_map(&vols);
        // the same layout, local header offsets and walked local headers
        assert_eq!(live.zip_layout, walked.zip_layout, "{dir}");
        assert_eq!(live.members.len(), walked.members.len());
        for (l, w) in live.members.iter().zip(&walked.members) {
            assert!(l.zip_local.is_some(), "{dir}: the live walk reads every local header");
            assert_eq!(l.zip_local, w.zip_local, "{dir}");
            assert_eq!(l.pieces.first().map(|p| p.header.clone()), w.pieces.first().map(|p| p.header.clone()));
        }
        let outs = outputs(&walked, &vols, |_| None);
        for v in 0..vols.len() as u32 {
            let vol = &vols[v as usize];
            let mut held = siblings(&live, &vols, v);
            held.push(directory_part(&live, &vols));
            let got = rebuild(&live, None, &outs, vol, v, sib_of(held.clone(), vol.len()));
            let t = tally(&got, vol);
            assert_eq!(t.doubtful, t.doubtful_right, "{dir} {v}: {t:?}");
            // the walked local headers' fixed fields are certain
            for r in local_ranges(&live, v) {
                if (r.start > 0 || v == 0) && r.end - r.start >= 30 {
                    assert_eq!(state_at(&got, r.start + 4), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Map)));
                }
            }
            // and the same bytes as from the directory walk's map
            let other = rebuild(&walked, None, &outs, vol, v, sib_of(held, vol.len()));
            assert_eq!(got.bytes, other.bytes, "{dir} {v}");
            assert_eq!(got.regions, other.regions, "{dir} {v}");
        }
    }
}

/// One stored member as the directory has it (method 0, CRC32 and size of `output`), whose local header names
/// `local_method` and `local_flags`, over data of the same length that is not `output`.
fn disagreeing_zip(output: &[u8], data: &[u8], local_method: u16, local_flags: u16) -> Vec<u8> {
    assert_eq!(output.len(), data.len());
    let crc = crc32fast::hash(output);
    let n = data.len() as u32;
    let name = b"f.bin";
    let mut out = b"PK\x03\x04".to_vec();
    for f in [20u16, local_flags, local_method, 0x6000, 0x5821] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    for f in [crc, n, n] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let cd_at = out.len() as u32;
    let mut cd = b"PK\x01\x02".to_vec();
    for f in [0x031eu16, 20, 0, 0, 0x6000, 0x5821] {
        cd.extend_from_slice(&f.to_le_bytes());
    }
    for f in [crc, n, n] {
        cd.extend_from_slice(&f.to_le_bytes());
    }
    for f in [name.len() as u16, 0, 0, 0, 0] {
        cd.extend_from_slice(&f.to_le_bytes());
    }
    cd.extend_from_slice(&0x81a4_0000u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(name);
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    for f in [0u16, 0, 1, 1] {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn stored_data_under_a_local_header_naming_another_method_is_never_rebuilt() {
    use zipfast::map::{ArticleBuffer, OutputMapping, ZipLiveMap, ZipLiveOptions};
    let output = vec![b'A'; 64];
    let data: Vec<u8> = (0..64u8).collect();
    // the local header says Deflate; or it says encrypted; or it agrees with the directory (then the data is the
    // output, here)
    for (method, flags, agrees) in [(8u16, 0u16, false), (0, 1, false), (0, 0, true)] {
        let body = if agrees { &output } else { &data };
        let vol = disagreeing_zip(&output, body, method, flags);
        let map = MemberMap::from_memory(&[vol.as_slice()], "x.zip", None).unwrap();
        let m = &map.members[0];
        assert_eq!(m.zip_local.map(|l| (l.method, l.flags)), Some((method, flags)));
        let mut rb = ContainerRebuilder::new(&map, None);
        let mut held = HeldMembers::new().with(0, &output, None);
        let got = rb.rebuild(0, 0..vol.len() as u64, &mut held, &mut RebuildOptions::new()).unwrap();
        tally(&got, &vol);
        let plain: u64 = got
            .regions
            .iter()
            .filter(|r| r.state == ByteState::Rebuilt(Rebuilt::Plain))
            .map(|r| r.range.end - r.range.start)
            .sum();
        // the live walk refuses such a set; the directory walk's map maps its data to no output
        let mut articles = ArticleBuffer::new(1 << 20);
        articles.insert(0, 0, &vol).unwrap();
        let mut live = ZipLiveMap::new(ZipLiveOptions::new());
        live.set_volume_len(0, vol.len() as u64).unwrap();
        let walked = live.advance(&mut articles);
        if agrees {
            assert_eq!(m.mapping, OutputMapping::Direct);
            assert_eq!(plain, 64);
            assert!(walked.is_ok());
        } else {
            assert_eq!(m.mapping, OutputMapping::None, "method {method} flags {flags}");
            assert_eq!(plain, 0);
            assert!(walked.is_err(), "method {method} flags {flags}: {walked:?}");
        }
    }
}

#[test]
fn the_callers_test_runs_after_article_crcs_picked_in_the_same_call() {
    let (vols, map, outs) = zip_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"], None);
    let vol = &vols[0];
    let mut held = siblings(&map, &vols, 0);
    held.push(directory_part(&map, &vols));
    // the article CRC32s alone pick the guesses: inferred
    let got = rebuild_checked(&map, &outs, vol, 0, sib_of(held.clone(), vol.len()), article_checks(vol, 0, 256));
    let t = tally(&got, vol);
    assert!(got.regions.iter().any(|r| crc_confirmed(&r.state).is_some()));
    assert_eq!(t.doubtful, 0);
    assert!(!got.complete() && got.complete_with_inferred());
    // with the caller's test too, in the same call: everything rebuilt
    let real = vol.clone();
    let mut test = |c: &zipfast::map::Candidate<'_>| c.bytes == &real[c.range.start as usize..c.range.end as usize];
    let mut rb = ContainerRebuilder::new(&map, None);
    let mut options =
        RebuildOptions::new().siblings(sib_of(held, vol.len())).checks(article_checks(vol, 0, 256)).confirm(&mut test);
    let got = rb.rebuild(0, 0..vol.len() as u64, &mut held_of(&outs), &mut options).unwrap();
    let t = tally(&got, vol);
    assert_eq!((t.inferred, t.doubtful), (0, 0), "{t:?}");
    assert!(got.complete());
}

/// A live map of the volumes given so far (their lengths known), with the walk where it stopped.
fn live_map_so_far(vols: &[Vec<u8>]) -> MemberMap {
    use zipfast::map::{ArticleBuffer, ZipLiveMap, ZipLiveOptions, ZipLiveWait};
    let mut articles = ArticleBuffer::new(1 << 30);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    for (v, b) in vols.iter().enumerate() {
        articles.insert(v as u32, 0, b).unwrap();
        live.set_volume_len(v as u32, b.len() as u64).unwrap();
    }
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Bytes { .. }), "{status:?}");
    live.map()
}

/// Every header byte (no member's) of a rebuild is missing.
fn no_headers(got: &RebuiltRange) -> bool {
    got.regions.iter().filter(|r| r.member.is_none()).all(|r| matches!(r.state, ByteState::Missing(_)))
}

#[test]
fn a_live_map_mid_walk_rebuilds_headers_only_once_its_layout_is_known() {
    // a byte split before its end record: no layout, so no headers (the data still is)
    let names = ["bytesplit.zip.001", "bytesplit.zip.002", "bytesplit.zip.003", "bytesplit.zip.004"];
    let vols = read_set("zip-bytesplit", &names);
    let map = live_map_so_far(&vols[..2]);
    assert_eq!(map.zip_layout, None);
    let outs = outputs(&map, &vols, |_| None);
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(siblings(&map, &vols[..2], 0), vols[0].len()));
    tally(&got, &vols[0]);
    assert!(no_headers(&got));
    assert!(got.missing().any(|r| matches!(&r.state, ByteState::Missing(Missing::Header(HeaderGap::Refused(_))))));
    // a single zip before its end record: the same
    let single = read_set("zip-rename", &["plain.zip"]);
    let cut = vec![single[0][..single[0].len() - 30].to_vec()];
    let map = live_map_so_far(&cut);
    assert_eq!(map.zip_layout, None);
    // an Info-ZIP split read up to its last volume: spanned, from the signature the walk read
    let vols = read_set("zip-split", &["stored.z01", "stored.z02", "stored.zip"]);
    let map = live_map_so_far(&vols[..2]);
    assert_eq!(map.zip_layout, Some(zipfast::map::ZipLayout::Spanned { marker: true }));
    let outs = outputs(&map, &vols, |_| None);
    // no directory held yet: nothing to place local headers by, and nothing wrong
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(siblings(&map, &vols[..2], 0), vols[0].len()));
    tally(&got, &vols[0]);
    assert!(no_headers(&got));
    // the directory held before the walk reached it: its records do not yet agree with what the map knows (the walk
    // has not reconciled their attributes), so they are refused; once the walk is done they are used
    let mut held = siblings(&map, &vols[..2], 0);
    let full = live_map(&vols);
    held.push(directory_part(&full, &vols));
    let got = rebuild(&map, None, &outs, &vols[0], 0, sib_of(held.clone(), vols[0].len()));
    tally(&got, &vols[0]);
    assert!(matches!(state_at(&got, 8), ByteState::Missing(Missing::Header(HeaderGap::Refused(_)))));
    let got = rebuild(&full, None, &outs, &vols[0], 0, sib_of(held, vols[0].len()));
    tally(&got, &vols[0]);
    assert_eq!(state_at(&got, 0), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Fixed)));
    assert_eq!(state_at(&got, 8), ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Map)));
}

/// A WinZip AES-256 AE-2 stored member over `data`, with the salt bytes 0x42.
fn aes_zip(data: &[u8], password: &str) -> Vec<u8> {
    use std::io::Cursor;
    use zipfast::zip::write::{
        AesStrength, AesVariant, DosDateTime, EntryName, EntryOptions, InputLength, Method, Permissions,
        WinZipAesRequest, WriterOptions, ZipStreamWriter,
    };
    let mut writer = ZipStreamWriter::new(Vec::new(), WriterOptions::default()).unwrap();
    let options = EntryOptions {
        name: EntryName::Utf8("v.bin"),
        method: Method::Stored,
        modified: DosDateTime::default(),
        extended_mtime: None,
        permissions: Permissions::new(0o644).unwrap(),
        comment: b"",
    };
    let req = WinZipAesRequest::new(password, AesStrength::Aes256, AesVariant::Ae2).unwrap();
    let len = InputLength::Exact(data.len() as u64);
    writer
        .add_winzip_aes_file(options, &mut Cursor::new(data), len, req, |s| {
            s.fill(0x42);
            Ok(())
        })
        .unwrap();
    writer.finish().unwrap().sink
}

/// Where the WinZip AES field's body starts in the extra field of the header at `header` (local: 30 fixed bytes,
/// directory: 46).
fn aes_field(zip: &[u8], header: usize, fixed: usize) -> usize {
    let (name_at, extra_at) = if fixed == 30 { (26, 28) } else { (28, 30) };
    let name_len = u16::from_le_bytes([zip[header + name_at], zip[header + name_at + 1]]) as usize;
    let extra_len = u16::from_le_bytes([zip[header + extra_at], zip[header + extra_at + 1]]) as usize;
    let extra = header + fixed + name_len..header + fixed + name_len + extra_len;
    let mut p = extra.start;
    while p + 4 <= extra.end {
        let id = u16::from_le_bytes([zip[p], zip[p + 1]]);
        let len = u16::from_le_bytes([zip[p + 2], zip[p + 3]]) as usize;
        if id == 0x9901 {
            return p;
        }
        p += 4 + len;
    }
    panic!("no AES field");
}

#[test]
fn stored_aes_data_under_a_disagreeing_local_aes_field_is_never_rebuilt() {
    use zipfast::map::{ArticleBuffer, OutputMapping, ZipLiveMap, ZipLiveOptions};
    const PW: &str = "pw";
    let n = 4000usize;
    // the output the local header's real method (Deflate) would give: y; the stored bytes: a deflate stream of y
    let y: Vec<u8> = (0..n).map(|i| (i % 7) as u8).collect();
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut enc, &y).unwrap();
    let mut d = enc.finish().unwrap();
    d.resize(n, 0x5a);
    let honest = aes_zip(&d, PW);
    let cd = (0..honest.len() - 4).rev().find(|&i| honest[i..].starts_with(b"PK\x01\x02")).unwrap();
    let local_field = aes_field(&honest, 0, 30);
    let cd_field = aes_field(&honest, cd, 46);
    // (what, a byte to set: offset and value)
    let cases: [(&str, Option<(usize, u8)>); 5] = [
        ("agrees", None),
        // the local field's real method Deflate, the directory's Stored (the reviewer's repro)
        ("local real method", Some((local_field + 9, 8))),
        // the local field's strength AES-128, the directory's AES-256
        ("local strength", Some((local_field + 8, 1))),
        // an AES field in the directory only (the local one renamed)
        ("directory only", Some((local_field, 0x02))),
        // an AES field in the local header only
        ("local only", Some((cd_field, 0x02))),
    ];
    // every rebuilt byte right, whatever output is held; and how many are AES ciphertext
    let check = |map: &MemberMap, zip: &[u8], what: &str, outs: &[&Vec<u8>]| -> u64 {
        let mut counter = 0;
        let mut rb = ContainerRebuilder::new(map, Some(PW));
        for &out in outs {
            let mut held = HeldMembers::new().with(0, out, None);
            let got = rb.rebuild(0, 0..zip.len() as u64, &mut held, &mut RebuildOptions::default()).unwrap();
            for r in &got.regions {
                if let ByteState::Rebuilt(how) = &r.state {
                    let bytes = &got.bytes[r.range.start as usize..r.range.end as usize];
                    assert_eq!(bytes, &zip[r.range.start as usize..r.range.end as usize], "{what}: {how:?}");
                    if *how == Rebuilt::Counter {
                        counter += r.range.end - r.range.start;
                    }
                }
            }
        }
        counter
    };
    for (what, patch) in cases {
        let mut zip = honest.clone();
        if let Some((at, value)) = patch {
            zip[at] = value;
        }
        let map = MemberMap::from_memory(&[&zip], "a.zip", None).unwrap();
        // held: the output the directory says (d itself, stored), or, where the headers disagree, what a reader of
        // the local header gets
        let outs: &[&Vec<u8>] = if what == "agrees" { &[&d] } else { &[&d, &y] };
        let counter = check(&map, &zip, what, outs);
        // the live walk of the same bytes (it stops at the encrypted member whose sizes a descriptor holds, or
        // refuses the set): never more
        let mut articles = ArticleBuffer::new(1 << 20);
        articles.insert(0, 0, &zip).unwrap();
        let mut live = ZipLiveMap::new(ZipLiveOptions::new());
        live.set_volume_len(0, zip.len() as u64).unwrap();
        let live_counter = match live.advance(&mut articles) {
            Ok(_) => check(&live.map(), &zip, what, outs),
            Err(_) => 0,
        };
        if what == "agrees" {
            assert!(matches!(map.members[0].mapping, OutputMapping::Counter { .. }), "{what}");
            assert_eq!(counter, n as u64, "{what}");
        } else {
            // the directory walk's map takes the data as nothing's ciphertext
            assert_eq!(map.members[0].mapping, OutputMapping::None, "{what}");
            assert_eq!((counter, live_counter), (0, 0), "{what}");
        }
    }
}
