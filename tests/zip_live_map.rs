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

//! The live ZIP map (`ZipLiveMap`): split and single ZIPs walked from their local headers as the bytes arrive.

use std::collections::BTreeMap;
use std::io::Write;
use zipfast::map::*;

// ---- Building archives ----

#[derive(Clone, Copy, Debug, PartialEq)]
enum Desc {
    None,
    Signed,
    Unsigned,
    Signed64,
    Unsigned64,
}

#[derive(Clone)]
struct Spec {
    name: String,
    data: Vec<u8>,
    method: u16,
    desc: Desc,
    /// a ZIP64 extra field in the local header (sizes as sentinels)
    zip64: bool,
    /// extra flag bits
    flags: u16,
    /// with a descriptor, fill the local header's sizes and CRC anyway
    local_sizes: bool,
}

fn spec(name: &str, data: Vec<u8>, method: u16) -> Spec {
    Spec { name: name.into(), data, method, desc: Desc::None, zip64: false, flags: 0, local_sizes: false }
}

impl Spec {
    fn desc(mut self, desc: Desc) -> Self {
        self.desc = desc;
        self.zip64 |= matches!(desc, Desc::Signed64 | Desc::Unsigned64);
        self
    }
}

/// Text-like bytes that Deflate shrinks by about half.
fn text(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b"etaoin shrdlu\ncmfwyp"[(x % 20) as usize]
        })
        .collect()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Alter {
    None,
    Name(usize),
    Method(usize),
    Crc(usize),
    Packed(usize),
    Size(usize),
    Offset(usize),
    Count,
    Drop(usize),
    Extra,
    Duplicate(usize),
}

struct Built {
    stream: Vec<u8>,
    volumes: Vec<Vec<u8>>,
    /// absolute offset of each local header
    locals: Vec<usize>,
    /// absolute offset of each member's data, and its packed length
    data: Vec<(usize, usize)>,
}

/// Writes the members as one stream and cuts it at `cuts` (absolute offsets), with central directory offsets per
/// disk as a split set has them.
fn build(specs: &[Spec], cuts: &[usize], marker: bool, alter: Alter) -> Built {
    let at = |abs: usize| -> (u32, u32) {
        let disk = cuts.iter().filter(|&&c| c <= abs).count();
        let start = if disk == 0 { 0 } else { cuts[disk - 1] };
        (disk as u32, (abs - start) as u32)
    };
    let mut out = Vec::new();
    if marker {
        out.extend(b"PK\x07\x08");
    }
    let mut locals = Vec::new();
    let mut data = Vec::new();
    let mut packeds = Vec::new();
    for s in specs {
        let packed = if s.method == 8 { deflate(&s.data) } else { s.data.clone() };
        let crc = crc32fast::hash(&s.data);
        let descriptor = s.desc != Desc::None;
        let flags = s.flags | if descriptor { 8 } else { 0 };
        let fill = !descriptor || s.local_sizes;
        locals.push(out.len());
        out.extend(b"PK\x03\x04");
        out.extend(if s.zip64 { 45u16 } else { 20u16 }.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(s.method.to_le_bytes());
        out.extend(0x6000u16.to_le_bytes());
        out.extend(0x5a21u16.to_le_bytes());
        out.extend(if fill { crc } else { 0 }.to_le_bytes());
        let (c, u) = if s.zip64 {
            (u32::MAX, u32::MAX)
        } else if fill {
            (packed.len() as u32, s.data.len() as u32)
        } else {
            (0, 0)
        };
        out.extend(c.to_le_bytes());
        out.extend(u.to_le_bytes());
        out.extend((s.name.len() as u16).to_le_bytes());
        let extra: Vec<u8> = if s.zip64 {
            let (size, packed) = if fill { (s.data.len() as u64, packed.len() as u64) } else { (0, 0) };
            [&[1u8, 0, 16, 0][..], &size.to_le_bytes(), &packed.to_le_bytes()].concat()
        } else {
            Vec::new()
        };
        out.extend((extra.len() as u16).to_le_bytes());
        out.extend(s.name.as_bytes());
        out.extend(&extra);
        data.push((out.len(), packed.len()));
        out.extend(&packed);
        let (p, n) = (packed.len() as u64, s.data.len() as u64);
        match s.desc {
            Desc::None => {}
            Desc::Signed | Desc::Unsigned => {
                if s.desc == Desc::Signed {
                    out.extend(b"PK\x07\x08");
                }
                out.extend(crc.to_le_bytes());
                out.extend((p as u32).to_le_bytes());
                out.extend((n as u32).to_le_bytes());
            }
            Desc::Signed64 | Desc::Unsigned64 => {
                if s.desc == Desc::Signed64 {
                    out.extend(b"PK\x07\x08");
                }
                out.extend(crc.to_le_bytes());
                out.extend(p.to_le_bytes());
                out.extend(n.to_le_bytes());
            }
        }
        packeds.push(packed);
    }
    let cd_abs = out.len();
    let mut order: Vec<usize> = (0..specs.len()).collect();
    match alter {
        Alter::Drop(i) => order.retain(|&j| j != i),
        Alter::Duplicate(i) => order.push(i),
        Alter::Extra => order.push(usize::MAX),
        _ => {}
    }
    for &j in &order {
        let (s, packed, local) =
            if j == usize::MAX { (&specs[0], &packeds[0], cd_abs) } else { (&specs[j], &packeds[j], locals[j]) };
        let flags = s.flags | if s.desc != Desc::None { 8 } else { 0 };
        let mut crc = crc32fast::hash(&s.data);
        let mut method = s.method;
        let mut size = s.data.len() as u64;
        let mut psize = packed.len() as u64;
        let (disk, mut offset) = at(local);
        let mut name = s.name.clone().into_bytes();
        match alter {
            Alter::Name(i) if i == j => *name.last_mut().unwrap() ^= 0x20,
            Alter::Method(i) if i == j => method = if method == 8 { 0 } else { 8 },
            Alter::Crc(i) if i == j => crc ^= 1,
            Alter::Packed(i) if i == j => psize += 1,
            Alter::Size(i) if i == j => size += 1,
            Alter::Offset(i) if i == j => offset += 1,
            _ => {}
        }
        out.extend(b"PK\x01\x02");
        out.extend(0x031Eu16.to_le_bytes());
        out.extend(if s.zip64 { 45u16 } else { 20u16 }.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(method.to_le_bytes());
        out.extend(0x6000u16.to_le_bytes());
        out.extend(0x5a21u16.to_le_bytes());
        out.extend(crc.to_le_bytes());
        let extra: Vec<u8> = if s.zip64 {
            out.extend(u32::MAX.to_le_bytes());
            out.extend(u32::MAX.to_le_bytes());
            [&[1u8, 0, 16, 0][..], &size.to_le_bytes(), &psize.to_le_bytes()].concat()
        } else {
            out.extend((psize as u32).to_le_bytes());
            out.extend((size as u32).to_le_bytes());
            Vec::new()
        };
        out.extend((name.len() as u16).to_le_bytes());
        out.extend((extra.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend((disk as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend((0o100644u32 << 16).to_le_bytes());
        out.extend(offset.to_le_bytes());
        out.extend(&name);
        out.extend(&extra);
    }
    let cd_size = out.len() - cd_abs;
    let (cd_disk, cd_off) = at(cd_abs);
    let last = cuts.len() as u16;
    let mut total = order.len() as u16;
    if alter == Alter::Count {
        total += 1;
    }
    out.extend(b"PK\x05\x06");
    out.extend(last.to_le_bytes());
    out.extend((cd_disk as u16).to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend((cd_size as u32).to_le_bytes());
    out.extend(cd_off.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    let mut volumes = Vec::new();
    let mut start = 0;
    for &c in cuts.iter().chain(std::iter::once(&out.len())) {
        volumes.push(out[start..c].to_vec());
        start = c;
    }
    Built { stream: out, volumes, locals, data }
}

// ---- Driving ----

fn insert_all(articles: &mut ArticleBuffer, volumes: &[Vec<u8>]) {
    for (v, bytes) in volumes.iter().enumerate() {
        articles.insert(v as u32, 0, bytes).unwrap();
    }
}

fn set_lens(live: &mut ZipLiveMap, volumes: &[Vec<u8>]) {
    for (v, bytes) in volumes.iter().enumerate() {
        live.set_volume_len(v as u32, bytes.len() as u64).unwrap();
    }
}

/// Decodes member `index` with a FeedDecoder from a buffer holding `volumes` (absent volumes: empty), checking its CRC.
fn decode(map: &MemberMap, index: usize, volumes: &[Vec<u8>]) -> Vec<u8> {
    let mut articles = ArticleBuffer::new(1 << 30);
    for (v, bytes) in volumes.iter().enumerate() {
        if !bytes.is_empty() {
            articles.insert(v as u32, 0, bytes).unwrap();
        }
    }
    let mut decoder = FeedDecoder::new(map, index, FeedOptions::new(None)).unwrap();
    let mut out = Vec::new();
    for _ in 0..10_000 {
        let status = decoder.run(&mut articles, &mut out).unwrap();
        if status.done {
            assert_eq!(status.crc_ok, Some(true), "member {index}");
            return out;
        }
        assert!(status.more, "member {index} stopped short: {status:?}");
    }
    panic!("member {index} did not finish");
}

fn walk_all(volumes: &[Vec<u8>]) -> (ZipLiveMap, ZipLiveStatus) {
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, volumes);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    set_lens(&mut live, volumes);
    let status = live.advance(&mut articles).unwrap();
    (live, status)
}

#[derive(Default)]
struct Outs(BTreeMap<usize, Vec<u8>>);

impl StreamedSink for Outs {
    fn write(&mut self, member: usize, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        let out = self.0.entry(member).or_default();
        assert_eq!(out.len() as u64, offset, "streamed output in order");
        out.extend_from_slice(bytes);
        Ok(())
    }
}

fn three_deflated() -> Vec<Spec> {
    vec![
        spec("one.txt", text(30_000, 1), 8),
        spec("dir/two.txt", text(50_000, 2), 8),
        spec("three.bin", text(20_000, 3), 8),
    ]
}

/// Cuts every `size` bytes, keeping the end records in the last volume.
fn cuts_every(len: usize, size: usize) -> Vec<usize> {
    let mut cuts: Vec<usize> = (1..).map(|i| i * size).take_while(|&c| c + 200 < len).collect();
    cuts.retain(|&c| c < len - 100);
    cuts
}

// ---- Tests ----

#[test]
fn split_deflate_fed_article_by_article() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    assert!(cuts.len() >= 3, "a set of several volumes");
    let set = build(&specs, &cuts, true, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    let starts: Vec<usize> = std::iter::once(0).chain(cuts.iter().copied()).collect();
    let mut decoded = vec![false; specs.len()];
    let last = set.volumes.len() - 1;
    for (v, bytes) in set.volumes.iter().enumerate() {
        // the yEnc header gives the file's size with its first article
        live.set_volume_len(v as u32, bytes.len() as u64).unwrap();
        for chunk_at in (0..bytes.len()).step_by(3_000) {
            let end = (chunk_at + 3_000).min(bytes.len());
            articles.insert(v as u32, chunk_at as u64, &bytes[chunk_at..end]).unwrap();
            let status = live.advance(&mut articles).unwrap();
            // every local header whose bytes have all arrived is listed, and no other
            let held = starts[v] + end;
            let headers = set.locals.iter().zip(&specs).filter(|(l, s)| **l + 30 + s.name.len() <= held).count();
            assert_eq!(status.members, headers, "volume {v} up to {end}");
            let map = live.map();
            assert!(!map.complete || v == last);
            for (i, m) in map.members.iter().enumerate() {
                // listed complete (placed) and its bytes all arrived
                if m.complete && !decoded[i] && set.data[i].0 + set.data[i].1 <= held {
                    let mut held_volumes = set.volumes[..=v].to_vec();
                    held_volumes[v].truncate(end);
                    assert_eq!(decode(&map, i, &held_volumes), specs[i].data, "member {i}");
                    decoded[i] = true;
                    if v < last {
                        assert!(i < specs.len());
                    }
                }
            }
        }
        if v + 1 == last {
            assert!(decoded[0] && decoded[1], "the first members decode before the last volume exists");
        }
    }
    assert!(decoded.iter().all(|d| *d));
    let status = live.status().clone();
    assert_eq!(status.wait, ZipLiveWait::Done);
    assert_eq!(status.part, WalkPart::Done);
    // the walked map is the directory map
    let live_map = live.map();
    let refs: Vec<&[u8]> = set.volumes.iter().map(Vec::as_slice).collect();
    let dir_map = MemberMap::from_memory(&refs, "set.z01", None).unwrap();
    assert!(live_map.complete);
    assert_eq!(live_map.volumes, dir_map.volumes);
    assert_eq!(live_map.members.len(), dir_map.members.len());
    for (a, b) in live_map.members.iter().zip(&dir_map.members) {
        assert_eq!(a.name, b.name);
        assert_eq!(a.pieces, b.pieces);
        assert_eq!(a.unpacked_size, b.unpacked_size);
        assert_eq!(a.packed_size, b.packed_size);
        assert_eq!(a.checks, b.checks);
        assert_eq!(a.method, b.method);
        assert_eq!(a.unix_mode, b.unix_mode, "attributes taken from the reconciled directory");
    }
    // data starts as (volume, offset) and as logical offsets
    for (i, m) in live.members().iter().enumerate() {
        assert_eq!(m.data_start as usize, set.data[i].0);
        let (dv, doff) = m.data_at.unwrap();
        assert_eq!(starts[dv as usize] + doff as usize, set.data[i].0);
        assert_eq!(m.packed_size, Some(set.data[i].1 as u64));
        assert_eq!(m.sizes_from, Some(SizeSource::LocalHeader));
    }
}

#[test]
fn real_info_zip_split_set() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/zip-split/");
    for (set, names) in [
        ("deflated", &["deflated.z01", "deflated.zip"][..]),
        ("stored", &["stored.z01", "stored.z02", "stored.zip"][..]),
        ("crypt", &["crypt.z01", "crypt.zip"][..]),
    ] {
        let volumes: Vec<Vec<u8>> = names.iter().map(|n| std::fs::read(format!("{dir}{n}")).unwrap()).collect();
        let (live, status) = walk_all(&volumes);
        assert_eq!(status.wait, ZipLiveWait::Done, "{set}");
        let live_map = live.map();
        let refs: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
        let dir_map = MemberMap::from_memory(&refs, format!("{set}.z01"), None).unwrap();
        assert_eq!(live_map.members.len(), dir_map.members.len(), "{set}");
        for (a, b) in live_map.members.iter().zip(&dir_map.members) {
            assert_eq!(
                (&a.name, &a.pieces, a.unpacked_size, a.checks),
                (&b.name, &b.pieces, b.unpacked_size, b.checks)
            );
            assert_eq!(a.cipher, b.cipher, "{set}");
        }
        if set == "deflated" {
            let out = decode(&live_map, 0, &volumes);
            assert_eq!(out.len(), 93_336);
        }
        if set == "crypt" {
            // Info-ZIP fills the sizes and sets flag bit 3 for encrypted entries: checked against the descriptor
            let m = live.member(0).unwrap();
            assert!(m.data_descriptor && m.encrypted);
            assert_eq!(m.sizes_from, Some(SizeSource::LocalHeader));
            assert_eq!(m.descriptor, Some(DescriptorForm::Signed));
        }
    }
}

#[test]
fn end_of_set_dead_keeps_every_fully_held_member() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 20_000);
    let set = build(&specs, &cuts, true, Alter::None);
    let n = set.volumes.len();
    // the last two volumes never come
    let held: Vec<Vec<u8>> = set.volumes[..n - 2].to_vec();
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &held);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    set_lens(&mut live, &held);
    let status = live.advance(&mut articles).unwrap();
    let ZipLiveWait::Bytes { volume, .. } = status.wait else { panic!("{status:?}") };
    assert_eq!(volume as usize, n - 2);
    // the provider gives up: the rest is lost
    articles.mark_lost((n - 2) as u32, 0..u64::MAX / 2);
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Hole { volume, .. } if volume as usize == n - 2), "{status:?}");
    let map = live.map();
    assert!(!map.complete);
    assert!(matches!(map.end, MapEnd::Walking { .. }));
    let held_end: usize = held.iter().map(Vec::len).sum();
    let mut kept = 0;
    for (i, m) in map.members.iter().enumerate() {
        let fully_held = set.data[i].0 + set.data[i].1 <= held_end;
        assert_eq!(m.complete, fully_held, "member {i}");
        if fully_held {
            assert_eq!(decode(&map, i, &held), specs[i].data);
            kept += 1;
        } else {
            assert!(matches!(FeedDecoder::new(&map, i, FeedOptions::new(None)), Err(FeedError::IncompleteMember)));
        }
    }
    assert!(kept >= 1);
    // the map stays usable after more advances
    assert_eq!(live.advance(&mut articles).unwrap().wait, status.wait);
}

#[test]
fn data_descriptors_signed_unsigned_and_zip64() {
    let specs = vec![
        spec("signed.txt", text(9_000, 4), 8).desc(Desc::Signed),
        spec("unsigned.txt", text(12_000, 5), 8).desc(Desc::Unsigned),
        spec("signed64.txt", text(7_000, 6), 8).desc(Desc::Signed64),
        spec("unsigned64.txt", text(5_000, 7), 8).desc(Desc::Unsigned64),
        spec("empty.txt", Vec::new(), 8).desc(Desc::Unsigned),
        spec("tail.txt", text(3_000, 8), 8),
    ];
    let probe = build(&specs, &[], true, Alter::None);
    for cuts in [vec![], cuts_every(probe.stream.len(), 4_096), cuts_every(probe.stream.len(), 777)] {
        let set = build(&specs, &cuts, true, Alter::None);
        let mut articles = ArticleBuffer::new(1 << 30);
        insert_all(&mut articles, &set.volumes);
        let mut live = ZipLiveMap::new(ZipLiveOptions::new());
        set_lens(&mut live, &set.volumes);
        let mut outs = Outs::default();
        let status = live.advance_with(&mut articles, &mut outs).unwrap();
        assert_eq!(status.wait, ZipLiveWait::Done, "cuts {cuts:?}");
        let forms = [
            DescriptorForm::Signed,
            DescriptorForm::Unsigned,
            DescriptorForm::Signed64,
            DescriptorForm::Unsigned64,
            DescriptorForm::Unsigned,
        ];
        for (i, form) in forms.iter().enumerate() {
            let m = live.member(i).unwrap();
            assert_eq!(m.descriptor, Some(*form), "member {i}");
            assert_eq!(m.sizes_from, Some(SizeSource::Descriptor));
            assert_eq!(m.size, Some(specs[i].data.len() as u64));
            assert_eq!(m.crc32, Some(crc32fast::hash(&specs[i].data)));
            assert_eq!(outs.0.get(&i).map_or(&[][..], Vec::as_slice), specs[i].data.as_slice(), "streamed output {i}");
        }
        let map = live.map();
        for (i, s) in specs.iter().enumerate() {
            assert_eq!(decode(&map, i, &set.volumes), s.data, "member {i}");
        }
    }
}

#[test]
fn streamed_member_maps_before_its_end_and_decodes_as_it_arrives() {
    let specs = vec![spec("big.txt", text(200_000, 9), 8).desc(Desc::Signed), spec("after.txt", text(100, 10), 8)];
    let set = build(&specs, &[], false, Alter::None);
    let bytes = &set.stream;
    let mut articles = ArticleBuffer::new(1 << 30);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    let mut outs = Outs::default();
    let half = set.data[0].0 + set.data[0].1 / 2;
    articles.insert(0, 0, &bytes[..half]).unwrap();
    let status = live.advance_with(&mut articles, &mut outs).unwrap();
    assert_eq!(status.part, WalkPart::Data { member: 0 });
    assert!(matches!(status.wait, ZipLiveWait::Bytes { volume: 0, offset, past_hint: false } if offset == half as u64));
    let map = live.map();
    assert_eq!(map.members.len(), 1);
    assert_eq!(map.members[0].unpacked_size, None);
    assert!(!map.members[0].complete);
    assert_eq!(map.members[0].pieces[0].packed.start, set.data[0].0 as u64);
    let partial = outs.0[&0].len();
    assert!(partial > 0 && specs[0].data.starts_with(&outs.0[&0]));
    articles.insert(0, half as u64, &bytes[half..]).unwrap();
    live.set_volume_len(0, bytes.len() as u64).unwrap();
    let status = live.advance_with(&mut articles, &mut outs).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done);
    assert_eq!(outs.0[&0], specs[0].data);
}

#[test]
fn caller_supplies_the_size() {
    let stored = text(4_000, 11);
    let specs = vec![
        spec("stored.bin", stored.clone(), 0).desc(Desc::Signed),
        spec("deflated.txt", text(30_000, 12), 8).desc(Desc::Unsigned),
        spec("end.txt", text(10, 13), 0),
    ];
    let set = build(&specs, &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    set_lens(&mut live, &set.volumes);
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Size { member: 0, reason: Undelimited::StoredDeferred });
    assert_eq!(status.part, WalkPart::Data { member: 0 });
    // a wrong size: the descriptor does not agree and the walk stops
    {
        let mut wrong = ZipLiveMap::new(ZipLiveOptions::new());
        set_lens(&mut wrong, &set.volumes);
        wrong.advance(&mut articles).unwrap();
        wrong.supply_end(0, SuppliedEnd::new(stored.len() as u64 - 1)).unwrap();
        assert!(matches!(wrong.advance(&mut articles), Err(ZipLiveError::Descriptor { member: 0, .. })));
        assert!(matches!(wrong.advance(&mut articles), Err(ZipLiveError::Stopped)));
        assert_eq!(wrong.map().members.len(), 1);
    }
    assert!(matches!(live.supply_end(1, SuppliedEnd::new(5)), Err(ZipLiveError::Refused(_))));
    live.supply_end(0, SuppliedEnd::new(stored.len() as u64)).unwrap();
    // the deflated member, with its size from elsewhere: the walk skips decoding it
    let mut limited = ZipLiveOptions::new();
    limited.run_budget = 1_000;
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done);
    let m = live.member(0).unwrap();
    assert_eq!(m.sizes_from, Some(SizeSource::Caller));
    assert_eq!(m.size, Some(stored.len() as u64));
    assert_eq!(m.crc32, Some(crc32fast::hash(&stored)));
    assert_eq!(decode(&live.map(), 0, &set.volumes), stored);

    // mid-scan: a small budget stops the scan, and the caller's size takes over
    let mut live = ZipLiveMap::new(limited);
    set_lens(&mut live, &set.volumes);
    live.advance(&mut articles).unwrap();
    live.supply_end(0, SuppliedEnd::new(stored.len() as u64).crc32(crc32fast::hash(&stored))).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Budget);
    assert_eq!(status.part, WalkPart::Data { member: 1 });
    let packed = set.data[1].1 as u64;
    // the decode is dropped, so its check is gone: both the size and the CRC are needed
    assert!(matches!(live.supply_end(1, SuppliedEnd::new(packed).size(30_000)), Err(ZipLiveError::Refused(_))));
    live.supply_end(1, SuppliedEnd::new(packed).size(30_000).crc32(crc32fast::hash(&specs[1].data))).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done);
    let m = live.member(1).unwrap();
    assert_eq!(
        (m.sizes_from, m.packed_size, m.descriptor),
        (Some(SizeSource::Caller), Some(packed), Some(DescriptorForm::Unsigned))
    );
    assert_eq!(decode(&live.map(), 1, &set.volumes), specs[1].data);
    // a supplied end for a member already known is only checked
    live.supply_end(1, SuppliedEnd::new(packed)).unwrap();
    assert!(matches!(live.supply_end(1, SuppliedEnd::new(packed + 1)), Err(ZipLiveError::Refused(_))));
}

#[test]
fn real_streamed_python_zip_with_a_dead_middle_piece() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/zip-bytesplit-streamed/");
    let first = std::fs::read(format!("{dir}s.zip.001")).unwrap();
    let third = std::fs::read(format!("{dir}s.zip.003")).unwrap();
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &first).unwrap();
    articles.insert(2, 0, &third).unwrap();
    articles.mark_lost(1, 0..12_000);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new().volume_hints(vec![12_000, 12_000, 7_000]));
    live.set_volume_len(0, 12_000).unwrap();
    live.set_volume_len(1, 12_000).unwrap();
    live.set_volume_len(2, third.len() as u64).unwrap();
    let mut outs = Outs::default();
    // a.txt is deflated and delimited by decoding it; b.txt is stored with its sizes deferred: Python writes it so
    let status = live.advance_with(&mut articles, &mut outs).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Size { member: 1, reason: Undelimited::StoredDeferred });
    let a = live.member(0).unwrap();
    assert_eq!((a.size, a.packed_size, a.descriptor), (Some(800), Some(26), Some(DescriptorForm::Signed)));
    assert_eq!(outs.0[&0].len(), 800);
    // its size from elsewhere (another copy's listing): the walk goes on to c.bin, stored and deferred too
    live.supply_end(1, SuppliedEnd::new(5)).unwrap();
    let status = live.advance_with(&mut articles, &mut outs).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Size { member: 2, reason: Undelimited::StoredDeferred });
    let members = live.members();
    let names: Vec<_> = members.iter().map(|m| m.name.clone().unwrap()).collect();
    assert_eq!(names, ["a.txt", "b.txt", "c.bin"]);
    assert_eq!((members[1].size, members[1].sizes_from), (Some(5), Some(SizeSource::Caller)));
    assert_eq!(members[2].size, None);
    let map = live.map();
    let held = vec![first.clone()];
    assert_eq!(decode(&map, 0, &held), outs.0[&0]);
    assert_eq!(decode(&map, 1, &held).len(), 5);
    assert!(!map.members[2].complete);
    // c.bin's size supplied: its data runs into the dead piece, so the descriptor is never reached
    live.supply_end(2, SuppliedEnd::new(11_832)).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Hole { volume: 1, offset: 0 });
    assert_eq!(status.part, WalkPart::Descriptor { member: 2 });
}

#[test]
fn hole_mid_volume_stops_the_frontier_and_filling_it_resumes() {
    let specs = vec![
        spec("a.txt", text(5_000, 14), 8),
        spec("b.txt", text(6_000, 15), 8),
        spec("c.txt", text(7_000, 16), 8).desc(Desc::Signed),
        spec("d.txt", text(800, 17), 0),
    ];
    let set = build(&specs, &[], false, Alter::None);
    let bytes = &set.stream;
    // a hole over the third local header
    let hole = set.locals[2] - 10..set.locals[2] + 40;
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &bytes[..hole.start]).unwrap();
    articles.insert(0, hole.end as u64, &bytes[hole.end..]).unwrap();
    articles.mark_lost(0, hole.start as u64..hole.end as u64);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    live.set_volume_len(0, bytes.len() as u64).unwrap();
    let status = live.advance(&mut articles).unwrap();
    // member b's data runs into the hole, but its size is known: the walk stops at the header in the hole
    assert_eq!(status.members, 2);
    assert_eq!(status.part, WalkPart::Header { member: 2 });
    assert_eq!(status.frontier, set.locals[2] as u64);
    assert_eq!(status.wait, ZipLiveWait::Hole { volume: 0, offset: set.locals[2] as u64 });
    assert_eq!(live.map().members.len(), 2, "nothing past the hole is guessed");
    // again: nothing changes
    assert_eq!(live.advance(&mut articles).unwrap(), status);
    articles.insert(0, hole.start as u64, &bytes[hole.clone()]).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done);
    assert_eq!(status.members, 4);

    // a hole inside a streamed member's data
    let inside = set.data[2].0 + 100..set.data[2].0 + 200;
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &bytes[..inside.start]).unwrap();
    articles.insert(0, inside.end as u64, &bytes[inside.end..]).unwrap();
    articles.mark_lost(0, inside.start as u64..inside.end as u64);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    live.set_volume_len(0, bytes.len() as u64).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.part, WalkPart::Data { member: 2 });
    assert_eq!(status.wait, ZipLiveWait::Hole { volume: 0, offset: inside.start as u64 });
    assert!(status.frontier <= inside.start as u64);
    assert_eq!(status.members, 3);
    articles.insert(0, inside.start as u64, &bytes[inside]).unwrap();
    assert_eq!(live.advance(&mut articles).unwrap().wait, ZipLiveWait::Done);
}

#[test]
fn volume_lengths_are_never_guessed() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 25_000);
    let set = build(&specs, &cuts, true, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let hints: Vec<u64> = set.volumes.iter().map(|v| v.len() as u64 + 900).collect();
    let mut live = ZipLiveMap::new(ZipLiveOptions::new().volume_hints(hints.clone()));
    // no lengths given: the walk stops where the next header lies past volume 0's held bytes
    let status = live.advance(&mut articles).unwrap();
    let ZipLiveWait::Bytes { volume: 0, offset, past_hint } = status.wait else { panic!("{status:?}") };
    assert!(offset >= set.volumes[0].len() as u64);
    assert_eq!(past_hint, offset >= hints[0]);
    assert!(live.map().members.iter().all(|m| !m.complete || m.pieces.iter().all(|p| p.volume == 0)));
    assert!(matches!(live.set_volume_len(0, 10), Err(ZipLiveError::Refused(_))));
    set_lens(&mut live, &set.volumes);
    assert!(matches!(live.set_volume_len(0, 1), Err(ZipLiveError::Refused(_))));
    assert_eq!(live.advance(&mut articles).unwrap().wait, ZipLiveWait::Done);
}

#[test]
fn central_directory_reconciliation() {
    let specs = vec![
        spec("a.txt", text(5_000, 18), 8),
        spec("b.txt", text(6_000, 19), 8).desc(Desc::Signed),
        spec("c.txt", text(700, 20), 0),
    ];
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 3_000);
    let set = build(&specs, &cuts, true, Alter::None);
    assert_eq!(walk_all(&set.volumes).1.wait, ZipLiveWait::Done);
    use ZipDirectoryMismatch as M;
    type Want = Box<dyn Fn(&M) -> bool>;
    let cases: Vec<(Alter, Want)> = vec![
        (Alter::Name(1), Box::new(|m| matches!(m, M::Name { entry: 1, member: 1 }))),
        (Alter::Method(2), Box::new(|m| matches!(m, M::Method { entry: 2, member: 2, walked: 0, directory: 8 }))),
        (Alter::Crc(1), Box::new(|m| matches!(m, M::Crc32 { entry: 1, member: 1, .. }))),
        (Alter::Packed(0), Box::new(|m| matches!(m, M::PackedSize { entry: 0, member: 0, .. }))),
        (Alter::Size(1), Box::new(|m| matches!(m, M::Size { entry: 1, member: 1, .. }))),
        (Alter::Offset(2), Box::new(|m| matches!(m, M::Offset { entry: 2, member: 2, .. }))),
        (Alter::Count, Box::new(|m| matches!(m, M::Count { walked: 3, directory: 4 }))),
        (Alter::Drop(1), Box::new(|m| matches!(m, M::MissingFromDirectory { member: 1 }))),
        (Alter::Extra, Box::new(|m| matches!(m, M::MissingLocal { entry: 3, .. }))),
        (Alter::Duplicate(0), Box::new(|m| matches!(m, M::Duplicate { entry: 3, member: 0 }))),
    ];
    for (alter, want) in cases {
        let set = build(&specs, &cuts, true, alter);
        let mut articles = ArticleBuffer::new(1 << 30);
        insert_all(&mut articles, &set.volumes);
        let mut live = ZipLiveMap::new(ZipLiveOptions::new());
        set_lens(&mut live, &set.volumes);
        match live.advance(&mut articles) {
            Err(ZipLiveError::Directory(m)) => assert!(want(&m), "{alter:?}: {m:?}"),
            other => panic!("{alter:?}: {other:?}"),
        }
        // the walked map stays readable
        let map = live.map();
        assert_eq!(map.members.len(), 3);
        assert!(matches!(map.end, MapEnd::Damaged { .. }));
        assert!(map.members.iter().all(|m| m.complete));
        assert_eq!(decode(&map, 0, &set.volumes), specs[0].data);
    }
}

/// Overwrites the local header of member `index` with `f`.
fn patch_local(set: &mut Built, index: usize, f: impl Fn(&mut [u8])) {
    let at = set.locals[index];
    f(&mut set.stream[at..at + 30]);
    set.volumes = vec![set.stream.clone()];
}

#[test]
fn typed_failures() {
    let base = vec![spec("a.txt", text(2_000, 21), 8), spec("b.txt", text(3_000, 22), 8)];
    let run = |set: &Built| {
        let mut articles = ArticleBuffer::new(1 << 30);
        insert_all(&mut articles, &set.volumes);
        let mut live = ZipLiveMap::new(ZipLiveOptions::new());
        set_lens(&mut live, &set.volumes);
        let result = live.advance(&mut articles);
        (live, result)
    };
    // flag bit 13: masked local header
    let mut set = build(&base, &[], false, Alter::None);
    patch_local(&mut set, 1, |h| h[6..8].copy_from_slice(&0x2000u16.to_le_bytes()));
    let (live, result) = run(&set);
    assert!(
        matches!(result, Err(ZipLiveError::MaskedLocalHeader { member: 1, volume: 0, offset }) if offset == set.locals[1] as u64)
    );
    assert_eq!(live.map().members.len(), 1);
    // ZIP64 sentinel without the extra field
    let mut set = build(&base, &[], false, Alter::None);
    patch_local(&mut set, 0, |h| h[18..22].copy_from_slice(&u32::MAX.to_le_bytes()));
    let (_, result) = run(&set);
    assert!(matches!(result, Err(ZipLiveError::Zip64WithoutExtra { member: 0, .. })), "{result:?}");
    // stored with flag bit 3
    let set = build(&[spec("s.bin", text(100, 23), 0).desc(Desc::Signed)], &[], false, Alter::None);
    let (_, result) = run(&set);
    assert_eq!(result.unwrap().wait, ZipLiveWait::Size { member: 0, reason: Undelimited::StoredDeferred });
    // encrypted with flag bit 3 (and no sizes filled in)
    let mut enc = spec("e.bin", text(100, 24), 8).desc(Desc::Signed);
    enc.flags = 1;
    let (_, result) = run(&build(&[enc], &[], false, Alter::None));
    assert_eq!(result.unwrap().wait, ZipLiveWait::Size { member: 0, reason: Undelimited::Encrypted });
    // a method the walk does not decode, with flag bit 3
    let mut bz = spec("z.bin", text(100, 25), 12).desc(Desc::Signed);
    bz.method = 12;
    let (_, result) = run(&build(&[bz], &[], false, Alter::None));
    assert_eq!(result.unwrap().wait, ZipLiveWait::Size { member: 0, reason: Undelimited::Method { id: 12 } });
    // garbage where a local header belongs
    let mut set = build(&base, &[], false, Alter::None);
    patch_local(&mut set, 1, |h| h[0] = b'X');
    let (live, result) = run(&set);
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. })));
    assert!(matches!(live.map().end, MapEnd::Damaged { .. }));
    // a corrupt streamed Deflate stream
    let mut set = build(&[spec("d.txt", text(3_000, 26), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let d = set.data[0].0;
    set.stream[d] = 0xFF; // block type 3
    set.volumes = vec![set.stream.clone()];
    let (_, result) = run(&set);
    assert!(matches!(result, Err(ZipLiveError::Stream { member: 0, .. })), "{result:?}");
    // a descriptor that disagrees with the decoded stream
    let mut set = build(&[spec("d.txt", text(3_000, 27), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let crc_at = set.data[0].0 + set.data[0].1 + 4;
    set.stream[crc_at] ^= 1;
    set.volumes = vec![set.stream.clone()];
    let (_, result) = run(&set);
    assert!(matches!(result, Err(ZipLiveError::Descriptor { member: 0, .. })), "{result:?}");
}

/// A deterministic generator for the mutation loop.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

#[test]
fn mutated_headers_never_panic() {
    let specs = vec![
        spec("a.txt", text(1_500, 30), 8),
        spec("b.txt", text(1_200, 31), 8).desc(Desc::Signed),
        spec("c.txt", text(900, 32), 8).desc(Desc::Unsigned64),
        spec("d.bin", text(300, 33), 0),
        spec("e.txt", text(700, 34), 8).desc(Desc::Unsigned),
    ];
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 1_024);
    let base = build(&specs, &cuts, true, Alter::None);
    let cd = base.data.last().map(|(d, p)| d + p + 12).unwrap();
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    for round in 0..3_000 {
        let mut stream = base.stream.clone();
        for _ in 0..1 + rng.below(4) {
            // mostly header bytes: local headers, descriptors and the directory
            let at = match rng.below(4) {
                0 => base.locals[rng.below(base.locals.len())] + rng.below(34),
                1 => {
                    let (d, p) = base.data[rng.below(base.data.len())];
                    d + p + rng.below(24)
                }
                2 => cd + rng.below(stream.len() - cd),
                _ => rng.below(stream.len()),
            }
            .min(stream.len() - 1);
            stream[at] = match rng.below(3) {
                0 => 0xFF,
                1 => 0,
                _ => rng.next() as u8,
            };
        }
        let mut volumes = Vec::new();
        let mut start = 0;
        for &c in cuts.iter().chain(std::iter::once(&stream.len())) {
            volumes.push(stream[start..c].to_vec());
            start = c;
        }
        let mut options = ZipLiveOptions::new();
        options.run_budget = 64 + rng.below(4_096) as u64;
        options.read_chunk = 64 + rng.below(2_000);
        let mut live = ZipLiveMap::new(options);
        let mut articles = ArticleBuffer::new(1 << 30);
        for (v, bytes) in volumes.iter().enumerate() {
            let len = if rng.below(10) == 0 { bytes.len() + rng.below(3) } else { bytes.len() };
            let _ = live.set_volume_len(v as u32, len as u64);
        }
        if rng.below(5) == 0 {
            let v = rng.below(volumes.len());
            let a = rng.below(volumes[v].len()) as u64;
            articles.mark_lost(v as u32, a..a + 1 + rng.below(500) as u64);
        }
        let mut outs = Outs::default();
        let mut stopped = false;
        for (v, bytes) in volumes.iter().enumerate() {
            let mut at = 0;
            while at < bytes.len() {
                let end = (at + 1 + rng.below(1_500)).min(bytes.len());
                articles.insert(v as u32, at as u64, &bytes[at..end]).unwrap();
                at = end;
                for _ in 0..3 {
                    match live.advance_with(&mut articles, &mut outs) {
                        Ok(status) if status.wait == ZipLiveWait::Budget => continue,
                        Ok(status) => {
                            if let ZipLiveWait::Size { member, .. } = status.wait {
                                let _ = live.supply_end(member, SuppliedEnd::new(rng.below(2_000) as u64));
                            }
                            break;
                        }
                        Err(ZipLiveError::Stopped) => panic!("round {round}: Stopped before a failure"),
                        Err(_) => {
                            stopped = true;
                            break;
                        }
                    }
                }
                let _ = live.map();
                let _ = live.members();
                if stopped {
                    assert!(matches!(live.advance(&mut articles), Err(ZipLiveError::Stopped)));
                    break;
                }
            }
            if stopped {
                break;
            }
        }
        // whatever the map lists, a FeedDecoder accepts or refuses without panicking
        let map = live.map();
        for i in 0..map.members.len() {
            let _ = FeedDecoder::new(&map, i, FeedOptions::new(None));
        }
    }
}

#[test]
fn byte_split_set_reads_as_one_logical_zip() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/zip-bytesplit/");
    let volumes: Vec<Vec<u8>> = (1..=4).map(|i| std::fs::read(format!("{dir}bytesplit.zip.{i:03}")).unwrap()).collect();
    let (live, status) = walk_all(&volumes);
    assert_eq!(status.wait, ZipLiveWait::Done);
    let live_map = live.map();
    let refs: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
    let dir_map = MemberMap::from_memory(&refs, "bytesplit.zip.001", None).unwrap();
    assert_eq!(live_map.volumes, dir_map.volumes);
    for (a, b) in live_map.members.iter().zip(&dir_map.members) {
        assert_eq!((&a.name, &a.pieces, a.unpacked_size, a.checks), (&b.name, &b.pieces, b.unpacked_size, b.checks));
    }
}

#[test]
fn zip64_end_records_are_read() {
    // zipfast's own writer uses ZIP64 framing (local ZIP64 extra, ZIP64 end record and locator) for Deflate members
    use std::io::Cursor;
    use zipfast::zip::write::*;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()), WriterOptions::default()).unwrap();
    let data = text(40_000, 40);
    let options = |name| EntryOptions {
        name: EntryName::Utf8(name),
        method: Method::Deflate(DeflateLevel::new(6).unwrap()),
        modified: DosDateTime::default(),
        extended_mtime: None,
        permissions: Permissions::new(0o644).unwrap(),
        comment: b"",
    };
    writer.add_file(options("x.txt"), &mut Cursor::new(&data), InputLength::Unknown).unwrap();
    writer.add_file(options("y.txt"), &mut Cursor::new(&data[..100]), InputLength::Exact(100)).unwrap();
    let bytes = writer.finish().unwrap().sink.into_inner();
    assert!(bytes.windows(4).any(|w| w == b"PK\x06\x06"), "a ZIP64 end record");
    let (live, status) = walk_all(std::slice::from_ref(&bytes));
    assert_eq!(status.wait, ZipLiveWait::Done, "{status:?}");
    let map = live.map();
    assert!(map.complete);
    assert_eq!(decode(&map, 0, std::slice::from_ref(&bytes)), data);
    assert_eq!(decode(&map, 1, std::slice::from_ref(&bytes)), &data[..100]);
}

#[test]
fn offsets_near_the_end_of_u64_do_not_wrap() {
    // a forged volume length puts volume 1 at the very end of the u64 range; records there must not wrap
    let set = build(&[spec("a.txt", text(100, 50), 0)], &[], false, Alter::None);
    let mut stream = set.stream.clone();
    let cd = set.data[0].0 + set.data[0].1;
    stream.truncate(cd);
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &stream).unwrap();
    let mut unlimited = ZipLiveOptions::new();
    unlimited.limits.source_bytes = u64::MAX;
    let mut live = ZipLiveMap::new(unlimited.clone());
    let v0 = u64::MAX - 10;
    live.set_volume_len(0, v0).unwrap();
    assert!(matches!(live.set_volume_len(1, 100), Err(ZipLiveError::Refused(_))));
    // the walk waits for volume 0's bytes; nothing overflows
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Bytes { volume: 0, .. }));
    // a ZIP64 end record whose size points at the last bytes of u64
    let mut set2 = stream.clone();
    set2.extend(b"PK\x06\x06");
    set2.extend((u64::MAX - 12 - cd as u64 - 5).to_le_bytes());
    set2.extend([0u8; 44]);
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &set2).unwrap();
    articles.insert(0, u64::MAX - 20, &[b'P', b'K', 6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut live = ZipLiveMap::new(unlimited);
    live.set_volume_len(0, u64::MAX).unwrap();
    let result = live.advance(&mut articles);
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. }) | Ok(_)), "{result:?}");
}

#[test]
fn header_allocation_bounds_long_names() {
    let long = "n".repeat(10_000);
    let set = build(&[spec(&long, text(10, 51), 0)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.limits.header_allocation = 4_096;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    assert!(matches!(
        live.advance(&mut articles),
        Err(ZipLiveError::Limit { resource: zipfast::progressive::Resource::HeaderAllocation, .. })
    ));
}

#[test]
fn run_budget_counts_output_of_high_ratio_streams() {
    let specs = vec![spec("zeros.bin", vec![0u8; 8 << 20], 8).desc(Desc::Signed)];
    let set = build(&specs, &[], false, Alter::None);
    assert!(set.data[0].1 < 20_000);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.run_budget = 16 << 10;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let mut rounds = 0;
    loop {
        let status = live.advance(&mut articles).unwrap();
        rounds += 1;
        if status.wait != ZipLiveWait::Budget {
            assert_eq!(status.wait, ZipLiveWait::Done);
            break;
        }
    }
    // 8 MiB of output at one budget byte per 32: at least 16 advances, though the packed bytes fit in two
    assert!(rounds >= 16, "{rounds}");
    assert_eq!(live.member(0).unwrap().size, Some(8 << 20));
}

#[test]
fn directory_disagreeing_on_encryption_flags() {
    let specs = vec![spec("a.txt", text(500, 52), 8)];
    let mut set = build(&specs, &[], false, Alter::None);
    // flip bit 0 in the central record's flags
    let cd = set.stream.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    set.stream[cd + 8] ^= 1;
    set.volumes = vec![set.stream.clone()];
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    set_lens(&mut live, &set.volumes);
    assert!(matches!(
        live.advance(&mut articles),
        Err(ZipLiveError::Directory(ZipDirectoryMismatch::Flags { entry: 0, member: 0, walked: 0, directory: 1 }))
    ));
}

#[test]
fn local_zip64_extra_holds_both_sizes() {
    // only the compressed size is the sentinel; the local ZIP64 extra still holds both, original first
    let data = text(3_000, 53);
    let mut s = spec("z.txt", data.clone(), 8);
    s.zip64 = true;
    let mut set = build(&[s, spec("next.txt", text(10, 54), 0)], &[], false, Alter::None);
    let at = set.locals[0];
    set.stream[at + 22..at + 26].copy_from_slice(&(data.len() as u32).to_le_bytes());
    set.volumes = vec![set.stream.clone()];
    let (live, status) = walk_all(&set.volumes);
    assert_eq!(status.wait, ZipLiveWait::Done, "{status:?}");
    let m = live.member(0).unwrap();
    assert_eq!((m.size, m.packed_size), (Some(data.len() as u64), Some(set.data[0].1 as u64)));
}

// ---- Review fixes ----

fn run_one(volumes: &[Vec<u8>], options: ZipLiveOptions) -> (ZipLiveMap, Result<ZipLiveStatus, ZipLiveError>) {
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, volumes);
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, volumes);
    let result = live.advance(&mut articles);
    (live, result)
}

/// Absolute offset of the `index`-th central directory record.
fn central_at(stream: &[u8], index: usize) -> usize {
    let first = stream.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let mut at = first;
    for _ in 0..index {
        let (n, e, c) = (le16(stream, at + 28), le16(stream, at + 30), le16(stream, at + 32));
        at += 46 + n + e + c;
    }
    at
}

fn le16(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}

fn end_at(stream: &[u8]) -> usize {
    stream.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap()
}

/// Recuts a whole stream at `cuts`.
fn recut(stream: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    let mut volumes = Vec::new();
    let mut start = 0;
    for &c in cuts.iter().chain(std::iter::once(&stream.len())) {
        volumes.push(stream[start..c].to_vec());
        start = c;
    }
    volumes
}

#[test]
fn streamed_output_is_charged_to_logical_output_bytes() {
    let set = build(&[spec("s.txt", text(30_000, 60), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut options = ZipLiveOptions::new();
    options.limits.logical_output_bytes = 1_000;
    let (_, result) = run_one(&set.volumes, options);
    assert!(
        matches!(
            result,
            Err(ZipLiveError::Limit { resource: zipfast::progressive::Resource::LogicalOutputBytes, limit: 1_000, .. })
        ),
        "{result:?}"
    );
    // within the budget the walk finishes
    let mut options = ZipLiveOptions::new();
    options.limits.logical_output_bytes = 30_000;
    let (_, result) = run_one(&set.volumes, options);
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
}

/// A source that records the largest read it was asked for.
struct Widest<'a>(&'a mut ArticleBuffer, usize);

impl PackedSource for Widest<'_> {
    fn read_packed(&mut self, volume: u32, offset: u64, buf: &mut [u8]) -> PackedRead {
        self.1 = self.1.max(buf.len());
        self.0.read_packed(volume, offset, buf)
    }
}

#[test]
fn read_chunk_is_bounded_by_the_limits() {
    let set = build(&[spec("s.txt", text(30_000, 61), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.read_chunk = 1 << 20;
    options.limits.read_chunk = 4_096;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let mut source = Widest(&mut articles, 0);
    assert_eq!(live.advance(&mut source).unwrap().wait, ZipLiveWait::Done);
    assert!(source.1 <= 4_096 && source.1 > 0, "widest read {}", source.1);
}

/// One WinZip AES member (strength `strength` in the local header, `cd_strength` in the directory), sizes filled in.
fn aes_zip(strength: u8, cd_strength: u8) -> (Vec<u8>, usize) {
    let salt = 4 + 4 * strength as usize;
    let packed = salt + 2 + 40 + 10;
    let extra = |s: u8| [&[0x01u8, 0x99, 7, 0, 2, 0, b'A', b'E', s][..], &8u16.to_le_bytes()].concat();
    let mut out = Vec::new();
    let header = |out: &mut Vec<u8>, central: bool, s: u8| {
        out.extend(if central { &b"PK\x01\x02"[..] } else { &b"PK\x03\x04"[..] });
        if central {
            out.extend(0x031Eu16.to_le_bytes());
        }
        out.extend(51u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(99u16.to_le_bytes());
        out.extend([0, 0x60, 0x21, 0x5a]);
        out.extend(0u32.to_le_bytes());
        out.extend((packed as u32).to_le_bytes());
        out.extend(40u32.to_le_bytes());
        out.extend(5u16.to_le_bytes());
        out.extend(11u16.to_le_bytes());
        if central {
            out.extend([0u8; 6]);
            out.extend((0o100644u32 << 16).to_le_bytes());
            out.extend(0u32.to_le_bytes());
        }
        out.extend(b"a.bin");
        out.extend(extra(s));
    };
    header(&mut out, false, strength);
    let data_start = out.len();
    out.extend((0..packed).map(|i| i as u8));
    let cd = out.len();
    header(&mut out, true, cd_strength);
    let cd_size = out.len() - cd;
    out.extend(b"PK\x05\x06");
    out.extend([0u8; 4]);
    out.extend(1u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend((cd_size as u32).to_le_bytes());
    out.extend((cd as u32).to_le_bytes());
    out.extend(0u16.to_le_bytes());
    (out, data_start)
}

#[test]
fn aes_member_is_complete_only_with_its_whole_salt_and_verifier() {
    let (zip, data_start) = aes_zip(3, 3);
    let len = zip.len() as u64;
    // the header and 5 of the 18 salt and verifier bytes held
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &zip[..data_start + 5]).unwrap();
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    live.set_volume_len(0, len).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Bytes { .. }), "{status:?}");
    assert_eq!(status.members, 1);
    assert!(!live.map_member(0).unwrap().complete, "salt pending");
    assert!(!live.map().members[0].complete);
    // the rest of the salt lost
    articles.mark_lost(0, data_start as u64 + 5..data_start as u64 + 18);
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Hole { .. }), "{status:?}");
    assert!(!live.map_member(0).unwrap().complete, "salt in a hole");
    // all of it there
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &zip).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(status.wait, ZipLiveWait::Done, "{status:?}");
    assert!(live.map_member(0).unwrap().complete);
    assert!(live.map_member(1).is_none());
    // a directory naming another strength
    let (zip, _) = aes_zip(3, 1);
    let (_, result) = run_one(&[zip], ZipLiveOptions::new());
    assert!(
        matches!(result, Err(ZipLiveError::Directory(ZipDirectoryMismatch::Aes { entry: 0, member: 0 }))),
        "{result:?}"
    );
}

#[test]
fn a_refused_volume_length_changes_nothing() {
    let unlimited = || {
        let mut options = ZipLiveOptions::new();
        options.limits.source_bytes = u64::MAX;
        ZipLiveMap::new(options)
    };
    // a length accepted earlier is never dropped by a later call: the later call is refused instead
    let mut live = unlimited();
    for v in [0, 1, 2, 4] {
        live.set_volume_len(v, 100).unwrap();
    }
    live.set_volume_len(5, u64::MAX - 500).unwrap();
    assert!(matches!(live.set_volume_len(3, 1_000), Err(ZipLiveError::Refused(_))));
    assert_eq!((live.volume_len(3), live.volume_len(5)), (None, Some(u64::MAX - 500)));
    assert_eq!(live.locate(250), Some((2, 50)));
    live.set_volume_len(3, 100).unwrap();
    assert_eq!(live.locate(450), Some((4, 50)));
    assert_eq!(live.locate(550), Some((5, 50)));
    // a replacement that would overflow is refused, and the starts it would have moved stay
    let mut live = unlimited();
    live.set_volume_len(0, 100).unwrap();
    live.set_volume_len(1, u64::MAX - 200).unwrap();
    assert!(matches!(live.set_volume_len(0, 300), Err(ZipLiveError::Refused(_))));
    assert_eq!((live.volume_len(0), live.volume_len(1)), (Some(100), Some(u64::MAX - 200)));
    assert_eq!(live.locate(150), Some((1, 50)));
    // the lengths together are bounded by limits.source_bytes
    let mut options = ZipLiveOptions::new();
    options.limits.source_bytes = 1_000;
    let mut live = ZipLiveMap::new(options);
    assert!(matches!(live.set_volume_len(0, 1_001), Err(ZipLiveError::Limit { .. })));
    live.set_volume_len(0, 600).unwrap();
    assert!(matches!(
        live.set_volume_len(1, 500),
        Err(ZipLiveError::Limit { resource: zipfast::progressive::Resource::SourceBytes, attempted: 1_100, .. })
    ));
    assert_eq!(live.volume_len(1), None);
    live.set_volume_len(1, 400).unwrap();
}

#[test]
fn a_volume_length_in_use_is_final() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    let len0 = set.volumes[0].len() as u64;
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &set.volumes[0]).unwrap();
    // a wrong size= first: the walk lists the first member, cut at the wrong boundary, and moves past volume 0's
    // start, then waits on volume 1 (nothing of it read)
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    live.set_volume_len(0, len0 + 10).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert!(status.members >= 1 && status.frontier > 0, "{status:?}");
    let before = live.map();
    // the true length arrives too late: refused, and nothing moves under the map (or a decoder built from it)
    assert!(matches!(live.set_volume_len(0, len0), Err(ZipLiveError::Refused(_))));
    assert_eq!(live.volume_len(0), Some(len0 + 10));
    assert_eq!(live.map(), before);
    // the same with a member whose data crosses the boundary, listed complete
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    for (v, bytes) in set.volumes.iter().enumerate() {
        let len = bytes.len() as u64 + if v == 0 { 10 } else { 0 };
        live.set_volume_len(v as u32, len).unwrap();
    }
    live.advance(&mut articles).unwrap();
    let crossing = (0..live.member_count()).find(|&i| {
        let m = live.member(i).unwrap();
        m.data_start < len0 + 10 && m.data_start + m.packed_size.unwrap() > len0 + 10
    });
    let crossing = crossing.expect("a member crossing volume 0's end");
    assert!(live.map_member(crossing).unwrap().complete);
    assert!(matches!(live.set_volume_len(0, len0), Err(ZipLiveError::Refused(_))));
    assert_eq!(live.volume_len(0), Some(len0 + 10));
}

#[test]
fn a_volume_length_is_replaced_while_nothing_depends_on_it() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &set.volumes[0]).unwrap();
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    let len0 = set.volumes[0].len() as u64;
    // a wrong length, fixed before anything past volume 0 is read
    live.set_volume_len(0, len0 + 7).unwrap();
    live.set_volume_len(0, len0).unwrap();
    assert_eq!(live.volume_len(0), Some(len0));
    articles.insert(1, 0, &set.volumes[1]).unwrap();
    live.set_volume_len(1, set.volumes[1].len() as u64).unwrap();
    live.advance(&mut articles).unwrap();
    // volume 1 has been read from: volume 0's length is settled
    assert!(matches!(live.set_volume_len(0, len0 + 1), Err(ZipLiveError::Refused(_))));
    assert_eq!(live.volume_len(0), Some(len0));
}

#[test]
fn run_budget_zero_still_moves() {
    let set = build(&[spec("s.txt", text(20_000, 62), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.run_budget = 0;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let mut last = 0;
    for _ in 0..1_000_000 {
        let status = live.advance(&mut articles).unwrap();
        if status.wait == ZipLiveWait::Done {
            assert_eq!(live.member(0).unwrap().size, Some(20_000));
            return;
        }
        assert_eq!(status.wait, ZipLiveWait::Budget);
        // each call moves the frontier or the decoder: the scan never sits still for long
        last = last.max(status.frontier);
    }
    panic!("a zero budget never finished (frontier {last})");
}

#[test]
fn supply_end_while_decoding_needs_size_and_crc() {
    let data = text(40_000, 63);
    let set = build(&[spec("s.txt", data.clone(), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.run_budget = 1_000;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let status = live.advance(&mut articles).unwrap();
    assert_eq!((status.wait, status.part), (ZipLiveWait::Budget, WalkPart::Data { member: 0 }));
    let packed = set.data[0].1 as u64;
    let crc = crc32fast::hash(&data);
    for end in [SuppliedEnd::new(packed), SuppliedEnd::new(packed).size(40_000), SuppliedEnd::new(packed).crc32(crc)] {
        assert!(matches!(live.supply_end(0, end), Err(ZipLiveError::Refused(_))));
    }
    live.supply_end(0, SuppliedEnd::new(packed).size(40_000).crc32(crc)).unwrap();
    let mut status = live.advance(&mut articles).unwrap();
    while status.wait == ZipLiveWait::Budget {
        status = live.advance(&mut articles).unwrap();
    }
    assert_eq!(status.wait, ZipLiveWait::Done);
    assert_eq!(live.member(0).unwrap().sizes_from, Some(SizeSource::Caller));
    // a wrong CRC is caught by the descriptor
    let mut options = ZipLiveOptions::new();
    options.run_budget = 1_000;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    live.advance(&mut articles).unwrap();
    live.supply_end(0, SuppliedEnd::new(packed).size(40_000).crc32(crc ^ 1)).unwrap();
    let result = live.advance(&mut articles);
    assert!(matches!(result, Err(ZipLiveError::Descriptor { member: 0, .. })), "{result:?}");
}

#[test]
fn frontier_at_is_only_reported_when_proven() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    // no lengths: the first member's data is skipped past volume 0's bytes read, into a volume not proven
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::Bytes { volume: 0, .. }), "{status:?}");
    assert!(status.frontier >= set.volumes[0].len() as u64, "{status:?}");
    assert_eq!(status.frontier_at, None);
    assert_eq!(live.map().end, MapEnd::Walking { frontier: status.frontier, at: None });
    // the lengths prove it, and the status follows at once
    set_lens(&mut live, &set.volumes);
    let at = live.locate(status.frontier);
    assert!(at.is_some());
    assert_eq!(live.status().frontier_at, at);
    assert_eq!(live.map().end, MapEnd::Walking { frontier: status.frontier, at });
    assert_eq!(live.advance(&mut articles).unwrap().wait, ZipLiveWait::Done);
}

#[test]
fn a_volume_past_the_hinted_ones_is_a_distinct_wait() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    assert!(set.volumes.len() >= 3);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    // hints for two volumes only: the walk does not ask for a third
    let hints = set.volumes[..2].iter().map(|v| v.len() as u64).collect();
    let mut live = ZipLiveMap::new(ZipLiveOptions::new().volume_hints(hints));
    set_lens(&mut live, &set.volumes[..2]);
    let status = live.advance(&mut articles).unwrap();
    assert!(matches!(status.wait, ZipLiveWait::PastVolumes { volume: 2, .. }), "{status:?}");
}

#[test]
fn descriptor_forms_prefer_the_one_a_signature_follows() {
    // an empty Deflate member with a ZIP64 descriptor but no local ZIP64 extra: the 16-byte signed form reads as
    // (CRC 0, packed 2, size 0) too, and agrees; only the 24-byte form is followed by the next local header
    let mut empty = spec("e.txt", Vec::new(), 8).desc(Desc::Signed64);
    empty.zip64 = false;
    let specs = vec![empty, spec("b.txt", text(2_000, 64), 8)];
    let set = build(&specs, &[], false, Alter::None);
    let (live, status) = walk_all(&set.volumes);
    assert_eq!(status.wait, ZipLiveWait::Done, "{status:?}");
    assert_eq!(live.member(0).unwrap().descriptor, Some(DescriptorForm::Signed64));
    assert_eq!(decode(&live.map(), 1, &set.volumes), specs[1].data);

    // the forms that fit in the bytes held are tried before waiting: a signed descriptor followed by a local
    // header's signature is taken even though the bytes after that signature are lost
    let specs = vec![spec("s.txt", text(3_000, 65), 8).desc(Desc::Signed), spec("b.txt", text(2_000, 66), 8)];
    let set = build(&specs, &[], false, Alter::None);
    let next = set.locals[1];
    let mut articles = ArticleBuffer::new(1 << 30);
    articles.insert(0, 0, &set.stream[..next + 4]).unwrap();
    articles.mark_lost(0, next as u64 + 4..next as u64 + 30);
    let mut live = ZipLiveMap::new(ZipLiveOptions::new());
    live.set_volume_len(0, set.stream.len() as u64).unwrap();
    let status = live.advance(&mut articles).unwrap();
    assert_eq!(live.member(0).unwrap().descriptor, Some(DescriptorForm::Signed));
    assert_eq!(status.frontier, next as u64, "{status:?}");
    assert!(matches!(status.wait, ZipLiveWait::Hole { .. }), "{status:?}");
}

#[test]
fn extra_data_record_is_unsupported() {
    let mut set = build(&[spec("a.txt", text(500, 67), 8)], &[], false, Alter::None);
    let cd = central_at(&set.stream, 0);
    set.stream[cd..cd + 4].copy_from_slice(b"PK\x06\x08");
    let (_, result) = run_one(&[set.stream], ZipLiveOptions::new());
    assert!(matches!(result, Err(ZipLiveError::Unsupported { .. })), "{result:?}");
}

/// Puts a ZIP64 end record (with `extensible` bytes of extensible data, `values` as written) and, when `locator`,
/// its locator before the end record.
fn with_zip64_end(stream: &[u8], extensible: u64, values: (u64, u64, u64), locator: bool) -> Vec<u8> {
    let end = end_at(stream);
    let mut out = stream[..end].to_vec();
    let z64 = out.len();
    let (total, cd_size, cd_offset) = values;
    out.extend(b"PK\x06\x06");
    out.extend((44 + extensible).to_le_bytes());
    out.extend([45, 0, 45, 0]);
    out.extend([0u8; 8]);
    out.extend(total.to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(cd_size.to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    if extensible < 1_000 {
        out.extend(vec![0u8; extensible as usize]);
    }
    if locator {
        out.extend(b"PK\x06\x07");
        out.extend(0u32.to_le_bytes());
        out.extend((z64 as u64).to_le_bytes());
        out.extend(1u32.to_le_bytes());
    }
    out.extend(&stream[end..]);
    out
}

#[test]
fn zip64_end_record_is_bounded_and_checked() {
    let set = build(&[spec("a.txt", text(500, 68), 8), spec("b.txt", text(500, 69), 0)], &[], false, Alter::None);
    let cd = central_at(&set.stream, 0) as u64;
    let cd_size = end_at(&set.stream) as u64 - cd;
    let good = (2, cd_size, cd);
    // agreeing, with extensible data and the locator
    let (_, result) = run_one(&[with_zip64_end(&set.stream, 20, good, true)], ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    // a huge declared extensible size fails at once, without waiting for (or skipping to) bytes that cannot exist
    let (_, result) = run_one(&[with_zip64_end(&set.stream, 1 << 40, good, true)], ZipLiveOptions::new());
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{result:?}");
    // no locator after it
    let (_, result) = run_one(&[with_zip64_end(&set.stream, 0, good, false)], ZipLiveOptions::new());
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{result:?}");
    // values that differ from the end record's non-sentinel ones
    for bad in [(3, cd_size, cd), (2, cd_size + 1, cd), (2, cd_size, cd + 1)] {
        let (_, result) = run_one(&[with_zip64_end(&set.stream, 0, bad, true)], ZipLiveOptions::new());
        assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{bad:?}: {result:?}");
    }
}

#[test]
fn digital_signature_record_is_skipped_by_its_size() {
    let set = build(&[spec("a.txt", text(500, 70), 8), spec("b.txt", text(500, 71), 8)], &[], false, Alter::None);
    let end = end_at(&set.stream);
    let mut stream = set.stream[..end].to_vec();
    stream.extend(b"PK\x05\x05");
    stream.extend(7u16.to_le_bytes());
    stream.extend(b"PK\x01\x02sig"); // signature data that looks like a record must not be read as one
    stream.extend(&set.stream[end..]);
    let end = end_at(&stream);
    let cd_size = u32::from_le_bytes(stream[end + 12..end + 16].try_into().unwrap()) + 6 + 7;
    stream[end + 12..end + 16].copy_from_slice(&cd_size.to_le_bytes());
    let (live, result) = run_one(std::slice::from_ref(&stream), ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    assert!(live.map().complete);
}

#[test]
fn sixteen_bit_count_wraps_without_zip64() {
    let specs: Vec<Spec> = (0..65_537).map(|i| spec(&format!("{:x}", i % 16), Vec::new(), 0)).collect();
    let mut options = ZipLiveOptions::new();
    options.limits.entries = 1 << 20;
    options.limits.header_bytes = 1 << 30;
    options.limits.metadata_bytes = 1 << 30;
    options.limits.name_bytes = 1 << 30;
    options.run_budget = u64::MAX;
    let set = build(&specs, &[], false, Alter::None);
    let end = end_at(&set.stream);
    assert_eq!(le16(&set.stream, end + 10), 1, "the count wrapped");
    let (live, result) = run_one(&set.volumes, options.clone());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    assert_eq!(live.member_count(), 65_537);
    // a count off by one is still caught
    let set = build(&specs, &[], false, Alter::Count);
    let (_, result) = run_one(&set.volumes, options);
    assert!(
        matches!(result, Err(ZipLiveError::Directory(ZipDirectoryMismatch::Count { walked: 65_537, directory: 2 }))),
        "{result:?}"
    );
}

#[test]
fn split_set_offsets_past_their_disk_are_malformed() {
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    // member 1's record re-addressed from (disk d, offset o) to (disk d-1, len(d-1) + o): logically the same place
    let mut stream = set.stream.clone();
    let rec = central_at(&stream, 1);
    let disk = le16(&stream, rec + 34);
    assert!(disk > 0);
    let offset = u32::from_le_bytes(stream[rec + 42..rec + 46].try_into().unwrap());
    let prev = (cuts[disk - 1] - if disk >= 2 { cuts[disk - 2] } else { 0 }) as u32;
    stream[rec + 34..rec + 36].copy_from_slice(&((disk - 1) as u16).to_le_bytes());
    stream[rec + 42..rec + 46].copy_from_slice(&(offset + prev).to_le_bytes());
    let (_, result) = run_one(&recut(&stream, &cuts), ZipLiveOptions::new());
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{result:?}");
}

#[test]
fn a_split_set_cannot_pass_for_a_byte_split() {
    // logical offsets, disk 0 throughout, as a byte split has them, but volume 0 starts with the spanning signature
    let specs = three_deflated();
    let whole = build(&specs, &[], true, Alter::None);
    let cuts = cuts_every(whole.stream.len(), 16_384);
    let (_, result) = run_one(&recut(&whole.stream, &cuts), ZipLiveOptions::new());
    assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{result:?}");
    // without the signature it is a byte split, and reads
    let whole = build(&specs, &[], false, Alter::None);
    let (_, result) = run_one(&recut(&whole.stream, &cuts), ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
}

#[test]
fn zip64_byte_split_with_sentinel_disk_numbers() {
    let specs = three_deflated();
    let set = build(&specs, &[], false, Alter::None);
    let cd = central_at(&set.stream, 0) as u64;
    let cd_size = end_at(&set.stream) as u64 - cd;
    let zip = |locator_fix: &dyn Fn(&mut [u8])| {
        let mut stream = with_zip64_end(&set.stream, 0, (3, cd_size, cd), true);
        let end = end_at(&stream);
        // every end record field a sentinel: the ZIP64 end record's disk numbers (0) stand in
        stream[end + 4..end + 12].copy_from_slice(&[0xFF; 8]);
        stream[end + 12..end + 20].copy_from_slice(&[0xFF; 8]);
        locator_fix(&mut stream[end - 20..end]);
        let cuts = cuts_every(stream.len(), 16_384);
        recut(&stream, &cuts)
    };
    let volumes = zip(&|_| {});
    assert!(volumes.len() >= 3);
    let (live, result) = run_one(&volumes, ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    assert!(live.map().complete);
    // a locator that counts other disks, or points elsewhere, is caught
    let bad_disks = zip(&|l| l[16..20].copy_from_slice(&2u32.to_le_bytes()));
    let bad_offset = zip(&|l| l[8] ^= 1);
    let bad_disk = zip(&|l| l[4..8].copy_from_slice(&1u32.to_le_bytes()));
    for volumes in [bad_disks, bad_offset, bad_disk] {
        let (_, result) = run_one(&volumes, ZipLiveOptions::new());
        assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{result:?}");
    }
}

#[test]
fn single_segment_marker_does_not_rule_out_a_byte_split() {
    // APPNOTE 8.5.4: `PK00` starts an archive that was to be split but fit in one segment; cut with `split -b`
    let specs = three_deflated();
    let mut whole = build(&specs, &[], true, Alter::None);
    whole.stream[..4].copy_from_slice(b"PK00");
    let cuts = cuts_every(whole.stream.len(), 16_384);
    let volumes = recut(&whole.stream, &cuts);
    let (live, result) = run_one(&volumes, ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    for (i, spec) in specs.iter().enumerate() {
        assert_eq!(decode(&live.map(), i, &volumes), spec.data);
    }
}

#[test]
fn read_chunk_below_64_is_honoured() {
    let set = build(&[spec("s.txt", text(5_000, 72), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.limits.read_chunk = 16;
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let mut source = Widest(&mut articles, 0);
    assert_eq!(live.advance(&mut source).unwrap().wait, ZipLiveWait::Done);
    assert!(source.1 <= 16, "widest read {}", source.1);
}

#[test]
fn bytes_read_are_charged_to_source_bytes() {
    let set = build(&[spec("s.txt", text(30_000, 73), 8).desc(Desc::Signed)], &[], false, Alter::None);
    let mut articles = ArticleBuffer::new(1 << 30);
    insert_all(&mut articles, &set.volumes);
    let mut options = ZipLiveOptions::new();
    options.limits.source_bytes = set.stream.len() as u64; // room for the lengths, not for reading twice
    options.limits.source_bytes -= 1_000;
    let mut live = ZipLiveMap::new(options);
    // the volume length itself is over the bound
    assert!(matches!(live.set_volume_len(0, set.stream.len() as u64), Err(ZipLiveError::Limit { .. })));
    // without a length the walk reads volume 0's bytes, and the streamed member's data runs past the bound
    let result = live.advance(&mut articles);
    assert!(
        matches!(result, Err(ZipLiveError::Limit { resource: zipfast::progressive::Resource::SourceBytes, .. })),
        "{result:?}"
    );
}

fn zip64_end_bytes(disk: u32, cd_disk: u32, total: u64, cd_size: u64, cd_offset: u64) -> Vec<u8> {
    let mut out = b"PK\x06\x06".to_vec();
    out.extend(44u64.to_le_bytes());
    out.extend([45, 0, 45, 0]);
    out.extend(disk.to_le_bytes());
    out.extend(cd_disk.to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(cd_size.to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    out
}

fn locator_bytes(z_disk: u32, z_offset: u64, disks: u32) -> Vec<u8> {
    let mut out = b"PK\x06\x07".to_vec();
    out.extend(z_disk.to_le_bytes());
    out.extend(z_offset.to_le_bytes());
    out.extend(disks.to_le_bytes());
    out
}

fn malformed_what(result: Result<ZipLiveStatus, ZipLiveError>) -> &'static str {
    match result {
        Err(ZipLiveError::Malformed { what, .. }) => what,
        other => panic!("not Malformed: {other:?}"),
    }
}

#[test]
fn zip64_locator_total_disks_and_record_order() {
    let set = build(&[spec("a.txt", text(500, 74), 8), spec("b.txt", text(500, 75), 0)], &[], false, Alter::None);
    let end = end_at(&set.stream);
    let cd = central_at(&set.stream, 0) as u64;
    let cd_size = end as u64 - cd;
    let z64 = zip64_end_bytes(0, 0, 2, cd_size, cd);
    let with = |tail: &[&[u8]]| [&set.stream[..end], &tail.concat(), &set.stream[end..]].concat();
    // a single-disk archive whose locator counts 0 disks, as some writers have it
    let zip = with(&[&z64, &locator_bytes(0, end as u64, 0)]);
    let (_, result) = run_one(&[zip], ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    // ... and 1
    let zip = with(&[&z64, &locator_bytes(0, end as u64, 1)]);
    let (_, result) = run_one(&[zip], ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    // a second ZIP64 end record (each with its locator)
    let second = end as u64 + 76;
    let zip = with(&[&z64, &locator_bytes(0, end as u64, 1), &z64, &locator_bytes(0, second, 1)]);
    let (_, result) = run_one(&[zip], ZipLiveOptions::new());
    assert!(malformed_what(result).contains("second"));
    // a locator with no ZIP64 end record before it
    let zip = with(&[&locator_bytes(0, end as u64, 1)]);
    let (_, result) = run_one(&[zip], ZipLiveOptions::new());
    assert!(malformed_what(result).contains("without"));
}

#[test]
fn zip64_tail_straddling_a_volume_boundary() {
    // an Info-ZIP style split set: the ZIP64 end record ends disk L, the locator and end record make up disk L + 1
    let specs = three_deflated();
    let probe = build(&specs, &[], true, Alter::None);
    let mut cuts = cuts_every(probe.stream.len(), 16_384);
    let set = build(&specs, &cuts, true, Alter::None);
    let end = end_at(&set.stream);
    let last = cuts.len() as u32; // L
    let cd_disk = le16(&set.stream, end + 6) as u32;
    let cd_offset = u32::from_le_bytes(set.stream[end + 16..end + 20].try_into().unwrap()) as u64;
    let cd_size = u32::from_le_bytes(set.stream[end + 12..end + 16].try_into().unwrap()) as u64;
    let z_offset = (end - cuts.last().copied().unwrap_or(0)) as u64;
    let make = |z_disk_record: u32, z_disk_locator: u32, disks: u32| {
        let z64 = zip64_end_bytes(z_disk_record, cd_disk, 3, cd_size, cd_offset);
        let mut stream = [&set.stream[..end], &z64[..]].concat();
        let boundary = stream.len();
        stream.extend(locator_bytes(z_disk_locator, z_offset, disks));
        let eocd = stream.len();
        stream.extend(&set.stream[end..]);
        stream[eocd + 4..eocd + 6].copy_from_slice(&((last + 1) as u16).to_le_bytes());
        (stream, boundary)
    };
    let (stream, boundary) = make(last, last, last + 2);
    cuts.push(boundary);
    let volumes = recut(&stream, &cuts);
    assert_eq!(volumes.len() as u32, last + 2);
    let (live, result) = run_one(&volumes, ZipLiveOptions::new());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    for (i, spec) in specs.iter().enumerate() {
        assert_eq!(decode(&live.map(), i, &volumes), spec.data);
    }
    // the record and the locator naming the end record's disk instead, or disagreeing with each other
    for (record, locator) in [(last + 1, last + 1), (last, last + 1), (last + 1, last)] {
        let (stream, _) = make(record, locator, last + 2);
        let (_, result) = run_one(&recut(&stream, &cuts), ZipLiveOptions::new());
        assert!(matches!(result, Err(ZipLiveError::Malformed { .. })), "{record} {locator}: {result:?}");
    }
}

#[test]
fn source_bytes_set_to_the_volume_total_is_enough() {
    // many small streamed members: each stream's last read runs past its end, and the descriptor is read again
    let specs: Vec<Spec> =
        (0..200).map(|i| spec(&format!("m{i}.txt"), text(300 + i * 7, 80 + i as u64), 8).desc(Desc::Signed)).collect();
    let probe = build(&specs, &[], false, Alter::None);
    let cuts = cuts_every(probe.stream.len(), 8_192);
    let set = build(&specs, &cuts, false, Alter::None);
    let total: u64 = set.volumes.iter().map(|v| v.len() as u64).sum();
    let mut options = ZipLiveOptions::new();
    options.limits.source_bytes = total;
    let (live, result) = run_one(&set.volumes, options.clone());
    assert_eq!(result.unwrap().wait, ZipLiveWait::Done);
    assert_eq!(live.member_count(), 200);
    // and article by article, re-reading partial chunks as they grow
    let mut articles = ArticleBuffer::new(1 << 30);
    let mut live = ZipLiveMap::new(options);
    set_lens(&mut live, &set.volumes);
    let mut status = None;
    for (v, bytes) in set.volumes.iter().enumerate() {
        for (k, chunk) in bytes.chunks(1_000).enumerate() {
            articles.insert(v as u32, (k * 1_000) as u64, chunk).unwrap();
            status = Some(live.advance(&mut articles).unwrap());
        }
    }
    assert_eq!(status.unwrap().wait, ZipLiveWait::Done);
}
