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

//! Every member of a 7zAES-over-Copy folder maps to its folder's AES-CBC blocks, not only the first: output byte `o`
//! of a member at folder offset `s` is folder plaintext byte `s + o`, in AES block `(s + o) / 16`, which decrypts with
//! the ciphertext block before it (the folder IV for block 0). Fixtures in `tests/fixtures/sevenzip-cbc-members`,
//! made by 7-Zip 26.06.

use std::{
    fs::File,
    ops::Range,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use zipfast::map::*;
use zipfast::progressive::{
    ProgressiveResult, RangeRead, RangeSource, SourceId, SourceInfo, SourceLength, VolumeAnswer, VolumeRequest,
    VolumeSource,
};

const PASSWORD: &str = "zipfast-cbc";
/// (name, size, folder offset) of the six files, in folder order.
const FILES: [(&str, u64, u64); 6] = [
    ("a.bin", 1000, 0),
    ("b.bin", 777, 1000),
    ("c.bin", 5, 1777),
    ("d.bin", 4099, 1782),
    ("e.bin", 23, 5881),
    ("f.bin", 300, 5904),
];
const FOLDER_PACKED: u64 = 6208;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/sevenzip-cbc-members/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn single() -> Vec<Vec<u8>> {
    vec![fixture("members.7z")]
}

fn split() -> Vec<Vec<u8>> {
    (1..=3).map(|i| fixture(&format!("members-split.7z.{i:03}"))).collect()
}

fn sets() -> [(&'static str, Vec<Vec<u8>>); 2] {
    [("single", single()), ("split", split())]
}

/// The bytes of file `i`, as the fixture README gives them.
fn gold(i: usize) -> Vec<u8> {
    gold_sized(i, FILES[i].1)
}

/// The `len` bytes of file number `i` of a fixture made from the README's formula.
fn gold_sized(i: usize, len: u64) -> Vec<u8> {
    (0..len as usize).map(|j| ((j * 31 + i * 7 + j / 251) % 253) as u8).collect()
}

fn refs(volumes: &[Vec<u8>]) -> Vec<&[u8]> {
    volumes.iter().map(Vec::as_slice).collect()
}

fn map_of(volumes: &[Vec<u8>]) -> MemberMap {
    let map = MemberMap::from_memory(&refs(volumes), "members.7z.001", None).unwrap();
    assert!(map.complete);
    assert_eq!(map.members.len(), FILES.len());
    map
}

fn gather(volumes: &[Vec<u8>], spans: &[PackedSpan]) -> Vec<u8> {
    spans
        .iter()
        .flat_map(|s| volumes[s.volume as usize][s.packed.start as usize..s.packed.end as usize].iter().copied())
        .collect()
}

fn key_and_iv(map: &MemberMap) -> (Vec<u8>, [u8; 16]) {
    key_and_iv_with(map, PASSWORD)
}

fn key_and_iv_with(map: &MemberMap, password: &str) -> (Vec<u8>, [u8; 16]) {
    let Some(CipherParams::SevenZipAes { num_cycles_power, salt, iv }) = &map.folders[0].cipher else {
        panic!("{:?}", map.folders[0].cipher)
    };
    let key = zipfast::crypto::derive_7z_key(password, salt, *num_cycles_power).unwrap();
    (key.to_vec(), *iv)
}

/// The prefix of a CBC mapping: what the stream holds before output offset 0.
fn skip_of(m: &MapMember) -> u64 {
    match m.mapping {
        OutputMapping::CbcBlocks => 0,
        OutputMapping::CbcSkip { skip } => skip,
        other => panic!("{:?}: {other:?}", m.name),
    }
}

/// Decrypts the spans of `m` that `packed_spans(range)` names (the IV block first, unless they start at stream 0)
/// and returns the output they carry for `range`.
fn decrypt_range(volumes: &[Vec<u8>], m: &MapMember, key: &[u8], iv: &[u8; 16], range: Range<u64>) -> Vec<u8> {
    let spans = m.packed_spans(range.clone()).unwrap();
    let first = spans[0].stream.start;
    let mut bytes = gather(volumes, &spans);
    let iv: [u8; 16] = if first == 0 { *iv } else { bytes.drain(..16).collect::<Vec<_>>().try_into().unwrap() };
    let plain = zipfast::crypto::decrypt_cbc(key, &iv, &bytes).unwrap();
    // stream offset of plain[0], then output offset
    let at = if first == 0 { 0 } else { first + 16 };
    let from = (range.start + skip_of(m) - at) as usize;
    plain[from..from + (range.end - range.start) as usize].to_vec()
}

/// The ranges of `m`'s stream that `out` needs at the least: the blocks holding it and the one before them, unless
/// the first is stream block 0.
fn minimal_stream(m: &MapMember, out: Range<u64>) -> Range<u64> {
    let skip = skip_of(m);
    let first = (out.start + skip) & !15;
    first.saturating_sub(16)..(out.end + skip).next_multiple_of(16)
}

#[test]
fn every_member_of_the_folder_maps_to_its_cbc_blocks() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        assert_eq!(map.folders.len(), 1, "{label}");
        let kinds: Vec<_> = map.folders[0].coders.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&CoderKind::Aes) && kinds.contains(&CoderKind::Copy), "{label}: {kinds:?}");
        assert_eq!(map.folders[0].pack_sizes, vec![FOLDER_PACKED], "{label}");
        for (i, &(name, size, offset)) in FILES.iter().enumerate() {
            let m = &map.members[i];
            assert_eq!(m.name.as_deref(), Some(name), "{label}");
            assert_eq!(m.unpacked_size, Some(size), "{label} {name}");
            assert_eq!(m.folder, Some(FolderSlot { index: 0, offset }), "{label} {name}");
            assert_eq!(m.method, MapMethod::Stored, "{label} {name}");
            assert!(m.encrypted && m.complete, "{label} {name}");
            assert_eq!(m.cipher, map.folders[0].cipher, "{label} {name}");
            // the stream starts one block before the block holding the member's first byte (at 0 for blocks 0, 1)
            let from = (offset & !15).saturating_sub(16);
            let want =
                if offset == 0 { OutputMapping::CbcBlocks } else { OutputMapping::CbcSkip { skip: offset - from } };
            assert_eq!(m.mapping, want, "{label} {name}");
            let end = (offset + size).next_multiple_of(16);
            assert_eq!(m.packed_size, end - from, "{label} {name}");
            // the pieces are the folder's ciphertext from `from` to `end`, in stream order
            let folder: Vec<u8> = gather(&volumes, &map.folders[0].packed);
            let pieces: Vec<u8> = m
                .pieces
                .iter()
                .flat_map(|p| volumes[p.volume as usize][p.packed.start as usize..p.packed.end as usize].to_vec())
                .collect();
            assert_eq!(pieces, folder[from as usize..end as usize], "{label} {name}");
            assert!(m.pieces.last().unwrap().final_part);
            let mut stream = 0;
            for p in &m.pieces {
                assert_eq!(p.stream_offset, stream);
                let len = p.packed.end - p.packed.start;
                let skip = skip_of(m);
                let out = stream.saturating_sub(skip).min(size)..(stream + len).saturating_sub(skip).min(size);
                assert_eq!(p.out, Some(out), "{label} {name}");
                stream += len;
            }
        }
        if label == "split" {
            // d.bin crosses both volume boundaries
            assert!(map.members[3].pieces.len() > 1);
        }
    }
}

#[test]
fn the_first_member_maps_as_before() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        let m = &map.members[0];
        assert_eq!(m.mapping, OutputMapping::CbcBlocks, "{label}");
        assert_eq!(m.packed_size, 1008, "{label}");
        assert_eq!(m.pieces[0].stream_offset, 0);
        let restart = member_restart(&map, 0).unwrap();
        assert_eq!((restart.layer, restart.grain, restart.stream_start), (Layer::StoredCbc, RestartGrain::Block16, 0));
        let (key, iv) = key_and_iv(&map);
        for range in [0..1000u64, 0..1, 15..17, 500..600, 999..1000, 16..32] {
            let spans = m.packed_spans(range.clone()).unwrap();
            let floor = range.start & !15;
            assert_eq!(spans[0].stream.start, floor.saturating_sub(16), "{label} {range:?}");
            assert_eq!(spans.last().unwrap().stream.end, range.end.next_multiple_of(16), "{label} {range:?}");
            let want = &gold(0)[range.start as usize..range.end as usize];
            assert_eq!(decrypt_range(&volumes, m, &key, &iv, range.clone()), want, "{label} {range:?}");
        }
        for offset in [0u64, 1, 15, 16, 17, 999] {
            let plan = open_at(&map, 0, offset, &OpenAtOptions::default()).unwrap();
            assert_eq!(plan.start, Start::At { output: offset & !15 }, "{label} {offset}");
            assert_eq!(plan.spans, m.packed_spans((offset & !15)..1000).unwrap());
        }
        let mut out = Vec::new();
        let done = extract_member_from(&refs(&volumes), &map, 0, 0, Some(PASSWORD), &mut out).unwrap();
        assert_eq!(out, gold(0));
        assert!(done.password_verified);
    }
}

#[test]
fn any_range_of_a_later_member_decrypts_byte_exact_from_its_spans() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        let (key, iv) = key_and_iv(&map);
        for (i, &(name, size, _)) in FILES.iter().enumerate().skip(1) {
            let m = &map.members[i];
            let gold = gold(i);
            let mut ranges = vec![0..size, 0..1, size - 1..size];
            for a in [1u64, 2, 7, 15, 16, 17, 31, 33, 100, 777, 2049, 4000] {
                for len in [1u64, 2, 15, 16, 17, 40, 333] {
                    if a + len <= size {
                        ranges.push(a..a + len);
                    }
                }
            }
            for range in ranges {
                let spans = m.packed_spans(range.clone()).unwrap();
                // only the blocks the range needs, and the one before them
                let need = minimal_stream(m, range.clone());
                assert_eq!(spans.first().unwrap().stream.start, need.start, "{label} {name} {range:?}");
                assert_eq!(spans.last().unwrap().stream.end, need.end, "{label} {name} {range:?}");
                let held: u64 = spans.iter().map(|s| s.packed.end - s.packed.start).sum();
                assert_eq!(held, need.end - need.start, "{label} {name} {range:?}");
                let want = &gold[range.start as usize..range.end as usize];
                assert_eq!(decrypt_range(&volumes, m, &key, &iv, range.clone()), want, "{label} {name} {range:?}");
            }
        }
    }
}

// ---- A volume source that records every byte read ----

type Reads = Arc<Mutex<Vec<(u32, Range<u64>)>>>;

struct Volume {
    index: u32,
    bytes: Vec<u8>,
    reads: Reads,
}

impl RangeSource for Volume {
    fn info(&self) -> SourceInfo {
        SourceInfo {
            id: SourceId(u128::from(self.index) + 1),
            generation: 0,
            extent: self.bytes.len() as u64,
            length: SourceLength::Final(self.bytes.len() as u64),
        }
    }
    fn backing_files(&self) -> &[File] {
        &[]
    }
    fn read_at(&mut self, at: u64, buf: &mut [u8], _: &mut Context<'_>) -> ProgressiveResult<RangeRead> {
        let end = (at as usize + buf.len()).min(self.bytes.len());
        let n = end.saturating_sub(at as usize);
        buf[..n].copy_from_slice(&self.bytes[at as usize..end]);
        self.reads.lock().unwrap().push((self.index, at..at + n as u64));
        Ok(RangeRead::Filled { count: n })
    }
}

struct Counting {
    volumes: Vec<Vec<u8>>,
    reads: Reads,
}

impl VolumeSource for Counting {
    fn volume(&mut self, r: &VolumeRequest, _: &mut Context<'_>) -> ProgressiveResult<VolumeAnswer> {
        let Some(bytes) = self.volumes.get(r.index as usize) else { return Ok(VolumeAnswer::Missing) };
        Ok(VolumeAnswer::Ready(Box::new(Volume { index: r.index, bytes: bytes.clone(), reads: self.reads.clone() })))
    }
}

/// Per volume, the sorted, merged byte ranges of `ranges`.
fn merged(mut ranges: Vec<(u32, Range<u64>)>) -> Vec<(u32, Range<u64>)> {
    ranges.retain(|(_, r)| r.start < r.end);
    ranges.sort_by_key(|(v, r)| (*v, r.start));
    let mut out: Vec<(u32, Range<u64>)> = Vec::new();
    for (v, r) in ranges {
        match out.last_mut() {
            Some((lv, last)) if *lv == v && r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push((v, r)),
        }
    }
    out
}

/// Reads `len` output bytes of member `member` from `at` through a [`MemberReader`] that reads 16 bytes at a time, and
/// returns them with the volume bytes it read.
fn read_counted(
    volumes: &[Vec<u8>],
    map: &MemberMap,
    (member, at, len): (usize, u64, u64),
    password: &str,
) -> (Vec<u8>, Vec<(u32, Range<u64>)>) {
    let reads = Reads::default();
    let source = Counting { volumes: volumes.to_vec(), reads: reads.clone() };
    let mut options = MapOptions::new("members.7z.001").password(Some(password));
    options.limits.read_chunk = 16;
    let mut reader = MemberReader::new(Box::new(source), map, member, at, options).unwrap();
    let mut out = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    while (out.len() as u64) < len {
        let mut buf = vec![0; (len - out.len() as u64) as usize];
        match reader.poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(0)) => break,
            Poll::Ready(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Poll::Ready(Err(e)) => panic!("member {member} at {at}: {e:?}"),
            Poll::Pending => panic!("the source never waits"),
        }
    }
    let reads = reads.lock().unwrap().clone();
    (out, merged(reads))
}

#[test]
fn a_member_reader_reads_only_the_blocks_a_later_members_range_needs() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        for (member, at, len) in [(1usize, 0u64, 1u64), (1, 7, 40), (1, 776, 1), (2, 0, 5), (2, 3, 2), (3, 0, 17)] {
            check_counted(label, &volumes, &map, member, at, len);
        }
        for (member, at, len) in [(3, 1000, 333), (3, 4098, 1), (4, 9, 14), (5, 0, 300), (5, 150, 16)] {
            check_counted(label, &volumes, &map, member, at, len);
        }
    }
}

fn check_counted(label: &str, volumes: &[Vec<u8>], map: &MemberMap, member: usize, at: u64, len: u64) {
    check_counted_with(label, volumes, map, (member, at, len), PASSWORD, &gold(member));
}

/// Reads `len` bytes of `member` from `at` through a counting reader: they are `gold`'s, and the reader read exactly
/// the packed spans the range needs.
fn check_counted_with(
    label: &str,
    volumes: &[Vec<u8>],
    map: &MemberMap,
    (member, at, len): (usize, u64, u64),
    password: &str,
    gold: &[u8],
) {
    let m = &map.members[member];
    let (out, reads) = read_counted(volumes, map, (member, at, len), password);
    assert_eq!(out, gold[at as usize..(at + len) as usize], "{label} member {member} {at}+{len}");
    let want: Vec<_> =
        m.packed_spans(at..at + len).unwrap().into_iter().map(|s| (s.volume, s.packed)).collect::<Vec<_>>();
    assert_eq!(reads, merged(want), "{label} member {member} {at}+{len}");
}

#[test]
fn whole_later_members_stream_with_their_crc32_checked() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        let (key, iv) = key_and_iv(&map);
        for (i, &(name, size, _)) in FILES.iter().enumerate().skip(1) {
            let m = &map.members[i];
            let plain = decrypt_range(&volumes, m, &key, &iv, 0..size);
            assert_eq!(Some(zipfast::crc32::hash(&plain)), m.checks.unwrap().crc32, "{label} {name}");
            assert_eq!(plain, gold(i), "{label} {name}");
            // from offset 0 the reader checks the member's CRC32 at its end
            let mut out = Vec::new();
            extract_member_from(&refs(&volumes), &map, i, 0, Some(PASSWORD), &mut out).unwrap();
            assert_eq!(out, plain, "{label} {name}");
            let mid = size / 2 + 3;
            let mut out = Vec::new();
            extract_member_from(&refs(&volumes), &map, i, mid, Some(PASSWORD), &mut out).unwrap();
            assert_eq!(out, &plain[mid as usize..], "{label} {name}");
        }
        // a wrong password decrypts to bytes whose CRC32 does not match
        let wrong = extract_member_from(&refs(&volumes), &map, 3, 0, Some("nope"), &mut Vec::new()).unwrap_err();
        assert!(matches!(wrong, ExtractFromError::MemberBad { .. }), "{label}: {wrong:?}");
        // a declared CRC32 that does not match the plaintext fails the read
        let mut bad = map.clone();
        let checks = bad.members[4].checks.as_mut().unwrap();
        checks.crc32 = checks.crc32.map(|c| c ^ 1);
        let error = extract_member_from(&refs(&volumes), &bad, 4, 0, Some(PASSWORD), &mut Vec::new()).unwrap_err();
        assert!(matches!(error, ExtractFromError::MemberBad { .. }), "{label}: {error:?}");
    }
}

#[test]
fn member_restart_reports_folder_blocks_for_later_members() {
    for (label, volumes) in sets() {
        let map = map_of(&volumes);
        let (key, iv) = key_and_iv(&map);
        for (i, &(name, size, offset)) in FILES.iter().enumerate().skip(1) {
            let m = &map.members[i];
            let restart = member_restart(&map, i).unwrap();
            assert_eq!(restart.layer, Layer::StoredCbc, "{label} {name}");
            assert_eq!(restart.grain, RestartGrain::Block16, "{label} {name}");
            assert!(!restart.encrypted);
            assert_eq!(restart.stream_start, offset, "{label} {name}");
            assert_eq!(restart.size, Some(size));
            for target in [0u64, 1, 2, 3, 4, 15, 16, 17, 100, 1000, 4098].into_iter().filter(|&t| t < size) {
                let plan = open_at(&map, i, target, &OpenAtOptions::default()).unwrap();
                let Start::At { output } = plan.start else { panic!("{:?}", plan.start) };
                // the last folder block start at or before the target, or the member's start inside its block
                assert!(output <= target, "{label} {name} {target}");
                assert!(output == 0 || (offset + output).is_multiple_of(16), "{label} {name} {target}: {output}");
                assert!(target - output < 16 || output == 0 && offset + target < (offset & !15) + 16);
                assert_eq!(plan.spans, m.packed_spans(output..size).unwrap(), "{label} {name} {target}");
                assert_eq!(plan.fetch_from, plan.spans[0].stream.start);
                // decrypting the plan's spans from their first block gives the member's output from `output`
                let mut bytes = gather(&volumes, &plan.spans);
                let first = plan.fetch_from;
                let block_iv: [u8; 16] =
                    if first == 0 { iv } else { bytes.drain(..16).collect::<Vec<_>>().try_into().unwrap() };
                let plain = zipfast::crypto::decrypt_cbc(&key, &block_iv, &bytes).unwrap();
                let at = if first == 0 { 0 } else { first + 16 };
                let from = (output + skip_of(m) - at) as usize;
                let want = &gold(i)[output as usize..];
                assert_eq!(&plain[from..from + want.len()], want, "{label} {name} {target}");
            }
        }
    }
}

#[test]
fn the_feed_decoder_refuses_later_members_with_a_typed_error() {
    let volumes = single();
    let map = map_of(&volumes);
    for i in 1..FILES.len() {
        let options = FeedOptions { password: Some(PASSWORD.into()), ..FeedOptions::default() };
        let error = FeedDecoder::new(&map, i, options).unwrap_err();
        assert!(matches!(error, FeedError::Unsupported(FeedUnsupported::CbcSkip)), "{i}: {error:?}");
    }
}

/// `archive` with its folder's packed size (the PackInfo size of a plain header) set to `size`, the start header's
/// CRCs fixed up.
fn with_pack_size(archive: &[u8], size: u64) -> Vec<u8> {
    let mut a = archive.to_vec();
    let next = u64::from_le_bytes(a[12..20].try_into().unwrap()) as usize + 32;
    let len = u64::from_le_bytes(a[20..28].try_into().unwrap()) as usize;
    // Header, MainStreamsInfo, PackInfo, pack position 0, one packed stream, Size: then the size, as a 2-byte number
    assert_eq!(a[next..next + 6], [0x01, 0x04, 0x06, 0x00, 0x01, 0x09]);
    let at = next + 6;
    assert_eq!(a[at] & 0xC0, 0x80);
    assert_eq!(u64::from(a[at] & 0x3F) << 8 | u64::from(a[at + 1]), FOLDER_PACKED);
    assert!(size < 1 << 14);
    a[at] = 0x80 | (size >> 8) as u8;
    a[at + 1] = size as u8;
    let crc = zipfast::crc32::hash(&a[next..next + len]);
    a[28..32].copy_from_slice(&crc.to_le_bytes());
    let crc = zipfast::crc32::hash(&a[12..32]);
    a[8..12].copy_from_slice(&crc.to_le_bytes());
    a
}

#[test]
fn malformed_folder_sizes_are_rejected() {
    let archive = fixture("members.7z");
    let good = MemberMap::from_memory(&[&with_pack_size(&archive, FOLDER_PACKED)], "members.7z", None).unwrap();
    // A packed stream that ends inside the last member's blocks (f.bin's end at 6204, its block at 6208) is damage
    // to that member only: it stays unmapped and is refused, and a to e map and read as before.
    for size in [6192u64, 6200, 6204] {
        let bad = with_pack_size(&archive, size);
        let map = MemberMap::from_memory(&[&bad], "members.7z", None).unwrap();
        assert!(map.complete);
        let f = &map.members[5];
        assert_eq!(f.mapping, OutputMapping::None, "{size}");
        assert!(f.pieces.is_empty(), "{size}");
        let error = extract_member_from(&[&bad], &map, 5, 0, Some(PASSWORD), &mut Vec::new()).unwrap_err();
        assert!(matches!(error, ExtractFromError::Unsupported(UnsupportedRead::UnmappedCipher)), "{size}: {error:?}");
        for i in 0..5 {
            assert_eq!(map.members[i].mapping, good.members[i].mapping, "{size} {i}");
            assert_eq!(map.members[i].pieces, good.members[i].pieces, "{size} {i}");
            let mut out = Vec::new();
            extract_member_from(&[&bad], &map, i, 0, Some(PASSWORD), &mut out).unwrap();
            assert_eq!(out, gold(i), "{size} {i}");
        }
    }
    // A packed stream that ends inside the first member's blocks fails the map, as before.
    for size in [1000u64, 1007] {
        let bad = with_pack_size(&archive, size);
        let error = MemberMap::from_memory(&[&bad], "members.7z", None).unwrap_err();
        assert!(matches!(error, MapError::Malformed { .. }), "{size}: {error:?}");
    }

    // A hand-edited map is checked before anything is read, and never panics.
    let volumes = single();
    let map = map_of(&volumes);
    let read = |map: &MemberMap, member: usize, at: u64| {
        extract_member_from(&refs(&volumes), map, member, at, Some(PASSWORD), &mut Vec::new())
    };
    // pieces that do not fill the stream the prefix and size imply
    let mut bad = map.clone();
    bad.members[2].mapping = OutputMapping::CbcSkip { skip: 33 };
    let error = read(&bad, 2, 0).unwrap_err();
    assert!(matches!(error, ExtractFromError::Malformed(_)), "{error:?}");
    // a size whose blocks overflow
    let mut bad = map.clone();
    bad.members[3].unpacked_size = Some(u64::MAX - 3);
    assert!(matches!(read(&bad, 3, 0).unwrap_err(), ExtractFromError::Malformed(_)));
    assert!(bad.members[3].packed_spans(u64::MAX - 20..u64::MAX).is_none());
    let _ = open_at(&bad, 3, u64::MAX - 5, &OpenAtOptions::default());
    let _ = member_restart(&bad, 3);
    // a prefix that overflows
    let mut bad = map.clone();
    bad.members[4].mapping = OutputMapping::CbcSkip { skip: u64::MAX };
    assert!(matches!(read(&bad, 4, 0).unwrap_err(), ExtractFromError::Malformed(_)));
    assert!(bad.members[4].packed_spans(0..10).is_none());
    let _ = open_at(&bad, 4, 1, &OpenAtOptions::default());
    // a prefix that does not put the stream on a folder block: folder offset 24 less 5 is not a multiple of 16
    let mut bad = map.clone();
    bad.members[1].mapping = OutputMapping::CbcSkip { skip: 5 };
    bad.members[1].folder = Some(FolderSlot { index: 0, offset: 24 });
    assert!(matches!(open_at(&bad, 1, 20, &OpenAtOptions::default()), Err(OpenAtError::Malformed(_))));
    assert!(matches!(member_restart(&bad, 1), Err(OpenAtError::Malformed(_))));
    assert!(matches!(read(&bad, 1, 0).unwrap_err(), ExtractFromError::Malformed(_)));
    // a CbcSkip member without CBC cipher parameters
    let mut bad = map.clone();
    bad.members[5].cipher = None;
    assert!(matches!(read(&bad, 5, 0).unwrap_err(), ExtractFromError::Malformed(_)));
}

#[test]
fn extraction_of_a_folder_cut_inside_its_last_member_keeps_the_others() {
    use zipfast::extract::{self, Mode, Options};
    let archive = fixture("members.7z");
    // A whole-block cut. (A packed size that is not a multiple of 16, such as 6200, fails every member in the
    // extractor's folder decoder, on main as here: extraction does not go through the member map.)
    for size in [6192u64] {
        let root = std::env::temp_dir().join(format!("zf-cbc-members-{size}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("members.7z");
        std::fs::write(&path, with_pack_size(&archive, size)).unwrap();
        let dest = root.join("out");
        let options = Options { mode: Mode::Extract, dest: dest.clone(), ..Default::default() };
        let result = extract::run_with_password(&path, &options, Some(PASSWORD), |_| {});
        let failed = match &result {
            Ok(summary) => summary.errors.iter().any(|e| e.contains("f.bin")),
            Err(_) => true,
        };
        assert!(failed, "{size}: f.bin must fail: {result:?}");
        for (i, &(name, _, _)) in FILES.iter().enumerate().take(5) {
            let got = std::fs::read(dest.join(name)).unwrap_or_else(|e| panic!("{size} {name}: {e}"));
            assert_eq!(got, gold(i), "{size} {name}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}

// ---- Members at small folder offsets (tests/fixtures/sevenzip-cbc-members/small.7z) ----

/// (name, size, folder offset) of `small.7z`'s seven files: offsets in blocks 0 to 5, two of them on a block start,
/// and a last member ending one byte before the folder's padded end.
const SMALL: [(&str, u64, u64); 7] = [
    ("a.bin", 5, 0),
    ("b.bin", 11, 5),
    ("c.bin", 16, 16),
    ("d.bin", 7, 32),
    ("e.bin", 9, 39),
    ("f.bin", 33, 48),
    ("g.bin", 14, 81),
];
const SMALL_PASSWORD: &str = "pw";

#[test]
fn members_at_small_folder_offsets_read_every_range_byte_exact() {
    let volumes = vec![fixture("small.7z")];
    let map = MemberMap::from_memory(&refs(&volumes), "small.7z", None).unwrap();
    assert!(map.complete);
    assert_eq!(map.members.len(), SMALL.len());
    assert_eq!(map.folders[0].pack_sizes, vec![96]);
    let (key, iv) = key_and_iv_with(&map, SMALL_PASSWORD);
    for (i, &(name, size, offset)) in SMALL.iter().enumerate() {
        let m = &map.members[i];
        let gold = gold_sized(i, size);
        assert_eq!(m.name.as_deref(), Some(name));
        assert_eq!(m.folder, Some(FolderSlot { index: 0, offset }), "{name}");
        let from = (offset & !15).saturating_sub(16);
        let want = if offset == 0 { OutputMapping::CbcBlocks } else { OutputMapping::CbcSkip { skip: offset - from } };
        assert_eq!(m.mapping, want, "{name}");
        let restart = member_restart(&map, i).unwrap();
        assert_eq!(
            (restart.layer, restart.grain, restart.stream_start),
            (Layer::StoredCbc, RestartGrain::Block16, offset)
        );
        for a in 0..size {
            for b in a + 1..=size {
                assert_eq!(
                    decrypt_range(&volumes, m, &key, &iv, a..b),
                    gold[a as usize..b as usize],
                    "{name} {a}..{b}"
                );
                // through a counting reader: short ranges and ranges to the end (each derives the key again)
                if b - a <= 2 || b == size {
                    check_counted_with("small", &volumes, &map, (i, a, b - a), SMALL_PASSWORD, &gold);
                }
            }
            let mut out = Vec::new();
            extract_member_from(&refs(&volumes), &map, i, a, Some(SMALL_PASSWORD), &mut out).unwrap();
            assert_eq!(out, gold[a as usize..], "{name} from {a}");
            let plan = open_at(&map, i, a, &OpenAtOptions::default()).unwrap();
            let Start::At { output } = plan.start else { panic!("{:?}", plan.start) };
            // the folder block holding the target starts at `output`, or before the member when `output` is 0
            assert!(output <= a, "{name} {a}: {output}");
            assert_eq!((offset + output) / 16, (offset + a) / 16, "{name} {a}: {output}");
            assert!(output == 0 || (offset + output).is_multiple_of(16), "{name} {a}: {output}");
            let mut bytes = gather(&volumes, &plan.spans);
            let first = plan.fetch_from;
            let block_iv: [u8; 16] =
                if first == 0 { iv } else { bytes.drain(..16).collect::<Vec<_>>().try_into().unwrap() };
            let plain = zipfast::crypto::decrypt_cbc(&key, &block_iv, &bytes).unwrap();
            let at = if first == 0 { 0 } else { first + 16 };
            let f = (output + skip_of(m) - at) as usize;
            assert_eq!(&plain[f..f + (size - output) as usize], &gold[output as usize..], "{name} open_at {a}");
        }
    }
}

// ---- Probe on a later member named as media (tests/fixtures/sevenzip-cbc-members/media.7z) ----

#[test]
fn probe_judges_a_later_member_by_its_own_plaintext() {
    use zipfast::probe::{Borrowable, MediaKind, Packing, PasswordNeed, PasswordProof, probe};
    let archive = fixture("media.7z");
    let map = MemberMap::from_memory(&[&archive], "media.7z", None).unwrap();
    // film.mkv follows the 21-byte a.txt: its stream starts at folder byte 0, 21 bytes before its output
    assert_eq!(map.members[1].name.as_deref(), Some("film.mkv"));
    assert_eq!(map.members[1].mapping, OutputMapping::CbcSkip { skip: 21 });
    let Packing::SevenZip(right) = probe(&archive, None, Some("zipfast-cbc")).unwrap() else { panic!() };
    assert_eq!(right.borrowable, Borrowable::YesWithPassword(PasswordProof::Plaintext));
    let media = right.first_media.unwrap();
    assert_eq!(media.index, 1);
    assert_eq!(media.sniffed.map(|s| s.kind), Some(MediaKind::Mkv));
    let Packing::SevenZip(wrong) = probe(&archive, None, Some("nope")).unwrap() else { panic!() };
    assert_eq!(wrong.borrowable, Borrowable::NeedsPassword(PasswordNeed::WrongPassword));
    let Packing::SevenZip(none) = probe(&archive, None, None).unwrap() else { panic!() };
    assert_eq!(none.borrowable, Borrowable::NeedsPassword(PasswordNeed::DataEncrypted));
}
