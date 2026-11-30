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

//! A compressed RAR 5.0 member whose later volume is missing: the session emits everything the decoder finally
//! decoded before it reports the stop, so the retained provisional artifact covers it (instead of stopping at the
//! decoder's last periodic emit, up to 4 MiB behind), short of a filter whose range is not yet whole.

mod common;
use common::{FileSpec, SIG, end_block, file_block, main_block};
use std::{
    ffi::OsString,
    fs::File,
    task::{Context, Poll, Waker},
};
use zipfast::progressive::*;
use zipfast::rar5::testenc::{Op, model, tuned_block};

/// Unpacked size of the member: well past the 4 MiB the decoder emits at.
const SIZE: usize = 12 << 20;
/// Ops per block, each block with its own tables (as `rar a -m3` writes blocks of a few tens of KiB).
const PER_BLOCK: usize = 2000;
/// The dictionary-size power in the compression info: 128 KiB << 7 = 16 MiB, so the window holds the whole member
/// and the decoder emits every 4 MiB (half the window, capped at 4 MiB).
const DICT_POWER: u64 = 7;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Literal runs (letters only: no 0xE8/0xE9 byte, so an E8 filter leaves the output as it is) and matches
/// reaching up to 1 MiB back, until `SIZE` bytes.
fn ops() -> Vec<Op> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut ops = Vec::new();
    let mut out = 0u64;
    while (out as usize) < SIZE {
        if out < 4096 || rng.below(3) == 0 {
            for _ in 0..8 + rng.below(32) {
                ops.push(Op::Lit(b'a' + rng.below(26) as u8));
                out += 1;
            }
        } else {
            let len = 8 + rng.below(200) as u32;
            let dist = 1 + rng.below(out.min(1 << 20));
            ops.push(Op::Match(len, dist));
            out += u64::from(len);
        }
    }
    ops
}

fn op_len(op: &Op) -> u64 {
    match op {
        Op::Lit(_) => 1,
        Op::Match(len, _) | Op::Rep(_, len) => u64::from(*len),
        Op::Last | Op::Filter { .. } => unreachable!("not generated"),
    }
}

/// The packed stream of `blocks` (op runs), with each block's end: (packed offset, output offset).
fn pack(blocks: &[Vec<Op>]) -> (Vec<u8>, Vec<(usize, u64)>) {
    let mut packed = Vec::new();
    let mut ends = Vec::new();
    let mut out = 0;
    for (i, b) in blocks.iter().enumerate() {
        packed.extend(tuned_block(b, i + 1 == blocks.len()));
        out += b.iter().filter(|op| !matches!(op, Op::Filter { .. })).map(op_len).sum::<u64>();
        ends.push((packed.len(), out));
    }
    (packed, ends)
}

/// The packed stream cut into volumes at `cuts`, as `rar a -v` splits a member's data.
fn volumes(packed: &[u8], cuts: &[usize], data: &[u8]) -> Vec<Vec<u8>> {
    let mut spec = FileSpec::new("one", packed);
    spec.method = 3 | (DICT_POWER << 3);
    spec.size = Some(data.len() as u64);
    let mut bounds = vec![0];
    bounds.extend_from_slice(cuts);
    bounds.push(packed.len());
    let n = bounds.len() - 1;
    (0..n)
        .map(|i| {
            let part = &packed[bounds[i]..bounds[i + 1]];
            let last = i + 1 == n;
            let mut out = SIG.to_vec();
            out.extend(main_block(true, if i == 0 { None } else { Some(i as u64) }));
            // a split part carries its packed data's CRC, the last one the file's
            let crc = if last { crc32fast::hash(data) } else { crc32fast::hash(part) };
            out.extend(file_block(&spec, part, crc, i > 0, !last));
            out.extend(end_block(!last));
            out
        })
        .collect()
}

struct Collect(Vec<u8>);
impl zipfast::rar5::unpack::Sink for Collect {
    fn put(&mut self, bytes: &[u8]) -> zipfast::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// What the whole packed stream decodes to (filters applied).
fn decode(packed: &[u8], size: usize) -> Vec<u8> {
    let mut dec = zipfast::rar5::unpack::Unpacker::new(zipfast::rar5::unpack::Window::full(1 << 24)).unwrap();
    dec.set_threads(0, u64::MAX);
    dec.reset(Some(size as u64));
    let mut out = Collect(Vec::new());
    dec.feed(packed, &mut out).unwrap();
    dec.finish(&mut out).unwrap();
    out.0
}

struct Bytes {
    data: Vec<u8>,
    id: u128,
}
impl RangeSource for Bytes {
    fn info(&self) -> SourceInfo {
        SourceInfo {
            id: SourceId(self.id),
            generation: 0,
            extent: self.data.len() as u64,
            length: SourceLength::Final(self.data.len() as u64),
        }
    }
    fn backing_files(&self) -> &[File] {
        &[]
    }
    fn read_at(&mut self, at: u64, buf: &mut [u8], _: &mut Context<'_>) -> ProgressiveResult<RangeRead> {
        let n = buf.len().min(self.data.len() - at as usize);
        buf[..n].copy_from_slice(&self.data[at as usize..at as usize + n]);
        Ok(RangeRead::Filled { count: n })
    }
}
/// The volumes given; any later one is missing.
struct Provider(Vec<Option<Vec<u8>>>);
impl VolumeSource for Provider {
    fn volume(&mut self, r: &VolumeRequest, _: &mut Context<'_>) -> ProgressiveResult<VolumeAnswer> {
        Ok(match self.0.get_mut(r.index as usize).and_then(Option::take) {
            Some(data) => VolumeAnswer::Ready(Box::new(Bytes { data, id: u128::from(r.index) + 1 })),
            None => VolumeAnswer::Missing,
        })
    }
}

fn options(dir: &std::path::Path) -> ProgressiveOptions {
    let mut o = ProgressiveOptions::new(
        zipfast::extract::Options {
            mode: zipfast::extract::Mode::Extract,
            dest: dir.to_owned(),
            overwrite: zipfast::extract::Overwrite::Always,
            flatten: false,
            threads: Some(1),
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
            keep_broken: false,
            attempt_continued_members: false,
            encrypted_links: Default::default(),
            damaged_input: Default::default(),
            unsupported_filters: Default::default(),
            unverified_output: Default::default(),
            salvage_truncated_zip: false,
            seven_zip_strict: false,
            unix_modes: Default::default(),
            backslashes: Default::default(),
            hard_link_targets: Default::default(),
            rar4_raw_names: false,
            folder_times: Default::default(),
        },
        OsString::from("a.part01.rar"),
    );
    o.artifact_aftermath = ArtifactAftermath::RetainProvisional;
    o
}

fn read_all(a: &mut Artifact) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0; 1 << 16];
    loop {
        match a.read_at(out.len() as u64, &mut buf).unwrap() {
            ArtifactRead::Filled { count } => out.extend_from_slice(&buf[..count]),
            ArtifactRead::End => break,
            other => panic!("unexpected read {other:?}"),
        }
    }
    out
}

/// Runs a session over `given` volumes (the next one missing) to its MissingVolume termination; the retained
/// artifact, and the directory it lives in.
fn cut_off(given: Vec<Vec<u8>>) -> (Artifact, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let provider = Provider(given.into_iter().map(Some).collect());
    let mut s = ProgressiveSession::new(Box::new(provider), options(tmp.path())).unwrap();
    loop {
        match s.poll_event(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(Some(ProgressiveEvent::SessionTerminated { failure, artifact: Some(a), .. }))) => {
                assert!(matches!(failure.kind, FailureKind::MissingVolume), "{failure}");
                assert_eq!(failure.context.inner_offset, Some(a.produced_extent()));
                assert!(matches!(a.evidence(), ArtifactEvidence::Provisional));
                break (a, tmp);
            }
            Poll::Ready(Ok(Some(ProgressiveEvent::MemberFinished { .. }))) => panic!("the member must not finish"),
            Poll::Ready(Ok(Some(_))) => {}
            Poll::Pending => {}
            Poll::Ready(Err(failure)) => panic!("unexpected failure {failure}"),
            Poll::Ready(_) => panic!("unexpected poll"),
        }
    }
}

#[test]
fn missing_volume_emits_every_settled_block_of_a_compressed_member() {
    let ops = ops();
    let data = model(&ops);
    let blocks: Vec<Vec<Op>> = ops.chunks(PER_BLOCK).map(<[Op]>::to_vec).collect();
    let (packed, ends) = pack(&blocks);
    assert_eq!(decode(&packed, data.len()), data, "the fixture decodes to its model");
    // the second volume ends inside a block past the middle; the third volume is missing
    let b = ends.iter().position(|&(p, _)| p > packed.len() / 2).unwrap();
    let cut = (ends[b - 1].0 + ends[b].0) / 2;
    let vols = volumes(&packed, &[cut / 2, cut, cut + (packed.len() - cut) / 2], &data);
    let (mut a, _dir) = cut_off(vols[..2].to_vec());
    let settled = ends[b - 1].1;
    let produced = a.produced_extent();
    eprintln!("decoded (whole blocks in): {settled}, produced_extent: {produced}");
    // everything in whole blocks, none of the block still coming in (one block's output at most behind)
    assert_eq!(produced, settled);
    assert!(ends[b].1 - produced < 64 << 10);
    assert!(produced > (4 << 20) + 1 + (1 << 20), "well past the old 4 MiB emit floor");
    let got = read_all(&mut a);
    assert_eq!(got.len() as u64, produced);
    assert!(got == data[..got.len()], "the emitted prefix is the true output");
}

#[test]
fn missing_volume_holds_back_a_filter_whose_range_is_not_whole() {
    let ops = ops();
    let data = model(&ops);
    let mut blocks: Vec<Vec<Op>> = ops.chunks(PER_BLOCK).map(<[Op]>::to_vec).collect();
    let (packed, ends) = pack(&blocks);
    let b = ends.iter().position(|&(p, _)| p > packed.len() / 2).unwrap();
    // an E8 filter ten ops before the end of block b - 1, reaching 1000 bytes into block b (which goes missing
    // part way); over letters only it changes nothing, so the true output is still the model's
    let at = blocks[b - 1].len() - 10;
    let start = ends[b - 1].1 - blocks[b - 1][at..].iter().map(op_len).sum::<u64>();
    let len = ends[b - 1].1 - start + 1000;
    blocks[b - 1].insert(at, Op::Filter { start: 0, len, kind: 1, channels: 0 });
    let (packed, ends) = pack(&blocks);
    assert_eq!(decode(&packed, data.len()), data, "the fixture decodes to its model");
    assert!(ends[b].1 > start + len, "the filter ends inside block b");
    let cut = (ends[b - 1].0 + ends[b].0) / 2;
    let vols = volumes(&packed, &[cut / 2, cut, cut + (packed.len() - cut) / 2], &data);
    let (mut a, _dir) = cut_off(vols[..2].to_vec());
    let produced = a.produced_extent();
    eprintln!("filter start: {start}, whole blocks in: {}, produced_extent: {produced}", ends[b - 1].1);
    // the decoded bytes from the filter's start on wait for the rest of its range
    assert_eq!(produced, start);
    assert!(produced > (4 << 20) + 1 + (1 << 20), "well past the old 4 MiB emit floor");
    let got = read_all(&mut a);
    assert_eq!(got.len() as u64, produced);
    assert!(got == data[..got.len()], "the emitted prefix is the true output");
}
