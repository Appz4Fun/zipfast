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

//! 7zAES over LZMA2 (7-Zip `-p`): the chunk headers are walked through the password, block by block, and a restart
//! near a target fetches only from shortly before it (`Lzma2Framing::DecryptedWalk`), on 7-Zip's own split set.

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use zipfast::map::{
    CipherParams, Lzma2DecodeOptions, Lzma2End, Lzma2Framing, Lzma2Index, Lzma2IndexBuilder, Lzma2IndexOptions,
    MemberMap, OpenAtError, OpenAtOptions, Start, complete_lzma2, open_at,
};
use zipfast::progressive::*;

const PASSWORD: &str = "password";
const NAMES: [&str; 3] = ["lzma2_aes_chunks.7z.001", "lzma2_aes_chunks.7z.002", "lzma2_aes_chunks.7z.003"];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/7z")
}

fn volumes() -> Vec<Vec<u8>> {
    NAMES.iter().map(|n| std::fs::read(dir().join(n)).unwrap()).collect()
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

/// The folder's output, from zipfast's own extraction (checked against the CRCs 7-Zip recorded), members in folder
/// order.
fn folder_output(map: &MemberMap) -> Vec<u8> {
    let tmp = tempfile::tempdir().unwrap();
    let options = zipfast::extract::Options {
        mode: zipfast::extract::Mode::Extract,
        dest: tmp.path().to_path_buf(),
        overwrite: zipfast::extract::Overwrite::Always,
        flatten: true,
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
    };
    let summary = zipfast::extract::run_with_password(&dir().join(NAMES[0]), &options, Some(PASSWORD), |_| {}).unwrap();
    assert!(summary.errors.is_empty(), "{:?}", summary.errors);
    let mut members: Vec<_> = map.members.iter().filter(|m| m.folder.is_some()).collect();
    members.sort_by_key(|m| m.folder.unwrap().offset);
    let mut out = Vec::new();
    for m in members {
        assert_eq!(m.folder.unwrap().offset, out.len() as u64);
        out.extend(std::fs::read(tmp.path().join(m.name.as_deref().unwrap())).unwrap());
    }
    out
}

fn key_iv(map: &MemberMap) -> ([u8; 32], [u8; 16]) {
    let Some(CipherParams::SevenZipAes { num_cycles_power, salt, iv }) = map.folders[0].cipher.clone() else {
        panic!("not 7zAES: {:?}", map.folders[0].cipher)
    };
    (zipfast::crypto::derive_7z_key(PASSWORD, &salt, num_cycles_power).unwrap(), iv)
}

/// The packed bytes of `spans`, back to back.
fn fetch(vols: &[&[u8]], spans: &[zipfast::map::PackedSpan]) -> Vec<u8> {
    spans
        .iter()
        .flat_map(|s| vols[s.volume as usize][s.packed.start as usize..s.packed.end as usize].to_vec())
        .collect()
}

/// The LZMA2 stream decrypted whole, cut to the AES coder's output size, as the reference for the walks.
fn whole_stream(map: &MemberMap, vols: &[&[u8]]) -> Vec<u8> {
    let (key, iv) = key_iv(map);
    let folder = &map.folders[0];
    let cipher = fetch(vols, &folder.packed);
    let mut plain = zipfast::crypto::decrypt_cbc(&key, &iv, &cipher).unwrap();
    // the AES coder's output size (one stream per coder: its index is the coder's)
    let aes = folder.coders.iter().position(|c| c.kind == zipfast::map::CoderKind::Aes).unwrap();
    plain.truncate(folder.unpack_sizes[aes] as usize);
    plain
}

#[test]
fn the_decrypted_walk_lists_the_chunks_a_whole_decryption_does() {
    let vols = volumes();
    let map = MemberMap::from_memory(&refs(&vols), NAMES[0], None).unwrap();
    assert_eq!(map.folders.len(), 1);
    let reference = Lzma2Index::from_bytes(&whole_stream(&map, &refs(&vols)), Lzma2IndexOptions::default());
    assert!(matches!(reference.end, Lzma2End::EndMarker { .. }), "{:?}", reference.end);
    assert!(reference.chunks.len() > 8, "{}", reference.chunks.len());
    let walked = map.lzma2_chunks_decrypted(0, &refs(&vols), PASSWORD, Lzma2IndexOptions::default()).unwrap();
    assert_eq!(walked.chunks, reference.chunks);
    assert_eq!(walked.end, reference.end);
    assert!(walked.complete());
    // without a decryption the folder has no LZMA2 stage to walk
    assert!(map.lzma2_chunks(0, &refs(&vols), Lzma2IndexOptions::default()).is_err());
    // 7zAES has no password check: a wrong password decrypts the first header to noise
    let wrong = map.lzma2_chunks_decrypted(0, &refs(&vols), "wrong", Lzma2IndexOptions::default()).unwrap();
    assert!(!wrong.complete());
    assert_ne!(wrong.chunks, reference.chunks);
}

#[derive(Default)]
struct Reads {
    bytes: u64,
    calls: u64,
    waited: bool,
}

/// One volume: waits once before every read, and counts the bytes read.
struct Volume {
    data: Vec<u8>,
    reads: Arc<Mutex<Reads>>,
}
impl RangeSource for Volume {
    fn info(&self) -> SourceInfo {
        let len = self.data.len() as u64;
        SourceInfo { id: SourceId(1 + len as u128), generation: 0, extent: len, length: SourceLength::Final(len) }
    }
    fn backing_files(&self) -> &[File] {
        &[]
    }
    fn read_at(&mut self, at: u64, buf: &mut [u8], cx: &mut Context<'_>) -> ProgressiveResult<RangeRead> {
        let mut r = self.reads.lock().unwrap();
        if !r.waited {
            r.waited = true;
            cx.waker().wake_by_ref();
            return Ok(RangeRead::NotYet);
        }
        r.waited = false;
        let n = buf.len().min(self.data.len() - at as usize);
        buf[..n].copy_from_slice(&self.data[at as usize..at as usize + n]);
        r.bytes += n as u64;
        r.calls += 1;
        Ok(RangeRead::Filled { count: n })
    }
}
struct Provider {
    volumes: Vec<Vec<u8>>,
    reads: Arc<Mutex<Reads>>,
}
impl VolumeSource for Provider {
    fn volume(&mut self, r: &VolumeRequest, _: &mut Context<'_>) -> ProgressiveResult<VolumeAnswer> {
        Ok(match self.volumes.get(r.index as usize) {
            Some(data) => VolumeAnswer::Ready(Box::new(Volume { data: data.clone(), reads: self.reads.clone() })),
            None => VolumeAnswer::Missing,
        })
    }
}

#[test]
fn the_walk_through_a_volume_source_reads_at_most_48_bytes_a_chunk() {
    let vols = volumes();
    let map = MemberMap::from_memory(&refs(&vols), NAMES[0], None).unwrap();
    let in_memory = map.lzma2_chunks_decrypted(0, &refs(&vols), PASSWORD, Lzma2IndexOptions::default()).unwrap();
    let reads = Arc::new(Mutex::new(Reads::default()));
    let provider = Provider { volumes: vols.clone(), reads: reads.clone() };
    let mut builder = Lzma2IndexBuilder::for_folder_decrypted(
        Box::new(provider),
        &map.folders[0],
        NAMES[0],
        PASSWORD,
        Lzma2IndexOptions::default(),
    )
    .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let index = loop {
        if let Poll::Ready(r) = builder.poll_index(&mut cx) {
            break r.unwrap();
        }
    };
    assert_eq!(index, in_memory);
    let r = reads.lock().unwrap();
    let headers = index.chunks.len() as u64 + 1;
    eprintln!("{} chunks: {} bytes in {} reads", index.chunks.len(), r.bytes, r.calls);
    assert!(r.bytes <= 48 * headers, "{} bytes for {headers} headers", r.bytes);
    let packed: u64 = map.folders[0].pack_sizes.iter().sum();
    assert!(r.bytes * 20 < packed, "{} of {packed}", r.bytes);
}

#[test]
fn a_decrypted_walk_restarts_near_the_target_and_decodes_the_rest_exactly() {
    let vols = volumes();
    let map = MemberMap::from_memory(&refs(&vols), NAMES[0], None).unwrap();
    let plain = folder_output(&map);
    let (key, _) = key_iv(&map);
    let index = map.lzma2_chunks_decrypted(0, &refs(&vols), PASSWORD, Lzma2IndexOptions::default()).unwrap();
    let packed_len: u64 = map.folders[0].pack_sizes.iter().sum();
    let mut far = 0;
    for (i, m) in map.members.iter().enumerate() {
        let Some(slot) = m.folder else { continue };
        let size = m.unpacked_size.unwrap();
        for target in [size / 3, size * 4 / 5] {
            let folder_target = slot.offset + target;
            // the default stays a fetch from the folder's start
            let default = open_at(&map, i, target, &OpenAtOptions::default()).unwrap();
            assert!(matches!(default.start, Start::Lzma2 { framing: Lzma2Framing::FromStart, .. }));
            assert_eq!(default.fetch_from, 0);
            let options = OpenAtOptions { decrypted_walk: true, search: Some(16 << 10), ..Default::default() };
            let plan = open_at(&map, i, target, &options).unwrap();
            let Start::Lzma2 { framing, .. } = plan.start else { panic!("{:?}", plan.start) };
            assert_eq!(framing, Lzma2Framing::DecryptedWalk);
            assert_eq!(plan.fetch_from % 16, 0);
            let held = fetch(&refs(&vols), &plan.spans);
            assert_eq!(held.len() as u64, packed_len - plan.fetch_from);
            let cipher = fetch(&refs(&vols), &map.folders[0].packed);
            assert_eq!(held, cipher[plan.fetch_from as usize..]);
            let known = &plain[..folder_target as usize];
            let decode = Lzma2DecodeOptions { max_output: 1 << 30, ..Default::default() };
            // fetched from `at` (a block boundary): the block before the first one is its IV (at 0 the folder's)
            let run = |at: u64| {
                let (from, bytes) = if at == 0 {
                    let (_, iv) = key_iv(&map);
                    (0, zipfast::crypto::decrypt_cbc(&key, &iv, &cipher).unwrap())
                } else {
                    let prev: [u8; 16] = cipher[at as usize - 16..at as usize].try_into().unwrap();
                    (at, zipfast::crypto::decrypt_cbc(&key, &prev, &cipher[at as usize..]).unwrap())
                };
                complete_lzma2(&map, &plan, from, &bytes, 0, known, Some(&index), &decode)
            };
            let mut at = if plan.fetch_from == 0 { 0 } else { plan.fetch_from + 16 };
            let mut fetched_from = plan.fetch_from;
            let res = loop {
                match run(at) {
                    Ok(res) => break res,
                    // the nearest restart lies before the bytes held: fetch from there, as the plan's protocol says
                    Err(OpenAtError::FetchFrom { packed, .. }) if packed < at => {
                        fetched_from = (packed & !15).saturating_sub(16);
                        at = if fetched_from == 0 { 0 } else { fetched_from + 16 };
                    }
                    Err(e) => panic!("member {i} target {target}: {e}"),
                }
            };
            eprintln!(
                "member {i} target {target}: fetched {} of {packed_len} packed from {fetched_from}, restart at {} ({} back)",
                packed_len - fetched_from,
                res.output,
                res.redecode
            );
            assert!(res.output <= folder_target);
            assert!(res.bytes == plain[res.output as usize..], "member {i} target {target}: output differs");
            if fetched_from > 0 {
                far += 1;
            }
        }
    }
    assert!(far >= 2, "restarts fetched from past the folder's start: {far}");
}
