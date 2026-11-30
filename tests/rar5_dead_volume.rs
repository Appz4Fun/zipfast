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

//! `rar5::plan_dead_volumes` and `rar5::frame_dead_volume`: a dead volume of a stored RAR 5.0 set placed and framed
//! from its siblings, then extracted with the borrowed part.
//!
//! The real set (`tests/fixtures/rar5-dead-volume/stored`, rar 7.30 `-m0 -v20k`, quick open records) checks exact
//! frames byte for byte and virtual ones by extraction. Synthetic sets written here check the volume number width
//! shift at index 128 and every refusal.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{FileSpec, SIG, block, file_block, main_block, vint};
use zipfast::extract::{self, Mode, Options, Overwrite};
use zipfast::map::{LastVolumeFit, MapOptions, MemberMap};
use zipfast::rar5::{
    DeadVolume, DeadVolumePlan, ExactRefusal, FrameInput, FrameMode, FrameRefusal, MemberInfo, ModeReason, NoTemplate,
    PlanOptions, PlanStop, RarFormat, ReadBack, ReadableVolume, TemplateFault, Unusable, VolumeState,
    frame_dead_volume, plan_dead_volumes, whole_file_crc32,
};

/// The end of archive header as rar writes it.
fn rar_end(more: bool) -> Vec<u8> {
    zipfast::rar5::frame::end_of_archive(more)
}

const STORED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rar5-dead-volume/stored");

fn opts(dest: &Path) -> Options {
    Options {
        mode: Mode::Extract,
        dest: dest.to_path_buf(),
        overwrite: Overwrite::Skip,
        flatten: false,
        threads: None,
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
        rar4_raw_names: false,
        folder_times: Default::default(),
        unix_modes: Default::default(),
        backslashes: Default::default(),
        hard_link_targets: Default::default(),
    }
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zipfast-dead-volume-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A volume's readable state, from its own headers.
fn readable(bytes: &[u8]) -> ReadableVolume {
    let map = MemberMap::from_volume(bytes, MapOptions::new("v.rar")).unwrap();
    let m = &map.members[0];
    ReadableVolume {
        version: RarFormat::Rar5,
        len: bytes.len() as u64,
        part_start: m.packed.start,
        part_len: m.packed_size,
        split_before: m.split_before,
        split_after: m.split_after,
        framing_intact: true,
    }
}

fn member_of(first: &[u8]) -> MemberInfo {
    let map = MemberMap::from_volume(first, MapOptions::new("v.rar")).unwrap();
    let m = &map.members[0];
    MemberInfo { name: m.name.clone().unwrap(), unpacked_size: m.unpacked_size.unwrap(), ..Default::default() }
}

fn part<'a>(bytes: &'a [u8], r: &ReadableVolume) -> &'a [u8] {
    &bytes[r.part_start as usize..(r.part_start + r.part_len) as usize]
}

fn head_tail<'a>(bytes: &'a [u8], r: &ReadableVolume) -> (&'a [u8], &'a [u8]) {
    (&bytes[..r.part_start as usize], &bytes[(r.part_start + r.part_len) as usize..])
}

fn load_stored() -> Vec<Vec<u8>> {
    (1..=8).map(|i| fs::read(Path::new(STORED).join(format!("s.part{i}.rar"))).unwrap()).collect()
}

/// The set's states with volume `dead` dead.
fn states(vols: &[Vec<u8>], dead: usize, d: DeadVolume) -> Vec<VolumeState> {
    vols.iter()
        .enumerate()
        .map(|(i, v)| if i == dead { VolumeState::Dead(d) } else { VolumeState::Readable(readable(v)) })
        .collect()
}

fn input<'a>(vols: &'a [Vec<u8>], plan: &DeadVolumePlan) -> FrameInput<'a> {
    let t = &vols[plan.template];
    let (head, tail) = head_tail(t, &plan.template_layout);
    FrameInput { template_head: head, template_tail: tail, earlier_parts_complete: true, borrowed_len: None }
}

fn assemble(frame: &zipfast::rar5::DeadVolumeFrame, part: &[u8]) -> Vec<u8> {
    let mut out = frame.head.clone();
    out.extend_from_slice(part);
    out.extend_from_slice(&frame.tail);
    out
}

/// Extracts the set `vols` named `name.partNN.rar` and returns the one file's bytes.
fn extract_set(label: &str, prefix: &str, digits: usize, vols: &[Vec<u8>], file: &str) -> Vec<u8> {
    let dir = tmp(label);
    for (i, v) in vols.iter().enumerate() {
        fs::write(dir.join(format!("{prefix}.part{:0digits$}.rar", i + 1)), v).unwrap();
    }
    let out = dir.join("out");
    let s = extract::run(&dir.join(format!("{prefix}.part{:0digits$}.rar", 1)), &opts(&out), |_| {}).unwrap();
    assert!(s.errors.is_empty(), "{label}: {:?}", s.errors);
    assert_eq!(s.volumes, vols.len() as u64, "{label}");
    let bytes = fs::read(out.join(file)).unwrap();
    let _ = fs::remove_dir_all(&dir);
    bytes
}

#[test]
fn a_real_middle_volume_is_rebuilt_exactly_and_virtually() {
    let vols = load_stored();
    let member = member_of(&vols[0]);
    assert_eq!(member.name, "movie.bin");
    let original = extract_set("real-original", "s", 1, &vols, "movie.bin");
    assert_eq!(original.len() as u64, member.unpacked_size);
    for dead in 1..=6 {
        let r = readable(&vols[dead]);
        let crc = crc32fast::hash(part(&vols[dead], &r));
        let len = vols[dead].len() as u64;
        let d = DeadVolume { nzb_size: Some(len + len / 30), exact_len: Some(len), part_crc: Some(crc) };
        let plans = plan_dead_volumes(&states(&vols, dead, d), &member, &PlanOptions::default());
        assert_eq!(plans.stop, None, "{dead}");
        let plan = plans.plans[0];
        assert_eq!((plan.index, plan.mode, plan.reason), (dead, FrameMode::Exact, ModeReason::PartCrcAndExactLength));
        assert_ne!(plan.template, dead);
        assert_eq!((plan.part_len, plan.head_len, plan.volume_len), (r.part_len, r.part_start, len));
        assert_eq!(plan.member_offset, (0..dead).map(|i| readable(&vols[i]).part_len).sum::<u64>());
        assert_eq!(plan.width_shift, 0);
        let borrowed = part(&vols[dead], &r);
        let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
        assert_eq!(frame.mode, FrameMode::Exact);
        assert_eq!(assemble(&frame, borrowed), vols[dead], "exact {dead}");

        // Virtual, with the CRC32 removed: shorter, and extracts byte for byte.
        let plans = plan_dead_volumes(
            &states(&vols, dead, DeadVolume { part_crc: None, ..d }),
            &member,
            &PlanOptions::default(),
        );
        let plan = plans.plans[0];
        assert_eq!((plan.mode, plan.reason), (FrameMode::Virtual, ModeReason::NoPartCrc));
        let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
        assert_eq!((frame.mode, frame.part_crc), (FrameMode::Virtual, None));
        assert!(frame.len() < len);
        assert_eq!(frame.tail.len(), 8);
        let mut set = vols.clone();
        set[dead] = assemble(&frame, borrowed);
        assert_eq!(extract_set(&format!("real-virtual-{dead}"), "s", 1, &set, "movie.bin"), original);

        // Virtual by request, with the CRC32 kept.
        let opts = PlanOptions { prefer_exact: false };
        let plan = plan_dead_volumes(&states(&vols, dead, d), &member, &opts).plans[0];
        assert_eq!((plan.mode, plan.reason), (FrameMode::Virtual, ModeReason::VirtualRequested));
        let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
        assert_eq!(frame.part_crc, Some(crc));
        set[dead] = assemble(&frame, borrowed);
        assert_eq!(extract_set(&format!("real-virtual-crc-{dead}"), "s", 1, &set, "movie.bin"), original);
    }
}

#[test]
fn without_an_exact_length_a_middle_volume_is_virtual_and_becomes_exact_with_its_crc() {
    let vols = load_stored();
    let member = member_of(&vols[0]);
    let plans = plan_dead_volumes(&states(&vols, 3, DeadVolume::default()), &member, &PlanOptions::default());
    let plan = plans.plans[0];
    assert_eq!(plan.reason, ModeReason::NoPartCrc);
    let crc = crc32fast::hash(part(&vols[3], &readable(&vols[3])));
    assert_eq!(plan.with_part_crc(crc).reason, ModeReason::NoExactLength);
    let len = vols[3].len() as u64;
    let d = DeadVolume { exact_len: Some(len), ..Default::default() };
    let plan = plan_dead_volumes(&states(&vols, 3, d), &member, &PlanOptions::default()).plans[0];
    let plan = plan.with_part_crc(crc);
    assert_eq!((plan.mode, plan.reason), (FrameMode::Exact, ModeReason::PartCrcAndExactLength));
    let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
    assert_eq!(assemble(&frame, part(&vols[3], &readable(&vols[3]))), vols[3]);
}

#[test]
fn a_real_last_volume_needs_par2_and_the_whole_file_crc() {
    let vols = load_stored();
    let member = member_of(&vols[0]);
    let original = extract_set("real-last-original", "s", 1, &vols, "movie.bin");
    let parts: Vec<(u32, u64)> = vols
        .iter()
        .map(|v| {
            let r = readable(v);
            (crc32fast::hash(part(v, &r)), r.part_len)
        })
        .collect();
    let whole = whole_file_crc32(&parts);
    assert_eq!(whole, crc32fast::hash(&original));
    let last = 7;
    let len = vols[last].len() as u64;
    let r = readable(&vols[last]);
    let borrowed = part(&vols[last], &r);

    // Exact, from the par2 length and the combined CRC32: byte for byte.
    let d = DeadVolume { nzb_size: Some(len + len / 16 + 1000), exact_len: Some(len), part_crc: Some(whole) };
    let plans = plan_dead_volumes(&states(&vols, last, d), &member, &PlanOptions::default());
    assert_eq!(plans.stop, None);
    let plan = plans.plans[0];
    assert!(plan.last);
    assert_eq!(plan.last_fit, Some(LastVolumeFit::Framed));
    assert_eq!(
        (plan.part_len, plan.head_len, plan.tail_len),
        (r.part_len, r.part_start, len - r.part_start - r.part_len)
    );
    let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
    assert_eq!(frame.mode, FrameMode::Exact);
    assert_eq!(assemble(&frame, borrowed), vols[last]);

    // Virtual: the end header says no volume follows, and the set extracts.
    let plan = plan_dead_volumes(&states(&vols, last, d), &member, &PlanOptions { prefer_exact: false }).plans[0];
    let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
    assert_eq!(frame.tail, zipfast::rar5::frame::end_of_archive(false));
    let mut set = vols.clone();
    set[last] = assemble(&frame, borrowed);
    assert_eq!(extract_set("real-last-virtual", "s", 1, &set, "movie.bin"), original);

    // Refusals: earlier parts incomplete, no CRC32, wrong borrowed length.
    let held = FrameInput { earlier_parts_complete: false, ..input(&vols, &plan) };
    assert_eq!(frame_dead_volume(&plan, &member, &held), Err(FrameRefusal::LastVolumeIncomplete));
    let no_crc = DeadVolumePlan { part_crc: None, ..plan };
    assert_eq!(frame_dead_volume(&no_crc, &member, &input(&vols, &plan)), Err(FrameRefusal::LastVolumeNeedsCrc));
    let short = FrameInput { borrowed_len: Some(r.part_len - 1), ..input(&vols, &plan) };
    assert_eq!(
        frame_dead_volume(&plan, &member, &short),
        Err(FrameRefusal::BorrowedLengthDiffers { planned: r.part_len, given: r.part_len - 1 })
    );

    // The par2 length decides: missing, the bare length, a length fitting neither.
    let no_par2 = DeadVolume { exact_len: None, ..d };
    let stop = plan_dead_volumes(&states(&vols, last, no_par2), &member, &PlanOptions::default()).stop;
    assert_eq!(stop, Some(PlanStop::LastNeedsPar2Len { index: last }));
    let bare = r.part_start + r.part_len + 8;
    let d_bare = DeadVolume { exact_len: Some(bare), nzb_size: None, part_crc: Some(whole) };
    let plans = plan_dead_volumes(&states(&vols, last, d_bare), &member, &PlanOptions::default());
    assert_eq!(plans.plans[0].last_fit, Some(LastVolumeFit::Bare));
    // The real volume has a quick open record, so an exact rebuild of the bare length is refused: virtual.
    let frame = frame_dead_volume(&plans.plans[0], &member, &input(&vols, &plans.plans[0])).unwrap();
    assert_eq!(frame.mode, FrameMode::Virtual);
    assert!(matches!(frame.reason, ModeReason::ExactRefused(_)));
    for wrong in [len + 100, bare + 50, r.part_start + r.part_len - 1, 0, u64::MAX] {
        let d = DeadVolume { exact_len: Some(wrong), nzb_size: None, part_crc: Some(whole) };
        let stop = plan_dead_volumes(&states(&vols, last, d), &member, &PlanOptions::default()).stop;
        assert!(matches!(stop, Some(PlanStop::LastLenMismatch { index: 7, .. })), "{wrong}: {stop:?}");
    }
    // The NZB size of a last volume gets 1024 bytes of slack over a sixteenth.
    for (nzb, ok) in [(len + len / 16 + 1024, true), (len + len / 16 + 1025, false), (len - 1, false)] {
        let d = DeadVolume { nzb_size: Some(nzb), ..d };
        let stop = plan_dead_volumes(&states(&vols, last, d), &member, &PlanOptions::default()).stop;
        assert_eq!(stop.is_none(), ok, "{nzb}: {stop:?}");
    }
}

#[test]
fn part_crcs_combine_in_order() {
    let data: Vec<u8> = (0..100_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    assert_eq!(whole_file_crc32(&[]), 0);
    for cuts in [vec![], vec![1], vec![0, 0, 5], vec![17, 4096, 50_000, 99_999], vec![100_000]] {
        let mut parts = Vec::new();
        let mut at = 0;
        for &c in cuts.iter().chain(std::iter::once(&100_000)) {
            parts.push((crc32fast::hash(&data[at..c]), (c - at) as u64));
            at = c;
        }
        assert_eq!(whole_file_crc32(&parts), crc32fast::hash(&data), "{cuts:?}");
    }
}

// --- Synthetic sets: rar's fixed volume size, with the part one byte shorter from index 128 on. ---

/// Base part length of a middle volume with a one-byte volume number.
const P: usize = 100;

/// A stored set of `n` volumes of one member `name`, every middle volume the same length.
fn uniform_set(n: usize, name: &str) -> (Vec<Vec<u8>>, Vec<u8>) {
    let widths: Vec<usize> =
        (0..n).map(|i| if i == 0 { 0 } else { zipfast::rar5::frame::vint_len(i as u64) }).collect();
    let mut lens: Vec<usize> = (0..n).map(|i| if i == 0 { P } else { P + 1 - widths[i] }).collect();
    lens[n - 1] = 37;
    let total: usize = lens.iter().sum();
    let data: Vec<u8> = (0..total as u32).map(|i| (i.wrapping_mul(7) ^ (i >> 5)) as u8).collect();
    let spec = FileSpec::new(name, &data);
    let mut at = 0;
    let vols = lens
        .iter()
        .enumerate()
        .map(|(i, &len)| {
            let piece = &data[at..at + len];
            at += len;
            let last = i + 1 == n;
            let crc = if last { crc32fast::hash(&data) } else { crc32fast::hash(piece) };
            let mut out = SIG.to_vec();
            out.extend(main_block(true, (i > 0).then_some(i as u64)));
            out.extend(file_block(&spec, piece, crc, i > 0, !last));
            out.extend(rar_end(!last));
            out
        })
        .collect();
    (vols, data)
}

#[test]
fn synthetic_middle_volumes_have_one_length_across_the_width_boundary() {
    let (vols, _) = uniform_set(134, "dir/movie.mkv");
    let lens: Vec<usize> = vols[1..133].iter().map(Vec::len).collect();
    assert!(lens.iter().all(|&l| l == lens[0]), "{lens:?}");
    assert_eq!(readable(&vols[128]).part_start, readable(&vols[127]).part_start + 1);
}

#[test]
fn the_volume_number_width_shifts_the_part() {
    let (vols, data) = uniform_set(134, "dir/movie.mkv");
    let member = member_of(&vols[0]);
    let dead = 128;
    let real = readable(&vols[dead]);
    let borrowed = part(&vols[dead], &real).to_vec();

    // Siblings on both sides agree; the same width (129) is preferred.
    let plans = plan_dead_volumes(&states(&vols, dead, DeadVolume::default()), &member, &PlanOptions::default());
    let plan = plans.plans[0];
    assert_eq!((plan.template, plan.width_shift), (129, 0));
    assert_eq!((plan.head_len, plan.part_len), (real.part_start, real.part_len));

    // Only the sibling before it, across the boundary: shifted one byte.
    let mut s = states(&vols, dead, DeadVolume::default());
    for state in s.iter_mut().take(133).skip(129) {
        *state = VolumeState::Unknown;
    }
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!(plans.stop, None);
    let plan = plans.plans[0];
    assert_eq!((plan.template, plan.width_shift), (127, 1));
    assert_eq!((plan.head_len, plan.part_len, plan.volume_len), (real.part_start, real.part_len, real.len));
    let len = vols[dead].len() as u64;
    let exact = DeadVolume { exact_len: Some(len), part_crc: Some(crc32fast::hash(&borrowed)), nzb_size: None };
    s[dead] = VolumeState::Dead(exact);
    let plan = plan_dead_volumes(&s, &member, &PlanOptions::default()).plans[0];
    let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
    assert_eq!(frame.mode, FrameMode::Exact, "{:?}", frame.reason);
    assert_eq!(assemble(&frame, &borrowed), vols[dead]);
    let plan = plan_dead_volumes(&s, &member, &PlanOptions { prefer_exact: false }).plans[0];
    let frame = frame_dead_volume(&plan, &member, &input(&vols, &plan)).unwrap();
    let mut set = vols.clone();
    set[dead] = assemble(&frame, &borrowed);
    assert_eq!(extract_set("shift-plus", "set", 3, &set, "dir/movie.mkv"), data);
}

#[test]
fn every_one_byte_volume_rebuilt_from_a_two_byte_sibling_extracts() {
    // Volumes 2 to 128 (indices 1..=127) dead: each is planned from index 128, one byte narrower.
    let (vols, data) = uniform_set(134, "movie.mkv");
    let member = member_of(&vols[0]);
    let s: Vec<VolumeState> = vols
        .iter()
        .enumerate()
        .map(|(i, v)| {
            if (1..=127).contains(&i) {
                let crc = crc32fast::hash(part(v, &readable(v)));
                VolumeState::Dead(DeadVolume { exact_len: Some(v.len() as u64), part_crc: Some(crc), nzb_size: None })
            } else {
                VolumeState::Readable(readable(v))
            }
        })
        .collect();
    for prefer_exact in [true, false] {
        let plans = plan_dead_volumes(&s, &member, &PlanOptions { prefer_exact });
        assert_eq!(plans.stop, None);
        assert_eq!(plans.plans.len(), 127);
        let mut set = vols.clone();
        for plan in &plans.plans {
            assert_eq!((plan.template, plan.width_shift), (128, -1), "{}", plan.index);
            let real = readable(&vols[plan.index]);
            assert_eq!((plan.head_len, plan.part_len), (real.part_start, real.part_len));
            let frame = frame_dead_volume(plan, &member, &input(&vols, plan)).unwrap();
            let rebuilt = assemble(&frame, part(&vols[plan.index], &real));
            if prefer_exact {
                assert_eq!(frame.mode, FrameMode::Exact);
                assert_eq!(rebuilt, vols[plan.index]);
            }
            set[plan.index] = rebuilt;
        }
        assert_eq!(extract_set(&format!("shift-minus-{prefer_exact}"), "set", 3, &set, "movie.mkv"), data);
    }
}

// --- Planner refusals, from readable values alone. ---

fn rv(len: u64, part_start: u64, part_len: u64, before: bool, after: bool) -> ReadableVolume {
    ReadableVolume {
        version: RarFormat::Rar5,
        len,
        part_start,
        part_len,
        split_before: before,
        split_after: after,
        framing_intact: true,
    }
}

/// A set of `n` volumes of 1000 bytes, part 900 at 60 (the first at 50), the last holding `last_part`.
fn values(n: usize, last_part: u64) -> (Vec<VolumeState>, MemberInfo) {
    let mut set = vec![VolumeState::Readable(rv(1000, 50, 900, false, true))];
    for _ in 1..n - 1 {
        set.push(VolumeState::Readable(rv(1000, 60, 900, true, true)));
    }
    set.push(VolumeState::Readable(rv(60 + last_part + 8, 60, last_part, true, false)));
    let member =
        MemberInfo { name: "m.mkv".into(), unpacked_size: 900 * (n as u64 - 1) + last_part, ..Default::default() };
    (set, member)
}

fn stop(set: &[VolumeState], member: &MemberInfo) -> Option<PlanStop> {
    plan_dead_volumes(set, member, &PlanOptions::default()).stop
}

fn dead() -> VolumeState {
    VolumeState::Dead(DeadVolume::default())
}

#[test]
fn every_plan_stop_is_reported() {
    let (base, member) = values(6, 300);
    // Unusable sets.
    for (m, why) in [
        (MemberInfo { headers_encrypted: true, ..member.clone() }, Unusable::EncryptedHeaders),
        (MemberInfo { encrypted: true, ..member.clone() }, Unusable::EncryptedMember),
        (MemberInfo { compressed: true, ..member.clone() }, Unusable::Compressed),
        (MemberInfo { blake2sp: true, ..member.clone() }, Unusable::NotCrc32),
    ] {
        assert_eq!(stop(&base, &m), Some(PlanStop::Unusable(why)));
    }
    assert_eq!(stop(&[], &member), Some(PlanStop::EmptySet));
    let mut s = base.clone();
    s[0] = dead();
    assert_eq!(stop(&s, &member), Some(PlanStop::FirstNotReadable));
    s[0] = VolumeState::Unknown;
    assert_eq!(stop(&s, &member), Some(PlanStop::FirstNotReadable));

    // An unknown volume before a dead one; after it, nothing stops.
    let mut s = base.clone();
    s[1] = VolumeState::Unknown;
    s[3] = dead();
    assert_eq!(stop(&s, &member), Some(PlanStop::NotReadable { index: 1, found: 4 }));
    let mut s = base.clone();
    s[2] = dead();
    s[4] = VolumeState::Unknown;
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!((plans.stop, plans.plans.len()), (None, 1));

    // No sibling, disagreeing siblings, damaged framing.
    let (three, m3) = values(3, 300);
    let mut s = three.clone();
    s[1] = dead();
    assert_eq!(stop(&s, &m3), Some(PlanStop::NoTemplate { index: 1, cause: NoTemplate::NoSibling }));
    let mut s = base.clone();
    s[2] = dead();
    s[3] = VolumeState::Readable(rv(1000, 61, 899, true, true));
    assert_eq!(
        stop(&s, &member),
        Some(PlanStop::NoTemplate { index: 2, cause: NoTemplate::Disagree { before: 1, after: 3 } })
    );
    let damaged = VolumeState::Readable(ReadableVolume { framing_intact: false, ..rv(1000, 60, 900, true, true) });
    let mut s = base.clone();
    s[1] = damaged;
    s[2] = dead();
    s[3] = damaged;
    s[4] = damaged;
    assert_eq!(stop(&s, &member), Some(PlanStop::NoTemplate { index: 2, cause: NoTemplate::FramingDamaged }));
    // An identical intact sibling lends its bytes instead.
    s[4] = VolumeState::Readable(rv(1000, 60, 900, true, true));
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!((plans.stop, plans.plans[0].template), (None, 4));

    // A dead volume that would close the member, or come after it ended.
    let (s7, m7) = values(6, 900);
    let mut s = s7.clone();
    s[4] = dead();
    s[5] = VolumeState::Readable(rv(1000, 60, 900, true, true));
    let m_short = MemberInfo { unpacked_size: 900 * 5, ..m7.clone() };
    assert_eq!(stop(&s, &m_short), Some(PlanStop::MayBeLast { index: 4 }));
    let mut s = base.clone();
    s[3] = VolumeState::Readable(rv(1000, 60, 900, true, false));
    s[4] = dead();
    let m_closed = MemberInfo { unpacked_size: 3600, ..member.clone() };
    assert_eq!(stop(&s, &m_closed), Some(PlanStop::MayBeLast { index: 4 }));
    let m_less = MemberInfo { unpacked_size: 900 * 4 + 10, ..member.clone() };
    let mut s = base.clone();
    s[4] = dead();
    assert_eq!(stop(&s, &m_less), Some(PlanStop::PastMemberEnd { index: 4, end: 4500, member_size: 3610 }));

    // The last volume: par2 length, RAR 4.x.
    let mut s = base.clone();
    s[5] = dead();
    assert_eq!(stop(&s, &member), Some(PlanStop::LastNeedsPar2Len { index: 5 }));
    s[5] = VolumeState::Dead(DeadVolume { exact_len: Some(5000), ..Default::default() });
    assert!(matches!(stop(&s, &member), Some(PlanStop::LastLenMismatch { index: 5, .. })));
    s[5] = VolumeState::Dead(DeadVolume { exact_len: Some(60 + 300 + 8), ..Default::default() });
    assert_eq!(stop(&s, &member), None);
    let rar4: Vec<VolumeState> = s
        .iter()
        .map(|v| match v {
            VolumeState::Readable(r) => VolumeState::Readable(ReadableVolume { version: RarFormat::Rar4, ..*r }),
            other => *other,
        })
        .collect();
    assert_eq!(stop(&rar4, &member), Some(PlanStop::Rar4LastVolume { index: 5 }));
    let mut mixed = base.clone();
    mixed[2] = rar4[2];
    assert_eq!(stop(&mixed, &member), Some(PlanStop::MixedVersions { index: 2 }));

    // NZB and exact sizes of a middle volume.
    let mut s = base.clone();
    for (nzb, ok) in [(1000, true), (1062, true), (1063, false), (999, false), (u64::MAX, false)] {
        s[2] = VolumeState::Dead(DeadVolume { nzb_size: Some(nzb), ..Default::default() });
        let got = stop(&s, &member);
        if ok {
            assert_eq!(got, None, "{nzb}");
        } else {
            assert_eq!(got, Some(PlanStop::NzbSizeMisfit { index: 2, listed: nzb, expected: 1000 }), "{nzb}");
        }
    }
    s[2] = VolumeState::Dead(DeadVolume { exact_len: Some(1001), ..Default::default() });
    assert_eq!(stop(&s, &member), Some(PlanStop::ExactLenMisfit { index: 2, exact: 1001, expected: 1000 }));

    // More than the member, impossible values.
    let m_small = MemberInfo { unpacked_size: 1700, ..member.clone() };
    assert_eq!(stop(&base, &m_small), Some(PlanStop::MoreThanMember { index: 1 }));
    let mut s = base.clone();
    s[2] = VolumeState::Readable(rv(1000, 60, 941, true, true));
    assert!(matches!(stop(&s, &member), Some(PlanStop::Inconsistent { index: 2, .. })));
    s[2] = VolumeState::Readable(rv(u64::MAX, u64::MAX, 2, true, true));
    assert!(matches!(stop(&s, &member), Some(PlanStop::Inconsistent { index: 2, .. })));
    s[2] = VolumeState::Readable(rv(1000, 3, 900, true, true));
    assert!(matches!(stop(&s, &member), Some(PlanStop::Inconsistent { index: 2, .. })));
    let mut s = base.clone();
    s[0] = VolumeState::Readable(rv(1000, 50, 900, true, true));
    assert!(matches!(stop(&s, &member), Some(PlanStop::Inconsistent { index: 0, .. })));
    assert!(PlanStop::EmptySet.to_string().contains("no volumes"));
}

#[test]
fn planning_keeps_the_plans_made_before_a_stop() {
    let (mut s, member) = values(8, 300);
    s[2] = dead();
    s[3] = dead();
    s[5] = VolumeState::Unknown;
    s[6] = dead();
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!(plans.plans.iter().map(|p| p.index).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(plans.plans[1].member_offset, 900 * 3);
    assert_eq!(plans.plans[0].template, 1);
    assert_eq!(plans.plans[1].template, 4);
    assert_eq!(plans.stop, Some(PlanStop::NotReadable { index: 5, found: 4 }));
    assert!(plans.stop.unwrap().to_string().contains("volume 6"));
}

#[test]
fn hostile_values_never_panic() {
    let big = [0, 1, 7, 8, 9, 127, 128, u64::MAX / 2, u64::MAX - 1, u64::MAX];
    let mut state = 0x9e37_79b9u32;
    let mut pick = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        big[(state % big.len() as u32) as usize]
    };
    for _ in 0..20_000 {
        let n = 2 + (pick() % 5) as usize;
        let set: Vec<VolumeState> = (0..n)
            .map(|_| match pick() % 3 {
                0 => VolumeState::Readable(rv(pick(), pick(), pick(), pick() % 2 == 0, pick() % 2 == 0)),
                1 => VolumeState::Dead(DeadVolume {
                    nzb_size: Some(pick()),
                    exact_len: Some(pick()),
                    part_crc: Some(pick() as u32),
                }),
                _ => VolumeState::Unknown,
            })
            .collect();
        let member = MemberInfo { name: "x".into(), unpacked_size: pick(), ..Default::default() };
        let plans = plan_dead_volumes(&set, &member, &PlanOptions::default());
        for plan in &plans.plans {
            let head = vec![0u8; plan.template_layout.part_start.min(64) as usize];
            let _ = frame_dead_volume(
                plan,
                &member,
                &FrameInput {
                    template_head: &head,
                    template_tail: &[],
                    earlier_parts_complete: true,
                    borrowed_len: None,
                },
            );
        }
    }
}

// --- Frame refusals, from synthetic template bytes. ---

/// The synthetic templates' member size: the parts of [`template`]'s set with a 50-byte part.
const M_SIZE: u64 = 50 * 4 + 1 + 10;

/// The synthetic templates' file: `a/m.mkv`, [`M_SIZE`] bytes.
fn m_spec(data: &[u8]) -> FileSpec<'_> {
    FileSpec { size: Some(M_SIZE), ..FileSpec::new("a/m.mkv", data) }
}

/// A file header block for a `part_len`-byte part, without the part.
fn file_head(spec: &FileSpec<'_>, part_len: usize, crc: u32) -> Vec<u8> {
    let part = vec![0u8; part_len];
    let mut b = file_block(spec, &part, crc, true, true);
    b.truncate(b.len() - part_len);
    b
}

/// A synthetic template (volume 1 of 5): its head, its tail, and a plan for volume 2 from it.
fn template(head: Vec<u8>, tail: Vec<u8>, part_len: u64) -> (Vec<u8>, Vec<u8>, DeadVolumePlan, MemberInfo) {
    let len = head.len() as u64 + part_len + tail.len() as u64;
    let t = rv(len, head.len() as u64, part_len, true, true);
    let first = rv(len, head.len() as u64 - 1, part_len + 1, false, true);
    let set = vec![
        VolumeState::Readable(first),
        VolumeState::Readable(t),
        dead(),
        VolumeState::Readable(ReadableVolume { framing_intact: false, ..t }),
        VolumeState::Readable(rv(head.len() as u64 + 10 + 8, head.len() as u64, 10, true, false)),
    ];
    let member = MemberInfo { name: "a/m.mkv".into(), unpacked_size: part_len * 4 + 1 + 10, ..Default::default() };
    let plans = plan_dead_volumes(&set, &member, &PlanOptions::default());
    assert_eq!(plans.stop, None);
    assert_eq!(plans.plans[0].template, 1);
    (head, tail, plans.plans[0], member)
}

fn frame_of(head: Vec<u8>, tail: Vec<u8>) -> Result<zipfast::rar5::DeadVolumeFrame, FrameRefusal> {
    let (head, tail, plan, member) = template(head, tail, 50);
    let input =
        FrameInput { template_head: &head, template_tail: &tail, earlier_parts_complete: true, borrowed_len: None };
    frame_dead_volume(&plan, &member, &input)
}

fn good_head(spec: &FileSpec<'_>) -> Vec<u8> {
    let mut head = SIG.to_vec();
    head.extend(main_block(true, Some(1)));
    head.extend(file_head(spec, 50, 0x1234_5678));
    head
}

/// A service header with no data, as `kind` 3 (or another `kind`).
fn service(kind: u64, data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint(0, &mut fields);
    vint(0, &mut fields);
    vint(0, &mut fields);
    vint(0, &mut fields);
    vint(0, &mut fields);
    vint(0, &mut fields);
    vint(2, &mut fields);
    fields.extend_from_slice(b"QO");
    block(kind, 0, &fields, &[], data, true)
}

#[test]
fn a_synthetic_template_frames_and_keeps_headers_in_front_of_the_file() {
    let data = [0u8; 1];
    let spec = m_spec(&data);
    let frame = frame_of(good_head(&spec), rar_end(true)).unwrap();
    assert_eq!((frame.mode, frame.reason), (FrameMode::Virtual, ModeReason::NoPartCrc));
    // A service header without data in front of the file is copied; behind the part one is dropped.
    let mut head = SIG.to_vec();
    head.extend(main_block(true, Some(1)));
    let svc = service(3, &[]);
    head.extend(&svc);
    head.extend(file_head(&spec, 50, 1));
    let mut tail = service(3, b"cached");
    tail.extend(rar_end(true));
    tail.extend([0u8; 7]);
    let frame = frame_of(head, tail).unwrap();
    assert!(frame.head.windows(svc.len()).any(|w| w == svc));
    assert_eq!(frame.tail, rar_end(true));
}

#[test]
fn every_template_fault_is_reported() {
    let data = [0u8; 1];
    let spec = m_spec(&data);
    let t = |f| Err(FrameRefusal::Template(f));
    let good = good_head(&spec);
    let end = rar_end(true);

    let mut h = good.clone();
    h[0] = b'X';
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::NoSignature));
    let mut h = good.clone();
    h[12] ^= 1;
    assert!(matches!(frame_of(h, end.clone()), Err(FrameRefusal::Template(TemplateFault::Corrupt(_)))));
    // A crypt header in place of the main header.
    let mut h = SIG.to_vec();
    h.extend(block(4, 0, &[0; 4], &[], &[], false));
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::EncryptedHeaders));
    let mut h = SIG.to_vec();
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::NoMainHeader));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, None));
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::MainHeaderNoVolumeNumber));
    let mut h = SIG.to_vec();
    let mut fields = Vec::new();
    vint(3, &mut fields);
    vint(1, &mut fields);
    let mut main = block(1, 0, &fields, &[], &[9, 9], true);
    main.truncate(main.len() - 2);
    h.extend(main);
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::MainHeaderWithData));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(7)));
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::VolumeNumber));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    h.extend(service(3, b"x"));
    h.extend(file_head(&spec, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::DataBeforeFile));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    h.extend(service(3, &[]));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::NoFileHeader));
    let mut h = good.clone();
    h.push(0);
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::FileHeaderNotAtPart));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    h.extend(file_head(&FileSpec { dir: true, ..m_spec(&data) }, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::NotAFile));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    h.extend(file_head(&FileSpec { method: 3, ..m_spec(&data) }, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::CompressedPart));
    let mut crypt = Vec::new();
    vint(1, &mut crypt);
    vint(0, &mut crypt);
    vint(0, &mut crypt);
    let mut rec = Vec::new();
    vint(crypt.len() as u64, &mut rec);
    rec.extend(crypt);
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    h.extend(file_head(&FileSpec { extra: rec, ..m_spec(&data) }, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::EncryptedPart));
    let mut h = SIG.to_vec();
    h.extend(main_block(true, Some(1)));
    let blake = common::blake_record([7; 32]);
    h.extend(file_head(&FileSpec { extra: blake, no_crc: true, ..m_spec(&data) }, 50, 1));
    assert_eq!(frame_of(h, end.clone()), t(TemplateFault::NotCrc32));
    let mut tail = file_block(&spec, &[1, 2], 3, true, true);
    tail.extend(rar_end(true));
    assert_eq!(frame_of(good.clone(), tail), t(TemplateFault::FileAfterPart));
    assert!(matches!(frame_of(good.clone(), vec![0; 8]), Err(FrameRefusal::Template(TemplateFault::Corrupt(_)))));
    assert_eq!(frame_of(good.clone(), service(3, b"abc")), t(TemplateFault::NoEndHeader));
    assert_eq!(frame_of(good.clone(), Vec::new()), t(TemplateFault::NoEndHeader));
}

#[test]
fn frame_refusals_outside_the_template() {
    let data = [0u8; 1];
    let spec = m_spec(&data);
    let (head, tail, plan, member) = template(good_head(&spec), rar_end(true), 50);
    let input =
        FrameInput { template_head: &head, template_tail: &tail, earlier_parts_complete: true, borrowed_len: None };
    let rar4 = DeadVolumePlan { version: RarFormat::Rar4, ..plan };
    assert_eq!(frame_dead_volume(&rar4, &member, &input), Err(FrameRefusal::UnsupportedVersion));
    let short = FrameInput { template_head: &head[..head.len() - 1], ..input };
    assert_eq!(frame_dead_volume(&plan, &member, &short), Err(FrameRefusal::TemplateChanged));
    let changed = DeadVolumePlan {
        template_layout: ReadableVolume { part_len: 49, len: plan.template_layout.len - 1, ..plan.template_layout },
        ..plan
    };
    assert_eq!(frame_dead_volume(&changed, &member, &input), Err(FrameRefusal::TemplateChanged));
    let other = MemberInfo { name: "other.mkv".into(), ..member.clone() };
    assert_eq!(frame_dead_volume(&plan, &other, &input), Err(FrameRefusal::ReadBack(ReadBack::OtherFile)));
    // The base name is what counts.
    // The full name and the unpacked size must be the member's.
    let moved = MemberInfo { name: "elsewhere/m.mkv".into(), ..member.clone() };
    assert_eq!(frame_dead_volume(&plan, &moved, &input), Err(FrameRefusal::ReadBack(ReadBack::OtherFile)));
    let bigger = MemberInfo { unpacked_size: member.unpacked_size + 1, ..member.clone() };
    assert_eq!(frame_dead_volume(&plan, &bigger, &input), Err(FrameRefusal::ReadBack(ReadBack::OtherFile)));
    // An exact plan whose rebuild refuses falls back to a virtual frame, saying why.
    let exact = DeadVolumePlan {
        mode: FrameMode::Exact,
        reason: ModeReason::PartCrcAndExactLength,
        part_crc: Some(1),
        exact_len: Some(plan.volume_len + 3),
        ..plan
    };
    let frame = frame_dead_volume(&exact, &member, &input).unwrap();
    assert_eq!(frame.mode, FrameMode::Virtual);
    assert!(
        matches!(frame.reason, ModeReason::ExactRefused(ExactRefusal::SizeMismatch | ExactRefusal::PlanDiffers)),
        "{:?}",
        frame.reason
    );
    assert_eq!(frame.part_crc, Some(1));
    for r in [
        FrameRefusal::UnsupportedVersion,
        FrameRefusal::LastVolumeIncomplete,
        FrameRefusal::ReadBack(ReadBack::NoFile),
        FrameRefusal::Overflow,
    ] {
        assert!(!r.to_string().is_empty());
    }
}

#[test]
fn every_mutation_of_a_real_template_is_refused_or_reads_back() {
    let vols = load_stored();
    let member = member_of(&vols[0]);
    let plan = plan_dead_volumes(&states(&vols, 3, DeadVolume::default()), &member, &PlanOptions::default()).plans[0];
    let (head, tail) = head_tail(&vols[plan.template], &plan.template_layout);
    let mut ok = 0;
    for i in 0..head.len() + tail.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let (mut h, mut t) = (head.to_vec(), tail.to_vec());
            if i < h.len() {
                h[i] ^= flip;
            } else {
                t[i - h.len()] ^= flip;
            }
            let input =
                FrameInput { template_head: &h, template_tail: &t, earlier_parts_complete: true, borrowed_len: None };
            if let Ok(frame) = frame_dead_volume(&plan, &member, &input) {
                // Whatever is accepted lists the member as planned.
                assert_eq!(frame.part_len, plan.part_len);
                ok += 1;
            }
        }
    }
    // Bytes the frame drops (the locator, the quick open record's body, padding) may change freely.
    assert!(ok > 0);
    for cut in 0..head.len() {
        let input = FrameInput {
            template_head: &head[..cut],
            template_tail: tail,
            earlier_parts_complete: true,
            borrowed_len: None,
        };
        assert_eq!(frame_dead_volume(&plan, &member, &input), Err(FrameRefusal::TemplateChanged));
    }
    let junk: Vec<u8> = (0..head.len()).map(|i| (i * 31 + 7) as u8).collect();
    let input =
        FrameInput { template_head: &junk, template_tail: tail, earlier_parts_complete: true, borrowed_len: None };
    assert_eq!(frame_dead_volume(&plan, &member, &input), Err(FrameRefusal::Template(TemplateFault::NoSignature)));
}

// --- Review findings: wrong placements and untrusted template records. ---

#[test]
fn parts_that_do_not_add_up_to_the_member_drop_every_plan() {
    // The member is one byte larger than the parts: the closing volume ends short.
    let (mut s, mut member) = values(5, 400);
    s[2] = dead();
    member.unpacked_size += 1;
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!(plans.stop, Some(PlanStop::MemberSizeMismatch { index: 4, parts: 4000, member_size: 4001 }));
    assert!(plans.plans.is_empty());
    // One byte smaller: the parts run past it after a dead volume was planned.
    let (mut s, mut member) = values(5, 400);
    s[2] = dead();
    member.unpacked_size -= 1;
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!(plans.stop, Some(PlanStop::MemberSizeMismatch { index: 4, parts: 4000, member_size: 3999 }));
    assert!(plans.plans.is_empty());
    // A readable volume closing the member early, before any dead one.
    let (mut s, member) = values(5, 400);
    s[2] = VolumeState::Readable(rv(1000, 60, 900, true, false));
    assert_eq!(stop(&s, &member), Some(PlanStop::MemberSizeMismatch { index: 2, parts: 2700, member_size: 4000 }));
    // When they do add up, the plan stands.
    let (mut s, member) = values(5, 400);
    s[2] = dead();
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert_eq!((plans.stop, plans.plans.len()), (None, 1));
}

#[test]
fn a_dead_last_volume_holds_no_more_than_a_middle_one() {
    let set = vec![
        VolumeState::Readable(rv(1000, 50, 900, false, true)),
        VolumeState::Readable(rv(1000, 60, 900, true, true)),
        VolumeState::Dead(DeadVolume { exact_len: Some(60 + 998_200 + 40), nzb_size: None, part_crc: Some(1) }),
    ];
    let member = MemberInfo { name: "m.mkv".into(), unpacked_size: 1_000_000, ..Default::default() };
    let plans = plan_dead_volumes(&set, &member, &PlanOptions::default());
    assert_eq!(plans.stop, Some(PlanStop::LastTooLarge { index: 2, part_len: 998_200, max: 900 }));
    assert!(plans.plans.is_empty());
    // Exactly a middle volume's part is allowed.
    let member = MemberInfo { unpacked_size: 2700, ..member };
    let set = [
        &set[..2],
        &[VolumeState::Dead(DeadVolume { exact_len: Some(60 + 900 + 8), nzb_size: None, part_crc: Some(1) })],
    ]
    .concat();
    let plans = plan_dead_volumes(&set, &member, &PlanOptions::default());
    assert_eq!((plans.stop, plans.plans[0].part_len), (None, 900));
}

#[test]
fn a_later_volume_must_continue_the_open_member() {
    let (mut s, member) = values(5, 400);
    s[1] = VolumeState::Readable(rv(1000, 60, 900, false, true));
    s[2] = dead();
    assert!(matches!(stop(&s, &member), Some(PlanStop::Inconsistent { index: 1, .. })));
    // Right after a dead volume too, and the plan before it is dropped.
    let (mut s, member) = values(5, 400);
    s[2] = dead();
    s[3] = VolumeState::Readable(rv(1000, 60, 900, false, true));
    let plans = plan_dead_volumes(&s, &member, &PlanOptions::default());
    assert!(matches!(plans.stop, Some(PlanStop::Inconsistent { index: 3, .. })), "{:?}", plans.stop);
    assert!(plans.plans.is_empty());
}

#[test]
fn a_template_naming_another_file_or_linking_elsewhere_is_refused() {
    let data = [0u8; 1];
    // Another directory, the same base name.
    let other = FileSpec { size: Some(M_SIZE), ..FileSpec::new("zz/m.mkv", &data) };
    assert_eq!(frame_of(good_head(&other), rar_end(true)), Err(FrameRefusal::ReadBack(ReadBack::OtherFile)));
    // Another unpacked size.
    let other = FileSpec { size: Some(123_456_789), ..FileSpec::new("a/m.mkv", &data) };
    assert_eq!(frame_of(good_head(&other), rar_end(true)), Err(FrameRefusal::ReadBack(ReadBack::OtherFile)));
    // A redirection record: a symbolic link (type 1) and a hard link (type 4).
    for kind in [1u8, 4] {
        let mut rec = vec![5u8, kind, 0, 6];
        rec.extend_from_slice(b"target");
        let mut extra = vec![rec.len() as u8];
        extra.extend(rec);
        let spec = FileSpec { extra, ..m_spec(&data) };
        assert_eq!(
            frame_of(good_head(&spec), rar_end(true)),
            Err(FrameRefusal::Template(TemplateFault::Redirection)),
            "{kind}"
        );
    }
    // A harmless record (high precision times) is kept.
    let mut rec = vec![3u8, 0x3];
    rec.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    let mut extra = vec![rec.len() as u8];
    extra.extend(rec.iter());
    let spec = FileSpec { extra, ..m_spec(&data) };
    let frame = frame_of(good_head(&spec), rar_end(true)).unwrap();
    assert!(frame.head.windows(rec.len()).any(|w| w == rec));
}
