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

//! `extract::Options::seven_zip_strict` on RAR: what 7-Zip 26.06 (Linux x86-64, Docker, `TZ=UTC`) does where zipfast's
//! default differs. Each expected value below was observed from `7z x`, `7z e` and `7z x -so`.
//!
//! - A part with a later continuation whose packed bytes don't match its header's CRC-32: 7-Zip checks it whatever the
//!   unpack version (UnRAR and zipfast's default skip it below version 20), writes the member whole, reports
//!   "CRC Failed : NAME" and exits 2.
//! - A RAR 2.9 member whose output ends in a PPMd block: 7-Zip decodes on past the member's size to its end-of-file
//!   marker, and fails the member ("Data Error : NAME") when a code there doesn't decode or the data ends first,
//!   writing none of it. In a solid archive every later member then fails too.
use std::fs;
use std::path::{Path, PathBuf};

use zipfast::extract::{self, Mode, Options, Overwrite};

fn fixture(dir: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(name)
}

fn options(mode: Mode, dest: &Path, strict: bool) -> Options {
    Options {
        mode,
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
        seven_zip_strict: strict,
        rar4_raw_names: false,
        folder_times: Default::default(),
        unix_modes: Default::default(),
        backslashes: Default::default(),
        hard_link_targets: Default::default(),
    }
}

/// Copies a RAR 4.x volume set into `dir`, setting the CRC-32 field of the first file header of the volumes named in
/// `crcs` (and its header CRC to match). Returns the first volume.
fn rar4_set(dir: &Path, src: &str, names: &[&str], crcs: &[(&str, u32)]) -> PathBuf {
    for name in names {
        let mut bytes = fs::read(fixture(src, name)).unwrap();
        if let Some(&(_, crc)) = crcs.iter().find(|(n, _)| n == name) {
            // marker (7) + main header (its size at 5..7), then the file header: CRC16, type, flags, size, ...
            let at = 7 + usize::from(u16::from_le_bytes([bytes[12], bytes[13]]));
            assert_eq!(bytes[at + 2], 0x74);
            let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
            bytes[at + 16..at + 20].copy_from_slice(&crc.to_le_bytes());
            let header_crc = zipfast::crc32::hash(&bytes[at + 2..at + size]) as u16;
            bytes[at..at + 2].copy_from_slice(&header_crc.to_le_bytes());
        }
        fs::write(dir.join(name), bytes).unwrap();
    }
    dir.join(names[0])
}

/// The packed-data CRC-32 of a RAR 4.x volume's first file part.
fn part_crc(src: &str, name: &str) -> u32 {
    let bytes = fs::read(fixture(src, name)).unwrap();
    let at = 7 + usize::from(u16::from_le_bytes([bytes[12], bytes[13]]));
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    let packed = u32::from_le_bytes(bytes[at + 7..at + 11].try_into().unwrap()) as usize;
    zipfast::crc32::hash(&bytes[at + size..at + size + packed])
}

const SPLIT_STORE: [&str; 3] = ["rars-split-store.rar", "rars-split-store.r00", "rars-split-store.r01"];

/// `payload.txt` as written: its 21 bytes, by size and CRC-32.
fn payload(out: &Path) -> (usize, u32) {
    let path = out.join("payload.txt");
    // its Unix mode (from attributes 0x20) lets only the group read it
    #[cfg(unix)]
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let written = fs::read(path).unwrap();
    (written.len(), zipfast::crc32::hash(&written))
}
const PAYLOAD: (usize, u32) = (21, 0xc945_a8b6);

fn run(first: &Path, mode: Mode, strict: bool) -> (extract::Summary, tempfile::TempDir) {
    let out = tempfile::tempdir().unwrap();
    let summary = extract::run(first, &options(mode, out.path(), strict), |_| {}).unwrap();
    (summary, out)
}

/// `rars-split-store.rar`: RAR 1.5 (unpack version 15), a stored `payload.txt` over three volumes, each part's header
/// holding the whole file's CRC-32 C945A8B6. 7-Zip: `x` and `e` write all 21 bytes, "CRC Failed : payload.txt",
/// exit 2; `x -so` prints all 21 bytes, exit 2. Default zipfast (as UnRAR 7.30) extracts it cleanly.
#[test]
fn a_rar15_part_crc_is_checked_and_the_member_is_kept() {
    let first = fixture("rar4-legacy", SPLIT_STORE[0]);
    let (summary, out) = run(&first, Mode::Extract, false);
    assert!(summary.errors.is_empty(), "{:?}", summary.errors);
    assert_eq!(payload(out.path()), PAYLOAD);

    for mode in [Mode::Extract, Mode::Test] {
        let (summary, out) = run(&first, mode, true);
        assert_eq!(summary.errors.len(), 1, "{:?}", summary.errors);
        assert!(summary.errors[0].contains("checksum error in a volume's part"), "{:?}", summary.errors);
        if mode == Mode::Extract {
            assert_eq!(payload(out.path()), PAYLOAD);
        }
    }
}

/// The same set with each non-final part's CRC-32 set to its packed bytes' CRC: 7-Zip passes it (exit 0), and so
/// does strict zipfast. With only one of the two wrong, 7-Zip reports the member once, as above.
#[test]
fn a_rar15_set_with_true_part_crcs_passes() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (part_crc("rar4-legacy", SPLIT_STORE[0]), part_crc("rar4-legacy", SPLIT_STORE[1]));
    for (crcs, failures) in [
        (vec![(SPLIT_STORE[0], a), (SPLIT_STORE[1], b)], 0),
        (vec![(SPLIT_STORE[1], b)], 1),
        (vec![(SPLIT_STORE[0], a)], 1),
    ] {
        let set = dir.path().join(format!("set{}", crcs.len() * 10 + usize::from(crcs[0].0 == SPLIT_STORE[0])));
        fs::create_dir(&set).unwrap();
        let first = rar4_set(&set, "rar4-legacy", &SPLIT_STORE, &crcs);
        let (summary, out) = run(&first, Mode::Extract, true);
        assert_eq!(summary.errors.len(), failures, "{crcs:x?}: {:?}", summary.errors);
        assert_eq!(payload(out.path()), PAYLOAD);
    }
}

/// `multivol_oldnaming_rar300.rar` (RAR 3.x, unpack version 29, compressed `bigtext_64k.bin` over two volumes) with
/// its first part's CRC-32 field wrong: 7-Zip writes all 65,536 bytes, "CRC Failed : bigtext_64k.bin", exit 2. Default
/// zipfast (as UnRAR 7.30, "packed data checksum error in volume") fails it and removes the file.
#[test]
fn a_compressed_part_crc_mismatch_keeps_the_member_written_whole() {
    let dir = tempfile::tempdir().unwrap();
    let names = ["multivol_oldnaming_rar300.rar", "multivol_oldnaming_rar300.r00"];
    let first = rar4_set(dir.path(), "rar4-rar300", &names, &[(names[0], 0x1234_5678)]);
    let (summary, out) = run(&first, Mode::Extract, false);
    assert_eq!(summary.errors.len(), 1, "{:?}", summary.errors);
    assert!(!out.path().join("bigtext_64k.bin").exists());

    let (summary, out) = run(&first, Mode::Extract, true);
    assert_eq!(summary.errors.len(), 1, "{:?}", summary.errors);
    assert!(summary.errors[0].contains("checksum error in a volume's part"), "{:?}", summary.errors);
    let written = fs::read(out.path().join("bigtext_64k.bin")).unwrap();
    assert_eq!((written.len(), zipfast::crc32::hash(&written)), (65_536, 0xddc9_5682));
}

/// `corrupted.rar` (rarinfo's fixture, also Prybar's `seven-list/rar4-rawname.rar`): one solid RAR 2.9 PPMd stream
/// of 30 files and 26 folders, all dated 2006-09-28 11:04:02 UTC. Its first file `test/C\x85:5\xe5\xcbB'` (82 bytes,
/// `-m5`) decodes and passes its CRC, but the stream doesn't decode after it. 7-Zip 26.06 `x` and `e`: "Data Error"
/// for all 30 files, each an empty file (mode 0600, the member's time), exit 2; `x -so` prints nothing, exit 2;
/// `t` exit 2. Default zipfast, as UnRAR 7.30, extracts the first file and fails the other 29.
#[test]
fn a_ppmd_member_that_does_not_decode_to_its_end_marker_fails_with_the_rest_of_the_stream() {
    let first = fixture("rar4", "corrupted.rar");
    let (summary, out) = run(&first, Mode::Extract, false);
    assert_eq!((summary.files, summary.errors.len()), (1, 29), "{:?}", summary.errors);
    let intact = files_under(out.path());
    assert_eq!(intact.len(), 1);
    // the members' time, as zipfast sets it (7-Zip, with TZ=UTC: 2006-09-28 11:04:02)
    let time = fs::metadata(&intact[0]).unwrap().modified().unwrap();

    for mode in [Mode::Extract, Mode::Test] {
        let (summary, out) = run(&first, mode, true);
        assert_eq!((summary.files, summary.errors.len()), (0, 30), "{:?}", summary.errors);
        assert!(files_under(out.path()).is_empty());
    }

    // with keep_broken, as 7-Zip `x` leaves them: 30 empty files with the members' time
    let out = tempfile::tempdir().unwrap();
    let mut opts = options(Mode::Extract, out.path(), true);
    opts.keep_broken = true;
    let summary = extract::run(&first, &opts, |_| {}).unwrap();
    assert_eq!((summary.files, summary.errors.len()), (0, 30), "{:?}", summary.errors);
    let files = files_under(out.path());
    assert_eq!(files.len(), 30);
    for path in &files {
        let meta = fs::metadata(path).unwrap();
        assert_eq!(meta.len(), 0, "{}", path.display());
        assert_eq!(meta.modified().unwrap(), time, "{}", path.display());
    }
}

/// `ppmd_solid_rar300.rar`: two solid RAR 2.9 PPMd members, each ending at its end-of-file marker. 7-Zip passes it;
/// so does strict zipfast.
#[test]
fn ppmd_members_that_end_at_their_marker_pass() {
    for name in ["ppmd_solid_rar300.rar", "ppmd_embedded_vm_filter.rar"] {
        let (summary, _) = run(&fixture("rar4-rar300", name), Mode::Test, true);
        assert!(summary.errors.is_empty(), "{name}: {:?}", summary.errors);
    }
}

/// The first member of `ppmd_solid_rar300.rar` (98,304 bytes from 10,061 packed) on its own, with its header saying
/// it holds only its first byte (CRC-32 to match), so the whole stream lies past its output. 7-Zip 26.06 `t`:
///
/// | packed data | 7-Zip |
/// | --- | --- |
/// | whole | Everything is Ok |
/// | whole, then 64 random bytes | Everything is Ok |
/// | the first 10,055 bytes | Everything is Ok |
/// | the first 10,000, 10,040, 10,045 or 10,050 bytes | Data Error |
/// | whole, zeroed from byte 100, 5,000 or 10,040 on | Data Error |
/// | whole, zeroed from byte 10,055 on | Everything is Ok |
#[test]
fn a_ppmd_member_is_decoded_on_to_its_end_marker() {
    let src = fs::read(fixture("rar4-rar300", "ppmd_solid_rar300.rar")).unwrap();
    // marker, main header (13), first file header (49) at 20, data at 69
    let (header, data) = (&src[20..69], &src[69..69 + 10_062]);
    let dir = tempfile::tempdir().unwrap();
    let one = |name: &str, packed: &[u8]| {
        let mut head = header.to_vec();
        head[3] &= !0x10; // not continuing a solid stream
        head[7..11].copy_from_slice(&(packed.len() as u32).to_le_bytes());
        head[11..15].copy_from_slice(&1u32.to_le_bytes());
        head[16..20].copy_from_slice(&zipfast::crc32::hash(b"a").to_le_bytes());
        let crc = zipfast::crc32::hash(&head[2..]) as u16;
        head[..2].copy_from_slice(&crc.to_le_bytes());
        let mut archive = src[..20].to_vec();
        archive.extend_from_slice(&head);
        archive.extend_from_slice(packed);
        archive.extend_from_slice(&[0xc4, 0x3d, 0x7b, 0x00, 0x40, 0x07, 0x00]);
        let path = dir.path().join(name);
        fs::write(&path, archive).unwrap();
        path
    };
    let zeroed = |from: usize| {
        let mut d = data.to_vec();
        d[from..].fill(0);
        d
    };
    let mut appended = data.to_vec();
    appended.extend((0..64u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("whole", data.to_vec(), true),
        ("appended", appended, true),
        ("cut10055", data[..10_055].to_vec(), true),
        ("cut10000", data[..10_000].to_vec(), false),
        ("cut10040", data[..10_040].to_vec(), false),
        ("cut10045", data[..10_045].to_vec(), false),
        ("cut10050", data[..10_050].to_vec(), false),
        ("zero100", zeroed(100), false),
        ("zero5000", zeroed(5_000), false),
        ("zero10040", zeroed(10_040), false),
        ("zero10055", zeroed(10_055), true),
    ];
    for (name, packed, passes) in cases {
        let path = one(name, &packed);
        let (summary, _) = run(&path, Mode::Test, true);
        assert_eq!(summary.errors.is_empty(), passes, "{name}: {:?}", summary.errors);
        // without the option only the first byte is decoded
        let (summary, _) = run(&path, Mode::Test, false);
        assert!(summary.errors.is_empty(), "{name}: {:?}", summary.errors);
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap().flatten() {
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}
