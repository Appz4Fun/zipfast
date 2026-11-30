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

//! `MemberMap::member_check`: a member's recorded CRC32 from its headers, plain (RAR 5.0, RAR 4.x) or keyed with
//! the password (RAR 5.0 `-p`, `-hp`), checked against the plain CRC32 of the member's true output.

mod common;
use common::{FileSpec, archive};
use std::path::{Path, PathBuf};
use zipfast::extract::{self, Mode, Options, Overwrite};
use zipfast::map::{MemberCheckError, MemberMap};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(rel)
}

fn opts(dest: &Path) -> Options {
    Options {
        mode: Mode::Extract,
        dest: dest.to_path_buf(),
        overwrite: Overwrite::Always,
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
    }
}

/// The plain CRC32 of the true output of the archive's member `name`, extracted (and verified) by zipfast.
fn true_crc(archive: &Path, password: Option<&str>, name: &str) -> u32 {
    let tmp = tempfile::tempdir().unwrap();
    let summary = extract::run_with_password(archive, &opts(tmp.path()), password, |_| {}).unwrap();
    assert!(summary.errors.is_empty(), "{:?}", summary.errors);
    let base = Path::new(name).file_name().unwrap();
    crc32fast::hash(&std::fs::read(tmp.path().join(base)).unwrap())
}

fn map_files(paths: &[PathBuf], password: Option<&str>) -> MemberMap {
    let bytes: Vec<Vec<u8>> = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let first = paths[0].file_name().unwrap().to_str().unwrap().to_owned();
    MemberMap::from_memory(&refs, first, password).unwrap()
}

fn password(id: &str) -> String {
    std::fs::read_to_string(fixture(&format!("rar-long-password/pw{id}.txt"))).unwrap()
}

#[test]
fn rar5_plain_crc_counts_the_other_files() {
    let (a, b, c) = (b"first file".as_slice(), b"the second one".as_slice(), b"third".as_slice());
    let mut dir = FileSpec::new("d", b"");
    dir.dir = true;
    let bytes = archive(&[FileSpec::new("a", a), dir, FileSpec::new("b", b), FileSpec::new("c", c)]);
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(2, None).unwrap();
    assert!(!check.keyed());
    assert_eq!(check.recorded_crc32(), crc32fast::hash(b));
    assert!(check.matches(crc32fast::hash(b)));
    assert!(!check.matches(crc32fast::hash(a)));
    // the directory is not a file
    assert_eq!(check.others(), 2);
    // a password is not needed, and is ignored by an unkeyed check
    assert!(map.member_check(2, Some("pw")).unwrap().matches(crc32fast::hash(b)));
    let by_size = map.member_check_by_size(b.len() as u64, None).unwrap();
    assert_eq!(by_size.recorded_crc32(), crc32fast::hash(b));
    assert_eq!(map.member_check(1, None).unwrap_err(), MemberCheckError::NoCrc32);
    assert_eq!(map.member_check(9, None).unwrap_err(), MemberCheckError::NoSuchMember);
    assert_eq!(map.member_check_by_size(12345, None).unwrap_err(), MemberCheckError::NoSuchMember);
}

#[test]
fn rar5_encrypted_member_crc_is_keyed_and_the_key_stays_inside() {
    let pw = password("126");
    let path = fixture("rar-long-password/a5-p-126.rar");
    let plain = true_crc(&path, Some(&pw), "f.txt");
    let map = map_files(std::slice::from_ref(&path), None);
    let check = map.member_check(0, Some(&pw)).unwrap();
    assert!(check.keyed());
    assert_eq!(check.others(), 0);
    // the recorded value is not the plain CRC32: the plain one matches only through the hash key
    assert_ne!(check.recorded_crc32(), plain);
    assert!(check.matches(plain));
    assert!(!check.matches(plain ^ 1));
    assert!(!format!("{check:?}").contains("hash_key"));
    assert_eq!(map.member_check(0, None).unwrap_err(), MemberCheckError::PasswordRequired);
    // rar records a password check value: a wrong password is told, not silently mismatched
    assert_eq!(map.member_check(0, Some("wrong")).unwrap_err(), MemberCheckError::WrongPassword);
}

#[test]
fn rar5_header_encrypted_member_crc_is_plain() {
    // with -hp the member's encryption record does not set the hash-key flag (the headers are encrypted already):
    // the check is the plain CRC32, read once the map's password opens the headers
    let pw = password("126");
    let path = fixture("rar-long-password/a5-hp-126.rar");
    let plain = true_crc(&path, Some(&pw), "f.txt");
    let map = map_files(std::slice::from_ref(&path), Some(&pw));
    for given in [Some(pw.as_str()), None] {
        let check = map.member_check(0, given).unwrap();
        assert!(!check.keyed());
        assert_eq!(check.recorded_crc32(), plain);
        assert!(check.matches(plain));
    }
}

#[test]
fn rar4_encrypted_member_crc_stays_plain() {
    let path = fixture("rar-long-password/short4-p-abc.rar");
    let plain = true_crc(&path, Some("abc"), "f.txt");
    let map = map_files(std::slice::from_ref(&path), None);
    // RAR 4.x records the plain CRC32 of the output even with -p: no password is needed for the check
    let check = map.member_check(0, None).unwrap();
    assert!(!check.keyed());
    assert_eq!(check.recorded_crc32(), plain);
    assert!(check.matches(plain));
    assert!(!check.matches(plain.wrapping_add(1)));
}

#[test]
fn rar4_multi_volume_member_crc_comes_from_its_final_part() {
    let paths: Vec<PathBuf> = (1..=3).map(|i| fixture(&format!("rar4-volumes/multi.part{i}.rar"))).collect();
    let map = map_files(&paths, None);
    let files: Vec<usize> = (0..map.members.len()).filter(|&i| !map.members[i].is_dir).collect();
    assert!(!files.is_empty());
    for &i in &files {
        let member = &map.members[i];
        let name = member.name.clone().unwrap();
        let check = map.member_check(i, None).unwrap();
        assert!(!check.keyed());
        assert_eq!(check.others(), files.len() - 1);
        assert!(check.matches(true_crc(&paths[0], None, &name)), "{name}");
    }
    // the set without its last volume: a member split into it has no final checks yet
    let cut = map_files(&paths[..1], None);
    let i = cut.members.iter().position(|m| !m.is_dir && !m.complete).expect("a member split past volume 1");
    assert_eq!(cut.member_check(i, None).unwrap_err(), MemberCheckError::Incomplete);
}
