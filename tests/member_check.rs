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

//! `MemberMap::member_check`: a member's recorded CRC32 and BLAKE2sp from its headers, plain (RAR 5.0, RAR 4.x) or
//! keyed with the password (RAR 5.0 `-p`, `-hp`), checked against plain checksums of the member's true output.

mod common;
use common::{FileSpec, SIG, archive, blake, blake_record, end_block, file_block, main_block, vint};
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
    assert_eq!(check.recorded_crc32(), Some(crc32fast::hash(b)));
    assert!(check.matches(crc32fast::hash(b)));
    assert!(!check.matches(crc32fast::hash(a)));
    // the directory is not a file
    assert_eq!(check.others(), 2);
    // a password is not needed, and is ignored by an unkeyed check
    assert!(map.member_check(2, Some("pw")).unwrap().matches(crc32fast::hash(b)));
    let by_size = map.member_check_by_size(b.len() as u64, None).unwrap();
    assert_eq!(by_size.recorded_crc32(), Some(crc32fast::hash(b)));
    assert_eq!(map.member_check(1, None).unwrap_err(), MemberCheckError::NoChecksum);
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
    assert_ne!(check.recorded_crc32(), Some(plain));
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
        assert_eq!(check.recorded_crc32(), Some(plain));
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
    assert_eq!(check.recorded_crc32(), Some(plain));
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

const KDF_COUNT: u8 = 15;
const SALT: [u8; 16] = [7; 16];

/// A RAR 5.0 encryption record (type 1) without a password check value; `tweaked` sets the hash-key flag, under which
/// the member's checksums are recorded keyed with the password.
fn encryption_record(tweaked: bool) -> Vec<u8> {
    let mut body = vec![1, 0, if tweaked { 2 } else { 0 }, KDF_COUNT];
    body.extend(SALT);
    body.extend([9u8; 16]); // IV
    let mut record = Vec::new();
    vint(body.len() as u64, &mut record);
    record.extend(body);
    record
}

fn hash_key(password: &str) -> [u8; 32] {
    zipfast::crypto::derive_rar5_key_and_hash_key(password, KDF_COUNT, &SALT, None).unwrap().1
}

#[test]
fn a_blake2sp_only_member_has_a_check() {
    let data = b"payload checked by BLAKE2sp alone";
    let spec = FileSpec { no_crc: true, extra: blake_record(blake(data)), ..FileSpec::new("f", data) };
    let bytes = archive(&[spec, FileSpec::new("g", b"other")]);
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(0, None).unwrap();
    assert!(!check.keyed());
    assert_eq!(check.recorded_crc32(), None);
    assert_eq!(check.recorded_blake2sp(), Some(blake(data)));
    assert_eq!(check.others(), 1);
    assert!(check.matches_blake2sp(&blake(data)));
    assert!(!check.matches_blake2sp(&blake(b"something else")));
    // no CRC32 is recorded: a CRC32 alone confirms nothing
    assert!(!check.matches(crc32fast::hash(data)));
    assert!(check.verify(None, Some(&blake(data))));
    assert!(check.verify(Some(0xdead_beef), Some(&blake(data))), "a CRC32 the member does not record is ignored");
    assert!(!check.verify(Some(crc32fast::hash(data)), None));
    assert!(!check.verify(None, Some(&blake(b"something else"))));
    assert!(format!("{check:?}").contains("blake2sp: true"));
    assert_eq!(map.member_check_by_size(data.len() as u64, None).unwrap().recorded_blake2sp(), Some(blake(data)));
}

#[test]
fn a_member_with_both_checksums_verifies_both() {
    let data = b"payload checked by CRC32 and BLAKE2sp";
    let spec = FileSpec { extra: blake_record(blake(data)), ..FileSpec::new("f", data) };
    let bytes = archive(&[spec]);
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(0, None).unwrap();
    let (crc, digest) = (crc32fast::hash(data), blake(data));
    assert_eq!((check.recorded_crc32(), check.recorded_blake2sp()), (Some(crc), Some(digest)));
    assert!(check.matches(crc));
    assert!(check.matches_blake2sp(&digest));
    assert!(check.verify(Some(crc), Some(&digest)));
    // every recorded value must be given and match
    assert!(!check.verify(Some(crc), None));
    assert!(!check.verify(None, Some(&digest)));
    assert!(!check.verify(Some(crc ^ 1), Some(&digest)));
    assert!(!check.verify(Some(crc), Some(&blake(b"other"))));
}

#[test]
fn keyed_blake2sp_is_tweaked_with_the_hash_key() {
    let pw = "blake password";
    let data = [0x5au8; 32];
    let keyed = zipfast::crypto::rar5_tweak_blake2sp(&blake(&data), &hash_key(pw));
    assert_ne!(keyed, blake(&data));
    let mut extra = encryption_record(true);
    extra.extend(blake_record(keyed));
    let bytes = archive(&[FileSpec { no_crc: true, extra, ..FileSpec::new("f", &data) }]);
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(0, Some(pw)).unwrap();
    assert!(check.keyed());
    assert_eq!(check.recorded_blake2sp(), Some(keyed));
    assert_eq!(check.recorded_crc32(), None);
    // the caller gives the plain digest; the check tweaks it
    assert!(check.matches_blake2sp(&blake(&data)));
    assert!(check.verify(None, Some(&blake(&data))));
    assert!(!check.matches_blake2sp(&keyed));
    assert!(!format!("{check:?}").contains("hash_key"));
    assert_eq!(map.member_check(0, None).unwrap_err(), MemberCheckError::PasswordRequired);
    // no password check value is recorded: a wrong password builds a check that never matches
    let wrong = map.member_check(0, Some("wrong")).unwrap();
    assert!(!wrong.matches_blake2sp(&blake(&data)));
}

#[test]
fn keyed_crc32_and_blake2sp_are_both_tweaked() {
    let pw = "both";
    let data = [0x33u8; 48];
    let key = hash_key(pw);
    let crc = zipfast::crypto::rar5_tweak_crc32(crc32fast::hash(&data), &key);
    let digest = zipfast::crypto::rar5_tweak_blake2sp(&blake(&data), &key);
    let mut extra = encryption_record(true);
    extra.extend(blake_record(digest));
    let spec = FileSpec { extra, ..FileSpec::new("f", &data) };
    // the file header records the keyed CRC32, as rar writes it under the hash-key flag
    let mut bytes = SIG.to_vec();
    bytes.extend(main_block(false, None));
    bytes.extend(file_block(&spec, &data, crc, false, false));
    bytes.extend(end_block(false));
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(0, Some(pw)).unwrap();
    assert!(check.keyed());
    assert!(check.verify(Some(crc32fast::hash(&data)), Some(&blake(&data))));
    assert!(!check.verify(Some(crc32fast::hash(&data)), None));
    assert!(!check.verify(Some(crc32fast::hash(&data) ^ 1), Some(&blake(&data))));
}

#[test]
fn an_unkeyed_encrypted_member_records_plain_blake2sp() {
    // an encryption record without the hash-key flag: the digest is plain and no password is needed
    let data = [0x11u8; 16];
    let mut extra = encryption_record(false);
    extra.extend(blake_record(blake(&data)));
    let bytes = archive(&[FileSpec { no_crc: true, extra, ..FileSpec::new("f", &data) }]);
    let map = MemberMap::from_memory(&[&bytes], "x.rar", None).unwrap();
    let check = map.member_check(0, None).unwrap();
    assert!(!check.keyed());
    assert!(check.matches_blake2sp(&blake(&data)));
}

#[test]
fn a_split_member_takes_its_whole_output_blake2sp_and_keying_from_the_final_part() {
    // two volumes; part 1 records only its own packed BLAKE2sp and no hash-key flag, the final part records the
    // keyed BLAKE2sp of the whole output, as rar writes a -p -htb member split over volumes
    let pw = "split";
    let whole: Vec<u8> = (0..64u8).collect();
    let (one, two) = whole.split_at(32);
    let key = hash_key(pw);
    let mut extra1 = encryption_record(false);
    extra1.extend(blake_record(blake(one)));
    let spec1 = FileSpec { no_crc: true, extra: extra1, size: Some(64), ..FileSpec::new("f", one) };
    let mut extra2 = encryption_record(true);
    extra2.extend(blake_record(zipfast::crypto::rar5_tweak_blake2sp(&blake(&whole), &key)));
    let spec2 = FileSpec { no_crc: true, extra: extra2, size: Some(64), ..FileSpec::new("f", two) };
    let mut v1 = SIG.to_vec();
    v1.extend(main_block(true, None));
    v1.extend(file_block(&spec1, one, 0, false, true));
    v1.extend(end_block(true));
    let mut v2 = SIG.to_vec();
    v2.extend(main_block(true, Some(1)));
    v2.extend(file_block(&spec2, two, 0, true, false));
    v2.extend(end_block(false));

    let map = MemberMap::from_memory(&[&v1, &v2], "x.part1.rar", None).unwrap();
    let check = map.member_check(0, Some(pw)).unwrap();
    assert!(check.keyed(), "the final part's hash-key flag decides");
    assert_ne!(check.recorded_blake2sp(), Some(blake(one)), "never part 1's packed hash");
    assert!(check.matches_blake2sp(&blake(&whole)));
    assert!(check.verify(None, Some(&blake(&whole))));
    assert!(!check.matches_blake2sp(&blake(one)));

    // without the final volume the member's final checks are not mapped
    let first = MemberMap::from_memory(&[&v1], "x.part1.rar", None).unwrap();
    assert_eq!(first.member_check(0, Some(pw)).unwrap_err(), MemberCheckError::Incomplete);
}
