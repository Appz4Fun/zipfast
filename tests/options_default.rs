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

//! `extract::Options::default()`: every field at the default its documentation names (the behaviour before the field
//! was added), so a caller can write `Options { dest, ..Options::default() }` and get today's run.

mod common;

use std::path::PathBuf;

use common::{FileSpec, archive};

use zipfast::extract::{
    Backslashes, CompressedTar, DamagedInput, EncryptedLinks, FolderTimes, HardLinkTargets, Mode, Options, Overwrite,
    PreexistingLinks, SpecialEntries, UnixModes, UnsupportedFilters, UnverifiedOutput, VersionNaming,
};

#[test]
fn the_default_options_are_an_extraction_with_every_compatibility_option_off() {
    let o = Options::default();
    assert_eq!(o.mode, Mode::Extract);
    assert_eq!(o.dest, PathBuf::new());
    assert_eq!(o.overwrite, Overwrite::Skip);
    assert!(!o.flatten);
    assert_eq!(o.threads, None);
    assert!(o.protected_paths.is_empty());
    assert_eq!(o.parallel_min, None);
    assert!(o.select.is_none());
    assert!(!o.windows_safe_names);
    assert_eq!(o.special_entries, SpecialEntries::Refuse);
    assert_eq!(o.fallback_mtime, None);
    assert_eq!(o.compressed_tar, CompressedTar::Members);
    assert_eq!(o.version_naming, VersionNaming::Semicolon);
    assert_eq!(o.preexisting_links, PreexistingLinks::FollowInside);
    assert!(!o.refused_link_placeholder);
    assert!(!o.restart_from_first_volume);
    assert!(!o.replace_placed_links);
    assert!(!o.keep_broken);
    assert!(!o.attempt_continued_members);
    assert!(!o.salvage_truncated_zip);
    assert_eq!(o.unix_modes, UnixModes::Stored);
    assert_eq!(o.backslashes, Backslashes::ByFormat);
    assert_eq!(o.hard_link_targets, HardLinkTargets::Extracted);
    assert_eq!(o.unsupported_filters, UnsupportedFilters::Fail);
    assert_eq!(o.damaged_input, DamagedInput::Refuse);
    assert_eq!(o.unverified_output, UnverifiedOutput::Withhold);
    assert_eq!(o.encrypted_links, EncryptedLinks::Verify);
    assert!(!o.seven_zip_strict);
    assert!(!o.rar4_raw_names);
    assert_eq!(o.folder_times, FolderTimes::AtEnd);
}

#[test]
fn a_test_run_from_the_defaults_reads_an_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let rar = tmp.path().join("a.rar");
    std::fs::write(&rar, archive(&[FileSpec::new("a.txt", b"hello")])).unwrap();

    let opts = Options { mode: Mode::Test, dest: tmp.path().join("out"), ..Options::default() };
    let summary = zipfast::extract::run(&rar, &opts, |_| {}).unwrap();
    assert!(summary.errors.is_empty(), "{:?}", summary.errors);
    assert_eq!(summary.files, 1);
    assert!(!tmp.path().join("out").exists());
}
