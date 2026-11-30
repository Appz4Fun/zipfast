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

//! zipfast: a fast, universal archive extractor.
//!
//! RAR 5.0, ZIP, tar and gzip/xz/zstd/bzip2 streams are read from their published layouts. Each format lives in its own module and
//! hands the extractor a stream of entries; the extractor owns paths, overwrite rules and checksums.

#[cfg(all(test, feature = "persistent-partials"))]
extern crate self as zipfast;

#[cfg(test)]
mod kdf_cache_tests;
#[cfg(test)]
mod test_alloc;
#[cfg(all(test, unix))]
mod test_stamps;
#[cfg(all(test, unix))]
mod test_stamps_tests;

mod batch;
pub mod blake2sp;
pub mod bzip2_blocks;
pub mod codec;
pub mod crc32;
pub mod crypto;
pub mod error;
pub mod extract;
pub mod inflate64;
mod localtime;
pub mod map;
mod output;
#[cfg(feature = "persistent-partials")]
pub mod partial;
pub mod path;
mod ppmd8;
pub mod probe;
pub mod progressive;
pub mod rar5;
pub mod repack;
pub mod sevenzip;
pub mod stream;
pub mod tar;
pub mod volume;
#[doc(hidden)]
pub mod work;
pub mod zip;

pub use error::{Error, Result};
pub use output::STAGED_PREFIX;
/// The workspace's read-only, allocation-bounded ZIP container reader, for ZIP data held in memory or read through
/// a range callback (indexes, password checks, entry reads); `zipfast::zip` reads ZIP files on disk.
pub use zipview;

mod cli;

#[doc(hidden)]
pub fn cli_main() -> std::process::ExitCode {
    cli::main()
}
