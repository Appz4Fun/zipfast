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

//! A member's recorded whole-output checksums (CRC32, BLAKE2sp, or both), read from a [`MemberMap`] (headers only),
//! as a check of output produced some other way: the member's bytes completed from another copy, say. A RAR 5.0
//! member encrypted with `-p` records its checksums keyed with the password (the "hash key" flag of its encryption
//! record); [`MemberCheck`] derives that key itself and tweaks the plain values it is given before comparing, so the
//! caller only ever computes a plain CRC32 or BLAKE2sp of the decoded bytes. See `docs/member-map.md`.

use super::{CipherParams, MapMember, MemberMap};

/// A member's recorded checksums of its whole output ([`MemberMap::member_check`]): a CRC32, a BLAKE2sp (RAR 5.0
/// `-htb`), or both. At least one is always present.
#[derive(Clone)]
pub struct MemberCheck {
    crc32: Option<u32>,
    blake2sp: Option<[u8; 32]>,
    /// RAR 5.0 `HashKey` the recorded values are keyed with
    hash_key: Option<[u8; 32]>,
    others: usize,
}

impl MemberCheck {
    /// Whether output whose plain CRC32 (over the decoded bytes, as `crc32fast` gives it) is `plain_crc32` matches
    /// the member's recorded CRC32. For a keyed check, the CRC32 is first tweaked with the member's hash key.
    ///
    /// False when the member records no CRC32 (a BLAKE2sp-only RAR 5.0 member): use [`Self::matches_blake2sp`] or
    /// [`Self::verify`] then. This compares the CRC32 alone; [`Self::verify`] checks every recorded value.
    ///
    /// A keyed member whose encryption record holds no password check value cannot tell a wrong password from the
    /// right one when its check is built; with a wrong password this simply never matches.
    pub fn matches(&self, plain_crc32: u32) -> bool {
        let Some(recorded) = self.crc32 else { return false };
        let crc = match &self.hash_key {
            Some(key) => crate::crypto::rar5_tweak_crc32(plain_crc32, key),
            None => plain_crc32,
        };
        crc == recorded
    }

    /// Whether output whose plain BLAKE2sp digest (as [`crate::blake2sp::Blake2sp`] gives it) is `plain_blake2sp`
    /// matches the member's recorded BLAKE2sp. For a keyed check, the digest is first tweaked with the member's
    /// hash key. False when the member records no BLAKE2sp.
    pub fn matches_blake2sp(&self, plain_blake2sp: &[u8; 32]) -> bool {
        let Some(recorded) = &self.blake2sp else { return false };
        let digest = match &self.hash_key {
            Some(key) => crate::crypto::rar5_tweak_blake2sp(plain_blake2sp, key),
            None => *plain_blake2sp,
        };
        digest == *recorded
    }

    /// Whether the output matches every checksum the member records: each recorded value must be given and match
    /// (both, when the member records both). A value given for a checksum the member does not record is ignored.
    /// Use [`Self::recorded_crc32`] and [`Self::recorded_blake2sp`] to know which ones to compute.
    pub fn verify(&self, plain_crc32: Option<u32>, plain_blake2sp: Option<&[u8; 32]>) -> bool {
        let crc_ok = self.crc32.is_none() || plain_crc32.is_some_and(|crc| self.matches(crc));
        let blake_ok = self.blake2sp.is_none() || plain_blake2sp.is_some_and(|d| self.matches_blake2sp(d));
        crc_ok && blake_ok
    }

    /// The CRC32 value as recorded in the headers (keyed when [`Self::keyed`]); None when the member records none.
    pub fn recorded_crc32(&self) -> Option<u32> {
        self.crc32
    }

    /// The BLAKE2sp digest as recorded in the headers (keyed when [`Self::keyed`]); None when the member records
    /// none.
    pub fn recorded_blake2sp(&self) -> Option<[u8; 32]> {
        self.blake2sp
    }

    /// Whether the recorded values are keyed with the password (RAR 5.0 `-p` with the hash-key flag).
    pub fn keyed(&self) -> bool {
        self.hash_key.is_some()
    }

    /// Files (not directories) the map lists besides this member.
    pub fn others(&self) -> usize {
        self.others
    }
}

impl std::fmt::Debug for MemberCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the hash key: it is derived from the password
        let mut s = f.debug_struct("MemberCheck");
        match self.crc32 {
            Some(crc) => s.field("recorded_crc32", &format_args!("{crc:08x}")),
            None => s.field("recorded_crc32", &None::<u32>),
        };
        s.field("blake2sp", &self.blake2sp.is_some())
            .field("keyed", &self.keyed())
            .field("others", &self.others)
            .finish()
    }
}

/// Why a member's check could not be built ([`MemberMap::member_check`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MemberCheckError {
    /// No member at that index, or no file of that size.
    NoSuchMember,
    /// The member's final checks are not in the map yet (its final piece was not mapped).
    Incomplete,
    /// The member records no checksum of its output: neither a CRC32 nor a BLAKE2sp (a 7z member in a folder of
    /// several without its own digest, a directory). A BLAKE2sp-only RAR 5.0 member has a check. (Formerly
    /// `NoCrc32`, which a BLAKE2sp-only member also gave; renamed so that code treating it as "unverifiable" is
    /// revisited, since such a member's check must be verified with [`MemberCheck::verify`] or
    /// [`MemberCheck::matches_blake2sp`].)
    NoChecksum,
    /// The recorded checksums are keyed with the password and none was given.
    PasswordRequired,
    /// The password does not open the member: its encryption record's password check value does not match, or its
    /// key derivation is refused (an iteration count past the format's limit).
    WrongPassword,
    /// The member says its checksums are keyed but records no RAR 5.0 encryption parameters to derive the key from.
    KeyUnavailable,
}

impl std::fmt::Display for MemberCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoSuchMember => "no such member",
            Self::Incomplete => "the member's final checks are not mapped",
            Self::NoChecksum => "the member records no checksum of its output",
            Self::PasswordRequired => "the member's checksums are keyed with a password and none was given",
            Self::WrongPassword => "the password does not open the member",
            Self::KeyUnavailable => "the member's checksums are keyed but its encryption parameters are not recorded",
        })
    }
}

impl std::error::Error for MemberCheckError {}

impl MemberMap {
    /// The recorded checksums (CRC32, BLAKE2sp, or both) of the whole output of `self.members[index]`, from the
    /// headers alone, with the hash key of a keyed RAR 5.0 member derived from `password` (used only for that; an
    /// unkeyed check ignores it). The values are the member's final checks; a 7z member without its own digest takes
    /// its folder's CRC32 when it is the folder's only member.
    pub fn member_check(&self, index: usize, password: Option<&str>) -> Result<MemberCheck, MemberCheckError> {
        let member = self.members.get(index).ok_or(MemberCheckError::NoSuchMember)?;
        if member.is_dir {
            return Err(MemberCheckError::NoChecksum);
        }
        let folder_crc = || {
            member
                .folder
                .and_then(|slot| self.folders.get(slot.index as usize))
                .filter(|f| f.members == 1)
                .and_then(|f| f.crc32)
        };
        let (crc32, blake2sp, keyed) = match member.checks {
            Some(c) => {
                // a folder's CRC32 is never keyed: it stands in only for an unkeyed member
                let crc32 = c.crc32.or_else(|| if c.keyed { None } else { folder_crc() });
                if crc32.is_none() && c.blake2sp.is_none() {
                    return Err(MemberCheckError::NoChecksum);
                }
                (crc32, c.blake2sp, c.keyed)
            }
            None => match folder_crc() {
                Some(crc) => (Some(crc), None, false),
                None if !member.complete => return Err(MemberCheckError::Incomplete),
                None => return Err(MemberCheckError::NoChecksum),
            },
        };
        let hash_key = if keyed { Some(hash_key(member, password)?) } else { None };
        let others = self.members.iter().enumerate().filter(|&(i, m)| i != index && !m.is_dir).count();
        Ok(MemberCheck { crc32, blake2sp, hash_key, others })
    }

    /// [`Self::member_check`] of the first file whose unpacked size is `size` (a downloader knows the size of the
    /// payload it completed, not its position in another copy's listing).
    pub fn member_check_by_size(&self, size: u64, password: Option<&str>) -> Result<MemberCheck, MemberCheckError> {
        let index = self
            .members
            .iter()
            .position(|m| !m.is_dir && m.unpacked_size == Some(size))
            .ok_or(MemberCheckError::NoSuchMember)?;
        self.member_check(index, password)
    }
}

/// The RAR 5.0 hash key a keyed member's checks are tweaked with.
fn hash_key(member: &MapMember, password: Option<&str>) -> Result<[u8; 32], MemberCheckError> {
    let Some(CipherParams::Rar5 { kdf_count, salt, check, .. }) = &member.cipher else {
        return Err(MemberCheckError::KeyUnavailable);
    };
    let password = password.ok_or(MemberCheckError::PasswordRequired)?;
    crate::crypto::derive_rar5_key_and_hash_key(password, *kdf_count, salt, *check)
        .map(|(_, hash_key)| hash_key)
        .ok_or(MemberCheckError::WrongPassword)
}
