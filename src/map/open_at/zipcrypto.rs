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

//! Restarting a stored ZipCrypto member mid-member from known plaintext. See `docs/open-at.md`.
//!
//! Written from the traditional PKWARE encryption section of PKWARE's APPNOTE.TXT. The cipher's three keys start
//! from the password, then take in the 12-byte encryption header and every plaintext byte after it, one byte at a
//! time; the keystream byte for a position depends only on the keys. So the keys before member output byte `n` are
//! a function of the password, the header and the plaintext `0..n` alone, and a caller that holds that plaintext can
//! move the keys over it and start decrypting at packed stream byte `12 + n`, reading no packed byte between the
//! header and the target.

use super::{Layer, OpenAt, OpenAtError, Start};
use crate::crypto::ZipCrypto;
use crate::map::{CipherParams, MapMember, MemberMap, OutputMapping, PackedSpan};
use std::io::{self, Read, Write};
use std::ops::Range;

/// The size of a ZipCrypto entry's encryption header, the first packed bytes of the entry.
pub const ZIPCRYPTO_HEADER: u64 = 12;

/// The general purpose flag bit saying the entry's CRC32 and sizes follow its data in a data descriptor.
const FLAG_DESCRIPTOR: u16 = 1 << 3;

/// The byte the last of a ZipCrypto header's 12 bytes decrypts to under the right password: the high byte of the
/// entry's DOS modification time when flag bit 3 (data descriptor) is set, the high byte of its CRC32 otherwise.
/// `flags`, `crc32` and `mod_time` are the local header's.
pub fn zipcrypto_check(flags: u16, crc32: u32, mod_time: u16) -> u8 {
    if flags & FLAG_DESCRIPTOR != 0 { (mod_time >> 8) as u8 } else { (crc32 >> 24) as u8 }
}

/// What a stored ZipCrypto restart needs to know of its entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZipCryptoEntry {
    /// The entry's output size (its packed size less the 12-byte header).
    pub size: u64,
    /// The CRC32 of the entry's whole output.
    pub crc32: u32,
    /// The password check byte, [`zipcrypto_check`].
    pub check: u8,
}

/// Why a stored ZipCrypto restart failed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ZipCryptoError {
    /// The encryption header given is not 12 bytes long.
    Header { len: usize },
    /// The target is past the entry's end.
    Target { target: u64, size: u64 },
    /// The known plaintext given is not exactly the entry's output before the target (`held` bytes for a target of
    /// `target`): the keys at the target depend on every byte before it, from the entry's start.
    Known { held: u64, target: u64 },
    /// The header's check byte does not decrypt to the entry's: the password is wrong. A wrong password passes this
    /// check once in 256; the CRC32 at the end refuses it then.
    WrongPassword,
    /// More ciphertext was given than the entry has left after output offset `output`.
    TooLong { output: u64, given: u64 },
    /// The packed bytes ended before the entry did, at output offset `output`.
    Truncated { output: u64 },
    /// The CRC32 of the known prefix and the decrypted rest is not the entry's: the known plaintext, the packed
    /// bytes or the password is wrong. No output is accepted, and whatever was decrypted must be discarded.
    Crc { expected: u32, got: u32 },
    /// The prefix CRC32 the caller gave is not the CRC32 of the known plaintext given (`computed`): the held
    /// prefix is not what the caller believed.
    PrefixCrc { given: u32, computed: u32 },
    /// Reading the packed bytes or writing the output failed.
    Io { kind: io::ErrorKind, message: String },
}

impl std::fmt::Display for ZipCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header { len } => write!(f, "a ZipCrypto encryption header is 12 bytes, not {len}"),
            Self::Target { target, size } => write!(f, "target {target} is past the entry's end ({size} bytes)"),
            Self::Known { held, target } => {
                write!(f, "the known plaintext must be the {target} bytes before the target, not {held}")
            }
            Self::WrongPassword => write!(f, "the ZipCrypto check byte does not match: wrong password"),
            Self::TooLong { output, given } => {
                write!(f, "{given} bytes of ciphertext given after output {output}, past the entry's end")
            }
            Self::Truncated { output } => write!(f, "the packed bytes end at output {output}, before the entry"),
            Self::Crc { expected, got } => write!(f, "CRC32 {got:08x} is not the entry's {expected:08x}"),
            Self::PrefixCrc { given, computed } => {
                write!(f, "the known plaintext's CRC32 is {computed:08x}, not the {given:08x} given")
            }
            Self::Io { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ZipCryptoError {}

impl From<io::Error> for ZipCryptoError {
    fn from(e: io::Error) -> Self {
        Self::Io { kind: e.kind(), message: e.to_string() }
    }
}

/// A finished stored ZipCrypto restart: the entry's output from `target` to its end was decrypted, and the CRC32 of
/// the known prefix and that rest is the entry's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ZipCryptoRestart {
    /// The output offset decryption started at.
    pub target: u64,
    /// The output bytes decrypted (the entry's size less the target).
    pub decrypted: u64,
    /// The entry's CRC32, proven.
    pub crc32: u32,
}

/// A ZipCrypto decryptor positioned at a target inside a stored entry, its keys moved over the encryption header and
/// the known plaintext before the target. Feed it the entry's packed bytes from stream offset `12 + target` to the
/// end ([`Self::decrypt`] or [`Self::run`]) and [`Self::finish`] proves the whole output by the entry's CRC32.
pub struct ZipCryptoResume {
    keys: ZipCrypto,
    crc: crate::crc32::Hasher,
    target: u64,
    output: u64,
    size: u64,
    expected: u32,
}

impl std::fmt::Debug for ZipCryptoResume {
    // never the keys
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipCryptoResume")
            .field("target", &self.target)
            .field("output", &self.output)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl ZipCryptoResume {
    /// Positions a decryptor at output offset `target` of `entry`.
    ///
    /// `header` is the entry's 12-byte encryption header (its first packed bytes), `known` its plaintext output
    /// `0..target`, exactly, and `prefix_crc` the CRC32 the caller holds for that prefix, if any. The header's check
    /// byte is verified first ([`ZipCryptoError::WrongPassword`]); the keys are then moved over the header and
    /// `known`. Nothing is read: the caller fetches the packed bytes from `12 + target` on.
    ///
    /// The CRC32 of the prefix is always computed from `known` itself, the bytes the keys were moved over: a CRC32
    /// taken on trust would let a wrong `known` through whenever the rest is too short to garble (at the entry's end
    /// nothing is decrypted at all). A `prefix_crc` given is compared with it ([`ZipCryptoError::PrefixCrc`]).
    pub fn new(
        entry: &ZipCryptoEntry,
        password: &str,
        header: &[u8],
        target: u64,
        known: &[u8],
        prefix_crc: Option<u32>,
    ) -> Result<Self, ZipCryptoError> {
        let header: [u8; ZIPCRYPTO_HEADER as usize] =
            header.try_into().map_err(|_| ZipCryptoError::Header { len: header.len() })?;
        if target > entry.size {
            return Err(ZipCryptoError::Target { target, size: entry.size });
        }
        let held = u64::try_from(known.len()).unwrap_or(u64::MAX);
        if held != target {
            return Err(ZipCryptoError::Known { held, target });
        }
        let mut keys = ZipCrypto::new(password);
        let mut plain = header;
        keys.decrypt(&mut plain);
        if plain[11] != entry.check {
            return Err(ZipCryptoError::WrongPassword);
        }
        let prefix = crate::crc32::hash(known);
        if let Some(given) = prefix_crc.filter(|&given| given != prefix) {
            return Err(ZipCryptoError::PrefixCrc { given, computed: prefix });
        }
        keys.absorb(known);
        Ok(Self {
            keys,
            crc: crate::crc32::Hasher::from_parts(prefix, target),
            target,
            output: target,
            size: entry.size,
            expected: entry.crc32,
        })
    }

    /// The output offset the next ciphertext byte decrypts to.
    pub fn output(&self) -> u64 {
        self.output
    }

    /// The output bytes left to decrypt.
    pub fn remaining(&self) -> u64 {
        self.size - self.output
    }

    /// Decrypts the next `data.len()` packed bytes in place. More than [`Self::remaining`] is refused, with `data`
    /// left as it was. The output is unproven until [`Self::finish`].
    pub fn decrypt(&mut self, data: &mut [u8]) -> Result<(), ZipCryptoError> {
        let given = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if given > self.remaining() {
            return Err(ZipCryptoError::TooLong { output: self.output, given });
        }
        self.keys.decrypt(data);
        self.crc.update(data);
        self.output += given;
        Ok(())
    }

    /// Proves the restart: every byte to the entry's end was decrypted ([`ZipCryptoError::Truncated`] otherwise)
    /// and the CRC32 of the known prefix and the decrypted rest is the entry's ([`ZipCryptoError::Crc`] otherwise:
    /// discard what was decrypted).
    pub fn finish(self) -> Result<ZipCryptoRestart, ZipCryptoError> {
        if self.output != self.size {
            return Err(ZipCryptoError::Truncated { output: self.output });
        }
        let got = self.crc.finalize();
        if got != self.expected {
            return Err(ZipCryptoError::Crc { expected: self.expected, got });
        }
        Ok(ZipCryptoRestart { target: self.target, decrypted: self.size - self.target, crc32: got })
    }

    /// Reads the entry's packed bytes from stream offset `12 + target` from `reader` (no further than the entry's
    /// end), writes their plaintext into `sink` and [`Self::finish`]es. On an error after output was written the
    /// sink's bytes must be discarded.
    pub fn run<R: Read, W: Write>(mut self, reader: R, sink: &mut W) -> Result<ZipCryptoRestart, ZipCryptoError> {
        let mut reader = reader.take(self.remaining());
        let mut buf = vec![0u8; self.remaining().min(64 << 10) as usize];
        while self.remaining() > 0 {
            let want = buf.len().min(usize::try_from(self.remaining()).unwrap_or(usize::MAX));
            let n = match reader.read(&mut buf[..want]) {
                Ok(0) => return Err(ZipCryptoError::Truncated { output: self.output }),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            self.decrypt(&mut buf[..n])?;
            sink.write_all(&buf[..n])?;
        }
        self.finish()
    }
}

/// The [`ZipCryptoEntry`] of a stored ZipCrypto member of a map.
pub fn zipcrypto_entry(map: &MemberMap, member: usize) -> Result<ZipCryptoEntry, OpenAtError> {
    let m = map.members.get(member).ok_or(OpenAtError::NoMember(member))?;
    entry_of(m)
}

fn entry_of(m: &MapMember) -> Result<ZipCryptoEntry, OpenAtError> {
    let Some(CipherParams::ZipCrypto { check }) = m.cipher else {
        return Err(OpenAtError::Incomplete("ZipCrypto cipher parameters"));
    };
    if !matches!(m.mapping, OutputMapping::Sequential { skip: ZIPCRYPTO_HEADER }) {
        return Err(OpenAtError::StartOnly(Layer::Other));
    }
    let size = m.unpacked_size.ok_or(OpenAtError::SizeUnknown)?;
    let crc32 = m.checks.and_then(|c| c.crc32).ok_or(OpenAtError::Incomplete("the member's CRC32"))?;
    Ok(ZipCryptoEntry { size, crc32, check })
}

/// The spans of a [`Start::ZipCrypto`] plan at `target`: the 12-byte header (packed stream `0..12`), then
/// `12 + target` to the entry's end. Also returns where the bulk starts, the plan's `fetch_from`.
pub(super) fn plan_spans(m: &MapMember, target: u64, size: u64) -> Result<(Vec<PackedSpan>, u64), OpenAtError> {
    let short = OpenAtError::Incomplete("packed bytes for the encryption header and the member's size");
    let from = ZIPCRYPTO_HEADER.checked_add(target).ok_or(short.clone())?;
    let end = ZIPCRYPTO_HEADER.checked_add(size).ok_or(short.clone())?;
    if m.packed_size < end {
        return Err(short);
    }
    let mut spans = clip(m, 0..ZIPCRYPTO_HEADER);
    spans.extend(clip(m, from..end));
    Ok((spans, from))
}

/// The pieces of `m` over packed stream range `stream`, in stream order.
fn clip(m: &MapMember, stream: Range<u64>) -> Vec<PackedSpan> {
    let mut spans = Vec::new();
    for piece in &m.pieces {
        let len = piece.packed.end.saturating_sub(piece.packed.start);
        let piece_end = piece.stream_offset.saturating_add(len);
        let a = stream.start.max(piece.stream_offset);
        let b = stream.end.min(piece_end);
        if a < b {
            let at = piece.packed.start + (a - piece.stream_offset);
            spans.push(PackedSpan { volume: piece.volume, packed: at..at + (b - a), stream: a..b });
        }
    }
    spans
}

/// Positions a decryptor for a [`Start::ZipCrypto`] plan: `header` is the member's 12-byte encryption header (the
/// plan's first spans, packed stream `0..12`), `known` its plaintext before the target (the plan's `donor`,
/// exactly) and `prefix_crc` the CRC32 of `known` if the caller has it. See [`ZipCryptoResume::new`].
pub fn resume_zipcrypto(
    map: &MemberMap,
    plan: &OpenAt,
    password: &str,
    header: &[u8],
    known: &[u8],
    prefix_crc: Option<u32>,
) -> Result<ZipCryptoResume, OpenAtError> {
    let Start::ZipCrypto { .. } = plan.start else { return Err(OpenAtError::WrongPlan) };
    let entry = zipcrypto_entry(map, plan.member)?;
    ZipCryptoResume::new(&entry, password, header, plan.target, known, prefix_crc).map_err(OpenAtError::ZipCrypto)
}

/// Finishes a [`Start::ZipCrypto`] plan: [`resume_zipcrypto`], then reads the member's packed bytes from the plan's
/// `fetch_from` (`12 + target`) to its end from `reader`, writes their plaintext into `sink` and proves the whole
/// output by the member's CRC32 ([`ZipCryptoResume::run`]). After output was written, an error means the sink's
/// bytes must be discarded.
#[allow(clippy::too_many_arguments)]
pub fn complete_zipcrypto<R: Read, W: Write>(
    map: &MemberMap,
    plan: &OpenAt,
    password: &str,
    header: &[u8],
    known: &[u8],
    prefix_crc: Option<u32>,
    reader: R,
    sink: &mut W,
) -> Result<ZipCryptoRestart, OpenAtError> {
    resume_zipcrypto(map, plan, password, header, known, prefix_crc)?.run(reader, sink).map_err(OpenAtError::ZipCrypto)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt(password: &str, check: u8, plain: &[u8]) -> Vec<u8> {
        let mut data = vec![0x5a; 12];
        data[11] = check;
        data.extend_from_slice(plain);
        ZipCrypto::new(password).encrypt(&mut data);
        data
    }

    #[test]
    fn restarts_match_a_full_decrypt_and_refuse_bad_input() {
        let plain: Vec<u8> = (0..300u32).map(|i| (i * 7 + i / 13) as u8).collect();
        let entry = ZipCryptoEntry { size: 300, crc32: crate::crc32::hash(&plain), check: 0x42 };
        let data = encrypt("pw", 0x42, &plain);
        for target in [0usize, 1, 11, 12, 13, 150, 299, 300] {
            let r = ZipCryptoResume::new(&entry, "pw", &data[..12], target as u64, &plain[..target], None).unwrap();
            let mut out = Vec::new();
            let done = r.run(&data[12 + target..], &mut out).unwrap();
            assert_eq!(out, plain[target..]);
            assert_eq!(done.decrypted, 300 - target as u64);
        }
        let new = |header: &[u8], target, known: &[u8]| ZipCryptoResume::new(&entry, "pw", header, target, known, None);
        assert!(matches!(new(&data[..11], 0, &[]), Err(ZipCryptoError::Header { len: 11 })));
        assert!(matches!(new(&data[..13], 0, &[]), Err(ZipCryptoError::Header { len: 13 })));
        assert!(matches!(new(&data[..12], 301, &plain), Err(ZipCryptoError::Target { .. })));
        assert!(matches!(new(&data[..12], u64::MAX, &plain), Err(ZipCryptoError::Target { .. })));
        assert!(matches!(new(&data[..12], 10, &plain[..11]), Err(ZipCryptoError::Known { held: 11, target: 10 })));
        assert!(matches!(new(&data[..12], 10, &plain[..9]), Err(ZipCryptoError::Known { held: 9, target: 10 })));
        // too much ciphertext, and too little
        let mut r = new(&data[..12], 290, &plain[..290]).unwrap();
        let mut rest = data[12 + 290..].to_vec();
        rest.push(0);
        assert!(matches!(r.decrypt(&mut rest), Err(ZipCryptoError::TooLong { output: 290, given: 11 })));
        assert_eq!(rest[..10], data[12 + 290..]);
        let r = new(&data[..12], 290, &plain[..290]).unwrap();
        assert!(matches!(
            r.run(&data[12 + 290..12 + 299], &mut Vec::new()),
            Err(ZipCryptoError::Truncated { output: 299 })
        ));
        // a prefix CRC that is not the known plaintext's is refused
        let r = ZipCryptoResume::new(&entry, "pw", &data[..12], 5, &plain[..5], Some(0));
        assert!(matches!(r, Err(ZipCryptoError::PrefixCrc { given: 0, .. })));
    }

    #[test]
    fn the_check_byte_follows_the_descriptor_flag() {
        assert_eq!(zipcrypto_check(0x0001, 0xba57_5424, 0x9f28), 0xba);
        assert_eq!(zipcrypto_check(0x0009, 0xba57_5424, 0x9f28), 0x9f);
    }
}
