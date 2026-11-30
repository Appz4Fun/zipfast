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

//! The 7z signature (start) header and the next (end) header it points at, read and checked on their own: no member
//! map is built and, except in [`verify_next_header`], nothing is decoded.
//!
//! A 7z archive starts with a 32-byte signature header: the 6-byte signature, the format version (major, minor),
//! `StartHeaderCRC` (CRC-32 of the 20 bytes that follow it), then `NextHeaderOffset` (u64), `NextHeaderSize` (u64)
//! and `NextHeaderCRC` (u32), all little-endian. The next header starts `NextHeaderOffset` bytes after the
//! signature header. [`StartHeader::parse`] reads and checks the signature header, [`StartHeader::next_header`]
//! locates the next header in the archive (and [`volume_spans`] in a byte split's volumes), and
//! [`StartHeader::check_next_header`] checks its bytes and tells a plain header from an encoded one.
//!
//! Two copies of one archive whose signature headers state the same next header ([`StartHeader::same_next_header`])
//! can lend each other that header: [`borrow_next_header`] checks the borrowed bytes against the copy that lost
//! them. An encoded header also needs its packed stream, which lies before it ([`EncodedHeader::packed`]).
//! [`verify_next_header`] decodes and parses the borrowed bytes in full, the step to run before writing them.
//!
//! The full header of a whole archive is parsed by [`crate::map::MemberMap::from_memory_with`]. See
//! `docs/7z-headers.md`.

use std::fmt;
use std::ops::Range;

use crate::map::sevenzip::{NextHeaderShape, ShapeError};

/// The six bytes that start every 7z archive.
pub const SIGNATURE: [u8; 6] = crate::map::sevenzip::MAGIC;
/// Bytes in the signature header. The next header offset counts from its end.
pub const START_HEADER_LEN: usize = 32;

/// A checked 7z signature header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StartHeader {
    /// Format version, major. Only 0 is accepted.
    pub major: u8,
    /// Format version, minor (7-Zip writes 2, 3 or 4; any value is accepted).
    pub minor: u8,
    /// `StartHeaderCRC`, which [`StartHeader::parse`] checked.
    pub start_header_crc: u32,
    /// `NextHeaderOffset`: bytes from the end of the signature header to the next header.
    pub next_header_offset: u64,
    /// `NextHeaderSize`. Unvalidated beyond the overflow check in [`StartHeader::next_header`]: it may be as large
    /// as `u64::MAX`, so bound it before allocating ([`StartHeader::next_header_within`]).
    pub next_header_size: u64,
    /// `NextHeaderCRC`: CRC-32 of the next header's bytes.
    pub next_header_crc: u32,
}

/// What a next header is, read from its first bytes without decoding it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NextHeaderKind {
    /// `NextHeaderSize` is 0: an archive with no header (7-Zip writes this for an empty archive).
    Empty,
    /// `kHeader` (0x01): the header itself.
    Plain,
    /// `kEncodedHeader` (0x17): the header is packed, and possibly encrypted, into a stream before it.
    Encoded(EncodedHeader),
}

/// Where an encoded header's packed stream is, from its streams info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedHeader {
    /// The packed stream's bytes in the archive (offsets from the archive's first byte). It ends at or before the
    /// next header's start.
    pub packed: Range<u64>,
    /// The packed stream's CRC-32, when the header states one. 7-Zip does not: it states [`Self::unpacked_crc`].
    pub packed_crc: Option<u32>,
    /// The decoded header's length, as the folder states it (unvalidated: bound it before allocating).
    pub unpacked_size: u64,
    /// The decoded header's CRC-32, when the folder states one (7-Zip always does). A borrowed packed stream with
    /// no [`Self::packed_crc`] is proved only by decoding it to this; the full parse does that.
    pub unpacked_crc: Option<u32>,
    /// The folder has a 7zAES coder: decoding the header needs the password.
    pub encrypted: bool,
}

impl EncodedHeader {
    /// Checks a packed stream's bytes (for example borrowed from another copy) against its length and, when stated,
    /// its CRC-32 ([`Self::packed_crc`]; without one only the length is checked).
    pub fn check_packed(&self, bytes: &[u8]) -> Result<(), HeaderError> {
        // The fields are public, so a caller can build a reversed range: refuse it rather than underflow.
        let expected = self.packed.end.checked_sub(self.packed.start).ok_or(HeaderError::PackedOutOfRange)?;
        if bytes.len() as u64 != expected {
            return Err(HeaderError::PackedLength { expected, actual: bytes.len() as u64 });
        }
        if let Some(stored) = self.packed_crc {
            let actual = crate::crc32::hash(bytes);
            if actual != stored {
                return Err(HeaderError::PackedCrc { stored, actual });
            }
        }
        Ok(())
    }
}

/// One volume's share of an archive byte range ([`volume_spans`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSpan {
    /// The volume's index in the list of lengths given (0 for `.7z.001`).
    pub volume: usize,
    /// The bytes in that volume (offsets from the volume's first byte).
    pub range: Range<u64>,
}

/// Why a 7z header could not be read or checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderError {
    /// Fewer bytes than needed were given.
    Truncated { needed: u64, available: u64 },
    /// The bytes do not start with [`SIGNATURE`].
    NotSevenZip,
    /// A format major version other than 0.
    UnsupportedVersion { major: u8, minor: u8 },
    /// `StartHeaderCRC` does not match the 20 bytes after it.
    StartHeaderCrc { stored: u32, actual: u32 },
    /// The next header's offset or end does not fit in a u64.
    NextHeaderOverflow,
    /// The next header ends past the archive's (or the volumes') end.
    NextHeaderPastEnd { end: u64, archive_len: u64 },
    /// `NextHeaderSize` is over the caller's cap.
    NextHeaderTooLarge { size: u64, max: u64 },
    /// The next header's bytes are not `NextHeaderSize` long.
    NextHeaderLength { expected: u64, actual: u64 },
    /// `NextHeaderCRC` does not match the next header's bytes.
    NextHeaderCrc { stored: u32, actual: u32 },
    /// The next header starts with an id that is neither `kHeader` nor `kEncodedHeader`.
    UnknownNextHeader { id: u64 },
    /// An encoded header's streams info is malformed (or overspends the parse limits).
    MalformedEncodedHeader(&'static str),
    /// An encoded header's streams info is well formed but not a layout 7z headers use.
    UnsupportedEncodedHeader(&'static str),
    /// An encoded header's packed stream is not wholly between the signature header and the next header.
    PackedOutOfRange,
    /// A packed stream's bytes are not as long as its streams info states.
    PackedLength { expected: u64, actual: u64 },
    /// A packed stream's CRC-32 does not match.
    PackedCrc { stored: u32, actual: u32 },
    /// The two signature headers do not state the same next header (offset, size and CRC), so one copy's next
    /// header cannot stand in for the other's.
    StartHeadersDiffer,
    /// [`verify_next_header`]: an encoded header was given without its packed stream.
    PackedMissing,
    /// [`verify_next_header`]: an encoded header's folder states no CRC for the decoded header, so nothing can prove
    /// its packed stream.
    MissingDecodedCrc,
    /// [`verify_next_header`]: the decoded header's stated size is over the cap (`ProgressiveLimits::header_bytes`).
    DecodedHeaderTooLarge { size: u64, max: u64 },
    /// [`verify_next_header`]: an encrypted (7zAES) header and no password.
    EncryptedHeader,
    /// [`verify_next_header`]: the packed stream does not decode. With an encrypted header, the password may be wrong.
    HeaderUndecodable,
    /// [`verify_next_header`]: the decoded header does not match `unpacked_crc`. With an encrypted header, the
    /// password may be wrong.
    DecodedHeaderCrc { stored: u32, actual: u32 },
    /// [`verify_next_header`]: the header passed its CRC checks but its catalogue does not parse.
    Catalogue(CatalogueError),
}

/// Why a checked 7z header's catalogue (its streams and files) did not parse ([`HeaderError::Catalogue`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogueError {
    /// The catalogue is corrupt or inconsistent.
    Malformed(String),
    /// The catalogue uses a feature zipfast does not read (for example an encoded header nested in another).
    Unsupported(String),
    /// A budget in [`crate::progressive::ProgressiveLimits`] ran out.
    Limit { resource: crate::progressive::Resource, limit: u64, attempted: u64 },
    /// Any other failure (for example a canceled key derivation), as text.
    Other(String),
}

impl fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Limit { resource, limit, attempted } => {
                write!(f, "limit {resource:?} exceeded ({attempted} > {limit})")
            }
            Self::Other(what) => f.write_str(what),
        }
    }
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "7z header truncated: {needed} bytes needed, {available} available")
            }
            Self::NotSevenZip => f.write_str("not a 7z archive (no signature)"),
            Self::UnsupportedVersion { major, minor } => write!(f, "unsupported 7z format version {major}.{minor}"),
            Self::StartHeaderCrc { stored, actual } => {
                write!(f, "7z start header CRC mismatch: stored {stored:08x}, computed {actual:08x}")
            }
            Self::NextHeaderOverflow => f.write_str("7z next header offset or size overflows"),
            Self::NextHeaderPastEnd { end, archive_len } => {
                write!(f, "7z next header ends at {end}, past the archive's {archive_len} bytes")
            }
            Self::NextHeaderTooLarge { size, max } => write!(f, "7z next header of {size} bytes is over the {max} cap"),
            Self::NextHeaderLength { expected, actual } => {
                write!(f, "7z next header is {expected} bytes, {actual} given")
            }
            Self::NextHeaderCrc { stored, actual } => {
                write!(f, "7z next header CRC mismatch: stored {stored:08x}, computed {actual:08x}")
            }
            Self::UnknownNextHeader { id } => write!(f, "7z next header has unknown id {id:#x}"),
            Self::MalformedEncodedHeader(what) => write!(f, "malformed 7z encoded header: {what}"),
            Self::UnsupportedEncodedHeader(what) => write!(f, "unsupported 7z encoded header: {what}"),
            Self::PackedOutOfRange => f.write_str("7z encoded header's packed stream is out of range"),
            Self::PackedLength { expected, actual } => {
                write!(f, "7z packed header stream is {expected} bytes, {actual} given")
            }
            Self::PackedCrc { stored, actual } => {
                write!(f, "7z packed header stream CRC mismatch: stored {stored:08x}, computed {actual:08x}")
            }
            Self::StartHeadersDiffer => f.write_str("7z start headers state different next headers"),
            Self::PackedMissing => f.write_str("7z encoded header given without its packed stream"),
            Self::MissingDecodedCrc => f.write_str("7z encoded header states no CRC for the decoded header"),
            Self::DecodedHeaderTooLarge { size, max } => {
                write!(f, "7z decoded header of {size} bytes is over the {max} cap")
            }
            Self::EncryptedHeader => f.write_str("7z header is encrypted and no password was given"),
            Self::HeaderUndecodable => f.write_str("7z encoded header does not decode"),
            Self::DecodedHeaderCrc { stored, actual } => {
                write!(f, "7z decoded header CRC mismatch: stored {stored:08x}, computed {actual:08x}")
            }
            Self::Catalogue(e) => write!(f, "7z header catalogue: {e}"),
        }
    }
}

impl std::error::Error for HeaderError {}

fn le_u32(bytes: &[u8]) -> u32 {
    let mut b = [0; 4];
    b.copy_from_slice(&bytes[..4]);
    u32::from_le_bytes(b)
}

fn le_u64(bytes: &[u8]) -> u64 {
    let mut b = [0; 8];
    b.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(b)
}

impl StartHeader {
    /// Reads the signature header from an archive's first bytes (at least [`START_HEADER_LEN`]; more are ignored)
    /// and checks, in this order, the signature, the major version and `StartHeaderCRC`.
    pub fn parse(head: &[u8]) -> Result<Self, HeaderError> {
        if head.len() < SIGNATURE.len() || head[..SIGNATURE.len()] != SIGNATURE {
            // A short prefix of the signature is still a truncated 7z start, not some other format.
            if head.len() < SIGNATURE.len() && SIGNATURE.starts_with(head) {
                return Err(HeaderError::Truncated { needed: START_HEADER_LEN as u64, available: head.len() as u64 });
            }
            return Err(HeaderError::NotSevenZip);
        }
        if head.len() < START_HEADER_LEN {
            return Err(HeaderError::Truncated { needed: START_HEADER_LEN as u64, available: head.len() as u64 });
        }
        let (major, minor) = (head[6], head[7]);
        if major != 0 {
            return Err(HeaderError::UnsupportedVersion { major, minor });
        }
        let stored = le_u32(&head[8..12]);
        let actual = crate::crc32::hash(&head[12..32]);
        if stored != actual {
            return Err(HeaderError::StartHeaderCrc { stored, actual });
        }
        Ok(Self {
            major,
            minor,
            start_header_crc: stored,
            next_header_offset: le_u64(&head[12..20]),
            next_header_size: le_u64(&head[20..28]),
            next_header_crc: le_u32(&head[28..32]),
        })
    }

    /// Checks StartHeaderCRC against the other fields again (the 20 bytes it covers, rebuilt from them), for a header
    /// that may not have come from [`Self::parse`].
    pub fn check_seal(&self) -> Result<(), HeaderError> {
        let mut covered = [0u8; 20];
        covered[..8].copy_from_slice(&self.next_header_offset.to_le_bytes());
        covered[8..16].copy_from_slice(&self.next_header_size.to_le_bytes());
        covered[16..].copy_from_slice(&self.next_header_crc.to_le_bytes());
        let actual = crate::crc32::hash(&covered);
        if actual != self.start_header_crc {
            return Err(HeaderError::StartHeaderCrc { stored: self.start_header_crc, actual });
        }
        Ok(())
    }

    /// The archive has no next header (`NextHeaderSize` is 0).
    pub fn is_empty(&self) -> bool {
        self.next_header_size == 0
    }

    /// The next header's bytes in the archive: `32 + NextHeaderOffset` for `NextHeaderSize` bytes. Only overflow is
    /// checked; see [`Self::next_header_within`] before reading or allocating.
    pub fn next_header(&self) -> Result<Range<u64>, HeaderError> {
        let start =
            (START_HEADER_LEN as u64).checked_add(self.next_header_offset).ok_or(HeaderError::NextHeaderOverflow)?;
        let end = start.checked_add(self.next_header_size).ok_or(HeaderError::NextHeaderOverflow)?;
        Ok(start..end)
    }

    /// [`Self::next_header`], checked to end within an archive of `archive_len` bytes and to be at most
    /// `max_size` bytes long, so that the range is safe to read into memory.
    pub fn next_header_within(&self, archive_len: u64, max_size: u64) -> Result<Range<u64>, HeaderError> {
        let range = self.next_header()?;
        if self.next_header_size > max_size {
            return Err(HeaderError::NextHeaderTooLarge { size: self.next_header_size, max: max_size });
        }
        if range.end > archive_len {
            return Err(HeaderError::NextHeaderPastEnd { end: range.end, archive_len });
        }
        Ok(range)
    }

    /// Both signature headers state the same next header: offset, size and CRC. The version and `StartHeaderCRC`
    /// follow from these, so only they are compared.
    pub fn same_next_header(&self, other: &StartHeader) -> bool {
        self.next_header_offset == other.next_header_offset
            && self.next_header_size == other.next_header_size
            && self.next_header_crc == other.next_header_crc
    }

    /// Checks a next header's bytes against `NextHeaderSize` and `NextHeaderCRC`, then reads its id and, for an
    /// encoded header, its streams info (the packed stream's position, length and CRC) under the default
    /// [`crate::progressive::ProgressiveLimits`]. Nothing is decoded. An encoded header's packed stream must lie
    /// between the signature header and the next header.
    pub fn check_next_header(&self, bytes: &[u8]) -> Result<NextHeaderKind, HeaderError> {
        self.check_next_header_with(bytes, crate::progressive::ProgressiveLimits::default())
    }

    /// [`Self::check_next_header`] with explicit parse limits.
    pub fn check_next_header_with(
        &self,
        bytes: &[u8],
        limits: crate::progressive::ProgressiveLimits,
    ) -> Result<NextHeaderKind, HeaderError> {
        let range = self.next_header()?;
        if bytes.len() as u64 != self.next_header_size {
            return Err(HeaderError::NextHeaderLength { expected: self.next_header_size, actual: bytes.len() as u64 });
        }
        let actual = crate::crc32::hash(bytes);
        if actual != self.next_header_crc {
            return Err(HeaderError::NextHeaderCrc { stored: self.next_header_crc, actual });
        }
        if bytes.is_empty() {
            return Ok(NextHeaderKind::Empty);
        }
        match crate::map::sevenzip::next_header_shape(bytes, limits) {
            Ok(NextHeaderShape::Plain) => Ok(NextHeaderKind::Plain),
            Ok(NextHeaderShape::Encoded { pack_pos, pack_size, pack_crc, unpacked_size, unpacked_crc, encrypted }) => {
                let start = (START_HEADER_LEN as u64).checked_add(pack_pos).ok_or(HeaderError::PackedOutOfRange)?;
                let end = start.checked_add(pack_size).ok_or(HeaderError::PackedOutOfRange)?;
                if end > range.start {
                    return Err(HeaderError::PackedOutOfRange);
                }
                Ok(NextHeaderKind::Encoded(EncodedHeader {
                    packed: start..end,
                    packed_crc: pack_crc,
                    unpacked_size,
                    unpacked_crc,
                    encrypted,
                }))
            }
            Err(ShapeError::UnknownId(id)) => Err(HeaderError::UnknownNextHeader { id }),
            Err(ShapeError::Malformed(what)) => Err(HeaderError::MalformedEncodedHeader(what)),
            Err(ShapeError::Unsupported(what)) => Err(HeaderError::UnsupportedEncodedHeader(what)),
        }
    }
}

/// Checks that `donor_bytes`, the next header read from another copy of the archive (whose signature header is
/// `donor`), can stand in for the next header `target` lost: both signature headers state the same next header,
/// and the bytes pass `target`'s length and CRC check. Returns what the header is; an encoded header's packed
/// stream must be present (or borrowed and checked with [`EncodedHeader::check_packed`]) too.
///
/// This checks CRCs, not the catalogue, and an encoded header's packed stream has no CRC of its own: run
/// [`verify_next_header`] over the bytes (and the packed stream) before writing them into the target.
pub fn borrow_next_header(
    target: &StartHeader,
    donor: &StartHeader,
    donor_bytes: &[u8],
) -> Result<NextHeaderKind, HeaderError> {
    // StartHeader's fields are public, so either header may not have come from `parse`: check both seals again.
    target.check_seal()?;
    donor.check_seal()?;
    if !target.same_next_header(donor) {
        return Err(HeaderError::StartHeadersDiffer);
    }
    target.check_next_header(donor_bytes)
}

/// Cuts an archive byte range into the volumes of a plain byte split (`.7z.001`, `.7z.002`, ...) with the given
/// lengths, in order. Empty volumes give no span; an empty range gives no spans. The range must end within the
/// volumes' total length.
pub fn volume_spans(range: Range<u64>, volume_lens: &[u64]) -> Result<Vec<VolumeSpan>, HeaderError> {
    let mut total = 0u64;
    for &len in volume_lens {
        total = total.checked_add(len).ok_or(HeaderError::NextHeaderOverflow)?;
    }
    if range.end > total || range.start > range.end {
        return Err(HeaderError::NextHeaderPastEnd { end: range.end, archive_len: total });
    }
    let mut spans = Vec::new();
    let mut base = 0u64;
    for (volume, &len) in volume_lens.iter().enumerate() {
        if base >= range.end {
            break;
        }
        // `base + len` cannot overflow: it is at most `total`.
        let end = base + len;
        let lo = range.start.max(base);
        let hi = range.end.min(end);
        if lo < hi {
            spans.push(VolumeSpan { volume, range: lo - base..hi - base });
        }
        base = end;
    }
    Ok(spans)
}

/// A next header [`verify_next_header`] parsed in full.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedNextHeader {
    /// What the header is ([`StartHeader::check_next_header`]).
    pub kind: NextHeaderKind,
    /// Members the catalogue lists (anti items left out), as [`crate::map::MemberMap::members`] would.
    pub members: usize,
    /// Folders the catalogue lists.
    pub folders: usize,
}

/// Fully checks a next header before it is written into an archive (for example one borrowed with
/// [`borrow_next_header`]): `start` is the archive's signature header, `next_bytes` the candidate next header and,
/// for an encoded header, `packed` its packed stream's bytes (the archive range [`EncodedHeader::packed`]; they
/// may be borrowed too). An encrypted header is refused ([`HeaderError::EncryptedHeader`]); see
/// [`verify_next_header_with_password`].
///
/// In order: `start`'s StartHeaderCRC ([`StartHeader::check_seal`]), the length and NextHeaderCRC and shape
/// ([`StartHeader::check_next_header_with`]); for an encoded header the packed stream's presence, length and stated
/// CRC, a stated decoded-header CRC (mandatory: it is the only proof of the packed stream), the decoded size against
/// `limits.header_bytes` (before anything is decoded), then the decode through the member map's own decoder and
/// the CRC of its output; last, the parse of the plain header into its folders and members, as
/// [`crate::map::MemberMap::from_memory_with`] does it. `packed` is ignored for a plain or empty header.
///
/// Unlike the member map, an encoded header nested inside another encoded header is refused
/// ([`HeaderError::Catalogue`] `Unsupported`): 7-Zip does not write them. A next header longer than
/// `limits.header_bytes` is refused ([`HeaderError::NextHeaderTooLarge`]) as the member map would.
pub fn verify_next_header(
    start: &StartHeader,
    next_bytes: &[u8],
    packed: Option<&[u8]>,
    limits: crate::progressive::ProgressiveLimits,
) -> Result<VerifiedNextHeader, HeaderError> {
    verify(start, next_bytes, packed, limits, None)
}

/// [`verify_next_header`] with the password that decrypts an encrypted (7zAES) header. A wrong password gives
/// [`HeaderError::HeaderUndecodable`] or [`HeaderError::DecodedHeaderCrc`].
pub fn verify_next_header_with_password(
    start: &StartHeader,
    next_bytes: &[u8],
    packed: Option<&[u8]>,
    limits: crate::progressive::ProgressiveLimits,
    password: &str,
) -> Result<VerifiedNextHeader, HeaderError> {
    verify(start, next_bytes, packed, limits, Some(password))
}

fn verify(
    start: &StartHeader,
    next_bytes: &[u8],
    packed: Option<&[u8]>,
    limits: crate::progressive::ProgressiveLimits,
    password: Option<&str>,
) -> Result<VerifiedNextHeader, HeaderError> {
    start.check_seal()?;
    // The member map charges the next header's own length to `header_bytes` before reading it, so a header over the
    // cap would pass here and then fail the walk once written: refuse it the same way first.
    let max = limits.header_bytes;
    if start.next_header_size > max {
        return Err(HeaderError::NextHeaderTooLarge { size: start.next_header_size, max });
    }
    let kind = start.check_next_header_with(next_bytes, limits.clone())?;
    let packed = match &kind {
        NextHeaderKind::Empty => return Ok(VerifiedNextHeader { kind, members: 0, folders: 0 }),
        NextHeaderKind::Plain => None,
        NextHeaderKind::Encoded(encoded) => {
            let packed = packed.ok_or(HeaderError::PackedMissing)?;
            encoded.check_packed(packed)?;
            if encoded.unpacked_crc.is_none() {
                return Err(HeaderError::MissingDecodedCrc);
            }
            if encoded.unpacked_size > limits.header_bytes {
                return Err(HeaderError::DecodedHeaderTooLarge {
                    size: encoded.unpacked_size,
                    max: limits.header_bytes,
                });
            }
            Some(packed)
        }
    };
    // `check_next_header_with` located the header without overflow.
    let header_at = start.next_header()?.start;
    let mut options = crate::map::MapOptions::new("7z next header").password(password);
    options.limits = limits;
    use crate::map::sevenzip::ParseNextError;
    match crate::map::sevenzip::parse_next_header(header_at, next_bytes, packed, &options) {
        Ok(parsed) => Ok(VerifiedNextHeader { kind, members: parsed.members, folders: parsed.folders }),
        Err(ParseNextError::Undecodable) => Err(HeaderError::HeaderUndecodable),
        Err(ParseNextError::DecodedCrc { stored, actual }) => Err(HeaderError::DecodedHeaderCrc { stored, actual }),
        Err(ParseNextError::Nested) => Err(HeaderError::Catalogue(CatalogueError::Unsupported(
            "7z encoded header nested in an encoded header".into(),
        ))),
        Err(ParseNextError::Map(e)) => Err(catalogue(e)),
    }
}

fn catalogue(e: crate::map::MapError) -> HeaderError {
    use crate::map::MapError;
    HeaderError::Catalogue(match e {
        // An encrypted header and no (or an empty) password: found before any key is derived.
        MapError::PasswordRequired => return HeaderError::EncryptedHeader,
        // The decoded header passed its CRC, so an id that is no header is a malformed catalogue, not a password.
        MapError::WrongPassword => CatalogueError::Malformed("7z decoded header id".into()),
        MapError::Malformed { failure, .. } => CatalogueError::Malformed(what(&failure)),
        MapError::Unsupported { failure, .. } => CatalogueError::Unsupported(what(&failure)),
        MapError::Limit { resource, limit, attempted } => CatalogueError::Limit { resource, limit, attempted },
        other => CatalogueError::Other(other.to_string()),
    })
}

/// A walk failure's reason: the parser's own words for a malformed or unsupported header, else the failure kind.
fn what(failure: &crate::progressive::ProgressiveFailure) -> String {
    match &failure.kind {
        crate::progressive::FailureKind::Malformed(what) => (*what).to_owned(),
        kind => format!("{kind:?}"),
    }
}
