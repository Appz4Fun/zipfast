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

//! The live ZIP map: a walk of a ZIP's local headers as its bytes arrive, front to back, before the central
//! directory exists. Single ZIPs and Info-ZIP split sets (`.z01`, ..., `.zip`) are read as one logical stream, the
//! volumes back to back. Written from the PKWARE APPNOTE (local header, data descriptor, ZIP64 extra field, central
//! directory and end records, spanning signature).
//!
//! The walk pulls bytes from the same [`PackedSource`] a [`super::FeedDecoder`] reads, never waits, and is run again
//! when more bytes have come. A member is listed once its local header and name are read. A member whose sizes are
//! deferred to a data descriptor (flag bit 3) is delimited by decoding its Deflate stream to its end and checking the
//! descriptor found there; the caller may supply the size instead. The central directory, once reached, is checked
//! against the walk. See `docs/zip-live-map.md`.

use super::zip::{ZipPiece, build_zip_member};
use super::{HeaderDamage, MapEnd, MapFormat, MemberMap, PackedRead, PackedSource};
use crate::inflate64::{Inflater, Variant};
use crate::progressive::{FailureKind, ProgressiveFailure, ProgressiveLimits, Resource, SessionControl, Usage};
use std::collections::HashMap;
use std::io;
use zip_container::{CENTRAL_HEADER_LEN, CentralHeader, LOCAL_HEADER_LEN, LocalHeader};

const SIG_LOCAL: [u8; 4] = *b"PK\x03\x04";
const SIG_CENTRAL: [u8; 4] = *b"PK\x01\x02";
const SIG_END: [u8; 4] = *b"PK\x05\x06";
const SIG_ZIP64_END: [u8; 4] = *b"PK\x06\x06";
const SIG_ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";
const SIG_EXTRA_DATA: [u8; 4] = *b"PK\x06\x08";
/// The central directory's digital signature record.
const SIG_SIGNATURE: [u8; 4] = *b"PK\x05\x05";
/// The data descriptor signature, which is also the spanning signature at the start of a split set's first volume.
const SIG_DESCRIPTOR: [u8; 4] = *b"PK\x07\x08";
/// The "temporary spanning" marker some writers leave at the start of a split archive that ended up in one piece.
const SIG_ONE_SPAN: [u8; 4] = *b"PK00";

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DESCRIPTOR: u16 = 0x0008;
const FLAG_UTF8: u16 = 0x0800;
/// Central directory encryption: the local header's fields are masked.
const FLAG_MASKED: u16 = 0x2000;
const METHOD_AES: u16 = 99;
/// Flag bits the directory must agree on with the local header: encryption and strong encryption.
const FLAGS_COMPARED: u16 = 0x0001 | 0x0040;
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_AES: u16 = 0x9901;

const ZIP64_END_LEN: usize = 56;
const ZIP64_LOCATOR_LEN: usize = 20;
const END_LEN: usize = 22;
/// Output decoded per inflater step while a streamed member is scanned.
const OUT_CHUNK: usize = 64 << 10;

/// Options for a [`ZipLiveMap`].
#[derive(Clone)]
#[non_exhaustive]
pub struct ZipLiveOptions {
    /// The volume sizes the NZB lists, in volume order: hints, never trusted for placement. A wait at an offset at or
    /// past its volume's hint says so ([`ZipLiveWait::Bytes::past_hint`]): give the volume's exact length.
    pub volume_hints: Vec<u64>,
    /// Header byte, name, metadata and entry budgets, as for the other map builders. The volume count is bounded by
    /// `parts`.
    pub limits: ProgressiveLimits,
    /// Cancels a walk between reads.
    pub control: SessionControl,
    /// The largest read from the source, further bounded by `limits.read_chunk` (and 64 MiB). Default 256 KiB.
    pub read_chunk: usize,
    /// The most work one [`ZipLiveMap::advance`] does scanning streamed members: packed bytes read plus one per 32
    /// output bytes. Past it the advance returns [`ZipLiveWait::Budget`]. Default 64 MiB.
    pub run_budget: u64,
}

impl Default for ZipLiveOptions {
    fn default() -> Self {
        Self {
            volume_hints: Vec::new(),
            limits: ProgressiveLimits::default(),
            control: SessionControl::default(),
            read_chunk: 256 << 10,
            run_budget: 64 << 20,
        }
    }
}

impl ZipLiveOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// The volume sizes the NZB lists (approximate or exact; hints only).
    pub fn volume_hints(mut self, hints: Vec<u64>) -> Self {
        self.volume_hints = hints;
        self
    }
}

/// Where a member's sizes and CRC came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SizeSource {
    /// The local header (with its ZIP64 extra field), checked against the data descriptor when flag bit 3 is set.
    LocalHeader,
    /// The data descriptor, found where the decoded Deflate stream ends and checked against the decoded data.
    Descriptor,
    /// [`ZipLiveMap::supply_end`], checked against the data descriptor.
    Caller,
}

/// The shape of a data descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DescriptorForm {
    /// `PK\x07\x08`, CRC32 and 4-byte sizes: 16 bytes.
    Signed,
    /// CRC32 and 4-byte sizes, no signature: 12 bytes.
    Unsigned,
    /// `PK\x07\x08`, CRC32 and 8-byte (ZIP64) sizes: 24 bytes.
    Signed64,
    /// CRC32 and 8-byte (ZIP64) sizes: 20 bytes.
    Unsigned64,
}

impl DescriptorForm {
    /// The descriptor's length in bytes.
    pub fn bytes(self) -> u64 {
        match self {
            Self::Signed => 16,
            Self::Unsigned => 12,
            Self::Signed64 => 24,
            Self::Unsigned64 => 20,
        }
    }

    fn signed(self) -> bool {
        matches!(self, Self::Signed | Self::Signed64)
    }

    fn wide(self) -> bool {
        matches!(self, Self::Signed64 | Self::Unsigned64)
    }
}

/// Why the walk cannot find a member's end by itself ([`ZipLiveWait::Size`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Undelimited {
    /// A stored member with its sizes deferred to a data descriptor: stored data has no end of its own, so only the
    /// central directory (or the caller) can delimit it.
    StoredDeferred,
    /// An encrypted member with deferred sizes: its stream cannot be decoded without the password.
    Encrypted,
    /// A member with deferred sizes compressed by a method the walk does not decode to its end (only Deflate and
    /// Deflate64 are).
    Method { id: u16 },
}

/// The size of a member's data, from somewhere other than its headers ([`ZipLiveMap::supply_end`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SuppliedEnd {
    /// The member's packed size: the bytes from its data start to its data descriptor.
    pub packed_size: u64,
    /// The member's unpacked size, when known.
    pub size: Option<u64>,
    /// The CRC32 of the member's output, when known.
    pub crc32: Option<u32>,
}

impl SuppliedEnd {
    pub fn new(packed_size: u64) -> Self {
        Self { packed_size, size: None, crc32: None }
    }

    pub fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }

    pub fn crc32(mut self, crc32: u32) -> Self {
        self.crc32 = Some(crc32);
        self
    }
}

/// One member as the walk read it from its local header (and its data descriptor).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ZipLiveMember {
    /// The name exactly as stored in the local header.
    pub raw_name: Vec<u8>,
    /// The name decoded (UTF-8 when flag bit 11 is set or the bytes are UTF-8, else code page 437), when it decodes.
    pub name: Option<String>,
    /// The method as stored (99 for WinZip AES; the AES extra field names the real one).
    pub method: u16,
    /// The general purpose flags as stored.
    pub flags: u16,
    /// Flag bit 0, method 99 or a WinZip AES extra field.
    pub encrypted: bool,
    /// Flag bit 3: the sizes and CRC are in a data descriptor after the data.
    pub data_descriptor: bool,
    /// The local header carries a ZIP64 extra field (so a data descriptor has 8-byte sizes).
    pub zip64: bool,
    /// Logical offset of the local header in the set (the volumes back to back).
    pub header: u64,
    /// Logical offset of the first data byte.
    pub data_start: u64,
    /// The data start as (volume, offset in it), when the volumes' lengths place it.
    pub data_at: Option<(u32, u64)>,
    /// The packed size, once known.
    pub packed_size: Option<u64>,
    /// The unpacked size, once known.
    pub size: Option<u64>,
    /// The CRC32 of the output, once known.
    pub crc32: Option<u32>,
    /// Where the sizes and CRC came from, once known.
    pub sizes_from: Option<SizeSource>,
    /// The data descriptor's form, once it was read and checked.
    pub descriptor: Option<DescriptorForm>,
    local: LocalHeader,
    aes_info: Option<(u8, u16, u16)>,
    aes_prefix: Vec<u8>,
    /// Flag bit 3 with sizes filled in the local header anyway: (size, packed), checked by the descriptor.
    declared: Option<(u64, u64)>,
    /// Host and external attributes from the central directory, once reconciled.
    attributes: Option<(u8, u32)>,
}

/// Which part of the archive the walk is reading.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum WalkPart {
    /// The first bytes of volume 0 (the spanning signature, if any).
    #[default]
    Start,
    /// The local header of the member that will get index `member` (not listed yet).
    Header { member: usize },
    /// The WinZip AES salt and verifier at the start of member `member`'s data.
    Prefix { member: usize },
    /// Member `member`'s data, decoded to the end of its Deflate stream to find its size.
    Data { member: usize },
    /// Member `member`'s data descriptor.
    Descriptor { member: usize },
    /// The central directory and end records.
    Directory,
    /// The end record was read and the directory agrees with the walk.
    Done,
}

/// What the walk waits for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ZipLiveWait {
    /// Bytes from `offset` in volume `volume` have not arrived. `past_hint`: the offset is at or past the volume's
    /// hinted size, so the volume may have ended: give its exact length ([`ZipLiveMap::set_volume_len`]).
    Bytes { volume: u32, offset: u64, past_hint: bool },
    /// The bytes at `offset` in volume `volume` are lost (the source answered [`PackedRead::Hole`]). Nothing past
    /// them is read; the walk goes on once the source holds them.
    Hole { volume: u32, offset: u64 },
    /// A declared size or offset reaches volume `volume`, past the volumes [`ZipLiveOptions::volume_hints`] lists:
    /// either the hints are short or the archive lies. Give the exact volume lengths (or more hints) to go on.
    PastVolumes { volume: u32, offset: u64 },
    /// Member `member`'s end cannot be found from its bytes ([`Undelimited`]): the walk stops there until
    /// [`ZipLiveMap::supply_end`] gives its packed size.
    Size { member: usize, reason: Undelimited },
    /// [`ZipLiveOptions::run_budget`] is spent: advance again.
    Budget,
    /// The walk is done: the end record was read and the directory agrees.
    #[default]
    Done,
}

/// Where a live walk stands.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ZipLiveStatus {
    /// The logical offset the walk has read and checked up to: every local header, streamed member's data and
    /// descriptor before it is walked. Data of members with known sizes is skipped, never read.
    pub frontier: u64,
    /// The frontier as (volume, offset in it), when the given volume lengths (or the bytes read) prove it: None when
    /// it lies past the bytes known to be in a volume whose length is not given.
    pub frontier_at: Option<(u32, u64)>,
    /// What the walk is reading there, naming the member it waits on.
    pub part: WalkPart,
    pub wait: ZipLiveWait,
    /// How many members are listed.
    pub members: usize,
}

/// How the central directory disagrees with the walked local headers. `entry` counts directory records from 0;
/// `member` is the walked member's index. Offsets are logical (the volumes back to back).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ZipDirectoryMismatch {
    Name {
        entry: u64,
        member: usize,
    },
    /// The encryption flags (bits 0 and 6) differ.
    Flags {
        entry: u64,
        member: usize,
        walked: u16,
        directory: u16,
    },
    /// The WinZip AES extra fields disagree on the strength or the real method, or only one has one.
    Aes {
        entry: u64,
        member: usize,
    },
    Method {
        entry: u64,
        member: usize,
        walked: u16,
        directory: u16,
    },
    Crc32 {
        entry: u64,
        member: usize,
        walked: u32,
        directory: u32,
    },
    PackedSize {
        entry: u64,
        member: usize,
        walked: u64,
        directory: u64,
    },
    Size {
        entry: u64,
        member: usize,
        walked: u64,
        directory: u64,
    },
    /// The record's local header offset is no walked member's; member `member` (the one at the record's position
    /// in the walk) lies at `walked`.
    Offset {
        entry: u64,
        member: usize,
        walked: u64,
        directory: u64,
    },
    /// The end record's entry count is not the number of members walked.
    Count {
        walked: u64,
        directory: u64,
    },
    /// A directory record past the walked members, pointing at no walked local header.
    MissingLocal {
        entry: u64,
        directory: u64,
    },
    /// A walked member no directory record lists.
    MissingFromDirectory {
        member: usize,
    },
    /// Two directory records point at the same local header.
    Duplicate {
        entry: u64,
        member: usize,
    },
}

/// A typed failure of a live walk. Every variant but [`Self::Refused`] stops the walk: the map stays readable
/// ([`ZipLiveMap::map`] lists what was walked, its `end` [`MapEnd::Damaged`]), and later advances return
/// [`Self::Stopped`].
#[derive(Debug)]
#[non_exhaustive]
pub enum ZipLiveError {
    /// Flag bit 13: the local header's fields are masked because the central directory is encrypted. Such a set
    /// cannot be walked from its local headers.
    MaskedLocalHeader { member: usize, volume: u32, offset: u64 },
    /// A size field holds the ZIP64 sentinel 0xFFFFFFFF, the sizes are not deferred, and there is no ZIP64 extra
    /// field to give them.
    Zip64WithoutExtra { member: usize, volume: u32, offset: u64 },
    /// A record at `offset` in volume `volume` is not what the walk expects there, or its fields do not hold
    /// together. The text says what.
    Malformed { volume: u32, offset: u64, what: &'static str },
    /// A feature the walk does not read (an archive extra data record: central directory encryption).
    Unsupported { volume: u32, offset: u64, what: &'static str },
    /// A streamed member's Deflate data does not decode; `volume` and `offset` are where the decoder read up to.
    Stream { member: usize, volume: u32, offset: u64 },
    /// No data descriptor at the end of member `member`'s data (`offset` in volume `volume`) agrees with what is
    /// known of it: the decoded stream's length, size and CRC, the local header's sizes, or the caller's.
    Descriptor { member: usize, volume: u32, offset: u64 },
    /// The central directory disagrees with the walk.
    Directory(ZipDirectoryMismatch),
    /// A budget in [`ProgressiveLimits`] was exhausted.
    Limit { resource: Resource, limit: u64, attempted: u64 },
    /// The [`StreamedSink`] failed.
    Output(io::Error),
    /// The source answered no bytes for data it said it had.
    Source(&'static str),
    /// The walk was canceled through [`ZipLiveOptions::control`].
    Canceled,
    /// A call was refused and changed nothing (a contradicting volume length or supplied end). The walk goes on.
    Refused(&'static str),
    /// An earlier advance failed; the walk is stopped.
    Stopped,
}

impl std::fmt::Display for ZipLiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MaskedLocalHeader { member, volume, offset } => write!(
                f,
                "member {member}: local header at volume {volume} offset {offset} is masked (central directory \
                 encryption)"
            ),
            Self::Zip64WithoutExtra { member, volume, offset } => write!(
                f,
                "member {member}: local header at volume {volume} offset {offset} has ZIP64 sizes but no ZIP64 extra"
            ),
            Self::Malformed { volume, offset, what } => {
                write!(f, "malformed ZIP at volume {volume} offset {offset}: {what}")
            }
            Self::Unsupported { volume, offset, what } => {
                write!(f, "unsupported ZIP feature at volume {volume} offset {offset}: {what}")
            }
            Self::Stream { member, volume, offset } => {
                write!(f, "member {member}: Deflate data does not decode (volume {volume} offset {offset})")
            }
            Self::Descriptor { member, volume, offset } => {
                write!(f, "member {member}: no agreeing data descriptor at volume {volume} offset {offset}")
            }
            Self::Directory(mismatch) => write!(f, "central directory disagrees with the local headers: {mismatch:?}"),
            Self::Limit { resource, limit, attempted } => {
                write!(f, "live ZIP map limit {resource:?} exceeded ({attempted} > {limit})")
            }
            Self::Output(e) => write!(f, "streamed output failed: {e}"),
            Self::Source(what) => write!(f, "source contract: {what}"),
            Self::Canceled => f.write_str("canceled"),
            Self::Refused(what) => write!(f, "refused: {what}"),
            Self::Stopped => f.write_str("the walk stopped at an earlier failure"),
        }
    }
}

impl std::error::Error for ZipLiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(e) => Some(e),
            _ => None,
        }
    }
}

impl ZipLiveError {
    fn limit(failure: ProgressiveFailure) -> Self {
        match failure.kind {
            FailureKind::Limit { resource, limit, attempted } => Self::Limit { resource, limit, attempted },
            _ => Self::Source("budget accounting"),
        }
    }

    /// The damage a stopped walk's map reports.
    fn damage(&self) -> HeaderDamage {
        match self {
            Self::MaskedLocalHeader { .. } => HeaderDamage::Unsupported("masked local header (bit 13)"),
            Self::Zip64WithoutExtra { .. } => HeaderDamage::Malformed("ZIP64 sizes without a ZIP64 extra field"),
            Self::Malformed { what, .. } => HeaderDamage::Malformed(what),
            Self::Unsupported { what, .. } => HeaderDamage::Unsupported(what),
            Self::Stream { .. } => HeaderDamage::Malformed("streamed member's Deflate data"),
            Self::Descriptor { .. } => HeaderDamage::Malformed("data descriptor"),
            Self::Directory(_) => HeaderDamage::Malformed("central directory disagrees with the local headers"),
            _ => HeaderDamage::Malformed("walk stopped"),
        }
    }
}

/// Where a streamed member's output goes while the walk decodes it to find its end ([`ZipLiveMap::advance_with`]).
pub trait StreamedSink {
    /// Output bytes `offset..offset + bytes.len()` of member `member`, in order.
    fn write(&mut self, member: usize, offset: u64, bytes: &[u8]) -> io::Result<()>;
}

/// The scan of a streamed member's Deflate data to its end.
struct Scan {
    member: usize,
    inf: Box<Inflater>,
    /// the next logical byte to read
    at: u64,
    /// input read and not consumed yet: `pending[pend..]`
    pending: Vec<u8>,
    pend: usize,
    /// packed bytes the inflater consumed
    consumed: u64,
    /// output decoded
    out: u64,
    crc: crate::crc32::Hasher,
    /// the last step needed more input than it had
    starved: bool,
    outbuf: Vec<u8>,
}

/// What a data descriptor must agree with.
struct Expect {
    member: usize,
    /// the descriptor's logical offset
    at: u64,
    packed: u64,
    size: Option<u64>,
    crc: Option<u32>,
    source: SizeSource,
}

/// The central directory being read and checked.
struct Dir {
    start: u64,
    /// where the central records ended (the first other record)
    records_end: Option<u64>,
    entries: u64,
    matched: Vec<bool>,
    by_offset: HashMap<u64, usize>,
    /// the ZIP64 end record: (total entries, directory size, directory disk, directory offset)
    zip64: Option<Zip64End>,
    /// the ZIP64 end locator: (disk of the ZIP64 end record, its offset in that disk, total disks)
    locator: Option<(u32, u64, u32)>,
    /// a ZIP64 end record was read: its locator must come next
    expect_locator: bool,
    /// every record says disk 0 (a byte split, or a single volume)
    all_disk0: bool,
    /// a record's offset lies past the end of its disk (only a byte split may say so)
    past_disk: bool,
}

enum Phase {
    Start,
    Header,
    Prefix { member: usize, len: usize },
    Stream(Box<Scan>),
    Descriptor(Box<Expect>),
    Stopped { member: usize, reason: Undelimited },
    Directory(Box<Dir>),
    Done,
    Failed,
}

/// What a read gave.
enum Read {
    /// `n` bytes in the walker's buffer, from (volume, offset)
    Data(usize),
    Wait(ZipLiveWait),
}

/// A live, incremental map of a ZIP's local headers: single ZIPs and Info-ZIP split sets, walked front to back as
/// their bytes arrive. See `docs/zip-live-map.md`.
///
/// ```no_run
/// use zipfast::map::{ArticleBuffer, ZipLiveMap, ZipLiveOptions, ZipLiveWait};
/// let mut articles = ArticleBuffer::new(256 << 20);
/// let mut live = ZipLiveMap::new(ZipLiveOptions::new().volume_hints(vec![65536, 65536, 9000]));
/// // as articles arrive:
/// articles.insert(0, 0, &[0u8; 1000]).unwrap();
/// live.set_volume_len(0, 65536).unwrap(); // from the yEnc header
/// let status = live.advance(&mut articles).unwrap();
/// let map = live.map(); // FeedDecoder::new(&map, i, ...) for each member listed complete
/// # let _ = (status, map, ZipLiveWait::Done);
/// ```
pub struct ZipLiveMap {
    options: ZipLiveOptions,
    usage: Usage,
    /// exact volume lengths, by volume
    lens: Vec<Option<u64>>,
    /// the bytes of each volume known to exist (read from it): its length is at least this
    min_lens: Vec<u64>,
    /// the sum of the given lengths
    lens_total: u64,
    /// the highest volume any byte was read from
    read_max: Option<usize>,
    /// the logical start of each volume, for volumes 0 up to the first whose length is unknown (included)
    starts: Vec<u64>,
    max_volumes: u64,
    members: Vec<ZipLiveMember>,
    phase: Phase,
    /// the logical offset of the next record (header and directory phases)
    pos: u64,
    /// bytes gathered from `scratch_at`
    scratch: Vec<u8>,
    scratch_at: u64,
    buf: Vec<u8>,
    budget: u64,
    /// the end record's disk number, once read
    last_volume: Option<u32>,
    /// volume 0 starts with the spanning signature `PK\x07\x08` (an Info-ZIP split set; the single-segment
    /// marker `PK00` does not count)
    marker: bool,
    /// whether the directory read says a byte split (disk 0 throughout, logical offsets), once its end record is read
    byte_split: Option<bool>,
    /// the map end of a stopped walk
    failed_at: Option<MapEnd>,
    status: ZipLiveStatus,
}

/// The ZIP64 extra field's body, when the extra block has a well-formed one.
fn find_extra(extra: &[u8], id: u16) -> Option<&[u8]> {
    let mut p = 0usize;
    while let Some(head) = extra.get(p..p.checked_add(4)?) {
        let tag = u16::from_le_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let body = extra.get(p + 4..p + 4 + len)?;
        if tag == id {
            return Some(body);
        }
        p += 4 + len;
    }
    None
}

/// The WinZip AES extra field's (strength, vendor version, real method), when valid.
pub(super) fn aes_info(extra: &[u8]) -> Option<(u8, u16, u16)> {
    let body = find_extra(extra, EXTRA_AES)?;
    if body.len() < 7 || &body[2..4] != b"AE" || !(1..=3).contains(&body[4]) {
        return None;
    }
    Some((body[4], u16::from_le_bytes([body[0], body[1]]), u16::from_le_bytes([body[5], body[6]])))
}

/// Reads the 8-byte ZIP64 fields that replace sentinel values, in the APPNOTE's order.
struct Zip64Fields<'a>(&'a [u8]);

impl Zip64Fields<'_> {
    fn next(&mut self, wire: u64, sentinel: u64, width: usize) -> Option<u64> {
        if wire != sentinel {
            return Some(wire);
        }
        let (field, rest) = self.0.split_at_checked(width)?;
        self.0 = rest;
        let mut bytes = [0u8; 8];
        bytes[..width].copy_from_slice(field);
        Some(u64::from_le_bytes(bytes))
    }
}

/// The ZIP64 end record's fields, and where it was read.
#[derive(Clone, Copy, Debug)]
struct Zip64End {
    at: u64,
    disk: u32,
    cd_disk: u32,
    total: u64,
    cd_size: u64,
    cd_offset: u64,
}

/// A data descriptor's (CRC32, packed size, size), from bytes holding the whole form.
fn descriptor_fields(b: &[u8], form: DescriptorForm) -> (u32, u64, u64) {
    let b = &b[if form.signed() { 4 } else { 0 }..];
    let crc = le32(b, 0);
    if form.wide() { (crc, le64(b, 4), le64(b, 12)) } else { (crc, u64::from(le32(b, 4)), u64::from(le32(b, 8))) }
}

/// Whether `b` starts with the signature of a record that may follow a data descriptor.
fn is_record_signature(b: &[u8]) -> bool {
    [SIG_LOCAL, SIG_CENTRAL, SIG_END, SIG_ZIP64_END, SIG_EXTRA_DATA, SIG_SIGNATURE].iter().any(|sig| b.starts_with(sig))
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

impl Default for ZipLiveMap {
    fn default() -> Self {
        Self::new(ZipLiveOptions::default())
    }
}

impl ZipLiveMap {
    pub fn new(options: ZipLiveOptions) -> Self {
        let usage = Usage::new(options.limits.clone());
        let max_volumes = options.limits.parts.min(u64::from(u32::MAX));
        let budget = options.run_budget;
        Self {
            options,
            usage,
            lens: Vec::new(),
            min_lens: Vec::new(),
            lens_total: 0,
            read_max: None,
            starts: vec![0],
            max_volumes,
            members: Vec::new(),
            phase: Phase::Start,
            pos: 0,
            scratch: Vec::new(),
            scratch_at: 0,
            buf: Vec::new(),
            budget,
            last_volume: None,
            marker: false,
            byte_split: None,
            failed_at: None,
            status: ZipLiveStatus::default(),
        }
    }

    /// Gives volume `volume`'s exact length (the yEnc header's file size, or a finished file's). The walk crosses a
    /// volume boundary only once the volume's length is given: lengths are never taken from the hints or guessed
    /// from the bytes held. A length shorter than bytes already read from the volume, or different from one given
    /// before once anything is mapped past the volume's start, is [`ZipLiveError::Refused`]. The lengths together
    /// are bounded by `limits.source_bytes` ([`ZipLiveError::Limit`]). Any error leaves every length as it was and
    /// does not stop the walk.
    pub fn set_volume_len(&mut self, volume: u32, len: u64) -> Result<(), ZipLiveError> {
        if u64::from(volume) >= self.max_volumes {
            return Err(ZipLiveError::Limit {
                resource: Resource::Parts,
                limit: self.max_volumes,
                attempted: u64::from(volume) + 1,
            });
        }
        let v = volume as usize;
        if self.min_lens.get(v).is_some_and(|&seen| len < seen) {
            return Err(ZipLiveError::Refused("the volume is shorter than bytes already read from it"));
        }
        let old = self.lens.get(v).copied().flatten();
        if old == Some(len) {
            return Ok(());
        }
        // A length once given is final as soon as anything is mapped past the volume's start: members cut at its
        // end (and decoders reading them) depend on it. One bad size= never overrides a length already in use.
        if old.is_some()
            && let Some(&start) = self.starts.get(v)
        {
            let last_end = self.members.last().map_or(0, |m| m.data_start.saturating_add(m.packed_size.unwrap_or(0)));
            let read_past = self.read_max.is_some_and(|max| max > v);
            if self.status.frontier > start || last_end > start || read_past {
                return Err(ZipLiveError::Refused("the volume's length was given before as another, and is in use"));
            }
        }
        // The given lengths add up to at most limits.source_bytes (so volume starts never overflow either). A call
        // that would break that is refused whole: nothing changes, and no length given before is dropped.
        let total = (self.lens_total - old.unwrap_or(0))
            .checked_add(len)
            .ok_or(ZipLiveError::Refused("volume lengths overflow"))?;
        let cap = self.options.limits.source_bytes;
        if total > cap {
            return Err(ZipLiveError::Limit { resource: Resource::SourceBytes, limit: cap, attempted: total });
        }
        if old.is_some() {
            self.starts.truncate(self.starts.len().min(v + 1));
        }
        if self.lens.len() <= v {
            self.lens.resize(v + 1, None);
        }
        self.lens[v] = Some(len);
        self.lens_total = total;
        // extend the known prefix of starts (when this volume closes a gap at its end); the sum bound above keeps
        // every start within u64
        let mut last = *self.starts.last().expect("starts[0]");
        let from = self.starts.len() - 1;
        for w in from..self.lens.len() {
            let Some(next) = self.lens[w].and_then(|len| last.checked_add(len)) else { break };
            self.starts.push(next);
            last = next;
        }
        self.status.frontier_at = self.locate(self.status.frontier);
        Ok(())
    }

    /// Volume `volume`'s exact length, when given.
    pub fn volume_len(&self, volume: u32) -> Option<u64> {
        self.lens.get(volume as usize).copied().flatten()
    }

    /// Walks as far as the source's bytes allow and returns where the walk stands. Never waits. Streamed members'
    /// output is decoded and dropped; see [`Self::advance_with`].
    pub fn advance(&mut self, source: &mut dyn PackedSource) -> Result<ZipLiveStatus, ZipLiveError> {
        self.advance_inner(source, None)
    }

    /// [`Self::advance`], writing each streamed member's output (members with flag bit 3 the walk decodes to find
    /// their end) to `sink` as it is decoded, in order. Use one of the two throughout: output decoded by
    /// [`Self::advance`] is not written again.
    pub fn advance_with(
        &mut self,
        source: &mut dyn PackedSource,
        sink: &mut dyn StreamedSink,
    ) -> Result<ZipLiveStatus, ZipLiveError> {
        self.advance_inner(source, Some(sink))
    }

    /// Gives member `member`'s packed size (and its size and CRC when known) from another source, when the walk
    /// stopped at it ([`ZipLiveWait::Size`]) or is decoding its stream. The walk then reads the data descriptor
    /// after that many bytes, checks it against what was given, and goes on to the next local header. For a member
    /// whose sizes are known it only checks them. Anything else, or a disagreement, is [`ZipLiveError::Refused`].
    pub fn supply_end(&mut self, member: usize, end: SuppliedEnd) -> Result<(), ZipLiveError> {
        if matches!(self.phase, Phase::Failed) {
            return Err(ZipLiveError::Stopped);
        }
        let m = self.members.get(member).ok_or(ZipLiveError::Refused("no such member"))?;
        if let (Some(packed), Some(size)) = (m.packed_size, m.size) {
            let agrees = packed == end.packed_size
                && end.size.is_none_or(|s| s == size)
                && end.crc32.is_none_or(|c| Some(c) == m.crc32);
            return if agrees { Ok(()) } else { Err(ZipLiveError::Refused("disagrees with the member's known sizes")) };
        }
        let current = match &self.phase {
            Phase::Stopped { member: at, .. } => *at == member,
            Phase::Stream(scan) if scan.member == member => {
                // the decoded check is dropped, so the descriptor must agree with all of the caller's facts
                if end.size.is_none() || end.crc32.is_none() {
                    return Err(ZipLiveError::Refused("a member being decoded needs its size and CRC supplied"));
                }
                true
            }
            Phase::Descriptor(expect) if expect.member == member => {
                let agrees = expect.packed == end.packed_size
                    && end.size.zip(expect.size).is_none_or(|(a, b)| a == b)
                    && end.crc32.zip(expect.crc).is_none_or(|(a, b)| a == b);
                return if agrees {
                    Ok(())
                } else {
                    Err(ZipLiveError::Refused("disagrees with the member's decoded stream"))
                };
            }
            _ => false,
        };
        if !current {
            return Err(ZipLiveError::Refused("the walk is not at that member's data"));
        }
        let at = m.data_start.checked_add(end.packed_size).ok_or(ZipLiveError::Refused("packed size overflows"))?;
        self.phase = Phase::Descriptor(Box::new(Expect {
            member,
            at,
            packed: end.packed_size,
            size: end.size,
            crc: end.crc32,
            source: SizeSource::Caller,
        }));
        self.status = self.make_status(ZipLiveWait::Budget);
        Ok(())
    }

    /// Where the walk stood after the last advance.
    pub fn status(&self) -> &ZipLiveStatus {
        &self.status
    }

    /// How many members are listed.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Member `index` as walked, with its data start placed where the volume lengths allow.
    pub fn member(&self, index: usize) -> Option<ZipLiveMember> {
        let mut m = self.members.get(index)?.clone();
        m.data_at = self.locate(m.data_start);
        Some(m)
    }

    /// Every member as walked.
    pub fn members(&self) -> Vec<ZipLiveMember> {
        (0..self.members.len()).filter_map(|i| self.member(i)).collect()
    }

    /// Logical offset `logical` as (volume, offset in it): None when it lies past the bytes known to be in the first
    /// volume whose length is not given (it may lie in a later volume).
    pub fn locate(&self, logical: u64) -> Option<(u32, u64)> {
        let (volume, offset, avail) = self.place(logical);
        let proven = self.min_lens.get(volume as usize).copied().unwrap_or(0);
        (avail.is_some() || offset < proven).then_some((volume, offset))
    }

    /// A [`MemberMap`] of what is walked, for [`super::FeedDecoder`] and [`super::MemberReader`]. Until the end
    /// record is read its `end` is [`MapEnd::Walking`] at the frontier and `complete` is false; members whose sizes
    /// are known and whose data the given volume lengths place are `complete` (with their CRC as `checks`), the
    /// others list the pieces placed so far, and a member whose size is not known yet has `unpacked_size: None`.
    pub fn map(&self) -> MemberMap {
        let members = self.members.iter().enumerate().map(|(i, m)| self.mapped(i, m)).collect();
        let done = matches!(self.phase, Phase::Done);
        let frontier = self.status.frontier;
        let (fv, _, _) = self.place(frontier);
        let end = match (&self.failed_at, done) {
            (Some(end), _) => *end,
            (None, true) => MapEnd::Complete,
            (None, false) => MapEnd::Walking { frontier, at: self.locate(frontier) },
        };
        let volumes = self.last_volume.map_or(fv.saturating_add(1), |v| v.saturating_add(1));
        MemberMap {
            format: MapFormat::Zip,
            header_encrypted: false,
            header_cipher: None,
            complete: end == MapEnd::Complete,
            end,
            volumes,
            members,
            folders: Vec::new(),
            seven_zip: None,
            zip_layout: self.layout(volumes),
            end_blocks: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// How the archive lies over its volumes, once the walk shows it: a spanned set from the spanning signature read
    /// at volume 0's start, else from the end record (a byte split says disk 0 throughout). Unknown before.
    fn layout(&self, volumes: u32) -> Option<super::ZipLayout> {
        if self.marker {
            return Some(super::ZipLayout::Spanned { marker: true });
        }
        match self.byte_split? {
            false => Some(super::ZipLayout::Spanned { marker: false }),
            true if volumes <= 1 => Some(super::ZipLayout::Single),
            true => Some(super::ZipLayout::ByteSplit {
                volume_lens: self.lens.iter().take(volumes as usize).map_while(|l| *l).collect(),
                local_starts: self.members.iter().map(|m| m.header).collect(),
            }),
        }
    }

    /// Member `index` alone as [`map`](Self::map) would list it: cheaper than a whole map after each article when
    /// only a member or two changed. None past the members walked.
    pub fn map_member(&self, index: usize) -> Option<super::MapMember> {
        self.members.get(index).map(|m| self.mapped(index, m))
    }

    fn mapped(&self, index: usize, m: &ZipLiveMember) -> super::MapMember {
        let (host, external) = m.attributes.unwrap_or((0, 0));
        let mtime = crate::zip::dos_time(m.local.mod_time, m.local.mod_date).map(crate::localtime::local_to_utc);
        let name = m.name.clone().unwrap_or_else(|| String::from_utf8_lossy(&m.raw_name).into_owned());
        let entry = crate::zip::ZipEntry {
            name,
            flags: m.flags,
            method: m.method,
            host,
            crc32: m.crc32.unwrap_or(0),
            packed: m.packed_size.unwrap_or(0),
            size: m.size.unwrap_or(0),
            local_at: m.header,
            external,
            mtime,
            mtime_origin: mtime.map(|_| crate::extract::MtimeOrigin::LocalWallClock),
            aes_info: m.aes_info,
            ..Default::default()
        };
        let data_end = match (&self.phase, m.packed_size) {
            (_, Some(packed)) => m.data_start.saturating_add(packed),
            (Phase::Stream(scan), None) if scan.member == index => m.data_start.saturating_add(scan.consumed),
            _ => m.data_start,
        };
        let (pieces, placed) = self.cut(m.header, m.data_start, data_end);
        let known = m.packed_size.is_some() && m.size.is_some();
        // a WinZip AES member's cipher parameters are its salt and verifier: complete only once they are read
        let aes_ready = match m.aes_info {
            Some((strength, _, _)) => m.aes_prefix.len() == 4 + 4 * usize::from(strength) + 2,
            None => m.method != METHOD_AES,
        };
        let prefix = (!m.aes_prefix.is_empty()).then_some(m.aes_prefix.as_slice());
        let complete = known && placed && aes_ready;
        let local_aes = Some(m.aes_info);
        let mut member = build_zip_member(index as u64, &entry, Some(&m.local), local_aes, prefix, pieces, complete);
        if m.name.is_none() {
            member.name = None;
            member.raw_name = m.raw_name.clone();
        }
        if !known {
            member.unpacked_size = None;
            member.packed_size = data_end - m.data_start;
            member.checks = None;
            let mapping = member.mapping;
            for piece in &mut member.pieces {
                let len = piece.packed.end - piece.packed.start;
                piece.out = mapping.out_of(piece.stream_offset..piece.stream_offset + len, None);
            }
        }
        member
    }

    /// Logical data `data_start..data_end` as pieces per volume, and whether all of it is placed (every volume it
    /// crosses has a given length, or the bytes known to be in the last one cover it).
    fn cut(&self, header: u64, data_start: u64, data_end: u64) -> (Vec<ZipPiece>, bool) {
        let mut pieces = Vec::new();
        let mut at = data_start;
        loop {
            let (volume, offset, avail) = self.place(at);
            let vstart = at - offset;
            let (end, placed) = match avail {
                Some(avail) => (data_end.min(at + avail), true),
                None => {
                    let proven = vstart + self.min_lens.get(volume as usize).copied().unwrap_or(0);
                    if data_end <= proven { (data_end, true) } else { (proven.max(at), false) }
                }
            };
            let header = if !pieces.is_empty() {
                0..0
            } else if header >= vstart {
                header - vstart..offset
            } else {
                0..offset
            };
            if pieces.is_empty() || end > at {
                pieces.push(ZipPiece { volume, packed: offset..offset + (end - at), header });
            }
            at = end;
            if !placed {
                return (pieces, false);
            }
            if at >= data_end {
                return (pieces, true);
            }
        }
    }

    /// Logical offset `logical` as (volume, offset, bytes left in the volume when its length is given). Past the
    /// volumes with given lengths it is in the first volume without one.
    fn place(&self, logical: u64) -> (u32, u64, Option<u64>) {
        let known = self.starts.len() - 1;
        let index = self.starts.partition_point(|&s| s <= logical) - 1;
        let offset = logical - self.starts[index];
        if index < known {
            (index as u32, offset, Some(self.starts[index + 1] - logical))
        } else {
            (index as u32, offset, None)
        }
    }

    fn make_status(&self, wait: ZipLiveWait) -> ZipLiveStatus {
        let next = self.members.len();
        let (frontier, part) = match &self.phase {
            Phase::Start => (0, WalkPart::Start),
            Phase::Header => (self.pos, WalkPart::Header { member: next }),
            Phase::Prefix { member, .. } => (self.members[*member].data_start, WalkPart::Prefix { member: *member }),
            Phase::Stream(scan) => (
                self.members[scan.member].data_start.saturating_add(scan.consumed),
                WalkPart::Data { member: scan.member },
            ),
            Phase::Descriptor(expect) => (expect.at, WalkPart::Descriptor { member: expect.member }),
            Phase::Stopped { member, .. } => (self.members[*member].data_start, WalkPart::Data { member: *member }),
            Phase::Directory(_) => (self.pos, WalkPart::Directory),
            Phase::Done => (self.pos, WalkPart::Done),
            Phase::Failed => (self.status.frontier, self.status.part),
        };
        ZipLiveStatus { frontier, frontier_at: self.locate(frontier), part, wait, members: next }
    }

    fn advance_inner(
        &mut self,
        source: &mut dyn PackedSource,
        mut sink: Option<&mut dyn StreamedSink>,
    ) -> Result<ZipLiveStatus, ZipLiveError> {
        if matches!(self.phase, Phase::Failed) {
            return Err(ZipLiveError::Stopped);
        }
        self.budget = self.options.run_budget.max(1);
        match self.walk(source, &mut sink) {
            Ok(wait) => {
                self.status = self.make_status(wait);
                Ok(self.status.clone())
            }
            Err(error) => {
                let status = self.make_status(ZipLiveWait::Done);
                // the record that failed was read there, so its place is known in practice
                let (volume, offset, _) = self.place(status.frontier);
                self.failed_at = Some(MapEnd::Damaged { volume, offset, reason: error.damage() });
                self.status = status;
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    /// Reads up to `max` bytes at logical `at` into the buffer, within one volume.
    fn read(&mut self, source: &mut dyn PackedSource, at: u64, max: usize) -> Result<Read, ZipLiveError> {
        let (volume, offset, avail) = self.place(at);
        if u64::from(volume) >= self.max_volumes {
            return Err(ZipLiveError::Limit {
                resource: Resource::Parts,
                limit: self.max_volumes,
                attempted: u64::from(volume) + 1,
            });
        }
        let hints = &self.options.volume_hints;
        if !hints.is_empty() && volume as usize >= hints.len() {
            return Ok(Read::Wait(ZipLiveWait::PastVolumes { volume, offset }));
        }
        let ceiling = usize::try_from(self.options.limits.read_chunk).unwrap_or(usize::MAX).clamp(1, 64 << 20);
        let chunk = self.options.read_chunk.clamp(1, ceiling);
        if self.buf.len() < chunk {
            self.buf.resize(chunk, 0);
        }
        let n = max.min(chunk).min(avail.map_or(usize::MAX, |a| usize::try_from(a).unwrap_or(usize::MAX)));
        if n == 0 {
            return Err(ZipLiveError::Source("an empty read"));
        }
        match source.read_packed(volume, offset, &mut self.buf[..n]) {
            PackedRead::Data(0) => Err(ZipLiveError::Source("the source answered no bytes")),
            PackedRead::Data(got) => {
                let got = got.min(n);
                let v = volume as usize;
                if self.min_lens.len() <= v {
                    self.min_lens.resize(v + 1, 0);
                }
                // each byte is charged once: only what lies past the volume's high-water mark (re-reads after a
                // streamed member's end overlap bytes already read)
                let end = offset.saturating_add(got as u64);
                let fresh = end.saturating_sub(offset.max(self.min_lens[v]));
                self.usage.charge(Resource::SourceBytes, fresh).map_err(ZipLiveError::limit)?;
                self.min_lens[v] = self.min_lens[v].max(end);
                self.read_max = self.read_max.max(Some(v));
                Ok(Read::Data(got))
            }
            PackedRead::NotYet { .. } => {
                let past_hint = avail.is_none()
                    && self.options.volume_hints.get(volume as usize).is_some_and(|&hint| offset >= hint);
                Ok(Read::Wait(ZipLiveWait::Bytes { volume, offset, past_hint }))
            }
            PackedRead::Hole { .. } => Ok(Read::Wait(ZipLiveWait::Hole { volume, offset })),
        }
    }

    /// Gathers `want` bytes from logical `at` into the scratch buffer, keeping what an earlier advance gathered.
    /// None once they are all there.
    fn gather(
        &mut self,
        source: &mut dyn PackedSource,
        at: u64,
        want: usize,
    ) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        if self.scratch_at != at {
            self.scratch.clear();
            self.scratch_at = at;
        }
        if self.scratch.len() < want {
            if want as u64 > self.options.limits.header_allocation {
                return Err(ZipLiveError::Limit {
                    resource: Resource::HeaderAllocation,
                    limit: self.options.limits.header_allocation,
                    attempted: want as u64,
                });
            }
            // the whole record must end inside u64, so every offset into it, and the one after it, is in range
            at.checked_add(want as u64).ok_or(self.malformed_at(at, "record past the end of a set"))?;
        }
        while self.scratch.len() < want {
            let have = self.scratch.len();
            let from = at + have as u64;
            match self.read(source, from, want - have)? {
                Read::Wait(wait) => return Ok(Some(wait)),
                Read::Data(n) => {
                    self.usage.charge(Resource::HeaderBytes, n as u64).map_err(ZipLiveError::limit)?;
                    self.scratch.extend_from_slice(&self.buf[..n]);
                }
            }
        }
        Ok(None)
    }

    fn malformed_at(&self, logical: u64, what: &'static str) -> ZipLiveError {
        let (volume, offset, _) = self.place(logical);
        ZipLiveError::Malformed { volume, offset, what }
    }

    fn walk(
        &mut self,
        source: &mut dyn PackedSource,
        sink: &mut Option<&mut dyn StreamedSink>,
    ) -> Result<ZipLiveWait, ZipLiveError> {
        loop {
            if self.options.control.is_canceled() {
                return Err(ZipLiveError::Canceled);
            }
            match &mut self.phase {
                Phase::Start => {
                    if let Some(wait) = self.gather(source, 0, 4)? {
                        return Ok(wait);
                    }
                    let sig: [u8; 4] = self.scratch[..4].try_into().expect("four bytes");
                    self.marker = sig == SIG_DESCRIPTOR;
                    self.pos = if self.marker || sig == SIG_ONE_SPAN { 4 } else { 0 };
                    self.phase = Phase::Header;
                }
                Phase::Header => {
                    if let Some(wait) = self.gather(source, self.pos, 4)? {
                        return Ok(wait);
                    }
                    let sig: [u8; 4] = self.scratch[..4].try_into().expect("four bytes");
                    match sig {
                        SIG_LOCAL => {
                            if let Some(wait) = self.local(source)? {
                                return Ok(wait);
                            }
                        }
                        SIG_CENTRAL | SIG_END | SIG_ZIP64_END => {
                            let by_offset = self.members.iter().enumerate().map(|(i, m)| (m.header, i)).collect();
                            self.phase = Phase::Directory(Box::new(Dir {
                                start: self.pos,
                                records_end: None,
                                entries: 0,
                                matched: vec![false; self.members.len()],
                                by_offset,
                                zip64: None,
                                locator: None,
                                expect_locator: false,
                                all_disk0: true,
                                past_disk: false,
                            }));
                        }
                        SIG_EXTRA_DATA => {
                            let (volume, offset, _) = self.place(self.pos);
                            return Err(ZipLiveError::Unsupported {
                                volume,
                                offset,
                                what: "archive extra data record (central directory encryption)",
                            });
                        }
                        _ => {
                            return Err(
                                self.malformed_at(self.pos, "no local header, central directory or end record here")
                            );
                        }
                    }
                }
                Phase::Prefix { member, len } => {
                    let (member, len) = (*member, *len);
                    let at = self.members[member].data_start;
                    if let Some(wait) = self.gather(source, at, len)? {
                        return Ok(wait);
                    }
                    self.members[member].aes_prefix = self.scratch[..len].to_vec();
                    self.delimit(member)?;
                }
                Phase::Stream(_) => {
                    if let Some(wait) = self.scan(source, sink)? {
                        return Ok(wait);
                    }
                }
                Phase::Descriptor(_) => {
                    if let Some(wait) = self.descriptor(source)? {
                        return Ok(wait);
                    }
                }
                Phase::Stopped { member, reason } => return Ok(ZipLiveWait::Size { member: *member, reason: *reason }),
                Phase::Directory(_) => {
                    if let Some(wait) = self.directory(source)? {
                        return Ok(wait);
                    }
                }
                Phase::Done => return Ok(ZipLiveWait::Done),
                Phase::Failed => return Err(ZipLiveError::Stopped),
            }
        }
    }

    /// Reads the local header at the walk position and lists its member. None when it is listed.
    fn local(&mut self, source: &mut dyn PackedSource) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        if let Some(wait) = self.gather(source, self.pos, LOCAL_HEADER_LEN)? {
            return Ok(Some(wait));
        }
        let header = LocalHeader::parse(&self.scratch).map_err(|_| self.malformed_at(self.pos, "local header"))?;
        let index = self.members.len();
        if header.flags & FLAG_MASKED != 0 {
            let (volume, offset, _) = self.place(self.pos);
            return Err(ZipLiveError::MaskedLocalHeader { member: index, volume, offset });
        }
        let (n, m) = (usize::from(header.name_len), usize::from(header.extra_len));
        if let Some(wait) = self.gather(source, self.pos, LOCAL_HEADER_LEN + n + m)? {
            return Ok(Some(wait));
        }
        self.usage
            .charge(Resource::Entries, 1)
            .and_then(|_| self.usage.charge(Resource::NameBytes, n as u64))
            .and_then(|_| {
                self.usage.charge(Resource::MetadataBytes, (std::mem::size_of::<ZipLiveMember>() + 2 * n + 64) as u64)
            })
            .map_err(ZipLiveError::limit)?;
        let raw_name = self.scratch[LOCAL_HEADER_LEN..LOCAL_HEADER_LEN + n].to_vec();
        let extra = &self.scratch[LOCAL_HEADER_LEN + n..LOCAL_HEADER_LEN + n + m];
        let zip64_body = find_extra(extra, EXTRA_ZIP64);
        let aes = aes_info(extra);
        let descriptor = header.flags & FLAG_DESCRIPTOR != 0;
        // APPNOTE 4.5.3: in a local header the ZIP64 extra field holds both sizes, original then compressed.
        let sentinel = header.unpacked_size == u32::MAX || header.packed_size == u32::MAX;
        let wide = zip64_body.filter(|body| body.len() >= 16).map(|body| (le64(body, 0), le64(body, 8)));
        let sizes = match (sentinel, wide) {
            (false, _) => Some((u64::from(header.unpacked_size), u64::from(header.packed_size))),
            (true, Some(sizes)) => Some(sizes),
            _ if descriptor => None,
            _ if zip64_body.is_none() => {
                let (volume, offset, _) = self.place(self.pos);
                return Err(ZipLiveError::Zip64WithoutExtra { member: index, volume, offset });
            }
            _ => return Err(self.malformed_at(self.pos, "ZIP64 extra field too short for the local header's sizes")),
        };
        let data_start = self
            .pos
            .checked_add((LOCAL_HEADER_LEN + n + m) as u64)
            .ok_or(self.malformed_at(self.pos, "local header past the end of a set"))?;
        // With flag bit 3 the local sizes are normally zero; sizes a writer filled in anyway are used, and the data
        // descriptor must then agree with them.
        let declared = match sizes {
            Some((size, packed)) if !descriptor || packed > 0 => Some((size, packed)),
            _ => None,
        };
        if let Some((_, packed)) = declared {
            data_start.checked_add(packed).ok_or(self.malformed_at(self.pos, "member data past the end of a set"))?;
        }
        let name = crate::zip::decode_name(&raw_name, header.flags & FLAG_UTF8 != 0).ok();
        let encrypted = header.flags & FLAG_ENCRYPTED != 0 || header.method == METHOD_AES || aes.is_some();
        let (packed_size, size, crc32, sizes_from) = match declared {
            Some((size, packed)) if !descriptor => {
                (Some(packed), Some(size), Some(header.crc32), Some(SizeSource::LocalHeader))
            }
            _ => (None, None, None, None),
        };
        self.members.push(ZipLiveMember {
            raw_name,
            name,
            method: header.method,
            flags: header.flags,
            encrypted,
            data_descriptor: descriptor,
            zip64: zip64_body.is_some(),
            header: self.pos,
            data_start,
            data_at: None,
            packed_size,
            size,
            crc32,
            sizes_from,
            descriptor: None,
            local: header,
            aes_info: aes,
            aes_prefix: Vec::new(),
            declared: declared.filter(|_| descriptor),
            attributes: None,
        });
        // The WinZip AES salt and verifier, read as part of the member's header (they give its cipher parameters).
        let is_aes = header.method == METHOD_AES || aes.is_some();
        if let (true, Some((strength, _, _))) = (is_aes, aes) {
            let len = 4 + 4 * usize::from(strength) + 2;
            if declared.is_none_or(|(_, packed)| packed >= len as u64) {
                self.phase = Phase::Prefix { member: index, len };
                return Ok(None);
            }
        }
        self.delimit(index)?;
        Ok(None)
    }

    /// Moves on past member `index`'s data: to the next header, its descriptor, a scan of its stream, or a stop.
    fn delimit(&mut self, index: usize) -> Result<(), ZipLiveError> {
        let m = &self.members[index];
        let past = self.malformed_at(m.header, "member data past the end of a set");
        if !m.data_descriptor {
            let packed = m.packed_size.unwrap_or(0);
            self.pos = m.data_start.checked_add(packed).ok_or(past)?;
            self.phase = Phase::Header;
            return Ok(());
        }
        // Flag bit 3 with sizes the local header filled in anyway: the descriptor must agree with them.
        if let Some((size, packed)) = m.declared {
            let at = m.data_start.checked_add(packed).ok_or(past)?;
            self.phase = Phase::Descriptor(Box::new(Expect {
                member: index,
                at,
                packed,
                size: Some(size),
                crc: Some(m.local.crc32),
                source: SizeSource::LocalHeader,
            }));
            return Ok(());
        }
        let method = m.aes_info.filter(|_| m.method == METHOD_AES).map_or(m.method, |(_, _, real)| real);
        let variant = match method {
            8 => Some(Variant::Deflate),
            9 => Some(Variant::Deflate64),
            _ => None,
        };
        self.phase = match (m.encrypted, variant) {
            (true, _) => Phase::Stopped { member: index, reason: Undelimited::Encrypted },
            (false, Some(variant)) => Phase::Stream(Box::new(Scan {
                member: index,
                inf: Inflater::new(variant),
                at: m.data_start,
                pending: Vec::new(),
                pend: 0,
                consumed: 0,
                out: 0,
                crc: crate::crc32::Hasher::new(),
                starved: true,
                outbuf: vec![0; OUT_CHUNK],
            })),
            (false, None) if method == 0 => Phase::Stopped { member: index, reason: Undelimited::StoredDeferred },
            (false, None) => Phase::Stopped { member: index, reason: Undelimited::Method { id: method } },
        };
        Ok(())
    }

    /// Decodes a streamed member's data toward its end. None once the end is found (the phase is then its
    /// descriptor).
    fn scan(
        &mut self,
        source: &mut dyn PackedSource,
        sink: &mut Option<&mut dyn StreamedSink>,
    ) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        let Phase::Stream(mut scan) = std::mem::replace(&mut self.phase, Phase::Failed) else { unreachable!() };
        let result = self.scan_inner(&mut scan, source, sink);
        match result {
            Ok(Some(wait)) => {
                self.phase = Phase::Stream(scan);
                Ok(Some(wait))
            }
            Ok(None) => {
                let member = scan.member;
                let at = self.members[member].data_start.checked_add(scan.consumed).ok_or(ZipLiveError::Stream {
                    member,
                    volume: 0,
                    offset: 0,
                })?;
                self.phase = Phase::Descriptor(Box::new(Expect {
                    member,
                    at,
                    packed: scan.consumed,
                    size: Some(scan.out),
                    crc: Some(scan.crc.clone().finalize()),
                    source: SizeSource::Descriptor,
                }));
                Ok(None)
            }
            Err(e) => {
                self.phase = Phase::Stream(scan);
                Err(e)
            }
        }
    }

    fn scan_inner(
        &mut self,
        scan: &mut Scan,
        source: &mut dyn PackedSource,
        sink: &mut Option<&mut dyn StreamedSink>,
    ) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        loop {
            if self.options.control.is_canceled() {
                return Err(ZipLiveError::Canceled);
            }
            if self.budget == 0 {
                return Ok(Some(ZipLiveWait::Budget));
            }
            if scan.starved {
                let max = usize::try_from(self.budget).unwrap_or(usize::MAX);
                match self.read(source, scan.at, max)? {
                    Read::Wait(wait) => return Ok(Some(wait)),
                    Read::Data(n) => {
                        if scan.pend > 0 {
                            scan.pending.drain(..scan.pend);
                            scan.pend = 0;
                        }
                        scan.pending.extend_from_slice(&self.buf[..n]);
                        scan.at = scan.at.checked_add(n as u64).ok_or(ZipLiveError::Stream {
                            member: scan.member,
                            volume: 0,
                            offset: u64::MAX,
                        })?;
                        self.budget = self.budget.saturating_sub(n as u64);
                        scan.starved = false;
                    }
                }
            }
            let step = match scan.inf.step(&scan.pending[scan.pend..], &mut scan.outbuf) {
                Ok(step) => step,
                Err(_) => {
                    let (volume, offset, _) = self.place(scan.at);
                    return Err(ZipLiveError::Stream { member: scan.member, volume, offset });
                }
            };
            scan.pend += step.consumed;
            scan.consumed += step.consumed as u64;
            if step.produced > 0 {
                self.usage.charge(Resource::LogicalOutputBytes, step.produced as u64).map_err(ZipLiveError::limit)?;
                let bytes = &scan.outbuf[..step.produced];
                scan.crc.update(bytes);
                if let Some(sink) = sink.as_deref_mut() {
                    sink.write(scan.member, scan.out, bytes).map_err(ZipLiveError::Output)?;
                }
                scan.out = scan.out.saturating_add(step.produced as u64);
                // output counts too (one budget byte per 32 output bytes), so a high-ratio stream cannot make one
                // advance run long
                self.budget = self.budget.saturating_sub((step.produced as u64).div_ceil(32));
            }
            if step.done {
                return Ok(None);
            }
            if step.consumed == 0 && step.produced == 0 {
                scan.starved = true;
            }
        }
    }

    /// Reads and checks the data descriptor the phase expects. None once it is accepted.
    fn descriptor(&mut self, source: &mut dyn PackedSource) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        let Phase::Descriptor(expect) = &self.phase else { unreachable!() };
        let (at, index) = (expect.at, expect.member);
        // the longest form and the signature of the record after it
        let wait = self.gather(source, at, 28)?;
        let have = self.scratch.len();
        if have < 12 {
            return Ok(wait);
        }
        let zip64 = self.members[index].zip64;
        let signed = self.scratch[..4] == SIG_DESCRIPTOR;
        use DescriptorForm::*;
        let order: &[DescriptorForm] = match (signed, zip64) {
            (true, true) => &[Signed64, Signed, Unsigned64, Unsigned],
            (true, false) => &[Signed, Signed64, Unsigned, Unsigned64],
            (false, true) => &[Unsigned64, Unsigned],
            (false, false) => &[Unsigned, Unsigned64],
        };
        let Phase::Descriptor(expect) = &self.phase else { unreachable!() };
        let m = &self.members[index];
        let plain_stored = !m.encrypted && m.method == 0;
        // The forms whose bytes are held are tried; one followed by a record signature is taken at once. When two
        // forms agree (an empty stream's 24-byte descriptor also reads as a 16-byte one), that decides.
        let mut first = None;
        let mut chosen = None;
        let mut untried = false;
        for &form in order {
            let len = form.bytes() as usize;
            if have < len {
                untried = true;
                continue;
            }
            let (crc, packed, size) = descriptor_fields(&self.scratch, form);
            let size_ok = match expect.size {
                Some(want) => want == size,
                None => !plain_stored || size == packed,
            };
            if packed != expect.packed || !size_ok || expect.crc.is_some_and(|want| want != crc) {
                continue;
            }
            if self.scratch.get(len..len + 4).is_some_and(is_record_signature) {
                chosen = Some(form);
                break;
            }
            first = first.or(Some(form));
        }
        let form = match (chosen, wait) {
            (Some(form), _) => form,
            (None, None) if first.is_some() => first.expect("checked"),
            (None, Some(wait)) if first.is_some() || untried => return Ok(Some(wait)),
            _ => {
                let (volume, offset, _) = self.place(at);
                return Err(ZipLiveError::Descriptor { member: index, volume, offset });
            }
        };
        let (crc, packed, size) = descriptor_fields(&self.scratch, form);
        let source_of = expect.source;
        let m = &mut self.members[index];
        m.packed_size = Some(packed);
        m.size = Some(size);
        m.crc32 = Some(crc);
        m.sizes_from = Some(source_of);
        m.descriptor = Some(form);
        self.pos = at + form.bytes();
        self.phase = Phase::Header;
        Ok(None)
    }

    /// Reads one central directory or end record and checks it against the walk. None after each record.
    fn directory(&mut self, source: &mut dyn PackedSource) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        if let Some(wait) = self.gather(source, self.pos, 4)? {
            return Ok(Some(wait));
        }
        let sig: [u8; 4] = self.scratch[..4].try_into().expect("four bytes");
        let Phase::Directory(dir) = &mut self.phase else { unreachable!() };
        if dir.expect_locator && sig != SIG_ZIP64_LOCATOR {
            return Err(self.malformed_at(self.pos, "no ZIP64 end locator after the ZIP64 end record"));
        }
        // the digital signature is the directory's last record and counts in its size
        if sig != SIG_CENTRAL && sig != SIG_SIGNATURE && dir.records_end.is_none() {
            dir.records_end = Some(self.pos);
        }
        match sig {
            SIG_CENTRAL if dir.records_end.is_none() => self.central(source),
            SIG_SIGNATURE if dir.records_end.is_none() => {
                if let Some(wait) = self.gather(source, self.pos, 6)? {
                    return Ok(Some(wait));
                }
                let len = 6 + usize::from(le16(&self.scratch, 4));
                if let Some(wait) = self.gather(source, self.pos, len)? {
                    return Ok(Some(wait));
                }
                self.pos += len as u64;
                let Phase::Directory(dir) = &mut self.phase else { unreachable!() };
                dir.records_end = Some(self.pos);
                Ok(None)
            }
            SIG_ZIP64_END => {
                if let Some(wait) = self.gather(source, self.pos, ZIP64_END_LEN)? {
                    return Ok(Some(wait));
                }
                let b = &self.scratch;
                let record = le64(b, 4);
                let (disk, cd_disk) = (le32(b, 16), le32(b, 20));
                let (total, cd_size, cd_offset) = (le64(b, 32), le64(b, 40), le64(b, 48));
                // the extensible data after the fixed fields is skipped, not read: bounded as a header would be
                let fixed = (ZIP64_END_LEN - 12) as u64;
                if record < fixed || record - fixed > self.options.limits.header_allocation {
                    return Err(self.malformed_at(self.pos, "ZIP64 end record size"));
                }
                let next = record.checked_add(12).and_then(|len| self.pos.checked_add(len));
                let next = next.ok_or(self.malformed_at(self.pos, "ZIP64 end record size"))?;
                let Phase::Directory(dir) = &mut self.phase else { unreachable!() };
                if dir.zip64.is_some() {
                    return Err(self.malformed_at(self.pos, "a second ZIP64 end record"));
                }
                dir.zip64 = Some(Zip64End { at: self.pos, disk, cd_disk, total, cd_size, cd_offset });
                dir.expect_locator = true;
                self.pos = next;
                Ok(None)
            }
            SIG_ZIP64_LOCATOR => {
                if let Some(wait) = self.gather(source, self.pos, ZIP64_LOCATOR_LEN)? {
                    return Ok(Some(wait));
                }
                let b = &self.scratch;
                let locator = (le32(b, 4), le64(b, 8), le32(b, 16));
                let Phase::Directory(dir) = &mut self.phase else { unreachable!() };
                if !dir.expect_locator {
                    return Err(self.malformed_at(self.pos, "a ZIP64 end locator without a ZIP64 end record"));
                }
                dir.expect_locator = false;
                dir.locator = Some(locator);
                self.pos += ZIP64_LOCATOR_LEN as u64;
                Ok(None)
            }
            SIG_END => {
                if let Some(wait) = self.gather(source, self.pos, END_LEN)? {
                    return Ok(Some(wait));
                }
                self.end_record()?;
                Ok(None)
            }
            _ => Err(self.malformed_at(self.pos, "central directory record")),
        }
    }

    fn central(&mut self, source: &mut dyn PackedSource) -> Result<Option<ZipLiveWait>, ZipLiveError> {
        if let Some(wait) = self.gather(source, self.pos, CENTRAL_HEADER_LEN)? {
            return Ok(Some(wait));
        }
        let h = CentralHeader::parse(&self.scratch).map_err(|_| self.malformed_at(self.pos, "central record"))?;
        let (n, m, k) = (usize::from(h.name_len), usize::from(h.extra_len), usize::from(h.comment_len));
        let total = CENTRAL_HEADER_LEN + n + m + k;
        if let Some(wait) = self.gather(source, self.pos, total)? {
            return Ok(Some(wait));
        }
        let name = &self.scratch[CENTRAL_HEADER_LEN..CENTRAL_HEADER_LEN + n];
        let extra = &self.scratch[CENTRAL_HEADER_LEN + n..CENTRAL_HEADER_LEN + n + m];
        let mut fields = Zip64Fields(find_extra(extra, EXTRA_ZIP64).unwrap_or(&[]));
        let max = u64::from(u32::MAX);
        let resolved = (|| {
            Some((
                fields.next(u64::from(h.unpacked_size), max, 8)?,
                fields.next(u64::from(h.packed_size), max, 8)?,
                fields.next(u64::from(h.local_header_offset), max, 8)?,
                fields.next(u64::from(h.disk_start), 0xFFFF, 4)?,
            ))
        })();
        let Some((size, packed, offset, disk)) = resolved else {
            return Err(self.malformed_at(self.pos, "central record's ZIP64 extra field"));
        };
        let logical = usize::try_from(disk)
            .ok()
            .and_then(|d| self.starts.get(d))
            .and_then(|start| start.checked_add(offset))
            .ok_or(self.malformed_at(self.pos, "central record's disk number or offset"))?;
        let aes = aes_info(extra);
        let past_disk = usize::try_from(disk)
            .ok()
            .and_then(|d| self.lens.get(d).copied().flatten().filter(|_| d + 1 < self.starts.len()))
            .is_some_and(|len| offset >= len);
        let Phase::Directory(dir) = &mut self.phase else { unreachable!() };
        dir.all_disk0 &= disk == 0;
        dir.past_disk |= past_disk;
        let entry = dir.entries;
        dir.entries += 1;
        let found = dir.by_offset.get(&logical).copied();
        let Some(index) = found else {
            let i = usize::try_from(entry).unwrap_or(usize::MAX);
            let mismatch = match dir.matched.get(i) {
                Some(false) => ZipDirectoryMismatch::Offset {
                    entry,
                    member: i,
                    walked: self.members[i].header,
                    directory: logical,
                },
                _ => ZipDirectoryMismatch::MissingLocal { entry, directory: logical },
            };
            return Err(ZipLiveError::Directory(mismatch));
        };
        if std::mem::replace(&mut dir.matched[index], true) {
            return Err(ZipLiveError::Directory(ZipDirectoryMismatch::Duplicate { entry, member: index }));
        }
        let walked = &self.members[index];
        let member = index;
        let mismatch = if walked.raw_name != name {
            Some(ZipDirectoryMismatch::Name { entry, member })
        } else if (walked.flags ^ h.flags) & FLAGS_COMPARED != 0 {
            Some(ZipDirectoryMismatch::Flags { entry, member, walked: walked.flags, directory: h.flags })
        } else if walked.method != h.method {
            Some(ZipDirectoryMismatch::Method { entry, member, walked: walked.method, directory: h.method })
        } else if walked.aes_info.map(|(s, _, m)| (s, m)) != aes.map(|(s, _, m)| (s, m)) {
            Some(ZipDirectoryMismatch::Aes { entry, member })
        } else if walked.crc32.is_some_and(|c| c != h.crc32) {
            Some(ZipDirectoryMismatch::Crc32 { entry, member, walked: walked.crc32.unwrap_or(0), directory: h.crc32 })
        } else if walked.packed_size.is_some_and(|p| p != packed) {
            Some(ZipDirectoryMismatch::PackedSize {
                entry,
                member,
                walked: walked.packed_size.unwrap_or(0),
                directory: packed,
            })
        } else if walked.size.is_some_and(|s| s != size) {
            Some(ZipDirectoryMismatch::Size { entry, member, walked: walked.size.unwrap_or(0), directory: size })
        } else {
            None
        };
        if let Some(mismatch) = mismatch {
            return Err(ZipLiveError::Directory(mismatch));
        }
        self.members[index].attributes = Some(((h.version_made_by >> 8) as u8, h.external_attributes));
        self.pos = self.pos.checked_add(total as u64).ok_or(self.malformed_at(self.pos, "central record"))?;
        Ok(None)
    }

    /// Checks the end record against the directory read and the walk, and ends the walk.
    fn end_record(&mut self) -> Result<(), ZipLiveError> {
        let b = &self.scratch;
        let (disk, cd_disk16, total16, cd_size32, cd_offset32) =
            (le16(b, 4), le16(b, 6), le16(b, 10), le32(b, 12), le32(b, 16));
        let Phase::Directory(dir) = &self.phase else { unreachable!() };
        let z64 = dir.zip64;
        // the ZIP64 end record's values stand in for sentinels; where the end record holds a value, both must agree
        let pick = |wire: u64, sentinel: u64, wide: Option<u64>| match wide {
            Some(w) if wire == sentinel || wire == w => Some(w),
            Some(_) => None,
            None => Some(wire),
        };
        let fields = (
            pick(u64::from(cd_size32), u64::from(u32::MAX), z64.map(|z| z.cd_size)),
            pick(u64::from(cd_disk16), 0xFFFF, z64.map(|z| u64::from(z.cd_disk))),
            pick(u64::from(cd_offset32), u64::from(u32::MAX), z64.map(|z| z.cd_offset)),
            pick(u64::from(total16), 0xFFFF, z64.map(|z| z.total)),
        );
        // The ZIP64 end record's "number of this disk" is the disk holding that record, which may be the one before
        // the end record's when the tail straddles a boundary: it stands in only for a 0xFFFF sentinel.
        let disk = match (disk, z64) {
            (0xFFFF, Some(z)) => z.disk,
            (disk, _) => u32::from(disk),
        };
        let (Some(cd_size), Some(cd_disk), Some(cd_offset), Some(total)) = fields else {
            return Err(self.malformed_at(self.pos, "the ZIP64 end record disagrees with the end record"));
        };
        if let Some(member) = dir.matched.iter().position(|m| !m) {
            return Err(ZipLiveError::Directory(ZipDirectoryMismatch::MissingFromDirectory { member }));
        }
        let walked = self.members.len() as u64;
        // without a ZIP64 end record the 16-bit count wraps past 65,535 entries
        let counts = if z64.is_some() {
            total == walked && dir.entries == walked
        } else {
            total == walked % 65_536 && dir.entries == walked
        };
        if !counts {
            return Err(ZipLiveError::Directory(ZipDirectoryMismatch::Count { walked, directory: total }));
        }
        let (volume, _, _) = self.place(self.pos);
        // A single-disk archive cut into byte pieces (`.zip.001`, ...) says disk 0 throughout, its offsets logical
        // already. An Info-ZIP split set (spanning signature, records on later disks) cannot pass for one.
        let byte_split = disk == 0 && cd_disk == 0 && dir.all_disk0 && !self.marker;
        if disk != volume && !byte_split {
            return Err(self.malformed_at(self.pos, "end record's disk number"));
        }
        // The locator must point at the ZIP64 end record read, on the disk that record names (the volume it was read
        // in; disk 0 throughout in a byte split), and count the disks the end record's number implies (0 is taken
        // for a single disk, as the directory reader takes it).
        if let (Some(z), Some((z_disk, z_offset, disks))) = (z64, dir.locator) {
            let points = usize::try_from(z_disk)
                .ok()
                .and_then(|d| self.starts.get(d))
                .and_then(|s| s.checked_add(z_offset))
                .is_some_and(|at| at == z.at);
            let on_disk = if byte_split { z_disk == 0 } else { z_disk == self.place(z.at).0 };
            let disks_ok = u64::from(disks) == u64::from(disk) + 1 || (disk == 0 && disks == 0);
            if !points || z.disk != z_disk || !on_disk || !disks_ok {
                return Err(self.malformed_at(self.pos, "the ZIP64 end locator disagrees with the end records"));
            }
        }
        let cd_past = usize::try_from(cd_disk)
            .ok()
            .and_then(|d| self.lens.get(d).copied().flatten().filter(|_| d + 1 < self.starts.len()))
            .is_some_and(|len| cd_offset >= len);
        if !byte_split && (dir.past_disk || cd_past) {
            return Err(self.malformed_at(self.pos, "a directory offset past the end of its disk"));
        }
        let records_end = dir.records_end.unwrap_or(self.pos);
        let start =
            usize::try_from(cd_disk).ok().and_then(|d| self.starts.get(d)).and_then(|s| s.checked_add(cd_offset));
        if start != Some(dir.start) || records_end - dir.start != cd_size {
            return Err(self.malformed_at(self.pos, "end record's directory size or offset"));
        }
        self.last_volume = Some(volume);
        self.byte_split = Some(byte_split);
        self.pos += END_LEN as u64;
        self.phase = Phase::Done;
        Ok(())
    }
}
