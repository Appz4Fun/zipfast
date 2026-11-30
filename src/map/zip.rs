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

//! The single-disk ZIP walker: the central directory through its range-requesting parser, then each entry's local
//! header (and, for WinZip AES, the salt and verifier at the start of its data).
use super::{
    CipherParams, Got, MapChecks, MapEnd, MapError, MapFormat, MapInput, MapMember, MapMethod, MapOptions, MapPiece,
    MemberMap, OutputMapping, ZipLocalHeader, read,
};
use crate::progressive::{FailureKind, ProgressiveFailure, ProgressiveLimits, Resource, Usage};
use crate::zip::ZipEntry;
use std::ops::Range;
use std::task::{Context, Poll};
use zip_container::{DirectoryError, DirectoryParser, LOCAL_HEADER_LEN, Limits, LocalHeader, local_layout};

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DESCRIPTOR: u16 = 0x0008;
const FLAG_STRONG: u16 = 0x0040;
const METHOD_AES: u16 = 99;
pub(super) const CHUNK: usize = 64 << 10;

enum Phase {
    Start,
    Directory(Box<DirectoryParser<ZipEntry>>),
    Locals { entries: Vec<ZipEntry>, index: usize },
}

pub(super) struct ZipWalker {
    usage: Usage,
    limits: Limits,
    phase: Phase,
    len: u64,
    parked: Option<usize>,
    buffer: Vec<u8>,
    /// Bytes gathered for the current entry: its local header, then its AES prefix.
    scratch: Vec<u8>,
    /// The current entry's local header range and payload range, once parsed.
    local: Option<(std::ops::Range<u64>, std::ops::Range<u64>, LocalHeader)>,
    /// The current entry's local extra field, once read whole.
    local_extra: Option<Vec<u8>>,
    members: Vec<MapMember>,
    /// Each member's local header offset in the joined archive.
    local_starts: Vec<u64>,
    /// Lengths of the volumes of a byte split, which the walk reads as one concatenated volume.
    volumes: Option<Vec<u64>>,
}

/// WinZip AES, decided as the extractor decides it.
fn is_aes(entry: &ZipEntry) -> bool {
    entry.method == METHOD_AES || entry.aes_info.is_some()
}

/// Bytes of the WinZip AES salt and verifier at the start of an AES entry's data, when its extra field is valid.
pub(super) fn aes_prefix(entry: &ZipEntry) -> Option<usize> {
    is_aes(entry).then_some(entry.aes_info).flatten().map(|(strength, _, _)| 4 + 4 * usize::from(strength) + 2)
}

fn malformed(reason: &'static str) -> MapError {
    MapError::Malformed { volume: 0, failure: Box::new(ProgressiveFailure::new(FailureKind::Malformed(reason))) }
}

/// Directory parser limits within the caller's budgets.
pub(crate) fn zip_limits(limits: &ProgressiveLimits) -> Limits {
    let default = Limits::default();
    Limits {
        directory_bytes: default.directory_bytes.min(limits.header_bytes),
        entries: default.entries.min(limits.entries),
        fetched_bytes: default.fetched_bytes.min(limits.header_bytes),
        name_bytes: default.name_bytes.min(limits.name_bytes),
        extra_bytes: default.extra_bytes.min(limits.metadata_bytes),
        comment_bytes: default.comment_bytes.min(limits.metadata_bytes),
        ..default
    }
}

pub(super) fn directory(error: DirectoryError, limits: &Limits) -> MapError {
    match error {
        DirectoryError::Limit(kind) => {
            use zip_container::LimitKind;
            let (resource, limit) = match kind {
                LimitKind::Entries => (Resource::Entries, limits.entries),
                LimitKind::NameBytes => (Resource::NameBytes, limits.name_bytes),
                LimitKind::ExtraBytes => (Resource::MetadataBytes, limits.extra_bytes),
                LimitKind::CommentBytes => (Resource::MetadataBytes, limits.comment_bytes),
                LimitKind::FetchedBytes => (Resource::HeaderBytes, limits.fetched_bytes),
                LimitKind::DirectoryBytes => (Resource::HeaderBytes, limits.directory_bytes),
                LimitKind::RangeBytes => (Resource::ReadChunk, limits.range_bytes),
                LimitKind::WorkUnits => (Resource::HeaderBytes, limits.work_units),
                LimitKind::ScratchBytes => (Resource::HeaderAllocation, limits.directory_bytes),
            };
            // The directory parser reports the budget, not the amount it tried.
            MapError::Limit { resource, limit, attempted: limit.saturating_add(1) }
        }
        DirectoryError::Ownership(zip_container::OwnershipError::LimitExceeded { kind, needed, limit }) => {
            use zip_container::OwnershipKind;
            let resource = match kind {
                OwnershipKind::Entries => Resource::Entries,
                OwnershipKind::NameBytes => Resource::NameBytes,
                OwnershipKind::ExtraBytes | OwnershipKind::CommentBytes => Resource::MetadataBytes,
            };
            MapError::Limit { resource, limit: limit as u64, attempted: needed as u64 }
        }
        DirectoryError::NotZip => MapError::NotArchive,
        DirectoryError::UnsupportedDisk => MapError::Unsupported {
            volume: 0,
            failure: Box::new(ProgressiveFailure::new(FailureKind::Malformed(
                "split ZIP archive volume: map the set from its first volume (.z01)",
            ))),
        },
        DirectoryError::Ownership(_) | DirectoryError::Allocation => MapError::Unsupported {
            volume: 0,
            failure: Box::new(ProgressiveFailure::new(FailureKind::Malformed(
                "ZIP directory exceeds the listing limit",
            ))),
        },
        DirectoryError::MalformedEnd => malformed("central directory size or offset"),
        DirectoryError::MalformedZip64 => malformed("ZIP64 metadata"),
        DirectoryError::EntryCount { .. } => malformed("central directory entry count"),
        DirectoryError::InvalidLocalOffset => malformed("local header offset"),
        DirectoryError::Supply(_) | DirectoryError::Incomplete => malformed("ZIP directory source range"),
        DirectoryError::Parse(_) => malformed("central directory record"),
    }
}

impl ZipWalker {
    pub(super) fn new(usage: Usage, limits: &ProgressiveLimits) -> Self {
        Self {
            usage,
            limits: zip_limits(limits),
            phase: Phase::Start,
            len: 0,
            parked: None,
            buffer: vec![0; CHUNK],
            scratch: Vec::new(),
            local: None,
            local_extra: None,
            members: Vec::new(),
            local_starts: Vec::new(),
            volumes: None,
        }
    }

    /// Reads the archive as the concatenation of volumes of these lengths (a byte split): members get a piece per
    /// volume they cross, and the map counts the volumes.
    pub(super) fn over_volumes(mut self, lens: Vec<u64>) -> Self {
        self.volumes = Some(lens);
        self
    }

    pub(super) fn poll(
        &mut self,
        input: &mut dyn MapInput,
        cx: &mut Context<'_>,
        options: &MapOptions,
    ) -> Poll<Result<MemberMap, MapError>> {
        match self.poll_inner(input, cx, options) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(map)) => Poll::Ready(Ok(map)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Reads up to `want` bytes at `offset` into the buffer. None means pending.
    fn fetch(
        &mut self,
        input: &mut dyn MapInput,
        cx: &mut Context<'_>,
        offset: u64,
        want: usize,
    ) -> Result<Option<usize>, MapError> {
        let n = self.parked.take().unwrap_or_else(|| want.min(self.buffer.len()));
        match read(input, &self.usage, offset, &mut self.buffer[..n], cx).map_err(|e| MapError::from_failure(0, e))? {
            Got::NotYet => {
                self.parked = Some(n);
                Ok(None)
            }
            Got::Hole => Err(MapError::HeaderHole { volume: 0, offset }),
            Got::Eof => Err(malformed("ZIP header past the end of the archive")),
            Got::Filled(count) => Ok(Some(count.min(n))),
        }
    }

    fn poll_inner(
        &mut self,
        input: &mut dyn MapInput,
        cx: &mut Context<'_>,
        options: &MapOptions,
    ) -> Result<Poll<MemberMap>, MapError> {
        loop {
            if options.control.is_canceled() {
                return Err(MapError::Source(Box::new(ProgressiveFailure::new(FailureKind::Canceled))));
            }
            match &mut self.phase {
                Phase::Start => {
                    self.len = input.len();
                    let parser =
                        crate::zip::projected_parser(self.len, self.limits).map_err(|e| directory(e, &self.limits))?;
                    self.phase = Phase::Directory(Box::new(parser));
                }
                Phase::Directory(parser) => {
                    let limits = self.limits;
                    let Some(range) = parser.next_read().map_err(|e| directory(e, &limits))? else {
                        let Phase::Directory(parser) = std::mem::replace(&mut self.phase, Phase::Start) else {
                            unreachable!()
                        };
                        let mut found = parser.finish().map_err(|e| directory(e, &limits))?;
                        crate::zip::relocate_projected(&mut found.entries, found.prefix_shift, self.len, None)
                            .map_err(|_| malformed("local header offset"))?;
                        self.usage
                            .charge(Resource::Entries, found.entries.len() as u64)
                            .and_then(|_| self.usage.charge(Resource::Parts, found.entries.len() as u64))
                            .map_err(|e| MapError::from_failure(0, e))?;
                        self.phase = Phase::Locals { entries: found.entries, index: 0 };
                        continue;
                    };
                    let want = usize::try_from(range.end - range.start).unwrap_or(usize::MAX);
                    let Some(count) = self.fetch(input, cx, range.start, want)? else { return Ok(Poll::Pending) };
                    let Phase::Directory(parser) = &mut self.phase else { unreachable!() };
                    self.usage.charge(Resource::HeaderBytes, count as u64).map_err(|e| MapError::from_failure(0, e))?;
                    parser.supply(range.start, &self.buffer[..count]).map_err(|e| directory(e, &limits))?;
                }
                Phase::Locals { entries, index } => {
                    let Some(entry) = entries.get(*index).cloned() else {
                        return Ok(Poll::Ready(MemberMap {
                            format: MapFormat::Zip,
                            header_encrypted: false,
                            header_cipher: None,
                            complete: true,
                            end: MapEnd::Complete,
                            volumes: self.volumes.as_ref().map_or(1, |v| v.len() as u32),
                            members: std::mem::take(&mut self.members),
                            folders: Vec::new(),
                            seven_zip: None,
                            zip_layout: Some(match &self.volumes {
                                Some(lens) => super::ZipLayout::ByteSplit {
                                    volume_lens: lens.clone(),
                                    local_starts: std::mem::take(&mut self.local_starts),
                                },
                                None => super::ZipLayout::Single,
                            }),
                            end_blocks: Vec::new(),
                            signatures: Vec::new(),
                        }));
                    };
                    let local_at = entry.local_at;
                    let aes_prefix = aes_prefix(&entry);
                    // Gather the local header, then the AES salt and verifier.
                    let (at, want) = match &self.local {
                        None => (local_at + self.scratch.len() as u64, LOCAL_HEADER_LEN - self.scratch.len()),
                        // the local extra field (its WinZip AES field must agree with the directory's)
                        Some((range, _, header)) if self.local_extra.is_none() => {
                            let extra_len = usize::from(header.extra_len);
                            if self.scratch.len() < extra_len {
                                let at = range.start + LOCAL_HEADER_LEN as u64 + u64::from(header.name_len);
                                (at + self.scratch.len() as u64, extra_len - self.scratch.len())
                            } else {
                                self.local_extra = Some(std::mem::take(&mut self.scratch));
                                continue;
                            }
                        }
                        Some((_, payload, _)) => match aes_prefix {
                            Some(prefix) if (self.scratch.len() as u64) < (prefix as u64).min(entry.packed) => {
                                let have = self.scratch.len();
                                (payload.start + have as u64, prefix.min(entry.packed as usize) - have)
                            }
                            _ => {
                                let member = self.member(&entry, aes_prefix)?;
                                self.members.push(member);
                                self.local_starts.push(entry.local_at);
                                self.local = None;
                                self.local_extra = None;
                                self.scratch.clear();
                                let Phase::Locals { index, .. } = &mut self.phase else { unreachable!() };
                                *index += 1;
                                continue;
                            }
                        },
                    };
                    let Some(count) = self.fetch(input, cx, at, want)? else { return Ok(Poll::Pending) };
                    self.usage.charge(Resource::HeaderBytes, count as u64).map_err(|e| MapError::from_failure(0, e))?;
                    self.scratch.extend_from_slice(&self.buffer[..count]);
                    if self.local.is_none() && self.scratch.len() == LOCAL_HEADER_LEN {
                        let header =
                            LocalHeader::parse(&self.scratch).map_err(|_| malformed("local header signature"))?;
                        let layout = local_layout(header, entry.local_at, self.len)
                            .map_err(|_| malformed("local header size"))?;
                        let payload = layout
                            .payload_range(entry.packed, self.len)
                            .map_err(|_| malformed("ZIP entry data past the end of the archive"))?;
                        self.local = Some((entry.local_at..payload.start, payload, header));
                        self.scratch.clear();
                    }
                }
            }
        }
    }

    /// The member's data as pieces: one, or for a byte split the data cut at the volume boundaries. The local header
    /// belongs to the piece holding the start of the data.
    fn cut(&self, packed: Range<u64>, header: Range<u64>) -> Result<Vec<ZipPiece>, MapError> {
        let Some(lens) = &self.volumes else { return Ok(vec![ZipPiece { volume: 0, packed, header }]) };
        let mut pieces = Vec::new();
        let (mut at, mut start) = (packed.start, 0u64);
        for (volume, &len) in lens.iter().enumerate() {
            let end = start + len;
            if at < end && (at < packed.end || pieces.is_empty()) {
                let take = (packed.end - at).min(end - at);
                let first = pieces.is_empty();
                if !first {
                    // Each piece past the first is a part of its own, charged before it is allocated.
                    self.usage.charge(Resource::Parts, 1).map_err(|e| MapError::from_failure(0, e))?;
                }
                let header = if !first {
                    0..0
                } else if header.start >= start {
                    header.start - start..header.end - start
                } else {
                    0..header.end - start
                };
                pieces.push(ZipPiece { volume: volume as u32, packed: at - start..at - start + take, header });
                at += take;
            }
            start = end;
        }
        if pieces.is_empty() {
            // Empty data at the very end of the set.
            let volume = lens.len().saturating_sub(1);
            let start: u64 = lens.iter().take(volume).sum();
            let header = header.start.saturating_sub(start)..header.end.saturating_sub(start);
            pieces.push(ZipPiece { volume: volume as u32, packed: packed.start - start..packed.start - start, header });
        }
        Ok(pieces)
    }

    fn member(&self, entry: &ZipEntry, aes_prefix: Option<usize>) -> Result<MapMember, MapError> {
        let (header, packed, local) = self.local.clone().expect("local header parsed");
        let prefix = aes_prefix.filter(|&prefix| self.scratch.len() == prefix).map(|_| self.scratch.as_slice());
        let local_aes = self.local_extra.as_deref().map(super::zip_live::aes_info);
        let pieces = self.cut(packed, header)?;
        zip_member(&self.usage, self.members.len() as u64, entry, Some(&local), local_aes, prefix, pieces, true)
    }
}

/// One piece of a ZIP member: its packed bytes in one volume, and the part of the local header just before them in
/// that volume (empty at the start of a volume the data continues into).
pub(super) struct ZipPiece {
    pub(super) volume: u32,
    pub(super) packed: Range<u64>,
    pub(super) header: Range<u64>,
}

/// Lists one ZIP member from its directory entry, its local header (None when it could not be read) and the WinZip
/// AES salt and verifier at the start of its data (None when not read in full). `complete` says whether `pieces`
/// cover all of its data.
#[allow(clippy::too_many_arguments)]
pub(super) fn zip_member(
    usage: &Usage,
    ordinal: u64,
    entry: &ZipEntry,
    local: Option<&LocalHeader>,
    local_aes: Option<Option<(u8, u16, u16)>>,
    aes_prefix: Option<&[u8]>,
    pieces: Vec<ZipPiece>,
    complete: bool,
) -> Result<MapMember, MapError> {
    usage
        .charge(
            Resource::MetadataBytes,
            (std::mem::size_of::<MapMember>() + pieces.len() * std::mem::size_of::<MapPiece>() + 2 * entry.name.len())
                as u64,
        )
        .map_err(|e| MapError::from_failure(0, e))?;
    Ok(build_zip_member(ordinal, entry, local, local_aes, aes_prefix, pieces, complete))
}

/// [`zip_member`] without charging the metadata budget: for a caller that charged the member once already and
/// builds it again (the live walk's map snapshots). `local_aes`: the local extra field's WinZip AES field
/// ([`super::zip_live::aes_info`]) when the walk read that extra field, None when it did not.
pub(super) fn build_zip_member(
    ordinal: u64,
    entry: &ZipEntry,
    local: Option<&LocalHeader>,
    local_aes: Option<Option<(u8, u16, u16)>>,
    aes_prefix: Option<&[u8]>,
    pieces: Vec<ZipPiece>,
    complete: bool,
) -> MapMember {
    // As the extractor decides (src/zip.rs): flag bit 0, method 99, or an AES extra field.
    let encrypted = entry.flags & FLAG_ENCRYPTED != 0 || is_aes(entry);
    let method_id = entry.effective_method();
    let stored = method_id == 0;
    // A local header that names another method (AES's 99 included) or other encryption flags than the directory
    // record: which bytes the data is cannot be told, so it maps to no output.
    let local_agrees =
        local.is_none_or(|l| l.method == entry.method && (l.flags ^ entry.flags) & (FLAG_ENCRYPTED | FLAG_STRONG) == 0);
    // Likewise a WinZip AES field of another strength or real method, or on one side only. An AES member whose local
    // extra field was not read is not mapped: its local field could say anything.
    let aes_agrees = match local_aes {
        Some(l) => l.map(|(s, _, m)| (s, m)) == entry.aes_info.map(|(s, _, m)| (s, m)),
        None => !is_aes(entry),
    };
    let local_agrees = local_agrees && aes_agrees;
    let (cipher, mapping) = if !local_agrees {
        (None, OutputMapping::None)
    } else if !encrypted {
        (None, if stored { OutputMapping::Direct } else { OutputMapping::None })
    } else if entry.flags & FLAG_STRONG != 0 {
        (None, OutputMapping::None)
    } else if is_aes(entry) {
        // As the extractor decides: method 99 or an AES extra field. Without a valid extra field (or with data
        // too short for the salt and verifier) nothing is mapped.
        match (entry.aes_info, aes_prefix) {
            (Some((strength, vendor_version, _)), Some(prefix))
                if prefix.len() == 4 + 4 * usize::from(strength) + 2 =>
            {
                let n = prefix.len();
                (
                    Some(CipherParams::WinZipAes {
                        strength,
                        vendor_version,
                        salt: prefix[..n - 2].to_vec(),
                        verifier: [prefix[n - 2], prefix[n - 1]],
                    }),
                    if stored { OutputMapping::Counter { skip: n as u64 } } else { OutputMapping::None },
                )
            }
            _ => (None, OutputMapping::None),
        }
    } else if let Some(local) = local {
        let check =
            if entry.flags & FLAG_DESCRIPTOR != 0 { (local.mod_time >> 8) as u8 } else { (entry.crc32 >> 24) as u8 };
        (
            Some(CipherParams::ZipCrypto { check }),
            if stored { OutputMapping::Sequential { skip: 12 } } else { OutputMapping::None },
        )
    } else {
        (None, OutputMapping::None)
    };
    let crc_known = !(encrypted && is_aes(entry) && matches!(entry.aes_info, Some((_, 2, _))));
    let checks = MapChecks { crc32: crc_known.then_some(entry.crc32), blake2sp: None, keyed: false };
    let size = Some(entry.size);
    let count = pieces.len();
    let mut stream = 0u64;
    let pieces = pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let len = piece.packed.end - piece.packed.start;
            let last = complete && i + 1 == count;
            let mapped = MapPiece {
                volume: piece.volume,
                packed: piece.packed,
                header: piece.header,
                stream_offset: stream,
                out: mapping.out_of(stream..stream + len, size),
                checks: if last { checks } else { MapChecks::default() },
                final_part: last,
            };
            stream += len;
            mapped
        })
        .collect();
    MapMember {
        ordinal,
        raw_name: entry.name.as_bytes().to_vec(),
        name: Some(entry.name.clone()),
        is_dir: entry.is_dir(),
        unpacked_size: size,
        // The declared size; the pieces show what is present.
        packed_size: entry.packed,
        method: if stored { MapMethod::Stored } else { MapMethod::Compressed { id: method_id } },
        mapping,
        solid: false,
        encrypted,
        cipher,
        checks: complete.then_some(checks),
        mtime: entry.mtime.map(|s| (s, entry.nanos)),
        ctime: None,
        atime: None,
        dos_time: None,
        attributes: u64::from(entry.external),
        unix_mode: entry.unix_mode(),
        complete,
        pieces,
        folder: None,
        dictionary: None,
        unpack_version: None,
        zip_local: local.map(|l| ZipLocalHeader {
            version_needed: l.version_needed,
            flags: l.flags,
            method: l.method,
            mod_time: l.mod_time,
            mod_date: l.mod_date,
            crc32: l.crc32,
            packed_size: l.packed_size,
            unpacked_size: l.unpacked_size,
            name_len: l.name_len,
            extra_len: l.extra_len,
        }),
    }
}
