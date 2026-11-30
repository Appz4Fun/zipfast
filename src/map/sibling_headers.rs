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

//! Header bytes of a RAR 4.x, ZIP or 7z volume, planned from the member map and bytes held of the set's other
//! volumes ([`SiblingHeaders`]): see `docs/container-rebuild.md`.
//!
//! Written from the RAR 4.x technote's block layout, PKWARE's APPNOTE (local header, data descriptor, central
//! directory and end records) and 7zFormat.txt (the signature header), and checked against rar, WinRAR, Info-ZIP
//! and 7-Zip output. A plan is a list of [`Fill`]s: bytes at a volume offset with the state they get. Fills whose
//! bytes hold a CRC over volume data ([`CrcNeed`]) are completed by the rebuilder, which can rebuild that data.

use super::rebuild::{ByteState, HeaderDoubt, HeaderGap, HeaderSource, KnownBytes, Missing, Rebuilt, SiblingDoubt};
use super::{MapFormat, MemberMap};
use crate::sevenzip::header::{
    HeaderError, NextHeaderKind, START_HEADER_LEN, verify_next_header, verify_next_header_with_password, volume_spans,
};
use std::ops::Range;

/// Header bytes the caller holds of a set's volumes, to rebuild a RAR 4.x, ZIP or 7z volume's headers from.
#[derive(Clone, Debug, Default)]
pub struct SiblingHeaders<'a> {
    /// The exact length of the volume being rebuilt, when known (par2, yEnc `size=`). It places a ZIP data
    /// descriptor before the volume's end and checks a RAR 4.x end block.
    pub volume_len: Option<u64>,
    /// Bytes held of the set's volumes, by volume and offset: RAR 4.x the starts of other volumes (signature, main
    /// header, file header) and their bytes after their last data (the end block); ZIP the central directory and
    /// end records (any volume, the one rebuilt too) and other members' local headers; 7z the next header's bytes
    /// where they lie in other volumes. A RAR 4.x volume's own bytes are never used for itself.
    pub held: Vec<KnownBytes<'a>>,
    /// RAR 4.x: whether volumes follow the one rebuilt, when its last member ends in it.
    pub more_volumes: Option<bool>,
    /// 7z: the next header's bytes from another copy of the archive (or assembled by the caller). Used only when
    /// they pass the map's signature header (length and CRC).
    pub next_header: Option<&'a [u8]>,
    /// 7z: an encoded next header's packed stream, likewise. Used only when it decodes to the header the encoded
    /// header states ([`crate::sevenzip::header::verify_next_header`]).
    pub encoded_packed: Option<&'a [u8]>,
}

/// A CRC32 the rebuilder computes from the bytes it can rebuild (or that are known).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum CrcNeed {
    /// Of these packed bytes of a volume (a RAR 4.x part's data).
    Data { volume: u32, range: Range<u64> },
    /// Of the volume's bytes `0..end` (a RAR 4.x end block's data CRC).
    Prefix { volume: u32, end: u64 },
}

/// A CRC32 field in a RAR 4.x block (starting at the fill's offset), completed from a [`CrcNeed`]; the block's
/// header CRC (its first two bytes) follows from it. When the need cannot be met, those six bytes get `unmet`.
#[derive(Clone, Debug)]
pub(super) struct CrcPatch {
    pub need: Option<CrcNeed>,
    pub field: usize,
    pub unmet: HeaderGap,
}

/// Header bytes to write at a volume offset, with their state.
#[derive(Clone, Debug)]
pub(super) struct Fill {
    pub at: u64,
    pub bytes: Vec<u8>,
    pub state: ByteState,
    pub crc: Option<CrcPatch>,
}

/// What the planners found.
#[derive(Debug, Default)]
pub(super) struct Plan {
    pub fills: Vec<Fill>,
    pub refusals: Vec<String>,
}

impl Plan {
    fn fill(&mut self, at: u64, bytes: Vec<u8>, state: ByteState) {
        self.fills.push(Fill { at, bytes, state, crc: None });
    }
}

fn rebuilt(source: HeaderSource) -> ByteState {
    ByteState::Rebuilt(Rebuilt::Header(source))
}

fn doubtful(doubt: SiblingDoubt) -> ByteState {
    ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(doubt))))
}

/// The held bytes of `volume` covering `range`, from one held piece.
fn held_at<'a>(held: &[KnownBytes<'a>], volume: u32, range: Range<u64>) -> Option<&'a [u8]> {
    held.iter().filter(|k| k.volume == volume).find_map(|k| {
        let start = range.start.checked_sub(k.offset)?;
        let end = range.end.checked_sub(k.offset)?;
        let (start, end) = (usize::try_from(start).ok()?, usize::try_from(end).ok()?);
        k.bytes.get(start..end)
    })
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Plans the header bytes of volume `volume` from `sib`.
pub(super) fn plan(map: &MemberMap, volume: u32, sib: &SiblingHeaders<'_>, password: Option<&str>) -> Plan {
    match map.format {
        MapFormat::Rar4 => rar4::plan(map, volume, sib),
        MapFormat::Zip => zip::plan(map, volume, sib),
        MapFormat::SevenZip => seven_zip(map, volume, sib, password),
        _ => Plan::default(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// RAR 4.x

mod rar4 {
    use super::*;

    pub(super) const SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
    const BLOCK_MAIN: u8 = 0x73;
    const BLOCK_FILE: u8 = 0x74;
    const BLOCK_END: u8 = 0x7b;
    const MAIN_COMMENT: u16 = 0x0002;
    const MAIN_AUTHENTICITY: u16 = 0x0020;
    const MAIN_PROTECT: u16 = 0x0040;
    const MAIN_PASSWORD: u16 = 0x0080;
    const MAIN_FIRST_VOLUME: u16 = 0x0100;
    const FILE_SPLIT_BEFORE: u16 = 0x0001;
    const FILE_SPLIT_AFTER: u16 = 0x0002;
    const FILE_LARGE: u16 = 0x0100;
    const END_NEXT_VOLUME: u16 = 0x0001;
    const END_DATA_CRC: u16 = 0x0002;
    const END_RESERVED: u16 = 0x0004;
    const END_VOLUME_NUMBER: u16 = 0x0008;
    const END_SKIP_IF_UNKNOWN: u16 = 0x4000;
    const END_DEFAULT: u16 = END_SKIP_IF_UNKNOWN | END_DATA_CRC | END_RESERVED | END_VOLUME_NUMBER;
    /// The fixed part of a file header, before the optional high sizes and the name.
    const FILE_FIXED: usize = 32;

    /// One block header read from held bytes, with its CRC checked: its bytes, type and flags.
    struct Block<'a> {
        bytes: &'a [u8],
        kind: u8,
        flags: u16,
    }

    /// The block at `at` in `volume`, when the held bytes hold all of its header and its CRC is right.
    fn block<'a>(held: &[KnownBytes<'a>], volume: u32, at: u64) -> Option<Block<'a>> {
        let head = held_at(held, volume, at..at.checked_add(7)?)?;
        let size = u64::from(u16::from_le_bytes([head[5], head[6]]));
        if size < 7 {
            return None;
        }
        let bytes = held_at(held, volume, at..at.checked_add(size)?)?;
        if crate::crc32::hash(&bytes[2..]) as u16 != u16::from_le_bytes([bytes[0], bytes[1]]) {
            return None;
        }
        Some(Block { bytes, kind: bytes[2], flags: u16::from_le_bytes([bytes[3], bytes[4]]) })
    }

    /// Whether a block's header (not its data) can be told from held bytes at `at`: the 7 bytes are held.
    fn held_head(held: &[KnownBytes<'_>], volume: u32, at: u64) -> bool {
        at.checked_add(7).is_some_and(|end| held_at(held, volume, at..end).is_some())
    }

    fn seal(bytes: &mut [u8]) {
        let crc = crate::crc32::hash(&bytes[2..]) as u16;
        bytes[..2].copy_from_slice(&crc.to_le_bytes());
    }

    fn end_size(flags: u16) -> usize {
        7 + if flags & END_DATA_CRC != 0 { 4 } else { 0 }
            + if flags & END_VOLUME_NUMBER != 0 { 2 } else { 0 }
            + if flags & END_RESERVED != 0 { 7 } else { 0 }
    }

    /// The pieces in `volume`: (member, piece index), in volume order.
    fn pieces_in(map: &MemberMap, volume: u32) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = map
            .members
            .iter()
            .enumerate()
            .flat_map(|(m, member)| {
                member.pieces.iter().enumerate().filter(|(_, p)| p.volume == volume).map(move |(i, _)| (m, i))
            })
            .collect();
        out.sort_by_key(|&(m, i)| map.members[m].pieces[i].packed.start);
        out
    }

    /// The end of the last data in `volume`.
    fn data_end(map: &MemberMap, volume: u32) -> Option<u64> {
        map.members.iter().flat_map(|m| m.pieces.iter()).filter(|p| p.volume == volume).map(|p| p.packed.end).max()
    }

    pub(super) fn plan(map: &MemberMap, v: u32, sib: &SiblingHeaders<'_>) -> Plan {
        let mut plan = Plan::default();
        let pieces = pieces_in(map, v);
        if pieces.is_empty() {
            plan.refusals.push(format!("the map lists no part in volume {v}"));
            return plan;
        }
        // Other volumes only: a volume's own bytes are held, not rebuilt.
        let held: Vec<KnownBytes<'_>> = sib.held.iter().copied().filter(|k| k.volume != v).collect();
        let first_header =
            pieces.iter().map(|&(m, i)| &map.members[m].pieces[i].header).filter(|h| !h.is_empty()).map(|h| h.start);
        let first_header = first_header.min();

        // RAR 3.0 and later evidence: an end block recording its volume number (it also sets the first volume flag).
        let mut sibling_ends = Vec::new();
        for j in 0..map.volumes {
            if j == v {
                continue;
            }
            let Some(end) = data_end(map, j) else { continue };
            if !held_head(&held, j, end) {
                continue;
            }
            sibling_ends.push((j, block(&held, j, end).map(|b| (b.kind, b.flags, b.bytes.len()))));
        }
        let rar3 = sibling_ends.iter().any(|(_, b)| matches!(b, Some((BLOCK_END, f, _)) if f & END_VOLUME_NUMBER != 0));

        // The main header, from the sibling closest in kind (first volume or not).
        let mut mains: Vec<(u32, Block<'_>)> = held
            .iter()
            .filter(|k| k.offset == 0 && k.bytes.starts_with(SIGNATURE))
            .filter_map(|k| block(&held, k.volume, SIGNATURE.len() as u64).map(|b| (k.volume, b)))
            .filter(|(_, b)| b.kind == BLOCK_MAIN)
            .collect();
        mains.sort_by_key(|(j, _)| (*j == 0) != (v == 0));
        // Every held main header must be the same but for the first volume flag (and so its CRC).
        let normal = |b: &Block<'_>| {
            let mut x = b.bytes[2..].to_vec();
            x[1] &= !(MAIN_FIRST_VOLUME as u8);
            x[2] &= !((MAIN_FIRST_VOLUME >> 8) as u8);
            x
        };
        if mains.windows(2).any(|w| normal(&w[0].1) != normal(&w[1].1)) {
            plan.refusals.push("main header: the siblings' main headers disagree".into());
            mains.clear();
        }
        let mut main_flags = None;
        if let Some((j, main)) = mains.first() {
            main_flags = Some(main.flags);
            let mut bytes = SIGNATURE.to_vec();
            bytes.extend_from_slice(main.bytes);
            let flags = main.flags;
            let mut doubt = None;
            if (*j == 0) != (v == 0) {
                let new = if v == 0 {
                    if !rar3 {
                        doubt = Some(SiblingDoubt::FirstVolumeFlag);
                    }
                    flags | MAIN_FIRST_VOLUME
                } else {
                    // A first volume without the flag is from before RAR 3.0, which sets it nowhere.
                    flags & !MAIN_FIRST_VOLUME
                };
                if flags & MAIN_COMMENT != 0 {
                    doubt = Some(SiblingDoubt::FirstVolumeFlag);
                }
                bytes[SIGNATURE.len() + 3..SIGNATURE.len() + 5].copy_from_slice(&new.to_le_bytes());
                seal(&mut bytes[SIGNATURE.len()..]);
            }
            let main_end = bytes.len() as u64;
            match first_header {
                Some(h) if h < main_end => {
                    plan.refusals.push(format!("main header: the sibling's runs past the first file header at {h}"));
                }
                Some(h) if h == main_end => {
                    let state = doubt.map_or_else(|| rebuilt(HeaderSource::Sibling), doubtful);
                    plan.fill(0, bytes, state);
                }
                // Something lies between the main header and the first file header (a comment, an SFX module before
                // the signature): the layout is not the sibling's.
                _ => plan.fill(0, bytes, doubtful(SiblingDoubt::Layout)),
            }
        }
        if main_flags.is_some_and(|f| f & MAIN_PASSWORD != 0) {
            plan.fills.clear();
            plan.refusals.push("encrypted headers (-hp)".into());
            return plan;
        }

        // The file headers, each from another part of its member.
        for &(m, i) in &pieces {
            let member = &map.members[m];
            let p = &member.pieces[i];
            if p.header.is_empty() {
                continue;
            }
            // Every held part's header must give the same bytes.
            let built: Vec<Result<Fill, String>> = member
                .pieces
                .iter()
                .filter(|q| q.volume != v && !q.header.is_empty())
                .filter_map(|q| block(&held, q.volume, q.header.start).map(|b| file_header(member, p, q, &b)))
                .collect();
            let mut fills = Vec::new();
            let mut refused = false;
            for b in built {
                match b {
                    Ok(fill) => fills.push(fill),
                    Err(why) => {
                        plan.refusals.push(format!("file header of member {m}: {why}"));
                        refused = true;
                    }
                }
            }
            if fills.windows(2).any(|w| w[0].bytes != w[1].bytes) {
                plan.refusals.push(format!("file header of member {m}: the siblings' headers disagree"));
            } else if !refused && let Some(fill) = fills.into_iter().next() {
                plan.fills.push(fill);
            }
        }

        // The end block, right after the last data.
        let Some(end) = data_end(map, v) else { return plan };
        if main_flags.is_some_and(|f| f & (MAIN_PROTECT | MAIN_AUTHENTICITY) != 0) {
            plan.refusals.push("end block: a recovery record or authenticity block follows the data".into());
            return plan;
        }
        // Every sibling's end block must carry the same flags (but for "more volumes").
        let template = sibling_ends.iter().find_map(|(_, b)| *b);
        let same = |b: &Option<(u8, u16, usize)>| {
            b.map(|(k, f, n)| (k, f & !END_NEXT_VOLUME, n)) == template.map(|(k, f, n)| (k, f & !END_NEXT_VOLUME, n))
        };
        if !sibling_ends.iter().all(|(_, b)| same(b)) {
            plan.refusals.push("end block: the siblings' end blocks disagree".into());
            return plan;
        }
        let (flags, assumed) = match template {
            Some((BLOCK_END, flags, size)) => {
                let flags = flags & !END_NEXT_VOLUME;
                if size != end_size(flags) {
                    plan.refusals.push(format!("end block: a sibling's is {size} bytes with flags {flags:#06x}"));
                    return plan;
                }
                (flags, false)
            }
            Some((kind, _, _)) => {
                plan.refusals.push(format!("end block: a sibling holds a block of type {kind:#04x} after its data"));
                return plan;
            }
            None if !sibling_ends.is_empty() => {
                plan.refusals.push("end block: a sibling's bytes after its data are not a block".into());
                return plan;
            }
            None => (END_DEFAULT, true),
        };
        let last = pieces.iter().map(|&(m, i)| &map.members[m].pieces[i]).max_by_key(|p| p.packed.end);
        let continues = last.is_some_and(|p| !p.final_part);
        let (more, more_doubt) = if continues {
            (true, None)
        } else if let Some(more) = sib.more_volumes {
            (more, None)
        } else if map.complete {
            (v + 1 < map.volumes, None)
        } else {
            (false, Some(SiblingDoubt::MoreVolumes))
        };
        let size = end_size(flags);
        let mut bytes = vec![0u8; size];
        bytes[2] = BLOCK_END;
        let flags = if more { flags | END_NEXT_VOLUME } else { flags };
        bytes[3..5].copy_from_slice(&flags.to_le_bytes());
        bytes[5..7].copy_from_slice(&(size as u16).to_le_bytes());
        let mut at = 7;
        let mut patch = None;
        if flags & END_DATA_CRC != 0 {
            patch = Some(CrcPatch {
                need: Some(CrcNeed::Prefix { volume: v, end }),
                field: at,
                unmet: HeaderGap::NeedsData,
            });
            at += 4;
        }
        if flags & END_VOLUME_NUMBER != 0 {
            let Ok(number) = u16::try_from(v) else {
                plan.refusals.push(format!("end block: volume {v} does not fit RAR 4.x's 16 bits"));
                return plan;
            };
            bytes[at..at + 2].copy_from_slice(&number.to_le_bytes());
        }
        seal(&mut bytes);
        let fits = sib.volume_len.is_none_or(|len| end.checked_add(size as u64) == Some(len));
        let doubt = if !fits {
            Some(SiblingDoubt::VolumeLength)
        } else {
            more_doubt.or(assumed.then_some(SiblingDoubt::Layout))
        };
        let state = doubt.map_or_else(|| rebuilt(HeaderSource::Sibling), doubtful);
        plan.fills.push(Fill { at: end, bytes, state, crc: patch });
        plan
    }

    /// Part `p`'s file header from part `q`'s (`t`): the same header but for the split flags, the packed size and
    /// the CRC (the part's packed bytes, or the whole file's in the last part).
    fn file_header(
        member: &super::super::MapMember,
        p: &super::super::MapPiece,
        q: &super::super::MapPiece,
        t: &Block<'_>,
    ) -> Result<Fill, String> {
        if t.kind != BLOCK_FILE {
            return Err(format!("the sibling's block at {} is of type {:#04x}", q.header.start, t.kind));
        }
        let len = t.bytes.len();
        if len as u64 != p.header.end - p.header.start || len as u64 != q.header.end - q.header.start {
            return Err("its size differs from the sibling's".into());
        }
        let large = t.flags & FILE_LARGE != 0;
        if len < if large { FILE_FIXED + 8 } else { FILE_FIXED } {
            return Err("the sibling's header is shorter than its fields".into());
        }
        let name_at = if large { FILE_FIXED + 8 } else { FILE_FIXED };
        let name_len = usize::from(le16(t.bytes, 26).ok_or("cut")?);
        let name = t.bytes.get(name_at..name_at.saturating_add(name_len)).ok_or("its name runs past the header")?;
        if name != member.raw_name.as_slice() {
            return Err("the sibling's name differs from the map's".into());
        }
        // The fields the map read from this member's own headers must agree.
        let unpacked_low = le32(t.bytes, 11).map(u64::from);
        let unpacked_high = if large { le32(t.bytes, 36).map(u64::from) } else { Some(0) };
        let unpacked = unpacked_low.zip(unpacked_high).map(|(l, h)| h << 32 | l);
        let method = match member.method {
            super::super::MapMethod::Stored => Some(0x30),
            super::super::MapMethod::Compressed { id } => u8::try_from(id).ok(),
            _ => None,
        };
        let salt_at = name_at + name_len;
        let salt_ok = match &member.cipher {
            Some(super::super::CipherParams::Rar4 { salt }) => {
                t.flags & 0x0400 != 0 && t.bytes.get(salt_at..salt_at + 8) == Some(salt.as_slice())
            }
            _ => true,
        };
        let agrees = member.unpacked_size.is_none_or(|u| Some(u) == unpacked)
            && member.dos_time.is_none_or(|d| le32(t.bytes, 20) == Some(d))
            && member.unpack_version.is_none_or(|u| t.bytes.get(24) == Some(&u))
            && method.is_none_or(|m| t.bytes.get(25) == Some(&m))
            && le32(t.bytes, 28).map(u64::from) == Some(member.attributes)
            && salt_ok;
        if !agrees {
            return Err("the sibling's header differs from the map's member".into());
        }
        let mut bytes = t.bytes.to_vec();
        let mut flags = t.flags & !(FILE_SPLIT_BEFORE | FILE_SPLIT_AFTER);
        if p.stream_offset > 0 {
            flags |= FILE_SPLIT_BEFORE;
        }
        if !p.final_part {
            flags |= FILE_SPLIT_AFTER;
        }
        bytes[3..5].copy_from_slice(&flags.to_le_bytes());
        let packed = p.packed.end - p.packed.start;
        bytes[7..11].copy_from_slice(&(packed as u32).to_le_bytes());
        if large {
            bytes[32..36].copy_from_slice(&((packed >> 32) as u32).to_le_bytes());
        } else if packed > u64::from(u32::MAX) {
            return Err("its packed size needs the high size field the sibling lacks".into());
        }
        // The part's CRC: the whole file's in the last part, else the part's packed bytes'.
        let known = if p.final_part { member.checks.and_then(|c| c.crc32) } else { p.checks.crc32 };
        bytes[16..20].copy_from_slice(&known.unwrap_or(0).to_le_bytes());
        let patch = match known {
            Some(_) => None,
            None if p.final_part => Some(CrcPatch { need: None, field: 16, unmet: HeaderGap::NoSource }),
            None => Some(CrcPatch {
                need: Some(CrcNeed::Data { volume: p.volume, range: p.packed.clone() }),
                field: 16,
                unmet: HeaderGap::NeedsData,
            }),
        };
        seal(&mut bytes);
        Ok(Fill { at: p.header.start, bytes, state: rebuilt(HeaderSource::Sibling), crc: patch })
    }
}

/// Completes a RAR 4.x block's CRC32 field and its header CRC.
pub(super) fn patch_crc(bytes: &mut [u8], field: usize, crc: u32) {
    if let Some(f) = bytes.get_mut(field..field.saturating_add(4)) {
        f.copy_from_slice(&crc.to_le_bytes());
    }
    if bytes.len() >= 2 {
        let head = crate::crc32::hash(&bytes[2..]) as u16;
        bytes[..2].copy_from_slice(&head.to_le_bytes());
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ZIP

mod zip {
    use super::*;

    const LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
    const CENTRAL_SIG: [u8; 4] = *b"PK\x01\x02";
    const END_SIG: [u8; 4] = *b"PK\x05\x06";
    const LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
    const END64_SIG: [u8; 4] = *b"PK\x06\x06";
    const SPAN_SIG: [u8; 4] = *b"PK\x07\x08";
    const LOCAL_LEN: usize = 30;
    const CENTRAL_LEN: usize = 46;
    const FLAG_DESCRIPTOR: u16 = 0x0008;
    /// Extra fields a writer stores alike in the local header and the directory: WinZip AES, Info-ZIP Unicode path.
    const SAME_EXTRA: [u16; 2] = [0x9901, 0x7075];
    /// ZIP64 extended information.
    const ZIP64_EXTRA: u16 = 0x0001;

    /// One central directory record.
    struct Central<'a> {
        record: &'a [u8],
        name: &'a [u8],
        extra: &'a [u8],
    }

    impl Central<'_> {
        fn flags(&self) -> u16 {
            le16(self.record, 8).unwrap_or(0)
        }
        fn zip64(&self) -> bool {
            extra_ids(self.extra).contains(&ZIP64_EXTRA)
                || le32(self.record, 20) == Some(u32::MAX)
                || le32(self.record, 24) == Some(u32::MAX)
        }
        /// The crc, compressed and uncompressed sizes as 64-bit values (from the ZIP64 extra field where the
        /// record's fields are saturated).
        fn values(&self) -> Option<(u32, u64, u64)> {
            let crc = le32(self.record, 16)?;
            let mut csize = u64::from(le32(self.record, 20)?);
            let mut usize_ = u64::from(le32(self.record, 24)?);
            if let Some(z) = extra_field(self.extra, ZIP64_EXTRA) {
                let mut at = 0;
                if usize_ == u64::from(u32::MAX) {
                    usize_ = le64(z, at)?;
                    at += 8;
                }
                if csize == u64::from(u32::MAX) {
                    csize = le64(z, at)?;
                }
            }
            Some((crc, csize, usize_))
        }
    }

    fn extra_fields(extra: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while let (Some(id), Some(len)) = (le16(extra, at), le16(extra, at + 2)) {
            let Some(data) = extra.get(at + 4..at + 4 + usize::from(len)) else { break };
            out.push((id, data));
            at += 4 + usize::from(len);
        }
        out
    }

    fn extra_ids(extra: &[u8]) -> Vec<u16> {
        extra_fields(extra).into_iter().map(|(id, _)| id).collect()
    }

    fn extra_field(extra: &[u8], id: u16) -> Option<&[u8]> {
        extra_fields(extra).into_iter().find(|(i, _)| *i == id).map(|(_, d)| d)
    }

    /// The central directory found in held bytes: its records and where it lies (volume, offset range).
    struct Directory<'a> {
        records: Vec<Central<'a>>,
        volume: u32,
        at: Range<u64>,
    }

    /// Finds the end of central directory record in a held piece and the directory before it, whole.
    fn directory<'a>(held: &[KnownBytes<'a>]) -> Option<Directory<'a>> {
        for k in held {
            let b = k.bytes;
            let Some(mut pos) = b.len().checked_sub(22) else { continue };
            loop {
                if b[pos..pos + 4] == END_SIG
                    && let Some(dir) = directory_before(k, pos)
                {
                    return Some(dir);
                }
                if pos == 0 || b.len() - pos > 22 + 0xffff {
                    break;
                }
                pos -= 1;
            }
        }
        None
    }

    fn directory_before<'a>(k: &KnownBytes<'a>, eocd: usize) -> Option<Directory<'a>> {
        let b = k.bytes;
        let comment = usize::from(le16(b, eocd + 20)?);
        if eocd + 22 + comment > b.len() {
            return None;
        }
        let mut entries = u64::from(le16(b, eocd + 10)?);
        let mut size = u64::from(le32(b, eocd + 12)?);
        let mut cd_end = eocd;
        if eocd >= 20 && b[eocd - 20..eocd - 16] == LOCATOR_SIG {
            // ZIP64: the ZIP64 end record ends where the locator starts.
            let locator = eocd - 20;
            let rec = (0..locator.saturating_sub(55)).rev().take(1 << 16).find(|&r| {
                b[r..r + 4] == END64_SIG
                    && le64(b, r + 4).and_then(|s| usize::try_from(s).ok()).and_then(|s| r.checked_add(12 + s))
                        == Some(locator)
            })?;
            entries = le64(b, rec + 32)?;
            size = le64(b, rec + 40)?;
            cd_end = rec;
        }
        let start = cd_end.checked_sub(usize::try_from(size).ok()?)?;
        if entries > size / CENTRAL_LEN as u64 {
            return None;
        }
        let cd = &b[start..cd_end];
        let mut records = Vec::with_capacity(entries as usize);
        let mut at = 0usize;
        for _ in 0..entries {
            let record = cd.get(at..at + CENTRAL_LEN)?;
            if record[..4] != CENTRAL_SIG {
                return None;
            }
            let n = usize::from(le16(record, 28)?);
            let e = usize::from(le16(record, 30)?);
            let c = usize::from(le16(record, 32)?);
            let name = cd.get(at + CENTRAL_LEN..at + CENTRAL_LEN + n)?;
            let extra = cd.get(at + CENTRAL_LEN + n..at + CENTRAL_LEN + n + e)?;
            records.push(Central { record, name, extra });
            at = at.checked_add(CENTRAL_LEN + n + e + c)?;
        }
        if at != cd.len() {
            return None;
        }
        let offset = k.offset.checked_add(start as u64)?;
        Some(Directory { records, volume: k.volume, at: offset..offset + size })
    }

    /// How a local header's CRC and size fields read when the entry has a data descriptor.
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Described {
        Zeros,
        Values,
    }

    /// A local header from a directory record: its bytes, and the byte ranges (within them) that are not certain.
    struct Local {
        bytes: Vec<u8>,
        /// (range in `bytes`, doubt)
        doubts: Vec<(Range<usize>, SiblingDoubt)>,
    }

    /// The local header of record `c` with `extra_len` bytes of extra field, as far as the record gives it.
    fn local(c: &Central<'_>, extra_len: usize, described: Option<Described>) -> Option<Local> {
        let r = c.record;
        let mut bytes = Vec::with_capacity(LOCAL_LEN + c.name.len() + extra_len);
        bytes.extend_from_slice(&LOCAL_SIG);
        bytes.extend_from_slice(&r[6..16]); // version needed, flags, method, time, date
        let mut doubts = Vec::new();
        let zip64 = c.zip64();
        let (crc, csize, usize_) = c.values()?;
        if c.flags() & FLAG_DESCRIPTOR != 0 {
            match described {
                Some(Described::Values) => {
                    bytes.extend_from_slice(&r[16..28]);
                }
                Some(Described::Zeros) => bytes.extend_from_slice(&[0; 12]),
                None => {
                    bytes.extend_from_slice(&[0; 12]);
                    doubts.push((14..26, SiblingDoubt::Descriptor));
                }
            }
        } else {
            bytes.extend_from_slice(&crc.to_le_bytes());
            if zip64 {
                bytes.extend_from_slice(&[0xff; 8]);
                doubts.push((18..26, SiblingDoubt::Zip64));
            } else {
                bytes.extend_from_slice(&r[20..28]);
            }
        }
        bytes.extend_from_slice(&(c.name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(extra_len as u16).to_le_bytes());
        bytes.extend_from_slice(c.name);
        if extra_len > 0 {
            // The local extra field from the directory's: ZIP64 with both sizes, the others as they are.
            let mut extra = Vec::new();
            let mut same = true;
            for (id, data) in extra_fields(c.extra) {
                if id == ZIP64_EXTRA {
                    extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
                    extra.extend_from_slice(&16u16.to_le_bytes());
                    extra.extend_from_slice(&usize_.to_le_bytes());
                    extra.extend_from_slice(&csize.to_le_bytes());
                    same = false;
                } else {
                    extra.extend_from_slice(&id.to_le_bytes());
                    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
                    extra.extend_from_slice(data);
                    same &= SAME_EXTRA.contains(&id);
                }
            }
            let at = bytes.len();
            if extra.len() == extra_len {
                bytes.extend_from_slice(&extra);
                if !same {
                    doubts.push((at..at + extra_len, SiblingDoubt::LocalExtra));
                }
            } else {
                return Some(Local { bytes, doubts }).map(|mut l| {
                    l.bytes.resize(at + extra_len, 0);
                    l.doubts.push((at..at + extra_len, SiblingDoubt::LocalExtra));
                    l
                });
            }
        }
        Some(Local { bytes, doubts })
    }

    /// Whether record `c` says what the map read from the directory about `member`: its sizes, CRC, method,
    /// encryption, attributes and (on a set of disks) where its local header starts.
    fn agrees(c: &Central<'_>, member: &super::super::MapMember, byte_split: bool) -> bool {
        let Some((crc, csize, usize_)) = c.values() else { return false };
        let method = le16(c.record, 10).unwrap_or(0);
        let method_ok = match member.method {
            super::super::MapMethod::Stored => method == 0 || method == 99,
            super::super::MapMethod::Compressed { id } => method == id || method == 99,
            _ => false,
        };
        let crc_ok = member.checks.and_then(|k| k.crc32).is_none_or(|k| k == crc);
        // On a set of disks the record names the local header's disk and offset; a byte split's offsets are the
        // joined archive's.
        let local_ok = byte_split
            || member.pieces.first().is_some_and(|p| {
                let disk = le16(c.record, 34).map(u32::from);
                let at = le32(c.record, 42).map(u64::from);
                let wide = at == Some(u64::from(u32::MAX)) || disk == Some(0xffff);
                wide || (disk == Some(p.volume) && at == Some(p.header.start))
            });
        member.unpacked_size == Some(usize_)
            && member.packed_size == csize
            && crc_ok
            && method_ok
            && (c.flags() & 1 == 0 || member.encrypted)
            && le32(c.record, 38).map(u64::from) == Some(member.attributes)
            && local_ok
    }

    /// The directory record of each member, by ordinal and name.
    /// Whether record `c` names `name`: its name field, or its Info-ZIP Unicode path (version 1, CRC32 of the name
    /// field, then the UTF-8 path), as the map decodes it.
    fn names(c: &Central<'_>, name: &[u8]) -> bool {
        c.name == name
            || extra_field(c.extra, 0x7075).is_some_and(|u| {
                u.first() == Some(&1) && le32(u, 1) == Some(crate::crc32::hash(c.name)) && u.get(5..) == Some(name)
            })
    }

    /// The directory record of each member, by ordinal and name.
    fn records_of<'d, 'a>(map: &MemberMap, dir: &'d Directory<'a>) -> Vec<Option<&'d Central<'a>>> {
        map.members
            .iter()
            .map(|m| {
                let by_ordinal = usize::try_from(m.ordinal).ok().and_then(|i| dir.records.get(i));
                by_ordinal.filter(|c| names(c, &m.raw_name)).or_else(|| {
                    let mut named = dir.records.iter().filter(|c| names(c, &m.raw_name));
                    let first = named.next();
                    if named.next().is_some() { None } else { first }
                })
            })
            .collect()
    }

    pub(super) fn plan(map: &MemberMap, v: u32, sib: &SiblingHeaders<'_>) -> Plan {
        let mut plan = Plan::default();
        let Some(dir) = directory(&sib.held) else {
            plan.refusals.push("no central directory in the held bytes".into());
            return plan;
        };
        let records = records_of(map, &dir);
        let byte_split = map.volumes > 1 && dir.records.iter().all(|c| le16(c.record, 34) == Some(0));
        let full_header = |m: usize| -> Option<(u32, Range<u64>, &Central<'_>)> {
            let c = records[m]?;
            let p = map.members[m].pieces.first()?;
            let len = usize::try_from(p.header.end.saturating_sub(p.header.start)).ok()?;
            // a header at the start of a later volume may have begun in the volume before
            let whole = p.header.start > 0 || p.volume == 0;
            (whole && len >= LOCAL_LEN + c.name.len()).then(|| (p.volume, p.header.clone(), c))
        };
        // Evidence from other members' held local headers: do the fixed fields match the directory's, and how does
        // the writer fill a described entry's CRC and sizes.
        let mut mismatch = false;
        let mut described: Option<Option<Described>> = None;
        for m in 0..map.members.len() {
            let Some((vol, header, c)) = full_header(m) else { continue };
            if vol == v {
                continue;
            }
            let Some(real) = held_at(&sib.held, vol, header.clone()) else { continue };
            let extra_len = real.len() - LOCAL_LEN - c.name.len();
            let Some(guess) = local(c, extra_len, Some(Described::Zeros)) else { continue };
            let fixed = |a: &[u8], b: &[u8]| {
                a[..14] == b[..14] && a[26..LOCAL_LEN + c.name.len()] == b[26..LOCAL_LEN + c.name.len()]
            };
            if !fixed(&guess.bytes, real) {
                mismatch = true;
            }
            if c.flags() & FLAG_DESCRIPTOR != 0 {
                let seen = if real[14..26] == [0; 12] {
                    Some(Described::Zeros)
                } else if real[14..26] == c.record[16..28] {
                    Some(Described::Values)
                } else {
                    None
                };
                described = match described {
                    None => Some(seen),
                    Some(prev) if prev == seen => Some(prev),
                    Some(_) => Some(None),
                };
            }
        }
        let described = described.flatten();

        // Where structures start in this volume, to bound a data descriptor.
        let mut starts: Vec<u64> = map
            .members
            .iter()
            .filter_map(|m| m.pieces.first())
            .filter(|p| p.volume == v && !p.header.is_empty())
            .map(|p| p.header.start)
            .collect();
        if dir.volume == v {
            starts.push(dir.at.start);
        }
        starts.extend(sib.volume_len);
        starts.sort_unstable();

        // A split set's first volume starts with the spanning signature.
        if v == 0 && map.volumes > 1 && starts.first() == Some(&4) {
            plan.fill(0, SPAN_SIG.to_vec(), rebuilt(HeaderSource::Fixed));
        }

        for (m, member) in map.members.iter().enumerate() {
            let Some(c) = records[m] else { continue };
            // the local header
            if let Some((vol, header, _)) = full_header(m)
                && vol == v
            {
                let extra_len = (header.end - header.start) as usize - LOCAL_LEN - c.name.len();
                if extra_len > usize::from(u16::MAX) {
                    plan.refusals.push(format!("local header of member {m}: longer than a local header can be"));
                } else if !agrees(c, member, byte_split) {
                    plan.refusals
                        .push(format!("local header of member {m}: the directory record differs from the map"));
                } else if let Some(l) = local(c, extra_len, described) {
                    let base =
                        if mismatch { doubtful(SiblingDoubt::LocalFields) } else { rebuilt(HeaderSource::Directory) };
                    // the certain bytes around the doubted ones, then the doubted ones
                    let mut at = 0usize;
                    let mut doubts = l.doubts.clone();
                    doubts.sort_by_key(|(r, _)| r.start);
                    for (r, _) in &doubts {
                        if r.start > at {
                            plan.fill(header.start + at as u64, l.bytes[at..r.start].to_vec(), base.clone());
                        }
                        at = at.max(r.end);
                    }
                    if at < l.bytes.len() {
                        plan.fill(header.start + at as u64, l.bytes[at..].to_vec(), base);
                    }
                    for (r, doubt) in doubts {
                        plan.fill(header.start + r.start as u64, l.bytes[r].to_vec(), doubtful(doubt));
                    }
                }
            }
            // the data descriptor
            if c.flags() & FLAG_DESCRIPTOR == 0 {
                continue;
            }
            let Some(last) = member.pieces.last().filter(|p| p.volume == v && p.final_part) else { continue };
            let Some((crc, csize, usize_)) = c.values() else { continue };
            let start = last.packed.end;
            // The descriptor's length shows whether it is signed and whether its sizes are 8 bytes (ZIP64).
            let gap = starts.iter().find(|&&s| s >= start).map(|s| s - start);
            let narrow_fits = csize <= u64::from(u32::MAX) && usize_ <= u64::from(u32::MAX);
            let (signed, wide, certain) = match gap {
                Some(12) if narrow_fits => (false, false, true),
                Some(16) if narrow_fits => (true, false, true),
                Some(20) => (false, true, true),
                Some(24) => (true, true, true),
                _ => (true, c.zip64() || !narrow_fits, false),
            };
            let mut bytes = Vec::with_capacity(24);
            if signed {
                bytes.extend_from_slice(&SPAN_SIG);
            }
            bytes.extend_from_slice(&crc.to_le_bytes());
            if wide {
                bytes.extend_from_slice(&csize.to_le_bytes());
                bytes.extend_from_slice(&usize_.to_le_bytes());
            } else {
                bytes.extend_from_slice(&(csize as u32).to_le_bytes());
                bytes.extend_from_slice(&(usize_ as u32).to_le_bytes());
            }
            let state =
                if certain { rebuilt(HeaderSource::Directory) } else { doubtful(SiblingDoubt::DescriptorLayout) };
            plan.fill(start, bytes, state);
        }
        plan
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 7z

/// The archive bytes `range`, assembled from held pieces of the set's volumes.
fn gather(held: &[KnownBytes<'_>], lens: &[u64], range: Range<u64>) -> Option<Vec<u8>> {
    let spans = volume_spans(range.clone(), lens).ok()?;
    let mut out = Vec::with_capacity(usize::try_from(range.end - range.start).ok()?);
    for s in spans {
        out.extend_from_slice(held_at(held, u32::try_from(s.volume).ok()?, s.range)?);
    }
    (out.len() as u64 == range.end - range.start).then_some(out)
}

fn place(plan: &mut Plan, lens: &[u64], v: u32, range: Range<u64>, bytes: &[u8], state: &ByteState) {
    let Ok(spans) = volume_spans(range.clone(), lens) else { return };
    for s in spans.into_iter().filter(|s| s.volume as u64 == u64::from(v)) {
        // the span's offset within `bytes`: the archive offset of the volume's start plus the span's, less the range's
        let base: u64 = lens[..s.volume].iter().sum();
        let from = (base + s.range.start - range.start) as usize;
        let to = from + (s.range.end - s.range.start) as usize;
        plan.fill(s.range.start, bytes[from..to].to_vec(), state.clone());
    }
}

fn seven_zip(map: &MemberMap, v: u32, sib: &SiblingHeaders<'_>, password: Option<&str>) -> Plan {
    let mut plan = Plan::default();
    let Some(layout) = &map.seven_zip else {
        plan.refusals.push("the map holds no 7z signature header".into());
        return plan;
    };
    let start = layout.start;
    let lens = &layout.volume_lens;
    if v == 0 {
        let mut bytes = Vec::with_capacity(START_HEADER_LEN);
        bytes.extend_from_slice(&crate::sevenzip::header::SIGNATURE);
        bytes.extend_from_slice(&[start.major, start.minor]);
        bytes.extend_from_slice(&start.start_header_crc.to_le_bytes());
        bytes.extend_from_slice(&start.next_header_offset.to_le_bytes());
        bytes.extend_from_slice(&start.next_header_size.to_le_bytes());
        bytes.extend_from_slice(&start.next_header_crc.to_le_bytes());
        if start.check_seal().is_ok() {
            plan.fill(0, bytes, rebuilt(HeaderSource::Map));
        }
    }
    let Ok(next) = start.next_header() else { return plan };
    let limits = crate::progressive::ProgressiveLimits::default();
    if next.is_empty() || next.end - next.start > limits.header_bytes {
        return plan;
    }
    let touches = |range: &Range<u64>| {
        volume_spans(range.clone(), lens).is_ok_and(|s| s.iter().any(|s| s.volume as u64 == u64::from(v)))
    };
    let encoded_range = |kind: &NextHeaderKind| match kind {
        NextHeaderKind::Encoded(e) => Some(e.packed.clone()),
        _ => None,
    };
    // Candidates for the next header: the caller's, then the held volumes'.
    let candidates: Vec<Vec<u8>> =
        sib.next_header.map(<[u8]>::to_vec).into_iter().chain(gather(&sib.held, lens, next.clone())).collect();
    if candidates.is_empty() {
        if touches(&next) {
            plan.refusals.push("next header: not held".into());
        }
        return plan;
    }
    let mut refusals = Vec::new();
    for bytes in candidates {
        let kind = match start.check_next_header_with(&bytes, limits.clone()) {
            Ok(kind) => kind,
            Err(e) => {
                refusals.push(format!("next header: {e}"));
                continue;
            }
        };
        if touches(&next) {
            place(&mut plan, lens, v, next.clone(), &bytes, &rebuilt(HeaderSource::Verified));
        }
        let Some(packed_range) = encoded_range(&kind) else { return plan };
        if !touches(&packed_range) {
            return plan;
        }
        let packed: Vec<Vec<u8>> = sib
            .encoded_packed
            .map(<[u8]>::to_vec)
            .into_iter()
            .chain(gather(&sib.held, lens, packed_range.clone()))
            .collect();
        for p in &packed {
            let verified = match password {
                Some(pw) => verify_next_header_with_password(&start, &bytes, Some(p), limits.clone(), pw),
                None => verify_next_header(&start, &bytes, Some(p), limits.clone()),
            };
            match verified {
                Ok(_) => {
                    // The decode proves the bytes it depends on. An LZMA decoder ignores the stream's first byte and
                    // may not read its last few; under 7zAES a change in the last two cipher blocks reaches only
                    // those.
                    let encrypted = matches!(&kind, NextHeaderKind::Encoded(e) if e.encrypted);
                    let n = packed_range.end - packed_range.start;
                    let head = if encrypted { 0 } else { 1.min(n) };
                    let tail = (if encrypted { 32 } else { 8 }).min(n - head);
                    let a = packed_range.start + head;
                    let b = packed_range.end - tail;
                    let unused = doubtful(SiblingDoubt::UnusedBytes);
                    let verified = rebuilt(HeaderSource::Verified);
                    for (range, state) in
                        [(packed_range.start..a, &unused), (a..b, &verified), (b..packed_range.end, &unused)]
                    {
                        if range.start < range.end {
                            let from = (range.start - packed_range.start) as usize;
                            let to = (range.end - packed_range.start) as usize;
                            place(&mut plan, lens, v, range, &p[from..to], state);
                        }
                    }
                    return plan;
                }
                Err(HeaderError::EncryptedHeader) => {
                    let ok = matches!(&kind, NextHeaderKind::Encoded(e) if e.check_packed(p).is_ok());
                    if ok {
                        place(&mut plan, lens, v, packed_range.clone(), p, &doubtful(SiblingDoubt::Unverified));
                    }
                }
                Err(e) => plan.refusals.push(format!("encoded header: {e}")),
            }
        }
        if packed.is_empty() {
            plan.refusals.push("encoded header's packed stream: not held".into());
        }
        return plan;
    }
    plan.refusals.extend(refusals);
    plan
}
