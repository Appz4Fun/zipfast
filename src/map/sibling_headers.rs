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
    /// The exact length of the volume being rebuilt, when known (par2, yEnc `size=`). It places a RAR 4.x end block,
    /// and a ZIP data descriptor at the end of a spanned volume whose next volume's held first bytes are a local
    /// header or directory record (never in a byte split, whose volume ends are no structure boundaries).
    pub volume_len: Option<u64>,
    /// Bytes held of the set's volumes, by volume and offset: RAR 4.x the starts of other volumes (signature, main
    /// header, file header) and their bytes after their last data (the end block); ZIP the central directory and
    /// end records (any volume, the one rebuilt too) and other members' local headers; 7z the next header's bytes
    /// where they lie in other volumes. A RAR 4.x volume's own bytes are never used for itself.
    pub held: Vec<KnownBytes<'a>>,
    /// RAR 4.x: whether volumes follow the one rebuilt, when its last member ends in it.
    pub more_volumes: Option<bool>,
    /// 7z: the next header's bytes from another copy of the archive (or assembled by the caller). Used only when
    /// they pass the map's signature header (length and CRC), and then doubted ([`SiblingDoubt::Donor`]) unless
    /// [`Self::donor_confirmed`].
    pub next_header: Option<&'a [u8]>,
    /// 7z: an encoded next header's packed stream, likewise. Used only when it decodes to the header the encoded
    /// header states ([`crate::sevenzip::header::verify_next_header`]), and then doubted unless confirmed.
    pub encoded_packed: Option<&'a [u8]>,
    /// 7z: the caller has proved [`Self::next_header`] and [`Self::encoded_packed`] are this set's bytes (par2 block
    /// hashes over them, for instance), so once checked they are rebuilt. Bytes gathered from [`Self::held`] are the
    /// set's own and need no confirmation.
    pub donor_confirmed: bool,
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

    /// The first file header the map places in `volume`.
    fn first_header(map: &MemberMap, volume: u32) -> Option<u64> {
        pieces_in(map, volume)
            .iter()
            .map(|&(m, i)| &map.members[m].pieces[i].header)
            .filter(|h| !h.is_empty())
            .map(|h| h.start)
            .min()
    }

    /// An end block's bytes with the fields that differ between volumes cleared: its header CRC, the "more volumes"
    /// flag, its data CRC and its volume number. Two volumes of one set give the same.
    fn end_normal(b: &[u8]) -> Vec<u8> {
        let mut x = b.to_vec();
        x[..2].fill(0);
        x[3] &= !(END_NEXT_VOLUME as u8);
        let flags = u16::from_le_bytes([b[3], b[4]]);
        let mut at = 7;
        if flags & END_DATA_CRC != 0 {
            if let Some(f) = x.get_mut(at..at + 4) {
                f.fill(0);
            }
            at += 4;
        }
        if flags & END_VOLUME_NUMBER != 0
            && let Some(f) = x.get_mut(at..at + 2)
        {
            f.fill(0);
        }
        x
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

        // The volumes whose held file headers say what the map read of their members: only their main headers and
        // end blocks are templates.
        let mut vouched = std::collections::BTreeSet::new();
        for member in &map.members {
            for q in member.pieces.iter().filter(|q| q.volume != v && !q.header.is_empty()) {
                if !vouched.contains(&q.volume)
                    && block(&held, q.volume, q.header.start).is_some_and(|b| map_agrees(member, &b).is_ok())
                {
                    vouched.insert(q.volume);
                }
            }
        }

        // RAR 3.0 and later evidence: an end block recording its volume number (it also sets the first volume flag).
        let mut sibling_ends: Vec<(u32, Option<&[u8]>)> = Vec::new();
        for &j in &vouched {
            let Some(end) = data_end(map, j) else { continue };
            if !held_head(&held, j, end) {
                continue;
            }
            sibling_ends.push((j, block(&held, j, end).map(|b| b.bytes)));
        }
        let rar3 = sibling_ends.iter().any(|(_, b)| {
            b.is_some_and(|b| b[2] == BLOCK_END && u16::from_le_bytes([b[3], b[4]]) & END_VOLUME_NUMBER != 0)
        });

        // The main header, from the vouched sibling closest in kind (first volume or not), whose main header ends
        // where the map places its first file header.
        let mut mains: Vec<(u32, Block<'_>)> = held
            .iter()
            .filter(|k| k.offset == 0 && vouched.contains(&k.volume) && k.bytes.starts_with(SIGNATURE))
            .filter_map(|k| block(&held, k.volume, SIGNATURE.len() as u64).map(|b| (k.volume, b)))
            .filter(|(j, b)| {
                b.kind == BLOCK_MAIN && first_header(map, *j) == Some((SIGNATURE.len() + b.bytes.len()) as u64)
            })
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
            if flags & MAIN_AUTHENTICITY != 0 {
                // An authenticity verification block may make the volumes' main headers differ.
                doubt = Some(SiblingDoubt::Authenticity);
            }
            let main_end = bytes.len() as u64;
            match first_header(map, v) {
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
        // Every vouched sibling's end block must be the same (but for its CRCs, volume number and "more volumes").
        let template = sibling_ends.iter().find_map(|(_, b)| *b);
        if !sibling_ends.iter().all(|(_, b)| b.map(end_normal) == template.map(end_normal)) {
            plan.refusals.push("end block: the siblings' end blocks disagree".into());
            return plan;
        }
        let (mut bytes, assumed) = match template {
            Some(t) if t[2] == BLOCK_END => {
                let flags = u16::from_le_bytes([t[3], t[4]]);
                if t.len() != end_size(flags) {
                    plan.refusals.push(format!("end block: a sibling's is {} bytes with flags {flags:#06x}", t.len()));
                    return plan;
                }
                // the sibling's, reserved bytes and all
                (end_normal(t), false)
            }
            Some(t) => {
                plan.refusals.push(format!("end block: a sibling holds a block of type {:#04x} after its data", t[2]));
                return plan;
            }
            None if !sibling_ends.is_empty() => {
                plan.refusals.push("end block: a sibling's bytes after its data are not a block".into());
                return plan;
            }
            None => {
                let size = end_size(END_DEFAULT);
                let mut b = vec![0u8; size];
                b[2] = BLOCK_END;
                b[3..5].copy_from_slice(&END_DEFAULT.to_le_bytes());
                b[5..7].copy_from_slice(&(size as u16).to_le_bytes());
                (b, true)
            }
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
        let size = bytes.len();
        let flags = u16::from_le_bytes([bytes[3], bytes[4]]);
        let flags = if more { flags | END_NEXT_VOLUME } else { flags };
        bytes[3..5].copy_from_slice(&flags.to_le_bytes());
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
        // The block lies right after the data only if the volume ends there: its length says so, or the map's walk
        // went on past this volume.
        let past = map.complete || map.members.iter().flat_map(|m| m.pieces.iter()).any(|p| p.volume > v);
        let doubt = match sib.volume_len.map(|len| end.checked_add(size as u64) == Some(len)) {
            Some(false) => Some(SiblingDoubt::VolumeLength),
            None if !past => Some(SiblingDoubt::Layout),
            _ => more_doubt.or(assumed.then_some(SiblingDoubt::Layout)),
        };
        let state = doubt.map_or_else(|| rebuilt(HeaderSource::Sibling), doubtful);
        plan.fills.push(Fill { at: end, bytes, state, crc: patch });
        plan
    }

    /// Whether held file header `t` is of `member` as the map read it: its name, sizes, time, version, method,
    /// attributes and salt.
    fn map_agrees(member: &super::super::MapMember, t: &Block<'_>) -> Result<(), String> {
        if t.kind != BLOCK_FILE {
            return Err(format!("the sibling's block is of type {:#04x}", t.kind));
        }
        let large = t.flags & FILE_LARGE != 0;
        let name_at = if large { FILE_FIXED + 8 } else { FILE_FIXED };
        if t.bytes.len() < name_at {
            return Err("the sibling's header is shorter than its fields".into());
        }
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
        Ok(())
    }

    /// Part `p`'s file header from part `q`'s (`t`): the same header but for the split flags, the packed size and
    /// the CRC (the part's packed bytes, or the whole file's in the last part).
    fn file_header(
        member: &super::super::MapMember,
        p: &super::super::MapPiece,
        q: &super::super::MapPiece,
        t: &Block<'_>,
    ) -> Result<Fill, String> {
        map_agrees(member, t).map_err(|why| format!("at {}: {why}", q.header.start))?;
        let len = t.bytes.len();
        if len as u64 != p.header.end - p.header.start || len as u64 != q.header.end - q.header.start {
            return Err("its size differs from the sibling's".into());
        }
        let large = t.flags & FILE_LARGE != 0;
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
    use super::super::{MapMember, MapMethod, ZipLayout};
    use super::*;

    const LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
    const CENTRAL_SIG: [u8; 4] = *b"PK\x01\x02";
    const END_SIG: [u8; 4] = *b"PK\x05\x06";
    const LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
    const END64_SIG: [u8; 4] = *b"PK\x06\x06";
    const SPAN_SIG: [u8; 4] = *b"PK\x07\x08";
    const LOCAL_LEN: usize = 30;
    const CENTRAL_LEN: usize = 46;
    const END_LEN: usize = 22;
    const END64_LEN: usize = 56;
    const LOCATOR_LEN: usize = 20;
    const FLAG_ENCRYPTED: u16 = 0x0001;
    const FLAG_DESCRIPTOR: u16 = 0x0008;
    /// Extra fields a writer stores alike in the local header and the directory: WinZip AES, Info-ZIP Unicode path.
    const SAME_EXTRA: [u16; 2] = [0x9901, 0x7075];
    /// ZIP64 extended information.
    const ZIP64_EXTRA: u16 = 0x0001;
    const MAX16: u64 = 0xffff;
    const MAX32: u64 = 0xffff_ffff;
    /// How many end records that place a directory where it lies are parsed, at most (one in a real archive).
    const PARSE_BUDGET: u32 = 16;
    /// A local header's longest length: its fixed part, a name and an extra field.
    const LOCAL_MAX: u64 = LOCAL_LEN as u64 + 2 * MAX16;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Kind {
        Single,
        Spanned,
        ByteSplit,
    }

    /// Where a structure is: a volume and offset in a spanned set (offsets are each disk's own), else the archive
    /// offset (volume 0).
    type Spot = (u32, u64);

    /// How the archive lies over its volumes, from the map.
    struct Layout<'m> {
        kind: Kind,
        lens: &'m [u64],
    }

    impl<'m> Layout<'m> {
        fn of(map: &'m MemberMap) -> Option<Self> {
            let (kind, lens): (Kind, &[u64]) = match &map.zip_layout {
                Some(ZipLayout::Single) => (Kind::Single, &[]),
                Some(ZipLayout::Spanned) => (Kind::Spanned, &[]),
                Some(ZipLayout::ByteSplit { volume_lens }) => (Kind::ByteSplit, volume_lens),
                None if map.volumes <= 1 => (Kind::Single, &[]),
                None => return None,
            };
            Some(Self { kind, lens })
        }

        /// The archive offset of `volume`'s first byte (one file or a byte split).
        fn base(&self, volume: u32) -> Option<u64> {
            match self.kind {
                Kind::Single => (volume == 0).then_some(0),
                Kind::ByteSplit => {
                    let v = usize::try_from(volume).ok().filter(|&v| v < self.lens.len())?;
                    self.lens[..v].iter().try_fold(0u64, |a, &l| a.checked_add(l))
                }
                Kind::Spanned => None,
            }
        }

        fn spot(&self, volume: u32, at: u64) -> Option<Spot> {
            match self.kind {
                Kind::Spanned => Some((volume, at)),
                _ => Some((0, self.base(volume)?.checked_add(at)?)),
            }
        }

        /// The spots volume `v` covers.
        fn extent(&self, v: u32) -> Option<(u32, Range<u64>)> {
            match self.kind {
                Kind::Spanned => Some((v, 0..u64::MAX)),
                Kind::Single => (v == 0).then_some((0, 0..u64::MAX)),
                Kind::ByteSplit => {
                    let base = self.base(v)?;
                    Some((0, base..base.checked_add(self.lens[v as usize])?))
                }
            }
        }

        fn touches(&self, v: u32, spot: Spot, len: u64) -> bool {
            self.extent(v).is_some_and(|(key, r)| {
                key == spot.0 && spot.1 < r.end && spot.1.checked_add(len).is_some_and(|e| e > r.start)
            })
        }

        /// Whether a (disk, offset) pair a record states is offset `at` of `volume`.
        fn claims(&self, disk: u32, offset: u64, volume: u32, at: u64) -> bool {
            match self.kind {
                Kind::Spanned => disk == volume && offset == at,
                _ => disk == 0 && self.spot(volume, at) == Some((0, offset)),
            }
        }

        /// Writes `bytes` at `spot`, as far as they lie in volume `v`.
        fn put(&self, plan: &mut Plan, v: u32, spot: Spot, bytes: &[u8], state: ByteState) {
            let Some((key, r)) = self.extent(v) else {
                return;
            };
            let Some(end) = spot.1.checked_add(bytes.len() as u64) else {
                return;
            };
            if key != spot.0 || end <= r.start || spot.1 >= r.end {
                return;
            }
            let (a, b) = (spot.1.max(r.start), end.min(r.end));
            plan.fill(a - r.start, bytes[(a - spot.1) as usize..(b - spot.1) as usize].to_vec(), state);
        }

        /// The held bytes at `spot`, whole.
        fn held(&self, held: &[KnownBytes<'_>], spot: Spot, len: u64) -> Option<Vec<u8>> {
            let end = spot.1.checked_add(len)?;
            match self.kind {
                Kind::ByteSplit => gather(held, self.lens, spot.1..end, LOCAL_MAX),
                _ => held_at(held, spot.0, spot.1..end).map(<[u8]>::to_vec),
            }
        }
    }

    /// One central directory record.
    struct Central<'a> {
        record: &'a [u8],
        name: &'a [u8],
        extra: &'a [u8],
    }

    /// A record's 64-bit values: from the ZIP64 extra field where its own fields are saturated.
    struct Values {
        crc: u32,
        csize: u64,
        usize_: u64,
        offset: u64,
        disk: u32,
    }

    impl Central<'_> {
        fn flags(&self) -> u16 {
            le16(self.record, 8).unwrap_or(0)
        }

        /// Whether ZIP64 is involved: a ZIP64 extra field, or a saturated size, offset or disk.
        fn zip64(&self) -> bool {
            extra_field(self.extra, ZIP64_EXTRA).is_some()
                || [20, 24, 42].iter().any(|&at| le32(self.record, at).map(u64::from) == Some(MAX32))
                || le16(self.record, 34).map(u64::from) == Some(MAX16)
        }

        fn values(&self) -> Option<Values> {
            let r = self.record;
            let mut v = Values {
                crc: le32(r, 16)?,
                csize: u64::from(le32(r, 20)?),
                usize_: u64::from(le32(r, 24)?),
                offset: u64::from(le32(r, 42)?),
                disk: u32::from(le16(r, 34)?),
            };
            if let Some(z) = extra_field(self.extra, ZIP64_EXTRA) {
                let mut at = 0;
                if v.usize_ == MAX32 {
                    v.usize_ = le64(z, at)?;
                    at += 8;
                }
                if v.csize == MAX32 {
                    v.csize = le64(z, at)?;
                    at += 8;
                }
                if v.offset == MAX32 {
                    v.offset = le64(z, at)?;
                    at += 8;
                }
                if u64::from(v.disk) == MAX16 {
                    v.disk = le32(z, at)?;
                }
            }
            Some(v)
        }
    }

    fn extra_fields(extra: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while let (Some(id), Some(len)) = (le16(extra, at), le16(extra, at + 2)) {
            let Some(data) = extra.get(at + 4..at + 4 + usize::from(len)) else {
                break;
            };
            out.push((id, data));
            at += 4 + usize::from(len);
        }
        out
    }

    fn extra_field(extra: &[u8], id: u16) -> Option<&[u8]> {
        extra_fields(extra).into_iter().find(|(i, _)| *i == id).map(|(_, d)| d)
    }

    /// The central directory found in held bytes: its records and where it lies.
    struct Directory<'a> {
        bytes: &'a [u8],
        records: Vec<Central<'a>>,
        spot: Spot,
    }

    /// The one central directory in the held bytes whose end record places it where it lies and lists every member.
    fn directory<'a>(held: &[KnownBytes<'a>], layout: &Layout<'_>, map: &MemberMap) -> Result<Directory<'a>, String> {
        let mut found: Vec<Directory<'a>> = Vec::new();
        let mut budget = PARSE_BUDGET;
        for k in held {
            let b = k.bytes;
            let Some(last) = b.len().checked_sub(END_LEN) else {
                continue;
            };
            // the end record's comment is at most 65535 bytes
            for pos in (last.saturating_sub(0xffff)..=last).rev() {
                if b[pos..pos + 4] != END_SIG {
                    continue;
                }
                if let Some(d) = directory_before(k, pos, layout, map, &mut budget)
                    && !found.iter().any(|f| f.spot == d.spot && f.bytes == d.bytes)
                {
                    found.push(d);
                }
                if found.len() > 1 {
                    return Err("several central directories in the held bytes".into());
                }
                if budget == 0 {
                    return Err("too many end of central directory records in the held bytes".into());
                }
            }
        }
        found.pop().ok_or_else(|| "no central directory in the held bytes".into())
    }

    fn directory_before<'a>(
        k: &KnownBytes<'a>,
        eocd: usize,
        layout: &Layout<'_>,
        map: &MemberMap,
        budget: &mut u32,
    ) -> Option<Directory<'a>> {
        let b = k.bytes;
        let comment = usize::from(le16(b, eocd + 20)?);
        if eocd + END_LEN + comment > b.len() {
            return None;
        }
        let mut this_disk = u32::from(le16(b, eocd + 4)?);
        let mut cd_disk = u32::from(le16(b, eocd + 6)?);
        let mut disk_entries = u64::from(le16(b, eocd + 8)?);
        let mut entries = u64::from(le16(b, eocd + 10)?);
        let mut size = u64::from(le32(b, eocd + 12)?);
        let mut offset = u64::from(le32(b, eocd + 16)?);
        let mut cd_end = eocd;
        if eocd >= LOCATOR_LEN && b[eocd - LOCATOR_LEN..eocd - LOCATOR_LEN + 4] == LOCATOR_SIG {
            // ZIP64: the locator says where the ZIP64 end record is, which ends where the locator starts.
            let locator = eocd - LOCATOR_LEN;
            let rec_disk = le32(b, locator + 4)?;
            let rec_at = le64(b, locator + 8)?;
            let piece = layout.spot(k.volume, k.offset)?;
            let disk_ok = if layout.kind == Kind::Spanned { rec_disk == k.volume } else { rec_disk == 0 };
            let rec = usize::try_from(rec_at.checked_sub(piece.1)?).ok()?;
            if !disk_ok || rec.checked_add(END64_LEN)? > locator || b[rec..rec + 4] != END64_SIG {
                return None;
            }
            if le64(b, rec + 4)?.checked_add(12)? != (locator - rec) as u64 {
                return None;
            }
            this_disk = le32(b, rec + 16)?;
            cd_disk = le32(b, rec + 20)?;
            disk_entries = le64(b, rec + 24)?;
            entries = le64(b, rec + 32)?;
            size = le64(b, rec + 40)?;
            offset = le64(b, rec + 48)?;
            cd_end = rec;
        }
        let start = cd_end.checked_sub(usize::try_from(size).ok()?)?;
        let at = k.offset.checked_add(start as u64)?;
        // The directory lies where the end record says, whole on the end record's disk, and lists every member.
        let disk_ok = if layout.kind == Kind::Spanned { this_disk == k.volume } else { this_disk == 0 };
        if !disk_ok || !layout.claims(cd_disk, offset, k.volume, at) || disk_entries != entries {
            return None;
        }
        if entries > size / CENTRAL_LEN as u64 || (map.complete && entries != map.members.len() as u64) {
            return None;
        }
        *budget = budget.checked_sub(1)?;
        let cd = &b[start..cd_end];
        let mut records = Vec::new();
        records.try_reserve_exact(usize::try_from(entries).ok()?).ok()?;
        let mut at_record = 0usize;
        for _ in 0..entries {
            let record = cd.get(at_record..at_record.checked_add(CENTRAL_LEN)?)?;
            if record[..4] != CENTRAL_SIG {
                return None;
            }
            let n = usize::from(le16(record, 28)?);
            let e = usize::from(le16(record, 30)?);
            let c = usize::from(le16(record, 32)?);
            let name_at = at_record + CENTRAL_LEN;
            let name = cd.get(name_at..name_at + n)?;
            let extra = cd.get(name_at + n..name_at + n + e)?;
            records.push(Central { record, name, extra });
            at_record = at_record.checked_add(CENTRAL_LEN + n + e + c)?;
        }
        if at_record != cd.len() {
            return None;
        }
        Some(Directory { bytes: cd, records, spot: layout.spot(k.volume, at)? })
    }

    /// How a local header's CRC and size fields read when the entry has a data descriptor.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Described {
        Zeros,
        Values,
    }

    /// The local header of record `c` with `extra_len` bytes of extra field, as far as the record gives it, and
    /// whether its extra field is certain.
    fn local(c: &Central<'_>, extra_len: usize, described: Option<Described>) -> Option<(Vec<u8>, bool)> {
        let r = c.record;
        let values = c.values()?;
        let mut bytes = Vec::with_capacity(LOCAL_LEN + c.name.len() + extra_len);
        bytes.extend_from_slice(&LOCAL_SIG);
        bytes.extend_from_slice(&r[6..16]); // version needed, flags, method, time, date
        if c.flags() & FLAG_DESCRIPTOR != 0 {
            match described {
                Some(Described::Values) => bytes.extend_from_slice(&r[16..28]),
                _ => bytes.extend_from_slice(&[0; 12]),
            }
        } else {
            bytes.extend_from_slice(&values.crc.to_le_bytes());
            if c.zip64() { bytes.extend_from_slice(&[0xff; 8]) } else { bytes.extend_from_slice(&r[20..28]) }
        }
        bytes.extend_from_slice(&(c.name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(extra_len as u16).to_le_bytes());
        bytes.extend_from_slice(c.name);
        // The local extra field from the directory's: ZIP64 with both sizes, the others as they are.
        let mut extra = Vec::new();
        let mut same = true;
        for (id, data) in extra_fields(c.extra) {
            if id == ZIP64_EXTRA {
                extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
                extra.extend_from_slice(&16u16.to_le_bytes());
                extra.extend_from_slice(&values.usize_.to_le_bytes());
                extra.extend_from_slice(&values.csize.to_le_bytes());
                same = false;
            } else {
                extra.extend_from_slice(&id.to_le_bytes());
                extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
                extra.extend_from_slice(data);
                same &= SAME_EXTRA.contains(&id);
            }
        }
        if extra.len() == extra_len {
            bytes.extend_from_slice(&extra);
        } else {
            bytes.resize(bytes.len() + extra_len, 0);
            same = false;
        }
        Some((bytes, same))
    }

    /// Whether record `c` says what the map read from the directory about `member`: its sizes, CRC, method,
    /// encryption and attributes.
    fn agrees(c: &Central<'_>, member: &MapMember) -> bool {
        let Some(v) = c.values() else { return false };
        let method = le16(c.record, 10).unwrap_or(0);
        let method_ok = match member.method {
            MapMethod::Stored => method == 0 || method == 99,
            MapMethod::Compressed { id } => method == id || method == 99,
            _ => false,
        };
        let crc_ok = member.checks.and_then(|k| k.crc32).is_none_or(|k| k == v.crc);
        member.unpacked_size == Some(v.usize_)
            && member.packed_size == v.csize
            && crc_ok
            && method_ok
            && (c.flags() & FLAG_ENCRYPTED == 0 || member.encrypted)
            && le32(c.record, 38).map(u64::from) == Some(member.attributes)
    }

    /// Where `member`'s local header lies and how long it is: where the map has it and the record says it starts.
    /// In a byte split a header cut at the start of its volume began in the volume before, where the record says.
    fn header_spot(layout: &Layout<'_>, c: &Central<'_>, member: &MapMember) -> Option<(Spot, u64)> {
        let p = member.pieces.first()?;
        let v = c.values()?;
        let (spot, len) = match layout.kind {
            Kind::ByteSplit => {
                let end = layout.spot(p.volume, p.header.end)?;
                let cut = p.header.start == 0 && p.volume > 0;
                let start_ok = if cut {
                    layout.spot(p.volume, 0).is_some_and(|s| v.offset <= s.1)
                } else {
                    layout.claims(v.disk, v.offset, p.volume, p.header.start)
                };
                if v.disk != 0 || !start_ok {
                    return None;
                }
                ((0, v.offset), end.1.checked_sub(v.offset)?)
            }
            _ => {
                // a header at the start of a later disk may have begun on the disk before
                let whole = p.header.start > 0 || p.volume == 0;
                if !whole || !layout.claims(v.disk, v.offset, p.volume, p.header.start) {
                    return None;
                }
                (layout.spot(p.volume, p.header.start)?, p.header.end.checked_sub(p.header.start)?)
            }
        };
        let fixed = (LOCAL_LEN + c.name.len()) as u64;
        (len >= fixed && len - fixed <= MAX16).then_some((spot, len))
    }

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

    /// Members alike in how a writer fills their local headers: ZIP64 in the record or not, and how much longer
    /// the local extra field is than the record's.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Class {
        zip64: bool,
        extra_diff: i64,
    }

    fn class_of(c: &Central<'_>, extra_len: usize) -> Class {
        Class { zip64: c.zip64(), extra_diff: extra_len as i64 - c.extra.len() as i64 }
    }

    /// What other members' held local headers show, for members of one class.
    #[derive(Default)]
    struct Seen {
        /// Version needed, flags, time, date, name and lengths matched the record (Some(false): one did not).
        fields: Option<bool>,
        /// Version needed and (without a data descriptor) the sizes matched the record.
        sizes: Option<bool>,
    }

    fn and(seen: &mut Option<bool>, ok: bool) {
        *seen = Some(seen.unwrap_or(true) && ok);
    }

    /// One member's local header: where it is, its record and class.
    struct Header<'d, 'a> {
        spot: Spot,
        len: u64,
        c: &'d Central<'a>,
        class: Class,
        /// Its data lies in more than one volume.
        crosses: bool,
    }

    pub(super) fn plan(map: &MemberMap, v: u32, sib: &SiblingHeaders<'_>) -> Plan {
        let mut plan = Plan::default();
        let Some(layout) = Layout::of(map) else {
            plan.refusals.push("the map does not say how the archive lies over its volumes".into());
            return plan;
        };
        let dir = match directory(&sib.held, &layout, map) {
            Ok(dir) => dir,
            Err(why) => {
                plan.refusals.push(why);
                return plan;
            }
        };
        let records = records_of(map, &dir);
        let headers: Vec<Option<Header<'_, '_>>> = map
            .members
            .iter()
            .zip(&records)
            .map(|(member, c)| {
                let c = (*c)?;
                let (spot, len) = header_spot(&layout, c, member)?;
                let extra_len = (len as usize) - LOCAL_LEN - c.name.len();
                let first = member.pieces.first()?.volume;
                let crosses = member.pieces.iter().any(|p| p.volume != first);
                Some(Header { spot, len, c, class: class_of(c, extra_len), crosses })
            })
            .collect();

        // Evidence from members' held local headers, by class: do the fields match the directory's, and how does
        // the writer fill a described entry's CRC and sizes (by class and whether the data crosses volumes).
        let mut seen: Vec<(Class, Seen)> = Vec::new();
        let mut described: Vec<((Class, bool), Option<Described>)> = Vec::new();
        for h in headers.iter().flatten() {
            let Some(real) = layout.held(&sib.held, h.spot, h.len) else {
                continue;
            };
            let n = h.c.name.len();
            let extra_len = real.len() - LOCAL_LEN - n;
            let Some((guess, _)) = local(h.c, extra_len, Some(Described::Zeros)) else {
                continue;
            };
            let s = match seen.iter_mut().position(|(c, _)| *c == h.class) {
                Some(i) => &mut seen[i].1,
                None => {
                    seen.push((h.class, Seen::default()));
                    &mut seen.last_mut().expect("pushed").1
                }
            };
            let described_entry = h.c.flags() & FLAG_DESCRIPTOR != 0;
            and(
                &mut s.fields,
                real[..4] == LOCAL_SIG
                    && guess[6..8] == real[6..8]
                    && guess[10..14] == real[10..14]
                    && guess[26..LOCAL_LEN + n] == real[26..LOCAL_LEN + n],
            );
            and(&mut s.sizes, guess[4..6] == real[4..6] && (described_entry || guess[18..26] == real[18..26]));
            if described_entry {
                let now = if real[14..26] == [0; 12] {
                    Some(Described::Zeros)
                } else if real[14..26] == h.c.record[16..28] {
                    Some(Described::Values)
                } else {
                    None
                };
                let key = (h.class, h.crosses);
                match described.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, prev)) if *prev != now => *prev = None,
                    Some(_) => {}
                    None => described.push((key, now)),
                }
            }
        }
        let seen_of = |class: Class| seen.iter().find(|(c, _)| *c == class).map(|(_, s)| s);

        // Where structures start, to bound a data descriptor: local headers where the map or the directory places
        // them, the directory, and the end of a spanned volume the next of which starts with a header.
        let mut starts: Vec<Spot> = map
            .members
            .iter()
            .filter_map(|m| m.pieces.first())
            .filter(|p| p.header.start > 0 || p.volume == 0)
            .filter_map(|p| layout.spot(p.volume, p.header.start))
            .chain(headers.iter().flatten().map(|h| h.spot))
            .chain([dir.spot])
            .collect();
        if layout.kind == Kind::Spanned
            && let Some(len) = sib.volume_len
            && held_at(&sib.held, v.saturating_add(1), 0..4).is_some_and(|s| s == LOCAL_SIG || s == CENTRAL_SIG)
        {
            starts.push((v, len));
        }
        starts.sort_unstable();
        starts.dedup();

        // A spanned set's first disk starts with the spanning signature (APPNOTE 8.5.4).
        if layout.kind == Kind::Spanned && v == 0 && starts.iter().find(|s| s.0 == 0).map(|s| s.1) == Some(4) {
            plan.fill(0, SPAN_SIG.to_vec(), rebuilt(HeaderSource::Fixed));
        }

        for (m, member) in map.members.iter().enumerate() {
            let Some(c) = records[m] else { continue };
            // the local header
            match &headers[m] {
                Some(h) if layout.touches(v, h.spot, h.len) => {
                    if !agrees(c, member) {
                        plan.refusals
                            .push(format!("local header of member {m}: the directory record differs from the map"));
                    } else if let Some(fill) = local_fill(h, seen_of(h.class), &described) {
                        for (from, bytes, state) in fill {
                            layout.put(&mut plan, v, (h.spot.0, h.spot.1 + from as u64), &bytes, state);
                        }
                    }
                }
                Some(_) => {}
                None if member.pieces.first().is_some_and(|p| p.volume == v) => {
                    plan.refusals.push(format!(
                        "local header of member {m}: the directory record does not place it where the map does"
                    ));
                }
                None => {}
            }
            // the data descriptor
            if c.flags() & FLAG_DESCRIPTOR == 0 {
                continue;
            }
            let Some(last) = member.pieces.last().filter(|p| p.final_part) else {
                continue;
            };
            let Some(start) = layout.spot(last.volume, last.packed.end) else {
                continue;
            };
            if !layout.touches(v, start, 24) {
                continue;
            }
            let Some(values) = c.values() else { continue };
            // The descriptor's length shows whether it is signed and whether its sizes are 8 bytes (ZIP64).
            let gap = starts.iter().filter(|s| s.0 == start.0 && s.1 >= start.1).map(|s| s.1 - start.1).min();
            let narrow_fits = values.csize <= MAX32 && values.usize_ <= MAX32;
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
            bytes.extend_from_slice(&values.crc.to_le_bytes());
            if wide {
                bytes.extend_from_slice(&values.csize.to_le_bytes());
                bytes.extend_from_slice(&values.usize_.to_le_bytes());
            } else {
                bytes.extend_from_slice(&(values.csize as u32).to_le_bytes());
                bytes.extend_from_slice(&(values.usize_ as u32).to_le_bytes());
            }
            let state =
                if certain { rebuilt(HeaderSource::Directory) } else { doubtful(SiblingDoubt::DescriptorLayout) };
            layout.put(&mut plan, v, start, &bytes, state);
        }
        plan
    }

    /// A member's local header as runs of (offset in the header, bytes, state): what the record gives, doubted
    /// where no other member of its class shows the writer copies the record.
    fn local_fill(
        h: &Header<'_, '_>,
        seen: Option<&Seen>,
        described: &[((Class, bool), Option<Described>)],
    ) -> Option<Vec<(usize, Vec<u8>, ByteState)>> {
        let c = h.c;
        let n = c.name.len();
        let extra_len = (h.len as usize) - LOCAL_LEN - n;
        let is_described = c.flags() & FLAG_DESCRIPTOR != 0;
        let how = described.iter().find(|(k, _)| *k == (h.class, h.crosses)).and_then(|(_, d)| *d);
        let (bytes, extra_sure) = local(c, extra_len, how)?;
        let mut states = vec![rebuilt(HeaderSource::Directory); bytes.len()];
        let mut doubt = |r: Range<usize>, d: SiblingDoubt| {
            for s in &mut states[r] {
                *s = doubtful(d);
            }
        };
        // version needed, flags, time, date, lengths and name: trusted only on another member's evidence
        if seen.and_then(|s| s.fields) != Some(true) {
            doubt(4..8, SiblingDoubt::LocalFields);
            doubt(10..14, SiblingDoubt::LocalFields);
            doubt(26..LOCAL_LEN + n, SiblingDoubt::LocalFields);
        }
        if is_described && how.is_none() {
            doubt(14..26, SiblingDoubt::Descriptor);
        }
        // ZIP64: a writer may put ZIP64 sizes and version 4.5 in the local header whatever the record says
        if c.zip64() || (h.class.extra_diff != 0 && seen.and_then(|s| s.sizes) != Some(true)) {
            doubt(4..6, SiblingDoubt::Zip64);
            doubt(18..26, SiblingDoubt::Zip64);
        }
        if !extra_sure {
            doubt(LOCAL_LEN + n..bytes.len(), SiblingDoubt::LocalExtra);
        }
        // runs of one state
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let mut to = at + 1;
            while to < bytes.len() && states[to] == states[at] {
                to += 1;
            }
            out.push((at, bytes[at..to].to_vec(), states[at].clone()));
            at = to;
        }
        Some(out)
    }
}
// ---------------------------------------------------------------------------------------------------------------
// 7z

/// The archive bytes `range`, assembled from held pieces of the set's volumes; None past `max` bytes.
fn gather(held: &[KnownBytes<'_>], lens: &[u64], range: Range<u64>, max: u64) -> Option<Vec<u8>> {
    let n = range.end.checked_sub(range.start).filter(|&n| n <= max)?;
    let spans = volume_spans(range, lens).ok()?;
    let mut out = Vec::new();
    out.try_reserve_exact(usize::try_from(n).ok()?).ok()?;
    for s in spans {
        out.extend_from_slice(held_at(held, u32::try_from(s.volume).ok()?, s.range)?);
    }
    (out.len() as u64 == n).then_some(out)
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
    let Ok(next) = start.next_header() else {
        return plan;
    };
    let limits = crate::progressive::ProgressiveLimits::default();
    let max = limits.header_bytes;
    if next.is_empty() || next.end - next.start > max {
        return plan;
    }
    let touches = |range: &Range<u64>| {
        volume_spans(range.clone(), lens).is_ok_and(|s| s.iter().any(|s| s.volume as u64 == u64::from(v)))
    };
    let encoded_range = |kind: &NextHeaderKind| match kind {
        NextHeaderKind::Encoded(e) => Some(e.packed.clone()),
        _ => None,
    };
    // Bytes the caller holds of the set are its own: once checked they are rebuilt. A donor's pass the same checks,
    // which prove the header they give but not each byte, so they stay doubted unless the caller confirms them.
    let donor = if sib.donor_confirmed { rebuilt(HeaderSource::Verified) } else { doubtful(SiblingDoubt::Donor) };
    let own = rebuilt(HeaderSource::Verified);
    // Candidates for the next header: the held volumes', then the caller's.
    let candidates: Vec<(Vec<u8>, &ByteState)> = gather(&sib.held, lens, next.clone(), max)
        .map(|b| (b, &own))
        .into_iter()
        .chain(sib.next_header.map(|b| (b.to_vec(), &donor)))
        .collect();
    if candidates.is_empty() {
        if touches(&next) {
            plan.refusals.push("next header: not held".into());
        }
        return plan;
    }
    let mut refusals = Vec::new();
    for (bytes, next_state) in candidates {
        let kind = match start.check_next_header_with(&bytes, limits.clone()) {
            Ok(kind) => kind,
            Err(e) => {
                refusals.push(format!("next header: {e}"));
                continue;
            }
        };
        if touches(&next) {
            place(&mut plan, lens, v, next.clone(), &bytes, next_state);
        }
        let Some(packed_range) = encoded_range(&kind) else {
            return plan;
        };
        if !touches(&packed_range) {
            return plan;
        }
        if packed_range.end.saturating_sub(packed_range.start) > max {
            plan.refusals.push("encoded header's packed stream: longer than the header limit".into());
            return plan;
        }
        let packed: Vec<(Vec<u8>, bool)> = gather(&sib.held, lens, packed_range.clone(), max)
            .map(|b| (b, true))
            .into_iter()
            .chain(sib.encoded_packed.map(|b| (b.to_vec(), false)))
            .collect();
        for (p, held_own) in &packed {
            let verified = match password {
                Some(pw) => verify_next_header_with_password(&start, &bytes, Some(p), limits.clone(), pw),
                None => verify_next_header(&start, &bytes, Some(p), limits.clone()),
            };
            match verified {
                Ok(_) => {
                    place(&mut plan, lens, v, packed_range.clone(), p, if *held_own { &own } else { &donor });
                    return plan;
                }
                Err(HeaderError::EncryptedHeader) => {
                    let ok = matches!(&kind, NextHeaderKind::Encoded(e) if e.check_packed(p).is_ok());
                    if ok {
                        // the set's own bytes are what they are; a donor's cannot be checked without the password
                        let state =
                            if *held_own { rebuilt(HeaderSource::Sibling) } else { doubtful(SiblingDoubt::Unverified) };
                        place(&mut plan, lens, v, packed_range.clone(), p, &state);
                        return plan;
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
