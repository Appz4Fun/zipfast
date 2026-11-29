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

//! Rebuilding the end of a RAR 1.5-4.x volume after its last file's packed data: see `docs/rar4-volume-tail.md`.
//!
//! Written from the RAR 1.5-4.x block layout and checked against volume sets made by RARLAB rar 6.24 (`-ma4`) and
//! WinRAR: a volume ends with a 20-byte end of archive block right after its last file's data, holding the CRC32 of
//! every volume byte before it, the volume's number and 7 reserved zero bytes.

use super::tail::{RebuiltTail, TailDoubt};
use crate::error::{Error, Result};

const SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
const BLOCK_MAIN: u8 = 0x73;
const BLOCK_FILE: u8 = 0x74;
const BLOCK_SERVICE: u8 = 0x7a;
const BLOCK_END: u8 = 0x7b;
/// Old (RAR 2.x) blocks that cover data after them: authenticity, recovery record, signature.
const BLOCKS_REFUSED: [u8; 3] = [0x76, 0x78, 0x79];
/// Any block: an ADD_SIZE field follows the header size (always set for file blocks).
const LONG_BLOCK: u16 = 0x8000;
/// Main header flags: a volume, a recovery record, encrypted headers, the first volume.
const MAIN_VOLUME: u16 = 0x0001;
const MAIN_PROTECT: u16 = 0x0040;
const MAIN_PASSWORD: u16 = 0x0080;
const MAIN_FIRST_VOLUME: u16 = 0x0100;
/// File header flags: the file continues in the next volume; the pack size has a high 32-bit half.
const FILE_SPLIT_AFTER: u16 = 0x0002;
const FILE_LARGE: u16 = 0x0100;
/// End of archive flags: more volumes follow, the data CRC follows, 7 reserved bytes follow, the volume number
/// follows; and "skip if unknown", which rar sets on every end block.
const END_NEXT_VOLUME: u16 = 0x0001;
const END_DATA_CRC: u16 = 0x0002;
const END_RESERVED: u16 = 0x0004;
const END_VOLUME_NUMBER: u16 = 0x0008;
const END_SKIP_IF_UNKNOWN: u16 = 0x4000;
/// The end block rar 3.0 and later write in every volume.
const END_DEFAULT: u16 = END_SKIP_IF_UNKNOWN | END_DATA_CRC | END_RESERVED | END_VOLUME_NUMBER;
/// How far from the end of a sibling's bytes its end block is looked for.
const END_WINDOW: usize = 64;

/// What else [`rebuild_rar4_volume_tail`] needs to know about the volume.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rar4TailOptions<'a> {
    /// Whether volumes follow this one. `None` infers it from the last file header (a file that continues means
    /// more volumes).
    pub more_volumes: Option<bool>,
    /// The volume's zero-based position in its set, from the set's order (the name's number). The end block
    /// records it; a first volume's main header says 0 on its own.
    pub volume_number: Option<u32>,
    /// The last bytes of another intact volume of the same set, through its end block: its flags (other than
    /// "more volumes") and layout are taken as the set's. Without it the layout rar 3.0 and later write is assumed
    /// ([`TailDoubt::EndLayoutAssumed`]).
    pub sibling: Option<&'a [u8]>,
}

/// One RAR 1.5-4.x block header: its type, flags, header size and data size.
struct Block {
    kind: u8,
    flags: u16,
    size: usize,
    data: u64,
}

/// The block header at `at`, when `bytes` hold all of it and its CRC is right.
fn block_at(bytes: &[u8], at: usize) -> Option<Block> {
    let head = bytes.get(at..at.checked_add(7)?)?;
    let crc = u16::from_le_bytes([head[0], head[1]]);
    let (kind, flags) = (head[2], u16::from_le_bytes([head[3], head[4]]));
    let size = usize::from(u16::from_le_bytes([head[5], head[6]]));
    let header = bytes.get(at..at.checked_add(size)?)?;
    if size < 7 || crate::crc32::hash(&header[2..]) as u16 != crc {
        return None;
    }
    let u32_at = |i: usize| header.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
    let data = if kind == BLOCK_FILE {
        let low = u64::from(u32_at(7)?);
        let high = if flags & FILE_LARGE != 0 { u64::from(u32_at(32)?) } else { 0 };
        high << 32 | low
    } else if flags & LONG_BLOCK != 0 {
        u64::from(u32_at(7)?)
    } else {
        0
    };
    Some(Block { kind, flags, size, data })
}

/// The flags and size of the end block that `sibling`'s bytes end with.
fn sibling_end(sibling: &[u8]) -> Result<(u16, usize)> {
    let from = sibling.len().saturating_sub(END_WINDOW);
    (from..sibling.len().saturating_sub(6))
        .rev()
        .find_map(|at| block_at(sibling, at).filter(|b| b.kind == BLOCK_END && at + b.size == sibling.len()))
        .map(|b| (b.flags & !END_NEXT_VOLUME, b.size))
        .ok_or(Error::Corrupt("the sibling's bytes do not end with a RAR 4.x end of archive block"))
}

/// The size of an end block with `flags`.
fn end_size(flags: u16) -> usize {
    7 + if flags & END_DATA_CRC != 0 { 4 } else { 0 }
        + if flags & END_VOLUME_NUMBER != 0 { 2 } else { 0 }
        + if flags & END_RESERVED != 0 { 7 } else { 0 }
}

/// Rebuilds the bytes of a RAR 1.5-4.x volume after its last file's packed data: its end of archive block.
///
/// `head` is the surviving start of the volume: at least through the last file header in it. Packed data under the
/// headers is never read and need not be there (zeros will do); bytes beyond the end of the last file's data, if
/// any, are compared with the rebuilt ones. A header there that is cut or fails its CRC marks where the tail starts.
/// `volume_len` is the volume's exact length (from the par2 file description or the yEnc `=ybegin size=`).
///
/// The end block records the CRC32 of every volume byte before it, data included, so `data_crc` is called once
/// with the offset the block starts at and must return the CRC32 of the volume's bytes `0..offset`, from the real
/// bytes ([`crate::crc32::combine`] joins the CRCs of pieces, a Usenet article's, say). `None` from it fails the
/// rebuild: those bytes are needed.
///
/// Fails with [`Error::NotAnArchive`] for anything but a RAR 1.5-4.x volume starting at offset 0,
/// [`Error::Truncated`] when `head` ends before its first file header does, [`Error::Corrupt`] when the volume is
/// too short for its end block or `sibling` holds none, and [`Error::Unsupported`] for encrypted headers (`-hp`), a
/// recovery record (`-rr`, its data covers the volume), a service block after the files, an archive that is not a
/// volume, or a volume number or data CRC that is needed and not given.
pub fn rebuild_rar4_volume_tail(
    head: &[u8],
    volume_len: u64,
    options: Rar4TailOptions<'_>,
    data_crc: &mut dyn FnMut(u64) -> Option<u32>,
) -> Result<RebuiltTail> {
    if head.get(..SIGNATURE.len()) != Some(SIGNATURE) {
        return Err(Error::NotAnArchive);
    }
    let main = block_at(head, SIGNATURE.len()).filter(|b| b.kind == BLOCK_MAIN).ok_or(Error::Truncated)?;
    if main.flags & MAIN_PASSWORD != 0 {
        return Err(Error::Unsupported("encrypted RAR 4.x headers (-hp): their end block is encrypted too".into()));
    }
    if main.flags & MAIN_PROTECT != 0 {
        return Err(Error::Unsupported("a RAR 4.x recovery record: its data covers the whole volume".into()));
    }
    if main.flags & MAIN_VOLUME == 0 {
        return Err(Error::Unsupported("a RAR 4.x archive that is not a volume".into()));
    }
    let mut pos = SIGNATURE.len() + main.size;
    let mut last_split: Option<bool> = None;
    let offset = loop {
        let Some(block) = block_at(head, pos) else {
            // cut or damaged: the tail starts here, after the last file's data
            if last_split.is_none() {
                return Err(Error::Truncated);
            }
            break pos as u64;
        };
        match block.kind {
            BLOCK_FILE => {
                last_split = Some(block.flags & FILE_SPLIT_AFTER != 0);
                let end = (pos + block.size) as u64 + block.data;
                if end >= head.len() as u64 {
                    break end;
                }
                pos = end as usize;
            }
            BLOCK_END if last_split.is_some() => break pos as u64,
            BLOCK_SERVICE if last_split.is_none() => pos = pos + block.size + block.data as usize,
            kind if BLOCKS_REFUSED.contains(&kind) => {
                return Err(Error::Unsupported(format!("a RAR 4.x block of type {kind:#04x} covering the volume")));
            }
            _ if last_split.is_none() => return Err(Error::Truncated),
            kind => {
                return Err(Error::Unsupported(format!("a RAR 4.x block of type {kind:#04x} after the files")));
            }
        }
        if pos > head.len() {
            return Err(Error::Truncated);
        }
    };
    let last_split = last_split.expect("a file header");

    let (mut flags, size, assumed) = match options.sibling {
        Some(sibling) => {
            let (flags, size) = sibling_end(sibling)?;
            if size != end_size(flags) {
                return Err(Error::Unsupported(format!("a RAR 4.x end block of {size} bytes with flags {flags:#06x}")));
            }
            (flags, size, false)
        }
        None => (END_DEFAULT, end_size(END_DEFAULT), true),
    };
    let rest = volume_len.checked_sub(offset).filter(|&r| r >= size as u64);
    let Some(rest) = rest else {
        return Err(Error::Corrupt("the volume is shorter than its end of archive block"));
    };
    let (more, more_doubt) = match (options.more_volumes, last_split) {
        (None, true) => (true, None),
        (None, false) => (false, Some(TailDoubt::MoreVolumesInferred)),
        (Some(false), true) => (false, Some(TailDoubt::MoreVolumesContradicted)),
        (Some(true), false) => (true, Some(TailDoubt::LastFileEnds)),
        (Some(more), _) => (more, None),
    };
    if more {
        flags |= END_NEXT_VOLUME;
    }

    let mut body = Vec::with_capacity(size);
    body.extend_from_slice(&[0, 0, BLOCK_END]);
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&(size as u16).to_le_bytes());
    if flags & END_DATA_CRC != 0 {
        let crc = data_crc(offset).ok_or_else(|| {
            Error::Unsupported("the CRC32 of the volume's bytes before its end block is needed".into())
        })?;
        body.extend_from_slice(&crc.to_le_bytes());
    }
    if flags & END_VOLUME_NUMBER != 0 {
        let number = match options.volume_number {
            Some(n) => n,
            None if main.flags & MAIN_FIRST_VOLUME != 0 => 0,
            None => return Err(Error::Unsupported("the volume's number in its set is needed".into())),
        };
        let number = u16::try_from(number)
            .map_err(|_| Error::Unsupported(format!("volume number {number}: RAR 4.x records 16 bits")))?;
        body.extend_from_slice(&number.to_le_bytes());
    }
    if flags & END_RESERVED != 0 {
        body.extend_from_slice(&[0; 7]);
    }
    let crc = (crate::crc32::hash(&body[2..]) as u16).to_le_bytes();
    body[..2].copy_from_slice(&crc);

    let supplied = head.get(offset as usize..).unwrap_or_default();
    let differs = supplied.iter().zip(&body).any(|(a, b)| a != b) || supplied.iter().skip(body.len()).any(|&b| b != 0);
    let padding = rest - size as u64;
    let doubt = if differs {
        Some(TailDoubt::DiffersFromSupplied)
    } else if padding != 0 {
        Some(TailDoubt::UnexpectedPadding)
    } else {
        more_doubt.or(assumed.then_some(TailDoubt::EndLayoutAssumed))
    };
    Ok(RebuiltTail { offset, bytes: body, padding, exact: doubt.is_none(), doubt })
}
