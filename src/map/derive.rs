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

//! Volume layouts a downloader can know without reading every volume: see `docs/uniform-volumes.md`.
//!
//! - [`MemberMap::from_volume_head`] maps a RAR volume from its first bytes alone (one Usenet article) when those
//!   bytes hold every part header the volume has, as [`VolumeMap::lists_every_part`] tells.
//! - [`derive_uniform_rar`] gives the map of every middle volume of a RAR set whose volumes are all as long as the
//!   first (rar's `-v<size>`), from the first and last volumes' headers, without reading the middle ones.
//! - [`derive_uniform_split`] gives the lengths and offsets of a byte split (`.001`, `.7z.001`, a split ZIP) from
//!   its first and last volumes' lengths, checked against the 7z start header or the ZIP end record.
//! - [`derive_split_from_first`] gives the same layout without the last volume, from the first volume and the
//!   volume count and sizes the caller vouches for (an NZB's, yEnc-decoded), or says it is unknown.
//! - [`rar5_last_volume_len`] says which lengths a set's last RAR 5.0 volume may have when it is built like a
//!   middle sibling: rar pads middle volumes behind their end header, the last one not.
//!
//! Everything derived is what the volumes' own headers say, under the stated rule; nothing is verified against
//! data. Check fetched bytes (part checksums, par2) before trusting what they were read for.
use super::{MapError, MapFormat, MapMethod, MapOptions, MemberMap, VolumeEnd, VolumeMap, VolumeMember};
use std::ops::Range;

impl VolumeMap {
    /// Whether this map, read from only the volume's first `held` bytes, lists every member part the volume holds:
    /// its end header was read, or its last listed part continues into the next volume (`split_after`) with data
    /// that runs past `held`. A part split across volumes is always the last of its volume, so only service headers
    /// (a quick open or recovery record) and the end header can follow it there, and a payload map needs neither.
    pub fn lists_every_part(&self, held: u64) -> bool {
        match self.end {
            VolumeEnd::Complete => true,
            VolumeEnd::Truncated { .. } => {
                self.members.last().is_some_and(|last| last.split_after && last.packed.end > held)
            }
            _ => false,
        }
    }
}

impl MemberMap {
    /// Maps one RAR volume `volume_len` bytes long from its first bytes, `head` (a Usenet article's worth), as
    /// [`Self::from_volume`] does, when they are enough: `Some` when [`VolumeMap::lists_every_part`] holds for them,
    /// `None` when headers lie further in (several members, a volume's last part) and the whole volume must be read.
    /// A `head` as long as the volume (or longer: only `volume_len` bytes are used) is the whole volume, `Some` when
    /// its end header was read.
    ///
    /// Soak r0001 (RustyGet): reading each volume of a 29-volume alternate to its end header cost one more article
    /// per volume, 4.5 MB of a 25 MB map that lent 1.9 MB.
    pub fn from_volume_head(head: &[u8], volume_len: u64, options: MapOptions) -> Result<Option<VolumeMap>, MapError> {
        let held = (head.len() as u64).min(volume_len);
        let map = Self::from_volume(&head[..held as usize], options)?;
        let enough = if held == volume_len { map.end == VolumeEnd::Complete } else { map.lists_every_part(held) };
        Ok(enough.then_some(map))
    }
}

/// Why a layout could not be derived.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeriveRefusal {
    /// A set needs at least three volumes to have a middle one.
    TooFewVolumes,
    /// The volumes are not RAR of one format (RAR 4.x and RAR 5.0 do not mix).
    NotRar,
    /// The headers are encrypted (`-hp`): their padded lengths do not follow from the field lengths.
    HeaderEncrypted,
    /// A map lacks what the rule starts from: the main header, a part continuing into the next volume at the end of
    /// the first, a part continuing from the previous one at the start of the last, of one member.
    Shape(&'static str),
    /// The last volume's map gives a volume number other than `count - 1`.
    VolumeNumber { expected: u32, found: u32 },
    /// The middle parts would hold no data: the first volume's part ends where a middle one's starts.
    NoRoom,
    /// The member's parts would add up to `derived` bytes, not the `expected` its header gives (a stored member's
    /// size, rounded up to whole AES blocks when encrypted). Something in the middle volumes differs from the rule.
    PackedSum { expected: u64, derived: u64 },
    /// A compressed member's parts have no size to add up to: the rule is taken only when a middle volume read in
    /// full agrees with it.
    Unprovable,
    /// Middle volume `volume`, read, differs from what the rule gives it.
    ReadDisagrees { volume: u32 },
    /// The split's lengths do not fit what its 7z start header or ZIP end record says, or the lengths given
    /// contradict each other or the uniform rule.
    SplitMismatch(&'static str),
    /// [`derive_split_from_first`]: what was given does not prove the layout (a size not known, a 7z start header
    /// not held). Nothing contradicts the rule; read more (the last volume, a middle volume's size) and try again or
    /// fall back to [`derive_uniform_split`].
    SplitUnknown(&'static str),
}

impl std::fmt::Display for DeriveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewVolumes => write!(f, "fewer than three volumes"),
            Self::NotRar => write!(f, "not RAR volumes of one format"),
            Self::HeaderEncrypted => write!(f, "encrypted headers"),
            Self::Shape(what) => write!(f, "volume layout: {what}"),
            Self::VolumeNumber { expected, found } => write!(f, "last volume is number {found}, not {expected}"),
            Self::NoRoom => write!(f, "middle parts would hold no data"),
            Self::PackedSum { expected, derived } => {
                write!(f, "parts would add up to {derived} bytes, not {expected}")
            }
            Self::Unprovable => write!(f, "a compressed member's middle layout needs a middle volume read"),
            Self::ReadDisagrees { volume } => write!(f, "volume {volume} read differs from the derived layout"),
            Self::SplitMismatch(what) => write!(f, "split lengths do not fit the {what}"),
            Self::SplitUnknown(what) => write!(f, "split layout not provable: {what}"),
        }
    }
}

impl std::error::Error for DeriveRefusal {}

/// A RAR set whose volumes are all `volume_len` bytes long but the last, as rar writes them with `-v<size>`, given
/// by the maps of its first and last volumes ([`MemberMap::from_volume_head`] is enough for both).
#[derive(Clone, Copy, Debug)]
pub struct UniformRarSet<'a> {
    /// Volume 0's map.
    pub first: &'a VolumeMap,
    /// The length of the first volume, and of every middle one.
    pub volume_len: u64,
    /// The last volume's map.
    pub last: &'a VolumeMap,
    /// How many volumes the set has (the last is `count - 1`).
    pub count: u32,
    /// Middle volumes already read, by zero-based index: each must agree with the rule, which a compressed member
    /// needs (at least one) to take it. No map is derived for them.
    pub read: &'a [(u32, &'a VolumeMap)],
}

/// A middle volume's map as [`derive_uniform_rar`] derives it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DerivedVolume {
    /// Zero-based index in the set.
    pub volume: u32,
    /// The volume's length: the first volume's.
    pub len: u64,
    /// What a [`MemberMap::from_volume_head`] read of the volume's first bytes would give: its one part, continuing
    /// on both sides, with the header and data ranges the rule places, ending [`VolumeEnd::Truncated`] at the end of
    /// that data. The part's own checks (`part_checks`) are not known and left empty; the volume's locator and end
    /// header are not known either.
    pub map: VolumeMap,
}

/// RAR 5.0: how many bytes volume `index`'s number takes in its main header. The first volume records none.
fn rar5_number_len(index: u32) -> u64 {
    if index == 0 { 0 } else { crate::rar5::frame::vint_len(u64::from(index)) as u64 }
}

/// Derives the map of every middle volume of a uniform RAR set (see [`UniformRarSet`]) not read already.
///
/// The rule: one member runs from the end of the first volume through every middle volume into the start of the
/// last. A middle volume's headers are the last volume's (a continuing part of the same member) with the volume
/// number's length in the main header adjusted (RAR 5.0; RAR 4.x records none there), and its part's data ends
/// where the first volume's does (a middle volume's read, when there is one): its length and what follows the data
/// (quick open record, recovery record, end header, rar's padding) are the first volume's. A layout from the first volume's headers is tried too, for sets
/// whose first volume has nothing the others lack.
///
/// The rule is checked, never assumed: a stored member's parts must add up to its size (rounded up to whole AES
/// blocks when encrypted), which a comment, a recovery record or a shorter volume anywhere in the middle would
/// break; a compressed member needs a middle volume read ([`UniformRarSet::read`]) that agrees. Every volume read
/// must agree. Soak r0001 (RustyGet): mapping a 29-volume alternate read 27 middle volumes' first articles, 0.21x
/// of the movie, to lend 1.9 MB.
pub fn derive_uniform_rar(set: &UniformRarSet<'_>) -> Result<Vec<DerivedVolume>, DeriveRefusal> {
    let (first, last) = (set.first, set.last);
    if set.count < 3 {
        return Err(DeriveRefusal::TooFewVolumes);
    }
    let rar5 = match (first.format, last.format) {
        (MapFormat::Rar5, MapFormat::Rar5) => true,
        (MapFormat::Rar4, MapFormat::Rar4) => false,
        _ => return Err(DeriveRefusal::NotRar),
    };
    let all = || std::iter::once(first).chain(std::iter::once(last)).chain(set.read.iter().map(|(_, m)| *m));
    if all().any(|m| m.header_encrypted) {
        return Err(DeriveRefusal::HeaderEncrypted);
    }
    if !first.main_read || !last.main_read {
        return Err(DeriveRefusal::Shape("main header not read"));
    }
    if !first.multi_volume || !first.first_volume || first.volume_number.is_some_and(|n| n != 0) {
        return Err(DeriveRefusal::Shape("the first map is not of a set's first volume"));
    }
    let last_index = set.count - 1;
    match last.volume_number {
        Some(found) if found != last_index => {
            return Err(DeriveRefusal::VolumeNumber { expected: last_index, found });
        }
        None if rar5 => return Err(DeriveRefusal::Shape("the last volume records no number")),
        _ => {}
    }
    let a = first.members.last().ok_or(DeriveRefusal::Shape("no part in the first volume"))?;
    let b = last.members.first().ok_or(DeriveRefusal::Shape("no part in the last volume"))?;
    if !a.split_after || a.split_before || a.is_dir {
        return Err(DeriveRefusal::Shape("the first volume does not end with a part that continues"));
    }
    if !b.split_before || b.split_after {
        return Err(DeriveRefusal::Shape("the last volume does not start with the member's last part"));
    }
    if a.raw_name != b.raw_name
        || a.unpacked_size != b.unpacked_size
        || a.method != b.method
        || a.encrypted != b.encrypted
    {
        return Err(DeriveRefusal::Shape("the first and last parts are not of one member"));
    }
    // A middle part's data ends where a middle volume read has it end, else where the first volume's does (whose
    // quick open record can be longer, caching the headers of members before the split one: then the sum fails).
    let data_end = set.read.first().and_then(|(_, m)| m.members.last()).map_or(a.packed.end, |p| p.packed.end);
    if data_end > set.volume_len || a.packed.start > a.packed.end || b.packed.start > b.packed.end {
        return Err(DeriveRefusal::Shape("part data outside the volume"));
    }
    let number_len = |i: u32| if rar5 { rar5_number_len(i) } else { 0 };
    // Where a middle part's data starts, from a volume's layout: its data start less its own number's length.
    let from_last = b.packed.start.checked_sub(number_len(last_index));
    let from_first = a.packed.start.checked_sub(number_len(0));
    let header_len = b.packed.start - b.header.start.min(b.packed.start);
    let start_of = |base: u64, i: u32| base + number_len(i);
    let middles = 1..last_index;
    let fits = |base: u64| middles.clone().all(|i| start_of(base, i) < data_end);
    let expected = match (a.method, a.unpacked_size) {
        (MapMethod::Stored, Some(size)) if a.encrypted => size.checked_next_multiple_of(16),
        (MapMethod::Stored, Some(size)) => Some(size),
        _ => None,
    };
    let sum = |base: u64| {
        middles.clone().try_fold(a.packed_size.checked_add(b.packed_size)?, |total, i| {
            total.checked_add(data_end - start_of(base, i))
        })
    };
    let agrees_with_read = |base: u64| {
        set.read.iter().all(|&(i, m)| {
            m.members.len() == 1
                && m.members[0].raw_name == a.raw_name
                && m.members[0].split_before
                && m.members[0].split_after
                && m.members[0].packed == (start_of(base, i)..data_end)
        })
    };
    if set.read.iter().any(|&(i, _)| i == 0 || i >= last_index) {
        return Err(DeriveRefusal::Shape("a volume read is not a middle one"));
    }
    let mut refusal = DeriveRefusal::NoRoom;
    let mut chosen = None;
    for base in [from_last, from_first].into_iter().flatten() {
        if !fits(base) {
            continue;
        }
        match expected {
            Some(expected) => match sum(base) {
                Some(derived) if derived == expected => {}
                derived => {
                    refusal = DeriveRefusal::PackedSum { expected, derived: derived.unwrap_or(u64::MAX) };
                    continue;
                }
            },
            None if set.read.is_empty() => {
                refusal = DeriveRefusal::Unprovable;
                continue;
            }
            None => {}
        }
        if !agrees_with_read(base) {
            let volume = set
                .read
                .iter()
                .find(|&&(i, m)| m.members.first().is_none_or(|p| p.packed != (start_of(base, i)..data_end)))
                .map_or(0, |&(i, _)| i);
            refusal = DeriveRefusal::ReadDisagrees { volume };
            continue;
        }
        chosen = Some(base);
        break;
    }
    let base = chosen.ok_or(refusal)?;
    let mut out = Vec::new();
    for i in middles.filter(|i| set.read.iter().all(|&(r, _)| r != *i)) {
        let start = start_of(base, i);
        let member = VolumeMember {
            packed_size: data_end - start,
            packed: start..data_end,
            header: start.saturating_sub(header_len)..start,
            split_before: true,
            split_after: true,
            part_checks: Default::default(),
            checks: None,
            ..a.clone()
        };
        let map = VolumeMap {
            format: first.format,
            main_read: true,
            volume_number: Some(i),
            first_volume: false,
            multi_volume: true,
            new_naming: last.new_naming,
            has_next_volume: false,
            locator: None,
            end_record: None,
            solid: last.solid,
            header_encrypted: false,
            header_cipher: None,
            end: VolumeEnd::Truncated { offset: data_end },
            members: vec![member],
        };
        out.push(DerivedVolume { volume: i, len: set.volume_len, map });
    }
    Ok(out)
}

/// How a byte split's volumes are checked in [`derive_uniform_split`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum SplitKind<'a> {
    /// A plain byte split of one file (`name.001`, ...): only the lengths say anything.
    Bare,
    /// A split 7z (`name.7z.001`, ...): `first_head` holds at least the archive's 32-byte start header, whose next
    /// header offset and size give the whole archive's length.
    SevenZip { first_head: &'a [u8] },
    /// A split ZIP (`name.z01`, ..., `name.zip`): `last_tail` holds the end of the last volume (`.zip`) with its end
    /// of central directory record, which gives the volume count.
    Zip { last_tail: &'a [u8] },
}

/// The volumes of a byte split as [`derive_uniform_split`] derives them.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UniformSplit {
    /// Each volume's range in the joined stream, in order; its length is the volume's.
    pub volumes: Vec<Range<u64>>,
    /// Whether the format's own records confirmed the lengths (7z, ZIP), rather than the rule alone (a bare split).
    pub confirmed: bool,
}

/// Derives the lengths of every volume of a split whose volumes are all as long as the first but the last (7-Zip's
/// `-v`, `split -b`, zip's `-s`), from the first and last volumes' lengths, without reading the middle ones.
///
/// A split 7z's start header gives the archive's length, which the volumes must add up to exactly. A split ZIP's
/// end record gives the volume count and where its directory starts in the last volume. A bare split has no record:
/// check the lengths some other way (Usenet: every yEnc part of a volume carries its length) before relying on them.
pub fn derive_uniform_split(
    kind: SplitKind<'_>,
    first_len: u64,
    last_len: u64,
    count: u32,
) -> Result<UniformSplit, DeriveRefusal> {
    if count < 2 {
        return Err(DeriveRefusal::TooFewVolumes);
    }
    if first_len == 0 || last_len == 0 || last_len > first_len {
        return Err(DeriveRefusal::SplitMismatch("rule: the last volume is the shortest, none is empty"));
    }
    let total = u64::from(count - 1)
        .checked_mul(first_len)
        .and_then(|t| t.checked_add(last_len))
        .ok_or(DeriveRefusal::SplitMismatch("rule: length overflow"))?;
    let confirmed = match kind {
        SplitKind::Bare => false,
        SplitKind::SevenZip { first_head } => {
            let len = seven_zip_archive_len(first_head).ok_or(DeriveRefusal::SplitMismatch("7z start header"))?;
            if len != total {
                return Err(DeriveRefusal::SplitMismatch("7z start header's archive length"));
            }
            true
        }
        SplitKind::Zip { last_tail } => {
            let tail = super::zip_split::from_tail(last_tail, last_len, &MapOptions::new("split.zip"))
                .map_err(|_| DeriveRefusal::SplitMismatch("ZIP end record"))?;
            match tail {
                super::zip_split::TailZip::Found(found) if found.last == count - 1 => {}
                super::zip_split::TailZip::Found(_) => {
                    return Err(DeriveRefusal::SplitMismatch("ZIP end record's volume count"));
                }
                _ => return Err(DeriveRefusal::SplitMismatch("ZIP end record")),
            }
            true
        }
    };
    let volumes = (0..u64::from(count))
        .map(|i| {
            let start = i * first_len;
            start..if i + 1 == u64::from(count) { total } else { start + first_len }
        })
        .collect();
    Ok(UniformSplit { volumes, confirmed })
}

/// How the first volume of a split is checked in [`derive_split_from_first`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum FirstVolume<'a> {
    /// A plain byte split (`name.001`, ...), or any split whose first volume says nothing about the whole (a split
    /// ZIP's `.z01`: its volume count is in the last volume's end record): only the sizes say anything.
    Bare,
    /// A split 7z (`name.7z.001`, ...): `head` is the first volume's first bytes, at least the archive's 32-byte
    /// start header, whose next header offset and size give the whole archive's length.
    SevenZip { head: &'a [u8] },
}

/// A split known from its first volume and what the caller vouches for (an NZB's file list, every size the
/// yEnc-decoded length of that volume), for [`derive_split_from_first`].
#[derive(Clone, Copy, Debug)]
pub struct SplitFromFirst<'a> {
    /// What the first volume says.
    pub first: FirstVolume<'a>,
    /// How many volumes the set has.
    pub count: u32,
    /// Each volume's decoded length by zero-based index, `None` where it is not known (a volume whose every article
    /// is lost). Must hold exactly `count` entries.
    pub sizes: &'a [Option<u64>],
    /// The first volume's length as the caller holds it (the whole volume fetched), when it does: it must be the
    /// size given for volume 0.
    pub first_held_len: Option<u64>,
}

/// A uniform split's layout as [`derive_split_from_first`] derives it: every volume but the last is `volume_len`
/// bytes, back to back in the joined stream. Nothing is allocated per volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SplitLayout {
    /// The length of the first volume and of every middle one.
    pub volume_len: u64,
    /// How many volumes the set has (at least two).
    pub count: u32,
    /// The last volume's length: the size given for it, or the 7z start header's archive length less the other
    /// volumes. `None` for a bare split whose last size is not known: its start is known, its end not.
    pub last_len: Option<u64>,
    /// Whether the format's own record confirmed the lengths (the 7z start header), rather than the sizes alone.
    pub confirmed: bool,
}

impl SplitLayout {
    // The fields are public to read, so a caller can also change them: every method below uses checked arithmetic
    // and gives `None` (or saturates) rather than panicking on a layout `derive_split_from_first` did not produce.

    /// Where the last volume starts in the joined stream: `(count - 1) * volume_len`, checked when derived
    /// (saturates on a layout changed by the caller).
    pub fn last_start(&self) -> u64 {
        u64::from(self.count.saturating_sub(1)).saturating_mul(self.volume_len)
    }

    /// The joined stream's length, when the last volume's length is known.
    pub fn total(&self) -> Option<u64> {
        self.last_len.and_then(|l| self.last_start().checked_add(l))
    }

    /// The zero-based indexes of the middle volumes (empty for two volumes).
    pub fn middles(&self) -> Range<u32> {
        1..self.count.saturating_sub(1).max(1)
    }

    /// Volume `index`'s range in the joined stream. `None` past the last volume, or for the last volume when its
    /// length is not known.
    pub fn volume(&self, index: u32) -> Option<Range<u64>> {
        let last = self.count.checked_sub(1)?;
        if index > last {
            return None;
        }
        let start = u64::from(index).checked_mul(self.volume_len)?;
        let len = if index < last { self.volume_len } else { self.last_len? };
        Some(start..start.checked_add(len)?)
    }

    /// Which volume holds byte `offset` of the joined stream, and where in it: `(volume, offset in the volume)`.
    /// `None` past the end (or, when the last volume's length is not known, past its start).
    pub fn locate(&self, offset: u64) -> Option<(u32, u64)> {
        let last = self.count.checked_sub(1)?;
        let index = offset.checked_div(self.volume_len)?.min(u64::from(last)) as u32;
        let within = offset.checked_sub(u64::from(index).checked_mul(self.volume_len)?)?;
        let len = if index == last { self.last_len? } else { self.volume_len };
        (within < len).then_some((index, within))
    }

    /// Every volume's range, as [`derive_uniform_split`] gives them, when the last volume's length is known. Allocates
    /// one range per volume (`count` of them: as many as the sizes the caller passed).
    pub fn to_uniform_split(&self) -> Option<UniformSplit> {
        self.last_len?;
        let volumes = (0..self.count).map(|i| self.volume(i)).collect::<Option<Vec<_>>>()?;
        Some(UniformSplit { volumes, confirmed: self.confirmed })
    }
}

/// Derives the layout of a split whose volumes are all as long as the first but the last (7-Zip's `-v`, `split -b`,
/// zip's `-s`) from its first volume and the count and sizes the caller vouches for, without the last volume (RustyGet
/// soak r0047: a donor copy that had lost its last volume cost 17.4 MB read to lend 1.8 MB).
///
/// The layout is taken only when it is proved by what is given:
///
/// - `count` is at least two ([`DeriveRefusal::TooFewVolumes`]) and `sizes` holds exactly `count` entries.
/// - Volume 0's size is known and not zero, and the first volume held (`first_held_len`, a 7z `head`) is not
///   longer or shorter than it says.
/// - Every middle volume's size is known and equals volume 0's: a middle size not known is
///   [`DeriveRefusal::SplitUnknown`], one that differs is [`DeriveRefusal::SplitMismatch`].
/// - The last volume, when its size is known, is not empty and not longer than the first.
/// - A split 7z's start header gives the archive's length: the last volume is that less the others, which must be
///   from one byte to `volume_len` and equal the last size given, if any. A head shorter than the 32-byte start header
///   is [`DeriveRefusal::SplitUnknown`]; an invalid one is [`DeriveRefusal::SplitMismatch`].
///
/// A bare split's last length is the size given, or `None` when not known: the middle volumes and the last one's
/// start are still proved by the sizes. Every length sum is checked for overflow. Nothing is verified against data.
pub fn derive_split_from_first(set: &SplitFromFirst<'_>) -> Result<SplitLayout, DeriveRefusal> {
    let count = set.count;
    if count < 2 {
        return Err(DeriveRefusal::TooFewVolumes);
    }
    if u32::try_from(set.sizes.len()).ok() != Some(count) {
        return Err(DeriveRefusal::SplitMismatch("volume count: the sizes given are not one per volume"));
    }
    let volume_len = set.sizes[0].ok_or(DeriveRefusal::SplitUnknown("the first volume's size is not known"))?;
    if volume_len == 0 {
        return Err(DeriveRefusal::SplitMismatch("rule: the first volume is empty"));
    }
    if set.first_held_len.is_some_and(|held| held != volume_len) {
        return Err(DeriveRefusal::SplitMismatch("first volume's size: the volume held has another length"));
    }
    let last_index = (count - 1) as usize;
    for size in &set.sizes[1..last_index] {
        match size {
            None => return Err(DeriveRefusal::SplitUnknown("a middle volume's size is not known")),
            Some(len) if *len != volume_len => {
                return Err(DeriveRefusal::SplitMismatch("rule: a middle volume is not as long as the first"));
            }
            Some(_) => {}
        }
    }
    let given_last = set.sizes[last_index];
    if given_last.is_some_and(|len| len == 0 || len > volume_len) {
        return Err(DeriveRefusal::SplitMismatch("rule: the last volume is the shortest, none is empty"));
    }
    let last_start =
        u64::from(count - 1).checked_mul(volume_len).ok_or(DeriveRefusal::SplitMismatch("rule: length overflow"))?;
    let (last_len, confirmed) = match set.first {
        FirstVolume::Bare => (given_last, false),
        FirstVolume::SevenZip { head } => {
            if head.len() as u64 > volume_len {
                return Err(DeriveRefusal::SplitMismatch("first volume's size: the head held is longer"));
            }
            if head.len() < 32 {
                return Err(DeriveRefusal::SplitUnknown("the 7z start header is not held"));
            }
            let total = seven_zip_archive_len(head).ok_or(DeriveRefusal::SplitMismatch("7z start header"))?;
            let last = total
                .checked_sub(last_start)
                .filter(|&last| last > 0 && last <= volume_len)
                .ok_or(DeriveRefusal::SplitMismatch("7z start header's archive length"))?;
            if given_last.is_some_and(|len| len != last) {
                return Err(DeriveRefusal::SplitMismatch("7z start header's archive length"));
            }
            (Some(last), true)
        }
    };
    if let Some(last) = last_len {
        last_start.checked_add(last).ok_or(DeriveRefusal::SplitMismatch("rule: length overflow"))?;
    }
    Ok(SplitLayout { volume_len, count, last_len, confirmed })
}

/// The whole length of a 7z archive from its start header (the first 32 bytes, checksum checked): the header plus
/// the next header's offset and size. None for bytes that are not a valid 7z start header.
pub fn seven_zip_archive_len(head: &[u8]) -> Option<u64> {
    let head = head.get(..32)?;
    if head[..6] != super::sevenzip::MAGIC || head[6] != 0 {
        return None;
    }
    let stored = u32::from_le_bytes(head[8..12].try_into().ok()?);
    if stored != crate::crc32::hash(&head[12..32]) {
        return None;
    }
    let offset = u64::from_le_bytes(head[12..20].try_into().ok()?);
    let size = u64::from_le_bytes(head[20..28].try_into().ok()?);
    32u64.checked_add(offset)?.checked_add(size)
}

/// The RAR 5.0 end of archive header saying no volume follows, as rar writes it: CRC32, size, type, flags and end
/// flags, eight bytes. It closes a set's last volume.
pub const RAR5_END_HEADER_LEN: u64 = 8;

/// The lengths a set's last RAR 5.0 volume may have when its headers are a middle sibling's (see
/// [`rar5_last_volume_len`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LastVolumeLen {
    /// Built like the sibling to the end: its part, then everything that follows the sibling's part (a quick open
    /// record, the end header, rar's padding).
    pub framed: u64,
    /// The part followed only by the end header ([`RAR5_END_HEADER_LEN`]).
    pub bare: u64,
}

/// Which of [`LastVolumeLen`]'s lengths an actual length fits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LastVolumeFit {
    /// [`LastVolumeLen::bare`], or up to [`LastVolumeLen::BARE_SHORTER`] bytes shorter.
    Bare,
    /// [`LastVolumeLen::framed`], up to [`LastVolumeLen::LONGER`] bytes longer or [`LastVolumeLen::SHORTER`] shorter.
    Framed,
}

impl LastVolumeLen {
    /// How much longer than framed a last volume may be: its size fields can take a byte or two more.
    pub const LONGER: u64 = 8;
    /// How much shorter than framed a last volume may be: rar 7 pads each middle volume with 7 or 8 zero bytes
    /// behind its end header (measured with rar 7.00 on 1 to 6 MB volumes), which the last one lacks, and the quick
    /// open record's copy of the shorter part's size can take a byte or two fewer (RustyGet soak r0002: framed
    /// 685343, par2 685335).
    pub const SHORTER: u64 = 10;
    /// How much shorter than bare a last volume may be: its size fields can take a byte or two fewer.
    pub const BARE_SHORTER: u64 = 2;

    /// Which length `actual` (the volume's exact length, from par2) fits, bare first. None when it fits neither:
    /// the volume holds more than the part (another member's header is far longer than these margins), or lacks
    /// a record the sibling has (a locator), and the layout is not proven.
    pub fn fit(&self, actual: u64) -> Option<LastVolumeFit> {
        if actual <= self.bare && self.bare - actual <= Self::BARE_SHORTER {
            Some(LastVolumeFit::Bare)
        } else if actual <= self.framed.saturating_add(Self::LONGER)
            && self.framed.saturating_sub(actual) <= Self::SHORTER
        {
            Some(LastVolumeFit::Framed)
        } else {
            None
        }
    }
}

/// The lengths of a set's last RAR 5.0 volume whose part is `last_packed` bytes, built from a middle sibling whose
/// part's data starts at `data_offset` (already adjusted for the last volume's number) and is followed by
/// `sibling_tail` bytes. A middle volume is padded to the set's volume size; the last is not, so its par2 length
/// tells which build it is ([`LastVolumeLen::fit`]).
pub fn rar5_last_volume_len(data_offset: u64, last_packed: u64, sibling_tail: u64) -> LastVolumeLen {
    let part_end = data_offset.saturating_add(last_packed);
    LastVolumeLen { framed: part_end.saturating_add(sibling_tail), bare: part_end.saturating_add(RAR5_END_HEADER_LEN) }
}
