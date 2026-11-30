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

//! Places a dead volume of a RAR set storing one large member, and frames it from a readable sibling.
//!
//! A volume is dead when nothing of it arrived, not even its headers. A downloader can borrow the member bytes it
//! held from a verified duplicate and read the volume as a virtual one: a head rebuilt from a sibling, the borrowed
//! bytes, then a rebuilt tail. Two steps:
//!
//! * [`plan_dead_volumes`] decides, from what the set's readable volumes say, where each dead volume's part lies in
//!   the member, which sibling its headers come from, and whether its frame can be [`FrameMode::Exact`] (the volume
//!   as rar wrote it) or only [`FrameMode::Virtual`] (headers that read back, with the part CRC32 left out).
//! * [`frame_dead_volume`] builds that frame from the template's bytes around its part, then reads it back through
//!   zipfast's own RAR 5.0 header reader with zeros standing in for the part, and checks it lists the member as
//!   planned.
//!
//! Every refusal is typed ([`PlanStop`], [`FrameRefusal`]). The borrowed bytes are the caller's responsibility: only
//! the frame is verified here. See `docs/rar5-dead-volume.md`.
//!
//! Written from the RAR 5.0 archive format description and observed behaviour of rar-made volume sets.

use std::task::{Context, Poll, Waker};

use super::frame::{MainHeader, end_of_archive, put_vint_min, read_block, read_vint, vint_len};
use super::volume_headers::{PartHashes, TargetVolume, VolumeHeadersError, rebuild_volume_headers};
use super::{
    FHEXTRA_CRYPT, FHEXTRA_HASH, FHEXTRA_REDIR, FHFL_CRC32, FHFL_DIRECTORY, FHFL_UTIME, HEAD_CRYPT, HEAD_END,
    HEAD_FILE, HEAD_MAIN, HEAD_SERVICE, HFL_EXTRA, HFL_SPLIT_AFTER, HFL_SPLIT_BEFORE, RarFormat, SIGNATURE,
};
use crate::map::{LastVolumeFit, MapFormat, MapMethod, MapOptions, VolumeEnd, VolumeMapBuilder, rar5_last_volume_len};
use crate::progressive::{ProgressiveResult, RangeRead, RangeSource, SourceId, SourceInfo, SourceLength};

/// One volume of the set, in set order (numbered from the volume names: `part01` is index 0).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeState {
    /// On disk and its headers read.
    Readable(ReadableVolume),
    /// Nothing of it arrived.
    Dead(DeadVolume),
    /// Not downloaded yet, or unreadable for another reason.
    Unknown,
}

/// What a readable volume's headers say about the member's part in it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadableVolume {
    /// The volume's format: RAR 5.0, or RAR 1.5 to 4.x.
    pub version: RarFormat,
    /// The volume's length in bytes.
    pub len: u64,
    /// Where the member's part starts in the volume (the end of its file header).
    pub part_start: u64,
    /// The part's length.
    pub part_len: u64,
    /// The part continues from the previous volume.
    pub split_before: bool,
    /// The part continues in the next volume.
    pub split_after: bool,
    /// Whether the bytes before and after the part are all on disk and sound. A volume whose framing lost bytes
    /// still gives its layout, but an identical sibling with intact framing lends the bytes.
    pub framing_intact: bool,
}

/// What is known of a dead volume.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeadVolume {
    /// The size the NZB lists for it (yEnc-encoded, so a little larger than the volume). None when unknown.
    pub nzb_size: Option<u64>,
    /// Its exact length, from the par2 file list. Required for the set's last volume.
    pub exact_len: Option<u64>,
    /// The CRC32 its file header records, when known: of the part's bytes for a middle volume, of the whole file
    /// for the last (see [`whole_file_crc32`]).
    pub part_crc: Option<u32>,
}

/// The member the set stores, from the first volume's headers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemberInfo {
    /// The member's name as stored. The framed file header must carry exactly this name.
    pub name: String,
    /// The member's full unpacked size. Stored, so also the sum of its parts.
    pub unpacked_size: u64,
    /// The headers are encrypted (`-hp`).
    pub headers_encrypted: bool,
    /// The member's data is encrypted (`-p`).
    pub encrypted: bool,
    /// The member is compressed.
    pub compressed: bool,
    /// The member's hash is BLAKE2sp (`-htb`), not CRC32.
    pub blake2sp: bool,
}

impl MemberInfo {
    fn unusable(&self) -> Option<Unusable> {
        if self.headers_encrypted {
            Some(Unusable::EncryptedHeaders)
        } else if self.encrypted {
            Some(Unusable::EncryptedMember)
        } else if self.compressed {
            Some(Unusable::Compressed)
        } else if self.blake2sp {
            Some(Unusable::NotCrc32)
        } else {
            None
        }
    }
}

/// Planning options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanOptions {
    /// Plan an [`FrameMode::Exact`] frame when the part CRC32 and the exact length are known (default true). False
    /// plans every frame [`FrameMode::Virtual`].
    pub prefer_exact: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        PlanOptions { prefer_exact: true }
    }
}

/// How a dead volume is framed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameMode {
    /// The volume as rar wrote it, byte for byte (quick open record, padding and all), from
    /// [`super::rebuild_volume_headers`]: needs the part CRC32 and the exact volume length. Par2 verifies it.
    Exact,
    /// A volume that reads back as the planned part: the main header without its locator, the file header with the
    /// given CRC32 or none (its flag cleared and its four bytes dropped), and only the end header behind the part.
    /// Its head and tail are shorter than the real volume's, and par2 does not verify it.
    Virtual,
}

/// Why a plan or frame has its [`FrameMode`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModeReason {
    /// Exact: the part CRC32 and the exact length are both known.
    PartCrcAndExactLength,
    /// Virtual: [`PlanOptions::prefer_exact`] is false.
    VirtualRequested,
    /// Virtual: the part CRC32 is not known. A middle part goes without one, so it can be handed to the extractor
    /// before every borrowed byte is in.
    NoPartCrc,
    /// Virtual: the volume's exact length (par2) is not known.
    NoExactLength,
    /// Virtual: the exact rebuild was refused (frames only; see [`ExactRefusal`]).
    ExactRefused(ExactRefusal),
}

/// Why [`super::rebuild_volume_headers`] could not give an exact frame: its [`VolumeHeadersError`], kept as a kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ExactRefusal {
    NotRar5,
    Truncated,
    Corrupt,
    EncryptedHeaders,
    RecoveryRecord,
    PerVolumeRecord,
    LayoutDiffers,
    MissingHash,
    EncryptedFinalPart,
    SizeMismatch,
    FirstVolumeUnproven,
    ReserveUnknown,
    QuickOpenMode,
    Doubt,
    Io,
    /// The rebuilt frame's head, tail or part length is not the plan's.
    PlanDiffers,
    /// The rebuilt frame does not read back as planned.
    ReadBack,
}

impl From<&VolumeHeadersError> for ExactRefusal {
    fn from(e: &VolumeHeadersError) -> Self {
        match e {
            VolumeHeadersError::NotRar5 => Self::NotRar5,
            VolumeHeadersError::Truncated => Self::Truncated,
            VolumeHeadersError::Corrupt(_) => Self::Corrupt,
            VolumeHeadersError::EncryptedHeaders => Self::EncryptedHeaders,
            VolumeHeadersError::RecoveryRecord => Self::RecoveryRecord,
            VolumeHeadersError::PerVolumeRecord(_) => Self::PerVolumeRecord,
            VolumeHeadersError::LayoutDiffers(_) => Self::LayoutDiffers,
            VolumeHeadersError::MissingHash(_) => Self::MissingHash,
            VolumeHeadersError::EncryptedFinalPart => Self::EncryptedFinalPart,
            VolumeHeadersError::SizeMismatch { .. } => Self::SizeMismatch,
            VolumeHeadersError::FirstVolumeUnproven => Self::FirstVolumeUnproven,
            VolumeHeadersError::ReserveUnknown => Self::ReserveUnknown,
            VolumeHeadersError::QuickOpenMode => Self::QuickOpenMode,
            VolumeHeadersError::Doubt(_) => Self::Doubt,
            VolumeHeadersError::Io(_) => Self::Io,
        }
    }
}

/// Why the whole set is unusable for borrowing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unusable {
    /// The headers are encrypted (`-hp`).
    EncryptedHeaders,
    /// The member is encrypted (`-p`).
    EncryptedMember,
    /// The member is compressed.
    Compressed,
    /// The member's hash is BLAKE2sp (`-htb`).
    NotCrc32,
}

/// Why no readable sibling gives a dead volume's layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoTemplate {
    /// No readable middle volume (neither the first nor the last, its part continuing both ways) exists.
    NoSibling,
    /// The nearest siblings before and after give different layouts.
    Disagree { before: usize, after: usize },
    /// The siblings' framing lost bytes, and no identical sibling with intact framing exists.
    FramingDamaged,
}

/// Why planning stopped. Plans made before it are kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PlanStop {
    /// The set cannot be borrowed for: encrypted, compressed, or not CRC32. Nothing is planned.
    Unusable(Unusable),
    /// The set lists no volumes.
    EmptySet,
    /// The first volume is not readable.
    FirstNotReadable,
    /// Volume `index`, before a dead one, is not on disk or not readable yet; `found` of the set's volumes are.
    NotReadable { index: usize, found: usize },
    /// No readable sibling gives volume `index`'s layout.
    NoTemplate { index: usize, cause: NoTemplate },
    /// Volume `index` may be the set's last: it would close the member though it is not the listed last volume, or
    /// the member already ended.
    MayBeLast { index: usize },
    /// Volume `index` would be the last, and par2 gives no length for it.
    LastNeedsPar2Len { index: usize },
    /// Volume `index` would be the last, and par2 lists a length that fits neither expected length.
    LastLenMismatch { index: usize, par2_len: u64, framed: u64, bare: u64 },
    /// Volume `index` is listed at `listed` bytes, which does not fit a volume of `expected` bytes.
    NzbSizeMisfit { index: usize, listed: u64, expected: u64 },
    /// Volume `index`'s exact length is not the `expected` one its sibling gives.
    ExactLenMisfit { index: usize, exact: u64, expected: u64 },
    /// Volume `index` would end at member offset `end`, past the member's `member_size`.
    PastMemberEnd { index: usize, end: u64, member_size: u64 },
    /// The volumes up to `index` hold more than the member.
    MoreThanMember { index: usize },
    /// The parts up to readable volume `index` add up to `parts` bytes, which contradicts the member's
    /// `member_size`: more than it, or less when that volume closes the member. Every plan made before is dropped,
    /// since its placement rests on those sums.
    MemberSizeMismatch { index: usize, parts: u64, member_size: u64 },
    /// Dead last volume `index` would hold `part_len` bytes, more than a middle volume's `max`: rar never writes a
    /// last volume larger than a middle one, so volumes are missing from the set.
    LastTooLarge { index: usize, part_len: u64, max: u64 },
    /// Volume `index` is a RAR 1.5 to 4.x last volume: its part must carry the whole file's checksum.
    Rar4LastVolume { index: usize },
    /// Volume `index` is not of the first volume's format.
    MixedVersions { index: usize },
    /// Volume `index`'s readable values are impossible (its part runs past its end, its split flags contradict its
    /// place, a sum overflows).
    Inconsistent { index: usize, what: &'static str },
}

impl std::fmt::Display for PlanStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Unusable(why) => write!(f, "cannot be borrowed: {why:?}"),
            Self::EmptySet => f.write_str("the set lists no volumes"),
            Self::FirstNotReadable => f.write_str("volume 1 is not readable"),
            Self::NotReadable { index, found } => {
                write!(f, "volume {} is not on disk or not readable yet ({found} found)", index + 1)
            }
            Self::NoTemplate { index, cause } => {
                write!(f, "no readable sibling gives volume {}'s layout ({cause:?})", index + 1)
            }
            Self::MayBeLast { index } => write!(f, "volume {} may be the set's last", index + 1),
            Self::LastNeedsPar2Len { index } => {
                write!(f, "volume {} would be the last, and par2 gives no length", index + 1)
            }
            Self::LastLenMismatch { index, par2_len, framed, bare } => write!(
                f,
                "volume {} would be the last, and par2 lists {par2_len} bytes, not {framed} or {bare}",
                index + 1
            ),
            Self::NzbSizeMisfit { index, listed, expected } => write!(
                f,
                "volume {} is listed at {listed} bytes, which does not fit a volume of {expected} bytes",
                index + 1
            ),
            Self::ExactLenMisfit { index, exact, expected } => {
                write!(f, "volume {} is {exact} bytes, not the {expected} its sibling gives", index + 1)
            }
            Self::PastMemberEnd { index, end, member_size } => {
                write!(f, "volume {} would end at {end}, past the member's end at {member_size}", index + 1)
            }
            Self::MoreThanMember { index } => write!(f, "the volumes up to {} hold more than the member", index + 1),
            Self::MemberSizeMismatch { index, parts, member_size } => write!(
                f,
                "the parts up to volume {} add up to {parts} bytes, not the member's {member_size}",
                index + 1
            ),
            Self::LastTooLarge { index, part_len, max } => {
                write!(f, "volume {} would be the last with {part_len} bytes, more than a middle's {max}", index + 1)
            }
            Self::Rar4LastVolume { index } => write!(f, "volume {} is a RAR 1.5-4.x last volume", index + 1),
            Self::MixedVersions { index } => write!(f, "volume {} is of another RAR version", index + 1),
            Self::Inconsistent { index, what } => write!(f, "volume {}'s headers are impossible: {what}", index + 1),
        }
    }
}

impl std::error::Error for PlanStop {}

/// Where one dead volume goes and how it is framed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadVolumePlan {
    /// The dead volume's index in the set.
    pub index: usize,
    /// The sibling lending its head and tail bytes.
    pub template: usize,
    /// The template's own layout, which its bytes must match ([`FrameInput`]).
    pub template_layout: ReadableVolume,
    /// The set's format.
    pub version: RarFormat,
    /// Whether this is the set's last volume.
    pub last: bool,
    /// Where the part starts in the member.
    pub member_offset: u64,
    /// The part's length.
    pub part_len: u64,
    /// The dead volume's length as rar wrote it: the template's for a middle volume, par2's for the last.
    pub volume_len: u64,
    /// The bytes in front of the part and behind it in that volume. A [`FrameMode::Virtual`] frame's are shorter:
    /// see [`DeadVolumeFrame`].
    pub head_len: u64,
    pub tail_len: u64,
    /// The dead volume's volume number width less the template's, in bytes (RAR 5.0 writes it as a variable
    /// length integer). The part starts this much later than the template's and is this much shorter.
    pub width_shift: i8,
    /// The dead volume's exact length, when known (par2).
    pub exact_len: Option<u64>,
    /// The CRC32 its file header records, when known.
    pub part_crc: Option<u32>,
    /// Which last-volume length par2's fits, for the last volume.
    pub last_fit: Option<LastVolumeFit>,
    pub mode: FrameMode,
    pub reason: ModeReason,
}

impl DeadVolumePlan {
    /// The plan with the part CRC32 now known (for the last volume, the whole file's: see [`whole_file_crc32`]).
    /// A plan Virtual only for want of it becomes Exact when the exact length is known.
    pub fn with_part_crc(mut self, crc: u32) -> Self {
        self.part_crc = Some(crc);
        if self.reason == ModeReason::NoPartCrc {
            (self.mode, self.reason) = match self.exact_len {
                Some(_) => (FrameMode::Exact, ModeReason::PartCrcAndExactLength),
                None => (FrameMode::Virtual, ModeReason::NoExactLength),
            };
        }
        self
    }
}

/// The plans made, in set order, and why planning stopped, if it did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeadVolumePlans {
    pub plans: Vec<DeadVolumePlan>,
    pub stop: Option<PlanStop>,
}

/// Plans every dead volume of `set`, in order, until the first problem.
///
/// The first volume must be readable. A dead volume's part starts in the member at the sum of the parts before it.
/// Its headers come from the nearest readable middle sibling before it and the nearest after it (preferring
/// siblings whose RAR 5.0 volume number has the same width), which must agree. A middle volume takes the
/// template's length and part length (shifted by the volume number width difference); the set's last volume takes
/// what is left of the member and needs a par2 length matching [`rar5_last_volume_len`].
pub fn plan_dead_volumes(set: &[VolumeState], member: &MemberInfo, opts: &PlanOptions) -> DeadVolumePlans {
    let mut out = DeadVolumePlans::default();
    if let Err(stop) = plan_into(set, member, opts, &mut out.plans) {
        out.stop = Some(stop);
    }
    out
}

fn plan_into(
    set: &[VolumeState],
    member: &MemberInfo,
    opts: &PlanOptions,
    plans: &mut Vec<DeadVolumePlan>,
) -> Result<(), PlanStop> {
    if let Some(why) = member.unusable() {
        return Err(PlanStop::Unusable(why));
    }
    let first = match set.first() {
        None => return Err(PlanStop::EmptySet),
        Some(VolumeState::Readable(v)) => *v,
        Some(_) => return Err(PlanStop::FirstNotReadable),
    };
    let version = first.version;
    let found = set.iter().filter(|s| matches!(s, VolumeState::Readable(_))).count();
    let size = member.unpacked_size;
    let mut offset = 0u64;
    let mut ended = false;
    let mut blocked = None;
    for (index, state) in set.iter().enumerate() {
        match state {
            VolumeState::Readable(v) => {
                if v.version != version {
                    return Err(PlanStop::MixedVersions { index });
                }
                check_readable(index, v)?;
                if ended {
                    // Past the member's last part: another member's volume, nothing of this one.
                    continue;
                }
                if index > 0 && !v.split_before {
                    return Err(unproven(
                        plans,
                        PlanStop::Inconsistent { index, what: "a later volume's part does not continue the member" },
                    ));
                }
                ended = !v.split_after;
                if blocked.is_some() {
                    // An unknown volume's part is missing from the sum: it can no longer be checked. No dead volume
                    // is planned past it either.
                    continue;
                }
                offset = offset
                    .checked_add(v.part_len)
                    .ok_or(PlanStop::Inconsistent { index, what: "the parts' sum overflows" })?;
                if offset > size && plans.is_empty() {
                    return Err(PlanStop::MoreThanMember { index });
                }
                if offset > size || (ended && offset != size) {
                    // The parts do not add up to the member: every dead placement made so far is unproven.
                    return Err(unproven(
                        plans,
                        PlanStop::MemberSizeMismatch { index, parts: offset, member_size: size },
                    ));
                }
            }
            VolumeState::Unknown => {
                blocked.get_or_insert(index);
            }
            VolumeState::Dead(dead) => {
                if let Some(index) = blocked {
                    return Err(PlanStop::NotReadable { index, found });
                }
                if ended || offset >= size {
                    return Err(PlanStop::MayBeLast { index });
                }
                let last = index + 1 == set.len();
                if last && version == RarFormat::Rar4 {
                    return Err(PlanStop::Rar4LastVolume { index });
                }
                let template = choose_template(set, index, version)?;
                let plan = if last {
                    plan_last(index, dead, &template, version, offset, size, opts)?
                } else {
                    plan_middle(index, dead, &template, version, offset, size, opts)?
                };
                offset = offset
                    .checked_add(plan.part_len)
                    .ok_or(PlanStop::Inconsistent { index, what: "the parts' sum overflows" })?;
                ended = last;
                plans.push(plan);
            }
        }
    }
    Ok(())
}

/// Drops every plan made so far (their placements rest on sums now shown wrong) and returns `stop`.
fn unproven(plans: &mut Vec<DeadVolumePlan>, stop: PlanStop) -> PlanStop {
    plans.clear();
    stop
}

fn check_readable(index: usize, v: &ReadableVolume) -> Result<(), PlanStop> {
    let inconsistent = |what| PlanStop::Inconsistent { index, what };
    let end = v.part_start.checked_add(v.part_len).ok_or(inconsistent("the part's end overflows"))?;
    if end > v.len {
        return Err(inconsistent("the part runs past the volume's end"));
    }
    if index == 0 && v.split_before {
        return Err(inconsistent("the first volume's part continues from a previous one"));
    }
    if v.part_start < SIGNATURE.len() as u64 {
        return Err(inconsistent("the part starts inside the signature"));
    }
    Ok(())
}

/// The width of a RAR 5.0 volume number (0 for RAR 4.x, whose number is fixed width).
fn width(version: RarFormat, index: usize) -> i8 {
    match version {
        RarFormat::Rar5 => vint_len(index as u64) as i8,
        RarFormat::Rar4 => 0,
    }
}

/// The dead volume's layout as one sibling gives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Layout {
    part_start: u64,
    /// The part length of a middle volume.
    part_len: u64,
    len: u64,
    tail_len: u64,
}

struct Template {
    index: usize,
    volume: ReadableVolume,
    shift: i8,
    layout: Layout,
}

fn layout_from(v: &ReadableVolume, shift: i8, dead: usize) -> Result<Layout, PlanStop> {
    let overflow = PlanStop::Inconsistent { index: dead, what: "the shifted layout overflows" };
    let s = u64::from(shift.unsigned_abs());
    let (part_start, part_len) = if shift >= 0 {
        (v.part_start.checked_add(s), v.part_len.checked_sub(s))
    } else {
        (v.part_start.checked_sub(s), v.part_len.checked_add(s))
    };
    let tail_len = v.part_start.checked_add(v.part_len).and_then(|e| v.len.checked_sub(e));
    match (part_start, part_len, tail_len) {
        (Some(part_start), Some(part_len), Some(tail_len)) if part_len > 0 => {
            Ok(Layout { part_start, part_len, len: v.len, tail_len })
        }
        _ => Err(overflow),
    }
}

fn middle(set: &[VolumeState], i: usize, version: RarFormat) -> Option<ReadableVolume> {
    if i == 0 || i + 1 >= set.len() {
        return None;
    }
    match set[i] {
        VolumeState::Readable(v) if v.version == version && v.split_before && v.split_after => Some(v),
        _ => None,
    }
}

/// The nearest readable middle sibling among `range` (nearest first), preferring the dead volume's width.
fn nearest(
    set: &[VolumeState],
    range: impl Iterator<Item = usize> + Clone,
    dead: usize,
    version: RarFormat,
) -> Option<usize> {
    let w = width(version, dead);
    let mut any = None;
    for i in range {
        if middle(set, i, version).is_some() {
            if width(version, i) == w {
                return Some(i);
            }
            any.get_or_insert(i);
        }
    }
    any
}

fn choose_template(set: &[VolumeState], dead: usize, version: RarFormat) -> Result<Template, PlanStop> {
    let before = nearest(set, (1..dead).rev(), dead, version);
    let after = nearest(set, dead + 1..set.len().saturating_sub(1), dead, version);
    let layout_of = |i: usize| -> Result<(ReadableVolume, i8, Layout), PlanStop> {
        let v = middle(set, i, version).ok_or(PlanStop::Inconsistent { index: i, what: "not a middle volume" })?;
        let shift = width(version, dead) - width(version, i);
        Ok((v, shift, layout_from(&v, shift, dead)?))
    };
    let mut sides: Vec<(usize, ReadableVolume, i8, Layout)> = Vec::with_capacity(2);
    for i in [before, after].into_iter().flatten() {
        let (v, shift, layout) = layout_of(i)?;
        sides.push((i, v, shift, layout));
    }
    if let [(b, _, _, lb), (a, _, _, la)] = sides[..]
        && lb != la
    {
        return Err(PlanStop::NoTemplate { index: dead, cause: NoTemplate::Disagree { before: b, after: a } });
    }
    if sides.is_empty() {
        return Err(PlanStop::NoTemplate { index: dead, cause: NoTemplate::NoSibling });
    }
    // The same width first, then the nearer, then the one before.
    let w = width(version, dead);
    sides.sort_by_key(|&(i, _, _, _)| (width(version, i) != w, i.abs_diff(dead), i > dead));
    for &(i, v, shift, layout) in &sides {
        if v.framing_intact {
            return Ok(Template { index: i, volume: v, shift, layout });
        }
        // An identical sibling (same length, part start and part length) with intact framing lends its bytes.
        let identical = (1..set.len().saturating_sub(1))
            .filter(|&j| j != dead)
            .filter_map(|j| middle(set, j, version).map(|u| (j, u)))
            .filter(|(_, u)| u.framing_intact && u.len == v.len && u.part_start == v.part_start)
            .filter(|(_, u)| u.part_len == v.part_len)
            .min_by_key(|&(j, _)| j.abs_diff(dead));
        if let Some((j, u)) = identical {
            let shift = w - width(version, j);
            let layout_j = layout_from(&u, shift, dead)?;
            if layout_j == layout {
                return Ok(Template { index: j, volume: u, shift, layout });
            }
        }
    }
    Err(PlanStop::NoTemplate { index: dead, cause: NoTemplate::FramingDamaged })
}

fn mode_for(opts: &PlanOptions, part_crc: Option<u32>, exact_len: Option<u64>) -> (FrameMode, ModeReason) {
    if !opts.prefer_exact {
        (FrameMode::Virtual, ModeReason::VirtualRequested)
    } else if part_crc.is_none() {
        (FrameMode::Virtual, ModeReason::NoPartCrc)
    } else if exact_len.is_none() {
        (FrameMode::Virtual, ModeReason::NoExactLength)
    } else {
        (FrameMode::Exact, ModeReason::PartCrcAndExactLength)
    }
}

/// Whether an NZB size `listed` fits a volume of `expected` bytes: at least that, at most a sixteenth (yEnc
/// overhead) plus `slack` more.
fn nzb_fits(listed: u64, expected: u64, slack: u64) -> bool {
    listed >= expected
        && expected.checked_add(expected / 16).and_then(|m| m.checked_add(slack)).is_none_or(|m| listed <= m)
}

fn plan_middle(
    index: usize,
    dead: &DeadVolume,
    t: &Template,
    version: RarFormat,
    offset: u64,
    size: u64,
    opts: &PlanOptions,
) -> Result<DeadVolumePlan, PlanStop> {
    let l = t.layout;
    let end =
        offset.checked_add(l.part_len).ok_or(PlanStop::Inconsistent { index, what: "the part's end overflows" })?;
    if end > size {
        return Err(PlanStop::PastMemberEnd { index, end, member_size: size });
    }
    if end == size {
        return Err(PlanStop::MayBeLast { index });
    }
    if let Some(listed) = dead.nzb_size
        && !nzb_fits(listed, l.len, 0)
    {
        return Err(PlanStop::NzbSizeMisfit { index, listed, expected: l.len });
    }
    if let Some(exact) = dead.exact_len
        && exact != l.len
    {
        return Err(PlanStop::ExactLenMisfit { index, exact, expected: l.len });
    }
    let (mode, reason) = mode_for(opts, dead.part_crc, dead.exact_len);
    Ok(DeadVolumePlan {
        index,
        template: t.index,
        template_layout: t.volume,
        version,
        last: false,
        member_offset: offset,
        part_len: l.part_len,
        volume_len: l.len,
        head_len: l.part_start,
        tail_len: l.tail_len,
        width_shift: t.shift,
        exact_len: dead.exact_len,
        part_crc: dead.part_crc,
        last_fit: None,
        mode,
        reason,
    })
}

/// Slack the NZB size of a last volume may have beyond a middle volume's.
const LAST_NZB_SLACK: u64 = 1024;

fn plan_last(
    index: usize,
    dead: &DeadVolume,
    t: &Template,
    version: RarFormat,
    offset: u64,
    size: u64,
    opts: &PlanOptions,
) -> Result<DeadVolumePlan, PlanStop> {
    let l = t.layout;
    let part_len = size - offset; // offset < size: checked by the caller
    if part_len > l.part_len {
        return Err(PlanStop::LastTooLarge { index, part_len, max: l.part_len });
    }
    let par2_len = dead.exact_len.ok_or(PlanStop::LastNeedsPar2Len { index })?;
    let lens = rar5_last_volume_len(l.part_start, part_len, l.tail_len);
    let mismatch = PlanStop::LastLenMismatch { index, par2_len, framed: lens.framed, bare: lens.bare };
    let fit = lens.fit(par2_len).ok_or(mismatch)?;
    let part_end = l.part_start.checked_add(part_len).ok_or(mismatch)?;
    let tail_len = par2_len.checked_sub(part_end).filter(|&t| t > 0).ok_or(mismatch)?;
    if let Some(listed) = dead.nzb_size
        && !nzb_fits(listed, par2_len, LAST_NZB_SLACK)
    {
        return Err(PlanStop::NzbSizeMisfit { index, listed, expected: par2_len });
    }
    let (mode, reason) = mode_for(opts, dead.part_crc, Some(par2_len));
    Ok(DeadVolumePlan {
        index,
        template: t.index,
        template_layout: t.volume,
        version,
        last: true,
        member_offset: offset,
        part_len,
        volume_len: par2_len,
        head_len: l.part_start,
        tail_len,
        width_shift: t.shift,
        exact_len: Some(par2_len),
        part_crc: dead.part_crc,
        last_fit: Some(fit),
        mode,
        reason,
    })
}

/// The whole file's CRC32 from its parts' CRC32s and lengths, in order: what a dead last volume's file header
/// records. Empty input is the CRC32 of nothing (0).
pub fn whole_file_crc32(parts: &[(u32, u64)]) -> u32 {
    parts.iter().fold(0u32, |acc, &(crc, len)| crate::crc32::combine(acc, crc, len))
}

/// The template's bytes for [`frame_dead_volume`].
#[derive(Clone, Copy, Debug)]
pub struct FrameInput<'a> {
    /// The template from offset 0 up to its part: [`DeadVolumePlan::template_layout`]'s `part_start` bytes.
    pub template_head: &'a [u8],
    /// The template after its part, to its end.
    pub template_tail: &'a [u8],
    /// For the last volume: whether every earlier part is complete, so the whole file's CRC32 in the plan is
    /// final. A last volume is refused until it is.
    pub earlier_parts_complete: bool,
    /// The borrowed data's length, when the caller has it: refused unless it is the plan's part length.
    pub borrowed_len: Option<u64>,
}

/// A framed dead volume: `head`, then the borrowed part (`part_len` bytes at `part_offset`), then `tail`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeadVolumeFrame {
    pub head: Vec<u8>,
    /// Where the part starts in the framed volume: `head.len()`.
    pub part_offset: u64,
    pub part_len: u64,
    pub tail: Vec<u8>,
    /// The CRC32 the file header records, if any.
    pub part_crc: Option<u32>,
    /// The mode the frame was built in: the plan's, or Virtual when the exact rebuild was refused.
    pub mode: FrameMode,
    pub reason: ModeReason,
}

impl DeadVolumeFrame {
    /// The framed volume's length.
    pub fn len(&self) -> u64 {
        self.part_offset.saturating_add(self.part_len).saturating_add(self.tail.len() as u64)
    }

    /// Never true: a frame always has a head.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Why a template's bytes are refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TemplateFault {
    /// The head does not start with the RAR 5.0 signature.
    NoSignature,
    /// The head or tail ends inside a header.
    Truncated,
    /// A header fails its checksum or its sizes are impossible.
    Corrupt(&'static str),
    /// The headers are encrypted (`-hp`).
    EncryptedHeaders,
    /// The first header is not a main header.
    NoMainHeader,
    /// The main header has no volume number.
    MainHeaderNoVolumeNumber,
    /// The main header has a data area.
    MainHeaderWithData,
    /// The main header's volume number is not the template's index.
    VolumeNumber,
    /// A header with data comes before the file header.
    DataBeforeFile,
    /// No file header comes before the part.
    NoFileHeader,
    /// The file header does not end where the part starts.
    FileHeaderNotAtPart,
    /// The file header is a directory's.
    NotAFile,
    /// The part is compressed.
    CompressedPart,
    /// The part has an encryption record.
    EncryptedPart,
    /// The part's hash is not CRC32 (a BLAKE2sp record).
    NotCrc32,
    /// The file header has a redirection record (a symbolic or hard link, a junction): not the member's data.
    Redirection,
    /// A file header follows the part.
    FileAfterPart,
    /// No end of archive header follows the part.
    NoEndHeader,
}

/// Why the rebuilt frame does not read back as planned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReadBack {
    /// The header reader refused the frame, or did not reach its end header.
    DoesNotRead,
    /// It lists no file.
    NoFile,
    /// It lists another file (a name or unpacked size other than the member's), or more than one.
    OtherFile,
    /// The file is compressed, encrypted or a directory.
    NotStored,
    /// The split flags are not split-before and split-after exactly when the volume is not the last.
    SplitFlags,
    /// The part length or start is not the plan's.
    PartPlacement,
    /// The volume number or "more volumes" flag is not the dead volume's.
    VolumeFacts,
    /// The recorded CRC32 is not the one asked for.
    Crc,
}

/// Why [`frame_dead_volume`] refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FrameRefusal {
    /// The set is not RAR 5.0.
    UnsupportedVersion,
    /// The template's bytes are not as its plan says (a sibling changed in the meantime): lengths, part length.
    TemplateChanged,
    /// The template's headers cannot be framed from.
    Template(TemplateFault),
    /// A last volume while earlier parts are incomplete.
    LastVolumeIncomplete,
    /// A last volume without the whole file's CRC32.
    LastVolumeNeedsCrc,
    /// The borrowed data's length is not the plan's.
    BorrowedLengthDiffers { planned: u64, given: u64 },
    /// The frame's length overflows.
    Overflow,
    /// The rebuilt headers do not read back as planned.
    ReadBack(ReadBack),
}

impl std::fmt::Display for FrameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("an unsupported RAR version"),
            Self::TemplateChanged => f.write_str("the sibling volume changed"),
            Self::Template(fault) => write!(f, "the sibling headers cannot be framed from: {fault:?}"),
            Self::LastVolumeIncomplete => f.write_str("a last volume while earlier parts still have holes"),
            Self::LastVolumeNeedsCrc => f.write_str("a last volume needs the whole file's CRC32"),
            Self::BorrowedLengthDiffers { planned, given } => {
                write!(f, "borrowed data is {given} bytes, the plan {planned}")
            }
            Self::Overflow => f.write_str("the frame's length overflows"),
            Self::ReadBack(why) => write!(f, "the rebuilt headers do not read back: {why:?}"),
        }
    }
}

impl std::error::Error for FrameRefusal {}

/// The template's headers as the frame needs them.
struct Parsed<'a> {
    main: MainHeader,
    /// Headers between the main and file headers, raw.
    between: &'a [u8],
    file: FileHeader<'a>,
}

/// The template's file header, split into what is kept raw and what is rewritten.
struct FileHeader<'a> {
    size_width: usize,
    kind_raw: &'a [u8],
    flags: u64,
    flags_width: usize,
    extra_size_raw: &'a [u8],
    data_width: usize,
    file_flags: u64,
    file_flags_width: usize,
    /// From after the file flags to the CRC32 field's place: unpacked size, attributes, mtime.
    before_crc: &'a [u8],
    /// From after the CRC32 field to the end of the header: compression through name, then the extra area.
    after_crc: &'a [u8],
}

fn fault(f: TemplateFault) -> FrameRefusal {
    FrameRefusal::Template(f)
}

fn block_fault(e: crate::error::Error) -> FrameRefusal {
    match e {
        crate::error::Error::Corrupt(what) => fault(TemplateFault::Corrupt(what)),
        crate::error::Error::Truncated => fault(TemplateFault::Truncated),
        _ => fault(TemplateFault::Corrupt("RAR 5.0 header")),
    }
}

impl<'a> FileHeader<'a> {
    fn parse(block: &'a [u8]) -> Result<FileHeader<'a>, FrameRefusal> {
        let bad = |what| fault(TemplateFault::Corrupt(what));
        let (size, size_width) = read_vint(block, 4).ok_or(bad("header size"))?;
        let end = usize::try_from(size)
            .ok()
            .and_then(|s| (4 + size_width).checked_add(s))
            .filter(|&e| e == block.len())
            .ok_or(bad("header size"))?;
        let mut at = 4 + size_width;
        let (_, n) = read_vint(block, at).ok_or(bad("header type"))?;
        let kind_raw = &block[at..at + n];
        at += n;
        let (flags, flags_width) = read_vint(block, at).ok_or(bad("header flags"))?;
        at += flags_width;
        let extra_start = at;
        let mut extra_len = 0u64;
        if flags & HFL_EXTRA != 0 {
            let (v, n) = read_vint(block, at).ok_or(bad("extra size"))?;
            extra_len = v;
            at += n;
        }
        let extra_size_raw = &block[extra_start..at];
        let (_, data_width) = read_vint(block, at).ok_or(bad("data size"))?;
        at += data_width;
        let extra_len = usize::try_from(extra_len).ok().filter(|&e| e <= end - at).ok_or(bad("extra size"))?;
        let fields_end = end - extra_len;
        let fields = &block[..fields_end];
        let next = |p: &mut usize, what| -> Result<u64, FrameRefusal> {
            let (v, n) = read_vint(fields, *p).ok_or(bad(what))?;
            *p += n;
            Ok(v)
        };
        let mut p = at;
        let file_flags = next(&mut p, "file flags")?;
        let file_flags_width = p - at;
        let before_start = p;
        if file_flags & FHFL_DIRECTORY != 0 {
            return Err(fault(TemplateFault::NotAFile));
        }
        next(&mut p, "unpacked size")?;
        next(&mut p, "attributes")?;
        if file_flags & FHFL_UTIME != 0 {
            p = p.checked_add(4).filter(|&e| e <= fields_end).ok_or(bad("mtime"))?;
        }
        let before_crc = &block[before_start..p];
        if file_flags & FHFL_CRC32 != 0 {
            p = p.checked_add(4).filter(|&e| e <= fields_end).ok_or(bad("data CRC32"))?;
        }
        let after_start = p;
        let compression = next(&mut p, "compression information")?;
        if (compression >> 7) & 0x7 != 0 {
            return Err(fault(TemplateFault::CompressedPart));
        }
        next(&mut p, "host OS")?;
        let name_len = next(&mut p, "name length")?;
        usize::try_from(name_len)
            .ok()
            .and_then(|n| p.checked_add(n))
            .filter(|&e| e == fields_end)
            .ok_or(bad("name"))?;
        // Extra records: an encryption or hash record refuses the part.
        let extra = &block[fields_end..end];
        let mut q = 0usize;
        while q < extra.len() {
            let (size, n) = read_vint(extra, q).ok_or(bad("extra record"))?;
            let start = q + n;
            let rec_end = usize::try_from(size)
                .ok()
                .and_then(|s| start.checked_add(s))
                .filter(|&e| e <= extra.len() && size > 0)
                .ok_or(bad("extra record"))?;
            let (kind, _) = read_vint(&extra[..rec_end], start).ok_or(bad("extra record"))?;
            match kind {
                FHEXTRA_CRYPT => return Err(fault(TemplateFault::EncryptedPart)),
                FHEXTRA_HASH => return Err(fault(TemplateFault::NotCrc32)),
                FHEXTRA_REDIR => return Err(fault(TemplateFault::Redirection)),
                _ => {}
            }
            q = rec_end;
        }
        Ok(FileHeader {
            size_width,
            kind_raw,
            flags,
            flags_width,
            extra_size_raw,
            data_width,
            file_flags,
            file_flags_width,
            before_crc,
            after_crc: &block[after_start..end],
        })
    }

    /// The dead volume's file header: its split flags, data size and CRC32 (written, or removed with its flag).
    fn encode(&self, last: bool, part_len: u64, crc: Option<u32>) -> Vec<u8> {
        let mut flags = (self.flags & !HFL_SPLIT_AFTER) | HFL_SPLIT_BEFORE;
        if !last {
            flags |= HFL_SPLIT_AFTER;
        }
        let file_flags = match crc {
            Some(_) => self.file_flags | FHFL_CRC32,
            None => self.file_flags & !FHFL_CRC32,
        };
        let mut fields = Vec::with_capacity(self.kind_raw.len() + self.before_crc.len() + self.after_crc.len() + 40);
        fields.extend_from_slice(self.kind_raw);
        put_vint_min(&mut fields, flags, self.flags_width);
        fields.extend_from_slice(self.extra_size_raw);
        put_vint_min(&mut fields, part_len, self.data_width);
        put_vint_min(&mut fields, file_flags, self.file_flags_width);
        fields.extend_from_slice(self.before_crc);
        if let Some(crc) = crc {
            fields.extend_from_slice(&crc.to_le_bytes());
        }
        fields.extend_from_slice(self.after_crc);
        let mut sized = Vec::with_capacity(fields.len() + 4);
        put_vint_min(&mut sized, fields.len() as u64, self.size_width);
        sized.extend_from_slice(&fields);
        let mut out = Vec::with_capacity(sized.len() + 4);
        out.extend_from_slice(&crate::crc32::hash(&sized).to_le_bytes());
        out.extend_from_slice(&sized);
        out
    }
}

fn parse_template<'a>(head: &'a [u8], tail: &[u8], plan: &DeadVolumePlan) -> Result<Parsed<'a>, FrameRefusal> {
    if head.len() < SIGNATURE.len() {
        return Err(fault(if SIGNATURE.starts_with(head) {
            TemplateFault::Truncated
        } else {
            TemplateFault::NoSignature
        }));
    }
    if &head[..SIGNATURE.len()] != SIGNATURE {
        return Err(fault(TemplateFault::NoSignature));
    }
    let main_block = read_block(head, SIGNATURE.len()).map_err(block_fault)?.ok_or(fault(TemplateFault::Truncated))?;
    match main_block.kind {
        HEAD_MAIN => {}
        HEAD_CRYPT => return Err(fault(TemplateFault::EncryptedHeaders)),
        _ => return Err(fault(TemplateFault::NoMainHeader)),
    }
    if main_block.data_len != 0 {
        return Err(fault(TemplateFault::MainHeaderWithData));
    }
    let main = MainHeader::parse(&head[SIGNATURE.len()..main_block.header_end]).map_err(block_fault)?;
    let number = main.volume_number.ok_or(fault(TemplateFault::MainHeaderNoVolumeNumber))?;
    if number != plan.template as u64 {
        return Err(fault(TemplateFault::VolumeNumber));
    }
    let between_start = main_block.header_end;
    let mut at = between_start;
    let file = loop {
        if at == head.len() {
            return Err(fault(TemplateFault::NoFileHeader));
        }
        let block = read_block(head, at).map_err(block_fault)?.ok_or(fault(TemplateFault::Truncated))?;
        match block.kind {
            HEAD_FILE => break block,
            HEAD_CRYPT => return Err(fault(TemplateFault::EncryptedHeaders)),
            HEAD_END | HEAD_MAIN => return Err(fault(TemplateFault::NoFileHeader)),
            _ if block.data_len != 0 => return Err(fault(TemplateFault::DataBeforeFile)),
            _ => at = block.header_end,
        }
    };
    if file.header_end != head.len() {
        return Err(fault(TemplateFault::FileHeaderNotAtPart));
    }
    if file.data_len != plan.template_layout.part_len {
        return Err(FrameRefusal::TemplateChanged);
    }
    let parsed = FileHeader::parse(&head[file.offset..file.header_end])?;
    // Behind the part: service records, then the end header. Nothing else.
    let mut at = 0usize;
    loop {
        let block = read_block(tail, at).map_err(block_fault)?.ok_or(fault(TemplateFault::NoEndHeader))?;
        match block.kind {
            HEAD_END => break,
            HEAD_SERVICE => {}
            HEAD_FILE => return Err(fault(TemplateFault::FileAfterPart)),
            HEAD_CRYPT => return Err(fault(TemplateFault::EncryptedHeaders)),
            _ => return Err(fault(TemplateFault::Corrupt("an unknown header after the part"))),
        }
        at = block
            .data_end()
            .and_then(|e| usize::try_from(e).ok())
            .filter(|&e| e <= tail.len())
            .ok_or(fault(TemplateFault::NoEndHeader))?;
    }
    Ok(Parsed { main, between: &head[between_start..file.offset], file: parsed })
}

/// Frames the dead volume `plan` from its template's bytes, reads the frame back with zeros standing in for the
/// part, and checks it lists `member` as planned.
///
/// An [`FrameMode::Exact`] plan is rebuilt with [`super::rebuild_volume_headers`]; when that refuses, or its
/// result is not the plan's layout, the frame is built [`FrameMode::Virtual`] instead and says why
/// ([`ModeReason::ExactRefused`]), also when the exact frame does not read back. The part bytes are never seen:
/// the caller vouches for them.
pub fn frame_dead_volume(
    plan: &DeadVolumePlan,
    member: &MemberInfo,
    input: &FrameInput<'_>,
) -> Result<DeadVolumeFrame, FrameRefusal> {
    if plan.version != RarFormat::Rar5 {
        return Err(FrameRefusal::UnsupportedVersion);
    }
    let t = plan.template_layout;
    let template_end = t.part_start.checked_add(t.part_len).ok_or(FrameRefusal::TemplateChanged)?;
    let template_tail = t.len.checked_sub(template_end).ok_or(FrameRefusal::TemplateChanged)?;
    if input.template_head.len() as u64 != t.part_start || input.template_tail.len() as u64 != template_tail {
        return Err(FrameRefusal::TemplateChanged);
    }
    if let Some(given) = input.borrowed_len
        && given != plan.part_len
    {
        return Err(FrameRefusal::BorrowedLengthDiffers { planned: plan.part_len, given });
    }
    if plan.last {
        if !input.earlier_parts_complete {
            return Err(FrameRefusal::LastVolumeIncomplete);
        }
        if plan.part_crc.is_none() {
            return Err(FrameRefusal::LastVolumeNeedsCrc);
        }
    }
    let parsed = parse_template(input.template_head, input.template_tail, plan)?;
    let mut reason = plan.reason;
    if plan.mode == FrameMode::Exact {
        match exact(plan, input) {
            Ok(frame) => match verify(&frame, plan, member) {
                Ok(()) => return Ok(frame),
                Err(_) => reason = ModeReason::ExactRefused(ExactRefusal::ReadBack),
            },
            Err(why) => reason = ModeReason::ExactRefused(why),
        }
    }
    let frame = virtual_frame(&parsed, plan, reason);
    verify(&frame, plan, member)?;
    Ok(frame)
}

fn exact(plan: &DeadVolumePlan, input: &FrameInput<'_>) -> Result<DeadVolumeFrame, ExactRefusal> {
    let crc = plan.part_crc.ok_or(ExactRefusal::MissingHash)?;
    let volume_len = plan.exact_len.ok_or(ExactRefusal::SizeMismatch)?;
    let target = TargetVolume {
        index: plan.index as u64,
        volume_len,
        last: plan.last,
        hashes: PartHashes { crc32: Some(crc), blake2sp: None },
        data_len: Some(plan.part_len),
        packed_offset: Some(plan.member_offset),
    };
    let rebuilt = rebuild_volume_headers(input.template_head, input.template_tail, &target)
        .map_err(|e| ExactRefusal::from(&e))?;
    if rebuilt.data_offset != plan.head_len
        || rebuilt.data_len != plan.part_len
        || rebuilt.tail.len() as u64 != plan.tail_len
    {
        return Err(ExactRefusal::PlanDiffers);
    }
    Ok(DeadVolumeFrame {
        part_offset: rebuilt.data_offset,
        head: rebuilt.head,
        part_len: rebuilt.data_len,
        tail: rebuilt.tail,
        part_crc: Some(crc),
        mode: FrameMode::Exact,
        reason: ModeReason::PartCrcAndExactLength,
    })
}

fn virtual_frame(parsed: &Parsed<'_>, plan: &DeadVolumePlan, reason: ModeReason) -> DeadVolumeFrame {
    // The sibling's archive flags and the dead volume's number; the locator and other extra records are dropped.
    let main = MainHeader {
        header_flags: parsed.main.header_flags,
        archive_flags: parsed.main.archive_flags,
        volume_number: Some(plan.index as u64),
        locator: None,
        other_extra: Vec::new(),
    };
    let file = parsed.file.encode(plan.last, plan.part_len, plan.part_crc);
    let main = main.encode();
    let mut head = Vec::with_capacity(SIGNATURE.len() + main.len() + parsed.between.len() + file.len());
    head.extend_from_slice(SIGNATURE);
    head.extend_from_slice(&main);
    head.extend_from_slice(parsed.between);
    head.extend_from_slice(&file);
    DeadVolumeFrame {
        part_offset: head.len() as u64,
        head,
        part_len: plan.part_len,
        tail: end_of_archive(!plan.last),
        part_crc: plan.part_crc,
        mode: FrameMode::Virtual,
        reason,
    }
}

/// A framed volume as a range source: the head, zeros standing in for the part, the tail.
struct ZeroPart {
    head: Vec<u8>,
    part_len: u64,
    tail: Vec<u8>,
    len: u64,
}

impl RangeSource for ZeroPart {
    fn info(&self) -> SourceInfo {
        SourceInfo { id: SourceId(0), generation: 0, extent: self.len, length: SourceLength::Final(self.len) }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8], _: &mut Context<'_>) -> ProgressiveResult<RangeRead> {
        let head_len = self.head.len() as u64;
        let tail_at = head_len + self.part_len; // no overflow: `len` is their checked sum
        let count = if offset < head_len {
            let from = &self.head[offset as usize..];
            let n = from.len().min(buf.len());
            buf[..n].copy_from_slice(&from[..n]);
            n
        } else if offset < tail_at {
            let n = usize::try_from(tail_at - offset).unwrap_or(usize::MAX).min(buf.len());
            buf[..n].fill(0);
            n
        } else if offset < self.len {
            let from = &self.tail[(offset - tail_at) as usize..];
            let n = from.len().min(buf.len());
            buf[..n].copy_from_slice(&from[..n]);
            n
        } else {
            0
        };
        if count == 0 {
            return Err(crate::progressive::ProgressiveFailure::new(crate::progressive::FailureKind::SourceContract));
        }
        Ok(RangeRead::Filled { count })
    }

    fn backing_files(&self) -> &[std::fs::File] {
        &[]
    }
}

/// Reads `frame` back through the RAR 5.0 header reader and checks what the spec requires of it.
fn verify(frame: &DeadVolumeFrame, plan: &DeadVolumePlan, member: &MemberInfo) -> Result<(), FrameRefusal> {
    let read_back = FrameRefusal::ReadBack;
    let len = (frame.head.len() as u64)
        .checked_add(frame.part_len)
        .and_then(|l| l.checked_add(frame.tail.len() as u64))
        .ok_or(FrameRefusal::Overflow)?;
    let source = ZeroPart { head: frame.head.clone(), part_len: frame.part_len, tail: frame.tail.clone(), len };
    let mut builder = VolumeMapBuilder::new(Box::new(source), MapOptions::new("dead.rar"));
    let mut cx = Context::from_waker(Waker::noop());
    let map = match builder.poll_map(&mut cx) {
        Poll::Ready(Ok(map)) => map,
        Poll::Ready(Err(_)) | Poll::Pending => return Err(read_back(ReadBack::DoesNotRead)),
    };
    if map.format != MapFormat::Rar5 || map.header_encrypted || map.end != VolumeEnd::Complete {
        return Err(read_back(ReadBack::DoesNotRead));
    }
    if map.volume_number != u32::try_from(plan.index).ok() || map.has_next_volume == plan.last || !map.multi_volume {
        return Err(read_back(ReadBack::VolumeFacts));
    }
    let file = match &map.members[..] {
        [] => return Err(read_back(ReadBack::NoFile)),
        [file] => file,
        _ => return Err(read_back(ReadBack::OtherFile)),
    };
    if file.name.as_deref() != Some(member.name.as_str()) || file.unpacked_size != Some(member.unpacked_size) {
        return Err(read_back(ReadBack::OtherFile));
    }
    if file.is_dir || file.encrypted || file.method != MapMethod::Stored {
        return Err(read_back(ReadBack::NotStored));
    }
    if !file.split_before || file.split_after == plan.last {
        return Err(read_back(ReadBack::SplitFlags));
    }
    if file.packed_size != plan.part_len || file.packed.start != frame.head.len() as u64 {
        return Err(read_back(ReadBack::PartPlacement));
    }
    if file.part_checks.crc32 != frame.part_crc {
        return Err(read_back(ReadBack::Crc));
    }
    Ok(())
}
