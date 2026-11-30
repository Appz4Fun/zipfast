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

//! Rebuilding a copy's volume bytes from output already held: see `docs/container-rebuild.md`.
//!
//! A downloader that switches from one copy of a file to another (the same file in another container) holds the
//! output the first copy produced. For a stored or AES-stored second copy, every volume byte carrying that output can
//! be computed locally: plain stored data is the output itself, AES-CBC ciphertext follows from the output, the key
//! and the ciphertext block before it ([`crate::crypto::rebuild_cbc`]), and WinZip AES ciphertext is the output XOR
//! its keystream. [`ContainerRebuilder::rebuild`] returns the bytes of a volume range with a report of what was
//! rebuilt and what was not, and why, so only the rest needs downloading. RAR 5.0 volume heads and tails are rebuilt
//! from the volume's surviving headers when asked ([`VolumeHeaders`]); RAR 4.x, ZIP and 7z headers from the map and
//! bytes held of the set's other volumes ([`SiblingHeaders`]).

pub use super::sibling_headers::SiblingHeaders;
use super::sibling_headers::{CrcNeed, CrcUse, Form, Plan, patch_crc};
use super::{
    CipherParams, CoderKind, Layer, Lzma2Framing, MapFormat, MemberMap, OpenAt, OutputMapping, PackedSpan, Start,
    member_restart,
};
use crate::crypto::{AesKey, HmacSha1, aes_derive, derive_7z_key, derive_rar4_key_iv, derive_rar5_key};
use crate::rar5::{HeadDoubt, HeadOptions, QuickOpenMode, TailDoubt, rebuild_volume_head, rebuild_volume_tail_with};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

/// How many plaintext bytes are read from a [`HeldOutput`] at a time.
const READ_CHUNK: usize = 1 << 20;
/// A CBC chain checkpoint is kept every this many blocks (64 KiB of stream), so later calls start close by.
const CHECKPOINT_EVERY: u64 = 4096;
/// WinZip AES authentication code length.
const AUTH_LEN: u64 = 10;
/// How many volume bytes a CRC32 over rebuilt data ([`CrcNeed`]) rebuilds at a time.
const CRC_CHUNK: u64 = 4 << 20;

/// What a rebuild pass covers: a caller's range, a volume prefix for a RAR 4.x end block's data CRC (headers but not
/// that block), or packed data alone for a RAR 4.x part's CRC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pass {
    Full,
    Prefix,
    Data,
}

/// Output a downloader already holds, possibly with holes, read by member and output offset.
///
/// For a 7z member the offset is in the member's own output (its folder slot is added internally).
pub trait HeldOutput {
    /// Copies member `member`'s output from `offset` into `buf` and returns the ranges (absolute output offsets,
    /// within `offset..offset + buf.len()`) that are held. Bytes of `buf` outside them are ignored.
    fn read_held(&mut self, member: usize, offset: u64, buf: &mut [u8]) -> Vec<Range<u64>>;
}

impl<F: FnMut(usize, u64, &mut [u8]) -> Vec<Range<u64>>> HeldOutput for F {
    fn read_held(&mut self, member: usize, offset: u64, buf: &mut [u8]) -> Vec<Range<u64>> {
        self(member, offset, buf)
    }
}

/// One member of [`HeldMembers`]: its index, its output from offset 0, and the ranges held (all when `None`).
type HeldMember<'a> = (usize, &'a [u8], Option<Vec<Range<u64>>>);

/// [`HeldOutput`] over members' output in memory, each with the ranges known good (all of it when `None`).
#[derive(Clone, Debug, Default)]
pub struct HeldMembers<'a> {
    members: Vec<HeldMember<'a>>,
}

impl<'a> HeldMembers<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds member `member`'s output: `bytes` from offset 0, of which only `good` is held (all when `None`). The
    /// first output added for a member is the one read.
    pub fn with(mut self, member: usize, bytes: &'a [u8], good: Option<Vec<Range<u64>>>) -> Self {
        // kept sorted by member, so a read finds it by binary search
        let at = self.members.partition_point(|m| m.0 <= member);
        self.members.insert(at, (member, bytes, good));
        self
    }
}

impl HeldOutput for HeldMembers<'_> {
    fn read_held(&mut self, member: usize, offset: u64, buf: &mut [u8]) -> Vec<Range<u64>> {
        let first = self.members.partition_point(|m| m.0 < member);
        let Some((_, bytes, good)) = self.members.get(first).filter(|m| m.0 == member) else { return Vec::new() };
        let end = offset.saturating_add(buf.len() as u64).min(bytes.len() as u64);
        if offset >= end {
            return Vec::new();
        }
        buf[..(end - offset) as usize].copy_from_slice(&bytes[offset as usize..end as usize]);
        match good {
            None => std::iter::once(offset..end).collect(),
            Some(good) => good
                .iter()
                .filter_map(|g| {
                    let (a, b) = (g.start.max(offset), g.end.min(end));
                    (a < b).then_some(a..b)
                })
                .collect(),
        }
    }
}

/// Volume bytes the caller holds (downloaded articles). They are never reported as rebuilt; they give the CBC
/// ciphertext block before a range when the held output has a hole there, take part in [`Crc32Check`]s, and are
/// compared with what is rebuilt ([`RebuiltRange::conflicts`]).
#[derive(Clone, Copy, Debug)]
pub struct KnownBytes<'a> {
    pub volume: u32,
    pub offset: u64,
    pub bytes: &'a [u8],
}

/// A CRC32 over volume bytes (a Usenet article's, from its yEnc trailer), used to find a RAR final block's random
/// padding. Every byte of `range` other than the final block's must be rebuilt in the same call or be
/// [`KnownBytes`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Crc32Check {
    pub volume: u32,
    pub range: Range<u64>,
    pub crc32: u32,
}

/// A candidate final block offered to [`RebuildOptions::accept`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FinalBlock {
    /// The member whose stream ends with this block.
    pub member: usize,
    /// The block's ciphertext as this padding gives it.
    pub block: [u8; 16],
    /// Where each of the block's 16 bytes lies: `(volume, offset)`, or None when its piece is not in the map.
    pub places: [Option<(u32, u64)>; 16],
    /// How many padding bytes the block has.
    pub pad: u8,
}

/// The RAR 5.0 headers of the volume being rebuilt, from the bytes the caller holds of it.
#[derive(Clone, Copy, Debug, Default)]
pub struct VolumeHeaders<'a> {
    /// The volume's exact length (from the par2 file description or the yEnc `=ybegin size=`).
    pub volume_len: u64,
    /// The volume's surviving start, through at least its last file header: rebuilds its tail
    /// ([`crate::rar5::rebuild_volume_tail_with`]).
    pub head: Option<&'a [u8]>,
    /// The volume's surviving last bytes (its quick open data and end header): rebuilds its start and every file
    /// header the quick open data caches ([`crate::rar5::rebuild_volume_head`]).
    pub tail: Option<&'a [u8]>,
    /// Whether volumes follow this one (for the tail's end header).
    pub more_volumes: Option<bool>,
    /// The set's quick open mode, from an intact volume ([`crate::rar5::quick_open_mode`]).
    pub quick_open: Option<QuickOpenMode>,
    /// The start of another intact volume of the set, through its main header (makes the rebuilt main header
    /// certain).
    pub sibling: Option<&'a [u8]>,
}

/// Options for [`ContainerRebuilder::rebuild`]: `RebuildOptions::new()` (or `default()`) and the builder methods,
/// or set the public fields.
#[derive(Default)]
#[non_exhaustive]
pub struct RebuildOptions<'a> {
    /// Only this member's bytes; other members' bytes are [`Missing::OtherMember`].
    pub member: Option<usize>,
    /// Volume bytes held, see [`KnownBytes`].
    pub known: Vec<KnownBytes<'a>>,
    /// CRC32s of volume ranges (yEnc article CRCs): they find a RAR final block's random padding, and confirm
    /// doubtful header guesses (as [`Inferred::Crc`], never rebuilt: a CRC32 guards against chance only) when every
    /// other byte of their range is rebuilt, inferred or known and the guesses allow at most 16 choices. A check reaching past the call's range is
    /// rebuilt whole by a pass of its own (up to 64 MiB, whatever [`Self::max_range`] is).
    pub checks: Vec<Crc32Check>,
    /// The caller's own test of a final block candidate (a par2 slice hash, say), tried when no [`Crc32Check`] can
    /// decide. It may be called up to 2^24 times.
    pub accept: Option<&'a mut dyn FnMut(&FinalBlock) -> bool>,
    /// Rebuild RAR 5.0 headers from these bytes of the volume.
    pub headers: Option<VolumeHeaders<'a>>,
    /// Rebuild RAR 4.x, ZIP and 7z headers from the map and these bytes held of the set's volumes.
    pub siblings: Option<SiblingHeaders<'a>>,
    /// Handover plans ([`super::open_at`]) of compressed members: their packed bytes before the plan's restart are
    /// [`ByteState::Unneeded`].
    pub plans: &'a [OpenAt],
    /// The most stream bytes encrypted forward from a checkpoint (the IV, an earlier call's blocks or
    /// [`KnownBytes`]) to reach a CBC range's previous block. None: no limit.
    pub max_chain: Option<u64>,
    /// The largest range accepted (default 1 GiB). A RAR 4.x header CRC over volume bytes ([`RebuildOptions::siblings`])
    /// is computed by internal passes of 4 MiB at a time over the bytes it covers (a part's data, or the volume's
    /// bytes before its end block), whatever this is.
    pub max_range: Option<u64>,
    /// The caller's own test of the call's range with its doubtful header guesses filled in (a par2 slice hash, when
    /// the call covers exactly a slice). Tried on every choice when they are 256 or fewer, else on the likeliest
    /// alone, when every other byte is rebuilt, inferred or known; the guesses and the call's inferred bytes are rebuilt
    /// ([`HeaderSource::Confirmed`]) when exactly one choice passes.
    pub confirm: Option<&'a mut dyn FnMut(&Candidate<'_>) -> bool>,
}

/// A candidate offered to [`RebuildOptions::confirm`]: the call's range with one choice of its header guesses.
#[derive(Debug)]
#[non_exhaustive]
pub struct Candidate<'b> {
    pub volume: u32,
    pub range: Range<u64>,
    pub bytes: &'b [u8],
}

impl<'a> RebuildOptions<'a> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn member(mut self, member: usize) -> Self {
        self.member = Some(member);
        self
    }
    pub fn known(mut self, known: Vec<KnownBytes<'a>>) -> Self {
        self.known = known;
        self
    }
    pub fn checks(mut self, checks: Vec<Crc32Check>) -> Self {
        self.checks = checks;
        self
    }
    pub fn accept(mut self, accept: &'a mut dyn FnMut(&FinalBlock) -> bool) -> Self {
        self.accept = Some(accept);
        self
    }
    pub fn headers(mut self, headers: VolumeHeaders<'a>) -> Self {
        self.headers = Some(headers);
        self
    }
    pub fn siblings(mut self, siblings: SiblingHeaders<'a>) -> Self {
        self.siblings = Some(siblings);
        self
    }
    pub fn plans(mut self, plans: &'a [OpenAt]) -> Self {
        self.plans = plans;
        self
    }
    pub fn max_chain(mut self, max_chain: u64) -> Self {
        self.max_chain = Some(max_chain);
        self
    }
    pub fn max_range(mut self, max_range: u64) -> Self {
        self.max_range = Some(max_range);
        self
    }
    pub fn confirm(mut self, confirm: &'a mut dyn FnMut(&Candidate<'_>) -> bool) -> Self {
        self.confirm = Some(confirm);
        self
    }
}

/// What became of a run of volume bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ByteState {
    /// The bytes in [`RebuiltRange::bytes`] are the volume's exactly.
    Rebuilt(Rebuilt),
    /// Compressed data before a handover plan's restart: not needed by the restarted decoder. With `chunk_headers`
    /// (a 7z LZMA2 plan with [`Lzma2Framing::HeaderWalk`]) the LZMA2 chunk headers in it are still read.
    Unneeded { chunk_headers: bool },
    /// Header bytes written in [`RebuiltRange::bytes`] that are right unless the archive's author or poster made them
    /// differ on purpose: copied from what other headers say, or picked by an article CRC32. Not counted by
    /// [`RebuiltRange::rebuilt_len`] or [`RebuiltRange::complete`]: write them, but count them present only once a
    /// cryptographic check (par2's slice MD5) passes over them.
    Inferred(Inferred),
    /// Not rebuilt: download these bytes.
    Missing(Missing),
}

/// Why header bytes are inferred ([`ByteState::Inferred`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Inferred {
    /// Copied from what other headers of the set say, without this volume's bytes having been read:
    /// [`HeaderSource::Sibling`] (another RAR 4.x volume's header) or [`HeaderSource::Directory`] (the ZIP central
    /// directory).
    Header(HeaderSource),
    /// A guess a [`Crc32Check`] picked: of the `candidates` choices of the guesses in its range (at most 16), the one
    /// that gives its CRC32. That guards against chance (a wrong choice matches with odds of at most 16 in 2^32),
    /// not against whoever wrote the archive, who can pick header bytes with any CRC32.
    Crc { candidates: u32 },
}

/// How rebuilt bytes were produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Rebuilt {
    /// Stored data: the output itself.
    Plain,
    /// AES-CBC ciphertext of whole blocks.
    Cbc,
    /// The final CBC block, with `pad` padding bytes: zeros (7z) or found by a check (RAR).
    CbcFinal { pad: u8, searched: bool },
    /// WinZip AES ciphertext.
    Counter,
    /// WinZip AES salt and password verifier, from the map.
    CounterPrefix,
    /// WinZip AES authentication code, from the whole output.
    CounterAuth,
    /// A header, certain: read by the map's walk, fixed by the format, from the set's own held bytes, or passed by
    /// [`RebuildOptions::confirm`].
    Header(HeaderSource),
}

/// Which rebuild produced header bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeaderSource {
    /// RAR 5.0: the volume's tail from its start ([`VolumeHeaders::head`]): [`ByteState::Inferred`].
    Tail,
    /// RAR 5.0: the volume's start from its tail and a sibling ([`VolumeHeaders::tail`]): [`ByteState::Inferred`].
    Head,
    /// RAR 5.0: a file header copied in the quick open data ([`VolumeHeaders::tail`]), which the archive's author
    /// writes: [`ByteState::Inferred`].
    Cached,
    /// RAR 4.x: a header of another volume of the set ([`SiblingHeaders::held`]), with this volume's fields
    /// ([`ByteState::Inferred`]); or a 7z encrypted header's packed stream from the set's own held bytes.
    Sibling,
    /// ZIP: a local header field or data descriptor from the central directory ([`SiblingHeaders::held`]):
    /// [`ByteState::Inferred`].
    Directory,
    /// Bytes the format fixes at a place the map gives (a RAR 4.x signature, a ZIP local header's or a split ZIP's
    /// spanning signature).
    Fixed,
    /// Bytes the map's walk read: a 7z signature header ([`super::SevenZipLayout`]), a ZIP local header's fixed
    /// fields ([`super::MapMember::zip_local`]).
    Map,
    /// 7z: next header bytes (or an encoded header's packed stream) that pass the signature header's CRC (or decode
    /// to the header the encoded header states).
    Verified,
    /// Doubtful or inferred bytes of a range [`RebuildOptions::confirm`] passed, with one choice of the guesses and
    /// no other.
    Confirmed,
}

/// Why bytes were not rebuilt.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Missing {
    /// Archive structure (headers, padding, directories) not rebuilt.
    Header(HeaderGap),
    /// The output these bytes carry (the region's `output`) is not held.
    NotHeld,
    /// Stored data: the member's held output is complete but fails the CRC32 the map has for it, so it is not
    /// written.
    HeldCrc,
    /// Stored data: [`KnownBytes`] of this call disagree with the member's data as the held output and the map give
    /// it (the data is not the output the map says it is). The stream's stored bytes are not written in this call.
    KnownDisagree,
    /// AES-CBC: the ciphertext block before these blocks is unknown: the held output has a hole between the last
    /// checkpoint and here, or reaching here would exceed [`RebuildOptions::max_chain`]. Supply the volume bytes
    /// of the block before as [`KnownBytes`].
    Chain,
    /// The final CBC block, whose `pad` padding bytes are random (RAR): no check decided it (`searched` false), or
    /// none of the at most 2^24 paddings passed (`searched` true). More than 3 padding bytes are never searched.
    FinalPadding { pad: u8, searched: bool },
    /// The final CBC block: `candidates` paddings pass every check given, and they differ in these bytes (the
    /// checks see too little of the block, an article boundary cutting through it, say). Bytes all passing
    /// candidates agree on are rebuilt. Give the CRC of the other article holding the block too.
    FinalPaddingAmbiguous { pad: u8, candidates: u32 },
    /// CBC padding blocks past the output.
    Padding,
    /// No key: no password was given, it is wrong (the format's check value refused it), or derivation failed.
    Key(KeyProblem),
    /// WinZip AES authentication code: it covers the whole output, which is not all held.
    AuthCode,
    /// Compressed data: not rebuildable from output. A handover plan ([`RebuildOptions::plans`]) says which bytes
    /// it does not need.
    Compressed(Layer),
    /// ZipCrypto: every byte depends on the encryption header's random bytes and all earlier output.
    Sequential,
    /// The map gives no output mapping (an unmapped cipher, an unknown size, a missing piece).
    Unmapped(&'static str),
    /// Another member's bytes, with [`RebuildOptions::member`] set.
    OtherMember,
}

/// Why header bytes were not rebuilt.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeaderGap {
    /// Headers of a format not rebuilt. RAR 5.0, RAR 4.x, ZIP and 7z (every format a map has) are rebuilt, so no
    /// rebuild reports it any more; it is kept so existing matches still compile.
    #[deprecated(note = "no rebuild reports it: RAR 4.x, ZIP and 7z headers are NoSource without `siblings`")]
    NotRar5,
    /// Encrypted headers (`-hp`) start with random IVs.
    Encrypted,
    /// No [`RebuildOptions::headers`] (RAR 5.0) or [`RebuildOptions::siblings`] (RAR 4.x, ZIP, 7z), or not the bytes
    /// this part needs (RAR 5.0: `head` for the tail, `tail` for the start; RAR 4.x: the whole file's CRC of a last
    /// part).
    NoSource,
    /// RAR 4.x: a CRC32 over volume data (a part's packed bytes, or every byte before the end block) that this call
    /// cannot compute, because not all of those bytes are rebuilt or [`KnownBytes`]. Only the CRC fields and the
    /// header CRC are this; the rest of the header is rebuilt.
    NeedsData,
    /// The rebuild refused; the text says why.
    Refused(String),
    /// Neither rebuild covers these bytes (a header the quick open data does not cache, a service header).
    NotCovered,
    /// Rebuilt, but not certain: the bytes in [`RebuiltRange::bytes`] are a guess.
    Doubtful(HeaderDoubt),
}

/// Why rebuilt header bytes are not certain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeaderDoubt {
    Tail(TailDoubt),
    Head(HeadDoubt),
    /// A RAR 4.x, ZIP or 7z header rebuilt from [`SiblingHeaders`].
    Sibling(SiblingDoubt),
}

/// Why a header rebuilt from [`SiblingHeaders`] is not certain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SiblingDoubt {
    /// RAR 4.x: the main header comes from a volume of the other kind (first or not), and nothing shows the set sets
    /// the first volume flag (RAR 3.0 and later: an end block with a volume number), or it has the old comment flag.
    FirstVolumeFlag,
    /// RAR 4.x: the volume's layout is not the sibling's (something lies between the main header and the first file
    /// header); no sibling shows the end block's flags and the layout rar 3.0 and later write is assumed; or nothing
    /// shows the end block ends the volume (no [`SiblingHeaders::volume_len`], and the map stops at this volume).
    Layout,
    /// RAR 4.x: the volume's last member ends in it and nothing says whether volumes follow.
    MoreVolumes,
    /// RAR 4.x: the end block does not end at [`SiblingHeaders::volume_len`].
    VolumeLength,
    /// RAR 4.x: the main header has the authenticity verification flag, so the volumes' main headers may differ.
    Authenticity,
    /// ZIP: a local header's version needed, flags, time, date, name and field lengths, taken from the directory
    /// record with no other member of the same kind (ZIP64 or not) whose held local header shows they match.
    LocalFields,
    /// ZIP: a local header's CRC and sizes when the entry has a data descriptor (zeros or the values), not shown by
    /// another described member in the same situation (ZIP64 or not, crossing volumes or not).
    Descriptor,
    /// ZIP: a local header's version needed and sizes when ZIP64 may be involved (a ZIP64 extra field or saturated
    /// field in the record, or a local extra field of another length than the record's).
    Zip64,
    /// ZIP: a local extra field other than those stored alike in the directory, or of another length.
    LocalExtra,
    /// ZIP: a data descriptor whose length (signature, ZIP64 sizes) the next structure's offset does not pin.
    DescriptorLayout,
    /// 7z: an encrypted header's packed stream, unchecked without the password.
    Unverified,
    /// 7z: a next header or encoded header's packed stream from [`SiblingHeaders::next_header`] or
    /// [`SiblingHeaders::encoded_packed`] that passed its checks, but which the caller has not confirmed are this
    /// set's ([`SiblingHeaders::donor_confirmed`]): a decode does not read every byte (an LZMA stream's first byte,
    /// input past the output's end), and another encoder's stream decodes to the same header.
    Donor,
}

/// Why a key is not available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyProblem {
    NoPassword,
    /// The password check value (RAR 5.0, WinZip AES) refused the password.
    WrongPassword,
    /// The parameters cannot give a key (an unsupported KDF count, say).
    Derivation,
    /// [`KnownBytes`] of this call disagree with ciphertext this key gave in the stream: the password is likely
    /// wrong (the format could not check it). The stream's key-derived bytes are not written in this call.
    KnownDisagree,
}

/// A run of volume bytes with one state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Region {
    /// Volume offsets.
    pub range: Range<u64>,
    /// The member whose data these bytes are, if any.
    pub member: Option<usize>,
    /// The member output offsets these bytes carry, where the mapping is exact (stored data, the ciphertext of
    /// output bytes); None for headers, prefixes, padding and compressed data.
    pub output: Option<Range<u64>>,
    pub state: ByteState,
}

/// The result of [`ContainerRebuilder::rebuild`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RebuiltRange {
    pub volume: u32,
    pub range: Range<u64>,
    /// The range's bytes: exact where a region is [`ByteState::Rebuilt`], a guess where it is
    /// [`HeaderGap::Doubtful`], zero elsewhere.
    pub bytes: Vec<u8>,
    /// The range's regions, in order, back to back, covering it exactly.
    pub regions: Vec<Region>,
    /// Volume ranges where [`KnownBytes`] differ from what was rebuilt: the held output, the password or the known
    /// bytes are wrong.
    pub conflicts: Vec<Range<u64>>,
}

impl RebuiltRange {
    /// How many bytes were rebuilt exactly.
    pub fn rebuilt_len(&self) -> u64 {
        self.len_where(|s| matches!(s, ByteState::Rebuilt(_)))
    }

    /// How many bytes are not needed (compressed data before a restart).
    pub fn unneeded_len(&self) -> u64 {
        self.len_where(|s| matches!(s, ByteState::Unneeded { .. }))
    }

    /// The bytes matching `pred`.
    pub fn len_where(&self, mut pred: impl FnMut(&ByteState) -> bool) -> u64 {
        self.regions.iter().filter(|r| pred(&r.state)).map(|r| r.range.end - r.range.start).sum()
    }

    /// How many bytes were inferred ([`ByteState::Inferred`]): written, but not proven.
    pub fn inferred_len(&self) -> u64 {
        self.len_where(|s| matches!(s, ByteState::Inferred(_)))
    }

    /// How many bytes were written: rebuilt or inferred.
    pub fn written_len(&self) -> u64 {
        self.len_where(|s| matches!(s, ByteState::Rebuilt(_) | ByteState::Inferred(_)))
    }

    /// Whether every byte was rebuilt.
    pub fn complete(&self) -> bool {
        self.regions.iter().all(|r| matches!(r.state, ByteState::Rebuilt(_)))
    }

    /// Whether every byte was rebuilt or inferred: complete once the inferred bytes pass a cryptographic check.
    pub fn complete_with_inferred(&self) -> bool {
        self.regions.iter().all(|r| matches!(r.state, ByteState::Rebuilt(_) | ByteState::Inferred(_)))
    }

    /// The regions not rebuilt.
    pub fn missing(&self) -> impl Iterator<Item = &Region> {
        self.regions.iter().filter(|r| matches!(r.state, ByteState::Missing(_)))
    }
}

/// Why [`ContainerRebuilder::rebuild`] refused a request.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RebuildError {
    /// No member with this index.
    NoMember(usize),
    /// The range is empty, reversed, or larger than [`RebuildOptions::max_range`].
    BadRange,
}

impl std::fmt::Display for RebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMember(i) => write!(f, "no member {i}"),
            Self::BadRange => f.write_str("the range is empty, reversed or too large"),
        }
    }
}

impl std::error::Error for RebuildError {}

/// How a data stream's packed bytes relate to output.
#[derive(Clone, Debug)]
enum Kind {
    Plain,
    Cbc { cipher: CipherParams, zero_pad: bool },
    Counter { skip: u64, cipher: CipherParams },
    Sequential,
    Compressed(Layer),
    Unmapped(&'static str),
}

/// One data stream: a RAR or ZIP member's packed bytes, or a 7z folder's.
#[derive(Clone, Debug)]
struct Stream {
    spans: Vec<PackedSpan>,
    kind: Kind,
    /// The output (plaintext) length of the stream: the member's size, or the folder's.
    plain_len: Option<u64>,
    /// `(member, start of its output in the stream's plaintext, size)`, in order.
    members: Vec<(usize, u64, u64)>,
    folder: Option<u32>,
}

impl Stream {
    fn member_at(&self, plain: u64) -> Option<(usize, u64)> {
        self.members.iter().find(|m| plain >= m.1 && plain < m.1 + m.2).map(|m| (m.0, plain - m.1)).or_else(|| {
            // a stream byte past every member (CBC padding) belongs to the last member
            self.members.last().map(|m| (m.0, plain.saturating_sub(m.1)))
        })
    }

    fn holds(&self, member: usize) -> bool {
        self.members.iter().any(|m| m.0 == member)
    }

    fn first_member(&self) -> Option<usize> {
        self.members.first().map(|m| m.0)
    }

    /// Where stream byte `s` lies.
    fn place(&self, s: u64) -> Option<(u32, u64)> {
        self.spans
            .iter()
            .find(|p| s >= p.stream.start && s < p.stream.end)
            .map(|p| (p.volume, p.packed.start + (s - p.stream.start)))
    }
}

#[derive(Clone)]
enum Keys {
    Cbc { key: Vec<u8>, iv: Option<[u8; 16]> },
    Counter { key: Vec<u8>, mac_key: Vec<u8> },
}

/// Rebuilds volume bytes of a mapped copy from held output. Keeps derived keys and CBC checkpoints between calls,
/// so rebuilding a set's articles in order costs one key derivation per salt and no re-encryption.
pub struct ContainerRebuilder<'m> {
    map: &'m MemberMap,
    password: Option<String>,
    streams: Vec<Stream>,
    keys: HashMap<Vec<u8>, Result<Keys, KeyProblem>>,
    /// Per stream: block index -> its ciphertext.
    chain: HashMap<usize, BTreeMap<u64, [u8; 16]>>,
    /// Per stream: the WinZip AES authentication code, once computed.
    auth: HashMap<usize, [u8; 10]>,
    /// CRC32s over rebuilt volume bytes, once computed.
    crcs: HashMap<CrcNeed, u32>,
    /// CRC32s that could not be computed in this call: held output does not change within one.
    failed: HashSet<CrcNeed>,
    /// CRC32s this call computed with [`KnownBytes`] (which another call may not give): kept for the call only.
    call_crcs: HashMap<CrcNeed, u32>,
    /// A confirming pass is running: it does not confirm in turn.
    confirming: bool,
    /// Whether each member's complete held output passed its CRC32 (stored data failing it is not written).
    held_crc: HashMap<usize, bool>,
    /// Members whose held output is not complete yet: the CRC32 of the prefix hashed so far, and its length. Held
    /// output does not change, so the next call goes on from there.
    held_crc_partial: HashMap<usize, (crate::crc32::Hasher, u64)>,
    /// This call's sibling header plan, by volume.
    plan: Option<(u32, Arc<Plan>)>,
    /// The last sibling header plan and what it was planned from, for the next call with the same inputs.
    plan_cache: Option<(SiblingKey, Arc<Plan>)>,
    /// Guesses an article CRC32 confirmed with no [`KnownBytes`] on the volume, by (volume, range, CRC32), with the
    /// sibling plan they were made under: a later call with the same plan sees the same bytes.
    confirmed: HashMap<CheckKey, (Arc<Plan>, Arc<Confirmation>)>,
}

/// A check by (volume, range start, range end, CRC32).
type CheckKey = (u32, u64, u64, u32);

/// Confirmed guess bytes, at their volume offsets, and the state they get.
#[derive(Debug)]
struct Confirmation {
    picks: Vec<(u64, Vec<u8>)>,
    state: ByteState,
}

/// The most confirmations kept between calls.
const CONFIRMED_KEPT: usize = 4096;

/// What a sibling header plan depends on, owned: a call with equal inputs reuses the plan (and its 7z decode).
#[derive(Debug, Eq, PartialEq)]
struct SiblingKey {
    volume: u32,
    volume_len: Option<u64>,
    more_volumes: Option<bool>,
    donor_confirmed: bool,
    held: Vec<(u32, u64, Vec<u8>)>,
    next_header: Option<Vec<u8>>,
    encoded_packed: Option<Vec<u8>>,
}

/// Inputs larger than this are not kept to compare with the next call's.
const PLAN_CACHE_BYTES: usize = 16 << 20;

impl SiblingKey {
    fn of(volume: u32, sib: &SiblingHeaders<'_>) -> Option<Self> {
        let total = sib.held.iter().map(|k| k.bytes.len()).sum::<usize>()
            + sib.next_header.map_or(0, <[u8]>::len)
            + sib.encoded_packed.map_or(0, <[u8]>::len);
        (total <= PLAN_CACHE_BYTES).then(|| Self {
            volume,
            volume_len: sib.volume_len,
            more_volumes: sib.more_volumes,
            donor_confirmed: sib.donor_confirmed,
            held: sib.held.iter().map(|k| (k.volume, k.offset, k.bytes.to_vec())).collect(),
            next_header: sib.next_header.map(<[u8]>::to_vec),
            encoded_packed: sib.encoded_packed.map(<[u8]>::to_vec),
        })
    }
}

impl std::fmt::Debug for ContainerRebuilder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerRebuilder").field("streams", &self.streams.len()).finish_non_exhaustive()
    }
}

/// A RAR final block waiting for a check.
struct PendingFinal {
    stream: usize,
    member: usize,
    key: Vec<u8>,
    previous: [u8; 16],
    partial: Vec<u8>,
    places: [Option<(u32, u64)>; 16],
    output: Range<u64>,
}

impl<'m> ContainerRebuilder<'m> {
    /// A rebuilder for `map`, with the password of its encrypted members (never stored in the map).
    pub fn new(map: &'m MemberMap, password: Option<&str>) -> Self {
        Self {
            map,
            password: password.filter(|p| !p.is_empty()).map(str::to_owned),
            streams: streams_of(map),
            keys: HashMap::new(),
            chain: HashMap::new(),
            auth: HashMap::new(),
            crcs: HashMap::new(),
            failed: HashSet::new(),
            call_crcs: HashMap::new(),
            confirming: false,
            plan: None,
            plan_cache: None,
            confirmed: HashMap::new(),
            held_crc: HashMap::new(),
            held_crc_partial: HashMap::new(),
        }
    }

    /// The members with data in volume `volume`, in archive order.
    pub fn members_on(&self, volume: u32) -> Vec<usize> {
        let mut out: Vec<usize> = self
            .streams
            .iter()
            .filter(|s| s.spans.iter().any(|p| p.volume == volume))
            .flat_map(|s| s.members.iter().map(|m| m.0))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Rebuilds bytes `range` of volume `volume` from `held`, and reports what each byte is.
    ///
    /// Member data is rebuilt where its layer allows and the output it carries is held; header bytes when
    /// [`RebuildOptions::headers`] gives what a RAR 5.0 rebuild needs, or [`RebuildOptions::siblings`] what a RAR
    /// 4.x, ZIP or 7z rebuild needs; a RAR final block when a check decides its padding. Everything else is reported [`ByteState::Missing`] with the reason, or [`ByteState::Unneeded`].
    pub fn rebuild(
        &mut self,
        volume: u32,
        range: Range<u64>,
        held: &mut dyn HeldOutput,
        options: &mut RebuildOptions<'_>,
    ) -> Result<RebuiltRange, RebuildError> {
        if let Some(m) = options.member
            && m >= self.map.members.len()
        {
            return Err(RebuildError::NoMember(m));
        }
        let len = range.end.checked_sub(range.start).filter(|&n| n > 0).ok_or(RebuildError::BadRange)?;
        if len > options.max_range.unwrap_or(1 << 30) || usize::try_from(len).is_err() {
            return Err(RebuildError::BadRange);
        }
        // held output and the options may differ from the last call's
        self.failed.clear();
        self.call_crcs.clear();
        self.plan = None;
        let mut out = self.run(volume, range.clone(), held, options, Pass::Full);
        self.plan = None;
        if let Some(m) = options.member {
            // a shared 7z folder holds the member and others: their plaintext chains the CBC stream, but their
            // bytes are not this call's
            out.mask_other_members(m);
        }
        out.compare_known(&options.known);
        self.demote_key_conflicts(&mut out);
        Ok(RebuiltRange { volume, range, bytes: out.bytes, regions: out.regions, conflicts: out.conflicts })
    }

    /// One pass over a checked, non-empty range: data streams, then headers (unless `pass` is [`Pass::Data`]), then
    /// RAR final blocks.
    fn run(
        &mut self,
        volume: u32,
        range: Range<u64>,
        held: &mut dyn HeldOutput,
        options: &mut RebuildOptions<'_>,
        pass: Pass,
    ) -> Out {
        let len = (range.end - range.start) as usize;
        let mut out = Out {
            volume,
            range: range.clone(),
            bytes: vec![0; len],
            regions: vec![Region { range: range.clone(), member: None, output: None, state: HEADER_PLACEHOLDER }],
            conflicts: Vec::new(),
            guesses: Vec::new(),
            guess_max: 0,
        };
        let mut pending = Vec::new();
        for sid in 0..self.streams.len() {
            let overlaps: Vec<PackedSpan> = self.streams[sid]
                .spans
                .iter()
                .filter(|p| p.volume == volume && p.packed.start < range.end && p.packed.end > range.start)
                .map(|p| {
                    let a = p.packed.start.max(range.start);
                    let b = p.packed.end.min(range.end);
                    let s = p.stream.start + (a - p.packed.start);
                    PackedSpan { volume, packed: a..b, stream: s..s + (b - a) }
                })
                .collect();
            for part in overlaps {
                self.stream_part(sid, &part, held, options, &mut out, &mut pending);
            }
        }
        if pass != Pass::Data {
            self.headers(&mut out, held, options, pass);
        }
        for p in pending {
            // another member's final block (a shared 7z folder) is masked: not worth a search. A CRC pass needs
            // every byte.
            if pass != Pass::Full || options.member.is_none_or(|m| m == p.member) {
                self.finish_final(p, &mut out, options);
            }
        }
        if pass == Pass::Full && !self.confirming {
            self.confirm(&mut out, held, options);
        }
        out
    }

    /// Confirms doubtful header guesses: where every byte of a [`Crc32Check`]'s range is rebuilt, inferred, known or
    /// guessed, the guesses allow at most [`CRC_ONLY_CHOICES`] choices, and exactly one gives its CRC32, those guesses
    /// are inferred ([`Inferred::Crc`]). Where [`RebuildOptions::confirm`] passes the call's range with one choice and
    /// no other, its guesses and inferred bytes are rebuilt.
    fn confirm(&mut self, out: &mut Out, held: &mut dyn HeldOutput, options: &mut RebuildOptions<'_>) {
        let known_bytes: Vec<KnownBytes<'_>> = options.known.clone();
        let known = KnownIndex::new(&known_bytes, out.volume);
        let checks: Vec<Crc32Check> = options
            .checks
            .iter()
            .filter(|c| {
                !out.guesses.is_empty()
                    && c.volume == out.volume
                    && c.range.start < c.range.end
                    && c.range.end - c.range.start <= CONFIRM_MAX
                    && out.doubt_in(&c.range)
            })
            .cloned()
            .collect();
        let plan = self.plan.as_ref().map(|(_, p)| p.clone());
        for check in checks {
            let key = (check.volume, check.range.start, check.range.end, check.crc32);
            if let Some((made_under, c)) = self.confirmed.get(&key)
                && plan.as_ref().is_some_and(|p| Arc::ptr_eq(p, made_under))
            {
                // known bytes this call gives may contradict a pick: then it is not taken
                let agrees = c.picks.iter().all(|(at, bytes)| {
                    known.overlapping(*at..at.saturating_add(bytes.len() as u64)).all(|(o, k)| {
                        let i = (o - at) as usize;
                        bytes.get(i..i + k.len()) == Some(k)
                    })
                });
                if agrees {
                    out.confirm(&c.picks, &c.state);
                }
                continue;
            }
            let inside = check.range.start >= out.range.start && check.range.end <= out.range.end;
            let found = if inside {
                Candidates::new(out, &check.range, &known, Mode::Crc).and_then(|c| c.by_crc(check.crc32))
            } else if self.plan_blocks_crc(&check.range) {
                // a guess no CRC32 may confirm lies in it: not worth a pass
                None
            } else {
                // the article reaches past the call's range: a pass over all of it
                self.confirming = true;
                let view = self.run(out.volume, check.range.clone(), held, options, Pass::Full);
                self.confirming = false;
                Candidates::new(&view, &check.range, &known, Mode::Crc).and_then(|c| c.by_crc(check.crc32))
            };
            let Some((confirmation, _)) = found else { continue };
            out.confirm(&confirmation.picks, &confirmation.state);
            // Known bytes may have ruled candidates out, chained a block or completed a CRC: another call may not
            // give them, so only a confirmation made without any is kept.
            if known.is_empty()
                && let Some(plan) = &plan
            {
                if self.confirmed.len() >= CONFIRMED_KEPT {
                    self.confirmed.clear();
                }
                self.confirmed.insert(key, (plan.clone(), Arc::new(confirmation)));
            }
        }
        if let Some(hook) = options.confirm.as_deref_mut()
            && (out.doubt_in(&out.range.clone()) || out.inferred_in(&out.range.clone()))
            && let Some(c) = Candidates::new(out, &out.range.clone(), &known, Mode::Hook)
            && let Some(confirmation) = c.by_hook(out.volume, hook)
        {
            out.confirm(&confirmation.picks, &confirmation.state);
            out.prove_written();
        }
    }

    /// Whether this call's sibling plan has a guess in `range` that no CRC32 may confirm, nor anything with it.
    fn plan_blocks_crc(&self, range: &Range<u64>) -> bool {
        self.plan.as_ref().is_some_and(|(_, plan)| {
            plan.touching(range).iter().any(|f| {
                f.crc_use == CrcUse::Never
                    && is_doubt(&f.state)
                    && f.at < range.end
                    && f.at.saturating_add(f.bytes.len() as u64) > range.start
            })
        })
    }

    /// The CRC32 a header needs over volume bytes, when every one of them is rebuilt (by a pass of its own) or
    /// known. Only a caller's pass computes a volume prefix, so passes never nest more than twice.
    fn need_crc(
        &mut self,
        need: CrcNeed,
        held: &mut dyn HeldOutput,
        options: &mut RebuildOptions<'_>,
        pass: Pass,
    ) -> Option<u32> {
        if let Some(&crc) = self.crcs.get(&need).or_else(|| self.call_crcs.get(&need)) {
            return Some(crc);
        }
        // only a caller's pass computes a volume prefix
        if self.failed.contains(&need) || (matches!(need, CrcNeed::Prefix { .. }) && pass != Pass::Full) {
            return None;
        }
        match self.compute_crc(&need, held, options) {
            // from rebuilt bytes alone: true in every later call
            Some((crc, true)) => {
                self.crcs.insert(need, crc);
                Some(crc)
            }
            Some((crc, false)) => {
                self.call_crcs.insert(need, crc);
                Some(crc)
            }
            None => {
                self.failed.insert(need);
                None
            }
        }
    }

    fn compute_crc(
        &mut self,
        need: &CrcNeed,
        held: &mut dyn HeldOutput,
        options: &mut RebuildOptions<'_>,
    ) -> Option<(u32, bool)> {
        let (volume, range, inner) = match *need {
            CrcNeed::Data { volume, ref range } => (volume, range.clone(), Pass::Data),
            CrcNeed::Prefix { volume, end } => (volume, 0..end, Pass::Prefix),
        };
        if range.start > range.end {
            return None;
        }
        let mut hasher = crate::crc32::Hasher::new();
        let mut pure = true;
        let mut at = range.start;
        let known: Vec<KnownBytes<'_>> = options.known.clone();
        let known = KnownIndex::new(&known, volume);
        while at < range.end {
            let to = at.saturating_add(CRC_CHUNK).min(range.end);
            let out = self.run(volume, at..to, held, options, inner);
            for r in &out.regions {
                let slice = &out.bytes[(r.range.start - at) as usize..(r.range.end - at) as usize];
                if matches!(
                    r.state,
                    ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)) | ByteState::Inferred(_)
                ) {
                    pure = false;
                    hasher.update(slice);
                } else if matches!(r.state, ByteState::Rebuilt(_)) {
                    hasher.update(slice);
                } else {
                    pure = false;
                    hasher.update(&known.range(r.range.clone())?);
                }
            }
            at = to;
        }
        Some((hasher.finalize(), pure))
    }

    fn stream_part(
        &mut self,
        sid: usize,
        part: &PackedSpan,
        held: &mut dyn HeldOutput,
        options: &RebuildOptions<'_>,
        out: &mut Out,
        pending: &mut Vec<PendingFinal>,
    ) {
        let stream = &self.streams[sid];
        let first = stream.first_member();
        if let Some(m) = options.member
            && !stream.holds(m)
        {
            out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::OtherMember));
            return;
        }
        match stream.kind.clone() {
            Kind::Plain => self.plain(sid, part, held, out),
            Kind::Cbc { cipher, zero_pad } => self.cbc(sid, part, &cipher, zero_pad, held, options, out, pending),
            Kind::Counter { skip, cipher } => self.counter(sid, part, skip, &cipher, held, out),
            Kind::Sequential => out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Sequential)),
            Kind::Unmapped(why) => {
                out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Unmapped(why)))
            }
            Kind::Compressed(layer) => {
                let stream = &self.streams[sid];
                // several plans on one stream (members of one 7z folder): the earliest restart decides what is unneeded
                let plan = options
                    .plans
                    .iter()
                    .filter(|p| match p.start {
                        Start::Lzma2 { folder, .. } => stream.folder == Some(folder),
                        _ => stream.folder.is_none() && stream.holds(p.member),
                    })
                    .min_by_key(|p| p.fetch_from);
                let compressed = ByteState::Missing(Missing::Compressed(layer));
                match plan {
                    Some(plan) if part.stream.start < plan.fetch_from => {
                        let chunk_headers = matches!(
                            plan.start,
                            Start::Lzma2 { framing: Lzma2Framing::HeaderWalk | Lzma2Framing::DecryptedWalk, .. }
                        );
                        let cut = part.packed.start + (plan.fetch_from.min(part.stream.end) - part.stream.start);
                        out.set(part.packed.start..cut, first, None, ByteState::Unneeded { chunk_headers });
                        if cut < part.packed.end {
                            out.set(cut..part.packed.end, first, None, compressed);
                        }
                    }
                    _ => out.set(part.packed.clone(), first, None, compressed),
                }
            }
        }
    }

    /// Reads stream plaintext `range` from `held`, across the stream's members. Returns the bytes and the held
    /// sub-ranges (stream plaintext offsets).
    fn read_plain(&self, sid: usize, range: Range<u64>, held: &mut dyn HeldOutput) -> (Vec<u8>, Vec<Range<u64>>) {
        let stream = &self.streams[sid];
        let mut buf = vec![0u8; (range.end - range.start) as usize];
        let mut good = Vec::new();
        for &(member, start, size) in &stream.members {
            let a = range.start.max(start);
            let b = range.end.min(start + size);
            if a >= b {
                continue;
            }
            let slice = &mut buf[(a - range.start) as usize..(b - range.start) as usize];
            for g in held.read_held(member, a - start, slice) {
                let (ga, gb) = (g.start.max(a - start) + start, g.end.min(b - start) + start);
                if ga < gb {
                    good.push(ga..gb);
                }
            }
        }
        good.sort_by_key(|g| g.start);
        (buf, merge(good))
    }

    fn plain(&mut self, sid: usize, part: &PackedSpan, held: &mut dyn HeldOutput, out: &mut Out) {
        // members whose complete held output fails the map's CRC32: their bytes are not written
        let bad: Vec<(u64, u64)> = self.streams[sid]
            .members
            .clone()
            .into_iter()
            .filter(|&(_, start, size)| start < part.stream.end && start.saturating_add(size) > part.stream.start)
            .filter(|&(member, _, size)| self.held_crc_ok(member, size, held) == Some(false))
            .map(|(_, start, size)| (start, start.saturating_add(size)))
            .collect();
        let stream = &self.streams[sid];
        let to_vol = |s: u64| part.packed.start + (s - part.stream.start);
        // stored data: stream offset = output offset (in the stream's plaintext)
        let mut at = part.stream.start;
        while at < part.stream.end {
            let end = (at + READ_CHUNK as u64).min(part.stream.end);
            let (buf, good) = self.read_plain(sid, at..end, held);
            let mut cursor = at;
            for g in good.iter().chain(std::iter::once(&(end..end))) {
                if cursor < g.start {
                    out.set_mapped(
                        stream,
                        to_vol(cursor)..to_vol(g.start),
                        cursor,
                        ByteState::Missing(Missing::NotHeld),
                    );
                }
                if g.start < g.end {
                    let v = to_vol(g.start);
                    out.write(v, &buf[(g.start - at) as usize..(g.end - at) as usize]);
                    out.set_mapped(stream, v..to_vol(g.end), g.start, ByteState::Rebuilt(Rebuilt::Plain));
                }
                cursor = cursor.max(g.end);
            }
            at = end;
        }
        for (a, b) in bad {
            let (a, b) = (a.max(part.stream.start), b.min(part.stream.end));
            if a < b {
                let len = usize::try_from(b - a).unwrap_or(0);
                out.write(to_vol(a), &vec![0; len]);
                out.set_mapped(stream, to_vol(a)..to_vol(b), a, ByteState::Missing(Missing::HeldCrc));
            }
        }
    }

    /// Whether member `member`'s held output (`size` bytes) passes the CRC32 the map has for it: None when the map
    /// has no plain CRC32 or the output is not all held. A result is kept: held output does not change.
    fn held_crc_ok(&mut self, member: usize, size: u64, held: &mut dyn HeldOutput) -> Option<bool> {
        if let Some(&ok) = self.held_crc.get(&member) {
            return Some(ok);
        }
        let checks = self.map.members.get(member)?.checks?;
        let want = checks.crc32.filter(|_| !checks.keyed)?;
        let (mut hasher, mut at) = self.held_crc_partial.remove(&member).unwrap_or_default();
        let mut buf = vec![0u8; READ_CHUNK.min(usize::try_from(size - at.min(size)).unwrap_or(usize::MAX))];
        while at < size {
            let n = (size - at).min(buf.len() as u64) as usize;
            let good = held.read_held(member, at, &mut buf[..n]);
            // the held prefix goes into the hash; the rest waits for a later call
            let mut good = good;
            good.sort_by_key(|g| g.start);
            let mut reach = at;
            for g in &good {
                if g.start <= reach && g.end > reach {
                    reach = g.end;
                }
            }
            let run = (reach.min(at + n as u64) - at) as usize;
            hasher.update(&buf[..run]);
            at += run as u64;
            if run < n {
                self.held_crc_partial.insert(member, (hasher, at));
                return None;
            }
        }
        let ok = hasher.finalize() == want;
        self.held_crc.insert(member, ok);
        Some(ok)
    }

    /// A [`KnownBytes`] conflict inside bytes computed from the held output shows they are not the volume's: inside
    /// key-derived bytes (AES ciphertext, an authentication code) likely a wrong password the format could not
    /// check; inside stored data, data that is not the output the map says (a local header naming another method,
    /// say). Every such byte of the streams holding them is withdrawn for this call.
    fn demote_key_conflicts(&self, out: &mut Out) {
        if out.conflicts.is_empty() {
            return;
        }
        let keyed = |s: &ByteState| {
            matches!(
                s,
                ByteState::Rebuilt(Rebuilt::Cbc | Rebuilt::CbcFinal { .. } | Rebuilt::Counter | Rebuilt::CounterAuth)
            )
        };
        let plain = |s: &ByteState| matches!(s, ByteState::Rebuilt(Rebuilt::Plain));
        let mut conflicts = out.conflicts.clone();
        conflicts.sort_by_key(|c| c.start);
        let hit = |r: &Range<u64>| {
            let k = conflicts.partition_point(|c| c.end <= r.start);
            conflicts.get(k).is_some_and(|c| c.start < r.end)
        };
        // the members of every stream a conflict hits, by kind
        let stream_members = |m: usize| -> Vec<usize> {
            match self.streams.iter().find(|s| s.holds(m)) {
                Some(s) => s.members.iter().map(|x| x.0).collect(),
                None => vec![m],
            }
        };
        let mut bad_keyed: HashSet<usize> = HashSet::new();
        let mut bad_plain: HashSet<usize> = HashSet::new();
        for r in out.regions.iter().filter(|r| hit(&r.range)) {
            let Some(m) = r.member else { continue };
            if keyed(&r.state) {
                bad_keyed.extend(stream_members(m));
            } else if plain(&r.state) {
                bad_plain.extend(stream_members(m));
            }
        }
        if bad_keyed.is_empty() && bad_plain.is_empty() {
            return;
        }
        let start = out.range.start;
        for r in &mut out.regions {
            let Some(m) = r.member else { continue };
            let state = if keyed(&r.state) && bad_keyed.contains(&m) {
                Missing::Key(KeyProblem::KnownDisagree)
            } else if plain(&r.state) && bad_plain.contains(&m) {
                Missing::KnownDisagree
            } else {
                continue;
            };
            out.bytes[(r.range.start - start) as usize..(r.range.end - start) as usize].fill(0);
            r.state = ByteState::Missing(state);
        }
        out.regions = coalesce(std::mem::take(&mut out.regions));
    }

    fn key(&mut self, cipher: &CipherParams) -> Result<Keys, KeyProblem> {
        let id = cipher_id(cipher);
        if let Some(k) = self.keys.get(&id) {
            return k.clone();
        }
        let derived = derive(cipher, self.password.as_deref());
        self.keys.insert(id, derived.clone());
        derived
    }

    #[allow(clippy::too_many_arguments)]
    fn cbc(
        &mut self,
        sid: usize,
        part: &PackedSpan,
        cipher: &CipherParams,
        zero_pad: bool,
        held: &mut dyn HeldOutput,
        options: &RebuildOptions<'_>,
        out: &mut Out,
        pending: &mut Vec<PendingFinal>,
    ) {
        let stream = self.streams[sid].clone();
        let first = stream.first_member();
        let Some(n) = stream.plain_len else {
            out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Unmapped("unknown size")));
            return;
        };
        let (key, iv) = match self.key(cipher) {
            Ok(Keys::Cbc { key, iv }) => match iv.or_else(|| stored_iv(cipher)) {
                Some(iv) => (key, iv),
                None => {
                    out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Unmapped("no data IV")));
                    return;
                }
            },
            Ok(_) => {
                out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Key(KeyProblem::Derivation)));
                return;
            }
            Err(problem) => {
                out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Key(problem)));
                return;
            }
        };
        let Some(aes) = AesKey::new(&key) else {
            out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Key(KeyProblem::Derivation)));
            return;
        };
        let to_vol = |s: u64| part.packed.start + (s - part.stream.start);
        let kb0 = part.stream.start / 16;
        let kb1 = part.stream.end.div_ceil(16);
        let full_blocks = n / 16; // blocks wholly inside the plaintext
        let last_partial = n % 16 != 0;

        // The known ciphertext of block `b`, from the caller's volume bytes.
        let known_block = |b: u64| -> Option<[u8; 16]> {
            let mut blk = [0u8; 16];
            for (i, slot) in blk.iter_mut().enumerate() {
                let (v, off) = stream.place(b * 16 + i as u64)?;
                *slot = known_byte(&options.known, v, off)?;
            }
            Some(blk)
        };

        // The starting checkpoint: the IV, a cached block, or a known block before kb0.
        let mut start: (i64, Option<[u8; 16]>) = (-1, Some(iv));
        if kb0 > 0 {
            if let Some((&c, &ct)) = self.chain.get(&sid).and_then(|m| m.range(..kb0).next_back()) {
                start = (c as i64, Some(ct));
            }
            if let Some((c, ct)) = latest_known_block(&stream, &options.known, kb0)
                && c as i64 > start.0
            {
                start = (c as i64, Some(ct));
            }
            let distance = (kb0 as i64 - 1 - start.0) as u64 * 16;
            if options.max_chain.is_some_and(|max| distance > max) {
                start = (kb0 as i64 - 1, None);
            }
        }
        let mut prev = start.1;
        let first_block = (start.0 + 1) as u64;

        // Walk blocks first_block..kb1, reading plaintext in chunks.
        let mut b = first_block;
        let mut last_computed: Option<(u64, [u8; 16])> = None;
        // consecutive blocks with one state are set as one region
        let mut run: Option<Run> = None;
        while b < kb1 {
            let chunk_end = (b + (READ_CHUNK as u64 / 16)).min(kb1);
            let p0 = b * 16;
            let p1 = (chunk_end * 16).min(n).max(p0);
            let (buf, good) = if p0 < p1 { self.read_plain(sid, p0..p1, held) } else { (Vec::new(), Vec::new()) };
            let held_all = |a: u64, z: u64| good.iter().any(|g| g.start <= a && g.end >= z);
            for blk_index in b..chunk_end {
                let bs = blk_index * 16;
                let emit = blk_index >= kb0;
                let out_range = bs.max(part.stream.start)..(bs + 16).min(part.stream.end);
                let in_range = emit && out_range.start < out_range.end;
                if blk_index < full_blocks || (blk_index == full_blocks && last_partial) {
                    let pend = (bs + 16).min(n);
                    let have = held_all(bs, pend);
                    let is_final = pend < bs + 16;
                    if is_final {
                        flush_run(&mut run, out, &stream);
                    }
                    if is_final && !zero_pad {
                        // RAR: random padding, decided later by a check
                        if let (Some(p), true, true) = (prev, have, in_range) {
                            let mut places = [None; 16];
                            for (i, slot) in places.iter_mut().enumerate() {
                                *slot = stream.place(bs + i as u64);
                            }
                            pending.push(PendingFinal {
                                stream: sid,
                                member: stream.member_at(bs).map_or(0, |m| m.0),
                                key: key.clone(),
                                previous: p,
                                partial: buf[(bs - p0) as usize..(pend - p0) as usize].to_vec(),
                                places,
                                output: bs..pend,
                            });
                        }
                        if in_range {
                            let state = if !have {
                                Missing::NotHeld
                            } else if prev.is_none() {
                                Missing::Chain
                            } else {
                                Missing::FinalPadding { pad: (bs + 16 - pend) as u8, searched: false }
                            };
                            out.set_mapped(
                                &stream,
                                to_vol(out_range.start)..to_vol(out_range.end),
                                out_range.start.min(n),
                                ByteState::Missing(state),
                            );
                            clip_output(out, to_vol(out_range.start)..to_vol(out_range.end), n, &stream);
                        }
                        prev = None;
                        continue;
                    }
                    let computed = match (prev, have) {
                        (Some(p), true) => {
                            let mut x = [0u8; 16];
                            x[..(pend - bs) as usize].copy_from_slice(&buf[(bs - p0) as usize..(pend - p0) as usize]);
                            for (xb, pb) in x.iter_mut().zip(p) {
                                *xb ^= pb;
                            }
                            Some(aes.encrypt_block(&x))
                        }
                        _ => None,
                    };
                    if in_range {
                        let v = to_vol(out_range.start)..to_vol(out_range.end);
                        match computed {
                            Some(ct) => {
                                out.write(v.start, &ct[(out_range.start - bs) as usize..(out_range.end - bs) as usize]);
                                let how = if is_final {
                                    Rebuilt::CbcFinal { pad: (bs + 16 - pend) as u8, searched: false }
                                } else {
                                    Rebuilt::Cbc
                                };
                                push_run(&mut run, out, &stream, v.clone(), out_range.start, ByteState::Rebuilt(how));
                            }
                            None => {
                                let why = if have { Missing::Chain } else { Missing::NotHeld };
                                push_run(&mut run, out, &stream, v.clone(), out_range.start, ByteState::Missing(why));
                            }
                        }
                        if is_final {
                            flush_run(&mut run, out, &stream);
                            clip_output(out, v, n, &stream);
                        }
                    }
                    if let Some(ct) = computed {
                        last_computed = Some((blk_index, ct));
                        if blk_index % CHECKPOINT_EVERY == CHECKPOINT_EVERY - 1 {
                            self.chain.entry(sid).or_default().insert(blk_index, ct);
                        }
                    }
                    prev = computed.or_else(|| known_block(blk_index));
                } else {
                    // a block wholly past the plaintext: padding rar may add
                    flush_run(&mut run, out, &stream);
                    if in_range {
                        out.set(
                            to_vol(out_range.start)..to_vol(out_range.end),
                            stream.member_at(bs).map(|m| m.0),
                            None,
                            ByteState::Missing(Missing::Padding),
                        );
                    }
                    prev = known_block(blk_index);
                }
            }
            b = chunk_end;
        }
        flush_run(&mut run, out, &stream);
        if let Some((blk, ct)) = last_computed {
            self.chain.entry(sid).or_default().insert(blk, ct);
        }
    }

    fn counter(
        &mut self,
        sid: usize,
        part: &PackedSpan,
        skip: u64,
        cipher: &CipherParams,
        held: &mut dyn HeldOutput,
        out: &mut Out,
    ) {
        let stream = self.streams[sid].clone();
        let first = stream.first_member();
        let to_vol = |s: u64| part.packed.start + (s - part.stream.start);
        let Some(n) = stream.plain_len else {
            out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Unmapped("unknown size")));
            return;
        };
        let CipherParams::WinZipAes { salt, verifier, .. } = cipher else {
            out.set(part.packed.clone(), first, None, ByteState::Missing(Missing::Unmapped("cipher")));
            return;
        };
        // salt and verifier
        let mut prefix = salt.clone();
        prefix.extend_from_slice(verifier);
        let s = &part.stream;
        if s.start < skip {
            let e = s.end.min(skip);
            if prefix.len() as u64 == skip {
                out.write(to_vol(s.start), &prefix[s.start as usize..e as usize]);
                out.set(to_vol(s.start)..to_vol(e), first, None, ByteState::Rebuilt(Rebuilt::CounterPrefix));
            } else {
                out.set(to_vol(s.start)..to_vol(e), first, None, ByteState::Missing(Missing::Unmapped("salt length")));
            }
        }
        let keys = self.key(cipher);
        let data = s.start.max(skip)..s.end.min(skip + n);
        if data.start < data.end {
            match &keys {
                Ok(Keys::Counter { key, .. }) => {
                    let aes = AesKey::new(key).expect("derived key length");
                    let mut at = data.start - skip;
                    let end = data.end - skip;
                    while at < end {
                        let chunk_end = (at + READ_CHUNK as u64).min(end);
                        let (mut buf, good) = self.read_plain(sid, at..chunk_end, held);
                        ctr_xor(&aes, at, &mut buf);
                        let mut cursor = at;
                        for g in good.iter().chain(std::iter::once(&(chunk_end..chunk_end))) {
                            if cursor < g.start {
                                let v = to_vol(cursor + skip)..to_vol(g.start + skip);
                                out.set(v, first, Some(cursor..g.start), ByteState::Missing(Missing::NotHeld));
                            }
                            if g.start < g.end {
                                let v = to_vol(g.start + skip);
                                out.write(v, &buf[(g.start - at) as usize..(g.end - at) as usize]);
                                out.set(
                                    v..to_vol(g.end + skip),
                                    first,
                                    Some(g.clone()),
                                    ByteState::Rebuilt(Rebuilt::Counter),
                                );
                            }
                            cursor = cursor.max(g.end);
                        }
                        at = chunk_end;
                    }
                }
                Ok(_) => out.set(
                    to_vol(data.start)..to_vol(data.end),
                    first,
                    None,
                    ByteState::Missing(Missing::Key(KeyProblem::Derivation)),
                ),
                Err(p) => {
                    out.set(to_vol(data.start)..to_vol(data.end), first, None, ByteState::Missing(Missing::Key(*p)))
                }
            }
        }
        let auth = s.start.max(skip + n)..s.end.min(skip + n + AUTH_LEN);
        if auth.start < auth.end {
            let v = to_vol(auth.start)..to_vol(auth.end);
            let tag = match &keys {
                Ok(Keys::Counter { key, mac_key }) => self.auth_code(sid, key, mac_key, n, held),
                _ => None,
            };
            match tag {
                Some(tag) => {
                    let o = (auth.start - skip - n) as usize;
                    out.write(v.start, &tag[o..o + (auth.end - auth.start) as usize]);
                    out.set(v, first, None, ByteState::Rebuilt(Rebuilt::CounterAuth));
                }
                None => {
                    let why = match &keys {
                        Err(p) => Missing::Key(*p),
                        _ => Missing::AuthCode,
                    };
                    out.set(v, first, None, ByteState::Missing(why));
                }
            }
        }
        let rest = s.start.max(skip + n + AUTH_LEN)..s.end;
        if rest.start < rest.end {
            out.set(
                to_vol(rest.start)..to_vol(rest.end),
                first,
                None,
                ByteState::Missing(Missing::Unmapped("past the data")),
            );
        }
    }

    /// The WinZip AES authentication code: HMAC-SHA1 over all the ciphertext, when the whole output is held.
    fn auth_code(
        &mut self,
        sid: usize,
        key: &[u8],
        mac_key: &[u8],
        n: u64,
        held: &mut dyn HeldOutput,
    ) -> Option<[u8; 10]> {
        if let Some(tag) = self.auth.get(&sid) {
            return Some(*tag);
        }
        let aes = AesKey::new(key)?;
        let mut mac = HmacSha1::new(mac_key);
        let mut at = 0;
        while at < n {
            let end = (at + READ_CHUNK as u64).min(n);
            let (mut buf, good) = self.read_plain(sid, at..end, held);
            if !(good.len() == 1 && good[0] == (at..end)) {
                return None;
            }
            ctr_xor(&aes, at, &mut buf);
            mac.update(&buf)?;
            at = end;
        }
        let tag: [u8; 10] = mac.finish()[..10].try_into().ok()?;
        self.auth.insert(sid, tag);
        Some(tag)
    }

    /// Fills the header regions: RAR 5.0 head and tail rebuilds, or RAR 4.x, ZIP and 7z sibling rebuilds, where
    /// asked; a reason everywhere else.
    fn headers(&mut self, out: &mut Out, held: &mut dyn HeldOutput, options: &mut RebuildOptions<'_>, pass: Pass) {
        if self.map.format != MapFormat::Rar5 {
            self.sibling_headers(out, held, options, pass);
            return;
        }
        let gap = |why: HeaderGap| ByteState::Missing(Missing::Header(why));
        let base = if self.map.header_encrypted {
            HeaderGap::Encrypted
        } else if options.headers.is_none() {
            HeaderGap::NoSource
        } else {
            HeaderGap::NotCovered
        };
        out.replace_placeholder(gap(base.clone()));
        let Some(h) = options.headers.filter(|_| base == HeaderGap::NotCovered) else { return };
        let mut refusals = Vec::new();
        // the start, and every cached file header, from the tail
        if let Some(tail) = h.tail {
            let head_options = HeadOptions { volume: Some(u64::from(out.volume)), sibling: h.sibling };
            match rebuild_volume_head(tail, h.volume_len, &head_options) {
                Ok(head) => {
                    let state = if head.exact {
                        ByteState::Inferred(Inferred::Header(HeaderSource::Head))
                    } else {
                        let doubt = head.doubt.unwrap_or(HeadDoubt::ArchiveFlagsInferred);
                        gap(HeaderGap::Doubtful(HeaderDoubt::Head(doubt)))
                    };
                    out.fill_headers(0, &head.bytes, &state);
                    let cached = ByteState::Inferred(Inferred::Header(HeaderSource::Cached));
                    for c in &head.headers {
                        out.fill_headers(c.offset, &c.bytes, &cached);
                    }
                }
                Err(e) => refusals.push(format!("start: {e}")),
            }
        }
        // the tail, from the start
        if let Some(head) = h.head {
            match rebuild_volume_tail_with(head, h.volume_len, h.more_volumes, h.quick_open) {
                Ok(tail) => {
                    let state = if tail.exact {
                        ByteState::Inferred(Inferred::Header(HeaderSource::Tail))
                    } else {
                        let doubt = tail.doubt.unwrap_or(TailDoubt::UnexpectedPadding);
                        gap(HeaderGap::Doubtful(HeaderDoubt::Tail(doubt)))
                    };
                    out.fill_headers(tail.offset, &tail.bytes, &state);
                    let pad_from = tail.offset.saturating_add(tail.bytes.len() as u64);
                    out.fill_zero_headers(pad_from..h.volume_len, &state);
                }
                Err(e) => refusals.push(format!("tail: {e}")),
            }
        }
        let rest = if !refusals.is_empty() {
            HeaderGap::Refused(refusals.join("; "))
        } else if h.head.is_none() || h.tail.is_none() {
            HeaderGap::NoSource
        } else {
            HeaderGap::NotCovered
        };
        out.replace_state(&gap(HeaderGap::NotCovered), gap(rest));
    }

    /// RAR 4.x, ZIP and 7z headers from [`RebuildOptions::siblings`].
    fn sibling_headers(
        &mut self,
        out: &mut Out,
        held: &mut dyn HeldOutput,
        options: &mut RebuildOptions<'_>,
        pass: Pass,
    ) {
        let gap = |why: HeaderGap| ByteState::Missing(Missing::Header(why));
        // A 7z encrypted header is a packed stream behind plain signature and encoded headers: those are rebuilt
        let base = if self.map.header_encrypted && self.map.format != MapFormat::SevenZip {
            HeaderGap::Encrypted
        } else if options.siblings.is_none() {
            HeaderGap::NoSource
        } else {
            HeaderGap::NotCovered
        };
        out.replace_placeholder(gap(base.clone()));
        let Some(sib) = options.siblings.as_ref().filter(|_| base == HeaderGap::NotCovered) else { return };
        let plan = match &self.plan {
            Some((v, plan)) if *v == out.volume => plan.clone(),
            _ => {
                let key = SiblingKey::of(out.volume, sib);
                let plan = match (&key, &self.plan_cache) {
                    (Some(k), Some((cached, plan))) if k == cached => plan.clone(),
                    _ => Arc::new(super::sibling_headers::plan(self.map, out.volume, sib, self.password.as_deref())),
                };
                if let Some(k) = key {
                    self.plan_cache = Some((k, plan.clone()));
                }
                self.plan = Some((out.volume, plan.clone()));
                plan
            }
        };
        let mut writes: Vec<Write> = Vec::new();
        for fill in plan.touching(&out.range) {
            let Some(end) = fill.at.checked_add(fill.bytes.len() as u64) else { continue };
            if fill.at >= out.range.end || end <= out.range.start {
                continue;
            }
            let mut bytes = fill.bytes.clone();
            let guess = is_doubt(&fill.state);
            let Some(patch) = &fill.crc else {
                if guess {
                    out.add_guess(Guess {
                        at: fill.at,
                        form: fill.form,
                        cands: fill.cands.clone(),
                        crc_use: fill.crc_use,
                    });
                }
                writes.push(Write { at: fill.at, bytes, state: fill.state.clone() });
                continue;
            };
            match patch.need.clone().and_then(|need| self.need_crc(need, held, options, pass)) {
                Some(crc) => {
                    patch_crc(&mut bytes, patch.field, crc);
                    if guess {
                        let cands = vec![bytes.clone()];
                        out.add_guess(Guess { at: fill.at, form: Form::One, cands, crc_use: fill.crc_use });
                    }
                    writes.push(Write { at: fill.at, bytes, state: fill.state.clone() });
                }
                None => {
                    // the CRC field and the header CRC are not known; the rest is
                    let unmet = gap(patch.unmet.clone());
                    let field = patch.field.min(bytes.len());
                    let field_end = patch.field.saturating_add(4).min(bytes.len());
                    let head = 2.min(bytes.len());
                    for r in [0..head, field..field_end] {
                        bytes[r].fill(0);
                    }
                    let mut cuts = vec![0, head, field, field_end, bytes.len()];
                    cuts.sort_unstable();
                    cuts.dedup();
                    for w in cuts.windows(2) {
                        let (a, b) = (w[0], w[1]);
                        let state = if b <= head || (a >= field && b <= field_end) { &unmet } else { &fill.state };
                        writes.push(Write {
                            at: fill.at + a as u64,
                            bytes: bytes[a..b].to_vec(),
                            state: state.clone(),
                        });
                    }
                }
            }
        }
        out.fill_batch(writes);
        let rest =
            if plan.refusals.is_empty() { HeaderGap::NotCovered } else { HeaderGap::Refused(plan.refusals.join("; ")) };
        out.replace_state(&gap(HeaderGap::NotCovered), gap(rest));
    }

    /// Decides a RAR final block's padding with a check, or leaves it missing.
    fn finish_final(&mut self, p: PendingFinal, out: &mut Out, options: &mut RebuildOptions<'_>) {
        let pad = 16 - p.partial.len();
        if pad > 3 {
            return;
        }
        // positions of the block inside the output range, and known bytes of the block
        let known: Vec<(usize, u8)> = (0..16)
            .filter_map(|i| p.places[i].and_then(|(v, o)| known_byte(&options.known, v, o)).map(|b| (i, b)))
            .collect();
        let filter = |blk: &[u8; 16]| known.iter().all(|&(i, b)| blk[i] == b);
        // every check that can judge the block, together: a check may see only a byte or two of it (an article
        // boundary inside the block), so one check alone can pass several paddings
        let checks: Vec<(CrcAffine, u32)> = options
            .checks
            .iter()
            .filter_map(|c| CrcAffine::new(c, &p, out, &options.known).map(|a| (a, c.crc32)))
            .collect();
        let mut accept = options.accept.as_deref_mut();
        // Article CRC32s alone pick a padding only as surely as the checks (a poster can fit one) and any inferred
        // bytes they cover are right: inferred, unless the caller's own test decided. Wrong checks or inferred bytes
        // can only make the checks refuse the real block before the test sees it, never pass another.
        let over_inferred = accept.is_none();
        let searched = !checks.is_empty() || accept.is_some();
        // every padding is tried; the bytes rebuilt are those all passing candidates agree on
        let mut first: Option<[u8; 16]> = None;
        let mut agree = [true; 16];
        let mut passing = 0u32;
        if searched && let Some(aes) = AesKey::new(&p.key) {
            let rem = p.partial.len();
            for v in 0..1u32 << (8 * pad) {
                let mut x = [0u8; 16];
                x[..rem].copy_from_slice(&p.partial);
                for (i, b) in x[rem..].iter_mut().enumerate() {
                    *b = (v >> (8 * (pad - 1 - i))) as u8;
                }
                for (xb, pb) in x.iter_mut().zip(p.previous) {
                    *xb ^= pb;
                }
                let blk = aes.encrypt_block(&x);
                if !filter(&blk) || !checks.iter().all(|(a, crc)| a.crc(&blk) == *crc) {
                    continue;
                }
                if let Some(accept) = accept.as_deref_mut()
                    && !accept(&FinalBlock { member: p.member, block: blk, places: p.places, pad: pad as u8 })
                {
                    continue;
                }
                passing = passing.saturating_add(1);
                match first {
                    None => first = Some(blk),
                    Some(f) => {
                        for i in 0..16 {
                            agree[i] &= f[i] == blk[i];
                        }
                    }
                }
            }
        }
        let found = first.filter(|_| passing == 1);
        let stream = &self.streams[p.stream];
        for i in 0..16 {
            let Some((v, o)) = p.places[i] else { continue };
            if v != out.volume || !out.range.contains(&o) {
                continue;
            }
            let s = p.output.start + i as u64;
            let output = (s < p.output.end).then(|| {
                let (_, mo) = stream.member_at(s).unwrap_or((p.member, s));
                mo..mo + 1
            });
            let state = match first {
                Some(blk) if passing == 1 || agree[i] => {
                    out.write(o, &blk[i..i + 1]);
                    if over_inferred {
                        ByteState::Inferred(Inferred::Crc { candidates: 1 << (8 * pad) })
                    } else {
                        ByteState::Rebuilt(Rebuilt::CbcFinal { pad: pad as u8, searched: true })
                    }
                }
                Some(_) => ByteState::Missing(Missing::FinalPaddingAmbiguous { pad: pad as u8, candidates: passing }),
                None => ByteState::Missing(Missing::FinalPadding { pad: pad as u8, searched }),
            };
            out.set(o..o + 1, Some(p.member), output, state);
        }
        if let Some(blk) = found.filter(|_| !over_inferred) {
            let b = p.output.start / 16;
            self.chain.entry(p.stream).or_default().insert(b, blk);
        }
    }
}

/// A run of consecutive CBC blocks with one state: volume range, stream plaintext offset at its start, state.
type Run = (Range<u64>, u64, ByteState);

fn push_run(run: &mut Option<Run>, out: &mut Out, stream: &Stream, v: Range<u64>, plain: u64, state: ByteState) {
    if let Some((rv, rp, rs)) = run.as_mut()
        && rv.end == v.start
        && *rp + (rv.end - rv.start) == plain
        && *rs == state
    {
        rv.end = v.end;
        return;
    }
    flush_run(run, out, stream);
    *run = Some((v, plain, state));
}

fn flush_run(run: &mut Option<Run>, out: &mut Out, stream: &Stream) {
    if let Some((v, plain, state)) = run.take() {
        out.set_mapped(stream, v, plain, state);
    }
}

/// Encrypts plaintext `buf` at output offset `at` with the WinZip AES counter keystream (counter `block + 1`,
/// little-endian).
fn ctr_xor(aes: &AesKey, at: u64, buf: &mut [u8]) {
    let mut pos = at;
    let mut i = 0;
    while i < buf.len() {
        let block = pos / 16;
        let within = (pos % 16) as usize;
        let counter = (u128::from(block) + 1).to_le_bytes();
        let ks = aes.encrypt_block(&counter);
        let take = (16 - within).min(buf.len() - i);
        for k in 0..take {
            buf[i + k] ^= ks[within + k];
        }
        i += take;
        pos += take as u64;
    }
}

/// Region bookkeeping for one call.
struct Out {
    volume: u32,
    range: Range<u64>,
    bytes: Vec<u8>,
    regions: Vec<Region>,
    conflicts: Vec<Range<u64>>,
    /// The doubtful header guesses written, by offset.
    guesses: Vec<Guess>,
    /// The longest guess.
    guess_max: u64,
}

/// A doubtful header guess: its offset, its candidates by [`Form`] choice (the first written), and whether a check
/// may confirm it.
#[derive(Clone, Debug)]
struct Guess {
    at: u64,
    form: Form,
    cands: Vec<Vec<u8>>,
    crc_use: CrcUse,
}

/// Header bytes to write at a volume offset.
#[derive(Debug)]
struct Write {
    at: u64,
    bytes: Vec<u8>,
    state: ByteState,
}

impl Write {
    fn end(&self) -> u64 {
        self.at.saturating_add(self.bytes.len() as u64)
    }

    fn slice(&self, a: u64, b: u64) -> Write {
        let bytes = self.bytes[(a - self.at) as usize..(b - self.at) as usize].to_vec();
        Write { at: a, bytes, state: self.state.clone() }
    }

    /// The write refused: its bytes zeros.
    fn refused(&self) -> Write {
        let state = ByteState::Missing(Missing::Header(HeaderGap::Refused(DISAGREE.into())));
        Write { at: self.at, bytes: vec![0; self.bytes.len()], state }
    }
}

/// How a write stands against another over the same bytes.
fn rank(state: &ByteState) -> u8 {
    match state {
        // two certain writes that disagree: nothing writes over it
        ByteState::Missing(Missing::Header(HeaderGap::Refused(_))) => 3,
        ByteState::Rebuilt(_) => 2,
        ByteState::Inferred(_) => 1,
        _ => 0,
    }
}

/// What two certain (or two inferred) writes that disagree give.
const DISAGREE: &str = "two headers planned over the same bytes disagree";

/// Writes in order made disjoint and sorted. Where two overlap, a rebuilt write stands over an inferred one and an
/// inferred one over a guess; two rebuilt (or two inferred) writes that agree give their bytes, and when they disagree
/// both are refused; otherwise the later write's bytes replace the earlier's. Writes come sorted by offset, so an
/// overlap is at the result's tail.
fn resolve_writes(writes: Vec<Write>) -> Vec<Write> {
    let mut out: Vec<Write> = Vec::with_capacity(writes.len());
    for mut w in writes {
        if w.bytes.is_empty() {
            continue;
        }
        let (a, b) = (w.at, w.end());
        let mut k = out.len();
        while k > 0 && out[k - 1].end() > a {
            k -= 1;
        }
        if k == out.len() {
            out.push(w);
            continue;
        }
        let mut tail: Vec<Write> = out.drain(k..).collect();
        // two writes of one standing (inferred or better) that disagree: both refused
        let mut disagree = false;
        for t in &mut tail {
            let (x, y) = (t.at.max(a), t.end().min(b));
            if x < y && rank(&t.state) == rank(&w.state) && (1..=2).contains(&rank(&w.state)) {
                let tb = &t.bytes[(x - t.at) as usize..(y - t.at) as usize];
                let wb = &w.bytes[(x - a) as usize..(y - a) as usize];
                if tb != wb {
                    *t = t.refused();
                    disagree = true;
                }
            }
        }
        if disagree {
            w = w.refused();
        }
        // which write each stretch between boundaries takes: index into `tail`, or `tail.len()` for `w`
        let mut points: Vec<u64> = tail.iter().flat_map(|t| [t.at, t.end()]).chain([a, b]).collect();
        points.sort_unstable();
        points.dedup();
        let mut pieces: Vec<(usize, u64, u64)> = Vec::new();
        let mut ti = 0;
        for p in points.windows(2) {
            let (x, y) = (p[0], p[1]);
            while ti < tail.len() && tail[ti].end() <= x {
                ti += 1;
            }
            let t = (ti < tail.len() && tail[ti].at <= x).then_some(ti);
            let in_w = a <= x && y <= b;
            let owner = match (t, in_w) {
                (Some(t), true) => {
                    let (rt, rw) = (rank(&tail[t].state), rank(&w.state));
                    if rw > rt || (rw == rt && rw == 0) { tail.len() } else { t }
                }
                (Some(t), false) => t,
                (None, true) => tail.len(),
                (None, false) => continue,
            };
            match pieces.last_mut() {
                Some(last) if last.0 == owner && last.2 == x => last.2 = y,
                _ => pieces.push((owner, x, y)),
            }
        }
        for (owner, x, y) in pieces {
            out.push(if owner == tail.len() { w.slice(x, y) } else { tail[owner].slice(x, y) });
        }
    }
    out
}

/// The longest check range a guess is confirmed over.
const CONFIRM_MAX: u64 = 64 << 20;
/// The most choices of guesses a check's CRC32 alone may confirm one of: a wrong choice then matches with odds of at
/// most 16 in 2^32, even when no choice is right.
const CRC_ONLY_CHOICES: u64 = 16;
/// The most choices offered to [`RebuildOptions::confirm`]: past it, only the likeliest.
const CONFIRM_HOOK_COMBOS: u64 = 256;
/// The most guesses one check weighs.
const CONFIRM_FIELDS: usize = 1 << 16;

fn is_doubt(state: &ByteState) -> bool {
    matches!(state, ByteState::Missing(Missing::Header(HeaderGap::Doubtful(_))))
}

/// What confirms a choice of guesses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    /// A check's CRC32: guesses a CRC32 may not confirm are left out ([`CrcUse::Neutral`]) or stop it
    /// ([`CrcUse::Never`]).
    Crc,
    /// The caller's test, which sees the bytes: every guess takes part.
    Hook,
}

/// One guess over a check range: its offset in the range, form, and candidates cut to the range.
struct Field {
    at: usize,
    form: Form,
    cands: Vec<Vec<u8>>,
}

/// The guesses over a check range: every byte of it rebuilt, known or guessed. Offsets are within the range.
struct Candidates {
    range: Range<u64>,
    base: Vec<u8>,
    fields: Vec<Field>,
    /// Per form, the choices in play: distinct, and agreeing with the known bytes.
    forms: Vec<(Form, Vec<usize>)>,
    /// Whether known bytes were read.
    used_known: bool,
}

impl Candidates {
    fn new(view: &Out, range: &Range<u64>, known: &KnownIndex<'_>, mode: Mode) -> Option<Self> {
        if range.start < view.range.start || range.end > view.range.end {
            return None;
        }
        let len = usize::try_from(range.end - range.start).ok()?;
        let mut base = Vec::new();
        base.try_reserve_exact(len).ok()?;
        // the doubtful stretches, sorted and joined where they touch (offsets within the range)
        let mut doubt: Vec<Range<usize>> = Vec::new();
        let mut used_known = false;
        let first = view.regions.partition_point(|r| r.range.end <= range.start);
        for r in view.regions[first..].iter().take_while(|r| r.range.start < range.end) {
            let (a, b) = (r.range.start.max(range.start), r.range.end.min(range.end));
            let slice = &view.bytes[(a - view.range.start) as usize..(b - view.range.start) as usize];
            match &r.state {
                ByteState::Rebuilt(_) | ByteState::Inferred(_) => base.extend_from_slice(slice),
                s if is_doubt(s) => {
                    base.extend_from_slice(slice);
                    let (from, to) = ((a - range.start) as usize, (b - range.start) as usize);
                    match doubt.last_mut() {
                        Some(last) if last.end == from => last.end = to,
                        _ => doubt.push(from..to),
                    }
                }
                _ => {
                    used_known = true;
                    base.extend_from_slice(&known.range(a..b)?);
                }
            }
        }
        if base.len() != len {
            return None;
        }
        // every guess lies in doubtful bytes, as written, and no two overlap; the stretches they cover, joined
        let mut covered: Vec<Range<usize>> = Vec::new();
        let mut fields = Vec::new();
        let first = view.guesses.partition_point(|g| g.at.saturating_add(view.guess_max) <= range.start);
        for g in view.guesses[first..].iter().take_while(|g| g.at < range.end) {
            let n = g.cands[0].len() as u64;
            let (a, b) = (g.at.max(range.start), g.at.saturating_add(n).min(range.end));
            if a >= b {
                continue;
            }
            let (from, to) = ((a - range.start) as usize, (b - range.start) as usize);
            let (ga, gb) = ((a - g.at) as usize, (b - g.at) as usize);
            let k = doubt.partition_point(|d| d.end <= from);
            if doubt.get(k).is_none_or(|d| d.start >= to) {
                // no longer doubtful (an article CRC32 picked it in this call): its bytes take part as written
                continue;
            }
            let in_doubt = doubt.get(k).is_some_and(|d| d.start <= from && to <= d.end);
            if covered.last().is_some_and(|c| c.end > from) || !in_doubt || base[from..to] != g.cands[0][ga..gb] {
                return None;
            }
            match covered.last_mut() {
                Some(last) if last.end == from => last.end = to,
                _ => covered.push(from..to),
            }
            if mode == Mode::Crc {
                match g.crc_use {
                    CrcUse::Yes => {}
                    // any other bytes it may be leave a CRC32 over all of it unchanged: as written, not confirmed
                    CrcUse::Neutral if ga == 0 && gb as u64 == n => continue,
                    CrcUse::Neutral | CrcUse::Never => return None,
                }
            }
            if fields.len() >= CONFIRM_FIELDS {
                return None;
            }
            fields.push(Field { at: from, form: g.form, cands: g.cands.iter().map(|x| x[ga..gb].to_vec()).collect() });
        }
        // A CRC32 confirms guesses only: every doubtful byte must be one's. The caller's test sees every byte, so
        // doubtful bytes without a guess (RAR 5.0 head and tail doubts) take part as written.
        if mode == Mode::Crc {
            let all_covered = doubt.iter().all(|d| {
                let k = covered.partition_point(|c| c.end <= d.start);
                covered.get(k).is_some_and(|c| c.start <= d.start && d.end <= c.end)
            });
            if !all_covered || fields.is_empty() {
                return None;
            }
        }
        // the choices of each form: known bytes over a guess rule out the candidates that differ from them, and
        // choices giving the same bytes in every guess of the form are one
        let mut present: Vec<Form> = fields.iter().map(|f| f.form).collect();
        present.sort_unstable();
        present.dedup();
        let mut forms = Vec::with_capacity(present.len());
        for form in present {
            let of: Vec<&Field> = fields.iter().filter(|f| f.form == form).collect();
            let mut choices: Vec<usize> = Vec::new();
            for j in 0..form.choices() {
                let agrees = of.iter().all(|f| {
                    let at = range.start + f.at as u64;
                    let end = at + f.cands[j].len() as u64;
                    known.overlapping(at..end).all(|(o, k)| {
                        let i = (o - at) as usize;
                        f.cands[j][i..i + k.len()] == *k
                    })
                });
                if agrees && !choices.iter().any(|&i| of.iter().all(|f| f.cands[i] == f.cands[j])) {
                    choices.push(j);
                }
            }
            if choices.is_empty() {
                return None;
            }
            forms.push((form, choices));
        }
        Some(Self { range: range.clone(), base, fields, forms, used_known })
    }

    fn combos(&self) -> u64 {
        self.forms.iter().try_fold(1u64, |n, (_, c)| n.checked_mul(c.len() as u64)).unwrap_or(u64::MAX)
    }

    /// The choice whose CRC32 is `crc`, when exactly one is and they are at most [`CRC_ONLY_CHOICES`].
    fn by_crc(&self, crc: u32) -> Option<(Confirmation, bool)> {
        let total = self.combos();
        if total > CRC_ONLY_CHOICES {
            return None;
        }
        let len = self.base.len();
        // each choice's effect on the CRC: CRC32 is affine, so a change's effect is its own CRC run through the zero
        // bytes after it. Only guesses whose candidate differs from the one written count.
        let effects: Vec<Vec<u32>> = self
            .forms
            .iter()
            .map(|(form, choices)| {
                choices
                    .iter()
                    .map(|&j| {
                        let mut e = 0;
                        for f in self.fields.iter().filter(|f| f.form == *form && f.cands[j] != f.cands[0]) {
                            let delta: Vec<u8> = f.cands[j].iter().zip(&f.cands[0]).map(|(a, b)| a ^ b).collect();
                            e ^= zero_extend(crc_linear(&delta), (len - f.at - delta.len()) as u64);
                        }
                        e
                    })
                    .collect()
            })
            .collect();
        let base = crate::crc32::hash(&self.base);
        let radix: Vec<usize> = effects.iter().map(Vec::len).collect();
        let mut found: Option<Vec<usize>> = None;
        let mut several = false;
        odometer(&radix, |digits| {
            let c = digits.iter().zip(&effects).fold(base, |c, (&d, e)| c ^ e[d]);
            if c == crc {
                if found.is_some() {
                    several = true;
                    return false;
                }
                found = Some(digits.to_vec());
            }
            true
        });
        if several {
            return None;
        }
        let picks = self.picks(&found?);
        let state = ByteState::Inferred(Inferred::Crc { candidates: total as u32 });
        Some((Confirmation { picks, state }, self.used_known))
    }

    /// The choice the caller's test accepts, when exactly one is: every choice when they are at most
    /// [`CONFIRM_HOOK_COMBOS`], else the likeliest alone.
    fn by_hook(&self, volume: u32, hook: &mut dyn FnMut(&Candidate<'_>) -> bool) -> Option<Confirmation> {
        let radix: Vec<usize> = if self.combos() <= CONFIRM_HOOK_COMBOS {
            self.forms.iter().map(|(_, c)| c.len()).collect()
        } else {
            vec![1; self.forms.len()]
        };
        let mut found: Option<Vec<usize>> = None;
        let mut several = false;
        let mut bytes = self.base.clone();
        odometer(&radix, |digits| {
            for f in &self.fields {
                let k = self.forms.iter().position(|(form, _)| *form == f.form).unwrap_or(0);
                let j = self.forms[k].1[digits[k]];
                bytes[f.at..f.at + f.cands[j].len()].copy_from_slice(&f.cands[j]);
            }
            if hook(&Candidate { volume, range: self.range.clone(), bytes: &bytes }) {
                if found.is_some() {
                    several = true;
                    return false;
                }
                found = Some(digits.to_vec());
            }
            true
        });
        if several {
            return None;
        }
        let state = ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed));
        Some(Confirmation { picks: self.picks(&found?), state })
    }

    /// The bytes a choice (a digit per form) gives, at their volume offsets.
    fn picks(&self, digits: &[usize]) -> Vec<(u64, Vec<u8>)> {
        self.fields
            .iter()
            .map(|f| {
                let k = self.forms.iter().position(|(form, _)| *form == f.form).unwrap_or(0);
                let j = self.forms[k].1[digits[k]];
                (self.range.start + f.at as u64, f.cands[j].clone())
            })
            .collect()
    }
}

/// Calls `f` with every digit combination of `radix` (each digit below its radix) until it returns false.
fn odometer(radix: &[usize], mut f: impl FnMut(&[usize]) -> bool) {
    if radix.contains(&0) {
        return;
    }
    let mut digits = vec![0usize; radix.len()];
    loop {
        if !f(&digits) {
            return;
        }
        let mut i = 0;
        loop {
            let Some(d) = digits.get_mut(i) else { return };
            *d += 1;
            if *d < radix[i] {
                break;
            }
            *d = 0;
            i += 1;
        }
    }
}

/// CRC32's linear part over `d`: the register change it makes from zero.
fn crc_linear(d: &[u8]) -> u32 {
    d.iter().fold(0u32, |r, &b| crc_table((r as u8) ^ b) ^ (r >> 8))
}

/// A register change `v` carried through `n` zero bytes: by the zero-byte matrix's powers of two, computed once.
fn zero_extend(v: u32, n: u64) -> u32 {
    static POWERS: std::sync::OnceLock<Vec<Gf2>> = std::sync::OnceLock::new();
    let powers = POWERS.get_or_init(|| {
        let mut p = vec![zero_bytes(1)];
        for i in 1..64 {
            let last = p[i - 1];
            p.push(gf2_mul(&last, &last));
        }
        p
    });
    let (mut v, mut n, mut i) = (v, n, 0);
    while n > 0 {
        if n & 1 != 0 {
            v = gf2_apply(&powers[i], v);
        }
        n >>= 1;
        i += 1;
    }
    v
}

/// The known bytes of one volume, disjoint and sorted by offset.
struct KnownIndex<'k> {
    pieces: Vec<(u64, &'k [u8])>,
}

impl<'k> KnownIndex<'k> {
    fn new(known: &[KnownBytes<'k>], volume: u32) -> Self {
        let mut sorted: Vec<(u64, &'k [u8])> =
            known.iter().filter(|k| k.volume == volume && !k.bytes.is_empty()).map(|k| (k.offset, k.bytes)).collect();
        sorted.sort_by_key(|p| p.0);
        let mut pieces: Vec<(u64, &'k [u8])> = Vec::with_capacity(sorted.len());
        let mut reach = 0u64;
        for (o, b) in sorted {
            let end = o.saturating_add(b.len() as u64);
            if pieces.is_empty() || o >= reach {
                pieces.push((o, b));
                reach = end;
            } else if end > reach {
                // the part past what earlier pieces cover
                let skip = (reach - o) as usize;
                pieces.push((reach, &b[skip..]));
                reach = end;
            }
        }
        Self { pieces }
    }

    fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// The known pieces within `r`, clipped to it.
    fn overlapping(&self, r: Range<u64>) -> impl Iterator<Item = (u64, &'k [u8])> + '_ {
        let first = self.pieces.partition_point(|p| p.0.saturating_add(p.1.len() as u64) <= r.start);
        self.pieces[first..].iter().take_while(move |p| p.0 < r.end).map(move |&(o, b)| {
            let a = o.max(r.start);
            let e = o.saturating_add(b.len() as u64).min(r.end);
            (a, &b[(a - o) as usize..(e - o) as usize])
        })
    }

    /// The bytes of `r`, when known pieces cover all of it.
    fn range(&self, r: Range<u64>) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.try_reserve_exact(usize::try_from(r.end.checked_sub(r.start)?).ok()?).ok()?;
        let mut at = r.start;
        for (o, b) in self.overlapping(r.clone()) {
            if o != at {
                return None;
            }
            out.extend_from_slice(b);
            at = o + b.len() as u64;
        }
        (at >= r.end).then_some(out)
    }
}

/// Marks the bytes no data stream covers until [`ContainerRebuilder::headers`] says what they are. Never returned.
const HEADER_PLACEHOLDER: ByteState = ByteState::Missing(Missing::Unmapped("header placeholder"));

impl Out {
    /// Whether doubtful header bytes lie in `range` (and this call's range).
    fn doubt_in(&self, range: &Range<u64>) -> bool {
        let first = self.regions.partition_point(|r| r.range.end <= range.start);
        self.regions[first..].iter().take_while(|r| r.range.start < range.end).any(|r| is_doubt(&r.state))
    }

    /// Whether inferred bytes lie in `range`.
    fn inferred_in(&self, range: &Range<u64>) -> bool {
        let first = self.regions.partition_point(|r| r.range.end <= range.start);
        self.regions[first..]
            .iter()
            .take_while(|r| r.range.start < range.end)
            .any(|r| matches!(r.state, ByteState::Inferred(_)))
    }

    /// Rebuilds every inferred byte of the call: [`RebuildOptions::confirm`] passed them.
    /// The caller's test passed the call's range as written: its inferred and doubtful bytes are rebuilt.
    fn prove_written(&mut self) {
        for r in &mut self.regions {
            if matches!(r.state, ByteState::Inferred(_)) || is_doubt(&r.state) {
                r.state = ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed));
            }
        }
        self.regions = coalesce(std::mem::take(&mut self.regions));
    }

    fn add_guess(&mut self, g: Guess) {
        self.guess_max = self.guess_max.max(g.cands[0].len() as u64);
        self.guesses.push(g);
    }

    /// Writes confirmed guess bytes over the doubtful header bytes they cover, in one pass.
    fn confirm(&mut self, picks: &[(u64, Vec<u8>)], state: &ByteState) {
        let mut writes: Vec<Write> =
            picks.iter().map(|(at, bytes)| Write { at: *at, bytes: bytes.clone(), state: state.clone() }).collect();
        writes.sort_by_key(|w| w.at);
        self.apply(&resolve_writes(writes), |r| r.member.is_none() && is_doubt(&r.state));
    }

    /// Writes header fills (in plan order) into the header gaps, in one pass.
    fn fill_batch(&mut self, writes: Vec<Write>) {
        let writes = resolve_writes(writes);
        self.apply(&writes, |r| r.member.is_none() && matches!(r.state, ByteState::Missing(Missing::Header(_))));
    }

    /// Writes disjoint sorted `writes` into the regions `into` accepts, splitting them, in one pass.
    fn apply(&mut self, writes: &[Write], into: impl Fn(&Region) -> bool) {
        if writes.is_empty() {
            return;
        }
        let mut next = Vec::with_capacity(self.regions.len() + 2 * writes.len());
        let mut i = 0;
        for r in std::mem::take(&mut self.regions) {
            if !into(&r) {
                next.push(r);
                continue;
            }
            while i < writes.len() && writes[i].end() <= r.range.start {
                i += 1;
            }
            let mut at = r.range.start;
            for w in writes[i..].iter().take_while(|w| w.at < r.range.end) {
                let (a, b) = (w.at.max(r.range.start), w.end().min(r.range.end));
                if a >= b {
                    continue;
                }
                if a > at {
                    next.push(Region { range: at..a, ..r.clone() });
                }
                self.bytes[(a - self.range.start) as usize..(b - self.range.start) as usize]
                    .copy_from_slice(&w.bytes[(a - w.at) as usize..(b - w.at) as usize]);
                next.push(Region { range: a..b, member: None, output: None, state: w.state.clone() });
                at = b;
            }
            if at < r.range.end {
                next.push(Region { range: at..r.range.end, ..r });
            }
        }
        self.regions = coalesce(next);
    }

    fn write(&mut self, at: u64, bytes: &[u8]) {
        let a = at.max(self.range.start);
        let b = (at + bytes.len() as u64).min(self.range.end);
        if a < b {
            self.bytes[(a - self.range.start) as usize..(b - self.range.start) as usize]
                .copy_from_slice(&bytes[(a - at) as usize..(b - at) as usize]);
        }
    }

    /// Sets the state of volume range `range` (clipped to the call's range), splitting regions. Only the regions it
    /// touches are replaced, so a run of calls in volume order costs little each.
    fn set(&mut self, range: Range<u64>, member: Option<usize>, output: Option<Range<u64>>, state: ByteState) {
        let a = range.start.max(self.range.start);
        let b = range.end.min(self.range.end);
        if a >= b {
            return;
        }
        let output = output.map(|o| {
            let shift = a - range.start;
            let start = o.start + shift;
            start..start + (b - a).min(o.end.saturating_sub(start))
        });
        let i = self.regions.partition_point(|r| r.range.end <= a);
        let j = self.regions.partition_point(|r| r.range.start < b).max(i);
        let mut put = Vec::with_capacity(3);
        if let Some(first) = self.regions.get(i).filter(|r| i < j && r.range.start < a) {
            put.push(Region {
                range: first.range.start..a,
                output: cut_output(first, first.range.start..a),
                ..first.clone()
            });
        }
        put.push(Region { range: a..b, member, output, state });
        if let Some(last) = j.checked_sub(1).and_then(|l| self.regions.get(l)).filter(|r| i < j && r.range.end > b) {
            put.push(Region { range: b..last.range.end, output: cut_output(last, b..last.range.end), ..last.clone() });
        }
        let n = put.len();
        self.regions.splice(i..j, put);
        // join with the neighbours
        let lo = i.saturating_sub(1);
        let hi = (i + n + 1).min(self.regions.len());
        let joined = coalesce(self.regions[lo..hi].to_vec());
        self.regions.splice(lo..hi, joined);
    }

    /// [`Self::set`] for stream bytes whose output follows the stream: stream plaintext offset `plain` at `range.start`.
    fn set_mapped(&mut self, stream: &Stream, range: Range<u64>, plain: u64, state: ByteState) {
        // split at member boundaries within the stream's plaintext
        let mut v = range.start;
        let mut s = plain;
        while v < range.end {
            let (member, mo) = match stream.member_at(s) {
                Some(m) => m,
                None => {
                    self.set(v..range.end, None, None, state);
                    return;
                }
            };
            let m_end = stream.members.iter().find(|m| m.0 == member).map_or(u64::MAX, |m| m.1 + m.2);
            let n = if s < m_end { (m_end - s).min(range.end - v) } else { range.end - v };
            self.set(v..v + n, Some(member), Some(mo..mo + n), state.clone());
            v += n;
            s += n;
        }
    }

    /// Reports every byte of a member other than `member` as [`Missing::OtherMember`], zeroing it.
    fn mask_other_members(&mut self, member: usize) {
        let others: Vec<(Range<u64>, Option<usize>)> = self
            .regions
            .iter()
            .filter(|r| r.member.is_some_and(|x| x != member))
            .filter(|r| r.state != ByteState::Missing(Missing::OtherMember))
            .map(|r| (r.range.clone(), r.member))
            .collect();
        for (range, owner) in others {
            let len = (range.end - range.start) as usize;
            self.write(range.start, &vec![0; len]);
            self.set(range, owner, None, ByteState::Missing(Missing::OtherMember));
        }
    }

    fn replace_placeholder(&mut self, state: ByteState) {
        self.replace_state(&HEADER_PLACEHOLDER, state);
    }

    fn replace_state(&mut self, from: &ByteState, to: ByteState) {
        for r in &mut self.regions {
            if r.state == *from && r.member.is_none() {
                r.state = to.clone();
            }
        }
        self.regions = coalesce(std::mem::take(&mut self.regions));
    }

    /// The header gaps (bytes no data stream covers) within `at..at + bytes.len()`.
    fn header_gaps(&self, range: Range<u64>) -> Vec<Range<u64>> {
        self.regions
            .iter()
            .filter(|r| r.member.is_none() && matches!(r.state, ByteState::Missing(Missing::Header(_))))
            .filter_map(|r| {
                let (a, b) = (r.range.start.max(range.start), r.range.end.min(range.end));
                (a < b).then_some(a..b)
            })
            .collect()
    }

    fn fill_headers(&mut self, at: u64, bytes: &[u8], state: &ByteState) {
        for g in self.header_gaps(at..at + bytes.len() as u64) {
            self.write(g.start, &bytes[(g.start - at) as usize..(g.end - at) as usize]);
            self.set(g, None, None, state.clone());
        }
    }

    fn fill_zero_headers(&mut self, range: Range<u64>, state: &ByteState) {
        for g in self.header_gaps(range) {
            let len = (g.end - g.start) as usize;
            self.write(g.start, &vec![0; len]);
            self.set(g, None, None, state.clone());
        }
    }

    /// The volume byte at `o` when this call rebuilt it exactly.
    fn rebuilt_byte(&self, o: u64) -> Option<u8> {
        if !self.range.contains(&o) {
            return None;
        }
        let i = self.regions.partition_point(|r| r.range.end <= o);
        let r = self.regions.get(i)?;
        matches!(r.state, ByteState::Rebuilt(_)).then(|| self.bytes[(o - self.range.start) as usize])
    }

    /// The volume byte at `o` when this call rebuilt or inferred it.
    fn written_byte(&self, o: u64) -> Option<u8> {
        if !self.range.contains(&o) {
            return None;
        }
        let i = self.regions.partition_point(|r| r.range.end <= o);
        let r = self.regions.get(i)?;
        matches!(r.state, ByteState::Rebuilt(_) | ByteState::Inferred(_))
            .then(|| self.bytes[(o - self.range.start) as usize])
    }

    fn compare_known(&mut self, known: &[KnownBytes<'_>]) {
        for k in known.iter().filter(|k| k.volume == self.volume) {
            let a = k.offset.max(self.range.start);
            let b = k.offset.saturating_add(k.bytes.len() as u64).min(self.range.end);
            let mut run: Option<Range<u64>> = None;
            for o in a..b {
                let differs = self.written_byte(o).is_some_and(|x| x != k.bytes[(o - k.offset) as usize]);
                match (&mut run, differs) {
                    (Some(r), true) if r.end == o => r.end = o + 1,
                    (_, true) => {
                        if let Some(r) = run.take() {
                            self.conflicts.push(r);
                        }
                        run = Some(o..o + 1);
                    }
                    _ => {}
                }
            }
            if let Some(r) = run {
                self.conflicts.push(r);
            }
        }
    }
}

fn cut_output(r: &Region, part: Range<u64>) -> Option<Range<u64>> {
    r.output.as_ref().map(|o| {
        let start = o.start + (part.start - r.range.start);
        start..(start + (part.end - part.start)).min(o.end)
    })
}

fn coalesce(regions: Vec<Region>) -> Vec<Region> {
    let mut out: Vec<Region> = Vec::with_capacity(regions.len());
    for r in regions {
        if let Some(last) = out.last_mut()
            && last.range.end == r.range.start
            && last.member == r.member
            && last.state == r.state
        {
            let joined = match (&last.output, &r.output) {
                (None, None) => Some(None),
                (Some(a), Some(b)) if a.end == b.start => Some(Some(a.start..b.end)),
                _ => None,
            };
            if let Some(output) = joined {
                last.range.end = r.range.end;
                last.output = output;
                continue;
            }
        }
        out.push(r);
    }
    out
}

fn merge(sorted: Vec<Range<u64>>) -> Vec<Range<u64>> {
    let mut out: Vec<Range<u64>> = Vec::with_capacity(sorted.len());
    for r in sorted {
        match out.last_mut() {
            Some(last) if last.end >= r.start => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// The final CBC block's output bytes stop at the plaintext's end: the padding carries no output.
fn clip_output(out: &mut Out, v: Range<u64>, n: u64, stream: &Stream) {
    let regions: Vec<Region> =
        out.regions.iter().filter(|r| r.range.start < v.end && r.range.end > v.start).cloned().collect();
    for r in regions {
        // each region's output stops at its own member's end: only the last member's region reaches the padding
        let member_end = r.member.and_then(|id| stream.members.iter().find(|m| m.0 == id)).map_or(n, |m| m.2);
        if let Some(o) = &r.output
            && o.end > member_end
        {
            let keep = member_end.saturating_sub(o.start);
            let split = r.range.start + keep;
            if keep > 0 {
                out.set(r.range.start..split, r.member, Some(o.start..member_end), r.state.clone());
            }
            out.set(split..r.range.end, r.member, None, r.state.clone());
        }
    }
}

fn known_byte(known: &[KnownBytes<'_>], volume: u32, offset: u64) -> Option<u8> {
    known.iter().find_map(|k| {
        (k.volume == volume && offset >= k.offset && offset < k.offset + k.bytes.len() as u64)
            .then(|| k.bytes[(offset - k.offset) as usize])
    })
}

/// The last block before `before` whose 16 bytes all lie in one known slice.
fn latest_known_block(stream: &Stream, known: &[KnownBytes<'_>], before: u64) -> Option<(u64, [u8; 16])> {
    let mut best: Option<(u64, [u8; 16])> = None;
    for k in known {
        for span in stream.spans.iter().filter(|p| p.volume == k.volume) {
            let a = span.packed.start.max(k.offset);
            let b = span.packed.end.min(k.offset + k.bytes.len() as u64);
            if a >= b {
                continue;
            }
            let s0 = span.stream.start + (a - span.packed.start);
            let s1 = span.stream.start + (b - span.packed.start);
            // last whole block inside s0..s1 and before `before`
            let last_end = (s1 / 16).min(before);
            if last_end == 0 || last_end * 16 < s0 + 16 {
                continue;
            }
            let blk = last_end - 1;
            if blk * 16 < s0 || best.is_some_and(|(c, _)| c >= blk) {
                continue;
            }
            let at = (span.packed.start + (blk * 16 - span.stream.start) - k.offset) as usize;
            best = Some((blk, k.bytes[at..at + 16].try_into().expect("16 bytes")));
        }
    }
    best
}

/// What a key depends on: RAR 5.0 and 7z members of one archive share a salt but not an IV.
fn cipher_id(cipher: &CipherParams) -> Vec<u8> {
    let text = match cipher {
        CipherParams::Rar5 { kdf_count, salt, check, .. } => format!("rar5 {kdf_count} {salt:?} {check:?}"),
        CipherParams::SevenZipAes { num_cycles_power, salt, .. } => format!("7z {num_cycles_power} {salt:?}"),
        other => format!("{other:?}"),
    };
    text.into_bytes()
}

/// The data IV a cipher's parameters store (RAR 5.0, 7zAES).
fn stored_iv(cipher: &CipherParams) -> Option<[u8; 16]> {
    match cipher {
        CipherParams::Rar5 { iv, .. } => *iv,
        CipherParams::SevenZipAes { iv, .. } => Some(*iv),
        _ => None,
    }
}

fn derive(cipher: &CipherParams, password: Option<&str>) -> Result<Keys, KeyProblem> {
    let password = password.ok_or(KeyProblem::NoPassword)?;
    match cipher {
        CipherParams::Rar5 { kdf_count, salt, iv: Some(_), check, .. } => {
            match derive_rar5_key(password, *kdf_count, salt, *check) {
                Some(key) => Ok(Keys::Cbc { key: key.to_vec(), iv: None }),
                None if check.is_some() && derive_rar5_key(password, *kdf_count, salt, None).is_some() => {
                    Err(KeyProblem::WrongPassword)
                }
                None => Err(KeyProblem::Derivation),
            }
        }
        CipherParams::Rar4 { salt } => {
            let (key, iv) = derive_rar4_key_iv(password, salt);
            Ok(Keys::Cbc { key: key.to_vec(), iv: Some(iv) })
        }
        CipherParams::SevenZipAes { num_cycles_power, salt, .. } => derive_7z_key(password, salt, *num_cycles_power)
            .map(|key| Keys::Cbc { key: key.to_vec(), iv: None })
            .ok_or(KeyProblem::Derivation),
        CipherParams::WinZipAes { strength, salt, verifier, .. } => {
            if !(1..=3).contains(strength) {
                return Err(KeyProblem::Derivation);
            }
            let key_len = (usize::from(*strength) + 1) * 8;
            let derived = aes_derive(password.as_bytes(), salt, key_len).ok_or(KeyProblem::Derivation)?;
            if derived[2 * key_len..2 * key_len + 2] != verifier[..] {
                return Err(KeyProblem::WrongPassword);
            }
            Ok(Keys::Counter { key: derived[..key_len].to_vec(), mac_key: derived[key_len..2 * key_len].to_vec() })
        }
        _ => Err(KeyProblem::Derivation),
    }
}

/// The data streams of a map.
fn streams_of(map: &MemberMap) -> Vec<Stream> {
    let mut streams = Vec::new();
    if map.format == MapFormat::SevenZip {
        for folder in &map.folders {
            let mut members: Vec<(usize, u64, u64)> = map
                .members
                .iter()
                .enumerate()
                .filter_map(|(i, m)| {
                    let slot = m.folder.filter(|s| s.index == folder.index)?;
                    Some((i, slot.offset, m.unpacked_size?))
                })
                .collect();
            members.sort_by_key(|m| m.1);
            let kinds: Vec<CoderKind> = folder.coders.iter().map(|c| c.kind).collect();
            let kind = if kinds.iter().all(|k| *k == CoderKind::Copy) && folder.pack_sizes.len() == 1 {
                Kind::Plain
            } else if kinds.iter().all(|k| matches!(k, CoderKind::Copy | CoderKind::Aes))
                && kinds.contains(&CoderKind::Aes)
                && folder.pack_sizes.len() == 1
                && let Some(cipher) = folder.cipher.clone()
            {
                Kind::Cbc { cipher, zero_pad: true }
            } else {
                let layer =
                    members.first().and_then(|m| member_restart(map, m.0).ok()).map_or(Layer::Other, |r| r.layer);
                Kind::Compressed(layer)
            };
            streams.push(Stream {
                spans: folder.packed.clone(),
                kind,
                plain_len: Some(folder.unpacked_size),
                members,
                folder: Some(folder.index),
            });
        }
        return streams;
    }
    for (i, m) in map.members.iter().enumerate() {
        if m.pieces.is_empty() {
            continue;
        }
        let spans = m
            .pieces
            .iter()
            .map(|p| PackedSpan {
                volume: p.volume,
                packed: p.packed.clone(),
                stream: p.stream_offset..p.stream_offset + (p.packed.end - p.packed.start),
            })
            .collect();
        let kind = match (m.mapping, &m.cipher) {
            (OutputMapping::Direct, _) => Kind::Plain,
            (OutputMapping::CbcBlocks, Some(c)) => Kind::Cbc { cipher: c.clone(), zero_pad: false },
            // only 7z members map so, and 7z streams are folders (above)
            (OutputMapping::CbcSkip { .. }, _) => Kind::Unmapped("a CBC stream inside a folder"),
            (OutputMapping::Counter { skip }, Some(c)) => Kind::Counter { skip, cipher: c.clone() },
            (OutputMapping::Sequential { .. }, _) => Kind::Sequential,
            (OutputMapping::None, _) if m.encrypted && matches!(m.cipher, Some(CipherParams::Rar4Legacy { .. })) => {
                Kind::Unmapped("legacy RAR encryption")
            }
            (OutputMapping::None, _) => Kind::Compressed(member_restart(map, i).map_or(Layer::Other, |r| r.layer)),
            _ => Kind::Unmapped("cipher parameters"),
        };
        let size = m.unpacked_size;
        streams.push(Stream {
            spans,
            kind,
            plain_len: size,
            members: vec![(i, 0, size.unwrap_or(u64::MAX))],
            folder: None,
        });
    }
    streams
}

/// The packed bytes of a handover plan's stream before its restart: what the plan never needs (for a 7z LZMA2
/// plan with [`Lzma2Framing::HeaderWalk`], except the chunk headers in them; for a stored ZipCrypto plan, from after
/// the 12-byte encryption header).
pub fn skipped_spans(map: &MemberMap, plan: &OpenAt) -> Vec<PackedSpan> {
    let spans: Vec<PackedSpan> = match plan.start {
        Start::Lzma2 { folder, .. } => map.folders.get(folder as usize).map(|f| f.packed.clone()).unwrap_or_default(),
        _ => map
            .members
            .get(plan.member)
            .map(|m| {
                m.pieces
                    .iter()
                    .map(|p| PackedSpan {
                        volume: p.volume,
                        packed: p.packed.clone(),
                        stream: p.stream_offset..p.stream_offset + (p.packed.end - p.packed.start),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };
    // a stored ZipCrypto plan needs the 12-byte encryption header before its restart
    let from = if matches!(plan.start, Start::ZipCrypto { .. }) { super::ZIPCRYPTO_HEADER } else { 0 };
    spans
        .into_iter()
        .filter(|s| s.stream.start.max(from) < s.stream.end.min(plan.fetch_from))
        .map(|s| {
            let start = s.stream.start.max(from);
            let end = s.stream.end.min(plan.fetch_from);
            let at = s.packed.start + (start - s.stream.start);
            PackedSpan { volume: s.volume, packed: at..at + (end - start), stream: start..end }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// CRC32 as an affine function of a final block's bytes.

/// The CRC32 lookup table entry for `b` (reflected polynomial 0xEDB88320, register starting at 0).
fn crc_table(b: u8) -> u32 {
    let mut r = u32::from(b);
    for _ in 0..8 {
        r = if r & 1 != 0 { (r >> 1) ^ 0xEDB8_8320 } else { r >> 1 };
    }
    r
}

/// A 32x32 matrix over GF(2): column `i` is the image of bit `i`.
type Gf2 = [u32; 32];

fn gf2_apply(m: &Gf2, v: u32) -> u32 {
    let mut out = 0;
    let mut v = v;
    while v != 0 {
        let i = v.trailing_zeros() as usize;
        out ^= m[i];
        v &= v - 1;
    }
    out
}

fn gf2_mul(a: &Gf2, b: &Gf2) -> Gf2 {
    let mut out = [0; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = gf2_apply(a, b[i]);
    }
    out
}

/// The register change of one zero byte, raised to the power `n`.
fn zero_bytes(n: u64) -> Gf2 {
    let mut base = [0u32; 32];
    for (i, slot) in base.iter_mut().enumerate() {
        let r = 1u32 << i;
        *slot = crc_table((r & 0xff) as u8) ^ (r >> 8);
    }
    let mut result = [0u32; 32];
    for (i, slot) in result.iter_mut().enumerate() {
        *slot = 1 << i;
    }
    let mut n = n;
    while n > 0 {
        if n & 1 != 0 {
            result = gf2_mul(&base, &result);
        }
        base = gf2_mul(&base, &base);
        n >>= 1;
    }
    result
}

/// A check's CRC32 as `base ^ sum of contributions` of the final block's bytes in its range.
struct CrcAffine {
    base: u32,
    /// Per block byte index and bit: its effect on the CRC, or all zero when the byte is outside the range.
    effect: [[u32; 8]; 16],
}

impl CrcAffine {
    fn new(check: &Crc32Check, p: &PendingFinal, out: &Out, known: &[KnownBytes<'_>]) -> Option<Self> {
        let range = &check.range;
        if range.start >= range.end {
            return None;
        }
        let len = range.end - range.start;
        let inside: Vec<(usize, u64)> = (0..16)
            .filter_map(|i| {
                p.places[i].and_then(|(v, o)| (v == check.volume && range.contains(&o)).then(|| (i, o - range.start)))
            })
            .collect();
        if inside.is_empty() || usize::try_from(len).is_err() {
            return None;
        }
        // every other byte of the range must be rebuilt or inferred here, or known
        let mut bytes = vec![0u8; len as usize];
        for (k, slot) in bytes.iter_mut().enumerate() {
            let o = range.start + k as u64;
            if inside.iter().any(|&(_, at)| at == k as u64) {
                continue;
            }
            let here = if check.volume == out.volume { out.rebuilt_byte(o) } else { None };
            let written = || if check.volume == out.volume { out.written_byte(o) } else { None };
            *slot = here.or_else(|| known_byte(known, check.volume, o)).or_else(written)?;
        }
        let base = crate::crc32::hash(&bytes);
        let mut effect = [[0u32; 8]; 16];
        // all inside positions are consecutive offsets of one volume; find the effect of each through the zeros after it
        for &(i, at) in &inside {
            let after = len - 1 - at;
            let m = zero_bytes(after);
            for (bit, slot) in effect[i].iter_mut().enumerate() {
                *slot = gf2_apply(&m, crc_table(1 << bit));
            }
        }
        Some(Self { base, effect })
    }

    fn crc(&self, blk: &[u8; 16]) -> u32 {
        let mut c = self.base;
        for (i, &byte) in blk.iter().enumerate() {
            let mut x = byte;
            while x != 0 {
                let bit = x.trailing_zeros() as usize;
                c ^= self.effect[i][bit];
                x &= x - 1;
            }
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_affine_matches_direct_crc() {
        let mut data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let at = 600usize;
        let mut zeroed = data.clone();
        zeroed[at..at + 16].fill(0);
        let base = crate::crc32::hash(&zeroed);
        let mut effect = [[0u32; 8]; 16];
        for (i, row) in effect.iter_mut().enumerate() {
            let m = zero_bytes((data.len() - 1 - (at + i)) as u64);
            for (bit, slot) in row.iter_mut().enumerate() {
                *slot = gf2_apply(&m, crc_table(1 << bit));
            }
        }
        let affine = CrcAffine { base, effect };
        let blk: [u8; 16] = data[at..at + 16].try_into().unwrap();
        assert_eq!(affine.crc(&blk), crate::crc32::hash(&data));
        data[at + 5] ^= 0x41;
        let blk: [u8; 16] = data[at..at + 16].try_into().unwrap();
        assert_eq!(affine.crc(&blk), crate::crc32::hash(&data));
    }

    #[test]
    fn counter_keystream_matches_the_winzip_decryptor() {
        let key = [7u8; 16];
        let aes = AesKey::new(&key).unwrap();
        let plain: Vec<u8> = (0..100u8).collect();
        let mut whole = plain.clone();
        ctr_xor(&aes, 0, &mut whole);
        assert_eq!(crate::crypto::decrypt_winzip_ctr(&key, &whole).unwrap(), plain);
        let mut tail = plain[37..].to_vec();
        ctr_xor(&aes, 37, &mut tail);
        assert_eq!(tail, whole[37..]);
    }

    /// A check range of `len` bytes with one guess of `n` candidates at `at` (4 bytes each), the truth at `truth`.
    fn one_guess(len: usize, at: usize, n: usize, truth: usize) -> (Candidates, Vec<u8>) {
        let mut real: Vec<u8> = (0..len).map(|i| (i * 31 + 5) as u8).collect();
        let cands: Vec<Vec<u8>> = (0..n as u32)
            .map(|i| 0x1000_0000u32.wrapping_add(i.wrapping_mul(0x0101_0101)).to_le_bytes().to_vec())
            .collect();
        real[at..at + 4].copy_from_slice(&cands[truth]);
        let mut base = real.clone();
        base[at..at + 4].copy_from_slice(&cands[0]);
        let c = Candidates {
            range: 100..100 + len as u64,
            base,
            fields: vec![Field { at, form: Form::Sizes, cands }],
            forms: vec![(Form::Sizes, (0..n).collect())],
            used_known: false,
        };
        (c, real)
    }

    #[test]
    fn a_crc_alone_confirms_among_at_most_16_choices() {
        for n in [1usize, 2, 16] {
            let (c, real) = one_guess(300, 40, n, n - 1);
            let (got, used_known) = c.by_crc(crate::crc32::hash(&real)).unwrap();
            assert!(!used_known);
            assert_eq!(got.state, ByteState::Inferred(Inferred::Crc { candidates: n as u32 }));
            assert_eq!(got.picks, vec![(140, real[40..44].to_vec())]);
            // a CRC32 no choice gives confirms nothing
            assert!(c.by_crc(!crate::crc32::hash(&real)).is_none());
        }
        // 17 choices: the truth is among them, but a CRC32 alone does not decide
        let (c, real) = one_guess(300, 40, 17, 3);
        assert!(c.by_crc(crate::crc32::hash(&real)).is_none());
        // the caller's test does, up to 256 choices, and is reported as such
        for n in [17usize, 256] {
            let (c, real) = one_guess(300, 40, n, n - 1);
            let mut calls = 0;
            let mut hook = |cand: &Candidate<'_>| {
                calls += 1;
                cand.bytes == real.as_slice()
            };
            let got = c.by_hook(0, &mut hook).unwrap();
            assert_eq!(got.state, ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed)));
            assert_eq!(got.picks, vec![(140, real[40..44].to_vec())]);
            assert_eq!(calls, n);
        }
        // past 256, only the likeliest choice is offered
        let (c, real) = one_guess(300, 40, 257, 5);
        let mut calls = 0;
        let mut hook = |cand: &Candidate<'_>| {
            calls += 1;
            cand.bytes == real.as_slice()
        };
        assert!(c.by_hook(0, &mut hook).is_none());
        assert_eq!(calls, 1);
        let (c, real) = one_guess(300, 40, 257, 0);
        let mut hook = |cand: &Candidate<'_>| cand.bytes == real.as_slice();
        assert_eq!(
            c.by_hook(0, &mut hook).unwrap().state,
            ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Confirmed))
        );
    }

    #[test]
    fn zero_extend_matches_the_zero_byte_matrix() {
        for n in [0u64, 1, 2, 3, 255, 4096, 1 << 26, (1 << 26) + 12345] {
            for v in [1u32, 0x8000_0001, 0xdead_beef] {
                assert_eq!(zero_extend(v, n), gf2_apply(&zero_bytes(n), v), "{n}");
            }
        }
    }

    #[test]
    fn overlapping_writes_keep_rebuilt_bytes_written_first() {
        let rebuilt = ByteState::Rebuilt(Rebuilt::Header(HeaderSource::Map));
        let doubt =
            ByteState::Missing(Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(SiblingDoubt::LocalFields))));
        let w = |at: u64, len: usize, b: u8, state: &ByteState| Write { at, bytes: vec![b; len], state: state.clone() };
        let got = resolve_writes(vec![w(0, 10, 1, &doubt), w(4, 2, 2, &rebuilt), w(5, 10, 3, &doubt)]);
        let flat: Vec<(u64, u64, u8)> = got.iter().map(|w| (w.at, w.end(), w.bytes[0])).collect();
        assert_eq!(flat, vec![(0, 4, 1), (4, 6, 2), (6, 15, 3)]);
        let got = resolve_writes(vec![w(0, 10, 1, &rebuilt), w(2, 3, 2, &doubt), w(12, 2, 3, &doubt)]);
        let flat: Vec<(u64, u64, u8)> = got.iter().map(|w| (w.at, w.end(), w.bytes[0])).collect();
        assert_eq!(flat, vec![(0, 10, 1), (12, 14, 3)]);
        // two rebuilt writes that agree keep their bytes; that disagree are both refused, and nothing writes over them
        let refused = |w: &Write| matches!(&w.state, ByteState::Missing(Missing::Header(HeaderGap::Refused(_))));
        let got = resolve_writes(vec![w(0, 10, 1, &rebuilt), w(5, 10, 1, &rebuilt)]);
        assert!(got.iter().all(|w| w.state == rebuilt && w.bytes.iter().all(|&b| b == 1)));
        assert_eq!((got[0].at, got.last().unwrap().end()), (0, 15));
        let got = resolve_writes(vec![w(0, 10, 1, &rebuilt), w(5, 10, 2, &rebuilt), w(6, 2, 3, &rebuilt)]);
        assert!(got.iter().all(|w| refused(w) && w.bytes.iter().all(|&b| b == 0)), "{got:?}");
        assert_eq!((got[0].at, got.last().unwrap().end()), (0, 15));
        // likewise two inferred writes; a rebuilt write over an inferred one stands
        let inferred = ByteState::Inferred(Inferred::Header(HeaderSource::Sibling));
        let got = resolve_writes(vec![w(0, 4, 1, &inferred), w(2, 4, 2, &inferred)]);
        assert!(got.iter().all(refused));
        let got = resolve_writes(vec![w(0, 4, 1, &inferred), w(2, 4, 2, &rebuilt)]);
        let flat: Vec<(u64, u64, u8)> = got.iter().map(|w| (w.at, w.end(), w.bytes[0])).collect();
        assert_eq!(flat, vec![(0, 2, 1), (2, 6, 2)]);
    }

    #[test]
    fn known_index_reads_overlapping_pieces() {
        let a = [1u8; 10];
        let b = [2u8; 10];
        let known = [
            KnownBytes { volume: 0, offset: 5, bytes: &b },
            KnownBytes { volume: 0, offset: 0, bytes: &a },
            KnownBytes { volume: 1, offset: 0, bytes: &b },
        ];
        let k = KnownIndex::new(&known, 0);
        assert_eq!(k.range(8..15).unwrap(), [1, 1, 2, 2, 2, 2, 2]);
        assert_eq!(k.range(0..15).unwrap().len(), 15);
        assert!(k.range(0..16).is_none());
    }
}
