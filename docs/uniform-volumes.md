# Volume layouts without reading every volume

A downloader that borrows bytes from another copy of a release needs that copy's payload map: where the member's
data sits in each volume. Reading the headers of every volume costs one article per volume (RustyGet soak r0001:
27 first articles of a 29-volume alternate, 0.21x of the movie, to lend 1.9 MB). These calls give the same map from
fewer reads. They are in `zipfast::map` (`src/map/derive.rs`).

## Head-only maps

`MemberMap::from_volume_head(head, volume_len, options) -> Result<Option<VolumeMap>, MapError>` maps a RAR volume
from its first bytes (one article), like `MemberMap::from_volume`. It returns `Some` only when those bytes hold every
part header of the volume (`VolumeMap::lists_every_part(held)`):

- the end header was read, or
- the last part listed continues into the next volume (`split_after`) and its data runs past the bytes held.

A part split across volumes is always the last of its volume, so after it come only service headers (quick open,
recovery record) and the end header. A payload map needs none of them. When the method returns `None`, read the whole
volume. Examples are the last volume of a set, or headers further in than the article.

## Uniform RAR sets

rar's `-v<size>` makes every volume except the last exactly `<size>` bytes. `derive_uniform_rar(&UniformRarSet {..})`
derives the map of every middle volume from:

- the first volume's map and length,
- the last volume's map,
- the volume count,
- optionally, middle volumes already read.

Head-only maps are enough for the first and last volumes.

The rule:

- One member runs from the end of the first volume, through every middle volume, into the start of the last.
- A middle volume's headers are the last volume's, because both hold a continuing part of the same member. RAR 5.0
  adjusts for the length of the volume number in the main header: the first volume records none, volumes 1 to 127
  take one byte and 128 onward take two. RAR 4.x records no number there.
- A middle part's data ends where the first volume's part does, or where a middle volume that was read has it end.
  Every middle volume has the first volume's length. It is followed by the same records: quick open, recovery record,
  end header and rar's padding.
- A layout taken from the first volume's own headers is tried as well, for sets whose first volume has nothing the
  others lack.

The rule is checked, never assumed:

- **Stored member.** Its parts must add up to its size, rounded up to whole AES blocks when encrypted. The check
  fails for a comment that only the first volume holds (the layout from the last volume is used instead), a quick open
  record that caches more headers in volume 1, a shorter volume, or another member in the middle.
- **Compressed member.** There is no size to add up to, so the call needs at least one middle volume that was read
  and agrees with the rule (`DeriveRefusal::Unprovable` otherwise).
- **Every middle volume read** must agree (`ReadDisagrees`).
- **Refused outright:**
  - encrypted headers (`-hp`), whose padded lengths do not follow from field lengths
  - several members across the set
  - a last volume whose number is not `count - 1`
  - fewer than three volumes

A derived `VolumeMap` is what a head-only read of that volume would give:

- one part, `split_before` and `split_after`;
- the derived `header` and `packed` ranges, with the first part's name, sizes, method and cipher;
- `VolumeEnd::Truncated` at the end of the data;
- the part's own checks unknown, and no locator or end header.

Nothing is verified against data. Check fetched bytes (part checksums, par2, the yEnc length of each article) before
relying on them.

Tests:

- `tests/uniform_volumes.rs` runs on the heads of ten rar 7.30 sets in `tests/fixtures/uniform-volumes` and checks
  every derived volume against that volume's own head. The sets cover stored, comment, recovery record, no quick open
  record, `-p`, a short last part, 175 volumes, compressed, several members and an nfo first.
- When the local corpora (`~/git.xbmc4lyfe/zipfast-test-fixtures`) are present, the test runs on every set there too.
  Every set either derives exactly or is refused; none is derived wrong.

## Byte splits

`derive_uniform_split(kind, first_len, last_len, count)` gives each volume's range in the joined stream for a split
whose volumes are all as long as the first, except the last. Examples are 7-Zip's `-v`, `split -b` and zip's `-s`.
Where the format allows, the lengths are checked:

- `SplitKind::SevenZip { first_head }`: the 32-byte start header gives the archive's length (the header plus the
  next header's offset and size). The volumes must add up to it exactly (`seven_zip_archive_len`).
- `SplitKind::Zip { last_tail }`: the end of central directory record in the last volume (`.zip`) gives the volume
  count, and its directory must lie in that volume.
- `SplitKind::Bare`: there is no record, so `confirmed` is false. Check the lengths another way. On Usenet, every yEnc
  part of a volume carries the volume's length.

## A last RAR 5.0 volume's length

`rar5_last_volume_len(data_offset, last_packed, sibling_tail) -> LastVolumeLen { framed, bare }` gives the lengths a
set's last volume can have when its headers are a middle sibling's:

- `framed`: the part, followed by what follows the sibling's part.
- `bare`: the part, followed only by the 8-byte end header (`RAR5_END_HEADER_LEN`).

`LastVolumeLen::fit(actual)` says which one the actual length (from par2) fits:

- **Bare**: `bare`, or up to 2 bytes shorter.
- **Framed**: `framed`, up to 8 bytes longer or up to 10 bytes shorter. rar 7 pads each middle volume with 7 or 8 zero
  bytes behind its end header and the last volume lacks them. The quick open record's copy of the shorter part's size
  can also take a byte or two fewer. RustyGet soak r0002 had framed 685343 and par2 685335.
- **None**: neither fits. The volume holds more than the part, because another member's header is far longer than
  these margins, or the volume lacks a record the sibling has. Its layout is not proven.

A recovery record's size follows its volume's length, so a short last volume with one fits neither.
