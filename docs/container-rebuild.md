# Rebuilding a copy's volumes from held output

A downloader switching from copy A of a file to copy B (the same file in another container) holds the output A
produced. For a stored or AES-stored copy B, every volume byte of B that carries output already held can be
computed locally, so those articles never need downloading, and a par2 verifier can count them as present
blocks. `zipfast::map::ContainerRebuilder` computes them from B's [member map](member-map.md), built from header
bytes alone:

```rust
let map = MemberMap::from_memory(&volume_heads, "b.part01.rar", Some(password))?; // or MapBuilder
let mut rebuilder = ContainerRebuilder::new(&map, Some(password));
let mut held = HeldMembers::new().with(member, &video, Some(good_ranges)); // or your own HeldOutput
let got = rebuilder.rebuild(volume, article_range, &mut held, &mut RebuildOptions::default())?;
for region in &got.regions {
    match &region.state {
        ByteState::Rebuilt(_) => { /* got.bytes for region.range are the volume's: write them, mark them present */ }
        ByteState::Unneeded { .. } => { /* compressed data before a handover restart: never needed */ }
        ByteState::Missing(why) => { /* download these */ }
    }
}
```

## API

- `ContainerRebuilder::new(&map, password)`. It keeps derived keys (one derivation per salt) and CBC checkpoints
  between calls, so rebuilding a set's articles in order encrypts each byte once.
- `rebuild(volume, range, &mut dyn HeldOutput, &mut RebuildOptions) -> Result<RebuiltRange, RebuildError>`. It
  rebuilds bytes `range` of volume `volume` (zero-based, as in the map) and reports every byte.
- `members_on(volume)` lists the members with data in a volume.
- `skipped_spans(&map, &plan)` lists the packed spans an `open_at` plan never needs.

`HeldOutput::read_held(member, offset, buf) -> Vec<Range<u64>>` copies a member's output from `offset` into `buf`
and returns the ranges it holds. Bytes outside them are holes. Offsets are the member's own output offsets, for a
7z member too. Implementations:

- `HeldMembers` (slices in memory, each with optional good ranges);
- any `FnMut(usize, u64, &mut [u8]) -> Vec<Range<u64>>`;
- a downloader's held file plus its coverage.

`RebuildOptions`:

| field | use |
|---|---|
| `member` | rebuild only this member; other members' bytes are `Missing::OtherMember`, also inside a shared 7z folder, whose other members' output still chains the CBC stream internally |
| `known` | `KnownBytes { volume, offset, bytes }`: volume bytes the caller holds (downloaded articles). Never reported as rebuilt. They give the CBC block before a range when the held output has a hole, take part in CRC checks, and are compared with what is rebuilt (`RebuiltRange::conflicts`) |
| `checks` | `Crc32Check { volume, range, crc32 }`: an article's CRC32 (from its yEnc trailer), used to find a RAR final block's random padding. Every usable check applies together; give both articles' CRCs when an article boundary cuts through the block |
| `accept` | the caller's own test of a final block candidate (`FinalBlock { member, block, places, pad }`), for example a par2 slice hash. It applies together with the CRC checks, to the candidates they pass, up to 2^24 times |
| `headers` | `VolumeHeaders`: rebuild RAR 5.0 headers from the bytes held of the volume (see below) |
| `siblings` | `SiblingHeaders`: rebuild RAR 4.x, ZIP and 7z headers from the map and the bytes held of the set's other volumes (see below) |
| `plans` | `open_at` plans of compressed members (see below); with several plans on one stream (members of one 7z folder), the earliest restart decides |
| `max_chain` | the most stream bytes encrypted forward to reach a CBC range's previous block (default: no limit) |
| `max_range` | the largest range accepted (default 1 GiB) |

`RebuiltRange { volume, range, bytes, regions, conflicts }`:

- **`regions`:** the range back to back. Each `Region { range, member, output, state }` gives the member output
  offsets it carries, where the mapping is exact.
- **`bytes`:** exact where a region is `Rebuilt`, a guess where it is `Missing::Header(HeaderGap::Doubtful(_))`,
  and zero elsewhere.
- **Helpers:** `rebuilt_len()`, `unneeded_len()`, `len_where(pred)`, `complete()` and `missing()`.

## What is rebuilt, per layer

| layer | rebuilt (`Rebuilt::`) | from |
|---|---|---|
| plain stored: RAR 5.0, RAR 4.x, ZIP, a 7z Copy folder | `Plain`: data = output | the held output (`OutputMapping::Direct`) |
| RAR 5.0 / RAR 4.x AES stored, 7zAES over Copy | `Cbc`: AES-CBC ciphertext of whole blocks | the held output and the key, derived from the password and `CipherParams`. The previous ciphertext block comes from the member's IV (RAR 5.0: the file header's; RAR 4.x: derived; 7z: the folder's), from the held output by encrypting forward from the nearest checkpoint, or from `known` bytes |
| the last CBC block | `CbcFinal { pad, searched }` | 7z pads with zeros: always rebuilt. RAR pads with random bytes: found with `crypto::rebuild_final_block` when a `Crc32Check` or `accept` decides (up to 3 padding bytes) |
| WinZip AES stored | `CounterPrefix`: salt and verifier | the map's `CipherParams::WinZipAes` |
| | `Counter`: the output XOR the keystream (counter = block + 1, little-endian) | the key from the password |
| | `CounterAuth`: the 10-byte HMAC-SHA1 code | only when the whole output is held |
| RAR 5.0 headers | `Header(Tail \| Head \| Cached)` | `VolumeHeaders`, below |
| RAR 4.x headers | `Header(Sibling)` | the map and another volume's headers (`SiblingHeaders`) |
| ZIP local headers, data descriptors, a split set's spanning signature | `Header(Directory \| Fixed)` | the map and the central directory held (`SiblingHeaders`) |
| the 7z signature header; the next header and an encoded header's packed stream | `Header(Map \| Verified)` | the map's `SevenZipLayout`; bytes from another copy that pass its CRCs (`SiblingHeaders`) |

A 7z AES-over-Copy folder is one CBC stream over all its members, so its later members are rebuilt too, even
though the map gives them no pieces. Each RAR member is its own stream; a volume boundary never resets CBC.

## Not rebuilt (`Missing::`)

| reason | meaning |
|---|---|
| `Header(gap)` | Archive structure. `Encrypted` (RAR `-hp`: every header has a random IV), `NoSource` (no `headers` or `siblings`, or not the bytes this header needs), `NeedsData` (a RAR 4.x CRC over data not all rebuilt), `Refused(text)`, `NotCovered`, or `Doubtful(doubt)` (rebuilt but not certain; the guess is in `bytes`). `NotRar5` is deprecated: no rebuild reports it now that every mapped format's headers are rebuilt |
| `NotHeld` | The output these bytes carry (`region.output`) is not held. For CBC that is the whole block |
| `Chain` | AES-CBC: the ciphertext block before is unknown, because the held output has a hole since the last checkpoint (or `max_chain` was hit). Pass the 16 volume bytes before the range as `known` (for example the end of the previous article) to restart the chain |
| `FinalPadding { pad, searched }` | A RAR final block with `pad` random padding bytes. Either no check could decide (`searched: false`; a `Crc32Check` needs every other byte of its range rebuilt in the call or `known`), or no padding passed. More than 3 padding bytes are never searched (2^32 tries and more) |
| `FinalPaddingAmbiguous { pad, candidates }` | Several paddings pass every check (a check that sees only a byte or two of the block). Bytes all passing candidates agree on are rebuilt; the others are this. Give the other article's CRC too |
| `Padding` | CBC blocks wholly past the output (extra padding) |
| `Key(problem)` | `NoPassword`, `WrongPassword` (a RAR 5.0 or WinZip check value refused it) or `Derivation`. Without a check value (7z, RAR 4.x, RAR 5.0 without one), a wrong password rebuilds wrong bytes: compare with `known` bytes (`conflicts`), and prove the result with the article CRC or par2 |
| `AuthCode` | The WinZip AES code covers the whole output, which is not all held |
| `Compressed(layer)` | Compressed data cannot be computed from output |
| `Sequential` | ZipCrypto: every byte depends on the random encryption header and all earlier output |
| `Unmapped(what)` | No output mapping: legacy RAR 4.x encryption, an unknown size, odd cipher parameters |
| `OtherMember` | With `RebuildOptions::member` set |

## Headers (RAR 5.0)

`VolumeHeaders { volume_len, head, tail, more_volumes, quick_open, sibling }`:

- **`head`:** the volume's surviving start, through its last file header (its first article, usually). Member data
  in it may be zeros. It rebuilds the volume's tail with `rar5::rebuild_volume_tail_with`: the quick open service
  header, the end of archive header and the zero padding up to `volume_len`.
- **`tail`:** the volume's bytes after its last data (its last article's header part). It rebuilds the volume's
  start (signature, main header, first file header) with `rar5::rebuild_volume_head`, and every file header the
  quick open data caches, wherever it lies in the volume (`Cached`).
- **`more_volumes`, `quick_open` (`rar5::quick_open_mode` of an intact volume), `sibling`:** these make the results
  certain. See [volume tails](rar5-volume-tail.md) and `rebuild_volume_head`.

Header bytes are written only where no member data lies. A rebuild that is not certain marks its bytes
`Doubtful(HeaderDoubt::Tail | Head)`.

## Headers from sibling volumes (RAR 4.x, ZIP, 7z)

A dead volume is one whose articles cannot be downloaded in any copy. Its data is rebuilt from held output; its
headers follow from the map, which says where each header lies in the volume, and from header bytes the caller holds
of the set's other volumes:

```rust
let siblings = SiblingHeaders::new()
    .volume_len(len)                            // the dead volume's length (par2, yEnc size=)
    .held(vec![KnownBytes { volume: 3, offset: 0, bytes: &vol3_first_article } /* , ... */]);
// the dead volume's yEnc article CRC32s confirm the guesses
let mut options = RebuildOptions::new().siblings(siblings).checks(article_crcs);
let got = rebuilder.rebuild(dead, 0..len, &mut held, &mut options)?;
```

`RebuildOptions` and `SiblingHeaders` are `#[non_exhaustive]`: build them with `new()` (or `default()`) and the
builder methods, or set their public fields.

`SiblingHeaders { volume_len, held, more_volumes, next_header, encoded_packed, donor_confirmed }`:

| field | use |
|---|---|
| `volume_len` | the dead volume's exact length: places a RAR 4.x end block, and a ZIP data descriptor at the end of a spanned volume whose next volume's held first bytes are a local header or the directory (never in a byte split) |
| `held` | `KnownBytes` of the set's volumes (header articles; member data is never read from them): RAR 4.x other volumes' starts and the bytes after their last data; ZIP the central directory with its end records, from any volume including the one rebuilt, and other members' local headers; 7z next header bytes held in other volumes |
| `more_volumes` | RAR 4.x: whether volumes follow, when the volume's last member ends in it and the map is not complete |
| `next_header`, `encoded_packed` | 7z: the next header and an encoded header's packed stream from another copy of the archive (see `sevenzip::header::borrow_next_header`) |
| `donor_confirmed` | 7z: the caller proved `next_header` and `encoded_packed` are this set's bytes (par2 block hashes, for instance); without it they are doubted (`Donor`) even when they pass every check |

Header bytes are written only where no member data lies, and only for the bytes of the call's range. Doubtful
header bytes are `Missing::Header(HeaderGap::Doubtful(HeaderDoubt::Sibling(doubt)))`, with the guess in `bytes`.
Whatever a plan refuses is `Refused(text)`, and bytes no plan covers are `NotCovered`. With `siblings` None, header
bytes are `NoSource`.

### Confirming guesses

A guess is never inferred into a certainty from what other headers show. It becomes rebuilt only when confirmed,
and the state says how: `Header(Confirmed { by })`.

- **Article CRC32s** (`RebuildOptions::checks`, the `Crc32Check`s of yEnc articles), `by: Crc { candidates }`.
  When every byte of a check's range is rebuilt, `known` or guessed, the guesses in it are tried with their
  candidates. Candidates follow the writer, not the header: each ZIP field kind (the version needed, a described
  entry's local CRC32, the local sizes, the ZIP64 field's place in the extra field) has a few choices, and one
  choice applies to every header in the check, since one writer filled them all alike. So the choices stay at most
  2 x 2 x 3 x 3 however many headers an article holds. Known bytes over a guess rule out the choices that differ
  from them. A CRC32 confirms only when there are at most 16 choices and exactly one gives it: a wrong choice then
  matches with odds of at most 16 in 2^32 (about 4e-9) even when the truth is not among them. With more choices the
  check confirms nothing (the caller's test may). CRC32 is affine, so a choice costs a few XORs, not a hash of the
  article. A check range reaching past the call's range is rebuilt whole in a pass of its own (up to 64 MiB,
  whatever `max_range` is). A confirmation from rebuilt bytes alone is kept for later calls with the same check.
- **The caller's own test** (`RebuildOptions::confirm`, a par2 slice hash when the call covers exactly a slice),
  `by: Hook`. It is offered the call's range with each choice when they are 256 or fewer, else the likeliest alone,
  and the guesses are confirmed when exactly one passes.

What a CRC32 cannot confirm:

- A ZIP local extra field no layout of the record's fields fits (Info-ZIP's default extended timestamp and Unix ID
  fields are 28 bytes in the local header, 24 in the record): its bytes are unknown, written as zeros, and nothing
  in a check holding them is confirmed by its CRC32.
- A 7z donor's next header: it passed the signature header's NextHeaderCRC, and CRC32 is affine, so any other bytes
  that pass it give the same CRC32 over an article holding all of them. It stays `Donor` unless `donor_confirmed`
  or the caller's test; the rest of the article is weighed as if it were right, which it changes nothing about. The
  encoded header's packed stream has no CRC32 of its own, so an article's confirms it.

A CRC32 guards against chance only, not against whoever wrote the archive: they can choose names, times or other
header bytes that differ from what the directory or a donor says yet give the same CRC32. RustyGet should check the
slices holding `Confirmed { by: Crc { .. } }` bytes against their par2 slice MD5 before counting them.

### Headers (RAR 4.x)

Every volume of a RAR 4.x set has the same shape: the 7-byte signature, the 13-byte main header, one file header
per part it holds, the parts' data, and a 20-byte end block right after the last data. Written from the RAR 4.x
technote's block layout and checked against rar 6.24 and WinRAR sets:

| bytes | rebuilt from | when certain |
|---|---|---|
| signature and main header | the start (`held` at offset 0) of a vouched volume: one whose held file header passed the map check below, and whose main header ends where the map places its first file header | the same kind of volume (first or not) gives it byte for byte. From the other kind the first volume flag (0x0100) is set or cleared and the CRC resealed; setting it is certain only when a sibling's end block records its volume number (RAR 3.0 and later, which set the flag), and the old comment flag makes it a guess (`FirstVolumeFlag`). The first file header must start right after it (`Layout` otherwise: a comment or an SFX module). With the authenticity flag (0x0020) the volumes' main headers may differ: `Authenticity` |
| a part's file header | another part's header of the same member, in another volume | always, but for its CRC: the header is the other part's with this part's split flags (0x01, 0x02), packed size (and high half with 0x0100) and CRC32. A continuing part records the CRC32 of its own packed bytes: the map's part check when it has one, else computed from the part's data when the call rebuilds all of it (`NeedsData` for the 4 CRC bytes and the 2 header CRC bytes otherwise). The last part records the whole file's CRC32, from the map (`NoSource` without it) |
| end block | a vouched sibling's end block (flags and reserved bytes), the map (volume number, more volumes) | its data CRC32 covers every byte of the volume before it: computed when all of them are rebuilt (or `known`), `NeedsData` for those 6 bytes otherwise. Its place is where the walk read it (`MemberMap::end_blocks`), else right after the last data, which is a guess (`Layout`): the walk does not list service blocks (a comment, a recovery record, 0x75 to 0x7a) that may lie between. `volume_len` equal to its end makes it certain (`VolumeLength` when it differs), and so does an article CRC32 (`Confirmed`). Where the walk read it, the block built must have the flags and length the walk read (`Refused` otherwise). Without a sibling's end block, the layout rar 3.0 and later write is assumed (`Layout`); a last member ending in the volume with neither `more_volumes` nor a complete map is `MoreVolumes` |

A part CRC or the end block's data CRC rebuilds the bytes it covers in a pass of its own (4 MiB at a time, whatever
`max_range` is), so a call that covers the end block of a large volume rebuilds the whole volume once. A CRC computed
from rebuilt bytes alone is kept between calls; one that used `known` bytes or confirmed guesses only for the call;
one that cannot be computed is not tried again within the call. The plan is made once per call
and kept for the next call with the same `siblings` (up to 16 MiB of them), so a set rebuilt article by article plans
(and decodes a 7z header) once.

Checks on the held bytes: every block must pass its header CRC; a sibling's file header must have the member's name,
unpacked size, DOS time, unpack version, method, attributes and salt as the map read them; main headers and end
blocks are taken only from volumes vouched for that way; every held sibling must give the same main header (but for
the first volume flag) and the same file header, and every vouched sibling the same end block (but for its CRCs,
volume number and "more volumes" flag, reserved bytes included), or the header is refused. A header whose CRC was forged to match, in a field the map does not record (the host OS, the
extended time), passes when it is the only sibling held: hold two siblings to rule it out.

Not rebuilt:

- the header of a member lying whole in the volume (no other volume has its header): `NotCovered`, and so the end
  block's data CRC is `NeedsData`;
- service blocks (a comment in the first volume, a recovery record) and what follows them; a set with a recovery
  record or authenticity block (main header flags 0x0040, 0x0020) gets no end block (`Refused`);
- encrypted headers (`-hp`): `Encrypted`;
- the end block of an AES set's last volume when the final block's padding is random and not found (the data CRC
  covers it).

### Headers (ZIP)

Written from PKWARE's APPNOTE (4.3.7 local header, 4.3.9 data descriptor, 4.3.12 central directory, 4.3.14-16
ZIP64 end records, 8.5 split archives). How the archive lies over its volumes is the map's `zip_layout`: one file, a
spanned set (each disk's own offsets) or a byte split (the joined archive's offsets, with the volume lengths).

The central directory is found in `held`: an end record (its ZIP64 end record where the locator says), and the
directory right before it, whole, in one held piece. It is used only if the end record's directory disk and offset
are where the directory actually lies, it is whole on the end record's disk, and it lists every member when the map
is complete; an end record inside a member's data (a nested zip) does not place its directory where it lies. Two
such directories in the held bytes are refused, and so are more than 16 end records that pass the cheap checks.
Each map member is matched to its record by ordinal and name, and the record must agree with everything the map
read: sizes, CRC32, method, encryption flag and external attributes (`Refused` otherwise). Every record must place
its local header where the map has it (in a byte split the map keeps each header's archive offset,
`ZipLayout::ByteSplit::local_starts`); a single record that does not makes the whole directory unused.

| bytes | rebuilt as | certain |
|---|---|---|
| local header | signature, then the record's version needed, flags, method, time, date, CRC32 and sizes, name length, the extra length the map's header extent leaves, the name, the extra field | certain by construction: the signature, the method (the map checks it), and the CRC32 of an entry without a data descriptor, with its sizes too when the local extra field has no room for a ZIP64 field (under 20 bytes; APPNOTE 4.4.7-4.4.9 make the local header carry them). Every other field is a guess until a check confirms it: the version needed, flags, time and date (`LocalFields`; a writer may write them otherwise in the local header); the name and its length (`LocalFields`: the map proves only the sum of the name and extra lengths); the sizes when a ZIP64 field fits the local extra field, the record's or saturated (`Zip64`: Python's zipfile writes version 4.5, saturated sizes and a ZIP64 extra field in the local header whatever the record says; extra lengths that agree may do so by chance), and the version needed, the record's or 4.5, when ZIP64 is involved; with a data descriptor (flag 0x0008) the CRC32 and sizes, zeros or the values (`Descriptor`); the extra field, the record's fields with a ZIP64 field appended or first where the local field is 20 bytes longer (`LocalExtra`), else unknown |
| data descriptor | its signature (optional), CRC32 and sizes from the record | when the next structure leaves exactly 12, 16, 20 or 24 bytes, which pin the signature and the size width; a guess otherwise (`DescriptorLayout`). The next structures are the local headers and the directory where the map and the directory place them; in a byte split they are in the joined archive's offsets, so a descriptor cut by a volume boundary is placed too. A volume's end counts only in a spanned set, with `volume_len`, when the map places a local header or the directory at the next disk's start |
| spanning signature | `PK\x07\x08` at the start of a spanned set's first disk (APPNOTE 8.5.4) | when the set has more than one disk and the first local header starts at offset 4; never in a byte split or a single file |

A local header cut by a byte split's volume boundary is rebuilt in both volumes: its start is the map's archive
offset, its end the map's.

Not rebuilt: the central directory and end records when they lie in the dead volume (`NotCovered`; hold them, as
`known` bytes, from a read before the volume died), and in a spanned set a local header that starts at offset 0 of a
later disk (it may have begun on the disk before).

### Headers (7z)

A split 7z is a plain byte split, so its only header structures are the 32-byte signature header at the start of
`.7z.001` and the next header (with an encoded header's packed stream before it) at the end of the archive.

- **Signature header:** from the map's `SevenZipLayout::start` (read and CRC-checked when the map was built), byte
  for byte (`Header(Map)`).
- **Next header:** assembled from `held` pieces (the set's own bytes), or from `next_header`, placed through the map's
  volume lengths. It must pass the signature header's NextHeaderSize and NextHeaderCRC (`Refused` otherwise).
- **Encoded header's packed stream:** from `held` or `encoded_packed`, at most `ProgressiveLimits::header_bytes`.
  7-Zip states no CRC for it, so it is decoded (`sevenzip::header::verify_next_header`, with the rebuilder's password
  for `-mhe`) and the decoded header must pass its CRC. An encrypted header without the password is a guess
  (`Unverified`).

Bytes from `held` are the set's own: once checked, they are rebuilt (`Header(Verified)`). A donor's
(`next_header`, `encoded_packed`) pass the same checks, but these prove the header they give, not each byte: a
CRC32 can be forged, a decoder does not read every byte (an LZMA decoder ignores the stream's first byte and stops at
the output's end), and another encoder's stream decodes to the same header. They are `Doubtful(Sibling(Donor))`
unless `donor_confirmed` or the caller's test confirms them. An article CRC32 may confirm the packed stream, never
the next header (see Confirming guesses).

A map's `header_encrypted` (`-mhe`) does not block 7z headers: the signature and encoded headers are plain.

## Compressed members

Compressed data is not rebuildable. With a handover plan from [`open_at`](open-at.md) in `RebuildOptions::plans`,
packed bytes before the plan's restart (`OpenAt::fetch_from`) are `Unneeded`, and only the rest is
`Missing::Compressed`. `skipped_spans(&map, &plan)` gives the same spans without a rebuild. For a 7z LZMA2 plan
with `Lzma2Framing::HeaderWalk`, `Unneeded { chunk_headers: true }`: the few header bytes of each LZMA2 chunk in
them are still read for the walk.

## Final block checks

A RAR final block's padding is random. `Crc32Check` treats the article CRC32 as an affine function of the block's
bytes. The CRC of the rest of the range is computed once, and each candidate costs one AES block and at most 128
XORs, not a CRC over 750 KB. The check needs every other byte of its range, rebuilt in the same call or `known`:

- With the volume's headers rebuilt (`VolumeHeaders`), the last article of a plain-header set is checked from the
  call alone.
- With encrypted headers, the header bytes must be `known`, which means downloaded. The article is then downloaded
  anyway.

`known` bytes inside the final block also act as a filter.

Every padding is tried against all usable checks, the `known` filter and `accept` together. A byte of the block is
rebuilt only when every passing candidate agrees on it: a check that covers one byte of the block (the article
boundary falls just inside it) passes about 256 paddings out of 65,536 for 2 padding bytes, which agree on that
byte only.

## Checked against

`tests/container_rebuild.rs` covers:

- RAR 5.0 plain and AES stored sets written by the test, with volume parts that are not multiples of 16;
- ranges cutting through blocks, holes, chains restarted from known bytes, and checkpoints carried between calls;
- wrong and missing passwords, and the member filter;
- a compressed member with a handover plan;
- WinZip AES-128 and AES-256 stored entries;
- 7-Zip's 7zAES-over-Copy (`-mhe`) and Copy split fixtures;
- WinRAR's RAR 4.x AES stored set over four volumes.

Rebuilt bytes are compared with the volumes byte for byte.

`tests/container_rebuild_headers.rs` rebuilds every volume of these sets as a dead volume, from the held output and
the other volumes' bytes around their data, and checks every rebuilt byte against the real volume:

| set | rebuilt | not rebuilt |
|---|---|---|
| RAR 4.x rar 6.24 stored, 4 volumes (`rar4-tail/stored`) | volumes 1-3 whole; volume 4 but 65 bytes | `info.nfo`'s header (whole in volume 4, 59 bytes), so the end block's data CRC (6) |
| RAR 4.x rar 6.24 old-style names (`.rar`, `.r00`...) and WinRAR AES (`rar4-archiver`) | every byte of every volume | none |
| RAR 4.x rar 6.24 AES, 4 volumes (`rar4-tail/aes`) | volumes 1-3 whole | volume 4: `info.nfo`'s header and its final block (12 random padding bytes), so the end block's data CRC |
| RAR 4.x WinRAR, compressed `file2.txt` (`rar4-volumes`) | every header but those below | the compressed data, the end blocks' data CRCs, the headers of the members whole in one volume |
| Info-ZIP stored split (`zip-split/stored`) | `.z01` and `.z02` whole, and the `.zip` but its directory, with article CRC32s | the directory and end record; without the checks the local header guesses stay doubtful (right, here) |
| Info-ZIP ZipCrypto split | the descriptor before the directory | the local header's guesses: the article holds ZipCrypto data not rebuilt, so no check confirms them |
| 7-Zip byte-split ZIP (`zip-bytesplit`) | the data, `noise.bin`'s local header and `tiny.txt`'s, cut by a volume boundary, with CRC32s over them | none of the headers |
| Info-ZIP single zips (`zip-rename`) | every local header, with CRC32s over them | the deflated data |
| hand-built ZIPs | a Python-style ZIP64 member (its saturated sizes picked by the check), a nested zip in a held piece, a byte-split descriptor cut by a boundary, a spanned descriptor at a disk's end | without checks, the guesses |
| 7z split Copy (`7z/multi_volume`) | both volumes whole, the next header from the set's held bytes or a confirmed donor | an unconfirmed donor's next header: doubtful |
| 7z split, encoded header (`7z-header-rebuild/enc`) and `-mhe` (`hdrenc`) | every byte with a donor confirmed by the caller; the packed stream with article CRC32s | an unconfirmed donor's next header, even with article CRC32s, and packed stream: doubtful |
| hand-built ZIPs with Info-ZIP's extended timestamp and Unix ID fields | the data and certain fields | the local headers' guesses: no check's CRC32 confirms them |
| a hand-built ZIP of 50,000 empty members and a few ZIP64 ones | every local header, over 384 KiB calls with 16 KiB article CRC32s, in about a second (unoptimised) | none |

It also runs every refusal and doubt: siblings of the other volume kind, a wrong or missing volume length, a map
that stops at the volume, `more_volumes`, no siblings, `-hp`, unvouched and authenticity-flagged main headers, end
blocks whose reserved bytes differ, every single-byte change of every RAR 4.x sibling's header bytes (two values
each) and of the ZIP directory (three values each), resealed forged headers (refused when the map or a second
sibling contradicts them), two directories that both place themselves, cut and noise siblings, a changed byte in a
7z donor's next header (refused) and in its encoded packed stream (refused, or doubted where the decode cannot see
it), a donor packed stream with trailing junk (refused), a directory with one record placing its header elsewhere
(unused), wrong article CRC32s (nothing confirmed), an article with a byte neither rebuilt nor known (nothing
confirmed), an article reaching past the call's range, the caller's test accepting or rejecting every candidate, a
CRC computed with `known` bytes (not kept for a later call without them), 7z donor next headers forged with their
CRC32 kept (never confirmed by article CRC32s), choice counts at the 16 and 256 limits, choices shared by eight
headers in one article (2, not 2^8), known bytes ruling choices out, and an end block whose flags differ from those
the walk read (refused). A volume rebuilt in 500-byte calls gives
the same bytes and states as one call, with the CRC passes run once. No changed input ever gives a wrong rebuilt
byte.

`tests/container_rebuild_z.rs` (with `ZIPFAST_Z_FIXTURES`) rebuilds every volume of RustyGet's stored z-fixture
sets from the payloads. Header sources are only the bytes before and after each volume's data, with the data
zeroed:

| set | volumes | bytes rebuilt | not rebuilt |
|---|---|---|---|
| F01 RAR 5.0 store + AES | 7 | 35,994,150 / 35,994,150 (100%) | none: data, final block from the article CRC, head, tail and cached headers |
| F02 the same with `-hp` | 7 | 35,992,128 / 35,995,694 | 3,566 encrypted header bytes (512 per volume, 494 in the last) |
| F09 7z Copy + 7zAES, `-mhe` | 7 | 35,992,128 / 35,992,338 | the 32-byte signature header and the 178-byte encrypted header |
| F11 RAR 5.0 store + AES, 2 files | 12 | 61,995,834 / 61,995,834 (100%) | none, across the member boundary |

It also checks:

- ranges cutting through AES blocks (`3*750000+5..4*750000+5`, `12345..54321`, `7..23`, and one ending 3 bytes
  before the volume's end), each from a fresh rebuilder;
- a 100-byte hole in the held output: its blocks are `NotHeld`; the next article is all `Chain` until the 64
  volume bytes before it are known, and is then rebuilt whole.

On the compressed sets, a seeded handover at 60% of the output leaves unneeded:

- F03 (RAR 5.0 `-m3`): 11.1 MB of 36.1 MB;
- F07 (7z LZMA2): 17.4 MB of 36.0 MB, except its chunk headers.

A whole stored set rebuilds in 0.2 to 3.2 s (release, M4, one thread), key derivation and the full final block search included.
