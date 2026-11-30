# 7z start and end headers

`zipfast::sevenzip::header` reads a 7z archive's signature (start) header and checks the next (end) header it points
at, without building a member map (and, except in `verify_next_header`, without decoding anything). It is what a
downloader needs to borrow a lost end header from another copy of the same archive. The member-map walker ([member
maps](member-map.md#7z)) reads its signature header through the same code.

## The signature header

The first 32 bytes of a 7z archive (7zFormat.txt, "SignatureHeader"), little-endian:

| bytes | field |
|---|---|
| 0..6 | signature `7z\xBC\xAF\x27\x1C` (`SIGNATURE`) |
| 6, 7 | format version, major and minor |
| 8..12 | `StartHeaderCRC`: CRC-32 of bytes 12..32 |
| 12..20 | `NextHeaderOffset`, from the end of these 32 bytes |
| 20..28 | `NextHeaderSize` |
| 28..32 | `NextHeaderCRC`: CRC-32 of the next header |

`StartHeader::parse(head)` takes at least 32 bytes (more are ignored) and checks, in order, the signature
(`NotSevenZip`; a shorter prefix of it is `Truncated`), the major version (only 0: `UnsupportedVersion`) and
`StartHeaderCRC` (`StartHeaderCrc`). The minor version is not covered by the CRC and is not checked.

## Locating the next header

- `StartHeader::next_header()` gives `32 + NextHeaderOffset .. + NextHeaderSize` as an archive byte range, or
  `NextHeaderOverflow` when either end does not fit in a u64. Nothing else is checked: `NextHeaderSize` can be
  2^64 - 33.
- `StartHeader::next_header_within(archive_len, max_size)` also refuses a size over the caller's cap
  (`NextHeaderTooLarge`) and an end past the archive (`NextHeaderPastEnd`). Use it before reading or allocating.
- `volume_spans(range, &volume_lens)` cuts an archive range into the volumes of a plain byte split
  (`.7z.001`, `.7z.002`, ...): one `VolumeSpan { volume, range }` per volume it touches, offsets within that volume.
  Empty volumes give no span. A range past the volumes' total is `NextHeaderPastEnd`.
- `StartHeader::is_empty()`: `NextHeaderSize` is 0 (an empty archive).

## Checking the next header

`StartHeader::check_next_header(bytes)` (or `check_next_header_with(bytes, limits)`) checks the length against
`NextHeaderSize` (`NextHeaderLength`) and the CRC against `NextHeaderCRC` (`NextHeaderCrc`), then reads the header id:

- `NextHeaderKind::Empty`: no bytes (an empty archive).
- `NextHeaderKind::Plain`: `kHeader` (0x01).
- `NextHeaderKind::Encoded(EncodedHeader)`: `kEncodedHeader` (0x17). Its streams info is parsed (the same parse
  and layout check as the walker: one folder over one packed stream, under the `ProgressiveLimits` given, default
  by default) but not decoded. `EncodedHeader` gives the packed stream's archive range (`packed`), which must end
  at or before the next header (`PackedOutOfRange`), its CRC when stated (`packed_crc`; 7-Zip does not state one),
  the decoded header's size and CRC as the folder states them (`unpacked_size`, `unpacked_crc`), and whether the
  folder is encrypted (`encrypted`). `EncodedHeader::check_packed(bytes)` checks a packed stream's length and, when
  stated, its CRC.
- Any other id is `UnknownNextHeader { id }`; a malformed or unusual streams info is `MalformedEncodedHeader` or
  `UnsupportedEncodedHeader`.

The full parse is the member map: `MemberMap::from_memory_with(&[archive], MapOptions::new(name))` (or a
`MapBuilder` over volumes) reads the header, decodes an encoded one (with the password from `MapOptions` when it
is encrypted) and checks the decoded header against its folder CRC.

## Borrowing a lost next header

Two copies of one archive (two posts of the same set, say) whose signature headers state the same next header
(`StartHeader::same_next_header`: equal `NextHeaderOffset`, `NextHeaderSize` and `NextHeaderCRC`) have
byte-identical next headers, so one can stand in for the other's lost one.
`borrow_next_header(&target, &donor, donor_bytes)` refuses differing signature headers (`StartHeadersDiffer`) and
then runs `target.check_next_header(donor_bytes)`, so the borrowed bytes must pass the CRC the damaged copy itself
states.

An encoded header's packed stream sits just before it, so a damaged tail can lose it too. Borrow it from the same
range of the donor (both copies' encoded headers state the same range, since the bytes are identical); it carries no
CRC of its own in 7-Zip's archives, so it is proved only by decoding it and checking `unpacked_crc`. That is
`verify_next_header`, the step to run before writing borrowed bytes.

## Verifying a next header before writing it

`verify_next_header(&start, next_bytes, packed, limits)` (or `verify_next_header_with_password(..., password)` for
an encrypted header) checks a candidate next header in full against the archive's signature header `start`.
`packed` is the encoded header's packed stream (the bytes of `EncodedHeader::packed`, which may be borrowed too);
it is ignored for a plain or empty header. In order:

1. `start.check_seal()` (`StartHeaderCrc`), then `check_next_header_with(next_bytes, limits)`: length, NextHeaderCRC
   and shape, with every error above.
2. Encoded header only, before anything is decoded: `packed` given (`PackedMissing`), its length and any stated CRC
   (`EncodedHeader::check_packed`: `PackedLength`, `PackedCrc`), a stated decoded-header CRC (mandatory, since it
   is the only proof of the packed stream: `MissingDecodedCrc`) and the decoded size at most
   `limits.header_bytes` (`DecodedHeaderTooLarge { size, max }`).
3. Encoded header only: the decode, through the member map's own header decoder (Copy, LZMA, LZMA2, 7zAES). An
   encrypted header without a password (or with an empty one) is `EncryptedHeader`, found before any key
   derivation. A stream that does not decode is `HeaderUndecodable`; decoded bytes that miss `unpacked_crc` are
   `DecodedHeaderCrc { stored, actual }`. With an encrypted header either can mean a wrong password. Each coder's
   output is charged to `limits.header_bytes`, and the LZMA dictionary is shrunk to the output size.
4. The parse of the plain header into folders and members, by the walker's own code (what
   `MemberMap::from_memory_with` does over the whole archive). A failure is `Catalogue(CatalogueError)`:
   `Malformed(what)`, `Unsupported(what)` (also an encoded header that decodes to another encoded header),
   `Limit { resource, limit, attempted }` or `Other(text)`.

Success is a `VerifiedNextHeader { kind, members, folders }`: the `NextHeaderKind` (with the `EncodedHeader` for an
encoded one) and the catalogue's member (anti items left out) and folder counts, which equal the member map's.
Member data is never read, so the catalogue's packed streams are not checked against the archive.

A changed byte in an LZMA packed stream can land in bytes the decoder never uses (the range coder's last bytes);
the decode is then the true header, which its CRC proves, and the verify passes.

## Hostile input

Every offset and length is checked arithmetic; no function allocates from a stated size (`volume_spans` allocates
at most one span per volume given; `verify_next_header` decodes at most `limits.header_bytes` and checks the stated
decoded size against it first). `check_next_header` compares the stated size with the bytes given before
hashing, so a huge `NextHeaderSize` costs nothing. Tests: `tests/sevenzip_headers.rs`.
