# Live ZIP maps

`zipfast::map::ZipLiveMap` maps a ZIP from its local headers as the bytes arrive, front to back, before the central
directory exists. It covers single ZIPs and Info-ZIP split sets (`name.z01`, ..., `name.zip`). A downloader can then
extract members from part 1 onward, and keep them when the end of the set never comes. The [member map](member-map.md)
builders need the central directory, so they cannot start a split ZIP until its last volume is there.

Written from the PKWARE APPNOTE alone: the local header, data descriptor, ZIP64 extra field, central directory, end
records and spanning signature.

```rust,ignore
use zipfast::map::{ArticleBuffer, FeedDecoder, FeedOptions, ZipLiveError, ZipLiveMap, ZipLiveOptions, ZipLiveWait};

let mut articles = ArticleBuffer::new(256 << 20);              // or VolumeFiles: the FeedDecoder's own sources
let mut live = ZipLiveMap::new(ZipLiveOptions::new().volume_hints(nzb_sizes));
let mut last = None;
loop {
    let (volume, offset, bytes, file_size) = next_article();
    articles.insert(volume, offset, &bytes)?;                  // or articles.mark_lost(volume, range)
    match live.set_volume_len(volume, file_size) {             // the yEnc header's size= (idempotent)
        Ok(()) => {}
        Err(ZipLiveError::Refused(why)) => log_bad_size(volume, why), // not fatal: nothing changed
        Err(e) => return Err(e.into()),                        // Limit: the lengths add up past source_bytes
    }
    let status = live.advance(&mut articles)?;                 // never waits
    if let ZipLiveWait::Size { member, .. } = status.wait {
        /* supply_end(member, ...) if the size is known elsewhere */
    }
    // a new member, a member's end found, a volume length given: rebuild the map only then
    let changed = last.as_ref() != Some(&status) || length_was_new;
    if changed {
        let map = live.map();                                  // O(members): not after every article
        for (i, m) in map.members.iter().enumerate() {
            if m.complete && !started[i] {                     // sizes known, every volume it crosses placed
                decoders.push(FeedDecoder::new(&map, i, FeedOptions::new(None))?);
            }
        }
    }
    let done = status.wait == ZipLiveWait::Done;               // directory read and reconciled
    last = Some(status);
    // run each decoder from `articles` as usual (docs/feed-decoder.md)
    if done { break }
}
```

## Why a feed model

The walk uses the [feed decoder's](feed-decoder.md) push model: it pulls from a `PackedSource` (`ArticleBuffer`,
`VolumeFiles`), never waits, and the caller runs it again when bytes have come. It does not poll a `VolumeSource` as
`MapBuilder` does:

- one article store feeds both the walk and the decoders of the members it lists;
- bytes arrive out of order, and some never come (holes). A run-again walk says what it waits for, and goes on
  from there when the bytes come;
- a `VolumeSource` hands out each volume with its length, but a volume still downloading has no settled length. Here
  lengths are given apart from the bytes, and only when known.

## Input

- `set_volume_len(volume, len)`: a volume's exact length (yEnc `=ybegin size=`, or a finished file). The walk crosses
  from a volume into the next only when that volume's length is given; the hints and the bytes held are never used
  to guess it. Giving a length twice is fine. These calls are refused and change nothing (the walk goes on):
  - a length shorter than bytes already read from the volume (`Refused`);
  - a different length for a volume whose length is in use: anything is mapped past the volume's start (the
    frontier, a member's data, bytes read from a later volume). Members cut at its end, and decoders reading them,
    depend on it, so one bad `size=` never overrides a length in use (`Refused`). Before that, a new length replaces
    the old one;
  - a length that would make the given lengths add up past `limits.source_bytes` (`Limit`), or past `u64`
    (`Refused`). No length given before is ever dropped: the call that would break the bound is the one refused.
- `ZipLiveOptions::volume_hints`: the sizes the NZB lists, exact or not. They are hints only. A wait at or past a
  volume's hinted size sets `past_hint`, which means "give this volume's exact length". When hints are given and a
  declared size or offset reaches a volume past the last hinted one, the walk waits with `PastVolumes { volume,
  offset }` instead of asking the source for a volume the set does not have.
- The volumes are read back to back as one logical stream. Every offset the walk reports is logical (in that stream)
  or a `(volume, offset in it)` pair. Volume 0 may start with the spanning signature `PK\x07\x08` (or the one-piece
  marker `PK00`), which is skipped and counted, as Info-ZIP disk 0 offsets count it.
- A single ZIP is one volume. A byte split (`name.zip.001`, ...) works too: its central directory and end record say
  disk 0 throughout and their offsets are already logical.
- The first bytes must be a signature. A self-extracting stub is not walked.

## The walk

Each local header is read in full (30 bytes, then the name and extra field). The member is listed as soon as that is
done, as a `ZipLiveMember`:

- name (raw and decoded), method, flags, `encrypted`, `data_descriptor`, `zip64`;
- `header` and `data_start` as logical offsets;
- `data_at`: the data start as (volume, offset), when the given lengths place it;
- `packed_size`, `size`, `crc32` and `sizes_from` (`LocalHeader`, `Descriptor`, `Caller`) once known, and the
  `descriptor` form once it has been read.

A WinZip AES member's salt and verifier, the first bytes of its data, are read with its header: they are its cipher
parameters.

The walk then moves past the member's data:

- **Sizes in the local header** (flag bit 3 clear; when either is 0xFFFFFFFF, both come from the local ZIP64 extra
  field, original size first, as APPNOTE 4.5.3 has it): the data is skipped,
  never read, and the next local header is read right after it. Holes in such data do not stop the walk: the data is
  the decoders' business.
- **Flag bit 3, sizes filled in anyway** (Info-ZIP does this for encrypted entries): the sizes are used, and the
  data descriptor after the data must agree with them (packed size, size and CRC).
- **Flag bit 3, sizes zero, Deflate or Deflate64, not encrypted**: the walk decodes the stream to its end, since
  Deflate ends on its own. That gives the packed size (the bytes the decoder consumed), the size and the CRC. The
  descriptor is then read where the stream ended and checked against all three. The forms tried are `Signed` (16 bytes),
  `Unsigned` (12), `Signed64` (24) and `Unsigned64` (20), the 8-byte forms first when the local header has a ZIP64
  extra field, and the signed forms only when the signature is there. Only the forms that fit in the bytes held are
  tried; when none agrees and a longer form is still unread, the walk waits for its bytes. A form that agrees is
  never taken from a byte pattern alone. When more than one agrees, the one followed by a record signature
  (local header, directory record, end records) is taken, else the first in the order above. `advance_with(source, sink)` writes the decoded output to a
  `StreamedSink` as it goes (`write(member, offset, bytes)`, in order). Each output chunk is charged to
  `limits.logical_output_bytes`, and the walk fails `Limit` once it runs out. That is how a streamed member decodes live
  before its size is known. `advance` drops that output; use one or the other throughout.
- **Flag bit 3 otherwise**: the walk stops, `ZipLiveWait::Size { member, reason }`, with `reason` one of
  `StoredDeferred` (stored data has no end of its own), `Encrypted` (cannot be decoded without the password) or
  `Method { id }` (only Deflate and Deflate64 are decoded to their end). The member stays listed.

`supply_end(member, SuppliedEnd::new(packed).size(s).crc32(c))` gives a member's end from elsewhere: another copy's
listing, a decoder, a PAR2 file. It is taken when the walk has stopped at that member, or is decoding its stream (the
decode is dropped): there both the size and the CRC must be given, since the decode that would check them is gone,
else `Refused`. The walk then reads the descriptor after `packed` bytes, checks it against what was given (a
plain stored member's size must equal its packed size), takes the size and CRC from it, and goes on to the next local
header. For a member whose sizes are already known, `supply_end` only checks them. A wrong supplied size makes the
descriptor check fail (`ZipLiveError::Descriptor`).

A supplied `packed` smaller than what the walk had already decoded of the member means the `StreamedSink` has
already been given output past the member's end: the descriptor check then fails, and the sink's bytes for that
member should be discarded.

When the walk reaches a central directory record, a ZIP64 end record or an end record, it reads the directory (next
section). An archive extra data record (`PK\x06\x08`, central directory encryption) is `Unsupported`. Anything else
where a header belongs is `Malformed`.

## Status and frontier

`advance` returns a `ZipLiveStatus`:

| field | meaning |
|---|---|
| `frontier` | the logical offset the walk has read and checked up to: every local header, streamed member's data and descriptor before it is walked. Data of members with known sizes is skipped, not read |
| `frontier_at` | the frontier as `Some((volume, offset))` when the given lengths (or the bytes read) prove which volume it is in, else `None`: never a guess. It is recomputed when `set_volume_len` places it |
| `part` | what it is reading, naming the member it waits on: `Start`, `Header { member }` (a header not listed yet), `Prefix { member }`, `Data { member }`, `Descriptor { member }`, `Directory`, `Done` |
| `wait` | `Bytes { volume, offset, past_hint }` (not arrived), `Hole { volume, offset }` (the source answered `Hole`), `PastVolumes { volume, offset }` (past the hinted volumes), `Size { member, reason }`, `Budget` (this call spent `run_budget`: packed bytes read plus one per 32 output bytes; advance again), `Done` |
| `members` | how many members are listed |

**Holes.** The walk never guesses past a hole. At a hole in a local header, a descriptor, the directory or a streamed
member's data, it stops with `Hole`, frontier at the hole. Nothing after the hole is listed. When the source holds
the bytes again, the next `advance` goes on from where it stood: a streamed member's decoder keeps its state, and
gathered header bytes are kept.

## The map

`map()` builds a `MemberMap` (`format: Zip`) that `FeedDecoder` and `MemberReader` read as they read any ZIP map.

- Until the end record is read, `complete` is false and `end` is the new `MapEnd::Walking { frontier, at }`: the
  logical frontier, and `at` as `status.frontier_at` has it (None unless proven). Once the directory agrees, `end` is `Complete`. After a failure it is `Damaged { volume, offset, reason }`
  at the frontier.
- A member is `complete` when its sizes are known and the given lengths place all of its data, and, for a WinZip
  AES member, once all of its salt, verifier and nothing less have been read. Its pieces are then
  cut at volume boundaries exactly as the directory walk cuts them (`tests/zip_live_map.rs` checks they are equal),
  and it carries its CRC as `checks`. `complete` says placed, not held: the decoder still waits for bytes that have
  not come.
- A member whose data crosses a volume whose length is not given lists the pieces placed so far, `complete: false`.
- **Unknown size, the minimum added to `MemberMap`:** a member whose size is not known yet (a streamed member being
  decoded, or one the walk stopped at) has `unpacked_size: None`, `packed_size` and `pieces` covering the data
  decoded so far (an empty piece at the data start when none is), `checks: None` and `complete: false`.
  `FeedDecoder::new` refuses it (`UnknownSize` or `IncompleteMember`). Its live output comes from `advance_with`
  instead, and once its descriptor is read it is an ordinary complete member.
- Before the directory is read, `attributes` and `unix_mode` are unknown (0 and None); after it, they are the
  directory's. Times come from the local header's DOS fields.
- `members()` / `member(i)` give the walk's own view (above), `locate(logical)` places a logical offset.
- `map()` and `members()` build every member afresh, O(members) per call: call them when the status changes or a
  length is given, not after every article. `map_member(i)` builds one member as `map()` would.

**The end of the set dead.** Nothing more is needed: the map stays usable as it stands, every member listed
`complete` decodes from the bytes held, and members whose data runs into the dead part stay incomplete.

## Central directory reconciliation

Each directory record is matched to the walked member whose local header is at its (disk, offset), with ZIP64 extra
fields resolved, and checked as it is read. A disagreement stops the walk with
`ZipLiveError::Directory(ZipDirectoryMismatch)`:

| mismatch | when |
|---|---|
| `Name { entry, member }` | the raw name bytes differ from the local header's |
| `Flags { entry, member, walked, directory }` | the encryption flags (bits 0 and 6) differ |
| `Aes { entry, member }` | the WinZip AES extra fields differ in strength or real method, or only one record has one |
| `Method { entry, member, walked, directory }` | the method as stored differs |
| `Crc32`, `PackedSize`, `Size` | differs from what the walk knows (local header, descriptor or caller) |
| `Offset { entry, member, walked, directory }` | the record's offset is no walked member's; `member` is the walked member at the record's position |
| `MissingLocal { entry, directory }` | a record past the walked members, pointing at no local header |
| `Duplicate { entry, member }` | two records point at the same local header |
| `MissingFromDirectory { member }` | at the end record: a walked member no record lists |
| `Count { walked, directory }` | at the end record: its entry count is not the number of members walked (without a ZIP64 end record the 16-bit count is compared modulo 65,536, since writers let it wrap) |

The end record (and the ZIP64 end record its sentinels point to) must also put the directory where it was read, give
its size, and name the volume it is in as its disk. Otherwise the walk fails `Malformed`. Also `Malformed`:

- a ZIP64 end record whose values differ from the end record's where those are not sentinels;
- a ZIP64 end record whose extensible data is longer than `header_allocation`, or that the ZIP64 end locator does not
  follow, or a second one;
- a ZIP64 end locator that does not point at the ZIP64 end record read, or names another disk for it than the
  record's own "number of this disk" and the volume it was read in (disk 0 in a byte split), or whose total disk
  count is neither the end record's disk number plus one nor 0 for a single disk, or a locator with no ZIP64 end
  record before it.

The ZIP64 end record's own disk number stands in for the end record's only when that is 0xFFFF: the two differ when
the tail straddles a volume boundary (the ZIP64 end record at the end of one volume, locator and end record in the
next).
- a record (or the directory start) at an offset at or past the end of its disk, when that disk is not the last and
  its length is given.

The end record's disk numbers may be 0xFFFF sentinels, the ZIP64 end record's standing in (a ZIP64 byte split says
disk 0 there). A byte split (disk 0 throughout) is accepted only when every record says disk 0 and volume 0 has no
spanning signature `PK\x07\x08`: an Info-ZIP split set cannot pass for one. The single-segment marker `PK00`
(APPNOTE 8.5.4) does not rule a byte split out. A digital signature record (`PK\x05\x05`) after the last
directory record is skipped by its size and counted in the directory's size. The
map walked so far stays readable after any of these failures.

## Failures

`ZipLiveError`. Every variant but `Refused` stops the walk: `map()` still lists what was walked, with `end` `Damaged`,
and later advances return `Stopped`.

| error | meaning |
|---|---|
| `MaskedLocalHeader { member, volume, offset }` | flag bit 13: the central directory is encrypted and the local fields are masked, so the set cannot be walked from its local headers |
| `Zip64WithoutExtra { member, volume, offset }` | a size is 0xFFFFFFFF, flag bit 3 is clear, and there is no ZIP64 extra field |
| `Malformed { volume, offset, what }` | no signature where a header belongs, a ZIP64 extra field too short, offsets that overflow, an end record that disagrees with the directory read |
| `Unsupported { volume, offset, what }` | an archive extra data record |
| `Stream { member, volume, offset }` | a streamed member's Deflate data does not decode |
| `Descriptor { member, volume, offset }` | no descriptor form at the data's end agrees with the decoded stream, the local sizes or the caller's |
| `Directory(mismatch)` | see above |
| `Limit { resource, limit, attempted }` | a `ProgressiveLimits` budget |
| `Output(io::Error)` | the `StreamedSink` failed |
| `Source(what)` | the source answered `Data(0)` |
| `Canceled` | through `ZipLiveOptions::control` |
| `Refused(what)` | a contradicting `set_volume_len` or `supply_end`: the call changed nothing, the walk goes on |

An error from `set_volume_len` (`Refused`, or `Limit` for `parts` or `source_bytes`) changes nothing and does not stop
the walk.

`ZipLiveWait::Size` (a stored member with deferred sizes, say) is a stop, not an error: it ends when the caller
supplies the size.

## Hostile input

- All offset arithmetic is checked. A record or member that would run past `u64` is `Malformed`.
- One advance does bounded work: `run_budget` counts both the packed bytes a streamed member's decoder reads and its
  output (one budget byte per 32 output bytes), so a 1000:1 stream cannot make one call run long.
- Bytes read from the source are charged to `source_bytes`, each once: a read is charged only for what lies past the
  volume's high-water mark, so the overlapping re-reads after a streamed member's end cost nothing. A walk never
  charges more than the volumes hold, so `source_bytes` set to the NZB total is enough. Each read asks for at most
  `min(read_chunk, limits.read_chunk)` bytes (at least 1, at most 64 MiB); a `limits.read_chunk` below 64 is honoured.
- Budgets, as for the other map builders: `header_bytes` (every header, descriptor and directory byte read, each read
  once), `header_allocation` (checked against each record's full length before it is gathered: at most
  30 + 2 × 64 KiB for a local header, 46 + 3 × 64 KiB for a directory record), `entries`, `name_bytes`,
  `metadata_bytes` (per member). The volume count is bounded by `parts`.
- Linear time: the walk only moves forward. Header bytes gathered across advances are kept, not read again. A
  streamed member is decoded once, its output streamed in 64 KiB steps, never held. Volume lookups are binary
  searches, and volume starts are extended, not rebuilt, as lengths are given. The directory is matched through one hash map.
- No panics on any input: `tests/zip_live_map.rs` mutates headers, descriptors and the directory over 3,000
  deterministic rounds, with random cuts, holes, lengths, budgets and supplied sizes.

## Not supported

- Encrypted streamed members (flag bit 3 with zero sizes, ZipCrypto or AES): the walk stops with `Size { reason:
  Encrypted }`. Info-ZIP's encrypted entries, which fill in their sizes, are walked.
- Streamed members compressed by any method but Deflate and Deflate64 (bzip2, LZMA, ...): `Size { reason: Method }`.
- Stored members with deferred sizes: `Size { reason: StoredDeferred }`, as asked. The walk does not search the data
  for a descriptor.
- Central directory encryption (flag bit 13, `PK\x06\x08`), self-extracting stubs, and an archive whose local headers
  are not back to back (data between members that no header accounts for) are not walked.
- Volume lengths are never inferred, so the walk crosses a boundary only once its length is given.
- `FillLost`, snapshots and restarts are the feed decoder's. The walk itself keeps no snapshot: a restarted process
  walks again from the start, which reads only headers and streamed members' data.
