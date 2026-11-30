# Opening a member at an output offset

A downloader switching from one copy of a release to another (the same file in another container) wants to start
the new copy where the old one's extraction stopped, fetching only what the rest needs. `zipfast::map` plans that
from the new copy's [member map](member-map.md), built from header bytes alone:

- `member_restart(&map, member) -> MemberRestart` says how a member restarts: its `layer`, the `grain` of its
  restart points, whether the packed bytes are `encrypted` under the layer, its `dictionary`, its `stream_start`
  (where its output starts in its decoder's stream) and `size`.
- `open_at(&map, member, offset, &OpenAtOptions) -> OpenAt` plans opening the member at member output offset
  `offset`. It reads nothing: plain data in, plain data out.
- `complete_rar5` and `complete_lzma2` finish a compressed plan once the packed bytes it named are held;
  `complete_deflate` reads a ZIP Deflate plan's packed bytes from a reader and writes the rest of the entry;
  `resume_zipcrypto` / `complete_zipcrypto` finish a stored ZipCrypto plan from the plaintext before the target.

## Layers and restart points

| `layer` | `grain` | restart points | what `open_at` gives |
|---|---|---|---|
| `Stored` (RAR, ZIP, 7z Copy) | `AnyByte` | any byte, from the map | `Start::At { output: offset }` and exact spans |
| `StoredCbc` (RAR 5.0 / 4.x AES, every member of a 7zAES-over-Copy folder) | `Block16` | any 16-byte block of the decoder's stream; the ciphertext block before it is the IV (the member's IV for block 0) | `Start::At { output }`, the block start at or before `offset` (`offset & !15` when `stream_start` is 0); the spans start with the IV block |
| `StoredCounter` (WinZip AES) | `AnyByte` | any byte | `Start::At { output: offset }` |
| `StoredSequential` (ZipCrypto) | `KnownPlaintext` | any byte, given the password, the 12-byte encryption header and the plaintext from the member's start to the byte | `Start::ZipCrypto { donor: 0..offset }`; the spans are the header, then `12 + offset` to the end |
| `Rar5Compressed` (methods 1-5, AES under them too) | `Rar5Blocks` | block starts, found by `resync_near` over held packed bytes and known plaintext | `Start::Rar5 { stream_target, estimate, first, donor }` |
| `SevenZipLzma2` (LZMA2, 7zAES under it too) | `Lzma2Chunks` | chunks that reset the LZMA state or store their bytes, found by walking the folder's chunk headers back from its end marker | `Start::Lzma2 { folder, folder_target, dict_prop, donor }` |
| `ZipDeflate` (ZIP method 8, not encrypted) | `DeflateBlocks` | Deflate block starts (and symbol boundaries inside fixed-code blocks), found by `inflate64::restart::restart` over packed bytes and known plaintext, proven by overlap | `Start::Deflate { plan, donor }` |
| `Other` (RAR 4.x compressed, other ZIP methods, encrypted ZIP compressed entries, other 7z coders) | `StartOnly` | the start only | `OpenAtError::StartOnly` |

For stored layers `spans` are exactly `MapMember::packed_spans(output..size)`: the packed bytes from the restart to
the member's end, per volume. Nothing before them is needed. ZipCrypto is the exception: its spans also start with
the encryption header (below).

## Stored ZipCrypto

Traditional PKWARE encryption (APPNOTE.TXT, "Traditional PKWARE Encryption") is a stream cipher of three 32-bit
keys. They start from the password; each byte decrypted is the ciphertext byte XORed with a keystream byte drawn from
the third key, and the keys then take in the *plaintext* byte. A member's packed stream is a 12-byte encryption
header followed by the encrypted data, so the keys before member output byte `n` depend on the password, the header
and the plaintext `0..n` alone, never on the ciphertext between the header and `n`. A handover that holds the output
before the target therefore moves the keys over it and decrypts from packed stream byte `12 + target` on.

- `open_at` gives `Start::ZipCrypto { donor: 0..offset }`, `fetch_from = 12 + offset` and `spans` = the header
  (packed stream `0..12`) followed by `12 + offset` to the member's end. Only for this layer may `offset` equal the
  size: the spans are then the header alone, and the CRC32 proves the held plaintext. `skipped_spans` lists packed
  stream `12..12 + offset`.
- `resume_zipcrypto(&map, &plan, password, header, known, prefix_crc) -> ZipCryptoResume` checks the header and the
  known plaintext and returns a decryptor at the target: `decrypt(&mut chunk)` in place, piece by piece, then
  `finish()`. `complete_zipcrypto(.., reader, &mut sink)` does both over a reader of the packed bytes from
  `fetch_from` (it reads no further than the member's end) and returns `ZipCryptoRestart { target, decrypted, crc32 }`.
  Errors are `OpenAtError::ZipCrypto(ZipCryptoError)`.
- Without a map: `ZipCryptoResume::new(&ZipCryptoEntry { size, crc32, check }, password, header, target, known,
  prefix_crc)`, with `zipcrypto_check(flags, crc32, mod_time)` for the check byte.

In order:

1. `header` must be 12 bytes (`ZipCryptoError::Header`), the target at most the size (`Target`) and `known` exactly the
   `target` bytes before it, from the member's start (`Known`; longer or shorter is refused, not trimmed).
2. The header is decrypted and its last byte compared with the check byte: the high byte of the local header's DOS
   time when flag bit 3 (data descriptor) is set, as Info-ZIP writes encrypted entries, and of the CRC32 otherwise
   (`WrongPassword`). Nothing past the header is needed for that. A wrong password passes it once in 256.
3. The CRC32 of `known` is computed; a `prefix_crc` given must equal it (`PrefixCrc`). It is never taken on trust:
   the keys are moved over `known`, and a CRC32 of other bytes would let a wrong `known` through whenever the rest is
   too short to garble it (at the size nothing is decrypted at all).
4. The keys are moved over `known`, byte by byte (CPU only, no reads, no allocation).
5. The rest is decrypted. `finish` requires every byte to the size (`Truncated`; more is `TooLong`) and the member's
   CRC32 over the known prefix and the decrypted rest (`Crc`). A corrupted prefix gives wrong keys, so the rest
   decrypts to noise and the CRC32 refuses it. On any error after output was written, discard the sink's bytes.

`tests/zip_crypto_restart.rs` checks restarts at 0, 1, 11, 12, 13, the middle, size - 1 and size against a full
decrypt on an Info-ZIP member (data descriptor, time check byte) and a 7-Zip member (no descriptor, CRC32 check
byte), with a counting reader proving only the header and the bytes from the target on are read.

A later member of a 7zAES-over-Copy folder (`OutputMapping::CbcSkip`, folder offset `s` > 0) has its folder's
blocks: `member_restart` gives `StoredCbc` / `Block16` with `stream_start: s`, and `open_at` restarts at the member
output offset where the folder block holding byte `s + offset` starts, `((s + offset) & !15) - s`, or at 0 when that
block begins before the member. Decrypt the spans from their first block (its IV is the 16 bytes before it, or the
folder IV for folder block 0) and drop the plaintext before stream offset `output + skip`. The folder's first member
is `CbcBlocks` with `stream_start: 0`, as before.

## Compressed members

The map cannot show where a compressed member's restart points lie; its packed bytes do. So `open_at` estimates
where the target's packed bytes lie (the member's average packing ratio, or `OpenAtOptions::estimate` when the
caller knows better), and fetches from `OpenAtOptions::search` bytes (default 4 MiB) before that estimate:

- `fetch_from` and `spans`: the packed bytes to fetch, from `fetch_from` to the end of the member's packed stream
  (RAR) or the folder's (7z). A handover needs everything after the restart anyway; the search region before the
  estimate is the only extra.
- `donor`: the known plaintext to supply, in the decoder stream's output offsets, ending at the target. It is the
  minimum: about twice the dictionary plus a filter's reach (RAR) or twice the dictionary (LZMA2) before the
  target. A handover usually holds everything the old copy extracted; supply all of it.
- Encrypted packed bytes are decrypted by the caller before completing. The fetch then starts one block early: when
  `fetch_from` is not 0 its first 16 bytes are the IV of the rest; at 0 the member's (folder's) IV applies.

### RAR 5.0

`complete_rar5(&map, &plan, packed_from, packed, known_base, known, &NearOptions) -> Rar5Resume` runs
[`resync_near`](rar5-resync.md) over the held packed bytes (`packed` starts at packed stream offset `packed_from`)
toward `stream_target`, and starts an `Unpacker` there with `resume_in_stream`, based at the member's
`stream_start`, so a solid stream's later member restarts with its filters addressed from its own start:

- `decoder`: feed it the packed bytes from `feed_from` to the member's end; it writes the member's output from
  `output` on.
- `redecode`: `target - output`, the output decoded again before the target.
- `near`: the search's report (how far back it landed, work, time, whether the restart is guarded).

The restart lands at the last block start at or before the target; one block of rar's can cover several MiB of
highly compressible output, so `redecode` can be that large. `OpenAtError::Resync` and `NeedMore` say when the
held bytes or the known plaintext do not reach far enough back: fetch from earlier, or supply more plaintext.

#### Seeding the window from held plaintext

`OpenAtOptions { seed: Seed::HeldPlaintext { strict }, .. }` is for a handover that holds the output before the
target (from an earlier copy) and wants to download as little of the new copy as it can. The plan fetches packed
bytes from shortly before the target's estimated packed position: by default a filter's reach (4 MiB of output) at
twice the member's average packing ratio plus `SEED_SEARCH` (2 MiB), enough for a guarded restart; `search` sets it.
Its `donor` is, as for a checked plan, the dictionary and a filter's reach before the target, twice: the window of a
guarded restart's check lies that far back. `complete_rar5` starts the decoder with `Unpacker::resume_seeded`: the
window is filled from the held plaintext instead of being followed from far back. When the plaintext given does not
reach a guarded restart's check, the nearest unguarded restart is taken instead (noted as `SeedSuspect::Unguarded`;
`strict` refuses it). A failover should pass `OpenAtOptions::estimate` (copy A's packed position of the target): the
average packing ratio can be several MB off on mixed content, leaving the target outside the bytes fetched first.
A smaller `search` fetches less but can give an unguarded restart (below).

The output is then **unverified**: `Rar5Resume::checked` is false unless the follow happened to cover the window.
RAR's window holds output as it was before its filters (E8, E8E9, ARM, delta) ran, while held plaintext is filtered
output, so a filter declared before the restart, which nothing fetched shows, may have changed bytes a later match
copies. Prove the member with its CRC32 or BLAKE2sp at the end and fall back to a checked plan
(`Seed::Checked`, the default) when it fails. On the way, `decoder.seed_suspect()` / `seed_suspects()` give early
signs, the first of each kind, most telling first:

- `BeforeSeed { source }`: a match copied from before the held plaintext (window bytes never seeded): wrong unless
  what it wrote is overwritten. Supply more plaintext.
- `Unguarded`: noted at the restart, before decoding: it is not guarded, so a filter declared before it may cover
  output after it, and the held plaintext does not reach past such a filter's longest reach. A plain `resync` result
  is never guarded and never proves its window (its floor of 0 is no proof).
- `Filter`: the decoder met a filter record. That filter decodes right, but filters come where content suits them
  (x86 code, tables), so earlier ones may have changed seeded bytes.
- `UncheckedCopy { source }`: a match copied from seeded output a filter it never saw may have changed. On video
  this fires on nearly every handover (long matches reach back past the restart), so it says little on its own.

With `strict`, a copy that a checked decoder would refuse is refused (`Error::BadChecksum`) instead of decoded, and
an unguarded restart is refused at the start (`Error::Unsupported`).
No scan cheaper than the follow itself can prove there was no filter before the restart: filter records sit inside
the Huffman-coded blocks, which only decoding them reads.

Measured on z-fixtures (release, M4, one thread; plaintext only up to the target; checked against the payload):

| set | target | fetched (checked plan) | result | suspects |
|---|---|---|---|---|
| F03, F04, F12 video | 12.0 MB | 34.5 MB (36.1 MB) | exact, 6.4 KB back, unverified, 0.3 s | `UncheckedCopy` |
| F03, F04, F12 video | 28.8 MB | 17.7 MB (36.1 MB) | exact, 5.5 KB back, unverified, 0.3 s | `UncheckedCopy` |
| F05, F06, F12 mixed | 8.7 MB | 14.0 MB (14.0 MB) | exact, 678 KB back, checked (the reach covers the member's start), 25 ms | `Filter` |
| F05, F06, F12 mixed | 20.8 MB | 9.4 MB (14.0 MB) | exact, 6.6 MB back (block start), unverified, 0.2 s | `UncheckedCopy` |

An earlier run with a 2 MiB `search` and no guard fetched 26.1 / 9.3 MB on the video sets (exact) and was refused at
20.8 MB on the mixed ones (search exhausted); such unguarded restarts are now noted as `Unguarded`. A refused seeded plan is retried with a larger `search`, or as
a checked plan.

### 7z LZMA2

An LZMA2 restart must sit at a chunk start, and only a walk of chunk headers from the stream's first byte proves
where those are. Header-like bytes inside a stored payload form chains that end at the true end marker, and since
repeated plaintext can make such a chain match any amount of the known output, no plaintext match can prove
the framing. So the plan's `framing` says how the chunk starts become known:

- `Lzma2Framing::HeaderWalk` (unencrypted folders): walk the headers from the folder's packed stream start up to
  past the target, reading only each header (at most 6 bytes; the next header lies a header and a payload further
  on). `Lzma2IndexBuilder::for_folder` does this over a `VolumeSource`, and `MemberMap::lzma2_chunks` does it over
  volumes in memory. Pass the index to `complete_lzma2`. The bulk fetch starts at `fetch_from`. LZMA2 chunks carry at
  most 64 KiB of packed bytes, so the headers are that close: a download in larger pieces (Usenet articles, about
  750 KB) touches every piece before the target for the walk, even though it reads only a few bytes of each.
- `Lzma2Framing::FromStart` (7zAES under LZMA2, the default): headers are ciphertext, so the plan fetches the folder
  from its start (`fetch_from` is 0) and `complete_lzma2` walks the decrypted bytes itself. A caller that decrypts
  header blocks on its own can pass an index instead.
- `Lzma2Framing::DecryptedWalk` (7zAES under LZMA2 with `OpenAtOptions::decrypted_walk`): AES-CBC decrypts any 16-byte
  block from that block and the one before it (the folder's IV for the first), so the headers are walked through the
  password. `Lzma2IndexBuilder::for_folder_decrypted(source, folder, first_name, password, options)` does this over a
  `VolumeSource`, and `MemberMap::lzma2_chunks_decrypted(folder, volumes, password, options)` over volumes in memory.
  Each header costs the one or two blocks it lies in plus the block before them, at most 48 packed bytes. The bulk
  fetch starts at `fetch_from`, a block boundary. When `fetch_from` is not 0, its first 16 bytes are the IV of the
  rest: decrypt from there and complete with `packed_from = fetch_from + 16`. The key is derived once per walk;
  `Lzma2Error::KeyDerivation` when it cannot be. 7zAES records no password check, so a wrong password decrypts the
  first header to noise and the walk ends `Damaged`. On `tests/fixtures/7z/lzma2_aes_chunks.7z.*` (240 KB packed)
  the walk read 528 bytes for 11 chunks, and restarts at four targets in its two members fetched 60 to 213 KB from just
  before the target, where `FromStart` fetches all 240 KB.

`complete_lzma2(&map, &plan, packed_from, packed, known_base, known, framing, &Lzma2DecodeOptions) -> Lzma2Resume`
restarts at the last chunk at or before the target that resets the LZMA state or stores its bytes, among the chunk
starts in `framing` (an index walked from the stream's start; `None` walks `packed`, which must then start at 0)
whose header is in `packed`. From there the chunks must run to the end marker at exactly the LZMA2 stream's end (the
folder's packed size, or under 7zAES the AES coder's output size, which leaves out the block padding). It decodes to
the folder's end with the known output before the restart as the dictionary (only its last dictionary-sized bytes are
used): `bytes` is the folder's output from `output` on, bounded by `Lzma2DecodeOptions::max_output` (stored and
decoded output together; `OpenAtError::OutputLimit` past it), and `redecode` is `folder_target - output`. Without a
usable chunk start the result is `NeedMore`. A stored chunk is a restart only when the framing shows that the next LZMA chunk after
it resets the state (7-Zip `-mmt` goes on after a run of stored chunks with an LZMA chunk that continues the state from
before them): when the nearest such restart lies before the packed bytes held, the result is
`FetchFrom { packed, output }`: fetch from `packed`, supply output from `output` less the dictionary, and complete again.
A framing index that ends before the folder's end (one walked only up to past the target) is walked on over the packed
bytes held when they go on from where it ends; a stored candidate the index still cannot rule out is tried, and once one
meets an LZMA chunk that continues the state, the rest of that last stored run is given up with it (they would all
meet it). The stream's first chunk is always a restart. When decoding reaches an LZMA chunk whose dictionary the known
output does not cover (from the restart less the dictionary, unless a chunk since resets it), the result is
`NeedMore` for that range, not a decode error. The search is one pass back over the index. A member's output is the folder's from its `stream_start`. A folder
counts as LZMA2 only with exactly one LZMA2 coder, alone or under 7zAES.

### ZIP Deflate

A Deflate stream (RFC 1951) is a run of blocks that start at any bit, and nothing indexes them; a block's matches
reach up to 32 KiB back, across block boundaries. So a restart needs a block start and the 32 KiB of output before
it, and only the packed bytes and the known plaintext show where both are. `zipfast::inflate64::restart` does it
(clean-room, from RFC 1951 and observed behaviour):

```rust,ignore
use zipfast::inflate64::restart::{plan, restart, DeflateEntry, RestartError, RestartOptions};
let entry = DeflateEntry { packed_size, size, crc32: Some(crc) };
let options = RestartOptions { estimate: Some(copy_a_packed_offset), ..Default::default() };
let mut p = plan(&entry, target, &options);                      // estimate, fetch_from
let r = loop {
    match restart(&entry, &p, reader_from(p.fetch_from), 0, &plaintext[..target], &mut sink, &options) {
        Err(RestartError::NotFound { retry: Some(wider), .. }) => p = wider, // a larger region, never a guess
        other => break other?,
    }
};
// r.restart_bit, r.output (r.redecode = target - r.output), r.fetched, r.crc == CrcProof::Proven
```

The entry's CRC32 is required by default: without it (or, for plaintext from above 0, without `prefix_crc`) the call
returns `RestartError::Unproven` before reading anything. `RestartOptions::allow_unproven = true` accepts such a
restart on the overlap and size alone and reports it as `CrcProof::Unproven`.

Through the map, `open_at` gives `Start::Deflate { plan, donor }` for an unencrypted method-8 entry, with `fetch_from`
and `spans` covering the packed bytes from the search region to the entry's end, and
`complete_deflate(&map, &plan, reader, known_base, &known, &mut sink, &RestartOptions)` runs the restart with the
entry's size and CRC32 from the map (errors are `OpenAtError::Deflate`).

**Search.** The target's packed offset is estimated from the entry's average ratio (or `RestartOptions::estimate`, for
a handover the old copy's position), and `search` packed bytes before it are read (default 1 MiB), then the rest of
the entry, each byte once, in order: a counting reader sees exactly the region plus the rest. Candidates are tested
latest first:

1. **Stored and dynamic headers at every bit.** Stored: block type 00, and LEN equals the complement of NLEN after
   byte alignment, with the block inside the entry (bit offsets aligning to the same LEN count once). Dynamic: type
   10, HLIT and HDIST in range, a complete code-length code (a Kraft sum over the 3-bit lengths before any table is
   built), then literal/length and distance codes this decoder accepts and an end-of-block code. Type 11 never is.
2. **Fixed-code blocks, probed.** Type 01 has nothing to check, and inside a fixed-code block nearly every bit
   decodes: a false start falls into step with the true code stream within a few symbols. Some encoders write one
   long fixed-code block (flate2's level 1 here wrote two blocks for 2.5 MB). So a probe decodes from a bit, and the
   first symbol boundary 64 output bytes on whose three bits before it read as a fixed header becomes the candidate:
   the codes are fixed, so a restart at any symbol boundary of a fixed block decodes the same, and the header bits
   borrowed from the symbol before do not matter. A late candidate (below) moves the probe back by the output it is
   late at the probe's own bits per byte.
3. **The entry's first block**, when the region starts at 0, last.

**Position proof.** A candidate's output offset is unknown, and its window is the plaintext before that offset, so:

- **Windowless decode.** The candidate is decoded without a window for 8 KiB of output, across the blocks that
  follow. Each byte is either known (a literal, or a copy of one) or a reference `k` bytes before the candidate's
  start. Any error rejects it, and so does a decode that ends the stream before 8 KiB: it would end before the target.
  A fixed-block probe's first header's "final" bit is not trusted (it is borrowed, above): the entry's size ends
  the output. A stored or dynamic header's is the real one and is trusted.
- **Alignment.** Every offset `o` in the known plaintext where all 8 KiB agree (known bytes equal the plaintext at
  `o + i`; references equal the plaintext at `o - k`) is found by scanning for its rarest early byte, from the latest
  offset that leaves the overlap before the target back to the first whose 32 KiB window is in the plaintext (or 0),
  at most `max_redecode` (8 MiB) before the target. An offset after that, found in a short scan of the last
  plaintext, makes the candidate **late**: its restart would leave too little overlap. More than `max_alignments` (16)
  offsets: ambiguous, skipped. Each comparison is charged as work up to its first mismatch, failed ones too.
- **Overlap.** For each offset, a decoder seeded with the 32 KiB before it (`Inflater::seeded`, which refuses a match
  reaching past its seeded window as `Error::Distance`; `Inflater::skip_bits` starts it inside a byte) decodes from
  the candidate and must reproduce the plaintext byte for byte up to the target: at least `min_overlap` (default
  64 KiB, never less than a window plus one byte), so the decoder's whole window is proven output before the target.
  Exactly one offset must pass; two passing (content that repeats) makes the candidate ambiguous, skipped. A failed
  proof counts in `DeflateRestart::rejected`.
- **Below the offsets tried.** For a winner, the known plaintext below the first offset tried (`[0, lo)`) is scanned
  for a fit as well (a reference reaching before the plaintext's start counts as agreeing). A fit there means the
  candidate may belong to an earlier copy of the same text, so it is ambiguous and skipped.
- **The rest.** The proven decoder goes on from the target to the entry's end into the sink. The output must come
  out at exactly the entry's size: a stream that ends early, or produces a byte past the size, is `RestartError::Size`.
  At the size the decoder keeps stepping and the stream must end there with no more output. The one exception is a
  fixed-block probe's first block (its "final" bit borrowed) ending exactly at the size: that ends the stream only
  when no whole packed byte is left after it; anything left must decode to a real end. The CRC32 of the known prefix (`RestartOptions::prefix_crc` covers output
  before `known_base` when the plaintext does not start at 0) and the decoded rest must equal the entry's; otherwise
  `RestartError::Size` / `Crc`, no restart is accepted, and the sink's bytes must be discarded.

No proven candidate gives `RestartError::NotFound { retry, exhausted, .. }`: `retry` is the plan with a region four
times as large, cut to what one search holds (below), so following retries never fetches a byte no search scans.
It is `None` once the region starts at 0 or has reached that cap. Nothing is written before a restart is proven.

**Bounds.** Work (bits scanned, packed bytes consumed, block headers and dynamic table builds, plaintext compared up
to the first mismatch, bytes decoded) is counted against `RestartOptions::work` (2^31). Empty blocks are charged too,
and more than 8 in a row without output reject the candidate (in the windowless decode and in the overlap proof). The
search region actually held is capped at `work / 8` bytes (at least 4 KiB, at most `MAX_SEARCH`, 256 MiB) below the
estimate; the region searched is what `NotFound::searched` reports. Packed bytes held while
searching are bounded by the region plus `ahead` (16 MiB); each candidate decodes at most 8 KiB without a window and
each overlap proof at most `max_redecode`; output is bounded by the entry's size.

Measured with `examples/deflate_restart_bench.rs` (release, M4, one thread; 32 MiB of generated text with
incompressible runs, targets at 10% to 90%, 1 MiB region, the average ratio as estimate):

| level | packed | full inflate | search per target (10/30/50/70/90%) | candidates | proofs | redecoded |
|---|---|---|---|---|---|---|
| 1 (one long fixed-code block) | 13.5 MB | 57 ms | 69 / 79 / 86 / 85 / 82 ms | 6-19 | 1 | 66-158 KB |
| 6 | 8.3 MB | 31 ms | 4 / 27 / 36 / 42 / 33 ms | 1-22 | 1 | 146-512 KB |
| 9 | 8.0 MB | 30 ms | 2 / 30 / 43 / 42 / 19 ms | 1-25 | 1 | 68-378 KB |

Packed bytes read were the region plus the rest each time (the whole entry at 10%, where the region reaches its
start). The search costs about as much CPU as inflating the entry from its start; what it saves is fetching: a
handover reads the region and the rest, not every packed byte before the target.

**Limits.**

- The overlap proof is necessary, not sufficient. It shows the restart reproduces the plaintext over more than a
  window before the target, but a block start can also fit text that repeats beyond any window (a later copy of the
  same text), and the packed bytes can carry a second valid stream that decodes to the plaintext (planted: a stored
  block holding a Deflate stream of later text). The below-`lo` scan refuses fits it can see in the known plaintext;
  the end-of-stream rule refuses a restart whose stream does not end exactly at the entry's size; the CRC32 refuses
  the rest. These last two run at the end, after the sink was written, which is why the CRC32 is required unless
  `allow_unproven` is set; an unproven restart is only as good as the overlap and the size.
- An offset before the first one whose window lies in the plaintext is never considered: give the plaintext from 0.
- Content that repeats beyond 8 KiB (or over the whole overlap) makes candidates ambiguous; long runs of one byte or
  of a short period give none. The restart then lands earlier, or the search reports `NotFound`.
- The average ratio can put the estimate past the target on mixed content (the region then holds only output after
  it): pass the old copy's packed position as `estimate`, or retry with `retry`.
- Deflate64 (method 9), encrypted entries and other methods still restart only at the start.

Which volume bytes a plan never needs, per article, is what `ContainerRebuilder` reports as `Unneeded` with the plan
in `RebuildOptions::plans`; `skipped_spans(&map, &plan)` lists them (see [container rebuild](container-rebuild.md)).

## Limits

- Compressed ZipCrypto entries restart only at their start: their keys take in the compressed bytes under the
  cipher, which the held output does not give.
- RAR 4.x compressed members, ZIP entries compressed with other methods than Deflate (or encrypted) and 7z folders
  with coders other than LZMA2 (and 7zAES under it) restart only at their start.
- `complete_lzma2` returns the decoded rest of the folder in one buffer (`Lzma2DecodeOptions::max_output`).
- A 7z LZMA2 restart needs the folder's packed bytes to its end marker, since chunk offsets are fixed from there.
