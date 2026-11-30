# Restarting a BZip2 stream at a block

A BZip2 stream is a header (`BZh` plus a level digit `1`-`9`), a run of blocks, and an end-of-stream marker. Each
block carries its own Huffman tables, move-to-front state and Burrows-Wheeler transform. So when bytes before some
point are damaged or missing (RustyGet's `failcont_heldlive`), decoding can restart at the next intact block.
`zipfast::bzip2_blocks` is zipfast's own block decoder for that job. Extraction still decodes BZip2 through the
`bzip2` crate; this module is for restarts and repair.

A repair loop over one member keeps one `Bzip2Scanner`, which owns the options and the budget, so the bounds last
across every call:

```rust
use zipfast::bzip2_blocks::{Bzip2BlockError, Bzip2Scanner, ScanOptions};

let mut scanner = Bzip2Scanner::new(&packed, ScanOptions { max_output, ..ScanOptions::default() });
let mut from = 0;
loop {
    match scanner.resume(from) {
        Ok(r) => {
            // r.data, r.blocks (each with its bits and its output offset), r.crc, r.end, r.stopped
            if r.end.is_some() {
                break;
            }
            from = r.rescan_bit; // past a block that failed, so it is not decoded again
        }
        // the data ends inside a block: when another article or segment has arrived (not after every read), give
        // the scanner the longer data and call again from `from`
        // the budget is spent (now or by an earlier call), or nothing more is there
        Err(e) => break,
    }
}
```

`scanner.next_block(from_bit)` does one step: the next intact block (`Found::Block`, with its `data`, `crc`,
`start_bit` and `end_bit`, where the next block starts) or end marker (`Found::End`).

## Format facts it relies on

These come from public descriptions of the format.

- Blocks aren't byte-aligned. A block starts with the 48-bit magic `0x314159265359` at whatever bit the previous one
  ended on. The block CRC (32 bits), the randomised bit, the 24-bit BWT origin, the byte-usage bitmap, the table
  count (3 bits), the selector count (15 bits), the MTF-coded selectors, the delta-coded code lengths and then the
  Huffman-coded data follow. The data uses RUNA/RUNB run lengths, move-to-front indexes and an end-of-block symbol.
- The end marker is the 48-bit magic `0x177245385090` and the 32-bit stream CRC, padded to a byte.
- The block CRC is CRC-32 with polynomial `0x04C11DB7`, fed MSB first (CRC-32/BZIP2), over the block's final output.
  The stream CRC folds the block CRCs in order: `combined = combined.rotate_left(1) ^ block_crc`.

## The inverse BWT

The block's symbols give the BWT's last column. The original order comes back through the last-to-first mapping
described by Burrows and Wheeler ("A Block-sorting Lossless Data Compression Algorithm", DEC SRC Research Report 124,
1994), and in the Wikipedia article on the Burrows-Wheeler transform: the k-th occurrence of a byte in the last
column is the k-th occurrence of that byte in the sorted first column. One pass over the byte counts gives where each
byte's run starts in the first column. A second pass stores in `links[i]` both the last column's byte (low 8 bits)
and the row that follows row `i` (high 24 bits). Walking `links` from the row after the origin then yields the
block's bytes in order.

## The API

| item | what it does |
| --- | --- |
| `Bzip2Scanner::new(data, ScanOptions)` | a scanner over one member, owning its options and budget |
| `scanner.next_block(from_bit) -> Result<Found, _>` | scans and decodes, passing over false candidates |
| `scanner.resume(from_bit) -> Result<Resumed, _>` | first intact block, then each following block in turn, to the end marker |
| `scanner.resume_streams(from_bit) -> Result<Vec<Resumed>, _>` | the same across concatenated streams |
| `scanner.extend(longer) -> Result<(), _>` | goes on with a longer view of a buffer that outlives the scanner, keeping the budget (`NotExtension` otherwise) |
| `scanner.into_state() -> ScanState`, `state.rebind(longer) -> Result<Bzip2Scanner, _>` | the same across a buffer that grows (a `Vec` written to between calls); `scanner.rebind(longer)` does both |
| `scanner.budget() -> &Budget` (`remaining`, `tried`, `is_spent`) | what the scanner may still spend |
| `ScanOptions { max_candidates, max_work, max_output, max_entries }` | the bounds (see below) |
| `zipfast::codec::bzip2_resume(&mut scanner, from_bit)` | the 7z hook (below) |
| `next_block`, `resume` (`data, from_bit, &ScanOptions`), `codec::bzip2_resume_once(packed, from_bit, max_output)` | single-call conveniences, each with a scanner of its own; not for a loop |
| `find_marker(data, from_bit) -> Option<(MarkerKind, u64)>` | first block or end magic at or after a bit, at any bit offset |
| `decode_block_at(data, bit, level, max_output) -> Result<Block, _>` | decodes the block whose magic starts at `bit`, with fresh state, and checks its CRC |
| `read_end_at(data, bit) -> Result<StreamEnd, _>` | reads an end marker |
| `peek_block_crc(data, bit) -> Result<u32, _>` | a block's stored CRC, read without decoding the block |
| `StreamCrc` (`new`, `push`, `value`, `blocks`, `matches`) | folds block CRCs into the stream CRC |
| `decode_stream(data, max_output) -> Result<DecodedStream, _>` | a whole stream, strictly (each block where the last ended, stream CRC checked) |
| `stream_level`, `max_block_len`, `crc` | header level, block bound, CRC-32/BZIP2 |

- **`Block::end_bit`** is the bit just past the block: where the next block's magic, or the end marker, starts.
- **The level.** A scanner always decodes with the level-9 bound (900,000 bytes before the last RLE stage), whatever
  a header says. A level digit is one damaged byte: `BZh9` read as `BZh1` would otherwise reject every block of the
  stream, and a level-1 stream before a level-9 one would bound the later stream's blocks. Only `decode_stream` and
  `decode_block_at` apply a level strictly. The level-9 bound costs a 3.6 MB BWT reservation per
  candidate, which is only touched as far as the block fills it.
- **`from_stream_start`** is true when the first block decoded (or the end marker, for an empty stream) sits
  byte-aligned right after a valid `BZh1`-`BZh9` header, so the end marker's CRC can be checked. Pages that start
  at a later stream's header keep that check.
- **Checking the stream CRC after a restart.** `Resumed::stream_crc_verified()` gives an answer only when decoding
  began at the stream's first block. After a restart, fold in the CRCs of the blocks before it yourself. A damaged
  block whose header survived still gives its stored CRC through `peek_block_crc`. Fold those CRCs, then
  `Resumed::blocks`, and compare the result with `Resumed::end`'s `stream_crc`. The tests do exactly this.
- **An end marker before any block.** When `resume`'s scan finds an end marker before any intact block, it returns
  a `Resumed` with no blocks and `end` set. It errors only when the scan finds neither, or the budget is spent.
- **After the first block,** `resume` decodes each block where the last one ended. A later block that doesn't decode
  stops it, and `Resumed::stopped` says why. `Resumed::rescan_bit` is where the next call goes on:
  - past a block that was decoded and failed, which was charged once and is not decoded again;
  - at `next_bit` when decoding stopped for want of data, room or entries, so that more of either retries it (a
    block past the entry limit is not decoded until that call);
  - past the end marker otherwise.
- **An end marker carries no check of its own.** In damaged data a false one has a chance of 2^-48 per bit. A caller
  that doubts it scans on from `start_bit + 1`.

## False positives

A magic found by the scan is accepted only if the whole block behind it decodes and its output matches the stored
CRC. A candidate that fails either check is a false positive, and the scan moves on one bit. Every call looks only
forward, so a caller that rescans from a returned bit plus one always makes progress.
The bounds below limit what crafted data can cost. Real damage almost never yields a false candidate.

- **`max_output`** (default unlimited) counts output bytes only. It bounds what one call returns: the block of
  `next_block`, or everything `resume` or `resume_streams` decodes.
  - **Past the room.** Output past it is never stored or allocated. A candidate that passes it still has its CRC
    taken over the rest of its output, as it is produced and charged as work.
  - **Real or false.** Only a candidate whose CRC then matches (a real block too big for the room) stops the call
    with `OutputLimit { limit }`, where `limit` is always the caller's `max_output`. One whose CRC fails is false
    and is passed over, so a real block after it is still reached.
  - **Exact sizes.** A limit equal to the unpacked size keeps every block.
- **`max_work`** (default `DEFAULT_MAX_WORK`, four times `MAX_BLOCK_WORK`) is the scanner's budget, and it works as
  credit, not a fixed pot.
  - **Charges.** A rejected candidate, or a block that fails after a restart, is charged one unit for each bit it
    read, BWT entry and output byte, plus `CANDIDATE_COST` (256). So a candidate that fails while its selectors or
    tables are parsed still pays for what it read.
  - **Credit.** An accepted block gives its work back, up to `max_work + MAX_BLOCK_WORK` in hand, and each intact
    block pays for a damaged neighbour.
  - **A candidate runs to its end.** While any budget is left, a candidate is decoded in full: no block can take
    more than `MAX_BLOCK_WORK`, about 47.5 million units, since a block outputs at most 259 bytes for every 5
    entries. So a real block is never cut off by what is left. If it is accepted it is credited; if it fails, its
    charge spends the budget. The work a scanner does is at most `max_work + MAX_BLOCK_WORK` (plus the bits its
    last candidate read) plus the work of the blocks it accepts.
  - **Measured.** Four damaged blocks among eleven blocks of near-zero data (396 MB unpacked), each costing a full
    block's expansion to reject, all come back with one scanner: 7 of 7 intact blocks in 0.36 s. A fixed pot
    returned 2. Four blocks in a row that each decode in full and then fail their CRC use up all but about 3
    million units of the default budget; the intact block after them still decodes, where a candidate limited to
    what was left would have been cut off and every later block lost.
  - **Running out.** Running out spends the budget with `WorkLimit { next_bit }`, just past the candidate whose
    charge spent it. A rejection after a restart that spends it is what `Resumed::stopped` reports.
  - **Smaller values.** Values below `MAX_BLOCK_WORK` count as `MAX_BLOCK_WORK`.
  - **Data that is still arriving.** A candidate the data ends inside (`Truncated`; a block that fails within a
    Huffman code's look-ahead of the end counts too, since the zeros read past the end may be what failed it) is
    charged like any other, and the last one is remembered. When the scanner has been given more data (`extend`,
    or `into_state` and `rebind`) and that candidate is decoded again, its charge and count are refunded, so a
    member read as it grows is charged each block once and never runs into `max_candidates`. Only one is
    remembered: honest data ends inside one block at most, and more would let overlapping false candidates that
    stay cut off be re-decoded free on every extension (64 of them over 675 KB grown in 1 KB steps cost 12 times
    the honest work with 64 remembered; with one, the budget runs out). On the same data there is no refund, so a
    caller that keeps asking spends the budget. A spent budget is not revived by a refund.
  - **How often to call.** Each call after an extension decodes the block the data ended in again from its start,
    so call again when an article or segment has arrived, not after every read.
  - **Checking the longer data.** `extend` and `rebind` take only the same buffer grown: longer than before (or the
    very same slice), and agreeing with the old bytes at sampled offsets (the first and last 64, and 63 evenly
    spaced). Anything else is `NotExtension`. The check is cheap, not exhaustive: other data that matches the
    samples is not caught, so the caller must pass the same buffer grown.
- **`max_candidates`** (default 1024) bounds net false candidates: rejected ones, plus streams that yielded nothing,
  less one for each block accepted. Passing it spends the budget with `TooManyCandidates { tried, next_bit }`. This
  limit is fixed in the budget when the scanner is made, and so is `max_work`.
- **`max_entries`** (default 2^18) bounds what one call returns apart from its output. Each `BlockSpan`, and each
  `Resumed` of `resume_streams`, is one entry. Passing it stops the call with `EntryLimit`, before the block that
  would not fit is decoded. A call that could return nothing is an error: `max_entries: 0` for `resume`, and below 2
  for `resume_streams` (its first stream and that stream's first block). 1M one-block streams
  (37 MB) give 131,073 entries, about 60 MB; 1M empty streams give 1,026 entries.

**A spent budget stays spent.** After `WorkLimit` or `TooManyCandidates`, every later call on that scanner returns
`BudgetSpent` at once, without scanning. A loop ends there. Their `next_bit` is only where a caller that
deliberately starts a new scanner would go on.

- **Why the plain calls don't loop.** `next_block`, `resume` and `codec::bzip2_resume_once` each make a scanner of
  their own. A loop over them would get a fresh budget per call, so crafted data could make every call cost a whole
  budget. A loop uses one `Bzip2Scanner` instead.
- **Measured.** A scanner loop over 1 MB of copies of the false 46 MB block below ends in 2 calls and 160 ms; a
  fresh budget per call would take about 15 minutes. Alternating a real 1-byte block with a false 46 MB block ends
  in 6 calls and 147 ms.

**Empty streams.** An empty stream is counted only when another stream header follows it, so a file holding just
an empty stream is fine even with `max_candidates: 0`. The entry for a stop that counting causes has `next_bit` at
the next header.

The tests keep the constructions these bounds were sized against:

- **A 32-byte block that expands to 46 MB.** 1,025 copies, each with one stored-CRC bit flipped (32,800 bytes in
  all), took 40 s and 3 GB before the bounds. The default budget now stops them after five candidates.
- **Candidates that fail in their selector loop.** 50 streams, each of 1,000 candidates with six tables and 21,845
  selectors over a `111110` filler (1.8 MB in all), took 4.6 s before candidates were charged for the bits they read
  and before one count covered every stream. A scanner loop over them now ends in 2 calls and 90 ms.

When the scan finds nothing, the error is `Truncated` if the last candidate ran off the end of the data (more data may
complete it), otherwise `NotFound`.

## Randomised blocks: refused

The randomised bit was written only by bzip2 releases before 0.9.5 (1999). `decode_block_at` returns
`Bzip2BlockError::Randomised`, and the scan passes over such a block like any other that doesn't decode.
Supporting it would need the derandomisation table, which isn't worth adding without a real file that needs it.

## Hostile input

- **Bounds from the level.** The scanner's level-9 bound (or `level` for `decode_block_at`, and the header's for
  `decode_stream`) caps the block at `level * 100_000` bytes before the last RLE stage. That cap is also the only
  up-front allocation (4 bytes per byte, for the BWT). A block that would pass it is `Corrupt`.
- **Output growth.** The last RLE stage can grow the output to 259 bytes for every 5, so the output grows as it is
  produced. It never allocates past `max_output`; `decode_block_at` and `decode_stream` take `max_output` too.
- **Scan work.** It is bounded by the scanner's budget (`max_work + MAX_BLOCK_WORK` plus the credit of accepted
  blocks, and `max_candidates`), across every call. That includes the bits read by candidates that fail early.
- **Result size.** It is bounded by `max_output` and `max_entries`.
- **Field checks.** Table count must be 2..=6 and code lengths 1..=20; at most 64 delta steps are allowed per length.
  At least one byte value must be in use. A selector must be below the table count. The BWT origin must be below the
  block length. Oversubscribed code lengths, and codes that match no symbol, are `Corrupt`.
- **Selectors.** No more selectors are kept than the block size can use (`(len + 1) / 50`, rounded up, plus 1).
  Extras, which some encoders write, are read and dropped. The count field is 15 bits, so that work is bounded too.
- **Reading past the end.** Reads past the data return zeros and are caught as `Truncated`: when the header and
  tables are parsed, at every 50-symbol group, and at the block's end. A block that fails as corrupt, or on its CRC,
  within 32 bits of the end is `Truncated` too in a scan or a resume (the zeros may be what failed it), so more
  data retries it. `decode_block_at` and `decode_stream` report such a block as it failed.
- **No panics.** Every loop is bounded by the block size, the selector count or the data length. The tests truncate a
  stream at every byte, mutate streams at random 1,500 times, and scan pure garbage with planted magics. None panics.

## Where it's wired in

- **7z BZip2 coders: `zipfast::codec::bzip2_resume(&mut scanner, from_bit)`.** This sits next to
  `codec::lzma_decode` for repair tools that hold a coder's packed bytes, and is `Bzip2Scanner::resume_streams` on a
  scanner over them.
  - **Level.** It decodes every block with the level-9 bound, whatever the headers say.
  - **Concatenated streams.** Like 7-Zip's decoder, it goes on into concatenated streams. A later stream whose first
    block is damaged restarts at its next intact block; the only sign of the skipped blocks is that entry's
    `from_stream_start` being false. It returns one `Resumed` per stream, with bits relative to `packed`.
  - **A loop.** Keep one scanner for the coder stream, and call again from the last entry's `rescan_bit`.
    `codec::bzip2_resume_once(packed, from_bit, max_output)` is a single call with a scanner of its own.
  - **When a later stream yields nothing.** Its header is cut short, or no block is found after it, or a bound is
    reached. It still gets a last `Resumed`, with no blocks: `stopped` says why and `next_bit` points at its header.
  - **Data after the end.** The only quiet stop is bytes after an end marker that don't start `BZh1`-`BZh9`.
- **Not wired in yet:**
  - **ZIP method 12.** The member's packed bytes are a plain BZip2 stream, so `resume` applies to them as they are.
    What's missing is a seam in the ZIP reader that hands a damaged member's packed bytes to the restart path.
  - **RAR.** RAR doesn't use BZip2.
  - **tar layers (`src/tar/compress.rs`).** They're streaming readers, and a restart needs the packed bytes in hand.
- **Extraction unchanged.** 7z, ZIP and tar extraction still decode BZip2 through the `bzip2` crate. Switching them to
  this decoder is possible, since it's faster in the bench below. That's a separate change, because it touches the
  strict 7-Zip end checks.

## Performance

`cargo run --release --example bzip2_blocks_bench [FILE] [level] [runs]` decodes a whole stream both ways. Numbers
below are from an Apple M-series laptop, best of 5:

| input | level | zipfast | `bzip2` crate |
| --- | --- | --- | --- |
| 8 MiB generated mixed data | 9 | 35.4 MB/s | 28.8 MB/s |
| 13.9 MB source text | 9 | 49.0 MB/s | 41.5 MB/s |
| 13.9 MB source text | 1 | 61.1 MB/s | 48.7 MB/s |
| 32 MiB zeros | 9 | 1037 MB/s | 285 MB/s |

The decoder is table-driven: a 10-bit Huffman lookup with a limit walk for longer codes, and slice-by-8 CRC. It
uses no SIMD and no `unsafe`. A restart scan past a damaged first block costs about one block's decode
(2 ms at level 1, 20-30 ms at level 9).
