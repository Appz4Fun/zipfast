# Restarting a BZip2 stream at a block

A BZip2 stream is a header (`BZh` plus a level digit `1`-`9`), a run of blocks, and an end-of-stream marker. Each
block carries its own Huffman tables, move-to-front state and Burrows-Wheeler transform. So when bytes before some
point are damaged or missing (RustyGet's `failcont_heldlive`), decoding can restart at the next intact block.
`zipfast::bzip2_blocks` is zipfast's own block decoder for that job. Extraction still decodes BZip2 through the
`bzip2` crate; this module is for restarts and repair.

```rust
use zipfast::bzip2_blocks::{Found, ScanOptions, StreamCrc, next_block, peek_block_crc, resume};

// One step: the next intact block at or after a bit.
match next_block(&packed, from_bit, &ScanOptions::default())? {
    Found::Block(b) => { /* b.data, b.crc, b.start_bit, b.end_bit (= where the next block starts) */ }
    Found::End(end) => { /* end.stream_crc */ }
}

// Or the whole rest of the stream, from the first intact block on.
let r = resume(&packed, from_bit, &ScanOptions { max_output, ..ScanOptions::default() })?;
// r.data, r.blocks (each with its bits and its output offset), r.crc, r.end, r.stopped, r.next_bit
```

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
| `find_marker(data, from_bit) -> Option<(MarkerKind, u64)>` | first block or end magic at or after a bit, at any bit offset |
| `decode_block_at(data, bit, level, max_output) -> Result<Block, _>` | decodes the block whose magic starts at `bit`, with fresh state, and checks its CRC |
| `next_block(data, from_bit, &ScanOptions) -> Result<Found, _>` | scans and decodes, passing over false candidates |
| `read_end_at(data, bit) -> Result<StreamEnd, _>` | reads an end marker |
| `peek_block_crc(data, bit) -> Result<u32, _>` | a block's stored CRC, read without decoding the block |
| `StreamCrc` (`new`, `push`, `value`, `blocks`, `matches`) | folds block CRCs into the stream CRC |
| `resume(data, from_bit, &ScanOptions) -> Result<Resumed, _>` | first intact block, then each following block in turn, to the end marker |
| `decode_stream(data, max_output) -> Result<DecodedStream, _>` | a whole stream, strictly (each block where the last ended, stream CRC checked) |
| `ScanOptions { level, max_candidates, max_work, max_output }` | the scan's level and its bounds (see below) |
| `stream_level`, `max_block_len`, `crc` | header level, block bound, CRC-32/BZIP2 |
| `next_block_with`, `resume_with` (`..., &ScanOptions, &mut Budget`) | the same, spending from a caller-owned `Budget` (below) |
| `Budget` (`new(&ScanOptions)`, `remaining`, `tried`) | what the scans over one member may still spend |
| `zipfast::codec::bzip2_resume_with(packed, from_bit, &ScanOptions, &mut Budget)`, `bzip2_resume(packed, from_bit, max_output)` | the 7z hook (below) |

- **`Block::end_bit`** is the bit just past the block: where the next block's magic, or the end marker, starts.
- **Checking the stream CRC after a restart.** `Resumed::stream_crc_verified()` gives an answer only when decoding
  began at the stream's first block. After a restart, fold in the CRCs of the blocks before it yourself. A damaged
  block whose header survived still gives its stored CRC through `peek_block_crc`. Fold those CRCs, then
  `Resumed::blocks`, and compare the result with `Resumed::end`'s `stream_crc`. The tests do exactly this.
- **An end marker before any block.** When `resume`'s scan finds an end marker before any intact block, it returns
  a `Resumed` with no blocks and `end` set. It errors only when the scan finds neither.
- **After the first block,** `resume` decodes each block where the last one ended. A later block that doesn't decode
  stops it: `Resumed::stopped` says why, and the next scan can start at `Resumed::next_bit`.
- **An end marker carries no check of its own.** In damaged data a false one has a chance of 2^-48 per bit. A caller
  that doubts it scans on from `start_bit + 1`.

## False positives

A magic found by the scan is accepted only if the whole block behind it decodes and its output matches the stored
CRC. A candidate that fails either check is a false positive, and the scan moves on one bit. Every call looks only
forward, so a caller that rescans from a returned bit plus one always makes progress.
Three bounds keep one call cheap. Real damage almost never yields a false candidate; the bounds limit what crafted
data can cost.

- **`max_output`** (default unlimited; `resume` and the 7z hook count everything they decode against it). Output
  past the room left is never stored or allocated. A candidate that passes the room still has its CRC taken over the
  rest of its output, as it is produced and charged as work. Only a candidate whose CRC then matches (a real block
  too big for the room) stops the call with `OutputLimit`. One whose CRC fails is false and is passed over, so a real
  block after it is still reached.
- **`max_work`** (default `DEFAULT_MAX_WORK`, four times `MAX_BLOCK_WORK`). A rejected candidate is charged one unit
  for each bit it read, BWT entry and output byte, plus `CANDIDATE_COST` (256). So a candidate that fails while its
  selectors or tables are parsed, before any symbol, still pays for what it read.
  - **Per call, across streams.** The budget covers the whole call, and the 7z hook carries it across streams.
  - **Running out.** A candidate decodes only as far as the budget left allows. Running out in the middle of one
    gives `WorkLimit { next_bit }`, the bit of that candidate. Running out by a charge, after a candidate is
    rejected, gives `next_bit` just past it.
  - **Retrying.** One block's BWT entries and output cost at most `MAX_BLOCK_WORK`, about 47.5 million units, since
    a block outputs at most 259 bytes for every 5 entries. A new scan from `next_bit` with a fresh budget therefore
    decides that candidate, and one from `next_bit + 1` skips it.
  - **Smaller values** count as `MAX_BLOCK_WORK`, so no budget can pin a scan at one bit.
  - **Accepted blocks** aren't charged, since `max_output` bounds them.
- **`max_candidates`** (default 1024). Passing it gives `TooManyCandidates { tried, next_bit }`, with `next_bit` just
  past the last candidate rejected. A new scan from there goes on where this one stopped, so a run of planted
  candidates can't hide what follows. The 7z hook keeps one count across streams, and a stream that yields no block
  counts as a candidate. That bounds the entries a run of empty streams can add: 1M empty 14-byte streams give
  1,026 entries.

**One budget per member.** `next_block`, `resume` and `bzip2_resume` each start a fresh budget, so a repair loop
that calls one of them again and again (from each `next_bit`) would get a full budget per call. Crafted data can make
every call cost that much. A loop over one member uses the `_with` variants instead, with one `Budget` for the whole
member.

- **What a budget charges.** Rejected candidates, and blocks that fail after a restart (`resume`'s follow-on blocks),
  are charged to it. Accepted blocks are not.
- **A spent budget stays spent.** Once a candidate is cut off by the budget, the work left is 0. Every later call
  with it returns `WorkLimit`, or `TooManyCandidates` once the count is passed, at once and at `from_bit`. A loop
  stops when a call makes no progress, and doesn't go on except with a new budget by choice.
- **Measured.** A loop over 1 MB of the false 46 MB block below now ends in 2 calls and 97 ms; with a fresh budget
  per call it would take about 15 minutes. Alternating a real 1-byte block with a false 46 MB block, resumed in a
  loop, ends in 87 ms.

**Entries count against the output room.** Each `BlockSpan` counts `BLOCK_SPAN_COST` bytes against `max_output`,
and each `Resumed` entry of the 7z hook counts `RESUMED_COST`. So many tiny streams can't outgrow the room the
caller allowed. A stream that would pass it ends the result with an entry stopped with `OutputLimit`. With a 64 MiB
room, 1M one-block streams (37 MB) give 220,000 entries, about 73 MB of heap including `Vec` slack. A pbzip2 file
(about 900 KB of output per stream) is barely affected.

**Empty streams.** An empty stream is counted only when another stream header follows it, so a file holding just
an empty stream is fine even with `max_candidates: 0`. The entry for a stop that counting causes has `next_bit` at
the next header.

The tests keep the constructions these bounds were sized against:

- **A 32-byte block that expands to 46 MB.** 1,025 copies, each with one stored-CRC bit flipped (32,800 bytes in
  all), took 40 s and 3 GB before the bounds. The default budget now stops them after four candidates.
- **Candidates that fail in their selector loop.** 50 streams, each of 1,000 candidates with six tables and 21,845
  selectors over a `111110` filler (1.8 MB in all), took 4.6 s before candidates were charged for the bits they read
  and before one count covered every stream. They now stop in 96 ms.

When the scan finds nothing, the error is `Truncated` if the last candidate ran off the end of the data (more data may
complete it), otherwise `NotFound`.

**Levels across streams.** The level bounds a block's size. A scan that crosses a byte-aligned `BZh1`-`BZh9` header
with a higher level (a later stream, after a hole that swallowed the end of the earlier one) uses that level from
there on, so a level-9 block after a level-1 stream isn't rejected. A header never lowers the level. Blocks found
after the first one, in the same stream, use the level the first was found with.

## Randomised blocks: refused

The randomised bit was written only by bzip2 releases before 0.9.5 (1999). `decode_block_at` returns
`Bzip2BlockError::Randomised`, and the scan passes over such a block like any other that doesn't decode.
Supporting it would need the derandomisation table, which isn't worth adding without a real file that needs it.

## Hostile input

- **Bounds from the level.** `level` (from the header, or 9 when the header is lost) caps the block at
  `level * 100_000` bytes before the last RLE stage. That cap is also the only up-front allocation (4 bytes per byte,
  for the BWT). A block that would pass it is `Corrupt`.
- **Output growth.** The last RLE stage can grow the output to 259 bytes for every 5, so the output grows as it is
  produced. It never allocates past the room `max_output` leaves; `decode_block_at` and `decode_stream` take
  `max_output` too.
- **Scan work.** It is bounded by `max_work` and `max_candidates` (above), including the bits read by candidates
  that fail early.
- **Field checks.** Table count must be 2..=6 and code lengths 1..=20; at most 64 delta steps are allowed per length.
  At least one byte value must be in use. A selector must be below the table count. The BWT origin must be below the
  block length. Oversubscribed code lengths, and codes that match no symbol, are `Corrupt`.
- **Selectors.** No more selectors are kept than the block size can use (`(len + 1) / 50`, rounded up, plus 1).
  Extras, which some encoders write, are read and dropped. The count field is 15 bits, so that work is bounded too.
- **Reading past the end.** Reads past the data return zeros and are caught as `Truncated`: when the header and
  tables are parsed, at every 50-symbol group, and at the block's end.
- **No panics.** Every loop is bounded by the block size, the selector count or the data length. The tests truncate a
  stream at every byte, mutate streams at random 1,500 times, and scan pure garbage with planted magics. None panics.

## Where it's wired in

- **7z BZip2 coders: `zipfast::codec::bzip2_resume_with(packed, from_bit, &ScanOptions)`.** This sits next to
  `codec::lzma_decode` for repair tools that hold a coder's packed bytes. `bzip2_resume(packed, from_bit,
  max_output)` is the same call with default bounds. It takes the block bound from the packed stream's header when
  the header is intact, and `ScanOptions::level` otherwise. Like 7-Zip's decoder, it goes on into
  concatenated streams. A later stream whose first block is damaged restarts at its next intact block. It returns
  one `Resumed` per stream, with bits relative to `packed`.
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
