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
let r = resume(&packed, from_bit, &ScanOptions::default(), max_output)?;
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

## The API

| item | what it does |
| --- | --- |
| `find_marker(data, from_bit) -> Option<(MarkerKind, u64)>` | first block or end magic at or after a bit, at any bit offset |
| `decode_block_at(data, bit, level) -> Result<Block, _>` | decodes the block whose magic starts at `bit`, with fresh state, and checks its CRC |
| `next_block(data, from_bit, &ScanOptions) -> Result<Found, _>` | scans and decodes, passing over false candidates |
| `read_end_at(data, bit) -> Result<StreamEnd, _>` | reads an end marker |
| `peek_block_crc(data, bit) -> Result<u32, _>` | a block's stored CRC, read without decoding the block |
| `StreamCrc` (`new`, `push`, `value`, `blocks`, `matches`) | folds block CRCs into the stream CRC |
| `resume(data, from_bit, &ScanOptions, max_output) -> Result<Resumed, _>` | first intact block, then each following block in turn, to the end marker |
| `decode_stream(data, max_output) -> Result<DecodedStream, _>` | a whole stream, strictly (each block where the last ended, stream CRC checked) |
| `stream_level`, `max_block_len`, `crc` | header level, block bound, CRC-32/BZIP2 |
| `zipfast::codec::bzip2_resume(packed, from_bit, max_output)` | the 7z hook (below) |

- **`Block::end_bit`** is the bit just past the block: where the next block's magic, or the end marker, starts.
- **Checking the stream CRC after a restart.** `Resumed::stream_crc_verified()` gives an answer only when decoding
  began at the stream's first block. After a restart, fold in the CRCs of the blocks before it yourself. A damaged
  block whose header survived still gives its stored CRC through `peek_block_crc`. Fold those CRCs, then
  `Resumed::blocks`, and compare the result with `Resumed::end`'s `stream_crc`. The tests do exactly this.
- **After the first block,** `resume` decodes each block where the last one ended. A later block that doesn't decode
  stops it: `Resumed::stopped` says why, and the next scan can start at `Resumed::next_bit`.
- **An end marker carries no check of its own.** In damaged data a false one has a chance of 2^-48 per bit. A caller
  that doubts it scans on from `start_bit + 1`.

## False positives

A magic found by the scan is accepted only if the whole block behind it decodes and its output matches the stored
CRC. A candidate that fails either check is a false positive, and the scan moves on one bit. Every call looks only
forward, so a caller that rescans from a returned bit plus one always makes progress.
`ScanOptions::max_candidates` (default 1024) caps how many false candidates one call rejects. Real damage almost
never produces any; the cap bounds what crafted data can cost. When the scan finds nothing, the error is `Truncated`
if the last candidate ran off the end of the data (more data may complete it), otherwise `NotFound`.

## Randomised blocks: refused

The randomised bit was written only by bzip2 releases before 0.9.5 (1999). `decode_block_at` returns
`Bzip2BlockError::Randomised`, and the scan passes over such a block like any other that doesn't decode.
Supporting it would need the derandomisation table, which isn't worth adding without a real file that needs it.

## Hostile input

- **Bounds from the level.** `level` (from the header, or 9 when the header is lost) caps the block at
  `level * 100_000` bytes before the last RLE stage. That cap is also the only up-front allocation (4 bytes per byte,
  for the BWT). A block that would pass it is `Corrupt`.
- **Output growth.** The last RLE stage can grow the output to 259 bytes for every 5, so the output grows as it is
  produced. `max_output` caps `resume`, `decode_stream` and the 7z hook.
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

- **7z BZip2 coders: `zipfast::codec::bzip2_resume(packed, from_bit, max_output)`.** This sits next to
  `codec::lzma_decode` for repair tools that hold a coder's packed bytes. It takes the block bound from the packed
  stream's header when the header is intact, and level 9 otherwise. Like 7-Zip's decoder, it goes on into
  concatenated streams. A later stream whose first block is damaged restarts at its next intact block. It returns
  one `Resumed` per stream, with bits relative to `packed`.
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
