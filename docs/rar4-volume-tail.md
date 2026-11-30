# Rebuilding the end of a RAR 4.x volume

When the end of a RAR 1.5-4.x volume is lost (its last Usenet article, say) after the archived data ends, the
missing bytes are its end of archive block. `zipfast::rar5::rebuild_rar4_volume_tail` produces it as rar writes it,
so a rebuilt volume matches the original byte for byte and passes par2. It also says when it cannot be sure. It is
the RAR 4.x counterpart of [the RAR 5.0 tail rebuild](rar5-volume-tail.md) and returns the same `RebuiltTail`.

```rust
let options = Rar4TailOptions { more_volumes: Some(more), volume_number: Some(index), sibling: Some(&other_volume_tail) };
let tail = zipfast::rar5::rebuild_rar4_volume_tail(&surviving_start, volume_len, options, &mut |offset| {
    // the CRC32 of the volume's bytes 0..offset, from the real bytes
    Some(crc_of_volume_prefix(offset))
})?;
if tail.exact {
    // write tail.bytes at tail.offset (tail.padding is 0 when exact): the volume is now the one rar wrote
}
```

## What rar writes

Every volume written by rar and WinRAR 3.0 and later ends with a 20-byte end of archive block right after its last
file's packed data (no padding):

| bytes | field |
|---|---|
| 2 | header CRC: the low 16 bits of the CRC32 of the 18 bytes after it |
| 1 | `0x7b` |
| 2 | flags: `0x400e`, plus `0x0001` when more volumes follow |
| 2 | header size, 20 |
| 4 | the CRC32 of every byte of the volume before this block, headers and data |
| 2 | the zero-based volume number |
| 7 | zeros |

The data CRC is why this rebuild needs more than headers: it covers the volume's data. The caller hands it over
through `data_crc`, which is called once with the block's offset. `zipfast::crc32::combine` joins the CRCs of
pieces (the yEnc CRCs of articles that arrived whole, say) so the volume never has to be read in one go.

## Input

- **`head`:** the surviving start of the volume, at least through its last file header. Packed data under the
  headers is never read, so zeros will do. Bytes past the end of the last file's data are compared with the rebuilt
  ones (`DiffersFromSupplied` when they differ). A header there that is cut or fails its CRC marks where the tail
  starts.
- **`volume_len`:** the volume's exact length, from the par2 file description or the yEnc `=ybegin size=`.
- **`Rar4TailOptions`:**
  - `more_volumes`: whether volumes follow this one. With `None`, a last file that continues means more volumes;
    otherwise the flag is inferred clear and the result is not claimed exact (`MoreVolumesInferred`).
  - `volume_number`: the volume's place in the set, from its name. A first volume's main header says 0 on its own;
    any other volume without it is refused.
  - `sibling`: the last bytes of another intact volume of the set, through its end block. Its flags (all but "more
    volumes") and layout are used. Without it the layout above is assumed and the result is doubted
    (`EndLayoutAssumed`). Every set tested has that layout.
- **`data_crc`:** see above. `None` refuses the rebuild.

## Output

`RebuiltTail { offset, bytes, padding, exact, doubt }`: `offset` is where the end block starts, `bytes` the block,
and `padding` the bytes between its end and `volume_len`, which rar never leaves (`UnexpectedPadding` when there are
any). `doubt` is one of `DiffersFromSupplied`, `UnexpectedPadding`, `MoreVolumesContradicted` (told no volumes
follow while the last file continues), `LastFileEnds` (told more volumes follow while the last file ends here: a
further file header may have been lost with the tail), `MoreVolumesInferred` or `EndLayoutAssumed`, in that order of
precedence.

## Refused

- Encrypted headers (`-hp`): `Error::Unsupported`. The end block is encrypted with them.
- A recovery record (`-rr`, the main header's protect flag, or an old protect, authenticity or signature block):
  `Error::Unsupported`. Its data covers the whole volume.
- A service block after the files, and an archive that is not a volume: `Error::Unsupported`.
- A missing volume number or data CRC: `Error::Unsupported`.
- Not RAR 1.5-4.x: `Error::NotAnArchive`. `head` ending before its first file header does: `Error::Truncated`. A
  volume too short for its end block, or a `sibling` that does not end with one: `Error::Corrupt`.

## A set whose last volume is lost

A RAR 4.x set maps as far as its volumes go: without its last volume the map ends `MapEnd::MissingVolume` and lists
the pieces of the volumes it read, and without the last volume's end block it ends `MapEnd::Truncated`, every member
whose data is there complete. `MemberReader` refuses a member the map lists only in part (`IncompleteMember`) unless
`MapOptions::read_listed` is set: it then reads up to the end of the listed pieces, every part check running, and
ends with `IncompleteMember { out }` at the output offset reached (all of a stored member's listed bytes, the whole
blocks of an AES one). See [reading from an offset](extract-member-from.md).

## Tested against

Written from the RAR 1.5-4.x block layout; the data CRC's coverage was found by comparing candidates on rar's output.
`tests/rar4_volume_tail.rs` rebuilds every volume of six sets, 21 volumes, byte for byte, from header-only copies
with the data zeroed: stored, AES (`-p`) and compressed (`-m3`) sets from RARLAB rar 6.24 (`tests/fixtures/rar4-tail`),
the WinRAR set in `tests/fixtures/rar4-volumes`, and rar 6.24's old-style `.rNN` stored and AES sets in
`tests/fixtures/rar4-archiver`. It also covers each doubt and refusal, and reads the stored and AES sets without
their last volume and without its end block.

`ContainerRebuilder` rebuilds a RAR 4.x volume's end block, with its main and file headers, from the map and the
set's other volumes (`RebuildOptions::siblings`); see [container rebuilds](container-rebuild.md#headers-rar-4x).
