# 7zAES over Copy: one folder, several members

Used by `tests/sevenzip_cbc_members.rs`. Both archives hold the same six files in one solid folder whose coders are
7zAES (`06F10701`, 2^19 key rounds) and Copy, so every member after the first starts inside the folder's AES-CBC
stream, most of them at offsets that are not a multiple of 16.

| file | size | folder offset |
| --- | --- | --- |
| `a.bin` | 1000 | 0 |
| `b.bin` | 777 | 1000 |
| `c.bin` | 5 | 1777 |
| `d.bin` | 4099 | 1782 |
| `e.bin` | 23 | 5881 |
| `f.bin` | 300 | 5904 |

The folder's output is 6,204 bytes and its packed stream 6,208. File number `i` (0 for `a.bin`) holds byte
`(j * 31 + i * 7 + j / 251) % 253` at offset `j` (integer division); the test makes the same bytes. All files are
dated 2026-01-01 00:00 local time.

Made by 7-Zip 26.06 for Linux x86-64 (`~/prybar-refs/compat/bin/7z`), run in
`docker run --platform linux/amd64 --network none` with the binary and the input files mounted read-only, in the
directory holding the six files. Password: `zipfast-cbc`.

    7z a -t7z -m0=Copy -ms=1g -mhe=off -mhc=off -pzipfast-cbc members.7z a.bin b.bin c.bin d.bin e.bin f.bin
    7z a -t7z -m0=Copy -ms=1g -mhe=off -mhc=off -pzipfast-cbc -v2500b members-split.7z a.bin b.bin c.bin d.bin e.bin f.bin

`-ms=on` leaves a Copy archive with one folder per file; `-ms=1g` (a solid block size) gives the one folder.
`-mhc=off` keeps the header plain, so the test can change the folder's packed size in it. The split set is
`members-split.7z.001` to `.003`, 2,500 bytes a volume. `7z l -slt` lists every file with `Method = Copy 7zAES:19` and
`Block = 0` (`Blocks = 1`, `Solid = +`), and `7z t` passes on both.

## `small.7z`: members at small folder offsets

Seven files in one 7zAES-over-Copy folder (2^19 key rounds), password `pw`, made by 7-Zip 26.06 the same way:

| file | size | folder offset |
| --- | --- | --- |
| `a.bin` | 5 | 0 |
| `b.bin` | 11 | 5 |
| `c.bin` | 16 | 16 |
| `d.bin` | 7 | 32 |
| `e.bin` | 9 | 39 |
| `f.bin` | 33 | 48 |
| `g.bin` | 14 | 81 |

File number `i` (0 for `a.bin`) holds the bytes of the formula above. The folder's output is 95 bytes and its packed
stream 96, so the last member ends in the padded block; members start inside folder blocks 0 and 1 (`skip` < 32),
and two (`c.bin`, `d.bin`) start exactly on a block. Made during review, in
`docker run --platform linux/amd64 --network none debian:stable-slim`, with:

    7z a -t7z -m0=Copy -ms=1g -mhe=off -mhc=off -ppw small.7z a.bin b.bin c.bin d.bin e.bin f.bin g.bin

`7z l -slt -ppw small.7z` shows `Method = Copy 7zAES:19`, `Solid = +`, `Blocks = 1` and `Headers Size = 306` (a plain
274-byte header plus the 32-byte start header), with the files dated 2026-11-30.

## `media.7z`: a later member named as media

Two files in one 7zAES-over-Copy folder, password `zipfast-cbc`: `a.txt` (21 bytes, `zipfast cbc members\n!`) at
folder offset 0, then `film.mkv` (600 bytes) at 21. `film.mkv` starts with a Matroska EBML header (DocType
`matroska`, 40 bytes, hex `1a45dfa3a3 4286810142f7810142f2810442f381084282886d6174726f736b614287810442858102`)
followed by a Segment ID `18538067`, then byte `(j * 13 + 5) % 251` at offset `j` of the rest. Both are dated
2026-01-01 00:00. Made as above with:

    7z a -t7z -m0=Copy -ms=1g -mhe=off -mhc=off -pzipfast-cbc media.7z a.txt film.mkv

`7z l -slt` shows both in `Block = 0` with `Method = Copy 7zAES:19`; `7z t` passes.
