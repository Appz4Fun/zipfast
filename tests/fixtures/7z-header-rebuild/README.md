# Split 7z sets with encoded headers

Written by 7-Zip (`7zz`) 26.06 for macOS arm64 from two generated files:

- `a.bin`: 3000 bytes from Python's `random.Random(11)` (`getrandbits(8)` per byte);
- `b.txt`: `seven zip header rebuild\n` 40 times (1000 bytes).

```sh
touch -t 202601020304.05 a.bin b.txt
7zz a -mx0 -v1k enc.7z a.bin b.txt
7zz a -mx0 -mhe=on -ppassword -v1k hdrenc.7z a.bin b.txt
```

| set | volumes | contents |
|---|---|---|
| `enc.7z.001` to `.005` | 4 x 1024 + 62 bytes | a Copy folder; the next header is a 33-byte `kEncodedHeader` whose LZMA packed stream sits before it in the last volume |
| `hdrenc.7z.001` to `.005` | 4 x 1024 + 175 bytes | the same with 7zAES over Copy and an encrypted encoded header (`-mhe`); password `password` |

`tests/container_rebuild_headers.rs` rebuilds their signature and next headers.
