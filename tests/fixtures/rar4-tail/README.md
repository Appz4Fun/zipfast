# RAR 4.x volume sets for the tail rebuild

Written with RARLAB `rar` 6.24 for macOS arm64 (`rarmacos-arm-624.tar.gz`, SHA-256
`dabe335834fb5f0fc236f03ba0d12c19fad7243cc56b980db61201ff94d84795`) from two generated files, and tested with that
release's `unrar t`:

- `movie.mkv`: 12,000 random bytes followed by 20,000 bytes of words (SHA-256
  `97465487f5c1a10d058327b3c3457d9d7d17b2135f9230d7b270a7e84b9e07f4`);
- `info.nfo`: `release notes ` 150 times, 2100 bytes (SHA-256
  `58287063bf6087586e88e7f7b1da6df295e3a6da7fbeb62e5c929e6b46c38385`).

| files | switches | contents |
|---|---|---|
| `stored.part1.rar` to `part4` | `-ma4 -m0 -v10k -tsm0 -tsc0 -tsa0` | both files stored; `movie.mkv` runs through all four volumes, `info.nfo` follows it in the last |
| `aes.part1.rar` to `part4` | `-ma4 -m0 -v10k -ptestpw` | the same, AES-128 encrypted data; password `testpw` |
| `lz.part1.rar`, `part2` | `-ma4 -m3 -v8k` | both files compressed |
| `rr.part1.rar`, `rr.part4.rar` | `-ma4 -m0 -v10k -rr1` | the first and last volumes of a set with a recovery record (refused) |
| `hp.part1.rar` | `-ma4 -m0 -v10k -hptestpw` | the first volume of a set with encrypted headers (refused) |

Each volume ends with a 20-byte end of archive block (flags `0x400f`, or `0x400e` in the last volume): the CRC32 of
every byte of the volume before the block, the zero-based volume number in 16 bits, and 7 zero bytes.
