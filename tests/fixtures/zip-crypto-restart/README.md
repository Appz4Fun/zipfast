# Stored ZipCrypto restart fixtures

Black-box oracles for `tests/zip_crypto_restart.rs`, written by independent ZIP tools (the binaries were run, not
read) from `payload.bin`, 5000 bytes of words and random runs made with Python's `random.Random(362)`. The password
of both archives is `s3cret pw`.

| file | writer | entry |
|---|---|---|
| `infozip_descriptor.zip` | Info-ZIP Zip 3.0: `zip -0 -X -P "s3cret pw" infozip_descriptor.zip payload.bin` | stored, ZipCrypto, flags `0x0009`: bit 3 (data descriptor) set, so the header's check byte is the high byte of the DOS time (`0x9f`), not of the CRC32 (`0xba`) |
| `7z_no_descriptor.zip` | 7-Zip 26.06: `7z a -tzip -mx0 -mem=ZipCrypto "-ps3cret pw" 7z_no_descriptor.zip payload.bin` | stored, ZipCrypto, flags `0x0001`: no data descriptor, the check byte is the CRC32's high byte |

Both were made in `docker --platform linux/amd64 --network none` with the binaries from
`~/prybar-refs/compat/bin`.

SHA-256:

```
2974c13c30269026977033aa542bbcafd48fbc71e10f7ee967fbfc98beaa407f  payload.bin
3423fbf86f64000c2b1d1ce368a69c41fb4cb430a42a0c9ed409e8a45762bd82  infozip_descriptor.zip
b1330dbcfb84dd989eef7d94b4ff9dc10641293d62b84f8901565ad7a24fea63  7z_no_descriptor.zip
```
