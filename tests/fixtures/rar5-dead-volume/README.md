# RAR 5.0 dead-volume fixtures

- `stored/s.part1.rar` to `s.part8.rar` (148 KB): `movie.bin`, 150,000 bytes, stored by rar 7.30 with
  `-ma5 -m0 -v20k`. Each volume carries a quick open record, and the middle volumes are padded behind their end
  header. A copy of `zipfast-test-fixtures/rar5-volume-headers/stored`. `tests/rar5_dead_volume.rs` deletes each
  volume in turn, rebuilds it from its siblings (exact and virtual) and extracts the set.
