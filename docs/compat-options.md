# 7-Zip and UnRAR compatibility options

Fields of `extract::Options`, and one typed error detail, let a caller that imitates 7-Zip or UnRAR (Prybar's
`7z` and `unrar` modes) get their behaviour where zipfast's own default differs. Every default keeps zipfast's
behaviour, so a caller that sets them to `Default::default()` (or `None`) sees no change.

Adding these fields breaks `Options { .. }` struct literals that list every field: add

```rust
special_entries: Default::default(),
fallback_mtime: None,
compressed_tar: Default::default(),
version_naming: Default::default(),
preexisting_links: Default::default(),
refused_link_placeholder: false,
restart_from_first_volume: false,
replace_placed_links: false,
keep_broken: false,
attempt_continued_members: false,
encrypted_links: Default::default(),
damaged_input: Default::default(),
unsupported_filters: Default::default(),
unverified_output: Default::default(),
salvage_truncated_zip: false,
seven_zip_strict: false,
rar4_raw_names: false,
folder_times: Default::default(),
unix_modes: Default::default(),
backslashes: Default::default(),
hard_link_targets: Default::default(),
```

The reference behaviour below is 7-Zip 26.06 and UnRAR 7.30 beta 1 for Linux x86-64, run in Docker with
`--network none` and `TZ=UTC`. `tests/compat_options.rs` checks each point.

## `special_entries`: tar devices and FIFOs

`SpecialEntries::Refuse` (the default) fails a character device, block device or FIFO member of a tar, cpio, xar or
ISO 9660 image (`dev: devices and pipes are not extracted`), and a `SelectedEntry` for one is refused as not a regular
file. `SpecialEntries::EmptyFile` makes it an empty regular file with the member's mode bits and modification time,
and a `SelectedEntry` for it reads as zero bytes. That is what 7-Zip does:

| `ustar.tar` (`f.txt`, character device `dev` 4,7) | 7-Zip 26.06 | zipfast, `EmptyFile` |
|---|---|---|
| `7z x` / `7z e` | `dev` empty, `-rw-r--r--`, 2020-01-02 03:04:05, exit 0 | the same |
| `7z t` | exit 0 | `Summary::errors` empty, 2 files |
| `7z x -so ustar.tar dev` | 0 bytes | `SelectedEntry` reads 0 bytes |

No device node or pipe is ever made. Sockets and other unknown cpio, xar or ISO 9660 entry types, old GNU sparse
members in a ustar header and GNU multi-volume continuations are refused under both choices. A compressed tar
follows the same choice (its members are staged until the stream checks out, as before).

`SelectedEntry` takes the choice through `SelectOptions` (`SelectOptions::from(&options)`, or
`SelectOptions::new().special_entries(..)`) with `SelectedEntry::open_cancelable_with_options` or
`open_cancelable_with_zip_limit_and_options`; the older `open*` functions keep the defaults.

## `fallback_mtime`: entries without a time

`fallback_mtime: Option<SystemTime>` is the time given to an output whose entry records none. The entries keep saying
they have none: `Entry::mtime` and `SelectedEntry::modified()` stay `None`, so a caller can tell and choose.

| entry without a time | how it shows | 7-Zip 26.06 | UnRAR 7.30 |
|---|---|---|---|
| 7z member without `MTime` (`7z a -mtm=off`) | `Entry::mtime == None` | archive file's mtime (files, folders and links) | n/a |
| RAR 4.x member with DOS date and time 0 | `Entry::mtime == None` | archive file's mtime | 1979-11-30 00:00:00 local time, what the zero DOS date reads as |
| RAR 5.0 member without a time field | `Entry::mtime == None` | archive file's mtime | the extraction time |

So a 7-Zip imitation passes the archive file's mtime, and an UnRAR imitation passes 1979-11-30 00:00:00 for RAR 4.x
and `None` for RAR 5.0. A time the entry does record is never replaced.

It is applied to files, folders and symbolic links by the whole-archive runners for RAR (`extract::run`,
`run_with_password`, `run_rar_with_outcomes`), 7z (`sevenzip::run` and the dispatchers), legacy ZIP and tar, by
`RarSession::extract_selected` and `extract_selected_controlled`, and by progressive sessions (files, links and
folders). A persistent-partial file keeps its member's recorded metadata, which its journal binds, so a member
without a time there is left with the time it was written at. `SelectedEntry` writes nothing itself: its caller
dates what it writes.

## `compressed_tar`: one file for `.tgz` and friends

`CompressedTar::Members` (the default) reads the tar inside a gzip, bzip2, xz, zstd, lz4, lzma or `.Z` layer member
by member. `CompressedTar::Whole` reads the decompressed stream as one file, as 7-Zip does for `x`, `e` and `x -so`:

| archive | 7-Zip 26.06 `x` writes | zipfast, `Whole` |
|---|---|---|
| `pax.tgz` (gzip header without a name or MTIME) | `pax.tar`, archive's mtime | the same |
| `a.tbz`, `a.tbz2`, `a.txz`, `a.tzst` | `a.tar`, archive's mtime | the same |
| `b.tar.gz`, `b.tar.bz2`, `b.tar.xz`, `b.tar.zst` | `b.tar`, archive's mtime | the same |
| `named.tgz` (`gzip -N` of `inner.tar`) | `inner.tar`, the gzip header's MTIME | the same |

The name and time come from the code that names a lone compressed file: the gzip header's stored name (its last
component, cleaned like a member name) when there is one, else the archive name with its compression ending
replaced; the gzip MTIME when set, else the archive file's own mtime. The stream is the only entry: ordinal 0 for a
`MemberFilter`, index 0 for `SelectedEntry` (with `SelectOptions::compressed_tar`), and the one entry
`tar::list_with_options` lists. A plain tar, cpio, xar, WIM or ISO 9660 image is read as members under both choices.

## `version_naming`: RAR 5.0 file revisions

Older file revisions (`rar -ver`) are written only when the run takes them (`MemberFilter::with_versions`, or
`RarSelection::with_versions` for `RarSession`). `version_naming` says what they are called:

| `nested.rar`: `dir/sub/a.txt` (revision 2, then current), `b.txt` (revision 1) | written as |
|---|---|
| `VersionNaming::Semicolon` (default), UnRAR `x -ver` | `dir/sub/a.txt;2`, `dir/sub/a.txt`, `b.txt;1` |
| `VersionNaming::SevenZipDir`, 7-Zip 26.06 `x` | `[VER]/2/dir/sub/a.txt`, `dir/sub/a.txt`, `[VER]/1/b.txt` |
| `SevenZipDir` with `flatten`, 7-Zip `e -y` | `a.txt` (the current file, written last, wins), `b.txt` |

7-Zip extracts revisions without being asked, so a 7-Zip imitation passes `MemberFilter::with_versions` together
with `SevenZipDir`. `r5extra.rar` (both members revision 3) comes out as `[VER]/3/owned.txt` and
`[VER]/3/timed.txt` under 7-Zip and under zipfast with these choices. `VersionNaming::name(name, version)` gives the
name for a caller's own listing.

## `preexisting_links`: archive links through links already in the destination

Before an archive's symbolic link is made, its target is followed through the links on its way as they exist then.
The link is refused when that leads out of the destination, whichever choice is made. With `d -> sub` and
`x -> ../outside` already in the destination:

| archive link | `PreexistingLinks::FollowInside` (default), UnRAR 7.30 | `PreexistingLinks::Refuse`, 7-Zip 26.06 |
|---|---|---|
| `f -> d/file.txt` | made | refused |
| `l -> d`, then `m -> l/file.txt` | both made | `l` refused, `m` made (nothing at `l`) |
| `e -> x/file.txt` | refused | refused |

UnRAR also makes `e`; zipfast never makes a link that leads out of the destination.

With `Options::replace_placed_links` (UnRAR 7.30 `e -y`), a symbolic link this run placed itself (same device and
inode as the link it made) is not a pre-existing link: a later member of the same name replaces it by rename, never
following it, as a file replaces a file (tar, ZIP, 7z and RAR runs, and `RarSession::extract_selected`, which takes
the same `Options`, for a link or a file over it; `Overwrite::Skip` keeps it). `extract_selected_controlled` does it
too, through its own overwrite decision (`RarOverwriteMode::Always` replaces, `Skip` keeps, `Ask` asks the observer): its
binding accepts a symbolic link at the target only when it is one this run placed (device and inode). Off (the default) it
is refused, as 7-Zip 26.06 does (`7z e dirlink_unix.rar`: "Dangerous link via another link was ignored", exit 2). A link from before the run is still refused (`a symlink is in the way`). The
checked ZIP route (`run_with_policy`) does this for a link over a link, but still refuses a file over a link it placed.

## `refused_link_placeholder`: an empty file where a link was refused

When 7-Zip refuses a dangerous link ("Dangerous link via another link was ignored") it writes an empty regular file
at the link's path. A later member under that path then fails, its parent being a file, and 7-Zip exits 2. zipfast
leaves nothing by default, so the later member's folder is created as a real one. With `d/` already in the
destination and an archive holding `s -> d/inner`, then `s/new.txt`, under `PreexistingLinks::Refuse`:

| | `refused_link_placeholder: false` (default) | `true`, 7-Zip 26.06 |
|---|---|---|
| `s -> d/inner` | refused, nothing at `s` | refused, `s` an empty file |
| `s/new.txt` | written in a new folder `s/` | fails: `s` is not a folder |

It applies to every symbolic link refused for its target: one that leads out of the destination, lexically
(`../x`, an absolute target) or through another link, or one `PreexistingLinks::Refuse` refuses. A refused hard
link or file copy leaves nothing. The placeholder is checked and written as any output file is: never through a
link, under the `Overwrite` mode (a rename mode gives it the renamed name, `Skip` leaves what is there), and
recorded as a file this run wrote. The member is reported refused, or failed, as it is without the option. A test
run writes nothing. The whole-archive runners for RAR, 7z, ZIP and tar, `RarSession` extraction and progressive
sessions honour it (a progressive session still stops at the refused link, as without the option).
`tests/links.rs` and `tests/rar5_links.rs` check these points.

## `encrypted_links`: encrypted RAR 5.0 links and a wrong password

`rar a -p` encrypts file data but leaves headers in the clear, so a link member's target (its redirection record)
is readable whatever the password. UnRAR 7.30 reports the wrong password for the member and creates nothing;
7-Zip 26.06 doesn't check the password for a link at all. `Options::encrypted_links` picks one:
`EncryptedLinks::Verify` (the default), `EncryptedLinks::VerifyFirst` (UnRAR's reporting order, for Prybar's unrar
mode) or `EncryptedLinks::PlaceUnverified` (7-Zip's, for Prybar's 7z mode).
It applies on every route: `extract::run*`, `RarSession::extract_selected` and `extract_selected_controlled` (from
the `Options` they take), `RarSession::test_selected` (from `RarSessionOptions::encrypted_links`, as it takes no
`Options`), and progressive sessions (from `ProgressiveOptions`' extract options).

With `Verify`, a redirection member whose header carries an encryption record (Unix or Windows symbolic link,
junction, hard link, file copy) is placed, or passes a test, only when its password check value verifies the
password. No password fails it as `RarFailure::PasswordRequired`, a wrong one as `RarFailure::WrongPassword`, as an
encrypted data member fails; nothing is created. A record without a check value, or with a check value whose
checksum doesn't match, can't verify any password, and a link has no data to check one against: the member is
refused as `RarFailure::EncryptedIntegrity` with `RarIntegrityReason::UnverifiableLinkPassword`, even with the right
password. A progressive session stops at such a member, as it does at a wrong password.

`Verify` checks the password once the member is known to be placed or tested: a member skipped for an existing
target under `Overwrite::Skip` is reported `Skipped(ExistingTarget)`, and a hard link or copy whose target the run
didn't extract fails on its target (`RarPolicyReason::HardLinkTarget`; a progressive session stops with
`UnsafePath`), whatever the password. `VerifyFirst` checks it first, as UnRAR 7.30 does: `unrar x -o- -pwrong` over
links that already exist prints "Incorrect password" and exits 11, and a hard link with a missing target is reported
as the wrong password. Under `VerifyFirst` a password that doesn't verify fails such a member as above
(`WrongPassword`, `PasswordRequired`, `EncryptedIntegrity`/`UnverifiableLinkPassword`) before the overwrite decision
and the target checks; one that verifies goes on to them as usual. Nothing is placed or replaced either way, so this
changes only what is reported. An older file revision is still skipped before anything, on every route. A
`RarSession` test run checks the password first under every mode.

The order on every route (`extract::run*`, `RarSession::extract_selected` and `extract_selected_controlled`, a
progressive session) is: (1) under `VerifyFirst` only, the password; (2) the overwrite decision: under
`Overwrite::Skip` (and `RarOverwriteMode::Skip` on the controlled route) a link member whose target already exists,
whatever is there (a file, a folder, a symbolic link an earlier run placed), is reported `Skipped(ExistingTarget)`
and nothing else about it is checked, as UnRAR 7.30's `unrar x -o- -ppw` over an earlier run's output is "All OK";
(3) for a link that will be placed, every link check (a target that leaves the destination, a hard link or copy of a
file the run didn't extract, the path checks, protected paths, `replace_placed_links`), then under `Verify` the
password, then the placing. A skipped member places and touches nothing, so it needs none of the checks in (3).
Under `Overwrite::Skip` a symbolic link at a member's target (any member's, not just a link's) is skipped as an
existing target the same way, rather than refused as `RarPolicyReason::Symlink`: nothing is written through it or
over it. A symbolic link in a folder above the target is still refused.

With `PlaceUnverified`, the password isn't checked for such a member (no key is derived): with a wrong password,
with none, or with no check value, the link is placed (or passes a test) and reported as any placed link is,
`RarOutcome::Verified`, with the password evidence `RarPasswordEvidence::Unverified` in its checks, so a caller can
tell it from a verified link (a progressive session reports `MemberOutcome::Verified`/`Tested`, which carries no
password evidence; a caller that set the option knows an encrypted link there went unchecked). Every other link check
still applies: a target that leaves the destination, a hard link or copy of a file the run didn't extract,
protected paths, `replace_placed_links` and the overwrite decision. RAR 4.x symbolic links (whose target is their
encrypted data) and members with data still need their password.

What 7-Zip 26.06 (`7zz`, macOS arm64) does with such archives:

| archive | `x -p<wrong>` | `x` (no `-p`) | `t -p<wrong>` |
|---|---|---|---|
| symlinks and a junction with a check value | links created, exit 0, "Everything is Ok" | same | "ERROR: Wrong password" per link, exit 2 |
| the same without a check value | links created, exit 0 | same | exit 0 |
| hard link and file copy | hard link created; copy "Unsupported Method", exit 2 | same | exit 0 |

So `x` reports no error for an encrypted link under a wrong password or none, and `PlaceUnverified` matches it. `t`
does check a check value it has (a wrong password is an error there, and with no `-p` it asks for one), which
`PlaceUnverified` doesn't mirror: a test passes those links too, with `RarPasswordEvidence::Unverified`.

## 7z wrong passwords: how the member failed

7z keeps no password check value, so a wrong password shows by its effect, and 7-Zip words the two effects
differently. A member's `SevenZipError::WrongPassword { failure }` now says which (`failure: None` is the run-level
failure for encrypted headers):

| folder | 7-Zip 26.06 `t -pwrong` | `failure` | `Summary::errors` line |
|---|---|---|---|
| compressed (LZMA, LZMA2, ...) under 7zAES: `aes.7z`, `*_wrongpw.7z` | `Data Error in encrypted file. Wrong password?` | `Some(EncryptedFailure::DataError)` | `<name>: data error in encrypted file: wrong password?` |
| Copy (or filters only) under 7zAES: `aes_copy.7z` | `CRC Failed in encrypted file. Wrong password?` | `Some(EncryptedFailure::CrcFailed)` | `<name>: CRC failed in encrypted file: wrong password?` |

The first sign in a folder decides for every later member of it. On the checked dispatcher the member's error is
`ReadFault::PasswordCheckFailed { cipher: CipherKind::Aes, seven_zip: Some(failure) }`; ZIP's own password failures
have `seven_zip: None`. `EncryptedFailure::seven_zip_message()` returns 7-Zip's text.

## Starting from a later RAR volume

UnRAR 7.30 `x`/`t` given a later volume (`multi.part2.rar`, `name.r00`) whose first member continues from an earlier
one starts over at the set's first volume when every volume back to it exists and opens, and extracts everything;
with a volume missing in between it extracts what starts in the given and later volumes and reports the continued
member as needing a previous volume (`RarSkipReason::MissingStart`). The whole-archive runners (`extract::run`,
`run_rar_with_outcomes` and the dispatchers) do it with `Options::restart_from_first_volume`, and a `RarSession` when
opened with `RarSessionOptions::restart_from_first_volume`. Both are off by default: the run starts at the volume given
and walks forward only, as 7-Zip 26.06 does (`7z x multi.part2.rar` reports file2 as a data error, extracts file3 and
never opens part1). With the session option, `RarSession::restarted_from()` then names the volume it started at
(None when it started at the one given). A selection by listing position (`MemberRef::ordinal`) counts from the
volume given, as UnRAR's listing of that volume does; a session restarted at the first volume lists from there.

## `keep_broken`: a failed file keeps what was written

By default a file whose extraction fails is removed, so a later run never takes it for finished. With
`Options::keep_broken`, as 7-Zip 26.06 `x`/`e` and UnRAR 7.30 `-kb` do, it stays with what was written (cut to that
length) and its times set, and the member is still reported failed:

| Runner | Kept | Checked against 7-Zip 26.06 |
| --- | --- | --- |
| RAR | a CRC or BLAKE2sp mismatch, a missing volume, a decoder or size failure, once the file was placed (empty when nothing was written yet) | `r5misc.rar` `blake.bin` (CRC Failed), `multi_broken.part1.rar` `file2.txt` (missing volume: empty), `r5solid.rar` (Data Error: both empty) |
| ZIP | a missing or truncated volume, a CRC or data failure; the bytes before the cut are written first, and a streamed member cut off before its descriptor is read to the cut | `s.zip.001` / `streamed.zip.001` `c.bin` (Unexpected end of data: the 11,832 bytes of the first piece); `-pwrong aes.zip` / `crypto.zip` (every file empty) |
| ZIP (checked route: a single-file `.zip` through `run_with_policy`) | a member failing on its own data (a wrong password, a CRC, a cut), published under every check a verified file passes except the read's completion, at the length written | `-pwrong aes.zip` / `crypto.zip` (every file empty) |
| RAR (`RarSession::extract_selected` and `extract_selected_controlled`) | a member failing on its own data, published as a verified one would be (every recheck, hook and overwrite decision alike) | UnRAR `-kb` |
| 7z | a member CRC failure, including a wrong password shown by the CRC; a decode failure ("Data Error") is not kept, as 7-Zip keeps none | `-pwrong encrypted_files.7z`: `baz.txt` kept, `foo.txt` not |
| RAR (persistent-partial sessions, `ProgressiveSession::new_partial`) | a stored member failing its final CRC32 or BLAKE2sp that the session doesn't turn into a `DeclaredBad` hole (a member in one part, say; an encrypted part failing its own check still ends the session): its finish is committed with every byte written, `MemberFinished` reports `PersistentComplete` with `Verdict::Bad` (no archive metadata applied), and the session goes on with the next member instead of ending | (no reference tool has persistent output; `docs/persistent-partials.md`, "Damaged members") |

Not kept: links, and a failure writing the output (that stops the run). Whatever the option, a 7z member that fails
before anything of it is kept no longer leaves the folders its placing created (`-pwrong aes.7z` leaves no empty
`text/`, as 7-Zip leaves none). A RAR member whose filter is unsupported is
kept empty; 7-Zip writes its data unfiltered (`generic_delta_padding_mutation.rar`), which zipfast does with
`unsupported_filters` (below).

## `attempt_continued_members`: a member continued from an earlier volume

A RAR run started at a later volume meets a member whose start is in an earlier one. By default it is passed over as
lacking its start (`RarSkipReason::MissingStart`). With `Options::attempt_continued_members`, as 7-Zip 26.06 `x` does,
it is extracted from what this volume holds and fails: a stored member writes the bytes it has and fails its checksum
("CRC Failed": `win-oldvol.r00` `split.bin`), a compressed one fails without decoding ("Data Error":
`multi.part2.rar` `file2.txt`). With `keep_broken` the file stays, matching 7-Zip's tree; the run's later members come
out as usual. (`restart_from_first_volume`, UnRAR's behaviour, goes back for the start instead.)

## `salvage_truncated_zip`: a ZIP cut short, read from its local headers

A single ZIP file cut short (`head -c 30000` of an archive holding one 50,000-byte deflated member) has lost its
central directory and end record. By default zipfast refuses it as not a ZIP archive (`ReadFault::CheckedFormat`,
`Error::NotAnArchive` from `extract::run`), because the checked route needs the central directory. 7-Zip 26.06 walks
the local headers from the start instead: it extracts what it can, says "Unexpected end of archive" and exits 2, and
`7zz x` keeps 29,955 bytes of the cut member.

With `Options::salvage_truncated_zip`, when the checked route finds no end record (and nothing else went wrong) in one
file that starts with a local header (or the spanning marker before one), and is not a split or spanned set, the file
is read by walking its local headers (`LegacyRoute::TruncatedZip`, the walk byte-split sets cut short already use):

- the members whose local headers lie before the cut are tested or extracted;
- the one the cut reaches fails as `archive is truncated` (not "missing volume"), and keeps what decoded with
  `keep_broken`; without it the partial file is removed;
- the run then reports `archive is truncated` as a `LegacyError`, as a byte-split set cut short reports its missing
  piece.

Events come as for other legacy runs (`LegacyDiagnostic`, `LegacyError`). An archive whose end record is found is read
on the checked route as ever, option or not. `extract::run` honours the option too, and
`zip::list_detailed_with_options` lists such a file (`Listing::truncated`, `Listing::unexpected_end`). The other
listings (`inspect_projected_cancelable`, `zipfast l`) take no `Options` and still refuse it; a `SelectedEntry` reads
it under `SelectOptions::damaged_input` `DamagedInput::SevenZip` ([Cut members in 7z mode](#cut-members-in-7z-mode)).
Under `DamagedInput::SevenZip` with `keep_broken`, the member the cut reaches is kept as 7-Zip keeps it (see there).
`tests/zip_salvage_truncated.rs` checks each point.

## `damaged_input`: RAR archives with damaged headers

`DamagedInput::Refuse` (the default) fails a RAR 4.x or RAR 5.0 run, listing or catalogue at the first header that
fails its checksum or doesn't parse, as before. `DamagedInput::Salvage` reads on the way UnRAR 7.30 does, and
`DamagedInput::Resync` also looks past an unreadable header. Whatever was read past comes back as `HeaderDamage`
records (volume, offset, `HeaderDamageKind`, the member name when the header parsed, where reading resumed), so a
caller can warn and exit as the tools do: UnRAR prints "Corrupt header is found" / "NAME - the file header is
corrupt" and exits 3, 7-Zip prints "Headers Error" (or "Unexpected end of archive") and exits 2.

What UnRAR 7.30 (`x`, `t`, `l`) does, from archives with one byte changed, cut short or with bytes inserted, and what
`Salvage` does:

| damage | UnRAR 7.30 | 7-Zip 26.06 | `Salvage` |
|---|---|---|---|
| a file header fails its checksum but parses (a CRC byte, or its name, changed) | "the file header is corrupt"; the member is listed and extracted as the header reads (a changed name is the name written), its data checksum deciding; the rest follows; exit 3 | "Headers Error", stops there, exit 2 | the same as UnRAR: `ChecksumMismatch` with the name, the member listed and extracted as read |
| the main header fails its checksum | "Main archive header is corrupt", reads on | "Headers Error" | `ChecksumMismatch`, reads on |
| a RAR 4.x block's type byte changed (checksum fails, type unknown) | the block is passed over by its size, the rest extracted | "Headers Error" | `ChecksumMismatch`, passed over by its size |
| a header that can't be read (size field changed, garbage inserted before it) | "Corrupt header is found" or "Unexpected end of archive", nothing after it is read, exit 3 | "Headers Error", stops | `Unreadable` (or `UnexpectedEnd`), the rest of the volume passed over, what came before stands |
| the volume ends inside a file header's data (the header whole) | lists the member with its declared sizes; extracts it from the bytes there, reporting it OK when its checksum passes and "checksum error" (file removed, kept with `-kb`) when not; "Unexpected end of archive", exit 1 or 3 | lists it; "Data Error", a 0-byte file (stored data: the bytes there), exit 2 | as UnRAR: listed with its declared sizes, `UnexpectedEnd` with the name and `cut: Some(HeaderCut::Data { present })`; decoded as UnRAR decodes it (zeros read past the end), its checks deciding, in the runner and a `RarSession` alike (`keep_broken` keeps a failed one with UnRAR's bytes; a session fails it as `TruncatedData`) |
| the volume ends inside a RAR 4.x file header (at least its 7 base bytes there) | lists an entry with the fields that are there (a number not wholly there is 0, and the next field is read from its bytes) and what of the name is there (possibly empty); "NAME - the file header is corrupt", exit 3; extracting it fails, `-kb` keeping a file under that name with what decodes from no data (empty, mostly) | lists nothing | as UnRAR: listed so, `UnexpectedEnd` with `cut: Some(HeaderCut::Header)`; extracting it fails (`TruncatedHeader`); a `RarSession` with `keep_broken` keeps UnRAR's file (the runner writes nothing) |
| a later volume cut inside its main header (its signature whole), or ending where it starts | "Main archive header is corrupt", "Unexpected end of archive"; goes on to the next volume | | as UnRAR in a `RarSession`: `UnexpectedEnd`, the set read on from the next volume |
| a later volume whose first header (the next part of a split member) can't be read, is cut short, or isn't there | the split member ends where its data in the volume before did, decoded as a member cut short (zeros read on; "checksum error", kept with `-kb`); nothing of a later volume is joined to it, and the members after it are extracted | | as UnRAR in a `RarSession`: the member fails as `TruncatedData`, decoded so; its part in a later volume is an orphan continuation |
| the volume ends inside any other header, a service header's data, or a RAR 5.0 file header | "Unexpected end of archive" | "Unexpected end of archive" | `UnexpectedEnd`, the volume ends there |
| a RAR 5.0 volume without its end header | no message | "Unexpected end of archive", exit 2 | `UnexpectedEnd` at the volume's length |
| only a member's data damaged | "checksum error", the rest extracted | "CRC Failed" | as before, with any `damaged_input`: the member fails, nothing is recorded as header damage |
| a RAR 4.x archive cut inside its main header | "Main archive header is corrupt", lists "0 files" (`Details: RAR 1.5`) | | opens with no members, `UnexpectedEnd` |

Neither tool looks past an unreadable header for the next one. `Resync` does, for callers (RustyGet) that would rather
recover the members after a damaged stretch, such as a hole still waiting for repair, garbage between blocks, or the
rest of a member's compressed data after its header was hit: from the byte after the unreadable header it searches the
rest of the volume for a file, service or end header (never a main header) whose fixed fields are plausible (RAR 5.0:
a one-byte flags field, a file or service header of at most 8 KiB, an end header of at most 32 bytes; RAR 4.x: a
known host, unpack version and method, and a name that fits) and whose checksum passes, and reads on from there
(`HeaderDamage::resumed_at`). Under `Resync` a damaged header of an unknown type is unreadable too, rather than passed
over by the size it claims, so the search starts from it. Each search is one forward pass, read in chunks from 64 bytes
doubling to 1 MiB; all the searches in a volume together may read and checksum at most 16 times the volume's length
plus 1 MiB, so a volume stays linear whatever its bytes are, and megabytes of random (compressed-looking) data are
crossed well within that. Past the bound, or when a `RarSession` catalogue's read budget (`RarCatalogueLimits::
read_bytes`) has no room left, the search gives up and passes over the rest of the volume rather than fail. A RAR 4.x
header checksum is 16 bits, so in a long damaged stretch a resync can land on a false header: what it reads from it
fails its own checks (a member's data checksum, the next header's framing) and the search goes on. A whole-archive
run checks its `Cancellation` while it searches. Bytes passed over (an unreadable stretch, a resync) break a solid
archive's history: a solid member after them fails as lacking it (`RarFailure::SolidHistoryUnavailable`) until a
non-solid member starts a new history, in the whole-archive runners and in `RarSession` alike.

Encrypted headers (`-hp`) are never salvaged, by either choice: there a failed checksum is how a wrong password shows.
A RAR 5.0 encryption header that fails its checksum is never read as it stands either (its salt and KDF parameters
would make every later header look like a wrong password): it is an unreadable header. A damage record keeps at most
1 KiB of a member's name.
A member whose data fails its checksum fails as before (`keep_broken` keeps what was written).

Where it applies:

- the whole-archive RAR runners (`extract::run`, `run_with_password`, `run_rar_with_outcomes`, and `run_with_policy`
  / `run_with_zip_policy` through the legacy route): `Summary::damaged_headers`, `RarRunSummary::damaged_headers`, and
  `ZipRunReport::damaged_headers()` (a count; each record is also sent as a `LegacyDiagnostic` line);
- listing: `extract::list_detailed_with_options` (`Listing::damaged_headers`, `Listing::headers_damaged()`, and
  `Listing::unexpected_end()` for `UnexpectedEnd`), with the listing signals below;
- `RarSession`, through `RarSessionOptions::damaged_input`: the catalogue reads past the damage, its members list and
  extract (`extract_selected`, `extract_selected_controlled`, printing) as any other, and
  `RarArchiveMetadata::damaged_headers()` says what was read past;
- `Volume::open_damaged` and `Volume::take_damage` for callers walking blocks themselves;
- progressive sessions (`ProgressiveSession::new`, `from_sealed_memory`), through `ProgressiveOptions::extract`: each
  damaged header is a `ProgressiveEvent::HeaderDamaged { volume, damage }`, delivered before anything read from that
  header (so just before the `MemberStarted` of a member whose header failed its checksum). See "Damaged headers in a
  progressive session" below.

Persistent-partial sessions (`ProgressiveSession::new_partial`) honour it too, with the same events and hole rules; a
member read from a damaged header, or after one, is bound to its header's position so that a restart over the same
bytes, or over a header repaired since, finds it again (`docs/persistent-partials.md`, "Damaged headers"). Listings
that take no `Options` (`extract::list`, `list_detailed`, `inspect*`) refuse it too. The CLI takes `--salvage` and
`--resync` (for `l`, `t`, `x`, `e`; a listing of anything but RAR stays as it is), prints each damaged header and a warning, and exits 1.
`tests/rar_salvage.rs` checks each point.

### Members the volume ends inside of, and listing signals

A member whose header or data the end of the volume cuts short is listed under `Salvage` and `Resync` as the tools
list it. Its header says how (`FileHeader::cut`, `RarHeader::cut()`, `RarMember::cut()`), and so does its
`UnexpectedEnd` record (`HeaderDamage::cut`), reported once (a RAR 5.0 volume cut so has no second record for its
missing end header):

- `HeaderCut::Data { present }`: the header is whole, only `present` bytes of its data are there. UnRAR 7.30 and
  7-Zip 26.06 both list it with its declared sizes, and so does zipfast (`Entry::packed`, `RarMember::packed_size()`;
  a `RarPart` holds the bytes there). Extracting, testing or printing it decodes it as UnRAR does, reading on past
  the end as zeros ([A RAR archive cut short inside a member's data](#a-rar-archive-cut-short-inside-a-members-data)),
  and the member's checks decide on those bytes, as UnRAR's do: one whose checksum passes (a compressed stream whose
  last bytes it didn't need) is good, and the archive still ends unexpectedly (its `UnexpectedEnd` record; UnRAR:
  "Unexpected end of archive", exit 1); the rest fail (UnRAR: "checksum error", exit 3), `keep_broken` keeping what
  `unrar x -kb` keeps. The whole-archive runner and a `RarSession` agree on every member: a session reports a failed
  one as `TruncatedData`. Nothing continues it from a later volume, as UnRAR joins nothing to it: its part there is
  one without a start (`RarSkipReason::MissingStart` in the runner). 7-Zip reports a Data Error and leaves a 0-byte
  file whatever the checksum says (for stored data, the bytes there); a caller showing 7-Zip's outcome maps the
  member's `UnexpectedEnd` record to that. A `SelectedEntry` (`7z x -so`) takes no `DamagedInput` and reads as
  under `Refuse`: the volume fails to open as truncated, so it never reads or joins such a member.
  An encrypted member cut short inside a 16-byte cipher block is decoded the same way: UnRAR 7.30 (RAR 5.0 `-p` and
  RAR 3.x encryption, compressed or stored) decrypts the whole blocks and hands the bytes of the block cut short on
  undecrypted, to the decoder or, stored, to the file, then reads zeros; its checks decide, so it fails ("Checksum
  error in the encrypted file"), `keep_broken` keeping those bytes. The runner and a session do the same, rather
  than failing an incomplete cipher block before decoding. What follows the last whole block (and the zeros after
  the data of any member cut short) decodes as UnRAR decodes it, without the checks real data meets
  (`Rar4Decoder::set_lenient`, `Unpacker::set_lenient`): a code-length run stops at the table's end and one
  repeating the length before the first repeats 0; a prefix code that overfills or underfills the code space still
  decodes (canonical codes counted from 0 for each length whether or not they fit; a window past every code takes
  the longest length; a place past the alphabet reads the first place, one past the symbols there are reads symbol
  0); a RAR 3.x match reaching before what was decoded (or with no distance yet) copies zeros and none runs past the
  member's size; a RAR 5.0 block's last symbol may run past its end. Checked against `unrar p` at the last 60 cuts
  of each of the 16 `rar-long-password/*-p-*` archives (960 cuts, RAR 5.0 and RAR 3.x, examples in
  `tests/emit_cut_archive.rs`): all match but one, `u4-p-e.rar` cut 14 bytes into its data, where every byte is
  undecrypted and reads as a PPMd block, and UnRAR prints one character more than zipfast (the PPMd stop rule
  above). Both fail the member.
- `HeaderCut::Header`: a RAR 4.x file header cut short, with at least the 7 bytes every header starts with. UnRAR
  7.30 reads its fields in order from the bytes there: a number (1, 2 or 4 bytes) not wholly there reads as 0 and
  is not stepped over, so the next field is read from its bytes (`latest_winrar.rar` cut 13 bytes into `1.txt`'s
  header lists packed size 17, size 0 and host OS "BeOS", the first byte of the unpacked size); a byte string (the
  name, the salt, an extended time's fraction bytes) takes what of it is there and ends the bytes there. Its name is
  what it read up to a NUL (empty when none; one space when the cut falls inside the attributes field, whose first
  byte is 0x20). zipfast reads it the same way (`FileHeader` fields, `RarHeader`, `RarMember`, `Entry`) and fails it
  on extraction (`TruncatedHeader`; a `RarSession` member carries it as its `payload_issue`). `unrar x -kb` still
  writes a file under that name, holding what UnRAR decodes from no data (zeros read past the end): nothing for a
  RAR 2.9 member, two bytes for `readme_154_normal.rar`'s RAR 1.5 `README.md` cut a byte before its header's end;
  `unrar p` prints the same. A `RarSession` decodes it so too (testing, printing under `Emit`, extracting), always
  failing it, and `keep_broken` keeps that file; not one without a name, a folder or a RAR 4.x symbolic link, nor
  one whose fields name a version or method it can't unpack. The whole-archive runner writes nothing of it. 7-Zip
  lists nothing: a caller showing 7-Zip's listing leaves out a `Header` cut, which is always the last member of its
  volume. A continuation header cut short continues nothing (see the next paragraph). `Salvage` only: under `Resync`
  a header the end seems to cut short is as likely one whose size field is damaged, and the rest of the volume is
  searched past it instead (a header truly cut short ends the volume there, as before).

A split member's next part is the first header UnRAR 7.30 reads in the next volume. When that volume's main header
can't be read or is cut short (its signature whole), when its first header can't be read or is cut short, or when it
holds no header, UnRAR ends the member where its data in the volume before ended, decodes it as a member cut short
(zeros read on: `rar4-volumes/multi.part2.rar` cut anywhere before `file2.txt`'s data leaves 6,238 bytes of it, where
a missing volume leaves 6,198), and goes on to the next volume, whose part of the member it joins to nothing, and
extracts the members after it. A `RarSession` under `Salvage` does the same: the member fails as `TruncatedData`
and is decoded so, its later part is an orphan continuation, and the catalogue reads on past a later volume whose
main header can't be read. Not matched: a RAR 4.x continuation header cut inside its packed size (read as 0) whose
flags say another part follows, which UnRAR takes as an empty part and continues from the volume after; a later
volume cut inside its signature, where UnRAR stops with "Bad archive" (the catalogue fails to open); and RAR 5.0
compressed members, whose decoded tail can be a few bytes short of UnRAR's (as below). The whole-archive runner
joins as before.

Every other header the end cuts short (a RAR 5.0 header, a service header or its data, fewer than 7 bytes of a RAR 4.x
header) ends the volume as before. Progressive sessions don't read a cut member: they wait for bytes still to come,
and once the source is sealed report the cut as `UnexpectedEnd` without its name. Sweeps over every cut of RAR 4.x
and RAR 5.0 archives (compressed, solid, with links, quick open and recovery records) list the same members as UnRAR
7.30 and 7-Zip 26.06 under `Salvage`, the RAR 4.x header cut aside for 7-Zip; no cut RAR 5.0 archive was found where
7-Zip lists fewer members than zipfast.

`extract::list_detailed_with_options` under `Salvage` and `Resync` also reports, without failing the listing:

- a missing volume: `Listing::missing_volume` names the volume the set says comes next, and `entries` holds the
  members up to it, one split into it listed with its declared sizes (7-Zip 26.06: "ERROR = Missing volume : NAME",
  exit 2; UnRAR 7.30 `l -v` / `lt -v`: "Cannot find volume NAME"; `unrar l` lists one volume and says nothing).
  `Listing::unexpected_end()` is true. Under `Refuse` the listing fails with `Error::MissingVolume`, as before.
  `RarSession` reports it with any choice (`RarArchiveMetadata::missing_volume()`).
- a damaged archive comment: `Listing::damaged_comments` lists each volume whose `CMT` comment fails its CRC or
  doesn't decode (`Listing::comment_damaged()`). UnRAR 7.30 prints "ERROR: Corrupt CMT data block" and "The archive
  comment is corrupt" and exits 3, still listing the archive; `unrar t` counts it as an error. 7-Zip 26.06 doesn't
  read RAR 4.x comments. A comment zipfast doesn't read (encrypted, split, over 1 MiB, compressed RAR 5.0) isn't
  judged, and a RAR 2.x comment embedded in the main header is read only by `RarSession::comment`, which fails with
  `RarFailure::Integrity` for any damaged comment, with any choice.

`tests/rar_listing_signals.rs` checks each point.

### Damaged headers in a progressive session

A progressive session reads bytes as its source delivers them, and a range that is missing now may be filled later
(an article fetched again, PAR2 repair, another copy). So only bytes the source has delivered are ever judged damaged:

- A header the source has not delivered yet (`RangeRead::NotYet`, or a volume not there yet) is waited on, as under
  `Refuse`; it is never damage. When it arrives it is read as any other header.
- A header inside a range the source answers as a `Hole` is not damage either: the session stops with `HeaderHole`, as
  under `Refuse`, since the bytes may yet be repaired. Run the session again once they are.
- A resync never searches across a `Hole`: the next header may be inside it, so the search stops with `HeaderHole`.
  On a source whose end isn't known yet (`GrowingFileVolumes`) a search that has not found a header waits for more
  bytes, as reading a header does.
- Only a header whose bytes were delivered and are wrong (a checksum that fails, fields that don't parse, a header or
  data running past the volume's known end) is salvaged, exactly as the whole-archive runners do: the same members,
  the same bytes and the same `HeaderDamage` records (`volume` is the volume's name as the session asked for it).

Under salvage the session takes the volume's length from the source (`SourceInfo::length`, unless it is
`Advertised(u64::MAX)`), so a header or data running past it is a volume cut short (`UnexpectedEnd`). The rest of a
damaged volume is passed over as in the whole-archive runners: a volume set goes on with its next volume (a sealed set,
or a declared last volume, may end there), anything else ends. A folder whose damaged header claims data is created and
its data passed over. A resync's work is bounded as the whole-archive one's, by 16 times the furthest offset read in
the volume plus 1 MiB, and it charges its window (at most a chunk and one candidate header) to `MetadataBytes`. Bytes
passed over break a solid archive's history: the next solid member stops with `SolidHistoryUnavailable`.
`tests/progressive_salvage.rs` checks each point.
## `unsupported_filters`: a RAR 3.x/4.x member using a VM filter zipfast doesn't run

RAR 3.x/4.x carries filters as programs for its virtual machine. zipfast runs the standard ones (E8, E8E9, ITANIUM,
DELTA, RGB, AUDIO), recognised by their program's length and CRC-32; any other program is unsupported. By default
(`UnsupportedFilters::Fail`) such a member fails as `RarFailure::Unsupported(RarUnsupported::Rar4Feature("VM/filter
payload"))` and nothing of it is written (`keep_broken` keeps it empty).

7-Zip 26.06 decodes the member anyway and writes each block such a program filters as decoded, unfiltered; the
standard filters in the same member still apply. With `UnsupportedFilters::WriteUnfiltered` zipfast does the same:

| `generic_delta_padding_mutation.rar` | 7-Zip 26.06 | zipfast, `WriteUnfiltered` |
| --- | --- | --- |
| `7z x` / `7z e` | "ERROR: Unsupported Method : itanium_synthetic_bundles.bin", exit 2, the 1 MiB file written (SHA-256 `aff2543c…76c5`) with its time | the same file, with its time; the member reported failed with `RarFailure::Unsupported(RarUnsupported::FilterWrittenUnfiltered)` |
| `7z t` | the same error, exit 2 | the same failure, nothing written |
| `7z x -so` | the same error, exit 2, the same bytes streamed | `SelectedEntry` with `SelectOptions::unverified_output(UnverifiedOutput::Emit)`: the same bytes to the sink, then an `UnverifiedWritten` error (see `unverified_output` below) |

The member's checksum is not checked (the unfiltered data can't match it), so the failure says the file is written
but unverified: a caller imitating 7-Zip prints "Unsupported Method" and exits 2. It reaches every report a RAR run
makes: a line in `Summary::errors` ("unsupported method: VM filter, written unfiltered"), `RarOutcome::Failed` in
`run_rar_with_outcomes` and `RarSession` extraction events. Only a member a block of which was actually written
unfiltered gets it.

In a solid stream the following members decode as usual, since RAR 3.x filters act on the output and never on the
history the stream goes on from. 7-Zip agrees: with one of `tiny_e8e9.exe`'s two filter programs in
`solid_e8_filter_member_offset.rar` changed (its check byte still holding) and a third member continuing the stream,
it reports only `tiny_e8e9.exe` and writes the third member whole. A program whose check byte (the XOR of its other
bytes) doesn't hold is damaged data: 7-Zip reports "Data Error", and with `WriteUnfiltered` zipfast fails the member as
corrupt data, writing nothing (by default it fails as unsupported, as before).

Honoured by the whole-archive runners (`extract::run`, `run_with_password`, `run_rar_with_outcomes` and the
dispatchers) and by `RarSession::extract_selected` and `extract_selected_controlled`, where the file is published as
a verified one would be (every recheck and hook alike). `RarSession` test and print runs, progressive and
persistent-partial sessions and `FeedDecoder` take no such choice (progressive sessions have no outcome for a member
written but unverified) and fail the member as unsupported; `SelectedEntry` writes it unfiltered under
`SelectOptions::unverified_output` (below). `tests/rar_unsupported_filters.rs`
checks each point.

## `unverified_output`: the bytes of a member that fails

UnRAR and 7-Zip hand over what they decoded of a member before it failed; zipfast by default doesn't (a printed or
streamed member shows only once verified, and `keep_broken` keeps a RAR member cut off by a missing volume empty, as
7-Zip `x` does). `UnverifiedOutput::Emit` does as the tools do. The member is still reported failed with the failure
it had (a missing volume, a checksum, a data error), and a sign says its bytes went out unverified, so a caller prints
the tool's error and exits as it would (UnRAR: exit 3 or 6; 7-Zip: exit 2). `UnverifiedOutput::Withhold`, the
default, changes nothing.

| field | route | under `Emit` | sign |
| --- | --- | --- | --- |
| `Options::unverified_output` | `extract::run`, `run_with_password`, `run_rar_with_outcomes`, the dispatchers | with `keep_broken`, a RAR member cut off by a missing volume keeps every byte UnRAR 7.30 `x -kb` keeps (without `keep_broken` it is removed, as `unrar x` removes it) | the member's usual failure ("missing volume") |
| `Options::unverified_output` | `RarSession::extract_selected`, `extract_selected_controlled` | with `keep_broken`, the same member is written and kept (by default a session doesn't write it at all); one an archive cut short ends inside (under `DamagedInput::Salvage`) is decoded, written and checked whatever this says | `RarOutcome::Failed` with `RarFailure::MissingVolume` or `MissingSplitContinuation` |
| `Options::unverified_output` | persistent-partial sessions (`ProgressiveSession::new_partial`) | with `keep_broken`, a stored member cut off by a missing volume or a set truncated inside it keeps the bytes already written (as ever) and is reported before the session's failure | `MemberFinished` with `MemberOutcome::PersistentUnverified { missing, .. }`, then the session's `MissingVolume` or `Truncated` |
| `RarPrintOptions::unverified_output` | `RarSession::print_selected` (`unrar p`) | a member failing on its own data (checksum, decoder error, missing volume, a wrong RAR 3.x password shown by its checksum) has what was decoded of it printed; one cut off by a missing volume, or by the end of an archive cut short (under `DamagedInput::Salvage`), is decoded from the data there | `RarOutcome::Failed`, and `RarEntryOutcome::unverified_bytes = Some(n)` |
| `SevenZipPrintOptions::unverified_output` | `sevenzip::print_selected_with_options` (`7z x -so`) | a 7z member failing on its data has what 7-Zip 26.06 streams of it printed | its line in `Summary::errors`, and an `UnverifiedMember { index, name, bytes }` in `Summary::unverified` |
| `SelectOptions::unverified_output` | `SelectedEntry` (`open_cancelable_with_options`, `open_cancelable_with_zip_limit_and_options`), 7z and RAR | 7z: as `print_selected_with_options`; a member cut short under `SelectOptions::damaged_input` `SevenZip`: what 7-Zip streams of it ([Cut members in 7z mode](#cut-members-in-7z-mode)); RAR 3.x/4.x: a VM filter zipfast doesn't run leaves its block unfiltered (as `UnsupportedFilters::WriteUnfiltered`); other formats already stream as they decode | `read` fails with an `Error::Io` carrying `UnverifiedWritten { bytes, cause }` (`UnverifiedWritten::of`); `cause` is the failure without `Emit`, `Error::Unsupported(UNFILTERED_SELECTED)` for a RAR member written unfiltered |

`SelectOptions::from(&options)` copies `Options::unverified_output`.

### A RAR member cut off by a missing volume

UnRAR 7.30 decodes what the volumes there hold, but not to the last bit. From `multi_broken.part1.rar`, two RAR 3.00
sets and `text.rar` made into a cut-off first volume at 47 places (`tests/fixtures/unverified-output/README.md`):

- RAR 3.x/4.x (LZ): an LZ token whose first bit lies in the last 30 bytes of the data there is not decoded, nor
  anything after it. In a PPMd block or a RAR 1.5/2.0 stream every byte decoded is handed over (not checked against
  UnRAR).
- RAR 5.0: a symbol starting in the last 128 bits of the data there is not decoded; a block of which fewer than 1,024
  bytes (header included) are there is not decoded at all, and then the last symbols of the block before, within
  128 bits of the data's end, are left out too. `RarSession` decodes a member it knows is cut off on the calling
  thread whatever its thread settings. The whole-archive run finds the cut only at the missing volume, so under
  `Emit` its decode workers mark where the symbols in the last 128 bits of each block start, and the calling thread
  notes the output before each as it applies their tokens: a big member (or any, with `parallel_min` 0) cut just
  past a block gives UnRAR's bytes too.

| first volume alone | `unrar p` / `x -kb` | `Withhold` + `keep_broken` | `Emit` + `keep_broken`, `RarPrintOptions` `Emit` |
| --- | --- | --- | --- |
| `multi_broken.part1.rar` `file2.txt` | 6,198 bytes | empty (7-Zip `x`) | the same 6,198 bytes |
| `multivol_newnaming_rar300.part01.rar` | 53,664 bytes | the 32 KiB flushed before the volume was missed | the same 53,664 bytes |
| `r5-partial.part1.rar` (RAR 5.0) | 55,043 bytes | the whole blocks written | the same 55,043 bytes |

`7z x -so` on such a member: 7-Zip 26.06 streams nothing of a compressed RAR 3.x/4.x one and decodes a RAR 5.0 one to
the end of the data (55,084 bytes for `r5-partial`). Under `DamagedInput::SevenZip` with `Emit` the runner keeps
nothing of a compressed RAR 3.x/4.x member either, as `7z x`; a RAR 5.0 one keeps UnRAR's bytes
([Cut members in 7z mode](#cut-members-in-7z-mode)).

### A RAR archive cut short inside a member's data

UnRAR 7.30 `p` and `x -kb` ("Unexpected end of archive", exit 3) hand over the members before the cut and then what
they decode of the member cut short. Unlike at a missing volume, they read on past the end as though zeros followed:
every code starting before the byte after the data decodes, one straddling the end over that fill, whatever the
codec (RAR 2.9 LZ and PPMd, RAR 1.5/2.0, RAR 5.0, a RAR 5.0 block however little of it is there). That is also what
UnRAR checks: `unrar t` and `x` report such a member OK when its checksum passes on those bytes (`latest_winrar.rar`
cut 6 or more bytes into `1.txt`'s 17 packed bytes) and "checksum error" when not (fewer than 6), the archive failing
"Unexpected end of archive" either way (exit 1, or 3 with the checksum error). `unrar x -kb` keeps the same bytes as
`unrar p` prints.

Under `DamagedInput::Salvage` a `RarSession` catalogue lists that member, with the data there, and the whole-archive
runner (`extract::run` and the routes sharing it) reads it, and both decode it so, whatever `UnverifiedOutput` says:
its checks decide on those bytes, `keep_broken` keeps a failed one with them (the runner and `extract_selected`
alike), a session reports it failed as `RarIntegrityReason::TruncatedData`, and `print_selected` prints a failed one
under `Emit` only (a verified one prints as any other). RAR 3.x/4.x decoding feeds zeros after the data, and a PPMd
or RAR 1.5/2.0 code starting past the byte after it is not decoded; a RAR 2.9 match there reaching before the
history copies zeros, as UnRAR's window holds (the "\0\0\0" ending `unrar p` prints of `rar4-volumes/multi.part1.rar`
cut inside `file2.txt`). For RAR 5.0 the length matches, but a symbol
straddling the end gives UnRAR bytes zeros don't, so the last few bytes can differ there. Such a member is decoded on
the calling thread (UnRAR's cut needs the last symbols of each block, which workers don't note). In a volume set UnRAR
then goes on to the members of the later volumes, and so do the runner and the session; the cut member's continuation
there is not joined to it. By default (`DamagedInput::Refuse`) such an archive still fails to open. A `SelectedEntry`
streams the bytes there as it decodes them, as before.

Checked against `unrar p` at consecutive cuts (`tests/fixtures/emit-cut-archive/README.md`): all 116 RAR 3.x/4.x
cuts (2.9 LZ, PPMd, 2.0 LZ) and the stored RAR 4.x and 5.0 cuts give UnRAR's bytes exactly; of 108 RAR 5.0 LZ cuts
(16 of them just past a block's start), 21 give its bytes, 72 more its length, and 15 are 1 to 3 bytes off.
`tests/emit_cut_archive.rs` checks 21 cuts through the session and the runner (on one thread and on four), and
`tests/rar_listing_signals.rs` checks UnRAR's verdict at each cut of `latest_winrar.rar`'s member.

7-Zip 26.06 `x` and `x -so` keep or print the stored data there and what they decode of a RAR 5.0 member (UnRAR's
length, different last bytes), and nothing of a compressed RAR 3.x/4.x member: `DamagedInput::SevenZip` does that
([Cut members in 7z mode](#cut-members-in-7z-mode)).

### 7z members under `7z x -so`

| case | 7-Zip 26.06 `x -so` (exit 2) | `Emit` |
| --- | --- | --- |
| a member failing its CRC (`copy_crc.7z`) | every byte decoded, "CRC Failed" | the same bytes |
| a data error in an LZMA stream (`lzma_bad.7z`, solid `solid_bad.7z`) | the bytes before the error, "Data Error" | the same bytes |
| a later member of a solid block an earlier one broke | nothing | nothing |
| a folder whose packed stream is cut short (`lzma_trunc.7z`) | the bytes decoded, "Data Error" | the same bytes |
| a wrong password, LZMA folder (`-pwrong enc.7z`) | nothing, "Data Error in encrypted file. Wrong password?" | nothing |
| a wrong password, Copy folder (`-pwrong enc_copy.7z`) | the decrypted garbage, "CRC Failed in encrypted file. Wrong password?" | the same bytes |

### A member carrying more than its declared size

A member whose data gives more bytes than its header declares fails its size check, and every reference mode stops
at the declared size: UnRAR 7.30 `x -kb` and `p` (exit 3, checksum error) and 7-Zip 26.06 `x` and `x -so` (exit 2,
"CRC Failed" or "Data Error") write exactly the declared bytes, for RAR 5.0 and RAR 4.x (stored, LZ, PPMd), 7z (Copy,
LZMA, LZMA2) and ZIP (stored, Deflate). zipfast does the same in every route: a file kept with `keep_broken` (RAR,
ZIP on both routes, 7z), `RarSession` extraction and printing under `Emit`, `sevenzip::print_selected_with_options`
and `SelectedEntry` under `Emit` (whose `UnverifiedWritten::bytes` is then the declared size). Without `keep_broken`
the file is removed as before; a `SelectedEntry` under `Withhold` streams as before.

| `tests/fixtures/declared-size` | member | declared | carried | every mode writes |
| --- | --- | --- | --- | --- |
| `r5-stored.rar`, `r4-stored.rar`, `zip-stored.zip` | stored | 1 | 60,000 | 1 byte |
| `r5-lz.rar` (`-m3`), `zip-deflate.zip` | compressed | 1,000 | 211,990 | 1,000 bytes |
| `r4-lz.rar` (RAR 2.9 LZ), `r4-ppmd.rar` (PPMd) | compressed | 100, 1,000 | 787, 98,304 | 100, 1,000 bytes |
| `7z-copy.7z`, `7z-lzma.7z`, `7z-lzma2.7z` | folder unpack size | 1,000 | 12,000 | 1,000 bytes |

`tests/declared_size.rs` checks each point, on the calling thread and on decode workers, and a stored RAR 5.0 member
declaring 1 byte and carrying 5,000,000.

Not covered: a Copy folder whose header gives fewer packed than unpacked bytes is refused as malformed headers
(7-Zip streams the packed bytes and reports "Data Error"); an LZMA2 folder big enough to be decoded on several threads
hands over only what its threads finished before the error. `tests/unverified_output.rs` checks each point against the
reference tools' output.


## Cut members in 7z mode

A member whose packed data an archive's end cuts short (a truncated file, a volume set missing a later volume) in
Prybar's 7z mode: `Options { keep_broken: true, damaged_input: DamagedInput::SevenZip, salvage_truncated_zip: true,
unverified_output: UnverifiedOutput::Emit, .. }`. 7-Zip 26.06 `7z x`, `7z e` and `7z x -so` hand over the same bytes
of it and report it ("ERROR: Data Error : NAME" and the like), say "Unexpected end of archive" and exit 2; `7z x` and
`e` leave a file, 0 bytes where nothing of it decodes. zipfast now does the same:

- `extract::run` (and the routes sharing it): under `DamagedInput::SevenZip` a RAR member the volume's end cuts short is
  listed with the data there (as under `Salvage`; a cut inside a header is not), and the members before it come out
  whole. The cut member is kept with what 7-Zip keeps and fails as `archive is truncated`. A ZIP member the cut
  reaches, under `salvage_truncated_zip` with `keep_broken` (and `DamagedInput::SevenZip`), is decoded as 7-Zip
  decodes it; without `SevenZip` it keeps the verified prefix it kept before.
- `RarSession::print_selected` with a session under `DamagedInput::SevenZip`: the same bytes under
  `RarPrintOptions::unverified_output` `Emit`, the member reported failed (`RarIntegrityReason::TruncatedData`);
  `Withhold` prints only the members before it.
- `SelectedEntry` with `SelectOptions::damaged_input(DamagedInput::SevenZip)` (`SelectOptions::from(&options)` copies
  it): a RAR member cut short opens, and a ZIP file whose end record is gone is read from its local headers (both
  opens). Under `SelectOptions::unverified_output` `Emit` the read streams 7-Zip's bytes and fails with
  `UnverifiedWritten { bytes, cause }`, `cause` being `archive is truncated`; under `Withhold` it fails with nothing
  of the cut member.

What 7-Zip 26.06 hands over of the member cut short (`tests/seven_zip_cut_member.rs` checks 50 cut archives and 3
volume sets against its output; fixtures and commands in `tests/fixtures/seven-zip-cut-member/README.md`):

| member | 7-Zip's error | what it keeps or prints | zipfast under 7z mode |
| --- | --- | --- | --- |
| a `.7z` cut short, or a split `.7z.00N` set missing a part | "Cannot open the file as [7z] archive", "Unexpected end of archive" | nothing (the headers are at the end) | the same: the archive doesn't open |
| ZIP, Store | CRC Failed | the bytes there | the same |
| ZIP, Deflate | Data Error | what decodes as though four 0xFF bytes followed the data | the same |
| ZIP, LZMA | Data Error | what decodes | the same, but a cut deep in the stream can be some bytes off (9,341 for 9,333) |
| ZIP, BZip2 | Data Error | nothing (0 bytes) | the same |
| ZIP, cut right after the local header | Data Error (Deflate), CRC Failed (Store) | 0 bytes | the same |
| ZIP, ZipCrypto, the 12-byte header not all there | E_FAIL : Unspecified error | 0 bytes | the same |
| ZIP, ZipCrypto, Deflate / Store | Data Error / CRC Failed "in encrypted file. Wrong password?" | the decrypted bytes decoded / the decrypted bytes past the header | the same |
| ZIP, WinZip AES, salt and verifier not all there | E_FAIL : Unspecified error | 0 bytes | the same |
| ZIP, WinZip AES, Deflate / Store | Data Error in encrypted file. Wrong password? / Unexpected end of data | the decrypted bytes decoded (no authentication code) / the decrypted bytes past salt and verifier | the same |
| ZIP, a streamed member cut before its data descriptor | Unexpected end of data (Store), Data Error (Deflate) | what is there, listed with no size | the same |
| ZIP, a later member's local header cut | (none for a member) | that member isn't listed | the same |
| RAR 3.x/4.x, compressed (2.9 LZ, PPMd, 2.0 LZ), solid or not | Data Error | 0 bytes | the same; it isn't decoded |
| RAR 3.x/4.x, stored | CRC Failed | the bytes there | the same |
| RAR 5.0, stored | Data Error | the bytes there | the same |
| RAR 5.0, compressed, encrypted or not | Data Error (encrypted: "in encrypted file. Wrong password?") | UnRAR's length, most of its bytes (+11 bytes at one cut) | UnRAR's bytes (as under `Salvage`): the last 10 to 20 bytes can differ from 7-Zip's |
| RAR, a later volume missing (`7z x first.rar`) | "ERROR = Missing volume", then Data Error | RAR 3.x/4.x compressed: 0 bytes; stored, encrypted: the whole AES blocks; RAR 5.0: decoded to the data's end | the same for RAR 3.x/4.x; RAR 5.0 keeps UnRAR's (some hundred bytes short) |

7-Zip prints "There are data after the end of archive" too for a cut RAR 3.x/4.x, and a cut header only "Unexpected
end of archive". Prybar maps the failure to 7-Zip's wording itself; note RAR 5.0 stored is "Data Error" where RAR
3.x/4.x stored is "CRC Failed". By default (every opt-in off) nothing changes: such a ZIP doesn't open, such a RAR
doesn't open in a session, and the member cut short is never written.

## `seven_zip_strict`: 7-Zip's end checks on a 7z folder and a ZIP local header

7-Zip checks more than each member's CRC. Once it has decoded a 7z folder to its end, it also checks that every coder
in the folder ended where its stream ends. Separately, it compares each ZIP member's local header with the member's
central directory record. zipfast by default checks the CRC only. `seven_zip_strict: true` makes these checks too. It
defaults to `false`, and with `false` nothing changes.

### 7z folders

These checks run only when a folder is decoded to its end. Selecting only a solid block's earlier members skips them,
as `7z t archive.7z a.txt` does. Whatever the checks find, every member that passes its CRC is still written or
printed. A folder that fails gets one line in `Summary::errors` and a `FolderDamage { folder, kind, detail }` in
`Summary::folder_damage`. The line looks like 7-Zip's (`#N: data error: ...` or `#N: there are some data after the end
of the payload data: ...`). 7-Zip 26.06 reports such a folder as `Data Error : #N` or `There are some data after the
end of the payload data : #N` and exits 2, even though every member's CRC passes.

| coder | 7-Zip 26.06 reports it (zipfast does too) | 7-Zip 26.06 passes it |
| --- | --- | --- |
| LZMA | the range coder's final code is not 0; bytes after the data (`Data Error : #N`) | an end marker after the data |
| LZMA2 | bytes after the end marker; a chunk starting after the folder's size (`Data Error`) | **a missing end marker** |
| PPMd | the range coder's final code is not 0; bytes left over (`Data Error`); a first byte that isn't 0 fails every member (`Data Error : name`) | |
| BCJ2 | main, call or jump stream bytes, or range coder bytes, left unused; the range coder's final code is not 0 (`Data Error`); a first range coder byte that isn't 0 fails every member (`Data Error : name`) | |
| Deflate, Deflate64 | more output past the folder's size (`Data Error`); input after the end block (`data after the end`) | |
| BZip2 | a second stream after the first (`data after the end`); 7-Zip's coder decodes one stream, so members held in a second one fail (`Data Error : name`) | |
| Copy | packed bytes beyond the unpacked size (`data after the end`) | |

A coder feeding another one is stopped at the folder's end. A Deflate or Deflate64 coder behind a Copy coder must already be at its last block's end by then; otherwise it is a `Data Error`, although the same stream on its own may have empty blocks after the output. zipfast checks each coder before the coders feeding it, so every coder can first read what it still needs.

The LZMA2 missing end marker is not an error in 7-Zip 26.06, so zipfast doesn't flag it either. In strict mode an LZMA2
folder is decoded on one thread, because the end checks need the whole stream in order. A folder whose input fails to
decode before its end gets the usual member failures, and a `FolderDamage` when every member had already passed.

7-Zip sometimes reports a damaged last range coder byte as `Data Error : name` for the last member. zipfast then reports
that member's CRC failure and the folder. Both tools exit 2 and write the same bytes.

### ZIP local headers

7-Zip 26.06 compares each local header with its central directory record: the CRC-32, the compressed size, the size,
the method and the data descriptor flag. When the local header sets the data descriptor flag, 7-Zip doesn't compare
its CRC-32 or sizes. It also skips a size of `0xFFFFFFFF` (ZIP64), and it never compares the time, the version or the
name. If any compared field differs, 7-Zip reports `Headers Error : name`, fails the member and exits 2. What it
writes depends on the field:

| what differs | 7-Zip 26.06 `x` / `e` / `-so` | zipfast with `seven_zip_strict` |
| --- | --- | --- |
| the CRC-32, a size or the method (with or without the flag) | leaves the file empty; prints nothing of it | fails it unread; with `keep_broken` its file is left empty |
| only the data descriptor flag, set in either header (`local-descriptor-flag.zip`, `central-descriptor-flag.zip`) | writes and prints the data whole | decodes, checks and writes it as usual, then fails it |
| a symbolic link's CRC-32, size or method (`local-link-crc.zip`) | leaves an empty regular file at the link's path, also reporting `Unknown reparse stream : l1` | fails it unread; with `keep_broken` an empty regular file takes its path |
| only a symbolic link's data descriptor flag (`local-link-flag.zip`) | places the link | places the link, then fails it |

`LocalHeaderMismatch::fails_unread()` tells the two kinds apart. The failure is a `LocalHeaderMismatch {
ordinal, name, crc32, packed_size, size, method, descriptor_flag }`, where each flag names a field that differs:

- The legacy route (`extract::run` and friends) puts it in `Summary::local_header_mismatches` and gives it a line in
  `Summary::errors`.
- The checked route (`run_with_zip_policy`) fails the member with `ReadFault::LocalHeaderMismatch` and counts it in
  `ZipRunReport::local_header_mismatches()`.

A member written before it fails is counted as failed, not in `Summary::files` or `ZipRunReport::files()`; on the
checked route its failure says the output was published. If its data fails too, only the data failure is reported.

Differences from 7-Zip:

- A mismatch on the first member makes 7-Zip report a headers error for the whole archive and walk the local headers
  instead. zipfast reports just that member.
- 7-Zip `x` always leaves the empty file (or, for a link, the empty regular file) of a member failed unread. zipfast
  leaves it only with `keep_broken`, and doesn't report `Unknown reparse stream` separately.

### Routes

The whole-archive runners and the dispatchers honour the option for 7z, both on the checked ZIP route and on the legacy
ZIP route. `sevenzip::print_selected_with_options` honours it too, through `SevenZipPrintOptions::seven_zip_strict`.
`ZipReadSession`, `SelectedEntry`, and progressive and persistent sessions ignore it. The progressive and persistent
sessions decode neither 7z nor ZIP.

`tests/seven_zip_strict.rs` checks each point against the fixtures in `tests/fixtures/seven-zip-strict`, whose
README gives 7-Zip 26.06's verdict on each.

## `hard_link_targets`: what a hard link is made to

`HardLinkTargets::Extracted` (the default) makes a hard link member to the file this run extracted for its target
member, wherever it landed, and fails it when the run extracted no such file: no hard link reaches a file that was in
the destination before the run. `HardLinkTargets::StoredName` makes it to the regular file at the target's stored name,
whoever wrote it, as both tools do. `hl.rar` holds `t/hard66` and the hard link `t/9iv20ci0cx -> t/hard66`; `t/hard66`
(`OLD`) is in the destination before the run:

| run | UnRAR 7.30 | 7-Zip 26.06 | `Extracted` | `StoredName` |
|---|---|---|---|---|
| rename on conflict (`x -or` / `x -aou`) | `t/hard66(1)` new, `t/9iv20ci0cx` linked to the old `t/hard66` | the same (`t/hard66_1`) | `t/9iv20ci0cx` linked to the renamed new file | as UnRAR |
| the same with `t/9iv20ci0cx` there too | the link lands as `t/9iv20ci0cx(1)`, linked to the old `t/hard66` | | linked to the renamed new file | as UnRAR |
| skip existing (`x -o-` / `x -aos`) | `t/9iv20ci0cx` linked to the old `t/hard66` | the same | the link fails (its target wasn't extracted) | as UnRAR |
| only the link (`x hl.rar t/9iv20ci0cx`) | linked to the old `t/hard66`; with nothing there, "You need to unpack the link target first" | linked; with nothing there, "Cannot create hard link" | fails | as the tools |
| `e -or` (flattened) | `9iv20ci0cx` linked to `hard66` | 7-Zip `e` looks for `t/hard66`, which isn't there: "Cannot create hard link" | linked to the renamed new file | as UnRAR |
| a folder at `t/hard66` | "Cannot create hard link", exit 9 | "Cannot create hard link", exit 2 | linked to `t/hard66(1)` | fails |
| a symbolic link at `t/hard66` (to `/etc/hostname`) | hard-links the symbolic link | "Dangerous link via another link was ignored" | linked to `t/hard66(1)` | fails |

The file is reached from the destination without following a link, and linked only while it is still that file. A
symbolic link there is never linked to, so no link zipfast makes leads out of the destination, and neither is the
file at the link's own path (a rename mode's reservation, or what the link replaces), nor an input of the run (an
archive volume or a protected path, which linking would change under the run). Honoured by the
whole-archive RAR and tar runners, by progressive sessions, and by `RarSession::extract_selected` and
`extract_selected_controlled`, which take it from their `Options` or, when those keep `Extracted`, from
`RarSessionOptions::hard_link_targets`. Test runs keep `Extracted`, and RAR 5.0 file copies are unaffected.

## The time of a hard-linked file

A hard link and its target share one inode, so one modification time. UnRAR 7.30 and GNU tar never set a hard link
member's own time: the file keeps the time its target member was given, or the time of a file that was already
there. 7-Zip 26.06 sets the link member's time on the file once it is linked, a file that was there before the run
too, for RAR 5.0 and tar alike. zipfast keeps UnRAR's under `UnixModes::Stored` (the default) and takes 7-Zip's under
`UnixModes::Masked`, 7-Zip's metadata. `hl.rar` holds `t/hard66` (time 1600000000) and the hard link
`t/9iv20ci0cx -> t/hard66` (time 1700000000, mode 0600); a `t/hard66` already there has time 1577865600, mode 0640:

| run | UnRAR 7.30 | 7-Zip 26.06 | `Stored` | `Masked` |
|---|---|---|---|---|
| `x` (both names) | 1600000000, mode 0600 | 1700000000, mode 0644 | 1600000000, 0644 | 1700000000, 0644 |
| `x -o-` / `x -aos`, `t/hard66` there (both names) | 1577865600, mode 0600 | 1700000000, mode 0640 | 1577865600, 0640 | 1700000000, 0640 |

UnRAR sets the link member's mode on the shared file, 7-Zip doesn't; zipfast never does. Honoured wherever a hard
link is placed (the whole-archive RAR and tar runners, `RarSession` extraction, progressive sessions);
`tests/hard_link_times.rs` checks both rows.

## Unix modes without a file type

A Unix-host RAR member stores the whole `st_mode`. A mode without file-type bits (`S_IFMT` 0, such as a RAR 4.x member
with Unix host and attribute `0x20`) is a mode 7-Zip doesn't set. Under `UnixModes::Masked` (7-Zip's choice) such a
member is given what file creation gives with the umask passed, `0o666 & !umask` (a folder `0o777 & !umask`), as
7-Zip leaves it; under `UnixModes::Stored` (the default) its permission bits are set, as UnRAR does. With umask 022:

| stored mode (RAR 4.x attribute or RAR 5.0 mode) | UnRAR 7.30 | 7-Zip 26.06 | `Stored` | `Masked { umask: 0o022 }` |
|---|---|---|---|---|
| file `0x20` (`0o040`) | `0o040` | `0o644` | `0o040` | `0o644` |
| file `0o100040` | `0o040` | `0o040` | `0o040` | `0o040` |
| file `0o644` (RAR 5.0) | `0o644` | `0o644` | `0o644` | `0o644` |
| RAR 5.0 folder `0o500` | `0o500` | `0o755` | `0o500` | `0o755` |
| RAR 5.0 folder `0o40500` | `0o500` | `0o700` | `0o500` | `0o700` |

UnRAR reads a RAR 1.5-format member with attribute bit `0x10` as a folder even from a Unix host; zipfast goes by the
header's directory flags.

## RAR 4.x old-style blocks

The old comment (0x75), AV (0x76), old subblock (0x77), old recovery record (0x78) and sign (0x79) blocks hold no
members. Under `DamagedInput::Refuse` (the default) one is refused as unsupported, and one that fails its checksum as
a damaged header. The tools pass them over, each its own way; a header whose type byte was changed into one of these
(`0x74` to `0x75`, say) is passed over with them:

| | UnRAR 7.30 | 7-Zip 26.06 | zipfast |
|---|---|---|---|
| a sound block | passed over | passed over | `Salvage`, `Resync` and `SevenZip` pass it over |
| its checksum fails | 0x75, 0x77, 0x78: reported, passed over, exit 3; 0x76, 0x79: not checked | not checked | `Salvage`: as UnRAR (a `ChecksumMismatch` record); `SevenZip`: not checked |
| data after the header | 0x75: none; 0x77, 0x78: the size the block starts with; 0x76, 0x79: with `LONG_BLOCK` | with `LONG_BLOCK` | `Salvage`, `Resync`: as UnRAR; `SevenZip`: as 7-Zip |

So 7-Zip passes over a file header whose type became 0x75 together with its data: `7z l`, `t` and `x -so` find no
member and exit 0, as zipfast does under `DamagedInput::SevenZip`. UnRAR passes over only its header and fails on the
data behind it ("Unexpected end of archive", exit 3); `Salvage` reads it as unreadable too. `DamagedInput::SevenZip`
is otherwise `Refuse`, and encrypted headers are always checked.

## `rar4_raw_names`: RAR 4.x names stored as raw bytes

A RAR 4.x legacy name holding bytes that aren't UTF-8 decodes with U+FFFE marking it and each such byte as U+E000 plus
its value (U+E080..U+E0FF). By default zipfast writes those private-use characters, valid UTF-8 everywhere.
UnRAR 7.30 and 7-Zip 26.06 on Unix create the file under the raw bytes. `Options::rar4_raw_names: true` does the
same: after the name has been checked as usual, each U+E080..U+E0FF character goes back to its byte 0x80..0xFF. Those
bytes are never a `/`, a NUL or a `.`, so no new component, `..` or absolute path can appear; the mapped path is
checked again to have the same plain components, and is left private-use otherwise.

| `rar4/corrupted.rar` (Prybar's `seven-list/rar4-rawname.rar`), first file | written as |
|---|---|
| UnRAR 7.30 `x -y`, 7-Zip 26.06 `x -y` (Linux, ext4) | `test/C\x85:5\xe5\xcbB'` (82 bytes, sha256 `60603e05...`) |
| zipfast, default | `test/C\u{E085}:5\u{E0E5}\u{E0CB}B'` |
| zipfast, `rar4_raw_names` on Linux | `test/C\x85:5\xe5\xcbB'` |
| zipfast, `rar4_raw_names` on macOS (APFS refuses the bytes with EILSEQ) | `test/C\u{E085}:5\u{E0E5}\u{E0CB}B'` |

Whether the file system takes such a name is found once per run, at the first name that needs it, by creating and
removing a probe file (`.zipfast-raw-name-probe-<pid>-\xff`) in the destination. Honoured by the whole-archive RAR
runners (`extract::run`, `run_with_password`, `run_rar_with_outcomes`, the dispatchers); `SelectedEntry`, `RarSession`
and progressive sessions keep the private-use name. Unix only.

## `folder_times`: when a folder's time is set

`FolderTimes::AtEnd` (the default) sets every RAR folder member's time after the run, deepest first, as 7-Zip 26.06
does: folders keep their archived times whatever is written in them. `FolderTimes::AtEntry` sets it when the run
reaches the folder's entry and never again, as UnRAR 7.30 does: a file or folder created in it later, or a file that
fails its checksum and is created and removed (the default without `keep_broken`), leaves it at the time that
happened. Permission bits are set at the end under both, so a read-only folder never blocks its own files.

`rar4/corrupted.rar` stores its folders' entries among its files and breaks after its first file, so every later
file fails. Run with `x -y` (UnRAR) and `x -y` (7-Zip):

| folder | 7-Zip 26.06, `AtEnd` | UnRAR 7.30, `AtEntry` | why |
|---|---|---|---|
| `test/a` | 2006-09-28 11:11:03 | extraction time | `test/a/oe`, `test/a/a.a.a`, ... after its entry |
| `test/a.a` | 11:11:14 | extraction time | `test/a.a/j.ngmccgooauqn.cl.m` after its entry |
| `test/a.a.a` | 11:07:44 | extraction time | folder `test/a.a.a/a.a.a.a` made after its entry |
| `test/a.a.a/a.a` | 11:09:36 | extraction time | `test/a.a.a/a.a/qv.yb` after its entry |
| `test/a.a/a.a.a` | 11:10:51 | extraction time | `test/a.a/a.a.a/oyo:nwnlh.uhy` after its entry |
| `test` and the 15 other folders | archived time | archived time | nothing made in them after their entry |

Honoured by the whole-archive RAR runners; other formats, `RarSession` and progressive sessions always set folder
times at the end. `tests/rar4_raw_names_folder_times.rs` checks both options.
