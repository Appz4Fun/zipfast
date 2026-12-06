# Persistent RAR stored output

Enable `persistent-partials`. On Linux and macOS, `ProgressiveSession::new_partial` exclusively creates ordinary named files at full logical size. Existing output is never truncated or replaced, even with `Overwrite::Always`; the rename modes are refused with `FailureKind::InvalidCapability`. Treat those files as read-only until the handle is closed; fill through `PartialFile`, and keep the output and state bundle together. Dropping the session or handle preserves both.

This H2 path accepts RAR5 Stored members with known sizes and a Complete source catalogue, plain or encrypted (AES-256-CBC, with the password set through `ProgressiveOptions::set_password`), and plain RAR4 Stored members (see below). Encrypted headers (`-hp`, RAR4 or RAR5) end the session. Compressed members, encrypted RAR4 members, redirections and members of unknown size are refused one by one: the session skips them and goes on (see "Refused members and directory entries" below), and directory entries create their directory. Complete describes all source names and native handles; it grants no legacy publication receipt. `PersistentComplete` carries its own `Verdict`, and only `Verdict::Ok` applies archive metadata exactly (a member `keep_broken` keeps unverified gets it best effort, the owner keeping read and write: see "Damaged members"). Modified time and permissions report separate results.

`PartialReady` follows durable genesis and precedes payload reads. Retain its `MemberKey` and obtain a handle with `partial_file`. Once a member has finished and its handle has been taken with `partial_file`, the session drops its own reference: the member's state pages, descriptors and `open_partials` lease are freed when the caller drops its last handle, so a set's member count is not bounded by `state_pages` or `open_files`. Drop each handle when done with it. The session never verifies or extracts a released member again; `partial_file` returns another handle while one lives, and `BindingMismatch(Member)` after the last is dropped (reopen it with `PartialFile::open`). Damage that `declare_hole` maps to a released member whose handles were all dropped is listed in `DamageReceipt::released` as `(MemberKey, PackedSpan)`, never in `unmapped`: reopen that member with `PartialFile::open` and declare the span there with `PartialFile::declare_hole`. While a handle lives, the damage is applied to it as before. `PartialFile::relative_output_path` returns the sanitized output path relative to the output root (normal components only) and `PartialFile::output_path` the absolute path (the root made absolute joined with it), so a caller need not walk the output tree to find it. Each `Hole` describes an observed output range and exact packed spans; waiting for a provider is never damage. A persistent session lets a source answer one `RangeRead::Hole` longer than the read buffer while it extracts a member's data: up to the end of that member's packed data in the volume and at most 256 MiB, and not past the start of a range declared with `declare_hole`. A longer answer inside the volume is accepted up to that limit and the rest is read again (the source cannot see where the part ends, how much the read needs or what was declared); on the session's other reads (headers, and the walk that resumes an adopted member, such as an AES member's 16-byte previous ciphertext block) a longer answer inside the volume is trimmed to the read in the same way, so a source may answer every hole whole. One past the volume's length is a `SourceContract` failure, as is any answer longer than the buffer outside persistent sessions. Such an answer is recorded as one hole, in one transaction, and delivered as one `Hole` event (an encrypted member also reports the block after it as a `CipherNeighbour` hole when that block's ciphertext is read later), so a dead volume answered once costs one record and one journal transaction per 256 MiB; refill it later in as many `refill_from_packed` pieces as you like. A source that answers one buffer per `Hole` still works: the run arrives as one `Hole` event per buffer, and the state stores it as one record: a hole that continues the last recorded one (same cause, the next output, packed bytes running on in the same volume) extends it, so `ProgressiveLimits::hole_intervals` counts unread ranges per volume, not buffers. Copies of the member's index, hole list and kept ciphertext blocks made while a hole is recorded are charged only while it is recorded, so recording a hole costs the same however much output and however many earlier holes came before it. What stays charged for the session is the record (when the hole starts a new one, a few hundred bytes) and each transaction's journal bookkeeping (about 4 KiB). So a contiguous range is stored as one record, but each of its `Hole` events still adds that bookkeeping: at the default `metadata_bytes` that is a few tens of GiB of unread data per session in 1 MiB holes, and holes scattered between data cost in proportion to their number. `Hole` and `BytesWritten` events arrive in output order: every hole below a `BytesWritten`'s `logical_end` has been delivered before it. A fill cannot target unproduced preallocation, except a tail abandoned with `abandon_tail` (see "Taking over an unfinished member" below). Known overlaps must match before any write. The handle can fill and poll verification while another member progresses, and survives session cancellation/drop. Whole-member `Ok` and archive metadata require the canonical member finish to be durably committed, even when every output byte is already known. A handle paused or closed before that finish returns `Incomplete` (possibly with no holes); reopen preserves this distinction. Deferred part checks appear in `Verdict::Incomplete.parts` as well as `Ok.parts`; a live `PartVerified` event is a mirror.

Damage can also be declared late, for example when an article's yEnc CRC turns out wrong after zipfast consumed it. `ProgressiveSession::declare_hole(volume, range)` takes zero-based volume and archive byte offsets at any time. Output already written from those bytes becomes `DeclaredBad` holes in each affected member; the returned `DamageReceipt` lists them, plus `unmapped` spans (header or padding bytes with no output) and `pending` spans not read yet. Pending bytes are skipped without asking the provider and reported as `Hole` events with cause `DeclaredBad` when reached. A finished member's handle sees the new holes, verifies `Incomplete` until they are filled, and then verifies `Ok` again. After the session ends, `PartialFile::declare_hole` does the same for one member. Declaring damage on a header that has not been read yet is not supported yet: the session stops with `HeaderHole` when it reaches it. A header whose bytes are present but damaged (failing its checksum or not parsing) stops a persistent session under the default `extract::Options::damaged_input` (`Refuse`); under `Salvage` or `Resync` the session reads past it as an ordinary progressive session does (see "Damaged headers" below). Each member's holes are committed one durable run at a time, so if `declare_hole` returns an error part way, earlier runs may already be holes; `PartialFile::remaining` shows the current state and repeating the call reports only what is left. Pending ranges past the end of a volume are never reached and so never reported. Hole causes are kept in the durable state; states written before causes were recorded reopen with every hole as `Missing`, and a build from before causes were recorded cannot open a state that holds declared damage.

**A part that fails its own check.** Some damage no transport check sees: an article whose yEnc CRC passed but whose bytes are wrong (corrupted before encoding, or a posting of a damaged volume). The session finds it at the end of the part, when the part's packed CRC32 or BLAKE2sp (RAR5) or header CRC (RAR4) fails. For a plain stored member it no longer ends the session there: a part read whole, with no byte missing, that fails its check holds a wrong byte somewhere in its output, so the session declares the part's packed bytes damaged on the member, as `declare_hole` would: the part's output becomes one `DeclaredBad` hole, delivered as a `Hole` event (after the `BytesWritten` events of that output, whose bytes it now calls unknown), with the part's packed span. The member is not judged on the bad bytes: it finishes `PersistentPartial`, and every member after it is extracted as usual, each packed byte read once. The final part has no check of its own (its header holds the member's checks), so a member whose final checks fail while every part before the last passed a check of its own has the wrong byte in its last part, which becomes the `DeclaredBad` hole the same way. Refill the hole with `refill_from_packed` once the volume is repaired (par2 or another copy): it reads that part again, and nothing else. When the repair says which ranges it rewrote (live PAR's repaired slices), `refill_declared_from_packed` reads only those (see "Refilling a declared part from its repaired ranges"). Before, the session ended with `Rar(Integrity { reason: PackedPiece | FinalChecks })` and a caller extracted the set again from its first volume. A part or member that cannot be placed keeps the earlier behaviour: an encrypted member's part (its checks cover ciphertext and its CBC chain runs across parts; it still ends the session), a part with a hole in it (judged by `poll_verify` once filled, `PartBad`), and a member in one part whose checks fail (the session ends, as before), and a final check that fails after a part before the last went unchecked (`Bad`). For those, declare the damaged volume's range with `PartialFile::declare_hole` after `PartBad` or `Bad` and refill it after the repair; only this member's output in it becomes a hole, so `refill_from_packed` over the whole volume reads only those bytes.

**Refilling a declared part from its repaired ranges.** The output under a `DeclaredBad` hole of a plain member stays as the extraction wrote it, and the state keeps the CRC-32 of each of its leaves (64 KiB pieces of output that never cross a part; the validity page's kept-leaf section, version 1, written only while some leaf is kept, so other states are byte-identical; an older build refuses one, with `StateVersion` if it knows the ciphertext block section and as malformed if it predates it). `PartialFile::refill_declared_from_packed(volume, hole, repaired, reader)` takes the hole's packed range on `volume` (as in its `HoleReport`) and the packed sub-ranges of it a repair rewrote, and reads only those from `reader`. The own check of every part the hole touches then decides over the repaired bytes and the kept ones: the part CRC-32 is combined from leaf CRCs, so nothing else is read (a final part's check is the member CRC-32 over all of the member's output; a part checked only by BLAKE2sp is hashed from the local output). If every check passes the whole hole is known output (`applied` lists it); the member's own checks still decide in `poll_verify`. If a check fails, the hole stays and the call returns `DeclaredRefill(CheckFailed { parts })`: the repaired bytes stay written and are kept in place of the old ones, so a later call with more ranges reads only those, or `refill_from_packed` over the hole reads it all. A refill that cannot be decided from `repaired` alone returns `DeclaredRefill(Unprovable)` having read nothing: an encrypted or direct member, a touched part with no usable check (no CRC-32 or BLAKE2sp, or a final part checked only by the member's BLAKE2sp), or output that check covers unknown outside the hole. Hole output that is no longer kept (written over, or dropped by a crash in an earlier call) is read too, still only inside `hole`. Kept leaves are rehashed when a handle reopens (a leaf whose bytes changed is dropped, not an error) and dropped in the intent of any write over them, before a byte changes; writes over kept output never join a group. The refill itself is crash-safe: it first commits the kept leaves cut down to their pieces outside the repaired ranges (hashed from the unchanged output), then writes the repaired bytes, which no state vouches for until the next commit, and closes the hole only in the transaction that records the rebuilt leaves. A crash at any point leaves the hole as it was or closed; a retry reads exactly the repaired ranges again.

Large plaintext ranges can be streamed instead of passed as one slice. `PartialFile::fill_writer(offset)` returns a `FillWriter` (`std::io::Write`) that buffers at most `PartialLimits::fill_bytes` and writes each full buffer into a group commit (see below), so it commits once per `group_commit_bytes` rather than once per buffer; `finish()` writes the rest, commits, and returns the combined `applied` ranges. This suits RustyGet's alt switch, where `[offset_reached, end)` of the member comes from another copy and known bytes in that range must simply match. A failed write poisons the writer: `write` returns an `io::Error` with the message, and `finish` returns the typed `PartialError`. The writer then commits what earlier buffers wrote, if it can, and `position()` is the end of the committed bytes; ranges committed before stay filled. `PartialFile::fill_from(offset, len, reader)` does the same from an `io::Read` and fails with `FillRead` (with `output.completed`, the committed bytes) if the input errors or ends early. `fill_bytes` (default 1 MiB, at most 64 MiB) also bounds one `fill` or `fill_packed` call, one `refill_from_packed` step and each write of the extraction itself, so keep it at least `ProgressiveLimits::read_chunk`; a `FillWriter` buffer above 1 MiB is charged to the metadata budget while the writer lives.

Writes are committed in groups. Extraction writes and `FillWriter` / `fill_from` buffers join a group commit: before the first write of a group one intent is anchored (the committed head with the next sequence and revision; its ledger is unchanged, because the group only adds output the committed state calls unknown), output is then written with no further durable work, and the group commits once it holds `PartialLimits::group_commit_bytes` (default 64 MiB, at most 16 GiB) or has been open for `group_commit_interval` (default 2 s, at most an hour), checked at each write. The commit syncs the output, then writes the ledger pages that changed and the commit record, and anchors the record. A session about to wait for a provider first commits a group older than the interval, so a stalled download does not keep written output uncommitted. Every other operation commits an open group before it runs: `fill`, `fill_packed`, `refill_from_packed`, `declare_hole` (on the session or a handle), `remaining`, `state`, `close`, `poll_verify`, the member finish, and recording a hole. A hole therefore forces a commit: the group before it is committed, then the hole is committed as its own transaction, so a `Hole` event and the reports `declare_hole` returns are durable when delivered, as before. Volume boundaries do not commit: the new part, admission and header witness join the open group and commit with it. When the last owner of a handle drops (session and every `PartialFile`), an open group is committed if that still succeeds, except while the thread is panicking: that commit syncs files and calls your anchor store, and a second panic during unwinding would abort the process, so the group is then left uncommitted, exactly as after a crash. `group_commit_bytes` 0 restores one durable transaction per write; `fill` and `fill_packed` stay one transaction per call either way.

Grouping keeps the durability rules: an intent is anchored before any write to output the committed state does not already claim, the output is synced before the commit that claims it, and every anchor change is a CAS. After a crash, reopen sees the last anchored state: output committed by earlier groups is known (and verified by the reopen rehash), and everything a group wrote after its intent is unknown, like a hole that extraction or a refill can produce again. So the durable `produced` is the committed one, and it can lag the written output by up to one group: after a restart (see below), a member mid-extraction resumes from the committed `produced` in its `PartialState`, never from the last `BytesWritten`, and the uncommitted tail is extracted again. `BytesWritten` and `PartVerified` events report output written, which may not be committed yet; `PartialFile::state` commits any open group and returns a state covering everything written so far. An ambiguous CAS of a group commit is reported as `AnchorCommitUncertain` like any other, and the next operation rebuilds from whichever state the store holds; a `FillWriter` that fails that way sets `position()` (and `fill_from` its `output.completed`) from the rebuilt state. A compaction needed while a group commits re-anchors the group's intent, never the output the group wrote ahead of it.

Commits write only the ledger pages that changed. Pages are content addressed: a page equal to one this handle already wrote durably is not written or synced again, and the last encoding is kept in memory so an unchanged page is not hashed again either. A member whose extent ledger exceeds 128 KiB (about 390 MiB of output) splits its validity ledger by output window into at most 24 pages (and at most `state_pages / 2 - 4`, so a smaller `state_pages` gets fewer, larger windows, or the single-stream layout below two), with the extent count and the hole list on small pages of their own and unknown gaps cut on absolute 64 KiB boundaries, so a group commit writes the count page, the one or two windows it touched, and the hole list only if it changed. The state format is unchanged (pages of one kind are concatenated on decode), so earlier builds read these states, and smaller members encode exactly as before. Each commit still re-encodes the ledger in memory and compares it with the last encoding, a linear pass of 21 bytes per 64 KiB of member (about 0.3 MiB per GiB).

Holes can join the group too. With `PartialLimits::group_holes` (off by default), a hole the extraction meets at the end of its produced output (cause `Missing` or `CipherNeighbour`) is recorded in the open group instead of committing the group and then a transaction of its own, so it costs no sync and no anchor CAS; on a 36 MiB stored set with three 750 KB holes the session's time drops to that of the same set without holes. The anchored intent stays conservative (the hole lies past what the committed state calls known), and the group's commit writes the hole with the output around it. The guarantee above changes for those holes only: the `Hole` event is durable once the group commits, not when it is delivered. A crash before that loses the hole together with the output the group wrote after it, so the member resumes from the committed `produced`, before the hole, and the hole is met and reported again. Grouped holes share the group's revision, so their `HoleReport::id` is not their revision: ids stay unique, and a hole recorded in its own transaction keeps its revision as its id. Holes from `declare_hole` and late damage are always committed before they return.

Refills can group as well. With `PartialLimits::group_refills` (off by default), `refill_from_packed` of a plain (not encrypted) member writes bytes that land only in holes into the open group, like a `FillWriter`, instead of one transaction per step; on the three-hole bench that is one commit for all three refills instead of three transactions. Those bytes are durable once the group commits (the next ordinary operation, an ungrouped refill step, or the group's size or interval), not when the call returns, and the returned `PackedFillResult::state` is the anchored state, which does not claim them yet; a crash before the commit leaves them holes, to be refilled again. Bytes over output that is already known (an alt byte the archive byte may correct) still take a transaction of their own, since a correction must be durable before it is reported.

An encrypted member refills in the group too: the ciphertext is decrypted as in `fill_packed`, and when no decrypted run touches alt output the plaintext is written in the group and the ciphertext blocks a remaining hole still needs join the group's kept list, so both become durable at the group's commit; a crash before it loses both (the refill is run again from the volume). Plaintext over output the original extraction wrote must still match it. A run that touches alt output, or a member without keys, takes the transaction of `fill_packed`. On Linux (ext4 under bcache, about 5 ms per `fsync`) an AES stored set drops from about 5 transactions' worth of syncs per refill (F01: 16 refills, 85 syncs, about 55 ms per refill) to 6 syncs for the whole run (about 4.3 ms per refill on F01, 2.3 to 2.4 ms on the sets with 54 and 99 refills). Per-refill figures divide by the refill calls made (every packed span of every hole report, cipher-neighbour reports included), not by the injected hole ranges.

The output sync itself can move to the caller. With `PartialLimits::defer_output_sync` (off by default), group commits and transactions skip the `fsync` of the output file; the ledger, journal, directory and anchor syncs stay, and so does the output sync at creation. When the download writes faster than the disk drains, that one call waits for the whole dirty backlog (RustyGet measured 24 s for a 2.1 GB output over bcache, after the extraction itself had kept pace with the download), so a caller that publishes the output and syncs it later on another thread wants it out of the commit. The guarantee changes: an anchored state may claim bytes still in the page cache. A process crash on a running kernel loses nothing (the page cache keeps the bytes, and a later sync makes the state true), but after a kernel crash or power loss a reopened handle can report as known bytes the disk never got, and its CRC checks pass from the recorded leaves without reading them back. The caller keeps its own durable "not synced" record from before the first write until it has synced the output, and throws the state away after a machine restart while that record was set.

**Sync order (audited on Linux, 2026-12).** Every durable step, in order, with what each sync is for:

- Genesis: the state pages, each synced, then the bundle directory once for all of them; the intent record and the
  bundle directory; the empty output (data
  sync) and each directory a name was created in (output parents, state root, bundle); the intent CAS; the output
  sized and data-synced; the commit record and the bundle directory; the commit CAS. A directory created on the way
  is synced in its parent right after its `mkdirat`. Each directory is synced once: sizing the output creates no
  name, so the parents are not synced again after it.
- Group: the intent record and the bundle directory, then the intent CAS, before the first write the committed state
  does not claim; at the commit the output data sync, then the changed pages and the commit record (each synced,
  then the directory once), then the commit CAS.
- Transaction: as above, with the commit record held back until after the output sync when it claims new output.
- Compaction: the compaction record and the directory, the CAS, then the retired names unlinked and the directory
  synced once.

The output's sync is a data sync (`fdatasync` on Linux; `F_FULLFSYNC` on macOS, as before): its size is set once at
genesis and a data sync carries size and block-allocation changes with the data; only timestamps are left to the
kernel, and nothing durable depends on them (the session's stamp is taken from the live file at open). Journal files
and directories keep a full `fsync`. Nothing is synced per chunk: writes inside a group cost no durable work, a
content-addressed page already durable is not written or synced again, and the output is not synced when nothing was
written to it since the last sync. `defer_output_sync` removes only the output data syncs of commits and
transactions; the genesis syncs and every journal, directory and anchor sync stay.

**Cost floor without grouping (Linux).** With both limits off each hole is one transaction (intent record, then commit: about 9 durable syncs, 2 CAS) and each refill step another, so a hole costs 100 to 200 ms on a device where `fsync` takes 5 to 15 ms; 3 ms per hole is reachable only with `group_holes` and `group_refills` on (0.2 to 0.7 ms per hole in the session, 2 to 5 ms per refill). A hole committed together with the open group (instead of its own transaction) was tried: it saved about 15% in the session but made later ungrouped refills take 60% more syncs, so it was dropped.

Each transaction writes its journal files in one batch: the changed pages, the intent record and the commit record are written, each file is synced, then the directory is synced once, before the intent is anchored. A commit record that claims output its intent does not (the transaction writes output) is the exception: it is written and synced, with its own directory sync, only after the output sync, because `load_held` takes the newest record without the anchor store and must never find a record that claims output the disk may not hold. A transaction that claims no new output (a hole, kept ciphertext) keeps its commit record in the batch, and so does every transaction under `defer_output_sync`, where there is no output sync to order it after. A group commit syncs the output first and then writes its pages and commit record in one batch, so it costs no extra sync. The output is synced only when something was written to it since the last sync, so a transaction that writes no output (a hole, kept ciphertext) costs no output sync. Together that is about a quarter fewer zipfast syncs per transaction (a hole recorded on its own went from 18 to 13, a refill from 7 to 5); the anchor store's own syncs per CAS are unchanged.

With these defaults one durable commit covers 64 MiB instead of 1 MiB: on a 2 GiB stored member over 40 local volumes (macOS, `F_FULLFSYNC`), file and directory syncs went from about 18,000 to about 240 per GiB and anchor CAS calls from about 2,100 to about 35 per GiB. `examples/persistent_bench.rs` measures this against a plain progressive extraction of the same set.

The session keeps every output, lock and state file of its members in an exclusion registry, so no source handle or declared path can be one of them. Each source read compares the volume's handles with every excluded file by identity, as before. The registry also re-proves, by two `lstat`s per entry, that each entry's root and parent directories are still the ones it was registered under; that proof used to run on every read (about 1.5 million `lstat`s for a 2 GiB stored member) and is now cached. A read that passes no paths reuses the last proof while the registry is unchanged and no anchor has changed in the process since. The proof runs again at the first read after any registry change (a member, journal file or binding added or retired), after every anchor change of any member (each group intent, group commit, transaction and compaction CAS, so reads share a proof for at most one group), at every volume admission, and on every check that passes paths (declaration checks). The session's full validation after each data step does not expire it; it is not where bytes become durable, the anchor changes are. Between those points nothing is lost: each member re-proves its own root, parent and bundle directories by identity before every write and in full before every anchored intent and commit, and output is written through held descriptors, never paths, so a directory renamed or replaced in the middle of a group is caught before any byte written under it is anchored. A replaced input path is caught by the session's native protection exactly as before (its rotating per-step check, and the full refresh at admission, member boundaries and publication); the cache does not touch it. On the bench below the proof's `lstat`s fell from 1,552,640 to 19,106 for a 2 GiB stored member over 40 volumes (`examples/persistent_bench.rs`; the lost-range run of `examples/persistent_holes_bench.rs` from 1,434,906 to 17,788). `zipfast::partial::exclusion_lstat_count` (hidden, for benchmarks) counts them.

Holes can also be filled from archive bytes instead of plaintext. `PartialFile::fill_packed(volume, offset, bytes)` takes raw bytes of a volume file, for example from a byte-identical twin post or a par2-repaired slice, and maps them to this member's output. A fill may be larger than the holes it covers and may include headers, good bytes or other members: bytes that map to no produced output of this member come back in `unmapped`, and bytes over output the original extraction wrote must match or the call fails with `OverlapMismatch` before writing anything. Archive bytes win over alt bytes: output previously filled with `fill` whose bytes differ is rewritten and listed in `corrected`, so the caller can stop trusting that alt. If such a rewrite fails part way, the corrected range stays a `DeclaredBad` hole that any later fill can complete. `PartialFile::refill_from_packed(volume, range, reader)` is the same after a volume was repaired in place: it reads from `reader` only the packed bytes whose output is still a hole or came from an alt, so the cost follows the damaged ranges rather than the volume size. Alt bytes that archive bytes confirm count as archive output from then on, so later refills skip them. Each call commits at most `PartialLimits::fill_bytes` bytes per transaction; if a later step fails (for example `PackedRead` when the caller's volume cannot be read, with `volume` and `packed_offset` set), the error's `packed_progress` lists what earlier steps already applied and corrected. Both work for plain and encrypted stored members. A fill or refill hashes the bytes it writes (charged to `VerifyWorkBytes` by their length) and then re-judges only the part checks it touched, by combining the CRCs of their known leaves; a combine is charged at most 64 bytes per leaf rather than the leaf's length. Part results are kept across streaming writes, group commits, new parts and holes for every part those did not touch, so patching a hole costs about the bytes patched plus the leaves of the parts it completes, not the verified output the member already holds. A call's own buffers (the `fill_bytes` read buffer, an encrypted member's decrypted output and list of unresolved runs, the leaves it builds, its part checks and its result's copy of the state) are charged to `MetadataBytes` only while the call runs. What stays charged is the growth of the known index plus a little per-transaction bookkeeping: a few KiB per MiB filled (about 4 to 7 KiB per 1 MiB refill). So refilling one hole range per call, as RustyGet does, costs the same per refill however many refills, holes and output came before, for plain and encrypted members. For an encrypted member, refill a dead volume after the next volume's first block is reported as a hole (its previous ciphertext block is the dead volume's last): the refill then decrypts that block too (or, if the next volume is also dead, keeps the ciphertext it needs). A refill made earlier leaves that block a hole until the dead volume's last range is refilled again.

Encrypted stored members are one AES-256-CBC ciphertext stream across all their parts; a volume boundary never resets CBC. Ciphertext stream offset `c` is output offset `c`, clipped at the unpacked size, and the final padding maps to no output. Plaintext block `k` needs ciphertext blocks `k` and `k - 1` (the header IV for block 0), so a hole is reported on 16-byte block boundaries: blocks whose ciphertext overlapped unavailable or declared bytes are `Missing` or `DeclaredBad`, and the one block after them, whose own ciphertext arrived, is a separate report with cause `CipherNeighbour`. A hole in the final padding loses the last block, and its report ends at the unpacked size. The packed spans of a report are its whole ciphertext blocks, padding included, one span per volume piece. One feed can produce several reports, and the `CipherNeighbour` report of a hole can arrive with the following data feed. `declare_hole` widens the same way.

`fill` takes plaintext and works exactly as for plain members; this is the alt path. `fill_packed` and `refill_from_packed` take ciphertext and decrypt it with the previous ciphertext block, taken from the supplied bytes or from a small durable record of ciphertext blocks next to holes: the extraction keeps the block before each hole and each `CipherNeighbour` block, and `fill_packed` keeps the edge blocks (or the part of a block a volume boundary or a fill boundary cut) that a remaining hole still needs, so filling volume by volume decrypts the blocks cut by volume boundaries. A block whose previous block is in neither is left unfilled and listed in `PackedFillResult::undecryptable`. `refill_from_packed` reads each damaged range from one block before it. Declared damage drops every kept block it overlaps, since that ciphertext is no longer trusted, and keeps none of its own; filling a declared hole from archive bytes needs an intact block before it, from the same fill, from a block kept for an earlier hole, or from an earlier fill that kept it. The record never holds keys or passwords; it is written only when it is not empty, so states without it decode unchanged. Plaintext output still has to match wherever the original extraction wrote it.

RAR5 keys an encrypted member's part and member CRC32/BLAKE2sp with the password when the encryption record says so (`rar5_tweak_crc32`, `rar5_tweak_blake2sp`), and part checks always cover ciphertext. So encrypted parts never check plaintext output: their `PartCheck`s report `Missing` and no `PartVerified` event is emitted. Member checks are verified on the plaintext with the hash key applied. A session-created handle holds the keys in memory only. `PartialFile::open` derives them from the header witness and `PartialOpenContext::password` (KDF work counts against the progressive limits); a password that fails the archive's check value is `WrongPassword`. Without a password, `fill`, `remaining` and `declare_hole` work, `fill_packed` fails with `PasswordRequired`, and `poll_verify` returns `Incomplete` while holes remain and then fails with `PasswordRequired` instead of `Ok` when the member checks are keyed. Without a check value a wrong password cannot be detected at open. `fill_packed` then writes nothing until the password has decrypted one whole block of output the original extraction wrote, and that block matches: a fill that includes such a block proves the password for the handle (a mismatch is `WrongPassword`), and a fill without one that would write unresolved output fails with `PasswordUnverified`. While the password is unproven, `refill_from_packed` reads two blocks before each damaged range instead of one, so the second decrypts output the extraction wrote and proves it (unless that output is itself a hole or alt output, or the range starts at the beginning of the member's piece in that volume, where no earlier block of the volume exists); exact report spans alone do not. In those cases `fill_packed` with bytes that also cover output the extraction wrote, such as the whole volume, proves the password. One block per original leaf is tried, so an original block that is itself wrong does not refute a correct password. Plaintext `fill` is not checked; with a wrong password keyed member checks then verify `Bad`.

RAR4 Stored members (method 0x30, unpack version 20 or 29) are admitted plain, unsplit or split across `.rar`/`.r00` or `.partNN.rar` volumes, wherever the progressive RAR4 path reads them. Packed bytes map one to one onto output, so `Hole` reports, `declare_hole`, `fill`, `fill_packed`, `refill_from_packed`, reopen and verification behave exactly as for plain RAR5 members, and a hole across a volume boundary is reported once per volume. RAR4 has no BLAKE2sp: every check is a CRC32 combined from the known extents, so verification never reads output back (`VerifyPath::ExtentCombine`, or `ReopenRehash` after reopen). The member check is the file CRC in the final part's header. The CRC field of each non-final part's header holds the CRC32 of that part's packed data: unrar checks it as the packed-data hash for every unpack version from 20 on, which covers all the progressive path admits, and the RAR4 parser and member machine already verify it per part. For stored data that is the CRC of the part's output range, so a clean non-final part emits `PartVerified` during extraction and a wrong fill there verifies `PartBad` naming its volume. A wrong byte in the final part verifies `Bad`, because the final header carries only the member CRC. A non-final CRC field of `0xFFFFFFFF`, which unrar skips as "no hash", is treated as a CRC like any other, as everywhere else on the progressive RAR4 path. A caller that rebuilds a volume before it has every packed byte, reporting the missing ranges as `RangeRead::Hole` and patching them later with `refill_from_packed`, can't know that part's CRC. Set `ProgressiveOptions::rar4_unknown_part_crc` and store 0 in that part's CRC field: a non-final RAR4 part whose CRC field is 0 is then read as having no part check, as a RAR 5.0 part without a data CRC is. Its `PartCheck` reports `Missing` and no `PartVerified` event is emitted. The member CRC in the final part is never affected: a final part's 0 is still the member check, and that check and `poll_verify` after the refill still judge the whole file. A state written this way reopens through `PartialFile::open` with the part still unchecked, with no option needed. A restarted persistent session must set the option as the original did: without it, the session reads the 0 as a CRC again, so it fails that part's check, or ends with `BindingMismatch(Source)` once the part is already recorded in the state. With the option off, the default, a 0 that does not match the part is a part CRC mismatch as before. A real part CRC of 0 also loses its part check while the option is on. RAR4 members have their own identity domain, so a RAR4 and a RAR5 member never share a `MemberKey` or a state bundle. A RAR4 state records its format so reopen parses its header witnesses as RAR4; RAR5 states are unchanged, and builds without RAR4 support refuse RAR4 states. RAR4 header encryption ends the session with `UnsupportedMethod` before any output or state is created. Encrypted RAR4 members, compressed RAR4 members and members with an all-ones RAR4 size are refused per member (`RefusalReason::Encrypted`, `Compressed`, `UnknownSize`), with no output or state for them.

Volumes can be declared as they become known, for example when obfuscated posts get their final names from par2 later. This is opt-in: the provider returns true from `VolumeSource::extends_protection`, which a persistent session reads once when it starts. Without it a persistent session keeps the frozen contract exactly. A persistent session whose provider opts in may start with a Complete declaration naming only the volumes known so far. Later `VolumeSource::protection` answers may declare more volumes and auxiliary paths with a higher epoch, provided every earlier entry (index, name and backing, including its native paths and handles) is unchanged; an absent handle may later be supplied. Anything else is refused with `SourceChanged`: an altered or removed entry, a lower epoch, or a different inventory at the same epoch. When the session requests an index the current declaration does not name, it does not fail: it still asks the provider, so the provider learns which volume is needed. Answer `Wait` and wake the request's waker once a declaration names the volume; the session reads the declaration again on every attempt and then admits the volume with the usual name, alias and identity checks. If the provider answers `Ready` before declaring the volume, the session reads the declaration once more, and if the volume is still undeclared it holds the source unread and waits for the same waker. Each appended path is checked when it is declared against every output, state bundle and lock the session created under an earlier epoch, canonicalised as member creation canonicalises, so a symlinked-directory alias is caught too (a match fails with `UnsafePath`). Members created later are guarded against the whole current declaration: once every parent directory is checked, and before any name is created, the output and bundle are checked against the declaration as it stands then, and creation is prepared again if it grew meanwhile. An extension that fails after its new paths were bound leaves the session failed. Ordinary sessions (except with the library-owned `GrowingFileVolumes`, see `docs/growing-volumes.md`), and persistent sessions whose provider does not opt in, keep frozen declarations: an extension there is still `SourceChanged`, and an undeclared volume is still `SourceContract`. Persistent state does not record the declaration, and `PartialFile::open` only checks that `PartialOpenContext::protection` is Complete and names neither the output nor the bundle. So reopen accepts the newest declaration, or any other Complete one that meets that check, and a member created before an extension reopens under the extended declaration. The state does not record the highest epoch seen either, so reopen cannot refuse an older declaration that omits later volumes: the caller must pass the newest one it holds, or the reopened member is not guarded against the omitted paths. Recording the epoch would mean a journaled state commit on every live member whenever the declaration grows.

We chose append-only epochs over a NonFile inventory whose names are confirmed at admission. With append-only epochs the current declaration is always a complete, validated statement of everything admitted so far: name coverage, native identity binding, alias checks and the output exclusions apply exactly as they did, and each extension is checked once, when it is declared. Placeholder names would mean admitting volumes the declaration never named, and native paths that appear only at admission would bypass the up-front alias checks.

Persist serialized `PartialState` only as an untrusted cache. Keep `StateAnchorStore` in independently trusted durable storage: each mutation (or group of writes) first durably CASes an intent, writes/syncs output, then durably CASes its commit. On `AnchorCommitUncertain`, retain all files and the reported committed anchor. The caller may explicitly retry the same operation on the live handle. After closing every owner, load the latest trusted anchor and `PartialState::load`, then reopen with matching expected member/anchor. A cached older state returns `StateStale`; it never rolls the trusted store back. Reopen synchronously rehashes known output with bounded reads, costing O(known output), and does not call a source provider.

The following Linux/macOS example uses a process-locked, atomically replaced anchor file with file and directory sync. The exact [DurableAnchors implementation](persistent-anchor-store.rs) is compiled into this example and exercised by the public fault regression; copy it into your `anchor_store` module. Its directory must already exist, be trusted and be exclusively managed by this store. Before `open`, the caller must durably provision the root and every newly created ancestor link by syncing their parents; `open` deliberately does not create missing roots. Under the serialization lock, `current` syncs the anchor directory before acknowledging a visible anchor, so a failed rename-sync remains uncertain until that durability recovery succeeds. The in-memory Complete provider illustrates source ownership; network providers implement the same wake/Wait/Hole contract. Choose stable job/archive bindings for your application. The example's byte-only serde adapter uses the public serde contract without another serialization dependency.

```no_run
use std::{fs::File, path::Path, sync::Arc};
use zipfast::partial::*;
use zipfast::progressive::*;

# mod anchor_store { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/persistent-anchor-store.rs")); }
use anchor_store::DurableAnchors;

struct MemorySource { bytes: Vec<u8> }
impl RangeSource for MemorySource {
    fn info(&self) -> SourceInfo { SourceInfo { id: SourceId(1), generation: 0,
        extent: self.bytes.len() as u64, length: SourceLength::Final(self.bytes.len() as u64) } }
    fn backing_files(&self) -> &[File] { &[] }
    fn read_at(&mut self, offset: u64, out: &mut [u8], _: &mut std::task::Context<'_>) -> ProgressiveResult<RangeRead> {
        let start = usize::try_from(offset).map_err(|_| ProgressiveFailure::new(FailureKind::SourceContract))?;
        let input = self.bytes.get(start..).ok_or_else(|| ProgressiveFailure::new(FailureKind::SourceContract))?;
        let count = input.len().min(out.len()); out[..count].copy_from_slice(&input[..count]);
        Ok(RangeRead::Filled { count })
    }
}
struct CompleteProvider { source: Option<MemorySource> }
fn catalogue() -> ProtectionDeclaration {
    ProtectionDeclaration::Complete { epoch: 1, inventory: ProtectionInventory {
        volumes: vec![ProtectedVolume { index: 0, name: "example.rar".into(), backing: VolumeBacking::NonFile }],
        auxiliary_paths: vec![],
    } }
}
impl VolumeSource for CompleteProvider {
    fn protection(&mut self) -> ProgressiveResult<ProtectionDeclaration> { Ok(catalogue()) }
    fn volume(&mut self, request: &VolumeRequest, _: &mut std::task::Context<'_>) -> ProgressiveResult<VolumeAnswer> {
        if request.index != 0 { return Ok(VolumeAnswer::Missing); }
        self.source.take().map(|source| VolumeAnswer::Ready(Box::new(source)))
            .ok_or_else(|| ProgressiveFailure::new(FailureKind::SourceContract))
    }
}

# use serde::{Serializer, ser::Impossible};
# use serde::de::value::Error;
# struct Bytes;
# macro_rules! scalar {($($name:ident($t:ty)),* $(,)?)=>{$(fn $name(self,_:$t)->Result<Vec<u8>,Error> {Err(::serde::ser::Error::custom("only bytes accepted"))})*};}
# impl Serializer for Bytes {
#     type Ok = Vec<u8>;
#     type Error = Error;
#     type SerializeSeq = Impossible<Vec<u8>, Error>;
#     type SerializeTuple = Impossible<Vec<u8>, Error>;
#     type SerializeTupleStruct = Impossible<Vec<u8>, Error>;
#     type SerializeTupleVariant = Impossible<Vec<u8>, Error>;
#     type SerializeMap = Impossible<Vec<u8>, Error>;
#     type SerializeStruct = Impossible<Vec<u8>, Error>;
#     type SerializeStructVariant = Impossible<Vec<u8>, Error>;
#     scalar!(
#         serialize_bool(bool),
#         serialize_i8(i8),
#         serialize_i16(i16),
#         serialize_i32(i32),
#         serialize_i64(i64),
#         serialize_u8(u8),
#         serialize_u16(u16),
#         serialize_u32(u32),
#         serialize_u64(u64),
#         serialize_f32(f32),
#         serialize_f64(f64),
#         serialize_char(char),
#         serialize_str(&str)
#     );
#     fn serialize_bytes(self, v: &[u8]) -> Result<Vec<u8>, Error> {
#         Ok(v.to_vec())
#     }
#     fn serialize_none(self) -> Result<Vec<u8>, Error> {
#         Err(::serde::ser::Error::custom("only bytes accepted"))
#     }
#     fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_unit(self) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_unit_struct(self, _: &'static str) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, _: &T) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_newtype_variant<T: ?Sized + Serialize>(
#         self,
#         _: &'static str,
#         _: u32,
#         _: &'static str,
#         _: &T,
#     ) -> Result<Vec<u8>, Error> {
#         self.serialize_none()
#     }
#     fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
#         Err(::serde::ser::Error::custom("only bytes accepted"))
#     }
#     fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
#         self.serialize_seq(None)
#     }
#     fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Error> {
#         self.serialize_seq(None)
#     }
#     fn serialize_tuple_variant(
#         self,
#         _: &'static str,
#         _: u32,
#         _: &'static str,
#         _: usize,
#     ) -> Result<Self::SerializeTupleVariant, Error> {
#         self.serialize_seq(None)
#     }
#     fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
#         self.serialize_seq(None)
#     }
#     fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
#         self.serialize_seq(None)
#     }
#     fn serialize_struct_variant(
#         self,
#         _: &'static str,
#         _: u32,
#         _: &'static str,
#         _: usize,
#     ) -> Result<Self::SerializeStructVariant, Error> {
#         self.serialize_seq(None)
#     }
# }
#
use serde::{Serialize, Deserialize};
use std::task::{Context, Poll};

// Precondition: workspace/trusted-anchors and its ancestor links were durably provisioned.
fn start(archive: Vec<u8>, workspace: &Path) -> PartialResult<(ProgressiveSession, Arc<DurableAnchors>)> {
    let anchors = Arc::new(DurableAnchors::open(&workspace.join("trusted-anchors"))?);
    let extract = zipfast::extract::Options { mode: zipfast::extract::Mode::Extract,
        dest: workspace.join("output"), overwrite: zipfast::extract::Overwrite::Always,
        flatten: false, threads: Some(1), protected_paths: Default::default(), parallel_min: None, select: None,
        windows_safe_names: false, special_entries: Default::default(), fallback_mtime: None,
        compressed_tar: Default::default(), version_naming: Default::default(),
        preexisting_links: Default::default(), refused_link_placeholder: false,
        restart_from_first_volume: false,
        replace_placed_links: false, keep_broken: false, attempt_continued_members: false, encrypted_links: Default::default(), unsupported_filters: Default::default(), unverified_output: Default::default(), salvage_truncated_zip: false, seven_zip_strict: false, unix_modes: Default::default(), backslashes: Default::default(), damaged_input: Default::default(),
        hard_link_targets: Default::default(), rar4_raw_names: false, folder_times: Default::default() };
    let session = ProgressiveSession::new_partial(
        Box::new(CompleteProvider { source: Some(MemorySource { bytes: archive }) }),
        ProgressiveOptions::new(extract, "example.rar".into()),
        PartialOptions { binding: ArchiveBinding { job: [1; 16], archive: [2; 32] },
            naming: PartialNaming::ArchivePath, state_dir: workspace.join("state"),
            limits: PartialLimits::default(), anchors: anchors.clone(),
            control: SessionControl::default() }, // independent from session.control()
    ).map_err(PartialError::from)?;
    Ok((session, anchors))
}

// Called by an executor. Pending means wait for its waker, never declare a hole.
fn early_handle(session: &mut ProgressiveSession, cx: &mut Context<'_>) -> PartialResult<Option<PartialFile>> {
    if let Poll::Ready(event) = session.poll_event(cx) {
        if let Some(ProgressiveEvent::PartialReady { member, state }) = event.map_err(PartialError::from)? {
            let bytes = state.serialize(Bytes).map_err(|_| PartialError::new(PartialErrorKind::StateMalformed))?;
            let decoded = PartialState::deserialize(serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(&bytes))
                .map_err(|_| PartialError::new(PartialErrorKind::StateMalformed))?;
            assert_eq!(decoded.anchor(), state.anchor());
            return session.partial_file(&member).map(Some);
        }
    }
    Ok(None)
}

// The caller explicitly chooses a retry; the library does not retry CAS errors.
fn repair(file: &mut PartialFile, report: &HoleReport, bytes: &[u8], retry_uncertain: bool) -> PartialResult<FillResult> {
    match file.fill(report.out.start, bytes) {
        Err(error) if retry_uncertain && matches!(error.kind, PartialErrorKind::AnchorCommitUncertain) =>
            file.fill(report.out.start, bytes),
        result => result,
    }
}

fn reopen_latest(workspace: &Path, member: MemberKey, anchors: Arc<DurableAnchors>) -> PartialResult<PartialFile> {
    let latest = anchors.current(&member)?.ok_or_else(|| PartialError::new(PartialErrorKind::StateUnavailable))?;
    let state = PartialState::load(&workspace.join("state"), &latest, &PartialLimits::default())?;
    PartialFile::open(state, PartialOpenContext { output_root: workspace.join("output"),
        state_root: workspace.join("state"), expected_member: member, expected_anchor: latest,
        protection: catalogue(), limits: PartialLimits::default(), progressive_limits: ProgressiveLimits::default(),
        anchors, control: SessionControl::default(), password: None })
}
# fn main() {}
```

Drive `poll_event` and `PartialFile::poll_verify` with your executor's context. Do not spin on provider waits. The source session and partial controls are independent; cancel the partial control only when you intend to stop its file operations. Ordinary filesystem reads are fine, but external writes, truncation, renaming, hardlink changes or replacing the roots invalidate ownership checks. Size, metadata, state, descriptor and event limits are enforced before their corresponding work; synchronous durable CAS and sync costs are intentional.

A persistent session keeps every opened original volume source open so later refills can revisit it, and each one counts against `ProgressiveLimits::volume_handles` (default 64, ceiling 4096). Raise that limit for sets with more volumes; past it, opening the next volume fails with `Limit { resource: VolumeHandles, .. }` rather than closing earlier sources.

A persistent session resumes a set after a restart. Start `new_partial` again with the same output root, `state_dir`, `ArchiveBinding` and anchor store (and the password of an encrypted set). The session walks the archive from the first volume as before; at each member header it derives the member's `MemberKey` (binding, member ordinal, digest of the first header) and asks the anchor store for it. A member with an anchor is adopted instead of created, and the session delivers `PartialAdopted { member, state, produced, finished }` where it would deliver `PartialReady`; obtain its handle with `partial_file` as usual. Adoption creates and rewrites nothing: it loads the anchored state, rebinds the output and bundle (the native identities recorded at genesis must match), checks the paths against the current declaration as a creation does and registers them as exclusions, and rehashes the known output, so it costs a local read of the member's known output, like `PartialFile::open`. The output path, name and size, the first part and its header witness, and later every part the state already records (with its header witness) must match the archive being read.

- A member whose canonical finish is committed (`finished`), with or without holes left, is not extracted again. Its parts are walked header by header: the session reads each volume's headers but seeks over the member's data, so no data byte of it is read from the source. Its `MemberFinished` follows with its current outcome (`PersistentComplete` with its verdict, or `PersistentPartial` while holes remain), and nothing is committed for it.
- Any other member continues from its committed `produced`. The session seeks to the packed offset that maps there and feeds the member machine from it; nothing before it is read again, except, for an encrypted member, the previous 16-byte ciphertext block, which is the CBC state at that point (it may lie partly in the previous volume; if the source answers it as a hole, the first block after the resume point is a `CipherNeighbour` hole). The machine's hash state at the resume point is rebuilt from the known output: the member CRC32 by combining the leaves the reopen rehash verified, its BLAKE2sp (when the member has one) and the current part's CRC32/BLAKE2sp by reading that output back. If the output before the resume point has holes, or holds alt output (from `fill`), the member check (or the part check) is not judged while streaming, as after a hole; `poll_verify` returns `Incomplete` until holes are filled, and then judges the output. A resumed member's streaming checks never end the session: archive bytes a `fill_packed` wrote cannot be told apart from extracted output, so a mismatch marks the check missing and `poll_verify` reports it as `Bad` or `PartBad`, while the session goes on with the next member, as it does without a restart. The machine starts the part it resumes in, so that part is checked as its own header declares. An encrypted part's checks cover ciphertext the resume skipped, so the part the member resumes in is not checked (encrypted parts never report plaintext part results anyway); member checks are unaffected. A member resumed exactly at a part boundary resumes at the end of the earlier part, whose check is then judged on the rebuilt hash. A member whose every output byte was committed but whose canonical finish was not only performs the finish.
- Holes recorded before the crash stay holes and stay fillable; output an uncommitted group wrote is unknown to the anchored state, so it is extracted again. Damage declared with `declare_hole` on bytes the earlier session had not reached yet is not remembered: declare it again. Damage declared on the resumed session on bytes its walk then skips (output already produced, of a finished or the resumed member) is applied to that output when the walk passes it: it becomes `DeclaredBad` holes, delivered as `Hole` events, and leaves the pending set. Damage on an encrypted member's previous ciphertext block, declared before or while the session reads it, makes the output decrypted from that block `DeclaredBad` holes and the first block after the resume point a `CipherNeighbour` hole.
- A crash during the resumed session leaves the same kind of state, and the next session resumes again.
- Members the earlier session never reached are created as usual. The reserved cursor field of the state stays unused: the resume point is derived from the committed `produced` and the recorded part map, so the state format is unchanged.
- With `VolumeSource::extends_protection`, the restarted provider may again declare only the volumes known so far: adopted paths are checked against the declaration current at adoption, and later extensions are checked against them like any created member's paths.

Adoption is refused, with the session failing on the typed error and every file left as it is, when the member does not match: `BindingMismatch(Member)` for another output path, name or size; `BindingMismatch(Source)` for a recorded part or header witness that differs; `BindingMismatch(Output)` for a replaced output, parent or bundle (other native identities); `OutputChanged` for known output whose bytes changed; `StateUnavailable` when the anchored state is gone; `UnsafePath` for a path the current declaration names. Another archive whose members have the same names has other first headers and so other member keys, so its members are not adopted: creating them finds the existing outputs and fails with `AlreadyExists`, exactly as before, and the existing output is never overwritten. We chose failing the session over skipping the member so that a mismatch is never mistaken for a member that needs no work; per-member refusal (below) deliberately does not cover adoption mismatches. A member whose genesis was cut short before the output reached its full size cannot be adopted (`OutputChanged`); nothing was produced for it, so remove its anchor, bundle and output and restart.

## Damaged headers

`ProgressiveOptions::extract.damaged_input` (`Salvage`, `Resync`) applies to a persistent session as to an ordinary progressive one (`docs/compat-options.md`, "Damaged headers in a progressive session"): the same members, the same bytes and the same `ProgressiveEvent::HeaderDamaged { volume, damage }` events, each delivered before anything read from that header. The hole rule is the same: only delivered bytes are judged. A header the source has not delivered yet (`NotYet`) is waited for, never damage. A header inside a `Hole` answer (including a range declared with `declare_hole` before it was read) stops the session with `HeaderHole`, so repair can still fill it and a restart read it whole. A resync never searches across a hole; it stops with `HeaderHole` too, and on a growing source an unfinished resync waits for more bytes. The default `Refuse` is unchanged: the session stops at the damage, and nothing below applies.

Binding. A member's `MemberKey` normally holds its ordinal and a digest of its first header's bytes, and the state keeps those bytes (the header witness) and is checked against them on every adoption. Damage breaks both: a damaged header's bytes change once par2 repairs them, and damage can hide a member (a header passed over or searched past) or invent one (a header whose type byte was hit), so the ordinals of every member after it differ from those of the whole archive. A session honouring `damaged_input` therefore binds by position where damage is involved:

| first header | key ordinal | key identity (SHA-256 over) |
|---|---|---|
| whole, no damage read before it in this session | the member's ordinal | the format's domain and the header bytes, as always |
| whole, after damage in this session | `MemberKey::POSITIONAL` (`u64::MAX`) | `.../member/at/v1`, the volume index, the header offset and the header bytes |
| read past as damage (failed its checksum, read as it stands) | `MemberKey::POSITIONAL` | `.../member/salvaged-at/v1`, the volume index and the header offset |

Every domain is per format (`zipfast/plain-stored/member/...` for RAR 5.0, `zipfast/rar4-stored/member/...` for RAR 4.x). At a whole header the session asks the anchor store for the ordinal key, then the positional key, then the salvaged-position key, and adopts the first one found; with none it creates the member under the first row's key, or the second's after damage. At a damaged header it looks up and creates only the salvaged-position key. Lookups and keys under `Refuse` are exactly as before.

- A restart or resume over the same damaged bytes reads the same damage at the same places, so it derives the same keys and adopts the same members, deterministically. Members before the first damage keep their ordinary keys.
- Once a damaged header is repaired (par2, another copy), the session reads it whole and finds the member's state under the salvaged-position key. Adoption then decides: the state's witness (kept as it was read, damaged) and the repaired header are parsed and must describe the same member: name, unpacked and packed size, where the data starts, method, CRC32 and BLAKE2sp, split flags, encryption parameters and host system. Times and attributes are left out, since they change no output byte; the state keeps the metadata recorded from the damaged header. The member's output path, name, size and first part must match as for any adoption. If they do, the member is rebound and resumes from what it committed. If not, the header now describes another member: the session ends with `Partial(BindingMismatch(Member))` (or `BindingMismatch(Source)` for a part whose position or geometry changed), its context naming the header's volume and offset, before anything is written for it. Data is never mixed across members. Remove that member's output and state, or start a fresh `state_dir`, and run again.
- A member after the damage is found under its positional key, which does not depend on what came before it. A member the damage hid was never created, so it is created now.
- The same holds for a later part's header: a part whose witness was read past as damage matches the repaired header when both describe the same part. A continuation header that is unreadable loses the member's later parts, as in an ordinary progressive session.
- A member first created by a run that read no damage, and later read after damage (a worse copy rather than a repair), is looked up under its ordinal and found if its ordinal did not move. If it moved, or the member's own first header is now damaged, it is not found: creation finds its output and fails with `AlreadyExists`, as for another archive whose members have the same names, and the output is left as it is.

A state whose witness was read past as damage records it in a header-witness section of its own (tag `0x5A`, version 1: the indices of the salvaged witnesses), written only when such a witness exists; reopen (`PartialFile::open`, adoption) parses that witness as it stands and every other one strictly. All other states are byte-identical to before, so existing states and anchors load and adopt unchanged. A build from before this section refuses a state that carries it with `StateVersion`, and refuses an unknown section version the same way. Use the same `damaged_input` choice when resuming a set: a `Refuse` session does not look up positional keys. A damaged header's attributes are applied as its output's permissions once the member verifies (as the whole-archive runners apply them); a damaged mode that makes the output unreadable to its owner also stops a later adoption from reading it back. `tests/persistent_salvage.rs` checks each point.

## Damaged members: `keep_broken` and unverified output

The output of a persistent session is written in place as it is extracted, so nothing it wrote is ever removed; what `extract::Options::keep_broken` and `unverified_output` change is whether a damaged member ends the session and how it is reported. Both default off, and then nothing changes. `tests/persistent_keep_broken.rs` checks each point.

- **A member failing its checksum** (`keep_broken`). A member failing its final CRC32 or BLAKE2sp that the session does not turn into a `DeclaredBad` hole (see "A part that fails its own check": a member in one part, for one) ends the session by default with `Rar(Integrity { .. })`, before the members after it. With `keep_broken` the member is judged as a resumed member is: the mismatch is left to verification, its canonical finish is committed with every byte written, and `MemberFinished` reports `PersistentComplete` with `Verdict::Bad` (verification judges the output again). The member is kept with the archive's modified time and permissions, as the whole-archive runners keep a broken file, best effort and with one difference: the owner keeps read and write permission (the mode is applied `| 0o600`), so the output can still be adopted, reopened, re-verified and repaired; once a repaired member verifies `Ok`, verification applies the archive's mode exactly, as for any member. The session goes on with the next member. A restart adopts the member finished and reports the same verdict without reading it again (with or without the option). Only a member's final checksum mismatch is kept this way; a size or cipher failure, and an encrypted part failing its own check (it covers ciphertext, which verification can't judge again from the output, so the failure would be lost), still end the session.
- **A member cut off** (`keep_broken` with `UnverifiedOutput::Emit`). A missing volume (`VolumeAnswer::Missing`) or a set truncated inside the member (a volume whose final length ends inside the member's part: a later part's data or header, or the first part's data) ends the session with `MissingVolume` or `Truncated`, and by default reports nothing more for the member being extracted. With both options, the session first delivers the events it still holds (`Hole`, `BytesWritten`), then `MemberFinished` with `MemberOutcome::PersistentUnverified { member, state, expected, missing }`: the output keeps every byte extracted so far, unverified (no check judged it), with the archive's metadata applied as for a kept `Bad` member above (owner read and write kept), `missing` lists the output ranges still unknown (holes and the part never reached, as `PartialFile::remaining`), and `state` is the committed state (the open group is committed first). The next `poll_event` returns the failure. Nothing else is committed: the member is not finished, so a later session over the same roots and anchor store adopts it and resumes at its committed `produced`, cut off and reported the same while the volume is still missing, and finished `Ok` once it is there (after a repair or a late download). A part running past its volume's final length ends the session with `Truncated` under every setting, before the part is recorded (until the release after #330 the default was `Partial(StateMalformed)`, which wrongly called the saved state malformed).
- **A member whose first part is cut.** A volume whose final length ends inside the data of a member's first part ends the session with `Truncated` by default (and with `keep_broken` alone) before the member is created: nothing of it is written, and no state exists for it (until the release after #330 this was `Partial(StateMalformed)`). With `keep_broken` and `Emit` the member is created with its first part recorded *cut short* (see below), the bytes the volume holds are extracted (an encrypted member's up to the last whole cipher block), and it is reported `PersistentUnverified` with the rest missing, then `Truncated`, exactly as a later part cut off. A restart adopts it unfinished and resumes it: reported the same while the volume is still short, finished `Ok` once it is whole (a split member then continues into its later volumes). A cut inside the first part's header leaves no member to create: the session ends `Truncated` as for any truncated header.
- A cut between members reports nothing (no member was cut off). A member walked past finished (adopted after a restart) is never reported unverified. Other failures (a canceled session, a limit, an output error) are not reports of damage and end the session as before.
- **Cut parts in the state.** A part recorded cut short keeps the geometry its header gives (packed range, output range, checks) and the admission of its volume as observed, a final length ending inside the part's data; the state lists the part in a header-witness section of its own (tag `0xC7`, version 1: a count and the ascending part ordinals), written only when such a part exists, so every other state stays byte-identical and loads, adopts and reopens unchanged. On load the listed parts, and only they, may run past their volume's final length, and only from inside their data (after the header the witness matches). A build from before this section refuses a state that carries it with `StateVersion` (an unknown section), and refuses an unknown section version the same way; a malformed listing (empty, out of order, repeated, naming no part, or a part that lies within its volume) is `StateMalformed`. The listing records the observation made when the part was recorded: after a repair the member resumes, finishes and verifies with the mark kept. `PartialFile::open` and `load_held` read such states as any other.

## Refused members and directory entries

A persistent session refuses, one member at a time, what it cannot keep as a persistent partial: a compressed member (`RefusalReason::Compressed { method }`), an encrypted RAR4 member (`Encrypted`), a member of unknown size (`UnknownSize`, the RAR5 flag or an all-ones RAR4 size) and a link or file copy (`Redirection`: a RAR 5.0 redirection record or a RAR4 Unix symbolic link). The member gets its `MemberStarted` as usual, and then, with no event in between, `MemberFinished` with `MemberOutcome::Refused { reason }`. Nothing is created for it: no output, no state bundle, no anchor, no parent directory, no `PartialReady`. Its data is skipped without being read: the session seeks past each of its parts, opening later volumes only to read their headers, so a refused member costs no download of its data. The session then goes on with the next member, so RustyGet can extract a refused member afterwards with an ordinary session (for example with `Overwrite::Skip` over the same root, which skips the persistent outputs that exist). Refused members still count in the member ordinals, so `MemberKey`s of later members do not depend on whether earlier ones were refused.

Only what walking past the member needs is checked: header CRCs, framing, that each later part continues the same member, as for any member, and that its data lies within its volume (data running past the volume end is `Truncated`, as reading it would be). The checks that only matter for decoding or writing (RAR4 decoder features, solid RAR4 history, an encrypted member's salt or password, the safety of its name) are not applied to a refused member, since nothing is ever created for it. Damage declared with `declare_hole` on a refused member's data is dropped when the session skips it: it was reported as `pending` and is never reported as a hole, because no output exists for it. A later part of an admitted member that would be refused (which continuation checks already exclude) still fails the session, as before. Problems that make the set unwalkable still end the session: malformed or truncated headers, header holes, and encrypted headers (`-hp`), which this path does not open.

In a solid archive every compressed member is refused, and that does not make any stored member a refusal: stored data never reads or feeds the solid history, so the stored members before, between and after them are extracted as usual. An ordinary session extracting one of the refused solid members must decode every compressed member before it in the solid group; an ordinary session walking the set from the start does that by itself, also when it skips the stored members whose outputs exist.

A directory entry creates its directory under the output root with the checks a member creation applies to its parents: each missing ancestor and the directory itself are checked against the current declaration (a path it names is `UnsafePath`) before any name is created, then created exclusively beneath its held parent (mode 0700 until its metadata is applied), its parent synced, and registered so a later extension of the declaration cannot name it. Below the output root every component, existing or created, is opened relative to its held parent without following symbolic links, for directory entries and for a file member's parents alike: a file or a symbolic link where the directory or any of its parents goes ends the session with `UnsafePath`, and nothing is created or changed through the link. (The output root itself, as the caller gives it, may be reached through links.) An existing directory is kept. The entry finishes with `MemberOutcome::Directory { created }`, where `created` means this session created the directory: for this entry, or earlier as the parent of a member stored before its entry, as RAR usually stores directory records after their files. It is not a persistent partial and has no anchor, bundle or handle.

Only a directory the session created (in either way) gets the entry's modified time and permissions; a directory that existed before the session is left exactly as it was. They are applied when the session reaches the end of the set, deepest directories first and the last entry for a directory winning, as an ordinary session does, with two exceptions so that metadata never breaks the session's own files: a directory that is, or holds, the state root or a path the declaration names (a native volume path or an auxiliary path) gets no metadata at all, and a directory that holds an output of this session keeps its owner's read, write and search permission (the entry's mode with 0700 added). A directory replaced meanwhile (including by a symbolic link) ends the session with `OutputChanged` and is left alone. A session that ends early does not apply them; a restart finds the directories existing (`created: false`) and leaves them as they are, so it does not fix up directories an earlier session created.

After a restart (see above) the walk meets the same members: refused members are refused again with the same reasons, directories are found (`created: false`), and members before and after them are adopted with the same keys.

On this session path, lost headers and volumes, compressed members as persistent partials, encrypted RAR4 members as persistent partials, encrypted-header recovery and the full 500 MB acceptance workload remain later stages. This API does not silently emulate them. A caller that decodes members itself keeps any member's output persistent with `DirectPartials` (see "Partials from a member map" below).

## Taking over an unfinished member

When the primary download dies mid-member, its session never reaches the member's end: a missing volume ends it, and a volume that never arrives parks it. To finish the member from another copy packed differently, keep its `PartialFile` and call `abandon_tail(supplied: Option<MemberChecks>)`. It ends the member at its committed `produced` and reads nothing more. `[produced, size)` becomes one hole with cause `HoleCause::TailAbandoned`, and the method returns that hole's report; its start is the offset to resume from. The member then counts as finished. Fill the hole with plaintext (`fill`, `fill_writer`, `fill_from`; for example `MemberReader` from that offset into `fill_writer`), and `poll_verify` reaches `Verdict::Ok` once every byte is known and the checks pass. The handle, output file and inode stay the same.

The checks:

- If the extraction already read the member's final checks, the archive's checks are kept (`TailChecks::Archive`). `supplied` may be `None`; if given, it must agree where both are plain values, or the call fails with `BindingMismatch(Member)`.
- Otherwise `supplied` is required (`InvalidOptions` without it): `size` must equal the member's, and it must carry a CRC-32 or BLAKE2sp. Take them from the alt's `MapMember::checks` when `keyed` is false, from the release's known size and CRC, or from the primary's final volume once its header is available (map it with `MemberMap`). They are compared as plaintext values, never keyed with the password, even for an encrypted RAR5 member whose own checks are keyed (`TailChecks::Supplied`).
- `PartialFile::tail_checks()` says which applies.

What `Verdict::Ok` claims: with `Archive` checks, what it claims for any member. With `Supplied` checks, only that the whole output matches the checks the caller gave. The prefix came from the archive; the tail came from wherever the caller filled it. Treat the result as verified only to the extent you trust those checks: a CRC-32 from the release's own listing or the alt's archive is as strong as the alt; a value from an untrusted source proves nothing. A wrong supplied CRC gives `Verdict::Bad { which: Crc32 }`. Part checks of the parts the primary recorded still run on their own ranges.

Durability: the abandon is one transaction. A crash leaves the state before it (the tail is still unproduced) or the abandoned one. Fills of the tail are ordinary fills (grouped, then committed). After a restart, reopen the handle with `PartialFile::open` and go on filling from `remaining()`. A restarted session (see the resume after a restart above) adopts the member as finished (`PartialAdopted { finished: true }`), writes nothing, and walks past any later parts of it. A session still extracting the member when it is abandoned fails with `PartialErrorKind::TailAbandoned` on its next write; the handle stays usable. Abandoning again with the same checks returns the same report; other checks are `TailAbandoned`. A member whose extraction finished has no tail (`InvalidOptions`).

Encrypted members (RAR5 AES-256-CBC): the produced prefix ends on a block boundary, and the tail is filled with plaintext, so no ciphertext, IV or key is needed for it. The abandoned hole's packed spans list only the archive bytes the recorded parts hold. `fill_packed` and `refill_from_packed` still work on holes in the produced prefix.

## Held output

When a downloader switches to another copy of the release, the output the first copy already extracted can rebuild
the second copy's articles locally instead of downloading them. Two calls say what that output holds:

- `PartialFile::held_output()` on a live handle. It commits an open group first (as `remaining()` does), and after
  an uncertain commit it rebuilds from the anchored state, so the answer is never more than is durable.
- `partial::load_held(state_root, output_root, &HeldOptions)` on a state directory no session owns. It needs
  neither the archive, nor the password, nor the anchor store, nor the original binding: each bundle's output path
  is `output_root` joined with the relative path its state records, so the output tree may have been moved as a
  whole.

Both return a `HeldOutput`:

| field | meaning |
|---|---|
| `output_path`, `relative_output` | the output file, absolute and relative to the output root |
| `member`, `name`, `size` | the member the state belongs to: its `MemberKey`, its name as the archive stores it, its unpacked size |
| `checks` | plaintext `MemberChecks` when known: the archive's, or those supplied to `abandon_tail`. `None` until the extraction has read them, and for an encrypted RAR 5.0 member whose checks are keyed with the password |
| `finished` | the extraction reached the end, or the tail was abandoned |
| `good` | output ranges known good, sorted and disjoint: written, committed and not inside any hole (declared bad, missing, cipher neighbour, abandoned tail). Plaintext filled from another copy counts once committed |

`good` and `remaining()` together tile `[0, size)`.

`load_held` returns a `HeldScan`: `held`, one `HeldOutput` per readable bundle, and `skipped`, each unreadable bundle
with its `PartialError`. Only a failure to list `state_root` itself is an error. It is read-only: it never writes,
creates, renames, compacts or deletes, and never takes a bundle over.

- A bundle a session holds is skipped with `Busy`. Each bundle's `lock` file is probed with a shared, non-blocking
  advisory lock while it is read, so a session opening that bundle at the same moment gets `Busy` and can retry.
- Without the anchor store, the newest record (highest sequence) is used. That is safe: an intent record marks the
  output it may change unknown, and a commit record is written only after its output was synced, so no record
  claims bytes the output does not hold. A record that fails its checksum (or is too short to carry one) is
  ignored, since a record torn by a crash was never anchored. When two records share the newest sequence, only
  output both call good is returned, and leaves they share count once against `CrcLeaves`.
- Any other damage skips the bundle: a record whose checksum holds but which has an unknown version or a malformed
  field, a missing or corrupt page the newest record names, a record of another member. An older record is never
  used in its place, since a newer one may have taken output back.
- Every file is opened read-only, without following a symbolic link and without blocking, so a state directory on
  read-only media or owned by another user can be read. A FIFO or any other non-regular file in place of `lock`, a
  record or a page skips the bundle with `UnsafePath` instead of stalling.
- The output file must be a regular file (`UnsafePath` otherwise; a missing one is an `Io` error). When it is not
  the file the state was written for (another inode, as after a copy across file systems, or another length), every
  good range is re-read and kept only where its recorded CRC-32 still matches. `HeldOptions::rehash` re-reads
  always, at the cost of reading all held output.
- `HeldOptions::limits` bounds each bundle's read, including its total record count and bytes (`journal_records`,
  `journal_bytes`, every record file counted, torn ones included); a bundle over a bound is skipped with
  `PartialErrorKind::Limit`. The defaults read any state a session with default limits wrote.
  Directory entries whose names are not bundle names are ignored.

To reuse held output in the other copy's own partial, fill its holes from the held file with `fill`, `fill_writer`
or `fill_from` over `good`; the member's checks at the end prove the result.


## Partials from a member map

A downloader that decodes members itself, such as one feeding `zipfast::map::FeedDecoder` as articles arrive (see
`docs/feed-decoder.md`), has no session to create its partials. `DirectPartials` creates them straight from a
`MemberMap`: no session, no header read again, no per-piece hole transactions.

```rust,ignore
use zipfast::partial::{DirectOptions, DirectPartials, DirectSink, PartialLimits};

let parts = DirectPartials::new(DirectOptions {
    binding, output_root, state_dir, naming: PartialNaming::ArchivePath,
    limits: PartialLimits::for_members(members.len()),
    progressive_limits: ProgressiveLimits::default(),
    anchors, control: SessionControl::default(),
    protection,            // Complete: the set's volumes and other inputs
    password,              // only to verify RAR 5.0 checks keyed with it; never stored
})?;
let member = parts.open(&map, index)?;   // DirectOrigin::Created, or Adopted after a restart
let mut sink = DirectSink::new(member.file);
decoder.run(&mut articles, &mut sink)?;  // writes join the open group commit
```

**Birth.** `open` creates the output file exclusively at its full size (never over an existing file:
`AlreadyExists`), at the member's sanitized archive path under `output_root` (`relative_output`; `open_at` takes
another relative path), with its state bundle and anchor, in the same durable genesis a session's member gets: the
intent is anchored before the output reaches its full size, and the output and its directories are synced before
the commit is. Every parent directory is opened without following symbolic links and checked against the
declaration first, the output and bundle are bound by native identity, and the bundle and output are locked, as
for a session's member. The member is born with all of `[0, size)` unknown, and nothing is recorded for that: a
direct state's validity ledger lists only known output, so the genesis costs the same for 1 KB and 1 GiB (a few
hundred bytes of state and about a dozen syncs). The member's checks (the map's CRC32 and BLAKE2sp, and for RAR 5.0
members whose checks are keyed, the KDF parameters that derive the key again) and the name, size, modified time and
Unix mode are recorded at birth. Directories and members of unknown size are refused.

**Writing.** Output is plaintext at output offsets, in any order and in pieces: `DirectSink` (a `FeedSink`),
`PartialFile::fill`, `fill_writer` or `fill_from`. Any unknown byte may be written; a byte already known must be
written with the same value (`OverlapMismatch` otherwise) and is not written again, so a decoder restored from an
older snapshot that offers committed output again rewrites nothing. `DirectSink::applied_bytes` counts the bytes it
wrote. Writes join group commits exactly as extraction writes do (`group_commit_bytes`, `group_commit_interval`):
one anchored intent, then output with no durable work, then one commit. `remaining()` lists the unknown output:
what the decoder lost to holes and has not repaired, and what it has not reached. There are no `Hole` records; a
direct member has no packed mapping, so `fill_packed`, `refill_from_packed` and `abandon_tail` are
`UnsupportedMethod`, and `declare_hole` finds nothing to declare.

**Reading back.** `DirectSink::read_held` gives back the contiguous known output from an offset: what this handle
wrote, committed or still in the open group, and after a restart what the durable state knows. Compressed decoders
read their window back through it.

**Solid streams (`SolidStreamSink`).** A solid RAR 5.0 successor started from a `SolidCarry` after a restart
(`FeedDecoder::resume_solid`), or any solid member or 7z folder member that reads output before its own start,
needs `FeedSink::read_earlier`, which `DirectSink` (one member) cannot give. `SolidStreamSink` wraps the direct
partials of the members of one stream, in stream order, the last being the member being decoded: `write_at` and
`read_held` go to that member's `DirectSink` (member offsets), `read_earlier(stream_offset, buf)` reads the output
the earlier members' partials know, across member boundaries, and stops at the first byte not known (a hole an
earlier member skipped and has not repaired), so the decoder fails with `EarlierOutput` rather than reading a
guess. `stream_slots(&map, index)` gives the layout (member, stream start, size) from the map: RAR 4.x and 5.0
compressed members back to the stream's first (the sizes before it, as `FeedDecoder::stream_start`), a 7z member's
folder offset. `SolidStreamSink::open(&partials, &map, index)` opens (or adopts after a restart) every member up to
`index`; no handle of those members may be live (`Busy` otherwise), so in-session use opens the first member and
goes on with `next_member(&partials, &map, next)` as the decoder hands over (`next_solid`), keeping the earlier
handles. `set_cursor` and `commit` act on the current member. After a restart, `open` the member to resume, restore
its decoder (`resume_solid` from the stored `SolidCarry`, or `restore` from the member's cursor) and run it.
Output the earlier members hold stays the plaintext they wrote; a carry from a member that skipped a hole is
`unproven` as before, and the successor stays unproven until its own CRC matches.

**Verification.** `poll_verify` combines the CRC32 of the known leaves and checks BLAKE2sp as for any member (see
"Streaming BLAKE2sp" below), and returns `Verdict::Ok` once every byte is known and every check the map recorded passes; until then
`Incomplete`, with the unknown ranges as `holes`. A direct member needs no canonical finish: its checks came from the
map. A member whose map records no check stays `Incomplete { missing_checks: true }`. Checks keyed with the
password (RAR 5.0 encrypted members) need `DirectOptions::password` (or `PartialOpenContext::password` on reopen);
without it verification ends in `PasswordRequired`. Hash keys are derived once per KDF salt and count for a set.

**Any member the decoder handles.** The output is plaintext, so the container and method do not matter: stored
and compressed RAR 5.0 and RAR 4.x members, plain or encrypted, sets with encrypted headers (`-hp`, the map built
with the password), and 7z members (Copy, LZMA2, under 7zAES or not, `-mhe` or not) all keep their output this way.
The checks are the map's member checks: RAR's file CRC32 and BLAKE2sp (keyed with the password for RAR 5.0 AES
members that say so), the 7z member's CRC32. Verification judges the bytes the partial holds, never the decoder's
word: `FeedStatus::crc_ok` and `Verdict` agree because they check the same output with the same checks, but only
`poll_verify` makes a member `Ok`, and only once every byte is known. Output a compressed decoder wrote after a
restart it found over held output (unproven until its CRC matches) is known output like any other: if the CRC fails,
the verdict is `Bad`, never `Ok`.

**Cursor.** `PartialFile::set_cursor(bytes)` (or `DirectSink::set_cursor`) keeps opaque caller bytes with a direct
member's state, typically the decoder's `FeedSnapshot::to_bytes()` after each `run`; `PartialFile::cursor()` gives
them back. A cursor is written as a page of its own and becomes durable with the next commit, together with the
output written so far: the group commit at its size or interval, the next ordinary operation (`state`, `remaining`,
`poll_verify`, ...; with no group open it commits one for the cursor alone), or the last handle's drop. So set it
after the writes it describes, and the durable cursor never describes output the durable state lacks: the state may
hold more (output written after the cursor and committed with it, or by a later group), which the restored decoder
offers again and the sink skips. An unchanged cursor costs nothing; a changed one costs one page write per commit.
States with a cursor are refused by builds without it (`StateMalformed`); other states are unchanged. A session's
member has no cursor (`UnsupportedMethod`).

**Restart.** `DirectPartials::open` with the same binding, roots and anchor store finds a member whose key the store
holds and adopts it (`DirectOrigin::Adopted`): it reopens the output and bundle (the native identities recorded at
birth must match), rehashes the known output and checks that the state records this output path, name, size,
checks and facts (`BindingMismatch(Member)` otherwise). `PartialFile::open` with the anchored state reopens it too.
The member key is the binding, the member's ordinal and a digest of what the map says about it (container, name,
sizes, checks, method, piece positions), so another archive's member of the same name is another member: creating
it finds the existing output and fails with `AlreadyExists`. A later member of a 7zAES-over-Copy folder now maps
to its own blocks (`OutputMapping::CbcSkip`), so its `packed_size` and pieces, and with them its key, differ from
the maps made before zipfast mapped it: a `DirectPartial` persisted for such a member then is not found. No migration
is needed, since such members could not be decoded before. After a crash the member holds what was committed:
output an open group wrote is unknown again and must be written again. To resume a decoder, restore it from the
partial's cursor (`FeedDecoder::restore(&map, index, options, &FeedSnapshot::from_bytes(&cursor)?)`), or create
it anew when there is none. The restored decoder writes everything past its frontier again (known bytes are skipped),
repairs its lost ranges as before, and asks again (`NeedBytes`) for the packed bytes it needs that the downloader no
longer holds. What each layer needs:

| member | restored at | reads back through `read_held` | asks for again |
|---|---|---|---|
| stored, plain or AES (RAR, 7z Copy, 7zAES over Copy) | its frontier (under CBC, the block there) | nothing | from the frontier (one block earlier under CBC) |
| compressed RAR 5.0 | its last block-boundary checkpoint | the dictionary's worth of output before it | from that checkpoint |
| 7z LZMA2 | its restart point (a dictionary or state reset) | the dictionary before a state reset | from the restart point |
| compressed RAR 4.x | the member's start (no restart point inside a member) | nothing | the member's packed bytes from its start |

A restored decoder reads back only output it wrote before its cursor, which the committed state holds, so the
partial answers `read_held` for its window. A FeedDecoder `read_earlier` (solid streams, once it exists) can be
answered from earlier members' partials the same way.

**Limits.** Every member of a `DirectPartials` shares one budget: `open_partials` and `open_files` count all its
live handles together, as a session's members do. A live handle holds five descriptors (output, lock, bundle,
output root and state root) plus one per directory between the output root and the output, so the defaults
(`open_files` 64, `open_partials` 16) run out at about ten members held open. `PartialLimits::for_members(n)` raises
`open_partials` to `n` and `open_files` to `8n + 16`, each capped at 4096 (about 500 members); past that, drop the
handles of members that are done and open them again when needed. The process's descriptor limit must allow as
many. The same helper sizes a persistent session that keeps its members' handles.

Tests: `tests/persistent_direct.rs` (every container through a restart from the cursor: compressed RAR 5.0 plain
and keyed AES, compressed RAR 4.x over five volumes, a RAR 4.x `-hp` set, RAR 4.x AES stored volumes, the three
members of one 7z LZMA2 folder over three volumes, 7zAES behind encrypted 7z headers, each with articles lost and
repaired late after the restart: nothing verified before its bytes are there, exact output against a straight
extraction, `crc_ok`, `Verdict::Ok`, every byte the durable state lacked written exactly once; a process aborted with
cursors set but uncommitted, resumed from the last committed cursor; the cursor committed alone, on drop, and read
back after reopen; a member whose handles are dropped mid-feed and a process aborted with a group
open, both resumed from a decoder snapshot taken at a commit, with lost articles repaired late: exact output,
`Verdict::Ok`, nothing durable written again, the genesis and commit syncs; a 40 MB member born with the same state
as a 100 KB one; 40 members held open with `for_members`, the defaults refusing; a wrong byte verifying `Bad`).

## Streaming BLAKE2sp

BLAKE2sp cannot be combined from pieces the way CRC32 leaves are, so `poll_verify` used to read a BLAKE2sp member
back in full. Now every write into a handle's output (the session's extraction, `fill`, a `FillWriter`, refills)
also feeds a hash for each range a BLAKE2sp check covers (each part's, the member's), following writes that
continue that range in order from its start; a range that reaches its end keeps only the digest. So:

- output written in order (an extraction with no holes, or holes filled before anything after them) verifies with
  no read-back at all (`VerifyPath::ExtentCombine`);
- output written out of order (a hole filled after later bytes arrived) reads back only from the first byte that
  arrived ahead of the in-order prefix to the range's end (`VerifyPath::TargetedReadback`);
- a write inside a range already hashed (a correction) drops that range's hash, which is then read back in full.

The hashes live in memory with the handle: a handle reopened after a restart (`PartialFile::open`) reads back as
before (`VerifyPath::ReopenRehash` / `WholeReadback`). Each costs about 1 KiB per checked range while it runs.

