// Copyright (C) 2026 xbmc4lyfe
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license,
// the contents of this file are subject to the Reciprocal Public License
// ("RPL") Version 1.5, or subsequent versions as allowed by the RPL, and You
// may not copy or use this file in either source code or executable form,
// except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS"
// basis, WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR
// HEREBY DISCLAIMS ALL SUCH WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY
// WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, QUIET
// ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing
// rights and limitations under the RPL.

//! Exclusive owned ciphertext; no payload path/handle escapes this module.
use super::{
    shared::{LedgerAccess, LedgerIdentity, LedgerView},
    *,
};
use crate::extract::Cancellation;
#[cfg(unix)]
use std::{
    ffi::CStr,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::ffi::OsStrExt,
    },
};
#[cfg(unix)]
use std::{
    fs::File,
    io::{Seek, SeekFrom},
};
use std::{io::Read, path::Path};

fn fault(operation: ReadIoOperation, error: std::io::Error) -> ReadFault {
    ReadFault::Io { stage: IoStage::Ciphertext, operation, offset: 0, error }
}
#[cfg(unix)]
fn policy() -> ReadFault {
    ReadFault::UnsupportedIdentity
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) struct PrivateScope {
    pub(super) encrypted: bool,
    pub(super) object: OwnedObject,
    pub(super) parent: OwnedObject,
    pub(super) stage: IoStage,
}
#[cfg(unix)]
impl PrivateScope {
    const CIPHER: Self = Self {
        encrypted: true,
        object: OwnedObject::Ciphertext,
        parent: OwnedObject::CiphertextDirectory,
        stage: IoStage::Ciphertext,
    };
}

/// Repeated syscalls have independent attempt charges, without a long ledger borrow.
#[cfg(unix)]
pub(super) fn namespace<T>(
    ledger: &impl LedgerAccess,
    cancel: &Cancellation,
    scope: PrivateScope,
    operation: ReadIoOperation,
    mut call: impl FnMut() -> std::io::Result<T>,
) -> Result<T, ReadFault> {
    let limit = ledger.with_state(|s| s.creation_policy(scope.encrypted).map(|p| p.1))?;
    let mut retries = 0;
    loop {
        io::canceled(Some(cancel))?;
        ledger.with_state(|s| s.attempt(scope.encrypted))?;
        match syscall(operation, -1, &mut call) {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted && operation != ReadIoOperation::Unlink => {
                retries += 1;
                budget::admit(ReadResource::InterruptedRetries, limit.into(), retries)?;
            }
            Err(error) => return Err(ReadFault::Io { stage: scope.stage, operation, offset: 0, error }),
        }
    }
}
#[cfg(unix)]
fn cvt(n: libc::c_int) -> std::io::Result<libc::c_int> {
    if n == -1 { Err(std::io::Error::last_os_error()) } else { Ok(n) }
}
#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) struct Identity {
    pub(super) dev: libc::dev_t,
    pub(super) ino: libc::ino_t,
}
#[cfg(unix)]
impl Identity {
    fn of(s: &libc::stat) -> Self {
        Self { dev: s.st_dev, ino: s.st_ino }
    }
    fn matches(self, s: &libc::stat) -> bool {
        self.dev == s.st_dev && self.ino == s.st_ino
    }
    /// An observation of our own held descriptor. Portable filesystems such as exFAT renumber an inode once its
    /// name is unlinked, and a descriptor cannot change files, so there only the device is compared.
    fn held(self, s: &libc::stat, portable: bool) -> bool {
        if portable { self.dev == s.st_dev } else { self.matches(s) }
    }
}
#[cfg(unix)]
fn stat(fd: &File) -> std::io::Result<libc::stat> {
    let mut s = std::mem::MaybeUninit::uninit();
    // SAFETY: valid borrowed descriptor and initialized output on success.
    syscall(ReadIoOperation::Stat, fd.as_raw_fd(), || cvt(unsafe { libc::fstat(fd.as_raw_fd(), s.as_mut_ptr()) }))?;
    Ok(unsafe { s.assume_init() })
}
#[cfg(unix)]
fn observe_storage_parent(parent: &File, path: &CStr) -> std::io::Result<libc::stat> {
    #[cfg(target_os = "macos")]
    {
        syscall(ReadIoOperation::Stat, parent.as_raw_fd(), || native_policy::path_stat(path))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        stat(parent)
    }
}
#[cfg(unix)]
pub(super) fn trusted_dir(s: &libc::stat, uid: libc::uid_t, portable: bool) -> bool {
    dir_distrust(s, uid, portable).is_none()
}
/// Why a directory is not trusted to stage or spool in, if it is not.
#[cfg(unix)]
pub(super) fn dir_distrust(s: &libc::stat, uid: libc::uid_t, portable: bool) -> Option<DirectoryDistrust> {
    if s.st_mode & libc::S_IFMT != libc::S_IFDIR {
        Some(DirectoryDistrust::NotADirectory)
    } else if portable {
        // Portable spool directories (NFS with squashed owners, SMB, shared FUSE mounts) need only be directories.
        None
    } else if s.st_uid != uid && s.st_uid != 0 {
        Some(DirectoryDistrust::OtherOwner)
    } else if s.st_mode & 0o022 != 0 && s.st_mode & libc::S_ISVTX == 0 {
        Some(DirectoryDistrust::OthersMayWrite)
    } else {
        None
    }
}
/// Our held spool after its name was unlinked: no links, except on filesystems whose open-unlinked files still
/// report one (see `keeps_unlinked_link`).
#[cfg(unix)]
fn unlinked(s: &libc::stat, uid: libc::uid_t, portable: bool, nfs: bool) -> bool {
    trusted_file(s, 0, uid, portable) || portable && nfs && trusted_file(s, 1, uid, true)
}
/// The spool name must be gone after our unlink; anything still there means another name was unlinked instead.
#[cfg(unix)]
fn name_absent(parent: &File, name: &[u8; 41]) -> std::io::Result<()> {
    let mut s = std::mem::MaybeUninit::<libc::stat>::uninit();
    match cvt(unsafe {
        libc::fstatat(parent.as_raw_fd(), name.as_ptr().cast(), s.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
    }) {
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Ok(_) => Err(std::io::ErrorKind::AlreadyExists.into()),
        Err(error) => Err(error),
    }
}
/// Whether an unlinked open file on `fd`'s filesystem still reports one link: NFS keeps a `.nfsXXXX` silly-rename
/// name until close, and FAT/exFAT have no link counts at all (always 1). There the absent spool name is the only
/// unlink evidence.
#[cfg(unix)]
fn keeps_unlinked_link(fd: i32) -> bool {
    let mut v = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(fd, v.as_mut_ptr()) } != 0 {
        return false;
    }
    let v = unsafe { v.assume_init() };
    #[cfg(target_os = "linux")]
    {
        // `f_type` is `i64` on glibc x86_64 but narrower on some targets (musl, 32-bit).
        #[allow(clippy::unnecessary_cast)]
        let kind = v.f_type as i64;
        matches!(kind, 0x6969 | 0x2011_bab0 | 0x4d44)
    }
    #[cfg(target_os = "macos")]
    {
        let name: Vec<u8> = v.f_fstypename.iter().map(|b| *b as u8).take_while(|b| *b != 0).collect();
        matches!(name.as_slice(), b"nfs" | b"exfat" | b"msdos")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = v;
        false
    }
}
#[cfg(unix)]
pub(super) fn trusted_file(s: &libc::stat, links: libc::nlink_t, uid: libc::uid_t, portable: bool) -> bool {
    // Portable: owner and mode are whatever the filesystem reports; the link count stays exact (see `unlinked`).
    if portable {
        return s.st_mode & libc::S_IFMT == libc::S_IFREG && s.st_nlink == links;
    }
    s.st_mode & libc::S_IFMT == libc::S_IFREG && s.st_uid == uid && s.st_mode & 0o777 == 0o600 && s.st_nlink == links
}

pub(super) struct FixedCiphertext<'a> {
    bytes: Vec<u8>,
    position: usize,
    ledger: LedgerView<'a>,
    capacity: u64,
}
impl Drop for FixedCiphertext<'_> {
    fn drop(&mut self) {
        self.ledger.with_state(|s| s.release_capacity(self.capacity));
    }
}
/// Single owner. Completed file owners expose neither Write nor a descriptor.
pub(super) enum OwnedCiphertext<'a> {
    Memory(FixedCiphertext<'a>),
    #[cfg(unix)]
    File(PrivateCiphertextFile<'a>),
}

#[cfg(unix)]
pub(super) struct PrivateCiphertextFile<'a> {
    file: Option<File>,
    ledger: LedgerView<'a>,
    len: u64,
    position: u64,
    #[cfg(unix)]
    identity: Identity,
    uid: libc::uid_t,
    reserved: u64,
    scope: PrivateScope,
    /// Created through the portable fallback (see [`StagedStorage`]).
    portable: bool,
    /// Portable spool on NFS, FAT or exFAT (one link tolerated after unlink; see `keeps_unlinked_link`).
    nfs: bool,
}
impl<'a> OwnedCiphertext<'a> {
    #[allow(clippy::result_large_err)] // Inline terminal evidence is allocation independent.
    #[cfg(test)] // Standalone Task2 storage tests; production consumes admitted copy_view.
    pub(super) fn copy(
        ledger: &'a impl LedgerAccess,
        directory: &ResolvedTempDirectory,
        source: &mut (impl Read + ?Sized),
        len: u64,
        scratch: &mut [u8],
        cancel: &Cancellation,
    ) -> ZipReadResult<Self> {
        Self::copy_view(ledger.view(), Some(directory), source, len, scratch, cancel, &mut |_| Ok(()))
    }
    /// The reader capacity (one allocation attempt) [`Self::copy_view`] will charge to hold `len` bytes in memory:
    /// `len` when it is held in memory, 0 when it goes to a spool or is empty.
    pub(super) fn memory_charge(view: LedgerView<'_>, len: u64) -> u64 {
        if len <= view.with_state(|s| s.encrypted.limits.ciphertext_memory_bytes) { len } else { 0 }
    }
    /// Copies `len` bytes of `source` into memory or a private spool. `observe` sees every byte, in order, as it is
    /// stored (the WinZip AES HMAC is taken there, so authenticating takes no second read of the spool).
    #[allow(clippy::result_large_err)] // Fixed inline terminal evidence.
    pub(super) fn copy_view(
        view: LedgerView<'a>,
        directory: Option<&ResolvedTempDirectory>,
        source: &mut (impl Read + ?Sized),
        len: u64,
        scratch: &mut [u8],
        cancel: &Cancellation,
        observe: &mut dyn FnMut(&[u8]) -> Result<(), ReadFault>,
    ) -> ZipReadResult<Self> {
        let ledger = view;
        let threshold = ledger.with_state(|s| s.encrypted.limits.ciphertext_memory_bytes);
        if len <= threshold {
            let capacity = usize::try_from(len).map_err(|_| ReadFault::CounterOverflow)?;
            let mut bytes = Vec::new();
            if capacity != 0 {
                ledger.with_state(|s| s.encrypted.allocation(len))?;
                if bytes.try_reserve_exact(capacity).is_err() {
                    ledger.with_state(|s| s.release_capacity(len));
                    return Err(ReadFault::Allocation { capacity }.into());
                }
                // The allocator's requested capacity, rather than initialized length, is charged.
                assert_eq!(bytes.capacity(), capacity);
                bytes.resize(capacity, 0);
            }
            let mut owned = Self::Memory(FixedCiphertext { bytes, position: 0, ledger: view, capacity: len });
            let result = match &mut owned {
                // observed a window at a time, with cancellation checked between, as a spool's chunks are
                Self::Memory(m) => read_exact(view, source, &mut m.bytes, IoStage::Source, cancel).and_then(|()| {
                    m.bytes.chunks(io::WINDOW).try_for_each(|piece| {
                        io::canceled(Some(cancel))?;
                        observe(piece)
                    })
                }),
                #[cfg(unix)]
                _ => unreachable!(),
            };
            return match result {
                Ok(()) => Ok(owned),
                Err(e) => Err(owned.finish_error(e.into())),
            };
        }
        if scratch.is_empty() || scratch.len() > io::WINDOW {
            return Err(ReadFault::InvalidPlan.into());
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            Err(ReadFault::UnsupportedIdentity.into())
        }
        #[cfg(unix)]
        {
            let mut file = PrivateCiphertextFile::create(view, directory.ok_or(ReadFault::InvalidPlan)?, len, cancel)?;
            let copied = (|| -> Result<(), ReadFault> {
                let mut position = 0;
                while position < len {
                    let count = scratch.len().min((len - position).min(io::WINDOW as u64) as usize);
                    read_exact(view, source, &mut scratch[..count], IoStage::Source, cancel)?;
                    observe(&scratch[..count])?;
                    let mut written = 0;
                    while written < count {
                        written += io::write(
                            &view,
                            true,
                            &mut PayloadFile(file.file.as_mut().unwrap()),
                            IoStage::Ciphertext,
                            position + written as u64,
                            &scratch[written..count],
                            cancel,
                        )?;
                    }
                    position += count as u64;
                }
                file.check(cancel)?;
                file.rewind(cancel)
            })();
            match copied {
                Ok(()) => Ok(Self::File(file)),
                Err(e) => Err(Self::File(file).finish_error(e.into())),
            }
        }
    }
    pub(super) fn len(&self) -> u64 {
        match self {
            Self::Memory(m) => m.bytes.len() as u64,
            #[cfg(unix)]
            Self::File(f) => f.len,
        }
    }
    pub(super) fn read_chunk(&mut self, out: &mut [u8], cancel: &Cancellation) -> Result<usize, ReadFault> {
        io::canceled(Some(cancel))?;
        match self {
            Self::Memory(m) => {
                let n = out.len().min(io::WINDOW).min(m.bytes.len() - m.position);
                out[..n].copy_from_slice(&m.bytes[m.position..m.position + n]);
                m.position += n;
                Ok(n)
            }
            #[cfg(unix)]
            Self::File(f) => {
                if f.position == f.len {
                    return Ok(0);
                }
                let n = out.len().min(io::WINDOW).min((f.len - f.position).min(io::WINDOW as u64) as usize);
                if n == 0 {
                    return Err(ReadFault::InvalidPlan);
                }
                let n = io::read(
                    &f.ledger,
                    true,
                    &mut PayloadFile(f.file.as_mut().unwrap()),
                    IoStage::Ciphertext,
                    f.position,
                    &mut out[..n],
                    cancel,
                )?;
                if n == 0 {
                    return Err(fault(ReadIoOperation::Read, std::io::ErrorKind::UnexpectedEof.into()));
                }
                f.position += n as u64;
                Ok(n)
            }
        }
    }
    pub(super) fn rewind(&mut self, cancel: &Cancellation) -> Result<(), ReadFault> {
        match self {
            Self::Memory(m) => {
                io::canceled(Some(cancel))?;
                m.position = 0;
                Ok(())
            }
            #[cfg(unix)]
            Self::File(f) => f.rewind(cancel),
        }
    }
    #[allow(clippy::result_large_err)] // Eight inline cleanup slots (656 bytes), including allocator refusal.
    pub(super) fn finish(self) -> Result<(), ObjectCleanupReport> {
        match self {
            Self::Memory(_) => Ok(()),
            #[cfg(unix)]
            Self::File(f) => f.finish(),
        }
    }
    #[allow(clippy::result_large_err)]
    pub(super) fn finish_error(self, error: ZipReadError) -> ZipReadError {
        let ledger = match &self {
            Self::Memory(m) => m.ledger,
            #[cfg(unix)]
            Self::File(f) => f.ledger,
        };
        let error = match self.finish() {
            Ok(()) => error,
            Err(report) => error.merge_cleanup(report),
        };
        ledger.with_state(|s| error.with_usage(s.encrypted.usage, s.run.usage))
    }
    #[cfg(all(test, unix))]
    pub(super) fn is_unlinked_file(&self) -> bool {
        matches!(self, Self::File(f) if stat(f.file.as_ref().unwrap()).unwrap().st_nlink == 0)
    }
}
pub(super) fn read_exact(
    ledger: impl LedgerAccess,
    source: &mut (impl Read + ?Sized),
    mut bytes: &mut [u8],
    stage: IoStage,
    cancel: &Cancellation,
) -> Result<(), ReadFault> {
    let mut offset = 0;
    while !bytes.is_empty() {
        let n = io::read(&ledger, true, source, stage, offset, bytes, cancel)?;
        if n == 0 {
            return Err(ReadFault::Io {
                stage,
                operation: ReadIoOperation::Read,
                offset,
                error: std::io::ErrorKind::UnexpectedEof.into(),
            });
        }
        offset += n as u64;
        bytes = &mut bytes[n..];
    }
    Ok(())
}

/// A single shared finite namespace acquisition, with explicit no-ID outcome.
#[cfg(unix)]
pub(super) struct PrivateCreation<'a> {
    pub(super) parent: &'a File,
    pub(super) path: &'a CStr,
    pub(super) name: &'a mut [u8; 41],
    pub(super) tilde: bool,
    pub(super) unknown: &'a mut bool,
    /// Plain `O_EXCL` 0600 birth instead of the native private (Darwin extended-security) birth.
    pub(super) portable: bool,
}
#[cfg(unix)]
pub(super) fn create_private_at(
    ledger: &impl LedgerAccess,
    cancel: &Cancellation,
    scope: PrivateScope,
    group: &mut io::CreationGroup<'_>,
    creation: PrivateCreation<'_>,
) -> Result<File, ReadFault> {
    loop {
        group.ensure_next()?;
        namespace(ledger, cancel, scope, ReadIoOperation::Read, || random_leaf(creation.name, creation.tilde))?;
        let leaf = CStr::from_bytes_with_nul(creation.name).expect("generated private leaf");
        native_policy::check_atomic_path(creation.path, leaf).map_err(|error| ReadFault::Io {
            stage: scope.stage,
            operation: ReadIoOperation::Create,
            offset: 0,
            error,
        })?;
        let result = group.create_once(cancel, || {
            *creation.unknown = true;
            syscall(ReadIoOperation::Create, creation.parent.as_raw_fd(), || {
                if creation.portable {
                    native_policy::portable_file(creation.parent.as_raw_fd(), leaf)
                } else {
                    native_policy::atomic_file(creation.parent.as_raw_fd(), creation.path, leaf)
                }
            })
        });
        match result {
            Ok(fd) => {
                *creation.unknown = false;
                return Ok(unsafe { File::from_raw_fd(fd) });
            }
            Err(ReadFault::Io { error, .. }) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                *creation.unknown = false;
            }
            Err(error) => return Err(error),
        }
    }
}
/// Shared atomic-private birth proof before either ciphertext or output payload.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)] // Flat birth-proof inputs; two call sites.
pub(super) fn establish_private_file(
    ledger: &impl LedgerAccess,
    cancel: &Cancellation,
    scope: PrivateScope,
    file: &File,
    parent_device: libc::dev_t,
    uid: libc::uid_t,
    captured: &mut Option<Identity>,
    portable: bool,
) -> Result<libc::stat, ReadFault> {
    let mut s = namespace(ledger, cancel, scope, ReadIoOperation::Stat, || stat(file))?;
    *captured = Some(Identity::of(&s));
    if portable {
        // Born 0600 with O_EXCL; owner, device and ACL are whatever the filesystem reports. See StagedStorage.
        if !trusted_file(&s, 1, uid, true) {
            return Err(policy());
        }
        return Ok(s);
    }
    if s.st_mode & 0o077 != 0
        || s.st_uid != uid
        || s.st_mode & libc::S_IFMT != libc::S_IFREG
        || s.st_nlink != 1
        || s.st_dev != parent_device
    {
        return Err(policy());
    }
    if s.st_mode & 0o777 != 0o600 {
        namespace(ledger, cancel, scope, ReadIoOperation::DescriptorMode, || {
            cvt(unsafe { libc::fchmod(file.as_raw_fd(), 0o600) })
        })?;
        s = namespace(ledger, cancel, scope, ReadIoOperation::Stat, || stat(file))?;
        if !captured.unwrap().matches(&s) {
            return Err(policy());
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut empty = [0; 56];
        if !namespace(ledger, cancel, scope, ReadIoOperation::Stat, || {
            native_policy::private_acl(file.as_raw_fd(), &mut empty)
        })? {
            return Err(policy());
        }
    }
    if !trusted_file(&s, 1, uid, portable) {
        return Err(policy());
    }
    Ok(s)
}

#[cfg(unix)]
struct AcquiredHandle<'a> {
    file: Option<File>,
    ledger: LedgerView<'a>,
    object: OwnedObject,
    encrypted: bool,
}
#[cfg(unix)]
impl AcquiredHandle<'_> {
    fn into_file(mut self) -> File {
        self.file.take().expect("owned acquired file")
    }
}
#[cfg(unix)]
impl std::ops::Deref for AcquiredHandle<'_> {
    type Target = File;
    fn deref(&self) -> &File {
        self.file.as_ref().unwrap()
    }
}
#[cfg(unix)]
impl Drop for AcquiredHandle<'_> {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = close_scoped(self.ledger, self.encrypted, file, self.object);
        }
    }
}

#[cfg(unix)]
impl<'a> PrivateCiphertextFile<'a> {
    #[allow(clippy::result_large_err)]
    fn create(
        ledger: LedgerView<'a>,
        directory: &ResolvedTempDirectory,
        len: u64,
        cancel: &Cancellation,
    ) -> ZipReadResult<Self> {
        Self::create_scoped(
            ledger,
            directory.as_cstr(),
            directory.uid,
            len,
            cancel,
            PrivateScope::CIPHER,
            directory.storage,
        )
    }
    #[allow(clippy::result_large_err)]
    fn create_scoped(
        ledger: LedgerView<'a>,
        path: &CStr,
        uid: libc::uid_t,
        len: u64,
        cancel: &Cancellation,
        scope: PrivateScope,
        storage: StagedStorage,
    ) -> ZipReadResult<Self> {
        // Reserve the entire file and both descriptors before acquisition.
        let mut portable = storage == StagedStorage::PortableOnly;
        let mut nfs = false;
        ledger.with_state(|s| s.reserve(scope.encrypted, len, 2))?;
        let mut directory: Option<AcquiredHandle<'_>> = None;
        let mut file: Option<AcquiredHandle<'_>> = None;
        let mut named = false;
        let mut unknown_name = false;
        let mut unlinked_verified = false;
        let mut identity: Option<Identity> = None;
        let mut parent_identity: Option<Identity> = None;
        let mut name = [0u8; 41];
        let result = (|| -> Result<(), ReadFault> {
            let mut group = io::CreationGroup::new(&ledger, scope.encrypted, scope.stage, cancel)?;
            // The namespace envelope is 12*creates. At zero, even opening the
            // parent or requesting random bytes must be refused before a call.
            let creates = ledger.with_state(|s| s.creation_policy(scope.encrypted).map(|p| p.0))?;
            budget::next_creation_attempt(0, creates)?;
            let fd = namespace(&ledger, cancel, scope, ReadIoOperation::Open, || {
                cvt(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })
            })?;
            directory = Some(AcquiredHandle {
                file: Some(unsafe { File::from_raw_fd(fd) }),
                ledger,
                object: scope.parent,
                encrypted: scope.encrypted,
            });
            let parent = directory.as_ref().unwrap();
            let s = namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || stat(parent))?;
            parent_identity = Some(Identity::of(&s));
            if !portable {
                ledger.with_state(|s| s.charge_category(RunCategory::StorageBackendOperations, 1))?;
                let native = namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || {
                    #[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
                    if super::output::file::FORCE_UNSUPPORTED.with(|f| f.get()) {
                        return Err(std::io::ErrorKind::Unsupported.into());
                    }
                    native_policy::backend(parent.as_raw_fd())
                });
                match native {
                    Ok(()) => {}
                    // Outside the allow-list the spool falls back to portable storage unless the caller forbids it.
                    Err(ReadFault::Io { error, .. }) if error.kind() == std::io::ErrorKind::Unsupported => {
                        if storage == StagedStorage::NativeOnly {
                            return Err(ReadFault::UnsupportedStorage);
                        }
                        portable = true;
                    }
                    Err(fault) => return Err(fault),
                }
            }
            // refused before anything is created in it: say which directory and why (a changed identity later on
            // stays a policy fault)
            if let Some(reason) = dir_distrust(&s, uid, portable) {
                return Err(ReadFault::UntrustedDirectory { object: scope.parent, reason });
            }
            nfs = portable && keeps_unlinked_link(parent.as_raw_fd());
            let acquired = create_private_at(
                &ledger,
                cancel,
                scope,
                &mut group,
                PrivateCreation { parent, path, name: &mut name, tilde: false, unknown: &mut unknown_name, portable },
            )?;
            file =
                Some(AcquiredHandle { file: Some(acquired), ledger, object: scope.object, encrypted: scope.encrypted });
            named = true;
            establish_private_file(
                &ledger,
                cancel,
                scope,
                file.as_ref().unwrap(),
                parent_identity.unwrap().dev,
                uid,
                &mut identity,
                portable,
            )?;
            let s = namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || stat(parent))?;
            if !trusted_dir(&s, uid, portable) || !parent_identity.unwrap().matches(&s) {
                return Err(policy());
            }
            let mut s = std::mem::MaybeUninit::uninit();
            namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || {
                cvt(unsafe {
                    libc::fstatat(parent.as_raw_fd(), name.as_ptr().cast(), s.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
                })
            })?;
            let s = unsafe { s.assume_init() };
            if !identity.unwrap().matches(&s) || !trusted_file(&s, 1, uid, portable) {
                return Err(policy());
            }
            namespace(&ledger, cancel, scope, ReadIoOperation::Unlink, || {
                cvt(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr().cast(), 0) })
            })?;
            named = false;
            // The spool name itself must be gone, and our descriptor unlinked: if another file was swapped in under
            // the name, we removed that one and ours is still named. Cleanup then re-examines the name and removes
            // it only if it is still our spool.
            // Native storage needs no extra call: a zero link count on an allow-listed filesystem already proves it.
            if portable
                && namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || name_absent(parent, &name)).is_err()
            {
                named = true;
                return Err(policy());
            }
            let s = namespace(&ledger, cancel, scope, ReadIoOperation::Stat, || stat(file.as_ref().unwrap()))?;
            if !identity.unwrap().held(&s, portable) || !unlinked(&s, uid, portable, nfs) {
                named = true;
                return Err(policy());
            }
            if portable {
                // exFAT and similar renumber an inode once its last name is gone; every later check of this
                // descriptor (stage copy, stdout retirement) compares against what it holds now.
                identity = Some(Identity::of(&s));
            }
            unlinked_verified = true;
            Ok(())
        })();
        let mut error = result.err().map(ZipReadError::from);
        // This is the existing one parent-terminal observation, moved before
        // namespace retirement so an absent held-dirfd leaf can be interpreted
        // only in the freshly confirmed creation namespace. Darwin creates by
        // full spelling; Linux's relative acquisition remains tied to its FD.
        let mut parent_ok = false;
        if let Some(parent) = directory.as_ref() {
            let mut report = ObjectCleanupReport::new(scope.parent);
            let observation = ledger.with_state(|s| s.charge_category(RunCategory::EmergencyCleanup, 1));
            let observation = match observation {
                Err(fault) => Err(CleanupCause::Admission(fault)),
                Ok(()) => observe_storage_parent(parent, path).map_err(CleanupCause::Io).and_then(|s| {
                    if trusted_dir(&s, uid, portable) && parent_identity.is_some_and(|id| id.matches(&s)) {
                        parent_ok = true;
                        Ok(())
                    } else {
                        Err(CleanupCause::Policy("private storage parent spelling or identity changed"))
                    }
                }),
            };
            if let Err(cause) = observation {
                report.push(CleanupFault {
                    object: scope.parent,
                    operation: ReadIoOperation::Stat,
                    offset: None,
                    close: CloseDisposition::NotApplicable,
                    cause,
                });
            }
            if !report.is_empty() {
                error = Some(match error {
                    Some(error) => error.merge_cleanup(report),
                    None => report.into(),
                });
            }
        }
        // An unsuccessful mutation may have created its name without giving
        // us any inode identity. Presence alone never authorizes unlink.
        if unknown_name {
            let mut report = ObjectCleanupReport::new(scope.object);
            let observed = ledger.with_state(|s| s.charge_category(RunCategory::EmergencyCleanup, 1));
            let observed = match observed {
                Err(fault) => Err(CleanupCause::Admission(fault)),
                Ok(()) => {
                    let parent = directory.as_ref().expect("create attempt held its parent");
                    let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
                    let result = syscall(ReadIoOperation::Stat, -1, || {
                        cvt(unsafe {
                            libc::fstatat(
                                parent.as_raw_fd(),
                                name.as_ptr().cast(),
                                value.as_mut_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        })
                    });
                    match result {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && parent_ok => {
                            unknown_name = false;
                            Ok(())
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CleanupCause::Policy(
                            "full-path creation candidate remains unobserved after parent change",
                        )),
                        Err(e) => Err(CleanupCause::Io(e)),
                        Ok(_) => Err(CleanupCause::Policy("created name has no captured ownership identity")),
                    }
                }
            };
            if let Err(cause) = observed {
                report.push(CleanupFault {
                    object: scope.object,
                    operation: ReadIoOperation::Stat,
                    offset: None,
                    cause,
                    close: CloseDisposition::NotApplicable,
                });
                ledger.with_state(|s| s.poisoned = true);
                error = Some(error.expect("ambiguous creation failed").merge_cleanup(report));
            }
        }
        // Explicit bounded cleanup is independent of cancellation/main exhaustion.
        // A named partial file is removed only after validating all observable identities.
        if named {
            let mut report = ObjectCleanupReport::new(scope.object);
            let cleanup = (|| -> Result<(), (ReadIoOperation, CleanupCause)> {
                let parent = directory.as_ref().unwrap();
                let held = file.as_ref().unwrap();
                let mut calls = 0;
                let mut checked = |op,
                                   call: &mut dyn FnMut() -> std::io::Result<()>|
                 -> Result<(), (ReadIoOperation, CleanupCause)> {
                    calls += 1;
                    assert!(calls <= 5);
                    ledger
                        .with_state(|s| s.charge_category(RunCategory::EmergencyCleanup, 1))
                        .map_err(|_| (op, CleanupCause::Policy("cleanup allowance exhausted")))?;
                    syscall(op, -1, call).map_err(|e| (op, CleanupCause::Io(e)))
                };
                if !parent_ok {
                    return Err((ReadIoOperation::Stat, CleanupCause::Policy("private storage parent changed")));
                }
                let mut held_id = None;
                checked(ReadIoOperation::Stat, &mut || {
                    let s = stat(held)?;
                    if trusted_file(&s, 1, uid, portable) {
                        held_id = Some(Identity::of(&s));
                    }
                    Ok(())
                })?;
                let id =
                    held_id.ok_or((ReadIoOperation::Stat, CleanupCause::Policy("ciphertext held identity changed")))?;
                if identity.is_some_and(|expected| expected.dev != id.dev || expected.ino != id.ino) {
                    return Err((ReadIoOperation::Stat, CleanupCause::Policy("ciphertext held identity changed")));
                }
                let mut same = false;
                checked(ReadIoOperation::Stat, &mut || {
                    let mut s = std::mem::MaybeUninit::uninit();
                    cvt(unsafe {
                        libc::fstatat(
                            parent.as_raw_fd(),
                            name.as_ptr().cast(),
                            s.as_mut_ptr(),
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    })?;
                    let s = unsafe { s.assume_init() };
                    same = id.matches(&s) && trusted_file(&s, 1, uid, portable);
                    Ok(())
                })?;
                if !same {
                    return Err((ReadIoOperation::Stat, CleanupCause::Policy("ciphertext name changed")));
                }
                checked(ReadIoOperation::Unlink, &mut || {
                    cvt(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr().cast(), 0) }).map(|_| ())
                })?;
                named = false;
                let mut verified = false;
                checked(ReadIoOperation::Stat, &mut || {
                    let s = stat(held)?;
                    verified =
                        id.held(&s, portable) && unlinked(&s, uid, portable, nfs) && name_absent(parent, &name).is_ok();
                    Ok(())
                })?;
                if !verified {
                    return Err((
                        ReadIoOperation::Stat,
                        CleanupCause::Policy("ciphertext post-unlink identity changed"),
                    ));
                }
                unlinked_verified = true;
                Ok(())
            })();
            if let Err((operation, cause)) = cleanup {
                report.push(CleanupFault {
                    object: scope.object,
                    operation,
                    offset: None,
                    cause,
                    close: CloseDisposition::NotApplicable,
                });
            }
            if !report.is_empty() {
                error = Some(match error {
                    Some(e) => e.merge_cleanup(report),
                    None => report.into(),
                });
            }
            if named || !unlinked_verified {
                ledger.with_state(|s| s.poisoned = true);
            }
        }
        // Parent observation above and this close are each attempted once.
        if let Some(parent) = directory {
            let mut report = ObjectCleanupReport::new(scope.parent);
            if error.is_none() && scope.object == OwnedObject::Output {
                // Successful controlled acquisition requires ordinary admission.
                // Emergency close can retire the parent, never authorize success.
                let raw = parent.into_file().into_raw_fd();
                let retired = io::retire_in(
                    &ledger,
                    scope.encrypted,
                    scope.parent,
                    Some(RunCategory::StageFinalization),
                    true,
                    || syscall(ReadIoOperation::Close, raw, || cvt(unsafe { libc::close(raw) }).map(|_| ())),
                );
                if let Some(admission) = retired.admission {
                    error = Some(admission.into());
                }
                if let Some(fault) = retired.fault {
                    report.push(fault);
                }
            } else if let Err(e) = close_scoped(ledger, scope.encrypted, parent.into_file(), scope.parent) {
                report.push(e);
            }
            if !report.is_empty() {
                error = Some(match error {
                    Some(e) => e.merge_cleanup(report),
                    None => report.into(),
                });
            }
        } else {
            ledger.with_state(|s| s.retire_fd(true));
        }
        if let Some(error) = error {
            if let Some(file) = file {
                if !unlinked_verified {
                    ledger.with_state(|s| s.poisoned = true);
                }
                let mut report = ObjectCleanupReport::new(scope.object);
                if let Err(e) = close_scoped(ledger, scope.encrypted, file.into_file(), scope.object) {
                    report.push(e);
                }
                // Logical bytes are released only after confirmed close and no retained name.
                if report.is_empty() && !named && unlinked_verified {
                    ledger.with_state(|s| s.release_bytes(scope.encrypted, len));
                }
                return Err(if report.is_empty() { error } else { error.merge_cleanup(report) });
            }
            ledger.with_state(|s| {
                s.retire_fd(true);
                if !unknown_name {
                    s.release_bytes(scope.encrypted, len);
                } else {
                    s.poisoned = true;
                }
            });
            return Err(error);
        }
        Ok(Self {
            file: file.map(AcquiredHandle::into_file),
            ledger,
            len,
            position: 0,
            identity: identity.unwrap(),
            uid,
            reserved: len,
            scope,
            portable,
            nfs,
        })
    }
    #[allow(clippy::result_large_err)]
    pub(super) fn create_output(
        ledger: LedgerView<'a>,
        directory: &ResolvedTempDirectory,
        len: u64,
        cancel: &Cancellation,
        encrypted: bool,
    ) -> ZipReadResult<Self> {
        Self::create_scoped(
            ledger,
            directory.as_cstr(),
            directory.uid,
            len,
            cancel,
            PrivateScope {
                encrypted,
                object: OwnedObject::Output,
                parent: OwnedObject::OutputParent,
                stage: IoStage::Output,
            },
            directory.storage,
        )
    }
    pub(super) fn into_output(mut self) -> (File, Identity, libc::uid_t, bool) {
        // The sole reservation token takes ownership of the surviving FD/bytes.
        (self.file.take().expect("successful anonymous acquisition"), self.identity, self.uid, self.portable)
    }
    fn check(&self, cancel: &Cancellation) -> Result<(), ReadFault> {
        let s = io::operation(
            &self.ledger,
            true,
            RunCategory::StageFinalization,
            IoStage::Ciphertext,
            ReadIoOperation::Stat,
            Some(cancel),
            || stat(self.file.as_ref().unwrap()),
        )?;
        if !self.identity.held(&s, self.portable)
            || !unlinked(&s, self.uid, self.portable, self.nfs)
            || s.st_size < 0
            || s.st_size as u64 != self.len
        {
            return Err(policy());
        }
        Ok(())
    }
    fn rewind(&mut self, cancel: &Cancellation) -> Result<(), ReadFault> {
        self.check(cancel)?;
        io::operation(
            &self.ledger,
            true,
            RunCategory::StageFinalization,
            IoStage::Ciphertext,
            ReadIoOperation::Seek,
            Some(cancel),
            || {
                let file = self.file.as_mut().unwrap();
                syscall(ReadIoOperation::Seek, file.as_raw_fd(), || file.seek(SeekFrom::Start(0)))
            },
        )?;
        self.position = 0;
        Ok(())
    }
    #[allow(clippy::result_large_err)] // Eight inline cleanup slots (656 bytes), including allocator refusal.
    pub(super) fn finish(mut self) -> Result<(), ObjectCleanupReport> {
        self.finish_inner()
    }
    #[allow(clippy::result_large_err)] // Eight inline cleanup slots (656 bytes), including allocator refusal.
    fn finish_inner(&mut self) -> Result<(), ObjectCleanupReport> {
        let Some(file) = self.file.take() else {
            return Ok(());
        };
        let mut report = ObjectCleanupReport::new(self.scope.object);
        let admitted = self.ledger.with_state(|s| s.charge_category(RunCategory::EmergencyCleanup, 1));
        let observation = if admitted.is_ok() {
            stat(&file).map_err(CleanupCause::Io).and_then(|s| {
                if self.identity.held(&s, self.portable) && unlinked(&s, self.uid, self.portable, self.nfs) {
                    Ok(())
                } else {
                    Err(CleanupCause::Policy("ciphertext identity changed"))
                }
            })
        } else {
            Err(CleanupCause::Policy("cleanup allowance exhausted"))
        };
        let verified_unlinked = observation.is_ok();
        if let Err(cause) = observation {
            report.push(CleanupFault {
                object: self.scope.object,
                operation: ReadIoOperation::Stat,
                offset: None,
                cause,
                close: CloseDisposition::NotApplicable,
            });
        }
        match close_scoped(self.ledger, self.scope.encrypted, file, self.scope.object) {
            Ok(()) if verified_unlinked => {
                self.ledger.with_state(|s| s.release_bytes(self.scope.encrypted, self.reserved))
            }
            Ok(()) => self.ledger.with_state(|s| s.poisoned = true),
            Err(e) => report.push(e),
        }
        if report.is_empty() { Ok(()) } else { Err(report) }
    }
}
#[cfg(unix)]
fn close_scoped(ledger: LedgerView<'_>, encrypted: bool, file: File, object: OwnedObject) -> Result<(), CleanupFault> {
    let raw = file.into_raw_fd();
    io::retire_once(&ledger, encrypted, object, || {
        syscall(ReadIoOperation::Close, raw, || cvt(unsafe { libc::close(raw) }).map(|_| ()))
    })
}
#[cfg(unix)]
impl Drop for PrivateCiphertextFile<'_> {
    fn drop(&mut self) {
        let _ = self.finish_inner();
    }
}

/// A bounded, single snapshot for both future plan geometry and spool opening.
/// Keeping this value prevents a factory from querying environment state twice.
pub(super) enum ResolveCharge {
    Group,
    Attempt,
}
pub(super) struct ResolvedTempDirectory {
    bytes: Vec<u8>,
    #[cfg(unix)]
    uid: libc::uid_t,
    /// Native or portable spool storage, from the context's [`StagedStorage`].
    pub(super) storage: StagedStorage,
    identity: LedgerIdentity,
}
impl ResolvedTempDirectory {
    pub(super) const CAPACITY: usize = 4096;
    #[cfg(test)] // Standalone encrypted admission/resolver controls; production uses the scoped retained plan choice.
    pub(super) fn resolve(
        ledger: &impl LedgerAccess,
        configured: Option<&Path>,
        cancel: &Cancellation,
    ) -> Result<Self, ReadFault> {
        let retries = ledger.with_state(|s| s.encrypted.limits.interrupted_retries);
        Self::resolve_charged(ledger, configured, cancel, retries, |charge| {
            ledger.with_state(|s| match charge {
                ResolveCharge::Group => s.charge_category(RunCategory::PathSteps, 1),
                ResolveCharge::Attempt => s.attempt(true),
            })
        })
    }
    /// Task4 supplies finite pre-plan bootstrap charges, then carries this same
    /// bounded value into ActionPlan derivation/binding and file acquisition.
    #[cfg(all(test, unix))]
    pub(super) fn resolve_charged(
        ledger: &impl LedgerAccess,
        configured: Option<&Path>,
        cancel: &Cancellation,
        retries: u64,
        charge: impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<Self, ReadFault> {
        Self::resolve_inner(ledger, configured, cancel, retries, true, charge)
    }
    #[cfg(unix)]
    pub(super) fn resolve_plan(
        ledger: &impl LedgerAccess,
        configured: Option<&Path>,
        cancel: &Cancellation,
        retries: u64,
        charge: impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<Self, ReadFault> {
        Self::resolve_inner(ledger, configured, cancel, retries, false, charge)
    }
    #[cfg(unix)]
    fn resolve_inner(
        ledger: &impl LedgerAccess,
        configured: Option<&Path>,
        cancel: &Cancellation,
        retries: u64,
        encrypted: bool,
        mut charge: impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<Self, ReadFault> {
        charge(ResolveCharge::Group)?;
        ledger.with_state(|s| {
            if encrypted {
                s.encrypted.allocation(Self::CAPACITY as u64)
            } else {
                s.reserve_capacity(Self::CAPACITY as u64)
            }
        })?;
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(Self::CAPACITY).is_err() {
            ledger.with_state(|s| s.release_capacity(Self::CAPACITY as u64));
            return Err(ReadFault::Allocation { capacity: Self::CAPACITY });
        }
        let mut resolved = Self { bytes, uid: 0, identity: ledger.identity(), storage: StagedStorage::Auto };
        let result = (|| -> Result<(), ReadFault> {
            io::canceled(Some(cancel))?;
            charge(ResolveCharge::Attempt)?;
            // Infallible identity snapshot; trusted process credentials remain fixed
            // for the action. All later trust checks reuse it without extra syscalls.
            resolved.uid = unsafe { libc::geteuid() };
            if let Some(path) = configured {
                resolved.set(path.as_os_str().as_bytes())?;
            } else {
                io::canceled(Some(cancel))?;
                charge(ResolveCharge::Attempt)?;
                // SAFETY: Unix process environment reads rely on the documented
                // process-wide environment-mutation contract (no concurrent unsafe
                // mutation). No private mutex can synchronize arbitrary C writers.
                // The pointer is consumed here, before any callback/syscall; only
                // indices 0..CAPACITY are examined, stopping at the first NUL.
                let value = unsafe { libc::getenv(c"TMPDIR".as_ptr()) };
                if !value.is_null() {
                    for i in 0..Self::CAPACITY {
                        let byte = unsafe { *value.add(i) } as u8;
                        if byte == 0 {
                            break;
                        }
                        resolved.bytes.push(byte);
                    }
                    if resolved.bytes.len() == Self::CAPACITY {
                        return Err(ReadFault::InvalidPlan);
                    }
                    resolved.terminate()?;
                } else {
                    resolved.platform_default(cancel, retries, &mut charge)?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            drop(resolved);
            ledger.with_state(|s| s.release_capacity(Self::CAPACITY as u64));
            return Err(error);
        }
        Ok(resolved)
    }
    #[cfg(all(test, not(unix)))]
    pub(super) fn resolve_charged(
        _ledger: &impl LedgerAccess,
        _configured: Option<&Path>,
        _cancel: &Cancellation,
        _retries: u64,
        _charge: impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<Self, ReadFault> {
        Err(ReadFault::UnsupportedIdentity)
    }
    #[cfg(not(unix))]
    pub(super) fn resolve_plan(
        _ledger: &impl LedgerAccess,
        _configured: Option<&Path>,
        _cancel: &Cancellation,
        _retries: u64,
        _charge: impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<Self, ReadFault> {
        Err(ReadFault::UnsupportedIdentity)
    }
    #[cfg(unix)]
    fn set(&mut self, path: &[u8]) -> Result<(), ReadFault> {
        if path.len() >= Self::CAPACITY || path.contains(&0) {
            return Err(ReadFault::InvalidPlan);
        }
        self.bytes.extend_from_slice(path);
        self.terminate()
    }
    #[cfg(unix)]
    fn terminate(&mut self) -> Result<(), ReadFault> {
        if self.bytes.is_empty() {
            self.bytes.push(b'.');
        }
        if self.bytes.len() >= Self::CAPACITY {
            return Err(ReadFault::InvalidPlan);
        }
        self.bytes.push(0);
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn platform_default(
        &mut self,
        cancel: &Cancellation,
        retry_limit: u64,
        charge: &mut impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<(), ReadFault> {
        self.bytes.resize(Self::CAPACITY, 0);
        let mut retries = 0;
        let needed = loop {
            io::canceled(Some(cancel))?;
            charge(ResolveCharge::Attempt)?;
            let result = syscall(ReadIoOperation::Directory, -1, || {
                // SAFETY: exactly CAPACITY writable bytes; confstr reports required
                // length and never writes beyond that supplied capacity.
                let n = unsafe {
                    libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, self.bytes.as_mut_ptr().cast(), Self::CAPACITY)
                };
                if n == 0 { Err(std::io::Error::last_os_error()) } else { Ok(n) }
            });
            match result {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    retries += 1;
                    budget::admit(ReadResource::InterruptedRetries, retry_limit.into(), retries)?;
                }
                result => break result,
            }
        };
        self.complete_default(needed)
    }
    #[cfg(any(target_os = "macos", all(test, unix)))]
    fn complete_default(&mut self, needed: std::io::Result<usize>) -> Result<(), ReadFault> {
        match needed {
            Ok(n) if n > 0 && n <= Self::CAPACITY => {
                self.bytes.truncate(n);
                if n == 1 {
                    self.bytes.clear();
                    self.set(b".")?;
                }
                Ok(())
            }
            Ok(_) => Err(ReadFault::InvalidPlan),
            Err(_) => {
                self.bytes.clear();
                self.set(b"/tmp")
            }
        }
    }
    #[cfg(all(test, unix))]
    pub(super) fn test_confstr(&mut self, needed: std::io::Result<usize>) -> Result<(), ReadFault> {
        self.bytes.resize(Self::CAPACITY, b'x');
        if let Ok(n) = &needed
            && *n > 0
            && *n <= Self::CAPACITY
        {
            self.bytes[*n - 1] = 0;
        }
        self.complete_default(needed)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    fn platform_default(
        &mut self,
        _cancel: &Cancellation,
        _retries: u64,
        _charge: &mut impl FnMut(ResolveCharge) -> Result<(), ReadFault>,
    ) -> Result<(), ReadFault> {
        self.set(b"/tmp")
    }
    pub(super) fn finish_capacity(self, ledger: &impl LedgerAccess) -> Result<(), ReadFault> {
        if self.identity != ledger.identity() {
            return Err(ReadFault::InvalidPlan);
        }
        drop(self);
        ledger.with_state(|s| s.release_capacity(Self::CAPACITY as u64));
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn test_path(&self) -> &[u8] {
        &self.bytes[..self.bytes.len() - 1]
    }
    pub(super) fn path_bytes(&self) -> usize {
        self.bytes.len() - 1
    }
    #[cfg(unix)]
    fn as_cstr(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.bytes).expect("bounded resolved C path")
    }
}

/// Shared fixed-sized namespace spelling; callers charge its one entropy request.
#[cfg(unix)]
pub(super) fn random_leaf(name: &mut [u8; 41], tilde: bool) -> std::io::Result<()> {
    let mut random = [0u8; 16];
    random_name_bytes(&mut random)?;
    // `.zipfast-` (crate::output::STAGED_PREFIX), or `~zipfast-` where a leading dot is unwanted, then 31 hex digits
    name[..9].copy_from_slice(if tilde { b"~zipfast-" } else { b".zipfast-" });
    for i in 0..31 {
        let b = random[i / 2];
        let digit = if i % 2 == 0 { b >> 4 } else { b & 15 };
        name[9 + i] = b"0123456789abcdef"[digit as usize];
    }
    name[40] = 0;
    Ok(())
}

#[cfg(target_os = "linux")]
fn random_name_bytes(bytes: &mut [u8; 16]) -> std::io::Result<()> {
    // One actual kernel request: libc getentropy may internally retry getrandom.
    let n = unsafe { libc::syscall(libc::SYS_getrandom, bytes.as_mut_ptr(), bytes.len(), 0) };
    if n == -1 {
        Err(std::io::Error::last_os_error())
    } else if n as usize != bytes.len() {
        Err(std::io::ErrorKind::UnexpectedEof.into())
    } else {
        Ok(())
    }
}
#[cfg(all(unix, not(target_os = "linux")))]
fn random_name_bytes(bytes: &mut [u8; 16]) -> std::io::Result<()> {
    cvt(unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) }).map(|_| ())
}

pub(super) fn syscall<T>(
    operation: ReadIoOperation,
    fd: i32,
    call: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    #[cfg(test)]
    {
        let mut hook = hooks::HOOK.with(|state| state.borrow_mut().take());
        let error = hook.as_mut().and_then(|h| h(operation, fd));
        hooks::HOOK.with(|state| *state.borrow_mut() = hook);
        if let Some(error) = error {
            return Err(error);
        }
    }
    #[cfg(not(test))]
    let _ = (operation, fd);
    call()
}

#[cfg(unix)]
struct PayloadFile<'a>(&'a mut File);
#[cfg(unix)]
impl Read for PayloadFile<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        syscall(ReadIoOperation::Read, self.0.as_raw_fd(), || self.0.read(bytes))
    }
}
#[cfg(unix)]
impl std::io::Write for PayloadFile<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        syscall(ReadIoOperation::Write, self.0.as_raw_fd(), || std::io::Write::write(self.0, bytes))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

// A syscall fault/namespace mutation seam exists only in unit-test builds.
#[cfg(test)]
pub(super) mod hooks {
    use super::*;
    pub(in crate::zip::read) type Hook = Box<dyn FnMut(ReadIoOperation, i32) -> Option<std::io::Error>>;
    thread_local! { pub(in crate::zip::read) static HOOK: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) }; }
}

#[cfg(all(test, unix))]
mod leaf_tests {
    #[test]
    fn stage_leaves_carry_the_zipfast_prefix() {
        for (tilde, prefix) in [(false, b".zipfast-"), (true, b"~zipfast-")] {
            let mut name = [0u8; 41];
            super::random_leaf(&mut name, tilde).unwrap();
            assert_eq!(&name[..9], prefix);
            assert!(name[9..40].iter().all(u8::is_ascii_hexdigit));
            assert_eq!(name[40], 0);
        }
    }
}
