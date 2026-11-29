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

//! The chunk header walk of a 7zAES-over-LZMA2 folder. The LZMA2 stream is the AES-CBC plaintext of the folder's
//! packed stream, and CBC decrypts any 16-byte block from that block and the one before it (the folder's IV for the
//! first). So each chunk header is read by fetching the one or two blocks it lies in, plus the block before them:
//! at most 48 packed bytes per chunk, never the payloads.

use super::{Fetched, Lzma2Error, Lzma2Index, Lzma2IndexBuilder, Lzma2IndexOptions, PackedInput, VolumesInput, Walker};
use crate::map::{CipherParams, CoderKind, MapFolder, MemberMap, MemoryInput, PackedSpan, SourceInput};
use crate::progressive::VolumeSource;
use std::{
    ffi::OsString,
    task::{Context, Poll, Waker},
};

/// The 7zAES and LZMA2 coders of a folder of exactly those two, the AES output feeding the LZMA2 input.
struct AesStage {
    /// The AES coder's packed stream: offsets over the folder's packed streams.
    packed: std::ops::Range<u64>,
    /// The AES coder's output size: the LZMA2 stream's length (the ciphertext is padded to whole blocks).
    plain_len: u64,
    /// The LZMA2 coder's output size.
    unpacked_size: u64,
    num_cycles_power: u8,
    salt: Vec<u8>,
    iv: [u8; 16],
}

impl AesStage {
    fn of(folder: &MapFolder) -> Option<Self> {
        let [first, second] = folder.coders.as_slice() else { return None };
        let (aes, lzma2) = match (first.kind, second.kind) {
            (CoderKind::Aes, CoderKind::Lzma2) => (0usize, 1usize),
            (CoderKind::Lzma2, CoderKind::Aes) => (1, 0),
            _ => return None,
        };
        let coders = &folder.coders;
        if coders.iter().any(|c| c.in_streams != 1 || c.out_streams != 1) {
            return None;
        }
        // one coder stream each: stream index = coder index
        let (aes_in, aes_out, lzma2_in, lzma2_out) = (aes as u64, aes as u64, lzma2 as u64, lzma2 as u64);
        if folder.bind_pairs != [(lzma2_in, aes_out)] || folder.packed_streams != [aes_in] {
            return None;
        }
        let Some(CipherParams::SevenZipAes { num_cycles_power, salt, iv }) = folder.cipher.clone() else {
            return None;
        };
        let packed_len = *folder.pack_sizes.first()?;
        let plain_len = *folder.unpack_sizes.get(aes_out as usize)?;
        let unpacked_size = *folder.unpack_sizes.get(lzma2_out as usize)?;
        if plain_len > packed_len || packed_len - plain_len >= 16 || packed_len % 16 != 0 {
            return None;
        }
        Some(Self { packed: 0..packed_len, plain_len, unpacked_size, num_cycles_power, salt, iv })
    }

    fn spans(&self, folder: &MapFolder) -> Vec<PackedSpan> {
        folder.packed_spans(self.packed.clone())
    }

    fn key(&self, password: &str) -> Result<[u8; 32], Lzma2Error> {
        crate::crypto::derive_7z_key(password, &self.salt, self.num_cycles_power).ok_or(Lzma2Error::KeyDerivation)
    }
}

/// The plaintext of a 7zAES packed stream, as a [`PackedInput`] for the walker: a fetch at `offset` decrypts the
/// block holding it from that block and the one before (the IV for the first).
pub(super) struct DecryptInput<P: PackedInput> {
    inner: P,
    cipher: crate::crypto::AesKey,
    iv: [u8; 16],
    plain_len: u64,
    /// The ciphertext being read for block `pending.0`: the block before it (or none for block 0) and the block.
    pending: Option<(u64, [u8; 32], usize)>,
    /// The last block decrypted: its index and plaintext.
    last: Option<(u64, [u8; 16])>,
}

impl<P: PackedInput> DecryptInput<P> {
    fn new(inner: P, key: &[u8; 32], iv: [u8; 16], plain_len: u64) -> Self {
        let cipher = crate::crypto::AesKey::new(key).expect("a 32-byte key");
        Self { inner, cipher, iv, plain_len, pending: None, last: None }
    }

    /// Fetches and decrypts block `block`, resuming a read that waited with exactly the length it asked for.
    fn block(&mut self, block: u64, cx: &mut Context<'_>) -> Result<Option<Fetched>, Lzma2Error> {
        let (from, need) = if block == 0 { (0, 16) } else { ((block - 1) * 16, 32) };
        let (mut buf, mut have) = match self.pending.take() {
            Some((b, buf, have)) if b == block => (buf, have),
            _ => ([0u8; 32], 0),
        };
        while have < need {
            match self.inner.fetch(from + have as u64, &mut buf[have..need], cx)? {
                Fetched::Filled(n) if n > 0 && n <= need - have => have += n,
                Fetched::Filled(_) => {
                    return Err(super::source_error(crate::progressive::ProgressiveFailure::new(
                        crate::progressive::FailureKind::SourceContract,
                    )));
                }
                Fetched::NotYet => {
                    self.pending = Some((block, buf, have));
                    return Ok(Some(Fetched::NotYet));
                }
                other => return Ok(Some(other)),
            }
        }
        let (mut iv, data) = if block == 0 {
            (self.iv, &mut buf[..16])
        } else {
            let (prev, data) = buf.split_at_mut(16);
            (<[u8; 16]>::try_from(&*prev).expect("16 bytes"), &mut data[..16])
        };
        self.cipher.decrypt_cbc_in_place(&mut iv, data);
        self.last = Some((block, data.try_into().expect("16 bytes")));
        Ok(None)
    }
}

impl<P: PackedInput> PackedInput for DecryptInput<P> {
    fn len(&self) -> u64 {
        // as far as the ciphertext is known, whole blocks only, and never past the AES output
        (self.inner.len() / 16 * 16).min(self.plain_len)
    }

    fn fetch(&mut self, offset: u64, buf: &mut [u8], cx: &mut Context<'_>) -> Result<Fetched, Lzma2Error> {
        if offset >= self.plain_len {
            return Ok(Fetched::Eof);
        }
        let block = offset / 16;
        if self.last.is_none_or(|(b, _)| b != block)
            && let Some(stop) = self.block(block, cx)?
        {
            return Ok(stop);
        }
        let (_, plain) = self.last.expect("decrypted");
        let at = (offset % 16) as usize;
        let n = buf.len().min(16 - at).min(usize::try_from(self.plain_len - offset).unwrap_or(usize::MAX));
        buf[..n].copy_from_slice(&plain[at..at + n]);
        Ok(Fetched::Filled(n))
    }
}

impl Lzma2IndexBuilder {
    /// [`Self::for_folder`] for a 7zAES-over-LZMA2 folder (7-Zip `-p`): the key is derived from `password` and the
    /// folder's 7zAES parameters, and each chunk header is read by decrypting the one or two 16-byte blocks it lies
    /// in, from those blocks and the block before them (at most 48 packed bytes per chunk). Offsets in the index are
    /// LZMA2 stream offsets, which under 7zAES are the folder's packed stream offsets too.
    ///
    /// 7zAES records no password check: with a wrong password the headers decrypt to noise, and the walk ends
    /// [`super::Lzma2End::Damaged`] at once, or at worst lists a chain the end marker check refuses.
    pub fn for_folder_decrypted(
        source: Box<dyn VolumeSource>,
        folder: &MapFolder,
        first_name: impl Into<OsString>,
        password: &str,
        mut options: Lzma2IndexOptions,
    ) -> Result<Self, Lzma2Error> {
        let stage = AesStage::of(folder).ok_or(Lzma2Error::NotLzma2Folder)?;
        let key = stage.key(password)?;
        options.expected_unpacked = options.expected_unpacked.or(Some(stage.unpacked_size));
        let volumes = VolumesInput::new(SourceInput::new(source), stage.spans(folder), first_name.into());
        let input = DecryptInput::new(volumes, &key, stage.iv, stage.plain_len);
        Ok(Self { input: Box::new(input), walker: Walker::new(options), done: false })
    }
}

impl MemberMap {
    /// [`Self::lzma2_chunks`] for a 7zAES-over-LZMA2 folder, as [`Lzma2IndexBuilder::for_folder_decrypted`] walks it.
    pub fn lzma2_chunks_decrypted(
        &self,
        folder: usize,
        volumes: &[&[u8]],
        password: &str,
        mut options: Lzma2IndexOptions,
    ) -> Result<Lzma2Index, Lzma2Error> {
        let folder = self.folders.get(folder).ok_or(Lzma2Error::NotLzma2Folder)?;
        let stage = AesStage::of(folder).ok_or(Lzma2Error::NotLzma2Folder)?;
        let key = stage.key(password)?;
        options.expected_unpacked = options.expected_unpacked.or(Some(stage.unpacked_size));
        let volumes = VolumesInput::new(MemoryInput::new(volumes), stage.spans(folder), OsString::new());
        let mut input = DecryptInput::new(volumes, &key, stage.iv, stage.plain_len);
        let mut walker = Walker::new(options);
        match walker.poll(&mut input, &mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result.map(|()| walker.finish()),
            Poll::Pending => unreachable!("memory input never waits"),
        }
    }
}

/// Whether `folder` is 7zAES over a single LZMA2 coder, as [`Lzma2IndexBuilder::for_folder_decrypted`] walks.
pub(crate) fn is_aes_lzma2(folder: &MapFolder) -> bool {
    AesStage::of(folder).is_some()
}
