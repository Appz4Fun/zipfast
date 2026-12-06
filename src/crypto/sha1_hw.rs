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

//! SHA-1 compression (FIPS 180-4) in hardware: the ARMv8 SHA1 instructions or the x86 SHA extensions, picked at run
//! time, with the portable rounds in `crypto.rs` elsewhere. WinZip AES keys (PBKDF2-HMAC-SHA1) and its HMAC-SHA1
//! authentication code run through it. `ZIPFAST_SHA1=scalar`, read once at the first hash, forces the portable rounds.
//! The SHA-NI rounds can be run under Intel's Software Development Emulator, or on any AMD Zen or Intel Ice Lake and
//! later processor.

use std::sync::atomic::{AtomicU8, Ordering};

/// A SHA-1 compression function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    /// Portable Rust.
    Scalar,
    /// The ARMv8 SHA1 instructions (Rust's `sha2` target feature). Only made once they have been found.
    #[cfg(target_arch = "aarch64")]
    ArmSha1,
    /// The x86 SHA extensions with SSSE3 and SSE4.1. Only made once they have been found.
    #[cfg(target_arch = "x86_64")]
    X86ShaNi,
}

impl Backend {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Backend::Scalar => "scalar",
            #[cfg(target_arch = "aarch64")]
            Backend::ArmSha1 => "arm-sha1",
            #[cfg(target_arch = "x86_64")]
            Backend::X86ShaNi => "x86-sha-ni",
        }
    }

    /// Every backend this processor can run, the portable one first.
    #[cfg(test)]
    #[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(unused_mut))]
    pub(crate) fn available() -> Vec<Backend> {
        let mut all = vec![Backend::Scalar];
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha2") {
            all.push(Backend::ArmSha1);
        }
        #[cfg(target_arch = "x86_64")]
        if x86::usable() {
            all.push(Backend::X86ShaNi);
        }
        all
    }

    /// The fastest backend this processor can run, unless `ZIPFAST_SHA1=scalar` asks for the portable one.
    fn detect() -> Backend {
        if std::env::var_os("ZIPFAST_SHA1").is_some_and(|v| v == "scalar") {
            return Backend::Scalar;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return Backend::ArmSha1;
        }
        #[cfg(target_arch = "x86_64")]
        if x86::usable() {
            return Backend::X86ShaNi;
        }
        Backend::Scalar
    }

    /// The backend picked for this process: detected once (the environment is read then), then cached.
    #[inline]
    pub(crate) fn current() -> Backend {
        static PICKED: AtomicU8 = AtomicU8::new(0);
        match PICKED.load(Ordering::Relaxed) {
            1 => Backend::Scalar,
            #[cfg(target_arch = "aarch64")]
            2 => Backend::ArmSha1,
            #[cfg(target_arch = "x86_64")]
            3 => Backend::X86ShaNi,
            _ => {
                let b = Backend::detect();
                let code = match b {
                    Backend::Scalar => 1,
                    #[cfg(target_arch = "aarch64")]
                    Backend::ArmSha1 => 2,
                    #[cfg(target_arch = "x86_64")]
                    Backend::X86ShaNi => 3,
                };
                PICKED.store(code, Ordering::Relaxed);
                b
            }
        }
    }

    /// Runs `blocks` through the compression function, in order. `scalar` is the portable compression.
    #[inline]
    pub(crate) fn compress(self, state: &mut [u32; 5], blocks: &[[u8; 64]], scalar: fn(&mut [u32; 5], &[u8; 64])) {
        match self {
            Backend::Scalar => {
                for block in blocks {
                    scalar(state, block);
                }
            }
            // SAFETY: an `ArmSha1` is only made once the instructions have been found
            #[cfg(target_arch = "aarch64")]
            Backend::ArmSha1 => unsafe { arm::compress(state, blocks) },
            // SAFETY: an `X86ShaNi` is only made once the instructions have been found
            #[cfg(target_arch = "x86_64")]
            Backend::X86ShaNi => unsafe { x86::compress(state, blocks) },
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arm {
    use std::arch::aarch64::*;

    /// The four SHA-1 round constants, one for each 20 rounds.
    const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

    /// Runs `blocks` through the compression function with the ARMv8 SHA1 instructions: each `sha1c`/`sha1p`/
    /// `sha1m` does four rounds on ABCD with E (rotated out of A four rounds before by `sha1h`) and four
    /// schedule-plus-constant words; `sha1su0`/`sha1su1` extend the schedule four words at a time.
    ///
    /// # Safety
    ///
    /// The processor must have the SHA1 instructions (Rust's `sha2` feature).
    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
        // SAFETY: as the caller promises; every load and store is of 16 bytes inside `state` or a block
        unsafe {
            let mut abcd = vld1q_u32(state.as_ptr());
            let mut e0 = state[4];
            let k = [vdupq_n_u32(K[0]), vdupq_n_u32(K[1]), vdupq_n_u32(K[2]), vdupq_n_u32(K[3])];
            for block in blocks {
                let (abcd0, e00) = (abcd, e0);
                let p = block.as_ptr();
                let w = [
                    vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))),
                    vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16)))),
                    vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32)))),
                    vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48)))),
                ];
                // twenty groups of four rounds, written out so the schedule words stay in registers
                let mut e = e0;
                macro_rules! group {
                    ($op:ident, $k:expr, $w:ident) => {{
                        let wk = vaddq_u32($w, k[$k]);
                        let next_e = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                        abcd = $op(abcd, e, wk);
                        e = next_e;
                    }};
                }
                macro_rules! extend {
                    ($w0:ident, $w1:ident, $w2:ident, $w3:ident) => {
                        $w0 = vsha1su1q_u32(vsha1su0q_u32($w0, $w1, $w2), $w3);
                    };
                }
                let [mut w0, mut w1, mut w2, mut w3] = w;
                group!(vsha1cq_u32, 0, w0);
                group!(vsha1cq_u32, 0, w1);
                group!(vsha1cq_u32, 0, w2);
                group!(vsha1cq_u32, 0, w3);
                extend!(w0, w1, w2, w3);
                group!(vsha1cq_u32, 0, w0);
                extend!(w1, w2, w3, w0);
                group!(vsha1pq_u32, 1, w1);
                extend!(w2, w3, w0, w1);
                group!(vsha1pq_u32, 1, w2);
                extend!(w3, w0, w1, w2);
                group!(vsha1pq_u32, 1, w3);
                extend!(w0, w1, w2, w3);
                group!(vsha1pq_u32, 1, w0);
                extend!(w1, w2, w3, w0);
                group!(vsha1pq_u32, 1, w1);
                extend!(w2, w3, w0, w1);
                group!(vsha1mq_u32, 2, w2);
                extend!(w3, w0, w1, w2);
                group!(vsha1mq_u32, 2, w3);
                extend!(w0, w1, w2, w3);
                group!(vsha1mq_u32, 2, w0);
                extend!(w1, w2, w3, w0);
                group!(vsha1mq_u32, 2, w1);
                extend!(w2, w3, w0, w1);
                group!(vsha1mq_u32, 2, w2);
                extend!(w3, w0, w1, w2);
                group!(vsha1pq_u32, 3, w3);
                extend!(w0, w1, w2, w3);
                group!(vsha1pq_u32, 3, w0);
                extend!(w1, w2, w3, w0);
                group!(vsha1pq_u32, 3, w1);
                extend!(w2, w3, w0, w1);
                group!(vsha1pq_u32, 3, w2);
                extend!(w3, w0, w1, w2);
                group!(vsha1pq_u32, 3, w3);
                abcd = vaddq_u32(abcd, abcd0);
                e0 = e.wrapping_add(e00);
            }
            vst1q_u32(state.as_mut_ptr(), abcd);
            state[4] = e0;
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    /// Whether the processor has the SHA extensions and the SSSE3 and SSE4.1 instructions used with them.
    pub(super) fn usable() -> bool {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
    }

    /// Runs `blocks` through the compression function with SHA-NI. The state is held as ABCD with A in the top
    /// lane and E in the top lane of its own register; `sha1nexte` adds the E rotated out of the previous group's
    /// starting A to the next four schedule words, and `sha1rnds4` does four rounds (with the round constant its
    /// immediate picks). `sha1msg1`/`sha1msg2` extend the schedule four words at a time.
    ///
    /// # Safety
    ///
    /// The processor must have the SHA extensions, SSSE3 and SSE4.1 (`usable`).
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
        // SAFETY: as the caller promises; every load and store is of 16 bytes inside `state` or a block
        unsafe {
            // the bytes of the block in reverse, so word 0 (big-endian) lands in the top lane
            let mask = _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f);
            let mut abcd = _mm_shuffle_epi32::<0x1B>(_mm_loadu_si128(state.as_ptr().cast()));
            let mut e0 = _mm_set_epi32(state[4] as i32, 0, 0, 0);
            for block in blocks {
                let (abcd0, e00) = (abcd, e0);
                let b = block.as_ptr().cast::<__m128i>();
                let w = [
                    _mm_shuffle_epi8(_mm_loadu_si128(b), mask),
                    _mm_shuffle_epi8(_mm_loadu_si128(b.add(1)), mask),
                    _mm_shuffle_epi8(_mm_loadu_si128(b.add(2)), mask),
                    _mm_shuffle_epi8(_mm_loadu_si128(b.add(3)), mask),
                ];
                // twenty groups of four rounds, written out so the schedule words stay in registers. `prev` is ABCD
                // as the previous group started it: the next group's E is rotated out of its A.
                let [mut w0, mut w1, mut w2, mut w3] = w;
                let mut prev;
                macro_rules! group {
                    ($f:literal, $e_w:expr) => {{
                        let e_w = $e_w;
                        prev = abcd;
                        abcd = _mm_sha1rnds4_epu32::<$f>(abcd, e_w);
                    }};
                }
                macro_rules! extend {
                    ($w0:ident, $w1:ident, $w2:ident, $w3:ident) => {
                        $w0 = _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32($w0, $w1), $w2), $w3);
                    };
                }
                group!(0, _mm_add_epi32(e0, w0));
                group!(0, _mm_sha1nexte_epu32(prev, w1));
                group!(0, _mm_sha1nexte_epu32(prev, w2));
                group!(0, _mm_sha1nexte_epu32(prev, w3));
                extend!(w0, w1, w2, w3);
                group!(0, _mm_sha1nexte_epu32(prev, w0));
                extend!(w1, w2, w3, w0);
                group!(1, _mm_sha1nexte_epu32(prev, w1));
                extend!(w2, w3, w0, w1);
                group!(1, _mm_sha1nexte_epu32(prev, w2));
                extend!(w3, w0, w1, w2);
                group!(1, _mm_sha1nexte_epu32(prev, w3));
                extend!(w0, w1, w2, w3);
                group!(1, _mm_sha1nexte_epu32(prev, w0));
                extend!(w1, w2, w3, w0);
                group!(1, _mm_sha1nexte_epu32(prev, w1));
                extend!(w2, w3, w0, w1);
                group!(2, _mm_sha1nexte_epu32(prev, w2));
                extend!(w3, w0, w1, w2);
                group!(2, _mm_sha1nexte_epu32(prev, w3));
                extend!(w0, w1, w2, w3);
                group!(2, _mm_sha1nexte_epu32(prev, w0));
                extend!(w1, w2, w3, w0);
                group!(2, _mm_sha1nexte_epu32(prev, w1));
                extend!(w2, w3, w0, w1);
                group!(2, _mm_sha1nexte_epu32(prev, w2));
                extend!(w3, w0, w1, w2);
                group!(3, _mm_sha1nexte_epu32(prev, w3));
                extend!(w0, w1, w2, w3);
                group!(3, _mm_sha1nexte_epu32(prev, w0));
                extend!(w1, w2, w3, w0);
                group!(3, _mm_sha1nexte_epu32(prev, w1));
                extend!(w2, w3, w0, w1);
                group!(3, _mm_sha1nexte_epu32(prev, w2));
                extend!(w3, w0, w1, w2);
                group!(3, _mm_sha1nexte_epu32(prev, w3));
                e0 = _mm_sha1nexte_epu32(prev, e00);
                abcd = _mm_add_epi32(abcd, abcd0);
            }
            _mm_storeu_si128(state.as_mut_ptr().cast(), _mm_shuffle_epi32::<0x1B>(abcd));
            state[4] = _mm_extract_epi32::<3>(e0) as u32;
        }
    }
}
