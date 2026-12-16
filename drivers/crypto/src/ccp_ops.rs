// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - include/linux/ccp.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/ccp.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-cmac.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-cmac.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! The CCP command flows, one per engine function, as Linux's
//! `ccp-ops.c` sequences them on a v5 part:
//!
//! - AES ECB/CBC/CTR (`ccp_run_aes_cmd`), SHA-1/2 (`ccp_run_sha_cmd`);
//! - XTS-AES (`ccp_run_xts_aes_cmd`): the two key halves each
//!   right-aligned in their own 256-bit slot, the tweak copied
//!   unswapped into the context slot, one command per data unit;
//! - CMAC (`ccp_run_aes_cmac_cmd`): the chaining value in the low half
//!   of the context slot, and before the last command the K1/K2
//!   subkey written into its high half;
//! - GCM (`ccp_run_aes_gcm_cmd`): GHASH over the AAD, GCTR over the
//!   text (a partial last block as its own command with its bit length
//!   in the size field), the counter half of the context reset to J0,
//!   then GHASH over the length block yielding the tag;
//! - 3DES (`ccp_run_des3_cmd`): K3 ‖ K2 ‖ K1 right-aligned in one slot;
//! - RSA (`ccp_run_rsa_cmd`, v5 branch): exponent, modulus, message and
//!   result as little-endian numbers in system memory, `o_len` bytes
//!   each rounded to 256 bits;
//! - ECC point math (`ccp_run_ecc_pm_cmd`): seven 64-byte
//!   little-endian operands in, x and y back with a result flag word.
//!
//! Each flow runs on a [`QueueGrant`] and awaits every command; the
//! `CcpDevice` wrappers acquire the queue, run the flow, then clear
//! the LSB slots the flow loaded.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;

use zeroize::{Zeroize, Zeroizing};

use crate::amd_ccp::{
    aes_function, des3_function, ecc_function, rsa_function, rsa_o_len, sha_function, xts_function,
    AesAction, AesKeySize, AesMode, CcpError, Des3Mode, Desc, ShaType, XtsUnit, ECC_DST_BUF_SIZE,
    ECC_FUNC_PADD, ECC_FUNC_PMUL, ECC_MODULUS_BYTES, ECC_OPERAND_SIZE, ECC_RESULT_OFFSET,
    ECC_RESULT_SUCCESS, ECC_SRC_BUF_SIZE, ENGINE_AES, ENGINE_DES3, ENGINE_ECC, ENGINE_RSA,
    ENGINE_SHA, ENGINE_XTS_AES_128, LSB_ITEM_BYTES, MEMTYPE_SB, MEMTYPE_SYSTEM,
};
use crate::ccp::{
    CcpDevice, QueueGrant, BOUNCE_BYTES, BYTESWAP_256BIT, BYTESWAP_NOOP, ST_CTX, ST_KEY, ST_MISC,
    ST_OUT,
};

// ── SHA parameters (ccp_run_sha_cmd, v5 branch) ─────────────────────

#[derive(Copy, Clone, Debug)]
pub(crate) struct ShaParams {
    pub(crate) block: usize,
    pub(crate) digest: usize,
    /// LSB slots the state occupies.
    slots: usize,
    /// Offset of the initial state in the staging buffer.
    ioffset: usize,
    /// Offset of the digest in the read-back buffer.
    ooffset: usize,
}

pub(crate) fn sha_params(ty: ShaType) -> ShaParams {
    let p = |block, digest, slots, ioffset, ooffset| ShaParams {
        block,
        digest,
        slots,
        ioffset,
        ooffset,
    };
    match ty {
        ShaType::Sha1 => p(64, 20, 1, 12, 12),
        ShaType::Sha224 => p(64, 28, 1, 0, 4),
        ShaType::Sha256 => p(64, 32, 1, 0, 0),
        ShaType::Sha384 => p(128, 48, 2, 0, 16),
        ShaType::Sha512 => p(128, 64, 2, 0, 0),
    }
}

const SHA1_H: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
const SHA224_H: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
const SHA256_H: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA384_H: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
const SHA512_H: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// The initial state as big-endian bytes (`ccp_sha*_init`).
fn sha_init_be(ty: ShaType) -> Vec<u8> {
    match ty {
        ShaType::Sha1 => SHA1_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha224 => SHA224_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha256 => SHA256_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha384 => SHA384_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha512 => SHA512_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
    }
}

fn aes_key_size(len: usize) -> Result<AesKeySize, CcpError> {
    Ok(match len {
        16 => AesKeySize::Aes128,
        24 => AesKeySize::Aes192,
        32 => AesKeySize::Aes256,
        _ => return Err(CcpError::BadKey),
    })
}

/// GF(2^128) doubling for CMAC subkeys (SP 800-38B §6.1, `Rb` 0x87).
fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    let r = (v << 1) ^ if v >> 127 != 0 { 0x87 } else { 0 };
    r.to_be_bytes()
}

/// GCM's AES-128/256 operands: CCP GCM takes all three key sizes,
/// but J0 is only defined here for the 96-bit IV Linux's glue uses.
pub(crate) const GCM_IV_LEN: usize = 12;

/// RSA key sizes Linux's CCP glue accepts (`ccp_check_key_length`).
pub const RSA_MIN_BITS: usize = 8;
/// See [`RSA_MIN_BITS`].
pub const RSA_MAX_BITS: usize = 4096;

/// A point on a curve the ECC engine works over, as big-endian
/// coordinates no longer than the modulus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EccPoint {
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

/// A short-Weierstrass curve for the ECC engine: prime `p` and
/// coefficient `a`, big-endian, at most 384 bits.
#[derive(Copy, Clone, Debug)]
pub struct EccCurve<'a> {
    pub p: &'a [u8],
    pub a: &'a [u8],
}

/// NIST P-256 (SEC 2 `secp256r1`) as the engine needs it.
pub const P256: EccCurve<'static> = EccCurve {
    p: &crate::amd_ccp::P256_P_BE,
    a: &crate::amd_ccp::P256_A_BE,
};

impl QueueGrant {
    /// Key right-aligned in one slot, swapped (`ccp_run_aes_cmd`).
    async fn load_aes_key(&mut self, key: &[u8]) -> Result<(), CcpError> {
        let slot = self.queue().sb_key;
        self.load_slots(ST_KEY, &[(32 - key.len(), key)], slot, 1, BYTESWAP_256BIT)
            .await
    }

    /// AES in ECB, CBC or CTR mode over `data` (`ccp_run_aes_cmd`).
    pub(crate) async fn aes(
        &mut self,
        key: &[u8],
        mode: AesMode,
        action: AesAction,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), CcpError> {
        let key_size = aes_key_size(key.len())?;
        if !matches!(mode, AesMode::Ecb | AesMode::Cbc | AesMode::Ctr) {
            return Err(CcpError::BadKey);
        }
        if mode != AesMode::Ecb && iv.len() != 16 {
            return Err(CcpError::BadIv);
        }
        if mode != AesMode::Ctr && data.len() % 16 != 0 {
            return Err(CcpError::UnalignedLength);
        }
        if data.is_empty() {
            return Ok(());
        }
        self.prepare().await?;
        let q = self.queue();
        self.load_aes_key(key).await?;
        if mode != AesMode::Ecb {
            self.load_slots(ST_CTX, &[(16, iv)], q.sb_ctx, 1, BYTESWAP_256BIT)
                .await?;
        }
        let size: u16 = if mode == AesMode::Ctr { 127 } else { 0 };
        let function = aes_function(key_size, mode, action) | size;
        let bus = self.bounce_bus();
        let total = data.len();
        let mut done = 0usize;
        let mut first = true;
        while done < total {
            let n = (total - done).min(BOUNCE_BYTES);
            let last = done + n == total;
            // CTR's partial final block is padded to a whole block
            // and the pad discarded (ccp_prepare_data's queue buffer).
            let op_len = n.next_multiple_of(16);
            {
                let b = self.bounce(op_len);
                b[..n].copy_from_slice(&data[done..done + n]);
                b[n..op_len].fill(0);
            }
            let mut d = Desc::new();
            d.set_engine(ENGINE_AES);
            d.set_function(function);
            d.set_init(first && mode != AesMode::Ecb);
            d.set_eom(last);
            d.set_length(op_len as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_dst(bus, MEMTYPE_SYSTEM);
            d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            self.run(&d).await?;
            data[done..done + n].copy_from_slice(&self.bounce(op_len)[..n]);
            done += n;
            first = false;
        }
        Ok(())
    }

    /// Digest `data` (`ccp_run_sha_cmd`, first and final).
    pub(crate) async fn sha(&mut self, ty: ShaType, data: &[u8]) -> Result<Vec<u8>, CcpError> {
        let p = sha_params(ty);
        let init = Zeroizing::new(sha_init_be(ty));
        self.prepare().await?;
        let q = self.queue();
        // Initial state into the context slots. SHA-384/512 span two
        // slots with the right half of the state first.
        if p.slots == 1 {
            self.load_slots(ST_CTX, &[(p.ioffset, &init)], q.sb_ctx, 1, BYTESWAP_256BIT)
                .await?;
        } else {
            self.load_slots(
                ST_CTX,
                &[(32, &init[..32]), (0, &init[32..])],
                q.sb_ctx,
                2,
                BYTESWAP_256BIT,
            )
            .await?;
        }
        let bus = self.bounce_bus();
        let msg_bits = (data.len() as u64) * 8;
        let mut done = 0usize;
        loop {
            // Whole blocks until the last command (BOUNCE_BYTES is a
            // multiple of both block sizes).
            let n = (data.len() - done).min(BOUNCE_BYTES);
            let last = done + n == data.len();
            self.bounce(n)[..n].copy_from_slice(&data[done..done + n]);
            let mut d = Desc::new();
            d.set_engine(ENGINE_SHA);
            d.set_function(sha_function(ty));
            d.set_init(true);
            d.set_eom(last);
            d.set_length(n as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            d.set_sha_msg_bits(if last { msg_bits } else { 0 });
            self.run(&d).await?;
            done += n;
            if last {
                break;
            }
        }
        // Read the state back, swapped to big-endian.
        self.read_slots(q.sb_ctx, p.slots as u32, BYTESWAP_256BIT)
            .await?;
        let s = &self.stage()[ST_OUT..ST_OUT + 64];
        let out = if p.slots == 1 {
            s[p.ooffset..p.ooffset + p.digest].to_vec()
        } else {
            let mut v = Vec::with_capacity(p.digest);
            v.extend_from_slice(&s[32 + p.ooffset..64]);
            v.extend_from_slice(&s[..32]);
            v
        };
        Ok(out)
    }

    /// XTS-AES over exactly one data unit (`ccp_run_xts_aes_cmd`).
    /// `key` is K1 ‖ K2 of 16 or 32 bytes each; `data.len()` must be
    /// one of the engine's unit sizes.
    pub(crate) async fn xts(
        &mut self,
        key: &[u8],
        action: AesAction,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), CcpError> {
        let half = key.len() / 2;
        let key_size = match key.len() {
            32 => AesKeySize::Aes128,
            64 => AesKeySize::Aes256,
            _ => return Err(CcpError::BadKey),
        };
        let iv: &[u8; 16] = iv.try_into().map_err(|_| CcpError::BadIv)?;
        let unit = XtsUnit::for_len(data.len()).ok_or(CcpError::UnalignedLength)?;
        self.prepare().await?;
        let q = self.queue();
        // "Version 5 CCPs use a 512-bit space for the key: each
        // portion occupies 256 bits, or one entire slot, and is
        // zero-padded."
        self.load_slots(
            ST_KEY,
            &[(32 - half, &key[..half]), (64 - half, &key[half..])],
            q.sb_key,
            2,
            BYTESWAP_256BIT,
        )
        .await?;
        // The tweak is already little-endian: no swap.
        self.load_slots(ST_CTX, &[(0, iv)], q.sb_ctx, 1, BYTESWAP_NOOP)
            .await?;
        let n = unit.bytes();
        let bus = self.bounce_bus();
        self.bounce(n)[..n].copy_from_slice(data);
        let mut d = Desc::new();
        d.set_engine(ENGINE_XTS_AES_128);
        d.set_function(xts_function(key_size, action, unit));
        d.set_init(true);
        d.set_eom(true);
        d.set_length(n as u32);
        d.set_src(bus, MEMTYPE_SYSTEM);
        d.set_dst(bus, MEMTYPE_SYSTEM);
        d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
        d.set_lsb_cxt_id(q.sb_ctx as u8);
        self.run(&d).await?;
        data.copy_from_slice(&self.bounce(n)[..n]);
        Ok(())
    }

    /// AES-CMAC of `data` (SP 800-38B; `ccp_run_aes_cmac_cmd` with the
    /// padding and subkey choice of `ccp-crypto-aes-cmac.c`). The
    /// subkey seed `L = AES_K(0^128)` comes from the engine too.
    pub(crate) async fn cmac(&mut self, key: &[u8], data: &[u8]) -> Result<[u8; 16], CcpError> {
        let key_size = aes_key_size(key.len())?;
        self.prepare().await?;
        let q = self.queue();
        self.load_aes_key(key).await?;
        let bus = self.bounce_bus();
        let keyslot = u64::from(q.sb_key * LSB_ITEM_BYTES);

        // L = AES_K(0) through ECB.
        self.bounce(16)[..16].fill(0);
        let mut d = Desc::new();
        d.set_engine(ENGINE_AES);
        d.set_function(aes_function(key_size, AesMode::Ecb, AesAction::Encrypt));
        d.set_eom(true);
        d.set_length(16);
        d.set_src(bus, MEMTYPE_SYSTEM);
        d.set_dst(bus, MEMTYPE_SYSTEM);
        d.set_key(keyslot, MEMTYPE_SB);
        d.set_lsb_cxt_id(q.sb_ctx as u8);
        self.run(&d).await?;
        let mut l = [0u8; 16];
        l.copy_from_slice(&self.bounce(16)[..16]);
        let k1 = Zeroizing::new(dbl(&l));
        let k2 = Zeroizing::new(dbl(&k1));
        l.zeroize();

        // Complete final block → K1, else pad 10* → K2.
        let complete = !data.is_empty() && data.len() % 16 == 0;
        let total = if complete {
            data.len()
        } else {
            (data.len() + 1).next_multiple_of(16)
        };
        let subkey: &[u8; 16] = if complete { &k1 } else { &k2 };

        // Zero IV in the context's low half.
        self.load_slots(ST_CTX, &[], q.sb_ctx, 1, BYTESWAP_256BIT)
            .await?;
        let function = aes_function(key_size, AesMode::Cmac, AesAction::Encrypt);
        let mut done = 0usize;
        let mut first = true;
        while done < total {
            let n = (total - done).min(BOUNCE_BYTES);
            let last = done + n == total;
            {
                let b = self.bounce(n);
                let have = data.len().saturating_sub(done).min(n);
                b[..have].copy_from_slice(&data[done..done + have]);
                b[have..n].fill(0);
                if last && !complete {
                    b[have] = 0x80;
                }
            }
            if last {
                // Put the subkey in the high half of the context
                // without disturbing the chaining value.
                self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT).await?;
                let mut ctx = Zeroizing::new([0u8; 32]);
                ctx[16..].copy_from_slice(&self.stage()[ST_OUT + 16..ST_OUT + 32]);
                ctx[..16].copy_from_slice(subkey);
                self.load_slots(ST_CTX, &[(0, &ctx[..])], q.sb_ctx, 1, BYTESWAP_256BIT)
                    .await?;
            }
            let mut d = Desc::new();
            d.set_engine(ENGINE_AES);
            d.set_function(function);
            d.set_init(first);
            d.set_eom(last);
            d.set_length(n as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_dst(bus, MEMTYPE_SYSTEM);
            d.set_key(keyslot, MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            self.run(&d).await?;
            done += n;
            first = false;
        }
        self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT).await?;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&self.stage()[ST_OUT + 16..ST_OUT + 32]);
        Ok(tag)
    }

    /// AES-GCM over `data` in place, returning the full 16-byte tag
    /// (`ccp_run_aes_gcm_cmd`). The caller compares or truncates it.
    pub(crate) async fn gcm(
        &mut self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        data: &mut [u8],
        action: AesAction,
    ) -> Result<[u8; 16], CcpError> {
        let key_size = aes_key_size(key.len())?;
        if iv.len() != GCM_IV_LEN {
            return Err(CcpError::BadIv);
        }
        // J0 = IV ‖ 0^31 ‖ 1 (ccp_aes_gcm_crypt).
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        self.prepare().await?;
        let q = self.queue();
        self.load_aes_key(key).await?;
        self.load_slots(ST_CTX, &[(16, &j0)], q.sb_ctx, 1, BYTESWAP_256BIT)
            .await?;
        let bus = self.bounce_bus();
        let keyslot = u64::from(q.sb_key * LSB_ITEM_BYTES);
        let cmd = |function: u16, init: bool, eom: bool, len: usize, at: u64| {
            let mut d = Desc::new();
            d.set_engine(ENGINE_AES);
            d.set_function(function);
            d.set_init(init);
            d.set_eom(eom);
            d.set_length(len as u32);
            d.set_src(at, MEMTYPE_SYSTEM);
            d.set_dst(at, MEMTYPE_SYSTEM);
            d.set_key(keyslot, MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            d
        };

        // GHASH over the AAD, zero-padded to whole blocks.
        let ghash_aad = aes_function(key_size, AesMode::Ghash, AesAction::Decrypt);
        let mut done = 0usize;
        let mut init = true;
        while done < aad.len() {
            let n = (aad.len() - done).min(BOUNCE_BYTES);
            let op = n.next_multiple_of(16);
            {
                let b = self.bounce(op);
                b[..n].copy_from_slice(&aad[done..done + n]);
                b[n..op].fill(0);
            }
            self.run(&cmd(ghash_aad, init, false, op, bus)).await?;
            init = false;
            done += n;
        }

        // GCTR over the text; a partial last block is its own
        // command with its bit length in the size field.
        let gctr = aes_function(key_size, AesMode::Gctr, action);
        let mut done = 0usize;
        let mut init = true;
        while done < data.len() {
            let n = (data.len() - done).min(BOUNCE_BYTES);
            let last = done + n == data.len();
            let whole = n & !15;
            let tail = n - whole;
            let op = n.next_multiple_of(16);
            {
                let b = self.bounce(op);
                b[..n].copy_from_slice(&data[done..done + n]);
                b[n..op].fill(0);
            }
            if whole > 0 {
                self.run(&cmd(gctr, init, false, whole, bus)).await?;
                init = false;
            }
            if tail > 0 {
                debug_assert!(last);
                let size = (tail * 8 - 1) as u16;
                self.run(&cmd(gctr | size, init, true, 16, bus + whole as u64))
                    .await?;
                init = false;
            }
            data[done..done + n].copy_from_slice(&self.bounce(op)[..n]);
            done += n;
        }

        // Restore J0 in the counter half, keeping the hash.
        self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT).await?;
        let mut ctx = Zeroizing::new([0u8; 32]);
        ctx[..16].copy_from_slice(&self.stage()[ST_OUT..ST_OUT + 16]);
        ctx[16..].copy_from_slice(&j0);
        self.load_slots(ST_CTX, &[(0, &ctx[..])], q.sb_ctx, 1, BYTESWAP_256BIT)
            .await?;

        // GHASH of len(A) ‖ len(C) in bits → tag.
        let fin = self.stage_bus() + ST_MISC as u64;
        {
            let s = &mut self.stage()[ST_MISC..ST_MISC + 16];
            s[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
            s[8..].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
        }
        let ghash_final = aes_function(key_size, AesMode::Ghash, AesAction::Encrypt);
        self.run(&cmd(ghash_final, true, true, 16, fin)).await?;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&self.stage()[ST_MISC..ST_MISC + 16]);
        self.stage()[ST_MISC..ST_MISC + 16].fill(0);
        Ok(tag)
    }

    /// Three-key TDEA in ECB or CBC mode (`ccp_run_des3_cmd`).
    pub(crate) async fn des3(
        &mut self,
        key: &[u8],
        mode: Des3Mode,
        action: AesAction,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), CcpError> {
        if key.len() != 24 {
            return Err(CcpError::BadKey);
        }
        let cbc = match mode {
            Des3Mode::Ecb => false,
            Des3Mode::Cbc => true,
            Des3Mode::Cfb => return Err(CcpError::BadKey),
        };
        if cbc && iv.len() != 8 {
            return Err(CcpError::BadIv);
        }
        if data.len() % 8 != 0 {
            return Err(CcpError::UnalignedLength);
        }
        if data.is_empty() {
            return Ok(());
        }
        self.prepare().await?;
        let q = self.queue();
        // Right-aligned K3 ‖ K2 ‖ K1, swapped.
        self.load_slots(
            ST_KEY,
            &[(24, &key[..8]), (16, &key[8..16]), (8, &key[16..])],
            q.sb_key,
            1,
            BYTESWAP_256BIT,
        )
        .await?;
        if cbc {
            self.load_slots(ST_CTX, &[(24, iv)], q.sb_ctx, 1, BYTESWAP_256BIT)
                .await?;
        }
        let bus = self.bounce_bus();
        let total = data.len();
        let mut done = 0usize;
        while done < total {
            let n = (total - done).min(BOUNCE_BYTES);
            self.bounce(n)[..n].copy_from_slice(&data[done..done + n]);
            let mut d = Desc::new();
            d.set_engine(ENGINE_DES3);
            d.set_function(des3_function(mode, action));
            // Linux keeps INIT on every CBC command.
            d.set_init(cbc);
            d.set_eom(done + n == total);
            d.set_length(n as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_dst(bus, MEMTYPE_SYSTEM);
            d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            self.run(&d).await?;
            data[done..done + n].copy_from_slice(&self.bounce(n)[..n]);
            done += n;
        }
        Ok(())
    }

    /// `msg^exp mod modulus`, all big-endian, the result `modulus.len()`
    /// bytes (`ccp_run_rsa_cmd`, v5). The modulus must have no
    /// leading zero byte; `msg` must be no longer than it.
    pub(crate) async fn rsa(
        &mut self,
        exp: &[u8],
        modulus: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, CcpError> {
        let bits = modulus.len() * 8;
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
            return Err(CcpError::InvalidKeySize);
        }
        let o_len = rsa_o_len(bits as u32) as usize;
        if exp.is_empty() || exp.len() > o_len {
            return Err(CcpError::InvalidKeySize);
        }
        if msg.len() > modulus.len() {
            return Err(CcpError::UnalignedLength);
        }
        // Bounce layout: exponent | (modulus ‖ message) | result.
        const EXP: usize = 0;
        const SRC: usize = 4096;
        const DST: usize = 8192;
        {
            let b = self.bounce(DST + o_len);
            b[..DST + o_len].fill(0);
            let put_le = |dst: &mut [u8], be: &[u8]| {
                for (d, s) in dst.iter_mut().zip(be.iter().rev()) {
                    *d = *s;
                }
            };
            put_le(&mut b[EXP..EXP + o_len], exp);
            put_le(&mut b[SRC..SRC + o_len], modulus);
            put_le(&mut b[SRC + o_len..SRC + 2 * o_len], msg);
        }
        let bus = self.bounce_bus();
        let mut d = Desc::new();
        d.set_engine(ENGINE_RSA);
        d.set_function(rsa_function(bits as u32));
        d.set_eom(true);
        d.set_length((2 * o_len) as u32);
        d.set_src(bus + SRC as u64, MEMTYPE_SYSTEM);
        d.set_dst(bus + DST as u64, MEMTYPE_SYSTEM);
        d.set_key(bus + EXP as u64, MEMTYPE_SYSTEM);
        let r = self.run(&d).await;
        let out = {
            let b = self.bounce(DST + o_len);
            let out: Vec<u8> = b[DST..DST + modulus.len()].iter().rev().copied().collect();
            // The exponent may be a private key.
            b[..DST + o_len].fill(0);
            out
        };
        r.map(|()| out)
    }

    /// ECC point multiplication `k·P` or addition `P + Q` on `curve`
    /// (`ccp_run_ecc_pm_cmd`). Coordinates and the scalar are
    /// big-endian, at most 48 bytes; the result's coordinates are the
    /// modulus' length.
    pub(crate) async fn ecc_point(
        &mut self,
        curve: EccCurve<'_>,
        p1: &EccPoint,
        op: EccOp<'_>,
    ) -> Result<EccPoint, CcpError> {
        let m = curve.p.len();
        let fits = |v: &[u8]| v.len() <= m;
        if m == 0
            || m > ECC_MODULUS_BYTES
            || !fits(curve.a)
            || !fits(&p1.x)
            || !fits(&p1.y)
            || match op {
                EccOp::Mul(k) => k.len() > ECC_MODULUS_BYTES,
                EccOp::Add(p2) => !fits(&p2.x) || !fits(&p2.y),
            }
        {
            return Err(CcpError::BadEccParam);
        }
        const SRC: usize = 0;
        const DST: usize = 512;
        let mode = match op {
            EccOp::Mul(_) => ECC_FUNC_PMUL,
            EccOp::Add(_) => ECC_FUNC_PADD,
        };
        {
            let b = self.bounce(DST + ECC_DST_BUF_SIZE);
            b[..DST + ECC_DST_BUF_SIZE].fill(0);
            let mut slot = 0usize;
            let mut put = |be: &[u8]| {
                let at = SRC + slot * ECC_OPERAND_SIZE;
                for (d, s) in b[at..at + ECC_OPERAND_SIZE].iter_mut().zip(be.iter().rev()) {
                    *d = *s;
                }
                slot += 1;
            };
            put(curve.p);
            put(&p1.x);
            put(&p1.y);
            put(&[1]);
            match op {
                EccOp::Add(p2) => {
                    put(&p2.x);
                    put(&p2.y);
                    put(&[1]);
                }
                EccOp::Mul(k) => {
                    put(curve.a);
                    put(k);
                }
            }
        }
        let bus = self.bounce_bus();
        let mut d = Desc::new();
        d.set_engine(ENGINE_ECC);
        d.set_function(ecc_function(mode));
        d.set_eom(true);
        d.set_length(ECC_SRC_BUF_SIZE as u32);
        d.set_src(bus + SRC as u64, MEMTYPE_SYSTEM);
        d.set_dst(bus + DST as u64, MEMTYPE_SYSTEM);
        let r = self.run(&d).await;
        let b = self.bounce(DST + ECC_DST_BUF_SIZE);
        let flags =
            u16::from_le_bytes([b[DST + ECC_RESULT_OFFSET], b[DST + ECC_RESULT_OFFSET + 1]]);
        let be = |at: usize| -> Vec<u8> { b[at..at + m].iter().rev().copied().collect() };
        let out = EccPoint {
            x: be(DST),
            y: be(DST + ECC_OPERAND_SIZE),
        };
        // The scalar may be a private key.
        b[..DST + ECC_DST_BUF_SIZE].fill(0);
        r?;
        if flags & ECC_RESULT_SUCCESS == 0 {
            return Err(CcpError::EccFailed);
        }
        Ok(out)
    }
}

/// The second operand of an ECC point operation.
#[derive(Copy, Clone, Debug)]
pub enum EccOp<'a> {
    /// Multiply by this big-endian scalar.
    Mul(&'a [u8]),
    /// Add this point.
    Add(&'a EccPoint),
}

/// Run `f` on a queue of `dev`, then clear the LSB slots it loaded
/// (also after an error).
macro_rules! on_queue {
    ($dev:expr, |$g:ident| $body:expr) => {{
        let dev: Arc<CcpDevice> = $dev;
        async move {
            let mut $g = dev.acquire(true)?.await?;
            let r = $body;
            let s = $g.scrub().await;
            let out = r?;
            s?;
            Ok::<_, CcpError>(out)
        }
    }};
}

impl CcpDevice {
    /// AES ECB/CBC/CTR as a request future.
    pub fn aes_async(
        self: &Arc<Self>,
        key: &[u8],
        mode: AesMode,
        action: AesAction,
        iv: &[u8],
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        let mut data = data;
        on_queue!(self.clone(), |g| g
            .aes(&key, mode, action, &iv, &mut data)
            .await
            .map(|()| core::mem::take(&mut data)))
    }

    /// AES ECB/CBC/CTR in place from a sync caller. ECB and CBC need
    /// whole blocks; CTR takes any length with a 128-bit big-endian
    /// counter in `iv`.
    pub fn aes(
        self: &Arc<Self>,
        key: &[u8],
        mode: AesMode,
        action: AesAction,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), CcpError> {
        let out = Self::block(self.aes_async(key, mode, action, iv, data.to_vec()))?;
        data.copy_from_slice(&out);
        Ok(())
    }

    /// SHA-1/2 digest as a request future.
    pub fn sha_async(
        self: &Arc<Self>,
        ty: ShaType,
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        on_queue!(self.clone(), |g| g.sha(ty, &data).await)
    }

    /// HMAC-SHA as a request future, `H((K ^ opad) ‖ H((K ^ ipad) ‖ m))`
    /// in two passes through the engine, as `ccp-crypto-sha.c` builds
    /// its `hmac(shaN)` (a key longer than a block is digested first).
    pub fn hmac_async(
        self: &Arc<Self>,
        ty: ShaType,
        key: &[u8],
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        let block = sha_params(ty).block;
        on_queue!(self.clone(), |g| {
            let g = &mut g;
            async {
                let mut k = Zeroizing::new(vec![0u8; block]);
                if key.len() > block {
                    let d = Zeroizing::new(g.sha(ty, &key[..]).await?);
                    k[..d.len()].copy_from_slice(&d[..]);
                } else {
                    k[..key.len()].copy_from_slice(&key[..]);
                }
                let mut inner = Zeroizing::new(Vec::with_capacity(block + data.len()));
                inner.extend(k.iter().map(|b| b ^ 0x36));
                inner.extend_from_slice(&data);
                let ih = g.sha(ty, &inner[..]).await?;
                let mut outer = Zeroizing::new(Vec::with_capacity(block + ih.len()));
                outer.extend(k.iter().map(|b| b ^ 0x5c));
                outer.extend_from_slice(&ih);
                g.sha(ty, &outer[..]).await
            }
            .await
        })
    }

    /// SHA-1/2 digest from a sync caller.
    pub fn sha(self: &Arc<Self>, ty: ShaType, data: &[u8]) -> Result<Vec<u8>, CcpError> {
        Self::block(self.sha_async(ty, data.to_vec()))
    }

    /// XTS-AES over one data unit as a request future.
    pub fn xts_async(
        self: &Arc<Self>,
        key: &[u8],
        action: AesAction,
        iv: &[u8],
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        let mut data = data;
        on_queue!(self.clone(), |g| g
            .xts(&key, action, &iv, &mut data)
            .await
            .map(|()| core::mem::take(&mut data)))
    }

    /// AES-CMAC as a request future.
    pub fn cmac_async(
        self: &Arc<Self>,
        key: &[u8],
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        on_queue!(self.clone(), |g| g
            .cmac(&key, &data)
            .await
            .map(|t| t.to_vec()))
    }

    /// AES-GCM as a request future: `data` encrypted or decrypted in
    /// place, returned with the full 16-byte tag appended.
    pub fn gcm_async(
        self: &Arc<Self>,
        key: &[u8],
        iv: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        action: AesAction,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        let mut data = data;
        on_queue!(
            self.clone(),
            |g| match g.gcm(&key, &iv, &aad, &mut data, action).await {
                Ok(tag) => {
                    let mut out = core::mem::take(&mut data);
                    out.extend_from_slice(&tag);
                    Ok(out)
                }
                Err(e) => Err(e),
            }
        )
    }

    /// 3DES ECB/CBC as a request future.
    pub fn des3_async(
        self: &Arc<Self>,
        key: &[u8],
        mode: Des3Mode,
        action: AesAction,
        iv: &[u8],
        data: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        let mut data = data;
        on_queue!(self.clone(), |g| g
            .des3(&key, mode, action, &iv, &mut data)
            .await
            .map(|()| core::mem::take(&mut data)))
    }

    /// RSA modular exponentiation as a request future.
    pub fn rsa_async(
        self: &Arc<Self>,
        exp: &[u8],
        modulus: &[u8],
        msg: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static {
        let exp = Zeroizing::new(exp.to_vec());
        let modulus = modulus.to_vec();
        on_queue!(self.clone(), |g| g.rsa(&exp, &modulus, &msg).await)
    }

    /// ECC point operation as a request future.
    pub fn ecc_async(
        self: &Arc<Self>,
        curve: EccCurve<'static>,
        p1: EccPoint,
        scalar_or_point: EccArg,
    ) -> impl Future<Output = Result<EccPoint, CcpError>> + Send + 'static {
        let arg = scalar_or_point;
        on_queue!(self.clone(), |g| {
            let op = match &arg {
                EccArg::Scalar(k) => EccOp::Mul(k),
                EccArg::Point(p) => EccOp::Add(p),
            };
            g.ecc_point(curve, &p1, op).await
        })
    }

    /// Run a request future from a sync caller, spinning on the
    /// completion status.
    pub fn wait<T>(f: impl Future<Output = Result<T, CcpError>>) -> Result<T, CcpError> {
        Self::block(f)
    }
}

/// Owned second operand for [`CcpDevice::ecc_async`].
#[derive(Clone, Debug)]
pub enum EccArg {
    /// A big-endian scalar (zeroized on drop).
    Scalar(Zeroizing<Vec<u8>>),
    /// A point to add.
    Point(EccPoint),
}

/// Expand a big-endian number to `len` bytes (left zero padding).
pub(crate) fn be_pad(v: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.saturating_sub(v.len())];
    out.extend_from_slice(&v[v.len().saturating_sub(len)..]);
    out
}
