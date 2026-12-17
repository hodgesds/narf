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
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! Register-level model of a CCP v5, for the kernel-test build. No
//! emulator models the CCP, so this stands in for BAR2: it keeps the
//! queue registers, runs the descriptors the driver rings
//! (passthrough, AES ECB/CBC/CTR/CMAC/GHASH/GCTR, XTS-AES, 3DES,
//! SHA-1/2, RSA, ECC point math on P-256) against system memory and a
//! 4 KiB LSB, latches completion or error status the way
//! `ccp5_irq_bh` reads it, and serves `TRNG_OUT_REG`.
//!
//! The data formats are the ones Linux's v5 driver programs
//! (`drivers/crypto/ccp/ccp-ops.c`): an LSB holds keys, IVs and hash
//! state as little-endian numbers spanning one or two 32-byte slots,
//! which the driver produces with the passthrough engine's 256-bit
//! byte swap; chained AES modes keep their state in the context slot
//! (CBC/CTR/CMAC chaining value or GCM counter in the low half, CMAC
//! subkey or GHASH accumulator in the high half), reload it on
//! `INIT` and write it back after every command. The model is strict
//! where a wrong driver would silently produce garbage on hardware: a
//! key not in the LSB, a chained mode without `INIT` on its first
//! command, a CTR counter width other than 128 bits, an XTS length
//! other than the unit size, or a partial SHA block before `EOM` all
//! fail the command.
//!
//! The block functions come from the crypto API's generic
//! implementations (and `narf_crypto::des` / `p256`), so the model
//! checks the driver's data layout, not the ciphers.
//!
//! Commands normally run inside the `Q_RUN` write. With
//! [`CcpModel::defer`] set they wait for [`ModelHandle::step`], which
//! then raises the model's interrupt by calling the hook installed
//! with [`ModelHandle::set_irq`] — how tests drive interrupt-driven
//! completion and requests queued behind busy hardware.
//!
//! System memory is reached through the kernel direct map, so the
//! model needs bus address == physical address (no IOMMU
//! remapping), which is how the kernel-test machine runs.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::amd_ccp::{
    queue_reg, CcpMmio, Desc, ENGINE_AES, ENGINE_DES3, ENGINE_ECC, ENGINE_PASSTHRU, ENGINE_RSA,
    ENGINE_SHA, ENGINE_XTS_AES_128, INT_COMPLETION, INT_ERROR, MEMTYPE_SB, MEMTYPE_SYSTEM,
    Q_CONTROL, Q_HEAD_LO, Q_INT_STATUS, Q_RING_BYTES, Q_RUN, Q_STATUS, Q_STRIDE,
};

/// Error code the model reports for a malformed command
/// (`CCP_ILLEGAL_ENGINE`-like; any non-zero code is an error).
pub const ERR_MALFORMED: u32 = 0x05;
/// LSB size: 128 slots of 32 bytes.
pub const LSB_BYTES: usize = 128 * 32;

/// Chained state a queue carries between commands of one message:
/// the chaining value / counter and the GHASH accumulator.
#[derive(Copy, Clone, Debug, Default)]
struct Chain {
    v: [u8; 16],
    acc: [u8; 16],
}

/// The model.
#[derive(Default)]
pub struct CcpModel {
    regs: BTreeMap<u32, u32>,
    /// The local storage block.
    pub lsb: Vec<u8>,
    chain: BTreeMap<u32, Chain>,
    /// Fail the next command with this error code.
    pub fail_next: Option<u32>,
    /// Every descriptor executed, in order, with its queue.
    pub executed: Vec<Desc>,
    /// The queue of each entry in `executed`.
    pub executed_on: Vec<u32>,
    /// Every register write, in order.
    pub writes: Vec<(u32, u32)>,
    /// Every passthrough write into the LSB: (byte address, data).
    pub sb_writes: Vec<(usize, Vec<u8>)>,
    /// Hold commands until [`ModelHandle::step`].
    pub defer: bool,
    pending: BTreeSet<u32>,
    /// Zero words `TRNG_OUT_REG` returns before data again.
    pub trng_zeros: u32,
    trng_state: u64,
    /// `TRNG_OUT_REG` reads.
    pub trng_reads: u64,
    irq: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl core::fmt::Debug for CcpModel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcpModel")
            .field("executed", &self.executed.len())
            .field("defer", &self.defer)
            .finish_non_exhaustive()
    }
}

fn rd(lo: u32, hi: u16) -> u64 {
    u64::from(lo) | (u64::from(hi) << 32)
}

fn src_of(d: &Desc) -> u64 {
    rd(d.src_lo(), d.src_hi())
}

fn dst_of(d: &Desc) -> u64 {
    rd(d.dst_lo(), d.dst_hi())
}

fn init_of(d: &Desc) -> bool {
    d.dw[0] & (1 << 3) != 0
}

fn eom_of(d: &Desc) -> bool {
    d.dw[0] & (1 << 4) != 0
}

fn rev16(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&b[..16]);
    o.reverse();
    o
}

/// GF(2^128) product in GCM's bit order (SP 800-38D §6.3).
fn gf_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(y);
    let mut z = 0u128;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 {
            (v >> 1) ^ (0xe1u128 << 120)
        } else {
            v >> 1
        };
    }
    z.to_be_bytes()
}

fn xor16(a: &mut [u8; 16], b: &[u8]) {
    a.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
}

/// AES block function over the generic ECB driver.
struct Aes(narf_crypto::api::SkcipherTfm);

impl Aes {
    fn new(key: &[u8]) -> Result<Self, u32> {
        let mut t = narf_crypto::api::alloc_skcipher_driver("ecb-aes-generic")
            .map_err(|_| ERR_MALFORMED)?;
        t.setkey(key).map_err(|_| ERR_MALFORMED)?;
        Ok(Self(t))
    }

    fn block(&self, b: &[u8], enc: bool) -> [u8; 16] {
        let r = if enc {
            self.0.encrypt_sync(&[], &b[..16])
        } else {
            self.0.decrypt_sync(&[], &b[..16])
        };
        let mut o = [0u8; 16];
        if let Ok(v) = r {
            o.copy_from_slice(&v);
        }
        o
    }
}

impl CcpModel {
    /// A CCP exposing the queues in `q_mask`, with LSB private mask
    /// `lsb_mask` (`hi << 30 | lo`, as the driver composes it).
    pub fn new(q_mask: u32, lsb_mask: u64) -> Self {
        let mut regs = BTreeMap::new();
        regs.insert(crate::ccp::Q_MASK_REG, q_mask);
        regs.insert(
            crate::ccp::LSB_PRIVATE_MASK_LO,
            (lsb_mask & 0x3fff_ffff) as u32,
        );
        regs.insert(crate::ccp::LSB_PRIVATE_MASK_HI, (lsb_mask >> 30) as u32);
        Self {
            regs,
            lsb: vec![0; LSB_BYTES],
            trng_state: 0x2545_f491_4f6c_dd1d,
            ..Self::default()
        }
    }

    /// Current value of a register.
    pub fn reg(&self, off: u32) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    /// Run every queue whose `Q_RUN` write was deferred. Returns
    /// whether any did.
    pub fn run_pending(&mut self) -> bool {
        let pending = core::mem::take(&mut self.pending);
        for &q in &pending {
            self.run_queue(q);
        }
        !pending.is_empty()
    }

    fn run_queue(&mut self, q: u32) {
        let control = self.reg(queue_reg(q, Q_CONTROL));
        let tail = self.reg(queue_reg(q, crate::amd_ccp::Q_TAIL_LO));
        let mut head = self.reg(queue_reg(q, Q_HEAD_LO));
        let base_lo = head & !(Q_RING_BYTES - 1);
        let base = (u64::from((control >> 16) & 0xffff) << 32) | u64::from(base_lo);
        let mut guard = 0;
        while head != tail && guard < 64 {
            guard += 1;
            let addr = base + u64::from(head - base_lo);
            let raw = mem_read(addr, 32);
            let mut d = Desc::new();
            for (i, w) in d.dw.iter_mut().enumerate() {
                *w = u32::from_le_bytes([
                    raw[i * 4],
                    raw[i * 4 + 1],
                    raw[i * 4 + 2],
                    raw[i * 4 + 3],
                ]);
            }
            let result = match self.fail_next.take() {
                Some(code) => Err(code),
                None => self.execute(q, &d),
            };
            self.executed.push(d);
            self.executed_on.push(q);
            let ist = queue_reg(q, Q_INT_STATUS);
            match result {
                Ok(()) => {
                    head = base_lo + ((head - base_lo + 32) % Q_RING_BYTES);
                    self.regs.insert(queue_reg(q, Q_HEAD_LO), head);
                    let v = self.reg(ist) | INT_COMPLETION;
                    self.regs.insert(ist, v);
                }
                Err(code) => {
                    self.chain.remove(&q);
                    self.regs.insert(queue_reg(q, Q_STATUS), code);
                    let v = self.reg(ist) | INT_ERROR;
                    self.regs.insert(ist, v);
                    // The queue halts on the failed command.
                    self.regs.insert(queue_reg(q, Q_CONTROL), control & !Q_RUN);
                    return;
                }
            }
        }
    }

    fn execute(&mut self, q: u32, d: &Desc) -> Result<(), u32> {
        match d.engine() {
            ENGINE_PASSTHRU => self.passthru(d),
            ENGINE_AES => self.aes(q, d),
            ENGINE_XTS_AES_128 => self.xts(d),
            ENGINE_DES3 => self.des3(q, d),
            ENGINE_SHA => self.sha(d),
            ENGINE_RSA => self.rsa(d),
            ENGINE_ECC => self.ecc(d),
            _ => Err(ERR_MALFORMED),
        }
    }

    fn read_loc(&self, mem: u8, addr: u64, len: usize) -> Result<Vec<u8>, u32> {
        match mem {
            MEMTYPE_SYSTEM => Ok(mem_read(addr, len)),
            MEMTYPE_SB => {
                let a = addr as usize;
                self.lsb
                    .get(a..a + len)
                    .map(<[u8]>::to_vec)
                    .ok_or(ERR_MALFORMED)
            }
            _ => Err(ERR_MALFORMED),
        }
    }

    fn write_loc(&mut self, mem: u8, addr: u64, data: &[u8]) -> Result<(), u32> {
        match mem {
            MEMTYPE_SYSTEM => {
                mem_write(addr, data);
                Ok(())
            }
            MEMTYPE_SB => {
                let a = addr as usize;
                self.lsb
                    .get_mut(a..a + data.len())
                    .ok_or(ERR_MALFORMED)?
                    .copy_from_slice(data);
                self.sb_writes.push((a, data.to_vec()));
                Ok(())
            }
            _ => Err(ERR_MALFORMED),
        }
    }

    fn passthru(&mut self, d: &Desc) -> Result<(), u32> {
        let len = d.length() as usize;
        let byteswap = d.function() & 0x3;
        let mut data = self.read_loc(d.src_mem(), src_of(d), len)?;
        match byteswap {
            0 => {}
            2 => {
                if len % 32 != 0 {
                    return Err(ERR_MALFORMED);
                }
                data.chunks_mut(32).for_each(<[u8]>::reverse);
            }
            _ => return Err(ERR_MALFORMED),
        }
        self.write_loc(d.dst_mem(), dst_of(d), &data)
    }

    fn ctx_slot(d: &Desc) -> usize {
        ((d.dw[3] >> 18) & 0xff) as usize
    }

    /// The queue's chained state: reloaded from the context slot on
    /// `INIT`, else carried from the previous command.
    fn load_chain(&mut self, q: u32, d: &Desc) -> Result<Chain, u32> {
        let ctx = Self::ctx_slot(d) * 32;
        if init_of(d) {
            Ok(Chain {
                v: rev16(&self.lsb[ctx..ctx + 16]),
                acc: rev16(&self.lsb[ctx + 16..ctx + 32]),
            })
        } else {
            self.chain.get(&q).copied().ok_or(ERR_MALFORMED)
        }
    }

    fn store_chain(&mut self, q: u32, d: &Desc, c: Chain, high: bool) {
        let ctx = Self::ctx_slot(d) * 32;
        let mut v = c.v;
        v.reverse();
        self.lsb[ctx..ctx + 16].copy_from_slice(&v);
        if high {
            let mut a = c.acc;
            a.reverse();
            self.lsb[ctx + 16..ctx + 32].copy_from_slice(&a);
        }
        if eom_of(d) {
            self.chain.remove(&q);
        } else {
            self.chain.insert(q, c);
        }
    }

    fn aes(&mut self, q: u32, d: &Desc) -> Result<(), u32> {
        let f = d.function();
        let size = f & 0x7f;
        let encrypt = f & 0x80 != 0;
        let mode = (f >> 8) & 0x1f;
        let klen = match (f >> 13) & 0x3 {
            0 => 16,
            1 => 24,
            2 => 32,
            _ => return Err(ERR_MALFORMED),
        };
        if d.key_mem() != MEMTYPE_SB {
            return Err(ERR_MALFORMED);
        }
        let mut key = self.read_loc(MEMTYPE_SB, u64::from(d.key_lo()), klen)?;
        key.reverse();
        let aes = Aes::new(&key)?;
        let len = d.length() as usize;
        if len % 16 != 0 {
            return Err(ERR_MALFORMED);
        }
        let mut data = mem_read(src_of(d), len);
        match mode {
            // ECB
            0 => {
                for b in data.chunks_mut(16) {
                    let o = aes.block(b, encrypt);
                    b.copy_from_slice(&o);
                }
                mem_write(dst_of(d), &data);
                Ok(())
            }
            // CBC
            1 => {
                let mut c = self.load_chain(q, d)?;
                for b in data.chunks_mut(16) {
                    if encrypt {
                        xor16(&mut c.v, b);
                        c.v = aes.block(&c.v, true);
                        b.copy_from_slice(&c.v);
                    } else {
                        let mut ct = [0u8; 16];
                        ct.copy_from_slice(b);
                        let mut p = aes.block(b, false);
                        xor16(&mut p, &c.v);
                        b.copy_from_slice(&p);
                        c.v = ct;
                    }
                }
                c.acc = [0; 16];
                self.store_chain(q, d, c, true);
                mem_write(dst_of(d), &data);
                Ok(())
            }
            // CTR
            4 => {
                if size != 127 {
                    return Err(ERR_MALFORMED);
                }
                let mut c = self.load_chain(q, d)?;
                for b in data.chunks_mut(16) {
                    let ks = aes.block(&c.v, true);
                    b.iter_mut().zip(ks).for_each(|(x, k)| *x ^= k);
                    c.v = u128::from_be_bytes(c.v).wrapping_add(1).to_be_bytes();
                }
                c.acc = [0; 16];
                self.store_chain(q, d, c, true);
                mem_write(dst_of(d), &data);
                Ok(())
            }
            // CMAC: no output; the subkey sits in the context's high
            // half for the EOM block.
            5 => {
                if !encrypt {
                    return Err(ERR_MALFORMED);
                }
                let mut c = self.load_chain(q, d)?;
                let ctx = Self::ctx_slot(d) * 32;
                let subkey = rev16(&self.lsb[ctx + 16..ctx + 32]);
                let n = data.len() / 16;
                for (i, b) in data.chunks(16).enumerate() {
                    xor16(&mut c.v, b);
                    if eom_of(d) && i + 1 == n {
                        xor16(&mut c.v, &subkey);
                    }
                    c.v = aes.block(&c.v, true);
                }
                self.store_chain(q, d, c, false);
                Ok(())
            }
            // GHASH: AAD blocks (decrypt action) or the final length
            // block (encrypt action), which yields the tag.
            6 => {
                let h = aes.block(&[0u8; 16], true);
                let mut c = self.load_chain(q, d)?;
                for b in data.chunks(16) {
                    xor16(&mut c.acc, b);
                    c.acc = gf_mul(c.acc, h);
                }
                if encrypt {
                    if len != 16 {
                        return Err(ERR_MALFORMED);
                    }
                    let mut tag = aes.block(&c.v, true);
                    xor16(&mut tag, &c.acc);
                    mem_write(dst_of(d), &tag);
                }
                self.store_chain(q, d, c, true);
                Ok(())
            }
            // GCTR: counter mode with inc32, hashing the ciphertext.
            7 => {
                let valid = if size == 0 {
                    len
                } else {
                    if len != 16 || !eom_of(d) || (size + 1) % 8 != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    usize::from((size + 1) / 8)
                };
                let h = aes.block(&[0u8; 16], true);
                let mut c = self.load_chain(q, d)?;
                for b in data.chunks_mut(16) {
                    let ctr = u32::from_be_bytes([c.v[12], c.v[13], c.v[14], c.v[15]]);
                    c.v[12..].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
                    let ks = aes.block(&c.v, true);
                    let mut cblk = [0u8; 16];
                    let take = valid.min(16);
                    if !encrypt {
                        cblk[..take].copy_from_slice(&b[..take]);
                    }
                    for (x, k) in b.iter_mut().zip(ks.iter()) {
                        *x ^= k;
                    }
                    if encrypt {
                        cblk[..take].copy_from_slice(&b[..take]);
                    }
                    xor16(&mut c.acc, &cblk);
                    c.acc = gf_mul(c.acc, h);
                }
                self.store_chain(q, d, c, true);
                mem_write(dst_of(d), &data);
                Ok(())
            }
            _ => Err(ERR_MALFORMED),
        }
    }

    fn xts(&mut self, d: &Desc) -> Result<(), u32> {
        let f = d.function();
        let unit = match f & 0x7f {
            0 => 16,
            1 => 512,
            2 => 1024,
            3 => 2048,
            4 => 4096,
            _ => return Err(ERR_MALFORMED),
        };
        let encrypt = f & 0x80 != 0;
        let klen = match (f >> 13) & 0x3 {
            0 => 16,
            2 => 32,
            _ => return Err(ERR_MALFORMED),
        };
        let len = d.length() as usize;
        if d.key_mem() != MEMTYPE_SB || len != unit {
            return Err(ERR_MALFORMED);
        }
        let k = self.read_loc(MEMTYPE_SB, u64::from(d.key_lo()), 64)?;
        let mut key = Vec::with_capacity(2 * klen);
        for half in k.chunks(32) {
            let mut be = half.to_vec();
            be.reverse();
            key.extend_from_slice(&be[32 - klen..]);
        }
        let ctx = Self::ctx_slot(d) * 32;
        let tweak = self.lsb[ctx..ctx + 16].to_vec();
        let data = mem_read(src_of(d), len);
        let mut t = narf_crypto::api::alloc_skcipher_driver("xts-aes-generic")
            .map_err(|_| ERR_MALFORMED)?;
        t.setkey(&key).map_err(|_| ERR_MALFORMED)?;
        let out = if encrypt {
            t.encrypt_sync(&tweak, &data)
        } else {
            t.decrypt_sync(&tweak, &data)
        }
        .map_err(|_| ERR_MALFORMED)?;
        mem_write(dst_of(d), &out);
        Ok(())
    }

    fn des3(&mut self, q: u32, d: &Desc) -> Result<(), u32> {
        let f = d.function();
        let encrypt = f & 0x80 != 0;
        let mode = (f >> 8) & 0x1f;
        if (f >> 13) & 0x3 != 1 || d.key_mem() != MEMTYPE_SB || mode > 1 {
            return Err(ERR_MALFORMED);
        }
        let mut k = self.read_loc(MEMTYPE_SB, u64::from(d.key_lo()), 32)?;
        k.reverse();
        let mut key = [0u8; 24];
        key[..8].copy_from_slice(&k[24..32]);
        key[8..16].copy_from_slice(&k[16..24]);
        key[16..].copy_from_slice(&k[8..16]);
        let c3 = narf_crypto::des::Des3Ede::new(&key);
        let len = d.length() as usize;
        if len % 8 != 0 {
            return Err(ERR_MALFORMED);
        }
        let mut data = mem_read(src_of(d), len);
        let mut chain = if mode == 1 {
            let c = self.load_chain(q, d)?;
            // The 64-bit IV is the low 8 bytes of the slot.
            let mut iv = [0u8; 8];
            iv.copy_from_slice(&c.v[8..]);
            iv
        } else {
            [0u8; 8]
        };
        for b in data.chunks_mut(8) {
            let mut blk = [0u8; 8];
            blk.copy_from_slice(b);
            match (mode, encrypt) {
                (0, true) => c3.encrypt_block(&mut blk),
                (0, false) => c3.decrypt_block(&mut blk),
                (_, true) => {
                    blk.iter_mut().zip(chain).for_each(|(x, y)| *x ^= y);
                    c3.encrypt_block(&mut blk);
                    chain = blk;
                }
                (_, false) => {
                    let ct = blk;
                    c3.decrypt_block(&mut blk);
                    blk.iter_mut().zip(chain).for_each(|(x, y)| *x ^= y);
                    chain = ct;
                }
            }
            b.copy_from_slice(&blk);
        }
        if mode == 1 {
            let mut c = Chain::default();
            c.v[8..].copy_from_slice(&chain);
            self.store_chain(q, d, c, true);
        }
        mem_write(dst_of(d), &data);
        Ok(())
    }

    fn sha(&mut self, d: &Desc) -> Result<(), u32> {
        let ty = (d.function() >> 10) & 0xf;
        // (state bytes, digest bytes, slots, block)
        let (state_len, digest_len, slots, block) = match ty {
            1 => (20, 20, 1, 64),
            2 => (32, 28, 1, 64),
            3 => (32, 32, 1, 64),
            4 => (64, 48, 2, 128),
            5 => (64, 64, 2, 128),
            _ => return Err(ERR_MALFORMED),
        };
        if !init_of(d) {
            return Err(ERR_MALFORMED);
        }
        let eom = eom_of(d);
        let ctx = Self::ctx_slot(d) * 32;
        let region_len = slots * 32;
        let mut region = self.lsb[ctx..ctx + region_len].to_vec();
        region.reverse();
        let state_be = region[region_len - state_len..].to_vec();

        let len = d.length() as usize;
        if !eom && len % block != 0 {
            return Err(ERR_MALFORMED);
        }
        let mut msg = if len > 0 {
            mem_read(src_of(d), len)
        } else {
            Vec::new()
        };
        if eom {
            let bits = u64::from(d.dw[4]) | (u64::from(d.dw[5]) << 32);
            msg.push(0x80);
            let len_bytes = if block == 64 { 8 } else { 16 };
            while (msg.len() + len_bytes) % block != 0 {
                msg.push(0);
            }
            if block == 128 {
                msg.extend_from_slice(&[0u8; 8]);
            }
            msg.extend_from_slice(&bits.to_be_bytes());
        }
        let out_be = compress(ty, &state_be, &msg);

        let mut new_region = vec![0u8; region_len];
        if eom {
            let digest = &out_be[..digest_len];
            new_region[region_len - digest_len..].copy_from_slice(digest);
        } else {
            new_region[region_len - state_len..].copy_from_slice(&out_be);
        }
        new_region.reverse();
        self.lsb[ctx..ctx + region_len].copy_from_slice(&new_region);
        Ok(())
    }

    /// `ccp5_perform_rsa`: exponent at the key address, modulus ‖
    /// message at the source, all little-endian `o_len`-byte numbers.
    fn rsa(&mut self, d: &Desc) -> Result<(), u32> {
        let f = d.function();
        let bytes = usize::from((f >> 3) & 0xfff);
        if f & 0x7 != 0 || bytes == 0 || d.key_mem() != MEMTYPE_SYSTEM {
            return Err(ERR_MALFORMED);
        }
        let o_len = 32 * (bytes * 8).div_ceil(256);
        if d.length() as usize != 2 * o_len {
            return Err(ERR_MALFORMED);
        }
        let exp = mem_read(rd(d.key_lo(), d.key_hi()), o_len);
        let src = mem_read(src_of(d), 2 * o_len);
        let m = Big::from_le(&src[..o_len]);
        if m.is_zero() {
            return Err(ERR_MALFORMED);
        }
        let base = Big::from_le(&src[o_len..]);
        let r = base.modexp(&Big::from_le(&exp), &m);
        mem_write(dst_of(d), &r.to_le(o_len));
        Ok(())
    }

    /// `ccp5_perform_ecc` point operations, for P-256 only.
    fn ecc(&mut self, d: &Desc) -> Result<(), u32> {
        use crate::amd_ccp::{ECC_DST_BUF_SIZE, ECC_RESULT_OFFSET, ECC_SRC_BUF_SIZE};
        use narf_crypto::p256::point::{scalar_mul, AffinePoint};
        use narf_crypto::p256::scalar::Scalar;
        let mode = (d.function() >> 12) & 0x7;
        if d.length() as usize != ECC_SRC_BUF_SIZE {
            return Err(ERR_MALFORMED);
        }
        let src = mem_read(src_of(d), ECC_SRC_BUF_SIZE);
        let op = |i: usize| -> &[u8] { &src[i * 64..i * 64 + 64] };
        // Big-endian 32 bytes of a 64-byte LE operand whose upper
        // bytes must be zero.
        let be32 = |v: &[u8]| -> Option<[u8; 32]> {
            if v[32..].iter().any(|&b| b != 0) {
                return None;
            }
            let mut o = [0u8; 32];
            o.copy_from_slice(&v[..32]);
            o.reverse();
            Some(o)
        };
        if be32(op(0)) != Some(crate::amd_ccp::P256_P_BE) {
            return Err(ERR_MALFORMED);
        }
        let point = |x: &[u8], y: &[u8], z: &[u8]| -> Option<AffinePoint> {
            if z[0] != 1 || z[1..].iter().any(|&b| b != 0) {
                return None;
            }
            let mut enc = [0u8; 64];
            enc[..32].copy_from_slice(&be32(x)?);
            enc[32..].copy_from_slice(&be32(y)?);
            AffinePoint::from_encoded(&enc)
        };
        let p1 = point(op(1), op(2), op(3));
        let result = match mode {
            4 => {
                if be32(op(4)) != Some(crate::amd_ccp::P256_A_BE) {
                    return Err(ERR_MALFORMED);
                }
                let k = be32(op(5)).map(|k| Scalar::from_bytes_be_reduce(&k));
                p1.zip(k).map(|(p, k)| scalar_mul(&k, &p))
            }
            3 => {
                let p2 = point(op(4), op(5), op(6));
                p1.zip(p2)
                    .map(|(a, b)| a.to_projective().add(&b.to_projective()).to_affine())
            }
            _ => return Err(ERR_MALFORMED),
        };
        let mut out = vec![0u8; ECC_DST_BUF_SIZE];
        if let Some(enc) = result.and_then(|r| r.to_encoded()) {
            for i in 0..32 {
                out[i] = enc[31 - i];
                out[64 + i] = enc[63 - i];
            }
            out[ECC_RESULT_OFFSET] = 1;
        }
        mem_write(dst_of(d), &out);
        Ok(())
    }

    fn trng(&mut self) -> u32 {
        self.trng_reads += 1;
        if self.trng_zeros > 0 {
            self.trng_zeros -= 1;
            return 0;
        }
        // xorshift64*; never zero.
        let mut x = self.trng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.trng_state = x;
        (((x.wrapping_mul(0x2545_f491_4f6c_dd1d)) >> 32) as u32) | 1
    }
}

impl CcpMmio for CcpModel {
    fn read(&mut self, off: u32) -> u32 {
        if off == crate::ccp::TRNG_OUT_REG {
            return self.trng();
        }
        self.reg(off)
    }

    fn write(&mut self, off: u32, val: u32) {
        self.writes.push((off, val));
        // Queue blocks sit at 0x1000 * (q + 1) for q in 0..5.
        let q = (off / Q_STRIDE).wrapping_sub(1);
        let rel = off % Q_STRIDE;
        if off >= Q_STRIDE && q < 5 && rel == Q_INT_STATUS {
            // Write one to clear.
            let v = self.reg(off) & !val;
            self.regs.insert(off, v);
            return;
        }
        self.regs.insert(off, val);
        if off >= Q_STRIDE && q < 5 && rel == Q_CONTROL && val & Q_RUN != 0 {
            if self.defer {
                self.pending.insert(q);
            } else {
                self.run_queue(q);
            }
        }
    }
}

/// Unsigned big integer for the RSA engine model: little-endian
/// 32-bit limbs, schoolbook arithmetic (test-sized keys only).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_le(b: &[u8]) -> Self {
        let mut v: Vec<u32> = b
            .chunks(4)
            .map(|c| {
                let mut w = [0u8; 4];
                w[..c.len()].copy_from_slice(c);
                u32::from_le_bytes(w)
            })
            .collect();
        while v.last() == Some(&0) {
            v.pop();
        }
        Big(v)
    }

    fn to_le(&self, len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = self.0.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.resize(len, 0);
        out
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn bits(&self) -> usize {
        self.0.last().map_or(0, |&w| {
            (self.0.len() - 1) * 32 + (32 - w.leading_zeros() as usize)
        })
    }

    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 32).is_some_and(|w| (w >> (i % 32)) & 1 == 1)
    }

    fn cmp(&self, o: &Self) -> core::cmp::Ordering {
        self.0
            .len()
            .cmp(&o.0.len())
            .then_with(|| self.0.iter().rev().cmp(o.0.iter().rev()))
    }

    fn sub_assign(&mut self, o: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.0.len() {
            let d = i64::from(self.0[i]) - i64::from(o.0.get(i).copied().unwrap_or(0)) - borrow;
            borrow = i64::from(d < 0);
            self.0[i] = d.rem_euclid(1 << 32) as u32;
        }
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn shl1_or(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for w in self.0.iter_mut() {
            let next = *w >> 31;
            *w = (*w << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            self.0.push(carry);
        }
    }

    fn mul(&self, o: &Self) -> Self {
        let mut r = vec![0u64; self.0.len() + o.0.len() + 1];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in o.0.iter().enumerate() {
                let t = r[i + j] + u64::from(a) * u64::from(b) + carry;
                r[i + j] = t & 0xffff_ffff;
                carry = t >> 32;
            }
            let mut k = i + o.0.len();
            while carry != 0 {
                let t = r[k] + carry;
                r[k] = t & 0xffff_ffff;
                carry = t >> 32;
                k += 1;
            }
        }
        let mut v: Vec<u32> = r.into_iter().map(|w| w as u32).collect();
        while v.last() == Some(&0) {
            v.pop();
        }
        Big(v)
    }

    fn rem(&self, m: &Self) -> Self {
        let mut r = Big(Vec::new());
        for i in (0..self.bits()).rev() {
            r.shl1_or(self.bit(i));
            if r.cmp(m) != core::cmp::Ordering::Less {
                r.sub_assign(m);
            }
        }
        r
    }

    fn modexp(&self, e: &Self, m: &Self) -> Self {
        let mut acc = Big(vec![1]).rem(m);
        let base = self.rem(m);
        for i in (0..e.bits()).rev() {
            acc = acc.mul(&acc).rem(m);
            if e.bit(i) {
                acc = acc.mul(&base).rem(m);
            }
        }
        acc
    }
}

fn mem_read(addr: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    if len > 0 {
        let p = narf_lib::directmap::pv_ptr::<u8>(addr);
        // SAFETY: the model stands in for a bus master; the driver
        // hands it bus addresses of live coherent buffers, which
        // equal physical addresses here and are direct-mapped.
        unsafe { core::ptr::copy_nonoverlapping(p, v.as_mut_ptr(), len) };
    }
    v
}

fn mem_write(addr: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let p = narf_lib::directmap::pv_ptr::<u8>(addr);
    // SAFETY: as for `mem_read`.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
}

/// Run SHA type `ty`'s compression over whole blocks of `msg` from
/// big-endian state `state`, returning the new big-endian state.
fn compress(ty: u16, state: &[u8], msg: &[u8]) -> Vec<u8> {
    use sha2::digest::generic_array::GenericArray;
    match ty {
        1 => {
            let mut h = [0u32; 5];
            for (i, w) in h.iter_mut().enumerate() {
                *w = u32::from_be_bytes([
                    state[i * 4],
                    state[i * 4 + 1],
                    state[i * 4 + 2],
                    state[i * 4 + 3],
                ]);
            }
            for b in msg.chunks_exact(64) {
                sha1_block(&mut h, b);
            }
            h.iter().flat_map(|w| w.to_be_bytes()).collect()
        }
        2 | 3 => {
            let mut h = [0u32; 8];
            for (i, w) in h.iter_mut().enumerate() {
                *w = u32::from_be_bytes([
                    state[i * 4],
                    state[i * 4 + 1],
                    state[i * 4 + 2],
                    state[i * 4 + 3],
                ]);
            }
            let blocks: Vec<_> = msg
                .chunks_exact(64)
                .map(|b| *GenericArray::from_slice(b))
                .collect();
            sha2::compress256(&mut h, &blocks);
            h.iter().flat_map(|w| w.to_be_bytes()).collect()
        }
        _ => {
            let mut h = [0u64; 8];
            for (i, w) in h.iter_mut().enumerate() {
                let mut b = [0u8; 8];
                b.copy_from_slice(&state[i * 8..i * 8 + 8]);
                *w = u64::from_be_bytes(b);
            }
            let blocks: Vec<_> = msg
                .chunks_exact(128)
                .map(|b| *GenericArray::from_slice(b))
                .collect();
            sha2::compress512(&mut h, &blocks);
            h.iter().flat_map(|w| w.to_be_bytes()).collect()
        }
    }
}

/// FIPS 180-4 SHA-1 compression of one block.
fn sha1_block(h: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | (!b & d), 0x5a827999),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let t = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

/// A shared handle, so a test can inspect the model while the
/// driver owns its `CcpMmio`.
#[derive(Debug, Clone)]
pub struct ModelHandle(pub Arc<narf_lib::sync::IrqSafeSpinLock<CcpModel>>);

impl ModelHandle {
    /// Wrap a model.
    pub fn new(model: CcpModel) -> Self {
        Self(Arc::new(narf_lib::sync::IrqSafeSpinLock::new(model)))
    }

    /// The model's interrupt line: called after [`Self::step`] ran
    /// commands, outside the model lock.
    pub fn set_irq(&self, f: Arc<dyn Fn() + Send + Sync>) {
        self.0.lock().irq = Some(f);
    }

    /// Run deferred commands and raise the interrupt if any ran.
    pub fn step(&self) -> bool {
        let (ran, irq) = {
            let mut m = self.0.lock();
            (m.run_pending(), m.irq.clone())
        };
        if ran {
            if let Some(f) = irq {
                f();
            }
        }
        ran
    }
}

impl CcpMmio for ModelHandle {
    fn read(&mut self, off: u32) -> u32 {
        self.0.lock().read(off)
    }
    fn write(&mut self, off: u32, val: u32) {
        self.0.lock().write(off, val);
    }
}
