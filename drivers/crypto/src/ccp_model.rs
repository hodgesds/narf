// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-level model of a CCP v5 command queue, for the
//! kernel-test build. No emulator models the CCP, so this stands in
//! for BAR2: it keeps the queue registers, runs the descriptors the
//! driver rings (passthrough, AES ECB/CBC/CTR, SHA-1/2) against
//! system memory and a 4 KiB LSB, and latches completion or error
//! status the way `ccp5_irq_bh` reads it.
//!
//! The data formats are the ones Linux's v5 driver programs
//! (`drivers/crypto/ccp/ccp-ops.c`): an LSB holds keys, IVs and hash
//! state as little-endian numbers spanning one or two 32-byte slots,
//! which the driver produces with the passthrough engine's 256-bit
//! byte swap; the SHA engine reloads its state from the context
//! slots on every command (`INIT` is always set) and leaves the
//! final digest right-aligned. The model is strict where a wrong
//! driver would silently produce garbage on hardware: a key not in
//! the LSB, a chained mode without `INIT` on its first command, a
//! CTR counter width other than 128 bits, or a partial SHA block
//! before `EOM` all fail the command.
//!
//! System memory is reached through the kernel direct map, so the
//! model needs bus address == physical address (no IOMMU
//! remapping), which is how the kernel-test machine runs.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::amd_ccp::{
    queue_reg, CcpMmio, Desc, ENGINE_AES, ENGINE_PASSTHRU, ENGINE_SHA, INT_COMPLETION, INT_ERROR,
    MEMTYPE_SB, MEMTYPE_SYSTEM, Q_CONTROL, Q_HEAD_LO, Q_INT_STATUS, Q_RING_BYTES, Q_RUN, Q_STATUS,
    Q_STRIDE,
};

/// Error code the model reports for a malformed command
/// (`CCP_ILLEGAL_ENGINE`-like; any non-zero code is an error).
pub const ERR_MALFORMED: u32 = 0x05;
/// LSB size: 128 slots of 32 bytes.
pub const LSB_BYTES: usize = 128 * 32;

/// The model.
#[derive(Debug)]
pub struct CcpModel {
    regs: BTreeMap<u32, u32>,
    /// The local storage block.
    pub lsb: Vec<u8>,
    /// AES chaining value carried between commands of one message.
    aes_chain: Option<[u8; 16]>,
    /// Fail the next command with this error code.
    pub fail_next: Option<u32>,
    /// Every descriptor executed, in order.
    pub executed: Vec<Desc>,
    /// Every register write, in order.
    pub writes: Vec<(u32, u32)>,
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
            aes_chain: None,
            fail_next: None,
            executed: Vec::new(),
            writes: Vec::new(),
        }
    }

    /// Current value of a register.
    pub fn reg(&self, off: u32) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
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
                None => self.execute(&d),
            };
            self.executed.push(d);
            let ist = queue_reg(q, Q_INT_STATUS);
            match result {
                Ok(()) => {
                    head = base_lo + ((head - base_lo + 32) % Q_RING_BYTES);
                    self.regs.insert(queue_reg(q, Q_HEAD_LO), head);
                    let v = self.reg(ist) | INT_COMPLETION;
                    self.regs.insert(ist, v);
                }
                Err(code) => {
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

    fn execute(&mut self, d: &Desc) -> Result<(), u32> {
        match d.engine() {
            ENGINE_PASSTHRU => self.passthru(d),
            ENGINE_AES => self.aes(d),
            ENGINE_SHA => self.sha(d),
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
                Ok(())
            }
            _ => Err(ERR_MALFORMED),
        }
    }

    fn passthru(&mut self, d: &Desc) -> Result<(), u32> {
        let len = d.length() as usize;
        let f = d.function();
        let byteswap = f & 0x3;
        let src = u64::from(d.src_lo()) | (u64::from(d.src_hi()) << 32);
        let dst = u64::from(d.dst_lo()) | (u64::from(d.dst_hi()) << 32);
        let mut data = self.read_loc(d.src_mem(), src, len)?;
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
        self.write_loc(d.dst_mem(), dst, &data)
    }

    fn ctx_slot(d: &Desc) -> usize {
        ((d.dw[3] >> 18) & 0xff) as usize
    }

    fn aes(&mut self, d: &Desc) -> Result<(), u32> {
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
        let ctx = Self::ctx_slot(d) * 32;
        let init = d.dw[0] & (1 << 3) != 0;
        let len = d.length() as usize;
        if len % 16 != 0 {
            return Err(ERR_MALFORMED);
        }
        let src = u64::from(d.src_lo()) | (u64::from(d.src_hi()) << 32);
        let dst = u64::from(d.dst_lo()) | (u64::from(d.dst_hi()) << 32);
        let mut data = mem_read(src, len);

        let mut ecb = narf_crypto::api::alloc_skcipher_driver("ecb-aes-generic")
            .map_err(|_| ERR_MALFORMED)?;
        ecb.setkey(&key).map_err(|_| ERR_MALFORMED)?;
        let block = |b: &[u8], enc: bool| -> [u8; 16] {
            let r = if enc {
                ecb.encrypt_sync(&[], b)
            } else {
                ecb.decrypt_sync(&[], b)
            };
            let mut o = [0u8; 16];
            if let Ok(v) = r {
                o.copy_from_slice(&v);
            }
            o
        };

        if mode != 0 && init {
            let mut c = [0u8; 16];
            c.copy_from_slice(&self.lsb[ctx..ctx + 16]);
            c.reverse();
            self.aes_chain = Some(c);
        }
        match mode {
            0 => {
                for b in data.chunks_mut(16) {
                    let o = block(b, encrypt);
                    b.copy_from_slice(&o);
                }
            }
            1 => {
                let mut chain = self.aes_chain.ok_or(ERR_MALFORMED)?;
                for b in data.chunks_mut(16) {
                    if encrypt {
                        let mut x = [0u8; 16];
                        for i in 0..16 {
                            x[i] = b[i] ^ chain[i];
                        }
                        chain = block(&x, true);
                        b.copy_from_slice(&chain);
                    } else {
                        let mut c = [0u8; 16];
                        c.copy_from_slice(b);
                        let p = block(&c, false);
                        for i in 0..16 {
                            b[i] = p[i] ^ chain[i];
                        }
                        chain = c;
                    }
                }
                self.aes_chain = Some(chain);
            }
            4 => {
                if size != 127 {
                    return Err(ERR_MALFORMED);
                }
                let mut ctr = self.aes_chain.ok_or(ERR_MALFORMED)?;
                for b in data.chunks_mut(16) {
                    let ks = block(&ctr, true);
                    for i in 0..16 {
                        b[i] ^= ks[i];
                    }
                    ctr = u128::from_be_bytes(ctr).wrapping_add(1).to_be_bytes();
                }
                self.aes_chain = Some(ctr);
            }
            _ => return Err(ERR_MALFORMED),
        }
        if mode != 0 {
            if let Some(c) = self.aes_chain {
                let mut r = c;
                r.reverse();
                self.lsb[ctx..ctx + 16].copy_from_slice(&r);
                self.lsb[ctx + 16..ctx + 32].fill(0);
            }
        }
        if d.dw[0] & (1 << 4) != 0 {
            self.aes_chain = None;
        }
        mem_write(dst, &data);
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
        if d.dw[0] & (1 << 3) == 0 {
            return Err(ERR_MALFORMED);
        }
        let eom = d.dw[0] & (1 << 4) != 0;
        let ctx = Self::ctx_slot(d) * 32;
        let region_len = slots * 32;
        let mut region = self.lsb[ctx..ctx + region_len].to_vec();
        region.reverse();
        let state_be = region[region_len - state_len..].to_vec();

        let len = d.length() as usize;
        if !eom && len % block != 0 {
            return Err(ERR_MALFORMED);
        }
        let src = u64::from(d.src_lo()) | (u64::from(d.src_hi()) << 32);
        let mut msg = if len > 0 {
            mem_read(src, len)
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
}

impl CcpMmio for CcpModel {
    fn read(&mut self, off: u32) -> u32 {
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
            self.run_queue(q);
        }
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
pub struct ModelHandle(pub alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<CcpModel>>);

impl ModelHandle {
    /// Wrap a model.
    pub fn new(model: CcpModel) -> Self {
        Self(alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            model,
        )))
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
