// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Register access for both builds — Linux `aq_hw_utils.c`
//! (`aq_hw_read_reg` / `aq_hw_write_reg` / `aq_hw_{read,write}_reg_bit` /
//! `aq_hw_{read,write}_reg64` without the unplug detection, which
//! `hw.rs`'s `AqHw` adds) and the [`RegIo`] trait every `hw_atl` /
//! `hw_atl2` llh accessor is written against.
//!
//! Dependency-free on purpose: the loadable-module build compiles this
//! file and the llh layer (`hw_atl{,2}/llh{,_internal}.rs`) with no
//! kernel crates (`module_probe.rs`).

#![allow(dead_code)]

/// Minimal 32-bit register access for the Atlantic register file.
pub(crate) trait RegIo {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);

    /// 64-bit read (`readq` on `op64bit` parts). The default is
    /// `lo_hi_readq`: the low word first, which latches the high word
    /// of a counter pair.
    fn read64(&self, offset: u64) -> u64 {
        let lo = self.read32(offset);
        let hi = self.read32(offset + 4);
        u64::from(lo) | (u64::from(hi) << 32)
    }

    /// 64-bit write (`writeq` on `op64bit` parts). The default is
    /// `lo_hi_writeq`: the low word first.
    fn write64(&self, offset: u64, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }

    /// `aq_hw_read_reg64` as the llh layer calls it ([`read_reg64`]). A
    /// plain register window has no `op64bit` capability, so the default
    /// is `lo_hi_readq`; `AqHw` overrides it with Linux's caps test.
    fn aq_read_reg64(&self, addr: u32) -> u64 {
        lo_hi_read_reg64(self, addr)
    }

    /// `aq_hw_write_reg64` as the llh layer calls it ([`write_reg64`]).
    fn aq_write_reg64(&self, addr: u32, val: u64) {
        lo_hi_write_reg64(self, addr, val);
    }

    /// Read-modify-write of a bitfield: set the masked bits to
    /// `value` (already shifted into place).
    fn rmw32(&self, offset: u64, mask: u32, value: u32) {
        let cur = self.read32(offset);
        self.write32(offset, (cur & !mask) | (value & mask));
    }

    /// Set one bit.
    fn set_bit(&self, offset: u64, bit: u32) {
        self.rmw32(offset, bit, bit);
    }

    /// Clear one bit.
    fn clear_bit(&self, offset: u64, bit: u32) {
        self.rmw32(offset, bit, 0);
    }
}

/// `aq_hw_write_reg_bit`: write `val` into the field `msk` at
/// `shift`. Like Linux, `val << shift` is not re-masked, the write is
/// skipped when the register would not change, and a full-width mask
/// writes `val` without reading.
pub(crate) fn write_reg_bit<R: RegIo + ?Sized>(r: &R, addr: u32, msk: u32, shift: u32, val: u32) {
    if msk != !0 {
        let old = r.read32(u64::from(addr));
        let new = (old & !msk) | (val << shift);
        if old != new {
            r.write32(u64::from(addr), new);
        }
    } else {
        r.write32(u64::from(addr), val);
    }
}

/// `aq_hw_read_reg_bit`: the field `msk` at `shift`.
pub(crate) fn read_reg_bit<R: RegIo + ?Sized>(r: &R, addr: u32, msk: u32, shift: u32) -> u32 {
    (r.read32(u64::from(addr)) & msk) >> shift
}

/// `aq_hw_read_reg`: one 32-bit register.
pub(crate) fn read_reg<R: RegIo + ?Sized>(r: &R, addr: u32) -> u32 {
    r.read32(u64::from(addr))
}

/// `aq_hw_write_reg`: one 32-bit register.
pub(crate) fn write_reg<R: RegIo + ?Sized>(r: &R, addr: u32, val: u32) {
    r.write32(u64::from(addr), val);
}

/// `aq_hw_read_reg64` on a non-`op64bit` part (`lo_hi_readq`).
pub(crate) fn read_reg64<R: RegIo + ?Sized>(r: &R, addr: u32) -> u64 {
    r.aq_read_reg64(addr)
}

/// `lo_hi_readq`: two 32-bit reads, low word first.
pub(crate) fn lo_hi_read_reg64<R: RegIo + ?Sized>(r: &R, addr: u32) -> u64 {
    let lo = r.read32(u64::from(addr));
    let hi = r.read32(u64::from(addr) + 4);
    u64::from(lo) | (u64::from(hi) << 32)
}

/// `aq_hw_write_reg64` on a non-`op64bit` part (`lo_hi_writeq`).
pub(crate) fn write_reg64<R: RegIo + ?Sized>(r: &R, addr: u32, val: u64) {
    r.aq_write_reg64(addr, val);
}

/// `lo_hi_writeq`: two 32-bit writes, low word first.
pub(crate) fn lo_hi_write_reg64<R: RegIo + ?Sized>(r: &R, addr: u32, val: u64) {
    r.write32(u64::from(addr), val as u32);
    r.write32(u64::from(addr) + 4, (val >> 32) as u32);
}
