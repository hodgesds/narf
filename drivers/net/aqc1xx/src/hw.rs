//! Register access shared by every Atlantic backend — Linux
//! `atlantic/aq_hw_utils.c` (`aq_hw_write_reg_bit`,
//! `aq_hw_read_reg_bit`, `aq_hw_read_reg64`, `aq_hw_write_reg64`).
//!
//! Every backend (`hw_atl` A0/B0/B1, `hw_atl2`) and every register
//! accessor (`hw_atl_llh`, `hw_atl2_llh`) is written against
//! [`RegIo`], not against `MmioRegion` directly, so the kernel-test
//! fixtures can drive the whole register conversation through a
//! spec-built fake device while the live path uses the real BAR.

// The bitfield and 64-bit helpers are the shared base for the `llh`
// register accessors; not every one has a caller yet.
#![allow(dead_code)]

use narf_driver_runtime::MmioRegion;

/// Minimal 32-bit register access for the Atlantic register file.
pub(crate) trait RegIo {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);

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

impl RegIo for MmioRegion {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: identity-mapped MMIO; the caller owns the BAR.
        unsafe { MmioRegion::read32(self, offset) }
    }

    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: identity-mapped MMIO; the caller owns the BAR.
        unsafe { MmioRegion::write32(self, offset, value) }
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

/// `aq_hw_read_reg64` on a non-`op64bit` part (`lo_hi_readq`): the
/// low word first, which latches the high word of the counter pair.
/// No Atlantic caps table sets `op64bit`.
pub(crate) fn read_reg64<R: RegIo + ?Sized>(r: &R, addr: u32) -> u64 {
    let lo = r.read32(u64::from(addr));
    let hi = r.read32(u64::from(addr) + 4);
    u64::from(lo) | (u64::from(hi) << 32)
}

/// `aq_hw_write_reg64` on a non-`op64bit` part (`lo_hi_writeq`).
pub(crate) fn write_reg64<R: RegIo + ?Sized>(r: &R, addr: u32, val: u64) {
    r.write32(u64::from(addr), val as u32);
    r.write32(u64::from(addr) + 4, (val >> 32) as u32);
}
