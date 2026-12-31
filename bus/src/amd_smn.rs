// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD System Management Network (SMN) access through the root complex.
//!
//! The SMN is the SoC's internal register space (SMU, thermal, data
//! fabric). The host reaches it through an index/data pair in the root
//! complex's (`00:00.0`) config space: write the SMN address to `0x60`,
//! read or write the value at `0x64`. The pair is one shared resource, so
//! every user goes through [`read`] or [`write`], which hold one global lock
//! across the whole transaction — Linux `amd_smn_read`, `amd_smn_write` and
//! their `smn_mutex` (arch/x86/kernel/amd_node.c).
//!
//! An all-ones result is how the bridge reports a failed access; it is
//! returned as `None` (Linux `amd_smn_read` returns `-ENODEV` for it).

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

/// Config-space offset of the SMN index register.
pub const SMN_INDEX: u64 = 0x60;
/// Config-space offset of the SMN data register.
pub const SMN_DATA: u64 = 0x64;

/// Serialises the index/data pair. No allocation, callback or wait
/// happens while it is held.
static SMN_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The index and the data register of the root complex.
fn pair(root_cfg: PhysAddr) -> Option<(*mut u32, *mut u32)> {
    if root_cfg.raw() & 0xfff != 0 {
        return None;
    }
    let index = crate::ecam::ptr_for(root_cfg, SMN_INDEX)? as *mut u32;
    let data = crate::ecam::ptr_for(root_cfg, SMN_DATA)? as *mut u32;
    // The whole data word must be mapped before it is dereferenced.
    crate::ecam::ptr_for(root_cfg, SMN_DATA + 3)?;
    Some((index, data))
}

/// Read SMN address `address` through the root complex whose config
/// window starts at `root_cfg`. `None` when the window is not mapped or
/// unaligned, or the read returns all-ones.
pub fn read(root_cfg: PhysAddr, address: u32) -> Option<u32> {
    let (index, data) = pair(root_cfg)?;
    let value = {
        let _guard = SMN_LOCK.lock();
        // SAFETY: both aligned words lie within the root complex's live
        // ECAM mapping; SMN_LOCK serialises the index/data transaction
        // against every other SMN user.
        unsafe {
            core::ptr::write_volatile(index, address);
            core::ptr::read_volatile(data)
        }
    };
    (value != u32::MAX).then_some(value)
}

/// Write `value` to SMN address `address` (`amd_smn_write`). False when the
/// config window is not mapped or unaligned. Whether the register took the value
/// is for the caller to check.
pub fn write(root_cfg: PhysAddr, address: u32, value: u32) -> bool {
    let Some((index, data)) = pair(root_cfg) else {
        return false;
    };
    let _guard = SMN_LOCK.lock();
    // SAFETY: as for `read`.
    unsafe {
        core::ptr::write_volatile(index, address);
        core::ptr::write_volatile(data, value);
    }
    true
}
