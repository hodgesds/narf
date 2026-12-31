// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.

//! Module-build home of the shared 82599/X540 hardware code.
//!
//! The built-in driver keeps its Linux-ported MAC/PHY/SFP/flow-control
//! code (`ixgbe/link.rs`, `sfp.rs`, `phy.rs`, `fc.rs`, `hic.rs`, `dcb.rs`,
//! `queues.rs`, `pm.rs`, `wol.rs`) under `crate::ixgbe`, which only compiles
//! with the kernel crates. Those nine files are written against the
//! [`RegBank`] and [`Delay`] traits and need nothing from the kernel but a clock and a
//! responsive spin. This module includes the same files for the `module`
//! build and gives them:
//!
//! - the handful of parent items they import from `ixgbe.rs` (device ids,
//!   interrupt/link/EERD register offsets, the EERD encoders), copied with
//!   the same values (Linux `ixgbe_type.h`);
//! - [`narf_time`] and [`narf_scheduler`] stand-ins built on the
//!   `narf_monotonic_ns` / `narf_udelay` KSYMTAB exports, with the
//!   signatures the shared files call.
//!
//! Nothing here runs in the built-in build, so the built-in behaviour is
//! untouched; the module datapath in `module_probe.rs` drives the shared
//! code exactly as `ixgbe.rs` does.
//!
//! [`RegBank`]: queues::RegBank
//! [`Delay`]: link::Delay

#[path = "ixgbe/dcb.rs"]
pub mod dcb;
#[path = "ixgbe/fc.rs"]
pub mod fc;
#[path = "ixgbe/hic.rs"]
pub mod hic;
#[path = "ixgbe/link.rs"]
pub mod link;
#[path = "ixgbe/phy.rs"]
pub mod phy;
#[path = "ixgbe/pm.rs"]
pub mod pm;
#[path = "ixgbe/queues.rs"]
pub mod queues;
#[path = "ixgbe/sfp.rs"]
pub mod sfp;
#[path = "ixgbe/wol.rs"]
pub mod wol;

unsafe extern "C" {
    /// KSYMTAB export: monotonic nanoseconds since boot.
    fn narf_monotonic_ns() -> u64;
    /// KSYMTAB export: responsive busy wait of 1 ns ..= 1 s.
    fn narf_udelay(ns: u64) -> i32;
}

/// Monotonic nanoseconds since boot.
pub fn monotonic_ns() -> u64 {
    // SAFETY: pointer-free KSYMTAB clock read.
    unsafe { narf_monotonic_ns() }
}

/// Busy-wait `ns` nanoseconds while the kernel keeps its pumps ticking.
/// `narf_udelay` takes 1 ns ..= 1 s per call, so longer waits are split.
pub fn delay_ns(mut ns: u64) {
    const MAX_CHUNK: u64 = 1_000_000_000;
    while ns != 0 {
        let chunk = ns.min(MAX_CHUNK);
        // SAFETY: pointer-free KSYMTAB delay; `chunk` is in its 1 ns ..= 1 s
        // range.
        let _ = unsafe { narf_udelay(chunk) };
        ns -= chunk;
    }
}

/// Stand-in for the `narf_time` items the shared files use.
pub mod narf_time {
    use core::future::Ready;

    /// An absolute monotonic deadline (`narf_time::Deadline`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Deadline {
        at_ns: u64,
    }

    impl Deadline {
        /// `ms` milliseconds from now.
        pub fn after_ms(ms: u64) -> Self {
            Self {
                at_ns: super::monotonic_ns().saturating_add(ms.saturating_mul(1_000_000)),
            }
        }

        /// Nanoseconds left, 0 once expired.
        pub fn remaining_ns(&self) -> u64 {
            self.at_ns.saturating_sub(super::monotonic_ns())
        }

        pub fn expired(&self) -> bool {
            self.remaining_ns() == 0
        }
    }

    /// The module clock already counts nanoseconds: one "cycle" is 1 ns.
    pub fn ns_to_cycles(ns: u64) -> u64 {
        ns
    }

    /// Spin for `cycles` (nanoseconds, see [`ns_to_cycles`]).
    pub fn busy_wait_cycles(cycles: u64) {
        super::delay_ns(cycles);
    }

    /// A module callback cannot yield to an executor: wait synchronously
    /// and hand back an already-complete future.
    pub fn sleep_ms(ms: u64) -> Ready<()> {
        super::delay_ns(ms.saturating_mul(1_000_000));
        core::future::ready(())
    }
}

/// Stand-in for `narf_scheduler::responsive_spin_until`.
pub mod narf_scheduler {
    use super::narf_time::Deadline;

    /// Longest single wait between two polls of `done`.
    const POLL_SLICE_NS: u64 = 10_000;

    /// Poll `done` until it holds or `deadline` passes; true when it held
    /// (checked once more at the deadline, as the kernel helper does).
    pub fn responsive_spin_until<F: FnMut() -> bool>(mut done: F, deadline: Deadline) -> bool {
        loop {
            if done() {
                return true;
            }
            let left = deadline.remaining_ns();
            if left == 0 {
                return done();
            }
            super::delay_ns(left.min(POLL_SLICE_NS));
        }
    }
}

// ── Parent items the shared files import (values as in `ixgbe.rs`) ──

pub const IXGBE_DEV_82599EB: u16 = 0x10FB;
pub const IXGBE_DEV_X540: u16 = 0x1528;
pub const IXGBE_DEV_X540_T1: u16 = 0x1560;
pub const IXGBE_DEV_82599_KX4: u16 = 0x10F7;
pub const IXGBE_DEV_82599_COMBO_BACKPLANE: u16 = 0x10F8;
pub const IXGBE_DEV_82599_CX4: u16 = 0x10F9;
pub const IXGBE_DEV_82599_XAUI_LOM: u16 = 0x10FC;
pub const IXGBE_DEV_82599_SFP_EM: u16 = 0x1507;
pub const IXGBE_DEV_82599_KX4_MEZZ: u16 = 0x1514;
pub const IXGBE_DEV_82599_KR: u16 = 0x1517;
pub const IXGBE_DEV_82599_T3_LOM: u16 = 0x151C;
pub const IXGBE_DEV_82599_SFP_FCOE: u16 = 0x1529;
pub const IXGBE_DEV_82599_BACKPLANE_FCOE: u16 = 0x152A;
pub const IXGBE_DEV_82599_SFP_SF_QP: u16 = 0x154A;
pub const IXGBE_DEV_82599_SFP_SF2: u16 = 0x154D;
pub const IXGBE_DEV_82599_LS: u16 = 0x154F;
pub const IXGBE_DEV_82599EN_SFP: u16 = 0x1557;
pub const IXGBE_DEV_82599_QSFP_SF_QP: u16 = 0x1558;
/// X550 ids: only `dcb.rs`'s MAC classification and the PHY power of `phy.rs`
/// name them. The module does not bind X550/X550EM/E610 (see `module_probe.rs`).
pub const IXGBE_DEV_X550: u16 = 0x1563;
pub const IXGBE_DEV_X550EM_X: u16 = 0x15AB;

/// The 82599 and X540 functions the module binds: every id the built-in
/// table lists whose MAC the shared link code drives (`MacKind` other
/// than `Other`).
pub const MODULE_DEV_IDS: &[u16] = &[
    IXGBE_DEV_82599EB,
    IXGBE_DEV_X540,
    IXGBE_DEV_X540_T1,
    IXGBE_DEV_82599_KX4,
    IXGBE_DEV_82599_COMBO_BACKPLANE,
    IXGBE_DEV_82599_CX4,
    IXGBE_DEV_82599_XAUI_LOM,
    IXGBE_DEV_82599_SFP_EM,
    IXGBE_DEV_82599_KX4_MEZZ,
    IXGBE_DEV_82599_KR,
    IXGBE_DEV_82599_T3_LOM,
    IXGBE_DEV_82599_SFP_FCOE,
    IXGBE_DEV_82599_BACKPLANE_FCOE,
    IXGBE_DEV_82599_SFP_SF_QP,
    IXGBE_DEV_82599_SFP_SF2,
    IXGBE_DEV_82599_LS,
    IXGBE_DEV_82599EN_SFP,
    IXGBE_DEV_82599_QSFP_SF_QP,
];

/// X550 and later, which the module leaves to the built-in driver.
pub const BUILTIN_ONLY_DEV_IDS: &[u16] = &[];

pub(crate) const REG_CTRL: u64 = 0x00000;
pub(crate) const REG_CTRL_EXT: u64 = 0x00018;
pub(crate) const REG_EERD: u64 = 0x10010;
pub(crate) const REG_EICR: u64 = 0x00800;
pub(crate) const REG_EIMS: u64 = 0x00880;
pub(crate) const REG_EIMC: u64 = 0x00888;
pub(crate) const REG_GPIE: u64 = 0x00898;
pub(crate) const REG_EIAM_EX0: u64 = 0x00AD0;
pub(crate) const REG_RXCTRL: u64 = 0x03000;
pub(crate) const REG_LINKS: u64 = 0x042A4;
pub(crate) const REG_FCTRL: u64 = 0x05080;

pub(crate) const RXCTRL_RXEN: u32 = 1 << 0;
pub(crate) const LINKS_UP: u32 = 1 << 30;
pub(crate) const LINKS_SPEED_MASK: u32 = 0b11 << 28;
pub(crate) const LINKS_SPEED_100: u32 = 0b01 << 28;
pub(crate) const LINKS_SPEED_1000: u32 = 0b10 << 28;
pub(crate) const LINKS_SPEED_10000: u32 = 0b11 << 28;
pub(crate) const EERD_START: u32 = 1 << 0;
pub(crate) const EERD_DONE: u32 = 1 << 1;
pub(crate) const EERD_ADDR_SHIFT: u32 = 2;
pub(crate) const RXDCTL_ENABLE: u32 = 1 << 25;
pub(crate) const FCTRL_MPE: u32 = 1 << 8;
pub(crate) const FCTRL_UPE: u32 = 1 << 9;
pub(crate) const FCTRL_BAM: u32 = 1 << 10;
pub(crate) const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;

/// The EEPROM data word of an EERD value (bits 31:16; Linux
/// `ixgbe_read_eerd_buffer_generic`).
pub fn eeprom_decode(eerd: u32) -> u16 {
    (eerd >> 16) as u16
}

/// A START-bit EERD write for word `addr`.
pub fn eerd_start(addr: u16) -> u32 {
    ((addr as u32) << EERD_ADDR_SHIFT) | EERD_START
}
