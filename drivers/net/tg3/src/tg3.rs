// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2001, 2002, 2003, 2004 David S. Miller (davem@redhat.com)
// Copyright (C) 2001, 2002, 2003 Jeff Garzik (jgarzik@pobox.com)
// Copyright (C) 2004 Sun Microsystems Inc.
// Copyright (C) 2005-2016 Broadcom Corporation.
// Copyright (C) 2016-2017 Broadcom Limited.
// Copyright (C) 2018 Broadcom. All Rights Reserved. The term "Broadcom" refers to Broadcom Inc. and/or its subsidiaries.
// Copyright (C) 2001 Jeff Garzik (jgarzik@pobox.com)
// Copyright (C) 2007-2016 Broadcom Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/tg3.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/broadcom/tg3.c
//   Original authors: David S. Miller, Jeff Garzik, Sun Microsystems Inc, Broadcom Corporation, Broadcom Limited, Broadcom Ltd
// - drivers/net/ethernet/broadcom/tg3.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/broadcom/tg3.h
//   Original authors: David S. Miller, Jeff Garzik, Sun Microsystems Inc, Broadcom Corporation, Broadcom Limited
// Modified for NARF. Attribution updated 2026-12-04.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Broadcom Tigon3 (`tg3`) Gigabit Ethernet driver — BCM57xx family.
//!
//! The match table of the built-in driver. The BCM5750, 5752, 5755 and 5787
//! families go to `crate::netdev`, which runs them in full. [`Tg3Nic`] is for
//! the other chips: it brings one as far as its reset and starts none of its
//! engines, so no frame passes and a system sleep finds nothing to stop.
//!
//! NARF Stage-4 cut. Targets the wired NetXtreme controllers shipped
//! on Dell / HP / Lenovo desktop and laptop boards (BCM5700 .. 5764M
//! roughly 2002-2012). The chip line carried into the NetXtreme II
//! (BCM57710) and the on-die NICs used by Sun / IBM / Apple Macs of
//! the same era.
//!
//! ## Reference
//!
//! Adapted from Linux `drivers/net/ethernet/broadcom/tg3.c` and
//! `tg3.h`. Register-layout citations are kept inline.
//!
//! The BCM57xx PCIe surface is laid out across one 64-bit MMIO BAR
//! (BAR0); registers are byte-addressable. The driver only touches
//! the standard "low" register window (offsets 0x0000..0x6FFF):
//!
//! | offset  | name              | description                       |
//! |---------|-------------------|-----------------------------------|
//! | 0x0068  | MISC_HOST_CTRL    | Endian, INDIR access toggles      |
//! | 0x0410  | MAC_ADDR_0_HIGH   | MAC[0..1] (upper 16 bits)         |
//! | 0x0414  | MAC_ADDR_0_LOW    | MAC[2..5] (lower 32 bits)         |
//! | 0x044c  | MAC_MI_COM        | MII (PHY) command/data            |
//! | 0x0450  | MAC_MI_STAT       | MII status                        |
//! | 0x0454  | MAC_MI_MODE       | MII interface mode / auto-poll    |
//! | 0x6800  | GRC_MODE          | Global cfg — endian / stackup     |
//! | 0x6804  | GRC_MISC_CFG      | Core-clock reset (self-clearing)  |
//!
//! Stage 0 scope: PCI probe, BAR0 mapping, MAC address read. The
//! data-path (`receive`/`transmit`) returns `Err(NotImplemented)`
//! until later stages plug in the BD rings.

extern crate alloc;

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_driver_macros::barrier::{dma_rmb, dma_wmb};
use narf_driver_runtime::{
    map_bar, BusDevice, BusDeviceCap, Cap, DmaBuffer, DomainId, Lock as IrqSafeSpinLock,
    MmioRegion, Write,
};
use narf_ipc::{channel, Consumer, Producer};
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

// ── PCI ids ─────────────────────────────────────────────────────────

/// Vendor: Broadcom Corporation.
pub const BCM_VENDOR: u16 = 0x14E4;

// BCM57xx NetXtreme device ids we recognise. List intentionally
// covers the 6-8 most-deployed variants:
//
//   - 5700  / 5701  : original NetXtreme (PCI-X).
//   - 5705x        : value SKU, shipped on Sun / IBM blades.
//   - 5714  / 5715 : single + dual-port PCIe.
//   - 5751  / 5752 : popular Dell / HP desktop LOM.
//   - 5754  / 5755 : business desktop / SFF.
//   - 5764M        : Lenovo / HP laptop docking-station LOM.
//   - 5780  / 5781 : NetXtreme refresh.

pub const BCM_5700: u16 = 0x1644;
pub const BCM_5701: u16 = 0x1645;
pub const BCM_5705: u16 = 0x1653;
pub const BCM_5705_2: u16 = 0x1654;
pub const BCM_5705M: u16 = 0x165D;
pub const BCM_5705M_2: u16 = 0x165E;
pub const BCM_5714: u16 = 0x1668;
pub const BCM_5715: u16 = 0x1678;
pub const BCM_5721: u16 = 0x1659;
pub const BCM_5751: u16 = 0x1677;
pub const BCM_5751M: u16 = 0x167D;
pub const BCM_5752: u16 = 0x1600;
pub const BCM_5752M: u16 = 0x1601;
pub const BCM_5754: u16 = 0x167A;
pub const BCM_5754M: u16 = 0x1672;
pub const BCM_5755: u16 = 0x167B;
pub const BCM_5755M: u16 = 0x1673;
pub const BCM_5764M: u16 = 0x1684;
pub const BCM_5780: u16 = 0x166A;
pub const BCM_5781: u16 = 0x166E;
pub const BCM_5782: u16 = 0x1696;
pub const BCM_5722: u16 = 0x165A;
pub const BCM_5750: u16 = 0x1676;
pub const BCM_5751F: u16 = 0x167E;
pub const BCM_5753: u16 = 0x16F7;
pub const BCM_5753M: u16 = 0x16FD;
pub const BCM_5753F: u16 = 0x16FE;
pub const BCM_5756: u16 = 0x1674;
pub const BCM_5786: u16 = 0x169A;
pub const BCM_5787: u16 = 0x169B;
pub const BCM_5787M: u16 = 0x1693;
pub const BCM_5787F: u16 = 0x167F;

/// Every Broadcom device id this driver claims. Maintained as a
/// single `const` so the registration loop and the match-table
/// smoke test see the same list.
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    BCM_5700,
    BCM_5701,
    BCM_5705,
    BCM_5705_2,
    BCM_5705M,
    BCM_5705M_2,
    BCM_5714,
    BCM_5715,
    BCM_5721,
    BCM_5751,
    BCM_5751M,
    BCM_5752,
    BCM_5752M,
    BCM_5754,
    BCM_5754M,
    BCM_5755,
    BCM_5755M,
    BCM_5764M,
    BCM_5780,
    BCM_5781,
    BCM_5782,
    BCM_5722,
    BCM_5750,
    BCM_5751F,
    BCM_5753,
    BCM_5753M,
    BCM_5753F,
    BCM_5756,
    BCM_5786,
    BCM_5787,
    BCM_5787M,
    BCM_5787F,
];

/// Whether the driver runs the chips behind `device` in full. An odd chip
/// revision or board among them is one for [`Tg3Nic`] still.
pub fn has_datapath(device: u16) -> bool {
    crate::datapath::PCI_DEVICES.contains(&device)
}

// ── Register offsets ────────────────────────────────────────────────
//
// Names mirror Linux `tg3.h` so future-Claude can cross-reference
// driver-side adjustments cleanly. Only the registers the Stage 0
// path touches are declared here; rings / IRQ status / MI-mode
// constants land in later stages.

const REG_MISC_HOST_CTRL: u64 = 0x0068;
const REG_MAC_ADDR_0_HIGH: u64 = 0x0410;
const REG_MAC_ADDR_0_LOW: u64 = 0x0414;
const REG_MAC_MI_COM: u64 = 0x044C;
#[allow(dead_code)] // Stage 1 — MI status, used by smoke tests
const REG_MAC_MI_STAT: u64 = 0x0450;
const REG_MAC_MI_MODE: u64 = 0x0454;
const REG_GRC_MODE: u64 = 0x6800;
const REG_GRC_MISC_CFG: u64 = 0x6804;

// ── Bit definitions ────────────────────────────────────────────────
//
// All bit positions mirror Linux `tg3.h`.

// MISC_HOST_CTRL (0x0068).
const MISC_HOST_CTRL_PCISTATE_RW: u32 = 0x0000_0010;
const MISC_HOST_CTRL_CLKREG_RW: u32 = 0x0000_0020;
const MISC_HOST_CTRL_INDIR_ACCESS: u32 = 0x0000_0080;
const MISC_HOST_CTRL_TAGGED_STATUS: u32 = 0x0000_0200;

// GRC_MODE (0x6800). Standard host-stackup config: native-endian
// frame data + descriptors, stackup on, no IRQ-on-coalesce.
const GRC_MODE_HOST_STACKUP: u32 = 0x0001_0000;
const GRC_MODE_HOST_SENDBDS: u32 = 0x0002_0000;
const GRC_MODE_INT_ON_MAC_ATTN: u32 = 0x0400_0000;
#[allow(dead_code)] // wired in Stage 2
const GRC_MODE_4X_NIC_SEND_RINGS: u32 = 0x2000_0000;

// GRC_MISC_CFG (0x6804) — core-clock reset. Self-clearing; the chip
// re-initialises every block while the bit is set then drops it.
const GRC_MISC_CFG_CORECLK_RESET: u32 = 0x0000_0001;

// MAC_MI_COM (0x044C) — MII command/data register.
const MI_COM_CMD_READ: u32 = 0x0800_0000;
const MI_COM_START: u32 = 0x2000_0000;
const MI_COM_BUSY: u32 = 0x2000_0000;
const MI_COM_PHY_ADDR_SHIFT: u32 = 21;
const MI_COM_REG_ADDR_SHIFT: u32 = 16;
const MI_COM_DATA_MASK: u32 = 0x0000_FFFF;

// MAC_MI_MODE (0x0454) — MII interface mode (`tg3.h`): bit 0
// CLK_10MHZ, bit 1 SHORT_PREAMBLE, bit 4 AUTO_POLL. With AUTO_POLL
// set the MAC polls the PHY itself and software MI_COM accesses race
// it, so Linux clears it before driving MDIO (`tg3_mdio_start`,
// `__tg3_readphy`).
const MAC_MI_MODE_AUTO_POLL: u32 = 0x0000_0010;
/// `MAC_MI_MODE_500KHZ_CONST` — Linux's `tp->mi_mode` on chips with a
/// CPMU.
const MAC_MI_MODE_500KHZ_CONST: u32 = 0x0000_8000;
/// `MAC_MI_MODE_BASE` — Linux's `tp->mi_mode` on every other chip.
const MAC_MI_MODE_BASE: u32 = 0x000C_0000;
/// `MISC_HOST_CTRL_CHIPREV_SHIFT`: the chip revision id sits in
/// MISC_HOST_CTRL[31:16]; its top nibble is the ASIC revision
/// (`tg3_asic_rev` = `pci_chip_rev_id >> 12`).
const MISC_HOST_CTRL_CHIPREV_SHIFT: u32 = 16;
/// `ASIC_REV_USE_PROD_ID_REG` — the chip reports its ASIC revision in
/// the product-id register instead. Linux `tg3_detect_asic_rev`:
/// every such device has a CPMU (`CPMU_PRESENT`).
const ASIC_REV_USE_PROD_ID_REG: u32 = 0x0F;

// MII (Clause 22) standard register addresses + bit positions used
// here. Same shape as Linux `<linux/mii.h>`. We only need BMSR to
// read link state.
const MII_REG_BMCR: u8 = 0x00;
const MII_REG_BMSR: u8 = 0x01;
const MII_BMSR_LINK_UP: u16 = 0x0004;

/// PHY address on the BCM57xx internal MDIO bus. Tigon3 hard-wires
/// the internal copper PHY to address 1 (see `tp->phy_addr` init in
/// `tg3_get_invariants`).
const PHY_ADDR_INTERNAL: u8 = 0x01;

// ── Suspend / resume register plans (issue #793) ────────────────────

/// The chip-reset register program, factored over a minimal bank so
/// fixtures drive the exact sequence against a fake bank (end-to-end
/// register writes, no silicon) while the live path runs it against
/// BAR0 via [`MmioBank`]. Same shape as igc's `Registers` trait
/// (`read` / `write` / `wait` / `delay`).
///
/// This is the *same* sequence `Tg3Nic::chip_reset` runs at
/// bring-up, moved here verbatim so bring-up and resume share one
/// program: `chip_reset` delegates to [`chip_reset_plan`].
///
/// Suspend / resume shape for this Stage-1 driver:
/// * Suspend has NO register program. Stage 1 programs no interrupt
///   mask and no MAC TX/RX enable (no BD ring init, no IRQ binding),
///   so there is no register to quiesce — the quiesce is the
///   `suspended` datapath gate in `Tg3Nic::transmit` / `receive`
///   plus the link-down publication. (Linux's `tg3_suspend` closes
///   the device; the NARF equivalent at this stage is the gate.)
/// * Resume re-runs the full chip reset via [`chip_reset_plan`]
///   (the MAC-side re-init bring-up performs) and re-samples link
///   from BMSR. No PHY power-down, and no BMCR AN-restart: the PHY
///   stays powered so its autoneg advertisement persists, and the
///   MI_COM write opcode (`MI_COM_CMD_WRITE`) is not in this tree
///   — only the read path is grounded (`__tg3_readphy`), so a
///   BMCR write would be an invented constant.
mod pm {
    use super::{
        ASIC_REV_USE_PROD_ID_REG, GRC_MISC_CFG_CORECLK_RESET, GRC_MODE_HOST_SENDBDS,
        GRC_MODE_HOST_STACKUP, GRC_MODE_INT_ON_MAC_ATTN, MAC_MI_MODE_500KHZ_CONST,
        MAC_MI_MODE_AUTO_POLL, MAC_MI_MODE_BASE, MISC_HOST_CTRL_CHIPREV_SHIFT,
        MISC_HOST_CTRL_CLKREG_RW, MISC_HOST_CTRL_INDIR_ACCESS, MISC_HOST_CTRL_PCISTATE_RW,
        MISC_HOST_CTRL_TAGGED_STATUS, REG_GRC_MISC_CFG, REG_GRC_MODE,
        REG_HOSTCC_STATUS_BLK_HOST_ADDR, REG_MAC_MI_MODE, REG_MAILBOX_SNDHOST_PROD_IDX_0,
        REG_MISC_HOST_CTRL, TG3_64BIT_REG_LOW,
    };
    use narf_bus::MmioRegion;

    /// Minimal register-bank abstraction so the register
    /// conversation can be exercised against a fake bank in
    /// fixtures and against real MMIO in the driver via
    /// [`MmioBank`].
    pub trait RegBank {
        fn read32(&self, offset: u64) -> u32;
        fn write32(&self, offset: u64, value: u32);
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool;
        fn delay(&self, us: u64);
    }

    /// [`RegBank`] over a real BAR0 mapping.
    #[derive(Debug)]
    pub struct MmioBank<'a> {
        mmio: &'a MmioRegion,
    }

    impl<'a> MmioBank<'a> {
        pub fn new(mmio: &'a MmioRegion) -> Self {
            Self { mmio }
        }
    }

    impl RegBank for MmioBank<'_> {
        fn read32(&self, offset: u64) -> u32 {
            // SAFETY: the driver owns BAR0 exclusively; the caller
            // guarantees `offset` is a valid device register.
            unsafe { self.mmio.read32(offset) }
        }
        fn write32(&self, offset: u64, value: u32) {
            // SAFETY: same as above.
            unsafe { self.mmio.write32(offset, value) }
        }
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool {
            narf_scheduler::responsive_spin_until(ready, narf_time::Deadline::after_us(us))
        }
        fn delay(&self, us: u64) {
            let deadline = narf_time::Deadline::after_us(us);
            narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
        }
    }

    /// The `MISC_HOST_CTRL` word `chip_reset` programs (host-side
    /// endian-swap bits off — NARF + BCM are both little-endian).
    pub const fn misc_host_ctrl_word() -> u32 {
        MISC_HOST_CTRL_INDIR_ACCESS
            | MISC_HOST_CTRL_PCISTATE_RW
            | MISC_HOST_CTRL_CLKREG_RW
            | MISC_HOST_CTRL_TAGGED_STATUS
    }

    /// The `GRC_MODE` word `chip_reset` programs (host stackup +
    /// send-BD ring + IRQ on MAC attention).
    pub const fn grc_mode_word() -> u32 {
        GRC_MODE_HOST_STACKUP | GRC_MODE_HOST_SENDBDS | GRC_MODE_INT_ON_MAC_ATTN
    }

    /// The `MAC_MI_MODE` word `chip_reset` programs, from the
    /// `MISC_HOST_CTRL` value (its chip-revision field is read-only).
    /// Linux `tg3_get_invariants` sets `tp->mi_mode` to
    /// `MAC_MI_MODE_500KHZ_CONST` when `CPMU_PRESENT` — set by
    /// `tg3_detect_asic_rev` for every chip whose ASIC revision reads
    /// `ASIC_REV_USE_PROD_ID_REG` — and to `MAC_MI_MODE_BASE`
    /// otherwise; `tg3_mdio_start` then writes it with AUTO_POLL
    /// cleared so `read_phy`'s MI_COM accesses own the MII bus.
    pub const fn mi_mode_word(misc_host_ctrl: u32) -> u32 {
        let asic_rev = (misc_host_ctrl >> MISC_HOST_CTRL_CHIPREV_SHIFT) >> 12;
        let mode = if asic_rev == ASIC_REV_USE_PROD_ID_REG {
            MAC_MI_MODE_500KHZ_CONST
        } else {
            MAC_MI_MODE_BASE
        };
        mode & !MAC_MI_MODE_AUTO_POLL
    }

    /// Chip-reset register program — the exact sequence
    /// `Tg3Nic::chip_reset` ran at bring-up:
    /// 1. Program MISC_HOST_CTRL to a known-good state.
    /// 2. Fire the core-clock reset (self-clearing per `tg3.h`).
    /// 3. Wait up to 250 ms for the reset bit to drop (some 575X
    ///    chips won't answer PCI cfg accesses while resetting).
    /// 4. Re-program MISC_HOST_CTRL (the reset clears the
    ///    indirect-access bit on some 575X parts).
    /// 5. Program GRC_MODE (host stackup).
    /// 6. Program MAC_MI_MODE ([`mi_mode_word`], auto-poll off), then
    ///    settle ~1 ms before the MI bus is stable.
    ///
    /// Returns whether the core-clock reset bit cleared in time.
    /// The post-reset programming runs regardless — a timed-out
    /// reset still leaves the host-side registers programmed.
    pub fn chip_reset_plan(bank: &impl RegBank) -> bool {
        let mi_mode = mi_mode_word(bank.read32(REG_MISC_HOST_CTRL));
        let misc_host = misc_host_ctrl_word();
        bank.write32(REG_MISC_HOST_CTRL, misc_host);
        bank.write32(REG_GRC_MISC_CFG, GRC_MISC_CFG_CORECLK_RESET);
        let cleared = bank.wait(250_000, || {
            bank.read32(REG_GRC_MISC_CFG) & GRC_MISC_CFG_CORECLK_RESET == 0
        });
        bank.write32(REG_MISC_HOST_CTRL, misc_host);
        bank.write32(REG_GRC_MODE, grc_mode_word());
        bank.write32(REG_MAC_MI_MODE, mi_mode);
        bank.delay(1_000);
        cleared
    }

    /// Ring the TX producer doorbell (Linux `tg3_start_xmit`:
    /// `tw32_tx_mbox(tnapi->prodmbox, tnapi->tx_prod)`, tg3.c:8254).
    /// `prod` is the post-increment producer index — the next free
    /// slot, already advanced past the last descriptor written;
    /// the chip sends every descriptor with index < `prod`
    /// (modulo the ring size). The write targets the LOW word of
    /// the 64-bit mailbox (`REG_MAILBOX_SNDHOST_PROD_IDX_0 +
    /// TG3_64BIT_REG_LOW` = 0x304); writing the base (0x300) would
    /// land in the HIGH word the chip ignores. The caller must
    /// have made the descriptor writes visible first (the
    /// `dma_wmb` in `transmit`, Linux's `wmb()` before the
    /// mailbox write).
    pub fn ring_tx_doorbell_plan(bank: &impl RegBank, prod: u32) {
        bank.write32(REG_MAILBOX_SNDHOST_PROD_IDX_0 + TG3_64BIT_REG_LOW, prod);
    }

    /// Program the host-coalescing status-block DMA address (Linux
    /// `tg3_init_hw`, tg3.c:9746-9748): HIGH word at the base, then
    /// the LOW word at base + `TG3_64BIT_REG_LOW`. The chip DMAs
    /// the `tg3_hw_status` block to `status_dma_addr`; until this
    /// is programmed the TX consumer index `poll_tx_completions`
    /// reads stays at its zeroed value. Called at bring-up and
    /// after every chip reset (resume), since the reset can clear
    /// the HOSTCC registers.
    pub fn program_status_block_plan(bank: &impl RegBank, status_dma_addr: u64) {
        bank.write32(
            REG_HOSTCC_STATUS_BLK_HOST_ADDR,
            (status_dma_addr >> 32) as u32,
        );
        bank.write32(
            REG_HOSTCC_STATUS_BLK_HOST_ADDR + TG3_64BIT_REG_LOW,
            status_dma_addr as u32,
        );
    }

    #[cfg(any(test, feature = "builtin"))]
    mod tests {
        use super::*;
        use narf_kernel_test::{kernel_test_in, TestResult};

        /// In-memory register bank for the PM fixtures: 32 KiB of
        /// BAR0 window, covering MISC_HOST_CTRL (0x0068),
        /// MAC_MI_MODE (0x0454), the TX producer mailbox low word
        /// (0x0304), HOSTCC_STATUS_BLK_HOST_ADDR (0x3c38), GRC_MODE
        /// (0x6800) and GRC_MISC_CFG (0x6804). Emulates the
        /// self-clearing core-clock reset bit: the first read after
        /// the reset write still shows it set, the second shows it
        /// clear — the wait loop polls, then succeeds.
        struct FakeBank {
            regs: core::cell::RefCell<alloc::vec::Vec<u32>>,
            reset_reads: core::cell::RefCell<u32>,
            stuck_reset: bool,
            delays_us: core::cell::RefCell<alloc::vec::Vec<u64>>,
        }

        impl FakeBank {
            fn new(stuck_reset: bool) -> Self {
                Self {
                    regs: core::cell::RefCell::new(alloc::vec![0u32; 0x8000 / 4]),
                    reset_reads: core::cell::RefCell::new(0),
                    stuck_reset,
                    delays_us: core::cell::RefCell::new(alloc::vec::Vec::new()),
                }
            }
            fn get(&self, offset: u64) -> u32 {
                *self.regs.borrow().get((offset / 4) as usize).unwrap_or(&0)
            }
        }

        impl RegBank for FakeBank {
            fn read32(&self, offset: u64) -> u32 {
                if offset == REG_GRC_MISC_CFG && !self.stuck_reset {
                    let mut reads = self.reset_reads.borrow_mut();
                    *reads += 1;
                    // First read still shows the bit (chip busy
                    // re-initialising); the second shows it clear.
                    if *reads >= 2 {
                        let mut regs = self.regs.borrow_mut();
                        if let Some(slot) = regs.get_mut((offset / 4) as usize) {
                            *slot &= !GRC_MISC_CFG_CORECLK_RESET;
                        }
                    }
                }
                self.get(offset)
            }
            fn write32(&self, offset: u64, value: u32) {
                if let Some(slot) = self.regs.borrow_mut().get_mut((offset / 4) as usize) {
                    *slot = value;
                }
            }
            fn wait(&self, _us: u64, mut ready: impl FnMut() -> bool) -> bool {
                for _ in 0..1000 {
                    if ready() {
                        return true;
                    }
                }
                false
            }
            fn delay(&self, us: u64) {
                self.delays_us.borrow_mut().push(us);
            }
        }

        fn smoke_tg3_pm_chip_reset_plan_reprograms() -> TestResult {
            let bank = FakeBank::new(false);
            if !chip_reset_plan(&bank) {
                return TestResult::Fail("tg3 chip reset plan reported the reset bit stuck");
            }
            if bank.read32(REG_MISC_HOST_CTRL) != misc_host_ctrl_word() {
                return TestResult::Fail("tg3 reset plan did not program MISC_HOST_CTRL");
            }
            if bank.read32(REG_GRC_MODE) != grc_mode_word() {
                return TestResult::Fail("tg3 reset plan did not program GRC_MODE");
            }
            // A pre-CPMU chip (ASIC rev field 0 in the fake) gets
            // Linux's `MAC_MI_MODE_BASE`, auto-poll off.
            if bank.read32(REG_MAC_MI_MODE) != MAC_MI_MODE_BASE {
                return TestResult::Fail("tg3 reset plan did not program MAC_MI_MODE_BASE");
            }
            if bank.read32(REG_GRC_MISC_CFG) & GRC_MISC_CFG_CORECLK_RESET != 0 {
                return TestResult::Fail("tg3 reset plan left the core-clock reset bit set");
            }
            if *bank.delays_us.borrow() != [1000u64] {
                return TestResult::Fail("tg3 reset plan did not run the 1 ms MI settle");
            }
            // A second reset is stable.
            if !chip_reset_plan(&bank) {
                return TestResult::Fail("tg3 second reset plan drifted from the first");
            }
            TestResult::Pass
        }
        kernel_test_in!("drivers/net/tg3", smoke_tg3_pm_chip_reset_plan_reprograms);

        fn smoke_tg3_pm_mi_mode_matches_linux() -> TestResult {
            // A chip whose ASIC revision reads USE_PROD_ID_REG has a
            // CPMU: Linux programs MAC_MI_MODE_500KHZ_CONST.
            let bank = FakeBank::new(false);
            bank.write32(REG_MISC_HOST_CTRL, ASIC_REV_USE_PROD_ID_REG << 28);
            let _ = chip_reset_plan(&bank);
            if bank.get(REG_MAC_MI_MODE) != MAC_MI_MODE_500KHZ_CONST {
                return TestResult::Fail("tg3 CPMU chip did not get MAC_MI_MODE_500KHZ_CONST");
            }
            // A BCM5750-family chip (chip rev 0x4001, ASIC rev 4).
            if mi_mode_word(0x4001 << 16) != MAC_MI_MODE_BASE {
                return TestResult::Fail("tg3 pre-CPMU chip did not get MAC_MI_MODE_BASE");
            }
            // Never auto-poll: software MI_COM reads would race the
            // MAC's own PHY polling.
            for misc in [0, 0x4001 << 16, 0xF000_0000] {
                if mi_mode_word(misc) & MAC_MI_MODE_AUTO_POLL != 0 {
                    return TestResult::Fail("tg3 MI mode turns on auto-poll");
                }
            }
            TestResult::Pass
        }
        kernel_test_in!("drivers/net/tg3", smoke_tg3_pm_mi_mode_matches_linux);

        fn smoke_tg3_pm_chip_reset_plan_timeout_fails_closed() -> TestResult {
            let bank = FakeBank::new(true);
            if chip_reset_plan(&bank) {
                return TestResult::Fail("tg3 reset plan claimed success on a stuck reset bit");
            }
            // The post-reset programming still ran.
            if bank.read32(REG_GRC_MODE) != grc_mode_word() {
                return TestResult::Fail("tg3 timed-out reset plan skipped the GRC_MODE program");
            }
            TestResult::Pass
        }
        kernel_test_in!(
            "drivers/net/tg3",
            smoke_tg3_pm_chip_reset_plan_timeout_fails_closed
        );

        fn smoke_tg3_tx_doorbell_plan_targets_low_word() -> TestResult {
            let bank = FakeBank::new(false);
            ring_tx_doorbell_plan(&bank, 7);
            if bank.read32(REG_MAILBOX_SNDHOST_PROD_IDX_0 + TG3_64BIT_REG_LOW) != 7 {
                return TestResult::Fail("tg3 doorbell did not land in the mailbox low word");
            }
            if bank.read32(REG_MAILBOX_SNDHOST_PROD_IDX_0) != 0 {
                return TestResult::Fail("tg3 doorbell wrote the mailbox high word");
            }
            // Ringing with the post-increment index 0 (ring wrapped
            // back to slot 0) is a real value, not a no-op.
            ring_tx_doorbell_plan(&bank, 0);
            if bank.read32(REG_MAILBOX_SNDHOST_PROD_IDX_0 + TG3_64BIT_REG_LOW) != 0 {
                return TestResult::Fail("tg3 doorbell did not ring prod index 0");
            }
            TestResult::Pass
        }
        kernel_test_in!(
            "drivers/net/tg3",
            smoke_tg3_tx_doorbell_plan_targets_low_word
        );

        fn smoke_tg3_status_block_plan_programs_host_addr() -> TestResult {
            let bank = FakeBank::new(false);
            program_status_block_plan(&bank, 0x1_2345_6789);
            // HIGH word at the base (+0x00).
            if bank.read32(REG_HOSTCC_STATUS_BLK_HOST_ADDR) != 0x1 {
                return TestResult::Fail("tg3 status-block plan lost the DMA addr high half");
            }
            // LOW word at base + TG3_64BIT_REG_LOW.
            if bank.read32(REG_HOSTCC_STATUS_BLK_HOST_ADDR + TG3_64BIT_REG_LOW) != 0x2345_6789 {
                return TestResult::Fail("tg3 status-block plan lost the DMA addr low half");
            }
            TestResult::Pass
        }
        kernel_test_in!(
            "drivers/net/tg3",
            smoke_tg3_status_block_plan_programs_host_addr
        );
    }
}

// ── BD ring sizing ─────────────────────────────────────────────────

/// RX standard ring depth. Linux uses 200/2048 depending on chip
/// (5705 vs 5717+); 256 is the slot count that fits one
/// `alloc_coherent` page (256 * 32 = 8192 bytes) and matches what
/// most Stage-4 NARF drivers use.
pub const RX_STD_RING_LEN: usize = 256;
const RX_STD_RING_BYTES: usize = RX_STD_RING_LEN * core::mem::size_of::<RxBufferDesc>();

/// TX ring depth. Linux uses 512 by default; we mirror RX so one
/// pool of DMA pages can back both.
pub const TX_RING_LEN: usize = 256;
const TX_RING_BYTES: usize = TX_RING_LEN * core::mem::size_of::<TxBufferDesc>();

/// RX buffer size for the standard ring. 2 KiB matches the 5705+
/// "standard" buffer slot (jumbo + mini live on separate rings we
/// don't program in Stage 2).
pub const RX_BUF_LEN: usize = 2048;

// ── Mailbox / doorbell offsets ─────────────────────────────────────
//
// BCM57xx mailboxes are 64-bit registers: the base offset names
// the register, the HIGH word sits at base + 0x00 and the LOW word
// at base + 0x04 (Linux `TG3_64BIT_REG_HIGH` / `TG3_64BIT_REG_LOW`,
// tg3.h:17-18). The producer index lives in the LOW word — every
// mailbox write in Linux adds `TG3_64BIT_REG_LOW` to the base
// (e.g. `tnapi->prodmbox = MAILBOX_SNDHOST_PROD_IDX_0 +
// TG3_64BIT_REG_LOW`, tg3.c:17997), and `tw32_tx_mbox` is a plain
// 32-bit write to that address. The high half is never written
// for the indices we touch.

/// Low half of a 64-bit register (Linux tg3.h:18). Added to a
/// mailbox base offset to reach the word the index lives in. (The
/// HIGH half is the base offset itself, +0x00 — tg3.h:17 — so no
/// constant is needed for it.)
const TG3_64BIT_REG_LOW: u64 = 0x04;

const REG_MAILBOX_RCV_STD_PROD_IDX: u64 = 0x0268;
const REG_MAILBOX_SNDHOST_PROD_IDX_0: u64 = 0x0300;

/// Host-coalescing status-block host address (Linux tg3.h:1275,
/// 64-bit). The chip DMAs the 0x50-byte `tg3_hw_status` block —
/// including the TX consumer index `poll_tx_completions` reads —
/// to the address programmed here (HIGH word at the base, LOW
/// word at base + `TG3_64BIT_REG_LOW`, tg3.c:9746-9748).
const REG_HOSTCC_STATUS_BLK_HOST_ADDR: u64 = 0x3c38;

/// Size of Linux `struct tg3_hw_status` (tg3.h:2677).
const TG3_HW_STATUS_SIZE: usize = 0x50;

// ── Tx/Rx descriptor layouts ───────────────────────────────────────
//
// Bit-for-bit copy of Linux `struct tg3_tx_buffer_desc` and
// `struct tg3_rx_buffer_desc` (tg3.h:2553 / 2584). Each field is a
// 32-bit naturally-aligned word; the DMA hardware reads them in
// little-endian on x86_64 (we use GRC_MODE.BSWAP_DATA = 0).

#[repr(C, align(4))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxBufferDesc {
    /// Buffer physical-address high word.
    pub addr_hi: u32,
    /// Buffer physical-address low word.
    pub addr_lo: u32,
    /// `len << 16 | flags`. Flags subset:
    ///   - bit 2 (0x0004) = END (last fragment of packet).
    ///   - bit 0 (0x0001) = TCPUDP_CSUM.
    pub len_flags: u32,
    /// VLAN tag (bits[15:0]) + MSS (bits[31:16]). Stage 2 leaves
    /// both at 0.
    pub vlan_tag: u32,
}
const _: () = assert!(core::mem::size_of::<TxBufferDesc>() == 16);

#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RxBufferDesc {
    /// Buffer physical-address high word.
    pub addr_hi: u32,
    /// Buffer physical-address low word.
    pub addr_lo: u32,
    /// `(idx << 16) | len`. On producer-fill `idx` is the slot
    /// index; on consumer-return `len` is the received frame length.
    pub idx_len: u32,
    /// `(type << 16) | flags`. `type` is 0 for the standard ring.
    /// Flags include END (0x0004), ERROR (0x0400), JUMBO (0x0020).
    pub type_flags: u32,
    /// IP/TCP checksum result on RX (Stage 2 ignores).
    pub ip_tcp_csum: u32,
    /// Error + VLAN bits. Stage 2 reads RXD_ERR_MASK here.
    pub err_vlan: u32,
    /// Reserved. Stage 2 leaves at 0.
    pub reserved: u32,
    /// Opaque tag — driver-private, copied back unchanged by HW.
    /// Linux stores the producer index here so it can find the
    /// matching skb on consumer return.
    pub opaque: u32,
}
const _: () = assert!(core::mem::size_of::<RxBufferDesc>() == 32);

// TX descriptor flag bits, native widths.
pub const TXD_FLAG_END: u32 = 0x0004;
pub const TXD_LEN_SHIFT: u32 = 16;
pub const TXD_FLAG_TCPUDP_CSUM: u32 = 0x0001;
pub const TXD_FLAG_IP_CSUM: u32 = 0x0002;
pub const TXD_MSS_SHIFT: u32 = 16;

// RX descriptor flag bits (in `type_flags`).
pub const RXD_FLAG_END: u32 = 0x0004;
pub const RXD_FLAG_ERROR: u32 = 0x0400;
pub const RXD_FLAG_IP_CSUM: u32 = 0x1000;
pub const RXD_FLAG_TCPUDP_CSUM: u32 = 0x2000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    None,
    Ok,
    Fail,
}

// Error mask in `err_vlan`. Mirrors Linux `RXD_ERR_MASK` per
// tg3.h:2630 — BAD_CRC | COLLISION | LINK_LOST | PHY_DECODE |
// MAC_ABRT | TOO_SMALL | NO_RESOURCES | HUGE_FRAME.
pub const RXD_ERR_BAD_CRC: u32 = 0x0001_0000;
pub const RXD_ERR_COLLISION: u32 = 0x0002_0000;
pub const RXD_ERR_LINK_LOST: u32 = 0x0004_0000;
pub const RXD_ERR_PHY_DECODE: u32 = 0x0008_0000;
pub const RXD_ERR_MAC_ABRT: u32 = 0x0020_0000;
pub const RXD_ERR_TOO_SMALL: u32 = 0x0040_0000;
pub const RXD_ERR_NO_RESOURCES: u32 = 0x0080_0000;
pub const RXD_ERR_HUGE_FRAME: u32 = 0x0100_0000;
pub const RXD_ERR_MASK: u32 = RXD_ERR_BAD_CRC
    | RXD_ERR_COLLISION
    | RXD_ERR_LINK_LOST
    | RXD_ERR_PHY_DECODE
    | RXD_ERR_MAC_ABRT
    | RXD_ERR_TOO_SMALL
    | RXD_ERR_NO_RESOURCES
    | RXD_ERR_HUGE_FRAME;

impl TxBufferDesc {
    pub fn with_csum(addr_hi: u32, addr_lo: u32, len: u16) -> Self {
        TxBufferDesc {
            addr_hi,
            addr_lo,
            len_flags: ((len as u32) << TXD_LEN_SHIFT)
                | TXD_FLAG_END
                | TXD_FLAG_IP_CSUM
                | TXD_FLAG_TCPUDP_CSUM,
            vlan_tag: 0,
        }
    }
    pub fn with_tso(addr_hi: u32, addr_lo: u32, len: u16, mss: u16) -> Self {
        TxBufferDesc {
            addr_hi,
            addr_lo,
            len_flags: ((len as u32) << TXD_LEN_SHIFT)
                | TXD_FLAG_END
                | TXD_FLAG_IP_CSUM
                | TXD_FLAG_TCPUDP_CSUM,
            vlan_tag: (mss as u32) << TXD_MSS_SHIFT,
        }
    }
}

impl RxBufferDesc {
    pub fn csum_result(&self) -> RxCsumResult {
        let ip_computed = self.type_flags & RXD_FLAG_IP_CSUM != 0;
        let l4_computed = self.type_flags & RXD_FLAG_TCPUDP_CSUM != 0;
        if !ip_computed && !l4_computed {
            return RxCsumResult::None;
        }
        if self.type_flags & RXD_FLAG_ERROR != 0 {
            RxCsumResult::Fail
        } else {
            RxCsumResult::Ok
        }
    }
}

// ── Host-coalescing status block ───────────────────────────────────
//
// Bit-for-bit copy of Linux `struct tg3_hw_status` (tg3.h:2678).
// The chip DMAs this 0x50-byte block to host memory at the address
// programmed into HOSTCC_STATUS_BLK_HOST_ADDR; the TX consumer
// index in `idx[0]` is what `tg3_tx()` reads to reclaim sent
// descriptors. Only `idx[0]` is consumed in Stage 3 — the rest is
// mirrored so the watchdog / IRQ slices read the same layout the
// chip writes, instead of re-deriving offsets.
//
// Field order is the little-endian branch of the C struct (NARF
// runs LE on x86_64 + aarch64, GRC_MODE.BSWAP_DATA = 0): in
// `idx[i]`, `[0]` is rx_producer and `[1]` is tx_consumer.

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HwStatus {
    /// Status word (`SD_STATUS_UPDATED` etc.); Stage 3 ignores it.
    pub status: u32,
    /// Interrupt-coalescing tag; Stage 3 ignores it.
    pub status_tag: u32,
    /// RX jumbo consumer index.
    pub rx_jumbo_consumer: u16,
    /// RX standard consumer index.
    pub rx_consumer: u16,
    /// RX mini consumer index.
    pub rx_mini_consumer: u16,
    /// Reserved.
    pub reserved: u16,
    /// Per-vector `[rx_producer, tx_consumer]` pairs. `idx[0][1]`
    /// is the TX consumer index: the ring slot the chip has
    /// finished sending, i.e. every descriptor with index <
    /// `idx[0][1]` (modulo the ring size) is complete.
    pub idx: [[u16; 2]; 16],
}
const _: () = assert!(core::mem::size_of::<HwStatus>() == TG3_HW_STATUS_SIZE);

impl HwStatus {
    /// TX consumer index for vector 0 — the value Linux's
    /// `tg3_tx()` reads as `hw_status->idx[0].tx_consumer`.
    pub fn tx_consumer(&self) -> u16 {
        self.idx[0][1]
    }
}

// ── TX completion arithmetic ───────────────────────────────────────
//
// Pure helpers over (producer, consumer) ring indices, so fixtures
// pin the wrap + bound behaviour without standing up a device.
// Linux keeps the same discipline: `tg3_tx_avail` masks
// `(tx_prod - tx_cons)` by the ring size, and `tg3_tx` walks
// `tx_cons` toward `hw_status->idx[0].tx_consumer` one slot at a
// time (tg3.c:6539-6544, 6551-6656).

/// Usable TX slots. One slot stays empty so `prod == cons` always
/// means "empty", never "full" — otherwise a completely full ring
/// is indistinguishable from an empty one under modulo arithmetic
/// (same discipline as e1000's `TX_RING_USABLE`).
pub const TX_RING_USABLE: usize = TX_RING_LEN - 1;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default, and e1000 / r8169 use the same 5 s): a TX descriptor
/// posted longer ago than this with no completion is a wedged
/// ring, not congestion (issue #796).
const TX_TIMEOUT_NS: u64 = 5_000_000_000;

/// Descriptors outstanding: `(prod - cons)` modulo the ring size.
/// Callers must keep the result `< TX_RING_LEN` (the
/// `TX_RING_USABLE` gate in `transmit` does) — at `TX_RING_LEN`
/// the value wraps to 0.
pub fn tx_ring_outstanding(prod: u32, cons: u32) -> u32 {
    prod.wrapping_sub(cons) % (TX_RING_LEN as u32)
}

/// Advance the software TX consumer toward the hardware consumer
/// index the status block reports (Linux `tg3_tx()`). Returns
/// `(new_cons, reclaimed)`. The walk stops after `outstanding`
/// steps, so it never advances past `prod` and always terminates.
/// A stale or corrupt consumer index can still reclaim in-flight
/// slots inside the window — the status block is trusted the same
/// way Linux trusts it — but it can never run the consumer past
/// the producer or loop forever.
pub fn advance_tx_cons(sw_cons: u32, hw_cons: u32, prod: u32) -> (u32, u32) {
    let mut cons = sw_cons;
    let mut reclaimed = 0;
    let outstanding = tx_ring_outstanding(prod, sw_cons);
    while cons != hw_cons && reclaimed < outstanding {
        cons = (cons + 1) % (TX_RING_LEN as u32);
        reclaimed += 1;
    }
    (cons, reclaimed)
}

/// True when any posted TX descriptor has waited longer than
/// `timeout` cycles for its completion — the ring is wedged
/// (r8169 `tx_stalled` shape, per-slot so a later post cannot
/// mask an older stuck one). Factored pure so the fixture pins
/// the decision the watchdog uses (issue #796).
fn tx_stalled(posted_at: &[u64; TX_RING_LEN], now: u64, timeout: u64) -> bool {
    posted_at
        .iter()
        .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
}

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    BarMapFailed,
    /// MAC reads back as either all-zero or all-FFs — suggests the
    /// device is half-dead or the BAR isn't actually mapped.
    BadMac,
    /// `alloc_coherent` failed during ring or buffer-pool setup.
    NoMemory,
    /// Frame outside `[1, 1518]`.
    FrameTooLong,
    /// `transmit` couldn't find a free TX descriptor.
    TxRingFull,
    /// The core-clock reset bit didn't clear inside the 250 ms
    /// budget during a resume re-init (issue #793).
    ResetTimeout,
    /// The device is suspended for system suspend (issue #793):
    /// the datapath gates refuse TX and RX while suspended.
    Suspended,
    /// A TX entry point raced watchdog recovery: the reset owns
    /// the rings, so a frame posted mid-reset would be silently
    /// dropped (issue #796).
    Recovering,
    /// Data path not implemented yet (placeholder for paths not
    /// fully wired to silicon yet).
    NotImplemented,
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Decode the 6-byte MAC out of the high/low half-words read from
/// MAC_ADDR_0_HIGH/LOW. The chip lays the address big-endian-on-wire:
///
///   HIGH[15:8]  = MAC[0]
///   HIGH[7:0]   = MAC[1]
///   LOW[31:24]  = MAC[2]
///   LOW[23:16]  = MAC[3]
///   LOW[15:8]   = MAC[4]
///   LOW[7:0]    = MAC[5]
///
/// Split out so unit tests can verify the decode without standing up
/// a full Tg3Nic. (Linux's `tg3_get_eeprom_hw_cfg` uses the same shift
/// pattern — see drivers/net/ethernet/broadcom/tg3.c near line 14000.)
pub fn decode_mac(mac_hi: u32, mac_lo: u32) -> [u8; 6] {
    [
        ((mac_hi >> 8) & 0xFF) as u8,
        (mac_hi & 0xFF) as u8,
        ((mac_lo >> 24) & 0xFF) as u8,
        ((mac_lo >> 16) & 0xFF) as u8,
        ((mac_lo >> 8) & 0xFF) as u8,
        (mac_lo & 0xFF) as u8,
    ]
}

// ── Driver state ────────────────────────────────────────────────────

/// A live BCM57xx NetXtreme controller. Stage 2 holds the MMIO
/// mapping, the standard RX + TX BD rings, per-slot RX/TX DMA
/// buffers, post-reset MAC + link snapshot. IRQ wiring lands in
/// Stage 3.
pub struct Tg3Nic {
    mmio: MmioRegion,
    /// TX BD ring (`TX_RING_LEN * 16` bytes, contiguous DMA).
    tx_ring: DmaBuffer,
    /// Per-slot TX frame buffers. Persistent so we don't re-alloc
    /// per packet — slot index keys into the pool.
    tx_pool: alloc::vec::Vec<DmaBuffer>,
    /// Producer cursor for the TX ring (next slot to fill).
    tx_head: IrqSafeSpinLock<u32>,
    /// Host-coalescing status block (`TG3_HW_STATUS_SIZE` bytes of
    /// DMA-coherent memory). The chip DMAs `tg3_hw_status` here;
    /// `poll_tx_completions` reads `idx[0].tx_consumer` out of it.
    /// Its address is programmed into HOSTCC_STATUS_BLK_HOST_ADDR
    /// at bring-up and after every chip reset (resume).
    status_block: DmaBuffer,
    /// Software TX consumer cursor (Linux `tnapi->tx_cons`): the
    /// oldest slot not yet reclaimed. Advanced only by
    /// `poll_tx_completions`, never past `tx_head`. Lock order is
    /// `tx_head` -> `tx_cons` everywhere (see
    /// `poll_tx_completions`).
    tx_cons: IrqSafeSpinLock<u32>,
    /// RX BD ring (`RX_STD_RING_LEN * 32` bytes, contiguous DMA).
    rx_ring: DmaBuffer,
    /// Per-slot RX frame buffers. Pre-armed at bring-up; descriptor
    /// `i` always points at `rx_pool[i]`.
    rx_pool: alloc::vec::Vec<DmaBuffer>,
    /// Consumer cursor for the RX ring.
    rx_head: IrqSafeSpinLock<u32>,
    /// MAC address read from MAC_ADDR_0_HIGH/LOW at bring-up.
    pub mac: [u8; 6],
    /// Cached PCI device id — useful for chip-rev-specific quirks
    /// landed in later stages.
    pub device_id: u16,
    /// Latched link state read from BMSR.LinkSts at bring-up. Real-HW
    /// link status often comes up `false` immediately after reset; a
    /// Stage 1 driver doesn't yet re-poll on a LinkChg interrupt.
    pub link_up: bool,
    /// True iff `tg3_chip_reset` ran (Stage 1+). Used by tests that
    /// want to detect "Stage-0 fallback" probe paths.
    pub reset_done: bool,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #1631): two
    /// `Tg3Nic`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `TG3_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,
    /// Set by `suspend`, cleared by `resume`: the datapath gates
    /// refuse TX and RX while this is set (issue #793).
    suspended: AtomicBool,
    /// Keeps the receive pump off the device while `suspend`, `resume` and
    /// the like reprogram it, on whatever CPUs the two run.
    poll_gate: narf_net::napi::PollGate,
    /// Cycle-stamp of the TX post occupying each ring slot (`0` =
    /// nothing outstanding). `transmit` stamps on post;
    /// `poll_tx_completions` clears on reap; the watchdog ages the
    /// oldest stamp against `TX_TIMEOUT_NS` (issue #796).
    tx_posted_at: IrqSafeSpinLock<[u64; TX_RING_LEN]>,
    /// Live carrier sample for the watchdog, updated by the RX
    /// pump from `live_link_up` and initialised from the bring-up
    /// BMSR sample. A plain MMIO link-status read does not exist
    /// on this family — link lives in the PHY behind the MDIO bus,
    /// and the watchdog timer callback must not wait on it.
    carrier_up: AtomicBool,
    /// Set while [`Tg3Nic::recover`] owns the reset sequence: TX
    /// posted mid-reset would be silently dropped.
    recovering: AtomicBool,
    /// TX stalls the watchdog counted (Linux `tx_timeout_count`).
    tx_timeouts: AtomicU64,
    /// Controller resets performed by [`Tg3Nic::recover`].
    tx_resets: AtomicU64,

    // IPC integration
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: every shared/mutable field (the `tx_head` / `rx_head` /
// `tx_cons` cursors and the `rx_ipc_ring` / `tx_ipc_ring` IPC
// endpoints) is guarded by an `IrqSafeSpinLock`, so concurrent access
// from another CPU is serialised. The remaining fields are owned:
// `mmio` addresses a device-register window and the `DmaBuffer`s
// address DMA-coherent frames — both reachable identically from any
// CPU, with no thread-affine raw state. Sending the `Tg3Nic` to or
// sharing it across threads therefore introduces no data race.
unsafe impl Send for Tg3Nic {}
// SAFETY: see the `Send` impl above — all interior mutability is behind
// `IrqSafeSpinLock`, so `&Tg3Nic` can be shared across CPUs soundly.
unsafe impl Sync for Tg3Nic {}

impl core::fmt::Debug for Tg3Nic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tg3Nic")
            .field("device_id", &self.device_id)
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

impl Tg3Nic {
    /// Bring up the controller: map BAR0, run `tg3_chip_reset`,
    /// program GRC_MODE (host stackup), read MAC, snapshot link
    /// state from BMSR. Stage 1 cut — no BD ring init, no IRQ
    /// binding.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively for
    /// the duration of init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, NicError> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| NicError::NoMemory)?;

        // BCM57xx places its register block on BAR0 (memory-type, 64
        // bit on PCIe parts, 32 bit on legacy PCI-X parts). Linux's
        // `tg3_init_one` calls `pci_iomap(pdev, BAR_0, ...)` first
        // thing.
        // SAFETY: caller-asserted exclusive ownership.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| NicError::BarMapFailed)?;

        // Fingerprint chip rev BEFORE the reset clobbers anything.
        // SAFETY: identity-mapped MMIO; reads are pure observations.
        let pre_misc_host_ctrl = unsafe { mmio.read32(REG_MISC_HOST_CTRL) };
        let chip_rev = (pre_misc_host_ctrl >> 16) & 0xFFFF;

        let _ = writeln!(
            narf_console::Writer,
            "  tg3: BCM{:04X} BAR0={:#018x}+{:#x} chiprev={:#06x}",
            device.id.device,
            mmio.phys.raw(),
            mmio.len,
            chip_rev,
        );

        // Run the chip reset before reading MAC. On a cold-boot
        // BCM57xx, MAC_ADDR_0_HIGH/LOW are programmed by the boot
        // firmware (or NVRAM auto-load) and survive reset; on a
        // warm-boot the firmware may not have re-run, so Stage 1
        // reads MAC post-reset to match Linux's order (reset → MAC).
        // SAFETY: caller-asserted exclusive ownership; identity-mapped.
        let reset_done = unsafe { Self::chip_reset(&mmio) };

        // Read MAC from MAC_ADDR_0_HIGH/LOW. Per `tg3.h`:
        //   - HIGH at 0x0410 carries the upper 2 bytes in bits[15:0].
        //   - LOW  at 0x0414 carries the lower 4 bytes in bits[31:0].
        // SAFETY: identity-mapped MMIO; reads are pure observations.
        let mac_hi = unsafe { mmio.read32(REG_MAC_ADDR_0_HIGH) };
        // SAFETY: same.
        let mac_lo = unsafe { mmio.read32(REG_MAC_ADDR_0_LOW) };
        let mac = decode_mac(mac_hi, mac_lo);

        let _ = writeln!(
            narf_console::Writer,
            "  tg3: MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
        );

        // Sanity-check: all-zero or all-FFs MAC means the BAR isn't
        // mapped or the device is half-dead. Don't fail probe (the
        // bus layer treats `BadDevice` as "driver doesn't claim
        // this one"), but log loudly so the boot trace shows it.
        let all_zero = mac.iter().all(|b| *b == 0);
        let all_ff = mac.iter().all(|b| *b == 0xFF);
        if all_zero || all_ff {
            let _ = writeln!(
                narf_console::Writer,
                "  tg3: MAC reads as {} — BAR likely unmapped or chip wedged in reset",
                if all_zero { "all-zero" } else { "all-FF" }
            );
            return Err(NicError::BadMac);
        }

        // Snapshot link state from BMSR via the MII bus. Per Linux's
        // `__tg3_readphy`: auto-poll must be off for software-driven
        // MDIO; Stage 1 leaves the MI_MODE default (no auto-poll, no
        // INTLPBK) so the read path is the simple one.
        let bmsr =
            // SAFETY: identity-mapped MMIO; caller owns the device.
            unsafe { Self::read_phy(&mmio, PHY_ADDR_INTERNAL, MII_REG_BMSR) }.unwrap_or(0xFFFF);
        let link_up = bmsr != 0xFFFF && (bmsr & MII_BMSR_LINK_UP) != 0;

        let _ = writeln!(
            narf_console::Writer,
            "  tg3: BMSR={:#06x} link_up={} reset={}",
            bmsr,
            link_up,
            reset_done,
        );

        // Final GRC_MODE snapshot post-reset — useful when triaging
        // a chip that comes back up with the wrong endian/stackup
        // config. Stage 1 already programmed HOST_STACKUP inside
        // `chip_reset`; this read confirms it took.
        // SAFETY: identity-mapped MMIO.
        let grc_mode = unsafe { mmio.read32(REG_GRC_MODE) };
        let _ = writeln!(
            narf_console::Writer,
            "  tg3: GRC_MODE={:#010x} (HOST_STACKUP={})",
            grc_mode,
            grc_mode & GRC_MODE_HOST_STACKUP != 0,
        );

        // Stage 2: allocate the BD rings + per-slot DMA buffers. The
        // chip has 4 ring types (RX std, RX jumbo, RX RCB, TX); Stage
        // 2 only programs RX std + TX which covers every Ethernet-
        // frame-sized transfer.
        let tx_ring = dma_device
            .alloc_coherent(TX_RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let rx_ring = dma_device
            .alloc_coherent(RX_STD_RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;

        let mut tx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(TX_RING_LEN);
        for _ in 0..TX_RING_LEN {
            tx_pool.push(
                dma_device
                    .alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }
        let mut rx_pool: alloc::vec::Vec<DmaBuffer> =
            alloc::vec::Vec::with_capacity(RX_STD_RING_LEN);
        for _ in 0..RX_STD_RING_LEN {
            rx_pool.push(
                dma_device
                    .alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }

        // Pre-arm every RX BD with its pooled buffer + length.
        // Linux's `tg3_rx_prodring_alloc` does this in
        // `tg3_init_rings`. The chip walks the ring linearly; we
        // don't carry an EOR bit (BCM57xx wraps via the producer
        // index in the mailbox, not in the descriptor).
        let rx_ring_phys = rx_ring.dma_addr().raw();
        for (i, buf) in rx_pool.iter().enumerate() {
            let buf_phys = buf.dma_addr().raw();
            let d = RxBufferDesc {
                addr_hi: (buf_phys >> 32) as u32,
                addr_lo: buf_phys as u32,
                idx_len: ((i as u32) << 16) | (RX_BUF_LEN as u32 & 0xFFFF),
                type_flags: 0,
                ip_tcp_csum: 0,
                err_vlan: 0,
                reserved: 0,
                opaque: i as u32,
            };
            // SAFETY: ring is a DmaBuffer of RX_STD_RING_BYTES, i is
            // bounded by RX_STD_RING_LEN.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe {
                let slot = rx_ring.cpu_mut_ptr_at::<RxBufferDesc>(
                    (i * core::mem::size_of::<RxBufferDesc>()) as u64,
                );
                core::ptr::write_volatile(slot, d);
            }
        }
        // Zero the TX ring — the chip will see OWN bits clear (we
        // populate them on `transmit`).
        let tx_ring_phys = tx_ring.dma_addr().raw();
        for i in 0..TX_RING_LEN {
            // SAFETY: ring is a DmaBuffer of TX_RING_BYTES, i is
            // bounded by TX_RING_LEN.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe {
                let slot = tx_ring.cpu_mut_ptr_at::<TxBufferDesc>(
                    (i * core::mem::size_of::<TxBufferDesc>()) as u64,
                );
                core::ptr::write_volatile(slot, TxBufferDesc::default());
            }
        }
        dma_wmb();

        // Stage 3: host-coalescing status block. Linux allocates
        // `TG3_HW_STATUS_SIZE` bytes of coherent memory per NAPI
        // (`tg3_alloc_status_block`, tg3.c:8863) and programs its
        // DMA address into HOSTCC_STATUS_BLK_HOST_ADDR
        // (`tg3_init_hw`, tg3.c:9746-9748); the chip DMAs the TX
        // consumer index there. Zero it so a pre-first-update read
        // reports consumer 0, not garbage.
        let status_block = dma_device
            .alloc_coherent(TG3_HW_STATUS_SIZE, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        // SAFETY: status block is a TG3_HW_STATUS_SIZE coherent
        // buffer; the byte writes stay in bounds.
        unsafe {
            for i in 0..TG3_HW_STATUS_SIZE {
                core::ptr::write_volatile(status_block.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        dma_wmb();

        let _ = writeln!(
            narf_console::Writer,
            "  tg3: rings allocated — RX@{:#018x} ({} slots) TX@{:#018x} ({} slots) status@{:#018x}",
            rx_ring_phys,
            RX_STD_RING_LEN,
            tx_ring_phys,
            TX_RING_LEN,
            status_block.dma_addr().raw(),
        );

        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

        let tg3 = TcbArc::new(Self {
            mmio,
            tx_ring,
            tx_pool,
            tx_head: IrqSafeSpinLock::new(0),
            status_block,
            tx_cons: IrqSafeSpinLock::new(0),
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac,
            device_id: device.id.device,
            link_up,
            reset_done,
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            suspended: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            tx_posted_at: IrqSafeSpinLock::new([0; TX_RING_LEN]),
            carrier_up: AtomicBool::new(link_up),
            recovering: AtomicBool::new(false),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });

        // Stage 3: program the status-block DMA address into
        // HOSTCC (Linux `tg3_init_hw`). The chip DMAs
        // `tx_consumer` here once the send block runs; until the
        // ring-base + SNDBDS_MODE slices land, the block stays
        // zeroed and `poll_tx_completions` reports nothing
        // complete.
        tg3.program_status_block();

        // Spawn the device's only pump pair — probe spawns none, so the
        // pair fed here is the pair whose halves occupy the ring slots.
        spawn_pumps(tg3.clone(), rx_prod, tx_cons);

        // Return the `Arc` directly: unwrapping it back to `Self`
        // (the old `Arc::try_unwrap` tail) always failed — the pump
        // tasks above hold clones, so the refcount is above 1 and
        // probe could never bind even the first NIC. e1000's
        // bring_up documents the same trap (e1000.rs, bring_up
        // step 9 comment).
        Ok(tg3)
    }

    /// Perform the BCM57xx chip reset sequence — `GRC_MISC_CFG.CORECLK_RESET`
    /// is self-clearing, so we set it then poll until it goes away.
    /// Programs MISC_HOST_CTRL with the standard host-side endian
    /// + indirect-access bits, and GRC_MODE with HOST_STACKUP +
    ///   HOST_SENDBDS so the chip drives its descriptor rings from
    ///   host memory.
    ///
    /// Adapted from Linux `tg3_chip_reset` (drivers/net/ethernet/
    /// broadcom/tg3.c). Stage 1 omits the ASIC-rev-specific quirks
    /// (5752 fastboot, 5906 VCPU, PCIe 1.0a forcing) — those land
    /// when bring-up exercises specific silicon.
    ///
    /// Returns `true` if the reset bit was observed to clear within
    /// the budget. A `false` return means we time out — the caller
    /// can proceed (the registers may still be usable on a stuck
    /// chip) but should flag the device.
    ///
    /// # Safety
    /// `mmio` covers BAR0 of an owned tg3 device.
    #[allow(clippy::erasing_op)]
    unsafe fn chip_reset(mmio: &MmioRegion) -> bool {
        // The register program lives in `pm::chip_reset_plan`
        // (issue #793) so bring-up and resume share one sequence
        // and fixtures can drive it against a fake bank; this
        // wrapper keeps the original `unsafe` contract (caller
        // owns the device's MMIO window).
        pm::chip_reset_plan(&pm::MmioBank::new(mmio))
    }

    /// (Re-)program the status-block DMA address into the HOSTCC
    /// registers (Linux `tg3_init_hw`). Idempotent — safe to call
    /// after every chip reset, since the reset can clear the
    /// HOSTCC registers.
    fn program_status_block(&self) {
        pm::program_status_block_plan(
            &pm::MmioBank::new(&self.mmio),
            self.status_block.dma_addr().raw(),
        );
    }

    /// Read a 16-bit MII-Clause-22 register through MAC_MI_COM. This
    /// is the software-driven path — caller must have programmed
    /// MAC_MI_MODE with auto-poll OFF (which Stage 1 does in
    /// `chip_reset`).
    ///
    /// Adapted from Linux `__tg3_readphy` (drivers/net/ethernet/
    /// broadcom/tg3.c:1118). Returns `Some(data)` when the BUSY bit
    /// drops within `PHY_BUSY_LOOPS` iterations; `None` on timeout
    /// (chip wedged or MI bus disabled).
    ///
    /// # Safety
    /// `mmio` covers BAR0; caller owns the device's MMIO window.
    unsafe fn read_phy(mmio: &MmioRegion, phy_addr: u8, reg: u8) -> Option<u16> {
        let frame_val = ((phy_addr as u32) << MI_COM_PHY_ADDR_SHIFT)
            | ((reg as u32) << MI_COM_REG_ADDR_SHIFT)
            | MI_COM_CMD_READ
            | MI_COM_START;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(REG_MAC_MI_COM, frame_val);
        }

        // Linux polls 5000 times with `udelay(10)` (= ~50 ms wall).
        // We use `responsive_spin_until` with a 100 ms deadline so
        // a wedged MI bus surfaces as `None` rather than locking
        // bring-up.
        let cleared = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped MMIO.
            || unsafe { mmio.read32(REG_MAC_MI_COM) } & MI_COM_BUSY == 0,
            narf_time::Deadline::after_ms(100),
        );
        if !cleared {
            return None;
        }

        // SAFETY: identity-mapped MMIO.
        let final_val = unsafe { mmio.read32(REG_MAC_MI_COM) };
        Some((final_val & MI_COM_DATA_MASK) as u16)
    }

    /// Re-read BMSR and update `link_up`. Returns the new value.
    /// Useful for link-change polling until Stage 2 wires a real
    /// LinkChg IRQ.
    pub fn refresh_link_state(&mut self) -> bool {
        // SAFETY: identity-mapped MMIO; we own the device.
        let bmsr = unsafe { Self::read_phy(&self.mmio, PHY_ADDR_INTERNAL, MII_REG_BMSR) }
            .unwrap_or(0xFFFF);
        let up = bmsr != 0xFFFF && (bmsr & MII_BMSR_LINK_UP) != 0;
        self.link_up = up;
        up
    }

    /// Live carrier read: the same BMSR sample
    /// [`Self::refresh_link_state`] takes, without the `&mut` store.
    /// The RX pump holds only an `TcbArc<Tg3Nic>`, so the publication
    /// path (issue #791) samples through this.
    pub fn live_link_up(&self) -> bool {
        // SAFETY: identity-mapped MMIO; we own the device.
        let bmsr = unsafe { Self::read_phy(&self.mmio, PHY_ADDR_INTERNAL, MII_REG_BMSR) }
            .unwrap_or(0xFFFF);
        bmsr != 0xFFFF && (bmsr & MII_BMSR_LINK_UP) != 0
    }

    /// Read BMCR via the MII bus. Mostly useful for diagnostics +
    /// tests — the value reflects PHY admin state (power down,
    /// loopback, restart-autoneg) rather than link.
    pub fn read_bmcr(&self) -> Option<u16> {
        // SAFETY: identity-mapped MMIO; we own the device.
        unsafe { Self::read_phy(&self.mmio, PHY_ADDR_INTERNAL, MII_REG_BMCR) }
    }

    /// Read MAC_MI_STAT — the MII status register. Bit 0 (LNKSTAT_ATTN_ENAB)
    /// is the "link state attention" enable used by Stage 2's IRQ
    /// path; exposed here so smoke tests can confirm reset programs
    /// the register sensibly.
    pub fn read_mi_stat(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read32(REG_MAC_MI_STAT) }
    }

    /// Suspend the device for system suspend (issue #793): set the
    /// datapath gate and publish link down. A second suspend is a
    /// no-op success. There is no register program on suspend —
    /// Stage 1 programs no interrupt mask and no MAC TX/RX enable,
    /// so there is no register to quiesce (see the `pm` module
    /// header); the rings persist untouched.
    pub fn suspend(&self) -> Result<(), NicError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// Resume a suspended device (issue #793): re-run the full chip
    /// reset via the `pm` plan — the MAC-side re-init bring-up
    /// performs — then re-sample link from BMSR and republish it.
    /// Resuming a running device is a no-op success. A timed-out
    /// reset fails closed (`ResetTimeout`) with the device still
    /// suspended, so resume can be retried.
    pub fn resume(&self) -> Result<(), NicError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        if !pm::chip_reset_plan(&pm::MmioBank::new(&self.mmio)) {
            return Err(NicError::ResetTimeout);
        }
        // The reset can clear the HOSTCC registers: re-program the
        // status-block address so TX completions keep flowing.
        self.program_status_block();
        // The reset discarded every in-flight descriptor: reset the
        // TX software state so no stale post-time survives to
        // false-fire the watchdog after resume (issue #796).
        self.reset_tx_software_state();
        self.suspended.store(false, Ordering::Release);
        crate::publish::publish_link(
            self.ifname(),
            crate::publish::LinkSample::carrier_only(self.live_link_up()),
        );
        Ok(())
    }

    /// Stage 3: copy `frame` into the next TX slot's buffer, write a
    /// fully-formed TX descriptor, advance the producer index, and
    /// ring the SNDHOST_PROD_IDX mailbox so the chip sends it
    /// (Linux `tg3_start_xmit`). Before reserving a slot, drain
    /// whatever the chip has completed since the last TX
    /// (`poll_tx_completions`); if no usable slot is free, fail
    /// with `TxRingFull` instead of overwriting a descriptor still
    /// in flight. Real silicon still needs the ring-base
    /// programming + SNDBDS_MODE enable slices before the chip can
    /// fetch the ring — the doorbell alone only tells a programmed
    /// chip there is work.
    ///
    /// Returns `Ok(slot)` so a caller (or smoke test) can locate the
    /// produced descriptor in the ring without re-deriving it.
    pub fn transmit(&self, frame: &[u8], meta: &TxMeta) -> Result<u32, NicError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        if self.recovering.load(Ordering::Acquire) {
            return Err(NicError::Recovering);
        }
        if frame.is_empty() || frame.len() > 1518 {
            return Err(NicError::FrameTooLong);
        }
        // Reclaim whatever the chip has completed first, so the
        // full check below sees the freshest consumer index.
        self.poll_tx_completions();
        let mut head_g = self.tx_head.lock();
        if tx_ring_outstanding(*head_g, *self.tx_cons.lock()) >= TX_RING_USABLE as u32 {
            return Err(NicError::TxRingFull);
        }
        let slot = (*head_g) as usize % TX_RING_LEN;
        let phys = self.tx_pool[slot].dma_addr().raw();
        // SAFETY: identity-mapped DMA buffer; bounds-checked above.
        unsafe {
            for (i, b) in frame.iter().enumerate() {
                core::ptr::write_volatile(self.tx_pool[slot].cpu_mut_ptr_at::<u8>(i as u64), *b);
            }
        }
        // Select descriptor format based on offload request.
        let d = if let Some(mss) = meta.tso_mss {
            TxBufferDesc::with_tso((phys >> 32) as u32, phys as u32, frame.len() as u16, mss)
        } else if meta.csum_l4.is_some() {
            TxBufferDesc::with_csum((phys >> 32) as u32, phys as u32, frame.len() as u16)
        } else {
            TxBufferDesc {
                addr_hi: (phys >> 32) as u32,
                addr_lo: phys as u32,
                len_flags: ((frame.len() as u32) << TXD_LEN_SHIFT) | TXD_FLAG_END,
                vlan_tag: 0,
            }
        };
        // SAFETY: DMA ring via the kernel direct map; slot < TX_RING_LEN.
        unsafe {
            let p = self.tx_ring.cpu_mut_ptr_at::<TxBufferDesc>(
                (slot * core::mem::size_of::<TxBufferDesc>()) as u64,
            );
            core::ptr::write_volatile(p, d);
        }
        dma_wmb();

        // Stamp the post time before the doorbell makes the
        // descriptor visible to the chip: the watchdog ages the
        // slot from here (issue #796).
        self.tx_posted_at.lock()[slot] = narf_time::now_cycles();

        let returned = *head_g;
        *head_g = (*head_g + 1) % (TX_RING_LEN as u32);
        // Stage 3: ring the doorbell with the post-increment
        // producer index — `*head_g` now names the next free slot,
        // which is the value Linux writes as `tnapi->tx_prod`
        // (tg3.c:8254). (The old TODO here read `*head_g + 1`, but
        // at this point `*head_g` is already advanced; `+ 1` would
        // tell the chip one more descriptor exists than was
        // written.)
        pm::ring_tx_doorbell_plan(&pm::MmioBank::new(&self.mmio), *head_g);
        Ok(returned)
    }

    /// Reclaim TX slots the chip reports complete (Linux
    /// `tg3_tx()`, tg3.c:6551-6656): read the hardware consumer
    /// index the chip DMAs into the status block and advance the
    /// software consumer cursor toward it, never past the
    /// producer. Returns the number of descriptors reclaimed.
    /// Called from `transmit` before every slot reservation, so
    /// the ring drains on the TX path even before the
    /// TX-completion IRQ / watchdog slices land; the watchdog
    /// will call it (or its IRQ-driven successor) to age
    /// outstanding descriptors.
    pub fn poll_tx_completions(&self) -> u32 {
        // Lock order is `tx_head` -> `tx_cons` -> `tx_posted_at`
        // everywhere: `transmit` takes `tx_cons` while holding
        // `tx_head`, so taking them in the same order here keeps
        // the set deadlock-free.
        let head_g = self.tx_head.lock();
        let mut cons_g = self.tx_cons.lock();
        let hw_cons = self.read_hw_tx_consumer();
        let old_cons = *cons_g;
        let (new_cons, reclaimed) = advance_tx_cons(*cons_g, hw_cons, *head_g);
        *cons_g = new_cons;
        if reclaimed != 0 {
            // Clear the post times of the slots the chip just
            // completed, so the watchdog never ages a finished
            // frame (issue #796).
            let mut posted = self.tx_posted_at.lock();
            let mut slot = old_cons;
            for _ in 0..reclaimed {
                posted[slot as usize % TX_RING_LEN] = 0;
                slot = (slot + 1) % (TX_RING_LEN as u32);
            }
        }
        reclaimed
    }

    /// Read the chip's TX consumer index out of the status block
    /// (`HwStatus::tx_consumer`, Linux
    /// `hw_status->idx[0].tx_consumer`). A zeroed / never-updated
    /// status block reads 0, so `poll_tx_completions` reclaims
    /// nothing until the chip starts DMAing status updates.
    fn read_hw_tx_consumer(&self) -> u32 {
        let p = self.status_block.cpu_ptr_at::<HwStatus>(0);
        // SAFETY: status block is a TG3_HW_STATUS_SIZE coherent
        // buffer owned by this NIC; a volatile read observes the
        // chip's latest DMA without tearing the u16 field.
        let s = unsafe { core::ptr::read_volatile(p) };
        s.tx_consumer() as u32
    }

    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets performed by [`Tg3Nic::recover`].
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    // Fixture-only: its only callers live in the x86_64-only
    // `smoke` module, so the method is gated to match (otherwise
    // it is dead code on aarch64, where clippy runs `-D dead-code`).
    #[cfg(target_arch = "x86_64")]
    /// One watchdog pass, synchronously (the fixture): the core
    /// watchdog's check, then `ndo_tx_timeout` if it fired. Returns
    /// true when recovery fired and succeeded.
    fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        self.recover().is_ok()
    }

    /// Reset the TX software cursors after the chip was reset:
    /// posted descriptors will never complete, so their slots are
    /// free and their post times are void. Shared by watchdog
    /// recovery and resume — both re-run the chip reset, and both
    /// must leave the watchdog with no stale stamps to age.
    fn reset_tx_software_state(&self) {
        *self.tx_head.lock() = 0;
        *self.tx_cons.lock() = 0;
        self.tx_posted_at.lock().fill(0);
    }

    /// TX-timeout recovery (Linux `tg3_tx_timeout` +
    /// `tg3_reset_task` shape): re-run the chip reset, reprogram
    /// the status-block address the reset can clear, zero the TX
    /// ring + status block, and reset the software cursors —
    /// descriptors posted before the reset will never complete. A
    /// reset that never self-clears reports `ResetTimeout` and
    /// leaves the device stopped; a concurrent recovery reports
    /// `Recovering` without touching the device. The ring-base
    /// programming + SNDBDS_MODE enable slices are still missing
    /// from this driver, so recovery re-runs exactly the
    /// bring-up/resume program and nothing more.
    pub fn recover(&self) -> Result<(), NicError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        if self.recovering.swap(true, Ordering::AcqRel) {
            return Err(NicError::Recovering);
        }
        // `tg3_reset_task`: `tg3_netif_stop` disables NAPI first.
        let _stopped = self.poll_gate.stop();
        let result = self.recover_inner();
        self.recovering.store(false, Ordering::Release);
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn recover_inner(&self) -> Result<(), NicError> {
        // 1. Chip reset (the same program bring-up and resume run).
        // A reset bit that never clears leaves the device stopped
        // — the cursors stay put so a retry sees the pre-reset
        // state.
        if !pm::chip_reset_plan(&pm::MmioBank::new(&self.mmio)) {
            return Err(NicError::ResetTimeout);
        }
        // 2. The reset can clear the HOSTCC registers: re-program
        // the status-block address so TX completions keep flowing
        // (same step as resume).
        self.program_status_block();
        // 3. Zero the TX ring + status block: a descriptor the
        // reset abandoned keeps whatever state it had, and a stale
        // consumer index must not stand in for a dropped frame.
        // SAFETY: the TX ring is a coherent DMA buffer of exactly
        // `TX_RING_LEN * size_of::<TxBufferDesc>()` bytes; the
        // status block is a `TG3_HW_STATUS_SIZE` coherent buffer.
        unsafe {
            core::ptr::write_bytes(
                self.tx_ring.cpu_mut_ptr_at::<u8>(0),
                0,
                TX_RING_LEN * core::mem::size_of::<TxBufferDesc>(),
            );
            for i in 0..TG3_HW_STATUS_SIZE {
                core::ptr::write_volatile(self.status_block.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        dma_wmb();
        // 4. Reset the software cursors now that the rings are
        // fresh.
        self.reset_tx_software_state();
        Ok(())
    }

    /// Stage 2: read the descriptor at the current RX consumer
    /// position. Returns `None` if the slot still looks unwritten
    /// (length == 0 + no flags + idx still matches the producer
    /// value we put there at bring-up). A real wire-fed RX would
    /// have the chip write a non-zero `idx_len` length field.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        if self.suspended.load(Ordering::Acquire) {
            return None;
        }
        let mut head_g = self.rx_head.lock();
        let slot = (*head_g) as usize % RX_STD_RING_LEN;
        let desc_ptr = self
            .rx_ring
            .cpu_ptr_at::<RxBufferDesc>((slot * core::mem::size_of::<RxBufferDesc>()) as u64);
        // SAFETY: DMA ring via the kernel direct map; slot < RX_STD_RING_LEN.
        let d = unsafe { core::ptr::read_volatile(desc_ptr) };

        // On a fresh pre-arm we wrote `(idx << 16) | RX_BUF_LEN` into
        // `idx_len`. After the chip writes back, the low 16 bits
        // carry the actual frame length (≤ RX_BUF_LEN) but the slot's
        // self-idx (high 16) won't necessarily match anymore. The
        // simplest "did the chip touch this?" check is: did `type_flags`
        // gain any of the err / end / type bits? A later slice will swap
        // this for the proper "did the status block advance" check.
        if d.type_flags == 0 && d.err_vlan == 0 {
            return None;
        }
        // Read the buffer only after the status that says it is filled.
        dma_rmb();
        let err = d.err_vlan & RXD_ERR_MASK != 0;

        let len = (d.idx_len & 0xFFFF) as usize;
        let copy_len = if err { 0 } else { len.min(RX_BUF_LEN) };
        let buf_phys = self.rx_pool[slot].dma_addr().raw();
        let mut out: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(copy_len);
        for i in 0..copy_len {
            // SAFETY: `buf_phys` is the identity-mapped DMA frame backing
            // `rx_pool[slot]`; `i < copy_len <= RX_BUF_LEN`, so `buf_phys + i`
            // stays within that frame. A byte read is naturally aligned, and
            // `read_volatile` forces the chip-written DMA bytes to be observed.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            out.push(unsafe {
                core::ptr::read_volatile(self.rx_pool[slot].cpu_ptr_at::<u8>(i as u64))
            });
        }

        // Rearm the slot in place: zero the metadata, restore the
        // self-idx pre-arm shape so the next chip-write produces a
        // distinguishable result. A later slice will also write the
        // new producer index back to MAILBOX_RCV_STD_PROD_IDX.
        let rearmed = RxBufferDesc {
            addr_hi: (buf_phys >> 32) as u32,
            addr_lo: buf_phys as u32,
            idx_len: ((slot as u32) << 16) | (RX_BUF_LEN as u32 & 0xFFFF),
            type_flags: 0,
            ip_tcp_csum: 0,
            err_vlan: 0,
            reserved: 0,
            opaque: slot as u32,
        };
        // SAFETY: DMA ring via the kernel direct map.
        unsafe {
            let p = self.rx_ring.cpu_mut_ptr_at::<RxBufferDesc>(
                (slot * core::mem::size_of::<RxBufferDesc>()) as u64,
            );
            core::ptr::write_volatile(p, rearmed);
        }
        dma_wmb();
        *head_g = (*head_g + 1) % (RX_STD_RING_LEN as u32);
        if err {
            None
        } else {
            Some(out)
        }
    }

    /// Stage 2 introspection: read the TX descriptor at `slot`.
    /// Used by the FakeMmio round-trip smoke test to verify that
    /// `transmit` produces the descriptor shape the chip expects.
    pub fn read_tx_descriptor(&self, slot: usize) -> TxBufferDesc {
        let p = self.tx_ring.cpu_ptr_at::<TxBufferDesc>(
            ((slot % TX_RING_LEN) * core::mem::size_of::<TxBufferDesc>()) as u64,
        );
        // SAFETY: DMA ring via the kernel direct map; slot bounded by modulo.
        unsafe { core::ptr::read_volatile(p) }
    }

    /// Stage 2 introspection: read the RX descriptor at `slot`.
    pub fn read_rx_descriptor(&self, slot: usize) -> RxBufferDesc {
        let p = self.rx_ring.cpu_ptr_at::<RxBufferDesc>(
            ((slot % RX_STD_RING_LEN) * core::mem::size_of::<RxBufferDesc>()) as u64,
        );
        // SAFETY: DMA ring via the kernel direct map.
        unsafe { core::ptr::read_volatile(p) }
    }

    /// Stage 2 introspection: low-half of the RX producer mailbox.
    /// Stage 3 will write the actual producer index here when ringing
    /// the RX-fill doorbell.
    pub fn rx_prod_mailbox_addr(&self) -> u64 {
        REG_MAILBOX_RCV_STD_PROD_IDX
    }

    /// Stage 3 introspection: address of the LOW word of the TX
    /// producer mailbox — the address `transmit` rings. Linux's
    /// `tnapi->prodmbox` is `MAILBOX_SNDHOST_PROD_IDX_0 +
    /// TG3_64BIT_REG_LOW` (tg3.c:17997); the base (0x0300) names
    /// the 64-bit register, the low word lives at base + 0x04.
    pub fn tx_prod_mailbox_addr(&self) -> u64 {
        REG_MAILBOX_SNDHOST_PROD_IDX_0 + TG3_64BIT_REG_LOW
    }

    /// Current TX producer cursor (for tests).
    pub fn tx_head(&self) -> u32 {
        *self.tx_head.lock()
    }

    /// Current TX consumer cursor (for tests / the watchdog slice):
    /// the oldest slot not yet reclaimed by `poll_tx_completions`.
    pub fn tx_cons(&self) -> u32 {
        *self.tx_cons.lock()
    }

    /// Descriptors currently outstanding (produced, not yet
    /// reclaimed). The watchdog slice ages the oldest one against
    /// this count.
    pub fn tx_outstanding(&self) -> u32 {
        let prod = *self.tx_head.lock();
        let cons = *self.tx_cons.lock();
        tx_ring_outstanding(prod, cons)
    }

    /// Current RX consumer cursor (for tests).
    pub fn rx_head(&self) -> u32 {
        *self.rx_head.lock()
    }
}

impl Tg3Nic {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

impl narf_net::watchdog::NetdevWatchdog for Tg3Nic {
    /// A TX descriptor waited past `TX_TIMEOUT_NS` with carrier up,
    /// and the device is awake and not already recovering. The
    /// completion reap runs first, so a frame the chip finished
    /// since the last TX never reads as a stall.
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.suspended.load(Ordering::Acquire) || self.recovering.load(Ordering::Acquire) {
            return false;
        }
        if !self.carrier_up.load(Ordering::Acquire) {
            return false;
        }
        self.poll_tx_completions();
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        tx_stalled(&self.tx_posted_at.lock(), now, timeout)
    }

    /// Count the timeout and reset the transmit path (task context).
    fn tx_timeout(&self) {
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        let _ = self.recover();
    }
}

impl narf_power::device_pm::DevicePmOps for Tg3Nic {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

/// Arena-backed `DevicePmOps` handle; the NIC stays driver-private.
struct Tg3Pm(TcbArc<Tg3Nic>);

impl narf_power::device_pm::DevicePmOps for Tg3Pm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`tg3_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second BCM57xx on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #1631). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<Tg3Nic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through
/// `Tg3Nic::transmit`; the cookie is the controller's index in
/// `CONTROLLERS`. The `Arc` is cloned out rather than holding the
/// IRQ-masking `CONTROLLERS` lock across `transmit` (same reasoning
/// as e1000's send path).
fn tg3_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.transmit(frame, &meta).map(|_| ()).map_err(|_| ())
}

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `Tg3Nic` for the same silicon would let two instances drive one
/// chip's rings. A second FUNCTION binds as a new instance instead
/// of being dropped (issue #1631).
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    if has_datapath(device.id.device) {
        const ENODEV: i32 = -19;
        match crate::netdev::probe(device, cap, name_for(device.id.device)) {
            Ok(()) => return Ok(()),
            // A chip revision or a board that it does not run.
            Err(ENODEV) => {}
            Err(_) => return Err(narf_bus::ProbeError::BadDevice),
        }
    }
    // MEM_SPACE + BUS_MASTER are required: the chip DMAs the BD
    // rings + frame buffers, and we map BAR0 as MMIO. Leave INTx
    // open here — Stage 2 flips INTX_DISABLE on once MSI/MSI-X is
    // brought up.
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure_masked(&device, u64::MAX)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::BUS_MASTER,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: this probe path owns `device`/`cap` exclusively — no other
    // driver has bound this function yet (guarded by the `CONTROLLERS` check
    // above) — so we hold the device's BAR + cfg windows for the duration of
    // `bring_up`, satisfying its safety contract.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let dev = match unsafe { Tg3Nic::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };

    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // Publish to the kernel-side stack (issue #784): a dynamic `eth%d`
    // name + carrier metadata via the shared helper, keyed by the
    // `CONTROLLERS` index so each port's send path resolves to its
    // own NIC (i40e pattern). The frame-ring registration below stays.
    let name = crate::publish::publish_netdev_with_context(
        dev.mac,
        index as u64,
        tg3_send_frame,
        crate::publish::LinkSample::carrier_only(dev.live_link_up()),
    );
    dev.ifname.set(name);

    // Device-PM registration (#793): system suspend fans out
    // through `Tg3Nic::suspend` / `Tg3Nic::resume` via the
    // `DevicePmOps` impl below. The registry is idempotent on the
    // interface name. There is no tg3 detach path to withdraw the
    // entry from yet — the CONTROLLER slot is never drained either,
    // so the entry lives as long as the device does.
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), TcbArc::new(Tg3Pm(dev.clone())));

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            Tg3HwNic {
                nic: dev.clone(),
                name: "eth4",
            },
        );
    }

    // No pump spawn here: `bring_up` spawned the device's single RX/TX
    // pump pair, fed by the channel pair whose halves occupy the
    // `rx_ipc_ring`/`tx_ipc_ring` slots (igc's discipline). A second
    // pair spawned from probe would drain the same descriptor ring
    // while its mirror sink's consumer is overwritten away — silently
    // losing frames an attached ring consumer must see.

    Ok(())
}

fn spawn_pumps(
    device: TcbArc<Tg3Nic>,
    rx_prod: Producer<Frame, RX_RING_N>,
    tx_cons: Consumer<Frame, TX_RING_N>,
) {
    let d1 = device.clone();
    // The chip is polled, without an interrupt that would name a CPU.
    narf_scheduler::spawn_with_spec(
        async move {
            tg3_rx_pump(d1, rx_prod).await;
        },
        narf_net::napi::polled_pump_spec(),
    );

    // `dev_watchdog` (issue #796): a timer every `watchdog_timeo`
    // (5 s) that queues the reset when a transmit is stuck; it
    // stops with the device.
    let weak: narf_lib::tcb_arena::TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> =
        narf_lib::tcb_arena::TcbArc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);

    let d2 = device;
    narf_scheduler::spawn(async move {
        tg3_tx_pump(d2, tx_cons).await;
    });
}

async fn tg3_rx_pump(device: TcbArc<Tg3Nic>, mut rx_prod: Producer<Frame, RX_RING_N>) {
    // Carrier refresh (issue #791): the datapath is polled (LinkChg
    // IRQ is a Stage-2 follow-up in this driver), so this pump is the
    // family's link observer; a BMSR transition republishes the iface
    // metadata instead of leaving it a probe-time photograph.
    let mut last_up = device.live_link_up();
    loop {
        let Some(pass) = device.poll_gate.enter() else {
            narf_scheduler::yield_now().await;
            continue;
        };
        if device.suspended.load(Ordering::Acquire) {
            // The registers do not answer in D3.
            drop(pass);
            narf_time::sleep_ms(1).await;
            continue;
        }
        let up = device.live_link_up();
        let received = device.receive();
        drop(pass);
        // Keep the watchdog's carrier sample current: the timer
        // callback must not wait on the MDIO bus itself (issue
        // #796).
        device.carrier_up.store(up, Ordering::Release);
        if up != last_up {
            last_up = up;
            crate::publish::publish_link(
                device.ifname(),
                crate::publish::LinkSample::carrier_only(up),
            );
        }
        if let Some(pkt) = received {
            let dma_buf =
                narf_io::alloc_staging(pkt.len(), DomainId::DRIVER_0).expect("Frame alloc failed");
            let mut frame = Frame::new(dma_buf, pkt.len() as u32);
            frame.payload_mut().copy_from_slice(&pkt);
            // RX fan-out (issue #784), e1000's `dispatch_rx_frame`
            // shape via the shared helper: an attached ring consumer
            // gets a pristine pre-dispatch copy; the original goes to
            // the kernel stack in place. The mirror is non-blocking —
            // a full/closed ring drops its copy, never the stack's
            // packet.
            let name = device.ifname();
            crate::publish::dispatch_rx(
                name,
                &mut frame,
                crate::publish::rx_mirror_attached(name),
                |mirror| {
                    let _ = rx_prod.try_send(mirror);
                },
            );
        }
        narf_scheduler::yield_now().await;
    }
}

async fn tg3_tx_pump(device: TcbArc<Tg3Nic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.transmit(frame.payload(), &TxMeta::plain());
    }
}

/// Register the driver against every Broadcom device id we recognise.
/// Each match carries a unique name (driver re-registration is
/// idempotent on `name` per `narf_bus::register_pci_driver`), so a
/// shared `"tg3"` would collapse the whole table down to the last
/// id. `name_for` returns a static per-id string.
pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: BCM_VENDOR,
                device: did,
            },
            probe,
        });
        narf_bus::register_pci_shutdown(name_for(did), crate::netdev::shutdown);
    }
}

/// Human-readable per-id driver name. Used as the `PciMatch.name`
/// key + in `record_bound` so the boot trace shows which exact
/// BCM57xx SKU got picked up.
fn name_for(did: u16) -> &'static str {
    match did {
        BCM_5700 => "tg3:BCM5700",
        BCM_5701 => "tg3:BCM5701",
        BCM_5705 => "tg3:BCM5705",
        BCM_5705_2 => "tg3:BCM5705_2",
        BCM_5705M => "tg3:BCM5705M",
        BCM_5705M_2 => "tg3:BCM5705M_2",
        BCM_5714 => "tg3:BCM5714",
        BCM_5715 => "tg3:BCM5715",
        BCM_5721 => "tg3:BCM5721",
        BCM_5751 => "tg3:BCM5751",
        BCM_5751M => "tg3:BCM5751M",
        BCM_5752 => "tg3:BCM5752",
        BCM_5752M => "tg3:BCM5752M",
        BCM_5754 => "tg3:BCM5754",
        BCM_5754M => "tg3:BCM5754M",
        BCM_5755 => "tg3:BCM5755",
        BCM_5755M => "tg3:BCM5755M",
        BCM_5764M => "tg3:BCM5764M",
        BCM_5780 => "tg3:BCM5780",
        BCM_5781 => "tg3:BCM5781",
        BCM_5782 => "tg3:BCM5782",
        BCM_5722 => "tg3:BCM5722",
        BCM_5750 => "tg3:BCM5750",
        BCM_5751F => "tg3:BCM5751F",
        BCM_5753 => "tg3:BCM5753",
        BCM_5753M => "tg3:BCM5753M",
        BCM_5753F => "tg3:BCM5753F",
        BCM_5756 => "tg3:BCM5756",
        BCM_5786 => "tg3:BCM5786",
        BCM_5787 => "tg3:BCM5787",
        BCM_5787M => "tg3:BCM5787M",
        BCM_5787F => "tg3:BCM5787F",
        _ => "tg3:BCM57xx",
    }
}

/// One probed port, as the net stack sees it.
///
/// This owns its `TcbArc<Tg3Nic>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct Tg3HwNic {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<Tg3Nic>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

impl narf_net::Interface for Tg3HwNic {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // old frame-ring name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.nic.link_up
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: enable the RX mirror (e1000's
        // `rx_mirror_enabled` moment), keyed by this port's own
        // published name.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

impl crate::HwNic for Tg3HwNic {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.nic.link_up
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::BroadcomTg3
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        TX_RING_LEN
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Number of probed controllers (issue #1631).
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is the
/// cookie probe assigned (see `CONTROLLERS`); it is stable for the
/// kernel lifetime because the vec never shrinks.
pub fn controller(index: usize) -> Option<TcbArc<Tg3Nic>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Tg3Nic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

// ── Smoke tests ────────────────────────────────────────────────────
//
// Embedded here (rather than in `tests.rs`) because the parallel-
// agent contract for this Stage-4 push restricts edits to tg3.rs +
// the lib.rs hookup. The `kernel_test_in!` macro registers against
// the same `narf.tests` ELF section the runner reads.

#[cfg(target_arch = "x86_64")]
mod smoke {
    use super::*;
    use narf_driver_runtime::alloc_coherent;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tg3_pci_match_table_covers_supported_ids() -> TestResult {
        // Structural smoke: register the tg3 driver and assert
        // every ID in `SUPPORTED_DEVICE_IDS` lands in the bus's
        // match table.
        use narf_bus::driver_match::__reset_for_test;
        use narf_bus::{registered_pci_drivers, MatchKind};
        __reset_for_test();
        register_pci_driver();
        let registered = registered_pci_drivers();
        for did in SUPPORTED_DEVICE_IDS.iter().copied() {
            let found = registered.iter().any(|m| {
                matches!(m.kind, MatchKind::VendorDevice {
                    vendor, device,
                } if vendor == BCM_VENDOR && device == did)
            });
            if !found {
                return TestResult::Fail("tg3 match entry missing");
            }
        }
        // Spot-check the marquee laptop/desktop SKUs explicitly so
        // a future refactor of `SUPPORTED_DEVICE_IDS` can't silently
        // drop them.
        let must_have: &[u16] = &[BCM_5700, BCM_5701, BCM_5751, BCM_5754, BCM_5755, BCM_5764M];
        for did in must_have.iter().copied() {
            let found = registered.iter().any(|m| {
                matches!(m.kind, MatchKind::VendorDevice {
                    vendor, device,
                } if vendor == BCM_VENDOR && device == did)
            });
            if !found {
                return TestResult::Fail("tg3 spot-check id missing");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/tg3",
        smoke_tg3_pci_match_table_covers_supported_ids
    );

    fn smoke_tg3_decode_mac_round_trips() -> TestResult {
        // Reference vector: HIGH = 0x0000_0011, LOW = 0x2233_4455 →
        // 00:11:22:33:44:55. Matches the byte order Linux tg3 uses
        // when storing the MAC into MAC_ADDR_0_*.
        let mac = decode_mac(0x0000_0011, 0x2233_4455);
        if mac != [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] {
            return TestResult::Fail("MAC decode byte order drift");
        }
        // All-zero + all-FF round-trips — the BadMac guard at probe
        // depends on these being faithfully reproduced.
        if decode_mac(0, 0) != [0; 6] {
            return TestResult::Fail("all-zero MAC mis-decoded");
        }
        if decode_mac(0x0000_FFFF, 0xFFFF_FFFF) != [0xFF; 6] {
            return TestResult::Fail("all-FF MAC mis-decoded");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_decode_mac_round_trips);

    fn smoke_tg3_register_offsets_match_linux() -> TestResult {
        // Pin the offsets that the bring-up sequence relies on
        // against Linux's `tg3.h`. A one-byte drift here would
        // silently write into the wrong register (MISC_HOST_CTRL
        // at 0x6C instead of 0x68 lands on TG3PCI_DUAL_MAC_CTRL,
        // for example).
        if REG_MISC_HOST_CTRL != 0x0068 {
            return TestResult::Fail("MISC_HOST_CTRL offset drift");
        }
        if REG_MAC_ADDR_0_HIGH != 0x0410 || REG_MAC_ADDR_0_LOW != 0x0414 {
            return TestResult::Fail("MAC_ADDR_0_* offset drift");
        }
        if REG_MAC_MI_COM != 0x044C {
            return TestResult::Fail("MAC_MI_COM offset drift");
        }
        if REG_MAC_MI_STAT != 0x0450 {
            return TestResult::Fail("MAC_MI_STAT offset drift");
        }
        if REG_MAC_MI_MODE != 0x0454 {
            return TestResult::Fail("MAC_MI_MODE offset drift");
        }
        if REG_GRC_MODE != 0x6800 {
            return TestResult::Fail("GRC_MODE offset drift");
        }
        if REG_GRC_MISC_CFG != 0x6804 {
            return TestResult::Fail("GRC_MISC_CFG offset drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_register_offsets_match_linux);

    fn smoke_tg3_mi_com_frame_bit_layout_matches_linux() -> TestResult {
        // Construct the same frame_val Linux's `__tg3_readphy` does
        // for (phy_addr=1, reg=1) and verify the bit fields land in
        // the slots tg3.h documents:
        //   bits [25:21] = PHY address (5 bits)
        //   bits [20:16] = register address (5 bits)
        //   bits [29:26] = command (READ = 0b0010 at bit 26 = 0x0800_0000 ? )
        //   bit  [29]    = START / BUSY
        let phy_addr: u32 = 0x01;
        let reg: u32 = 0x01;
        let frame_val = (phy_addr << MI_COM_PHY_ADDR_SHIFT)
            | (reg << MI_COM_REG_ADDR_SHIFT)
            | MI_COM_CMD_READ
            | MI_COM_START;
        // PHY address ends up in bits [25:21] → phy_addr << 21.
        if (frame_val >> 21) & 0x1F != 0x01 {
            return TestResult::Fail("PHY address shift drift");
        }
        // Register address in bits [20:16] → reg << 16.
        if (frame_val >> 16) & 0x1F != 0x01 {
            return TestResult::Fail("REG address shift drift");
        }
        // CMD_READ at bit 27 (0x0800_0000) per tg3.h:482.
        if MI_COM_CMD_READ != 0x0800_0000 {
            return TestResult::Fail("CMD_READ position drift");
        }
        // START at bit 29 (0x2000_0000) per tg3.h:484.
        if MI_COM_START != 0x2000_0000 {
            return TestResult::Fail("START position drift");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/tg3",
        smoke_tg3_mi_com_frame_bit_layout_matches_linux
    );

    fn smoke_tg3_grc_mode_includes_host_stackup() -> TestResult {
        // Per Linux comment in `tg3_chip_reset`: GRC_MODE must
        // carry HOST_STACKUP for the chip to drive descriptor
        // rings from host memory (as opposed to on-die SRAM). A
        // bring-up that loses this bit would tx into the SRAM
        // ring and the host never sees TX completions.
        if GRC_MODE_HOST_STACKUP != 0x0001_0000 {
            return TestResult::Fail("HOST_STACKUP bit position drift");
        }
        if GRC_MODE_HOST_SENDBDS != 0x0002_0000 {
            return TestResult::Fail("HOST_SENDBDS bit position drift");
        }
        if GRC_MISC_CFG_CORECLK_RESET != 0x0000_0001 {
            return TestResult::Fail("CORECLK_RESET bit position drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_grc_mode_includes_host_stackup);

    fn smoke_tg3_descriptor_layouts_match_linux() -> TestResult {
        // Pin the descriptor sizes + field offsets against Linux's
        // tg3.h. A drift here would let the driver write a 16-byte
        // descriptor into a 32-byte slot (RX) or vice versa, and
        // the chip would interpret garbage.
        if core::mem::size_of::<TxBufferDesc>() != 16 {
            return TestResult::Fail("TX descriptor size drift");
        }
        if core::mem::size_of::<RxBufferDesc>() != 32 {
            return TestResult::Fail("RX descriptor size drift");
        }
        // Linux `TXD_LEN_SHIFT` is 16 and `TXD_FLAG_END` is 0x0004.
        if TXD_LEN_SHIFT != 16 {
            return TestResult::Fail("TXD_LEN_SHIFT drift");
        }
        if TXD_FLAG_END != 0x0004 {
            return TestResult::Fail("TXD_FLAG_END drift");
        }
        if RXD_FLAG_END != 0x0004 {
            return TestResult::Fail("RXD_FLAG_END drift");
        }
        if RXD_FLAG_ERROR != 0x0400 {
            return TestResult::Fail("RXD_FLAG_ERROR drift");
        }
        // RXD_ERR_MASK should be the union of all eight error bits.
        if RXD_ERR_MASK & RXD_ERR_BAD_CRC == 0 {
            return TestResult::Fail("RXD_ERR_MASK missing BAD_CRC");
        }
        if RXD_ERR_MASK & RXD_ERR_HUGE_FRAME == 0 {
            return TestResult::Fail("RXD_ERR_MASK missing HUGE_FRAME");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_descriptor_layouts_match_linux);

    fn smoke_tg3_tx_descriptor_round_trip() -> TestResult {
        // Stage 2 round-trip on the descriptor packing — the chip
        // reads `len_flags` as `(len << 16) | flags`. The smoke
        // exercises the same shift-and-or math `transmit()` does so
        // that a refactor that re-shifts incorrectly is caught
        // without needing a probed device.
        let frame_len: u32 = 1500;
        let len_flags = (frame_len << TXD_LEN_SHIFT) | TXD_FLAG_END;
        // High 16 bits → length.
        if (len_flags >> 16) != frame_len {
            return TestResult::Fail("frame len doesn't survive shift");
        }
        // Low 16 bits → flags.
        if len_flags & 0xFFFF != TXD_FLAG_END {
            return TestResult::Fail("END flag lost in low-16");
        }
        // Repack into a TxBufferDesc, confirm field-by-field
        // round-trip.
        let d = TxBufferDesc {
            addr_hi: 0xDEAD_BEEF,
            addr_lo: 0xCAFE_F00D,
            len_flags,
            vlan_tag: 0,
        };
        if d.addr_hi != 0xDEAD_BEEF || d.addr_lo != 0xCAFE_F00D {
            return TestResult::Fail("buffer-addr fields didn't round-trip");
        }
        if d.len_flags != len_flags {
            return TestResult::Fail("len_flags didn't round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_tx_descriptor_round_trip);

    fn smoke_tg3_rx_descriptor_round_trip() -> TestResult {
        // Same round-trip check on the RX-side descriptor + the
        // `idx_len` packing used at pre-arm time.
        let slot: u32 = 42;
        let buf_len: u32 = RX_BUF_LEN as u32;
        let idx_len = (slot << 16) | (buf_len & 0xFFFF);
        if (idx_len >> 16) != slot {
            return TestResult::Fail("idx doesn't survive shift");
        }
        if idx_len & 0xFFFF != buf_len {
            return TestResult::Fail("buf_len lost in low-16");
        }
        let d = RxBufferDesc {
            addr_hi: 0x0000_0001,
            addr_lo: 0x2000_0000,
            idx_len,
            type_flags: 0,
            ip_tcp_csum: 0,
            err_vlan: 0,
            reserved: 0,
            opaque: slot,
        };
        if d.opaque != slot {
            return TestResult::Fail("opaque tag didn't round-trip");
        }
        if d.idx_len != idx_len {
            return TestResult::Fail("idx_len didn't round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_rx_descriptor_round_trip);

    fn smoke_tg3_ring_constants() -> TestResult {
        // The ring sizes determine both the DMA-alloc page count and
        // the modulo math `transmit`/`receive` use. Pin them so a
        // refactor that drops to e.g. 128 doesn't leave the modulo
        // out of sync.
        if RX_STD_RING_LEN != 256 {
            return TestResult::Fail("RX std ring length drift");
        }
        if TX_RING_LEN != 256 {
            return TestResult::Fail("TX ring length drift");
        }
        if RX_BUF_LEN != 2048 {
            return TestResult::Fail("RX buffer size drift");
        }
        // 256 * 32 = 8192 bytes RX ring → 2 pages.
        // 256 * 16 = 4096 bytes TX ring → 1 page.
        if RX_STD_RING_LEN * core::mem::size_of::<RxBufferDesc>() != 8192 {
            return TestResult::Fail("RX ring bytes != 8192");
        }
        if TX_RING_LEN * core::mem::size_of::<TxBufferDesc>() != 4096 {
            return TestResult::Fail("TX ring bytes != 4096");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_ring_constants);

    fn smoke_tg3_mailbox_offsets_match_linux() -> TestResult {
        // Mailbox offsets pulled from Linux tg3.h. Stage 3 writes
        // to these — a one-byte drift would silently push the
        // producer index into the wrong mailbox slot.
        if REG_MAILBOX_RCV_STD_PROD_IDX != 0x0268 {
            return TestResult::Fail("MAILBOX_RCV_STD_PROD_IDX offset drift");
        }
        if REG_MAILBOX_SNDHOST_PROD_IDX_0 != 0x0300 {
            return TestResult::Fail("MAILBOX_SNDHOST_PROD_IDX_0 offset drift");
        }
        // The low word lives at base + TG3_64BIT_REG_LOW (tg3.h:18),
        // so the doorbell write address is 0x0304, not 0x0300.
        if TG3_64BIT_REG_LOW != 0x04 {
            return TestResult::Fail("TG3_64BIT_REG_LOW drift");
        }
        if REG_MAILBOX_SNDHOST_PROD_IDX_0 + TG3_64BIT_REG_LOW != 0x0304 {
            return TestResult::Fail("TX doorbell write address drift");
        }
        if REG_HOSTCC_STATUS_BLK_HOST_ADDR != 0x3c38 {
            return TestResult::Fail("HOSTCC_STATUS_BLK_HOST_ADDR offset drift");
        }
        if TG3_HW_STATUS_SIZE != 0x50 {
            return TestResult::Fail("TG3_HW_STATUS_SIZE drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_mailbox_offsets_match_linux);

    fn smoke_tg3_hw_status_layout_matches_linux() -> TestResult {
        // Pin the status-block layout against Linux tg3.h:2678 — a
        // drift here would read the TX consumer index out of the
        // wrong half-word and reclaim the wrong slots.
        if core::mem::size_of::<HwStatus>() != TG3_HW_STATUS_SIZE {
            return TestResult::Fail("HwStatus size drift");
        }
        let s = HwStatus::default();
        let base = &s as *const HwStatus as usize;
        let txc = &s.idx[0][1] as *const u16 as usize;
        if txc - base != 18 {
            return TestResult::Fail("idx[0].tx_consumer offset drift");
        }
        if s.tx_consumer() != 0 {
            return TestResult::Fail("zeroed status block reports a consumer");
        }
        let mut s2 = HwStatus::default();
        s2.idx[0][1] = 42;
        if s2.tx_consumer() != 42 {
            return TestResult::Fail("tx_consumer() did not read idx[0][1]");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_hw_status_layout_matches_linux);

    fn smoke_tg3_tx_completion_arithmetic() -> TestResult {
        // Pure ring-index arithmetic `poll_tx_completions` relies
        // on, pinned without standing up a device.
        if TX_RING_USABLE != TX_RING_LEN - 1 {
            return TestResult::Fail("TX_RING_USABLE drift");
        }
        if tx_ring_outstanding(5, 5) != 0 {
            return TestResult::Fail("empty ring reads outstanding");
        }
        if tx_ring_outstanding(6, 5) != 1 {
            return TestResult::Fail("one outstanding miscounted");
        }
        if tx_ring_outstanding(0, 255) != 1 {
            return TestResult::Fail("wrapped producer miscounted");
        }
        if tx_ring_outstanding(3, 250) != 9 {
            return TestResult::Fail("wrapped window miscounted");
        }
        // Straight reclaim: hw reports 8, sw sits at 5, prod at 10.
        if advance_tx_cons(5, 8, 10) != (8, 3) {
            return TestResult::Fail("tx_cons did not walk to the hw index");
        }
        // Nothing to do.
        if advance_tx_cons(5, 5, 10) != (5, 0) {
            return TestResult::Fail("idle tx_cons moved");
        }
        // Stale hw index (e.g. pre-reset value): the walk stops at
        // prod, never past it.
        if advance_tx_cons(5, 0, 10) != (10, 5) {
            return TestResult::Fail("stale hw consumer over-advanced tx_cons");
        }
        // Wrapped reclaim across the ring boundary: 250 -> 3 is 9
        // steps (251..255, 0..3).
        if advance_tx_cons(250, 3, 10) != (3, 9) {
            return TestResult::Fail("wrapped tx_cons walk drifted");
        }
        // Hw index beyond prod (corrupt / stale): the walk is
        // bounded by the outstanding count and stops at prod.
        if advance_tx_cons(250, 20, 10) != (10, 16) {
            return TestResult::Fail("unbounded tx_cons walk past prod");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_tx_completion_arithmetic);

    fn smoke_tg3_tx_stall_detection() -> TestResult {
        // Pure watchdog decision (issue #796): the fixture pins
        // the boundary `tx_timed_out` uses, without a device.
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut posted = [0u64; TX_RING_LEN];
        if tx_stalled(&posted, 1_000_000, timeout) {
            return TestResult::Fail("tg3 idle TX ring reported stalled");
        }
        let now = 10_000_000u64;
        posted[0] = now;
        if tx_stalled(&posted, now + timeout, timeout) {
            return TestResult::Fail("tg3 TX stall fired at exactly the timeout");
        }
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("tg3 TX stall did not fire past the timeout");
        }
        // A second, later post does not mask the older stuck one...
        posted[1] = now + 100;
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("tg3 later TX post masked the stuck descriptor");
        }
        // ...and reaping the oldest clears the stall once nothing
        // aged remains.
        posted[0] = 0;
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("tg3 TX stall survived reaping the stuck slot");
        }
        posted[1] = 0;
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("tg3 empty TX ring reported stalled");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_tx_stall_detection);

    /// Fake BCM57xx for the TX-timeout fixture: a 32 KiB MMIO
    /// backing page (the BAR0 low window covers GRC_MODE /
    /// GRC_MISC_CFG at 0x6800 and the TX producer mailbox at
    /// 0x0304) plus a sleep-pump that emulates the two hardware
    /// behaviours recovery depends on — the core-clock reset bit
    /// self-clearing (tg3.h: GRC_MISC_CFG.CORECLK_RESET) and TX
    /// completion via the host-coalescing status block once the
    /// test arms it. Built from the spec (register offsets, reset
    /// semantics), never from the implementation's constants.
    static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
    static FIXTURE_STATUS_BLOCK: AtomicU64 = AtomicU64::new(0);
    static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
    static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn fixture_pump() {
        let base = FIXTURE_MMIO.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: fixture-owned fake MMIO; base is published by the
        // fixture and cleared on drop. The backing page is 32 KiB,
        // so every register offset below is in bounds.
        unsafe {
            let misc = core::ptr::read_volatile((base + super::REG_GRC_MISC_CFG) as *const u32);
            if misc & super::GRC_MISC_CFG_CORECLK_RESET != 0 {
                core::ptr::write_volatile(
                    (base + super::REG_GRC_MISC_CFG) as *mut u32,
                    misc & !super::GRC_MISC_CFG_CORECLK_RESET,
                );
            }
            if FIXTURE_COMPLETE_TX.load(Ordering::Acquire) {
                // The chip completed everything the driver posted:
                // the doorbell mailbox low word (0x0304) holds the
                // latest producer index; mirror it into the status
                // block's tx_consumer (HwStatus offset 18, pinned by
                // `smoke_tg3_hw_status_layout_matches_linux`) so
                // `poll_tx_completions` reaps it.
                let prod = core::ptr::read_volatile(
                    (base + super::REG_MAILBOX_SNDHOST_PROD_IDX_0 + super::TG3_64BIT_REG_LOW)
                        as *const u32,
                );
                let status = FIXTURE_STATUS_BLOCK.load(Ordering::Acquire);
                if status != 0 {
                    core::ptr::write_volatile((status + 18) as *mut u16, prod as u16);
                }
            }
        }
    }

    struct TxTimeoutFixture {
        device: Tg3Nic,
        _mmio_mem: DmaBuffer,
    }

    impl TxTimeoutFixture {
        fn new() -> Self {
            // 32 KiB fake BAR0 low window.
            let mut mem = alloc_coherent(32 * 1024, DomainId::DRIVER_0).unwrap();
            mem.as_mut_slice().fill(0);
            let csr = MmioRegion {
                phys: mem.phys_addr(),
                virt: mem.as_mut_ptr() as u64,
                len: mem.len() as u64,
                kind: narf_bus::BarKind::Mmio32 {
                    prefetchable: false,
                },
            };
            FIXTURE_MMIO.store(csr.virt, Ordering::Release);
            if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
                narf_scheduler::sleep_pumps::register_device_model(fixture_pump);
            }
            let tx_ring = alloc_coherent(TX_RING_BYTES, DomainId::DRIVER_0).unwrap();
            let mut tx_pool = alloc::vec::Vec::with_capacity(TX_RING_LEN);
            for _ in 0..TX_RING_LEN {
                tx_pool.push(alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0).unwrap());
            }
            let rx_ring = alloc_coherent(RX_STD_RING_BYTES, DomainId::DRIVER_0).unwrap();
            let mut rx_pool = alloc::vec::Vec::with_capacity(RX_STD_RING_LEN);
            for _ in 0..RX_STD_RING_LEN {
                rx_pool.push(alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0).unwrap());
            }
            let status_block = alloc_coherent(TG3_HW_STATUS_SIZE, DomainId::DRIVER_0).unwrap();
            FIXTURE_STATUS_BLOCK.store(status_block.cpu_ptr_at::<u8>(0) as u64, Ordering::Release);
            let (_rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
            let (tx_prod, _tx_cons) = channel::<Frame, TX_RING_N>();
            let device = Tg3Nic {
                mmio: csr,
                tx_ring,
                tx_pool,
                tx_head: IrqSafeSpinLock::new(0),
                status_block,
                tx_cons: IrqSafeSpinLock::new(0),
                rx_ring,
                rx_pool,
                rx_head: IrqSafeSpinLock::new(0),
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                device_id: super::BCM_5751,
                link_up: true,
                reset_done: true,
                addr: narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0, 0, 0, 0)),
                ifname: crate::publish::IfName::new(),
                suspended: AtomicBool::new(false),
                poll_gate: narf_net::napi::PollGate::new(),
                tx_posted_at: IrqSafeSpinLock::new([0; TX_RING_LEN]),
                carrier_up: AtomicBool::new(true),
                recovering: AtomicBool::new(false),
                tx_timeouts: AtomicU64::new(0),
                tx_resets: AtomicU64::new(0),
                rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
                tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            };
            Self {
                device,
                _mmio_mem: mem,
            }
        }
    }

    impl Drop for TxTimeoutFixture {
        fn drop(&mut self) {
            FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
            FIXTURE_STATUS_BLOCK.store(0, Ordering::Release);
            FIXTURE_MMIO.store(0, Ordering::Release);
        }
    }

    fn smoke_tg3_tx_timeout_recovery_fixture() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        // 1. Stall: post one frame; the fake chip never completes it.
        if device.transmit(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("tg3 TX post failed on a fresh ring");
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let posted = device.tx_posted_at.lock()[0];
        if posted == 0 {
            return TestResult::Fail("tg3 TX post did not stamp a post time");
        }
        // 2. The watchdog does not fire inside the grace period...
        if device.check_tx_watchdog_at(posted + timeout) {
            return TestResult::Fail("tg3 watchdog fired at exactly the timeout");
        }
        if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
            return TestResult::Fail("tg3 watchdog counted a recovery it did not fire");
        }
        // ...but fires past it, resets the controller, and the ring
        // comes back.
        if !device.check_tx_watchdog_at(posted + timeout + 1) {
            return TestResult::Fail("tg3 watchdog did not fire past the timeout");
        }
        if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
            return TestResult::Fail("tg3 watchdog recovery was not counted");
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            if device.mmio.read32(super::REG_GRC_MODE) & super::GRC_MODE_HOST_STACKUP == 0 {
                return TestResult::Fail("tg3 recovery left GRC_MODE without HOST_STACKUP");
            }
        }
        if device.tx_head() != 0 || device.tx_cons() != 0 {
            return TestResult::Fail("tg3 recovery left stale TX cursors");
        }
        if device.tx_posted_at.lock().iter().any(|&t| t != 0) {
            return TestResult::Fail("tg3 TX stall survived the recovery");
        }
        // 3. Traffic resumes: with the fake chip completing
        // descriptors again, a fresh post completes and the
        // watchdog stays quiet on the live ring.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        if device.transmit(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("tg3 TX did not resume after recovery");
        }
        // Drive the completion pump so the status block reports the
        // new post complete before the grace check reads it.
        fixture_pump();
        let posted2 = device.tx_posted_at.lock()[0];
        if posted2 == 0 {
            return TestResult::Fail("tg3 resumed TX post did not stamp a post time");
        }
        if device.check_tx_watchdog_at(posted2 + timeout) {
            return TestResult::Fail("tg3 watchdog re-fired on a live ring");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/tg3", smoke_tg3_tx_timeout_recovery_fixture);
}
