// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Atheros AR81xx (atl1c) Gigabit Ethernet driver.
//!
//! Covers the Attansic / Atheros L1c / L2c family that ships on a
//! wide swathe of consumer laptops (Acer, Asus, MSI, Gigabyte) — the
//! same chip Linux's `drivers/net/ethernet/atheros/atl1c/` services.
//! The hard cutover replaces the prior AR9xxx-Wi-Fi stub that lived
//! at this module path; clean-room re-targeted at the wired NIC for
//! Stage-4 net bring-up.
//!
//! ## Reference
//!
//! Linux `drivers/net/ethernet/atheros/atl1c/atl1c_hw.h` +
//! `atl1c_hw.c` + `atl1c_main.c` (GPL-2.0). NARF is GPL-2.0-or-later
//! since 2026-05-20 so direct register adaptation is in-license.
//!
//! ### Register surface (subset used here)
//!
//! | offset | name              | description                              |
//! |--------|-------------------|------------------------------------------|
//! | 0x1400 | MASTER_CTRL       | Master reset, clock select               |
//! | 0x140C | GPHY_CTRL         | PHY control — hibernate, reset, IDDQ     |
//! | 0x1480 | MAC_CTRL          | MAC config — RX/TX enable, duplex, FC    |
//! | 0x14A0 | WOL_CTRL          | Wake-on-LAN control + status (#792)      |
//! | 0x1488 | MAC_STA_ADDR_HI   | Station address high 16 bits             |
//! | 0x148C | MAC_STA_ADDR_LO   | Station address low 32 bits              |
//! | 0x1414 | MDIO_CTRL         | MII PHY register access                  |
//! | 0x144C | TWSI_CTRL         | EEPROM I2C bus control                   |
//! | 0x15F8 | TPD_RING_HEAD     | TX (Packet-Descriptor) ring base lo32    |
//! | 0x15D0 | RFD_RING_HEAD     | RFD (free-buffer) ring base lo32         |
//! | 0x15F0 | RRS_RING_HEAD     | RRS (return-status) ring base lo32       |
//! | 0x1600 | IMR               | Interrupt Mask                           |
//! | 0x1604 | ISR               | Interrupt Status                         |
//!
//! ### Ring design
//!
//! `atl1c` uses a **split-RX** design that's unusual for cheap-NIC
//! silicon: the host posts free buffers via the RFD ring; the NIC
//! reports completed frames via the RRS ring (which references back
//! into the RFD slot). The TX side is a single TPD ring.
//!
//! Stage-2 bring-up here implements TPD (TX) + RFD + RRS (RX) and an
//! IRQ-mask + ISR write-1-clear pattern. EEPROM read for the
//! permanent MAC mirrors `atl1c_get_permanent_address` (TWSI CMD =
//! 0x1, polled until DONE bit clears).

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_driver_macros::barrier::{dma_rmb, dma_wmb};
use narf_driver_runtime::{
    map_bar, BusDevice, BusDeviceCap, Cap, DmaBuffer, DomainId, Lock as IrqSafeSpinLock,
    MmioRegion, Write,
};
use narf_ipc::{channel, Consumer, Producer};
use narf_net::{Frame, RX_RING_N, TX_RING_N};

// ── PCI ids ─────────────────────────────────────────────────────────

/// Vendor: Atheros Communications (Attansic legacy ids share this).
pub const ATL_VENDOR: u16 = 0x1969;

/// L1c — AR8131 Gigabit (PCIe).
pub const ATL_DEV_AR8131: u16 = 0x1063;
/// L2c — AR8132 Fast Ethernet (PCIe).
pub const ATL_DEV_AR8132: u16 = 0x1062;
/// L1d — AR8151 v2.
pub const ATL_DEV_AR8151_V2: u16 = 0x1083;
/// L1d — AR8151 (rev 1).
pub const ATL_DEV_AR8151: u16 = 0x1090;
/// L2c — AR8152.
pub const ATL_DEV_AR8152: u16 = 0x1091;
/// L1e — AR8161 Gigabit.
pub const ATL_DEV_AR8161: u16 = 0x2060;
/// L2e — AR8162 Fast Ethernet.
pub const ATL_DEV_AR8162: u16 = 0x2062;
/// L1f — AR8171 Gigabit (newer revision).
pub const ATL_DEV_AR8171: u16 = 0x10A1;

/// Full PCI match table. Mirrors the subset of Linux's
/// `atl1c_pci_tbl[]` that ships on consumer laptops.
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    ATL_DEV_AR8131,
    ATL_DEV_AR8132,
    ATL_DEV_AR8151_V2,
    ATL_DEV_AR8151,
    ATL_DEV_AR8152,
    ATL_DEV_AR8161,
    ATL_DEV_AR8162,
    ATL_DEV_AR8171,
];

// ── Register offsets (atl1c_hw.h) ───────────────────────────────────

const REG_MASTER_CTRL: u64 = 0x1400;
const REG_MDIO_CTRL: u64 = 0x1414;
const REG_TWSI_CTRL: u64 = 0x144C;
const REG_MAC_CTRL: u64 = 0x1480;
const REG_MAC_STA_ADDR_HI: u64 = 0x1488;
const REG_MAC_STA_ADDR_LO: u64 = 0x148C;
const REG_RFD_RING_HEAD: u64 = 0x15D0;
const REG_RFD_RING_HEAD_HI: u64 = 0x15D4;
const REG_RFD_BUFFER_SIZE: u64 = 0x15D8;
const REG_RRS_RING_HEAD: u64 = 0x15F0;
const REG_TPD_RING_HEAD: u64 = 0x15F8;
const REG_TPD_RING_HEAD_HI: u64 = 0x15FC;
const REG_RING_COUNT: u64 = 0x1600;
const REG_IMR: u64 = 0x1604;
const REG_ISR: u64 = 0x1608;

// ── MASTER_CTRL bits ────────────────────────────────────────────────

/// Bit 0: software master reset — self-clearing after the chip
/// finishes re-arming its internal FIFOs. Mirrors
/// `MASTER_CTRL_SOFT_RST` in `atl1c_hw.h`.
pub const MASTER_CTRL_SOFT_RST: u32 = 1 << 0;
/// Bit 12: MTimer enable. Stage-2 leaves this off (drives the on-die
/// hardware coalesce timer); polled / IRQ pumps don't need it.
pub const MASTER_CTRL_MTIMER_EN: u32 = 1 << 12;

// ── MAC_CTRL bits ───────────────────────────────────────────────────

pub const MAC_CTRL_TX_EN: u32 = 1 << 0;
pub const MAC_CTRL_RX_EN: u32 = 1 << 1;
pub const MAC_CTRL_TX_FLOW: u32 = 1 << 2;
pub const MAC_CTRL_RX_FLOW: u32 = 1 << 3;
pub const MAC_CTRL_LOOPBACK: u32 = 1 << 4;
pub const MAC_CTRL_DUPLEX: u32 = 1 << 5;
pub const MAC_CTRL_ADD_CRC: u32 = 1 << 6;
pub const MAC_CTRL_PAD: u32 = 1 << 7;
/// Speed select: bits[21:20] = 0b10 → 1000 Mbit, 0b01 → 100 Mbit.
pub const MAC_CTRL_SPEED_SHIFT: u32 = 20;
pub const MAC_CTRL_SPEED_1000: u32 = 0b10 << MAC_CTRL_SPEED_SHIFT;
pub const MAC_CTRL_SPEED_100: u32 = 0b01 << MAC_CTRL_SPEED_SHIFT;
pub const MAC_CTRL_BC_EN: u32 = 1 << 26;
pub const MAC_CTRL_MC_EN: u32 = 1 << 25;
pub const MAC_CTRL_PROMIS_EN: u32 = 1 << 15;

// ── MDIO_CTRL bits (PHY access) ─────────────────────────────────────

/// Bits[15:0] = data.
/// Bits[20:16] = register address (Clause 22).
/// Bit 21 = read=1 / write=0 in `atl1c` notation.
/// Bit 30 = start command.
/// Bit 31 = busy (clears when access completes).
pub const MDIO_DATA_MASK: u32 = 0xFFFF;
pub const MDIO_REG_SHIFT: u32 = 16;
pub const MDIO_OP_READ: u32 = 1 << 21;
pub const MDIO_START: u32 = 1 << 30;
pub const MDIO_BUSY: u32 = 1 << 31;

/// MII Clause-22 standard register addresses (same as `rtl_phy`).
pub const MII_BMCR: u8 = 0x00;
pub const MII_BMSR: u8 = 0x01;

/// BMSR.LINK_STATUS — bit 2 (sticky-low; read twice for a current
/// reading per IEEE 802.3 §22.2.4.2).
pub const BMSR_LINK_STATUS: u16 = 1 << 2;
/// BMSR.AUTONEG_COMPLETE — bit 5.
pub const BMSR_AUTONEG_COMPLETE: u16 = 1 << 5;

// ── TWSI / EEPROM bits ──────────────────────────────────────────────

/// SW LD START — kicks the on-die EEPROM loader at the address in
/// bits[15:8]. Self-clears when done. Mirrors `TWSI_CTRL_LD_START` in
/// `atl1c_hw.h`.
pub const TWSI_CTRL_LD_START: u32 = 1 << 11;
pub const TWSI_CTRL_LD_SLV_ADDR_SHIFT: u32 = 8;
pub const TWSI_CTRL_LD_SLV_ADDR_MASK: u32 = 0x07 << TWSI_CTRL_LD_SLV_ADDR_SHIFT;
/// Bit indicating SW loader is currently active.
pub const TWSI_CTRL_LD_EXIST: u32 = 1 << 23;

// ── IMR / ISR bits ──────────────────────────────────────────────────

pub const INT_SMB: u32 = 1 << 0;
pub const INT_TX_PKT: u32 = 1 << 1;
pub const INT_RX_PKT0: u32 = 1 << 2;
pub const INT_TX_DMA: u32 = 1 << 3;
pub const INT_RX_DMA: u32 = 1 << 4;
pub const INT_GPHY: u32 = 1 << 7;
pub const INT_PHY_LINKDOWN: u32 = 1 << 8;
pub const INT_PCIE_LNKDOWN: u32 = 1 << 30;
pub const INT_DIS_INT: u32 = 1 << 31;

/// Default IRQ mask used by Stage-2 RX/TX pumps.
pub const fn default_intr_mask() -> u32 {
    INT_TX_PKT | INT_RX_PKT0 | INT_GPHY | INT_PHY_LINKDOWN
}

// ── Suspend / resume register plans (issue #793) ────────────────────

/// Suspend / resume register plans over a minimal bank so fixtures
/// drive the exact program against a fake bank (end-to-end register
/// writes, no silicon) while the live path runs it against BAR0 via
/// [`MmioBank`]. Same shape as e1000's inline `pm` module.
///
/// * Suspend: mask interrupts (IMR = 0), acknowledge pending causes
///   (ISR = all-ones, write-1-to-clear — the same pair bring-up
///   writes), then stop the MAC by clearing MAC_CTRL TX_EN|RX_EN,
///   preserving the flow-control / duplex / speed / broadcast bits.
///   After it the PCI layer may put the function into D3.
/// * Start, at bring-up and on resume: program the ring bases, counts
///   and buffer size, then the MAC with TX and RX on, and leave the
///   interrupts masked: `enable_irqs` is never called (the driver runs
///   polled), so arming them here would arm interrupts no handler is
///   wired to.
///
/// PHY: no PHY power-down of its own; the driver's live resume (issue
/// #792) restarts autoneg via `write_phy`, the tree's MDIO write path.
mod pm {
    use super::{default_mac_ctrl_value, RFD_RING_LEN, RX_BUF_LEN, TPD_RING_LEN};
    use super::{MAC_CTRL_RX_EN, MAC_CTRL_TX_EN};
    use super::{REG_IMR, REG_ISR, REG_MAC_CTRL};
    use super::{REG_RFD_BUFFER_SIZE, REG_RFD_RING_HEAD, REG_RFD_RING_HEAD_HI, REG_RING_COUNT};
    use super::{REG_RRS_RING_HEAD, REG_TPD_RING_HEAD, REG_TPD_RING_HEAD_HI};
    use narf_bus::MmioRegion;

    /// DMA addresses of the three rings.
    #[derive(Copy, Clone, Debug)]
    pub struct RingBases {
        pub tpd: u64,
        pub rfd: u64,
        pub rrs: u64,
    }

    /// Minimal register-bank abstraction so the register
    /// conversation can be exercised against a fake bank in
    /// fixtures and against real MMIO in the driver via
    /// [`MmioBank`].
    pub trait RegBank {
        fn read32(&self, offset: u64) -> u32;
        fn write32(&self, offset: u64, value: u32);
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
    }

    /// Suspend register program: mask interrupts, acknowledge
    /// pending causes, stop the MAC.
    pub fn suspend_plan(bank: &impl RegBank) {
        bank.write32(REG_IMR, 0);
        bank.write32(REG_ISR, 0xFFFF_FFFF);
        let mac_ctrl = bank.read32(REG_MAC_CTRL);
        bank.write32(REG_MAC_CTRL, mac_ctrl & !(MAC_CTRL_TX_EN | MAC_CTRL_RX_EN));
    }

    /// Start register program after a reset. The low 32 bits of a ring
    /// base land at the *HEAD offset; the high 32 bits at HEAD_HI. The
    /// chip's high-32 of the RFD/RRS bases is shared (a single common
    /// DMA window).
    ///
    /// MAC config: enable TX + RX, accept broadcast + multicast, append
    /// CRC + pad shorts, default to 1G FD. The chip handles MAC-PHY
    /// speed switch autonomously on the AR8131 family.
    pub fn start_plan(bank: &impl RegBank, rings: RingBases) {
        bank.write32(REG_TPD_RING_HEAD, rings.tpd as u32);
        bank.write32(REG_TPD_RING_HEAD_HI, (rings.tpd >> 32) as u32);
        bank.write32(REG_RFD_RING_HEAD, rings.rfd as u32);
        bank.write32(REG_RFD_RING_HEAD_HI, (rings.rfd >> 32) as u32);
        bank.write32(REG_RRS_RING_HEAD, rings.rrs as u32);
        // Ring depth — packed: bits[31:16] = RFD len, bits[15:0] = TPD len.
        let counts = ((RFD_RING_LEN as u32) << 16) | (TPD_RING_LEN as u32);
        bank.write32(REG_RING_COUNT, counts);
        // Per-slot RX buffer size (no per-descriptor field on this chip).
        bank.write32(REG_RFD_BUFFER_SIZE, RX_BUF_LEN as u32);
        bank.write32(REG_MAC_CTRL, default_mac_ctrl_value());
        // Mask all IRQs at IMR for now; write-1-clear ISR.
        bank.write32(REG_IMR, 0);
        bank.write32(REG_ISR, 0xFFFF_FFFF);
    }

    #[cfg(any(test, feature = "builtin"))]
    mod tests {
        use super::*;
        use narf_kernel_test::{kernel_test_in, TestResult};

        /// In-memory register bank for the PM fixtures: 8 KiB of
        /// BAR0 window, covering MAC_CTRL (0x1480), IMR (0x1604)
        /// and ISR (0x1608).
        struct FakeBank {
            regs: core::cell::RefCell<alloc::vec::Vec<u32>>,
        }

        impl FakeBank {
            fn new() -> Self {
                Self {
                    regs: core::cell::RefCell::new(alloc::vec![0u32; 0x2000 / 4]),
                }
            }
            fn get(&self, offset: u64) -> u32 {
                *self.regs.borrow().get((offset / 4) as usize).unwrap_or(&0)
            }
        }

        impl RegBank for FakeBank {
            fn read32(&self, offset: u64) -> u32 {
                self.get(offset)
            }
            fn write32(&self, offset: u64, value: u32) {
                if let Some(slot) = self.regs.borrow_mut().get_mut((offset / 4) as usize) {
                    *slot = value;
                }
            }
        }

        fn smoke_atl_pm_suspend_stops_mac() -> TestResult {
            let bank = FakeBank::new();
            // Bring-up state: MAC on, interrupts armed.
            bank.write32(
                REG_MAC_CTRL,
                MAC_CTRL_TX_EN | MAC_CTRL_RX_EN | super::super::MAC_CTRL_DUPLEX,
            );
            bank.write32(REG_IMR, super::super::default_intr_mask());
            suspend_plan(&bank);
            if bank.read32(REG_MAC_CTRL) & (MAC_CTRL_TX_EN | MAC_CTRL_RX_EN) != 0 {
                return TestResult::Fail("atl suspend did not stop the MAC");
            }
            // Flow/duplex bits survive the EN clear.
            if bank.read32(REG_MAC_CTRL) & super::super::MAC_CTRL_DUPLEX == 0 {
                return TestResult::Fail("atl suspend clobbered MAC_CTRL config bits");
            }
            if bank.read32(REG_IMR) != 0 || bank.read32(REG_ISR) != 0xFFFF_FFFF {
                return TestResult::Fail("atl suspend did not mask/ack interrupts");
            }
            TestResult::Pass
        }
        kernel_test_in!("drivers/net/atheros", smoke_atl_pm_suspend_stops_mac);

        fn smoke_atl_pm_start_after_reset() -> TestResult {
            // Every register is at its reset value, as after D3.
            let bank = FakeBank::new();
            let rings = RingBases {
                tpd: 0x1_2345_0000,
                rfd: 0x1_2346_0000,
                rrs: 0x1_2347_0000,
            };
            start_plan(&bank, rings);
            if bank.get(REG_TPD_RING_HEAD) != 0x2345_0000
                || bank.get(REG_TPD_RING_HEAD_HI) != 1
                || bank.get(REG_RFD_RING_HEAD) != 0x2346_0000
                || bank.get(REG_RFD_RING_HEAD_HI) != 1
                || bank.get(REG_RRS_RING_HEAD) != 0x2347_0000
            {
                return TestResult::Fail("atl start left a ring base unprogrammed");
            }
            if bank.get(REG_RING_COUNT) != ((RFD_RING_LEN << 16) | TPD_RING_LEN) as u32
                || bank.get(REG_RFD_BUFFER_SIZE) != RX_BUF_LEN as u32
            {
                return TestResult::Fail("atl start left the ring sizes unprogrammed");
            }
            if bank.get(REG_MAC_CTRL) != default_mac_ctrl_value() {
                return TestResult::Fail("atl start did not enable the MAC");
            }
            // Polled device: the mask stays clear.
            if bank.get(REG_IMR) != 0 {
                return TestResult::Fail("atl start armed interrupts on a polled device");
            }
            TestResult::Pass
        }
        kernel_test_in!("drivers/net/atheros", smoke_atl_pm_start_after_reset);
    }
}

// ── Descriptor in-memory shapes ─────────────────────────────────────

/// TX packet descriptor (TPD) — 16 bytes. Per `atl1c_main.c`'s
/// `struct atl1c_tpd_desc`, the first u32 carries length + control
/// flags; the next two carry the 64-bit buffer address; the last
/// u32 carries VLAN tags + extended flags. Stage-2 only uses the
/// length + EOP/SOP + OWN bits.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
struct Tpd {
    /// Bits[15:0] = buffer length.
    /// Bit 16 = SOP (start of packet).
    /// Bit 17 = EOP (end of packet).
    /// Bit 31 = OWN (host-owned=0, NIC-owned=1).
    word0: u32,
    /// VLAN + checksum-offload flags. Stage-2 leaves zero.
    word1: u32,
    addr_lo: u32,
    addr_hi: u32,
}
const _: () = assert!(core::mem::size_of::<Tpd>() == 16);

/// RFD (free-buffer) descriptor — 8 bytes. Host posts the physical
/// address of a 2 KiB buffer; the NIC drains DMA into it and reports
/// completion via the matching RRS slot. Per `atl1c_main.c`'s
/// `struct atl1c_rx_free_desc`.
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default)]
struct Rfd {
    addr_lo: u32,
    addr_hi: u32,
}
const _: () = assert!(core::mem::size_of::<Rfd>() == 8);

/// RRS (return-status) descriptor — 16 bytes. Per
/// `struct atl1c_recv_ret_status`:
///   word0: hash low
///   word1: hash high
///   word2: bits[31] OWN, bits[19:0] frame length, bits[27:20] = RFD slot
///   word3: per-frame status (error / vlan / csum)
/// Stage-2 only consults `word2`'s OWN + length + RFD-slot fields.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
struct Rrs {
    word0: u32,
    word1: u32,
    word2: u32,
    word3: u32,
}
const _: () = assert!(core::mem::size_of::<Rrs>() == 16);

/// RRS.word2 bit layout.
pub const RRS_OWN: u32 = 1 << 31;
/// Frame length lives in bits[19:0].
pub const RRS_LEN_MASK: u32 = 0x000F_FFFF;
/// RFD index lives in bits[27:20].
pub const RRS_RFD_INDEX_SHIFT: u32 = 20;
pub const RRS_RFD_INDEX_MASK: u32 = 0xFF << RRS_RFD_INDEX_SHIFT;

/// TPD.word0 bit layout.
pub const TPD_LEN_MASK: u32 = 0xFFFF;
pub const TPD_SOP: u32 = 1 << 16;
pub const TPD_EOP: u32 = 1 << 17;
pub const TPD_OWN: u32 = 1 << 31;

// ── Sizing constants ────────────────────────────────────────────────

/// TX ring depth. atl1c caps each ring at 1024; 256 is plenty for
/// Stage-2 and matches the r8169 sizing.
pub const TPD_RING_LEN: usize = 256;
/// RFD ring length. atl1c requires RFD count == RRS count.
pub const RFD_RING_LEN: usize = 256;
/// RRS ring length — paired with RFD 1:1.
pub const RRS_RING_LEN: usize = 256;

/// RX buffer size — 2 KiB per slot, programmed into REG_RFD_BUFFER_SIZE.
pub const RX_BUF_LEN: usize = 2048;

const TPD_RING_BYTES: usize = TPD_RING_LEN * 16;
const RFD_RING_BYTES: usize = RFD_RING_LEN * 8;
const RRS_RING_BYTES: usize = RRS_RING_LEN * 16;

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    BarMapFailed,
    NoMemory,
    ResetTimeout,
    FrameTooLong,
    TxRingFull,
    TxTimeout,
    EepromTimeout,
    /// `set_wol` asked for a wake filter this family cannot arm.
    WolUnsupported,
    /// The datapath was used while the device is suspended.
    /// The device is suspended for system suspend (issue #793):
    /// the datapath gates refuse TX and RX while suspended.
    Suspended,
}

// ── Driver state ────────────────────────────────────────────────────

/// A live AR81xx (atl1c) controller. Holds the MMIO mapping, the
/// TPD + RFD + RRS rings, and the RX buffer pool.
pub struct AtlNic {
    mmio: MmioRegion,
    tpd_ring: DmaBuffer,
    tpd_pool: alloc::vec::Vec<DmaBuffer>,
    tpd_head: IrqSafeSpinLock<u32>,
    rfd_ring: DmaBuffer,
    rfd_pool: alloc::vec::Vec<DmaBuffer>,
    rrs_ring: DmaBuffer,
    rrs_head: IrqSafeSpinLock<u32>,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub speed_1000: bool,
    pub duplex_full: bool,
    /// WoL filters the suspend sequence will arm (issue #792).
    wol_filters: IrqSafeSpinLock<crate::wol::WolFilters>,
    /// `MII_ADVERTISE` and `MII_CTRL1000` from before the link was slowed
    /// down for a sleep with Wake-on-LAN; `resume` writes them back.
    slowed_from: IrqSafeSpinLock<Option<(u16, u16)>>,
    /// True while the device is suspended (datapath gate).
    suspended: AtomicBool,
    /// Keeps the receive pump off the device while `suspend`, `resume` and
    /// the like reprogram it, on whatever CPUs the two run.
    poll_gate: narf_net::napi::PollGate,
    /// AR8161 (`0x2060`) at revision `0xc1`: magic-packet arming
    /// must also enable the pattern matcher (Linux `atl1c_hw.c`:
    /// `nic_type == athr_l2c_b && revision_id == L2CB_V11`).
    is_l2cb_v11: bool,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #795): two
    /// `AtlNic`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `ATHEROS_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,

    // IPC integration
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: every mutable field is either confined to the driver thread that
// owns the device or guarded by an `IrqSafeSpinLock` / `AtomicBool`;
// `MmioRegion` and the `DmaBuffer` rings are raw device-memory handles
// with no thread affinity, so moving an `AtlNic` between threads is sound.
unsafe impl Send for AtlNic {}
// SAFETY: all interior mutability (ring heads, IPC endpoints, WoL
// filters, suspended flag) is behind `IrqSafeSpinLock` / `AtomicBool`;
// the remaining fields are read-only after `bring_up`, so `&AtlNic`
// can be shared across threads without data races.
unsafe impl Sync for AtlNic {}

impl core::fmt::Debug for AtlNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AtlNic")
            .field("mac", &self.mac)
            .field("link_up", &self.link_up)
            .field("speed_1000", &self.speed_1000)
            .field("duplex_full", &self.duplex_full)
            .finish_non_exhaustive()
    }
}

impl AtlNic {
    /// Bring up the controller. Sequence mirrors
    /// `atl1c_reset_mac` + `atl1c_configure` in Linux's `atl1c_main.c`:
    /// 1. Software master reset; poll `MASTER_CTRL_SOFT_RST` low.
    /// 2. Read MAC from `MAC_STA_ADDR_{HI,LO}` (loaded from EEPROM
    ///    by the chip's on-die loader at power-on).
    /// 3. Allocate + program TPD / RFD / RRS rings.
    /// 4. Enable MAC (RX + TX, broadcast / multicast accept).
    /// 5. Snapshot PHY BMSR for link state.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, NicError> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| NicError::NoMemory)?;

        // BAR0 carries the operational register block.
        // SAFETY: caller-asserted exclusive ownership.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| NicError::BarMapFailed)?;

        // PCI revision id for the L2CB pattern quirk: config offset
        // 0x08 holds the revision in its low byte (Linux
        // `hw->revision_id`). A device that has fallen off the bus
        // reads all-ones; 0xFF is not the quirk revision, so the
        // quirk stays off either way.
        let device_id = device.id.device;
        let revision = narf_bus::pci::read_config32(cap, device, 0x08)
            .map(|v| (v & 0xFF) as u8)
            .unwrap_or(0xFF);
        let is_l2cb_v11 = device_id == ATL_DEV_AR8161 && revision == crate::wol::L2CB_V11_REV;

        // 1. Software reset. Linux pulls `MASTER_CTRL_SOFT_RST` and
        //    waits up to ~50 µs (`AT_HW_MAX_IDLE_DELAY = 10` * 50 µs);
        //    we use the responsive_spin_until pump with a 100 ms cap.
        Self::soft_reset(&mmio)?;

        // 2. Read MAC station address. The chip's loader populates
        //    these registers from EEPROM during PCIe bring-up;
        //    `atl1c_get_permanent_address` reads them directly with
        //    no further action needed (TWSI dance is only required
        //    when the loader is disabled; we assume EEPROM-present).
        // SAFETY: same.
        let hi = unsafe { mmio.read32(REG_MAC_STA_ADDR_HI) };
        // SAFETY: same.
        let lo = unsafe { mmio.read32(REG_MAC_STA_ADDR_LO) };
        let mac = [
            ((hi >> 8) & 0xFF) as u8,
            (hi & 0xFF) as u8,
            ((lo >> 24) & 0xFF) as u8,
            ((lo >> 16) & 0xFF) as u8,
            ((lo >> 8) & 0xFF) as u8,
            (lo & 0xFF) as u8,
        ];

        // 3. Allocate rings + RX buffer pool. `alloc_coherent` returns
        //    zeroed pages — every TPD/RRS descriptor starts host-owned
        //    (OWN=0), which is what we want until we publish work /
        //    until the NIC fills an RRS slot.
        let tpd_ring = dma_device
            .alloc_coherent(TPD_RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let rfd_ring = dma_device
            .alloc_coherent(RFD_RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let rrs_ring = dma_device
            .alloc_coherent(RRS_RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;

        let mut tpd_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(TPD_RING_LEN);
        for _ in 0..TPD_RING_LEN {
            tpd_pool.push(
                dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }
        let mut rfd_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RFD_RING_LEN);
        for _ in 0..RFD_RING_LEN {
            rfd_pool.push(
                dma_device
                    .alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }

        // 4a. Pre-fill RFD ring: each slot points at its pooled
        //     buffer. NIC consumes the RFD ring left-to-right; the
        //     RRS ring reports back which RFD slot was used.
        let rfd_phys = rfd_ring.dma_addr().raw();
        for (i, buf) in rfd_pool.iter().enumerate() {
            let buf_phys = buf.dma_addr().raw();
            let d = Rfd {
                addr_lo: buf_phys as u32,
                addr_hi: (buf_phys >> 32) as u32,
            };
            // SAFETY: `rfd_phys` is the identity-mapped base of the freshly
            // allocated RFD ring; `i < RFD_RING_LEN` (loop bound) so the slot
            // at `rfd_phys + i*8` lies within the ring's mapped 8-byte stride.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe {
                core::ptr::write_volatile(
                    (rfd_ring).cpu_mut_ptr_at::<Rfd>(
                        (rfd_phys + (i * 8) as u64) - (rfd_ring).dma_addr().raw(),
                    ),
                    d,
                );
            }
        }

        // 4b - 6. Ring bases and sizes, the MAC, and the interrupts masked.
        pm::start_plan(
            &pm::MmioBank::new(&mmio),
            pm::RingBases {
                tpd: tpd_ring.dma_addr().raw(),
                rfd: rfd_phys,
                rrs: rrs_ring.dma_addr().raw(),
            },
        );

        // 7. PHY snapshot — read BMSR. IEEE 802.3 §22.2.4.2 says the
        //    LinkStatus bit is *latched low* so the first read after
        //    a reset may report no link even on a live cable; we
        //    capture whatever the PHY currently says and let the
        //    link-watch path re-poll.
        // SAFETY: `mmio` is the BAR0 mapping this `bring_up` owns exclusively
        // (per its `# Safety` contract), satisfying `read_phy`'s requirement
        // that the caller own the device's MMIO BAR.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let bmsr = unsafe { read_phy(&mmio, MII_BMSR) }.unwrap_or(0);
        let link_up = bmsr & BMSR_LINK_STATUS != 0;
        let an_complete = bmsr & BMSR_AUTONEG_COMPLETE != 0;

        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

        let atl = TcbArc::new(Self {
            mmio,
            tpd_ring,
            tpd_pool,
            tpd_head: IrqSafeSpinLock::new(0),
            rfd_ring,
            rfd_pool,
            rrs_ring,
            rrs_head: IrqSafeSpinLock::new(0),
            mac,
            link_up,
            speed_1000: an_complete,
            duplex_full: true,
            wol_filters: IrqSafeSpinLock::new(crate::wol::WolFilters::default()),
            slowed_from: IrqSafeSpinLock::new(None),
            suspended: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            is_l2cb_v11,
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });

        // Spawn the device's only pump pair — probe spawns none, so the
        // pair fed here is the pair whose halves occupy the ring slots.
        spawn_pumps(atl.clone(), rx_prod, tx_cons);

        // Return the `Arc` directly: unwrapping it back to `Self`
        // (the old `Arc::try_unwrap` tail) always failed — the pump
        // tasks above hold clones, so the refcount is above 1 and
        // probe could never bind even the first NIC. e1000's
        // bring_up documents the same trap (e1000.rs, bring_up
        // step 9 comment).
        Ok(atl)
    }

    /// Transmit a single Ethernet frame. Polled completion.
    pub fn transmit(&self, frame: &[u8]) -> Result<(), NicError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        if frame.is_empty() || frame.len() > 1518 {
            return Err(NicError::FrameTooLong);
        }
        let mut head_g = self.tpd_head.lock();
        let slot = (*head_g) as usize % TPD_RING_LEN;
        let buf_phys = self.tpd_pool[slot].dma_addr().raw();

        // SAFETY: identity-mapped DMA buffer; bounds-checked above.
        unsafe {
            for (i, b) in frame.iter().enumerate() {
                core::ptr::write_volatile(self.tpd_pool[slot].cpu_mut_ptr_at::<u8>(i as u64), *b);
            }
        }

        let ring_phys = self.tpd_ring.dma_addr().raw();
        let desc_addr = ring_phys + (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring; slot < TPD_RING_LEN.
        let cur = unsafe {
            core::ptr::read_volatile(
                (self.tpd_ring).cpu_ptr_at::<u32>((desc_addr) - (self.tpd_ring).dma_addr().raw()),
            )
        };
        if cur & TPD_OWN != 0 {
            return Err(NicError::TxRingFull);
        }

        let w0 = (frame.len() as u32 & TPD_LEN_MASK) | TPD_SOP | TPD_EOP | TPD_OWN;
        let d = Tpd {
            word0: w0,
            word1: 0,
            addr_lo: buf_phys as u32,
            addr_hi: (buf_phys >> 32) as u32,
        };
        // Publish addr/vlan first, then OWN — same fence discipline
        // as the r8169 path.
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            core::ptr::write_volatile(
                (self.tpd_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 4) - (self.tpd_ring).dma_addr().raw()),
                d.word1,
            );
            core::ptr::write_volatile(
                (self.tpd_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.tpd_ring).dma_addr().raw()),
                d.addr_lo,
            );
            core::ptr::write_volatile(
                (self.tpd_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 12) - (self.tpd_ring).dma_addr().raw()),
                d.addr_hi,
            );
        }
        dma_wmb();
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (self.tpd_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr) - (self.tpd_ring).dma_addr().raw()),
                d.word0,
            );
        }
        dma_wmb();

        // Doorbell: bump the TPD producer index via REG_RING_COUNT's
        // upper 16 bits would be wrong — the chip auto-prefetches as
        // soon as OWN flips. No software doorbell needed on this part.

        *head_g = (*head_g + 1) % (TPD_RING_LEN as u32);
        drop(head_g);

        // Poll for OWN → 0. responsive_spin_until ticks sleep_pumps.
        let owned = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { core::ptr::read_volatile((self.tpd_ring).cpu_ptr_at::<u32>((desc_addr) - (self.tpd_ring).dma_addr().raw())) } & TPD_OWN == 0,
            narf_time::Deadline::after_ms(250),
        );
        if !owned {
            return Err(NicError::TxTimeout);
        }
        Ok(())
    }

    /// Drain one received frame from the RRS ring.  Returns `Some` if
    /// a descriptor is ready, `None` if the head is still NIC-owned
    /// — or while the device is suspended.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        if self.suspended.load(Ordering::Acquire) {
            return None;
        }
        let mut head_g = self.rrs_head.lock();
        let slot = (*head_g) as usize % RRS_RING_LEN;
        let ring_phys = self.rrs_ring.dma_addr().raw();
        let desc_addr = ring_phys + (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring.
        let word2 = unsafe {
            core::ptr::read_volatile(
                (self.rrs_ring)
                    .cpu_ptr_at::<u32>((desc_addr + 8) - (self.rrs_ring).dma_addr().raw()),
            )
        };
        // NIC writes OWN=1 when it has populated the slot.
        if word2 & RRS_OWN == 0 {
            return None;
        }
        // Read the buffer only after the status that says it is filled.
        dma_rmb();

        let len = (word2 & RRS_LEN_MASK) as usize;
        let rfd_slot = ((word2 & RRS_RFD_INDEX_MASK) >> RRS_RFD_INDEX_SHIFT) as usize;
        if rfd_slot >= RFD_RING_LEN {
            // Bad descriptor — clear OWN to recycle and skip.
            // SAFETY: same.
            unsafe {
                core::ptr::write_volatile(
                    (self.rrs_ring)
                        .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.rrs_ring).dma_addr().raw()),
                    0,
                );
            }
            *head_g = (*head_g + 1) % (RRS_RING_LEN as u32);
            return None;
        }

        let copy_len = len.min(RX_BUF_LEN);
        let mut out = alloc::vec::Vec::with_capacity(copy_len);
        for i in 0..copy_len {
            // SAFETY: `buf_phys` is the identity-mapped base of this RFD slot's
            // DMA buffer; `i < copy_len <= RX_BUF_LEN`, so each byte read stays
            // within that DMA-coherent allocation. Volatile because the NIC
            // wrote the bytes via DMA.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            out.push(unsafe {
                core::ptr::read_volatile(self.rfd_pool[rfd_slot].cpu_ptr_at::<u8>(i as u64))
            });
        }

        // Rearm: clear OWN on RRS slot — the matching RFD slot
        // remains pre-armed (NIC tracks its own RFD consumer cursor).
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (self.rrs_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.rrs_ring).dma_addr().raw()),
                0,
            );
        }
        dma_wmb();

        *head_g = (*head_g + 1) % (RRS_RING_LEN as u32);
        Some(out)
    }

    /// Enable RX-pkt + TX-pkt IRQs at IMR.
    pub fn enable_irqs(&self) {
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_IMR, default_intr_mask());
        }
    }

    /// Drain + write-1-clear the ISR.
    pub fn ack_isr(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        let s = unsafe { self.mmio.read32(REG_ISR) };
        // SAFETY: same.
        unsafe {
            self.mmio.write32(REG_ISR, s);
        }
        s
    }

    /// Re-evaluate link state by reading BMSR.
    pub fn refresh_link_state(&mut self) -> bool {
        // SAFETY: same.
        let bmsr = unsafe { read_phy(&self.mmio, MII_BMSR) }.unwrap_or(0);
        self.link_up = bmsr & BMSR_LINK_STATUS != 0;
        self.link_up
    }

    /// Live carrier read: the same BMSR sample
    /// [`Self::refresh_link_state`] takes, without the `&mut` store.
    /// The RX pump holds only an `TcbArc<AtlNic>`, so the publication
    /// path (issue #791) samples through this. BMSR's link bit is
    /// sticky-low, so — as at bring-up — the first read latches and
    /// the second is current.
    pub fn live_link_up(&self) -> bool {
        let _ = self.phy_read(MII_BMSR);
        self.phy_read(MII_BMSR)
            .map(|bmsr| bmsr & BMSR_LINK_STATUS != 0)
            .unwrap_or(false)
    }

    /// Read a PHY register over MDIO.
    pub fn phy_read(&self, reg: u8) -> Result<u16, NicError> {
        // SAFETY: identity-mapped MMIO.
        unsafe { read_phy(&self.mmio, reg) }
    }

    /// Write a PHY register over MDIO.
    pub fn phy_write(&self, reg: u8, value: u16) -> Result<(), NicError> {
        // SAFETY: identity-mapped MMIO.
        unsafe { write_phy(&self.mmio, reg, value) }
    }

    // ── Wake-on-LAN (issue #792) ────────────────────────────────────

    /// Set the WoL filters (Linux `atl1c_set_wol` semantics):
    /// `Err(NicError::WolUnsupported)` for a filter this family
    /// cannot arm. The stored filters are what [`Self::suspend`]
    /// arms.
    pub fn set_wol(&self, wolopts: u32) -> Result<(), NicError> {
        let filters =
            crate::wol::wol_filters_from_opts(wolopts).map_err(|_| NicError::WolUnsupported)?;
        *self.wol_filters.lock() = filters;
        Ok(())
    }

    /// Read the WoL surface (Linux `atl1c_get_wol`):
    /// `(supported, wolopts)`.
    pub fn get_wol(&self) -> (u32, u32) {
        (
            crate::wol::wol_supported_opts(),
            crate::wol::wol_opts(*self.wol_filters.lock()),
        )
    }

    /// Current WoL filter set.
    pub fn wol_filters(&self) -> crate::wol::WolFilters {
        *self.wol_filters.lock()
    }

    /// Live wake-status decode from `REG_WOL_CTRL`.
    pub fn wol_status(&self) -> crate::wol::WakeStatus {
        // SAFETY: identity-mapped MMIO.
        let raw = unsafe { self.mmio.read32(crate::wol::REG_WOL_CTRL) };
        crate::wol::WakeStatus { raw }
    }

    /// Renegotiate the PHY down to the lowest mode the link partner
    /// claims (Linux `atl1c_phy_to_ps_link`), and return the
    /// `(speed_1000, duplex_full)` the WoL program should encode.
    /// Best-effort throughout: a failed advertisement write or a
    /// link that never comes back up inside the 10 s window still
    /// yields the LPA-derived target (Linux keeps its `SPEED_0`
    /// fallback in that corner; NARF uses the advertised mode
    /// instead — see `wol::ps_link_target`).
    fn phy_to_ps_link(&self) -> (bool, bool) {
        let link_up = self.live_link_up();
        let lpa = if link_up {
            self.phy_read(crate::wol::MII_LPA).unwrap_or(0)
        } else {
            0
        };
        let target = crate::wol::ps_link_target(link_up, lpa);
        if let Some(adv) = target.advertise {
            if let (Ok(advertise), Ok(ctrl1000)) = (
                self.phy_read(crate::wol::MII_ADVERTISE),
                self.phy_read(crate::wol::MII_CTRL1000),
            ) {
                *self.slowed_from.lock() = Some((advertise, ctrl1000));
                // `atl1c_phy_setup_adv`: none of the slow modes is a gigabit one.
                let _ = self.phy_write(
                    crate::wol::MII_CTRL1000,
                    ctrl1000 & !crate::wol::ADVERTISE_1000_ALL,
                );
            }
            let _ = self.phy_write(crate::wol::MII_ADVERTISE, adv);
            let _ = self.phy_write(
                MII_BMCR,
                crate::wol::BMCR_RESET | crate::wol::BMCR_ANENABLE | crate::wol::BMCR_ANRESTART,
            );
            // Linux polls link up to `AT_SUSPEND_LINK_TIMEOUT` (100)
            // × 100 ms after the restart; the responsive spin ticks
            // the sleep pumps while waiting.
            let _ = narf_scheduler::responsive_spin_until(
                || self.live_link_up(),
                narf_time::Deadline::after_ms(10_000),
            );
        }
        (target.speed_1000, target.duplex_full)
    }

    /// Suspend the device for system sleep (Linux `atl1c_suspend`
    /// order, issue #792): mask IRQs, stop the datapath gate,
    /// renegotiate the PHY down to the lowest partner mode when WoL
    /// is armed (`atl1c_phy_to_ps_link`), run the power-saving
    /// program (`atl1c_power_saving`), and publish link down.
    /// Idempotent: a second suspend is a no-op success. The bus layer
    /// arms PME, as [`crate::wake::WolControl`] marked the function as
    /// one that may wake; this programs only the device-side wake
    /// filtering.
    ///
    /// Issue #793: the `pm::suspend_plan` runs first — it masks
    /// IMR, acknowledges pending interrupt causes (ISR), and clears
    /// the MAC_CTRL TX/RX_EN bits. The power-saving program below
    /// re-reads the live MAC word and drops those bits itself, so
    /// the plan's MAC effect is subsumed; the plan stays live
    /// because its ISR acknowledge is the one place that write
    /// happens.
    pub fn suspend(&self) -> Result<(), NicError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        pm::suspend_plan(&pm::MmioBank::new(&self.mmio));
        let wufc = self.wol_filters.lock().to_wufc();
        let (speed_1000, duplex_full) = if wufc != 0 {
            self.phy_to_ps_link()
        } else {
            (self.speed_1000, self.duplex_full)
        };
        // SAFETY: identity-mapped MMIO.
        let (master, mac, gphy) = unsafe {
            (
                self.mmio.read32(crate::wol::REG_MASTER_CTRL),
                self.mmio.read32(crate::wol::REG_MAC_CTRL),
                self.mmio.read32(crate::wol::REG_GPHY_CTRL),
            )
        };
        let program = crate::wol::power_saving_program(
            master,
            mac,
            gphy,
            wufc,
            speed_1000,
            duplex_full,
            self.is_l2cb_v11,
        );
        if wufc != 0 {
            // PHY-side wake setup, before the MMIO writes (Linux
            // order): link-change arms the PHY interrupt; either
            // way a pending PHY interrupt is cleared. Best-effort
            // — Linux only logs a failed `MII_IER` write.
            if crate::wol::phy_wake_setup(wufc) {
                let _ = self.phy_write(crate::wol::MII_IER, crate::wol::IER_LINK_UP);
            }
            let _ = self.phy_read(crate::wol::MII_ISR);
        }
        let mut bank = crate::wol::MmioRegBank(&self.mmio);
        crate::wol::apply_power_saving(&mut bank, &program);
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// The software reset, with a limit of 100 ms.
    fn soft_reset(mmio: &MmioRegion) -> Result<(), NicError> {
        // SAFETY: identity-mapped MMIO of this driver's function.
        unsafe {
            mmio.write32(REG_MASTER_CTRL, MASTER_CTRL_SOFT_RST);
        }
        let cleared = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(REG_MASTER_CTRL) } & MASTER_CTRL_SOFT_RST == 0,
            narf_time::Deadline::after_ms(100),
        );
        if cleared {
            Ok(())
        } else {
            Err(NicError::ResetTimeout)
        }
    }

    /// Resume a suspended device (Linux `atl1c_resume`, issue #792):
    /// the function comes out of D3 and may have lost every register,
    /// so clear WOL_CTRL, reset the MAC, and program the station
    /// address, the emptied rings and the MAC again (`reset_mac`,
    /// `atl1c_up`), then restart PHY autoneg and republish link.
    /// Resuming a running device is a no-op success. A MAC that does
    /// not come out of its reset stays suspended.
    pub fn resume(&self) -> Result<(), NicError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.write32(crate::wol::REG_WOL_CTRL, 0) };
        Self::soft_reset(&self.mmio)?;
        let m = self.mac;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(
                REG_MAC_STA_ADDR_HI,
                u32::from(u16::from_be_bytes([m[0], m[1]])),
            );
            self.mmio.write32(
                REG_MAC_STA_ADDR_LO,
                u32::from_be_bytes([m[2], m[3], m[4], m[5]]),
            );
        }
        // Nothing the reset dropped may look posted or received. The
        // receive buffers are all still in the RFD ring.
        {
            let mut tpd_head = self.tpd_head.lock();
            let mut rrs_head = self.rrs_head.lock();
            for (ring, len) in [
                (&self.tpd_ring, TPD_RING_BYTES),
                (&self.rrs_ring, RRS_RING_BYTES),
            ] {
                // SAFETY: coherent DMA ring of exactly `len` bytes, which the
                // device no longer reads.
                unsafe { core::ptr::write_bytes(ring.cpu_mut_ptr_at::<u8>(0), 0, len) };
            }
            *tpd_head = 0;
            *rrs_head = 0;
        }
        dma_wmb();
        pm::start_plan(
            &pm::MmioBank::new(&self.mmio),
            pm::RingBases {
                tpd: self.tpd_ring.dma_addr().raw(),
                rfd: self.rfd_ring.dma_addr().raw(),
                rrs: self.rrs_ring.dma_addr().raw(),
            },
        );
        // `atl1c_phy_reset`: the sleep powered the PHY down or left it
        // hibernating, and D3hot may have kept it that way.
        // SAFETY: identity-mapped MMIO.
        let gphy = unsafe { self.mmio.read32(crate::wol::REG_GPHY_CTRL) };
        let (hold, release) = crate::wol::phy_reset_words(gphy);
        // SAFETY: as above.
        unsafe { self.mmio.write32(crate::wol::REG_GPHY_CTRL, hold) };
        delay_us(10);
        // SAFETY: as above.
        unsafe { self.mmio.write32(crate::wol::REG_GPHY_CTRL, release) };
        delay_us(crate::wol::PHY_RESET_WAIT_US);
        // `atl1c_phy_setup_adv`: the modes from before the slow link.
        let slowed_from = self.slowed_from.lock().take();
        if let Some((advertise, ctrl1000)) = slowed_from {
            let _ = self.phy_write(crate::wol::MII_ADVERTISE, advertise);
            let _ = self.phy_write(crate::wol::MII_CTRL1000, ctrl1000);
        }
        // PHY re-init: restart autoneg (Linux `phy_init` re-runs
        // it; the igb resume uses the same ANENABLE|ANRESTART word).
        let _ = self.phy_write(
            MII_BMCR,
            crate::wol::BMCR_ANENABLE | crate::wol::BMCR_ANRESTART,
        );
        self.suspended.store(false, Ordering::Release);
        crate::publish::publish_link(
            self.ifname(),
            crate::publish::LinkSample::carrier_only(self.live_link_up()),
        );
        Ok(())
    }
}

/// Busy-wait `us` microseconds; the sleep pumps keep running.
fn delay_us(us: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
}

// ── PHY MDIO helper ─────────────────────────────────────────────────

/// Issue a Clause-22 read against the PHY through MDIO_CTRL.  Mirrors
/// `atl1c_read_phy` — set REG_ADDR + READ + START, poll BUSY low.
///
/// # Safety
/// Caller must own the device's MMIO BAR.
unsafe fn read_phy(mmio: &MmioRegion, reg: u8) -> Result<u16, NicError> {
    let cmd = ((reg as u32) << MDIO_REG_SHIFT) | MDIO_OP_READ | MDIO_START;
    // SAFETY: caller-asserted ownership.
    unsafe {
        mmio.write32(REG_MDIO_CTRL, cmd);
    }
    let done = narf_scheduler::responsive_spin_until(
        // SAFETY: same.
        || unsafe { mmio.read32(REG_MDIO_CTRL) } & MDIO_BUSY == 0,
        narf_time::Deadline::after_ms(50),
    );
    if !done {
        return Err(NicError::ResetTimeout);
    }
    // SAFETY: same.
    let v = unsafe { mmio.read32(REG_MDIO_CTRL) };
    Ok((v & MDIO_DATA_MASK) as u16)
}

/// Issue a Clause-22 write against the PHY through MDIO_CTRL.
/// Mirrors `atl1c_write_phy_reg` — set REG_ADDR + data (no READ
/// bit) + START, poll BUSY low.
///
/// # Safety
/// Caller must own the device's MMIO BAR.
unsafe fn write_phy(mmio: &MmioRegion, reg: u8, value: u16) -> Result<(), NicError> {
    let cmd = ((reg as u32) << MDIO_REG_SHIFT) | ((value as u32) & MDIO_DATA_MASK) | MDIO_START;
    // SAFETY: caller-asserted ownership.
    unsafe {
        mmio.write32(REG_MDIO_CTRL, cmd);
    }
    let done = narf_scheduler::responsive_spin_until(
        // SAFETY: same.
        || unsafe { mmio.read32(REG_MDIO_CTRL) } & MDIO_BUSY == 0,
        narf_time::Deadline::after_ms(50),
    );
    if !done {
        return Err(NicError::ResetTimeout);
    }
    Ok(())
}

// ── EEPROM read helper (Linux atl1c_get_permanent_address) ──────────

/// Issue the EEPROM software loader and return the readback MAC.
///
/// On boards where the chip's auto-load fails to populate
/// MAC_STA_ADDR_{HI,LO}, Linux falls back to firing the TWSI bus
/// software loader (`TWSI_CTRL_LD_START`) which re-runs the I2C
/// EEPROM sequence. The loader self-clears the START bit when done.
///
/// # Safety
/// Caller must own the device's MMIO BAR.
pub unsafe fn eeprom_reload_mac(mmio: &MmioRegion) -> Result<[u8; 6], NicError> {
    // SAFETY: caller-asserted ownership.
    let prev = unsafe { mmio.read32(REG_TWSI_CTRL) };
    // SAFETY: same.
    unsafe {
        mmio.write32(REG_TWSI_CTRL, prev | TWSI_CTRL_LD_START);
    }
    let done = narf_scheduler::responsive_spin_until(
        // SAFETY: same.
        || unsafe { mmio.read32(REG_TWSI_CTRL) } & TWSI_CTRL_LD_START == 0,
        narf_time::Deadline::after_ms(100),
    );
    if !done {
        return Err(NicError::EepromTimeout);
    }
    // SAFETY: same.
    let hi = unsafe { mmio.read32(REG_MAC_STA_ADDR_HI) };
    // SAFETY: same.
    let lo = unsafe { mmio.read32(REG_MAC_STA_ADDR_LO) };
    Ok([
        ((hi >> 8) & 0xFF) as u8,
        (hi & 0xFF) as u8,
        ((lo >> 24) & 0xFF) as u8,
        ((lo >> 16) & 0xFF) as u8,
        ((lo >> 8) & 0xFF) as u8,
        (lo & 0xFF) as u8,
    ])
}

// ── Bring-up helpers used by smoke tests ────────────────────────────

/// Compose the MAC_CTRL value used during Stage-2 bring-up: TX + RX
/// enabled, broadcast + multicast accepted, default speed = 1G FD.
pub const fn default_mac_ctrl_value() -> u32 {
    MAC_CTRL_TX_EN
        | MAC_CTRL_RX_EN
        | MAC_CTRL_DUPLEX
        | MAC_CTRL_ADD_CRC
        | MAC_CTRL_PAD
        | MAC_CTRL_BC_EN
        | MAC_CTRL_MC_EN
        | MAC_CTRL_SPEED_1000
}

/// Compose the MASTER_CTRL reset value — pure SOFT_RST bit; clock-
/// select bits are auto-restored by the chip on reset clear.
pub const fn master_reset_value() -> u32 {
    MASTER_CTRL_SOFT_RST
}

/// Decode a hypothetical EEPROM-byte tuple into a MAC address. The
/// EEPROM layout writes the station address big-endian across two
/// 32-bit cells: HI in bytes[1:0] (low 16 of the MAC), LO in bytes
/// [3:0] (high 32 of the MAC, byte-reversed). This helper exposes
/// the decode logic so the EEPROM-read smoke can validate it without
/// hardware in the loop.
pub const fn mac_from_sta_addr(hi: u32, lo: u32) -> [u8; 6] {
    [
        ((hi >> 8) & 0xFF) as u8,
        (hi & 0xFF) as u8,
        ((lo >> 24) & 0xFF) as u8,
        ((lo >> 16) & 0xFF) as u8,
        ((lo >> 8) & 0xFF) as u8,
        (lo & 0xFF) as u8,
    ]
}

impl AtlNic {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

impl crate::wake::WakeOnLan for AtlNic {
    fn wol(&self) -> (u32, u32) {
        self.get_wol()
    }
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        const EOPNOTSUPP: i32 = 95;
        self.set_wol(wolopts).map_err(|_| EOPNOTSUPP)?;
        Ok(self.wol_filters().to_wufc() != 0)
    }
}

/// Arena-backed `DevicePmOps` handle; the NIC stays driver-private.
struct AtlPm(TcbArc<AtlNic>);

impl narf_power::device_pm::DevicePmOps for AtlPm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl narf_power::device_pm::DevicePmOps for AtlNic {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

// ── Driver-match registration ───────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`atheros_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second AR81xx on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #795). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<AtlNic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time; the
/// cookie is the controller's index in `CONTROLLERS`. The `Arc` is
/// cloned out rather than holding the IRQ-masking `CONTROLLERS` lock
/// across `transmit` (same reasoning as e1000's send path).
fn atheros_send_frame(cookie: u64, frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.transmit(frame).map_err(|_| ())
}

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `AtlNic` for the same silicon would let two instances drive one
/// chip's rings. A second FUNCTION binds as a new instance instead
/// of being dropped (issue #795).
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    // MEM_SPACE + BUS_MASTER are both required — the chip DMAs the
    // descriptor rings + frame buffers and we map BAR0 as MMIO.
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure_masked(&device, u64::MAX)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: this probe just programmed the device's PCI command register
    // (MEM_SPACE | BUS_MASTER | INTX_DISABLE) and is the sole owner of
    // `device` for the duration of the call, satisfying `bring_up`'s
    // exclusive-ownership requirement over the BAR + cfg windows.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let dev = match unsafe { AtlNic::bring_up(&device, &cap) } {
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
        atheros_send_frame,
        crate::publish::LinkSample::carrier_only(dev.live_link_up()),
    );
    dev.ifname.set(name);

    // Device-PM registration (#793): system suspend fans out
    // through `AtlNic::suspend` / `AtlNic::resume` via the
    // `DevicePmOps` impl below. The registry is idempotent on the
    // interface name. There is no atheros detach path to withdraw
    // the entry from yet — the CONTROLLER slot is never drained
    // either, so the entry lives as long as the device does.
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), TcbArc::new(AtlPm(dev.clone())));

    // `atl1c_sw_init`: Wake-on-LAN is off until ethtool asks for it.
    let function = crate::wake::WakeFunction::new(cap, device);
    function.set(false);
    let _ = narf_net::iface::set_device_control(
        dev.ifname(),
        TcbArc::new(crate::wake::WolControl::new(dev.clone(), Some(function))),
    );

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            AtlHwNic {
                nic: dev.clone(),
                name: "eth7",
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
    device: TcbArc<AtlNic>,
    rx_prod: Producer<Frame, RX_RING_N>,
    tx_cons: Consumer<Frame, TX_RING_N>,
) {
    let d1 = device.clone();
    // The chip is polled, without an interrupt that would name a CPU.
    narf_scheduler::spawn_with_spec(
        async move {
            atheros_rx_pump(d1, rx_prod).await;
        },
        narf_net::napi::polled_pump_spec(),
    );

    let d2 = device;
    narf_scheduler::spawn(async move {
        atheros_tx_pump(d2, tx_cons).await;
    });
}

async fn atheros_rx_pump(device: TcbArc<AtlNic>, mut rx_prod: Producer<Frame, RX_RING_N>) {
    // Carrier refresh (issue #791): the datapath is polled, so this
    // pump is the family's link observer; a BMSR transition
    // republishes the iface metadata.
    let mut last_up = device.live_link_up();
    loop {
        // `suspend` and `resume` hold several PHY transactions; one of
        // ours in between would take their answer.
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

async fn atheros_tx_pump(device: TcbArc<AtlNic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.transmit(frame.payload());
    }
}

/// Register the driver against every documented AR81xx device id.
pub fn register_pci_driver() {
    for &did in SUPPORTED_DEVICE_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: ATL_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

fn name_for(did: u16) -> &'static str {
    match did {
        ATL_DEV_AR8131 => "atl1c-ar8131",
        ATL_DEV_AR8132 => "atl1c-ar8132",
        ATL_DEV_AR8151 => "atl1c-ar8151",
        ATL_DEV_AR8151_V2 => "atl1c-ar8151-v2",
        ATL_DEV_AR8152 => "atl1c-ar8152",
        ATL_DEV_AR8161 => "atl1c-ar8161",
        ATL_DEV_AR8162 => "atl1c-ar8162",
        ATL_DEV_AR8171 => "atl1c-ar8171",
        _ => "atl1c",
    }
}

/// One probed port, as the net stack sees it.
///
/// This owns its `TcbArc<AtlNic>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct AtlHwNic {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<AtlNic>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

impl narf_net::Interface for AtlHwNic {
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

impl crate::HwNic for AtlHwNic {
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
        crate::NicModel::AtherosAtl1c
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        1 << 8
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Number of probed controllers (issue #795).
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
pub fn controller(index: usize) -> Option<TcbArc<AtlNic>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&AtlNic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

/// Mutable accessor.
pub fn with_controller_mut<R>(index: usize, f: impl FnOnce(&mut AtlNic) -> R) -> Option<R> {
    CONTROLLERS
        .lock()
        .get_mut(index)
        .map(|a| f(TcbArc::get_mut(a).expect("AtlNic static has multiple owners")))
}
