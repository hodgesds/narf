// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/atheros/. See LICENSES.md.

//! Atheros AR813x/AR815x (atl1c) loadable-module datapath over the device
//! KABI.
//!
//! Re-implements the Linux atl1c sequences (`atl1c_probe`,
//! `atl1c_reset_pcie`, `atl1c_pcie_patch`, `atl1c_set_aspm`,
//! `atl1c_phy_reset`, `atl1c_phy_init`, `atl1c_reset_mac`,
//! `atl1c_get_permanent_address`, `atl1c_configure`,
//! `atl1c_configure_des_ring`, `atl1c_start_mac`, `atl1c_xmit_frame`,
//! `atl1c_clean_tx`, `atl1c_clean_rx`, `atl1c_intr`,
//! `atl1c_check_link_status`, `atl1c_down` / `atl1c_up`, `atl1c_remove`)
//! on the shared wired-NIC module platform:
//!
//! * every ring and buffer lives below 4 GiB: the chip has one shared
//!   high-address register per direction, which is why Linux limits
//!   atl1c to a 32-bit DMA mask;
//! * the TPD, RFD and RRD rings share one coherent block, as Linux's
//!   `ring_header`; the high-priority TPD ring is programmed but unused;
//! * frames are copied through fixed per-slot buffers on a 2 KiB stride,
//!   so no RX buffer can sit at the `0x...fc0` offset Linux works around;
//! * the MAC runs only while the PHY reports a link, with the speed and
//!   duplex the PHY resolved (`MAC_CTRL_SPEED_MODE_SW`); a link loss
//!   resets the MAC and rebuilds the rings, as `atl1c_check_link_status`;
//! * INTx with Linux's `ISR_DIS_INT` handshake when a line can be bound,
//!   the budgeted poller otherwise; hardware errors and the TX watchdog
//!   rebuild the chip with TX admissions quiesced (`atl1c_common_task`);
//! * a system sleep and Wake-on-LAN (`atl1c_suspend`, `atl1c_resume`,
//!   `atl1c_set_wol`), with the words of the built-in driver's `wol.rs`.

use crate::platform::{self, ffi, network, time::Deadline, BusDevice, DmaBuffer, Lock, MmioRegion};
use crate::wol;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, Ordering};

/// Linux `atl1c_driver_name`.
const NAME: &[u8] = b"atl1c";

/// KABI exports this driver needs beyond the shared platform's list.
mod kabi {
    unsafe extern "C" {
        pub fn narf_random_bytes(buf: *mut u8, len: usize) -> i32;
    }
}

/// Linux `PCI_VENDOR_ID_ATTANSIC`.
const VENDOR_ATTANSIC: u16 = 0x1969;
const DEV_L2C: u16 = 0x1062;
const DEV_L1C: u16 = 0x1063;
const DEV_L2C_B: u16 = 0x2060;
const DEV_L2C_B2: u16 = 0x2062;
const DEV_L1D: u16 = 0x1073;
const DEV_L1D_2_0: u16 = 0x1083;
/// Linux `atl1c_pci_tbl`, in its order.
const PCI_IDS: &[u16] = &[
    DEV_L1C,
    DEV_L2C,
    DEV_L2C_B,
    DEV_L2C_B2,
    DEV_L1D,
    DEV_L1D_2_0,
];
/// Linux `L2CB_V10`: the AR8152 v1.0 revision that needs the PCIe patch.
const L2CB_V10: u8 = 0xc0;

/// Linux `plats[]` (`atl1c_patch_assign`): device, revision, subsystem
/// vendor and subsystem device of the boards that need the 100 Mb/s PHY
/// threshold patch (`ATL1C_LINK_PATCH`).
const LINK_PATCH_BOARDS: &[(u16, u8, u16, u16)] = &[
    (0x2060, 0xc1, 0x1019, 0x8152),
    (0x2060, 0xc1, 0x1019, 0x2060),
    (0x2060, 0xc1, 0x1019, 0xe000),
    (0x2062, 0xc0, 0x1019, 0x8152),
    (0x2062, 0xc0, 0x1019, 0x2062),
    (0x2062, 0xc0, 0x1458, 0xe000),
    (0x2062, 0xc1, 0x1019, 0x8152),
    (0x2062, 0xc1, 0x1019, 0x2062),
    (0x2062, 0xc1, 0x1458, 0xe000),
    (0x2062, 0xc1, 0x1565, 0x2802),
    (0x2062, 0xc1, 0x1565, 0x2801),
    (0x1073, 0xc0, 0x1019, 0x8151),
    (0x1073, 0xc0, 0x1019, 0x1073),
    (0x1073, 0xc0, 0x1458, 0xe000),
    (0x1083, 0xc0, 0x1458, 0xe000),
    (0x1083, 0xc0, 0x1019, 0x8151),
    (0x1083, 0xc0, 0x1019, 0x1083),
    (0x1083, 0xc0, 0x1462, 0x7680),
    (0x1083, 0xc0, 0x1565, 0x2803),
];

/// BAR0 is the register window (Linux `pci_ioremap_bar(pdev, 0)`).
const BAR_MMIO: u8 = 0;
/// The window must reach the multi-queue registers at 0x1f00.
const MIN_MMIO_LEN: u64 = 0x2000;

// Registers (Linux atl1c_hw.h). The window mirrors PCI configuration space
// below 0x100, as Linux's own MMIO reads of PCI_COMMAND and REG_LINK_CTRL
// rely on.
/// PCIe Device Control, through the configuration-space mirror (the
/// atl1e/atl1c `REG_DEVICE_CTRL`).
const REG_DEVICE_CTRL: u64 = 0x60;
const REG_LINK_CTRL: u64 = 0x68;
const REG_TWSI_CTRL: u64 = 0x218;
const REG_PCIE_PHYMISC: u64 = 0x1000;
const REG_PCIE_PHYMISC2: u64 = 0x1004;
const REG_TWSI_DEBUG: u64 = 0x1108;
const REG_DMA_DBG: u64 = 0x1114;
const REG_OTP_CTRL: u64 = 0x12f0;
const REG_PM_CTRL: u64 = 0x12f8;
const REG_LTSSM_ID_CTRL: u64 = 0x12fc;
const REG_MASTER_CTRL: u64 = 0x1400;
const REG_IRQ_MODRT_TIMER_INIT: u64 = 0x1408;
const REG_GPHY_CTRL: u64 = 0x140c;
const REG_IDLE_STATUS: u64 = 0x1410;
const REG_MDIO_CTRL: u64 = 0x1414;
const REG_SERDES: u64 = 0x1424;
const REG_LPI_CTRL: u64 = 0x1440;
const REG_MDIO_EXTN: u64 = 0x1448;
const REG_MAC_CTRL: u64 = 0x1480;
const REG_MAC_STA_ADDR: u64 = 0x1488;
const REG_RX_HASH_TABLE: u64 = 0x1490;
const REG_MTU: u64 = 0x149c;
const REG_WOL_CTRL: u64 = 0x14a0;
const REG_SRAM_RFD0_INFO: u64 = 0x1500;
const REG_SRAM_TRD_ADDR: u64 = 0x1518;
const REG_SRAM_RXF_ADDR: u64 = 0x1520;
const REG_SRAM_RXF_LEN: u64 = 0x1524;
const REG_SRAM_TXF_ADDR: u64 = 0x1528;
const REG_SRAM_TXF_LEN: u64 = 0x152c;
const REG_LOAD_PTR: u64 = 0x1534;
const REG_RX_BASE_ADDR_HI: u64 = 0x1540;
const REG_TX_BASE_ADDR_HI: u64 = 0x1544;
const REG_RFD0_HEAD_ADDR_LO: u64 = 0x1550;
const REG_RFD_RING_SIZE: u64 = 0x1560;
const REG_RX_BUF_SIZE: u64 = 0x1564;
const REG_RRD0_HEAD_ADDR_LO: u64 = 0x1568;
const REG_RRD_RING_SIZE: u64 = 0x1578;
const REG_TPD_PRI1_ADDR_LO: u64 = 0x157c;
const REG_TPD_PRI0_ADDR_LO: u64 = 0x1580;
const REG_TPD_RING_SIZE: u64 = 0x1584;
const REG_TXQ_CTRL: u64 = 0x1590;
const REG_TX_TSO_OFFLOAD_THRESH: u64 = 0x1594;
const REG_TXF_WATER_MARK: u64 = 0x1598;
const REG_RXQ_CTRL: u64 = 0x15a0;
const REG_RXD_DMA_CTRL: u64 = 0x15ac;
const REG_DMA_CTRL: u64 = 0x15c0;
const REG_SMB_STAT_TIMER: u64 = 0x15c4;
const REG_MB_RFD0_PROD_IDX: u64 = 0x15e0;
/// 16-bit producer / consumer indexes of the normal-priority TPD ring.
const REG_TPD_PRI0_PIDX: u64 = 0x15f2;
const REG_TPD_PRI0_CIDX: u64 = 0x15f6;
const REG_ISR: u64 = 0x1600;
const REG_IMR: u64 = 0x1604;
const REG_INT_RETRIG_TIMER: u64 = 0x1608;
const REG_CLK_GATING_CTRL: u64 = 0x1814;
const REG_MT_MAGIC: u64 = 0x1f00;
const REG_MT_MODE: u64 = 0x1f04;
const REG_MT_SPEED: u64 = 0x1f08;

const MT_MAGIC: u32 = 0xaabb_1234;
const MT_MODE_4Q: u32 = 1 << 0;

const DEVICE_CTRL_MAXRRS_SHIFT: u32 = 12;
const LINK_CTRL_EXT_SYNC: u32 = 0x80;
const TWSI_CTRL_SW_LDSTART: u32 = 1 << 11;
const TWSI_DEBUG_DEV_EXIST: u32 = 1 << 29;
const PCIE_PHYMISC_FORCE_RCV_DET: u32 = 1 << 2;
const PCIE_PHYMISC2_CDR_BW_SHIFT: u32 = 16;
const PCIE_PHYMISC2_L0S_TH_SHIFT: u32 = 18;
const L2CB1_PCIE_PHYMISC2_CDR_BW: u32 = 3;
const L2CB1_PCIE_PHYMISC2_L0S_TH: u32 = 3;
const DMA_DBG_VENDOR_MSG: u32 = 1 << 0;
const OTP_CTRL_CLK_EN: u32 = 1 << 1;
const LTSSM_ID_EN_WRO: u32 = 0x1000;

// PM_CTRL.
const PM_CTRL_HOTRST: u32 = 1 << 31;
const PM_CTRL_MAC_ASPM_CHK: u32 = 1 << 30;
const PM_CTRL_SA_DLY_EN: u32 = 1 << 29;
const PM_CTRL_L0S_BUFSRX_EN: u32 = 1 << 28;
const PM_CTRL_PM_REQ_TIMER_SHIFT: u32 = 20;
const PM_CTRL_PM_REQ_TO_DEF: u32 = 0xf;
const PMCTRL_TXL1_AFTER_L0S: u32 = 1 << 19;
const PM_CTRL_L1_ENTRY_SHIFT: u32 = 16;
/// l1d v2.0+ L1 entry timer is 3 bits wide, the l1c one 4.
const L1D_PMCTRL_L1_ENTRY_TM_MASK: u32 = 7;
const L1D_PMCTRL_L1_ENTRY_TM_16US: u32 = 4;
const PM_CTRL_L1_ENTRY_TIMER_MASK: u32 = 0xf;
const L2CB1_PM_CTRL_L1_ENTRY_TM: u32 = 7;
const L1C_PM_CTRL_L1_ENTRY_TM: u32 = 0xf;
const PM_CTRL_RCVR_WT_TIMER: u32 = 1 << 15;
const PM_CTRL_CLK_SWH_L1: u32 = 1 << 13;
const PM_CTRL_ASPM_L0S_EN: u32 = 1 << 12;
const PM_CTRL_SERDES_BUFS_RX_L1_EN: u32 = 1 << 7;
const PM_CTRL_SERDES_PD_EX_L1: u32 = 1 << 6;
const PM_CTRL_SERDES_PLL_L1_EN: u32 = 1 << 5;
const PM_CTRL_SERDES_L1_EN: u32 = 1 << 4;
const PM_CTRL_ASPM_L1_EN: u32 = 1 << 3;

// MASTER_CTRL.
const MASTER_CTRL_OTP_SEL: u32 = 1 << 31;
const MASTER_CTRL_INT_RDCLR: u32 = 1 << 14;
const MASTER_CTRL_CLK_SEL_DIS: u32 = 1 << 12;
const MASTER_CTRL_RX_ITIMER_EN: u32 = 1 << 11;
const MASTER_CTRL_TX_ITIMER_EN: u32 = 1 << 10;
const MASTER_CTRL_SA_TIMER_EN: u32 = 1 << 7;
const MASTER_CTRL_OOB_DIS: u32 = 1 << 6;
const MASTER_CTRL_WAKEN_25M: u32 = 1 << 5;
const MASTER_CTRL_SOFT_RST: u32 = 1 << 0;

// IDLE_STATUS.
const IDLE_STATUS_TXQ_BUSY: u32 = 1 << 3;
const IDLE_STATUS_RXQ_BUSY: u32 = 1 << 2;
const IDLE_STATUS_TXMAC_BUSY: u32 = 1 << 1;
const IDLE_STATUS_RXMAC_BUSY: u32 = 1 << 0;
const IDLE_STATUS_MASK: u32 =
    IDLE_STATUS_TXQ_BUSY | IDLE_STATUS_RXQ_BUSY | IDLE_STATUS_TXMAC_BUSY | IDLE_STATUS_RXMAC_BUSY;
/// Linux `AT_HW_MAX_IDLE_DELAY`: 1 ms polls.
const AT_HW_MAX_IDLE_DELAY: u32 = 10;

// MDIO_CTRL / MDIO_EXTN.
const MDIO_CTRL_MODE_EXT: u32 = 1 << 30;
const MDIO_CTRL_BUSY: u32 = 1 << 27;
const MDIO_CTRL_CLK_SEL_SHIFT: u32 = 24;
const MDIO_CTRL_CLK_25_4: u32 = 0;
const MDIO_CTRL_CLK_25_128: u32 = 7;
const MDIO_CTRL_START: u32 = 1 << 23;
const MDIO_CTRL_SPRES_PRMBL: u32 = 1 << 22;
const MDIO_CTRL_OP_READ: u32 = 1 << 21;
const MDIO_CTRL_REG_MASK: u32 = 0x1f;
const MDIO_CTRL_REG_SHIFT: u32 = 16;
const MDIO_CTRL_DATA_MASK: u32 = 0xffff;
const MDIO_EXTN_DEVAD_MASK: u32 = 0x1f;
const MDIO_EXTN_DEVAD_SHIFT: u32 = 16;
/// Linux `MDIO_MAX_AC_TO`: 120 polls of 10 us.
const MDIO_MAX_AC_TO: u32 = 120;

// SERDES.
const SERDES_PHY_CLK_SLOWDOWN: u32 = 1 << 18;
const SERDES_MAC_CLK_SLOWDOWN: u32 = 1 << 17;

const LPI_CTRL_EN: u32 = 1 << 0;

// MAC_CTRL.
const MAC_CTRL_SPEED_MODE_SW: u32 = 1 << 30;
const MAC_CTRL_HASH_ALG_CRC32: u32 = 1 << 29;
const MAC_CTRL_SINGLE_PAUSE_EN: u32 = 1 << 28;
const MAC_CTRL_BC_EN: u32 = 1 << 26;
const MAC_CTRL_MC_ALL_EN: u32 = 1 << 25;
const MAC_CTRL_SPEED_MASK: u32 = 3;
const MAC_CTRL_SPEED_SHIFT: u32 = 20;
const MAC_CTRL_SPEED_10_100: u32 = 1;
const MAC_CTRL_SPEED_1000: u32 = 2;
const MAC_CTRL_PROMIS_EN: u32 = 1 << 15;
const MAC_CTRL_RMV_VLAN: u32 = 1 << 14;
const MAC_CTRL_PRMLEN_MASK: u32 = 0xf;
const MAC_CTRL_PRMLEN_SHIFT: u32 = 10;
const MAC_CTRL_PAD: u32 = 1 << 7;
const MAC_CTRL_ADD_CRC: u32 = 1 << 6;
const MAC_CTRL_DUPLX: u32 = 1 << 5;
const MAC_CTRL_RX_FLOW: u32 = 1 << 3;
const MAC_CTRL_TX_FLOW: u32 = 1 << 2;
const MAC_CTRL_RX_EN: u32 = 1 << 1;
const MAC_CTRL_TX_EN: u32 = 1 << 0;
/// Linux `hw->preamble_len`.
const PREAMBLE_LEN: u32 = 7;

// TXQ_CTRL / RXQ_CTRL / DMA_CTRL.
const TXQ_CTRL_EN: u32 = 1 << 5;
/// Linux `TXQ_CFGV`: five TPDs per burst, enhanced mode, 802.3 large-send
/// and IP options.
const TXQ_CFGV: u32 = 5 | (1 << 6) | (1 << 7) | (1 << 4);
const TXQ_TXF_BURST_NUM_SHIFT: u32 = 16;
const L1C_TXQ_CFGV: u32 = TXQ_CFGV | (0x200 << TXQ_TXF_BURST_NUM_SHIFT);
const L2CB_TXQ_CFGV: u32 = TXQ_CFGV | (0x40 << TXQ_TXF_BURST_NUM_SHIFT);
/// Linux `MAX_TSO_FRAME_SIZE`, the threshold register being in 8 bytes.
const MAX_TSO_FRAME_SIZE: u32 = 7 * 1024;
const TX_TSO_OFFLOAD_THRESH_MASK: u32 = 0x07ff;
const RXQ_CTRL_EN: u32 = 1 << 31;
const RXQ_RFD_BURST_NUM_MASK: u32 = 0x3f;
const RXQ_RFD_BURST_NUM_SHIFT: u32 = 20;
/// Linux `hw->rfd_burst`.
const RFD_BURST: u32 = 8;
const ASPM_THRUPUT_LIMIT_MASK: u32 = 3;
const ASPM_THRUPUT_LIMIT_100M: u32 = 3;
const DMA_CTRL_RORDER_MODE_OUT: u32 = 4;
const DMA_CTRL_RREQ_PRI_DATA: u32 = 1 << 10;
const DMA_CTRL_RREQ_BLEN_SHIFT: u32 = 4;
const DMA_CTRL_WDLY_CNT_DEF: u32 = 4 << 16;
const DMA_CTRL_RDLY_CNT_DEF: u32 = 15 << 11;
/// Linux `atl1c_dma_req_1024`, the `hw->dmar_block` default.
const DMA_REQ_1024: u32 = 3;

// Interrupt status / mask.
const ISR_MANUAL: u32 = 0x0000_0004;
const ISR_HW_RXF_OV: u32 = 0x0000_0008;
const ISR_RFD0_UR: u32 = 0x0000_0010;
const ISR_TXF_UR: u32 = 0x0000_0100;
const ISR_DMAR_TO_RST: u32 = 0x0000_0200;
const ISR_DMAW_TO_RST: u32 = 0x0000_0400;
const ISR_GPHY: u32 = 0x0000_1000;
const ISR_GPHY_LPW: u32 = 0x0000_2000;
const ISR_TXQ_TO_RST: u32 = 0x0000_4000;
const ISR_TX_PKT_0: u32 = 0x0000_8000;
const ISR_RX_PKT_0: u32 = 0x0001_0000;
const ISR_PHY_LINKDOWN: u32 = 0x0400_0000;
const ISR_DIS_INT: u32 = 0x8000_0000;
/// Linux `IMR_NORMAL_MASK`.
const IMR_NORMAL_MASK: u32 = ISR_MANUAL
    | ISR_HW_RXF_OV
    | ISR_RFD0_UR
    | ISR_TXF_UR
    | ISR_DMAR_TO_RST
    | ISR_TXQ_TO_RST
    | ISR_DMAW_TO_RST
    | ISR_GPHY
    | ISR_GPHY_LPW
    | ISR_PHY_LINKDOWN;
/// Linux `hw->intr_mask` for one TX and one RX queue.
const INTR_MASK: u32 = IMR_NORMAL_MASK | ISR_TX_PKT_0 | ISR_RX_PKT_0;
/// RX left to the poller (Linux masks `rx_isr` while NAPI runs).
const NORX_INTR_MASK: u32 = INTR_MASK & !ISR_RX_PKT_0;
/// Linux `ISR_OVER` bits this mask can report.
const ISR_OVER: u32 = ISR_RFD0_UR | ISR_HW_RXF_OV | ISR_TXF_UR;
/// Linux `ISR_ERROR`.
const ISR_ERROR: u32 = ISR_DMAR_TO_RST | ISR_TXQ_TO_RST | ISR_DMAW_TO_RST | ISR_PHY_LINKDOWN;

// Linux `atl1c_sw_init` moderation and timer settings.
/// `hw->ict`: interrupt re-trigger timer, 100 ms.
const ICT: u32 = 50_000;
const INT_RETRIG_TIMER_MASK: u32 = 0xffff;
/// `hw->smb_timer`: statistics timer, 400 ms.
const SMB_TIMER: u32 = 200_000;
const SMB_STAT_TIMER_MASK: u32 = 0x00ff_ffff;
const TX_IMT: u32 = 1000;
const RX_IMT: u32 = 200;
const IRQ_MODRT_TIMER_MASK: u32 = 0xffff;
const IRQ_MODRT_RX_TIMER_SHIFT: u32 = 16;

// PHY registers (Linux mii.h and atl1c_hw.h).
const MII_BMCR: u16 = 0x00;
const MII_BMSR: u16 = 0x01;
const MII_PHYSID1: u16 = 0x02;
const MII_PHYSID2: u16 = 0x03;
const MII_ADVERTISE: u16 = 0x04;
const MII_LPA: u16 = 0x05;
const MII_CTRL1000: u16 = 0x09;
const MII_GIGA_PSSR: u16 = 0x11;
const MII_IER: u16 = 0x12;
const MII_ISR: u16 = 0x13;
const MII_DBG_ADDR: u16 = 0x1d;
const MII_DBG_DATA: u16 = 0x1e;
const BMCR_RESET: u16 = 0x8000;
const BMCR_ANENABLE: u16 = 0x1000;
const BMCR_ANRESTART: u16 = 0x0200;
const BMSR_LSTATUS: u16 = 0x0004;
const ADVERTISE_10HALF: u16 = 0x0020;
const ADVERTISE_10FULL: u16 = 0x0040;
const ADVERTISE_100HALF: u16 = 0x0080;
const ADVERTISE_100FULL: u16 = 0x0100;
const ADVERTISE_PAUSE_CAP: u16 = 0x0400;
const ADVERTISE_PAUSE_ASYM: u16 = 0x0800;
const ADVERTISE_1000HALF: u16 = 0x0100;
const ADVERTISE_1000FULL: u16 = 0x0200;
const GIGA_PSSR_SPD_DPLX_RESOLVED: u16 = 0x0800;
const GIGA_PSSR_DPLX: u16 = 0x2000;
const GIGA_PSSR_SPEED: u16 = 0xc000;
const GIGA_PSSR_10MBS: u16 = 0x0000;
const GIGA_PSSR_100MBS: u16 = 0x4000;
const GIGA_PSSR_1000MBS: u16 = 0x8000;
const IER_LINK_UP: u16 = 0x0400;
const IER_LINK_DOWN: u16 = 0x0800;

// PHY debug port and extension registers.
const MIIDBG_ANACTRL: u16 = 0x00;
const ANACTRL_HB_EN: u16 = 0x80;
const ANACTRL_DEF: u16 = 0x02ef;
const MIIDBG_SYSMODCTRL: u16 = 0x04;
const SYSMODCTRL_IECHOADJ_DEF: u16 = 0x88bb;
const L1D_SYSMODCTRL_IECHOADJ_DEF: u16 = 0x4fbb;
const MIIDBG_SRDSYSMOD: u16 = 0x05;
const SRDSYSMOD_DEF: u16 = 0x2c46;
const MIIDBG_CFGLPSPD: u16 = 0x0a;
const CFGLPSPD_RSTCNT_CLK125SW: u16 = 0x2000;
const MIIDBG_TST10BTCFG: u16 = 0x12;
const TST10BTCFG_DEF: u16 = 0x4c04;
const MIIDBG_AZ_ANADECT: u16 = 0x15;
const AZ_ANADECT_DEF: u16 = 0x3220;
const AZ_ANADECT_LONG: u16 = 0xb210;
const MIIDBG_MSE16DB: u16 = 0x18;
const L1D_MSE16DB_UP: u16 = 0x05ea;
const L1D_MSE16DB_DOWN: u16 = 0x02ea;
const MIIDBG_LEGCYPS: u16 = 0x29;
const L1D_LEGCYPS_DEF: u16 = 0x129d;
const L1C_LEGCYPS_DEF: u16 = 0x36dd;
const MIIDBG_TST100BTCFG: u16 = 0x36;
const TST100BTCFG_LITCH_EN: u16 = 0x80;
const TST100BTCFG_DEF: u16 = 0xe12c;
const MIIDBG_VOLT_CTRL: u16 = 0x3b;
const VOLT_CTRL_SWLOWEST: u16 = 0x8;
const MIIDBG_CABLE1TH_DET: u16 = 0x3e;
const CABLE1TH_DET_EN: u16 = 0x8000;
const MIIEXT_PCS: u8 = 3;
const MIIEXT_CLDCTRL3: u16 = 0x8003;
const L2CB_CLDCTRL3: u16 = 0x4d19;
const MIIEXT_CLDCTRL6: u16 = 0x8006;
const CLDCTRL6_CAB_LEN_MASK: u16 = 0x1ff;
const CLDCTRL6_CAB_LEN_SHORT: u16 = 0x50;
const MIIEXT_ANEG: u8 = 7;
const MIIEXT_LOCAL_EEEADV: u16 = 0x3c;

/// Linux `AT_TWSI_EEPROM_TIMEOUT`: 10 ms polls.
const AT_TWSI_EEPROM_TIMEOUT: u32 = 100;

// PCI command bits the module may change (`narf_pci_command`).
const PCI_COMMAND_MASTER: u16 = 0x0004;
const PCI_COMMAND_INTX_DISABLE: u16 = 0x0400;

// Descriptors (Linux atl1c.h).
const TPD_SIZE: usize = 16;
const RFD_SIZE: usize = 8;
const RRS_SIZE: usize = 16;
const TPD_EOP: u32 = 1 << 31;
/// `TPD_ETH_TYPE_SHIFT`: set when the network header is not at
/// `ETH_HLEN`, i.e. for frames carrying an in-band 802.1Q/802.1ad tag.
const TPD_ETH_TYPE: u32 = 1 << 17;
const RRS_RX_RFD_CNT_SHIFT: u32 = 16;
const RRS_RX_RFD_CNT_MASK: u32 = 0xf;
const RRS_RX_RFD_INDEX_SHIFT: u32 = 20;
const RRS_RX_RFD_INDEX_MASK: u32 = 0xfff;
const RRS_PKT_SIZE_MASK: u32 = 0x3fff;
const RRS_RX_ERR_SUM: u32 = 0x0010_0000;
const RRS_802_3_LEN_ERR: u32 = 0x4000_0000;
const RRS_RXD_UPDATED: u32 = 0x8000_0000;

/// TPD ring entries (Linux uses 1024; each slot here also owns a 2 KiB
/// bounce buffer).
const TPD_COUNT: usize = 128;
/// RFD / RRD ring entries (Linux uses 512).
const RFD_COUNT: usize = 128;
const TPD0_OFF: usize = 0;
const TPD1_OFF: usize = TPD0_OFF + TPD_COUNT * TPD_SIZE;
const RFD_OFF: usize = TPD1_OFF + TPD_COUNT * TPD_SIZE;
const RRD_OFF: usize = RFD_OFF + RFD_COUNT * RFD_SIZE;
const RING_BYTES: usize = RRD_OFF + RFD_COUNT * RRS_SIZE;
const BUF_STRIDE: usize = 2048;
const ETH_HLEN: usize = 14;
const ETH_FCS_LEN: usize = 4;
const VLAN_HLEN: usize = 4;
const ETH_DATA_LEN: usize = 1500;
/// Linux `AT_RX_BUF_SIZE` (`ETH_FRAME_LEN + VLAN_HLEN + ETH_FCS_LEN`), the
/// `rx_buffer_len` of a 1500-byte MTU.
const RX_BUF_LEN: usize = ETH_DATA_LEN + ETH_HLEN + VLAN_HLEN + ETH_FCS_LEN;
/// Largest frame handed to the chip: a tagged 1500-byte MTU frame.
const MAX_TX_FRAME: usize = ETH_DATA_LEN + ETH_HLEN + VLAN_HLEN;
/// Linux `REG_MTU`: `max_frame_size + ETH_HLEN + VLAN_HLEN + ETH_FCS_LEN`.
const MTU_REG: u32 = RX_BUF_LEN as u32;
const _: () = assert!(RX_BUF_LEN <= BUF_STRIDE && MAX_TX_FRAME <= BUF_STRIDE);
/// Linux `AT_TX_WATCHDOG` (5 * HZ).
const TX_TIMEOUT_MS: u64 = 5_000;
/// Re-read the PHY at least this often, also without a GPHY interrupt.
const LINK_POLL_MS: u64 = 1_000;
/// Frames handed to the stack per poll or interrupt pass (NAPI weight).
const RX_BUDGET: usize = 64;

const RUNNING: u8 = 0;
const FAILED: u8 = 1;
const STOPPED: u8 = 2;
const SUSPENDED: u8 = 3;

/// Linux `AT_SUSPEND_LINK_TIMEOUT`: polls of 100 ms for the slow link.
const AT_SUSPEND_LINK_TIMEOUT: u32 = 100;

/// Linux `enum atl1c_nic_type`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Chip {
    L1c,
    L2c,
    L2cB,
    L2cB2,
    L1d,
    L1d2,
    Mt,
}

const fn field_set(value: u32, mask: u32, shift: u32, field: u32) -> u32 {
    (value & !(mask << shift)) | ((field & mask) << shift)
}

fn udelay(us: u64) {
    // SAFETY: a bounded busy-wait that also services the kernel's pumps.
    let _ = unsafe { ffi::narf_udelay(us.saturating_mul(1_000)) };
}

fn msleep(ms: u64) {
    udelay(ms.saturating_mul(1_000));
}

/// Linux `is_valid_ether_addr`.
fn valid_ether(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && mac[0] & 1 == 0
}

/// Count one event; `Some(count)` on the 1st, 2nd, 4th, 8th... so failure
/// logs stay bounded.
fn log_event(counter: &AtomicU32) -> Option<u32> {
    let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    count.is_power_of_two().then_some(count)
}

/// The chip and the register-level helpers of Linux atl1c_hw.c and the
/// MAC-level parts of atl1c_main.c.
struct Hw {
    mmio: MmioRegion,
    chip: Chip,
    device_id: u16,
    revision: u8,
    /// Linux `hw->msi_lnkpatch`.
    link_patch: bool,
    /// Linux `ATL1C_LINK_CAP_1000M`.
    gigabit: bool,
    /// Linux `hw->hibernate`: the PHY may be in its low-power state, so
    /// register reads are doubled and slow MDIO clocks are used.
    hibernate: AtomicBool,
    /// Linux `adapter->mdio_lock`.
    mdio: Lock<()>,
}

/// MDIO access, only constructed by [`Hw::with_phy`] under the MDIO lock.
struct Phy<'a>(&'a Hw);

impl Hw {
    /// Linux `AT_READ_REG`: one dummy read first while hibernating.
    fn rd(&self, off: u64) -> u32 {
        // SAFETY: every caller passes a 32-bit register offset of the
        // atl1c BAR0 map (Linux atl1c_hw.h).
        unsafe {
            if self.hibernate.load(Ordering::Relaxed) {
                let _ = self.mmio.read32(off);
            }
            self.mmio.read32(off)
        }
    }

    /// Linux `AT_READ_REGW`.
    fn rd16(&self, off: u64) -> u16 {
        // SAFETY: as `rd`, for the 16-bit index registers.
        unsafe {
            if self.hibernate.load(Ordering::Relaxed) {
                let _ = self.mmio.read16(off);
            }
            self.mmio.read16(off)
        }
    }

    fn wr(&self, off: u64, value: u32) {
        // SAFETY: as `rd`, for writable 32-bit registers.
        unsafe { self.mmio.write32(off, value) }
    }

    /// Linux `AT_WRITE_FLUSH`.
    fn flush(&self) {
        // SAFETY: offset 0 is the identity dword of the configuration
        // space mirror; the read only posts earlier writes.
        let _ = unsafe { self.mmio.read32(0) };
    }

    fn with_phy<R>(&self, f: impl FnOnce(&Phy<'_>) -> R) -> R {
        let _mdio = self.mdio.lock();
        f(&Phy(self))
    }

    /// Linux `atl1c_wait_mdio_idle`.
    fn mdio_wait_idle(&self) -> bool {
        for _ in 0..MDIO_MAX_AC_TO {
            if self.rd(REG_MDIO_CTRL) & (MDIO_CTRL_BUSY | MDIO_CTRL_START) == 0 {
                return true;
            }
            udelay(10);
        }
        false
    }

    /// Linux `atl1c_wait_until_idle`: 0 once `bits` are idle, else the last
    /// idle status read.
    fn wait_until_idle(&self, bits: u32) -> u32 {
        let mut data = 0;
        for _ in 0..AT_HW_MAX_IDLE_DELAY {
            data = self.rd(REG_IDLE_STATUS);
            if data & bits == 0 {
                return 0;
            }
            msleep(1);
        }
        data
    }

    /// Linux `atl1c_irq_disable`, minus `synchronize_irq` (the INTx
    /// callback checks the device state itself).
    fn irq_disable(&self) {
        self.wr(REG_IMR, 0);
        self.wr(REG_ISR, ISR_DIS_INT);
        self.flush();
    }

    /// Linux `atl1c_pcie_patch`.
    fn pcie_patch(&self) {
        // The PCIe clock may switch to 25 MHz.
        let master = self.rd(REG_MASTER_CTRL) & !MASTER_CTRL_CLK_SEL_DIS;
        self.wr(REG_MASTER_CTRL, master);
        if matches!(self.chip, Chip::L1c | Chip::L2c) {
            let data = self.rd(REG_PCIE_PHYMISC);
            self.wr(REG_PCIE_PHYMISC, data | PCIE_PHYMISC_FORCE_RCV_DET);
        } else if master & MASTER_CTRL_WAKEN_25M == 0 {
            self.wr(REG_MASTER_CTRL, master | MASTER_CTRL_WAKEN_25M);
        }
        if self.chip == Chip::L2cB && self.revision == L2CB_V10 {
            let mut data = self.rd(REG_PCIE_PHYMISC2);
            data = field_set(
                data,
                3,
                PCIE_PHYMISC2_CDR_BW_SHIFT,
                L2CB1_PCIE_PHYMISC2_CDR_BW,
            );
            data = field_set(
                data,
                3,
                PCIE_PHYMISC2_L0S_TH_SHIFT,
                L2CB1_PCIE_PHYMISC2_L0S_TH,
            );
            self.wr(REG_PCIE_PHYMISC2, data);
            // Extend the L1 sync timer.
            let link = self.rd(REG_LINK_CTRL);
            self.wr(REG_LINK_CTRL, link | LINK_CTRL_EXT_SYNC);
        }
        if matches!(self.chip, Chip::L2cB | Chip::L1d) {
            let pm = self.rd(REG_PM_CTRL);
            self.wr(REG_PM_CTRL, pm | PM_CTRL_L0S_BUFSRX_EN);
            // Clear the vendor message.
            let dbg = self.rd(REG_DMA_DBG);
            self.wr(REG_DMA_DBG, dbg & !DMA_DBG_VENDOR_MSG);
        }
    }

    /// Linux `atl1c_reset_pcie(hw, ATL1C_PCIE_L0S_L1_DISABLE)`. The PCI
    /// command and AER fix-ups Linux makes through configuration space are
    /// the kernel's: INTx is enabled by `bind_intx` through the KABI.
    fn reset_pcie(&self) {
        // The WoL status is read-clear.
        let _ = self.rd(REG_WOL_CTRL);
        self.wr(REG_WOL_CTRL, 0);
        let ltssm = self.rd(REG_LTSSM_ID_CTRL);
        self.wr(REG_LTSSM_ID_CTRL, ltssm & !LTSSM_ID_EN_WRO);
        self.pcie_patch();
        self.set_aspm(0);
        msleep(5);
    }

    /// Linux `atl1c_set_aspm` with the L0s/L1 support flags cleared, the
    /// state `atl1c_disable_l0s_l1` leaves: ASPM stays off, the L1 entry
    /// timer and SerDes power bits still follow the link speed.
    fn set_aspm(&self, speed: u32) {
        let mut pm = self.rd(REG_PM_CTRL)
            & !(PM_CTRL_ASPM_L1_EN | PM_CTRL_ASPM_L0S_EN | PM_CTRL_MAC_ASPM_CHK);
        let fast = speed == 1000 || speed == 100;
        if matches!(self.chip, Chip::L2cB2 | Chip::L1d2) {
            pm &= !PMCTRL_TXL1_AFTER_L0S;
            let timer = if fast { L1D_PMCTRL_L1_ENTRY_TM_16US } else { 1 };
            pm = field_set(
                pm,
                L1D_PMCTRL_L1_ENTRY_TM_MASK,
                PM_CTRL_L1_ENTRY_SHIFT,
                timer,
            );
        } else {
            let timer = if !fast {
                1
            } else if self.chip == Chip::L2cB {
                L2CB1_PM_CTRL_L1_ENTRY_TM
            } else {
                L1C_PM_CTRL_L1_ENTRY_TM
            };
            pm = field_set(
                pm,
                PM_CTRL_L1_ENTRY_TIMER_MASK,
                PM_CTRL_L1_ENTRY_SHIFT,
                timer,
            );
        }
        if matches!(self.chip, Chip::L2cB | Chip::L1d | Chip::L2cB2 | Chip::L1d2) {
            pm = field_set(pm, 0xf, PM_CTRL_PM_REQ_TIMER_SHIFT, PM_CTRL_PM_REQ_TO_DEF);
            pm |= PM_CTRL_RCVR_WT_TIMER | PM_CTRL_SERDES_PD_EX_L1 | PM_CTRL_CLK_SWH_L1;
            pm &= !(PM_CTRL_SERDES_L1_EN
                | PM_CTRL_SERDES_PLL_L1_EN
                | PM_CTRL_SERDES_BUFS_RX_L1_EN
                | PM_CTRL_SA_DLY_EN
                | PM_CTRL_HOTRST);
            if speed == 0 || self.chip == Chip::L2cB {
                pm &= !PM_CTRL_ASPM_L0S_EN;
            }
        } else {
            pm = field_set(pm, PM_CTRL_L1_ENTRY_TIMER_MASK, PM_CTRL_L1_ENTRY_SHIFT, 0);
            if speed != 0 {
                pm |=
                    PM_CTRL_SERDES_L1_EN | PM_CTRL_SERDES_PLL_L1_EN | PM_CTRL_SERDES_BUFS_RX_L1_EN;
                pm &= !(PM_CTRL_SERDES_PD_EX_L1
                    | PM_CTRL_CLK_SWH_L1
                    | PM_CTRL_ASPM_L0S_EN
                    | PM_CTRL_ASPM_L1_EN);
            } else {
                pm |= PM_CTRL_CLK_SWH_L1;
                pm &= !(PM_CTRL_SERDES_L1_EN
                    | PM_CTRL_SERDES_PLL_L1_EN
                    | PM_CTRL_SERDES_BUFS_RX_L1_EN
                    | PM_CTRL_ASPM_L0S_EN);
            }
        }
        self.wr(REG_PM_CTRL, pm);
    }

    /// Linux `atl1c_phy_reset`, with hibernation left enabled
    /// (`ATL1C_HIB_DISABLE` is never set). False when the PHY's
    /// link-change interrupt could not be enabled.
    fn phy_reset(&self) -> bool {
        let (hold, release) = wol::phy_reset_words(self.rd(REG_GPHY_CTRL));
        self.wr(REG_GPHY_CTRL, hold);
        self.flush();
        udelay(10);
        self.wr(REG_GPHY_CTRL, release);
        self.flush();
        udelay(wol::PHY_RESET_WAIT_US);
        let l2cb = matches!(self.chip, Chip::L2cB | Chip::L2cB2);
        let l1d = matches!(self.chip, Chip::L1d | Chip::L1d2);
        self.with_phy(|phy| {
            if self.chip == Chip::L2cB {
                // Switch the clock.
                if let Ok(data) = phy.read_dbg(MIIDBG_CFGLPSPD) {
                    let _ = phy.write_dbg(MIIDBG_CFGLPSPD, data & !CFGLPSPD_RSTCNT_CLK125SW);
                }
            }
            if l2cb {
                // TX half-amplitude fix.
                if let Ok(data) = phy.read_dbg(MIIDBG_CABLE1TH_DET) {
                    let _ = phy.write_dbg(MIIDBG_CABLE1TH_DET, data | CABLE1TH_DET_EN);
                }
                // Lower the voltage.
                if let Ok(data) = phy.read_dbg(MIIDBG_VOLT_CTRL) {
                    let _ = phy.write_dbg(MIIDBG_VOLT_CTRL, data & !VOLT_CTRL_SWLOWEST);
                }
            }
            // Power-saving and hibernation defaults.
            let legcyps = if l1d {
                L1D_LEGCYPS_DEF
            } else {
                L1C_LEGCYPS_DEF
            };
            let _ = phy.write_dbg(MIIDBG_LEGCYPS, legcyps);
            let _ = phy.write_dbg(MIIDBG_SYSMODCTRL, SYSMODCTRL_IECHOADJ_DEF);
            if l1d || self.chip == Chip::L2cB2 {
                // AZ (EEE) off by default.
                let lpi = self.rd(REG_LPI_CTRL);
                self.wr(REG_LPI_CTRL, lpi & !LPI_CTRL_EN);
                let _ = phy.write_ext(MIIEXT_ANEG, MIIEXT_LOCAL_EEEADV, 0);
                let _ = phy.write_ext(MIIEXT_PCS, MIIEXT_CLDCTRL3, L2CB_CLDCTRL3);
            }
            let _ = phy.write_dbg(MIIDBG_ANACTRL, ANACTRL_DEF);
            let _ = phy.write_dbg(MIIDBG_SRDSYSMOD, SRDSYSMOD_DEF);
            let _ = phy.write_dbg(MIIDBG_TST10BTCFG, TST10BTCFG_DEF);
            // UNH-IOL test issue: set bit 7.
            let _ = phy.write_dbg(MIIDBG_TST100BTCFG, TST100BTCFG_DEF | TST100BTCFG_LITCH_EN);
            phy.write(MII_IER, IER_LINK_UP | IER_LINK_DOWN).is_ok()
        })
    }

    /// Linux `atl1c_phy_init` for `MEDIA_TYPE_AUTO_SENSOR` with
    /// `atl1c_phy_setup_adv` advertising every supported mode.
    fn phy_init(&self) -> Result<(), i32> {
        if self.chip == Chip::Mt {
            return Ok(());
        }
        let giga = if self.gigabit {
            ADVERTISE_1000HALF | ADVERTISE_1000FULL
        } else {
            0
        };
        self.with_phy(|phy| {
            phy.read(MII_PHYSID1)?;
            phy.read(MII_PHYSID2)?;
            phy.restart_autoneg(
                ADVERTISE_10HALF | ADVERTISE_10FULL | ADVERTISE_100HALF | ADVERTISE_100FULL,
                giga,
            )
        })
        .map_err(|()| -5)
    }

    /// Linux `atl1c_get_link_status`.
    fn link_status(&self, phy: &Phy<'_>) -> bool {
        if self.chip == Chip::Mt {
            return self.rd(REG_MT_SPEED) != 0;
        }
        // BMSR latches a link loss: read it twice.
        let _ = phy.read(MII_BMSR);
        phy.read(MII_BMSR)
            .is_ok_and(|bmsr| bmsr & BMSR_LSTATUS != 0)
    }

    /// Linux `atl1c_get_speed_and_duplex`: Mb/s and full duplex.
    fn speed_and_duplex(&self, phy: &Phy<'_>) -> Option<(u32, bool)> {
        if self.chip == Chip::Mt {
            let speed = self.rd(REG_MT_SPEED);
            return (speed != 0 && speed != u32::MAX).then_some((speed, true));
        }
        let pssr = phy.read(MII_GIGA_PSSR).ok()?;
        if pssr & GIGA_PSSR_SPD_DPLX_RESOLVED == 0 {
            return None;
        }
        let speed = match pssr & GIGA_PSSR_SPEED {
            GIGA_PSSR_1000MBS => 1000,
            GIGA_PSSR_100MBS => 100,
            GIGA_PSSR_10MBS => 10,
            _ => return None,
        };
        Some((speed, pssr & GIGA_PSSR_DPLX != 0))
    }

    /// Linux `atl1c_post_phy_linkchg`; `speed` 0 is a link loss.
    fn post_phy_linkchg(&self, phy: &Phy<'_>, speed: u32) {
        let adjust = matches!(self.chip, Chip::L2cB | Chip::L2cB2 | Chip::L1d | Chip::L1d2)
            && self.link_patch;
        if speed != 0 {
            if self.chip == Chip::L1d2 {
                // AZ detection threshold by cable length.
                if let Ok(cable) = phy.read_ext(MIIEXT_PCS, MIIEXT_CLDCTRL6) {
                    let az = if cable & CLDCTRL6_CAB_LEN_MASK > CLDCTRL6_CAB_LEN_SHORT {
                        AZ_ANADECT_LONG
                    } else {
                        AZ_ANADECT_DEF
                    };
                    let _ = phy.write_dbg(MIIDBG_AZ_ANADECT, az);
                }
            }
            if adjust && speed == 100 {
                let _ = phy.write_dbg(MIIDBG_MSE16DB, L1D_MSE16DB_UP);
                let _ = phy.write_dbg(MIIDBG_SYSMODCTRL, L1D_SYSMODCTRL_IECHOADJ_DEF);
            }
        } else if adjust {
            let _ = phy.write_dbg(MIIDBG_SYSMODCTRL, SYSMODCTRL_IECHOADJ_DEF);
            let _ = phy.write_dbg(MIIDBG_MSE16DB, L1D_MSE16DB_DOWN);
        }
    }

    /// Linux `atl1c_stop_mac`: 0, or the idle status left busy.
    fn stop_mac(&self) -> u32 {
        let rxq = self.rd(REG_RXQ_CTRL);
        self.wr(REG_RXQ_CTRL, rxq & !RXQ_CTRL_EN);
        let txq = self.rd(REG_TXQ_CTRL);
        self.wr(REG_TXQ_CTRL, txq & !TXQ_CTRL_EN);
        let _ = self.wait_until_idle(IDLE_STATUS_RXQ_BUSY | IDLE_STATUS_TXQ_BUSY);
        let mac = self.rd(REG_MAC_CTRL);
        self.wr(REG_MAC_CTRL, mac & !(MAC_CTRL_TX_EN | MAC_CTRL_RX_EN));
        self.wait_until_idle(IDLE_STATUS_TXMAC_BUSY | IDLE_STATUS_RXMAC_BUSY)
    }

    /// Linux `atl1c_reset_mac`: stop, soft-reset and wait for every block
    /// to idle, then hand speed/duplex to the driver.
    fn reset_mac(&self) -> Result<(), i32> {
        let _ = self.stop_mac();
        let master = self.rd(REG_MASTER_CTRL) | MASTER_CTRL_OOB_DIS;
        self.wr(REG_MASTER_CTRL, master | MASTER_CTRL_SOFT_RST);
        self.flush();
        msleep(10);
        let busy = self.wait_until_idle(IDLE_STATUS_MASK);
        if busy != 0 {
            narf_module_rt::printkln!("atl1c: MAC not idle after reset ({busy:#x})");
            return Err(-5);
        }
        self.wr(REG_MASTER_CTRL, master & !MASTER_CTRL_SOFT_RST);
        let mac = self.rd(REG_MAC_CTRL);
        self.wr(REG_MAC_CTRL, mac | MAC_CTRL_SPEED_MODE_SW);
        let serdes = self.rd(REG_SERDES);
        match self.chip {
            Chip::L2cB => self.wr(
                REG_SERDES,
                serdes & !(SERDES_PHY_CLK_SLOWDOWN | SERDES_MAC_CLK_SLOWDOWN),
            ),
            Chip::L2cB2 | Chip::L1d2 => self.wr(
                REG_SERDES,
                serdes | SERDES_PHY_CLK_SLOWDOWN | SERDES_MAC_CLK_SLOWDOWN,
            ),
            _ => {}
        }
        if self.mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Linux `atl1c_start_mac` for a resolved link.
    fn start_mac(&self, speed: u32, full: bool) {
        let txq = self.rd(REG_TXQ_CTRL) | TXQ_CTRL_EN;
        let rxq = self.rd(REG_RXQ_CTRL) | RXQ_CTRL_EN;
        let mut mac = self.rd(REG_MAC_CTRL)
            | MAC_CTRL_TX_EN
            | MAC_CTRL_TX_FLOW
            | MAC_CTRL_RX_EN
            | MAC_CTRL_RX_FLOW
            | MAC_CTRL_ADD_CRC
            | MAC_CTRL_PAD
            | MAC_CTRL_BC_EN
            | MAC_CTRL_SINGLE_PAUSE_EN
            | MAC_CTRL_HASH_ALG_CRC32;
        if full {
            mac |= MAC_CTRL_DUPLX;
        } else {
            mac &= !MAC_CTRL_DUPLX;
        }
        let mac_speed = if speed == 1000 {
            MAC_CTRL_SPEED_1000
        } else {
            MAC_CTRL_SPEED_10_100
        };
        mac = field_set(mac, MAC_CTRL_SPEED_MASK, MAC_CTRL_SPEED_SHIFT, mac_speed);
        mac = field_set(
            mac,
            MAC_CTRL_PRMLEN_MASK,
            MAC_CTRL_PRMLEN_SHIFT,
            PREAMBLE_LEN,
        );
        self.wr(REG_TXQ_CTRL, txq);
        self.wr(REG_RXQ_CTRL, rxq);
        self.wr(REG_MAC_CTRL, mac);
    }

    /// Linux `atl1c_hw_set_mac_addr`.
    fn set_mac_addr(&self, mac: &[u8; 6]) {
        self.wr(
            REG_MAC_STA_ADDR,
            u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]),
        );
        self.wr(
            REG_MAC_STA_ADDR + 4,
            u32::from(u16::from_be_bytes([mac[0], mac[1]])),
        );
    }

    /// Linux `atl1c_read_current_addr`.
    fn read_current_addr(&self) -> Option<[u8; 6]> {
        let low = self.rd(REG_MAC_STA_ADDR).to_be_bytes();
        let high = (self.rd(REG_MAC_STA_ADDR + 4) as u16).to_be_bytes();
        let mac = [high[0], high[1], low[0], low[1], low[2], low[3]];
        (!self.mmio.failed() && valid_ether(&mac)).then_some(mac)
    }

    /// Linux `atl1c_check_eeprom_exist`.
    fn eeprom_exists(&self) -> bool {
        self.rd(REG_TWSI_DEBUG) & TWSI_DEBUG_DEV_EXIST != 0
            || self.rd(REG_MASTER_CTRL) & MASTER_CTRL_OTP_SEL != 0
    }

    /// Linux `atl1c_get_permanent_address`: the BIOS-loaded address first,
    /// then a reload from the EEPROM / OTP through TWSI.
    fn permanent_address(&self) -> Option<[u8; 6]> {
        if let Some(mac) = self.read_current_addr() {
            return Some(mac);
        }
        let otp = self.rd(REG_OTP_CTRL);
        let old_chip = matches!(self.chip, Chip::L1c | Chip::L2c);
        let mut raised = false;
        if self.eeprom_exists() {
            if old_chip && otp & OTP_CTRL_CLK_EN == 0 {
                self.wr(REG_OTP_CTRL, otp | OTP_CTRL_CLK_EN);
                self.flush();
                msleep(1);
            }
            if matches!(self.chip, Chip::L2cB | Chip::L2cB2) {
                // Raise the voltage for the load.
                self.with_phy(|phy| {
                    if let Ok(data) = phy.read_dbg(MIIDBG_ANACTRL) {
                        let _ = phy.write_dbg(MIIDBG_ANACTRL, data & !ANACTRL_HB_EN);
                    }
                    if let Ok(data) = phy.read_dbg(MIIDBG_VOLT_CTRL) {
                        let _ = phy.write_dbg(MIIDBG_VOLT_CTRL, data | VOLT_CTRL_SWLOWEST);
                    }
                });
                udelay(20);
                raised = true;
            }
            let twsi = self.rd(REG_TWSI_CTRL) | TWSI_CTRL_SW_LDSTART;
            self.wr(REG_TWSI_CTRL, twsi);
            let mut loaded = false;
            for _ in 0..AT_TWSI_EEPROM_TIMEOUT {
                msleep(10);
                if self.rd(REG_TWSI_CTRL) & TWSI_CTRL_SW_LDSTART == 0 {
                    loaded = true;
                    break;
                }
            }
            if !loaded {
                return None;
            }
        }
        if old_chip {
            self.wr(REG_OTP_CTRL, otp & !OTP_CTRL_CLK_EN);
            msleep(1);
        }
        if raised {
            self.with_phy(|phy| {
                if let Ok(data) = phy.read_dbg(MIIDBG_ANACTRL) {
                    let _ = phy.write_dbg(MIIDBG_ANACTRL, data | ANACTRL_HB_EN);
                }
                if let Ok(data) = phy.read_dbg(MIIDBG_VOLT_CTRL) {
                    let _ = phy.write_dbg(MIIDBG_VOLT_CTRL, data & !VOLT_CTRL_SWLOWEST);
                }
            });
            udelay(20);
        }
        self.read_current_addr()
    }

    /// Linux `atl1c_read_mac_addr`: the permanent address, else a random
    /// locally administered one (`eth_random_addr`).
    fn read_mac_addr(&self) -> Result<[u8; 6], i32> {
        if let Some(mac) = self.permanent_address() {
            return Ok(mac);
        }
        let mut mac = [0u8; 6];
        // SAFETY: six writable local bytes.
        if unsafe { kabi::narf_random_bytes(mac.as_mut_ptr(), mac.len()) } != 0 {
            return Err(-5);
        }
        mac[0] = (mac[0] & 0xfe) | 0x02;
        narf_module_rt::printkln!("atl1c: no valid permanent address; using a random one");
        Ok(mac)
    }

    /// Linux `atl1c_configure_des_ring` for one TX and one RX queue; the
    /// high-priority TPD ring is programmed too, as Linux does.
    fn configure_des_ring(&self, rings_bus: u64) {
        let tpd0 = rings_bus + TPD0_OFF as u64;
        let tpd1 = rings_bus + TPD1_OFF as u64;
        let rfd = rings_bus + RFD_OFF as u64;
        let rrd = rings_bus + RRD_OFF as u64;
        self.wr(REG_TX_BASE_ADDR_HI, (tpd0 >> 32) as u32);
        self.wr(REG_TPD_PRI0_ADDR_LO, tpd0 as u32);
        self.wr(REG_TPD_PRI1_ADDR_LO, tpd1 as u32);
        self.wr(REG_TPD_RING_SIZE, TPD_COUNT as u32);
        self.wr(REG_RX_BASE_ADDR_HI, (rfd >> 32) as u32);
        self.wr(REG_RFD0_HEAD_ADDR_LO, rfd as u32);
        self.wr(REG_RFD_RING_SIZE, RFD_COUNT as u32);
        self.wr(REG_RX_BUF_SIZE, RX_BUF_LEN as u32);
        self.wr(REG_RRD0_HEAD_ADDR_LO, rrd as u32);
        self.wr(REG_RRD_RING_SIZE, RFD_COUNT as u32);
        if self.chip == Chip::L2cB {
            self.wr(REG_SRAM_RXF_LEN, 0x02a0);
            self.wr(REG_SRAM_TXF_LEN, 0x0100);
            self.wr(REG_SRAM_RXF_ADDR, 0x029f_0000);
            self.wr(REG_SRAM_RFD0_INFO, 0x02bf_02a0);
            self.wr(REG_SRAM_TXF_ADDR, 0x03bf_02c0);
            self.wr(REG_SRAM_TRD_ADDR, 0x03df_03c0);
            // TX watermark to enter L1, and the RXD threshold.
            self.wr(REG_TXF_WATER_MARK, 0);
            self.wr(REG_RXD_DMA_CTRL, 0);
        }
        // Load every base address above.
        self.wr(REG_LOAD_PTR, 1);
    }

    /// Linux `hw->dmar_block` after `atl1c_configure_tx`: the DMA read
    /// request size, never above the function's Max_Read_Request_Size.
    /// Linux raises a BIOS value below 512 bytes with `pcie_set_readrq`;
    /// that register is the kernel's, so a smaller one is honoured here.
    fn dmar_block(&self) -> u32 {
        let mrrs = (self.rd(REG_DEVICE_CTRL) >> DEVICE_CTRL_MAXRRS_SHIFT) & 7;
        mrrs.min(DMA_REQ_1024)
    }

    /// Linux `atl1c_configure_mac` with `atl1c_configure_tx`,
    /// `atl1c_configure_rx` and `atl1c_configure_dma`.
    fn configure_mac(&self, rings_bus: u64) {
        let mut master = self.rd(REG_MASTER_CTRL)
            & !(MASTER_CTRL_TX_ITIMER_EN | MASTER_CTRL_RX_ITIMER_EN | MASTER_CTRL_INT_RDCLR);
        self.wr(REG_ISR, u32::MAX);
        self.wr(REG_WOL_CTRL, 0);
        // `ATL1C_CLK_GATING_EN` is never set.
        self.wr(REG_CLK_GATING_CTRL, 0);
        self.wr(REG_INT_RETRIG_TIMER, ICT & INT_RETRIG_TIMER_MASK);
        self.configure_des_ring(rings_bus);
        self.wr(
            REG_IRQ_MODRT_TIMER_INIT,
            (TX_IMT & IRQ_MODRT_TIMER_MASK)
                | ((RX_IMT & IRQ_MODRT_TIMER_MASK) << IRQ_MODRT_RX_TIMER_SHIFT),
        );
        master |= MASTER_CTRL_TX_ITIMER_EN | MASTER_CTRL_RX_ITIMER_EN | MASTER_CTRL_SA_TIMER_EN;
        self.wr(REG_MASTER_CTRL, master);
        self.wr(REG_SMB_STAT_TIMER, SMB_TIMER & SMB_STAT_TIMER_MASK);
        self.wr(REG_MTU, MTU_REG);

        self.wr(
            REG_TX_TSO_OFFLOAD_THRESH,
            (MAX_TSO_FRAME_SIZE >> 3) & TX_TSO_OFFLOAD_THRESH_MASK,
        );
        let txq = if matches!(self.chip, Chip::L2cB | Chip::L2cB2) {
            L2CB_TXQ_CFGV
        } else {
            L1C_TXQ_CFGV
        };
        self.wr(REG_TXQ_CTRL, txq);

        let mut rxq = (RFD_BURST & RXQ_RFD_BURST_NUM_MASK) << RXQ_RFD_BURST_NUM_SHIFT;
        if self.chip != Chip::L1d2 && self.device_id & 1 != 0 {
            // ASPM throughput limit for the gigabit parts.
            rxq = field_set(rxq, ASPM_THRUPUT_LIMIT_MASK, 0, ASPM_THRUPUT_LIMIT_100M);
        }
        self.wr(REG_RXQ_CTRL, rxq);

        self.wr(
            REG_DMA_CTRL,
            DMA_CTRL_RORDER_MODE_OUT
                | DMA_CTRL_RREQ_PRI_DATA
                | (self.dmar_block() << DMA_CTRL_RREQ_BLEN_SHIFT)
                | DMA_CTRL_WDLY_CNT_DEF
                | DMA_CTRL_RDLY_CNT_DEF,
        );
    }

    /// Linux `atl1c_phy_to_ps_link`: go to the slowest mode of the partner.
    /// Returns the speed and full duplex that the link then has.
    fn phy_to_ps_link(&self) -> (u32, bool) {
        let restarted = self.with_phy(|phy| {
            let link = self.link_status(phy);
            let lpa = if link {
                phy.read(MII_LPA).unwrap_or(0)
            } else {
                0
            };
            let target = wol::ps_link_target(link, lpa);
            let Some(modes) = target.advertise else {
                return Err((10, false));
            };
            let _ = phy.restart_autoneg(modes, 0);
            Ok(lpa != 0)
        });
        match restarted {
            Err(no_link) => return no_link,
            Ok(false) => return (0, true),
            Ok(true) => {}
        }
        for _ in 0..AT_SUSPEND_LINK_TIMEOUT {
            msleep(100);
            let link = self.with_phy(|phy| {
                self.link_status(phy)
                    .then(|| self.speed_and_duplex(phy).unwrap_or((0, true)))
            });
            if let Some(link) = link {
                return link;
            }
        }
        (0, true)
    }

    /// Linux `atl1c_power_saving`. With no wake-up source the PHY loses its
    /// power.
    fn power_saving(&self, wufc: u32, speed: u32, full_duplex: bool) {
        let program = wol::power_saving_program(
            self.rd(REG_MASTER_CTRL),
            self.rd(REG_MAC_CTRL),
            self.rd(REG_GPHY_CTRL),
            wufc,
            speed == 1000,
            full_duplex,
            self.chip == Chip::L2cB && self.revision == wol::L2CB_V11_REV,
        );
        if wufc != 0 {
            self.with_phy(|phy| {
                if wol::phy_wake_setup(wufc) {
                    let _ = phy.write(MII_IER, IER_LINK_UP);
                }
                let _ = phy.read(MII_ISR);
            });
        }
        wol::apply_power_saving(&mut &*self, &program);
    }
}

impl wol::RegBank for &Hw {
    fn read32(&self, offset: u64) -> u32 {
        self.rd(offset)
    }
    fn write32(&mut self, offset: u64, value: u32) {
        self.wr(offset, value);
    }
}

impl Phy<'_> {
    /// Linux `atl1c_read_phy_core` / `atl1c_write_phy_core` (PHY polling
    /// is only used on FPGA versions, so it is never stopped or started).
    fn core(&self, ext: bool, dev: u8, reg: u16, data: Option<u16>) -> Result<u16, ()> {
        let hw = self.0;
        // Only l2c_b2 and l1d_2 may use the slow clock while hibernating.
        let clock = if matches!(hw.chip, Chip::L2cB2 | Chip::L1d2)
            && hw.hibernate.load(Ordering::Relaxed)
        {
            MDIO_CTRL_CLK_25_128
        } else {
            MDIO_CTRL_CLK_25_4
        };
        let mut ctrl = MDIO_CTRL_SPRES_PRMBL | (clock << MDIO_CTRL_CLK_SEL_SHIFT) | MDIO_CTRL_START;
        if ext {
            hw.wr(
                REG_MDIO_EXTN,
                ((u32::from(dev) & MDIO_EXTN_DEVAD_MASK) << MDIO_EXTN_DEVAD_SHIFT) | u32::from(reg),
            );
            ctrl |= MDIO_CTRL_MODE_EXT;
        } else {
            ctrl |= (u32::from(reg) & MDIO_CTRL_REG_MASK) << MDIO_CTRL_REG_SHIFT;
        }
        match data {
            Some(value) => ctrl |= u32::from(value),
            None => ctrl |= MDIO_CTRL_OP_READ,
        }
        hw.wr(REG_MDIO_CTRL, ctrl);
        if !hw.mdio_wait_idle() {
            return Err(());
        }
        if data.is_some() {
            return Ok(0);
        }
        Ok((hw.rd(REG_MDIO_CTRL) & MDIO_CTRL_DATA_MASK) as u16)
    }

    fn read(&self, reg: u16) -> Result<u16, ()> {
        self.core(false, 0, reg, None)
    }

    fn write(&self, reg: u16, value: u16) -> Result<(), ()> {
        self.core(false, 0, reg, Some(value)).map(|_| ())
    }

    /// Linux `atl1c_restart_autoneg` and `atl1c_phy_setup_adv`.
    fn restart_autoneg(&self, modes: u16, giga: u16) -> Result<(), ()> {
        self.write(
            MII_ADVERTISE,
            ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM | modes,
        )?;
        self.write(MII_CTRL1000, giga)?;
        self.write(MII_BMCR, BMCR_RESET | BMCR_ANENABLE | BMCR_ANRESTART)
    }

    fn read_ext(&self, dev: u8, reg: u16) -> Result<u16, ()> {
        self.core(true, dev, reg, None)
    }

    fn write_ext(&self, dev: u8, reg: u16, value: u16) -> Result<(), ()> {
        self.core(true, dev, reg, Some(value)).map(|_| ())
    }

    /// Linux `atl1c_read_phy_dbg`.
    fn read_dbg(&self, reg: u16) -> Result<u16, ()> {
        self.write(MII_DBG_ADDR, reg)?;
        self.read(MII_DBG_DATA)
    }

    /// Linux `atl1c_write_phy_dbg`.
    fn write_dbg(&self, reg: u16, value: u16) -> Result<(), ()> {
        self.write(MII_DBG_ADDR, reg)?;
        self.write(MII_DBG_DATA, value)
    }
}

struct TxRing {
    /// Linux `tpd_ring->next_to_use` / `next_to_clean`.
    next_to_use: usize,
    next_to_clean: usize,
    /// Bytes the stack handed over for each in-flight TPD.
    len: [u16; TPD_COUNT],
    /// Watchdog: when the oldest in-flight frame must have completed.
    stall: Option<Deadline>,
}

impl TxRing {
    fn new() -> Self {
        Self {
            next_to_use: 0,
            next_to_clean: 0,
            len: [0; TPD_COUNT],
            stall: None,
        }
    }
}

struct RxRing {
    /// Linux `rrd_ring->next_to_clean`.
    rrd_clean: usize,
    /// Linux `rfd_ring->next_to_clean`: the first RFD the chip owns.
    rfd_clean: usize,
    /// Linux `rfd_ring->next_to_use`: the producer index last posted.
    rfd_use: usize,
}

impl RxRing {
    fn new() -> Self {
        Self {
            rrd_clean: 0,
            rfd_clean: 0,
            rfd_use: 0,
        }
    }
}

enum Rx {
    Frame(usize),
    Dropped,
    Empty,
}

enum Clean {
    Done,
    More,
    Busy,
}

struct Gate<'a>(&'a AtomicBool);
impl<'a> Gate<'a> {
    fn enter(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}
impl Drop for Gate<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Atl1c {
    device: BusDevice,
    hw: Hw,
    /// TPD (normal and high priority), RFD and RRD rings, Linux's
    /// `ring_header`.
    rings: DmaBuffer,
    tx_bufs: DmaBuffer,
    rx_bufs: DmaBuffer,
    mac: [u8; 6],
    rx: Lock<RxRing>,
    tx: Lock<TxRing>,
    /// One budgeted RX pass at a time (interrupt callback or poller).
    rx_cleaning: AtomicBool,
    /// One TX completion walk at a time, so batches reach the stack in order.
    reaping: AtomicBool,
    /// The interrupt callback left RX interrupts masked for the poller.
    rx_irq_off: AtomicBool,
    /// An INTx line is bound and IMR is live.
    intx: AtomicBool,
    /// Linux `ATL1C_WORK_EVENT_RESET`.
    reset_pending: AtomicBool,
    /// Linux `ATL1C_WORK_EVENT_LINK_CHANGE`.
    link_event: AtomicBool,
    link_timer: Lock<Deadline>,
    /// Linux `adapter->link_speed` in Mb/s; 0 while the link is down.
    speed: AtomicU32,
    full_duplex: AtomicBool,
    state: AtomicU8,
    /// Linux `adapter->wol`, a mask of `AT_WUFC_*`.
    wufc: AtomicU32,
    rx_errors: AtomicU32,
    tx_errors: AtomicU32,
}

static DEVICES: Lock<Vec<Arc<Atl1c>>> = Lock::new(Vec::new());

fn lookup(token: u64) -> Option<Arc<Atl1c>> {
    DEVICES
        .lock()
        .iter()
        .find(|nic| nic.device.token == token)
        .cloned()
}

impl Atl1c {
    fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == RUNNING
    }

    fn fail(&self, why: &str) {
        if self.state.swap(FAILED, Ordering::AcqRel) == RUNNING {
            narf_module_rt::printkln!("atl1c: {why}; interface down, DMA retained");
            self.hw.irq_disable();
            let _ = self.hw.stop_mac();
        }
    }

    /// Linux `atl1c_irq_enable`.
    fn irq_enable(&self) {
        self.hw.wr(REG_ISR, 0x7fff_ffff);
        self.rx_irq_off.store(false, Ordering::Release);
        let mask = if self.intx.load(Ordering::Acquire) {
            INTR_MASK
        } else {
            0
        };
        self.hw.wr(REG_IMR, mask);
        self.hw.flush();
    }

    /// Linux `atl1c_alloc_rx_buffer` over fixed copy buffers: post every
    /// RFD up to the one before the chip's next, so one slot stays free.
    fn refill(&self, rx: &mut RxRing) {
        let target = (rx.rfd_clean + RFD_COUNT - 1) % RFD_COUNT;
        if rx.rfd_use == target {
            return;
        }
        while rx.rfd_use != target {
            let slot = rx.rfd_use;
            let buffer = self.rx_bufs.dma_addr_at((slot * BUF_STRIDE) as u64).raw();
            let rfd = self
                .rings
                .cpu_mut_ptr_at::<u64>((RFD_OFF + slot * RFD_SIZE) as u64);
            // SAFETY: `slot < RFD_COUNT`, so the 8-byte RFD lies inside the
            // rings allocation; the chip does not own it until the producer
            // index below moves past it.
            unsafe { core::ptr::write_volatile(rfd, buffer.to_le()) };
            rx.rfd_use = (slot + 1) % RFD_COUNT;
        }
        // The descriptors must be visible before the producer index moves.
        fence(Ordering::SeqCst);
        self.hw.wr(REG_MB_RFD0_PROD_IDX, rx.rfd_use as u32);
    }

    /// Linux `atl1c_reset_dma_ring` followed by `atl1c_configure`. Callers
    /// hold both ring locks with the MAC reset or not yet started, so the
    /// chip touches no descriptor meanwhile. Unlike Linux the RRD ring is
    /// cleared too, so no stale `RXD_UPDATED` survives into the new rings.
    fn configure(&self, rx: &mut RxRing, tx: &mut TxRing) -> Result<(), i32> {
        let hw = &self.hw;
        // SAFETY: the rings mapping is RING_BYTES long and owned by this
        // driver; the chip is stopped (see above).
        unsafe { core::ptr::write_bytes(self.rings.cpu_mut_ptr_at::<u8>(0), 0, RING_BYTES) };
        *tx = TxRing::new();
        *rx = RxRing::new();
        if hw.chip == Chip::Mt {
            // One queue: the multi-queue mode stays off.
            let mode = hw.rd(REG_MT_MODE);
            hw.wr(REG_MT_MODE, mode & !MT_MODE_4Q);
        }
        // `atl1c_set_multi` without a filter list (all multicast, as
        // IFF_ALLMULTI) and `atl1c_restore_vlan` with VLAN RX stripping off,
        // so tagged frames reach the stack intact.
        let mac_ctrl = hw.rd(REG_MAC_CTRL);
        hw.wr(
            REG_MAC_CTRL,
            (mac_ctrl | MAC_CTRL_MC_ALL_EN) & !(MAC_CTRL_PROMIS_EN | MAC_CTRL_RMV_VLAN),
        );
        hw.wr(REG_RX_HASH_TABLE, 0);
        hw.wr(REG_RX_HASH_TABLE + 4, 0);
        // The station address, in case the soft reset dropped it.
        hw.set_mac_addr(&self.mac);
        self.refill(rx);
        hw.configure_mac(self.rings.dma_addr().raw());
        if hw.mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// `atl1c_down` + `atl1c_up` minus the interrupt teardown: reset the
    /// MAC and rebuild the rings. The link is reported down until the next
    /// [`Self::check_link`] restarts the MAC.
    fn hw_restart(&self, rx: &mut RxRing, tx: &mut TxRing) -> Result<(), i32> {
        self.hw.irq_disable();
        self.hw.set_aspm(0);
        self.hw.reset_mac()?;
        msleep(1);
        self.speed.store(0, Ordering::Release);
        self.configure(rx, tx)
    }

    /// Linux `atl1c_check_link_status`. Returns true when the link was lost
    /// and `may_restart` asks for the MAC reset and ring rebuild Linux does
    /// then.
    fn check_link(&self, may_restart: bool) -> bool {
        let hw = &self.hw;
        let (link, resolved) = hw.with_phy(|phy| {
            let link = hw.link_status(phy);
            (link, if link { hw.speed_and_duplex(phy) } else { None })
        });
        if hw.mmio.failed() {
            return false;
        }
        if !link {
            hw.hibernate.store(true, Ordering::Relaxed);
            if self.speed.swap(0, Ordering::AcqRel) == 0 {
                return false;
            }
            narf_module_rt::printkln!("atl1c: link down");
            hw.set_aspm(0);
            hw.with_phy(|phy| hw.post_phy_linkchg(phy, 0));
            return may_restart;
        }
        hw.hibernate.store(false, Ordering::Relaxed);
        let Some((speed, full)) = resolved else {
            // Not resolved yet: Linux leaves the carrier as it was.
            return false;
        };
        if self.speed.load(Ordering::Acquire) != speed
            || self.full_duplex.load(Ordering::Acquire) != full
        {
            hw.set_aspm(speed);
            hw.with_phy(|phy| hw.post_phy_linkchg(phy, speed));
            hw.start_mac(speed, full);
            self.full_duplex.store(full, Ordering::Release);
            self.speed.store(speed, Ordering::Release);
            narf_module_rt::printkln!(
                "atl1c: link up, {speed} Mb/s {} duplex",
                if full { "full" } else { "half" }
            );
        }
        false
    }

    /// Read the GPHY interrupt status to clear it (Linux
    /// `atl1c_clear_phy_int`).
    fn clear_phy_int(&self) {
        self.hw.with_phy(|phy| {
            let _ = phy.read(MII_ISR);
        });
    }

    /// Write one TPD (Linux `atl1c_get_tpd` + `atl1c_tx_map` for a linear
    /// frame without offloads).
    fn write_tpd(&self, slot: usize, buffer: u64, len: u16, word1: u32) {
        let tpd = self
            .rings
            .cpu_mut_ptr_at::<u32>((TPD0_OFF + slot * TPD_SIZE) as u64);
        // SAFETY: `slot < TPD_COUNT`, so the 16-byte TPD lies inside the
        // rings allocation, and the chip does not read it until the
        // producer index moves past it.
        unsafe {
            // buffer_len (CRC added by the MAC), vlan_tag 0.
            core::ptr::write_volatile(tpd, u32::from(len).to_le());
            core::ptr::write_volatile(tpd.add(1), word1.to_le());
            core::ptr::write_volatile(tpd.add(2), (buffer as u32).to_le());
            core::ptr::write_volatile(tpd.add(3), ((buffer >> 32) as u32).to_le());
        }
    }

    /// Linux `atl1c_clean_tx`, followed by the ordered completion report
    /// outside the TX lock.
    fn reap_tx(&self) -> Result<(), i32> {
        let Some(_reaping) = Gate::enter(&self.reaping) else {
            return Ok(());
        };
        let (mut packets, mut bytes) = (0u32, 0u64);
        {
            let mut tx = self.tx.lock();
            let hw_next = usize::from(self.hw.rd16(REG_TPD_PRI0_CIDX));
            if !self.hw.mmio.failed() && hw_next < TPD_COUNT {
                while tx.next_to_clean != hw_next && tx.next_to_clean != tx.next_to_use {
                    let slot = tx.next_to_clean;
                    packets += 1;
                    bytes += u64::from(tx.len[slot]);
                    tx.len[slot] = 0;
                    tx.next_to_clean = (slot + 1) % TPD_COUNT;
                }
                if packets != 0 {
                    tx.stall = (tx.next_to_clean != tx.next_to_use)
                        .then(|| Deadline::after_ms(TX_TIMEOUT_MS));
                }
            }
        }
        if packets != 0 {
            network::tx_complete(self.device.token, packets, bytes)?;
        }
        Ok(())
    }

    fn tx_stalled(&self) -> bool {
        self.tx
            .lock()
            .stall
            .is_some_and(|deadline| deadline.expired())
    }

    /// Recycle `count` RRS entries and their RFDs (Linux `atl1c_clean_rrd`
    /// and `atl1c_clean_rfd`), then repost the freed RFDs.
    fn release(&self, rx: &mut RxRing, rfd_index: usize, count: usize) {
        for _ in 0..count {
            let rrs = self
                .rings
                .cpu_mut_ptr_at::<u32>((RRD_OFF + rx.rrd_clean * RRS_SIZE + 12) as u64);
            // SAFETY: `rrd_clean < RFD_COUNT`, so word3 of this RRS lies
            // inside the rings allocation; clearing RXD_UPDATED hands the
            // entry back to the chip.
            unsafe {
                let word3 = u32::from_le(core::ptr::read_volatile(rrs));
                core::ptr::write_volatile(rrs, (word3 & !RRS_RXD_UPDATED).to_le());
            }
            rx.rrd_clean = (rx.rrd_clean + 1) % RFD_COUNT;
        }
        rx.rfd_clean = (rfd_index + count) % RFD_COUNT;
        self.refill(rx);
    }

    /// One step of Linux `atl1c_clean_rx`: copy the next frame out of its
    /// RFD buffer and recycle the descriptors.
    fn take_frame(&self, out: &mut [u8; RX_BUF_LEN]) -> Rx {
        let mut rx = self.rx.lock();
        if !self.running() {
            return Rx::Empty;
        }
        let rrs = self
            .rings
            .cpu_ptr_at::<u32>((RRD_OFF + rx.rrd_clean * RRS_SIZE) as u64);
        // SAFETY: `rrd_clean < RFD_COUNT`, so the 16-byte RRS lies inside
        // the rings allocation; the chip writes it, hence volatile.
        let word3 = u32::from_le(unsafe { core::ptr::read_volatile(rrs.add(3)) });
        if word3 & RRS_RXD_UPDATED == 0 {
            return Rx::Empty;
        }
        // Read the rest of the status, and the frame, after the flag.
        fence(Ordering::Acquire);
        // SAFETY: as above.
        let word0 = u32::from_le(unsafe { core::ptr::read_volatile(rrs) });
        let rfd_num = ((word0 >> RRS_RX_RFD_CNT_SHIFT) & RRS_RX_RFD_CNT_MASK) as usize;
        let rfd_index = ((word0 >> RRS_RX_RFD_INDEX_SHIFT) & RRS_RX_RFD_INDEX_MASK) as usize;
        if rfd_num == 0 || rfd_index >= RFD_COUNT {
            // Not a status the chip writes for these rings.
            if let Some(count) = log_event(&self.rx_errors) {
                narf_module_rt::printkln!(
                    "atl1c: bad RX status {word0:#010x}; resetting (errors={count})"
                );
            }
            self.reset_pending.store(true, Ordering::Release);
            return Rx::Empty;
        }
        let len = (word3 & RRS_PKT_SIZE_MASK) as usize;
        let error = word3 & (RRS_RX_ERR_SUM | RRS_802_3_LEN_ERR) != 0;
        // Linux drops an over-long or runt frame (and keeps only
        // single-RFD frames, which every frame within RX_BUF_LEN is).
        if error || rfd_num != 1 || !(ETH_HLEN + ETH_FCS_LEN..=RX_BUF_LEN).contains(&len) {
            self.release(&mut rx, rfd_index, rfd_num);
            if let Some(count) = log_event(&self.rx_errors) {
                narf_module_rt::printkln!(
                    "atl1c: dropped RX frame, status {word3:#010x} (errors={count})"
                );
            }
            return Rx::Dropped;
        }
        let frame = len - ETH_FCS_LEN;
        // SAFETY: the RFD buffer of `rfd_index` is BUF_STRIDE bytes of the
        // RX mapping and `frame < RX_BUF_LEN <= BUF_STRIDE`; the chip wrote
        // it before setting RXD_UPDATED and does not reuse it until the RFD
        // is posted again below. `out` is a distinct local buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs
                    .cpu_ptr_at::<u8>((rfd_index * BUF_STRIDE) as u64),
                out.as_mut_ptr(),
                frame,
            );
        }
        self.release(&mut rx, rfd_index, 1);
        Rx::Frame(frame)
    }

    /// Deliver one frame; true when the ring made progress.
    fn receive_one(&self) -> bool {
        let mut frame = [0u8; RX_BUF_LEN];
        match self.take_frame(&mut frame) {
            Rx::Frame(len) => {
                // Outside the ring lock: the stack may re-enter `drain_rx`
                // from a synchronous wait.
                network::deliver(self.device.token, &mut frame[..len]);
                true
            }
            Rx::Dropped => true,
            Rx::Empty => false,
        }
    }

    fn clean_rx(&self, budget: usize) -> Clean {
        let Some(_cleaning) = Gate::enter(&self.rx_cleaning) else {
            return Clean::Busy;
        };
        for _ in 0..budget {
            if !self.receive_one() {
                return Clean::Done;
            }
        }
        Clean::More
    }

    fn restore_rx_irq(&self) {
        if self.rx_irq_off.swap(false, Ordering::AcqRel)
            && self.intx.load(Ordering::Acquire)
            && self.running()
        {
            self.hw.wr(REG_IMR, INTR_MASK);
        }
    }

    /// Linux `atl1c_common_task`'s reset (`atl1c_down` + `atl1c_up`): with
    /// TX admissions closed and both cleaners excluded, reset the MAC,
    /// rebuild the rings and restart it on the current link. Returns false
    /// once the device has failed.
    fn recover(&self, why: &str) -> bool {
        let token = self.device.token;
        let (Some(_reaping), Some(_cleaning)) =
            (Gate::enter(&self.reaping), Gate::enter(&self.rx_cleaning))
        else {
            // A cleaner is mid-pass; retry on the next poll.
            self.reset_pending.store(true, Ordering::Release);
            return true;
        };
        if network::tx_quiesce(token).is_err() {
            self.fail("TX quiesce failed");
            return false;
        }
        let restarted = {
            let mut rx = self.rx.lock();
            let mut tx = self.tx.lock();
            self.running() && self.hw_restart(&mut rx, &mut tx).is_ok()
        };
        if network::tx_reset(token, restarted).is_err() || !restarted {
            self.fail("MAC reset failed");
            return false;
        }
        {
            // `shutdown` stops the device with both ring locks held, so
            // holding them here keeps an unload that raced this pass from
            // being undone by a MAC start or an interrupt unmask.
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            if !self.running() {
                return false;
            }
            let _ = self.check_link(false);
            self.irq_enable();
        }
        narf_module_rt::printkln!("atl1c: {why}; MAC reset and rings rebuilt");
        true
    }

    /// Linux `atl1c_intr`, run in task context by the bound INTx line; the
    /// RX and TX parts are the NAPI passes Linux schedules from it.
    fn interrupt(&self) -> i32 {
        if self.state.load(Ordering::Acquire) == SUSPENDED {
            // Of another function on the line: this one's are masked.
            return self.unmask_line();
        }
        if !self.running() {
            return 1;
        }
        let raw = self.hw.rd(REG_ISR);
        if self.hw.mmio.failed() || raw == u32::MAX {
            self.fail("interrupt status unreadable");
            return 1;
        }
        let status = raw & INTR_MASK;
        if status != 0 && raw & ISR_DIS_INT == 0 {
            if status & ISR_GPHY != 0 {
                self.clear_phy_int();
            }
            // Acknowledge, and hold further interrupts off until the
            // closing ISR write.
            self.hw.wr(REG_ISR, status | ISR_DIS_INT);
            if status & ISR_TX_PKT_0 != 0 && self.reap_tx().is_err() {
                self.fail("TX completion rejected");
                return 1;
            }
            if status & ISR_RX_PKT_0 != 0 {
                match self.clean_rx(RX_BUDGET) {
                    Clean::Done => self.restore_rx_irq(),
                    Clean::More | Clean::Busy => {
                        // Leave the rest to the poller; it unmasks RX once
                        // the ring is drained. Mask first, flag second, so
                        // the poller can never miss the flag for a mask.
                        self.hw.wr(REG_IMR, NORX_INTR_MASK);
                        self.rx_irq_off.store(true, Ordering::Release);
                    }
                }
            }
            if status & ISR_ERROR != 0 {
                // Linux leaves interrupts disabled until the reset's
                // `atl1c_irq_enable`.
                if let Some(count) = log_event(&self.tx_errors) {
                    narf_module_rt::printkln!(
                        "atl1c: hardware error, status {status:#010x} (errors={count})"
                    );
                }
                self.reset_pending.store(true, Ordering::Release);
                return self.unmask_line();
            }
            if status & ISR_OVER != 0 {
                if let Some(count) = log_event(&self.rx_errors) {
                    narf_module_rt::printkln!(
                        "atl1c: TX/RX overflow, status {status:#010x} (errors={count})"
                    );
                }
            }
            if status & (ISR_GPHY | ISR_MANUAL) != 0 {
                self.link_event.store(true, Ordering::Release);
            }
        }
        // Re-enable interrupts, unless a reset still holds them off until
        // its `atl1c_irq_enable`.
        if !self.reset_pending.load(Ordering::Acquire) {
            self.hw.wr(REG_ISR, 0);
        }
        self.unmask_line()
    }

    fn unmask_line(&self) -> i32 {
        // SAFETY: this module bound the device's INTx line in probe.
        if unsafe { ffi::narf_pci_intx_unmask(self.device.token) } != 0 {
            narf_module_rt::printkln!("atl1c: INTx unmask failed; polling");
            self.intx.store(false, Ordering::Release);
            self.hw.wr(REG_IMR, 0);
            return 1;
        }
        0
    }

    /// Bind the function's INTx line; without one the poller does all work.
    /// Linux prefers MSI and falls back to the shared line.
    fn bind_intx(&self) {
        let token = self.device.token;
        let mut vector = 0u16;
        // SAFETY: `irq` has the KABI callback signature and stays mapped
        // until device teardown; the output is a live local.
        let rc = unsafe {
            ffi::narf_pci_intx_bind(token, irq as *const () as usize, token, &mut vector)
        };
        if rc != 0 {
            narf_module_rt::printkln!("atl1c: INTx unavailable ({rc}); polling");
            return;
        }
        let mut command = 0;
        // SAFETY: live output; the KABI checks device authority.
        let rc = unsafe { ffi::narf_pci_command(token, PCI_COMMAND_INTX_DISABLE, 0, &mut command) };
        if rc != 0 || command & PCI_COMMAND_INTX_DISABLE != 0 {
            // SAFETY: releases the line bound just above.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
            narf_module_rt::printkln!("atl1c: INTx enable failed ({rc}); polling");
            return;
        }
        self.intx.store(true, Ordering::Release);
        if self.running() {
            self.irq_enable();
        }
        narf_module_rt::printkln!("atl1c: INTx vector {vector}, interrupt-driven");
    }

    /// Module unload, Linux `atl1c_close` + `atl1c_remove`: interrupts off,
    /// MAC reset, permanent address restored, PHY powered down; then drop
    /// the line, prove bus mastering off, and only then let the kernel free
    /// the DMA mappings.
    fn shutdown(&self) {
        let token = self.device.token;
        let reset = {
            // Both rings held: no post or ring read is mid-flight.
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            self.state.store(STOPPED, Ordering::Release);
            self.hw.irq_disable();
            self.hw.set_aspm(0);
            let reset = self.hw.reset_mac();
            self.hw.set_mac_addr(&self.mac);
            // `atl1c_phy_disable`.
            self.hw.power_saving(0, 0, false);
            reset
        };
        if self.intx.swap(false, Ordering::AcqRel) {
            // SAFETY: the line was bound by this module in probe.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
        }
        let mut command = PCI_COMMAND_MASTER;
        // SAFETY: live output; the KABI checks device authority.
        let rc = unsafe { ffi::narf_pci_command(token, PCI_COMMAND_MASTER, 0, &mut command) };
        let engines = (self.hw.rd(REG_TXQ_CTRL) & TXQ_CTRL_EN)
            | (self.hw.rd(REG_RXQ_CTRL) & RXQ_CTRL_EN)
            | (self.hw.rd(REG_MAC_CTRL) & (MAC_CTRL_TX_EN | MAC_CTRL_RX_EN));
        if reset.is_ok()
            && rc == 0
            && command & PCI_COMMAND_MASTER == 0
            && engines == 0
            && !self.hw.mmio.failed()
        {
            // SAFETY: the MAC is reset with its queues off and bus
            // mastering is off, so nothing can still reach the rings or
            // the copy buffers.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
        }
    }
}

/// The in-band tag Linux would carry in the skb's network offset.
fn tagged(frame: &[u8]) -> bool {
    matches!(u16::from_be_bytes([frame[12], frame[13]]), 0x8100 | 0x88a8)
}

impl network::Nic for Atl1c {
    /// Linux `atl1c_xmit_frame` for a linear frame without offloads.
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        let len = frame.len();
        if len > MAX_TX_FRAME {
            return Err(-90);
        }
        if len < ETH_HLEN {
            return Err(-22);
        }
        let mut tx = self.tx.lock();
        if !self.running() {
            return Err(-5);
        }
        let slot = tx.next_to_use;
        let next = (slot + 1) % TPD_COUNT;
        // Linux `atl1c_tpd_avail`: one TPD always stays free.
        if next == tx.next_to_clean {
            return Err(-11);
        }
        let buffer = self
            .tx_bufs
            .cpu_mut_ptr_at::<u8>((slot * BUF_STRIDE) as u64);
        // SAFETY: each slot owns BUF_STRIDE bytes of the TX mapping and
        // `len <= MAX_TX_FRAME <= BUF_STRIDE`; the chip does not read the
        // slot until the producer index moves past its TPD. The MAC pads
        // runt frames itself (MAC_CTRL_PAD).
        unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), buffer, len) };
        let mut word1 = TPD_EOP;
        if tagged(frame) {
            word1 |= TPD_ETH_TYPE;
        }
        let bus = self.tx_bufs.dma_addr_at((slot * BUF_STRIDE) as u64).raw();
        self.write_tpd(slot, bus, len as u16, word1);
        // The frame and its TPD must be visible before the doorbell.
        fence(Ordering::SeqCst);
        // SAFETY: the 16-bit producer index register of the normal-priority
        // TPD ring (Linux `atl1c_tx_queue`).
        unsafe { self.hw.mmio.write16(REG_TPD_PRI0_PIDX, next as u16) };
        if self.hw.mmio.failed() {
            return Err(-5);
        }
        if tx.next_to_use == tx.next_to_clean {
            tx.stall = Some(Deadline::after_ms(TX_TIMEOUT_MS));
        }
        tx.len[slot] = len as u16;
        tx.next_to_use = next;
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI keeps one slot of `ring_len` free, as `atl1c_tpd_avail`.
        Some(TPD_COUNT as u32)
    }

    fn poll(&self) {
        self.poll_budget();
    }

    fn poll_budget(&self) -> bool {
        if !self.running() {
            return false;
        }
        if !self.intx.load(Ordering::Acquire) {
            // Polled mode: the acknowledgement and event decode of
            // `atl1c_intr`; the RX and TX work follows below.
            let status = self.hw.rd(REG_ISR);
            if status != u32::MAX && status & INTR_MASK != 0 {
                let status = status & INTR_MASK;
                if status & ISR_GPHY != 0 {
                    self.clear_phy_int();
                }
                self.hw.wr(REG_ISR, status);
                if status & ISR_ERROR != 0 {
                    self.reset_pending.store(true, Ordering::Release);
                }
                if status & (ISR_GPHY | ISR_MANUAL) != 0 {
                    self.link_event.store(true, Ordering::Release);
                }
            }
        }
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        let more = match self.clean_rx(RX_BUDGET) {
            Clean::Done => {
                self.restore_rx_irq();
                false
            }
            Clean::More => true,
            // The interrupt callback is cleaning; it or the next poll ends.
            Clean::Busy => false,
        };
        if self.reset_pending.swap(false, Ordering::AcqRel) {
            if !self.recover("hardware error") {
                return false;
            }
        } else if self.tx_stalled() && self.link_up() {
            narf_module_rt::printkln!("atl1c: transmit timed out");
            if !self.recover("TX timeout") {
                return false;
            }
        }
        let link_due = {
            let mut timer = self.link_timer.lock();
            let due = timer.expired();
            if due {
                *timer = Deadline::after_ms(LINK_POLL_MS);
            }
            due
        };
        if (self.link_event.swap(false, Ordering::AcqRel) || link_due)
            && self.check_link(true)
            && !self.recover("link lost")
        {
            return false;
        }
        more
    }

    fn drain_rx(&self) -> bool {
        if !self.running() {
            return false;
        }
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        self.receive_one()
    }

    fn link_up(&self) -> bool {
        self.running() && self.speed.load(Ordering::Acquire) != 0
    }

    fn link_details(&self) -> (u32, u32) {
        if !self.link_up() {
            return (0, 0);
        }
        let duplex = if self.full_duplex.load(Ordering::Acquire) {
            2
        } else {
            1
        };
        (self.speed.load(Ordering::Acquire), duplex)
    }

    fn failed(&self) -> bool {
        !matches!(self.state.load(Ordering::Acquire), RUNNING | SUSPENDED) || self.hw.mmio.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// Linux `atl1c_suspend`.
    fn suspend(&self) {
        {
            // Both rings held: no post or ring read is mid-flight.
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            self.state.store(SUSPENDED, Ordering::Release);
            // `atl1c_down`.
            self.hw.irq_disable();
            self.hw.set_aspm(0);
            // A MAC that does not get idle has its receiver and transmitter
            // off all the same.
            let _ = self.hw.reset_mac();
            msleep(1);
            self.speed.store(0, Ordering::Release);
        }
        let wufc = self.wufc.load(Ordering::Acquire);
        let (speed, full_duplex) = if wufc != 0 {
            self.hw.phy_to_ps_link()
        } else {
            (0, false)
        };
        self.hw.power_saving(wufc, speed, full_duplex);
    }

    /// Linux `atl1c_resume`.
    fn resume(&self) -> Result<(), i32> {
        let hw = &self.hw;
        hw.wr(REG_WOL_CTRL, 0);
        hw.reset_pcie();
        let _ = hw.phy_reset();
        let reset = hw.reset_mac();
        let _ = hw.phy_init();
        let mut rx = self.rx.lock();
        let mut tx = self.tx.lock();
        // `atl1c_up`.
        if let Err(error) = reset.and_then(|()| self.configure(&mut rx, &mut tx)) {
            self.state.store(FAILED, Ordering::Release);
            hw.irq_disable();
            let _ = hw.stop_mac();
            narf_module_rt::printkln!("atl1c: no restart after a sleep; interface down");
            return Err(error);
        }
        self.reset_pending.store(false, Ordering::Release);
        self.link_event.store(false, Ordering::Release);
        self.state.store(RUNNING, Ordering::Release);
        let _ = self.check_link(false);
        self.irq_enable();
        Ok(())
    }

    fn wake_on_lan(&self) -> Option<&dyn platform::wake::WakeOnLan> {
        Some(self)
    }
}

impl platform::wake::WakeOnLan for Atl1c {
    /// Linux `atl1c_get_wol`.
    fn wol(&self) -> (u32, u32) {
        let armed = wol::WolFilters::from_wufc(self.wufc.load(Ordering::Acquire));
        (wol::wol_supported_opts(), wol::wol_opts(armed))
    }

    /// Linux `atl1c_set_wol`.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let filters = wol::wol_filters_from_opts(wolopts).map_err(|_| -95)?;
        let wufc = filters.to_wufc();
        self.wufc.store(wufc, Ordering::Release);
        Ok(wufc != 0)
    }
}

extern "C" fn irq(token: u64) -> i32 {
    match lookup(token) {
        Some(nic) => nic.interrupt(),
        None => 1,
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

/// The fixed PCI identity record (`narf_pci_identity`): revision and
/// subsystem ids, which `BusDevice` does not carry.
fn pci_identity(token: u64) -> Result<[u8; 16], i32> {
    let mut id = [0u8; 16];
    // SAFETY: the KABI validates the token and writes this local record.
    let rc = unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) };
    if rc == 0 {
        Ok(id)
    } else {
        Err(rc)
    }
}

/// Linux `atl1c_get_mac_type`.
fn chip_type(device: u16, mmio: &MmioRegion) -> Chip {
    match device {
        DEV_L2C => Chip::L2c,
        DEV_L2C_B => Chip::L2cB,
        DEV_L2C_B2 => Chip::L2cB2,
        DEV_L1D => Chip::L1d,
        DEV_L1D_2_0 => {
            // SAFETY: the 32-bit multi-queue magic register of this BAR.
            if unsafe { mmio.read32(REG_MT_MAGIC) } == MT_MAGIC {
                Chip::Mt
            } else {
                Chip::L1d2
            }
        }
        _ => Chip::L1c,
    }
}

/// Linux `atl1c_probe` and `atl1c_open`.
fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != VENDOR_ATTANSIC || !PCI_IDS.contains(&device.device) {
        return Err(-19);
    }
    let id = pci_identity(token)?;
    let revision = id[8];
    let subsystem = (
        u16::from_le_bytes([id[4], id[5]]),
        u16::from_le_bytes([id[6], id[7]]),
    );
    device.prepare()?;
    device.enable()?;
    // SAFETY: this probe owns the device context and its BAR grant.
    let mmio = unsafe { platform::map_bar(&device, BAR_MMIO) }.map_err(|()| -5)?;
    if platform::mmio_len(&mmio).is_none_or(|len| len < MIN_MMIO_LEN) {
        return Err(-19);
    }
    let chip = chip_type(device.device, &mmio);
    let hw = Hw {
        mmio,
        chip,
        device_id: device.device,
        revision,
        link_patch: LINK_PATCH_BOARDS.iter().any(|&(did, rev, vendor, sub)| {
            did == device.device && rev == revision && (vendor, sub) == subsystem
        }),
        gigabit: matches!(chip, Chip::L1c | Chip::L1d | Chip::L1d2),
        // Linux `atl1c_sw_init`: assume hibernation until the link is up.
        hibernate: AtomicBool::new(true),
        mdio: Lock::new(()),
    };
    if hw.rd(REG_MASTER_CTRL) == u32::MAX || hw.mmio.failed() {
        return Err(-5);
    }
    hw.reset_pcie();
    // Bring the GPHY up as early as possible, as Linux does; Linux goes on
    // when only the PHY interrupt enable fails.
    if !hw.phy_reset() {
        narf_module_rt::printkln!("atl1c: PHY link-change interrupt not enabled");
    }
    hw.reset_mac()?;
    hw.phy_init()?;
    let mac = hw.read_mac_addr()?;
    hw.set_mac_addr(&mac);
    if hw.mmio.failed() {
        return Err(-5);
    }
    // One shared high-address register per direction: Linux keeps every
    // atl1c mapping below 4 GiB.
    let rings = platform::alloc_dma_masked(&device, RING_BYTES, 32).map_err(|()| -12)?;
    let tx_bufs =
        platform::alloc_dma_masked(&device, TPD_COUNT * BUF_STRIDE, 32).map_err(|()| -12)?;
    let rx_bufs =
        platform::alloc_dma_masked(&device, RFD_COUNT * BUF_STRIDE, 32).map_err(|()| -12)?;
    let nic = Arc::new(Atl1c {
        device,
        hw,
        rings,
        tx_bufs,
        rx_bufs,
        mac,
        rx: Lock::new(RxRing::new()),
        tx: Lock::new(TxRing::new()),
        rx_cleaning: AtomicBool::new(false),
        reaping: AtomicBool::new(false),
        rx_irq_off: AtomicBool::new(false),
        intx: AtomicBool::new(false),
        reset_pending: AtomicBool::new(false),
        link_event: AtomicBool::new(false),
        link_timer: Lock::new(Deadline::after_ms(LINK_POLL_MS)),
        speed: AtomicU32::new(0),
        full_duplex: AtomicBool::new(false),
        state: AtomicU8::new(RUNNING),
        wufc: AtomicU32::new(0),
        rx_errors: AtomicU32::new(0),
        tx_errors: AtomicU32::new(0),
    });
    let configured = {
        let mut rx = nic.rx.lock();
        let mut tx = nic.tx.lock();
        nic.configure(&mut rx, &mut tx)
    };
    if let Err(error) = configured {
        nic.fail("ring setup failed");
        return Err(error);
    }
    // Linux `atl1c_up`: the link check starts the MAC when the PHY already
    // has a link.
    let _ = nic.check_link(false);
    // Clears ISR_DIS_INT; IMR stays 0 until an INTx line is bound.
    nic.irq_enable();
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, mac, nic.clone()) {
        nic.fail("interface registration failed");
        DEVICES.lock().retain(|other| !Arc::ptr_eq(other, &nic));
        return Err(error);
    }
    nic.bind_intx();
    narf_module_rt::printkln!(
        "atl1c: {:04x}:{:04x} rev {revision:#04x}, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        device.vendor,
        device.device,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    Ok(())
}

/// Register every Linux `atl1c_pci_tbl` row.
pub fn register() -> i32 {
    for &device in PCI_IDS {
        // SAFETY: static match name and callback; the kernel owns the match
        // lifetime and removes it before the module text is unmapped.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                VENDOR_ATTANSIC,
                device,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// Called by the macro-generated `narf_module_exit`.
pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        nic.shutdown();
    }
}
