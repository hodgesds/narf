// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/nvidia/. See LICENSES.md.

//! nForce MAC loadable-module datapath over the device KABI.
//!
//! Re-implements the Linux forcedeth sequences (`nv_probe`, `phy_init`,
//! `nv_open`, `nv_start_xmit`/`nv_start_xmit_optimized`, `nv_tx_done`,
//! `nv_rx_process`, `nv_getlen`, `nv_alloc_rx`, `nv_nic_irq`,
//! `nv_napi_poll`, `nv_update_linkspeed`, `nv_linkchange`,
//! `nv_do_nic_poll`'s recovery, `nv_close`, `nv_remove`) on the shared
//! wired-NIC module platform, as a copy-mode driver with one descriptor
//! per frame:
//!
//! * the descriptor format follows the device-id flags exactly as
//!   `nv_probe` chooses it: `DEV_HAS_HIGH_DMA` parts use the 16-byte
//!   `ring_desc_ex` (DESC_VER_3, 39-bit addresses), the others the 8-byte
//!   `ring_desc` (DESC_VER_2 with `DEV_HAS_LARGEDESC`, else DESC_VER_1),
//!   whose single `buf` word is 32 bits wide — so their rings and buffers
//!   are allocated below 4 GiB;
//! * the MAC address is decoded as `nv_probe` does: `DEV_HAS_CORRECT_MACADDR`
//!   first, then the `NVREG_TRANSMITPOLL_MAC_ADDR_REV` bit, else the
//!   reversed BIOS order (which sets the bit); unload restores the
//!   original register contents (`nv_restore_mac_addr`);
//! * the TX `flaglen` length field holds `len - 1`, as in every
//!   `nv_start_xmit` variant;
//! * received descriptors are validated as `nv_rx_process` does: no
//!   `DESCRIPTORVALID` or a hard error drops the frame, `ERROR4` is
//!   resolved through `nv_getlen`, a framing error honours `SUBTRACT1`; the
//!   slot is re-armed either way (`nv_alloc_rx`);
//! * RX cleaning is serialized between the interrupt-driven poller and the
//!   stack's nested drain by one gate held across each budgeted pass and a
//!   ring lock held per descriptor;
//! * a TX descriptor not completed within `NV_WATCHDOG_TIMEO` (5 s), or an
//!   `NVREG_IRQ_RECOVER_ERROR` event, rebuilds both rings and restarts the
//!   engines (the `nv_do_nic_poll` recovery path) and resets the KABI TX
//!   queue instead of failing the device;
//! * a system sleep and Wake-on-LAN follow `nv_suspend`, `nv_resume` and
//!   `nv_set_wol`, with the filter words of the built-in driver's `wol.rs`.

use crate::platform::{self, ffi, network, time::Deadline, BusDevice, Lock};
use crate::wol;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, Ordering};

const NAME: &[u8] = b"forcedeth";
const VENDOR_NVIDIA: u16 = 0x10de;

/// KABI exports this driver needs beyond the shared platform's list.
mod kabi {
    unsafe extern "C" {
        pub fn narf_msi_enable(
            dev: u64,
            want: u16,
            out_count: *mut u16,
            out_base_vector: *mut u16,
            out_addr: *mut u64,
            out_data: *mut u32,
        ) -> i32;
        pub fn narf_msi_set_enabled(dev: u64, enabled: u32) -> i32;
        pub fn narf_random_bytes(buf: *mut u8, len: usize) -> i32;
        pub fn narf_pci_config_write32(dev: u64, offset: u16, value: u32) -> i32;
    }
}

// Linux `driver_data` flags of `pci_tbl`.
const DEV_NEED_TIMERIRQ: u32 = 0x000_0001;
const DEV_NEED_LINKTIMER: u32 = 0x000_0002;
const DEV_HAS_LARGEDESC: u32 = 0x000_0004;
const DEV_HAS_HIGH_DMA: u32 = 0x000_0008;
const DEV_HAS_CHECKSUM: u32 = 0x000_0010;
const DEV_HAS_VLAN: u32 = 0x000_0020;
const DEV_HAS_MSI: u32 = 0x000_0040;
const DEV_HAS_MSI_X: u32 = 0x000_0080;
const DEV_HAS_POWER_CNTRL: u32 = 0x000_0100;
const DEV_HAS_STATISTICS_V1: u32 = 0x000_0200;
const DEV_HAS_STATISTICS_V2: u32 = 0x000_0400;
const DEV_HAS_STATISTICS_V3: u32 = 0x000_0800;
const DEV_HAS_STATISTICS_V12: u32 = 0x000_0600;
const DEV_HAS_STATISTICS_V123: u32 = 0x000_0e00;
const DEV_HAS_TEST_EXTENDED: u32 = 0x000_1000;
const DEV_HAS_MGMT_UNIT: u32 = 0x000_2000;
const DEV_HAS_CORRECT_MACADDR: u32 = 0x000_4000;
const DEV_HAS_COLLISION_FIX: u32 = 0x000_8000;
const DEV_HAS_PAUSEFRAME_TX_V1: u32 = 0x001_0000;
const DEV_HAS_PAUSEFRAME_TX_V2: u32 = 0x002_0000;
const DEV_HAS_PAUSEFRAME_TX_V3: u32 = 0x004_0000;
const DEV_NEED_TX_LIMIT: u32 = 0x008_0000;
const DEV_NEED_TX_LIMIT2: u32 = 0x018_0000;
const DEV_HAS_GEAR_MODE: u32 = 0x020_0000;
const DEV_NEED_PHY_INIT_FIX: u32 = 0x040_0000;
const DEV_NEED_LOW_POWER_FIX: u32 = 0x080_0000;
const DEV_NEED_MSI_FIX: u32 = 0x100_0000;

const NFORCE: u32 = DEV_NEED_TIMERIRQ | DEV_NEED_LINKTIMER;
const NFORCE3: u32 = NFORCE | DEV_HAS_LARGEDESC | DEV_HAS_CHECKSUM;
const CK804: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_LARGEDESC
    | DEV_HAS_CHECKSUM
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_STATISTICS_V1
    | DEV_NEED_TX_LIMIT;
const MCP51: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_POWER_CNTRL
    | DEV_HAS_STATISTICS_V1
    | DEV_NEED_LOW_POWER_FIX;
const MCP55: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_LARGEDESC
    | DEV_HAS_CHECKSUM
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_VLAN
    | DEV_HAS_MSI
    | DEV_HAS_MSI_X
    | DEV_HAS_POWER_CNTRL
    | DEV_HAS_PAUSEFRAME_TX_V1
    | DEV_HAS_STATISTICS_V12
    | DEV_HAS_TEST_EXTENDED
    | DEV_HAS_MGMT_UNIT
    | DEV_NEED_TX_LIMIT
    | DEV_NEED_MSI_FIX;
const MCP61: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_POWER_CNTRL
    | DEV_HAS_MSI
    | DEV_HAS_PAUSEFRAME_TX_V1
    | DEV_HAS_STATISTICS_V12
    | DEV_HAS_TEST_EXTENDED
    | DEV_HAS_MGMT_UNIT
    | DEV_HAS_CORRECT_MACADDR
    | DEV_NEED_MSI_FIX;
const MCP65: u32 = MCP61 | DEV_HAS_LARGEDESC | DEV_NEED_TX_LIMIT | DEV_HAS_GEAR_MODE;
const MCP67: u32 = MCP61 | DEV_HAS_GEAR_MODE;
const MCP73: u32 = MCP67 | DEV_HAS_COLLISION_FIX;
const MCP77: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_CHECKSUM
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_MSI
    | DEV_HAS_POWER_CNTRL
    | DEV_HAS_PAUSEFRAME_TX_V2
    | DEV_HAS_STATISTICS_V123
    | DEV_HAS_TEST_EXTENDED
    | DEV_HAS_MGMT_UNIT
    | DEV_HAS_CORRECT_MACADDR
    | DEV_HAS_COLLISION_FIX
    | DEV_NEED_TX_LIMIT2
    | DEV_HAS_GEAR_MODE
    | DEV_NEED_PHY_INIT_FIX
    | DEV_NEED_MSI_FIX;
const MCP89: u32 = DEV_NEED_LINKTIMER
    | DEV_HAS_LARGEDESC
    | DEV_HAS_CHECKSUM
    | DEV_HAS_HIGH_DMA
    | DEV_HAS_MSI
    | DEV_HAS_POWER_CNTRL
    | DEV_HAS_PAUSEFRAME_TX_V3
    | DEV_HAS_STATISTICS_V123
    | DEV_HAS_TEST_EXTENDED
    | DEV_HAS_CORRECT_MACADDR
    | DEV_HAS_COLLISION_FIX
    | DEV_HAS_GEAR_MODE
    | DEV_NEED_PHY_INIT_FIX;
const MCP79: u32 = MCP89 | DEV_NEED_TX_LIMIT2 | DEV_NEED_MSI_FIX;

/// Linux `pci_tbl`: every NVIDIA device id with its `driver_data`.
const PCI_IDS: &[(u16, u32)] = &[
    (0x01c3, NFORCE),
    (0x0066, NFORCE),
    (0x00d6, NFORCE),
    (0x0086, NFORCE3),
    (0x008c, NFORCE3),
    (0x00e6, NFORCE3),
    (0x00df, NFORCE3),
    (0x0056, CK804),
    (0x0057, CK804),
    (0x0037, CK804),
    (0x0038, CK804),
    (0x0268, MCP51),
    (0x0269, MCP51),
    (0x0372, MCP55),
    (0x0373, MCP55),
    (0x03e5, MCP61),
    (0x03e6, MCP61),
    (0x03ee, MCP61),
    (0x03ef, MCP61),
    (0x0450, MCP65),
    (0x0451, MCP65),
    (0x0452, MCP65),
    (0x0453, MCP65),
    (0x054c, MCP67),
    (0x054d, MCP67),
    (0x054e, MCP67),
    (0x054f, MCP67),
    (0x07dc, MCP73),
    (0x07dd, MCP73),
    (0x07de, MCP73),
    (0x07df, MCP73),
    (0x0760, MCP77),
    (0x0761, MCP77),
    (0x0762, MCP77),
    (0x0763, MCP77),
    (0x0ab0, MCP79),
    (0x0ab1, MCP79),
    (0x0ab2, MCP79),
    (0x0ab3, MCP79),
    (0x0d7d, MCP89),
];

// Registers (Linux `enum` in forcedeth.c) and their bits.
const REG_IRQ_STATUS: u64 = 0x000;
const IRQSTAT_MASK: u32 = 0x83ff;
const REG_IRQ_MASK: u64 = 0x004;
const IRQ_LINK: u32 = 0x0040;
const IRQ_TIMER: u32 = 0x0020;
const IRQ_RECOVER_ERROR: u32 = 0x8200;
const IRQMASK_THROUGHPUT: u32 = 0x00df;
const REG_UNKNOWN_SETUP6: u64 = 0x008;
const UNKSETUP6_VAL: u32 = 3;
const REG_POLLING_INTERVAL: u64 = 0x00c;
const POLL_DEFAULT_THROUGHPUT: u32 = 65535;
const POLL_DEFAULT_CPU: u32 = 13;
const REG_MSI_MAP0: u64 = 0x020;
const REG_MSI_MAP1: u64 = 0x024;
const REG_MSI_IRQ_MASK: u64 = 0x030;
const MSI_VECTOR_0_ENABLED: u32 = 0x01;
const REG_MAC_RESET: u64 = 0x034;
const MAC_RESET_ASSERT: u32 = 0x0f3;
const REG_MISC1: u64 = 0x080;
const MISC1_PAUSE_TX: u32 = 0x01;
const MISC1_HD: u32 = 0x02;
const MISC1_FORCE: u32 = 0x3b_0f3c;
const REG_XMIT_CTL: u64 = 0x084;
const XMITCTL_START: u32 = 0x01;
const XMITCTL_MGMT_ST: u32 = 0x4000_0000;
const XMITCTL_SYNC_MASK: u32 = 0x000f_0000;
const XMITCTL_SYNC_PHY_INIT: u32 = 0x0004_0000;
const XMITCTL_MGMT_SEMA_MASK: u32 = 0x0000_0f00;
const XMITCTL_MGMT_SEMA_FREE: u32 = 0;
const XMITCTL_HOST_SEMA_MASK: u32 = 0x0000_f000;
const XMITCTL_HOST_SEMA_ACQ: u32 = 0x0000_f000;
const XMITCTL_TX_PATH_EN: u32 = 0x0100_0000;
const XMITCTL_DATA_START: u32 = 0x0010_0000;
const XMITCTL_DATA_READY: u32 = 0x0001_0000;
const XMITCTL_DATA_ERROR: u32 = 0x0002_0000;
const REG_XMIT_STATUS: u64 = 0x088;
const XMITSTAT_BUSY: u32 = 0x01;
const REG_PACKET_FILTER: u64 = 0x08c;
const PFF_PAUSE_RX: u32 = 0x08;
const PFF_ALWAYS: u32 = 0x7f_0000;
const PFF_MYADDR: u32 = 0x20;
const REG_OFFLOAD_CONFIG: u64 = 0x090;
const REG_RCV_CTL: u64 = 0x094;
const RCVCTL_START: u32 = 0x01;
const RCVCTL_RX_PATH_EN: u32 = 0x0100_0000;
const REG_RCV_STATUS: u64 = 0x098;
const RCVSTAT_BUSY: u32 = 0x01;
const REG_SLOT_TIME: u64 = 0x09c;
const SLOTTIME_LEGBF_ENABLED: u32 = 0x8000_0000;
const SLOTTIME_10_100_FULL: u32 = 0x0000_7f00;
const SLOTTIME_1000_FULL: u32 = 0x0003_ff00;
const SLOTTIME_DEFAULT: u32 = 0x0000_7f00;
const SLOTTIME_MASK: u32 = 0x0000_00ff;
const REG_TX_DEFERRAL: u64 = 0x0a0;
const TX_DEFERRAL_DEFAULT: u32 = 0x15_050f;
const TX_DEFERRAL_RGMII_10_100: u32 = 0x16_070f;
const TX_DEFERRAL_RGMII_1000: u32 = 0x14_050f;
const TX_DEFERRAL_RGMII_STRETCH_10: u32 = 0x16_190f;
const TX_DEFERRAL_RGMII_STRETCH_100: u32 = 0x16_300f;
const TX_DEFERRAL_MII_STRETCH: u32 = 0x15_2000;
const REG_RX_DEFERRAL: u64 = 0x0a4;
const RX_DEFERRAL_DEFAULT: u32 = 0x16;
const REG_MAC_ADDR_A: u64 = 0x0a8;
const REG_MAC_ADDR_B: u64 = 0x0ac;
const REG_MCAST_ADDR_A: u64 = 0x0b0;
const MCASTADDRA_FORCE: u32 = 0x01;
const REG_MCAST_ADDR_B: u64 = 0x0b4;
const REG_MCAST_MASK_A: u64 = 0x0b8;
const MCASTMASKA_NONE: u32 = 0xffff_ffff;
const REG_MCAST_MASK_B: u64 = 0x0bc;
const MCASTMASKB_NONE: u32 = 0xffff;
const REG_PHY_INTERFACE: u64 = 0x0c0;
const PHY_RGMII: u32 = 0x1000_0000;
const PHY_100: u32 = 0x1;
const PHY_1000: u32 = 0x2;
const PHY_HALF: u32 = 0x100;
const REG_BACKOFF_CONTROL: u64 = 0x0c4;
const BKOFFCTRL_DEFAULT: u32 = 0x7000_0000;
const BKOFFCTRL_SEED_MASK: u32 = 0x0000_03ff;
const BKOFFCTRL_GEAR: u32 = 12;
const REG_TX_RING_ADDR: u64 = 0x100;
const REG_RX_RING_ADDR: u64 = 0x104;
const REG_RING_SIZES: u64 = 0x108;
const RINGSZ_RXSHIFT: u32 = 16;
const REG_TRANSMIT_POLL: u64 = 0x10c;
const TRANSMITPOLL_MAC_ADDR_REV: u32 = 0x0000_8000;
const REG_LINK_SPEED: u64 = 0x110;
const LINKSPEED_FORCE: u32 = 0x10000;
const LINKSPEED_10: u32 = 1000;
const LINKSPEED_100: u32 = 100;
const LINKSPEED_1000: u32 = 50;
const LINKSPEED_MASK: u32 = 0xfff;
const REG_UNKNOWN_SETUP5: u64 = 0x130;
const UNKSETUP5_BIT31: u32 = 1 << 31;
const REG_TX_WATERMARK: u64 = 0x13c;
const TX_WM_DESC1_DEFAULT: u32 = 0x020_0010;
const TX_WM_DESC2_3_DEFAULT: u32 = 0x1e0_8000;
const TX_WM_DESC2_3_1000: u32 = 0xfe0_8000;
const REG_TXRX_CTL: u64 = 0x144;
const TXRXCTL_KICK: u32 = 0x0001;
const TXRXCTL_BIT1: u32 = 0x0002;
const TXRXCTL_BIT2: u32 = 0x0004;
const TXRXCTL_RESET: u32 = 0x0010;
const TXRXCTL_RXCHECK: u32 = 0x0400;
const TXRXCTL_DESC_1: u32 = 0;
const TXRXCTL_DESC_2: u32 = 0x00_2100;
const TXRXCTL_DESC_3: u32 = 0xc0_2200;
const REG_TX_RING_ADDR_HIGH: u64 = 0x148;
const REG_RX_RING_ADDR_HIGH: u64 = 0x14c;
const REG_TX_PAUSE_FRAME: u64 = 0x170;
const TX_PAUSEFRAME_DISABLE: u32 = 0x0fff_0080;
const TX_PAUSEFRAME_ENABLE_V1: u32 = 0x0180_0010;
const TX_PAUSEFRAME_ENABLE_V2: u32 = 0x0560_03f0;
const TX_PAUSEFRAME_ENABLE_V3: u32 = 0x09f0_0880;
const REG_TX_PAUSE_FRAME_LIMIT: u64 = 0x174;
const TX_PAUSEFRAMELIMIT_ENABLE: u32 = 0x0001_0000;
const REG_MII_STATUS: u64 = 0x180;
const MIISTAT_ERROR: u32 = 0x0001;
const MIISTAT_LINKCHANGE: u32 = 0x0008;
const MIISTAT_MASK_RW: u32 = 0x0007;
const MIISTAT_MASK_ALL: u32 = 0x000f;
const REG_MII_MASK: u64 = 0x184;
const MII_LINKCHANGE: u32 = 0x0008;
const REG_ADAPTER_CTL: u64 = 0x188;
const ADAPTCTL_PHYVALID: u32 = 0x40000;
const ADAPTCTL_RUNNING: u32 = 0x100000;
const ADAPTCTL_PHYSHIFT: u32 = 24;
const REG_MII_SPEED: u64 = 0x18c;
const MIISPEED_BIT8: u32 = 1 << 8;
const MIIDELAY: u32 = 5;
const REG_MII_CONTROL: u64 = 0x190;
const MIICTL_INUSE: u32 = 0x08000;
const MIICTL_WRITE: u32 = 0x00400;
const MIICTL_ADDRSHIFT: u32 = 5;
const REG_MII_DATA: u64 = 0x194;
const REG_MGMT_GET_VERSION: u64 = 0x204;
const MGMTUNITGETVERSION: u32 = 0x01;
const REG_MGMT_VERSION: u64 = 0x208;
const MGMTUNITVERSION: u32 = 0x08;
const REG_POWER_STATE: u64 = 0x26c;
const POWERSTATE_POWEREDUP: u32 = 0x8000;
const POWERSTATE_VALID: u32 = 0x0100;
const REG_MGMT_CONTROL: u64 = 0x278;
const MGMTUNITCONTROL_INUSE: u32 = 0x20000;
const REG_VLAN_CONTROL: u64 = 0x300;
const VLANCONTROL_ENABLE: u32 = 0x2000;
const REG_POWER_STATE2: u64 = 0x600;
const POWERSTATE2_POWERUP_MASK: u32 = 0x0f15;
const POWERSTATE2_POWERUP_REV_A3: u32 = 0x0001;
const POWERSTATE2_PHY_RESET: u32 = 0x0004;
const POWERSTATE2_GATE_CLOCKS: u32 = 0x0f00;

/// Linux `NV_PCI_REGSZ_VER1..3`.
const REGSZ_VER1: u64 = 0x270;
const REGSZ_VER2: u64 = 0x2d4;
const REGSZ_VER3: u64 = 0x604;

// Descriptor bits (Linux `NV_TX*`, `NV_RX*`). ERROR, VALID and AVAIL are
// the same in every format; the rest are per version (see `DescVer`).
const TX_ERROR: u32 = 1 << 30;
const TX_VALID: u32 = 1 << 31;
const RX_ERROR: u32 = 1 << 30;
const RX_AVAIL: u32 = 1 << 31;

// Linux delays (`NV_*_DELAY*`), microseconds.
const TXRX_RESET_DELAY_US: u64 = 4;
const TXSTOP_DELAY1_US: u64 = 10;
const TXSTOP_DELAY1MAX_US: u64 = 500_000;
const TXSTOP_DELAY2_US: u64 = 100;
const RXSTOP_DELAY1_US: u64 = 10;
const RXSTOP_DELAY1MAX_US: u64 = 500_000;
const RXSTOP_DELAY2_US: u64 = 100;
const SETUP5_DELAY_US: u64 = 5;
const SETUP5_DELAYMAX_US: u64 = 50_000;
const MIIBUSY_DELAY_US: u64 = 50;
const MIIPHY_DELAY_US: u64 = 10;
const MIIPHY_DELAYMAX_US: u64 = 10_000;
const MAC_RESET_DELAY_US: u64 = 64;

// MII registers and bits (include/uapi/linux/mii.h).
const MII_BMCR: u32 = 0x00;
const MII_BMSR: u32 = 0x01;
const MII_PHYSID1: u32 = 0x02;
const MII_PHYSID2: u32 = 0x03;
const MII_ADVERTISE: u32 = 0x04;
const MII_LPA: u32 = 0x05;
const MII_EXPANSION: u32 = 0x06;
const MII_CTRL1000: u32 = 0x09;
const MII_STAT1000: u32 = 0x0a;
const MII_SREVISION: u32 = 0x16;
const MII_RESV1: u32 = 0x17;
const MII_NCONFIG: u32 = 0x1c;
const BMCR_ANRESTART: u32 = 0x0200;
const BMCR_PDOWN: u32 = 0x0800;
const BMCR_ANENABLE: u32 = 0x1000;
const BMCR_RESET: u32 = 0x8000;
const BMSR_LSTATUS: u32 = 0x0004;
const BMSR_ANEGCOMPLETE: u32 = 0x0020;
const ADVERTISE_10HALF: u32 = 0x0020;
const ADVERTISE_10FULL: u32 = 0x0040;
const ADVERTISE_100HALF: u32 = 0x0080;
const ADVERTISE_100FULL: u32 = 0x0100;
const ADVERTISE_PAUSE_CAP: u32 = 0x0400;
const ADVERTISE_PAUSE_ASYM: u32 = 0x0800;
const ADVERTISE_1000HALF: u32 = 0x0100;
const ADVERTISE_1000FULL: u32 = 0x0200;
const LPA_10FULL: u32 = 0x0040;
const LPA_100HALF: u32 = 0x0080;
const LPA_100FULL: u32 = 0x0100;
const LPA_PAUSE_CAP: u32 = 0x0400;
const LPA_PAUSE_ASYM: u32 = 0x0800;
const LPA_1000FULL: u32 = 0x0800;
const EXPANSION_NWAY: u32 = 0x0001;

// PHY identification and vendor errata (Linux `PHY_*`).
const PHYID1_OUI_MASK: u32 = 0x03ff;
const PHYID1_OUI_SHFT: u32 = 6;
const PHYID2_OUI_MASK: u32 = 0xfc00;
const PHYID2_OUI_SHFT: u32 = 10;
const PHYID2_MODEL_MASK: u32 = 0x03f0;
const PHY_OUI_MARVELL: u32 = 0x5043;
const PHY_OUI_CICADA: u32 = 0x03f1;
const PHY_OUI_VITESSE: u32 = 0x01c1;
const PHY_OUI_REALTEK: u32 = 0x0732;
const PHY_OUI_REALTEK2: u32 = 0x0020;
const PHY_MODEL_REALTEK_8211: u32 = 0x0110;
const PHY_REV_MASK: u32 = 0x0001;
const PHY_REV_REALTEK_8211B: u32 = 0x0000;
const PHY_REV_REALTEK_8211C: u32 = 0x0001;
const PHY_MODEL_REALTEK_8201: u32 = 0x0200;
const PHY_MODEL_MARVELL_E3016: u32 = 0x0220;
const PHY_MARVELL_E3016_INITMASK: u32 = 0x0300;
const PHY_CICADA_INIT1: u32 = 0x0f000;
const PHY_CICADA_INIT2: u32 = 0x0e00;
const PHY_CICADA_INIT3: u32 = 0x01000;
const PHY_CICADA_INIT4: u32 = 0x0200;
const PHY_CICADA_INIT5: u32 = 0x0004;
const PHY_CICADA_INIT6: u32 = 0x02000;
const PHY_VITESSE_INIT_REG1: u32 = 0x1f;
const PHY_VITESSE_INIT_REG2: u32 = 0x10;
const PHY_VITESSE_INIT_REG3: u32 = 0x11;
const PHY_VITESSE_INIT_REG4: u32 = 0x12;
const PHY_VITESSE_INIT_MSK1: u32 = 0xc;
const PHY_VITESSE_INIT_MSK2: u32 = 0x0180;
const PHY_VITESSE_INIT1: u32 = 0x52b5;
const PHY_VITESSE_INIT2: u32 = 0xaf8a;
const PHY_VITESSE_INIT3: u32 = 0x8;
const PHY_VITESSE_INIT4: u32 = 0x8f8a;
const PHY_VITESSE_INIT5: u32 = 0xaf86;
const PHY_VITESSE_INIT6: u32 = 0x8f86;
const PHY_VITESSE_INIT7: u32 = 0xaf82;
const PHY_VITESSE_INIT8: u32 = 0x0100;
const PHY_VITESSE_INIT9: u32 = 0x8f82;
const PHY_VITESSE_INIT10: u32 = 0x0;
const PHY_REALTEK_INIT_REG1: u32 = 0x1f;
const PHY_REALTEK_INIT_REG2: u32 = 0x19;
const PHY_REALTEK_INIT_REG3: u32 = 0x13;
const PHY_REALTEK_INIT_REG4: u32 = 0x14;
const PHY_REALTEK_INIT_REG5: u32 = 0x18;
const PHY_REALTEK_INIT_REG6: u32 = 0x11;
const PHY_REALTEK_INIT_REG7: u32 = 0x01;
const PHY_REALTEK_INIT1: u32 = 0x0000;
const PHY_REALTEK_INIT2: u32 = 0x8e00;
const PHY_REALTEK_INIT3: u32 = 0x0001;
const PHY_REALTEK_INIT4: u32 = 0xad17;
const PHY_REALTEK_INIT5: u32 = 0xfb54;
const PHY_REALTEK_INIT6: u32 = 0xf5c7;
const PHY_REALTEK_INIT7: u32 = 0x1000;
const PHY_REALTEK_INIT8: u32 = 0x0003;
const PHY_REALTEK_INIT9: u32 = 0x0008;
const PHY_REALTEK_INIT10: u32 = 0x0005;
const PHY_REALTEK_INIT11: u32 = 0x0200;
const PHY_REALTEK_INIT_MSK1: u32 = 0x0003;
/// BMSR extended-status bit Linux reads as "gigabit PHY".
const PHY_GIGABIT: u32 = 0x0100;

/// Linux `RX_RING_MIN` / `TX_RING_MIN`: copy-mode bounce buffers make the
/// smaller rings the sensible default.
const RX_RING: usize = 128;
const TX_RING: usize = 64;
/// Linux `NV_TX_LIMIT_COUNT`: frames in flight on `DEV_NEED_TX_LIMIT` parts.
const TX_LIMIT_COUNT: usize = 16;
/// Per-slot bounce buffer.
const BUF_STRIDE: usize = 2048;
/// Linux `set_bufsize` for the standard MTU: `ETH_DATA_LEN + NV_RX_HEADERS`.
const RX_BUF_SZ: usize = 1500 + 64;
const _: () = assert!(RX_BUF_SZ + 64 <= BUF_STRIDE, "NV_RX_ALLOC_PAD must fit");
/// Largest frame the stack may hand over: `ETH_FRAME_LEN + VLAN_HLEN`
/// (Linux `max_mtu` is `ETH_DATA_LEN` without jumbo support here).
const MAX_TX_FRAME: usize = 1514 + 4;
const ETH_HLEN: usize = 14;
const VLAN_HLEN: usize = 18;
const ETH_ZLEN: usize = 60;
const ETH_DATA_LEN: usize = 1500;
const ETH_P_8021Q: u16 = 0x8100;
/// Linux `NV_WATCHDOG_TIMEO`.
const TX_TIMEOUT_MS: u64 = 5_000;
/// Linux `LINK_TIMEOUT`.
const LINK_TIMEOUT_MS: u64 = 3_000;
/// Frames handed to the stack per poll pass (`NAPI_POLL_WEIGHT`).
const RX_BUDGET: usize = 64;
/// No MSI vector claimed.
const NO_VECTOR: u32 = u32::MAX;

const RUNNING: u8 = 0;
const FAILED: u8 = 1;
const STOPPED: u8 = 2;
const SUSPENDED: u8 = 3;

// Linux `NV_MSI_PRIV_OFFSET` and `NV_MSI_PRIV_VALUE`, in configuration space.
const NV_MSI_PRIV_OFFSET: u16 = 0x68;
const NV_MSI_PRIV_VALUE: u32 = 0xffff_ffff;

/// Linux `DESC_VER_1..3`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DescVer {
    V1,
    V2,
    V3,
}

impl DescVer {
    /// `sizeof(struct ring_desc)` / `sizeof(struct ring_desc_ex)`.
    fn size(self) -> usize {
        if self == Self::V3 {
            16
        } else {
            8
        }
    }
    /// Offset of `flaglen` within a descriptor.
    fn flaglen(self) -> usize {
        if self == Self::V3 {
            12
        } else {
            4
        }
    }
    /// DESC_VER_1/2 carry one 32-bit `buf` word; DESC_VER_3 is used with
    /// Linux's 39-bit DMA mask.
    fn dma_bits(self) -> u32 {
        if self == Self::V3 {
            39
        } else {
            32
        }
    }
    fn len_mask(self) -> u32 {
        if self == Self::V1 {
            0xffff
        } else {
            0x3fff
        }
    }
    fn tx_last(self) -> u32 {
        if self == Self::V1 {
            1 << 16
        } else {
            1 << 29
        }
    }
    fn tx_retry_error(self) -> u32 {
        if self == Self::V1 {
            1 << 19
        } else {
            1 << 18
        }
    }
    fn tx_retry_count(self) -> u32 {
        if self == Self::V1 {
            0xf << 20
        } else {
            0xf << 19
        }
    }
    fn rx_valid(self) -> u32 {
        if self == Self::V1 {
            1 << 16
        } else {
            1 << 29
        }
    }
    fn rx_subtract1(self) -> u32 {
        if self == Self::V1 {
            1 << 18
        } else {
            1 << 25
        }
    }
    fn rx_error4(self) -> u32 {
        if self == Self::V1 {
            1 << 26
        } else {
            1 << 21
        }
    }
    fn rx_framing_error(self) -> u32 {
        if self == Self::V1 {
            1 << 29
        } else {
            1 << 24
        }
    }
    /// `NV_RX_ERROR_MASK` / `NV_RX2_ERROR_MASK`: ERROR1..4, CRC, overflow
    /// and framing, seven consecutive bits.
    fn rx_error_mask(self) -> u32 {
        if self == Self::V1 {
            0x7f << 23
        } else {
            0x7f << 18
        }
    }
}

/// Per-device constants `nv_probe` derives from the id table.
struct Chip {
    flags: u32,
    desc: DescVer,
    txrxctl_bits: u32,
    vlanctl_bits: u32,
    irqmask: u32,
    /// Frames the driver lets the chip own at once.
    tx_cap: usize,
    register_size: u64,
    revision: u8,
}

impl Chip {
    fn new(flags: u32, revision: u8) -> Self {
        let (desc, mut txrxctl_bits) = if flags & DEV_HAS_HIGH_DMA != 0 {
            (DescVer::V3, TXRXCTL_DESC_3)
        } else if flags & DEV_HAS_LARGEDESC != 0 {
            (DescVer::V2, TXRXCTL_DESC_2)
        } else {
            (DescVer::V1, TXRXCTL_DESC_1)
        };
        if flags & DEV_HAS_CHECKSUM != 0 {
            txrxctl_bits |= TXRXCTL_RXCHECK;
        }
        let vlanctl_bits = if flags & DEV_HAS_VLAN != 0 {
            VLANCONTROL_ENABLE
        } else {
            0
        };
        // Dynamic optimization mode starts in throughput mode.
        let mut irqmask = IRQMASK_THROUGHPUT;
        if flags & DEV_NEED_TIMERIRQ != 0 {
            irqmask |= IRQ_TIMER;
        }
        let mut tx_limit = flags & DEV_NEED_TX_LIMIT != 0;
        if flags & DEV_NEED_TX_LIMIT2 == DEV_NEED_TX_LIMIT2 && revision >= 0xa2 {
            tx_limit = false;
        }
        let register_size = if flags
            & (DEV_HAS_VLAN
                | DEV_HAS_MSI_X
                | DEV_HAS_POWER_CNTRL
                | DEV_HAS_STATISTICS_V2
                | DEV_HAS_STATISTICS_V3)
            != 0
        {
            REGSZ_VER3
        } else if flags & DEV_HAS_STATISTICS_V1 != 0 {
            REGSZ_VER2
        } else {
            REGSZ_VER1
        };
        Self {
            flags,
            desc,
            txrxctl_bits,
            vlanctl_bits,
            irqmask,
            tx_cap: if tx_limit {
                TX_LIMIT_COUNT
            } else {
                TX_RING - 1
            },
            register_size,
            revision,
        }
    }

    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    fn pause_tx_capable(&self) -> bool {
        self.has(DEV_HAS_PAUSEFRAME_TX_V1 | DEV_HAS_PAUSEFRAME_TX_V2 | DEV_HAS_PAUSEFRAME_TX_V3)
    }
}

/// The function's register BAR. Accesses go through the KABI, which
/// validates ownership, alignment and bounds; a failed access latches
/// `failed` and reads as all ones.
struct Regs {
    dev: u64,
    bar: u64,
    failed: AtomicBool,
}

impl Regs {
    /// Linux `nv_probe`: the first memory BAR at least `register_size`
    /// bytes long.
    fn map(device: &BusDevice, register_size: u64) -> Result<Self, i32> {
        for index in 0..6u8 {
            // SAFETY: this probe owns the device context; the KABI sizes and
            // maps the BAR and rejects one it cannot map.
            let bar = unsafe { ffi::narf_bar_map_control(device.token, index) };
            if bar == 0 {
                continue;
            }
            let mut len = 0;
            // SAFETY: live device/BAR handles and a writable local output.
            let rc = unsafe { ffi::narf_bar_len(device.token, bar, &mut len) };
            if rc == 0 && len >= register_size {
                return Ok(Self {
                    dev: device.token,
                    bar,
                    failed: AtomicBool::new(false),
                });
            }
        }
        Err(-19)
    }

    fn read(&self, off: u64) -> u32 {
        let mut value = u32::MAX;
        // SAFETY: local output; the KABI validates the device, BAR and range.
        if unsafe { ffi::narf_mmio_read32(self.dev, self.bar, off, &mut value) } != 0 {
            self.failed.store(true, Ordering::Release);
        }
        value
    }

    fn write(&self, off: u64, value: u32) {
        // SAFETY: the KABI validates the device, BAR and range.
        if unsafe { ffi::narf_mmio_write32(self.dev, self.bar, off, value) } != 0 {
            self.failed.store(true, Ordering::Release);
        }
    }

    /// Linux `pci_push`: flush posted writes with a read.
    fn push(&self) {
        let _ = self.read(REG_IRQ_MASK);
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Linux `reg_delay`: true once `(reg & mask) == target`, false after
    /// `max_us`.
    fn wait(&self, off: u64, mask: u32, target: u32, step_us: u64, max_us: u64) -> bool {
        let deadline = Deadline::after_us(max_us);
        loop {
            if self.read(off) & mask == target {
                return true;
            }
            if deadline.expired() || self.failed() {
                return false;
            }
            udelay(step_us);
        }
    }

    /// Linux `mii_rw`: `Some(value)` for a read, `Some(0)` for a completed
    /// write, `None` when the MII engine stays busy or reports an error.
    fn mii_rw(&self, addr: u32, reg: u32, value: Option<u32>) -> Option<u32> {
        self.write(REG_MII_STATUS, MIISTAT_MASK_RW);
        if self.read(REG_MII_CONTROL) & MIICTL_INUSE != 0 {
            self.write(REG_MII_CONTROL, MIICTL_INUSE);
            udelay(MIIBUSY_DELAY_US);
        }
        let mut control = (addr << MIICTL_ADDRSHIFT) | reg;
        if let Some(value) = value {
            self.write(REG_MII_DATA, value);
            control |= MIICTL_WRITE;
        }
        self.write(REG_MII_CONTROL, control);
        if !self.wait(
            REG_MII_CONTROL,
            MIICTL_INUSE,
            0,
            MIIPHY_DELAY_US,
            MIIPHY_DELAYMAX_US,
        ) {
            return None;
        }
        if value.is_some() {
            return Some(0);
        }
        if self.read(REG_MII_STATUS) & MIISTAT_ERROR != 0 {
            return None;
        }
        Some(self.read(REG_MII_DATA))
    }

    fn mii_read(&self, addr: u32, reg: u32) -> Option<u32> {
        self.mii_rw(addr, reg, None)
    }

    fn mii_write(&self, addr: u32, reg: u32, value: u32) -> Result<(), ()> {
        self.mii_rw(addr, reg, Some(value)).map(|_| ()).ok_or(())
    }
}

fn udelay(us: u64) {
    // SAFETY: a bounded busy-wait that also services the kernel's pumps.
    let _ = unsafe { ffi::narf_udelay(us.saturating_mul(1_000)) };
}

fn msleep(ms: u64) {
    udelay(ms.saturating_mul(1_000));
}

fn random_u32() -> Option<u32> {
    let mut bytes = [0u8; 4];
    // SAFETY: four writable local bytes.
    let rc = unsafe { kabi::narf_random_bytes(bytes.as_mut_ptr(), bytes.len()) };
    (rc == 0).then_some(u32::from_le_bytes(bytes))
}

/// Coherent DMA memory below `2^bits`, mapped for this device. Never freed
/// while the device may still reach it: the kernel retains the mappings on
/// teardown unless `shutdown` proves the engines and bus mastering off.
struct Coherent {
    cpu: usize,
    bus: u64,
    len: usize,
}

impl Coherent {
    fn alloc(token: u64, len: usize, bits: u32) -> Result<Self, i32> {
        let (mut cpu, mut bus, mut reserved) = (0usize, 0u64, 0usize);
        // SAFETY: writable local outputs; the KABI owns the allocation and its
        // IOMMU mapping, zeroes it and honours the address mask.
        let handle = unsafe {
            ffi::narf_dma_alloc_mapped(token, len, bits, &mut cpu, &mut bus, &mut reserved)
        };
        if handle == 0 {
            return Err(-12);
        }
        let fits = bus
            .checked_add(len as u64)
            .is_some_and(|end| bits >= 64 || end <= 1u64 << bits);
        if cpu == 0 || reserved < len || !fits {
            // SAFETY: frees the mapping just returned; no device has its
            // address yet.
            let _ = unsafe { ffi::narf_dma_free(token, handle) };
            return Err(-12);
        }
        Ok(Self { cpu, bus, len })
    }

    fn bus_at(&self, off: usize) -> u64 {
        assert!(off < self.len);
        self.bus + off as u64
    }

    fn word(&self, off: usize) -> *mut u32 {
        assert!(off & 3 == 0 && off + 4 <= self.len);
        (self.cpu + off) as *mut u32
    }

    fn bytes(&self, off: usize, len: usize) -> *mut u8 {
        assert!(off <= self.len && len <= self.len - off);
        (self.cpu + off) as *mut u8
    }

    fn get(&self, off: usize) -> u32 {
        // SAFETY: `word` bounds- and alignment-checks the offset inside this
        // live coherent allocation; the device writes it, hence volatile.
        u32::from_le(unsafe { core::ptr::read_volatile(self.word(off)) })
    }

    fn set(&self, off: usize, value: u32) {
        // SAFETY: as in `get`; the device reads it, hence volatile.
        unsafe { core::ptr::write_volatile(self.word(off), value.to_le()) }
    }
}

#[derive(Clone, Copy)]
struct Phy {
    addr: u32,
    oui: u32,
    model: u32,
    rev: u32,
    gigabit: bool,
}

impl Phy {
    fn is(&self, oui: u32, model: u32) -> bool {
        self.oui == oui && self.model == model
    }
}

/// Linux `nv_probe`'s PHY scan: addresses 1..31, then 0.
fn find_phy(regs: &Regs) -> Option<Phy> {
    for i in 1..=32u32 {
        let addr = i & 0x1f;
        let Some(id1) = regs.mii_read(addr, MII_PHYSID1).filter(|&id| id != 0xffff) else {
            continue;
        };
        let Some(id2) = regs.mii_read(addr, MII_PHYSID2).filter(|&id| id != 0xffff) else {
            continue;
        };
        let model = id2 & PHYID2_MODEL_MASK;
        let mut oui = ((id1 & PHYID1_OUI_MASK) << PHYID1_OUI_SHFT)
            | ((id2 & PHYID2_OUI_MASK) >> PHYID2_OUI_SHFT);
        // Realtek hard-wires PHYSID1 to zero on some parts.
        if oui == PHY_OUI_REALTEK2 {
            oui = PHY_OUI_REALTEK;
        }
        let rev = if oui == PHY_OUI_REALTEK && model == PHY_MODEL_REALTEK_8211 {
            regs.mii_read(addr, MII_RESV1).unwrap_or(0) & PHY_REV_MASK
        } else {
            0
        };
        return Some(Phy {
            addr,
            oui,
            model,
            rev,
            gigabit: false,
        });
    }
    None
}

/// Linux `phy_reset`.
fn phy_reset(regs: &Regs, phy: &Phy, bmcr_setup: u32) -> Result<(), ()> {
    let mut control = BMCR_RESET | bmcr_setup;
    regs.mii_write(phy.addr, MII_BMCR, control)?;
    msleep(500);
    let mut tries = 0;
    while control & BMCR_RESET != 0 {
        msleep(10);
        control = regs.mii_read(phy.addr, MII_BMCR).unwrap_or(BMCR_RESET);
        tries += 1;
        if tries > 100 {
            return Err(());
        }
    }
    Ok(())
}

/// Linux `init_realtek_8211b`.
fn init_realtek_8211b(regs: &Regs, phy: &Phy) -> Result<(), ()> {
    for (reg, value) in [
        (PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT1),
        (PHY_REALTEK_INIT_REG2, PHY_REALTEK_INIT2),
        (PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT3),
        (PHY_REALTEK_INIT_REG3, PHY_REALTEK_INIT4),
        (PHY_REALTEK_INIT_REG4, PHY_REALTEK_INIT5),
        (PHY_REALTEK_INIT_REG5, PHY_REALTEK_INIT6),
        (PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT1),
    ] {
        regs.mii_write(phy.addr, reg, value)?;
    }
    Ok(())
}

/// Linux `init_realtek_8211c`: a hardware PHY reset through PowerState2,
/// then the vendor register fix-ups.
fn init_realtek_8211c(regs: &Regs, phy: &Phy) -> Result<(), ()> {
    let powerstate = regs.read(REG_POWER_STATE2);
    regs.write(REG_POWER_STATE2, powerstate | POWERSTATE2_PHY_RESET);
    msleep(25);
    regs.write(REG_POWER_STATE2, powerstate & !POWERSTATE2_PHY_RESET);
    msleep(25);
    let reg = regs.mii_read(phy.addr, PHY_REALTEK_INIT_REG6).unwrap_or(0);
    regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG6, reg | PHY_REALTEK_INIT9)?;
    regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT10)?;
    let reg = regs.mii_read(phy.addr, PHY_REALTEK_INIT_REG7).unwrap_or(0);
    if reg & PHY_REALTEK_INIT11 == 0 {
        regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG7, reg | PHY_REALTEK_INIT11)?;
    }
    regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT1)
}

/// Linux `init_realtek_8201`.
fn init_realtek_8201(regs: &Regs, chip: &Chip, phy: &Phy) -> Result<(), ()> {
    if chip.has(DEV_NEED_PHY_INIT_FIX) {
        let reserved = regs.mii_read(phy.addr, PHY_REALTEK_INIT_REG6).unwrap_or(0);
        regs.mii_write(
            phy.addr,
            PHY_REALTEK_INIT_REG6,
            reserved | PHY_REALTEK_INIT7,
        )?;
    }
    Ok(())
}

/// Linux `init_realtek_8201_cross` with the default `phy_cross` setting
/// (crossover detection disabled).
fn init_realtek_8201_cross(regs: &Regs, phy: &Phy) -> Result<(), ()> {
    regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT3)?;
    let reserved = regs.mii_read(phy.addr, PHY_REALTEK_INIT_REG2).unwrap_or(0);
    regs.mii_write(
        phy.addr,
        PHY_REALTEK_INIT_REG2,
        (reserved & !PHY_REALTEK_INIT_MSK1) | PHY_REALTEK_INIT3,
    )?;
    regs.mii_write(phy.addr, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT1)
}

/// Linux `init_cicada`.
fn init_cicada(regs: &Regs, phy: &Phy, phyinterface: u32) -> Result<(), ()> {
    if phyinterface & PHY_RGMII != 0 {
        let reserved = regs.mii_read(phy.addr, MII_RESV1).unwrap_or(0);
        let reserved = (reserved & !(PHY_CICADA_INIT1 | PHY_CICADA_INIT2))
            | PHY_CICADA_INIT3
            | PHY_CICADA_INIT4;
        regs.mii_write(phy.addr, MII_RESV1, reserved)?;
        let reserved = regs.mii_read(phy.addr, MII_NCONFIG).unwrap_or(0);
        regs.mii_write(phy.addr, MII_NCONFIG, reserved | PHY_CICADA_INIT5)?;
    }
    let reserved = regs.mii_read(phy.addr, MII_SREVISION).unwrap_or(0);
    regs.mii_write(phy.addr, MII_SREVISION, reserved | PHY_CICADA_INIT6)
}

/// Linux `init_vitesse`: a fixed write/read-modify-write sequence.
fn init_vitesse(regs: &Regs, phy: &Phy) -> Result<(), ()> {
    let a = phy.addr;
    let rmw = |reg: u32, clear: u32, set: u32| -> Result<(), ()> {
        let value = regs.mii_read(a, reg).unwrap_or(0);
        regs.mii_write(a, reg, (value & !clear) | set)
    };
    regs.mii_write(a, PHY_VITESSE_INIT_REG1, PHY_VITESSE_INIT1)?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT2)?;
    rmw(PHY_VITESSE_INIT_REG4, 0, 0)?;
    rmw(
        PHY_VITESSE_INIT_REG3,
        PHY_VITESSE_INIT_MSK1,
        PHY_VITESSE_INIT3,
    )?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT4)?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT5)?;
    rmw(
        PHY_VITESSE_INIT_REG4,
        PHY_VITESSE_INIT_MSK1,
        PHY_VITESSE_INIT3,
    )?;
    rmw(PHY_VITESSE_INIT_REG3, 0, 0)?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT6)?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT7)?;
    rmw(PHY_VITESSE_INIT_REG4, 0, 0)?;
    rmw(
        PHY_VITESSE_INIT_REG3,
        PHY_VITESSE_INIT_MSK2,
        PHY_VITESSE_INIT8,
    )?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG2, PHY_VITESSE_INIT9)?;
    regs.mii_write(a, PHY_VITESSE_INIT_REG1, PHY_VITESSE_INIT10)
}

/// Linux `phy_init` (with `phy_power_down == 0`): vendor errata, advertise
/// 10/100 and symmetric/asymmetric pause, 1000FULL only on an RGMII
/// interface, reset and restart autonegotiation.
fn phy_init(regs: &Regs, chip: &Chip, phy: &mut Phy) -> Result<(), ()> {
    let a = phy.addr;
    let realtek_8211b =
        phy.is(PHY_OUI_REALTEK, PHY_MODEL_REALTEK_8211) && phy.rev == PHY_REV_REALTEK_8211B;
    let realtek_8211c =
        phy.is(PHY_OUI_REALTEK, PHY_MODEL_REALTEK_8211) && phy.rev == PHY_REV_REALTEK_8211C;
    let realtek_8201 = phy.is(PHY_OUI_REALTEK, PHY_MODEL_REALTEK_8201);
    if phy.is(PHY_OUI_MARVELL, PHY_MODEL_MARVELL_E3016) {
        let reg = regs.mii_read(a, MII_NCONFIG).unwrap_or(0);
        regs.mii_write(a, MII_NCONFIG, reg & !PHY_MARVELL_E3016_INITMASK)?;
    }
    if realtek_8211b {
        init_realtek_8211b(regs, phy)?;
    } else if realtek_8211c {
        init_realtek_8211c(regs, phy)?;
    } else if realtek_8201 {
        init_realtek_8201(regs, chip, phy)?;
    }
    let advertise = regs.mii_read(a, MII_ADVERTISE).unwrap_or(0)
        | ADVERTISE_10HALF
        | ADVERTISE_10FULL
        | ADVERTISE_100HALF
        | ADVERTISE_100FULL
        | ADVERTISE_PAUSE_ASYM
        | ADVERTISE_PAUSE_CAP;
    regs.mii_write(a, MII_ADVERTISE, advertise)?;
    let phyinterface = regs.read(REG_PHY_INTERFACE);
    let status = regs.mii_read(a, MII_BMSR).unwrap_or(0);
    phy.gigabit = status & PHY_GIGABIT != 0;
    if phy.gigabit {
        let mut control_1000 = regs.mii_read(a, MII_CTRL1000).unwrap_or(0) & !ADVERTISE_1000HALF;
        if phyinterface & PHY_RGMII != 0 {
            control_1000 |= ADVERTISE_1000FULL;
        } else {
            control_1000 &= !ADVERTISE_1000FULL;
        }
        regs.mii_write(a, MII_CTRL1000, control_1000)?;
    }
    let control = regs.mii_read(a, MII_BMCR).unwrap_or(0) | BMCR_ANENABLE;
    if realtek_8211c {
        // Already hardware-reset above: just start autonegotiation.
        regs.mii_write(a, MII_BMCR, control | BMCR_ANRESTART)?;
    } else {
        phy_reset(regs, phy, control)?;
    }
    if phy.oui == PHY_OUI_CICADA {
        init_cicada(regs, phy, phyinterface)?;
    } else if phy.oui == PHY_OUI_VITESSE {
        init_vitesse(regs, phy)?;
    } else if realtek_8211b {
        // The reset may have cleared these.
        init_realtek_8211b(regs, phy)?;
    } else if realtek_8201 {
        init_realtek_8201(regs, chip, phy)?;
        init_realtek_8201_cross(regs, phy)?;
    }
    // Some PHYs drop the pause advertisement on reset.
    let _ = regs.mii_write(a, MII_ADVERTISE, advertise);
    let control = regs.mii_read(a, MII_BMCR).unwrap_or(0) | BMCR_ANRESTART | BMCR_ANENABLE;
    regs.mii_write(a, MII_BMCR, control)
}

/// Linux `nv_mgmt_acquire_sema`.
fn mgmt_acquire_sema(regs: &Regs) -> bool {
    let mut free = false;
    for _ in 0..10 {
        if regs.read(REG_XMIT_CTL) & XMITCTL_MGMT_SEMA_MASK == XMITCTL_MGMT_SEMA_FREE {
            free = true;
            break;
        }
        msleep(500);
    }
    if !free {
        return false;
    }
    for _ in 0..2 {
        regs.write(
            REG_XMIT_CTL,
            regs.read(REG_XMIT_CTL) | XMITCTL_HOST_SEMA_ACQ,
        );
        let control = regs.read(REG_XMIT_CTL);
        if control & XMITCTL_HOST_SEMA_MASK == XMITCTL_HOST_SEMA_ACQ
            && control & XMITCTL_MGMT_SEMA_MASK == XMITCTL_MGMT_SEMA_FREE
        {
            return true;
        }
        udelay(50);
    }
    false
}

/// Linux `nv_mgmt_get_version`.
fn mgmt_get_version(regs: &Regs) -> Option<u32> {
    let data_ready = regs.read(REG_XMIT_CTL);
    regs.write(REG_MGMT_GET_VERSION, MGMTUNITGETVERSION);
    regs.write(REG_XMIT_CTL, data_ready ^ XMITCTL_DATA_START);
    let mut data_ready2 = data_ready;
    let ready = platform::scheduler::responsive_spin_until(
        || {
            data_ready2 = regs.read(REG_XMIT_CTL);
            (data_ready ^ data_ready2) & XMITCTL_DATA_READY != 0
        },
        Deadline::after_ms(5_000),
    );
    if !ready || data_ready2 & XMITCTL_DATA_ERROR != 0 {
        return None;
    }
    Some(regs.read(REG_MGMT_VERSION) & MGMTUNITVERSION)
}

/// Linux `nv_probe`'s MAC decode: the address and the register words to
/// restore on removal (`np->orig_mac`).
fn read_mac(regs: &Regs, chip: &Chip) -> ([u8; 6], [u32; 2]) {
    let orig = [regs.read(REG_MAC_ADDR_A), regs.read(REG_MAC_ADDR_B)];
    let poll = regs.read(REG_TRANSMIT_POLL);
    let [a0, a1, a2, a3] = orig[0].to_le_bytes();
    let [b0, b1, _, _] = orig[1].to_le_bytes();
    if chip.has(DEV_HAS_CORRECT_MACADDR) {
        // Already in the correct order.
        ([a0, a1, a2, a3, b0, b1], orig)
    } else if poll & TRANSMITPOLL_MAC_ADDR_REV != 0 {
        // Already corrected by an earlier driver: restore the reversed form
        // on removal, since a low-power transition clears the bit.
        let mac = [a0, a1, a2, a3, b0, b1];
        let reversed = [
            u32::from_le_bytes([mac[5], mac[4], mac[3], mac[2]]),
            u32::from_le_bytes([mac[1], mac[0], 0, 0]),
        ];
        (mac, reversed)
    } else {
        // BIOS order: reverse, and record that the hardware now holds the
        // corrected address.
        regs.write(REG_TRANSMIT_POLL, poll | TRANSMITPOLL_MAC_ADDR_REV);
        ([b1, b0, a3, a2, a1, a0], orig)
    }
}

fn valid_mac(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && mac[0] & 1 == 0
}

/// Linux `eth_hw_addr_random`.
fn random_mac() -> Result<[u8; 6], i32> {
    let (Some(high), Some(low)) = (random_u32(), random_u32()) else {
        return Err(-5);
    };
    let [m0, m1, m2, m3] = high.to_le_bytes();
    let [m4, m5, _, _] = low.to_le_bytes();
    Ok([(m0 & 0xfe) | 0x02, m1, m2, m3, m4, m5])
}

/// Linux `nv_getlen`: the frame length implied by an 802.3 length field,
/// or `None` when the wire carried less than the header promises.
fn getlen(header: &[u8; VLAN_HLEN], datalen: usize) -> Option<usize> {
    let be16 = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let (protolen, hdrlen) = if be16(12) == ETH_P_8021Q {
        (usize::from(be16(16)), VLAN_HLEN)
    } else {
        (usize::from(be16(12)), ETH_HLEN)
    };
    if protolen > ETH_DATA_LEN {
        // An EtherType, not a length: nothing to check.
        return Some(datalen);
    }
    let protolen = protolen + hdrlen;
    if datalen > ETH_ZLEN {
        (datalen >= protolen).then_some(protolen)
    } else {
        (protolen <= ETH_ZLEN).then_some(datalen)
    }
}

struct RxRing {
    /// Linux `get_rx` / `put_rx` as free-running counters; `put - get` is
    /// always `RX_RING - 1`: one slot stays unarmed (`nv_alloc_rx`).
    get: usize,
    put: usize,
}

struct TxRing {
    get: usize,
    put: usize,
    len: [u16; TX_RING],
    deadline: [Option<Deadline>; TX_RING],
}

struct LinkState {
    /// Linux `np->duplex`.
    duplex: bool,
    /// Linux `np->link_timeout` (`need_linktimer` is set for every id).
    timer: Deadline,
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

struct ForceDeth {
    device: BusDevice,
    regs: Regs,
    chip: Chip,
    phy: Phy,
    mac: [u8; 6],
    orig_mac: [u32; 2],
    /// Linux `np->mac_in_use`: the management unit shares the MAC.
    mac_in_use: bool,
    /// Linux `np->mgmt_sema`.
    mgmt_sema: bool,
    rings: Coherent,
    rx_bufs: Coherent,
    tx_bufs: Coherent,
    link: Lock<LinkState>,
    rx: Lock<RxRing>,
    tx: Lock<TxRing>,
    /// Linux `np->linkspeed` (NVREG_LINKSPEED_* | FORCE).
    linkspeed: AtomicU32,
    carrier: AtomicBool,
    full_duplex: AtomicBool,
    /// One budgeted RX pass at a time (poller or recovery).
    rx_cleaning: AtomicBool,
    /// One TX completion walk at a time, so batches reach the stack in order.
    reaping: AtomicBool,
    /// Claimed MSI vector, or `NO_VECTOR`.
    vector: AtomicU32,
    /// MSI delivery is on and IrqMask is live.
    msi: AtomicBool,
    state: AtomicU8,
    /// Linux `np->wolenabled`.
    wol: AtomicBool,
    /// Linux `np->saved_config_space`: the registers of a device that sleeps.
    saved: Lock<Vec<u32>>,
    rx_errors: AtomicU32,
    tx_errors: AtomicU32,
}

static DEVICES: Lock<Vec<Arc<ForceDeth>>> = Lock::new(Vec::new());

/// Count one event; `Some(count)` on the 1st, 2nd, 4th, 8th... so failure
/// logs stay bounded.
fn log_event(counter: &AtomicU32) -> Option<u32> {
    let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    count.is_power_of_two().then_some(count)
}

/// What `nv_update_linkspeed` reads from the PHY.
struct Resolved {
    up: bool,
    linkspeed: u32,
    duplex: bool,
    adv: u32,
    lpa: u32,
    /// `MII_EXPANSION & EXPANSION_NWAY`: the partner can autonegotiate.
    nway: bool,
}

impl ForceDeth {
    fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == RUNNING
    }

    fn mii_read(&self, reg: u32) -> Option<u32> {
        self.regs.mii_read(self.phy.addr, reg)
    }

    fn rx_desc(&self, slot: usize) -> usize {
        slot * self.chip.desc.size()
    }

    fn tx_desc(&self, slot: usize) -> usize {
        (RX_RING + slot) * self.chip.desc.size()
    }

    /// Write a descriptor's buffer address (`buf`, or `bufhigh`/`buflow`).
    fn set_buf(&self, desc: usize, bus: u64) {
        if self.chip.desc == DescVer::V3 {
            self.rings.set(desc, (bus >> 32) as u32);
            self.rings.set(desc + 4, bus as u32);
        } else {
            self.rings.set(desc, bus as u32);
        }
    }

    fn clear_desc(&self, desc: usize) {
        for word in (0..self.chip.desc.size()).step_by(4) {
            self.rings.set(desc + word, 0);
        }
    }

    // ── MAC engine control (Linux nv_start_rx .. nv_mac_reset) ─────────

    fn start_rx(&self) {
        let regs = &self.regs;
        let mut control = regs.read(REG_RCV_CTL);
        if control & RCVCTL_START != 0 && !self.mac_in_use {
            control &= !RCVCTL_START;
            regs.write(REG_RCV_CTL, control);
            regs.push();
        }
        regs.write(REG_LINK_SPEED, self.linkspeed.load(Ordering::Acquire));
        regs.push();
        control |= RCVCTL_START;
        if self.mac_in_use {
            control &= !RCVCTL_RX_PATH_EN;
        }
        regs.write(REG_RCV_CTL, control);
        regs.push();
    }

    fn stop_rx(&self) {
        let regs = &self.regs;
        let mut control = regs.read(REG_RCV_CTL);
        if self.mac_in_use {
            control |= RCVCTL_RX_PATH_EN;
        } else {
            control &= !RCVCTL_START;
        }
        regs.write(REG_RCV_CTL, control);
        if !regs.wait(
            REG_RCV_STATUS,
            RCVSTAT_BUSY,
            0,
            RXSTOP_DELAY1_US,
            RXSTOP_DELAY1MAX_US,
        ) {
            narf_module_rt::printkln!("forcedeth: ReceiverStatus remained busy");
        }
        udelay(RXSTOP_DELAY2_US);
        if !self.mac_in_use {
            regs.write(REG_LINK_SPEED, 0);
        }
    }

    fn start_tx(&self) {
        let mut control = self.regs.read(REG_XMIT_CTL) | XMITCTL_START;
        if self.mac_in_use {
            control &= !XMITCTL_TX_PATH_EN;
        }
        self.regs.write(REG_XMIT_CTL, control);
        self.regs.push();
    }

    fn stop_tx(&self) {
        let regs = &self.regs;
        let mut control = regs.read(REG_XMIT_CTL);
        if self.mac_in_use {
            control |= XMITCTL_TX_PATH_EN;
        } else {
            control &= !XMITCTL_START;
        }
        regs.write(REG_XMIT_CTL, control);
        if !regs.wait(
            REG_XMIT_STATUS,
            XMITSTAT_BUSY,
            0,
            TXSTOP_DELAY1_US,
            TXSTOP_DELAY1MAX_US,
        ) {
            narf_module_rt::printkln!("forcedeth: TransmitterStatus remained busy");
        }
        udelay(TXSTOP_DELAY2_US);
        if !self.mac_in_use {
            let poll = regs.read(REG_TRANSMIT_POLL) & TRANSMITPOLL_MAC_ADDR_REV;
            regs.write(REG_TRANSMIT_POLL, poll);
        }
    }

    fn start_rxtx(&self) {
        self.start_rx();
        self.start_tx();
    }

    fn stop_rxtx(&self) {
        self.stop_rx();
        self.stop_tx();
    }

    fn txrx_reset(&self) {
        let bits = self.chip.txrxctl_bits;
        self.regs
            .write(REG_TXRX_CTL, TXRXCTL_BIT2 | TXRXCTL_RESET | bits);
        self.regs.push();
        udelay(TXRX_RESET_DELAY_US);
        self.regs.write(REG_TXRX_CTL, TXRXCTL_BIT2 | bits);
        self.regs.push();
    }

    /// Linux `nv_mac_reset`: the reset clears the address registers and
    /// TransmitPoll, so they are saved and restored around it.
    fn mac_reset(&self) {
        let regs = &self.regs;
        let bits = self.chip.txrxctl_bits;
        regs.write(REG_TXRX_CTL, TXRXCTL_BIT2 | TXRXCTL_RESET | bits);
        regs.push();
        let saved = [
            regs.read(REG_MAC_ADDR_A),
            regs.read(REG_MAC_ADDR_B),
            regs.read(REG_TRANSMIT_POLL),
        ];
        regs.write(REG_MAC_RESET, MAC_RESET_ASSERT);
        regs.push();
        udelay(MAC_RESET_DELAY_US);
        regs.write(REG_MAC_RESET, 0);
        regs.push();
        udelay(MAC_RESET_DELAY_US);
        regs.write(REG_MAC_ADDR_A, saved[0]);
        regs.write(REG_MAC_ADDR_B, saved[1]);
        regs.write(REG_TRANSMIT_POLL, saved[2]);
        regs.write(REG_TXRX_CTL, TXRXCTL_BIT2 | bits);
        regs.push();
    }

    /// Linux `nv_txrx_gate`.
    fn txrx_gate(&self, gate: bool) {
        if !self.mac_in_use && self.chip.has(DEV_HAS_POWER_CNTRL) {
            let state = self.regs.read(REG_POWER_STATE2);
            let state = if gate {
                state | POWERSTATE2_GATE_CLOCKS
            } else {
                state & !POWERSTATE2_GATE_CLOCKS
            };
            self.regs.write(REG_POWER_STATE2, state);
        }
    }

    /// Linux `nv_update_pause`.
    fn update_pause(&self, rx_enable: bool, tx_enable: bool) {
        let regs = &self.regs;
        let pff = regs.read(REG_PACKET_FILTER) & !PFF_PAUSE_RX;
        regs.write(
            REG_PACKET_FILTER,
            if rx_enable { pff | PFF_PAUSE_RX } else { pff },
        );
        if self.chip.pause_tx_capable() {
            let misc = regs.read(REG_MISC1) & !MISC1_PAUSE_TX;
            if tx_enable {
                let enable = if self.chip.has(DEV_HAS_PAUSEFRAME_TX_V3) {
                    // Limit TX pause frames to the default of eight.
                    let limit = regs.read(REG_TX_PAUSE_FRAME_LIMIT);
                    regs.write(REG_TX_PAUSE_FRAME_LIMIT, limit | TX_PAUSEFRAMELIMIT_ENABLE);
                    TX_PAUSEFRAME_ENABLE_V3
                } else if self.chip.has(DEV_HAS_PAUSEFRAME_TX_V2) {
                    TX_PAUSEFRAME_ENABLE_V2
                } else {
                    TX_PAUSEFRAME_ENABLE_V1
                };
                regs.write(REG_TX_PAUSE_FRAME, enable);
                regs.write(REG_MISC1, misc | MISC1_PAUSE_TX);
            } else {
                regs.write(REG_TX_PAUSE_FRAME, TX_PAUSEFRAME_DISABLE);
                regs.write(REG_MISC1, misc);
            }
        }
    }

    /// Linux `nv_legacybackoff_reseed`.
    fn legacy_backoff_reseed(&self) {
        let low = random_u32().unwrap_or(0) & SLOTTIME_MASK;
        let slot_time = (self.regs.read(REG_SLOT_TIME) & !SLOTTIME_MASK) | low;
        let tx_running = self.regs.read(REG_XMIT_CTL) & XMITCTL_START != 0;
        if tx_running {
            self.stop_tx();
        }
        self.stop_rx();
        self.regs.write(REG_SLOT_TIME, slot_time);
        if tx_running {
            self.start_tx();
        }
        self.start_rx();
    }

    /// Linux `nv_gear_backoff_reseed`: the free-running LFSR seed. The
    /// per-gear LFSRs keep their power-on seeds (Linux's fixed seed tables
    /// are not carried).
    fn gear_backoff_reseed(&self) {
        let mut seed = [0u32; 3];
        for s in &mut seed {
            *s = random_u32().unwrap_or(0) & 0x0fff;
            if *s == 0 {
                *s = 0xabc;
            }
        }
        let reversed = |s: u32| ((s & 0xf00) >> 8) | (s & 0x0f0) | ((s & 0x00f) << 8);
        let mut combined = ((seed[0] ^ reversed(seed[1])) << 12) | (seed[1] ^ reversed(seed[2]));
        if combined & BKOFFCTRL_SEED_MASK == 0 {
            combined |= 0x08;
        }
        if combined & (BKOFFCTRL_SEED_MASK << BKOFFCTRL_GEAR) == 0 {
            combined |= 0x8000;
        }
        let control =
            BKOFFCTRL_DEFAULT | (combined & BKOFFCTRL_SEED_MASK) | (combined >> BKOFFCTRL_GEAR);
        self.regs.write(REG_BACKOFF_CONTROL, control);
    }

    /// Linux `nv_disable_hw_interrupts` for the INTx/MSI case.
    fn disable_hw_irqs(&self) {
        if self.msi.load(Ordering::Acquire) {
            self.regs.write(REG_MSI_IRQ_MASK, 0);
        }
        self.regs.write(REG_IRQ_MASK, 0);
    }

    /// Linux `nv_msi_workaround`: toggle the vector mask so later events
    /// raise a new message.
    fn msi_workaround(&self) {
        if self.msi.load(Ordering::Acquire) {
            self.regs.write(REG_MSI_IRQ_MASK, 0);
            self.regs.write(REG_MSI_IRQ_MASK, MSI_VECTOR_0_ENABLED);
        }
    }

    // ── Rings (Linux nv_init_ring, nv_alloc_rx, setup_hw_rings) ──────

    /// Hand one RX slot to the chip: buffer address first, then `flaglen`
    /// with AVAIL (Linux `nv_alloc_rx`'s `wmb()` between them).
    fn arm_rx(&self, slot: usize) {
        let desc = self.rx_desc(slot);
        self.set_buf(desc, self.rx_bufs.bus_at(slot * BUF_STRIDE));
        fence(Ordering::SeqCst);
        self.rings
            .set(desc + self.chip.desc.flaglen(), RX_BUF_SZ as u32 | RX_AVAIL);
    }

    /// Linux `nv_init_ring`: empty TX ring, RX ring armed but for one slot.
    fn init_rings(&self, rx: &mut RxRing, tx: &mut TxRing) {
        for slot in 0..TX_RING {
            self.clear_desc(self.tx_desc(slot));
        }
        tx.get = 0;
        tx.put = 0;
        tx.len = [0; TX_RING];
        tx.deadline = [None; TX_RING];
        for slot in 0..RX_RING {
            self.clear_desc(self.rx_desc(slot));
        }
        rx.get = 0;
        rx.put = 0;
        while rx.put < RX_RING - 1 {
            self.arm_rx(rx.put);
            rx.put += 1;
        }
        fence(Ordering::SeqCst);
    }

    /// Linux `setup_hw_rings` plus the RingSizes write.
    fn setup_hw_rings(&self) {
        let regs = &self.regs;
        let rx_ring = self.rings.bus_at(self.rx_desc(0));
        let tx_ring = self.rings.bus_at(self.tx_desc(0));
        regs.write(REG_RX_RING_ADDR, rx_ring as u32);
        regs.write(REG_TX_RING_ADDR, tx_ring as u32);
        if self.chip.desc == DescVer::V3 {
            regs.write(REG_RX_RING_ADDR_HIGH, (rx_ring >> 32) as u32);
            regs.write(REG_TX_RING_ADDR_HIGH, (tx_ring >> 32) as u32);
        }
        regs.write(
            REG_RING_SIZES,
            (((RX_RING - 1) as u32) << RINGSZ_RXSHIFT) + (TX_RING - 1) as u32,
        );
    }

    // ── Link (Linux nv_update_linkspeed, nv_linkchange) ────────────────

    /// The PHY half of `nv_update_linkspeed` (no loopback, autoneg on).
    fn resolve_link(&self) -> Resolved {
        // BMSR_LSTATUS is latched: the second read is the current state.
        let _ = self.mii_read(MII_BMSR);
        let status = self.mii_read(MII_BMSR).unwrap_or(0);
        let nway = self.mii_read(MII_EXPANSION).unwrap_or(0) & EXPANSION_NWAY != 0;
        let mut link = Resolved {
            up: false,
            linkspeed: LINKSPEED_FORCE | LINKSPEED_10,
            duplex: false,
            adv: 0,
            lpa: 0,
            nway,
        };
        if status & BMSR_LSTATUS == 0 || status & BMSR_ANEGCOMPLETE == 0 {
            // No link, or autonegotiation still running: 10 Mb/s half.
            return link;
        }
        link.up = true;
        link.adv = self.mii_read(MII_ADVERTISE).unwrap_or(0);
        link.lpa = self.mii_read(MII_LPA).unwrap_or(0);
        if self.phy.gigabit {
            let control_1000 = self.mii_read(MII_CTRL1000).unwrap_or(0);
            let status_1000 = self.mii_read(MII_STAT1000).unwrap_or(0);
            if control_1000 & ADVERTISE_1000FULL != 0 && status_1000 & LPA_1000FULL != 0 {
                link.linkspeed = LINKSPEED_FORCE | LINKSPEED_1000;
                link.duplex = true;
                return link;
            }
        }
        let common = link.adv & link.lpa;
        (link.linkspeed, link.duplex) = if common & LPA_100FULL != 0 {
            (LINKSPEED_FORCE | LINKSPEED_100, true)
        } else if common & LPA_100HALF != 0 {
            (LINKSPEED_FORCE | LINKSPEED_100, false)
        } else if common & LPA_10FULL != 0 {
            (LINKSPEED_FORCE | LINKSPEED_10, true)
        } else {
            // 10/half, also when nothing in common was negotiated.
            (LINKSPEED_FORCE | LINKSPEED_10, false)
        };
        link
    }

    /// The MAC half of `nv_update_linkspeed`. Callers hold the link and TX
    /// locks, so no transmit kick races the engine restart.
    fn apply_link(&self, state: &mut LinkState, link: &Resolved) {
        let linkspeed = link.linkspeed;
        if state.duplex == link.duplex && self.linkspeed.load(Ordering::Acquire) == linkspeed {
            return;
        }
        state.duplex = link.duplex;
        self.linkspeed.store(linkspeed, Ordering::Release);
        self.full_duplex.store(link.duplex, Ordering::Release);
        let regs = &self.regs;
        let restart_tx = regs.read(REG_XMIT_CTL) & XMITCTL_START != 0;
        if restart_tx {
            self.stop_tx();
        }
        let restart_rx = regs.read(REG_RCV_CTL) & RCVCTL_START != 0;
        if restart_rx {
            self.stop_rx();
        }
        let speed = linkspeed & LINKSPEED_MASK;
        if self.phy.gigabit {
            let mut slot_time = regs.read(REG_SLOT_TIME) & !0x3ff00;
            if speed == LINKSPEED_10 || speed == LINKSPEED_100 {
                slot_time |= SLOTTIME_10_100_FULL;
            } else if speed == LINKSPEED_1000 {
                slot_time |= SLOTTIME_1000_FULL;
            }
            regs.write(REG_SLOT_TIME, slot_time);
        }
        let mut phyreg = regs.read(REG_PHY_INTERFACE) & !(PHY_HALF | PHY_100 | PHY_1000);
        if !link.duplex {
            phyreg |= PHY_HALF;
        }
        if speed == LINKSPEED_100 {
            phyreg |= PHY_100;
        } else if speed == LINKSPEED_1000 {
            phyreg |= PHY_1000;
        }
        regs.write(REG_PHY_INTERFACE, phyreg);
        let stretch = !link.nway && !link.duplex && self.chip.has(DEV_HAS_COLLISION_FIX);
        let deferral = if phyreg & PHY_RGMII != 0 {
            if speed == LINKSPEED_1000 {
                TX_DEFERRAL_RGMII_1000
            } else if stretch && speed == LINKSPEED_10 {
                TX_DEFERRAL_RGMII_STRETCH_10
            } else if stretch {
                TX_DEFERRAL_RGMII_STRETCH_100
            } else {
                TX_DEFERRAL_RGMII_10_100
            }
        } else if stretch {
            TX_DEFERRAL_MII_STRETCH
        } else {
            TX_DEFERRAL_DEFAULT
        };
        regs.write(REG_TX_DEFERRAL, deferral);
        let watermark = if self.chip.desc == DescVer::V1 {
            TX_WM_DESC1_DEFAULT
        } else if speed == LINKSPEED_1000 {
            TX_WM_DESC2_3_1000
        } else {
            TX_WM_DESC2_3_DEFAULT
        };
        regs.write(REG_TX_WATERMARK, watermark);
        regs.write(
            REG_MISC1,
            MISC1_FORCE | if link.duplex { 0 } else { MISC1_HD },
        );
        regs.push();
        regs.write(REG_LINK_SPEED, linkspeed);
        regs.push();
        // Pause resolution (autonegotiated; RX pause always requested, TX
        // pause where the chip can send it).
        let (mut rx_pause, mut tx_pause) = (false, false);
        if link.duplex {
            let tx_req = self.chip.pause_tx_capable();
            let adv_pause = link.adv & (ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM);
            let lpa_pause = link.lpa & (LPA_PAUSE_CAP | LPA_PAUSE_ASYM);
            if adv_pause == ADVERTISE_PAUSE_CAP {
                if lpa_pause & LPA_PAUSE_CAP != 0 {
                    rx_pause = true;
                    tx_pause = tx_req;
                }
            } else if adv_pause == ADVERTISE_PAUSE_ASYM {
                tx_pause = lpa_pause == LPA_PAUSE_CAP | LPA_PAUSE_ASYM;
            } else if adv_pause == ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM {
                if lpa_pause & LPA_PAUSE_CAP != 0 {
                    rx_pause = true;
                    tx_pause = tx_req;
                }
                if lpa_pause == LPA_PAUSE_ASYM {
                    rx_pause = true;
                }
            }
        }
        self.update_pause(rx_pause, tx_pause);
        if restart_tx {
            self.start_tx();
        }
        if restart_rx {
            self.start_rx();
        }
    }

    /// Linux `nv_linkchange`: carrier follows the resolved link; the
    /// receiver and the MAC clocks follow the carrier.
    fn linkchange(&self, state: &mut LinkState) {
        let link = self.resolve_link();
        let _tx = self.tx.lock();
        if !self.running() {
            return;
        }
        self.apply_link(state, &link);
        let carrier = self.carrier.load(Ordering::Acquire);
        if link.up && !carrier {
            self.carrier.store(true, Ordering::Release);
            narf_module_rt::printkln!("forcedeth: link up");
            self.txrx_gate(false);
            self.start_rx();
        } else if !link.up && carrier {
            self.carrier.store(false, Ordering::Release);
            narf_module_rt::printkln!("forcedeth: link down");
            self.txrx_gate(true);
            self.stop_rx();
        }
    }

    /// Linux `nv_link_irq`.
    fn link_irq(&self) {
        let mut state = self.link.lock();
        if !self.running() {
            return;
        }
        let status = self.regs.read(REG_MII_STATUS);
        self.regs.write(REG_MII_STATUS, MIISTAT_LINKCHANGE);
        if status & MIISTAT_LINKCHANGE != 0 {
            self.linkchange(&mut state);
        }
    }

    fn link_timer(&self) {
        let mut state = self.link.lock();
        if self.running() && state.timer.expired() {
            self.linkchange(&mut state);
            state.timer = Deadline::after_ms(LINK_TIMEOUT_MS);
        }
    }

    // ── Bring-up (Linux nv_probe tail + nv_open) ───────────────────────

    /// Linux `nv_open` up to the IRQ request, then its tail: the receive
    /// filter, the first link update and the engine start.
    fn open(&self) -> Result<(), i32> {
        let mut state = self.link.lock();
        let mut rx = self.rx.lock();
        let mut tx = self.tx.lock();
        let regs = &self.regs;
        let chip = &self.chip;
        // nv_probe: some NICs freeze when TX pause is on while they are
        // down; this recovers them.
        self.update_pause(false, false);
        self.start_tx();
        self.stop_tx();
        // Power up the PHY.
        let bmcr = self.mii_read(MII_BMCR).unwrap_or(0);
        let _ = regs.mii_write(self.phy.addr, MII_BMCR, bmcr & !BMCR_PDOWN);
        self.txrx_gate(false);
        // Erase previous misconfiguration.
        if chip.has(DEV_HAS_POWER_CNTRL) {
            self.mac_reset();
        }
        regs.write(REG_MCAST_ADDR_A, MCASTADDRA_FORCE);
        regs.write(REG_MCAST_ADDR_B, 0);
        regs.write(REG_MCAST_MASK_A, MCASTMASKA_NONE);
        regs.write(REG_MCAST_MASK_B, MCASTMASKB_NONE);
        regs.write(REG_PACKET_FILTER, 0);
        regs.write(REG_XMIT_CTL, 0);
        regs.write(REG_RCV_CTL, 0);
        regs.write(REG_ADAPTER_CTL, 0);
        if chip.pause_tx_capable() {
            regs.write(REG_TX_PAUSE_FRAME, TX_PAUSEFRAME_DISABLE);
        }
        self.init_rings(&mut rx, &mut tx);
        regs.write(REG_LINK_SPEED, 0);
        let poll = regs.read(REG_TRANSMIT_POLL) & TRANSMITPOLL_MAC_ADDR_REV;
        regs.write(REG_TRANSMIT_POLL, poll);
        self.txrx_reset();
        regs.write(REG_UNKNOWN_SETUP6, 0);
        self.setup_hw_rings();
        regs.write(REG_LINK_SPEED, self.linkspeed.load(Ordering::Acquire));
        regs.write(
            REG_TX_WATERMARK,
            if chip.desc == DescVer::V1 {
                TX_WM_DESC1_DEFAULT
            } else {
                TX_WM_DESC2_3_DEFAULT
            },
        );
        regs.write(REG_TXRX_CTL, chip.txrxctl_bits);
        // VlanControl lies past the end of the VER1/VER2 register window;
        // those parts have no VLAN engine and Linux writes zero there.
        if chip.register_size >= REGSZ_VER3 {
            regs.write(REG_VLAN_CONTROL, chip.vlanctl_bits);
        }
        regs.push();
        regs.write(REG_TXRX_CTL, TXRXCTL_BIT1 | chip.txrxctl_bits);
        if !regs.wait(
            REG_UNKNOWN_SETUP5,
            UNKSETUP5_BIT31,
            UNKSETUP5_BIT31,
            SETUP5_DELAY_US,
            SETUP5_DELAYMAX_US,
        ) {
            narf_module_rt::printkln!("forcedeth: SetupReg5, Bit 31 remained off");
        }
        regs.write(REG_MII_MASK, 0);
        regs.write(REG_IRQ_STATUS, IRQSTAT_MASK);
        regs.write(REG_MII_STATUS, MIISTAT_MASK_ALL);
        regs.write(REG_MISC1, MISC1_FORCE | MISC1_HD);
        regs.write(REG_XMIT_STATUS, regs.read(REG_XMIT_STATUS));
        regs.write(REG_PACKET_FILTER, PFF_ALWAYS);
        regs.write(REG_OFFLOAD_CONFIG, RX_BUF_SZ as u32);
        regs.write(REG_RCV_STATUS, regs.read(REG_RCV_STATUS));
        let low = random_u32().unwrap_or(0) & SLOTTIME_MASK;
        if chip.desc == DescVer::V1 {
            regs.write(REG_SLOT_TIME, low | SLOTTIME_DEFAULT);
        } else if !chip.has(DEV_HAS_GEAR_MODE) {
            regs.write(
                REG_SLOT_TIME,
                SLOTTIME_LEGBF_ENABLED | SLOTTIME_10_100_FULL | low,
            );
        } else {
            regs.write(REG_SLOT_TIME, SLOTTIME_10_100_FULL);
            self.gear_backoff_reseed();
        }
        regs.write(REG_TX_DEFERRAL, TX_DEFERRAL_DEFAULT);
        regs.write(REG_RX_DEFERRAL, RX_DEFERRAL_DEFAULT);
        // `poll_interval == -1`: timer-IRQ parts run in throughput mode.
        regs.write(
            REG_POLLING_INTERVAL,
            if chip.has(DEV_NEED_TIMERIRQ) {
                POLL_DEFAULT_THROUGHPUT
            } else {
                POLL_DEFAULT_CPU
            },
        );
        regs.write(REG_UNKNOWN_SETUP6, UNKSETUP6_VAL);
        regs.write(
            REG_ADAPTER_CTL,
            (self.phy.addr << ADAPTCTL_PHYSHIFT) | ADAPTCTL_PHYVALID | ADAPTCTL_RUNNING,
        );
        regs.write(REG_MII_SPEED, MIISPEED_BIT8 | MIIDELAY);
        regs.write(REG_MII_MASK, MII_LINKCHANGE);
        if self.wol.load(Ordering::Acquire) {
            regs.write(wol::REG_WAKEUP_FLAGS, wol::WAKEUPFLAGS_ENABLE);
        }
        let power = regs.read(REG_POWER_STATE);
        if power & POWERSTATE_POWEREDUP == 0 {
            regs.write(REG_POWER_STATE, POWERSTATE_POWEREDUP | power);
        }
        regs.push();
        udelay(10);
        regs.write(
            REG_POWER_STATE,
            regs.read(REG_POWER_STATE) | POWERSTATE_VALID,
        );
        self.disable_hw_irqs();
        regs.push();
        regs.write(REG_MII_STATUS, MIISTAT_MASK_ALL);
        regs.write(REG_IRQ_STATUS, IRQSTAT_MASK);
        regs.push();
        // `nv_set_multicast` for IFF_ALLMULTI (the module ABI carries no
        // address list): every multicast frame, broadcast included.
        regs.write(REG_MCAST_ADDR_A, MCASTADDRA_FORCE);
        regs.write(REG_MCAST_ADDR_B, 0);
        regs.write(REG_MCAST_MASK_A, 0);
        regs.write(REG_MCAST_MASK_B, 0);
        regs.write(REG_PACKET_FILTER, PFF_ALWAYS | PFF_MYADDR);
        let _ = regs.read(REG_MII_STATUS);
        regs.write(REG_MII_STATUS, MIISTAT_MASK_ALL);
        // An invalid speed forces the first update to program the MAC.
        self.linkspeed.store(0, Ordering::Release);
        let link = self.resolve_link();
        self.apply_link(&mut state, &link);
        self.start_rxtx();
        self.carrier.store(link.up, Ordering::Release);
        state.timer = Deadline::after_ms(LINK_TIMEOUT_MS);
        if regs.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Claim one MSI vector (Linux `nv_request_irq` with `NV_MSI_CAPABLE`)
    /// and arm the KABI's hard-IRQ mask on IrqMask, which is what
    /// `nv_nic_irq` writes. Delivery is switched on here; the chip keeps
    /// IrqMask at zero until `enable_irqs`.
    fn claim_msi(&self) {
        if !self.chip.has(DEV_HAS_MSI) {
            return;
        }
        let token = self.device.token;
        let (mut count, mut base, mut addr, mut data) = (0u16, 0u16, 0u64, 0u32);
        // SAFETY: writable local outputs; the KABI checks device authority.
        let rc =
            unsafe { kabi::narf_msi_enable(token, 1, &mut count, &mut base, &mut addr, &mut data) };
        if rc != 0 || count != 1 {
            narf_module_rt::printkln!("forcedeth: MSI unavailable ({rc}); polling");
            return;
        }
        // SAFETY: the vector belongs to this device's MSI block and IrqMask is
        // a register inside the mapped BAR.
        let rc = unsafe { ffi::narf_irq_mask_on_entry(token, base, self.regs.bar, REG_IRQ_MASK) };
        if rc != 0 {
            narf_module_rt::printkln!("forcedeth: MSI mask setup failed ({rc}); polling");
            return;
        }
        // SAFETY: enables the block this device just claimed.
        let rc = unsafe { kabi::narf_msi_set_enabled(token, 1) };
        if rc != 0 {
            narf_module_rt::printkln!("forcedeth: MSI enable failed ({rc}); polling");
            return;
        }
        self.vector.store(u32::from(base), Ordering::Release);
    }

    /// Turn MSI delivery back off (Linux `nv_free_irq`).
    fn release_msi(&self) {
        self.msi.store(false, Ordering::Release);
        if self.vector.load(Ordering::Acquire) != NO_VECTOR {
            // SAFETY: disables the MSI block this module enabled in probe.
            let _ = unsafe { kabi::narf_msi_set_enabled(self.device.token, 0) };
        }
    }

    /// Linux `nv_request_irq`'s MSI register setup, then
    /// `nv_enable_hw_interrupts`.
    fn enable_irqs(&self) {
        if self.vector.load(Ordering::Acquire) == NO_VECTOR {
            return;
        }
        let regs = &self.regs;
        regs.write(REG_MSI_MAP0, 0);
        regs.write(REG_MSI_MAP1, 0);
        regs.write(REG_MSI_IRQ_MASK, MSI_VECTOR_0_ENABLED);
        self.msi.store(true, Ordering::Release);
        if self.running() {
            regs.write(REG_IRQ_MASK, self.chip.irqmask);
        }
    }

    // ── Failure, recovery and unload ───────────────────────────────────

    /// Stop DMA and interrupts without waiting on the chip.
    fn quiesce(&self) {
        let regs = &self.regs;
        self.disable_hw_irqs();
        regs.write(REG_XMIT_CTL, regs.read(REG_XMIT_CTL) & !XMITCTL_START);
        regs.write(REG_RCV_CTL, regs.read(REG_RCV_CTL) & !RCVCTL_START);
        regs.push();
    }

    fn fail(&self, why: &str) {
        if self.state.swap(FAILED, Ordering::AcqRel) == RUNNING {
            narf_module_rt::printkln!("forcedeth: {why}; interface down, DMA retained");
            self.quiesce();
        }
    }

    /// The recovery block of Linux `nv_do_nic_poll`: stop the engines,
    /// reset the MAC, rebuild both rings and restart. Callers hold the
    /// link, RX and TX locks.
    fn restart_rings(&self, rx: &mut RxRing, tx: &mut TxRing) -> Result<(), i32> {
        let regs = &self.regs;
        self.stop_rxtx();
        if self.chip.has(DEV_HAS_POWER_CNTRL) {
            self.mac_reset();
        }
        self.txrx_reset();
        self.init_rings(rx, tx);
        regs.write(REG_OFFLOAD_CONFIG, RX_BUF_SZ as u32);
        self.setup_hw_rings();
        regs.push();
        regs.write(REG_TXRX_CTL, TXRXCTL_KICK | self.chip.txrxctl_bits);
        regs.push();
        regs.write(REG_IRQ_STATUS, IRQSTAT_MASK);
        self.start_rxtx();
        if regs.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// With admissions closed and both cleaners excluded, rebuild the rings
    /// and reset the KABI TX queue. Returns false once the device failed.
    fn recover(&self, why: &str) -> bool {
        let token = self.device.token;
        let (Some(_reaping), Some(_cleaning)) =
            (Gate::enter(&self.reaping), Gate::enter(&self.rx_cleaning))
        else {
            // A cleaner is mid-pass; retry on the next poll.
            return true;
        };
        if network::tx_quiesce(token).is_err() {
            self.fail("TX quiesce failed");
            return false;
        }
        self.regs.write(REG_IRQ_MASK, 0);
        let restarted = {
            let _state = self.link.lock();
            let mut rx = self.rx.lock();
            let mut tx = self.tx.lock();
            self.running() && self.restart_rings(&mut rx, &mut tx).is_ok()
        };
        if network::tx_reset(token, restarted).is_err() || !restarted {
            self.fail("recovery failed");
            return false;
        }
        if self.msi.load(Ordering::Acquire) {
            self.regs.write(REG_IRQ_MASK, self.chip.irqmask);
        }
        narf_module_rt::printkln!("forcedeth: {why}; rings rebuilt and engines restarted");
        true
    }

    /// Linux `nv_restore_mac_addr`.
    fn restore_mac_addr(&self) {
        let regs = &self.regs;
        regs.write(REG_MAC_ADDR_A, self.orig_mac[0]);
        regs.write(REG_MAC_ADDR_B, self.orig_mac[1]);
        let poll = regs.read(REG_TRANSMIT_POLL) & !TRANSMITPOLL_MAC_ADDR_REV;
        regs.write(REG_TRANSMIT_POLL, poll);
    }

    /// Linux `nv_restore_phy` (crossover detection disabled by default).
    fn restore_phy(&self) {
        if !self.phy.is(PHY_OUI_REALTEK, PHY_MODEL_REALTEK_8201) {
            return;
        }
        let (regs, a) = (&self.regs, self.phy.addr);
        let _ = regs.mii_write(a, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT3);
        let reserved = regs.mii_read(a, PHY_REALTEK_INIT_REG2).unwrap_or(0);
        let reserved = (reserved & !PHY_REALTEK_INIT_MSK1) | PHY_REALTEK_INIT8;
        let _ = regs.mii_write(a, PHY_REALTEK_INIT_REG2, reserved);
        let _ = regs.mii_write(a, PHY_REALTEK_INIT_REG1, PHY_REALTEK_INIT1);
        let control = regs.mii_read(a, MII_BMCR).unwrap_or(0) | BMCR_ANRESTART | BMCR_ANENABLE;
        let _ = regs.mii_write(a, MII_BMCR, control);
    }

    /// Linux `nv_mgmt_release_sema`.
    fn mgmt_release_sema(&self) {
        release_sema(&self.regs, &self.chip, self.mgmt_sema);
    }

    /// The part of Linux `nv_close` that stops the device. Callers hold the
    /// link, RX and TX locks.
    fn halt(&self, state: u8) {
        self.state.store(state, Ordering::Release);
        // Otherwise stop_tx bricks the NIC.
        self.update_pause(false, false);
        self.stop_rxtx();
        self.txrx_reset();
        self.disable_hw_irqs();
        self.regs.push();
    }

    /// Module unload: Linux `nv_close` (leaving the receiver stopped, since
    /// the rings are about to go) and `nv_remove`; bus mastering is proven
    /// off before the kernel may free the DMA mappings.
    fn shutdown(&self) {
        let token = self.device.token;
        {
            let _state = self.link.lock();
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            self.halt(STOPPED);
            self.restore_mac_addr();
            self.restore_phy();
            self.mgmt_release_sema();
        }
        self.release_msi();
        let mut command = PCI_COMMAND_MASTER;
        // SAFETY: live output; the KABI checks device authority.
        let rc = unsafe { ffi::narf_pci_command(token, PCI_COMMAND_MASTER, 0, &mut command) };
        let xmit = self.regs.read(REG_XMIT_CTL);
        let rcv = self.regs.read(REG_RCV_CTL);
        // With the management unit sharing the MAC the engines keep running
        // (only the host paths are closed), so the mappings stay retained.
        let engines_off = !self.mac_in_use && xmit & XMITCTL_START == 0 && rcv & RCVCTL_START == 0;
        if rc == 0 && command & PCI_COMMAND_MASTER == 0 && engines_off && !self.regs.failed() {
            // SAFETY: the engines and bus mastering are off, so nothing can
            // still reach the rings or the bounce buffers.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
        }
    }

    // ── Datapath (Linux nv_tx_done, nv_rx_process, nv_alloc_rx) ────────

    /// One step of Linux `nv_rx_process` followed by `nv_alloc_rx`: judge
    /// the descriptor at `get_rx`, copy a good frame out, and re-arm.
    fn take_frame(&self, out: &mut [u8; BUF_STRIDE]) -> Rx {
        let mut rx = self.rx.lock();
        if !self.running() || rx.get == rx.put {
            return Rx::Empty;
        }
        let v = self.chip.desc;
        let slot = rx.get % RX_RING;
        let flags = self.rings.get(self.rx_desc(slot) + v.flaglen());
        if flags & RX_AVAIL != 0 {
            return Rx::Empty;
        }
        // Read the buffer only after the chip handed the descriptor back.
        fence(Ordering::Acquire);
        let result = self.judge_rx(slot, flags, out);
        rx.get = rx.get.wrapping_add(1);
        self.arm_rx(rx.put % RX_RING);
        rx.put = rx.put.wrapping_add(1);
        result
    }

    fn judge_rx(&self, slot: usize, flags: u32, out: &mut [u8; BUF_STRIDE]) -> Rx {
        let v = self.chip.desc;
        let buffer = slot * BUF_STRIDE;
        if flags & v.rx_valid() == 0 {
            return self.rx_drop();
        }
        let mut len = (flags & v.len_mask()) as usize;
        if flags & RX_ERROR != 0 {
            let error = flags & v.rx_error_mask();
            if error == v.rx_error4() {
                let mut header = [0u8; VLAN_HLEN];
                // SAFETY: the header lies inside this slot's live buffer, which
                // the chip has handed back; `header` is a distinct local.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.rx_bufs.bytes(buffer, VLAN_HLEN),
                        header.as_mut_ptr(),
                        VLAN_HLEN,
                    );
                }
                match getlen(&header, len) {
                    Some(trimmed) => len = trimmed,
                    None => return self.rx_drop(),
                }
            } else if error == v.rx_framing_error() {
                // Framing errors are soft errors.
                if flags & v.rx_subtract1() != 0 {
                    len = len.saturating_sub(1);
                }
            } else {
                // The rest are hard errors.
                return self.rx_drop();
            }
        }
        if !(ETH_HLEN..=RX_BUF_SZ).contains(&len) {
            return self.rx_drop();
        }
        // SAFETY: `len <= RX_BUF_SZ < BUF_STRIDE`, so the copy stays inside
        // this slot's buffer and `out`.
        unsafe {
            core::ptr::copy_nonoverlapping(self.rx_bufs.bytes(buffer, len), out.as_mut_ptr(), len);
        }
        Rx::Frame(len)
    }

    fn rx_drop(&self) -> Rx {
        if let Some(count) = log_event(&self.rx_errors) {
            narf_module_rt::printkln!("forcedeth: RX descriptor dropped (errors={count})");
        }
        Rx::Dropped
    }

    /// Deliver one frame; true when the ring made progress.
    fn receive_one(&self) -> bool {
        let mut frame = [0u8; BUF_STRIDE];
        match self.take_frame(&mut frame) {
            Rx::Frame(len) => {
                // Outside the ring lock: the stack may re-enter `drain_rx`.
                network::deliver(self.device.token, &mut frame[..len]);
                true
            }
            Rx::Dropped => true,
            Rx::Empty => false,
        }
    }

    /// One budgeted `nv_rx_process` pass, exclusive of other passes.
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

    /// Linux `nv_tx_done` / `nv_tx_done_optimized`, then the ordered
    /// completion report outside the TX lock.
    fn reap_tx(&self) -> Result<(), i32> {
        let Some(_reaping) = Gate::enter(&self.reaping) else {
            return Ok(());
        };
        let v = self.chip.desc;
        let (mut packets, mut bytes) = (0u32, 0u64);
        {
            let mut tx = self.tx.lock();
            let mut reseed = false;
            while tx.get != tx.put {
                let slot = tx.get % TX_RING;
                let flags = self.rings.get(self.tx_desc(slot) + v.flaglen());
                if flags & TX_VALID != 0 {
                    break;
                }
                if flags & v.tx_last() != 0 && flags & TX_ERROR != 0 {
                    if let Some(count) = log_event(&self.tx_errors) {
                        narf_module_rt::printkln!(
                            "forcedeth: TX error, flags {flags:#010x} (errors={count})"
                        );
                    }
                    if flags & v.tx_retry_error() != 0 && flags & v.tx_retry_count() == 0 {
                        reseed = true;
                    }
                }
                packets += 1;
                bytes += u64::from(tx.len[slot]);
                tx.deadline[slot] = None;
                tx.get = tx.get.wrapping_add(1);
            }
            if reseed && self.running() {
                if v == DescVer::V3 && self.chip.has(DEV_HAS_GEAR_MODE) {
                    self.gear_backoff_reseed();
                } else {
                    self.legacy_backoff_reseed();
                }
            }
        }
        if packets != 0 {
            network::tx_complete(self.device.token, packets, bytes)?;
        }
        Ok(())
    }

    fn tx_stalled(&self) -> bool {
        let tx = self.tx.lock();
        tx.get != tx.put && tx.deadline[tx.get % TX_RING].is_some_and(|deadline| deadline.expired())
    }
}

/// Linux `nv_mgmt_release_sema`.
fn release_sema(regs: &Regs, chip: &Chip, held: bool) {
    if chip.has(DEV_HAS_MGMT_UNIT) && held {
        regs.write(
            REG_XMIT_CTL,
            regs.read(REG_XMIT_CTL) & !XMITCTL_HOST_SEMA_ACQ,
        );
    }
}

// PCI command bits the module may change (`narf_pci_command`).
const PCI_COMMAND_MASTER: u16 = 0x0004;

impl network::Nic for ForceDeth {
    /// Linux `nv_start_xmit` / `nv_start_xmit_optimized` for a frame that
    /// fits one descriptor: buffer address, then `flaglen` = `len - 1` |
    /// LASTPACKET | VALID, then the TxRxControl kick.
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        let len = frame.len();
        if len > MAX_TX_FRAME {
            return Err(-90);
        }
        let v = self.chip.desc;
        let mut tx = self.tx.lock();
        if !self.running() {
            return Err(-5);
        }
        if tx.put.wrapping_sub(tx.get) >= self.chip.tx_cap {
            return Err(-11);
        }
        let slot = tx.put % TX_RING;
        let buffer = slot * BUF_STRIDE;
        // SAFETY: each slot owns BUF_STRIDE bytes of the TX mapping and
        // `len <= MAX_TX_FRAME < BUF_STRIDE`; the chip does not read the slot
        // until VALID is set below.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), self.tx_bufs.bytes(buffer, len), len);
        }
        let desc = self.tx_desc(slot);
        self.set_buf(desc, self.tx_bufs.bus_at(buffer));
        if v == DescVer::V3 {
            // `txvlan`: no VLAN insertion.
            self.rings.set(desc + 8, 0);
        }
        // The frame and the buffer address must be visible before VALID.
        fence(Ordering::SeqCst);
        self.rings.set(
            desc + v.flaglen(),
            (len.saturating_sub(1) as u32) | v.tx_last() | TX_VALID,
        );
        fence(Ordering::SeqCst);
        self.regs
            .write(REG_TXRX_CTL, TXRXCTL_KICK | self.chip.txrxctl_bits);
        if self.regs.failed() {
            return Err(-5);
        }
        tx.len[slot] = len as u16;
        tx.deadline[slot] = Some(Deadline::after_ms(TX_TIMEOUT_MS));
        tx.put = tx.put.wrapping_add(1);
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI keeps one slot of `ring_len` free.
        Some(self.chip.tx_cap as u32 + 1)
    }

    fn irq_vector(&self) -> Option<u16> {
        u16::try_from(self.vector.load(Ordering::Acquire)).ok()
    }

    fn mask_irq(&self) {
        if self.msi.load(Ordering::Acquire) {
            self.regs.write(REG_IRQ_MASK, 0);
        }
    }

    /// Linux `nv_napi_poll`'s final `writel(np->irqmask, NvRegIrqMask)`;
    /// true when an event latched meanwhile, so the poller runs again
    /// instead of waiting for a message that may not come.
    fn rearm_irq(&self) -> bool {
        if !self.msi.load(Ordering::Acquire) || !self.running() {
            return false;
        }
        self.regs.write(REG_IRQ_MASK, self.chip.irqmask);
        self.regs.read(REG_IRQ_STATUS) & self.chip.irqmask != 0
    }

    fn poll(&self) {
        self.poll_budget();
    }

    /// Linux `nv_nic_irq` (event read and acknowledge, MSI workaround)
    /// followed by `nv_napi_poll`.
    fn poll_budget(&self) -> bool {
        if !self.running() {
            return false;
        }
        let events = self.regs.read(REG_IRQ_STATUS);
        if self.regs.failed() || events == u32::MAX {
            self.fail("interrupt status unreadable");
            return false;
        }
        if events != 0 {
            self.regs.write(REG_IRQ_STATUS, events);
        }
        if events & self.chip.irqmask != 0 {
            self.msi_workaround();
        }
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        let more = match self.clean_rx(RX_BUDGET) {
            Clean::More => true,
            // Busy: recovery owns the ring; the next poll continues.
            Clean::Done | Clean::Busy => false,
        };
        if events & IRQ_LINK != 0 {
            self.link_irq();
        }
        self.link_timer();
        let recovery = if events & IRQ_RECOVER_ERROR != 0 {
            Some("MAC in recoverable error state")
        } else if self.tx_stalled() && self.link_up() {
            // Linux `nv_tx_timeout` after NV_WATCHDOG_TIMEO.
            Some("transmit timed out")
        } else {
            None
        };
        if recovery.is_some_and(|why| !self.recover(why)) {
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
        self.running() && self.carrier.load(Ordering::Acquire)
    }

    fn link_details(&self) -> (u32, u32) {
        if !self.link_up() {
            return (0, 0);
        }
        let speed = match self.linkspeed.load(Ordering::Acquire) & LINKSPEED_MASK {
            LINKSPEED_1000 => 1000,
            LINKSPEED_100 => 100,
            _ => 10,
        };
        let duplex = if self.full_duplex.load(Ordering::Acquire) {
            2
        } else {
            1
        };
        (speed, duplex)
    }

    fn failed(&self) -> bool {
        !matches!(self.state.load(Ordering::Acquire), RUNNING | SUSPENDED) || self.regs.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// Linux `nv_suspend`.
    fn suspend(&self) {
        let regs = &self.regs;
        {
            let _state = self.link.lock();
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            // `nv_close`.
            self.halt(SUSPENDED);
            self.carrier.store(false, Ordering::Release);
            // `nv_drain_rxtx`: the receiver goes on without a buffer.
            for slot in 0..TX_RING {
                self.clear_desc(self.tx_desc(slot));
            }
            for slot in 0..RX_RING {
                self.clear_desc(self.rx_desc(slot));
            }
            fence(Ordering::SeqCst);
            // There is no `phy_power_down` parameter: the PHY and the receiver
            // stay on also without Wake-on-LAN, as by default in Linux.
            self.txrx_gate(false);
            regs.write(REG_PACKET_FILTER, PFF_ALWAYS | PFF_MYADDR);
            self.start_rx();
        }
        let saved: Vec<u32> = (0..self.chip.register_size)
            .step_by(4)
            .map(|off| regs.read(off))
            .collect();
        *self.saved.lock() = saved;
    }

    /// Linux `nv_resume`.
    fn resume(&self) -> Result<(), i32> {
        let regs = &self.regs;
        let saved = core::mem::take(&mut *self.saved.lock());
        for (off, value) in (0..).step_by(4).zip(saved) {
            regs.write(off, value);
        }
        if self.chip.has(DEV_NEED_MSI_FIX) {
            // Linux ignores the result.
            // SAFETY: the KABI checks the device and the offset.
            let _ = unsafe {
                kabi::narf_pci_config_write32(
                    self.device.token,
                    NV_MSI_PRIV_OFFSET,
                    NV_MSI_PRIV_VALUE,
                )
            };
        }
        // Whether the PHY does a gigabit does not change over a sleep.
        let mut phy = self.phy;
        if phy_init(regs, &self.chip, &mut phy).is_err() {
            narf_module_rt::printkln!("forcedeth: PHY init failed");
        }
        if let Err(error) = self.open() {
            self.state.store(FAILED, Ordering::Release);
            self.quiesce();
            narf_module_rt::printkln!("forcedeth: no restart after a sleep; interface down");
            return Err(error);
        }
        self.state.store(RUNNING, Ordering::Release);
        self.enable_irqs();
        Ok(())
    }

    fn wake_on_lan(&self) -> Option<&dyn platform::wake::WakeOnLan> {
        Some(self)
    }
}

impl platform::wake::WakeOnLan for ForceDeth {
    /// Linux `nv_get_wol`.
    fn wol(&self) -> (u32, u32) {
        let enabled = self.wol.load(Ordering::Acquire);
        (wol::wol_supported_opts(), wol::wol_opts(enabled))
    }

    /// Linux `nv_set_wol`.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let enabled = wol::set_wol(wolopts, self.wol.load(Ordering::Acquire));
        self.wol.store(enabled, Ordering::Release);
        self.regs
            .write(wol::REG_WAKEUP_FLAGS, wol::wakeup_flags(enabled));
        Ok(enabled)
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

fn pci_revision(token: u64) -> Result<u8, i32> {
    let mut id = [0u8; 16];
    // SAFETY: the KABI validates the token and writes this local record.
    platform::result(unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) })?;
    Ok(id[8])
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != VENDOR_NVIDIA {
        return Err(-19);
    }
    let Some(&(_, flags)) = PCI_IDS.iter().find(|&&(id, _)| id == device.device) else {
        return Err(-19);
    };
    device.prepare()?;
    device.enable()?;
    let chip = Chip::new(flags, pci_revision(token)?);
    let regs = Regs::map(&device, chip.register_size)?;
    // DESC_VER_1/2 descriptors hold 32-bit buffer addresses and the ring
    // registers are 32 bits wide without the DESC_VER_3 high halves: every
    // mapping must fit the descriptor format's mask.
    let bits = chip.desc.dma_bits();
    let rings = Coherent::alloc(token, (RX_RING + TX_RING) * chip.desc.size(), bits)?;
    let rx_bufs = Coherent::alloc(token, RX_RING * BUF_STRIDE, bits)?;
    let tx_bufs = Coherent::alloc(token, TX_RING * BUF_STRIDE, bits)?;

    let (mut mac, orig_mac) = read_mac(&regs, &chip);
    if !valid_mac(&mac) {
        narf_module_rt::printkln!(
            "forcedeth: invalid MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}; using a random one",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        mac = random_mac()?;
    }
    // Linux `nv_copy_mac_to_hw`.
    regs.write(
        REG_MAC_ADDR_A,
        u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
    );
    regs.write(REG_MAC_ADDR_B, u32::from_le_bytes([mac[4], mac[5], 0, 0]));
    // No wake-on-LAN.
    regs.write(wol::REG_WAKEUP_FLAGS, 0);
    if chip.has(DEV_HAS_POWER_CNTRL) {
        // Take the PHY and the NIC out of low-power mode.
        let mut power = regs.read(REG_POWER_STATE2) & !POWERSTATE2_POWERUP_MASK;
        if chip.has(DEV_NEED_LOW_POWER_FIX) && chip.revision >= 0xa3 {
            power |= POWERSTATE2_POWERUP_REV_A3;
        }
        regs.write(REG_POWER_STATE2, power);
    }
    // Clear PHY state and halt PHY interrupts during the scan.
    regs.write(REG_MII_MASK, 0);
    let phystate = regs.read(REG_ADAPTER_CTL);
    let phystate_running = phystate & ADAPTCTL_RUNNING != 0;
    if phystate_running {
        regs.write(REG_ADAPTER_CTL, phystate & !ADAPTCTL_RUNNING);
    }
    regs.write(REG_MII_STATUS, MIISTAT_MASK_ALL);
    let (mut mac_in_use, mut mgmt_sema, mut phy_initialized) = (false, false, false);
    if chip.has(DEV_HAS_MGMT_UNIT) {
        let control = regs.read(REG_XMIT_CTL);
        if control & XMITCTL_MGMT_ST != 0 && control & XMITCTL_SYNC_PHY_INIT != 0 {
            mgmt_sema = mgmt_acquire_sema(&regs);
            let version = if mgmt_sema {
                mgmt_get_version(&regs)
            } else {
                None
            };
            if let Some(version) = version {
                mac_in_use =
                    version == 0 || regs.read(REG_MGMT_CONTROL) & MGMTUNITCONTROL_INUSE != 0;
                phy_initialized = mac_in_use
                    && regs.read(REG_XMIT_CTL) & XMITCTL_SYNC_MASK == XMITCTL_SYNC_PHY_INIT;
            }
        }
    }
    let Some(mut phy) = find_phy(&regs) else {
        narf_module_rt::printkln!("forcedeth: could not find a valid PHY");
        release_sema(&regs, &chip, mgmt_sema);
        if phystate_running {
            regs.write(REG_ADAPTER_CTL, phystate | ADAPTCTL_RUNNING);
        }
        return Err(-19);
    };
    if !phy_initialized {
        if phy_init(&regs, &chip, &mut phy).is_err() {
            narf_module_rt::printkln!("forcedeth: PHY init failed");
        }
    } else {
        phy.gigabit = regs.mii_read(phy.addr, MII_BMSR).unwrap_or(0) & PHY_GIGABIT != 0;
    }
    if regs.failed() {
        return Err(-5);
    }

    let nic = Arc::new(ForceDeth {
        device,
        regs,
        chip,
        phy,
        mac,
        orig_mac,
        mac_in_use,
        mgmt_sema,
        rings,
        rx_bufs,
        tx_bufs,
        link: Lock::new(LinkState {
            duplex: false,
            timer: Deadline::after_ms(LINK_TIMEOUT_MS),
        }),
        rx: Lock::new(RxRing { get: 0, put: 0 }),
        tx: Lock::new(TxRing {
            get: 0,
            put: 0,
            len: [0; TX_RING],
            deadline: [None; TX_RING],
        }),
        linkspeed: AtomicU32::new(LINKSPEED_FORCE | LINKSPEED_10),
        carrier: AtomicBool::new(false),
        full_duplex: AtomicBool::new(false),
        rx_cleaning: AtomicBool::new(false),
        reaping: AtomicBool::new(false),
        vector: AtomicU32::new(NO_VECTOR),
        msi: AtomicBool::new(false),
        state: AtomicU8::new(RUNNING),
        wol: AtomicBool::new(false),
        saved: Lock::new(Vec::new()),
        rx_errors: AtomicU32::new(0),
        tx_errors: AtomicU32::new(0),
    });
    if let Err(error) = nic.open() {
        nic.fail("open failed");
        return Err(error);
    }
    nic.claim_msi();
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, nic.mac, nic.clone()) {
        nic.fail("interface registration failed");
        nic.release_msi();
        DEVICES.lock().retain(|other| !Arc::ptr_eq(other, &nic));
        return Err(error);
    }
    nic.enable_irqs();
    if nic.msi.load(Ordering::Acquire) {
        narf_module_rt::printkln!("forcedeth: MSI enabled");
    }
    narf_module_rt::printkln!(
        "forcedeth: {:04x}:{:04x} rev {:#04x} desc v{} PHY {:04x}@{}{}, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        device.vendor,
        device.device,
        nic.chip.revision,
        match nic.chip.desc {
            DescVer::V1 => 1,
            DescVer::V2 => 2,
            DescVer::V3 => 3,
        },
        nic.phy.oui,
        nic.phy.addr,
        if nic.phy.gigabit { " gbit" } else { "" },
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    Ok(())
}

/// Register every Linux `pci_tbl` device id.
pub fn register() -> i32 {
    for &(device, _) in PCI_IDS {
        // SAFETY: static match name and callback; the kernel owns the match
        // lifetime and removes it before the module text is unmapped.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                VENDOR_NVIDIA,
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
