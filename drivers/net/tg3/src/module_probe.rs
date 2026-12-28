// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/broadcom/. See LICENSES.md.

//! Tigon3 (BCM5750 / 5752 / 5755 / 5787 families) loadable-module datapath
//! over the device KABI.
//!
//! Re-implements the Linux tg3 sequences (`tg3_get_invariants`,
//! `tg3_get_eeprom_hw_cfg`, `tg3_get_device_address`, `tg3_chip_reset`,
//! `tg3_abort_hw`, `tg3_halt`, `tg3_reset_hw`, `tg3_rings_reset`,
//! `tg3_phy_reset`, `tg3_setup_copper_phy`, `tg3_start_xmit`, `tg3_tx`,
//! `tg3_rx`, `tg3_recycle_rx`, `tg3_interrupt`, `tg3_poll`,
//! `tg3_process_error`, `tg3_reset_task`, `tg3_close`) on the shared
//! wired-NIC module platform:
//!
//! * only the 5705_PLUS copper parts whose bring-up needs no CPMU, APE,
//!   firmware download or PCI-X programming are claimed; other ASIC
//!   revisions behind the same ids, SerDes boards and APE boards are
//!   refused with `-ENODEV`;
//! * the status block, the three descriptor rings and the RX/TX buffers
//!   are allocated below 4 GiB, so every BDINFO high word is zero;
//! * the chip runs in non-tagged status mode with INTx (Linux's 5700/5788
//!   protocol) and falls back to the budgeted poller when no line binds;
//! * NIC SRAM is reached through the PCI memory window registers, PHY
//!   registers through the MAC's MI_COM engine, and the vendor config
//!   registers (`MISC_HOST_CTRL`, `PCISTATE`) through the KABI config
//!   window.
//!
//! The system sleep and Wake-on-LAN are in `module_power.rs`.

use crate::platform::{self, ffi, network, time::Deadline, BusDevice, DmaBuffer, Lock, MmioRegion};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, Ordering};

#[path = "module_power.rs"]
mod power;

unsafe extern "C" {
    /// KSYMTAB: read the aligned config dword `offset` (0x40..=0xffc).
    fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32;
    /// KSYMTAB: write the vendor config dword `offset` (0x40..0x100,
    /// outside the kernel-owned capabilities).
    fn narf_pci_config_write32(dev: u64, offset: u16, value: u32) -> i32;
}

const NAME: &[u8] = b"tg3";
const PCI_VENDOR_BROADCOM: u16 = 0x14e4;

/// Linux `tg3_pci_tbl` rows of the 5750, 5752, 5755 and 5787 ASIC
/// families (5721/5750/5751/5753, 5752, 5722/5754/5755/5756, 5786/5787,
/// with their mobile and fast-Ethernet variants).
const PCI_DEVICES: &[u16] = &[
    0x1659, // 5721
    0x1676, // 5750
    0x1677, // 5751
    0x167d, // 5751M
    0x167e, // 5751F
    0x16f7, // 5753
    0x16fd, // 5753M
    0x16fe, // 5753F
    0x1600, // 5752
    0x1601, // 5752M
    0x167b, // 5755
    0x1673, // 5755M
    0x1674, // 5756
    0x165a, // 5722
    0x167a, // 5754
    0x1672, // 5754M
    0x169b, // 5787
    0x1693, // 5787M
    0x167f, // 5787F
    0x169a, // 5786
];
/// Linux `TG3_PHYFLG_10_100_ONLY` devices among the rows above.
const TEN_HUNDRED_ONLY: &[u16] = &[0x167e, 0x16fe, 0x167f];
/// 5755M: Linux `TG3_PHYFLG_ADJUST_TRIM`.
const DEVICE_5755M: u16 = 0x1673;
/// 5756 and 5722: no `TG3_PHYFLG_JITTER_BUG`.
const NO_JITTER_FIX: &[u16] = &[0x1674, 0x165a];

/// BAR0 holds the registers; the module touches nothing at or above the
/// NIC SRAM window at 0x8000.
const BAR_REGS: u8 = 0;
const MIN_MMIO_LEN: u64 = 0x8000;

// ASIC revisions (`tg3_asic_rev`) and chip revision ids.
const ASIC_REV_5750: u32 = 0x4;
const ASIC_REV_5752: u32 = 0x6;
const ASIC_REV_5755: u32 = 0xa;
const ASIC_REV_5787: u32 = 0xb;
const CHIPREV_ID_5750_A0: u32 = 0x4000;
const CHIPREV_ID_5750_A1: u32 = 0x4001;
const CHIPREV_ID_5750_A3: u32 = 0x4003;

// PCI command bits the module may change (`narf_pci_command`).
const PCI_COMMAND_MEMORY: u16 = 0x0002;
const PCI_COMMAND_MASTER: u16 = 0x0004;
const PCI_COMMAND_INTX_DISABLE: u16 = 0x0400;
const PCI_COMMAND_OWNED: u16 = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER | PCI_COMMAND_INTX_DISABLE;

// Config space (vendor window; also shadowed at the same BAR offsets).
const PCI_CAPABILITY_LIST: u64 = 0x34;
const PCI_CAP_ID_EXP: u32 = 0x10;
const TG3PCI_MISC_HOST_CTRL: u16 = 0x68;
const TG3PCI_PCISTATE: u16 = 0x70;
const MISC_HOST_CTRL_MASK_PCI_INT: u32 = 0x0000_0002;
const MISC_HOST_CTRL_WORD_SWAP: u32 = 0x0000_0008;
const MISC_HOST_CTRL_PCISTATE_RW: u32 = 0x0000_0010;
const MISC_HOST_CTRL_INDIR_ACCESS: u32 = 0x0000_0080;
const MISC_HOST_CTRL_CHIPREV: u32 = 0xffff_0000;
/// Linux `tp->misc_host_ctrl` for a little-endian host, non-tagged status.
const MISC_HOST_CTRL: u32 = MISC_HOST_CTRL_MASK_PCI_INT
    | MISC_HOST_CTRL_WORD_SWAP
    | MISC_HOST_CTRL_PCISTATE_RW
    | MISC_HOST_CTRL_INDIR_ACCESS;
const PCISTATE_INT_NOT_ACTIVE: u32 = 0x0000_0002;
const PCISTATE_ROM_ENABLE: u32 = 0x0000_0020;
const PCISTATE_ROM_RETRY_ENABLE: u32 = 0x0000_0040;

// PCI-shadow registers in BAR0.
const REG_MISC_HOST_CTRL: u64 = 0x68;
const REG_DMA_RW_CTRL: u64 = 0x6c;
const REG_PCISTATE: u64 = 0x70;
const REG_CLOCK_CTRL: u64 = 0x74;
const REG_REG_BASE_ADDR: u64 = 0x78;
const REG_MEM_WIN_BASE_ADDR: u64 = 0x7c;
const REG_MEM_WIN_DATA: u64 = 0x84;
const CLOCK_CTRL_CORE_MASK: u32 = 0x1f;
const CLOCK_CTRL_625_CORE: u32 = 0x0010_0000;
const CLOCK_CTRL_FORCE_CLKRUN: u32 = 0x0020_0000;
const CLOCK_CTRL_CLKRUN_OENABLE: u32 = 0x0040_0000;
const CLOCK_CTRL_DELAY_PCI_GRANT: u32 = 0x8000_0000;
/// Linux `tg3_test_dma`: PCI write command 7, read command 6.
const DMA_RWCTRL_BASE: u32 = (0x7 << 28) | (0x6 << 24);

// Mailboxes (low words).
const MBOX_INTERRUPT_0: u64 = 0x204;
const MBOX_RCV_STD_PROD: u64 = 0x26c;
const MBOX_RCV_JUMBO_PROD: u64 = 0x274;
const MBOX_RCVRET_CON_0: u64 = 0x284;
const MBOX_SNDHOST_PROD_0: u64 = 0x304;

// MAC block.
const MAC_MODE: u64 = 0x400;
const MAC_STATUS: u64 = 0x404;
const MAC_EVENT: u64 = 0x408;
const MAC_LED_CTRL: u64 = 0x40c;
const MAC_ADDR_0_HIGH: u64 = 0x410;
const MAC_ADDR_0_LOW: u64 = 0x414;
const MAC_TX_BACKOFF_SEED: u64 = 0x438;
const MAC_RX_MTU_SIZE: u64 = 0x43c;
const MAC_MI_COM: u64 = 0x44c;
const MAC_MI_STAT: u64 = 0x450;
const MAC_MI_MODE: u64 = 0x454;
const MAC_TX_MODE: u64 = 0x45c;
const MAC_TX_LENGTHS: u64 = 0x464;
const MAC_RX_MODE: u64 = 0x468;
const MAC_HASH_REG_0: u64 = 0x470;
const MAC_RCV_RULE_0: u64 = 0x480;
const MAC_RCV_VALUE_0: u64 = 0x484;
const MAC_RCV_RULE_CFG: u64 = 0x500;
const MAC_LOW_WMARK_MAX_RX_FRAME: u64 = 0x504;

const MAC_MODE_HALF_DUPLEX: u32 = 0x0000_0002;
const MAC_MODE_PORT_MODE_MASK: u32 = 0x0000_000c;
const MAC_MODE_PORT_MODE_MII: u32 = 0x0000_0004;
const MAC_MODE_PORT_MODE_GMII: u32 = 0x0000_0008;
const MAC_MODE_RXSTAT_ENABLE: u32 = 0x0000_0800;
const MAC_MODE_RXSTAT_CLEAR: u32 = 0x0000_1000;
const MAC_MODE_TXSTAT_ENABLE: u32 = 0x0000_4000;
const MAC_MODE_TXSTAT_CLEAR: u32 = 0x0000_8000;
const MAC_MODE_TDE_ENABLE: u32 = 0x0020_0000;
const MAC_MODE_RDE_ENABLE: u32 = 0x0040_0000;
const MAC_MODE_FHDE_ENABLE: u32 = 0x0080_0000;
const MAC_STATUS_CFG_CHANGED: u32 = 0x0000_0008;
const MAC_STATUS_SYNC_CHANGED: u32 = 0x0000_0010;
const MAC_STATUS_LNKSTATE_CHANGED: u32 = 0x0000_1000;
const MAC_STATUS_MI_COMPLETION: u32 = 0x0040_0000;
const MAC_EVENT_LNKSTATE_CHANGED: u32 = 0x0000_1000;
const LED_CTRL_MODE_MAC: u32 = 0x0000_0000;
const LED_CTRL_MODE_PHY_1: u32 = 0x0000_0800;
const LED_CTRL_MODE_PHY_2: u32 = 0x0000_1000;
const LED_CTRL_MODE_SHASTA_MAC: u32 = 0x0000_2000;
const LED_CTRL_MODE_SHARED: u32 = 0x0000_4000;
const LED_CTRL_MODE_COMBO: u32 = 0x0000_8000;
const MI_COM_CMD_WRITE: u32 = 0x0400_0000;
const MI_COM_CMD_READ: u32 = 0x0800_0000;
const MI_COM_BUSY: u32 = 0x2000_0000;
const MI_COM_PHY_ADDR_SHIFT: u32 = 21;
const MI_COM_REG_ADDR_SHIFT: u32 = 16;
const MI_COM_DATA_MASK: u32 = 0x0000_ffff;
const MAC_MI_STAT_LNKSTAT_ATTN_ENAB: u32 = 0x0000_0001;
/// Linux `MAC_MI_MODE_BASE`, auto-poll off.
const MAC_MI_MODE_BASE: u32 = 0x000c_0000;
const TX_MODE_ENABLE: u32 = 0x0000_0002;
const TX_MODE_FLOW_CTRL_ENABLE: u32 = 0x0000_0010;
const TX_MODE_MBUF_LOCKUP_FIX: u32 = 0x0000_0100;
const RX_MODE_ENABLE: u32 = 0x0000_0002;
const RX_MODE_FLOW_CTRL_ENABLE: u32 = 0x0000_0004;
const RX_MODE_KEEP_VLAN_TAG: u32 = 0x0000_0400;
const RX_MODE_IPV6_CSUM_ENABLE: u32 = 0x0100_0000;
/// Linux `(2 << IPG_CRS) | (6 << IPG)` and the slot times.
const TX_LENGTHS_IPG: u32 = (2 << 12) | (6 << 8);
const TX_LENGTHS_SLOT_TIME: u32 = 32;
const TX_LENGTHS_SLOT_TIME_1000_HALF: u32 = 0xff;
const RCV_RULE_CFG_DEFAULT_CLASS: u32 = 0x8;
/// Linux `reset_hw` receive rules 0 and 1, `& RCV_RULE_DISABLE_MASK`.
const RCV_RULE_0: u32 = 0x4200_0000;
const RCV_RULE_1: u32 = 0x0600_0004;
const RCV_VALUE: u32 = 0x7fff_ffff;
/// MTU 1500 + Ethernet header + VLAN tag + FCS.
const RX_MTU: u32 = 1522;

// Engines; bit 1 is every block's enable, bit 2 its attention enable.
const MODE_ENABLE: u32 = 0x2;
const MODE_ATTN: u32 = 0x4;
const SNDDATAI_MODE: u64 = 0xc00;
const SNDDATAI_STATSCTRL: u64 = 0xc08;
const SNDDATAI_STATSENAB: u64 = 0xc0c;
const SNDDATAC_MODE: u64 = 0x1000;
const SNDBDS_MODE: u64 = 0x1400;
const SNDBDI_MODE: u64 = 0x1800;
const SNDBDC_MODE: u64 = 0x1c00;
const RCVLPC_MODE: u64 = 0x2000;
const RCVLPC_CONFIG: u64 = 0x2010;
const RCVLPC_STATSCTRL: u64 = 0x2014;
const RCVLPC_STATS_ENABLE: u64 = 0x2018;
const RCVDBDI_MODE: u64 = 0x2400;
const RCVDBDI_STD_BD: u64 = 0x2450;
const RCVDCC_MODE: u64 = 0x2800;
const RCVBDI_MODE: u64 = 0x2c00;
const RCVBDI_STD_THRESH: u64 = 0x2c18;
const RCVCC_MODE: u64 = 0x3000;
const HOSTCC_MODE: u64 = 0x3c00;
const HOSTCC_RXCOL_TICKS: u64 = 0x3c08;
const HOSTCC_TXCOL_TICKS: u64 = 0x3c0c;
const HOSTCC_RXMAX_FRAMES: u64 = 0x3c10;
const HOSTCC_TXMAX_FRAMES: u64 = 0x3c14;
const HOSTCC_RXCOAL_MAXF_INT: u64 = 0x3c20;
const HOSTCC_TXCOAL_MAXF_INT: u64 = 0x3c24;
const HOSTCC_STATUS_BLK_HOST_ADDR: u64 = 0x3c38;
const HOSTCC_FLOW_ATTN: u64 = 0x3c48;
const MEMARB_MODE: u64 = 0x4000;
const BUFMGR_MODE: u64 = 0x4400;
const BUFMGR_MB_RDMA_LOW_WATER: u64 = 0x4410;
const BUFMGR_MB_MACRX_LOW_WATER: u64 = 0x4414;
const BUFMGR_MB_HIGH_WATER: u64 = 0x4418;
const BUFMGR_DMA_LOW_WATER: u64 = 0x4434;
const BUFMGR_DMA_HIGH_WATER: u64 = 0x4438;
const RDMAC_MODE: u64 = 0x4800;
const RDMAC_STATUS: u64 = 0x4804;
const WDMAC_MODE: u64 = 0x4c00;
const WDMAC_STATUS: u64 = 0x4c04;
const FTQ_RESET: u64 = 0x5c00;
const MSGINT_STATUS: u64 = 0x6004;
const GRC_MODE: u64 = 0x6800;
const GRC_MISC_CFG: u64 = 0x6804;
const GRC_LOCAL_CTRL: u64 = 0x6808;
const GRC_RX_CPU_EVENT: u64 = 0x6810;
const GRC_FASTBOOT_PC: u64 = 0x6894;
const NVRAM_SWARB: u64 = 0x7020;
const TG3_PCIE_TLDLPL_PORT: u64 = 0x7c00;
const TG3_PCIE_PHY_TSTCTL: u64 = 0x7e2c;
/// Linux `tg3_5750_a3` errata register.
const REG_5750_A3_FIX: u64 = 0x5000;

const SNDDATAI_SCTRL_ENABLE_FASTUPD: u32 = 0x3;
/// Linux `SNDDATAI_MODE_ENABLE | 0x8` for the hardware-TSO parts.
const SNDDATAI_MODE_HW_TSO: u32 = 0x8;
const RCVLPC_CONFIG_VALUE: u32 = 0x0181;
const RCVLPC_STATSCTRL_ENABLE: u32 = 0x1;
const RCVLPC_STATSENAB_DACK_FIX: u32 = 0x0004_0000;
const RCVDBDI_MODE_INV_RING_SZ: u32 = 0x10;
const HOSTCC_MODE_NOW: u32 = 0x8;
/// Linux `tp->coalesce_mode` (`HOSTCC_MODE_32BYTE`).
const HOSTCC_MODE_32BYTE: u32 = 0x100;
const HOSTCC_FLOW_ATTN_MBUF_LWM: u32 = 0x40;
const MSGINT_STATUS_MSI_REQ: u32 = 0x1;
/// Linux `RDMAC_MODE_ENABLE | *_ENAB` error bits.
const RDMAC_MODE_BASE: u32 = 0x3fe;
const RDMAC_MODE_FIFO_LONG_BURST: u32 = 0x0003_0000;
const RDMAC_MODE_IPV4_LSO_EN: u32 = 0x0800_0000;
const WDMAC_MODE_BASE: u32 = 0x3fe;
const WDMAC_MODE_STATUS_TAG_FIX: u32 = 0x2000_0000;
// Linux `DEFAULT_*_5705` buffer-manager watermarks.
const MB_RDMA_LOW_WATER: u32 = 0x00;
const MB_MACRX_LOW_WATER: u32 = 0x10;
const MB_HIGH_WATER: u32 = 0x60;
const DMA_LOW_WATER: u32 = 5;
const DMA_HIGH_WATER: u32 = 10;
// Linux `LOW_*` default coalescing (non-tagged status).
const RXCOL_TICKS: u32 = 0x32;
const TXCOL_TICKS: u32 = 0x96;
const RXMAX_FRAMES: u32 = 5;
const TXMAX_FRAMES: u32 = 0x35;
const COAL_MAXF_INT: u32 = 5;
const GRC_MODE_WSWAP_NONFRM_DATA: u32 = 0x0000_0004;
const GRC_MODE_BSWAP_DATA: u32 = 0x0000_0010;
const GRC_MODE_WSWAP_DATA: u32 = 0x0000_0020;
const GRC_MODE_HOST_STACKUP: u32 = 0x0001_0000;
const GRC_MODE_HOST_SENDBDS: u32 = 0x0002_0000;
const GRC_MODE_NO_TX_PHDR_CSUM: u32 = 0x0010_0000;
const GRC_MODE_IRQ_ON_MAC_ATTN: u32 = 0x0400_0000;
/// Linux `tp->grc_mode` for a little-endian host.
const GRC_MODE_BASE: u32 = GRC_MODE_WSWAP_DATA | GRC_MODE_BSWAP_DATA | GRC_MODE_WSWAP_NONFRM_DATA;
const GRC_MISC_CFG_CORECLK_RESET: u32 = 0x0000_0001;
const GRC_MISC_CFG_PRESCALAR_65: u32 = 65 << 1;
const GRC_MISC_CFG_KEEP_GPHY_POWER: u32 = 0x0400_0000;
const GRC_MISC_CFG_PCIE_RESET: u32 = 1 << 29;
const GRC_LCLCTRL_SETINT: u32 = 0x0000_0004;
const GRC_LCLCTRL_INT_ON_ATTN: u32 = 0x0000_0008;
const GRC_LCLCTRL_GPIO_UART_SEL: u32 = 0x0000_0010;
const GRC_LCLCTRL_GPIO_OE3: u32 = 0x0000_0040;
const GRC_LCLCTRL_GPIO_OUTPUT3: u32 = 0x0000_0080;
const GRC_LCLCTRL_GPIO_OE0: u32 = 0x0000_0800;
const GRC_LCLCTRL_GPIO_OE1: u32 = 0x0000_1000;
const GRC_LCLCTRL_GPIO_OE2: u32 = 0x0000_2000;
const GRC_LCLCTRL_GPIO_OUTPUT0: u32 = 0x0000_4000;
const GRC_LCLCTRL_GPIO_OUTPUT1: u32 = 0x0000_8000;
const GRC_LCLCTRL_GPIO_OUTPUT2: u32 = 0x0001_0000;
const GRC_LCLCTRL_AUTO_SEEPROM: u32 = 0x0100_0000;
const GRC_RX_CPU_DRIVER_EVENT: u32 = 0x0000_4000;
const SWARB_REQ_SET1: u32 = 0x0000_0002;
const SWARB_REQ_CLR1: u32 = 0x0000_0020;
const SWARB_GNT1: u32 = 0x0000_0200;
const PCIE_PHY_TSTCTL_PSCRAM: u32 = 0x20;
const PCIE_PHY_TSTCTL_PCIE10: u32 = 0x40;
const TLDLPL_PORT_FIX: u32 = 1 << 25;

// NIC SRAM (through the PCI memory window).
const NIC_SRAM_SEND_RCB: u32 = 0x0100;
const NIC_SRAM_RCV_RET_RCB: u32 = 0x0200;
const NIC_SRAM_FIRMWARE_MBOX: u32 = 0x0b50;
const NIC_SRAM_DATA_SIG: u32 = 0x0b54;
const NIC_SRAM_DATA_CFG: u32 = 0x0b58;
const NIC_SRAM_DATA_VER: u32 = 0x0b5c;
const NIC_SRAM_FW_CMD_MBOX: u32 = 0x0b78;
const NIC_SRAM_FW_CMD_LEN_MBOX: u32 = 0x0b7c;
const NIC_SRAM_FW_CMD_DATA_MBOX: u32 = 0x0b80;
const NIC_SRAM_FW_DRV_STATE_MBOX: u32 = 0x0c04;
const NIC_SRAM_MAC_ADDR_HIGH_MBOX: u32 = 0x0c14;
const NIC_SRAM_MAC_ADDR_LOW_MBOX: u32 = 0x0c18;
const NIC_SRAM_DATA_CFG_2: u32 = 0x0d38;
const NIC_SRAM_DATA_CFG_3: u32 = 0x0d3c;
const NIC_SRAM_RX_BUFFER_DESC: u32 = 0x6000;
const NIC_SRAM_FIRMWARE_MBOX_MAGIC1: u32 = 0x4b65_7654;
const NIC_SRAM_DATA_SIG_MAGIC: u32 = 0x4b65_7654;
const NIC_SRAM_MAC_ADDR_SIG: u32 = 0x484b;
const DATA_CFG_LED_MODE_MASK: u32 = 0x0000_000c;
const DATA_CFG_PHY_TYPE_MASK: u32 = 0x0000_0030;
const DATA_CFG_PHY_TYPE_FIBER: u32 = 0x0000_0020;
const DATA_CFG_WOL_ENABLE: u32 = 0x0000_0040;
const DATA_CFG_ASF_ENABLE: u32 = 0x0000_0080;
const DATA_CFG_EEPROM_WP: u32 = 0x0000_0100;
const DATA_CFG_NO_GPIO2: u32 = 0x0010_0000;
const DATA_CFG_APE_ENABLE: u32 = 0x0020_0000;
const DATA_CFG_3_LNK_FLAP_AVOID: u32 = 0x0040_0000;
const DATA_CFG_3_1G_ON_VAUX_OK: u32 = 0x0080_0000;
const SHASTA_EXT_LED_MODE_MASK: u32 = 0x0001_8000;
const DRV_STATE_START: u32 = 0x0000_0001;
const DRV_STATE_START_DONE: u32 = 0x8000_0001;
const DRV_STATE_UNLOAD: u32 = 0x0000_0002;
const DRV_STATE_UNLOAD_DONE: u32 = 0x8000_0002;
const FWCMD_NICDRV_PAUSE_FW: u32 = 0x2;
const FWCMD_NICDRV_ALIVE3: u32 = 0xe;
/// Linux `TG3_FW_UPDATE_TIMEOUT_SEC` and `TG3_FW_UPDATE_FREQ_SEC`.
const FW_UPDATE_TIMEOUT_SEC: u32 = 5;
const FW_UPDATE_FREQ_MS: u64 = 2_000;
// BDINFO layout.
const BDINFO_HOST_ADDR_HIGH: u32 = 0x0;
const BDINFO_HOST_ADDR_LOW: u32 = 0x4;
const BDINFO_MAXLEN_FLAGS: u32 = 0x8;
const BDINFO_NIC_ADDR: u32 = 0xc;
const BDINFO_SIZE: u32 = 0x10;
const BDINFO_FLAGS_DISABLED: u32 = 0x2;
const BDINFO_FLAGS_MAXLEN_SHIFT: u32 = 16;
/// Linux `TG3_RX_STD_MAX_SIZE_5700` (non-jumbo 5705_PLUS parts).
const RX_STD_MAX_SIZE_5700: u32 = 512;

// Status block (`struct tg3_status_block`, little-endian words).
const STATUS_BLOCK_LEN: usize = 0x50;
const SBLK_STATUS: u64 = 0x0;
const SBLK_STATUS_TAG: u64 = 0x4;
/// `idx[0]`: RX return producer (low half), TX consumer (high half).
const SBLK_IDX0: u64 = 0x10;
const SD_STATUS_UPDATED: u32 = 0x1;
const SD_STATUS_LINK_CHG: u32 = 0x2;
const SD_STATUS_ERROR: u32 = 0x4;

// Rings and buffers.
const RING_SIZE: u32 = 512;
const RX_DESC_LEN: u64 = 32;
const TX_DESC_LEN: u64 = 16;
/// Linux `TG3_DEF_RX_RING_PENDING`.
const RX_PENDING: u32 = 200;
/// Linux `TG3_RX_STD_DMA_SZ`.
const RX_STD_DMA_SZ: u32 = 1536;
const RX_BUF_STRIDE: usize = 2048;
const TX_SLOTS: usize = 128;
const TX_BUF_STRIDE: usize = 2048;
const RXD_FLAG_END: u32 = 0x4;
const RXD_FLAG_VLAN: u32 = 0x40;
const RXD_OPAQUE_INDEX_MASK: u32 = 0xffff;
const RXD_OPAQUE_RING_STD: u32 = 0x0001_0000;
const RXD_OPAQUE_RING_MASK: u32 = 0x0007_0000;
const RXD_ERR_MASK: u32 = 0x01ef_0000;
const RXD_VLAN_MASK: u32 = 0xffff;
const TXD_FLAG_END: u32 = 0x4;
const TXD_LEN_SHIFT: u32 = 16;
// RX descriptor word offsets.
const RXD_ADDR_HI: u64 = 0;
const RXD_ADDR_LO: u64 = 4;
const RXD_IDX_LEN: u64 = 8;
const RXD_TYPE_FLAGS: u64 = 12;
const RXD_ERR_VLAN: u64 = 20;
const RXD_OPAQUE: u64 = 28;
/// No buffer in this standard-ring slot.
const NO_BUF: u16 = u16::MAX;

const ETH_ZLEN: usize = 60;
const ETH_HLEN: usize = 14;
const ETH_FCS_LEN: u32 = 4;
const VLAN_HLEN: usize = 4;
/// MTU 1500 plus the Ethernet header.
const ETH_FRAME_LEN: usize = 1514;
/// Largest frame the stack may hand over: a tagged 1500-byte MTU frame.
const MAX_TX_FRAME: usize = ETH_FRAME_LEN + VLAN_HLEN;
/// Largest frame handed to the stack: a stripped tag re-inserted into a
/// still-tagged (QinQ) frame.
const MAX_RX_FRAME: usize = MAX_TX_FRAME + VLAN_HLEN;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;

// PHY (address 1, Linux `TG3_PHY_MII_ADDR`).
const PHY_ADDR: u32 = 1;
const MII_BMCR: u32 = 0x00;
const MII_BMSR: u32 = 0x01;
const MII_ADVERTISE: u32 = 0x04;
const MII_LPA: u32 = 0x05;
const MII_CTRL1000: u32 = 0x09;
const MII_STAT1000: u32 = 0x0a;
const MII_TG3_RXR_COUNTERS: u32 = 0x14;
const MII_TG3_DSP_RW_PORT: u32 = 0x15;
const MII_TG3_DSP_ADDRESS: u32 = 0x17;
const MII_TG3_AUX_CTRL: u32 = 0x18;
const MII_TG3_AUX_STAT: u32 = 0x19;
const MII_TG3_ISTAT: u32 = 0x1a;
const MII_TG3_IMASK: u32 = 0x1b;
const MII_TG3_MISC_SHDW: u32 = 0x1c;
const MII_TG3_TEST1: u32 = 0x1e;
const BMCR_ANRESTART: u16 = 0x0200;
const BMCR_ANENABLE: u16 = 0x1000;
const BMCR_RESET: u16 = 0x8000;
const BMSR_LSTATUS: u16 = 0x0004;
const ADVERTISE_CSMA: u16 = 0x0001;
const ADVERTISE_ALL: u16 = 0x01e0;
const ADVERTISE_PAUSE_CAP: u16 = 0x0400;
const ADVERTISE_PAUSE_ASYM: u16 = 0x0800;
const ADVERTISE_1000: u16 = 0x0300;
const AUX_STAT_SPDMASK: u16 = 0x0700;
const AUXCTL_SHDWSEL_AUXCTL: u16 = 0x0000;
const AUXCTL_SHDWSEL_PWRCTL: u16 = 0x0002;
const AUXCTL_SHDWSEL_MISC: u16 = 0x0007;
const AUXCTL_MISC_RDSEL_SHIFT: u16 = 12;
const AUXCTL_MISC_WREN: u16 = 0x8000;
const AUXCTL_MISC_FORCE_AMDIX: u16 = 0x0200;
const AUXCTL_MISC_WIRESPD_EN: u16 = 0x0010;
const AUXCTL_ACTL_SMDSP_ENA: u16 = 0x0800;
const AUXCTL_ACTL_TX_6DB: u16 = 0x0400;
const MISC_SHDW_WREN: u16 = 0x8000;
const MISC_SHDW_SCR5_SEL: u16 = 0x1400;
/// `LPED | DLPTLM | SDTL | C125OE | DLLAPD`: auto power-down off.
const MISC_SHDW_SCR5_APD_OFF: u16 = 0x001f;
const MISC_SHDW_APD_SEL: u16 = 0x2800;
const MISC_SHDW_APD_WKTM_84MS: u16 = 0x0001;
const TEST1_TRIM_EN: u16 = 0x0010;
const TEST1_CRC_EN: u16 = 0x8000;
/// Linux `PHY_BUSY_LOOPS`.
const PHY_BUSY_LOOPS: u32 = 5000;

/// Frames handed to the stack per poll or interrupt pass (NAPI weight).
const RX_BUDGET: usize = 64;
/// Linux `TG3_TX_TIMEOUT` (5 * HZ).
const TX_TIMEOUT_MS: u64 = 5_000;
/// Carrier re-check when no link attention arrives.
const LINK_CHECK_MS: u64 = 1_000;
/// Linux `MAX_WAIT_CNT`.
const MAX_WAIT_CNT: u32 = 1000;

const RUNNING: u8 = 0;
const FAILED: u8 = 1;
const STOPPED: u8 = 2;
/// From `tg3_suspend` to `tg3_resume`.
const SUSPENDED: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Init,
    Shutdown,
}

/// The identity facts `tg3_get_invariants` derives for a claimed part.
#[derive(Clone, Copy)]
struct Chip {
    asic: u32,
    rev_id: u32,
    pcie: bool,
    ten_hundred_only: bool,
    /// Linux `TG3_PHYFLG_BER_BUG` (5750, 5752).
    ber_bug: bool,
    /// Linux `TG3_PHYFLG_JITTER_BUG` (5755, 5787 but 5756/5722).
    jitter_bug: bool,
    /// Linux `TG3_PHYFLG_ADJUST_TRIM` (5755M).
    adjust_trim: bool,
}

impl Chip {
    /// Linux `5755_PLUS` among the claimed ASICs.
    fn is_5755_plus(&self) -> bool {
        matches!(self.asic, ASIC_REV_5755 | ASIC_REV_5787)
    }
}

/// Linux `tg3_get_eeprom_hw_cfg` results the datapath needs.
#[derive(Clone, Copy)]
struct Board {
    led_ctrl: u32,
    /// Linux `EEPROM_WRITE_PROT`.
    eeprom_wp: bool,
    /// Linux `IS_NIC`: an add-in card, not a LOM.
    is_nic: bool,
    /// Linux `NIC_SRAM_DATA_CFG_NO_GPIO2`.
    no_gpio2: bool,
    /// The board starts with Wake-on-LAN (Linux `WOL_ENABLE`).
    wol: bool,
    /// Linux `TG3_PHYFLG_KEEP_LINK_ON_PWRDN`.
    keep_link: bool,
    /// Linux `TG3_PHYFLG_1G_ON_VAUX_OK`.
    gigabit_on_vaux: bool,
}

/// Register state Linux keeps in `struct tg3` under `tp->lock`.
struct Hw {
    mac_mode: u32,
    rx_mode: u32,
    tx_mode: u32,
    grc_mode: u32,
    grc_local_ctrl: u32,
    pci_clock_ctrl: u32,
    /// Linux `ENABLE_ASF` (with `ASF_NEW_HANDSHAKE` on every claimed part),
    /// re-probed after each chip reset.
    asf: bool,
    /// Linux `INIT_COMPLETE`.
    init_complete: bool,
    /// Chip interrupts are unmasked for the bound INTx line.
    ints_enabled: bool,
    /// Linux `tp->link_config.active_speed` / `active_duplex`.
    speed: u32,
    full_duplex: bool,
    next_link_check: Deadline,
    next_heartbeat: Deadline,
}

struct RxRing {
    /// Linux `tnapi->rx_rcb_ptr`: the next return-ring entry.
    ret: u32,
    /// Linux `tpr->rx_std_prod_idx`, free-running.
    std_prod: u32,
    /// RX buffer held by each standard-ring slot (Linux `rx_std_buffers`).
    buf_of: [u16; RING_SIZE as usize],
}

struct TxRing {
    /// Linux `tnapi->tx_prod` / `tx_cons`, free-running.
    prod: u32,
    cons: u32,
    /// Bytes the stack handed over for each in-flight bounce slot.
    len: [u16; TX_SLOTS],
    /// Watchdog deadline of each in-flight slot.
    deadline: [Option<Deadline>; TX_SLOTS],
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

fn udelay(us: u64) {
    // SAFETY: a bounded busy-wait; the KABI only advances time.
    let _ = unsafe { ffi::narf_udelay(us * 1_000) };
}

/// BAR0 register, PCI-window SRAM and vendor config-space access of one
/// function (Linux `tr32` / `tw32` / `tg3_read_mem` / `tg3_write_mem`).
/// SRAM and config callers hold the device's `hw` lock, or own the device
/// outright during probe.
struct Io {
    mmio: MmioRegion,
    token: u64,
}

impl Io {
    fn r32(&self, off: u64) -> u32 {
        debug_assert!(off + 4 <= MIN_MMIO_LEN && off % 4 == 0);
        // SAFETY: every caller names an aligned dword register below
        // MIN_MMIO_LEN, which probe checked against the mapped BAR0.
        unsafe { self.mmio.read32(off) }
    }

    fn w32(&self, off: u64, value: u32) {
        debug_assert!(off + 4 <= MIN_MMIO_LEN && off % 4 == 0);
        // SAFETY: as for `r32`; every offset names a writable register.
        unsafe { self.mmio.write32(off, value) }
    }

    /// Linux `tw32_f`: the read-back flushes the posted write.
    fn w32_f(&self, off: u64, value: u32) {
        self.w32(off, value);
        let _ = self.r32(off);
    }

    /// Linux `tw32_wait_f`.
    fn w32_wait_f(&self, off: u64, value: u32, us: u64) {
        self.w32(off, value);
        udelay(us);
        let _ = self.r32(off);
        udelay(us);
    }

    /// Linux `tg3_read_mem` through the PCI memory window.
    fn mem_read(&self, addr: u32) -> u32 {
        self.w32_f(REG_MEM_WIN_BASE_ADDR, addr);
        let value = self.r32(REG_MEM_WIN_DATA);
        self.w32_f(REG_MEM_WIN_BASE_ADDR, 0);
        value
    }

    /// Linux `tg3_write_mem` through the PCI memory window.
    fn mem_write(&self, addr: u32, value: u32) {
        self.w32_f(REG_MEM_WIN_BASE_ADDR, addr);
        self.w32_f(REG_MEM_WIN_DATA, value);
        self.w32_f(REG_MEM_WIN_BASE_ADDR, 0);
    }

    fn cfg_read(&self, offset: u16) -> Result<u32, i32> {
        let mut value = 0;
        // SAFETY: live output; the KABI checks the token and the window.
        platform::result(unsafe { narf_pci_config_read32(self.token, offset, &mut value) })?;
        Ok(value)
    }

    fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32> {
        // SAFETY: the KABI checks the token and refuses kernel-owned
        // config dwords; 0x68 and 0x70 are tg3 vendor registers.
        platform::result(unsafe { narf_pci_config_write32(self.token, offset, value) })
    }

    /// `narf_pci_command`: clear then set PCI command bits; returns the
    /// resulting command word.
    fn pci_command(&self, clear: u16, set: u16) -> Result<u16, i32> {
        let mut command = 0;
        // SAFETY: live output; the KABI checks device authority and the
        // bits a module may change.
        platform::result(unsafe { ffi::narf_pci_command(self.token, clear, set, &mut command) })?;
        Ok(command)
    }

    /// Linux `__tg3_readphy`.
    fn readphy(&self, reg: u32) -> Result<u16, ()> {
        let frame = (PHY_ADDR << MI_COM_PHY_ADDR_SHIFT)
            | (reg << MI_COM_REG_ADDR_SHIFT)
            | MI_COM_CMD_READ
            | MI_COM_BUSY;
        self.w32_f(MAC_MI_COM, frame);
        for _ in 0..PHY_BUSY_LOOPS {
            udelay(10);
            if self.r32(MAC_MI_COM) & MI_COM_BUSY == 0 {
                udelay(5);
                let value = self.r32(MAC_MI_COM);
                return if self.mmio.failed() {
                    Err(())
                } else {
                    Ok((value & MI_COM_DATA_MASK) as u16)
                };
            }
        }
        Err(())
    }

    /// Linux `__tg3_writephy`.
    fn writephy(&self, reg: u32, value: u16) -> Result<(), ()> {
        let frame = (PHY_ADDR << MI_COM_PHY_ADDR_SHIFT)
            | (reg << MI_COM_REG_ADDR_SHIFT)
            | u32::from(value)
            | MI_COM_CMD_WRITE
            | MI_COM_BUSY;
        self.w32_f(MAC_MI_COM, frame);
        for _ in 0..PHY_BUSY_LOOPS {
            udelay(10);
            if self.r32(MAC_MI_COM) & MI_COM_BUSY == 0 {
                udelay(5);
                return if self.mmio.failed() { Err(()) } else { Ok(()) };
            }
        }
        Err(())
    }

    /// Linux `tg3_phy_auxctl_read`.
    fn auxctl_read(&self, sel: u16) -> Result<u16, ()> {
        self.writephy(
            MII_TG3_AUX_CTRL,
            (sel << AUXCTL_MISC_RDSEL_SHIFT) | AUXCTL_SHDWSEL_MISC,
        )?;
        self.readphy(MII_TG3_AUX_CTRL)
    }

    /// Linux `tg3_phy_auxctl_write`.
    fn auxctl_write(&self, sel: u16, mut set: u16) -> Result<(), ()> {
        if sel == AUXCTL_SHDWSEL_MISC {
            set |= AUXCTL_MISC_WREN;
        }
        self.writephy(MII_TG3_AUX_CTRL, set | sel)
    }

    /// Linux `tg3_phy_toggle_auxctl_smdsp`.
    fn smdsp(&self, enable: bool) -> Result<(), ()> {
        let value = self.auxctl_read(AUXCTL_SHDWSEL_AUXCTL)?;
        let value = if enable {
            value | AUXCTL_ACTL_SMDSP_ENA
        } else {
            value & !AUXCTL_ACTL_SMDSP_ENA
        };
        self.auxctl_write(AUXCTL_SHDWSEL_AUXCTL, value | AUXCTL_ACTL_TX_6DB)
    }

    /// Linux `tg3_phydsp_write`.
    fn phydsp_write(&self, reg: u16, value: u16) -> Result<(), ()> {
        self.writephy(MII_TG3_DSP_ADDRESS, reg)?;
        self.writephy(MII_TG3_DSP_RW_PORT, value)
    }

    /// Linux `tg3_phy_shdw_write`.
    fn shdw_write(&self, sel: u16, value: u16) -> Result<(), ()> {
        self.writephy(MII_TG3_MISC_SHDW, sel | value | MISC_SHDW_WREN)
    }

    /// BMSR is latched-low: the second read is the current link.
    fn bmsr(&self) -> Result<u16, ()> {
        let _ = self.readphy(MII_BMSR);
        self.readphy(MII_BMSR)
    }

    /// Linux `tg3_switch_clocks` for parts without a CPMU; returns
    /// `tp->pci_clock_ctrl`.
    fn switch_clocks(&self) -> u32 {
        let orig = self.r32(REG_CLOCK_CTRL);
        let clock =
            orig & (CLOCK_CTRL_FORCE_CLKRUN | CLOCK_CTRL_CLKRUN_OENABLE | CLOCK_CTRL_CORE_MASK);
        if orig & CLOCK_CTRL_625_CORE != 0 {
            self.w32_wait_f(REG_CLOCK_CTRL, clock | CLOCK_CTRL_625_CORE, 40);
        }
        self.w32_wait_f(REG_CLOCK_CTRL, clock, 40);
        clock
    }
}

/// `pci_is_pcie`: walk the capability list for the PCI Express capability.
/// The list head is read from the BAR0 shadow of config space; capability
/// headers from the KABI config window.
fn detect_pcie(io: &Io) -> Result<bool, i32> {
    let mut next = (io.r32(PCI_CAPABILITY_LIST) & 0xfc) as u16;
    for _ in 0..48 {
        if next < 0x40 {
            break;
        }
        let header = io.cfg_read(next)?;
        if header == u32::MAX {
            return Err(-5);
        }
        if header & 0xff == PCI_CAP_ID_EXP {
            return Ok(true);
        }
        next = ((header >> 8) & 0xfc) as u16;
    }
    Ok(false)
}

/// Linux `tg3_get_eeprom_hw_cfg` for the claimed parts: LED mode, EEPROM
/// write protect, LOM-vs-NIC and Wake-on-LAN; refuses SerDes and APE boards.
fn read_board(io: &Io, chip: &Chip) -> Result<Board, i32> {
    let mut board = Board {
        led_ctrl: LED_CTRL_MODE_PHY_1,
        eeprom_wp: true,
        is_nic: false,
        no_gpio2: false,
        wol: false,
        keep_link: false,
        gigabit_on_vaux: false,
    };
    if io.mem_read(NIC_SRAM_DATA_SIG) != NIC_SRAM_DATA_SIG_MAGIC {
        return Ok(board);
    }
    let nic_cfg = io.mem_read(NIC_SRAM_DATA_CFG);
    let ver = io.mem_read(NIC_SRAM_DATA_VER) >> 16;
    let cfg2 = if ver > 0 && ver < 0x100 {
        io.mem_read(NIC_SRAM_DATA_CFG_2)
    } else {
        0
    };
    if nic_cfg & DATA_CFG_PHY_TYPE_MASK == DATA_CFG_PHY_TYPE_FIBER {
        narf_module_rt::printkln!("tg3: SerDes board not supported by the module");
        return Err(-19);
    }
    if nic_cfg & DATA_CFG_APE_ENABLE != 0 {
        narf_module_rt::printkln!("tg3: APE management firmware not supported by the module");
        return Err(-19);
    }
    board.led_ctrl = match cfg2 & (DATA_CFG_LED_MODE_MASK | SHASTA_EXT_LED_MODE_MASK) {
        0x0000_0000 => LED_CTRL_MODE_MAC,
        0x0000_0008 => LED_CTRL_MODE_PHY_2,
        // 5750 A0 (refused in `identify`) and A1 keep the PHY bits clear.
        0x0000_8000 if chip.rev_id == CHIPREV_ID_5750_A1 => LED_CTRL_MODE_SHARED,
        0x0000_8000 => LED_CTRL_MODE_SHARED | LED_CTRL_MODE_PHY_1 | LED_CTRL_MODE_PHY_2,
        0x0001_0000 => LED_CTRL_MODE_SHASTA_MAC,
        0x0001_8000 => LED_CTRL_MODE_COMBO | LED_CTRL_MODE_PHY_1 | LED_CTRL_MODE_PHY_2,
        _ => LED_CTRL_MODE_PHY_1,
    };
    if nic_cfg & DATA_CFG_EEPROM_WP == 0 {
        board.eeprom_wp = false;
        board.is_nic = true;
    }
    board.no_gpio2 = nic_cfg & DATA_CFG_NO_GPIO2 != 0;
    board.wol = nic_cfg & DATA_CFG_WOL_ENABLE != 0;
    if chip.pcie {
        let cfg3 = io.mem_read(NIC_SRAM_DATA_CFG_3);
        board.keep_link = cfg3 & DATA_CFG_3_LNK_FLAP_AVOID != 0;
        board.gigabit_on_vaux = cfg3 & DATA_CFG_3_1G_ON_VAUX_OK != 0;
    }
    Ok(board)
}

/// Linux `tg3_get_device_address` without the NVRAM fallback: the
/// bootcode's SRAM mailbox, then the MAC address registers.
fn read_mac(io: &Io) -> [u8; 6] {
    let hi = io.mem_read(NIC_SRAM_MAC_ADDR_HIGH_MBOX);
    if hi >> 16 == NIC_SRAM_MAC_ADDR_SIG {
        let lo = io.mem_read(NIC_SRAM_MAC_ADDR_LOW_MBOX);
        let mac = [
            (hi >> 8) as u8,
            hi as u8,
            (lo >> 24) as u8,
            (lo >> 16) as u8,
            (lo >> 8) as u8,
            lo as u8,
        ];
        if valid_mac(&mac) {
            return mac;
        }
    }
    let hi = io.r32(MAC_ADDR_0_HIGH);
    let lo = io.r32(MAC_ADDR_0_LOW);
    [
        (hi >> 8) as u8,
        hi as u8,
        (lo >> 24) as u8,
        (lo >> 16) as u8,
        (lo >> 8) as u8,
        lo as u8,
    ]
}

fn valid_mac(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && mac[0] & 1 == 0
}

/// Linux `tg3_aux_stat_to_speed_duplex`.
fn aux_stat_to_speed_duplex(aux: u16) -> (u32, bool) {
    match aux & AUX_STAT_SPDMASK {
        0x0100 => (10, false),
        0x0200 => (10, true),
        0x0300 => (100, false),
        0x0500 => (100, true),
        0x0600 => (1000, false),
        0x0700 => (1000, true),
        _ => (0, false),
    }
}

/// Linux `mii_resolve_flowctrl_fdx`: (rx pause, tx pause).
fn resolve_flowctrl(lcl: u16, rmt: u16) -> (bool, bool) {
    if lcl & rmt & ADVERTISE_PAUSE_CAP != 0 {
        (true, true)
    } else if lcl & rmt & ADVERTISE_PAUSE_ASYM != 0 {
        (
            lcl & ADVERTISE_PAUSE_CAP != 0,
            rmt & ADVERTISE_PAUSE_CAP != 0,
        )
    } else {
        (false, false)
    }
}

fn read_desc(ring: &DmaBuffer, off: u64) -> u32 {
    // SAFETY: `cpu_ptr_at` checks the dword lies inside the ring mapping;
    // the chip writes descriptors by DMA, hence the volatile read.
    u32::from_le(unsafe { core::ptr::read_volatile(ring.cpu_ptr_at::<u32>(off)) })
}

fn write_desc(ring: &DmaBuffer, off: u64, value: u32) {
    // SAFETY: `cpu_mut_ptr_at` checks the dword lies inside the ring
    // mapping; the chip reads descriptors by DMA, hence the volatile write.
    unsafe { core::ptr::write_volatile(ring.cpu_mut_ptr_at::<u32>(off), value.to_le()) }
}

fn split_addr(bus: u64) -> (u32, u32) {
    ((bus >> 32) as u32, bus as u32)
}

struct Tg3 {
    device: BusDevice,
    io: Io,
    chip: Chip,
    board: Board,
    mac: [u8; 6],
    /// Linux `tp->misc_host_ctrl`.
    misc_host_ctrl: u32,
    /// Linux `tp->dma_rwctrl`.
    dma_rwctrl: u32,
    status: DmaBuffer,
    std_ring: DmaBuffer,
    ret_ring: DmaBuffer,
    tx_ring: DmaBuffer,
    rx_bufs: DmaBuffer,
    tx_bufs: DmaBuffer,
    rx: Lock<RxRing>,
    tx: Lock<TxRing>,
    hw: Lock<Hw>,
    /// One budgeted RX pass at a time (interrupt callback or poller).
    rx_cleaning: AtomicBool,
    /// One TX completion walk at a time, so batches reach the stack in order.
    reaping: AtomicBool,
    /// One PHY setup at a time.
    link_busy: AtomicBool,
    /// An INTx line is bound.
    intx: AtomicBool,
    /// The interrupt callback masked the chip's interrupt mailbox and left
    /// the rest of the work to the poller.
    irq_off: AtomicBool,
    /// Linux `tg3_reset_task_schedule`.
    needs_reset: AtomicBool,
    /// RX_MODE_KEEP_VLAN_TAG, for the lock-free RX path.
    keep_vlan: AtomicBool,
    /// Linux `device_can_wakeup` and `WOL_ENABLE`.
    can_wake: AtomicBool,
    wol: AtomicBool,
    carrier: AtomicBool,
    /// Speed in Mbps << 1 | full duplex.
    link_info: AtomicU32,
    /// Return-ring and TX-ring positions already consumed (`tg3_has_work`).
    rx_ret_pos: AtomicU32,
    tx_cons_pos: AtomicU32,
    state: AtomicU8,
    rx_errors: AtomicU32,
    tx_errors: AtomicU32,
}

static DEVICES: Lock<Vec<Arc<Tg3>>> = Lock::new(Vec::new());

fn lookup(token: u64) -> Option<Arc<Tg3>> {
    DEVICES
        .lock()
        .iter()
        .find(|nic| nic.device.token == token)
        .cloned()
}

/// Count one event; `Some(count)` on the 1st, 2nd, 4th, 8th... so failure
/// logs stay bounded.
fn log_event(counter: &AtomicU32) -> Option<u32> {
    let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    count.is_power_of_two().then_some(count)
}

impl Tg3 {
    fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == RUNNING
    }

    fn suspended(&self) -> bool {
        self.state.load(Ordering::Acquire) == SUSPENDED
    }

    fn sblk(&self, off: u64) -> u32 {
        read_desc(&self.status, off)
    }

    fn set_sblk(&self, off: u64, value: u32) {
        write_desc(&self.status, off, value);
    }

    fn clear_status_block(&self) {
        for off in (0..STATUS_BLOCK_LEN as u64).step_by(4) {
            self.set_sblk(off, 0);
        }
    }

    /// Mailbox write; conventional-PCI parts read it back (Linux
    /// `MBOX_WRITE_REORDER`, which needs the host bridge to be detected).
    fn mbox(&self, off: u64, value: u32) {
        self.io.w32(off, value);
        if !self.chip.pcie {
            let _ = self.io.r32(off);
        }
    }

    /// Linux `tg3_disable_ints`.
    fn disable_ints(&self, hw: &mut Hw) {
        hw.ints_enabled = false;
        self.io.w32(
            REG_MISC_HOST_CTRL,
            self.misc_host_ctrl | MISC_HOST_CTRL_MASK_PCI_INT,
        );
        self.io.w32_f(MBOX_INTERRUPT_0, 1);
    }

    /// Linux `tg3_enable_ints` (non-tagged status).
    fn enable_ints(&self, hw: &mut Hw) {
        hw.ints_enabled = true;
        self.irq_off.store(false, Ordering::Release);
        self.io.w32(
            REG_MISC_HOST_CTRL,
            self.misc_host_ctrl & !MISC_HOST_CTRL_MASK_PCI_INT,
        );
        self.io.w32_f(MBOX_INTERRUPT_0, 0);
        if self.sblk(SBLK_STATUS) & SD_STATUS_UPDATED != 0 {
            self.io
                .w32(GRC_LOCAL_CTRL, hw.grc_local_ctrl | GRC_LCLCTRL_SETINT);
        } else {
            self.io.w32(
                HOSTCC_MODE,
                HOSTCC_MODE_32BYTE | MODE_ENABLE | HOSTCC_MODE_NOW,
            );
        }
    }

    /// Linux `tg3_wait_for_event_ack`: up to 2.5 ms, polled every 8 us.
    fn wait_for_event_ack(&self) {
        for _ in 0..313 {
            if self.io.r32(GRC_RX_CPU_EVENT) & GRC_RX_CPU_DRIVER_EVENT == 0 {
                return;
            }
            udelay(8);
        }
    }

    /// Linux `tg3_generate_fw_event`.
    fn generate_fw_event(&self) {
        let value = self.io.r32(GRC_RX_CPU_EVENT) | GRC_RX_CPU_DRIVER_EVENT;
        self.io.w32_f(GRC_RX_CPU_EVENT, value);
    }

    /// Linux `tg3_stop_fw`.
    fn stop_fw(&self, hw: &Hw) {
        if hw.asf {
            self.wait_for_event_ack();
            self.io
                .mem_write(NIC_SRAM_FW_CMD_MBOX, FWCMD_NICDRV_PAUSE_FW);
            self.generate_fw_event();
            self.wait_for_event_ack();
        }
    }

    /// Linux `tg3_write_sig_pre_reset`.
    fn sig_pre_reset(&self, hw: &Hw, kind: Kind) {
        self.io
            .mem_write(NIC_SRAM_FIRMWARE_MBOX, NIC_SRAM_FIRMWARE_MBOX_MAGIC1);
        if hw.asf {
            let state = match kind {
                Kind::Init => DRV_STATE_START,
                Kind::Shutdown => DRV_STATE_UNLOAD,
            };
            self.io.mem_write(NIC_SRAM_FW_DRV_STATE_MBOX, state);
        }
    }

    /// Linux `tg3_write_sig_legacy` (same mailbox words as pre-reset).
    fn sig_legacy(&self, hw: &Hw, kind: Kind) {
        if hw.asf {
            let state = match kind {
                Kind::Init => DRV_STATE_START,
                Kind::Shutdown => DRV_STATE_UNLOAD,
            };
            self.io.mem_write(NIC_SRAM_FW_DRV_STATE_MBOX, state);
        }
    }

    /// Linux `tg3_write_sig_post_reset`.
    fn sig_post_reset(&self, hw: &Hw, kind: Kind) {
        if hw.asf {
            let state = match kind {
                Kind::Init => DRV_STATE_START_DONE,
                Kind::Shutdown => DRV_STATE_UNLOAD_DONE,
            };
            self.io.mem_write(NIC_SRAM_FW_DRV_STATE_MBOX, state);
        }
    }

    /// Linux `tg3_stop_block`; true once the enable bit reads clear.
    fn stop_block(&self, reg: u64, bit: u32) -> bool {
        let value = self.io.r32(reg) & !bit;
        self.io.w32_f(reg, value);
        for _ in 0..MAX_WAIT_CNT {
            udelay(100);
            if self.io.r32(reg) & bit == 0 {
                return true;
            }
        }
        false
    }

    /// Linux `tg3_abort_hw`: stop every DMA engine in dependency order.
    fn abort_hw(&self, hw: &mut Hw) -> bool {
        self.disable_ints(hw);
        hw.rx_mode &= !RX_MODE_ENABLE;
        self.io.w32_f(MAC_RX_MODE, hw.rx_mode);
        udelay(10);
        let mut ok = true;
        for reg in [
            RCVBDI_MODE,
            RCVLPC_MODE,
            RCVDBDI_MODE,
            RCVDCC_MODE,
            RCVCC_MODE,
            SNDBDS_MODE,
            SNDBDI_MODE,
            SNDDATAI_MODE,
            RDMAC_MODE,
            SNDDATAC_MODE,
            SNDBDC_MODE,
        ] {
            ok &= self.stop_block(reg, MODE_ENABLE);
        }
        hw.mac_mode &= !MAC_MODE_TDE_ENABLE;
        self.io.w32_f(MAC_MODE, hw.mac_mode);
        udelay(40);
        hw.tx_mode &= !TX_MODE_ENABLE;
        self.io.w32_f(MAC_TX_MODE, hw.tx_mode);
        let mut tx_stopped = false;
        for _ in 0..MAX_WAIT_CNT {
            udelay(100);
            if self.io.r32(MAC_TX_MODE) & TX_MODE_ENABLE == 0 {
                tx_stopped = true;
                break;
            }
        }
        ok &= tx_stopped;
        ok &= self.stop_block(HOSTCC_MODE, MODE_ENABLE);
        ok &= self.stop_block(WDMAC_MODE, MODE_ENABLE);
        self.io.w32(FTQ_RESET, u32::MAX);
        self.io.w32(FTQ_RESET, 0);
        self.clear_status_block();
        ok
    }

    /// Linux `tg3_nvram_lock`: the reset must not race the bootcode's
    /// NVRAM access. The chip reset itself drops the grant. Returns whether
    /// it was given.
    fn nvram_lock(&self) -> bool {
        self.io.w32(NVRAM_SWARB, SWARB_REQ_SET1);
        for _ in 0..8000 {
            if self.io.r32(NVRAM_SWARB) & SWARB_GNT1 != 0 {
                return true;
            }
            udelay(20);
        }
        self.io.w32(NVRAM_SWARB, SWARB_REQ_CLR1);
        false
    }

    /// Linux `tg3_poll_fw`: up to one second for the bootcode to finish.
    /// A board without bootcode never answers; that is not an error.
    fn poll_fw(&self) {
        for _ in 0..100_000 {
            if self.io.mem_read(NIC_SRAM_FIRMWARE_MBOX) == !NIC_SRAM_FIRMWARE_MBOX_MAGIC1 {
                return;
            }
            if self.io.mmio.failed() {
                return;
            }
            udelay(10);
        }
    }

    /// Linux `tg3_chip_reset` for the claimed parts. The PCI Express
    /// device control and status writes are omitted: that capability is
    /// owned by the kernel.
    fn chip_reset(&self, hw: &mut Hw) -> Result<(), i32> {
        let io = &self.io;
        let _ = self.nvram_lock();
        // tg3_save_pci_state.
        let command = io.pci_command(0, 0)?;
        if self.chip.asic == ASIC_REV_5752 || self.chip.is_5755_plus() {
            io.w32(GRC_FASTBOOT_PC, 0);
        }
        self.set_sblk(SBLK_STATUS, 0);
        self.set_sblk(SBLK_STATUS_TAG, 0);
        let mut value = GRC_MISC_CFG_CORECLK_RESET;
        if self.chip.pcie {
            if io.r32(TG3_PCIE_PHY_TSTCTL) == PCIE_PHY_TSTCTL_PCIE10 | PCIE_PHY_TSTCTL_PSCRAM {
                io.w32(TG3_PCIE_PHY_TSTCTL, PCIE_PHY_TSTCTL_PSCRAM);
            }
            io.w32(GRC_MISC_CFG, GRC_MISC_CFG_PCIE_RESET);
            value |= GRC_MISC_CFG_PCIE_RESET;
        }
        value |= GRC_MISC_CFG_KEEP_GPHY_POWER;
        io.w32(GRC_MISC_CFG, value);
        udelay(120);
        // A config read flushes the posted reset (Linux reads PCI_COMMAND).
        let _ = io.pci_command(0, 0);
        udelay(120);
        // tg3_restore_pci_state.
        io.cfg_write(TG3PCI_MISC_HOST_CTRL, self.misc_host_ctrl)?;
        io.cfg_write(
            TG3PCI_PCISTATE,
            PCISTATE_ROM_ENABLE | PCISTATE_ROM_RETRY_ENABLE,
        )?;
        let restored = io.pci_command(PCI_COMMAND_OWNED & !command, PCI_COMMAND_OWNED & command)?;
        if restored & PCI_COMMAND_OWNED != command & PCI_COMMAND_OWNED {
            return Err(-5);
        }
        io.w32(MEMARB_MODE, MODE_ENABLE);
        if self.chip.rev_id == CHIPREV_ID_5750_A3 {
            self.stop_fw(hw);
            io.w32(REG_5750_A3_FIX, 0x400);
        }
        self.poll_fw();
        io.w32(GRC_MODE, hw.grc_mode);
        io.w32_f(MAC_MODE, 0);
        udelay(40);
        // tg3_mdio_start.
        io.w32_f(MAC_MI_MODE, MAC_MI_MODE_BASE);
        udelay(80);
        if self.chip.pcie {
            let value = io.r32(TG3_PCIE_TLDLPL_PORT);
            io.w32(TG3_PCIE_TLDLPL_PORT, value | TLDLPL_PORT_FIX);
        }
        // Reprobe ASF enable state.
        hw.asf = io.mem_read(NIC_SRAM_DATA_SIG) == NIC_SRAM_DATA_SIG_MAGIC
            && io.mem_read(NIC_SRAM_DATA_CFG) & DATA_CFG_ASF_ENABLE != 0;
        if io.mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Linux `__tg3_set_mac_addr`: all four perfect-match slots and the
    /// backoff seed.
    fn set_mac_addr(&self) {
        let mac = self.mac;
        let high = (u32::from(mac[0]) << 8) | u32::from(mac[1]);
        let low = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
        for slot in 0..4u64 {
            self.io.w32(MAC_ADDR_0_HIGH + 8 * slot, high);
            self.io.w32(MAC_ADDR_0_LOW + 8 * slot, low);
        }
        let seed = mac.iter().map(|&byte| u32::from(byte)).sum::<u32>() & 0x3ff;
        self.io.w32(MAC_TX_BACKOFF_SEED, seed);
    }

    /// Linux `tg3_halt`.
    fn halt(&self, hw: &mut Hw, kind: Kind) -> Result<(), i32> {
        self.stop_fw(hw);
        self.sig_pre_reset(hw, kind);
        let _ = self.abort_hw(hw);
        let reset = self.chip_reset(hw);
        self.set_mac_addr();
        self.sig_legacy(hw, kind);
        self.sig_post_reset(hw, kind);
        reset
    }

    /// Linux `tg3_init_rings` for one standard ring, one return ring and
    /// one send ring.
    fn init_rings(&self, rx: &mut RxRing, tx: &mut TxRing) {
        for i in 0..RING_SIZE {
            let base = u64::from(i) * RX_DESC_LEN;
            for word in (0..RX_DESC_LEN).step_by(4) {
                write_desc(&self.std_ring, base + word, 0);
                write_desc(&self.ret_ring, base + word, 0);
            }
            write_desc(&self.std_ring, base + RXD_IDX_LEN, RX_STD_DMA_SZ);
            write_desc(&self.std_ring, base + RXD_TYPE_FLAGS, RXD_FLAG_END);
            write_desc(&self.std_ring, base + RXD_OPAQUE, RXD_OPAQUE_RING_STD | i);
            if i < RX_PENDING {
                let bus = self
                    .rx_bufs
                    .dma_addr_at(i as u64 * RX_BUF_STRIDE as u64)
                    .raw();
                let (hi, lo) = split_addr(bus);
                write_desc(&self.std_ring, base + RXD_ADDR_HI, hi);
                write_desc(&self.std_ring, base + RXD_ADDR_LO, lo);
                rx.buf_of[i as usize] = i as u16;
            } else {
                rx.buf_of[i as usize] = NO_BUF;
            }
        }
        for word in (0..u64::from(RING_SIZE) * TX_DESC_LEN).step_by(4) {
            write_desc(&self.tx_ring, word, 0);
        }
        rx.ret = 0;
        rx.std_prod = RX_PENDING;
        tx.prod = 0;
        tx.cons = 0;
        tx.len = [0; TX_SLOTS];
        tx.deadline = [None; TX_SLOTS];
        self.rx_ret_pos.store(0, Ordering::Release);
        self.tx_cons_pos.store(0, Ordering::Release);
        fence(Ordering::SeqCst);
    }

    /// Linux `tg3_set_bdinfo` (5705_PLUS: no NIC address word).
    fn set_bdinfo(&self, rcb: u32, bus: u64, maxlen_flags: u32) {
        let (hi, lo) = split_addr(bus);
        self.io.mem_write(rcb + BDINFO_HOST_ADDR_HIGH, hi);
        self.io.mem_write(rcb + BDINFO_HOST_ADDR_LOW, lo);
        self.io.mem_write(rcb + BDINFO_MAXLEN_FLAGS, maxlen_flags);
    }

    /// Linux `tg3_rings_reset`.
    fn rings_reset(&self) {
        if self.chip.asic == ASIC_REV_5755 {
            for i in 1..4 {
                self.io.mem_write(
                    NIC_SRAM_RCV_RET_RCB + i * BDINFO_SIZE + BDINFO_MAXLEN_FLAGS,
                    BDINFO_FLAGS_DISABLED,
                );
            }
        }
        self.io.w32_f(MBOX_INTERRUPT_0, 1);
        self.mbox(MBOX_SNDHOST_PROD_0, 0);
        self.mbox(MBOX_RCVRET_CON_0, 0);
        self.clear_status_block();
        let (hi, lo) = split_addr(self.status.dma_addr().raw());
        self.io.w32(HOSTCC_STATUS_BLK_HOST_ADDR, hi);
        self.io.w32(HOSTCC_STATUS_BLK_HOST_ADDR + 4, lo);
        self.set_bdinfo(
            NIC_SRAM_SEND_RCB,
            self.tx_ring.dma_addr().raw(),
            RING_SIZE << BDINFO_FLAGS_MAXLEN_SHIFT,
        );
        self.set_bdinfo(
            NIC_SRAM_RCV_RET_RCB,
            self.ret_ring.dma_addr().raw(),
            RING_SIZE << BDINFO_FLAGS_MAXLEN_SHIFT,
        );
    }

    /// Linux `tg3_setup_rxbd_thresholds` (`rx_std_max_post` 8 on 5750,
    /// 5752 and 5755; buffer-descriptor caches of 128 or 64 entries).
    fn rx_std_thresh(&self) -> u32 {
        let (bdcache, max_post) = match self.chip.asic {
            ASIC_REV_5750 | ASIC_REV_5752 => (128, 8),
            ASIC_REV_5755 => (64, 8),
            _ => (64, RING_SIZE),
        };
        let nic = (bdcache / 2).min(max_post);
        let host = (RX_PENDING / 8).max(1);
        nic.min(host)
    }

    /// Linux `tg3_init_hw`.
    fn init_hw(
        &self,
        rx: &mut RxRing,
        tx: &mut TxRing,
        hw: &mut Hw,
        reset_phy: bool,
    ) -> Result<(), i32> {
        // tg3_enable_register_access.
        self.io
            .cfg_write(TG3PCI_MISC_HOST_CTRL, self.misc_host_ctrl)?;
        self.poll_fw();
        hw.pci_clock_ctrl = self.io.switch_clocks();
        self.io.w32(REG_MEM_WIN_BASE_ADDR, 0);
        self.reset_hw(rx, tx, hw, reset_phy)?;
        hw.init_complete = true;
        Ok(())
    }

    /// Linux `tg3_reset_hw` for the claimed parts.
    fn reset_hw(
        &self,
        rx: &mut RxRing,
        tx: &mut TxRing,
        hw: &mut Hw,
        reset_phy: bool,
    ) -> Result<(), i32> {
        let io = &self.io;
        let chip = self.chip;
        self.disable_ints(hw);
        self.stop_fw(hw);
        self.sig_pre_reset(hw, Kind::Init);
        if hw.init_complete {
            let _ = self.abort_hw(hw);
        }
        if reset_phy && self.phy_reset().is_err() {
            narf_module_rt::printkln!("tg3: PHY reset failed");
        }
        self.chip_reset(hw)?;
        self.sig_legacy(hw, Kind::Init);
        if !chip.pcie {
            hw.pci_clock_ctrl |= CLOCK_CTRL_DELAY_PCI_GRANT;
        }
        io.w32_f(REG_CLOCK_CTRL, hw.pci_clock_ctrl);
        self.init_rings(rx, tx);
        io.w32(REG_DMA_RW_CTRL, self.dma_rwctrl);
        hw.grc_mode |= GRC_MODE_HOST_SENDBDS | GRC_MODE_NO_TX_PHDR_CSUM;
        io.w32(
            GRC_MODE,
            hw.grc_mode | GRC_MODE_IRQ_ON_MAC_ATTN | GRC_MODE_HOST_STACKUP,
        );
        let misc = io.r32(GRC_MISC_CFG);
        io.w32(GRC_MISC_CFG, (misc & !0xff) | GRC_MISC_CFG_PRESCALAR_65);
        io.w32(BUFMGR_MB_RDMA_LOW_WATER, MB_RDMA_LOW_WATER);
        io.w32(BUFMGR_MB_MACRX_LOW_WATER, MB_MACRX_LOW_WATER);
        io.w32(BUFMGR_MB_HIGH_WATER, MB_HIGH_WATER);
        io.w32(BUFMGR_DMA_LOW_WATER, DMA_LOW_WATER);
        io.w32(BUFMGR_DMA_HIGH_WATER, DMA_HIGH_WATER);
        io.w32(BUFMGR_MODE, MODE_ENABLE | MODE_ATTN);
        let mut bufmgr = false;
        for _ in 0..2000 {
            if io.r32(BUFMGR_MODE) & MODE_ENABLE != 0 {
                bufmgr = true;
                break;
            }
            udelay(10);
        }
        if !bufmgr {
            narf_module_rt::printkln!("tg3: cannot enable BUFMGR");
            return Err(-19);
        }
        io.w32(RCVBDI_STD_THRESH, self.rx_std_thresh());
        let (hi, lo) = split_addr(self.std_ring.dma_addr().raw());
        io.w32(RCVDBDI_STD_BD + u64::from(BDINFO_HOST_ADDR_HIGH), hi);
        io.w32(RCVDBDI_STD_BD + u64::from(BDINFO_HOST_ADDR_LOW), lo);
        io.w32(
            RCVDBDI_STD_BD + u64::from(BDINFO_NIC_ADDR),
            NIC_SRAM_RX_BUFFER_DESC,
        );
        io.w32(
            RCVDBDI_STD_BD + u64::from(BDINFO_MAXLEN_FLAGS),
            RX_STD_MAX_SIZE_5700 << BDINFO_FLAGS_MAXLEN_SHIFT,
        );
        self.mbox(MBOX_RCV_STD_PROD, rx.std_prod % RING_SIZE);
        self.mbox(MBOX_RCV_JUMBO_PROD, 0);
        self.rings_reset();
        self.set_mac_addr();
        io.w32(MAC_RX_MTU_SIZE, RX_MTU);
        io.w32(MAC_TX_LENGTHS, TX_LENGTHS_IPG | TX_LENGTHS_SLOT_TIME);
        io.w32(MAC_RCV_RULE_CFG, RCV_RULE_CFG_DEFAULT_CLASS);
        io.w32(RCVLPC_CONFIG, RCVLPC_CONFIG_VALUE);
        let mut rdmac_mode = RDMAC_MODE_BASE | RDMAC_MODE_IPV4_LSO_EN;
        if chip.pcie {
            rdmac_mode |= RDMAC_MODE_FIFO_LONG_BURST;
        }
        let stats = io.r32(RCVLPC_STATS_ENABLE);
        io.w32(RCVLPC_STATS_ENABLE, stats & !RCVLPC_STATSENAB_DACK_FIX);
        io.w32(RCVLPC_STATSCTRL, RCVLPC_STATSCTRL_ENABLE);
        io.w32(SNDDATAI_STATSENAB, 0x00ff_ffff);
        io.w32(SNDDATAI_STATSCTRL, SNDDATAI_SCTRL_ENABLE_FASTUPD);
        io.w32(HOSTCC_MODE, 0);
        for _ in 0..2000 {
            if io.r32(HOSTCC_MODE) & MODE_ENABLE == 0 {
                break;
            }
            udelay(10);
        }
        // __tg3_set_coalesce with the driver defaults.
        io.w32(HOSTCC_RXCOL_TICKS, RXCOL_TICKS);
        io.w32(HOSTCC_RXMAX_FRAMES, RXMAX_FRAMES);
        io.w32(HOSTCC_RXCOAL_MAXF_INT, COAL_MAXF_INT);
        io.w32(HOSTCC_TXCOL_TICKS, TXCOL_TICKS);
        io.w32(HOSTCC_TXMAX_FRAMES, TXMAX_FRAMES);
        io.w32(HOSTCC_TXCOAL_MAXF_INT, COAL_MAXF_INT);
        io.w32(HOSTCC_MODE, MODE_ENABLE | HOSTCC_MODE_32BYTE);
        io.w32(RCVCC_MODE, MODE_ENABLE | MODE_ATTN);
        io.w32(RCVLPC_MODE, MODE_ENABLE);
        hw.mac_mode |= MAC_MODE_TXSTAT_ENABLE
            | MAC_MODE_RXSTAT_ENABLE
            | MAC_MODE_TDE_ENABLE
            | MAC_MODE_RDE_ENABLE
            | MAC_MODE_FHDE_ENABLE;
        io.w32_f(
            MAC_MODE,
            hw.mac_mode | MAC_MODE_RXSTAT_CLEAR | MAC_MODE_TXSTAT_CLEAR,
        );
        udelay(40);
        if !self.board.is_nic {
            let mut gpio_mask = GRC_LCLCTRL_GPIO_OE0
                | GRC_LCLCTRL_GPIO_OE1
                | GRC_LCLCTRL_GPIO_OE2
                | GRC_LCLCTRL_GPIO_OUTPUT0
                | GRC_LCLCTRL_GPIO_OUTPUT1
                | GRC_LCLCTRL_GPIO_OUTPUT2;
            if chip.asic == ASIC_REV_5752 {
                gpio_mask |= GRC_LCLCTRL_GPIO_OE3 | GRC_LCLCTRL_GPIO_OUTPUT3;
            }
            if chip.asic == ASIC_REV_5755 {
                gpio_mask |= GRC_LCLCTRL_GPIO_UART_SEL;
            }
            hw.grc_local_ctrl &= !gpio_mask;
            hw.grc_local_ctrl |= io.r32(GRC_LOCAL_CTRL) & gpio_mask;
            if self.board.eeprom_wp {
                hw.grc_local_ctrl |= GRC_LCLCTRL_GPIO_OE1 | GRC_LCLCTRL_GPIO_OUTPUT1;
            }
        }
        io.w32_f(GRC_LOCAL_CTRL, hw.grc_local_ctrl);
        udelay(100);
        let mut wdmac_mode = WDMAC_MODE_BASE;
        if chip.is_5755_plus() {
            wdmac_mode |= WDMAC_MODE_STATUS_TAG_FIX;
        }
        io.w32_f(WDMAC_MODE, wdmac_mode);
        udelay(40);
        io.w32_f(RDMAC_MODE, rdmac_mode);
        udelay(40);
        io.w32(RCVDCC_MODE, MODE_ENABLE | MODE_ATTN);
        io.w32(SNDDATAC_MODE, MODE_ENABLE);
        io.w32(SNDBDC_MODE, MODE_ENABLE | MODE_ATTN);
        io.w32(RCVBDI_MODE, MODE_ENABLE | MODE_ATTN);
        io.w32(RCVDBDI_MODE, MODE_ENABLE | RCVDBDI_MODE_INV_RING_SZ);
        io.w32(SNDDATAI_MODE, MODE_ENABLE);
        io.w32(SNDDATAI_MODE, MODE_ENABLE | SNDDATAI_MODE_HW_TSO);
        io.w32(SNDBDI_MODE, MODE_ENABLE | MODE_ATTN);
        io.w32(SNDBDS_MODE, MODE_ENABLE | MODE_ATTN);
        hw.tx_mode = TX_MODE_ENABLE;
        if chip.is_5755_plus() {
            hw.tx_mode |= TX_MODE_MBUF_LOCKUP_FIX;
        }
        io.w32_f(MAC_TX_MODE, hw.tx_mode);
        udelay(100);
        hw.rx_mode = RX_MODE_ENABLE;
        if chip.is_5755_plus() {
            hw.rx_mode |= RX_MODE_IPV6_CSUM_ENABLE;
        }
        io.w32_f(MAC_RX_MODE, hw.rx_mode);
        udelay(10);
        io.w32(MAC_LED_CTRL, self.board.led_ctrl);
        io.w32(MAC_MI_STAT, MAC_MI_STAT_LNKSTAT_ATTN_ENAB);
        io.w32_f(MAC_RX_MODE, hw.rx_mode);
        udelay(10);
        io.w32(MAC_LOW_WMARK_MAX_RX_FRAME, 2);
        self.setup_phy(hw, false);
        // Clear the PHY's CRC counters.
        if let Ok(test1) = io.readphy(MII_TG3_TEST1) {
            let _ = io.writephy(MII_TG3_TEST1, test1 | TEST1_CRC_EN);
            let _ = io.readphy(MII_TG3_RXR_COUNTERS);
        }
        self.set_rx_mode(hw);
        io.w32(MAC_RCV_RULE_0, RCV_RULE_0);
        io.w32(MAC_RCV_VALUE_0, RCV_VALUE);
        io.w32(MAC_RCV_RULE_0 + 8, RCV_RULE_1);
        io.w32(MAC_RCV_VALUE_0 + 8, RCV_VALUE);
        if !hw.asf {
            // Rules 4..7 of the eight; ASF firmware owns them otherwise.
            for rule in (4..8u64).rev() {
                io.w32(MAC_RCV_RULE_0 + 8 * rule, 0);
                io.w32(MAC_RCV_VALUE_0 + 8 * rule, 0);
            }
        }
        self.sig_post_reset(hw, Kind::Init);
        if io.mmio.failed() {
            Err(-5)
        } else {
            Ok(())
        }
    }

    /// Linux `__tg3_set_rx_mode` for IFF_ALLMULTI: no hardware VLAN
    /// stripping (unless ASF firmware needs it) and an open hash filter.
    fn set_rx_mode(&self, hw: &mut Hw) {
        let mut rx_mode = hw.rx_mode & !RX_MODE_KEEP_VLAN_TAG;
        if !hw.asf {
            rx_mode |= RX_MODE_KEEP_VLAN_TAG;
        }
        self.keep_vlan
            .store(rx_mode & RX_MODE_KEEP_VLAN_TAG != 0, Ordering::Release);
        for reg in 0..4u64 {
            self.io.w32(MAC_HASH_REG_0 + 4 * reg, u32::MAX);
        }
        if rx_mode != hw.rx_mode {
            hw.rx_mode = rx_mode;
            self.io.w32_f(MAC_RX_MODE, rx_mode);
            udelay(10);
        }
    }

    /// Linux `tg3_bmcr_reset`.
    fn bmcr_reset(&self) -> Result<(), ()> {
        self.io.writephy(MII_BMCR, BMCR_RESET)?;
        for _ in 0..5000 {
            if let Ok(bmcr) = self.io.readphy(MII_BMCR) {
                if bmcr & BMCR_RESET == 0 {
                    udelay(40);
                    return Ok(());
                }
            }
            udelay(10);
        }
        Err(())
    }

    /// Linux `tg3_phy_reset` for the integrated copper PHYs of the
    /// claimed parts.
    fn phy_reset(&self) -> Result<(), ()> {
        let io = &self.io;
        io.readphy(MII_BMSR)?;
        io.readphy(MII_BMSR)?;
        self.carrier.store(false, Ordering::Release);
        self.bmcr_reset()?;
        // tg3_phy_toggle_apd(tp, false).
        let _ = io.shdw_write(MISC_SHDW_SCR5_SEL, MISC_SHDW_SCR5_APD_OFF);
        let _ = io.shdw_write(MISC_SHDW_APD_SEL, MISC_SHDW_APD_WKTM_84MS);
        if self.chip.ber_bug && io.smdsp(true).is_ok() {
            let _ = io.phydsp_write(0x000a, 0x310b);
            let _ = io.phydsp_write(0x201f, 0x9506);
            let _ = io.phydsp_write(0x401f, 0x14e2);
            let _ = io.smdsp(false);
        }
        if self.chip.jitter_bug && io.smdsp(true).is_ok() {
            let _ = io.writephy(MII_TG3_DSP_ADDRESS, 0x000a);
            if self.chip.adjust_trim {
                let _ = io.writephy(MII_TG3_DSP_RW_PORT, 0x110b);
                let _ = io.writephy(MII_TG3_TEST1, TEST1_TRIM_EN | 0x4);
            } else {
                let _ = io.writephy(MII_TG3_DSP_RW_PORT, 0x010b);
            }
            let _ = io.smdsp(false);
        }
        // tg3_phy_toggle_automdix(tp, true) and tg3_phy_set_wirespeed.
        if let Ok(misc) = io.auxctl_read(AUXCTL_SHDWSEL_MISC) {
            let _ = io.auxctl_write(AUXCTL_SHDWSEL_MISC, misc | AUXCTL_MISC_FORCE_AMDIX);
        }
        if let Ok(misc) = io.auxctl_read(AUXCTL_SHDWSEL_MISC) {
            let _ = io.auxctl_write(AUXCTL_SHDWSEL_MISC, misc | AUXCTL_MISC_WIRESPD_EN);
        }
        Ok(())
    }

    /// Linux `tg3_phy_copper_begin` / `tg3_phy_autoneg_cfg`: advertise
    /// every supported mode plus symmetric pause, and restart autoneg. For a
    /// sleep (`low_power`) the speeds are those that the auxiliary supply can
    /// carry, unless the board wants its link left alone.
    fn copper_begin(&self, low_power: bool) {
        let io = &self.io;
        let keep_link = low_power && self.board.keep_link;
        let gigabit = !low_power || keep_link || self.board.gigabit_on_vaux;
        let _ = io.writephy(
            MII_ADVERTISE,
            ADVERTISE_CSMA | ADVERTISE_ALL | ADVERTISE_PAUSE_CAP,
        );
        if !self.chip.ten_hundred_only {
            let _ = io.writephy(MII_CTRL1000, if gigabit { ADVERTISE_1000 } else { 0 });
        }
        if !keep_link {
            let _ = io.writephy(MII_BMCR, BMCR_ANENABLE | BMCR_ANRESTART);
        }
    }

    /// Linux `tg3_phy_copper_an_config_ok`; returns the local advertisement.
    fn an_config_ok(&self, full_duplex: bool) -> Option<u16> {
        let (mut target, mut mask) = (ADVERTISE_ALL, ADVERTISE_ALL);
        if full_duplex {
            target |= ADVERTISE_PAUSE_CAP;
            mask |= ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM;
        }
        let lcl = self.io.readphy(MII_ADVERTISE).ok()?;
        if lcl & mask != target {
            return None;
        }
        if !self.chip.ten_hundred_only {
            let ctrl = self.io.readphy(MII_CTRL1000).ok()?;
            if ctrl & ADVERTISE_1000 != ADVERTISE_1000 {
                return None;
            }
        }
        Some(lcl)
    }

    /// Linux `tg3_setup_phy` -> `tg3_setup_copper_phy`, then the link
    /// report. `low_power` is Linux `TG3_PHYFLG_IS_LOW_POWER`. Caller holds
    /// the `hw` lock.
    fn setup_phy(&self, hw: &mut Hw, low_power: bool) {
        let io = &self.io;
        // tg3_clear_mac_status.
        io.w32(MAC_EVENT, 0);
        io.w32_f(
            MAC_STATUS,
            MAC_STATUS_SYNC_CHANGED
                | MAC_STATUS_CFG_CHANGED
                | MAC_STATUS_MI_COMPLETION
                | MAC_STATUS_LNKSTATE_CHANGED,
        );
        udelay(40);
        let _ = io.auxctl_write(AUXCTL_SHDWSEL_PWRCTL, 0);
        let _ = io.readphy(MII_TG3_ISTAT);
        let _ = io.readphy(MII_TG3_ISTAT);
        let _ = io.writephy(MII_TG3_IMASK, u16::MAX);
        // Linux starts from SPEED_UNKNOWN / DUPLEX_UNKNOWN; only a known
        // half-duplex link sets MAC_MODE_HALF_DUPLEX.
        hw.speed = 0;
        hw.full_duplex = true;
        let mut up = false;
        let mut bmsr = 0;
        for _ in 0..100 {
            let _ = io.readphy(MII_BMSR);
            if let Ok(value) = io.readphy(MII_BMSR) {
                bmsr = value;
                if value & BMSR_LSTATUS != 0 {
                    break;
                }
            }
            udelay(40);
        }
        if bmsr & BMSR_LSTATUS != 0 {
            let mut aux = io.readphy(MII_TG3_AUX_STAT).unwrap_or(0);
            for _ in 0..2000 {
                udelay(10);
                if let Ok(value) = io.readphy(MII_TG3_AUX_STAT) {
                    aux = value;
                    if value != 0 {
                        break;
                    }
                }
            }
            let (speed, full) = aux_stat_to_speed_duplex(aux);
            let mut bmcr = 0;
            for _ in 0..200 {
                let _ = io.readphy(MII_BMCR);
                if let Ok(value) = io.readphy(MII_BMCR) {
                    bmcr = value;
                    if value != 0 && value != 0x7fff {
                        break;
                    }
                }
                udelay(10);
            }
            hw.speed = speed;
            hw.full_duplex = full;
            if bmcr & BMCR_ANENABLE != 0 {
                if let Some(lcl) = self.an_config_ok(full) {
                    // tg3_phy_copper_fetch_rmtadv.
                    let stat1000 = if self.chip.ten_hundred_only {
                        Ok(0)
                    } else {
                        io.readphy(MII_STAT1000)
                    };
                    if let (Ok(_), Ok(rmt)) = (stat1000, io.readphy(MII_LPA)) {
                        up = true;
                        if full {
                            self.setup_flow_control(hw, lcl, rmt);
                        }
                    }
                }
            }
        }
        if !up || low_power {
            self.copper_begin(low_power);
            up = io.bmsr().is_ok_and(|bmsr| bmsr & BMSR_LSTATUS != 0);
        }
        hw.mac_mode &= !MAC_MODE_PORT_MODE_MASK;
        hw.mac_mode |= if up && matches!(hw.speed, 10 | 100) {
            MAC_MODE_PORT_MODE_MII
        } else {
            MAC_MODE_PORT_MODE_GMII
        };
        hw.mac_mode &= !MAC_MODE_HALF_DUPLEX;
        if !hw.full_duplex {
            hw.mac_mode |= MAC_MODE_HALF_DUPLEX;
        }
        io.w32_f(MAC_MODE, hw.mac_mode);
        udelay(40);
        io.w32_f(MAC_EVENT, MAC_EVENT_LNKSTATE_CHANGED);
        udelay(40);
        // tg3_setup_phy: the 1000/half slot time.
        let slot = if hw.speed == 1000 && !hw.full_duplex {
            TX_LENGTHS_SLOT_TIME_1000_HALF
        } else {
            TX_LENGTHS_SLOT_TIME
        };
        io.w32(MAC_TX_LENGTHS, TX_LENGTHS_IPG | slot);
        let up = up && hw.speed != 0;
        self.link_info.store(
            (hw.speed << 1) | u32::from(hw.full_duplex),
            Ordering::Release,
        );
        if self.carrier.swap(up, Ordering::AcqRel) != up {
            if up {
                narf_module_rt::printkln!(
                    "tg3: link up, {} Mbps {} duplex",
                    hw.speed,
                    if hw.full_duplex { "full" } else { "half" }
                );
            } else {
                narf_module_rt::printkln!("tg3: link down");
            }
        }
        hw.next_link_check = Deadline::after_ms(LINK_CHECK_MS);
    }

    /// Linux `tg3_setup_flow_control` with pause autonegotiation.
    fn setup_flow_control(&self, hw: &mut Hw, lcl: u16, rmt: u16) {
        let (rx_pause, tx_pause) = resolve_flowctrl(lcl, rmt);
        let mut rx_mode = hw.rx_mode & !RX_MODE_FLOW_CTRL_ENABLE;
        if rx_pause {
            rx_mode |= RX_MODE_FLOW_CTRL_ENABLE;
        }
        if rx_mode != hw.rx_mode {
            hw.rx_mode = rx_mode;
            self.io.w32_f(MAC_RX_MODE, rx_mode);
        }
        let mut tx_mode = hw.tx_mode & !TX_MODE_FLOW_CTRL_ENABLE;
        if tx_pause {
            tx_mode |= TX_MODE_FLOW_CTRL_ENABLE;
        }
        if tx_mode != hw.tx_mode {
            hw.tx_mode = tx_mode;
            self.io.w32_f(MAC_TX_MODE, tx_mode);
        }
    }

    fn fail(&self, why: &str) {
        let failed =
            self.state
                .compare_exchange(RUNNING, FAILED, Ordering::AcqRel, Ordering::Acquire);
        if failed.is_ok() {
            narf_module_rt::printkln!("tg3: {why}; interface down, DMA retained");
            self.io.w32(
                REG_MISC_HOST_CTRL,
                self.misc_host_ctrl | MISC_HOST_CTRL_MASK_PCI_INT,
            );
            self.io.w32(MBOX_INTERRUPT_0, 1);
        }
    }

    /// Linux `tg3_has_work` (non-tagged status).
    fn has_work(&self) -> bool {
        let status = self.sblk(SBLK_STATUS);
        let idx = self.sblk(SBLK_IDX0);
        status & SD_STATUS_LINK_CHG != 0
            || idx >> 16 != self.tx_cons_pos.load(Ordering::Acquire)
            || idx & 0xffff != self.rx_ret_pos.load(Ordering::Acquire)
    }

    /// Linux `tg3_process_error`.
    fn process_error(&self) {
        let io = &self.io;
        let mut error = false;
        if io.r32(HOSTCC_FLOW_ATTN) & !HOSTCC_FLOW_ATTN_MBUF_LWM != 0 {
            narf_module_rt::printkln!("tg3: FLOW attention error");
            error = true;
        }
        if io.r32(MSGINT_STATUS) & !MSGINT_STATUS_MSI_REQ != 0 {
            narf_module_rt::printkln!("tg3: MSI status error");
            error = true;
        }
        if io.r32(RDMAC_STATUS) != 0 || io.r32(WDMAC_STATUS) != 0 {
            narf_module_rt::printkln!("tg3: DMA status error");
            error = true;
        }
        if error {
            self.needs_reset.store(true, Ordering::Release);
        }
    }

    /// Linux `tg3_poll_link` on the status block's link attention.
    fn poll_link(&self) {
        let status = self.sblk(SBLK_STATUS);
        if status & SD_STATUS_LINK_CHG == 0 {
            return;
        }
        let Some(_busy) = Gate::enter(&self.link_busy) else {
            return;
        };
        let status = self.sblk(SBLK_STATUS);
        self.set_sblk(
            SBLK_STATUS,
            SD_STATUS_UPDATED | (status & !SD_STATUS_LINK_CHG),
        );
        let mut hw = self.hw.lock();
        if self.running() {
            self.setup_phy(&mut hw, false);
        }
    }

    /// Once a second: re-read BMSR in case a link attention was missed,
    /// and send the ASF heartbeat (Linux `tg3_timer`, `FWCMD_NICDRV_ALIVE3`).
    fn timer(&self) {
        let Some(_busy) = Gate::enter(&self.link_busy) else {
            return;
        };
        let Some(mut hw) = self.hw.try_lock() else {
            return;
        };
        if !self.running() {
            return;
        }
        if hw.asf && hw.next_heartbeat.expired() {
            self.wait_for_event_ack();
            self.io.mem_write(NIC_SRAM_FW_CMD_MBOX, FWCMD_NICDRV_ALIVE3);
            self.io.mem_write(NIC_SRAM_FW_CMD_LEN_MBOX, 4);
            self.io
                .mem_write(NIC_SRAM_FW_CMD_DATA_MBOX, FW_UPDATE_TIMEOUT_SEC);
            self.generate_fw_event();
            hw.next_heartbeat = Deadline::after_ms(FW_UPDATE_FREQ_MS);
        }
        if !hw.next_link_check.expired() {
            return;
        }
        hw.next_link_check = Deadline::after_ms(LINK_CHECK_MS);
        if let Ok(bmsr) = self.io.bmsr() {
            if (bmsr & BMSR_LSTATUS != 0) != self.carrier.load(Ordering::Acquire) {
                self.setup_phy(&mut hw, false);
            }
        }
    }

    /// Linux `tg3_int_reenable`: unmask the chip after the interrupt
    /// callback left work to the poller.
    fn int_reenable(&self) {
        if !self.irq_off.load(Ordering::Acquire) {
            return;
        }
        // A reset in progress re-enables interrupts itself.
        let Some(hw) = self.hw.try_lock() else {
            return;
        };
        if hw.ints_enabled && self.irq_off.swap(false, Ordering::AcqRel) {
            self.io.w32_f(MBOX_INTERRUPT_0, 0);
            if self.has_work() {
                self.io.w32(
                    HOSTCC_MODE,
                    HOSTCC_MODE_32BYTE | MODE_ENABLE | HOSTCC_MODE_NOW,
                );
            }
        }
    }

    /// One step of Linux `tg3_rx`: copy the next frame out of its buffer,
    /// recycle the buffer to the standard ring (`tg3_recycle_rx`) and
    /// return the entries to the chip.
    fn take_frame(&self, out: &mut [u8; MAX_RX_FRAME]) -> Rx {
        let mut rx = self.rx.lock();
        if !self.running() {
            return Rx::Empty;
        }
        let hw_idx = self.sblk(SBLK_IDX0) & 0xffff;
        if hw_idx >= RING_SIZE {
            self.needs_reset.store(true, Ordering::Release);
            return Rx::Empty;
        }
        if hw_idx == rx.ret {
            return Rx::Empty;
        }
        // Order the descriptor reads after the producer index read.
        fence(Ordering::Acquire);
        let base = u64::from(rx.ret) * RX_DESC_LEN;
        let idx_len = read_desc(&self.ret_ring, base + RXD_IDX_LEN);
        let type_flags = read_desc(&self.ret_ring, base + RXD_TYPE_FLAGS);
        let err_vlan = read_desc(&self.ret_ring, base + RXD_ERR_VLAN);
        let opaque = read_desc(&self.ret_ring, base + RXD_OPAQUE);
        let slot = opaque & RXD_OPAQUE_INDEX_MASK;
        if opaque & RXD_OPAQUE_RING_MASK != RXD_OPAQUE_RING_STD
            || slot >= RING_SIZE
            || rx.buf_of[slot as usize] == NO_BUF
        {
            if let Some(count) = log_event(&self.rx_errors) {
                narf_module_rt::printkln!(
                    "tg3: RX return entry {} names buffer {opaque:#010x}; resetting (errors={count})",
                    rx.ret
                );
            }
            self.needs_reset.store(true, Ordering::Release);
            return Rx::Empty;
        }
        let buf = rx.buf_of[slot as usize];
        let len = (idx_len & 0xffff).saturating_sub(ETH_FCS_LEN) as usize;
        let mut outcome = Rx::Dropped;
        if err_vlan & RXD_ERR_MASK == 0 && (ETH_HLEN..=MAX_TX_FRAME).contains(&len) {
            let src = self
                .rx_bufs
                .cpu_ptr_at::<u8>((usize::from(buf) * RX_BUF_STRIDE) as u64);
            let mut frame = [0u8; MAX_TX_FRAME];
            // SAFETY: the buffer owns RX_BUF_STRIDE bytes of the RX mapping
            // and `len <= MAX_TX_FRAME < RX_BUF_STRIDE`; the chip finished
            // writing it before publishing the return entry.
            unsafe { core::ptr::copy_nonoverlapping(src, frame.as_mut_ptr(), len) };
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            if len <= ETH_FRAME_LEN || matches!(ethertype, ETH_P_8021Q | ETH_P_8021AD) {
                if type_flags & RXD_FLAG_VLAN != 0 && !self.keep_vlan.load(Ordering::Acquire) {
                    // The chip stripped the tag: put it back in the frame.
                    let tci = (err_vlan & RXD_VLAN_MASK) as u16;
                    out[..12].copy_from_slice(&frame[..12]);
                    out[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
                    out[14..16].copy_from_slice(&tci.to_be_bytes());
                    out[16..len + VLAN_HLEN].copy_from_slice(&frame[12..len]);
                    outcome = Rx::Frame(len + VLAN_HLEN);
                } else {
                    out[..len].copy_from_slice(&frame[..len]);
                    outcome = Rx::Frame(len);
                }
            }
        }
        if matches!(outcome, Rx::Dropped) {
            self.rx_errors.fetch_add(1, Ordering::Relaxed);
        }
        // tg3_recycle_rx: hand the buffer to the next producer slot.
        let dest = rx.std_prod % RING_SIZE;
        if dest != slot {
            let src_base = u64::from(slot) * RX_DESC_LEN;
            let dst_base = u64::from(dest) * RX_DESC_LEN;
            let hi = read_desc(&self.std_ring, src_base + RXD_ADDR_HI);
            let lo = read_desc(&self.std_ring, src_base + RXD_ADDR_LO);
            write_desc(&self.std_ring, dst_base + RXD_ADDR_HI, hi);
            write_desc(&self.std_ring, dst_base + RXD_ADDR_LO, lo);
            rx.buf_of[dest as usize] = buf;
            rx.buf_of[slot as usize] = NO_BUF;
        }
        rx.std_prod = rx.std_prod.wrapping_add(1);
        rx.ret = (rx.ret + 1) % RING_SIZE;
        self.rx_ret_pos.store(rx.ret, Ordering::Release);
        // The recycled descriptor must be visible before the mailboxes.
        fence(Ordering::SeqCst);
        self.mbox(MBOX_RCVRET_CON_0, rx.ret);
        self.mbox(MBOX_RCV_STD_PROD, rx.std_prod % RING_SIZE);
        outcome
    }

    /// Deliver one frame; true when the return ring made progress.
    fn receive_one(&self) -> bool {
        let mut frame = [0u8; MAX_RX_FRAME];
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

    /// Linux `tg3_rx` under the NAPI budget.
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

    /// Linux `tg3_tx`, followed by the ordered completion report outside
    /// the TX lock.
    fn reap_tx(&self) -> Result<(), i32> {
        let Some(_reaping) = Gate::enter(&self.reaping) else {
            return Ok(());
        };
        let (mut packets, mut bytes) = (0u32, 0u64);
        {
            let mut tx = self.tx.lock();
            // Shutdown stops the device under this lock; a pass that raced
            // it, or a failure, must not report completions afterwards.
            if !self.running() {
                return Ok(());
            }
            let hw_idx = self.sblk(SBLK_IDX0) >> 16;
            let pending = tx.prod.wrapping_sub(tx.cons);
            let done = hw_idx.wrapping_sub(tx.cons) % RING_SIZE;
            if hw_idx >= RING_SIZE || done > pending {
                // Linux `tg3_tx_recover`: the chip reported a slot that was
                // never posted.
                if let Some(count) = log_event(&self.tx_errors) {
                    narf_module_rt::printkln!(
                        "tg3: TX consumer {hw_idx} outside the ring; resetting (errors={count})"
                    );
                }
                self.needs_reset.store(true, Ordering::Release);
                return Ok(());
            }
            fence(Ordering::Acquire);
            for _ in 0..done {
                let slot = tx.cons as usize % TX_SLOTS;
                packets += 1;
                bytes += u64::from(tx.len[slot]);
                tx.deadline[slot] = None;
                tx.cons = tx.cons.wrapping_add(1);
            }
            self.tx_cons_pos
                .store(tx.cons % RING_SIZE, Ordering::Release);
        }
        if packets != 0 {
            network::tx_complete(self.device.token, packets, bytes)?;
        }
        Ok(())
    }

    fn tx_stalled(&self) -> bool {
        let tx = self.tx.lock();
        tx.cons != tx.prod
            && tx.deadline[tx.cons as usize % TX_SLOTS].is_some_and(|deadline| deadline.expired())
    }

    /// One Linux `tg3_poll_work` pass plus the completion test of
    /// `tg3_poll`; true while work remains.
    fn service(&self) -> bool {
        if self.sblk(SBLK_STATUS) & SD_STATUS_ERROR != 0 {
            self.process_error();
        }
        self.poll_link();
        if self.reap_tx().is_err() {
            self.fail("TX completion rejected");
            return false;
        }
        if let Clean::More = self.clean_rx(RX_BUDGET) {
            return true;
        }
        let status = self.sblk(SBLK_STATUS);
        self.set_sblk(SBLK_STATUS, status & !SD_STATUS_UPDATED);
        self.has_work()
    }

    /// Linux `tg3_reset_task`: with admissions closed and both cleaners
    /// excluded, halt the chip and bring it up again from scratch.
    /// Returns false once the device has failed.
    fn recover(&self) -> bool {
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
        let restarted = {
            let mut rx = self.rx.lock();
            let mut tx = self.tx.lock();
            let mut hw = self.hw.lock();
            self.needs_reset.store(false, Ordering::Release);
            let ok = self.running()
                && self.halt(&mut hw, Kind::Shutdown).is_ok()
                && self.init_hw(&mut rx, &mut tx, &mut hw, true).is_ok();
            if ok && self.intx.load(Ordering::Acquire) {
                self.enable_ints(&mut hw);
            }
            ok
        };
        if network::tx_reset(token, restarted).is_err() || !restarted {
            self.fail("chip recovery failed");
            return false;
        }
        narf_module_rt::printkln!("tg3: chip reset and rings rebuilt");
        true
    }

    /// Linux `tg3_interrupt` (INTx, non-tagged status), run in task
    /// context by the bound line; the work is the NAPI pass Linux
    /// schedules from it.
    fn interrupt(&self) -> i32 {
        if self.suspended() {
            // Of another function on the line: this one's are masked.
            return self.open_line();
        }
        if !self.running() {
            return 1;
        }
        let status = self.sblk(SBLK_STATUS);
        if status & SD_STATUS_UPDATED != 0
            || self.io.r32(REG_PCISTATE) & PCISTATE_INT_NOT_ACTIVE == 0
        {
            // Ours: mask the chip until the pass ends.
            self.io.w32_f(MBOX_INTERRUPT_0, 1);
            self.irq_off.store(true, Ordering::Release);
            if self.io.mmio.failed() {
                self.fail("interrupt status unreadable");
                return 1;
            }
            if !self.service() {
                self.int_reenable();
            }
            if !self.running() && !self.suspended() {
                return 1;
            }
        }
        self.open_line()
    }

    /// Let the next interrupt of the line come.
    fn open_line(&self) -> i32 {
        // SAFETY: this module bound the device's INTx line in probe.
        if unsafe { ffi::narf_pci_intx_unmask(self.device.token) } != 0 {
            narf_module_rt::printkln!("tg3: INTx unmask failed; polling");
            self.intx.store(false, Ordering::Release);
            let mut hw = self.hw.lock();
            self.disable_ints(&mut hw);
            return 1;
        }
        0
    }

    /// Bind the function's INTx line; without one the poller does all work
    /// and the chip's interrupt stays masked.
    fn bind_intx(&self) {
        let token = self.device.token;
        let mut vector = 0u16;
        // SAFETY: `irq` has the KABI callback signature and stays mapped
        // until device teardown; the output is a live local.
        let rc = unsafe {
            ffi::narf_pci_intx_bind(token, irq as *const () as usize, token, &mut vector)
        };
        if rc != 0 {
            narf_module_rt::printkln!("tg3: INTx unavailable ({rc}); polling");
            return;
        }
        let enabled = self.io.pci_command(PCI_COMMAND_INTX_DISABLE, 0);
        if !matches!(enabled, Ok(command) if command & PCI_COMMAND_INTX_DISABLE == 0) {
            // SAFETY: releases the line bound just above.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
            narf_module_rt::printkln!("tg3: INTx enable failed; polling");
            return;
        }
        self.intx.store(true, Ordering::Release);
        let mut hw = self.hw.lock();
        if self.running() {
            self.enable_ints(&mut hw);
        }
        narf_module_rt::printkln!("tg3: INTx vector {vector}, interrupt-driven");
    }

    /// Module unload (Linux `tg3_close`): halt the chip, drop the line,
    /// prove bus mastering off, and only then let the kernel free the DMA
    /// mappings.
    fn shutdown(&self) {
        let io = &self.io;
        let halted = {
            let _rx = self.rx.lock();
            let _tx = self.tx.lock();
            let mut hw = self.hw.lock();
            let was_running = self.state.swap(STOPPED, Ordering::AcqRel) == RUNNING;
            let halted = self.halt(&mut hw, Kind::Shutdown).is_ok();
            was_running && halted
        };
        if self.intx.swap(false, Ordering::AcqRel) {
            // SAFETY: the line was bound by this module in probe.
            let _ = unsafe { ffi::narf_pci_intx_release(self.device.token) };
        }
        let master_off = io
            .pci_command(PCI_COMMAND_MASTER, 0)
            .is_ok_and(|command| command & PCI_COMMAND_MASTER == 0);
        let engines_off = io.r32(WDMAC_MODE) & MODE_ENABLE == 0
            && io.r32(RDMAC_MODE) & MODE_ENABLE == 0
            && io.r32(HOSTCC_MODE) & MODE_ENABLE == 0;
        if halted && master_off && engines_off && !io.mmio.failed() {
            // SAFETY: the chip was reset with every DMA engine stopped and
            // bus mastering is off, so nothing can still reach the rings,
            // the status block or the buffers.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(self.device.token, 0) };
        }
    }
}

impl network::Nic for Tg3 {
    /// Linux `tg3_start_xmit` for one linear frame, copied to a bounce
    /// buffer.
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        let len = frame.len();
        if len > MAX_TX_FRAME {
            return Err(-90);
        }
        let mut tx = self.tx.lock();
        if !self.running() {
            return Err(-5);
        }
        if tx.prod.wrapping_sub(tx.cons) as usize >= TX_SLOTS {
            return Err(-11);
        }
        let slot = tx.prod as usize % TX_SLOTS;
        let offset = (slot * TX_BUF_STRIDE) as u64;
        let buffer = self.tx_bufs.cpu_mut_ptr_at::<u8>(offset);
        // SAFETY: each slot owns TX_BUF_STRIDE bytes of the TX mapping and
        // `len <= MAX_TX_FRAME < TX_BUF_STRIDE`; the chip does not read the
        // slot until the producer mailbox below names it.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buffer, len);
            if len < ETH_ZLEN {
                // Runt frames go out padded with zeroes, not with the tail
                // of whatever this slot carried before.
                core::ptr::write_bytes(buffer.add(len), 0, ETH_ZLEN - len);
            }
        }
        let (hi, lo) = split_addr(self.tx_bufs.dma_addr_at(offset).raw());
        let base = u64::from(tx.prod % RING_SIZE) * TX_DESC_LEN;
        write_desc(&self.tx_ring, base, hi);
        write_desc(&self.tx_ring, base + 4, lo);
        write_desc(
            &self.tx_ring,
            base + 8,
            ((len.max(ETH_ZLEN) as u32) << TXD_LEN_SHIFT) | TXD_FLAG_END,
        );
        write_desc(&self.tx_ring, base + 12, 0);
        // The frame and descriptor must be visible before the mailbox.
        fence(Ordering::SeqCst);
        tx.len[slot] = len as u16;
        tx.deadline[slot] = Some(Deadline::after_ms(TX_TIMEOUT_MS));
        tx.prod = tx.prod.wrapping_add(1);
        self.mbox(MBOX_SNDHOST_PROD_0, tx.prod % RING_SIZE);
        if self.io.mmio.failed() {
            drop(tx);
            self.fail("TX mailbox write failed");
            return Err(-5);
        }
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI keeps one slot of `ring_len` free; all TX_SLOTS bounce
        // buffers may be in flight.
        Some(TX_SLOTS as u32 + 1)
    }

    fn poll(&self) {
        self.poll_budget();
    }

    /// Linux `tg3_poll` plus the `tg3_timer` and `tg3_reset_task` duties.
    fn poll_budget(&self) -> bool {
        if !self.running() {
            return false;
        }
        let more = self.service();
        if !self.running() {
            return false;
        }
        if !more {
            self.int_reenable();
        }
        self.timer();
        if self.needs_reset.load(Ordering::Acquire) || (self.tx_stalled() && self.link_up()) {
            narf_module_rt::printkln!("tg3: transmit timed out or chip error");
            if !self.recover() {
                return false;
            }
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
        let info = self.link_info.load(Ordering::Acquire);
        (info >> 1, if info & 1 != 0 { 2 } else { 1 })
    }

    fn failed(&self) -> bool {
        !(self.running() || self.suspended()) || self.io.mmio.failed()
    }

    fn sleeps(&self) -> bool {
        true
    }

    fn suspend(&self) {
        self.power_off();
    }

    fn resume(&self) -> Result<(), i32> {
        self.power_on()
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

/// Linux `tg3_init_one` / `tg3_get_invariants` for the claimed parts.
fn identify(io: &Io, device: u16) -> Result<(Chip, u32), i32> {
    let misc = io.cfg_read(TG3PCI_MISC_HOST_CTRL)?;
    let rev_id = misc >> 16;
    let asic = rev_id >> 12;
    if !matches!(
        asic,
        ASIC_REV_5750 | ASIC_REV_5752 | ASIC_REV_5755 | ASIC_REV_5787
    ) {
        narf_module_rt::printkln!("tg3: chip revision {rev_id:#06x} not supported by the module");
        return Err(-19);
    }
    if rev_id == CHIPREV_ID_5750_A0 {
        // Its reset errata need writes to config space the kernel owns.
        narf_module_rt::printkln!("tg3: 5750 A0 not supported by the module");
        return Err(-19);
    }
    let misc_host_ctrl = (misc & MISC_HOST_CTRL_CHIPREV) | MISC_HOST_CTRL;
    io.cfg_write(TG3PCI_MISC_HOST_CTRL, misc_host_ctrl)?;
    let pcie = detect_pcie(io)?;
    let jitter_bug =
        matches!(asic, ASIC_REV_5755 | ASIC_REV_5787) && !NO_JITTER_FIX.contains(&device);
    let chip = Chip {
        asic,
        rev_id,
        pcie,
        ten_hundred_only: TEN_HUNDRED_ONLY.contains(&device),
        ber_bug: matches!(asic, ASIC_REV_5750 | ASIC_REV_5752),
        jitter_bug,
        adjust_trim: jitter_bug && device == DEVICE_5755M,
    };
    Ok((chip, misc_host_ctrl))
}

/// Linux `tg3_test_dma` without the 5700/5701 test transfer.
fn dma_rwctrl(chip: &Chip) -> u32 {
    DMA_RWCTRL_BASE
        | if chip.pcie {
            0x0018_0000
        } else if chip.asic == ASIC_REV_5750 {
            0x003f_0000
        } else {
            0x003f_000f
        }
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != PCI_VENDOR_BROADCOM || !PCI_DEVICES.contains(&device.device) {
        return Err(-19);
    }
    device.prepare()?;
    device.enable()?;
    // SAFETY: this probe owns the device context and its BAR grant.
    let mmio = unsafe { platform::map_bar(&device, BAR_REGS) }.map_err(|()| -5)?;
    if platform::mmio_len(&mmio).is_none_or(|len| len < MIN_MMIO_LEN) {
        return Err(-19);
    }
    let io = Io { mmio, token };
    let (chip, misc_host_ctrl) = identify(&io, device.device)?;
    let memarb = io.r32(MEMARB_MODE);
    io.w32(MEMARB_MODE, memarb | MODE_ENABLE);
    let board = read_board(&io, &chip)?;
    // Linux `tp->grc_local_ctrl`, then `tg3_pwrsrc_switch_to_vmain`.
    let mut grc_local_ctrl = GRC_LCLCTRL_INT_ON_ATTN | GRC_LCLCTRL_AUTO_SEEPROM;
    if board.eeprom_wp {
        grc_local_ctrl |= GRC_LCLCTRL_GPIO_OE1 | GRC_LCLCTRL_GPIO_OUTPUT1;
    } else if chip.asic == ASIC_REV_5752 {
        grc_local_ctrl |= GRC_LCLCTRL_GPIO_OE3;
    }
    if chip.asic == ASIC_REV_5755 {
        grc_local_ctrl |= GRC_LCLCTRL_GPIO_UART_SEL;
    }
    if board.is_nic {
        io.w32_wait_f(GRC_LOCAL_CTRL, grc_local_ctrl, 100);
    }
    let grc = io.r32(GRC_MODE) & GRC_MODE_HOST_STACKUP;
    io.w32(GRC_MODE, grc | GRC_MODE_BASE);
    let pci_clock_ctrl = io.switch_clocks();
    io.w32(REG_MEM_WIN_BASE_ADDR, 0);
    io.w32(REG_REG_BASE_ADDR, 0);
    let mac = read_mac(&io);
    if io.mmio.failed() || !valid_mac(&mac) {
        return Err(-5);
    }
    // The status block, rings and buffers hold 32-bit bus addresses only.
    let alloc = |len: usize| platform::alloc_dma_masked(&device, len, 32).map_err(|()| -12);
    let status = alloc(STATUS_BLOCK_LEN)?;
    let std_ring = alloc(RING_SIZE as usize * RX_DESC_LEN as usize)?;
    let ret_ring = alloc(RING_SIZE as usize * RX_DESC_LEN as usize)?;
    let tx_ring = alloc(RING_SIZE as usize * TX_DESC_LEN as usize)?;
    let rx_bufs = alloc(RX_PENDING as usize * RX_BUF_STRIDE)?;
    let tx_bufs = alloc(TX_SLOTS * TX_BUF_STRIDE)?;
    let nic = Arc::new(Tg3 {
        device,
        io,
        chip,
        board,
        mac,
        misc_host_ctrl,
        dma_rwctrl: dma_rwctrl(&chip),
        status,
        std_ring,
        ret_ring,
        tx_ring,
        rx_bufs,
        tx_bufs,
        rx: Lock::new(RxRing {
            ret: 0,
            std_prod: 0,
            buf_of: [NO_BUF; RING_SIZE as usize],
        }),
        tx: Lock::new(TxRing {
            prod: 0,
            cons: 0,
            len: [0; TX_SLOTS],
            deadline: [None; TX_SLOTS],
        }),
        hw: Lock::new(Hw {
            mac_mode: 0,
            rx_mode: 0,
            tx_mode: 0,
            grc_mode: GRC_MODE_BASE,
            grc_local_ctrl,
            pci_clock_ctrl,
            asf: false,
            init_complete: false,
            ints_enabled: false,
            speed: 0,
            full_duplex: false,
            next_link_check: Deadline::after_ms(LINK_CHECK_MS),
            next_heartbeat: Deadline::after_ms(FW_UPDATE_FREQ_MS),
        }),
        rx_cleaning: AtomicBool::new(false),
        reaping: AtomicBool::new(false),
        link_busy: AtomicBool::new(false),
        intx: AtomicBool::new(false),
        irq_off: AtomicBool::new(false),
        needs_reset: AtomicBool::new(false),
        keep_vlan: AtomicBool::new(true),
        can_wake: AtomicBool::new(false),
        wol: AtomicBool::new(false),
        carrier: AtomicBool::new(false),
        link_info: AtomicU32::new(0),
        rx_ret_pos: AtomicU32::new(0),
        tx_cons_pos: AtomicU32::new(0),
        state: AtomicU8::new(RUNNING),
        rx_errors: AtomicU32::new(0),
        tx_errors: AtomicU32::new(0),
    });
    let started = {
        let mut rx = nic.rx.lock();
        let mut tx = nic.tx.lock();
        let mut hw = nic.hw.lock();
        // tg3_init_one: stop whatever the boot firmware left running.
        let io = &nic.io;
        if io.r32(HOSTCC_MODE) & MODE_ENABLE != 0 || io.r32(WDMAC_MODE) & MODE_ENABLE != 0 {
            io.w32(MEMARB_MODE, MODE_ENABLE);
            let _ = nic.halt(&mut hw, Kind::Shutdown);
        }
        io.w32(REG_DMA_RW_CTRL, nic.dma_rwctrl);
        nic.init_hw(&mut rx, &mut tx, &mut hw, true)
    };
    if let Err(error) = started {
        nic.fail("chip start failed");
        return Err(error);
    }
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, mac, nic.clone()) {
        nic.fail("interface registration failed");
        DEVICES.lock().retain(|other| !Arc::ptr_eq(other, &nic));
        return Err(error);
    }
    nic.offer_wol();
    nic.bind_intx();
    narf_module_rt::printkln!(
        "tg3: {:04x}:{:04x} chip {:#06x}{}, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        device.vendor,
        device.device,
        chip.rev_id,
        if chip.pcie { " PCIe" } else { "" },
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    Ok(())
}

/// Register every claimed Linux `tg3_pci_tbl` vendor/device pair.
pub fn register() -> i32 {
    for &device in PCI_DEVICES {
        // SAFETY: static match name and callback; the kernel owns the match
        // lifetime and removes it before the module text is unmapped.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                PCI_VENDOR_BROADCOM,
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
