// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2024 Intel Corporation.
// Linux sources are the ixgbe files named below in drivers/net/ethernet/intel/ixgbe/
// - drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_common.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_common.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_x540.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_x540.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_main.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_main.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// Modified for NARF. Adapted 2026-12-09.

//! 82599 (X520) and X540 MAC bring-up and link control.
//!
//! What this module adds to the shared bring-up, in Linux order:
//!
//! - **Reset** ([`reset_mac`]): `ixgbe_stop_adapter_generic` (queue
//!   flush, PCIe primary disable, double-reset request), then
//!   `ixgbe_reset_hw_82599` (LNK_RST unless link is up, then the
//!   saved-AUTOC restore) or `ixgbe_reset_hw_X540` (CTRL.RST under the
//!   PHY semaphore, then the 384 KiB RX packet buffer).
//! - **Datapath enables** ([`init_datapath`], [`enable_rx_dma`]):
//!   `DMATXCTL.TE` before any TX queue (`ixgbe_configure_tx`), the
//!   `RDRXCTL` / `RSCDBU` bits `ixgbe_setup_rdrxctl` says the
//!   hardware requires, `HLREG0.JUMBOEN` (`ixgbe_set_rx_buffer_len`),
//!   and the 82599 security-block bracket around `RXCTRL.RXEN`
//!   (`ixgbe_enable_rx_dma_82599`, a silicon erratum workaround).
//! - **82599 link**: AUTOC link-mode selection and the pipeline
//!   reset (`ixgbe_setup_mac_link_82599`, `ixgbe_reset_pipeline_82599`,
//!   `prot_autoc_write_82599`), SFP+ TX-laser control on SDP3,
//!   hard rate select on SDP5, and multispeed-fiber autotry
//!   (`ixgbe_setup_mac_link_multispeed_fiber`).
//! - **X540 link**: the internal copper PHY over MDIO (`phy.rs`).
//! - **Link check** ([`check_link`]): `ixgbe_check_mac_link_generic`,
//!   including the 82599 SFP+ crosstalk filter (SDP2 cage-full check
//!   plus the 5 ms re-check).
//! - **Link service** ([`service_step`]): Linux's service-task
//!   subtasks for these parts — SFP+/QSFP+ detection and setup
//!   (`ixgbe_sfp_detection_subtask`, `ixgbe_sfp_link_config_subtask`),
//!   the one-shot non-SFP link config (`ixgbe_non_sfp_link_config`,
//!   with SmartSpeed on KR backplane), and the "other" interrupt
//!   causes ([`irq_step`]: LSC, the SDP module / signal pins, the
//!   thermal sensor, ECC) that `ixgbe_msix_other` hands it.
//!
//! Every function takes a [`RegBank`] and a [`Delay`], so the same
//! code drives BAR0 at probe (busy delays, [`run_sync`]), from the
//! link task (sleeping delays), and in the fake-bank fixtures.
//!
//! 82599 drives only the hard rate select (SDP5): Linux's
//! `ixgbe_set_soft_rate_select_speed` belongs to X550EM.

use core::future::Future;

// The `module` build links no kernel crates: these two names then
// resolve to the KABI-backed stand-ins in `module_hw.rs`, which keep
// the signatures this file uses. The built-in build is unchanged.
#[cfg(feature = "module")]
use super::{narf_scheduler, narf_time};

use super::fc;
use super::hic;
use super::phy;
use super::pm::XDCTL_ENABLE_PM;
use super::queues::{
    rx_queue_regs, tx_queue_regs, QueueConfig, RegBank, RxQueueRegs, MAX_RX_QUEUES, MAX_TX_QUEUES,
};
use super::sfp;
use super::{
    eeprom_decode, eerd_start, EERD_DONE, LINKS_SPEED_100, LINKS_SPEED_1000, LINKS_SPEED_10000,
    LINKS_SPEED_MASK, LINKS_UP, REG_CTRL, REG_EERD, REG_EIAM_EX0, REG_EICR, REG_EIMC, REG_EIMS,
    REG_GPIE, REG_LINKS, REG_RXCTRL, RXCTRL_RXEN, RXDCTL_ENABLE,
};
use super::{
    IXGBE_DEV_82599EB, IXGBE_DEV_82599EN_SFP, IXGBE_DEV_82599_BACKPLANE_FCOE,
    IXGBE_DEV_82599_COMBO_BACKPLANE, IXGBE_DEV_82599_CX4, IXGBE_DEV_82599_KR, IXGBE_DEV_82599_KX4,
    IXGBE_DEV_82599_KX4_MEZZ, IXGBE_DEV_82599_LS, IXGBE_DEV_82599_QSFP_SF_QP,
    IXGBE_DEV_82599_SFP_EM, IXGBE_DEV_82599_SFP_FCOE, IXGBE_DEV_82599_SFP_SF2,
    IXGBE_DEV_82599_SFP_SF_QP, IXGBE_DEV_82599_T3_LOM, IXGBE_DEV_82599_XAUI_LOM, IXGBE_DEV_X540,
    IXGBE_DEV_X540_T1,
};

// ── Registers (Linux ixgbe_type.h) ─────────────────────────────────

pub const REG_STATUS: u64 = 0x00008;
pub const REG_ESDP: u64 = 0x00020;
pub const REG_RDRXCTL: u64 = 0x02F00;
pub const REG_RSCDBU: u64 = 0x03028;
pub const REG_RXPBSIZE0: u64 = 0x03C00;
pub const REG_HLREG0: u64 = 0x04240;
pub const REG_AUTOC: u64 = 0x042A0;
pub const REG_AUTOC2: u64 = 0x042A8;
pub const REG_ANLP1: u64 = 0x042B0;
pub const REG_MMNGC: u64 = 0x042D0;
pub const REG_DMATXCTL: u64 = 0x04A80;
pub const REG_MANC: u64 = 0x05820;
pub const REG_SECRXCTRL: u64 = 0x08D00;
pub const REG_SECRXSTAT: u64 = 0x08D04;
pub const REG_FWSM: u64 = 0x10148;
pub const REG_FACTPS: u64 = 0x10150;
pub const REG_CORECTL: u64 = 0x14F00;
/// Reads return the EICR causes without clearing them.
pub const REG_EICS: u64 = 0x00808;
pub const REG_EIAM_EX1: u64 = 0x00AD4;
/// Throttle for MSI-X vector 0, and the interval Linux gives the
/// "other" vector (`ixgbe_configure_msix`).
pub const REG_EITR0: u64 = 0x00820;
pub const OTHER_EITR: u32 = 1950;
pub const REG_GCR_EXT: u64 = 0x11050;

pub const CTRL_GIO_DIS: u32 = 0x0000_0004;
pub const CTRL_LNK_RST: u32 = 0x0000_0008;
pub const CTRL_RST: u32 = 0x0400_0000;
pub const CTRL_RST_MASK: u32 = CTRL_LNK_RST | CTRL_RST;
pub const STATUS_GIO: u32 = 0x0008_0000;

pub const ESDP_SDP0: u32 = 0x0000_0001;
pub const ESDP_SDP1: u32 = 0x0000_0002;
pub const ESDP_SDP2: u32 = 0x0000_0004;
pub const ESDP_SDP0_DIR: u32 = 0x0000_0100;
pub const ESDP_SDP1_DIR: u32 = 0x0000_0200;
pub const ESDP_SDP0_NATIVE: u32 = 0x0001_0000;
pub const ESDP_SDP1_NATIVE: u32 = 0x0002_0000;
pub const ESDP_SDP3: u32 = 0x0000_0008;
pub const ESDP_SDP5: u32 = 0x0000_0020;
pub const ESDP_SDP5_DIR: u32 = 0x0000_2000;

pub const HLREG0_JUMBOEN: u32 = 0x0000_0004;
pub const HLREG0_LPBK: u32 = 0x0000_8000;
pub const GCR_EXT_BUFFERS_CLEAR: u32 = 0x4000_0000;
pub const DMATXCTL_TE: u32 = 0x0000_0001;
pub const RDRXCTL_CRCSTRIP: u32 = 0x0000_0002;
pub const RDRXCTL_RSCFRSTSIZE: u32 = 0x003E_0000;
pub const RDRXCTL_RSCACKC: u32 = 0x0200_0000;
pub const RDRXCTL_FCOE_WRFIX: u32 = 0x0400_0000;
pub const RSCDBU_RSCACKDIS: u32 = 0x0000_0080;
pub const SECRXCTRL_RX_DIS: u32 = 0x0000_0002;
pub const SECRXSTAT_SECRX_RDY: u32 = 0x0000_0001;
pub const TXDCTL_SWFLSH: u32 = 1 << 26;
pub const RXDCTL_SWFLSH: u32 = 1 << 26;

pub const MMNGC_MNG_VETO: u32 = 0x0000_0001;
pub const FWSM_MODE_MASK: u32 = 0x0000_000E;
pub const FWSM_FW_MODE_PT: u32 = 0x0000_0004;
pub const MANC_RCV_TCO_EN: u32 = 0x0002_0000;
pub const FACTPS_MNGCG: u32 = 0x2000_0000;
pub const FWSM_TS_ENABLED: u32 = 0x0000_0001;

// "Other" interrupt causes (EICR bits 16..31) and their GPIE enables.
// The GPI SDP bit positions are the 82599's; X540 uses only TS here.
pub const EICR_LSC: u32 = 0x0010_0000;
pub const EICR_TS: u32 = 0x0080_0000;
pub const EICR_GPI_SDP0_8259X: u32 = 0x0100_0000;
pub const EICR_GPI_SDP1_8259X: u32 = 0x0200_0000;
pub const EICR_GPI_SDP2_8259X: u32 = 0x0400_0000;
pub const EICR_ECC: u32 = 0x1000_0000;
pub const EICR_OTHER: u32 = 0x8000_0000;
/// The causes this module handles and acknowledges. Mailbox and
/// Flow Director causes belong to their own (polled) subsystems and
/// are left latched for them.
pub const EICR_LINK_CAUSES: u32 =
    EICR_LSC | EICR_TS | EICR_GPI_SDP0_8259X | EICR_GPI_SDP1_8259X | EICR_GPI_SDP2_8259X | EICR_ECC;
pub const GPIE_SDP0_GPIEN_8259X: u32 = 0x0000_0001;
pub const GPIE_SDP1_GPIEN_8259X: u32 = 0x0000_0002;
pub const GPIE_SDP2_GPIEN_8259X: u32 = 0x0000_0004;
pub const GPIE_MSIX_MODE: u32 = 0x0000_0010;
pub const GPIE_OCD: u32 = 0x0000_0020;
pub const GPIE_EIAME: u32 = 0x4000_0000;
pub const GPIE_PBA_SUPPORT: u32 = 0x8000_0000;

// PCIe configuration space (fixed offsets on 82599 / X540).
pub const PCI_DEVICE_STATUS: u16 = 0xAA;
pub const PCI_DEVICE_STATUS_TRANSACTION_PENDING: u16 = 0x0020;
pub const PCI_DEVICE_CONTROL2: u16 = 0xC8;
pub const PCIDEVCTRL2_TIMEO_MASK: u16 = 0xF;
pub const PCIDEVCTRL2_50_100US: u16 = 0x1;
pub const PCIDEVCTRL2_1_2MS: u16 = 0x2;
pub const PCIDEVCTRL2_65_130MS: u16 = 0x6;
pub const PCIDEVCTRL2_260_520MS: u16 = 0x9;
pub const PCIDEVCTRL2_1_2S: u16 = 0xA;
pub const PCIDEVCTRL2_4_8S: u16 = 0xD;
pub const PCIDEVCTRL2_17_34S: u16 = 0xE;

pub const AUTOC_KX4_SUPP: u32 = 0x8000_0000;
pub const AUTOC_KX_SUPP: u32 = 0x4000_0000;
pub const AUTOC_KX4_KX_SUPP_MASK: u32 = 0xC000_0000;
pub const AUTOC_KR_SUPP: u32 = 0x0001_0000;
pub const AUTOC_AN_RESTART: u32 = 0x0000_1000;
pub const AUTOC_LMS_SHIFT: u32 = 13;
pub const AUTOC_LMS_MASK: u32 = 0x7 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_1G_LINK_NO_AN: u32 = 0x0 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_10G_LINK_NO_AN: u32 = 0x1 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_1G_AN: u32 = 0x2 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_10G_SERIAL: u32 = 0x3 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_KX4_KX_KR: u32 = 0x4 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_SGMII_1G_100M: u32 = 0x5 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_KX4_KX_KR_1G_AN: u32 = 0x6 << AUTOC_LMS_SHIFT;
pub const AUTOC_LMS_KX4_KX_KR_SGMII: u32 = 0x7 << AUTOC_LMS_SHIFT;
pub const AUTOC_1G_PMA_PMD_MASK: u32 = 0x0000_0200;
pub const AUTOC_1G_SFI: u32 = 0;
pub const AUTOC2_UPPER_MASK: u32 = 0xFFFF_0000;
pub const AUTOC2_10G_SERIAL_PMA_PMD_MASK: u32 = 0x0003_0000;
pub const AUTOC2_10G_SFI: u32 = 2 << 16;
pub const AUTOC2_LINK_DISABLE_MASK: u32 = 0x7000_0000;
pub const AUTOC2_LINK_DISABLE_ON_D3: u32 = 0x5000_0000;
pub const ANLP1_AN_STATE_MASK: u32 = 0x000F_0000;
pub const LINKS_KX_AN_COMP: u32 = 0x8000_0000;

/// X540 RX packet buffer 0 (KiB), written after every reset
/// (`ixgbe_reset_hw_X540`).
pub const X540_RX_PB_KB: u32 = 384;
pub const RXPBSIZE_SHIFT: u32 = 10;

/// Polling budget for CTRL.GIO_DIS / STATUS.GIO, in 100 µs steps
/// (Linux `IXGBE_PCI_PRIMARY_DISABLE_TIMEOUT`).
pub const PCI_PRIMARY_DISABLE_TIMEOUT: u32 = 800;
/// KX/KR autoneg wait, in 100 ms steps (`IXGBE_AUTO_NEG_TIME`).
pub const AUTO_NEG_TIME: u32 = 45;
/// SmartSpeed attempts at the full advertisement before KR is
/// dropped (`IXGBE_SMARTSPEED_MAX_RETRIES`).
pub const SMARTSPEED_MAX_RETRIES: u32 = 3;

// EEPROM words (Linux ixgbe_type.h).
pub const EEPROM_FW_PTR: u16 = 0x0F;
/// EEPROM control word 2, and "core clock disable" in it.
pub const EEPROM_CTRL_2: u16 = 1;
pub const EEPROM_CCD_BIT: u16 = 2;
pub const EEPROM_FW_LESM_PARAMETERS_PTR: u16 = 0x2;
pub const EEPROM_FW_LESM_STATE_1: u16 = 0x1;
pub const EEPROM_FW_LESM_STATE_ENABLED: u16 = 0x8000;
pub const DEVICE_CAPS_ALLOW_ANY_SFP: u16 = 0x1;
pub const DEVICE_CAPS_NO_CROSSTALK_WR: u16 = 1 << 7;

// Link speeds (Linux `ixgbe_link_speed` bit values).
pub const SPEED_100_FULL: u32 = 0x0008;
pub const SPEED_1GB_FULL: u32 = 0x0020;
pub const SPEED_10GB_FULL: u32 = 0x0080;

// ── Delays ─────────────────────────────────────────────────────────

/// Delay source for the link code. `udelay` is a short busy wait
/// (I2C/MDIO bit timing, Linux `udelay`); `msleep` is the
/// millisecond wait Linux sleeps for (`msleep`/`usleep_range`).
pub trait Delay {
    fn udelay(&mut self, us: u32);
    fn msleep(&mut self, ms: u32) -> impl Future<Output = ()> + Send;
}

/// Busy-wait `us` microseconds. Plain spin: the bit-banged I2C and
/// MDIO paths call this hundreds of times per byte, so it must not
/// run the sleep pumps every call.
fn spin_us(us: u32) {
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(u64::from(us) * 1_000));
}

/// Delays for synchronous callers (probe, recover): `msleep`
/// busy-waits — ticking the sleep pumps — and returns a ready
/// future, so an async link function driven by [`run_sync`]
/// completes in one poll.
#[derive(Debug, Default)]
pub struct BusyDelay;

impl Delay for BusyDelay {
    fn udelay(&mut self, us: u32) {
        spin_us(us);
    }
    fn msleep(&mut self, ms: u32) -> impl Future<Output = ()> + Send {
        let _ = narf_scheduler::responsive_spin_until(
            || false,
            narf_time::Deadline::after_ms(u64::from(ms)),
        );
        core::future::ready(())
    }
}

/// Delays for the link task: `msleep` yields to the executor.
#[derive(Debug, Default)]
pub struct AsyncDelay;

impl Delay for AsyncDelay {
    fn udelay(&mut self, us: u32) {
        spin_us(us);
    }
    fn msleep(&mut self, ms: u32) -> impl Future<Output = ()> + Send {
        narf_time::sleep_ms(u64::from(ms))
    }
}

/// Drive `fut` to completion on the calling thread. Only for
/// futures whose every await is a [`BusyDelay`] (always-ready)
/// sleep: they finish on the first poll. Anything else spins.
#[inline(never)]
pub fn run_sync<F: Future>(fut: F) -> F::Output {
    // Type-erased poll (#4035): pin!(fut) inlined the reset/link
    // state machine into every caller.
    // Both builds have an allocator (built-in: the kernel heap;
    // module: `narf-module-rt`'s `KernelHeap` over `narf_kmalloc`),
    // so both box the future the same way.
    let mut fut: core::pin::Pin<alloc::boxed::Box<dyn Future<Output = F::Output>>> =
        alloc::boxed::Box::pin(fut);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        core::hint::spin_loop();
    }
}

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// CTRL.RST/LNK_RST never self-cleared.
    ResetTimeout,
    /// EERD.DONE never set.
    Eeprom,
    /// A SW/FW semaphore was not granted.
    SemaphoreBusy,
    /// The AN state machine never left state 0 after a pipeline
    /// reset (Linux `-EIO` from `ixgbe_reset_pipeline_82599`).
    PipelineReset,
    /// KX/KR autoneg did not complete in `AUTO_NEG_TIME`.
    AutonegIncomplete,
    /// No requested speed is supported (Linux `-EINVAL`).
    NoSpeed,
    /// AUTOC holds a link mode this driver does not decode.
    BadLinkMode,
    /// No SFP+ module in the cage (Linux `-ENOENT`).
    SfpNotPresent,
    /// The module or its EEPROM init sequence is not supported
    /// (Linux `-EOPNOTSUPP`).
    SfpUnsupported,
    /// The NVM's SFP+ init-sequence table is missing or unreadable.
    SfpInitTable,
    /// An I2C transfer to the module failed (no ACK, stuck bus).
    I2c,
    /// An MDIO command never completed.
    Mdio,
    /// No PHY answered on the MDIO bus.
    NoPhy,
    /// The PHY's reset bit never self-cleared.
    PhyReset,
    /// The PCIe block kept transactions pending after the primary
    /// disable (Linux `-EIO` from `ixgbe_disable_pcie_primary`).
    PciePending,
    /// The QSFP+ I2C bus owner never granted the bus.
    I2cBusBusy,
    /// A flow-control mode or watermark the hardware cannot take.
    FlowControl,
}

impl LinkError {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkError::ResetTimeout => "reset did not complete",
            LinkError::Eeprom => "eeprom read timed out",
            LinkError::SemaphoreBusy => "sw/fw semaphore not granted",
            LinkError::PipelineReset => "pipeline reset: autoneg stayed in state 0",
            LinkError::AutonegIncomplete => "autoneg did not complete",
            LinkError::NoSpeed => "no supported link speed requested",
            LinkError::BadLinkMode => "unknown AUTOC link mode",
            LinkError::SfpNotPresent => "no SFP+ module present",
            LinkError::SfpUnsupported => "SFP+ module not supported",
            LinkError::SfpInitTable => "SFP+ init sequence table unreadable",
            LinkError::I2c => "SFP+ I2C transfer failed",
            LinkError::Mdio => "MDIO command did not complete",
            LinkError::NoPhy => "no PHY found on MDIO",
            LinkError::PhyReset => "PHY reset did not complete",
            LinkError::PciePending => "PCIe transactions still pending after primary disable",
            LinkError::I2cBusBusy => "QSFP+ I2C bus not granted",
            LinkError::FlowControl => "invalid flow-control configuration",
        }
    }
}

// ── MAC family / media ─────────────────────────────────────────────

/// MAC family (Linux `ixgbe_mac_type`) for the parts this module
/// drives. Everything else in the match table is `Other`, and keeps
/// the pre-existing generic reset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MacKind {
    Mac82599,
    X540,
    Other,
}

/// Linux `ixgbe_pci_tbl` `board_82599` / `board_X540` membership.
pub fn mac_kind(did: u16) -> MacKind {
    match did {
        IXGBE_DEV_82599_KX4
        | IXGBE_DEV_82599_COMBO_BACKPLANE
        | IXGBE_DEV_82599_CX4
        | IXGBE_DEV_82599EB
        | IXGBE_DEV_82599_XAUI_LOM
        | IXGBE_DEV_82599_SFP_EM
        | IXGBE_DEV_82599_KX4_MEZZ
        | IXGBE_DEV_82599_KR
        | IXGBE_DEV_82599_T3_LOM
        | IXGBE_DEV_82599_SFP_FCOE
        | IXGBE_DEV_82599_BACKPLANE_FCOE
        | IXGBE_DEV_82599_SFP_SF_QP
        | IXGBE_DEV_82599_SFP_SF2
        | IXGBE_DEV_82599_LS
        | IXGBE_DEV_82599EN_SFP
        | IXGBE_DEV_82599_QSFP_SF_QP => MacKind::Mac82599,
        IXGBE_DEV_X540 | IXGBE_DEV_X540_T1 => MacKind::X540,
        _ => MacKind::Other,
    }
}

/// Physical medium (Linux `ixgbe_media_type`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MediaType {
    /// SFP+ cage (`ixgbe_media_type_fiber`).
    Fiber,
    /// QSFP+ cage (`ixgbe_media_type_fiber_qsfp`).
    FiberQsfp,
    /// Fixed-optics "LS" part (`ixgbe_media_type_fiber_lco`).
    FiberLco,
    /// KX/KX4/KR/XAUI backplane.
    Backplane,
    Cx4,
    /// Copper PHY: X540's internal PHY, 82599 T3 LOM's TN1010.
    Copper,
    Unknown,
}

/// Linux `ixgbe_get_media_type_82599` / `ixgbe_get_media_type_X540`.
pub fn media_type(did: u16) -> MediaType {
    match did {
        IXGBE_DEV_82599_KX4
        | IXGBE_DEV_82599_KX4_MEZZ
        | IXGBE_DEV_82599_COMBO_BACKPLANE
        | IXGBE_DEV_82599_KR
        | IXGBE_DEV_82599_BACKPLANE_FCOE
        | IXGBE_DEV_82599_XAUI_LOM => MediaType::Backplane,
        IXGBE_DEV_82599EB
        | IXGBE_DEV_82599_SFP_FCOE
        | IXGBE_DEV_82599_SFP_EM
        | IXGBE_DEV_82599_SFP_SF2
        | IXGBE_DEV_82599_SFP_SF_QP
        | IXGBE_DEV_82599EN_SFP => MediaType::Fiber,
        IXGBE_DEV_82599_CX4 => MediaType::Cx4,
        IXGBE_DEV_82599_T3_LOM | IXGBE_DEV_X540 | IXGBE_DEV_X540_T1 => MediaType::Copper,
        IXGBE_DEV_82599_LS => MediaType::FiberLco,
        IXGBE_DEV_82599_QSFP_SF_QP => MediaType::FiberQsfp,
        _ => MediaType::Unknown,
    }
}

// ── State ──────────────────────────────────────────────────────────

/// Per-port facts fixed at probe (plus the AUTOC values saved on
/// the first reset). Copied out by every reset/link path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MacInfo {
    pub did: u16,
    pub kind: MacKind,
    pub media: MediaType,
    pub lan_id: u8,
    /// AUTOC/AUTOC2 as the first reset left them (EEPROM defaults);
    /// later resets restore them (`orig_autoc`, `orig_autoc2`).
    pub orig_autoc: u32,
    pub orig_autoc2: u32,
    pub orig_stored: bool,
    /// LESM firmware owns AUTOC writes: hold MAC_CSR_SM around them.
    pub lesm: bool,
    /// SFP+ fiber without manageability: the driver owns the laser.
    pub laser_ctl: bool,
    /// Filter spurious link-up from crosstalk on an empty cage.
    pub crosstalk_fix: bool,
    /// NVM DEVICE_CAPS lets any vendor's optics through.
    pub allow_any_sfp: bool,
    /// The QSFP+ module's I2C bus is shared and arbitrated on ESDP
    /// SDP0 (request) / SDP1 (grant) (`qsfp_shared_i2c_bus`).
    pub qsfp_shared_i2c: bool,
    /// A thermal sensor reports overheating (82599 T3 LOM's TN1010
    /// on SDP0, X540 with FWSM.TS_ENABLED on EICR.TS;
    /// `IXGBE_FLAG2_TEMP_SENSOR_CAPABLE`).
    pub temp_sensor: bool,
    /// The board wakes on LAN, so a reset keeps the link mode WoL is
    /// armed in (`hw->wol_enabled`).
    pub wol_enabled: bool,
}

impl MacInfo {
    pub fn new(did: u16, lan_id: u8) -> Self {
        Self {
            did,
            kind: mac_kind(did),
            media: media_type(did),
            lan_id,
            orig_autoc: 0,
            orig_autoc2: 0,
            orig_stored: false,
            lesm: false,
            laser_ctl: false,
            crosstalk_fix: false,
            allow_any_sfp: false,
            qsfp_shared_i2c: did == IXGBE_DEV_82599_QSFP_SF_QP,
            temp_sensor: false,
            wol_enabled: false,
        }
    }

    /// Linux `ixgbe_is_sfp` for the parts here.
    pub fn is_sfp(&self) -> bool {
        self.kind == MacKind::Mac82599
            && matches!(self.media, MediaType::Fiber | MediaType::FiberQsfp)
    }

    /// The PHY semaphore for this port (`phy_semaphore_mask`).
    pub fn phy_semaphore(&self) -> u32 {
        if self.lan_id != 0 {
            hic::GSSR_PHY1_SM
        } else {
            hic::GSSR_PHY0_SM
        }
    }
}

/// Link-service state, owned by the link task.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinkState {
    /// The configured module, once identified and set up.
    pub sfp: Option<sfp::SfpModule>,
    /// Last module rejected as unsupported (logged once).
    pub sfp_rejected: Option<sfp::SfpModule>,
    /// Run `setup_sfp` on the next identified module
    /// (`IXGBE_FLAG2_SFP_NEEDS_RESET`).
    pub sfp_needs_reset: bool,
    /// Run the link setup (`IXGBE_FLAG_NEED_LINK_CONFIG`).
    pub need_link_config: bool,
    /// Flap the laser on the next multispeed setup (`autotry_restart`).
    pub autotry_restart: bool,
    pub laser_on: bool,
    /// The copper PHY, once found.
    pub phy: Option<phy::PhyInfo>,
    /// Requested speeds (`autoneg_advertised`); 0 = everything the
    /// link can do.
    pub advertised: u32,
    /// Service ticks since start.
    pub tick: u32,
    /// Earliest tick for the next SFP+ identify or link-config retry
    /// (Linux `sfp_poll_time`).
    pub next_poll: u32,
    /// Last setup failure reported, so a retry loop logs it once.
    pub last_error: Option<LinkError>,
    pub link_up: bool,
    pub link_speed: u32,
    /// SmartSpeed dropped KR from the backplane advertisement
    /// (`smart_speed_active`).
    pub smart_speed_active: bool,
    /// An LSC arrived and LSC stays masked until link comes up or
    /// [`TRY_LINK_TIMEOUT_TICKS`] pass (`IXGBE_FLAG_NEED_LINK_UPDATE`,
    /// `link_check_timeout`).
    pub need_link_update: bool,
    pub lsc_tick: u32,
    /// Link flow control (`hw->fc`).
    pub fc: fc::FcConfig,
    /// `fc_enable` ran for the current link-up.
    pub fc_applied: bool,
}

impl LinkState {
    pub fn new(info: &MacInfo) -> Self {
        let mut s = Self {
            sfp: None,
            sfp_rejected: None,
            sfp_needs_reset: false,
            need_link_config: false,
            autotry_restart: true,
            laser_on: false,
            phy: None,
            advertised: 0,
            tick: 0,
            next_poll: 0,
            last_error: None,
            link_up: false,
            link_speed: 0,
            smart_speed_active: false,
            need_link_update: false,
            lsc_tick: 0,
            fc: fc::FcConfig::new(info),
            fc_applied: false,
        };
        s.relink(info);
        s
    }

    /// Record a setup failure; returns the event only when it differs
    /// from the last one reported.
    pub fn note_error(&mut self, e: LinkError) -> Option<LinkEvent> {
        if self.last_error == Some(e) {
            return None;
        }
        self.last_error = Some(e);
        Some(LinkEvent::SetupFailed(e))
    }

    /// Redo the link bring-up after a MAC reset: the reset put
    /// AUTOC, ESDP, and the SFP+ init sequence back to defaults.
    pub fn relink(&mut self, info: &MacInfo) {
        match info.kind {
            MacKind::Mac82599 | MacKind::X540 => {
                if info.is_sfp() {
                    self.sfp = None;
                    self.sfp_needs_reset = true;
                }
                self.need_link_config = !info.is_sfp();
                self.autotry_restart = true;
                self.laser_on = false;
                self.next_poll = self.tick;
                self.last_error = None;
                self.smart_speed_active = false;
                self.need_link_update = false;
                self.fc_applied = false;
            }
            MacKind::Other => {}
        }
    }
}

/// SFP+ poll period in service ticks (2 s at the link task's
/// 250 ms tick; Linux `IXGBE_SFP_POLL_JIFFIES`).
pub const SFP_POLL_TICKS: u32 = 8;
/// Link task tick.
pub const SERVICE_TICK_MS: u32 = 250;
/// How long LSC stays masked waiting for link after an LSC
/// (`IXGBE_TRY_LINK_TIMEOUT`, 4 s).
pub const TRY_LINK_TIMEOUT_TICKS: u32 = 16;

// ── EEPROM ─────────────────────────────────────────────────────────

/// One EERD word read (Linux `ixgbe_read_eerd_generic`): START,
/// poll DONE every 5 µs, 100000 attempts.
pub fn eeprom_read<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    addr: u16,
) -> Result<u16, LinkError> {
    bank.write32(REG_EERD, eerd_start(addr));
    for _ in 0..100_000u32 {
        let v = bank.read32(REG_EERD);
        if v & EERD_DONE != 0 {
            return Ok(eeprom_decode(v));
        }
        d.udelay(5);
    }
    Err(LinkError::Eeprom)
}

/// LESM firmware module enabled (`ixgbe_verify_lesm_fw_enabled_82599`).
pub fn lesm_fw_enabled<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> bool {
    let Ok(fw) = eeprom_read(bank, d, EEPROM_FW_PTR) else {
        return false;
    };
    if fw == 0 || fw == 0xFFFF {
        return false;
    }
    let Ok(lesm) = eeprom_read(bank, d, fw.wrapping_add(EEPROM_FW_LESM_PARAMETERS_PTR)) else {
        return false;
    };
    if lesm == 0 || lesm == 0xFFFF {
        return false;
    }
    match eeprom_read(bank, d, lesm.wrapping_add(EEPROM_FW_LESM_STATE_1)) {
        Ok(state) => state & EEPROM_FW_LESM_STATE_ENABLED != 0,
        Err(_) => false,
    }
}

// ── Manageability ──────────────────────────────────────────────────

/// Linux `ixgbe_mng_enabled`: pass-through FW, TCO receive on, and
/// the manageability clock running.
pub fn mng_enabled<B: RegBank>(bank: &mut B) -> bool {
    if bank.read32(REG_FWSM) & FWSM_MODE_MASK != FWSM_FW_MODE_PT {
        return false;
    }
    if bank.read32(REG_MANC) & MANC_RCV_TCO_EN == 0 {
        return false;
    }
    bank.read32(REG_FACTPS) & FACTPS_MNGCG == 0
}

/// Linux `ixgbe_mng_present`.
pub fn mng_present<B: RegBank>(bank: &mut B) -> bool {
    bank.read32(REG_FWSM) & FWSM_FW_MODE_PT != 0
}

/// Linux `ixgbe_check_reset_blocked`: manageability vetoes link
/// resets.
pub fn check_reset_blocked<B: RegBank>(bank: &mut B) -> bool {
    bank.read32(REG_MMNGC) & MMNGC_MNG_VETO != 0
}

/// Fill the probe-time facts for this port into `info` (which the
/// first reset already gave its saved AUTOC values). Reads NVM
/// words, so it runs after that reset.
#[inline(never)]
pub fn probe_info<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &mut MacInfo,
    device_caps: Option<u16>,
) {
    let caps = device_caps.unwrap_or(0);
    if info.kind == MacKind::Mac82599 {
        info.lesm = lesm_fw_enabled(bank, d);
        // `ixgbe_start_hw_generic` caches the crosstalk fix for 82599;
        // `ixgbe_need_crosstalk_fix` then limits it to SFP+ / QSFP+.
        info.crosstalk_fix = matches!(info.media, MediaType::Fiber | MediaType::FiberQsfp)
            && caps & DEVICE_CAPS_NO_CROSSTALK_WR == 0;
        // `ixgbe_init_mac_link_ops_82599`: laser ops for SFP+ fiber
        // (not QSFP+) without manageability.
        info.laser_ctl = info.media == MediaType::Fiber && !mng_enabled(bank);
    }
    // `ixgbe_sw_init`: the T3 LOM's PHY signals overtemp on SDP0;
    // X540 has an on-die sensor when the firmware enabled it.
    info.temp_sensor = match info.kind {
        MacKind::Mac82599 => info.did == IXGBE_DEV_82599_T3_LOM,
        MacKind::X540 => bank.read32(REG_FWSM) & FWSM_TS_ENABLED != 0,
        MacKind::Other => false,
    };
    info.allow_any_sfp = caps & DEVICE_CAPS_ALLOW_ANY_SFP != 0;
}

// ── SW/FW semaphore ────────────────────────────────────────────────

/// 82599 EEPROM semaphore (Linux `ixgbe_get_eeprom_semaphore`):
/// SWSM.SMBI (test-and-set on read), then SWSM.SWESMBI.
fn get_eeprom_semaphore<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> Result<(), LinkError> {
    let mut got = false;
    for _ in 0..2000u32 {
        if bank.read32(hic::REG_SWSM) & hic::SWSM_SMBI == 0 {
            got = true;
            break;
        }
        d.udelay(50);
    }
    if !got {
        release_eeprom_semaphore(bank);
        d.udelay(50);
        if bank.read32(hic::REG_SWSM) & hic::SWSM_SMBI != 0 {
            return Err(LinkError::SemaphoreBusy);
        }
    }
    for _ in 0..2000u32 {
        let swsm = bank.read32(hic::REG_SWSM);
        bank.write32(hic::REG_SWSM, swsm | hic::SWSM_SWESMBI);
        if bank.read32(hic::REG_SWSM) & hic::SWSM_SWESMBI != 0 {
            return Ok(());
        }
        d.udelay(50);
    }
    release_eeprom_semaphore(bank);
    Err(LinkError::SemaphoreBusy)
}

fn release_eeprom_semaphore<B: RegBank>(bank: &mut B) {
    let swsm = bank.read32(hic::REG_SWSM);
    bank.write32(hic::REG_SWSM, swsm & !(hic::SWSM_SWESMBI | hic::SWSM_SMBI));
    let _ = bank.read32(REG_STATUS);
}

/// 82599 SW/FW sync (Linux `ixgbe_acquire_swfw_sync`, the generic
/// variant `mac_ops_82599` uses; spec §13f's open remainder).
pub fn acquire_swfw_82599<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    mask: u32,
) -> Result<(), LinkError> {
    let swmask = mask;
    let fwmask = mask << 5;
    let mut gssr = 0;
    for _ in 0..200u32 {
        get_eeprom_semaphore(bank, d)?;
        gssr = bank.read32(hic::REG_SWFW_SYNC);
        if gssr & (fwmask | swmask) == 0 {
            bank.write32(hic::REG_SWFW_SYNC, gssr | swmask);
            release_eeprom_semaphore(bank);
            return Ok(());
        }
        release_eeprom_semaphore(bank);
        d.udelay(5_000);
    }
    // Expired: clear the bits holding the lock (Linux does this
    // and still reports busy).
    if gssr & (fwmask | swmask) != 0 {
        release_swfw_82599(bank, d, gssr & (fwmask | swmask));
    }
    d.udelay(5_000);
    Err(LinkError::SemaphoreBusy)
}

/// Linux `ixgbe_release_swfw_sync`.
pub fn release_swfw_82599<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, mask: u32) {
    let _ = get_eeprom_semaphore(bank, d);
    let gssr = bank.read32(hic::REG_SWFW_SYNC);
    bank.write32(hic::REG_SWFW_SYNC, gssr & !mask);
    release_eeprom_semaphore(bank);
}

/// Acquire `mask` with the variant this MAC family uses.
pub fn acquire_swfw<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    kind: MacKind,
    mask: u32,
) -> Result<(), LinkError> {
    match kind {
        MacKind::Mac82599 => acquire_swfw_82599(bank, d, mask),
        _ => hic::acquire_swfw_sync(
            bank,
            hic::REG_SWSM,
            hic::REG_SWFW_SYNC,
            mask,
            hic::SWFW_ACQUIRE_RETRIES,
        )
        .map_err(|_| LinkError::SemaphoreBusy),
    }
}

pub fn release_swfw<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, kind: MacKind, mask: u32) {
    match kind {
        MacKind::Mac82599 => release_swfw_82599(bank, d, mask),
        _ => hic::release_swfw_sync(bank, hic::REG_SWSM, hic::REG_SWFW_SYNC, mask),
    }
}

// ── Reset ──────────────────────────────────────────────────────────

/// PCI configuration-space reads the reset needs (Linux
/// `ixgbe_read_pci_cfg_word`). `None` means no answer: the function
/// fell off the bus (an all-ones read), or the caller has no config
/// access — either way there is nothing left to wait for.
pub trait PciCfg {
    fn read16(&mut self, offset: u16) -> Option<u16>;
}

/// No config-space access.
#[derive(Debug, Default)]
pub struct NoPciCfg;

impl PciCfg for NoPciCfg {
    fn read16(&mut self, _offset: u16) -> Option<u16> {
        None
    }
}

impl<C: PciCfg> PciCfg for Option<C> {
    fn read16(&mut self, offset: u16) -> Option<u16> {
        self.as_mut()?.read16(offset)
    }
}

/// Linux `ixgbe_pcie_timeout_poll`: 100 µs polls covering the PCIe
/// completion timeout the function is set to (Device Control 2),
/// plus 10%.
pub fn pcie_timeout_poll<C: PciCfg>(cfg: &mut C) -> u32 {
    let devctl2 = cfg.read16(PCI_DEVICE_CONTROL2).unwrap_or(0xFFFF) & PCIDEVCTRL2_TIMEO_MASK;
    let pollcnt = match devctl2 {
        PCIDEVCTRL2_65_130MS => 1300,
        PCIDEVCTRL2_260_520MS => 5200,
        PCIDEVCTRL2_1_2S => 20_000,
        PCIDEVCTRL2_4_8S => 80_000,
        PCIDEVCTRL2_17_34S => 34_000,
        // 50-100 µs, 1-2 ms, 16-32 ms (and the default): 80 ms minimum.
        _ => 800,
    };
    pollcnt * 11 / 10
}

/// Poll Device Status until no transaction is pending. True when
/// none is (or the function stopped answering).
fn wait_transactions_drained<C: PciCfg, D: Delay>(cfg: &mut C, d: &mut D) -> bool {
    let poll = pcie_timeout_poll(cfg);
    for _ in 0..poll {
        d.udelay(100);
        match cfg.read16(PCI_DEVICE_STATUS) {
            None | Some(0xFFFF) => return true,
            Some(v) if v & PCI_DEVICE_STATUS_TRANSACTION_PENDING == 0 => return true,
            Some(_) => {}
        }
    }
    false
}

/// Linux `ixgbe_disable_pcie_primary`. `Ok(true)` asks for a double
/// reset (GIO_DIS never latched, or primary requests never drained);
/// in that case the PCIe block must also stop reporting pending
/// transactions, or the reset is refused.
fn disable_pcie_primary<B: RegBank, D: Delay, C: PciCfg>(
    bank: &mut B,
    d: &mut D,
    cfg: &mut C,
) -> Result<bool, LinkError> {
    bank.write32(REG_CTRL, CTRL_GIO_DIS);
    let mut latched = false;
    for _ in 0..PCI_PRIMARY_DISABLE_TIMEOUT {
        if bank.read32(REG_CTRL) & CTRL_GIO_DIS != 0 {
            latched = true;
            break;
        }
        d.udelay(100);
    }
    if latched {
        if bank.read32(REG_STATUS) & STATUS_GIO == 0 {
            return Ok(false);
        }
        for _ in 0..PCI_PRIMARY_DISABLE_TIMEOUT {
            d.udelay(100);
            if bank.read32(REG_STATUS) & STATUS_GIO == 0 {
                return Ok(false);
            }
        }
    }
    // Two resets follow (datasheet 5.2.5.3.2 Primary Disable); first
    // the PCIe block must hold no transaction.
    if wait_transactions_drained(cfg, d) {
        Ok(true)
    } else {
        Err(LinkError::PciePending)
    }
}

/// Linux `ixgbe_stop_adapter_generic`: receiver off, interrupts
/// masked and cleared, every queue flushed, PCIe primary disabled.
/// Returns the double-reset request.
async fn stop_adapter<B: RegBank, D: Delay, C: PciCfg>(
    bank: &mut B,
    d: &mut D,
    cfg: &mut C,
) -> Result<bool, LinkError> {
    bank.clear_bits(REG_RXCTRL, RXCTRL_RXEN);
    bank.write32(REG_EIMC, 0xFFFF_FFFF);
    let _ = bank.read32(REG_EICR);
    for q in 0..MAX_TX_QUEUES {
        if let Some(t) = tx_queue_regs(q) {
            bank.write32(t.txdctl, TXDCTL_SWFLSH);
        }
    }
    for q in 0..MAX_RX_QUEUES {
        if let Some(r) = rx_queue_regs(q) {
            let v = bank.read32(r.rxdctl);
            bank.write32(r.rxdctl, (v & !RXDCTL_ENABLE) | RXDCTL_SWFLSH);
        }
    }
    let _ = bank.read32(REG_STATUS);
    d.msleep(2).await;
    disable_pcie_primary(bank, d, cfg)
}

/// Linux `ixgbe_get_completion_timeout`: how long a read of the host's memory
/// may take, in microseconds, 2 s at most.
fn completion_timeout_us<C: PciCfg>(cfg: &mut C) -> u32 {
    let devctl2 = cfg.read16(PCI_DEVICE_CONTROL2).unwrap_or(0) & PCIDEVCTRL2_TIMEO_MASK;
    match devctl2 {
        PCIDEVCTRL2_17_34S | PCIDEVCTRL2_4_8S | PCIDEVCTRL2_1_2S => 2_000_000,
        PCIDEVCTRL2_260_520MS => 520_000,
        PCIDEVCTRL2_65_130MS => 130_000,
        PCIDEVCTRL2_1_2MS => 2_000,
        PCIDEVCTRL2_50_100US => 100,
        _ => 32_000,
    }
}

/// Wait until every queue whose control register is in `queues` is off. The
/// waits grow (1, 3, 5 .. 19 times `step_us`) and take 100 times it in all.
async fn wait_queues_off<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    step_us: u32,
    queues: impl Iterator<Item = u64> + Clone,
) {
    for wait_us in (1..20).step_by(2).map(|turn| turn * step_us) {
        if wait_us < 1000 {
            d.udelay(wait_us);
        } else {
            d.msleep(wait_us.div_ceil(1000)).await;
        }
        if queues
            .clone()
            .all(|queue| bank.read32(queue) & XDCTL_ENABLE_PM == 0)
        {
            return;
        }
    }
}

/// The part of `ixgbe_down` before its reset: the receiver and its queues stop
/// (`ixgbe_disable_rx`), then the interrupts, the transmit queues and the DMA
/// engine (`ixgbe_irq_disable`, `ixgbe_disable_tx`). A queue that goes on is left
/// to the reset.
pub async fn stop_queues<B: RegBank, D: Delay, C: PciCfg>(
    bank: &mut B,
    d: &mut D,
    cfg: &mut C,
    queues: &QueueConfig,
) {
    let step_us = completion_timeout_us(cfg) / 100;
    let rx = (0..queues.num_rx).filter_map(rx_queue_regs);
    let rx = rx.map(|queue| queue.rxdctl);
    let tx = (0..queues.num_tx).filter_map(tx_queue_regs);
    let tx = tx.map(|queue| queue.txdctl);

    bank.clear_bits(REG_RXCTRL, RXCTRL_RXEN);
    for queue in rx.clone() {
        let v = bank.read32(queue);
        bank.write32(queue, (v & !RXDCTL_ENABLE) | RXDCTL_SWFLSH);
    }
    wait_queues_off(bank, d, step_us, rx).await;

    bank.write32(REG_EIMC, 0xFFFF_FFFF);
    let _ = bank.read32(REG_STATUS);

    for queue in tx.clone() {
        bank.write32(queue, TXDCTL_SWFLSH);
    }
    // Without a link the reset flushes what is left.
    if bank.read32(REG_LINKS) & LINKS_UP != 0 {
        wait_queues_off(bank, d, step_us, tx).await;
    }
    bank.clear_bits(REG_DMATXCTL, DMATXCTL_TE);
}

/// Linux `ixgbe_clear_tx_pending`, run before a double reset: hold
/// transmits in loopback, wait out the PCIe block, then flush the
/// transaction layer's buffers.
async fn clear_tx_pending<B: RegBank, D: Delay, C: PciCfg>(bank: &mut B, d: &mut D, cfg: &mut C) {
    let hlreg0 = bank.read32(REG_HLREG0);
    bank.write32(REG_HLREG0, hlreg0 | HLREG0_LPBK);
    let _ = bank.read32(REG_STATUS);
    d.msleep(3).await;
    let _ = wait_transactions_drained(cfg, d);
    let gcr_ext = bank.read32(REG_GCR_EXT);
    bank.write32(REG_GCR_EXT, gcr_ext | GCR_EXT_BUFFERS_CLEAR);
    let _ = bank.read32(REG_STATUS);
    d.udelay(20);
    bank.write32(REG_GCR_EXT, gcr_ext);
    bank.write32(REG_HLREG0, hlreg0);
}

/// Linux `ixgbe_init_phy_ops_82599` for the QSFP+ part: SDP0 is the
/// driver's output requesting the shared I2C bus, SDP1 the input
/// granting it.
pub fn init_qsfp_i2c_bus<B: RegBank>(bank: &mut B) {
    let mut esdp = bank.read32(REG_ESDP);
    esdp |= ESDP_SDP0_DIR;
    esdp &= !(ESDP_SDP1_DIR | ESDP_SDP0 | ESDP_SDP0_NATIVE | ESDP_SDP1_NATIVE);
    bank.write32(REG_ESDP, esdp);
    let _ = bank.read32(REG_STATUS);
}

/// Wait up to 100 ms for CTRL.RST/LNK_RST to self-clear.
async fn wait_reset_clear<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> bool {
    for _ in 0..100u32 {
        if bank.read32(REG_CTRL) & CTRL_RST_MASK == 0 {
            return true;
        }
        d.msleep(1).await;
    }
    bank.read32(REG_CTRL) & CTRL_RST_MASK == 0
}

/// What a reset needs from the caller's state.
#[derive(Copy, Clone, Debug, Default)]
pub struct ResetArgs {
    /// The configured module is dual-rate (the saved LMS is kept
    /// when manageability firmware runs the link).
    pub multispeed: bool,
    /// The copper PHY, when already found; the reset looks for it
    /// otherwise.
    pub phy: Option<phy::PhyInfo>,
    /// Reset the PHY even when it reports overtemp (probe only;
    /// Linux `reset_if_overtemp`).
    pub reset_if_overtemp: bool,
}

/// [`reset_mac_with`] without config-space access or a known PHY.
pub async fn reset_mac<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &mut MacInfo,
    multispeed: bool,
) -> Result<(), LinkError> {
    let args = ResetArgs {
        multispeed,
        ..ResetArgs::default()
    };
    reset_mac_with(bank, d, &mut NoPciCfg, info, args).await
}

/// Reset the MAC (Linux `ixgbe_reset_hw_82599` / `ixgbe_reset_hw_X540`;
/// `Other` keeps the pre-existing LRST|RST + 10 ms sequence). An
/// 82599 with link up gets CTRL.RST, not LNK_RST, so a PHY that
/// manageability is using is not reset. Before the MAC reset, the
/// 82599 re-arms the QSFP+ bus arbitration and resets an external
/// copper PHY (`ixgbe_reset_phy_generic`; the TN1010 on T3 LOM).
/// SFP+ modules are identified and set up by the link service after
/// the reset, not inside it.
pub async fn reset_mac_with<B: RegBank, D: Delay, C: PciCfg>(
    bank: &mut B,
    d: &mut D,
    cfg: &mut C,
    info: &mut MacInfo,
    args: ResetArgs,
) -> Result<(), LinkError> {
    if info.kind == MacKind::Other {
        bank.write32(REG_CTRL, CTRL_RST_MASK);
        if !wait_reset_clear(bank, d).await {
            return Err(LinkError::ResetTimeout);
        }
        d.msleep(10).await;
        return Ok(());
    }
    let mut double_reset = stop_adapter(bank, d, cfg).await?;
    if double_reset {
        clear_tx_pending(bank, d, cfg).await;
    }
    if info.kind == MacKind::Mac82599 {
        if info.qsfp_shared_i2c {
            init_qsfp_i2c_bus(bank);
        }
        if info.media == MediaType::Copper {
            let found = match args.phy {
                Some(p) => Some(p),
                None => phy::identify(bank, d, info).ok(),
            };
            if let Some(p) = found {
                // Linux ignores the result: a PHY still in reset is
                // found again by the link service.
                let _ = phy::reset(bank, d, info, &p, args.reset_if_overtemp).await;
            }
        }
    }
    let multispeed = args.multispeed;
    let curr_lms = bank.read32(REG_AUTOC) & AUTOC_LMS_MASK;
    loop {
        let mut ctrl = match info.kind {
            MacKind::Mac82599 if bank.read32(REG_LINKS) & LINKS_UP == 0 => CTRL_LNK_RST,
            _ => CTRL_RST,
        };
        let phy_sem = info.phy_semaphore();
        let locked = if info.kind == MacKind::X540 {
            acquire_swfw(bank, d, info.kind, phy_sem)?;
            true
        } else {
            false
        };
        ctrl |= bank.read32(REG_CTRL);
        bank.write32(REG_CTRL, ctrl);
        let _ = bank.read32(REG_STATUS);
        if locked {
            release_swfw(bank, d, info.kind, phy_sem);
        }
        d.msleep(1).await;
        if !wait_reset_clear(bank, d).await {
            return Err(LinkError::ResetTimeout);
        }
        d.msleep(if info.kind == MacKind::X540 { 100 } else { 50 })
            .await;
        if double_reset {
            double_reset = false;
            continue;
        }
        break;
    }
    match info.kind {
        MacKind::Mac82599 => {
            // A failed restore (semaphore busy, AN never left state 0)
            // is not a failed reset: Linux's `ixgbe_reset` logs it and
            // carries on, and AUTOC then holds the NVM defaults the
            // first reset saved anyway. The link setup rewrites AUTOC.
            let _ = restore_autoc(bank, d, info, curr_lms, multispeed).await;
            Ok(())
        }
        MacKind::X540 => {
            bank.write32(REG_RXPBSIZE0, X540_RX_PB_KB << RXPBSIZE_SHIFT);
            Ok(())
        }
        MacKind::Other => Ok(()),
    }
}

/// The AUTOC/AUTOC2 tail of `ixgbe_reset_hw_82599`: re-enable a
/// link the NVM disabled, save the first reset's values, restore
/// them after later resets.
async fn restore_autoc<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &mut MacInfo,
    curr_lms: u32,
    multispeed: bool,
) -> Result<(), LinkError> {
    let autoc = bank.read32(REG_AUTOC);
    let mut autoc2 = bank.read32(REG_AUTOC2);
    if autoc2 & AUTOC2_LINK_DISABLE_MASK != 0 {
        autoc2 &= !AUTOC2_LINK_DISABLE_MASK;
        bank.write32(REG_AUTOC2, autoc2);
        let _ = bank.read32(REG_STATUS);
    }
    if !info.orig_stored {
        info.orig_autoc = autoc;
        info.orig_autoc2 = autoc2;
        info.orig_stored = true;
        return Ok(());
    }
    // Multispeed fiber under manageability FW keeps the LMS it had
    // before the reset (the FW will not autotry without the driver);
    // so does a port that wakes on LAN.
    if (multispeed && mng_enabled(bank)) || info.wol_enabled {
        info.orig_autoc = (info.orig_autoc & !AUTOC_LMS_MASK) | curr_lms;
    }
    if autoc != info.orig_autoc {
        prot_autoc_write(bank, d, info, info.orig_autoc).await?;
    }
    if autoc2 & AUTOC2_UPPER_MASK != info.orig_autoc2 & AUTOC2_UPPER_MASK {
        autoc2 = (autoc2 & !AUTOC2_UPPER_MASK) | (info.orig_autoc2 & AUTOC2_UPPER_MASK);
        bank.write32(REG_AUTOC2, autoc2);
    }
    Ok(())
}

// ── Datapath enables ───────────────────────────────────────────────

/// MAC-wide datapath setup that must precede the queue enables
/// (Linux `ixgbe_setup_rdrxctl`, `ixgbe_set_rx_buffer_len`,
/// `ixgbe_configure_tx`). Without DMATXCTL.TE the 82599/X540 never
/// fetches a TX descriptor; without RSCACKC/FCOE_WRFIX/CRCSTRIP the
/// RX DMA runs outside the configuration the hardware requires.
/// Every MAC this driver binds is 82599-or-newer, where Linux does
/// the same.
#[inline(never)]
pub fn init_datapath<B: RegBank>(bank: &mut B) {
    let rscdbu = bank.read32(REG_RSCDBU);
    bank.write32(REG_RSCDBU, rscdbu | RSCDBU_RSCACKDIS);
    let mut rdrxctl = bank.read32(REG_RDRXCTL);
    rdrxctl &= !RDRXCTL_RSCFRSTSIZE;
    rdrxctl |= RDRXCTL_RSCACKC | RDRXCTL_FCOE_WRFIX | RDRXCTL_CRCSTRIP;
    bank.write32(REG_RDRXCTL, rdrxctl);
    // MAXFRS holds the frame limit; JUMBOEN lets it exceed 1518.
    let hlreg0 = bank.read32(REG_HLREG0);
    bank.write32(REG_HLREG0, hlreg0 | HLREG0_JUMBOEN);
    let dmatxctl = bank.read32(REG_DMATXCTL);
    bank.write32(REG_DMATXCTL, dmatxctl | DMATXCTL_TE);
}

/// Enable an RX queue, wait (10 ms at most) for the enable to read
/// back, then give the device descriptors up to `tail`: the 82599 /
/// X540 queue-enable order (Linux `ixgbe_configure_rx_ring` →
/// `ixgbe_rx_desc_queue_enable` → `ixgbe_alloc_rx_buffers`). Returns
/// whether the enable latched.
pub fn enable_rx_queue<B: RegBank>(bank: &mut B, rx: &RxQueueRegs, tail: u32) -> bool {
    bank.set_bits(rx.rxdctl, RXDCTL_ENABLE);
    let latched = {
        let bank = &*bank;
        narf_scheduler::responsive_spin_until(
            || bank.read32(rx.rxdctl) & RXDCTL_ENABLE != 0,
            narf_time::Deadline::after_ms(10),
        )
    };
    bank.write32(rx.rdt, tail);
    latched
}

/// Linux `ixgbe_disable_rx_buff_generic`: stop the security RX path
/// and wait (40 ms at most) for it to drain.
pub fn disable_rx_buff<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    let v = bank.read32(REG_SECRXCTRL);
    bank.write32(REG_SECRXCTRL, v | SECRXCTRL_RX_DIS);
    for _ in 0..40u32 {
        if bank.read32(REG_SECRXSTAT) & SECRXSTAT_SECRX_RDY != 0 {
            break;
        }
        d.udelay(1_000);
    }
}

pub fn enable_rx_buff<B: RegBank>(bank: &mut B) {
    let v = bank.read32(REG_SECRXCTRL);
    bank.write32(REG_SECRXCTRL, v & !SECRXCTRL_RX_DIS);
    let _ = bank.read32(REG_STATUS);
}

/// Set RXCTRL.RXEN. On 82599 the security block is drained around
/// it: traffic arriving as RX turns on can hang the RX DMA unit
/// otherwise (`ixgbe_enable_rx_dma_82599` erratum note).
pub fn enable_rx_dma<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, kind: MacKind) {
    if kind == MacKind::Mac82599 {
        disable_rx_buff(bank, d);
    }
    let rxctrl = bank.read32(REG_RXCTRL);
    bank.write32(REG_RXCTRL, rxctrl | RXCTRL_RXEN);
    if kind == MacKind::Mac82599 {
        enable_rx_buff(bank);
    }
}

// ── 82599 MAC link ─────────────────────────────────────────────────

/// Linux `ixgbe_reset_pipeline_82599`: restart AN with LMS[2]
/// toggled so the whole pipeline resets, wait for the AN state
/// machine to leave state 0, then write the real AUTOC back.
/// Caller holds MAC_CSR_SM when LESM is on.
pub async fn reset_pipeline<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
) -> Result<(), LinkError> {
    let autoc2 = bank.read32(REG_AUTOC2);
    if autoc2 & AUTOC2_LINK_DISABLE_MASK != 0 {
        bank.write32(REG_AUTOC2, autoc2 & !AUTOC2_LINK_DISABLE_MASK);
        let _ = bank.read32(REG_STATUS);
    }
    let autoc = bank.read32(REG_AUTOC) | AUTOC_AN_RESTART;
    bank.write32(REG_AUTOC, autoc ^ (0x4 << AUTOC_LMS_SHIFT));
    let mut anlp1 = 0;
    for _ in 0..10u32 {
        d.msleep(4).await;
        anlp1 = bank.read32(REG_ANLP1);
        if anlp1 & ANLP1_AN_STATE_MASK != 0 {
            break;
        }
    }
    let r = if anlp1 & ANLP1_AN_STATE_MASK == 0 {
        Err(LinkError::PipelineReset)
    } else {
        Ok(())
    };
    bank.write32(REG_AUTOC, autoc);
    let _ = bank.read32(REG_STATUS);
    r
}

/// Linux `prot_autoc_write_82599`: AUTOC write + pipeline reset,
/// under MAC_CSR_SM when LESM firmware is present; skipped when
/// manageability vetoes link resets.
pub async fn prot_autoc_write<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    autoc: u32,
) -> Result<(), LinkError> {
    if check_reset_blocked(bank) {
        return Ok(());
    }
    if info.lesm {
        acquire_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM)?;
    }
    bank.write32(REG_AUTOC, autoc);
    let r = reset_pipeline(bank, d).await;
    if info.lesm {
        release_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM);
    }
    r
}

/// `prot_autoc_read_82599` + `prot_autoc_write_82599` as one
/// read-modify-write: AUTOC is read and written under MAC_CSR_SM
/// when LESM is on, then the pipeline is reset.
pub async fn prot_autoc_rmw<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    f: impl FnOnce(u32) -> u32,
) -> Result<(), LinkError> {
    if info.lesm {
        acquire_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM)?;
    }
    let autoc = bank.read32(REG_AUTOC);
    let r = if check_reset_blocked(bank) {
        Ok(())
    } else {
        bank.write32(REG_AUTOC, f(autoc));
        reset_pipeline(bank, d).await
    };
    if info.lesm {
        release_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM);
    }
    r
}

/// Linux `ixgbe_get_link_capabilities_82599`: (speeds, autoneg).
pub fn link_capabilities_82599<B: RegBank>(
    bank: &mut B,
    info: &MacInfo,
    module: Option<&sfp::SfpModule>,
) -> Result<(u32, bool), LinkError> {
    if let Some(m) = module {
        match m.ty {
            sfp::SfpType::Cu1g | sfp::SfpType::Lx1g | sfp::SfpType::Sx1g | sfp::SfpType::Bx1g => {
                return Ok((SPEED_1GB_FULL, true));
            }
            sfp::SfpType::Bx10g => return Ok((SPEED_10GB_FULL, false)),
            _ => {}
        }
    }
    let autoc = if info.orig_stored {
        info.orig_autoc
    } else {
        bank.read32(REG_AUTOC)
    };
    let (mut speed, mut autoneg) = match autoc & AUTOC_LMS_MASK {
        AUTOC_LMS_1G_LINK_NO_AN => (SPEED_1GB_FULL, false),
        AUTOC_LMS_10G_LINK_NO_AN => (SPEED_10GB_FULL, false),
        AUTOC_LMS_1G_AN => (SPEED_1GB_FULL, true),
        AUTOC_LMS_10G_SERIAL => (SPEED_10GB_FULL, false),
        AUTOC_LMS_KX4_KX_KR | AUTOC_LMS_KX4_KX_KR_1G_AN | AUTOC_LMS_KX4_KX_KR_SGMII => {
            let mut s = if autoc & AUTOC_LMS_MASK == AUTOC_LMS_KX4_KX_KR_SGMII {
                SPEED_100_FULL
            } else {
                0
            };
            if autoc & (AUTOC_KR_SUPP | AUTOC_KX4_SUPP) != 0 {
                s |= SPEED_10GB_FULL;
            }
            if autoc & AUTOC_KX_SUPP != 0 {
                s |= SPEED_1GB_FULL;
            }
            (s, true)
        }
        AUTOC_LMS_SGMII_1G_100M => (SPEED_1GB_FULL | SPEED_100_FULL, false),
        _ => return Err(LinkError::BadLinkMode),
    };
    if module.is_some_and(|m| m.multispeed) {
        speed |= SPEED_10GB_FULL | SPEED_1GB_FULL;
        // QSFP+ must not enable autoneg.
        autoneg = info.media != MediaType::FiberQsfp;
    }
    Ok((speed, autoneg))
}

/// Linux `ixgbe_setup_mac_link_82599`: pick the AUTOC link mode for
/// `speed` and restart the link if it changed. `smart_speed_active`
/// keeps KR out of a backplane advertisement.
pub async fn setup_mac_link_82599<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    module: Option<&sfp::SfpModule>,
    speed: u32,
    autoneg_wait: bool,
    smart_speed_active: bool,
) -> Result<(), LinkError> {
    let autoc2 = bank.read32(REG_AUTOC2);
    let current_autoc = bank.read32(REG_AUTOC);
    let mut autoc = current_autoc;
    let pma_pmd_10g_serial = autoc2 & AUTOC2_10G_SERIAL_PMA_PMD_MASK;
    let (caps, autoneg) = link_capabilities_82599(bank, info, module)?;
    let speed = speed & caps;
    if speed == 0 {
        return Err(LinkError::NoSpeed);
    }
    let orig_autoc = if info.orig_stored {
        info.orig_autoc
    } else {
        autoc
    };
    let link_mode = autoc & AUTOC_LMS_MASK;
    let pma_pmd_1g = autoc & AUTOC_1G_PMA_PMD_MASK;
    let kx_mode = matches!(
        link_mode,
        AUTOC_LMS_KX4_KX_KR | AUTOC_LMS_KX4_KX_KR_1G_AN | AUTOC_LMS_KX4_KX_KR_SGMII
    );
    if kx_mode {
        autoc &= !(AUTOC_KX4_KX_SUPP_MASK | AUTOC_KR_SUPP);
        if speed & SPEED_10GB_FULL != 0 {
            if orig_autoc & AUTOC_KX4_SUPP != 0 {
                autoc |= AUTOC_KX4_SUPP;
            }
            if orig_autoc & AUTOC_KR_SUPP != 0 && !smart_speed_active {
                autoc |= AUTOC_KR_SUPP;
            }
        }
        if speed & SPEED_1GB_FULL != 0 {
            autoc |= AUTOC_KX_SUPP;
        }
    } else if pma_pmd_1g == AUTOC_1G_SFI
        && (link_mode == AUTOC_LMS_1G_LINK_NO_AN || link_mode == AUTOC_LMS_1G_AN)
    {
        // 1G SFI -> 10G SFI.
        if speed == SPEED_10GB_FULL && pma_pmd_10g_serial == AUTOC2_10G_SFI {
            autoc = (autoc & !AUTOC_LMS_MASK) | AUTOC_LMS_10G_SERIAL;
        }
    } else if pma_pmd_10g_serial == AUTOC2_10G_SFI && link_mode == AUTOC_LMS_10G_SERIAL {
        // 10G SFI -> 1G SFI.
        if speed == SPEED_1GB_FULL && pma_pmd_1g == AUTOC_1G_SFI {
            autoc &= !AUTOC_LMS_MASK;
            autoc |= if autoneg {
                AUTOC_LMS_1G_AN
            } else {
                AUTOC_LMS_1G_LINK_NO_AN
            };
        }
    }
    if autoc == current_autoc {
        return Ok(());
    }
    prot_autoc_write(bank, d, info, autoc).await?;
    let mut status = Ok(());
    if autoneg_wait && kx_mode {
        status = wait_kx_an(bank, d).await;
    }
    // Let the initial link noise settle.
    d.msleep(50).await;
    status
}

async fn wait_kx_an<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> Result<(), LinkError> {
    for _ in 0..AUTO_NEG_TIME {
        if bank.read32(REG_LINKS) & LINKS_KX_AN_COMP != 0 {
            return Ok(());
        }
        d.msleep(100).await;
    }
    if bank.read32(REG_LINKS) & LINKS_KX_AN_COMP != 0 {
        Ok(())
    } else {
        Err(LinkError::AutonegIncomplete)
    }
}

/// Linux `ixgbe_start_mac_link_82599`: restart the MAC link after
/// the copper PHY was set up.
pub async fn start_mac_link_82599<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    autoneg_wait: bool,
) -> Result<(), LinkError> {
    if info.lesm {
        acquire_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM)?;
    }
    let _ = reset_pipeline(bank, d).await;
    if info.lesm {
        release_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM);
    }
    let mut status = Ok(());
    if autoneg_wait {
        let lms = bank.read32(REG_AUTOC) & AUTOC_LMS_MASK;
        if matches!(
            lms,
            AUTOC_LMS_KX4_KX_KR | AUTOC_LMS_KX4_KX_KR_1G_AN | AUTOC_LMS_KX4_KX_KR_SGMII
        ) {
            status = wait_kx_an(bank, d).await;
        }
    }
    d.msleep(50).await;
    status
}

/// Linux `ixgbe_stop_mac_link_on_d3_82599`, for a port that does not wake the
/// system: the MAC drops the link in D3 where the EEPROM lets the core clock
/// stop. The next reset takes the bits back.
pub fn stop_link_on_d3<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    if mng_present(bank) {
        return;
    }
    if eeprom_read(bank, d, EEPROM_CTRL_2).is_ok_and(|word| word & EEPROM_CCD_BIT != 0) {
        bank.set_bits(REG_AUTOC2, AUTOC2_LINK_DISABLE_ON_D3);
    }
}

/// Linux `ixgbe_disable_tx_laser_multispeed_fiber` (SDP3 high = dark).
pub fn disable_tx_laser<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    if check_reset_blocked(bank) {
        return;
    }
    let esdp = bank.read32(REG_ESDP);
    bank.write32(REG_ESDP, esdp | ESDP_SDP3);
    let _ = bank.read32(REG_STATUS);
    d.udelay(100);
}

/// Linux `ixgbe_enable_tx_laser_multispeed_fiber`: 100 ms to light.
pub async fn enable_tx_laser<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    let esdp = bank.read32(REG_ESDP);
    bank.write32(REG_ESDP, esdp & !ESDP_SDP3);
    let _ = bank.read32(REG_STATUS);
    d.msleep(100).await;
}

/// Linux `ixgbe_flap_tx_laser_multispeed_fiber`: restart the link
/// partner's autotry by going dark once.
async fn flap_tx_laser<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
) {
    if !info.laser_ctl || check_reset_blocked(bank) {
        return;
    }
    if state.autotry_restart {
        disable_tx_laser(bank, d);
        enable_tx_laser(bank, d).await;
        state.autotry_restart = false;
    }
}

/// Linux `ixgbe_set_hard_rate_select_speed`: module rate select on
/// SDP5 (RS0/RS1 tied to it on 82599 SFP+ boards).
pub fn set_hard_rate_select_speed<B: RegBank>(bank: &mut B, speed: u32) {
    let mut esdp = bank.read32(REG_ESDP);
    match speed {
        SPEED_10GB_FULL => esdp |= ESDP_SDP5_DIR | ESDP_SDP5,
        SPEED_1GB_FULL => {
            esdp &= !ESDP_SDP5;
            esdp |= ESDP_SDP5_DIR;
        }
        _ => return,
    }
    bank.write32(REG_ESDP, esdp);
    let _ = bank.read32(REG_STATUS);
}

/// Linux `ixgbe_setup_mac_link_multispeed_fiber`: 10G fiber does not
/// negotiate speed, so try 10G, then 1G, and fall back to the
/// highest tried speed if neither links.
pub async fn setup_multispeed_fiber<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    speed: u32,
) -> Result<(), LinkError> {
    let module = state.sfp;
    let (caps, _) = link_capabilities_82599(bank, info, module.as_ref())?;
    let speed = speed & caps;
    let mut highest = 0u32;
    let mut tried = 0u32;
    for try_speed in [SPEED_10GB_FULL, SPEED_1GB_FULL] {
        if speed & try_speed == 0 {
            continue;
        }
        tried += 1;
        if highest == 0 {
            highest = try_speed;
        }
        // A QSFP+ module detects the MAC's speed on its own.
        if info.media == MediaType::Fiber {
            set_hard_rate_select_speed(bank, try_speed);
        }
        // Let the module switch its analog characteristics.
        d.msleep(40).await;
        setup_mac_link_82599(
            bank,
            d,
            info,
            module.as_ref(),
            try_speed,
            true,
            state.smart_speed_active,
        )
        .await?;
        flap_tx_laser(bank, d, info, state).await;
        // 10G may take up to 500 ms (IEEE 802.3ap 73.10.2); 1G gets
        // one 100 ms look, as in Linux.
        let looks = if try_speed == SPEED_10GB_FULL { 5 } else { 1 };
        for _ in 0..looks {
            d.msleep(100).await;
            if check_link(bank, d, info).await.0 {
                state.advertised = speed & (SPEED_10GB_FULL | SPEED_1GB_FULL);
                return Ok(());
            }
        }
    }
    // No link: settle on the highest speed tried (Linux recurses
    // with just that speed; the recursion tries exactly it once).
    if tried > 1 {
        if info.media == MediaType::Fiber {
            set_hard_rate_select_speed(bank, highest);
        }
        d.msleep(40).await;
        setup_mac_link_82599(
            bank,
            d,
            info,
            module.as_ref(),
            highest,
            true,
            state.smart_speed_active,
        )
        .await?;
        flap_tx_laser(bank, d, info, state).await;
        for _ in 0..5u32 {
            d.msleep(100).await;
            if check_link(bank, d, info).await.0 {
                break;
            }
        }
    }
    state.advertised = speed & (SPEED_10GB_FULL | SPEED_1GB_FULL);
    Ok(())
}

// ── Link check ─────────────────────────────────────────────────────

/// Decode LINKS speed bits to a Linux speed value (82599/X540).
pub fn links_speed(links: u32) -> u32 {
    match links & LINKS_SPEED_MASK {
        LINKS_SPEED_10000 => SPEED_10GB_FULL,
        LINKS_SPEED_1000 => SPEED_1GB_FULL,
        LINKS_SPEED_100 => SPEED_100_FULL,
        _ => 0,
    }
}

/// Linux `ixgbe_check_mac_link_generic` (no wait): (link up, speed).
/// With the crosstalk fix, an empty SFP+ cage (SDP2 low) is link
/// down, and a link-up is re-read 5 ms later to filter glitches.
pub async fn check_link<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
) -> (bool, u32) {
    if info.crosstalk_fix && bank.read32(REG_ESDP) & ESDP_SDP2 == 0 {
        return (false, 0);
    }
    let mut links = bank.read32(REG_LINKS);
    if links & LINKS_UP != 0 && info.crosstalk_fix {
        d.msleep(5).await;
        links = bank.read32(REG_LINKS);
        if links & LINKS_UP == 0 {
            return (false, 0);
        }
    }
    (links & LINKS_UP != 0, links_speed(links))
}

// ── Other-cause interrupts ─────────────────────────────────────────

/// The "other" causes to unmask (Linux `ixgbe_irq_enable` without
/// queues): LSC (unless a link update is pending), the SFP+ pins
/// (SDP1 signal, SDP2 module) and ECC on 82599, the thermal sensor
/// (82599 SDP0, X540 TS), and the cause summary.
pub fn other_cause_mask(info: &MacInfo, state: &LinkState) -> u32 {
    let mut mask = EICR_OTHER;
    if !state.need_link_update {
        mask |= EICR_LSC;
    }
    match info.kind {
        MacKind::Mac82599 => {
            mask |= EICR_GPI_SDP1_8259X | EICR_GPI_SDP2_8259X | EICR_ECC;
            if info.temp_sensor {
                mask |= EICR_GPI_SDP0_8259X;
            }
        }
        MacKind::X540 => {
            mask |= EICR_ECC;
            if info.temp_sensor {
                mask |= EICR_TS;
            }
        }
        MacKind::Other => return 0,
    }
    mask
}

/// GPIE for these parts (Linux `ixgbe_setup_gpie`): MSI-X mode with
/// auto-mask when a vector is wired, and the 82599's SDP interrupt
/// detection (SDP1/SDP2, plus SDP0 for the T3 LOM thermal alarm).
/// The SDP causes latch in EICR with or without MSI-X, so the link
/// task's poll sees them either way.
pub fn gpie_value(info: &MacInfo, msix: bool) -> u32 {
    let mut gpie = 0;
    if msix {
        gpie |= GPIE_MSIX_MODE | GPIE_PBA_SUPPORT | GPIE_OCD | GPIE_EIAME;
    }
    if info.kind == MacKind::Mac82599 {
        gpie |= GPIE_SDP1_GPIEN_8259X | GPIE_SDP2_GPIEN_8259X;
        if info.temp_sensor {
            gpie |= GPIE_SDP0_GPIEN_8259X;
        }
    }
    gpie
}

/// Program the link interrupt after a reset: GPIE, and with a vector
/// the "other" causes routed to MSI-X entry 0 and unmasked. The
/// queues stay polled: no queue cause is routed.
pub fn arm_other_causes<B: RegBank>(bank: &mut B, info: &MacInfo, state: &LinkState, msix: bool) {
    if info.kind == MacKind::Other {
        return;
    }
    let gpie = bank.read32(REG_GPIE)
        & !(GPIE_MSIX_MODE
            | GPIE_PBA_SUPPORT
            | GPIE_OCD
            | GPIE_EIAME
            | GPIE_SDP0_GPIEN_8259X
            | GPIE_SDP1_GPIEN_8259X
            | GPIE_SDP2_GPIEN_8259X);
    bank.write32(REG_GPIE, gpie | gpie_value(info, msix));
    if msix {
        super::queues::route_misc_vector(bank, 0);
        bank.write32(REG_EITR0, OTHER_EITR);
        bank.write32(REG_EIAM_EX0, 0xFFFF_FFFF);
        bank.write32(REG_EIAM_EX1, 0xFFFF_FFFF);
        bank.write32(REG_EIMS, other_cause_mask(info, state));
    }
    let _ = bank.read32(REG_STATUS);
}

/// Read and acknowledge the link causes (Linux `ixgbe_msix_other`:
/// EICS reads without clearing, a write to EICR clears). Queue causes
/// and other subsystems' causes are left alone.
pub fn ack_other_causes<B: RegBank>(bank: &mut B) -> u32 {
    let eicr = bank.read32(REG_EICS) & EICR_LINK_CAUSES;
    if eicr != 0 {
        bank.write32(REG_EICR, eicr);
    }
    eicr
}

/// Linux `ixgbe_overheat_msg`, logged on a thermal event.
pub const OVERHEAT_MSG: &str = "Network adapter has been stopped because it has over heated. \
    Restart the computer. If the problem persists, power off the system and replace the adapter";
/// Logged when an ECC error asks for a reset (`ixgbe_msix_other`).
pub const ECC_RESET_MSG: &str = "Received ECC Err, initiating reset";

/// What [`irq_step`] found beyond link-service state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IrqOutcome {
    /// The thermal sensor tripped (`ixgbe_overheat_msg`).
    pub overheated: bool,
    /// An ECC error: the adapter needs a reset.
    pub reset_requested: bool,
}

/// Act on acknowledged causes (`ixgbe_msix_other` →
/// `ixgbe_check_lsc`, `ixgbe_check_sfp_event`,
/// `ixgbe_check_overtemp_event` / `_subtask`). `msix` says LSC is
/// masked while a link update is pending, as Linux does.
pub async fn irq_step<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    eicr: u32,
    msix: bool,
) -> IrqOutcome {
    let mut out = IrqOutcome::default();
    if eicr & EICR_LSC != 0 {
        state.need_link_update = true;
        state.lsc_tick = state.tick;
        if msix {
            bank.write32(REG_EIMC, EICR_LSC);
            let _ = bank.read32(REG_STATUS);
        }
    }
    if info.kind == MacKind::Other {
        return out;
    }
    if eicr & EICR_ECC != 0 {
        out.reset_requested = true;
    }
    if info.is_sfp() {
        // SDP2: a module came or went — identify now.
        if eicr & EICR_GPI_SDP2_8259X != 0 {
            state.sfp_needs_reset = true;
            state.next_poll = state.tick;
        }
        // SDP1: the module's signal changed — redo the link setup
        // (a multispeed module tries 10G then 1G again). The laser
        // is not flapped: a flap raises SDP1 itself, and Linux arms
        // the flap only after a reset or a speed change.
        if info.kind == MacKind::Mac82599 && eicr & EICR_GPI_SDP1_8259X != 0 {
            state.need_link_config = true;
        }
    }
    if info.temp_sensor {
        out.overheated = match info.kind {
            MacKind::Mac82599 => overtemp_82599(bank, d, info, state, eicr).await,
            MacKind::X540 => eicr & EICR_TS != 0,
            MacKind::Other => false,
        };
    }
    out
}

/// `ixgbe_check_overtemp_subtask` for the T3 LOM: on SDP0 or LSC, a
/// link that is still up is not overtemp; otherwise ask the TN1010.
async fn overtemp_82599<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &LinkState,
    eicr: u32,
) -> bool {
    if eicr & (EICR_GPI_SDP0_8259X | EICR_LSC) == 0 {
        return false;
    }
    if eicr & EICR_LSC == 0 && check_link(bank, d, info).await.0 {
        return false;
    }
    match state.phy {
        Some(p) => phy::tn_check_overtemp(bank, d, info, &p),
        None => false,
    }
}

/// End of a link update (`ixgbe_watchdog_update_link`): once link is
/// up, or [`TRY_LINK_TIMEOUT_TICKS`] after the LSC, LSC is unmasked
/// again.
pub fn finish_link_update<B: RegBank>(bank: &mut B, state: &mut LinkState, msix: bool) {
    if !state.need_link_update {
        return;
    }
    if state.link_up || state.tick.wrapping_sub(state.lsc_tick) >= TRY_LINK_TIMEOUT_TICKS {
        state.need_link_update = false;
        if msix {
            bank.write32(REG_EIMS, EICR_LSC);
            let _ = bank.read32(REG_STATUS);
        }
    }
}

// ── Link service ───────────────────────────────────────────────────

/// Messages the service step wants logged (state changes only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    SfpDetected(sfp::SfpModule),
    SfpRemoved,
    SfpUnsupported(sfp::SfpModule),
    SetupFailed(LinkError),
}

/// One link-service pass (Linux `ixgbe_service_task`'s SFP and link
/// config subtasks) at `state.tick`, which the caller advances.
/// Returns an event worth logging, if any.
pub async fn service_step<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    allow_unsupported_sfp: bool,
) -> Option<LinkEvent> {
    match info.kind {
        MacKind::Other => None,
        _ if info.is_sfp() => sfp_service(bank, d, info, state, allow_unsupported_sfp).await,
        _ => {
            if !state.need_link_config || state.tick < state.next_poll {
                return None;
            }
            state.need_link_config = false;
            match non_sfp_link_config(bank, d, info, state).await {
                Ok(()) => {
                    state.last_error = None;
                    None
                }
                Err(e) => {
                    // Retry every SFP_POLL_TICKS (a PHY still loading
                    // its firmware, a semaphore held by manageability).
                    state.need_link_config = true;
                    state.next_poll = state.tick.saturating_add(SFP_POLL_TICKS);
                    state.note_error(e)
                }
            }
        }
    }
}

/// SFP+ detection, module setup, and link setup
/// (`ixgbe_sfp_detection_subtask` + `ixgbe_sfp_link_config_subtask`).
/// Without an SDP2 interrupt the module is re-identified every 2 s
/// while there is no configured module or no link.
async fn sfp_service<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    allow_unsupported_sfp: bool,
) -> Option<LinkEvent> {
    // `ixgbe_up_complete`: light the optics.
    if info.laser_ctl && !state.laser_on {
        enable_tx_laser(bank, d).await;
        state.laser_on = true;
    }
    // Poll while there is no configured module or no link: that is
    // when a module can have come, gone, or been swapped.
    let want_poll = state.sfp_needs_reset || state.sfp.is_none() || !state.link_up;
    let mut event = None;
    if want_poll && state.tick >= state.next_poll {
        state.next_poll = state.tick.saturating_add(SFP_POLL_TICKS);
        match sfp::identify(bank, d, info, state.sfp.is_some(), allow_unsupported_sfp).await {
            Ok(module) => {
                if state.sfp != Some(module) {
                    state.sfp_needs_reset = true;
                }
                state.sfp_rejected = None;
                if state.sfp_needs_reset {
                    state.sfp_needs_reset = false;
                    match sfp::setup_sfp_modules(bank, d, info, &module).await {
                        Ok(()) => {
                            state.sfp = Some(module);
                            state.need_link_config = true;
                            state.autotry_restart = true;
                            event = Some(LinkEvent::SfpDetected(module));
                        }
                        Err(LinkError::SfpUnsupported) => {
                            state.sfp = None;
                            if state.sfp_rejected != Some(module) {
                                state.sfp_rejected = Some(module);
                                event = Some(LinkEvent::SfpUnsupported(module));
                            }
                        }
                        Err(e) => {
                            state.sfp = None;
                            state.sfp_needs_reset = true;
                            event = state.note_error(e);
                        }
                    }
                }
            }
            Err(sfp::IdentifyError::NotPresent) => {
                if state.sfp.take().is_some() {
                    event = Some(LinkEvent::SfpRemoved);
                }
                state.sfp_needs_reset = true;
                state.sfp_rejected = None;
            }
            Err(sfp::IdentifyError::Unsupported(module)) => {
                state.sfp = None;
                state.sfp_needs_reset = true;
                if state.sfp_rejected != Some(module) {
                    state.sfp_rejected = Some(module);
                    event = Some(LinkEvent::SfpUnsupported(module));
                }
            }
        }
    }
    if state.need_link_config && state.sfp.is_some() {
        state.need_link_config = false;
        match sfp_link_config(bank, d, info, state).await {
            Ok(()) => state.last_error = None,
            Err(e) => {
                // Redo the module setup on the next poll.
                state.sfp_needs_reset = true;
                return state.note_error(e).or(event);
            }
        }
    }
    event
}

/// Linux `ixgbe_sfp_link_config_subtask`: advertise the highest
/// capable speed and set the link up. The pause advertisement
/// (`ixgbe_setup_fc_generic`, part of Linux's `start_hw`) goes first.
async fn sfp_link_config<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
) -> Result<(), LinkError> {
    fc::setup_fc(bank, d, info, None, &mut state.fc).await?;
    let module = state.sfp;
    let (caps, autoneg) = link_capabilities_82599(bank, info, module.as_ref())?;
    let speed = if !autoneg && caps & SPEED_10GB_FULL != 0 {
        SPEED_10GB_FULL
    } else {
        caps & (SPEED_10GB_FULL | SPEED_1GB_FULL)
    };
    if module.is_some_and(|m| m.multispeed) {
        setup_multispeed_fiber(bank, d, info, state, speed).await
    } else {
        let ss = state.smart_speed_active;
        setup_mac_link_82599(bank, d, info, module.as_ref(), speed, true, ss).await
    }
}

/// Linux `ixgbe_setup_mac_link_smartspeed`: a backplane that will not
/// link with KR advertised (marginal channel) is retried without KR,
/// then with it again if that fails too.
pub async fn setup_mac_link_smartspeed<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    speed: u32,
    autoneg_wait: bool,
) -> Result<(), LinkError> {
    let autoc = bank.read32(REG_AUTOC);
    state.advertised = speed & (SPEED_10GB_FULL | SPEED_1GB_FULL | SPEED_100_FULL);
    // Full advertisement first. KR may take 500 ms, KX/KX4 200 ms
    // (IEEE 802.3ap 73.10.2).
    state.smart_speed_active = false;
    for _ in 0..SMARTSPEED_MAX_RETRIES {
        setup_mac_link_82599(bank, d, info, None, speed, autoneg_wait, false).await?;
        for _ in 0..5u32 {
            d.msleep(100).await;
            if check_link(bank, d, info).await.0 {
                return Ok(());
            }
        }
    }
    // KR plus KX4/KX advertised and still no link: drop KR.
    if autoc & AUTOC_KR_SUPP == 0 || autoc & AUTOC_KX4_KX_SUPP_MASK == 0 {
        return Ok(());
    }
    state.smart_speed_active = true;
    setup_mac_link_82599(bank, d, info, None, speed, autoneg_wait, true).await?;
    // 600 ms: the AN link_fail_inhibit timer plus parallel detect at
    // both speeds (AN MAS table 73-7).
    for _ in 0..6u32 {
        d.msleep(100).await;
        if check_link(bank, d, info).await.0 {
            return Ok(());
        }
    }
    state.smart_speed_active = false;
    setup_mac_link_82599(bank, d, info, None, speed, autoneg_wait, false).await
}

/// Linux `ixgbe_non_sfp_link_config` for 82599 non-SFP media and the
/// copper PHYs, with the pause advertisement first.
async fn non_sfp_link_config<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
) -> Result<(), LinkError> {
    let (link_up, _) = check_link(bank, d, info).await;
    if info.media == MediaType::Copper {
        let phy = match state.phy {
            Some(p) => p,
            None => {
                let p = phy::identify(bank, d, info)?;
                state.phy = Some(p);
                p
            }
        };
        let mut speeds = phy::speeds_supported(bank, d, info, &phy)?;
        if info.kind == MacKind::X540 {
            phy::set_power(bank, d, info, &phy, true)?;
        }
        fc::setup_fc(bank, d, info, Some(&phy), &mut state.fc).await?;
        if state.advertised != 0 {
            speeds &= state.advertised;
        }
        phy::setup_link(bank, d, info, &phy, speeds)?;
        if info.kind == MacKind::Mac82599 {
            // `ixgbe_setup_copper_link_82599`: PHY first, then MAC.
            start_mac_link_82599(bank, d, info, link_up).await?;
        }
        return Ok(());
    }
    fc::setup_fc(bank, d, info, None, &mut state.fc).await?;
    let (caps, _) = link_capabilities_82599(bank, info, None)?;
    let speed = if state.advertised != 0 {
        state.advertised & caps
    } else {
        caps
    };
    // `ixgbe_init_mac_link_ops_82599`: SmartSpeed (on by default) for
    // backplane unless LESM firmware owns the link.
    if info.media == MediaType::Backplane && !info.lesm {
        return setup_mac_link_smartspeed(bank, d, info, state, speed, link_up).await;
    }
    let ss = state.smart_speed_active;
    setup_mac_link_82599(bank, d, info, None, speed, link_up, ss).await
}
