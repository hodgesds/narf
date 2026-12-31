// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.

//! Module-build home of the i40e admin queue and the shared HMC/VSI code.
//!
//! The built-in driver keeps its admin queue (AQ) inside `i40e.rs`, which
//! needs the kernel crates. Its packing tables and switch/VSI code do not:
//! `i40e/hmc.rs` (LAN HMC geometry, register offsets, the
//! `i40e_hmc_txq_ce_info` / `i40e_hmc_rxq_ce_info` field tables and the bit
//! packer), `i40e/irq.rs` (the interrupt register map and the
//! `QINT_*CTL` / `PFINT_LNKLST*` encoders) and `i40e/vsi.rs` (switch
//! configuration and VSI context decode, `update_vsi_parameters`,
//! `add_macvlan`, `set_link_restart_an`), nor do `i40e/nvm.rs` (NVM reads,
//! which ports may wake the system) and `i40e/wol.rs` (Wake-on-LAN). This file
//! compiles those five files into the `module` build and gives them the parent
//! items they use: a [`Hardware`] with the same fields and the same `aq_send`
//! and `aq_exchange` signatures as the built-in one, [`AqOpcode`],
//! [`I40eError`] and [`MAX_QUEUE_PAIRS`]. The built-in-only half of `hmc.rs` (the
//! `narf_io`-backed `LanHmc`) is `cfg`'d out of the module build; nothing
//! else in the shared files changes.
//!
//! The AQ itself is re-implemented here on the module platform's coherent
//! DMA and MMIO, after Linux `i40e_adminq.c` (`i40e_init_asq`,
//! `i40e_init_arq`, `i40e_config_asq_regs`, `i40e_config_arq_regs`,
//! `i40e_asq_send_command`, `i40e_clean_arq_element`,
//! `i40e_shutdown_adminq`, `i40e_init_adminq`'s get-version retry) and
//! `i40e_common.c` (`i40e_pf_reset`, `i40e_clear_hw`,
//! `i40e_clear_pxe_mode`, `i40e_aq_get_firmware_version`,
//! `i40e_aq_send_driver_version`, `i40e_aq_mac_address_read`,
//! `i40e_aq_get_link_info`, `i40e_aq_queue_shutdown`).

#[path = "i40e/hmc.rs"]
pub mod hmc;
#[path = "i40e/irq.rs"]
pub mod irq;
#[path = "i40e/nvm.rs"]
mod nvm;
#[path = "i40e/vsi.rs"]
pub mod vsi;
#[path = "i40e/wol.rs"]
pub mod wol;

use crate::platform::{alloc_dma, scheduler, time::Deadline, BusDevice, DmaBuffer, MmioRegion};
use alloc::{sync::Arc, vec::Vec};
use core::cell::Cell;
use core::sync::atomic::{fence, Ordering};

/// Software queue-pair ceiling `vsi.rs` checks a TC0 queue map against
/// (the built-in `MAX_QUEUE_PAIRS`). The module maps one pair.
pub const MAX_QUEUE_PAIRS: u16 = 8;

// ── Reset and identity registers (i40e_register.h) ──────────────────

/// `I40E_PFGEN_CTRL`; bit 0 (`PFSWR`) requests a PF reset.
pub const REG_PFGEN_CTRL: u64 = 0x0009_2400;
const PFGEN_CTRL_PFSWR: u32 = 1;
/// `I40E_GLGEN_RSTCTL`; `GRSTDEL` (bits 5:0) is in 100 ms units.
const REG_GLGEN_RSTCTL: u64 = 0x000B_8180;
const GLGEN_RSTCTL_GRSTDEL_MASK: u32 = 0x3F;
/// `I40E_GLGEN_RSTAT`; `DEVSTATE` (bits 1:0) is non-zero during a reset.
const REG_GLGEN_RSTAT: u64 = 0x000B_8188;
const GLGEN_RSTAT_DEVSTATE_MASK: u32 = 0x3;
/// `I40E_GLNVM_ULD`: `CONF_CORE_DONE` | `CONF_GLOBAL_DONE`.
const REG_GLNVM_ULD: u64 = 0x000B_6008;
const GLNVM_ULD_READY: u32 = (1 << 3) | (1 << 4);
/// `I40E_GLLAN_RCTL_0`; bit 0 is `PXE_MODE`.
const REG_GLLAN_RCTL_0: u64 = 0x0012_A500;
const GLLAN_RCTL_0_PXE_MODE: u32 = 1;
/// `I40E_GLPCI_CNF2`; `MSI_X_PF_N` is bits 12:2.
const REG_GLPCI_CNF2: u64 = 0x000B_E494;
/// `I40E_PFGEN_PORTNUM`, bits 1:0.
pub const REG_PFGEN_PORTNUM: u64 = 0x001C_0480;
/// `I40E_PF_FUNC_RID` and `I40E_GLPCI_CAPSUP` (`ARI_EN` is bit 4).
pub const REG_PF_FUNC_RID: u64 = 0x0009_C000;
pub const REG_GLPCI_CAPSUP: u64 = 0x000B_E4A8;
pub const GLPCI_CAPSUP_ARI_EN: u32 = 1 << 4;
/// `I40E_PFLAN_QALLOC`: `FIRSTQ` 10:0, `LASTQ` 26:16, `VALID` bit 31.
pub const REG_PFLAN_QALLOC: u64 = 0x001C_0400;

// ── Queue registers (i40e_register.h) ───────────────────────────────

/// `I40E_QTX_ENA(q)`.
pub const fn reg_qtx_ena(q: u16) -> u64 {
    0x0010_0000 + q as u64 * 4
}
/// `I40E_QTX_CTL(q)`.
pub const fn reg_qtx_ctl(q: u16) -> u64 {
    0x0010_4000 + q as u64 * 4
}
/// `I40E_QTX_TAIL(q)`.
pub const fn reg_qtx_tail(q: u16) -> u64 {
    0x0010_8000 + q as u64 * 4
}
/// `I40E_QTX_HEAD(q)`.
pub const fn reg_qtx_head(q: u16) -> u64 {
    0x000E_4000 + q as u64 * 4
}
/// `I40E_QRX_ENA(q)`.
pub const fn reg_qrx_ena(q: u16) -> u64 {
    0x0012_0000 + q as u64 * 4
}
/// `I40E_QRX_TAIL(q)`.
pub const fn reg_qrx_tail(q: u16) -> u64 {
    0x0012_8000 + q as u64 * 4
}
/// `I40E_GLLAN_TXPRE_QDIS(block)`.
pub const fn reg_gllan_txpre_qdis(block: u32) -> u64 {
    0x000E_6500 + block as u64 * 4
}
/// `QINDX` (10:0), `SET_QDIS` (30), `CLEAR_QDIS` (31).
pub const TXPRE_QDIS_QINDX_MASK: u32 = 0x7FF;
pub const TXPRE_QDIS_SET_QDIS: u32 = 1 << 30;
pub const TXPRE_QDIS_CLEAR_QDIS: u32 = 1 << 31;
/// `QENA_REQ` (bit 0) and `QENA_STAT` (bit 2) of `QTX_ENA` / `QRX_ENA`.
pub const QENA_REQ: u32 = 1;
pub const QENA_STAT: u32 = 1 << 2;

// ── Admin queue registers and descriptor (i40e_register.h, libie) ───

const REG_PF_ATQBAL: u64 = 0x0008_0000;
const REG_PF_ATQBAH: u64 = 0x0008_0100;
const REG_PF_ATQLEN: u64 = 0x0008_0200;
const REG_PF_ATQH: u64 = 0x0008_0300;
const REG_PF_ATQT: u64 = 0x0008_0400;
const REG_PF_ARQBAL: u64 = 0x0008_0080;
const REG_PF_ARQBAH: u64 = 0x0008_0180;
const REG_PF_ARQLEN: u64 = 0x0008_0280;
const REG_PF_ARQH: u64 = 0x0008_0380;
const REG_PF_ARQT: u64 = 0x0008_0480;
const ARQH_MASK: u32 = 0x3FF;
const AQLEN_ENABLE: u32 = 1 << 31;
/// `VFE` | `OVFL` | `CRIT`: error latches Linux clears in
/// `i40e_clean_adminq_subtask`.
const AQLEN_ERRORS: u32 = (1 << 28) | (1 << 29) | (1 << 30);

pub const AQ_FLAG_DD: u16 = 1;
pub const AQ_FLAG_LB: u16 = 1 << 9;
pub const AQ_FLAG_RD: u16 = 1 << 10;
pub const AQ_FLAG_BUF: u16 = 1 << 12;
pub const AQ_FLAG_SI: u16 = 1 << 13;
/// `LIBIE_AQ_LG_BUF`: buffers above this need `AQ_FLAG_LB`.
const AQ_LARGE_BUF: u16 = 512;

/// Ring entries of each queue, as the built-in driver uses.
pub const AQ_RING_LEN: u16 = 32;
/// Bytes of one AQ data buffer (`I40E_MAX_AQ_BUF_SIZE`).
pub const AQ_BUF_BYTES: usize = 4096;
/// `I40E_ASQ_CMD_TIMEOUT`.
const AQ_CMD_TIMEOUT_MS: u64 = 250;
/// `i40e_init_adminq`: up to ten get-version attempts, 100 ms apart.
const AQ_INIT_RETRIES: u32 = 10;
/// `I40E_FW_API_VERSION_MAJOR`: refuse firmware with a newer major API.
const FW_API_VERSION_MAJOR: u16 = 1;
/// `i40e_pf_reset`'s NVM-ready and PFSWR budgets, as the built-in driver.
const NVM_READY_MAX_MS: u64 = 2_000;
const PF_RESET_MAX_MS: u64 = 1_000;

/// Admin queue descriptor, `struct libie_aq_desc`: 32 bytes, little-endian.
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqDesc {
    pub flags: u16,
    pub opcode: u16,
    pub datalen: u16,
    pub retval: u16,
    pub cookie_high: u32,
    pub cookie_low: u32,
    /// Command parameters; an indirect command's buffer address is in
    /// the last eight bytes (`addr_high`, `addr_low`).
    pub params: [u8; 16],
}
const _: () = assert!(core::mem::size_of::<AqDesc>() == 32);

impl AqDesc {
    /// Byte-swap the integer fields between CPU and device order (a no-op
    /// on the little-endian kernel targets).
    fn swap_le(mut self) -> Self {
        self.flags = self.flags.to_le();
        self.opcode = self.opcode.to_le();
        self.datalen = self.datalen.to_le();
        self.retval = self.retval.to_le();
        self.cookie_high = self.cookie_high.to_le();
        self.cookie_low = self.cookie_low.to_le();
        self
    }

    fn set_buf_addr(&mut self, bus: u64) {
        self.params[8..12].copy_from_slice(&((bus >> 32) as u32).to_le_bytes());
        self.params[12..16].copy_from_slice(&(bus as u32).to_le_bytes());
    }
}

/// The admin queue opcodes this module issues (`enum i40e_admin_queue_opc`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum AqOpcode {
    GetVersion = 0x0001,
    DriverVersion = 0x0002,
    QueueShutdown = 0x0003,
    RequestResource = 0x0008,
    ReleaseResource = 0x0009,
    MacAddressRead = 0x0107,
    MacAddressWrite = 0x0108,
    ClearPxeMode = 0x0110,
    GetSwitchConfig = 0x0200,
    UpdateVsiParameters = 0x0211,
    GetVsiParameters = 0x0212,
    AddMacvlan = 0x0250,
    SetLinkRestartAn = 0x0605,
    GetLinkStatus = 0x0607,
    NvmRead = 0x0701,
    DebugReadReg = 0xFF03,
}

/// `LIBIE_AQ_RC_ESRCH`: the firmware does not know the opcode.
pub const AQ_RC_ESRCH: u16 = 3;

/// Errors of the module bring-up, shared with `vsi.rs`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I40eError {
    /// BAR0 does not cover the CSR space this driver uses.
    BarTooSmall,
    /// An MMIO access failed (the device is gone or the grant revoked).
    Mmio,
    NoMemory,
    GlobalResetTimeout,
    NvmNotReady,
    PfResetTimeout,
    /// An ATQ / ARQ base register read back a value that was not written.
    AdminQueueConfig,
    AdminQueueTimeout,
    /// Firmware completed a command with this non-OK `retval`.
    AdminQueue(u16),
    /// The firmware speaks a newer major AQ API than this driver.
    FirmwareApiTooNew,
    BadMacAddress,
    HmcUnavailable,
    HmcUnexpectedObjectSize,
    NoQueuesAllocated,
    BadQueueIndex,
    BadSwitchConfig,
    NoMainVsi,
    BadVsiParams,
    MacFilterRejected,
    UnexpectedVsiQueueMap,
    TxQueueEnableTimeout,
    RxQueueEnableTimeout,
}

impl I40eError {
    /// The error of a command that firmware completed with `retval`.
    pub const fn from_retval(retval: u16) -> Self {
        Self::AdminQueue(retval)
    }

    /// The errno a probe reports for this error.
    pub const fn errno(self) -> i32 {
        match self {
            Self::NoMemory => -12,
            Self::GlobalResetTimeout
            | Self::NvmNotReady
            | Self::PfResetTimeout
            | Self::AdminQueueTimeout
            | Self::TxQueueEnableTimeout
            | Self::RxQueueEnableTimeout => -110,
            Self::FirmwareApiTooNew => -95,
            Self::MacFilterRejected => -28,
            _ => -5,
        }
    }
}

/// Firmware and AQ API version from `get_version`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwareVersion {
    pub fw_major: u16,
    pub fw_minor: u16,
    pub api_major: u16,
    pub api_minor: u16,
}

/// Decoded `get_link_status` (`struct i40e_aqc_get_link_status`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub up: bool,
    /// Link speed in Mb/s, 0 when unknown.
    pub speed_mbps: u32,
}

impl LinkInfo {
    /// `link_speed` (byte 3) is one-hot (`enum i40e_aq_link_speed`);
    /// `link_info` (byte 4) bit 0 is `I40E_AQ_LINK_UP`.
    pub const fn parse(params: &[u8; 16]) -> Self {
        let speed = params[3];
        let speed_mbps = if speed & (1 << 4) != 0 {
            40_000
        } else if speed & (1 << 6) != 0 {
            25_000
        } else if speed & (1 << 5) != 0 {
            20_000
        } else if speed & (1 << 3) != 0 {
            10_000
        } else if speed & (1 << 7) != 0 {
            5_000
        } else if speed & 1 != 0 {
            2_500
        } else if speed & (1 << 2) != 0 {
            1_000
        } else if speed & (1 << 1) != 0 {
            100
        } else {
            0
        };
        Self {
            up: params[4] & 1 != 0,
            speed_mbps,
        }
    }
}

fn rd(mmio: &MmioRegion, reg: u64) -> u32 {
    // SAFETY: every caller passes a 32-bit i40e register below the BAR end
    // the probe checked against `mmio_len`.
    unsafe { mmio.read32(reg) }
}

fn wr(mmio: &MmioRegion, reg: u64, value: u32) {
    // SAFETY: as in `rd`.
    unsafe { mmio.write32(reg, value) }
}

/// Order coherent-DMA accesses against MMIO doorbells (`wmb`/`dma_rmb`).
pub fn dma_barrier() {
    fence(Ordering::SeqCst);
}

/// Spin, servicing the kernel's pumps, for `us` microseconds.
pub fn delay_us(us: u64) {
    let _ = scheduler::responsive_spin_until(|| false, Deadline::after_us(us));
}

/// Poll `done` until it holds or `ms` elapse; `false` on timeout or on an
/// MMIO failure.
pub fn wait_ms(mmio: &MmioRegion, ms: u64, mut done: impl FnMut() -> bool) -> bool {
    scheduler::responsive_spin_until(|| mmio.failed() || done(), Deadline::after_ms(ms))
        && !mmio.failed()
}

/// Linux `i40e_pf_reset`'s global-reset wait: `GRSTDEL` (100 ms units)
/// times 20 polls of 100 ms each.
pub const fn global_reset_budget_ms(grstdel: u32) -> u64 {
    (grstdel & GLGEN_RSTCTL_GRSTDEL_MASK) as u64 * 20 * 100
}

/// `i40e_clear_hw` for this PF: mask every PF interrupt, terminate every
/// interrupt linked list, and disable the PF's queues (pre-disable first)
/// before the reset. VF lists are left alone: this driver enables no VFs.
pub fn clear_hw(mmio: &MmioRegion) {
    let num_pf_int = (rd(mmio, REG_GLPCI_CNF2) >> 2) & 0x7FF;
    let qalloc = rd(mmio, REG_PFLAN_QALLOC);
    let (base, last) = decode_qalloc(qalloc);
    let num_queues = if qalloc & (1 << 31) != 0 && last >= base {
        u32::from(last - base) + 1
    } else {
        0
    };
    wr(mmio, irq::REG_PFINT_ICR0_ENA, 0);
    let mask = u32::from(irq::ITR_IDX_NONE) << 3;
    for i in 0..num_pf_int.saturating_sub(2) {
        wr(mmio, irq::reg_pfint_dyn_ctln(i as u16), mask);
    }
    wr(mmio, irq::REG_PFINT_LNKLST0, irq::QUEUE_END_OF_LIST);
    for i in 0..num_pf_int.saturating_sub(2) {
        wr(
            mmio,
            irq::reg_pfint_lnklstn(i as u16),
            irq::QUEUE_END_OF_LIST,
        );
    }
    for i in 0..num_queues {
        let abs = u32::from(base) + i;
        let reg = reg_gllan_txpre_qdis(abs / 128);
        let val = (rd(mmio, reg) & !TXPRE_QDIS_QINDX_MASK) | (abs % 128) | TXPRE_QDIS_SET_QDIS;
        wr(mmio, reg, val);
    }
    delay_us(400);
    for i in 0..num_queues as u16 {
        wr(mmio, irq::reg_qint_tqctl(i), 0);
        wr(mmio, reg_qtx_ena(i), 0);
        wr(mmio, irq::reg_qint_rqctl(i), 0);
        wr(mmio, reg_qrx_ena(i), 0);
    }
    delay_us(50);
}

/// `PFLAN_QALLOC` → (first, last) absolute queue.
pub const fn decode_qalloc(qalloc: u32) -> (u16, u16) {
    ((qalloc & 0x7FF) as u16, ((qalloc >> 16) & 0x7FF) as u16)
}

/// Linux `i40e_pf_reset`: wait out a global reset (`GRSTDEL` x 20 x
/// 100 ms), wait for the NVM to finish loading, then — unless a global
/// reset just did the job — pulse `PFSWR` and wait for it to self-clear,
/// following a global reset that starts underneath it. Ends with
/// `i40e_clear_pxe_mode`'s register half (`revision` is the PCI revision).
pub fn pf_reset(mmio: &MmioRegion, revision: u8) -> Result<(), I40eError> {
    let grstdel = rd(mmio, REG_GLGEN_RSTCTL);
    let budget = global_reset_budget_ms(grstdel);
    let global_busy = rd(mmio, REG_GLGEN_RSTAT) & GLGEN_RSTAT_DEVSTATE_MASK != 0;
    if global_busy
        && !wait_ms(mmio, budget, || {
            rd(mmio, REG_GLGEN_RSTAT) & GLGEN_RSTAT_DEVSTATE_MASK == 0
        })
    {
        return Err(I40eError::GlobalResetTimeout);
    }
    if !wait_ms(mmio, NVM_READY_MAX_MS, || {
        rd(mmio, REG_GLNVM_ULD) & GLNVM_ULD_READY == GLNVM_ULD_READY
    }) {
        return Err(I40eError::NvmNotReady);
    }
    // A global reset that was in progress already reset this PF.
    if !global_busy {
        wr(
            mmio,
            REG_PFGEN_CTRL,
            rd(mmio, REG_PFGEN_CTRL) | PFGEN_CTRL_PFSWR,
        );
        let mut global = false;
        let cleared = wait_ms(mmio, PF_RESET_MAX_MS, || {
            global = rd(mmio, REG_GLGEN_RSTAT) & GLGEN_RSTAT_DEVSTATE_MASK != 0;
            global || rd(mmio, REG_PFGEN_CTRL) & PFGEN_CTRL_PFSWR == 0
        });
        if global {
            // `i40e_poll_globr`: a global reset overtook the PF reset.
            if !wait_ms(mmio, budget, || {
                rd(mmio, REG_GLGEN_RSTAT) & GLGEN_RSTAT_DEVSTATE_MASK == 0
            }) {
                return Err(I40eError::GlobalResetTimeout);
            }
        } else if !cleared {
            return Err(I40eError::PfResetTimeout);
        }
        if !wait_ms(mmio, NVM_READY_MAX_MS, || {
            rd(mmio, REG_GLNVM_ULD) & GLNVM_ULD_READY == GLNVM_ULD_READY
        }) {
            return Err(I40eError::NvmNotReady);
        }
    }
    // Single-descriptor fetch/write-back mode off. A0 silicon inverts the
    // bit, which Linux works around by clearing it instead.
    let rctl = rd(mmio, REG_GLLAN_RCTL_0);
    if revision == 0 {
        wr(mmio, REG_GLLAN_RCTL_0, rctl & !GLLAN_RCTL_0_PXE_MODE);
    } else {
        wr(mmio, REG_GLLAN_RCTL_0, rctl | GLLAN_RCTL_0_PXE_MODE);
    }
    if mmio.failed() {
        return Err(I40eError::Mmio);
    }
    Ok(())
}

/// The PF's admin queue plus the VSI state `vsi.rs` keeps on it.
///
/// Every runtime user reaches this through the driver's control lock, so
/// the slot cursors are plain cells: one transaction at a time.
#[derive(Debug)]
pub struct Hardware {
    csr: Arc<MmioRegion>,
    atq: DmaBuffer,
    /// One data buffer serves every ATQ slot: commands never overlap.
    atq_buf: DmaBuffer,
    arq: DmaBuffer,
    arq_bufs: Vec<DmaBuffer>,
    atq_next: Cell<u16>,
    arq_ntc: Cell<u16>,
    /// A command timed out: its slot and buffer may still be written by
    /// firmware, so no further command is posted until the AQ is
    /// reprogrammed (after a reset).
    stalled: Cell<bool>,
    /// PCI device id and PF number (`nvm.rs`).
    pub device_id: u16,
    pub pf_id: u8,
    /// What `init_aq` learned.
    pub fw: FirmwareVersion,
    /// The port MAC, once it is read (`wol.rs`).
    pub mac: [u8; 6],
    /// Main VSI switch element id (`vsi.rs`).
    pub vsi_seid: u16,
    /// Main VSI context (`vsi.rs`).
    pub vsi: vsi::VsiParams,
}

impl Hardware {
    /// Allocate both rings and their buffers. Nothing is published to the
    /// device until [`Self::init_aq`].
    pub fn alloc(device: &BusDevice, csr: Arc<MmioRegion>, pf_id: u8) -> Result<Self, I40eError> {
        let page = |len| alloc_dma(device, len).map_err(|()| I40eError::NoMemory);
        // Rings are page aligned, which meets `I40E_ADMINQ_DESC_ALIGNMENT`.
        let atq = page(4096)?;
        let arq = page(4096)?;
        let atq_buf = page(AQ_BUF_BYTES)?;
        let mut arq_bufs = Vec::new();
        arq_bufs
            .try_reserve_exact(AQ_RING_LEN as usize)
            .map_err(|_| I40eError::NoMemory)?;
        for _ in 0..AQ_RING_LEN {
            arq_bufs.push(page(AQ_BUF_BYTES)?);
        }
        Ok(Self {
            csr,
            device_id: device.device,
            pf_id,
            fw: FirmwareVersion::default(),
            mac: [0; 6],
            atq,
            atq_buf,
            arq,
            arq_bufs,
            atq_next: Cell::new(0),
            arq_ntc: Cell::new(0),
            stalled: Cell::new(false),
            vsi_seid: 0,
            vsi: vsi::VsiParams::default(),
        })
    }

    fn write_desc(ring: &DmaBuffer, slot: usize, desc: AqDesc) {
        // SAFETY: `slot < AQ_RING_LEN`, so the 32-byte descriptor lies in
        // the live, page-aligned 4 KiB ring this PF owns.
        unsafe {
            core::ptr::write_volatile(
                ring.cpu_mut_ptr_at::<AqDesc>(slot as u64 * 32),
                desc.swap_le(),
            )
        };
    }

    fn read_desc(ring: &DmaBuffer, slot: usize) -> AqDesc {
        // SAFETY: as in `write_desc`.
        unsafe { core::ptr::read_volatile(ring.cpu_ptr_at::<AqDesc>(slot as u64 * 32)) }.swap_le()
    }

    fn armed_arq_desc(&self, slot: usize) -> AqDesc {
        let mut desc = AqDesc {
            flags: AQ_FLAG_BUF | AQ_FLAG_LB,
            datalen: AQ_BUF_BYTES as u16,
            ..AqDesc::default()
        };
        desc.set_buf_addr(self.arq_bufs[slot].dma_addr().raw());
        desc
    }

    /// `i40e_config_asq_regs` + `i40e_config_arq_regs` over freshly zeroed
    /// (ATQ) and re-armed (ARQ) rings: `i40e_init_asq`/`i40e_init_arq`,
    /// or `i40e_resume_aq` on a retry.
    fn program_rings(&self) -> Result<(), I40eError> {
        for slot in 0..AQ_RING_LEN as usize {
            Self::write_desc(&self.atq, slot, AqDesc::default());
            Self::write_desc(&self.arq, slot, self.armed_arq_desc(slot));
        }
        self.atq_next.set(0);
        self.arq_ntc.set(0);
        self.stalled.set(false);
        dma_barrier();
        let mmio = &*self.csr;
        let atq = self.atq.dma_addr().raw();
        wr(mmio, REG_PF_ATQH, 0);
        wr(mmio, REG_PF_ATQT, 0);
        wr(mmio, REG_PF_ATQLEN, u32::from(AQ_RING_LEN) | AQLEN_ENABLE);
        wr(mmio, REG_PF_ATQBAL, atq as u32);
        wr(mmio, REG_PF_ATQBAH, (atq >> 32) as u32);
        let arq = self.arq.dma_addr().raw();
        wr(mmio, REG_PF_ARQH, 0);
        wr(mmio, REG_PF_ARQT, 0);
        wr(mmio, REG_PF_ARQLEN, u32::from(AQ_RING_LEN) | AQLEN_ENABLE);
        wr(mmio, REG_PF_ARQBAL, arq as u32);
        wr(mmio, REG_PF_ARQBAH, (arq >> 32) as u32);
        // Every pre-armed buffer is firmware's.
        wr(mmio, REG_PF_ARQT, u32::from(AQ_RING_LEN) - 1);
        if mmio.failed() {
            return Err(I40eError::Mmio);
        }
        if rd(mmio, REG_PF_ATQBAL) != atq as u32 || rd(mmio, REG_PF_ARQBAL) != arq as u32 {
            return Err(I40eError::AdminQueueConfig);
        }
        Ok(())
    }

    /// `i40e_init_adminq` after a PF reset: program both rings, then ask
    /// for the firmware version, retrying ten times 100 ms apart while
    /// the firmware is not yet answering, and refuse a newer major API.
    pub fn init_aq(&mut self) -> Result<FirmwareVersion, I40eError> {
        self.program_rings()?;
        let mut attempt = 0;
        let fw = loop {
            match self.aq_get_version() {
                Ok(fw) => break fw,
                Err(I40eError::AdminQueueTimeout | I40eError::AdminQueue(_))
                    if attempt + 1 < AQ_INIT_RETRIES =>
                {
                    attempt += 1;
                    delay_us(100_000);
                    self.program_rings()?;
                }
                Err(error) => return Err(error),
            }
        };
        if fw.api_major > FW_API_VERSION_MAJOR {
            return Err(I40eError::FirmwareApiTooNew);
        }
        self.fw = fw;
        Ok(fw)
    }

    /// `i40e_asq_send_command`: post one command on the ATQ and wait for
    /// firmware to write it back. `buf_in` is copied into the data buffer
    /// for a driver-to-firmware buffer (`RD`); `buf_len` sizes the buffer
    /// either way. Returns the buffer as firmware left it, cut to the
    /// written-back `datalen`, and the written-back descriptor.
    pub fn aq_send(
        &self,
        opcode: AqOpcode,
        params: [u8; 16],
        buf_in: Option<&[u8]>,
        buf_len: u16,
    ) -> Result<(Vec<u8>, AqDesc), I40eError> {
        let (out, wb) = self.aq_exchange(opcode, params, buf_in, buf_len)?;
        if wb.retval != 0 {
            return Err(I40eError::from_retval(wb.retval));
        }
        Ok((out, wb))
    }

    /// [`Self::aq_send`] that leaves the firmware's `retval` to the caller.
    fn aq_exchange(
        &self,
        opcode: AqOpcode,
        params: [u8; 16],
        buf_in: Option<&[u8]>,
        buf_len: u16,
    ) -> Result<(Vec<u8>, AqDesc), I40eError> {
        if self.csr.failed() {
            return Err(I40eError::Mmio);
        }
        if self.stalled.get() {
            return Err(I40eError::AdminQueueTimeout);
        }
        let buf_len = buf_len.min(AQ_BUF_BYTES as u16);
        let slot = self.atq_next.get();
        let next = (slot + 1) % AQ_RING_LEN;
        let mut desc = AqDesc {
            flags: AQ_FLAG_SI,
            opcode: opcode as u16,
            params,
            ..AqDesc::default()
        };
        if buf_len > 0 {
            desc.flags |= AQ_FLAG_BUF;
            if buf_len > AQ_LARGE_BUF {
                desc.flags |= AQ_FLAG_LB;
            }
            desc.datalen = buf_len;
            let len = usize::from(buf_len);
            // SAFETY: the data buffer is a live `AQ_BUF_BYTES` coherent page
            // and `len <= AQ_BUF_BYTES`; no command is outstanding on it.
            unsafe {
                let dst = self.atq_buf.cpu_mut_ptr_at::<u8>(0);
                core::ptr::write_bytes(dst, 0, len);
                if let Some(src) = buf_in {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len().min(len));
                }
            }
            if buf_in.is_some() {
                desc.flags |= AQ_FLAG_RD;
            }
            desc.set_buf_addr(self.atq_buf.dma_addr().raw());
        }
        Self::write_desc(&self.atq, usize::from(slot), desc);
        self.atq_next.set(next);
        dma_barrier();
        wr(&self.csr, REG_PF_ATQT, u32::from(next));
        let done = wait_ms(&self.csr, AQ_CMD_TIMEOUT_MS, || {
            Self::read_desc(&self.atq, usize::from(slot)).flags & AQ_FLAG_DD != 0
        });
        if !done {
            self.stalled.set(true);
            return Err(I40eError::AdminQueueTimeout);
        }
        dma_barrier();
        let wb = Self::read_desc(&self.atq, usize::from(slot));
        let len = usize::from(buf_len.min(wb.datalen));
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| I40eError::NoMemory)?;
        out.resize(len, 0);
        // SAFETY: firmware completed the command (DD) and `len` is within
        // the `AQ_BUF_BYTES` data buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(self.atq_buf.cpu_ptr_at::<u8>(0), out.as_mut_ptr(), len)
        };
        Ok((out, wb))
    }

    /// `i40e_clean_arq_element`: take the next firmware event, hand its
    /// slot back (re-armed against the slot's own buffer) and return the
    /// event descriptor. Clears the ARQ error latches as Linux
    /// `i40e_clean_adminq_subtask` does.
    pub fn clean_arq(&self) -> Option<AqDesc> {
        let mmio = &*self.csr;
        let len = rd(mmio, REG_PF_ARQLEN);
        if len & AQLEN_ERRORS != 0 && !mmio.failed() {
            wr(mmio, REG_PF_ARQLEN, len & !AQLEN_ERRORS);
        }
        let ntc = self.arq_ntc.get();
        let head = rd(mmio, REG_PF_ARQH) & ARQH_MASK;
        if mmio.failed() || head == u32::from(ntc) || head >= u32::from(AQ_RING_LEN) {
            return None;
        }
        dma_barrier();
        let event = Self::read_desc(&self.arq, usize::from(ntc));
        Self::write_desc(
            &self.arq,
            usize::from(ntc),
            self.armed_arq_desc(usize::from(ntc)),
        );
        dma_barrier();
        wr(mmio, REG_PF_ARQT, u32::from(ntc));
        self.arq_ntc.set((ntc + 1) % AQ_RING_LEN);
        Some(event)
    }

    /// `true` while firmware has posted an event not yet cleaned.
    pub fn arq_pending(&self) -> bool {
        let head = rd(&self.csr, REG_PF_ARQH) & ARQH_MASK;
        !self.csr.failed() && head != u32::from(self.arq_ntc.get())
    }

    /// `get_version` (0x0001), direct. i40e's `struct i40e_aqc_get_version`
    /// puts the four versions as little-endian u16s after `rom_ver` and
    /// `fw_build` (params bytes 8..16).
    pub fn aq_get_version(&self) -> Result<FirmwareVersion, I40eError> {
        let (_, wb) = self.aq_send(AqOpcode::GetVersion, [0; 16], None, 0)?;
        let le16 = |at: usize| u16::from_le_bytes([wb.params[at], wb.params[at + 1]]);
        Ok(FirmwareVersion {
            fw_major: le16(8),
            fw_minor: le16(10),
            api_major: le16(12),
            api_minor: le16(14),
        })
    }

    /// `driver_version` (0x0002), indirect: the version quad in `params`
    /// and the name in the buffer, as the built-in driver sends it.
    pub fn aq_send_driver_version(&self) -> Result<(), I40eError> {
        const NAME: &[u8] = b"narf-i40e";
        let mut params = [0u8; 16];
        params[1] = 1;
        self.aq_send(
            AqOpcode::DriverVersion,
            params,
            Some(NAME),
            NAME.len() as u16,
        )?;
        Ok(())
    }

    /// `clear_pxe_mode` (0x0110) with `rx_cnt = 2`. `ESRCH` (firmware too
    /// old for the opcode) is the documented benign answer.
    pub fn aq_clear_pxe_mode(&self) -> Result<(), I40eError> {
        let mut params = [0u8; 16];
        params[0] = 2;
        match self.aq_send(AqOpcode::ClearPxeMode, params, None, 0) {
            Ok(_) | Err(I40eError::AdminQueue(AQ_RC_ESRCH)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// `mac_address_read` (0x0107), indirect: the PF LAN address, only
    /// when firmware flags it valid (`I40E_AQC_LAN_ADDR_VALID`).
    pub fn aq_read_mac_address(&self) -> Result<[u8; 6], I40eError> {
        let (buf, wb) = self.aq_send(AqOpcode::MacAddressRead, [0; 16], None, 24)?;
        let flags = u16::from_le_bytes([wb.params[0], wb.params[1]]);
        if flags & 0x10 == 0 || buf.len() < 6 {
            return Err(I40eError::BadMacAddress);
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&buf[..6]);
        Ok(mac)
    }

    /// `get_link_status` (0x0607), direct, re-arming link-status events
    /// (`I40E_AQ_LSE_ENABLE`), which firmware disarms after each event.
    pub fn aq_get_link_status(&self) -> Result<LinkInfo, I40eError> {
        let mut params = [0u8; 16];
        params[0] = 3;
        let (_, wb) = self.aq_send(AqOpcode::GetLinkStatus, params, None, 0)?;
        Ok(LinkInfo::parse(&wb.params))
    }

    /// Attach to the PF's main VSI the way the built-in `initialize`
    /// does (Linux `i40e_setup_pf_switch` / `i40e_add_vsi`'s main-VSI
    /// arm): find the single VSI element in the switch configuration, read
    /// its context, keep VLAN tags in the frame bytes, and map TC0 to the
    /// one contiguous queue pair this module drives. Returns
    /// `qs_handle[0]`, the TX queue context's `rdylist`.
    pub fn configure_main_vsi(&mut self) -> Result<u16, I40eError> {
        let switch = self.aq_get_switch_config()?;
        let main = switch.main_vsi().ok_or(I40eError::NoMainVsi)?;
        self.vsi_seid = main.seid;
        self.vsi = self.aq_get_vsi_params(main.seid)?;
        self.aq_keep_vlan_headers()?;
        self.aq_configure_queue_map(1)?;
        Ok(self.vsi.qs_handle_0)
    }

    /// `i40e_shutdown_adminq`: tell firmware the driver is unloading
    /// (`queue_shutdown` with `I40E_AQ_DRIVER_UNLOADING`), then clear both
    /// queues' registers so firmware stops using the rings.
    pub fn shutdown_aq(&self) {
        let mut params = [0u8; 16];
        params[0] = 1;
        let _ = self.aq_send(AqOpcode::QueueShutdown, params, None, 0);
        let mmio = &*self.csr;
        for reg in [
            REG_PF_ATQH,
            REG_PF_ATQT,
            REG_PF_ATQLEN,
            REG_PF_ATQBAL,
            REG_PF_ATQBAH,
            REG_PF_ARQH,
            REG_PF_ARQT,
            REG_PF_ARQLEN,
            REG_PF_ARQBAL,
            REG_PF_ARQBAH,
        ] {
            wr(mmio, reg, 0);
        }
        self.stalled.set(true);
    }
}
