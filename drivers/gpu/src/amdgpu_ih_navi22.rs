// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Navi22 OSSSYS 5.0.3 interrupt handler ring, host delivery and SOC15 IV
//! dispatch. Linux navi10_ih.c, amdgpu_ih.c, amdgpu_irq.c and nbio_v2_3.c
//! (ih_control/ih_doorbell_range); osssys_5_0_0_{offset,sh_mask}.h. Linux
//! sizes only RB0 for navy_flounder (navi10_ih_sw_init sets ih1/ih2 ring_size
//! to zero), so RB1/RB2 stay disabled. No KFD forwarding, retry CAM or soft ring.
//!
//! Deliberate differences from Linux, each forced by the current NARF state:
//! - The 256 KiB ring and its wptr writeback live in owned VRAM, addressed with
//!   MC_SPACE=4 through the VMID0 system aperture amdgpu_gmc_navi22 programs.
//!   Linux uses GTT, but NARF VMID0 has no system-memory PTEs yet. CPU reads go
//!   through BAR0 after an HDP read-cache invalidation.
//! - The rptr is written through IH_RB_RPTR with the IH doorbell disabled (the
//!   use_doorbell=false branch of navi10_ih_doorbell_rptr/ih_doorbell_range):
//!   this owner has no BAR2 mapping. Linux's doorbell index would be
//!   AMDGPU_NAVI10_DOORBELL_IH << 1 = 0x2f0.
//! - Delivery is MSI-X entry 0, then MSI, then observable polling. Probe has
//!   set INTX_DISABLE, so there is no legacy INTx route.
//!
//! A single task drains RB0 for MSI/MSI-X. The hard IRQ records the edge and
//! wakes the drain task; decoding wakes only the source mailbox receiving an IV.
//! The drain budget reschedules that same task. Unrouted and polling delivery
//! retain timer-based sampling, and explicit probes can sample the ring directly.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as ip,
    amdgpu_psp_ring::bank,
    amdgpu_vram::{Pool, Reservation},
};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering},
    task::{Context, Poll, Waker},
};
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};

const RING: u64 = 256 * 1024; // linux: IH_RING_SIZE
const BYTES: u64 = RING + 4096; // ring, then a writeback page
const WPTR_WB: u64 = RING;
const MASK: u32 = (RING - 1) as u32;
const RB_SIZE: u32 = 16; // linux: n/a (order_base_2(IH_RING_SIZE / 4), amdgpu_ih_ring_init)
const BATCH: usize = 32; // linux: AMDGPU_IH_MAX_NUM_IVS
const ROUNDS: usize = 8; // linux: n/a (NARF drain policy)
/// Drains restarted because an interrupt arrived meanwhile (Linux
/// `amdgpu_ih_process` restarts while its `count` budget lasts).
const RESTARTS: usize = 16;
const QUEUE: usize = 64; // linux: n/a (NARF mailbox depth)
const SLOTS: usize = 64; // linux: n/a (NARF subscriber slots)
const CLIENTS: u8 = 0x20; // linux: SOC15_IH_CLIENTID_MAX
const NO_VECTOR: u16 = 0x100; // linux: n/a (NARF sentinel)

// OSSSYS 5.0.0 offsets, BASE_IDX 0. WPTR_ADDR_HI/LO are reversed vs OSSSYS 4.0.
// linux-ctx: hdr=oss seg=0
const RB_CNTL: u32 = 0x80; // linux: mmIH_RB_CNTL
const RB_BASE: u32 = 0x81; // linux: mmIH_RB_BASE
const RB_BASE_HI: u32 = 0x82; // linux: mmIH_RB_BASE_HI
const RB_RPTR: u32 = 0x83; // linux: mmIH_RB_RPTR
const RB_WPTR: u32 = 0x84; // linux: mmIH_RB_WPTR
const WPTR_ADDR_HI: u32 = 0x85; // linux: mmIH_RB_WPTR_ADDR_HI
const WPTR_ADDR_LO: u32 = 0x86; // linux: mmIH_RB_WPTR_ADDR_LO
const DOORBELL_RPTR: u32 = 0x87; // linux: mmIH_DOORBELL_RPTR
const RB_CNTL_RING1: u32 = 0x8c; // linux: mmIH_RB_CNTL_RING1
const RB_CNTL_RING2: u32 = 0x98; // linux: mmIH_RB_CNTL_RING2
/// linux: mmIH_CNTL2
const IH_CNTL2: u32 = 0xc1;
// NBIO 2.3 offsets, BASE_IDX 2.
// linux-ctx: hdr=nbio seg=2
const INTERRUPT_CNTL: u32 = 0xf1; // linux: mmINTERRUPT_CNTL
const INTERRUPT_CNTL2: u32 = 0xf2; // linux: mmINTERRUPT_CNTL2
const REMAP_HDP_FLUSH: u32 = 0x12d; // linux: mmREMAP_HDP_MEM_FLUSH_CNTL
const IH_DOORBELL_RANGE: u32 = 0x1d2; // linux: mmBIF_IH_DOORBELL_RANGE
/// linux-ctx: hdr=hdp seg=0
const HDP_READ_CACHE_INVALIDATE: u32 = 0xd1; // linux: mmHDP_READ_CACHE_INVALIDATE

// linux-ctx: reset
// IH_RB_CNTL fields.
const ENABLE: u32 = 1; // linux: IH_RB_CNTL__RB_ENABLE_MASK
const GPU_TS: u32 = 1 << 7; // linux: IH_RB_CNTL__RB_GPU_TS_ENABLE_MASK
const WRITEBACK: u32 = 1 << 8; // linux: IH_RB_CNTL__WPTR_WRITEBACK_ENABLE_MASK
const OVERFLOW_ENABLE: u32 = 1 << 16; // linux: IH_RB_CNTL__WPTR_OVERFLOW_ENABLE_MASK
const ENABLE_INTR: u32 = 1 << 17; // linux: IH_RB_CNTL__ENABLE_INTR_MASK
const MC_SNOOP: u32 = 1 << 20; // linux: IH_RB_CNTL__MC_SNOOP_MASK
const RPTR_REARM: u32 = 1 << 21; // linux: IH_RB_CNTL__RPTR_REARM_MASK
const MC_RO: u32 = 1 << 22; // linux: IH_RB_CNTL__MC_RO_MASK
const MC_VMID: u32 = 0xf << 24; // linux: IH_RB_CNTL__MC_VMID_MASK
const MC_SPACE: u32 = 7 << 28; // linux: IH_RB_CNTL__MC_SPACE_MASK
const OVERFLOW_CLEAR: u32 = 1 << 31; // linux: IH_RB_CNTL__WPTR_OVERFLOW_CLEAR_MASK
const SIZE_MASK: u32 = 0x3e; // linux: IH_RB_CNTL__RB_SIZE_MASK
const THRESHOLD: u32 = 0xf000; // linux: IH_RB_CNTL_RING1__RB_USED_INT_THRESHOLD_MASK
const RB_OVERFLOW: u32 = 1; // linux: IH_RB_WPTR__RB_OVERFLOW_MASK
                            // IH_CNTL2 SELF_IV_FORCE_WPTR_UPDATE_{TIMEOUT,ENABLE}.
const FORCE_TIMEOUT: u32 = 0x1f; // linux: IH_CNTL2__SELF_IV_FORCE_WPTR_UPDATE_TIMEOUT_MASK
/// linux: IH_CNTL2__SELF_IV_FORCE_WPTR_UPDATE_ENABLE_MASK
const FORCE_ENABLE: u32 = 1 << 8;
// INTERRUPT_CNTL IH_DUMMY_RD_OVERRIDE / IH_REQ_NONSNOOP_EN, range SIZE.
const DUMMY_RD_OVERRIDE: u32 = 1; // linux: INTERRUPT_CNTL__IH_DUMMY_RD_OVERRIDE_MASK
const REQ_NONSNOOP: u32 = 1 << 3; // linux: INTERRUPT_CNTL__IH_REQ_NONSNOOP_EN_MASK
const DOORBELL_SIZE: u32 = 0x1f << 16; // linux: BIF_IH_DOORBELL_RANGE__SIZE_MASK

/// SOC15 client and source ids. Clients: soc15_ih_clientid.h; sources from
/// the matching ivsrcid headers and the Linux IP handlers that register them.
pub mod source {
    use super::Source;
    pub mod client {
        pub const IH: u8 = 0x00; // linux: SOC15_IH_CLIENTID_IH
        pub const DCE: u8 = 0x04; // linux: SOC15_IH_CLIENTID_DCE
        /// SOC15_IH_CLIENTID_VCN1 (UVD1) and SOC15_IH_CLIENTID_VCN (UVD).
        pub const VCN1: u8 = 0x0e; // linux: SOC15_IH_CLIENTID_VCN1
        pub const VCN: u8 = 0x10; // linux: SOC15_IH_CLIENTID_VCN
        pub const SDMA0: u8 = 0x08; // linux: SOC15_IH_CLIENTID_SDMA0
        pub const SDMA1: u8 = 0x09; // linux: SOC15_IH_CLIENTID_SDMA1
        pub const SDMA2: u8 = 0x01; // linux: SOC15_IH_CLIENTID_SDMA2
        pub const SDMA3: u8 = 0x05; // linux: SOC15_IH_CLIENTID_SDMA3_Sienna_Cichlid
        pub const THM: u8 = 0x0f; // linux: SOC15_IH_CLIENTID_THM
        pub const VMC: u8 = 0x12; // linux: SOC15_IH_CLIENTID_VMC
        pub const GRBM_CP: u8 = 0x14; // linux: SOC15_IH_CLIENTID_GRBM_CP
        pub const ROM_SMUIO: u8 = 0x16; // linux: SOC15_IH_CLIENTID_ROM_SMUIO
        pub const UTCL2: u8 = 0x1b; // linux: SOC15_IH_CLIENTID_UTCL2
        pub const MP1: u8 = 0x1f; // linux: SOC15_IH_CLIENTID_MP1
    }
    const fn s(client: u8, src: u8) -> Source {
        Source { client, src }
    }
    /// gfx_v10_0_sw_init: GFX_10_1__SRCID__CP_* on GRBM_CP. ring_id is the
    /// ME/pipe/queue, see [`super::Iv::cp_queue`].
    // linux-lit: 181=GFX_10_1__SRCID__CP_EOP_INTERRUPT
    pub const GFX_EOP: Source = s(client::GRBM_CP, 181);
    // linux-lit: 183=GFX_10_1__SRCID__CP_BAD_OPCODE_ERROR
    pub const GFX_BAD_OPCODE: Source = s(client::GRBM_CP, 183);
    // linux-lit: 184=GFX_10_1__SRCID__CP_PRIV_REG_FAULT
    pub const GFX_PRIV_REG: Source = s(client::GRBM_CP, 184);
    // linux-lit: 185=GFX_10_1__SRCID__CP_PRIV_INSTR_FAULT
    pub const GFX_PRIV_INSTR: Source = s(client::GRBM_CP, 185);
    /// sdma_v5_2_sw_init: SDMA{0,1}_5_0__SRCID__SDMA_TRAP; src_data[0] carries
    /// the TRAP packet INT_CONTEXT and ring_id 0 is the gfx queue.
    // linux-lit: 224=SDMA0_5_0__SRCID__SDMA_TRAP
    pub const SDMA0_TRAP: Source = s(client::SDMA0, 224);
    // linux-lit: 224=SDMA1_5_0__SRCID__SDMA_TRAP
    pub const SDMA1_TRAP: Source = s(client::SDMA1, 224);
    // linux-lit: 224=SDMA2_5_0__SRCID__SDMA_TRAP
    pub const SDMA2_TRAP: Source = s(client::SDMA2, 224);
    // linux-lit: 224=SDMA3_5_0__SRCID__SDMA_TRAP
    pub const SDMA3_TRAP: Source = s(client::SDMA3, 224);
    /// vcn_v3_0_sw_init: VCN_2_0__SRCID__UVD_SYSTEM_MESSAGE_INTERRUPT (decode)
    /// and UVD_ENC_GENERAL_PURPOSE + j (encode ring j) per instance client;
    /// jpeg_v3_0_sw_init: VCN_2_0__SRCID__JPEG_DECODE on the VCN client.
    // linux-lit: 124=VCN_2_0__SRCID__UVD_SYSTEM_MESSAGE_INTERRUPT
    pub const VCN0_DEC: Source = s(client::VCN, 124);
    // linux-lit: 119=VCN_2_0__SRCID__UVD_ENC_GENERAL_PURPOSE; 120=VCN_2_0__SRCID__UVD_ENC_LOW_LATENCY
    pub const VCN0_ENC: [Source; 2] = [s(client::VCN, 119), s(client::VCN, 120)];
    // linux-lit: 124=VCN_2_0__SRCID__UVD_SYSTEM_MESSAGE_INTERRUPT
    pub const VCN1_DEC: Source = s(client::VCN1, 124);
    // linux-lit: 119=VCN_2_0__SRCID__UVD_ENC_GENERAL_PURPOSE; 120=VCN_2_0__SRCID__UVD_ENC_LOW_LATENCY
    pub const VCN1_ENC: [Source; 2] = [s(client::VCN1, 119), s(client::VCN1, 120)];
    // linux-lit: 153=VCN_2_0__SRCID__JPEG_DECODE
    pub const JPEG_DEC: Source = s(client::VCN, 153);
    /// gmc_v10_0_sw_init: VMC (MMHUB) and UTCL2 (GFXHUB) faults.
    // linux-lit: 0=VMC_1_0__SRCID__VM_FAULT
    pub const VMC_FAULT: Source = s(client::VMC, 0);
    // linux-lit: 0=UTCL2_1_0__SRCID__FAULT
    pub const UTCL2_FAULT: Source = s(client::UTCL2, 0);
    /// DCN_1_0__SRCID__DC_HPD1_INT is shared by every HPD and HPD-RX line;
    /// src_data[0] is the context id, see [`super::Iv::hpd`].
    // linux-lit: 9=DCN_1_0__SRCID__DC_HPD1_INT
    pub const DCN_HPD: Source = s(client::DCE, 9);
    // linux-lit: 0x68=DCN_1_0__SRCID__DMCUB_OUTBOX_LOW_PRIORITY_READY_INT
    pub const DCN_DMUB_OUTBOX: Source = s(client::DCE, 0x68);
    /// smu_v11_0_register_irq_handler: thermal L2H/H2L, CTF GPIO19, SMU.
    // linux-lit: 0=THM_11_0__SRCID__THM_DIG_THERM_L2H
    pub const THERMAL_HIGH: Source = s(client::THM, 0);
    // linux-lit: 1=THM_11_0__SRCID__THM_DIG_THERM_H2L
    pub const THERMAL_LOW: Source = s(client::THM, 1);
    // linux-lit: 83=SMUIO_11_0__SRCID__SMUIO_GPIO19
    pub const THERMAL_CTF: Source = s(client::ROM_SMUIO, 83);
    // linux: n/a (0xfe = SMU_IH_INTERRUPT_ID_TO_DRIVER, smu_cmn.h; not in checker sets)
    pub const SMU_TO_DRIVER: Source = s(client::MP1, 0xfe);
    /// Vblank as amdgpu_dm uses it on DCN: OTG VSTARTUP (DC_D1_OTG_VSTARTUP + n).
    pub const fn vblank(otg: u8) -> Option<Source> {
        if otg < 6 {
            // linux-lit: 0x3c=DCN_1_0__SRCID__DC_D1_OTG_VSTARTUP
            Some(s(client::DCE, 0x3c + otg))
        } else {
            None
        }
    }
    /// OTGn_IHC_V_UPDATE_NO_LOCK_INTERRUPT, n starting at OTG0 (0x57).
    pub const fn vupdate(otg: u8) -> Option<Source> {
        if otg < 6 {
            // linux-lit: 0x57=DCN_1_0__SRCID__OTG0_IHC_V_UPDATE_NO_LOCK_INTERRUPT
            Some(s(client::DCE, 0x57 + otg))
        } else {
            None
        }
    }
    /// HUBPn_FLIP_INTERRUPT (0x4f + n).
    pub const fn pflip(hubp: u8) -> Option<Source> {
        if hubp < 6 {
            // linux-lit: 0x4f=DCN_1_0__SRCID__HUBP0_FLIP_INTERRUPT
            Some(s(client::DCE, 0x4f + hubp))
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    DeviceGone,
    Timeout,
    /// The engine asked to raise the event did not submit it.
    Source,
    Closed(Closed),
}
/// Terminal outcome delivered to every waiter instead of a hang.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// This subscription was revoked or replaced by a newer generation.
    Revoked,
    Disabled,
    DeviceLost,
    AuthorityRevoked,
    /// Ring programming failed; no interrupts will be delivered.
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Programming,
    Enabled,
    Disabled,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Pending,
    MsiX { vector: u8 },
    Msi { vector: u8 },
    Polling,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub client: u8,
    pub src: u8,
}
/// Decoded 32-byte SOC15 IV (amdgpu_ih_decode_iv_helper).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iv {
    pub client: u8,
    pub src: u8,
    pub ring_id: u8,
    pub vmid: u8,
    pub vmid_src: bool,
    pub timestamp: u64,
    pub timestamp_src: bool,
    pub pasid: u16,
    pub node_id: u8,
    pub src_data: [u32; 4],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpQueue {
    pub me: u8,
    pub pipe: u8,
    pub queue: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFault {
    /// true for MMHUB (VMC client), false for GFXHUB (UTCL2).
    pub mmhub: bool,
    pub address: u64,
    pub retry: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hpd {
    pub instance: u8,
    pub rx: bool,
}
impl Iv {
    // linux: n/a (dword layout literals in amdgpu_ih.c:amdgpu_ih_decode_iv_helper)
    pub const fn decode(dw: [u32; 8]) -> Self {
        Self {
            client: dw[0] as u8,
            src: (dw[0] >> 8) as u8,
            ring_id: (dw[0] >> 16) as u8,
            vmid: ((dw[0] >> 24) & 0xf) as u8,
            vmid_src: dw[0] >> 31 != 0,
            timestamp: dw[1] as u64 | (((dw[2] & 0xffff) as u64) << 32),
            timestamp_src: dw[2] >> 31 != 0,
            pasid: dw[3] as u16,
            node_id: (dw[3] >> 16) as u8,
            src_data: [dw[4], dw[5], dw[6], dw[7]],
        }
    }
    pub const fn source(&self) -> Source {
        Source {
            client: self.client,
            src: self.src,
        }
    }
    /// gfx_v10_0_eop_irq ring_id layout.
    pub const fn cp_queue(&self) -> CpQueue {
        CpQueue {
            // linux: n/a (ring_id literals in gfx_v10_0.c:gfx_v10_0_eop_irq)
            me: (self.ring_id & 0x0c) >> 2,
            pipe: self.ring_id & 3,
            queue: (self.ring_id & 0x70) >> 4,
        }
    }
    /// gmc_v10_0_process_interrupt address/flag decode.
    pub const fn page_fault(&self) -> Option<PageFault> {
        if self.src != 0
            || (self.client != source::client::VMC && self.client != source::client::UTCL2)
        {
            return None;
        }
        Some(PageFault {
            mmhub: self.client == source::client::VMC,
            // linux: n/a (literals in gmc_v10_0.c:gmc_v10_0_process_interrupt)
            address: ((self.src_data[0] as u64) << 12) | (((self.src_data[1] & 0xf) as u64) << 44),
            // linux-lit: 0x80=AMDGPU_GMC9_FAULT_SOURCE_DATA_RETRY
            retry: self.src_data[1] & 0x80 != 0,
            // linux-lit: 0x20=AMDGPU_GMC9_FAULT_SOURCE_DATA_WRITE
            write: self.src_data[1] & 0x20 != 0,
        })
    }
    /// irq_service_dcn30 HPD context ids: 0..5 HPDn, 6..11 HPDn_RX.
    pub const fn hpd(&self) -> Option<Hpd> {
        // linux-lit: 9=DCN_1_0__SRCID__DC_HPD1_INT; 11=DCN_1_0__CTXID__DC_HPD6_RX_INT
        if self.client != source::client::DCE || self.src != 9 || self.src_data[0] > 11 {
            return None;
        }
        let context = self.src_data[0] as u8;
        Some(Hpd {
            instance: context % 6, // linux-lit: 6=DCN_1_0__CTXID__DC_HPD1_RX_INT
            rx: context >= 6,      // linux-lit: 6=DCN_1_0__CTXID__DC_HPD1_RX_INT
        })
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub interrupts: u64,
    pub drained: u64,
    pub unhandled: u64,
    pub malformed: u64,
    pub overflows: u64,
    /// IVs a full subscriber mailbox discarded (oldest first).
    pub dropped: u64,
    /// Drains that found IVs with no interrupt recorded since the last drain.
    pub unsignalled: u64,
    pub watchdog: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    pub iv: Iv,
    /// The host vector fired between submission and observation.
    pub interrupt: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub delivery: Delivery,
    /// The previous owner left RB0 enabled; it was disabled before reprogramming.
    pub inherited: bool,
    pub proof: Option<Result<Proof, Error>>,
    pub stats: Stats,
}

#[derive(Clone, Copy, Debug)]
struct Layout {
    oss: u64,
    nbio: u64,
    /// HDP 5.0's read cache, invalidated before each ring read. HDP 5.2.1
    /// has none: no `HDP_READ_CACHE_INVALIDATE`, and no cache fields left in
    /// `HDP_MISC_CNTL` (`hdp_5_2_1_sh_mask.h`), as `hdp_v5_2_funcs` has no
    /// `invalidate_hdp`.
    hdp: Option<u64>,
    /// NBIO 7.2, whose IH doorbell range is the GDC0 register reached through
    /// the PCIe port pair. NBIO 2.3's is `BIF_IH_DOORBELL_RANGE` in `nbio`.
    nbio_v7_2: Option<crate::amdgpu_nbio_v7_2::Banks>,
    self_wptr_update: bool,
}
/// Linux force_update_wptr_for_self_int is a no-op before 5.0.3.
fn self_wptr_update(gpu: &AmdGpu) -> bool {
    gpu.ip_blocks.iter().any(|b| {
        b.hw_id == ip::HW_ID_OSSSYS
            && b.instance == 0
            && (b.major, b.minor, b.revision) >= (5, 0, 3)
    })
}
impl Layout {
    fn resolve(gpu: &AmdGpu) -> Result<Self, Error> {
        if gpu.chip.vid != crate::amdgpu::AMD_VENDOR
            || gpu.chip.did != crate::amdgpu::NAVI22
            || gpu.regs.len < 0x7f004
        {
            return Err(Error::Unsupported);
        }
        Self::resolve_for(gpu, &[(5, 0, 3)])
    }
    fn resolve_rdna2(gpu: &AmdGpu) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        bank(gpu, ip::HW_ID_GC, &[profile.gc_version], 0, 0).map_err(|_| Error::Unsupported)?;
        Self::resolve_for(gpu, crate::amdgpu_rdna2::IH_OSSSYS_VERSIONS)
    }
    fn resolve_for(gpu: &AmdGpu, oss_versions: &[(u8, u8, u8)]) -> Result<Self, Error> {
        if gpu.regs.len < 0x7f004 {
            return Err(Error::Unsupported);
        }
        let resolve = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        Ok(Self {
            oss: resolve(ip::HW_ID_OSSSYS, oss_versions, 0, IH_CNTL2)?,
            self_wptr_update: self_wptr_update(gpu),
            nbio_v7_2: None,
            nbio: resolve(
                ip::HW_ID_NBIF,
                &[
                    (2, 3, 0),
                    (2, 3, 1),
                    (2, 3, 2),
                    (3, 3, 0),
                    (3, 3, 1),
                    (3, 3, 2),
                    (3, 3, 3),
                ],
                2,
                IH_DOORBELL_RANGE,
            )?,
            hdp: Some(resolve(
                ip::HW_ID_HDP,
                &[(5, 0, 0), (5, 0, 1), (5, 0, 2), (5, 0, 3), (5, 0, 4)],
                0,
                HDP_READ_CACHE_INVALIDATE,
            )?),
        })
    }
    /// Raphael: GC 10.3.6 with `navi10_ih` on OSSSYS 5.0.x/5.2.x, NBIO 7.2 and
    /// HDP 5.2.0/5.2.1. NBIO 7.2 keeps `INTERRUPT_CNTL`/`2` and the HDP remap at
    /// their NBIO 2.3 offsets on segment 2; only the doorbell range moves.
    fn resolve_raphael(gpu: &AmdGpu) -> Result<Self, Error> {
        if crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            != Some(&crate::amdgpu_rdna2::RAPHAEL)
            || gpu.regs.len < 0x7f004
        {
            return Err(Error::Unsupported);
        }
        let resolve = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        resolve(ip::HW_ID_GC, &[(10, 3, 6)], 0, 0)?;
        resolve(
            ip::HW_ID_HDP,
            crate::amdgpu_rdna2::RAPHAEL_HDP_VERSIONS,
            0,
            0,
        )?;
        let banks = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        Ok(Self {
            oss: resolve(
                ip::HW_ID_OSSSYS,
                crate::amdgpu_rdna2::NAVI10_IH_OSSSYS_VERSIONS,
                0,
                IH_CNTL2,
            )?,
            nbio: banks.bif,
            // amdgpu_device_invalidate_hdp skips native x86 APUs on either revision.
            hdp: None,
            nbio_v7_2: Some(banks),
            self_wptr_update: self_wptr_update(gpu),
        })
    }
    /// Rembrandt: GC 10.3.3 with `navi10_ih` on OSSSYS 5.0.x/5.2.x, NBIO 7.2 and
    /// HDP 5.2.1. NBIO 7.2 keeps `INTERRUPT_CNTL`/`2` and the HDP remap at
    /// their NBIO 2.3 offsets on segment 2; only the doorbell range moves.
    fn resolve_rembrandt(gpu: &AmdGpu) -> Result<Self, Error> {
        if crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            != Some(&crate::amdgpu_rdna2::REMBRANDT)
            || gpu.regs.len < 0x7f004
        {
            return Err(Error::Unsupported);
        }
        let profile = &crate::amdgpu_rdna2::REMBRANDT;
        let resolve = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        resolve(ip::HW_ID_GC, &[profile.gc_version], 0, 0)?;
        resolve(ip::HW_ID_HDP, &[(5, 2, 1)], 0, 0)?;
        let banks = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        Ok(Self {
            oss: resolve(
                ip::HW_ID_OSSSYS,
                crate::amdgpu_rdna2::NAVI10_IH_OSSSYS_VERSIONS,
                0,
                IH_CNTL2,
            )?,
            nbio: banks.bif,
            hdp: None,
            nbio_v7_2: Some(banks),
            self_wptr_update: self_wptr_update(gpu),
        })
    }
}
trait Io: Send {
    fn read(&mut self, address: u64) -> u32;
    fn write(&mut self, address: u64, value: u32);
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32;
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32);
}
#[derive(Debug)]
struct Mmio(MmioRegion);
impl Io for Mmio {
    fn read(&mut self, address: u64) -> u32 {
        // SAFETY: Layout bounds OSSSYS/NBIO/HDP and the HDP remap. The
        // exclusive owner invokes every I/O batch under live PCI authority.
        unsafe { self.0.read32(address) }
    }
    fn write(&mut self, address: u64, value: u32) {
        // SAFETY: same validated register mapping and live authority.
        unsafe { self.0.write32(address, value) };
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        // SAFETY: offsets are bounded by the retained BYTES ring allocation.
        unsafe { map.read32(offset) }
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        // SAFETY: same retained allocation and bounded dword offsets.
        unsafe { map.write32(offset, value) };
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn checked(value: u32) -> Result<u32, Error> {
    if value == u32::MAX {
        Err(Error::DeviceGone)
    } else {
        Ok(value)
    }
}
async fn delay(us: u64) {
    narf_time::SleepUntil::new(narf_time::Deadline::after_us(us).as_instant()).await;
}
#[derive(Clone, Copy, Debug, Default)]
struct Batch {
    count: usize,
    more: bool,
    overflow: bool,
    malformed: u64,
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    layout: Layout,
    memory: Reservation,
    /// Bus address for NBIO's dummy read (Linux adev->dummy_page_addr).
    dummy: u64,
    state: State,
    rptr: u32,
    inherited: bool,
}
impl<I: Io> Engine<I> {
    fn access<T>(
        &mut self,
        f: impl FnOnce(&mut I, Layout) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (io, layout) = (&mut self.io, self.layout);
        self.authority
            .invoke(Op(|| f(io, layout)))
            .map_err(|_| Error::Revoked)?
    }
    fn reg(l: Layout, reg: u32) -> u64 {
        l.oss + u64::from(reg) * 4
    }
    fn nbio(l: Layout, reg: u32) -> u64 {
        l.nbio + u64::from(reg) * 4
    }
    fn update(io: &mut I, address: u64, mask: u32, value: u32) -> Result<u32, Error> {
        let next = (checked(io.read(address))? & !mask) | value;
        io.write(address, next);
        Ok(next)
    }
    /// `nbio_v7_2_ih_doorbell_range(use_doorbell = false)`: read the GDC0
    /// range through the port pair and write it back with SIZE cleared, under
    /// the index latch Raphael's display clock manager shares.
    fn port_doorbell_off(io: &mut I, banks: crate::amdgpu_nbio_v7_2::Banks) -> Result<(), Error> {
        use crate::amdgpu_nbio_v7_2 as nbio;
        let address = banks
            .port_address(nbio::GDC0_IH_DOORBELL_RANGE)
            .ok_or(Error::Invalid)?;
        let (index, data) = banks.port_pair();
        crate::amdgpu_smn::with_latch(|| {
            io.write(index, address);
            io.read(index);
            let old = checked(io.read(data))?;
            io.write(index, address);
            io.read(index);
            io.write(data, nbio::ih_doorbell_range(old, None));
            io.read(data);
            Ok(())
        })
    }
    /// Read-only checks; must succeed before any host routing or writes.
    fn preflight(&mut self) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        let address = self.memory.address();
        if address % 256 != 0 || address.checked_add(BYTES).is_none_or(|end| end > 1 << 48) {
            return Err(Error::Invalid);
        }
        let inherited = self.access(|io, l| {
            // linux: n/a (MMIO_REG_HOLE_OFFSET = 0x80000 - PAGE_SIZE, nbio_v2_3.c)
            if checked(io.read(Self::nbio(l, REMAP_HDP_FLUSH)))? != 0x7f000 {
                return Err(Error::Invalid);
            }
            Ok(checked(io.read(Self::reg(l, RB_CNTL)))? & ENABLE != 0)
        })?;
        self.inherited = inherited;
        Ok(())
    }
    /// navi10_ih_toggle_ring_interrupts(ring 0).
    fn toggle(io: &mut I, l: Layout, enable: bool) -> Result<(), Error> {
        let bits = if enable { ENABLE | ENABLE_INTR } else { 0 };
        Self::update(
            io,
            Self::reg(l, RB_CNTL),
            ENABLE | ENABLE_INTR | GPU_TS,
            bits | GPU_TS,
        )?;
        if !enable {
            io.write(Self::reg(l, RB_RPTR), 0);
            io.write(Self::reg(l, RB_WPTR), 0);
        }
        Ok(())
    }
    /// force_update_wptr_for_self_int(adev, 0, 8, enable), OSSSYS >= 5.0.3.
    fn self_int(io: &mut I, l: Layout, enable: bool) -> Result<(), Error> {
        if !l.self_wptr_update {
            return Ok(());
        }
        let cntl2 = checked(io.read(Self::reg(l, IH_CNTL2)))?;
        let cntl2 =
            // linux: n/a (timeout 8, navi10_ih.c:navi10_ih_irq_init)
            (cntl2 & !(FORCE_TIMEOUT | FORCE_ENABLE)) | 8 | if enable { FORCE_ENABLE } else { 0 };
        Self::update(io, Self::reg(l, RB_CNTL_RING1), THRESHOLD, 0)?;
        Self::update(io, Self::reg(l, RB_CNTL_RING2), THRESHOLD, 0)?;
        io.write(Self::reg(l, IH_CNTL2), cntl2);
        Ok(())
    }
    /// navi10_ih_irq_init with nbio_v2_3 ih_control/ih_doorbell_range. No
    /// IH_CHICKEN write: Linux sets MC_SPACE_GPA only for direct firmware load.
    fn program(&mut self, msi: bool) -> Result<(), Error> {
        self.state = State::Programming;
        let address = self.memory.address();
        let writeback = address + WPTR_WB;
        let dummy = self.dummy;
        let map = self.memory.mapping();
        self.access(|io, l| {
            for offset in (0..BYTES).step_by(4) {
                io.write_memory(map, offset, 0);
            }
            fence(Ordering::SeqCst);
            // linux: n/a (MMIO_REG_HOLE_OFFSET write, amdgpu_hdp_generic_flush)
            io.write(0x7f000, 0);
            io.read(Self::nbio(l, 0xc3)); // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
            fence(Ordering::SeqCst);
            Ok(())
        })?;
        // Publish before IH can retain the ring/writeback address.
        self.memory.publish();
        self.access(|io, l| {
            Self::toggle(io, l, false)?;
            // linux: n/a (dummy_page_addr >> 8, nbio_v2_3.c:nbio_v2_3_ih_control)
            io.write(Self::nbio(l, INTERRUPT_CNTL2), (dummy >> 8) as u32);
            // Dummy read off with MSI, on without. NONSNOOP stays 0 as Linux.
            Self::update(
                io,
                Self::nbio(l, INTERRUPT_CNTL),
                DUMMY_RD_OVERRIDE | REQ_NONSNOOP,
                0,
            )?;
            io.write(Self::reg(l, RB_BASE), (address >> 8) as u32);
            // linux: n/a (literals in navi10_ih.c:navi10_ih_enable_ring)
            io.write(Self::reg(l, RB_BASE_HI), ((address >> 40) & 0xff) as u32);
            Self::update(
                io,
                Self::reg(l, RB_CNTL),
                MC_SPACE
                    | OVERFLOW_CLEAR
                    | OVERFLOW_ENABLE
                    | SIZE_MASK
                    | WRITEBACK
                    | MC_SNOOP
                    | MC_RO
                    | MC_VMID
                    | RPTR_REARM,
                (4 << 28) // linux-lit: 28=IH_RB_CNTL__MC_SPACE__SHIFT
                    | OVERFLOW_CLEAR
                    | OVERFLOW_ENABLE
                    | (RB_SIZE << 1) // linux-lit: 1=IH_RB_CNTL__RB_SIZE__SHIFT
                    | WRITEBACK
                    | MC_SNOOP
                    | if msi { RPTR_REARM } else { 0 },
            )?;
            io.write(Self::reg(l, WPTR_ADDR_LO), writeback as u32 & !3);
            io.write(
                Self::reg(l, WPTR_ADDR_HI),
                // linux: n/a (literal in navi10_ih.c:navi10_ih_enable_ring)
                (writeback >> 32) as u32 & 0xffff,
            );
            io.write(Self::reg(l, RB_WPTR), 0);
            io.write(Self::reg(l, RB_RPTR), 0);
            io.write(Self::reg(l, DOORBELL_RPTR), 0);
            match l.nbio_v7_2 {
                None => {
                    Self::update(io, Self::nbio(l, IH_DOORBELL_RANGE), DOORBELL_SIZE, 0)?;
                }
                Some(banks) => Self::port_doorbell_off(io, banks)?,
            }
            Self::toggle(io, l, true)?;
            Self::self_int(io, l, true)
        })?;
        self.rptr = 0;
        self.state = State::Enabled;
        Ok(())
    }
    /// `IH_RB_CNTL.RPTR_REARM`, set only with MSI (`navi10_ih_enable_ring`).
    fn rearm(&mut self, msi: bool) -> Result<(), Error> {
        if self.state != State::Enabled {
            return Ok(());
        }
        let value = if msi { RPTR_REARM } else { 0 };
        self.access(|io, l| Self::update(io, Self::reg(l, RB_CNTL), RPTR_REARM, value).map(drop))
    }
    /// navi10_ih_get_wptr: writeback first, register only on overflow.
    fn wptr(io: &mut I, l: Layout, map: MmioRegion, rptr: &mut u32) -> Result<(u32, bool), Error> {
        let writeback = io.read_memory(map, WPTR_WB);
        if writeback & RB_OVERFLOW == 0 {
            return Ok((writeback & MASK, false));
        }
        let wptr = checked(io.read(Self::reg(l, RB_WPTR)))?;
        if wptr & RB_OVERFLOW == 0 {
            return Ok((wptr & MASK, false));
        }
        let wptr = wptr & !RB_OVERFLOW;
        // Resume from the oldest vector not yet overwritten.
        // linux: n/a (wptr + 32, navi10_ih.c:navi10_ih_get_wptr)
        *rptr = wptr.wrapping_add(32) & MASK;
        let cntl = Self::update(io, Self::reg(l, RB_CNTL), OVERFLOW_CLEAR, OVERFLOW_CLEAR)?;
        io.write(Self::reg(l, RB_CNTL), cntl & !OVERFLOW_CLEAR);
        Ok((wptr & MASK, true))
    }
    /// One bounded amdgpu_ih_process pass; always writes back the rptr.
    fn collect(&mut self, out: &mut [Iv; BATCH]) -> Result<Batch, Error> {
        let map = self.memory.mapping();
        let mut rptr = self.rptr;
        let batch = self.access(|io, l| {
            if let Some(hdp) = l.hdp {
                io.write(hdp + u64::from(HDP_READ_CACHE_INVALIDATE) * 4, 1);
                io.read(hdp + u64::from(HDP_READ_CACHE_INVALIDATE) * 4);
            }
            fence(Ordering::SeqCst);
            let (wptr, overflow) = Self::wptr(io, l, map, &mut rptr)?;
            let mut batch = Batch {
                overflow,
                ..Batch::default()
            };
            // IVs are 32 bytes; a misaligned pointer cannot be followed.
            if wptr % 32 != 0 {
                batch.malformed += 1;
            }
            let wptr = wptr & !31;
            rptr &= !31;
            while rptr != wptr && batch.count < BATCH {
                let mut dw = [0; 8];
                for (index, word) in dw.iter_mut().enumerate() {
                    *word = io.read_memory(map, u64::from(rptr) + index as u64 * 4);
                }
                rptr = (rptr + 32) & MASK;
                if dw[0] == u32::MAX {
                    checked(io.read(Self::reg(l, RB_CNTL)))?;
                }
                let iv = Iv::decode(dw);
                if dw[0] == u32::MAX || iv.client >= CLIENTS {
                    batch.malformed += 1;
                    continue;
                }
                out[batch.count] = iv;
                batch.count += 1;
            }
            batch.more = rptr != wptr;
            io.write(Self::reg(l, RB_RPTR), rptr);
            Ok(batch)
        });
        self.rptr = rptr;
        batch
    }
    /// navi10_ih_irq_disable register writes; the caller waits 1 ms.
    fn disable(&mut self) -> Result<(), Error> {
        if self.state != State::Enabled {
            return Err(Error::Busy);
        }
        self.state = State::Disabled;
        self.access(|io, l| {
            Self::self_int(io, l, false)?;
            Self::toggle(io, l, false)
        })?;
        self.rptr = 0;
        Ok(())
    }
}

#[derive(Debug)]
struct Slot {
    source: Source,
    generation: u64,
    queue: VecDeque<Iv>,
    waker: Option<Waker>,
    lost: u64,
}
#[derive(Debug, Default)]
struct Table {
    next: u64,
    slots: Vec<Slot>,
}
/// IRQ-visible state. The handler records the interrupt and wakes one drain task.
struct Hub {
    service: crate::amdgpu_ih::DrainWake,
    table: SharedRegistryLock<Table>,
    closed: AtomicU8,
    pending: AtomicBool,
    vector: AtomicU16,
    delivery: AtomicU8,
    interrupts: AtomicU64,
    drained: AtomicU64,
    unhandled: AtomicU64,
    malformed: AtomicU64,
    overflows: AtomicU64,
    dropped: AtomicU64,
    unsignalled: AtomicU64,
    watchdog: AtomicU64,
}
fn closed_code(reason: Closed) -> u8 {
    match reason {
        Closed::Revoked => 1,
        Closed::Disabled => 2,
        Closed::DeviceLost => 3,
        Closed::AuthorityRevoked => 4,
        Closed::Failed => 5,
    }
}
impl Hub {
    fn new() -> Self {
        Self {
            service: crate::amdgpu_ih::DrainWake::new(),
            table: SharedRegistryLock::new(Table::default()),
            closed: AtomicU8::new(0),
            pending: AtomicBool::new(false),
            vector: AtomicU16::new(NO_VECTOR),
            delivery: AtomicU8::new(0),
            interrupts: AtomicU64::new(0),
            drained: AtomicU64::new(0),
            unhandled: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            overflows: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            unsignalled: AtomicU64::new(0),
            watchdog: AtomicU64::new(0),
        }
    }
    /// Minimal IRQ-context work: record and leave decoding to task context.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn record_interrupt(&self) {
        self.interrupts.fetch_add(1, Ordering::Relaxed);
        self.pending.store(true, Ordering::Release);
        self.service.request();
    }
    /// Open again after `disable` for a re-armed ring: every subscription
    /// slot is dropped (their generations are never reused, so an old
    /// subscription's next poll finds none and ends `Revoked`), then the
    /// terminal reason is cleared.
    fn reopen(&self) {
        self.table.lock().slots.clear();
        self.pending.store(false, Ordering::Release);
        self.closed.store(0, Ordering::Release);
    }
    fn closed(&self) -> Result<(), Closed> {
        match self.closed.load(Ordering::Acquire) {
            0 => Ok(()),
            1 => Err(Closed::Revoked),
            2 => Err(Closed::Disabled),
            3 => Err(Closed::DeviceLost),
            4 => Err(Closed::AuthorityRevoked),
            _ => Err(Closed::Failed),
        }
    }
    /// Wake every parked waiter without closing (their next poll drains).
    fn kick(&self) {
        if self.vector().is_some() {
            self.service.request();
        } else {
            self.wake_subscribers();
        }
    }

    fn wake_subscribers(&self) {
        let mut wakers = [const { None }; SLOTS];
        {
            let mut table = self.table.lock();
            for (dst, slot) in wakers.iter_mut().zip(&mut table.slots) {
                *dst = slot.waker.take();
            }
        }
        wakers.into_iter().flatten().for_each(Waker::wake);
    }
    /// First terminal reason wins; every parked waiter is woken.
    fn close(&self, reason: Closed) {
        let _ = self.closed.compare_exchange(
            0,
            closed_code(reason),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.service.reset();
        self.wake_subscribers();
    }
    fn delivery(&self) -> Delivery {
        let vector = self.vector.load(Ordering::Acquire) as u8;
        match self.delivery.load(Ordering::Acquire) {
            1 => Delivery::MsiX { vector },
            2 => Delivery::Msi { vector },
            3 => Delivery::Polling,
            _ => Delivery::Pending,
        }
    }
    fn set_delivery(&self, delivery: Delivery) {
        let (kind, vector) = match delivery {
            Delivery::Pending => (0, NO_VECTOR),
            Delivery::MsiX { vector } => (1, u16::from(vector)),
            Delivery::Msi { vector } => (2, u16::from(vector)),
            Delivery::Polling => (3, NO_VECTOR),
        };
        self.vector.store(vector, Ordering::Release);
        self.delivery.store(kind, Ordering::Release);
    }
    fn vector(&self) -> Option<u8> {
        let vector = self.vector.load(Ordering::Acquire);
        (vector != NO_VECTOR).then_some(vector as u8)
    }
    /// Ring sampling period for deliveries with no interrupt: polling mode
    /// samples every millisecond, a ring not yet routed every 10 ms. MSI and
    /// MSI-X need none (Linux `navi10_ih` has no IH timer).
    fn watchdog_us(&self) -> Option<u64> {
        match self.delivery() {
            Delivery::Polling => Some(1000),
            Delivery::Pending => Some(10_000),
            Delivery::MsiX { .. } | Delivery::Msi { .. } => None,
        }
    }
    fn dispatch(&self, ivs: &[Iv], inline: Option<&Waker>) {
        // Dispatch can take each slot's waker only once under this lock.
        let mut wakers = [const { None }; SLOTS];
        let mut vacant = wakers.iter_mut();
        {
            let mut table = self.table.lock();
            for iv in ivs {
                let Some(slot) = table.slots.iter_mut().find(|s| s.source == iv.source()) else {
                    self.unhandled.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if slot.queue.len() >= QUEUE {
                    slot.queue.pop_front();
                    slot.lost += 1;
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
                slot.queue.push_back(*iv);
                // Leave the vector task's own waiter installed. It polls
                // immediately after releasing the engine. Other tasks,
                // including a router retained across resume, need a wake.
                if let (Some(current), Some(waiter)) = (inline, &slot.waker) {
                    if current.will_wake(waiter) {
                        continue;
                    }
                }
                if let Some(waker) = slot.waker.take() {
                    if let Some(dst) = vacant.next() {
                        *dst = Some(waker);
                    }
                }
            }
        }
        wakers.into_iter().flatten().for_each(Waker::wake);
    }
    fn stats(&self) -> Stats {
        let load = |v: &AtomicU64| v.load(Ordering::Relaxed);
        Stats {
            interrupts: load(&self.interrupts),
            drained: load(&self.drained),
            unhandled: load(&self.unhandled),
            malformed: load(&self.malformed),
            overflows: load(&self.overflows),
            dropped: load(&self.dropped),
            unsignalled: load(&self.unsignalled),
            watchdog: load(&self.watchdog),
        }
    }
}
trait Port: Send + Sync {
    fn hub(&self) -> &Hub;
    fn drain(&self) -> Result<usize, Closed> {
        self.drain_for(None)
    }
    fn drain_for(&self, inline: Option<&Waker>) -> Result<usize, Closed>;
}
struct Shared<I: Io> {
    hub: Hub,
    engine: SharedMutex<Engine<I>>,
}
impl<I: Io> Shared<I> {
    /// `navi10_ih_hw_fini` for an s0ix suspend (`Ih::suspend`): the ring
    /// disabled as `Engine::disable` does, the hub left open with every
    /// subscription.
    async fn suspend_ring(&self) -> Result<(), Error> {
        self.engine.lock().await.disable()
    }
    /// `navi10_ih_hw_init` after `suspend_ring` (`Ih::resume`): the engine
    /// back to Prepared with its read pointer at 0, so programming it again
    /// restarts the same ring. The hub and its subscriptions are kept.
    async fn resume_ring(&self) -> Result<(), Error> {
        let mut engine = self.engine.lock().await;
        if engine.state != State::Disabled {
            return Err(Error::Busy);
        }
        engine.state = State::Prepared;
        engine.rptr = 0;
        engine.inherited = false;
        Ok(())
    }
    /// The engine back to Prepared with its read pointer at 0, and the hub
    /// reopened with no subscriber (`Ih::rearm`).
    async fn rearm(&self) {
        {
            let mut engine = self.engine.lock().await;
            engine.state = State::Prepared;
            engine.rptr = 0;
            engine.inherited = false;
        }
        self.hub.reopen();
    }
}
impl<I: Io> Port for Shared<I> {
    fn hub(&self) -> &Hub {
        &self.hub
    }
    fn drain_for(&self, inline: Option<&Waker>) -> Result<usize, Closed> {
        let mut total = 0;
        for _ in 0..RESTARTS {
            // A busy engine: its holder re-checks `pending` once it lets go
            // (`redrain_if_pending`), so this waiter can park.
            let Some((n, more)) = self.drain_once(inline)? else {
                return Ok(total);
            };
            total += n;
            if more {
                // Continue on the next service poll once this budget is spent.
                self.hub.kick();
                return Ok(total);
            }
            // An interrupt that arrived while the engine was held found the
            // drain busy and left only `pending` behind: drain again now the
            // engine is free (Linux `amdgpu_ih_process` re-reads the write
            // pointer and restarts).
            if !self.pending_after_release() {
                return Ok(total);
            }
        }
        self.hub.kick();
        Ok(total)
    }
}

impl<I: Io> Shared<I> {
    /// One budgeted pass over the ring under the engine lock: IVs drained
    /// and whether more remain; `None` if another owner holds the engine.
    fn drain_once(&self, inline: Option<&Waker>) -> Result<Option<(usize, bool)>, Closed> {
        self.hub.closed()?;
        let Some(mut engine) = self.engine.try_lock() else {
            return Ok(None);
        };
        let signalled = self.hub.pending.swap(false, Ordering::SeqCst);
        if engine.state != State::Enabled {
            return Ok(Some((0, false)));
        }
        let mut total = 0;
        let mut more = false;
        for _ in 0..ROUNDS {
            let mut ivs = [Iv::default(); BATCH];
            let batch = match engine.collect(&mut ivs) {
                Ok(batch) => batch,
                Err(error) => {
                    engine.state = State::Failed;
                    let reason = if error == Error::Revoked {
                        Closed::AuthorityRevoked
                    } else {
                        Closed::DeviceLost
                    };
                    drop(engine);
                    self.hub.close(reason);
                    return Err(reason);
                }
            };
            let hub = &self.hub;
            hub.malformed.fetch_add(batch.malformed, Ordering::Relaxed);
            hub.overflows
                .fetch_add(u64::from(batch.overflow), Ordering::Relaxed);
            hub.drained.fetch_add(batch.count as u64, Ordering::Relaxed);
            hub.dispatch(&ivs[..batch.count], inline);
            total += batch.count;
            more = batch.more;
            if !more {
                break;
            }
        }
        if total != 0 && !signalled {
            self.hub.unsignalled.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Some((total, more)))
    }

    /// After letting go of the engine: whether an interrupt left IVs behind.
    fn pending_after_release(&self) -> bool {
        fence(Ordering::SeqCst);
        self.hub.pending.load(Ordering::SeqCst)
    }

    /// Every engine holder other than a drain calls this once it lets go: an
    /// interrupt that found the engine busy left its IVs behind for the
    /// holder to drain.
    fn redrain_if_pending(&self) {
        if self.pending_after_release() {
            let _ = Port::drain(self);
        }
    }

    /// The trap round trip that proves the route ([`prove`]). With MSI or
    /// MSI-X delivery nothing but the vector wakes a waiter (Linux
    /// `amdgpu_irq_handler` → `amdgpu_ih_process`; no IH timer), so a trap
    /// whose IV reached the ring with no interrupt for it shows the route
    /// delivers nothing and every later IV would wait forever. The ring is
    /// then sampled instead, as for a route that could not be programmed.
    async fn prove_route(
        &self,
        waiter: &mut Subscription,
        context: u32,
        interrupts: u64,
    ) -> Result<Proof, Error> {
        let result = prove(&self.hub, waiter, context, interrupts).await;
        if matches!(
            result,
            Ok(Proof {
                interrupt: false,
                ..
            })
        ) && matches!(
            self.hub.delivery(),
            Delivery::Msi { .. } | Delivery::MsiX { .. }
        ) {
            self.sample_ring().await;
        }
        result
    }

    /// Fall back to `Delivery::Polling`: `RPTR_REARM` clear as
    /// `program(false)` leaves it (`navi10_ih_enable_ring` sets it only with
    /// MSI), and the waiters parked on the vector alone re-plan onto the
    /// polling timer.
    async fn sample_ring(&self) {
        self.hub.set_delivery(Delivery::Polling);
        self.hub.service.reset();
        let _ = self.engine.lock().await.rearm(false);
        self.hub.kick();
    }
}

/// Cloneable dispatch endpoint for other Navi22 owners (rings, VM, DCN).
#[derive(Clone)]
pub struct Handle(Arc<dyn Port>);
impl core::fmt::Debug for Handle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handle")
            .field("delivery", &self.delivery())
            .finish_non_exhaustive()
    }
}
impl Handle {
    /// Uses NARF's generation-tagged DrainWake (drivers/gpu/src/amdgpu_ih.rs,
    /// https://github.com/hodgesds/narf at 52988f71d).
    /// After the boot trap proof, hand the vector drain to the fence
    /// router. The new generation samples once even if an edge raced the
    /// handoff. The mailbox and drain have independent lifetimes: revoking
    /// the mailbox must leave other sources live, and s0ix can replace
    /// the drain while preserving subscriptions.
    pub(crate) fn serve_fences(&self, router: impl Future<Output = ()> + Send + 'static) {
        let Some(vector) = self.0.hub().vector() else {
            narf_scheduler::spawn_in_domain(router, narf_lib::id::DomainId::DRIVER_2);
            return;
        };
        let generation = self.0.hub().service.reset();
        let handle = self.clone();
        narf_interrupts::irq_thread::spawn_irq_thread_in_domain(
            vector,
            async move {
                handle.drain_and_route(generation, router).await;
            },
            narf_lib::id::DomainId::DRIVER_2,
        );
    }

    async fn drain_and_route(&self, generation: u64, router: impl Future<Output = ()>) {
        let mut router = core::pin::pin!(router);
        let mut draining = true;
        let mut routing = true;
        core::future::poll_fn(|cx| {
            if draining {
                draining = self
                    .0
                    .hub()
                    .service
                    .poll_drain(generation, cx, || {
                        self.0.drain_for(Some(cx.waker())).is_ok()
                    })
                    .is_pending();
            }
            // Fence retirement may release buffers and re-enter the driver.
            // Run only after dropping both engine and mailbox locks.
            if routing {
                routing = router.as_mut().poll(cx).is_pending();
            }
            if draining || routing {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    /// Claim the only route for `source`. Subscribing before IH enable is
    /// allowed; a second live owner is `Busy`.
    pub fn subscribe(&self, source: Source) -> Result<Subscription, Error> {
        let mut inbox = self.subscriptions();
        inbox.add(source)?;
        Ok(Subscription { source, inbox })
    }
    /// Sources serviced by the same task share a mailbox waiter. Each
    /// source keeps an independent bounded FIFO and can be revoked separately.
    pub(crate) fn subscriptions(&self) -> Subscriptions {
        let mut table = self.0.hub().table.lock();
        table.next += 1;
        Subscriptions {
            port: self.0.clone(),
            generation: table.next,
            sources: 0,
            cursor: 0,
        }
    }
    /// Revoke the current owner of `source`; its waiter observes
    /// `Closed::Revoked` and never receives a later owner's IVs.
    pub fn revoke(&self, source: Source) -> bool {
        let waker = {
            let mut table = self.0.hub().table.lock();
            let Some(index) = table.slots.iter().position(|s| s.source == source) else {
                return false;
            };
            table.slots.swap_remove(index).waker
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }
    /// Drain the ring in task context. Never call from an IRQ handler.
    pub fn drain(&self) -> Result<usize, Closed> {
        self.0.drain()
    }
    /// Report device loss (e.g. from PCIe recovery); every waiter terminates.
    pub fn close(&self, reason: Closed) {
        self.0.hub().close(reason);
    }
    pub fn delivery(&self) -> Delivery {
        self.0.hub().delivery()
    }
    pub fn stats(&self) -> Stats {
        self.0.hub().stats()
    }
}

/// Generation-tagged ownership of one (client, src) route.
pub struct Subscription {
    source: Source,
    inbox: Subscriptions,
}
impl core::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Subscription")
            .field("source", &self.source)
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}
/// Detached single-source wait for the presenter while it lends OWNER
/// to other users. Leave the IV queued for Scanout::poll_armed, which
/// checks the display epoch and the hardware latch under OWNER.
pub(crate) struct FlipWake {
    port: Arc<dyn Port>,
    generation: u64,
    armed: Option<Waker>,
}

impl Future for FlipWake {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let hub = this.port.hub();
        let mut table = hub.table.lock();
        let Some(slot) = table
            .slots
            .iter_mut()
            .find(|s| s.generation == this.generation)
        else {
            return Poll::Ready(());
        };
        if !slot.queue.is_empty() || hub.closed().is_err() {
            return Poll::Ready(());
        }
        if !slot.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            let prior = slot.waker.replace(cx.waker().clone());
            drop(table);
            drop(prior);
            this.armed = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for FlipWake {
    fn drop(&mut self) {
        let Some(w) = self.armed.as_ref() else { return };
        let mut table = self.port.hub().table.lock();
        if let Some(slot) = table
            .slots
            .iter_mut()
            .find(|s| s.generation == self.generation)
        {
            if slot.waker.as_ref().is_some_and(|old| old.will_wake(w)) {
                let prior = slot.waker.take();
                drop(table);
                drop(prior);
            }
        }
    }
}

impl Subscription {
    pub(crate) fn flip_wake(&self) -> FlipWake {
        FlipWake {
            port: self.inbox.port.clone(),
            generation: self.generation(),
            armed: None,
        }
    }

    pub fn source(&self) -> Source {
        self.source
    }
    pub fn generation(&self) -> u64 {
        self.inbox.generation
    }
    /// IVs dropped from this mailbox because it was full.
    pub fn lost(&self) -> u64 {
        let table = self.inbox.port.hub().table.lock();
        table
            .slots
            .iter()
            .find(|s| s.generation == self.generation())
            .map_or(0, |s| s.lost)
    }
    /// Queued IVs are delivered before a terminal error.
    pub fn try_next(&mut self) -> Result<Option<Iv>, Closed> {
        self.inbox.try_next()
    }
    /// Wait for this source's next IV.
    pub fn wait(&mut self) -> Next<'_> {
        self.inbox.wait()
    }
}

pub(crate) struct Subscriptions {
    port: Arc<dyn Port>,
    generation: u64,
    sources: usize,
    cursor: usize,
}
impl Subscriptions {
    pub(crate) fn add(&mut self, source: Source) -> Result<(), Error> {
        let hub = self.port.hub();
        let mut queue = VecDeque::new();
        queue
            .try_reserve_exact(QUEUE)
            .map_err(|_| Error::Allocation)?;
        let mut table = hub.table.lock();
        hub.closed().map_err(Error::Closed)?;
        if table.slots.iter().any(|s| s.source == source) {
            return Err(Error::Busy);
        }
        if table.slots.len() >= SLOTS || table.slots.try_reserve(1).is_err() {
            return Err(Error::Allocation);
        }
        if self.sources == 0 {
            self.cursor = table.slots.len();
        }
        self.sources += 1;
        table.slots.push(Slot {
            source,
            generation: self.generation,
            queue,
            waker: None,
            lost: 0,
        });
        Ok(())
    }

    fn pop(&mut self, waker: Option<&Waker>) -> Result<Option<Iv>, Closed> {
        let mut table = self.port.hub().table.lock();
        // Scan once under the same lock as dispatch and revoke. Rotate after
        // delivery so a continuously full EOP FIFO cannot starve a CP fault.
        let len = table.slots.len();
        let start = self.cursor.min(len);
        let (before, after) = table.slots.split_at_mut(start);
        let slots = after
            .iter_mut()
            .enumerate()
            .map(|(i, s)| (start + i, s))
            .chain(before.iter_mut().enumerate());
        let mut visited = 0;
        for (index, slot) in slots {
            if slot.generation != self.generation {
                continue;
            }
            visited += 1;
            if let Some(iv) = slot.queue.pop_front() {
                self.cursor = index + usize::from(self.sources > 1);
                return Ok(Some(iv));
            }
            if let Some(waker) = waker {
                if !slot.waker.as_ref().is_some_and(|old| old.will_wake(waker)) {
                    slot.waker = Some(waker.clone());
                }
            }
            if visited == self.sources {
                break;
            }
        }
        if visited != 0 {
            Ok(None)
        } else {
            Err(Closed::Revoked)
        }
    }
    /// Queued IVs are delivered before a terminal error.
    pub fn try_next(&mut self) -> Result<Option<Iv>, Closed> {
        if let Some(iv) = self.pop(None)? {
            return Ok(Some(iv));
        }
        self.port.hub().closed()?;
        let drained = self.port.drain();
        if let Some(iv) = self.pop(None)? {
            return Ok(Some(iv));
        }
        drained?;
        self.port.hub().closed()?;
        Ok(None)
    }
    /// Wait for a matching dispatch, or sample the ring on the polling fallback.
    pub fn wait(&mut self) -> Next<'_> {
        Next {
            subscription: self,
            timer: None,
        }
    }
}
impl Drop for Subscriptions {
    fn drop(&mut self) {
        let mut table = self.port.hub().table.lock();
        table.slots.retain(|s| s.generation != self.generation);
    }
}
#[must_use = "futures do nothing unless polled"]
pub struct Next<'a> {
    subscription: &'a mut Subscriptions,
    timer: Option<narf_time::SleepUntil>,
}
impl core::fmt::Debug for Next<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Next")
            .field("generation", &self.subscription.generation)
            .finish_non_exhaustive()
    }
}
impl Future for Next<'_> {
    type Output = Result<Iv, Closed>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            // The shared worker dispatches routed IVs to the matching mailboxes.
            // Without a host vector this wait still samples the hardware itself.
            if this.subscription.port.hub().vector().is_none() {
                match this.subscription.try_next() {
                    Ok(Some(iv)) => return Poll::Ready(Ok(iv)),
                    Err(reason) => return Poll::Ready(Err(reason)),
                    Ok(None) => {}
                }
            }
            // Park under the table lock so a concurrent dispatch/close cannot
            // be missed, then recheck termination.
            match this.subscription.pop(Some(cx.waker())) {
                Ok(Some(iv)) => return Poll::Ready(Ok(iv)),
                Err(reason) => return Poll::Ready(Err(reason)),
                Ok(None) => {}
            }
            let hub = this.subscription.port.hub();
            if let Err(reason) = hub.closed() {
                return Poll::Ready(Err(reason));
            }
            let Some(period) = hub.watchdog_us() else {
                // Dispatch wakes this mailbox when a matching IV arrives.
                return Poll::Pending;
            };
            let timer = this.timer.get_or_insert_with(|| {
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(period).as_instant())
            });
            if Pin::new(timer).poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.timer = None;
            hub.watchdog.fetch_add(1, Ordering::Relaxed);
        }
    }
}
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn interrupt(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: the cookie is a Hub inside an Arc whose clone was leaked when
    // the handler was installed; it is never freed.
    let hub = unsafe { &*(cookie as *const Hub) };
    hub.record_interrupt();
    narf_interrupts::IrqStatus::Handled
}

#[derive(Debug)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
enum Route {
    None,
    MsiX(narf_bus::MsixTable),
    Msi(narf_bus::msi::MsiConfig),
}

/// Exclusive IH ring owner.
pub struct Ih {
    shared: Arc<Shared<Mmio>>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    device: BusDevice,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    authority: Cap<BusDeviceCap, Write>,
    // Never freed: NBIO may hold its address until reset.
    _dummy: core::mem::ManuallyDrop<narf_io::DmaBuffer>,
    route: Route,
    state: State,
    /// Disabled by `suspend`, hub open: `resume` restarts the ring.
    suspended: bool,
    proof: Option<Result<Proof, Error>>,
}
impl core::fmt::Debug for Ih {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ih")
            .field("state", &self.state)
            .field("route", &self.route)
            .field("proof", &self.proof)
            .finish_non_exhaustive()
    }
}
impl Ih {
    /// Reserve the VRAM ring/writeback and NBIO dummy page without I/O.
    /// # Safety
    /// Caller owns this physical Navi22 GPU, OSSSYS/NBIO/HDP, its PCI
    /// interrupt capabilities and the matching permanent VRAM pool exclusively.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: BusDevice,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve(gpu)?;
        Self::with_layout(gpu, authority, pool, device, layout)
    }
    /// Reserve an RB0 ring for a known discrete Navi21/22/23/24 profile.
    /// No device I/O or interrupt routing occurs during construction.
    ///
    /// # Safety
    /// Caller exclusively owns this physical GPU's OSSSYS/NBIO/HDP, PCI
    /// interrupt capabilities and matching permanent VRAM pool; no VF or
    /// concurrent IH owner is permitted.
    pub unsafe fn new_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: BusDevice,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_rdna2(gpu)?;
        Self::with_layout(gpu, authority, pool, device, layout)
    }
    /// Reserve Raphael's RB0 ring: GC 10.3.6, `navi10_ih` on OSSSYS 5.0.x/5.2.x,
    /// NBIO 7.2 and HDP 5.2.0/5.2.1. The ring is in the carve-out, read through BAR0
    /// without a per-transfer HDP invalidate on the native APU. No device I/O or
    /// interrupt routing occurs during construction.
    ///
    /// # Safety
    /// As `new_rdna2`, for Raphael. NBIO's index pairs are shared through
    /// `amdgpu_smn`.
    pub unsafe fn new_raphael(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: BusDevice,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_raphael(gpu)?;
        Self::with_layout(gpu, authority, pool, device, layout)
    }
    /// Reserve Rembrandt's RB0 ring: GC 10.3.3, `navi10_ih` on OSSSYS 5.0.x/5.2.x,
    /// NBIO 7.2 and HDP 5.2.1. The ring is in the carve-out, read through BAR0
    /// with no HDP invalidate (HDP 5.2.1 has no read cache). No device I/O or
    /// interrupt routing occurs during construction.
    ///
    /// # Safety
    /// As `new_rdna2`, for Rembrandt. NBIO's index pairs are shared through
    /// `amdgpu_smn`.
    pub unsafe fn new_rembrandt(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: BusDevice,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_rembrandt(gpu)?;
        Self::with_layout(gpu, authority, pool, device, layout)
    }
    fn with_layout(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: BusDevice,
        layout: Layout,
    ) -> Result<Self, Error> {
        let memory = pool.reserve(BYTES).map_err(|_| Error::Allocation)?;
        let dma =
            narf_bus::dma::configure_masked(&device, u64::MAX).map_err(|_| Error::Allocation)?;
        let dummy = dma
            .alloc_coherent(4096, narf_lib::id::DomainId::DRIVER_2)
            .map_err(|_| Error::Allocation)?;
        // SAFETY: freshly allocated, exclusively owned 4 KiB page.
        unsafe { core::ptr::write_bytes(dummy.cpu_mut_ptr::<u8>(), 0, 4096) };
        let engine = Engine {
            io: Mmio(gpu.regs),
            authority,
            layout,
            memory,
            dummy: dummy.dma_addr().raw(),
            state: State::Prepared,
            rptr: 0,
            inherited: false,
        };
        Ok(Self {
            shared: Arc::new(Shared {
                hub: Hub::new(),
                engine: SharedMutex::new(engine),
            }),
            device,
            authority,
            _dummy: core::mem::ManuallyDrop::new(dummy),
            route: Route::None,
            state: State::Prepared,
            suspended: false,
            proof: None,
        })
    }
    pub fn handle(&self) -> Handle {
        Handle(self.shared.clone())
    }
    /// amdgpu_irq_init then navi10_ih_hw_init: route one host vector, then
    /// program and enable RB0. Routing failure degrades to polling.
    /// # Safety
    /// GMC VMID0 is ready (the ring is reached through its system aperture),
    /// and `new`'s ownership contract still holds. No second owner after
    /// failure or cancellation.
    pub async unsafe fn initialize(&mut self) -> Result<Delivery, Error> {
        let shared = self.shared.clone();
        let result = {
            let mut engine = shared.engine.lock().await;
            match engine.preflight() {
                Ok(()) => {
                    let delivery = if matches!(self.route, Route::None) {
                        // SAFETY: forwarded exclusive PCI function ownership.
                        unsafe { self.route() }
                    } else {
                        // SAFETY: as above, on the route `route` took before.
                        unsafe { self.reroute() }
                    };
                    self.shared.hub.set_delivery(delivery);
                    let msi = !matches!(delivery, Delivery::Polling);
                    engine.program(msi).map(|()| delivery).inspect_err(|_| {
                        engine.state = State::Failed;
                    })
                }
                Err(Error::Busy) => Err(Error::Busy),
                Err(error) => {
                    engine.state = State::Failed;
                    Err(error)
                }
            }
        };
        match result {
            Ok(delivery) => {
                let generation = shared.hub.service.reset();
                if let Delivery::Msi { vector } | Delivery::MsiX { vector } = delivery {
                    let owner = shared.clone();
                    // amdgpu_irq_handler runs amdgpu_ih_process in the
                    // vector's hard IRQ: the drain runs where it is delivered.
                    // Built-in domain scoping (#4011 S4): GPU service
                    // and IRQ bottom-half tasks declare DRIVER_2
                    // ("graphics"). Audit: they drain their own
                    // device's rings/MMIO and wake subscribers;
                    // client, presenter and DRM-bridge tasks stay
                    // unscoped (userspace buffers, fb, module client
                    // state). No foreign tagged heap, private slot or
                    // confined BPF window; sleeping is between polls.
                    narf_interrupts::irq_thread::spawn_irq_thread_in_domain(
                        vector,
                        async move {
                            owner
                                .hub
                                .service
                                .serve(generation, || owner.drain().is_ok())
                                .await;
                        },
                        narf_lib::id::DomainId::DRIVER_2,
                    );
                } else {
                    shared.hub.wake_subscribers();
                }
                self.state = State::Enabled;
                // An interrupt raised while the ring was being enabled found
                // the engine held.
                self.shared.redrain_if_pending();
            }
            Err(Error::Busy) => {}
            Err(_) => {
                self.state = State::Failed;
                self.shared.hub.close(Closed::Failed);
            }
        }
        result
    }
    /// # Safety
    /// Caller owns the PCI function's config space and MSI-X table.
    unsafe fn route(&mut self) -> Delivery {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_interrupts::{dispatch, vector};
            let (cap, device) = (&self.authority, &self.device);
            if narf_bus::pci::set_command(cap, device, narf_bus::pci::cmd::BUS_MASTER).is_err() {
                return Delivery::Polling;
            }
            let cookie = &self.shared.hub as *const Hub as u64;
            let Ok(vector) = vector::alloc() else {
                return Delivery::Polling;
            };
            // The handler's Hub must outlive every possible delivery.
            core::mem::forget(self.shared.clone());
            dispatch::install_handler_named_domain(
                vector,
                "amdgpu-navi22-ih",
                cookie,
                interrupt,
                11,
            );
            // amdgpu_irq_init: pci_alloc_irq_vectors(1, 1) and request_irq
            // with no affinity, so the interrupt core places the vector.
            if let Ok(mut table) = narf_bus::enable_msix(cap, device) {
                // SAFETY: owned function; IH sources are still disabled.
                unsafe { table.disable() };
                if table.alloc_vector().is_some()
                    // SAFETY: one owned vector, installed handler.
                    && unsafe { table.activate_vector(0, vector, None) }.is_ok()
                    // SAFETY: same owned config space.
                    && unsafe { table.enable() }.is_ok()
                {
                    self.route = Route::MsiX(table);
                    return Delivery::MsiX { vector };
                }
                // SAFETY: nothing was delivered through this table.
                unsafe { table.disable() };
            }
            if let Ok(mut cfg) = narf_bus::msi::enable_msi(cap, device, 1) {
                // SAFETY: owned config space; vector and handler installed.
                if unsafe { narf_bus::msi::activate_msi(&mut cfg, vector, None) }.is_ok()
                    // SAFETY: same.
                    && unsafe { narf_bus::msi::enable(&cfg) }.is_ok()
                {
                    self.route = Route::Msi(cfg);
                    return Delivery::Msi { vector };
                }
            }
            dispatch::remove_handler(vector, "amdgpu-navi22-ih", cookie);
            dispatch::synchronize_irq(vector);
            let _ = vector::free(vector);
            Delivery::Polling
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Delivery::Polling
        }
    }
    /// The route an earlier `initialize` took, for a re-armed ring: the same
    /// vector and handler, its MSI-X entry or MSI address written again for
    /// the CPU the vector already has (the reset may have cleared them;
    /// Linux `pci_restore_msi_state`) and enabled. Polling if that fails.
    ///
    /// # Safety
    /// As `route`.
    unsafe fn reroute(&mut self) -> Delivery {
        #[cfg(target_arch = "x86_64")]
        {
            let Some(vector) = self.shared.hub.vector() else {
                return Delivery::Polling;
            };
            let (cap, device) = (&self.authority, &self.device);
            if narf_bus::pci::set_command(cap, device, narf_bus::pci::cmd::BUS_MASTER).is_err() {
                return Delivery::Polling;
            }
            let delivery = match &mut self.route {
                Route::MsiX(table) => {
                    // SAFETY: owned function and vector; IH sources are disabled.
                    let programmed = unsafe { table.activate_vector(0, vector, None) }.is_ok();
                    // SAFETY: same owned table, its entry programmed above.
                    (programmed && unsafe { table.enable() }.is_ok())
                        .then_some(Delivery::MsiX { vector })
                }
                Route::Msi(cfg) => {
                    // SAFETY: owned config space; the vector's handler stays installed.
                    let programmed =
                        unsafe { narf_bus::msi::activate_msi(cfg, vector, None) }.is_ok();
                    // SAFETY: same owned config space.
                    (programmed && unsafe { narf_bus::msi::enable(cfg) }.is_ok())
                        .then_some(Delivery::Msi { vector })
                }
                Route::None => None,
            };
            match delivery {
                Some(delivery) => {
                    narf_interrupts::dispatch::enable_irq(vector);
                    delivery
                }
                None => Delivery::Polling,
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Delivery::Polling
        }
    }
    /// Re-arm a disabled ring on its own memory and vector, for
    /// navi10_ih_hw_init after a reset: the engine back to Prepared with its
    /// read pointer at 0, the hub reopened with no subscriber, so
    /// `initialize` programs the same ring again and re-enables the same
    /// vector rather than allocating new ones.
    ///
    /// # Safety
    /// The GPU was reset since the ring was disabled, and no future of this
    /// owner is alive.
    pub async unsafe fn rearm(&mut self) -> Result<(), Error> {
        if !matches!(self.state, State::Disabled | State::Failed) {
            return Err(Error::Busy);
        }
        self.shared.rearm().await;
        self.state = State::Prepared;
        self.proof = None;
        Ok(())
    }
    /// `navi10_ih_hw_fini` for an s0ix suspend: the ring disabled (and the
    /// 1 ms wait) as `disable` does, but the hub stays open with every
    /// subscription and the vector stays routed, so `resume` restarts the
    /// same ring for the same waiters. Nothing is delivered in between.
    ///
    /// # Safety
    /// Same ownership as `new`; nothing depends on IH delivery until
    /// `resume`.
    pub async unsafe fn suspend(&mut self) -> Result<(), Error> {
        self.shared.suspend_ring().await?;
        delay(1000).await;
        self.state = State::Disabled;
        self.suspended = true;
        Ok(())
    }
    /// `navi10_ih_hw_init` after `suspend`: the same ring programmed from
    /// its start on the same route, the subscriptions intact.
    ///
    /// # Safety
    /// Same ownership as `new`.
    pub async unsafe fn resume(&mut self) -> Result<Delivery, Error> {
        if !self.suspended {
            return Err(Error::Busy);
        }
        self.shared.resume_ring().await?;
        self.suspended = false;
        self.state = State::Prepared;
        // SAFETY: forwarded; `initialize` reprograms the route it took before.
        unsafe { self.initialize() }.await
    }
    /// Bounded navi10_ih_irq_disable; every waiter receives `Disabled`.
    /// The ring stays quarantined and the vector stays reserved.
    /// # Safety
    /// Same ownership as `new`; consumers no longer depend on IH delivery.
    pub async unsafe fn disable(&mut self) -> Result<(), Error> {
        let result = self.shared.engine.lock().await.disable();
        if result != Err(Error::Busy) {
            delay(1000).await;
            self.state = State::Disabled;
            #[cfg(target_arch = "x86_64")]
            if let Some(vector) = self.shared.hub.vector() {
                match &mut self.route {
                    // SAFETY: IH has stopped raising interrupts.
                    Route::MsiX(table) => unsafe { table.disable() },
                    Route::Msi(_) | Route::None => {}
                }
                narf_interrupts::dispatch::disable_irq(vector);
                narf_interrupts::dispatch::synchronize_irq(vector);
            }
            self.shared.hub.close(Closed::Disabled);
        }
        result
    }
    /// Bounded (100 ms) round trip for an event the caller just raised.
    /// The result is retained in `status()`.
    pub(crate) async fn prove(
        &mut self,
        waiter: &mut Subscription,
        context: u32,
        interrupts: u64,
    ) -> Result<Proof, Error> {
        let vector = self.shared.hub.vector();
        let result = self.shared.prove_route(waiter, context, interrupts).await;
        if let Some(vector) = vector.filter(|_| self.shared.hub.vector().is_none()) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::PriorityWriter::<4>,
                "amdgpu: navi22 IH vector {vector} raised no interrupt for its trap; sampling the ring"
            );
            // SAFETY: `new`'s exclusive ownership of the PCI function and
            // its interrupt capabilities still holds.
            unsafe { self.unroute(vector) };
        }
        self.proof = Some(result);
        result
    }
    /// Undo `route` for a vector the proof showed silent: the teardown
    /// `route` runs when programming fails.
    /// # Safety
    /// Caller owns the PCI function's config space and MSI-X table.
    unsafe fn unroute(&mut self, vector: u8) {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_interrupts::{dispatch, vector as vectors};
            match core::mem::replace(&mut self.route, Route::None) {
                // SAFETY: the IH's own table; caller-owned function.
                Route::MsiX(mut table) => unsafe { table.disable() },
                Route::Msi(cfg) => {
                    // SAFETY: same owned config space.
                    let _ = unsafe { narf_bus::msi::disable(&cfg) };
                }
                Route::None => {}
            }
            let cookie = &self.shared.hub as *const Hub as u64;
            dispatch::remove_handler(vector, "amdgpu-navi22-ih", cookie);
            dispatch::synchronize_irq(vector);
            let _ = vectors::free(vector);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = vector;
    }
    pub(crate) fn interrupts(&self) -> u64 {
        self.shared.hub.interrupts.load(Ordering::Acquire)
    }
    pub(crate) fn record_proof(&mut self, error: Error) {
        self.proof = Some(Err(error));
    }
    pub fn state(&self) -> State {
        let Some(engine) = self.shared.engine.try_lock() else {
            return self.state;
        };
        let state = engine.state;
        drop(engine);
        self.shared.redrain_if_pending();
        state
    }
    pub fn status(&self) -> Status {
        // One engine hold, then the redrain every non-drain holder owes
        // (`redrain_if_pending`): an interrupt that found it held left its
        // IVs for this holder.
        let (state, inherited) = match self.shared.engine.try_lock() {
            Some(engine) => {
                let read = (engine.state, engine.inherited);
                drop(engine);
                self.shared.redrain_if_pending();
                read
            }
            None => (self.state, false),
        };
        Status {
            state,
            delivery: self.shared.hub.delivery(),
            inherited,
            proof: self.proof,
            stats: self.shared.hub.stats(),
        }
    }
}
async fn prove(
    hub: &Hub,
    waiter: &mut Subscription,
    context: u32,
    interrupts: u64,
) -> Result<Proof, Error> {
    let deadline = narf_time::Deadline::after_ms(100);
    let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
    loop {
        if let Some(iv) = waiter.try_next().map_err(Error::Closed)? {
            // linux-lit: 0x0fff_ffff=SDMA_PKT_TRAP_INT_CONTEXT_int_context_mask
            if iv.ring_id == 0 && iv.src_data[0] & 0x0fff_ffff == context {
                // Allow the MSI write a further 10 ms to be observed.
                let late = narf_time::Deadline::after_ms(10);
                let mut late_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(10);
                while hub.interrupts.load(Ordering::Acquire) == interrupts
                    && hub.vector().is_some()
                    && !late_cap.tripped()
                    && !late.expired()
                {
                    delay(500).await;
                }
                return Ok(Proof {
                    iv,
                    interrupt: hub.interrupts.load(Ordering::Acquire) != interrupts,
                });
            }
            continue;
        }
        if poll_cap.tripped() || deadline.expired() {
            return Err(Error::Timeout);
        }
        delay(1000).await;
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_ih_navi22_tests.rs"]
mod tests;
