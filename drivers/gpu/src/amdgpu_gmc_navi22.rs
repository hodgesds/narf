// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RDNA2 memory hubs: VMID0 bring-up for an owned VRAM test aperture, then
//! the GART (`gart` child) and per-client GPUVM contexts (`vm` child).
//! Linux gfxhub_v2_1.c / mmhub_v2_0.c / gmc_v10_0.c, and on Raphael
//! mmhub_v2_3.c (the same programming over its own register table). No clock
//! gating, KIQ/MES invalidation, retry-fault recovery or implicit reset.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as ip,
    amdgpu_psp_ring::bank,
    amdgpu_vram::{Pool, Reservation},
};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
#[path = "amdgpu_gmc_navi22_fault.rs"]
mod fault;
#[path = "amdgpu_gmc_navi22_gart.rs"]
mod gart;
#[path = "amdgpu_gmc_navi22_regs.rs"]
mod regs;
#[path = "amdgpu_gmc_navi22_vm.rs"]
mod vm;
pub use fault::{
    fault_client, ClientFaultReport, ContextRegs, FaultCause, FaultStatus, StatusLine,
};
pub use gart::{GartInfo, Gtt, APU_GART_SIZE, GART_SIZE};
use regs::{HubRegs, GFX, MM, MM23};
pub use vm::{
    Buffer, ClientVmids, Fault, FaultInfo, FaultOwner, Mapping, Vm, VmInfo, FIRST_KFD_VMID,
};
// linux: n/a (NARF boot-aperture size)
const BYTES: u64 = 16384; // PT, default page, source page, destination page
                          // linux: n/a (NARF policy)
const APERTURE_SIZE: u64 = 2 << 20; // 512 flat PTEs; only two are present
const LIMIT: u64 = 1 << 48; // linux: n/a (gmc_v10_0_sw_init mc_mask 0xffffffffffff, 48 bits)
                            // linux: n/a (literal four_gb in amdgpu_gmc.c:amdgpu_gmc_gart_location)
const FOUR_GB: u64 = 4 << 30;
/// AMDGPU_GMC_HOLE_START; gmc_v10 mc_mask is 48 bits, so max_mc_address is
/// min(mc_mask, HOLE_START - 1).
// linux: n/a (AMDGPU_GMC_HOLE_START - 1; runtime macro on max_level)
const MAX_MC_ADDRESS: u64 = 0x0000_7fff_ffff_ffff;

/// amdgpu_gmc_gart_location(AMDGPU_GART_PLACEMENT_BEST_FIT), as called by
/// gmc_v10_0_vram_gtt_location. `fb_end` is exclusive here.
fn gart_location(fb_start: u64, fb_end: u64, gart_size: u64) -> Option<u64> {
    let size_bf = fb_start;
    let size_af = (MAX_MC_ADDRESS + 1).checked_sub(fb_end.checked_next_multiple_of(FOUR_GB)?)?;
    if gart_size > size_bf.max(size_af) {
        return None; // Linux would shrink the GART ("limiting GART").
    }
    let start = if (size_bf >= gart_size && size_bf < size_af) || size_af < gart_size {
        0
    } else {
        MAX_MC_ADDRESS - gart_size + 1
    };
    Some(start & !(FOUR_GB - 1))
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
    /// No free VMID, GART range or page-table budget.
    Exhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hub {
    Gfx,
    Mm,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Programming,
    Invalidating(Hub),
    Ready,
    Failed,
}
/// Post-boot operation latch. A started GART/VM operation that fails or is
/// cancelled leaves `Failed`/`Busy`: translations it touched may still be
/// cached, so every later operation is refused and its memory is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runtime {
    Idle,
    Busy,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aperture {
    pub start: u64,
    pub size: u64,
    pub source: u64,
    pub destination: u64,
}
#[derive(Clone, Copy, Debug)]
struct Layout {
    bases: [u64; 2],
    /// The GC hub's and the MM hub's register tables, in `bases` order.
    hubs: [HubRegs; 2],
    nbio: u64,
    init: NbioInit,
    /// HDP 5.0's HDP_MISC_CNTL. HDP 5.2 (`hdp_v5_2_funcs`) has no
    /// `init_registers`, so there is nothing to program.
    hdp: Option<u64>,
    /// Discovered MMHUB IP version (`amdgpu_ip_version(adev, MMHUB_HWIP, 0)`).
    mmhub: (u8, u8, u8),
}
/// Which `nbio_*_init_registers` the hubs follow.
#[derive(Clone, Copy, Debug)]
enum NbioInit {
    /// `nbio_v2_3_init_registers`: `smnPCIE_CONFIG_CNTL` through NBIO
    /// segment 0's PCIE_INDEX2/DATA2.
    Smn { pcie: u64 },
    /// `nbio_v7_2_init_registers`, through the shared index latch.
    V7_2(crate::amdgpu_nbio_v7_2::Banks),
}
/// nbio_v2_3.c smnPCIE_CONFIG_CNTL and its CI_SWUS_MAX_READ_REQUEST_SIZE_MODE
/// (bit 27) / _PRIV (bits 29:28) fields (nbio_2_3_sh_mask.h).
const SMN_PCIE_CONFIG_CNTL: u32 = 0x1118_0044; // linux: smnPCIE_CONFIG_CNTL
                                               // linux: PCIE_CONFIG_CNTL__CI_SWUS_MAX_READ_REQUEST_SIZE_MODE_MASK
const MAX_READ_REQUEST_MODE: u32 = 1 << 27;
// linux: PCIE_CONFIG_CNTL__CI_SWUS_MAX_READ_REQUEST_SIZE_PRIV_MASK
const MAX_READ_REQUEST_PRIV: u32 = 3 << 28;
// linux-ctx: hdr=nbio seg=0
const PCIE_INDEX2: u64 = 0xe; // linux: mmPCIE_INDEX2
const PCIE_DATA2: u64 = 0xf; // linux: mmPCIE_DATA2
                             // linux-ctx: reset
/// hdp_5_0_0_offset.h HDP_MISC_CNTL (BASE_IDX 0), FLUSH_INVALIDATE_CACHE bit 0.
// linux-ctx: hdr=hdp seg=0
const HDP_MISC_CNTL: u64 = 0xd3; // linux: mmHDP_MISC_CNTL
                                 // linux-ctx: reset
const HDP_FLUSH_INVALIDATE_CACHE: u32 = 1; // linux: HDP_MISC_CNTL__FLUSH_INVALIDATE_CACHE_MASK
impl Layout {
    fn resolve(gpu: &AmdGpu) -> Result<Self, Error> {
        if gpu.chip.vid != crate::amdgpu::AMD_VENDOR || gpu.chip.did != crate::amdgpu::NAVI22 {
            return Err(Error::Unsupported);
        }
        Self::resolve_for(gpu, (10, 3, 2), &[(2, 1, 0)])
    }
    fn resolve_rdna2(gpu: &AmdGpu) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        Self::resolve_for(
            gpu,
            profile.gc_version,
            crate::amdgpu_rdna2::GMC_MMHUB_VERSIONS,
        )
    }
    fn resolve_for(
        gpu: &AmdGpu,
        gc_version: (u8, u8, u8),
        mmhub_versions: &[(u8, u8, u8)],
    ) -> Result<Self, Error> {
        if gpu.regs.len < 0x7f004 {
            return Err(Error::Unsupported);
        }
        let reg = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        let mmhub = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_MMHUB, 0)
            .map(|b| (b.major, b.minor, b.revision))
            .ok_or(Error::Unsupported)?;
        let nbif = [
            (2, 3, 0),
            (2, 3, 1),
            (2, 3, 2),
            (3, 3, 0),
            (3, 3, 1),
            (3, 3, 2),
            (3, 3, 3),
        ];
        Ok(Self {
            bases: [
                // linux-lit: 0x1703=mmGCMC_VM_MX_L1_TLB_CNTL@gc
                reg(ip::HW_ID_GC, &[gc_version], 0, 0x1703)?,
                // linux-lit: 0x873=mmMMMC_VM_MX_L1_TLB_CNTL
                reg(ip::HW_ID_MMHUB, mmhub_versions, 0, 0x873)?,
            ],
            hubs: [GFX, MM],
            // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
            nbio: reg(ip::HW_ID_NBIF, &nbif, 2, 0x12d)?,
            init: NbioInit::Smn {
                pcie: reg(ip::HW_ID_NBIF, &nbif, 0, PCIE_DATA2 as u32)?,
            },
            hdp: Some(reg(
                ip::HW_ID_HDP,
                &[(5, 0, 0), (5, 0, 1), (5, 0, 2), (5, 0, 3), (5, 0, 4)],
                0,
                HDP_MISC_CNTL as u32,
            )?),
            mmhub,
        })
    }
    /// Raphael: GC 10.3.6's gfxhub_v2_1 (Navi22's), mmhub_v2_3 on MMHUB
    /// 2.3.0/2.4.0/2.4.1 (`gmc_v10_0_set_mmhub_funcs`), NBIO 7.2 and HDP 5.2.0/5.2.1.
    fn resolve_raphael(gpu: &AmdGpu) -> Result<Self, Error> {
        if crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            != Some(&crate::amdgpu_rdna2::RAPHAEL)
            || gpu.regs.len < 0x7f004
        {
            return Err(Error::Unsupported);
        }
        let reg = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        let nbio = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        let mmhub = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_MMHUB, 0)
            .map(|b| (b.major, b.minor, b.revision))
            .ok_or(Error::Unsupported)?;
        // The highest MM23 register: engine 17's ADDR_RANGE_HI32.
        let mm_last = MM23.inv_range + 17 * MM23.eng_addr_distance + 1;
        // gmc_v10_0_gart_enable calls hdp.funcs->init_registers even on a native APU.
        let hdp = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_HDP, 0).ok_or(Error::Unsupported)?;
        let needs_hdp_init = (hdp.major, hdp.minor, hdp.revision) == (5, 2, 0);
        let last = if needs_hdp_init {
            HDP_MISC_CNTL as u32
        } else {
            0
        };
        let hdp = reg(
            ip::HW_ID_HDP,
            crate::amdgpu_rdna2::RAPHAEL_HDP_VERSIONS,
            0,
            last,
        )?;
        Ok(Self {
            bases: [
                // linux-lit: 0x1703=mmGCMC_VM_MX_L1_TLB_CNTL@gc
                reg(ip::HW_ID_GC, &[(10, 3, 6)], 0, 0x1703)?,
                reg(
                    ip::HW_ID_MMHUB,
                    &[(2, 3, 0), (2, 4, 0), (2, 4, 1)],
                    1,
                    mm_last,
                )?,
            ],
            hubs: [GFX, MM23],
            nbio: nbio.bif,
            init: NbioInit::V7_2(nbio),
            hdp: needs_hdp_init.then_some(hdp),
            mmhub,
        })
    }
    /// Rembrandt: GC 10.3.3's gfxhub_v2_1 (Navi22's;
    /// `gmc_v10_0_set_gfxhub_funcs` gives 10.3.3 the same backend),
    /// mmhub_v2_3 on MMHUB 2.3.0/2.4.0/2.4.1 (`gmc_v10_0_set_mmhub_funcs`),
    /// NBIO 7.2 and HDP 5.2.1. The MMHUB list is the mmhub_v2_3 backend's,
    /// as Raphael's; discovery decides.
    fn resolve_rembrandt(gpu: &AmdGpu) -> Result<Self, Error> {
        if crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            != Some(&crate::amdgpu_rdna2::REMBRANDT)
            || gpu.regs.len < 0x7f004
        {
            return Err(Error::Unsupported);
        }
        let profile = &crate::amdgpu_rdna2::REMBRANDT;
        let reg = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        let nbio = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        let mmhub = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_MMHUB, 0)
            .map(|b| (b.major, b.minor, b.revision))
            .ok_or(Error::Unsupported)?;
        // The highest MM23 register: engine 17's ADDR_RANGE_HI32.
        let mm_last = MM23.inv_range + 17 * MM23.eng_addr_distance + 1;
        reg(ip::HW_ID_HDP, &[(5, 2, 1)], 0, 0)?;
        Ok(Self {
            bases: [
                // linux-lit: 0x1703=mmGCMC_VM_MX_L1_TLB_CNTL@gc
                reg(ip::HW_ID_GC, &[profile.gc_version], 0, 0x1703)?,
                reg(
                    ip::HW_ID_MMHUB,
                    &[(2, 3, 0), (2, 4, 0), (2, 4, 1)],
                    1,
                    mm_last,
                )?,
            ],
            hubs: [GFX, MM23],
            nbio: nbio.bif,
            init: NbioInit::V7_2(nbio),
            hdp: None,
            mmhub,
        })
    }
}
trait Io {
    fn read(&mut self, address: u64) -> u32;
    fn write(&mut self, address: u64, value: u32);
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
    fn memory(&mut self, map: MmioRegion, offset: u64, value: u32);
    /// One 64-bit BAR store (Linux `amdgpu_gmc_set_pte_pde` uses writeq), so
    /// the GPU never observes a torn PTE/PDE.
    fn memory64(&mut self, map: MmioRegion, offset: u64, value: u64);
}
#[derive(Debug)]
struct Mmio(MmioRegion);
/// `Gmc::hdp_flusher`: the HDP flush client page-table updates commit with.
#[derive(Clone, Copy, Debug)]
pub struct HdpFlusher {
    regs: MmioRegion,
    nbio: u64,
    authority: Cap<BusDeviceCap, Write>,
}
impl crate::amdgpu_vm::HdpFlush for HdpFlusher {
    fn flush(&self) -> Result<(), narf_filesystem::FsError> {
        // The flush register write and read-back are idempotent and safe
        // beside the owner's own MMIO, as the fence readers' HDP accesses.
        invoke(&self.authority, &mut Mmio(self.regs), |io| {
            flush(io, self.nbio);
            Ok(())
        })
        .map_err(|_| narf_filesystem::FsError::NoDevice)
    }
}
impl Io for Mmio {
    fn read(&mut self, address: u64) -> u32 {
        // SAFETY: Layout bounds both complete hub banks and the HDP remap;
        // the exclusive owner calls this only inside live Cap::invoke.
        unsafe { self.0.read32(address) }
    }
    fn write(&mut self, address: u64, value: u32) {
        // SAFETY: same bounded exclusive register mapping and live authority.
        unsafe { self.0.write32(address, value) };
    }
    fn memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        // SAFETY: initialize bounds every write to its owned BYTES allocation,
        // before publication and inside live authority.
        unsafe { map.write32(offset, value) };
    }
    fn memory64(&mut self, map: MmioRegion, offset: u64, value: u64) {
        // SAFETY: callers bound each 8-byte entry inside an owned, published
        // or still-private page-table reservation, inside live authority.
        unsafe { map.write64(offset, value) };
    }
}
/// Store entry `index` of a page table/GART page.
fn entry<I: Io>(io: &mut I, map: MmioRegion, index: u64, value: u64) {
    io.memory64(map, index * 8, value);
}
fn zero<I: Io>(io: &mut I, map: MmioRegion) {
    for offset in (0..map.len).step_by(8) {
        io.memory64(map, offset, 0);
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
#[derive(Clone, Copy, Debug)]
struct Geometry {
    fb: u64,
    end: u64,
    offset: u64,
    aperture: Aperture,
}
impl Geometry {
    /// `fields` are MC_VM_FB_LOCATION_BASE and MC_VM_FB_OFFSET. Like
    /// amdgpu_gmc_vram_location, the end is fb_start + mc_vram_size
    /// (RCC_CONFIG_MEMSIZE); FB_LOCATION_TOP is never consulted. The boot
    /// aperture is the first 2 MiB of the range Linux gives the GART, so
    /// enabling the GART later keeps its pages at the same addresses.
    fn new(fields: [u32; 2], bytes: u64, allocation: u64, gart: u64) -> Result<Self, Error> {
        if fields.contains(&u32::MAX) {
            return Err(Error::DeviceGone);
        }
        // linux-lit: 0xffffff=GCMC_VM_FB_LOCATION_BASE__FB_BASE_MASK
        // linux: n/a (FB_OFFSET__FB_OFFSET_MASK also 0xffffff; << 24 literal in gfxhub_v2_1_get_fb_location)
        let [base, offset] = fields.map(|v| u64::from(v & 0xff_ffff) << 24);
        let end = base.checked_add(bytes).ok_or(Error::Invalid)?;
        if bytes == 0
            || end > LIMIT
            || allocation < base
            || allocation.checked_add(BYTES).is_none_or(|v| v > end)
            || allocation % 4096 != 0
        // linux: n/a (NARF 4 KiB alignment check)
        {
            return Err(Error::Invalid);
        }
        let start = gart_location(base, end, gart).ok_or(Error::Invalid)?;
        if start.checked_add(gart).is_none_or(|v| v > LIMIT)
            || (start < end && base < start + gart)
            || offset.checked_add(bytes).is_none_or(|v| v > LIMIT)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            fb: base,
            end,
            offset,
            aperture: Aperture {
                start,
                size: APERTURE_SIZE,
                source: start,
                destination: start + 4096,
            },
        })
    }
    fn physical(self, address: u64) -> u64 {
        address - self.fb + self.offset
    }
}
fn checked(value: u32) -> Result<u32, Error> {
    if value == u32::MAX {
        Err(Error::DeviceGone)
    } else {
        Ok(value)
    }
}
fn flush<I: Io>(io: &mut I, nbio: u64) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    // linux: n/a (0x7f000 = MMIO_REG_HOLE_OFFSET + KFD_MMIO_REMAP_HDP_MEM_FLUSH_CNTL, nbio_v2_3.c)
    io.write(0x7f000, 0);
    io.read(nbio + 0xc3 * 4); // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
fn init_nbio<I: Io>(io: &mut I, init: NbioInit) -> Result<(), Error> {
    match init {
        NbioInit::Smn { pcie } => init_nbio_v2_3(io, pcie),
        // Raphael's display clock manager shares these index pairs.
        NbioInit::V7_2(banks) => crate::amdgpu_smn::with_latch(|| init_nbio_v7_2(io, banks)),
    }
}
/// `nbio_v7_2_init_registers`: the read-request register through the port
/// pair, written only on change; then, on 7.3.0/7.5.1, DEV2's no-soft-reset
/// strap cleared through PCIE_INDEX2/DATA2, written unconditionally.
fn init_nbio_v7_2<I: Io>(io: &mut I, banks: crate::amdgpu_nbio_v7_2::Banks) -> Result<(), Error> {
    use crate::amdgpu_nbio_v7_2 as nbio;
    let indirect = |io: &mut I, (index, data): (u64, u64), address, value: Option<u32>| {
        io.write(index, address);
        io.read(index);
        match value {
            Some(value) => {
                io.write(data, value);
                io.read(data);
                Ok(value)
            }
            None => checked(io.read(data)),
        }
    };
    let port = banks.port_pair();
    let address = banks
        .seg5_address(nbio::read_request_register(banks.version))
        .ok_or(Error::Invalid)?;
    let old = indirect(io, port, address, None)?;
    let new = nbio::read_request_size(old);
    if new != old {
        indirect(io, port, address, Some(new))?;
    }
    if nbio::clears_dev2_soft_reset_strap(banks.version) {
        let smn = banks.smn_pair();
        let address = banks
            .seg5_address(nbio::RCC_DEV2_EPF0_STRAP2)
            .ok_or(Error::Invalid)?;
        let strap = indirect(io, smn, address, None)?;
        indirect(
            io,
            smn,
            address,
            Some(strap & !nbio::STRAP_NO_SOFT_RESET_DEV2_F0),
        )?;
    }
    Ok(())
}
/// nbio_v2_3_init_registers (nv_common_hw_init, before any GMC block):
/// RREG32_PCIE/WREG32_PCIE through PCIE_INDEX2/DATA2, written only on change.
fn init_nbio_v2_3<I: Io>(io: &mut I, pcie: u64) -> Result<(), Error> {
    let index = pcie + PCIE_INDEX2 * 4;
    let data = pcie + PCIE_DATA2 * 4;
    io.write(index, SMN_PCIE_CONFIG_CNTL);
    io.read(index);
    let old = checked(io.read(data))?;
    // linux-lit: 28=PCIE_CONFIG_CNTL__CI_SWUS_MAX_READ_REQUEST_SIZE_PRIV__SHIFT
    let new = (old & !MAX_READ_REQUEST_PRIV) | MAX_READ_REQUEST_MODE | (1 << 28);
    if new != old {
        io.write(index, SMN_PCIE_CONFIG_CNTL);
        io.read(index);
        io.write(data, new);
        io.read(data);
    }
    Ok(())
}
/// hdp_v5_0_init_registers (gmc_v10_0_gart_enable, after both hubs).
fn init_hdp<I: Io>(io: &mut I, hdp: u64) -> Result<(), Error> {
    update(
        io,
        hdp,
        HDP_MISC_CNTL as u32,
        HDP_FLUSH_INVALIDATE_CACHE,
        HDP_FLUSH_INVALIDATE_CACHE,
    )
}
fn pair<I: Io>(io: &mut I, base: u64, reg: u32, value: u64) {
    io.write(base + u64::from(reg) * 4, value as u32);
    io.write(base + u64::from(reg + 1) * 4, (value >> 32) as u32);
}
fn update<I: Io>(io: &mut I, base: u64, reg: u32, mask: u32, value: u32) -> Result<(), Error> {
    let address = base + u64::from(reg) * 4;
    let old = checked(io.read(address))?;
    io.write(address, (old & !mask) | value);
    Ok(())
}
fn program<I: Io>(
    io: &mut I,
    base: u64,
    r: HubRegs,
    g: Geometry,
    address: u64,
) -> Result<(), Error> {
    let write = |io: &mut I, reg, value| io.write(base + u64::from(reg) * 4, value);
    // linux-lit: 1=AMDGPU_PTE_VALID
    pair(io, base, r.pt_base, g.physical(address) | 1); // valid VRAM PDE, byte address
    pair(io, base, r.pt_start, g.aperture.start >> 12);
    pair(
        io,
        base,
        r.pt_end,
        (g.aperture.start + g.aperture.size - 1) >> 12,
    );
    write(io, r.agp_base, 0);
    // linux: n/a (0xffffff = amdgpu_gmc_set_agp_default agp_start 0xffffffffffff >> 24)
    write(io, r.agp_bot, 0xffffff);
    write(io, r.agp_top, 0);
    write(io, r.sys_low, (g.fb >> 18) as u32);
    write(io, r.sys_high, ((g.end - 1) >> 18) as u32);
    let scratch = g.physical(address + 4096);
    write(io, r.sys_default_lo, (scratch >> 12) as u32);
    write(io, r.sys_default_hi, (scratch >> 44) as u32);
    write(io, r.fault_lo, (scratch >> 12) as u32);
    write(io, r.fault_hi, (scratch >> 44) as u32);
    // linux-lit: 0x40000=GCVM_L2_PROTECTION_FAULT_CNTL2__ACTIVE_PAGE_MIGRATION_PTE_READ_RETRY_MASK
    update(io, base, r.fault_cntl2, 0x40000, 0x40000)?;
    // UC=3. System access mode 3, ADM on, unmapped aperture access off.
    // linux-lit: 0x3879=GCMC_VM_MX_L1_TLB_CNTL__ENABLE_L1_TLB_MASK | GCMC_VM_MX_L1_TLB_CNTL__SYSTEM_ACCESS_MODE_MASK | GCMC_VM_MX_L1_TLB_CNTL__SYSTEM_APERTURE_UNMAPPED_ACCESS_MASK | GCMC_VM_MX_L1_TLB_CNTL__ENABLE_ADVANCED_DRIVER_MODEL_MASK | GCMC_VM_MX_L1_TLB_CNTL__MTYPE_MASK
    // linux-lit: 0x1859=GCMC_VM_MX_L1_TLB_CNTL__ENABLE_L1_TLB_MASK | GCMC_VM_MX_L1_TLB_CNTL__SYSTEM_ACCESS_MODE_MASK | GCMC_VM_MX_L1_TLB_CNTL__ENABLE_ADVANCED_DRIVER_MODEL_MASK | (3 << GCMC_VM_MX_L1_TLB_CNTL__MTYPE__SHIFT)
    // linux: n/a (MTYPE 3 = MTYPE_UC, navi10_enum.h; not in the checker header sets)
    update(io, base, r.l1, 0x3879, 0x1859)?;
    // Default fault page is owned VRAM, so OUT_TO_SYSTEM_MEMORY stays clear.
    // linux-lit: 0x03fc0903=GCVM_L2_CNTL__ENABLE_L2_CACHE_MASK | GCVM_L2_CNTL__ENABLE_L2_FRAGMENT_PROCESSING_MASK | GCVM_L2_CNTL__L2_PDE0_CACHE_TAG_GENERATION_MODE_MASK | GCVM_L2_CNTL__ENABLE_DEFAULT_PAGE_OUT_TO_SYSTEM_MEMORY_MASK | GCVM_L2_CNTL__PDE_FAULT_CLASSIFICATION_MASK | GCVM_L2_CNTL__CONTEXT1_IDENTITY_ACCESS_MODE_MASK | GCVM_L2_CNTL__IDENTITY_MODE_FRAGMENT_SIZE_MASK
    // linux-lit: 0x80001=GCVM_L2_CNTL__ENABLE_L2_CACHE_MASK | (1 << GCVM_L2_CNTL__CONTEXT1_IDENTITY_ACCESS_MODE__SHIFT)
    update(io, base, r.l2, 0x03fc0903, 0x80001)?;
    // linux-lit: 3=GCVM_L2_CNTL2__INVALIDATE_ALL_L1_TLBS_MASK | GCVM_L2_CNTL2__INVALIDATE_L2_CACHE_MASK
    update(io, base, r.l2_2, 3, 3)?;
    // linux-lit: 0xf803f=GCVM_L2_CNTL3__BANK_SELECT_MASK | GCVM_L2_CNTL3__L2_CACHE_BIGK_FRAGMENT_SIZE_MASK; 15=GCVM_L2_CNTL3__L2_CACHE_BIGK_FRAGMENT_SIZE__SHIFT
    // linux: n/a (0x80100007 = mmGCVM_L2_CNTL3_DEFAULT, *_default.h not in checker; 9/6 literal in gfxhub_v2_1_init_cache_regs, !translate_further)
    write(io, r.l2_3, (0x80100007 & !0xf803f) | 9 | (6 << 15));
    // linux-lit: 0xc0=GCVM_L2_CNTL4__VMC_TAP_PDE_REQUEST_PHYSICAL_MASK | GCVM_L2_CNTL4__VMC_TAP_PTE_REQUEST_PHYSICAL_MASK
    // linux: n/a (0xc1 = mmGCVM_L2_CNTL4_DEFAULT, gc_10_3_0_default.h not in checker)
    write(io, r.l2_4, 0xc1 & !0xc0);
    // linux-lit: 0x1f=GCVM_L2_CNTL5__L2_CACHE_SMALLK_FRAGMENT_SIZE_MASK
    // linux: n/a (0x3fe0 = mmGCVM_L2_CNTL5_DEFAULT, gc_10_3_0_default.h not in checker)
    write(io, r.l2_5, 0x3fe0 & !0x1f);
    // linux: n/a (literal in gfxhub_v2_1_disable_identity_aperture)
    pair(io, base, r.identity_low, 0xf_ffffffff);
    pair(io, base, r.identity_high, 0);
    pair(io, base, r.identity_offset, 0);
    // Invalid translations return the VRAM default page. Leave fault IRQs off
    // until IH has an owner; no retry storm or host-memory fallback.
    // linux-lit: 0xfffffffc=0xffffffff & ~(GCVM_L2_PROTECTION_FAULT_CNTL__CLEAR_PROTECTION_FAULT_STATUS_ADDR_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__ALLOW_SUBSEQUENT_PROTECTION_FAULT_STATUS_ADDR_UPDATES_MASK)
    // linux-lit: 0x1ffc=GCVM_L2_PROTECTION_FAULT_CNTL__RANGE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__PDE0_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__PDE1_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__PDE2_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__TRANSLATE_FURTHER_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__NACK_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__DUMMY_PAGE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__VALID_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__READ_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__WRITE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_L2_PROTECTION_FAULT_CNTL__EXECUTE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK
    update(io, base, r.fault_cntl, 0xffff_fffc, 0x1ffc)?;
    for index in 0..18 {
        // linux: n/a (literal 18 engines in gfxhub_v2_1_program_invalidation)
        // Engine n's range is the hub's `eng_addr_distance` past engine 0's.
        // linux: n/a (0x1f_ffffffff = LO32 0xffffffff / HI32 0x1f literals in program_invalidation)
        pair(
            io,
            base,
            r.inv_range + index * r.eng_addr_distance,
            0x1f_ffffffff,
        );
    }
    // Only privileged VMID0: flat PT, no retry, default-page fault responses.
    // linux-lit: 1=GCVM_CONTEXT0_CNTL__ENABLE_CONTEXT_MASK
    // linux-lit: 0x555400=GCVM_CONTEXT0_CNTL__RANGE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__DUMMY_PAGE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__PDE0_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__VALID_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__READ_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__WRITE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK | GCVM_CONTEXT0_CNTL__EXECUTE_PROTECTION_FAULT_ENABLE_DEFAULT_MASK
    write(io, r.ctx, 1 | 0x555400);
    Ok(())
}
/// Distinguishes owners so a GTT/VM/VRAM handle cannot be replayed against a
/// different GPU's tables or VMIDs.
static OWNERS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
fn owner_token() -> u64 {
    OWNERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}
/// gfxhub_v2_1/mmhub_v2_0_get_invalidate_req(vmid, 0): legacy per-VMID
/// request invalidating L2 PTE/PDE0-2 and L1 caches, status address kept.
const fn invalidate_request(vmid: u8) -> u32 {
    // linux-lit: 0xf80000=GCVM_INVALIDATE_ENG0_REQ__INVALIDATE_L2_PTES_MASK | GCVM_INVALIDATE_ENG0_REQ__INVALIDATE_L2_PDE0_MASK | GCVM_INVALIDATE_ENG0_REQ__INVALIDATE_L2_PDE1_MASK | GCVM_INVALIDATE_ENG0_REQ__INVALIDATE_L2_PDE2_MASK | GCVM_INVALIDATE_ENG0_REQ__INVALIDATE_L1_PTES_MASK
    (1 << vmid) | 0xf8_0000
}
fn invoke<I: Io, T>(
    authority: &Cap<BusDeviceCap, Write>,
    io: &mut I,
    f: impl FnOnce(&mut I) -> Result<T, Error>,
) -> Result<T, Error> {
    authority.invoke(Op(|| f(io))).map_err(|_| Error::Revoked)?
}
#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    layout: Layout,
    memory: Reservation,
    vram_size: u64,
    /// `gmc.gart_size`.
    gart_size: u64,
    state: State,
    aperture: Option<Aperture>,
    pool: Pool,
    token: u64,
    geometry: Option<Geometry>,
    gart: Option<gart::Gart>,
    vms: vm::Vms,
    runtime: Runtime,
    fault_irqs: bool,
    /// MMHUB's GART disabled by an s0ix suspend (`suspend_mmhub`).
    mmhub_suspended: bool,
}
impl<I: Io> Engine<I> {
    fn new(
        io: I,
        authority: Cap<BusDeviceCap, Write>,
        layout: Layout,
        pool: &Pool,
        vram_size: u64,
    ) -> Result<Self, Error> {
        Ok(Self {
            io,
            authority,
            layout,
            memory: pool.reserve(BYTES).map_err(|_| Error::Allocation)?,
            vram_size,
            gart_size: GART_SIZE,
            state: State::Prepared,
            aperture: None,
            pool: pool.clone(),
            token: owner_token(),
            geometry: None,
            gart: None,
            vms: vm::Vms::new(),
            runtime: Runtime::Idle,
            fault_irqs: false,
            mmhub_suspended: false,
        })
    }
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> Result<T, Error>) -> Result<T, Error> {
        invoke(&self.authority, &mut self.io, f)
    }
    async fn wait(&mut self, address: u64, mask: u32) -> Result<(), Error> {
        let deadline = narf_time::Deadline::after_ms(100); // linux: n/a (adev->usec_timeout 100 ms)
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            if self.access(|io| checked(io.read(address)))? & mask == mask {
                return Ok(());
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            // linux: n/a (NARF 1 ms poll interval)
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    /// gmc_v10_0_flush_gpu_tlb(vmid, hub, 0) on engine 17 for each hub, GFX
    /// then MM: HDP flush, MMHUB-only semaphore acquire (a read returning 1),
    /// request, ACK bit `1 << vmid`, semaphore release. Linux logs and goes
    /// on after a timeout; here a timeout fails closed (no release/replay)
    /// because the invalidation may still be outstanding.
    async fn flush_tlb(&mut self, vmid: u8, boot: bool) -> Result<(), Error> {
        self.flush_tlb_on(vmid, boot, &[(0, Hub::Gfx), (1, Hub::Mm)])
            .await
    }
    /// `gmc_v10_0_flush_gpu_tlb` on each listed hub, in order.
    async fn flush_tlb_on(
        &mut self,
        vmid: u8,
        boot: bool,
        hubs: &[(usize, Hub)],
    ) -> Result<(), Error> {
        let layout = self.layout;
        for &(index, hub) in hubs {
            // Each hub's own table: MMHUB 2.3 (Raphael) moved engine 17.
            let r = layout.hubs[index];
            if boot {
                self.state = State::Invalidating(hub);
            }
            let base = layout.bases[index];
            if hub == Hub::Mm {
                // linux: n/a (semaphore-acquired bit 0x1, literal in gmc_v10_0_flush_gpu_tlb)
                self.wait(base + u64::from(r.inv_sem) * 4, 1).await?;
            }
            self.access(|io| {
                flush(io, layout.nbio);
                io.write(base + u64::from(r.inv_req) * 4, invalidate_request(vmid));
                Ok(())
            })?;
            self.wait(base + u64::from(r.inv_ack) * 4, 1 << vmid)
                .await?;
            if hub == Hub::Mm {
                self.access(|io| {
                    io.write(base + u64::from(r.inv_sem) * 4, 0);
                    Ok(())
                })?;
            }
        }
        Ok(())
    }
    /// Admit one post-boot operation after its host-only validation and
    /// allocation succeeded. Only `finish` returns the latch to Idle.
    /// See `Gmc::rearm`.
    ///
    /// # Safety
    /// The GPU was reset (mode 2, or S3's power-off) since this owner last
    /// ran, so nothing can still reach its memory, and no future of its
    /// steps is alive.
    pub(crate) unsafe fn rearm(&mut self) -> Result<(), Error> {
        if !self.vms.idle() || self.gart.as_ref().is_some_and(|g| !g.only_boot_pages()) {
            return Err(Error::Busy);
        }
        self.vms.rearm();
        if let Some(gart) = self.gart.as_mut() {
            gart.rearm();
        }
        self.state = State::Prepared;
        self.runtime = Runtime::Idle;
        self.aperture = None;
        self.geometry = None;
        self.fault_irqs = false;
        self.token = owner_token();
        Ok(())
    }
    fn begin(&mut self) -> Result<(), Error> {
        if self.state != State::Ready || self.runtime != Runtime::Idle {
            return Err(Error::Busy);
        }
        self.runtime = Runtime::Busy;
        Ok(())
    }
    fn finish<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        self.runtime = if result.is_ok() {
            Runtime::Idle
        } else {
            Runtime::Failed
        };
        result
    }
    fn idle(&self) -> Result<(), Error> {
        if self.state != State::Ready || self.runtime != Runtime::Idle {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }
    async fn initialize(&mut self) -> Result<Aperture, Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Programming;
        let result = self.initialize_inner().await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        result
    }
    async fn initialize_inner(&mut self) -> Result<Aperture, Error> {
        let layout = self.layout;
        let address = self.memory.address();
        let size = self.vram_size;
        let gart = self.gart_size;
        let geometry = self.access(|io| {
            // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
            // linux: n/a (0x7f000 = MMIO_REG_HOLE_OFFSET + KFD_MMIO_REMAP_HDP_MEM_FLUSH_CNTL, nbio_v2_3.c)
            if checked(io.read(layout.nbio + 0x12d * 4))? != 0x7f000 {
                return Err(Error::Invalid);
            }
            let g = Geometry::new(
                [
                    io.read(layout.bases[0] + u64::from(GFX.fb_base) * 4),
                    // linux-lit: 0x16e7=mmGCMC_VM_FB_OFFSET@gc
                    io.read(layout.bases[0] + 0x16e7 * 4),
                ],
                size,
                address,
                gart,
            )?;
            for (base, r) in layout.bases.into_iter().zip(layout.hubs) {
                // Both hubs must agree on the inherited FB base. TOP is not
                // read (gmc_v10_0_vram_gtt_location uses MEMSIZE).
                // linux-lit: 0xffffff=GCMC_VM_FB_LOCATION_BASE__FB_BASE_MASK
                if u64::from(checked(io.read(base + u64::from(r.fb_base) * 4))? & 0xffffff) << 24
                    != g.fb
                {
                    return Err(Error::Invalid);
                }
                // VMID0 is the kernel context firmware/GOP may leave enabled;
                // gfxhub/mmhub gart_enable reprograms it, as Linux does. A
                // live user context (1..15) would have unknown tables.
                for context in 1..16 {
                    // linux: n/a (VMIDs 1..15, AMDGPU_NUM_VMID 16)
                    // linux-lit: 1=GCVM_CONTEXT1_CNTL__ENABLE_CONTEXT_MASK
                    if checked(io.read(base + u64::from(r.ctx + context) * 4))? & 1 != 0 {
                        return Err(Error::Busy);
                    }
                }
            }
            Ok(g)
        })?;
        self.access(|io| init_nbio(io, layout.init))?;
        let map = self.memory.mapping();
        self.access(|io| {
            for offset in (0..BYTES).step_by(4) {
                io.memory(map, offset, 0);
            }
            // linux: n/a (NARF test-page layout)
            for (index, offset) in [8192, 12288].into_iter().enumerate() {
                // linux-lit: 0x61=AMDGPU_PTE_VALID | AMDGPU_PTE_READABLE | AMDGPU_PTE_WRITEABLE
                let pte = geometry.physical(address + offset) | 0x61; // V/R/W, NC VRAM
                io.memory(map, index as u64 * 8, pte as u32);
                io.memory(map, index as u64 * 8 + 4, (pte >> 32) as u32);
            }
            flush(io, layout.nbio);
            Ok(())
        })?;
        self.memory.publish(); // before either hub can retain a PT/default address
        self.aperture = Some(geometry.aperture);
        self.geometry = Some(geometry);
        self.access(|io| {
            for (base, r) in layout.bases.into_iter().zip(layout.hubs) {
                program(io, base, r, geometry, address)?;
            }
            // flush_tlb's leading HDP flush is Linux's "Flush HDP after it is
            // initialized".
            match layout.hdp {
                Some(hdp) => init_hdp(io, hdp),
                None => Ok(()),
            }
        })?;
        self.flush_tlb(0, true).await?;
        Ok(geometry.aperture)
    }
}
#[derive(Debug)]
pub struct Gmc {
    engine: Engine<Mmio>,
}
impl Gmc {
    /// Return to Prepared on the same boot aperture and GART table, for
    /// gmc_v10_0_hw_init over its existing buffers after a reset. The owner
    /// token changes, so client VMIDs lent before can no longer be used
    /// against it. Refused (`Busy`), unchanged, while a VM still holds a
    /// context or a GTT binding holds GART pages: the re-enabled table would
    /// drop their entries.
    ///
    /// # Safety
    /// The GPU was reset (mode 2, or S3's power-off) since this owner last
    /// ran, so nothing can still reach its memory, and no future of its
    /// steps is alive.
    pub(crate) unsafe fn rearm(&mut self) -> Result<(), Error> {
        // SAFETY: forwarded.
        unsafe { self.engine.rearm() }
    }
    /// Reserve backing pages without I/O. Only the physical Navi22 PF is supported.
    /// # Safety
    /// Caller owns both hubs, HDP, VRAM and the matching permanent pool,
    /// with no active GPU queues/VMs, GFXOFF, hub gating, reset or PM transition.
    /// Keep this owner alive while any consumer can use its VMID0 translations.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve(gpu)?;
        Self::with_gart(gpu, authority, layout, pool, GART_SIZE)
    }
    /// Reserve backing for shared discrete RDNA2 VMID0/GART/GPUVM support.
    /// Exact PCI/GC identity and discovered MMHUB2.1.x, NBIO2.3 and HDP5
    /// layouts are validated before allocation. Construction performs no I/O.
    ///
    /// # Safety
    /// Same exclusive physical GPU, both hubs, HDP, VRAM and permanent pool
    /// contract as `new`. Queues/VMs, GFXOFF, hub gating, reset and PM must
    /// remain inactive. Keep this owner alive while translations can be used.
    pub unsafe fn new_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_rdna2(gpu)?;
        Self::with_gart(gpu, authority, layout, pool, GART_SIZE)
    }
    /// Reserve backing for Raphael's VMID0/GART/GPUVM support: GC 10.3.6's
    /// gfxhub_v2_1, mmhub_v2_3 (MMHUB 2.3.0/2.4.x), NBIO 7.2 and HDP 5.2.0/5.2.1 are
    /// validated before allocation. Construction performs no I/O. VRAM is the
    /// BIOS carve-out (`RCC_CONFIG_MEMSIZE`, as on Navi22).
    ///
    /// # Safety
    /// As `new_rdna2`, for Raphael: exclusive hubs, HDP, carve-out and
    /// permanent pool, with queues/VMs, GFXOFF, hub gating, reset and PM
    /// inactive. NBIO's index pairs are shared through `amdgpu_smn`.
    pub unsafe fn new_raphael(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_raphael(gpu)?;
        Self::with_gart(gpu, authority, layout, pool, APU_GART_SIZE)
    }
    /// Build Rembrandt's hub owner: GC 10.3.3's gfxhub_v2_1, mmhub_v2_3,
    /// NBIO 7.2 and HDP 5.2.1.
    ///
    /// # Safety
    /// As `new_raphael`, for Rembrandt.
    pub unsafe fn new_rembrandt(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve_rembrandt(gpu)?;
        Self::with_gart(gpu, authority, layout, pool, APU_GART_SIZE)
    }
    /// The owner with the generation's GART of `default` bytes, or the one of
    /// the boot argument.
    fn with_gart(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        layout: Layout,
        pool: &Pool,
        default: u64,
    ) -> Result<Self, Error> {
        let mut engine = Engine::new(Mmio(gpu.regs), authority, layout, pool, gpu.vram.size)?;
        engine.gart_size = crate::amdgpu_gart::size(default);
        Ok(Self { engine })
    }
    /// # Safety
    /// Requires trained VRAM, completed PSP/RLC startup and the same exclusive
    /// ownership as new, with automatic power gating still disabled.
    /// Cancellation/failure prevents replay and quarantines published backing pages.
    pub async unsafe fn initialize(&mut self) -> Result<Aperture, Error> {
        self.engine.initialize().await
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub fn runtime(&self) -> Runtime {
        self.engine.runtime
    }
    /// (MC_VM_FB_LOCATION_BASE, MC_VM_FB_OFFSET) as byte addresses: a pool
    /// address becomes the physical VRAM address entries carry as
    /// `address - fb + offset` (`gmc_v10_0_get_vm_pde`).
    pub fn framebuffer(&self) -> Option<(u64, u64)> {
        self.engine.geometry.map(|g| (g.fb, g.offset))
    }
    pub fn aperture(&self) -> Option<Aperture> {
        self.engine.aperture
    }
    /// Reserve the GART table and the shared empty user root before
    /// any hub programming. No I/O; dropping it unused returns the VRAM.
    pub fn prepare_gart(&mut self) -> Result<(), Error> {
        self.engine.prepare_gart()
    }
    pub fn gart_prepared(&self) -> bool {
        self.engine.gart.is_some()
    }
    /// Replace the flat VMID0 table with the GART and arm user contexts 1–15
    /// on an empty root. Requires `Ready`; keeps the boot `Aperture` mapped.
    /// # Safety
    /// Same exclusive ownership as `initialize`; no queue may be running in
    /// any VMID while the VMID0 table base changes.
    pub async unsafe fn enable_gart(&mut self) -> Result<GartInfo, Error> {
        self.engine.enable_gart().await
    }
    pub fn gart(&self) -> Option<GartInfo> {
        self.engine.gart.as_ref().and_then(gart::Gart::info)
    }
    /// The GART past its first pages, for `amdgpu_gart`. `None` before
    /// `enable_gart`.
    pub(crate) fn gart_window(&self) -> Option<crate::amdgpu_gart::Table> {
        let hdp = alloc::sync::Arc::new(self.hdp_flusher());
        self.engine.gart.as_ref()?.window(hdp)
    }
    /// Map one pinned, contiguous system DMA buffer into VMID0's GART.
    /// The buffer is owned by the returned handle; a dropped handle or a
    /// failed unbind quarantines the pages because the GPU may still use them.
    pub async fn bind_gtt(
        &mut self,
        buffer: narf_io::DmaBuffer,
        writable: bool,
    ) -> Result<Gtt, Error> {
        self.engine.bind_gtt(buffer, writable).await
    }
    /// Clear the GART entries, invalidate both hubs, then return the pages.
    pub async fn unbind_gtt(&mut self, gtt: Gtt) -> Result<narf_io::DmaBuffer, Error> {
        self.engine.unbind_gtt(gtt).await
    }
    /// Allocate zeroed, CPU-visible VRAM from this owner's pool for user VMs.
    pub fn allocate_vram(&mut self, size: u64, read_only: bool) -> Result<Buffer, Error> {
        self.engine.allocate_vram(size, read_only)
    }
    pub async fn create_vm(&mut self) -> Result<Vm, Error> {
        self.engine.create_vm().await
    }
    pub async fn map(
        &mut self,
        vm: &Vm,
        mapping: Mapping,
        buffer: alloc::sync::Arc<Buffer>,
    ) -> Result<(), Error> {
        self.engine.map(vm, mapping, buffer).await
    }
    pub async fn unmap(&mut self, vm: &Vm, va: u64) -> Result<(), Error> {
        self.engine.unmap(vm, va).await
    }
    pub async fn destroy_vm(&mut self, vm: Vm) -> Result<(), Error> {
        self.engine.destroy_vm(vm).await
    }
    /// Lend GFXHUB VMIDs 1..`FIRST_KFD_VMID` to per-job client submission
    /// for this owner's lifetime; this owner's own VMs never take them, and
    /// their faults are charged to the IV's PASID. Requires the GART armed.
    pub fn reserve_client_vmids(&mut self) -> Result<ClientVmids, Error> {
        self.engine.reserve_client_vmids()
    }
    pub fn vm_info(&self, vm: &Vm) -> Option<VmInfo> {
        self.engine.vm_info(vm)
    }
    /// Last fault recorded against this VM (Linux `vm->fault_info`).
    pub fn vm_fault(&self, vm: &Vm) -> Option<FaultInfo> {
        self.engine.vm_fault(vm)
    }
    /// Interrupt-handler hook for decoded VMC/UTCL2 fault IVs.
    pub fn handle_fault(&mut self, fault: Fault) -> Result<FaultOwner, Error> {
        self.engine.handle_fault(fault)
    }
    /// `amdgpu_device_flush_hdp(adev, NULL)` for CPU page-table updates
    /// (`amdgpu_vm_cpu_commit`), usable without this owner: the remapped
    /// HDP_MEM_FLUSH_CNTL write and NBIO read-back `flush` does, under this
    /// owner's live PCI authority.
    pub fn hdp_flusher(&self) -> HdpFlusher {
        HdpFlusher {
            regs: self.engine.io.0,
            nbio: self.engine.layout.nbio,
            authority: self.engine.authority,
        }
    }
    /// The discovered MMHUB IP version: it selects the client table a fault
    /// report names MMHUB clients from (`mmhub_v2_0_init_client_info`).
    pub fn mmhub_version(&self) -> (u8, u8, u8) {
        self.engine.layout.mmhub
    }
    /// One fault's decoded L2 status (`status` from `handle_fault`'s read).
    pub fn status_line(&self, hub: Hub, status: u32) -> StatusLine {
        StatusLine {
            hub,
            mmhub: self.engine.layout.mmhub,
            status: FaultStatus(status),
        }
    }
    /// Evidence for a fault `handle_fault` charged to a lent client VMID:
    /// both hubs' context registers for the VMID and the IV PASID's address
    /// space at the faulting address (`amdgpu_vm::describe_fault`).
    pub fn client_fault_report(&mut self, fault: Fault) -> ClientFaultReport {
        let space = crate::amdgpu_vm::describe_fault(fault.pasid, fault.address);
        self.engine.client_fault_report(fault, space)
    }
    /// gmc_v10_0_vm_fault_interrupt_state. Enable only once an IH owner drains.
    pub fn set_fault_interrupts(&mut self, enable: bool) -> Result<(), Error> {
        self.engine.set_fault_interrupts(enable)
    }
    /// `nv_common_hw_init`'s NBIO half after an s0ix suspend:
    /// `init_registers` and the HDP remap, as `initialize` ran them.
    ///
    /// # Safety
    /// Same ownership as `initialize`.
    pub unsafe fn resume_nbio(&mut self) -> Result<(), Error> {
        self.engine.resume_nbio()
    }
    /// `gmc_v10_0_gart_disable` for an s0ix suspend: MMHUB alone
    /// (`mmhub_v2_3_gart_disable`). The GFX hub is in GFX's power domain,
    /// which GFXOFF keeps, so it is not touched.
    ///
    /// # Safety
    /// No MMHUB client (VCN, JPEG, SDMA's page-table updates) is running,
    /// and none starts until `resume_mmhub`.
    pub unsafe fn suspend_mmhub(&mut self) -> Result<(), Error> {
        self.engine.suspend_mmhub()
    }
    /// The MMHUB half of `gmc_v10_0_gart_enable` after `suspend_mmhub`: the
    /// hub programmed again to the state `initialize`, `enable_gart` and the
    /// fault-interrupt switch left, then its TLB flushed. The GFX hub is not
    /// touched.
    ///
    /// # Safety
    /// As `suspend_mmhub`.
    pub async unsafe fn resume_mmhub(&mut self) -> Result<(), Error> {
        self.engine.resume_mmhub().await
    }
    pub(crate) fn test_mapping(&mut self) -> Option<MmioRegion> {
        if self.state() != State::Ready {
            return None;
        }
        let map = self.engine.memory.mapping();
        Some(MmioRegion {
            phys: narf_memory::PhysAddr::new(map.phys.raw() + 8192),
            virt: map.virt + 8192,
            len: 8192,
            kind: map.kind,
        })
    }
}
#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gmc_navi22_tests.rs"]
mod tests;
#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gmc_navi22_vm_tests.rs"]
mod vm_tests;
