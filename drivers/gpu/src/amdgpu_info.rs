// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DRM_IOCTL_AMDGPU_INFO` — `amdgpu_info_ioctl` (`amdgpu_kms.c`).
//!
//! This is the first substantive call any amdgpu userspace makes:
//! `libdrm_amdgpu`'s `amdgpu_device_initialize` runs DEV_INFO, MEMORY and a
//! handful of others before it will hand Mesa a device, and radeonsi reads the
//! CU count, wave size and cache geometry out of DEV_INFO to make
//! shader-compilation decisions.
//!
//! Everything reported here is sourced or refused. The graphics-core geometry
//! comes from the discovery binary's GC table (see
//! [`crate::amdgpu_discovery::parse_gc_info`]) rather than a per-ASIC table in
//! the driver, because Linux sources it the same way and for the same reason:
//! one IP version ships in several harvest configurations. The memory sizes
//! come from the VRAM aperture read at probe. A query whose answer this driver
//! does not have returns **EINVAL**, which is what `amdgpu_info_ioctl`'s
//! `default:` arm returns for a query it does not know — so an unanswered
//! query is indistinguishable from an unsupported one, and never a zero that
//! userspace would believe.
//!
//! Discrete RX 6000 replies route to the shared RDNA2 implementation,
//! including verified/opt-in submission, firmware identity and harvested
//! topology. The async ioctl path additionally serves Linux's allowed live
//! register reads under the retained platform owner.
//!
//! The generic path reports acceleration unavailable. Navi48's published
//! firmware, GB_ADDR_CONFIG and SMUIO timestamp are available, while queries
//! without a source return EINVAL.
//!
//! `gpu_counter_freq` is the VBIOS reference clock (smu_info overridden by
//! gfx_info on Navi and later), times ten to kHz. VRAM type and width come
//! from umc_info on discrete GC12 and the strapped vram_info module on RX6000.
//! RDNA2 and Navi48 clocks come from their SMU owners or the fixed boot MCLK;
//! other generic parts still lack those published clock ranges.

use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::amdgpu::Family;
use crate::amdgpu_discovery::{self, GcInfo};
use crate::amdgpu_uapi as uapi;
use crate::drm_uapi;

/// `AMDGPU_GPU_PAGE_SIZE` — the GPU's own page granularity, 4 KiB on every
/// part this driver knows.
const AMDGPU_GPU_PAGE_SIZE: u32 = 4096;

/// `adev->gfx.config.max_hw_contexts`. Unlike the shader geometry this IS a
/// per-IP-version constant in Linux, and `gfx_v11_0_gpu_early_init` sets 8 for
/// every GFX 11 variant including 11.0.1. `gfx_v10_0_gpu_early_init`
/// also sets 8 for Navi 22 (GC 10.3.2).
const GFX_HW_CONTEXTS: u32 = 8;

/// `adev->family` — the `AMDGPU_FAMILY_*` value userspace matches on.
///
/// Mesa keys ASIC behaviour off this plus the device id, so a wrong value here
/// selects a different code path in the userspace driver.
pub(crate) fn family_id(snap: &Snapshot) -> Option<u32> {
    match snap.family {
        // Phoenix / Phoenix2 / HawkPoint are GFX 11.0.1.
        Family::Phoenix => Some(uapi::AMDGPU_FAMILY_GC_11_0_1),
        // Renoir / Cezanne / Lucienne / Barcelo are the Raven family line.
        Family::Renoir => Some(uapi::AMDGPU_FAMILY_RV),
        // Navi2 also contains Rembrandt, whose UAPI family differs. Only
        // exact discrete RDNA2 profiles, and Raphael (amdgpu_discovery.c's
        // GC 10.3.6 case: AMDGPU_FAMILY_GC_10_3_6), with matching GC
        // discovery qualify.
        Family::Navi2 => {
            let did = snap.did.try_into().ok()?;
            let (profile, family) =
                match crate::amdgpu_rdna2::for_pci_id(crate::amdgpu::AMD_VENDOR, did) {
                    Some(profile) => (profile, uapi::AMDGPU_FAMILY_NV),
                    None => (raphael(snap)?, uapi::AMDGPU_FAMILY_GC_10_3_6),
                };
            let mut blocks = snap
                .ip_blocks
                .iter()
                .filter(|b| b.hw_id == amdgpu_discovery::HW_ID_GC && b.instance == 0);
            let gc = blocks.next()?;
            (blocks.next().is_none() && (gc.major, gc.minor, gc.revision) == profile.gc_version)
                .then_some(family)
        }
        // Both RDNA4 dies are AMDGPU_FAMILY_GC_12_0_0 (amdgpu_discovery.c's
        // GC 12.0.0 / 12.0.1 case); Mesa tells them apart by external_rev.
        Family::Navi4 => rdna4(snap).map(|_| uapi::AMDGPU_FAMILY_GC_12_0_0),
        // Strix is GC 11.5.0 (amdgpu_discovery.c's GC 11.5.0 case:
        // AMDGPU_FAMILY_GC_11_5_0).
        Family::Strix => Some(uapi::AMDGPU_FAMILY_GC_11_5_0),
        // Anything else has had no bring-up; refusing is better than naming a
        // family whose userspace path we have not exercised.
        _ => None,
    }
}

/// Raphael's profile when `snap` is one (by PCI id; `family_id` also checks
/// the discovered GC).
pub(crate) fn raphael(snap: &Snapshot) -> Option<&'static crate::amdgpu_rdna2::Profile> {
    crate::amdgpu_rdna2::apu_for_pci_id(crate::amdgpu::AMD_VENDOR, snap.did.try_into().ok()?)
        .filter(|p| *p == &crate::amdgpu_rdna2::RAPHAEL)
}

/// The RDNA4 die a snapshot describes, by its single discovered GC.
fn rdna4(snap: &Snapshot) -> Option<crate::amdgpu_rdna4::Rdna4Chip> {
    // As `Rdna4Chip::of`: an id the PCI table gives another family is not
    // RDNA4 whatever discovery says.
    let did = u16::try_from(snap.did).ok()?;
    if snap.family != Family::Navi4
        || crate::amdgpu::family_for_pci_id(crate::amdgpu::AMD_VENDOR, did)
            .is_some_and(|f| f != Family::Navi4)
    {
        return None;
    }
    crate::amdgpu_rdna4::Rdna4Chip::from_ip_blocks(&snap.ip_blocks)
}

/// The bound RDNA4 board's identity words that DEV_INFO reports, published
/// by the probe; `None` until then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rdna4Identity {
    /// `adev->rev_id`, the NBIO strap revision.
    pub rev_id: u8,
    /// `adev->pdev->revision`, the PCI config revision.
    pub pci_rev: u8,
    /// `adev->gmc.mall_size`, from discovery MALL_INFO.
    pub mall_size: u64,
}
static RDNA4_IDENTITY: narf_lib::sync::IrqSafeSpinLock<Option<Rdna4Identity>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
pub(crate) fn publish_rdna4_identity(identity: Rdna4Identity) {
    *RDNA4_IDENTITY.lock() = Some(identity);
}
fn rdna4_identity() -> Option<Rdna4Identity> {
    *RDNA4_IDENTITY.lock()
}

/// What `with_controller` can tell us, lifted out of the lock so the reply
/// builders are pure functions of it.
///
/// Public so a test can describe a device without one being bound: there is
/// no AMD GPU under QEMU, and the whole point of these replies is the values
/// they carry, which an "it returned 0" test would not check at all.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub did: u32,
    pub family: Family,
    /// Total physical VRAM, in bytes.
    pub vram_size: u64,
    /// VRAM the CPU can reach, bounded by the mapped BAR0 and real size.
    /// See `VramInfo::visible_size`.
    pub visible_vram_size: u64,
    /// Whether this part is an APU, which is what `AMDGPU_IDS_FLAGS_FUSION`
    /// reports.
    pub is_apu: bool,
    pub gc: Option<GcInfo>,
    pub ip_blocks: Vec<crate::amdgpu_discovery::IpBlock>,
    /// Navi 22 identity published by its cold-boot owner; default elsewhere.
    pub navi22: crate::amdgpu_info_navi22::Published,
    /// The GPU timestamp counter's reference clock in 10 kHz units (see
    /// [`reference_clock_10khz`]); 0 when the VBIOS does not say.
    pub reference_clock_10khz: u32,
    /// `AMDGPU_VRAM_TYPE_*` and the memory bus width in bits (see
    /// [`umc_vram`]); 0 where the VBIOS is not read for them.
    pub vram_type: u32,
    pub vram_bit_width: u32,
}

/// Navi 22 topology, PCI revision and boot observations, published by the
/// owners that read them (the Navi48 `publish_navi48_topology` pattern).
static NAVI22: narf_lib::sync::IrqSafeSpinLock<crate::amdgpu_info_navi22::Published> =
    narf_lib::sync::IrqSafeSpinLock::new(crate::amdgpu_info_navi22::Published {
        vram_module: None,
        pcie: None,
        memory_khz: None,
        topology: None,
        chip_revision: None,
        pci_revision: None,
        boot: None,
        vcn_harvest: None,
        media_rings: 0,
    });
/// Board identity sampled before the cold boot, without unguarded ioctl MMIO.
pub(crate) fn publish_rdna2_board(
    chip_revision: Option<u8>,
    module: Option<u8>,
    pcie: Option<(u32, u32)>,
    memory_khz: Option<(u64, u64)>,
) {
    let mut info = NAVI22.lock();
    info.chip_revision = chip_revision;
    info.vram_module = module;
    info.pcie = pcie;
    info.memory_khz = memory_khz;
}

/// atomfirmware VRAM_INFO, selected by the board's memory-module strap.
pub fn rdna2_vram(vbios: &[u8], module: u8) -> Option<(u32, u32)> {
    use crate::atombios::{header::parse_rom_header, tables::MasterDataTable};
    let header = parse_rom_header(vbios).ok()?;
    let tables = MasterDataTable::parse(vbios, &header).ok()?;
    let (kind, width) = crate::amdgpu_rdna2::metadata::vram(tables.table_slice(28)?, module)?;
    let kind = match kind {
        0x50 => uapi::AMDGPU_VRAM_TYPE_GDDR5,
        0x60 | 0x61 | 0x80 => uapi::AMDGPU_VRAM_TYPE_HBM,
        0x70 => uapi::AMDGPU_VRAM_TYPE_GDDR6,
        _ => uapi::AMDGPU_VRAM_TYPE_UNKNOWN,
    };
    Some((kind, width))
}
/// `amdgpu_atomfirmware_get_integrated_system_info`'s frev 2 arms with the
/// APU arm of `convert_atom_mem_type_to_vram_type`: the memory type, and
/// `vram_width` as the channel count (0 counts as 1) times 32 bits for LPDDR5
/// and 64 for anything else.
pub fn apu_vram(vbios: &[u8]) -> Option<(u32, u32)> {
    const LPDDR5: u8 = 35; // linux: LpDdr5MemType
    let (kind, channels) = crate::amdgpu_dcn_inventory::integrated_memory(vbios)?;
    let vram_type = match kind {
        19 | 28 => uapi::AMDGPU_VRAM_TYPE_DDR2, // linux-lit: 19=Ddr2MemType; 28=LpDdr2MemType
        24 | 29 => uapi::AMDGPU_VRAM_TYPE_DDR3, // linux-lit: 24=Ddr3MemType; 29=LpDdr3MemType
        26 => uapi::AMDGPU_VRAM_TYPE_DDR4,      // linux-lit: 26=Ddr4MemType
        30 => uapi::AMDGPU_VRAM_TYPE_LPDDR4,    // linux-lit: 30=LpDdr4MemType
        34 => uapi::AMDGPU_VRAM_TYPE_DDR5,      // linux-lit: 34=Ddr5MemType
        LPDDR5 => uapi::AMDGPU_VRAM_TYPE_LPDDR5,
        _ => uapi::AMDGPU_VRAM_TYPE_UNKNOWN,
    };
    // linux: n/a (mem_channel_width literals in amdgpu_atomfirmware_get_integrated_system_info)
    let width = if kind == LPDDR5 { 32 } else { 64 };
    Some((vram_type, u32::from(channels.max(1)) * width))
}
/// Raphael's identity, sampled by its graphics owner before the cold boot:
/// `nbio_v7_2_get_rev_id`'s strap (`adev->rev_id`) and `pdev->revision`.
/// An APU has no strapped memory module, and Linux's PCIe and DPM clock
/// fields need SMU messages this driver does not send, so those stay unset.
pub(crate) fn sample_raphael_board(
    gpu: &crate::amdgpu::AmdGpu,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    device: &narf_bus::BusDevice,
) {
    // SAFETY: the display owner holds the exclusive GPU claim and current
    // PCI authority; the read-only NBIO strap does not need powered GC.
    let revision = unsafe { crate::amdgpu_gfx10_topology::read_revision_raphael(gpu, cap) }.ok();
    publish_rdna2_board(revision, None, None, None);
    if let Ok(class_rev) = narf_bus::pci::read_config32(cap, device, 0x08) {
        publish_navi22_pci_revision(class_rev as u8);
    }
}
/// From the cold boot's `ReadTopology` stage.
pub(crate) fn publish_navi22_topology(topology: crate::amdgpu_gfx10_topology::Topology) {
    NAVI22.lock().topology = Some(topology);
}
/// `adev->gfx.config.gb_addr_config` as `ReadTopology` sampled it with GFX
/// powered. Display consumes this cached value (amdgpu_dm_plane.c), never
/// the live GC register, which reads garbage while GC is in GFXOFF.
pub(crate) fn navi22_gb_addr_config() -> Option<u32> {
    NAVI22.lock().topology.as_ref().map(|t| t.gb_addr_config)
}
/// Replace the published topology, returning the previous one to restore.
#[cfg(feature = "kernel-test")]
pub(crate) fn __set_navi22_topology_for_test(
    topology: Option<crate::amdgpu_gfx10_topology::Topology>,
) -> Option<crate::amdgpu_gfx10_topology::Topology> {
    core::mem::replace(&mut NAVI22.lock().topology, topology)
}
/// PCI config revision, read by the platform owner before the cold boot.
pub(crate) fn publish_navi22_pci_revision(revision: u8) {
    NAVI22.lock().pci_revision = Some(revision);
}
/// After a successful cold boot only.
pub(crate) fn publish_navi22_boot(boot: crate::amdgpu_info_navi22::Boot) {
    NAVI22.lock().boot = Some(boot);
}
pub(crate) fn publish_rdna2_memory_clocks(clocks: Option<(u64, u64)>) {
    NAVI22.lock().memory_khz = clocks;
}
/// The VCN harvest mask, read by the platform owner before the cold boot.
pub(crate) fn publish_navi22_vcn_harvest(harvest: u8) {
    NAVI22.lock().vcn_harvest = Some(harvest);
}
/// The media rings that take client jobs (0 when withdrawn).
pub(crate) fn publish_navi22_media_rings(rings: u8) {
    NAVI22.lock().media_rings = rings;
}

/// amdgpu_atomfirmware_get_clock_info's system reference clock, in 10 kHz:
/// smu_info's `core_refclk_10khz` (v3.x and v4.0, byte 16), which on Navi and
/// later the gfx_info table's timer reference replaces — v3.0 and v2.6
/// `golden_tsc_count_lower_refclk`, other v2.2+ `rlc_gpu_timer_refclk`, both
/// at byte 40.
pub fn reference_clock_10khz(vbios: &[u8], navi: bool) -> Option<u32> {
    use crate::atombios::{header::parse_rom_header, tables::MasterDataTable};
    let header = parse_rom_header(vbios).ok()?;
    let tables = MasterDataTable::parse(vbios, &header).ok()?;
    let word = |table: &[u8], at: usize| {
        table
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let revision = |table: &[u8]| Some((*table.get(2)?, *table.get(3)?));
    let mut clock = None;
    if let Some(smu) = tables.table_slice(8) {
        if matches!(revision(smu), Some((3 | 4, _))) {
            clock = word(smu, 16);
        }
    }
    if navi {
        if let Some(gfx) = tables.table_slice(14) {
            if matches!(revision(gfx), Some((3, _) | (2, 2..))) {
                clock = word(gfx, 40).or(clock);
            }
        }
    }
    clock
}

/// firmware_info v3's `bootup_mclk_in10khz` (byte 12), which
/// smu_v14_0_get_vbios_bootup_values reads for every v3 content revision.
pub fn boot_mclk_10khz(vbios: &[u8]) -> Option<u32> {
    boot_clock_10khz(vbios, 12)
}
/// firmware_info v3's bootup_sclk_in10khz, as the SMU boot-value reader.
pub(crate) fn boot_sclk_10khz(vbios: &[u8]) -> Option<u32> {
    boot_clock_10khz(vbios, 8)
}
fn boot_clock_10khz(vbios: &[u8], offset: usize) -> Option<u32> {
    use crate::atombios::{header::parse_rom_header, tables::MasterDataTable};
    let header = parse_rom_header(vbios).ok()?;
    let tables = MasterDataTable::parse(vbios, &header).ok()?;
    let info = tables.table_slice(4)?;
    if *info.get(2)? != 3 {
        return None;
    }
    info.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// amdgpu_atomfirmware_get_umc_info, which amdgpu_gmc_get_vram_info uses on
/// discrete GC 12.0.x: umc_info v4.0's `vram_type` (byte 26) as an
/// `AMDGPU_VRAM_TYPE_*`, and `channel_num << channel_width` (bytes 64, 65)
/// as the bus width in bits.
pub fn umc_vram(vbios: &[u8]) -> Option<(u32, u32)> {
    use crate::atombios::{header::parse_rom_header, tables::MasterDataTable};
    let header = parse_rom_header(vbios).ok()?;
    let tables = MasterDataTable::parse(vbios, &header).ok()?;
    let umc = tables.table_slice(24)?;
    if umc.get(2..4)? != [4, 0] {
        return None;
    }
    // convert_atom_mem_type_to_vram_type, dGPU arm.
    let vram_type = match *umc.get(26)? {
        0x50 => uapi::AMDGPU_VRAM_TYPE_GDDR5,
        0x60 | 0x61 | 0x80 => uapi::AMDGPU_VRAM_TYPE_HBM,
        0x70 => uapi::AMDGPU_VRAM_TYPE_GDDR6,
        0x81 => uapi::AMDGPU_VRAM_TYPE_HBM3E,
        _ => uapi::AMDGPU_VRAM_TYPE_UNKNOWN,
    };
    let (channels, width) = (u32::from(*umc.get(64)?), u32::from(*umc.get(65)?));
    Some((vram_type, channels.checked_shl(width).unwrap_or(0)))
}

fn require_controller() -> Result<(), FsError> {
    crate::amdgpu::is_probed()
        .then_some(())
        .ok_or(FsError::NotFound)
}

impl Snapshot {
    #[cfg(feature = "kernel-test")]
    pub(crate) fn from_gpu(gpu: &crate::amdgpu::AmdGpu) -> Self {
        Self::from_gpu_with_blocks(gpu, gpu.ip_blocks.clone())
    }

    pub(crate) fn from_gpu_with_blocks(
        gpu: &crate::amdgpu::AmdGpu,
        ip_blocks: Vec<amdgpu_discovery::IpBlock>,
    ) -> Self {
        // Discrete GC12 uses umc_info; RDNA2 uses the strapped vram_info
        // module; APUs use the integrated system info. Raphael's graphics
        // owner publishes into the RDNA2 record too.
        let rdna2 = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did).is_some()
            || crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
                == Some(&crate::amdgpu_rdna2::RAPHAEL);
        let published = if rdna2 {
            *NAVI22.lock()
        } else {
            Default::default()
        };
        let (vram_type, vram_bit_width) = gpu
            .vbios
            .as_ref()
            .and_then(|v| {
                if gpu.is_apu() {
                    apu_vram(v.bytes())
                } else if rdna2 {
                    rdna2_vram(v.bytes(), published.vram_module?)
                } else if gpu.chip.family == Family::Navi4 && !gpu.is_apu() {
                    umc_vram(v.bytes())
                } else {
                    None
                }
            })
            .unwrap_or((0, 0));
        Self {
            did: gpu.chip.did as u32,
            family: gpu.chip.family,
            vram_size: gpu.vram.size,
            visible_vram_size: gpu.vram.visible_size,
            is_apu: gpu.is_apu(),
            gc: gpu.gc_info,
            ip_blocks,
            navi22: published,
            reference_clock_10khz: gpu
                .vbios
                .as_ref()
                .and_then(|v| {
                    // Vega/Renoir predate the gfx_info override.
                    let navi = !matches!(gpu.chip.family, Family::Vega | Family::Renoir);
                    reference_clock_10khz(v.bytes(), navi)
                })
                .unwrap_or(0),
            vram_type,
            vram_bit_width,
        }
    }
}

/// A `#[repr(C)]` reply struct as the bytes the ioctl copies out.
///
/// The replies are built by filling the mirrored struct and taking its bytes,
/// never by writing at computed offsets. The mirror's layout is pinned
/// against the C header by a generated size test, so this cannot drift; an
/// offset table would be a second, unchecked copy of the same information.
pub(crate) fn as_bytes<T: Copy>(value: &T) -> Vec<u8> {
    // SAFETY: `T` is one of the `#[repr(C)]` UAPI mirrors — plain old data
    // with no padding we are not entitled to read, no references, and no
    // interior mutability. The slice borrows `value` for the duration of the
    // copy into the returned `Vec`.
    unsafe {
        core::slice::from_raw_parts(value as *const T as *const u8, core::mem::size_of::<T>())
            .to_vec()
    }
}

/// `struct drm_amdgpu_info_hw_ip` as the bytes the ioctl copies out.
///
/// Unlike the other reply structs this one ends in alignment padding: 36
/// bytes of fields in a 40-byte struct. [`as_bytes`] would hand out
/// whatever the stack held in those four bytes. amdgpu_info_ioctl copies
/// the padding of its zero-initialized `ip = {}`, so the fields are copied
/// here and the tail stays zero.
pub(crate) fn hw_ip_bytes(info: &uapi::DrmAmdgpuInfoHwIp) -> Vec<u8> {
    // The fields end with `userq_num_slots`.
    let fields = core::mem::offset_of!(uapi::DrmAmdgpuInfoHwIp, userq_num_slots)
        + core::mem::size_of::<u32>();
    let mut out = vec![0u8; core::mem::size_of::<uapi::DrmAmdgpuInfoHwIp>()];
    // SAFETY: `info` is a live `#[repr(C)]` struct whose fields (u32, u32,
    // u64, then u32s) fill its first `fields` bytes without a gap, so every
    // byte read is initialized; `out` is longer than that and is a fresh
    // allocation, so the ranges do not overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (info as *const uapi::DrmAmdgpuInfoHwIp).cast::<u8>(),
            out.as_mut_ptr(),
            fields,
        );
    }
    out
}

/// `drm_amdgpu_heap_info`.
///
/// `heap_usage` is zero because nothing allocates from these heaps yet. Linux
/// reports live usage from TTM; zero is accurate here rather than a stand-in.
fn heap_info(total: u64) -> uapi::DrmAmdgpuHeapInfo {
    uapi::DrmAmdgpuHeapInfo {
        total_heap_size: total,
        usable_heap_size: total,
        heap_usage: 0,
        // Linux reports three quarters of the usable heap.
        max_allocation: total / 4 * 3,
    }
}

/// `AMDGPU_INFO_DEV_INFO` → `struct drm_amdgpu_info_device`.
///
/// Field assignments follow `amdgpu_kms.c`'s `dev_info->` block one for one.
/// A field this driver cannot source is left at its zero rather than filled
/// with a plausible number, because Mesa makes code-generation decisions from
/// several of them and a wrong value is worse than an absent one.
static NAVI48_TOPOLOGY: narf_lib::sync::IrqSafeSpinLock<
    Option<crate::amdgpu_gfx12_topology::Topology>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);
pub(crate) fn publish_navi48_topology(topology: crate::amdgpu_gfx12_topology::Topology) {
    *NAVI48_TOPOLOGY.lock() = Some(topology);
}
/// Navi48's CP firmware, `(fw_type, ver, feature)` for ME, PFP and MEC, as
/// amdgpu_firmware_info reports them — published when the platform opens
/// the firmware set.
static NAVI48_FIRMWARE: narf_lib::sync::IrqSafeSpinLock<Option<[(u32, u32, u32); 3]>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
pub(crate) fn publish_navi48_firmware(firmware: [(u32, u32, u32); 3]) {
    *NAVI48_FIRMWARE.lock() = Some(firmware);
}
/// `AMDGPU_INFO_FW_VERSION` → `drm_amdgpu_info_firmware { ver, feature }`
/// for the firmware types this card published; anything else is EINVAL,
/// amdgpu_firmware_info's default.
fn firmware_version(
    snap: &Snapshot,
    firmware: Option<[(u32, u32, u32); 3]>,
    vcn_firmware: Option<u32>,
    fw_type: u32,
) -> Result<Vec<u8>, FsError> {
    if rdna4(snap).is_none() {
        return Err(FsError::InvalidData);
    }
    if fw_type == uapi::AMDGPU_INFO_FW_VCN {
        amdgpu_discovery::find_ip(&snap.ip_blocks, amdgpu_discovery::HW_ID_VCN, 0)
            .filter(|ip| (ip.major, ip.minor, ip.revision) == (5, 0, 0))
            .ok_or(FsError::InvalidData)?;
        // amdgpu_firmware_info: the common header's raw ucode_version;
        // feature is zero, independently of CP ucode_feature_version.
        return Ok(as_bytes(&uapi::DrmAmdgpuInfoFirmware {
            ver: vcn_firmware.ok_or(FsError::InvalidData)?,
            feature: 0,
        }));
    }
    let (_, ver, feature) = firmware
        .and_then(|f| f.into_iter().find(|(t, ..)| *t == fw_type))
        .ok_or(FsError::InvalidData)?;
    Ok(as_bytes(&uapi::DrmAmdgpuInfoFirmware { ver, feature }))
}
/// `AMDGPU_INFO_READ_MMR_REG` → `count` registers from `dword_offset`, as
/// soc24_read_register answers them: of its allow-list only
/// `GB_ADDR_CONFIG` (GC segment 0 + 0x13de), from the value
/// gfx_v12_0_gpu_early_init cached; any other offset is EFAULT. The SE/SH
/// selector and count are checked as amdgpu_info_ioctl does. Navi48 only.
fn read_mmr_reg(
    snap: &Snapshot,
    topology: Option<crate::amdgpu_gfx12_topology::Topology>,
    payload: [u32; 4],
) -> Result<Vec<u8>, FsError> {
    let [offset, count, instance, _flags] = payload;
    if rdna4(snap).is_none() {
        return Err(FsError::InvalidData);
    }
    let se =
        (instance >> uapi::AMDGPU_INFO_MMR_SE_INDEX_SHIFT) & uapi::AMDGPU_INFO_MMR_SE_INDEX_MASK;
    let sh =
        (instance >> uapi::AMDGPU_INFO_MMR_SH_INDEX_SHIFT) & uapi::AMDGPU_INFO_MMR_SH_INDEX_MASK;
    // AMDGPU_GFX_MAX_SE and AMDGPU_GFX_MAX_SH_PER_SE; all-ones broadcasts.
    if (se != uapi::AMDGPU_INFO_MMR_SE_INDEX_MASK && se >= 4)
        || (sh != uapi::AMDGPU_INFO_MMR_SH_INDEX_MASK && sh >= 2)
        || count > 128
    {
        return Err(FsError::InvalidData);
    }
    let gb_addr_config =
        crate::amdgpu_discovery::find_ip(&snap.ip_blocks, crate::amdgpu_discovery::HW_ID_GC, 0)
            .filter(|gc| gc.num_bases > 0)
            .and_then(|gc| gc.base_addrs[0].checked_add(0x13de))
            .zip(topology.map(|t| t.gb_addr_config));
    let mut out = Vec::new();
    for i in 0..count {
        let reg = offset.checked_add(i).ok_or(FsError::BadAddress)?;
        match gb_addr_config {
            Some((at, value)) if at == reg => out.extend_from_slice(&value.to_le_bytes()),
            _ => return Err(FsError::BadAddress),
        }
    }
    Ok(out)
}
/// Navi48's GPU clock counter, published once its platform owns the device.
static NAVI48_CLOCK: narf_lib::sync::IrqSafeSpinLock<Option<crate::amdgpu_smuio14::ClockReader>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
pub(crate) fn publish_navi48_clock(clock: crate::amdgpu_smuio14::ClockReader) {
    *NAVI48_CLOCK.lock() = Some(clock);
}
/// Withdrawing under the same lock used by timestamp reads also drains
/// in-flight accesses before a mode1 reset removes BAR decoding.
pub(crate) fn withdraw_navi48_clock() {
    *NAVI48_CLOCK.lock() = None;
}
/// Navi48 codec directions proven on the live media rings
/// (`amdgpu_video_caps_navi48::{AVC_DECODE, AVC_ENCODE, JPEG_DECODE}`).
#[derive(Clone, Copy)]
struct Navi48MediaInfo {
    proven: u8,
    vcn_firmware: Option<u32>,
}
static NAVI48_MEDIA: narf_lib::sync::IrqSafeSpinLock<Navi48MediaInfo> =
    narf_lib::sync::IrqSafeSpinLock::new(Navi48MediaInfo {
        proven: 0,
        vcn_firmware: None,
    });
/// OWNER publishes current native media evidence together, after its
/// retained PSP image and client transport are proven. Reset withdraws both
/// before its first await. A VCN transport proof need not claim a codec.
pub(crate) fn publish_navi48_media(proven: u8, vcn_firmware: Option<u32>) {
    *NAVI48_MEDIA.lock() = Navi48MediaInfo {
        proven,
        vcn_firmware,
    };
}
/// `AMDGPU_INFO_VIDEO_CAPS` (`soc24_query_video_codecs`) for Navi48.
fn video_caps(snap: &Snapshot, kind: u32, proven: u8) -> Result<Vec<u8>, FsError> {
    if rdna4(snap).is_none() {
        return Err(FsError::InvalidData);
    }
    let vcn = amdgpu_discovery::find_ip(&snap.ip_blocks, amdgpu_discovery::HW_ID_VCN, 0)
        .ok_or(FsError::InvalidData)?;
    crate::amdgpu_video_caps_navi48::caps(kind, (vcn.major, vcn.minor, vcn.revision), proven)
        .map(|caps| as_bytes(&caps))
        .ok_or(FsError::InvalidData)
}
/// DEV_INFO's `[min_engine, max_engine, min_memory, max_memory]` clocks in
/// kHz, published by the Navi48 SMU owner whenever its DPM state changes.
static NAVI48_CLOCKS: narf_lib::sync::IrqSafeSpinLock<Option<[u32; 4]>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
pub(crate) fn publish_navi48_clocks(clocks: [u32; 4]) {
    *NAVI48_CLOCKS.lock() = Some(clocks);
}
/// `AMDGPU_INFO_TIMESTAMP` → amdgpu_gfx_get_gpu_clock_counter as a u64.
/// Linux always answers (gfx_v10_0_get_gpu_clock_counter / gfx12). The
/// RDNA2 counter is read by its retained owner through `dispatch_live`;
/// reaching this path means no live owner can read it: ENODEV, the
/// device being unavailable, not EINVAL for a well-formed query.
fn timestamp(
    snap: &Snapshot,
    clock: Option<crate::amdgpu_smuio14::ClockReader>,
) -> Result<Vec<u8>, FsError> {
    clock
        .filter(|_| rdna4(snap).is_some())
        .and_then(|c| c.read())
        .map(|t| t.to_le_bytes().to_vec())
        .ok_or(FsError::NoDevice)
}
fn dev_info(snap: &Snapshot) -> Result<Vec<u8>, FsError> {
    let topology = *NAVI48_TOPOLOGY.lock();
    let clocks = *NAVI48_CLOCKS.lock();
    dev_info_topology(snap, topology, clocks, rdna4_identity())
}
fn dev_info_topology(
    snap: &Snapshot,
    topology: Option<crate::amdgpu_gfx12_topology::Topology>,
    clocks: Option<[u32; 4]>,
    identity: Option<Rdna4Identity>,
) -> Result<Vec<u8>, FsError> {
    device_info_topology(snap, topology, clocks, identity).map(|info| as_bytes(&info))
}
pub(crate) fn device_info_topology(
    snap: &Snapshot,
    topology: Option<crate::amdgpu_gfx12_topology::Topology>,
    clocks: Option<[u32; 4]>,
    identity: Option<Rdna4Identity>,
) -> Result<uapi::DrmAmdgpuInfoDevice, FsError> {
    let die = rdna4(snap);
    let navi48 = die.is_some();
    let topology = topology.filter(|_| navi48);
    // amdgpu_info_ioctl's dpm_enabled arm; 0 until the SMU owner publishes.
    let [min_engine, max_engine, min_memory, max_memory] =
        clocks.filter(|_| navi48).unwrap_or([0; 4]);
    let family = family_id(snap).ok_or(FsError::InvalidData)?;
    // The shader geometry is not guessable. Refusing is better than reporting
    // a topology that would mis-compile shaders.
    let gc = snap.gc.ok_or(FsError::InvalidData)?;
    // Navi 22's gmc_v10_0_sw_init, gmc_v11_0_sw_init and Navi48's
    // gmc_v12_0_sw_init (GC 12.0.1) use the same
    // amdgpu_vm_adjust_size(256 * 1024, 9, 3, 48) geometry. Reusing these
    // address limits does not enable the GMC11 hardware programming path.
    let va = crate::amdgpu_vm::Geometry::GMC11.va_info();

    let info = uapi::DrmAmdgpuInfoDevice {
        device_id: snap.did,
        // amdgpu_info_ioctl: chip_rev = adev->rev_id (the NBIO strap),
        // external_rev = external_rev_id (soc24_common_early_init's per-GC
        // offset on it) and pci_rev = pdev->revision. Zero until the probe
        // publishes them, as Navi22's unread revision is.
        chip_rev: identity
            .filter(|_| navi48)
            .map_or(0, |i| u32::from(i.rev_id)),
        external_rev: die
            .zip(identity)
            .map_or(0, |(die, i)| die.external_rev(i.rev_id)),
        pci_rev: identity
            .filter(|_| navi48)
            .map_or(0, |i| u32::from(i.pci_rev)),
        family,
        num_shader_engines: gc.num_se,
        num_shader_arrays_per_engine: gc.num_sa_per_se,
        // Navi48 shares a PCI ID across harvested SKUs. Discovery provides
        // maxima; gfx_v12_0_get_cu_info reads INACTIVE_WGPS to count enabled
        // CUs. Until that owner runs, report unknown rather than the maxima.
        cu_active_number: if snap.family == Family::Navi4 {
            topology.map_or(0, |t| t.active_cus)
        } else {
            gc.total_cus()
        },
        cu_bitmap: topology.map_or([[0; 4]; 4], |t| t.cu_bitmap),
        enabled_rb_pipes_mask: topology.map_or(0, |t| t.enabled_rb_mask),
        num_rb_pipes: gc.num_rb_per_se.saturating_mul(gc.num_se),
        num_hw_gfx_contexts: GFX_HW_CONTEXTS,
        // amdgpu_asic_get_xclk (10 kHz) * 10: kHz, Mesa's clock_crystal_freq.
        gpu_counter_freq: snap.reference_clock_10khz.saturating_mul(10),
        max_engine_clock: max_engine.into(),
        min_engine_clock: min_engine.into(),
        max_memory_clock: max_memory.into(),
        min_memory_clock: min_memory.into(),
        vram_type: snap.vram_type,
        vram_bit_width: snap.vram_bit_width,
        // FUSION means the GPU shares the CPU's memory — an APU. It used to
        // be claimed unconditionally, on the premise that "every part this
        // driver supports is an APU". A discrete card is not, and userspace
        // uses this to decide whether a buffer in system memory is as good as
        // one in VRAM.
        //
        // PREEMPTION, TMZ and GANG_SUBMIT are still deliberately NOT claimed:
        // each is a submission-path capability and there is no submission
        // path.
        ids_flags: if snap.is_apu {
            u64::from(uapi::AMDGPU_IDS_FLAGS_FUSION)
        } else {
            0
        },
        // Both are `max(PAGE_SIZE, AMDGPU_GPU_PAGE_SIZE)`, 4 KiB here.
        virtual_address_alignment: AMDGPU_GPU_PAGE_SIZE,
        gart_page_size: AMDGPU_GPU_PAGE_SIZE,
        // The address space, from the VM geometry. Two ranges, because the
        // space has a hole in its non-canonical middle.
        virtual_address_offset: va.low_offset,
        virtual_address_max: va.low_max,
        high_va_offset: va.high_offset,
        high_va_max: va.high_max,
        pte_fragment_size: va.pte_fragment_size as u32,
        // Straight from the GC table.
        wave_front_size: gc.wave_size,
        num_shader_visible_vgprs: gc.num_gprs,
        num_cu_per_sh: gc.num_cu_per_sa,
        num_tcc_blocks: gc.num_tccs,
        gs_vgt_table_depth: gc.gs_table_depth,
        gs_prim_buffer_depth: gc.gsprim_buff_depth,
        max_gs_waves_per_vgt: gc.num_max_gs_thds,
        gc_double_offchip_lds_buf: gc.double_offchip_lds_buffer,
        // v1.2 cache geometry; zero on an older table, as Linux reports it.
        tcp_cache_size: gc.tcp_l1_size,
        num_sqc_per_wgp: gc.num_sqc_per_wgp,
        sqc_data_cache_size: gc.sqc_data_cache_size,
        sqc_inst_cache_size: gc.sqc_inst_cache_size,
        gl1c_cache_size: gc.gl1c_size_per_instance.saturating_mul(gc.gl1c_per_sa),
        gl2c_cache_size: gc.gl2c_per_gpu,
        // amdgpu_info_ioctl: dev_info->mall_size = adev->gmc.mall_size.
        mall_size: identity.filter(|_| navi48).map_or(0, |i| i.mall_size),
        ..Default::default()
    };
    Ok(info)
}

/// `AMDGPU_INFO_MEMORY` → `struct drm_amdgpu_memory_info`.
///
/// VRAM and CPU-accessible VRAM are the same number only on an APU. On a
/// discrete card the second is BAR0's length — 256 MiB against however many
/// gigabytes the card has, unless Resizable BAR is sized to VRAM. GTT is the
/// system memory GEM buffers may hold (`amdgpu_gem::gtt_limit`, half of RAM
/// as TTM's default) and what they hold now.
fn memory_info(snap: &Snapshot) -> Vec<u8> {
    let gtt = crate::amdgpu_gem::gtt_limit();
    as_bytes(&uapi::DrmAmdgpuMemoryInfo {
        vram: heap_info(snap.vram_size),
        cpu_accessible_vram: heap_info(snap.visible_vram_size),
        gtt: uapi::DrmAmdgpuHeapInfo {
            heap_usage: crate::amdgpu_gem::gtt_used(),
            ..heap_info(gtt)
        },
    })
}

/// `AMDGPU_INFO_MEMORY` for a card with a client VRAM heap, as
/// amdgpu_info_ioctl reports it: total VRAM is the hardware's, usable VRAM
/// what clients may take (the heap; the rest is the driver's, Linux's
/// pinned and reserved VRAM), usage what they hold now. CPU-accessible VRAM
/// is the BAR, of which clients may take the heap's visible pool.
fn memory_info_heap(snap: &Snapshot, heap: crate::amdgpu_gem::HeapUsage) -> Vec<u8> {
    let usable = heap.visible.0 + heap.unmapped.0;
    let gtt = crate::amdgpu_gem::gtt_limit();
    let info = |total: u64, usable: u64, usage: u64| uapi::DrmAmdgpuHeapInfo {
        total_heap_size: total,
        usable_heap_size: usable,
        heap_usage: usage,
        max_allocation: usable / 4 * 3,
    };
    as_bytes(&uapi::DrmAmdgpuMemoryInfo {
        vram: info(snap.vram_size, usable, heap.visible.1 + heap.unmapped.1),
        cpu_accessible_vram: info(
            snap.visible_vram_size,
            heap.visible.0.min(usable),
            heap.visible.1,
        ),
        gtt: info(gtt, gtt, crate::amdgpu_gem::gtt_used()),
    })
}

/// `AMDGPU_INFO_VRAM_GTT` for a card with a client VRAM heap: the usable
/// sizes, as amdgpu_info_ioctl subtracts pinned and reserved VRAM.
fn vram_gtt_heap(heap: crate::amdgpu_gem::HeapUsage) -> Vec<u8> {
    let usable = heap.visible.0 + heap.unmapped.0;
    as_bytes(&uapi::DrmAmdgpuInfoVramGtt {
        vram_size: usable,
        vram_cpu_accessible_size: heap.visible.0.min(usable),
        gtt_size: crate::amdgpu_gem::gtt_limit(),
    })
}

/// `AMDGPU_INFO_VRAM_GTT` → the older three-u64 form of the same thing.
fn vram_gtt(snap: &Snapshot) -> Vec<u8> {
    as_bytes(&uapi::DrmAmdgpuInfoVramGtt {
        vram_size: snap.vram_size,
        vram_cpu_accessible_size: snap.visible_vram_size,
        gtt_size: crate::amdgpu_gem::gtt_limit(),
    })
}

/// `AMDGPU_INFO_HW_IP_INFO` → `struct drm_amdgpu_info_hw_ip`.
///
/// `available_rings` is a bitmask of usable rings; it is zero here, and
/// `dispatch_for` sets it from the open's card (`available_rings`). Linux
/// returns success with a zero mask for an IP that exists but has no ring,
/// so userspace reads that as "present, unusable" rather than as an error.
///
/// amdgpu_hw_ip_info refuses only an instance past
/// AMDGPU_HW_IP_INSTANCE_MAX_COUNT and a type past AMDGPU_HW_IP_VPE. A
/// type whose block the ASIC does not have (UVD, VCE and UVD_ENC on every
/// VCN part, VPE on a discrete card) is success with an all-zero reply,
/// and VCN_DEC is the VCN block with no ring on a unified-queue VCN.
fn hw_ip_info(snap: &Snapshot, ip_type: u32, ip_instance: u32) -> Result<Vec<u8>, FsError> {
    if ip_instance >= uapi::AMDGPU_HW_IP_INSTANCE_MAX_COUNT || ip_type >= uapi::AMDGPU_HW_IP_NUM {
        return Err(FsError::InvalidData);
    }
    let mut info = uapi::DrmAmdgpuInfoHwIp::default();
    if let Some(block) = hw_id_for_ip_type(ip_type)
        .and_then(|hw_id| amdgpu_discovery::find_ip(&snap.ip_blocks, hw_id, 0))
    {
        info.hw_ip_version_major = u32::from(block.major);
        info.hw_ip_version_minor = u32::from(block.minor);
        // amdgpu_hw_ip_info: VCN encode, VPE and SDMA use 256/4, VCN
        // decode and JPEG 256/64; graphics/compute use 32/32.
        (info.ib_start_alignment, info.ib_size_alignment) = match ip_type {
            uapi::AMDGPU_HW_IP_DMA | uapi::AMDGPU_HW_IP_VCN_ENC | uapi::AMDGPU_HW_IP_VPE => {
                (256, 4)
            }
            uapi::AMDGPU_HW_IP_VCN_DEC | uapi::AMDGPU_HW_IP_VCN_JPEG => (256, 64),
            _ => (32, 32),
        };
        // `available_rings` is the open's card's (`dispatch_for`).
        info.ip_discovery_version =
            u32::from(block.major) << 16 | u32::from(block.minor) << 8 | u32::from(block.revision);
    }
    Ok(hw_ip_bytes(&info))
}

/// The rings of `ip_type` instance `ip_instance` that DRM card `card` runs
/// jobs on, as `amdgpu_hw_ip_info` sets a bit per ready ring: bit 0 when
/// the card's registered submitter serves that IP's ring 0.
pub fn available_rings(card: Option<u32>, ip_type: u32, ip_instance: u32) -> u32 {
    card.and_then(crate::amdgpu_cs::submitter)
        .and_then(|engine| engine.ring_for(ip_type, ip_instance, 0))
        .map_or(0, |_| 1)
}

/// `AMDGPU_HW_IP_*` → the discovery table's `HW_ID_*`
/// (amdgpu_ip_get_block_type). UVD, VCE and UVD_ENC have none: this driver
/// binds discovery parts only, whose video block is VCN (UVD_HWID names
/// the VCN block there, and no UVD or VCE IP block is registered).
fn hw_id_for_ip_type(ip_type: u32) -> Option<u16> {
    match ip_type {
        uapi::AMDGPU_HW_IP_GFX | uapi::AMDGPU_HW_IP_COMPUTE => Some(amdgpu_discovery::HW_ID_GC),
        uapi::AMDGPU_HW_IP_DMA => Some(amdgpu_discovery::HW_ID_SDMA0),
        // JPEG_HWIP is enumerated under the VCN discovery entry.
        uapi::AMDGPU_HW_IP_VCN_DEC | uapi::AMDGPU_HW_IP_VCN_ENC | uapi::AMDGPU_HW_IP_VCN_JPEG => {
            Some(amdgpu_discovery::HW_ID_VCN)
        }
        uapi::AMDGPU_HW_IP_VPE => Some(amdgpu_discovery::HW_ID_VPE),
        _ => None,
    }
}

/// `AMDGPU_INFO_HW_IP_COUNT` → how many instances of this IP exist.
/// amdgpu_info_ioctl answers -EINVAL for a type whose IP block the ASIC
/// does not have (`!ip_block || !ip_block->status.valid`), and the
/// instance count for the rest — VCN decode included
/// (`adev->vcn.num_vcn_inst`). The refusal names itself so the ioctl
/// trace does not read as a missing query.
fn hw_ip_count(snap: &Snapshot, ip_type: u32) -> Result<Vec<u8>, FsError> {
    let n = hw_id_for_ip_type(ip_type).map_or(0, |hw_id| {
        snap.ip_blocks.iter().filter(|b| b.hw_id == hw_id).count() as u32
    });
    if n == 0 {
        return Err(crate::drm_ioctl_bridge::refused(
            "AMDGPU_INFO_HW_IP_COUNT: no such IP block on this ASIC, EINVAL on Linux too (amdgpu_info_ioctl)",
        ));
    }
    Ok(n.to_le_bytes().to_vec())
}

/// Build the reply for one `AMDGPU_INFO` query against the bound device.
///
/// No bound controller is ENODEV, not EINVAL: the ioctl is well formed and
/// the device is absent. That is the QEMU case.
pub fn query(query: u32, payload: [u32; 4]) -> Result<Vec<u8>, FsError> {
    let snap = crate::amdgpu::info_snapshot()?;
    query_against(&snap, query, payload)
}

/// Whether `snap` is a Navi 22, whose queries `amdgpu_info_navi22` answers.
fn answers_navi22(snap: &Snapshot) -> bool {
    snap.family == Family::Navi2 && family_id(snap).is_some()
}

/// The client VRAM heap of `vm`'s card, including native RDNA2 cards.
fn card_heap(vm: &crate::amdgpu_vm::VmState) -> Option<crate::amdgpu_gem::HeapUsage> {
    vm.card().and_then(crate::amdgpu_gem::vram_heap_usage)
}

/// [`query`] against an explicit device description.
pub fn query_against(snap: &Snapshot, query: u32, payload: [u32; 4]) -> Result<Vec<u8>, FsError> {
    if let Some(reply) = crate::amdgpu_info_phoenix::query(snap, query, payload) {
        return reply;
    }
    // Navi 22 answers its own identity, topology and firmware queries.
    if answers_navi22(snap) {
        if let Some(reply) = crate::amdgpu_info_navi22::query(snap, query, payload) {
            return reply;
        }
    }
    match query {
        // There is no submission path, so this is false. See the module
        // LINUX-GAP — reporting true would make Mesa fail later and worse.
        uapi::AMDGPU_INFO_ACCEL_WORKING => Ok(vec![0u8; 4]),
        uapi::AMDGPU_INFO_DEV_INFO => dev_info(snap),
        uapi::AMDGPU_INFO_MEMORY => Ok(memory_info(snap)),
        uapi::AMDGPU_INFO_VRAM_GTT => Ok(vram_gtt(snap)),
        uapi::AMDGPU_INFO_GTT_USAGE => Ok(crate::amdgpu_gem::gtt_used().to_le_bytes().to_vec()),
        // `query_hw_ip { type, ip_instance }` — type is word 0.
        uapi::AMDGPU_INFO_HW_IP_INFO => hw_ip_info(snap, payload[0], payload[1]),
        uapi::AMDGPU_INFO_HW_IP_COUNT => hw_ip_count(snap, payload[0]),
        // `read_mmr_reg { dword_offset, count, instance, flags }`.
        uapi::AMDGPU_INFO_READ_MMR_REG => read_mmr_reg(snap, *NAVI48_TOPOLOGY.lock(), payload),
        uapi::AMDGPU_INFO_TIMESTAMP => timestamp(snap, *NAVI48_CLOCK.lock()),
        // amdgpu_info_ioctl: no running DPM is ENOENT (live owners answer
        // the sensors through `dispatch_live`).
        uapi::AMDGPU_INFO_SENSOR => Err(FsError::NotFound),
        // No MAX_IBS query reaches here without an open; Linux still
        // answers u32[AMDGPU_HW_IP_NUM].
        uapi::AMDGPU_INFO_MAX_IBS => Ok(alloc::vec![0u8; 4 * uapi::AMDGPU_HW_IP_NUM as usize]),
        // `query_fw { fw_type, ip_instance, index }`.
        uapi::AMDGPU_INFO_FW_VERSION => {
            let firmware = *NAVI48_FIRMWARE.lock();
            let media = *NAVI48_MEDIA.lock();
            firmware_version(snap, firmware, media.vcn_firmware, payload[0])
        }
        // `query.video_cap.type` is word 0.
        uapi::AMDGPU_INFO_VIDEO_CAPS => {
            let media = *NAVI48_MEDIA.lock();
            video_caps(snap, payload[0], media.proven)
        }
        // Everything else: `amdgpu_info_ioctl`'s default arm.
        _ => Err(FsError::InvalidData),
    }
}

/// `DRM_IOCTL_AMDGPU_*` dispatch for one open of an amdgpu node.
///
/// Returns `Unsupported` for a command this driver does not implement, so the
/// caller falls through to the generic DRM/KMS path exactly as the virtio-gpu
/// private dispatcher does.
pub fn dispatch(cmd: u32, arg: usize) -> Result<u64, FsError> {
    dispatch_for(cmd, arg, None)
}

/// `AMDGPU_INFO` for an open with address space `vm`: queries about the
/// open itself (`AMDGPU_INFO_GPUVM_FAULT`) answer from it.
pub fn dispatch_for(
    cmd: u32,
    arg: usize,
    vm: Option<&crate::amdgpu_vm::VmState>,
) -> Result<u64, FsError> {
    let result = dispatch_query(cmd, arg, vm);
    if result == Err(FsError::InvalidData) {
        note_refused_query(arg);
    }
    result
}

/// Bring-up visibility for an `AMDGPU_INFO` query answered EINVAL: the
/// ioctl trace names only the command (nr 0x45), which every query
/// shares. Log the query and its first argument word (the firmware type,
/// IP type or video-caps kind) once per pair. Refusals only.
fn note_refused_query(arg: usize) {
    static SEEN: narf_lib::sync::IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, u32)>> =
        narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    // SAFETY: the same guarded copy of the ioctl argument `dispatch_query`
    // made; `copy_in` bounds-checks the length.
    let Ok(bytes) = (unsafe {
        crate::drm_ioctl_bridge::copy_in(arg, core::mem::size_of::<uapi::DrmAmdgpuInfo>())
    }) else {
        return;
    };
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let (size, query, first) = (word(8), word(12), word(16));
    {
        let mut seen = SEEN.lock();
        if seen.len() >= 32 || seen.contains(&(query, first)) {
            return;
        }
        seen.push((query, first));
    }
    // A refusal that named its rule (`drm_ioctl_bridge::refused`) says
    // whether Linux refuses the query as well.
    let why = crate::drm_ioctl_bridge::last_refusal().unwrap_or("");
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "  drm: amdgpu INFO query {query:#x} arg {first:#x} size {size} EINVAL why=\"{why}\""
    );
}

fn dispatch_query(
    cmd: u32,
    arg: usize,
    vm: Option<&crate::amdgpu_vm::VmState>,
) -> Result<u64, FsError> {
    let nr = drm_uapi::ioc_nr(cmd);
    if nr != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_INFO {
        return Err(FsError::Unsupported);
    }

    // `struct drm_amdgpu_info`: return_pointer u64, return_size u32,
    // query u32, then the 16-byte union.
    let size = core::mem::size_of::<uapi::DrmAmdgpuInfo>();
    // SAFETY: `arg` is the ioctl argument pointer validated by the syscall
    // trap layer (or kernel-owned on the test path); `copy_in` bounds-checks
    // the length and SMAP-brackets the read.
    let bytes = unsafe { crate::drm_ioctl_bridge::copy_in(arg, size)? };
    let return_pointer = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let return_size = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let which = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let mut payload = [0u32; 4];
    for (i, word) in payload.iter_mut().enumerate() {
        let at = 16 + i * 4;
        *word = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    }

    // `amdgpu_info_ioctl` rejects both of these before looking at `query`.
    if return_size == 0 || return_pointer == 0 {
        return Err(FsError::InvalidData);
    }

    let reply = match (which, vm) {
        // amdgpu_info_ioctl: the open's VM fault cache, under the PASID lock.
        (uapi::AMDGPU_INFO_GPUVM_FAULT, Some(vm)) => {
            let f = vm.fault();
            let mut out = alloc::vec::Vec::with_capacity(16);
            out.extend_from_slice(&f.addr.to_le_bytes());
            out.extend_from_slice(&f.status.to_le_bytes());
            out.extend_from_slice(&f.vmhub.to_le_bytes());
            out
        }
        (uapi::AMDGPU_INFO_NUM_BYTES_MOVED | uapi::AMDGPU_INFO_NUM_EVICTIONS, Some(vm)) => {
            require_controller()?;
            let stats = vm
                .card()
                .map(crate::amdgpu_gem::stats::counters)
                .unwrap_or_default();
            let value = if which == uapi::AMDGPU_INFO_NUM_BYTES_MOVED {
                stats.bytes_moved
            } else {
                stats.evictions
            };
            value.to_le_bytes().to_vec()
        }
        (uapi::AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS, Some(_)) => {
            require_controller()?;
            // GEM resolves resident BAR/GTT pages at mmap time. This backend
            // has no TTM VRAM CPU-fault migration callback to count.
            0u64.to_le_bytes().to_vec()
        }
        (uapi::AMDGPU_INFO_VRAM_LOST_COUNTER, Some(_)) => {
            let snap = crate::amdgpu::info_snapshot()?;
            if !answers_navi22(&snap)
                && rdna4(&snap).is_none()
                && !crate::amdgpu_info_phoenix::is_phoenix(&snap)
            {
                return Err(FsError::InvalidData);
            }
            // The counter that QUERY_STATE2's VRAMLOST goes by.
            (crate::amdgpu_ctx::vram_losses() as u32)
                .to_le_bytes()
                .to_vec()
        }
        // The open's card's client VRAM heap, where it has one. RDNA2's
        // snapshot fallback cannot account for the native owner's reserved
        // ranges or current client allocations.
        (uapi::AMDGPU_INFO_MEMORY | uapi::AMDGPU_INFO_VRAM_GTT, Some(vm))
            if card_heap(vm).is_some() =>
        {
            let snap = crate::amdgpu::info_snapshot()?;
            let heap = card_heap(vm).ok_or(FsError::NotFound)?;
            if which == uapi::AMDGPU_INFO_MEMORY {
                memory_info_heap(&snap, heap)
            } else {
                vram_gtt_heap(heap)
            }
        }
        // amdgpu_info_ioctl: current allocation counts, not free space or
        // the requesting open's handle count. GTT has one shared GEM budget.
        (
            uapi::AMDGPU_INFO_VRAM_USAGE
            | uapi::AMDGPU_INFO_VIS_VRAM_USAGE
            | uapi::AMDGPU_INFO_GTT_USAGE,
            Some(vm),
        ) => {
            require_controller()?;
            let usage = match which {
                uapi::AMDGPU_INFO_VRAM_USAGE => {
                    card_heap(vm).map_or(0, |h| h.visible.1 + h.unmapped.1)
                }
                uapi::AMDGPU_INFO_VIS_VRAM_USAGE => card_heap(vm).map_or(0, |h| h.visible.1),
                _ => crate::amdgpu_gem::gtt_used(),
            };
            usage.to_le_bytes().to_vec()
        }
        // amdgpu_hw_ip_info: the rings the open's card can run its jobs on.
        (uapi::AMDGPU_INFO_HW_IP_INFO, Some(vm)) => {
            let snap = crate::amdgpu::info_snapshot()?;
            let mut reply = query_against(&snap, which, payload)?;
            let served = available_rings(vm.card(), payload[0], payload[1]);
            if let Some(field) = reply.get_mut(24..28) {
                // Navi 22 already answered Linux's multi-ring mask behind its
                // accel switch (`amdgpu_info_navi22`); keep it while the
                // card's submitter serves the IP, so a switched-on part
                // whose submitter failed to register reports no rings.
                let rings = if answers_navi22(&snap) {
                    let navi22 = u32::from_le_bytes(field[..].try_into().unwrap());
                    if served != 0 {
                        navi22
                    } else {
                        0
                    }
                } else {
                    served
                };
                field.copy_from_slice(&rings.to_le_bytes());
            }
            reply
        }
        // amdgpu_ring_max_ibs per IP type: what one CS may carry on the
        // rings the open's card runs, 0 for the rest.
        // Linux answers this unconditionally (amdgpu_ring_max_ibs, 0 for an
        // IP with no ring): without a registered submitter the device-level
        // answer, else zeros — never EINVAL.
        (uapi::AMDGPU_INFO_MAX_IBS, Some(vm)) => {
            match vm.card().and_then(crate::amdgpu_cs::submitter) {
                Some(engine) => (0..uapi::AMDGPU_HW_IP_NUM)
                    .flat_map(|ip| {
                        engine
                            .ring_for(ip, 0, 0)
                            .map_or(0, |ring| engine.max_ibs(ring))
                            .to_le_bytes()
                    })
                    .collect(),
                None => query(which, payload)
                    .unwrap_or_else(|_| alloc::vec![0u8; 4 * uapi::AMDGPU_HW_IP_NUM as usize]),
            }
        }
        _ => query(which, payload)?,
    };
    // Linux copies `min(size, sizeof(result))`: a userspace built against an
    // older header asks for fewer bytes and must get a short, valid answer
    // rather than EINVAL.
    let n = reply.len().min(return_size as usize);
    // SAFETY: `return_pointer` is the user out-pointer the caller supplied
    // and is non-zero here; we write at most the `return_size` bytes it
    // advertised. `copy_out` SMAP-brackets the write.
    unsafe { crate::drm_ioctl_bridge::copy_out(return_pointer as usize, &reply[..n])? };
    Ok(0)
}

#[cfg(feature = "kernel-test")]
mod topology_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn decode(bytes: &[u8]) -> uapi::DrmAmdgpuInfoDevice {
        assert_eq!(
            bytes.len(),
            core::mem::size_of::<uapi::DrmAmdgpuInfoDevice>()
        );
        // SAFETY: exact-sized POD reply; byte vectors need not be aligned.
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) }
    }
    fn gfx12_unified_media_ip_reports_linux_alignment_without_codec_claims() -> TestResult {
        let gpu = crate::amdgpu_navi48_firmware::tests::gpu();
        let snap = Snapshot::from_gpu(&gpu);
        let info = hw_ip_info(&snap, uapi::AMDGPU_HW_IP_VCN_ENC, 0).unwrap();
        let word = |at| u32::from_le_bytes(info[at..at + 4].try_into().unwrap());
        assert_eq!(word(0), 5);
        assert_eq!(word(4), 0);
        assert_eq!(word(16), 256);
        assert_eq!(word(20), 4);
        assert_eq!(word(24), 0); // readiness comes from the registered owner
        assert_eq!(
            hw_ip_count(&snap, uapi::AMDGPU_HW_IP_VCN_ENC).unwrap(),
            1u32.to_le_bytes()
        );
        let info = hw_ip_info(&snap, uapi::AMDGPU_HW_IP_VCN_JPEG, 0).unwrap();
        let word = |at| u32::from_le_bytes(info[at..at + 4].try_into().unwrap());
        assert_eq!(
            (word(0), word(4), word(16), word(20), word(24)),
            (5, 0, 256, 64, 0)
        );
        assert_eq!(
            hw_ip_count(&snap, uapi::AMDGPU_HW_IP_VCN_JPEG).unwrap(),
            1u32.to_le_bytes()
        );
        // VIDEO_CAPS answers from the proven set, not from the IP alone.
        let caps = |proven| {
            let bytes = video_caps(&snap, uapi::AMDGPU_INFO_VIDEO_CAPS_DECODE, proven).unwrap();
            let codec =
                |n: usize| u32::from_le_bytes(bytes[n * 24..n * 24 + 4].try_into().unwrap());
            (0..8).filter(|&n| codec(n) != 0).collect::<Vec<_>>()
        };
        assert!(caps(0).is_empty());
        assert_eq!(caps(5), [3, 5]);
        assert!(video_caps(&snap, 7, 7).is_err());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_info",
        gfx12_unified_media_ip_reports_linux_alignment_without_codec_claims
    );
    /// HW_IP_INFO and HW_IP_COUNT for every AMDGPU_HW_IP_* type (a
    /// starting graphics session asks for each; an RX 6750 XT logged the
    /// COUNT of all ten), as amdgpu_info_ioctl answers them on a GC 12
    /// card. INFO: the VCN block for VCN_DEC (256/64, no ring on a
    /// unified-queue VCN), success with an all-zero reply for the types
    /// whose block the card lacks (UVD, VCE, UVD_ENC, VPE), EINVAL only
    /// for a type past AMDGPU_HW_IP_VPE or an instance past 0. COUNT:
    /// `num_vcn_inst` for VCN_DEC, EINVAL for an absent block.
    fn gfx12_hw_ip_queries_answer_every_ip_type_as_linux() -> TestResult {
        let gpu = crate::amdgpu_navi48_firmware::tests::gpu();
        let snap = Snapshot::from_gpu(&gpu);
        let info =
            |ip, instance| query_against(&snap, uapi::AMDGPU_INFO_HW_IP_INFO, [ip, instance, 0, 0]);
        let count = |ip| query_against(&snap, uapi::AMDGPU_INFO_HW_IP_COUNT, [ip, 0, 0, 0]);
        let Ok(dec) = info(uapi::AMDGPU_HW_IP_VCN_DEC, 0) else {
            return TestResult::Fail("HW_IP_INFO(VCN_DEC) refused");
        };
        let word = |at| u32::from_le_bytes(dec[at..at + 4].try_into().unwrap());
        if (word(0), word(4), word(16), word(20), word(24)) != (5, 0, 256, 64, 0) {
            return TestResult::Fail("HW_IP_INFO(VCN_DEC) is not the VCN block at 256/64");
        }
        // The struct's four bytes of tail padding are zero, as in Linux's
        // `ip = {}`, never what the stack held.
        if dec.len() != 40 || dec[36..] != [0; 4] {
            return TestResult::Fail("HW_IP_INFO reply's tail padding is not zero");
        }
        if count(uapi::AMDGPU_HW_IP_VCN_DEC) != Ok(1u32.to_le_bytes().to_vec()) {
            return TestResult::Fail("HW_IP_COUNT(VCN_DEC) is not num_vcn_inst");
        }
        for ip in [
            uapi::AMDGPU_HW_IP_UVD,
            uapi::AMDGPU_HW_IP_VCE,
            uapi::AMDGPU_HW_IP_UVD_ENC,
            uapi::AMDGPU_HW_IP_VPE,
        ] {
            match info(ip, 0) {
                Ok(reply)
                    if reply.len() == core::mem::size_of::<uapi::DrmAmdgpuInfoHwIp>()
                        && reply.iter().all(|&b| b == 0) => {}
                _ => {
                    return TestResult::Fail("HW_IP_INFO of an absent block is not zeroed success")
                }
            }
            if count(ip) != Err(FsError::InvalidData) {
                return TestResult::Fail("HW_IP_COUNT of an absent block is not EINVAL");
            }
            if crate::drm_ioctl_bridge::last_refusal()
                .is_none_or(|why| !why.contains("HW_IP_COUNT"))
            {
                return TestResult::Fail("HW_IP_COUNT refusal does not name its rule");
            }
        }
        if info(uapi::AMDGPU_HW_IP_NUM, 0) != Err(FsError::InvalidData)
            || count(uapi::AMDGPU_HW_IP_NUM) != Err(FsError::InvalidData)
            || info(
                uapi::AMDGPU_HW_IP_GFX,
                uapi::AMDGPU_HW_IP_INSTANCE_MAX_COUNT,
            ) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("HW_IP type or instance out of range accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_info",
        gfx12_hw_ip_queries_answer_every_ip_type_as_linux
    );
    fn gfx12_dev_info_uses_harvesting_without_claiming_acceleration() -> TestResult {
        let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
        gpu.gc_info = Some(GcInfo {
            num_se: 4,
            num_sa_per_se: 2,
            num_cu_per_sa: 8,
            num_rb_per_se: 4,
            ..Default::default()
        });
        let snap = Snapshot::from_gpu(&gpu);
        let unknown = decode(&dev_info_topology(&snap, None, None, None).unwrap());
        let topology = crate::amdgpu_gfx12_topology::Topology {
            active_cus: 56,
            active_arrays: 0x7f,
            cu_bitmap: [
                [0xff, 0xff, 0, 0],
                [0xff, 0xff, 0, 0],
                [0xff, 0xff, 0, 0],
                [0xff, 0, 0, 0],
            ],
            enabled_rb_mask: 0x3fff,
            gb_addr_config: 0x2644_2043,
        };
        let known = decode(
            &dev_info_topology(
                &snap,
                Some(topology),
                Some([500_000, 3_100_000, 1_258_000, 1_258_000]),
                None,
            )
            .unwrap(),
        );
        if unknown.cu_active_number != 0
            || unknown.cu_bitmap != [[0; 4]; 4]
            || unknown.enabled_rb_pipes_mask != 0
            || known.cu_active_number != 56
            || known.cu_bitmap != topology.cu_bitmap
            || known.enabled_rb_pipes_mask != 0x3fff
            || known.num_rb_pipes != 16
            || unknown.max_engine_clock != 0
            || (known.min_engine_clock, known.max_engine_clock) != (500_000, 3_100_000)
            || (known.min_memory_clock, known.max_memory_clock) != (1_258_000, 1_258_000)
            || query_against(&snap, uapi::AMDGPU_INFO_ACCEL_WORKING, [0; 4]).unwrap() != [0; 4]
        {
            return TestResult::Fail("DEV_INFO lost harvesting or advertised acceleration");
        }
        let mut apu = snap;
        apu.family = Family::Phoenix;
        let apu_info =
            decode(&dev_info_topology(&apu, Some(topology), Some([1; 4]), Some(RETAIL)).unwrap());
        if apu_info.cu_active_number != 64
            || apu_info.enabled_rb_pipes_mask != 0
            || apu_info.max_engine_clock != 0
            || apu_info.external_rev != 0
        {
            return TestResult::Fail("discrete topology leaked into an APU query");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/gfx12",
        gfx12_dev_info_uses_harvesting_without_claiming_acceleration
    );

    /// A retail board: PCI revision 0xc8 (the kicker key), NBIO strap
    /// revision 1, 64 MiB of MALL.
    const RETAIL: Rdna4Identity = Rdna4Identity {
        rev_id: 1,
        pci_rev: 0xc8,
        mall_size: 64 << 20,
    };

    /// DEV_INFO for each RDNA4 board: one family, the board's own id,
    /// soc24's per-GC external revision on the strap `rev_id` (Mesa's
    /// GFX1200/GFX1201 key), `pci_rev`, `mall_size` and the harvested
    /// topology; MEMORY from the probed VRAM size.
    fn rdna4_dev_info_reports_each_die_and_board() -> TestResult {
        use crate::amdgpu_rdna4::tests::Profile;
        for profile in Profile::ALL {
            let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
            gpu.gc_info = Some(GcInfo {
                num_rb_per_se: 4,
                ..Default::default()
            });
            profile.apply(&mut gpu);
            gpu.vram.size = profile.vram_bytes();
            gpu.vram.visible_size = 256 << 20;
            let snap = Snapshot::from_gpu(&gpu);
            let cus = profile.shader_engines() * 16 - u32::from(profile == Profile::Navi48Gre) * 16;
            let topology = crate::amdgpu_gfx12_topology::Topology {
                active_cus: cus,
                active_arrays: 0,
                cu_bitmap: [[0; 4]; 4],
                enabled_rb_mask: (1 << (cus / 4)) - 1,
                gb_addr_config: 0,
            };
            let Ok(bytes) = dev_info_topology(&snap, Some(topology), None, Some(RETAIL)) else {
                return TestResult::Fail("RDNA4 profile DEV_INFO refused");
            };
            let d = decode(&bytes);
            let external = match profile.chip() {
                crate::amdgpu_rdna4::Rdna4Chip::Navi48 => 1 + 0x50,
                crate::amdgpu_rdna4::Rdna4Chip::Navi44 => 1 + 0x40,
            };
            // Mesa identifies the die from external_rev alone; every 4-bit
            // strap revision must land in its range, while the PCI revision
            // (0xc0-0xc8 on retail boards) never feeds it.
            let range = profile.chip().mesa_external_rev_range();
            if !(0..16).all(|rev| range.contains(&profile.chip().external_rev(rev))) {
                return TestResult::Fail("strap rev_id outside Mesa's external_rev range");
            }
            if d.family != uapi::AMDGPU_FAMILY_GC_12_0_0
                || d.device_id != u32::from(profile.did())
                || d.chip_rev != 1
                || d.external_rev != external
                || !range.contains(&d.external_rev)
                || d.pci_rev != 0xc8
                || d.mall_size != 64 << 20
                || d.cu_active_number != cus
                || d.num_shader_engines != profile.shader_engines()
                || d.enabled_rb_pipes_mask.count_ones() != cus / 4
            {
                return TestResult::Fail("RDNA4 profile DEV_INFO identity or topology");
            }
            let Ok(unpublished) = dev_info_topology(&snap, None, None, None) else {
                return TestResult::Fail("RDNA4 DEV_INFO before revision publication");
            };
            let unpublished = decode(&unpublished);
            if unpublished.external_rev != 0
                || unpublished.chip_rev != 0
                || unpublished.pci_rev != 0
                || unpublished.mall_size != 0
            {
                return TestResult::Fail("DEV_INFO identity invented before the probe");
            }
            // SAFETY: complete POD UAPI reply; its alignment is not assumed.
            let memory = unsafe {
                core::ptr::read_unaligned(
                    memory_info(&snap)
                        .as_ptr()
                        .cast::<uapi::DrmAmdgpuMemoryInfo>(),
                )
            };
            if memory.vram.total_heap_size != profile.vram_bytes() {
                return TestResult::Fail("RDNA4 profile VRAM size not the probed size");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/gfx12",
        rdna4_dev_info_reports_each_die_and_board
    );

    /// MEMORY and VRAM_GTT for a card with a client heap: hardware totals,
    /// the heap as usable, its allocations as usage.
    fn info_memory_reports_the_card_heap() -> TestResult {
        let gpu = crate::amdgpu_navi48_firmware::tests::gpu();
        let mut snap = Snapshot::from_gpu(&gpu);
        snap.vram_size = 16 << 30;
        snap.visible_vram_size = 256 << 20;
        let heap = crate::amdgpu_gem::HeapUsage {
            visible: (192 << 20, 8 << 20),
            unmapped: ((15 << 30) + (512 << 20), 1 << 30),
        };
        let bytes = memory_info_heap(&snap, heap);
        // SAFETY: exact-sized POD reply; byte vectors need not be aligned.
        let m: uapi::DrmAmdgpuMemoryInfo =
            unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
        let usable = (15 << 30) + (704 << 20);
        let bytes = vram_gtt_heap(heap);
        // SAFETY: as above.
        let v: uapi::DrmAmdgpuInfoVramGtt =
            unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
        if m.vram.total_heap_size != 16 << 30
            || m.vram.usable_heap_size != usable
            || m.vram.heap_usage != (1 << 30) + (8 << 20)
            || m.vram.max_allocation != usable / 4 * 3
            || m.cpu_accessible_vram.total_heap_size != 256 << 20
            || m.cpu_accessible_vram.usable_heap_size != 192 << 20
            || m.cpu_accessible_vram.heap_usage != 8 << 20
            || m.gtt.total_heap_size != crate::amdgpu_gem::gtt_limit()
            || (v.vram_size, v.vram_cpu_accessible_size) != (usable, 192 << 20)
        {
            return TestResult::Fail("MEMORY / VRAM_GTT from the card's client heap");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/gfx12", info_memory_reports_the_card_heap);

    /// What Mesa's ac_query_gpu_info cannot start without on GFX12: the
    /// CP firmware versions, and `GB_ADDR_CONFIG` at dword 0x263e (GC
    /// segment 0 at 0x1260, plus 0x13de) — and nothing else of the
    /// register file.
    fn gfx12_info_answers_mesa_firmware_and_register_queries() -> TestResult {
        let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
        gpu.ip_blocks[0].base_addrs[0] = 0x1260;
        gpu.ip_blocks[0].num_bases = 2;
        let snap = Snapshot::from_gpu(&gpu);
        let topology = crate::amdgpu_gfx12_topology::Topology {
            active_cus: 64,
            active_arrays: 0xff,
            cu_bitmap: [[0xff, 0xff, 0, 0]; 4],
            enabled_rb_mask: 0xffff,
            gb_addr_config: 0x2644_2043,
        };
        let all = u32::MAX;
        let read =
            |offset, count, instance, t| read_mmr_reg(&snap, t, [offset, count, instance, 0]);
        if read(0x263e, 1, all, Some(topology)) != Ok(0x2644_2043u32.to_le_bytes().to_vec())
            || read(0x263e, 1, 0x0001_0103, Some(topology)).is_err()
            || read(0x263e, 0, all, Some(topology)) != Ok(Vec::new())
            || read(0x263e, 2, all, Some(topology)) != Err(FsError::BadAddress)
            || read(0x263d, 1, all, Some(topology)) != Err(FsError::BadAddress)
            || read(0x263e, 1, all, None) != Err(FsError::BadAddress)
            || read(0x263e, 1, 0x04, Some(topology)) != Err(FsError::InvalidData)
            || read(0x263e, 1, 0x0200, Some(topology)) != Err(FsError::InvalidData)
            || read(0x263e, 129, all, Some(topology)) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("READ_MMR_REG allow-list");
        }
        let mut other = snap.clone();
        other.did = 0x73df;
        if read_mmr_reg(&other, Some(topology), [0x263e, 1, all, 0]) != Err(FsError::InvalidData) {
            return TestResult::Fail("READ_MMR_REG off Navi48");
        }
        let firmware = Some([
            (uapi::AMDGPU_INFO_FW_GFX_ME, 0x10, 0x2f),
            (uapi::AMDGPU_INFO_FW_GFX_PFP, 0x11, 0x2f),
            (uapi::AMDGPU_INFO_FW_GFX_MEC, 0x12, 0x30),
        ]);
        let fw = |t| firmware_version(&snap, firmware, None, t);
        if fw(uapi::AMDGPU_INFO_FW_GFX_MEC)
            != Ok(as_bytes(&uapi::DrmAmdgpuInfoFirmware {
                ver: 0x12,
                feature: 0x30,
            }))
            || fw(uapi::AMDGPU_INFO_FW_GFX_ME).is_err()
            || fw(uapi::AMDGPU_INFO_FW_VCN) != Err(FsError::InvalidData)
            || firmware_version(&snap, None, None, uapi::AMDGPU_INFO_FW_GFX_ME).is_ok()
            || firmware_version(&other, firmware, None, uapi::AMDGPU_INFO_FW_GFX_ME).is_ok()
        {
            return TestResult::Fail("FW_VERSION");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/gfx12",
        gfx12_info_answers_mesa_firmware_and_register_queries
    );

    /// Linux amdgpu_vcn_setup_ucode stores the common header's version;
    /// amdgpu_firmware_info(FW_VCN) returns it unchanged with feature=0.
    /// Absence of current authenticated/proven publication remains EINVAL.
    fn gfx12_info_vcn_firmware_uses_published_image_version_without_feature() -> TestResult {
        use crate::amdgpu_navi48_ucode::{Image, Source};
        use crate::amdgpu_rdna4::tests::Profile;
        let mut bytes = crate::amdgpu_navi48_ucode::tests::container(Source::Vcn);
        bytes[16..20].copy_from_slice(&0x1334_5678u32.to_le_bytes());
        let image = Image::parse(Source::Vcn, &bytes).unwrap();
        assert_eq!(image.version(), 0x1334_5678);
        for profile in Profile::ALL {
            let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
            profile.apply(&mut gpu);
            let snap = Snapshot::from_gpu(&gpu);
            let ask = |version| firmware_version(&snap, None, version, uapi::AMDGPU_INFO_FW_VCN);
            assert_eq!(ask(None), Err(FsError::InvalidData));
            assert_eq!(
                ask(Some(image.version())),
                Ok(as_bytes(&uapi::DrmAmdgpuInfoFirmware {
                    ver: 0x1334_5678,
                    feature: 0,
                }))
            );
            // Zero in an accepted header is a real value; None is absence.
            assert_eq!(
                ask(Some(0)),
                Ok(as_bytes(&uapi::DrmAmdgpuInfoFirmware {
                    ver: 0,
                    feature: 0
                }))
            );
            assert_eq!(ask(None), Err(FsError::InvalidData)); // withdrawn publication
            assert!(video_caps(&snap, uapi::AMDGPU_INFO_VIDEO_CAPS_DECODE, 0)
                .unwrap()
                .iter()
                .all(|v| *v == 0)); // FW metadata grants no codec direction
            let mut missing = snap.clone();
            missing
                .ip_blocks
                .retain(|ip| ip.hw_id != amdgpu_discovery::HW_ID_VCN);
            assert_eq!(
                firmware_version(
                    &missing,
                    None,
                    Some(image.version()),
                    uapi::AMDGPU_INFO_FW_VCN
                ),
                Err(FsError::InvalidData)
            );
            let mut unsupported = snap;
            unsupported
                .ip_blocks
                .iter_mut()
                .find(|ip| ip.hw_id == amdgpu_discovery::HW_ID_VCN)
                .unwrap()
                .major = 6;
            assert_eq!(
                firmware_version(
                    &unsupported,
                    None,
                    Some(image.version()),
                    uapi::AMDGPU_INFO_FW_VCN
                ),
                Err(FsError::InvalidData)
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/gfx12",
        gfx12_info_vcn_firmware_uses_published_image_version_without_feature
    );

    /// The reference clock comes from smu_info, and on Navi and later from
    /// gfx_info's timer reference instead, by table revision.
    fn info_reference_clock_follows_atomfirmware() -> TestResult {
        let image = |smu: Option<[u8; 2]>, gfx: Option<[u8; 2]>| {
            let mut b = alloc::vec![0u8; 1024];
            b[..2].copy_from_slice(&[0x55, 0xaa]);
            b[0x48..0x4a].copy_from_slice(&0x80u16.to_le_bytes());
            b[0x80..0x88].copy_from_slice(&[40, 0, 2, 1, b'A', b'T', b'O', b'M']);
            b[0xa0..0xa2].copy_from_slice(&0xc0u16.to_le_bytes());
            // Master data table v2.1 with 16 entries.
            b[0xc0..0xc4].copy_from_slice(&[36, 0, 2, 1]);
            if let Some([f, c]) = smu {
                b[0xd4..0xd6].copy_from_slice(&0x100u16.to_le_bytes());
                b[0x100..0x104].copy_from_slice(&[64, 0, f, c]);
                b[0x110..0x114].copy_from_slice(&2_500u32.to_le_bytes());
            }
            if let Some([f, c]) = gfx {
                b[0xe0..0xe2].copy_from_slice(&0x200u16.to_le_bytes());
                b[0x200..0x204].copy_from_slice(&[64, 0, f, c]);
                b[0x228..0x22c].copy_from_slice(&10_000u32.to_le_bytes());
            }
            b
        };
        let both = image(Some([3, 1]), Some([3, 0]));
        if reference_clock_10khz(&both, true) != Some(10_000)
            || reference_clock_10khz(&both, false) != Some(2_500)
            || reference_clock_10khz(&image(Some([4, 0]), Some([2, 2])), true) != Some(10_000)
            || reference_clock_10khz(&image(Some([3, 1]), Some([2, 1])), true) != Some(2_500)
            || reference_clock_10khz(&image(Some([2, 0]), None), true).is_some()
            || reference_clock_10khz(&image(None, Some([3, 0])), true) != Some(10_000)
            || reference_clock_10khz(&[0; 64], true).is_some()
        {
            return TestResult::Fail("reference clock table selection");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/gfx12",
        info_reference_clock_follows_atomfirmware
    );

    /// umc_info v4.0 gives the memory type and the bus width; other
    /// revisions and malformed widths give nothing to report.
    fn info_umc_vram_follows_atomfirmware() -> TestResult {
        let image = |revision: [u8; 2], kind: u8, channels: u8, width: u8| {
            let mut b = alloc::vec![0u8; 1024];
            b[..2].copy_from_slice(&[0x55, 0xaa]);
            b[0x48..0x4a].copy_from_slice(&0x80u16.to_le_bytes());
            b[0x80..0x88].copy_from_slice(&[40, 0, 2, 1, b'A', b'T', b'O', b'M']);
            b[0xa0..0xa2].copy_from_slice(&0xc0u16.to_le_bytes());
            // Master data table v2.1 with 34 entries; umc_info is 24.
            b[0xc0..0xc4].copy_from_slice(&[72, 0, 2, 1]);
            b[0xf4..0xf6].copy_from_slice(&0x200u16.to_le_bytes());
            b[0x200..0x204].copy_from_slice(&[88, 0, revision[0], revision[1]]);
            b[0x200 + 26] = kind;
            b[0x200 + 64] = channels;
            b[0x200 + 65] = width;
            b
        };
        if umc_vram(&image([4, 0], 0x70, 16, 4)) != Some((uapi::AMDGPU_VRAM_TYPE_GDDR6, 256))
            || umc_vram(&image([4, 0], 0x81, 8, 7)) != Some((uapi::AMDGPU_VRAM_TYPE_HBM3E, 1024))
            || umc_vram(&image([4, 0], 0x33, 4, 4)) != Some((uapi::AMDGPU_VRAM_TYPE_UNKNOWN, 64))
            || umc_vram(&image([4, 0], 0x70, 16, 40)) != Some((uapi::AMDGPU_VRAM_TYPE_GDDR6, 0))
            || umc_vram(&image([3, 3], 0x70, 16, 4)).is_some()
            || umc_vram(&[0; 64]).is_some()
        {
            return TestResult::Fail("umc_info VRAM type/width");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/gfx12", info_umc_vram_follows_atomfirmware);

    /// firmware_info v3's boot mclk, whatever its content revision.
    fn info_boot_mclk_follows_atomfirmware() -> TestResult {
        let image = |revision: [u8; 2]| {
            let mut b = alloc::vec![0u8; 1024];
            b[..2].copy_from_slice(&[0x55, 0xaa]);
            b[0x48..0x4a].copy_from_slice(&0x80u16.to_le_bytes());
            b[0x80..0x88].copy_from_slice(&[40, 0, 2, 1, b'A', b'T', b'O', b'M']);
            b[0xa0..0xa2].copy_from_slice(&0xc0u16.to_le_bytes());
            b[0xc0..0xc4].copy_from_slice(&[36, 0, 2, 1]);
            // firmwareinfo is master data table 4.
            b[0xcc..0xce].copy_from_slice(&0x200u16.to_le_bytes());
            b[0x200..0x204].copy_from_slice(&[64, 0, revision[0], revision[1]]);
            b[0x208..0x20c].copy_from_slice(&250_000u32.to_le_bytes());
            b[0x20c..0x210].copy_from_slice(&125_800u32.to_le_bytes());
            b
        };
        if boot_mclk_10khz(&image([3, 4])) != Some(125_800)
            || boot_mclk_10khz(&image([3, 5])) != Some(125_800)
            || boot_mclk_10khz(&image([2, 1])).is_some()
            || boot_mclk_10khz(&[0; 64]).is_some()
        {
            return TestResult::Fail("firmware_info boot mclk");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/gfx12", info_boot_mclk_follows_atomfirmware);
}

/// Sample board straps once while the platform exclusively owns the GPU.
/// No ioctl dereferences MMIO outside a capability invocation.
pub(crate) fn sample_rdna2_board(
    gpu: &crate::amdgpu::AmdGpu,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    device: &narf_bus::BusDevice,
) {
    // SAFETY: platform prepare holds the exclusive GPU claim and current
    // PCI authority; the read-only NBIO strap does not need powered GC.
    let revision = unsafe { crate::amdgpu_gfx10_topology::read_revision(gpu, cap) }.ok();
    use crate::atombios::{header::parse_rom_header, tables::MasterDataTable};
    use narf_capabilities::{Cap, CapError, CapOp, Write};
    struct Scratch<'a>(&'a narf_bus::MmioRegion, u64);
    impl CapOp<narf_bus::BusDeviceCap, Write> for Scratch<'_> {
        type Output = u32;
        fn execute(self, _: &Cap<narf_bus::BusDeviceCap, Write>) -> Result<u32, CapError> {
            // SAFETY: scratch address bounded to BAR5 below; exclusive probe.
            Ok(unsafe { self.0.read32(self.1) })
        }
    }
    let bios = gpu.vbios.as_ref().map(|v| v.bytes());
    let module = bios.and_then(|bios| {
        let header = parse_rom_header(bios).ok()?;
        let tables = MasterDataTable::parse(bios, &header).ok()?;
        let firmware = crate::amdgpu_atom_fwinfo::parse(tables.table_slice(4)?).ok()?;
        let base = firmware.bios_scratch_reg_startaddr;
        let at = (u64::from(base) + 4) * 4;
        if base == 0 || at.checked_add(4)? > gpu.regs.len {
            return None;
        }
        let value = cap.invoke(Scratch(&gpu.regs, at)).ok()?;
        (value != u32::MAX).then_some((value >> 16) as u8)
    });
    let memory = bios
        .and_then(boot_mclk_10khz)
        .filter(|&v| v != 0)
        .map(|v| (u64::from(v) * 10, u64::from(v) * 10));
    let pcie = (|| {
        let read = cap.derive::<narf_capabilities::Read>().ok()?;
        let endpoint = narf_bus::pci_express::read_status(&read, device).ok()?;
        let narf_bus::BusAddr::Pcie(mut address) = device.addr else {
            return None;
        };
        let devices = narf_bus::snapshot();
        // Follow immediate upstream bridges, skipping switches inside an AMD
        // dGPU, as amdgpu_device_partner_bandwidth does. Never use Link Status
        // (it can reflect an idle downshift) for the maximum-capability query.
        for _ in 0..256 {
            let mut bridges = devices.iter().filter(|bridge| {
                let narf_bus::BusAddr::Pcie(a) = bridge.addr else {
                    return false;
                };
                if a.segment != address.segment || bridge.id.class >> 8 != 0x0604 {
                    return false;
                }
                narf_bus::pci::read_config32(cap, bridge, 0x18)
                    .ok()
                    .is_some_and(|buses| ((buses >> 8) & 255) == u32::from(address.bus))
            });
            let bridge = bridges.next()?;
            if bridges.next().is_some() {
                return None;
            }
            let narf_bus::BusAddr::Pcie(parent) = bridge.addr else {
                return None;
            };
            if parent.bus >= address.bus {
                return None;
            }
            if bridge.id.vendor != crate::amdgpu::AMD_VENDOR {
                let partner = narf_bus::pci_express::read_status(&read, bridge).ok()?;
                return crate::amdgpu_rdna2::metadata::pcie(endpoint.link_caps, partner.link_caps);
            }
            address = parent;
        }
        None
    })();
    publish_rdna2_board(revision, module, pcie, memory);
}

/// Live RX 6000/9000 statistics serialize with their retained owner. RDNA2
/// GC register reads additionally need a GFXOFF reference.
pub(crate) async fn dispatch_live(card: u32, cmd: u32, arg: usize) -> Option<Result<u64, FsError>> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_INFO {
        return None;
    }
    // Most queries fall through to dispatch_for. Only snapshot discovery
    // here for queries that can actually need the live hardware owner.
    // SAFETY: same bounded ioctl copy as dispatch_for.
    let bytes = match unsafe { crate::drm_ioctl_bridge::copy_in(arg, 32) } {
        Ok(bytes) => bytes,
        Err(error) => return Some(Err(error)),
    };
    let which = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if !matches!(
        which,
        uapi::AMDGPU_INFO_READ_MMR_REG | uapi::AMDGPU_INFO_TIMESTAMP | uapi::AMDGPU_INFO_SENSOR
    ) {
        return None;
    }
    let snap = match crate::amdgpu::info_snapshot() {
        Ok(snap) => snap,
        Err(FsError::NotFound) => return None,
        Err(error) => return Some(Err(error)),
    };
    let rdna2 = answers_navi22(&snap) && crate::amdgpu_navi22_cs::drm_card() == Some(card);
    let rdna4 = rdna4(&snap).is_some()
        && crate::drm_registry::pci_id(card) == Some((crate::amdgpu::AMD_VENDOR, snap.did as u16));
    if !rdna2 && !rdna4 {
        return None;
    }
    if which == uapi::AMDGPU_INFO_READ_MMR_REG && !rdna2 {
        return None;
    }
    // Raphael's owner keeps no PMFW telemetry: sensors and the timestamp take
    // the snapshot replies (ENOENT, ENODEV), as before it served clients.
    let raphael = rdna2 && raphael(&snap).is_some();
    if raphael && which != uapi::AMDGPU_INFO_READ_MMR_REG {
        return None;
    }
    Some(
        async {
            let pointer = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            if pointer == 0 || size == 0 {
                return Err(FsError::InvalidData);
            }
            if which != uapi::AMDGPU_INFO_READ_MMR_REG {
                if rdna4 {
                    return crate::amdgpu_navi48_platform::dispatch_info_stats(&bytes).await;
                }
                let mut owner = crate::amdgpu_navi22_platform::owner().await;
                let boot = owner.as_mut().ok_or(FsError::NoDevice)?;
                return crate::amdgpu_info_stats::dispatch(&bytes, boot).await;
            }
            let payload = core::array::from_fn(|i| {
                u32::from_le_bytes(bytes[16 + i * 4..20 + i * 4].try_into().unwrap())
            });
            crate::amdgpu_rdna2_mmr::validate(payload)?;
            let cached_gb = snap.navi22.topology.map(|t| t.gb_addr_config);
            let reply = if raphael {
                let mut graphics = crate::amdgpu_platform::graphics_owner().await;
                let boot = graphics.get().ok_or(FsError::NoDevice)?;
                boot.read_mmr(payload, cached_gb).await?
            } else {
                let (_power, owner) = crate::amdgpu_navi22_platform::gc_owner().await?;
                let boot = owner.as_ref().ok_or(FsError::NoDevice)?;
                boot.read_mmr(payload, cached_gb)?
            };
            // SAFETY: nonzero user pointer, bounded by the caller's return_size;
            // copy_out performs SMAP bracketing and address validation.
            unsafe {
                crate::drm_ioctl_bridge::copy_out(
                    pointer as usize,
                    &reply[..reply.len().min(size)],
                )?;
            }
            Ok(0)
        }
        .await,
    )
}
