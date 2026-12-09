// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Phoenix, Navi22, Navi31 and Navi48 boot VRAM inventory. References: Linux
//! amdgpu_ttm.c, amdgpu_atomfirmware.c, atomfirmware.h and the DCN 3.1.4,
//! 3.0.0, 3.2.0 and 4.1.0 register headers.
//! Firmware metadata and explicit boot/client ranges precede allocation.
use alloc::vec::Vec;
use core::ops::Range;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

use crate::{
    amdgpu::AmdGpu,
    amdgpu_dmub,
    amdgpu_vram::{Pool, UnmappedPool},
    atombios,
};

// linux: DMCUB_REGION3_CW0_TOP_ADDRESS__DMCUB_REGION3_CW0_TOP_ADDRESS_MASK@dcn
const ADDRESS_MASK: u32 = 0x1fff_ffff;
// linux: DMCUB_REGION3_CW0_TOP_ADDRESS__DMCUB_REGION3_CW0_ENABLE_MASK@dcn
const ENABLE: u32 = 1 << 31;
const VGA_RESERVATION: u64 = 9 * 1024 * 1024; // linux: AMDGPU_VBIOS_VGA_ALLOCATION

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    MissingVbios,
    MissingMetadata,
    Revoked,
    Allocation,
    Busy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    FirmwareTail,
    FirmwareUsage,
    DriverUsage,
    BootFramebuffer,
    Dmub,
    OtherClient,
    MemoryTraining,
    FirmwareRuntime,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protected {
    pub owner: Owner,
    /// Offsets within the complete VRAM aperture, before CPU-visible clipping.
    pub range: Range<u64>,
}

/// Future driver-owner headroom, AFTER firmware, existing displays and the
/// complete requested media set are charged to Pool. A small 256 MiB aperture
/// keeps 32 MiB (staging/cursors and checked later display allocation); large
/// apertures keep one eighth, capped 512 MiB. Never derive the floor from the
/// post-proof remainder or silently trim requested codecs to admit a client.
/// Future display requests still need their actual checked allocation; this
/// floor is not a promise that every multi-monitor combination fits a BAR.
///
/// Shared client-heap policy: the client heap takes everything the pool has
/// free minus this reserve (never half the pool — halving stranded half the
/// visible aperture on small-BAR parts, and Linux manages the whole aperture
/// as one allocator). The reserve protects post-boot boot-pool users — queue
/// memory, DCN tables, GMC VM tables, IH rings — that allocate after the
/// client heap is carved out. Navi48 already used this formula; Navi22 and
/// the APUs now share it.
pub(crate) fn driver_reserve(aperture: u64, available: u64) -> u64 {
    (32u64 << 20)
        .max((aperture / 8).min(512 << 20))
        .min(available)
}

/// An inventory, not proof of ownership. Creating the allocator remains unsafe
/// until the caller accounts for every client and serializes GPU reconfiguration.
#[derive(Debug)]
pub struct Plan {
    mapping: MmioRegion,
    gpu_base: u64,
    vram_size: u64,
    protected: Vec<Protected>,
    training: Option<Training>,
    secure_dmub: SecureDmub,
    idle_dchub: Option<IdleDchub>,
}

/// The display aperture mirror, captured with all display clients stopped.
#[derive(Debug)]
struct IdleDchub {
    regs: MmioRegion,
    first: u64,
    before: [u32; 3],
    after: [u32; 3],
}

/// Only inherited CW0/CW1 VRAM, permanently excluded by this Plan. Other
/// protected clients and DMUB's nonsecure windows never authorize firmware.
#[derive(Clone, Debug)]
pub(crate) struct SecureDmub {
    aperture: Range<u64>,
    windows: [Option<Range<u64>>; 2],
}
impl SecureDmub {
    pub(crate) fn matches_aperture(&self, base: u64, size: u64) -> bool {
        self.aperture.start == base && base.checked_add(size) == Some(self.aperture.end)
    }
    pub(crate) fn contains(&self, index: usize, range: &Range<u64>) -> bool {
        self.windows
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|window| {
                range.start < range.end && range.start >= window.start && range.end <= window.end
            })
    }
}
/// Firmware's GDDR6 training exchange buffers, in VRAM-relative bytes.
/// They are reservations, not evidence that memory training has completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Training {
    pub p2c: u64,
    pub c2p: u64,
    pub size: u64,
}
impl Plan {
    pub(crate) fn secure_dmub(&self) -> SecureDmub {
        self.secure_dmub.clone()
    }
    /// Inventory a physical Navi22 using GMC10's full VRAM range and DCN3.0's
    /// inherited DMUB windows. `None` means this GPU has no boot framebuffer;
    /// all six supported linear scanouts/cursors are included automatically.
    /// Active GFXHUB/MMHUB VM contexts and unsupported surfaces reject the
    /// inventory. Every additional client must appear in `other_clients`.
    ///
    /// # Safety
    /// Same exclusive GPU, stable mappings, authority and complete client
    /// inventory contract as `read`. No hardware writes are performed.
    pub unsafe fn read_navi22(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        if gpu.chip.did != crate::amdgpu::NAVI22 {
            return Err(Error::Unsupported);
        }
        // SAFETY: caller supplies the complete exclusive GPU/client contract.
        unsafe { Self::read_discrete(gpu, authority, boot_framebuffer, other_clients) }
    }
    /// Inventory exact discrete RDNA2 identities, all inherited display
    /// clients and the compatible GMC10 apertures without device writes.
    /// # Safety
    /// Same exclusive GPU/client/mapping contract as `read_navi22`.
    pub unsafe fn read_rdna2(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did).ok_or(Error::Unsupported)?;
        // SAFETY: forwarded complete stable client inventory and mappings.
        unsafe { Self::read_discrete(gpu, authority, boot_framebuffer, other_clients) }
    }
    /// Inventory Navi48's GMC12 aperture, four DCN4 scanouts/cursors and
    /// inherited DMUB windows. Both VM hubs must have no enabled contexts.
    ///
    /// # Safety
    /// Same stable mappings, exclusive GPU and complete client inventory
    /// contract as `read_navi22`. No hardware writes are performed.
    pub unsafe fn read_navi48(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        if crate::amdgpu_rdna4::Rdna4Chip::of(gpu).is_none() {
            return Err(Error::Unsupported);
        }
        // SAFETY: caller supplies the complete exclusive GPU/client contract.
        unsafe { Self::read_discrete(gpu, authority, boot_framebuffer, other_clients) }
    }
    /// Inventory a Navi31/32/33 GMC11 aperture, four DCN 3.2 scanouts/cursors
    /// and inherited DMUB windows. Both VM hubs must have no enabled contexts.
    /// The per-die GC FB triplet resolves in `read_discrete` (Navi32's GCMC
    /// block sits 0x10 higher); the DCN copy is 0x475..0x477 on all three
    /// dies, as on DCN 3.1.4 (`amdgpu_dmub::Regs::DCN314`).
    ///
    /// # Safety
    /// Same stable mappings, exclusive GPU and complete client inventory
    /// contract as `read_navi22`. No hardware writes are performed.
    pub unsafe fn read_navi31(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        if crate::amdgpu_rdna3::Rdna3Chip::of(gpu).is_none() {
            return Err(Error::Unsupported);
        }
        // SAFETY: caller supplies the complete exclusive GPU/client contract.
        unsafe { Self::read_discrete(gpu, authority, boot_framebuffer, other_clients) }
    }
    unsafe fn read_discrete(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        use crate::{amdgpu, amdgpu_discovery as ip, amdgpu_psp_ring::bank};
        if gpu.chip.vid != amdgpu::AMD_VENDOR {
            return Err(Error::Unsupported);
        }
        let rdna2 = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did);
        let navi22 = rdna2.is_some();
        let rdna3 = crate::amdgpu_rdna3::Rdna3Chip::of(gpu);
        let rdna4 = crate::amdgpu_rdna4::Rdna4Chip::of(gpu);
        // GC MC_VM_FB_LOCATION_BASE/TOP and MC_VM_FB_OFFSET, then DCN's copy
        // DCN_VM_FB_LOCATION_BASE/TOP and DCN_VM_FB_OFFSET (BASE_IDX 2):
        // dcn_3_0_0_offset.h places them at 0x493..0x495, while DCN3.1+ and
        // DCN4 (dcn_4_1_0_offset.h) moved them to 0x475..0x477.
        let (gc_version, dcn_versions, fb_regs, dcn_fb): (_, &[_], _, u32) = match rdna4 {
            _ if rdna2.is_some() => {
                let p = rdna2.unwrap();
                (
                    p.gc_version,
                    core::slice::from_ref(&p.dcn_version),
                    // linux: mmGCMC_VM_FB_LOCATION_BASE@gc; mmGCMC_VM_FB_LOCATION_TOP@gc; mmGCMC_VM_FB_OFFSET@gc
                    [0x16fc, 0x16fd, 0x16e7],
                    0x493, // linux-lit: 0x493=mmDCN_VM_FB_LOCATION_BASE@dcn
                )
            }
            _ if rdna3.is_some() => {
                let chip = rdna3.unwrap();
                (
                    chip.gc_version(),
                    &[(3, 2, 0), (3, 2, 1)],
                    // gc_11_0_0_offset.h serves Navi31 and Navi33; Navi32's
                    // GCMC block sits 0x10 higher (amdgpu_gmc_navi31_regs
                    // GFX_11_0_3). DCN 3.2 shares DCN 3.1.4's FB offsets
                    // (amdgpu_dmub Regs::DCN314 covers 3.1.5/3.2.0/3.2.1).
                    match chip {
                        crate::amdgpu_rdna3::Rdna3Chip::Navi32 => [0x1688, 0x1689, 0x15a7],
                        _ => [0x1678, 0x1679, 0x15a7],
                    },
                    0x475,
                )
            }
            // gc_12_0_0_offset.h serves both RDNA4 dies.
            Some(die) => (
                die.gc_version(),
                &[(4, 0, 1), (4, 1, 0)],
                [0x1614, 0x1615, 0x15a7],
                0x475,
            ),
            _ => return Err(Error::Unsupported),
        };
        // linux-lit: 0=mmGCMC_VM_FB_LOCATION_BASE_BASE_IDX@gc
        let gc = bank(gpu, ip::HW_ID_GC, &[gc_version], 0, fb_regs[1])
            .map_err(|_| Error::Unsupported)?;
        // linux-lit: 2=mmDCN_VM_FB_LOCATION_BASE_BASE_IDX@dcn; 2=mmDCN_VM_FB_OFFSET - mmDCN_VM_FB_LOCATION_BASE
        let dcn = bank(gpu, ip::HW_ID_DCN, dcn_versions, 2, dcn_fb + 2)
            .map_err(|_| Error::Unsupported)?;
        let vbios = gpu.vbios.as_ref().ok_or(Error::MissingVbios)?;
        let inherited = crate::amdgpu_platform::boot_clients(gpu, authority)?;
        authority
            .invoke(RegisterOp(|| {
                // SAFETY: exact discovered banks bounded above, live authority.
                let fields = unsafe {
                    [
                        gpu.regs.read32(gc + fb_regs[0] as u64 * 4),
                        gpu.regs.read32(gc + fb_regs[1] as u64 * 4),
                        gpu.regs.read32(gc + fb_regs[2] as u64 * 4),
                    ]
                };
                // SAFETY: DCN's entire FB register triplet is bounded above.
                let display: [u32; 3] = core::array::from_fn(|index| unsafe {
                    gpu.regs
                        .read32(dcn + (u64::from(dcn_fb) + index as u64) * 4)
                });
                if display.contains(&u32::MAX) {
                    return Err(Error::Invalid);
                }
                // Inherited scanout addresses are interpreted through the
                // display copy. Linux never reads either TOP (gmc_v10_0
                // derives fb_end from RCC_CONFIG_MEMSIZE) and programs DCN's
                // copy itself (hubbub3_init_dchub_sys_ctx), so on Navi22 an
                // unprogrammed (all-zero) copy is accepted and TOP ignored.
                let compared: &[usize] = if navi22 { &[0, 2] } else { &[0, 1, 2] };
                let unprogrammed = navi22 && display == [0; 3];
                if !unprogrammed
                    && compared
                        .iter()
                        // linux-lit: 0xff_ffff=DCN_VM_FB_LOCATION_BASE__FB_BASE_MASK@dcn
                        .any(|&i| display[i] & 0xff_ffff != fields[i] & 0xff_ffff)
                {
                    return Err(Error::Invalid);
                }
                let mut plan = snapshot_with_layout(
                    gpu.fb_bar,
                    vbios.bytes(),
                    boot_framebuffer,
                    other_clients,
                    SnapshotLayout {
                        fields,
                        reset_foreign_stack: None,
                        region6: rdna4.is_some(),
                        dcn30: navi22,
                        apu: false,
                        // amdgpu_gmc_vram_location: fb_end = fb_start +
                        // mc_vram_size - 1, mc_vram_size from MEMSIZE.
                        // GMC v11 derives the end from MEMSIZE exactly as
                        // GMC v10 does (its FB TOP is never consulted;
                        // amdgpu_gmc_navi31_regs HubRegs.fb_top), so the
                        // Navi3 arm takes the size like the Navi22 one.
                        size: (navi22 || rdna3.is_some()).then_some(gpu.vram.size),
                    },
                    &mut InventoryCheck::Aperture,
                    // SAFETY: DCN bank bounds every window register read.
                    |reg| unsafe { gpu.regs.read32(dcn + reg as u64 * 4) },
                )?;
                // The MC aperture must describe precisely the installed VRAM;
                // BAR0 may describe only a small CPU-visible prefix of it.
                if plan.vram_size != gpu.vram.size {
                    return Err(Error::Invalid);
                }
                for range in &inherited {
                    plan.protect_gpu(Owner::OtherClient, range.start, range.end - range.start)?;
                }
                plan.reserve_training(vbios.bytes())?;
                Ok(plan)
            }))
            .map_err(|_| Error::Revoked)?
    }

    pub fn training(&self) -> Option<Training> {
        self.training
    }

    fn reserve_training(&mut self, vbios: &[u8]) -> Result<(), Error> {
        // PSP's runtime database is a 64 KiB window 1 MiB below the physical
        // VRAM end, independent of the discovery blob and training capability.
        // linux-lit: 0x10000=PSP_RUNTIME_DB_SIZE_IN_BYTES
        // (1 << 20) is PSP_RUNTIME_DB_OFFSET (0x100000, amdgpu_psp.h; psp_get_runtime_db_entry)
        self.protect(Owner::FirmwareRuntime, self.vram_size - (1 << 20), 0x10000)?;
        let header = atombios::header::parse_rom_header(vbios).map_err(|_| Error::Invalid)?;
        let directory =
            atombios::tables::MasterDataTable::parse(vbios, &header).map_err(|_| Error::Invalid)?;
        // firmware_reservations has already validated FirmwareInfo 3.4/3.5.
        // linux-lit: 4=offsetof(struct atom_master_list_of_data_tables_v2_1, firmwareinfo) / 2
        let info = directory.table_slice(4).ok_or(Error::MissingMetadata)?;
        // linux-lit: 0x10=offsetof(struct atom_firmware_info_v3_4, firmware_capability)
        // linux-lit: 0x400=ATOM_FIRMWARE_CAP_ENABLE_2STAGE_BIST_TRAINING
        if u32_at(info, 0x10) & 0x400 == 0 {
            return Ok(());
        }
        let tail = self
            .protected
            .iter()
            .find(|r| r.owner == Owner::FirmwareTail)
            .ok_or(Error::MissingMetadata)?
            .range
            .start;
        // Linux amdgpu_ttm: ALIGN(vram_size - fw_reserve - 1 MiB, 1 MiB).
        let c2p = tail
            .checked_sub(1 << 20) // linux: n/a (SZ_1M, amdgpu_ttm_init_vram_resv_regions)
            .and_then(|n| n.checked_add((1 << 20) - 1))
            .map(|n| n & !((1 << 20) - 1))
            .ok_or(Error::Invalid)?;
        let training = Training {
            // linux-lit: 0x8000=GDDR6_MEM_TRAINING_OFFSET
            p2c: self.vram_size.checked_sub(0x8000).ok_or(Error::Invalid)?,
            c2p,
            size: 0x1000, // linux: GDDR6_MEM_TRAINING_DATA_SIZE_IN_BYTES
        };
        let end = c2p.checked_add(training.size).ok_or(Error::Invalid)?;
        if self
            .protected
            .iter()
            .any(|r| c2p < r.range.end && r.range.start < end)
        {
            return Err(Error::Invalid);
        }
        self.protect(Owner::MemoryTraining, c2p, training.size)?;
        // P2C lies in the mandatory discovery/firmware tail, even when the
        // VBIOS reports no additional reservation.
        self.protect(Owner::MemoryTraining, training.p2c, training.size)?;
        self.training = Some(training);
        Ok(())
    }
    /// Snapshot firmware reservations and DMUB windows without changing hardware.
    /// `boot_framebuffer` is the PCI/bus-physical byte range from the bootloader;
    /// `other_clients` are GPU-address ranges, including other scanouts/cursors.
    ///
    /// # Safety
    /// Caller owns the GPU, its readable mappings, and matching PCI authority.
    /// Firmware/windows must remain stable while the snapshot is taken.
    pub unsafe fn read(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Range<u64>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        // SAFETY: forwarded unchanged with the supplied boot surface.
        unsafe { Self::read_optional(gpu, authority, Some(boot_framebuffer), other_clients) }
    }
    /// As `read`, but permits a bootloader without a framebuffer. All live
    /// GPU scanouts/cursors still have to be inventoried in `other_clients`.
    ///
    /// # Safety
    /// Same contract as `read`; None means no bootloader surface exists,
    /// never permission to omit an existing surface from the inventory.
    pub unsafe fn read_optional(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        // SAFETY: forwarded stable, exclusive read-only inventory contract.
        unsafe { Self::read_apu(gpu, authority, boot_framebuffer, other_clients, false) }
    }

    /// Inventory for the platform's authenticated PSP replacement. With an
    /// idle Raphael display this can hold a foreign firmware stack in reset.
    /// # Safety
    /// The caller owns DMCUB reset as well as the exclusive inventory in
    /// `read`. Only the PSP loader may subsequently restart the engine.
    pub(crate) unsafe fn read_for_psp(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
    ) -> Result<Self, Error> {
        // SAFETY: the platform owns the reset and subsequent verified restart.
        unsafe { Self::read_apu(gpu, authority, boot_framebuffer, other_clients, true) }
    }
    unsafe fn read_apu(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        boot_framebuffer: Option<Range<u64>>,
        other_clients: &[Range<u64>],
        psp_replacement: bool,
    ) -> Result<Self, Error> {
        let ip = amdgpu_dmub::dmub_ip(gpu).map_err(|_| Error::Unsupported)?;
        if ip.num_bases < 3 {
            return Err(Error::Unsupported);
        }
        let base = ip.base_addrs[2] as u64 * 4;
        if base
            .checked_add(0x478 * 4)
            .is_none_or(|end| end > gpu.regs.len)
        {
            return Err(Error::Invalid);
        }
        let vbios = gpu.vbios.as_ref().ok_or(Error::MissingVbios)?;
        authority
            .invoke(RegisterOp(|| {
                let read = |reg: u32| {
                    // SAFETY: bounded DCN bank, stable mapping and live cap.
                    unsafe { gpu.regs.read32(base + u64::from(reg) * 4) }
                };
                let display = [read(0x475), read(0x476), read(0x477)];
                let apu = gpu.is_apu() && ip.major == 3;
                let (fields, size) = if apu {
                    // SAFETY: live PCI authority and stable GC mapping.
                    (unsafe { apu_fb_fields(gpu)? }, Some(gpu.vram.size))
                } else {
                    (display, None)
                };
                let reset = || {
                    // SAFETY: bounded DCN3.1.5 bank, exclusive PSP replacement
                    // and live PCI authority. No firmware memory is accessed.
                    unsafe { crate::amdgpu_dmub_boot::reset_foreign_stack(gpu, base) }
                };
                let replacing = psp_replacement && apu
                    && (gpu.chip.vid, gpu.chip.did) == (crate::amdgpu::AMD_VENDOR, crate::amdgpu::RAPHAEL)
                    && (ip.major, ip.minor, ip.revision) == (3, 1, 5)
                    && display == fields
                    && boot_framebuffer.is_none()
                    && other_clients.is_empty();
                let layout = SnapshotLayout {
                    fields,
                    size,
                    reset_foreign_stack: replacing.then_some(&reset),
                    region6: (ip.major, ip.minor) == (3, 5),
                    dcn30: false,
                    apu,
                };
                let mut check = InventoryCheck::Aperture;
                let plan = snapshot_with_layout(
                    gpu.fb_bar,
                    vbios.bytes(),
                    boot_framebuffer.clone(),
                    other_clients,
                    layout,
                    &mut check,
                    read,
                );
                let mut plan = plan.inspect_err(|error| {
                    log_inventory_failure(error, fields, vbios.bytes(), read);
                    use core::fmt::Write;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: VRAM inventory {error:?} at {check:x?}: DCN={display:x?} MC={fields:x?} bytes={:#x} BAR0={:#x}+{:#x} mapped={:#x} bootfb={boot_framebuffer:x?} active={other_clients:x?}",
                        gpu.vram.size, gpu.fb_bar.phys.raw(), gpu.fb_bar.len, gpu.fb_bar.virt
                    );
                })?;
                // FB_TOP is not the size authority on Phoenix. Firmware can
                // leave it stale while base/offset still describe the live GOP.
                let same_aperture = if crate::amdgpu_gmc_navi31::Gfx11Die::of(gpu)
                    == Some(crate::amdgpu_gmc_navi31::Gfx11Die::Phoenix)
                {
                    display[0] == fields[0] && display[2] == fields[2]
                } else {
                    display == fields
                };
                if apu && !same_aperture {
                    // Do not reinterpret inherited surfaces or DMCUB addresses.
                    // A headless EFI boot can leave these DCN copies unset.
                    let cntl = read(amdgpu_dmub::Regs::DCN314.cntl);
                    if display.contains(&u32::MAX) || cntl == u32::MAX {
                        return Err(Error::Invalid);
                    }
                    if !other_clients.is_empty()
                        || boot_framebuffer.is_some()
                        || cntl & (1 << 16) != 0
                        || plan.protected.iter().any(|r| r.owner == Owner::Dmub)
                    {
                        use core::fmt::Write;
                        let _ = writeln!(narf_console::Writer,
                            "amdgpu: active display owns a different aperture: DCN={display:x?} MC={fields:x?}");
                        return Err(Error::Busy);
                    }
                    plan.idle_dchub = Some(IdleDchub {
                        regs: gpu.regs,
                        first: base + 0x475 * 4,
                        before: display,
                        after: fields,
                    });
                }
                Ok(plan)
            }))
            .map_err(|_| Error::Revoked)?
    }

    /// Initialize a headless APU's display copy after the whole inventory has
    /// succeeded, while the caller still owns the GPU. Linux
    /// hubbub31_init_dchub_sys_ctx writes these from the GMC aperture.
    ///
    /// # Safety
    /// The caller upholds the exclusive GPU/client inventory contract of
    /// `into_pool` and supplies the authority for this same PCI function.
    pub(crate) unsafe fn into_display_pool(
        mut self,
        authority: &Cap<BusDeviceCap, Write>,
    ) -> Result<Pool, Error> {
        let update = self.idle_dchub.take();
        // SAFETY: same exclusive ownership contract as into_pool.
        let pool = unsafe { self.into_pool()? };
        if let Some(update) = update {
            authority
                .invoke(RegisterOp(|| {
                    let reg = |i: usize| update.first + i as u64 * 4;
                    // SAFETY: all offsets were bounded by read_optional and the
                    // caller holds this device quiescent across the handoff.
                    unsafe {
                        for (i, old) in update.before.into_iter().enumerate() {
                            if update.regs.read32(reg(i)) != old {
                                return Err(Error::Busy);
                            }
                        }
                        for (i, value) in update.after.into_iter().enumerate() {
                            update.regs.write32(reg(i), value);
                        }
                        for (i, value) in update.after.into_iter().enumerate() {
                            if update.regs.read32(reg(i)) != value {
                                return Err(Error::Invalid);
                            }
                        }
                    }
                    Ok(())
                }))
                .map_err(|_| Error::Revoked)??;
        }
        Ok(pool)
    }

    pub fn protected(&self) -> &[Protected] {
        &self.protected
    }
    pub fn gpu_base(&self) -> u64 {
        self.gpu_base
    }
    pub fn vram_size(&self) -> u64 {
        self.vram_size
    }
    pub fn visible_size(&self) -> u64 {
        self.mapping.len
    }
    /// # Safety
    /// All existing allocations absent from firmware metadata must have been
    /// supplied to `read`, including boot surfaces, cursors, PSP/GART buffers
    /// and other pools. The remaining VRAM must be exclusively free and stay
    /// owned by this pool. No scanout/firmware change may grow outside the
    /// protected ranges; subsequent clients must allocate through this pool.
    /// The mapping is permanent, including for quarantined allocations.
    pub unsafe fn into_pool(self) -> Result<Pool, Error> {
        let mut exclusions = Vec::new();
        exclusions
            .try_reserve_exact(self.protected.len())
            .map_err(|_| Error::Allocation)?;
        for region in self.protected {
            let end = region.range.end.min(self.mapping.len);
            if region.range.start < end {
                exclusions.push(region.range.start..end);
            }
        }
        // SAFETY: caller establishes ownership of the unprotected aperture;
        // the pool retains all merged exclusions while reservations exist.
        unsafe { Pool::from_owned_aperture(self.mapping, self.gpu_base, &exclusions) }
            .map_err(|_| Error::Allocation)
    }
    /// The VRAM beyond the CPU-visible prefix, less every protected range
    /// there: `None` when the BAR shows all of it. Call before `into_pool`.
    ///
    /// # Safety
    /// As `into_pool`, for the VRAM above `visible_size`: no allocation
    /// absent from this inventory lies there, and only this pool hands it out.
    pub unsafe fn unmapped_pool(&self) -> Result<Option<UnmappedPool>, Error> {
        let start = self.mapping.len;
        if start >= self.vram_size {
            return Ok(None);
        }
        let mut exclusions = Vec::new();
        exclusions
            .try_reserve_exact(self.protected.len())
            .map_err(|_| Error::Allocation)?;
        for region in &self.protected {
            let begin = region.range.start.max(start);
            if begin < region.range.end {
                exclusions.push(begin - start..region.range.end - start);
            }
        }
        let address = self.gpu_base.checked_add(start).ok_or(Error::Invalid)?;
        // SAFETY: the caller's contract covers this range; every inventoried
        // owner stays excluded.
        unsafe { UnmappedPool::from_owned(address, self.vram_size - start, &exclusions) }
            .map(Some)
            .map_err(|_| Error::Allocation)
    }
    fn protect(&mut self, owner: Owner, start: u64, size: u64) -> Result<(), Error> {
        if size == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(size)
            .filter(|end| *end <= self.vram_size)
            .ok_or(Error::Invalid)?;
        self.protected
            .try_reserve(1)
            .map_err(|_| Error::Allocation)?;
        self.protected.push(Protected {
            owner,
            range: start..end,
        });
        Ok(())
    }
    fn protect_gpu(&mut self, owner: Owner, address: u64, size: u64) -> Result<(), Error> {
        let start = address.checked_sub(self.gpu_base).ok_or(Error::Invalid)?;
        self.protect(owner, start, size)
    }
    /// An inherited DMUB window. dm_dmub_sw_init places the DMUB BO in
    /// `VRAM | GTT`, so after a warm boot from Linux a window may sit in the
    /// GART range (system memory) instead of the FB aperture: such a window
    /// names no VRAM and is skipped. One straddling the aperture is refused.
    fn protect_dmub(&mut self, address: u64, size: u64) -> Result<(), Error> {
        let end = address.checked_add(size).ok_or(Error::Invalid)?;
        let fb_end = self
            .gpu_base
            .checked_add(self.vram_size)
            .ok_or(Error::Invalid)?;
        if end <= self.gpu_base || address >= fb_end {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: inherited DMUB window {address:#x}+{size:#x} outside VRAM; not reserved"
            );
            return Ok(());
        }
        self.protect_gpu(Owner::Dmub, address, size)
    }
}

/// GMC supplies the physical framebuffer geometry; DCN is a consumer whose
/// mirror can be unset before display init. Phoenix uses MMHUB before PSP
/// autoload, as gmc_v11_0_vram_gtt_location does.
pub(crate) unsafe fn apu_fb_fields(gpu: &AmdGpu) -> Result<[u32; 3], Error> {
    use crate::{amdgpu_discovery as ip, amdgpu_psp_ring::bank};
    let gc = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_GC, 0).ok_or(Error::Unsupported)?;
    let version = (gc.major, gc.minor, gc.revision);
    // gfxhub_v2_1_get_fb_location, gfxhub_v3_0_get_fb_location and
    // gfxhub_v11_5_0_get_fb_location. Their get_mc_fb_offset uses the same bank.
    let (first, offset): (u32, u32) = match version {
        (10, 3, 3 | 6) => (0x16fc, 0x16e7),
        (11, 0, 1 | 4) => (0x1678, 0x15a7),
        (11, 5, 0) => (0x167c, 0x15a7),
        _ => return Err(Error::Unsupported),
    };
    let (base, first, offset) = if version == (11, 0, 1) {
        // mmhub_v3_0_get_fb_location/get_mc_fb_offset. Phoenix's 3.0.1
        // registers are on BASE_IDX 1, unlike the discrete 3.0.0 bank.
        (
            bank(gpu, ip::HW_ID_MMHUB, &[(3, 0, 1)], 1, 0x08ec).map_err(|_| Error::Unsupported)?,
            0x08ec, // regMMMC_VM_FB_LOCATION_BASE
            0x08d7, // regMMMC_VM_FB_OFFSET
        )
    } else {
        (
            bank(gpu, ip::HW_ID_GC, &[version], 0, first).map_err(|_| Error::Unsupported)?,
            first,
            offset,
        )
    };
    // SAFETY: both registers are inside the discovered and bounded bank.
    // The caller holds matching PCI authority during these reads.
    let (start, offset) = unsafe {
        (
            gpu.regs.read32(base + u64::from(first) * 4),
            gpu.regs.read32(base + u64::from(offset) * 4),
        )
    };
    if start == u32::MAX || offset == u32::MAX || gpu.vram.size == 0 {
        return Err(Error::Invalid);
    }
    let start = start & 0xff_ffff;
    // Linux amdgpu_gmc_vram_location uses the actual installed memory size,
    // independent of BAR0 and the inherited (16 MiB granular) TOP.
    let top = u64::from(start) + ((gpu.vram.size - 1) >> 24);
    if top > 0xff_ffff {
        return Err(Error::Invalid);
    }
    Ok([start, top as u32, offset & 0xff_ffff])
}

struct RegisterOp<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for RegisterOp<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

#[cfg(feature = "kernel-test")]
fn snapshot(
    mapping: MmioRegion,
    vbios: &[u8],
    boot_framebuffer: Range<u64>,
    other_clients: &[Range<u64>],
    mut read: impl FnMut(u32) -> u32,
) -> Result<Plan, Error> {
    let fields = [read(0x475), read(0x476), read(0x477)];
    snapshot_with_fields(
        mapping,
        vbios,
        Some(boot_framebuffer),
        other_clients,
        fields,
        read,
    )
}
#[cfg(feature = "kernel-test")]
fn snapshot_with_fields(
    mapping: MmioRegion,
    vbios: &[u8],
    boot_framebuffer: Option<Range<u64>>,
    other_clients: &[Range<u64>],
    fields: [u32; 3],
    read: impl FnMut(u32) -> u32,
) -> Result<Plan, Error> {
    snapshot_with_layout(
        mapping,
        vbios,
        boot_framebuffer,
        other_clients,
        SnapshotLayout {
            fields,
            reset_foreign_stack: None,
            region6: false,
            dcn30: false,
            apu: false,
            size: None,
        },
        &mut InventoryCheck::Aperture,
        read,
    )
}
/// Last ownership check attempted. Capture raw values during the original
/// authorized read: a later read could observe a different firmware window.
#[derive(Debug, PartialEq, Eq)]
enum InventoryCheck {
    Aperture,
    BootFramebuffer,
    AtomTable(&'static str),
    Reservation(Owner, u64, u64),
    Client(u64, u64),
    Top {
        reg: u32,
        value: u32,
    },
    Cache {
        index: u32,
        base: u32,
        top: u32,
        low: u32,
        high: u32,
    },
    Region {
        number: u32,
        top: u32,
        low: u32,
        high: u32,
    },
}
struct SnapshotLayout<'a> {
    /// Available only to the exclusive PSP reset/replacement path on an idle
    /// DCN3.1.5 display. Returns true only after reading back hardware reset.
    reset_foreign_stack: Option<&'a dyn Fn() -> bool>,
    apu: bool,
    fields: [u32; 3],
    region6: bool,
    /// DCN3.0 (dmub_dcn30_setup_windows): CW2..CW7 and REGION4..7 carry
    /// untranslated GPU addresses; REGION0..2 have no VRAM offset at all.
    dcn30: bool,
    /// Physical VRAM size; None derives the end from FB_LOCATION_TOP.
    size: Option<u64>,
}
fn snapshot_with_layout(
    mut mapping: MmioRegion,
    vbios: &[u8],
    boot_framebuffer: Option<Range<u64>>,
    other_clients: &[Range<u64>],
    layout: SnapshotLayout<'_>,
    check: &mut InventoryCheck,
    mut read: impl FnMut(u32) -> u32,
) -> Result<Plan, Error> {
    let fields = layout.fields;
    if fields[0] == u32::MAX
        || fields[2] == u32::MAX
        || (layout.size.is_none() && fields[1] == u32::MAX)
    {
        return Err(Error::Invalid);
    }
    let gpu_base = ((fields[0] & 0xff_ffff) as u64) << 24;
    let gpu_end = match layout.size {
        Some(size) => gpu_base.checked_add(size).ok_or(Error::Invalid)?,
        None => (((fields[1] & 0xff_ffff) as u64) + 1) << 24,
    };
    let fb_offset = ((fields[2] & 0xff_ffff) as u64) << 24;
    let vram_size = gpu_end
        .checked_sub(gpu_base)
        .filter(|n| *n >= VGA_RESERVATION)
        .ok_or(Error::Invalid)?;
    if gpu_end > 1 << 48
        || fb_offset
            .checked_add(vram_size)
            .is_none_or(|end| end > 1 << 48)
    {
        return Err(Error::Invalid);
    }
    mapping.len = mapping.len.min(vram_size);
    if mapping.len == 0
        || mapping.len % 4096 != 0
        || mapping.virt % 4096 != 0
        || mapping.phys.raw() % 4096 != 0
        || mapping.virt.checked_add(mapping.len).is_none()
        || mapping.phys.raw().checked_add(mapping.len).is_none()
    {
        return Err(Error::Invalid);
    }
    *check = InventoryCheck::BootFramebuffer;
    let fb_end = if let Some(boot_framebuffer) = boot_framebuffer {
        // On bare-metal x86 APUs, Linux also uses the CPU physical UMA
        // aperture at get_mc_fb_offset. GOP can publish either alias.
        let end_in = |base: u64, len: u64| {
            if boot_framebuffer.start >= boot_framebuffer.end || boot_framebuffer.start < base {
                return None;
            }
            boot_framebuffer
                .end
                .checked_sub(base)
                .filter(|end| *end <= len)
        };
        let bar_end = end_in(mapping.phys.raw(), mapping.len);
        let uma_end = if layout.apu && cfg!(target_arch = "x86_64") {
            end_in(fb_offset, vram_size)
        } else {
            None
        };
        bar_end
            .into_iter()
            .chain(uma_end)
            .max()
            .ok_or(Error::Invalid)?
    } else {
        0
    };
    let mut plan = Plan {
        mapping,
        gpu_base,
        vram_size,
        protected: Vec::new(),
        training: None,
        idle_dchub: None,
        secure_dmub: SecureDmub {
            aperture: gpu_base..gpu_end,
            windows: [None, None],
        },
    };
    // Retain the full prefix, including VGA emulation, firmware shadow and
    // the pre-OS framebuffer. Do not reclaim it while the boot console is live.
    plan.protect(Owner::BootFramebuffer, 0, VGA_RESERVATION.max(fb_end))?;
    firmware_reservations(&mut plan, vbios, check)?;
    for range in other_clients {
        *check = InventoryCheck::Client(range.start, range.end);
        let size = range
            .end
            .checked_sub(range.start)
            .filter(|size| *size != 0)
            .ok_or(Error::Invalid)?;
        plan.protect_gpu(Owner::OtherClient, range.start, size)?;
    }
    // This DCN3.1 path does not implement REGION0..2's inherited addressing.
    // DCN314 exposes their OFFSET/HIGH registers at 0x18e..0x193; absence
    // from Linux's setup_windows is not evidence of an empty reservation.
    // REGION7 is inventoried below on DCN3.0.
    let refused: &[u32] = if layout.dcn30 {
        &[]
    } else {
        &[0x19e, 0x19f, 0x1a0, 0x1a4]
    };
    for &reg in refused {
        let top = read(reg);
        *check = InventoryCheck::Top { reg, value: top };
        if top == u32::MAX {
            return Err(Error::Invalid);
        }
        if top & ENABLE != 0 {
            return Err(refused_dmub_window(reg, top));
        }
    }
    for index in 0..8 {
        let reg = 0x1ad + index;
        let top = read(reg); // linux-lit: 0x1ad=mmDMCUB_REGION3_CW0_TOP_ADDRESS@dcn
        *check = InventoryCheck::Top { reg, value: top };
        if top == u32::MAX {
            return Err(Error::Invalid);
        }
        if top & ENABLE == 0 {
            continue;
        }
        if matches!(index, 2 | 7) && !layout.dcn30 {
            // This DCN314 path does not implement those window layouts.
            // DCN3.0 maps CW2 (bss/data) itself and its CW2..CW7 offsets are
            // plain GPU addresses ("hardwired virtual addressing").
            return Err(refused_dmub_window(0x1ad + index, top));
        }
        let base = read(0x1a5 + index); // linux-lit: 0x1a5=mmDMCUB_REGION3_CW0_BASE_ADDRESS@dcn
                                        // linux-lit: 0x1b5=mmDMCUB_REGION3_CW0_OFFSET@dcn; 2=mmDMCUB_REGION3_CW1_OFFSET - mmDMCUB_REGION3_CW0_OFFSET
        let low = read(0x1b5 + index * 2);
        // linux-lit: 0x1b6=mmDMCUB_REGION3_CW0_OFFSET_HIGH@dcn
        let high = read(0x1b6 + index * 2);
        *check = InventoryCheck::Cache {
            index,
            base,
            top,
            low,
            high,
        };
        // Treat TOP as inclusive for exclusions (conservative also for the
        // Linux CW3..6 end convention). The allocator rounds outward to pages.
        let window = amdgpu_dmub::cache_window(base, top, low, high).ok_or(Error::Invalid)?;
        let size = window.end - window.start;
        let mut address = window.start;
        if index <= 1 {
            address = address
                .checked_sub(fb_offset)
                .and_then(|n| n.checked_add(gpu_base))
                .ok_or(Error::Invalid)?;
        }
        if index == 1
            && (base & ADDRESS_MASK) == 1 << 24
            && address < gpu_end
            && address.checked_add(size).is_some_and(|end| end > gpu_end)
            && plan.protected.iter().any(|r| {
                r.owner == Owner::FirmwareTail
                    && address >= gpu_base + r.range.start
                    && r.range.end == vram_size
            })
        {
            if let Some(reset) = layout.reset_foreign_stack {
                // The in-VRAM suffix already belongs to firmware. The rest
                // may be system RAM. Do not adopt this window or ask the old
                // firmware to run STOP_FW on its unowned stack.
                if !reset() {
                    return Err(Error::Busy);
                }
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer,
                    "amdgpu: held DMCUB in reset for PSP replacement of CW1 {:#x}..{:#x} crossing UMA end {:#x}",
                    window.start, window.end, fb_offset + vram_size);
                continue;
            }
        }
        plan.protect_dmub(address, size)?;
        // protect_dmub also permits wholly external GART mappings, which
        // cannot authorize VRAM firmware. Only retained secure VRAM counts.
        if index <= 1 && address >= gpu_base && address + size <= gpu_end {
            plan.secure_dmub.windows[index as usize] = Some(address..address + size);
        }
    }
    // Region5 is the trace alias. DCN4 additionally maps shared firmware state
    // into Region6, with a direct GPU offset and inclusive top (dmub_dcn401).
    // DCN3.0's uncached inbox is Region4 (dmub_dcn30_setup_windows); every
    // Region4..7 there is a direct GPU offset, so all are inventoried.
    // linux: n/a (DCN3.0 REGION4..7 count, dmub_dcn30_setup_windows)
    for index in 0..if layout.dcn30 { 4 } else { 3 } {
        let reg = 0x1a1 + index;
        let top = read(reg); // linux-lit: 0x1a1=mmDMCUB_REGION4_TOP_ADDRESS@dcn
        *check = InventoryCheck::Top { reg, value: top };
        if top == u32::MAX {
            return Err(Error::Invalid);
        }
        if top & ENABLE == 0 {
            continue;
        }
        let supported = match index {
            0 => layout.apu,
            1 => true,
            2 => layout.region6,
            _ => false,
        };
        if !layout.dcn30 && !supported {
            return Err(refused_dmub_window(0x1a1 + index, top));
        }
        // linux-lit: 0x196=mmDMCUB_REGION4_OFFSET@dcn; 2=mmDMCUB_REGION5_OFFSET - mmDMCUB_REGION4_OFFSET
        let low = read(0x196 + index * 2);
        let high = read(0x197 + index * 2); // linux-lit: 0x197=mmDMCUB_REGION4_OFFSET_HIGH@dcn
        *check = InventoryCheck::Region {
            number: 4 + index,
            top,
            low,
            high,
        };
        if low == u32::MAX || high == u32::MAX {
            return Err(Error::Invalid);
        }
        // linux-lit: 0xffff=DMCUB_REGION4_OFFSET_HIGH__DMCUB_REGION4_OFFSET_HIGH_MASK@dcn
        // linux-lit: 0xffff_ff00=DMCUB_REGION4_OFFSET__DMCUB_REGION4_OFFSET_MASK@dcn
        let address = ((high & 0xffff) as u64) << 32 | (low & 0xffff_ff00) as u64;
        let size = u64::from(top & ADDRESS_MASK) + 1;
        // Firmware can leave REGION4 enabled on Raphael. Only admit that
        // inherited alias when it names a bounded GPU VRAM allocation.
        if layout.apu && index == 0 {
            plan.protect_gpu(Owner::Dmub, address, size)?;
        } else {
            plan.protect_dmub(address, size)?;
        }
    }
    Ok(plan)
}

fn refused_dmub_window(top_register: u32, value: u32) -> Error {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: VRAM refused DMUB window top register={top_register:#x} value={value:#010x}"
    );
    Error::Unsupported
}

/// Failure-only evidence. The caller bounds the complete DCN bank and
/// retains live PCI authority; this function performs no device writes.
fn log_inventory_failure(
    error: &Error,
    fields: [u32; 3],
    vbios: &[u8],
    mut read: impl FnMut(u32) -> u32,
) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: VRAM inventory {error:?}: FB base/top/offset={fields:08x?}"
    );
    if let Ok(header) = atombios::header::parse_rom_header(vbios) {
        if let Ok(directory) = atombios::tables::MasterDataTable::parse(vbios, &header) {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: VRAM ATOM directory={}.{} FirmwareInfo={:?} VRAMUsage={:?}",
                directory.format_revision,
                directory.content_revision,
                directory.table_slice(4).map(|t| (t[2], t[3], t.len())),
                directory.table_slice(11).map(|t| (t[2], t[3], t.len())),
            );
        }
    }
    // Capture all windows: a GOP may leave several refused layouts active.
    // DCN314 REGION0..2/4..7: top0x19e..0x1a4, offset0x18e..0x19d.
    for index in (0..8u32).filter(|&index| index != 3) {
        let slot = if index < 3 { index } else { index - 1 };
        let top = read(0x19e + slot);
        let low = read(0x18e + index * 2);
        let high = read(0x18f + index * 2);
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: VRAM DMUB REGION{index}: top={top:08x} offset={high:08x}:{low:08x}"
        );
    }
    for index in 0..8u32 {
        let base = read(0x1a5 + index);
        let top = read(0x1ad + index);
        let low = read(0x1b5 + index * 2);
        let high = read(0x1b6 + index * 2);
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: VRAM DMUB CW{index}: base={base:08x} top={top:08x} offset={high:08x}:{low:08x}"
        );
    }
}

fn firmware_reservations(
    plan: &mut Plan,
    vbios: &[u8],
    check: &mut InventoryCheck,
) -> Result<(), Error> {
    *check = InventoryCheck::AtomTable("ROM header");
    let header = atombios::header::parse_rom_header(vbios).map_err(|_| Error::Invalid)?;
    *check = InventoryCheck::AtomTable("master directory");
    let directory =
        atombios::tables::MasterDataTable::parse(vbios, &header).map_err(|_| Error::Invalid)?;
    // linux: n/a (atom master data table revision 2.1)
    if (directory.format_revision, directory.content_revision) != (2, 1) {
        return Err(Error::Unsupported);
    }
    // linux-lit: 4=offsetof(struct atom_master_list_of_data_tables_v2_1, firmwareinfo) / 2
    *check = InventoryCheck::AtomTable("FirmwareInfo");
    let info = directory.table_slice(4).ok_or(Error::MissingMetadata)?;
    // linux-lit: 88=offsetof(struct atom_firmware_info_v3_4, fw_reserved_size_in_kb) + 4
    if info.len() < 88 || info[2] != 3 || !matches!(info[3], 4 | 5) {
        return Err(Error::Unsupported);
    }
    // Both FirmwareInfo v3.4/v3.5 place fw_reserved_size_in_kb at +0x54.
    // linux-lit: 0x54=offsetof(struct atom_firmware_info_v3_4, fw_reserved_size_in_kb)
    // linux-lit: 0x54=offsetof(struct atom_firmware_info_v3_5, fw_reserved_size_in_kb)
    let mut tail = (u32_at(info, 0x54) as u64) << 10;
    if info[3] == 5 {
        // v3.5 additionally declares a write-protected region at the VRAM top.
        // linux-lit: 0x14=offsetof(struct atom_firmware_info_v3_5, fw_protect_region_size_in_kb)
        tail = tail.max((u32_at(info, 0x14) as u64) << 10);
    }
    tail = tail.max(crate::amdgpu_discovery::DISCOVERY_TMR_OFFSET);
    *check = InventoryCheck::Reservation(Owner::FirmwareTail, plan.vram_size, tail);
    let start = plan.vram_size.checked_sub(tail).ok_or(Error::Invalid)?;
    plan.protect(Owner::FirmwareTail, start, tail)?;
    // linux-lit: 11=offsetof(struct atom_master_list_of_data_tables_v2_1, vram_usagebyfirmware) / 2
    if directory.n_tables <= 11 || directory.table_offset(11).is_none() {
        return Ok(());
    }
    // linux-lit: 11=offsetof(struct atom_master_list_of_data_tables_v2_1, vram_usagebyfirmware) / 2
    *check = InventoryCheck::AtomTable("VRAMUsageByFirmware");
    let usage = directory.table_slice(11).ok_or(Error::Invalid)?;
    if usage[2] != 2 {
        // linux: n/a (vram_usagebyfirmware format revision 2)
        return Err(Error::Unsupported);
    }
    match usage[3] {
        // linux-lit: 12=sizeof(struct vram_usagebyfirmware_v2_1)
        1 if usage.len() >= 12 => {
            // linux-lit: 4=offsetof(struct vram_usagebyfirmware_v2_1, start_address_in_kb)
            let raw = u32_at(usage, 4);
            // linux-lit: 8=offsetof(struct vram_usagebyfirmware_v2_1, used_by_firmware_in_kb)
            let fw_size = (u16_at(usage, 8) as u64) << 10;
            // linux-lit: 10=offsetof(struct vram_usagebyfirmware_v2_1, used_by_driver_in_kb)
            let drv_size = (u16_at(usage, 10) as u64) << 10;
            // linux-lit: 0x3fff_ffff=~ATOM_VRAM_OPERATION_FLAGS_MASK & 0xffffffff
            let start = (raw as u64 & 0x3fff_ffff) << 10;
            // linux-lit: 30=ATOM_VRAM_OPERATION_FLAGS_SHIFT
            match raw >> 30 {
                0 => {
                    *check = InventoryCheck::Reservation(Owner::FirmwareUsage, start, fw_size);
                    plan.protect(Owner::FirmwareUsage, start, fw_size)?;
                    if drv_size != 0 {
                        *check = InventoryCheck::Reservation(Owner::DriverUsage, start, drv_size);
                        plan.protect(
                            Owner::DriverUsage,
                            start.checked_sub(drv_size).ok_or(Error::Invalid)?,
                            drv_size,
                        )?;
                    }
                }
                1 => {} // linux-lit: 1=ATOM_VRAM_BLOCK_NEEDS_NO_RESERVATION
                _ => return Err(Error::Unsupported), // SR-IOV is a separate policy.
            }
        }
        // linux-lit: 48=sizeof(struct vram_usagebyfirmware_v2_2)
        2 if usage.len() >= 48 => {
            for (owner, raw, size) in [
                (
                    Owner::FirmwareUsage,
                    // linux-lit: 4=offsetof(struct vram_usagebyfirmware_v2_2, fw_region_start_address_in_kb)
                    u32_at(usage, 4),
                    // linux-lit: 8=offsetof(struct vram_usagebyfirmware_v2_2, used_by_firmware_in_kb)
                    (u16_at(usage, 8) as u64) << 10,
                ),
                (
                    Owner::DriverUsage,
                    // linux-lit: 12=offsetof(struct vram_usagebyfirmware_v2_2, driver_region0_start_address_in_kb)
                    u32_at(usage, 12),
                    // linux-lit: 16=offsetof(struct vram_usagebyfirmware_v2_2, used_by_driver_region0_in_kb)
                    (u32_at(usage, 16) as u64) << 10,
                ),
            ] {
                // linux-lit: 30=ATOM_VRAM_OPERATION_FLAGS_SHIFT
                *check = InventoryCheck::Reservation(owner, u64::from(raw) << 10, size);
                match raw >> 30 {
                    // linux-lit: 0x3fff_ffff=~ATOM_VRAM_OPERATION_FLAGS_MASK & 0xffffffff
                    0 => plan.protect(owner, (raw as u64 & 0x3fff_ffff) << 10, size)?,
                    1 => {} // linux-lit: 1=ATOM_VRAM_BLOCK_NEEDS_NO_RESERVATION
                    _ => return Err(Error::Unsupported),
                }
            }
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vram_boot_tests.rs"]
pub(crate) mod tests;
