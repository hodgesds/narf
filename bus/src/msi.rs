// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Legacy MSI (Message-Signaled Interrupt) capability — cap ID 0x05.
//!
//! Spec: PCIe base 5.0 §7.7.1. MSI predates MSI-X and is what most
//! pre-2010 PCIe devices and many embedded controllers implement.
//! Differences from MSI-X (`bus::msix`):
//!
//! - **Up to 32 vectors** instead of 2048.
//! - **Single message-address / message-data pair in cfg-space**
//!   instead of a BAR-mapped table. The device fires
//!   `msg_data + i` for vector `i` (0..N-1) rather than per-entry
//!   programming.
//! - **No per-vector mask** in basic MSI; PCIe added optional
//!   per-vector masking later (cap structure variant). Stage-3 cuts
//!   only support the basic 64-bit-address form.
//!
//! Cap structure (Multi-Message Capable = how many vectors device
//! wants; Multi-Message Enable = how many host actually grants):
//!
//! | offset | name           | width |
//! |--------|----------------|-------|
//! | +0     | Cap ID + Next  | u16   |
//! | +2     | Message Ctrl   | u16   |
//! | +4     | Message Addr   | u32   |
//! | +8     | Message Addr Hi| u32 (only if 64-bit cap) |
//! | +0xC   | Message Data   | u16   |
//!
//! For 32-bit MSI (no 64-bit address), `Message Data` is at +8.

use core::sync::atomic::{compiler_fence, Ordering};

use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_memory::PhysAddr;

use crate::device::{BusDevice, BusKind};
use crate::pci_cap;
use crate::registry::BusDeviceCap;

/// MSI cap ID per PCIe spec §7.7.1.
pub const MSI_CAP_ID: u8 = pci_cap::id::MSI;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsiError {
    AuthorityRevoked,
    NotPcie,
    /// Device exposes neither MSI nor MSI-X.
    CapabilityNotFound,
    /// Caller asked for more vectors than the device's
    /// Multi-Message-Capable field permits.
    TooManyVectors,
    /// MSI not supported on this arch (placeholder for future
    /// arch-specific gating).
    Unsupported,
}

impl From<CapError> for MsiError {
    fn from(_: CapError) -> Self {
        MsiError::AuthorityRevoked
    }
}

/// MSI configuration after `enable_msi`. Holding this is the type-
/// level proof that the device's MSI cap was discovered + enabled.
#[derive(Debug)]
pub struct MsiConfig {
    /// Cfg-space offset of the cap header.
    cap_offset: u64,
    /// `true` if the cap supports a 64-bit Message Address (most
    /// modern devices do).
    is_64bit: bool,
    /// `true` if the cap supports per-vector masking.
    per_vec_mask: bool,
    /// Multi-Message Capable — `log2(N)` vectors device wants.
    /// Actual N = 1 << mmc, range 1..=32.
    mmc_log2: u8,
    /// Multi-Message Enable — what we asked for. Mirrors what's in
    /// the device's Message Control register.
    mme_log2: u8,
    /// Cfg-space window for the device.
    cfg_phys: PhysAddr,
    /// Snapshot of the function the cap was discovered on. Kept so
    /// `activate_msi` can apply the VMD remap interposition
    /// (issue #933 item 4) without a second device parameter.
    device: BusDevice,
}

impl MsiConfig {
    pub fn vectors_supported(&self) -> u16 {
        1 << self.mmc_log2
    }
    pub fn vectors_enabled(&self) -> u16 {
        1 << self.mme_log2
    }
    pub fn is_64bit(&self) -> bool {
        self.is_64bit
    }
    pub fn per_vector_mask(&self) -> bool {
        self.per_vec_mask
    }

    /// Read the programmed message data, as Linux `pci_read_msi_msg` does.
    /// Interrupt remapping can make it different from the CPU vector.
    /// Firmware and ring MSI producers must use this value, plus their
    /// vector offset, while host handlers keep using the allocated vector.
    pub fn message_data(&self, cap: &Cap<BusDeviceCap, Write>) -> Result<u32, MsiError> {
        struct ReadData<'a>(&'a MsiConfig);
        impl CapOp<BusDeviceCap, Write> for ReadData<'_> {
            type Output = u32;
            fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<u32, CapError> {
                let offset = self.0.cap_offset + if self.0.is_64bit { 12 } else { 8 };
                // SAFETY: the discovered MSI capability contains this aligned
                // u16; its config mapping is retained by the current owner.
                Ok(u32::from(unsafe { cfg_read16(self.0.cfg_phys, offset) }))
            }
        }
        cap.invoke(ReadData(self)).map_err(MsiError::from)
    }
}

/// Discover the MSI cap on `device` and reserve up to `n_vectors`
/// (rounded down to the largest power of 2 the device supports).
/// Does not yet enable delivery — the caller writes the message
/// address/data via `activate_msi` then flips the enable bit with
/// `enable`.
///
/// Cap-gated.
pub fn enable_msi(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    n_requested: u16,
) -> Result<MsiConfig, MsiError> {
    cap.check_live()?;
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Err(MsiError::NotPcie),
    };
    // SAFETY: bounded cap-list walk.
    let cap_off = unsafe { pci_cap::find_cap(device, MSI_CAP_ID) }
        .map_err(|_| MsiError::NotPcie)?
        .ok_or(MsiError::CapabilityNotFound)?;

    // SAFETY: cap_off + 2 < 0x100 by spec.
    let msg_ctrl = unsafe { cfg_read16(cfg_phys, cap_off + 2) };
    let mmc = ((msg_ctrl >> 1) & 0x7) as u8; // bits 3:1
    let is_64bit = (msg_ctrl & (1 << 7)) != 0;
    let per_vec = (msg_ctrl & (1 << 8)) != 0;

    if n_requested == 0 || n_requested > (1u16 << mmc) {
        return Err(MsiError::TooManyVectors);
    }
    // Round down to the largest power of 2 ≤ n_requested ≤ MMC.
    let mme_log2 = (15 - n_requested.leading_zeros() as u8).min(mmc);

    Ok(MsiConfig {
        cap_offset: cap_off,
        is_64bit,
        per_vec_mask: per_vec,
        mmc_log2: mmc,
        mme_log2,
        cfg_phys,
        device: *device,
    })
}

/// Interrupt-remapping slot of a function's MSI block. MSI-X entries use
/// their table index (at most 2047), so the two never share entries.
#[cfg(target_arch = "x86_64")]
pub const IR_MSI_SLOT: u32 = 0x1_0000;

/// The interrupt-remapping source of `device`'s MSI / MSI-X: its requester
/// ID, validated exactly for a PCIe function or one on bus 0 (a root
/// complex integrated device), by bus for a conventional PCI function
/// behind a bridge, which may use an alias on its bus (Linux
/// `set_msi_sid`). `None` for a non-PCI device.
#[cfg(target_arch = "x86_64")]
pub fn ir_source(device: &BusDevice) -> Option<narf_interrupts::x86_64::remap::IrSource> {
    let BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    Some(narf_interrupts::x86_64::remap::IrSource::Pci {
        segment: addr.segment,
        rid: crate::pci::requester_id(device)?,
        exact: addr.bus == 0 || crate::pci_link::is_pcie(device),
    })
}

/// Pack a function's interrupt-remapping key and `slot` (an MSI-X table
/// index, or [`IR_MSI_SLOT`] + n for vector n of an MSI block) into a
/// retarget cookie.
#[cfg(target_arch = "x86_64")]
pub(crate) fn ir_cookie(source: narf_interrupts::x86_64::remap::IrSource, slot: u32) -> u64 {
    match source {
        narf_interrupts::x86_64::remap::IrSource::Pci {
            segment,
            rid,
            exact,
        } => {
            (u64::from(slot >= IR_MSI_SLOT) << 49)
                | (u64::from(exact) << 48)
                | (u64::from(segment) << 32)
                | (u64::from(rid) << 16)
                | u64::from(slot as u16)
        }
        _ => u64::MAX,
    }
}

/// The MSI / MSI-X chip's `irq_set_affinity` under interrupt remapping
/// (Linux `intel_ir_set_affinity` / `amd_ir_set_affinity`): only the
/// remapping entry moves, the device's message stays, so each vector of a
/// multi-message MSI block moves on its own. `cookie` is [`ir_cookie`].
#[cfg(target_arch = "x86_64")]
pub(crate) fn ir_retarget(cookie: u64, vector: u8, cpu: usize) -> bool {
    let Some(apic) = narf_interrupts::apic_id_of_cpu(cpu) else {
        return false;
    };
    let source = narf_interrupts::x86_64::remap::IrSource::Pci {
        segment: (cookie >> 32) as u16,
        rid: (cookie >> 16) as u16,
        exact: cookie & (1 << 48) != 0,
    };
    let slot = u32::from(cookie as u16)
        + if cookie & (1 << 49) != 0 {
            IR_MSI_SLOT
        } else {
            0
        };
    narf_interrupts::x86_64::remap::retarget(source, slot, apic, vector).is_ok()
}

/// Plain MSI's `irq_set_affinity` without remapping (Linux
/// `msi_set_affinity` with the vector unchanged): the function's Message
/// Address names `cpu`'s APIC. Only for a single-message function, whose
/// address no other vector shares. `cookie` is the ECAM VA of the Message
/// Address register.
#[cfg(target_arch = "x86_64")]
fn msi_retarget(cookie: u64, _vector: u8, cpu: usize) -> bool {
    let Some(apic) = narf_interrupts::apic_id_of_cpu(cpu) else {
        return false;
    };
    // An xAPIC MSI address carries an 8-bit destination.
    if apic > 0xFF {
        return false;
    }
    let (addr, _) = msi_message(apic, 0);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `activate_one` registered the ECAM VA of this function's
    // 4-byte-aligned Message Address register, which stays mapped; one
    // aligned store, so the device never sees half an address.
    unsafe { core::ptr::write_volatile(cookie as *mut u32, addr as u32) };
    compiler_fence(Ordering::SeqCst);
    true
}

/// Write `cfg`'s Message Address / Data pair.
///
/// # Safety
/// Caller owns the device's cfg-space exclusively for the call.
unsafe fn write_message(cfg: &MsiConfig, addr: u64, data: u32) -> Result<(), MsiError> {
    let addr_lo = addr as u32;
    let addr_hi = (addr >> 32) as u32;
    if !cfg.is_64bit && addr_hi != 0 {
        return Err(MsiError::Unsupported);
    }
    // SAFETY: cap_offset is < 0x100 by construction; offsets +4 ..
    // +0xC inclusive stay in the type-0 header.
    unsafe {
        cfg_write32(cfg.cfg_phys, cfg.cap_offset + 4, addr_lo);
        if cfg.is_64bit {
            cfg_write32(cfg.cfg_phys, cfg.cap_offset + 8, addr_hi);
            cfg_write16(cfg.cfg_phys, cfg.cap_offset + 0xC, data as u16);
        } else {
            // 32-bit MSI: data sits at +8. The high address word
            // doesn't exist on this cap.
            cfg_write16(cfg.cfg_phys, cfg.cap_offset + 8, data as u16);
        }
    }
    Ok(())
}

/// The MSI chip's activation of vector `i` of `cfg`'s block (`base_irq` +
/// `i`) for logical CPU `cpu`: write what delivers it there and return its
/// `irq_set_affinity` hook.
///
/// x86_64 with interrupt remapping: vector 0 writes the block's message and
/// its remapping entries (`compose_msi`), each vector then aims its own
/// entry, which moves on its own later (`intel_ir_set_affinity` /
/// `amd_ir_set_affinity`). Without remapping the message names the CPU
/// (8-bit destination); a single-message function moves by rewriting its
/// address, a multi-message block cannot move (its vectors share it).
/// aarch64: MAPTI of the vector's event on the CPU's collection (the
/// doorbell message is written with vector 0); MOVI moves it.
///
/// # Safety
/// Caller owns the device's cfg-space exclusively for the call.
unsafe fn activate_one(
    cfg: &MsiConfig,
    i: u32,
    cpu: usize,
    base_irq: u8,
    masked: bool,
) -> Result<Option<narf_interrupts::affinity::Retarget>, MsiError> {
    let count = u32::from(cfg.vectors_enabled()).clamp(1, 32);
    let vector = base_irq
        .checked_add(i as u8)
        .ok_or(MsiError::TooManyVectors)?;
    if masked && cfg.per_vec_mask {
        msi_maskbit(u64::from(vector), true);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let apic = narf_interrupts::msi_target_apic_id(cpu);
        let ir = ir_source(&cfg.device).filter(|_| narf_interrupts::x86_64::remap::enabled());
        if let Some(source) = ir {
            if i == 0 {
                let (addr, data) = narf_interrupts::x86_64::remap::compose_msi(
                    source,
                    IR_MSI_SLOT,
                    count,
                    apic,
                    base_irq,
                )
                .map_err(|_| MsiError::Unsupported)?;
                // SAFETY: forwarded.
                unsafe { write_message(cfg, addr, data)? };
            } else if !ir_retarget(ir_cookie(source, IR_MSI_SLOT + i), vector, cpu) {
                return Err(MsiError::Unsupported);
            }
            return Ok(Some(narf_interrupts::affinity::Retarget {
                kind: "PCI-MSI",
                retarget: ir_retarget,
                cookie: ir_cookie(source, IR_MSI_SLOT + i),
            }));
        }
        if apic > 0xFF {
            return Err(MsiError::Unsupported);
        }
        if i == 0 {
            let (addr, data) = msi_message(apic, base_irq);
            // SAFETY: forwarded.
            unsafe { write_message(cfg, addr, data)? };
        }
        // The vectors of a multi-message block share one address.
        if count != 1 {
            return Ok(None);
        }
        Ok(
            crate::ecam::ptr_for(cfg.cfg_phys, cfg.cap_offset + 4).map(|va| {
                narf_interrupts::affinity::Retarget {
                    kind: "PCI-MSI",
                    retarget: msi_retarget,
                    cookie: va as u64,
                }
            }),
        )
    }
    #[cfg(target_arch = "aarch64")]
    {
        use narf_interrupts::aarch64::its;
        let _ = count;
        let rid = crate::pci::requester_id(&cfg.device).ok_or(MsiError::NotPcie)?;
        let segment = match cfg.device.kind {
            BusKind::Pcie { addr, .. } => addr.segment,
            _ => 0,
        };
        let device_id = its::pci_device_id(segment, rid).ok_or(MsiError::Unsupported)?;
        let event_id = u32::from(vector);
        // SAFETY: ITS initialised at boot; the device is ours.
        unsafe { its::map_event(device_id, event_id, its::lpi_for_vector(vector), cpu) }
            .map_err(|_| MsiError::Unsupported)?;
        if i == 0 {
            let (addr, data) = msi_message(0, base_irq);
            // SAFETY: forwarded.
            unsafe { write_message(cfg, addr, data)? };
        }
        Ok(Some(narf_interrupts::affinity::Retarget {
            kind: "PCI-MSI",
            retarget: crate::msix::msix_retarget,
            cookie: (u64::from(device_id) << 32) | u64::from(event_id),
        }))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (count, cpu, vector);
        Err(MsiError::Unsupported)
    }
}

/// `msi_domain_alloc_irqs` + `request_irq` for `cfg`'s block: vectors
/// `base_irq .. base_irq + vectors_enabled()` are set up in the interrupt
/// core for this function (its NUMA node and the optional per-vector
/// affinity, `affinity[i]`), the core chooses each one's CPU
/// (`irq_startup`, see [`narf_interrupts::affinity`]) and the message is
/// written for it ([`activate_one`]). The second and later vectors of a
/// multi-message block without interrupt remapping share the first one's
/// address, so they are delivered to its CPU and cannot move (Linux grants
/// x86 multi-message MSI only with remapping). Returns the message address.
///
/// A function behind a VMD bridge gets the bridge-entry message: legacy
/// MSI has a single address/data pair, so all of the device's vectors
/// collapse onto the one assigned bridge entry, and they cannot move.
///
/// Does not flip MSI Enable; see [`enable`].
///
/// # Safety
/// Caller owns the device's cfg-space exclusively for the call.
pub unsafe fn activate_msi(
    cfg: &mut MsiConfig,
    base_irq: u8,
    affinity: Option<&[narf_interrupts::affinity::IrqAffinityDesc]>,
) -> Result<u64, MsiError> {
    use narf_interrupts::affinity::{self, AffinityError, Startup};
    if let Some(domain) = crate::vmd_domain::domain_for_device(&cfg.device) {
        let entry = crate::vmd_irq::assign_child_vector(
            domain.segment,
            cfg.device.id.class,
            cfg.device.addr,
            0,
            base_irq,
        )
        .ok_or(MsiError::Unsupported)?;
        let (addr, data) = crate::vmd_irq::remap_message(entry);
        // SAFETY: forwarded.
        unsafe { write_message(cfg, addr, data)? };
        return Ok(addr);
    }
    if cfg.per_vec_mask {
        register_maskbits(cfg, base_irq);
    }
    let count = u32::from(cfg.vectors_enabled()).clamp(1, 32);
    let node = crate::numa::dev_to_node(&cfg.device);
    let mut first_cpu = None;
    for i in 0..count {
        let vector = base_irq
            .checked_add(i as u8)
            .ok_or(MsiError::TooManyVectors)?;
        let aff = affinity.and_then(|a| a.get(i as usize));
        affinity::irq_domain_alloc_desc(vector, node, aff).map_err(|_| MsiError::Unsupported)?;
        publish_msi_chip(&cfg.device, "PCI-MSI", vector, u64::from(i));
        #[cfg(target_arch = "x86_64")]
        {
            let remapped =
                ir_source(&cfg.device).is_some() && narf_interrupts::x86_64::remap::enabled();
            if i > 0 && !remapped {
                affinity::irq_startup_fixed(vector, first_cpu.unwrap_or(0));
                continue;
            }
        }
        let mut failed = None;
        let cfg_ref: &MsiConfig = cfg;
        let started = affinity::irq_startup(vector, &mut |cpu, masked| {
            // SAFETY: forwarded; the descriptor lock serializes writers.
            unsafe { activate_one(cfg_ref, i, cpu, base_irq, masked) }.map_err(|e| {
                failed = Some(e);
                AffinityError::Chip
            })
        });
        match started {
            Ok(Startup::Cpu(cpu)) if i == 0 => first_cpu = Some(cpu),
            Ok(_) => {}
            Err(_) => return Err(failed.unwrap_or(MsiError::Unsupported)),
        }
    }
    let _ = first_cpu;
    // SAFETY: cap_offset is < 0x100 by construction; the address words
    // stay in the type-0 header.
    let addr = unsafe {
        let lo = u64::from(cfg_read32(cfg.cfg_phys, cfg.cap_offset + 4));
        let hi = if cfg.is_64bit {
            u64::from(cfg_read32(cfg.cfg_phys, cfg.cap_offset + 8))
        } else {
            0
        };
        hi << 32 | lo
    };
    Ok(addr)
}

/// Program an explicit MSI message (address + data) into the
/// function's capability, for a host-bridge-internal MSI
/// controller whose message is not the arch doorbell
/// (`brcmstb::compose_msi_msg`, Linux `irq_compose_msi_msg` +
/// `pci_msi_write_msg`). Does not flip MSI Enable; see [`enable`].
///
/// # Safety
/// Caller owns the device's cfg-space exclusively for the call,
/// and `addr`/`data` name a live MSI controller vector whose
/// handler is installed before the endpoint is enabled.
pub unsafe fn program_msi_message(
    cfg: &mut MsiConfig,
    addr: u64,
    data: u32,
) -> Result<(), MsiError> {
    if !cfg.is_64bit && (addr >> 32) != 0 {
        return Err(MsiError::Unsupported);
    }
    // SAFETY: cap_offset is < 0x100 by construction; offsets stay
    // in the type-0 header, as in `write_message`.
    unsafe {
        cfg_write32(cfg.cfg_phys, cfg.cap_offset + 4, addr as u32);
        if cfg.is_64bit {
            cfg_write32(cfg.cfg_phys, cfg.cap_offset + 8, (addr >> 32) as u32);
            cfg_write16(cfg.cfg_phys, cfg.cap_offset + 0xC, data as u16);
        } else {
            cfg_write16(cfg.cfg_phys, cfg.cap_offset + 8, data as u16);
        }
    }
    Ok(())
}

/// The per-device MSI domain's chip and MSI index of `vector`, for
/// `/sys/kernel/irq/<n>` and `/proc/interrupts` (Linux
/// `msi_create_device_irq_domain` names the chip `PCI-MSI-<pci_name>` /
/// `PCI-MSIX-<pci_name>`; `pci_msi_domain_set_desc`: `hwirq = msi_index`).
pub(crate) fn publish_msi_chip(device: &BusDevice, domain: &str, vector: u8, index: u64) {
    if let crate::addr::BusAddr::Pcie(a) = device.addr {
        narf_interrupts::irq_desc::set_msi_chip(vector, domain, &alloc::format!("{a:?}"), index);
    }
}

/// The Mask Bits register behind one vector (Linux `msi_desc::pci`).
#[derive(Clone, Copy)]
struct Maskbit {
    /// Configuration address of the register (`mask_pos`), 0 for none.
    reg: u64,
    /// The function's first vector. The vector's bit counts from it.
    first: u8,
    /// `msi_mask`: what the register holds, kept with the first vector only.
    mask: u32,
}

/// By vector. The lock is `dev->msi_lock`, one for all functions: the vectors
/// of a multi-message function share the register, and each may be masked at
/// another CPU.
static MASKBITS: narf_lib::sync::IrqSafeSpinLock<[Maskbit; 256]> =
    narf_lib::sync::IrqSafeSpinLock::new(
        [Maskbit {
            reg: 0,
            first: 0,
            mask: 0,
        }; 256],
    );

/// Register the per-vector mask of every vector `cfg` delivers, which are the
/// ones from `base_irq` on, for whoever masks a line at its source (Linux
/// `pci_msi_mask_irq`).
/// They start unmasked, as `irq_startup` leaves them.
fn register_maskbits(cfg: &MsiConfig, base_irq: u8) {
    let mask_off = cfg.cap_offset + if cfg.is_64bit { 0x10 } else { 0x0C };
    let reg = cfg.cfg_phys.raw() + mask_off;
    let count = cfg.vectors_enabled().min(32);
    {
        let mut maskbits = MASKBITS.lock();
        // Vectors that the function had before are not its own any more.
        for old in maskbits.iter_mut().filter(|m| m.reg == reg) {
            old.reg = 0;
        }
        // SAFETY: `per_vec_mask` was read from the function's Message Control,
        // so its capability has the register.
        let mask = unsafe { cfg_read32(cfg.cfg_phys, mask_off) };
        maskbits[usize::from(base_irq)].mask = mask & !(u32::MAX >> (32 - count));
        for vector in (base_irq..=u8::MAX).take(usize::from(count)) {
            let maskbit = &mut maskbits[usize::from(vector)];
            maskbit.reg = reg;
            maskbit.first = base_irq;
        }
        write_maskbits(&maskbits, base_irq);
    }
    for vector in (base_irq..=u8::MAX).take(usize::from(count)) {
        narf_interrupts::dispatch::set_hw_mask(
            vector,
            narf_interrupts::dispatch::HwMask {
                kind: "msi-maskbit",
                mask: msi_maskbit,
                cookie: u64::from(vector),
            },
        );
    }
}

/// Write the Mask Bits register of the function whose first vector is `first`.
fn write_maskbits(maskbits: &[Maskbit; 256], first: u8) {
    let Maskbit { reg, mask, .. } = maskbits[usize::from(first)];
    // SAFETY: `register_maskbits` recorded this function's Mask Bits register.
    unsafe { cfg_write32(PhysAddr::new(reg), 0, mask) };
}

/// [`narf_interrupts::dispatch::HwMask`] for one MSI vector, Linux
/// `pci_msi_update_mask`: set or clear its bit in the function's Mask Bits
/// register. `cookie` is the vector. The register is never read back: another
/// vector's bit could be on its way there, and a function without power reads
/// as all ones.
fn msi_maskbit(cookie: u64, masked: bool) {
    let vector = cookie as u8;
    let mut maskbits = MASKBITS.lock();
    let Maskbit { reg, first, .. } = maskbits[usize::from(vector)];
    if reg == 0 {
        return;
    }
    let bit = 1u32 << (vector - first);
    let mask = &mut maskbits[usize::from(first)].mask;
    if masked {
        *mask |= bit;
    } else {
        *mask &= !bit;
    }
    write_maskbits(&maskbits, first);
}

/// Flip the MSI Enable bit (Message Control bit 0). Also writes the
/// negotiated Multi-Message Enable field (bits 6:4) so the device
/// knows how many vectors we actually granted.
///
/// # Safety
/// Caller owns the device's cfg-space exclusively.
pub unsafe fn enable(cfg: &MsiConfig) -> Result<(), MsiError> {
    // SAFETY: cap window.
    let mc = unsafe { cfg_read16(cfg.cfg_phys, cfg.cap_offset + 2) };
    let new = (mc & !(0x7 << 4)) | ((cfg.mme_log2 as u16) << 4) | 1; // Enable
                                                                     // SAFETY: same.
    unsafe {
        cfg_write16(cfg.cfg_phys, cfg.cap_offset + 2, new);
    }
    Ok(())
}

/// Clear the MSI Enable bit, leaving the programmed message and
/// Multi-Message Enable in place. Linux `ath11k_pci_msi_disable`
/// does this after allocating vectors and re-enables at power-up.
///
/// # Safety
/// Caller owns the device's cfg-space exclusively.
pub unsafe fn disable(cfg: &MsiConfig) -> Result<(), MsiError> {
    // SAFETY: cap window.
    let mc = unsafe { cfg_read16(cfg.cfg_phys, cfg.cap_offset + 2) };
    // SAFETY: same.
    unsafe {
        cfg_write16(cfg.cfg_phys, cfg.cap_offset + 2, mc & !1);
    }
    Ok(())
}

/// Compute (msi_addr, msg_data) for the configured arch. Mirrors the
/// helper in `msix.rs` so MSI / MSI-X share the same MSI message
/// math; the only divergence is whether the message lives in
/// cfg-space (MSI) or a BAR-mapped table (MSI-X).
#[inline]
fn msi_message(target: u32, base_irq: u8) -> (u64, u32) {
    #[cfg(target_arch = "x86_64")]
    {
        let addr = 0xFEE0_0000u64 | ((target as u64 & 0xFF) << 12);
        (addr, base_irq as u32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = target;
        (
            narf_interrupts::aarch64::its::doorbell_pa(),
            base_irq as u32,
        )
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (target, base_irq);
        (0, 0)
    }
}

/// The MSI capability state `pci_save_state` keeps for a function
/// (Linux `drivers/pci/msi/msi.c` `__pci_restore_msi_state`): Message
/// Control, address, data and, when per-vector masking exists, the mask.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SavedMsi {
    cap_offset: u64,
    control: u16,
    addr_lo: u32,
    addr_hi: u32,
    data: u16,
    mask: Option<u32>,
}

impl SavedMsi {
    /// Message Control bit 0.
    pub fn enabled(&self) -> bool {
        self.control & 1 != 0
    }
}

fn msi_layout(device: &BusDevice) -> Result<(PhysAddr, u64), MsiError> {
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Err(MsiError::NotPcie),
    };
    // SAFETY: bounded cap-list walk.
    let cap_off = unsafe { pci_cap::find_cap(device, MSI_CAP_ID) }
        .map_err(|_| MsiError::NotPcie)?
        .ok_or(MsiError::CapabilityNotFound)?;
    Ok((cfg_phys, cap_off))
}

/// Field offsets after Message Control: (data, mask) for the 32/64-bit
/// address variants.
fn msi_offsets(control: u16) -> (u64, u64) {
    if control & (1 << 7) != 0 {
        (0xC, 0x10)
    } else {
        (0x8, 0xC)
    }
}

fn read_msi(cfg: PhysAddr, cap_off: u64) -> SavedMsi {
    // SAFETY: every offset stays inside the MSI capability, which lies in
    // the type-0 header's capability area (< 0x100).
    unsafe {
        let control = cfg_read16(cfg, cap_off + 2);
        let (data_off, mask_off) = msi_offsets(control);
        SavedMsi {
            cap_offset: cap_off,
            control,
            addr_lo: cfg_read32(cfg, cap_off + 4),
            addr_hi: if control & (1 << 7) != 0 {
                cfg_read32(cfg, cap_off + 8)
            } else {
                0
            },
            data: cfg_read16(cfg, cap_off + data_off),
            mask: (control & (1 << 8) != 0).then(|| cfg_read32(cfg, cap_off + mask_off)),
        }
    }
}

/// `pci_save_state`'s MSI half: snapshot the function's MSI capability.
/// Cap-gated.
pub fn save_msi(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<SavedMsi, MsiError> {
    cap.check_live()?;
    let (cfg, cap_off) = msi_layout(device)?;
    let saved = read_msi(cfg, cap_off);
    if saved.control == u16::MAX {
        return Err(MsiError::NotPcie);
    }
    Ok(saved)
}

/// `pci_restore_state` -> `__pci_restore_msi_state`: MSI enable off,
/// address/data and the per-vector mask rewritten, then Message Control
/// (Multi-Message Enable and Enable) last; the capability is read back
/// and must equal the snapshot, but for the mask of a function whose vectors
/// are registered here: that is the one they have now, not the one of the
/// snapshot. Cap-gated; the caller owns the function's configuration space and
/// has returned it to D0.
pub fn restore_msi(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    saved: &SavedMsi,
) -> Result<(), MsiError> {
    cap.check_live()?;
    let (cfg, cap_off) = msi_layout(device)?;
    if cap_off != saved.cap_offset {
        return Err(MsiError::CapabilityNotFound);
    }
    let (data_off, mask_off) = msi_offsets(saved.control);
    // Held to the end, so that no vector's mask changes meanwhile.
    let maskbits = MASKBITS.lock();
    let reg = cfg.raw() + cap_off + mask_off;
    let mut saved = *saved;
    let live = maskbits
        .iter()
        .enumerate()
        .find(|(vector, m)| m.reg == reg && usize::from(m.first) == *vector);
    if let (Some(mask), Some((_, live))) = (saved.mask.as_mut(), live) {
        *mask = live.mask;
    }
    // SAFETY: as in `read_msi`; the caller owns configuration space.
    unsafe {
        let current = cfg_read16(cfg, cap_off + 2);
        cfg_write16(cfg, cap_off + 2, current & !1);
        cfg_write32(cfg, cap_off + 4, saved.addr_lo);
        if saved.control & (1 << 7) != 0 {
            cfg_write32(cfg, cap_off + 8, saved.addr_hi);
        }
        cfg_write16(cfg, cap_off + data_off, saved.data);
        if let Some(mask) = saved.mask {
            cfg_write32(cfg, cap_off + mask_off, mask);
        }
        let control = (current & !(1 | 0x7 << 4)) | (saved.control & (1 | 0x7 << 4));
        cfg_write16(cfg, cap_off + 2, control);
    }
    if read_msi(cfg, cap_off) != saved {
        return Err(MsiError::Unsupported);
    }
    Ok(())
}

// ── helpers ─────────────────────────────────────────────────────────

#[inline]
unsafe fn cfg_read16(cfg: PhysAddr, off: u64) -> u16 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is readable + 2-byte aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u16),
            None => u16::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_write16(cfg: PhysAddr, off: u64, value: u16) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is writable + 2-byte aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u16, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
unsafe fn cfg_write32(cfg: PhysAddr, off: u64, value: u32) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is writable + 4-byte aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u32, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is readable + 4-byte aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u32),
            None => u32::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[cfg(feature = "kernel-test")]
#[path = "msi_tests.rs"]
mod tests;
