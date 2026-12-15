// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MSI-X vector allocation + programming path for PCIe devices.
//!
//! Spec: `bus/specification/spec.md` §3 + §5. Stage 3 landed the
//! discovery + enable surface (cap walk + table-size sniff). Stage 4
//! grows that into actual LAPIC-directed delivery on x86_64:
//! `activate_vector` does the BAR-mapped table write (msg_addr +
//! msg_data + vector_control), and `enable` flips the
//! Message-Control "MSI-X enable" bit so the device starts using the
//! programmed entries.
//!
//! On aarch64 the same `activate_vector` API emits a
//! GIC ITS doorbell (`GITS_TRANSLATER` address + EventID) after mapping
//! the event to the chosen CPU's collection.
//!
//! Drivers never choose the CPU: `activate_vector` hands the vector to
//! the interrupt core (`narf_interrupts::affinity::irq_startup`), which
//! places it as Linux's MSI domain activation does.
//!
//! Cap-gating: `enable_msix` takes the `Cap<BusDevice, Write>` the
//! caller got from `claim_device_cap`. The `MsixTable` is `!Copy`; the
//! `&mut self` on `alloc_vector` is the type-level one-writer gate —
//! two drivers can't race on the same table because only one holds
//! ownership of the handle.

use core::fmt;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_capabilities::{Cap, CapError, Write};
use narf_memory::PhysAddr;

use crate::bar::{map_bar_control, BarError, MmioRegion};
use crate::device::{BusDevice, BusKind};
use crate::registry::BusDeviceCap;

/// PCI Express capability-list ID for MSI-X. Per PCIe spec §7.7.2.
pub const MSIX_CAP_ID: u8 = 0x11;

/// A reserved MSI-X vector.
///
/// Stage 3 stores placeholder `address` / `data` fields — real
/// LAPIC-directed-MSI on x86_64 and GIC ITS doorbell on aarch64 land
/// when `interrupts/` grows the vector allocator (Stage 4). The
/// `vector` slot index is however authoritative: once handed out, it
/// stays reserved for the lifetime of the owning `MsixTable`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct MsixVector {
    /// Index into the device's MSI-X table (0..N-1).
    pub vector: u16,
    /// MSI address the device writes to raise the IRQ. Stage-3 stub
    /// value; Stage-4 populates with the real LAPIC / GIC-ITS address.
    pub address: u64,
    /// MSI data payload. Stage-3 stub; Stage-4 populates with the real
    /// vector number / EventID.
    pub data: u32,
}

impl fmt::Debug for MsixVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MsixVector")
            .field("vector", &self.vector)
            .field("address", &format_args!("{:#x}", self.address))
            .field("data", &format_args!("{:#x}", self.data))
            .finish()
    }
}

/// Errors that can surface while enabling MSI-X on a device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsixError {
    /// The device has no MSI-X capability (ID 0x11) in its cap list —
    /// common for legacy-PCI devices and every virtio-mmio transport.
    CapabilityNotFound,
    /// The caller tried to reserve more vectors than the table holds.
    TableOverflow,
    /// MSI-X is not enabled yet — `enable_msix` must run first.
    NotEnabled,
    /// The `Cap<BusDevice, Write>` has been revoked.
    AuthorityRevoked,
    /// Device has no PCIe cfg window (e.g. a virtio-mmio transport);
    /// MSI-X applies only to PCIe devices.
    NotPcie,
    /// `activate_vector` was given a vector index >= the table size.
    VectorOutOfRange,
    /// The BAR named by `MsixTable::bir()` couldn't be mapped (BAR
    /// unimplemented / unprogrammed / out-of-range).
    BarMapFailed,
    /// MSI-X programming is not implemented on this arch (aarch64
    /// stays a stub until the GIC ITS doorbell path lands).
    Unsupported,
}

impl From<CapError> for MsixError {
    fn from(_: CapError) -> Self {
        MsixError::AuthorityRevoked
    }
}

impl From<BarError> for MsixError {
    fn from(_: BarError) -> Self {
        MsixError::BarMapFailed
    }
}

/// [`narf_interrupts::dispatch::HwMask`] for one MSI-X entry: `cookie` is
/// the kernel VA of its Vector Control dword. Bit 0 is the per-entry mask;
/// the rest are reserved and written 0, as `mask_vector` does.
fn msix_entry_mask(cookie: u64, masked: bool) {
    // SAFETY: `activate_vector` registered the VA of a live, retained MSI-X
    // table mapping; a write to Vector Control has no side effect beyond
    // the mask.
    unsafe { narf_arch::mmio::write32(cookie, masked as u32) }
}

/// The MSI-X chip's `irq_set_affinity` for one vector (Linux
/// `msi_set_affinity` / `its_set_affinity`). x86_64: `cookie` is the entry's
/// kernel VA; the message is recomposed for `cpu`'s APIC and written as
/// `__pci_write_msi_msg` writes an MSI-X entry (masked around the write when
/// it was unmasked, then read back). aarch64: `cookie` is `DeviceID << 32 |
/// EventID`; the doorbell message stays, the ITS moves the event (MOVI).
pub(crate) fn msix_retarget(cookie: u64, vector: u8, cpu: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let Some(apic) = narf_interrupts::apic_id_of_cpu(cpu) else {
            return false;
        };
        // An xAPIC MSI address carries an 8-bit destination.
        if apic > 0xFF {
            return false;
        }
        let words = msix_entry_words(apic, vector);
        // SAFETY: `activate_vector` registered the VA of a live, retained
        // table entry; the vector's descriptor lock serializes movers.
        unsafe {
            let ctrl = narf_arch::mmio::read32(cookie + 12);
            let unmasked = ctrl & 1 == 0;
            if unmasked {
                narf_arch::mmio::write32(cookie + 12, ctrl | 1);
            }
            narf_arch::mmio::write32(cookie, words[0]);
            narf_arch::mmio::write32(cookie + 4, words[1]);
            narf_arch::mmio::write32(cookie + 8, words[2]);
            if unmasked {
                narf_arch::mmio::write32(cookie + 12, ctrl);
            }
            let _ = narf_arch::mmio::read32(cookie + 8);
        }
        true
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = vector;
        // SAFETY: activate_vector mapped this device's event.
        unsafe {
            narf_interrupts::aarch64::its::move_event((cookie >> 32) as u32, cookie as u32, cpu)
        }
        .is_ok()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (cookie, vector, cpu);
        false
    }
}

/// Snapshot of a device's MSI-X table after `enable_msix`. Holding
/// this type is the type-level proof that the device had MSI-X
/// discovered and that the caller holds a live authority cap at the
/// point of discovery; `alloc_vector` is the one-writer gate via
/// `&mut self`.
#[derive(Debug)]
pub struct MsixTable {
    /// Index of the BAR that maps the MSI-X table.
    bir: u8,
    /// Byte offset inside the BAR where the table begins.
    table_offset: u32,
    /// Total entries in the table (N, per MSI-X Message Control bits 10..0).
    size: u16,
    /// Next free slot; reservations are monotonic within a table.
    next_free: u16,
    /// Snapshot of the PCIe function the caller claimed. Stored so
    /// vector programming knows which config window to hit.
    cfg_phys: PhysAddr,
    /// BusDevice the table was discovered against. Stored so
    /// `activate_vector` can call `map_bar` without making the caller
    /// thread the device through a second time.
    device: BusDevice,
    /// Offset in cfg-space of the MSI-X capability header. Stage-4
    /// uses this in `enable` to flip the Message-Control "MSI-X
    /// enable" bit (bit 15 at cap_ptr + 2).
    cap_offset: u64,
    /// Mapping of the table BAR, kept from the first `activate_vector`.
    /// Resolving it again would re-size the BAR, and sizing clears the
    /// function's memory decoding for the duration: on a running device
    /// every concurrent register access in that window is lost.
    region: Option<MmioRegion>,
}

/// Saved allocated MSI-X entries and function enable state, retained in RAM.
#[derive(Clone, Debug)]
pub struct MsixSavedState {
    entries: alloc::vec::Vec<[u32; 4]>,
    enabled: bool,
}

impl MsixTable {
    /// Snapshot and mask allocated entries before entering a PCI low power state.
    /// # Safety
    /// Caller has quiesced the device's interrupt sources and owns its table.
    pub unsafe fn save_power_state(&mut self) -> Result<MsixSavedState, MsixError> {
        let enabled = self.is_enabled();
        let mut entries = alloc::vec::Vec::with_capacity(self.next_free as usize);
        if self.next_free != 0 {
            // SAFETY: exclusive live table promised by caller.
            let region = unsafe { self.table_region_shared()? };
            for index in 0..self.next_free {
                let off = u64::from(self.table_offset) + u64::from(index) * 16;
                // SAFETY: allocated entry is inside the validated table BAR.
                entries.push(unsafe {
                    [
                        region.read32(off),
                        region.read32(off + 4),
                        region.read32(off + 8),
                        region.read32(off + 12),
                    ]
                });
            }
        }
        // SAFETY: sources quiesced by caller, snapshot already captured.
        unsafe { self.disable() };
        Ok(MsixSavedState { entries, enabled })
    }
    /// Restore saved message addresses/data before enabling MSI-X delivery.
    /// # Safety
    /// Caller restored BARs in D0 and keeps device interrupt sources masked.
    pub unsafe fn restore_power_state(&mut self, saved: &MsixSavedState) -> Result<(), MsixError> {
        if saved.entries.len() != self.next_free as usize {
            return Err(MsixError::VectorOutOfRange);
        }
        // SAFETY: live restored function owned by caller.
        unsafe { self.disable() };
        if !saved.entries.is_empty() {
            // SAFETY: restored BAR, original mapping remains valid.
            let region = unsafe { self.table_region_shared()? };
            for (index, entry) in saved.entries.iter().enumerate() {
                let off = u64::from(self.table_offset) + index as u64 * 16;
                // SAFETY: allocated, validated entry. Mask before message edits.
                unsafe {
                    region.write32(off + 12, 1);
                    region.write32(off, entry[0]);
                    region.write32(off + 4, entry[1]);
                    region.write32(off + 8, entry[2]);
                    region.write32(off + 12, entry[3]);
                }
            }
        }
        if saved.enabled {
            // SAFETY: all saved messages have been restored before enable.
            unsafe { self.enable()? };
        }
        Ok(())
    }

    /// BAR index the MSI-X table lives in.
    #[inline]
    pub const fn bir(&self) -> u8 {
        self.bir
    }
    /// Byte offset of the table relative to its BAR's base.
    #[inline]
    pub const fn table_offset(&self) -> u32 {
        self.table_offset
    }
    /// Total vector count in the table.
    #[inline]
    pub const fn size(&self) -> u16 {
        self.size
    }
    /// Remaining free vector slots.
    #[inline]
    pub const fn free(&self) -> u16 {
        self.size - self.next_free
    }
    /// Physical address of the owning function's cfg window.
    #[inline]
    pub const fn cfg_phys(&self) -> PhysAddr {
        self.cfg_phys
    }

    /// `true` once the table BAR mapping is retained, i.e. later table
    /// accesses no longer touch the function's Command register.
    #[inline]
    pub const fn table_mapped(&self) -> bool {
        self.region.is_some()
    }

    /// The table BAR mapping, resolved at most once per table.
    ///
    /// # Safety
    /// Caller owns the device's BAR and config space for the call.
    unsafe fn table_region(&mut self) -> Result<MmioRegion, MsixError> {
        if let Some(region) = self.region {
            return Ok(region);
        }
        // SAFETY: forwarded ownership. map_bar_control does the
        // size-detection write/restore against cfg-space.
        let region = unsafe { map_bar_control(&self.device, self.bir)? };
        self.region = Some(region);
        // The bus layer keeps the table reachable for pci_save_state /
        // pci_restore_state (Linux reaches it through dev->msix_base).
        register_live(LiveTable {
            addr: self.device.addr,
            region,
            table_offset: self.table_offset,
            size: self.size,
            cap_offset: self.cap_offset,
        });
        Ok(region)
    }

    /// As `table_region` for `&self` callers: reuses the retained mapping
    /// and only falls back to resolving the BAR before the first
    /// `activate_vector`.
    ///
    /// # Safety
    /// Same as `table_region`.
    unsafe fn table_region_shared(&self) -> Result<MmioRegion, MsixError> {
        match self.region {
            Some(region) => Ok(region),
            // SAFETY: forwarded ownership.
            None => Ok(unsafe { map_bar_control(&self.device, self.bir)? }),
        }
    }

    /// Reserve the next free vector slot.
    ///
    /// Returns `None` when the table is full. The returned
    /// `MsixVector`'s `address` / `data` fields are Stage-3 placeholder
    /// values — Stage-4 `interrupts/` will populate the real LAPIC /
    /// GIC-ITS doorbell address + payload at programming time.
    pub fn alloc_vector(&mut self) -> Option<MsixVector> {
        if self.next_free >= self.size {
            return None;
        }
        let v = self.next_free;
        self.next_free += 1;
        Some(MsixVector {
            vector: v,
            // Stage 3 placeholder: marks "unprogrammed" unambiguously.
            // Stage-4 will replace these with the LAPIC MSI address
            // (`0xfee0_0000 | ...`) or the GIC ITS doorbell as
            // appropriate.
            address: 0,
            data: 0,
        })
    }

    /// Reserve `n` vectors in one shot. All-or-nothing: returns
    /// `Err(TableOverflow)` if the table can't fit them.
    pub fn alloc_block(&mut self, n: u16) -> Result<(), MsixError> {
        if self.free() < n {
            return Err(MsixError::TableOverflow);
        }
        self.next_free += n;
        Ok(())
    }

    /// `msi_domain_alloc_irqs` + `request_irq` for one allocated entry:
    /// interrupt vector `irq_vector` is set up in the interrupt core for
    /// this function (its NUMA node, [`crate::numa::dev_to_node`], and the
    /// optional managed affinity of a multiqueue block,
    /// [`narf_interrupts::group_cpus::irq_create_affinity_masks`]), the core
    /// chooses the CPU (`irq_startup`, see [`narf_interrupts::affinity`])
    /// and entry `vector_idx` is written for it: an x86_64 LAPIC message
    /// (or its remapping entry), an aarch64 ITS event mapped to the CPU's
    /// collection. The entry's mask is registered for the unhandled-IRQ
    /// detector and its `irq_set_affinity` for `/proc/irq` and hotplug.
    ///
    /// A managed vector with no online CPU in its mask is written masked
    /// and started when one comes online. An entry activated again (after
    /// a reset) is written for the CPU it already has. A function behind a
    /// VMD bridge gets the bridge's message instead and cannot be moved
    /// (`vmd_irq_set_affinity` is `-EINVAL`).
    ///
    /// The caller must have `enable_msix`-discovered the table on
    /// `self.device`; `enable()` runs after (the PCIe-recommended order).
    ///
    /// # Safety
    /// - The caller owns the device's BAR for the duration of this call
    ///   (no other writer to the MSI-X table).
    /// - `vector_idx` must have come from `alloc_vector` against `self`,
    ///   otherwise this writes into a slot another driver may claim.
    pub unsafe fn activate_vector(
        &mut self,
        vector_idx: u16,
        irq_vector: u8,
        affinity: Option<&narf_interrupts::affinity::IrqAffinityDesc>,
    ) -> Result<MsixVector, MsixError> {
        if vector_idx >= self.size {
            return Err(MsixError::VectorOutOfRange);
        }
        if crate::vmd_domain::domain_for_device(&self.device).is_some() {
            // SAFETY: forwarded.
            return unsafe { self.write_vmd_entry(vector_idx, irq_vector) };
        }
        let node = crate::numa::dev_to_node(&self.device);
        narf_interrupts::affinity::irq_domain_alloc_desc(irq_vector, node, affinity)
            .map_err(|_| MsixError::Unsupported)?;
        let mut written = None;
        let mut failed = None;
        let started = narf_interrupts::affinity::irq_startup(irq_vector, &mut |cpu, masked| {
            // SAFETY: forwarded; the descriptor lock serializes this with
            // every other writer of the vector's message.
            match unsafe { self.write_entry(vector_idx, cpu, irq_vector, masked) } {
                Ok((v, hook)) => {
                    written = Some(v);
                    Ok(hook)
                }
                Err(e) => {
                    failed = Some(e);
                    Err(narf_interrupts::affinity::AffinityError::Chip)
                }
            }
        });
        match started {
            Ok(_) => written.ok_or(MsixError::Unsupported),
            Err(_) => Err(failed.unwrap_or(MsixError::Unsupported)),
        }
    }

    /// The former driver entry point, kept until every driver activates
    /// through [`Self::activate_vector`]: `target_apic_id` is ignored and
    /// the interrupt core places the vector, unmanaged.
    ///
    /// # Safety
    /// As [`Self::activate_vector`].
    pub unsafe fn program_vector(
        &mut self,
        vector_idx: u16,
        target_apic_id: u32,
        irq_vector: u8,
    ) -> Result<MsixVector, MsixError> {
        let _ = target_apic_id;
        // SAFETY: forwarded caller contract.
        unsafe { self.activate_vector(vector_idx, irq_vector, None) }
    }

    /// The former block entry point, kept until every driver activates
    /// through [`Self::activate_vectors`]: `target_apic_id` is ignored.
    ///
    /// # Safety
    /// As [`Self::activate_vectors`].
    pub unsafe fn program_vector_block(
        &mut self,
        start_idx: u16,
        n_vectors: u16,
        target_apic_id: u32,
        irq_base: u8,
    ) -> Result<alloc::vec::Vec<MsixVector>, MsixError> {
        let _ = target_apic_id;
        // SAFETY: forwarded caller contract.
        unsafe { self.activate_vectors(start_idx, n_vectors, irq_base, None) }
    }
    /// [`Self::activate_vector`] for `n` consecutive entries from
    /// `start_idx`, delivering `irq_base + i`, with `affinity[i]` when
    /// given (one descriptor per entry, as
    /// `irq_create_affinity_masks` returns them).
    ///
    /// # Safety
    /// Same as [`Self::activate_vector`] for every entry.
    pub unsafe fn activate_vectors(
        &mut self,
        start_idx: u16,
        n: u16,
        irq_base: u8,
        affinity: Option<&[narf_interrupts::affinity::IrqAffinityDesc]>,
    ) -> Result<alloc::vec::Vec<MsixVector>, MsixError> {
        if u32::from(start_idx) + u32::from(n) > u32::from(self.size) {
            return Err(MsixError::VectorOutOfRange);
        }
        let mut out = alloc::vec::Vec::with_capacity(usize::from(n));
        for i in 0..n {
            let irq =
                u8::try_from(u16::from(irq_base) + i).map_err(|_| MsixError::VectorOutOfRange)?;
            let aff = affinity.and_then(|a| a.get(usize::from(i)));
            // SAFETY: forwarded; in range by the check above.
            out.push(unsafe { self.activate_vector(start_idx + i, irq, aff) }?);
        }
        Ok(out)
    }

    /// The VMD interposition (issue #933 item 4): a child behind a VMD
    /// bridge is programmed with the bridge-entry message from `vmd_irq`,
    /// not a LAPIC / ITS message of its own — the bridge intercepts the
    /// message and re-issues it through its own MSI-X table. Assigning
    /// here also records the (child vector → bridge entry) mapping the
    /// bridge demux dispatches on, and deliberately skips the ITS
    /// MAPD/MAPTI: translations belong to the bridge's entries, which were
    /// set up when the bridge itself was programmed.
    ///
    /// # Safety
    /// As [`Self::activate_vector`].
    unsafe fn write_vmd_entry(
        &mut self,
        vector_idx: u16,
        irq_vector: u8,
    ) -> Result<MsixVector, MsixError> {
        let domain =
            crate::vmd_domain::domain_for_device(&self.device).ok_or(MsixError::Unsupported)?;
        // SAFETY: caller holds the device exclusively.
        let region = unsafe { self.table_region()? };
        let entry = crate::vmd_irq::assign_child_vector(
            domain.segment,
            self.device.id.class,
            self.device.addr,
            vector_idx,
            irq_vector,
        )
        .ok_or(MsixError::Unsupported)?;
        let words = crate::vmd_irq::remap_entry_words(entry);
        let entry_off = self.table_offset as u64 + (vector_idx as u64) * 16;
        // SAFETY: entry_off bounds as per `write_entry`; the caller owns
        // the table BAR for the call.
        unsafe {
            region.write32(entry_off, words[0]);
            region.write32(entry_off + 4, words[1]);
            region.write32(entry_off + 8, words[2]);
            region.write32(entry_off + 12, words[3]);
        }
        let (addr, data) = crate::vmd_irq::remap_message(entry);
        Ok(MsixVector {
            vector: vector_idx,
            address: addr,
            data,
        })
    }

    /// The MSI-X chip's activation for logical CPU `cpu`
    /// (`msi_domain_activate` → `irq_chip_compose_msi_msg` →
    /// `__pci_write_msi_msg`): write entry `vector_idx`'s message, masked
    /// when `masked`, register its mask, and return its
    /// `irq_set_affinity` hook.
    ///
    /// LAPIC-directed MSI on x86_64 (Intel SDM Vol 3 §10.11.1): address
    /// `0xFEE0_0000 | (apic_id << 12)` (physical, no redirection), data =
    /// vector, edge, Fixed; through interrupt remapping when it is on. The
    /// MSI-X table entry layout (PCIe §6.1.4) is `[msg_addr_lo,
    /// msg_addr_hi, msg_data, vector_control]`; `vector_control` bit 0 is
    /// the per-entry mask. aarch64: MAPD/MAPTI of the (DeviceID, EventID)
    /// → LPI translation on the CPU's collection, then the
    /// `GITS_TRANSLATER` doorbell message.
    ///
    /// # Safety
    /// As [`Self::activate_vector`].
    unsafe fn write_entry(
        &mut self,
        vector_idx: u16,
        cpu: usize,
        irq_vector: u8,
        masked: bool,
    ) -> Result<(MsixVector, Option<narf_interrupts::affinity::Retarget>), MsixError> {
        // SAFETY: caller holds the device exclusively.
        let region = unsafe { self.table_region()? };

        // aarch64-only: register the (DeviceID, EventID) → LPI
        // translation in the GIC ITS before the device fires its
        // first MSI. Without this, a write to GITS_TRANSLATER has
        // no entry and the IRQ is silently dropped.
        #[cfg(target_arch = "aarch64")]
        let its_event = {
            use narf_interrupts::aarch64::its;
            let rid = crate::pci::requester_id(&self.device).ok_or(MsixError::NotPcie)?;
            let segment = match self.device.kind {
                BusKind::Pcie { addr, .. } => addr.segment,
                _ => 0,
            };
            // RID → DeviceID through IORT / DT msi-map (its_pci_msi_prepare).
            let device_id = its::pci_device_id(segment, rid).ok_or(MsixError::Unsupported)?;
            let event_id = irq_vector as u32;
            let lpi = its::lpi_for_vector(irq_vector);
            // SAFETY: ITS is initialised at boot; lpi is bounded by
            // its::NUM_LPIS (a u8 vector); the device is ours.
            unsafe {
                its::map_event(device_id, event_id, lpi, cpu)
                    .map_err(|_| MsixError::Unsupported)?;
            }
            (u64::from(device_id) << 32) | u64::from(event_id)
        };

        // Through interrupt remapping when it is on (the entry's message
        // selects its remapping entry, which names the CPU). Without it an
        // xAPIC MSI address carries an 8-bit destination; a wider APIC ID
        // would silently alias another CPU instead of reaching its target.
        #[cfg(target_arch = "x86_64")]
        let target_apic_id = narf_interrupts::msi_target_apic_id(cpu);
        #[cfg(target_arch = "x86_64")]
        let ir = match crate::msi::ir_source(&self.device) {
            Some(source) if narf_interrupts::x86_64::remap::enabled() => Some(source),
            _ => None,
        };
        #[cfg(target_arch = "x86_64")]
        let (msg_addr, msg_data) = match ir {
            Some(source) => narf_interrupts::x86_64::remap::compose_msi(
                source,
                u32::from(vector_idx),
                1,
                target_apic_id,
                irq_vector,
            )
            .map_err(|_| MsixError::Unsupported)?,
            None if target_apic_id > 0xFF => return Err(MsixError::Unsupported),
            None => msi_message(target_apic_id, irq_vector),
        };
        #[cfg(not(target_arch = "x86_64"))]
        let (msg_addr, msg_data) = msi_message(0, irq_vector);
        let words = [
            msg_addr as u32,
            (msg_addr >> 32) as u32,
            msg_data,
            u32::from(masked),
        ];

        let entry_off = self.table_offset as u64 + (vector_idx as u64) * 16;
        // SAFETY: entry_off + 16 <= bar.size by spec — table_offset
        // is u32-aligned and the table sits inside the BAR; map_bar
        // returned `region.len` as the BAR size.
        unsafe {
            region.write32(entry_off, words[0]);
            region.write32(entry_off + 4, words[1]);
            region.write32(entry_off + 8, words[2]);
            region.write32(entry_off + 12, words[3]);
        }
        // Linux `pci_msi_mask_irq` for this vector: its entry's Vector
        // Control mask bit, for the unhandled-IRQ detector to silence a
        // source nobody claims and for a managed shutdown. The table
        // mapping is retained for the table's life; freeing the vector
        // forgets the registration.
        narf_interrupts::dispatch::set_hw_mask(
            irq_vector,
            narf_interrupts::dispatch::HwMask {
                kind: "msix-entry",
                mask: msix_entry_mask,
                cookie: region.virt + entry_off + 12,
            },
        );
        crate::msi::publish_msi_chip(&self.device, "PCI-MSIX", irq_vector, u64::from(vector_idx));
        // The MSI chip's irq_set_affinity for this vector: x86_64 rewrites
        // the entry's destination (or, remapped, its remapping entry),
        // aarch64 moves the ITS event.
        #[cfg(target_arch = "x86_64")]
        let hook = Some(narf_interrupts::affinity::Retarget {
            kind: "PCI-MSIX",
            retarget: match ir {
                Some(_) => crate::msi::ir_retarget as fn(u64, u8, usize) -> bool,
                None => msix_retarget,
            },
            cookie: match ir {
                Some(source) => crate::msi::ir_cookie(source, u32::from(vector_idx)),
                None => region.virt + entry_off,
            },
        });
        #[cfg(target_arch = "aarch64")]
        let hook = Some(narf_interrupts::affinity::Retarget {
            kind: "PCI-MSIX",
            retarget: msix_retarget,
            cookie: its_event,
        });
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let hook = {
            let _ = cpu;
            None
        };
        Ok((
            MsixVector {
                vector: vector_idx,
                address: msg_addr,
                data: msg_data,
            },
            hook,
        ))
    }

    /// Mask MSI-X entry `idx`. Sets vector_control bit 0 in the
    /// BAR-mapped table; further IRQs for that entry are suppressed
    /// until `unmask_vector` runs.
    ///
    /// # Safety
    /// Caller owns the device exclusively; `idx < self.size`.
    pub unsafe fn mask_vector(&self, idx: u16) -> Result<(), MsixError> {
        if idx >= self.size {
            return Err(MsixError::VectorOutOfRange);
        }
        // SAFETY: caller-owned device; the Device mapping is reused.
        let region = unsafe { self.table_region_shared()? };
        let entry_off = self.table_offset as u64 + (idx as u64) * 16;
        // SAFETY: entry_off + 16 <= bar.size by spec (MsixTable was
        // built from the spec-mandated table size).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            region.write32(entry_off + 12, 1);
        }
        Ok(())
    }

    /// Unmask MSI-X entry `idx` — clears vector_control bit 0.
    ///
    /// # Safety
    /// Same as `mask_vector`.
    pub unsafe fn unmask_vector(&self, idx: u16) -> Result<(), MsixError> {
        if idx >= self.size {
            return Err(MsixError::VectorOutOfRange);
        }
        // SAFETY: caller-owned device.
        let region = unsafe { self.table_region_shared()? };
        let entry_off = self.table_offset as u64 + (idx as u64) * 16;
        // SAFETY: same.
        unsafe {
            region.write32(entry_off + 12, 0);
        }
        Ok(())
    }

    /// Flip the MSI-X capability's "MSI-X enable" bit (Message
    /// Control bit 15). After this returns, programmed entries
    /// actually deliver. PCIe-recommended order: program first, then
    /// enable.
    ///
    /// # Safety
    /// Caller owns the device's cfg-space exclusively.
    pub unsafe fn enable(&mut self) -> Result<(), MsixError> {
        let off = self.cap_offset + 2;
        // SAFETY: cap_offset came from the cap-list walk in
        // `enable_msix` and is < 0x100; same window we read from
        // during discovery.
        // SAFETY: Valid memory or trusted environment
        let mc = unsafe { cfg_read16(self.cfg_phys, off) };
        // SAFETY: same window; setting bit 15 is the documented
        // global-enable.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            cfg_write16(self.cfg_phys, off, (mc | (1 << 15)) & !(1 << 14));
        }
        Ok(())
    }

    /// Function-mask and disable MSI-X before releasing handlers/vectors.
    ///
    /// # Safety
    /// Caller owns the device's config space and has stopped its interrupt
    /// sources. Synchronize in-flight handlers before freeing their state.
    ///
    /// Under interrupt remapping the table's remapping entries stay bound:
    /// suspend paths disable and later re-enable with the entries as
    /// programmed (Linux keeps the IRTEs until the vectors are freed).
    /// Programming an entry again rewrites its remapping entry in place.
    pub unsafe fn disable(&mut self) {
        let off = self.cap_offset + 2;
        // SAFETY: the capability offset was validated during discovery;
        // exclusive config-space ownership is the caller's contract.
        unsafe {
            let mc = cfg_read16(self.cfg_phys, off);
            cfg_write16(self.cfg_phys, off, (mc | (1 << 14)) & !(1 << 15));
            let _ = cfg_read16(self.cfg_phys, off);
        }
    }

    /// `true` once `enable()` has flipped the MSI-X enable bit. Reads
    /// the cap header live so re-enables are reflected.
    pub fn is_enabled(&self) -> bool {
        // SAFETY: cap_offset is the cached value from discovery, which
        // confirmed it lives inside this function's cfg window.
        // SAFETY: Valid memory or trusted environment
        let mc = unsafe { cfg_read16(self.cfg_phys, self.cap_offset + 2) };
        (mc & (1 << 15)) != 0
    }
}

// ── MSI-X state across a power loss ─────────────────────────────────

/// Message Control bits (`include/uapi/linux/pci_regs.h`).
const PCI_MSIX_FLAGS_MASKALL: u16 = 1 << 14;
const PCI_MSIX_FLAGS_ENABLE: u16 = 1 << 15;
/// Vector Control per-entry mask (`PCI_MSIX_ENTRY_CTRL_MASKBIT`).
const PCI_MSIX_ENTRY_CTRL_MASKBIT: u32 = 1;

/// Where a function's live MSI-X table is mapped: what Linux reaches
/// through `dev->msix_base` and the MSI descriptors. Registered by
/// [`MsixTable`] when it first maps its table BAR, dropped with the table.
#[derive(Copy, Clone, Debug)]
struct LiveTable {
    addr: crate::addr::BusAddr,
    region: MmioRegion,
    table_offset: u32,
    size: u16,
    cap_offset: u64,
}

static LIVE_TABLES: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<LiveTable>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn register_live(table: LiveTable) {
    let mut live = LIVE_TABLES.lock();
    live.retain(|t| t.addr != table.addr);
    live.push(table);
}

fn forget_live(addr: crate::addr::BusAddr, virt: Option<u64>) {
    LIVE_TABLES
        .lock()
        .retain(|t| t.addr != addr || virt.is_some_and(|v| v != t.region.virt));
}

fn live_table(addr: crate::addr::BusAddr) -> Option<LiveTable> {
    LIVE_TABLES.lock().iter().find(|t| t.addr == addr).copied()
}

/// One table entry as `__pci_restore_msix_state` writes it back: the
/// message (`entry->msg`) and the Vector Control word
/// (`entry->pci.msix_ctrl`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedMsixEntry {
    pub addr_lo: u32,
    pub addr_hi: u32,
    pub data: u32,
    pub ctrl: u32,
}

/// A function's enabled MSI-X state, captured by [`save_msix`] at
/// `pci_save_state` time. Linux keeps the same values cached in the MSI
/// descriptors (written whenever a message is composed or an entry masked);
/// here the bus layer reads them from the live table it owns a mapping of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedMsix {
    cap_offset: u64,
    entries: alloc::vec::Vec<SavedMsixEntry>,
}

impl SavedMsix {
    /// The saved entries, table order.
    pub fn entries(&self) -> &[SavedMsixEntry] {
        &self.entries
    }
}

fn msix_cap(device: &BusDevice) -> Result<(PhysAddr, u64), MsixError> {
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        BusKind::VirtioMmio { .. } => return Err(MsixError::NotPcie),
    };
    // SAFETY: bounded standard capability-list walk.
    match unsafe { crate::pci_cap::find_cap(device, MSIX_CAP_ID) } {
        Ok(Some(off)) => Ok((cfg_phys, off)),
        _ => Err(MsixError::CapabilityNotFound),
    }
}

/// The MSI-X half of `pci_save_state`: `None` when MSI-X is not enabled
/// (`!dev->msix_enabled`), else every entry of the function's live table.
/// [`MsixError::NotEnabled`] when MSI-X is on but no [`MsixTable`] of this
/// function mapped its table (no driver programmed it). Cap-gated.
pub fn save_msix(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<Option<SavedMsix>, MsixError> {
    cap.check_live()?;
    let (cfg, cap_offset) = msix_cap(device)?;
    // SAFETY: the capability header lies in the function's config window.
    let control = unsafe { cfg_read16(cfg, cap_offset + 2) };
    if control == u16::MAX || control & PCI_MSIX_FLAGS_ENABLE == 0 {
        return Ok(None);
    }
    let table = live_table(device.addr)
        .filter(|t| t.cap_offset == cap_offset)
        .ok_or(MsixError::NotEnabled)?;
    let mut entries = alloc::vec::Vec::with_capacity(usize::from(table.size));
    for i in 0..u64::from(table.size) {
        let off = u64::from(table.table_offset) + i * 16;
        // SAFETY: the entry lies inside the retained table mapping.
        entries.push(unsafe {
            SavedMsixEntry {
                addr_lo: table.region.read32(off),
                addr_hi: table.region.read32(off + 4),
                data: table.region.read32(off + 8),
                ctrl: table.region.read32(off + 12),
            }
        });
    }
    Ok(Some(SavedMsix {
        cap_offset,
        entries,
    }))
}

/// `pci_msix_clear_and_set_ctrl(dev, clear, set)`.
///
/// # Safety
/// `cfg + cap_offset` is the function's MSI-X capability.
unsafe fn msix_clear_and_set_ctrl(cfg: PhysAddr, cap_offset: u64, clear: u16, set: u16) {
    // SAFETY: forwarded.
    unsafe {
        let ctrl = cfg_read16(cfg, cap_offset + 2);
        cfg_write16(cfg, cap_offset + 2, (ctrl & !clear) | set);
    }
}

/// `pci_restore_state` → `pci_restore_msi_state` → `__pci_restore_msix_state`:
/// INTx disabled (`pci_intx_for_msi(dev, 0)`), MSI-X enabled with every
/// vector function-masked, each entry's message rewritten
/// (`__pci_write_msi_msg`: an unmasked entry is masked around the write,
/// then read back) and its Vector Control restored
/// (`pci_msix_write_vector_ctrl`), then the function mask cleared. The
/// caller owns the function's configuration space and has returned it to
/// D0 with its header (BARs, Memory Space) restored.
pub fn restore_msix(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    saved: &SavedMsix,
) -> Result<(), MsixError> {
    cap.check_live()?;
    let (cfg, cap_offset) = msix_cap(device)?;
    if cap_offset != saved.cap_offset {
        return Err(MsixError::CapabilityNotFound);
    }
    let table = live_table(device.addr)
        .filter(|t| t.cap_offset == cap_offset)
        .ok_or(MsixError::NotEnabled)?;
    crate::pci::set_command(cap, device, crate::pci::cmd::INTX_DISABLE)
        .map_err(|_| MsixError::AuthorityRevoked)?;
    // SAFETY: capability found above in this function's config window;
    // the caller owns configuration space.
    unsafe {
        msix_clear_and_set_ctrl(
            cfg,
            cap_offset,
            0,
            PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL,
        );
    }
    for (i, e) in saved
        .entries
        .iter()
        .enumerate()
        .take(usize::from(table.size))
    {
        let off = u64::from(table.table_offset) + i as u64 * 16;
        let unmasked = e.ctrl & PCI_MSIX_ENTRY_CTRL_MASKBIT == 0;
        // SAFETY: the entry lies inside the retained table mapping; the
        // function is masked as a whole while its entries are rewritten.
        unsafe {
            if unmasked {
                table
                    .region
                    .write32(off + 12, e.ctrl | PCI_MSIX_ENTRY_CTRL_MASKBIT);
            }
            table.region.write32(off, e.addr_lo);
            table.region.write32(off + 4, e.addr_hi);
            table.region.write32(off + 8, e.data);
            if unmasked {
                table.region.write32(off + 12, e.ctrl);
            }
            let _ = table.region.read32(off + 8);
            table.region.write32(off + 12, e.ctrl);
        }
    }
    // SAFETY: as above.
    unsafe { msix_clear_and_set_ctrl(cfg, cap_offset, PCI_MSIX_FLAGS_MASKALL, 0) };
    Ok(())
}

/// Register `table_virt` as `device`'s live MSI-X table (fixtures stand in
/// for the BAR mapping a programmed [`MsixTable`] registers).
///
/// # Safety
/// `table_virt` covers `size * 16` bytes from `table_offset` until
/// [`__test_forget_live_table`].
#[cfg(feature = "kernel-test")]
pub unsafe fn __test_register_live_table(
    device: &BusDevice,
    table_virt: u64,
    len: u64,
    table_offset: u32,
    size: u16,
) -> Result<(), MsixError> {
    let (_, cap_offset) = msix_cap(device)?;
    register_live(LiveTable {
        addr: device.addr,
        region: MmioRegion {
            phys: PhysAddr::new(table_virt),
            virt: table_virt,
            len,
            kind: crate::bar::BarKind::Mmio32 {
                prefetchable: false,
            },
        },
        table_offset,
        size,
        cap_offset,
    });
    Ok(())
}

#[cfg(feature = "kernel-test")]
pub fn __test_forget_live_table(device: &BusDevice) {
    forget_live(device.addr, None);
}

impl Drop for MsixTable {
    fn drop(&mut self) {
        if let Some(region) = self.region {
            forget_live(self.device.addr, Some(region.virt));
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "msix_state_tests.rs"]
mod state_tests;

/// Enable MSI-X on a PCIe device.
///
/// Walks the capability list at offset 0x34 looking for ID 0x11
/// (MSI-X), reads its Message Control word to get the table size, and
/// the table offset / BIR from the Table register. The Message-Control
/// "enable" bit (bit 15) is not flipped yet — Stage-3 scope stops at
/// discovery; Stage-4 will do the actual write during per-vector
/// programming, paired with masking bits.
///
/// Cap-gated: `cap.check_live()` is the epoch gate per
/// `capabilities/` §3–§4.
pub fn enable_msix(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<MsixTable, MsixError> {
    cap.check_live()?;

    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        BusKind::VirtioMmio { .. } => return Err(MsixError::NotPcie),
    };

    // SAFETY: caller-checked cap; pci_cap::find_cap walks the
    // standard PCI cap list with a bounded hop count.
    // SAFETY: Valid memory or trusted environment
    let cap_ptr = match unsafe { crate::pci_cap::find_cap(device, MSIX_CAP_ID) } {
        Ok(Some(off)) => off,
        Ok(None)
        | Err(crate::pci_cap::CapError::NoCapList)
        | Err(crate::pci_cap::CapError::NotPcie) => return Err(MsixError::CapabilityNotFound),
    };

    // MSI-X capability layout (PCIe 7.7.2):
    //   +0: Cap ID + Next Cap Ptr
    //   +2: Message Control (u16)        — bits 10..0 = N-1
    //   +4: Table (u32)                  — BIR (low 3) + offset
    //   +8: Pending Bit Array (u32)
    // SAFETY: cap_ptr was returned by find_cap and points at a valid MSI-X
    // capability; cap_ptr+2 (Message Control) lies inside the 256-byte config
    // window at cfg_phys, whose ownership the caller asserted.
    // SAFETY: Valid memory or trusted environment
    let msg_ctrl = unsafe { cfg_read16(cfg_phys, cap_ptr + 2) };
    // SAFETY: cap_ptr+4 (Table BIR/offset dword) is the next field of the same
    // MSI-X capability and likewise lies inside the config window at cfg_phys.
    // SAFETY: Valid memory or trusted environment
    let table = unsafe { cfg_read32(cfg_phys, cap_ptr + 4) };

    let size = ((msg_ctrl & 0x07FF) as u16) + 1;
    let bir = (table & 0x7) as u8;
    let table_offset = table & !0x7;
    Ok(MsixTable {
        bir,
        table_offset,
        size,
        next_free: 0,
        cfg_phys,
        device: *device,
        cap_offset: cap_ptr,
        region: None,
    })
}

/// Test-only helper: build an `MsixTable` from synthetic metadata
/// without walking any live config space. Used by the `smoke_bus_msix`
/// tests to exercise the `alloc_vector` arithmetic without depending
/// on a particular device's capability layout.
#[doc(hidden)]
pub fn __synth_msix_table(size: u16) -> MsixTable {
    use crate::addr::{BusAddr, PcieAddr};
    use crate::device::{BusKind, DeviceId};
    let addr = PcieAddr::new(0, 0, 0, 0);
    MsixTable {
        bir: 0,
        table_offset: 0,
        size,
        next_free: 0,
        cfg_phys: PhysAddr::new(0),
        device: BusDevice {
            addr: BusAddr::Pcie(addr),
            id: DeviceId {
                vendor: 0,
                device: 0,
                class: 0,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: BusKind::Pcie {
                addr,
                cfg_phys: PhysAddr::new(0),
            },
        },
        cap_offset: 0,
        region: None,
    }
}

/// Compute the `(msi_addr, msg_data)` pair for an MSI delivery.
///
/// x86_64: LAPIC-directed MSI per Intel SDM Vol 3 §10.11.1.
/// aarch64: GIC ITS doorbell + EventID. The caller wires the EventID
/// → LPI translation through `narf_interrupts::aarch64::its::map_event`
/// before calling `activate_vector`.
#[inline]
fn msi_message(target: u32, vector_or_event: u8) -> (u64, u32) {
    #[cfg(target_arch = "x86_64")]
    {
        // 0xFEE0_0000 | (apic_id << 12) ; data = vector.
        let addr = 0xFEE0_0000u64 | ((target as u64 & 0xFF) << 12);
        (addr, vector_or_event as u32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        // GIC ITS doorbell PA + EventID.
        let _ = target;
        (
            narf_interrupts::aarch64::its::doorbell_pa(),
            vector_or_event as u32,
        )
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (target, vector_or_event);
        (0, 0)
    }
}

/// Encode one 16-byte MSI-X table entry without performing MMIO.
///
/// Kept public-but-hidden so kernel smokes can validate block programming
/// without rewriting a live device's table behind its active driver.
#[doc(hidden)]
pub fn msix_entry_words(target: u32, vector_or_event: u8) -> [u32; 4] {
    let (address, data) = msi_message(target, vector_or_event);
    [
        address as u32,
        (address >> 32) as u32,
        data,
        0, // vector-control bit 0 clear: unmasked
    ]
}

// ── helpers ─────────────────────────────────────────────────────────

/// Read an aligned 16-bit word out of an identity-mapped PCIe config
/// window.
///
/// # Safety
/// `cfg` + `off` must lie inside the function's 4-KiB cfg window and
/// be 2-byte aligned.
#[inline]
unsafe fn cfg_read16(cfg: PhysAddr, off: u64) -> u16 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller promises the word is readable + aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u16),
            None => u16::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

/// Read an aligned 32-bit word out of an identity-mapped PCIe config
/// window.
///
/// # Safety
/// `cfg` + `off` must lie inside the function's 4-KiB cfg window and
/// be 4-byte aligned.
#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller promises the dword is readable + aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u32),
            None => u32::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

/// Write an aligned 16-bit word into an identity-mapped PCIe config
/// window.
///
/// # Safety
/// `cfg` + `off` must lie inside the function's 4-KiB cfg window and
/// be 2-byte aligned. Caller owns the device exclusively.
#[inline]
unsafe fn cfg_write16(cfg: PhysAddr, off: u64, value: u16) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller promises the slot is writable + aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u16, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(feature = "kernel-test")]
fn msix_power_restore_keeps_message_and_mask_state() -> narf_kernel_test::TestResult {
    use narf_kernel_test::{kt_assert_eq, TestResult};
    let mut cfg = alloc::boxed::Box::new([0u32; 1024]);
    let mut bar = alloc::boxed::Box::new([0u32; 1024]);
    let cfg_phys = PhysAddr::new(cfg.as_ptr() as u64);
    // SAFETY: fixture pages remain live throughout the scoped ECAM override.
    let _mapping =
        unsafe { crate::ecam::__test_windows(&[(cfg_phys, cfg.as_mut_ptr() as *mut u8, 4096)]) };
    let mut table = __synth_msix_table(2);
    table.cfg_phys = cfg_phys;
    table.cap_offset = 0x80;
    table.next_free = 2;
    table.table_offset = 0x20;
    table.region = Some(MmioRegion {
        phys: PhysAddr::new(bar.as_ptr() as u64),
        virt: bar.as_mut_ptr() as u64,
        len: 4096,
        kind: crate::BarKind::Mmio32 {
            prefetchable: false,
        },
    });
    cfg[0x80 / 4] = 0x8001_0011;
    let words = [0xfee12000, 0x12, 0x51, 0, 0xfee34000, 0x34, 0x52, 1];
    bar[8..16].copy_from_slice(&words);
    // SAFETY: exclusive fixture table, no device/IRQ shares its pages.
    let saved = match unsafe { table.save_power_state() } {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("MSI-X save"),
    };
    kt_assert_eq!(cfg[0x80 / 4] >> 30, 1);
    bar[8..16].fill(0);
    cfg[0x80 / 4] = 0x0001_0011;
    // SAFETY: simulated D0, stable BAR mapping and interrupt sources masked.
    if unsafe { table.restore_power_state(&saved) }.is_err() {
        return TestResult::Fail("MSI-X restore");
    }
    kt_assert_eq!(&bar[8..16], &words[..]);
    kt_assert_eq!(cfg[0x80 / 4] >> 30, 2);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "bus/pci-power",
    msix_power_restore_keeps_message_and_mask_state
);
