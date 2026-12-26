// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! Native retained PCIe/TCM/DMA backend and signed board-policy dispatch.
//! Exact host/chip-qualified manifests or trusted platform registrations select
//! verified calibration assets; no board profile is guessed from a PCI DID.
use super::{
    boot::{self, BoardProfile},
    chip::Backplane,
    pcie::{invoke_registers, BrcmfmacDevice, PcieBackplane},
    runtime::{self, Memory},
};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{compiler_fence, AtomicU8, Ordering},
};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
static PROFILES: IrqSafeSpinLock<Vec<BoardProfile>> = IrqSafeSpinLock::new(Vec::new());
static RUNTIME: Mutex<Option<runtime::Runtime<PcieBackplane>>> = Mutex::new(None);
static EVENTS: IrqSafeSpinLock<VecDeque<Vec<u8>>> = IrqSafeSpinLock::new(VecDeque::new());
/// Register exact platform calibration policy before PCI matching runs.
/// This kernel-only entry does not grant firmware access or override chip
/// discovery. Multi-device NVRAM stays gated; Apple OTP chips need a signed selection.
pub fn register_board_profile(profile: BoardProfile) -> bool {
    if super::chip_profile::covered(profile.chip).is_none()
        // OTP chips need an OTP-bound signed selection, not a registration.
        || super::chip_profile::linux_reads_otp(profile.chip)
        || profile.revision_mask == 0
        || profile.pci.vendor != 0x14e4
        || !super::pcie::ALL_DEV_IDS.contains(&profile.pci.device)
    {
        return false;
    }
    let mut profiles = PROFILES.lock();
    if profiles.len() == 16 || profiles.iter().any(|p| p.pci == profile.pci) {
        return false;
    }
    profiles.push(profile);
    true
}
pub(super) fn selected_profile(device: &narf_bus::BusDevice) -> Option<BoardProfile> {
    let id = identity(device);
    PROFILES.lock().iter().copied().find(|p| p.pci == id)
}
fn identity(device: &narf_bus::BusDevice) -> boot::PciIdentity {
    boot::PciIdentity {
        vendor: device.id.vendor,
        device: device.id.device,
        subsystem_vendor: device.id.subsystem_vendor,
        subsystem_device: device.id.subsystem_id,
    }
}
/// Startup is retryable only while no firmware/native DMA attempt has begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProvisionState {
    Parked = 0,
    Starting = 1,
    Ready = 2,
    Failed = 3,
}
/// The published station generation of the retained BCM43602 owner.
pub(super) type PcieGeneration = crate::cyw43439::interface::generation::Generation<
    super::station_transport::Adapter<PcieBackplane>,
>;
struct Bootstrap {
    /// Held across the whole provisioning attempt (boot through station
    /// publication) so removal waits for it and then sees its result.
    parked: Mutex<Option<PcieBackplane>>,
    state: AtomicU8,
    chip: u16,
    revision: u8,
    /// `bus_if->removing`: set by [`remove`]; no later attempt may start.
    removed: core::sync::atomic::AtomicBool,
    generation: IrqSafeSpinLock<Option<Arc<PcieGeneration>>>,
}
/// Interface name of the last published generation, kept for a rebind.
static LAST_NAME: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
static BOOTSTRAP: IrqSafeSpinLock<Option<Arc<Bootstrap>>> = IrqSafeSpinLock::new(None);
struct Attempt<'a>(&'a AtomicU8);
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.0.load(Ordering::Acquire) == ProvisionState::Starting as u8 {
            self.0
                .store(ProvisionState::Failed as u8, Ordering::Release);
        }
    }
}
pub fn provision_state() -> Option<ProvisionState> {
    let owner = BOOTSTRAP.lock().clone()?;
    Some(match owner.state.load(Ordering::Acquire) {
        0 => ProvisionState::Parked,
        1 => ProvisionState::Starting,
        2 => ProvisionState::Ready,
        _ => ProvisionState::Failed,
    })
}
pub(super) async fn drive_scheduled<Step, StepFut, Wait, WaitFut>(
    max_attempts: usize,
    mut state: impl FnMut() -> Option<ProvisionState>,
    mut step: Step,
    mut wait: Wait,
) -> Result<(), &'static str>
where
    Step: FnMut() -> StepFut,
    StepFut: core::future::Future<Output = Result<(), &'static str>>,
    Wait: FnMut() -> WaitFut,
    WaitFut: core::future::Future<Output = ()>,
{
    let mut last_err = "signed BCM43602 board selection unavailable or mismatched";
    for attempt in 0..max_attempts {
        if attempt > 0 {
            wait().await;
        }
        match step().await {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = err;
                if state() != Some(ProvisionState::Parked) {
                    return Err(err);
                }
            }
        }
    }
    Err(last_err)
}
pub(super) fn start(device: &mut BrcmfmacDevice) {
    // BAR mapping and immutable discovery need no board calibration guess.
    // Registry payloads arrive in Stage::Late, after synchronous PCI matching.
    if super::chip_profile::covered(device.chip.id).is_none()
        || device
            .backplane
            .as_ref()
            .is_none_or(|bus| bus.bar2.is_none())
    {
        return;
    }
    let Some(bus) = device.backplane.take() else {
        return;
    };
    let owner = Arc::new(Bootstrap {
        parked: Mutex::new(Some(bus)),
        state: AtomicU8::new(ProvisionState::Parked as u8),
        chip: device.chip.id,
        revision: device.chip.revision,
        removed: core::sync::atomic::AtomicBool::new(false),
        generation: IrqSafeSpinLock::new(None),
    });
    *BOOTSTRAP.lock() = Some(owner);
    narf_scheduler::spawn(async {
        if let Err(reason) = drive_scheduled(120, provision_state, provision, || {
            narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(500_000_000))
        })
        .await
        {
            let _ = writeln!(narf_console::Writer, "brcmfmac: {}", reason);
        }
    });
}
/// Retry newly staged signed provisioning only before a hardware attempt.
/// The exact parked bus remains retained; this never resets/rebuilds an owner.
pub async fn provision() -> Result<(), &'static str> {
    let owner = BOOTSTRAP
        .lock()
        .clone()
        .ok_or("no retained BCM43602 owner")?;
    if narf_net::trusted_net_authority().is_none() {
        return Err("network registration authority unavailable");
    }
    let authority = super::provision::authority().map_err(|_| "firmware authority unavailable")?;
    provision_using(&owner, &authority, super::provision::MANIFEST).await
}
#[inline(never)]
fn provision_using<'a>(
    owner: &'a Bootstrap,
    authority: &'a narf_capabilities::Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read>,
    manifest: &'a str,
) -> core::pin::Pin<
    alloc::boxed::Box<dyn core::future::Future<Output = Result<(), &'static str>> + Send + 'a>,
> {
    // Keep provisioning's poll frame separate from the scheduled retry
    // task even under fat LTO. Cancellation still drops the same guards.
    alloc::boxed::Box::pin(async move {
        provision_checked(owner, authority, manifest, || {
            narf_wireless::reg::db::ensure_domain()
                .map(|_| ())
                .map_err(|_| "signed regulatory policy unavailable")
        })
        .await
    })
}
async fn provision_checked(
    owner: &Bootstrap,
    authority: &narf_capabilities::Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read>,
    manifest: &str,
    policy: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    if owner.state.load(Ordering::Acquire) != ProvisionState::Parked as u8 {
        return Err("BCM43602 provisioning already attempted");
    }
    let mut slot = owner.parked.lock().await;
    if owner.state.load(Ordering::Acquire) != ProvisionState::Parked as u8 {
        return Err("BCM43602 provisioning already attempted");
    }
    if owner.removed.load(Ordering::Acquire) {
        return Err("BCM43602 owner removed");
    }
    let bus = slot.as_ref().ok_or("parked BCM43602 owner unavailable")?;
    let pci = identity(&bus.device);
    let explicit = selected_profile(&bus.device);
    let retained = Reprovision {
        authority: *authority,
        manifest: alloc::string::String::from(manifest),
        explicit,
        chip: owner.chip,
        revision: owner.revision,
    };
    let (assets, selection, nvram) = retained.load(&bus.device)?;
    policy()?;
    assets
        .proof
        .validate()
        .map_err(|_| "BCM43602 provisioning revoked/replaced before boot")?;
    // All provisioning failures above preserve the exact parked bus. From
    // this point cancellation/error is one-shot and the device claim survives.
    owner
        .state
        .store(ProvisionState::Starting as u8, Ordering::Release);
    let _attempt = Attempt(&owner.state);
    let mut bus = slot.take().ok_or("parked BCM43602 owner unavailable")?;
    bus.proof = Some(assets.proof.clone());
    let boot = if let Some(profile) = explicit {
        boot::Cr4::claim(bus, pci, profile)
    } else {
        boot::Cr4::claim_selected(bus, pci, selection.as_ref().unwrap())
    }
    .map_err(|_| "CR4 passive/RAM/identity discovery failed")?;
    let boot = boot
        .boot(&assets.firmware, &nvram)
        .map_err(|_| "CR4 firmware bootstrap failed")?;
    let mut runtime =
        runtime::Runtime::attach(boot).map_err(|_| "common-ring/DMA attachment failed")?;
    runtime
        .enable_data()
        .map_err(|_| "RX buffer posting failed")?;
    let adapter = super::station_transport::Adapter::new(runtime)
        .map_err(|_| "station transport setup failed")?
        .with_reboot(alloc::boxed::Box::new(retained));
    // A function removed and probed again reclaims its retired netdev.
    let name = LAST_NAME
        .lock()
        .and_then(narf_net::iface::rebind_name)
        .unwrap_or_else(|| narf_net::iface::reserve_name("wlan%d"));
    let device = crate::future_heap::build(move || {
        crate::cyw43439::interface::attach_runtime(name, alloc::boxed::Box::new(adapter), &[])
    })
    .await
    .map_err(|_| "BCM43602 station attachment failed")?;
    *LAST_NAME.lock() = Some(name);
    let generation = Arc::new(PcieGeneration::with_publisher(
        device,
        alloc::boxed::Box::new(|name, adapter| {
            alloc::boxed::Box::pin(crate::cyw43439::interface::attach_runtime(
                name,
                alloc::boxed::Box::new(adapter),
                &[],
            ))
        }),
    ));
    *owner.generation.lock() = Some(generation.clone());
    // brcmf_fw_crashed -> brcmf_pcie_reset, as a supervised generation swap.
    narf_scheduler::spawn(crate::future_heap::build(move || generation.supervise()));
    owner
        .state
        .store(ProvisionState::Ready as u8, Ordering::Release);
    // The parked slot stays locked until the generation is installed, so a
    // concurrent `remove` tears down exactly this published shell.
    drop(slot);
    Ok(())
}
/// System resume for the published BCM43602 generation, if any: hot
/// D0_INFORM resume or, when the dongle lost power, the cold-resume
/// generation swap (`Generation::resume`). `None` when no generation exists.
pub(super) async fn resume() -> Option<Result<(), crate::cyw43439::runtime::Error>> {
    let generation = BOOTSTRAP
        .lock()
        .clone()
        .and_then(|owner| owner.generation.lock().clone())?;
    Some(generation.resume().await)
}
/// Retained signed firmware/NVRAM selection authority of the owner. Every
/// (re)boot re-runs `select_using`/`load_using` (or the explicit board's
/// `trusted_assets_using`), so a revoked or replaced asset refuses the
/// reboot instead of reusing stale bytes.
struct Reprovision {
    authority: narf_capabilities::Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read>,
    manifest: alloc::string::String,
    explicit: Option<BoardProfile>,
    chip: u16,
    revision: u8,
}
impl Reprovision {
    fn load(
        &self,
        device: &narf_bus::BusDevice,
    ) -> Result<
        (
            super::provision::Assets,
            Option<super::provision::Selection>,
            Vec<u8>,
        ),
        &'static str,
    > {
        let authority = &self.authority;
        let selection = if self.explicit.is_none() {
            let host = narf_drivers_sdio::pio::HostIdentity {
                address: device.addr,
                id: device.id,
            };
            Some(
                super::provision::select_using(
                    authority,
                    &self.manifest,
                    if self.chip == super::chip_profile::BRCM_CC_43602 {
                        super::provision::Family::Pcie43602
                    } else {
                        super::provision::Family::PcieFullmac
                    },
                    host,
                    None,
                )
                .map_err(|_| "signed BCM43602 board selection unavailable or mismatched")?,
            )
        } else {
            None
        };
        let assets = if let Some(profile) = self.explicit {
            if profile.chip != self.chip
                || self.revision >= 16
                || profile.revision_mask & (1 << self.revision) == 0
            {
                return Err("explicit BCM43602 chip/revision mismatch");
            }
            super::provision::trusted_assets_using(authority, profile.firmware, profile.nvram)
                .map_err(|_| "board-selected firmware/signed NVRAM unavailable")?
        } else {
            let selection = selection.as_ref().unwrap();
            if !selection.admits_chip(self.chip, self.revision) {
                return Err("BCM43602 discovered chip/revision mismatch");
            }
            selection
                .load_using(authority)
                .map_err(|_| "selected BCM43602 asset signature/key/length/hash mismatch")?
        };
        let nvram =
            boot::pack_nvram(&assets.nvram).map_err(|_| "invalid selected BCM43602 NVRAM")?;
        Ok((assets, selection, nvram))
    }
}
impl super::station_transport::Reboot<PcieBackplane> for Reprovision {
    fn boot(
        &mut self,
        mut bus: PcieBackplane,
    ) -> Result<runtime::Runtime<PcieBackplane>, (runtime::Error, Option<PcieBackplane>)> {
        let pci = identity(&bus.device);
        let (assets, selection, nvram) = match self.load(&bus.device) {
            Ok(loaded) => loaded,
            Err(_) => return Err((runtime::Error::Access, Some(bus))),
        };
        if assets.proof.validate().is_err() {
            return Err((runtime::Error::Access, Some(bus)));
        }
        bus.proof = Some(assets.proof.clone());
        let claimed = match (self.explicit, selection.as_ref()) {
            (Some(profile), _) => boot::Cr4::claim(bus, pci, profile),
            (None, Some(selection)) => boot::Cr4::claim_selected(bus, pci, selection),
            (None, None) => unreachable!("selection exists without an explicit board"),
        };
        let booted = claimed
            .and_then(|cr4| cr4.boot(&assets.firmware, &nvram))
            .map_err(|refused| (refused.error.into(), Some(refused.bus)))?;
        runtime::Runtime::attach(booted).map_err(|error| (error, None))
    }
}
/// Linux v7.2 `pcie.c::brcmf_pcie_remove` for the retained BCM43602 owner:
/// no later provisioning attempt may start, an in-flight attempt is waited
/// out, and the published generation is withdrawn, stopped and released.
/// Returns true when nothing remains mapped: no attempt published DMA, or
/// the confirmed stop proved it reclaimable. A failed boot attempt or an
/// unproven stop keeps its mappings pinned.
pub(super) async fn remove() -> bool {
    let Some(owner) = BOOTSTRAP.lock().take() else {
        return true;
    };
    owner.removed.store(true, Ordering::Release);
    let mut parked = owner.parked.lock().await;
    // Never booted: nothing was published; the bus authority drops here.
    drop(parked.take());
    let state = owner.state.load(Ordering::Acquire);
    let generation = owner.generation.lock().take();
    let released = match generation {
        Some(generation) => generation.remove().await.released(),
        // Starting/Failed without a published generation leaked whatever
        // the attempt had published (Runtime drop without a proof).
        None => state == ProvisionState::Parked as u8,
    };
    owner
        .state
        .store(ProvisionState::Failed as u8, Ordering::Release);
    drop(parked);
    released
}
/// One serialized production control request. Cancellation makes the owner
/// terminal while retaining all device-visible addresses and request bytes.
pub async fn command(
    command: u32,
    input: &[u8],
    maximum: usize,
) -> Result<Vec<u8>, runtime::Error> {
    let mut slot = RUNTIME.lock().await;
    let owner = slot.as_mut().ok_or(runtime::Error::Failed)?;
    owner.command(command, input, maximum).await
}
pub fn pop_event() -> Option<Vec<u8>> {
    EVENTS.lock().pop_front()
}
fn barrier() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: order peripheral ownership across the outer-shareable domain.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}
impl Memory for narf_io::DmaBuffer {
    fn address(&self) -> u64 {
        self.dma_addr().raw()
    }
    fn len(&self) -> usize {
        self.len()
    }
    fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), runtime::Error> {
        if offset
            .checked_add(out.len())
            .is_none_or(|end| end > self.len())
        {
            return Err(runtime::Error::Bounds);
        }
        // SAFETY: checked allocated extent, CPU pointer is separate from DMA address.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.cpu_ptr::<u8>().add(offset),
                out.as_mut_ptr(),
                out.len(),
            );
        }
        Ok(())
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), runtime::Error> {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.len())
        {
            return Err(runtime::Error::Bounds);
        }
        // SAFETY: checked extent; caller holds exclusive current CPU ownership.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.cpu_mut_ptr::<u8>().add(offset),
                bytes.len(),
            );
        }
        Ok(())
    }
    fn to_device(&mut self, offset: usize, length: usize) {
        self.sync(offset, length);
        barrier();
    }
    fn release(&mut self) {
        barrier();
    }
    fn sync_from_device(&mut self, offset: usize, length: usize) {
        barrier();
        self.sync(offset, length);
        barrier();
    }
}
impl PcieBackplane {
    /// IOMMU requester ID of this function (`narf_bus::dma::configure`
    /// attaches only PCI segment 0).
    fn iommu_bdf(&self) -> Result<narf_io::iommu::Bdf, runtime::Error> {
        match self.device.kind {
            narf_bus::BusKind::Pcie { addr, .. } if addr.segment == 0 => Ok(
                narf_io::iommu::Bdf::new(addr.bus, addr.device, addr.function),
            ),
            _ => Err(runtime::Error::Access),
        }
    }
    fn aperture(&self, address: u32, length: usize) -> Result<narf_bus::MmioRegion, boot::Error> {
        // Called only inside the enclosing register CapOp. The command read
        // additionally verifies that the retained memory aperture is enabled.
        let command = narf_bus::pci::read_command(&self.cap, &self.device)
            .map_err(|_| boot::Error::Access)?;
        if command == u16::MAX
            || command & (narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE)
                != (narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE)
        {
            return Err(boot::Error::Access);
        }
        let region = self.bar2.ok_or(boot::Error::Extent)?;
        if u64::from(address)
            .checked_add(length as u64)
            .is_none_or(|end| end > region.len)
        {
            return Err(boot::Error::Extent);
        }
        Ok(region)
    }
}
impl boot::Bus for PcieBackplane {
    fn tcm_extent(&self) -> u32 {
        self.bar2
            .map_or(0, |bar| bar.len.min(u64::from(u32::MAX)) as u32)
    }
    fn dma_enabled(&mut self) -> Result<bool, boot::Error> {
        self.qualified().map_err(|_| boot::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            narf_bus::pci::read_command(&self.cap, &self.device)
                .map(|v| v & narf_bus::pci::cmd::BUS_MASTER != 0)
                .map_err(|_| boot::Error::Access)
        })
        .map_err(|_| boot::Error::Access)?
    }
    // SAFETY for MMIO below: aperture checks exclusive retained authority and
    // the entire extent. Each branch separately proves natural width/alignment.
    fn read_tcm(&mut self, address: u32, out: &mut [u8]) -> Result<(), boot::Error> {
        self.qualified().map_err(|_| boot::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            let region = self.aperture(address, out.len())?;
            let mut at = 0;
            while at < out.len() {
                let offset = u64::from(address) + at as u64;
                if offset & 3 == 0 && out.len() - at >= 4 {
                    // SAFETY: aperture validated the full live owned range; this
                    // branch proves dword alignment and four available bytes.
                    let value = unsafe { region.read32(offset) };
                    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
                    at += 4;
                } else if offset & 1 == 0 && out.len() - at >= 2 {
                    // SAFETY: live owned aperture, word alignment and two bytes
                    // remaining in the validated extent are proved above.
                    let value = unsafe { region.read16(offset) };
                    out[at..at + 2].copy_from_slice(&value.to_le_bytes());
                    at += 2;
                } else {
                    // SAFETY: at is below out.len() within the validated aperture;
                    // byte MMIO has no additional alignment requirement.
                    out[at] = unsafe { region.read8(offset) };
                    at += 1;
                }
            }
            Ok(())
        })
        .map_err(|_| boot::Error::Access)?
    }
    // SAFETY: same complete extent/authority and per-branch width proof as read.
    fn write_tcm(&mut self, address: u32, bytes: &[u8]) -> Result<(), boot::Error> {
        self.qualified().map_err(|_| boot::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            let region = self.aperture(address, bytes.len())?;
            let mut at = 0;
            while at < bytes.len() {
                let offset = u64::from(address) + at as u64;
                if offset & 3 == 0 && bytes.len() - at >= 4 {
                    // SAFETY: aperture validated exclusive authority and extent;
                    // this branch proves dword alignment and four remaining bytes.
                    unsafe {
                        region.write32(
                            offset,
                            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()),
                        )
                    };
                    at += 4;
                } else if offset & 1 == 0 && bytes.len() - at >= 2 {
                    // SAFETY: live owned aperture and full extent were checked;
                    // this branch proves word alignment and two available bytes.
                    unsafe {
                        region.write16(
                            offset,
                            u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()),
                        )
                    };
                    at += 2;
                } else {
                    // SAFETY: at is below bytes.len() in the validated owned range;
                    // the byte write needs no further alignment.
                    unsafe { region.write8(offset, bytes[at]) };
                    at += 1;
                }
            }
            Ok(())
        })
        .map_err(|_| boot::Error::Access)?
    }
}
impl runtime::Bus for PcieBackplane {
    fn ap_source(&self) -> Option<super::ap_source::Source> {
        self.qualified().ok()?;
        Some(super::ap_source::Source::pci(
            self.cap,
            self.proof.clone(),
            self.device,
        ))
    }
    type Memory = narf_io::DmaBuffer;
    fn allocate(&mut self, length: usize) -> Result<Self::Memory, runtime::Error> {
        self.qualified().map_err(|_| runtime::Error::Access)?;
        invoke_registers(&self.cap, || {
            let command = narf_bus::pci::read_command(&self.cap, &self.device)
                .map_err(|_| runtime::Error::Access)?;
            if command == u16::MAX
                || command & (narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE)
                    != (narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE)
            {
                return Err(runtime::Error::Access);
            }
            if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
                return narf_io::alloc_coherent(length, narf_lib::id::DomainId::DRIVER_0)
                    .map_err(|_| runtime::Error::Access);
            }
            // PerDomain: map into the function's default domain (Linux
            // `iommu_dma_alloc`) with the PCI default 32-bit coherent mask
            // (`pci_setup_device`; brcmfmac never widens it). A blocked
            // function must be restored by `Runtime::attach` first.
            if narf_io::iommu::device_dma_blocked(self.iommu_bdf()?) {
                return Err(runtime::Error::Access);
            }
            let dev = narf_bus::dma::configure(&self.device).map_err(|_| runtime::Error::Access)?;
            narf_io::alloc_coherent_for(
                &dev,
                length,
                narf_lib::id::DomainId::DRIVER_0,
                u64::from(u32::MAX),
            )
            .map_err(|_| runtime::Error::Access)
        })
        .map_err(|_| runtime::Error::Access)?
    }
    fn block_dma(&mut self) -> Result<narf_io::iommu::DmaBlock, runtime::Error> {
        // Deliberately ungated by the firmware/BAR proof: a dead or revoked
        // generation must still be blockable. Identity mode reports
        // `Untranslated` without touching the IOMMU.
        if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
            return Ok(narf_io::iommu::DmaBlock::Untranslated);
        }
        narf_io::iommu::block_device_dma(self.iommu_bdf()?).map_err(|_| runtime::Error::Access)
    }
    fn restore_dma(&mut self) -> Result<(), runtime::Error> {
        if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
            return Ok(());
        }
        self.qualified().map_err(|_| runtime::Error::Access)?;
        let bdf = self.iommu_bdf()?;
        if narf_io::iommu::restore_device_dma(bdf) == Err(narf_io::IoError::NotMapped) {
            // First generation: create/attach the default domain. A
            // function nobody attached yet reads as blocked too, so
            // `device_dma_blocked` cannot tell the two apart.
            narf_bus::dma::configure(&self.device).map_err(|_| runtime::Error::Access)?;
        }
        narf_io::iommu::restore_device_dma(bdf).map_err(|_| runtime::Error::Access)
    }
    fn enable_dma(&mut self) -> Result<(), runtime::Error> {
        self.qualified().map_err(|_| runtime::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            narf_bus::pci::set_command(&self.cap, &self.device, narf_bus::pci::cmd::BUS_MASTER)
                .map_err(|_| runtime::Error::Access)?;
            let command = narf_bus::pci::read_command(&self.cap, &self.device)
                .map_err(|_| runtime::Error::Access)?;
            if command == u16::MAX
                || command
                    & (narf_bus::pci::cmd::BUS_MASTER
                        | narf_bus::pci::cmd::MEM_SPACE
                        | narf_bus::pci::cmd::INTX_DISABLE)
                    != (narf_bus::pci::cmd::BUS_MASTER
                        | narf_bus::pci::cmd::MEM_SPACE
                        | narf_bus::pci::cmd::INTX_DISABLE)
            {
                return Err(runtime::Error::Access);
            }
            Ok(())
        })
        .map_err(|_| runtime::Error::Access)?
    }
    fn park_dma(&mut self) -> Result<(), runtime::Error> {
        let cap = self.cap;
        invoke_registers(&cap, || {
            narf_bus::pci::clear_command(&self.cap, &self.device, narf_bus::pci::cmd::BUS_MASTER)
                .map_err(|_| runtime::Error::Access)?;
            let command = narf_bus::pci::read_command(&self.cap, &self.device)
                .map_err(|_| runtime::Error::Access)?;
            if command & narf_bus::pci::cmd::BUS_MASTER != 0 {
                return Err(runtime::Error::Access);
            }
            Ok(())
        })
        .map_err(|_| runtime::Error::Access)?
    }
    fn doorbell(&mut self) -> Result<(), runtime::Error> {
        let core = self.pcie_core.ok_or(runtime::Error::Protocol)?;
        barrier();
        self.write32(
            core.base + if core.revision >= 64 { 0xa20 } else { 0x140 },
            1,
        )
        .map_err(|_| runtime::Error::Access)
    }
    fn host_ready(&mut self, db1: bool) -> Result<(), runtime::Error> {
        if db1 {
            let core = self.pcie_core.ok_or(runtime::Error::Protocol)?;
            barrier();
            self.write32(
                core.base + if core.revision >= 64 { 0xa24 } else { 0x144 },
                1,
            )
            .map_err(|_| runtime::Error::Access)?;
        }
        Ok(())
    }
    fn mailbox(&self) -> Option<runtime::mailbox::Reginfo> {
        let core = self.pcie_core?;
        Some(runtime::mailbox::Reginfo::for_core(
            core.base,
            core.revision,
        ))
    }
    fn ring_mailbox(&mut self) -> Result<(), runtime::Error> {
        let core = self.pcie_core.ok_or(runtime::Error::Protocol)?;
        self.qualified().map_err(|_| runtime::Error::Access)?;
        barrier();
        // brcmf_pcie_send_mb_data: SBMBX, repeated as a hardware workaround
        // on PCIe2 core revisions <= 13.
        let writes = if core.revision <= 13 { 2 } else { 1 };
        let cap = self.cap;
        invoke_registers(&cap, || {
            for _ in 0..writes {
                narf_bus::pci::write_config32(&self.cap, &self.device, SBMBX, 1)
                    .map_err(|_| runtime::Error::Access)?;
            }
            Ok(())
        })
        .map_err(|_| runtime::Error::Access)?
    }
    fn arm_interrupts(&mut self, signal: &Arc<super::irq::Signal>) -> bool {
        self.qualified().is_ok() && self.arm_msi(signal)
    }
    fn disarm_interrupts(&mut self) {
        self.disarm_msi();
    }
    fn pme_d3hot(&mut self) -> bool {
        if self.qualified().is_err() {
            return false;
        }
        let cap = self.cap;
        invoke_registers(&cap, || {
            // SAFETY: bounded standard capability discovery over this exact
            // retained function's validated live configuration window.
            let Ok(Some(offset)) = (unsafe {
                narf_bus::pci_cap::find_cap(&self.device, narf_bus::pci_cap::id::POWER_MGMT)
            }) else {
                return false;
            };
            // PMC is the upper half of the capability's first dword;
            // `PCI_PM_CAP_PME_SHIFT` 11 + `PCI_D3hot` 3 = bit 14.
            u16::try_from(offset).ok().is_some_and(|offset| {
                narf_bus::pci::read_config32(&self.cap, &self.device, offset)
                    .is_ok_and(|dword| dword != u32::MAX && (dword >> 16) & (1 << 14) != 0)
            })
        })
        .unwrap_or(false)
    }
    fn link_control(&mut self) -> Result<u32, runtime::Error> {
        self.qualified().map_err(|_| runtime::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            narf_bus::pci::read_config32(&self.cap, &self.device, LINK_STATUS_CTRL)
                .map_err(|_| runtime::Error::Access)
        })
        .map_err(|_| runtime::Error::Access)?
    }
    fn set_link_control(&mut self, value: u32) -> Result<(), runtime::Error> {
        self.qualified().map_err(|_| runtime::Error::Access)?;
        let cap = self.cap;
        invoke_registers(&cap, || {
            narf_bus::pci::write_config32(&self.cap, &self.device, LINK_STATUS_CTRL, value)
                .map_err(|_| runtime::Error::Access)
        })
        .map_err(|_| runtime::Error::Access)?
    }
}
/// Linux `BRCMF_PCIE_REG_LINK_STATUS_CTRL`.
const LINK_STATUS_CTRL: u16 = 0xbc;
/// Linux `BRCMF_PCIE_REG_SBMBX`: host-to-dongle mailbox doorbell in
/// configuration space.
const SBMBX: u16 = 0x98;

/// Transport entry points for the station owner. These do not publish or
/// authorize a network interface; that requires the station event/key lifecycle.
pub async fn open_flow(
    source: [u8; 6],
    destination: [u8; 6],
    priority: u8,
) -> Result<runtime::FlowToken, runtime::Error> {
    RUNTIME
        .lock()
        .await
        .as_mut()
        .ok_or(runtime::Error::Failed)?
        .open_flow(source, destination, priority)
}
pub async fn flow_state(flow: runtime::FlowToken) -> Result<runtime::FlowState, runtime::Error> {
    RUNTIME
        .lock()
        .await
        .as_ref()
        .ok_or(runtime::Error::Failed)?
        .flow_state(flow)
}
pub async fn close_flow(flow: runtime::FlowToken) -> Result<(), runtime::Error> {
    RUNTIME
        .lock()
        .await
        .as_mut()
        .ok_or(runtime::Error::Failed)?
        .close_flow(flow)
}
pub async fn send(flow: runtime::FlowToken, frame: &[u8]) -> Result<u32, runtime::Error> {
    RUNTIME
        .lock()
        .await
        .as_mut()
        .ok_or(runtime::Error::Failed)?
        .send(flow, frame)
}
pub async fn pop_received() -> Option<Vec<u8>> {
    RUNTIME.lock().await.as_mut()?.pop_received()
}
pub async fn pop_tx_receipt() -> Option<runtime::TxReceipt> {
    RUNTIME.lock().await.as_mut()?.pop_tx_receipt()
}

fn station_policy() -> bool {
    narf_wireless::reg::db::ensure_domain().is_ok()
}

fn available_name() -> Option<alloc::string::String> {
    (0..16).map(|i| alloc::format!("wlan{}", i)).find(|name| {
        narf_net::iface::lookup(name).is_none()
            && !narf_wireless::registry::list()
                .iter()
                .any(|iface| iface.name() == name)
    })
}

#[cfg(feature = "kernel-test")]
mod provision_tests {
    use super::*;
    use crate::brcmfmac::provision::{tests::*, Family};
    use core::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    use narf_capabilities::{Cap, Write};
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn ready<F: Future>(future: F) -> Option<F::Output> {
        let mut future = core::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => Some(value),
            Poll::Pending => None,
        }
    }
    fn smoke_brcmf_board_provisioning_preboot_retry_retains_exact_owner_terminal_attempt_does_not_retry(
    ) -> TestResult {
        let (write, read) = registry().unwrap();
        let selection = choose(&read, Family::Pcie43602).unwrap();
        let host = selection.host();
        let narf_bus::BusAddr::Pcie(address) = host.address else {
            return TestResult::Fail("PCI fixture identity");
        };
        let cap = Cap::<narf_bus::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let region = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(0),
            virt: 0,
            len: 4096,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        let owner = Bootstrap {
            parked: Mutex::new(Some(PcieBackplane {
                proof: None,
                bar0: region,
                bar2: Some(region),
                device: narf_bus::BusDevice {
                    addr: host.address,
                    id: host.id,
                    kind: narf_bus::BusKind::Pcie {
                        addr: address,
                        cfg_phys: narf_memory::PhysAddr::new(0),
                    },
                },
                cap,
                pcie_core: None,
                msi: None,
            })),
            state: AtomicU8::new(ProvisionState::Parked as u8),
            chip: 43602,
            revision: 3,
            removed: core::sync::atomic::AtomicBool::new(false),
            generation: IrqSafeSpinLock::new(None),
        };
        for _ in 0..2 {
            if !matches!(
                ready(provision_using(
                    &owner,
                    &read,
                    "narf-test/brcm/missing-selection"
                )),
                Some(Err(_))
            ) || owner.state.load(Ordering::Acquire) != ProvisionState::Parked as u8
                || ready(async {
                    owner
                        .parked
                        .lock()
                        .await
                        .as_ref()
                        .map(|bus| bus.cap.slot().index)
                }) != Some(Some(cap.slot().index))
            {
                return TestResult::Fail(
                    "missing board selection lost or replaced exact parked PCI owner",
                );
            }
        }
        stage_invalid_executable(&write, Family::Pcie43602);
        if !matches!(
            ready(provision_checked(&owner, &read, TEST_MANIFEST, || Ok(()))),
            Some(Err(_))
        ) || owner.state.load(Ordering::Acquire) != ProvisionState::Parked as u8
            || ready(async { owner.parked.lock().await.is_some() }) != Some(true)
        {
            return TestResult::Fail(
                "exact signed short CR4 image consumed parked hardware attempt",
            );
        }
        registry().unwrap(); // valid newly staged bytes can continue the same owner.
        if !matches!(
            ready(provision_checked(&owner, &read, TEST_MANIFEST, || Err(
                "policy absent"
            ))),
            Some(Err(_))
        ) || owner.state.load(Ordering::Acquire) != ProvisionState::Parked as u8
        {
            return TestResult::Fail(
                "valid board assets without regulatory policy began CR4 attempt",
            );
        }
        // Current revoked PCI authority must reject discovery before the
        // deliberately invalid ECAM/BAR addresses. The admitted one-shot
        // attempt then stays terminal, with no reconstructed hardware owner.
        cap.revoke();
        if !matches!(
            ready(provision_checked(&owner, &read, TEST_MANIFEST, || Ok(()))),
            Some(Err(_))
        ) || owner.state.load(Ordering::Acquire) != ProvisionState::Failed as u8
            || ready(async { owner.parked.lock().await.is_none() }) != Some(true)
            || !matches!(
                ready(provision_checked(&owner, &read, TEST_MANIFEST, || Ok(()))),
                Some(Err(_))
            )
        {
            return TestResult::Fail(
                "failed CR4 native attempt became retryable or retained unsafe parked owner",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/brcmfmac/provision",
        smoke_brcmf_board_provisioning_preboot_retry_retains_exact_owner_terminal_attempt_does_not_retry
    );

    fn smoke_brcmf_drive_scheduled_retries_and_terminates() -> TestResult {
        let state = core::sync::atomic::AtomicU8::new(ProvisionState::Parked as u8);

        // Case 1: retries while state() == Some(ProvisionState::Parked) and succeeds
        let attempts = core::cell::Cell::new(0);
        let waits = core::cell::Cell::new(0);
        let result = narf_scheduler::block_on(drive_scheduled(
            5,
            || match state.load(Ordering::Acquire) {
                0 => Some(ProvisionState::Parked),
                1 => Some(ProvisionState::Starting),
                2 => Some(ProvisionState::Ready),
                _ => Some(ProvisionState::Failed),
            },
            || {
                let n = attempts.get();
                attempts.set(n + 1);
                async move {
                    if n < 2 {
                        Err("missing asset")
                    } else {
                        Ok(())
                    }
                }
            },
            || {
                waits.set(waits.get() + 1);
                async {}
            },
        ));
        if result.is_err() || attempts.get() != 3 || waits.get() != 2 {
            return TestResult::Fail("brcmfmac drive_scheduled failed to retry while parked");
        }

        // Case 2: exits immediately when state is unretryable (Failed)
        state.store(ProvisionState::Failed as u8, Ordering::Release);
        attempts.set(0);
        waits.set(0);
        let result = narf_scheduler::block_on(drive_scheduled(
            10,
            || match state.load(Ordering::Acquire) {
                0 => Some(ProvisionState::Parked),
                1 => Some(ProvisionState::Starting),
                2 => Some(ProvisionState::Ready),
                _ => Some(ProvisionState::Failed),
            },
            || {
                let n = attempts.get();
                attempts.set(n + 1);
                async move { Err("missing asset") }
            },
            || {
                waits.set(waits.get() + 1);
                async {}
            },
        ));
        if result != Err("missing asset") || attempts.get() != 1 || waits.get() != 0 {
            return TestResult::Fail(
                "brcmfmac drive_scheduled did not exit immediately when unretryable",
            );
        }

        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/brcmfmac/provision",
        smoke_brcmf_drive_scheduled_retries_and_terminates
    );
}
