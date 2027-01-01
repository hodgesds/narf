// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! One retained Navi48 firmware owner, entered by the framebuffer boot handoff.
//! Preparation is read-only; the caller stops CPU writers before entering it.
use crate::amdgpu_dcn401_dml as dml;
use crate::amdgpu_dcn401_otg::SurfaceFormat;
use crate::amdgpu_navi48_display as display;
use crate::suspend_transition;
use crate::{amdgpu, amdgpu_navi48_boot as boot, amdgpu_vram_boot as vram};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use narf_capabilities::{Cap, Read};
use narf_graphics_driver::generic::GenericFb;
use narf_lib::mutex::SharedMutex;
use narf_lib::tcb_arena::TcbArc;
#[path = "amdgpu_navi48_client_draw.rs"]
mod client_draw;
#[path = "amdgpu_navi48_client_shader.rs"]
mod client_shaders;
#[path = "amdgpu_navi48_platform_recovery.rs"]
mod fault_recovery;
#[path = "amdgpu_navi48_gang.rs"]
mod gangs;
#[path = "amdgpu_navi48_idle.rs"]
mod idle;
#[path = "amdgpu_navi48_platform_media.rs"]
mod media_clients;
#[path = "amdgpu_navi48_platform_transfer.rs"]
mod transfer;
pub(crate) fn media_idle_reader(jpeg: bool) -> bool {
    idle::reader(jpeg)
}
pub(crate) fn set_media_idle_reader(jpeg: bool, gated: bool) {
    let _generation = READ_GENERATION.lock();
    idle::set_reader(jpeg, gated);
}

pub(crate) async fn gc_owner() -> Result<
    (
        crate::amdgpu_navi48_gfxoff::Reference,
        narf_lib::mutex::SharedMutexGuard<'static, Option<alloc::boxed::Box<boot::ColdBoot>>>,
    ),
    narf_filesystem::FsError,
> {
    loop {
        let gc = crate::amdgpu_navi48_gfxoff::Reference::acquire()
            .await
            .map_err(|_| {
                crate::amdgpu_navi48_interrupts::lose();
                narf_filesystem::FsError::NoDevice
            })?;
        let owner = OWNER.lock().await;
        if gc.covers_access() {
            return Ok((gc, owner));
        }
        drop(owner);
        drop(gc);
    }
}
pub(crate) async fn enable_gfxoff(epoch: u64) -> Result<bool, boot::Error> {
    let mut owner = OWNER.lock().await;
    if crate::amdgpu_navi48_gfxoff::epoch() != epoch {
        return Err(boot::Error::Busy);
    }
    crate::amdgpu_navi48_gfxoff::transitioning();
    owner
        .as_mut()
        .ok_or(boot::Error::DeviceGone)?
        .enable_gfxoff()
        .await
}
pub(crate) async fn gfxoff_command(epoch: u64, allow: bool) -> Result<(), boot::Error> {
    let mut owner = OWNER.lock().await;
    if crate::amdgpu_navi48_gfxoff::epoch() != epoch {
        return Err(boot::Error::Busy);
    }
    owner
        .as_mut()
        .ok_or(boot::Error::DeviceGone)?
        .gfx_off_control(allow)
        .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Clock,
    Authority,
    InvalidFramebuffer,
    Firmware(boot::Error),
    Memory(vram::Error),
}

static SHADER_PROOF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static MEDIA_PROOF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static MEDIA_CLIENTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static DECODE_PROOF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ENCODE_PROOF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static JPEG_PROOF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static JPEG_DECODE_PROOF: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Opt-in fixed JPEG picture proof; implies the retained JPEG transport cycle.
pub fn set_jpeg_decode_proof(enabled: bool) {
    JPEG_DECODE_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Opt-in native JPEG5 direct/IB/interrupt/retirement cycle before clients.
pub fn set_jpeg_proof(enabled: bool) {
    JPEG_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Opt-in fixed IDR encode/header proof before publication and after recovery.
pub fn set_encode_proof(enabled: bool) {
    ENCODE_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Opt-in fixed AVC picture proof before publication (and after recovery).
pub fn set_decode_proof(enabled: bool) {
    DECODE_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Opt-in unified VCN client queue; implies both retained media proofs.
pub fn set_media_clients(enabled: bool) {
    MEDIA_CLIENTS.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Opt-in VCN5 power/transport/retirement evidence before client publication.
pub fn set_media_proof(enabled: bool) {
    MEDIA_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}
/// Boot opt-in for shader execution evidence, independent of Mesa readiness.
pub fn set_shader_proof(enabled: bool) {
    SHADER_PROOF.store(enabled, core::sync::atomic::Ordering::Release);
}

static OWNER: SharedMutex<Option<alloc::boxed::Box<boot::ColdBoot>>> = SharedMutex::new(None);
// Spans each synchronous fence read. Reset freezes/unfreezes ledgers under
// this lock, draining older samples before changing power or retiring replay.
// Advancing generation excludes old readers from replacement hardware.
static READ_GENERATION: narf_lib::sync::IrqSafeSpinLock<u64> =
    narf_lib::sync::IrqSafeSpinLock::new(0);
static SUBMITTER: narf_lib::sync::IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<Submitter>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
#[allow(
    clippy::vec_box,
    reason = "retain large owners without moving them onto the kernel stack"
)]
static QUARANTINED: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<alloc::boxed::Box<boot::ColdBoot>>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static RECOVERY_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static RECOVERIES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub fn recoveries() -> u64 {
    RECOVERIES.load(core::sync::atomic::Ordering::Acquire)
}

/// Firmware progress only, never an acceleration-ready indication.
// Boxed (#4035): `Diagnostics` is several KiB of proof snapshots;
// carrying it by value put `status()` at ~18 KiB of stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Absent,
    Running,
    Retained(alloc::boxed::Box<Diagnostics>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub gfxoff: Option<crate::amdgpu_navi48_gfxoff::Status>,
    pub state: boot::State,
    pub report: Option<boot::Report>,
    pub display: Result<display::State, display::Error>,
    pub interrupts: Option<crate::amdgpu_navi48_interrupts::Status>,
    pub queue_state: Option<crate::amdgpu_gfx12_queue::State>,
    pub queue_interrupts:
        Option<Result<crate::amdgpu_gfx12_queue::InterruptProof, crate::amdgpu_gfx12_queue::Error>>,
    pub shaders:
        Option<Result<crate::amdgpu_gfx12_shader::Proof, crate::amdgpu_gfx12_queue::Error>>,
    pub client_shaders: Option<Result<client_shaders::Proof, narf_filesystem::FsError>>,
    pub client_draw: Option<Result<client_draw::Proof, narf_filesystem::FsError>>,
    pub media_transport: Option<Result<crate::amdgpu_vcn_navi48::InterruptProof, boot::Error>>,
    pub media_state: Option<crate::amdgpu_vcn_navi48::State>,
    pub media_ibs:
        Option<Result<crate::amdgpu_vcn_navi48::InterruptProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    /// Original Main8 picture completion; codec rows remain gated separately.
    pub media_hevc_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_hevc10_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    /// Original Profile0 keyframe completion; full VP9 codec row stays gated.
    pub media_vp9_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_vp9_10_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_av1_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_av1_10_decode:
        Option<Result<crate::amdgpu_vcn_navi48::DecodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_encode:
        Option<Result<crate::amdgpu_vcn_navi48::EncodeProof, crate::amdgpu_vcn_navi48::Error>>,
    pub media_av1_encode: Option<
        Result<crate::amdgpu_vcn_navi48::EncodeRoundtripProof, crate::amdgpu_vcn_navi48::Error>,
    >,
    pub media_hevc_encode: Option<
        Result<crate::amdgpu_vcn_navi48::EncodeRoundtripProof, crate::amdgpu_vcn_navi48::Error>,
    >,
    pub media_jpeg: Option<Result<crate::amdgpu_jpeg_navi48::Proof, boot::Error>>,
    pub media_jpeg_decode:
        Option<Result<crate::amdgpu_jpeg_navi48::DecodeProof, crate::amdgpu_jpeg_navi48::Error>>,
    pub jpeg_state: Option<crate::amdgpu_jpeg_navi48::State>,
    pub sdma_state: Option<crate::amdgpu_sdma_navi48::State>,
    pub sdma_interrupts:
        Option<Result<crate::amdgpu_sdma_navi48::InterruptProof, crate::amdgpu_sdma_navi48::Error>>,
    pub display_clocks: Result<crate::amdgpu_dcn401_clk::Status, crate::amdgpu_dcn401_clk::Error>,
    pub display_pipe_clocks:
        Result<crate::amdgpu_dcn401_dccg::Status, crate::amdgpu_dcn401_dccg::Error>,
    pub display_timing: Result<crate::amdgpu_dcn401_otg::Status, crate::amdgpu_dcn401_otg::Error>,
    pub power: Option<crate::amdgpu_navi48_power::Snapshot>,
}
#[inline(never)]
pub fn status() -> Status {
    match OWNER.try_lock() {
        None => Status::Running,
        Some(owner) => owner.as_ref().map_or(Status::Absent, |boot| {
            // Read once: a lock taken within the expression below is held to
            // its end.
            let read_generation = *READ_GENERATION.lock();
            Status::Retained(alloc::boxed::Box::new(Diagnostics {
                gfxoff: crate::amdgpu_navi48_gfxoff::status(),
                state: boot.state(),
                report: boot.report(),
                display: boot.display_state(),
                interrupts: crate::amdgpu_navi48_interrupts::status(),
                queue_state: boot.queue_state(),
                queue_interrupts: boot.queue_interrupts(),
                shaders: boot.shader_result(),
                client_shaders: client_shaders::result(read_generation),
                client_draw: client_draw::result(read_generation),
                media_transport: boot.media_result(),
                media_state: boot.media_state(),
                media_ibs: boot.media_ib_result(),
                media_decode: boot.media_decode_result(),
                media_hevc_decode: boot.media_hevc_decode_result(),
                media_hevc10_decode: boot.media_hevc10_decode_result(),
                media_vp9_decode: boot.media_vp9_decode_result(),
                media_vp9_10_decode: boot.media_vp9_10_decode_result(),
                media_av1_decode: boot.media_av1_decode_result(),
                media_av1_10_decode: boot.media_av1_10_decode_result(),
                media_encode: boot.media_encode_result(),
                media_hevc_encode: boot.media_hevc_encode_result(),
                media_av1_encode: boot.media_av1_encode_result(),
                media_jpeg: boot.media_jpeg_result(),
                media_jpeg_decode: boot.media_jpeg_decode_result(),
                jpeg_state: boot.media_jpeg_state(),
                sdma_state: boot.sdma_state(),
                sdma_interrupts: boot.sdma_interrupts(),
                display_clocks: boot.display_clock_status(),
                display_pipe_clocks: boot.display_pipe_clock_status(),
                display_timing: boot.display_timing_status().copied(),
                power: crate::amdgpu_navi48_power::snapshot(),
            }))
        }),
    }
}

// A secondary GPU must not reserve another device's GOP address. Partial
// overlap is an invalid handoff, not evidence that the framebuffer is absent.
fn framebuffer_range(
    aperture: Range<u64>,
    framebuffer: Option<GenericFb>,
) -> Result<Option<Range<u64>>, Error> {
    if aperture.start >= aperture.end {
        return Err(Error::InvalidFramebuffer);
    }
    let Some(fb) = framebuffer else {
        return Ok(None);
    };
    let bytes = u64::from(fb.pitch) * u64::from(fb.height);
    let end = fb
        .addr
        .checked_add(bytes)
        .ok_or(Error::InvalidFramebuffer)?;
    if bytes == 0
        || fb.width == 0
        || fb.bpp == 0
        || u64::from(fb.width) * u64::from(fb.bpp).div_ceil(8) > u64::from(fb.pitch)
    {
        return Err(Error::InvalidFramebuffer);
    }
    if end <= aperture.start || fb.addr >= aperture.end {
        return Ok(None);
    }
    if fb.addr < aperture.start || end > aperture.end {
        return Err(Error::InvalidFramebuffer);
    }
    Ok(Some(fb.addr..end))
}

/// What AMDGPU_INFO_FW_VERSION reports for the CP firmware (ME, PFP, MEC),
/// after every IP image validates.
///
/// Out of line so none of this lands in `amdgpu::claim_navi48`'s frame
/// beside the cold-boot owner it boxes — and one image at a time:
/// `boot::Firmware::images()` returns `[Image; 11]` by value (3872 bytes,
/// measured), and building that array here put this frame over the 8 KiB
/// budget (12408 bytes). Same species as #2163's `Starts::from_firmware`
/// fix. Each `image()` call parses a single 352-byte `Image` and only its
/// (type, version, feature) triple survives. `Firmware::open` already
/// validated every image, so parsing only the three published here cannot
/// miss a corrupt image; a parse error still fails with `Error::Firmware`.
#[inline(never)]
fn publish_cp_firmware(firmware: &boot::Firmware) -> Result<(), Error> {
    use crate::amdgpu_navi48_firmware::Source;
    use crate::amdgpu_uapi as u;
    let cp = |source, fw_type| {
        firmware
            .image(source)
            .map(|i| (fw_type, i.version(), i.feature()))
            .map_err(Error::Firmware)
    };
    crate::amdgpu_info::publish_navi48_firmware([
        cp(Source::Me, u::AMDGPU_INFO_FW_GFX_ME)?,
        cp(Source::Pfp, u::AMDGPU_INFO_FW_GFX_PFP)?,
        cp(Source::Mec, u::AMDGPU_INFO_FW_GFX_MEC)?,
    ]);
    Ok(())
}

fn training_clients(protected: &[vram::Protected]) -> Result<(), Error> {
    // Long training temporarily overwrites this entire prefix, regardless of
    // allocator exclusions. Display/cursor readers can show transient pixels,
    // but live DMUB code/data or another firmware writer cannot be preserved
    // by racing a CPU backup/restore. No caller-supplied OtherClient ranges
    // exist here: Plan produces those only from inherited display surfaces.
    if protected.iter().any(|region| {
        region.range.start < 32 * 1024 * 1024
            && !matches!(
                region.owner,
                vram::Owner::BootFramebuffer | vram::Owner::OtherClient
            )
    }) {
        return Err(Error::Memory(vram::Error::Busy));
    }
    Ok(())
}

/// Firmware validation, VRAM plan and ColdBoot construction for
/// [`prepare`], out of line so none of it lands in `claim_navi48`'s
/// frame (#4035).
///
/// # Safety
/// Same contract as [`prepare`].
#[inline(never)]
unsafe fn prepare_owner(
    gpu: &amdgpu::AmdGpu,
    registry: &Cap<narf_firmware::FirmwareRegistry, Read>,
    authority: Cap<narf_driver_runtime::BusDeviceCap, narf_driver_runtime::Write>,
    pci: narf_driver_runtime::BusDevice,
    framebuffer: Option<GenericFb>,
    owner: &mut Option<alloc::boxed::Box<boot::ColdBoot>>,
) -> Result<Option<bool>, Error> {
    // Validate/copy every file before inspecting hardware or claiming VRAM.
    let firmware = boot::Firmware::open(
        gpu,
        registry,
        crate::amdgpu_navi48_firmware::MesMode::Unified,
    )
    .map_err(Error::Firmware)?;
    publish_cp_firmware(&firmware)?;
    let end = gpu
        .vram
        .base
        .checked_add(gpu.vram.visible_size)
        .ok_or(Error::InvalidFramebuffer)?;
    let range = framebuffer_range(gpu.vram.base..end, framebuffer)?;
    let affected = range.is_some();
    // SAFETY: caller's boot ownership, no active NARF clients. Plan refuses
    // live VM contexts and accounts for firmware, all pipes and cursors.
    let plan =
        unsafe { vram::Plan::read_navi48(gpu, &authority, range, &[]) }.map_err(Error::Memory)?;
    let training = plan.training();
    if training.is_some() {
        training_clients(plan.protected())?;
    }
    // SAFETY: the immutable inventory covers every inherited client, and
    // successful preparation excludes every later legacy MMIO accessor.
    // Nothing the driver allocates lies past the BAR: every owner takes
    // CPU-visible memory from `pool`, so that range is all clients'.
    let (unmapped, pool) = unsafe { (plan.unmapped_pool(), plan.into_pool()) };
    let (unmapped, pool) = (
        unmapped.map_err(Error::Memory)?,
        pool.map_err(Error::Memory)?,
    );
    // SAFETY: inventory covers every inherited client and CPU framebuffer
    // writers are paused. Construction performs bounded reads, never writes.
    *owner = Some(box_owner(unsafe {
        boot::ColdBoot::new(gpu, pci, authority, &pool, unmapped, firmware, training)
    })?);
    Ok(Some(affected))
}

// Consume the constructor's result directly. Extracting the 3.8 KiB
// owner with ? before boxing it kept two copies in the planning frame.
#[inline(never)]
fn box_owner(
    prepared: Result<boot::ColdBoot, boot::Error>,
) -> Result<alloc::boxed::Box<boot::ColdBoot>, Error> {
    prepared
        .map(alloc::boxed::Box::new)
        .map_err(Error::Firmware)
}

/// Prepare all firmware and VRAM exclusions, then reserve exclusive MMIO
/// ownership. `Ok(None)` means no Navi48. `Ok(Some(affected))` means the owner
/// is retained and reports whether the boot framebuffer belongs to this GPU.
/// Errors perform no device writes and leave framebuffer/controller access live.
///
/// # Safety
/// Call once during single-CPU boot, before executor polling or userspace,
/// with no NARF GPU allocations, active queues, reset or PM transitions.
/// `framebuffer` is the original bus-physical GOP geometry, not its remapped VA.
/// Probe's mappings and PCI ownership must be permanent. Firmware must have
/// posted this physical GPU; this is neither VF initialization nor recovery.
/// Other than inventoried firmware/display clients, VRAM is exclusively free.
/// CPU framebuffer writers and sleep pumps must already be stopped and remain
/// stopped until run succeeds (or until a preparation error returns).
pub unsafe fn prepare(framebuffer: Option<GenericFb>) -> Result<Option<bool>, Error> {
    if !amdgpu::is_navi48() {
        return Ok(None);
    }
    if !amdgpu::boot_clock_ready() {
        return Err(Error::Clock);
    }
    let mut owner = OWNER.try_lock().ok_or(Error::Busy)?;
    if owner.is_some() {
        return Err(Error::Busy);
    }
    let authority = amdgpu::pci_authority().ok_or(Error::Authority)?;
    let pci = amdgpu::pci_device().ok_or(Error::Authority)?;
    let registry: Cap<narf_firmware::FirmwareRegistry, Read> =
        narf_firmware::trusted_loader_authority()
            .ok_or(Error::Authority)?
            .derive()
            .map_err(|_| Error::Authority)?;
    amdgpu::claim_navi48(|gpu| {
        // Out of line (#4035): inlined here, firmware + plan + the
        // ~7.8 KiB ColdBoot owner put claim_navi48 over budget.
        // SAFETY: prepare's boot ownership contract, above.
        unsafe { prepare_owner(gpu, &registry, authority, pci, framebuffer, &mut owner) }
    })
    .ok_or(Error::Busy)?
}

/// Run the prepared owner once. The static retains training preimage, pool,
/// PSP/TMR and diagnostic state through success, failure and cancellation.
///
/// # Safety
/// All CPU framebuffer writers/pumps and other VRAM clients must be stopped
/// before polling, and stay stopped after failure or cancellation until reset.
/// Continue to satisfy `prepare`'s exclusive hardware ownership contract.
pub async unsafe fn run() -> Result<boot::Report, boot::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner.as_mut().ok_or(boot::Error::Invalid)?;
    // The whole cold-boot sequence polls in a frame of its own: inlined
    // here, it put this handoff's poll past the 8 KiB frame budget.
    let mut report = crate::out_of_line::boxed!(boot.run()).await?;
    // amdgpu_device_ip_late_init's clock gating, after GC hw_init.
    boot.set_gfx_clock_gating(true).await;
    // SAFETY: final boot handoff has CPU IRQ/executor initialization and keeps
    // all device reset/PM access excluded. The service owns IH independently.
    unsafe { boot.start_interrupt_service() }.await?;
    if let Some(live) = crate::amdgpu_navi48_interrupts::status().and_then(|s| s.report) {
        report.interrupts = live;
    }
    // Boot's block_on_spin may have IF=0. Defer the CPU-delivery proof to the
    // executor; the IRQ service keeps running independently of OWNER.
    // Claim every requested media arena before the deferred worker or client
    // heap can consume the pool. Refusal publishes no media address or power.
    if MEDIA_PROOF.load(Ordering::Acquire)
        || MEDIA_CLIENTS.load(Ordering::Acquire)
        || DECODE_PROOF.load(Ordering::Acquire)
        || ENCODE_PROOF.load(Ordering::Acquire)
        || JPEG_PROOF.load(Ordering::Acquire)
        || JPEG_DECODE_PROOF.load(Ordering::Acquire)
    {
        // SAFETY: this scope retains OWNER, trained GMC/firmware and exclusive
        // device lifetime. Preparation is synchronous and never starts media.
        unsafe {
            boot.prepare_media_transport(
                MEDIA_CLIENTS.load(Ordering::Acquire),
                DECODE_PROOF.load(Ordering::Acquire),
                ENCODE_PROOF.load(Ordering::Acquire),
                JPEG_PROOF.load(Ordering::Acquire),
                JPEG_DECODE_PROOF.load(Ordering::Acquire),
            )
        }?;
    }
    crate::domain::spawn(prove_queue_interrupts());
    idle::start();
    if let Some(seed) = boot.power_seed().await {
        crate::amdgpu_navi48_power::start(seed);
    }
    attach_gart(boot);
    register_submitter(
        boot,
        [const { crate::amdgpu_ring_watch::RingWatch::new() }; RINGS],
    );
    // Clients' VRAM buffers; without it they fall back to system memory.
    {
        use core::fmt::Write as _;
        let _ = match boot.publish_client_vram() {
            Ok(bytes) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 client VRAM heap {} MiB",
                bytes >> 20
            ),
            Err(e) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 no client VRAM heap: {e:?}"
            ),
        };
    }
    Ok(report)
}

/// Before any queue takes a job, the kernel's included.
fn attach_gart(boot: &boot::ColdBoot) {
    if let Some(card) = boot::ColdBoot::drm_card() {
        crate::amdgpu_gart::attach(card, boot.gart_window());
    }
}

fn register_submitter(
    boot: &boot::ColdBoot,
    watches: [crate::amdgpu_ring_watch::RingWatch; RINGS],
) {
    if let (Some(card), Some(fence)) = (boot::ColdBoot::drm_card(), boot.client_fence_reader()) {
        let submitter = narf_lib::tcb_arena::TcbArc::new(Submitter {
            card,
            generation: *READ_GENERATION.lock(),
            fence,
            sdma_fence: boot.client_sdma_fence_reader(),
            media_fence: narf_lib::sync::IrqSafeSpinLock::new(boot.client_media_fence_reader()),
            jpeg_fence: narf_lib::sync::IrqSafeSpinLock::new(boot.client_jpeg_fence_reader()),
            jpeg_slots: narf_lib::sync::IrqSafeSpinLock::new(
                [None; crate::amdgpu_jpeg_navi48::SLOTS],
            ),
            contexts: [const { narf_lib::sync::IrqSafeSpinLock::new((0, 0)) }; RINGS],
            vmids: narf_lib::sync::SharedRegistryLock::new(crate::amdgpu_vmid::VmidManager::new(
                CLIENT_VMIDS.0,
                CLIENT_VMIDS.1,
            )),
            mm_vmids: narf_lib::sync::SharedRegistryLock::new(
                crate::amdgpu_vmid::VmidManager::new(CLIENT_VMIDS.0, CLIENT_VMIDS.1),
            ),
            watch: narf_lib::sync::IrqSafeSpinLock::new(watches),
            queues: (0..RINGS)
                .map(|_| crate::amdgpu_cs::SubmitQueue::new())
                .collect(),
            gangs: narf_lib::sync::IrqSafeSpinLock::new(gangs::Ledger::new()),
            gang_queue: gangs::GangQueue::new(),
            device_recovery: core::sync::atomic::AtomicBool::new(false),
            last_change: core::sync::atomic::AtomicU64::new(0),
            sampled_at: core::sync::atomic::AtomicU64::new(0),
        });
        *SUBMITTER.lock() = Some(submitter.clone());
        crate::amdgpu_info::publish_navi48_media(
            boot.proven_video(),
            boot.client_media_firmware_version(),
        );
        crate::amdgpu_cs::register_submitter_arena(card, submitter.clone());
        crate::domain::spawn(watchdog(submitter));
        if SHADER_PROOF.load(core::sync::atomic::Ordering::Acquire)
            && matches!(boot.shader_result(), Some(Ok(_)))
        {
            crate::domain::spawn(client_shaders::prove());
            crate::domain::spawn(client_draw::prove());
        }
    }
}

/// Retains whichever owner recovery reached if its future is canceled.
struct RecoveryOwner {
    boot: Option<alloc::boxed::Box<boot::ColdBoot>>,
    armed: bool,
}
impl Drop for RecoveryOwner {
    fn drop(&mut self) {
        if self.armed {
            RECOVERY_STATE.store(3, Ordering::Release);
            crate::amdgpu_info::withdraw_navi48_clock();
            crate::amdgpu_navi48_interrupts::lose();
        }
        if let Some(boot) = self.boot.take() {
            QUARANTINED.lock().push(boot);
        }
    }
}
/// Explicit whole-device recovery after a failed ring reset. SMU14 mode1
/// loses VRAM contents. Old firmware/display allocations remain quarantined;
/// client allocations keep their addresses but their contexts report reset.
/// Restarts firmware, IH, queues and their interrupt proofs before publishing
/// a new submitter. The display monitor relights the fresh display owner.
/// Failure or cancellation is terminal and cannot be retried.
///
/// # Safety
/// Stop ALL CPU access to this GPU's VRAM, including userspace mmap and GOP
/// writers, and exclude other PCI/config/firmware owners until successful
/// return. Keep these exclusions after failure or cancellation. Clients
/// must handle lost VRAM contents. The watchdog runs it automatically only
/// after `set_automatic_recovery` accepted that contract for every user (see
/// there). Hardware unvalidated.
pub async unsafe fn recover() -> Result<boot::Report, boot::Error> {
    let card = boot::ColdBoot::drm_card().ok_or(boot::Error::Invalid)?;
    let placement = crate::amdgpu_gem::lock_placement_live(card)
        .await
        .map_err(|_| boot::Error::DeviceGone)?;
    // SAFETY: forwarded caller contract; placement is held before OWNER.
    unsafe { recover_placed(placement) }.await
}
/// Recovery with the caller's already-owned placement exclusion. Suspend
/// uses this after a failed display retirement without reacquiring its gate.
/// # Safety
/// As recover, with the current card's placement guard.
async unsafe fn recover_placed(
    placement: crate::amdgpu_gem::PlacementGuard,
) -> Result<boot::Report, boot::Error> {
    let _in_reset = crate::amdgpu_ctx::InReset::begin();
    let (_gc, mut owner) = gc_owner().await.map_err(|_| boot::Error::DeviceGone)?;
    // SAFETY: forwarded caller contract.
    let quiesced = unsafe { quiesce(&mut owner, boot::ColdBoot::prepare_reset, placement) }.await?;
    // SAFETY: forwarded caller contract; every accessor was withdrawn.
    unsafe { restart(&mut owner, quiesced) }.await
}

/// The owner withdrawn for S3 or runtime PM and the allowed domains
/// eviction widened.
struct Suspended {
    quiesced: Quiesced,
    domains: Vec<(
        narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
        u64,
    )>,
    /// Runtime suspend through BACO/BAMACO: how PMFW was told to enter.
    baco: Option<Baco>,
}
/// How runtime suspend entered BACO (smu_v14_0_2_baco_enter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Baco {
    /// The runtime mode is BAMACO (EnterBaco's BACO_SEQ_BAMACO).
    pub bamaco: bool,
    /// The audio function is enabled (or absent): ArmD3, PMFW enters BACO
    /// when the PCI layer moves the functions to D3.
    pub armd3: bool,
}
// SAFETY: only moved between prepare_suspend and resume_from_suspend; the
// retained owner is never polled while parked here.
unsafe impl Send for Suspended {}
static SUSPENDED: narf_lib::sync::IrqSafeSpinLock<Option<Suspended>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Whether the async prepare (system or runtime) parked this card.
pub fn system_suspended() -> bool {
    SUSPENDED.lock().is_some()
}
/// Linux `amdgpu_pmops_suspend` for the dGPU: evict every client VRAM buffer
/// to system memory (amdgpu_device_evict_resources, waiting for its jobs),
/// pause kernel framebuffer writers, withdraw every engine user and the IH
/// service as recovery does, then save PCI state and clear bus mastering.
/// A refused eviction or preflight leaves the device running. After this,
/// only [`resume_from_suspend`] may touch the card.
/// The display commit stops every stream before client eviction. Dropping
/// the future retains unfinished work in executor cleanup, then resumes an
/// abandoned suspend; presentation stays gated until cleanup reaches safety.
/// Normal polling does not require a separate transition task to progress.
///
/// # Safety
/// As [`recover`]: no external CPU mapping user, PCI or firmware owner may
/// touch the card until resume. Runs from the async system-PM prepare phase.
/// After cancellation the same exclusions persist while executor cleanup
/// completes; a failed recovery retains the device's quarantine.
pub async unsafe fn prepare_suspend() -> Result<(), boot::Error> {
    // SAFETY: forwarded contract.
    unsafe { suspend_device(None, None) }.await
}
/// Linux `amdgpu_pmops_runtime_suspend` for BACO/BAMACO after its checks:
/// drain the rings (amdgpu_fence_wait_empty, bounded here), then
/// amdgpu_device_prepare + amdgpu_device_suspend(notify_clients = false),
/// i.e. the S3 eviction and quiesce without pausing the console, then
/// amdgpu_device_baco_enter. A drain timeout or refused eviction is
/// `Busy` with the device running. A BACO entry PMFW refuses brings the
/// card straight back (resume post, mode1 when SOS still runs) and is
/// returned as a hard error. After success only [`runtime_resume`] may
/// touch the card; the PCI layer then saves config state and enters D3.
///
/// # Safety
/// As [`prepare_suspend`]. The caller (runtime PM) proved no display is lit
/// and holds no console writer on this GPU's VRAM.
pub async unsafe fn runtime_suspend(baco: Baco) -> Result<(), boot::Error> {
    if !rings_idle(RING_DRAIN_MS, None).await {
        return Err(boot::Error::Busy);
    }
    // SAFETY: forwarded contract.
    unsafe { suspend_device(Some(baco), None) }.await
}
/// How long runtime suspend waits for submitted jobs (the GFX job timeout).
const RING_DRAIN_MS: u64 = 10_000;
/// Whether every ring's submitted jobs completed within `ms`, polling the
/// fences each millisecond. True without a submitter. A caller that holds the
/// clients' `gate` passes it: a job can be behind an edit that needs it.
async fn rings_idle(ms: u64, gate: Option<&crate::amdgpu_gem::PlacementGuard>) -> bool {
    let deadline = narf_time::Deadline::after_ms(ms);
    loop {
        if let Some(gate) = gate {
            crate::amdgpu_vm::make_edits(gate);
        }
        let submitter = SUBMITTER.lock().clone();
        let Some(submitter) = submitter else {
            return true;
        };
        if submitter.progress().is_none() {
            return false;
        }
        // Before the rings: a job leaves its queue once it is emitted.
        let emitted = submitter.gang_queue.is_empty()
            && submitter.queues.iter().all(|queue| queue.is_empty());
        if emitted && !submitter.watch.lock().iter().any(|w| w.busy()) {
            return true;
        }
        if deadline.expired() {
            return false;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
}
/// `amdgpu_device_supports_baco` for the running owner. Read through
/// the SMU lock alone: the byte depends on mutable SMU state (BACO
/// state, power status), and no platform-owner state is involved.
pub async fn bamaco_support() -> u8 {
    crate::amdgpu_smu_navi48::lock()
        .await
        .as_ref()
        .map_or(0, crate::amdgpu_smu_navi48::Smu::bamaco_support)
}
/// The running owner's PCI function and device authority.
pub(crate) async fn pci_function() -> Option<(
    narf_bus::BusDevice,
    narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
)> {
    OWNER.lock().await.as_ref().map(|b| b.pci_function())
}
/// Whether the native display monitor owns the outputs (otherwise the
/// connector state is unknown and runtime suspend scans the board ports).
pub fn native_display_running() -> bool {
    DISPLAY_GENERATION.load(Ordering::Acquire) != 0
}
/// Whether DRM presentation is held off for a suspend: from dm_suspend's
/// commit until resume (or a refused suspend), no frame is queued or
/// presented, so no plane takes a client framebuffer (and its pin) back
/// while VRAM is evicted, as Linux has userspace frozen meanwhile.
static PRESENT_GATED: AtomicBool = AtomicBool::new(false);
/// The operation retains the transition even if its caller cancels.
/// Resume waits for suspend/rollback before taking the parked owner.
static PM_TRANSITION: SharedMutex<()> = SharedMutex::new(());
/// Hold DRM presentation off (`gate`) or let it run again. Holding it off
/// completes every queued frame without showing it (its event fires; its
/// framebuffers never show), as its commit is dropped.
fn gate_presenters(gate: bool) {
    PRESENT_GATED.store(gate, Ordering::Release);
    if !gate {
        kick_display_clients();
        return;
    }
    for display in 0..PRESENT.len() as u8 {
        let frame = present_slot(display).next.lock().take();
        if let Some(frame) = frame {
            complete_flip(display, frame.ticket, None);
        }
    }
    for slot in &DRM_CURSORS {
        gate_cursor(slot);
    }
}
fn kick_display_clients() {
    kick_presenters();
    kick_drm_cursors();
}
/// The S3 and runtime suspend shared by amdgpu_device_prepare and
/// amdgpu_device_suspend; `baco` selects the runtime form. DRM
/// presentation is held off (`gate_presenters`) from dm_suspend's commit
/// on, and runs again if the suspend is refused.
///
/// # Safety
/// As [`prepare_suspend`].
async unsafe fn suspend_device(
    baco: Option<Baco>,
    reference: Option<SystemPmReference>,
) -> Result<(), boot::Error> {
    let gate = suspend_transition::Gate::claim(&PRESENT_GATED, kick_display_clients)
        .ok_or(boot::Error::Busy)?;
    gate_presenters(true);
    let cancelled = Arc::new(AtomicBool::new(false));
    let observe = cancelled.clone();
    let operation = async move {
        let _transition = PM_TRANSITION.lock().await;
        if observe.load(Ordering::Acquire) {
            return Err(boot::Error::Busy);
        }
        // SAFETY: the caller transfers its exclusions to the retained
        // operation; cancellation requests rollback without cancelling MMIO.
        let result = unsafe { suspend_gated(baco) }.await;
        if result.is_ok() {
            if observe.load(Ordering::Acquire) {
                // Resume now owns the parked gate. Do not let this guard's
                // later Drop clear a newer transition's gate after resume
                // has enabled presentation again.
                gate.park();
                // SAFETY: this operation parked the device and holds the
                // transition mutex; the system has not entered S3/D3.
                let _ = unsafe { resume_gated(baco.is_some()) }.await;
            } else {
                gate.park();
                if let Some(reference) = reference {
                    reference.park();
                }
            }
        }
        result
    };
    suspend_transition::Retained::new(operation, cancelled, |cleanup| {
        crate::domain::spawn(cleanup);
    })
    .await
}
/// `suspend_device` with presentation held off.
///
/// # Safety
/// As [`prepare_suspend`].
async unsafe fn suspend_gated(baco: Option<Baco>) -> Result<(), boot::Error> {
    if SUSPENDED.lock().is_some() {
        return Err(boot::Error::Busy);
    }
    let card = boot::ColdBoot::drm_card().ok_or(boot::Error::Invalid)?;
    // A presenter or cursor task may hold a client pin outside its mailbox
    // while waiting for WRITE fences or OWNER. Eviction must not skip those
    // temporary pins. Refuse before changing display/heap state if it cannot
    // drain.
    if !drain_display_clients().await {
        return Err(boot::Error::Busy);
    }
    // Match clients' order: placement before OWNER. Hold this through
    // eviction, parked suspend and resume, so reset cannot race the final
    // synchronous placement/PTE commit of a transfer or CS publication.
    let placement = crate::amdgpu_gem::lock_placement_live(card)
        .await
        .map_err(|_| boot::Error::DeviceGone)?;
    // The earlier runtime-idle sample preceded admission. With new CS
    // publication excluded, drain all submitted client jobs, including GTT-
    // only work that VRAM eviction would never visit. IRQs remain usable.
    if !rings_idle(RING_DRAIN_MS, Some(&placement)).await {
        return Err(boot::Error::Busy);
    }
    // drm_atomic_helper_suspend's disable commit (dm_cache_state): stop
    // every stream, without exposing the presenter's old staged buffer.
    // Stop console writers before withdrawing/releasing their surfaces.
    let pause_console = baco.is_none();
    if pause_console {
        console(true);
    }
    let restart_display = DISPLAY_GENERATION.load(Ordering::Acquire) != 0;
    {
        let mut owner = OWNER.lock().await;
        // Invalidate the monitor only under OWNER, after any old pass
        // finished and before the first teardown await releases the CPU.
        if restart_display {
            DISPLAY_GENERATION.fetch_add(1, Ordering::AcqRel);
        }
        let result = match owner.as_mut() {
            // SAFETY: OWNER and the PM gate exclude display producers.
            Some(boot) => unsafe { retire_suspend_displays(boot) }.await,
            None => Err(ModesetError::Boot(boot::Error::Busy)),
        };
        if let Err(error) = result {
            // A failed native step can retain an in-flight hardware guard;
            // resetting reconciles that journal rather than relighting over
            // it. Recovery retains the old owner/pins if it also fails.
            drop(owner);
            // SAFETY: prepare_suspend's exclusions include recover's.
            let recovered = unsafe { recover_placed(placement) }.await;
            if recovered.is_ok() && pause_console {
                console(false);
            }
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi48 suspend display retirement {error:?}; recovery {:?}",
                recovered.as_ref().map(|_| ())
            );
            return Err(boot::Error::Busy);
        }
    }
    // No new VRAM placement while the old ones leave.
    boot::withdraw_heap(card);
    let (domains, evicted) = crate::amdgpu_gem::evict_all(&placement).await;
    let republish = || async {
        if let Some(boot) = OWNER.lock().await.as_ref() {
            boot.republish_client_vram();
            if restart_display {
                // SAFETY: the same externally excluded owner is still up;
                // its retained stream witnesses describe completed stops.
                unsafe {
                    spawn_display_monitor(boot::Configuration {
                        displays: boot.display_modesets().into_iter().flatten().collect(),
                        failed: None,
                    })
                };
            }
        }
    };
    if let Err(error) = evicted {
        crate::amdgpu_gem::restore_domains(domains);
        republish().await;
        if pause_console {
            console(false);
        }
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: navi48 suspend refused: VRAM eviction {error:?}"
        );
        return Err(boot::Error::Busy);
    }
    let (_gc, mut owner) = gc_owner().await.map_err(|_| boot::Error::DeviceGone)?;
    // SAFETY: forwarded caller contract; client VRAM is empty.
    let quiesced =
        match unsafe { quiesce(&mut owner, boot::ColdBoot::prepare_suspend, placement) }.await {
            Ok(q) => q,
            Err(error) => {
                drop(owner);
                crate::amdgpu_gem::restore_domains(domains);
                republish().await;
                if pause_console {
                    console(false);
                }
                return Err(error);
            }
        };
    let mut quiesced = quiesced;
    let boot = quiesced
        .retained
        .boot
        .as_mut()
        .ok_or(boot::Error::Invalid)?;
    // SAFETY: quiesce withdrew every engine user, CPU view and IH.
    if let Err(error) = unsafe { boot.save_for_suspend() } {
        // Nothing can resume this owner without its PCI state: recover now.
        boot.cancel_suspend();
        let restarted = match boot.prepare_reset() {
            // SAFETY: the same quiesced owner and exclusions.
            Ok(()) => unsafe { restart(&mut owner, quiesced) }.await.map(|_| ()),
            Err(e) => Err(e),
        };
        drop(owner);
        crate::amdgpu_gem::restore_domains(domains);
        if pause_console {
            console(restarted.is_err());
        }
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: navi48 suspend refused: PCI state {error:?}; recovery {restarted:?}"
        );
        return Err(boot::Error::Busy);
    }
    if let Some(baco) = baco {
        // SAFETY: quiesced, evicted and PCI state saved (bus mastering off).
        if let Err(error) = unsafe { boot.enter_baco(baco.bamaco, baco.armd3) }.await {
            // PMFW kept the chip up: bring it back through the resume post
            // (mode1 while SOS runs), as a failed resume would.
            // SAFETY: the same quiesced owner; its PCI state was saved.
            let restarted = unsafe { restart(&mut owner, quiesced) }.await.map(|_| ());
            drop(owner);
            crate::amdgpu_gem::restore_domains(domains);
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi48 BACO entry {error:?}; device restart {restarted:?}"
            );
            return Err(error);
        }
    }
    *SUSPENDED.lock() = Some(Suspended {
        quiesced,
        domains,
        baco,
    });
    Ok(())
}
/// Linux `amdgpu_pmops_resume`: restore PCI state, post the cold card
/// (ATOM ASIC_Init, or mode1 + post when power was never removed), replay
/// GDDR6 training, then bring up a fresh owner exactly as recovery does.
/// Evicted buffers stay in system memory until validation promotes them.
///
/// # Safety
/// As [`prepare_suspend`]; after system resume restored the bus.
pub async unsafe fn resume_from_suspend() -> Result<boot::Report, boot::Error> {
    // SAFETY: forwarded contract.
    unsafe { resume_device(false) }.await
}
/// Linux `amdgpu_pmops_runtime_resume` for BACO/BAMACO, after the PCI layer
/// restored D0 and the config header: amdgpu_device_baco_exit (ExitBaco and
/// the BIOS scratch clear, or ArmD3(ULPS) after 10 ms), then
/// amdgpu_device_resume: the resume post decides ASIC_Init, GDDR6 training
/// replays and a fresh owner comes up without reloading the resident SMU
/// firmware. A failure is terminal, as a failed recovery.
///
/// # Safety
/// As [`resume_from_suspend`]; the parked suspend came from
/// [`runtime_suspend`].
pub async unsafe fn runtime_resume() -> Result<boot::Report, boot::Error> {
    // SAFETY: forwarded contract.
    unsafe { resume_device(true) }.await
}
async unsafe fn resume_device(runtime: bool) -> Result<boot::Report, boot::Error> {
    let operation = async move {
        let _transition = PM_TRANSITION.lock().await;
        // SAFETY: resume's caller transfers its exclusions to the retained
        // operation, so dropping the wait cannot drop the hardware owner.
        unsafe { resume_gated(runtime) }.await
    };
    suspend_transition::Retained::new(operation, Arc::new(AtomicBool::new(false)), |cleanup| {
        crate::domain::spawn(cleanup);
    })
    .await
}
/// Resume while the retained operation holds PM_TRANSITION.
async unsafe fn resume_gated(runtime: bool) -> Result<boot::Report, boot::Error> {
    let mut suspended = {
        let mut parked = SUSPENDED.lock();
        if parked.as_ref().is_none_or(|s| s.baco.is_some() != runtime) {
            return Err(boot::Error::Busy);
        }
        parked.take().unwrap()
    };
    if let Some(baco) = suspended.baco {
        let boot = suspended
            .quiesced
            .retained
            .boot
            .as_mut()
            .ok_or(boot::Error::Invalid)?;
        // SAFETY: parked by runtime_suspend; the PCI layer restored D0.
        if let Err(error) = unsafe { boot.exit_baco(baco.armd3) }.await {
            crate::amdgpu_gem::restore_domains(suspended.domains);
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi48 BACO exit {error:?}; device lost"
            );
            // Frames complete again (the lost device shows none).
            gate_presenters(false);
            // Dropping the retained owner quarantines it and marks it lost.
            return Err(error);
        }
    }
    let mut owner = OWNER.lock().await;
    // SAFETY: forwarded contract; the parked owner was quiesced and saved.
    let result = unsafe { restart(&mut owner, suspended.quiesced) }.await;
    drop(owner);
    crate::amdgpu_gem::restore_domains(suspended.domains);
    // Userspace thaws: DRM frames present again (or complete, on a lost
    // device).
    gate_presenters(false);
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: navi48 {}resume {:?}",
        if runtime { "runtime " } else { "" },
        result.as_ref().map(|_| ())
    );
    // A lost device keeps the console quarantined, as a failed recovery does.
    if result.is_ok() && !runtime {
        console(false);
    }
    result
}
/// device_prepare's reference follows its retained suspend through a
/// cancellation rollback. Only an accepted suspend hands it to resume.
struct SystemPmReference {
    held: bool,
}
impl SystemPmReference {
    fn park(mut self) {
        self.held = false;
    }
}
impl Drop for SystemPmReference {
    fn drop(&mut self) {
        if self.held {
            crate::amdgpu_navi48_runtime_pm::system_complete();
        }
    }
}
struct SystemPm;
impl narf_power::system_pm::AsyncSystemPm for SystemPm {
    fn domain(&self) -> narf_lib::id::DomainId {
        crate::domain::GRAPHICS
    }
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            // device_prepare: a runtime-PM reference for the transition,
            // resuming a runtime-suspended card first (pci_pm_prepare).
            let reference = SystemPmReference { held: true };
            crate::amdgpu_navi48_runtime_pm::system_prepare().await;
            // SAFETY: register_system_pm's caller accepted the contract.
            unsafe { suspend_device(None, Some(reference)) }
                .await
                .map_err(|_| narf_power::device_pm::DeviceSuspendError::Busy)
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            let reference = SystemPmReference { held: true };
            // SAFETY: as above.
            // Retain device_complete together with resume: cancellation
            // cannot release its reference before the hardware is restored.
            let operation = async move {
                let _reference = reference;
                // SAFETY: register_system_pm accepted resume's exclusions;
                // the retained operation keeps them through cancellation.
                unsafe { resume_from_suspend() }
                    .await
                    .map(|_| ())
                    .map_err(|_| narf_power::device_pm::DeviceSuspendError::DriverError)
            };
            suspend_transition::Retained::new(
                operation,
                Arc::new(AtomicBool::new(false)),
                |cleanup| {
                    crate::domain::spawn(cleanup);
                },
            )
            .await
        })
    }
}
/// Register Navi48 S3 with the async system-PM phase.
///
/// # Safety
/// The caller accepts [`prepare_suspend`]'s contract for every user, as
/// [`set_automatic_recovery`] does for recovery.
pub unsafe fn register_system_pm() {
    narf_power::system_pm::register_async_system_pm("amdgpu-navi48", TcbArc::new(SystemPm));
}

/// A withdrawn owner between `quiesce` and `restart`.
struct Quiesced {
    retained: RecoveryOwner,
    old_submitter: Option<narf_lib::tcb_arena::TcbArc<Submitter>>,
    old_clearer: ResetClearer,
    placement: ResetPlacement,
    restart_display: bool,
}
/// Admission stays excluded through parked suspend and restart. Before a
/// full-reset proof, abandonment makes the card terminal and quarantines
/// its guard. Fallible client admission wakes with NoDevice, never waiting
/// forever behind a retained, unknown hardware owner.
struct ResetPlacement {
    guard: Option<crate::amdgpu_gem::PlacementGuard>,
    release_safe: bool,
    restarted: bool,
    quarantine: fn(crate::amdgpu_gem::PlacementGuard),
}
static QUARANTINED_PLACEMENTS: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<crate::amdgpu_gem::PlacementGuard>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
impl ResetPlacement {
    /// # Safety
    /// A whole-device reset completed; no old DMA can reach its resources.
    unsafe fn stopped(&mut self) {
        self.release_safe = true;
    }
}
impl Drop for ResetPlacement {
    fn drop(&mut self) {
        if !self.restarted {
            if let Some(guard) = &self.guard {
                crate::amdgpu_gem::mark_placement_lost(guard.card());
            }
        }
        if !self.release_safe {
            if let Some(guard) = self.guard.take() {
                (self.quarantine)(guard);
            }
        }
    }
}
/// The old queue owns DMA leases independently of its registry entry.
/// A cancelled/failed reset leaves it quarantined, as RecoveryOwner does
/// for the corresponding ColdBoot. Never infer stop from lost progress.
struct ResetClearer {
    clearer: Option<VramClearer>,
    quarantine: fn(VramClearer),
}
static QUARANTINED_CLEARERS: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<VramClearer>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
impl ResetClearer {
    /// # Safety
    /// A whole-device reset completed; no old DMA can reach its resources.
    unsafe fn stopped(&mut self) {
        if let Some(clearer) = self.clearer.take() {
            // Clear the shared state as well as our clone: a stale caller
            // may still retain this queue, but cannot keep old DMA leases
            // or report skipped work successful after the reset proof.
            // SAFETY: this method's caller supplied the full-reset proof.
            let retired = unsafe { clearer.0.state.lock().retire_after_reset() };
            drop(retired);
            drop(clearer);
        }
    }
}
impl Drop for ResetClearer {
    fn drop(&mut self) {
        if let Some(clearer) = self.clearer.take() {
            (self.quarantine)(clearer);
        }
    }
}
/// Run `prepare` (which may refuse with everything still running), then
/// withdraw CS, client VRAM allocation, scanout, timestamps and the IH
/// service from the owner, leaving it retained for `restart`.
///
/// # Safety
/// As [`recover`].
async unsafe fn quiesce(
    owner: &mut Option<alloc::boxed::Box<boot::ColdBoot>>,
    prepare: fn(&mut boot::ColdBoot) -> Result<(), boot::Error>,
    placement: crate::amdgpu_gem::PlacementGuard,
) -> Result<Quiesced, boot::Error> {
    if RECOVERY_STATE.load(Ordering::Acquire) & 1 != 0 {
        return Err(boot::Error::Busy);
    }
    prepare(owner.as_mut().ok_or(boot::Error::Busy)?)?;
    let placement = ResetPlacement {
        guard: Some(placement),
        release_safe: false,
        restarted: false,
        quarantine: |guard| QUARANTINED_PLACEMENTS.lock().push(guard),
    };
    RECOVERY_STATE.store(1, Ordering::Release);
    idle::stop();
    crate::amdgpu_navi48_gfxoff::invalidate();
    let mut retained = RecoveryOwner {
        boot: owner.take(),
        armed: true,
    };
    let old_submitter = SUBMITTER.lock().take();
    if let Some(s) = &old_submitter {
        s.stop_all();
        for queue in s.queues.iter() {
            queue.close(narf_filesystem::FsError::NoDevice);
        }
        s.gang_queue.close(narf_filesystem::FsError::NoDevice);
    }
    if let Some(card) = boot::ColdBoot::drm_card() {
        crate::amdgpu_cs::unregister_submitter(card);
        boot::withdraw_heap(card);
        crate::amdgpu_gart::detach(card);
    }
    let old_clearer = ResetClearer {
        clearer: CLEARER.lock().take(),
        quarantine: |clearer| QUARANTINED_CLEARERS.lock().push(clearer),
    };
    if let Some(clearer) = &old_clearer.clearer {
        clearer.collect_finished();
    }
    *READ_GENERATION.lock() += 1;
    // Suspend's eviction used this engine while its heap was withdrawn.
    // Now every old reader is invalid and no new move may find it. Any
    // queued/inflight copy independently retains its stage and backings.
    if let Some(card) = boot::ColdBoot::drm_card() {
        crate::amdgpu_gem::register_vram_transfer(card, None);
    }
    let restart_display = DISPLAY_GENERATION.load(Ordering::Acquire) != 0;
    if restart_display {
        DISPLAY_GENERATION.fetch_add(1, Ordering::AcqRel);
    }
    crate::amdgpu_navi48_power::stop();
    crate::amdgpu_info::withdraw_navi48_clock();
    crate::amdgpu_info::publish_navi48_media(0, None);
    for display in 0..4 {
        present_slot(display).native.store(false, Ordering::Release);
    }
    crate::amdgpu_dcn_display::publish_external(None, None);
    crate::scanout_access::wait_retired().await;
    crate::amdgpu_navi48_interrupts::stop_for_reset()
        .await
        .map_err(boot::Error::Interrupts)?;
    // amdgpu_device_ip_suspend_phase1, which every reset and suspend runs:
    // GC clock gating released, then DF C-states disallowed, before the
    // device goes down. The fresh owner gates GC again at its late init.
    if let Some(boot) = retained.boot.as_mut() {
        boot.set_gfx_clock_gating(false).await;
        boot.disallow_df_cstate().await;
    }
    Ok(Quiesced {
        retained,
        old_submitter,
        old_clearer,
        placement,
        restart_display,
    })
}
/// Reset (or resume-post) the quiesced owner and bring a fresh one up:
/// firmware, IH, queue proofs, media proofs, submitter, VRAM heap, power
/// monitor and display monitor.
///
/// # Safety
/// As [`recover`]; `q` came from `quiesce` on this same OWNER.
async unsafe fn restart(
    owner: &mut Option<alloc::boxed::Box<boot::ColdBoot>>,
    q: Quiesced,
) -> Result<boot::Report, boot::Error> {
    let Quiesced {
        mut retained,
        old_submitter,
        mut old_clearer,
        mut placement,
        restart_display,
    } = q;
    let old = retained.boot.as_mut().unwrap();
    // S3 and runtime resume start from a clean quiesce (every engine
    // withdrawn with proof), unlike recovery from a fault.
    let clean = old.reset_mode() == Some(crate::amdgpu_reset_navi22::Mode::Resume);
    // SAFETY: OWNER excludes async access; readers, IH and publication were
    // withdrawn. The caller excludes all external CPU mappings and PCI users.
    unsafe { old.run_reset().await }?;
    // The reset invalidated the old SMU: clear the static before the
    // rebuild, so a sensor read during it finds no SMU (DeviceGone)
    // rather than the stale pre-reset one. ColdBoot::run installs the
    // fresh Smu when the rebuild completes.
    let _ = crate::amdgpu_smu_navi48::take().await;
    // SAFETY: the successful whole-device reset is the hardware-stop proof.
    // Keep the actual guard through new-owner publication; on later failure
    // the stopped old clients cannot reach the unpublished replacement.
    unsafe { placement.stopped() };
    // SAFETY: the successful full reset stopped every old queue. Later
    // boot failure cannot make those old DMA requests execute again.
    unsafe { old_clearer.stopped() };
    // SAFETY: full reset and ASIC_Init proved old hardware no longer executes.
    let new = unsafe { after_reset_boxed(old) }?;
    let old = retained.boot.replace(new).unwrap();
    if clean {
        // The cleanly quiesced owner went through a resume post: drop it
        // (no hardware access on drop) and reclaim the VRAM it published,
        // so repeated S3/runtime cycles do not exhaust the driver pool.
        drop(old);
        // SAFETY: the dropped owner was quiesced and the GPU was posted
        // after a power cycle or mode1; the new owner has published nothing.
        let reclaimed = unsafe { retained.boot.as_ref().unwrap().reclaim_retired_vram() };
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: navi48 resume reclaimed {} KiB of the previous owner's VRAM",
            reclaimed >> 10
        );
    } else {
        QUARANTINED.lock().push(old);
    }
    let boot = retained.boot.as_mut().unwrap();
    let report = boot.run().await?;
    crate::amdgpu_navi48_dispatch::TABLE.lock().restart();
    // The resumed/reset owner's late init gates GC again.
    boot.set_gfx_clock_gating(true).await;
    // SAFETY: new retained IH/queues on the same exclusively owned GPU.
    unsafe { boot.start_interrupt_service() }.await?;
    // SAFETY: OWNER retains the new queues/GMC and the independent IH service.
    unsafe { boot.prove_queue_interrupts().await }.map_err(boot::Error::Queues)?;
    // SAFETY: GC12 proof drained; SDMA exclusively owns the same GMC test pages.
    unsafe { boot.prove_sdma_interrupts().await }.map_err(boot::Error::Sdma)?;
    if SHADER_PROOF.load(Ordering::Acquire) {
        // SAFETY: new queues are drained and all test-page users stay under OWNER.
        unsafe { boot.prove_shaders().await }.map_err(boot::Error::Queues)?;
    }
    if MEDIA_PROOF.load(Ordering::Acquire)
        || MEDIA_CLIENTS.load(Ordering::Acquire)
        || DECODE_PROOF.load(Ordering::Acquire)
        || ENCODE_PROOF.load(Ordering::Acquire)
        || JPEG_PROOF.load(Ordering::Acquire)
        || JPEG_DECODE_PROOF.load(Ordering::Acquire)
    {
        // SAFETY: all old clients withdrawn, fresh native proofs drained,
        // and OWNER retains firmware/GMC and excludes every PM/queue writer.
        unsafe {
            boot.prove_media_transport(
                MEDIA_CLIENTS.load(Ordering::Acquire),
                DECODE_PROOF.load(Ordering::Acquire),
                ENCODE_PROOF.load(Ordering::Acquire),
                JPEG_PROOF.load(Ordering::Acquire),
                JPEG_DECODE_PROOF.load(Ordering::Acquire),
            )
            .await
        }?;
    }
    let mut watches = old_submitter.as_ref().map_or_else(
        || [const { crate::amdgpu_ring_watch::RingWatch::new() }; RINGS],
        |s| {
            let old = s.watch.lock();
            core::array::from_fn(|i| old[i].successor())
        },
    );
    let done = core::array::from_fn(|i| watches[i].progress(0, 0));
    RECOVERIES.fetch_add(1, Ordering::AcqRel);
    boot.republish_client_vram();
    attach_gart(boot);
    publish_clearer(boot);
    if let Some(card) = boot::ColdBoot::drm_card() {
        // Reset stopped every emitted job. The successor also remembers
        // which tickets never ran, including outstanding reservations; none
        // of those can still be emitted.
        crate::amdgpu_cs::retire(card, &|t| {
            ticket_retired(&watches, done, t) || ticket_past(&watches, t)
        });
    }
    register_submitter(boot, watches);
    *owner = retained.boot.take();
    retained.armed = false;
    RECOVERY_STATE.store(2, Ordering::Release);
    idle::start();
    crate::amdgpu_navi48_gfxoff::start();
    if let Some(boot) = owner.as_mut() {
        if let Some(seed) = boot.power_seed().await {
            crate::amdgpu_navi48_power::restart(seed);
        }
    }
    if restart_display {
        // SAFETY: caller's external writer exclusions and the existing native
        // display monitor contract persist. Only fresh modeset witnesses run.
        unsafe {
            spawn_display_monitor(boot::Configuration {
                displays: Vec::new(),
                failed: None,
            })
        };
    }
    placement.restarted = true;
    Ok(report)
}

/// [`boot::ColdBoot::after_reset`]'s new owner, written straight into its
/// allocation from this frame, as [`crate::out_of_line::OutOfLine::build`]
/// builds a future.
///
/// Out of line: `Box::new(old.after_reset()?)` in [`restart`]'s poll kept
/// the 7.5 KiB owner twice there, the call's result and the copy moved
/// into the box, and that copy was the top of the poll's frame.
///
/// # Safety
/// As [`boot::ColdBoot::after_reset`]: a full reset and ASIC_Init proved the
/// old hardware no longer executes.
#[inline(never)]
unsafe fn after_reset_boxed(
    old: &mut boot::ColdBoot,
) -> Result<alloc::boxed::Box<boot::ColdBoot>, boot::Error> {
    // SAFETY: the caller's. `after_reset` boxes the new owner itself.
    unsafe { old.after_reset() }
}

/// Linux `amdgpu.gpu_recovery` on a dGPU: a ring whose reset failed or a
/// terminal fault (RAS fatal error, refused coordinated recovery, lost interrupts)
/// starts [`recover`], at most [`MAX_AUTOMATIC_RECOVERIES`] times per boot,
/// as the RX 6000 path does: each recovery quarantines the old owners' VRAM.
static AUTOMATIC_RECOVERY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
pub const MAX_AUTOMATIC_RECOVERIES: u64 = 3;
static AUTOMATIC_RECOVERIES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Claim one automatic recovery; `false` once the boot's budget is spent.
fn claim_automatic_recovery() -> bool {
    AUTOMATIC_RECOVERIES
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            (used < MAX_AUTOMATIC_RECOVERIES).then_some(used + 1)
        })
        .is_ok()
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __reset_automatic_recoveries() {
    AUTOMATIC_RECOVERIES.store(0, Ordering::Release);
}
/// Enable or disable automatic recovery (`amdgpu.gpu_recovery`).
///
/// # Safety
/// The caller accepts [`recover`]'s contract for every user: in-flight work
/// is abandoned with errors, the display goes dark and relights, kernel CPU
/// writers of a boot framebuffer in this card's VRAM are behind the console
/// hook ([`set_recovery_console_hook`]) and the native scanout is withdrawn
/// by recovery itself. User CPU mappings of VRAM are not revoked, as in
/// Linux: their accesses during the reset reach an unresponsive BAR and
/// their contents are lost.
pub unsafe fn set_automatic_recovery(enabled: bool) {
    AUTOMATIC_RECOVERY.store(enabled, Ordering::Release);
}
/// Pauses (`true`) and resumes (`false`) every kernel CPU writer of the boot
/// framebuffer; installed by the fb owner.
type ConsoleHook = fn(bool);
static CONSOLE_HOOK: narf_lib::sync::IrqSafeSpinLock<Option<ConsoleHook>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
pub fn set_recovery_console_hook(hook: ConsoleHook) {
    *CONSOLE_HOOK.lock() = Some(hook);
}
fn console(pause: bool) {
    let hook = *CONSOLE_HOOK.lock();
    if let Some(hook) = hook {
        hook(pause);
    }
}
/// What a device-recovery request should do now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryDecision {
    Recover,
    Disabled,
    LimitReached,
    AlreadyRequested,
}
fn decide_recovery(requested: &core::sync::atomic::AtomicBool) -> RecoveryDecision {
    if requested.swap(true, Ordering::AcqRel) {
        RecoveryDecision::AlreadyRequested
    } else if !AUTOMATIC_RECOVERY.load(Ordering::Acquire) {
        RecoveryDecision::Disabled
    } else if !claim_automatic_recovery() {
        RecoveryDecision::LimitReached
    } else {
        RecoveryDecision::Recover
    }
}
impl Submitter {
    /// One whole-device recovery per submitter generation; the recovered
    /// owner registers a fresh submitter (and watchdog) of its own.
    fn request_device_recovery(&self, reason: &'static str) {
        use core::fmt::Write as _;
        match decide_recovery(&self.device_recovery) {
            RecoveryDecision::AlreadyRequested => {}
            RecoveryDecision::Disabled => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 {reason}; GPU recovery disabled (amdgpu.gpu_recovery=0)"
                );
            }
            RecoveryDecision::LimitReached => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 {reason}; GPU recovery limit ({MAX_AUTOMATIC_RECOVERIES} per boot) reached, the GPU stays stopped"
                );
            }
            RecoveryDecision::Recover => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 {reason}; starting GPU recovery"
                );
                crate::domain::spawn(async {
                    use core::fmt::Write as _;
                    // Kernel CPU writers stay off the boot framebuffer for
                    // the whole reset.
                    console(true);
                    // SAFETY: set_automatic_recovery's caller accepted
                    // recover()'s contract on behalf of every user.
                    let result = unsafe { recover() }.await;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 GPU recovery {:?}",
                        result.as_ref().map(|_| ())
                    );
                    // A lost device keeps the console quarantined.
                    if result.is_ok() {
                        console(false);
                    }
                });
            }
        }
    }
}

/// The Navi48 kernel queues behind AMDGPU_CS: up to eight IBs per
/// submission, all for one ring — graphics, compute or SDMA0 — run
/// in the open's address space on a GFX hub VMID from 1–7 (8–15 are KFD's,
/// as gmc_v12_0 sets first_kfd_vmid), granted by `amdgpu_vmid::VmidManager`
/// as amdgpu_vmid_grab does: a space keeps reusing its VMID without a
/// flush until it removes a mapping, and a submission that finds no idle
/// VMID waits for one.
///
/// A job's ticket is its pipe in the high 32 bits and its ring sequence in
/// the low. `amdgpu_cs` records each job on its address space, so the
/// buffers and page tables it may reach are freed only once its fence
/// passes; every fence read here retires what completed jobs held.
///
/// A job maps its VMID to its open's PASID in the IH LUT whenever the
/// VMID last mapped another (or that write may not have run yet), so its
/// faults carry the client's PASID and reach that open's GPUVM_FAULT query.
///
/// A watchdog (`watchdog`) times out a ring's front job after
/// `amdgpu_ring_watch::JOB_TIMEOUT_NS`: it ends with ETIME and retirement
/// freezes. Healthy contexts' queued jobs replay under their original tickets;
/// other jobs from the guilty context end with ECANCELED. The graphics ring is then reset through MES, the
/// compute ring by MMIO and remapped, SDMA0's ring by MMIO and reprogrammed,
/// and tested (`ColdBoot::recover_client_ring`, `recover_client_sdma`);
/// after replay is published it takes jobs again. A test fence never retires
/// an innocent job's memory.
///
/// AMDGPU_INFO keeps reporting acceleration unavailable, so Mesa does not
/// submit here.
struct Submitter {
    card: u32,
    generation: u64,
    fence: crate::amdgpu_gfx12_queue::FenceReader,
    /// SDMA0's job fence (no DMA ring without SDMA0). Its jobs are refused
    /// as busy until both SDMA proofs pass, as the GC12 queues' are.
    sdma_fence: Option<crate::amdgpu_sdma_navi48::FenceReader>,
    media_fence: narf_lib::sync::IrqSafeSpinLock<Option<crate::amdgpu_vcn_navi48::FenceReader>>,
    /// JPEG0's decode ring fence, once its proofs reopened it for clients.
    jpeg_fence: narf_lib::sync::IrqSafeSpinLock<Option<crate::amdgpu_jpeg_navi48::FenceReader>>,
    /// The ticket of the job whose validated IB copies occupy each kernel
    /// slot. A slot is reused only once that ticket completed; replay after
    /// a reset reuses the retained copy. Touched only under OWNER.
    jpeg_slots: narf_lib::sync::IrqSafeSpinLock<[Option<u64>; crate::amdgpu_jpeg_navi48::SLOTS]>,
    /// Touched only under OWNER, beside the submission it grants.
    vmids: narf_lib::sync::SharedRegistryLock<crate::amdgpu_vmid::VmidManager>,
    /// MMHUB VMIDs are independent of the graphics/compute/SDMA namespace.
    mm_vmids: narf_lib::sync::SharedRegistryLock<crate::amdgpu_vmid::VmidManager>,
    /// Each ring's last job's context, `(VmState::owner, ctx_id)`: the
    /// scheduler entity Linux compares for AMDGPU_HAVE_CTX_SWITCH. One
    /// lock per ring: a submit on GFX never waits on a submit on SDMA.
    /// Touched only under OWNER.
    contexts: [narf_lib::sync::IrqSafeSpinLock<(u64, u32)>; RINGS],
    /// Each ring's jobs in flight and whether it hung. A single short
    /// lock: the ledger is only read and translated here, never sampled
    /// under it, and splitting it would touch every reset/replay path.
    /// The emit path (OWNER + per-ring contexts) is per-ring.
    watch: narf_lib::sync::IrqSafeSpinLock<[crate::amdgpu_ring_watch::RingWatch; RINGS]>,
    /// One hardware emitter per ring selects ready context heads.
    queues: alloc::boxed::Box<[crate::amdgpu_cs::SubmitQueue]>,
    /// Every unfinished graphics/compute gang and its aggregate leader.
    gangs: narf_lib::sync::IrqSafeSpinLock<gangs::Ledger>,
    /// Gangs waiting to emit, served by one drainer in reservation
    /// order; `submit` only reserves both tickets and enqueues.
    gang_queue: gangs::GangQueue,
    /// This generation already asked for whole-device recovery.
    device_recovery: core::sync::atomic::AtomicBool,
    /// `amdgpu_fence_navi22::change_sequence()` at the last full sample,
    /// and the monotonic instant of that sample: `progress()` returns the
    /// cached per-ring sequences without touching the device while neither
    /// has moved (bounded by `SAMPLE_MAX_AGE_NS` below).
    last_change: core::sync::atomic::AtomicU64,
    sampled_at: core::sync::atomic::AtomicU64,
}
/// Why a ring's reset failed.
#[derive(Debug)]
#[allow(dead_code, reason = "read through Debug in the reset log")]
enum RingError {
    Queue(crate::amdgpu_gfx12_queue::Error),
    Sdma(crate::amdgpu_sdma_navi48::Error),
    Interrupts(crate::amdgpu_ih7::Error),
    Media(boot::Error),
    Client(narf_filesystem::FsError),
}
/// Client VMIDs on each independent hub: 1 up to first_kfd_vmid (8) exclusive.
const CLIENT_VMIDS: (u8, u8) = (1, 7);
/// GC12 tickets occupy indices 0/1, SDMA0 index 2, unified VCN0 index 3,
/// JPEG0's decode ring index 4.
const PIPES: [crate::amdgpu_gfx12_queue::Pipe; 2] = [
    crate::amdgpu_gfx12_queue::Pipe::Graphics,
    crate::amdgpu_gfx12_queue::Pipe::Compute,
];
const SDMA_RING: u32 = 2;
const MEDIA_RING: u32 = 3;
const JPEG_RING: u32 = 4;
const RINGS: usize = 5;
/// How long a cached fence sample stays fresh without an interrupt: a lost
/// IRQ must not leave a query stale forever. One watchdog interval
/// (`amdgpu_navi48_dispatch::WATCHDOG_MS`).
const SAMPLE_MAX_AGE_NS: u64 = 100_000_000; // linux: n/a (NARF poll policy)
/// Whether `ticket` is complete, given each ring's completed sequence
/// (32-bit sequences wrap).
#[cfg(feature = "kernel-test")]
fn job_done(completed: [u32; RINGS], ticket: u64) -> bool {
    let pipe = (ticket >> 32) as usize;
    completed
        .get(pipe)
        .is_some_and(|&c| c.wrapping_sub(ticket as u32) as i32 >= 0)
}
fn ticket_retired(
    watches: &[crate::amdgpu_ring_watch::RingWatch; RINGS],
    completed: [u32; RINGS],
    ticket: u64,
) -> bool {
    let ring = (ticket >> 32) as usize;
    watches
        .get(ring)
        .is_some_and(|watch| watch.retired(completed[ring], ticket as u32))
}
/// `RingWatch::past` of `ticket`'s ring.
fn ticket_past(watches: &[crate::amdgpu_ring_watch::RingWatch; RINGS], ticket: u64) -> bool {
    watches
        .get((ticket >> 32) as usize)
        .is_some_and(|watch| watch.past(ticket as u32))
}
impl Submitter {
    /// Each ring's last translated completed sequence, from the watch
    /// ledgers: the per-ring fence cache. Readers use it without touching
    /// the device; only a sample that proves more moves a ring forward.
    fn cached_completed(&self) -> [u32; RINGS] {
        let watches = self.watch.lock();
        core::array::from_fn(|i| watches[i].completed())
    }
    /// Every ring's completed sequence, retiring what completed jobs held.
    /// None when the device stopped answering. A fence query reads the
    /// cache, not the device: a full sample runs only when an interrupt
    /// landed since the last one, or the cached snapshot is older than
    /// `SAMPLE_MAX_AGE_NS` (a lost IRQ must not leave a query stale
    /// forever). The cached path still retires, so a job emitted after the
    /// last sample retires as soon as its sequence is already covered —
    /// with no MMIO at all.
    fn progress(&self) -> Option<[u32; RINGS]> {
        use core::sync::atomic::Ordering;
        let generation = READ_GENERATION.lock();
        if *generation != self.generation {
            return None;
        }
        let frozen = {
            let mut watches = self.watch.lock();
            if crate::amdgpu_navi48_interrupts::blocked() {
                for watch in watches.iter_mut() {
                    watch.freeze();
                }
            }
            core::array::from_fn::<_, RINGS, _>(|i| watches[i].refusing().is_some())
        };
        if !frozen.iter().any(|f| *f) {
            let now = narf_time::monotonic_ns();
            let changed = crate::amdgpu_fence_navi22::change_sequence();
            if self.last_change.load(Ordering::Acquire) == changed
                && now.saturating_sub(self.sampled_at.load(Ordering::Acquire)) < SAMPLE_MAX_AGE_NS
            {
                let completed = self.cached_completed();
                drop(generation);
                {
                    let mut gangs = self.gangs.lock();
                    let mut watches = self.watch.lock();
                    gangs.preserve_errors(&mut watches);
                    gangs.retire(|t| ticket_retired(&watches, completed, t));
                }
                crate::amdgpu_cs::retire(self.card, &|t| self.complete_or_past(completed, t));
                return Some(completed);
            }
        }
        let mut completed = [0; RINGS];
        let live = (|| {
            for (ring, (c, pipe)) in completed.iter_mut().zip(PIPES).enumerate() {
                if !frozen[ring] {
                    *c = self.fence.completed(pipe).ok()?;
                }
            }
            match &self.sdma_fence {
                Some(sdma) if !frozen[SDMA_RING as usize] => {
                    completed[SDMA_RING as usize] = sdma.completed().ok()?;
                }
                _ => {}
            }
            let media_fence = *self.media_fence.lock();
            match media_fence {
                Some(media) if !frozen[MEDIA_RING as usize] => {
                    completed[MEDIA_RING as usize] = media.completed().ok()?;
                }
                _ => {}
            }
            let jpeg_fence = *self.jpeg_fence.lock();
            match jpeg_fence {
                Some(jpeg) if !frozen[JPEG_RING as usize] => {
                    completed[JPEG_RING as usize] = jpeg.completed().ok()?;
                }
                _ => {}
            }
            Some(())
        })();
        if live.is_none() {
            // Publish terminal failure before signalled() can wake a waiter.
            // Keep every allocation pinned; an error is no retirement proof.
            crate::amdgpu_navi48_interrupts::lose();
            drop(generation);
            self.stop_all();
            return None;
        }
        // Lock after reading hardware: reset keeps each affected ledger frozen
        // until every replay fence is assigned. Old samples cannot complete a
        // new replay whose hardware sequence is strictly later.
        let now = narf_time::monotonic_ns();
        {
            let mut watches = self.watch.lock();
            if crate::amdgpu_navi48_interrupts::blocked() {
                for watch in watches.iter_mut() {
                    watch.freeze();
                }
            }
            for (watch, done) in watches.iter_mut().zip(&mut completed) {
                *done = watch.progress(*done, now);
            }
        }
        self.last_change.store(
            crate::amdgpu_fence_navi22::change_sequence(),
            Ordering::Release,
        );
        self.sampled_at
            .store(narf_time::monotonic_ns(), Ordering::Release);
        drop(generation);
        {
            // Canonical nested order is gangs -> watch, with READ_GENERATION
            // already released. Copy follower errors before dropping group
            // metadata, including late errors after physical completion.
            let mut gangs = self.gangs.lock();
            let mut watches = self.watch.lock();
            gangs.preserve_errors(&mut watches);
            gangs.retire(|t| ticket_retired(&watches, completed, t));
        }
        crate::amdgpu_cs::retire(self.card, &|t| self.complete_or_past(completed, t));
        Some(completed)
    }
    /// One ring's completed sequence, sampled and adopted into the cache.
    /// `None` when the device stopped answering (the submitter stops all
    /// rings, as `progress()` does) or the generation moved: the caller
    /// still checks the ledger first, so a terminal error is not masked.
    /// A frozen ring returns its cached sequence without sampling.
    fn progress_ring(&self, ring: usize) -> Option<u32> {
        if ring >= RINGS {
            return None;
        }
        // Keep the reader generation pinned through the hardware sample
        // and its translation, as the full-device progress path does.
        let generation = READ_GENERATION.lock();
        if *generation != self.generation {
            return None;
        }
        if crate::amdgpu_navi48_interrupts::blocked() {
            let mut watches = self.watch.lock();
            for watch in watches.iter_mut() {
                watch.freeze();
            }
            return Some(watches[ring].completed());
        }
        let frozen = self.watch.lock()[ring].refusing().is_some();
        if frozen {
            return Some(self.watch.lock()[ring].completed());
        }
        let sampled = match ring {
            0 | 1 => self.fence.completed(PIPES[ring]).ok(),
            2 => match &self.sdma_fence {
                Some(sdma) => sdma.completed().ok(),
                None => Some(0),
            },
            3 => {
                let media = *self.media_fence.lock();
                match media {
                    Some(media) => media.completed().ok(),
                    None => Some(0),
                }
            }
            4 => {
                let jpeg = *self.jpeg_fence.lock();
                match jpeg {
                    Some(jpeg) => jpeg.completed().ok(),
                    None => Some(0),
                }
            }
            _ => return None,
        };
        let Some(raw) = sampled else {
            crate::amdgpu_navi48_interrupts::lose();
            drop(generation);
            self.stop_all();
            return None;
        };
        let now = narf_time::monotonic_ns();
        let completed = {
            let mut watches = self.watch.lock();
            if crate::amdgpu_navi48_interrupts::blocked() {
                for watch in watches.iter_mut() {
                    watch.freeze();
                }
            }
            let mut completed = core::array::from_fn(|i| watches[i].completed());
            completed[ring] = watches[ring].progress(raw, now);
            completed
        };
        drop(generation);
        {
            let mut gangs = self.gangs.lock();
            let mut watches = self.watch.lock();
            gangs.preserve_errors(&mut watches);
            gangs.retire(|t| ticket_retired(&watches, completed, t));
        }
        crate::amdgpu_cs::retire(self.card, &|t| self.complete_or_past(completed, t));
        Some(completed[ring])
    }
    /// Time out the front job of every ring that has held it too long,
    /// and recover the rings that can be.
    async fn watch(&self) {
        use core::fmt::Write as _;
        if crate::amdgpu_navi48_interrupts::recovery_needed().await {
            self.recover_faults().await;
            return;
        }
        if crate::amdgpu_navi48_interrupts::blocked() {
            self.stop_all();
            // Terminal: RAS fatal error, lost interrupts or refused fault recovery.
            if crate::amdgpu_navi48_interrupts::failed() {
                self.request_device_recovery("terminal device fault");
            }
            return;
        }
        if !self.watch.lock().iter().any(|w| w.busy()) {
            return;
        }
        let Some(completed) = self.progress() else {
            return;
        };
        let now = narf_time::monotonic_ns();
        for (ring, &done) in completed.iter().enumerate() {
            let hung = self.watch.lock()[ring].check(now);
            let Some((seq, vmid)) = hung else {
                continue;
            };
            let gang_busy = self.gangs.lock().busy();
            if gang_busy {
                self.abort_gangs("GC12 gang timeout; independent replay forbidden");
                return;
            }
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi48 ring {ring} timeout, signaled seq={}, job {seq} hung",
                done
            );
            let recovered = {
                let Ok((_gc, mut owner)) = gc_owner().await else {
                    self.stop_all();
                    return;
                };
                if *READ_GENERATION.lock() != self.generation {
                    return;
                }
                let gang_busy = self.gangs.lock().busy();
                if gang_busy {
                    self.abort_gangs("GC12 gang appeared before ring reset");
                    return;
                }
                if crate::amdgpu_navi48_interrupts::blocked() {
                    drop(owner);
                    self.recover_faults().await;
                    return;
                }
                // VCN's restart closes the shared media range, so it also
                // retires and re-proves a live JPEG ring and replays its jobs.
                let affected: &[usize] = if ring == MEDIA_RING as usize {
                    &[MEDIA_RING as usize, JPEG_RING as usize]
                } else {
                    core::slice::from_ref(&ring)
                };
                {
                    // Drain old synchronous samples before the first reset
                    // write. New readers see the frozen ledger under this
                    // same lock and never read a powered-down media block.
                    let _generation = READ_GENERATION.lock();
                    for &r in affected {
                        self.watch.lock()[r].freeze();
                    }
                }
                let reset = match (owner.as_mut(), PIPES.get(ring)) {
                    (Some(boot), _) if ring == MEDIA_RING as usize => {
                        // VCN restart clears codec context. Keep every old
                        // media allocation until retirement and both proofs.
                        self.watch.lock()[ring].stop();
                        // SAFETY: OWNER excludes all writers, both media
                        // ledgers stay frozen and VCN contexts are cancelled.
                        unsafe { boot.recover_client_media().await }.map_err(RingError::Media)
                    }
                    (Some(boot), _) if ring == JPEG_RING as usize => {
                        // JPEG has no per-context firmware state: innocent
                        // jobs replay from their retained kernel IB copies.
                        // SAFETY: OWNER excludes all writers; the frozen
                        // ledger retains every job's slot and mappings.
                        unsafe { boot.recover_client_jpeg().await }.map_err(RingError::Media)
                    }
                    // SAFETY: OWNER serializes the queues, SDMA0 and MES;
                    // every job on the ring holds its memory until its
                    // fence, which only the ring test's proves passed.
                    (Some(boot), Some(&pipe)) => unsafe { boot.recover_client_ring(pipe, vmid) }
                        .await
                        .map_err(RingError::Queue),
                    // SAFETY: as above.
                    (Some(boot), None) => unsafe { boot.recover_client_sdma(requeue_clears) }
                        .await
                        .map_err(RingError::Sdma),
                    (None, _) => Err(RingError::Queue(
                        crate::amdgpu_gfx12_queue::Error::DeviceGone,
                    )),
                };
                match (reset, owner.as_mut()) {
                    (Ok(test), Some(boot)) => {
                        let mut result = Ok(test);
                        'replay: for &r in affected {
                            let jobs = self.watch.lock()[r].replay();
                            for (ticket, job) in jobs {
                                // SAFETY: OWNER stays held across reset and
                                // replay; the frozen ledger retains all
                                // buffers, VMIDs and staged JPEG copies.
                                let submitted =
                                    unsafe { media_clients::publish_client(boot, r as u32, job) }
                                        .map_err(RingError::Client);
                                match submitted {
                                    Ok(seq) => self.watch.lock()[r].replayed(ticket, seq),
                                    Err(e) => {
                                        result = Err(e);
                                        break 'replay;
                                    }
                                }
                            }
                        }
                        if result.is_ok() {
                            // Drain samples that skipped this frozen ring;
                            // their placeholder zero must not become a fence
                            // sample after reopening at physical sequence wrap.
                            let _generation = READ_GENERATION.lock();
                            for &r in affected {
                                // Next normal submission must establish its context.
                                *self.contexts[r].lock() = (0, 0);
                                self.watch.lock()[r].recovered(narf_time::monotonic_ns());
                            }
                        }
                        if result.is_ok() && ring == MEDIA_RING as usize {
                            media_clients::activate_media(boot);
                        }
                        result
                    }
                    (Err(e), _) => Err(e),
                    (Ok(_), None) => unreachable!(),
                }
            };
            match recovered {
                Ok(test) => {
                    let _ = self.progress();
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 ring {ring} reset succeeded (test fence {test})"
                    );
                }
                Err(e) => {
                    if ring == MEDIA_RING as usize || ring == JPEG_RING as usize {
                        crate::amdgpu_navi48_interrupts::quarantine().await;
                        for watch in self.watch.lock().iter_mut() {
                            watch.stop();
                        }
                    }
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 ring {ring} reset failed ({e:?}); ring stopped"
                    );
                    self.request_device_recovery("ring reset failed");
                }
            }
        }
    }
    /// How job `ticket` ended if not by completing (see `RingWatch`).
    fn job_error(&self, ticket: u64) -> Option<narf_filesystem::FsError> {
        let ring = (ticket >> 32) as usize;
        let error = self.watch.lock().get(ring)?.error(ticket as u32);
        error.or_else(|| {
            (*READ_GENERATION.lock() != self.generation)
                .then_some(narf_filesystem::FsError::NoDevice)
        })
    }
    /// Emit eligible entity heads and record their hardware fences.
    async fn drain(this: narf_lib::tcb_arena::TcbArc<Self>, ring: usize) {
        loop {
            let Some((guard, ready)) = this.queues[ring].next(this.card).await else {
                return;
            };
            let job = guard.job();
            if job.health.lost_vram() {
                job.health.mark_canceled();
                let ticket = job.ticket;
                this.fail_queued(ring, ticket, narf_filesystem::FsError::Canceled);
                guard.disarm();
                continue;
            }
            if let Some(error) = job.health.error() {
                let ticket = job.ticket;
                this.fail_queued(ring, ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) = ready {
                let ticket = job.ticket;
                this.fail_queued(ring, ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) = this.emit(job, ring as u32).await {
                let ticket = job.ticket;
                this.fail_queued(ring, ticket, error);
            }
            guard.disarm();
        }
    }
    /// A queued job failed before emission: record the error and abandon
    /// its reservation, so the next publication does not consume its ticket.
    fn fail_queued(&self, ring: usize, ticket: u64, error: narf_filesystem::FsError) {
        let mut watches = self.watch.lock();
        watches[ring].fail_ticket(ticket as u32, error);
        watches[ring].unreserve(ticket as u32);
    }
    /// Emit one queued job on `ring`: the old single-ring `submit` body,
    /// now run by the ring's drainer instead of the ioctl. The ticket was
    /// reserved at queue time; publication attaches the hardware fence
    /// to it.
    async fn emit(
        &self,
        queued: &crate::amdgpu_cs::QueuedJob,
        ring: u32,
    ) -> Result<(), narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        let vm = &queued.vm;
        let submission = &queued.submission;
        let health = &queued.health;
        let ticket = queued.ticket;
        let pd_addr = vm.root_pde().ok_or(FsError::InvalidData)?;
        let pasid = vm.pasid().ok_or(FsError::NoSpace)?;
        let request = crate::amdgpu_vmid::GrabRequest {
            owner: vm.owner(),
            pd_addr,
            tlb_seq: vm.tlb_seq(),
            pasid,
            ring,
        };
        let mut job = client_job(pasid, pd_addr, &submission.ibs)?;
        // amdgpu_cs_patch_ibs + amdgpu_jpeg_dec_parse_cs: JPEG IBs run as
        // validated kernel copies, read now through the client's mapping.
        let copies = if ring == JPEG_RING {
            let mut copies = alloc::vec::Vec::new();
            for &(va, dwords) in &job.ibs[..usize::from(job.ib_count)] {
                let words = crate::amdgpu_vcn_navi22_cs::read_words(vm, va, dwords)?;
                crate::amdgpu_jpeg_navi48::validate_ib(&words).map_err(|_| FsError::InvalidData)?;
                copies.push(words);
            }
            copies
        } else {
            alloc::vec::Vec::new()
        };
        let deadline =
            narf_time::monotonic_ns().saturating_add(crate::amdgpu_ring_watch::JOB_TIMEOUT_NS);
        let entity = (request.owner, submission.ctx_id);
        loop {
            if health.lost_vram() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = health.error() {
                return Err(error);
            }
            if crate::amdgpu_navi48_interrupts::blocked() {
                return Err(if crate::amdgpu_navi48_interrupts::failed() {
                    FsError::NoDevice
                } else {
                    FsError::Busy
                });
            }
            // A hung ring takes no more jobs until it is recovered.
            if let Some(error) = self.watch.lock()[ring as usize].refusing() {
                return Err(error);
            }
            // Sample progress WITHOUT the owner: a stale sample is
            // conservative for VMID reuse (it can only say "not done"
            // for a job that since completed), and a fence sample on
            // this ring must never block another ring's emit.
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            let done = |t| self.complete(completed, t);
            // A JPEG slot is free once the job whose copy it holds is done.
            let slot = (ring == JPEG_RING).then(|| {
                self.jpeg_slots
                    .lock()
                    .iter()
                    .position(|t| t.is_none_or(done))
            });
            if slot == Some(None) {
                if narf_time::monotonic_ns() >= deadline {
                    return Err(FsError::Busy);
                }
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
                continue;
            }
            // Media restore uses cached GC configuration. Video/JPEG
            // traffic alone must not keep the graphics island awake.
            let (_gc, mut owner) = if ring < SDMA_RING {
                let (gc, owner) = gc_owner().await?;
                (Some(gc), owner)
            } else {
                (None, OWNER.lock().await)
            };
            let boot = owner.as_mut().ok_or(FsError::NoDevice)?;
            if matches!(ring, MEDIA_RING | JPEG_RING) {
                boot.begin_media_use(ring == JPEG_RING)
                    .await
                    .map_err(|_| FsError::NoDevice)?;
            }
            let grant = self.vmids_for(ring).lock().grab(request, &done);
            let Some(grant) = grant else {
                // amdgpu_vmid_grab_idle: wait for a VMID to go idle.
                drop(owner);
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
                continue;
            };
            job.vmid = grant.vmid;
            job.flush = grant.needs_flush;
            job.map_pasid = grant.map_pasid;
            job.ctx_switch = *self.contexts[ring as usize].lock() != entity;
            // The media rings write no user fence and nothing in the window.
            let writes = if ring <= SDMA_RING {
                let buffer = submission.fence_buffer.as_ref();
                match crate::amdgpu_gart::writes(self.card, buffer, ticket) {
                    // Running jobs use every entry: wait, as for a VMID.
                    Err(FsError::OutOfMemory) if narf_time::monotonic_ns() < deadline => {
                        drop(owner);
                        narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant())
                            .await;
                        continue;
                    }
                    writes => writes?,
                }
            } else {
                Default::default()
            };
            job.user_fence = writes.user_fence;
            job.gart_flush = writes.flush;
            if let Some(Some(slot)) = slot {
                // SAFETY: OWNER; the slot's previous job completed and
                // the slot is recorded for this job once it publishes.
                match unsafe { boot.stage_client_jpeg(slot, &copies) } {
                    Ok(kernel) => {
                        for (n, ib) in kernel.into_iter().enumerate() {
                            job.ibs[n] = ib;
                        }
                    }
                    Err(crate::amdgpu_jpeg_navi48::Error::Invalid) => {
                        return Err(FsError::InvalidData);
                    }
                    Err(crate::amdgpu_jpeg_navi48::Error::Busy) => return Err(FsError::Busy),
                    Err(_) => return Err(FsError::NoDevice),
                }
            }
            // SAFETY: OWNER, the granted hub VMID and generic CS's
            // retained resource list cover synchronous publication.
            let result = unsafe { media_clients::publish_client(boot, ring, job) };
            if ring == JPEG_RING && matches!(result, Err(FsError::Busy)) {
                // Ring space: wait for the decoder without the owner.
                drop(owner);
                if narf_time::monotonic_ns() >= deadline {
                    return Err(FsError::Busy);
                }
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
                continue;
            }
            let physical = result?;
            self.watch.lock()[ring as usize].submitted(
                ticket as u32,
                physical,
                job,
                health.clone(),
                narf_time::monotonic_ns(),
            );
            if let Some(Some(slot)) = slot {
                self.jpeg_slots.lock()[slot] = Some(ticket);
            }
            self.vmids_for(ring).lock().commit(request, grant, ticket);
            *self.contexts[ring as usize].lock() = entity;
            if writes.flush.is_some() {
                crate::amdgpu_gart::settle_after(self.card, ticket);
            }
            let _ = self.progress();
            return Ok(());
        }
    }
}

/// `amdgpu_fence_process` from the interrupt worker: the holds of a finished
/// job go at the interrupt and not when a client next asks.
pub(crate) fn fence_interrupt() {
    let submitter = SUBMITTER.lock().clone();
    if let Some(submitter) = submitter {
        let _ = submitter.progress();
    }
}

/// Check the card's rings for timed-out jobs every 100 ms while `submitter`
/// stays the card's registered one.
async fn watchdog(submitter: narf_lib::tcb_arena::TcbArc<Submitter>) {
    loop {
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(100_000).as_instant()).await;
        if !crate::amdgpu_cs::submitter_is(submitter.card, &submitter) {
            return;
        }
        submitter.watch().await;
    }
}
// Use the bounded address conversion from NARF's gang path
// (https://github.com/hodgesds/narf, drivers/gpu/src/amdgpu_navi48_gang.rs
// at 948971b0ae) for every GC12 client ring, including VCN and JPEG.
fn client_job(
    pasid: u16,
    pd_addr: u64,
    ibs: &[crate::amdgpu_cs::Ib],
) -> Result<crate::amdgpu_gfx12_queue::Job, narf_filesystem::FsError> {
    use crate::amdgpu_gfx12_queue::{Job, MAX_JOB_IBS};
    use narf_filesystem::FsError;
    let first = ibs.first().ok_or(FsError::InvalidData)?;
    let mut addresses = [(0, 0); MAX_JOB_IBS];
    let slots = addresses.get_mut(..ibs.len()).ok_or(FsError::InvalidData)?;
    for (slot, ib) in slots.iter_mut().zip(ibs) {
        *slot = (crate::amdgpu_vm::sign_extend(ib.va_start), ib.length_dw);
    }
    let mut job = Job::new(0, pasid, pd_addr, slots).ok_or(FsError::InvalidData)?;
    // Linux amdgpu_ib_schedule takes the flag from the first IB on each ring.
    job.mem_sync = first.flags & crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC != 0;
    Ok(job)
}

impl crate::amdgpu_cs::Submitter for Submitter {
    fn validate_submission(
        &self,
        submission: &crate::amdgpu_cs::Submission,
    ) -> Result<(), narf_filesystem::FsError> {
        gangs::classify(self, submission).map(|_| ())
    }
    fn ring_for(&self, ip_type: u32, ip_instance: u32, ring: u32) -> Option<u32> {
        media_clients::native_ring(
            ip_type,
            ip_instance,
            ring,
            self.sdma_fence.is_some(),
            self.media_fence.lock().is_some(),
            self.jpeg_fence.lock().is_some(),
        )
    }
    fn max_ibs(&self, _ring: u32) -> u32 {
        crate::amdgpu_gfx12_queue::MAX_JOB_IBS as u32
    }
    fn scheduled(&self, ticket: u64) -> bool {
        let scheduled = self
            .watch
            .lock()
            .get((ticket >> 32) as usize)
            .is_some_and(|watch| watch.scheduled(ticket as u32));
        scheduled || self.job_error(ticket).is_some()
    }
    fn signalled(&self, ticket: u64) -> bool {
        // Fast path: the cached per-ring sequences (updated from IRQ)
        // already prove it — no device read. A revoked or vanished device
        // makes no more progress; report done so waiters cannot wedge.
        if self.complete(self.cached_completed(), ticket) || self.error(ticket).is_some() {
            return true;
        }
        if *READ_GENERATION.lock() != self.generation || crate::amdgpu_navi48_interrupts::failed() {
            return true;
        }
        // Not proven by the cache: sample only this ticket's ring.
        let ring = (ticket >> 32) as usize;
        self.progress_ring(ring).is_none_or(|_| {
            self.complete(self.cached_completed(), ticket) || self.error(ticket).is_some()
        })
    }
    fn retired(&self, ticket: u64) -> bool {
        if self.complete(self.cached_completed(), ticket) {
            return true;
        }
        let ring = (ticket >> 32) as usize;
        let _ = self.progress_ring(ring);
        self.complete(self.cached_completed(), ticket)
    }
    fn gone(&self, ticket: u64) -> bool {
        self.retired(ticket) || self.complete_or_past(self.cached_completed(), ticket)
    }
    fn error(&self, ticket: u64) -> Option<narf_filesystem::FsError> {
        self.gangs
            .lock()
            .error(ticket, |t| self.job_error(t))
            .or_else(|| self.job_error(ticket))
            .or_else(|| {
                (crate::amdgpu_navi48_interrupts::failed()
                    || *READ_GENERATION.lock() != self.generation)
                    .then_some(narf_filesystem::FsError::NoDevice)
            })
    }
    fn submit<'a>(
        &'a self,
        vm: &'a crate::amdgpu_vm::VmState,
        submission: &'a crate::amdgpu_cs::Submission,
        health: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        deps: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> core::pin::Pin<
        alloc::boxed::Box<
            dyn core::future::Future<Output = Result<u64, narf_filesystem::FsError>> + Send + 'a,
        >,
    > {
        alloc::boxed::Box::pin(async move {
            use narf_filesystem::FsError;
            let owner = || {
                SUBMITTER
                    .lock()
                    .as_ref()
                    .filter(|s| s.generation == self.generation)
                    .cloned()
            };
            if let Some(pair) = gangs::plan(self, submission)? {
                // Queue the gang like a single-ring job: reserve both
                // constituent tickets now, return the leader, and let
                // the gang drainer wait dependencies and ring space.
                // The ioctl never serializes behind in-flight GPU work
                // (Linux's scheduler queues the gang the same way).
                if vm.geometry() != crate::amdgpu_vm::Geometry::GMC12 {
                    return Err(FsError::InvalidData);
                }
                let leader = pair.leader;
                let tickets = {
                    let mut watches = self.watch.lock();
                    let first = watches[0].reserve()?;
                    match watches[1].reserve() {
                        Ok(second) => [u64::from(first), (1 << 32) | u64::from(second)],
                        Err(error) => {
                            watches[0].unreserve(first);
                            return Err(error);
                        }
                    }
                };
                let ticket = tickets[leader];
                let deps = crate::amdgpu_cs::elide_ordered_deps(
                    health.timeline((ticket >> 32) as u32, true),
                    ticket,
                    deps.to_vec(),
                );
                let worker = health
                    .lanes()
                    .enqueue(3, true, |order| {
                        self.gang_queue.enqueue(
                            gangs::QueuedGang {
                                order,
                                vm: vm.clone(),
                                ctx_id: submission.ctx_id,
                                fence_buffer: submission.fence_buffer.clone(),
                                health: health.clone(),
                                deps,
                                update: vm.last_update(),
                                pair,
                                tickets,
                            },
                            owner,
                        )
                    })
                    .inspect_err(|_| {
                        let mut watches = self.watch.lock();
                        for (ring, ticket) in tickets.iter().enumerate() {
                            watches[ring].unreserve(*ticket as u32);
                        }
                    })?;
                if let Some(this) = worker {
                    crate::domain::spawn(crate::amdgpu_cs::serve_queue(
                        this,
                        |s| &s.gang_queue,
                        Self::drain_gangs,
                    ));
                }
                return Ok(ticket);
            }
            let first = submission.ibs.first().ok_or(FsError::InvalidData)?;
            let ring = self
                .ring_for(first.ip_type, first.ip_instance, first.ring)
                .ok_or(FsError::Unsupported)?;
            if matches!(ring, MEDIA_RING | JPEG_RING) && submission.user_fence.is_some() {
                return Err(FsError::InvalidData); // VCN5/JPEG5 no_user_fence
            }
            if submission.ibs.len() > crate::amdgpu_gfx12_queue::MAX_JOB_IBS
                || submission
                    .ibs
                    .iter()
                    .any(|ib| self.ring_for(ib.ip_type, ib.ip_instance, ib.ring) != Some(ring))
            {
                return Err(FsError::Unsupported);
            }
            if vm.geometry() != crate::amdgpu_vm::Geometry::GMC12 {
                return Err(FsError::InvalidData);
            }
            let submission = submission.for_queue()?;
            let ticket = {
                let seq = self.watch.lock()[ring as usize].reserve()?;
                u64::from(ring) << 32 | u64::from(seq)
            };
            let deps = crate::amdgpu_cs::elide_ordered_deps(
                health.timeline((ticket >> 32) as u32, false),
                ticket,
                deps.to_vec(),
            );
            let job = crate::amdgpu_cs::QueuedJob {
                order: None,
                vm: vm.clone(),
                submission,
                health: health.clone(),
                deps,
                update: vm.last_update(),
                ticket,
            };
            let push = if ring < 2 {
                health.lanes().enqueue(1 << ring, false, |order| {
                    self.queues[ring as usize].enqueue(
                        crate::amdgpu_cs::QueuedJob {
                            order: Some(order),
                            ..job
                        },
                        owner,
                    )
                })
            } else {
                self.queues[ring as usize].enqueue(job, owner)
            };
            let worker = push.inspect_err(|_| {
                self.watch.lock()[ring as usize].unreserve(ticket as u32);
            })?;
            if let Some(this) = worker {
                let id = ring as usize;
                crate::domain::spawn(crate::amdgpu_cs::serve_queue(
                    this,
                    move |s| &s.queues[id],
                    move |s| Submitter::drain(s, id),
                ));
            }
            Ok(ticket)
        })
    }
    fn wait(
        &self,
        ticket: u64,
        deadline_ns: u64,
    ) -> core::pin::Pin<
        alloc::boxed::Box<
            dyn core::future::Future<Output = Result<bool, narf_filesystem::FsError>> + Send + '_,
        >,
    > {
        alloc::boxed::Box::pin(async move {
            use narf_filesystem::FsError;
            if (ticket >> 32) as usize >= RINGS {
                return Err(FsError::InvalidData);
            }
            let ring = (ticket >> 32) as usize;
            loop {
                let observed = crate::amdgpu_fence_navi22::change_sequence();
                let sampled = self.progress_ring(ring);
                if self.complete(self.cached_completed(), ticket) || self.error(ticket).is_some() {
                    return Ok(true);
                }
                let _ = sampled.ok_or(FsError::NoDevice)?;
                if narf_time::monotonic_ns() >= deadline_ns {
                    return Ok(false);
                }
                // Active ticket waits sample the ring on a missed IRQ.
                // The longer cache lifetime still applies to idle queries.
                crate::amdgpu_navi22_cs::wait_for_progress(observed, deadline_ns).await;
            }
        })
    }
}

/// Live INFO statistics with runtime PM resumed before the retained owner lock.
pub(crate) async fn dispatch_info_stats(bytes: &[u8]) -> Result<u64, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    // Resume before taking OWNER: the resume callback needs that same lock.
    let _rpm = crate::amdgpu_navi48_runtime_pm::access()
        .await
        .map_err(|_| FsError::NoDevice)?;
    let mut owner = OWNER.lock().await;
    let boot = owner.as_deref_mut().ok_or(FsError::NoDevice)?;
    crate::amdgpu_info_stats::dispatch(bytes, boot).await
}

/// debugfs `amdgpu_pm_info` from the retained owner, taken as
/// [`dispatch_info_stats`] takes it.
pub(crate) async fn pm_info_text() -> Result<alloc::string::String, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    let _rpm = crate::amdgpu_navi48_runtime_pm::access()
        .await
        .map_err(|_| FsError::NoDevice)?;
    let mut owner = OWNER.lock().await;
    let boot = owner.as_deref_mut().ok_or(FsError::NoDevice)?;
    crate::amdgpu_debugfs::pm_info_text(boot).await
}

/// One on-demand metrics read, serialized by the SMU lock alone: never
/// the platform owner, so a sensor read cannot stall submission or
/// presentation. The SMU lock is held for one table transfer outside
/// the cache window and for nothing inside it. `DeviceGone` when no
/// SMU is installed.
pub(crate) async fn read_metrics_with<T>(
    publish: impl FnOnce(
        Result<crate::amdgpu_smu_navi48::Metrics, crate::amdgpu_smu_navi48::Error>,
    ) -> T,
) -> T {
    // The SMU lock is released before the callback runs: the thermal
    // owner/generation decision must not hold the mailbox, and the
    // callback is synchronous and holds no IRQ lock.
    let metrics = {
        let mut slot = crate::amdgpu_smu_navi48::lock().await;
        match slot.as_mut() {
            Some(smu) => {
                let metrics = smu.read_metrics().await;
                crate::amdgpu_navi48_power::note(&metrics, narf_time::monotonic_ns());
                metrics
            }
            None => Err(crate::amdgpu_smu_navi48::Error::DeviceGone),
        }
    };
    publish(metrics)
}
/// The `pp_dpm_*` level list for one `PPCLK_e` domain and whether the
/// clock is fine-grained (`SMU_DPM_TABLE_FINE_GRAINED`, which a mask write
/// clamps to two levels), serialized by the SMU lock alone: never the
/// platform owner, as [`read_metrics_with`]. `DeviceGone` when no SMU is
/// installed.
pub(crate) async fn dpm_levels(
    clock: u32,
) -> Result<(alloc::vec::Vec<u32>, bool), crate::amdgpu_smu_navi48::Error> {
    let mut slot = crate::amdgpu_smu_navi48::lock().await;
    match slot.as_mut() {
        Some(smu) => smu.dpm_levels(clock).await,
        None => Err(crate::amdgpu_smu_navi48::Error::DeviceGone),
    }
}

/// Linux `amdgpu_get_pp_dpm_clock` for SCLK: the GFXCLK DPM levels with
/// the current level marked.
pub(crate) async fn pp_dpm_sclk() -> Result<alloc::string::String, narf_filesystem::FsError> {
    pp_dpm(crate::amdgpu_smu_navi48::PPCLK_GFXCLK).await
}

/// Linux `amdgpu_get_pp_dpm_clock` for MCLK: the UCLK DPM levels with the
/// current level marked.
pub(crate) async fn pp_dpm_mclk() -> Result<alloc::string::String, narf_filesystem::FsError> {
    pp_dpm(crate::amdgpu_smu_navi48::PPCLK_UCLK).await
}

/// One `pp_dpm_*` file. The levels come from the SMU lock alone, like a
/// sensor read; the current clock is the metrics table's current clock,
/// and the fine-grained flag is the count response's bit 31. A failed
/// read is the reader's errno.
async fn pp_dpm(clock: u32) -> Result<alloc::string::String, narf_filesystem::FsError> {
    use crate::amdgpu_info_stats::smu14_error;
    let gfx = clock == crate::amdgpu_smu_navi48::PPCLK_GFXCLK;
    let current_mhz = match crate::amdgpu_navi48_power::read_metrics().await {
        Ok(m) => {
            if gfx {
                u32::from(m.gfx_mhz)
            } else {
                m.uclk_mhz
            }
        }
        Err(error) => return Err(smu14_error(error)),
    };
    let mut slot = crate::amdgpu_smu_navi48::lock().await;
    let (levels, fine_grained) = match slot.as_mut() {
        Some(smu) => smu.dpm_levels(clock).await.map_err(smu14_error)?,
        None => return Err(narf_filesystem::FsError::NoDevice),
    };
    Ok(crate::amdgpu_navi22_power::render_pp_dpm(
        &levels,
        current_mhz,
        fine_grained,
    ))
}
/// hwmon `power1_cap`: the AC PPT0 limit in watts, within the board range.
pub async fn set_power_cap(watts: u32) -> Result<(), boot::Error> {
    let _rpm = crate::amdgpu_navi48_runtime_pm::access().await?;
    let mut owner = OWNER.lock().await;
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .set_power_cap(watts)
        .await?;
    crate::amdgpu_navi48_power::applied_power_cap(watts);
    Ok(())
}
/// Linux `power_dpm_force_performance_level`
/// (`smu_v14_0_set_performance_level`): soft limits on every clock whose
/// DPM runs. The display owner's hard minimums stay in force.
pub async fn set_performance_level(
    level: crate::amdgpu_dpm_level::ForcedLevel,
) -> Result<(), boot::Error> {
    apply_performance_level(level, None).await
}
/// A queued sysfs write belongs to exactly the owner that admitted it.
pub(crate) async fn set_performance_level_current(
    level: crate::amdgpu_dpm_level::ForcedLevel,
    generation: u64,
) -> Result<(), boot::Error> {
    apply_performance_level(level, Some(generation)).await
}
async fn apply_performance_level(
    level: crate::amdgpu_dpm_level::ForcedLevel,
    generation: Option<u64>,
) -> Result<(), boot::Error> {
    let _rpm = crate::amdgpu_navi48_runtime_pm::access().await?;
    let mut owner = OWNER.lock().await;
    if generation.is_some_and(|g| !crate::amdgpu_navi48_power::level_owner_current(g)) {
        return Err(boot::Error::Invalid);
    }
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .set_performance_level(level)
        .await?;
    crate::amdgpu_navi48_power::publish_level(level);
    Ok(())
}

/// Pin one `PPCLK_e` domain's soft min/max, as a `pp_dpm_*` store asks.
/// Bounds are MHz. The recorded level is untouched: a pin is per-domain,
/// not a level change.
pub async fn set_soft_range(clock: u32, min_mhz: u32, max_mhz: u32) -> Result<(), boot::Error> {
    apply_soft_range(clock, min_mhz, max_mhz, None).await
}

/// A queued sysfs write belongs to exactly the owner that admitted it.
pub(crate) async fn set_soft_range_current(
    clock: u32,
    min_mhz: u32,
    max_mhz: u32,
    generation: u64,
) -> Result<(), boot::Error> {
    apply_soft_range(clock, min_mhz, max_mhz, Some(generation)).await
}
async fn apply_soft_range(
    clock: u32,
    min_mhz: u32,
    max_mhz: u32,
    generation: Option<u64>,
) -> Result<(), boot::Error> {
    let _rpm = crate::amdgpu_navi48_runtime_pm::access().await?;
    let mut owner = OWNER.lock().await;
    if generation.is_some_and(|g| !crate::amdgpu_navi48_power::level_owner_current(g)) {
        return Err(boot::Error::Invalid);
    }
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .set_soft_range(clock, min_mhz, max_mhz)
        .await?;
    Ok(())
}

pub(crate) async fn set_power_profile_current(
    selection: crate::amdgpu_navi48_power::ProfileRequest,
    generation: u64,
) -> Result<(), boot::Error> {
    let _rpm = crate::amdgpu_navi48_runtime_pm::access().await?;
    // Workload/features use only PPSMC, so a stale request must not even
    // acquire a GC lease (which could send DisallowGfxOff to a successor).
    let mut owner = OWNER.lock().await;
    if !crate::amdgpu_navi48_power::level_owner_current(generation) {
        return Err(boot::Error::Invalid);
    }
    let boot = owner.as_mut().ok_or(boot::Error::Invalid)?;
    let coefficients = boot
        .set_profile_tuned(selection.profile, selection.custom)
        .await?;
    crate::amdgpu_navi48_power::applied_profile(selection.profile, coefficients);
    Ok(())
}

async fn prove_queue_interrupts() {
    let mut owner = OWNER.lock().await;
    if let Some(boot) = owner.as_mut() {
        // SAFETY: the platform retains matching owners and excludes reset/PM.
        // The proof checks CPU IRQ state before submitting any command. Its
        // result/cancellation state remains visible in the retained queues.
        if unsafe { boot.prove_queue_interrupts().await }.is_ok() {
            // SAFETY: GC12 has drained; the same exclusive owner serializes
            // SDMA against all other users of the retained GMC test pages.
            let proved = unsafe { boot.prove_sdma_interrupts().await };
            // SDMA0 now runs jobs, so it can clear VRAM past the BAR.
            if proved.is_ok() {
                if SHADER_PROOF.load(Ordering::Acquire) {
                    // SAFETY: both interrupt proofs drained; OWNER retains every
                    // queue and test page before client/clear work can acquire it.
                    let result = unsafe { boot.prove_shaders().await };
                    use core::fmt::Write;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 shader proof {result:?}"
                    );
                    if result.is_err() {
                        return;
                    }
                }
                if MEDIA_PROOF.load(Ordering::Acquire)
                    || MEDIA_CLIENTS.load(Ordering::Acquire)
                    || DECODE_PROOF.load(Ordering::Acquire)
                    || ENCODE_PROOF.load(Ordering::Acquire)
                    || JPEG_PROOF.load(Ordering::Acquire)
                    || JPEG_DECODE_PROOF.load(Ordering::Acquire)
                {
                    // SAFETY: OWNER excludes every client/clear/PM user and
                    // no client slot can publish before this worker returns.
                    let result = unsafe {
                        boot.prove_media_transport(
                            MEDIA_CLIENTS.load(Ordering::Acquire),
                            DECODE_PROOF.load(Ordering::Acquire),
                            ENCODE_PROOF.load(Ordering::Acquire),
                            JPEG_PROOF.load(Ordering::Acquire),
                            JPEG_DECODE_PROOF.load(Ordering::Acquire),
                        )
                        .await
                    };
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 VCN5 transport {result:?}"
                    );
                    if result.is_err() {
                        crate::amdgpu_navi48_interrupts::quarantine().await;
                        return;
                    }
                    media_clients::activate_media(boot);
                }
                publish_clearer(boot);
                crate::amdgpu_navi48_gfxoff::start();
                if SHADER_PROOF.load(Ordering::Acquire) {
                    // The worker takes placement admission before its own
                    // native submissions acquire OWNER. This scope releases
                    // OWNER before that separately scheduled task can enter.
                    crate::domain::spawn(client_shaders::prove());
                    crate::domain::spawn(client_draw::prove());
                }
            }
        }
    }
}
fn publish_clearer(boot: &mut boot::ColdBoot) {
    if let Some(reader) = boot.client_sdma_fence_reader() {
        use core::fmt::Write as _;
        let generation = *READ_GENERATION.lock();
        let progress: SdmaProgress = Arc::new(move || {
            let current = READ_GENERATION.lock();
            if *current != generation {
                return None;
            }
            reader.completed().ok()
        });
        let clearer = VramClearer::new(progress);
        *CLEARER.lock() = Some(clearer.clone());
        let mover = boot::ColdBoot::drm_card()
            .and_then(|card| {
                crate::amdgpu_gart::Stage::new(card, || boot.reserve_transfer_stage().ok())
            })
            .map(|stage| transfer::mover(clearer.clone(), stage));
        // GFX12 DCC buffers move through SDMA0 whether or not the card has
        // VRAM past the BAR (and while suspend withdraws the heap). Visible
        // VRAM clears go through the same SDMA0 clearer.
        if let Some(card) = boot::ColdBoot::drm_card() {
            crate::amdgpu_gem::register_vram_transfer(card, mover.clone());
            crate::amdgpu_gem::register_vram_clearer(card, Some(Arc::new(clearer.clone())));
        }
        let _ = match boot.publish_unmapped_vram(Arc::new(clearer), mover) {
            Ok(bytes) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 client VRAM past the BAR {} MiB",
                bytes >> 20
            ),
            Err(boot::Error::Busy) => Ok(()),
            Err(e) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 no client VRAM past the BAR: {e:?}"
            ),
        };
    }
}

/// Clears of client VRAM past the BAR on SDMA0 (`amdgpu_gem::VramClear`).
/// Requests queue in order; one drain task at a time takes them under OWNER,
/// batching as many as one kernel job holds, so they run — and complete —
/// in the order they were queued. Each fence is its job's sequence on
/// SDMA0's fence — the hardware's word alone, never a timeout's verdict, as
/// the clear is what keeps stale VRAM from the next owner.
#[derive(Debug, Clone)]
struct VramClearer(Arc<ClearQueue>);
struct ClearQueue {
    generation: u64,
    progress: SdmaProgress,
    state: narf_lib::sync::IrqSafeSpinLock<ClearState>,
}
/// The clears waiting for SDMA0 and those on its ring.
#[derive(Debug, Default)]
struct ClearState {
    /// Waiting to go on the ring, oldest first.
    queued: narf_lib::tcb_map::TcbQueue<Clear>,
    /// On the ring and not yet seen complete, oldest first.
    inflight: narf_lib::tcb_map::TcbQueue<Clear>,
    /// A drain task is running.
    draining: bool,
}
impl ClearState {
    /// # Safety
    /// All DMA of this generation stopped after a proven whole-device reset.
    unsafe fn retire_after_reset(
        &mut self,
    ) -> (
        narf_lib::tcb_map::TcbQueue<Clear>,
        narf_lib::tcb_map::TcbQueue<Clear>,
    ) {
        let queued = self.refuse_queued();
        let inflight = core::mem::take(&mut self.inflight);
        for c in &inflight {
            c.fence.gone.store(true, Ordering::Release);
        }
        (queued, inflight)
    }
    /// Reject only work that never entered hardware. Inflight requests
    /// retain every resource until completion or a proven reset permits
    /// their owner's retirement.
    fn refuse_queued(&mut self) -> narf_lib::tcb_map::TcbQueue<Clear> {
        let queued = core::mem::take(&mut self.queued);
        for c in &queued {
            c.fence.gone.store(true, Ordering::Release);
        }
        self.draining = false;
        queued
    }
    /// Take exactly the requests proven complete. The caller drops their
    /// backing leases outside the queue's state spinlock.
    fn take_completed(&mut self, completed: u32) -> narf_lib::tcb_map::TcbQueue<Clear> {
        let count = self
            .inflight
            .iter()
            .take_while(|c| {
                completed.wrapping_sub(c.fence.seq.load(Ordering::Acquire) as u32) as i32 >= 0
            })
            .count();
        let landed: narf_lib::tcb_map::TcbQueue<Clear> = (0..count)
            .filter_map(|_| self.inflight.pop_front())
            .collect();
        for c in &landed {
            c.fence.landed.store(true, Ordering::Release);
        }
        landed
    }
    /// SDMA0's ring was reset at `completed`, skipping what it held past
    /// that: those clears never ran, so they go back to the front of the
    /// queue, in order and unsignalled, to run on the recovered ring.
    /// Returns whether a drain task must start, and the clears that did run,
    /// for the caller to drop with the lock free: the backing of one can queue
    /// a wipe here as it goes.
    fn requeue(&mut self, completed: u32) -> (bool, narf_lib::tcb_map::TcbQueue<Clear>) {
        use core::sync::atomic::Ordering;
        let landed = self.take_completed(completed);
        while let Some(c) = self.inflight.pop_back() {
            c.fence.seq.store(u64::MAX, Ordering::Release);
            self.queued.push_front(c);
        }
        let start = !self.queued.is_empty() && !core::mem::replace(&mut self.draining, true);
        (start, landed)
    }
}
/// The platform's VRAM clearer, which an SDMA0 reset hands its skipped
/// clears back to.
static CLEARER: narf_lib::sync::IrqSafeSpinLock<Option<VramClearer>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// After SDMA0's ring was reset at `completed`, run its skipped clears
/// again (`ClearState::requeue`).
fn requeue_clears(completed: u32) {
    let Some(clearer) = CLEARER.lock().clone() else {
        return;
    };
    let (start, landed) = clearer.0.state.lock().requeue(completed);
    drop(landed);
    if start {
        crate::domain::spawn(clearer.drain());
    }
}
/// One FIFO request: a fill, or a copy of a migration chunk.
#[derive(Clone)]
struct Clear {
    work: Work,
    fence: TcbArc<ClearFence>,
    /// What the request reaches, retained until it leaves the ring.
    _held: Option<Arc<dyn Send + Sync>>,
}
impl core::fmt::Debug for Clear {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Clear")
            .field("work", &self.work)
            .field("fence", &self.fence)
            .finish_non_exhaustive()
    }
}
#[derive(Clone)]
enum Work {
    Fill {
        address: u64,
        bytes: u64,
    },
    /// `upload` stages `bytes` of the source at its offset into the CPU
    /// window (at `virt`) under OWNER right before the job is queued, so a
    /// requeued copy re-stages after an SDMA0 reset. `flags` are the
    /// move's amdgpu_copy_buffer copy flags (`amdgpu_gem::ttm_copy_flags`).
    Copy {
        src: u64,
        dst: u64,
        bytes: u64,
        flags: u32,
        upload: Option<(
            narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
            u64,
            usize,
        )>,
    },
}
impl core::fmt::Debug for Work {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Work::Fill { address, bytes } => write!(f, "Fill({address:#x}, {bytes:#x})"),
            Work::Copy {
                src,
                dst,
                bytes,
                flags,
                upload,
            } => write!(
                f,
                "Copy({src:#x} -> {dst:#x}, {bytes:#x}, flags={flags:#x}, upload={})",
                upload.is_some()
            ),
        }
    }
}
impl Work {
    fn op(&self) -> crate::amdgpu_sdma_navi48::KernelOp {
        use crate::amdgpu_sdma_navi48::KernelOp;
        match *self {
            Work::Fill { address, bytes } => KernelOp::Fill {
                dst: address,
                bytes,
                value: 0,
            },
            Work::Copy {
                src,
                dst,
                bytes,
                flags,
                ..
            } => KernelOp::Copy {
                src,
                dst,
                bytes,
                flags,
            },
        }
    }
}
/// Fill packets one clear job carries at most: 5 dwords each, well inside
/// a 256-dword SDMA job slot with its fence.
const CLEAR_PACKETS: u64 = 32;
/// How many of the queued clears of `bytes` each one job takes: the front
/// ones whose fill packets fit, at least one.
fn clear_batch(bytes: impl Iterator<Item = u64>) -> usize {
    let mut packets = 0;
    bytes
        .take_while(|b| {
            packets += b.div_ceil(crate::amdgpu_sdma_navi48::MAX_PACKET_BYTES);
            packets <= CLEAR_PACKETS
        })
        .count()
        .max(1)
}
/// How many front requests one job takes: a copy travels alone (its stage
/// is written just before the job), fills batch while they fit.
fn work_batch<'a>(queued: impl Iterator<Item = &'a Clear>) -> usize {
    clear_batch(queued.map_while(|c| match c.work {
        Work::Fill { bytes, .. } => Some(bytes),
        Work::Copy { .. } => None,
    }))
}
/// Whether one job can fill `bytes` at `address`: dword aligned, whole
/// dwords, and no more packets than a job takes.
fn clear_fits(address: u64, bytes: u64) -> bool {
    bytes != 0
        && bytes % 4 == 0
        && address % 4 == 0
        && bytes.div_ceil(crate::amdgpu_sdma_navi48::MAX_PACKET_BYTES) <= CLEAR_PACKETS
}
/// SDMA0's last completed job sequence, or None once the device stopped
/// answering.
type SdmaProgress = Arc<dyn Fn() -> Option<u32> + Send + Sync>;
/// One queued clear's completion.
struct ClearFence {
    progress: SdmaProgress,
    /// The kernel job's SDMA0 sequence once queued; `u64::MAX` before.
    seq: core::sync::atomic::AtomicU64,
    /// The device refused the job for good: nothing runs on it any more.
    gone: core::sync::atomic::AtomicBool,
    /// The job was seen complete, which outlasts `progress`: that ends with
    /// the device's generation.
    landed: core::sync::atomic::AtomicBool,
}
impl core::fmt::Debug for ClearFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClearFence")
            .field("seq", &self.seq)
            .field("gone", &self.gone)
            .finish()
    }
}
impl ClearFence {
    fn new(progress: SdmaProgress) -> Self {
        Self {
            progress,
            seq: core::sync::atomic::AtomicU64::new(u64::MAX),
            gone: core::sync::atomic::AtomicBool::new(false),
            landed: core::sync::atomic::AtomicBool::new(false),
        }
    }
}
impl narf_filesystem::DrmFence for ClearFence {
    /// Signalled for a job given up as well, so that its waiters go on;
    /// `status` tells the two apart.
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        use core::sync::atomic::Ordering;
        if self.gone.load(Ordering::Acquire) || self.landed.load(Ordering::Acquire) {
            return true;
        }
        // A physical reset/test fence cannot prove a skipped clear ran.
        // Quarantined published requests stay pinned until device recovery.
        if crate::amdgpu_navi48_interrupts::blocked() {
            return false;
        }
        let seq = self.seq.load(Ordering::Acquire);
        // Unreadable progress is not hardware-stop or copy completion
        // proof. Only an actual sequence or explicit proven retirement
        // releases generic reservation/VM waiters.
        seq != u64::MAX
            && (self.progress)().is_some_and(|done| done.wrapping_sub(seq as u32) as i32 >= 0)
    }
    /// ENODEV for a job that was given up.
    fn status(&self) -> i32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if self.gone.load(core::sync::atomic::Ordering::Acquire) {
            return -19;
        }
        i32::from(self.is_signalled())
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let deadline =
            narf_time::monotonic_ns().saturating_add(timeout_ms.saturating_mul(1_000_000));
        // Iteration ceiling (#963): synchronous wait sleeping
        // 50 us per iteration; only fires if the clock does
        // not advance as modelled.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ms, 50);
        let mut iterations = 0u64;
        while !self.is_signalled() {
            iterations += 1;
            if iterations >= ceiling || narf_time::monotonic_ns() >= deadline {
                return false;
            }
            narf_scheduler::block_on_spin(narf_time::SleepUntil::new(
                narf_time::Deadline::after_us(50).as_instant(),
            ));
        }
        true
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
}
impl core::fmt::Debug for ClearQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClearQueue")
            .field("queued", &self.state.lock().queued.len())
            .finish()
    }
}
impl VramClearer {
    fn new(progress: SdmaProgress) -> Self {
        Self(Arc::new(ClearQueue {
            generation: *READ_GENERATION.lock(),
            progress,
            state: narf_lib::sync::IrqSafeSpinLock::new(ClearState::default()),
        }))
    }
    fn current_generation(&self) -> bool {
        self.0.generation == *READ_GENERATION.lock()
    }
    fn refuse_queued(&self) {
        let queued = self.0.state.lock().refuse_queued();
        // Backing/stage drops may take other allocator locks.
        drop(queued);
    }
    /// Called under OWNER after the IRQ-service interlock. Check the
    /// generation before any progress MMIO or CPU write into its stage.
    fn live_progress(&self) -> Result<u32, narf_filesystem::FsError> {
        if !self.current_generation() {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        (self.0.progress)().ok_or(narf_filesystem::FsError::NoDevice)
    }
    fn with_live_progress<T>(
        &self,
        stage: impl FnOnce() -> Result<T, narf_filesystem::FsError>,
    ) -> Result<T, narf_filesystem::FsError> {
        self.live_progress()?;
        stage()
    }
    /// Under OWNER, using an actual same-generation sequence. No allocator
    /// or backing drop occurs while the IRQ-safe queue lock is held.
    fn retire_completed(&self, completed: u32) {
        let retired = self.0.state.lock().take_completed(completed);
        if !retired.is_empty() {
            if let Some(card) = boot::ColdBoot::drm_card() {
                crate::amdgpu_gart::settle(card);
            }
        }
        drop(retired);
    }
    /// Under OWNER, before this generation ends: record the clears SDMA0
    /// finished as complete, as nothing can show it afterwards. A blocked
    /// ring's sequence proves nothing, so its clears stay in flight.
    fn collect_finished(&self) {
        if crate::amdgpu_navi48_interrupts::blocked() {
            return;
        }
        if let Ok(completed) = self.live_progress() {
            self.retire_completed(completed);
        }
    }
    /// Run queued clears until none is left.
    async fn drain(self) {
        use crate::amdgpu_sdma_navi48::KernelOp;
        use core::sync::atomic::Ordering;
        loop {
            // The batch is taken and queued under OWNER, as an SDMA0 reset
            // requeues skipped clears at the queue's front under it too.
            let Ok((_gc, mut owner)) = gc_owner().await else {
                self.refuse_queued();
                return;
            };
            if !self.current_generation() || crate::amdgpu_navi48_interrupts::failed() {
                // These requests have no live SDMA slot (including skipped
                // clears requeued only after a proven reset). Published
                // inflight requests remain retained and unsignalled.
                self.refuse_queued();
                return;
            }
            if crate::amdgpu_navi48_interrupts::blocked()
                || SUBMITTER
                    .lock()
                    .as_ref()
                    .is_some_and(|s| s.watch.lock()[SDMA_RING as usize].refusing().is_some())
            {
                drop(owner);
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
                continue;
            }
            let Ok(completed) = self.live_progress() else {
                // A transient unreadable sample proves neither completion
                // nor stop. Keep the independent collector alive for a
                // cancelled waiter's last request, with no CPU staging.
                drop(owner);
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
                continue;
            };
            self.retire_completed(completed);
            // The front clears that fit one job, left queued until they are
            // in the ring so a later request cannot overtake them.
            let batch: Option<Vec<Clear>> = {
                let mut state = self.0.state.lock();
                if state.queued.is_empty() {
                    if state.inflight.is_empty() {
                        state.draining = false;
                        return;
                    }
                    None
                } else {
                    let n = work_batch(state.queued.iter());
                    Some(state.queued.iter().take(n).cloned().collect())
                }
            };
            let Some(batch) = batch else {
                // Completion collection belongs to this queue task, not its
                // optional mover waiter. Sleep with OWNER released; a final
                // copy or fill retires even after every waiter is dropped.
                drop(owner);
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
                continue;
            };
            let ops: Vec<KernelOp> = batch.iter().map(|c| c.work.op()).collect();
            let staged = self.with_live_progress(|| match (owner.as_ref(), &batch[0].work) {
                (
                    Some(boot),
                    Work::Copy {
                        bytes,
                        upload: Some((source, offset, virt)),
                        ..
                    },
                ) => {
                    boot.access_vram(|| {
                        // SAFETY: the transfer's stage lock gives this copy
                        // the CPU window alone, the source is retained by the
                        // request and OWNER excludes reset; HDP is flushed
                        // after the write, before SDMA0 can read it.
                        unsafe { source.write_staging(*offset, *virt as *mut u8, *bytes as usize) }
                    })
                }
                _ => Ok(()),
            });
            let flush = boot::ColdBoot::drm_card().and_then(crate::amdgpu_gart::kernel_flush);
            let result = match owner.as_mut() {
                Some(_) if staged.is_err() => Err(crate::amdgpu_sdma_navi48::Error::Invalid),
                // SAFETY: OWNER serializes SDMA0's ring; each range is a
                // client reservation the GEM layer holds no job can reach
                // before this job's fence (its KERNEL fence), or the
                // transfer's private stage.
                Some(boot) if (self.0.progress)().is_some() => unsafe {
                    boot.submit_client_sdma_kernel(&ops, flush)
                },
                _ => Err(crate::amdgpu_sdma_navi48::Error::DeviceGone),
            };
            match result {
                // The ring is full: let jobs retire.
                Err(crate::amdgpu_sdma_navi48::Error::Busy) => {
                    drop(owner);
                    narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant())
                        .await;
                    continue;
                }
                Ok(seq) => {
                    for c in &batch {
                        c.fence.seq.store(u64::from(seq), Ordering::Release);
                    }
                    let mut state = self.0.state.lock();
                    for _ in 0..batch.len() {
                        if let Some(ran) = state.queued.pop_front() {
                            state.inflight.push_back(ran);
                        }
                    }
                }
                // `clear`/`enqueue` validated every request, so the device is
                // gone (or the upload's source could not be staged).
                Err(_) => {
                    for c in &batch {
                        c.fence.gone.store(true, Ordering::Release);
                    }
                    // `batch` holds the resources of each still.
                    let mut state = self.0.state.lock();
                    for _ in 0..batch.len() {
                        state.queued.pop_front();
                    }
                }
            }
        }
    }
}
impl crate::amdgpu_gem::VramClear for VramClearer {
    fn clear(
        &self,
        address: u64,
        bytes: u64,
        held: Arc<dyn Send + Sync>,
    ) -> Result<TcbArc<dyn narf_filesystem::DrmFence>, narf_filesystem::FsError> {
        if !clear_fits(address, bytes) {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        if crate::amdgpu_navi48_interrupts::failed() || (self.0.progress)().is_none() {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        let fence = TcbArc::new(ClearFence::new(self.0.progress.clone()));
        let start = {
            let mut state = self.0.state.lock();
            state
                .queued
                .try_reserve_one()
                .map_err(|()| narf_filesystem::FsError::NoSpace)?;
            state.queued.push_back(Clear {
                work: Work::Fill { address, bytes },
                fence: fence.clone(),
                _held: Some(held),
            });
            !core::mem::replace(&mut state.draining, true)
        };
        if start {
            crate::domain::spawn(self.clone().drain());
        }
        Ok(fence)
    }
}

/// Serialized native HPD query. Requires the completed, retained cold boot.
pub async fn dmub_hpd(instance: u8) -> Result<bool, boot::Error> {
    let mut owner = OWNER.lock().await;
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .dmub()?
        .hpd(instance)
        .await
        .map_err(boot::Error::Dmub)
}
/// Serialized native AUX/I2C-over-AUX transaction, at most 16 bytes.
pub async fn dmub_aux(
    instance: u8,
    action: u8,
    address: u32,
    data: &mut [u8],
) -> Result<(), boot::Error> {
    let mut owner = OWNER.lock().await;
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .dmub()?
        .aux(instance, action, address, data)
        .await
        .map_err(boot::Error::Dmub)
}
pub async fn dmub_notification() -> Result<Option<[u8; 64]>, boot::Error> {
    let mut owner = OWNER.lock().await;
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .dmub()?
        .poll_notification()
        .map_err(boot::Error::Dmub)
}

/// Board routing copied before exclusive controller handoff. No device I/O.
pub async fn display_paths() -> Result<Vec<crate::amdgpu_dcn_inventory::Path>, boot::Error> {
    let owner = OWNER.lock().await;
    let paths = owner
        .as_ref()
        .ok_or(boot::Error::Invalid)?
        .display_paths()
        .map_err(boot::Error::Display)?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(paths.len())
        .map_err(|_| boot::Error::Allocation)?;
    result.extend_from_slice(paths);
    Ok(result)
}
/// Serialized DPCD/EDID discovery on board-routed native DP/eDP/HDMI ports.
/// Includes per-port failures; fatal transport failures stop the scan.
pub async fn scan_display() -> Result<Vec<display::Port>, boot::Error> {
    let mut owner = OWNER.lock().await;
    owner
        .as_mut()
        .ok_or(boot::Error::Invalid)?
        .scan_display()
        .await
}

/// Establish native DCN4 clock floors with all display consumers retired.
/// Serializes both MP1 mailboxes against every other retained hardware owner.
pub async fn prepare_display_clocks(
    request: crate::amdgpu_dcn401_clk::Request,
) -> Result<crate::amdgpu_dcn401_clk::Applied, crate::amdgpu_dcn401_clk::Error> {
    OWNER
        .lock()
        .await
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_clk::Error::Busy)?
        .prepare_display_clocks(request)
        .await
}

/// Divide native per-pipe clocks while holding the retained display/PM owner.
pub async fn prepare_display_pipe_clocks(
    request: crate::amdgpu_dcn401_dccg::Request,
) -> Result<crate::amdgpu_dcn401_dccg::Applied, crate::amdgpu_dcn401_dccg::Error> {
    OWNER
        .lock()
        .await
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_dccg::Error::Busy)?
        .prepare_display_pipe_clocks(request)
        .await
}

/// Connect a prepared native pixel clock to a retired HPO DP or FRL stream.
pub async fn route_display_stream_clock(
    route: crate::amdgpu_dcn401_dccg::StreamRoute,
) -> Result<(), crate::amdgpu_dcn401_dccg::Error> {
    OWNER
        .lock()
        .await
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_dccg::Error::Busy)?
        .route_display_stream_clock(route)
}

/// Prepare disabled native timing against current, matching pipe clocks.
pub async fn prepare_display_timing(
    request: crate::amdgpu_dcn401_otg::Request,
) -> Result<crate::amdgpu_dcn401_otg::Applied, crate::amdgpu_dcn401_otg::Error> {
    OWNER
        .lock()
        .await
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?
        .prepare_display_timing(request)
        .await
}

/// Stage native OPP RGB formatting and black pattern; timing remains disabled.
pub async fn prepare_display_blank(
    request: crate::amdgpu_dcn401_otg::BlankRequest,
) -> Result<crate::amdgpu_dcn401_otg::BlankApplied, crate::amdgpu_dcn401_otg::Error> {
    OWNER
        .lock()
        .await
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?
        .prepare_display_blank(request)
        .await
}

/// Start internal black timing while fetchers and external streams stay stopped.
/// # Safety
/// Stop CPU scanout writers, exclude other fetcher/cursor/metadata writers and
/// retain all associated surfaces, page tables, HUBP and OPP resources. Success
/// does not permit freeing resources or enabling a plane/link.
pub async unsafe fn start_display_blank(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::BlankRunning, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: owner serializes display/PM; caller retains memory and excludes writers.
    unsafe { boot.start_display_blank(pipe).await }
}

/// # Safety
/// Stop scanout CPU writers and retain every associated surface, page table,
/// HUBP and OPP resource. Completion proves timing retirement only.
pub async unsafe fn retire_display_timing(pipe: u8) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained owner serializes display/PM; caller retains scanout memory.
    unsafe { boot.retire_display_timing(pipe).await }
}

/// Disconnect all native MPC planes and stop drained HUBP fetch clocks.
/// # Safety
/// Stop CPU scanout writers and exclude all surface/cursor/metadata/LUT, MPC,
/// firmware/FAMS and power writers. Retain all associated allocations and
/// translations; completion does not permit freeing or reusing them.
pub async unsafe fn retire_display_planes(
) -> Result<crate::amdgpu_dcn401_otg::PlanesRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes writers and retains memory.
    unsafe { boot.retire_display_planes().await }
}

/// Power a disconnected HUBP on to blank readiness, or gate a drained HUBP.
/// # Safety
/// Stop CPU scanout writers, exclude firmware/FAMS and concurrent display,
/// auxiliary fetcher, clock and power writers, and retain every allocation and
/// translation on every outcome. Completion never permits memory reuse.
pub async unsafe fn set_display_hubp_power(
    pipe: u8,
    powered: bool,
) -> Result<crate::amdgpu_dcn401_otg::HubpPower, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes writers and retains memory.
    unsafe { boot.set_display_hubp_power(pipe, powered).await }
}

/// Stage an owned linear framebuffer while pixel fetch stays disabled.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/HDP/clock/power writers;
/// retain the owner and inherited resources on every outcome.
pub async unsafe fn prepare_display_surface(
    request: crate::amdgpu_dcn401_otg::SurfaceRequest,
) -> Result<crate::amdgpu_dcn401_otg::SurfaceApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes external writers.
    unsafe { boot.prepare_display_surface(request).await }
}

/// Upload a visible row segment of a staged, stopped framebuffer: packed
/// 32-bit words from pixel `x` (one per pixel at 4 bytes per pixel).
/// # Safety
/// Exclude firmware/FAMS and concurrent display/HDP/clock/power writers;
/// retain the owner and inherited resources on every outcome.
pub async unsafe fn upload_display_surface(
    pipe: u8,
    x: u32,
    y: u32,
    pixels: &[u32],
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; upload checks bounds and live state.
    unsafe { boot.upload_display_surface(pipe, x, y, pixels) }
}

/// Prepare DCN framebuffer translation for an owned, staged surface.
/// # Safety
/// Exclude firmware/FAMS and concurrent hub/VM/display/clock/reset/power writers;
/// retain the owner and all inherited resources on every outcome.
pub async unsafe fn prepare_display_memory(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::MemoryApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.prepare_display_memory(pipe).await }
}

/// Stage native RGB processing for the retained full-frame surface.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/hub/VM/clock/reset/power writers;
/// retain the owner and all inherited resources on every outcome.
pub async unsafe fn prepare_display_dpp(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::DppApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.prepare_display_dpp(pipe).await }
}

/// Stage opaque RGB composition for the retained full-frame surface.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/hub/VM/clock/reset/power writers;
/// retain the owner and all inherited resources on every outcome.
pub async unsafe fn prepare_display_mpc(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::MpcApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.prepare_display_mpc(pipe) }
}

/// Stage bounded requests and the native default single-pipe display buffers.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/hub/VM/IRQ/clock/reset/power writers;
/// retain the owner and every resource on success, error and cancellation.
pub async unsafe fn prepare_display_requestor(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::RequestorApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.prepare_display_requestor(pipe).await }
}

/// Admit one single-pipe scanout mode against the live board. Read-only.
pub async fn display_admission(
    mode: crate::amdgpu_dcn401_dml::Mode,
) -> Result<crate::amdgpu_dcn401_dml::Plan, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    boot.display_admission(&mode)
}

/// Program an admitted plan's deadlines and watermarks for the staged pipe.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/hub/VM/IRQ/clock/reset/power writers;
/// retain the owner and every resource on success, error and cancellation.
pub async unsafe fn prepare_display_deadlines(
    pipe: u8,
    plan: crate::amdgpu_dcn401_dml::Plan,
) -> Result<crate::amdgpu_dcn401_otg::DeadlinesApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.prepare_display_deadlines(pipe, &plan).await }
}

/// Flush hook published with the live scanout. Never waits: if the owner is
/// busy the HDP write buffer still drains by itself, only later.
fn flush_scanout() {
    if let Some(mut owner) = OWNER.try_lock() {
        if let Some(boot) = owner.as_mut() {
            let _ = boot.flush_display_scanout();
        }
    }
}

/// Retire the legacy DP SST output the firmware left running.
/// # Safety
/// Stop CPU writers of the inherited scanout role and exclude firmware/FAMS
/// and concurrent display/audio/link/clock/power writers.
pub async unsafe fn retire_inherited_display(
) -> Result<crate::amdgpu_navi48_boot::InheritedRetired, crate::amdgpu_navi48_boot::ModesetError> {
    use crate::amdgpu_navi48_boot::{Error as BootError, ModesetError};
    let mut owner = OWNER.lock().await;
    let boot = owner.as_mut().ok_or(ModesetError::Boot(BootError::Busy))?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.retire_inherited_display().await }
}

// ── Native displays ──────────────────────────────────────────────────
//
// Connectors: every lightable board port (DisplayPort or HDMI) in board
// order and, for each DP port whose MST branch is in use (any number of
// them, each its own topology manager as amdgpu_dm keeps one per DP
// connector), every end-device slot that branch has given a device (the
// root's own connector then reports nothing, as amdgpu_dm's MST root).
// Display k is CRTC k: its KMS state, requests, presentation, vblank clock
// and DRM cursor. Its stream runs on the head pipe DC acquired for it
// (`Modeset::pipe`, the owner's slot), not on pipe k; `crtc_pipe` maps a
// lit display to it. Each CRTC is routed to at most one connector: as DRM
// set it (SETCRTC's connector, an atomic connector CRTC_ID), else
// automatically to plugged connectors in connector order. The console runs on the first lit
// display; DRM clients present per display.

type Timing = crate::amdgpu_dml::Timing;
type Modeset = crate::amdgpu_navi48_boot::Modeset;
type ModesetError = crate::amdgpu_navi48_boot::ModesetError;
type ConnectorType = crate::drm::card::ConnectorType;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

/// Pipe of the console's display, for the cursor hook.
static CURSOR_PIPE: AtomicU8 = AtomicU8::new(0);
static DISPLAY_GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// No head pipe: the display is dark.
const NO_PIPE: u8 = u8::MAX;
/// Each display's (CRTC's) head pipe while it is lit.
static CRTC_PIPES: [AtomicU8; 4] = [const { AtomicU8::new(NO_PIPE) }; 4];
/// The head pipe display `display` scans out on, while it is lit.
fn crtc_pipe(display: u8) -> Option<u8> {
    let pipe = CRTC_PIPES
        .get(usize::from(display))?
        .load(Ordering::Acquire);
    (pipe != NO_PIPE).then_some(pipe)
}
/// The display (CRTC) whose stream runs on head pipe `pipe`.
fn pipe_crtc(pipe: u8) -> Option<u8> {
    (0..CRTC_PIPES.len() as u8).find(|&k| crtc_pipe(k) == Some(pipe))
}
/// Record display `display`'s head pipe (None: dark).
fn set_crtc_pipe(display: u8, pipe: Option<u8>) {
    if let Some(slot) = CRTC_PIPES.get(usize::from(display)) {
        slot.store(pipe.unwrap_or(NO_PIPE), Ordering::Release);
    }
}

/// The display (CRTC) the console runs on (`u8::MAX` without one).
pub fn console_pipe() -> u8 {
    pipe_crtc(CURSOR_PIPE.load(Ordering::Acquire)).unwrap_or(u8::MAX)
}

/// What a connector drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// A board DP or HDMI port (display-path index).
    Board(usize),
    /// End device `slot` (`MstLink::outputs`) behind board DP port `port`.
    Mst(usize, u8),
}

/// KMS index of an MST end device's connector: past any board port, then
/// `boot::MST_OUTPUTS` per root port.
const MST_INDEX: usize = 32;
fn mst_index(port: usize, slot: u8) -> usize {
    MST_INDEX + port * boot::MST_OUTPUTS + usize::from(slot)
}

/// One connector and its sink as last discovered.
#[derive(Debug)]
struct ConnectorState {
    target: Target,
    kind: ConnectorType,
    /// KMS object index: board ordinal, or `mst_index(port, slot)`.
    index: usize,
    present: bool,
    /// DRM detached it from its CRTC: automatic routing leaves it dark.
    parked: bool,
    edid: Vec<u8>,
    /// Admitted timings for routing it to a CRTC that does not show it.
    modes: Vec<Timing>,
    mst_id: Option<boot::MstOutputId>,
    last_hpd: Option<bool>,
    /// The sink is FreeSync-capable (KMS "vrr_capable"); DP SST only.
    vrr_capable: bool,
    /// DRM's "Colorspace" (a DRM_MODE_COLORIMETRY_*), kept with the connector.
    colorspace: u32,
    /// DRM's HDR_OUTPUT_METADATA blob, kept with the connector.
    hdr: Option<Vec<u8>>,
    /// DRM's "max bpc" (max_requested_bpc), kept with the connector.
    max_bpc: u8,
    color_format: crate::amdgpu_hdr::ColorFormat,
}
impl ConnectorState {
    fn new(target: Target, kind: ConnectorType, index: usize) -> Self {
        Self {
            target,
            kind,
            index,
            present: false,
            parked: false,
            edid: Vec::new(),
            modes: Vec::new(),
            mst_id: None,
            last_hpd: None,
            vrr_capable: false,
            colorspace: 0,
            hdr: None,
            max_bpc: crate::amdgpu_navi48_boot::MAX_REQUESTED_BPC,
            color_format: crate::amdgpu_hdr::ColorFormat::Auto,
        }
    }
    /// The modeset's key for this connector's depth cap: its board port
    /// and, for an MST end device, its slot.
    fn requested_key(&self) -> (usize, Option<u8>) {
        match self.target {
            Target::Board(port) => (port, None),
            Target::Mst(port, slot) => (port, Some(slot)),
        }
    }
    /// A board sink's discovery; true when its EDID changed.
    fn reconcile_sst(&mut self, output: Option<&boot::SstOutput>) -> bool {
        self.present = output.is_some();
        self.modes.clear();
        self.vrr_capable = false;
        let Some(output) = output else {
            return false;
        };
        self.vrr_capable = output.vrr_capable;
        let changed = self.edid != output.edid;
        if changed {
            self.edid.clone_from(&output.edid);
        }
        self.modes.clone_from(&output.modes);
        changed
    }
    fn observe_sst_hpd(&mut self, present: bool) -> bool {
        let reprobe = present && !self.last_hpd.unwrap_or(self.present);
        self.last_hpd = Some(present);
        if !present {
            self.reconcile_sst(None);
        }
        reprobe
    }
    /// An end device's discovery: (another device took the slot, its EDID
    /// changed). A new device starts unparked.
    fn reconcile_mst(&mut self, output: Option<&boot::MstOutput>) -> (bool, bool) {
        let id = output.map(|o| o.id);
        let reset = self.mst_id != id;
        if reset {
            *self = Self::new(self.target, self.kind, self.index);
            self.mst_id = id;
        }
        self.present = output.is_some_and(|o| o.sink.is_some());
        self.modes.clear();
        let mut changed = false;
        // Never advertise the old monitor's modes after a different or
        // unreadable EDID appears.
        if let Some(output) = output.filter(|_| self.present) {
            self.modes.clone_from(&output.modes);
            if self.edid != output.edid {
                changed = true;
                self.edid.clone_from(&output.edid);
            }
        }
        (reset, changed)
    }
}

/// What DRM asked of one CRTC and what it shows: a CRTC switched off keeps
/// its connector published (connected), as Linux keeps a disabled
/// connector's modes.
#[derive(Debug)]
struct CrtcState {
    /// DRM wants the CRTC on (SETCRTC with a framebuffer, atomic ACTIVE=1).
    active: bool,
    /// A recorded teardown stays inactive even if DRM requests on meanwhile.
    retiring: bool,
    /// The mode DRM last set, or None for the sink's preferred mode.
    requested: Option<Timing>,
    /// The primary plane format DRM's framebuffer holds (XRGB8888 until a
    /// client sets another): the surface format of the next lighting.
    format: SurfaceFormat,
    /// DRM's planes on the CRTC beyond a full-frame unscaled primary (the
    /// primary's placement, the overlays): the next lighting's planes.
    planes: boot::PlaneSetup,
    /// The lit sink: EDID, running timing and every offered timing.
    shown: Option<([u8; 128], Timing, Vec<Timing>)>,
    /// The lit configuration's board inputs and this display's admitted
    /// mode, for checking a plane format of another depth
    /// (`display_admits_format`).
    admitted: Option<(dml::Soc, dml::Mode)>,
    /// The connector this CRTC drives.
    route: Option<Target>,
    /// DRM chose `route` (including none): automatic routing leaves it.
    explicit: bool,
    /// DRM's "VRR_ENABLED": run the lit mode's DRR when it is VRR-supported.
    vrr: bool,
    /// DRM's CRTC CTM and GAMMA_LUT as the color they program (None:
    /// amdgpu_dm's bypass). Kept across relights.
    color: Option<Arc<crate::amdgpu_dcn401_otg::ColorProgram>>,
    /// What the lit stream can signal: HDR packets and non-default
    /// colorimetry. Every native transport now sends both.
    color_signals: (bool, bool),
    /// The routed connector's "max bpc" when this CRTC was last lit: a
    /// change is a modeset (drm_atomic_helper_check_modeset sets
    /// connectors_changed when max_requested_bpc differs).
    lit_bpc: Option<u8>,
    lit_color_format: Option<crate::amdgpu_hdr::ColorFormat>,
}
impl CrtcState {
    const fn new() -> Self {
        Self {
            active: true,
            retiring: false,
            requested: None,
            format: SurfaceFormat::Xrgb8888,
            planes: boot::PlaneSetup::NONE,
            shown: None,
            admitted: None,
            route: None,
            explicit: false,
            vrr: false,
            color: None,
            color_signals: (true, true),
            lit_bpc: None,
            lit_color_format: None,
        }
    }
    fn retrained(&mut self, edid: [u8; 128], timing: Timing, offered: Vec<Timing>) {
        // A lower trained link can invalidate alternatives and queued requests.
        // Keep the actual running timing and update KMS without re-adopting VRAM.
        self.requested = self.requested.filter(|t| offered.contains(t));
        self.shown = Some((edid, timing, offered));
    }
    fn published_active(&self) -> bool {
        self.active && !self.retiring
    }
}

// The CRTCs KMS publishes (as many as the pool has pipes; CRTC k's stream
// runs on the head pipe it acquires). `Outputs::crtcs` keeps four slots;
// those past the count are never routed, lit or published.
use crate::amdgpu_navi48_kms::crtc_count;

/// The connectors and CRTCs, under one lock.
#[derive(Debug)]
struct Outputs {
    connectors: Vec<ConnectorState>,
    crtcs: [CrtcState; 4],
    /// The DP ports whose MST branches are in use, in board order.
    mst: Vec<usize>,
    /// Verified board admission inputs, retained even when every CRTC is dark.
    soc: Option<dml::Soc>,
}
impl Outputs {
    const fn new() -> Self {
        Self {
            connectors: Vec::new(),
            crtcs: [const { CrtcState::new() }; 4],
            mst: Vec::new(),
            soc: None,
        }
    }
    /// `reshape` for the connector set of MST root ports `mst`.
    fn reshape_mst(&mut self, shape: &[(Target, ConnectorType, usize)], mst: &[usize]) {
        self.mst = mst.to_vec();
        self.reshape(shape);
    }
    fn connector(&self, target: Target) -> Option<&ConnectorState> {
        self.connectors.iter().find(|c| c.target == target)
    }
    fn connector_mut(&mut self, target: Target) -> Option<&mut ConnectorState> {
        self.connectors.iter_mut().find(|c| c.target == target)
    }
    fn routed(&self, k: usize) -> Option<&ConnectorState> {
        self.crtcs[k].route.and_then(|t| self.connector(t))
    }
    /// The CRTC routed to `target`.
    fn crtc_of(&self, target: Target) -> Option<usize> {
        self.crtcs[..crtc_count()]
            .iter()
            .position(|c| c.route == Some(target))
    }
    /// Replace the connector set, keeping the discovery of every connector
    /// that remains. Routes to vanished connectors are dropped.
    fn reshape(&mut self, shape: &[(Target, ConnectorType, usize)]) {
        let old = core::mem::take(&mut self.connectors);
        self.connectors = shape
            .iter()
            .map(|&(target, kind, index)| {
                old.iter()
                    .position(|c| c.target == target)
                    .map(|i| &old[i])
                    .map_or_else(
                        || ConnectorState::new(target, kind, index),
                        |c| ConnectorState {
                            target,
                            kind,
                            index,
                            present: c.present,
                            parked: c.parked,
                            edid: c.edid.clone(),
                            modes: c.modes.clone(),
                            mst_id: c.mst_id,
                            last_hpd: c.last_hpd,
                            vrr_capable: c.vrr_capable,
                            colorspace: c.colorspace,
                            hdr: c.hdr.clone(),
                            max_bpc: c.max_bpc,
                            color_format: c.color_format,
                        },
                    )
            })
            .collect();
        for k in 0..crtc_count() {
            if self.crtcs[k]
                .route
                .is_some_and(|t| self.connector(t).is_none())
            {
                self.drop_route(k);
            }
        }
    }
    fn drop_route(&mut self, k: usize) {
        let c = &mut self.crtcs[k];
        c.route = None;
        c.explicit = false;
        c.requested = None;
        c.shown = None;
        c.admitted = None;
    }
    /// A connector's sink changed: requests for the old one are void; a
    /// new device in an MST slot also forgets the CRTC's off request.
    fn invalidate(&mut self, target: Target, reset: bool) {
        if let Some(k) = self.crtc_of(target) {
            let c = &mut self.crtcs[k];
            c.requested = None;
            c.shown = None;
            c.admitted = None;
            if reset {
                c.active = true;
            }
        }
    }
    /// Automatic routing: a CRTC DRM did not route drops a connector whose
    /// sink left; each plugged, unparked connector without a CRTC takes the
    /// first such free CRTC. Running displays keep their CRTCs.
    fn assign_routes(&mut self) {
        let count = crtc_count();
        for k in 0..count {
            let c = &self.crtcs[k];
            if c.explicit {
                continue;
            }
            if c.route
                .is_some_and(|t| !self.connector(t).is_some_and(|x| x.present))
            {
                self.drop_route(k);
            }
        }
        for n in 0..self.connectors.len() {
            let x = &self.connectors[n];
            if !x.present || x.parked || self.crtc_of(x.target).is_some() {
                continue;
            }
            let target = x.target;
            if let Some(c) = self.crtcs[..count]
                .iter_mut()
                .find(|c| c.route.is_none() && !c.explicit)
            {
                c.route = Some(target);
            }
        }
    }
    /// DRM routed CRTC k to `target` (None: no connector). Another CRTC
    /// driving that connector loses it; a connector left without a CRTC is
    /// parked so automatic routing does not light it elsewhere.
    fn route(&mut self, k: usize, target: Option<Target>) {
        let old = self.crtcs[k].route;
        if let Some(t) = target {
            if let Some(j) = self.crtc_of(t).filter(|&j| j != k) {
                self.drop_route(j);
                self.crtcs[j].explicit = true;
            }
            if let Some(x) = self.connector_mut(t) {
                x.parked = false;
            }
        }
        if old != target {
            if let Some(x) = old.and_then(|t| self.connector_mut(t)) {
                x.parked = true;
            }
            let c = &mut self.crtcs[k];
            c.route = target;
            c.requested = None;
            c.shown = None;
            c.admitted = None;
        }
        self.crtcs[k].explicit = true;
    }
    /// The sink CRTC k shows to DRM: while on and its connector has a sink.
    fn published(&self, k: usize) -> Option<&([u8; 128], Timing, Vec<Timing>)> {
        let c = &self.crtcs[k];
        (c.active && self.routed(k).is_some_and(|x| x.present))
            .then_some(c.shown.as_ref())
            .flatten()
    }
    /// Timings a CRTC can switch `target` (default: its route) to.
    fn offered(&self, k: usize, target: Option<Target>) -> &[Timing] {
        let target = target.or(self.crtcs[k].route);
        let Some(x) = target.and_then(|t| self.connector(t)).filter(|x| x.present) else {
            return &[];
        };
        match &self.crtcs[k].shown {
            Some((_, _, offered)) if self.crtcs[k].route == Some(x.target) => offered,
            _ => &x.modes,
        }
    }
    fn find_mode(
        &self,
        k: usize,
        target: Option<Target>,
        mode: &crate::drm::ioctl::DrmModeModeInfo,
    ) -> Option<Timing> {
        let geometry = |w: &crate::drm::ioctl::DrmModeModeInfo| {
            (
                w.clock,
                [w.hdisplay, w.hsync_start, w.hsync_end, w.htotal],
                [w.vdisplay, w.vsync_start, w.vsync_end, w.vtotal],
            )
        };
        self.offered(k, target)
            .iter()
            .copied()
            .find(|t| geometry(&crate::amdgpu_navi48_kms::timing_wire(t)) == geometry(mode))
    }
    /// The connector behind a KMS connector id.
    fn target_of_id(&self, connector_id: u32) -> Option<Target> {
        let n = crate::amdgpu_navi48_kms::connector_index(connector_id)?;
        self.connectors
            .iter()
            .find(|c| c.index == n)
            .map(|c| c.target)
    }
    /// Hand every connector's "max bpc" to the next selection
    /// (`set_requested_bpc`, the per-connector depth cap) and record it as
    /// lit on the CRTCs `lighting` names.
    fn stage_requested_bpc(&mut self, lighting: impl Fn(usize) -> bool) {
        for c in &self.connectors {
            let (port, slot) = c.requested_key();
            crate::amdgpu_navi48_boot::set_requested_bpc(port, slot, c.max_bpc);
            if slot.is_none() {
                boot::set_requested_color_format(port, c.color_format);
            }
        }
        for k in (0..crtc_count()).filter(|&k| lighting(k)) {
            self.crtcs[k].lit_bpc = self.routed(k).map(|c| c.max_bpc);
            self.crtcs[k].lit_color_format = self.routed(k).map(|c| c.color_format);
        }
    }
    /// Whether CRTC k's connector asks another "max bpc" than it was lit
    /// with: a modeset.
    fn max_bpc_changed(&self, k: usize) -> bool {
        let lit = self.crtcs[k].lit_bpc;
        lit.is_some()
            && (self.routed(k).map(|c| c.max_bpc) != lit
                || self.routed(k).map(|c| c.color_format) != self.crtcs[k].lit_color_format)
    }
    /// The MST root ports, while their branches' connectors exist.
    fn mst_ports(&self) -> Vec<usize> {
        self.mst.clone()
    }
}
static OUTPUTS: narf_lib::sync::IrqSafeSpinLock<Outputs> =
    narf_lib::sync::IrqSafeSpinLock::new(Outputs::new());

/// The MST root ports ([`Outputs::mst_ports`]), with OUTPUTS released on
/// return. `for port in OUTPUTS.lock().mst_ports()` would hold the lock
/// through the loop's body, which takes it again to drop a branch.
fn mst_root_ports() -> Vec<usize> {
    OUTPUTS.lock().mst_ports()
}

/// The connector set: every lightable board port, then each `mst` root's
/// end-device slots that hold a device (drm_dp_mst adds a connector per
/// end device found, not per pipe).
fn connector_shape(boot: &boot::ColdBoot, mst: &[usize]) -> Vec<(Target, ConnectorType, usize)> {
    use crate::amdgpu_dcn_inventory::Connector;
    let Ok(paths) = boot.display_paths() else {
        return Vec::new();
    };
    let mut shape: Vec<_> = paths
        .iter()
        .enumerate()
        .filter_map(|(port, p)| match p.connector {
            Connector::DisplayPort => Some((port, ConnectorType::DisplayPort)),
            Connector::HdmiTypeA => Some((port, ConnectorType::HdmiA)),
            _ => None,
        })
        .enumerate()
        .map(|(n, (port, kind))| (Target::Board(port), kind, n))
        .collect();
    for &port in mst {
        let Some(link) = boot.display_mst(port) else {
            continue;
        };
        for (slot, _) in link.outputs.iter().enumerate().filter(|(_, o)| o.is_some()) {
            let slot = slot as u8;
            shape.push((
                Target::Mst(port, slot),
                ConnectorType::DisplayPort,
                mst_index(port, slot),
            ));
        }
    }
    shape
}

/// Replace the connector set for MST roots `mst`.
fn set_connector_shape(boot: &boot::ColdBoot, mst: &[usize]) {
    let shape = connector_shape(boot, mst);
    OUTPUTS.lock().reshape_mst(&shape, mst);
}

/// The board DP/HDMI ports.
fn board_ports(boot: &boot::ColdBoot) -> Vec<usize> {
    connector_shape(boot, &[])
        .into_iter()
        .filter_map(|(t, _, _)| match t {
            Target::Board(port) => Some(port),
            Target::Mst(..) => None,
        })
        .collect()
}

/// Publish every connector and CRTC on the amdgpu card's KMS state; a
/// shown sink whose CRTC DRM switched off stays connected with its CRTC off.
/// A published CRTC's sink EDID, scanned-out timing and offered modes.
type Shown = ([u8; 128], Timing, Vec<Timing>);
static PUBLISHING: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());
fn publish_outputs() {
    // Snapshot under OUTPUTS, then publish with it released: SETCRTC holds
    // the card lock while it asks OUTPUTS (display_offers, request_*), so
    // taking the card lock under OUTPUTS here would invert that order.
    struct Owned {
        index: usize,
        kind: ConnectorType,
        edid: Option<Vec<u8>>,
        offered: Vec<Timing>,
        crtc: Option<usize>,
        vrr_capable: bool,
        color: bool,
        present: bool,
        max_bpc: bool,
        color_format: bool,
    }
    // Serializes publishers so an older snapshot never lands after a newer
    // one. Taken before OUTPUTS and never by the card-lock holders.
    let publishing = PUBLISHING.lock();
    let (shown, owned, inactive) = {
        let outputs = OUTPUTS.lock();
        // One KMS CRTC per pool pipe.
        let shown: Vec<Option<Shown>> = (0..crtc_count())
            .map(|k| outputs.published(k).cloned())
            .collect();
        let owned: Vec<Owned> = outputs
            .connectors
            .iter()
            .map(|c| Owned {
                index: c.index,
                kind: c.kind,
                // The whole EDID, extension blocks included (drm_edid_read).
                edid: c.present.then(|| c.edid.clone()).filter(|e| e.len() >= 128),
                offered: if c.present {
                    c.modes.clone()
                } else {
                    Vec::new()
                },
                crtc: outputs.crtc_of(c.target),
                vrr_capable: c.present && c.vrr_capable,
                color: color_connector(c.target),
                present: c.present,
                max_bpc: max_bpc_connector(c.target),
                color_format: c.kind == ConnectorType::HdmiA
                    && matches!(c.target, Target::Board(_)),
            })
            .collect();
        let inactive: Vec<usize> = (0..shown.len())
            .filter(|&k| shown[k].is_some() && !outputs.crtcs[k].published_active())
            .collect();
        (shown, owned, inactive)
    };
    let crtcs: Vec<Option<crate::amdgpu_navi48_kms::Sink>> = shown
        .iter()
        .map(|s| {
            s.as_ref()
                .map(|(edid, timing, offered)| crate::amdgpu_navi48_kms::Sink {
                    edid,
                    timing,
                    offered,
                })
        })
        .collect();
    let connectors: Vec<crate::amdgpu_navi48_kms::RoutedConnector> = owned
        .iter()
        .map(|c| crate::amdgpu_navi48_kms::RoutedConnector {
            index: c.index,
            kind: c.kind,
            edid: c.edid.as_deref(),
            offered: &c.offered,
            crtc: c.crtc,
            // Any encoder drives any CRTC, of the pool's.
            possible_crtcs: u32::from(crate::amdgpu_rdna4::pipe_pool().all()),
        })
        .collect();
    let props: Vec<crate::amdgpu_navi48_kms::ConnectorProps> = owned
        .iter()
        .map(|c| crate::amdgpu_navi48_kms::ConnectorProps {
            vrr_capable: c.vrr_capable,
            color: c.color,
            max_bpc: c.max_bpc,
            color_format: c.color_format,
        })
        .collect();
    crate::amdgpu_navi48_kms::publish_routed_native(&crtcs, &connectors, &props);
    // amdgpu_dm_atomic_commit_tail: a runtime-PM reference per enabled
    // CRTC, dropped (put_autosuspend) when it is disabled. The delta is
    // taken in publication order; references move after the lock.
    let lit = (0..shown.len())
        .filter(|&k| shown[k].is_some() && !inactive.contains(&k))
        .fold(0u8, |m, k| m | 1 << k);
    let delta =
        crate::amdgpu_navi48_runtime_pm::displays_changed(lit, owned.iter().any(|c| c.present));
    for k in inactive {
        crate::amdgpu_navi48_kms::set_active(k, false);
    }
    drop(publishing);
    crate::amdgpu_navi48_runtime_pm::apply_display_refs(delta);
}

/// Cursor hook published with the console's scanout: upload once, then
/// move; hide with an off-screen move. Never waits for the owner.
fn scanout_cursor(image: (u32, u32, &[u32]), position: Option<(i32, i32)>) -> bool {
    // The text console calls this.
    let _scope = crate::domain::enter();
    let pipe = CURSOR_PIPE.load(Ordering::Acquire);
    // The console's display (CRTC), whose bits the DRM cursor state keeps.
    let bit = pipe_crtc(pipe).map_or(0, |d| 1u8 << (d & 7));
    // A DRM cursor plane drives this display's cursor.
    if DRM_CURSOR_OWNED.load(Ordering::Acquire) & bit != 0 {
        return true;
    }
    let Some(mut owner) = OWNER.try_lock() else {
        return true;
    };
    let Some(boot) = owner.as_mut() else {
        return true;
    };
    let (w, h, _) = image;
    // After DRM let go of the cursor the pipe holds DRM's image, whatever
    // its size: upload the pointer again.
    let stale = CONSOLE_CURSOR_STALE.load(Ordering::Acquire) & bit != 0;
    let shown = !stale
        && boot
            .display_status(pipe)
            .ok()
            .flatten()
            .and_then(|s| s.cursor)
            .is_some_and(|c| c.pipe == pipe && (c.width, c.height) == (w, h));
    if boot.fams2_active() {
        if w == 0 || h == 0 || w > 64 || h > 64 || image.2.len() != (w * h) as usize {
            return true;
        }
        if !shown && position.is_none() {
            return true;
        }
        let image = (!shown).then(|| CursorImage {
            width: w,
            height: h,
            pixels: image.2.to_vec(),
        });
        defer_scanout_cursor(
            pipe,
            bit,
            image,
            position.unwrap_or((-(w as i32), -(h as i32))),
        );
        return true;
    }
    // A failure quarantines the pipe in the owner; the pointer just stops.
    match (shown, position) {
        (false, None) => return true, // never shown: nothing to hide
        (true, at) => {
            // SAFETY: serialized retained owner; the platform excludes writers.
            let _ =
                unsafe { boot.move_display_cursor(pipe, at.unwrap_or((-(w as i32), -(h as i32)))) };
        }
        (false, Some(at)) => {
            // SAFETY: as above.
            if unsafe { boot.set_display_cursor(pipe, image, at) }.is_ok() {
                CONSOLE_CURSOR_STALE.fetch_and(!bit, Ordering::AcqRel);
            }
        }
    }
    true
}

static FAMS_CURSOR_REQUEST: AtomicU64 = AtomicU64::new(0);
fn defer_scanout_cursor(pipe: u8, bit: u8, image: Option<CursorImage>, position: (i32, i32)) {
    let generation = *READ_GENERATION.lock();
    let request = FAMS_CURSOR_REQUEST
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    crate::domain::spawn(async move {
        let mut owner = OWNER.lock().await;
        if *READ_GENERATION.lock() != generation
            || FAMS_CURSOR_REQUEST.load(Ordering::Acquire) != request
            || PRESENT_GATED.load(Ordering::Acquire)
            || DRM_CURSOR_OWNED.load(Ordering::Acquire) & bit != 0
            || CURSOR_PIPE.load(Ordering::Acquire) != pipe
        {
            return;
        }
        let Some(boot) = owner.as_mut() else {
            return;
        };
        // SAFETY: this epoch's OWNER excludes display writers; async cursor
        // methods also acquire firmware's hardware lock when required.
        let result = if let Some(image) = image {
            // SAFETY: OWNER and generation checked above; image is owned here.
            unsafe {
                boot.set_display_cursor_async(
                    pipe,
                    (image.width, image.height, &image.pixels),
                    position,
                )
            }
            .await
        } else {
            // SAFETY: matching retained owner, with firmware exclusion in the method.
            unsafe { boot.move_display_cursor_async(pipe, position) }.await
        };
        if result.is_ok() {
            CONSOLE_CURSOR_STALE.fetch_and(!bit, Ordering::AcqRel);
        }
    });
}

/// Put the console on `pipe`'s live scanout, or withdraw it.
fn publish_console(boot: &boot::ColdBoot, pipe: Option<u8>) {
    match pipe.and_then(|p| boot.display_scanout_framebuffer(p).ok().map(|fb| (p, fb))) {
        Some((p, fb)) => {
            CURSOR_PIPE.store(p, Ordering::Release);
            crate::amdgpu_dcn_display::publish_external(Some(fb), Some(flush_scanout));
            crate::amdgpu_dcn_display::publish_external_cursor(Some(scanout_cursor));
        }
        None => crate::amdgpu_dcn_display::publish_external(None, None),
    }
}

/// Make `m` presentable on its CRTC: its head pipe recorded, its back
/// buffer (reused across relights of the same geometry) for tear-free DRM
/// frames, its vblank count continued, its sink published as shown.
/// # Safety
/// As for `modeset_displays`.
async unsafe fn adopt(boot: &mut boot::ColdBoot, m: &Modeset) {
    set_crtc_pipe(m.crtc, Some(m.pipe));
    // SAFETY: the caller's obligations.
    unsafe { adopt_planes(boot, m) }.await;
    // Its timing generator restarted: the vblank count continues.
    restart_vblank(m.crtc);
    OUTPUTS.lock().soc = Some(m.plan.soc);
    let s = &m.selection;
    let offered: Vec<Timing> = m.modes.iter().flatten().copied().collect();
    if let Some(c) = OUTPUTS.lock().crtcs.get_mut(usize::from(m.crtc)) {
        c.shown = Some((s.edid, s.timing, offered));
        c.admitted = Some((m.plan.soc, m.plan.mode));
        c.retiring = false;
        // Every native transport signals both: DIO (TMDS, 8b/10b SST and
        // MST) and HPO (128b/132b SST and MST, FRL) streams.
        c.color_signals = (true, true);
    }
}

/// Present `m`'s planes: a back buffer for each (reused while its surface
/// is) for tear-free DRM frames, the planes and format its presenter shows.
/// # Safety
/// As for `modeset_displays`.
async unsafe fn adopt_planes(boot: &mut boot::ColdBoot, m: &Modeset) {
    let pipe = m.pipe;
    // Without a back buffer (allocation failed) DRM frames fall back to
    // copies onto the visible front. Each overlay gets one too.
    // SAFETY: the caller's obligations; touches only owned VRAM and HDP.
    let _ = unsafe { boot.prepare_display_back_buffer(pipe).await };
    let overlay_pipes = m.scanout.overlays.map(|o| o.map(|o| o.pipe));
    let mut backed = boot.display_back_framebuffer(pipe).is_ok();
    for &q in overlay_pipes.iter().flatten() {
        // SAFETY: as above.
        let _ = unsafe { boot.prepare_display_plane_back_buffer(pipe, q).await };
        backed &= boot.display_back_framebuffer(q).is_ok();
    }
    let slot = present_slot(m.crtc);
    *slot.shown.lock() = PlanesShown {
        planes: m.selection.planes,
        overlay_pipes,
    };
    slot.native.store(backed, Ordering::Release);
    slot.format
        .store(m.selection.format.fourcc(), Ordering::Release);
}

/// Whether amdgpu_dm would recreate a plane going from `old` to `new`
/// (should_reset_plane): an overlay both show at another normalized zpos,
/// below or above the primary or in another order among the others.
fn planes_reordered(old: &boot::PlaneSetup, new: &boot::PlaneSetup) -> bool {
    let kept = |s: &boot::PlaneSetup, other: &boot::PlaneSetup| -> Vec<(u32, bool)> {
        s.overlays
            .iter()
            .flatten()
            .filter(|o| o.plane != 0 && other.overlays.iter().flatten().any(|p| p.plane == o.plane))
            .map(|o| (o.plane, o.underlay))
            .collect()
    };
    kept(old, new) != kept(new, old)
}

/// Move lit display `k` to `format` and `setup` while it scans out
/// (`ColdBoot::update_display_planes`), the console withdrawn from its
/// primary meanwhile. False when that needs a relight (nothing changed).
/// # Safety
/// As for `modeset_displays`, except that every display stays lit.
async unsafe fn update_lit_planes(
    boot: &mut boot::ColdBoot,
    displays: &mut Displays,
    k: u8,
    format: SurfaceFormat,
    setup: boot::PlaneSetup,
) -> Result<bool, ModesetError> {
    let Some(m) = displays.lit[usize::from(k)].clone() else {
        return Ok(false);
    };
    let pipe = m.pipe;
    let reset = planes_reordered(&m.selection.planes, &setup);
    // A format or size change replaces the primary's surface, which the
    // console may draw into: withdraw it across the update.
    let console = CURSOR_PIPE.load(Ordering::Acquire) == pipe
        && crate::amdgpu_dcn_display::active_scanout().is_some_and(|fb| {
            boot.display_scanout_framebuffer(pipe)
                .is_ok_and(|f| f.addr == fb.addr)
        });
    if console {
        crate::amdgpu_dcn_display::publish_external(None, None);
    }
    crate::scanout_access::wait_retired().await;
    // The commit's frame (waiting in the mailbox for these planes) is the
    // first content of every plane the update puts on a fresh surface.
    let mut frames = CommitFrames {
        display: k,
        frame: None,
        format,
        setup,
        pins: Vec::new(),
    };
    // SAFETY: the caller's obligations; the console no longer draws.
    let result =
        unsafe { boot.update_display_planes(pipe, format, setup, reset, &mut frames) }.await;
    // The client framebuffers the update scans out in place: held from the
    // update on (whatever its outcome: a failed one may fetch them), until
    // a flip or stop shows them no longer fetched.
    present_slot(k).pins.lock().append(&mut frames.pins);
    retire_scanout_pins(boot, k);
    let changed = match result {
        Ok(Some(change)) => {
            {
                // The timing, link and transport stay as lit: `shown`,
                // `retiring` and `color_signals` hold; the admission (and,
                // for this display, the format and planes it now shows)
                // follow the new plans.
                let mut outputs = OUTPUTS.lock();
                for d in &change.displays {
                    if let Some(c) = outputs.crtcs.get_mut(usize::from(d.crtc)) {
                        c.admitted = Some((d.plan.soc, d.plan.mode));
                        if d.crtc == k {
                            c.format = d.selection.format;
                            c.planes = d.selection.planes;
                        }
                    }
                }
            }
            for d in change.displays {
                let crtc = usize::from(d.crtc);
                displays.lit[crtc] = Some(d);
            }
            if let Some(m) = displays.lit[usize::from(k)].clone() {
                // SAFETY: as above.
                unsafe { adopt_planes(boot, &m) }.await;
            }
            true
        }
        Ok(None) => false,
        Err(e) => {
            if console {
                publish_console(boot, Some(pipe));
            }
            return Err(e);
        }
    };
    if console {
        publish_console(boot, Some(pipe));
    }
    Ok(changed)
}

/// A commit's frame as the first content of the planes a seamless plane
/// update shows on fresh surfaces (`boot::FirstFrames`), so the update
/// latches with the commit's framebuffers shown, as DC shows a new plane's
/// framebuffer from the update itself: the newest frame waiting on the
/// display (read at the first chunk), each plane's framebuffer copied as
/// the presenter copies it, when it is in the format and tiling that plane
/// is shown in. The presenter still flips the frame afterwards, which
/// completes its event.
struct CommitFrames {
    display: u8,
    frame: Option<Option<Frame>>,
    format: SurfaceFormat,
    setup: boot::PlaneSetup,
    /// The pins of the client framebuffers the update scans out in place.
    pins: Vec<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>>,
}
impl CommitFrames {
    /// Slot `slot`'s framebuffer in the waiting frame, its format and its
    /// geometry, when it is in the format and tiling the plane is shown in.
    fn plane(
        &mut self,
        slot: usize,
    ) -> Option<(PlaneFrame, SurfaceFormat, Option<boot::PlaneGeometry>)> {
        let display = self.display;
        let frame = self
            .frame
            .get_or_insert_with(|| present_slot(display).next.lock().clone())
            .as_ref()?;
        let (f, format, g) = if slot == 0 {
            (frame.primary.clone()?, self.format, self.setup.primary)
        } else {
            let o = self.setup.overlays.get(slot - 1).copied().flatten()?;
            (
                frame.overlays[slot - 1].clone()?,
                o.format,
                Some(o.geometry),
            )
        };
        let surface = g.map_or(crate::amdgpu_dcn401_otg::PlaneSurface::LINEAR, |g| {
            g.surface
        });
        if SurfaceFormat::from_fourcc(f.format) != Some(format)
            || f.tiling() != Some(surface.tiling)
        {
            return None;
        }
        Some((f, format, g))
    }
}
impl boot::FirstFrames for CommitFrames {
    fn chunk(
        &mut self,
        slot: usize,
        a: &crate::amdgpu_dcn401_otg::SurfaceApplied,
        index: u32,
        words: &mut Vec<u32>,
    ) -> Option<u64> {
        let (f, format, g) = self.plane(slot)?;
        // A GEM framebuffer is scanned out in place (`external`), never
        // copied.
        if f.bo.is_some() {
            return None;
        }
        // SAFETY: a frame waiting in the mailbox names mapped dumb buffers
        // its client leaves untouched until the flip-complete event.
        unsafe { frame_chunk(&f, format, g, a, index, words) }
    }
    fn external(
        &mut self,
        slot: usize,
        a: &crate::amdgpu_dcn401_otg::SurfaceApplied,
    ) -> Option<crate::amdgpu_dcn401_otg::ExternalSurface> {
        let (f, format, g) = self.plane(slot)?;
        let x = external_source(&f, format, g)?;
        // The staged surface it replaces has the framebuffer's geometry.
        if a.request.format != format {
            return None;
        }
        self.pins.extend(f.bo.clone());
        Some(x)
    }
}

/// Where plane geometry `g` (none: the full-frame primary) fetches pinned
/// GEM framebuffer `f` in place, as `place_plane` flips to it.
fn external_source(
    f: &PlaneFrame,
    format: SurfaceFormat,
    g: Option<boot::PlaneGeometry>,
) -> Option<crate::amdgpu_dcn401_otg::ExternalSurface> {
    f.bo.as_ref()?;
    let origin = match g {
        Some(g) if g.whole_framebuffer(format) => {
            if (f.width, f.height) != g.fb_size {
                return None;
            }
            (0, 0)
        }
        Some(g) => (g.src_x, g.src_y),
        None => (0, 0),
    };
    f.external(origin)
}

/// Chunk `index` of framebuffer `f` on surface `a` (shown with geometry
/// `g`; none: the full-frame primary), its byte offset in the surface:
/// row `index` of a linear RGB plane's source rectangle, or a tiled or
/// 4:2:0 plane's block row `index` (the luma's, then the chroma's), as
/// `copy_plane` and `copy_whole_plane` copy them.
/// # Safety
/// `f` names a kernel-mapped dumb buffer whose planes ADDFB2 checked.
unsafe fn frame_chunk(
    f: &PlaneFrame,
    format: SurfaceFormat,
    g: Option<boot::PlaneGeometry>,
    a: &crate::amdgpu_dcn401_otg::SurfaceApplied,
    index: u32,
    words: &mut Vec<u32>,
) -> Option<u64> {
    let copy = |at: u64, bytes: usize, words: &mut Vec<u32>| {
        words.clear();
        words.resize(bytes.div_ceil(4), 0);
        // SAFETY: the caller's obligations; `at` and `bytes` lie within
        // the framebuffer as the presenter's copies read it.
        unsafe {
            let src = narf_memory::PhysAddr::new(at).kernel_ptr::<u8>();
            core::ptr::copy_nonoverlapping(src, words.as_mut_ptr().cast::<u8>(), bytes);
        }
    };
    if let Some(g) = g.filter(|g| g.whole_framebuffer(format)) {
        let (width, height) = g.fb_size;
        if (f.width, f.height) != (width, height) {
            return None;
        }
        let layout = crate::amdgpu_dcn401_otg::SurfaceRequest {
            pipe: a.request.pipe,
            width,
            height,
            format,
            odm: crate::amdgpu_dcn401_otg::SplitPipes::NONE,
            mpc: crate::amdgpu_dcn401_otg::SplitPipes::NONE,
            plane: None,
            surface: g.surface,
        }
        .bytes();
        let mut planes = alloc::vec![(
            0u64,
            layout.pitch_bytes,
            f.offsets[0],
            f.pitch,
            format.bytes_per_pixel(),
            height
        )];
        if let Some((offset, pitch)) = layout.chroma {
            planes.push((
                offset,
                pitch,
                f.offsets[1],
                f.chroma_pitch,
                format.chroma_bytes_per_pixel(),
                height / 2,
            ));
        }
        let mut index = index;
        for (at, pitch, from, fb_pitch, cpp, rows) in planes {
            let (_, block_height) = g.surface.tiling.swizzle.block(cpp);
            if fb_pitch < pitch {
                return None;
            }
            let count = rows.div_ceil(block_height);
            if index < count {
                let bytes = (pitch * block_height) as usize;
                let src = f.phys
                    + u64::from(from)
                    + u64::from(index) * u64::from(fb_pitch) * u64::from(block_height);
                copy(src, bytes, words);
                return Some(at + u64::from(index) * bytes as u64);
            }
            index -= count;
        }
        return None;
    }
    let (sx, sy) = g.map_or((0, 0), |g| (g.src_x, g.src_y));
    let cpp = format.bytes_per_pixel();
    let width = f.width.saturating_sub(sx).min(a.request.width);
    if index >= f.height.saturating_sub(sy).min(a.request.height) || width == 0 {
        return None;
    }
    let at = f.phys + u64::from(sy + index) * u64::from(f.pitch) + u64::from(sx * cpp);
    copy(at, (width * cpp) as usize, words);
    Some(u64::from(index) * u64::from(a.pitch_bytes))
}

/// Stop presenting on `m`'s display and, when it carried the console, move
/// the console to another lit display (or withdraw it).
async fn withdraw(boot: &boot::ColdBoot, m: &Modeset, lit: &[Option<Modeset>; 4]) {
    let pipe = m.pipe;
    present_slot(m.crtc).native.store(false, Ordering::Release);
    if CURSOR_PIPE.load(Ordering::Acquire) == pipe {
        let next = lit
            .iter()
            .flatten()
            .map(|m| m.pipe)
            .find(|&p| p != pipe && boot.display_teardown_status(p).is_none());
        publish_console(boot, next);
    }
    crate::scanout_access::wait_retired().await;
}

/// Light every plugged sink whose CRTC DRM has not switched off, as one
/// configuration (each CRTC's stream on the head pipe it acquires),
/// filling rows with `fill(pipe, y, row)` before each fetch starts, then
/// publish them: the console on the
/// first display, every output on KMS. Every display must be stopped.
/// # Safety
/// Inherited display consumers must be retired; withdraw and drain any CPU
/// views of retained surfaces before entry. Exclude firmware/FAMS and
/// concurrent display/hub/VM/IRQ/clock/reset/power/link writers.
pub async unsafe fn modeset_displays(
    fill: impl FnMut(u8, u32, &mut [u32]) + Send,
) -> Result<crate::amdgpu_navi48_boot::Configuration, ModesetError> {
    use crate::amdgpu_navi48_boot::Error as BootError;
    let mut owner = OWNER.lock().await;
    let boot = owner.as_mut().ok_or(ModesetError::Boot(BootError::Busy))?;
    // A first lighting: no configuration before it.
    let current =
        crate::amdgpu_dcn401_resource::DcState::new(crate::amdgpu_rdna4::pipe_pool().count());
    // SAFETY: the caller's obligations.
    unsafe { light_displays(boot, fill, &current) }.await
}

/// `modeset_displays` with the owner held, replacing the configuration
/// `current` (the DC state of the displays stopped for it: one commit, as
/// amdgpu_dm modesets them together, so pipes are acquired preferring
/// what they ran on).
/// # Safety
/// As for `modeset_displays`.
async unsafe fn light_displays(
    boot: &mut boot::ColdBoot,
    fill: impl FnMut(u8, u32, &mut [u32]) + Send,
    current: &crate::amdgpu_dcn401_resource::DcState,
) -> Result<crate::amdgpu_navi48_boot::Configuration, ModesetError> {
    if pending_display_work(boot) {
        return Err(crate::amdgpu_dcn401_otg::Error::Busy.into());
    }
    let soc = boot.display_soc().ok();
    OUTPUTS.lock().soc = soc;
    // Every plugged DP port whose sink is an MST branch adds its end
    // devices' connectors; every other board port stays a connector too.
    let mut mst = Vec::new();
    for port in board_ports(boot) {
        if boot
            .display_paths()
            .ok()
            .and_then(|p| p.get(port))
            .is_none_or(|p| p.connector != crate::amdgpu_dcn_inventory::Connector::DisplayPort)
        {
            continue;
        }
        // HPD may still be disabled on cold boot; sense refuses such a
        // block. Route the board pin before using sense to choose MST.
        // SAFETY: the board-routed pin has no concurrent GPIO user.
        match unsafe { boot.enable_display_hpd(port) } {
            Ok(()) => {}
            Err(crate::amdgpu_dcn401_otg::Error::Unsupported) => continue,
            Err(e) => return Err(e.into()),
        }
        if boot.display_hpd(port) == Ok(true)
            && (boot.display_mst(port).is_some() || boot.display_mst_capable(port).await)
        {
            mst.push(port);
        }
    }
    // A branch that does not start is logged and left SST
    // (dm_helpers_dp_mst_start_top_mgr), one whose probe failed stays MST.
    for &port in &mst {
        if let Err(e) = boot.start_display_mst(port).await {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 DP port {port} MST not started: {e:?}\n"),
            );
        }
    }
    mst.retain(|&port| boot.display_mst(port).is_some());
    set_connector_shape(boot, &mst);
    for &port in &mst {
        reconcile_mst_outputs(boot, port);
    }
    if !mst.is_empty() {
        // Clear old CRTC/framebuffer bindings for removed/reassigned monitors
        // before a newly lit sink can inherit the slot's DRM framebuffer.
        publish_outputs();
    }
    // Routes and requests as this lighting sees them.
    let (routes, wants) = {
        let mut outputs = OUTPUTS.lock();
        for &port in &mst {
            // The MST root's own connector carries no sink meanwhile.
            if let Some(root) = outputs.connector_mut(Target::Board(port)) {
                root.reconcile_sst(None);
            }
        }
        outputs.assign_routes();
        // What this lighting lights is shown afresh; a CRTC DRM switched
        // off keeps its connector published.
        for c in outputs.crtcs.iter_mut().filter(|c| c.active) {
            c.shown = None;
        }
        let count = crtc_count();
        let routes: [Option<Target>; 4] = core::array::from_fn(|k| {
            let c = &outputs.crtcs[k];
            c.route.filter(|_| c.active && k < count)
        });
        let wants: [Option<Timing>; 4] = core::array::from_fn(|k| outputs.crtcs[k].requested);
        // ... and its connector's Colorspace and HDR metadata, and every
        // connector's "max bpc".
        for k in 0..count {
            let (colorspace, hdr) = connector_color(&outputs, k);
            crate::amdgpu_navi48_boot::set_output_color(k as u8, colorspace, hdr);
        }
        outputs.stage_requested_bpc(|k| routes[k].is_some());
        // CRTC k lights with its plane format, planes and CRTC color.
        for (k, c) in outputs.crtcs[..count].iter_mut().enumerate() {
            crate::amdgpu_navi48_boot::set_plane_format(k as u8, c.format);
            crate::amdgpu_navi48_boot::set_plane_setup(k as u8, c.planes);
            crate::amdgpu_navi48_boot::set_crtc_color(k as u8, c.color.clone());
            if c.active {
                c.admitted = None;
            }
        }
        (routes, wants)
    };
    let crtc_of = |t: Target| routes.iter().position(|r| *r == Some(t));
    let crtc = |port: usize| crtc_of(Target::Board(port)).map(|k| k as u8);
    let want = |port: usize| crtc_of(Target::Board(port)).and_then(|k| wants[k]);
    // End device k stays on its connector, including gaps for disabled or
    // unreadable devices: compacting would move another monitor.
    let mst_crtcs: Vec<Vec<Option<u8>>> = mst
        .iter()
        .map(|&port| {
            (0..boot::MST_OUTPUTS as u8)
                .map(|slot| crtc_of(Target::Mst(port, slot)).map(|k| k as u8))
                .collect()
        })
        .collect();
    let mst_wants: Vec<_> = mst
        .iter()
        .map(|&port| {
            move |slot: usize| crtc_of(Target::Mst(port, slot as u8)).and_then(|k| wants[k])
        })
        .collect();
    let routes: Vec<boot::MstRoute> = mst
        .iter()
        .zip(&mst_crtcs)
        .zip(&mst_wants)
        .map(|((&port, crtcs), want)| boot::MstRoute { port, crtcs, want })
        .collect();
    // SAFETY: the caller's obligations.
    let result = unsafe { boot.modeset_routed(fill, want, crtc, &routes, current) }.await;
    {
        let mut outputs = OUTPUTS.lock();
        for c in &mut outputs.crtcs {
            c.retiring = false;
        }
        let ports = board_ports(boot);
        for port in ports {
            let hpd = boot.display_hpd(port).ok();
            let sst = boot.display_sst_outputs().iter().find(|o| o.port == port);
            let Some(x) = outputs.connector_mut(Target::Board(port)) else {
                continue;
            };
            let changed = if mst.contains(&port) {
                x.reconcile_sst(None)
            } else {
                x.reconcile_sst(sst)
            };
            x.last_hpd = hpd;
            if changed {
                outputs.invalidate(Target::Board(port), false);
            }
        }
    }
    for &port in &mst {
        reconcile_mst_outputs(boot, port);
    }
    // Even a failed preferred-mode activation leaves a valid connector
    // inventory. It must not publish the former monitor's modes.
    publish_outputs();
    let config = result?;
    for m in &config.displays {
        // SAFETY: as above.
        unsafe { adopt(boot, m) }.await;
    }
    publish_console(boot, config.displays.first().map(|m| m.pipe));
    publish_outputs();
    Ok(config)
}

/// Bring the branch's end-device connectors up to date: a device in a new
/// slot adds its connector first.
fn reconcile_mst_outputs(boot: &boot::ColdBoot, port: usize) {
    let Some(link) = boot.display_mst(port) else {
        return;
    };
    let mst = mst_root_ports();
    set_connector_shape(boot, &mst);
    let mut outputs = OUTPUTS.lock();
    for (slot, output) in link.outputs.iter().enumerate() {
        let target = Target::Mst(port, slot as u8);
        let Some(x) = outputs.connector_mut(target) else {
            continue;
        };
        let (reset, changed) = x.reconcile_mst(output.as_ref());
        if reset || changed {
            outputs.invalidate(target, reset);
        }
    }
}

/// The connector a running modeset drives.
fn target_of(boot: &boot::ColdBoot, m: &Modeset) -> Option<Target> {
    let port = m.selection.port;
    let Some(stream) = m.selection.mst else {
        return Some(Target::Board(port));
    };
    let link = boot.display_mst(port)?;
    let slot = link
        .outputs
        .iter()
        .position(|o| o.as_ref().is_some_and(|o| o.sink == Some(stream.sink)))?;
    Some(Target::Mst(port, slot as u8))
}

/// Allocate the back buffer of a staged or live pipe and return its CPU view.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/HDP writers.
pub async unsafe fn prepare_display_back_buffer(
    pipe: u8,
) -> Result<GenericFb, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    crate::scanout_access::wait_retired().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes external writers.
    unsafe { boot.prepare_display_back_buffer(pipe).await }?;
    boot.display_back_framebuffer(pipe)
}

/// Flip a live scanout to its back buffer. If the console had adopted the old
/// front, it follows the new one, so it keeps drawing to the visible buffer.
/// # Safety
/// The back buffer must hold the complete next frame with no CPU writer until
/// the next flip. Exclude firmware/FAMS and concurrent display writers.
pub async unsafe fn flip_display(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::FlipDone, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    let before = boot.display_scanout_framebuffer(pipe).ok();
    // SAFETY: serialized retained owners; caller excludes external writers.
    let done = unsafe { boot.flip_display(pipe).await }?;
    follow_flip(before, boot.display_scanout_framebuffer(pipe).ok()).await;
    retire_scanout_pins(boot, pipe);
    Ok(done)
}

/// Follow a flip while still holding OWNER. Retired CPU views must finish
/// before another presenter can overwrite the former front as its back buffer.
/// A front with no CPU view (a client framebuffer scanned out in place)
/// takes the console off the display: it never draws into a client's
/// buffer.
async fn follow_flip(before: Option<GenericFb>, after: Option<GenericFb>) {
    let followed = before.is_some_and(|before| {
        crate::amdgpu_dcn_display::active_scanout().is_some_and(|fb| fb.addr == before.addr)
    });
    if followed {
        match after {
            Some(after) => {
                crate::amdgpu_dcn_display::publish_external(Some(after), Some(flush_scanout));
                crate::amdgpu_dcn_display::publish_external_cursor(Some(scanout_cursor));
            }
            None => crate::amdgpu_dcn_display::publish_external(None, None),
        }
    }
    crate::scanout_access::wait_retired().await;
}

/// amdgpu_dm_plane_helper_cleanup_fb for display `display`: drop the pins
/// of client framebuffers its HUBPs no longer fetch, once that is known
/// (a flip latched past them, a plane update or relight replaced them, or
/// the display stopped). While a change is in flight or after a failure
/// every pin stays: the buffer may still be fetched.
fn retire_scanout_pins(boot: &boot::ColdBoot, display: u8) {
    // A dark display's HUBPs fetch nothing (its head pipe was released).
    let fetched = match crtc_pipe(display) {
        Some(pipe) => match boot.display_fetched_addresses(pipe) {
            Some(fetched) => fetched.to_vec(),
            None => return,
        },
        None => Vec::new(),
    };
    let slot = present_slot(display);
    let retired = retire_unfetched(&mut slot.pins.lock(), &fetched);
    // Unpinned (and maybe freed) outside the slot's lock.
    drop(retired);
}

/// The pins of `pins` whose buffers none of the `fetched` addresses lies
/// in, taken out (the others stay): what cleanup_fb may unpin once the
/// HUBPs report those addresses in use.
pub(crate) fn retire_unfetched(
    pins: &mut Vec<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>>,
    fetched: &[Option<u64>],
) -> Vec<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>> {
    let (keep, retired) = core::mem::take(pins).into_iter().partition(|pin| {
        let (start, len) = (pin.address(), pin.byte_len());
        fetched
            .iter()
            .flatten()
            .any(|&a| a >= start && a - start < len)
    });
    *pins = keep;
    retired
}

/// `retire_scanout_pins` on every display.
fn retire_all_scanout_pins(boot: &boot::ColdBoot) {
    for display in 0..PRESENT.len() as u8 {
        retire_scanout_pins(boot, display);
    }
}

/// Whether display `display` may still fetch a pinned client framebuffer.
fn scans_client_buffers(display: u8) -> bool {
    !present_slot(display).pins.lock().is_empty()
}

/// What drm_fb_helper's lastclose commit does to a
/// framebuffer scanned out in place: the plane stops showing it, so
/// cleanup_fb unpins it. Every display still fetching a pinned client
/// framebuffer flips those planes back to their staged back buffers
/// (what the presenter last copied, or cleared memory) and the pins are
/// retired; a display whose console followed it gets the console back.
/// False when a display could not let go (it then keeps its pins).
/// # Safety
/// The caller holds OWNER and excludes other display writers.
async unsafe fn release_client_scanout(boot: &mut boot::ColdBoot) -> bool {
    let mut released = true;
    for display in 0..PRESENT.len() as u8 {
        retire_scanout_pins(boot, display);
        if !scans_client_buffers(display) {
            continue;
        }
        let Some(pipe) = crtc_pipe(display) else {
            released = false;
            continue;
        };
        let Some(fetched) = boot.display_fetched_addresses(pipe) else {
            released = false;
            continue;
        };
        let pins = present_slot(display).pins.lock().clone();
        let external = |a: u64| {
            pins.iter()
                .any(|p| a >= p.address() && a - p.address() < p.byte_len())
        };
        let sources = fetched.map(|a| {
            a.is_some_and(external)
                .then_some(crate::amdgpu_dcn401_otg::FlipSource::Back)
        });
        if sources.iter().all(Option::is_none) {
            continue;
        }
        // SAFETY: the caller's obligations; the back buffers hold what the
        // presenter last copied and no CPU writer touches them.
        if unsafe { boot.flip_display_sources(pipe, sources, false).await }.is_err() {
            released = false;
            continue;
        }
        retire_scanout_pins(boot, display);
        released &= !scans_client_buffers(display);
        // The console followed the display off the client's buffer.
        if CURSOR_PIPE.load(Ordering::Acquire) == pipe
            && crate::amdgpu_dcn_display::active_scanout().is_none()
            && !narf_console::fb_user_owned()
        {
            publish_console(boot, Some(pipe));
        }
    }
    released
}

/// One display's DRM presentation: whether frames go through its back
/// buffer and a latched flip, whether a presenter task drains it, and the
/// newest frame not yet copied (a newer one replaces it: mailbox).
struct PresentSlot {
    native: AtomicBool,
    presenting: AtomicBool,
    /// The fourcc of the surface the display scans out: frames of another
    /// format wait for the relight that switches it.
    format: core::sync::atomic::AtomicU32,
    /// The planes it shows.
    shown: narf_lib::sync::IrqSafeSpinLock<PlanesShown>,
    next: narf_lib::sync::IrqSafeSpinLock<Option<Frame>>,
    /// The pinned client framebuffers its HUBPs may fetch: the planes
    /// scanned out in place, until `retire_scanout_pins` sees them no
    /// longer fetched.
    pins: narf_lib::sync::IrqSafeSpinLock<
        Vec<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>>,
    >,
    /// What the primary's staged buffers hold, for damaged (DIRTYFB) frames.
    damage: narf_lib::sync::IrqSafeSpinLock<crate::amdgpu_present_damage::Damage>,
}
impl PresentSlot {
    const fn new() -> Self {
        Self {
            native: AtomicBool::new(false),
            presenting: AtomicBool::new(false),
            format: core::sync::atomic::AtomicU32::new(SurfaceFormat::Xrgb8888.fourcc()),
            shown: narf_lib::sync::IrqSafeSpinLock::new(PlanesShown {
                planes: boot::PlaneSetup::NONE,
                overlay_pipes: [None; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
            }),
            next: narf_lib::sync::IrqSafeSpinLock::new(None),
            pins: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
            damage: narf_lib::sync::IrqSafeSpinLock::new(
                crate::amdgpu_present_damage::Damage::new(),
            ),
        }
    }
    /// The mailbox lock pairs with both admission checks and the gate's
    /// drain. A presenter that has taken a local Frame still has its active
    /// flag set; no new pinned frame can enter while the PM gate is held.
    fn drained(&self) -> bool {
        let next = self.next.lock();
        !self.presenting.load(Ordering::Acquire) && next.is_none()
    }
}
static PRESENT: [PresentSlot; 4] = [const { PresentSlot::new() }; 4];
fn present_slot(display: u8) -> &'static PresentSlot {
    &PRESENT[usize::from(display).min(PRESENT.len() - 1)]
}

async fn drain_display_clients() -> bool {
    let deadline = narf_time::Deadline::after_ms(5_000);
    loop {
        if PRESENT.iter().all(PresentSlot::drained)
            && DRM_CURSORS.iter().all(|slot| slot.lock().drained())
        {
            return true;
        }
        if deadline.expired() {
            return false;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
}

/// `PlaneFrame` is the DRM present layer's currency and lives in
/// the DRM core (`crate::drm::card`); re-exported here so existing
/// paths keep resolving. Its DC-specific methods stay below.
pub use crate::drm::card::PlaneFrame;

impl PlaneFrame {
    /// The framebuffer's tiling, if one the planes list.
    fn tiling(&self) -> Option<crate::amdgpu_dcn401_otg::Tiling> {
        crate::amdgpu_dcn401_otg::Tiling::from_modifier(self.modifier)
    }
    /// The pinned framebuffer as a plane fetches it in place, its source
    /// rectangle's origin at `origin` (amdgpu_dm_plane_fill_plane_buffer_
    /// attributes: the buffer's GPU offset plus offsets[0], the chroma at
    /// offsets[1], pitches[0] and [1]). A plane whose staged surface is its
    /// source rectangle (linear RGB) starts at the rectangle, as DC's
    /// viewport does; a 256-byte-misaligned start (or a chroma plane before
    /// the luma) none.
    pub(crate) fn external(
        &self,
        origin: (u32, u32),
    ) -> Option<crate::amdgpu_dcn401_otg::ExternalSurface> {
        let pin = self.bo.as_ref()?;
        let cpp = SurfaceFormat::from_fourcc(self.format)?.bytes_per_pixel();
        let base = pin.address().checked_add(u64::from(self.offsets[0]))?;
        let address = base
            .checked_add(u64::from(origin.1) * u64::from(self.pitch))?
            .checked_add(u64::from(origin.0) * u64::from(cpp))?;
        let chroma = match self.chroma_pitch {
            0 => None,
            pitch => Some((
                u64::from(self.offsets[1].checked_sub(self.offsets[0])?),
                pitch,
            )),
        };
        (address % 256 == 0).then_some(crate::amdgpu_dcn401_otg::ExternalSurface {
            address,
            pitch_bytes: self.pitch,
            chroma,
            last: pin.address() + pin.byte_len() - 1,
            dcc_aligned: pin.dcc_aligned(),
        })
    }
}

/// A DRM client's frame: a framebuffer for each plane it updates (the
/// primary, the overlays bottom first; None keeps a plane's content), and
/// the flip-complete ticket (see `drm::card::FlipLog`) its flip completes.
#[derive(Clone, Debug)]
struct Frame {
    primary: Option<PlaneFrame>,
    overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
    ticket: Option<u64>,
    /// When the oldest frame merged into this one was queued.
    queued_ns: u64,
    /// The primary's rows that changed since its source's previous frame
    /// (DIRTYFB); None: all of them.
    damage: Option<core::ops::Range<u32>>,
    /// An async commit's frame (amdgpu_dm's flip_immediate): flipped
    /// immediately where DC would (`present_native`), else at VUPDATE.
    immediate: bool,
}
impl Frame {
    /// `next` arriving while `self` still waits: each plane's newest
    /// framebuffer, the event of both completing with the flip.
    fn merged(self, next: Self) -> Self {
        let mut overlays = self.overlays;
        for (o, n) in overlays.iter_mut().zip(next.overlays) {
            if n.is_some() {
                *o = n;
            }
        }
        // A replaced primary is never copied: its rows join the new one's.
        let damage = match &next.primary {
            Some(n) => crate::amdgpu_present_damage::coalesce(
                (
                    self.primary.as_ref().and_then(|f| damage_source(f, None)),
                    self.damage.as_ref(),
                ),
                (damage_source(n, None), next.damage.as_ref()),
            ),
            None => self.damage,
        };
        Self {
            primary: next.primary.or(self.primary),
            overlays,
            ticket: next.ticket.max(self.ticket),
            queued_ns: self.queued_ns.min(next.queued_ns),
            damage,
            // The newest commit's mode.
            immediate: next.immediate,
        }
    }
}

/// The planes a display shows: its lit plane configuration and the pipe
/// of each overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlanesShown {
    planes: boot::PlaneSetup,
    overlay_pipes: [Option<u8>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
}

/// Whether `present_frame` on `display` would present through a hardware
/// flip now, so a DRM flip-complete event should wait for that flip.
pub fn native_present_ready(display: u8) -> bool {
    usize::from(display) < PRESENT.len() && present_slot(display).native.load(Ordering::Acquire)
}

/// One display's hardware vblank clock: the last reading (24-bit cooked
/// count, its extension to DRM's 64-bit count, the clock then) and when it
/// was read. After a relight the count continues from the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VblankClock {
    raw: Option<u32>,
    time: crate::drm::card::VblankTime,
    read_ns: u64,
}

static VBLANK_CLOCKS: [narf_lib::sync::IrqSafeSpinLock<Option<VblankClock>>; 4] = [
    narf_lib::sync::IrqSafeSpinLock::new(None),
    narf_lib::sync::IrqSafeSpinLock::new(None),
    narf_lib::sync::IrqSafeSpinLock::new(None),
    narf_lib::sync::IrqSafeSpinLock::new(None),
];

/// Fold a reading into the clock: the 24-bit count advances the 64-bit
/// one by its wrapped difference; the first reading after a (re)light
/// counts one past the last known vblank.
fn extend_vblank(
    clock: Option<VblankClock>,
    phase: crate::amdgpu_dcn401_otg::VblankPhase,
    read_ns: u64,
) -> VblankClock {
    const FRAME_MASK: u32 = 0xff_ffff;
    let count = match clock {
        Some(VblankClock {
            raw: Some(raw),
            time,
            ..
        }) => time.count + u64::from(phase.count.wrapping_sub(raw) & FRAME_MASK),
        Some(VblankClock {
            raw: None, time, ..
        }) => time.count + 1,
        None => u64::from(phase.count),
    };
    let at = |offset: i64| read_ns.saturating_add_signed(offset);
    VblankClock {
        raw: Some(phase.count),
        time: crate::drm::card::VblankTime {
            count,
            start_ns: at(phase.start_ns),
            ns: at(phase.end_ns),
            period_ns: phase.period_ns,
        },
        read_ns,
    }
}

/// A clock reading carried forward whole periods to `now`, while the
/// owner is busy; none once the reading is a second old.
fn extrapolate_vblank(clock: VblankClock, now: u64) -> Option<crate::drm::card::VblankTime> {
    let t = clock.time;
    if now.saturating_sub(clock.read_ns) > 1_000_000_000 || t.period_ns == 0 {
        return None;
    }
    let periods = now.saturating_sub(t.start_ns) / t.period_ns;
    Some(crate::drm::card::VblankTime {
        count: t.count + periods,
        start_ns: t.start_ns + periods * t.period_ns,
        ns: t.ns + periods * t.period_ns,
        period_ns: t.period_ns,
    })
}

/// Read display `display`'s vblank clock from the hardware (its head
/// pipe's timing generator). None while its timing does not run.
fn read_vblank(boot: &mut boot::ColdBoot, display: u8) -> Option<crate::drm::card::VblankTime> {
    let slot = VBLANK_CLOCKS.get(usize::from(display))?;
    let position = boot.display_scanout_position(crtc_pipe(display)?).ok()?;
    let read_ns = narf_time::wall::monotonic_ns();
    let phase = position.phase()?;
    let mut clock = slot.lock();
    let next = extend_vblank(*clock, phase, read_ns);
    *clock = Some(next);
    Some(next.time)
}

/// Start display `display`'s count again from its last vblank: its timing
/// generator was relit and its frame count restarted.
fn restart_vblank(display: u8) {
    if let Some(slot) = VBLANK_CLOCKS.get(usize::from(display)) {
        if let Some(clock) = slot.lock().as_mut() {
            clock.raw = None;
        }
    }
}

/// The hardware vblank clock of display `display`, read now, or carried
/// forward from a recent reading while the display owner is busy.
pub fn vblank_time(display: u8) -> Option<crate::drm::card::VblankTime> {
    if let Some(mut owner) = OWNER.try_lock() {
        let boot = owner.as_mut()?;
        return read_vblank(boot, display);
    }
    let clock = (*VBLANK_CLOCKS.get(usize::from(display))?.lock())?;
    extrapolate_vblank(clock, narf_time::wall::monotonic_ns())
}

/// `drm::card::VblankSource` for the native CRTC.
pub fn crtc_vblank(crtc_id: u32) -> Option<crate::drm::card::VblankTime> {
    let display = crate::amdgpu_navi48_kms::crtc_display(crtc_id)?;
    vblank_time(display)
}

/// Complete display `display`'s flip-complete events up to `ticket`: at
/// the latched flip, in the vblank it latched in, or now in the last known
/// vblank when the frame will not be flipped.
fn complete_flip(display: u8, ticket: Option<u64>, latched: Option<crate::drm::card::VblankTime>) {
    use crate::drm::card::{flips, FlipStamp};
    let Some(ticket) = ticket else {
        return;
    };
    let ns = narf_time::wall::monotonic_ns();
    let mut log = flips(display).lock();
    match latched {
        Some(t) => log.complete(
            ticket,
            FlipStamp {
                ns: t.ns,
                sequence: t.count as u32,
            },
        ),
        None => {
            let sequence = log.last().map_or(0, |s| s.sequence);
            log.complete(ticket, FlipStamp { ns, sequence });
        }
    }
}

/// Queue a DRM client's frame for tear-free presentation on display
/// `display`'s scanout: its presenter copies it into the back buffer (which
/// no fetch reads) and flips at the next VUPDATE, so scanout never shows a
/// partly copied frame. Frames arriving while a copy or flip is in progress
/// replace any frame still waiting (mailbox); the latest always shows.
/// Returns false when native presentation is not available there, and the
/// caller then copies onto the visible front as before.
///
/// `ticket` (of the display's flip log) completes when the frame's flip
/// latches, or when the frame is replaced, refused or fails to present: no
/// event waits forever.
///
/// DRM's buffer rules make the deferred read safe: a client leaves a
/// submitted framebuffer untouched until its flip-complete event, which
/// is not sent before the copy is done.
///
/// `format` is the framebuffer's fourcc: only frames in the format the
/// display scans out are presented. A frame in the format DRM requested
/// for the display (`request_display_format`) while it still scans another
/// waits for the relight that switches it, and then presents (or, if the
/// display does not light so, completes) after the display monitor's pass.
pub fn present_frame(
    display: u8,
    phys: u64,
    pitch: u32,
    width: u32,
    height: u32,
    ticket: Option<u64>,
    format: u32,
) -> bool {
    let primary = PlaneFrame::linear(phys, pitch, width, height, format);
    present_planes(
        display,
        Some(primary),
        core::array::from_fn(|_| None),
        ticket,
    )
}

/// `present_frame` for an atomic commit's planes on display `display`:
/// each updated plane's framebuffer (the primary's and each overlay's,
/// bottom first; None keeps that plane's content). Their copies flip
/// together at one VUPDATE. An overlay's frame in a format other than the
/// one the display shows it in waits for the relight that switches it,
/// as a primary's does.
pub fn present_planes(
    display: u8,
    primary: Option<PlaneFrame>,
    overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
    ticket: Option<u64>,
) -> bool {
    present_damaged(display, primary, overlays, ticket, None)
}

/// [`present_planes`] for an async commit's frame when `immediate` is set:
/// its planes flip immediately where DC's would (`present_native`). A
/// newer frame merged over it in the mailbox carries its own mode.
pub fn present_planes_as(
    display: u8,
    primary: Option<PlaneFrame>,
    overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
    ticket: Option<u64>,
    immediate: bool,
) -> bool {
    queue_frame(display, primary, overlays, ticket, None, immediate)
}

/// As [`present_planes`], for a dumb-buffer primary whose rows outside
/// `damage` are unchanged since that buffer's previous frame (DIRTYFB): a
/// linear copy writes only those rows and the ones its back buffer missed.
pub fn present_damaged(
    display: u8,
    primary: Option<PlaneFrame>,
    overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
    ticket: Option<u64>,
    damage: Option<core::ops::Range<u32>>,
) -> bool {
    queue_frame(display, primary, overlays, ticket, damage, false)
}

/// The mailbox admission behind [`present_damaged`] and
/// [`present_planes_as`].
fn queue_frame(
    display: u8,
    primary: Option<PlaneFrame>,
    overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS],
    ticket: Option<u64>,
    damage: Option<core::ops::Range<u32>>,
    immediate: bool,
) -> bool {
    // Held off for a suspend: the frame completes unshown, and is not
    // CPU-copied either.
    if PRESENT_GATED.load(Ordering::Acquire) {
        complete_flip(display, ticket, None);
        return true;
    }
    let fits = |f: &PlaneFrame| {
        let bytes = SurfaceFormat::from_fourcc(f.format).map_or(0, SurfaceFormat::bytes_per_pixel);
        f.width != 0 && f.height != 0 && u64::from(f.pitch) >= u64::from(f.width) * u64::from(bytes)
    };
    let k = usize::from(display);
    let format = primary.as_ref().map(|f| f.format);
    let fmt = format.and_then(SurfaceFormat::from_fourcc);
    let shown = k < PRESENT.len()
        && format.is_none_or(|f| present_slot(display).format.load(Ordering::Acquire) == f);
    let switching = !shown
        && fmt.is_some()
        && OUTPUTS
            .lock()
            .crtcs
            .get(k)
            .is_some_and(|c| Some(c.format) == fmt);
    if !(native_present_ready(display) && shown || switching)
        || primary.as_ref().is_some_and(|f| !fits(f))
        || overlays.iter().flatten().any(|f| !fits(f))
        || (primary.is_none() && overlays.iter().all(Option::is_none))
    {
        complete_flip(display, ticket, None);
        return false;
    }
    let slot = present_slot(display);
    {
        let mut next = slot.next.lock();
        // Serialize admission with gate_presenters' drain. A caller that
        // passed the first check just before suspend must not leave an old
        // frame in the mailbox to be shown after resume.
        if PRESENT_GATED.load(Ordering::Acquire) {
            drop(next);
            complete_flip(display, ticket, None);
            return true;
        }
        let frame = Frame {
            primary,
            overlays,
            ticket,
            queued_ns: narf_time::wall::monotonic_ns(),
            damage,
            immediate,
        };
        // A replaced frame's event completes with the frame replacing it
        // (and its pins go: that commit's framebuffers never show).
        *next = Some(match next.take() {
            Some(old) => old.merged(frame),
            None => frame,
        });
    }
    // A frame of a commit that also changed the planes waits for the
    // display monitor's seamless update (`kick_presenters` drains it).
    if shown && !planes_pending(display) && !slot.presenting.swap(true, Ordering::AcqRel) {
        spawn_presenter(display);
    }
    true
}

/// How long a frame waits for its commit's plane update before it is
/// presented on the planes shown (or completed): the display monitor
/// normally applies it within a frame or two.
const PLANES_WAIT_NS: u64 = 2_000_000_000;

/// Drain frames that waited for a relight (`present_frame`): each display's
/// presenter shows them in its new format, or completes them.
fn kick_presenters() {
    for display in 0..PRESENT.len() as u8 {
        let slot = present_slot(display);
        if slot.next.lock().is_some() && !slot.presenting.swap(true, Ordering::AcqRel) {
            spawn_presenter(display);
        }
    }
}

/// Out of line and boxed: spawning the presenter's 13 KiB future by value
/// put it on the frame of every caller (the DRM flip path among them).
#[inline(never)]
fn spawn_presenter(display: u8) {
    crate::domain::spawn(alloc::boxed::Box::pin(presenter(display)));
}

async fn presenter(display: u8) {
    use core::fmt::Write;
    let slot = present_slot(display);
    loop {
        let Some(frame) = slot.next.lock().take() else {
            slot.presenting.store(false, Ordering::Release);
            // A frame queued between the take and the store found the flag
            // still set and spawned nothing: keep draining.
            if slot.next.lock().is_some() && !slot.presenting.swap(true, Ordering::AcqRel) {
                continue;
            }
            return;
        };
        if PRESENT_GATED.load(Ordering::Acquire) {
            complete_flip(display, frame.ticket, None);
            continue;
        }
        if !slot.native.load(Ordering::Acquire) {
            complete_flip(display, frame.ticket, None);
            continue;
        }
        // Its commit's planes are not shown yet: back into the mailbox
        // until the display monitor's update kicks the presenter again.
        let waited = narf_time::wall::monotonic_ns().saturating_sub(frame.queued_ns);
        if planes_pending(display) && waited < PLANES_WAIT_NS {
            {
                let mut next = slot.next.lock();
                if PRESENT_GATED.load(Ordering::Acquire) {
                    drop(next);
                    complete_flip(display, frame.ticket, None);
                    continue;
                }
                *next = Some(match next.take() {
                    Some(newer) => frame.merged(newer),
                    None => frame,
                });
            }
            // The update may have landed meanwhile; its kick found the
            // presenter still running. A swap, so that the look below sees
            // that update when the kick came from another CPU.
            slot.presenting.swap(false, Ordering::AcqRel);
            if !planes_pending(display) && !slot.presenting.swap(true, Ordering::AcqRel) {
                continue;
            }
            return;
        }
        // amdgpu_dm_commit_planes: the GPU's writes to a framebuffer scanned
        // out in place land before its flip (its WRITE fences, 5 s).
        wait_scanout_writes(&frame).await;
        let result = {
            let mut owner = OWNER.lock().await;
            // Held off for a suspend (`gate_presenters`) since it was
            // queued: dropped with its commit, its event completing.
            if PRESENT_GATED.load(Ordering::Acquire) {
                complete_flip(display, frame.ticket, None);
                continue;
            }
            // A relight in another format since the frame was queued.
            if frame
                .primary
                .as_ref()
                .is_some_and(|f| slot.format.load(Ordering::Acquire) != f.format)
            {
                complete_flip(display, frame.ticket, None);
                continue;
            }
            match owner.as_mut() {
                // SAFETY: the owner lock serializes display writers; the
                // frame's dumb buffers stay valid under DRM's buffer rules,
                // its GEM buffers under their pins.
                Some(boot) => match unsafe { present_native(boot, display, &frame).await } {
                    // The vblank the flip latched in, as DRM counts it.
                    Ok(Some((before, after))) => {
                        let latched = read_vblank(boot, display);
                        follow_flip(before, after).await;
                        Ok(latched)
                    }
                    // Nothing this lighting shows: complete in place.
                    Ok(None) => Ok(None),
                    // Refused before any register changed (a client
                    // framebuffer the plane cannot fetch): the display still
                    // scans out what it showed.
                    Err(_)
                        if crtc_pipe(display)
                            .is_some_and(|p| boot.display_fetched_addresses(p).is_some()) =>
                    {
                        Ok(None)
                    }
                    Err(e) => Err(e),
                },
                None => Err(crate::amdgpu_dcn401_otg::Error::Busy),
            }
        };
        match result {
            Ok(latched) => complete_flip(display, frame.ticket, latched),
            Err(e) => {
                complete_flip(display, frame.ticket, None);
                // A failed flip quarantines the pipe; later frames use the
                // fallback copy, which a stopped pipe simply does not show.
                slot.native.store(false, Ordering::Release);
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 native present on display {display} disabled: {e:?}"
                );
            }
        }
    }
}

/// GPU writes still landing in a frame's client framebuffers: wait (up to
/// amdgpu_dm_commit_planes' 5 s, polling) for each pinned buffer's WRITE
/// fences, as dma_resv_wait_timeout(DMA_RESV_USAGE_WRITE) does before the
/// flip. A timed-out wait flips anyway, as Linux does after its error.
async fn wait_scanout_writes(frame: &Frame) {
    let deadline = narf_time::Deadline::after_ms(5_000);
    let planes = frame.primary.iter().chain(frame.overlays.iter().flatten());
    for pin in planes.filter_map(|f| f.bo.as_ref()) {
        let resv = &pin.object().dma_buf().resv;
        while !resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Write)
            .is_empty()
            && !deadline.expired()
            && !PRESENT_GATED.load(Ordering::Acquire)
        {
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
}

/// Show each plane of `frame` on display `display`'s live scanout (on its
/// head pipe), then flip those planes together: a pinned GEM framebuffer
/// in place (no copy, its pin kept until a later flip latches past it), a
/// dumb one copied into the plane's back buffer first. Returns the
/// published front's CPU view before and after (none for a client
/// framebuffer, which has none), or None when the frame updates no plane
/// the display shows.
/// # Safety
/// The caller holds the owner lock; `frame` names mapped dumb buffers or
/// pinned GEM buffers.
async unsafe fn present_native(
    boot: &mut boot::ColdBoot,
    display: u8,
    frame: &Frame,
) -> Result<Option<(Option<GenericFb>, Option<GenericFb>)>, crate::amdgpu_dcn401_otg::Error> {
    // A previous presenter may have been cancelled while draining the old
    // front after a successful flip. Finish that barrier before reusing it.
    crate::scanout_access::wait_retired().await;
    let pipe = crtc_pipe(display).ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    let shown = *present_slot(display).shown.lock();
    let mut sources = [None; 1 + crate::amdgpu_dcn401_otg::MAX_OVERLAYS];
    let mut pins = Vec::new();
    // A frame of another tiling than the plane shows waits for the relight
    // that switches it, as one of another format does.
    let surface_of = |g: Option<boot::PlaneGeometry>| {
        g.map_or(crate::amdgpu_dcn401_otg::PlaneSurface::LINEAR, |g| {
            g.surface
        })
    };
    // Taken for the present: a failed copy or flip leaves the primary's
    // staged buffers unknown.
    let epoch = crate::amdgpu_dcn401_otg::surface_epoch();
    let mut damage = core::mem::take(&mut *present_slot(display).damage.lock());
    // The primary's tracked source and the staged buffer it is copied into.
    let mut primary = None;
    if let Some(f) = &frame.primary {
        let g = shown.planes.primary;
        if f.tiling() == Some(surface_of(g).tiling) {
            let back = boot.display_back_framebuffer(pipe).ok().map(|b| b.addr);
            let source = damage_source(f, g);
            let rows = back
                .filter(|_| source.is_some())
                .map(|b| damage.plan(source, frame.damage.as_ref(), b, epoch));
            // SAFETY: the caller's obligations.
            sources[0] = unsafe { place_plane(boot, pipe, pipe, f, g, rows) }.await?;
            if let Some(placed) = sources[0] {
                let written = back.filter(|_| placed == crate::amdgpu_dcn401_otg::FlipSource::Back);
                primary = Some((source, written));
            }
        }
    }
    for (k, f) in frame.overlays.iter().enumerate() {
        let (Some(f), Some(o), Some(q)) = (f, shown.planes.overlays[k], shown.overlay_pipes[k])
        else {
            continue;
        };
        // An overlay shown in another format waits for its relight.
        if Some(o.format) != SurfaceFormat::from_fourcc(f.format)
            || f.tiling() != Some(o.geometry.surface.tiling)
        {
            continue;
        }
        // SAFETY: the caller's obligations.
        sources[k + 1] = unsafe { place_plane(boot, pipe, q, f, Some(o.geometry), None) }.await?;
    }
    for (source, f) in sources
        .iter()
        .zip(core::iter::once(&frame.primary).chain(frame.overlays.iter()))
    {
        if let (Some(crate::amdgpu_dcn401_otg::FlipSource::External(_)), Some(f)) = (source, f) {
            pins.extend(f.bo.clone());
        }
    }
    if sources.iter().all(Option::is_none) {
        *present_slot(display).damage.lock() = damage;
        return Ok(None);
    }
    let before = boot.display_scanout_framebuffer(pipe).ok();
    // The client framebuffers are held by the slot before the flip programs
    // their addresses: a flip that fails after programming one may leave a
    // HUBP fetching it, and amdgpu_dm_plane_helper_cleanup_fb only unpins
    // the old state's framebuffers once the new state is shown. Only a
    // successful flip's latch retires pins.
    present_slot(display).pins.lock().extend(pins);
    let immediate = immediate_flip(
        frame.immediate,
        shown.overlay_pipes.iter().any(Option::is_some),
    );
    // SAFETY: the back buffers hold the complete frame; no other writer
    // touches them until the next flip (the owner lock is held); the client
    // framebuffers stay pinned (the slot's) until retired.
    unsafe { boot.flip_display_sources(pipe, sources, immediate).await }?;
    if let Some((source, written)) = primary {
        damage.presented(source, frame.damage.as_ref(), written, epoch);
    }
    *present_slot(display).damage.lock() = damage;
    retire_scanout_pins(boot, display);
    Ok(Some((before, boot.display_scanout_framebuffer(pipe).ok())))
}

/// Whether `present_native` flips a frame immediately: an async commit's
/// (amdgpu_dm's flip_immediate) on a display that shows its primary alone.
/// Its flips are DC fast updates (addresses, and pitches when a client
/// framebuffer's differ: plane_size, a medium update that keeps
/// flip_immediate); the plane changes that need a full update wait for
/// the display monitor's relight before the frame comes here. With
/// overlays on MPC bottom pipes, DCN20's immediate flips synchronize
/// through a GSL group (dcn20_pipe_control_lock,
/// dcn20_setup_gsl_group_as_lock), which this presenter does not program:
/// those flip at VUPDATE. An ODM pair's slices flip immediately together,
/// as DC's (no bottom pipe, no GSL group).
fn immediate_flip(requested: bool, overlays_shown: bool) -> bool {
    requested && !overlays_shown
}

/// The dumb buffer a linear copy of primary `f` (shown with geometry `g`)
/// reads, for damage tracking: None for a GEM framebuffer or a whole-
/// framebuffer (tiled or 4:2:0) copy.
fn damage_source(
    f: &PlaneFrame,
    g: Option<boot::PlaneGeometry>,
) -> Option<crate::amdgpu_present_damage::Source> {
    let format = SurfaceFormat::from_fourcc(f.format)?;
    if f.bo.is_some() || g.is_some_and(|g| g.whole_framebuffer(format)) {
        return None;
    }
    let (sx, sy) = g.map_or((0, 0), |g| (g.src_x, g.src_y));
    Some(crate::amdgpu_present_damage::Source {
        phys: f.phys,
        pitch: f.pitch,
        width: f.width,
        height: f.height,
        offset: u64::from(sy) * u64::from(f.pitch) + u64::from(sx * format.bytes_per_pixel()),
    })
}

/// What plane `plane_pipe` of display `display` (shown with geometry `g`;
/// none: the full-frame primary) flips to for framebuffer `f`: a pinned
/// GEM framebuffer in place, as DC fetches a framebuffer, from the
/// framebuffer's start, the plane's surface being the whole framebuffer
/// (a client plane's always is, whatever its layout: SPL's viewport places
/// the rectangle), or from the source rectangle's origin while a plane
/// still staged as that rectangle (a linear RGB dumb one) waits for the
/// plane update that restages it; a dumb
/// framebuffer copied into the back buffer (`copy_plane`). None when a
/// GEM framebuffer cannot be fetched there (another size than the whole-
/// framebuffer surface, or a misaligned start), which keeps the plane's
/// content.
/// # Safety
/// As for `present_native`.
async unsafe fn place_plane(
    boot: &mut boot::ColdBoot,
    display: u8,
    plane_pipe: u8,
    f: &PlaneFrame,
    g: Option<boot::PlaneGeometry>,
    rows: Option<core::ops::Range<u32>>,
) -> Result<Option<crate::amdgpu_dcn401_otg::FlipSource>, crate::amdgpu_dcn401_otg::Error> {
    use crate::amdgpu_dcn401_otg::FlipSource;
    if f.bo.is_none() {
        // SAFETY: the caller's obligations.
        unsafe { copy_plane(boot, display, plane_pipe, f, g, rows) }.await?;
        return Ok(Some(FlipSource::Back));
    }
    let format =
        SurfaceFormat::from_fourcc(f.format).ok_or(crate::amdgpu_dcn401_otg::Error::Invalid)?;
    Ok(external_source(f, format, g).map(FlipSource::External))
}

/// Copy framebuffer `f` into the back buffer of display `display`'s plane
/// on `plane_pipe`, shown with geometry `g` (none: the full-frame
/// primary): a linear RGB plane's source rectangle (its surface is the
/// rectangle's size) row by row; a tiled or 4:2:0 plane's whole
/// framebuffer (its surface is the framebuffer) block row by block row.
/// A linear copy writes only the framebuffer rows `rows` names (None: all).
/// # Safety
/// As for `present_native`.
async unsafe fn copy_plane(
    boot: &mut boot::ColdBoot,
    display: u8,
    plane_pipe: u8,
    f: &PlaneFrame,
    g: Option<boot::PlaneGeometry>,
    rows: Option<core::ops::Range<u32>>,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let format =
        SurfaceFormat::from_fourcc(f.format).ok_or(crate::amdgpu_dcn401_otg::Error::Invalid)?;
    if let Some(g) = g.filter(|g| g.whole_framebuffer(format)) {
        // SAFETY: the caller's obligations.
        return unsafe { copy_whole_plane(boot, display, plane_pipe, f, format, g) }.await;
    }
    let (sx, sy) = g.map_or((0, 0), |g| (g.src_x, g.src_y));
    let back = boot.display_back_framebuffer(plane_pipe)?;
    let cpp = u32::from(back.bpp / 8);
    let width = f.width.saturating_sub(sx).min(back.width);
    // The row's pixels as packed 32-bit words; an odd RGB565 row ends in a
    // half word, read alone so the copy never reads past the row.
    let bytes = (width * cpp) as usize;
    let mut row = alloc::vec![0u32; bytes.div_ceil(4)];
    // Framebuffer rows from the source rectangle's top are back-buffer rows.
    let (first, end) = rows.map_or((0, u32::MAX), |r| {
        (r.start.saturating_sub(sy), r.end.saturating_sub(sy))
    });
    for y in first..end.min(f.height.saturating_sub(sy).min(back.height)) {
        let at = f.phys + u64::from(sy + y) * u64::from(f.pitch) + u64::from(sx * cpp);
        // SAFETY: a kernel-mapped dumb buffer row of at least `bytes` bytes
        // past the origin (pitch >= width * bytes per pixel was checked when
        // queued, and the rectangle lies within the framebuffer).
        unsafe {
            let src = narf_memory::PhysAddr::new(at).kernel_ptr::<u8>();
            core::ptr::copy_nonoverlapping(src, row.as_mut_ptr().cast::<u8>(), bytes);
        }
        // SAFETY: serialized retained owner; caller excludes writers.
        unsafe {
            if plane_pipe == display {
                boot.upload_display_back(display, 0, y, &row)
            } else {
                boot.upload_display_plane_back(display, plane_pipe, 0, y, &row)
            }
        }?;
        if y % 64 == 63 {
            narf_scheduler::yield_now().await;
        }
    }
    Ok(())
}

/// `copy_plane` for a tiled or 4:2:0 plane: each plane of the framebuffer
/// (luma, then a 4:2:0 framebuffer's chroma) block row by block row into
/// the surface's layout (`SurfaceRequest::bytes`). A block row of
/// `pitch` bytes holds `pitch / block pitch` whole swizzle blocks, so the
/// first surface-pitch bytes of each of the framebuffer's block rows are
/// the blocks the surface holds (its pitch is the framebuffer's minimum,
/// which amdgpu_display_verify_sizes keeps the framebuffer's pitch above).
/// # Safety
/// As for `present_native`.
async unsafe fn copy_whole_plane(
    boot: &mut boot::ColdBoot,
    display: u8,
    plane_pipe: u8,
    f: &PlaneFrame,
    format: SurfaceFormat,
    g: boot::PlaneGeometry,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    use crate::amdgpu_dcn401_otg::Error;
    let (width, height) = g.fb_size;
    if (f.width, f.height) != (width, height) {
        return Err(Error::Invalid);
    }
    let layout = crate::amdgpu_dcn401_otg::SurfaceRequest {
        pipe: plane_pipe,
        width,
        height,
        format,
        odm: crate::amdgpu_dcn401_otg::SplitPipes::NONE,
        mpc: crate::amdgpu_dcn401_otg::SplitPipes::NONE,
        plane: None,
        surface: g.surface,
    }
    .bytes();
    let swizzle = g.surface.tiling.swizzle;
    // (surface offset, surface pitch, framebuffer offset and pitch, bytes
    // per element, rows): the luma plane, then the chroma's at half height
    // (amdgpu_display_verify_plane's truncated plane height).
    let mut planes = alloc::vec![(
        0u64,
        layout.pitch_bytes,
        f.offsets[0],
        f.pitch,
        format.bytes_per_pixel(),
        height
    )];
    if let Some((offset, pitch)) = layout.chroma {
        planes.push((
            offset,
            pitch,
            f.offsets[1],
            f.chroma_pitch,
            format.chroma_bytes_per_pixel(),
            height / 2,
        ));
    }
    let mut chunk = alloc::vec::Vec::new();
    let mut copied = 0u32;
    for (at, pitch, from, fb_pitch, cpp, rows) in planes {
        let (_, block_height) = swizzle.block(cpp);
        if fb_pitch < pitch {
            return Err(Error::Invalid);
        }
        let bytes = (pitch * block_height) as usize;
        chunk.resize(bytes / 4, 0u32);
        for j in 0..rows.div_ceil(block_height) {
            let src = f.phys
                + u64::from(from)
                + u64::from(j) * u64::from(fb_pitch) * u64::from(block_height);
            // SAFETY: a kernel-mapped dumb buffer: ADDFB2's
            // amdgpu_display_verify_sizes holds every block row of each
            // plane within the BO.
            unsafe {
                let p = narf_memory::PhysAddr::new(src).kernel_ptr::<u8>();
                core::ptr::copy_nonoverlapping(p, chunk.as_mut_ptr().cast::<u8>(), bytes);
            }
            let to = at + u64::from(j) * bytes as u64;
            // SAFETY: serialized retained owner; caller excludes writers.
            unsafe { boot.upload_display_plane_back_bytes(display, plane_pipe, to, &chunk) }?;
            copied += 1;
            if copied % 16 == 0 {
                narf_scheduler::yield_now().await;
            }
        }
    }
    Ok(())
}

/// Show a premultiplied ARGB8888 cursor (at most 64x64) on a live pipe.
/// # Safety
/// Exclude firmware/FAMS and concurrent display/HDP writers.
pub async unsafe fn set_display_cursor(
    pipe: u8,
    image: (u32, u32, &[u32]),
    position: (i32, i32),
) -> Result<crate::amdgpu_dcn401_otg::CursorApplied, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes external writers.
    unsafe { boot.set_display_cursor_async(pipe, image, position) }.await
}

/// Move the live cursor without waiting: a pointer pump must never block on
/// a modeset or flip in progress, so a busy owner simply skips this move.
/// # Safety
/// As for `set_display_cursor`.
pub unsafe fn try_move_display_cursor(
    pipe: u8,
    position: (i32, i32),
) -> Option<Result<crate::amdgpu_dcn401_otg::CursorApplied, crate::amdgpu_dcn401_otg::Error>> {
    let mut owner = OWNER.try_lock()?;
    let boot = owner.as_mut()?;
    // SAFETY: serialized retained owner; caller excludes external writers.
    Some(unsafe { boot.move_display_cursor(pipe, position) })
}

// ── DRM cursor planes ────────────────────────────────────────────────
//
// A DRM commit of display k's cursor plane (amdgpu_dm_commit_cursors /
// handle_cursor_update) sets what its head pipe's hardware cursor shows;
// a task converges the hardware to it under OWNER, as do monitor passes (after a
// relight, as amdgpu_dm programs the cursor after the planes). It is a FAST
// update: the cursor's attributes and position on every pipe of the
// stream, nothing relit. While DRM drives a display's cursor the console's
// pointer stays off it; on lastclose (`restore_displays`) DRM's cursor goes
// off and the console's pointer is uploaded again.

/// A DRM cursor plane's framebuffer as the hardware cursor shows it: its
/// premultiplied ARGB8888 rows (at most 64x64), copied out of the BO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

/// What a DRM cursor plane shows: an image already read (a dumb buffer's),
/// or a pinned GEM framebuffer's rows (`GemCursor`).
#[derive(Debug)]
pub enum CursorContent {
    Image(CursorImage),
    Gem(GemCursor),
}

// NARF's DCN30 and DCN401 cursor workers (https://github.com/hodgesds/narf,
// drivers/gpu/src/amdgpu_navi{22,48}_platform.rs at cf4190e6f4) share this
// handoff. The pixel vector and its Arc must both be ready before taking
// the cursor lock. A driver over its slab quota cannot grow in atomic context.
pub(crate) enum CursorUpdate {
    Image(Option<Arc<CursorImage>>),
    Gem(GemCursor),
}

impl CursorUpdate {
    pub(crate) fn prepare(
        content: Option<CursorContent>,
        previous: impl FnOnce() -> Option<Arc<CursorImage>>,
    ) -> Self {
        match content {
            Some(CursorContent::Gem(gem)) => Self::Gem(gem),
            Some(CursorContent::Image(image)) => Self::Image(image.share(previous())),
            None => Self::Image(None),
        }
    }
}

impl CursorImage {
    // Compare the pixels after releasing the lock. An unchanged pointer
    // image can reuse its allocation even under quota pressure.
    fn share(self, previous: Option<Arc<Self>>) -> Option<Arc<Self>> {
        if previous.as_deref() == Some(&self) {
            return previous;
        }
        Arc::try_new(self).ok()
    }
}

/// Swap only a changed image. Drop the old (or duplicate) reference after
/// unlocking. An unreadable or unallocatable cursor is hidden.
pub(crate) fn exchange_cursor_image(
    current: &mut Option<Arc<CursorImage>>,
    incoming: &mut Option<Arc<CursorImage>>,
) -> bool {
    match (&*current, &*incoming) {
        (Some(old), Some(new)) if Arc::ptr_eq(old, new) => return false,
        (None, None) => return false,
        _ => {}
    }
    core::mem::swap(current, incoming);
    true
}

/// A GEM cursor framebuffer: the pin prepare_fb took on its buffer, its
/// rows' offset and pitch and its size. The cursor task waits for the
/// buffer's WRITE fences (the plane-state fence
/// drm_gem_plane_helper_prepare_fb takes, which
/// drm_atomic_helper_wait_for_fences waits for before the commit
/// programs the cursor), then copies the rows for the hardware cursor.
#[derive(Clone, Debug)]
pub struct GemCursor {
    pub pin: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>,
    pub offset: u32,
    pub pitch: u32,
    pub width: u32,
    pub height: u32,
}
impl GemCursor {
    /// The rows as premultiplied ARGB8888 pixels.
    pub(crate) fn read(&self, previous: Option<Arc<CursorImage>>) -> Option<Arc<CursorImage>> {
        // DCN30 has the larger of the two cursor sizes. The plane already
        // checked its own limit. Keep row scratch off the domain heap.
        const MAX: u32 = crate::amdgpu_dcn30_cursor::CURSOR_MAX;
        if !(1..=MAX).contains(&self.width) || !(1..=MAX).contains(&self.height) {
            return None;
        }
        let mut scratch = [0u8; MAX as usize * 4];
        let line = &mut scratch[..self.width as usize * 4];
        let mut pixels = Vec::new();
        pixels
            .try_reserve_exact((self.width * self.height) as usize)
            .ok()?;
        for y in 0..self.height {
            let at = u64::from(self.offset) + u64::from(y) * u64::from(self.pitch);
            self.pin.placement().read_bytes(at, line)?;
            pixels.extend(
                line.chunks_exact(4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            );
        }
        CursorImage {
            width: self.width,
            height: self.height,
            pixels,
        }
        .share(previous)
    }
    /// The same commit's content: the same pin.
    pub(crate) fn same(&self, other: &Self) -> bool {
        narf_lib::tcb_arena::TcbArc::ptr_eq(&self.pin, &other.pin)
    }
}
/// How long the cursor task waits for a GEM cursor's writes before it
/// copies the rows anyway (Linux waits without a bound; NARF bounds it at
/// the GFX job timeout, as a hung writer would be reset by then).
pub(crate) const CURSOR_FENCE_WAIT_MS: u64 = 10_000;

/// One display's DRM cursor plane as last committed.
struct DrmCursor {
    /// The image it shows; None while the plane is off.
    image: Option<Arc<CursorImage>>,
    /// A committed GEM cursor (and its position) whose writes are still
    /// awaited: the image and position it brings replace these once read.
    pending: Option<(GemCursor, (i32, i32))>,
    /// The image is not uploaded yet.
    upload: bool,
    /// CRTC_X/Y: the image's top-left on the CRTC (negative moves into the
    /// hotspot, amdgpu_dm_plane_get_cursor_position).
    position: (i32, i32),
    /// A commit the hardware has not converged to; a task converges it.
    dirty: bool,
    running: bool,
}
impl DrmCursor {
    const OFF: Self = Self {
        image: None,
        pending: None,
        upload: false,
        position: (0, 0),
        dirty: false,
        running: false,
    };
    fn drained(&self) -> bool {
        !self.running && self.pending.is_none()
    }
}
static DRM_CURSORS: [narf_lib::sync::IrqSafeSpinLock<DrmCursor>; 4] =
    [const { narf_lib::sync::IrqSafeSpinLock::new(DrmCursor::OFF) }; 4];
fn gate_cursor(slot: &narf_lib::sync::IrqSafeSpinLock<DrmCursor>) {
    // A pending commit was never shown; keep the previous CPU image for
    // replay, but let eviction move the pending framebuffer too. A task's
    // clone stays pinned until the gated task drains.
    let pending = slot.lock().pending.take();
    drop(pending);
}
/// Displays (by bit) whose cursor DRM drives: the console's stays off them.
static DRM_CURSOR_OWNED: AtomicU8 = AtomicU8::new(0);
/// Displays whose cursor DRM let go of: the console uploads its pointer
/// again rather than moving DRM's image.
static CONSOLE_CURSOR_STALE: AtomicU8 = AtomicU8::new(0);
/// A position no pipe shows: the hardware cursor off
/// (amdgpu_dm_plane_get_cursor_position's position.enable false).
const CURSOR_OFF: (i32, i32) = (
    -(crate::amdgpu_dcn401_otg::CURSOR_MAX as i32),
    -(crate::amdgpu_dcn401_otg::CURSOR_MAX as i32),
);

/// Commit display `display`'s DRM cursor plane: `image` shown at
/// `position`, or off (None). Never waits: the hardware converges in a
/// task. False for a display there is none of.
pub fn request_display_cursor(
    display: u8,
    image: Option<CursorImage>,
    position: (i32, i32),
) -> bool {
    request_display_cursor_content(display, image.map(CursorContent::Image), position)
}
/// `request_display_cursor` with the plane's content: an image, or a GEM
/// framebuffer whose image and position the cursor task takes once the
/// buffer's writes landed (the display keeps showing the previous cursor
/// until then, as Linux's commit waits for the plane's fence before it
/// programs any of it).
pub fn request_display_cursor_content(
    display: u8,
    content: Option<CursorContent>,
    position: (i32, i32),
) -> bool {
    let Some(slot) = DRM_CURSORS.get(usize::from(display)) else {
        return false;
    };
    let update = CursorUpdate::prepare(content, || slot.lock().image.clone());
    let (spawn, old_pending, retired) = {
        let mut c = slot.lock();
        // Pair admission with gate_presenters' pending-pin drain.
        if PRESENT_GATED.load(Ordering::Acquire) {
            return true;
        }
        DRM_CURSOR_OWNED.fetch_or(1 << display, Ordering::AcqRel);
        CONSOLE_CURSOR_STALE.fetch_and(!(1 << display), Ordering::AcqRel);
        let old_pending = c.pending.take();
        let retired = match update {
            CursorUpdate::Gem(gem) => {
                c.pending = Some((gem, position));
                None
            }
            CursorUpdate::Image(mut image) => {
                if exchange_cursor_image(&mut c.image, &mut image) {
                    c.upload = c.image.is_some();
                }
                c.position = position;
                image
            }
        };
        c.dirty = true;
        (
            !core::mem::replace(&mut c.running, true),
            old_pending,
            retired,
        )
    };
    drop((old_pending, retired));
    if spawn {
        crate::domain::spawn(drm_cursor_task(display));
    }
    true
}

/// Lastclose: DRM's cursors go off and the console's pointer returns.
fn release_drm_cursors() {
    let owned = DRM_CURSOR_OWNED.swap(0, Ordering::AcqRel);
    for display in (0..DRM_CURSORS.len() as u8).filter(|d| owned & (1 << d) != 0) {
        let (spawn, pending, image) = {
            let mut c = DRM_CURSORS[usize::from(display)].lock();
            let image = c.image.take();
            c.upload = false;
            c.dirty = true;
            let pending = c.pending.take();
            (!core::mem::replace(&mut c.running, true), pending, image)
        };
        drop((pending, image));
        if spawn {
            crate::domain::spawn(drm_cursor_task(display));
        }
    }
}

/// Replay the last shown CPU image after a refused suspend or a fresh
/// display owner. Pending GEM commits were dropped while gated.
fn kick_drm_cursors() {
    let owned = DRM_CURSOR_OWNED.load(Ordering::Acquire);
    for display in (0..DRM_CURSORS.len() as u8).filter(|d| owned & (1 << d) != 0) {
        let spawn = {
            let mut c = DRM_CURSORS[usize::from(display)].lock();
            c.upload |= c.image.is_some();
            c.dirty = true;
            !core::mem::replace(&mut c.running, true)
        };
        if spawn {
            crate::domain::spawn(drm_cursor_task(display));
        }
    }
}

/// Whether DRM drives display `display`'s cursor.
fn drm_owns_cursor(display: u8) -> bool {
    DRM_CURSOR_OWNED.load(Ordering::Acquire) & (1u8 << (display & 7)) != 0
}

async fn drm_cursor_task(display: u8) {
    let slot = &DRM_CURSORS[usize::from(display)];
    loop {
        let pending = {
            let mut c = slot.lock();
            if PRESENT_GATED.load(Ordering::Acquire) || !c.dirty {
                c.running = false;
                return;
            }
            c.dirty = false;
            c.pending.clone()
        };
        // A GEM cursor: its writes land first (the commit's fence wait),
        // then its rows become the image, unless a newer commit replaced it
        // meanwhile (which set `dirty` again).
        if let Some((gem, position)) = pending {
            let deadline = narf_time::Deadline::after_ms(CURSOR_FENCE_WAIT_MS);
            let resv = &gem.pin.object().dma_buf().resv;
            while !resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Write)
                .is_empty()
                && !deadline.expired()
                && !PRESENT_GATED.load(Ordering::Acquire)
            {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
            }
            if PRESENT_GATED.load(Ordering::Acquire) {
                continue;
            }
            let previous = slot.lock().image.clone();
            let mut image = gem.read(previous);
            let mut c = slot.lock();
            if c.pending.as_ref().is_some_and(|(p, _)| p.same(&gem)) {
                c.pending = None;
                if exchange_cursor_image(&mut c.image, &mut image) {
                    c.upload = c.image.is_some();
                }
                c.position = position;
            }
        }
        let mut owner = OWNER.lock().await;
        if PRESENT_GATED.load(Ordering::Acquire) {
            continue;
        }
        if let Some(boot) = owner.as_mut() {
            // SAFETY: serialized retained owner; the platform excludes
            // other display writers while OWNER is held.
            unsafe { converge_drm_cursor(boot, display) }.await;
        }
    }
}

/// Every display whose cursor DRM drives, after a monitor pass (a relight
/// starts its pipes without a cursor).
/// # Safety
/// As for `converge_drm_cursor`.
async unsafe fn converge_drm_cursors(boot: &mut boot::ColdBoot) {
    let owned = DRM_CURSOR_OWNED.load(Ordering::Acquire);
    for display in (0..DRM_CURSORS.len() as u8).filter(|d| owned & (1 << d) != 0) {
        // SAFETY: forwarded.
        unsafe { converge_drm_cursor(boot, display) }.await;
    }
}

/// What display `display`'s hardware cursor (its head pipe's) needs to
/// show its DRM cursor plane, and doing it: handle_cursor_update's
/// attributes (a new image, or none on the pipe) and position, or the
/// cursor off.
/// # Safety
/// Serialized retained owner; exclude other display writers.
async unsafe fn converge_drm_cursor(boot: &mut boot::ColdBoot, display: u8) {
    let slot = &DRM_CURSORS[usize::from(display)];
    let (image, upload, position) = {
        let mut c = slot.lock();
        let snapshot = (c.image.clone(), c.upload, c.position);
        c.upload = false;
        snapshot
    };
    let result = match crtc_pipe(display) {
        // SAFETY: the caller's obligations.
        Some(pipe) => {
            // SAFETY: the caller retains the owner across this cursor transaction.
            unsafe { converge_pipe_cursor(boot, pipe, image.as_deref(), upload, position) }.await
        }
        // A dark display: shown once it lights.
        None => Err(crate::amdgpu_dcn401_otg::Error::Busy),
    };
    if result.is_err() && upload {
        // Not shown (the pipe not scanning out yet): the next converge
        // uploads it.
        slot.lock().upload = true;
    }
    if !drm_owns_cursor(display) {
        CONSOLE_CURSOR_STALE.fetch_or(1 << display, Ordering::AcqRel);
    }
}

/// `converge_drm_cursor` on head pipe `pipe`.
/// # Safety
/// As for `converge_drm_cursor`.
async unsafe fn converge_pipe_cursor(
    boot: &mut boot::ColdBoot,
    pipe: u8,
    image: Option<&CursorImage>,
    upload: bool,
    position: (i32, i32),
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let current = boot
        .display_status(pipe)
        .ok()
        .flatten()
        .and_then(|s| s.cursor)
        .filter(|c| c.pipe == pipe);
    let size = image.map(|i| (i.width, i.height));
    // A failure quarantines the pipe in the owner; the cursor just stops.
    match drm_cursor_step(current, size, upload, position) {
        CursorStep::Keep => Ok(()),
        // SAFETY: the caller's obligations.
        CursorStep::Hide => unsafe { boot.move_display_cursor_async(pipe, CURSOR_OFF) }
            .await
            .map(drop),
        // SAFETY: as above.
        CursorStep::Move => unsafe { boot.move_display_cursor_async(pipe, position) }
            .await
            .map(drop),
        CursorStep::Upload => match image {
            Some(i) => {
                // SAFETY: as above.
                unsafe {
                    boot.set_display_cursor_async(pipe, (i.width, i.height, &i.pixels), position)
                }
                .await
                .map(drop)
            }
            None => Ok(()),
        },
    }
}

/// One step of a hardware cursor towards a DRM cursor plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CursorStep {
    Keep,
    Hide,
    Move,
    Upload,
}

/// The step from `current` (the pipe's programmed cursor) to a plane
/// showing an image of `size` (None: off) at `position`, `upload` when the
/// image is new: an image the pipe does not hold (none, another size, or a
/// new one) is uploaded with its position, the one it holds is moved, and
/// an off plane hides a visible cursor.
fn drm_cursor_step(
    current: Option<crate::amdgpu_dcn401_otg::CursorApplied>,
    size: Option<(u32, u32)>,
    upload: bool,
    position: (i32, i32),
) -> CursorStep {
    match (size, current) {
        (None, Some(c)) if c.visible => CursorStep::Hide,
        (None, _) => CursorStep::Keep,
        (Some(_), _) if upload => CursorStep::Upload,
        (Some(size), Some(c)) if (c.width, c.height) == size => {
            if (c.x, c.y) == position {
                CursorStep::Keep
            } else {
                CursorStep::Move
            }
        }
        (Some(_), _) => CursorStep::Upload,
    }
}

/// Highest HDMI output depth native modesets may pick (8, 10 or 12 bpc;
/// default 8 as DRM's max_requested_bpc). Other values are ignored.
pub fn set_max_bpc(bpc: u8) {
    crate::amdgpu_navi48_boot::set_max_bpc(bpc);
}

/// Let native modesets drive HDMI FRL when TMDS cannot carry a mode
/// (Linux's dcfeaturemask DC_FRL_MASK; off by default).
pub fn set_frl(enabled: bool) {
    crate::amdgpu_navi48_boot::set_frl(enabled);
}

/// Poll period of the native display monitor. DCN HPD/HPD-RX vectors (and
/// lost IH vectors) wake it early through the interrupt dispatcher: the
/// monitor arms each lightable port's HPD interrupt and acknowledges raised
/// ones on wake; the period remains the fallback.
const MONITOR_MS: u64 = 1000;
const FRL_MONITOR_MS: u64 = 200;

/// What one native display monitor pass did to an output (pipe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorStep {
    /// The DP link lost lock and was retrained; scanout resumed.
    Retrained(u8),
    /// HPD fell: the display's scanout was withdrawn and its modeset torn
    /// down; the others run on.
    Unplugged(u8),
    /// A DRM client switched the CRTC off: the display was torn down, its
    /// connector staying connected.
    Disabled(u8),
    /// The configuration was lit again (a new sink, a CRTC switched back on,
    /// another mode or output range): this many displays now run.
    Relit(u8),
    /// New sinks were lit beside the running displays, which stayed lit
    /// through a seamless clock change: this many displays were added.
    LitBeside(u8),
    /// After a display left, the remaining ones moved to the plans of the
    /// smaller configuration in place (clocks lowered after): this many.
    Replanned(u8),
    /// The display moved to DRM's new planes or plane format while it
    /// scanned out (DC's medium or full update, no relight).
    PlanesUpdated(u8),
    /// The MST link's DSC fairness search changes this display's stream:
    /// it was torn down for the modeset that lights it again beside the
    /// displays the change leaves running.
    Reconfigured(u8),
}

/// Record DRM's CRTC on/off request for display `display`. Level-triggered:
/// the display monitor converges the hardware to it on its next pass, so a
/// quick off/on pair does nothing.
pub fn request_display_active(display: u8, active: bool) {
    if let Some(c) = OUTPUTS.lock().crtcs.get_mut(usize::from(display)) {
        c.active = active;
    }
}

/// Record DRM's routing of CRTC `display` to the connector with KMS id
/// `connector` (None: no connector), as SETCRTC's connector list or an
/// atomic connector CRTC_ID sets it. Any encoder may drive any CRTC; a
/// connector moved here leaves its old CRTC. The monitor relights when a
/// running display's connector changes. False for an unknown connector.
pub fn request_display_route(display: u8, connector: Option<u32>) -> bool {
    let mut outputs = OUTPUTS.lock();
    let k = usize::from(display);
    if k >= crtc_count() {
        return false;
    }
    let target = match connector {
        Some(id) => match outputs.target_of_id(id) {
            Some(t) => Some(t),
            None => return false,
        },
        None => None,
    };
    if outputs.crtcs[k].route != target || !outputs.crtcs[k].explicit {
        outputs.route(k, target);
    }
    true
}

/// Record DRM's routing of the connector with KMS id `connector` to CRTC
/// `display` (None: detached from every CRTC).
pub fn request_connector_crtc(connector: u32, display: Option<u8>) -> bool {
    match display {
        Some(display) => request_display_route(display, Some(connector)),
        None => {
            let mut outputs = OUTPUTS.lock();
            let Some(target) = outputs.target_of_id(connector) else {
                return false;
            };
            if let Some(k) = outputs.crtc_of(target) {
                outputs.route(k, None);
            }
            true
        }
    }
}

/// Record DRM's CRTC CTM and GAMMA_LUT for display `display` (blob bytes
/// the bridge validated) as the color they program on DCN 4.0.1
/// (`color_program`). Not a modeset: the stream updater reprograms a live
/// scanout at once; a dark display takes it at its next scanout start.
pub fn request_crtc_color(display: u8, request: crate::amdgpu_native_kms::CrtcColorRequest) {
    let program = color_program(&request).map(Arc::new);
    {
        let mut outputs = OUTPUTS.lock();
        let Some(c) = outputs.crtcs.get_mut(usize::from(display)) else {
            return;
        };
        c.color = program;
    }
    kick_stream_updater();
}

/// amdgpu_dm_update_crtc_color_mgmt and amdgpu_dm_update_plane_color_mgmt
/// for a CRTC whose plane has no color of its own, on DCN 4.0.1:
/// - a 256-entry GAMMA_LUT is legacy gamma (__set_legacy_tf: sRGB-based
///   regamma) whose input the PRE_DEGAM sRGB ROM linearizes
///   (cm_is_degamma_srgb, map_crtc_degamma_to_dc_plane);
/// - a 4096-entry one that is not linear (__is_lut_linear) becomes the
///   distributed-points regamma of amdgpu_dm_set_atomic_regamma; a linear
///   one, like none, bypasses the OGAM;
/// - a CTM is the stream's gamut remap (__drm_ctm_to_dc_matrix).
///
/// None when everything is bypass.
fn color_program(
    request: &crate::amdgpu_native_kms::CrtcColorRequest,
) -> Option<crate::amdgpu_dcn401_otg::ColorProgram> {
    let program = crate::amdgpu_dcn401_otg::ColorProgram::from_crtc(
        request.ctm.as_deref(),
        request.gamma_lut.as_deref(),
    )?;
    (program != crate::amdgpu_dcn401_otg::ColorProgram::default()).then_some(program)
}

/// The connectors amdgpu_dm gives Colorspace and HDR_OUTPUT_METADATA: the
/// board's HDMI and DP ones and, as dm_dp_add_mst_connector attaches the
/// root's colorspace property and amdgpu_dm_connector_init_helper the HDR
/// metadata property, every MST end device's.
fn color_connector(target: Target) -> bool {
    matches!(target, Target::Board(_) | Target::Mst(..))
}

/// The connectors amdgpu_dm gives "max bpc" (8..16): every board connector
/// (amdgpu_dm_connector_init_helper) and every MST end device's
/// (dm_dp_add_mst_connector attaches the root's property).
fn max_bpc_connector(target: Target) -> bool {
    matches!(target, Target::Board(_) | Target::Mst(..))
}

/// Record DRM's "Colorspace" and HDR_OUTPUT_METADATA for connector
/// `request.connector`. A new Colorspace, or metadata appearing or
/// disappearing, relights the display driving it (the display monitor
/// compares them with what it lit, as amdgpu_dm makes them a modeset);
/// new metadata while HDR stays on goes to the running stream at once.
pub fn request_connector_color(request: crate::amdgpu_native_kms::ConnectorColorRequest) {
    let Some(index) = crate::amdgpu_navi48_kms::connector_index(request.connector) else {
        return;
    };
    {
        let mut outputs = OUTPUTS.lock();
        let Some(c) = outputs.connectors.iter_mut().find(|c| c.index == index) else {
            return;
        };
        c.colorspace = request.colorspace;
        c.hdr = request.hdr_output_metadata;
        if c.kind == ConnectorType::HdmiA {
            c.color_format = request.color_format;
        }
        // drm_hdmi_infoframe_set_hdr_metadata only notes an EOTF the
        // sink's HDR Static Metadata Data Block does not list.
        let metadata = c
            .hdr
            .as_deref()
            .and_then(|b| crate::amdgpu_hdr::HdrOutputMetadata::from_blob(b).ok());
        if let Some(m) = metadata {
            let sink = crate::amdgpu_hdr::hdr_sink_metadata(&c.edid).map_or(0, |s| s.eotf);
            let eotf = m.hdmi_metadata_type1.eotf;
            if !crate::amdgpu_hdr::eotf_supported_by_sink(eotf, sink) {
                let _ = core::fmt::Write::write_fmt(
                    &mut narf_console::Writer,
                    format_args!("amdgpu: navi48 connector {index}: unknown EOTF {eotf}\n"),
                );
            }
        }
    }
    kick_stream_updater();
}

/// Record DRM's "max bpc" for connector `connector` (a KMS id): the depth
/// cap of its next selection. A display it drives lights again with it
/// (the display monitor compares it with what it lit, as DRM makes a new
/// max_requested_bpc a modeset).
pub fn request_connector_max_bpc(connector: u32, bpc: u8) {
    let Some(index) = crate::amdgpu_navi48_kms::connector_index(connector) else {
        return;
    };
    if let Some(c) = OUTPUTS
        .lock()
        .connectors
        .iter_mut()
        .find(|c| c.index == index)
    {
        c.max_bpc = bpc;
    }
}

/// Display `k`'s connector's Colorspace and HDR metadata (Default and none
/// without a routed connector).
fn connector_color(
    outputs: &Outputs,
    k: usize,
) -> (u32, Option<crate::amdgpu_hdr::HdrOutputMetadata>) {
    outputs.crtcs[k]
        .route
        .and_then(|t| outputs.connector(t))
        .map_or((0, None), |c| {
            let hdr = c
                .hdr
                .as_deref()
                .and_then(|b| crate::amdgpu_hdr::HdrOutputMetadata::from_blob(b).ok());
            (c.colorspace, hdr)
        })
}

/// Whether connector `connector`'s lit stream can carry `colorspace` and,
/// with `hdr`, HDR packets: every lit transport (HDMI TMDS and FRL, DP
/// 8b/10b and 128b/132b, SST and MST) carries both. A dark connector
/// accepts both for its next lighting.
pub fn connector_color_supported(connector: u32, colorspace: u32, hdr: bool) -> bool {
    let Some(index) = crate::amdgpu_navi48_kms::connector_index(connector) else {
        return true;
    };
    let outputs = OUTPUTS.lock();
    let Some(k) = outputs
        .connectors
        .iter()
        .find(|c| c.index == index)
        .and_then(|c| outputs.crtc_of(c.target))
    else {
        return true;
    };
    let c = &outputs.crtcs[k];
    let (hdr_ok, colorimetry_ok) = if c.shown.is_some() {
        c.color_signals
    } else {
        (true, true)
    };
    (!hdr || hdr_ok) && (colorspace == 0 || colorimetry_ok)
}
static STREAM_UPDATER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STREAM_DIRTY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Run the stream updater (once at a time) to apply new non-modeset stream
/// state: CRTC color and HDR metadata.
/// Out of line: building the updater task passes its 19 KiB future through
/// this frame, which inlined into each KMS request (`request_crtc_color`,
/// `request_connector_color`, `request_vrr_enabled`) gave every one of them
/// a 20 KiB frame.
#[inline(never)]
fn kick_stream_updater() {
    if stream_request(&STREAM_DIRTY, &STREAM_UPDATER) {
        crate::domain::spawn(alloc::boxed::Box::pin(stream_updater()));
    }
}
/// Note new stream state; true when no updater runs and one must start.
fn stream_request(dirty: &AtomicBool, running: &AtomicBool) -> bool {
    dirty.store(true, Ordering::Release);
    !running.swap(true, Ordering::AcqRel)
}
/// End an updater pass; true when a request raced its end and this updater
/// goes on. Both sides swap `running`: whichever comes second sees what the
/// other wrote before its swap, on any two CPUs. With a plain store here the
/// updater could read `dirty` before a requester sees it stopped, and the
/// request would wait for the display monitor.
fn stream_pass_done(dirty: &AtomicBool, running: &AtomicBool) -> bool {
    running.swap(false, Ordering::AcqRel);
    dirty.load(Ordering::Acquire) && !running.swap(true, Ordering::AcqRel)
}
async fn stream_updater() {
    loop {
        // A swap: this pass sees what the request it clears recorded.
        STREAM_DIRTY.swap(false, Ordering::AcqRel);
        {
            let mut owner = OWNER.lock().await;
            if let Some(boot) = owner.as_mut() {
                // Boxed: inline, both converges' state sat in this task's
                // frame (24 KiB) on every DRM color or VRR request.
                crate::out_of_line::boxed!(converge_streams(boot)).await;
                crate::out_of_line::boxed!(converge_vrr(boot)).await;
            }
        }
        if !stream_pass_done(&STREAM_DIRTY, &STREAM_UPDATER) {
            return;
        }
    }
}

/// Bring every display's CRTC color to what DRM committed: recorded for a
/// dark display's next lighting (on whichever head pipe it acquires),
/// reprogrammed on a live one's head pipe (amdgpu_dm's non-modeset
/// update). A refused change is reported and retried by the display
/// monitor's next pass.
async fn converge_streams(boot: &mut boot::ColdBoot) {
    let wants: [Option<Arc<crate::amdgpu_dcn401_otg::ColorProgram>>; 4] = {
        let outputs = OUTPUTS.lock();
        core::array::from_fn(|k| outputs.crtcs[k].color.clone())
    };
    // New HDR metadata on a stream that already sends it: a stream update.
    // Entering or leaving HDR (or a new Colorspace) waits for the relight.
    let colors: [(u32, Option<crate::amdgpu_hdr::HdrOutputMetadata>); 4] = {
        let outputs = OUTPUTS.lock();
        core::array::from_fn(|k| connector_color(&outputs, k))
    };
    for m in boot.display_modesets().into_iter().flatten() {
        let k = usize::from(m.crtc);
        let (colorspace, Some(metadata)) = colors[k] else {
            continue;
        };
        if colorspace != m.selection.colorspace || m.selection.hdr.is_none() {
            continue;
        }
        let want = crate::amdgpu_navi48_boot::Selection {
            hdr: Some(metadata),
            ..m.selection
        }
        .hdr_packet();
        let Some(want) = want.filter(|w| boot.display_hdr(m.pipe) != Some(*w)) else {
            continue;
        };
        // SAFETY: OWNER is held; the platform excludes other display writers.
        if let Err(e) = unsafe { boot.set_display_hdr(m.pipe, want) }.await {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 display {k} HDR metadata not applied: {e:?}\n"),
            );
        }
    }
    for (k, want) in wants.iter().enumerate() {
        crate::amdgpu_navi48_boot::set_crtc_color(k as u8, want.clone());
    }
    for m in boot.display_modesets().into_iter().flatten() {
        let k = usize::from(m.crtc);
        let want = wants[k].clone();
        let have = boot.display_color(m.pipe);
        let same = match (&have, &want) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if same {
            continue;
        }
        // SAFETY: OWNER is held; the platform excludes other display writers.
        if let Err(e) = unsafe { boot.set_display_color(m.pipe, want) }.await {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 display {k} color not applied: {e:?}\n"),
            );
        }
    }
}

/// Record DRM's "VRR_ENABLED" for CRTC `display`. Like Linux, a request
/// for a sink or mode that cannot vary its refresh is accepted and the
/// display stays fixed. A running display is reprogrammed at once when the
/// owner is free (no modeset: only its timing's DRR changes), otherwise by
/// the display monitor's next pass.
pub fn request_vrr_enabled(display: u8, enabled: bool) {
    {
        let mut outputs = OUTPUTS.lock();
        let Some(c) = outputs.crtcs.get_mut(usize::from(display)) else {
            return;
        };
        c.vrr = enabled;
    }
    kick_stream_updater();
}

/// What DRR lit modeset `m` should run: its mode's totals
/// while DRM enabled VRR on its CRTC and the mode is VRR-supported.
fn wanted_drr(m: &Modeset, vrr: bool) -> Option<crate::amdgpu_freesync::Drr> {
    vrr.then(|| m.selection.drr()).flatten()
}

/// Each CRTC's DRM "VRR_ENABLED" while it is published active.
fn vrr_wants() -> [bool; 4] {
    let outputs = OUTPUTS.lock();
    core::array::from_fn(|k| outputs.crtcs[k].vrr && outputs.crtcs[k].published_active())
}

/// Whether a lit display should run DRR (`wanted_drr`).
fn drr_wanted(boot: &boot::ColdBoot) -> bool {
    let wants = vrr_wants();
    boot.display_modesets()
        .into_iter()
        .flatten()
        .any(|m| wanted_drr(&m, wants[usize::from(m.crtc)]).is_some())
}

static LFC_SERVICE: AtomicBool = AtomicBool::new(false);

/// VUPDATE wakes the idle owner after the independent source owner ACKed
/// its latch. A 500us deadline preserves FRAME_COUNT fallback without MSI.
/// Address-latch waits service their own frames under OWNER; missed/lost
/// observations reset BTR rather than synthesizing a frame from a vector.
fn kick_lfc_service() {
    if LFC_SERVICE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    crate::domain::spawn(async {
        let mut since = None;
        let mut lost = crate::amdgpu_navi48_dispatch::summary().display.lost;
        loop {
            match crate::amdgpu_navi48_dispatch::wait_display(
                crate::amdgpu_navi48_dispatch::VUPDATE,
                since,
                narf_time::Deadline::after_us(500),
            )
            .await
            {
                Ok(version) => since = Some(version),
                Err(crate::amdgpu_navi48_dispatch::WaitError::Timeout) => {}
                Err(_) => {
                    narf_time::SleepUntil::new(narf_time::Deadline::after_us(500).as_instant())
                        .await
                }
            }
            let mut owner = OWNER.lock().await;
            if PRESENT_GATED.load(Ordering::Acquire) {
                LFC_SERVICE.store(false, Ordering::Release);
                return;
            }
            let Some(boot) = owner.as_mut() else {
                LFC_SERVICE.store(false, Ordering::Release);
                return;
            };
            let now_lost = crate::amdgpu_navi48_dispatch::summary().display.lost;
            let reset = now_lost != lost;
            lost = now_lost;
            let mut enabled = false;
            for m in boot.display_modesets().into_iter().flatten() {
                let Ok(Some(status)) = boot.display_status(m.pipe) else {
                    continue;
                };
                if status.state != crate::amdgpu_dcn401_otg::State::ScanoutRunning(m.pipe)
                    || status.drr.is_none_or(|a| !a.lfc_enabled())
                {
                    continue;
                }
                // SAFETY: OWNER retains the admitted scanout and excludes writers;
                // only ScanoutRunning is serviced, never a cancelled transaction.
                match unsafe { boot.display_lfc_progress(m.pipe, reset) }.await {
                    Ok(()) => enabled = true,
                    Err(crate::amdgpu_dcn401_otg::Error::Busy) => {}
                    Err(e) => {
                        let _ = core::fmt::Write::write_fmt(
                            &mut narf_console::Writer,
                            format_args!("amdgpu: navi48 LFC frame service refused: {e:?}\n"),
                        );
                    }
                }
            }
            if !enabled {
                // Clearing while OWNER is held prevents a concurrent enable
                // from observing a worker which has already decided to exit.
                LFC_SERVICE.store(false, Ordering::Release);
                return;
            }
        }
    });
}

/// Bring every live scanout's DRR to what DRM asked (amdgpu_dm's
/// VRR_STATE_ACTIVE_VARIABLE or INACTIVE). Displays not scanning out are
/// left alone (their timing is fixed); a refused change is reported and
/// retried by the next pass.
async fn converge_vrr(boot: &mut boot::ColdBoot) {
    let wants = vrr_wants();
    for m in boot.display_modesets().into_iter().flatten() {
        let k = usize::from(m.crtc);
        // Only the DRR and FreeSync records are kept across the awaits below,
        // not the 14 KiB status they are read from.
        let (drr, freesync) = match boot.display_status(m.pipe) {
            Ok(Some(s)) if s.state == crate::amdgpu_dcn401_otg::State::ScanoutRunning(m.pipe) => {
                (s.drr, s.freesync)
            }
            _ => continue,
        };
        let want = wanted_drr(&m, wants[k]);
        let packet = m
            .selection
            .vrr
            .filter(|_| m.selection.vrr_supported())
            .and_then(|range| {
                crate::amdgpu_freesync::info_packet(
                    &m.selection.timing,
                    range,
                    m.selection.hdmi,
                    want.is_some(),
                )
            });
        let unchanged = drr.map(|a| a.drr) == want
            && freesync.filter(|p| p.complete).map(|p| p.packet) == packet;
        // A timing/packet change invalidates the currently scheduled FAMS2
        // configuration, including a transition back to fixed refresh.
        if !unchanged
            && crate::out_of_line::boxed!(boot.pin_display_uclk())
                .await
                .is_err()
        {
            continue;
        }
        // SAFETY: OWNER is held; the platform excludes timing/stream writers.
        let result = if unchanged {
            Ok(drr)
        } else if let Some(packet) = packet {
            // SAFETY: OWNER serializes this display's timing and stream writers.
            crate::out_of_line::boxed!(unsafe { boot.set_display_freesync(m.pipe, want, packet) })
                .await
        } else {
            // SAFETY: OWNER serializes this display's timing writers.
            crate::out_of_line::boxed!(unsafe { boot.set_display_drr(m.pipe, want) }).await
        };
        if let Err(e) = result {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 display {k} DRR not applied: {e:?}\n"),
            );
        }
        if result.is_ok() {
            let config = m
                .selection
                .vrr
                .filter(|_| want.is_some())
                .and_then(|range| {
                    crate::amdgpu_freesync::LfcConfig::new(&m.selection.timing, range)
                });
            let current_lfc = drr.and_then(|a| a.lfc()).map(|lfc| lfc.config);
            if current_lfc != config
                && crate::out_of_line::boxed!(boot.pin_display_uclk())
                    .await
                    .is_err()
            {
                continue;
            }
            // SAFETY: OWNER is held. Unchanged policy needs no register write.
            let lfc_result = if current_lfc == config {
                Ok(())
            } else {
                // SAFETY: OWNER is held and the changed policy pinned UCLK above.
                crate::out_of_line::boxed!(unsafe { boot.set_display_lfc(m.pipe, config) }).await
            };
            match lfc_result {
                Ok(()) if config.is_some() => kick_lfc_service(),
                Ok(()) => {}
                Err(e) => {
                    let _ = core::fmt::Write::write_fmt(
                        &mut narf_console::Writer,
                        format_args!("amdgpu: navi48 display {k} LFC not applied: {e:?}\n"),
                    );
                }
            }
        }
    }
}

/// Record a DRM "Broadcast RGB" value (0 Automatic, 1 Full, 2 Limited
/// 16:235) for the native displays. Like a mode request, the display
/// monitor relights running displays whose output range no longer matches.
pub fn request_broadcast_rgb(value: u8) {
    crate::amdgpu_navi48_boot::set_broadcast_rgb(value);
}

/// Whether display `display` offers `mode` on its routed connector, or on
/// `connector` (a KMS id) when the same request routes it there.
pub fn display_offers(
    display: u8,
    connector: Option<u32>,
    mode: &crate::drm::ioctl::DrmModeModeInfo,
) -> bool {
    let outputs = OUTPUTS.lock();
    let k = usize::from(display);
    if k >= crtc_count() {
        return false;
    }
    let target = match connector {
        Some(id) => match outputs.target_of_id(id) {
            Some(t) => Some(t),
            None => return false,
        },
        None => None,
    };
    outputs.find_mode(k, target, mode).is_some()
}

/// Record the mode a DRM client set on display `display` (SETCRTC or an
/// atomic MODE_ID), which must be one of its connector's offered timings;
/// `None` returns it to its preferred mode. Returns false for a mode the
/// display does not offer. Route first when the same request routes it.
pub fn request_display_mode(
    display: u8,
    mode: Option<&crate::drm::ioctl::DrmModeModeInfo>,
) -> bool {
    let mut outputs = OUTPUTS.lock();
    let k = usize::from(display);
    if k >= crtc_count() {
        return false;
    }
    let Some(m) = mode else {
        outputs.crtcs[k].requested = None;
        return true;
    };
    match outputs.find_mode(k, None, m) {
        Some(t) => {
            outputs.crtcs[k].requested = Some(t);
            true
        }
        None => false,
    }
}

/// Record the primary plane format DRM's framebuffer on display
/// `display`'s CRTC holds (a DRM fourcc). A running display scanning
/// another format is lit again with it, as a mode request is. False for a
/// format the native plane does not scan out.
pub fn request_display_format(display: u8, fourcc: u32) -> bool {
    let Some(format) = SurfaceFormat::from_fourcc(fourcc) else {
        return false;
    };
    match OUTPUTS.lock().crtcs.get_mut(usize::from(display)) {
        Some(c) => {
            if c.format != format {
                c.format = format;
                PLANES_PENDING.store(true, Ordering::Release);
            }
            true
        }
        None => false,
    }
}

/// Record DRM's planes on display `display`'s CRTC beyond a full-frame
/// unscaled primary: the primary's placement and the overlays (bottom
/// first). A running display showing other planes moves to them without
/// relighting (amdgpu_dm's plane commit: DC's medium or full update,
/// `ColdBoot::update_display_planes`), within a frame or two of the
/// display monitor; it relights only when that needs a modeset. False for
/// a display past the fourth.
pub fn request_display_planes(display: u8, setup: boot::PlaneSetup) -> bool {
    match OUTPUTS.lock().crtcs.get_mut(usize::from(display)) {
        Some(c) => {
            if c.planes != setup {
                c.planes = setup;
                PLANES_PENDING.store(true, Ordering::Release);
            }
            true
        }
        None => false,
    }
}

/// A plane or plane format request the display monitor has not seen yet:
/// it wakes for it rather than waiting out its period.
static PLANES_PENDING: AtomicBool = AtomicBool::new(false);
/// How often a sleeping display monitor looks for plane requests.
const PLANES_POLL_MS: u64 = 16;
/// A DRM `status` reprobe sensed a board port's HPD that the published
/// presence contradicts: the display monitor wakes for it, reads the EDID
/// and publishes, rather than waiting out its period.
static REPROBE_PENDING: AtomicBool = AtomicBool::new(false);

/// `amdgpu_dm_connector_detect` for the DRM core's `status` reprobe
/// (`crate::drm::connector_detect`): a board port's HPD sense, read now
/// under the display owner. A sense that contradicts the published
/// presence wakes the display monitor, whose pass reads the EDID and
/// publishes it. MST end devices (their presence is the branch's
/// topology), an owner that is busy or absent, and gated presentation
/// report nothing, leaving the published detection.
pub(crate) fn detect_connector(connector: u32) -> Option<crate::drm::card::ConnectorStatus> {
    use crate::drm::card::ConnectorStatus;
    if PRESENT_GATED.load(Ordering::Acquire) {
        return None;
    }
    let (port, present) = {
        let outputs = OUTPUTS.lock();
        let c = outputs
            .connectors
            .iter()
            .find(|c| crate::amdgpu_navi48_kms::connector_id(c.index) == connector)?;
        match c.target {
            Target::Board(port) => (port, c.present),
            Target::Mst(..) => return None,
        }
    };
    let sensed = OWNER
        .try_lock_unqueued()?
        .as_mut()?
        .display_hpd(port)
        .ok()?;
    if sensed != present {
        REPROBE_PENDING.store(true, Ordering::Release);
    }
    Some(if sensed {
        ConnectorStatus::Connected
    } else {
        ConnectorStatus::Disconnected
    })
}

/// Whether display `display`'s requested planes or plane format differ
/// from what its presenter shows: frames wait for the update.
fn planes_pending(display: u8) -> bool {
    let slot = present_slot(display);
    let shown = slot.shown.lock().planes;
    let format = slot.format.load(Ordering::Acquire);
    OUTPUTS
        .lock()
        .crtcs
        .get(usize::from(display))
        .is_some_and(|c| c.active && (c.planes != shown || c.format.fourcc() != format))
}

/// The planes display `display` would light with.
pub fn requested_display_planes(display: u8) -> boot::PlaneSetup {
    OUTPUTS
        .lock()
        .crtcs
        .get(usize::from(display))
        .map_or(boot::PlaneSetup::NONE, |c| c.planes)
}

/// Check all prospective HDMI outputs together. The source topology is
/// snapshotted under OUTPUTS; candidate generation and DML run after it is
/// released. Nothing is staged by a TEST_ONLY request.
pub fn output_formats_supported(
    requests: &[crate::amdgpu_native_kms::OutputFormatRequest],
    routes: &[crate::amdgpu_native_kms::OutputRoute],
) -> bool {
    if requests.is_empty() {
        return true;
    }
    if requests.len() > 4 {
        return false;
    }
    let snapshot =
        {
            let outputs = OUTPUTS.lock();
            let Some(soc) = outputs
                .soc
                .or_else(|| outputs.crtcs.iter().find_map(|c| c.admitted.map(|a| a.0)))
            else {
                return false;
            };
            let mut joint: Vec<(usize, dml::Mode)> = Vec::new();
            for route in routes {
                let k = usize::from(route.display);
                if k >= crtc_count()
                    || routes.iter().filter(|r| r.display == route.display).count() != 1
                {
                    return false;
                }
                let Some(target) = outputs.target_of_id(route.connector) else {
                    return false;
                };
                let Some(connector) = outputs.connector(target) else {
                    return false;
                };
                if connector.kind == ConnectorType::HdmiA {
                    continue;
                }
                let Some(source) = outputs
                    .crtc_of(target)
                    .and_then(|n| outputs.crtcs[n].admitted)
                else {
                    return false;
                };
                let mut mode = source.1;
                if route.mode.as_ref().is_some_and(|wire| {
                    outputs.find_mode(k, Some(target), wire) != Some(mode.timing)
                }) {
                    return false;
                }
                if let Some((fourcc, planes)) = &route.planes {
                    let Some(format) = SurfaceFormat::from_fourcc(*fourcc) else {
                        return false;
                    };
                    mode = boot::with_planes(mode, format, planes);
                }
                joint.push((k, mode));
            }
            let mut inputs = Vec::new();
            for r in requests {
                let k = usize::from(r.display);
                let Some(c) = outputs.crtcs.get(k) else {
                    return false;
                };
                let Some(target) = outputs.target_of_id(r.connector) else {
                    return false;
                };
                let Some(connector) = outputs
                    .connector(target)
                    .filter(|c| c.kind == ConnectorType::HdmiA && c.present)
                else {
                    return false;
                };
                let timing = match r.mode.as_ref() {
                    Some(mode) => outputs.find_mode(k, Some(target), mode),
                    None if c.route == Some(target) => c.shown.as_ref().map(|s| s.1),
                    _ => None,
                };
                let Some(timing) = timing else { return false };
                let (format, planes) = match &r.planes {
                    Some((fourcc, planes)) => {
                        let Some(format) = SurfaceFormat::from_fourcc(*fourcc) else {
                            return false;
                        };
                        (format, *planes)
                    }
                    None => (c.format, c.planes),
                };
                let at = match joint.iter().position(|(n, _)| *n == k) {
                    Some(at) => at,
                    None => {
                        joint.push((k, boot::plane_mode(timing, format)));
                        joint.len() - 1
                    }
                };
                if requests
                    .iter()
                    .filter(|other| other.display == r.display)
                    .count()
                    != 1
                {
                    return false;
                }
                joint[at].1.timing = timing;
                inputs.push((
                    at,
                    boot::hdmi_caps(&connector.edid),
                    timing,
                    r.max_bpc.unwrap_or(connector.max_bpc).min(boot::max_bpc()),
                    boot::sink_audio_info(&connector.edid),
                    r.color_format,
                    format,
                    planes,
                ));
            }
            // Every active native HDMI route must be supplied as a candidate;
            // an omitted/unknown owner is not free capacity.
            if routes.iter().any(|route| {
                outputs
                    .target_of_id(route.connector)
                    .and_then(|target| outputs.connector(target))
                    .is_some_and(|c| c.kind == ConnectorType::HdmiA)
                    && !requests
                        .iter()
                        .any(|r| r.display == route.display && r.connector == route.connector)
            }) {
                return false;
            }
            let occupied = false;
            (soc, joint, inputs, occupied)
        };
    let (soc, mut joint, inputs, occupied) = snapshot;
    let candidates: Vec<_> = inputs
        .iter()
        .map(
            |(at, caps, timing, bpc, audio, requested, format, planes)| {
                let cap = boot::frl_cap(*caps).filter(|_| !occupied);
                (
                    *at,
                    *format,
                    *planes,
                    boot::hdmi_candidates(
                        *caps,
                        timing,
                        *bpc,
                        cap,
                        *audio,
                        soc.dispclk_max_khz,
                        *requested,
                    ),
                )
            },
        )
        .collect();
    hdmi_format_search(&soc, &mut joint, &candidates, 0, occupied)
}

type HdmiFormatCandidates = (
    usize,
    SurfaceFormat,
    boot::PlaneSetup,
    Vec<boot::HdmiStream>,
);
/// Four outputs, at most six link/depth candidates each; only one FRL
/// encoder may be occupied. An explicit encoding stays fixed in every
/// candidate; the complete topology must pass native DSC shape and SPL.
fn hdmi_format_search(
    soc: &dml::Soc,
    joint: &mut [(usize, dml::Mode)],
    candidates: &[HdmiFormatCandidates],
    next: usize,
    frl_used: bool,
) -> bool {
    if next == candidates.len() {
        let modes: Vec<_> = joint.iter().map(|(_, m)| *m).collect();
        let Ok(plans) = boot::admit_native_modes(soc, &modes) else {
            return false;
        };
        let crtcs: Vec<_> = joint.iter().map(|(k, _)| *k as u8).collect();
        let Ok(acquired) = boot::plan_pipes(&plans, &crtcs) else {
            return false;
        };
        return candidates.iter().all(|(at, format, setup, _)| {
            let (head, pipes) = acquired[*at];
            let m = &modes[*at];
            let (primary, overlays) = boot::stream_planes(
                &m.timing,
                m.encoding.is_420(),
                *format,
                setup,
                (head, pipes.odm, pipes.mpc),
                &pipes.overlays,
            );
            core::iter::once(primary)
                .chain(overlays.into_iter().flatten())
                .all(|p| p.check().is_ok())
        });
    }
    let (at, format, setup, choices) = &candidates[next];
    let old = joint[*at].1;
    for c in choices {
        if frl_used && c.frl.is_some() {
            continue;
        }
        let mode = dml::Mode {
            hdmi: true,
            encoding: c.encoding,
            dsc: c.dsc.map(|d| dml::Dsc {
                slices: d.slices_h,
                bpp_x16: d.bpp_x16,
            }),
            ..boot::plane_mode(old.timing, *format)
        };
        joint[*at].1 = boot::with_planes(mode, *format, setup);
        if hdmi_format_search(
            soc,
            joint,
            candidates,
            next + 1,
            frl_used || c.frl.is_some(),
        ) {
            joint[*at].1 = old;
            return true;
        }
    }
    joint[*at].1 = old;
    false
}

/// Why `display_admits_planes` refused a plane configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanesRefused {
    /// The display is not lit on that connector and timing, so its
    /// configuration cannot be admitted (another mode needs its own lighting).
    NotLit,
    /// A plane's surface or placement fails staging's checks (SPL).
    Plane,
    /// The planes need more pipes than the configuration has free.
    Pipes,
    /// DML21 cannot carry the configuration (bandwidth, clocks, latency).
    Bandwidth,
}

/// Whether display `display` can show the planes `setup` with its primary
/// in `fourcc`, in `mode` (its current timing when None) on its routed
/// connector, or on `connector` when the same request routes it there: the
/// configuration of every lit display, with this display's planes, must be
/// DML21-admitted together (dc_validate_global_state), each plane must pass
/// staging's SPL checks on its pipes, and every plane must get a pipe of
/// its own (two on an ODM 2:1 stream) beside the other displays'. The
/// full-frame unscaled primary alone is `display_admits_format`.
pub fn display_admits_planes(
    display: u8,
    connector: Option<u32>,
    mode: Option<&crate::drm::ioctl::DrmModeModeInfo>,
    fourcc: u32,
    setup: &boot::PlaneSetup,
) -> Result<(), PlanesRefused> {
    if setup.is_full_frame() {
        return display_admits_format(display, connector, mode, fourcc)
            .then_some(())
            .ok_or(PlanesRefused::Bandwidth);
    }
    let format = SurfaceFormat::from_fourcc(fourcc).ok_or(PlanesRefused::Plane)?;
    let k = usize::from(display);
    let (joint, soc) = {
        let outputs = OUTPUTS.lock();
        let c = outputs.crtcs.get(k).ok_or(PlanesRefused::NotLit)?;
        let (Some((soc, _)), Some((_, timing, _))) = (c.admitted, &c.shown) else {
            return Err(PlanesRefused::NotLit);
        };
        let target = match connector {
            Some(id) => outputs.target_of_id(id),
            None => c.route,
        };
        let same_timing =
            mode.is_none_or(|m| outputs.find_mode(k, None, m).as_ref() == Some(timing));
        if target != c.route || !same_timing {
            return Err(PlanesRefused::NotLit);
        }
        let joint: Vec<(usize, dml::Mode)> = outputs
            .crtcs
            .iter()
            .enumerate()
            .filter_map(|(n, c)| Some((n, c.admitted?.1)))
            .collect();
        (joint, soc)
    };
    admits_with_planes(&soc, &joint, k, format, setup)
}

/// DML admission and pipe assignment of the lit configuration `joint`
/// (display, admitted mode; in CRTC order) with display `k`'s planes.
fn admits_with_planes(
    soc: &dml::Soc,
    joint: &[(usize, dml::Mode)],
    k: usize,
    format: SurfaceFormat,
    setup: &boot::PlaneSetup,
) -> Result<(), PlanesRefused> {
    let modes: Vec<dml::Mode> = joint
        .iter()
        .map(|&(n, m)| {
            if n == k {
                boot::with_planes(m, format, setup)
            } else {
                m
            }
        })
        .collect();
    let at = joint
        .iter()
        .position(|&(n, _)| n == k)
        .ok_or(PlanesRefused::NotLit)?;
    let plans = boot::admit_native_modes(soc, &modes).map_err(|e| match e {
        dml::Error::Pipes => PlanesRefused::Pipes,
        dml::Error::Unsupported | dml::Error::Invalid => PlanesRefused::Plane,
        _ => PlanesRefused::Bandwidth,
    })?;
    // Every stream, plane, ODM segment and MPC slice takes a pipe, as DC
    // acquires them for the configuration lit anew (the pipe numbers stand
    // in: staging's checks do not depend on them).
    let crtcs: Vec<u8> = joint.iter().map(|&(n, _)| n as u8).collect();
    let acquired = boot::plan_pipes(&plans, &crtcs).map_err(|_| PlanesRefused::Pipes)?;
    let m = &modes[at];
    let (head, d) = acquired[at];
    let (primary, stack) = boot::stream_planes(
        &m.timing,
        m.encoding.is_420(),
        format,
        setup,
        (head, d.odm, d.mpc),
        &d.overlays,
    );
    for r in core::iter::once(primary).chain(stack.into_iter().flatten()) {
        r.check().map_err(|_| PlanesRefused::Plane)?;
    }
    Ok(())
}

/// Whether display `display` can scan out a `fourcc` plane in `mode` (its
/// current timing when None) on its routed connector, or on `connector`
/// when the same request routes it there; the timing itself must be one
/// the display offers (`display_offers`). Formats of the depth its offered
/// timings were admitted at (the running plane's, else 4 bytes) need
/// nothing more. Another depth is DML-admitted against the running
/// configuration, which needs the display lit, on the same connector and
/// timing: otherwise it is refused, never guessed.
pub fn display_admits_format(
    display: u8,
    connector: Option<u32>,
    mode: Option<&crate::drm::ioctl::DrmModeModeInfo>,
    fourcc: u32,
) -> bool {
    let Some(format) = SurfaceFormat::from_fourcc(fourcc) else {
        return false;
    };
    let k = usize::from(display);
    let (joint, soc) = {
        let outputs = OUTPUTS.lock();
        let Some(c) = outputs.crtcs.get(k) else {
            return false;
        };
        let current = c.admitted.map_or(4, |(_, m)| m.bytes_per_pixel);
        if format.bytes_per_pixel() == current {
            return true;
        }
        let (Some((soc, _)), Some((_, timing, _))) = (c.admitted, &c.shown) else {
            return false;
        };
        let target = match connector {
            Some(id) => outputs.target_of_id(id),
            None => c.route,
        };
        let same_timing =
            mode.is_none_or(|m| outputs.find_mode(k, None, m).as_ref() == Some(timing));
        if target != c.route || !same_timing {
            return false;
        }
        let joint: Vec<(usize, dml::Mode)> = outputs
            .crtcs
            .iter()
            .enumerate()
            .filter_map(|(n, c)| Some((n, c.admitted?.1)))
            .collect();
        (joint, soc)
    };
    admits_with_format(&soc, &joint, k, format)
}

/// DML admission of the lit configuration `joint` (display, admitted mode;
/// in CRTC order) with display `k`'s plane in `format`.
fn admits_with_format(
    soc: &dml::Soc,
    joint: &[(usize, dml::Mode)],
    k: usize,
    format: SurfaceFormat,
) -> bool {
    let modes: Vec<dml::Mode> = joint
        .iter()
        .map(|&(n, m)| {
            if n != k {
                return m;
            }
            dml::Mode {
                pitch: format.pitch_bytes(m.timing.h_active) / format.bytes_per_pixel(),
                bytes_per_pixel: format.bytes_per_pixel(),
                ..m
            }
        })
        .collect();
    joint.iter().any(|&(n, _)| n == k) && boot::admit_native_modes(soc, &modes).is_ok()
}

/// Every display back to the console's defaults (on, preferred mode,
/// automatic routing), as drm_fb_helper restores the console on lastclose.
pub fn restore_displays() {
    release_drm_cursors();
    // drm_fb_helper's restore commit takes every plane off the closed
    // clients' framebuffers (their pins go after it latches). Boxed: the
    // task's future is 12 KiB, which spawning by value put on this frame.
    crate::domain::spawn(alloc::boxed::Box::pin(async {
        let mut owner = OWNER.lock().await;
        if PRESENT_GATED.load(Ordering::Acquire) {
            return;
        }
        if let Some(boot) = owner.as_mut() {
            // SAFETY: OWNER serializes display writers.
            let _ = unsafe { release_client_scanout(boot) }.await;
        }
    }));
    let mut outputs = OUTPUTS.lock();
    for c in outputs.crtcs.iter_mut() {
        c.active = true;
        c.requested = None;
        c.format = SurfaceFormat::Xrgb8888;
        c.planes = boot::PlaneSetup::NONE;
        c.explicit = false;
    }
    for x in outputs.connectors.iter_mut() {
        x.parked = false;
    }
}

/// The monitor's view of the configuration: each CRTC's running modeset,
/// and the outputs whose plugged sinks the last lighting already considered
/// (lit or left dark), so only a new sink or a returned CRTC relights.
#[derive(Debug)]
pub struct Displays {
    generation: u64,
    epoch: u64,
    lit: [Option<Modeset>; 4],
    considered: u8,
}

/// Whether the configuration must be lit again: a running display asked
/// for another mode or output range (`changed`), or a plugged sink on an
/// output DRM has not switched off (`wanted`) that is neither lit nor was
/// considered by the last lighting (which may have left it dark: it did
/// not fit). A sink that left (lit or not), or whose CRTC DRM switched off,
/// is new again when it returns.
fn needs_relight(changed: bool, wanted: u8, lit: u8, considered: &mut u8) -> bool {
    *considered &= wanted | lit;
    changed || wanted & !*considered & !lit != 0
}

/// The `count` displays (CRTCs), those in `pending` first.
fn monitor_order(pending: u8, count: u8) -> impl Iterator<Item = u8> {
    (0..count)
        .filter(move |p| pending & (1 << p) != 0)
        .chain((0..count).filter(move |p| pending & (1 << p) == 0))
}

fn pending_display_work(boot: &boot::ColdBoot) -> bool {
    boot.display_modesets().iter().any(Option::is_some)
        || crate::amdgpu_rdna4::pipe_pool().pipes().any(|p| {
            boot.display_teardown_status(p)
                .is_some_and(|s| s.next != boot::TeardownStep::Complete)
        })
}

/// Whether CRTC k's routed connector has a sink: board sinks by HPD, end
/// devices by the retained downstream snapshot (physical HPD describes the
/// root only), including when no stream is running.
fn routed_present(boot: &mut boot::ColdBoot, outputs: &Outputs, k: usize) -> bool {
    match outputs.crtcs[k].route {
        Some(Target::Board(port)) => {
            boot.display_hpd(port) == Ok(true) && !outputs.mst.contains(&port)
        }
        Some(Target::Mst(port, slot)) => {
            boot.display_hpd(port) == Ok(true)
                && boot.display_mst(port).is_some_and(|l| {
                    l.outputs
                        .get(usize::from(slot))
                        .and_then(Option::as_ref)
                        .is_some_and(|o| o.sink.is_some())
                })
        }
        None => false,
    }
}

/// CRTCs DRM wants on whose connectors have sinks.
fn wanted_mask(boot: &mut boot::ColdBoot) -> u8 {
    let outputs = OUTPUTS.lock();
    (0..crtc_count())
        .filter(|&k| outputs.crtcs[k].active && routed_present(boot, &outputs, k))
        .fold(0, |acc, k| acc | 1 << k)
}

/// Record before the CPU drain, then finish native retirement and release.
/// The caller's Displays retains the Modeset across cancellation and errors.
/// # Safety
/// As for monitor_displays, with OWNER held.
async unsafe fn retire_monitored_display(
    boot: &mut boot::ColdBoot,
    displays: &mut Displays,
    k: u8,
    unplugged: bool,
) -> Result<(), ModesetError> {
    let m = displays.lit[usize::from(k)]
        .clone()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Invalid)?;
    let pipe = m.pipe;
    // Before teardown can change the branch's payload records.
    let target = target_of(boot, &m);
    boot.begin_modeset_teardown(&m, unplugged)?;
    OUTPUTS.lock().crtcs[usize::from(k)].retiring = true;
    publish_outputs();
    withdraw(boot, &m, &displays.lit).await;
    // SAFETY: CPU views drained and OWNER excludes native producers. The
    // retained journal skips successes; the unfinished native step checks itself.
    unsafe {
        if unplugged {
            boot.unplug_modeset(&m).await?;
        } else {
            boot.stop_modeset(&m).await?;
        }
        boot.release_display_surfaces(pipe)?;
    }
    displays.lit[usize::from(k)] = None;
    set_crtc_pipe(k, None);
    // A request to reactivate during withdrawal is a new lighting attempt.
    displays.considered &= !(1 << k);
    {
        let mut outputs = OUTPUTS.lock();
        outputs.crtcs[usize::from(k)].shown = None;
        outputs.crtcs[usize::from(k)].admitted = None;
        // A disable need not relight siblings. Retain the modes already
        // admitted beside them, without a CRTC mode; the next configuration
        // or reprobe recomputes independent admission.
        if let Some(x) = target.and_then(|t| outputs.connector_mut(t)) {
            if unplugged {
                // An end device's presence follows the branch snapshot.
                if matches!(x.target, Target::Board(_)) {
                    x.present = false;
                }
                x.modes.clear();
            } else {
                x.modes = m.modes.iter().flatten().copied().collect();
            }
        }
    }
    publish_outputs();
    Ok(())
}

/// Suspend's zero-stream commit, using the same retained startup witnesses
/// and teardown journal as KMS disable. Retire pins only after a completed
/// native stop proves that no HUBP can fetch the client buffer again.
/// # Safety
/// OWNER is held, presenters and the monitor are excluded, CPU console
/// writers are paused (or runtime PM proved none), and the caller retains
/// the device through rollback/resume.
async unsafe fn retire_suspend_displays(boot: &mut boot::ColdBoot) -> Result<(), ModesetError> {
    let mut displays = Displays {
        generation: DISPLAY_GENERATION.load(Ordering::Acquire),
        epoch: recoveries(),
        lit: [None, None, None, None],
        considered: 0,
    };
    boot.restore_modesets(&mut displays.lit)?;
    for k in 0..displays.lit.len() {
        let Some(m) = displays.lit[k].clone() else {
            continue;
        };
        let unplugged = boot.display_hpd(m.selection.port) == Ok(false);
        // SAFETY: forwarded exclusion and retained-owner obligations.
        unsafe { retire_monitored_display(boot, &mut displays, k as u8, unplugged) }.await?;
        retire_scanout_pins(boot, k as u8);
    }
    boot.release_display_bandwidth().await?;
    retire_all_scanout_pins(boot);
    Ok(())
}

/// One monitor pass over every output: tear down displays DRM switched
/// off or whose sink left, retrain lost links, and relight the whole
/// configuration when a sink appears (or a CRTC returns) or a running
/// display's requested mode or output range changed.
///
/// Each step is boxed where it is awaited: inline, lighting alone (40 KiB of
/// state) and the poll code inlined with it gave this task a 26 KiB frame on
/// a 64 KiB stack.
/// # Safety
/// As for `modeset_displays`.
pub async unsafe fn monitor_displays(
    displays: &mut Displays,
) -> Result<Vec<MonitorStep>, ModesetError> {
    use crate::amdgpu_navi48_boot::{Error as BootError, Health};
    let mut steps = Vec::new();
    let mut owner = OWNER.lock().await;
    let boot = owner.as_mut().ok_or(ModesetError::Boot(BootError::Busy))?;
    if displays.generation != DISPLAY_GENERATION.load(Ordering::Acquire)
        || PRESENT_GATED.load(Ordering::Acquire)
    {
        return Ok(steps);
    }
    if displays.epoch != recoveries() {
        displays.epoch = recoveries();
        displays.lit = [None, None, None, None];
        for k in 0..4 {
            set_crtc_pipe(k, None);
        }
        displays.considered = 0;
        for c in &mut OUTPUTS.lock().crtcs {
            c.shown = None;
            c.admitted = None;
            c.retiring = false;
        }
    }
    // Cancellation may have lost the caller's configuration during a later
    // pipe startup or asynchronous adoption. Restore actual completed witnesses
    // and retire them through the usual CPU withdrawal and native journal.
    // Recovered by CRTC.
    let recovered = boot.restore_modesets(&mut displays.lit)?;
    let pipes = crate::amdgpu_rdna4::pipe_pool().pipes();
    let count = crtc_count() as u8;
    for k in (0..count).filter(|k| recovered & (1 << k) != 0) {
        let m = displays.lit[usize::from(k)].clone().unwrap();
        let unplugged = boot.display_hpd(m.selection.port) == Ok(false);
        boot.begin_modeset_teardown(&m, unplugged)?;
    }
    // Failed activations have no Modeset in Displays. Finish their recorded
    // abort before topology service or selecting an already-lit sibling.
    for pipe in pipes.clone() {
        if boot
            .display_teardown_status(pipe)
            .is_some_and(|s| s.activation)
        {
            if displays.lit.iter().flatten().any(|m| m.pipe == pipe) {
                return Err(crate::amdgpu_dcn401_otg::Error::Busy.into());
            }
            // SAFETY: this activation never published a CPU scanout; OWNER
            // and the caller's exclusions retain every native resource.
            crate::out_of_line::boxed!(unsafe { boot.abort_modeset_activation(pipe) }).await?;
            // Its CRTC (whichever acquired the pipe) is a new attempt.
            displays.considered &= displays
                .lit
                .iter()
                .flatten()
                .fold(0, |acc, m| acc | 1 << m.crtc);
        }
    }
    // Keep a connected branch's connectors and DRM requests even when its
    // CRTCs are off. Only the root's physical removal drops them, once no
    // stream on that branch remains.
    for port in mst_root_ports() {
        if boot.display_hpd(port) != Ok(false) {
            continue;
        }
        let streaming = displays
            .lit
            .iter()
            .flatten()
            .any(|m| m.selection.port == port && m.selection.mst.is_some());
        if !streaming {
            boot.forget_unplugged_display_mst(port)?;
            let mut left = mst_root_ports();
            left.retain(|&p| p != port);
            set_connector_shape(boot, &left);
            displays.considered = 0;
            publish_outputs();
        }
    }
    let mst_ports = mst_root_ports();
    let wants: [(bool, Option<Timing>, SurfaceFormat, boot::PlaneSetup); 4] = {
        let outputs = OUTPUTS.lock();
        core::array::from_fn(|k| {
            let c = &outputs.crtcs[k];
            (c.active, c.requested, c.format, c.planes)
        })
    };
    // A new Colorspace, or entering or leaving HDR, is a modeset
    // (amdgpu_dm_connector_atomic_check); new metadata in HDR is not.
    let colors: [(u32, bool); 4] = {
        let outputs = OUTPUTS.lock();
        core::array::from_fn(|k| {
            let (colorspace, hdr) = connector_color(&outputs, k);
            (colorspace, hdr.is_some())
        })
    };
    // So is a new "max bpc" (connectors_changed).
    let bpc_changed: [bool; 4] = {
        let outputs = OUTPUTS.lock();
        core::array::from_fn(|k| outputs.max_bpc_changed(k))
    };
    let limited =
        crate::amdgpu_navi48_boot::limited_range(crate::amdgpu_navi48_boot::broadcast_rgb());
    // Lit displays (CRTCs) with a teardown recorded on their head pipe.
    let pending_mask = displays
        .lit
        .iter()
        .flatten()
        .filter(|m| boot.display_teardown_status(m.pipe).is_some())
        .fold(0u8, |mask, m| mask | (1 << m.crtc));
    let mut relight = false;
    // Displays whose planes or plane format DRM changed.
    let mut plane_updates = 0u8;
    // Board ports whose sink appeared with no display lit on them: as
    // Linux's hotplug handling lights only the new connector, they are
    // probed (a new MST branch started) and lit beside the running displays.
    let mut plugged: Vec<usize> = Vec::new();
    for port in board_ports(boot) {
        if mst_ports.contains(&port) {
            continue;
        }
        if let Ok(present) = boot.display_hpd(port) {
            let mut outputs = OUTPUTS.lock();
            // A disabled port still needs a new EDID/admission snapshot
            // when HPD rises. Physical removal needs no AUX transaction.
            if let Some(x) = outputs.connector_mut(Target::Board(port)) {
                if x.observe_sst_hpd(present) {
                    let lit_here = displays
                        .lit
                        .iter()
                        .flatten()
                        .any(|m| m.selection.port == port);
                    match hpd_rise(lit_here) {
                        HpdRise::Relight => relight = true,
                        HpdRise::Beside => plugged.push(port),
                    }
                }
            }
        }
    }
    for &port in &plugged {
        // A branch on a port with no stream: its end devices' connectors
        // appear now (dm_helpers_dp_mst_start_top_mgr), the root's own
        // connector carrying no sink, as a lighting would start it.
        // SAFETY: as above; no stream runs on the port.
        if crate::out_of_line::boxed!(unsafe { start_plugged_mst(boot, port) }).await? {
            let mut ports = mst_root_ports();
            ports.push(port);
            ports.sort_unstable();
            set_connector_shape(boot, &ports);
            reconcile_mst_outputs(boot, port);
            if let Some(root) = OUTPUTS.lock().connector_mut(Target::Board(port)) {
                root.reconcile_sst(None);
            }
        }
    }
    publish_outputs();
    // MST streams whose end devices left (their CRTCs), on these ports.
    let (mut lost_mask, mut lost_ports) = (0u8, Vec::new());
    // Ports an MST stream retires from in this pass.
    let mut left_ports: Vec<usize> = Vec::new();
    for &port in &mst_ports {
        if pending_mask == 0
            && boot.display_hpd(port) == Ok(true)
            && boot.display_mst(port).is_some()
        {
            let shown = |boot: &boot::ColdBoot| {
                boot.display_mst(port).map(|l| {
                    l.outputs.each_ref().map(|o| {
                        o.as_ref()
                            .map(|o| (o.id, o.sink, o.edid.len(), o.modes.clone()))
                    })
                })
            };
            let before = shown(boot);
            match crate::out_of_line::boxed!(boot.service_display_mst(port)).await {
                Ok(boot::MstService::Kept) => {}
                // A failed up-request poll, resource query or probe is
                // logged, as Linux's MST handlers log it; the streams run
                // on and the next pass services the port again.
                Err(e) => log_mst_service(port, e),
                Ok(boot::MstService::Relight) => relight = true,
                // As Linux disables a departed connector's CRTC: only its
                // stream retires, the others on the link run on.
                Ok(boot::MstService::Lost(streams)) => {
                    lost_mask |= displays
                        .lit
                        .iter()
                        .flatten()
                        .filter(|m| {
                            m.selection.port == port
                                && m.mst_stream_encoder().is_some_and(|s| streams.contains(&s))
                        })
                        .fold(0, |acc, m| acc | 1 << m.crtc);
                    lost_ports.push(port);
                }
            }
            // A change adopted beside the running streams shows its
            // connectors at once.
            if shown(boot) != before {
                reconcile_mst_outputs(boot, port);
                publish_outputs();
            }
        }
    }
    for k in monitor_order(pending_mask, count) {
        let Some(m) = displays.lit[usize::from(k)].clone() else {
            continue;
        };
        let pending = boot.display_teardown_status(m.pipe);
        let unplugged =
            boot.display_hpd(m.selection.port) == Ok(false) || pending.is_some_and(|p| p.unplugged);
        // An MST end device gone behind a connected root: its stream
        // retires addressing the root, never the departed device.
        let lost = lost_mask & 1 << k != 0;
        if unplugged || lost || !wants[usize::from(k)].0 || pending.is_some() {
            // Finish a recorded teardown even when DRM has since requested on.
            // SAFETY: OWNER and the caller's exclusions cover the whole resume.
            crate::out_of_line::boxed!(unsafe {
                retire_monitored_display(boot, displays, k, unplugged)
            })
            .await?;
            if m.selection.mst.is_some() && !left_ports.contains(&m.selection.port) {
                left_ports.push(m.selection.port);
            }
            steps.push(if unplugged || lost {
                MonitorStep::Unplugged(k)
            } else {
                MonitorStep::Disabled(k)
            });
            continue;
        }
        let preferred = m.modes.iter().flatten().next().copied();
        let desired = wants[usize::from(k)].1.or(preferred);
        // DRM moved this CRTC to another connector (or another connector
        // here): a configuration change like a mode request.
        let rerouted = target_of(boot, &m) != OUTPUTS.lock().crtcs[usize::from(k)].route;
        if rerouted
            || desired.is_some_and(|d| d != m.selection.timing)
            || limited != m.selection.limited
            || colors[usize::from(k)] != (m.selection.colorspace, m.selection.hdr.is_some())
            || bpc_changed[usize::from(k)]
        {
            relight = true;
            continue;
        }
        // A plane or plane format change is no modeset (amdgpu_dm's plane
        // commit, DC's medium or full update): done below without leaving
        // scanout, relit only when that needs one.
        if wants[usize::from(k)].2 != m.selection.format
            || wants[usize::from(k)].3 != m.selection.planes
        {
            plane_updates |= 1 << k;
            continue;
        }
        // SAFETY: serialized retained owners; writers stay excluded.
        match crate::out_of_line::boxed!(unsafe { boot.check_modeset(&m) }).await? {
            Health::Running(_) => {}
            Health::FrlRetrain => {
                // Full retirement quiesces writers/fetch before SCDC cleanup
                // and fresh admission/training (including rate fallback).
                relight = true;
            }
            Health::LinkLost(_) => {
                if m.selection.mst.is_some() {
                    // Retraining affects every stream on the shared link.
                    // Stop them all before the next configuration trains it.
                    relight = true;
                    continue;
                }
                // The surface stays allocated and published: writes during
                // the retrain land in it and show once scanout resumes.
                let mut m = m;
                // SAFETY: as above.
                if let Err(e) = crate::out_of_line::boxed!(
                    // SAFETY: as above.
                    unsafe { boot.retrain_modeset(&mut m) }
                )
                .await
                {
                    // A refused retrain whose link stopped again is ordinary
                    // teardown from timing on: retire it (writers, planes,
                    // surfaces) and light again, against the verified link.
                    let handed_over = boot
                        .display_teardown_status(m.pipe)
                        .is_some_and(|s| !s.in_flight && s.next == boot::TeardownStep::Timing);
                    if !handed_over {
                        return Err(e);
                    }
                    let _ = core::fmt::Write::write_fmt(
                        &mut narf_console::Writer,
                        format_args!("amdgpu: navi48 display {k} retrain failed: {e:?}\n"),
                    );
                    // SAFETY: as above; the journal resumes after the link.
                    crate::out_of_line::boxed!(unsafe {
                        retire_monitored_display(boot, displays, k, false)
                    })
                    .await?;
                    steps.push(MonitorStep::Disabled(k));
                    relight = true;
                    continue;
                }
                displays.lit[usize::from(k)] = Some(m.clone());
                {
                    let offered: Vec<Timing> = m.modes.into_iter().flatten().collect();
                    let mut outputs = OUTPUTS.lock();
                    if let Some(x) = target_of(boot, &m).and_then(|t| outputs.connector_mut(t)) {
                        x.modes.clone_from(&offered);
                    }
                    outputs.crtcs[usize::from(k)].retrained(
                        m.selection.edid,
                        m.selection.timing,
                        offered,
                    );
                }
                steps.push(MonitorStep::Retrained(k));
            }
            Health::Unplugged => {
                // SAFETY: as above; the helper records intent before withdrawing.
                crate::out_of_line::boxed!(unsafe {
                    retire_monitored_display(boot, displays, k, true)
                })
                .await?;
                steps.push(MonitorStep::Unplugged(k));
            }
        }
    }
    // With the departed devices' streams retired, adopt their ports' trees
    // beside the streams still running; anything else relights.
    for &port in &lost_ports {
        match crate::out_of_line::boxed!(boot.service_display_mst(port)).await {
            Ok(boot::MstService::Kept) => {}
            Ok(_) => relight = true,
            Err(e) => log_mst_service(port, e),
        }
        reconcile_mst_outputs(boot, port);
        publish_outputs();
    }
    // New planes on displays that otherwise run on: DC's plane update with
    // the stream running, unless a relight is due anyway or the update
    // needs a modeset.
    if relight {
        plane_updates = 0;
    }
    for k in (0..count).filter(|&k| plane_updates & 1 << k != 0) {
        let (format, setup) = (wants[usize::from(k)].2, wants[usize::from(k)].3);
        // SAFETY: as above; the display stays lit and published.
        if crate::out_of_line::boxed!(unsafe {
            update_lit_planes(boot, displays, k, format, setup)
        })
        .await?
        {
            steps.push(MonitorStep::PlanesUpdated(k));
        } else {
            relight = true;
            break;
        }
    }
    let retired_now = steps
        .iter()
        .any(|s| matches!(s, MonitorStep::Unplugged(_) | MonitorStep::Disabled(_)));
    // A stream left an MST link whose end devices decode DSC: amdgpu_dm
    // recomputes the remaining streams' fairness search and modesets those
    // whose configuration it changes (torn down here, lit again below
    // beside the others); the others ran on through the removal (its
    // payload alone was deallocated).
    if retired_now && !relight {
        for &port in &left_ports {
            match boot.mst_affected_streams(port, &[], &|_| None) {
                // SAFETY: as above.
                Some(affected) => {
                    crate::out_of_line::boxed!(
                        // SAFETY: as above.
                        unsafe { modeset_affected(boot, displays, affected, &mut steps) }
                    )
                    .await?
                }
                None => relight = true,
            }
        }
    }
    // Sinks to light: a plugged connector, routed (automatically for a new
    // sink) to a CRTC DRM has not switched off.
    OUTPUTS.lock().assign_routes();
    let wanted = wanted_mask(boot);
    let lit_mask = displays
        .lit
        .iter()
        .enumerate()
        .filter(|(_, m)| m.is_some())
        .fold(0u8, |acc, (k, _)| acc | 1 << k);
    if retired_now && lit_mask != 0 && !relight {
        // Replan before deciding between seamless update and full relight.
        // A smaller configuration can select a different Vmin ODM factor;
        // its surviving stream must retire and acquire that new topology.
        // Keeping its old joint plan would also prevent P-state convergence.
        // SAFETY: as above; the running displays stay lit and published.
        match crate::out_of_line::boxed!(unsafe { boot.replan_displays() }).await {
            Ok(running) => {
                let mut outputs = OUTPUTS.lock();
                for m in &running {
                    if let Some(c) = outputs.crtcs.get_mut(usize::from(m.crtc)) {
                        c.admitted = Some((m.plan.soc, m.plan.mode));
                    }
                }
                drop(outputs);
                let count = running.len() as u8;
                for m in running {
                    let crtc = usize::from(m.crtc);
                    displays.lit[crtc] = Some(m);
                }
                steps.push(MonitorStep::Replanned(count));
            }
            Err(ModesetError::Display(crate::amdgpu_dcn401_otg::Error::Admission(
                dml::Error::Pipes,
            ))) => relight = true,
            Err(ModesetError::Display(crate::amdgpu_dcn401_otg::Error::Admission(_))) => {}
            Err(e) => return Err(e),
        }
    }
    // A sink plugged into a port with no display: probed beside the
    // running displays even when its CRTC is off (its connector's EDID and
    // modes), never a relight of the others.
    let reprobe = !plugged.is_empty() && !relight;
    let (mut relit, mut lit_beside) = (false, false);
    if needs_relight(relight, wanted, lit_mask, &mut displays.considered) || reprobe {
        relit = true;
        // Only new sinks (nothing a running display asked for changed):
        // light them beside the running displays, which stay lit through
        // the shared clocks' seamless change, unless that is refused.
        let beside = if !relight && lit_mask != 0 {
            let fill = |_: u8, _: u32, row: &mut [u32]| row.fill(0);
            // SAFETY: as above; the running displays stay lit and published.
            let mut beside = crate::out_of_line::boxed!(unsafe {
                light_beside(boot, &displays.lit, fill, reprobe)
            })
            .await?;
            // Refused because the new streams' DSC fairness search changes
            // running MST streams: Linux modesets just those (torn down
            // here) and lights them with the new streams beside the rest.
            // Any other refusal is a full relight.
            let affected = if beside == Err(boot::BesideRefusal::DscFairness) {
                beside_affected(boot, lit_mask)
            } else {
                None
            };
            if let Some(affected) = affected.filter(|&a| a != 0) {
                // SAFETY: as above.
                crate::out_of_line::boxed!(unsafe {
                    modeset_affected(boot, displays, affected, &mut steps)
                })
                .await?;
                if displays.lit.iter().any(Option::is_some) {
                    // SAFETY: as above.
                    beside = crate::out_of_line::boxed!(unsafe {
                        light_beside(boot, &displays.lit, fill, reprobe)
                    })
                    .await?;
                }
            }
            beside.ok()
        } else {
            None
        };
        if let Some(config) = beside {
            if let Some(e) = config.failed {
                let _ = core::fmt::Write::write_fmt(
                    &mut narf_console::Writer,
                    format_args!("amdgpu: navi48 display failed to light: {e:?}\n"),
                );
            }
            let mut count = 0;
            for m in config.displays {
                count += u8::from(lit_mask & 1 << m.crtc == 0);
                let crtc = usize::from(m.crtc);
                displays.lit[crtc] = Some(m);
            }
            displays.considered = wanted_mask(boot);
            steps.push(MonitorStep::LitBeside(count));
            lit_beside = true;
        }
    }
    if relit && !lit_beside {
        // Withdraw every writer, stop every display, light them again: one
        // commit from the configuration that ran.
        let running: Vec<Modeset> = displays.lit.iter().flatten().cloned().collect();
        let current = boot::dc_state(&running);
        for k in (0..count).rev() {
            let Some(m) = displays.lit[usize::from(k)].clone() else {
                continue;
            };
            let unplugged = boot.display_hpd(m.selection.port) == Ok(false);
            // SAFETY: the caller's exclusions and OWNER cover withdrawal/retirement.
            crate::out_of_line::boxed!(unsafe {
                retire_monitored_display(boot, displays, k, unplugged)
            })
            .await?;
        }
        let fill = |_: u8, _: u32, row: &mut [u32]| row.fill(0);
        // SAFETY: as above; every display is stopped.
        let lit = match crate::out_of_line::boxed!(unsafe { light_displays(boot, fill, &current) })
            .await
        {
            Err(e @ (ModesetError::NoSink | ModesetError::Link | ModesetError::LinkReduced))
                if !pending_display_work(boot) =>
            {
                let _ = core::fmt::Write::write_fmt(
                    &mut narf_console::Writer,
                    format_args!("amdgpu: navi48 displays not lit: {e:?}\n"),
                );
                None
            }
            Err(e)
                if wants.iter().any(|w| {
                    w.1.is_some() || w.2 != SurfaceFormat::Xrgb8888 || !w.3.is_full_frame()
                }) && !pending_display_work(boot) =>
            {
                // A requested mode, plane format or plane configuration did
                // not light: go back to the preferred XRGB8888 modes with
                // the full-frame primary alone rather than leave the sinks
                // dark.
                let _ = core::fmt::Write::write_fmt(
                    &mut narf_console::Writer,
                    format_args!("amdgpu: navi48 mode switch failed: {e:?}\n"),
                );
                for c in OUTPUTS.lock().crtcs.iter_mut() {
                    c.requested = None;
                    c.format = SurfaceFormat::Xrgb8888;
                    c.planes = boot::PlaneSetup::NONE;
                }
                // SAFETY: as above.
                Some(
                    crate::out_of_line::boxed!(unsafe { light_displays(boot, fill, &current) })
                        .await?,
                )
            }
            Err(e) => return Err(e),
            Ok(config) => Some(config),
        };
        let mut count = 0;
        // A later display whose link verified below its caps lights at the
        // next pass, selected (and DSC-admitted) against that link.
        let reduced = lit
            .as_ref()
            .is_some_and(|c| c.failed == Some(ModesetError::LinkReduced));
        if let Some(config) = lit {
            if let Some(e) = config.failed {
                let _ = core::fmt::Write::write_fmt(
                    &mut narf_console::Writer,
                    format_args!("amdgpu: navi48 display failed to light: {e:?}\n"),
                );
            }
            for m in config.displays {
                let crtc = usize::from(m.crtc);
                displays.lit[crtc] = Some(m);
                count += 1;
            }
        }
        // Every wanted CRTC the lighting saw, lit or left dark.
        displays.considered = wanted_mask(boot);
        if reduced {
            displays.considered = displays
                .lit
                .iter()
                .enumerate()
                .filter(|(_, m)| m.is_some())
                .fold(0, |acc, (k, _)| acc | 1 << k);
        }
        steps.push(MonitorStep::Relit(count));
    }
    if !steps.is_empty() {
        publish_outputs();
    }
    // Apply refresh limits while pinned, then plan the resulting live timing.
    crate::out_of_line::boxed!(converge_vrr(boot)).await;
    // UCLK P-state switching for the configuration now running.
    // SAFETY: the caller's obligations; OWNER is held.
    match crate::out_of_line::boxed!(unsafe { boot.converge_uclk_pstate(drr_wanted(boot)) }).await {
        Ok(moved) => {
            for m in moved {
                let crtc = usize::from(m.crtc);
                displays.lit[crtc] = Some(m);
            }
        }
        Err(e) => {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 UCLK P-state not converged: {e:?}\n"),
            );
        }
    }
    // Nor do CRTC color and HDR metadata changes.
    crate::out_of_line::boxed!(converge_streams(boot)).await;
    // Client framebuffers a relight, plane update or stop let go of.
    retire_all_scanout_pins(boot);
    // Frames that waited for this pass's relight in a new plane format.
    kick_presenters();
    // DRM cursors on the pipes this pass lit (amdgpu_dm commits the cursor
    // after the planes).
    // SAFETY: the caller's obligations; OWNER is held.
    crate::out_of_line::boxed!(unsafe { converge_drm_cursors(boot) }).await;
    Ok(steps)
}

/// Watch the lit configuration for hot-plug, link loss and DRM requests
/// until the owner fails. HPD is enabled on every routed DP and HDMI port so
/// a sink on another port is seen.
/// # Safety
/// As for `modeset_displays`, for the lifetime of the spawned task.
pub unsafe fn spawn_display_monitor(config: crate::amdgpu_navi48_boot::Configuration) {
    let generation = DISPLAY_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    crate::domain::spawn(async move {
        use core::fmt::Write;
        let mut displays = Displays {
            generation,
            // Empty configuration after reset must relight even if the old
            // connector inventory still reports every sink present.
            epoch: recoveries().wrapping_sub(u64::from(config.displays.is_empty())),
            lit: [None, None, None, None],
            considered: 0,
        };
        for m in config.displays {
            if let Some(slot) = displays.lit.get_mut(usize::from(m.crtc)) {
                displays.considered |= 1 << m.crtc;
                *slot = Some(m);
            }
        }
        {
            let mut owner = OWNER.lock().await;
            if generation != DISPLAY_GENERATION.load(Ordering::Acquire) {
                return;
            }
            if let Some(boot) = owner.as_mut() {
                // Every board port, whatever the connectors are now.
                let ports = board_ports(boot);
                for port in ports {
                    // SAFETY: board-routed selectors; no GPIO user of HPD pins.
                    if unsafe { boot.enable_display_hpd(port) }.is_ok() {
                        // SAFETY: the interrupt worker routes DCN vectors to
                        // the dispatcher this monitor waits on.
                        let _ = unsafe { boot.enable_display_hpd_irq(port) };
                    }
                }
                // Bits are CRTCs, whose connectors can be MST devices.
                displays.considered |= wanted_mask(boot);
            }
        }
        let mut hotplug = None;
        loop {
            if generation != DISPLAY_GENERATION.load(Ordering::Acquire) {
                return;
            }
            let interval = if displays
                .lit
                .iter()
                .flatten()
                .any(|m| m.selection.frl.is_some())
            {
                FRL_MONITOR_MS
            } else {
                MONITOR_MS
            };
            // Sleep out the period in short steps, cut short by a hot-plug
            // event or by DRM's plane requests (applied within a frame or
            // two, as amdgpu_dm commits them).
            let mut woke = false;
            let mut slept = 0;
            while slept < interval
                && !PLANES_PENDING.swap(false, Ordering::AcqRel)
                && !REPROBE_PENDING.swap(false, Ordering::AcqRel)
            {
                let step = PLANES_POLL_MS.min(interval - slept);
                if crate::amdgpu_navi48_dispatch::wait_hotplug(&mut hotplug, step).await {
                    woke = true;
                    break;
                }
                slept += step;
            }
            if woke {
                // Acknowledge (and re-arm the opposite edge of) every port's
                // raised HPD/HPD-RX before the pass reads the sense.
                let mut owner = OWNER.lock().await;
                if generation != DISPLAY_GENERATION.load(Ordering::Acquire) {
                    return;
                }
                if let Some(boot) = owner.as_mut() {
                    let ports = boot.display_paths().map_or(0, <[_]>::len);
                    for port in 0..ports {
                        let _ = boot.ack_display_hpd(port);
                    }
                }
            }
            // SAFETY: the spawner's obligations hold for the task's lifetime.
            match crate::out_of_line::boxed!(unsafe { monitor_displays(&mut displays) }).await {
                Ok(steps) => {
                    // Plane updates follow DRM commits, possibly every
                    // frame: not worth a console line each.
                    for step in steps
                        .into_iter()
                        .filter(|s| !matches!(s, MonitorStep::PlanesUpdated(_)))
                    {
                        let _ = writeln!(narf_console::Writer, "amdgpu: navi48 display {step:?}");
                    }
                }
                Err(e) => {
                    // The failed owner stays quarantined where it stopped;
                    // only a whole-device reset can reconcile its hardware.
                    // Recovery relights through a fresh monitor.
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi48 display monitor stopped: {e:?}"
                    );
                    let submitter = SUBMITTER.lock().clone();
                    if let Some(submitter) = submitter {
                        submitter.request_device_recovery("display owner quarantined");
                    }
                    return;
                }
            }
        }
    });
}

/// Make the staged surface the visible source of the pipe's running black video.
/// # Safety
/// The surface must stay allocated until a successful stop. Exclude firmware/FAMS
/// and concurrent display/hub/VM/IRQ/clock/reset/power writers.
pub async unsafe fn start_display_scanout(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::ScanoutRunning, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.start_display_scanout(pipe).await }.map(|s| *s)
}

/// Re-verify a live scanout; an underflow returns the pipe to black.
/// # Safety
/// As for `start_display_scanout`.
pub async unsafe fn check_display_scanout(
    pipe: u8,
) -> Result<u32, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.check_display_scanout(pipe).await }
}

/// Return a live pipe to black video with fetch drained and clocks gated.
/// # Safety
/// As for `start_display_scanout`.
pub async unsafe fn stop_display_scanout(pipe: u8) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owners; caller excludes external writers.
    unsafe { boot.stop_display_scanout(pipe).await }
}

/// Blank one legacy or HPO DisplayPort video stream, retaining timing/link clocks.
/// # Safety
/// Stop CPU scanout writers and exclude firmware/FAMS and concurrent display,
/// audio/packet/link/clock/power writers. Retain every allocation and translation;
/// this does not retire the PHY, sink, timing, MST topology or memory.
pub async unsafe fn blank_display_dp_stream(
    stream: crate::amdgpu_dcn401_otg::DpStream,
) -> Result<crate::amdgpu_dcn401_otg::DpBlanked, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes writers and retains memory.
    unsafe { boot.blank_display_dp_stream(stream).await }
}

/// Retire one blank DP stream encoder and acknowledge its frontend clocks off.
/// # Safety
/// Exclude CPU/firmware/FAMS and concurrent display/audio/link/power writers;
/// retain every allocation and translation. Independently retire sink/MST and
/// audio/metadata producers. Success does not retire PHYs, timing or memory.
pub async unsafe fn retire_display_dp_encoder(
    stream: crate::amdgpu_dcn401_otg::DpStream,
) -> Result<crate::amdgpu_dcn401_otg::DpEncoderRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller excludes writers and retains memory.
    unsafe { boot.retire_display_dp_encoder(stream).await }
}

/// Enable an untrained external legacy DP PHY after display clock preparation.
/// # Safety
/// Fulfil `Otg::enable_dp_phy` board/sink/cable limits, direct-port, producer and
/// writer-exclusion obligations. Retain memory/translations. No training/scanout.
pub async unsafe fn enable_display_dp_phy(
    port: usize,
    settings: crate::amdgpu_dcn401_otg::DpPhySettings,
) -> Result<crate::amdgpu_dcn401_otg::DpPhyReady, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils the documented obligations.
    unsafe { boot.enable_display_dp_phy(port, settings).await }
}

/// Disable only the retained owner's matching, still-untrained DP PHY.
/// # Safety
/// Fulfil the same direct-port, producer/writer exclusion and retention
/// obligations as `enable_display_dp_phy`. No analog power or memory release.
pub async unsafe fn disable_display_dp_phy(
    port: usize,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils the documented obligations.
    unsafe { boot.disable_display_dp_phy(port).await }
}

/// Train the retained legacy DP PHY at its current lane count and rate.
/// # Safety
/// Fulfil `Otg::train_dp_link` direct-port, board SSC, producer/writer exclusion
/// and memory-retention obligations. No scanout or automatic rate fallback.
pub async unsafe fn train_display_dp_link(
    port: usize,
    downspread: bool,
) -> Result<crate::amdgpu_dcn401_otg::DpLinkTrained, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils documented obligations.
    unsafe { boot.train_display_dp_link(port, downspread).await }
}
/// Request sink D3 and stop the matching trained, streamless legacy DP PHY.
/// # Safety
/// Fulfil `Otg::stop_dp_link` direct-port and writer/resource obligations.
pub async unsafe fn stop_display_dp_link(
    port: usize,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils documented obligations.
    unsafe { boot.stop_display_dp_link(port).await }
}
/// Prepare a native legacy DP frontend for matching staged RGB black timing.
/// # Safety
/// Fulfil `Otg::prepare_dp_frontend` direct-port, exclusive writer/clock/timing
/// and resource-retention obligations. Video and scanout remain stopped.
pub async unsafe fn prepare_display_dp_frontend(
    port: usize,
    request: crate::amdgpu_dcn401_otg::DpFrontendRequest,
) -> Result<crate::amdgpu_dcn401_otg::DpFrontendReady, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils documented obligations.
    unsafe { boot.prepare_display_dp_frontend(port, request).await }
}
/// Start native legacy SST RGB black video from the retained frontend/timing.
/// # Safety
/// Fulfil `Otg::start_dp_video` writer-exclusion and resource-lifetime contract
/// throughout the running lifetime. No memory fetcher is enabled.
pub async unsafe fn start_display_dp_video(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::DpVideoRunning, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils lifetime obligations.
    unsafe { boot.start_display_dp_video(port).await }
}
/// Blank the owned video and stop timing, retaining the prepared frontend.
/// # Safety
/// Fulfil `Otg::stop_dp_video` writer/resource lifetime obligations.
pub async unsafe fn stop_display_dp_video(
    port: usize,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils lifetime obligations.
    unsafe { boot.stop_display_dp_video(port).await }
}
/// Stop the matching blank frontend while retaining its trained DP PHY.
/// # Safety
/// Fulfil `Otg::stop_dp_frontend` writer/resource and stopped-video obligations.
pub async unsafe fn stop_display_dp_frontend(
    port: usize,
) -> Result<(), crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils documented obligations.
    unsafe { boot.stop_display_dp_frontend(port).await }
}
/// Disable the direct FRL PHY after frontend and digital-link retirement.
/// # Safety
/// Fulfil `Otg::disable_frl` direct-port, sink/SCDC/retimer, producer and
/// writer-exclusion obligations. Retain all allocations/translations;
/// forced input clocks, timing and analog power remain owned.
pub async unsafe fn disable_display_frl(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::FrlDisabled, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.disable_display_frl(port).await }
}

/// Retire the board-routed FRL digital link, retaining its PHY/root clocks.
/// # Safety
/// Fulfil `Otg::retire_frl_link` frontend, sink/SCDC/retimer, audio/metadata/
/// HDCP and writer-exclusion obligations. Retain all allocations/translations;
/// success is not PHY, root-clock or memory retirement.
pub async unsafe fn retire_display_frl_link(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::FrlLinkRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.retire_display_frl_link(port).await }
}

/// Retire the native FRL frontend, preserving link/PHY and timing clocks.
/// # Safety
/// Fulfil `Otg::retire_hdmi_frl_encoder` sink/SCDC/retimer, audio/ACR/metadata/
/// HDCP and writer-exclusion obligations. Retain all memory/translations;
/// success is not link or memory retirement.
pub async unsafe fn retire_display_hdmi_frl_encoder(
) -> Result<crate::amdgpu_dcn401_otg::FrlEncoderRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.retire_display_hdmi_frl_encoder().await }
}

/// Disable a direct TMDS HDMI transmitter after frontend/timing retirement.
/// # Safety
/// Fulfil `Otg::disable_tmds` direct-port, sink/SCDC/retimer, producer and
/// writer-exclusion obligations. Retain all allocations and translations;
/// completion proves backend/lane/TX-clock stop, not analog power gating.
pub async unsafe fn disable_display_tmds(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::TmdsDisabled, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.disable_display_tmds(port).await }
}

/// Retire one OTG and its clocks while retaining TMDS transmitters.
/// # Safety
/// Fulfil `Otg::retire_tmds_timing` frontend/audio/metadata/HDCP retirement
/// and writer-exclusion obligations. Retain all memory and translations;
/// future PHY shutdown needs fresh checks of every timing and clock user.
pub async unsafe fn retire_display_tmds_timing(
    pipe: u8,
) -> Result<crate::amdgpu_dcn401_otg::TmdsTimingRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.retire_display_tmds_timing(pipe).await }
}

/// Retire a native TMDS HDMI frontend while retaining backend/PHY/OTG clocks.
/// # Safety
/// Fulfil `Otg::retire_hdmi_tmds_encoder` sink/SCDC/retimer, audio/metadata/HDCP
/// and writer-exclusion obligations; retain every allocation and translation.
/// Success never proves link or memory retirement.
pub async unsafe fn retire_display_hdmi_tmds_encoder(
    stream: u8,
) -> Result<crate::amdgpu_dcn401_otg::HdmiTmdsRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the documented obligations.
    unsafe { boot.retire_display_hdmi_tmds_encoder(stream).await }
}

/// Disable a board-routed legacy DP SST transmitter before retiring its frontend.
/// # Safety
/// Select a direct external DP port without USB-C/ACPI PHY interlocks or SSC
/// workarounds. Stop sink/audio/metadata/HDCP/FEC producers; exclude CPU, firmware,
/// FAMS and concurrent display/link/clock/power writers. Retain all resources;
/// success proves backend-off, never analog power gating or memory retirement.
pub async unsafe fn disable_display_dp_sst(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::DpSstDisabled, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owners; caller fulfils the platform obligations.
    unsafe { boot.disable_display_dp_sst(port).await }
}

/// Drain native HPO timeslots and retire the board-routed digital link.
/// # Safety
/// Retire sink/MST bookkeeping, audio/metadata/HDCP producers and associated
/// streams. Exclude CPU/firmware/FAMS and concurrent display/link/clock/power
/// writers; retain all memory/translations. PHY output and clocks stay owned.
pub async unsafe fn retire_display_hpo_link(
    port: usize,
) -> Result<crate::amdgpu_dcn401_otg::HpoLinkRetired, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: serialized retained owner; caller fulfils the shutdown obligations.
    unsafe { boot.retire_display_hpo_link(port).await }
}

/// Disable an HPO PHY after digital-link retirement, then park its root route.
/// # Safety
/// Signal matches the inherited link. Direct external DP only, without USB-C/
/// ACPI PHY interlocks or SSC workarounds. Retire sink/MST bookkeeping, audio/
/// metadata/HDCP producers and associated streams/link. Exclude CPU/firmware/FAMS
/// and concurrent display/link/clock/power/reset writers; retain memory/translations.
/// Success does not prove analog power gating or permit memory reuse.
pub async unsafe fn disable_display_hpo_dp(
    port: usize,
    signal: crate::amdgpu_dmub_navi48::DpSignal,
) -> Result<crate::amdgpu_dcn401_otg::HpoDpDisabled, crate::amdgpu_dcn401_otg::Error> {
    let mut owner = OWNER.lock().await;
    let boot = owner
        .as_mut()
        .ok_or(crate::amdgpu_dcn401_otg::Error::Busy)?;
    // SAFETY: retained serialized owner; caller fulfils the shutdown obligations.
    unsafe { boot.disable_display_hpo_dp(port, signal).await }
}

/// Consume bounded diagnostic history from the independent IH service.
/// Hardware draining and CPU interrupt waits never hold the display-owner lock.
pub async fn poll_interrupts() -> Result<crate::amdgpu_ih7::Batch, boot::Error> {
    crate::amdgpu_navi48_interrupts::poll()
        .await
        .map_err(boot::Error::Interrupts)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn navi48_merged_frame_keeps_replaced_primary_damage() -> TestResult {
        let frame = |phys: Option<u64>, damage| Frame {
            primary: phys.map(|p| PlaneFrame::linear(p, 256, 64, 64, 0x3432_5258)),
            overlays: core::array::from_fn(|_| None),
            ticket: None,
            queued_ns: 0,
            damage,
            immediate: false,
        };
        let merged = |a: Frame, b: Frame| a.merged(b).damage;
        if merged(frame(Some(0x1000), Some(10..20)), frame(Some(0x1000), Some(30..40)))
            != Some(10..40)
            // An overlay-only frame keeps the waiting primary and its rows.
            || merged(frame(Some(0x1000), Some(10..20)), frame(None, None)) != Some(10..20)
            || merged(frame(Some(0x1000), None), frame(Some(0x1000), Some(30..40))).is_some()
            || merged(frame(Some(0x1000), Some(1..2)), frame(Some(0x2000), Some(30..40)))
                .is_some()
        {
            return TestResult::Fail("merged primary damage");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_merged_frame_keeps_replaced_primary_damage
    );

    /// An async commit's frame flips immediately only on a display that
    /// shows its primary alone (no GSL group for MPC bottom pipes), and a
    /// frame merged over another in the mailbox takes the newer commit's
    /// mode.
    fn navi48_immediate_flip_follows_the_newest_commit_without_overlays() -> TestResult {
        if !immediate_flip(true, false)
            || immediate_flip(true, true)
            || immediate_flip(false, false)
        {
            return TestResult::Fail("immediate decision");
        }
        let frame = |immediate| Frame {
            primary: Some(PlaneFrame::linear(0x1000, 256, 64, 64, 0x3432_5258)),
            overlays: core::array::from_fn(|_| None),
            ticket: None,
            queued_ns: 0,
            damage: None,
            immediate,
        };
        if !frame(false).merged(frame(true)).immediate || frame(true).merged(frame(false)).immediate
        {
            return TestResult::Fail("merged frame's mode");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_immediate_flip_follows_the_newest_commit_without_overlays
    );

    /// A color or VRR request made while the stream updater ends its pass is
    /// applied by exactly one updater: the one that ends, or a new one.
    fn navi48_stream_request_racing_the_updater_end_is_not_lost() -> TestResult {
        let (dirty, running) = (AtomicBool::new(false), AtomicBool::new(false));
        if !stream_request(&dirty, &running) || stream_request(&dirty, &running) {
            return TestResult::Fail("a request started no updater, or two");
        }
        // The pass took the first requests; one more arrives before its end.
        dirty.swap(false, Ordering::AcqRel);
        if stream_request(&dirty, &running) || !stream_pass_done(&dirty, &running) {
            return TestResult::Fail("a request during the pass was lost");
        }
        // Nothing new: the updater ends, and the next request starts one.
        dirty.swap(false, Ordering::AcqRel);
        if stream_pass_done(&dirty, &running) || !stream_request(&dirty, &running) {
            return TestResult::Fail("the updater did not end cleanly");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_stream_request_racing_the_updater_end_is_not_lost
    );

    fn navi48_presenter_drain_requires_no_local_or_queued_frame() -> TestResult {
        let slot = PresentSlot::new();
        assert!(slot.drained());
        slot.presenting.store(true, Ordering::Release);
        assert!(!slot.drained());
        slot.presenting.store(false, Ordering::Release);
        *slot.next.lock() = Some(Frame {
            primary: None,
            overlays: core::array::from_fn(|_| None),
            ticket: None,
            queued_ns: 0,
            damage: None,
            immediate: false,
        });
        assert!(!slot.drained());
        slot.presenting.store(true, Ordering::Release);
        let local = slot.next.lock().take();
        assert!(!slot.drained());
        drop(local);
        slot.presenting.store(false, Ordering::Release);
        assert!(slot.drained());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-pm",
        navi48_presenter_drain_requires_no_local_or_queued_frame
    );

    fn navi48_cursor_gate_retires_pending_and_local_task_pins() -> TestResult {
        use crate::amdgpu_gem::{GemState, VramHeap};
        const CARD: u32 = 0xfeec;
        struct Registered;
        impl Drop for Registered {
            fn drop(&mut self) {
                crate::amdgpu_gem::unregister_vram_heap(CARD);
            }
        }
        let mut memory = alloc::vec![0u8; 4 * 4096];
        let map = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(0xb700_0000),
            virt: memory.as_mut_ptr() as u64,
            len: memory.len() as u64,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        // SAFETY: test RAM lives beyond all BOs, pins and the registered heap.
        let pool =
            unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8_0000_0000) }.unwrap();
        crate::amdgpu_gem::register_vram_heap(
            CARD,
            VramHeap {
                pool,
                fb_base: 0x8_0000_0000,
                fb_offset: 0x9_0000_0000,
                unmapped: None,
            },
        );
        let _registered = Registered;
        let gem = GemState::for_card(CARD);
        let (handle, pitch, _) = gem.create_dumb(64, 64, 32).unwrap();
        let object = gem.object(handle).unwrap();
        let image = Arc::new(CursorImage {
            width: 1,
            height: 1,
            pixels: alloc::vec![0xffff_ffff],
        });
        let slot = narf_lib::sync::IrqSafeSpinLock::new(DrmCursor {
            image: Some(image.clone()),
            pending: Some((
                GemCursor {
                    pin: narf_lib::tcb_arena::TcbArc::new(
                        crate::amdgpu_gem::GemObject::pin_scanout(&object).unwrap(),
                    ),
                    offset: 0,
                    pitch,
                    width: 64,
                    height: 64,
                },
                (10, 20),
            )),
            running: true,
            ..DrmCursor::OFF
        });
        let task = slot.lock().pending.clone();
        gate_cursor(&slot);
        {
            let c = slot.lock();
            assert!(c.pending.is_none() && !c.drained());
            assert_eq!(c.image.as_deref(), Some(image.as_ref()));
        }
        assert!(object.pinned());
        drop(task);
        assert!(!object.pinned());
        slot.lock().running = false;
        assert!(slot.lock().drained());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-pm",
        navi48_cursor_gate_retires_pending_and_local_task_pins
    );

    fn hd() -> Timing {
        Timing {
            pixel_clock_khz: 148500,
            h_active: 1920,
            h_total: 2200,
            h_front_porch: 88,
            h_sync_width: 44,
            v_active: 1080,
            v_total: 1125,
            v_front_porch: 4,
            v_sync_width: 5,
            h_sync_positive: true,
            v_sync_positive: true,
        }
    }
    fn board(n: usize) -> (Target, ConnectorType, usize) {
        (Target::Board(n), ConnectorType::DisplayPort, n)
    }

    fn navi48_dark_sst_connector_preserves_disable_and_invalidates_replacement() -> TestResult {
        let timing = hd();
        let target = Target::Board(2);
        let mut output = boot::SstOutput {
            port: 2,
            edid: alloc::vec![0; 256],
            modes: alloc::vec![timing],
            vrr_capable: false,
        };
        let mut o = Outputs::new();
        o.reshape(&[(target, ConnectorType::DisplayPort, 0)]);
        o.crtcs[0].active = false;
        assert!(o
            .connector_mut(target)
            .unwrap()
            .reconcile_sst(Some(&output)));
        o.assign_routes();
        assert_eq!(o.crtcs[0].route, Some(target));
        assert!(o.connector(target).unwrap().present && o.published(0).is_none());
        assert!(!o.crtcs[0].published_active());
        let wire = crate::amdgpu_navi48_kms::timing_wire(&timing);
        assert_eq!(o.find_mode(0, None, &wire), Some(timing));
        o.crtcs[0].requested = Some(timing);
        let x = o.connector_mut(target).unwrap();
        assert!(!x.observe_sst_hpd(true));
        assert!(!x.observe_sst_hpd(false));
        assert!(!o.connector(target).unwrap().present && o.offered(0, None).is_empty());
        assert_eq!(o.crtcs[0].requested, Some(timing));
        let x = o.connector_mut(target).unwrap();
        assert!(x.observe_sst_hpd(true));
        assert!(!x.observe_sst_hpd(true));
        assert!(!x.reconcile_sst(Some(&output)));
        assert!(!o.crtcs[0].active && o.published(0).is_none());
        assert_eq!(o.crtcs[0].requested, Some(timing));
        assert_eq!(o.find_mode(0, None, &wire), Some(timing));
        // Extension changes invalidate requests even with an identical base.
        output.edid[128] = 1;
        output.modes.clear();
        assert!(o
            .connector_mut(target)
            .unwrap()
            .reconcile_sst(Some(&output)));
        o.invalidate(target, false);
        assert!(o.connector(target).unwrap().present && !o.crtcs[0].active);
        assert!(o.crtcs[0].requested.is_none() && o.offered(0, None).is_empty());
        let mut initially_absent = ConnectorState::new(target, ConnectorType::DisplayPort, 0);
        assert!(initially_absent.observe_sst_hpd(true));
        assert!(!initially_absent.observe_sst_hpd(true));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_dark_sst_connector_preserves_disable_and_invalidates_replacement
    );

    /// A display's Colorspace and HDR metadata are its routed connector's,
    /// kept across reshaping; an HDR blob of the wrong size is none; only
    /// board connectors carry them.
    fn navi48_connector_color_follows_the_route() -> TestResult {
        let target = Target::Board(0);
        let mut o = Outputs::new();
        o.reshape(&[board(0)]);
        let mut blob = alloc::vec![0u8; 32];
        blob[4] = 2;
        {
            let c = o.connector_mut(target).unwrap();
            c.colorspace = 9;
            c.hdr = Some(blob.clone());
        }
        if connector_color(&o, 0) != (0, None) {
            return TestResult::Fail("unrouted display");
        }
        o.crtcs[0].route = Some(target);
        let want = crate::amdgpu_hdr::HdrOutputMetadata::from_blob(&blob).ok();
        if connector_color(&o, 0) != (9, want) {
            return TestResult::Fail("routed connector's color");
        }
        o.reshape(&[board(0), board(1)]);
        if connector_color(&o, 0) != (9, want) {
            return TestResult::Fail("color across reshape");
        }
        o.connector_mut(target).unwrap().hdr = Some(alloc::vec![0; 30]);
        if connector_color(&o, 0) != (9, None) {
            return TestResult::Fail("malformed metadata");
        }
        if !color_connector(target) || !color_connector(Target::Mst(0, 0)) {
            return TestResult::Fail("color connectors");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_connector_color_follows_the_route
    );

    /// DRM's "max bpc" stays with its connector (board or MST end device,
    /// 16 until set, kept across reshaping); a lighting hands every
    /// connector's to the selection (`set_requested_bpc`) and records the
    /// routed one's on the CRTCs it lights, and a later change is a modeset
    /// of the display driving that connector only.
    fn navi48_connector_max_bpc_relights_its_display() -> TestResult {
        let (sst, mst) = (Target::Board(0), Target::Mst(1, 2));
        let mst_shape = (mst, ConnectorType::DisplayPort, MST_INDEX + 2);
        let mut o = Outputs::new();
        o.reshape(&[board(0), mst_shape]);
        if o.connectors.iter().any(|c| c.max_bpc != 16) {
            return TestResult::Fail("initial max bpc");
        }
        o.crtcs[0].route = Some(sst);
        o.crtcs[1].route = Some(mst);
        o.connector_mut(mst).unwrap().max_bpc = 10;
        o.stage_requested_bpc(|k| k == 0);
        let staged = (
            boot::requested_bpc(0, None),
            boot::requested_bpc(1, Some(2)),
            o.crtcs[0].lit_bpc,
            o.crtcs[1].lit_bpc,
        );
        // Unlit and unrouted CRTCs compare nothing.
        let unlit = (0..4).any(|k| o.max_bpc_changed(k));
        o.connector_mut(sst).unwrap().max_bpc = 12;
        o.reshape(&[board(0), board(1), mst_shape]);
        let kept = o.connector(sst).map(|c| c.max_bpc) == Some(12)
            && o.connector(mst).map(|c| c.max_bpc) == Some(10);
        let changed = o.max_bpc_changed(0) && !o.max_bpc_changed(1);
        o.stage_requested_bpc(|k| k < 2);
        let settled = !o.max_bpc_changed(0)
            && !o.max_bpc_changed(1)
            && boot::requested_bpc(0, None) == 12
            && o.crtcs[1].lit_bpc == Some(10);
        boot::set_requested_bpc(0, None, 16);
        boot::set_requested_bpc(1, Some(2), 16);
        if staged != (16, 10, Some(16), None) || unlit {
            return TestResult::Fail("staged max bpc");
        }
        if !kept || !changed || !settled {
            return TestResult::Fail("max bpc change");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_connector_max_bpc_relights_its_display
    );

    /// A board sink's FreeSync capability follows its discovery (published
    /// as "vrr_capable"), survives reshaping, and goes with the sink; a
    /// CRTC's VRR_ENABLED request is DRM's and starts off.
    fn navi48_connector_vrr_capability_follows_discovery() -> TestResult {
        let target = Target::Board(0);
        let mut output = boot::SstOutput {
            port: 0,
            edid: alloc::vec![0; 128],
            modes: alloc::vec![hd()],
            vrr_capable: true,
        };
        let mut o = Outputs::new();
        o.reshape(&[board(0)]);
        assert!(o.crtcs.iter().all(|c| !c.vrr));
        o.connector_mut(target)
            .unwrap()
            .reconcile_sst(Some(&output));
        assert!(o.connector(target).unwrap().vrr_capable);
        o.reshape(&[board(0), board(1)]);
        assert!(o.connector(target).unwrap().vrr_capable);
        output.vrr_capable = false;
        o.connector_mut(target)
            .unwrap()
            .reconcile_sst(Some(&output));
        assert!(!o.connector(target).unwrap().vrr_capable);
        output.vrr_capable = true;
        o.connector_mut(target)
            .unwrap()
            .reconcile_sst(Some(&output));
        o.connector_mut(target).unwrap().observe_sst_hpd(false);
        assert!(!o.connector(target).unwrap().vrr_capable);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_connector_vrr_capability_follows_discovery
    );

    fn navi48_retraining_refreshes_published_modes_and_drops_invalid_requests() -> TestResult {
        let timing = hd();
        let faster = Timing {
            pixel_clock_khz: 594000,
            ..timing
        };
        let mut o = Outputs::new();
        o.reshape(&[board(0)]);
        o.connectors[0].present = true;
        o.assign_routes();
        let c = &mut o.crtcs[0];
        c.shown = Some(([1; 128], timing, alloc::vec![timing, faster]));
        c.requested = Some(faster);
        c.retrained([1; 128], timing, alloc::vec![timing]);
        assert_eq!(o.offered(0, None), &[timing]);
        assert!(o.crtcs[0].requested.is_none() && o.crtcs[0].published_active());
        assert_eq!(o.published(0).unwrap().1, timing);
        o.crtcs[0].requested = Some(timing);
        o.crtcs[0].retrained([1; 128], timing, alloc::vec![timing]);
        assert_eq!(o.crtcs[0].requested, Some(timing));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_retraining_refreshes_published_modes_and_drops_invalid_requests
    );

    fn navi48_mst_disabled_connector_survives_hotplug() -> TestResult {
        let id = boot::MstOutputId {
            root: [1; 16],
            branch: [2; 16],
            lct: 2,
            rad: [0; 8],
            port: 3,
        };
        let mut output = boot::MstOutput {
            id,
            sink: Some(crate::dp_mst_mgr::Sink { branch: 1, port: 3 }),
            edid: alloc::vec![0; 256],
            modes: Vec::new(),
            dsc: None,
        };
        let timing = hd();
        let target = Target::Mst(0, 1);
        let mut o = Outputs::new();
        o.reshape(&[(target, ConnectorType::DisplayPort, MST_INDEX + 1)]);
        output.modes.push(timing);
        let reconcile = |o: &mut Outputs, output: &boot::MstOutput| {
            let (reset, changed) = o.connector_mut(target).unwrap().reconcile_mst(Some(output));
            if reset || changed {
                o.invalidate(target, reset);
            }
        };
        reconcile(&mut o, &output);
        o.assign_routes();
        o.crtcs[0].shown = Some(([0; 128], timing, alloc::vec![timing]));
        o.crtcs[0].requested = Some(timing);
        o.crtcs[0].active = false;
        let mut considered = 0;
        // Downstream disconnect drives a reprobe even with no wanted CRTC.
        assert!(needs_relight(true, 0, 0, &mut considered));
        output.sink = None;
        output.edid.clear();
        reconcile(&mut o, &output);
        assert!(o.published(0).is_none());
        assert!(o.offered(0, None).is_empty());
        assert!(!o.crtcs[0].active);
        assert_eq!(o.crtcs[0].requested, Some(timing));
        // DRM's explicit routing survives the device leaving.
        o.route(0, Some(target));
        o.assign_routes();
        assert_eq!(o.crtcs[0].route, Some(target));
        // The same connector and EDID return with a different branch index.
        output.sink = Some(crate::dp_mst_mgr::Sink { branch: 2, port: 3 });
        output.edid.resize(256, 0);
        reconcile(&mut o, &output);
        assert!(o.published(0).is_none());
        o.crtcs[0].shown = None;
        assert_eq!(o.offered(0, None), &[timing]);
        let wire = crate::amdgpu_navi48_kms::timing_wire(&timing);
        assert_eq!(o.find_mode(0, None, &wire), Some(timing));
        assert!(!o.crtcs[0].active);
        o.crtcs[0].requested = Some(timing);
        assert!(!needs_relight(false, 0, 0, &mut considered));
        o.crtcs[0].active = true;
        assert!(needs_relight(false, 1, 0, &mut considered));
        // A different monitor on this connector retains disabled state but
        // loses stale modes. Reassigning the slot resets old DRM requests.
        o.crtcs[0].active = false;
        output.edid[128] = 1; // same base block, changed extension modes
        output.modes.clear(); // a reprobe invalidates admission too
        reconcile(&mut o, &output);
        assert!(!o.crtcs[0].active && o.crtcs[0].shown.is_none());
        assert!(o.crtcs[0].requested.is_none());
        assert!(o.find_mode(0, None, &wire).is_none());
        output.id.branch = [3; 16];
        reconcile(&mut o, &output);
        assert!(o.crtcs[0].active && o.crtcs[0].requested.is_none());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_mst_disabled_connector_survives_hotplug
    );

    /// Linux-style routing: connectors (board ports beside an MST branch's
    /// end devices) take CRTCs automatically in connector order and keep
    /// them while plugged; DRM routes any connector to any CRTC, moving it
    /// off its old CRTC and parking a displaced one; reshaping drops routes
    /// to vanished connectors; restore returns to automatic routing.
    fn navi48_outputs_route_connectors_to_any_crtc() -> TestResult {
        let shape = [
            board(0),
            (Target::Board(1), ConnectorType::HdmiA, 1),
            (Target::Mst(0, 0), ConnectorType::DisplayPort, MST_INDEX),
            (Target::Mst(0, 1), ConnectorType::DisplayPort, MST_INDEX + 1),
            (Target::Mst(0, 2), ConnectorType::DisplayPort, MST_INDEX + 2),
        ];
        let mut o = Outputs::new();
        o.reshape_mst(&shape, &[0]);
        for t in [Target::Board(1), Target::Mst(0, 0), Target::Mst(0, 2)] {
            o.connector_mut(t).unwrap().present = true;
        }
        o.assign_routes();
        let routes = |o: &Outputs| o.crtcs.iter().map(|c| c.route).collect::<Vec<_>>();
        assert_eq!(
            routes(&o),
            [
                Some(Target::Board(1)),
                Some(Target::Mst(0, 0)),
                Some(Target::Mst(0, 2)),
                None
            ]
        );
        // A new end device takes the free CRTC; running ones keep theirs.
        o.connector_mut(Target::Mst(0, 1)).unwrap().present = true;
        o.assign_routes();
        assert_eq!(o.crtcs[3].route, Some(Target::Mst(0, 1)));
        // KMS ids: board ordinals, MST slots past them.
        let id = crate::amdgpu_navi48_kms::connector_id;
        assert_eq!(o.target_of_id(id(1)), Some(Target::Board(1)));
        assert_eq!(o.target_of_id(id(MST_INDEX + 2)), Some(Target::Mst(0, 2)));
        assert_eq!(o.target_of_id(id(7)), None);
        // DRM moves the HDMI sink to CRTC 3: CRTC 0 is left explicitly
        // empty and CRTC 3's end device parked, so neither is refilled.
        o.crtcs[3].requested = Some(hd());
        o.route(3, Some(Target::Board(1)));
        o.assign_routes();
        assert_eq!(
            routes(&o),
            [
                None,
                Some(Target::Mst(0, 0)),
                Some(Target::Mst(0, 2)),
                Some(Target::Board(1))
            ]
        );
        assert!(o.crtcs[0].explicit && o.crtcs[3].explicit);
        assert!(o.crtcs[3].requested.is_none(), "old connector's mode kept");
        assert!(o.connector(Target::Mst(0, 1)).unwrap().parked);
        // A timing is validated on the connector the request routes to.
        let wire = crate::amdgpu_navi48_kms::timing_wire(&hd());
        o.connector_mut(Target::Mst(0, 1)).unwrap().modes = alloc::vec![hd()];
        assert!(o.find_mode(3, None, &wire).is_none());
        assert_eq!(o.find_mode(3, Some(Target::Mst(0, 1)), &wire), Some(hd()));
        // An unplugged automatic route is dropped; an explicit one stays.
        o.connector_mut(Target::Mst(0, 0)).unwrap().present = false;
        o.connector_mut(Target::Board(1)).unwrap().present = false;
        o.assign_routes();
        assert_eq!(o.crtcs[1].route, None);
        assert_eq!(o.crtcs[3].route, Some(Target::Board(1)));
        // The branch leaves: its connectors and routes go.
        o.reshape_mst(&shape[..2], &[]);
        assert!(o
            .crtcs
            .iter()
            .all(|c| !matches!(c.route, Some(Target::Mst(..)))));
        assert!(o.mst_ports().is_empty());
        // Console restore: automatic routing again.
        for c in o.crtcs.iter_mut() {
            c.explicit = false;
        }
        o.connector_mut(Target::Board(1)).unwrap().present = true;
        o.crtcs[3].route = None;
        o.assign_routes();
        assert_eq!(o.crtcs[0].route, Some(Target::Board(1)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_outputs_route_connectors_to_any_crtc
    );

    /// The monitor drops an unplugged branch from inside its loop over the
    /// MST root ports, so OUTPUTS has to be free in that loop's body.
    fn navi48_mst_root_loop_leaves_outputs_unlocked() -> TestResult {
        let saved = core::mem::replace(&mut OUTPUTS.lock().mst, alloc::vec![0, 2]);
        let (mut seen, mut free) = (Vec::new(), true);
        for port in mst_root_ports() {
            seen.push(port);
            match OUTPUTS.try_lock() {
                Some(mut outputs) => outputs.mst.retain(|&p| p != port),
                None => free = false,
            }
        }
        let left = core::mem::replace(&mut OUTPUTS.lock().mst, saved);
        if !free {
            return TestResult::Fail("the loop holds OUTPUTS");
        }
        if seen != [0, 2] || !left.is_empty() {
            return TestResult::Fail("the loop missed a root port");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_mst_root_loop_leaves_outputs_unlocked
    );

    /// A frame the native display cannot take still completes its
    /// flip-complete event, and the 24-bit OTG frame count extends across
    /// its wrap and a relight into DRM's vblank count.
    fn navi48_present_completes_refused_flip_and_extends_vblanks() -> TestResult {
        use crate::drm::card::flips;
        const XRGB8888: u32 = 0x3432_5258;
        // On every display: its own flip log, its own refusal.
        for display in 0..4 {
            let ticket = flips(display).lock().reserve();
            if native_present_ready(display) {
                return TestResult::Fail("test kernel unexpectedly presents natively");
            }
            if present_frame(display, 0x1000, 64, 16, 16, Some(ticket), XRGB8888) {
                return TestResult::Fail("frame taken without a native display");
            }
            if flips(display).lock().stamp(ticket).is_none() {
                return TestResult::Fail("refused frame left its event waiting");
            }
        }
        if native_present_ready(4) || present_frame(9, 0x1000, 64, 16, 16, None, XRGB8888) {
            return TestResult::Fail("display out of range presents");
        }
        use crate::amdgpu_dcn401_otg::VblankPhase;
        let phase = |count| VblankPhase {
            count,
            start_ns: -1_000,
            end_ns: 500_000,
            period_ns: 16_000_000,
        };
        let first = extend_vblank(None, phase(0xff_fff0), 10_000_000);
        let wrapped = extend_vblank(Some(first), phase(0x10), 20_000_000);
        if first.time.count != 0xff_fff0
            || wrapped.time.count - first.time.count != 0x20
            || wrapped.time.start_ns != 20_000_000 - 1_000
            || wrapped.time.ns != 20_500_000
        {
            return TestResult::Fail("frame count wrap not extended");
        }
        // A relit display's restarted frame count continues the count.
        let relit = extend_vblank(
            Some(VblankClock {
                raw: None,
                ..wrapped
            }),
            phase(3),
            30_000_000,
        );
        if relit.time.count != wrapped.time.count + 1 {
            return TestResult::Fail("relight did not continue the count");
        }
        // Carried forward while the owner is busy, a second at most.
        let t = extrapolate_vblank(relit, 30_000_000 + 2 * 16_000_000);
        if t.map(|t| t.count) != Some(relit.time.count + 2)
            || extrapolate_vblank(relit, 30_000_000 + 1_100_000_000).is_some()
        {
            return TestResult::Fail("extrapolation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_present_completes_refused_flip_and_extends_vblanks
    );

    /// The monitor relights for a new sink, a returning sink or CRTC, or a
    /// requested change, and never again for a sink the last lighting left
    /// dark (it did not fit).
    fn navi48_monitor_relights_only_for_new_sinks_and_changes() -> TestResult {
        // Boot lit outputs 0 and 2; output 1 was plugged but did not fit.
        let mut considered = 0b111;
        // (requested change, plugged and wanted, lit, relight expected).
        let steps: [(bool, u8, u8, bool); 8] = [
            // Nothing changed: outputs 0, 2 run, 1 stays dark.
            (false, 0b111, 0b101, false),
            // Output 2's sink left (and was torn down): no relight.
            (false, 0b011, 0b001, false),
            // It returns: new again.
            (false, 0b111, 0b001, true),
            // Lit again with 0 and 2; DRM switches output 0 off (torn down).
            (false, 0b110, 0b100, false),
            // DRM switches it back on.
            (false, 0b111, 0b100, true),
            // Relit; nothing changes.
            (false, 0b111, 0b101, false),
            // A requested mode on a running display.
            (true, 0b111, 0b101, true),
            // A fourth sink appears.
            (false, 0b1111, 0b101, true),
        ];
        for (changed, wanted, lit, want) in steps {
            if needs_relight(changed, wanted, lit, &mut considered) != want {
                return TestResult::Fail("relight decision");
            }
            if want {
                // The relighting considers every wanted sink.
                considered = wanted;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_monitor_relights_only_for_new_sinks_and_changes
    );

    /// Automatic recovery follows amdgpu.gpu_recovery and the per-boot
    /// budget, once per submitter generation.
    fn navi48_automatic_recovery_is_budgeted_once_per_generation() -> TestResult {
        use core::sync::atomic::AtomicBool;
        __reset_automatic_recoveries();
        // SAFETY: model only; nothing is spawned by `decide_recovery`.
        unsafe { set_automatic_recovery(false) };
        let generation = AtomicBool::new(false);
        assert_eq!(decide_recovery(&generation), RecoveryDecision::Disabled);
        assert_eq!(
            decide_recovery(&generation),
            RecoveryDecision::AlreadyRequested
        );
        // SAFETY: as above.
        unsafe { set_automatic_recovery(true) };
        for _ in 0..MAX_AUTOMATIC_RECOVERIES {
            let fresh = AtomicBool::new(false);
            assert_eq!(decide_recovery(&fresh), RecoveryDecision::Recover);
            assert_eq!(decide_recovery(&fresh), RecoveryDecision::AlreadyRequested);
        }
        let last = AtomicBool::new(false);
        assert_eq!(decide_recovery(&last), RecoveryDecision::LimitReached);
        // SAFETY: as above.
        unsafe { set_automatic_recovery(false) };
        __reset_automatic_recoveries();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_automatic_recovery_is_budgeted_once_per_generation
    );

    /// After an SDMA0 reset, the clears the ring held past where it
    /// stopped go back to the queue's front, in order and unsignalled;
    /// those it completed are forgotten, and a drain starts only if none
    /// runs.
    fn navi48_sdma_reset_requeues_skipped_clears() -> TestResult {
        use core::sync::atomic::Ordering;
        let progress: SdmaProgress = Arc::new(|| Some(0));
        let clear = |address, seq: u64| {
            let fence = TcbArc::new(ClearFence::new(progress.clone()));
            fence.seq.store(seq, Ordering::Release);
            Clear {
                work: if address == 0x3000 {
                    // Copies requeue exactly like fills.
                    Work::Copy {
                        src: address,
                        dst: 0x9000,
                        bytes: 4096,
                        flags: 0,
                        upload: None,
                    }
                } else {
                    Work::Fill {
                        address,
                        bytes: 4096,
                    }
                },
                fence,
                _held: None,
            }
        };
        let mut state = ClearState::default();
        state
            .inflight
            .extend([clear(0x1000, 4), clear(0x2000, 5), clear(0x3000, 5)]);
        state.queued.push_back(clear(0x4000, u64::MAX));
        drop(state.take_completed(3));
        if state.inflight.len() != 3 {
            return TestResult::Fail("retired clears not yet done");
        }
        if !state.requeue(4).0 || state.requeue(4).0 {
            return TestResult::Fail("drain start");
        }
        let queued: Vec<(u64, u64)> = state
            .queued
            .iter()
            .map(|c| {
                let address = match c.work {
                    Work::Fill { address, .. } | Work::Copy { src: address, .. } => address,
                };
                (address, c.fence.seq.load(Ordering::Acquire))
            })
            .collect();
        if !state.inflight.is_empty()
            || queued != [(0x2000, u64::MAX), (0x3000, u64::MAX), (0x4000, u64::MAX)]
            || state
                .queued
                .iter()
                .any(|c| narf_filesystem::DrmFence::is_signalled(&*c.fence))
        {
            return TestResult::Fail("requeued clears");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_sdma_reset_requeues_skipped_clears
    );

    fn navi48_monitor_finishes_retirement_before_reactivation() -> TestResult {
        let mut output = CrtcState::new();
        output.active = false;
        output.retiring = true;
        // DRM asks to reactivate while CPU withdrawal or native stop waits.
        output.active = true;
        assert!(!output.published_active());
        // Finishing retirement removes the old pipe and makes it newly wanted.
        let mut considered = 0b1111 & !(1 << 3);
        assert!(needs_relight(false, 0b1111, 0b0111, &mut considered));
        // Adoption after a successful relight restores publication.
        output.retiring = false;
        assert!(output.published_active());
        // Resume a higher-numbered interrupted pipe before health checks can
        // select another owner or a shared-link notification can start a relight.
        assert_eq!(monitor_order(0b1000, 4).collect::<Vec<_>>(), [3, 0, 1, 2]);
        assert_eq!(monitor_order(0b1010, 4).collect::<Vec<_>>(), [1, 3, 0, 2]);
        assert_eq!(monitor_order(0, 4).collect::<Vec<_>>(), [0, 1, 2, 3]);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_monitor_finishes_retirement_before_reactivation
    );

    /// Clears batch front-first into jobs of at most 32 fill packets, and
    /// a clear's fence waits for SDMA0 to reach its job, unless the device
    /// is gone.
    fn navi48_vram_clears_batch_in_order() -> TestResult {
        use narf_filesystem::DrmFence;
        const GIB: u64 = 1 << 30;
        if clear_batch([4096u64; 40].into_iter()) != 32
            || clear_batch([31 * GIB, GIB, 4096].into_iter()) != 2
            || clear_batch([GIB + 4, 31 * GIB].into_iter()) != 1
            || clear_batch([4096, 32 * GIB].into_iter()) != 1
            || clear_batch(core::iter::empty()) != 1
        {
            return TestResult::Fail("clear batching");
        }
        let progress: SdmaProgress = Arc::new(|| Some(0));
        let request = |work| Clear {
            work,
            fence: TcbArc::new(ClearFence::new(progress.clone())),
            _held: None,
        };
        let fill = || {
            request(Work::Fill {
                address: 0x10,
                bytes: 4096,
            })
        };
        let copy = || {
            request(Work::Copy {
                src: 0x10,
                dst: 0x9000,
                bytes: 4096,
                flags: 0,
                upload: None,
            })
        };
        if work_batch([fill(), fill(), copy(), fill()].iter()) != 2
            || work_batch([copy(), copy()].iter()) != 1
            || work_batch([copy(), fill()].iter()) != 1
            || copy().work.op()
                != (crate::amdgpu_sdma_navi48::KernelOp::Copy {
                    src: 0x10,
                    dst: 0x9000,
                    bytes: 4096,
                    flags: 0,
                })
        {
            return TestResult::Fail("copy batching");
        }
        if !clear_fits(0x10, 32 * GIB)
            || clear_fits(0x10, 32 * GIB + 4)
            || clear_fits(0x12, 4)
            || clear_fits(0x10, 6)
            || clear_fits(0x10, 0)
        {
            return TestResult::Fail("clear validation");
        }
        // A fence follows SDMA0's own completed sequence (wrapping), and
        // unreadable progress stays pending; explicit refusal signals it.
        let done = Arc::new(core::sync::atomic::AtomicU64::new(u64::from(u32::MAX - 1)));
        let seen = done.clone();
        let fence = ClearFence::new(Arc::new(move || {
            let d = seen.load(Ordering::Acquire);
            (d != u64::MAX).then_some(d as u32)
        }));
        if fence.is_signalled() {
            return TestResult::Fail("unqueued clear signalled");
        }
        fence.seq.store(1, Ordering::Release);
        let early = fence.is_signalled();
        done.store(0, Ordering::Release);
        let before = fence.is_signalled();
        done.store(1, Ordering::Release);
        let reached = fence.is_signalled();
        done.store(u64::MAX, Ordering::Release);
        let vanished = fence.is_signalled();
        let refused = ClearFence::new(Arc::new(|| Some(0)));
        refused.gone.store(true, Ordering::Release);
        if early || before || !reached || vanished || !refused.is_signalled() {
            return TestResult::Fail("clear fence against SDMA0's sequence");
        }
        // A refused clear is an error, not a completion; one collected as
        // complete stays so when the progress behind it is gone.
        if refused.status() >= 0 || fence.status() != 0 {
            return TestResult::Fail("status of a refused or pending clear");
        }
        let gone = TcbArc::new(ClearFence::new(Arc::new(|| None)));
        gone.seq.store(1, Ordering::Release);
        let mut state = ClearState::default();
        state.inflight.push_back(Clear {
            fence: gone.clone(),
            ..fill()
        });
        if gone.is_signalled()
            || !state.take_completed(0).is_empty()
            || gone.is_signalled()
            || state.take_completed(1).len() != 1
            || gone.status() != 1
        {
            return TestResult::Fail("a collected clear did not stay complete");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_vram_clears_batch_in_order
    );

    fn navi48_handoff_distinguishes_primary_and_secondary_apertures() -> TestResult {
        let fb = GenericFb::new(0x1100, 16, 4, 64, 32);
        if framebuffer_range(0x1000..0x2000, Some(fb)) != Ok(Some(0x1100..0x1200))
            || framebuffer_range(0x2000..0x3000, Some(fb)) != Ok(None)
            || framebuffer_range(0x1000..0x2000, None) != Ok(None)
        {
            return TestResult::Fail("boot framebuffer classification");
        }
        for fb in [
            GenericFb { addr: 0x1f80, ..fb },
            GenericFb { addr: 0xf80, ..fb },
            GenericFb {
                addr: u64::MAX - 4,
                ..fb
            },
            GenericFb { pitch: 32, ..fb },
            GenericFb { height: 0, ..fb },
        ] {
            if framebuffer_range(0x1000..0x2000, Some(fb)) != Err(Error::InvalidFramebuffer) {
                return TestResult::Fail("invalid/partial framebuffer admitted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_handoff_distinguishes_primary_and_secondary_apertures
    );

    fn navi48_training_refuses_live_firmware_in_overwritten_prefix() -> TestResult {
        let mut region = vram::Protected {
            owner: vram::Owner::OtherClient,
            range: 4096..8192,
        };
        if training_clients(core::slice::from_ref(&region)).is_err() {
            return TestResult::Fail("inventoried display reader refused");
        }
        for owner in [
            vram::Owner::Dmub,
            vram::Owner::FirmwareUsage,
            vram::Owner::DriverUsage,
            vram::Owner::FirmwareTail,
            vram::Owner::FirmwareRuntime,
        ] {
            region.owner = owner;
            if training_clients(core::slice::from_ref(&region))
                != Err(Error::Memory(vram::Error::Busy))
            {
                return TestResult::Fail("training would overwrite live firmware");
            }
        }
        region.range = (32 << 20)..(33 << 20);
        if training_clients(core::slice::from_ref(&region)).is_err() {
            return TestResult::Fail("nonoverlapping firmware refused");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi48",
        navi48_training_refuses_live_firmware_in_overwritten_prefix
    );

    /// A plane format request is recorded per CRTC and reset with the
    /// console; restore and a failed relight return XRGB8888. A format of
    /// the depth the display's offered timings were admitted at needs
    /// nothing more; another is DML-admitted against the lit configuration:
    /// two 3840x2160 533.25 MHz streams on a two-channel 456 MHz UCLK board
    /// (a Linux DML21 multi_vectors.txt plan at 4 bytes) take RGB565 on one
    /// of them but not FP16, by the port's DML21 admission (Linux rejects
    /// both streams at FP16 in format_vectors.txt).
    fn navi48_plane_formats_request_and_admit() -> TestResult {
        const XR24: u32 = 0x3432_5258;
        const XR30: u32 = 0x3033_5258;
        const AB30: u32 = 0x3033_4241;
        const RG16: u32 = 0x3631_4752;
        const XR4H: u32 = 0x4834_5258;
        const RA24: u32 = 0x3432_4152;
        let saved: [_; 4] = {
            let o = OUTPUTS.lock();
            core::array::from_fn(|k| {
                let c = &o.crtcs[k];
                (c.format, c.admitted, c.shown.clone(), c.route)
            })
        };
        let restore = || {
            let mut o = OUTPUTS.lock();
            for (c, (format, admitted, shown, route)) in o.crtcs.iter_mut().zip(saved.clone()) {
                (c.format, c.admitted, c.shown, c.route) = (format, admitted, shown, route);
            }
        };
        let result = (|| {
            if !request_display_format(1, XR30)
                || OUTPUTS.lock().crtcs[1].format != SurfaceFormat::Xrgb2101010
                || request_display_format(4, XR24)
                || request_display_format(1, RA24)
                || OUTPUTS.lock().crtcs[1].format != SurfaceFormat::Xrgb2101010
            {
                return TestResult::Fail("format requests");
            }
            let soc = dml::Soc {
                umc_channels: 2,
                uclk_khz: 456_000,
                fclk_khz: [300_000, 2_500_000],
                dcfclk_khz: [200_000, 1_564_000],
                socclk_khz: 300_000,
                dispclk_max_khz: 2_000_000,
                dppclk_max_khz: 2_000_000,
                dentist_vco_khz: 4_500_000,
                dchub_refclk_khz: 50_000,
            };
            let timing = Timing {
                pixel_clock_khz: 533_250,
                h_active: 3840,
                h_total: 4000,
                h_front_porch: 48,
                h_sync_width: 32,
                v_active: 2160,
                v_total: 2222,
                v_front_porch: 3,
                v_sync_width: 5,
                h_sync_positive: true,
                v_sync_positive: true,
            };
            let mode = crate::amdgpu_navi48_boot::plane_mode(timing, SurfaceFormat::Xrgb8888);
            {
                let mut o = OUTPUTS.lock();
                for c in o.crtcs.iter_mut() {
                    (c.admitted, c.shown, c.route) = (None, None, None);
                }
            }
            // Dark: only the 4-byte formats the offered timings assume.
            if !display_admits_format(0, None, None, AB30)
                || display_admits_format(0, None, None, RG16)
                || display_admits_format(0, None, None, XR4H)
                || display_admits_format(0, None, None, RA24)
            {
                return TestResult::Fail("dark display formats");
            }
            {
                let mut o = OUTPUTS.lock();
                for c in o.crtcs.iter_mut().take(2) {
                    c.admitted = Some((soc, mode));
                    c.shown = Some(([0; 128], timing, alloc::vec![timing]));
                }
            }
            if !display_admits_format(0, None, None, XR30)
                || !display_admits_format(0, None, None, RG16)
                || display_admits_format(0, None, None, XR4H)
                || display_admits_format(1, None, None, XR4H)
            {
                return TestResult::Fail("lit configuration admission");
            }
            // Another timing or connector at another depth is not guessed.
            let wire = crate::amdgpu_navi48_kms::timing_wire(&timing);
            if display_admits_format(0, None, Some(&wire), RG16) {
                return TestResult::Fail("depth change with an unverified timing");
            }
            // The admitted mode of another depth: its pitch and bytes.
            let joint = [(0, mode), (1, mode)];
            if !admits_with_format(&soc, &joint, 1, SurfaceFormat::Rgb565)
                || admits_with_format(&soc, &joint, 1, SurfaceFormat::Abgr16161616f)
                || admits_with_format(&soc, &joint, 2, SurfaceFormat::Rgb565)
                || !admits_with_format(&soc, &joint[..1], 0, SurfaceFormat::Xrgb16161616f)
            {
                return TestResult::Fail("joint admission per depth");
            }
            restore_displays();
            if OUTPUTS
                .lock()
                .crtcs
                .iter()
                .any(|c| c.format != SurfaceFormat::Xrgb8888)
            {
                return TestResult::Fail("console restore keeps a plane format");
            }
            TestResult::Pass
        })();
        restore();
        result
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_plane_formats_request_and_admit
    );

    /// A rising board HPD lights only the new connector beside the running
    /// displays when no display runs on that port (an SST sink, or a branch
    /// whose devices then appear), and relights only when one does (its
    /// sink was replaced without HPD being seen low). Lighting beside them
    /// does not wait for a CRTC to want the port: a probe refreshes its
    /// connector, and nothing that runs is considered again.
    fn navi48_board_hotplug_lights_beside() -> TestResult {
        if hpd_rise(false) != HpdRise::Beside || hpd_rise(true) != HpdRise::Relight {
            return TestResult::Fail("HPD rise");
        }
        // Two displays lit (0, 1), a new sink routed to CRTC 2: a lighting
        // beside them, not a relight.
        let mut considered = 0b0011;
        if !needs_relight(false, 0b0111, 0b0011, &mut considered) || considered != 0b0011 {
            return TestResult::Fail("new sink");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/navi48-kms", navi48_board_hotplug_lights_beside);

    /// The commit's frame fills the fresh surfaces of a seamless plane
    /// update (`CommitFrames`): the full-frame primary row by row from its
    /// framebuffer, an overlay's source rectangle from its origin, each
    /// chunk at its row in the surface; a plane in another format or
    /// tiling, a plane the frame leaves alone, or rows past the frame's
    /// end have none.
    fn navi48_commit_frames_fill_fresh_surfaces() -> TestResult {
        use crate::amdgpu_dcn401_otg::{
            Blend, PlaneSurface, SplitPipes, SurfaceApplied, SurfaceRequest,
        };
        use crate::amdgpu_dcn401_spl::{Rect, Rotation};
        use boot::FirstFrames;
        const XR24: u32 = 0x3432_5258;
        const AR24: u32 = 0x3432_5241;
        // One page: a 32x32 XRGB8888 framebuffer, pitch 128, pixel (x, y)
        // = y << 8 | x.
        let Ok(page) = narf_memory::frame::alloc_pages_on(0, 0) else {
            return TestResult::Fail("page");
        };
        let phys = page.start_address().raw();
        let base = narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u32>();
        for y in 0..32u32 {
            for x in 0..32u32 {
                // SAFETY: inside the page just allocated.
                unsafe { base.add((y * 32 + x) as usize).write(y << 8 | x) };
            }
        }
        let fb = |format| PlaneFrame::linear(phys, 128, 32, 32, format);
        let surface = |pipe: u8, width: u32, height: u32, format| SurfaceApplied {
            request: SurfaceRequest {
                pipe,
                width,
                height,
                format,
                odm: SplitPipes::NONE,
                mpc: SplitPipes::NONE,
                plane: None,
                surface: PlaneSurface::LINEAR,
            },
            address: 0x8_0000_0000,
            pitch_bytes: 256,
            bytes: 256 * u64::from(height),
            chroma: None,
        };
        let overlay = boot::OverlayPlane {
            geometry: boot::PlaneGeometry {
                src_x: 8,
                src_y: 4,
                width: 16,
                height: 16,
                dst: Rect::new(0, 0, 16, 16),
                rotation: Rotation::R0,
                blend: Blend::default_for(SurfaceFormat::Argb8888),
                surface: PlaneSurface::LINEAR,
                fb_size: (32, 32),
                client: false,
            },
            format: SurfaceFormat::Argb8888,
            underlay: false,
            plane: 0,
        };
        let mut setup = boot::PlaneSetup::NONE;
        setup.overlays[1] = Some(overlay);
        let mut overlays: [Option<PlaneFrame>; crate::amdgpu_dcn401_otg::MAX_OVERLAYS] =
            core::array::from_fn(|_| None);
        overlays[1] = Some(fb(AR24));
        let mut frames = CommitFrames {
            display: 0,
            frame: Some(Some(Frame {
                primary: Some(fb(XR24)),
                overlays,
                ticket: None,
                queued_ns: 0,
                damage: None,
                immediate: false,
            })),
            format: SurfaceFormat::Xrgb8888,
            setup,
            pins: Vec::new(),
        };
        let mut words = Vec::new();
        let primary = surface(0, 32, 32, SurfaceFormat::Xrgb8888);
        let result = (|| {
            for y in [0u32, 17, 31] {
                if frames.chunk(0, &primary, y, &mut words) != Some(u64::from(y) * 256)
                    || words.len() != 32
                    || (0..32).any(|x| words[x as usize] != y << 8 | x)
                {
                    return Err("primary rows");
                }
            }
            if frames.chunk(0, &primary, 32, &mut words).is_some() {
                return Err("past the primary's rows");
            }
            let o = surface(2, 16, 16, SurfaceFormat::Argb8888);
            for y in [0u32, 15] {
                if frames.chunk(2, &o, y, &mut words) != Some(u64::from(y) * 256)
                    || words.len() != 16
                    || (0..16).any(|x| words[x as usize] != (y + 4) << 8 | (x + 8))
                {
                    return Err("overlay source rectangle");
                }
            }
            if frames.chunk(2, &o, 16, &mut words).is_some()
                || frames.chunk(1, &o, 0, &mut words).is_some()
            {
                return Err("rows or planes the frame has not");
            }
            // Another format, another tiling: left cleared.
            frames.format = SurfaceFormat::Argb8888;
            if frames.chunk(0, &primary, 0, &mut words).is_some() {
                return Err("primary in another format");
            }
            frames.format = SurfaceFormat::Xrgb8888;
            if let Some(Some(f)) = frames.frame.as_mut() {
                if let Some(p) = f.primary.as_mut() {
                    p.modifier = u64::MAX;
                }
            }
            if frames.chunk(0, &primary, 0, &mut words).is_some() {
                return Err("primary in another tiling");
            }
            // No frame waiting: nothing.
            frames.frame = Some(None);
            if frames.chunk(2, &o, 0, &mut words).is_some() {
                return Err("no frame");
            }
            Ok(())
        })();
        narf_memory::frame::free_pages(page, 0);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_commit_frames_fill_fresh_surfaces
    );

    /// A commit frame's pinned GEM framebuffer is a fresh plane's first
    /// frame in place (`CommitFrames::external`): the update gets its GPU
    /// address and pitch, no chunk is copied (its CPU source is nothing the
    /// presenter may read), and the pin is kept for the display once the
    /// update programs it.
    fn navi48_commit_frames_scan_gem_framebuffers_in_place() -> TestResult {
        use crate::amdgpu_dcn401_otg::{PlaneSurface, SplitPipes, SurfaceApplied, SurfaceRequest};
        use crate::amdgpu_gem::{GemState, VramHeap};
        use crate::amdgpu_uapi as u;
        use boot::FirstFrames;
        const CARD: u32 = 0xfee9;
        const XR24: u32 = 0x3432_5258;
        let mut memory = alloc::vec![0u8; 64 * 4096];
        let map = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(0xb500_0000),
            virt: memory.as_mut_ptr() as u64,
            len: memory.len() as u64,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        // SAFETY: the test owns `memory` until the heap and buffer drop.
        let pool =
            unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8_3000_0000) }.unwrap();
        crate::amdgpu_gem::register_vram_heap(
            CARD,
            VramHeap {
                pool,
                fb_base: 0x8_0000_0000,
                fb_offset: 0x9_0000_0000,
                unmapped: None,
            },
        );
        let gem = GemState::for_card(CARD);
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&(128u64 * 64 * 4).to_le_bytes());
        b[16..24].copy_from_slice(&u64::from(u::AMDGPU_GEM_DOMAIN_VRAM).to_le_bytes());
        let nr = 0xc000_0000 | (0x64 << 8) | (0x40 + u::DRM_AMDGPU_GEM_CREATE);
        let result = (|| {
            crate::amdgpu_gem::dispatch(nr, b.as_mut_ptr() as usize, &gem)
                .map_err(|_| "GEM_CREATE")?;
            let object = gem
                .object(u32::from_le_bytes(b[0..4].try_into().unwrap()))
                .ok_or("GEM object")?;
            let pin = narf_lib::tcb_arena::TcbArc::new(
                crate::amdgpu_gem::GemObject::pin_scanout(&object).map_err(|_| "pin")?,
            );
            // A 64x64 full-frame primary from a 128-pixel-pitch buffer.
            let f = PlaneFrame {
                bo: Some(pin.clone()),
                ..PlaneFrame::linear(0, 512, 64, 64, XR24)
            };
            let mut frames = CommitFrames {
                display: 0,
                frame: Some(Some(Frame {
                    primary: Some(f),
                    overlays: core::array::from_fn(|_| None),
                    ticket: None,
                    queued_ns: 0,
                    damage: None,
                    immediate: false,
                })),
                format: SurfaceFormat::Xrgb8888,
                setup: boot::PlaneSetup::NONE,
                pins: Vec::new(),
            };
            let request = SurfaceRequest {
                pipe: 0,
                width: 64,
                height: 64,
                format: SurfaceFormat::Xrgb8888,
                odm: SplitPipes::NONE,
                mpc: SplitPipes::NONE,
                plane: None,
                surface: PlaneSurface::LINEAR,
            };
            let a = SurfaceApplied::staged(request, 0x8_0000_0000, 256, 256 * 64);
            let mut words = Vec::new();
            if frames.chunk(0, &a, 0, &mut words).is_some() {
                return Err("a GEM framebuffer copied");
            }
            let x = frames.external(0, &a).ok_or("no in-place surface")?;
            if x.address != pin.address()
                || x.pitch_bytes != 512
                || x.chroma.is_some()
                || frames.pins.len() != 1
                || !narf_lib::tcb_arena::TcbArc::ptr_eq(&frames.pins[0], &pin)
            {
                return Err("in-place surface or its pin");
            }
            // A dumb frame has no in-place surface.
            frames.frame = Some(Some(Frame {
                primary: Some(PlaneFrame::linear(0x1000, 256, 64, 64, XR24)),
                overlays: core::array::from_fn(|_| None),
                ticket: None,
                queued_ns: 0,
                damage: None,
                immediate: false,
            }));
            if frames.external(0, &a).is_some() {
                return Err("a dumb framebuffer scanned in place");
            }
            drop(frames);
            drop(pin);
            if object.pinned() {
                return Err("pin outlived its holders");
            }
            Ok(())
        })();
        drop(gem);
        crate::amdgpu_gem::unregister_vram_heap(CARD);
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_commit_frames_scan_gem_framebuffers_in_place
    );

    /// Plane configurations are requested per display and admitted against
    /// the lit configuration: DML21 with every display's planes, a free
    /// pipe per overlay (two on an ODM 2:1 stream) beside the other
    /// displays' pipes, and staging's SPL checks; a dark display, another
    /// timing or another connector cannot be checked and is refused.
    fn navi48_planes_request_and_admit() -> TestResult {
        use crate::amdgpu_dcn401_otg::Blend;
        use crate::amdgpu_dcn401_spl::{Rect, Rotation};
        const AR24: u32 = 0x3432_5241;
        let saved: [_; 4] = {
            let o = OUTPUTS.lock();
            core::array::from_fn(|k| {
                let c = &o.crtcs[k];
                (c.planes, c.admitted, c.shown.clone(), c.route)
            })
        };
        let restore = || {
            let mut o = OUTPUTS.lock();
            for (c, (planes, admitted, shown, route)) in o.crtcs.iter_mut().zip(saved.clone()) {
                (c.planes, c.admitted, c.shown, c.route) = (planes, admitted, shown, route);
            }
        };
        let result = (|| {
            let geometry = |w: u32, h: u32, dst: Rect| boot::PlaneGeometry {
                src_x: 0,
                src_y: 0,
                width: w,
                height: h,
                dst,
                rotation: Rotation::R0,
                blend: Blend::default_for(SurfaceFormat::Argb8888),
                surface: crate::amdgpu_dcn401_otg::PlaneSurface::LINEAR,
                fb_size: (w, h),
                client: false,
            };
            let overlay = |w, h, dst| boot::OverlayPlane {
                geometry: geometry(w, h, dst),
                format: SurfaceFormat::Argb8888,
                underlay: false,
                plane: 0,
            };
            let video = overlay(1280, 720, Rect::new(100, 100, 640, 360));
            let one = boot::PlaneSetup {
                primary: None,
                overlays: [Some(video), None, None],
                ..boot::PlaneSetup::NONE
            };
            let three = boot::PlaneSetup {
                primary: Some(geometry(1280, 720, Rect::new(0, 0, 1920, 1080))),
                overlays: [Some(video); 3],
                ..boot::PlaneSetup::NONE
            };
            if !request_display_planes(1, one)
                || requested_display_planes(1) != one
                || request_display_planes(4, one)
            {
                return TestResult::Fail("plane requests");
            }
            let soc = dml::Soc {
                umc_channels: 16,
                uclk_khz: 1_250_000,
                fclk_khz: [300_000, 2_500_000],
                dcfclk_khz: [200_000, 1_564_000],
                socclk_khz: 300_000,
                dispclk_max_khz: 2_000_000,
                dppclk_max_khz: 2_000_000,
                dentist_vco_khz: 4_500_000,
                dchub_refclk_khz: 50_000,
            };
            let timing = Timing {
                pixel_clock_khz: 148_500,
                h_active: 1920,
                h_total: 2200,
                h_front_porch: 88,
                h_sync_width: 44,
                v_active: 1080,
                v_total: 1125,
                v_front_porch: 4,
                v_sync_width: 5,
                h_sync_positive: true,
                v_sync_positive: true,
            };
            let mode = crate::amdgpu_navi48_boot::plane_mode(timing, SurfaceFormat::Xrgb8888);
            let light = |n: usize| {
                let mut o = OUTPUTS.lock();
                for (k, c) in o.crtcs.iter_mut().enumerate() {
                    (c.admitted, c.shown) = if k < n {
                        (
                            Some((soc, mode)),
                            Some(([0; 128], timing, alloc::vec![timing])),
                        )
                    } else {
                        (None, None)
                    };
                }
            };
            light(0);
            if display_admits_planes(0, None, None, AR24, &one) != Err(PlanesRefused::NotLit) {
                return TestResult::Fail("dark display");
            }
            light(1);
            if display_admits_planes(0, None, None, AR24, &one).is_err()
                || display_admits_planes(0, None, None, AR24, &three).is_err()
            {
                return TestResult::Fail("one display's overlays");
            }
            // Another timing cannot be admitted before it is lit.
            let other = crate::amdgpu_navi48_kms::timing_wire(&Timing {
                pixel_clock_khz: 74_250,
                ..timing
            });
            if display_admits_planes(0, None, Some(&other), AR24, &one)
                != Err(PlanesRefused::NotLit)
            {
                return TestResult::Fail("unverified timing");
            }
            // Two lit displays leave two free pipes: one display's three
            // overlays need a fifth.
            light(2);
            if display_admits_planes(0, None, None, AR24, &one).is_err()
                || display_admits_planes(0, None, None, AR24, &three) != Err(PlanesRefused::Pipes)
            {
                return TestResult::Fail("pipes beside another display");
            }
            // The other display's admitted overlays hold their pipes too.
            let joint = [
                (0, mode),
                (
                    1,
                    crate::amdgpu_navi48_boot::with_planes(mode, SurfaceFormat::Xrgb8888, &one),
                ),
            ];
            let two = boot::PlaneSetup {
                overlays: [Some(video), Some(video), None],
                ..one
            };
            if admits_with_planes(&soc, &joint, 0, SurfaceFormat::Argb8888, &one).is_err()
                || admits_with_planes(&soc, &joint, 0, SurfaceFormat::Argb8888, &two)
                    != Err(PlanesRefused::Pipes)
            {
                return TestResult::Fail("other display's overlays");
            }
            // A plane staging refuses (no pixel inside the stream) fails.
            let outside = boot::PlaneSetup {
                overlays: [
                    Some(overlay(256, 256, Rect::new(4000, 100, 256, 256))),
                    None,
                    None,
                ],
                ..one
            };
            if display_admits_planes(0, None, None, AR24, &outside).is_ok() {
                return TestResult::Fail("plane off the stream");
            }
            restore_displays();
            if OUTPUTS
                .lock()
                .crtcs
                .iter()
                .any(|c| c.planes != boot::PlaneSetup::NONE)
            {
                return TestResult::Fail("console restore keeps planes");
            }
            TestResult::Pass
        })();
        restore();
        result
    }
    kernel_test_in!("drivers/gpu/navi48-kms", navi48_planes_request_and_admit);

    /// amdgpu_dm's should_reset_plane on a zpos change: an overlay both
    /// configurations show (by DRM plane) moved across the primary or past
    /// another kept overlay is recreated; one moved on the screen, added
    /// or removed is not.
    fn navi48_plane_zpos_changes_recreate_planes() -> TestResult {
        use crate::amdgpu_dcn401_otg::Blend;
        use crate::amdgpu_dcn401_spl::{Rect, Rotation};
        let overlay = |plane: u32, x: i32, underlay: bool| boot::OverlayPlane {
            geometry: boot::PlaneGeometry {
                src_x: 0,
                src_y: 0,
                width: 64,
                height: 64,
                dst: Rect::new(x, 0, 64, 64),
                rotation: Rotation::R0,
                blend: Blend::default_for(SurfaceFormat::Argb8888),
                surface: crate::amdgpu_dcn401_otg::PlaneSurface::LINEAR,
                fb_size: (64, 64),
                client: false,
            },
            format: SurfaceFormat::Argb8888,
            underlay,
            plane,
        };
        let setup = |o: &[boot::OverlayPlane]| {
            let mut s = boot::PlaneSetup::NONE;
            for (slot, p) in s.overlays.iter_mut().zip(o) {
                *slot = Some(*p);
            }
            s
        };
        let (a, b) = (overlay(0x44, 0, false), overlay(0x45, 100, false));
        let ab = setup(&[a, b]);
        let moved = setup(&[overlay(0x44, 300, false), b]);
        if planes_reordered(&ab, &moved)
            || planes_reordered(&ab, &setup(&[a]))
            || planes_reordered(&setup(&[a]), &ab)
            || !planes_reordered(&ab, &setup(&[b, a]))
            || !planes_reordered(&ab, &setup(&[overlay(0x44, 0, true), b]))
        {
            return TestResult::Fail("zpos changes");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_plane_zpos_changes_recreate_planes
    );

    /// How a pipe's hardware cursor converges to its DRM cursor plane: a
    /// new image, one of another size or a pipe without a cursor (a
    /// relight) uploads; the image it holds moves, or stays when already
    /// there; an off plane hides a visible cursor and leaves a hidden or
    /// absent one.
    fn navi48_drm_cursor_converges_like_handle_cursor_update() -> TestResult {
        use crate::amdgpu_dcn401_otg::CursorApplied;
        let held = CursorApplied {
            pipe: 1,
            address: 0x8000_0000,
            width: 64,
            height: 64,
            x: 10,
            y: 20,
            visible: true,
            shown: 0b10,
            degamma: false,
        };
        let hidden = CursorApplied {
            x: CURSOR_OFF.0,
            y: CURSOR_OFF.1,
            visible: false,
            shown: 0,
            ..held
        };
        let cases = [
            (None, Some((64, 64)), false, (0, 0), CursorStep::Upload),
            (
                Some(held),
                Some((64, 64)),
                true,
                (10, 20),
                CursorStep::Upload,
            ),
            (
                Some(held),
                Some((64, 32)),
                false,
                (10, 20),
                CursorStep::Upload,
            ),
            (
                Some(held),
                Some((64, 64)),
                false,
                (10, 20),
                CursorStep::Keep,
            ),
            (
                Some(held),
                Some((64, 64)),
                false,
                (-5, 20),
                CursorStep::Move,
            ),
            (
                Some(hidden),
                Some((64, 64)),
                false,
                (10, 20),
                CursorStep::Move,
            ),
            (Some(held), None, false, (10, 20), CursorStep::Hide),
            (Some(hidden), None, false, (10, 20), CursorStep::Keep),
            (None, None, true, (0, 0), CursorStep::Keep),
        ];
        for (current, size, upload, position, want) in cases {
            if drm_cursor_step(current, size, upload, position) != want {
                return TestResult::Fail("cursor step");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi48-kms",
        navi48_drm_cursor_converges_like_handle_cursor_update
    );
}

/// What a rising board HPD needs: a port with a display lit on it relights
/// (its sink was replaced unseen); a port with none is probed and lit
/// beside the running displays, as Linux lights only the new connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HpdRise {
    Relight,
    Beside,
}
fn hpd_rise(lit_here: bool) -> HpdRise {
    if lit_here {
        HpdRise::Relight
    } else {
        HpdRise::Beside
    }
}

/// A failed `service_display_mst`, logged.
fn log_mst_service(port: usize, e: boot::MstFailure) {
    let _ = core::fmt::Write::write_fmt(
        &mut narf_console::Writer,
        format_args!("amdgpu: navi48 DP port {port} MST service failed: {e:?}\n"),
    );
}

/// Start the MST branch on board `port` when its sink is one (DPCD 1.2
/// and MSTM_CAP), as a lighting does before it selects the port's
/// streams. Whether it did.
/// # Safety
/// As for `monitor_displays`, with OWNER held.
async unsafe fn start_plugged_mst(
    boot: &mut boot::ColdBoot,
    port: usize,
) -> Result<bool, ModesetError> {
    let dp = boot
        .display_paths()
        .ok()
        .and_then(|p| p.get(port))
        .is_some_and(|p| p.connector == crate::amdgpu_dcn_inventory::Connector::DisplayPort);
    if !dp
        || boot.display_hpd(port) != Ok(true)
        || !(boot.display_mst(port).is_some() || boot.display_mst_capable(port).await)
    {
        return Ok(false);
    }
    // A failed dm_helpers_dp_mst_start_top_mgr leaves the link SST and is
    // only logged; a branch whose probe failed stays started for the next
    // pass to probe again.
    if let Err(e) = boot.start_display_mst(port).await {
        let _ = core::fmt::Write::write_fmt(
            &mut narf_console::Writer,
            format_args!("amdgpu: navi48 DP port {port} MST not started: {e:?}\n"),
        );
    }
    Ok(boot.display_mst(port).is_some())
}

/// Tear down the running displays `affected` (by CRTC) for the modeset an
/// MST link's DSC fairness search makes of their streams; their CRTCs stay
/// on, so the next lighting beside the others lights them again with the
/// configuration the search gives them.
/// # Safety
/// As for `monitor_displays`, with OWNER held.
async unsafe fn modeset_affected(
    boot: &mut boot::ColdBoot,
    displays: &mut Displays,
    affected: u8,
    steps: &mut Vec<MonitorStep>,
) -> Result<(), ModesetError> {
    for k in (0..4u8).filter(|&k| affected & 1 << k != 0) {
        if displays.lit[usize::from(k)].is_none() {
            continue;
        }
        // SAFETY: the caller's obligations.
        unsafe { retire_monitored_display(boot, displays, k, false) }.await?;
        steps.push(MonitorStep::Reconfigured(k));
    }
    Ok(())
}

/// The running MST streams (by CRTC) the end devices waiting on unlit
/// CRTCs would change through their links' DSC fairness search
/// (`ColdBoot::mst_affected_streams`), lit displays (CRTCs) being
/// `lit_mask`. None when a search fits them no longer.
fn beside_affected(boot: &boot::ColdBoot, lit_mask: u8) -> Option<u8> {
    let (routes, wants, mst) = {
        let outputs = OUTPUTS.lock();
        let routes: [Option<Target>; 4] = core::array::from_fn(|k| {
            let c = &outputs.crtcs[k];
            c.route.filter(|_| c.active && lit_mask & 1 << k == 0)
        });
        let wants: [Option<Timing>; 4] = core::array::from_fn(|k| outputs.crtcs[k].requested);
        (routes, wants, outputs.mst_ports())
    };
    let crtc_of = |t: Target| routes.iter().position(|r| *r == Some(t));
    let mut affected = 0;
    for port in mst {
        let crtcs: Vec<Option<u8>> = (0..boot::MST_OUTPUTS as u8)
            .map(|slot| crtc_of(Target::Mst(port, slot)).map(|k| k as u8))
            .collect();
        if crtcs.iter().all(Option::is_none) {
            continue;
        }
        let want = |slot: usize| crtc_of(Target::Mst(port, slot as u8)).and_then(|k| wants[k]);
        affected |= boot.mst_affected_streams(port, &crtcs, &want)?;
    }
    Some(affected)
}

/// Light the plugged board sinks DRM wants beside the displays that run
/// (each CRTC's stream on the head pipe it acquires), which stay lit:
/// `ColdBoot::modeset_beside`'s
/// seamless configuration change (shared clocks raised before and lowered
/// after, the running displays moved to their new plans in place). A
/// `BesideRefusal` when it is refused before any change (nothing to light,
/// an MST link's DSC fairness changing a running stream, the running
/// displays no longer fitting as they are), for the caller to modeset the
/// affected streams or relight instead. With `reprobe` the board sinks are probed again even when no
/// CRTC waits to light (a sink plugged into a port whose CRTC is off).
/// Publishes the new displays as `light_displays` does and the running
/// ones' new admission.
/// # Safety
/// As for `light_displays`, except that the running displays stay lit and
/// published.
async unsafe fn light_beside(
    boot: &mut boot::ColdBoot,
    lit: &[Option<Modeset>; 4],
    fill: impl FnMut(u8, u32, &mut [u32]) + Send,
    reprobe: bool,
) -> Result<Result<crate::amdgpu_navi48_boot::Configuration, boot::BesideRefusal>, ModesetError> {
    let lit_mask = lit.iter().flatten().fold(0u8, |acc, m| acc | 1 << m.crtc);
    let (routes, wants, mst) = {
        let mut outputs = OUTPUTS.lock();
        outputs.assign_routes();
        let count = crtc_count();
        let routes: [Option<Target>; 4] = core::array::from_fn(|k| {
            let c = &outputs.crtcs[k];
            c.route
                .filter(|_| c.active && lit_mask & 1 << k == 0 && k < count)
        });
        let wants: [Option<Timing>; 4] = core::array::from_fn(|k| outputs.crtcs[k].requested);
        for k in (0..count).filter(|&k| lit_mask & 1 << k == 0) {
            let (colorspace, hdr) = connector_color(&outputs, k);
            crate::amdgpu_navi48_boot::set_output_color(k as u8, colorspace, hdr);
            let c = &outputs.crtcs[k];
            crate::amdgpu_navi48_boot::set_plane_format(k as u8, c.format);
            crate::amdgpu_navi48_boot::set_plane_setup(k as u8, c.planes);
            crate::amdgpu_navi48_boot::set_crtc_color(k as u8, c.color.clone());
        }
        outputs.stage_requested_bpc(|k| routes[k].is_some());
        (routes, wants, outputs.mst_ports())
    };
    if routes.iter().all(Option::is_none) && !reprobe {
        return Ok(Err(boot::BesideRefusal::Other));
    }
    let crtc_of = |t: Target| routes.iter().position(|r| *r == Some(t));
    let crtc = |port: usize| crtc_of(Target::Board(port)).map(|k| k as u8);
    let want = |port: usize| crtc_of(Target::Board(port)).and_then(|k| wants[k]);
    // Every branch, its new end devices on the CRTCs routed to them (the
    // lit ones' are not in `routes`): each adds its payload beside the
    // streams already on its link.
    let mst_crtcs: Vec<Vec<Option<u8>>> = mst
        .iter()
        .map(|&port| {
            (0..boot::MST_OUTPUTS as u8)
                .map(|slot| crtc_of(Target::Mst(port, slot)).map(|k| k as u8))
                .collect()
        })
        .collect();
    let mst_wants: Vec<_> = mst
        .iter()
        .map(|&port| {
            move |slot: usize| crtc_of(Target::Mst(port, slot as u8)).and_then(|k| wants[k])
        })
        .collect();
    let mst_routes: Vec<boot::MstRoute> = mst
        .iter()
        .zip(&mst_crtcs)
        .zip(&mst_wants)
        .map(|((&port, crtcs), want)| boot::MstRoute { port, crtcs, want })
        .collect();
    // SAFETY: the caller's obligations.
    let config = match unsafe { boot.modeset_beside(fill, want, crtc, &mst_routes) }.await? {
        Ok(config) => config,
        Err(refusal) => return Ok(Err(refusal)),
    };
    {
        let mut outputs = OUTPUTS.lock();
        for port in board_ports(boot) {
            let hpd = boot.display_hpd(port).ok();
            let sst = boot.display_sst_outputs().iter().find(|o| o.port == port);
            let Some(x) = outputs.connector_mut(Target::Board(port)) else {
                continue;
            };
            let changed = x.reconcile_sst(sst);
            x.last_hpd = hpd;
            if changed {
                outputs.invalidate(Target::Board(port), false);
            }
        }
        drop(outputs);
        // The branches' dark devices, admitted beside the new configuration.
        for &port in &mst {
            reconcile_mst_outputs(boot, port);
        }
        let mut outputs = OUTPUTS.lock();
        // The running displays' new admission and offered modes.
        for m in config
            .displays
            .iter()
            .filter(|m| lit_mask & 1 << m.crtc != 0)
        {
            if let Some(c) = outputs.crtcs.get_mut(usize::from(m.crtc)) {
                c.admitted = Some((m.plan.soc, m.plan.mode));
                if let Some(shown) = c.shown.as_mut() {
                    shown.2 = m.modes.iter().flatten().copied().collect();
                }
            }
        }
    }
    publish_outputs();
    for m in config
        .displays
        .iter()
        .filter(|m| lit_mask & 1 << m.crtc == 0)
    {
        // SAFETY: as above.
        unsafe { adopt(boot, m) }.await;
    }
    publish_outputs();
    Ok(Ok(config))
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_hdmi_format_tests.rs"]
mod hdmi_format_tests;
