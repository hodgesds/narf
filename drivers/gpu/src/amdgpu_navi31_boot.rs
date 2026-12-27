// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ordered, retained Navi31 cold-boot firmware ownership. No automatic probe
//! writes: callers must establish exclusive GPU/VRAM ownership first.
//!
//! Execution order is Linux's IP-init order (tracker #2455):
//! MemoryTraining, Psp, Smu, Gmc, Ih, Thermal, then Cp, Sdma,
//! Submitter, Vcn and Dcn. The first eight stages execute here; every
//! later stage fails closed with [`Error::StageUnavailable`] until its
//! prerequisites land — never a silent skip. The PSP/SMU/GMC dependency
//! order is honored (PSP/SMU before GMC, GMC before IH/SDMA), IH
//! enables before the thermal IRQ state arms (SMU late-init in Linux,
//! independent of GFX, so thermal protection is live even if a
//! later stage still fails closed), and the run quarantines the boot
//! console on the first failing stage, as the framebuffer handoff
//! requires.
//!
//! The Cp stage PSP-loads the validated RDNA3 graphics set
//! (`amdgpu_rdna3_firmware`: SDMA, PFP/ME/MEC, MES sched+KIQ, RLC
//! with AUTOLOAD_RLC, VCN, DMCUB) and waits for CP idle + RLC
//! BOOTLOAD_COMPLETE. The Sdma stage then programs each discovered
//! SDMA instance's queue-0 kernel ring and rings it through the
//! retained BAR2 doorbell page (`amdgpu_sdma_navi31_queues`), proving
//! the ring and IB tests; it executes only on NBIO 7.7.0, the one
//! SOC21 NBIO whose SDMA doorbell range register is grounded in tree
//! — other NBIO versions fail closed `StageUnavailable(Sdma)` rather
//! than write a guessed register. What still gates
//! Submitter/Vcn/Dcn, exactly: no verified GFX11/MES kernel queues
//! exist to hand the submitter or to register client VCN entities
//! against — registering either without them would advertise
//! submission that cannot run. The DMUB firmware is retained as validated bytes; the
//! live DMUB owner waits for the DCN executor lane (the shared
//! `Prepared` borrows its image and VBIOS, so it cannot be retained
//! here). Silicon-untested: no 7000-series card; fixture-validated
//! sequencing only.
//!
//! Once every stage completes, `amdgpu_device_ip_late_init`'s
//! `set_cg_state(GATE)` runs: the shared GC11 clock-gating owner
//! ([`crate::amdgpu_gc11_gating`], `soc21.c`'s GC 11.0.0 flags under
//! `amdgpu.cg_mask`). Its failure is logged, not fatal, as Linux ignores
//! that call's result. GC 11.0.0's `set_pg_state(GATE)` is
//! `amdgpu_gfx_off_ctrl(true)` only, and this boot never allows GFXOFF, so
//! there is no power-gating half. Until Submitter, Vcn and Dcn execute the
//! late init is unreachable on hardware; it is model-tested only.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_cp_navi22::Doorbells,
    amdgpu_dmub as dmub, amdgpu_gc11_gating as gc11, amdgpu_gddr6 as training,
    amdgpu_gmc_navi31 as gmc, amdgpu_ih_navi31 as ih,
    amdgpu_navi31_platform::{Skeleton, Stage, STAGES},
    amdgpu_navi31_power as power,
    amdgpu_psp13::Psp13FirmwareSet,
    amdgpu_psp_boot as sos, amdgpu_psp_ring as psp,
    amdgpu_rdna3::Rdna3Chip,
    amdgpu_rdna3_firmware, amdgpu_sdma_navi31_queues as sdma_queues, amdgpu_smu as smu,
    amdgpu_smu_navi31 as smu13,
    amdgpu_vram::Pool,
    amdgpu_vram_boot::Training,
};
use alloc::vec::Vec;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, CapError, CapOp, Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Running(Stage),
    MemoryReady,
    Failed(Stage, Error),
}

/// What `run` reports once every stage completes: the die, the stage
/// count, the SMU handshake versions and the GMC aperture. All fields
/// are `Copy` so the platform report maps without allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub chip: Rdna3Chip,
    pub stages_completed: u8,
    pub next_stage: Option<Stage>,
    pub smu: Option<smu::SmuInfo>,
    pub aperture: Option<gmc::Aperture>,
    /// How IH IVs reach the host once the Ih stage has run.
    pub ih_delivery: Option<ih::Delivery>,
    /// CP idle / RLC bootload sample once the Cp stage has run.
    pub gfx_boot: Option<psp::GfxBootStatus>,
    /// SDMA ring/IB proof once the Sdma stage has run.
    pub sdma: Option<sdma_queues::Proof>,
    /// The GC11 clock-gating owner's state after late init (`Gated`, or
    /// `Failed` / `Idle` when the GATE did not complete); `None` when the
    /// owner could not be built.
    pub gfx_clock_gating: Option<gc11::State>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    DeviceGone,
    /// A stage whose prerequisites do not exist yet (the GFX11
    /// submitter, VCN/JPEG entities, the DCN executor — and Sdma on
    /// an NBIO whose doorbell range register is ungrounded; see the
    /// module docs for the exact blockers): fail closed, never a
    /// silent skip.
    StageUnavailable(Stage),
    Training(training::Error),
    Sos(sos::Error),
    Psp(psp::Error),
    Smu(smu13::Error),
    Gmc(gmc::Error),
    Ih(ih::Error),
    Thermal(power::thermal::Error),
    Sdma(sdma_queues::Error),
    GraphicsFirmware(amdgpu_rdna3_firmware::Error),
    Dmub(dmub::FirmwareError),
    Registry(narf_firmware::FirmwareError),
}

/// The validated firmware set for one Navi31 cold boot: the PSP 13.0.0
/// SOS container, the PSP-loaded SMU 13.0.0 microcode, and the validated
/// DMCUB blob bytes for this die's DCN 3.2 profile.
#[derive(Debug)]
pub struct Firmware {
    sos: sos::Firmware,
    /// `smu_13_0_0.bin` microcode, PSP-loaded by `load_smc_navi31`
    /// (never MP1-mailbox-loaded: no LoadMicrocode message exists on
    /// 13.0.0; see `amdgpu_psp13`).
    smc: Vec<u8>,
    /// Validated DMCUB blob bytes. The shared `Prepared` borrows its
    /// image and VBIOS, so the bytes are retained here and prepared by
    /// the DCN executor lane, not in this file.
    dmcub: Vec<u8>,
    /// The validated RDNA3 graphics set the Cp stage PSP-loads.
    graphics: amdgpu_rdna3_firmware::Firmware,
}

struct OpenBlob(&'static str);
impl CapOp<narf_firmware::FirmwareRegistry, Read> for OpenBlob {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self::Output, CapError> {
        let blob = match narf_firmware::open(self.0, cap) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(Error::Registry(error))),
        };
        blob.invoke(CopyBlob)
    }
}
struct CopyBlob;
impl CapOp<narf_firmware::FirmwareBlob, Read> for CopyBlob {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareBlob, Read>,
    ) -> Result<Self::Output, CapError> {
        Ok((|| {
            let view = narf_firmware::view_of(cap).map_err(Error::Registry)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(view.bytes.len())
                .map_err(|_| Error::Allocation)?;
            bytes.extend_from_slice(view.bytes);
            Ok(bytes)
        })())
    }
}

impl Firmware {
    /// Open and validate every blob before any hardware is touched: the
    /// PSP 13.0.0 SOS container, the SMU 13.0.0 microcode (base set —
    /// the kicker rule is unresolved, see `amdgpu_psp13`), and the
    /// DMCUB image for this die's DCN 3.2 profile (opened and prepared
    /// once here to validate it; the bytes are retained for the DCN
    /// lane's later preparation).
    pub fn open(
        gpu: &AmdGpu,
        registry: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        let sos = sos::Firmware::open(gpu, registry).map_err(Error::Sos)?;
        // SMU blob follows the SOS target's MP0 revision (base set;
        // the kicker rule is not wired here, see `amdgpu_psp13`).
        let set = sos
            .psp13_revision()
            .and_then(|rev| Psp13FirmwareSet::for_mp_revision(rev, false))
            .ok_or(Error::Unsupported)?;
        let smc = registry
            .invoke(OpenBlob(set.smu))
            .map_err(|_| Error::Revoked)??;
        let dmub_firmware = dmub::Firmware::open(gpu, registry).map_err(Error::Dmub)?;
        let _ = dmub_firmware.prepare_from_gpu(gpu).map_err(Error::Dmub)?;
        // The complete graphics set is opened and validated now, so a
        // missing/malformed blob fails before any hardware is touched,
        // never mid-sequence at the Cp stage. Kicker is Linux's
        // `amdgpu_is_kicker_fw`: exactly (0x744B, PCI rev 0x00).
        let chip = Rdna3Chip::of(gpu).ok_or(Error::Unsupported)?;
        let kicker = gpu.chip.did == 0x744B && gpu.chip.revision == 0;
        let graphics = amdgpu_rdna3_firmware::Firmware::open(chip, kicker, registry)
            .map_err(Error::GraphicsFirmware)?;
        Ok(Self {
            sos,
            smc,
            dmcub: dmub_firmware.bytes().to_vec(),
            graphics,
        })
    }
    /// The retained DMCUB bytes, for the DCN executor lane.
    pub fn dmcub(&self) -> &[u8] {
        &self.dmcub
    }
    /// The SOS container's embedded TOC, for the PSP stage's TMR setup.
    fn sos_toc(&self) -> Result<Option<&[u8]>, Error> {
        Ok(self.sos.image().map_err(Error::Sos)?.toc())
    }
}

trait Backend {
    async fn step(&mut self, stage: Stage) -> Result<(), Error>;
    /// `amdgpu_device_ip_late_init`, once every stage completed. Its
    /// failures are logged, never returned: Linux ignores the
    /// `set_cg_state(GATE)` result there.
    async fn late_init(&mut self);
    fn report(&self) -> Result<Report, Error>;
}
#[derive(Debug)]
struct Sequence<B: Backend> {
    backend: B,
    state: State,
}
impl<B: Backend> Sequence<B> {
    async fn run(&mut self) -> Result<Report, Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        for stage in STAGES {
            self.state = State::Running(stage);
            if let Err(e) = self.backend.step(stage).await {
                self.state = State::Failed(stage, e);
                return Err(e);
            }
        }
        self.backend.late_init().await;
        let report = self.backend.report().inspect_err(|&e| {
            self.state = State::Failed(Stage::Dcn, e);
        })?;
        self.state = State::MemoryReady;
        Ok(report)
    }
}

/// The thermal monitor consumes the shared IH vector shape; the
/// Navi31 IH owner's decoded IV carries the same fields under its own
/// names. Field-for-field, no reinterpretation.
fn thermal_event(iv: ih::Iv) -> crate::amdgpu_ih7::Event {
    crate::amdgpu_ih7::Event {
        ih_ring: iv.ring_id,
        vector: crate::amdgpu_ih7::Vector {
            client: iv.client,
            source: iv.src,
            ring: iv.ring_id,
            vmid: iv.vmid,
            vmid_source: iv.vmid_src,
            timestamp: iv.timestamp,
            timestamp_source: iv.timestamp_src,
            pasid: iv.pasid,
            node: iv.node_id,
            data: iv.src_data,
        },
    }
}

/// One task per thermal source, sharing the armed monitor. A terminal
/// IH error (device loss, ring close) or a monitor failure ends the
/// task; the outcomes defer to the power module's own tasks, never
/// powering off from an IH call frame.
fn spawn_thermal(monitor: power::thermal::Monitor, subscriptions: Vec<ih::Subscription>) {
    let monitor = alloc::sync::Arc::new(narf_lib::mutex::SharedMutex::new(monitor));
    for mut subscription in subscriptions {
        let monitor = monitor.clone();
        narf_scheduler::spawn(async move {
            while let Ok(iv) = subscription.wait().await {
                let outcome = {
                    let mut monitor = monitor.lock().await;
                    let threshold = monitor.threshold();
                    match monitor.handle(thermal_event(iv)) {
                        Ok(outcome) => (outcome, threshold),
                        Err(_) => return,
                    }
                };
                match outcome.0 {
                    power::thermal::Outcome::SwCtf => power::thermal_alert(outcome.1),
                    power::thermal::Outcome::HwCtf => power::hw_ctf_alert(),
                    power::thermal::Outcome::Ignored => {}
                }
            }
        });
    }
}

#[derive(Debug)]
struct Hardware {
    chip: Rdna3Chip,
    gpu: AmdGpu,
    pci: narf_bus::BusDevice,
    authority: Cap<BusDeviceCap, Write>,
    pool: Pool,
    firmware: Firmware,
    trainer: Option<training::Trainer>,
    sos: Option<sos::Bootloader>,
    psp: Option<psp::Psp>,
    smu: Option<smu::SmuInfo>,
    /// Board limits read by the Smu stage, for the Thermal stage's
    /// monitor (its software-shutdown threshold comes from here).
    limits: Option<smu13::Limits>,
    gmc: Option<gmc::Gmc>,
    ih: Option<ih::Ih>,
    ih_delivery: Option<ih::Delivery>,
    gfx_boot: Option<psp::GfxBootStatus>,
    /// The retained BAR2 doorbell page, consumed by the Sdma stage.
    doorbells: Option<Doorbells>,
    sdma: Option<sdma_queues::Sdma>,
    /// GC11 GFX clock gating, built at late init.
    gating: Option<gc11::Gating>,
}
impl Backend for Hardware {
    async fn step(&mut self, stage: Stage) -> Result<(), Error> {
        match stage {
            Stage::MemoryTraining => {
                if let Some(t) = &mut self.trainer {
                    // SAFETY: constructor's device/pool ownership persists;
                    // no VRAM client runs before this stage.
                    t.run().await.map_err(Error::Training)?;
                }
            }
            Stage::Psp => {
                // SAFETY: after training, constructor's device/pool ownership persists.
                self.sos = Some(
                    unsafe { sos::Bootloader::new(&self.gpu, self.authority, &self.pool) }
                        .map_err(Error::Sos)?,
                );
                self.sos
                    .as_mut()
                    .unwrap()
                    .load(&self.firmware.sos)
                    .await
                    .map_err(Error::Sos)?;
                // SAFETY: successful SOS/training and exclusive device/pool ownership.
                self.psp = Some(
                    unsafe { psp::Psp::new_navi31(&self.gpu, self.authority, &self.pool) }
                        .map_err(Error::Psp)?,
                );
                self.psp
                    .as_mut()
                    .unwrap()
                    .start()
                    .await
                    .map_err(Error::Psp)?;
                // TMR reservation from the SOS container's embedded TOC.
                // SETUP_TMR itself runs inside `load_smc_navi31`
                // (PMFW-centralized C-state order). A container with no
                // embedded TOC fails closed here: no default-TMR entry
                // is grounded for PSP 13.0.0.
                // No PSP14-style FW-reservation pin exists for MP0
                // 13.0.0 (`update_fw_reservation` is 14.0-only); the
                // Plan's PSP runtime-DB reservation stands instead.
                let toc = self
                    .firmware
                    .sos_toc()?
                    .ok_or(Error::Psp(psp::Error::Invalid))?;
                self.psp
                    .as_mut()
                    .unwrap()
                    .setup_tmr_navi31(toc)
                    .await
                    .map_err(Error::Psp)?;
            }
            Stage::Smu => {
                // SAFETY: PSP ring and TMR reservation persist; SMU
                // firmware is PSP-loaded, never MP1-mailbox-loaded.
                self.psp
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .load_smc_navi31(&self.firmware.smc)
                    .await
                    .map_err(Error::Psp)?;
                // The retained SMU13 owner: verify the driver-IF,
                // read and validate the PMFW combo PPTable, enable
                // the restricted boot policy, then install the owner
                // and start hwmon with the board limits and PMFW's
                // current PPT limit (`smu->current_power_limit` at
                // `smu_late_init`; the board default stands in if
                // that one read is refused). Installation cannot wait
                // for full boot success: the sequence still fails
                // closed at Submitter, and hwmon must be live by then.
                // SAFETY: PSP has loaded SMU 13.0.0 above; constructor's
                // exclusive device/pool ownership persists, no mailbox
                // command is outstanding, and the owner is retained in
                // the SMU13 slot after installation.
                let mut owner =
                    unsafe { smu13::Smu::after_upload(&self.gpu, self.authority, &self.pool) }
                        .map_err(Error::Smu)?;
                let versions = owner.verify().await.map_err(Error::Smu)?;
                owner.read_board().await.map_err(Error::Smu)?;
                owner.configure_power().await.map_err(Error::Smu)?;
                let limits = owner.limits().ok_or(Error::Invalid)?;
                let ppt_limit_w = owner
                    .read_ppt_limit()
                    .await
                    .unwrap_or_else(|_| u32::from(limits.ppt_default_w));
                self.smu = Some(smu::SmuInfo {
                    smu_version: versions.firmware,
                    driver_if_version: versions.interface,
                });
                self.limits = Some(limits);
                smu13::install(owner).await;
                power::start(power::Seed {
                    limits,
                    ppt_limit_w,
                });
            }
            Stage::Gmc => {
                // SAFETY: the owned pool, trained VRAM and accepted firmware
                // persist; automatic gating and all queues are off.
                // `Gmc::initialize` documents "completed PSP/RLC startup":
                // PSP is done above; RLC boot runs in the Cp stage,
                // after GMC in Linux IP order. The stage still runs
                // because `initialize_inner`'s
                // actual register footprint is the two hubs, the NBIO
                // remap and the TLB flush — no RLC register is touched —
                // and the Cp stage's RLC bootload proof re-verifies it.
                self.gmc = Some(
                    unsafe { gmc::Gmc::new(&self.gpu, self.authority, &self.pool) }
                        .map_err(Error::Gmc)?,
                );
                // SAFETY: same retained owners and exclusive hub access.
                unsafe { self.gmc.as_mut().unwrap().initialize().await }.map_err(Error::Gmc)?;
                // Client VMIDs 1..15 at an empty root, before any queue runs,
                // for submissions' in-ring VM flushes to point at a client.
                // SAFETY: the same owners; no queue exists yet.
                unsafe { self.gmc.as_mut().unwrap().prepare_client_contexts().await }
                    .map_err(Error::Gmc)?;
            }
            Stage::Ih => {
                // The IH rings are reached through the GMC VMID0 system
                // aperture; without it the owner must not program them.
                let ready = self
                    .gmc
                    .as_ref()
                    .is_some_and(|gmc| gmc.state().vmid0_ready());
                if !ready {
                    return Err(Error::Invalid);
                }
                // SAFETY: constructor's exclusive device/pool/PCI
                // ownership persists; GMC VMID0 is ready above and no
                // engine that raises IVs has been enabled yet.
                self.ih = Some(
                    unsafe { ih::Ih::new(&self.gpu, self.authority, &self.pool, self.pci) }
                        .map_err(Error::Ih)?,
                );
                // SAFETY: same ownership; the owner is retained above
                // before enabling, so a failed enable still quarantines
                // the rings. Routing failure degrades to polling inside
                // the owner, as Linux's irq init does.
                let delivery =
                    unsafe { self.ih.as_mut().unwrap().initialize().await }.map_err(Error::Ih)?;
                self.ih_delivery = Some(delivery);
            }
            Stage::Thermal => {
                // SMU late-init IRQ state, armed only with every source
                // subscribed first so no IV the enable raises is
                // dispatched to nobody (the Navi22 thermal pattern).
                let handle = self.ih.as_ref().map(ih::Ih::handle).ok_or(Error::Invalid)?;
                let mut subscriptions = Vec::new();
                for source in [
                    ih::source::THM_L2H,
                    ih::source::THM_H2L,
                    ih::source::SMUIO_GPIO19,
                    ih::source::MP1_SMU_TO_DRIVER,
                ] {
                    subscriptions.push(handle.subscribe(source).map_err(Error::Ih)?);
                }
                let mut monitor =
                    power::thermal::Monitor::new(&self.gpu, self.authority, self.limits)
                        .ok_or(Error::Thermal(power::thermal::Error::Unsupported))?;
                monitor.arm().map_err(Error::Thermal)?;
                spawn_thermal(monitor, subscriptions);
            }
            Stage::Cp => {
                // PSP-load the complete graphics set (SDMA/CP/MES/RLC/
                // VCN/DMCUB, AUTOLOAD_RLC after RLC_G) and prove CP
                // idle + RLC BOOTLOAD_COMPLETE. This is firmware
                // acceptance and RLC boot only: no MES KIQ/gfx queues
                // are programmed and no submitter is registered here.
                let psp = self.psp.as_mut().ok_or(Error::Invalid)?;
                psp.load_gfx_rdna3(&self.firmware.graphics)
                    .await
                    .map_err(Error::Psp)?;
                self.gfx_boot = Some(psp.wait_gfx_boot_rdna3().await.map_err(Error::Psp)?);
            }
            Stage::Sdma => {
                // Kernel rings rung through the retained BAR2 page.
                // Construction fails closed on an NBIO whose SDMA
                // doorbell range register is ungrounded: that is a
                // missing prerequisite, named as such, never a guessed
                // register write. No client SDMA entity is registered
                // here; the rings are the kernel's own.
                let doorbells = self.doorbells.take().ok_or(Error::Invalid)?;
                // SAFETY: Cp PSP-loaded the SDMA firmware above, GMC
                // VMID0 is ready, and constructor ownership of the
                // engines/NBIF/BAR2/pool persists; no SDMA work is
                // outstanding on a cold boot.
                let mut owner = match unsafe {
                    sdma_queues::Sdma::new(&self.gpu, self.authority, &self.pool, doorbells)
                } {
                    Ok(owner) => owner,
                    Err(sdma_queues::Error::Unsupported) => {
                        return Err(Error::StageUnavailable(stage))
                    }
                    Err(error) => return Err(Error::Sdma(error)),
                };
                // SAFETY: same retained ownership and firmware state.
                unsafe { owner.start().await }.map_err(Error::Sdma)?;
                owner.test_ib().await.map_err(Error::Sdma)?;
                self.sdma = Some(owner);
            }
            // Submitter/Vcn/Dcn have no executable owner yet: their
            // firmware is loaded by the Cp stage, but no verified
            // GFX11/MES kernel queues exist and the DCN executor is
            // unbuilt (module docs). Fail closed with the stage named,
            // never a silent skip and never a registered submitter or
            // VCN entity that cannot run.
            Stage::Submitter | Stage::Vcn | Stage::Dcn => {
                return Err(Error::StageUnavailable(stage))
            }
        }
        Ok(())
    }
    async fn late_init(&mut self) {
        use core::fmt::Write as _;
        let cg_mask =
            crate::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw()).cg_mask;
        // SAFETY: constructor ownership of the GPU persists and this
        // backend alone writes the GFX clock-gating registers; no access.
        let gating = match unsafe { gc11::Gating::new(&self.gpu, self.authority, cg_mask) } {
            Ok(gating) => self.gating.insert(gating),
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi31 clock gating unavailable: {error:?}"
                );
                return;
            }
        };
        // SAFETY: every stage completed: the Cp stage proved the RLC
        // booted, GFXOFF was never allowed (GC is powered), and nothing
        // else programs the RLC.
        if let Err(error) = unsafe { gating.set_clockgating(true) }.await {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi31 GFX clock gating {error:?}"
            );
        }
    }
    fn report(&self) -> Result<Report, Error> {
        Ok(Report {
            chip: self.chip,
            stages_completed: STAGES.len() as u8,
            next_stage: None,
            smu: self.smu,
            aperture: self.gmc.as_ref().and_then(gmc::Gmc::aperture),
            ih_delivery: self.ih_delivery,
            gfx_boot: self.gfx_boot,
            sdma: self.sdma.as_ref().map(sdma_queues::Sdma::proof),
            gfx_clock_gating: self.gating.as_ref().map(gc11::Gating::state),
        })
    }
}

/// The retained Navi31 cold boot: the identity skeleton plus the ordered
/// stage sequence and its hardware backend. `run` drives the sequence
/// once; the owner is retained after success, failure or cancellation,
/// and independent reset is required before reusing quarantined resources.
#[derive(Debug)]
pub struct ColdBoot {
    skeleton: Skeleton,
    sequence: alloc::boxed::Box<Sequence<Hardware>>,
}

/// Everything [`ColdBoot::new`] takes ownership of (or borrows to clone
/// from) for one retained Navi31 cold boot. Grouped so the constructor
/// signature stays readable as prerequisites accrue; see the safety
/// contract on `ColdBoot::new` for what each field must be.
#[derive(Debug)]
pub struct ColdBootParams<'a> {
    pub gpu: &'a AmdGpu,
    pub pci: narf_bus::BusDevice,
    pub authority: Cap<BusDeviceCap, Write>,
    pub pool: &'a Pool,
    pub firmware: Firmware,
    pub exchange: Option<Training>,
    pub skeleton: Skeleton,
    pub doorbells: Doorbells,
}
impl ColdBoot {
    /// # Safety
    /// Caller owns a physical Navi31 GPU, permanent mappings and a pool made
    /// from its complete boot inventory, excluding every firmware/scanout/client
    /// allocation. Exclude concurrent PSP/SMU/DMUB/index/reset/power access.
    /// This is one cold boot, never attach/resume/reload. VRAM must be trained
    /// when `exchange` is None; otherwise satisfy
    /// `Trainer::new_navi31`'s full quiescence/preimage contract, including
    /// stopping CPU framebuffer writers. Retain this owner after run,
    /// failure or cancellation; independent reset is required before reusing
    /// quarantined resources. No queues may run. `pci` must identify this
    /// GPU's exclusively owned physical PCI function, and `doorbells`
    /// must be its exclusively owned, permanent BAR2 doorbell page.
    pub unsafe fn new(params: ColdBootParams<'_>) -> Result<Self, Error> {
        let ColdBootParams {
            gpu,
            pci,
            authority,
            pool,
            firmware,
            exchange,
            skeleton,
            doorbells,
        } = params;
        if pci.id.vendor != gpu.chip.vid
            || pci.id.device != gpu.chip.did
            || !matches!(pci.kind, narf_bus::BusKind::Pcie { .. })
        {
            return Err(Error::Unsupported);
        }
        // Navi31-first: Navi32/33 keep the platform skeleton (their
        // bring-up is a follow-up lane); only Navi31 executes stages.
        let chip = Rdna3Chip::of(gpu).ok_or(Error::Unsupported)?;
        if chip != Rdna3Chip::Navi31 {
            return Err(Error::Unsupported);
        }
        if !firmware.sos.is_psp13() {
            return Err(Error::Unsupported);
        }
        // PSP layout preflight (MP0/NBIO/GC/HDP banks) before any device
        // access; the trainer re-resolves it when training runs.
        let layout = psp::navi31_layout(gpu).map_err(Error::Psp)?;
        layout
            .validate_pool(gpu, &authority, pool)
            .map_err(Error::Psp)?;
        // SMU bring-up preflight: the MP1 mailbox and the expected
        // driver-IF version must resolve now, not mid-sequence.
        if gpu.mp1_mailbox_base().is_none() || gpu.expected_smu_driver_if_version().is_none() {
            return Err(Error::Unsupported);
        }
        // The controller slot cannot be re-acquired after `claim_navi31`
        // sets DISCRETE_OWNED, so the backend keeps its own copy of the
        // probed handles (Navi48's pattern): register mappings, chip and
        // VRAM identity, discovery blocks and the VBIOS. Mode, backlight
        // and firmware-loaded state start unset, as at probe time.
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(gpu.ip_blocks.len())
            .map_err(|_| Error::Allocation)?;
        blocks.extend_from_slice(&gpu.ip_blocks);
        let saved = AmdGpu {
            regs: gpu.regs,
            fb_bar: gpu.fb_bar,
            chip: gpu.chip,
            vram: gpu.vram,
            ip_blocks: blocks,
            gc_info: gpu.gc_info,
            vbios: gpu
                .vbios
                .as_ref()
                .map(|v| v.try_clone())
                .transpose()
                .map_err(|_| Error::Allocation)?,
            mode: None,
            backlight_percent: None,
            fw_loaded: false,
        };
        let trainer = if let Some(exchange) = exchange {
            // SAFETY: caller reserves exchange and excludes all conflicting clients.
            Some(
                unsafe { training::Trainer::new_navi31(&saved, authority, exchange) }
                    .map_err(Error::Training)?,
            )
        } else {
            None
        };
        Ok(Self {
            skeleton,
            sequence: alloc::boxed::Box::new(Sequence {
                backend: Hardware {
                    chip,
                    gpu: saved,
                    pci,
                    authority,
                    pool: pool.clone(),
                    firmware,
                    trainer,
                    sos: None,
                    psp: None,
                    smu: None,
                    limits: None,
                    gmc: None,
                    ih: None,
                    ih_delivery: None,
                    gfx_boot: None,
                    doorbells: Some(doorbells),
                    sdma: None,
                    gating: None,
                },
                state: State::Prepared,
            }),
        })
    }
    /// Drive the retained sequence once, to completion or to the first
    /// failing stage. A second call fails closed (`Busy`).
    pub async fn run(&mut self) -> Result<Report, Error> {
        self.sequence.run().await
    }
    /// The retained identity skeleton (die, IP versions, framebuffer
    /// ownership), for the platform status report.
    pub fn skeleton(&self) -> Skeleton {
        self.skeleton
    }
    /// IH dispatch endpoint, once the Ih stage has constructed the
    /// owner. Waiters receive a terminal error if the rings close.
    pub fn interrupts(&self) -> Option<ih::Handle> {
        self.sequence.backend.ih.as_ref().map(ih::Ih::handle)
    }
    /// (stages completed, next stage) for the platform status report.
    pub fn progress(&self) -> (u8, Option<Stage>) {
        match self.sequence.state {
            State::Prepared => (0, STAGES.first().copied()),
            State::Running(stage) | State::Failed(stage, _) => (
                STAGES.iter().position(|s| s == &stage).unwrap_or(0) as u8,
                Some(stage),
            ),
            State::MemoryReady => (STAGES.len() as u8, None),
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi31_boot_tests.rs"]
mod tests;

/// ColdBoot stage gate: an out-of-range stage is refused, graphics firmware
/// must be loaded and the BAR2 doorbell mapped before Cp/Sdma-class stages
/// execute, and without silicon verification a stage is fixture-only and
/// never claimed as hardware-proven.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Navi31StageGateInput {
    /// stage index.
    pub stage_index: u32,
    /// stage count.
    pub stage_count: u32,
    /// fw loaded.
    pub fw_loaded: bool,
    /// doorbell mapped.
    pub doorbell_mapped: bool,
    /// silicon verified.
    pub silicon_verified: bool,
}

/// Outcome of the Navi31 ColdBoot stage gate core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Navi31StageGateDecision {
    /// ExecuteStage.
    ExecuteStage,
    /// FixtureOnly.
    FixtureOnly,
    /// DeferFirmware.
    DeferFirmware,
    /// DeferDoorbell.
    DeferDoorbell,
    /// RefuseStage.
    RefuseStage,
}

/// Decide the navi31 stage gate outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_navi31_stage_gate(input: Navi31StageGateInput) -> Navi31StageGateDecision {
    if input.stage_index >= input.stage_count {
        return Navi31StageGateDecision::RefuseStage;
    }
    if !input.fw_loaded {
        return Navi31StageGateDecision::DeferFirmware;
    }
    if !input.doorbell_mapped {
        return Navi31StageGateDecision::DeferDoorbell;
    }
    if !input.silicon_verified {
        return Navi31StageGateDecision::FixtureOnly;
    }
    Navi31StageGateDecision::ExecuteStage
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn navi31_stage_gate_decision_code(decision: Navi31StageGateDecision) -> u32 {
    match decision {
        Navi31StageGateDecision::ExecuteStage => 0,
        Navi31StageGateDecision::FixtureOnly => 1,
        Navi31StageGateDecision::DeferFirmware => 2,
        Navi31StageGateDecision::DeferDoorbell => 3,
        Navi31StageGateDecision::RefuseStage => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn navi31_stage_gate_is_refusal(decision: Navi31StageGateDecision) -> bool {
    matches!(decision, Navi31StageGateDecision::RefuseStage)
}

#[cfg(test)]
mod navi31_stage_gate_wave3700_tests {
    use super::*;

    #[test]
    fn navi31_stage_gate_decision_table() {
        assert_eq!(
            decide_navi31_stage_gate(Navi31StageGateInput {
                stage_index: 9,
                stage_count: 9,
                fw_loaded: true,
                doorbell_mapped: true,
                silicon_verified: true
            }),
            Navi31StageGateDecision::RefuseStage
        );
        assert_eq!(
            decide_navi31_stage_gate(Navi31StageGateInput {
                stage_index: 6,
                stage_count: 9,
                fw_loaded: false,
                doorbell_mapped: true,
                silicon_verified: false
            }),
            Navi31StageGateDecision::DeferFirmware
        );
        assert_eq!(
            decide_navi31_stage_gate(Navi31StageGateInput {
                stage_index: 7,
                stage_count: 9,
                fw_loaded: true,
                doorbell_mapped: false,
                silicon_verified: false
            }),
            Navi31StageGateDecision::DeferDoorbell
        );
        assert_eq!(
            decide_navi31_stage_gate(Navi31StageGateInput {
                stage_index: 7,
                stage_count: 9,
                fw_loaded: true,
                doorbell_mapped: true,
                silicon_verified: false
            }),
            Navi31StageGateDecision::FixtureOnly
        );
        assert_eq!(
            decide_navi31_stage_gate(Navi31StageGateInput {
                stage_index: 7,
                stage_count: 9,
                fw_loaded: true,
                doorbell_mapped: true,
                silicon_verified: true
            }),
            Navi31StageGateDecision::ExecuteStage
        );
        assert_eq!(
            navi31_stage_gate_decision_code(Navi31StageGateDecision::ExecuteStage),
            0
        );
        assert!(navi31_stage_gate_is_refusal(
            Navi31StageGateDecision::RefuseStage
        ));
    }
}

/// ColdBoot stage execution matrix (#3795 census closure):
/// the first eight stages execute; Submitter/Vcn/Dcn fail
/// closed by name until verified GFX11/MES kernel queues and
/// the DCN executor exist. This table is the single record
/// the census tracker closes against -- a stage may move to
/// `Executes` only with its owner in tree, never by editing
/// this table alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageExecution {
    Executes,
    FailsClosedNamed,
}

pub const NAVI31_STAGE_EXECUTION: [(Stage, StageExecution); 11] = [
    (Stage::MemoryTraining, StageExecution::Executes),
    (Stage::Psp, StageExecution::Executes),
    (Stage::Smu, StageExecution::Executes),
    (Stage::Gmc, StageExecution::Executes),
    (Stage::Ih, StageExecution::Executes),
    (Stage::Thermal, StageExecution::Executes),
    (Stage::Cp, StageExecution::Executes),
    (Stage::Sdma, StageExecution::Executes),
    (Stage::Submitter, StageExecution::FailsClosedNamed),
    (Stage::Vcn, StageExecution::FailsClosedNamed),
    (Stage::Dcn, StageExecution::FailsClosedNamed),
];

pub const fn navi31_executing_stages() -> u32 {
    let mut n = 0;
    let mut i = 0;
    while i < NAVI31_STAGE_EXECUTION.len() {
        if matches!(NAVI31_STAGE_EXECUTION[i].1, StageExecution::Executes) {
            n += 1;
        }
        i += 1;
    }
    n
}

#[cfg(test)]
mod navi31_stage_matrix_tests {
    use super::*;
    #[test]
    fn eight_execute_three_fail_closed() {
        assert_eq!(navi31_executing_stages(), 8);
        assert_eq!(NAVI31_STAGE_EXECUTION.len(), 11);
    }
}
