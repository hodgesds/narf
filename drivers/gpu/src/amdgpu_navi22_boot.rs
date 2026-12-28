// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ordered cold-boot firmware bring-up for Navi22. The caller supplies an
//! exclusive pool and trained VRAM or an explicit training inventory. The
//! only reset is the explicitly prepared reset-on-init of a posted card (Linux
//! `nv_need_reset_on_init`). No pool carving, platform initcall, modeset or
//! acceleration publication happens here.
use crate::{
    amdgpu::AmdGpu, amdgpu_gddr6 as gddr6, amdgpu_gfx_navi22 as gfx, amdgpu_power_navi22 as power,
    amdgpu_psp_boot as sos, amdgpu_psp_ring as psp, amdgpu_smu_navi22 as smu, amdgpu_vram::Pool,
};
use alloc::boxed::Box;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Invalid,
    Allocation,
    Sos(sos::Error),
    Psp(psp::Error),
    Smu(smu::Error),
    Graphics(gfx::Error),
    Training(gddr6::Error),
    Power(power::Error),
    MemoryHubs(crate::amdgpu_gmc_navi22::Error),
    Sdma(crate::amdgpu_sdma_navi22::Error),
    Dmub(crate::amdgpu_dmub_navi22::Error),
    Display(crate::amdgpu_navi22_display::Error),
    Modeset(crate::amdgpu_navi22_modeset::Error),
    Queues(crate::amdgpu_cp_navi22::Error),
    Reset(crate::amdgpu_reset_navi22::Error),
    Interrupts(crate::amdgpu_ih_navi22::Error),
    Media(crate::amdgpu_vcn_navi22::Error),
    Topology(crate::amdgpu_gfx10_topology::Error),
    PowerSaving(crate::amdgpu_navi22_power_saving::Error),
}
/// All files are validated and copied before the first device operation.
#[derive(Debug)]
pub struct Firmware {
    sos: sos::Firmware,
    smc: smu::Firmware,
    graphics: gfx::Firmware,
    power: Option<power::Prepared>,
    dmub: Option<crate::amdgpu_dmub_navi22::Prepared>,
    display: Option<DisplayPrep>,
}
impl Firmware {
    fn check_device(&self, gpu: &AmdGpu) -> Result<(), Error> {
        let profile =
            crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did).ok_or(Error::Invalid)?;
        if self.sos.rdna2_profile() != Some(profile)
            || self.smc.profile() != profile
            || self.graphics.profile() != profile
            || self.power.as_ref().is_some_and(|p| p.profile != profile)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// The versions `AMDGPU_INFO_FW_VERSION` reports for this validated set
    /// (Linux takes them from the requested files' headers, not the device).
    pub fn uapi_versions(&self) -> Option<crate::amdgpu_info_navi22::Firmware> {
        use crate::amdgpu_gfx_firmware::Source;
        let g = |source| self.graphics.source_bytes(source);
        crate::amdgpu_info_navi22::Firmware::parse(&crate::amdgpu_info_navi22::Files {
            me: g(Source::Me)?,
            pfp: g(Source::Pfp)?,
            ce: g(Source::Ce)?,
            mec: g(Source::Mec)?,
            mec2: g(Source::Mec2),
            rlc: g(Source::Rlc)?,
            sdma: g(Source::Sdma)?,
            sos: Some(self.sos.bytes()),
            toc: None,
            vcn: g(Source::Vcn)?,
            dmcub: g(Source::Dmcub)?,
        })
        .ok()
    }
    pub fn open(
        gpu: &AmdGpu,
        registry: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        psp::validate_navi22_layout(gpu).map_err(Error::Psp)?;
        Self::open_rdna2(gpu, registry)
    }
    /// Prepare the exact discrete RDNA2 firmware inventory without device I/O.
    pub fn open_rdna2(
        gpu: &AmdGpu,
        registry: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        psp::validate_rdna2_layout(gpu).map_err(Error::Psp)?;
        Ok(Self {
            sos: sos::Firmware::open(gpu, registry).map_err(Error::Sos)?,
            smc: smu::Firmware::open_rdna2(gpu, registry).map_err(Error::Smu)?,
            graphics: gfx::Firmware::open_rdna2(gpu, registry).map_err(Error::Graphics)?,
            power: None,
            dmub: None,
            display: None,
        })
    }
    /// Remove harvested VCN instances (`adev->vcn.harvest_config`) before PSP
    /// receives the graphics set; the media owner follows the same mask.
    pub fn harvest_vcn(&mut self, harvested: u8) {
        self.graphics.harvest_vcn(harvested);
    }
    /// Decode the board's connector routes (DDC line, HPD, transmitter) from
    /// the VBIOS before any device write. Optional: firmware bring-up does not
    /// depend on display routing.
    pub fn prepare_display(&mut self, gpu: &AmdGpu) -> Result<(), Error> {
        crate::amdgpu_dcn_profile::Profile::resolve(gpu).map_err(|_| Error::Invalid)?;
        let vbios = gpu.vbios.as_ref().ok_or(Error::Invalid)?;
        let inventory =
            |error| Error::Display(crate::amdgpu_navi22_display::Error::Inventory(error));
        let paths =
            crate::amdgpu_dcn_inventory::display_paths(gpu, vbios.bytes()).map_err(inventory)?;
        // bios_parser2 takes the crystal from dce_refclk_10khz (27 MHz if zero).
        let crystal =
            crate::amdgpu_dcn_inventory::dchub_refclk_khz(vbios.bytes()).map_err(inventory)?;
        // The VBIOS command tables and vram_info are needed after the
        // controller's own copy becomes inaccessible.
        let mut bytes = alloc::vec::Vec::new();
        bytes
            .try_reserve_exact(vbios.bytes().len())
            .map_err(|_| Error::Allocation)?;
        bytes.extend_from_slice(vbios.bytes());
        self.display = Some(DisplayPrep {
            paths,
            crystal,
            vbios: bytes,
        });
        Ok(())
    }
    /// Prepare DCN3.0's nonsecure DMUB storage before starting any hardware.
    pub fn prepare_dmub(&mut self, gpu: &AmdGpu) -> Result<(), Error> {
        psp::validate_rdna2_layout(gpu).map_err(Error::Psp)?;
        let vbios = gpu.vbios.as_ref().ok_or(Error::Invalid)?;
        self.dmub = Some(
            crate::amdgpu_dmub_navi22::Prepared::new(
                self.graphics.dmcub_bytes().map_err(Error::Graphics)?,
                vbios.bytes(),
                self.sos.image().map_err(Error::Sos)?.version(),
            )
            .map_err(Error::Dmub)?,
        );
        Ok(())
    }
    /// Prepare this board's power table before any device writes. Production
    /// platform boot always calls this; explicit firmware-only callers may
    /// omit it, in which case Report::power is None and no table is sent.
    pub fn prepare_power(&mut self, gpu: &AmdGpu, identity: power::Identity) -> Result<(), Error> {
        self.check_device(gpu)?;
        psp::validate_rdna2_layout(gpu).map_err(Error::Psp)?;
        let vbios = gpu
            .vbios
            .as_ref()
            .ok_or(Error::Power(power::Error::MissingVbios))?;
        let prepared = power::Prepared::new(vbios, &self.smc, identity).map_err(Error::Power)?;
        prepared.boot_policy().map_err(Error::Power)?;
        self.power = Some(prepared);
        Ok(())
    }
}
impl Firmware {
    /// Prepare the display inputs and DMUB storage again for a recovered
    /// owner, from the VBIOS copy and routes the first boot retained (the
    /// controller's own VBIOS is no longer reachable).
    fn restore_display(
        &mut self,
        vbios: alloc::vec::Vec<u8>,
        crystal: u32,
        paths: alloc::vec::Vec<crate::amdgpu_dcn_inventory::Path>,
    ) -> Result<(), Error> {
        self.dmub = Some(
            crate::amdgpu_dmub_navi22::Prepared::new(
                self.graphics.dmcub_bytes().map_err(Error::Graphics)?,
                &vbios,
                self.sos.image().map_err(Error::Sos)?.version(),
            )
            .map_err(Error::Dmub)?,
        );
        self.display = Some(DisplayPrep {
            paths,
            crystal,
            vbios,
        });
        Ok(())
    }
}
/// VBIOS-derived display inputs, copied before any device write.
#[derive(Debug)]
struct DisplayPrep {
    paths: alloc::vec::Vec<crate::amdgpu_dcn_inventory::Path>,
    crystal: u32,
    vbios: alloc::vec::Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    ResetOnInit,
    /// `nv_common_hw_init`'s `nv_program_aspm` (NBIO 2.3 ASPM).
    Common,
    MemoryTraining,
    Sos,
    Ring,
    TrustedMemory,
    Smc,
    SmuVersions,
    PowerTable,
    DmubQuiesce,
    Graphics,
    RlcBoot,
    PowerSetup,
    MemoryHubs,
    Gart,
    Interrupts,
    GoldenSettings,
    SdmaTest,
    InterruptTest,
    DmubStart,
    Doorbells,
    GfxSetup,
    Kiq,
    ComputeQueues,
    GfxRing,
    SdmaQueues,
    IbTests,
    FenceInterrupts,
    Media,
    Jpeg,
    MediaIbTests,
    ReadTopology,
}
const STAGES: [Stage; 32] = [
    Stage::ResetOnInit,
    // The COMMON block's hw_init (phase 1) precedes PSP and SMU hw_init,
    // memory training included, and follows the reset on init.
    Stage::Common,
    Stage::MemoryTraining,
    Stage::Sos,
    Stage::Ring,
    Stage::TrustedMemory,
    Stage::Smc,
    Stage::SmuVersions,
    Stage::PowerTable,
    Stage::DmubQuiesce,
    Stage::Graphics,
    Stage::RlcBoot,
    Stage::PowerSetup,
    Stage::MemoryHubs,
    // gmc_v10_0_hw_init's gart_enable completes GMC before any engine.
    Stage::Gart,
    // Linux enables IH (hw_init phase 1) after COMMON/GMC and before every
    // phase-2 engine. Its VRAM ring needs VMID0, so IH follows MemoryHubs.
    Stage::Interrupts,
    // gfx_v10_0_hw_init's init_golden_registers: GFX precedes SDMA in the
    // phase-2 pass, so GC golden settings land before SDMA starts.
    Stage::GoldenSettings,
    Stage::SdmaTest,
    Stage::InterruptTest,
    // gfx_v10_0_hw_init / cp_resume, sdma_v5_2_start, amdgpu_ib_ring_tests.
    Stage::Doorbells,
    Stage::GfxSetup,
    Stage::Kiq,
    Stage::ComputeQueues,
    Stage::GfxRing,
    Stage::SdmaQueues,
    Stage::IbTests,
    // Arms EOP/trap interrupts and routes them to fence waiters.
    Stage::FenceInterrupts,
    // dm_dmub_hw_init. Linux runs it before GFX in the phase-2 pass, but no
    // queue stage depends on DMUB; here it follows every queue/fence proof
    // and is non-fatal, so a DMUB failure cannot cost GFX/SDMA/media.
    Stage::DmubStart,
    // vcn_v3_0_hw_init, jpeg_v3_0_hw_init, then the multimedia part of
    // amdgpu_ib_ring_tests. Linux runs VCN/JPEG hw_init after GFX/SDMA in
    // the same phase-2 pass; here they follow every display, queue and fence
    // proof so a media fault cannot delay or alter them, and the IB tests
    // already have IH-routed fences. Each media stage is non-fatal.
    Stage::Media,
    Stage::Jpeg,
    Stage::MediaIbTests,
    // gfx_v10_0_constants_init's setup_rb/get_cu_info/get_tcc_info reads, for
    // AMDGPU_INFO. Appended: RLC is booted, GFX powered and the idle kernel
    // queues never touch GRBM indexing after GfxSetup.
    Stage::ReadTopology,
];
/// INT_CONTEXT of the boot SDMA0 TRAP round trip.
const TRAP_CONTEXT: u32 = 0x0675_0022; // linux: n/a (NARF-chosen TRAP INT_CONTEXT tag)
/// Firmware/power observations, optional VMID0 and SDMA execution proof.
/// This does not publish acceleration or initialize native display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// Present when SOS was running and the ASIC was reset before bring-up.
    pub reset: Option<crate::amdgpu_reset_navi22::Report>,
    pub smu: smu::Versions,
    pub gfx: psp::GfxBootStatus,
    pub power: Option<power::Info>,
    pub power_status: Option<smu::PowerStatus>,
    pub media_firmware: psp::MediaFirmware,
    pub memory_aperture: Option<crate::amdgpu_gmc_navi22::Aperture>,
    pub sdma: Option<crate::amdgpu_sdma_navi22::Proof>,
    pub dmub: Option<crate::amdgpu_dmub_navi22::Status>,
    /// Kernel GFX/compute/SDMA ring and IB tests passed.
    pub queues: Option<crate::amdgpu_cp_navi22::QueueProof>,
    pub interrupts: Option<crate::amdgpu_ih_navi22::Status>,
    /// VCN/JPEG owner state; failures there leave the boot degraded only.
    pub media: Option<crate::amdgpu_vcn_navi22::Status>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "boot state snapshots remain Copy and allocation-free"
)]
pub enum State {
    Prepared,
    Running(Stage),
    FirmwareReady(Report),
    Failed { stage: Stage, error: Error },
    Released,
}
trait Backend {
    /// None marks entry; Some records the terminal result, once per stage.
    fn progress(&mut self, stage: Stage, result: Option<Result<(), Error>>);
    async fn step(&mut self, stage: Stage) -> Result<(), Error>;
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
            // Stored outside the future, so dropping the future cannot permit
            // replay or discard the backend's outstanding hardware owners.
            self.state = State::Running(stage);
            self.backend.progress(stage, None);
            let result = self.backend.step(stage).await;
            self.backend.progress(stage, Some(result));
            if let Err(error) = result {
                self.state = State::Failed { stage, error };
                return Err(error);
            }
        }
        match self.backend.report() {
            Ok(report) => {
                self.state = State::FirmwareReady(report);
                Ok(report)
            }
            Err(error) => {
                self.state = State::Failed {
                    stage: STAGES[STAGES.len() - 1],
                    error,
                };
                Err(error)
            }
        }
    }
}
#[derive(Debug)]
struct HdmiVrrCache {
    edid: alloc::vec::Vec<u8>,
    caps: Option<crate::amdgpu_freesync::AmdVsdb>,
}
#[derive(Debug)]
struct Hardware {
    // Private immutable register/identity snapshot; physical authority still
    // belongs exclusively to ColdBoot. No controller guard spans an await.
    gpu: AmdGpu,
    authority: Cap<BusDeviceCap, Write>,
    pool: Pool,
    firmware: Firmware,
    secure_dmub: Option<crate::amdgpu_vram_boot::SecureDmub>,
    reset: Option<crate::amdgpu_reset_navi22::Reset>,
    reset_report: Option<crate::amdgpu_reset_navi22::Report>,
    training: Option<gddr6::Trainer>,
    /// The trainer finished before a mode1 reset; replay its cache
    /// (PSP_MEM_TRAIN_RESUME) instead of cold training. Set only by
    /// `into_recovery`, which always installs a recovery reset alongside
    /// it, so a replay never runs without a completed reset first.
    training_resume: bool,
    bootstrap: Option<sos::Bootloader>,
    psp: Option<psp::Psp>,
    smu: Option<smu::Smu>,
    versions: Option<smu::Versions>,
    gfx_status: Option<psp::GfxBootStatus>,
    power_status: Option<smu::PowerStatus>,
    gmc: Option<crate::amdgpu_gmc_navi22::Gmc>,
    sdma: Option<crate::amdgpu_sdma_navi22::Sdma>,
    dmub: Option<crate::amdgpu_dmub_navi22::Dmub>,
    display: Option<crate::amdgpu_navi22_display::Display>,
    /// DCN3.0 Linux never routes AUX/HPD through DMUB; only an explicit
    /// opt-in plus a firmware capability reply re-enables that transport.
    dmub_aux: bool,
    hdmi_vrr: alloc::vec::Vec<Option<HdmiVrrCache>>,
    /// VBIOS copy and crystal for the native modeset, and its retained owner.
    display_bios: Option<(alloc::vec::Vec<u8>, u32)>,
    modeset: Option<crate::amdgpu_navi22_modeset::Pipeline>,
    /// Presentation of the lit pipe (amdgpu_navi22_scanout), built after it
    /// lights and stopped before the pipeline tears it down.
    scanout: Option<crate::amdgpu_navi22_scanout::Scanout>,
    /// A multi-stream context (KMS CRTCs 1..), lit instead of `modeset`.
    group: Option<crate::amdgpu_navi22_modeset::Group>,
    queues: Option<Queues>,
    ih: Option<crate::amdgpu_ih_navi22::Ih>,
    media: Option<crate::amdgpu_vcn_navi22::Media>,
    /// The `amdgpu.navi22_pg` opt-in's owners; None on a default boot.
    power_saving: Option<crate::amdgpu_navi22_power_saving::Retained>,
}
/// Kernel queue owners, retained through success, failure and cancellation.
#[derive(Debug)]
struct Queues {
    doorbells: crate::amdgpu_cp_navi22::Doorbells,
    gfx: crate::amdgpu_cp_navi22::Gfx,
    compute: crate::amdgpu_kiq_navi22::Compute,
    sdma: crate::amdgpu_sdma_navi22_queues::Sdma,
}
impl Queues {
    // SAFETY contract for every call: ColdBoot exclusively owns the GPU,
    // firmware/RLC are up, VMID0 is ready, clock gating and GFXOFF stay off,
    // and stages run strictly in STAGES order without replay.
    async fn step(
        &mut self,
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        stage: Stage,
    ) -> Result<(), crate::amdgpu_cp_navi22::Error> {
        match stage {
            // SAFETY: see above; the doorbell page belongs to this GPU's BAR2.
            Stage::Doorbells => unsafe {
                crate::amdgpu_cp_navi22::enable_doorbell_apertures_rdna2(
                    gpu,
                    authority,
                    self.doorbells,
                )
            },
            // SAFETY: see above.
            Stage::GfxSetup => unsafe { self.gfx.configure().await },
            // SAFETY: see above; GFX setup completed in the previous stage.
            Stage::Kiq => unsafe { self.compute.init_kiq().await },
            // SAFETY: see above; the KIQ is live.
            Stage::ComputeQueues => unsafe { self.compute.map_compute().await },
            // SAFETY: see above; KIQ/KCQ precede the gfx rings as in cp_resume.
            // Linux's default async path: MQDs, KIQ MAP_QUEUES, cp_gfx_start.
            Stage::GfxRing => unsafe {
                let maps = self.gfx.prepare_queues()?;
                if let Err(error) = self.compute.map_gfx(&maps).await {
                    self.gfx.abandon_mapping();
                    return Err(error);
                }
                self.gfx.start_mapped().await
            },
            // SAFETY: see above; the SDMA0 proof ring finished and is idle.
            Stage::SdmaQueues => unsafe { self.sdma.start().await },
            Stage::IbTests => {
                self.gfx.test_ib().await?;
                self.compute.test_ib().await?;
                self.sdma.test_ib().await
            }
            _ => Ok(()),
        }
    }
    fn proof(&self) -> Option<crate::amdgpu_cp_navi22::QueueProof> {
        (self.gfx.state() == crate::amdgpu_cp_navi22::GfxState::Verified
            && self.compute.state() == crate::amdgpu_kiq_navi22::State::Verified
            && self.sdma.state() == crate::amdgpu_sdma_navi22_queues::State::Verified)
            .then(|| crate::amdgpu_cp_navi22::QueueProof {
                gfx: self.gfx.proof(),
                compute: self.compute.proof(),
                sdma: self.sdma.proof(),
            })
    }
}
/// Kernel queue a CP EOP / SDMA trap entry completed (`gfx_v10_0_eop_irq`
/// me/pipe decode, `sdma_v5_2_process_trap_irq` client).
fn fence_engine(iv: &crate::amdgpu_ih_navi22::Iv) -> Option<crate::amdgpu_fence_navi22::Engine> {
    use crate::{amdgpu_fence_navi22::Engine, amdgpu_ih_navi22::source};
    let from = crate::amdgpu_ih_navi22::Source {
        client: iv.client,
        src: iv.src,
    };
    if from == source::GFX_EOP {
        return match iv.cp_queue().me {
            0 => Some(Engine::Gfx),
            1 => Some(Engine::Compute),
            2 => Some(Engine::Kiq),
            _ => None,
        };
    }
    if from == source::SDMA0_TRAP {
        return Some(Engine::Sdma0);
    }
    [
        (source::SDMA1_TRAP, Engine::Sdma1),
        (source::SDMA2_TRAP, Engine::Sdma2),
        (source::SDMA3_TRAP, Engine::Sdma3),
    ]
    .into_iter()
    .find_map(|(source, engine)| (from == source).then_some(engine))
}
/// `gfx_v10_0_handle_priv_fault` for the queues this owner actually runs.
/// A disabled pipe/queue or another source cannot accuse an active client.
fn cp_fault_engine(iv: &crate::amdgpu_ih_navi22::Iv) -> Option<crate::amdgpu_fence_navi22::Engine> {
    use crate::{
        amdgpu_fence_navi22::Engine,
        amdgpu_ih_navi22::{source, Source},
    };
    let from = Source {
        client: iv.client,
        src: iv.src,
    };
    if !matches!(
        from,
        source::GFX_BAD_OPCODE | source::GFX_PRIV_REG | source::GFX_PRIV_INSTR
    ) {
        return None;
    }
    let q = iv.cp_queue();
    match (q.me, q.pipe, q.queue) {
        (0, 0, 0) => Some(Engine::Gfx),
        (1, 0, 0) if from != source::GFX_PRIV_INSTR => Some(Engine::Compute),
        _ => None,
    }
}
static CP_FAULTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// One IH waiter forwards queue completions and reports CP errors. Subscribe
/// to every source before unmasking hardware. A terminal IH error wakes all
/// waiters so each re-samples and observes device loss. Raphael's graphics
/// coordinator routes through this too (its SDMA1-3 sources never fire).
pub(crate) fn route_fences(
    ih: &crate::amdgpu_ih_navi22::Handle,
) -> Result<(), crate::amdgpu_ih_navi22::Error> {
    use crate::amdgpu_ih_navi22::{source, Delivery};
    let mut subscriptions = ih.subscriptions();
    for from in [
        source::GFX_EOP,
        source::SDMA0_TRAP,
        source::SDMA1_TRAP,
        source::SDMA2_TRAP,
        source::SDMA3_TRAP,
        source::GFX_BAD_OPCODE,
        source::GFX_PRIV_REG,
        source::GFX_PRIV_INSTR,
    ] {
        subscriptions.add(from)?;
    }
    let generation = crate::amdgpu_fence_navi22::generation();
    let router = async move {
        loop {
            match subscriptions.wait().await {
                Ok(iv) => {
                    if let Some(engine) = fence_engine(&iv) {
                        crate::amdgpu_navi22_cs::fence_interrupt(engine);
                        crate::amdgpu_fence_navi22::notify(engine);
                    } else if matches!(
                        iv.source(),
                        source::GFX_BAD_OPCODE | source::GFX_PRIV_REG | source::GFX_PRIV_INSTR
                    ) {
                        // An old IH task may have waited across a reset.
                        // Never charge its fault to the replacement owner.
                        if crate::amdgpu_fence_navi22::generation() != generation {
                            continue;
                        }
                        let engine = cp_fault_engine(&iv);
                        let seen = CP_FAULTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        if seen < 16 {
                            use core::fmt::Write;
                            let _ = writeln!(narf_console::Writer,
                                    "amdgpu: navi22 CP fault src={} ring={:#x} vmid={} pasid={} engine={engine:?} epoch={generation} data={:x?}",
                                    iv.src, iv.ring_id, iv.vmid, iv.pasid, iv.src_data);
                        }
                        if let Some(engine) = engine {
                            // Error completion wakes clients but does not
                            // retire GPU-reachable memory. The watchdog
                            // retains responsibility for device recovery.
                            crate::amdgpu_navi22_cs::hung(engine, generation);
                        }
                    }
                }
                Err(_) => {
                    crate::amdgpu_fence_navi22::notify_all();
                    return;
                }
            }
        }
    };
    // amdgpu_fence_process runs from the IH vector's hard IRQ
    // (amdgpu_ih_process → amdgpu_irq_dispatch → gfx_v10_0_eop_irq /
    // sdma_v5_2_process_trap_irq): the router follows that vector.
    match ih.delivery() {
        Delivery::Msi { vector } | Delivery::MsiX { vector } => {
            // Built-in domain scoping (#4011 S4): DRIVER_2 ("graphics").
            narf_interrupts::irq_thread::spawn_irq_thread_in_domain(
                vector,
                router,
                narf_lib::id::DomainId::DRIVER_2,
            );
        }
        Delivery::Pending | Delivery::Polling => {
            narf_scheduler::spawn_in_domain(router, narf_lib::id::DomainId::DRIVER_2);
        }
    }
    Ok(())
}
/// Device loss and revoked authority stop the boot; any other failure of the
/// diagnostic round trip leaves IH enabled with watchdog/polling delivery.
fn fatal(error: Error) -> bool {
    use crate::{amdgpu_ih_navi22 as ih, amdgpu_sdma_navi22 as sdma};
    matches!(
        error,
        Error::Sdma(sdma::Error::DeviceGone | sdma::Error::Revoked)
            | Error::Interrupts(
                ih::Error::DeviceGone
                    | ih::Error::Revoked
                    | ih::Error::Closed(ih::Closed::DeviceLost | ih::Closed::AuthorityRevoked)
            )
    )
}
/// Device loss and revoked authority stop the boot; every other media
/// failure is logged and the owner retained (quarantined), like InterruptTest.
fn media_result(
    stage: Stage,
    result: Result<(), crate::amdgpu_vcn_navi22::Error>,
) -> Result<(), Error> {
    use crate::amdgpu_vcn_navi22::Error as Vcn;
    match result {
        Ok(()) => Ok(()),
        Err(error @ (Vcn::DeviceGone | Vcn::Revoked)) => Err(Error::Media(error)),
        Err(error) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 {stage:?}: degraded {error:?}"
            );
            Ok(())
        }
    }
}
/// Device loss and revoked authority stop the boot; any other DMUB failure
/// leaves the owner Failed (storage retained) and the boot degraded: the
/// display paths that need DMUB refuse a non-Running owner.
fn dmub_result(result: Result<(), crate::amdgpu_dmub_navi22::Error>) -> Result<(), Error> {
    use crate::amdgpu_dmub_navi22::Error as Dmub;
    match result {
        Ok(()) => Ok(()),
        Err(error @ (Dmub::DeviceGone | Dmub::Revoked)) => Err(Error::Dmub(error)),
        Err(error) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 DmubStart: degraded {error:?}"
            );
            Ok(())
        }
    }
}
/// DmubQuiesce outcome: `Ok(true)` keeps the owner, `Ok(false)` drops it.
/// dm_dmub_hw_init treats a fused-off DMCUB ("DMUB unsupported on ASIC") as
/// a board without DMUB, not a failure; VBIOS display tables then run in the
/// ATOM interpreter. dmub_dcn20_reset already forces a hung DMCUB into
/// reset, so any other error (readback, device loss) stops the boot.
fn dmub_quiesce_result(
    result: Result<(), crate::amdgpu_dmub_navi22::Error>,
) -> Result<bool, Error> {
    match result {
        Ok(()) => Ok(true),
        Err(crate::amdgpu_dmub_navi22::Error::Unsupported) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 DMUB unsupported on ASIC (DMCUB fused off)"
            );
            Ok(false)
        }
        Err(error) => Err(Error::Dmub(error)),
    }
}
async fn trap_round_trip(
    ih: &mut crate::amdgpu_ih_navi22::Ih,
    sdma: &mut crate::amdgpu_sdma_navi22::Sdma,
) -> Result<(), Error> {
    use crate::amdgpu_ih_navi22 as ih_mod;
    let mut waiter = ih
        .handle()
        .subscribe(ih_mod::source::SDMA0_TRAP)
        .map_err(Error::Interrupts)?;
    let interrupts = ih.interrupts();
    if let Err(error) = sdma.trap(TRAP_CONTEXT).await {
        ih.record_proof(ih_mod::Error::Source);
        return Err(Error::Sdma(error));
    }
    ih.prove(&mut waiter, TRAP_CONTEXT, interrupts)
        .await
        .map_err(Error::Interrupts)?;
    Ok(())
}
impl Backend for Hardware {
    fn progress(&mut self, stage: Stage, result: Option<Result<(), Error>>) {
        use core::fmt::Write;
        // Boot-only checkpoints, never a poll-loop trace. Do not write to
        // the framebuffer while training owns its VRAM preimage.
        let _ = match result {
            None => writeln!(narf_console::Writer, "amdgpu: navi22 {stage:?}: start"),
            Some(Ok(())) => writeln!(narf_console::Writer, "amdgpu: navi22 {stage:?}: complete"),
            Some(Err(error)) => writeln!(
                narf_console::Writer,
                "amdgpu: navi22 {stage:?}: failed {error:?}"
            ),
        };
    }
    async fn step(&mut self, stage: Stage) -> Result<(), Error> {
        match stage {
            Stage::ResetOnInit => {
                if let Some(reset) = self.reset.as_mut() {
                    self.reset_report = reset.run().await.map_err(Error::Reset)?;
                }
            }
            Stage::Common => {
                // SAFETY: ColdBoot owns the GPU exclusively and no engine
                // runs yet; the SMN pair goes through amdgpu_smn's latch.
                unsafe { crate::amdgpu_nbio_v2_3::common_hw_init(&self.gpu, self.authority) }
                    .map_err(|_| Error::Invalid)?;
            }
            Stage::MemoryTraining => {
                if let Some(training) = self.training.as_mut() {
                    if self.training_resume {
                        // SAFETY: into_recovery proved the mode1 reset
                        // completed and handed over the retained trainer; no
                        // VRAM client runs before this stage, and SOS has
                        // not loaded yet, as `Trainer::resume` requires.
                        unsafe { training.resume() }
                            .await
                            .map_err(Error::Training)?;
                    } else {
                        training.run().await.map_err(Error::Training)?;
                    }
                }
            }
            Stage::Sos => {
                // The pool's GPU addresses came from the pre-reset/pre-training
                // FB location; re-validate before any reaches the bootloader.
                psp::validate_rdna2_pool(&self.gpu, &self.authority, &self.pool).map_err(
                    |error| {
                        Error::Sos(match error {
                            psp::Error::Revoked => sos::Error::Revoked,
                            psp::Error::DeviceGone => sos::Error::DeviceGone,
                            psp::Error::Unsupported => sos::Error::Unsupported,
                            _ => sos::Error::Invalid,
                        })
                    },
                )?;
                if self.bootstrap.is_none() {
                    // SAFETY: explicit training finished before claiming PSP
                    // bootstrap ownership; its idle owner retains only data.
                    self.bootstrap = Some(
                        unsafe { sos::Bootloader::new(&self.gpu, self.authority, &self.pool) }
                            .map_err(Error::Sos)?,
                    );
                }
                self.bootstrap
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .load(&self.firmware.sos)
                    .await
                    .map_err(Error::Sos)?;
                // Successful SOS startup ended its read of staging. Relinquish
                // the bootstrap mailbox before the same PSP is claimed by GPCOM.
                self.bootstrap.take();
            }
            Stage::Ring => {
                // SAFETY: ColdBoot owns the physical GPU/pool and SOS completed;
                // the bootstrap owner was dropped. Mappings remain permanent.
                self.psp = Some(
                    unsafe { psp::Psp::new_rdna2(&self.gpu, self.authority, &self.pool) }
                        .map_err(Error::Psp)?,
                );
                if let Some(windows) = self.secure_dmub.clone() {
                    self.psp
                        .as_mut()
                        .unwrap()
                        .set_secure_dmub(windows, self.gpu.vram.size)
                        .map_err(Error::Psp)?;
                }
                self.psp
                    .as_mut()
                    .unwrap()
                    .start()
                    .await
                    .map_err(Error::Psp)?;
            }
            Stage::TrustedMemory => self
                .psp
                .as_mut()
                .ok_or(Error::Invalid)?
                .setup_tmr_rdna2(&self.firmware.sos)
                .await
                .map_err(Error::Psp)?,
            Stage::Smc => self
                .psp
                .as_mut()
                .ok_or(Error::Invalid)?
                .load_smc_rdna2(&self.firmware.smc)
                .await
                .map_err(Error::Psp)?,
            Stage::SmuVersions => {
                // SAFETY: SMC upload completed for this cold boot. ColdBoot owns
                // MP1/reset/PM and excludes all other SMU clients.
                self.smu = Some(
                    unsafe { smu::Smu::after_upload_rdna2(&self.gpu, self.authority) }
                        .map_err(Error::Smu)?,
                );
                self.versions = Some(
                    self.smu
                        .as_mut()
                        .unwrap()
                        .verify()
                        .await
                        .map_err(Error::Smu)?,
                );
            }
            Stage::Graphics => self
                .psp
                .as_mut()
                .ok_or(Error::Invalid)?
                .load_gfx_rdna2(&self.firmware.graphics)
                .await
                .map_err(Error::Psp)?,
            Stage::PowerTable => {
                if let Some(table) = self.firmware.power.as_ref() {
                    // SAFETY: this coordinator retains the same exclusive
                    // GPU/pool/HDP/index latch after PSP startup and training.
                    unsafe {
                        self.smu
                            .as_mut()
                            .ok_or(Error::Invalid)?
                            .upload_power_table(table, &self.pool)
                            .await
                    }
                    .map_err(Error::Smu)?;
                }
            }
            Stage::RlcBoot => {
                self.gfx_status = Some(
                    self.psp
                        .as_mut()
                        .ok_or(Error::Invalid)?
                        .wait_gfx_boot_rdna2()
                        .await
                        .map_err(Error::Psp)?,
                );
            }
            Stage::PowerSetup => {
                if self.firmware.power.is_some() {
                    // SAFETY: retained exclusive SMU/VRAM owner, confirmed
                    // RLC boot, and no queues have been enabled yet.
                    self.power_status = Some(
                        unsafe {
                            self.smu
                                .as_mut()
                                .ok_or(Error::Invalid)?
                                .configure_power()
                                .await
                        }
                        .map_err(Error::Smu)?,
                    );
                }
            }
            Stage::DmubQuiesce => {
                if let Some(dmub) = self.dmub.as_mut() {
                    if !dmub_quiesce_result(dmub.quiesce().await)? {
                        self.dmub = None;
                    }
                }
            }
            Stage::DmubStart => {
                if let Some(dmub) = self.dmub.as_mut() {
                    // SAFETY: same exclusive GPU; trained VRAM, both hubs and
                    // protected power are ready. PSP/TMR remain retained here.
                    let result =
                        unsafe { dmub.start(self.psp.as_ref().ok_or(Error::Invalid)?).await };
                    dmub_result(result.map(|_| ()))?;
                }
            }
            Stage::GoldenSettings => {
                if let Some(queues) = self.queues.as_mut() {
                    // SAFETY: RLC autoload completed (RlcBoot), no GC client
                    // runs, and ColdBoot owns the whole GPU.
                    unsafe { queues.gfx.golden() }.map_err(Error::Queues)?;
                }
            }
            Stage::ReadTopology => {
                // SAFETY: firmware/RLC/power are up; this owner holds GRBM
                // indexing and GC exclusively; kernel queue tests finished,
                // and no userspace queue or runtime power transition can run.
                match unsafe { crate::amdgpu_gfx10_topology::read(&self.gpu, &self.authority) } {
                    Ok(topology) => crate::amdgpu_info::publish_navi22_topology(topology),
                    Err(
                        error @ (crate::amdgpu_gfx10_topology::Error::DeviceGone
                        | crate::amdgpu_gfx10_topology::Error::Revoked),
                    ) => return Err(Error::Topology(error)),
                    // Userspace identity only: the kernel queues do not
                    // depend on it, so an implausible sample is reported and
                    // DEV_INFO keeps its unknown-harvest zeros and the
                    // independently sampled NBIO chip identity.
                    Err(error) => {
                        use core::fmt::Write;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: navi22 topology unavailable: {error:?}"
                        );
                    }
                }
            }
            Stage::SdmaTest => {
                if let Some(sdma) = self.sdma.as_mut() {
                    // SAFETY: firmware, protected power and both hubs are ready.
                    // The same exclusive owner retains TMR and VRAM backing.
                    unsafe {
                        sdma.initialize(self.gmc.as_mut().ok_or(Error::Invalid)?)
                            .await
                    }
                    .map_err(Error::Sdma)?;
                }
            }
            Stage::Doorbells
            | Stage::GfxSetup
            | Stage::Kiq
            | Stage::ComputeQueues
            | Stage::GfxRing
            | Stage::SdmaQueues
            | Stage::IbTests => {
                if let Some(queues) = self.queues.as_mut() {
                    queues
                        .step(&self.gpu, self.authority, stage)
                        .await
                        .map_err(Error::Queues)?;
                }
            }
            Stage::FenceInterrupts => {
                if let (Some(queues), Some(ih)) = (self.queues.as_ref(), self.ih.as_ref()) {
                    if queues.proof().is_some() {
                        if let Err(error) = route_fences(&ih.handle()) {
                            use core::fmt::Write;
                            let _ = writeln!(
                                narf_console::Writer,
                                "amdgpu: navi22 FenceInterrupts: polling only {error:?}"
                            );
                            return Ok(());
                        }
                        // SAFETY: every kernel queue is verified, IH is live and
                        // this owner holds the GPU exclusively.
                        unsafe {
                            crate::amdgpu_cp_navi22::enable_fence_interrupts_rdna2(
                                &self.gpu,
                                self.authority,
                                queues.doorbells,
                            )
                        }
                        .map_err(Error::Queues)?;
                    }
                }
            }
            Stage::Media => {
                if let Some(media) = self.media.as_mut() {
                    let firmware = self.psp.as_ref().ok_or(Error::Invalid)?.media_firmware();
                    // vcn_v3_0_start's amdgpu_dpm_enable_vcn: with MM_DPM_PG
                    // running (amdgpu.rdna2_vcn_smu_pg), PMFW owns the media
                    // islands and powers them up before the tiles are touched.
                    let mut power = self.power_status;
                    if power.is_some_and(|p| p.enabled & (1 << 22) != 0) {
                        let smu = self.smu.as_mut().ok_or(Error::Invalid)?;
                        if smu
                            .power_up_media(media.active_instances())
                            .await
                            .map_err(Error::Smu)?
                        {
                            power = None;
                        }
                    }
                    let psp = self.psp.as_mut().ok_or(Error::Invalid)?;
                    // SAFETY: PSP loaded these VCN images into the retained
                    // TMR, both hubs and NBIF doorbells are up, and ColdBoot
                    // owns the whole GPU.
                    let result = unsafe { media.start(firmware, power, psp).await };
                    media_result(stage, result)?;
                }
            }
            Stage::Jpeg => {
                if let Some(media) = self.media.as_mut() {
                    if media.status().jpeg == crate::amdgpu_vcn_navi22::JpegState::Prepared {
                        // SAFETY: as for Media; JPEG uses VCN0's registers.
                        let result = unsafe { media.start_jpeg().await };
                        media_result(stage, result)?;
                    }
                }
            }
            Stage::MediaIbTests => {
                if let Some(media) = self.media.as_mut() {
                    if let Some(ih) = self.ih.as_ref() {
                        let status = media.status();
                        if let Err(error) =
                            crate::amdgpu_vcn_navi22::route_interrupts(&ih.handle(), status)
                        {
                            use core::fmt::Write;
                            let _ = writeln!(
                                narf_console::Writer,
                                "amdgpu: navi22 MediaIbTests: polling only {error:?}"
                            );
                        }
                    }
                    if media.status().state == crate::amdgpu_vcn_navi22::State::Running {
                        let result = media.test_ib().await;
                        media_result(stage, result)?;
                    }
                }
            }
            Stage::Interrupts => {
                if let Some(ih) = self.ih.as_mut() {
                    // SAFETY: VMID0 is ready, no engine raises interrupts yet,
                    // and this owner holds the PCI function exclusively.
                    unsafe { ih.initialize().await }.map_err(Error::Interrupts)?;
                }
            }
            Stage::InterruptTest => {
                if let (Some(ih), Some(sdma)) = (self.ih.as_mut(), self.sdma.as_mut()) {
                    if let Err(error) = trap_round_trip(ih, sdma).await {
                        if fatal(error) {
                            return Err(error);
                        }
                        use core::fmt::Write;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: navi22 InterruptTest: degraded {error:?}"
                        );
                    }
                }
            }
            Stage::MemoryHubs => {
                if let Some(gmc) = self.gmc.as_mut() {
                    // SAFETY: firmware/RLC are ready, VRAM is trained, queues
                    // remain idle and the boot power policy excludes gating.
                    unsafe { gmc.initialize().await }.map_err(Error::MemoryHubs)?;
                }
            }
            Stage::Gart => {
                if let Some(gmc) = self.gmc.as_mut().filter(|gmc| gmc.gart_prepared()) {
                    // SAFETY: same exclusive owner; both hubs are Ready and no
                    // queue runs in any VMID before the SDMA test below.
                    unsafe { gmc.enable_gart().await }.map_err(Error::MemoryHubs)?;
                }
            }
        }
        Ok(())
    }
    fn report(&self) -> Result<Report, Error> {
        Ok(Report {
            reset: self.reset_report,
            smu: self.versions.ok_or(Error::Invalid)?,
            gfx: self.gfx_status.ok_or(Error::Invalid)?,
            power: self.firmware.power.as_ref().map(power::Prepared::info),
            power_status: self.power_status,
            media_firmware: self.psp.as_ref().ok_or(Error::Invalid)?.media_firmware(),
            dmub: self
                .dmub
                .as_ref()
                .and_then(crate::amdgpu_dmub_navi22::Dmub::status),
            sdma: self
                .sdma
                .as_ref()
                .and_then(crate::amdgpu_sdma_navi22::Sdma::proof),
            memory_aperture: self
                .gmc
                .as_ref()
                .and_then(crate::amdgpu_gmc_navi22::Gmc::aperture),
            queues: self.queues.as_ref().and_then(Queues::proof),
            interrupts: self.ih.as_ref().map(crate::amdgpu_ih_navi22::Ih::status),
            media: self
                .media
                .as_ref()
                .map(crate::amdgpu_vcn_navi22::Media::status),
        })
    }
}
#[derive(Debug)]
pub struct ColdBoot {
    boot_mclk_khz: u64,
    unmapped: Option<crate::amdgpu_vram::UnmappedPool>,
    // Recovery consumes and returns this owner. Keep the retained hardware
    // off-stack: moving the inline sequence and its Result temporaries used
    // to overflow the 64 KiB aarch64 boot stack, even when recovery refused.
    sequence: Box<Sequence<Hardware>>,
}
/// Copy the immutable layout and validated board BIOS consumed by firmware
/// and reset owners. Userspace topology and live state stay with the controller.
fn snapshot(gpu: &AmdGpu) -> Result<AmdGpu, Error> {
    let mut blocks = alloc::vec::Vec::new();
    blocks
        .try_reserve_exact(gpu.ip_blocks.len())
        .map_err(|_| Error::Allocation)?;
    blocks.extend_from_slice(&gpu.ip_blocks);
    Ok(AmdGpu {
        fb_bar: gpu.fb_bar,
        regs: gpu.regs,
        chip: gpu.chip,
        vram: gpu.vram,
        ip_blocks: blocks,
        // Immutable discovery maxima, needed to bound the topology sample.
        gc_info: gpu.gc_info,
        vbios: gpu
            .vbios
            .as_ref()
            .map(|bios| bios.try_clone())
            .transpose()
            .map_err(|_| Error::Allocation)?,
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
    })
}
impl ColdBoot {
    /// Execute a bounded BAR access under the current device grant.
    pub(crate) fn access_vram<T>(
        &self,
        f: impl FnOnce() -> Result<T, narf_filesystem::FsError>,
    ) -> Result<T, narf_filesystem::FsError> {
        use narf_capabilities::{CapError, CapOp};
        struct Op<F>(F);
        impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
            type Output = T;
            fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
                Ok((self.0)())
            }
        }
        self.sequence
            .backend
            .authority
            .invoke(Op(f))
            .map_err(|_| narf_filesystem::FsError::NoDevice)?
    }
    /// Transfer the above-BAR allocator from the complete boot inventory.
    pub(crate) fn set_unmapped(&mut self, pool: Option<crate::amdgpu_vram::UnmappedPool>) {
        self.unmapped = pool;
    }
    /// Preserve this GPU's preflight CW0/1 inventory through reset/recovery.
    pub(crate) fn set_secure_dmub(
        &mut self,
        windows: crate::amdgpu_vram_boot::SecureDmub,
    ) -> Result<(), Error> {
        if self.sequence.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.sequence.backend.secure_dmub = Some(windows);
        Ok(())
    }
    pub(crate) fn unmapped_pool(&self) -> Option<crate::amdgpu_vram::UnmappedPool> {
        self.unmapped.clone()
    }
    pub(crate) fn reserve_transfer_stage(&self) -> Result<crate::amdgpu_vram::Reservation, Error> {
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        self.sequence
            .backend
            .pool
            .reserve(1 << 20)
            .map_err(|_| Error::Allocation)
    }
    pub(crate) fn read_mmr(
        &self,
        payload: [u32; 4],
        cached_gb: Option<u32>,
    ) -> Result<alloc::vec::Vec<u8>, narf_filesystem::FsError> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        let h = &self.sequence.backend;
        crate::amdgpu_rdna2_mmr::read(&h.gpu, &h.authority, payload, cached_gb)
    }
    pub(crate) fn read_timestamp(&self) -> Result<u64, narf_filesystem::FsError> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        let h = &self.sequence.backend;
        crate::amdgpu_info_stats::timestamp_rdna2(&h.gpu, &h.authority)
    }
    pub(crate) fn sensor_dpm_enabled(&self) -> Result<bool, narf_filesystem::FsError> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        // `power_status` is only set by the PowerSetup stage, which
        // requires the SMU, so its presence already proves a live SMU;
        // the SMU itself lives behind its own lock now (see `run`).
        Ok(self.sequence.backend.power_status.is_some())
    }
    pub(crate) async fn sensor_pstates(
        &mut self,
    ) -> Result<crate::amdgpu_info_stats::Pstates, narf_filesystem::FsError> {
        if !self.sensor_dpm_enabled()? {
            return Err(narf_filesystem::FsError::NotFound);
        }
        let h = &mut self.sequence.backend;
        let boot_gfx = h
            .gpu
            .vbios
            .as_ref()
            .and_then(|v| crate::amdgpu_info::boot_sclk_10khz(v.bytes()))
            .map(|v| v / 100);
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(narf_filesystem::FsError::NotFound)?
            .read_pstates(boot_gfx, u32::try_from(self.boot_mclk_khz / 1000).ok())
            .await
            .map_err(crate::amdgpu_info_stats::smu_error)
    }
    /// # Safety
    /// Caller exclusively owns this physical Navi22 GPU (not an SR-IOV VF), its
    /// PSP/MP1/GC/HDP mailboxes and reset/power controls. Mappings are permanent,
    /// VRAM already trained, and the pool contains only exclusively free VRAM
    /// with correct GPU addresses and firmware/scanout/discovery/training/TMR
    /// exclusions. This is one cold-boot attempt, not attach, resume or reload.
    /// Firmware and any prepared power table must belong to this GPU's board,
    /// including its VBIOS and PCI identity. The VRAM index latch is exclusive.
    /// No active queues/other firmware clients may run. After failure or
    /// cancellation, do not create another owner or reuse quarantined memory
    /// until independent reset/recovery. Drop never resets hardware. Successful
    /// ownership may be transferred via take_psp; all its safety contracts
    /// continue to apply to that caller.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: Firmware,
    ) -> Result<Self, Error> {
        psp::validate_navi22_layout(gpu).map_err(Error::Psp)?;
        // SAFETY: forwarded whole-GPU, trained-VRAM and pool ownership.
        unsafe { Self::new_rdna2(gpu, authority, pool, firmware) }
    }
    /// Coordinate profile-matched discrete RDNA2 firmware and prepared engines.
    /// Display, reset and training retain their separately validated interfaces.
    ///
    /// # Safety
    /// All `new` ownership, trained-VRAM, pool exclusion, no-active-client and
    /// failure/quarantine contracts apply to this physical RDNA2 GPU.
    pub unsafe fn new_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: Firmware,
    ) -> Result<Self, Error> {
        psp::validate_rdna2_layout(gpu).map_err(Error::Psp)?;
        firmware.check_device(gpu)?;
        let boot_mclk_khz = gpu
            .vbios
            .as_ref()
            .and_then(|v| crate::amdgpu_info::boot_mclk_10khz(v.bytes()))
            .map_or(0, |v| u64::from(v) * 10);
        let gpu = snapshot(gpu)?;
        // SAFETY: forwarded trained-VRAM/exclusive-device/mapping/pool contract.
        let bootstrap =
            unsafe { sos::Bootloader::new(&gpu, authority, pool) }.map_err(Error::Sos)?;
        Ok(Self {
            boot_mclk_khz,
            unmapped: None,
            sequence: Box::new(Sequence {
                backend: Hardware {
                    gpu,
                    authority,
                    pool: pool.clone(),
                    firmware,
                    secure_dmub: None,
                    reset: None,
                    reset_report: None,
                    training: None,
                    training_resume: false,
                    bootstrap: Some(bootstrap),
                    psp: None,
                    smu: None,
                    versions: None,
                    gfx_status: None,
                    power_status: None,
                    gmc: None,
                    sdma: None,
                    dmub: None,
                    display: None,
                    dmub_aux: false,
                    hdmi_vrr: alloc::vec::Vec::new(),
                    display_bios: None,
                    modeset: None,
                    scanout: None,
                    group: None,
                    queues: None,
                    ih: None,
                    media: None,
                    power_saving: None,
                },
                state: State::Prepared,
            }),
        })
    }
    /// Add long GDDR6 training before SOS, retaining its preimage/cache for
    /// diagnostics and eventual resume support. All firmware must be prepared
    /// before constructing this session.
    ///
    /// # Safety
    /// All `new` ownership/mapping/exclusion contracts apply except that final
    /// memory training is performed here. In addition, satisfy `Trainer::new`:
    /// stop CPU framebuffer writers and every other VRAM client for the whole
    /// operation. Exchange buffers must be from this GPU's current boot Plan.
    /// Firmware must have provided a readable initial VRAM mapping for backup.
    pub unsafe fn new_with_training(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: Firmware,
        exchange: crate::amdgpu_vram_boot::Training,
    ) -> Result<Self, Error> {
        firmware.check_device(gpu)?;
        let boot_mclk_khz = gpu
            .vbios
            .as_ref()
            .and_then(|v| crate::amdgpu_info::boot_mclk_10khz(v.bytes()))
            .map_or(0, |v| u64::from(v) * 10);
        let gpu = snapshot(gpu)?;
        // SAFETY: caller owns all mappings/clients and reserves both exchanges.
        let training =
            unsafe { gddr6::Trainer::new(&gpu, authority, exchange) }.map_err(Error::Training)?;
        Ok(Self {
            boot_mclk_khz,
            unmapped: None,
            sequence: Box::new(Sequence {
                backend: Hardware {
                    gpu,
                    authority,
                    pool: pool.clone(),
                    firmware,
                    secure_dmub: None,
                    reset: None,
                    reset_report: None,
                    training: Some(training),
                    training_resume: false,
                    bootstrap: None,
                    psp: None,
                    smu: None,
                    versions: None,
                    gfx_status: None,
                    power_status: None,
                    gmc: None,
                    sdma: None,
                    dmub: None,
                    display: None,
                    dmub_aux: false,
                    hdmi_vrr: alloc::vec::Vec::new(),
                    display_bios: None,
                    modeset: None,
                    scanout: None,
                    group: None,
                    queues: None,
                    ih: None,
                    media: None,
                    power_saving: None,
                },
                state: State::Prepared,
            }),
        })
    }
    pub fn training_state(&self) -> Option<gddr6::State> {
        self.sequence
            .backend
            .training
            .as_ref()
            .map(gddr6::Trainer::state)
    }
    /// Reset a posted card before any firmware stage, as Linux does whenever
    /// the VBIOS left SOS running. Production boot calls this; without it the
    /// sequence loads firmware over the inherited SOS/PMFW (test callers).
    /// Performs no I/O; `run` decides from the live SOS sign of life.
    ///
    /// # Safety
    /// `new`'s ownership contract, plus `Reset::new`'s: `device` is this GPU's
    /// PCI function and its config space has no other user. The reset discards
    /// every inherited scanout, so a boot framebuffer on this card goes dark.
    pub unsafe fn prepare_reset(&mut self, device: narf_bus::BusDevice) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.reset.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        // SAFETY: forwarded exclusive GPU/config-space ownership; no I/O here.
        h.reset = Some(
            unsafe { crate::amdgpu_reset_navi22::Reset::new(&h.gpu, h.authority, device) }
                .map_err(Error::Reset)?,
        );
        Ok(())
    }
    /// Reserve the native VMID0 backing pages and the GART table before run.
    /// Production boot calls
    /// this; explicit firmware-only callers can leave memory hubs untouched.
    /// The whole-GPU ownership contract established by new continues to apply.
    pub fn prepare_memory_hubs(&mut self) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.gmc.is_some() {
            return Err(Error::Busy);
        }
        if self.sequence.backend.firmware.power.is_none() {
            return Err(Error::Invalid);
        }
        let hardware = &mut self.sequence.backend;
        // SAFETY: the cold-boot constructor owns the physical GPU/pool and all
        // clients. This constructor reserves pages but performs no hardware I/O.
        hardware.gmc = Some(
            unsafe {
                crate::amdgpu_gmc_navi22::Gmc::new_rdna2(
                    &hardware.gpu,
                    hardware.authority,
                    &hardware.pool,
                )
            }
            .map_err(Error::MemoryHubs)?,
        );
        if let Some(gmc) = hardware.gmc.as_mut() {
            gmc.prepare_gart().map_err(Error::MemoryHubs)?;
        }
        Ok(())
    }
    /// The live memory-hub owner (GART, GTT binding, per-client VMs and fault
    /// attribution) after a completed boot, including after `take_psp`.
    pub fn memory(&mut self) -> Result<&mut crate::amdgpu_gmc_navi22::Gmc, Error> {
        if !matches!(
            self.sequence.state,
            State::FirmwareReady(_) | State::Released
        ) {
            return Err(Error::Busy);
        }
        let gmc = self.sequence.backend.gmc.as_mut().ok_or(Error::Invalid)?;
        if gmc.gart().is_none() {
            return Err(Error::Invalid);
        }
        Ok(gmc)
    }
    /// Reserve SDMA0 ring/writeback storage before run, after memory hubs have
    /// been prepared. This performs no I/O and exposes no submission API.
    pub fn prepare_sdma(&mut self) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.sdma.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        if h.gmc.is_none() {
            return Err(Error::Invalid);
        }
        // SAFETY: forwarded whole-GPU/pool ownership; constructor has no I/O.
        h.sdma = Some(
            unsafe { crate::amdgpu_sdma_navi22::Sdma::new_rdna2(&h.gpu, h.authority, &h.pool) }
                .map_err(Error::Sdma)?,
        );
        Ok(())
    }
    /// Reserve GFX ring, KIQ/compute and both production SDMA queues before
    /// run. Memory hubs and the SDMA0 proof must already be prepared; no I/O.
    pub fn prepare_queues(
        &mut self,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
    ) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.queues.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        if h.gmc.is_none() || h.sdma.is_none() {
            return Err(Error::Invalid);
        }
        // SAFETY: forwarded whole-GPU/pool/BAR2 ownership; constructors only
        // reserve VRAM. Stage order keeps the SDMA0 proof ahead of takeover.
        let queues = unsafe {
            Queues {
                doorbells,
                gfx: crate::amdgpu_cp_navi22::Gfx::new_rdna2(
                    &h.gpu,
                    h.authority,
                    &h.pool,
                    doorbells,
                )
                .map_err(Error::Queues)?,
                compute: crate::amdgpu_kiq_navi22::Compute::new_rdna2(
                    &h.gpu,
                    h.authority,
                    &h.pool,
                    doorbells,
                )
                .map_err(Error::Queues)?,
                sdma: crate::amdgpu_sdma_navi22_queues::Sdma::new_rdna2(
                    &h.gpu,
                    h.authority,
                    &h.pool,
                    doorbells,
                )
                .map_err(Error::Queues)?,
            }
        };
        h.queues = Some(queues);
        Ok(())
    }
    /// Reserve VCN/JPEG VCPU, ring and IB-test storage for the unharvested
    /// VCN instances after the kernel queues (their doorbell page). No I/O;
    /// a set with every VCN instance harvested prepares nothing.
    pub fn prepare_media(
        &mut self,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
    ) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.media.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        if h.gmc.is_none() || h.queues.is_none() {
            return Err(Error::Invalid);
        }
        let instances = h.firmware.graphics.vcn_instances();
        if instances == 0 {
            return Ok(());
        }
        let bytes = h.firmware.graphics.vcn_size().ok_or(Error::Invalid)?;
        // SAFETY: forwarded whole-GPU/pool/BAR2 ownership; reservations only.
        h.media = Some(
            unsafe {
                crate::amdgpu_vcn_navi22::Media::new(
                    &h.gpu,
                    h.authority,
                    &h.pool,
                    doorbells,
                    instances,
                    bytes,
                )
            }
            .map_err(Error::Media)?,
        );
        Ok(())
    }
    /// Reserve the IH ring/writeback and NBIO dummy page before run, after
    /// memory hubs have been prepared. Host vector routing waits for run.
    pub fn prepare_interrupts(&mut self, device: narf_bus::BusDevice) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.ih.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        if h.gmc.is_none() {
            return Err(Error::Invalid);
        }
        // SAFETY: forwarded whole-GPU/pool/PCI ownership; no I/O here.
        h.ih = Some(
            unsafe { crate::amdgpu_ih_navi22::Ih::new_rdna2(&h.gpu, h.authority, &h.pool, device) }
                .map_err(Error::Interrupts)?,
        );
        Ok(())
    }
    /// IH dispatch endpoint, valid from preparation onward; waiters receive
    /// a terminal error if the ring never starts or the device is lost.
    pub fn interrupts(&self) -> Option<crate::amdgpu_ih_navi22::Handle> {
        self.sequence
            .backend
            .ih
            .as_ref()
            .map(crate::amdgpu_ih_navi22::Ih::handle)
    }
    /// Reserve DCN3.0 DMUB backing. Firmware preparation and memory hubs must
    /// precede this call; quiesce/start remain part of the ordered run.
    pub fn prepare_dmub(&mut self) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.dmub.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        if h.gmc.is_none() {
            return Err(Error::Invalid);
        }
        let prepared = h.firmware.dmub.take().ok_or(Error::Invalid)?;
        // SAFETY: the whole GPU/pool belongs to this owner; no I/O here.
        h.dmub = Some(
            unsafe {
                crate::amdgpu_dmub_navi22::Dmub::new_rdna2(&h.gpu, h.authority, &h.pool, prepared)
            }
            .map_err(Error::Dmub)?,
        );
        Ok(())
    }
    /// Claim the native DDC/AUX/HPD owner for the prepared board routes. No
    /// I/O; detection runs only after firmware readiness.
    pub fn prepare_display(&mut self) -> Result<(), Error> {
        if self.sequence.state != State::Prepared || self.sequence.backend.display.is_some() {
            return Err(Error::Busy);
        }
        let h = &mut self.sequence.backend;
        let prep = h.firmware.display.take().ok_or(Error::Invalid)?;
        let (paths, crystal) = (prep.paths, prep.crystal);
        h.display_bios = Some((prep.vbios, crystal));
        // SAFETY: this owner holds the whole GPU exclusively; DMUB AUX stays
        // disabled unless explicitly allowed, so no firmware AUX client exists.
        h.display = Some(
            unsafe {
                crate::amdgpu_navi22_display::Display::new(&h.gpu, h.authority, &paths, crystal)
            }
            .map_err(Error::Display)?,
        );
        Ok(())
    }
    /// Detect every board connector over native AUX/DDC/HPD after the firmware
    /// sequence. Reads sinks only; no stream or scanout is changed.
    pub async fn detect_displays(
        &mut self,
    ) -> Result<alloc::vec::Vec<crate::amdgpu_navi22_display::Report>, Error> {
        let reports = self
            .display_mut()?
            .detect_all()
            .await
            .map_err(Error::Display)?;
        for (index, report) in reports.iter().enumerate() {
            self.refresh_hdmi_vrr(index, &report.detection).await;
            feed_detection_audio(
                &self.sequence.backend.gpu,
                &report.connector,
                &report.detection,
            );
        }
        Ok(reports)
    }
    /// Detect one board connector (the sink read of `dc_link_detect`).
    /// Reads the sink only; no stream or scanout is changed.
    pub async fn detect_display(
        &mut self,
        index: usize,
    ) -> Result<crate::amdgpu_navi22_display::Detection, Error> {
        let detection = self
            .display_mut()?
            .detect(index)
            .await
            .map_err(Error::Display)?;
        self.refresh_hdmi_vrr(index, &detection).await;
        if let Some(connector) = self
            .display_connectors()
            .and_then(|c| c.get(index))
            .copied()
        {
            feed_detection_audio(&self.sequence.backend.gpu, &connector, &detection);
        }
        Ok(detection)
    }
    /// Query at most once for an unchanged HDMI EDID. Capabilities remain
    /// unavailable if optional firmware parsing is absent or fails; ordinary
    /// sinks without an AMD VSDB cause no extra mailbox traffic.
    async fn refresh_hdmi_vrr(
        &mut self,
        index: usize,
        detection: &crate::amdgpu_navi22_display::Detection,
    ) {
        use crate::amdgpu_navi22_display::{Detection, Signal};
        let h = &mut self.sequence.backend;
        let hdmi = h
            .display
            .as_ref()
            .and_then(|d| d.connectors().get(index))
            .is_some_and(|c| c.signal == Signal::Hdmi);
        if index >= 6 {
            return;
        }
        if h.hdmi_vrr.len() <= index {
            h.hdmi_vrr.resize_with(index + 1, || None);
        }
        let Detection::Connected(sink) = detection else {
            h.hdmi_vrr[index] = None;
            return;
        };
        if !hdmi {
            h.hdmi_vrr[index] = None;
            return;
        }
        if h.hdmi_vrr[index]
            .as_ref()
            .is_some_and(|c| c.edid == sink.edid)
        {
            return;
        }
        let caps = match h.dmub.as_mut().filter(|d| d.vbios_ready()) {
            Some(dmub) => dmub.hdmi_freesync_caps(&sink.edid).await.ok().flatten(),
            None => None,
        };
        h.hdmi_vrr[index] = Some(HdmiVrrCache {
            edid: sink.edid.clone(),
            caps,
        });
    }
    pub fn hdmi_vrr_caps(&self, index: usize) -> Option<crate::amdgpu_freesync::AmdVsdb> {
        self.sequence.backend.hdmi_vrr.get(index)?.as_ref()?.caps
    }
    fn display_mut(&mut self) -> Result<&mut crate::amdgpu_navi22_display::Display, Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        self.sequence.backend.display.as_mut().ok_or(Error::Invalid)
    }
    pub fn display_connectors(&self) -> Option<&[crate::amdgpu_navi22_display::Connector]> {
        self.sequence
            .backend
            .display
            .as_ref()
            .map(crate::amdgpu_navi22_display::Display::connectors)
    }
    /// Light a connector natively with a colour-bar test pattern
    /// (`amdgpu_navi22_modeset`): a connected HDMI sink if there is one, else
    /// the first DisplayPort sink with EDID and receiver caps
    /// ([`crate::amdgpu_navi22_modeset::choose`]). Off unless the platform
    /// opts in; requires firmware readiness, the retained SMU and the display
    /// owner. The GOP's stream, if still lit, is retired first. The pipeline
    /// is retained, lit or failed; there is no retry.
    ///
    /// # Safety
    /// No other display, DMUB or VBIOS client may run, and nothing may write
    /// the new scanout except through the returned framebuffer.
    pub async unsafe fn modeset_hdmi(
        &mut self,
    ) -> Result<crate::amdgpu_navi22_modeset::Output, Error> {
        use crate::amdgpu_navi22_modeset as modeset;
        let reports = self.detect_displays().await?;
        let Some((connector, sink)) = modeset::choose(&reports) else {
            return Err(Error::Modeset(modeset::Error::NoSink));
        };
        let sink = sink.clone();
        // SAFETY: forwarded unchanged.
        unsafe {
            self.modeset_display(
                connector,
                &sink,
                None,
                Default::default(),
                modeset::test_pattern,
            )
            .await
        }
    }
    /// HDP flush for CPU writes to the native scanout.
    pub fn flush_display_scanout(&mut self) -> Result<(), Error> {
        self.sequence
            .backend
            .modeset
            .as_mut()
            .ok_or(Error::Invalid)?
            .flush()
            .map_err(Error::Modeset)
    }
    pub fn modeset_state(&self) -> Option<crate::amdgpu_navi22_modeset::State> {
        self.sequence.backend.modeset.as_ref().map(|p| p.state())
    }
    /// Re-enable the DMUB AUX/HPD transport (Linux `enable_dmub_aux_for_legacy_ddc`).
    /// It is still refused unless the running firmware answered
    /// QUERY_FEATURE_CAPS; `dmub_feature_caps` has no AUX bit to check.
    pub fn allow_dmub_aux(&mut self) {
        self.sequence.backend.dmub_aux = true;
    }
    pub fn training_data(&self) -> Option<&[u8]> {
        self.sequence
            .backend
            .training
            .as_ref()
            .and_then(gddr6::Trainer::training_data)
    }
    /// See [`Firmware::uapi_versions`]; the set this owner loads.
    pub fn uapi_versions(&self) -> Option<crate::amdgpu_info_navi22::Firmware> {
        self.sequence.backend.firmware.uapi_versions()
    }
    pub fn state(&self) -> State {
        self.sequence.state
    }
    /// Preserves the last GC sample for timeout/removal diagnostics.
    pub fn gfx_boot_status(&self) -> Option<psp::GfxBootStatus> {
        self.sequence
            .backend
            .psp
            .as_ref()
            .and_then(psp::Psp::gfx_boot_status)
    }
    pub async fn run(&mut self) -> Result<Report, Error> {
        // A previous boot's SMU must not survive into this one: a sensor
        // read during the stages would reach a stale mailbox owner.
        // Recovery and resume rebuilds go through here too, so the clear
        // covers them as well as cold boot.
        let _ = smu::take().await;
        let report = self.sequence.run().await?;
        // Publish the SMU behind its own lock, not the platform owner:
        // from here on a sensor read takes only the SMU lock.
        if let Some(smu) = self.sequence.backend.smu.take() {
            smu::install(smu).await;
        }
        Ok(report)
    }
    fn dmub_mut(&mut self) -> Result<&mut crate::amdgpu_dmub_navi22::Dmub, Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_))
            || self.sequence.backend.psp.is_none()
        {
            return Err(Error::Busy);
        }
        self.sequence.backend.dmub.as_mut().ok_or(Error::Invalid)
    }
    fn dmub_aux_mut(&mut self) -> Result<&mut crate::amdgpu_dmub_navi22::Dmub, Error> {
        let allowed = self.sequence.backend.dmub_aux;
        let dmub = self.dmub_mut()?;
        if !allowed || dmub.status().and_then(|s| s.capabilities).is_none() {
            return Err(Error::Dmub(crate::amdgpu_dmub_navi22::Error::Unsupported));
        }
        Ok(dmub)
    }
    pub fn dmub_mailbox_state(&self) -> Option<crate::amdgpu_dmub_navi22::MailboxState> {
        self.sequence
            .backend
            .dmub
            .as_ref()
            .map(|d| d.mailbox_state())
    }
    /// DMUB AUX/HPD transport, refused unless `allow_dmub_aux` was called and
    /// the firmware reported capabilities. The default path is native
    /// (`detect_displays`). The instance is the DCN AUX/HPD index.
    pub async fn dmub_hpd(&mut self, instance: u8) -> Result<bool, Error> {
        self.dmub_aux_mut()?
            .hpd(instance)
            .await
            .map_err(Error::Dmub)
    }
    pub async fn dmub_aux(
        &mut self,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<(), Error> {
        self.dmub_aux_mut()?
            .aux(instance, action, address, data)
            .await
            .map_err(Error::Dmub)
    }
    pub fn dmub_notification(&mut self) -> Result<Option<[u8; 64]>, Error> {
        self.dmub_mut()?.poll_notification().map_err(Error::Dmub)
    }
    /// Board limits of the retained SMU owner once boot power setup ran.
    /// Async: the SMU lives behind its own lock, and a sensor read may
    /// hold it for one mailbox transaction.
    pub async fn power_limits(&self) -> Option<smu::Limits> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return None;
        }
        let h = &self.sequence.backend;
        h.power_status?;
        smu::lock().await.as_ref()?.limits()
    }
    /// Read the current UCLK limits under the retained MP1 owner.
    pub(crate) async fn memory_clock_range(&mut self) -> Result<(u64, u64), Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        let boot_khz = self.boot_mclk_khz;
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .memory_range(boot_khz)
            .await
            .map_err(Error::Smu)
    }
    /// One on-demand sensor read through the SMU lock after a
    /// completed boot (Linux `smu_read_sensor` and the hwmon getters). A
    /// metrics read shares the PPSMC mailbox and the retained transfer
    /// buffer, both serialized by the SMU lock alone, and is served
    /// from `smu_cmn_get_metrics_table`'s cache inside its window. The
    /// platform owner is never taken here, so a sensor read cannot
    /// stall submission or presentation.
    pub(crate) async fn read_sensor(
        &mut self,
        sensor: smu::Sensor,
    ) -> Result<smu::Value, smu::Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_))
            || self.sequence.backend.power_status.is_none()
        {
            return Err(smu::Error::Busy);
        }
        let mut slot = smu::lock().await;
        let smu = slot.as_mut().ok_or(smu::Error::Invalid)?;
        let value = smu.read_sensor(sensor).await;
        crate::amdgpu_navi22_power::note(&value, narf_time::monotonic_ns());
        value
    }
    /// Arm the SMU11 THM/MP1 alert sources after a completed boot with power
    /// setup (Linux smu_smc_hw_setup runs after IH hw_init). Returns the
    /// acknowledge handle the SMU-to-driver handler uses.
    pub(crate) async fn enable_thermal_alert(
        &mut self,
    ) -> Result<(smu::Alert, smu::InterruptAck), Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_))
            || self.sequence.backend.power_status.is_none()
        {
            return Err(Error::Busy);
        }
        let mut slot = smu::lock().await;
        let smu = slot.as_mut().ok_or(Error::Invalid)?;
        let alert = smu.enable_thermal_alert().await.map_err(Error::Smu)?;
        Ok((alert, smu.interrupt_ack()))
    }
    /// `ReenableAcDcInterrupt` for an AC/DC SMU-to-driver interrupt.
    pub(crate) async fn reenable_acdc(&mut self) -> Result<(), Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .reenable_acdc_interrupt()
            .await
            .map_err(Error::Smu)
    }
    /// Every kernel queue passed its ring and IB tests.
    pub fn queues_verified(&self) -> bool {
        matches!(self.sequence.state, State::FirmwareReady(_))
            && self
                .sequence
                .backend
                .queues
                .as_ref()
                .and_then(Queues::proof)
                .is_some()
    }
    /// TDR sample of every verified kernel queue and client media ring;
    /// empty without queues.
    pub(crate) fn queue_progress(
        &mut self,
    ) -> Result<alloc::vec::Vec<crate::amdgpu_navi22_tdr::Progress>, Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        let mut samples = alloc::vec::Vec::new();
        let Some(queues) = self.sequence.backend.queues.as_mut() else {
            return Ok(samples);
        };
        if queues.proof().is_none() {
            return Ok(samples);
        }
        samples
            .try_reserve_exact(5)
            .map_err(|_| Error::Allocation)?;
        samples.push(queues.gfx.progress().map_err(Error::Queues)?);
        samples.extend(queues.compute.progress().map_err(Error::Queues)?);
        samples.extend(queues.sdma.progress().map_err(Error::Queues)?);
        // The client media rings: Linux's drm_sched `video_timeout`.
        if let Some(media) = self.sequence.backend.media.as_mut() {
            samples.extend(media.client_progress().map_err(Error::Media)?);
        }
        Ok(samples)
    }
    /// The per-queue reset of VCN instance `i` after a client job timed out
    /// (`amdgpu_vcn_reset_engine`), with PMFW power and the PSP DPG register
    /// list as in begin-use; `cancel` receives the outstanding client work
    /// the reset force-completes.
    pub(crate) async fn reset_media(
        &mut self,
        i: usize,
        cancel: impl FnOnce(&[crate::amdgpu_vcn_navi22::idle::Cancelled]),
    ) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        let media = h.media.as_mut().ok_or(Error::Invalid)?;
        let mut slot = smu::lock().await;
        let mut control = crate::amdgpu_vcn_navi22::idle::Owned {
            smu: slot.as_mut(),
            psp: h.psp.as_mut().ok_or(Error::Invalid)?,
        };
        media
            .reset_engine(&mut control, i, cancel)
            .await
            .map_err(Error::Media)
    }
    /// Timeout-only evidence of a client media job that never completed
    /// (`Media::report_client_timeout`); nothing without a media owner.
    pub(crate) fn media_timeout_report(
        &mut self,
        ring: crate::amdgpu_navi22_submit::MediaRing,
        seq: u32,
    ) {
        if let Some(media) = self.sequence.backend.media.as_mut() {
            media.report_client_timeout(ring, seq);
        }
    }
    /// Timeout-only graphics evidence from the retained verified queue.
    pub(crate) fn gfx_hang_snapshot(
        &mut self,
    ) -> Result<crate::amdgpu_cp_navi22::GfxHangSnapshot, Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        self.sequence
            .backend
            .queues
            .as_mut()
            .ok_or(Error::Invalid)?
            .gfx
            .hang_snapshot()
            .map_err(Error::Queues)
    }
    /// Whether `into_recovery` can rebuild this owner: a completed boot with
    /// a board power table and IH, and either no GDDR6 training or a trainer
    /// that finished (or was skipped) so its cache can be replayed. Linux
    /// replays it as `PSP_MEM_TRAIN_RESUME`; the shared `gddr6::Trainer::resume`
    /// implements that replay, and `into_recovery` retains the trainer and
    /// replays it at the MemoryTraining stage, after the mode1 reset and
    /// before SOS loads. A trainer that never finished, failed, or was
    /// cancelled mid-replay stays unrecoverable: rebuilding onto untrained
    /// memory would lose the device, so S3 and recovery refuse instead.
    pub fn recoverable(&self) -> bool {
        let h = &self.sequence.backend;
        matches!(self.sequence.state, State::FirmwareReady(_))
            && self.training_replayable()
            && h.firmware.power.is_some()
            && h.psp.is_some()
            && h.ih.is_some()
    }
    /// Whether the retained GDDR6 trainer can be replayed after the ASIC
    /// lost its trained state: no trainer, or one that finished — or was
    /// skipped (resident SOS, runtime-DB disable) — so `Trainer::resume`
    /// accepts it. A trainer that never finished, failed, or was cancelled
    /// mid-replay cannot be replayed; `Trainer::resume` refuses it, and the
    /// owner stays unrecoverable rather than rebuilding onto untrained
    /// memory.
    pub fn training_replayable(&self) -> bool {
        self.sequence.backend.training.as_ref().is_none_or(|t| {
            matches!(
                t.state(),
                gddr6::State::Ready | gddr6::State::ResidentSos | gddr6::State::Disabled
            )
        })
    }
    /// Recovery quiesce: bounded `navi10_ih_irq_disable`, after which every
    /// IH subscriber (fence routing, thermal) has received `Disabled`.
    ///
    /// # Safety
    /// Recovery's contract (`amdgpu_navi22_platform::recover`): this owner is
    /// about to be reset, and no consumer depends on IH delivery any more.
    pub(crate) async unsafe fn quiesce_for_reset(&mut self) -> Result<(), Error> {
        if !self.recoverable() {
            return Err(Error::Busy);
        }
        // The reset discards PMFW's GFXOFF state; the recovered boot keeps
        // every power-saving feature off.
        crate::amdgpu_navi22_gfxoff::forget_for_reset();
        let ih = self.sequence.backend.ih.as_mut().ok_or(Error::Invalid)?;
        // SAFETY: forwarded recovery contract; the ring is quarantined.
        unsafe { ih.disable().await }.map_err(Error::Interrupts)
    }
    /// Rebuild a fresh cold-boot owner for `amdgpu_device_gpu_recover`: the
    /// same GPU snapshot, authority, pool and prepared firmware, a
    /// `Reset::new_recovery` mode1 reset in `ResetOnInit`, and newly reserved
    /// memory hubs, SDMA proof, IH and kernel queues (same BAR2 doorbells).
    /// A finished GDDR6 trainer is retained, not dropped: the rebuilt run
    /// replays its cache (`PSP_MEM_TRAIN_RESUME`) at the MemoryTraining
    /// stage, after the reset and before SOS loads. With the first boot's
    /// display routes, DMUB storage and the native display owner are
    /// prepared again, so the run restarts DMUB as cold boot did; the
    /// modeset is the platform's (`amdgpu_navi22_kms`).
    /// Every old owner is dropped without I/O, so its
    /// published VRAM stays quarantined. No device I/O happens here.
    ///
    /// The PMFW this owner booted and messaged is still running, so the
    /// reset follows `amdgpu_device_mode1_reset` with its
    /// `smu->smc_fw_version` (see `Reset::new_recovery`).
    ///
    /// # Safety
    /// `quiesce_for_reset` completed, `device` is this GPU's PCI function
    /// and recovery's whole-device contract holds. Run the result once.
    pub(crate) unsafe fn into_recovery(self, device: narf_bus::BusDevice) -> Result<Self, Error> {
        let smu_version = self.sequence.backend.versions.map(|v| v.firmware);
        // SAFETY: forwarded contract.
        unsafe { self.rebuild(device, smu_version) }
    }
    /// [`Self::into_recovery`] for the rebuild after S3 or BACO runtime
    /// resume. Linux resets nothing there (it posts and resumes each IP,
    /// `smu_resume` restarting the mailbox in SMU_FW_INIT); S3 cut PMFW's
    /// power, so the reset asks PMFW for its version and sends its first
    /// message without the pre-poll, as reset on init does.
    ///
    /// # Safety
    /// As [`Self::into_recovery`], with the device back in D0.
    pub(crate) unsafe fn into_resumed(self, device: narf_bus::BusDevice) -> Result<Self, Error> {
        // SAFETY: forwarded contract.
        unsafe { self.rebuild(device, None) }
    }
    /// # Safety
    /// As [`Self::into_recovery`].
    unsafe fn rebuild(
        self,
        device: narf_bus::BusDevice,
        smu_version: Option<u32>,
    ) -> Result<Self, Error> {
        if !self.recoverable() {
            return Err(Error::Busy);
        }
        let boot_mclk_khz = self.boot_mclk_khz;
        let unmapped = self.unmapped;
        let Hardware {
            gpu,
            authority,
            pool,
            mut firmware,
            secure_dmub,
            queues,
            display,
            display_bios,
            training,
            ..
        } = self.sequence.backend;
        // Linux's DM resume re-lights the display: DMUB restarts in the
        // recovered sequence exactly as on cold boot (amdgpu_navi22_kms).
        let relight = match (display, display_bios) {
            (Some(display), Some((vbios, crystal))) => {
                let paths = display.connectors().iter().map(|c| c.path).collect();
                firmware.restore_display(vbios, crystal, paths).is_ok()
            }
            _ => false,
        };
        let doorbells = queues.as_ref().map(|q| q.doorbells);
        drop(queues);
        // SAFETY: forwarded exclusive whole-GPU contract; the mode1 reset
        // below runs before any firmware stage touches the device.
        let mut boot = unsafe { Self::new_rdna2(&gpu, authority, &pool, firmware) }?;
        boot.boot_mclk_khz = boot_mclk_khz;
        boot.unmapped = unmapped;
        boot.sequence.backend.secure_dmub = secure_dmub;
        // The trained state did not survive mode1: the new boot replays it.
        // `recoverable` already proved this trainer finished (or was
        // skipped), so its cache is the one `Trainer::resume` replays at
        // the MemoryTraining stage, after the recovery reset below and
        // before SOS loads.
        if let Some(trainer) = training {
            boot.sequence.backend.training = Some(trainer);
            boot.sequence.backend.training_resume = true;
        }
        let h = &mut boot.sequence.backend;
        // SAFETY: forwarded recovery contract; construction has no I/O.
        h.reset = Some(
            unsafe {
                crate::amdgpu_reset_navi22::Reset::new_recovery(
                    &h.gpu,
                    h.authority,
                    device,
                    smu_version,
                )
            }
            .map_err(Error::Reset)?,
        );
        boot.prepare_memory_hubs()?;
        boot.prepare_sdma()?;
        boot.prepare_interrupts(device)?;
        if relight {
            boot.prepare_dmub()?;
            boot.prepare_display()?;
        }
        if let Some(doorbells) = doorbells {
            boot.prepare_queues(doorbells)?;
        }
        Ok(boot)
    }
    /// Transfer the live ring/TMR owner after full firmware success. It must
    /// remain alive for subsequent GPU initialization; dropping it quarantines
    /// device-owned VRAM. Reset all consumers before calling its unsafe stop.
    pub fn take_psp(&mut self) -> Result<psp::Psp, Error> {
        if !matches!(self.sequence.state, State::FirmwareReady(_)) {
            return Err(Error::Busy);
        }
        let psp = self.sequence.backend.psp.take().ok_or(Error::Invalid)?;
        // Teardown from a sync context cannot wait for an in-flight
        // sensor read; the SMU stays installed until the next boot
        // clears it, and the Released state below refuses readers first.
        let _ = smu::try_take();
        self.sequence.state = State::Released;
        Ok(psp)
    }
    /// Queue client IBs on a verified kernel queue under `vm`
    /// (`amdgpu_navi22_submit`). `Busy` means the ring already has two
    /// submissions outstanding; wait for [`ColdBoot::fences`]'s throttle
    /// sequence (without holding this owner) and retry.
    pub fn submit(
        &mut self,
        ring: crate::amdgpu_navi22_submit::Ring,
        state: &mut crate::amdgpu_navi22_submit::RingState,
        vm: crate::amdgpu_navi22_submit::VmRef,
        context: u64,
        ibs: &[crate::amdgpu_navi22_submit::Ib],
    ) -> Result<u32, Error> {
        use crate::amdgpu_navi22_submit::Ring;
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        if ring == Ring::Compute {
            state.configure_gds(self.sequence.backend.gpu.gc_info);
        }
        let queues = self
            .sequence
            .backend
            .queues
            .as_mut()
            .ok_or(Error::Invalid)?;
        match ring {
            Ring::Gfx => queues.gfx.submit(state, vm, context, ibs),
            Ring::Compute => queues.compute.submit(state, vm, context, ibs),
            Ring::Sdma(i) => queues.sdma.submit(i, state, vm, context, ibs),
        }
        .map_err(Error::Queues)
    }
    /// Lock-free fence reader over the verified kernel queues (client job
    /// completion for `amdgpu_navi22_cs`).
    pub fn client_fence_reader(&self) -> Option<crate::amdgpu_cp_navi22::FenceReader> {
        if !self.queues_verified() {
            return None;
        }
        let q = self.sequence.backend.queues.as_ref()?;
        Some(q.gfx.fence_reader([
            Some(q.gfx.fence_map()),
            Some(q.compute.fence_map()),
            q.sdma.fence_map(0),
            q.sdma.fence_map(1),
            q.sdma.fence_map(2),
            q.sdma.fence_map(3),
        ]))
    }
    /// # Safety
    /// Every range belongs to this GPU's exclusive framebuffer allocator and
    /// cannot reach an observable new owner until SDMA0 completes the fence
    /// (ordered clearing may reserve it for a later queued clear). Copy
    /// sources are retained and idle; destinations cannot be observed early.
    pub(crate) unsafe fn submit_vram(
        &mut self,
        ops: &[crate::amdgpu_navi22_submit::KernelOp],
        gart_flush: Option<(u64, u64)>,
    ) -> Result<u32, Error> {
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        self.sequence
            .backend
            .queues
            .as_mut()
            .ok_or(Error::Invalid)?
            .sdma
            .submit_kernel(ops, gart_flush)
            .map_err(Error::Queues)
    }
    /// A VRAM heap for clients, as Navi48's `publish_client_vram`: all of
    /// the pool's free VRAM minus the shared driver reserve (see
    /// [`crate::amdgpu_vram_boot::driver_reserve`]), 2 MiB-aligned and at
    /// least 64 MiB, as a pool of its own, with the GMC framebuffer
    /// translation entries need. The chunk is published (never recycled) and
    /// returned for the caller to retain. Halving the pool here stranded half
    /// the visible aperture on small-BAR parts; Linux manages the whole
    /// aperture as one allocator.
    pub fn reserve_client_vram(
        &mut self,
    ) -> Result<(crate::amdgpu_vram::Reservation, crate::amdgpu_gem::VramHeap), Error> {
        const ALIGN: u64 = 2 << 20; // linux: n/a (NARF policy, client heap alignment)
        let hw = &mut self.sequence.backend;
        let (fb_base, fb_offset) = hw
            .gmc
            .as_ref()
            .and_then(crate::amdgpu_gmc_navi22::Gmc::framebuffer)
            .ok_or(Error::Invalid)?;
        let size = (hw.pool.available()
            - crate::amdgpu_vram_boot::driver_reserve(hw.pool.size(), hw.pool.available()))
            & !(ALIGN - 1);
        if size < 64 << 20 {
            return Err(Error::Allocation);
        }
        let mut chunk = hw
            .pool
            .reserve_aligned(size, ALIGN)
            .map_err(|_| Error::Allocation)?;
        // SAFETY: the reservation is this heap's alone, inside the owned,
        // CPU-mapped VRAM range the boot inventory produced.
        let pool = unsafe { Pool::from_owned_range(chunk.mapping(), chunk.address()) }
            .map_err(|_| Error::Allocation)?;
        chunk.publish();
        Ok((
            chunk,
            crate::amdgpu_gem::VramHeap {
                pool,
                fb_base,
                fb_offset,
                unmapped: None,
            },
        ))
    }
    /// Lend the GFXHUB client VMIDs (1..`first_kfd_vmid`) to per-job client
    /// submission: their context registers carry the 4-level, 48-bit layout
    /// every client space shares, and each job's ring-side VM flush points
    /// its granted VMID at that job's root.
    pub fn reserve_client_vmids(&mut self) -> Result<crate::amdgpu_gmc_navi22::ClientVmids, Error> {
        self.memory()?
            .reserve_client_vmids()
            .map_err(Error::MemoryHubs)
    }
    /// (last completed, throttle) fence sequences of `ring`.
    pub fn fences(&mut self, ring: crate::amdgpu_navi22_submit::Ring) -> Result<(u32, u32), Error> {
        use crate::amdgpu_navi22_submit::Ring;
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        let queues = self
            .sequence
            .backend
            .queues
            .as_mut()
            .ok_or(Error::Invalid)?;
        match ring {
            Ring::Gfx => queues.gfx.fences(),
            Ring::Compute => queues.compute.fences(),
            Ring::Sdma(i) => queues.sdma.fences(i),
        }
        .map_err(Error::Queues)
    }

    // ── Client media submission (amdgpu_vcn_navi22_cs) ─────────────────
    /// Media rings that accept client jobs (bit `MediaRing::index()`) and
    /// their lock-free fence reader; None without a verified media owner.
    pub fn client_media(&self) -> Option<(u8, crate::amdgpu_vcn_navi22::MediaFenceReader)> {
        let media = self.sequence.backend.media.as_ref()?;
        let rings = media.client_rings();
        (rings != 0).then(|| (rings, media.fence_reader()))
    }
    /// Queue a client job on a verified media ring (`Media::submit`).
    pub async fn submit_media(
        &mut self,
        ring: crate::amdgpu_navi22_submit::MediaRing,
        vm: crate::amdgpu_navi22_submit::VmRef,
        ibs: &[crate::amdgpu_navi22_submit::Ib],
        copies: &[alloc::vec::Vec<u32>],
    ) -> Result<u32, Error> {
        let h = &mut self.sequence.backend;
        let media = h.media.as_mut().ok_or(Error::Invalid)?;
        let mut slot = smu::lock().await;
        let mut control = crate::amdgpu_vcn_navi22::idle::Owned {
            smu: slot.as_mut(),
            psp: h.psp.as_mut().ok_or(Error::Invalid)?,
        };
        media
            .begin_use(&mut control, ring, narf_time::monotonic_ns())
            .await
            .map_err(Error::Media)?;
        media.submit(ring, vm, ibs, copies).map_err(Error::Media)
    }
    pub(crate) async fn idle_media(&mut self, now: u64) -> Result<bool, Error> {
        let h = &mut self.sequence.backend;
        let Some(media) = h.media.as_mut() else {
            return Ok(false);
        };
        let mut slot = smu::lock().await;
        let mut control = crate::amdgpu_vcn_navi22::idle::Owned {
            smu: slot.as_mut(),
            psp: h.psp.as_mut().ok_or(Error::Invalid)?,
        };
        media.idle(&mut control, now).await.map_err(Error::Media)
    }
    /// When the VCN idle work should look again; `None`: not until the next
    /// media use (`Engine::idle_recheck`).
    pub(crate) fn media_idle_recheck(&self, now: u64) -> Option<u64> {
        self.sequence.backend.media.as_ref()?.idle_recheck(now)
    }
    /// Stop owned media hardware before asking PMFW to gate VCN islands.
    /// # Safety
    /// Block new media publication and drain all JPEG jobs before this
    /// call, as required by Media::stop. Retain its GPU mappings and PSP TMR.
    pub async unsafe fn stop_media(&mut self) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        let media = h.media.as_mut().ok_or(Error::Invalid)?;
        let active = media.active_instances();
        let gated = media.vcn_power_gated();
        // SAFETY: this cold-boot owner exclusively owns the matching media,
        // PSP TMR and both hubs, with no competing publisher under OWNER.
        unsafe { media.stop().await }.map_err(Error::Media)?;
        if !gated {
            let mut slot = smu::lock().await;
            if let Some(smu) = slot.as_mut() {
                smu.set_vcn_power(active, false).await.map_err(Error::Smu)?;
            }
        }
        Ok(())
    }
    /// (last completed, throttle) fence sequences of client media `ring`.
    pub fn media_fences(
        &mut self,
        ring: crate::amdgpu_navi22_submit::MediaRing,
    ) -> Result<(u32, u32), Error> {
        let media = self.sequence.backend.media.as_mut().ok_or(Error::Invalid)?;
        media.client_fences(ring).map_err(Error::Media)
    }

    // ── Native display presentation (amdgpu_navi22_kms) ────────────────
    /// Light `connector` with `sink` at `want` (None: its preferred mode),
    /// filling rows with `draw` before fetch starts, then adopt the pipe for
    /// presentation (back buffer on demand, flips, cursor, vblank) and arm
    /// its pflip/vupdate interrupts. A previous pipeline that stopped or
    /// failed is dropped (a failed one keeps its surface quarantined); a
    /// running one refuses. Failure retains the new pipeline for diagnosis.
    ///
    /// # Safety
    /// As `modeset_hdmi`; any previous presentation was stopped through
    /// `stop_display`, and every CPU view of its surfaces has retired.
    pub async unsafe fn modeset_display(
        &mut self,
        connector: crate::amdgpu_navi22_display::Connector,
        sink: &crate::amdgpu_navi22_display::Sink,
        want: Option<crate::amdgpu_dml::Timing>,
        hdmi_settings: crate::amdgpu_dcn30_hdmi::OutputSettings,
        draw: impl Fn(u32, &mut [u32]),
    ) -> Result<crate::amdgpu_navi22_modeset::Output, Error> {
        use crate::amdgpu_navi22_modeset::{self as modeset, State as M, Step};
        self.display_mut()?;
        // The memory DPM grant power saving made stays with the display
        // across a relight: the new context's own p-state support decides
        // UCLK (`dcn3_update_clocks`).
        let memory_dpm = self
            .power_saving()
            .is_some_and(|applied| applied.uclk_floor_mhz.is_some());
        let h = &mut self.sequence.backend;
        if h.scanout.is_some()
            || h.modeset
                .as_ref()
                .is_some_and(|p| !matches!(p.state(), M::At(Step::Stopped) | M::Failed { .. }))
        {
            return Err(Error::Busy);
        }
        h.modeset = None;
        let (vbios, crystal) = h.display_bios.as_ref().ok_or(Error::Invalid)?;
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(h.dmub.as_mut());
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        let board = modeset::Board::from_vbios(vbios, *crystal).map_err(Error::Modeset)?;
        let mut slot = smu::lock().await;
        let smu = slot.as_mut().ok_or(Error::Invalid)?;
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        let links: alloc::vec::Vec<_> = display.connectors().to_vec();
        let index = links
            .iter()
            .position(|c| *c == connector)
            .ok_or(Error::Invalid)?;
        // One stream: the DCN3.0 pool from empty (the previous pipeline, if
        // any, stopped or failed and was dropped above).
        let route = modeset::Resources::for_gpu(&h.gpu)
            .map_err(Error::Modeset)?
            .acquire(&connector)
            .map_err(Error::Modeset)?;
        // SAFETY: this cold-boot owner holds the whole GPU; the caller's
        // contract excludes other display clients.
        let mut pipeline = unsafe { modeset::Pipeline::new(&h.gpu, h.authority, connector, route) }
            .map_err(Error::Modeset)?;
        pipeline.request(want);
        pipeline.clock_manager().grant_memory_dpm(memory_dpm);
        pipeline.set_hdmi_settings(hdmi_settings);
        pipeline.set_lttpr_policy(crate::amdgpu_dcn30_dp_link::VbiosLttpr::from_vbios(vbios));
        pipeline.assume_link_cap(display.verified_link(index, sink.dpcd));
        let mut aux = crate::amdgpu_navi22_display::DisplayAux { display, index };
        // SAFETY: forwarded; the pool and SMU are this owner's, and the
        // display-power future is polled only by ClockManager::start_with.
        let result = unsafe {
            pipeline
                .enable(
                    crate::amdgpu_dcn30_clk::display_power(smu),
                    &h.pool,
                    &tables,
                    board,
                    &links,
                    sink,
                    &mut aux,
                    draw,
                )
                .await
        };
        // A link that failed to train at its verified setting is verified
        // again next time.
        let verified = match result {
            Err(crate::amdgpu_navi22_modeset::Error::Training(_)) => None,
            _ => pipeline.link_cap(),
        };
        aux.display.set_verified_link(index, sink.dpcd, verified);
        let output = match result {
            Ok(output) => output,
            Err(error) => {
                h.modeset = Some(pipeline);
                return Err(Error::Modeset(error));
            }
        };
        let adopted = (|| {
            let address = pipeline.scanout_address()?;
            let map = pipeline.scanout_mapping()?;
            let refclk = pipeline.admitted()?.refclk_khz;
            Some((address, map, refclk))
        })();
        let odm = pipeline.odm_pipes();
        h.modeset = Some(pipeline);
        let (address, map, refclk) = adopted.ok_or(Error::Invalid)?;
        let front = crate::amdgpu_navi22_scanout::Surface {
            address,
            fb: output.scanout,
        };
        // SAFETY: the pipeline just lit its route's pipe with this surface
        // and both owners live in this cold-boot owner, serialized by its
        // caller.
        let mut scanout = unsafe {
            crate::amdgpu_navi22_scanout::Scanout::new(
                &h.gpu,
                h.authority,
                route.pipe,
                odm,
                front,
                map,
                output.timing,
                refclk,
            )
        }
        .map_err(|e| Error::Modeset(modeset::Error::Block(e)))?;
        if let Some(ih) = h.ih.as_ref().map(crate::amdgpu_ih_navi22::Ih::handle) {
            if let Err(error) = scanout.enable_interrupts(&ih) {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi22 flip interrupts unavailable ({error:?}); polling"
                );
            }
        }
        h.scanout = Some(scanout);
        Ok(output)
    }
    /// Stop presenting and tear the lit pipe down. On success both scanout
    /// surfaces return to the pool; on failure everything stays reserved.
    ///
    /// # Safety
    /// Every CPU writer of the scanout has been withdrawn and its views
    /// retired (`scanout_access::wait_retired`); no other display client.
    pub async unsafe fn stop_display(&mut self) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        let pipeline = h.modeset.as_mut().ok_or(Error::Invalid)?;
        let stopped = h.scanout.as_mut().map(|s| s.stop());
        let (vbios, _) = h.display_bios.as_ref().ok_or(Error::Invalid)?;
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(h.dmub.as_mut());
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        let connector = pipeline.connector();
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        let index = display
            .connectors()
            .iter()
            .position(|c| *c == connector)
            .ok_or(Error::Invalid)?;
        let mut aux = crate::amdgpu_navi22_display::DisplayAux { display, index };
        pipeline
            .disable(&tables, &mut aux)
            .await
            .map_err(Error::Modeset)?;
        // SAFETY: the pipeline stopped cleanly (HUBP drained and blanked, OTG
        // off) and the caller retired every CPU view.
        unsafe {
            if let Some(scanout) = h.scanout.take() {
                if stopped.is_some_and(|r| r.is_ok()) {
                    let _ = scanout.release();
                }
            }
            let _ = pipeline.release_scanout();
        }
        Ok(())
    }
    /// Light `requests` as one multi-stream context
    /// (`amdgpu_navi22_modeset::Group`: joint DML30 admission, shared
    /// clocks, PLL sharing, ODM, DSC and MST), filling stream k's rows with
    /// `draw(k, y, row)` before fetch. The single-pipe owner must be
    /// stopped (or never lit); a previous context that stopped or failed is
    /// dropped. Its scanouts are static: no flips, back buffers or vblank.
    ///
    /// # Safety
    /// As `modeset_display`, for every stream.
    pub async unsafe fn modeset_group(
        &mut self,
        requests: &[crate::amdgpu_navi22_modeset::Request],
        draw: impl Fn(usize, u32, &mut [u32]),
    ) -> Result<alloc::vec::Vec<crate::amdgpu_navi22_modeset::Output>, Error> {
        use crate::amdgpu_navi22_modeset::{self as modeset, GroupState, Phase, State as M, Step};
        self.display_mut()?;
        let h = &mut self.sequence.backend;
        let single_dark = h.scanout.is_none()
            && h.modeset
                .as_ref()
                .is_none_or(|p| matches!(p.state(), M::At(Step::Stopped) | M::Failed { .. }));
        let group_dark = h.group.as_ref().is_none_or(|g| {
            matches!(
                g.state(),
                GroupState::At(Phase::Stopped) | GroupState::Failed { .. }
            )
        });
        if !single_dark || !group_dark {
            return Err(Error::Busy);
        }
        h.modeset = None;
        h.group = None;
        let (vbios, crystal) = h.display_bios.as_ref().ok_or(Error::Invalid)?;
        // DCN3.0 sends VBIOS display commands to DMUB (dmub_command_table).
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(h.dmub.as_mut());
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        let board = modeset::Board::from_vbios(vbios, *crystal).map_err(Error::Modeset)?;
        let mut slot = smu::lock().await;
        let smu = slot.as_mut().ok_or(Error::Invalid)?;
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        let links: alloc::vec::Vec<_> = display.connectors().to_vec();
        // SAFETY: this cold-boot owner holds the whole GPU; the caller's
        // contract excludes other display clients.
        let mut group = unsafe { modeset::Group::new(&h.gpu, h.authority, requests) }
            .map_err(Error::Modeset)?;
        // SAFETY: forwarded; the pool and SMU are this owner's.
        let result = unsafe {
            group
                .enable(
                    crate::amdgpu_dcn30_clk::display_power(smu),
                    &h.pool,
                    &tables,
                    board,
                    &links,
                    display,
                    draw,
                )
                .await
        };
        h.group = Some(group);
        result.map_err(Error::Modeset)
    }
    /// Stop the multi-stream context; on success every scanout returns to
    /// the pool.
    ///
    /// # Safety
    /// Every CPU writer of its scanouts was withdrawn and its views retired.
    pub async unsafe fn stop_group(&mut self) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        let group = h.group.as_mut().ok_or(Error::Invalid)?;
        let (vbios, _) = h.display_bios.as_ref().ok_or(Error::Invalid)?;
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(h.dmub.as_mut());
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        group
            .disable(&tables, display)
            .await
            .map_err(Error::Modeset)?;
        for m in group.members_mut() {
            // SAFETY: stopped cleanly; the caller retired every CPU view.
            let _ = unsafe { m.release_scanout() };
        }
        Ok(())
    }
    /// The running multi-stream context's outputs, in request order.
    pub fn group_outputs(&self) -> Option<alloc::vec::Vec<crate::amdgpu_navi22_modeset::Output>> {
        use crate::amdgpu_navi22_modeset::{GroupState, Phase};
        let g = self.sequence.backend.group.as_ref()?;
        if g.state() != GroupState::At(Phase::Running) {
            return None;
        }
        g.members().iter().map(|m| m.output()).collect()
    }
    /// The multi-stream context's admission, for the power policy.
    pub fn group(&self) -> Option<&crate::amdgpu_navi22_modeset::Group> {
        self.sequence.backend.group.as_ref()
    }
    /// HDP flush for the context's first scanout (the console's).
    pub fn flush_group_scanout(&mut self) -> Result<(), Error> {
        let g = self.sequence.backend.group.as_mut().ok_or(Error::Invalid)?;
        g.members_mut()
            .first_mut()
            .ok_or(Error::Invalid)?
            .flush()
            .map_err(Error::Modeset)
    }
    /// The presentation owner of the lit pipe.
    pub fn display_scanout(
        &mut self,
    ) -> Result<&mut crate::amdgpu_navi22_scanout::Scanout, crate::amdgpu_dcn_clk::Error> {
        self.sequence
            .backend
            .scanout
            .as_mut()
            .ok_or(crate::amdgpu_dcn_clk::Error::Invalid)
    }
    pub fn display_scanout_ref(&self) -> Option<&crate::amdgpu_navi22_scanout::Scanout> {
        self.sequence.backend.scanout.as_ref()
    }
    /// Configure FreeSync on an owned running HDMI stream and its flip
    /// service. Both are serialized by the platform owner over this await.
    pub async fn configure_hdmi_vrr(
        &mut self,
        group_stream: Option<usize>,
        caps: Option<crate::amdgpu_freesync::AmdVsdb>,
        enabled: bool,
    ) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        match group_stream {
            Some(k) => {
                h.group
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .configure_hdmi_vrr(k, caps, enabled)
                    .await
                    .map_err(Error::Modeset)?;
            }
            None => {
                let bounds = h
                    .modeset
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .configure_hdmi_vrr(caps, enabled)
                    .await
                    .map_err(Error::Modeset)?;
                h.scanout
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .configure_vrr(bounds)
                    .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Block(e)))?;
            }
        }
        Ok(())
    }
    /// Configure FreeSync on an owned running DP stream and its flip
    /// service. Both are serialized by the platform owner over this await.
    /// `range` is the KMS connector's `dp_sst_caps` range, or None.
    pub async fn configure_dp_vrr(
        &mut self,
        group_stream: Option<usize>,
        range: Option<crate::amdgpu_freesync::VrrRange>,
        enabled: bool,
    ) -> Result<(), Error> {
        match group_stream {
            Some(k) => {
                let h = &mut self.sequence.backend;
                let connector = h
                    .group
                    .as_ref()
                    .ok_or(Error::Invalid)?
                    .members()
                    .get(k)
                    .ok_or(Error::Invalid)?
                    .connector();
                let display = h.display.as_mut().ok_or(Error::Invalid)?;
                let index = display
                    .connectors()
                    .iter()
                    .position(|c| *c == connector)
                    .ok_or(Error::Invalid)?;
                let mut aux = crate::amdgpu_navi22_display::DisplayAux { display, index };
                h.group
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .configure_dp_vrr(k, range, enabled, &mut aux)
                    .await
                    .map_err(Error::Modeset)?;
            }
            None => {
                let bounds = {
                    let (pipeline, mut aux, _, _) = self.lit_display()?;
                    pipeline
                        .configure_dp_vrr(range, enabled, &mut aux)
                        .await
                        .map_err(Error::Modeset)?
                };
                self.sequence
                    .backend
                    .scanout
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .configure_vrr(bounds)
                    .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Block(e)))?;
            }
        }
        Ok(())
    }
    /// BTR preflip on the lit single pipe and every group stream, before
    /// a flip is armed: no-op without admitted BTR. A refused preflip
    /// fails the flip, as DCN401's scanout propagates `lfc_preflip`.
    pub fn display_lfc_preflip(&mut self) -> Result<(), crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        let map = |e: crate::amdgpu_navi22_modeset::Error| match e {
            crate::amdgpu_navi22_modeset::Error::Block(e) => e,
            crate::amdgpu_navi22_modeset::Error::Unsupported => E::Unsupported,
            _ => E::Busy,
        };
        // DCN401's `lfc_preflip` takes monotonic microseconds.
        let now_us = (narf_time::wall::monotonic_ns() / 1000) as u32;
        let h = &mut self.sequence.backend;
        if let Some(pipeline) = h.modeset.as_mut() {
            pipeline.lfc_preflip(now_us).map_err(map)?;
        }
        if let Some(group) = h.group.as_mut() {
            for k in 0..group.members().len() {
                group.lfc_preflip(k, now_us).map_err(map)?;
            }
        }
        Ok(())
    }
    /// Service one observed VUPDATE on every admitted BTR stream (the
    /// monitor pass calls this): no-op without admitted BTR. A refused
    /// stream is reported, not fatal to the pass, as Navi48's LFC frame
    /// service does.
    /// Whether BTR frame insertion runs on a lit stream (single pipe or a
    /// multi-stream member).
    pub fn display_lfc_active(&self) -> bool {
        let h = &self.sequence.backend;
        h.modeset.as_ref().is_some_and(|p| p.lfc_active())
            || h.group
                .as_ref()
                .is_some_and(|g| (0..g.members().len()).any(|k| g.lfc_active(k)))
    }
    pub fn display_lfc_progress(&mut self) {
        use core::fmt::Write;
        let h = &mut self.sequence.backend;
        let refused = |e: crate::amdgpu_navi22_modeset::Error| {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 LFC frame service refused: {e:?}"
            );
        };
        if let Some(pipeline) = h.modeset.as_mut() {
            if let Err(e) = pipeline.lfc_progress() {
                refused(e);
            }
        }
        if let Some(group) = h.group.as_mut() {
            for k in 0..group.members().len() {
                if let Err(e) = group.lfc_progress(k) {
                    refused(e);
                }
            }
        }
    }
    /// Packet-only update on a running stream (group member or single).
    pub async fn update_hdmi_metadata(
        &mut self,
        group_stream: Option<usize>,
        settings: crate::amdgpu_dcn30_hdmi::OutputSettings,
    ) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        match group_stream {
            Some(k) => {
                h.group
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .update_hdmi_metadata(k, settings)
                    .await
            }
            None => {
                h.modeset
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .update_hdmi_metadata(settings)
                    .await
            }
        }
        .map_err(Error::Modeset)
    }
    /// Program a running stream's CRTC color (group member or single),
    /// without retiring it.
    pub async fn set_display_color(
        &mut self,
        group_stream: Option<usize>,
        program: Option<alloc::sync::Arc<crate::amdgpu_dcn30_color::ColorProgram>>,
    ) -> Result<(), Error> {
        let h = &mut self.sequence.backend;
        match group_stream {
            Some(k) => {
                h.group
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .set_color(k, program)
                    .await
            }
            None => {
                h.modeset
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .set_color(program)
                    .await
            }
        }
        .map_err(Error::Modeset)
    }
    /// The CRTC color program a running stream last programmed (None:
    /// bypass, or no stream).
    pub fn display_color(
        &self,
        group_stream: Option<usize>,
    ) -> Option<alloc::sync::Arc<crate::amdgpu_dcn30_color::ColorProgram>> {
        let h = &self.sequence.backend;
        match group_stream {
            Some(k) => h.group.as_ref()?.color(k),
            None => h.modeset.as_ref()?.color(),
        }
    }
    /// Immutable board/PHY ceilings for DRM's side-effect-free checks.
    pub fn display_hdmi_limits(
        &self,
        connector: &crate::amdgpu_navi22_display::Connector,
    ) -> crate::amdgpu_dcn30_hdmi::Limits {
        use crate::amdgpu_dcn_inventory::{encoder_caps, ENCODER_CAP_HDMI6GBPS_EN};
        let h = &self.sequence.backend;
        let caps = h
            .display_bios
            .as_ref()
            .map(|(vbios, _)| encoder_caps(vbios, connector.path.transmitter));
        crate::amdgpu_dcn30_hdmi::Limits {
            hdmi6g: !matches!(caps, Some(Ok(Some(c))) if c & ENCODER_CAP_HDMI6GBPS_EN == 0),
            max_phy_khz: self
                .display_admitted()
                .map_or(crate::amdgpu_dcn30_hdmi::TMDS_MAX_KHZ, |a| {
                    a.soc.max_phyclk_khz
                }),
        }
    }
    pub fn display_admitted(&self) -> Option<&crate::amdgpu_navi22_modeset::Admitted> {
        self.sequence.backend.modeset.as_ref()?.admitted()
    }
    pub fn display_output(&self) -> Option<crate::amdgpu_navi22_modeset::Output> {
        self.sequence.backend.modeset.as_ref()?.output()
    }
    /// Split borrows for presentation: the scanout, the pool and the
    /// pipeline's HDP flush.
    #[allow(clippy::type_complexity, reason = "a split borrow of three owners")]
    fn presentation(
        &mut self,
    ) -> Result<
        (
            &mut crate::amdgpu_navi22_scanout::Scanout,
            &Pool,
            impl FnMut() -> Result<(), crate::amdgpu_dcn_clk::Error> + '_,
        ),
        crate::amdgpu_dcn_clk::Error,
    > {
        use crate::amdgpu_dcn_clk::Error as E;
        let h = &mut self.sequence.backend;
        let scanout = h.scanout.as_mut().ok_or(E::Invalid)?;
        let pipeline = h.modeset.as_mut().ok_or(E::Invalid)?;
        let flush = move || {
            pipeline.flush().map_err(|e| match e {
                crate::amdgpu_navi22_modeset::Error::Block(e) => e,
                crate::amdgpu_navi22_modeset::Error::Unsupported => E::Unsupported,
                _ => E::Busy,
            })
        };
        Ok((scanout, &h.pool, flush))
    }
    /// Reserve and clear the back buffer of the lit pipe.
    pub async fn prepare_display_back_buffer(
        &mut self,
    ) -> Result<crate::amdgpu_navi22_scanout::Surface, crate::amdgpu_dcn_clk::Error> {
        let (scanout, pool, flush) = self.presentation()?;
        scanout.prepare_back(pool, flush).await
    }
    /// Flip the lit pipe to its back buffer (HDP flush first).
    pub async fn flip_display(
        &mut self,
    ) -> Result<crate::amdgpu_navi22_scanout::FlipDone, crate::amdgpu_dcn_clk::Error> {
        self.display_lfc_preflip()?;
        let (scanout, _, flush) = self.presentation()?;
        scanout.flip(flush).await
    }
    /// Arm a flip on the lit pipe without waiting for its latch (see
    /// `Scanout::arm`), immediate when `immediate` (an async commit's
    /// address-only flip); finish it with [`Self::poll_display_flip`].
    pub fn arm_display_flip(
        &mut self,
        kind: crate::amdgpu_navi22_scanout::ArmedKind,
        external: u64,
        immediate: bool,
    ) -> Result<crate::amdgpu_navi22_scanout::Armed, crate::amdgpu_dcn_clk::Error> {
        self.display_lfc_preflip()?;
        let (scanout, _, flush) = self.presentation()?;
        scanout.arm(kind, external, immediate, flush)
    }
    /// Whether the lit pipe shows its owned front's own full-screen plane
    /// (no client placement left programmed).
    pub fn display_plane_is_owned(&self) -> bool {
        let h = &self.sequence.backend;
        let (Some(scanout), Some(pipeline)) = (h.scanout.as_ref(), h.modeset.as_ref()) else {
            return true;
        };
        let front = scanout.front().fb;
        pipeline.plane_request()
            == Some(crate::amdgpu_navi22_plane::Request::full_screen(
                front.pitch / 4,
                front.width,
                front.height,
                &scanout.timing(),
            ))
    }
    /// The DML30 plan the lit pipe runs under now (`Pipeline::plane_plan`).
    pub fn display_plane_plan(&self) -> Option<crate::amdgpu_dml30::Plan> {
        self.sequence.backend.modeset.as_ref()?.plane_plan()
    }
    /// The lit stream placements are planned on (`Pipeline::plane_basis`).
    pub fn display_plane_basis(&self) -> Option<crate::amdgpu_navi22_plane::Basis> {
        self.sequence.backend.modeset.as_ref()?.plane_basis()
    }
    /// The primary placement the lit pipe shows (its owned surface, full
    /// screen, until a plane update).
    pub fn display_plane_request(&self) -> Option<crate::amdgpu_navi22_plane::Request> {
        self.sequence.backend.modeset.as_ref()?.plane_request()
    }
    /// The leased slave overlay pipe, if an overlay is live.
    pub fn display_overlay_pipe(&self) -> Option<u8> {
        self.sequence.backend.modeset.as_ref()?.overlay_pipe()
    }
    /// [`crate::amdgpu_navi22_plane::plan`] on the lit stream.
    pub fn plan_display_plane(
        &self,
        request: &crate::amdgpu_navi22_plane::Request,
    ) -> Result<crate::amdgpu_navi22_plane::Update, crate::amdgpu_navi22_plane::Refusal> {
        self.sequence
            .backend
            .modeset
            .as_ref()
            .ok_or(crate::amdgpu_navi22_plane::Refusal::Invalid)?
            .plan_plane(request)
    }
    /// Arm a flip that also moves the plane to `update`
    /// (`Scanout::arm_plane`).
    pub async fn arm_display_plane(
        &mut self,
        kind: crate::amdgpu_navi22_scanout::ArmedKind,
        external: u64,
        update: &crate::amdgpu_navi22_plane::Update,
    ) -> Result<crate::amdgpu_navi22_scanout::Armed, crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        self.display_lfc_preflip()?;
        let h = &mut self.sequence.backend;
        let scanout = h.scanout.as_mut().ok_or(E::Invalid)?;
        let pipeline = h.modeset.as_mut().ok_or(E::Invalid)?;
        scanout.arm_plane(kind, external, pipeline, update).await
    }
    /// [`crate::amdgpu_navi22_plane::plan_two`] on the lit stream.
    pub fn plan_display_two_planes(
        &self,
        primary: &crate::amdgpu_navi22_plane::Request,
        overlay: &crate::amdgpu_navi22_plane::Request,
    ) -> Result<crate::amdgpu_navi22_plane::TwoPlaneUpdate, crate::amdgpu_navi22_plane::Refusal>
    {
        self.sequence
            .backend
            .modeset
            .as_ref()
            .ok_or(crate::amdgpu_navi22_plane::Refusal::Invalid)?
            .plan_overlay(primary, overlay)
    }
    /// Lease the lit stream's slave overlay pipe and attach it to the
    /// scanout's flip side, so a two-plane arm can program it. The single
    /// path holds no other pipe leases — the lit pipe is the lease's
    /// `primary`, and an ODM secondary refuses the lease outright — so the
    /// used set is empty. Returns the leased pipe number.
    pub fn lease_display_overlay(&mut self) -> Result<u8, crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        let h = &mut self.sequence.backend;
        let pipeline = h.modeset.as_mut().ok_or(E::Invalid)?;
        let pipe = pipeline.lease_overlay(&[]).map_err(|_| E::Busy)?;
        let scanout = h.scanout.as_mut().ok_or(E::Invalid)?;
        // SAFETY: the lease is this stream's slave pipe, held by no other
        // stream, ODM secondary or overlay; the caller's display ownership
        // covers it (the same lease `Pipeline::lease_overlay` took). The
        // attach cannot fail on a leased pipe: the lease excludes the
        // primary pipe, any ODM pipe, and pipes past the pool.
        unsafe { scanout.attach_overlay(&h.gpu, pipe).map_err(|_| E::Busy)? };
        Ok(pipe)
    }
    /// Tear the live overlay down: detach the flip side first (no flip
    /// completion waits on the parked HUBP), then release the slave pipe.
    /// No overlay: a no-op.
    pub async fn release_display_overlay(&mut self) -> Result<(), crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        let h = &mut self.sequence.backend;
        if let Some(scanout) = h.scanout.as_mut() {
            scanout.detach_overlay();
        }
        if let Some(pipeline) = h.modeset.as_mut() {
            pipeline.release_overlay().await.map_err(|_| E::Busy)?;
        }
        Ok(())
    }
    /// Arm a flip that also moves both planes to `update`
    /// (`Scanout::arm_two_planes`).
    pub async fn arm_display_two_planes(
        &mut self,
        kind: crate::amdgpu_navi22_scanout::ArmedKind,
        external: u64,
        overlay_address: u64,
        update: &crate::amdgpu_navi22_plane::TwoPlaneUpdate,
        blend: &crate::amdgpu_dcn_plane::BlendConfig,
    ) -> Result<crate::amdgpu_navi22_scanout::Armed, crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        self.display_lfc_preflip()?;
        let h = &mut self.sequence.backend;
        let scanout = h.scanout.as_mut().ok_or(E::Invalid)?;
        let pipeline = h.modeset.as_mut().ok_or(E::Invalid)?;
        scanout
            .arm_two_planes(kind, external, overlay_address, pipeline, update, blend)
            .await
    }
    /// `optimize_bandwidth` once a plane update latched: the watermarks and
    /// DC clocks it lowers.
    pub async fn optimize_display_plane(&mut self) -> Result<(), crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        let pipeline = self.sequence.backend.modeset.as_mut().ok_or(E::Invalid)?;
        pipeline.optimize_plane().await.map_err(|e| match e {
            crate::amdgpu_navi22_modeset::Error::Block(e) => e,
            _ => E::Busy,
        })
    }
    /// One non-blocking latch check of an armed flip (`Scanout::poll_armed`).
    pub fn poll_display_flip(
        &mut self,
        armed: &crate::amdgpu_navi22_scanout::Armed,
    ) -> Result<Option<crate::amdgpu_navi22_scanout::FlipDone>, crate::amdgpu_dcn_clk::Error> {
        self.display_scanout()?.poll_armed(armed)
    }
    /// Scan a pinned client framebuffer at `address` out in place.
    pub async fn flip_display_external(
        &mut self,
        address: u64,
    ) -> Result<crate::amdgpu_navi22_scanout::FlipDone, crate::amdgpu_dcn_clk::Error> {
        self.display_lfc_preflip()?;
        let (scanout, _, flush) = self.presentation()?;
        scanout.flip_external(address, flush).await
    }
    /// Put the lit pipe back on its owned front (None: it already is).
    pub async fn return_display_to_owned(
        &mut self,
    ) -> Result<Option<crate::amdgpu_navi22_scanout::FlipDone>, crate::amdgpu_dcn_clk::Error> {
        use crate::amdgpu_dcn_clk::Error as E;
        self.display_lfc_preflip()?;
        // The owned front is the lit plane: a live overlay is released
        // first, so the single-plane return programs no slave pipe.
        self.release_display_overlay().await?;
        // The owned front is the lit plane: a client placement shown now is
        // undone with the flip back.
        let h = &mut self.sequence.backend;
        if let (Some(scanout), Some(pipeline)) = (h.scanout.as_mut(), h.modeset.as_mut()) {
            let front = scanout.front().fb;
            let timing = scanout.timing();
            let owned = crate::amdgpu_navi22_plane::Request::full_screen(
                front.pitch / 4,
                front.width,
                front.height,
                &timing,
            );
            if pipeline.plane_request() != Some(owned) {
                let update = pipeline.plan_plane(&owned).map_err(|_| E::Invalid)?;
                return scanout.return_to_owned_plane(pipeline, &update).await;
            }
        }
        let (scanout, _, flush) = self.presentation()?;
        scanout.return_to_owned(flush).await
    }
    /// Show (upload once) a premultiplied ARGB cursor image on the lit pipe.
    pub fn set_display_cursor(
        &mut self,
        image: (u32, u32, &[u32]),
        at: (i32, i32),
    ) -> Result<crate::amdgpu_dcn30_cursor::Shown, crate::amdgpu_dcn_clk::Error> {
        let (scanout, pool, flush) = self.presentation()?;
        scanout.set_cursor(pool, image, at, flush)
    }
}

/// Feed one detection's EDID into the KMS audio caps (#1786): the
/// live DDC/AUX read's blob reaches `feed_connector_edid` through
/// the device-tag crosswalk, so the caps land on the connector the
/// blob was read from. A connected sink feeds; a sink that cannot
/// be read (or is gone) clears the caps so they read unknown,
/// never stale caps from a previous sink. Not an error when the
/// tag has no KMS connector or the blob carries no CEA block —
/// the feed's own contract covers both — so the result is dropped.
pub(crate) fn feed_detection_audio(
    gpu: &crate::amdgpu::AmdGpu,
    connector: &crate::amdgpu_navi22_display::Connector,
    detection: &crate::amdgpu_navi22_display::Detection,
) {
    use crate::amdgpu_navi22_display::Detection;
    match detection {
        Detection::Connected(sink) => {
            let _ = gpu.feed_connector_edid_for_device(connector.path.device_tag, &sink.edid);
        }
        Detection::Disconnected | Detection::Failed(_) => {
            let _ = gpu.clear_connector_audio_caps_for_device(connector.path.device_tag);
        }
    }
}

/// Hot-plug and DP link maintenance of the lit display (Linux's
/// `handle_hpd_irq` / `handle_hpd_rx_irq` → `dc_link_detect`,
/// `dp_handle_link_loss`, and the zero-stream commit after an unplug), for
/// the display monitor in `amdgpu_navi22_platform`.
impl ColdBoot {
    /// Debounced HPD of every board connector, in table order (None: no
    /// HPD wiring or unreadable).
    pub fn display_hpd_senses(&mut self) -> alloc::vec::Vec<Option<bool>> {
        let Ok(display) = self.display_mut() else {
            return alloc::vec::Vec::new();
        };
        (0..display.connectors().len())
            .map(|i| display.hpd_sense(i).ok().flatten())
            .collect()
    }
    /// Forget connector `index`'s verified DP link (its sink left or
    /// changed): the next lighting verifies again, as the next long-pulse
    /// detection does in Linux.
    pub fn forget_display_link(&mut self, index: usize) {
        if let Ok(display) = self.display_mut() {
            display.set_verified_link(index, None, None);
        }
    }
    /// Connector `index`'s verified DP link for a sink reporting `dpcd`.
    pub fn display_link_cap(
        &mut self,
        index: usize,
        dpcd: Option<[u8; 16]>,
    ) -> Option<crate::amdgpu_navi22_modeset::DpLink> {
        self.display_mut().ok()?.verified_link(index, dpcd)
    }
    /// The lit pipeline, its connector's index and the VBIOS tables' bytes.
    fn lit_display(&mut self) -> Result<LitDisplay<'_>, Error> {
        let h = &mut self.sequence.backend;
        let pipeline = h.modeset.as_mut().ok_or(Error::Invalid)?;
        let (vbios, _) = h.display_bios.as_ref().ok_or(Error::Invalid)?;
        let connector = pipeline.connector();
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        let index = display
            .connectors()
            .iter()
            .position(|c| *c == connector)
            .ok_or(Error::Invalid)?;
        Ok((
            pipeline,
            crate::amdgpu_navi22_display::DisplayAux { display, index },
            vbios.as_slice(),
            h.dmub.as_mut(),
        ))
    }
    /// Check the lit DP stream's link (an HPD-RX short pulse, or the
    /// monitor's periodic poll); nothing for HDMI or no stream.
    pub async fn check_display_link(
        &mut self,
    ) -> Result<crate::amdgpu_navi22_modeset::RxEvent, Error> {
        let (pipeline, mut aux, _, _) = self.lit_display()?;
        pipeline
            .check_dp_link(&mut aux)
            .await
            .map_err(Error::Modeset)
    }
    /// HDMI SCDC reception state for the running single stream.
    pub async fn check_display_hdmi_link(
        &mut self,
    ) -> Result<crate::amdgpu_dcn30_hdmi::LinkHealth, Error> {
        let (pipeline, mut aux, _, _) = self.lit_display()?;
        Ok(pipeline.hdmi_link_health(&mut aux).await)
    }
    /// HDMI reception for each connector in a running multi-stream context.
    /// Device ownership is retained across the await; no IRQ lock is held.
    pub async fn check_group_hdmi_links(
        &mut self,
        due: u8,
    ) -> Result<alloc::vec::Vec<(usize, crate::amdgpu_dcn30_hdmi::LinkHealth)>, Error> {
        let h = &mut self.sequence.backend;
        let group = h.group.as_mut().ok_or(Error::Invalid)?;
        let display = h.display.as_mut().ok_or(Error::Invalid)?;
        let mut result = alloc::vec::Vec::new();
        for pipeline in group.members_mut() {
            let connector = pipeline.connector();
            if connector.signal != crate::amdgpu_navi22_display::Signal::Hdmi {
                continue;
            }
            let Some(index) = display.connectors().iter().position(|c| *c == connector) else {
                continue;
            };
            if index >= 6 || due & (1 << index) == 0 {
                continue;
            }
            let mut aux = crate::amdgpu_navi22_display::DisplayAux { display, index };
            let health = pipeline.hdmi_link_health(&mut aux).await;
            result.push((index, health));
        }
        Ok(result)
    }
    /// `dp_handle_link_loss` on the lit DP stream: the link stopped and
    /// trained again at the same setting while scanout continues. On
    /// failure the link is down and the caller stops the display
    /// (`stop_display`); the connector's verified link is forgotten so the
    /// next lighting falls back from a fresh verification.
    ///
    /// # Safety
    /// As `stop_display`'s exclusions for the display engine; the scanout
    /// surfaces stay published.
    pub async unsafe fn retrain_display(
        &mut self,
    ) -> Result<crate::amdgpu_navi22_modeset::DpLink, Error> {
        let (pipeline, mut aux, vbios, dmub) = self.lit_display()?;
        // As modeset_display / stop_display: the running DMUB executes the
        // tables (DCN3.0 `dmub_command_table`), the ATOM interpreter only
        // when it is not running.
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(dmub);
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        let result = pipeline.retrain(&tables, &mut aux).await;
        if result.is_err() {
            aux.display.set_verified_link(aux.index, None, None);
        }
        result.map_err(Error::Modeset)
    }
    /// Stop the lit display after its sink left: refused while its HPD is
    /// high; no AUX/DDC transaction to the sink; surfaces released as in
    /// `stop_display`.
    ///
    /// # Safety
    /// As `stop_display`.
    pub async unsafe fn stop_unplugged_display(&mut self) -> Result<(), Error> {
        {
            let (_, aux, _, _) = self.lit_display()?;
            if aux.display.hpd_sense(aux.index).map_err(Error::Display)? == Some(true) {
                return Err(Error::Busy);
            }
            aux.display.set_verified_link(aux.index, None, None);
        }
        let h = &mut self.sequence.backend;
        let stopped = h.scanout.as_mut().map(|s| s.stop());
        let (pipeline, mut ddc, vbios, dmub) = self.lit_display()?;
        let route = crate::amdgpu_navi22_bios::DmubRoute::new(dmub);
        let tables = crate::amdgpu_navi22_bios::Tables::new(vbios)
            .map_err(|e| Error::Modeset(crate::amdgpu_navi22_modeset::Error::Bios(e)))?
            .with_dmub(route.as_ref().map(|r| r as _));
        pipeline
            .disable_unplugged(&tables, &mut ddc)
            .await
            .map_err(Error::Modeset)?;
        let h = &mut self.sequence.backend;
        let pipeline = h.modeset.as_mut().ok_or(Error::Invalid)?;
        // SAFETY: as stop_display: stopped cleanly, CPU views retired.
        unsafe {
            if let Some(scanout) = h.scanout.take() {
                if stopped.is_some_and(|r| r.is_ok()) {
                    let _ = scanout.release();
                }
            }
            let _ = pipeline.release_scanout();
        }
        Ok(())
    }
}

/// The lit pipe, its connector's AUX/DDC, the VBIOS image and the running
/// DMUB (for the table route), as `ColdBoot::lit_display` lends them.
type LitDisplay<'a> = (
    &'a mut crate::amdgpu_navi22_modeset::Pipeline,
    crate::amdgpu_navi22_display::DisplayAux<'a>,
    &'a [u8],
    Option<&'a mut crate::amdgpu_dmub_navi22::Dmub>,
);

/// IH-driven HPD (`amdgpu_dm_hpd_init` / `dm_irq_handler`) for the native
/// display owner.
impl ColdBoot {
    /// Subscribe to the DCN HPD source, then arm every connector's HPD (and
    /// DP HPD_RX) interrupt. Polling detection keeps working without it.
    pub fn arm_display_hpd(&mut self) -> Result<crate::amdgpu_ih_navi22::Subscription, Error> {
        let ih = self.interrupts().ok_or(Error::Invalid)?;
        let subscription = ih
            .subscribe(crate::amdgpu_ih_navi22::source::DCN_HPD)
            .map_err(|_| Error::Busy)?;
        self.display_mut()?
            .arm_hpd_interrupts()
            .map_err(Error::Display)?;
        Ok(subscription)
    }
    /// Acknowledge one HPD/HPD_RX vector; returns the connector index.
    pub fn display_hpd(
        &mut self,
        hpd: crate::amdgpu_ih_navi22::Hpd,
    ) -> Result<Option<usize>, Error> {
        self.display_mut()?
            .hpd_event(hpd.instance, hpd.rx)
            .map_err(Error::Display)
    }
}

/// The explicit `amdgpu.navi22_pg` opt-in (amdgpu_navi22_power_saving).
/// Reached on a default boot: the fb handoff applies the default list
/// (`BootOptions::power_saving`) after the native modeset.
impl ColdBoot {
    /// The SMU is passed in by the caller, which holds the SMU lock:
    /// this is a sync split of a completed boot and cannot await the
    /// lock itself, and the lock must stay held while the returned
    /// `Parts` drive the mailbox.
    fn power_saving_parts<'a>(
        &'a mut self,
        smu: Option<&'a mut smu::Smu>,
    ) -> Result<
        (
            crate::amdgpu_navi22_power_saving::Parts<'a>,
            &'a mut Option<crate::amdgpu_navi22_power_saving::Retained>,
        ),
        Error,
    > {
        if !matches!(self.sequence.state, State::FirmwareReady(_))
            || self.sequence.backend.power_status.is_none()
        {
            return Err(Error::Busy);
        }
        let admission = self.display_admitted().map(|admitted| {
            crate::amdgpu_navi22_kms::display_admission(
                admitted,
                u8::from(self.display_output().is_some()),
            )
        });
        let h = &mut self.sequence.backend;
        let smu = smu.ok_or(Error::Invalid)?;
        Ok((
            crate::amdgpu_navi22_power_saving::Parts {
                gpu: &h.gpu,
                authority: h.authority,
                pool: &h.pool,
                smu,
                pipeline: h.modeset.as_mut(),
                admission,
            },
            &mut h.power_saving,
        ))
    }
    /// Apply the opted-in features the policy admits, once per boot.
    ///
    /// # Safety
    /// Called with the platform owner lock held and the GFXOFF controller
    /// not started; every GC MMIO client holds a GFXOFF reference.
    pub(crate) async unsafe fn apply_power_saving(
        &mut self,
        optin: crate::amdgpu_navi22_power_policy::OptIn,
    ) -> Result<crate::amdgpu_navi22_power_saving::Applied, Error> {
        let mut slot = smu::lock().await;
        let (parts, retained) = self.power_saving_parts(slot.as_mut())?;
        // SAFETY: forwarded caller contract; parts are this completed boot's.
        unsafe { crate::amdgpu_navi22_power_saving::apply(parts, optin, retained) }
            .await
            .map_err(Error::PowerSaving)
    }
    /// Undo `apply_power_saving`.
    ///
    /// # Safety
    /// As `apply_power_saving`, with the GFXOFF controller stopped.
    pub(crate) async unsafe fn remove_power_saving(&mut self) -> Result<(), Error> {
        let mut slot = smu::lock().await;
        let (parts, retained) = self.power_saving_parts(slot.as_mut())?;
        // SAFETY: forwarded caller contract.
        unsafe { crate::amdgpu_navi22_power_saving::remove(parts, retained) }
            .await
            .map_err(Error::PowerSaving)
    }
    /// What the opt-in applied (None on a default boot).
    pub fn power_saving(&self) -> Option<crate::amdgpu_navi22_power_saving::Applied> {
        self.sequence
            .backend
            .power_saving
            .as_ref()
            .and_then(crate::amdgpu_navi22_power_saving::Retained::applied)
    }
    /// `power_dpm_force_performance_level`.
    pub(crate) async fn force_performance_level(
        &mut self,
        level: crate::amdgpu_dpm_level::ForcedLevel,
    ) -> Result<(), Error> {
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .force_performance_level(level)
            .await
            .map_err(Error::Smu)
    }
    /// Pin one `PPCLK_e` domain's soft min/max, as a `pp_dpm_*` store
    /// asks. Bounds are MHz; the SMU layer rejects an empty or inverted
    /// range before any message is sent.
    pub(crate) async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .set_soft_range(clock, min_mhz, max_mhz)
            .await
            .map_err(Error::Smu)
    }
    /// hwmon `power1_cap`: the PPT0 limit in watts, through PMFW.
    pub(crate) async fn set_power_cap(&mut self, watts: u32) -> Result<(), Error> {
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .set_ppt_limit(watts)
            .await
            .map_err(Error::Smu)
    }
    /// The PMFW running feature mask.
    pub(crate) async fn running_features(&mut self) -> Result<u64, Error> {
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .running_features()
            .await
            .map_err(Error::Smu)
    }
    /// This owner's PCI function and device authority, for runtime-PM
    /// registration (as `amdgpu_navi48_boot::ColdBoot::pci_function`).
    pub(crate) fn pci_function(
        &self,
    ) -> Option<(
        narf_bus::BusDevice,
        narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    )> {
        Some((
            crate::amdgpu::pci_device()?,
            self.sequence.backend.authority,
        ))
    }
    /// AllowGfxOff/DisallowGfxOff for the GFXOFF controller, refused unless
    /// the opt-in enabled FEATURE_GFXOFF.
    pub(crate) async fn gfx_off_control(&mut self, allow: bool) -> Result<(), Error> {
        if self.power_saving().is_none_or(|applied| {
            applied.smu_bits & crate::amdgpu_navi22_power_policy::SMU_GFXOFF == 0
        }) {
            return Err(Error::Busy);
        }
        let mut slot = smu::lock().await;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .gfx_off_control(allow)
            .await
            .map_err(Error::Smu)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi22_boot_tests.rs"]
pub(crate) mod tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi22_board_tests.rs"]
mod board_tests;
