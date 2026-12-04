// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Boot-only CPU framebuffer handoff for discrete AMD GDDR6 training. This is not a
//! runtime pause API: mmap writers cannot be stopped by a software flag.
use core::sync::atomic::{AtomicBool, Ordering};
use narf_drivers_gpu::amdgpu_navi31_platform as navi31;
use narf_drivers_gpu::amdgpu_navi48_platform as navi48;
use narf_drivers_gpu::amdgpu_rdna2_platform as platform;
use narf_init::InitResult;

static PAUSED: AtomicBool = AtomicBool::new(false);
static ATTEMPTED: AtomicBool = AtomicBool::new(false);
pub(super) fn paused() -> bool {
    PAUSED.load(Ordering::Acquire)
}

// Taking GLOBAL_FB_CONSOLE drains the only CPU writer already live at boot.
// Other writers are either synchronous sleep pumps (gated above), or tasks
// which have not been polled. No framebuffer view/IRQ guard spans the await.
struct Pause {
    console: Option<narf_graphics::FbConsole>,
}
impl Pause {
    fn new() -> Self {
        PAUSED.store(true, Ordering::Release);
        let console = narf_graphics::console::GLOBAL_FB_CONSOLE.lock().take();
        Self { console }
    }
    fn resume(mut self) {
        *narf_graphics::console::GLOBAL_FB_CONSOLE.lock() = self.console.take();
        PAUSED.store(false, Ordering::Release);
    }
    // Deliberately no automatic resume on Drop. A panic or indeterminate
    // training completion must never expose VRAM to cached writers again.
}

/// `block_on_spin` on a future built by `make`, on the heap. Every future this
/// initcall drives (firmware bring-up, modeset, power, recovery registration)
/// is large; built inline, together they gave `start` a 27 KiB frame that
/// every boot paid, even one returning NotPresent without the GPU. Not
/// inlined, so building one costs a frame only on the path that runs it.
#[inline(never)]
fn block_on_boxed<Fut: core::future::Future>(make: impl FnOnce() -> Fut) -> Fut::Output {
    narf_scheduler::block_on_spin(alloc::boxed::Box::pin(make()))
}

pub(super) fn start() -> InitResult {
    if ATTEMPTED.swap(true, Ordering::AcqRel) {
        return InitResult::NotPresent;
    }
    let options =
        narf_drivers_gpu::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw());
    // Before the firmware run builds the SMU's allowed-feature policy.
    narf_drivers_gpu::amdgpu_power_navi22::set_vcn_smu_pg(options.vcn_smu_pg);
    narf_drivers_gpu::amdgpu_vcn_navi22::set_dpg(options.vcn_dpg);
    narf_drivers_gpu::amdgpu_navi48_power::set_extra_sleep(
        narf_boot::args().value("amdgpu.rdna4_gfx_ulv") != Some("0"),
        narf_boot::args().value("amdgpu.rdna4_dcf_sleep") != Some("0"),
    );
    narf_drivers_gpu::amdgpu_navi48_media_power::set_enabled(
        narf_boot::args().value("amdgpu.rdna4_media_dpg") != Some("0"),
    );
    narf_drivers_gpu::amdgpu_navi48_gfxoff::set_enabled(
        narf_boot::args().value("amdgpu.rdna4_gfxoff") != Some("0"),
    );
    let framebuffer = *super::BOOT_GENERIC.lock();
    // Any RDNA4 die (Navi48 or Navi44, by discovered GC) takes the
    // `amdgpu_navi48_platform` path; the log names the die.
    let rdna4 =
        narf_drivers_gpu::amdgpu::with_controller(narf_drivers_gpu::amdgpu_rdna4::Rdna4Chip::of)
            .flatten();
    let navi48 = rdna4.is_some();
    // Any RDNA3 die (Navi31, Navi32 or Navi33, by discovered GC) takes the
    // `amdgpu_navi31_platform` skeleton path; the log names the die. The
    // skeleton claims the card and retains its identity; no bring-up stage
    // exists yet, so the inherited display is left alone.
    let rdna3 = if navi48 {
        None
    } else {
        narf_drivers_gpu::amdgpu::with_controller(narf_drivers_gpu::amdgpu_rdna3::Rdna3Chip::of)
            .flatten()
    };
    let navi31 = rdna3.is_some();
    let generation = rdna4.map_or_else(
        || rdna3.map_or("navi22", |die| die.asic()),
        |die| die.asic(),
    );
    // The pause exists for one hazard: CPU writers drawing into THIS GPU's
    // VRAM while training/reset owns it. A boot framebuffer provably outside
    // the GPU's VRAM aperture (the iGPU GOP console with the discrete card as
    // a secondary) is not a client of this GPU — the same reasoning that
    // already resumes it after a failed run when `!affected`. Keeping it live
    // is what makes every stage checkpoint visible on screen during the
    // whole cold boot. Unknown geometry or controller data pauses, as before.
    let console_off_gpu = framebuffer_off_gpu(framebuffer);
    let mut pause = (!console_off_gpu).then(Pause::new);
    if console_off_gpu {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: {generation} boot console is on another device; it stays live"
        );
    }
    let summary_from = narf_console::klog::next_seq();
    // SAFETY: final synchronous boot initcall, before executor/user startup.
    // No NARF GPU queues/VRAM allocations exist. Every CPU writer that could
    // reach this GPU's VRAM is stopped: either the console/pumps are paused
    // above, or the only framebuffer they draw lies outside this GPU's
    // aperture (checked against the probe's VRAM base/size, the same bounds
    // `prepare` classifies `affected` with). The physical GOP geometry is
    // retained.
    let prepared = if navi48 {
        // SAFETY: same final boot handoff and paused writers described above.
        unsafe { navi48::prepare(framebuffer) }.map_err(|e| refused(generation, e))
    } else if navi31 {
        // SAFETY: same final boot handoff and paused writers described above.
        unsafe { navi31::prepare(framebuffer) }.map_err(|e| refused(generation, e))
    } else {
        // SAFETY: same final boot handoff and paused writers described above.
        unsafe { platform::prepare(framebuffer) }.map_err(|e| refused(generation, e))
    };
    let affected = match prepared {
        Ok(None) => {
            resume(pause);
            return InitResult::NotPresent;
        }
        Err(()) => {
            // Preparation has issued no device writes and owns no hardware.
            resume(pause);
            return InitResult::Error("AMD PCIe firmware preflight");
        }
        Ok(Some(affected)) => affected,
    };
    if affected && pause.is_none() {
        // Cannot happen with consistent geometry; never run training with
        // the console drawing into the GPU being trained.
        pause = Some(Pause::new());
    }
    // The bridge polls only this self-waking/timer-driven future and sleep
    // pumps, not the executor. No spinlock guard is held; spin works even if
    // this boot profile has not enabled interrupts yet.
    // SAFETY: all CPU writers remain paused until successful terminal return.
    // `amdgpu.rdna2_accel`: advertise native client submission (Mesa
    // radeonsi/RADV). On by default; `amdgpu.rdna2_accel=0` turns it off.
    narf_drivers_gpu::amdgpu_info_navi22::set_accel(options.accel);
    navi48::set_shader_proof(narf_boot::args().has_flag("amdgpu.shader_proof"));
    navi48::set_media_proof(narf_boot::args().has_flag("amdgpu.media_proof"));
    navi48::set_media_clients(narf_boot::args().has_flag("amdgpu.navi48_media"));
    navi48::set_decode_proof(narf_boot::args().has_flag("amdgpu.decode_proof"));
    navi48::set_encode_proof(narf_boot::args().has_flag("amdgpu.encode_proof"));
    navi48::set_jpeg_proof(narf_boot::args().has_flag("amdgpu.jpeg_proof"));
    navi48::set_jpeg_decode_proof(narf_boot::args().has_flag("amdgpu.jpeg_decode_proof"));
    // Each generation's bring-up, and Navi22's follow-up, are out of line:
    // their results (`boot::Report`, platform status) are large, and inlined
    // here they gave every boot — GPU or not — a 20 KiB frame.
    let ok = if navi48 {
        bring_up_navi48(generation, &options, console_off_gpu)
    } else if navi31 {
        bring_up_navi31(generation)
    } else {
        bring_up_navi22(generation, &options)
    };
    if ok || !affected {
        // A secondary GPU cannot affect the boot framebuffer on another BAR.
        resume(pause.take());
    }
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: {generation} framebuffer {}",
        if paused() { "quarantined" } else { "available" }
    );
    // Both display owners select HDMI depth during their first modeset.
    // Apply the setting before either owner can consume it.
    if let Some(bpc) = narf_boot::args()
        .value("amdgpu.max_bpc")
        .and_then(|v| v.parse::<u8>().ok())
    {
        navi48::set_max_bpc(bpc);
    }
    if ok && !navi48 && !navi31 {
        navi22_after_bring_up(&options, console_off_gpu);
    }
    // `amdgpu.dcfeaturemask`: bit 0x400 (Linux's DC_FRL_MASK)
    // enables HDMI FRL when TMDS cannot carry a mode. Decimal or 0x hex.
    if let Some(mask) = narf_boot::args()
        .value("amdgpu.dcfeaturemask")
        .and_then(
            |v| match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => v.parse::<u32>().ok(),
            },
        )
    {
        navi48::set_frl(mask & 0x400 != 0);
    }
    if ok && navi48 && narf_boot::args().has_flag("amdgpu.native_display") {
        native_display();
    }
    if !navi48 {
        // Last, so it also covers the connector and native-display lines.
        stage_summary(summary_from);
    }
    if ok {
        InitResult::Ok
    } else {
        InitResult::Error("AMD PCIe firmware startup (owner retained)")
    }
}

/// Navi48 (RDNA4) firmware bring-up and what it arms on success.
#[inline(never)]
fn bring_up_navi48(
    generation: &str,
    options: &narf_drivers_gpu::amdgpu_rdna2::options::BootOptions,
    console_off_gpu: bool,
) -> bool {
    // SAFETY: the retained prepared owner and paused CPU writers persist.
    let result = block_on_boxed(|| unsafe { navi48::run() });
    completed(generation, result, navi48::status());
    if result.is_ok() {
        // Automatic GPU recovery (Linux `amdgpu.gpu_recovery`), as for
        // RX 6000: kernel boot-framebuffer writers go behind the console
        // hook first; recovery withdraws the native scanout itself.
        navi48::set_recovery_console_hook(recovery_console);
        // SAFETY: the console hook pauses every kernel framebuffer
        // writer for the reset; user VRAM mappings follow Linux (not
        // revoked, contents lost).
        unsafe { navi48::set_automatic_recovery(options.gpu_recovery) };
        // S3 through the async system-PM phase (evict VRAM, quiesce,
        // save PCI state; resume posts and re-runs bring-up).
        // SAFETY: same console hook and user-mapping policy as recovery.
        unsafe { navi48::register_system_pm() };
        // Runtime PM (`amdgpu.runpm`, BACO/BAMACO autosuspend). A kernel
        // console drawing into this GPU's VRAM, the boot framebuffer or
        // the native scanout, keeps it active, as fbcon's lit display
        // keeps Linux's dGPU awake.
        let runpm = narf_drivers_gpu::amdgpu_navi48_runtime_pm::parse_runpm(
            narf_boot::args().value("amdgpu.runpm"),
        );
        let console_on_gpu = !console_off_gpu
            || options.native_display
            || narf_boot::args().has_flag("amdgpu.native_display");
        // SAFETY: the S3 contract above (console hook, user mappings)
        // covers runtime suspend, which never pauses the console.
        block_on_boxed(|| unsafe {
            narf_drivers_gpu::amdgpu_navi48_runtime_pm::register(runpm, console_on_gpu)
        });
    }
    result.is_ok()
}

/// Navi31 (RDNA3) identity skeleton: no bring-up stage exists yet, so the
/// run reports the retained identity with zero stages complete and leaves
/// the inherited display alone. Later lanes replace the skeleton stages
/// one at a time; the first real stage fails closed in `navi31::run`.
#[inline(never)]
fn bring_up_navi31(generation: &str) -> bool {
    // SAFETY: the retained prepared owner and paused CPU writers persist.
    let result = block_on_boxed(|| unsafe { navi31::run() });
    completed(generation, result, navi31::status());
    result.is_ok()
}

/// Navi22 (RDNA2) firmware bring-up and its fault service.
#[inline(never)]
fn bring_up_navi22(
    generation: &str,
    options: &narf_drivers_gpu::amdgpu_rdna2::options::BootOptions,
) -> bool {
    let args = narf_boot::args();
    platform::set_display_engines(options.native_display || args.has_flag("amdgpu.display_probe"));
    // SAFETY: the retained prepared owner and paused CPU writers persist.
    let result = block_on_boxed(|| unsafe { platform::run() });
    completed(generation, result, platform::status());
    if result.is_ok() {
        // Polls only the owner lock; the forwarding tasks run later on
        // the executor.
        if let Err(error) = block_on_boxed(platform::start_fault_service) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 page faults not reported: {error:?}"
            );
        }
    }
    result.is_ok()
}

/// After a successful Navi22 bring-up: display detection, native display,
/// power saving, recovery, sysfs power controls, S3 and runtime PM.
#[inline(never)]
fn navi22_after_bring_up(
    options: &narf_drivers_gpu::amdgpu_rdna2::options::BootOptions,
    console_off_gpu: bool,
) {
    // Display detection programs the HPD, AUX and DDC engines. RDNA2
    // native display is on by default (`amdgpu.native_display=0` keeps
    // the GOP framebuffer and leaves those engines untouched).
    let native = options.native_display;
    if native || narf_boot::args().has_flag("amdgpu.display_probe") {
        report_displays();
    }
    // `amdgpu.rdna2_multi`: light every connected sink (KMS CRTCs 1..).
    narf_drivers_gpu::amdgpu_rdna2_kms::set_auto_multi(options.multi);
    if native {
        navi22_native_display();
    }
    // Power saving (GFXOFF, clock gating, memory DPM, ...) runs after the
    // native modeset so display-dependent features see its admission;
    // each feature still passes its own gate. `amdgpu.rdna2_pg=none`
    // programs none.
    //
    // Runtime PM (`amdgpu.runpm`, GFXOFF autosuspend) arms GFXOFF
    // through this same application: the first application is the only
    // one that can start the GFXOFF controller, so the mode is decided
    // here and the opt-in augmented with it.
    let runpm = narf_drivers_gpu::amdgpu_navi22_runtime_pm::parse_runpm(
        narf_boot::args().value("amdgpu.runpm"),
    );
    let gfxoff = block_on_boxed(platform::gfxoff_available);
    let runtime_mode = narf_drivers_gpu::amdgpu_navi22_runtime_pm::detect_mode(
        runpm,
        gfxoff,
        narf_drivers_gpu::amdgpu_navi22_runtime_pm::Platform::current(),
    );
    if let Some(value) = options.power_saving {
        if runtime_mode == narf_drivers_gpu::amdgpu_navi22_runtime_pm::Mode::GfxOff {
            let optin = narf_drivers_gpu::amdgpu_navi22_power_policy::OptIn::parse(Some(value))
                .with(
                    narf_drivers_gpu::amdgpu_navi22_power_policy::Feature::GfxOff,
                    true,
                );
            // SAFETY: after a successful firmware run; the TDR sampler takes
            // GFXOFF references and no other GC MMIO client runs yet.
            let _ = block_on_boxed(|| unsafe { platform::power_saving_optin(optin) });
        } else {
            // SAFETY: after a successful firmware run; the TDR sampler takes
            // GFXOFF references and no other GC MMIO client runs yet.
            let _ = block_on_boxed(|| unsafe { platform::power_saving(value) });
        }
    }
    // Automatic GPU recovery after a hang (Linux `amdgpu.gpu_recovery`).
    // Kernel CPU writers of the boot framebuffer go behind the console
    // hook first, so a reset never races the console or the pumps.
    platform::set_recovery_console_hook(recovery_console);
    // SAFETY: the console hook above pauses every kernel framebuffer
    // writer for the reset; recovery withdraws the native scanout itself;
    // user VRAM mappings follow Linux (not revoked, contents lost).
    unsafe {
        narf_drivers_gpu::amdgpu_navi22_tdr::set_automatic_recovery(options.gpu_recovery);
    }
    // Publish the sysfs power controls (`pp_features`,
    // `power_dpm_force_performance_level`) with the running PMFW mask.
    block_on_boxed(narf_drivers_gpu::amdgpu_rdna2_power_controls::publish);
    // S3 through the async system-PM phase (quiesce, save PCI state;
    // resume rebuilds the owner, as recovery does).
    // SAFETY: same console hook and user-mapping policy as recovery.
    unsafe { platform::register_system_pm() };
    // Runtime PM (`amdgpu.runpm`, GFXOFF autosuspend). A kernel
    // console drawing into this GPU's VRAM, the boot framebuffer or
    // the native scanout, keeps it active, as fbcon's lit display
    // keeps Linux's dGPU awake.
    let console_on_gpu = !console_off_gpu
        || options.native_display
        || platform::native_display_running()
        || narf_boot::args().has_flag("amdgpu.native_display");
    // SAFETY: the S3 contract above (console hook, user mappings)
    // covers runtime suspend, which never pauses the console.
    block_on_boxed(|| unsafe {
        narf_drivers_gpu::amdgpu_navi22_runtime_pm::register(runpm, console_on_gpu)
    });
}

/// Opt-in (`amdgpu.native_display`) native Navi48 scanout: retire the GOP's
/// DP SST output and light every connected sink natively, the console on
/// the first (DP before HDMI). Off by
/// default until a board has validated the path. On success the published
/// scanout moves the console through the external-scanout observer; on
/// failure the owner stays where it stopped and the boot console remains on
/// the GOP framebuffer, which stays excluded from GPU allocations.
fn native_display() {
    use core::fmt::Write;
    // SAFETY: final synchronous boot initcall, before executor/user startup.
    // Only the boot console writes the GOP framebuffer, whose memory the
    // owner never allocates; retirement stops its scanout role only.
    let retired = block_on_boxed(|| unsafe { navi48::retire_inherited_display() });
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: navi48 inherited display {retired:?}"
    );
    if retired.is_err() {
        return;
    }
    // SAFETY: as above; the inherited consumers are now retired.
    let lit = block_on_boxed(|| unsafe { navi48::modeset_displays(|_, _, row| row.fill(0)) });
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: navi48 native modeset {lit:?}"
    );
    use narf_drivers_gpu::amdgpu_navi48_boot::{Configuration, ModesetError};
    let config = match lit {
        Ok(config) => config,
        // Nothing lightable yet: the monitor lights a sink plugged later.
        Err(ModesetError::NoSink | ModesetError::Link) => Configuration {
            displays: alloc::vec::Vec::new(),
            failed: None,
        },
        Err(_) => return,
    };
    // SAFETY: the retained owner is serialized by the platform; only the
    // monitor and the published hooks drive the displays from here on.
    unsafe { navi48::spawn_display_monitor(config) };
}

/// The pause a running GPU recovery holds.
static RECOVERY_PAUSE: narf_lib::sync::IrqSafeSpinLock<Option<Pause>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// GPU recovery's console hook: pause every kernel framebuffer writer while
/// the card resets, and resume after a successful recovery. A pause taken
/// at boot (training quarantine) is left alone.
fn recovery_console(pause: bool) {
    if pause {
        if !paused() {
            *RECOVERY_PAUSE.lock() = Some(Pause::new());
        }
    } else {
        let held = RECOVERY_PAUSE.lock().take();
        resume(held);
    }
}

fn resume(pause: Option<Pause>) {
    if let Some(pause) = pause {
        pause.resume();
    }
}

/// True only when the boot framebuffer lies entirely outside the probed
/// GPU's CPU-visible VRAM aperture. No framebuffer, no controller data or
/// degenerate geometry all answer `false` (pause, the conservative path).
fn framebuffer_off_gpu(framebuffer: Option<narf_graphics_driver::generic::GenericFb>) -> bool {
    let Some(fb) = framebuffer else {
        return false;
    };
    let Some((base, size)) =
        narf_drivers_gpu::amdgpu::with_controller(|g| (g.vram.base, g.vram.visible_size))
    else {
        return false;
    };
    off_aperture(
        fb.addr,
        u64::from(fb.pitch) * u64::from(fb.height),
        base,
        size,
    )
}

fn off_aperture(addr: u64, bytes: u64, base: u64, size: u64) -> bool {
    let (Some(end), Some(aperture_end)) = (addr.checked_add(bytes), base.checked_add(size)) else {
        return false;
    };
    bytes != 0 && size != 0 && (end <= base || addr >= aperture_end)
}

/// One line per Navi22 cold-boot stage, rebuilt from the checkpoint lines in
/// the log store, then the display/media/thermal notes, so a single photo of
/// the screen (or the tail of the persistent log) shows how far the card got.
/// Printed after the console is back, so it also covers checkpoints drawn
/// while the console was paused.
fn stage_summary(from: u64) {
    use core::fmt::Write;
    let text = narf_console::klog::text_since(from);
    let text = core::str::from_utf8(&text).unwrap_or("");
    let (rows, notes) = summarize_stages(text);
    if rows.is_empty() {
        return;
    }
    let done = rows.iter().filter(|(_, v)| *v == "ok").count();
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: navi22 stage summary ({done}/{} ok):",
        rows.len()
    );
    for (stage, verdict) in rows {
        let _ = writeln!(narf_console::Writer, "  navi22 {stage:<16} {verdict}");
    }
    for note in notes {
        let _ = writeln!(narf_console::Writer, "  navi22 {note}");
    }
}

/// Non-stage boot lines worth repeating in the summary: per-connector
/// detection, native scanout, and media/thermal/queue degradations.
const SUMMARY_NOTES: [&str; 9] = [
    "HDMI-A-",
    "DP-",
    "display",
    "native HDMI",
    "media disabled",
    "thermal",
    "kernel queues disabled",
    "PMFW",
    "EMERGENCY",
];

/// `(stage, verdict)` per stage in first-seen order — `ok`, `failed <error>`,
/// `degraded <error>` / `polling only <error>` (sticky over a later
/// `complete`) or `STARTED (no result)` for a stage that never reported back
/// — plus the [`SUMMARY_NOTES`] lines in log order.
fn summarize_stages(text: &str) -> (alloc::vec::Vec<(&str, &str)>, alloc::vec::Vec<&str>) {
    let mut rows: alloc::vec::Vec<(&str, &str)> = alloc::vec::Vec::new();
    let mut notes = alloc::vec::Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("amdgpu: navi22 ") else {
            continue;
        };
        if SUMMARY_NOTES.iter().any(|p| rest.starts_with(p)) {
            notes.push(rest);
            continue;
        }
        let Some((stage, result)) = rest.split_once(": ") else {
            continue;
        };
        if stage.is_empty() || !stage.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        let verdict = match result {
            "start" => "STARTED (no result)",
            "complete" => "ok",
            r if r.starts_with("failed")
                || r.starts_with("degraded")
                || r.starts_with("polling only") =>
            {
                r
            }
            _ => continue,
        };
        match rows.iter_mut().find(|(s, _)| *s == stage) {
            Some(row) => {
                let sticky = row.1.starts_with("degraded") || row.1.starts_with("polling only");
                if !(sticky && verdict == "ok") {
                    row.1 = verdict;
                }
            }
            None => rows.push((stage, verdict)),
        }
    }
    (rows, notes)
}

fn refused(generation: &str, error: impl core::fmt::Debug) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: {generation} preflight refused: {error:?}"
    );
}
fn completed(generation: &str, result: impl core::fmt::Debug, status: impl core::fmt::Debug) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: {generation} firmware {result:?}; retained {status:?}"
    );
}

/// Native RDNA2 HDMI/DP scanout (default; `amdgpu.native_display=0` keeps
/// the GOP framebuffer), first drawn as a colour-bar test pattern. On success the published front buffer moves the console (and
/// the fb status panel) there and the amdgpu card gets native KMS state; the
/// display monitor then serves DRM modesets, flips and GPU recovery
/// relights. On failure the retained owner reports where it stopped and the
/// monitor still publishes the connectors. The DCN3.0 hardware cursor is on
/// unless `amdgpu.rdna2_hw_cursor=0`.
fn navi22_native_display() {
    use core::fmt::Write;
    let options =
        narf_drivers_gpu::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw());
    platform::set_hw_cursor(options.hw_cursor);
    narf_drivers_gpu::amdgpu_navi22_bios::set_dmub_tables(options.dmub_tables);
    narf_drivers_gpu::amdgpu_navi22_bios::set_atom_pixclk(options.atom_pixclk);
    narf_drivers_gpu::amdgpu_navi22_modeset::set_connector_preference(options.connector);
    // SAFETY: final synchronous boot initcall after a successful firmware run;
    // no other display client exists and only the console writes scanout.
    let lit = block_on_boxed(|| unsafe {
        platform::modeset_displays(narf_drivers_gpu::amdgpu_rdna2_modeset::test_pattern)
    });
    let _ = match lit {
        Ok(out) => writeln!(
            narf_console::Writer,
            "amdgpu: navi22 native HDMI {}x{} {} kHz (pm {}, vstartup {}, dispclk {} dppclk {})",
            out.timing.h_active,
            out.timing.v_active,
            out.timing.pixel_clock_khz,
            out.prefetch_mode,
            out.v_startup,
            out.dispclk_khz,
            out.dppclk_khz
        ),
        Err(error) => writeln!(
            narf_console::Writer,
            "amdgpu: navi22 native HDMI failed {error:?}; state {:?}",
            platform::modeset_state()
        ),
    };
    // SAFETY: from here on only the monitor and the published hooks drive
    // the display; the owner lock serializes them.
    unsafe { platform::spawn_display_monitor() };
}

/// One serial line per board connector from native AUX/DDC/HPD detection, so
/// the first bare-metal boot shows which sinks and EDIDs were seen. This
/// enables and programs the HPD, AUX and DDC engines (register writes) but
/// changes no stream, scanout or framebuffer state.
fn report_displays() {
    use core::fmt::Write;
    use narf_drivers_gpu::amdgpu_rdna2_display::{Detection, Signal};
    let reports = match block_on_boxed(platform::detect_displays) {
        Ok(reports) => reports,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 display probe: {error:?}"
            );
            return;
        }
    };
    for report in reports {
        let c = report.connector;
        let name = match c.signal {
            Signal::Hdmi => "HDMI-A",
            Signal::DisplayPort => "DP",
        };
        let _ = write!(
            narf_console::Writer,
            "amdgpu: navi22 {name}-{} (ddc {}, hpd {:?}, dig {}): ",
            c.path.connector_instance,
            c.line,
            c.hpd,
            c.path.transmitter
        );
        let _ = match report.detection {
            Detection::Disconnected => writeln!(narf_console::Writer, "disconnected"),
            Detection::Failed(error) => writeln!(narf_console::Writer, "sink error {error:?}"),
            Detection::Connected(sink) => match sink.preferred {
                Some(t) => writeln!(
                    narf_console::Writer,
                    "EDID {} bytes, preferred {}x{} {} kHz{}",
                    sink.edid.len(),
                    t.h_active,
                    t.v_active,
                    t.pixel_clock_khz,
                    if sink.hdmi { ", HDMI" } else { "" }
                ),
                None => writeln!(
                    narf_console::Writer,
                    "EDID {} bytes, no preferred timing",
                    sink.edid.len()
                ),
            },
        };
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn navi22_pause_blocks_existing_writers_and_console() -> TestResult {
        let mut pixels = alloc::vec![0u32; 16 * 40];
        let original = narf_graphics::console::GLOBAL_FB_CONSOLE.lock().take();
        let original_grid = narf_console::text_grid();
        // SAFETY: owned test RAM retained throughout installation and pause.
        let fb = unsafe { narf_graphics::Framebuffer::new(pixels.as_mut_ptr(), 16, 40, 16) };
        narf_graphics::install_fb_console(narf_graphics::FbConsole::new(
            fb,
            narf_graphics::Pixel32::WHITE,
            narf_graphics::Pixel32::BLACK,
        ));
        let writer = crate::FbWriter::new(crate::bootstrap_writer()).ok();
        let before = pixels.clone();
        let pause = Pause::new();
        narf_graphics::console::write_bytes(b"X");
        let blocked = writer.as_ref().is_none_or(|w| {
            crate::cursor::drain_and_render(w);
            crate::status::paint(w);
            w.fill(
                crate::Rect {
                    x: 0,
                    y: 0,
                    w: 1,
                    h: 1,
                },
                narf_graphics::Pixel32::WHITE,
            ) == Err(crate::FbWriteError::NoActiveScanout)
        }) && crate::select_active().is_none()
            && crate::fbdev_info().is_none()
            && crate::pump_writer_ref().is_none()
            && pixels == before;
        pause.resume();
        narf_graphics::console::write_bytes(b"X");
        let restored = !paused() && pixels != before;
        let pause = Pause::new();
        drop(pause);
        let quarantined =
            paused() && !narf_graphics::console::is_installed() && crate::select_active().is_none();
        *narf_graphics::console::GLOBAL_FB_CONSOLE.lock() = original;
        let (cols, rows) = original_grid.unwrap_or((0, 0));
        narf_console::set_text_grid(cols.into(), rows.into());
        PAUSED.store(false, Ordering::Release);
        if !blocked || !restored || !quarantined {
            return TestResult::Fail("Navi22 CPU framebuffer pause/resume");
        }
        TestResult::Pass
    }
    kernel_test_in!("fb", navi22_pause_blocks_existing_writers_and_console);

    /// The console stays live only for a framebuffer wholly outside the
    /// GPU's aperture; overlap, touching-inside and degenerate inputs pause.
    fn navi22_console_off_gpu_classification() -> TestResult {
        const BASE: u64 = 0x80_0000_0000;
        const SIZE: u64 = 16 << 30;
        let fb = 1920 * 4 * 1080;
        let cases = [
            // iGPU GOP below and above the discrete aperture.
            (0xD000_0000, fb, true),
            (BASE + SIZE, fb, true),
            (BASE - fb, fb, true),
            // On the card, straddling either edge.
            (BASE, fb, false),
            (BASE + SIZE - fb, fb, false),
            (BASE - 4096, fb, false),
            (BASE + SIZE - 4096, fb, false),
            // Degenerate geometry / overflow.
            (0xD000_0000, 0, false),
            (u64::MAX - 10, fb, false),
        ];
        for (addr, bytes, off) in cases {
            if off_aperture(addr, bytes, BASE, SIZE) != off {
                return TestResult::Fail("framebuffer/aperture classification");
            }
        }
        if off_aperture(0xD000_0000, fb, BASE, 0) || framebuffer_off_gpu(None) {
            return TestResult::Fail("unknown aperture or framebuffer must pause");
        }
        TestResult::Pass
    }
    kernel_test_in!("fb", navi22_console_off_gpu_classification);

    fn navi22_stage_summary_rows() -> TestResult {
        let log = "\
amdgpu: navi22 ResetOnInit: start
amdgpu: navi22 ResetOnInit: complete
amdgpu: navi22 boot console is on another device; it stays live
amdgpu: navi22 MemoryTraining: start
amdgpu: navi22 MemoryTraining: complete
amdgpu: navi22 kernel queues disabled: doorbells Unmapped
amdgpu: navi22 Sos: start
amdgpu: navi22 Sos: failed Psp(Timeout)
amdgpu: navi22 page faults not reported: Invalid
amdgpu: navi22 Ring: start
amdgpu: navi22 FenceInterrupts: start
amdgpu: navi22 FenceInterrupts: polling only Timeout
amdgpu: navi22 FenceInterrupts: complete
amdgpu: navi22 VcnStart: start
amdgpu: navi22 VcnStart: degraded Ring
amdgpu: navi22 HDMI-A-1 (ddc 1, hpd Some(0), dig 0): disconnected
amdgpu: navi22 thermal alert Ctf
";
        let (rows, notes) = summarize_stages(log);
        let want = [
            ("ResetOnInit", "ok"),
            ("MemoryTraining", "ok"),
            ("Sos", "failed Psp(Timeout)"),
            ("Ring", "STARTED (no result)"),
            ("FenceInterrupts", "polling only Timeout"),
            ("VcnStart", "degraded Ring"),
        ];
        let want_notes = [
            "kernel queues disabled: doorbells Unmapped",
            "HDMI-A-1 (ddc 1, hpd Some(0), dig 0): disconnected",
            "thermal alert Ctf",
        ];
        if rows.as_slice() != want.as_slice() || notes.as_slice() != want_notes.as_slice() {
            return TestResult::Fail("stage summary rows");
        }
        TestResult::Pass
    }
    kernel_test_in!("fb", navi22_stage_summary_rows);
}
