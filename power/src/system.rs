// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System power transitions: reboot + power-off.
//!
//! Single user-facing surface that picks the right mechanism per
//! arch + platform:
//!
//! - **x86_64 reboot**: ACPI FADT.RESET_REG when present, falling
//!   back to legacy port 0xCF9 (the ICH/PCH "reset control"
//!   register that every PC-class chipset since the early 2000s
//!   has carried). The CF9 fallback covers platforms whose FADT
//!   omits RESET_REG (rare but legal pre-ACPI 2.0).
//! - **x86_64 power-off**: ACPI S5 sleep state via PM1a/b CNT.
//!   The platform's SLP_TYPa/b values come from `\_S5_` in the AML
//!   namespace. They are platform encodings, not an ordered state id:
//!   zero is valid (and is QEMU q35's S5 encoding).
//! - **aarch64 reboot / power-off**: PSCI SYSTEM_RESET /
//!   SYSTEM_OFF through the architecture-selected HVC/SMC conduit.
//!
//! Each entry point is `-> !` — they don't return on success, and
//! on failure they `halt_forever` rather than letting the caller
//! limp on with a half-broken transition in flight.

use core::sync::atomic::{AtomicBool, Ordering};

// ── Device shutdown hooks ──────────────────────────────────────────

/// A driver's final quiesce before the platform resets or powers off
/// (Linux `device_shutdown` → `pci_device_shutdown` → e.g. `nvme_shutdown`).
/// Runs with the system otherwise idle; it must be bounded and must not
/// sleep on the scheduler.
pub type ShutdownHook = fn();

type HookList = narf_lib::tcb_arena::TcbVec<(&'static str, ShutdownHook)>;
static SHUTDOWN_HOOKS: narf_lib::sync::IrqSafeSpinLock<HookList> =
    narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register `hook` under `name` (idempotent on `name`). Hooks run on every
/// [`reboot`] and [`power_off`], after the persistent-log flush, in reverse
/// registration order (Linux shuts devices down in reverse probe order).
pub fn register_shutdown_hook(name: &'static str, hook: ShutdownHook) {
    let mut g = SHUTDOWN_HOOKS.lock();
    if let Some(e) = g.iter_mut().find(|(n, _)| *n == name) {
        e.1 = hook;
    } else {
        g.push((name, hook));
    }
}

/// Run every registered shutdown hook once (reverse registration order).
/// Called by [`reboot`] / [`power_off`]; exposed for tests. The list is
/// copied out first, so no lock is held while a driver runs.
pub fn run_shutdown_hooks() {
    let hooks = SHUTDOWN_HOOKS.lock().clone();
    for (_, hook) in hooks.iter().rev() {
        hook();
    }
}

/// Replace the whole shutdown-hook list, returning the old one. Test-only:
/// lets a model test observe the transition order without running the real
/// NVMe shutdown against the controllers later tests still use.
#[doc(hidden)]
pub fn __swap_shutdown_hooks_for_test(
    hooks: alloc::vec::Vec<(&'static str, ShutdownHook)>,
) -> alloc::vec::Vec<(&'static str, ShutdownHook)> {
    core::mem::replace(&mut *SHUTDOWN_HOOKS.lock(), hooks.into_iter().collect())
        .iter()
        .copied()
        .collect()
}

// ── Transition prologue ────────────────────────────────────────────

/// Everything that runs before the platform reset / S5 write — Linux
/// `kernel_shutdown_prepare` / `kernel_restart_prepare` (`kernel/reboot.c`),
/// whose `device_shutdown()` NARF runs as the shutdown hooks:
///
/// 1. the persistent-log flush, while the log's backing device is still up
///    (the dumpers of `kmsg_dump(KMSG_DUMP_SHUTDOWN)` need no device and run
///    after `device_shutdown`, as in Linux);
/// 2. the device shutdown hooks (NVMe Flush + CC.SHN, ...).
///
/// No filesystem sync: Linux's `reboot(2)` "doesn't sync: do that yourself
/// before calling this" — userspace (systemd-shutdown, the `reboot` binary)
/// syncs and remounts read-only first, and the kernel's own forced paths
/// ([`crate::orderly`]) run their emergency sync before they call in here.
pub fn before_transition() {
    narf_console::run_persist_hook(narf_console::PersistFlush::Transition);
    run_shutdown_hooks();
}

/// The bound PCI drivers' `shutdown` callbacks — Linux `device_shutdown`
/// → `pci_device_shutdown` → `drv->shutdown` with `system_state` set to
/// the transition's target — newest binding first, after
/// [`before_transition`]'s shutdown hooks. Run by [`reboot`] /
/// [`power_off`] only (not by `before_transition`, whose contract the
/// hook-order tests pin).
pub fn pci_device_shutdown(state: narf_bus::SystemState) {
    let authority = narf_bus::bootstrap_registry_authority();
    let _ = narf_bus::shutdown_bound_pci_devices(&authority, state);
}

/// Set by the first reboot / power-off to start; the transition runs once.
static TRANSITION_STARTED: AtomicBool = AtomicBool::new(false);

/// Whether a reboot / power-off has begun (the emergency watchdog of
/// [`crate::orderly::hw_protection_shutdown`] checks it).
pub fn transition_started() -> bool {
    TRANSITION_STARTED.load(Ordering::Acquire)
}

/// Gate every `-> !` transition entry point:
///
/// - **Never from interrupt context.** The device shutdown hooks wait on I/O
///   and on locks the interrupted code may hold (the NVMe request gate held
///   by the very I/O the IRQ interrupted). An IRQ-context caller is turned
///   into a request the task-context orderly worker serves with a kernel
///   power-off, and this CPU parks.
/// - **Once.** A second, concurrent caller parks instead of running the
///   hooks a second time against devices the first is shutting down.
fn begin_transition(what: &str) {
    use core::fmt::Write as _;
    // Every deliberate transition names itself in the log before any
    // device is shut down, so a power-off is always attributable.
    let _ = writeln!(
        narf_console::Writer,
        "power: source=kernel-transition {what} starting"
    );
    if narf_lib::context::in_irq() {
        let _ = writeln!(
            narf_console::Writer,
            "{what}: refused from interrupt context; handing over to the orderly power-off worker"
        );
        crate::orderly::orderly_poweroff(crate::orderly::OrderlyReason::IrqContextRequest, true);
        narf_arch::halt_forever();
    }
    if TRANSITION_STARTED.swap(true, Ordering::AcqRel) {
        let _ = writeln!(
            narf_console::Writer,
            "{what}: a reboot/power-off is already in progress on another CPU; parking"
        );
        narf_arch::halt_forever();
    }
}

/// Legacy fallback `\_S5` SLP_TYP values, used only in a QEMU guest
/// when firmware does not expose an evaluable `\_S5_` package. SLP_TYP
/// is a platform encoding: on real hardware a guessed `(5, 0)` can
/// enter the wrong sleep state (or none), so outside QEMU a missing
/// `\_S5` refuses the S5 write instead of guessing. Firmware values
/// always take precedence, including `(0, 0)`.
pub const QEMU_S5_SLP_TYPA: u8 = 5;
pub const QEMU_S5_SLP_TYPB: u8 = 0;

pub(crate) fn select_s5_sleep_types(
    firmware: Option<(u8, u8)>,
    qemu_guest: bool,
) -> Option<(u8, u8)> {
    match firmware {
        Some(types) => Some(types),
        None if qemu_guest => Some((QEMU_S5_SLP_TYPA, QEMU_S5_SLP_TYPB)),
        None => None,
    }
}

/// The S5 types to write, logging their source; `None` (already
/// logged) when firmware has no `\_S5` and this is not QEMU.
#[cfg(target_arch = "x86_64")]
fn s5_sleep_types() -> Option<(u8, u8)> {
    use core::fmt::Write as _;
    let firmware = narf_aml::evaluate_s5();
    let types = select_s5_sleep_types(firmware, narf_arch::qemu_like());
    match (firmware, types) {
        (Some((a, b)), _) => {
            let _ = writeln!(
                narf_console::Writer,
                "power: source=acpi-s5 firmware \\_S5 SLP_TYP=({a}, {b})"
            );
        }
        (None, Some((a, b))) => {
            let _ = writeln!(
                narf_console::Writer,
                "power: source=qemu-s5-fallback no \\_S5; guessed SLP_TYP=({a}, {b}) in a QEMU guest"
            );
        }
        (None, None) => {
            let _ = writeln!(
                narf_console::Writer,
                "power: source=acpi-s5 REFUSED: no \\_S5 package and not a QEMU guest; not guessing SLP_TYP, halting instead of powering off"
            );
        }
    }
    types
}

/// Reboot the system — Linux `kernel_restart`; no filesystem sync (see
/// [`before_transition`]). The restart method follows `reboot=` and
/// `/sys/kernel/reboot` ([`crate::reboot`]): by default the ACPI reset
/// register, then the keyboard controller, EFI, port 0xCF9 and a triple
/// fault, as Linux's x86 chain. Never returns.
#[cfg(target_arch = "x86_64")]
pub fn reboot() -> ! {
    begin_transition("reboot");
    // Final persistent-log flush, then device shutdown (NVMe Flush + CC.SHN,
    // ...). No sync: see [`before_transition`].
    before_transition();
    pci_device_shutdown(narf_bus::SystemState::Restart);
    narf_console::kmsg_dump::kmsg_dump(narf_console::kmsg_dump::KmsgDumpReason::Shutdown);
    // `migrate_to_reboot_cpu` + `machine_restart`: the `reboot_type`
    // method chain (ACPI, keyboard controller, EFI, CF9, triple fault).
    crate::reboot::restart()
}

/// Power off the system via ACPI S5 — Linux `kernel_power_off`: device
/// shutdown, `do_kernel_power_off_prepare` (`acpi_power_off_prepare`:
/// `acpi_enable_wakeup_devices(S5)`, `\_PTS(5)`, `\_SST`, every GPE
/// disabled), then `acpi_power_off` (`acpi_enter_sleep_state(S5)`: only the
/// wake GPEs enabled, then SLP_TYP and SLP_EN); no filesystem sync (see
/// [`before_transition`]). A driver's `.shutdown` arming wake
/// (`pci_wake_from_d3`, [`crate::pci_wake::PciWake::keep_armed_through_poweroff`])
/// leaves its GPE in that wake mask. Reads `\_S5` from the AML namespace
/// for the SLP_TYPa / SLP_TYPb pair and uses that pair verbatim: SLP_TYP is
/// a platform-specific encoding, and zero is valid for S5 on QEMU q35.
/// Falls back to the legacy values only in a QEMU guest when `_S5` is
/// unavailable; on real hardware without `_S5` it halts rather than
/// guessing an encoding. Never returns on success.
#[cfg(target_arch = "x86_64")]
pub fn power_off() -> ! {
    begin_transition("power-off");
    before_transition();
    pci_device_shutdown(narf_bus::SystemState::PowerOff);
    narf_console::kmsg_dump::kmsg_dump(narf_console::kmsg_dump::KmsgDumpReason::Shutdown);
    crate::acpi_device_pm::AcpiPm::firmware().acpi_power_off_prepare();
    crate::reboot::migrate_to_reboot_cpu(machine_power_off)
}

/// `machine_power_off`, on the reboot CPU: the write to the sleep registers
/// may raise an SMI, which some machines survive on CPU 0 only.
#[cfg(target_arch = "x86_64")]
fn machine_power_off() -> ! {
    let Some((slp_typ_a, slp_typ_b)) = s5_sleep_types() else {
        narf_arch::halt_forever();
    };
    // SAFETY: enters S5 — the platform powers off; acpi_power_off_prepare
    // ran in `power_off`.
    unsafe {
        crate::acpi_device_pm::acpi_power_off(slp_typ_a, slp_typ_b);
    }
    // Some firmware needs PMx_CNT writes mirrored after a brief
    // pause; spin briefly then halt if power didn't drop.
    for _ in 0..10_000_000 {
        core::hint::spin_loop();
    }
    narf_arch::halt_forever();
}

/// `hibernation_mode` (`/sys/power/disk`): how a written image powers the
/// machine down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HibernationMode {
    /// `HIBERNATION_PLATFORM`: ACPI S4 (`hibernation_platform_enter`). The
    /// devices have run their poweroff callbacks.
    Platform,
    /// `HIBERNATION_SHUTDOWN`: an ordinary power-off (`kernel_power_off`)
    /// with the devices thawed.
    Shutdown,
    /// `HIBERNATION_REBOOT`: a restart (`kernel_restart`) with the devices
    /// thawed, as `Shutdown` but rebooting.
    Reboot,
    /// `HIBERNATION_SUSPEND`: suspend to RAM (`mem_sleep_current`) with the
    /// image on disk (`suspend_devices_and_enter`); a wake resumes from RAM
    /// and the image is dropped, a failed suspend powers down as
    /// `Platform` (with `hibernation_ops`) or `Shutdown`, which then stays
    /// the mode.
    Suspend,
    /// `HIBERNATION_TEST_RESUME`: write the image, then read it back and
    /// restore it at once, without a power-off (`snapshot_test`:
    /// `swsusp_check` + `load_image_and_restore`).
    TestResume,
}

impl HibernationMode {
    /// Every mode, in `hibernation_modes[]` order.
    pub const ALL: [HibernationMode; 5] = [
        HibernationMode::Platform,
        HibernationMode::Shutdown,
        HibernationMode::Reboot,
        HibernationMode::Suspend,
        HibernationMode::TestResume,
    ];

    /// The `hibernation_modes[]` label (`/sys/power/disk`).
    pub fn label(self) -> &'static str {
        match self {
            HibernationMode::Platform => "platform",
            HibernationMode::Shutdown => "shutdown",
            HibernationMode::Reboot => "reboot",
            HibernationMode::Suspend => "suspend",
            HibernationMode::TestResume => "test_resume",
        }
    }
}

/// Whether the platform mode exists: Linux registers `hibernation_ops`
/// only with ACPI `\_S4` (`acpi_sleep_hibernate_setup`), on x86_64 here.
pub fn hibernation_platform_available() -> bool {
    cfg!(target_arch = "x86_64") && narf_aml::evaluate_s4().is_some()
}

/// The mode written to `/sys/power/disk` (0: none, the default applies).
static HIBERNATION_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// `hibernation_mode`: the `/sys/power/disk` choice, else
/// [`default_hibernation_mode`]. A written `platform` stands only while
/// the platform still offers it.
pub fn current_hibernation_mode() -> HibernationMode {
    match HIBERNATION_MODE.load(Ordering::Acquire) {
        1 if hibernation_platform_available() => HibernationMode::Platform,
        2 => HibernationMode::Shutdown,
        3 => HibernationMode::Reboot,
        4 => HibernationMode::Suspend,
        5 => HibernationMode::TestResume,
        _ => default_hibernation_mode(),
    }
}

/// `disk_store`'s update: `platform` needs `hibernation_ops`
/// ([`hibernation_platform_available`]), else `-EINVAL`.
pub fn set_hibernation_mode(mode: HibernationMode) -> Result<(), ()> {
    let raw = match mode {
        HibernationMode::Platform if !hibernation_platform_available() => return Err(()),
        HibernationMode::Platform => 1,
        HibernationMode::Shutdown => 2,
        HibernationMode::Reboot => 3,
        HibernationMode::Suspend => 4,
        HibernationMode::TestResume => 5,
    };
    HIBERNATION_MODE.store(raw, Ordering::Release);
    Ok(())
}

/// Forget a written mode, back to the default.
#[doc(hidden)]
pub fn __reset_hibernation_mode_for_test() {
    HIBERNATION_MODE.store(0, Ordering::Release);
}
/// Linux's default mode. `platform` when ACPI offers S4
/// (`acpi_sleep_hibernate_setup` registers the hibernation ops only with
/// `\_S4`), otherwise `shutdown`, which is always the case on aarch64.
pub fn hibernation_mode(s4: Option<(u8, u8)>) -> HibernationMode {
    if s4.is_some() && cfg!(target_arch = "x86_64") {
        HibernationMode::Platform
    } else {
        HibernationMode::Shutdown
    }
}
/// The machine's [`hibernation_mode`].
pub fn default_hibernation_mode() -> HibernationMode {
    hibernation_mode(narf_aml::evaluate_s4())
}

/// Whether `power_down()` in `mode` first runs the devices' poweroff
/// callbacks: only `HIBERNATION_PLATFORM` does (`hibernation_platform_enter`
/// → `dpm_suspend_start(PMSG_HIBERNATE)`); `HIBERNATION_SHUTDOWN` is
/// `kernel_power_off`, whose `device_shutdown` runs the shutdown callbacks
/// of the thawed devices instead.
pub fn hibernation_runs_poweroff(mode: HibernationMode) -> bool {
    mode == HibernationMode::Platform
}

/// `power_down()` once the image is on disk. Never returns.
///
/// - **Platform:** `hibernation_platform_enter`'s ACPI half: `acpi_pm_prepare`
///   (`acpi_sleep_prepare(S4)`: the S4 wake devices' GPEs in the wake mask,
///   `\_PTS(4)`, `\_SST`), then `acpi_hibernation_enter`
///   (`acpi_enter_sleep_state(ACPI_STATE_S4)`: wake GPEs only, then S4's
///   SLP_TYP and SLP_EN in PM1). The console is flushed, but no shutdown
///   hook runs: the devices are already powered off. If the platform does
///   not power down, this falls through to S5 (`acpi_power_off_prepare` +
///   `acpi_power_off`), as `power_down` does.
/// - **Shutdown:** [`power_off`] (`kernel_power_off`), with its device
///   shutdown: the hook list and the bound PCI drivers' `shutdown`
///   callbacks (`pci_device_shutdown`) on the thawed devices.
/// - **Reboot:** [`reboot`] (`kernel_restart`), with the same device
///   shutdown.
/// - **Suspend / TestResume** do not power down here: the hibernation
///   suspends or restores instead, and a failed suspend comes back with
///   the fallback mode. Either one that does arrive powers off.
pub fn hibernation_power_down(mode: HibernationMode) -> ! {
    match mode {
        #[cfg(target_arch = "x86_64")]
        HibernationMode::Platform => {
            if let Some((slp_typ_a, slp_typ_b)) = narf_aml::evaluate_s4() {
                begin_transition("hibernate");
                narf_console::run_persist_hook(narf_console::PersistFlush::Transition);
                let acpi = crate::acpi_device_pm::AcpiPm::firmware();
                crate::acpi_device_pm::acpi_pm_start(crate::acpi_device_pm::ACPI_STATE_S4);
                let _ = acpi.acpi_sleep_prepare(crate::acpi_device_pm::ACPI_STATE_S4);
                // SAFETY: `\_PTS(4)` ran, the image is on disk and the
                // devices are powered off; S4 does not return.
                unsafe {
                    narf_arch::disable_interrupts();
                    narf_acpi::acpi_hw_legacy_sleep(slp_typ_a, slp_typ_b);
                }
                for _ in 0..10_000_000 {
                    core::hint::spin_loop();
                }
                // power_down's fallthrough to HIBERNATION_SHUTDOWN. The
                // transition is already claimed, so S5 is entered directly.
                acpi.acpi_power_off_prepare();
                let Some((s5_a, s5_b)) = s5_sleep_types() else {
                    narf_arch::halt_forever();
                };
                // SAFETY: as above; S5 does not return either.
                unsafe { crate::acpi_device_pm::acpi_power_off(s5_a, s5_b) };
                narf_arch::halt_forever();
            }
            power_off()
        }
        HibernationMode::Reboot => reboot(),
        _ => power_off(),
    }
}

/// aarch64 reboot: EFI ResetSystem, then PSCI ([`crate::reboot`]). Returns `!`.
#[cfg(target_arch = "aarch64")]
pub fn reboot() -> ! {
    begin_transition("reboot");
    before_transition();
    pci_device_shutdown(narf_bus::SystemState::Restart);
    narf_console::kmsg_dump::kmsg_dump(narf_console::kmsg_dump::KmsgDumpReason::Shutdown);
    // `migrate_to_reboot_cpu` + `machine_restart`: EFI ResetSystem, then
    // PSCI (SYSTEM_RESET2 for a warm reboot). QEMU/KVM use HVC while
    // bare-metal firmware commonly uses SMC; the architecture PSCI layer
    // owns that selection and the SMCCC clobber set.
    crate::reboot::restart()
}

/// aarch64 power-off via PSCI SYSTEM_OFF.
#[cfg(target_arch = "aarch64")]
pub fn power_off() -> ! {
    begin_transition("power-off");
    before_transition();
    pci_device_shutdown(narf_bus::SystemState::PowerOff);
    narf_console::kmsg_dump::kmsg_dump(narf_console::kmsg_dump::KmsgDumpReason::Shutdown);
    crate::reboot::migrate_to_reboot_cpu(machine_power_off)
}

/// `machine_power_off`, on the reboot CPU.
#[cfg(target_arch = "aarch64")]
fn machine_power_off() -> ! {
    let _ = narf_arch::aarch64::psci::system_off();
    narf_arch::halt_forever();
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn reboot() -> ! {
    narf_arch::halt_forever();
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn power_off() -> ! {
    narf_arch::halt_forever();
}
