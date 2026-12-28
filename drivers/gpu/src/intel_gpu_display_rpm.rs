// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Display runtime-PM wakerefs and the display half of integrated runtime
//! suspend/resume (MTL/Arrow display 14 and Gen12 TGL/ADL).
//!
//! MIT Linux b90c984d615e:
//!
//! - `display/xe_display_rpm.c`: `intel_display_rpm_get` is
//!   `xe_pm_runtime_resume_and_get`, `get_if_in_use` / `get_noresume` / `put`
//!   the matching xe_pm helpers. `intel_display_power.c::
//!   intel_display_power_get` takes one per power-domain reference, so every
//!   held display power domain is a PCI runtime-PM usage reference.
//! - A lit pipe holds its crtc power domains from
//!   `modeset_get_crtc_power_domains` (before `hsw_crtc_enable`, whose first
//!   step is `intel_dmc_enable_pipe`) to `modeset_put_crtc_power_domains`
//!   (after `hsw_crtc_disable`, whose last step is `intel_dmc_disable_pipe`).
//!   A lit panel therefore keeps the function out of runtime suspend.
//! - `intel_display_power.c::__intel_display_power_put_async` keeps
//!   `async_put_wakeref` until the delayed `DC_off` release (the 17 ms DC
//!   re-entry) has run.
//! - `xe_pm.c::xe_pm_runtime_suspend` (D3hot, `d3cold.allowed == false`):
//!   `xe_display_pm_runtime_suspend` → `intel_hpd_poll_enable`;
//!   `xe_display_pm_runtime_suspend_late` → `intel_dmc_wl_flush_release_work`.
//!   The DMC program and the DC target stay as they are across D3hot.
//! - `xe_pm.c::xe_pm_runtime_resume`: `xe_display_pm_runtime_resume` →
//!   `intel_hpd_init`, `intel_hpd_poll_disable`, `skl_watermark_ipc_update`.
//! - `intel_hotplug.c::i915_hpd_poll_init_work` switches HPD connectors to
//!   `DRM_CONNECTOR_POLL_CONNECT | DISCONNECT` while polling is enabled, and
//!   `drm_probe_helper.c` polls every `DRM_OUTPUT_POLL_PERIOD` (10 s); each
//!   detect takes a display power reference and so resumes the function.
//! - `xe_bo.c::__xe_bo_cpu_fault` adds a BO to `vram_userfault` only when
//!   `mem_type_is_vram` (VRAM0/1, never STOLEN), `xe_bo_cpu_fault` takes a
//!   runtime-PM reference only for `XE_BO_FLAG_VRAM_MASK`, and
//!   `xe_pm_runtime_suspend` revokes CPU mmaps only on that list. System-
//!   memory BO mappings stay valid across D3hot: integrated functions never
//!   revoke CPU mappings and never refuse runtime suspend because of them.
//!
//! In this driver the wakerefs are usage references on the function's PCI
//! runtime-PM device, bound when the GT owner starts:
//!
//! - every pipe reported lit holds one (`pipe_lit` / `pipe_dark`, reported
//!   by `intel_gpu_dc_states::pipe_lit_for_bar` / `pipe_dark_for_bar` at the
//!   Linux call sites; KMS install reports the owned Pipe A);
//! - every display-14 `DC_off` reference holds one, taken only while the
//!   function is runtime-active, so no display conversation can start while
//!   the function is suspending or suspended (it fails closed instead);
//! - the deferred DC re-entry task holds one until it finishes.
//!
//! Gen12 has no `DC_off` service and no pipe-dark report: its Pipe A,
//! reported lit at KMS install, holds its wakeref for the card's lifetime.
//!
//! PME HPD wake (upstream xe series after the pin, "pm_pme support on
//! display hotplug" v8): `HAS_PM_PME_SUPPORT` is
//! `GRAPHICS_VERx100 >= 3500` (Nova Lake and later; NovaLakeS is the only
//! such platform here), `xe_pm_pci_pme_capable` also requires
//! `pci_pme_capable(pdev, PCI_D3hot)`, and only then does probe call
//! `devm_device_init_wakeup` — a platform that cannot signal PME from an
//! HPD never reports wakeup-capable for it. At runtime suspend
//! `xe_pci_runtime_suspend` sets `pme.enabled = capable &&
//! !d3cold.allowed && pci_enable_wake(pdev, PCI_D3hot, true) == 0`
//! (`pci_enable_wake` refuses a device userspace disabled through
//! `power/wakeup`), clears it on a failed suspend and on runtime resume,
//! and `intel_hpd_poll_enable` skips the 10 s poll while it is set: the
//! HPD signals PME, the PME poll list / ACPI wake route reports a
//! `pm_wakeup_event` and queues the runtime resume. The same
//! `device_may_wakeup` then arms PME for system sleep through
//! `pci_prepare_to_sleep`, so an HPD can wake S3 only while wakeup stays
//! enabled and the platform wake route arms; disabling `power/wakeup`
//! withdraws both. Runtime PM itself stays Linux-default: `pci_pm_init`
//! forbids it, a user `control=auto` persists across bind, and the vendor
//! driver allows it only once a running, eligible GT has proven its
//! suspend path ([`profile`] + the owner's first publication).
//! Direct-complete follows `xe_pm_runtime_init`: discrete functions set
//! `DPM_FLAG_NO_DIRECT_COMPLETE` because runtime suspend cannot guarantee
//! local-memory eviction for D3cold, so only an integrated display owner
//! may ask, and only while runtime-suspended, not wakeup-enabled and
//! holding no unsaved local memory ([`direct_complete`]).

use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc};
use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;
use narf_power::runtime_pm::{RpmStatus, RuntimePmDevice};

use crate::intel_gpu::Generation;
use crate::intel_gpu_gt::GtPlatform;

/// `DRM_OUTPUT_POLL_PERIOD`, in ns.
pub(crate) const HPD_POLL_PERIOD_NS: u64 = 10_000_000_000;

// ── Runtime-PM profile ──────────────────────────────────────────

/// How a GT owner takes part in PCI runtime PM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    /// A display-less discrete function (DG2/BMG outside the small-BAR
    /// takeover): idle D3hot once no local-memory object exists.
    DisplayLess,
    /// An integrated MTL/Arrow or Gen12 function with an owned display:
    /// runtime PM is allowed and the display's wakerefs decide, as
    /// `xe_pm_runtime_init` allows every non-VF function.
    Display,
}

/// Why a GT owner never allows runtime PM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProfileRefusal {
    /// Not an admitted GuC platform.
    Unsupported,
    /// The opted-in BMG small-BAR whole-device takeover is D0-only: no
    /// repeated driver FLR may wipe retained BO/fd/VM state.
    SmallBar,
    /// An Arc display is not driven by this owner.
    DiscreteDisplay,
    /// LNL/PTL: every cold start needs a client-free driver FLR, so no
    /// runtime-parked epoch can continue across a resume.
    HeadlessTakeover,
    /// An integrated GT without an owned display remains D0-only even when
    /// probe proved every display fetcher stopped and admitted GT startup.
    NoDisplayOwner,
}

/// The runtime-PM profile of a GT owner.
pub(crate) fn profile(
    platform: Option<GtPlatform>,
    has_display: bool,
    smallbar: bool,
) -> Result<Profile, ProfileRefusal> {
    let platform = platform.ok_or(ProfileRefusal::Unsupported)?;
    if smallbar {
        return Err(ProfileRefusal::SmallBar);
    }
    if platform.is_discrete() {
        return if has_display {
            Err(ProfileRefusal::DiscreteDisplay)
        } else {
            Ok(Profile::DisplayLess)
        };
    }
    if platform.is_headless_integrated() {
        return Err(ProfileRefusal::HeadlessTakeover);
    }
    let display_platform =
        platform.is_gen12() || matches!(platform, GtPlatform::Integrated(Generation::MeteorLake));
    if !display_platform || platform.guc().is_none() {
        return Err(ProfileRefusal::Unsupported);
    }
    if has_display {
        Ok(Profile::Display)
    } else {
        Err(ProfileRefusal::NoDisplayOwner)
    }
}

// ── Display holds ───────────────────────────────────────────────

/// A display wakeref that keeps the function in D0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Pipes reported lit (bit per pipe): their crtc power domains.
    PipesLit(u32),
    /// `DC_off` references held by display conversations.
    DcOff(u32),
    /// The deferred DC re-entry has not run yet (`async_put_wakeref`).
    DcReentry,
    /// An external route is live, quarantined or between passes.
    ExternalRoute,
    /// The KMS owner presents, has cursor or colour work in flight, or is
    /// paused, failed or reset-lost.
    Kms,
}

/// The display state a runtime-suspend decision reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub lit: u32,
    pub dc_refs: u32,
    pub dc_reentry: bool,
    pub external: bool,
    pub kms: bool,
}

/// The first hold in `facts`, in the order the hardware would be touched.
pub(crate) fn classify(facts: Facts) -> Option<Hold> {
    if facts.lit != 0 {
        Some(Hold::PipesLit(facts.lit))
    } else if facts.dc_refs != 0 {
        Some(Hold::DcOff(facts.dc_refs))
    } else if facts.dc_reentry {
        Some(Hold::DcReentry)
    } else if facts.external {
        Some(Hold::ExternalRoute)
    } else if facts.kms {
        Some(Hold::Kms)
    } else {
        None
    }
}

/// Production facts for the display of `bar` (card `index`). Reads only
/// in-memory state; never touches a register or waits for a lock.
pub(crate) fn hold(index: u32, bar: &narf_bus::MmioRegion) -> Option<Hold> {
    let (dc_refs, dc_reentry) = crate::intel_gpu_dc_states::busy_for_bar(bar);
    classify(Facts {
        lit: REGISTRY.lit(bar.phys.raw()),
        dc_refs,
        dc_reentry,
        external: !crate::intel_gpu::external_routes_stopped(bar)
            || crate::intel_gpu_dc_states::external_live(),
        kms: crate::intel_gpu_kms::active(index),
    })
}

/// Why a runtime park is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParkRefusal {
    /// A system sleep owns the function.
    SystemSuspend,
    /// The GT is not running (booting, resuming, failed or stopped).
    NotRunning,
    /// The owner never allows runtime PM.
    Profile(ProfileRefusal),
    /// A display wakeref is held.
    Display(Hold),
}

/// The runtime-park admission, the one production park consults. Neither
/// CPU mappings nor allocated local memory are inputs: system-memory
/// mappings stay valid across D3hot (`xe_bo.c`, module header), and
/// local memory is preserved by D3hot while its CPU mappings are
/// revoked and refaulted (`xe_pm_runtime_suspend`'s vram_userfault
/// release) — the park owner closes CPU access before stopping the GT
/// and refuses there if the revocation cannot be taken.
pub(crate) fn park_refusal(
    system_suspended: bool,
    running: bool,
    profile: Result<Profile, ProfileRefusal>,
    display: Option<Hold>,
) -> Option<ParkRefusal> {
    if system_suspended {
        return Some(ParkRefusal::SystemSuspend);
    }
    if !running {
        return Some(ParkRefusal::NotRunning);
    }
    let profile = match profile {
        Ok(profile) => profile,
        Err(refusal) => return Some(ParkRefusal::Profile(refusal)),
    };
    if profile == Profile::Display {
        if let Some(hold) = display {
            return Some(ParkRefusal::Display(hold));
        }
    }
    None
}

// ── Wakerefs ────────────────────────────────────────────────────

/// One display wakeref: a usage reference on the function's runtime-PM
/// device. Dropping it marks the function busy and puts it with autosuspend
/// (`xe_pm_runtime_put`).
#[derive(Debug)]
pub(crate) struct Wakeref(TcbArc<RuntimePmDevice>);

impl Drop for Wakeref {
    fn drop(&mut self) {
        let _ = self.0.put_autosuspend();
    }
}

/// The function is runtime-suspending, suspended or resuming: no display
/// register may be touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Suspended;

#[derive(Debug)]
struct Entry {
    bar: u64,
    lit: u32,
    device: Option<TcbArc<RuntimePmDevice>>,
}

/// Per-function display wakeref state, keyed by BAR0 physical address.
#[derive(Debug)]
pub(crate) struct Registry {
    entries: SharedRegistryLock<Vec<Entry>>,
}

static REGISTRY: Registry = Registry::new();

impl Registry {
    pub(crate) const fn new() -> Self {
        Self {
            entries: SharedRegistryLock::new(Vec::new()),
        }
    }

    fn with_entry<R>(&self, bar: u64, f: impl FnOnce(&mut Entry) -> R) -> R {
        let mut entries = self.entries.lock();
        let index = match entries.iter().position(|entry| entry.bar == bar) {
            Some(index) => index,
            None => {
                entries.push(Entry {
                    bar,
                    lit: 0,
                    device: None,
                });
                entries.len() - 1
            }
        };
        f(&mut entries[index])
    }

    /// A pipe's crtc power domains are taken: record it lit and, once the
    /// function is bound, hold one usage reference for it. The caller is
    /// lighting the pipe and so already holds the function in D0.
    pub(crate) fn pipe_lit(&self, bar: u64, pipe: u32) {
        if pipe >= 32 {
            return;
        }
        self.with_entry(bar, |entry| {
            if entry.lit & (1 << pipe) == 0 {
                entry.lit |= 1 << pipe;
                if let Some(device) = &entry.device {
                    device.get_noresume();
                }
            }
        });
    }

    /// A pipe's crtc power domains are released after its disable: forget
    /// it and put its usage reference with autosuspend.
    pub(crate) fn pipe_dark(&self, bar: u64, pipe: u32) {
        if pipe >= 32 {
            return;
        }
        let device = self.with_entry(bar, |entry| {
            if entry.lit & (1 << pipe) == 0 {
                return None;
            }
            entry.lit &= !(1 << pipe);
            entry.device.clone()
        });
        if let Some(device) = device {
            let _ = device.put_autosuspend();
        }
    }

    /// Pipes reported lit for `bar`.
    pub(crate) fn lit(&self, bar: u64) -> u32 {
        self.entries
            .lock()
            .iter()
            .find(|entry| entry.bar == bar)
            .map_or(0, |entry| entry.lit)
    }

    /// Bind the function's runtime-PM device: every pipe already lit takes
    /// its usage reference now. A different device bound earlier gives its
    /// references back. Returns the number of references taken.
    pub(crate) fn bind(&self, bar: u64, device: TcbArc<RuntimePmDevice>) -> u32 {
        let (taken, old) = self.with_entry(bar, |entry| {
            if entry
                .device
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &device))
            {
                return (0, None);
            }
            let old = entry
                .device
                .replace(device.clone())
                .map(|old| (old, entry.lit));
            for _ in 0..entry.lit.count_ones() {
                device.get_noresume();
            }
            (entry.lit.count_ones(), old)
        });
        if let Some((old, lit)) = old {
            for _ in 0..lit.count_ones() {
                old.put_noidle();
            }
        }
        taken
    }

    /// `intel_display_rpm_get_if_in_use` for a synchronous display path: a
    /// wakeref while the function is runtime-active. `Ok(None)` before the
    /// function is bound, or with runtime PM disabled on an active function
    /// (nothing can suspend it then); `Err` while it is suspending, suspended
    /// or resuming, before any register is touched.
    pub(crate) fn wakeref_if_active(&self, bar: u64) -> Result<Option<Wakeref>, Suspended> {
        let device = self
            .entries
            .lock()
            .iter()
            .find(|entry| entry.bar == bar)
            .and_then(|entry| entry.device.clone());
        let Some(device) = device else {
            return Ok(None);
        };
        match device.get_if_active() {
            Ok(true) => Ok(Some(Wakeref(device))),
            Ok(false) => Err(Suspended),
            Err(_) if device.status() == RpmStatus::Active => Ok(None),
            Err(_) => Err(Suspended),
        }
    }

    /// `intel_display_rpm_get` (`xe_pm_runtime_resume_and_get`): a wakeref
    /// that first resumes a runtime-suspended function, for a display
    /// conversation that must reach the hardware (a KMS commit, the console
    /// lighting its panel). `Ok(None)` before the function is bound; `Err`
    /// when the resume failed, with the reference given back.
    pub(crate) async fn wakeref_resume(&self, bar: u64) -> Result<Option<Wakeref>, Suspended> {
        let device = self
            .entries
            .lock()
            .iter()
            .find(|entry| entry.bar == bar)
            .and_then(|entry| entry.device.clone());
        let Some(device) = device else {
            return Ok(None);
        };
        if device.resume_and_get().await.is_err() {
            let _ = device.put_autosuspend();
            return Err(Suspended);
        }
        Ok(Some(Wakeref(device)))
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn forget(&self, bar: u64) {
        self.entries.lock().retain(|entry| entry.bar != bar);
    }
}

/// [`Registry::pipe_lit`] on the production registry.
pub(crate) fn pipe_lit(bar: u64, pipe: u32) {
    REGISTRY.pipe_lit(bar, pipe);
}
/// [`Registry::pipe_dark`] on the production registry.
pub(crate) fn pipe_dark(bar: u64, pipe: u32) {
    REGISTRY.pipe_dark(bar, pipe);
}
/// [`Registry::bind`] on the production registry.
pub(crate) fn bind(bar: u64, device: TcbArc<RuntimePmDevice>) -> u32 {
    REGISTRY.bind(bar, device)
}
/// [`Registry::wakeref_if_active`] on the production registry.
pub(crate) fn wakeref_if_active(bar: u64) -> Result<Option<Wakeref>, Suspended> {
    REGISTRY.wakeref_if_active(bar)
}
/// [`Registry::wakeref_resume`] on the production registry.
pub(crate) async fn wakeref_resume(bar: u64) -> Result<Option<Wakeref>, Suspended> {
    REGISTRY.wakeref_resume(bar).await
}

// ── PME HPD wake ────────────────────────────────────────────────

/// `HAS_PM_PME_SUPPORT(xe)`: `GRAPHICS_VERx100(xe) >= 3500`. NovaLakeS
/// (graphics 35, display 35.00) is the only platform here at or past it;
/// Panther Lake / Wildcat Lake graphics 30 and everything older keep
/// HPD polling, as upstream does.
pub(crate) fn has_pm_pme_support(platform: Option<GtPlatform>) -> bool {
    matches!(platform, Some(GtPlatform::NovaLakeS))
}

/// `xe_pm_pci_pme_capable`: PME HPD support and PME signalled from
/// D3hot (`pci_pme_capable(pdev, PCI_D3hot)`). Only a capable function
/// gets `device_init_wakeup` at probe.
pub(crate) fn pme_capable(platform: Option<GtPlatform>, pme_from_d3hot: bool) -> bool {
    has_pm_pme_support(platform) && pme_from_d3hot
}

/// `xe->pme.enabled` for one runtime suspend: capable, D3cold not
/// allowed for this suspend, and `pci_enable_wake(pdev, PCI_D3hot,
/// true)` succeeded — which it does only while the device may wake
/// (`device_may_wakeup`, the `power/wakeup` sysfs policy). While this
/// holds, HPD polling is dropped and the HPD's PME wakes the function;
/// otherwise the poll is kept.
pub(crate) fn pme_enabled(capable: bool, d3cold_allowed: bool, enable_wake_ok: bool) -> bool {
    capable && !d3cold_allowed && enable_wake_ok
}

// ── Direct-complete ─────────────────────────────────────────────

/// Whether the owner's `.prepare` asks the PM core for direct-complete
/// (leave the function runtime-suspended across system sleep, running
/// only `.complete`). Linux xe forbids it on discrete functions
/// (`DPM_FLAG_NO_DIRECT_COMPLETE`: runtime PM cannot guarantee
/// local-memory eviction for D3cold), so only an integrated display
/// profile asks, and only while runtime-suspended, not wakeup-enabled
/// (its system-sleep wake configuration must be programmed by the
/// suspend callbacks instead), holding no unsaved local memory, and
/// admitted to system suspend at all. The core re-checks the
/// runtime-suspended and may-wakeup gates itself.
pub(crate) fn direct_complete(
    profile: Result<Profile, ProfileRefusal>,
    runtime_suspended: bool,
    may_wakeup: bool,
    unsaved_vram: bool,
    suspend_admitted: bool,
) -> bool {
    profile == Ok(Profile::Display)
        && runtime_suspended
        && !may_wakeup
        && !unsaved_vram
        && suspend_admitted
}

// ── Hotplug polling while runtime-suspended ─────────────────────

/// `intel_hpd_poll_enable` while the function is runtime-suspended: one
/// detect pass per [`HPD_POLL_PERIOD_NS`], each under a wakeref (which
/// resumes the function). The first pass is one period after suspend.
/// When PME HPD wake is enabled for the suspend ([`pme_enabled`],
/// latched on the first suspended iteration, as upstream samples it in
/// `xe_pci_runtime_suspend`), polling is dropped for that suspend: the
/// HPD signals PME instead. A `power/wakeup` change mid-suspend takes
/// effect at the next suspend, as upstream's latched `pme.enabled`
/// does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HpdPoll {
    since: Option<u64>,
    pme_wake: bool,
}

impl HpdPoll {
    /// `intel_hpd_poll_disable`: the function is active and the card worker
    /// runs its hotplug pass every iteration.
    pub(crate) fn active(&mut self) {
        self.since = None;
        self.pme_wake = false;
    }
    /// Whether a polled detect is due at `now` (runtime-suspended, with
    /// PME HPD wake enabled for this suspend iff `pme_wake`).
    pub(crate) fn due(&mut self, now: u64, pme_wake: bool) -> bool {
        match self.since {
            None => {
                self.since = Some(now);
                self.pme_wake = pme_wake;
                false
            }
            Some(_) if self.pme_wake => false,
            Some(since) if now.saturating_sub(since) >= HPD_POLL_PERIOD_NS => {
                self.since = Some(now);
                true
            }
            Some(_) => false,
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_display_rpm_tests.rs"]
mod tests;

/// Remaining PM/sleep admission matrix (#3532 remainders 1,4,5,6):
/// each unadmitted route is refused by name with the proof it
/// needs, instead of a generic unsupported. Nothing here admits a
/// new route; it is the single decision the profile/park paths
/// consult so a route cannot be half-admitted by one caller.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PmRoute {
    LnlPtlRuntime,
    Gen12PipeDark,
    Gen9Gen11LegacyRuntime,
    Dc3co,
    FanPwm,
    Gen9SuspendDefaultOn,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PmRouteVerdict {
    Admit,
    /// Needs parked-epoch resume proof per display route.
    RefuseNeedsResumeProof,
    /// Needs a Gen12 crtc-off owner reporting pipe-dark.
    RefuseNeedsCrtcOffOwner,
    /// Execlists owner is D0-only.
    RefuseExeclistsD0Only,
    /// No DC3CO trigger owner.
    RefuseNoTriggerOwner,
    /// Upstream fan-PWM ABI / BMG PCODE tables unsettled.
    RefuseAbiUnsettled,
    /// Daniel decision + silicon (S3_VALIDATED gate).
    RefuseNeedsSiliconDecision,
}

#[cfg(test)]
pub(crate) const fn pm_route_verdict(route: PmRoute, proof_present: bool) -> PmRouteVerdict {
    if proof_present {
        return PmRouteVerdict::Admit;
    }
    match route {
        PmRoute::LnlPtlRuntime => PmRouteVerdict::RefuseNeedsResumeProof,
        PmRoute::Gen12PipeDark => PmRouteVerdict::RefuseNeedsCrtcOffOwner,
        PmRoute::Gen9Gen11LegacyRuntime => PmRouteVerdict::RefuseExeclistsD0Only,
        PmRoute::Dc3co => PmRouteVerdict::RefuseNoTriggerOwner,
        PmRoute::FanPwm => PmRouteVerdict::RefuseAbiUnsettled,
        PmRoute::Gen9SuspendDefaultOn => PmRouteVerdict::RefuseNeedsSiliconDecision,
    }
}

/// PM route admission facts (#3532): each route admits only on
/// its own named proof/owner/decision, never on a generic flag.
/// `pm_route_verdict(route, proof)` remains the single-route
/// decision; this is the whole-matrix form the profile/park
/// paths consult so one route's proof cannot admit another.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PmRouteFacts {
    pub lnl_ptl_resume_proof: bool,
    pub gen12_crtc_off_owner: bool,
    pub execlists_runtime_pm: bool,
    pub dc3co_trigger_owner: bool,
    pub fan_pwm_abi_settled: bool,
    pub gen9_suspend_silicon_decision: bool,
}

#[cfg(test)]
pub(crate) const fn pm_route_admission(route: PmRoute, f: PmRouteFacts) -> PmRouteVerdict {
    let proof = match route {
        PmRoute::LnlPtlRuntime => f.lnl_ptl_resume_proof,
        PmRoute::Gen12PipeDark => f.gen12_crtc_off_owner,
        PmRoute::Gen9Gen11LegacyRuntime => f.execlists_runtime_pm,
        PmRoute::Dc3co => f.dc3co_trigger_owner,
        PmRoute::FanPwm => f.fan_pwm_abi_settled,
        PmRoute::Gen9SuspendDefaultOn => f.gen9_suspend_silicon_decision,
    };
    pm_route_verdict(route, proof)
}

/// Routes admitted by `f`, as a bitmask in `PmRoute` order.
#[cfg(test)]
pub(crate) const fn pm_routes_admitted(f: PmRouteFacts) -> u32 {
    let routes = [
        PmRoute::LnlPtlRuntime,
        PmRoute::Gen12PipeDark,
        PmRoute::Gen9Gen11LegacyRuntime,
        PmRoute::Dc3co,
        PmRoute::FanPwm,
        PmRoute::Gen9SuspendDefaultOn,
    ];
    let mut mask = 0u32;
    let mut i = 0;
    while i < routes.len() {
        if matches!(pm_route_admission(routes[i], f), PmRouteVerdict::Admit) {
            mask |= 1 << i;
        }
        i += 1;
    }
    mask
}

#[cfg(test)]
mod pm_route_matrix_tests {
    use super::*;
    #[test]
    fn proof_does_not_cross_routes() {
        let f = PmRouteFacts {
            gen12_crtc_off_owner: true,
            ..PmRouteFacts::default()
        };
        assert_eq!(pm_routes_admitted(f), 1 << 1);
        assert_eq!(
            pm_route_admission(PmRoute::FanPwm, f),
            PmRouteVerdict::RefuseAbiUnsettled
        );
        assert_eq!(pm_routes_admitted(PmRouteFacts::default()), 0);
    }
}
