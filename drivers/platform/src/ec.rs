// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Embedded Controller (EC) driver — clean-room.
//!
//! Spec: ACPI 6.5 §12.3 (Embedded Controller Interface).
//!   <https://uefi.org/specs/ACPI/>
//! The EC is the gatekeeper for laptop-specific hardware: battery, AC,
//! thermal zones, and FN keys.
//!
//! Beyond the bare register interface, this module also owns the
//! laptop platform's **SCI dispatcher**: an SCI fires on every
//! GPE-block status bit set + every PM1 fixed-event (power button,
//! sleep button, RTC alarm). On dispatch we:
//!
//! 1. Snapshot PM1 status — emit a `PlatformEvent` for any set
//!    PWRBTN_STS / SLPBTN_STS bit, then W1C-clear it.
//! 2. Walk every GPE-block status register. For each set bit, turn
//!    the GPE off (`acpi_ev_gpe_dispatch`; the EC's stays on, its
//!    handler is a raw one), and from the drain task
//!    dispatch through `narf_aml::gpe::dispatch` — the single dispatch
//!    table (Linux `acpi_ev_gpe_dispatch`): the EC's own GPE runs its
//!    registered native handler (`EC_QUERY` drain + `<EC>._Qxx`,
//!    installed by `init_sci`), any other GPE runs its
//!    `\_GPE._Lxx` / `\_GPE._Exx` method per ACPI §5.6.4, and a GPE
//!    nothing claims falls through to the implicit-notify /
//!    `UnclaimedGpe` path. A registered native handler runs instead
//!    of the AML method, never both.
//!    - The status of an edge GPE (`_Exx`) is cleared before the
//!      method, that of a level GPE after it; then the GPE is turned
//!      on again (`acpi_ev_finish_gpe`). One that nothing serves
//!      stays off.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/ec.c::ec_install_handlers and
//! drivers/acpi/acpica/evregion.c::acpi_ev_execute_reg_methods for installing
//! the EC backend before scoped _REG connection. GPE dispatch follows
//! drivers/acpi/acpica/evgpe.c::acpi_ev_gpe_dispatch (v7.4-rc5,
//! fe6ff8d5d675c01793b9f051d16055dd4aa75244): one dispatch table,
//! handler instead of method. Independently implemented Rust;
//! this reference does not claim full ACPICA handler coverage.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use narf_aml::ec::{CMD_QR_EC, CMD_RD_EC, CMD_WR_EC};
use narf_aml::ec_transaction::{self, transaction, EcPorts};
use narf_drivers::{Driver, DriverEnv, DriverFuture};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Debug)]
pub enum DriverError {
    Timeout,
}

// ── Standard EC Ports (ACPI §12.3) ──────────────────────────────────
pub const EC_DATA_PORT: u16 = 0x62;
pub const EC_COMMAND_PORT: u16 = 0x66;
pub const EC_STATUS_PORT: u16 = 0x66;

// ── Status Bits ─────────────────────────────────────────────────────
const EC_STS_SCI: u8 = 1 << 5; // SCI event pending

#[derive(Debug)]
pub struct AcpiEc {
    control_port: u16,
    data_port: u16,
}

/// The driver's commands are `narf_aml::ec_transaction`'s, as those of the AML
/// field accesses are: under the one EC mutex (issue #913), which is held and
/// waited for with interrupts enabled and without `GLOBAL_EC`.
///
/// **Task-context only.** No IRQ handler may enter an EC
/// transaction: `dispatch_sci` (the SCI ISR) only records pending
/// bits and wakes `sci_drain_task`, which runs the actual EC
/// queries. An IRQ-context caller waiting for the gate the
/// interrupted task holds would deadlock a single CPU — keep
/// deferring, as `dispatch_sci` does.
impl AcpiEc {
    pub const fn new(control_port: u16, data_port: u16) -> Self {
        Self {
            control_port,
            data_port,
        }
    }

    fn ports(&self) -> EcPorts {
        EcPorts {
            data: self.data_port,
            cmd: self.control_port,
        }
    }

    /// `ec_read`.
    pub fn read_byte(&self, addr: u8) -> Result<u8, DriverError> {
        transaction(self.ports(), CMD_RD_EC, &[addr], true).map_err(|_| DriverError::Timeout)
    }

    /// `ec_write`.
    pub fn write_byte(&self, addr: u8, val: u8) -> Result<(), DriverError> {
        transaction(self.ports(), CMD_WR_EC, &[addr, val], false)
            .map(|_| ())
            .map_err(|_| DriverError::Timeout)
    }
}

impl Driver for AcpiEc {
    fn start<'a>(&'a mut self, _env: DriverEnv<'a>) -> DriverFuture<'a> {
        Box::pin(async move {
            // In a real system, we'd check ECDT or AML here.
            // For now, we just expose the primitives.
        })
    }

    fn quiesce<'a>(&'a mut self) -> DriverFuture<'a> {
        Box::pin(async move {})
    }
}

static GLOBAL_EC: IrqSafeSpinLock<Option<AcpiEc>> = IrqSafeSpinLock::new(None);

pub fn init() {
    // Install-once: `probed_ec` hands out `&'static AcpiEc` references
    // that outlive the `GLOBAL_EC` lock, which is only sound because
    // the slot is written exactly once. A second init must not replace
    // (or even rewrite identically) the installed EC while a reference
    // is live — refuse it here the way `e1000::probe`/virtio-blk's
    // `probe` refuse a re-probe.
    if GLOBAL_EC.lock().is_some() {
        return;
    }
    // Preference order:
    //   1. ECDT (fastest, ACPI 6.5 §5.2.15 — guaranteed before namespace).
    //   2. PNP0C09 _CRS (decoded into oregion::EC_PORTS at parse_namespace
    //      time) plus the device's _GPE for the GPE bit.
    //   3. Standard 0x66/0x62 ports with no GPE (last-ditch, IBM PC AT
    //      convention; many laptops break this).
    let mut real = true;
    // `_GLK` is evaluated for the namespace EC only (`ec_parse_device`);
    // Linux keeps an ECDT boot EC's `global_lock` at 0 even when the
    // namespace device it matches says otherwise.
    let mut global_lock = false;
    let (ctrl, data, gpe) = if let Some(info) = narf_acpi::ecdt_info() {
        (
            info.control_addr as u16,
            info.data_addr as u16,
            Some(info.gpe_bit as u32),
        )
    } else if let Some(device) = narf_aml::find_device_by_hid("PNP0C09") {
        let (data_port, cmd_port) = match narf_aml::oregion::ec_ports() {
            Some(p) => p,
            None => (EC_DATA_PORT, EC_COMMAND_PORT),
        };
        let gpe_bit = read_ec_gpe(&device.path);
        global_lock = read_ec_integer(&device.path, "_GLK").is_some_and(|v| v != 0);
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-ec: found {} via AML (data={:#x} cmd={:#x} gpe={:?})",
            device.path,
            data_port,
            cmd_port,
            gpe_bit,
        );
        (cmd_port, data_port, gpe_bit)
    } else {
        real = false;
        (EC_COMMAND_PORT, EC_DATA_PORT, None)
    };
    if real {
        // `acpi_ec_probe`: as in Linux an EC works without them, and the bus
        // prints who has a port. AML and the driver share the EC.
        for (port, name) in [(data, "EC data"), (ctrl, "EC cmd")] {
            if let Ok(claim) = narf_bus::claim_ports(port, 1, name) {
                claim.keep();
            }
        }
    }
    *GLOBAL_EC.lock() = Some(AcpiEc::new(ctrl, data));
    // "Use the global lock for all EC transactions?" — the driver's and
    // the AML EmbeddedControl handler's alike (one shared gate).
    narf_aml::oregion::set_ec_global_lock(global_lock);
    // `acpi_ec_sys_init`: `ec/ec0` for a real EC (`first_ec`) only.
    if real {
        *DEBUGFS_GPE.lock() = Some((gpe, global_lock));
        debugfs::register(gpe, global_lock);
    }

    // acpi_ev_create_gpe_info_blocks: every GPE is off until something
    // enables it, whatever the firmware left on.
    narf_acpi::gpe_wake::disable_all_gpes();
    if let Some(g) = gpe {
        narf_acpi::enable_gpe(g);
        let _ = writeln!(narf_console::Writer, "  acpi-ec: enabled GPE {}", g);
    }
    init_sci(gpe.map(|g| g as u8));
    connect_ec_regions(data, ctrl);
    // acpi_ec_enable_event: until here the EC was only given commands.
    if gpe.is_some() {
        ec_transaction::connect_events(EcPorts { data, cmd: ctrl }, gpe, submit_ec_event);
    }
}

/// The GPE and `global_lock` of the real EC [`init`] found
/// (`first_ec->gpe`, `first_ec->global_lock`), for debugfs.
static DEBUGFS_GPE: IrqSafeSpinLock<Option<(Option<u32>, bool)>> = IrqSafeSpinLock::new(None);

/// Recreate `/sys/kernel/debug/ec` for the EC [`init`] found, after a test
/// replaced it.
#[cfg(feature = "kernel-test")]
fn reregister_debugfs() {
    let found = *DEBUGFS_GPE.lock();
    if let Some((gpe, global_lock)) = found {
        debugfs::register(gpe, global_lock);
    }
}

#[path = "ec_debugfs.rs"]
mod debugfs;

/// Scopes owning real EC regions under one controller, never unrelated AML
/// initializers or another controller's regions. The controller's own _REG
/// is also admitted (ACPICA's orphan _REG handling).
fn ec_reg_scopes(
    ec_path: &str,
    regions: &[narf_aml::oregion::OpRegionInfo],
) -> Vec<alloc::string::String> {
    let mut scopes = alloc::vec![alloc::string::String::from(ec_path)];
    let prefix = format!("{ec_path}.");
    for region in regions {
        if region.space != narf_aml::oregion::RegionSpace::EmbeddedCtl
            || !region.path.starts_with(&prefix)
        {
            continue;
        }
        if let Some((scope, _)) = region.path.rsplit_once('.') {
            if !scopes.iter().any(|saved| saved == scope) {
                scopes.push(scope.into());
            }
        }
    }
    scopes
}

fn connect_ec_regions(data: u16, ctrl: u16) {
    if narf_aml::oregion::ec_ports().is_some_and(|ports| ports != (data, ctrl)) {
        return;
    }
    let mut regions = Vec::new();
    narf_aml::oregion::for_each_region(|region| regions.push(region.clone()));
    for device in narf_aml::find_all_devices_by_hid("PNP0C09") {
        if !matches!(narf_aml::device_status(&device.path), Ok(status) if status & 1 != 0) {
            continue;
        }
        // The backend is global today. Do not announce another EC's region
        // handler unless its decoded ports are actually the installed pair.
        let Ok(resources) = narf_aml::prt_crs::evaluate_crs_for(&device.path) else {
            continue;
        };
        if narf_aml::ec::decode_ports_from_crs(&resources) != Some((data, ctrl)) {
            continue;
        }
        // Confirm the exact namespace controller ports even on the ECDT
        // path. Never install an AML backend from a guessed legacy pair or
        // an ECDT address whose address space the current ECDT view omits.
        narf_aml::oregion::set_ec_ports(data, ctrl);
        for scope in ec_reg_scopes(&device.path, &regions) {
            let method = format!("{scope}._REG");
            let Some(node) = narf_aml::find_node(&method) else {
                continue;
            };
            if node.kind != narf_aml::NodeKind::Method || node.method_flags & 7 != 2 {
                continue;
            }
            // Linux ec_install_handlers installs the address-space handler
            // first, then acpi_execute_reg_methods(..., EC). init is install-
            // once, so each admitted scope receives one bounded attempt.
            let result = narf_aml::eval::evaluate_method_completion(
                &method,
                &[narf_aml::Value::Integer(3), narf_aml::Value::Integer(1)],
            );
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-ec: {} connect={:?}",
                method,
                result.map(|_| ())
            );
        }
    }
}

/// ACPI 6.5 §12.11: every EC declares `_GPE` either as `Name(_GPE,
/// Integer)` or `Method(_GPE, 0)`. Return the integer GPE bit
/// number when present.
fn read_ec_gpe(ec_path: &str) -> Option<u32> {
    read_ec_integer(ec_path, "_GPE").map(|v| v as u32)
}

/// `acpi_evaluate_integer(handle, name, ..)` for an EC object declared as
/// an Integer `Name` or a `Method` (`_GPE`, `_GLK`).
fn read_ec_integer(ec_path: &str, name: &str) -> Option<u64> {
    let path = alloc::format!("{}.{}", ec_path, name);
    let node = narf_aml::find_node(&path)?;
    match node.kind {
        narf_aml::NodeKind::Method => narf_aml::eval::evaluate_method(&path, &[])
            .ok()
            .map(|v| v.as_integer()),
        narf_aml::NodeKind::Name => match node.value {
            Some(narf_aml::NameValue::Integer(v)) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

/// The installed EC, or `None` before [`init`].
///
/// `GLOBAL_EC` is taken only long enough to read the installed EC's
/// address, then released — so an EC transaction (up to 2.5 seconds
/// with an EC that does not answer) runs with interrupts enabled
/// instead of masking them for the whole wait.
/// Serialisation of the port protocol is the shared gate in
/// `narf_aml::oregion` (issue #913), acquired inside each
/// transaction method.
///
/// # Why the reference stays valid
///
/// The `Option` is written exactly once: [`init`] returns early when an
/// EC is already installed, and nothing ever stores `None` back. The
/// `AcpiEc` therefore is never moved, replaced or dropped after its
/// single install, so a shared reference to it stays valid for the rest
/// of the boot. `smoke_acpi_ec_address_is_stable` pins that invariant,
/// because it is the kind of assumption a later "re-init on resume"
/// change would silently invalidate.
pub fn probed_ec() -> Option<&'static AcpiEc> {
    let ptr: *const AcpiEc = {
        let g = GLOBAL_EC.lock();
        match g.as_ref() {
            Some(ec) => ec as *const AcpiEc,
            None => return None,
        }
    };
    // SAFETY: install-once, never-moved, never-dropped — see above.
    Some(unsafe { &*ptr })
}

/// Run `f` against the installed EC WITHOUT holding `GLOBAL_EC` for the
/// duration — see [`probed_ec`]. `f` may run a full EC transaction;
/// interrupts keep their caller-supplied state throughout.
pub fn with_ec<R>(f: impl FnOnce(&AcpiEc) -> R) -> Option<R> {
    probed_ec().map(f)
}

/// The installed EC's address, or `None` before [`init`]. Test hook for
/// the install-once invariant `probed_ec` relies on.
#[doc(hidden)]
pub fn dbg_ec_addr() -> Option<usize> {
    GLOBAL_EC
        .lock()
        .as_ref()
        .map(|ec| ec as *const AcpiEc as usize)
}

// ── Platform SCI events ─────────────────────────────────────────────

/// A PM1-class fixed-event the SCI dispatcher saw fire. Subscribers
/// (lid driver, button driver, idle governor) install callbacks via
/// `subscribe_platform_event`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PlatformEvent {
    PowerButton,
    SleepButton,
    /// A GPE bit fired with no matching `_Lxx`/`_Exx` method — useful
    /// for diagnostics on hardware whose AML names this kernel hasn't
    /// learned yet.
    UnclaimedGpe(u32),
    /// EC query response: `_Qxx` was invoked. Carries the query byte.
    EcQuery(u8),
}

type PlatformSubscriber = Box<dyn Fn(PlatformEvent) + Send + Sync + 'static>;

static SUBSCRIBERS: IrqSafeSpinLock<Vec<PlatformSubscriber>> = IrqSafeSpinLock::new(Vec::new());

/// SCI dispatch counters. Useful for tests + diagnostics.
static SCI_FIRES: AtomicU64 = AtomicU64::new(0);
static EC_QUERIES: AtomicU64 = AtomicU64::new(0);
/// Drain passes that stopped while the EC still reported `SCI_EVT`
/// and were re-armed for another pass.
static EC_DRAIN_REARMS: AtomicU64 = AtomicU64::new(0);
/// `EC_QUERY` transactions that timed out (IBF/OBF never settled).
static EC_QUERY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
/// Drain passes the storm guard gave up on with `SCI_EVT` still set:
/// events the EC had queued that this pass could not fetch.
static EC_EVENTS_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Times the periodic resync found `SCI_EVT` set with no drain queued
/// and queued one.
static EC_RESYNCS: AtomicU64 = AtomicU64::new(0);
/// Consecutive drain passes that ended with `SCI_EVT` still set but
/// fetched no event (query timeout or query byte 0). Reset by any pass
/// that makes progress or finds `SCI_EVT` clear.
static EC_STALLED_PASSES: AtomicU32 = AtomicU32::new(0);

/// Events processed per drain pass before yielding back to the
/// executor. Whenever a pass stops — at this bound, on query byte 0 or
/// on a timeout — `SCI_EVT` is re-checked and the pass re-armed if
/// events remain, rather than relying on another SCI.
const EC_EVENTS_PER_PASS: usize = 16;

/// Consecutive no-progress re-arms allowed before the storm guard stops
/// re-arming and leaves the EC to the slow periodic resync. Same value
/// as Linux's `ec_storm_threshold` (drivers/acpi/ec.c). That one counts
/// interrupts and is `narf_aml::ec_transaction`'s; this one bounds what an
/// EC costs that answers no query and keeps `SCI_EVT` set. LINUX-GAP: Linux
/// asks such an EC for ever.
const EC_STORM_THRESHOLD: u32 = 8;

/// Period of the `SCI_EVT` resync poll: an event whose SCI was lost
/// (the GPE latch was W1C-cleared, or the storm guard gave up) is
/// picked up within this long.
const EC_RESYNC_MS: u64 = 1000;

/// While the storm guard is tripped the resync re-arms only every this
/// many periods, so a wedged EC costs one bounded query pass per
/// `EC_RESYNC_MS * EC_STORM_RESYNC_PERIODS`, not one per second.
const EC_STORM_RESYNC_PERIODS: u32 = 16;

/// Times a drain pass stopped with events still pending and was
/// re-armed (diagnostics).
pub fn ec_drain_rearms() -> u64 {
    EC_DRAIN_REARMS.load(Ordering::Acquire)
}

/// Drain passes the storm guard abandoned with `SCI_EVT` still set
/// (diagnostics). Each one left at least one queued EC event unfetched
/// until the periodic resync retries it.
pub fn ec_events_dropped() -> u64 {
    EC_EVENTS_DROPPED.load(Ordering::Acquire)
}

/// Drains the periodic `SCI_EVT` resync queued (diagnostics).
pub fn ec_resyncs() -> u64 {
    EC_RESYNCS.load(Ordering::Acquire)
}

/// `EC_QUERY` timeouts seen so far (diagnostics). A timeout means an
/// event may have been lost; Linux logs these and keeps polling
/// (drivers/acpi/ec.c).
pub fn ec_query_timeouts() -> u64 {
    EC_QUERY_TIMEOUTS.load(Ordering::Acquire)
}

// ── Deferred SCI dispatch ───────────────────────────────────────────
//
// `dispatch_sci` runs from IRQ context (IF=0, in_irq_depth=1). Every
// path below it — `gpe_block_status` (Vec alloc), `handle_gpe`
// (gpe::dispatch + AML evaluate_method alloc), `handle_ec_gpe`
// (find_device_by_hid + format! allocs), `notify` (subscriber
// closures that call writeln!/power_off) — allocates from the
// sleepable heap and panics under `AllocContext::Sleepable`'s
// debug assertion.
//
// Fix: the ISR records WHICH PM1 bits and GPE bits fired (bitmasks),
// clears the PM1 latches and turns the GPEs off so the level-triggered
// line deasserts, and wakes `sci_drain_task`. The drain task runs from
// the async executor (non-IRQ context) where sleepable alloc is
// allowed.

/// Pending PM1 fixed-event bits (same bit positions as PM1_STS).
/// Written from ISR; drained by `sci_drain_task`.
static PENDING_PM1: AtomicU64 = AtomicU64::new(0);

/// Pending GPE bits, two 64-bit words = GPEs 0..127.
/// Written from ISR; drained by `sci_drain_task`.
static PENDING_GPES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Set by [`gpes_changed`]: a table load may have added GPE methods, so the
/// drain task is to enable them.
static UPDATE_GPES: AtomicBool = AtomicBool::new(false);

/// The EC's GPE, from [`init_sci`]; `u32::MAX` without one.
static EC_GPE: AtomicU32 = AtomicU32::new(u32::MAX);

/// Waker for `sci_drain_task`. Written from task context (poll);
/// read + cloned from ISR (wake_by_ref — atomic increment only,
/// no alloc).
static SCI_DRAIN_WAKER: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);

/// Install a platform-event subscriber. Callbacks fire from the
/// `sci_drain_task` path (non-IRQ) — may allocate, may wake further
/// tasks. Keep them bounded.
pub fn subscribe_platform_event<F>(cb: F)
where
    F: Fn(PlatformEvent) + Send + Sync + 'static,
{
    SUBSCRIBERS.lock().push(Box::new(cb));
}

fn notify(event: PlatformEvent) {
    // Every SCI-funneled event is a wake source for a parked
    // s2idle CPU (the SCI is the one vector the park leaves
    // unmasked — see `narf_power::s2idle::wake_irq_allowlist`), so
    // latch it here, at the funnel, before fanning out. Latching
    // first means a more specific subscriber-side latch (the lid
    // driver, the button drivers) runs afterwards and wins
    // `last_wake_source`. The latch is two atomic stores — safe in
    // every context `notify` runs in.
    let source = match event {
        PlatformEvent::PowerButton => narf_power::s2idle::WakeSource::PowerButton,
        PlatformEvent::SleepButton => narf_power::s2idle::WakeSource::SleepButton,
        PlatformEvent::EcQuery(_) => narf_power::s2idle::WakeSource::EmbeddedController,
        PlatformEvent::UnclaimedGpe(_) => narf_power::s2idle::WakeSource::Other,
    };
    narf_power::s2idle::note_wake_event(source);
    // Fixed-event subscribers (the KABI button leaf): forward the
    // drained PWRBTN/SLPBTN bit to the acpi/events registry, the
    // same funnel the builtin subscribers below observe. Task
    // context (SCI drain), so module handlers run through their
    // call gate, never from IRQ.
    match event {
        PlatformEvent::PowerButton => {
            narf_acpi::events::dispatch_fixed_event(narf_acpi::events::ACPI_EVENT_POWER_BUTTON)
        }
        PlatformEvent::SleepButton => {
            narf_acpi::events::dispatch_fixed_event(narf_acpi::events::ACPI_EVENT_SLEEP_BUTTON)
        }
        _ => {}
    }
    let subs = SUBSCRIBERS.lock();
    for s in subs.iter() {
        s(event);
    }
}

/// Number of SCIs the dispatcher has serviced.
pub fn sci_fire_count() -> u64 {
    SCI_FIRES.load(Ordering::Acquire)
}

/// Number of EC `_Qxx` queries the dispatcher has issued.
pub fn ec_query_count() -> u64 {
    EC_QUERIES.load(Ordering::Acquire)
}

// ── ISR-safe PM1 / GPE recording ───────────────────────────────────
//
// These run from dispatch_sci which is a real hardware ISR. They
// MUST NOT allocate (slab::alloc panics when in_irq > 0 in debug
// builds). Instead they clear the latch or turn the event off (so the
// level-triggered SCI line deasserts) and record which events fired
// in the PENDING_* atomics for sci_drain_task to process.

/// The fixed-event pass (`narf_acpi::events::fixed_event_detect_irq`):
/// each fired event is counted and its status W1C-cleared so the
/// level-triggered line deasserts before the ISR exits; the power / sleep
/// button bits are recorded for the drain task. The RTC's handler runs here, as
/// in Linux: its alarm may have to end a suspend-to-idle, where the waiting CPU
/// runs no task. Returns whether an event with a handler fired.
#[cfg(target_arch = "x86_64")]
fn record_pm1_irq() -> bool {
    let pass = narf_acpi::events::fixed_event_detect_irq();
    if pass.notify & narf_acpi::PM1_STS_RTC != 0 {
        crate::rtc_cmos::rtc_handler();
    }
    let deferred = pass.notify & !narf_acpi::PM1_STS_RTC;
    if deferred != 0 {
        // Record for the drain task — OR so concurrent SCIs
        // accumulate without a drain race.
        PENDING_PM1.fetch_or(u64::from(deferred), Ordering::Release);
    }
    pass.handled
}

#[cfg(not(target_arch = "x86_64"))]
fn record_pm1_irq() -> bool {
    false
}

/// Record the block's latched GPEs and turn them off until the drain task has
/// served them; returns whether one of them can have raised the interrupt
/// (`acpi_ev_gpe_detect`'s `ACPI_INTERRUPT_HANDLED`).
#[cfg(target_arch = "x86_64")]
fn record_gpe_bits_irq(block: narf_acpi::GpeBlockInfo) -> bool {
    use narf_acpi::gpe_wake::begin_dispatch_irq;

    let mut handled = false;
    // Read status registers inline — gpe_block_status_irq uses a
    // stack buffer, no heap allocation.
    let (buf, count) = narf_acpi::gpe_block_status_irq(block);
    for (byte_idx, &byte) in buf[..count].iter().enumerate() {
        if byte == 0 {
            continue;
        }
        for bit in 0..8u32 {
            if byte & (1 << bit) == 0 {
                continue;
            }
            let gpe_num = block.base_gsi + (byte_idx as u32 * 8) + bit;
            let kind = narf_aml::gpe::dispatch_kind(gpe_num);
            if !begin_dispatch_irq(block, gpe_num, kind) {
                continue;
            }
            handled = true;
            // A parked executor cannot run deferred AML/notify. The real
            // platform wake lease's atomic observer must latch here, while
            // SCI is still deliverable through the s2idle IRQ allowlist.
            narf_power::pci_wake::note_gpe_irq(gpe_num);
            // Record for the drain task (GPEs 0..127 only;
            // higher numbers are exotic and unsupported here).
            if gpe_num >= 128 {
                continue;
            }
            // gpe_count, from acpi_ev_gpe_dispatch.
            narf_acpi::events::gpe_count(gpe_num);
            if EC_GPE.load(Ordering::Acquire) == gpe_num {
                // acpi_ec_gpe_handler. The EC raises its GPE for each byte of
                // a command as well; only its events are work for the drain
                // task, and `submit_ec_event` queues them.
                ec_transaction::interrupt();
                continue;
            }
            let word = (gpe_num / 64) as usize;
            PENDING_GPES[word].fetch_or(1 << (gpe_num % 64), Ordering::Release);
        }
    }
    handled
}

#[cfg(not(target_arch = "x86_64"))]
fn record_gpe_bits_irq(_block: narf_acpi::GpeBlockInfo) -> bool {
    false
}

// ── Non-IRQ (task-context) PM1 / GPE handling ──────────────────────
//
// These mirror the old dispatch_pm1 / dispatch_gpe_block logic but
// run from sci_drain_task (non-IRQ context, sleepable alloc OK).

#[cfg(target_arch = "x86_64")]
fn drain_pm1_task(bits: u64) {
    if bits & (narf_acpi::PM1_STS_PWRBTN as u64) != 0 {
        notify(PlatformEvent::PowerButton);
    }
    if bits & (narf_acpi::PM1_STS_SLPBTN as u64) != 0 {
        notify(PlatformEvent::SleepButton);
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn drain_pm1_task(_bits: u64) {}

/// Async task: dequeue pending PM1 + GPE events and process them
/// from non-IRQ context where sleepable allocation is allowed.
/// Spawned once by `init_sci`; runs indefinitely.
async fn sci_drain_task() {
    loop {
        // Park the task until the SCI ISR (or __test_dispatch_*)
        // records pending events and wakes us.
        core::future::poll_fn(|cx| {
            // Register our waker so the ISR can wake us. Replace
            // any stale waker from a previous poll round.
            *SCI_DRAIN_WAKER.lock() = Some(cx.waker().clone());
            // If work is already pending (e.g. ISR fired before we
            // registered the waker), resolve immediately.
            if PENDING_PM1.load(Ordering::Acquire) != 0
                || PENDING_GPES[0].load(Ordering::Acquire) != 0
                || PENDING_GPES[1].load(Ordering::Acquire) != 0
                || UPDATE_GPES.load(Ordering::Acquire)
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;

        if UPDATE_GPES.swap(false, Ordering::AcqRel) {
            update_all_gpes();
        }

        // Drain PM1 fixed events.
        let pm1 = PENDING_PM1.swap(0, Ordering::AcqRel);
        if pm1 != 0 {
            drain_pm1_task(pm1);
        }

        // Drain GPE bits.
        for (word, gpe) in PENDING_GPES.iter().enumerate() {
            let bits = gpe.swap(0, Ordering::AcqRel);
            for bit in 0..64u32 {
                if bits & (1 << bit) != 0 {
                    serve_gpe(word as u32 * 64 + bit);
                }
            }
        }
    }
}

/// `acpi_ev_asynch_execute_gpe_method`: run what the GPE is for, then turn it
/// on again. Notify handlers run inside the method's evaluation, so they are
/// done as well.
fn serve_gpe(gpe_num: u32) {
    let claimed = handle_gpe(gpe_num);
    if narf_acpi::gpe_wake::finish_dispatch(gpe_num, claimed) {
        let _ = writeln!(
            narf_console::Writer,
            "acpi: no handler or method for GPE {gpe_num:02X}, disabling event"
        );
    }
}

/// Dispatch one GPE. Returns whether it has a handler, a method or a notify
/// list, also when its method failed.
fn handle_gpe(gpe_num: u32) -> bool {
    // Route every GPE through the single dispatch table
    // (`narf_aml::gpe`, populated at boot by `install_aml_handlers`
    // and by `init_sci` for the EC's own bit) — Linux
    // `acpi_ev_gpe_dispatch` (drivers/acpi/acpica/evgpe.c, v7.4-rc5):
    // a registered handler runs instead of the `_Lxx`/`_Exx` method,
    // never both. `dispatch` returns `false` when nothing claimed
    // the GPE, and only then do we fall through below.
    if narf_aml::gpe::dispatch(gpe_num) {
        return true;
    }
    // No handler or method: ACPICA's implicit notify (Notify(dev, 2)
    // to the devices whose _PRW names this GPE) claims it; otherwise
    // it is unclaimed.
    if narf_power::acpi_device_pm::acpi_ev_implicit_notify(gpe_num) {
        return true;
    }
    notify(PlatformEvent::UnclaimedGpe(gpe_num));
    narf_aml::gpe::has_handler(gpe_num)
}

fn handle_ec_gpe(gpe_num: u32) {
    // Drain every queued event — EC firmware can stack a burst of
    // them between SCI deliveries (e.g. user mashes Fn-volume): one
    // query for the event that was submitted, then one more as long as
    // the EC says it has another (`acpi_ec_event_handler`). Each pass is
    // bounded at `EC_EVENTS_PER_PASS`. Whenever a pass stops — at the
    // bound, on query byte 0 or on a timeout — `SCI_EVT` is re-checked
    // and the pass re-armed while events remain. See
    // `resync_after_pass` for the storm guard.
    //
    // Runs from `sci_drain_task` (task context, never the SCI ISR), so
    // it is safe — and the point of `probed_ec` — that the waits inside
    // `query` happen with interrupts enabled and no `GLOBAL_EC` lock
    // held.
    let Some(ec) = probed_ec() else { return };
    let ec_node = narf_aml::find_device_by_hid("PNP0C09");
    let mut processed = 0;
    while processed < EC_EVENTS_PER_PASS {
        let query = match ec.query() {
            Some(q) if q != 0 => q,
            Some(_) => break,
            None => {
                EC_QUERY_TIMEOUTS.fetch_add(1, Ordering::Release);
                break;
            }
        };
        processed += 1;
        EC_QUERIES.fetch_add(1, Ordering::Release);
        notify(PlatformEvent::EcQuery(query));

        // Run the kernel-side handler (input-ring bridge etc.)
        // first, then the AML `_Qxx` method. Order matters: the
        // AML method may issue further EC reads, so the Rust
        // bridge's per-event push happens against the published
        // EC state at SCI time.
        if let Some(h) = narf_aml::ec_events::lookup_qxx_handler(query) {
            h(query);
        }

        if let Some(ref node) = ec_node {
            let path = format!("{}._Q{:02X}", node.path, query);
            let _ = narf_aml::eval::evaluate_method(&path, &[]);
        }
        if !ec.sci_pending() {
            break;
        }
    }
    resync_after_pass(gpe_num, processed);
}

/// What to do once a drain pass has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PassVerdict {
    /// `SCI_EVT` is clear: nothing left queued.
    Idle,
    /// Events remain: queue another pass now.
    Rearm,
    /// Events remain but the last `EC_STORM_THRESHOLD` re-arms fetched
    /// nothing: stop re-arming, count the drop, and leave the EC to the
    /// periodic resync.
    Drop,
}

/// The storm guard. `stalled` is the count of consecutive no-progress
/// passes so far, `processed` the events this pass fetched, `sci_evt`
/// the EC's `SCI_EVT` after the pass. Returns the new `stalled` count
/// and the verdict. A pass that fetched events always re-arms while
/// `SCI_EVT` is set (Linux keeps processing while events remain); only
/// passes that fetch nothing — a timing-out or wedged EC whose
/// `SCI_EVT` never clears — are bounded, so they cannot spin the drain
/// task forever.
fn pass_verdict(stalled: u32, processed: usize, sci_evt: bool) -> (u32, PassVerdict) {
    if !sci_evt {
        return (0, PassVerdict::Idle);
    }
    if processed > 0 {
        return (0, PassVerdict::Rearm);
    }
    let stalled = stalled.saturating_add(1);
    if stalled <= EC_STORM_THRESHOLD {
        (stalled, PassVerdict::Rearm)
    } else {
        (stalled, PassVerdict::Drop)
    }
}

/// After a drain pass: re-check the EC's `SCI_EVT` and, if events are
/// still queued, mark the EC's GPE pending again so the drain task runs
/// another pass — subject to the storm guard ([`pass_verdict`]).
fn resync_after_pass(gpe_num: u32, processed: usize) {
    let Some(ec) = probed_ec() else { return };
    let sci_evt = ec.sci_pending();
    let (stalled, verdict) = pass_verdict(
        EC_STALLED_PASSES.load(Ordering::Acquire),
        processed,
        sci_evt,
    );
    EC_STALLED_PASSES.store(stalled, Ordering::Release);
    match verdict {
        // The EC's GPE is on again from here (`acpi_ec_close_event`).
        PassVerdict::Idle => ec_transaction::close_event(),
        PassVerdict::Rearm => {
            EC_DRAIN_REARMS.fetch_add(1, Ordering::Release);
            queue_ec_gpe(gpe_num);
        }
        // The EC's GPE stays off: `ec_resync_task` asks from now on.
        PassVerdict::Drop => {
            EC_EVENTS_DROPPED.fetch_add(1, Ordering::Release);
        }
    }
}

/// `acpi_ec_submit_event`'s work item: the EC has events. Called by
/// `narf_aml::ec_transaction` with the EC's GPE turned off, also from an
/// interrupt. While the storm guard is tripped the periodic resync decides.
fn submit_ec_event() {
    if EC_STALLED_PASSES.load(Ordering::Acquire) <= EC_STORM_THRESHOLD {
        queue_ec_gpe(EC_GPE.load(Ordering::Acquire));
    }
}

/// Mark `gpe_num` pending for `sci_drain_task` and wake it, as the SCI
/// ISR would.
fn queue_ec_gpe(gpe_num: u32) {
    if gpe_num >= 128 {
        return;
    }
    PENDING_GPES[(gpe_num / 64) as usize].fetch_or(1 << (gpe_num % 64), Ordering::Release);
    wake_drain_task();
}

/// Wake `sci_drain_task`. `clone()` only counts a reference and
/// `wake_by_ref` is an atomic store, so an interrupt may call this.
fn wake_drain_task() {
    let waker = SCI_DRAIN_WAKER.lock().clone();
    if let Some(waker) = waker {
        waker.wake_by_ref();
    }
}

/// Enable the GPEs that have a method (`acpi_update_all_gpes`), then look
/// once for events that were latched while they were off
/// (`acpi_ev_gpe_detect`): an edge source does not raise its interrupt a
/// second time.
fn update_all_gpes() {
    let enabled = narf_aml::gpe::update_all_gpes();
    if enabled == 0 {
        return;
    }
    let _ = writeln!(narf_console::Writer, "  acpi-ec: enabled {enabled} GPEs");
    narf_lib::sync::without_interrupts(|| {
        for block in [narf_acpi::gpe0_block(), narf_acpi::gpe1_block()]
            .into_iter()
            .flatten()
        {
            record_gpe_bits_irq(block);
        }
    });
    wake_drain_task();
}

/// `narf_aml::gpe`'s table-load hook. It runs inside an evaluation, so the
/// drain task does the work.
fn gpes_changed() {
    UPDATE_GPES.store(true, Ordering::Release);
    wake_drain_task();
}

/// The end of `acpi_scan_init`: enable every GPE that has a method and wakes
/// nothing, now that its method can run and the devices it notifies are bound;
/// the button drivers' wake GPEs with a method too. Tables loaded later get
/// the same.
pub fn enable_gpes() {
    update_all_gpes();
    // PNP0C0C, PNP0C0D and PNP0C0E are the ids of `button.c`.
    for hid in ["PNP0C0C", "PNP0C0D", "PNP0C0E"] {
        for device in narf_aml::find_all_devices_by_hid(hid) {
            narf_aml::gpe::enable_button_gpe(&device.path);
        }
    }
    narf_aml::gpe::set_load_hook(gpes_changed);
}

/// True when `gpe_num` is already queued for `sci_drain_task`.
fn ec_gpe_queued(gpe_num: u32) -> bool {
    gpe_num < 128
        && PENDING_GPES[(gpe_num / 64) as usize].load(Ordering::Acquire) & (1 << (gpe_num % 64))
            != 0
}

/// Whether resync period number `period` should look at `SCI_EVT`: every
/// period normally, every `EC_STORM_RESYNC_PERIODS`-th while the storm
/// guard is tripped (`stalled` past `EC_STORM_THRESHOLD`).
fn resync_due(period: u32, stalled: u32) -> bool {
    stalled <= EC_STORM_THRESHOLD || period % EC_STORM_RESYNC_PERIODS == 0
}

/// Periodic `SCI_EVT` resync for the EC on `gpe_num`. The EC's GPE is
/// W1C-cleared in the ISR, so an event queued while no SCI is delivered
/// (a lost edge, a query that timed out, a storm the guard gave up on,
/// which leaves the GPE off)
/// would otherwise sit in the EC until some unrelated SCI. Like Linux's
/// polling fallback for a misbehaving EC GPE, this re-reads the status
/// register and queues a drain whenever `SCI_EVT` is set and none is
/// queued. Spawned once by `init_sci` when the EC has a GPE.
async fn ec_resync_task(gpe_num: u32) {
    let mut period: u32 = 0;
    loop {
        narf_time::sleep_ms(EC_RESYNC_MS).await;
        period = period.wrapping_add(1);
        if !resync_due(period, EC_STALLED_PASSES.load(Ordering::Acquire)) {
            continue;
        }
        if ec_gpe_queued(gpe_num) {
            continue;
        }
        let Some(ec) = probed_ec() else { continue };
        if ec.sci_pending() {
            EC_RESYNCS.fetch_add(1, Ordering::Release);
            queue_ec_gpe(gpe_num);
        }
    }
}

/// Native GPE handler for the EC's GPE bit, registered with
/// `narf_aml::gpe` by `init_sci`. Linux analogue:
/// `drivers/acpi/ec.c::install_gpe_event_handler` (v7.4-rc5) installs
/// the EC's handler in the same ACPICA dispatch table the `_Lxx`/
/// `_Exx` methods live in, so the EC bit is owned by the EC driver:
/// `gpe::dispatch` runs this handler *instead of* any `_Lxx`/`_Exx`
/// method for the EC bit, and the EC_QUERY drain below is exactly
/// what the old `handle_gpe` EC special-case did.
fn ec_gpe_native_handler(gpe_num: u32) {
    handle_ec_gpe(gpe_num);
}

impl AcpiEc {
    /// True when the EC status register has `SCI_EVT` (bit 5) set —
    /// at least one query event is still queued.
    pub fn sci_pending(&self) -> bool {
        // SAFETY: validated EC control port from ECDT or AML.
        let status = unsafe { narf_arch::x86_64::io_port::inb(self.control_port) };
        status & EC_STS_SCI != 0
    }

    /// Issue `EC_QUERY` and read the returned query byte: 0 when the EC
    /// has no event, `None` when it did not answer.
    pub fn query(&self) -> Option<u8> {
        transaction(self.ports(), CMD_QR_EC, &[], true).ok()
    }
}

/// `acpi_irq`: the handler on the SCI's vector. A line that stays asserted for
/// a reason nothing here knows is reported as not handled, so that the
/// unhandled-interrupt detector can turn it off.
fn sci_irq(_cookie: u64) -> narf_interrupts::IrqStatus {
    if dispatch_sci() {
        narf_interrupts::IrqStatus::Handled
    } else {
        narf_interrupts::IrqStatus::None
    }
}

/// The SCI's work. Records which PM1 and GPE bits fired (clears the
/// latch or turns the event off so the level-triggered line
/// deasserts) then wakes `sci_drain_task` to process them outside
/// IRQ context. Returns whether an enabled event was found.
///
/// **Allocation-free by design**: every operation here — atomic
/// stores, W1C port writes, `Waker::clone` (Arc refcount bump only),
/// `wake_by_ref` (atomic store) — is safe from inside an ISR.
/// The sleepable work (AML evaluation, `format!`, subscriber
/// callbacks) happens in `sci_drain_task`.
pub fn dispatch_sci() -> bool {
    SCI_FIRES.fetch_add(1, Ordering::Release);
    // Record + clear PM1 fixed events.
    let mut handled = record_pm1_irq();
    // Record GPE block bits and turn them off.
    if let Some(b) = narf_acpi::gpe0_block() {
        handled |= record_gpe_bits_irq(b);
    }
    if let Some(b) = narf_acpi::gpe1_block() {
        handled |= record_gpe_bits_irq(b);
    }
    // acpi_irq: acpi_irq_handled / acpi_irq_not_handled.
    narf_acpi::events::sci_count(handled);
    wake_drain_task();
    handled
}

/// Test helper: drain subscribers + reset counters so each smoke can
/// start from a clean slate.
#[doc(hidden)]
pub fn __test_reset_sci() {
    SUBSCRIBERS.lock().clear();
    SCI_FIRES.store(0, Ordering::Release);
    EC_QUERIES.store(0, Ordering::Release);
}

/// Test helper: invoke the per-GPE dispatcher without going through
/// the GPE block read (which needs live MMIO/PIO). Routing is genuine:
/// the GPE goes through `narf_aml::gpe::dispatch`, so a registered
/// native handler or an installed `\\_GPE._L42` method runs when one
/// is registered, otherwise the unclaimed-GPE notification fires.
/// Subscribers see the same `PlatformEvent::UnclaimedGpe` / `EcQuery`
/// notifications the real path would generate.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub fn __test_handle_gpe(gpe_num: u32) {
    handle_gpe(gpe_num);
}

/// Test helper: walk a synthetic status-byte array as if the real
/// GPE block had latched these bits. Dispatches each set bit
/// through `handle_gpe`. Does NOT attempt to clear the status
/// (no real HW). Useful for verifying the bit-walk arithmetic +
/// fan-out to subscribers.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub fn __test_dispatch_synthetic_block(base_gsi: u32, status: &[u8]) {
    for (byte_idx, byte) in status.iter().enumerate() {
        if *byte == 0 {
            continue;
        }
        for bit in 0..8 {
            if byte & (1 << bit) == 0 {
                continue;
            }
            let gpe_num = base_gsi + (byte_idx as u32 * 8) + bit;
            handle_gpe(gpe_num);
        }
    }
}

/// Wire the SCI dispatcher to the FADT-supplied SCI_INT line.
///
/// Spec citations:
///   - **ACPI 6.5 §5.2.9** — `FADT.SCI_INT` is an *ISA IRQ
///     number*. Real chipsets route it through an IOAPIC at a
///     GSI determined by an MADT Interrupt Source Override
///     (§5.2.12.5) when present, or 1:1 against the ISA IRQ
///     when absent.
///   - **ACPI 6.5 §5.2.12.5** — ISO `flags` carry polarity
///     (bits 0-1) and trigger (bits 2-3) overrides. SCI's bus
///     default is level / active-low.
///   - **Intel 82093AA IOAPIC Datasheet §3.2.4** — IOREDTBL
///     entry layout (vector, dest mode, polarity, trigger,
///     mask, dest APIC).
///   - <https://uefi.org/specs/ACPI/6.5/>
///
/// Flow: allocate an IDT vector, resolve SCI_INT → GSI through
/// any matching ISO, locate the IOAPIC owning that GSI, program
/// the redirection-table entry (level / active-low, fixed
/// delivery, dest = BSP, unmasked), install `dispatch_sci` as
/// the synchronous handler, record the installed vector in
/// `narf_acpi` (see `narf_acpi::record_sci_vector`), and switch
/// the platform from legacy (SMI-driven) to ACPI (SCI-driven)
/// mode via FADT.SMI_CMD.
pub fn init_sci(ec_gpe_bit: Option<u8>) {
    // Register the EC's GPE with the single dispatch table before any
    // SCI can fire: from here on `handle_gpe` routes the EC bit to
    // `ec_gpe_native_handler` (the EC_QUERY drain) via `gpe::dispatch`,
    // and any `_Lxx`/`_Exx` method for the EC bit is not evaluated —
    // matching Linux, where the EC installs its handler in the ACPICA
    // dispatch table (`drivers/acpi/ec.c::install_gpe_event_handler`,
    // v7.4-rc5). This runs on all arches (like the `EC_GPE_BIT` store
    // it replaces) so the handler stays live on aarch64 too, where
    // the SCI line below is not wired; registration there is inert
    // because the drain task that calls `handle_gpe` never spawns.
    // It is also race-free on x86_64: the SCI IRQ is wired later in
    // this function, so no GPE can be dispatched before the handler
    // is in place.
    if let Some(b) = ec_gpe_bit {
        narf_aml::gpe::register_native_handler(b as u32, ec_gpe_native_handler);
        EC_GPE.store(b as u32, Ordering::Release);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let pm = match narf_acpi::fadt_pm() {
            Some(p) => p,
            None => return,
        };
        if pm.sci_int == 0 {
            return;
        }
        let sci_int = pm.sci_int as u32;

        // Resolve SCI_INT → (gsi, polarity|trigger flags) by
        // walking MADT ISO entries. ACPI 6.5 §5.2.12.5: an
        // entry whose `bus = 0` (ISA) and `source` matches our
        // SCI_INT remaps the line; otherwise SCI_INT itself is
        // the GSI. SCI's bus default is level / active-low.
        let mut overrides = [narf_acpi::IsaOverride::default(); narf_acpi::MAX_ISA_OVERRIDES];
        let n_ov = narf_acpi::copy_isa_overrides(&mut overrides);
        let (gsi, ioapic_flags) = overrides[..n_ov]
            .iter()
            .find(|ov| ov.bus == 0 && ov.source as u32 == sci_int)
            .map(|ov| {
                let pol = match ov.flags & 0b11 {
                    0b01 => narf_acpi::ioapic::POLARITY_HIGH,
                    _ => narf_acpi::ioapic::POLARITY_LOW,
                };
                let trig = match (ov.flags >> 2) & 0b11 {
                    0b01 => narf_acpi::ioapic::TRIGGER_EDGE,
                    _ => narf_acpi::ioapic::TRIGGER_LEVEL,
                };
                (ov.gsi, pol | trig)
            })
            .unwrap_or((
                sci_int,
                narf_acpi::ioapic::POLARITY_LOW | narf_acpi::ioapic::TRIGGER_LEVEL,
            ));

        let vector = match narf_interrupts::vector::alloc() {
            Ok(v) => v,
            Err(_) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  acpi-ec: vector::alloc failed for SCI"
                );
                return;
            }
        };
        // acpi_irq_stats_init runs as the SCI handler is installed; the
        // drain task is the button events' handler and rtc_cmos has the
        // RTC's.
        narf_acpi::events::irq_stats_init();
        for event in [
            narf_acpi::events::ACPI_EVENT_POWER_BUTTON,
            narf_acpi::events::ACPI_EVENT_SLEEP_BUTTON,
            narf_acpi::events::ACPI_EVENT_RTC,
        ] {
            narf_acpi::events::install_fixed_event_handler(event);
        }
        narf_interrupts::IrqAction {
            name: "acpi",
            cookie: 0,
            handler: sci_irq,
            domain: narf_lib::id::DomainId::ACPI,
        }
        .install(vector);

        // ACPICA `acpi_ev_fixed_event_initialize` + `acpi_enable_event`:
        // clear every fixed/GPE status latch firmware left behind
        // BEFORE the SCI line is routed, then arm the handler events
        // and clear their status again. A PWRBTN latch set in legacy
        // mode otherwise replays as a fresh press the moment the SCI
        // goes live, and the drain powers the machine off for it.
        let stale = narf_acpi::pm1_status_read();
        if stale != 0 {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-ec: clearing stale PM1 status {stale:#06x} before SCI goes live (source=firmware-latch, not a button press)"
            );
        }
        narf_acpi::clear_acpi_status();
        for event in [
            narf_acpi::events::ACPI_EVENT_POWER_BUTTON,
            narf_acpi::events::ACPI_EVENT_SLEEP_BUTTON,
            narf_acpi::events::ACPI_EVENT_RTC,
        ] {
            let _ = narf_acpi::events::set_fixed_event_enabled(event, true);
            narf_acpi::events::clear_fixed_event(event);
        }

        // Route the GSI through the IOAPIC owning it. Dest = BSP
        // (APIC id 0). SAFETY: vector + handler installed above
        // before this routes the line.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let ok = unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, vector, 0, ioapic_flags) };
        if !ok {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-ec: IOAPIC route_gsi_to_vector rejected GSI {}",
                gsi
            );
            return;
        }

        // Publish the installed vector. It is neither `sci_int` nor
        // `32 + gsi` — the vector came from the dynamic allocator —
        // and consumers that need the live SCI vector (the s2idle
        // wake allowlist in `narf_power`) read it back from
        // `narf_acpi`, which power may depend on without a layering
        // cycle through this crate.
        narf_acpi::record_sci_vector(vector);

        narf_acpi::acpi_enable();
        // acpi_ev_install_xrupt_handlers: the global lock's GBL handler
        // goes in once the SCI handler is live and ACPI mode is on.
        narf_acpi::global_lock::init();
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-ec: SCI dispatcher installed (SCI_INT {} → GSI {} → vec {}, level/active-low, ec_gpe={:?})",
            pm.sci_int, gsi, vector, ec_gpe_bit
        );

        // Spawn the drain task now that the SCI line is live.  All
        // AML evaluation, notify() calls, and format! happen here in
        // task context (AllocContext::Sleepable is valid). It has its
        // own stack, so its waits for the EC and for AML mutexes sleep,
        // as those of Linux's `kacpid` / `kec_query` workers do.
        //
        // On CPU 0, as `acpi_os_execute` queues GPE work there: "on some
        // machines, a software-initiated SMI causes corruption unless the SMI
        // runs on CPU 0", and GPE methods are what starts one.
        narf_scheduler::spawn_stackful_on_boot_cpu_in_domain(
            sci_drain_task(),
            narf_lib::id::DomainId::ACPI,
        );
        if let Some(b) = ec_gpe_bit {
            // On CPU 0 with the drain it feeds, for the same SMI: it reads the
            // EC's status port.
            narf_scheduler::spawn_on_boot_cpu_in_domain(
                ec_resync_task(b as u32),
                narf_lib::id::DomainId::ACPI,
            );
        }
        crate::acpi_interrupts::publish();
    }
}

#[cfg(feature = "kernel-test")]
mod region_connection_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ec_reg_connection_scope() -> TestResult {
        use narf_aml::oregion::{OpRegionInfo, RegionSpace};
        let region = |path: &str, space| OpRegionInfo {
            path: path.into(),
            space,
            offset: 0,
            length: 256,
        };
        let scopes = ec_reg_scopes(
            "\\EC00",
            &[
                region("\\EC00.ECOR", RegionSpace::EmbeddedCtl),
                region("\\EC00.SUB0.EC01", RegionSpace::EmbeddedCtl),
                region("\\EC00.SUB0.EC02", RegionSpace::EmbeddedCtl),
                region("\\EC00.SUB1.SMEM", RegionSpace::SystemMemory),
                region("\\EC01.ECOR", RegionSpace::EmbeddedCtl),
            ],
        );
        if scopes != alloc::vec![alloc::string::String::from("\\EC00"), "\\EC00.SUB0".into()] {
            return TestResult::Fail(
                "EC _REG scopes crossed a controller/space or duplicated a scope",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_ec_reg_connection_scope);
}

#[cfg(feature = "kernel-test")]
mod drain_resync_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// #2765: a drain pass that stops with `SCI_EVT` still set re-arms
    /// whatever stopped it — the per-pass bound, query byte 0 or a
    /// timeout — not only at the bound, and a pass that finds `SCI_EVT`
    /// clear goes idle and resets the storm count.
    fn smoke_ec_drain_rearms_whenever_sci_evt_remains() -> TestResult {
        if pass_verdict(0, EC_EVENTS_PER_PASS, true) != (0, PassVerdict::Rearm) {
            return TestResult::Fail("a full pass with SCI_EVT set must re-arm");
        }
        if pass_verdict(0, 3, true) != (0, PassVerdict::Rearm) {
            return TestResult::Fail("a short pass with SCI_EVT set must re-arm");
        }
        if pass_verdict(0, 0, true) != (1, PassVerdict::Rearm) {
            return TestResult::Fail("a timed-out pass with SCI_EVT set must re-arm");
        }
        if pass_verdict(5, 0, false) != (0, PassVerdict::Idle)
            || pass_verdict(0, EC_EVENTS_PER_PASS, false) != (0, PassVerdict::Idle)
        {
            return TestResult::Fail("SCI_EVT clear must end the drain and reset the guard");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "platform/ec",
        smoke_ec_drain_rearms_whenever_sci_evt_remains
    );

    /// #2765: a stuck `SCI_EVT` with no event fetched re-arms
    /// `EC_STORM_THRESHOLD` times (Linux `ec_storm_threshold`), then
    /// the guard drops; any pass that fetches an event resets it.
    fn smoke_ec_drain_storm_guard() -> TestResult {
        let mut stalled = 0;
        for _ in 0..EC_STORM_THRESHOLD {
            let (next, verdict) = pass_verdict(stalled, 0, true);
            if verdict != PassVerdict::Rearm {
                return TestResult::Fail("storm guard tripped before the threshold");
            }
            stalled = next;
        }
        let (next, verdict) = pass_verdict(stalled, 0, true);
        if verdict != PassVerdict::Drop || next != EC_STORM_THRESHOLD + 1 {
            return TestResult::Fail("storm guard must drop past the threshold");
        }
        if pass_verdict(next, 1, true) != (0, PassVerdict::Rearm) {
            return TestResult::Fail("progress must reset the storm guard");
        }
        if pass_verdict(u32::MAX, 0, true) != (u32::MAX, PassVerdict::Drop) {
            return TestResult::Fail("stall count must saturate");
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_ec_drain_storm_guard);

    /// #2765: the periodic resync looks at `SCI_EVT` every period, and
    /// only every `EC_STORM_RESYNC_PERIODS`-th while the guard is
    /// tripped, so a wedged EC is not queried every second.
    fn smoke_ec_periodic_resync() -> TestResult {
        if !(1..=EC_STORM_RESYNC_PERIODS * 2).all(|p| resync_due(p, EC_STORM_THRESHOLD)) {
            return TestResult::Fail("resync must run every period while not tripped");
        }
        let tripped = EC_STORM_THRESHOLD + 1;
        let due = (1..=EC_STORM_RESYNC_PERIODS * 2)
            .filter(|&p| resync_due(p, tripped))
            .count();
        if due != 2 || !resync_due(EC_STORM_RESYNC_PERIODS, tripped) {
            return TestResult::Fail("a tripped guard must back the resync off");
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_ec_periodic_resync);
}

#[cfg(feature = "kernel-test")]
mod global_lock_tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_aml::oregion::{ec_global_lock, set_ec_global_lock, try_acquire_ec_txn_gate};
    use narf_aml::sync::{acquire_global_lock, release_global_lock};
    use narf_kernel_test::{kernel_test_in, TestResult};

    const OWNED: u32 = 1 << 1;
    const PENDING: u32 = 1 << 0;

    /// The global lock against a stand-in FACS dword: the first `\_GL`
    /// acquisition takes the firmware-shared lock and recursion keeps it,
    /// a firmware-owned lock times out with pending set, a release that
    /// finds pending writes `GBL_RLS`, and with `_GLK` every EC
    /// transaction holds the lock (`acpi_ec_transaction`).
    fn smoke_ec_global_lock_follows_glk() -> TestResult {
        static WORD: AtomicU32 = AtomicU32::new(0);
        WORD.store(0, Ordering::Release);
        // SAFETY: serialized smoke; no other global-lock user runs.
        let lock = unsafe { narf_acpi::global_lock::__test_lock_word(&WORD) };
        let word = || WORD.load(Ordering::Acquire);
        let nested = acquire_global_lock(0) == Ok(true)
            && word() == OWNED
            && acquire_global_lock(0) == Ok(true)
            && release_global_lock().is_ok()
            && word() == OWNED
            && release_global_lock().is_ok()
            && word() == 0
            && release_global_lock().is_err();
        WORD.store(OWNED, Ordering::Release);
        let contended = acquire_global_lock(0) == Ok(false) && word() == OWNED | PENDING;
        // The firmware releases; NARF takes it, and the firmware asks for it
        // back before NARF is done.
        WORD.store(0, Ordering::Release);
        let handshake = acquire_global_lock(0) == Ok(true) && {
            WORD.fetch_or(PENDING, Ordering::AcqRel);
            release_global_lock().is_ok() && word() == 0 && lock.releases() == 1
        };
        let saved = ec_global_lock();
        set_ec_global_lock(true);
        let held = try_acquire_ec_txn_gate().map(|_gate| word() == OWNED);
        let freed = word() == 0;
        WORD.store(OWNED, Ordering::Release);
        let refused = try_acquire_ec_txn_gate().is_none();
        WORD.store(0, Ordering::Release);
        set_ec_global_lock(saved);
        let gate_free = try_acquire_ec_txn_gate().is_some();
        drop(lock);
        if !nested {
            return TestResult::Fail("\\_GL recursion must take and free the lock once");
        }
        if !contended || !handshake {
            return TestResult::Fail("FACS pending / GBL_RLS handshake differs from ACPICA");
        }
        if held != Some(true) || !freed || !refused || !gate_free {
            return TestResult::Fail("EC transactions must hold the global lock with _GLK");
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_ec_global_lock_follows_glk);
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
mod gpe_dispatch_tests {
    use super::*;
    use narf_acpi::gpe_wake::__test_registers;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The SCI handler against a level source that stays asserted: the first
    /// interrupt turns the GPE off and is handled, so the source raises no
    /// second one, and an interrupt with nothing enabled behind it is not
    /// handled. Nothing serves this GPE, so the drain task leaves it off.
    fn smoke_sci_turns_a_level_gpe_off_until_served() -> TestResult {
        const GPE: u32 = 70;
        const PENDING: u64 = 1 << (GPE - 64);
        let block = narf_acpi::GpeBlockInfo {
            address: 0x700,
            byte_count: 4,
            base_gsi: 64,
            address_space: 1,
            bit_offset: 0,
            access_size: 1,
        };
        if narf_aml::gpe::has_handler(GPE) || narf_power::acpi_device_pm::gpe_has_notify(GPE) {
            return TestResult::Skip("the firmware uses the fixture's GPE");
        }
        let mut bytes = [0x40, 0, 0x40, 0];
        // SAFETY: serialized smoke owning the scoped register model.
        let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
            Ok(model) => model,
            Err(_) => return TestResult::Fail("GPE byte model registration failed"),
        };
        let first = record_gpe_bits_irq(block);
        let off = registers.byte(2) == 0 && registers.byte(0) == 0x40;
        let second = record_gpe_bits_irq(block);
        let queued = PENDING_GPES[1].fetch_and(!PENDING, Ordering::AcqRel) & PENDING != 0;
        serve_gpe(GPE);
        let left_off = registers.byte(2) == 0 && registers.byte(0) == 0;
        registers.set_byte(0, 0x40);
        let third = record_gpe_bits_irq(block);
        PENDING_GPES[1].fetch_and(!PENDING, Ordering::AcqRel);
        drop(registers);
        if !first || !queued {
            return TestResult::Fail("an enabled GPE's interrupt must be handled and queued");
        }
        if !off {
            return TestResult::Fail("a level GPE stayed on before it was served");
        }
        if second || third {
            return TestResult::Fail("an interrupt no enabled GPE raised must not be handled");
        }
        if !left_off {
            return TestResult::Fail("a GPE without handler or method must stay off");
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_sci_turns_a_level_gpe_off_until_served);

    /// `Scope(\_GPE) { Method(_L46) {} Method(_E47) {} Method(_L48) {} }` and
    /// `Device(LID0) { Name(_PRW, Package(2) { 0x48, 3 }) }`.
    const GPE_METHODS: [u8; 47] = [
        0x10, 27, b'\\', b'_', b'G', b'P', b'E', //
        0x14, 6, b'_', b'L', b'4', b'6', 0, //
        0x14, 6, b'_', b'E', b'4', b'7', 0, //
        0x14, 6, b'_', b'L', b'4', b'8', 0, //
        0x5b, 0x82, 17, b'L', b'I', b'D', b'0', //
        0x08, b'_', b'P', b'R', b'W', 0x12, 6, 2, 0x0a, 0x48, 0x0a, 3,
    ];

    /// `acpi_update_all_gpes`: a GPE with a method is enabled, once, and an
    /// edge event it already holds is found; one that a `_PRW` names is left to
    /// that device, whose button driver enables it; a native handler ends the
    /// reference taken for the method.
    fn smoke_gpes_with_a_method_are_enabled() -> TestResult {
        const EDGE: u64 = 1 << (71 - 64);
        let block = narf_acpi::GpeBlockInfo {
            address: 0x700,
            byte_count: 4,
            base_gsi: 64,
            address_space: 1,
            bit_offset: 0,
            access_size: 1,
        };
        // SAFETY: serialized smoke; the scope restores the live namespace.
        let _namespace = unsafe { narf_aml::__test_namespace_scope() };
        if narf_aml::__parse_body_for_test(&GPE_METHODS, "\\").is_err() {
            return TestResult::Fail("fixture AML parse failed");
        }
        // GPE 71 is latched.
        let mut bytes = [0x80, 0, 0, 0];
        // SAFETY: serialized smoke owning the scoped register model.
        let registers = match unsafe { __test_registers(block, &mut bytes) } {
            Ok(model) => model,
            Err(_) => return TestResult::Fail("GPE byte model registration failed"),
        };
        let handlers = narf_aml::gpe::__swap_handlers_for_test(alloc::vec::Vec::new());
        narf_aml::gpe::install_aml_handlers();
        update_all_gpes();
        let queued = PENDING_GPES[1].fetch_and(!EDGE, Ordering::AcqRel) & EDGE != 0;
        let enabled = registers.byte(2) == 0x40 && registers.byte(0) == 0;
        let wake_left_out = registers.byte(3) == 0;
        let once = narf_aml::gpe::update_all_gpes() == 0
            && narf_acpi::gpe_wake::runtime_refs(70) == 1
            && narf_acpi::gpe_wake::runtime_refs(71) == 1;
        let button = narf_aml::gpe::enable_button_gpe("\\LID0") && registers.byte(3) == 0x01;
        narf_aml::gpe::register_native_handler(70, |_| {});
        let taken_over = registers.byte(2) == 0 && narf_acpi::gpe_wake::runtime_refs(70) == 0;
        narf_aml::gpe::__swap_handlers_for_test(handlers);
        drop(registers);
        if !enabled || !queued {
            return TestResult::Fail("GPEs with a method must be on and a latched edge found");
        }
        if !wake_left_out || !button {
            return TestResult::Fail("a _PRW GPE must wait for its device's driver");
        }
        if !once || !taken_over {
            return TestResult::Fail("one reference for a method, none beside a handler");
        }
        TestResult::Pass
    }
    kernel_test_in!("platform/ec", smoke_gpes_with_a_method_are_enabled);
}
