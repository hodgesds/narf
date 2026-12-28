// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The LPS0 device (`PNP0D80`, the ACPI "System Power Management
//! Controller") and its `_DSM` notifications around suspend-to-idle,
//! after Linux's `drivers/acpi/x86/s2idle.c`. Also the handler list that
//! `acpi_register_lps0_dev` keeps; the AMD PMC driver registers there.
//!
//! A suspend-to-idle brackets the park with these calls (Linux's
//! `prepare_late` and `restore_early`, after the devices have suspended and
//! before they resume):
//! - **Prepare.** Screen off; then LPS0 entry; then each handler's
//!   `prepare`. On AMD the vendor entry runs before the Microsoft Modern
//!   Standby pair; on Intel, after it.
//! - **Each park iteration.** Each handler's `check`, with interrupts
//!   enabled, as `s2idle_loop` runs it.
//! - **Restore.** Each handler's `restore`; then LPS0 exit; then the
//!   Microsoft exit, display-on intent and Modern Standby exit; then
//!   screen on.
//!
//! A function runs only if the firmware's function-0 mask for its UUID
//! lists it.
//!
//! The firmware also lists the devices that have to be in a low-power state
//! before the machine can reach its deepest one, and which state each needs.
//! With `acpi.check_lps0_constraints=1` the list is compared with the devices
//! before the screen-off call, and each one that is not down far enough is
//! named in the log. `acpi.sleep_no_lps0=1` leaves the LPS0 device alone.
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_aml::Value;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::acpi_device_pm::{AcpiDevice, AcpiPm};

/// ACPI `ToUUID` byte order, as Linux's `guid_parse` produces it: the first
/// three groups little-endian, the rest as written.
pub const fn uuid(s: [u8; 36]) -> [u8; 16] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not a hex digit"),
        }
    }
    const fn byte(s: &[u8; 36], at: usize) -> u8 {
        (nibble(s[at]) << 4) | nibble(s[at + 1])
    }
    // Text positions of each output byte.
    const AT: [usize; 16] = [6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = byte(&s, AT[i]);
        i += 1;
    }
    out
}

/// `ACPI_LPS0_DSM_UUID_MICROSOFT`.
pub const UUID_MICROSOFT: [u8; 16] = uuid(*b"11e00d56-ce64-47ce-837b-1f898f9aa461");
/// `ACPI_LPS0_DSM_UUID_AMD`.
pub const UUID_AMD: [u8; 16] = uuid(*b"e3f32452-febc-43ce-9039-932122d37721");
/// `ACPI_LPS0_DSM_UUID` (Intel).
pub const UUID_INTEL: [u8; 16] = uuid(*b"c4eb40a0-6cd2-11e2-bcfd-0800200c9a66");

// Function 1 of the vendor's UUID: the device constraints.
const GET_DEVICE_CONSTRAINTS: u32 = 1; // linux: ACPI_LPS0_GET_DEVICE_CONSTRAINTS
                                       // Intel and Microsoft function indices.
const SCREEN_OFF: u32 = 3; // linux: ACPI_LPS0_SCREEN_OFF
const SCREEN_ON: u32 = 4; // linux: ACPI_LPS0_SCREEN_ON
const ENTRY: u32 = 5; // linux: ACPI_LPS0_ENTRY
const EXIT: u32 = 6; // linux: ACPI_LPS0_EXIT
const MS_ENTRY: u32 = 7; // linux: ACPI_LPS0_MS_ENTRY
const MS_EXIT: u32 = 8; // linux: ACPI_LPS0_MS_EXIT
const MS_TURN_ON_DISPLAY: u32 = 9; // linux: ACPI_MS_TURN_ON_DISPLAY
                                   // AMD function indices.
const ENTRY_AMD: u32 = 2; // linux: ACPI_LPS0_ENTRY_AMD
const EXIT_AMD: u32 = 3; // linux: ACPI_LPS0_EXIT_AMD
const SCREEN_OFF_AMD: u32 = 4; // linux: ACPI_LPS0_SCREEN_OFF_AMD
const SCREEN_ON_AMD: u32 = 5; // linux: ACPI_LPS0_SCREEN_ON_AMD

/// The `amd_hid_ids` entries whose vendor mask is off by one
/// (`amd_picasso`'s `check_off_by_one`). Every other HID is `amd_cezanne`.
const PICASSO_HIDS: [&str; 3] = ["AMD0004", "AMD0005", "AMDI0005"];

/// The `_DSM` calls, as `acpi_evaluate_dsm` makes them on the LPS0 device.
pub trait Dsm {
    /// The device's namespace path, for the log.
    fn path(&self) -> &str;
    /// `_DSM(uuid, revision, function, Package())`; `None` if the
    /// evaluation failed.
    fn call(&mut self, uuid: [u8; 16], revision: u64, function: u32) -> Option<narf_aml::Value>;
}

/// An attached LPS0 device (`lps0_device_attach`): the function masks it
/// reported. `None` is a failed function-0 evaluation (Linux's negative
/// mask), and `Some(0)` lists no functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lps0 {
    /// An AMD CPU (`acpi_s2idle_vendor_amd`): the vendor UUID is AMD's.
    pub amd: bool,
    /// `lps0_dsm_func_mask`, for the vendor UUID.
    pub vendor: Option<u32>,
    /// `lps0_dsm_func_mask_microsoft`.
    pub microsoft: Option<u32>,
}
impl Lps0 {
    /// `lps0_device_attach`. `hid` is the device's `_HID`, which picks the
    /// AMD mask quirk. `None` when both function-0 evaluations failed.
    pub fn attach(dsm: &mut impl Dsm, amd: bool, hid: Option<&str>) -> Option<Self> {
        let microsoft = validate(dsm, UUID_MICROSOFT, 0);
        let vendor = if amd {
            validate(dsm, UUID_AMD, 0).map(|mask| {
                if mask > 0x3 && hid.is_some_and(|h| PICASSO_HIDS.contains(&h)) {
                    (mask << 1) | 0x1
                } else {
                    mask
                }
            })
        } else {
            validate(dsm, UUID_INTEL, 1)
        };
        if let (false, Some(vendor), Some(microsoft)) = (amd, vendor, microsoft) {
            if vendor & microsoft != 0 {
                narf_console::write_str_level(
                    INFO,
                    &format!(
                        "Duplicate LPS0 _DSM functions (mask: {:#x})\n",
                        vendor & microsoft
                    ),
                );
            }
        }
        (vendor.is_some() || microsoft.is_some()).then_some(Self {
            amd,
            vendor,
            microsoft,
        })
    }
    /// `rev_id`: 0 on AMD, 1 on Intel, for every call after function 0.
    fn revision(&self) -> u64 {
        if self.amd {
            0
        } else {
            1
        }
    }
    fn vendor_uuid(&self) -> [u8; 16] {
        if self.amd {
            UUID_AMD
        } else {
            UUID_INTEL
        }
    }
    /// `acpi_sleep_run_lps0_dsm`: `function` runs if `mask` lists it.
    fn run(&self, dsm: &mut impl Dsm, function: u32, mask: Option<u32>, uuid: [u8; 16]) {
        if mask.is_some_and(|m| m > 0 && m & (1 << function) != 0) {
            let done = dsm.call(uuid, self.revision(), function).is_some();
            if crate::pm_debug::debug_messages() {
                narf_console::write_str_level(
                    INFO,
                    &format!(
                        "ACPI: {}: {} transitioned to state {}\n",
                        dsm.path(),
                        if done { "Successfully" } else { "Failed to" },
                        self.state_name(function),
                    ),
                );
            }
        }
    }
    /// `acpi_sleep_dsm_state_to_str`.
    fn state_name(&self, function: u32) -> &'static str {
        if self.microsoft != Some(0) || !self.amd {
            return match function {
                SCREEN_OFF => "screen off",
                SCREEN_ON => "screen on",
                ENTRY => "lps0 entry",
                EXIT => "lps0 exit",
                MS_ENTRY => "lps0 ms entry",
                MS_EXIT => "lps0 ms exit",
                MS_TURN_ON_DISPLAY => "lps0 ms turn on display",
                _ => "unknown",
            };
        }
        match function {
            SCREEN_ON_AMD => "screen on",
            SCREEN_OFF_AMD => "screen off",
            ENTRY_AMD => "lps0 entry",
            EXIT_AMD => "lps0 exit",
            _ => "unknown",
        }
    }
    /// The evaluation in `lpi_device_get_constraints_amd` or
    /// `lpi_device_get_constraints`.
    fn constraints(&self, dsm: &mut impl Dsm) -> Vec<Constraint> {
        match dsm.call(self.vendor_uuid(), self.revision(), GET_DEVICE_CONSTRAINTS) {
            Some(Value::Package(list)) if self.amd => constraints_amd(&list),
            Some(Value::Package(list)) => constraints_intel(&list),
            _ => Vec::new(),
        }
    }
    fn vendor_run(&self, dsm: &mut impl Dsm, function: u32) {
        self.run(dsm, function, self.vendor, self.vendor_uuid());
    }
    fn ms_run(&self, dsm: &mut impl Dsm, function: u32) {
        self.run(dsm, function, self.microsoft, UUID_MICROSOFT);
    }
    /// The `_DSM` half of `acpi_s2idle_prepare_late_lps0`: screen off, then
    /// LPS0 entry.
    pub fn prepare_late(&self, dsm: &mut impl Dsm) {
        self.vendor_run(dsm, if self.amd { SCREEN_OFF_AMD } else { SCREEN_OFF });
        self.ms_run(dsm, SCREEN_OFF);
        if self.amd {
            self.vendor_run(dsm, ENTRY_AMD);
        }
        self.ms_run(dsm, MS_ENTRY);
        self.ms_run(dsm, ENTRY);
        if !self.amd {
            self.vendor_run(dsm, ENTRY);
        }
    }
    /// The `_DSM` half of `acpi_s2idle_restore_early_lps0`: LPS0 exit, the
    /// Microsoft exit sequence, then screen on.
    pub fn restore_early(&self, dsm: &mut impl Dsm) {
        self.vendor_run(dsm, if self.amd { EXIT_AMD } else { EXIT });
        self.ms_run(dsm, EXIT);
        self.ms_run(dsm, MS_TURN_ON_DISPLAY);
        self.ms_run(dsm, MS_EXIT);
        self.ms_run(dsm, SCREEN_ON);
        self.vendor_run(dsm, if self.amd { SCREEN_ON_AMD } else { SCREEN_ON });
    }
}

/// `KERN_INFO`.
const INFO: u32 = 6;

/// `struct lpi_constraints`: the device at `path` has to be in the ACPI power
/// state `min_dstate` or a deeper one.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Constraint {
    path: String,
    min_dstate: u8,
}

/// The namespace path that `name` stands for: the padding of a short name
/// segment does not count.
fn canonical(name: &str) -> String {
    let segments: Vec<&str> = name.split('.').map(|s| s.trim_end_matches('_')).collect();
    segments.join(".")
}

/// `lpi_device_get_constraints_amd`: the list is the first package among the
/// elements, and each entry of it is `{enabled, name, function states, minimum
/// D-state}`. Linux gives up at a second list, and keeps the first.
fn constraints_amd(elements: &[Value]) -> Vec<Constraint> {
    let first = elements.iter().find_map(|element| match element {
        Value::Package(list) => Some(list),
        _ => None,
    });
    let entry = |info: &Value| {
        let Value::Package(info) = info else {
            return None;
        };
        let number = |at: usize| info.get(at).map_or(0, Value::as_integer);
        let Some(Value::String(name)) = info.get(1) else {
            return None;
        };
        let min_dstate = u8::try_from(number(3)).ok()?;
        (number(0) != 0 && min_dstate != 0).then(|| Constraint {
            path: canonical(name),
            min_dstate,
        })
    };
    first.map_or_else(Vec::new, |list| list.iter().filter_map(entry).collect())
}

/// `lpi_device_get_constraints`: each element is a package that holds, in any
/// order, whether it is enabled, the device's name and a package of `{version,
/// {uid, minimum D-state}, ..}`, of which the last pair counts.
fn constraints_intel(elements: &[Value]) -> Vec<Constraint> {
    let entry = |element: &Value| {
        let Value::Package(element) = element else {
            return None;
        };
        let (mut enabled, mut name, mut pairs) = (0, None, None);
        for item in element.iter() {
            match item {
                Value::Integer(value) => enabled = *value,
                Value::String(value) => name = Some(value),
                Value::Package(value) => pairs = Some(value),
                Value::Buffer(_) => {}
            }
        }
        let (name, pairs) = (name?, pairs?);
        let min_dstate = pairs.iter().rev().find_map(|pair| match pair {
            Value::Package(pair) => pair.get(1).map(Value::as_integer),
            _ => None,
        })?;
        (enabled != 0).then_some(())?;
        Some(Constraint {
            path: canonical(name),
            min_dstate: u8::try_from(min_dstate).ok()?,
        })
    };
    elements.iter().filter_map(entry).collect()
}

/// `acpi_power_state_string`.
fn power_state_string(state: u8) -> &'static str {
    match state {
        0 => "D0",
        1 => "D1",
        2 => "D2",
        3 => "D3hot",
        4 => "D3cold",
        _ => "(unknown)",
    }
}

/// `lpi_check_constraints` for one device: what to log about it.
/// `power_manageable` is whether the firmware controls its power, and `current`
/// its power state.
fn constraint_message(min_dstate: u8, power_manageable: bool, current: u8) -> Option<String> {
    if !power_manageable {
        return Some(String::from("LPI: Device not power manageable"));
    }
    (current < min_dstate).then(|| {
        format!(
            "LPI: Constraint not met; min power state:{} current power state:{}",
            power_state_string(min_dstate),
            power_state_string(current),
        )
    })
}

/// `lpi_constraints_table`.
enum Constraints {
    /// Nobody has asked for them.
    Unread,
    /// The devices that Linux still checks, with their minimum state.
    Read(TcbVec<(Arc<AcpiDevice>, u8)>),
}

static CONSTRAINTS: IrqSafeSpinLock<Constraints> = IrqSafeSpinLock::new(Constraints::Unread);

/// `lpi_check_constraints`: name the devices that keep the machine from its
/// deepest state.
fn check_constraints() {
    let devices: Vec<(Arc<AcpiDevice>, u8)> = match &*CONSTRAINTS.lock() {
        Constraints::Unread => return,
        Constraints::Read(devices) => devices.iter().cloned().collect(),
    };
    for (device, min_dstate) in &devices {
        let manageable = device.power_manageable();
        if let Some(message) = constraint_message(*min_dstate, manageable, device.power_state()) {
            narf_console::write_str_level(INFO, &format!("ACPI: {}: {message}\n", device.path()));
        }
    }
    // `entry->handle = NULL`: said once.
    if let Constraints::Read(devices) = &mut *CONSTRAINTS.lock() {
        devices.retain(|(device, _)| device.power_manageable());
    }
}

/// `sleep_no_lps0`: "Do not use the special LPS0 device interface".
static SLEEP_NO_LPS0: AtomicBool = AtomicBool::new(false);
/// `check_lps0_constraints`: "Check LPS0 device constraints".
static CHECK_CONSTRAINTS: AtomicBool = AtomicBool::new(false);

/// The parameters of the `acpi` module.
fn register_params() {
    let param = |name: &'static str, value: &'static AtomicBool| {
        narf_filesystem::sysfs::add_builtin_param_rw(
            "acpi",
            name,
            0o644,
            move || narf_filesystem::sysfs::param_bool_text(value.load(Ordering::Acquire)),
            move |buf| {
                value.store(
                    narf_filesystem::sysfs::param_set_bool(buf)?,
                    Ordering::Release,
                );
                Ok(())
            },
        );
    };
    param("sleep_no_lps0", &SLEEP_NO_LPS0);
    param("check_lps0_constraints", &CHECK_CONSTRAINTS);
}

/// Whether graphics has turned the display engine off for this sleep.
static DISPLAY_OFF: AtomicBool = AtomicBool::new(false);

/// The graphics driver says in its suspend whether it has turned the display
/// engine off, without which the hardware does not reach its deepest state.
/// Nobody has said so when a suspend-to-idle begins, and a driver that leaves
/// the panel on need not call this. What Linux takes for granted depends on it:
/// see [`crate::s2idle::can_reach_deepest_state`].
pub fn set_display_off(off: bool) {
    DISPLAY_OFF.store(off, Ordering::Release);
}

pub(crate) fn display_off() -> bool {
    DISPLAY_OFF.load(Ordering::Acquire)
}

/// `validate_dsm`: function 0 must return a buffer of one to four bytes,
/// read as the function mask.
fn validate(dsm: &mut impl Dsm, uuid: [u8; 16], revision: u64) -> Option<u32> {
    match dsm.call(uuid, revision, 0)? {
        narf_aml::Value::Buffer(bytes) if (1..=4).contains(&bytes.len()) => Some(
            bytes
                .iter()
                .enumerate()
                .fold(0, |mask, (i, &b)| mask | u32::from(b) << (8 * i)),
        ),
        _ => None,
    }
}

/// A driver hooked into the suspend-to-idle bracket (Linux's
/// `struct acpi_s2idle_dev_ops`). Each step runs on the suspending CPU.
pub trait Handler: Sync {
    /// A stable name, for `has_handler`.
    fn name(&self) -> &'static str;
    /// After the LPS0 entry.
    fn prepare(&self) {}
    /// Before each park iteration, with interrupts enabled but every
    /// non-wake vector masked: no timer interrupt can end a sleep here, so a
    /// wait must poll a clock.
    fn check(&self) {}
    /// Before the LPS0 exit.
    fn restore(&self) {}
}

/// The `_DSM` calls through the AML evaluator, on the device at `path`.
struct AmlDsm<'a> {
    path: &'a str,
}
impl Dsm for AmlDsm<'_> {
    fn path(&self) -> &str {
        self.path
    }
    fn call(&mut self, uuid: [u8; 16], revision: u64, function: u32) -> Option<narf_aml::Value> {
        narf_aml::eval::evaluate_dsm(
            self.path,
            uuid,
            revision,
            u64::from(function),
            narf_aml::Value::Package(narf_aml::shared_vec()),
        )
        .ok()
    }
}

/// The attached device's namespace path and masks.
static DEVICE: IrqSafeSpinLock<Option<(TcbString, Lps0)>> = IrqSafeSpinLock::new(None);
/// `lps0_s2idle_devops_head`.
static HANDLERS: IrqSafeSpinLock<TcbVec<&'static dyn Handler>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// The first device whose `_HID` or `_CID` is `PNP0D80`, with its `_HID`.
fn find_device() -> Option<(String, Option<String>)> {
    narf_aml::list_all_device_paths()
        .into_iter()
        .find_map(|path| {
            let hid = narf_aml::device_hid(&path);
            let lps0 = hid.as_deref() == Some("PNP0D80")
                || narf_aml::device_cids(&path).iter().any(|c| c == "PNP0D80");
            lps0.then_some((path, hid))
        })
}

#[cfg(target_arch = "x86_64")]
fn amd_cpu() -> bool {
    use narf_arch::x86_64::microcode::{vendor, Vendor};
    vendor() == Vendor::Amd
}
#[cfg(not(target_arch = "x86_64"))]
fn amd_cpu() -> bool {
    false
}

/// `lps0_device_attach`, once the AML namespace is up. Returns whether an
/// LPS0 device attached.
pub fn setup() -> bool {
    register_params();
    let Some((path, hid)) = find_device() else {
        return false;
    };
    let Some(lps0) = Lps0::attach(&mut AmlDsm { path: &path }, amd_cpu(), hid.as_deref()) else {
        return false;
    };
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "lps0: {path} vendor mask {:?} microsoft mask {:?}",
            lps0.vendor,
            lps0.microsoft
        );
    }
    *DEVICE.lock() = Some((TcbString::copy_from_str(&path), lps0));
    true
}
/// Whether an LPS0 device attached.
pub fn attached() -> bool {
    DEVICE.lock().is_some()
}

/// `acpi_register_lps0_dev`.
pub fn register(handler: &'static dyn Handler) {
    HANDLERS.lock().push(handler);
}
/// Whether a handler named `name` registered.
pub fn has_handler(name: &str) -> bool {
    HANDLERS.lock().iter().any(|h| h.name() == name)
}
/// The last one registered comes first (`list_add`).
fn handlers() -> Vec<&'static dyn Handler> {
    HANDLERS.lock().iter().rev().copied().collect()
}
/// The attached device, unless `sleep_no_lps0` says to leave it alone.
fn device() -> Option<(String, Lps0)> {
    if SLEEP_NO_LPS0.load(Ordering::Acquire) {
        return None;
    }
    DEVICE
        .lock()
        .as_ref()
        .map(|(path, lps0)| (String::from(path.as_str()), *lps0))
}

/// `acpi_s2idle_begin_lps0`, before any device suspends: get the constraints, if
/// they are to be checked. Only once, "because failures to do so usually are
/// sticky".
pub fn begin() {
    set_display_off(false);
    if !CHECK_CONSTRAINTS.load(Ordering::Acquire)
        || !matches!(&*CONSTRAINTS.lock(), Constraints::Unread)
    {
        return;
    }
    let Some((path, lps0)) = device() else {
        return;
    };
    let pm = AcpiPm::firmware();
    let devices = lps0
        .constraints(&mut AmlDsm { path: &path })
        .into_iter()
        .filter_map(|c| Some((pm.device(&c.path)?, c.min_dstate)))
        .collect();
    *CONSTRAINTS.lock() = Constraints::Read(devices);
}
/// `acpi_s2idle_prepare_late_lps0`. Nothing without an attached device.
pub fn prepare_late() {
    let Some((path, lps0)) = device() else {
        return;
    };
    if CHECK_CONSTRAINTS.load(Ordering::Acquire) {
        check_constraints();
    }
    lps0.prepare_late(&mut AmlDsm { path: &path });
    for handler in handlers() {
        handler.prepare();
    }
}
/// `acpi_s2idle_check_lps0`, before each halt of the suspend-to-idle loop. A
/// wakeup that comes meanwhile is seen before the CPU halts.
pub fn check() {
    if device().is_none() {
        return;
    }
    for handler in handlers() {
        handler.check();
    }
}
/// `acpi_s2idle_restore_early_lps0`.
pub fn restore_early() {
    let Some((path, lps0)) = device() else {
        return;
    };
    for handler in handlers() {
        handler.restore();
    }
    lps0.restore_early(&mut AmlDsm { path: &path });
}

#[cfg(feature = "wake-test")]
#[path = "lps0_tests.rs"]
mod tests;
