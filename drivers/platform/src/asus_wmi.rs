// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! ASUS WMI platform driver (asus-wmi + asus-nb-wmi).
//!
//! Covers ASUS ROG, ZenBook, VivoBook, TUF, and ExpertBook families.
//!
//! ## Features
//!
//! - WMI GUID `97845ED0-4E6D-11DE-8A39-0800200C9A66` (ASUS WMI)
//! - Hotkey decode (ASUS-specific codes → KEY_*)
//! - Fan curve control (ROG 4-point setpoint curves)
//! - Throttle thermal policy (Quiet / Balanced / Turbo)
//! - TUF/ROG bezel LED (on/off/blink state)
//! - Optimus GPU power toggle (dGPU enable/disable for eGPU integration)
//! - Per-key RGB (ROG Flow / ROG Zephyrus — stub, device-model specific)
//!
//! ## Linux references (GPL-2.0-or-later)
//!
//! - `drivers/platform/x86/asus-wmi.c` — core WMI layer.
//!   - `asus_wmi_call_handler()` — WMI method invocation.
//!   - `asus_nb_wmi_event_handler()` — event dispatch.
//!   - `asus_wmi_set_devstate()` — device state setter.
//! - `drivers/platform/x86/asus-nb-wmi.c` — NB-specific hotkey table.
//!   - `asus_nb_wmi_keymap[]` — hotkey code → KEY_* table (line ~93).

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_input::{push_key, KeyCode};

// ── ASUS WMI GUID ─────────────────────────────────────────────────────

/// ASUS WMI method/event GUID.
/// Reference: `asus-wmi.c` line 68 `#define ASUS_WMI_MGMT_GUID`.
pub const ASUS_WMI_GUID: &str = "97845ED0-4E6D-11DE-8A39-0800200C9A66";

// ── ASUS WMI device IDs (DEVID) ───────────────────────────────────────

/// Device IDs: `bios_args.arg0` of `asus_wmi_set_devstate` / DSTS.
/// Reference: `asus-wmi.c::ASUS_WMI_DEVID_*` constants.
pub const DEVID_KBD_BACKLIGHT: u32 = 0x00050021;
pub const DEVID_TOUCHPAD: u32 = 0x00100011;
pub const DEVID_WLAN: u32 = 0x00010011;
pub const DEVID_BLUETOOTH: u32 = 0x00010013;
pub const DEVID_GPU_MUX: u32 = 0x00090016; // Optimus/MUX switch
/// `ASUS_WMI_DEVID_DGPU`: discrete GPU on/off (`dgpu_disable`).
pub const DEVID_DGPU: u32 = 0x00090020;
pub const DEVID_THERMAL_CTRL: u32 = 0x00120075;
pub const DEVID_FAN_BOOST: u32 = 0x00110018;

// ── WMI method ids ────────────────────────────────────────────────────

/// `ASUS_WMI_METHODID_DSTS`: device status.
pub const METHODID_DSTS: u32 = 0x5354_5344;
/// `ASUS_WMI_METHODID_DCTS`: device status on `_UID` "ASUSWMI" firmware.
pub const METHODID_DCTS: u32 = 0x5354_4344;
/// `ASUS_WMI_METHODID_DEVS`: device set.
pub const METHODID_DEVS: u32 = 0x5356_4544;
/// `ASUS_WMI_UNSUPPORTED_METHOD`.
pub const UNSUPPORTED_METHOD: u32 = 0xFFFF_FFFE;
/// `ASUS_WMI_DSTS_PRESENCE_BIT`.
pub const DSTS_PRESENCE_BIT: u32 = 0x0001_0000;
/// `ASUS_WMI_DSTS_STATUS_BIT`: the device is on.
pub const DSTS_STATUS_BIT: u32 = 0x0000_0001;
/// `ASUS_WMI_DSTS_UNKNOWN_BIT`: the firmware does not know whether it is.
pub const DSTS_UNKNOWN_BIT: u32 = 0x0000_0002;

// ── Thermal throttle policy ───────────────────────────────────────────

/// ASUS thermal throttle policy: the values written to
/// `ASUS_WMI_DEVID_THROTTLE_THERMAL_POLICY`.
/// Reference: `asus-wmi.c` `ASUS_THROTTLE_THERMAL_POLICY_DEFAULT` (0),
/// `_OVERBOOST` (1), `_SILENT` (2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThrottlePolicy {
    /// Balanced (`ASUS_THROTTLE_THERMAL_POLICY_DEFAULT`).
    Balanced = 0,
    /// Turbo / performance (`_OVERBOOST`).
    Turbo = 1,
    /// Quiet / power-save (`_SILENT`).
    Quiet = 2,
}

static THROTTLE_POLICY: AtomicU32 = AtomicU32::new(ThrottlePolicy::Balanced as u32);

/// Get the current throttle thermal policy (the last one written; the
/// firmware has no read for it).
pub fn throttle_policy() -> ThrottlePolicy {
    match THROTTLE_POLICY.load(Ordering::Relaxed) {
        1 => ThrottlePolicy::Turbo,
        2 => ThrottlePolicy::Quiet,
        _ => ThrottlePolicy::Balanced,
    }
}

/// Set the throttle thermal policy by writing `DEVID_THERMAL_CTRL`.
///
/// Reference: `asus-wmi.c::throttle_thermal_policy_write()` — the mode
/// is recorded first, then `asus_wmi_set_devstate`; a result other
/// than 1 is EIO.
///
/// LINUX-GAP: Vivobooks that expose
/// `ASUS_WMI_DEVID_THROTTLE_THERMAL_POLICY_VIVO` (other value order) are
/// not handled; the profile registers only where the standard devid is
/// present.
pub fn set_throttle_policy(policy: ThrottlePolicy) -> Result<(), AsusWmiError> {
    THROTTLE_POLICY.store(policy as u32, Ordering::Release);
    match set_devstate(DEVID_THERMAL_CTRL, policy as u32)? {
        1 => Ok(()),
        _ => Err(AsusWmiError::Io),
    }
}

// ── Fan curve ─────────────────────────────────────────────────────────

/// A 4-point fan curve setpoint.
/// Each element is `(temp_celsius, fan_pct)`.
/// Reference: `asus-wmi.c` ROG fan curve implementation (~line 1100).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FanCurve {
    pub points: [(u8, u8); 4],
}

impl FanCurve {
    /// Construct a fan curve from four `(temp, pct)` setpoints.
    pub const fn new(p0: (u8, u8), p1: (u8, u8), p2: (u8, u8), p3: (u8, u8)) -> Self {
        Self {
            points: [p0, p1, p2, p3],
        }
    }

    /// Interpolate fan speed percentage for a given temperature.
    ///
    /// Linear interpolation between the two closest setpoints.
    /// Below the lowest point returns the lowest fan pct;
    /// above the highest returns 100%.
    pub fn interpolate(&self, temp_c: u8) -> u8 {
        let pts = &self.points;
        if temp_c <= pts[0].0 {
            return pts[0].1;
        }
        if temp_c >= pts[3].0 {
            return 100;
        }
        for i in 0..3 {
            let (t0, f0) = pts[i];
            let (t1, f1) = pts[i + 1];
            if temp_c >= t0 && temp_c <= t1 {
                let range = (t1 - t0) as u32;
                let step = (temp_c - t0) as u32;
                let fan_range = (f1 as i32) - (f0 as i32);
                let fan = f0 as i32 + (fan_range * step as i32 / range as i32);
                return fan.clamp(0, 100) as u8;
            }
        }
        pts[3].1
    }
}

static FAN_CURVE: narf_lib::sync::IrqSafeSpinLock<FanCurve> =
    narf_lib::sync::IrqSafeSpinLock::new(FanCurve {
        points: [(40, 20), (60, 40), (75, 70), (90, 100)],
    });

/// Get the current fan curve.
pub fn fan_curve() -> FanCurve {
    *FAN_CURVE.lock()
}

/// Set the ROG fan curve.
///
/// Reference: `asus-wmi.c` fan curve WMI method (`DEVID_FAN_BOOST`
/// extended curve write — ROG-specific WMI extension).
pub fn set_fan_curve(curve: FanCurve) {
    *FAN_CURVE.lock() = curve;
}

// ── Fan boost mode ────────────────────────────────────────────────

/// ASUS fan boost mode — the vendor's discrete fan actuator.
/// Reference: `asus-wmi.c::fan_boost_mode_set()` — writes the mode
/// via `asus_wmi_set_devstate(DEVID_FAN_BOOST, mode)`; the mode
/// values are the sysfs `fan_boost_mode` ABI (0/1/2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FanBoostMode {
    /// Firmware default fan behaviour.
    Normal = 0,
    /// Fans driven harder than the default curve.
    Overboost = 1,
    /// Fans held to the quiet profile.
    Silent = 2,
}

static FAN_BOOST_MODE: AtomicU32 = AtomicU32::new(0);

/// Get the current fan boost mode (last value set; `DEVID_FAN_BOOST`
/// is write-only, mirroring the throttle policy's readback shape).
pub fn fan_boost_mode() -> FanBoostMode {
    match FAN_BOOST_MODE.load(Ordering::Relaxed) {
        1 => FanBoostMode::Overboost,
        2 => FanBoostMode::Silent,
        _ => FanBoostMode::Normal,
    }
}

/// Set the fan boost mode by writing `DEVID_FAN_BOOST`.
///
/// Reference: `asus-wmi.c::fan_boost_mode_write()` — the mode is
/// recorded first, then `asus_wmi_set_devstate`; a result other than 1
/// is EIO.
pub fn set_fan_boost_mode(mode: FanBoostMode) -> Result<(), AsusWmiError> {
    FAN_BOOST_MODE.store(mode as u32, Ordering::Release);
    match set_devstate(DEVID_FAN_BOOST, mode as u32)? {
        1 => Ok(()),
        _ => Err(AsusWmiError::Io),
    }
}

// ── Optimus GPU power ─────────────────────────────────────────────────

static DGPU_ENABLED: AtomicBool = AtomicBool::new(true);

/// Return whether the discrete GPU is enabled (the last state written).
pub fn dgpu_enabled() -> bool {
    DGPU_ENABLED.load(Ordering::Relaxed)
}

/// Enable or disable the discrete GPU.
/// Reference: `asus-wmi.c::dgpu_disable_store()` — writes `disable`
/// (1 = dGPU off) to `ASUS_WMI_DEVID_DGPU`; a result above 1 is EIO.
/// (`DEVID_GPU_MUX` is the separate MUX mode, `gpu_mux_mode`.)
pub fn set_dgpu_enabled(enabled: bool) -> Result<(), AsusWmiError> {
    match set_devstate(DEVID_DGPU, u32::from(!enabled))? {
        r if r > 1 => Err(AsusWmiError::Io),
        _ => {
            DGPU_ENABLED.store(enabled, Ordering::Release);
            Ok(())
        }
    }
}

// ── WMI devstate helper ───────────────────────────────────────────────

/// An `asus_wmi_evaluate_method` failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AsusWmiError {
    /// `-EIO`: the WMI method failed (or no management GUID).
    Io,
    /// `-ENODEV`: the firmware returned `ASUS_WMI_UNSUPPORTED_METHOD`
    /// (or, from DSTS, `~0`).
    NoDevice,
}

/// `struct bios_args`: six packed little-endian u32s, `arg0`..`arg5`.
pub fn bios_args(arg0: u32, arg1: u32, arg2: u32) -> [u8; 24] {
    let mut args = [0u8; 24];
    args[0..4].copy_from_slice(&arg0.to_le_bytes());
    args[4..8].copy_from_slice(&arg1.to_le_bytes());
    args[8..12].copy_from_slice(&arg2.to_le_bytes());
    args
}

/// `asus_wmi_evaluate_method3` on the management method `wm` (the GUID's
/// `WMxx`): `wmi_evaluate_method(ASUS_WMI_MGMT_GUID, 0, method_id,
/// bios_args)`, i.e. `WMxx(0, method_id, Buffer(bios_args))`. An Integer
/// result is the return value (0 otherwise); `UNSUPPORTED_METHOD` is
/// ENODEV.
pub fn evaluate_method3_on(
    acpi: &dyn crate::battery_hook::AcpiMethods,
    wm: &str,
    method_id: u32,
    arg0: u32,
    arg1: u32,
    arg2: u32,
) -> Result<u32, AsusWmiError> {
    use narf_aml::Value;
    let out = acpi
        .evaluate(
            wm,
            &[
                Value::Integer(0),
                Value::Integer(u64::from(method_id)),
                Value::Buffer(narf_aml::shared_bytes(&bios_args(arg0, arg1, arg2))),
            ],
        )
        .map_err(|_| AsusWmiError::Io)?;
    let tmp = match out {
        Some(Value::Integer(v)) => v as u32,
        _ => 0,
    };
    if tmp == UNSUPPORTED_METHOD {
        return Err(AsusWmiError::NoDevice);
    }
    Ok(tmp)
}

/// The management GUID's `WMxx` method, when the GUID is enumerated.
pub fn mgmt_method() -> Option<alloc::string::String> {
    let want = crate::wmi_vendors::guid_str_to_bytes(ASUS_WMI_GUID)?;
    narf_aml::wmi::list_guids()
        .into_iter()
        .find(|g| g.guid == want)?
        .method_path()
}

/// `asus->dsts_id`, chosen at probe from the WMI device's `_UID`.
static DSTS_ID: AtomicU32 = AtomicU32::new(METHODID_DSTS);

/// `asus_wmi_evaluate_method(method_id, arg0, arg1, &retval)`.
pub fn evaluate_method(method_id: u32, arg0: u32, arg1: u32) -> Result<u32, AsusWmiError> {
    let wm = mgmt_method().ok_or(AsusWmiError::Io)?;
    evaluate_method3_on(
        &crate::battery_hook::AmlMethods,
        &wm,
        method_id,
        arg0,
        arg1,
        0,
    )
}

/// `asus_wmi_set_devstate`: `DEVS(dev_id, ctrl_param)`, returning the
/// firmware's result word.
pub fn set_devstate(dev_id: u32, ctrl: u32) -> Result<u32, AsusWmiError> {
    evaluate_method(METHODID_DEVS, dev_id, ctrl)
}

/// `asus_wmi_get_devstate`: DSTS (or DCTS) of `dev_id`; `~0` is ENODEV.
pub fn get_devstate(dev_id: u32) -> Result<u32, AsusWmiError> {
    match evaluate_method(DSTS_ID.load(Ordering::Acquire), dev_id, 0)? {
        u32::MAX => Err(AsusWmiError::NoDevice),
        v => Ok(v),
    }
}

/// `asus_wmi_dev_is_present`.
pub fn dev_is_present(dev_id: u32) -> bool {
    get_devstate(dev_id).is_ok_and(|v| v & DSTS_PRESENCE_BIT != 0)
}

/// `asus_wmi_get_devstate_simple`: whether a device that is present is on,
/// `None` if it is not present or the firmware does not know.
fn devstate_simple(dev_id: u32) -> Option<bool> {
    devstate_status(get_devstate(dev_id).ok()?)
}

/// `asus_wmi_get_devstate_bits` of [`DSTS_STATUS_BIT`].
pub(crate) fn devstate_status(state: u32) -> Option<bool> {
    let known = state & DSTS_PRESENCE_BIT != 0 && state & DSTS_UNKNOWN_BIT == 0;
    known.then_some(state & DSTS_STATUS_BIT != 0)
}

/// `asus_new_rfkill`: a radio that is not present is skipped, and one that is
/// has the soft block that the firmware kept.
fn new_rfkill(
    name: &str,
    rtype: crate::rfkill::RadioType,
    dev_id: u32,
    set_block: crate::rfkill::SetBlockFn,
) {
    if let Some(on) = devstate_simple(dev_id) {
        let state = crate::rfkill::RadioState {
            soft_blocked: !on,
            hard_blocked: false,
        };
        crate::rfkill::register_persistent_radio(name, rtype, Some(set_block), state);
    }
}

/// `asus_wmi_platform_init`'s DSTS choice: `_UID` "ASUSWMI" uses DCTS,
/// any other `_UID` DSTS; no `_UID` fails the probe.
pub fn dsts_id_for_uid(uid: Option<&narf_aml::Value>) -> Option<u32> {
    match uid? {
        narf_aml::Value::String(s) if s == "ASUSWMI" => Some(METHODID_DCTS),
        _ => Some(METHODID_DSTS),
    }
}

// ── ASUS hotkey decoder ───────────────────────────────────────────────

/// Decode an ASUS NB WMI hotkey event value to a `KeyCode`.
///
/// Reference: `asus-nb-wmi.c::asus_nb_wmi_keymap[]` sparse keymap.
/// Key codes are raw ASUS WMI event integers delivered via the WMI
/// event GUID. The `_WED` method returns the key code as an integer.
pub fn asus_keycode(code: u32) -> Option<KeyCode> {
    match code {
        0x30 => Some(KeyCode::VolumeUp),
        0x31 => Some(KeyCode::VolumeDown),
        0x32 => Some(KeyCode::Mute),
        // 0x33: mic-mute. Linux maps this to KEY_F20, which
        // userspace binds to mic-mute; NARF has no F20 key, so the
        // distinct KEY_MICMUTE is the faithful code (previously
        // conflated with speaker mute).
        0x33 => Some(KeyCode::MicMute),
        0x34 => Some(KeyCode::BrightnessUp),
        0x35 => Some(KeyCode::BrightnessDown),
        // 0x36: display toggle
        0x39 => Some(KeyCode::VolumeDown), // KEY_VOLUMEDOWN per asus-nb-wmi keymap
        0x3b => Some(KeyCode::BrightnessUp),
        0x3c => Some(KeyCode::BrightnessDown),
        0x3d => Some(KeyCode::KbdIlluminationToggle),
        0x3e => Some(KeyCode::KbdIlluminationDown),
        0x3f => Some(KeyCode::KbdIlluminationUp),
        0x5c => Some(KeyCode::RfKill), // airplane mode
        0x7d => Some(KeyCode::WLan),
        _ => None,
    }
}

// ── Statistics ────────────────────────────────────────────────────────

static EVENT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Number of ASUS WMI events processed.
pub fn event_count() -> u32 {
    EVENT_COUNT.load(Ordering::Relaxed)
}

// ── WMI event handler ─────────────────────────────────────────────────

fn on_asus_event(ev: &narf_aml::wmi::WmiEvent) {
    EVENT_COUNT.fetch_add(1, Ordering::Relaxed);

    // ASUS events carry a u32 key code via _WED as an integer.
    let code: u32 = match ev.data.as_ref() {
        Some(narf_aml::Value::Integer(n)) => *n as u32,
        Some(narf_aml::Value::Buffer(b)) if b.len() >= 4 => {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
        _ => return,
    };

    if code == 0x5c {
        // Airplane-mode key: in addition to the keycode, drive the
        // rfkill core so the key changes actual radio state.
        crate::rfkill::toggle_all();
    }

    if let Some(kc) = asus_keycode(code) {
        let _ = push_key(kc, true);
        let _ = push_key(kc, false);
    }
}

// ── Init ──────────────────────────────────────────────────────────────

/// Radio switch for the rfkill core: WLAN via `DEVID_WLAN`,
/// Bluetooth via `DEVID_BLUETOOTH`. ASUS WMI has no hard-block
/// read for these DEVIDs in `asus-wmi.c`'s rfkill poll, so state
/// starts as the firmware has it and tracks software writes.
/// Reference: `asus-wmi.c::asus_wmi_rfkill_ops` / set_devstate.
fn rfkill_set_wlan(blocked: bool) -> bool {
    set_devstate(DEVID_WLAN, u32::from(!blocked)).is_ok()
}

fn rfkill_set_bluetooth(blocked: bool) -> bool {
    set_devstate(DEVID_BLUETOOTH, u32::from(!blocked)).is_ok()
}

fn profile_get() -> Option<crate::platform_profile::PlatformProfile> {
    use crate::platform_profile::PlatformProfile as P;
    // DEVID_THERMAL_CTRL is write-only in asus-wmi.c (no get
    // devstate is ever issued for the throttle policy), so the
    // get returns the last-set policy, as documented for
    // write-only backends in `crate::platform_profile`.
    Some(match throttle_policy() {
        ThrottlePolicy::Quiet => P::Quiet,
        ThrottlePolicy::Balanced => P::Balanced,
        ThrottlePolicy::Turbo => P::Performance,
    })
}

fn profile_set(p: crate::platform_profile::PlatformProfile) -> bool {
    use crate::platform_profile::PlatformProfile as P;
    let policy = match p {
        P::Quiet => ThrottlePolicy::Quiet,
        P::Balanced => ThrottlePolicy::Balanced,
        P::Performance => ThrottlePolicy::Turbo,
        _ => return false,
    };
    set_throttle_policy(policy).is_ok()
}

/// Initialise the ASUS WMI platform driver.
/// Reference: `asus-wmi.c::asus_wmi_add()` — `asus_wmi_platform_init`
/// (the `_UID` DSTS choice; no `_UID` fails the probe), then each
/// feature registers only where its devid is present.
pub fn init() {
    use crate::battery_hook::AcpiMethods;
    let Some(want) = crate::wmi_vendors::guid_str_to_bytes(ASUS_WMI_GUID) else {
        return;
    };
    let Some(g) = narf_aml::wmi::list_guids()
        .into_iter()
        .find(|g| g.guid == want)
    else {
        return;
    };
    let uid = crate::battery_hook::AmlMethods
        .evaluate(&alloc::format!("{}._UID", g.device_path), &[])
        .ok()
        .flatten();
    let Some(dsts_id) = dsts_id_for_uid(uid.as_ref()) else {
        return;
    };
    DSTS_ID.store(dsts_id, Ordering::Release);
    narf_aml::wmi::subscribe_event(&g, on_asus_event);
    new_rfkill(
        "asus-wlan",
        crate::rfkill::RadioType::Wlan,
        DEVID_WLAN,
        rfkill_set_wlan,
    );
    new_rfkill(
        "asus-bluetooth",
        crate::rfkill::RadioType::Bluetooth,
        DEVID_BLUETOOTH,
        rfkill_set_bluetooth,
    );
    // `platform_profile_setup`: only with the throttle policy devid,
    // and the default policy is written at probe.
    if dev_is_present(DEVID_THERMAL_CTRL) {
        use crate::platform_profile::PlatformProfile as P;
        const CHOICES: &[P] = &[P::Quiet, P::Balanced, P::Performance];
        crate::platform_profile::register_backend(crate::platform_profile::ProfileBackend {
            name: "asus-wmi",
            choices: CHOICES,
            get: profile_get,
            set: profile_set,
        });
        let _ = set_throttle_policy(ThrottlePolicy::Balanced);
    }
    // `asus_wmi_battery_init`: the RSOC charge threshold.
    if let Some(wm) = g.method_path() {
        let _ = crate::battery_charge::asus::register(&wm, dsts_id);
    }
}

// ── Test helpers ──────────────────────────────────────────────────────

/// Reset ASUS WMI driver state for tests.
#[doc(hidden)]
pub fn __test_reset() {
    EVENT_COUNT.store(0, Ordering::Relaxed);
    THROTTLE_POLICY.store(ThrottlePolicy::Balanced as u32, Ordering::Relaxed);
    DSTS_ID.store(METHODID_DSTS, Ordering::Relaxed);
    FAN_BOOST_MODE.store(0, Ordering::Relaxed);
    DGPU_ENABLED.store(true, Ordering::Relaxed);
    *FAN_CURVE.lock() = FanCurve {
        points: [(40, 20), (60, 40), (75, 70), (90, 100)],
    };
}
