// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware-described GPIO and PWM LEDs: the kernel half of the
//! loadable `leds-gpio` and `leds-pwm` drivers.
//!
//! Linux's `leds-gpio` and `leds-pwm` bind a `gpio-leds` / `pwm-leds`
//! Devicetree node and register one LED per child, each wired to the
//! GPIO line or PWM channel its `gpios` / `pwms` property names. In
//! NARF the board description and the hardware stay in the kernel and
//! the LED driver itself is a module:
//!
//! * The builtin `gpio-leds` / `pwm-leds` DT drivers decode each child
//!   into an [`FwLed`] (name, default trigger and state, polarity, the
//!   line or channel) and keep it in a table. Nothing is registered
//!   with the LED class here.
//! * A module lists the table (`narf_led_fw_count`,
//!   `narf_led_fw_describe`), claims an entry (`narf_led_fw_claim`),
//!   registers the LED through `narf_led_register`, and drives the
//!   line or channel it claimed (`narf_led_fw_drive`). A module never
//!   gets a GPIO controller or PWM device handle, and it can drive only
//!   what the firmware described and it claimed.
//!
//! References (GPL-2.0-or-later):
//! - `drivers/leds/leds-gpio.c` — `gpio_leds_create`, `create_gpio_led`.
//! - `drivers/leds/leds-pwm.c` — `led_pwm_create_fwnode`, `led_pwm_set`.
//! - `drivers/leds/led-core.c` — `led_compose_name`, `led_colors[]`.
//! - `Documentation/devicetree/bindings/leds/leds-gpio.yaml`,
//!   `leds-pwm.yaml`, `common.yaml`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use narf_lib::sync::SharedRegistryLock;
use narf_pwm::{Polarity, PwmConfig};

/// Table kind: a `gpio-leds` child.
pub const KIND_GPIO: u32 = 0;
/// Table kind: a `pwm-leds` child.
pub const KIND_PWM: u32 = 1;

/// Linux's `LED_FULL`, the `pwm-leds` `max-brightness` default.
pub const PWM_DEFAULT_MAX: u32 = 255;

/// Linux `led_colors[]`, indexed by `LED_COLOR_ID_*`
/// (`include/dt-bindings/leds/common.h`).
const LED_COLORS: [&str; 15] = [
    "white",
    "red",
    "green",
    "blue",
    "amber",
    "violet",
    "yellow",
    "ir",
    "multicolor",
    "rgb",
    "purple",
    "orange",
    "pink",
    "cyan",
    "lime",
];

/// `default-state` of a firmware LED (`common.yaml`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FwDefaultState {
    /// `"off"` (also the default when absent).
    Off,
    /// `"on"`.
    On,
    /// `"keep"`: leave the hardware as firmware left it.
    Keep,
}

impl FwDefaultState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Keep => "keep",
        }
    }
}

/// Where a firmware LED's light comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FwLedSource {
    /// A GPIO line on the controller registered under `controller`
    /// (the controller's DT node path, which is how DT GPIO drivers
    /// name themselves in `narf_drivers_gpio::registry`).
    Gpio {
        controller: String,
        pin: u16,
        /// `GPIO_ACTIVE_LOW` in the specifier's flags cell.
        active_low: bool,
    },
    /// A PWM channel on the controller registered under `phandle` in
    /// `narf_pwm`'s registry.
    Pwm {
        phandle: u32,
        channel: u32,
        period_ns: u64,
        /// `PWM_POLARITY_INVERTED` in the specifier's flags cell.
        inverted: bool,
        /// The child's `active-low` property (the driver inverts the
        /// duty itself, as `led_pwm_set` does).
        active_low: bool,
        max_brightness: u32,
    },
}

/// One firmware-described LED.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwLed {
    /// The child node's path: the table's de-duplication key.
    pub node: String,
    /// The class-device name (`led_compose_name`).
    pub name: String,
    /// `linux,default-trigger` (empty for none).
    pub default_trigger: String,
    pub default_state: FwDefaultState,
    pub source: FwLedSource,
}

impl FwLed {
    fn kind(&self) -> u32 {
        match self.source {
            FwLedSource::Gpio { .. } => KIND_GPIO,
            FwLedSource::Pwm { .. } => KIND_PWM,
        }
    }

    /// The `key=value` lines `narf_led_fw_describe` hands a module.
    /// Names and triggers never hold a newline (decode refuses them).
    pub fn describe(&self) -> String {
        let mut s = format!(
            "name={}\ndefault-state={}\n",
            self.name,
            self.default_state.as_str()
        );
        if !self.default_trigger.is_empty() {
            s.push_str(&format!("trigger={}\n", self.default_trigger));
        }
        match &self.source {
            FwLedSource::Gpio { active_low, .. } => {
                s.push_str(&format!(
                    "active-low={}\nmax-brightness=1\n",
                    *active_low as u8
                ));
            }
            FwLedSource::Pwm {
                period_ns,
                active_low,
                max_brightness,
                ..
            } => {
                s.push_str(&format!(
                    "active-low={}\nmax-brightness={}\nperiod-ns={}\n",
                    *active_low as u8, max_brightness, period_ns
                ));
            }
        }
        s
    }
}

struct Entry {
    led: FwLed,
    /// Claiming module's owner id; 0 = unclaimed.
    owner: u64,
}

static TABLE: SharedRegistryLock<Vec<Entry>> = SharedRegistryLock::new(Vec::new());

/// Position in `TABLE` of the `index`-th entry of `kind`.
fn position(table: &[Entry], kind: u32, index: u32) -> Option<usize> {
    table
        .iter()
        .enumerate()
        .filter(|(_, e)| e.led.kind() == kind)
        .nth(index as usize)
        .map(|(i, _)| i)
}

/// Add `led` to the table. A node already in the table is left as is
/// (a re-probe of the same board description adds nothing). Returns
/// whether it was added.
pub fn add(led: FwLed) -> bool {
    let mut t = TABLE.lock();
    if t.iter().any(|e| e.led.node == led.node) {
        return false;
    }
    t.push(Entry { led, owner: 0 });
    true
}

/// Number of table entries of `kind`.
pub fn count(kind: u32) -> usize {
    TABLE.lock().iter().filter(|e| e.led.kind() == kind).count()
}

/// The `index`-th entry of `kind`.
pub fn get(kind: u32, index: u32) -> Option<FwLed> {
    let t = TABLE.lock();
    position(&t, kind, index).map(|i| t[i].led.clone())
}

/// Why a claim was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// No such entry.
    NoEntry,
    /// Another module holds it.
    Busy,
    /// Its controller is not registered yet (`-EPROBE_DEFER`).
    Defer,
    /// The controller exists but has no such line or channel.
    Invalid,
}

/// Claim entry `index` of `kind` for `owner`. Claiming an entry the
/// owner already holds succeeds again.
pub fn claim(kind: u32, index: u32, owner: u64) -> Result<(), ClaimError> {
    let mut t = TABLE.lock();
    let i = position(&t, kind, index).ok_or(ClaimError::NoEntry)?;
    if t[i].owner != 0 && t[i].owner != owner {
        return Err(ClaimError::Busy);
    }
    match &t[i].led.source {
        FwLedSource::Gpio {
            controller, pin, ..
        } => {
            let ctrl = narf_drivers_gpio::registry::find(controller).ok_or(ClaimError::Defer)?;
            if *pin >= ctrl.pin_count() {
                return Err(ClaimError::Invalid);
            }
        }
        FwLedSource::Pwm {
            phandle, channel, ..
        } => {
            let dev = narf_pwm::lookup_controller(*phandle).ok_or(ClaimError::Defer)?;
            if *channel >= dev.channel_count() {
                return Err(ClaimError::Invalid);
            }
        }
    }
    t[i].owner = owner;
    Ok(())
}

/// Release entry `index` of `kind` if `owner` holds it.
pub fn release(kind: u32, index: u32, owner: u64) -> bool {
    let mut t = TABLE.lock();
    match position(&t, kind, index) {
        Some(i) if t[i].owner == owner && owner != 0 => {
            t[i].owner = 0;
            true
        }
        _ => false,
    }
}

/// Release every entry `owner` holds (module unload backstop).
pub fn release_owner(owner: u64) {
    if owner == 0 {
        return;
    }
    for e in TABLE.lock().iter_mut().filter(|e| e.owner == owner) {
        e.owner = 0;
    }
}

/// The owner holding entry `index` of `kind` (0 when unclaimed).
pub fn owner_of(kind: u32, index: u32) -> Option<u64> {
    let t = TABLE.lock();
    position(&t, kind, index).map(|i| t[i].owner)
}

/// Why a drive was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DriveError {
    NoEntry,
    /// The caller does not hold the entry.
    NotClaimed,
    /// The controller went away or refused the write.
    Hardware,
}

/// Drive entry `index` of `kind`, which `owner` must hold.
///
/// * GPIO: `value != 0` drives the line high, `0` low (the raw level;
///   the driver applies `active-low` itself).
/// * PWM: `value` is the duty cycle in ns (capped at the period); the
///   channel is programmed with the described period and polarity and
///   left enabled, as `led_pwm_set` keeps it on.
pub fn drive(kind: u32, index: u32, owner: u64, value: u64) -> Result<(), DriveError> {
    let source = {
        let t = TABLE.lock();
        let i = position(&t, kind, index).ok_or(DriveError::NoEntry)?;
        if owner == 0 || t[i].owner != owner {
            return Err(DriveError::NotClaimed);
        }
        t[i].led.source.clone()
    };
    match source {
        FwLedSource::Gpio {
            controller, pin, ..
        } => {
            let ctrl =
                narf_drivers_gpio::registry::find(&controller).ok_or(DriveError::Hardware)?;
            ctrl.set_pin(pin, value != 0)
                .map_err(|_| DriveError::Hardware)
        }
        FwLedSource::Pwm {
            phandle,
            channel,
            period_ns,
            inverted,
            ..
        } => {
            let dev = narf_pwm::lookup_controller(phandle).ok_or(DriveError::Hardware)?;
            let cfg = PwmConfig {
                frequency_hz: (1_000_000_000u64 / period_ns.max(1)) as u32,
                duty_cycle_ns: value.min(period_ns),
                polarity: if inverted {
                    Polarity::Inversed
                } else {
                    Polarity::Normal
                },
            };
            poll_once(dev.set_config(channel, &cfg)).map_err(|_| DriveError::Hardware)?;
            poll_once(dev.enable(channel)).map_err(|_| DriveError::Hardware)
        }
    }
}

/// Poll a PWM future once. The PWM drivers' async methods are register
/// writes behind an async facade that complete on the first poll; a
/// future that is still pending has submitted its write.
fn poll_once<T, E>(fut: impl Future<Output = Result<T, E>>) -> Result<(), E> {
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(|p| RawWaker::new(p, &VTABLE), |_| {}, |_| {}, |_| {});
    // SAFETY: the vtable's functions are no-ops over a null pointer,
    // and the waker does not outlive this call.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = core::pin::pin!(fut);
    match Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(Ok(_)) | Poll::Pending => Ok(()),
        Poll::Ready(Err(e)) => Err(e),
    }
}

/// Test helper: empty the table.
#[doc(hidden)]
pub fn __reset_for_test() {
    TABLE.lock().clear();
}

// ── Devicetree decode ───────────────────────────────────────────────

/// Why a `gpio-leds` / `pwm-leds` node did not decode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// No node at the path, or it lacks the compatible.
    NotOurs,
    /// A child's specifier or properties are malformed.
    BadChild,
}

#[derive(Default)]
struct ChildProps {
    path: String,
    unit_name: String,
    disabled: bool,
    label: Option<String>,
    color: Option<u32>,
    function: Option<String>,
    func_enum: Option<u32>,
    trigger: Option<String>,
    default_state: Option<String>,
    spec: Option<Vec<u8>>,
    max_brightness: Option<u32>,
    active_low: bool,
}

fn path_string(path: &narf_firmware_fdt::Path<'_>) -> String {
    let mut p = String::new();
    for i in 0..path.depth() as usize {
        p.push('/');
        p.push_str(path.segment(i).unwrap_or(""));
    }
    if p.is_empty() {
        p.push('/');
    }
    p
}

fn str_prop(value: &[u8]) -> Option<String> {
    let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
    core::str::from_utf8(&value[..end]).ok().map(String::from)
}

fn u32_prop(value: &[u8]) -> Option<u32> {
    if value.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

/// The node at `path` carries `compat`, and its direct children's
/// properties (`spec_prop` names the `gpios` / `pwms` specifier).
fn collect(blob: &[u8], path: &str, compat: &str, spec_prop: &str) -> Option<Vec<ChildProps>> {
    let mut ours = false;
    let mut children: Vec<ChildProps> = Vec::new();
    let depth = if path == "/" {
        0
    } else {
        path.matches('/').count()
    };
    narf_firmware_fdt::walk_nodes(blob, |node_path, props| {
        let p = path_string(node_path);
        if p == path {
            for (name, value) in props {
                if name == "compatible" && narf_firmware_fdt::compatible_matches(value, compat) {
                    ours = true;
                }
            }
            return;
        }
        if node_path.depth() as usize != depth + 1 {
            return;
        }
        let parent_ok = if path == "/" {
            true
        } else {
            p.starts_with(path) && p.as_bytes().get(path.len()) == Some(&b'/')
        };
        if !parent_ok {
            return;
        }
        let mut c = ChildProps {
            unit_name: String::from(node_path.last_segment()),
            path: p,
            ..ChildProps::default()
        };
        c.disabled = narf_firmware_fdt::node_status(props) != narf_firmware_fdt::Status::Okay;
        for (name, value) in props {
            match name {
                "label" => c.label = str_prop(value),
                "color" => c.color = u32_prop(value),
                "function" => c.function = str_prop(value),
                "function-enumerator" => c.func_enum = u32_prop(value),
                "linux,default-trigger" => c.trigger = str_prop(value),
                "default-state" => c.default_state = str_prop(value),
                "max-brightness" => c.max_brightness = u32_prop(value),
                "active-low" => c.active_low = true,
                n if n == spec_prop => c.spec = Some(value.to_vec()),
                _ => {}
            }
        }
        children.push(c);
    });
    ours.then_some(children)
}

/// `led_compose_name` for a DT LED with no device-name prefix (the
/// `gpio-leds` / `pwm-leds` case): `label`, else `color:function[-N]`,
/// else the node name without its unit address.
fn compose_name(c: &ChildProps) -> Option<String> {
    let name = if let Some(l) = &c.label {
        l.clone()
    } else if c.color.is_some() || c.function.is_some() {
        let color = match c.color {
            Some(id) => *LED_COLORS.get(id as usize)?,
            None => "",
        };
        let function = c.function.as_deref().unwrap_or("");
        match c.func_enum {
            Some(n) => format!("{color}:{function}-{n}"),
            None => format!("{color}:{function}"),
        }
    } else {
        String::from(c.unit_name.split('@').next().unwrap_or(""))
    };
    // A sysfs directory name: no separators, no control characters.
    if name.is_empty() || name.chars().any(|ch| ch == '/' || ch.is_control()) {
        return None;
    }
    Some(name)
}

fn default_state(c: &ChildProps) -> Option<FwDefaultState> {
    match c.default_state.as_deref() {
        None | Some("off") => Some(FwDefaultState::Off),
        Some("on") => Some(FwDefaultState::On),
        Some("keep") => Some(FwDefaultState::Keep),
        Some(_) => None,
    }
}

fn trigger(c: &ChildProps) -> Option<String> {
    let t = c.trigger.clone().unwrap_or_default();
    if t.chars().any(|ch| ch.is_control() || ch == ' ') {
        return None;
    }
    Some(t)
}

fn be_cells(spec: &[u8]) -> Option<Vec<u32>> {
    if spec.is_empty() || spec.len() % 4 != 0 {
        return None;
    }
    Some(
        spec.chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    )
}

/// The provider node's path and its `cells_prop` (`#gpio-cells`,
/// `#pwm-cells`) for `phandle`.
fn provider(blob: &[u8], phandle: u32, cells_prop: &str) -> Option<(String, u32)> {
    let mut out = None;
    narf_firmware_fdt::for_phandle(blob, phandle, |path, props, _| {
        let cells = narf_firmware_fdt::prop_u32(props, cells_prop);
        out = Some((path_string(path), cells));
    });
    let (path, cells) = out?;
    Some((path, cells?))
}

/// Decode the `gpio-leds` node at `path`: one [`FwLed`] per enabled
/// child, in node order (`gpio_leds_create`).
pub fn decode_gpio_leds(blob: &[u8], path: &str) -> Result<Vec<FwLed>, DecodeError> {
    let children = collect(blob, path, "gpio-leds", "gpios").ok_or(DecodeError::NotOurs)?;
    let mut out = Vec::new();
    for c in children.iter().filter(|c| !c.disabled) {
        let cells = be_cells(c.spec.as_deref().ok_or(DecodeError::BadChild)?)
            .ok_or(DecodeError::BadChild)?;
        let (controller, n) =
            provider(blob, cells[0], "#gpio-cells").ok_or(DecodeError::BadChild)?;
        // One specifier: the phandle plus `#gpio-cells` cells (the
        // line, then flags when there are two).
        if !(1..=2).contains(&n) || cells.len() != 1 + n as usize {
            return Err(DecodeError::BadChild);
        }
        let pin = u16::try_from(cells[1]).map_err(|_| DecodeError::BadChild)?;
        let active_low = n == 2 && cells[2] & 1 != 0;
        out.push(FwLed {
            node: c.path.clone(),
            name: compose_name(c).ok_or(DecodeError::BadChild)?,
            default_trigger: trigger(c).ok_or(DecodeError::BadChild)?,
            default_state: default_state(c).ok_or(DecodeError::BadChild)?,
            source: FwLedSource::Gpio {
                controller,
                pin,
                active_low,
            },
        });
    }
    Ok(out)
}

/// Decode the `pwm-leds` node at `path`: one [`FwLed`] per enabled
/// child, in node order (`led_pwm_create_fwnode`).
pub fn decode_pwm_leds(blob: &[u8], path: &str) -> Result<Vec<FwLed>, DecodeError> {
    let children = collect(blob, path, "pwm-leds", "pwms").ok_or(DecodeError::NotOurs)?;
    let mut out = Vec::new();
    for c in children.iter().filter(|c| !c.disabled) {
        let cells = be_cells(c.spec.as_deref().ok_or(DecodeError::BadChild)?)
            .ok_or(DecodeError::BadChild)?;
        let (_, n) = provider(blob, cells[0], "#pwm-cells").ok_or(DecodeError::BadChild)?;
        // The channel and period, then the flags with three cells.
        if !(2..=3).contains(&n) || cells.len() != 1 + n as usize {
            return Err(DecodeError::BadChild);
        }
        let period_ns = cells[2] as u64;
        let max_brightness = c.max_brightness.unwrap_or(PWM_DEFAULT_MAX);
        if period_ns == 0 || max_brightness == 0 {
            return Err(DecodeError::BadChild);
        }
        out.push(FwLed {
            node: c.path.clone(),
            name: compose_name(c).ok_or(DecodeError::BadChild)?,
            default_trigger: trigger(c).ok_or(DecodeError::BadChild)?,
            default_state: default_state(c).ok_or(DecodeError::BadChild)?,
            source: FwLedSource::Pwm {
                phandle: cells[0],
                channel: cells[1],
                period_ns,
                inverted: n == 3 && cells[3] & 1 != 0,
                active_low: c.active_low,
                max_brightness,
            },
        });
    }
    Ok(out)
}

fn probe_into_table(decoded: Result<Vec<FwLed>, DecodeError>) -> Result<(), narf_bus::ProbeError> {
    let leds = decoded.map_err(|e| match e {
        DecodeError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DecodeError::BadChild => narf_bus::ProbeError::BadDevice,
    })?;
    if leds.is_empty() {
        // `gpio_leds_create` / `led_pwm_probe`: no LEDs is -ENODEV.
        return Err(narf_bus::ProbeError::BadDevice);
    }
    for led in leds {
        add(led);
    }
    Ok(())
}

/// `gpio-leds` DT probe: add the node's LEDs to the table.
pub fn gpio_leds_dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    probe_into_table(decode_gpio_leds(blob, path))
}

/// `pwm-leds` DT probe: add the node's LEDs to the table.
pub fn pwm_leds_dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    probe_into_table(decode_pwm_leds(blob, path))
}

/// DT-match driver names.
pub const GPIO_LEDS_DT_DRIVER: &str = "leds-gpio-fw";
pub const PWM_LEDS_DT_DRIVER: &str = "leds-pwm-fw";

static GPIO_LEDS_COMPAT: [&str; 1] = ["gpio-leds"];
static PWM_LEDS_COMPAT: [&str; 1] = ["pwm-leds"];

/// Claim the `gpio-leds` and `pwm-leds` compatibles in the bus DT-match
/// table; the `Stage::Device` walk fills the table from each node.
pub fn register_dt_drivers() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: GPIO_LEDS_DT_DRIVER,
        compatible: &GPIO_LEDS_COMPAT,
        probe: gpio_leds_dt_probe,
    });
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: PWM_LEDS_DT_DRIVER,
        compatible: &PWM_LEDS_COMPAT,
        probe: pwm_leds_dt_probe,
    });
}

// ── Test doubles shared with the module end-to-end tests ───────────

/// A GPIO controller and a PWM device that record what was written.
#[doc(hidden)]
pub mod testing {
    extern crate alloc;

    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec::Vec;

    use async_trait::async_trait;
    use narf_drivers_gpio::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_pwm::{PwmConfig, PwmDevice, PwmError};

    /// A GPIO controller with `pins` output lines.
    #[derive(Debug)]
    pub struct FakeGpio {
        name: String,
        levels: IrqSafeSpinLock<Vec<bool>>,
    }

    impl FakeGpio {
        pub fn new(name: &str, pins: u16) -> Self {
            Self {
                name: String::from(name),
                levels: IrqSafeSpinLock::new(alloc::vec![false; pins as usize]),
            }
        }

        /// Level of `pin` last driven.
        pub fn level(&self, pin: u16) -> bool {
            self.levels
                .lock()
                .get(pin as usize)
                .copied()
                .unwrap_or(false)
        }
    }

    impl GpioController for FakeGpio {
        fn name(&self) -> &str {
            &self.name
        }

        fn pin_count(&self) -> u16 {
            self.levels.lock().len() as u16
        }

        fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
            self.levels
                .lock()
                .get(pin as usize)
                .copied()
                .ok_or(GpioError::InvalidPin)
        }

        fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
            let mut l = self.levels.lock();
            let slot = l.get_mut(pin as usize).ok_or(GpioError::InvalidPin)?;
            *slot = value;
            Ok(())
        }

        fn register_irq(
            &self,
            _pin: u16,
            _pull: GpioPull,
            _irq: GpioIrqConfig,
            _handler: GpioIrqHandler,
        ) -> Result<(), GpioError> {
            Err(GpioError::InvalidPin)
        }

        fn unregister_irq(&self, _pin: u16) {}
    }

    /// Register a [`FakeGpio`] named `name` (or keep the controller
    /// already registered under it).
    pub fn register_fake_gpio(name: &str, pins: u16) {
        let _ = narf_drivers_gpio::registry::register_unique(alloc::sync::Arc::new(FakeGpio::new(
            name, pins,
        )));
    }

    /// The level last driven on `pin` of the controller named `name`.
    pub fn gpio_level(name: &str, pin: u16) -> Option<bool> {
        narf_drivers_gpio::registry::find(name)?.read_pin(pin).ok()
    }

    /// Register a [`FakePwm`] under `phandle`, replacing any controller
    /// there.
    pub fn register_fake_pwm(phandle: u32, channels: u32) -> alloc::sync::Arc<FakePwm> {
        let pwm = alloc::sync::Arc::new(FakePwm::new(channels));
        narf_pwm::register_controller(phandle, pwm.clone());
        pwm
    }

    /// Drop the controller registered under `phandle`.
    pub fn unregister_pwm(phandle: u32) {
        narf_pwm::unregister_controller(phandle);
    }

    /// A PWM device with `channels` channels.
    pub struct FakePwm {
        state: IrqSafeSpinLock<Vec<(PwmConfig, bool)>>,
    }

    impl FakePwm {
        pub fn new(channels: u32) -> Self {
            let off = PwmConfig {
                frequency_hz: 0,
                duty_cycle_ns: 0,
                polarity: narf_pwm::Polarity::Normal,
            };
            Self {
                state: IrqSafeSpinLock::new(alloc::vec![(off, false); channels as usize]),
            }
        }

        /// `(config, enabled)` of `channel`.
        pub fn channel(&self, channel: u32) -> Option<(PwmConfig, bool)> {
            self.state.lock().get(channel as usize).copied()
        }
    }

    impl core::fmt::Debug for FakePwm {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("FakePwm").finish_non_exhaustive()
        }
    }

    #[async_trait]
    impl PwmDevice for FakePwm {
        async fn set_config(&self, channel: u32, config: &PwmConfig) -> Result<(), PwmError> {
            let mut s = self.state.lock();
            let slot = s
                .get_mut(channel as usize)
                .ok_or(PwmError::InvalidChannel)?;
            slot.0 = *config;
            Ok(())
        }

        async fn enable(&self, channel: u32) -> Result<(), PwmError> {
            let mut s = self.state.lock();
            let slot = s
                .get_mut(channel as usize)
                .ok_or(PwmError::InvalidChannel)?;
            slot.1 = true;
            Ok(())
        }

        async fn disable(&self, channel: u32) -> Result<(), PwmError> {
            let mut s = self.state.lock();
            let slot = s
                .get_mut(channel as usize)
                .ok_or(PwmError::InvalidChannel)?;
            slot.1 = false;
            Ok(())
        }

        fn channel_count(&self) -> u32 {
            self.state.lock().len() as u32
        }
    }
}

// ── Smokes ──────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::testing::{FakeGpio, FakePwm};

    /// A property: name and raw value.
    type Prop<'a> = (&'a str, Vec<u8>);

    fn cells(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|c| c.to_be_bytes()).collect()
    }

    fn text(s: &str) -> Vec<u8> {
        let mut v = Vec::from(s.as_bytes());
        v.push(0);
        v
    }

    /// Build a flattened tree from `(path, props)` nodes listed parents
    /// first (`"leds"`, then `"leds/led-0"`).
    fn dtb(nodes: &[(&str, Vec<Prop<'_>>)]) -> Vec<u8> {
        use narf_firmware_fdt as fdt;
        let mut strings: Vec<u8> = Vec::new();
        let mut s: Vec<u8> = Vec::new();
        let pad = |s: &mut Vec<u8>| {
            while s.len() % 4 != 0 {
                s.push(0);
            }
        };
        s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
        s.extend_from_slice(&[0, 0, 0, 0]);
        let mut open: Vec<&str> = Vec::new();
        for (path, props) in nodes {
            let segs: Vec<&str> = path.split('/').collect();
            // Close until the open stack is this node's parent.
            while open.len() >= segs.len() || open[..] != segs[..open.len()] {
                s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
                open.pop();
            }
            let name = segs[segs.len() - 1];
            s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
            s.extend_from_slice(name.as_bytes());
            s.push(0);
            pad(&mut s);
            open.push(name);
            for (pname, value) in props {
                let off = strings.len() as u32;
                strings.extend_from_slice(pname.as_bytes());
                strings.push(0);
                s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
                s.extend_from_slice(&(value.len() as u32).to_be_bytes());
                s.extend_from_slice(&off.to_be_bytes());
                s.extend_from_slice(value);
                pad(&mut s);
            }
        }
        for _ in 0..open.len() {
            s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
        }
        s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
        s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
        let rsv = [0u8; 16];
        let off_struct = 40 + rsv.len() as u32;
        let off_strings = off_struct + s.len() as u32;
        let total = off_strings + strings.len() as u32;
        let mut out = Vec::new();
        for w in [
            fdt::FDT_MAGIC,
            total,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strings.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out.extend_from_slice(&rsv);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strings);
        out
    }

    /// A GPIO controller (phandle 0x10, `#gpio-cells = <2>`), a PWM
    /// controller (phandle 0x20, `#pwm-cells = <3>`), a `gpio-leds`
    /// node with three children (one disabled) and a `pwm-leds` node
    /// with two.
    fn board() -> Vec<u8> {
        dtb(&[
            (
                "gpio@7e200000",
                vec![("phandle", cells(&[0x10])), ("#gpio-cells", cells(&[2]))],
            ),
            (
                "pwm@7e20c000",
                vec![("phandle", cells(&[0x20])), ("#pwm-cells", cells(&[3]))],
            ),
            ("leds", vec![("compatible", text("gpio-leds"))]),
            (
                "leds/led-act",
                vec![
                    ("label", text("ACT")),
                    ("gpios", cells(&[0x10, 42, 0])),
                    ("linux,default-trigger", text("heartbeat")),
                    ("default-state", text("on")),
                ],
            ),
            (
                "leds/led-pwr",
                vec![
                    ("color", cells(&[1])),
                    ("function", text("power")),
                    ("gpios", cells(&[0x10, 35, 1])),
                    ("default-state", text("keep")),
                ],
            ),
            (
                "leds/led-off",
                vec![
                    ("gpios", cells(&[0x10, 7, 0])),
                    ("status", text("disabled")),
                ],
            ),
            ("pwmleds", vec![("compatible", text("pwm-leds"))]),
            (
                "pwmleds/kbd@0",
                vec![
                    ("pwms", cells(&[0x20, 1, 1_000_000, 0])),
                    ("max-brightness", cells(&[100])),
                ],
            ),
            (
                "pwmleds/status",
                vec![
                    ("color", cells(&[2])),
                    ("function", text("status")),
                    ("function-enumerator", cells(&[3])),
                    ("pwms", cells(&[0x20, 0, 50_000, 1])),
                    ("active-low", Vec::new()),
                ],
            ),
        ])
    }

    fn smoke_fw_leds_decode_gpio_leds() -> TestResult {
        let blob = board();
        let leds = match decode_gpio_leds(&blob, "/leds") {
            Ok(l) => l,
            Err(_) => return TestResult::Fail("gpio-leds node must decode"),
        };
        if leds.len() != 2 {
            return TestResult::Fail("a disabled child must be skipped");
        }
        let act = &leds[0];
        if act.name != "ACT"
            || act.default_trigger != "heartbeat"
            || act.default_state != FwDefaultState::On
            || act.node != "/leds/led-act"
            || act.source
                != (FwLedSource::Gpio {
                    controller: String::from("/gpio@7e200000"),
                    pin: 42,
                    active_low: false,
                })
        {
            return TestResult::Fail("label, trigger, state or line decoded wrong");
        }
        let pwr = &leds[1];
        if pwr.name != "red:power" || pwr.default_state != FwDefaultState::Keep {
            return TestResult::Fail("color:function name or keep state decoded wrong");
        }
        if !matches!(
            pwr.source,
            FwLedSource::Gpio {
                pin: 35,
                active_low: true,
                ..
            }
        ) {
            return TestResult::Fail("GPIO_ACTIVE_LOW flag not decoded");
        }
        if decode_gpio_leds(&blob, "/pwmleds") != Err(DecodeError::NotOurs) {
            return TestResult::Fail("a pwm-leds node must not decode as gpio-leds");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_fw_leds_decode_gpio_leds);

    fn smoke_fw_leds_decode_pwm_leds() -> TestResult {
        let blob = board();
        let leds = match decode_pwm_leds(&blob, "/pwmleds") {
            Ok(l) => l,
            Err(_) => return TestResult::Fail("pwm-leds node must decode"),
        };
        if leds.len() != 2 {
            return TestResult::Fail("pwm-leds must decode both children");
        }
        // No label, colour or function: the node name minus its unit.
        if leds[0].name != "kbd"
            || leds[0].source
                != (FwLedSource::Pwm {
                    phandle: 0x20,
                    channel: 1,
                    period_ns: 1_000_000,
                    inverted: false,
                    active_low: false,
                    max_brightness: 100,
                })
        {
            return TestResult::Fail("first pwm LED decoded wrong");
        }
        if leds[1].name != "green:status-3" {
            return TestResult::Fail("function-enumerator name decoded wrong");
        }
        if !matches!(
            leds[1].source,
            FwLedSource::Pwm {
                inverted: true,
                active_low: true,
                max_brightness: PWM_DEFAULT_MAX,
                ..
            }
        ) {
            return TestResult::Fail("polarity, active-low or default max decoded wrong");
        }
        let d = leds[1].describe();
        if d != "name=green:status-3\ndefault-state=off\nactive-low=1\nmax-brightness=255\nperiod-ns=50000\n"
        {
            return TestResult::Fail("descriptor text is wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_fw_leds_decode_pwm_leds);

    fn smoke_fw_leds_decode_rejects_bad_children() -> TestResult {
        let gpio = |spec: Vec<u8>, extra: Option<Prop<'static>>| {
            let mut child = vec![("gpios", spec)];
            if let Some(p) = extra {
                child.push(p);
            }
            dtb(&[
                (
                    "gpio",
                    vec![("phandle", cells(&[0x10])), ("#gpio-cells", cells(&[2]))],
                ),
                ("leds", vec![("compatible", text("gpio-leds"))]),
                ("leds/a", child),
            ])
        };
        // Short specifier, unknown phandle, unknown default-state, a
        // name with a path separator, an unknown colour id.
        let bad = [
            gpio(cells(&[0x10, 1]), None),
            gpio(cells(&[0x11, 1, 0]), None),
            gpio(cells(&[0x10, 1, 0]), Some(("default-state", text("blink")))),
            gpio(cells(&[0x10, 1, 0]), Some(("label", text("a/b")))),
            gpio(cells(&[0x10, 1, 0]), Some(("color", cells(&[99])))),
        ];
        for blob in bad.iter() {
            if decode_gpio_leds(blob, "/leds") != Err(DecodeError::BadChild) {
                return TestResult::Fail("a malformed child must refuse the node");
            }
        }
        // No children: decodes empty, and the probe refuses it.
        let empty = dtb(&[("leds", vec![("compatible", text("gpio-leds"))])]);
        if decode_gpio_leds(&empty, "/leds") != Ok(Vec::new()) {
            return TestResult::Fail("an empty gpio-leds node must decode empty");
        }
        if probe_into_table(decode_gpio_leds(&empty, "/leds")).is_ok() {
            return TestResult::Fail("a gpio-leds node with no LEDs must not bind");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_fw_leds_decode_rejects_bad_children);

    fn smoke_fw_leds_claim_and_drive() -> TestResult {
        __reset_for_test();
        let blob: &'static [u8] = alloc::boxed::Box::leak(board().into_boxed_slice());
        if gpio_leds_dt_probe(blob, "/leds").is_err()
            || pwm_leds_dt_probe(blob, "/pwmleds").is_err()
        {
            return TestResult::Fail("probes must fill the table");
        }
        // A re-probe adds nothing.
        let _ = gpio_leds_dt_probe(blob, "/leds");
        if count(KIND_GPIO) != 2 || count(KIND_PWM) != 2 {
            __reset_for_test();
            return TestResult::Fail("table counts are wrong");
        }
        // Controllers not registered yet: the claim defers.
        narf_pwm::unregister_controller(0x20);
        if claim(KIND_PWM, 0, 7) != Err(ClaimError::Defer) {
            __reset_for_test();
            return TestResult::Fail("a claim before the controller registers must defer");
        }
        let ctrl = narf_drivers_gpio::registry::register_unique(Arc::new(FakeGpio::new(
            "/gpio@7e200000",
            54,
        )));
        let pwm = Arc::new(FakePwm::new(2));
        narf_pwm::register_controller(0x20, pwm.clone());
        let result = (|| {
            if claim(KIND_GPIO, 0, 7).is_err() || claim(KIND_PWM, 1, 7).is_err() {
                return Err("claims must succeed once the controllers exist");
            }
            if claim(KIND_GPIO, 0, 8) != Err(ClaimError::Busy) {
                return Err("another owner's claim must be refused");
            }
            if claim(KIND_GPIO, 9, 7) != Err(ClaimError::NoEntry) {
                return Err("an out-of-range index must be refused");
            }
            if drive(KIND_GPIO, 1, 7, 1) != Err(DriveError::NotClaimed)
                || drive(KIND_GPIO, 0, 8, 1) != Err(DriveError::NotClaimed)
            {
                return Err("driving an unclaimed entry must be refused");
            }
            if drive(KIND_GPIO, 0, 7, 1).is_err() || ctrl.read_pin(42) != Ok(true) {
                return Err("drive 1 must raise the claimed line");
            }
            if drive(KIND_GPIO, 0, 7, 0).is_err() || ctrl.read_pin(42) != Ok(false) {
                return Err("drive 0 must lower the claimed line");
            }
            // Duty is capped at the period; polarity follows the flags.
            if drive(KIND_PWM, 1, 7, 80_000).is_err() {
                return Err("pwm drive failed");
            }
            match pwm.channel(0) {
                Some((cfg, true))
                    if cfg.duty_cycle_ns == 50_000
                        && cfg.frequency_hz == 20_000
                        && cfg.polarity == Polarity::Inversed => {}
                _ => return Err("pwm drive programmed the wrong config"),
            }
            if !release(KIND_GPIO, 0, 7) || release(KIND_GPIO, 0, 7) {
                return Err("release must free exactly once");
            }
            release_owner(7);
            if owner_of(KIND_PWM, 1) != Some(0) {
                return Err("release_owner must free every claim");
            }
            Ok(())
        })();
        narf_pwm::unregister_controller(0x20);
        __reset_for_test();
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("drivers/leds", smoke_fw_leds_claim_and_drive);

    fn smoke_fw_leds_dt_drivers_registered() -> TestResult {
        narf_bus::unregister_dt_driver(GPIO_LEDS_DT_DRIVER);
        narf_bus::unregister_dt_driver(PWM_LEDS_DT_DRIVER);
        register_dt_drivers();
        let drivers = narf_bus::registered_dt_drivers();
        let has = |n: &str, c: &str| {
            drivers
                .iter()
                .any(|d| d.name == n && d.compatible.contains(&c))
        };
        if !has(GPIO_LEDS_DT_DRIVER, "gpio-leds") || !has(PWM_LEDS_DT_DRIVER, "pwm-leds") {
            return TestResult::Fail("gpio-leds / pwm-leds DT drivers not registered");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_fw_leds_dt_drivers_registered);
}
