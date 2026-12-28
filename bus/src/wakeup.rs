// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device wakeup flags: Linux `drivers/base/power/wakeup.c`
//! (`device_set_wakeup_capable`, `device_wakeup_enable`,
//! `device_wakeup_disable`, `device_set_wakeup_enable`) and
//! `include/linux/pm_wakeup.h` (`device_can_wakeup`, `device_may_wakeup`,
//! `device_init_wakeup`).
//!
//! Per device ([`WakeupDevice`]: one of the bus registry, by [`BusAddr`], a
//! platform device on no bus, by name, an ACPI device object, by name, a USB
//! device, by its place on the bus, or an I2C client, by name) this
//! keeps Linux's `dev->power.can_wakeup` and the attached wakeup source
//! (`dev->power.wakeup`) with its statistics ([`WakeupStats`],
//! [`pm_wakeup_event`]), and serves the device's `power/wakeup*` sysfs
//! attributes ([`wakeup_show`], [`wakeup_store`], `dpm_sysfs_wakeup_change`
//! through [`set_sysfs_hook`]) and its wake IRQ (`dev->power.wakeirq`,
//! [`dev_pm_set_wake_irq`], or [`dev_pm_set_wake_line`] for the pin of a GPIO
//! controller, armed by [`device_wakeup_arm_wake_irqs`]).
//! Each attached source has a `ws->id` (the lowest free one, `wakeup_ida`)
//! and appears as `/sys/class/wakeup/wakeup<id>` through [`set_class_hook`]
//! (`wakeup_source_sysfs_add` / `_remove`).
//! The PCI core sets `can_wakeup` from the PM capability
//! ([`crate::pci::pme::pm_init`]); a driver's ethtool WoL op enables it
//! (`aq_ethtool_set_wol` → `device_set_wakeup_enable`); the PCI PM layer
//! reads [`device_may_wakeup`] when it chooses the sleep state and arms
//! PME (`pci_prepare_to_sleep`, `pci_enable_wake`).
//!
//! Changing a flag needs the device's current `Cap<BusDeviceCap, Write>`
//! (the same caller-ownership contract as config space, `bus/` §3.4);
//! reading one needs nothing. A platform device has no entry in the registry
//! and so no such capability: whoever creates it makes it a wakeup device
//! ([`platform_device_init_wakeup`]), and only its `power/wakeup` file can
//! change that. The same goes for a USB device and the USB core
//! ([`usb_device_init_wakeup`]) and for an I2C client
//! ([`i2c_device_init_wakeup`]).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::registry::BusDeviceCap;

/// Errors of the wakeup-enable calls, with Linux's errno.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeupError {
    /// `-EINVAL`: the device is not wakeup-capable.
    NotCapable,
    /// `-EEXIST`: a wakeup source is already attached
    /// (`device_wakeup_attach`).
    Exists,
    /// The device capability was revoked.
    AuthorityRevoked,
}

impl WakeupError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            WakeupError::NotCapable => 22,
            WakeupError::Exists => 17,
            WakeupError::AuthorityRevoked => 1,
        }
    }
}

/// The place of a USB device: its bus, and the port on the root hub and on each
/// hub below it. The root hub itself has none. It displays as the `dev_name`
/// (`1-2.3`, `usb1`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UsbName {
    bus: u8,
    /// 0 behind the last one. USB allows five hubs in a row.
    ports: [u8; 6],
}

impl UsbName {
    /// The device of bus `bus` behind `ports`: the root hub's, then one of each
    /// hub below it.
    pub fn new(bus: u8, ports: impl IntoIterator<Item = u8>) -> Self {
        let mut name = Self { bus, ports: [0; 6] };
        for (at, port) in name.ports.iter_mut().zip(ports) {
            *at = port;
        }
        name
    }
}

impl core::fmt::Display for UsbName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.ports[0] == 0 {
            return write!(f, "usb{}", self.bus);
        }
        write!(f, "{}-{}", self.bus, self.ports[0])?;
        for port in self.ports.iter().skip(1).take_while(|port| **port != 0) {
            write!(f, ".{port}")?;
        }
        Ok(())
    }
}

/// A device that may wake the system.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeupDevice {
    /// A device of the bus registry.
    Bus(BusAddr),
    /// A platform device that is on no bus, by its `dev_name`.
    Platform(&'static str),
    /// An ACPI device object (`struct acpi_device`), by its `dev_name`
    /// (e.g. `PNP0C0A:00`); see [`acpi_device_init_wakeup`].
    Acpi(&'static str),
    /// A USB device; see [`usb_device_init_wakeup`].
    Usb(UsbName),
    /// An I2C client, by its `dev_name`; see [`i2c_device_init_wakeup`].
    I2c(&'static str),
}

impl From<&BusDevice> for WakeupDevice {
    fn from(device: &BusDevice) -> Self {
        Self::Bus(device.addr)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Flags {
    can_wakeup: bool,
    wakeup: bool,
    /// `dev->power.wakeirq` (`dev_pm_set_wake_irq`): the vector.
    wakeirq: Option<u8>,
    /// The attached source's `ws->id` (`/sys/class/wakeup/wakeup<id>`).
    ws_id: Option<u32>,
    /// The attached source's statistics (reset with the source).
    stats: WakeupStats,
    /// When the source was attached (`wakeup_source_add` order; 0 with
    /// none): `wakeup_sources` lists the newest first.
    attach_seq: u64,
}

/// The next [`Flags::attach_seq`].
static ATTACH_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// `deleted_ws`: the statistics of every destroyed source that saw an
/// event, summed (`wakeup_source_record`).
static DELETED: IrqSafeSpinLock<WakeupStats> = IrqSafeSpinLock::new(WakeupStats {
    event_count: 0,
    active_count: 0,
    relax_count: 0,
    expire_count: 0,
    wakeup_count: 0,
    active: false,
    total_time_ns: 0,
    max_time_ns: 0,
    last_time_ns: 0,
    timer_expires_ns: 0,
});

/// `wakeup_source_record`.
fn record_deleted(ws: &WakeupStats) {
    if ws.event_count == 0 {
        return;
    }
    let mut d = DELETED.lock();
    d.total_time_ns += ws.total_time_ns;
    d.max_time_ns = d.max_time_ns.max(ws.max_time_ns);
    d.event_count += ws.event_count;
    d.active_count += ws.active_count;
    d.relax_count += ws.relax_count;
    d.expire_count += ws.expire_count;
    d.wakeup_count += ws.wakeup_count;
}

static TABLE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(WakeupDevice, Flags)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn flags(device: WakeupDevice) -> Flags {
    TABLE
        .lock()
        .iter()
        .find(|(d, _)| *d == device)
        .map(|(_, f)| *f)
        .unwrap_or_default()
}

/// Apply `f` to `device`'s flags; an entry with both flags clear is
/// dropped, so a device that never became capable leaves no entry.
fn update<R>(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    f: impl FnOnce(&mut Flags) -> R,
) -> Result<R, WakeupError> {
    cap.check_live()
        .map_err(|_| WakeupError::AuthorityRevoked)?;
    Ok(update_flags(device.into(), f))
}

/// [`update`] for a caller that may change `device`'s flags.
fn update_flags<R>(device: WakeupDevice, f: impl FnOnce(&mut Flags) -> R) -> R {
    let mut table = TABLE.lock();
    let index = match table.iter().position(|(d, _)| *d == device) {
        Some(i) => i,
        None => {
            table.push((device, Flags::default()));
            table.len() - 1
        }
    };
    let result = f(&mut table[index].1);
    if table[index].1 == Flags::default() {
        table.swap_remove(index);
    }
    result
}

/// `device_set_wakeup_capable(dev, capable)`. Clearing the capability
/// leaves an attached source in place (Linux only drops the sysfs
/// attributes), so [`device_may_wakeup`] turns false until it is set again.
pub fn device_set_wakeup_capable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    capable: bool,
) -> Result<(), WakeupError> {
    let changed = update(cap, device, |f| {
        let changed = f.can_wakeup != capable;
        f.can_wakeup = capable;
        changed
    })?;
    // wakeup_sysfs_add / wakeup_sysfs_remove.
    if changed {
        let hook = *SYSFS_HOOK.lock();
        if let Some(hook) = hook {
            hook(device, capable);
        }
    }
    Ok(())
}

/// `device_wakeup_enable(dev)`: `-EINVAL` unless the device is
/// wakeup-capable, `-EEXIST` when a source is already attached.
pub fn device_wakeup_enable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), WakeupError> {
    update(cap, device, attach_source)??;
    wakeup_source_sysfs(device.into(), true);
    Ok(())
}

/// `wakeup_source_register` and `device_wakeup_attach`: a fresh source.
fn attach_source(f: &mut Flags) -> Result<(), WakeupError> {
    if !f.can_wakeup {
        return Err(WakeupError::NotCapable);
    }
    if f.wakeup {
        return Err(WakeupError::Exists);
    }
    f.wakeup = true;
    f.stats = WakeupStats::default();
    f.ws_id = Some(ws_id_alloc());
    f.attach_seq = ATTACH_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// `platform_device_register` and `device_init_wakeup(&pdev->dev, true)` for a
/// device on no bus. `name` is its `dev_name`.
pub fn platform_device_init_wakeup(name: &'static str) -> Result<WakeupDevice, WakeupError> {
    let device = WakeupDevice::Platform(name);
    update_flags(device, |f| {
        f.can_wakeup = true;
        attach_source(f)
    })?;
    wakeup_source_sysfs(device, true);
    Ok(device)
}

/// `device_set_wakeup_capable(&pdev->dev, true)` for a device on no bus that may
/// not wake the system before its `power/wakeup` file, or its driver, says so.
pub fn platform_device_set_wakeup_capable(name: &'static str) -> WakeupDevice {
    let device = WakeupDevice::Platform(name);
    update_flags(device, |f| f.can_wakeup = true);
    device
}

/// The wakeup half of `usb_new_device`: `device_init_wakeup(&udev->dev, 0)`,
/// then what the configuration and the interface drivers say. `capable` when
/// the device offers remote wakeup, `enable` when it may use it before its
/// `power/wakeup` file says so.
pub fn usb_device_init_wakeup(name: UsbName, capable: bool, enable: bool) -> WakeupDevice {
    usb_device_remove_wakeup(name);
    let device = WakeupDevice::Usb(name);
    update_flags(device, |f| f.can_wakeup = capable);
    if capable && enable {
        unregistered_device_set_wakeup_enable(device, true);
    }
    device
}

/// `device_del` of a USB device: the next one at its place starts anew.
pub fn usb_device_remove_wakeup(name: UsbName) {
    let device = WakeupDevice::Usb(name);
    unregistered_device_set_wakeup_enable(device, false);
    update_flags(device, |f| f.can_wakeup = false);
}

/// The I2C client with the `dev_name` `name` as a wakeup device. It keeps a copy
/// of the name for good, so a client asks once.
pub fn i2c_wakeup_device(name: &str) -> WakeupDevice {
    WakeupDevice::I2c(crate::leak_tcb_str(name))
}

/// `device_init_wakeup(&client->dev, enable)`, which `i2c_device_probe` does for
/// a client whose interrupt can wake the system and `i2c_device_remove` undoes.
pub fn i2c_device_init_wakeup(device: WakeupDevice, enable: bool) {
    if enable {
        update_flags(device, |f| f.can_wakeup = true);
    }
    unregistered_device_set_wakeup_enable(device, enable);
    if !enable {
        update_flags(device, |f| f.can_wakeup = false);
    }
}

/// The wakeup-capable ACPI device object named `name`, if one was made so.
pub fn acpi_wakeup_device(name: &str) -> Option<WakeupDevice> {
    TABLE.lock().iter().find_map(|(d, _)| match d {
        WakeupDevice::Acpi(n) if *n == name => Some(*d),
        _ => None,
    })
}

/// `device_init_wakeup(&adev->dev, enable)` for the ACPI device object named
/// `name` (its `dev_name`), as `acpi_battery_add` / `acpi_battery_remove`
/// (`drivers/acpi/battery.c`) do. Linux keeps ACPI device objects out of the
/// PM core (`device_set_pm_not_required`), so the device has no
/// `power/wakeup*` files: its source shows only as
/// `/sys/class/wakeup/wakeup<id>` and in `wakeup_sources`. Enabling a device
/// that already has a source keeps that source, as the ACPI device object
/// outlives the driver data built on it. Returns the device while it may
/// wake, `None` after disabling.
pub fn acpi_device_init_wakeup(name: &str, enable: bool) -> Option<WakeupDevice> {
    if !enable {
        let device = acpi_wakeup_device(name)?;
        if flags(device).wakeup {
            wakeup_source_sysfs(device, false);
        }
        update_flags(device, |f| {
            detach_source(f);
            f.can_wakeup = false;
        });
        return None;
    }
    if let Some(device) = acpi_wakeup_device(name) {
        return Some(device);
    }
    // One name per ACPI device object, kept for as long as it can wake (a
    // device disabled and enabled again leaks its name once more).
    let name: &'static str = crate::leak_tcb_str(name);
    let device = WakeupDevice::Acpi(name);
    if update_flags(device, |f| {
        f.can_wakeup = true;
        attach_source(f)
    })
    .is_ok()
    {
        wakeup_source_sysfs(device, true);
    }
    Some(device)
}

/// `s2idle_wakeup` (`drivers/acpi/sleep.c`).
static ACPI_S2IDLE_WAKEUP: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// `acpi_s2idle_wakeup()`: ACPI events are handled for suspend-to-idle now, so
/// those of a wakeup source end it.
pub fn acpi_s2idle_wakeup() -> bool {
    ACPI_S2IDLE_WAKEUP.load(core::sync::atomic::Ordering::Acquire)
}

/// Set [`acpi_s2idle_wakeup`]: `acpi_s2idle_prepare` and `acpi_s2idle_restore`.
pub fn set_acpi_s2idle_wakeup(on: bool) {
    ACPI_S2IDLE_WAKEUP.store(on, core::sync::atomic::Ordering::Release);
}

/// `acpi_pm_wakeup_event(&adev->dev)` for the ACPI device object named `name`:
/// `pm_wakeup_dev_event(dev, 0, acpi_s2idle_wakeup())`. In suspend-to-idle it
/// wakes the system; at any other time it ends a suspend only when userspace
/// saved the wakeup count. Nothing for a device without a source.
pub fn acpi_pm_wakeup_event(name: &str) {
    if let Some(device) = acpi_wakeup_device(name) {
        acpi_pm_wakeup_dev_event(device);
    }
}

/// [`acpi_pm_wakeup_event`] for any device, such as the platform device of an
/// ACPI button.
pub fn acpi_pm_wakeup_dev_event(device: WakeupDevice) {
    pm_wakeup_dev_event(device, 0, acpi_s2idle_wakeup());
}

/// `device_set_wakeup_enable` for a device that is not in the bus registry.
fn unregistered_device_set_wakeup_enable(device: WakeupDevice, enable: bool) {
    if enable {
        if update_flags(device, attach_source).is_ok() {
            wakeup_source_sysfs(device, true);
        }
    } else if flags(device).wakeup {
        wakeup_source_sysfs(device, false);
        update_flags(device, detach_source);
    }
}

/// `wakeup_ida`: the ids attached sources hold.
static WS_IDA: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u32>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `ida_alloc(&wakeup_ida)`: the lowest free id (`wakeup_source_create`).
fn ws_id_alloc() -> u32 {
    let mut used = WS_IDA.lock();
    let id = (0..).find(|id| !used.contains(id)).unwrap_or(0);
    used.push(id);
    id
}

/// `ida_free(&wakeup_ida, id)` (`wakeup_source_free`).
fn ws_id_free(id: u32) {
    WS_IDA.lock().retain(|&i| i != id);
}

/// The attached wakeup source of `device`: its `ws->id` and `ws->name`
/// (`dev_name(dev)`: `ssss:bb:dd.f` for a PCI function).
pub fn wakeup_source(device: impl Into<WakeupDevice>) -> Option<(u32, alloc::string::String)> {
    let device = device.into();
    let id = flags(device).ws_id?;
    Some((id, ws_name(device)))
}

/// `ws->name` of a device's source: `dev_name(dev)`.
fn ws_name(device: WakeupDevice) -> alloc::string::String {
    match device {
        WakeupDevice::Bus(BusAddr::Pcie(a)) => alloc::format!(
            "{:04x}:{:02x}:{:02x}.{}",
            a.segment,
            a.bus,
            a.device,
            a.function
        ),
        WakeupDevice::Bus(other) => alloc::format!("{other:?}"),
        WakeupDevice::Platform(name) | WakeupDevice::Acpi(name) | WakeupDevice::I2c(name) => {
            name.into()
        }
        WakeupDevice::Usb(name) => alloc::format!("{name}"),
    }
}

/// `print_wakeup_source_stats`: one line, the active source's running
/// time folded in (`now_ns` monotonic); no autosleep, so
/// `prevent_suspend_time` is 0.
fn wakeup_stats_line(out: &mut alloc::string::String, name: &str, ws: &WakeupStats, now_ns: u64) {
    let ms = |ns: u64| ns / 1_000_000;
    let (mut total, mut max) = (ws.total_time_ns, ws.max_time_ns);
    let active = if ws.active {
        let active = now_ns.saturating_sub(ws.last_time_ns);
        total += active;
        max = max.max(active);
        active
    } else {
        0
    };
    out.push_str(&alloc::format!(
        "{name:<12}\t{}\t\t{}\t\t{}\t\t{}\t\t{}\t\t{}\t\t{}\t\t{}\t\t0\n",
        ws.active_count,
        ws.event_count,
        ws.wakeup_count,
        ws.expire_count,
        ms(active),
        ms(total),
        ms(max),
        ms(ws.last_time_ns),
    ));
}

/// `/sys/kernel/debug/wakeup_sources` (`wakeup_sources_stats_seq_*`): the
/// header, each attached source newest first, then `deleted` — which
/// Linux prints only after a non-empty list.
pub fn wakeup_sources_stats_text() -> alloc::string::String {
    let now = now_ns();
    let mut sources: Vec<(u64, WakeupDevice, WakeupStats)> = TABLE
        .lock()
        .iter_mut()
        .filter(|(_, f)| f.ws_id.is_some() && f.wakeup)
        .map(|(device, f)| {
            f.stats.expire(now);
            (f.attach_seq, *device, f.stats)
        })
        .collect();
    sources.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = alloc::string::String::from(
        "name\t\tactive_count\tevent_count\twakeup_count\t\
         expire_count\tactive_since\ttotal_time\tmax_time\t\
         last_change\tprevent_suspend_time\n",
    );
    if sources.is_empty() {
        return out;
    }
    for (_, device, ws) in &sources {
        wakeup_stats_line(&mut out, &ws_name(*device), ws, now);
    }
    let deleted = *DELETED.lock();
    wakeup_stats_line(&mut out, "deleted", &deleted, now);
    out
}

/// `wakeup_source_sysfs_add` / `wakeup_source_sysfs_remove` through the
/// installed [`ClassHook`].
fn wakeup_source_sysfs(device: WakeupDevice, add: bool) {
    let hook = *CLASS_HOOK.lock();
    if let (Some(hook), Some((id, _))) = (hook, wakeup_source(device)) {
        hook(device, id, add);
    }
}

/// `device_wakeup_disable(dev)`: detach the source; nothing on a device
/// that is not wakeup-capable.
pub fn device_wakeup_disable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), WakeupError> {
    cap.check_live()
        .map_err(|_| WakeupError::AuthorityRevoked)?;
    let f = flags(device.into());
    if f.can_wakeup && f.ws_id.is_some() {
        // wakeup_source_unregister → wakeup_source_sysfs_remove.
        wakeup_source_sysfs(device.into(), false);
    }
    update(cap, device, |f| {
        if f.can_wakeup {
            detach_source(f);
        }
    })
}

/// `device_wakeup_detach` and `wakeup_source_unregister`, whose
/// `wakeup_source_destroy` relaxes an active source first.
fn detach_source(f: &mut Flags) {
    if f.stats.active {
        f.stats.deactivate(now_ns());
    }
    if f.wakeup {
        record_deleted(&f.stats);
    }
    f.wakeup = false;
    f.stats = WakeupStats::default();
    f.attach_seq = 0;
    if let Some(id) = f.ws_id.take() {
        ws_id_free(id);
    }
}

/// `device_set_wakeup_enable(dev, enable)`: [`device_wakeup_enable`] or
/// [`device_wakeup_disable`] (which always succeeds).
pub fn device_set_wakeup_enable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    enable: bool,
) -> Result<(), WakeupError> {
    if enable {
        return device_wakeup_enable(cap, device);
    }
    device_wakeup_disable(cap, device)
}

/// `device_init_wakeup(dev, enable)`: capable + enabled, or disabled +
/// not capable.
pub fn device_init_wakeup(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    enable: bool,
) -> Result<(), WakeupError> {
    if enable {
        device_set_wakeup_capable(cap, device, true)?;
        return device_wakeup_enable(cap, device);
    }
    device_wakeup_disable(cap, device)?;
    device_set_wakeup_capable(cap, device, false)
}

/// `device_can_wakeup(dev)`: `dev->power.can_wakeup`.
pub fn device_can_wakeup(device: impl Into<WakeupDevice>) -> bool {
    flags(device.into()).can_wakeup
}

/// `device_may_wakeup(dev)`: wakeup-capable and a source attached.
pub fn device_may_wakeup(device: impl Into<WakeupDevice>) -> bool {
    let f = flags(device.into());
    f.can_wakeup && f.wakeup
}

// ── Wakeup source statistics ────────────────────────────────────────

/// `struct wakeup_source`'s statistics (`drivers/base/power/wakeup.c`),
/// attached while the device may wake (`device_wakeup_attach`). Times are
/// monotonic nanoseconds; the `pm_wakeup_timer_fn` expiry is evaluated at
/// the next event or read, or when the shared expiry timer fires.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupStats {
    pub event_count: u64,
    pub active_count: u64,
    pub relax_count: u64,
    pub expire_count: u64,
    pub wakeup_count: u64,
    pub active: bool,
    /// `total_time`, `max_time`, `last_time` (ns).
    pub total_time_ns: u64,
    pub max_time_ns: u64,
    pub last_time_ns: u64,
    /// `timer_expires` (ns, 0 = no timer).
    pub timer_expires_ns: u64,
}

impl WakeupStats {
    /// `wakeup_source_activate`.
    fn activate(&mut self, now: u64) {
        self.active = true;
        self.active_count += 1;
        self.last_time_ns = now;
    }
    /// `wakeup_source_deactivate`.
    fn deactivate(&mut self, now: u64) {
        self.relax_count += 1;
        if self.relax_count != self.active_count {
            self.relax_count -= 1;
            return;
        }
        self.active = false;
        // wakeup_source_deactivate: one more registered event, and the
        // wakeup_count readers waiting for the events in progress to end
        // look again.
        crate::wakeup_count::note_registered();
        crate::wakeup_count::wake_waiters();
        let duration = now.saturating_sub(self.last_time_ns);
        self.total_time_ns += duration;
        self.max_time_ns = self.max_time_ns.max(duration);
        self.last_time_ns = now;
        self.timer_expires_ns = 0;
    }
    /// `pm_wakeup_timer_fn`, had its timer fired by `now`.
    fn expire(&mut self, now: u64) {
        if self.active && self.timer_expires_ns != 0 && now >= self.timer_expires_ns {
            self.deactivate(self.timer_expires_ns.max(self.last_time_ns));
            self.expire_count += 1;
        }
    }
}

/// `events_check_enabled`: set while a sleep transition counts wakeup
/// events (`pm_save_wakeup_count`).
static EVENTS_CHECK_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// `pm_save_wakeup_count` / `pm_wakeup_clear`: whether events count as
/// wakeups (`wakeup_count`).
pub fn set_events_check_enabled(enabled: bool) {
    EVENTS_CHECK_ENABLED.store(enabled, core::sync::atomic::Ordering::Release);
}

fn now_ns() -> u64 {
    narf_time::wall::monotonic_ns()
}

/// `events_check_enabled`.
pub fn events_check_enabled() -> bool {
    EVENTS_CHECK_ENABLED.load(core::sync::atomic::Ordering::Acquire)
}

/// The number of attached sources still active (the in-progress half of
/// `combined_event_count`), after evaluating every expired timer.
pub(crate) fn active_sources() -> u32 {
    scan_sources().0
}

/// Evaluate every expired timer; return the number of sources still active
/// and the earliest timer among them.
fn scan_sources() -> (u32, Option<u64>) {
    let now = now_ns();
    let mut table = TABLE.lock();
    let mut active = 0;
    let mut next: Option<u64> = None;
    for (_, flags) in table.iter_mut().filter(|(_, f)| f.wakeup) {
        flags.stats.expire(now);
        if flags.stats.active {
            active += 1;
            let expires = flags.stats.timer_expires_ns;
            if expires != 0 {
                next = Some(next.map_or(expires, |n| n.min(expires)));
            }
        }
    }
    (active, next)
}

/// The sources' `pm_wakeup_timer_fn`, one timer for all of them, armed for
/// the earliest active source's `timer_expires`: an event whose timer runs
/// out deactivates then, not at the next read, so a blocked
/// `/sys/power/wakeup_count` reader wakes on time.
static EXPIRY_TIMER: narf_time::timer::TimerList =
    narf_time::timer::TimerList::new(expiry_timer_fn, 0);

fn expiry_timer_fn(_: narf_time::timer::TimerRef) {
    if let (_, Some(next)) = scan_sources() {
        arm_expiry_timer(next);
    }
}

/// `mod_timer(&ws->timer, ..)` for a source timer at `expires_ns`
/// (monotonic): arm the shared timer, or move it earlier.
fn arm_expiry_timer(expires_ns: u64) {
    let delta = expires_ns.saturating_sub(now_ns());
    let expires = narf_time::timer::jiffies() + narf_time::timer::ns_to_jiffies(delta) + 1;
    // SAFETY: a static timer, never freed.
    unsafe { narf_time::timer::timer_reduce(&EXPIRY_TIMER, expires) };
}

/// `pm_wakeup_event(dev, msec)` (`pm_wakeup_dev_event(dev, msec, false)` →
/// `pm_wakeup_ws_event`): an event on the device's wakeup source, which
/// stays active for `msec` (0: deactivated at once). Nothing without a
/// source (the device may not wake).
pub fn pm_wakeup_event(device: impl Into<WakeupDevice>, msec: u32) {
    pm_wakeup_dev_event(device.into(), msec, false);
}

/// `pm_wakeup_hard_event(dev)`: an event that also ends the suspend in progress,
/// or the sleep (`pm_system_wakeup`), which an ordinary one does only if
/// userspace saved the event count before. Nothing without a source.
pub fn pm_wakeup_hard_event(device: impl Into<WakeupDevice>) {
    pm_wakeup_dev_event(device.into(), 0, true);
}

/// `pm_wakeup_dev_event(dev, msec, hard)`.
fn pm_wakeup_dev_event(device: WakeupDevice, msec: u32, hard: bool) {
    let now = now_ns();
    let mut table = TABLE.lock();
    let Some((_, flags)) = table.iter_mut().find(|(d, _)| *d == device) else {
        return;
    };
    if !flags.wakeup {
        return;
    }
    let ws = &mut flags.stats;
    ws.expire(now);
    // wakeup_source_report_event
    ws.event_count += 1;
    if EVENTS_CHECK_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        ws.wakeup_count += 1;
    }
    if !ws.active {
        ws.activate(now);
    }
    if hard {
        crate::wakeup_count::pm_system_wakeup();
    }
    if msec == 0 {
        ws.deactivate(now);
        return;
    }
    let expires = now.saturating_add(u64::from(msec) * 1_000_000).max(1);
    if ws.timer_expires_ns == 0 || expires > ws.timer_expires_ns {
        ws.timer_expires_ns = expires;
    }
    let expires = ws.timer_expires_ns;
    drop(table);
    arm_expiry_timer(expires);
}

/// The device's wakeup source statistics (`dev->power.wakeup`), `None`
/// without one.
pub fn wakeup_stats(device: impl Into<WakeupDevice>) -> Option<WakeupStats> {
    let device = device.into();
    let now = now_ns();
    let mut table = TABLE.lock();
    let (_, flags) = table.iter_mut().find(|(d, _)| *d == device)?;
    if !flags.wakeup {
        return None;
    }
    flags.stats.expire(now);
    Some(flags.stats)
}

/// `power/wakeup` (`wakeup_show`): `enabled` / `disabled` for a
/// wakeup-capable device, an empty line otherwise.
pub fn wakeup_show(device: impl Into<WakeupDevice>) -> alloc::string::String {
    let f = flags(device.into());
    let s = if !f.can_wakeup {
        ""
    } else if f.wakeup {
        "enabled"
    } else {
        "disabled"
    };
    alloc::format!("{s}\n")
}

/// `power/wakeup` writes (`wakeup_store`): `-EINVAL` unless the device can
/// wake and the text is `enabled` or `disabled` (`sysfs_streq`: one
/// trailing newline allowed); then `device_set_wakeup_enable`, whose
/// result Linux ignores. The bus registry's own authority stands in for
/// the file's root-only mode.
pub fn wakeup_store(device: impl Into<WakeupDevice>, buf: &[u8]) -> Result<(), WakeupError> {
    let device = device.into();
    if !flags(device).can_wakeup {
        return Err(WakeupError::NotCapable);
    }
    let text = buf.strip_suffix(b"\n").unwrap_or(buf);
    let enable = match text {
        b"enabled" => true,
        b"disabled" => false,
        _ => return Err(WakeupError::NotCapable),
    };
    let WakeupDevice::Bus(addr) = device else {
        unregistered_device_set_wakeup_enable(device, enable);
        return Ok(());
    };
    let authority = crate::registry::bootstrap_registry_authority();
    let (handle, cap) = crate::registry::claim_device_cap(&authority, addr)
        .map_err(|_| WakeupError::AuthorityRevoked)?;
    let _ = device_set_wakeup_enable(&cap, &handle.device, enable);
    Ok(())
}

// ── Wake IRQs (drivers/base/power/wakeirq.c) ───────────────────────

/// `dev_pm_set_wake_irq(dev, irq)`: the device's IO interrupt (`vector`)
/// becomes its wake IRQ, armed for system wake while the device may wake
/// ([`device_wakeup_arm_wake_irqs`]). `-EEXIST` when one is attached
/// (`dev_pm_attach_wake_irq`).
pub fn dev_pm_set_wake_irq(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    vector: u8,
) -> Result<(), WakeupError> {
    update(cap, device, |f| {
        if f.wakeirq.is_some() {
            return Err(WakeupError::Exists);
        }
        f.wakeirq = Some(vector);
        Ok(())
    })?
}

/// `dev_pm_clear_wake_irq(dev)`.
pub fn dev_pm_clear_wake_irq(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), WakeupError> {
    update(cap, device, |f| f.wakeirq = None)
}

/// `dev->power.wakeirq`'s vector.
pub fn device_wake_irq(device: &BusDevice) -> Option<u8> {
    flags(device.into()).wakeirq
}

/// The wake IRQs `dev_pm_arm_wake_irq` acts on: those of devices that may
/// wake (`device_may_wakeup`; Linux walks the wakeup sources, which only
/// such devices have).
fn armable_wake_irqs() -> Vec<u8> {
    TABLE
        .lock()
        .iter()
        .filter(|(_, f)| f.can_wakeup && f.wakeup)
        .filter_map(|(_, f)| f.wakeirq)
        .collect()
}

/// The wake IRQs the last [`device_wakeup_arm_wake_irqs`] armed.
static ARMED_WAKE_IRQS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u8>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// An interrupt that is no vector of its own, as the pin of a GPIO controller,
/// and that is the wake IRQ of a device ([`dev_pm_set_wake_line`]).
pub trait WakeLine: Send + Sync {
    /// `enable_irq_wake` or `disable_irq_wake`. False if it cannot wake the
    /// system.
    fn set_wake(&self, on: bool) -> bool;
    /// `__enable_irq` by `suspend_device_irqs`: its driver has it off in the
    /// sleep, and from now on it wakes the system
    /// (`IRQCHIP_ENABLE_WAKEUP_ON_SUSPEND`). A level that is there already does
    /// so at once.
    fn enable(&self);
}

/// The wake lines of the devices.
static WAKE_LINES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(WakeupDevice, Arc<dyn WakeLine>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Those that the last [`device_wakeup_arm_wake_irqs`] armed.
static ARMED_WAKE_LINES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Arc<dyn WakeLine>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `dev_pm_set_wake_irq(dev, irq)` for an interrupt that is a [`WakeLine`].
pub fn dev_pm_set_wake_line(
    device: WakeupDevice,
    line: Arc<dyn WakeLine>,
) -> Result<(), WakeupError> {
    let mut lines = WAKE_LINES.lock();
    if lines.iter().any(|(d, _)| *d == device) {
        return Err(WakeupError::Exists);
    }
    lines.push((device, line));
    Ok(())
}

/// `dev_pm_clear_wake_irq(dev)` for a [`WakeLine`]. One that is armed is disarmed
/// with the others.
pub fn dev_pm_clear_wake_line(device: WakeupDevice) {
    WAKE_LINES.lock().retain(|(d, _)| *d != device);
}

/// `device_wakeup_arm_wake_irqs` (`dpm_suspend_noirq`, before the devices'
/// noirq callbacks): `enable_irq_wake` for every wake IRQ of a device that
/// may wake (`dev_pm_arm_wake_irq`).
pub fn device_wakeup_arm_wake_irqs() {
    {
        let mut armed = ARMED_WAKE_IRQS.lock();
        for vector in armable_wake_irqs() {
            if narf_interrupts::wake::enable_irq_wake(vector).is_ok() {
                armed.push(vector);
            }
        }
    }
    // One that is armed already, after a suspend with no resume, stays as it is.
    let is_armed = |line: &Arc<dyn WakeLine>| {
        let armed = ARMED_WAKE_LINES.lock();
        armed.iter().any(|a| Arc::ptr_eq(a, line))
    };
    let lines: Vec<_> = WAKE_LINES.lock().iter().cloned().collect();
    for (device, line) in lines {
        if device_may_wakeup(device) && !is_armed(&line) && line.set_wake(true) {
            ARMED_WAKE_LINES.lock().push(line);
        }
    }
}

/// The part of `suspend_device_irqs` for the armed [`WakeLine`]s
/// (`suspend_device_irq`). It comes after the vectors of the devices wake the
/// system.
pub fn device_wakeup_enable_wake_irqs() {
    let armed: Vec<_> = ARMED_WAKE_LINES.lock().iter().cloned().collect();
    for line in armed {
        line.enable();
    }
}

/// `device_wakeup_disarm_wake_irqs` (`dpm_resume_noirq`, after the devices'
/// noirq callbacks): `disable_irq_wake` (`dev_pm_disarm_wake_irq`) for the
/// wake IRQs the arm step enabled. Linux re-evaluates `device_may_wakeup`
/// here; NARF also reaches the resume side after a suspend that never
/// armed, so it undoes exactly what was armed and nothing else.
pub fn device_wakeup_disarm_wake_irqs() {
    let armed = core::mem::take(&mut *ARMED_WAKE_IRQS.lock());
    for vector in armed {
        let _ = narf_interrupts::wake::disable_irq_wake(vector);
    }
    let lines = core::mem::take(&mut *ARMED_WAKE_LINES.lock());
    for line in lines {
        line.set_wake(false);
    }
}

/// `wakeup_source_sysfs_add(dev, ws)` (`add`) / `wakeup_source_sysfs_remove`
/// for the source with id `ws_id` attached to the device: sysfs adds or
/// removes `/sys/class/wakeup/wakeup<ws_id>`.
pub type ClassHook = fn(WakeupDevice, u32, bool);

static CLASS_HOOK: IrqSafeSpinLock<Option<ClassHook>> = IrqSafeSpinLock::new(None);

/// Install the `/sys/class/wakeup` side (`wakeup_sources_sysfs_init`).
pub fn set_class_hook(hook: ClassHook) {
    *CLASS_HOOK.lock() = Some(hook);
}

/// Swap the class hook (fixtures observing `wakeup_source_sysfs_add`).
#[doc(hidden)]
pub fn __test_swap_class_hook(hook: Option<ClassHook>) -> Option<ClassHook> {
    core::mem::replace(&mut *CLASS_HOOK.lock(), hook)
}

/// Every attached wakeup source: `(device, ws->id)`.
pub fn wakeup_sources() -> Vec<(WakeupDevice, u32)> {
    TABLE
        .lock()
        .iter()
        .filter_map(|(device, f)| f.ws_id.map(|id| (*device, id)))
        .collect()
}

/// `dpm_sysfs_wakeup_change`: called with the device and its new
/// `can_wakeup` whenever that changes, so sysfs merges or removes the
/// wakeup attribute group.
pub type SysfsHook = fn(&BusDevice, bool);

static SYSFS_HOOK: IrqSafeSpinLock<Option<SysfsHook>> = IrqSafeSpinLock::new(None);

/// Install the sysfs side of `dpm_sysfs_wakeup_change`.
pub fn set_sysfs_hook(hook: SysfsHook) {
    *SYSFS_HOOK.lock() = Some(hook);
}

/// Swap the sysfs hook (fixtures observing `dpm_sysfs_wakeup_change`).
#[doc(hidden)]
pub fn __test_swap_sysfs_hook(hook: Option<SysfsHook>) -> Option<SysfsHook> {
    core::mem::replace(&mut *SYSFS_HOOK.lock(), hook)
}

#[cfg(feature = "kernel-test")]
mod wakeup_sources_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `print_wakeup_source_stats`' columns: `%-12s` name, counts, then
    /// active_since / total / max / last_change / prevent_suspend in ms,
    /// an active source's running time folded into total and max.
    fn smoke_wakeup_sources_stats_line() -> TestResult {
        let ws = WakeupStats {
            event_count: 5,
            active_count: 4,
            relax_count: 3,
            expire_count: 1,
            wakeup_count: 2,
            active: true,
            total_time_ns: 30_000_000,
            max_time_ns: 20_000_000,
            last_time_ns: 1_000_000_000,
            timer_expires_ns: 0,
        };
        let mut out = alloc::string::String::new();
        wakeup_stats_line(&mut out, "0000:00:14.0", &ws, 1_025_000_000);
        if out != "0000:00:14.0\t4\t\t5\t\t2\t\t1\t\t25\t\t55\t\t25\t\t1000\t\t0\n" {
            return TestResult::Fail("active source line");
        }
        out.clear();
        wakeup_stats_line(&mut out, "deleted", &WakeupStats::default(), 7);
        if out != "deleted     \t0\t\t0\t\t0\t\t0\t\t0\t\t0\t\t0\t\t0\t\t0\n" {
            return TestResult::Fail("deleted line");
        }
        if !wakeup_sources_stats_text().starts_with(
            "name\t\tactive_count\tevent_count\twakeup_count\texpire_count\t\
             active_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time\n",
        ) {
            return TestResult::Fail("header");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/wakeup_sources", smoke_wakeup_sources_stats_line);
}
