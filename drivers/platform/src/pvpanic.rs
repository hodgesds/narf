// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Copyright (C) 2013 Fujitsu Limited
// SPDX-FileCopyrightText: Copyright (C) 2021 Oracle
// Derived work from Linux:
// - https://github.com/torvalds/linux/blob/v6.8/drivers/misc/pvpanic/pvpanic.c
// - https://github.com/torvalds/linux/blob/v6.8/drivers/misc/pvpanic/pvpanic-pci.c
// - https://github.com/torvalds/linux/blob/v6.8/drivers/misc/pvpanic/pvpanic-mmio.c
// Modified 2026-12-22: rewritten in Rust over NARF's bus and console.
// Linux kernel credits: see LICENSES.md.

//! pvpanic: one byte register through which a guest tells QEMU that its
//! kernel died, so the host can restart it, dump it or raise an alarm.
//!
//! Reading the register gives the events the host understands, writing one
//! raises it. The device comes as a PCI function (`-device pvpanic-pci`), as
//! an ISA port that ACPI describes (`QEMU0001`, `-device pvpanic`) and as a
//! device-tree node.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_bus::{BusDevice, BusDeviceCap, MmioRegion, PortRegion, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_filesystem::sysfs::{kobject_add_attr, kobject_add_fallible_writable_attr, Kobject};
use narf_filesystem::FsError;
use narf_init::InitResult;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::sync::SharedRegistryLock;
use narf_power::pci_pm::{EcamSleepIo, PciSleepIo};

/// `PVPANIC_PANICKED`: the kernel is dead.
pub const PANICKED: u8 = 1 << 0;
/// `PVPANIC_CRASH_LOADED`: it is dead and a crash kernel takes over. NARF
/// loads none, so it never raises this one.
pub const CRASH_LOADED: u8 = 1 << 1;

/// Where the register is.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Register {
    Memory(MmioRegion),
    Port(PortRegion),
    /// A byte of the tests'.
    #[cfg(feature = "kernel-test")]
    Model(&'static AtomicU8),
}

impl Register {
    fn read(&self) -> u8 {
        match self {
            // SAFETY: the probe checked that the region holds the register
            // and owns the device.
            Self::Memory(r) => unsafe { r.read8(0) },
            // SAFETY: the port is the device's by its `_CRS`.
            Self::Port(p) => unsafe { p.read8(0) },
            #[cfg(feature = "kernel-test")]
            Self::Model(b) => b.load(Ordering::Acquire),
        }
    }
    fn write(&self, v: u8) {
        match self {
            // SAFETY: as in `read`.
            Self::Memory(r) => unsafe { r.write8(0, v) },
            // SAFETY: as in `read`.
            Self::Port(p) => unsafe { p.write8(0, v) },
            #[cfg(feature = "kernel-test")]
            Self::Model(b) => b.store(v, Ordering::Release),
        }
    }
}

/// `struct pvpanic_instance`.
#[derive(Debug)]
pub(crate) struct Instance {
    register: Register,
    capability: u8,
    /// The events the administrator wants raised.
    events: AtomicU8,
}

impl Instance {
    pub(crate) fn new(register: Register) -> Self {
        let capability = register.read() & (PANICKED | CRASH_LOADED);
        Self {
            register,
            capability,
            events: AtomicU8::new(capability),
        }
    }

    /// `pvpanic_send_event` for this device.
    pub(crate) fn raise(&self, event: u8) {
        if event & self.capability & self.events.load(Ordering::Acquire) != 0 {
            self.register.write(event);
        }
    }

    /// `events_store`: a hexadecimal mask within the capability.
    pub(crate) fn store_events(&self, text: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(text).map_err(|_| FsError::InvalidData)?;
        let digits = text.trim_end_matches('\n');
        let digits = digits.strip_prefix("0x").unwrap_or(digits);
        let v = u32::from_str_radix(digits, 16).map_err(|_| FsError::InvalidData)?;
        if v & !u32::from(self.capability) != 0 {
            return Err(FsError::InvalidData);
        }
        self.events.store(v as u8, Ordering::Release);
        Ok(())
    }

    fn show_events(&self) -> String {
        format!("{:x}\n", self.events.load(Ordering::Acquire))
    }
}

static INSTANCES: SharedRegistryLock<Vec<Arc<Instance>>> = SharedRegistryLock::new(Vec::new());

/// `pvpanic_panic_notify`.
fn notify() {
    // The dying code may hold the lock.
    if let Some(all) = INSTANCES.try_lock() {
        for i in all.iter() {
            i.raise(PANICKED);
        }
    }
}

/// `devm_pvpanic_probe`; `node` is the device's directory in sysfs.
fn bind(register: Register, node: Option<TcbArc<Kobject>>) -> Arc<Instance> {
    let i = Arc::new(Instance::new(register));
    INSTANCES.lock().push(i.clone());
    narf_console::register_panic_notifier(notify);
    if let Some(node) = node {
        publish(&node, &i);
    }
    i
}

fn publish(node: &TcbArc<Kobject>, i: &Arc<Instance>) {
    let capability = i.capability;
    kobject_add_attr(node, "capability", move || format!("{capability:x}\n"));
    let (show, store) = (i.clone(), i.clone());
    kobject_add_fallible_writable_attr(
        node,
        "events",
        move || Ok(show.show_events()),
        move |text| store.store_events(text),
    );
}

// ── PCI ───────────────────────────────────────────────────────────────

const VENDOR_REDHAT: u16 = 0x1B36;
const DEVICE_PVPANIC: u16 = 0x0011;

#[derive(Debug)]
struct Function {
    at: narf_bus::BusAddr,
    instance: Arc<Instance>,
    /// The header as the probe left it.
    header: EcamSleepIo,
}

/// The bound PCI functions, for their sysfs directories and for resume.
static PCI: SharedRegistryLock<Vec<Function>> = SharedRegistryLock::new(Vec::new());

/// `pvpanic_pci_probe`.
fn pci_probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    if PCI.lock().iter().any(|f| f.at == device.addr) {
        return Ok(());
    }
    narf_bus::pci::set_command(&cap, &device, narf_bus::pci::cmd::MEM_SPACE)
        .map_err(|_| ProbeError::BadDevice)?;
    // SAFETY: the probe owns the function; BAR 0 is the register.
    let bar = unsafe { narf_bus::map_bar(&device, 0) }.map_err(|_| ProbeError::BadDevice)?;
    if !bar.contains(0, 1) {
        return Err(ProbeError::BadDevice);
    }
    let header = EcamSleepIo::new(cap, device);
    header.save_state().map_err(|_| ProbeError::BadDevice)?;
    let instance = bind(Register::Memory(bar), None);
    PCI.lock().push(Function {
        at: device.addr,
        instance,
        header,
    });
    // The register keeps nothing over a sleep, but its BAR must be back.
    narf_power::device_pm::register_device_pm(
        "pvpanic-pci",
        || Ok(()),
        || {
            for f in PCI.lock().iter() {
                let _ = f.header.restore_state();
            }
            Ok(())
        },
    );
    narf_filesystem::sysfs::install_pci_function_hook(pci_publish);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from("pvpanic-pci"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

/// Give a bound function's directory its attributes.
fn pci_publish(node: &TcbArc<Kobject>, device: BusDevice) {
    let i = PCI
        .lock()
        .iter()
        .find(|f| f.at == device.addr)
        .map(|f| f.instance.clone());
    if let Some(i) = i {
        publish(node, &i);
    }
}

// ── platform ──────────────────────────────────────────────────────────

/// The device of ACPI's `QEMU0001`: `pvpanic_mmio_probe`, whose first
/// resource is a port on a PC.
fn acpi_probe() -> InitResult {
    let mut found = InitResult::NotPresent;
    for dev in narf_aml::find_all_devices_by_hid("QEMU0001") {
        if !crate::intel_scu_ipc::acpi_device_present(&dev.path) {
            continue;
        }
        let Some(register) = acpi_register(&crate::intel_scu_ipc::acpi_crs(&dev.path)) else {
            continue;
        };
        let node =
            narf_filesystem::sysfs::acpi_bus::acpi_platform_device(&dev.path, "pvpanic-mmio");
        bind(register, node);
        found = InitResult::Ok;
    }
    found
}

/// The first port of a `_CRS`.
fn acpi_port(crs: &[narf_aml::resource::ResourceItem]) -> Option<u16> {
    use narf_aml::resource::ResourceItem;
    crs.iter().find_map(|r| match *r {
        ResourceItem::Io { min, length, .. } if length != 0 => Some(min),
        ResourceItem::FixedIo { base, length } if length != 0 => Some(base),
        _ => None,
    })
}

/// The first port or memory resource of a `_CRS`, claimed.
pub(crate) fn acpi_register(crs: &[narf_aml::resource::ResourceItem]) -> Option<Register> {
    if let Some(port) = acpi_port(crs) {
        // Each device is bound once, and never unbound.
        return narf_bus::claim_ports(port, 1, "pvpanic")
            .ok()
            .map(|claim| Register::Port(claim.keep()));
    }
    let (base, len) = crate::intel_scu_ipc::first_memory_resource(crs)?;
    map(base, len)
}

fn map(base: u64, len: u64) -> Option<Register> {
    if len == 0 {
        return None;
    }
    // SAFETY: firmware describes the window as this device's register, and
    // each device is bound once.
    let region = unsafe { narf_bus::claim_mmio(base, len, "pvpanic") }
        .ok()?
        .keep();
    Some(Register::Memory(region))
}

/// `qemu,pvpanic-mmio` in a device tree.
fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), ProbeError> {
    let (base, len) =
        narf_firmware_fdt::translate::node_reg(blob, path, 0).ok_or(ProbeError::BadDevice)?;
    let register = map(base, len).ok_or(ProbeError::BadDevice)?;
    bind(register, None);
    Ok(())
}

/// Register the PCI and device-tree matches, and look for the ACPI device
/// once the namespace is there.
pub fn register_initcalls() {
    use narf_init::Stage;
    narf_init::register(Stage::Subsys, "pvpanic", || {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "pvpanic-pci",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: VENDOR_REDHAT,
                device: DEVICE_PVPANIC,
            },
            probe: pci_probe,
        });
        narf_bus::register_dt_driver(narf_bus::DtMatch {
            name: "pvpanic-mmio",
            compatible: &["qemu,pvpanic-mmio"],
            probe: dt_probe,
        });
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "pvpanic-acpi", acpi_probe);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// The register takes an event only when the host knows it and the
    /// administrator left it on.
    fn smoke_pvpanic_events() -> TestResult {
        static BYTE: AtomicU8 = AtomicU8::new(0);
        BYTE.store(0xFD, Ordering::Release);
        // The host offers bits this driver does not know, and no crash
        // kernel event.
        let i = Instance::new(Register::Model(&BYTE));
        kt_assert_eq!(i.capability, PANICKED);
        kt_assert_eq!(i.show_events(), "1\n");
        i.raise(CRASH_LOADED);
        kt_assert_eq!(BYTE.load(Ordering::Acquire), 0xFD);
        i.raise(PANICKED);
        kt_assert_eq!(BYTE.load(Ordering::Acquire), PANICKED);

        for bad in [&b"2"[..], b"3\n", b"", b"x", b"100000001", b"\xFF"] {
            kt_assert!(i.store_events(bad).is_err());
        }
        kt_assert_eq!(i.store_events(b"0x0\n"), Ok(()));
        BYTE.store(0, Ordering::Release);
        i.raise(PANICKED);
        kt_assert_eq!(BYTE.load(Ordering::Acquire), 0);
        kt_assert_eq!(i.store_events(b"1\n"), Ok(()));
        i.raise(PANICKED);
        kt_assert_eq!(BYTE.load(Ordering::Acquire), PANICKED);
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/pvpanic", smoke_pvpanic_events);

    /// QEMU's `_CRS` is a single port, 0x505 unless told otherwise. A port
    /// that another driver holds is not used.
    #[cfg(target_arch = "x86_64")]
    fn smoke_pvpanic_acpi_port() -> TestResult {
        use narf_aml::resource::ResourceItem;
        let crs = |port| {
            [ResourceItem::Io {
                info: 1,
                min: port,
                max: port,
                alignment: 1,
                length: 1,
            }]
        };
        kt_assert_eq!(acpi_port(&crs(0x505)), Some(0x505));
        kt_assert!(acpi_register(&[]).is_none());
        // A port that no device of a test machine has.
        const NOBODYS: u16 = 0x9380;
        let held = narf_bus::claim_ports(NOBODYS, 1, "other");
        kt_assert!(held.is_ok());
        kt_assert!(acpi_register(&crs(NOBODYS)).is_none());
        drop(held);
        let Some(Register::Port(port)) = acpi_register(&crs(NOBODYS)) else {
            return TestResult::Fail("a free port was not claimed");
        };
        kt_assert_eq!(port.base(), NOBODYS);
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("drivers/platform/pvpanic", smoke_pvpanic_acpi_port);

    /// QEMU's device is bound, knows a panic, and shows its attributes.
    /// Raising the event would end this machine.
    fn smoke_pvpanic_live() -> TestResult {
        let g = PCI.lock();
        let Some(f) = g.first() else {
            return TestResult::Skip("no pvpanic device (QEMU -device pvpanic-pci)");
        };
        let i = f.instance.clone();
        kt_assert_eq!(i.capability & PANICKED, PANICKED);
        // Resume puts back the header the probe left.
        kt_assert!(f.header.restore_state().is_ok());
        kt_assert_eq!(i.register.read() & i.capability, i.capability);
        kt_assert!(INSTANCES.lock().iter().any(|x| Arc::ptr_eq(x, &i)));
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/pvpanic", smoke_pvpanic_live);
}
