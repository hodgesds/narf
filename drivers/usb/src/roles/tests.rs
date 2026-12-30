// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-level smokes for the Intel xHCI role switch and the xHCI
//! extended-capability walk, against fake register spaces.
//!
//! Expected register values follow
//! `drivers/usb/roles/intel-xhci-usb-role-switch.c`; the walk follows
//! `drivers/usb/host/xhci-ext-caps.h::xhci_find_next_ext_cap`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Waker};

use narf_bus::PcieAddr;
use narf_drivers_extcon::usb_role::UsbRole;
use narf_filesystem::sysfs::{get_or_create_child, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EEXIST, ETIMEDOUT};
use narf_power::runtime_pm::{ManualEnv, RpmStatus};

use super::intel_xhci::*;
use crate::xhci::ext_caps::{
    find_next_ext_cap, has_intel_usb_role_sw_quirk, CapSpace, XHCI_EXT_CAPS_VENDOR_INTEL,
};
use narf_lib::tcb_arena::TcbArc;

// ── fakes ────────────────────────────────────────────────────────────

/// A capability space image, one u32 per dword.
struct FakeCaps(Vec<u32>);

impl CapSpace for FakeCaps {
    fn read32(&self, offset: u64) -> Option<u32> {
        if offset % 4 != 0 {
            return None;
        }
        self.0.get(usize::try_from(offset / 4).ok()?).copied()
    }
}

impl FakeCaps {
    fn new() -> Self {
        Self(alloc::vec![0; 0x400 / 4])
    }
    fn set(&mut self, offset: u64, v: u32) {
        self.0[(offset / 4) as usize] = v;
    }
}

fn cap_header(id: u8, next_dwords: u8) -> u32 {
    u32::from(id) | (u32::from(next_dwords) << 8)
}

/// The dual-role registers with a mux that follows the ID pin: CFG1
/// reports host mode while CFG0's software ID pin is low, unless `stuck`.
struct FakeRegs {
    cfg0: AtomicU32,
    cfg1: AtomicU32,
    stuck: AtomicBool,
}

impl FakeRegs {
    fn new(cfg0: u32) -> Arc<Self> {
        Arc::new(Self {
            cfg0: AtomicU32::new(cfg0),
            cfg1: AtomicU32::new(0),
            stuck: AtomicBool::new(false),
        })
    }
    fn cfg0(&self) -> u32 {
        self.cfg0.load(Ordering::Relaxed)
    }
}

impl DualRoleRegs for FakeRegs {
    fn read32(&self, offset: u64) -> u32 {
        match offset {
            DUAL_ROLE_CFG0 => self.cfg0.load(Ordering::Relaxed),
            DUAL_ROLE_CFG1 => self.cfg1.load(Ordering::Relaxed),
            _ => 0,
        }
    }
    fn write32(&self, offset: u64, value: u32) {
        if offset != DUAL_ROLE_CFG0 {
            return;
        }
        self.cfg0.store(value, Ordering::Relaxed);
        if !self.stuck.load(Ordering::Relaxed) {
            let host = value & SW_IDPIN == 0;
            let cfg1 = self.cfg1.load(Ordering::Relaxed);
            self.cfg1.store(
                if host {
                    cfg1 | HOST_MODE
                } else {
                    cfg1 & !HOST_MODE
                },
                Ordering::Relaxed,
            );
        }
    }
}

/// A PCI function address no QEMU machine populates.
const ADDR: PcieAddr = PcieAddr {
    segment: 0,
    bus: 0xfe,
    device: 0x14,
    function: 0,
};

fn reset() {
    __reset_for_test();
    narf_drivers_extcon::usb_role::__reset_for_test();
    narf_drivers_extcon::fwnode::__reset_software_nodes_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// Run a switch future to completion from the test harness, as the sysfs
/// `role` attribute does.
fn wait<F: Future>(f: F) -> F::Output {
    narf_filesystem::wait_sync(f)
}

fn fake_pci_node() -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    get_or_create_child(&get_or_create_child(&devices, "pci0000:fe"), "0000:fe:14.0")
}

fn create(device_id: u16, regs: Arc<FakeRegs>) -> Result<Arc<IntelXhciSwDevice>, &'static str> {
    xhci_create_intel_xhci_sw_pdev(
        PciParent {
            addr: ADDR,
            device_id,
        },
        regs,
        0xfe00_0000 + 0x8070,
        ManualEnv::new(),
    )
    .map_err(|_| "intel_xhci_usb_sw creation failed")
}

// ── extended-capability walk ─────────────────────────────────────────

/// `xhci_find_next_ext_cap`: xECP from HCCPARAMS1, id filtering, `start`
/// exclusion, the `next == 0` end, and an all-ones controller.
fn smoke_xhci_ext_cap_walk() -> TestResult {
    let mut caps = FakeCaps::new();
    // xECP = 0x200 bytes = 0x80 dwords.
    caps.set(0x10, 0x80 << 16);
    caps.set(0x200, cap_header(1, 4));
    caps.set(0x210, cap_header(2, 8));
    caps.set(0x230, cap_header(2, 0x10));
    caps.set(0x270, cap_header(XHCI_EXT_CAPS_VENDOR_INTEL, 0));
    let ok = find_next_ext_cap(&caps, 0, None) == Some(0x200)
        && find_next_ext_cap(&caps, 0x200, None) == Some(0x210)
        && find_next_ext_cap(&caps, 0x210, Some(2)) == Some(0x230)
        && find_next_ext_cap(&caps, 0, Some(2)) == Some(0x210)
        && find_next_ext_cap(&caps, 0, Some(XHCI_EXT_CAPS_VENDOR_INTEL)) == Some(0x270)
        && find_next_ext_cap(&caps, 0x270, None).is_none()
        && find_next_ext_cap(&caps, 0, Some(10)).is_none();
    if !ok {
        return TestResult::Fail("ext cap walk order or filtering wrong");
    }
    let mut dead = FakeCaps::new();
    dead.set(0x10, u32::MAX);
    let mut none = FakeCaps::new();
    none.set(0x10, 0x0000_ffff);
    let mut runaway = FakeCaps::new();
    runaway.set(0x10, 0x80 << 16);
    runaway.set(0x200, cap_header(1, 0xff));
    if find_next_ext_cap(&dead, 0, None).is_some()
        || find_next_ext_cap(&none, 0, None).is_some()
        || find_next_ext_cap(&runaway, 0x200, None).is_some()
    {
        return TestResult::Fail("dead controller, empty list or out-of-window link not ended");
    }
    let quirks = has_intel_usb_role_sw_quirk(0x8086, 0x22b5)
        && has_intel_usb_role_sw_quirk(0x8086, 0x9d2f)
        && has_intel_usb_role_sw_quirk(0x8086, 0x5aa8)
        && !has_intel_usb_role_sw_quirk(0x8086, 0x51ed)
        && !has_intel_usb_role_sw_quirk(0x1022, 0x9d2f);
    if !quirks {
        return TestResult::Fail("XHCI_INTEL_USB_ROLE_SW quirk table wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/roles", smoke_xhci_ext_cap_walk);

// ── Intel switch ─────────────────────────────────────────────────────

/// The platform device and its switch in sysfs: the device under the
/// xHCI's PCI node with its platform uevent, modalias, bus/driver links and
/// runtime-PM group, the switch in its `usb_role/` directory with a
/// writable `role` and its software-node links.
fn smoke_intel_xhci_sw_sysfs() -> TestResult {
    reset();
    let r = (|| {
        let pci = fake_pci_node();
        let mut events = UeventReader::new();
        let dev = create(0x9d2f, FakeRegs::new(0))?;
        if dev.resource() != (0xfe00_8070, 0xfe00_8070 + 0x3ff) {
            return Err("resource not cap base + 0x400");
        }
        let pdev = pci
            .get_child("intel_xhci_usb_sw")
            .ok_or("platform device node missing")?;
        if pdev.attr_show("uevent").as_deref()
            != Some("DRIVER=intel_xhci_usb_sw\nMODALIAS=platform:intel_xhci_usb_sw\n")
            || pdev.attr_show("modalias").as_deref() != Some("platform:intel_xhci_usb_sw\n")
        {
            return Err("platform uevent / modalias wrong");
        }
        if pdev.get_symlink("subsystem").as_deref() != Some("../../../../bus/platform")
            || pdev.get_symlink("driver").as_deref()
                != Some("../../../../bus/platform/drivers/intel_xhci_usb_sw")
        {
            return Err("platform subsystem / driver link wrong");
        }
        let bus = get_root()
            .get_child("bus")
            .and_then(|b| b.get_child("platform"))
            .ok_or("/sys/bus/platform missing")?;
        if bus
            .get_child("devices")
            .and_then(|d| d.get_symlink("intel_xhci_usb_sw"))
            .as_deref()
            != Some("../../../devices/pci0000:fe/0000:fe:14.0/intel_xhci_usb_sw")
        {
            return Err("/sys/bus/platform/devices link wrong");
        }
        if pdev.get_symlink("software_node").is_some() {
            return Err("non-CHT device has a managed software node");
        }
        let power = pdev.get_child("power").ok_or("power/ missing")?;
        if power.attr_show("runtime_status").as_deref() != Some("active\n") {
            return Err("runtime PM not set active at probe");
        }
        let sw_node = pdev
            .get_child("usb_role")
            .and_then(|d| d.get_child("intel_xhci_usb_sw-role-switch"))
            .ok_or("switch not under the platform device")?;
        if !sw_node.has_attr("role") {
            return Err("role hidden despite allow_userspace_control");
        }
        if sw_node.get_symlink("device").as_deref() != Some("../../../intel_xhci_usb_sw")
            || sw_node.get_symlink("software_node").as_deref()
                != Some("../../../../../../kernel/software_nodes/intel-xhci-usb-sw")
        {
            return Err("switch device / software_node link wrong");
        }
        // Only this smoke's devices: the uevent ring is global.
        let added: Vec<String> = core::iter::from_fn(|| Some(events.drain(64)))
            .take_while(|batch| !batch.is_empty())
            .flatten()
            .filter(|e| {
                e.action == UeventAction::Add && e.devpath.starts_with("/devices/pci0000:fe/")
            })
            .map(|e| String::from(e.devpath))
            .collect();
        if added
            != [
                "/devices/pci0000:fe/0000:fe:14.0/intel_xhci_usb_sw",
                "/devices/pci0000:fe/0000:fe:14.0/intel_xhci_usb_sw/usb_role/intel_xhci_usb_sw-role-switch",
            ]
        {
            return Err("KOBJ_ADD order not device then switch");
        }
        if create(0x9d2f, FakeRegs::new(0)).is_ok()
            || xhci_create_intel_xhci_sw_pdev(
                PciParent {
                    addr: ADDR,
                    device_id: 0x9d2f,
                },
                FakeRegs::new(0),
                0,
                ManualEnv::new(),
            )
            .err()
                != Some(EEXIST)
        {
            return Err("second device not refused with EEXIST");
        }
        intel_xhci_usb_remove(&dev);
        if pci.get_child("intel_xhci_usb_sw").is_some()
            || narf_drivers_extcon::usb_role::usb_role_switches()
                .iter()
                .any(|s| s.name() == "intel_xhci_usb_sw-role-switch")
        {
            return Err("remove left the device or switch");
        }
        create(0x9d2f, FakeRegs::new(0)).map(|_| ())
    })();
    finish(r)
}
kernel_test_in!("drivers/usb/roles", smoke_intel_xhci_sw_sysfs);

/// `intel_xhci_usb_set_role` / `get_role` on the registers: the ID pin,
/// VBUS valid, ID-pin enable, software switch enable and DRD config per
/// role, unrelated bits kept, the CFG1 confirmation, and the role read back
/// from CFG0 — through `role` as userspace drives it.
fn smoke_intel_xhci_sw_registers() -> TestResult {
    reset();
    let r = (|| {
        let _pci = fake_pci_node();
        // Bit 4 is not the driver's; a stale static-device DRD config.
        let regs = FakeRegs::new(0x0000_0012);
        let dev = create(0x5aa8, regs.clone())?;
        if !dev.provider().enable_sw_switch() {
            return Err("software switch disabled without sw_switch_disable");
        }
        let node = dev.switch().kobject().ok_or("switch not published")?;
        let store = |b: &[u8]| node.attr_store("role", b).unwrap_or(Err(FsError::NotFound));
        // Hardware reset value: IDPIN low reads as host.
        if node.attr_show("role").as_deref() != Some("host\n") {
            return Err("CFG0 with ID pin low not read as host");
        }
        for (input, cfg0, shown) in [
            (
                &b"device"[..],
                0x0131_0012 | DRD_CONFIG_STATIC_DEVICE,
                "device\n",
            ),
            (b"host\n", 0x0021_0010 | DRD_CONFIG_STATIC_HOST, "host\n"),
            (b"none", 0x0031_0010 | DRD_CONFIG_DYNAMIC, "none\n"),
        ] {
            store(input).map_err(|_| "role write failed")?;
            if regs.cfg0() != cfg0 {
                return Err("CFG0 value wrong for the role");
            }
            if node.attr_show("role").as_deref() != Some(shown) {
                return Err("role not read back from CFG0");
            }
        }
        let rpm = dev.provider().runtime_pm().state();
        if rpm.usage_count != 0 || rpm.status != RpmStatus::Active {
            return Err("runtime PM reference leaked or device not active");
        }
        // The mux never confirms: -ETIMEDOUT after the poll budget, CFG0
        // written anyway, and the cached role unchanged.
        regs.stuck.store(true, Ordering::Relaxed);
        dev.provider().__set_poll_timeout_ms_for_test(30);
        if wait(dev.switch().set_role(UsbRole::Host)) != Err(ETIMEDOUT) {
            return Err("unconfirmed switch not ETIMEDOUT");
        }
        if regs.cfg0() & SW_IDPIN != 0 {
            return Err("CFG0 not written before the poll");
        }
        // Stuck in host mode: a device request is never confirmed either.
        regs.cfg1.store(HOST_MODE, Ordering::Relaxed);
        if store(b"device") != Err(FsError::TransferTimedOut) {
            return Err("sysfs write of a timed-out switch not ETIMEDOUT");
        }
        if dev.provider().runtime_pm().state().usage_count != 0 {
            return Err("timed-out set leaked a runtime PM reference");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/usb/roles", smoke_intel_xhci_sw_registers);

/// The CFG1 poll sleeps: a set whose mux has not switched yet returns
/// `Pending` after writing CFG0 (its timer armed, the runtime-PM reference
/// held, `sw->lock` held so a `role` read waits), and completes once the
/// mux reports the new mode.
fn smoke_intel_xhci_sw_set_sleeps() -> TestResult {
    reset();
    let r = (|| {
        let _pci = fake_pci_node();
        let regs = FakeRegs::new(0);
        let dev = create(0x5aa8, regs.clone())?;
        regs.stuck.store(true, Ordering::Relaxed);
        regs.cfg1.store(0, Ordering::Relaxed);
        let mut cx = Context::from_waker(Waker::noop());
        let mut set = core::pin::pin!(dev.switch().set_role(UsbRole::Host));
        if set.as_mut().poll(&mut cx).is_ready() {
            return Err("unconfirmed set did not sleep");
        }
        if regs.cfg0() & SW_IDPIN != 0 || regs.cfg0() & SW_IDPIN_EN == 0 {
            return Err("CFG0 not written before the sleep");
        }
        if dev.provider().runtime_pm().state().usage_count != 1 {
            return Err("runtime PM reference not held across the sleep");
        }
        let mut read = core::pin::pin!(dev.switch().get_role());
        if read.as_mut().poll(&mut cx).is_ready() {
            return Err("get did not wait for the sleeping set");
        }
        // The mux switches.
        regs.cfg1.store(HOST_MODE, Ordering::Relaxed);
        if wait(set.as_mut()) != Ok(()) {
            return Err("set not confirmed once CFG1 reports host");
        }
        if wait(read.as_mut()) != UsbRole::Host {
            return Err("get did not read host after the set");
        }
        if dev.provider().runtime_pm().state().usage_count != 0 {
            return Err("runtime PM reference leaked");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/usb/roles", smoke_intel_xhci_sw_set_sleeps);

/// Cherry Trail: the managed software node's `sw_switch_disable` keeps the
/// firmware's DRD config and software-switch enable bits untouched, and the
/// platform device links its unnamed software node.
fn smoke_intel_xhci_sw_cherrytrail() -> TestResult {
    reset();
    let r = (|| {
        let pci = fake_pci_node();
        let regs = FakeRegs::new(0x0000_0002);
        let dev = create(0x22b5, regs.clone())?;
        if dev.provider().enable_sw_switch() {
            return Err("sw_switch_disable not honoured");
        }
        wait(dev.switch().set_role(UsbRole::Host)).map_err(|_| "set host failed")?;
        if regs.cfg0() != SW_IDPIN_EN | DRD_CONFIG_STATIC_DEVICE {
            return Err("CHT set touched DRD config or SW_SWITCH_EN");
        }
        wait(dev.switch().set_role(UsbRole::Device)).map_err(|_| "set device failed")?;
        if regs.cfg0() != SW_VBUS_VALID | SW_IDPIN_EN | SW_IDPIN | DRD_CONFIG_STATIC_DEVICE {
            return Err("CHT device role bits wrong");
        }
        let link = pci
            .get_child("intel_xhci_usb_sw")
            .and_then(|p| p.get_symlink("software_node"))
            .ok_or("managed software node not linked")?;
        if !link.starts_with("../../../../kernel/software_nodes/node") {
            return Err("managed software node link wrong");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/usb/roles", smoke_intel_xhci_sw_cherrytrail);
