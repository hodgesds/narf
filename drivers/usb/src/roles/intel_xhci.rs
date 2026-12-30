// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel xHCI USB role switch (`intel_xhci_usb_sw`).
//!
//! Linux ref: `drivers/usb/roles/intel-xhci-usb-role-switch.c` and
//! `xhci_create_intel_xhci_sw_pdev` in `drivers/usb/host/xhci-ext-caps.c`.
//!
//! Cherry Trail, Sunrise Point-LP and Apollo Lake xHCIs route their USB
//! port between the xHCI (host) and the xDCI (device controller) with two
//! registers in Intel's vendor extended capability: `DUAL_ROLE_CFG0`
//! selects the role through a software ID pin and VBUS-valid, and
//! `DUAL_ROLE_CFG1.HOST_MODE` reports when the mux has switched. The
//! xHCI driver creates an `intel_xhci_usb_sw` platform device for the
//! capability, and this driver registers it as a USB role switch.
//!
//! What "device" does: the register write and the mux switch, exactly as
//! Linux. The port then belongs to the xDCI, a separate PCI function
//! (a DWC3 core) that NARF has no driver for, and NARF has no USB gadget
//! stack to drive it either — so in device role the port stops enumerating
//! as a host port and nothing on the NARF side answers as a USB device.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{MmioRegion, PcieAddr};
use narf_drivers_extcon::fwnode::{
    fwnode_property_read_bool, relative_link, software_node_notify, software_node_notify_remove,
    software_node_register, software_node_register_unnamed, software_node_unregister, Fwnode,
    PropertyEntry,
};
use narf_drivers_extcon::usb_role::{
    usb_role_switch_register, usb_role_switch_unregister, SysfsParent, UsbRole, UsbRoleFuture,
    UsbRoleSwitch, UsbRoleSwitchDesc, UsbRoleSwitchOps,
};
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr, kobject_emit_uevent,
    Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::errno::{EEXIST, EIO, ETIMEDOUT};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::runtime_pm::{RpmEnv, RuntimePmDevice};
use narf_power::runtime_pm_sysfs::{populate_group, CoreRpm, RuntimePmSysfs};

use crate::xhci::ext_caps::PCI_DEVICE_ID_INTEL_CHERRYVIEW_XHCI;

/// `DRV_NAME` / `USB_SW_DRV_NAME`: the platform device and driver name.
pub const DRV_NAME: &str = "intel_xhci_usb_sw";
/// `intel_xhci_usb_node.name`: the switch's software node.
pub const SWNODE_NAME: &str = "intel-xhci-usb-sw";
/// `USB_SW_RESOURCE_SIZE`: the MMIO resource the platform device gets.
pub const USB_SW_RESOURCE_SIZE: u64 = 0x400;

/// `DUAL_ROLE_CFG0` and its bits.
pub const DUAL_ROLE_CFG0: u64 = 0x68;
pub const SW_VBUS_VALID: u32 = 1 << 24;
pub const SW_IDPIN_EN: u32 = 1 << 21;
pub const SW_IDPIN: u32 = 1 << 20;
pub const SW_SWITCH_EN: u32 = 1 << 16;
pub const DRD_CONFIG_DYNAMIC: u32 = 0;
pub const DRD_CONFIG_STATIC_HOST: u32 = 1;
pub const DRD_CONFIG_STATIC_DEVICE: u32 = 2;
pub const DRD_CONFIG_MASK: u32 = 3;
/// `DUAL_ROLE_CFG1` and its bit.
pub const DUAL_ROLE_CFG1: u64 = 0x6c;
pub const HOST_MODE: u32 = 1 << 29;
/// `DUAL_ROLE_CFG1_POLL_TIMEOUT`, in milliseconds.
pub const DUAL_ROLE_CFG1_POLL_TIMEOUT_MS: u64 = 1000;
/// The sleep between CFG1 reads, `usleep_range(5000, 10000)`.
const CFG1_POLL_MIN_US: u64 = 5000;
const CFG1_POLL_MAX_US: u64 = 10000;

/// The switch's register window (`data->base`, `readl` / `writel`).
pub trait DualRoleRegs: Send + Sync {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// The vendor capability inside the xHCI's MMIO BAR.
#[derive(Debug)]
pub struct XhciWindow {
    mmio: MmioRegion,
    base: u64,
}

impl XhciWindow {
    /// The window at capability offset `base` of `mmio`.
    pub fn new(mmio: MmioRegion, base: u64) -> Self {
        Self { mmio, base }
    }
    /// `base + offset` when the dword lies inside the BAR.
    fn at(&self, offset: u64) -> Option<u64> {
        let at = self.base.checked_add(offset)?;
        (at % 4 == 0 && at.checked_add(4)? <= self.mmio.len).then_some(at)
    }
}

impl DualRoleRegs for XhciWindow {
    fn read32(&self, offset: u64) -> u32 {
        match self.at(offset) {
            // SAFETY: in range and aligned (`at`); the xHCI BAR stays mapped
            // while its controller is registered.
            Some(at) => unsafe { self.mmio.read32(at) },
            None => u32::MAX,
        }
    }
    fn write32(&self, offset: u64, value: u32) {
        if let Some(at) = self.at(offset) {
            // SAFETY: as in `read32`; the dual-role registers belong to this
            // driver alone (and the AML that shares them under the ACPI
            // global lock).
            unsafe { self.mmio.write32(at, value) }
        }
    }
}

/// `acpi_acquire_global_lock(ACPI_WAIT_FOREVER)`, sleeping between
/// attempts while AML or the firmware holds the lock (ACPICA sleeps on the
/// global-lock semaphore). Bounded by the AML interpreter's indefinite-wait
/// limit, as `acquire_global_lock(u16::MAX)` is. `false` if it was not
/// taken.
async fn acquire_global_lock() -> bool {
    let deadline = narf_time::Deadline::after_ms(narf_aml::sync::MAX_INDEFINITE_WAIT_MS);
    loop {
        match narf_aml::sync::acquire_global_lock(0) {
            Ok(true) => return true,
            Ok(false) if !deadline.expired() => {
                narf_time::usleep_range(GLOBAL_LOCK_RETRY_US, 2 * GLOBAL_LOCK_RETRY_US).await;
            }
            _ => return false,
        }
    }
}

/// The sleep between global-lock attempts, in microseconds.
const GLOBAL_LOCK_RETRY_US: u64 = 1000;

/// `struct intel_xhci_usb_data` with its `set` / `get` operations.
pub struct IntelXhciUsbSw {
    regs: Arc<dyn DualRoleRegs>,
    rpm: TcbArc<RuntimePmDevice>,
    /// `!device_property_read_bool(dev, "sw_switch_disable")`.
    enable_sw_switch: bool,
    /// The CFG1 poll budget; Linux's `DUAL_ROLE_CFG1_POLL_TIMEOUT`, which
    /// only tests shorten.
    poll_timeout_ms: AtomicU64,
}

impl core::fmt::Debug for IntelXhciUsbSw {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelXhciUsbSw")
            .field("enable_sw_switch", &self.enable_sw_switch)
            .field("rpm", &self.rpm)
            .finish_non_exhaustive()
    }
}

impl IntelXhciUsbSw {
    pub fn enable_sw_switch(&self) -> bool {
        self.enable_sw_switch
    }
    pub fn runtime_pm(&self) -> &TcbArc<RuntimePmDevice> {
        &self.rpm
    }
    #[doc(hidden)]
    pub fn __set_poll_timeout_ms_for_test(&self, ms: u64) {
        self.poll_timeout_ms.store(ms, Ordering::Relaxed);
    }
}

impl IntelXhciUsbSw {
    /// `intel_xhci_usb_set_role`. Sleeps: in the runtime resume, while the
    /// ACPI global lock is contended, and between CFG1 reads. The global
    /// lock covers only the CFG0 read-modify-write, never a sleep: the
    /// runtime resume comes before it (Linux takes the lock first; the
    /// device has no runtime-PM callbacks, so the order changes nothing
    /// AML can see).
    async fn set_role(&self, role: UsbRole) -> Result<(), i64> {
        let _ = self.rpm.get_sync().await;
        // On many CHT devices ACPI event handlers read-modify-write CFG0
        // too: take the ACPI global lock around ours. NARF's global-lock
        // mutex exists with or without a FACS, so there is no
        // AE_NOT_CONFIGURED case; any failure is -EIO.
        if !acquire_global_lock().await {
            let _ = self.rpm.put();
            let _ = writeln!(
                narf_console::Writer,
                "  {DRV_NAME}: Error could not acquire lock"
            );
            return Err(EIO);
        }
        let mut val = self.regs.read32(DUAL_ROLE_CFG0);
        let drd_config = match role {
            UsbRole::None => {
                val |= SW_IDPIN;
                val &= !SW_VBUS_VALID;
                DRD_CONFIG_DYNAMIC
            }
            UsbRole::Host => {
                val &= !SW_IDPIN;
                val &= !SW_VBUS_VALID;
                DRD_CONFIG_STATIC_HOST
            }
            UsbRole::Device => {
                val |= SW_IDPIN;
                val |= SW_VBUS_VALID;
                DRD_CONFIG_STATIC_DEVICE
            }
        };
        val |= SW_IDPIN_EN;
        if self.enable_sw_switch {
            val &= !DRD_CONFIG_MASK;
            val |= SW_SWITCH_EN | drd_config;
        }
        self.regs.write32(DUAL_ROLE_CFG0, val);
        let _ = narf_aml::sync::release_global_lock();

        // In most cases the switch takes about 600 ms: read CFG1, sleep
        // 5-10 ms (usleep_range(5000, 10000)), until the timeout.
        let timeout = narf_time::Deadline::after_ms(self.poll_timeout_ms.load(Ordering::Relaxed));
        loop {
            let cfg1 = self.regs.read32(DUAL_ROLE_CFG1);
            if (cfg1 & HOST_MODE != 0) == (role == UsbRole::Host) {
                let _ = self.rpm.put();
                return Ok(());
            }
            narf_time::usleep_range(CFG1_POLL_MIN_US, CFG1_POLL_MAX_US).await;
            if timeout.expired() {
                break;
            }
        }
        let _ = self.rpm.put();
        let _ = writeln!(
            narf_console::Writer,
            "  {DRV_NAME}: Timeout waiting for role-switch"
        );
        Err(ETIMEDOUT)
    }

    /// `intel_xhci_usb_get_role`.
    async fn get_role(&self) -> UsbRole {
        let _ = self.rpm.get_sync().await;
        let val = self.regs.read32(DUAL_ROLE_CFG0);
        let _ = self.rpm.put();
        if val & SW_IDPIN == 0 {
            UsbRole::Host
        } else if val & SW_VBUS_VALID != 0 {
            UsbRole::Device
        } else {
            UsbRole::None
        }
    }
}

impl UsbRoleSwitchOps for IntelXhciUsbSw {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        Box::pin(self.set_role(role))
    }
    fn get(&self) -> UsbRoleFuture<'_, Option<UsbRole>> {
        Box::pin(async move { Some(self.get_role().await) })
    }
}

/// The xHCI PCI function the platform device hangs off.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciParent {
    pub addr: PcieAddr,
    /// The xHCI's PCI device id (`pci->device`).
    pub device_id: u16,
}

/// The `intel_xhci_usb_sw` platform device, bound to this driver.
pub struct IntelXhciSwDevice {
    parent: PciParent,
    /// The `IORESOURCE_MEM` resource, `[start, end]`.
    resource: (u64, u64),
    /// The managed software node with `sw_switch_disable` (Cherry Trail).
    pdev_fwnode: Option<Fwnode>,
    /// `intel_xhci_usb_node`, the switch's firmware node.
    sw_fwnode: Fwnode,
    provider: Arc<IntelXhciUsbSw>,
    sw: Arc<UsbRoleSwitch>,
    kobj: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
}

impl core::fmt::Debug for IntelXhciSwDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelXhciSwDevice")
            .field("parent", &self.parent)
            .field("resource", &self.resource)
            .field("pdev_fwnode", &self.pdev_fwnode)
            .field("sw", &self.sw)
            .finish_non_exhaustive()
    }
}

impl IntelXhciSwDevice {
    pub fn parent(&self) -> PciParent {
        self.parent
    }
    /// The platform device's memory resource, `[start, end]`.
    pub fn resource(&self) -> (u64, u64) {
        self.resource
    }
    pub fn switch(&self) -> &Arc<UsbRoleSwitch> {
        &self.sw
    }
    pub fn provider(&self) -> &Arc<IntelXhciUsbSw> {
        &self.provider
    }
    pub fn kobject(&self) -> Option<TcbArc<Kobject>> {
        self.kobj.lock().clone()
    }
}

static DEVICES: IrqSafeSpinLock<Vec<Arc<IntelXhciSwDevice>>> = IrqSafeSpinLock::new(Vec::new());

/// Every bound `intel_xhci_usb_sw` device.
pub fn devices() -> Vec<Arc<IntelXhciSwDevice>> {
    DEVICES.lock().clone()
}

/// `xhci_create_intel_xhci_sw_pdev` followed by `intel_xhci_usb_probe`:
/// create the platform device for the vendor capability whose registers
/// `regs` reaches (at physical `res_start`), register its role switch and
/// publish both under the xHCI's PCI node. `-EEXIST` when the device or the
/// switch's software node already exists (Linux's single
/// `PLATFORM_DEVID_NONE` device).
pub fn xhci_create_intel_xhci_sw_pdev(
    parent: PciParent,
    regs: Arc<dyn DualRoleRegs>,
    res_start: u64,
    env: TcbArc<dyn RpmEnv>,
) -> Result<Arc<IntelXhciSwDevice>, i64> {
    if !DEVICES.lock().is_empty() {
        return Err(EEXIST);
    }
    let pdev_fwnode = (parent.device_id == PCI_DEVICE_ID_INTEL_CHERRYVIEW_XHCI).then(|| {
        // device_create_managed_software_node(&pdev->dev, role_switch_props)
        software_node_register_unnamed(vec![PropertyEntry::bool("sw_switch_disable")])
    });
    let unwind_pdev = |node: &Option<Fwnode>| {
        if let Some(node) = node {
            software_node_unregister(node);
        }
    };

    // intel_xhci_usb_probe
    let sw_fwnode = match software_node_register(SWNODE_NAME, None, Vec::new()) {
        Ok(node) => node,
        Err(e) => {
            unwind_pdev(&pdev_fwnode);
            return Err(e);
        }
    };
    let enable_sw_switch = !pdev_fwnode
        .as_ref()
        .is_some_and(|n| fwnode_property_read_bool(n, "sw_switch_disable"));
    let rpm = RuntimePmDevice::new(DRV_NAME, None, None, env);
    let provider = narf_lib::sync::shared_arc(IntelXhciUsbSw {
        regs,
        rpm: rpm.clone(),
        enable_sw_switch,
        poll_timeout_ms: AtomicU64::new(DUAL_ROLE_CFG1_POLL_TIMEOUT_MS),
    });
    let sw = match usb_role_switch_register(UsbRoleSwitchDesc {
        fwnode: Some(sw_fwnode.clone()),
        allow_userspace_control: true,
        name: None,
        parent_name: DRV_NAME.to_string(),
        parent: SysfsParent::Deferred,
        ops: provider.clone(),
    }) {
        Ok(sw) => sw,
        Err(e) => {
            software_node_unregister(&sw_fwnode);
            unwind_pdev(&pdev_fwnode);
            return Err(e);
        }
    };
    let _ = rpm.set_active();
    rpm.enable();

    let dev = Arc::new(IntelXhciSwDevice {
        parent,
        resource: (res_start, res_start + USB_SW_RESOURCE_SIZE - 1),
        pdev_fwnode,
        sw_fwnode,
        provider,
        sw,
        kobj: IrqSafeSpinLock::new(None),
    });
    DEVICES.lock().push(dev.clone());
    narf_filesystem::sysfs::install_pci_function_hook(pci_function_hook);
    if let Some(pci) = pci_function_kobj(parent.addr) {
        publish(&dev, &pci);
    }
    Ok(dev)
}

/// `intel_xhci_usb_remove` and the platform device's removal: the switch,
/// its software node, the device's nodes and the managed software node go.
pub fn intel_xhci_usb_remove(dev: &Arc<IntelXhciSwDevice>) {
    DEVICES.lock().retain(|d| !Arc::ptr_eq(d, dev));
    // pm_runtime_disable: callback-free, so one poll completes it.
    let rpm = dev.provider.rpm.clone();
    let fut = rpm.disable();
    let mut fut = core::pin::pin!(fut);
    let _ = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    usb_role_switch_unregister(&dev.sw);
    software_node_unregister(&dev.sw_fwnode);
    unpublish(dev);
    if let Some(node) = &dev.pdev_fwnode {
        software_node_unregister(node);
    }
}

// ── sysfs ────────────────────────────────────────────────────────────

/// The canonical node of PCI function `addr`, named as
/// `narf_filesystem::sysfs` names it (`pci<seg>:<bus>/<seg>:<bus>:<dev>.<fn>`).
fn pci_function_kobj(addr: PcieAddr) -> Option<TcbArc<Kobject>> {
    get_root()
        .get_child("devices")?
        .get_child(&format!("pci{:04x}:{:02x}", addr.segment, addr.bus))?
        .get_child(&format!(
            "{:04x}:{:02x}:{:02x}.{}",
            addr.segment, addr.bus, addr.device, addr.function
        ))
}

fn pci_function_hook(kobj: &TcbArc<Kobject>, device: narf_bus::BusDevice) {
    let narf_bus::BusAddr::Pcie(addr) = device.addr else {
        return;
    };
    let matching: Vec<_> = DEVICES
        .lock()
        .iter()
        .filter(|d| d.parent.addr == addr)
        .cloned()
        .collect();
    for dev in matching {
        publish(&dev, kobj);
    }
}

/// The platform device's `uevent`: `dev_uevent`'s `DRIVER=` (bound) and
/// `platform_uevent`'s `MODALIAS=platform:<name>` (no OF or ACPI modalias).
pub fn pdev_uevent_body() -> String {
    format!("DRIVER={DRV_NAME}\nMODALIAS=platform:{DRV_NAME}\n")
}

/// `<pci>/intel_xhci_usb_sw/` with the platform bus and driver links, the
/// runtime-PM `power/` group and the switch below it. Idempotent.
///
/// LINUX-GAP: the bus's `driver_override` attribute, the driver
/// directory's `bind` / `unbind` / `uevent`, the `/proc/iomem` entry of the
/// resource and the `KOBJ_BIND` uevent are not produced.
fn publish(dev: &Arc<IntelXhciSwDevice>, pci: &TcbArc<Kobject>) {
    let node = {
        let mut slot = dev.kobj.lock();
        if slot.is_some() {
            return;
        }
        let node = get_or_create_child(pci, DRV_NAME);
        *slot = Some(node.clone());
        node
    };
    kobject_add_uevent_attr(&node, pdev_uevent_body());
    // modalias_show: no OF or ACPI modalias, so "platform:%s\n".
    kobject_add_attr(&node, "modalias", || format!("platform:{DRV_NAME}\n"));
    let root = get_root();
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "platform");
    let bus_devices = get_or_create_child(&bus, "devices");
    let drivers = get_or_create_child(&bus, "drivers");
    let drv = get_or_create_child(&drivers, DRV_NAME);
    node.add_symlink("subsystem", relative_link(&node, &bus));
    node.add_symlink("driver", relative_link(&node, &drv));
    bus_devices.add_symlink(DRV_NAME, relative_link(&bus_devices, &node));
    drv.add_symlink(DRV_NAME, relative_link(&drv, &node));
    if let Some(fwnode) = &dev.pdev_fwnode {
        software_node_notify(&node, fwnode);
    }
    let power = get_or_create_child(&node, "power");
    let rpm = dev.provider.rpm.clone();
    populate_group(
        &power,
        Arc::new(move || {
            Arc::new(CoreRpm {
                device: rpm.clone(),
                driver_policy: false,
            }) as Arc<dyn RuntimePmSysfs>
        }),
    );
    kobject_emit_uevent(&node, UeventAction::Add);
    dev.sw.publish_under(&node);
}

fn unpublish(dev: &IntelXhciSwDevice) {
    let Some(node) = dev.kobj.lock().take() else {
        return;
    };
    kobject_emit_uevent(&node, UeventAction::Remove);
    if let Some(fwnode) = &dev.pdev_fwnode {
        software_node_notify_remove(&node, fwnode);
    }
    if let Some(bus) = get_root()
        .get_child("bus")
        .and_then(|b| b.get_child("platform"))
    {
        if let Some(devices) = bus.get_child("devices") {
            devices.remove_symlink(DRV_NAME);
        }
        if let Some(drivers) = bus.get_child("drivers") {
            if let Some(drv) = drivers.get_child(DRV_NAME) {
                drv.remove_symlink(DRV_NAME);
            }
        }
    }
    if let Some(pci) = pci_function_kobj(dev.parent.addr) {
        pci.remove_child(DRV_NAME);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    for dev in devices() {
        intel_xhci_usb_remove(&dev);
    }
}
