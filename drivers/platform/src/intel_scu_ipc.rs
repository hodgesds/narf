// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel SCU / PMC IPC (`/sys/class/intel_scu_ipc`).
//!
//! Linux ref: `drivers/platform/x86/intel_scu_ipc.c` (the IPC-1 mailbox:
//! `intel_scu_ipc_dev_command_with_size`, `intel_scu_ipc_dev_simple_command`,
//! `busy_loop`, `__intel_scu_ipc_register`),
//! `drivers/platform/x86/intel_scu_pltdrv.c` (the ACPI `INTC1026` device:
//! the PMC IPC of Tiger Lake and later, which `intel_pmc_mux` talks to) and
//! `include/linux/platform_data/x86/intel_scu_ipc.h`.
//!
//! The mailbox is one MMIO block: a command register at 0 (writing it
//! starts the command), a status register at 0x04 (busy, error, IRQ), a
//! 16-byte write buffer at 0x80 and a 16-byte read buffer at 0x90. One
//! command runs at a time (`ipclock`, a mutex); a command whose mailbox is
//! still busy is refused with `-EBUSY`, and one that stays busy for
//! `IPC_TIMEOUT` (10 s) fails with `-ETIMEDOUT`, one that ends with the
//! error bit with `-EIO`. Only one IPC device registers (`-EBUSY` for a
//! second), as in Linux.
//!
//! Commands sleep, as Linux's do: they are futures that wait for the
//! mutex and then sleep 25–100 µs between status reads (Linux's
//! `readx_poll_timeout(.., 100, ..)`) until busy clears or `IPC_TIMEOUT`
//! passes. Callers await them from task context holding no spinlock; the
//! mutex nests inside whatever sleeping lock the caller holds (the
//! role-switch class's `sw->lock`) and never takes one itself.
//!
//! LINUX-GAP: the completion interrupt (`ioc`, `ipc_wait_for_interrupt`)
//! is not requested; every command polls the status as Linux does for a
//! device without an IRQ. The outcome codes are the same.
//!
//! Not ported: the PCI SCUs of `intel_scu_pcidrv.c` (Medfield-era to
//! Broxton IDs) and the PMIC register accessors built on `pwr_reg_rdwr`
//! (`intel_scu_ipc_dev_ioread8` / `_writev` / `_update`): no NARF platform
//! uses them.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_aml::resource::ResourceItem;
use narf_drivers_extcon::fwnode::relative_link;
use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr,
    kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::errno::{EBUSY, EINVAL, EIO, ENOMEM, ETIMEDOUT};
use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbArc;

/// The ACPI id of the platform IPC device (`intel_scu_acpi_ids`).
pub const INTEL_SCU_ACPI_HID: &str = "INTC1026";
/// `intel_scu_platform_driver.driver.name`.
pub const INTEL_SCU_DRIVER: &str = "intel_scu";

/// `IPC_STATUS` and its bits.
pub const IPC_STATUS: u32 = 0x04;
pub const IPC_STATUS_IRQ: u32 = 1 << 2;
pub const IPC_STATUS_ERR: u32 = 1 << 1;
pub const IPC_STATUS_BUSY: u32 = 1 << 0;
/// `IPC_WRITE_BUFFER` / `IPC_READ_BUFFER`: 16 bytes each.
pub const IPC_WRITE_BUFFER: u32 = 0x80;
pub const IPC_READ_BUFFER: u32 = 0x90;
/// `IPC_IOC`: interrupt on completion, set on every command.
pub const IPC_IOC: u32 = 0x100;
/// `IPC_TIMEOUT` (10 * HZ).
pub const IPC_TIMEOUT_MS: u64 = 10_000;
/// `busy_loop`'s poll interval (`readx_poll_timeout(.., 100, ..)`).
const IPC_POLL_US: u64 = 100;
/// The register block a mapping must cover: through the read buffer.
pub const IPC_REGS_LEN: u64 = IPC_READ_BUFFER as u64 + 16;

/// Register access to the IPC block (32-bit, little-endian MMIO).
pub trait ScuIpcIo: Send + Sync {
    fn read32(&self, offset: u32) -> u32;
    fn write32(&self, offset: u32, value: u32);
}

/// `struct intel_scu_ipc_data`.
pub struct IntelScuIpcData {
    pub io: Arc<dyn ScuIpcIo>,
    /// The interrupt `_CRS` describes, if any (see the module's LINUX-GAP).
    pub irq: Option<u32>,
}

impl core::fmt::Debug for IntelScuIpcData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelScuIpcData")
            .field("irq", &self.irq)
            .finish_non_exhaustive()
    }
}

/// `struct intel_scu_ipc_dev`.
pub struct IntelScuIpcDev {
    io: Arc<dyn ScuIpcIo>,
    irq: Option<u32>,
    kobj: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
    parent: Option<TcbArc<Kobject>>,
    /// `IPC_TIMEOUT`; the smokes shorten it to reach the timeout path.
    timeout_ms: AtomicU64,
}

impl core::fmt::Debug for IntelScuIpcDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelScuIpcDev")
            .field("irq", &self.irq)
            .finish_non_exhaustive()
    }
}

/// `ipcdev`: only one for now, as Linux says.
static IPCDEV: SharedRegistryLock<Option<Arc<IntelScuIpcDev>>> = SharedRegistryLock::new(None);
/// `ipclock`: one command at a time.
static IPCLOCK: Mutex<()> = Mutex::new(());

/// `intel_scu_ipc_dev_get`: the registered IPC device, if any.
pub fn intel_scu_ipc_dev_get() -> Option<Arc<IntelScuIpcDev>> {
    IPCDEV.lock().clone()
}

/// `__intel_scu_ipc_register`: register the IPC device and its
/// `intel_scu_ipc` class device under `parent` (`-EBUSY` when one is
/// registered already).
pub fn intel_scu_ipc_register(
    parent: Option<&TcbArc<Kobject>>,
    data: IntelScuIpcData,
) -> Result<Arc<IntelScuIpcDev>, i64> {
    let scu = Arc::new(IntelScuIpcDev {
        io: data.io,
        irq: data.irq,
        kobj: IrqSafeSpinLock::new(None),
        parent: parent.cloned(),
        timeout_ms: AtomicU64::new(IPC_TIMEOUT_MS),
    });
    {
        let mut slot = IPCDEV.lock();
        if slot.is_some() {
            return Err(EBUSY);
        }
        *slot = Some(scu.clone());
    }
    publish(&scu);
    Ok(scu)
}

/// `intel_scu_ipc_unregister`.
pub fn intel_scu_ipc_unregister(scu: &Arc<IntelScuIpcDev>) {
    {
        let mut slot = IPCDEV.lock();
        if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, scu)) {
            *slot = None;
        }
    }
    unpublish(scu);
}

impl IntelScuIpcDev {
    /// The interrupt `_CRS` described (unused, see the module docs).
    pub fn irq(&self) -> Option<u32> {
        self.irq
    }

    /// The class device node, once published.
    pub fn kobject(&self) -> Option<TcbArc<Kobject>> {
        self.kobj.lock().clone()
    }

    /// `ipc_read_status`: the status register's low byte.
    fn ipc_read_status(&self) -> u32 {
        self.io.read32(IPC_STATUS) & 0xff
    }

    /// `ipc_command`: write the command with `IPC_IOC`, starting it.
    fn ipc_command(&self, cmd: u32) {
        self.io.write32(0, cmd | IPC_IOC);
    }

    /// `busy_loop`: sleep until busy clears, up to `IPC_TIMEOUT`, reading
    /// the status once more after the deadline as `readx_poll_timeout`
    /// does; then the error bit is `-EIO`.
    async fn busy_loop(&self) -> Result<(), i64> {
        let deadline = narf_time::Deadline::after_ms(self.timeout_ms.load(Ordering::Relaxed));
        let mut status;
        loop {
            let expired = deadline.expired();
            status = self.ipc_read_status();
            if status & IPC_STATUS_BUSY == 0 || expired {
                break;
            }
            // `readx_poll_timeout`'s sleep: usleep_range(sleep_us / 4 + 1,
            // sleep_us).
            narf_time::usleep_range((IPC_POLL_US >> 2) + 1, IPC_POLL_US).await;
        }
        if status & IPC_STATUS_BUSY != 0 {
            return Err(ETIMEDOUT);
        }
        if status & IPC_STATUS_ERR != 0 {
            return Err(EIO);
        }
        Ok(())
    }

    /// `intel_scu_ipc_get`'s check: a mailbox still busy is `-EBUSY`.
    fn ensure_idle(&self) -> Result<(), i64> {
        if self.ipc_read_status() & IPC_STATUS_BUSY != 0 {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn report_failure(&self, cmdval: u32, err: i64) {
        let _ = writeln!(
            narf_console::Writer,
            "intel_scu_ipc intel_scu_ipc: IPC command {cmdval:#x} failed with -{err}"
        );
    }

    /// `intel_scu_ipc_dev_simple_command`: a command without data. Sleeps.
    pub async fn simple_command(&self, cmd: u32, sub: u32) -> Result<(), i64> {
        let _guard = IPCLOCK.lock().await;
        self.ensure_idle()?;
        let cmdval = (sub << 12) | cmd;
        self.ipc_command(cmdval);
        let r = self.busy_loop().await;
        if let Err(e) = r {
            self.report_failure(cmdval, e);
        }
        r
    }

    /// `intel_scu_ipc_dev_command_with_size`: write `input` to the write
    /// buffer, issue `(size << 16) | (sub << 12) | cmd`, wait, and read
    /// `out.len()` bytes back from the read buffer. Either side over 16
    /// bytes is `-EINVAL`. Sleeps.
    pub async fn command_with_size(
        &self,
        cmd: u32,
        sub: u32,
        input: &[u8],
        size: u32,
        out: &mut [u8],
    ) -> Result<(), i64> {
        let inbuflen = input.len().div_ceil(4);
        let outbuflen = out.len().div_ceil(4);
        if inbuflen > 4 || outbuflen > 4 {
            return Err(EINVAL);
        }
        let _guard = IPCLOCK.lock().await;
        self.ensure_idle()?;
        let mut inbuf = [0u8; 16];
        inbuf[..input.len()].copy_from_slice(input);
        for i in 0..inbuflen {
            let word = u32::from_le_bytes([
                inbuf[4 * i],
                inbuf[4 * i + 1],
                inbuf[4 * i + 2],
                inbuf[4 * i + 3],
            ]);
            self.io.write32(IPC_WRITE_BUFFER + 4 * i as u32, word);
        }
        let cmdval = (size << 16) | (sub << 12) | cmd;
        self.ipc_command(cmdval);
        if let Err(e) = self.busy_loop().await {
            self.report_failure(cmdval, e);
            return Err(e);
        }
        let mut outbuf = [0u8; 16];
        for i in 0..outbuflen {
            let word = self.io.read32(IPC_READ_BUFFER + 4 * i as u32);
            outbuf[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        let n = out.len();
        out.copy_from_slice(&outbuf[..n]);
        Ok(())
    }

    /// `intel_scu_ipc_dev_command`: [`Self::command_with_size`] with the
    /// input length as the size. Sleeps.
    pub async fn command(
        &self,
        cmd: u32,
        sub: u32,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(), i64> {
        self.command_with_size(cmd, sub, input, input.len() as u32, out)
            .await
    }

    #[doc(hidden)]
    pub fn __set_timeout_ms_for_test(&self, ms: u64) {
        self.timeout_ms.store(ms, Ordering::Relaxed);
    }
}

// ── sysfs ────────────────────────────────────────────────────────

/// `/sys/class/intel_scu_ipc` (`intel_scu_ipc_init`).
pub fn class_dir() -> TcbArc<Kobject> {
    class_register("intel_scu_ipc")
}

/// The class device `intel_scu_ipc` under its parent (or the virtual
/// tree): `uevent` is empty (no type, no driver, no devt), `subsystem`
/// and `device` links, the class link, `KOBJ_ADD`.
fn publish(scu: &Arc<IntelScuIpcDev>) {
    let container = match &scu.parent {
        Some(p) => get_or_create_child(p, "intel_scu_ipc"),
        None => {
            let devices = get_or_create_child(&get_root(), "devices");
            let virt = get_or_create_child(&devices, "virtual");
            get_or_create_child(&virt, "intel_scu_ipc")
        }
    };
    let node = get_or_create_child(&container, "intel_scu_ipc");
    kobject_add_uevent_attr(&node, String::new());
    let class = class_dir();
    node.add_symlink(
        "subsystem",
        narf_drivers_extcon::fwnode::relative_link(&node, &class),
    );
    if let Some(p) = &scu.parent {
        node.add_symlink(
            "device",
            narf_drivers_extcon::fwnode::relative_link(&node, p),
        );
    }
    class.add_symlink(
        String::from("intel_scu_ipc"),
        narf_drivers_extcon::fwnode::relative_link(&class, &node),
    );
    *scu.kobj.lock() = Some(node.clone());
    kobject_emit_uevent(&node, UeventAction::Add);
}

fn unpublish(scu: &IntelScuIpcDev) {
    let Some(node) = scu.kobj.lock().take() else {
        return;
    };
    kobject_emit_uevent(&node, UeventAction::Remove);
    class_dir().remove_symlink("intel_scu_ipc");
    if let Some(p) = &scu.parent {
        if let Some(container) = p.get_child("intel_scu_ipc") {
            container.remove_child("intel_scu_ipc");
            if container.child_names().is_empty() {
                p.remove_child("intel_scu_ipc");
            }
        }
    }
}

// ── ACPI platform devices ────────────────────────────────────────

/// `dev_name` of the ACPI device of `path` (`acpi_device_set_name`), as the
/// namespace scan named it; before a scan, `<HID>:<instance>` with the
/// instance the device's position among devices with that `_HID`.
pub(crate) fn acpi_device_name(path: &str, hid: &str) -> String {
    if let Some(name) = crate::acpi_bus_sysfs::device_name(path) {
        return name;
    }
    let instance = narf_aml::find_all_devices_by_hid(hid)
        .iter()
        .position(|n| n.path == path)
        .unwrap_or(0);
    format!("{hid}:{instance:02x}")
}

/// `create_pnp_modalias`: `acpi:<HID>:` followed by each `_CID` and `:`
/// (the scanned device's IDs, `_CLS` included, once scanned).
pub(crate) fn acpi_modalias(path: &str, hid: &str) -> String {
    if let Some(modalias) = crate::acpi_bus_sysfs::device_modalias(path) {
        return modalias;
    }
    let mut s = format!("acpi:{hid}:");
    for cid in narf_aml::device_cids(path) {
        s.push_str(&cid);
        s.push(':');
    }
    s
}

/// `acpi_device_is_present`: `_STA` present or functional (no `_STA`:
/// present).
pub(crate) fn acpi_device_present(path: &str) -> bool {
    narf_aml::device_status(path).is_ok_and(|sta| sta & 0x9 != 0)
}

/// The resources a device's `_CRS` describes.
pub(crate) fn acpi_crs(path: &str) -> narf_aml::SharedVec<ResourceItem> {
    match narf_aml::eval::evaluate_object(&format!("{path}._CRS"), &[]) {
        Ok(narf_aml::Value::Buffer(b)) => narf_aml::resource::decode_resource_template(&b)
            .unwrap_or_else(|_| narf_aml::shared_vec()),
        _ => narf_aml::shared_vec(),
    }
}

/// The first memory resource of a `_CRS` (`platform_get_resource(..,
/// IORESOURCE_MEM, 0)`, `acpi_dev_get_memory_resources`' first entry).
pub(crate) fn first_memory_resource(items: &[ResourceItem]) -> Option<(u64, u64)> {
    items.iter().find_map(|r| match *r {
        ResourceItem::Memory32Fixed { base, length, .. } => Some((base as u64, length as u64)),
        ResourceItem::Memory32 {
            min, max, length, ..
        } if min == max => Some((min as u64, length as u64)),
        ResourceItem::AddressSpace32 {
            kind: 0,
            min,
            translation,
            length,
            ..
        } => (min as u64)
            .checked_add(translation as u64)
            .map(|b| (b, length as u64)),
        ResourceItem::AddressSpace64 {
            kind: 0,
            min,
            translation,
            length,
            ..
        } => min.checked_add(translation).map(|b| (b, length)),
        _ => None,
    })
}

/// The first interrupt of a `_CRS` (`platform_get_irq_optional(.., 0)`).
pub(crate) fn first_irq(items: &[ResourceItem]) -> Option<u32> {
    items.iter().find_map(|r| match r {
        ResourceItem::Irq { mask, .. } if *mask != 0 => Some(mask.trailing_zeros()),
        ResourceItem::ExtendedIrq { gsis, .. } => gsis.first().copied(),
        _ => None,
    })
}

/// The platform device the ACPI device of `path` enumerates as
/// (`acpi_create_platform_device`): named `name`, under the primary
/// physical node of its ACPI parent when that has one, else under
/// `/sys/devices/platform`, with its `subsystem` link, the
/// `/sys/bus/platform/devices` link, `modalias`, `uevent` (`DRIVER=`,
/// `MODALIAS=`) and `firmware_node` (`acpi_bind_one`).
///
/// LINUX-GAP: the `driver` link and the `power/` group are not created.
pub(crate) fn acpi_platform_device_node(
    path: &str,
    name: &str,
    driver: &str,
    modalias: &str,
) -> TcbArc<Kobject> {
    let root = get_root();
    let parent = crate::acpi_bus_sysfs::platform_parent(path)
        .unwrap_or_else(|| get_or_create_child(&get_or_create_child(&root, "devices"), "platform"));
    let node = get_or_create_child(&parent, name);
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "platform");
    let bus_devices = get_or_create_child(&bus, "devices");
    node.add_symlink("subsystem", relative_link(&node, &bus));
    bus_devices.add_symlink(String::from(name), relative_link(&bus_devices, &node));
    let alias = format!("{modalias}\n");
    kobject_add_attr(&node, "modalias", move || alias.clone());
    kobject_add_uevent_attr(&node, format!("DRIVER={driver}\nMODALIAS={modalias}\n"));
    let _ = narf_filesystem::sysfs::acpi_bus::acpi_bind_one(&node, path);
    node
}

// ── Probe ────────────────────────────────────────────────────────

/// MMIO access to a mapped IPC block.
struct MmioIo {
    va: u64,
    len: u64,
}

impl ScuIpcIo for MmioIo {
    fn read32(&self, offset: u32) -> u32 {
        let off = u64::from(offset);
        if off % 4 != 0 || off + 4 > self.len {
            return u32::MAX;
        }
        // SAFETY: in range and aligned; the IPC block stays mapped for the
        // device's lifetime (it is never unregistered once probed).
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn write32(&self, offset: u32, value: u32) {
        let off = u64::from(offset);
        if off % 4 != 0 || off + 4 > self.len {
            return;
        }
        // SAFETY: as in `read32`; the IPC registers belong to this driver.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, value) }
    }
}

/// `intel_scu_platform_probe` for every present `INTC1026` device: its
/// first memory resource is the IPC block (`-ENOMEM` without one), its
/// first interrupt is recorded. A block too small for the registers is
/// refused (`-EINVAL`) rather than accessed out of bounds.
pub fn intel_scu_platform_probe_all() -> narf_init::InitResult {
    let mut bound = 0usize;
    for node in narf_aml::find_all_devices_by_hid(INTEL_SCU_ACPI_HID) {
        if !acpi_device_present(&node.path) {
            continue;
        }
        let name = acpi_device_name(&node.path, INTEL_SCU_ACPI_HID);
        match probe_one(&node.path, &name) {
            Ok(()) => bound += 1,
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "intel_scu {name}: probe with driver intel_scu failed with error -{e}"
                );
            }
        }
    }
    if bound == 0 {
        narf_init::InitResult::NotPresent
    } else {
        narf_init::InitResult::Ok
    }
}

fn probe_one(path: &str, name: &str) -> Result<(), i64> {
    let items = acpi_crs(path);
    let (base, len) = first_memory_resource(&items).ok_or(ENOMEM)?;
    if base == 0 || len < IPC_REGS_LEN {
        return Err(EINVAL);
    }
    // SAFETY: `_CRS` hands this block to the IPC driver alone; Device
    // attributes keep the registers uncached.
    let claim =
        unsafe { narf_bus::claim_mmio(base, len, INTEL_SCU_DRIVER) }.map_err(claim_errno)?;
    let parent = acpi_platform_device_node(
        path,
        name,
        INTEL_SCU_DRIVER,
        &acpi_modalias(path, INTEL_SCU_ACPI_HID),
    );
    intel_scu_ipc_register(
        Some(&parent),
        IntelScuIpcData {
            io: Arc::new(MmioIo {
                va: claim.region().virt,
                len,
            }),
            irq: first_irq(&items),
        },
    )?;
    claim.keep();
    Ok(())
}

/// The errno of a refused window: `-EBUSY` when another driver holds it,
/// `-ENOMEM` when it could not be mapped.
pub(crate) fn claim_errno(error: narf_bus::BarError) -> i64 {
    match error {
        narf_bus::BarError::Busy(_) => EBUSY,
        _ => ENOMEM,
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let scu = IPCDEV.lock().take();
    if let Some(scu) = scu {
        unpublish(&scu);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "intel_scu_ipc_tests.rs"]
pub(crate) mod tests;
