// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C client devices.
//!
//! A client is an (adapter, 7-bit address, device type) that the I2C
//! core has instantiated for a driver to bind — Linux's
//! `struct i2c_client`. Linux creates them from firmware descriptions,
//! board info, or by scanning: an adapter driver calls
//! `i2c_new_scanned_device` with a candidate address list and the core
//! keeps the first address that answers a probe. Drivers then bind to
//! clients of their type (`i2c_device_id`).
//!
//! NARF keeps the same split. Adapter drivers (piix4) instantiate
//! clients here; client drivers in other crates (hwmon `spd5118`)
//! enumerate the clients of their type with [`clients_of_kind`] and
//! probe them. A client stays registered whether or not a driver binds
//! it, as in Linux.
//!
//! A client enumerated from ACPI ([`new_acpi_client_device`]) carries its
//! ACPI companion: it is named `i2c-<ACPI device name>` and bound to the
//! ACPI device object (`firmware_node` / `physical_node`).
//!
//! Ref: drivers/i2c/i2c-core-base.c (`i2c_new_client_device`,
//! `i2c_new_scanned_device`, `i2c_default_probe`,
//! `i2c_check_addr_busy`, `i2c_check_7bit_addr_validity_strict`,
//! `i2c_dev_set_name`), drivers/i2c/i2c-core-acpi.c
//! (`i2c_acpi_get_info`, `i2c_acpi_register_device`).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_aml::serial_bus::{self, SerialBusKind};
use narf_bus::wakeup::{self, WakeupDevice};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};

use crate::registry::AdapterUser;
use crate::smbus::{I2cFunc, SmbusOp};
use crate::{I2cBus, I2cError};

/// One instantiated client device.
#[derive(Debug)]
pub struct I2cClient {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    /// `client->name`: the device type drivers match on. Static for
    /// in-kernel instantiation, owned for a sysfs `new_device` write.
    kind: Cow<'static, str>,
    /// A driver probed this client successfully (`dev->driver != NULL`),
    /// which is what makes i2c-dev's `I2C_SLAVE` answer EBUSY.
    bound: AtomicBool,
    /// Instantiated through sysfs `new_device`, so `delete_device` may
    /// remove it (`adap->userspace_clients`).
    userspace: bool,
    /// The ACPI namespace object the client was enumerated from
    /// (`ACPI_COMPANION`).
    acpi_handle: Option<String>,
    /// The interrupt the companion's `_CRS` names.
    acpi_irq: Option<AcpiIrq>,
    /// The Devicetree node path the client was enumerated from
    /// (`client->dev.of_node`), for a DT child client.
    of_path: Option<String>,
    /// The client as a wakeup device, once it was one.
    wakeup: IrqSafeSpinLock<Option<WakeupDevice>>,
    /// The client's hold on its parent device: `del_adapter` waits until the
    /// last reference to the client is gone. `None` if the adapter was not
    /// registered yet.
    parent: Option<AdapterUser>,
}

/// The interrupt `i2c_acpi_get_irq` finds in an ACPI client's `_CRS`: the
/// first `Interrupt` / `IRQ` descriptor, else the first `GpioInt`.
pub use narf_aml::serial_bus::AcpiIrq;

/// What `i2c_acpi_get_info` hands `i2c_new_client_device` for an ACPI
/// device: the client's name (the ACPI device name, `acpi_set_modalias`),
/// its companion and its interrupt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiBoardInfo {
    /// The ACPI device name (`SYNA8018:00`).
    pub name: String,
    /// The companion's namespace object.
    pub handle: String,
    /// The interrupt from `_CRS`.
    pub irq: Option<AcpiIrq>,
}

impl I2cClient {
    /// The adapter the client sits on.
    pub fn bus(&self) -> &Arc<dyn I2cBus> {
        &self.bus
    }

    /// The client's 7-bit address.
    pub fn addr(&self) -> u8 {
        self.addr
    }

    /// The device type drivers match on (`i2c_board_info.type`).
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// A driver bound this client (`really_probe` attached `dev->driver`).
    pub fn mark_bound(&self) {
        self.bound.store(true, Ordering::Release);
    }

    /// The driver let go of the client (`device_release_driver`).
    pub fn mark_unbound(&self) {
        self.bound.store(false, Ordering::Release);
    }

    /// Whether a driver is bound.
    pub fn is_bound(&self) -> bool {
        self.bound.load(Ordering::Acquire)
    }

    /// Whether userspace instantiated the client through `new_device`.
    pub fn is_userspace(&self) -> bool {
        self.userspace
    }

    /// The ACPI namespace object of the client's ACPI companion.
    pub fn acpi_handle(&self) -> Option<&str> {
        self.acpi_handle.as_deref()
    }

    /// The interrupt the ACPI companion's `_CRS` names.
    pub fn acpi_irq(&self) -> Option<&AcpiIrq> {
        self.acpi_irq.as_ref()
    }

    /// The Devicetree node path the client was enumerated from
    /// (`client->dev.of_node`), for a DT child client.
    pub fn of_path(&self) -> Option<&str> {
        self.of_path.as_deref()
    }

    /// `device_init_wakeup(&client->dev, enable)`, which the probe of a driver
    /// does for a client whose interrupt can wake the system, and undoes at the
    /// remove (`i2c_device_probe`, `i2c_device_remove`). The client has a
    /// `power/wakeup` file in between.
    pub fn init_wakeup(self: &Arc<Self>, enable: bool) -> WakeupDevice {
        let known = *self.wakeup.lock();
        let device =
            known.unwrap_or_else(|| wakeup::i2c_wakeup_device(&crate::i2c_dev::dev_name_of(self)));
        *self.wakeup.lock() = Some(device);
        wakeup::i2c_device_init_wakeup(device, enable);
        crate::i2c_dev::client_wakeup_changed(self, device, enable);
        device
    }

    /// The client as a wakeup device, while it can wake the system.
    pub(crate) fn wakeup_device(&self) -> Option<WakeupDevice> {
        let device = *self.wakeup.lock();
        device.filter(|device| wakeup::device_can_wakeup(*device))
    }
}

static CLIENTS: SharedRegistryLock<Vec<Arc<I2cClient>>> = SharedRegistryLock::new(Vec::new());

/// `i2c_check_addr_validity` for a 7-bit address: everything but the
/// general-call address 0x00 (and anything over 7 bits).
pub fn addr_valid(addr: u8) -> bool {
    (0x01..=0x7f).contains(&addr)
}

/// `i2c_check_7bit_addr_validity_strict`, used before probing:
/// 0x00-0x07 and 0x78-0x7f are reserved by the I2C specification.
pub fn addr_valid_strict(addr: u8) -> bool {
    (0x08..=0x77).contains(&addr)
}

/// Whether `a` and `b` are the same adapter object. Linux's busy walk
/// visits one adapter's own children (`device_for_each_child` on
/// `adapter->dev`), so two adapters never share a client, whatever
/// their names. The data pointers are compared; the vtable halves of
/// the fat pointers are not identities.
fn same_adapter(a: &Arc<dyn I2cBus>, b: &Arc<dyn I2cBus>) -> bool {
    crate::registry::same_bus(a, b)
}

fn busy_in(clients: &[Arc<I2cClient>], bus: &Arc<dyn I2cBus>, addr: u8) -> bool {
    clients
        .iter()
        .any(|c| c.addr == addr && same_adapter(&c.bus, bus))
}

/// `i2c_check_addr_busy`: an address already has a client on this
/// adapter.
fn addr_busy(bus: &Arc<dyn I2cBus>, addr: u8) -> bool {
    busy_in(&CLIENTS.lock(), bus, addr)
}

/// `i2c_new_client_device`: register a client at a known address.
/// [`I2cError::InvalidArgs`] for the general-call address or one over
/// 7 bits, then [`I2cError::Busy`] when the address already has a
/// client (Linux `-EINVAL` / `-EBUSY`, in that order).
pub fn new_client_device(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    kind: &'static str,
) -> Result<Arc<I2cClient>, I2cError> {
    instantiate(bus, addr, Cow::Borrowed(kind), false)
}

/// `i2c_acpi_register_device`'s `i2c_new_client_device`: a client
/// enumerated from an ACPI device, named after it. Errors as
/// [`new_client_device`].
pub fn new_acpi_client_device(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    info: AcpiBoardInfo,
) -> Result<Arc<I2cClient>, I2cError> {
    let AcpiBoardInfo { name, handle, irq } = info;
    instantiate_with(bus, addr, Cow::Owned(name), false, Some(handle), irq, None)
}

/// `of_i2c_register_devices`' `i2c_new_client_device`: a client
/// enumerated from a Devicetree child node, named by its
/// modalias and carrying the node path. Errors as
/// [`new_client_device`].
pub fn new_of_client_device(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    kind: String,
    of_path: String,
) -> Result<Arc<I2cClient>, I2cError> {
    instantiate_with(
        bus,
        addr,
        Cow::Owned(kind),
        false,
        None,
        None,
        Some(of_path),
    )
}

/// The client enumerated from the ACPI device `handle`, on any adapter
/// (`acpi_device_enumerated`).
pub fn find_acpi_client(handle: &str) -> Option<Arc<I2cClient>> {
    CLIENTS
        .lock()
        .iter()
        .find(|c| c.acpi_handle.as_deref() == Some(handle))
        .cloned()
}

/// The client at `addr` on `bus`, if one is registered.
pub fn find_client(bus: &Arc<dyn I2cBus>, addr: u8) -> Option<Arc<I2cClient>> {
    CLIENTS
        .lock()
        .iter()
        .find(|c| c.addr == addr && same_adapter(&c.bus, bus))
        .cloned()
}

/// `new_device_store`'s `i2c_new_client_device`: a client userspace
/// named, which `delete_device` may later remove.
pub fn new_userspace_device(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    kind: alloc::string::String,
) -> Result<Arc<I2cClient>, I2cError> {
    instantiate(bus, addr, Cow::Owned(kind), true)
}

fn instantiate(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    kind: Cow<'static, str>,
    userspace: bool,
) -> Result<Arc<I2cClient>, I2cError> {
    instantiate_with(bus, addr, kind, userspace, None, None, None)
}

fn instantiate_with(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    kind: Cow<'static, str>,
    userspace: bool,
    acpi_handle: Option<String>,
    acpi_irq: Option<AcpiIrq>,
    of_path: Option<String>,
) -> Result<Arc<I2cClient>, I2cError> {
    if !addr_valid(addr) {
        return Err(I2cError::InvalidArgs);
    }
    let parent = crate::registry::client_user(bus)?;
    // Whoever made the names, a driver of any domain reads the client.
    let client = with_shared_alloc(|| {
        Arc::new(I2cClient {
            bus: bus.clone(),
            addr,
            kind: kind.clone(),
            bound: AtomicBool::new(false),
            userspace,
            acpi_handle: acpi_handle.clone(),
            acpi_irq: acpi_irq.clone(),
            of_path: of_path.clone(),
            parent,
            wakeup: IrqSafeSpinLock::new(None),
        })
    });
    {
        let mut g = CLIENTS.lock();
        if busy_in(&g, bus, addr) {
            return Err(I2cError::Busy);
        }
        g.push(client.clone());
    }
    // `device_register(&client->dev)`: the `<nr>-<addr>` sysfs device.
    crate::i2c_dev::client_added(&client);
    // `del_adapter` may have looked for the adapter's clients before this one
    // was in the list, and would wait for it for ever.
    if client.parent.as_ref().is_some_and(|a| a.is_leaving()) {
        unregister_device(&client);
        return Err(I2cError::BadHardware);
    }
    Ok(client)
}

/// `i2c_unregister_device`: drop `client` and its sysfs device.
pub fn unregister_device(client: &Arc<I2cClient>) {
    let removed = {
        let mut g = CLIENTS.lock();
        let before = g.len();
        g.retain(|c| !Arc::ptr_eq(c, client));
        g.len() != before
    };
    if removed {
        clear_enumerated(client);
        crate::i2c_dev::client_removed(client);
    }
}

/// `acpi_device_clear_enumerated` for a client leaving the registry.
fn clear_enumerated(client: &I2cClient) {
    if let Some(handle) = client.acpi_handle() {
        serial_bus::clear_enumerated(handle, SerialBusKind::I2c);
    }
}

/// `delete_device_store`: remove the userspace-instantiated client at
/// `addr` on `bus`. [`I2cError::InvalidArgs`] when there is none — the
/// caller answers ENOENT ("Can't find device in list"); kernel-owned
/// clients cannot be deleted from sysfs.
pub fn delete_userspace_device(bus: &Arc<dyn I2cBus>, addr: u8) -> Result<(), I2cError> {
    let client = CLIENTS
        .lock()
        .iter()
        .find(|c| c.userspace && c.addr == addr && same_adapter(&c.bus, bus))
        .cloned()
        .ok_or(I2cError::InvalidArgs)?;
    unregister_device(&client);
    Ok(())
}

/// The clients on `bus`, in creation order.
pub fn clients_of(bus: &Arc<dyn I2cBus>) -> Vec<Arc<I2cClient>> {
    CLIENTS
        .lock()
        .iter()
        .filter(|c| same_adapter(&c.bus, bus))
        .cloned()
        .collect()
}

/// `i2c_del_adapter`'s `device_for_each_child(..., __unregister_client)`:
/// every client of a departing adapter goes with it.
pub(crate) fn remove_clients_of(bus: &Arc<dyn I2cBus>) {
    for client in clients_of(bus) {
        unregister_device(&client);
    }
}

/// `i2cdev_check_addr`: a client at `addr` on `bus` with a driver bound.
/// An instantiated but unbound client is not busy for i2c-dev.
pub fn addr_bound(bus: &Arc<dyn I2cBus>, addr: u8) -> bool {
    CLIENTS
        .lock()
        .iter()
        .any(|c| c.addr == addr && same_adapter(&c.bus, bus) && c.is_bound())
}

/// `i2c_default_probe`: whether something answers at `addr`. Quick
/// write where safe; a receive-byte read in the 0x30-0x37 and
/// 0x50-0x5f ranges, where a quick write can corrupt EEPROMs or lock
/// up chips. Adapters with neither size report nothing there.
pub async fn default_probe(bus: &dyn I2cBus, addr: u8) -> bool {
    let func = bus.functionality();
    let eeprom_range = (addr & !0x07) == 0x30 || (addr & !0x0f) == 0x50;
    if !eeprom_range && func.contains(I2cFunc::SMBUS_QUICK) {
        bus.smbus_xfer(addr, SmbusOp::Quick { read: false })
            .await
            .is_ok()
    } else if func.contains(I2cFunc::SMBUS_READ_BYTE) {
        let mut dummy = 0u8;
        bus.smbus_xfer(addr, SmbusOp::ReceiveByte { out: &mut dummy })
            .await
            .is_ok()
    } else {
        false
    }
}

/// `i2c_new_scanned_device` with the default probe: instantiate a
/// `kind` client at the first address in `addrs` that is valid, free
/// and answers. `None` when nothing does (Linux `-ENODEV`).
pub async fn new_scanned_device(
    bus: &Arc<dyn I2cBus>,
    kind: &'static str,
    addrs: &[u8],
) -> Option<Arc<I2cClient>> {
    for &addr in addrs {
        if !addr_valid_strict(addr) || addr_busy(bus, addr) {
            continue;
        }
        if default_probe(bus.as_ref(), addr).await {
            return new_client_device(bus, addr, kind).ok();
        }
    }
    None
}

/// Every registered client of device type `kind`, in creation order.
pub fn clients_of_kind(kind: &str) -> Vec<Arc<I2cClient>> {
    CLIENTS
        .lock()
        .iter()
        .filter(|c| c.kind == kind)
        .cloned()
        .collect()
}

/// Every registered client, in creation order.
pub fn clients() -> Vec<Arc<I2cClient>> {
    CLIENTS.lock().clone()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let _ = __take_for_test();
}

/// Test-only: take every client out of the registry and unpublish its
/// sysfs device (`registry::__isolate_for_test`).
#[doc(hidden)]
pub fn __take_for_test() -> Vec<Arc<I2cClient>> {
    let taken = core::mem::take(&mut *CLIENTS.lock());
    for client in &taken {
        clear_enumerated(client);
        crate::i2c_dev::client_removed(client);
    }
    taken
}

/// Test-only: return clients [`__take_for_test`] took. Their sysfs
/// devices come back now if their adapter is published, else when it is.
#[doc(hidden)]
pub fn __restore_for_test(clients: Vec<Arc<I2cClient>>) {
    for handle in clients.iter().filter_map(|c| c.acpi_handle()) {
        serial_bus::set_enumerated(handle, SerialBusKind::I2c);
    }
    CLIENTS.lock().extend(clients.iter().cloned());
    for client in &clients {
        crate::i2c_dev::client_added(client);
    }
}
