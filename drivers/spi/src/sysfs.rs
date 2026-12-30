// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux counterparts: drivers/spi/spi.c (spi_dev_set_name, modalias_show,
// spi_uevent, spi_bus_type).
// Linux kernel credits: see LICENSES.md.

//! `/sys/bus/spi/devices` and the SPI device directories behind it.
//!
//! Each device is `/sys/devices/spi<N>/<name>` with `modalias`, `uevent`
//! and the `subsystem` link, linked from `/sys/bus/spi/devices/<name>`. A
//! device with an ACPI companion shows the `acpi:` modalias and is bound to
//! it (`firmware_node` / `physical_node`), as the I2C clients are.
//!
//! LINUX-GAP: the controller directory sits directly under `/sys/devices`,
//! not under its platform device, and there is no `/sys/class/spi_master`,
//! `driver_override` or `statistics`.

use alloc::format;
use alloc::string::String;

use narf_filesystem::sysfs::acpi_bus;
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr, kobject_emit_uevent,
    Kobject,
};
use narf_filesystem::uevent::UeventAction;

use crate::client::SpiClient;
use narf_lib::tcb_arena::TcbArc;

fn sys_dir(path: &[&str]) -> TcbArc<Kobject> {
    path.iter()
        .fold(get_root(), |dir, name| get_or_create_child(&dir, name))
}

/// `/sys/devices/spi<N>` for the device's controller.
fn controller_dir(client: &SpiClient) -> Option<TcbArc<Kobject>> {
    let (nr, _) = crate::registry::entry(client.bus().name())?;
    Some(sys_dir(&["devices", &format!("spi{nr}")]))
}

/// `device_add(&spi->dev)`.
pub(crate) fn device_added(client: &SpiClient) {
    let Some(controller) = controller_dir(client) else {
        return;
    };
    let name = client.name();
    let dir = get_or_create_child(&controller, name);
    // spi_uevent(), modalias_show(): the companion's modalias first.
    let modalias = client
        .acpi_handle()
        .and_then(acpi_bus::acpi_device_modalias)
        .unwrap_or_else(|| format!("spi:{}", client.modalias()));
    let shown = format!("{modalias}\n");
    kobject_add_attr(&dir, "modalias", move || shown.clone());
    let modalias = narf_filesystem::uevent::uevent_value(&modalias);
    kobject_add_uevent_attr(&dir, format!("MODALIAS={modalias}\n"));
    dir.add_symlink("subsystem", String::from("../../../bus/spi"));
    let _ = sys_dir(&["bus", "spi", "drivers"]);
    sys_dir(&["bus", "spi", "devices"]).add_symlink(
        String::from(name),
        format!("../../../devices/{}/{name}", controller.name()),
    );
    if let Some(handle) = client.acpi_handle() {
        // device_add → acpi_device_notify → acpi_bind_one.
        let _ = acpi_bus::acpi_bind_one(&dir, handle);
    }
    kobject_emit_uevent(&dir, UeventAction::Add);
}

/// `device_del(&spi->dev)`.
pub(crate) fn device_removed(client: &SpiClient) {
    sys_dir(&["bus", "spi", "devices"]).remove_symlink(client.name());
    let Some(controller) = controller_dir(client) else {
        return;
    };
    if let Some(dir) = controller.get_child(client.name()) {
        acpi_bus::acpi_unbind_one(&dir);
        kobject_emit_uevent(&dir, UeventAction::Remove);
        controller.remove_child(client.name());
    }
}

/// The device's directory below `/sys/devices`.
pub(crate) fn device_path(client: &SpiClient) -> Option<String> {
    let controller = controller_dir(client)?;
    Some(format!("{}/{}", controller.name(), client.name()))
}
