// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI I2C enumeration: drivers/i2c/i2c-core-acpi.c
// (i2c_acpi_do_lookup, i2c_acpi_fill_info, i2c_acpi_get_irq,
// i2c_acpi_register_devices).
// Linux kernel credits: see LICENSES.md.

//! Which ACPI devices get an I2C client, on which adapter, with which
//! address and interrupt; and the clients an adapter registration makes.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_aml::acpi_scan::{AcpiDevice, BusType, Evaluated};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::client::AcpiIrq;
use crate::{I2cBus, I2cError, I2cOp};

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn device(name: &str, handle: &str, ids: &[&str], status: u64) -> AcpiDevice {
    AcpiDevice {
        name: String::from(name),
        parent: Some(0),
        handle: Some(String::from(handle)),
        bus_type: BusType::Device,
        ids: ids.iter().map(|s| String::from(*s)).collect(),
        platform_id: true,
        backlight: false,
        adr: None,
        uid: None,
        cid: Evaluated::Absent,
        status,
        sta: Evaluated::Absent,
        description: Evaluated::Absent,
        sun: Evaluated::Absent,
        hrv: Evaluated::Absent,
        ejectable: false,
        power_manageable: false,
        has_power_resources: false,
        power_resources: Default::default(),
        wakeup_resources: None,
        pci_root: None,
        pxm: None,
    }
}

fn serial_bus(addr: u16, source: &str) -> ResourceItem {
    ResourceItem::I2cSerialBus {
        slave_address: addr,
        addr_10bit: false,
        connection_speed: 400_000,
        slave_mode: false,
        resource_source: narf_aml::SharedString::from(source),
        resource_source_index: 0,
    }
}

fn gpio_int(pin: u16, wake: bool) -> ResourceItem {
    ResourceItem::GpioInt {
        level_triggered: true,
        polarity: 1,
        shared: false,
        wake,
        pin_config: 0,
        debounce_timeout: 0,
        pins: narf_aml::shared_vec_of([pin]),
        resource_source: narf_aml::SharedString::from("\\_SB.GPIO"),
        resource_source_index: 0,
    }
}

/// Resolves the two adapters the fixtures name; anything else fails as
/// `acpi_get_handle` does for a missing object.
fn resolver(_scope: &str, path: &str) -> Option<String> {
    match path {
        "\\_SB.I2CA" | "\\_SB_.I2CA" => Some(String::from("\\_SB.I2CA")),
        "\\_SB.I2CB" => Some(String::from("\\_SB.I2CB")),
        _ => None,
    }
}

/// `i2c_acpi_do_lookup` / `i2c_acpi_fill_info` / `i2c_acpi_get_irq`.
fn smoke_i2c_acpi_lookup() -> TestResult {
    result((|| {
        let tpd = device(
            "SYNA8018:00",
            "\\_SB.I2CA.TPD0",
            &["SYNA8018", "PNP0C50"],
            0x0f,
        );
        let items = [
            serial_bus(0x2c, "\\_SB_.I2CA"),
            gpio_int(9, true),
            ResourceItem::EndTag,
        ];
        let found = lookup(&tpd, &items, resolver).ok_or("touchpad not enumerated")?;
        check(
            found.adapter == "\\_SB.I2CA"
                && found.addr == 0x2c
                && !found.ten_bit
                && found.speed == 400_000,
            "adapter / address / speed",
        )?;
        check(
            found.info.name == "SYNA8018:00" && found.info.handle == "\\_SB.I2CA.TPD0",
            "client name / companion",
        )?;
        check(
            found.info.irq
                == Some(AcpiIrq::Gpio {
                    controller: String::from("\\_SB.GPIO"),
                    pin: 9,
                    wake_capable: true,
                }),
            "GpioInt interrupt",
        )?;
        // The first I2cSerialBus whose source resolves, with an address.
        let items = [
            serial_bus(0x10, "\\_SB.MISS"),
            serial_bus(0, "\\_SB.I2CB"),
            serial_bus(0x15, "\\_SB.I2CB"),
        ];
        check(
            lookup(&tpd, &items, resolver)
                .is_some_and(|f| f.adapter == "\\_SB.I2CB" && f.addr == 0x15),
            "unresolved or zero-address resource taken",
        )?;
        check(
            lookup(&tpd, &[serial_bus(0x10, "\\_SB.MISS")], resolver).is_none(),
            "device without a resolvable I2cSerialBus",
        )?;
        // Present or functional only; video devices and the ids left to
        // platform drivers are skipped; only Device objects.
        let items = [serial_bus(0x2c, "\\_SB.I2CA")];
        check(
            lookup(&device("X:00", "\\_SB.X", &["X"], 0), &items, resolver).is_none(),
            "device that is not present",
        )?;
        check(
            lookup(&device("X:00", "\\_SB.X", &["X"], 0x08), &items, resolver).is_some(),
            "functional device not enumerated",
        )?;
        check(
            lookup(
                &device("CSC3551:00", "\\_SB.X", &["CSC3551"], 0x0f),
                &items,
                resolver,
            )
            .is_none()
                && lookup(
                    &device("LNXVIDEO:00", "\\_SB.X", &["LNXVIDEO"], 0x0f),
                    &items,
                    resolver,
                )
                .is_none(),
            "ignored or video device enumerated",
        )?;
        let mut tz = device("LNXTHERM:00", "\\_TZ.TZ0", &["LNXTHERM"], 0x0f);
        tz.bus_type = BusType::Thermal;
        check(
            lookup(&tz, &items, resolver).is_none(),
            "thermal zone enumerated",
        )?;
        // Interrupt descriptors win over GpioInt; a producer does not count.
        let items = [
            ResourceItem::ExtendedIrq {
                flags: 0x00,
                gsis: narf_aml::shared_vec_of([40]),
            },
            gpio_int(3, false),
            ResourceItem::Irq {
                mask: 1 << 7,
                flags: Some(0x20),
            },
        ];
        check(
            irq_from_resources(&items)
                == Some(AcpiIrq::Gsi {
                    gsi: 7,
                    wake_capable: true,
                }),
            "IRQ descriptor",
        )?;
        let items = [
            ResourceItem::ExtendedIrq {
                flags: 0x11,
                gsis: narf_aml::shared_vec_of([40, 41]),
            },
            gpio_int(3, false),
        ];
        check(
            irq_from_resources(&items)
                == Some(AcpiIrq::Gsi {
                    gsi: 40,
                    wake_capable: true,
                }),
            "Extended Interrupt descriptor",
        )?;
        Ok(())
    })())
}
kernel_test_in!("drivers-i2c/acpi", smoke_i2c_acpi_lookup);

/// `acpi_get_handle`: absolute paths with NameSeg padding, `^` climbing
/// from the device's scope, and missing objects.
fn smoke_i2c_acpi_resolve_resource_source() -> TestResult {
    if narf_aml::find_node("\\_SB").is_none() {
        // No ACPI namespace on this machine: nothing resolves.
        return result(check(
            resolve_resource_source("\\_SB.X", "\\_SB_").is_none(),
            "resolved without a namespace",
        ));
    }
    result((|| {
        check(
            resolve_resource_source("\\_SB.X", "\\_SB_").as_deref() == Some("\\_SB"),
            "padded absolute path",
        )?;
        check(
            resolve_resource_source("\\_SB.NARF", "^").as_deref() == Some("\\_SB"),
            "parent prefix",
        )?;
        check(
            resolve_resource_source("\\_SB", "^^").is_none(),
            "climbed above the root",
        )?;
        check(
            resolve_resource_source("\\_SB", "\\_SB.NARF.NONE").is_none(),
            "missing object resolved",
        )?;
        Ok(())
    })())
}
kernel_test_in!("drivers-i2c/acpi", smoke_i2c_acpi_resolve_resource_source);

/// An adapter with an ACPI companion.
#[derive(Debug)]
struct CompanionBus {
    name: String,
}

#[async_trait]
impl I2cBus for CompanionBus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn acpi_companion(&self) -> Option<String> {
        Some(self.name.clone())
    }
}

fn entry(name: &str, adapter: &str, addr: u16, ten_bit: bool) -> AcpiI2cDevice {
    AcpiI2cDevice {
        adapter: String::from(adapter),
        addr,
        ten_bit,
        speed: 400_000,
        info: AcpiBoardInfo {
            name: String::from(name),
            handle: format!("{adapter}.D{}", &name[5..8]),
            irq: None,
        },
    }
}

/// `i2c_acpi_register_devices`: a client per device behind the adapter's
/// companion, named after its ACPI device, once; none for another
/// adapter's devices, a 10-bit address or an invalid one.
fn smoke_i2c_acpi_register_devices() -> TestResult {
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    let bus: Arc<dyn I2cBus> = Arc::new(CompanionBus {
        name: String::from("\\_SB.NRFA"),
    });
    let r = (|| {
        let adapter = crate::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        let list: Vec<AcpiI2cDevice> = vec![
            entry("NRFT0001:00", "\\_SB.NRFA", 0x2c, false),
            entry("NRFT0002:00", "\\_SB.NRFB", 0x2d, false),
            entry("NRFT0003:00", "\\_SB.NRFA", 0x2e, true),
            entry("NRFT0004:00", "\\_SB.NRFA", 0x80, false),
        ];
        register_devices_from(&adapter, &list);
        register_devices_from(&adapter, &list);
        let clients = crate::client::clients_of(&bus);
        check(clients.len() == 1, "exactly one client")?;
        let c = &clients[0];
        check(
            c.addr() == 0x2c
                && c.kind() == "NRFT0001:00"
                && c.acpi_handle() == Some("\\_SB.NRFA.D001"),
            "client address / name / companion",
        )?;
        check(
            crate::client::find_acpi_client("\\_SB.NRFA.D001")
                .is_some_and(|found| Arc::ptr_eq(&found, c)),
            "find_acpi_client",
        )?;
        check(
            crate::i2c_dev::client_sysfs_path(c).is_some_and(|p| {
                crate::i2c_dev::adapter_sysfs_path(&adapter)
                    .is_some_and(|a| p == format!("{a}/i2c-NRFT0001:00"))
            }),
            "client directory",
        )?;
        Ok(())
    })();
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    result(r)
}
kernel_test_in!("drivers-i2c/acpi", smoke_i2c_acpi_register_devices);

/// SYNA8018-shaped failure: early enumeration sees address zero, then
/// the device owner runs _INI and retries with its initialized _CRS.
fn smoke_i2c_acpi_register_initialized_device() -> TestResult {
    let _isolation = crate::registry::__isolate_for_test();
    let bus: Arc<dyn I2cBus> = Arc::new(CompanionBus {
        name: String::from("\\_SB.NRFA"),
    });
    result((|| {
        let adapter = crate::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        let dev = device(
            "XXXX0000:00",
            "\\_SB.NRFA.TPD0",
            &["XXXX0000", "PNP0C50"],
            0x0f,
        );
        let resolve = |_: &str, path: &str| Some(String::from(path));
        let early = [serial_bus(0, "\\_SB.NRFA"), gpio_int(9, true)];
        check(
            lookup(&dev, &early, resolve).is_none(),
            "uninitialized address must not create a client",
        )?;
        register_devices_from(&adapter, &[]);
        check(
            crate::client::find_acpi_client("\\_SB.NRFA.TPD0").is_none(),
            "early enumeration unexpectedly made a client",
        )?;
        let ready = [serial_bus(0x2c, "\\_SB.NRFA"), gpio_int(9, true)];
        let client = register_device_from(&dev, &ready, resolve)
            .ok_or("initialized device still hidden by early enumeration")?;
        check(
            client.addr() == 0x2c
                && client.kind() == "XXXX0000:00"
                && client.acpi_handle() == Some("\\_SB.NRFA.TPD0")
                && crate::registry::same_bus(client.bus(), &bus),
            "retry lost the stable ACPI name, handle, adapter or new address",
        )?;
        check(
            client.acpi_irq()
                == Some(&AcpiIrq::Gpio {
                    controller: String::from("\\_SB.GPIO"),
                    pin: 9,
                    wake_capable: true,
                }),
            "retry lost the refreshed IRQ",
        )?;
        let again = register_device_from(&dev, &early, resolve).ok_or("existing client lost")?;
        check(
            Arc::ptr_eq(&client, &again) && crate::client::clients_of(&bus).len() == 1,
            "retry replaced or duplicated an existing client",
        )?;
        let mut other = device("NRFT0001:00", "\\_SB.NRFA.D001", &["NRFT0001"], 0x0f);
        for items in [
            vec![serial_bus(0, "\\_SB.NRFA")],
            vec![serial_bus(0x80, "\\_SB.NRFA")],
            vec![serial_bus(0x2d, "\\_SB.NRFB")],
            vec![serial_bus(0x2c, "\\_SB.NRFA")],
        ] {
            check(
                register_device_from(&other, &items, resolve).is_none(),
                "retry bypassed address, adapter or occupied-address checks",
            )?;
        }
        other.status = 0;
        check(
            register_device_from(&other, &[serial_bus(0x2d, "\\_SB.NRFA")], resolve).is_none(),
            "retry admitted an absent nonfunctional device",
        )?;
        check(
            crate::client::clients_of(&bus).len() == 1,
            "refusal created a client",
        )?;
        Ok(())
    })())
}
kernel_test_in!(
    "drivers-i2c/acpi",
    smoke_i2c_acpi_register_initialized_device
);
