// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux serdev enumeration: drivers/tty/serdev/core.c
// (of_serdev_register_devices, acpi_serdev_register_devices,
// serdev_device_add).
// Linux kernel credits: see LICENSES.md.

//! Which Devicetree and ACPI nodes get a serdev device, on which UART, and
//! which driver binds it.

use alloc::vec;
use core::sync::atomic::AtomicU32;

use narf_aml::serial_bus_fixture as asl;
use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

use super::*;

type Check = Result<(), &'static str>;

fn check(ok: bool, what: &'static str) -> Check {
    ok.then_some(()).ok_or(what)
}

/// Run `f` with no controllers and no drivers.
fn isolated(f: impl FnOnce() -> Check) -> TestResult {
    let saved = __take_for_test();
    let r = f();
    __restore_for_test(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn mmio(base: u64) -> UartBase {
    UartBase::Mmio(PhysAddr::new(base))
}

fn accept(_: &Arc<SerdevDevice>) -> Result<(), ProbeError> {
    Ok(())
}

const CHIP: SerdevDriver = SerdevDriver {
    name: "chip",
    matches: |dev| dev.matches(&["NRFT0400"], &["acme,chip"]),
    probe: accept,
};

/// `acpi_serdev_register_devices` on a scanned namespace.
fn smoke_serdev_acpi_devices() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { narf_aml::__test_namespace_scope() };
    isolated(|| {
        asl::load(&[
            asl::device(b"UARA", "NRFT0410", &[]),
            asl::device(b"UARB", "NRFT0411", &[]),
            asl::device(b"UARC", "NRFT0412", &[]),
            // The last resource that resolves names the UART.
            asl::device(
                b"CHIP",
                "NRFT0400",
                &[asl::crs(&[
                    asl::uart(9_600, false, "\\_SB.UARB"),
                    asl::uart(921_600, true, "^UARA"),
                    asl::uart(300, false, "\\_SB.NONE"),
                ])],
            ),
            // A second device on the same UART.
            asl::device(
                b"MORE",
                "NRFT0401",
                &[asl::crs(&[asl::uart(9_600, false, "\\_SB.UARA")])],
            ),
            asl::device(
                b"BLCK",
                "INT3511",
                &[asl::crs(&[asl::uart(9_600, false, "\\_SB.UARB")])],
            ),
            asl::device(
                b"GONE",
                "NRFT0402",
                &[
                    asl::sta(0),
                    asl::crs(&[asl::uart(9_600, false, "\\_SB.UARB")]),
                ],
            ),
        ])
        .ok_or("fixture parse")?;
        let (a, b, c) = (mmio(0x1000), mmio(0x2000), mmio(0x3000));
        controller_add(a, ControllerNode::Acpi(String::from("\\_SB.UARA")));
        controller_add(b, ControllerNode::Acpi(String::from("\\_SB.UARB")));
        // A port added twice stays one controller.
        controller_add(b, ControllerNode::Acpi(String::from("\\_SB.UARC")));
        check(devices().is_empty(), "devices before the first driver")?;
        check(register_driver(CHIP) == 1, "driver did not bind")?;
        let all = devices();
        check(all.len() == 1, "wrong number of devices")?;
        check(
            all[0].name() == "serial0-0"
                && all[0].driver() == Some("chip")
                && all[0]
                    .acpi()
                    .is_some_and(|d| d.handle == "\\_SB.CHIP" && d.name == "NRFT0400:00"),
            "device behind the first UART",
        )?;
        check(
            owns(a) && !owns(b) && !owns(c),
            "ports that belong to a device",
        )?;
        check(
            serial_bus::enumerated("\\_SB.CHIP") == Some(SerialBusKind::Uart),
            "enumerated mark",
        )?;
        // `sb->default_baud_rate` of the last UART resource.
        check(all[0].acpi_baud() == Some(300), "baud rate")
    })
}
kernel_test_in!("drivers/serial/serdev", smoke_serdev_acpi_devices);

static PROBES: AtomicU32 = AtomicU32::new(0);

fn deferring(_: &Arc<SerdevDevice>) -> Result<(), ProbeError> {
    match PROBES.fetch_add(1, Ordering::AcqRel) {
        0 => Err(ProbeError::Other("waiting for a provider")),
        _ => Ok(()),
    }
}

/// `of_serdev_register_devices`: the first enabled child with a
/// `compatible`, for a UART added before or after the first driver; never
/// for the console; and a probe that has to wait.
fn smoke_serdev_devicetree_devices() -> TestResult {
    isolated(|| {
        PROBES.store(0, Ordering::Release);
        let mut b = FdtBuilder::new();
        b.begin("soc").begin("serial@1000");
        b.begin("off")
            .string("compatible", "acme,chip")
            .string("status", "disabled")
            .end();
        b.begin("pins").end();
        b.begin("chip")
            .prop("compatible", b"acme,chip-v2\0acme,chip\0")
            .cells("max-speed", &[921_600])
            .end();
        b.end();
        b.begin("serial@2000")
            .begin("gps")
            .string("compatible", "acme,gps")
            .end()
            .end();
        b.begin("serial@3000").end();
        b.end();
        let blob: &'static [u8] = Vec::leak(b.finish());
        let node = |path: &str| {
            ControllerNode::Of(OfNode {
                blob,
                path: String::from(path),
            })
        };
        controller_add(UartBase::Io(COM1_BASE), node("/soc/serial@1000"));
        controller_add(mmio(0x1000), node("/soc/serial@1000"));
        controller_add(mmio(0x3000), node("/soc/serial@3000"));
        let bound = register_driver(SerdevDriver {
            probe: deferring,
            ..CHIP
        });
        check(bound == 0, "bound a driver that deferred")?;
        let all = devices();
        check(all.len() == 1, "wrong number of devices")?;
        let child = all[0].of_child().ok_or("no Devicetree node")?;
        check(
            child.node.path == "/soc/serial@1000/chip"
                && child.compatible == ["acme,chip-v2", "acme,chip"]
                && child.u32("max-speed") == Some(921_600),
            "child node",
        )?;
        check(all[0].acpi_baud().is_none(), "ACPI baud on Devicetree")?;
        check(
            probe_deferred() == 1 && all[0].driver() == Some("chip"),
            "deferred probe not retried",
        )?;
        check(!owns(UartBase::Io(COM1_BASE)), "the console got a device")?;
        // A UART that appears later gets its device at once.
        controller_add(mmio(0x2000), node("/soc/serial@2000"));
        check(
            owns(mmio(0x2000)) && devices().len() == 2,
            "late UART not enumerated",
        )?;
        check(
            devices()[1].driver().is_none() && devices()[1].uart().is_none(),
            "unmatched device bound, or a UART that is not registered",
        )
    })
}
kernel_test_in!("drivers/serial/serdev", smoke_serdev_devicetree_devices);

/// `acpi_serdev_check_resources` without a namespace.
fn smoke_serdev_acpi_lookup() -> TestResult {
    let uart = |source: &str| ResourceItem::UartSerialBus {
        baud_rate: 115_200,
        rx_fifo_size: 0,
        tx_fifo_size: 0,
        parity: 0,
        lines_in_use: 0,
        flow_control: 0,
        stop_bits: 1,
        data_bits: 3,
        endianness_big: false,
        slave_mode: false,
        resource_source: narf_aml::SharedString::from(source),
        resource_source_index: 0,
    };
    let known = |_: &str, path: &str| path.starts_with("\\_SB.UAR").then(|| String::from(path));
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { narf_aml::__test_namespace_scope() };
    isolated(|| {
        let scanned = asl::load(&[asl::device(b"CHIP", "NRFT0400", &[])]).ok_or("fixture parse")?;
        let dev = scanned
            .iter()
            .find(|d| d.handle.as_deref() == Some("\\_SB.CHIP"))
            .ok_or("fixture device")?;
        let items = vec![uart("\\_SB.UAR1"), uart("\\_SB.UAR2"), uart("\\_SB.MISS")];
        check(
            lookup(dev, &items, known).as_deref() == Some("\\_SB.UAR2"),
            "not the last UART that resolves",
        )?;
        check(
            lookup(dev, &[], known).is_none() && lookup(dev, &items[2..], known).is_none(),
            "a device with no UART",
        )
    })
}
kernel_test_in!("drivers/serial/serdev", smoke_serdev_acpi_lookup);
