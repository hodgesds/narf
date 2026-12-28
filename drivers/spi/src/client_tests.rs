// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux SPI enumeration: drivers/spi/spi.c (of_spi_parse_dt,
// of_register_spi_devices, acpi_spi_add_resource, spi_add_device,
// spi_match_device).
// Linux kernel credits: see LICENSES.md.

//! Which Devicetree and ACPI nodes get a SPI device, with which chip
//! select, mode and clock; which driver binds it; and the transactions a
//! bound driver runs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_aml::serial_bus_fixture as asl;
use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::amd_fch::{AmdFchSpi, AmdSpiVersion};
use crate::intel_lpss::{IntelLpssSpi, LpssSpiPm, LpssVariant};
use narf_memory::PhysAddr;

type Check = Result<(), &'static str>;

fn check(ok: bool, what: &'static str) -> Check {
    ok.then_some(()).ok_or(what)
}

/// Run `f` with empty bus, driver and device lists.
fn isolated(f: impl FnOnce() -> Check) -> TestResult {
    let saved = __take_for_test();
    registry::__reset_for_test();
    let r = f();
    __restore_for_test(saved);
    registry::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// What a controller was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Mode(SpiMode),
    Freq(u32),
    Cs(u8),
    Message(Vec<u8>, usize),
}

#[derive(Debug)]
struct FakeBus {
    name: String,
    messages: bool,
    log: IrqSafeSpinLock<Vec<Op>>,
}

impl FakeBus {
    fn new(name: &str) -> Arc<Self> {
        Arc::new(Self {
            name: String::from(name),
            messages: true,
            log: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn take_log(&self) -> Vec<Op> {
        core::mem::take(&mut *self.log.lock())
    }
}

impl SpiBus for FakeBus {
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        self.log.lock().push(Op::Message(tx.to_vec(), rx.len()));
        for (i, b) in rx.iter_mut().enumerate() {
            *b = i as u8;
        }
        Ok(())
    }

    fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError> {
        self.transfer(tx, rx)
    }

    fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError> {
        self.log.lock().push(Op::Mode(mode));
        Ok(())
    }

    fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
        if hz == 0 {
            return Err(SpiError::FrequencyOutOfRange);
        }
        self.log.lock().push(Op::Freq(hz));
        Ok(())
    }

    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        self.log.lock().push(Op::Cs(cs));
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn acpi_companion(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn num_chipselect(&self) -> u8 {
        4
    }

    fn max_speed_hz(&self) -> u32 {
        50_000_000
    }

    fn supports_messages(&self) -> bool {
        self.messages
    }

    fn max_message_size(&self) -> usize {
        32
    }
}

fn no_probe(_: &Arc<SpiClient>) -> Result<(), ProbeError> {
    Ok(())
}

fn driver(name: &'static str, of: &'static [&'static str]) -> SpiDriver {
    SpiDriver {
        name,
        of_match: of,
        acpi_match: &[],
        id_table: &["unused"],
        probe: no_probe,
    }
}

const PARENT: &str = "/soc/spi@1000";

/// A controller with children that Linux accepts, ignores and refuses.
fn blob() -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("spi@1000");
    b.begin("flash@0")
        .prop("compatible", b"winbond,w25q128\0jedec,spi-nor\0")
        .cells("reg", &[0])
        .cells("spi-max-frequency", &[104_000_000])
        .cells("spi-tx-bus-width", &[4])
        .cells("spi-rx-bus-width", &[4])
        .begin("partitions")
        .string("compatible", "fixed-partitions")
        .end()
        .end();
    b.begin("sensor@1")
        .string("compatible", "acme,sensor")
        .cells("reg", &[1])
        .cells("spi-max-frequency", &[1_000_000])
        .prop("spi-cpol", &[])
        .prop("spi-cpha", &[])
        .cells("spi-cs-inactive-delay-ns", &[2_000])
        .end();
    b.begin("off@2")
        .string("compatible", "acme,sensor")
        .string("status", "disabled")
        .cells("reg", &[2])
        .end();
    b.begin("anonymous@2").cells("reg", &[2]).end();
    b.begin("noreg").string("compatible", "acme,sensor").end();
    b.begin("faraway@9")
        .string("compatible", "acme,sensor")
        .cells("reg", &[9])
        .end();
    b.begin("lsb@3")
        .string("compatible", "acme,sensor")
        .cells("reg", &[3])
        .prop("spi-lsb-first", &[])
        .end();
    b.begin("second@1")
        .string("compatible", "acme,sensor")
        .cells("reg", &[1])
        .end();
    b.end().end();
    Vec::leak(b.finish())
}

/// `of_spi_parse_dt` and `spi_add_device` over [`blob`].
fn smoke_spi_devicetree_devices() -> TestResult {
    isolated(|| {
        let bus = registry::register_unique(FakeBus::new("spi-fake-of"));
        register_driver(driver("nor", &["jedec,spi-nor"]));
        register_of_devices(&bus, blob(), PARENT);
        let all = clients();
        check(
            all.iter().map(|c| c.name()).collect::<Vec<_>>() == ["spi0.0", "spi0.1"],
            "wrong set of devices",
        )?;
        let (flash, sensor) = (&all[0], &all[1]);
        check(
            flash.modalias() == "w25q128" && flash.driver() == Some("nor"),
            "flash modalias or driver",
        )?;
        check(
            flash.info().max_speed_hz == 50_000_000,
            "clock not limited to the controller's",
        )?;
        // The quad lanes the controller lacks are dropped, not refused.
        check(flash.info().mode == 0, "unsupported lanes kept")?;
        check(
            flash
                .of_node()
                .is_some_and(|n| n.path == "/soc/spi@1000/flash@0"),
            "flash node path",
        )?;
        check(
            sensor.info().mode == mode::CPOL | mode::CPHA
                && sensor.info().max_speed_hz == 1_000_000
                && sensor.info().cs_inactive_ns == 2_000
                && sensor.driver().is_none(),
            "sensor mode, clock or delay",
        )?;
        // Walking the node again adds nothing.
        register_of_devices(&bus, blob(), PARENT);
        check(clients().len() == 2, "devices created twice")?;
        check(
            crate::sysfs::device_path(flash).as_deref() == Some("spi0/spi0.0"),
            "sysfs directory",
        )
    })
}
kernel_test_in!("drivers/spi", smoke_spi_devicetree_devices);

/// `acpi_register_spi_devices` on a scanned namespace: the companion
/// match, `PRP0001`, chip-select translation and the enumerated mark.
fn smoke_spi_acpi_devices() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { narf_aml::__test_namespace_scope() };
    isolated(|| {
        let scanned = asl::load(&[
            asl::device(b"SPA0", "NRFT0200", &[]),
            asl::device(b"SPB0", "NRFT0201", &[]),
            asl::device(
                b"FLSH",
                "PRP0001",
                &[
                    asl::dsd_compatible(&["jedec,spi-nor"]),
                    asl::crs(&[asl::spi(1, 20_000_000, 3, "\\_SB.SPA0")]),
                ],
            ),
            asl::device(
                b"FPR0",
                "NRFT0202",
                &[asl::crs(&[asl::spi(2, 10_000_000, 0, "^SPA0")])],
            ),
            asl::device(
                b"OTHR",
                "NRFT0203",
                &[asl::crs(&[asl::spi(0, 10_000_000, 0, "\\_SB.SPB0")])],
            ),
            asl::device(
                b"GONE",
                "NRFT0204",
                &[
                    asl::sta(0),
                    asl::crs(&[asl::spi(0, 10_000_000, 0, "\\_SB.SPA0")]),
                ],
            ),
            asl::device(
                b"STOP",
                "NRFT0205",
                &[asl::crs(&[asl::spi(3, 0, 0, "\\_SB.SPA0")])],
            ),
        ])
        .ok_or("fixture parse")?;
        let entries = acpi_devices_of(&scanned);
        check(entries.len() == 3, "wrong number of ACPI SPI devices")?;
        // Registering the controller creates the devices behind it; doing
        // so again adds none.
        let bus = registry::register_unique(FakeBus::new("\\_SB.SPA0"));
        register_driver(driver("nor", &["jedec,spi-nor"]));
        check(clients().len() == 2, "no devices from the registration")?;
        register_acpi_devices(&bus, &entries);
        let all = clients();
        check(all.len() == 2, "devices behind SPA0")?;
        let flash = find_client("\\_SB.SPA0", 1).ok_or("no device at chip select 1")?;
        check(
            flash.name() == "spi-PRP0001:00"
                && flash.modalias() == "spi-nor"
                && flash.info().mode == mode::CPOL | mode::CPHA
                && flash.driver() == Some("nor")
                && flash.acpi_handle() == Some("\\_SB.FLSH"),
            "PRP0001 flash",
        )?;
        check(
            find_client("\\_SB.SPA0", 2)
                .is_some_and(|c| c.modalias() == "NRFT0202" && c.driver().is_none()),
            "fingerprint reader",
        )?;
        check(
            serial_bus::enumerated("\\_SB.FLSH") == Some(SerialBusKind::Spi)
                && serial_bus::enumerated("\\_SB.OTHR").is_none(),
            "enumerated marks",
        )
    })
}
kernel_test_in!("drivers/spi", smoke_spi_acpi_devices);

static DEFERRALS: AtomicU32 = AtomicU32::new(0);

fn deferring_probe(_: &Arc<SpiClient>) -> Result<(), ProbeError> {
    match DEFERRALS.fetch_add(1, Ordering::AcqRel) {
        0 => Err(ProbeError::Other("waiting for a provider")),
        _ => Ok(()),
    }
}

fn refusing_probe(_: &Arc<SpiClient>) -> Result<(), ProbeError> {
    Err(ProbeError::NotForThisDriver)
}

/// Driver and device in either order, a driver that declines, a probe that
/// has to wait, and the ID table.
fn smoke_spi_driver_binding() -> TestResult {
    isolated(|| {
        DEFERRALS.store(0, Ordering::Release);
        let bus = registry::register_unique(FakeBus::new("spi-fake-bind"));
        register_of_devices(&bus, blob(), PARENT);
        let sensor = find_client("spi-fake-bind", 1).ok_or("no sensor")?;
        register_driver(SpiDriver {
            probe: refusing_probe,
            ..driver("picky", &["acme,sensor"])
        });
        check(sensor.driver().is_none(), "bound a driver that declined")?;
        register_driver(SpiDriver {
            probe: deferring_probe,
            ..driver("late", &["acme,sensor"])
        });
        check(sensor.driver().is_none(), "bound a driver that deferred")?;
        check(probe_deferred() == 1, "deferred probe not retried")?;
        check(sensor.driver() == Some("late"), "retry did not bind")?;
        check(
            probe_deferred() == 0 && DEFERRALS.load(Ordering::Acquire) == 2,
            "a bound device probed again",
        )?;
        let flash = find_client("spi-fake-bind", 0).ok_or("no flash")?;
        // Without an ID table the modalias has to be the driver's name.
        let by_name = SpiDriver {
            id_table: &[],
            ..driver("w25q128", &[])
        };
        check(by_name.matches(flash.info()), "modalias equal to name")?;
        check(
            !SpiDriver {
                id_table: &["m25p80"],
                ..by_name
            }
            .matches(flash.info()),
            "driver name used beside an ID table",
        )?;
        register_driver(SpiDriver {
            id_table: &["m25p80", "w25q128"],
            ..driver("table", &[])
        });
        check(flash.driver() == Some("table"), "ID table match")
    })
}
kernel_test_in!("drivers/spi", smoke_spi_driver_binding);

/// A claimed device programs its own settings before each message, one
/// session at a time, and nothing larger than the controller moves.
fn smoke_spi_device_session() -> TestResult {
    isolated(|| {
        let fake = FakeBus::new("spi-fake-msg");
        let bus = registry::register_unique(fake.clone());
        register_of_devices(&bus, blob(), PARENT);
        let sensor = find_client("spi-fake-msg", 1).ok_or("no sensor")?;
        let mut dev = sensor.claim().map_err(|_| "claim refused")?;
        check(
            matches!(sensor.claim(), Err(SpiClaimError::Busy)),
            "claimed twice",
        )?;
        fake.take_log();
        let mut read = [0xffu8; 3];
        dev.transaction(&[0x9f, 0x55], &mut read)
            .map_err(|_| "transaction failed")?;
        check(read == [2, 3, 4], "read phase not taken after the write")?;
        let setup = [Op::Mode(SpiMode::Mode3), Op::Freq(1_000_000), Op::Cs(1)];
        let log = fake.take_log();
        check(
            log[..3] == setup && log[3..] == [Op::Message(vec![0x9f, 0x55], 5)],
            "settings not programmed around one message",
        )?;
        dev.transaction(&[6], &mut []).map_err(|_| "write failed")?;
        check(
            fake.take_log().last() == Some(&Op::Message(vec![6], 0)),
            "write-only message",
        )?;
        let mut big = [0u8; 31];
        check(
            dev.transaction(&[1, 2], &mut big) == Err(SpiError::BufferTooLarge)
                && fake.take_log().is_empty(),
            "oversized message reached the controller",
        )?;
        drop(dev);
        check(sensor.claim().is_ok(), "session not released")?;
        // A controller that splits a transaction cannot be claimed.
        let split = Arc::new(FakeBus {
            name: String::from("spi-fake-split"),
            messages: false,
            log: IrqSafeSpinLock::new(Vec::new()),
        });
        let split = registry::register_unique(split);
        register_of_devices(&split, blob(), PARENT);
        check(
            find_client("spi-fake-split", 0)
                .is_some_and(|c| matches!(c.claim(), Err(SpiClaimError::Unsupported))),
            "claimed on a controller without whole messages",
        )
    })
}
kernel_test_in!("drivers/spi", smoke_spi_device_session);

/// `/dev/spidevB.0` steps aside for a bound driver.
fn smoke_spidev_busy_when_bound() -> TestResult {
    isolated(|| {
        let bus = registry::register_unique(FakeBus::new("spi-fake-spidev"));
        register_of_devices(&bus, blob(), PARENT);
        let node = crate::spidev_dev::__node_for_test("spidev0.0").ok_or("no spidev node")?;
        check(
            node.open_instance_checked(true).is_ok(),
            "an unbound chip select refused",
        )?;
        register_driver(driver("nor", &["jedec,spi-nor"]));
        check(
            matches!(
                node.open_instance_checked(true),
                Err(narf_filesystem::FsError::Busy)
            ),
            "a bound chip select opened",
        )
    })
}
kernel_test_in!("drivers/spi", smoke_spidev_busy_when_bound);

/// Zeroed memory standing in for a controller's registers.
struct Mmio(&'static mut [u32]);

impl Mmio {
    fn new() -> Self {
        Self(Vec::leak(vec![0u32; 1024]))
    }

    fn phys(&self) -> PhysAddr {
        PhysAddr::new(self.0.as_ptr() as u64)
    }

    fn len(&self) -> u64 {
        core::mem::size_of_val(&*self.0) as u64
    }

    fn get(&self, off: usize) -> u32 {
        // SAFETY: `off` is inside the buffer; the driver writes it through
        // its MMIO accessors.
        unsafe { core::ptr::read_volatile(self.0.as_ptr().cast::<u8>().add(off).cast()) }
    }

    fn set(&self, off: usize, value: u32) {
        // SAFETY: as `get`; the driver is not running.
        unsafe {
            core::ptr::write_volatile(
                self.0.as_ptr().cast_mut().cast::<u8>().add(off).cast(),
                value,
            );
        }
    }
}

/// `lpss_ssp_setup`, `lpss_ssp_cs_control`, `pxa2xx_spi_fw_translate_cs`
/// and `ssp_get_clk_div`.
fn smoke_intel_lpss_chip_select() -> TestResult {
    let r = (|| {
        for (variant, cs_reg, first) in [
            (LpssVariant::Lpt, 0x818, 0),
            (LpssVariant::Byt, 0x418, 1),
            (LpssVariant::Bsw, 0x418, 1),
        ] {
            let mmio = Mmio::new();
            let spi = IntelLpssSpi::new(String::from("lpss"), mmio.phys(), mmio.len(), variant);
            spi.init().map_err(|_| "init")?;
            check(mmio.get(cs_reg) == 0b11, "chip select not driven high")?;
            check(
                spi.translate_acpi_cs(first) == Some(0),
                "DeviceSelection translation",
            )?;
            // TX not full, RX not empty, not busy: transfers complete.
            mmio.set(0x08, (1 << 2) | (1 << 3));
            spi.set_cs(1).map_err(|_| "set_cs")?;
            let mut rx = [0u8; 2];
            spi.write_then_read(&[0x9f], &mut rx)
                .map_err(|_| "transfer")?;
            let select = if variant == LpssVariant::Bsw {
                1 << 2
            } else {
                0
            };
            check(
                mmio.get(cs_reg) == 0b11 | select,
                "chip select not released, or the wrong output",
            )?;
            // A transfer that times out releases chip select too.
            mmio.set(0x08, 0);
            check(
                spi.transfer(&[1], &mut []) == Err(SpiError::Timeout)
                    && mmio.get(cs_reg) & 0b10 != 0,
                "chip select held after a timeout",
            )?;
            // 100 MHz / 3 is over 30 MHz, so the divider is 4.
            spi.set_freq(30_000_000).map_err(|_| "set_freq")?;
            check(mmio.get(0) >> 8 & 0xfff == 3, "clock above the request")?;
            check(
                spi.set_freq(1_000) == Err(SpiError::FrequencyOutOfRange),
                "a rate below the divider's range",
            )?;
        }
        let byt = IntelLpssSpi::new(
            String::from("lpss"),
            Mmio::new().phys(),
            4096,
            LpssVariant::Byt,
        );
        check(
            byt.translate_acpi_cs(0).is_none(),
            "selection 0 on Bay Trail",
        )
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/spi", smoke_intel_lpss_chip_select);

/// `pxa2xx_spi_suspend` and `acpi_lpss_suspend`, and their resumes: the port is
/// off and takes no message in the sleep, and gets back the registers it lost.
fn smoke_intel_lpss_sleep() -> TestResult {
    use narf_power::device_pm::DevicePmOps;
    let r = (|| {
        let mmio = Mmio::new();
        let name = String::from("smoke-lpss-sleep");
        let spi = Arc::new(IntelLpssSpi::new(
            name,
            mmio.phys(),
            mmio.len(),
            LpssVariant::Lpt,
        ));
        let pm = LpssSpiPm {
            spi: spi.clone(),
            acpi: None,
        };
        spi.init().map_err(|_| "init")?;
        spi.set_mode(SpiMode::Mode3).map_err(|_| "set_mode")?;
        spi.set_freq(25_000_000).map_err(|_| "set_freq")?;
        let (cr0, cr1) = (mmio.get(0), mmio.get(4));
        check(cr0 == 0x387 && cr1 == 0x18, "the port was not set up")?;
        mmio.set(0x814, 0x1234);

        pm.suspend().map_err(|_| "suspend")?;
        check(mmio.get(0) == 0x307, "the port stayed on")?;
        mmio.set(0x08, (1 << 2) | (1 << 3));
        check(
            spi.transfer(&[1], &mut []) == Err(SpiError::Suspended) && mmio.get(0x818) == 0b11,
            "a message went to a suspended port",
        )?;
        pm.suspend_late().map_err(|_| "suspend_late")?;

        // The power went away.
        for off in [0, 4, 0x814, 0x818, 0x838] {
            mmio.set(off, 0);
        }
        pm.resume_early().map_err(|_| "resume_early")?;
        check(
            mmio.get(0x814) == 0x1234 && mmio.get(0x818) == 0b11,
            "a private register was lost",
        )?;
        pm.resume().map_err(|_| "resume")?;
        check(
            mmio.get(0) == cr0 && mmio.get(4) == cr1 && mmio.get(0x838) == 3,
            "the port came back with other settings",
        )?;
        check(spi.transfer(&[1], &mut []).is_ok(), "no message after")
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/spi", smoke_intel_lpss_sleep);

/// `amd_spi_fifo_xfer`: opcode register, counts, and the response behind
/// the bytes sent.
fn smoke_amd_fch_message() -> TestResult {
    let r = (|| {
        let mmio = Mmio::new();
        let spi = AmdFchSpi::new(
            String::from("amd"),
            mmio.phys(),
            mmio.len(),
            AmdSpiVersion::V2,
        );
        mmio.set(0x84, 0x0403_0201);
        let mut rx = [0u8; 4];
        spi.write_then_read(&[0x0b, 0x12, 0x34, 0x56, 0xff], &mut rx)
            .map_err(|_| "read command")?;
        check(rx == [1, 2, 3, 4], "response bytes")?;
        check(mmio.get(0x44) >> 8 & 0xff == 0x0b, "opcode register")?;
        check(mmio.get(0x80) == 0xff56_3412, "address and dummy bytes")?;
        check(
            mmio.get(0x48) & 0xff == 4 && mmio.get(0x48) >> 24 == 4,
            "transmit or receive count",
        )?;
        check(mmio.get(0x44) >> 31 == 1, "command not triggered")?;
        let mut big = [0u8; 70];
        check(
            spi.write_then_read(&[0x03], &mut big) == Err(SpiError::BufferTooLarge)
                && spi.max_message_size() == 70,
            "message larger than the FIFO",
        )?;
        check(
            spi.mode_bits() == 0 && spi.num_chipselect() == 4,
            "controller limits",
        )
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/spi", smoke_amd_fch_message);
