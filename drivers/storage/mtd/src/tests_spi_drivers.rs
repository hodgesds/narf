// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the SPI NOR and SPI NAND drivers, firmware node to MTD
//! device.
//!
//! The SPI core creates the devices from a Devicetree blob or an ACPI
//! namespace, and the drivers bind them over a controller that turns each
//! message back into the operation the chip sees and hands it to the flash
//! models of the SPI NOR and SPI NAND smokes.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_aml::serial_bus_fixture as asl;
use narf_bus::of_cpu::FdtBuilder;
use narf_drivers_spi::client;
use narf_drivers_spi::{registry as spi_registry, SpiBus, SpiError, SpiMode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::spi_mem::{SpiMem, SpiMemData, SpiMemOp};
use crate::{registry, spinand, tests_spi_nor, tests_spinand, MtdType};

type Check = Result<(), &'static str>;

fn check(ok: bool, what: &'static str) -> Check {
    ok.then_some(()).ok_or(what)
}

/// Run `f` with empty SPI and MTD registries and only the flash drivers.
fn isolated(f: impl FnOnce() -> Check) -> TestResult {
    let mtds = registry::__snapshot_for_test();
    let spi = client::__take_for_test();
    spi_registry::__reset_for_test();
    crate::spi_drivers::register_spi_drivers();
    let r = f();
    for mtd in registry::list() {
        let _ = registry::del_device(&mtd);
    }
    client::__restore_for_test(spi);
    spi_registry::__reset_for_test();
    registry::__restore_for_test(mtds);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// `(address bytes, dummy bytes)` of the operations a chip sees.
type Shape = fn(&[u8]) -> (u8, u8);

fn nor_shape(write: &[u8]) -> (u8, u8) {
    match write[0] {
        // READ, PP, BE_4K, BE_32K, SE.
        0x03 | 0x02 | 0x20 | 0x52 | 0xd8 => (3, 0),
        // READ_FAST, RDSFDP.
        0x0b | 0x5a => (3, 1),
        _ => (0, 0),
    }
}

fn nand_shape(write: &[u8]) -> (u8, u8) {
    use spinand::op;
    match write[0] {
        // A dummy byte is 0xff, an address byte 0.
        op::READID if write.len() == 2 && write[1] == 0xff => (0, 1),
        op::READID if write.len() == 2 => (1, 0),
        op::GET_FEATURE | op::SET_FEATURE => (1, 0),
        op::PAGE_READ | op::PROG_EXEC | op::BLK_ERASE => (3, 0),
        op::READ_FROM_CACHE_FAST => (2, 1),
        op::PROG_LOAD | op::PROG_LOAD_RANDOM => (2, 0),
        _ => (0, 0),
    }
}

/// A controller with one chip behind chip select `cs`; every other select
/// reads as an empty bus.
#[derive(Debug)]
struct FlashBus {
    name: String,
    cs: u8,
    selected: IrqSafeSpinLock<u8>,
    chip: IrqSafeSpinLock<Box<dyn SpiMem>>,
    shape: Shape,
    max_message: usize,
}

impl FlashBus {
    fn new(name: &str, cs: u8, chip: Box<dyn SpiMem>, shape: Shape) -> Self {
        Self {
            name: String::from(name),
            cs,
            selected: IrqSafeSpinLock::new(0xff),
            chip: IrqSafeSpinLock::new(chip),
            shape,
            max_message: usize::MAX,
        }
    }
}

impl SpiBus for FlashBus {
    fn transfer(&self, _tx: &[u8], _rx: &mut [u8]) -> Result<(), SpiError> {
        Err(SpiError::BadHardware)
    }

    fn transfer_full_duplex(&self, _tx: &mut [u8], _rx: &mut [u8]) -> Result<(), SpiError> {
        Err(SpiError::BadHardware)
    }

    fn set_mode(&self, _mode: SpiMode) -> Result<(), SpiError> {
        Ok(())
    }

    fn set_freq(&self, _hz: u32) -> Result<(), SpiError> {
        Ok(())
    }

    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        *self.selected.lock() = cs;
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn acpi_companion(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn num_chipselect(&self) -> u8 {
        2
    }

    fn supports_messages(&self) -> bool {
        true
    }

    fn max_message_size(&self) -> usize {
        self.max_message
    }

    fn write_then_read(&self, write: &[u8], read: &mut [u8]) -> Result<(), SpiError> {
        if write.len() + read.len() > self.max_message {
            return Err(SpiError::BufferTooLarge);
        }
        if *self.selected.lock() != self.cs {
            read.fill(0xff);
            return Ok(());
        }
        let (addr, dummy) = (self.shape)(write);
        let data_at = 1 + usize::from(addr) + usize::from(dummy);
        if write.len() < data_at {
            return Err(SpiError::BadHardware);
        }
        let value = write[1..1 + usize::from(addr)]
            .iter()
            .fold(0u64, |v, b| v << 8 | u64::from(*b));
        let data = if !read.is_empty() {
            SpiMemData::In(read)
        } else if write.len() > data_at {
            SpiMemData::Out(&write[data_at..])
        } else {
            SpiMemData::None
        };
        let mut op = SpiMemOp {
            data,
            ..SpiMemOp::cmd(write[0])
                .with_addr(addr, value)
                .with_dummy(dummy)
        };
        self.chip
            .lock()
            .exec_op(&mut op)
            .map_err(|_| SpiError::BadHardware)
    }
}

/// w25q64: 8 MiB, no SFDP in the model.
fn w25q64() -> tests_spi_nor::Model {
    tests_spi_nor::Model::new(&[0xef, 0x40, 0x17], 8 << 20, Vec::new())
}

const PARENT: &str = "/soc/spi@7e204000";

fn nor_blob() -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("spi@7e204000");
    b.begin("flash@1")
        .string("compatible", "jedec,spi-nor")
        .cells("reg", &[1])
        .cells("spi-max-frequency", &[25_000_000]);
    b.begin("partitions")
        .string("compatible", "fixed-partitions")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1]);
    b.begin("partition@0")
        .string("label", "boot")
        .cells("reg", &[0, 0x10_0000])
        .prop("read-only", &[])
        .end();
    b.begin("partition@100000")
        .string("label", "data")
        .cells("reg", &[0x10_0000, 0x70_0000])
        .end();
    b.end().end();
    // Nothing answers at chip select 0.
    b.begin("flash@0")
        .string("compatible", "jedec,spi-nor")
        .cells("reg", &[0])
        .cells("spi-max-frequency", &[25_000_000])
        .end();
    b.end().end();
    Vec::leak(b.finish())
}

/// A `jedec,spi-nor` node becomes MTD partitions that read and write the
/// chip; an empty chip select becomes nothing.
fn smoke_spi_nor_from_devicetree() -> TestResult {
    isolated(|| {
        let chip = w25q64();
        // A message limit as small as the AMD controller's.
        let bus: Arc<dyn SpiBus> = Arc::new(FlashBus {
            max_message: 70,
            ..FlashBus::new("spi-flash-of", 1, Box::new(chip.clone()), nor_shape)
        });
        let bus = spi_registry::register_unique(bus);
        client::register_of_devices(&bus, nor_blob(), PARENT);
        let flash = client::find_client("spi-flash-of", 1).ok_or("no SPI device")?;
        check(flash.driver() == Some("spi-nor"), "flash not bound")?;
        check(
            client::find_client("spi-flash-of", 0).is_some_and(|c| c.driver().is_none()),
            "bound a flash that does not answer",
        )?;
        let names: Vec<String> = registry::list()
            .iter()
            .map(|m| String::from(m.name()))
            .collect();
        check(names == ["boot", "data"], "partitions from the node")?;
        let data = registry::get_by_name("data").ok_or("no data partition")?;
        check(
            data.size() == 0x70_0000 && data.erasesize() == 4096,
            "partition geometry",
        )?;
        check(
            data.parent().map(|m| m.name()) == Some("spi0.1")
                && data.dev_parent().as_deref() == Some("spi0/spi0.1"),
            "parent device",
        )?;
        let pattern: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let mut back = vec![0u8; pattern.len()];
        data.write(0x1f0, &pattern).map_err(|_| "write")?;
        data.read(0x1f0, &mut back).map_err(|_| "read")?;
        check(back == pattern, "data read back")?;
        check(chip.fault().is_none(), "the chip saw a malformed operation")?;
        check(
            registry::get_by_name("boot").is_some_and(|m| !m.is_writeable()),
            "read-only partition writeable",
        )
    })
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_from_devicetree);

/// A `PRP0001` device whose `_DSD` says `jedec,spi-nor` becomes a whole-chip
/// MTD device when its controller registers.
fn smoke_spi_nor_from_acpi() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { narf_aml::__test_namespace_scope() };
    isolated(|| {
        asl::load(&[
            asl::device(b"SPF0", "NRFT0300", &[]),
            asl::device(
                b"FLSH",
                "PRP0001",
                &[
                    asl::dsd_compatible(&["jedec,spi-nor"]),
                    asl::crs(&[asl::spi(0, 33_000_000, 0, "\\_SB.SPF0")]),
                ],
            ),
        ])
        .ok_or("fixture parse")?;
        spi_registry::register_unique(Arc::new(FlashBus::new(
            "\\_SB.SPF0",
            0,
            Box::new(w25q64()),
            nor_shape,
        )));
        let mtds = registry::list();
        check(
            mtds.len() == 1
                && mtds[0].name() == "spi-PRP0001:00"
                && mtds[0].size() == 8 << 20
                && mtds[0].mtd_type() == MtdType::NorFlash,
            "MTD device of the ACPI flash",
        )
    })
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nor_from_acpi);

/// A `spi-nand` node binds the SPI NAND driver.
fn smoke_spi_nand_from_devicetree() -> TestResult {
    isolated(|| {
        let info = tests_spinand::part(spinand::WINBOND, "W25N01GV");
        let chip = tests_spinand::Model::new(spinand::MFR_WINBOND, info);
        let bus = spi_registry::register_unique(Arc::new(FlashBus::new(
            "spi-nand-of",
            0,
            Box::new(chip.clone()),
            nand_shape,
        )));
        let mut b = FdtBuilder::new();
        b.begin("soc").begin("spi@7e204000");
        b.begin("nand@0")
            .string("compatible", "spi-nand")
            .cells("reg", &[0])
            .cells("spi-max-frequency", &[25_000_000])
            .end();
        b.end().end();
        client::register_of_devices(&bus, Vec::leak(b.finish()), PARENT);
        let nand = client::find_client("spi-nand-of", 0).ok_or("no SPI device")?;
        check(nand.driver() == Some("spi-nand"), "NAND not bound")?;
        let mtd = registry::get_by_name("spi0.0").ok_or("no MTD device")?;
        check(
            mtd.size() == 128 << 20 && mtd.mtd_type() == MtdType::NandFlash,
            "NAND geometry",
        )?;
        let page: Vec<u8> = (0..2048u32).map(|i| (i * 7) as u8).collect();
        let mut back = vec![0u8; page.len()];
        mtd.write(0x2_0000, &page).map_err(|_| "page write")?;
        mtd.read(0x2_0000, &mut back).map_err(|_| "page read")?;
        check(back == page, "page read back")?;
        check(chip.fault().is_none(), "the chip saw a malformed operation")
    })
}
kernel_test_in!("drivers/storage/mtd", smoke_spi_nand_from_devicetree);
