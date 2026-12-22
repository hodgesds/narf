// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2005, Intec Automation Inc.
// Copyright (C) 2014, Freescale Semiconductor, Inc.
// Copyright (C) 2016-2017 Micron Technology, Inc.
// Linux sources for portions of this file:
// - drivers/mtd/spi-nor/core.c (GPL-2.0): spi_nor_probe,
//   spi_nor_dev_ids, spi_nor_of_table.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/spi-nor/core.c
// - drivers/mtd/nand/spi/core.c (GPL-2.0): spinand_probe, spinand_ids.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/core.c
// Modified for NARF (Rust rewrite). 2026-12-22.
// Linux kernel credits: see LICENSES.md.

//! The SPI drivers that bind SPI NOR and SPI NAND flash.
//!
//! The SPI core creates a device for each flash the Devicetree or the ACPI
//! tables describe and offers it to these drivers. A probe claims the
//! device, identifies the chip, and publishes it with its partitions
//! (`mtd_device_register`): `mtdparts=` or the node's `fixed-partitions`,
//! and otherwise the whole chip. The MTD device is named after its SPI
//! device (`spi0.0`), as `spi_mem_get_name` names it.
//!
//! A Devicetree flash with a `vcc-supply` waits for the regulator, which
//! stays enabled. ACPI has no ID for flash: a `PRP0001` device whose
//! `_DSD` says `compatible = "jedec,spi-nor"` binds, as on Linux.
//!
//! LINUX-GAP: the parts Linux binds by name because they have no JEDEC ID
//! (`*-nonjedec`, the `mr25h*` MRAMs) are not in the ID table: the chip
//! database identifies by ID only.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_spi::client::{self, SpiClient, SpiDriver};
use narf_drivers_spi::SpiClaimError;
use narf_regulator::{Regulator, RegulatorError};

use crate::partitions::{self, ParserData};
use crate::spi_mem::{SpiDeviceMem, SpiMem};
use crate::{spi_nor, spinand, MtdError, MtdInfo};

/// `spi_nor_driver`.
pub const SPI_NOR: SpiDriver = SpiDriver {
    name: "spi-nor",
    of_match: &["jedec,spi-nor"],
    acpi_match: &[],
    id_table: &[
        "spi-nor",
        "s25sl064a",
        "w25x16",
        "m25p10",
        "m25px64",
        "at25df321a",
        "at25df641",
        "at26df081a",
        "mx25l4005a",
        "mx25l1606e",
        "mx25l6405d",
        "mx25l12805d",
        "mx25l25635e",
        "mx66l51235l",
        "n25q064",
        "n25q128a11",
        "n25q128a13",
        "n25q512a",
        "s25fl256s1",
        "s25fl512s",
        "s25sl12801",
        "s25fl008k",
        "s25fl064k",
        "sst25vf040b",
        "sst25vf016b",
        "sst25vf032b",
        "sst25wf040",
        "m25p40",
        "m25p80",
        "m25p16",
        "m25p32",
        "m25p64",
        "m25p128",
        "w25x80",
        "w25x32",
        "w25q32",
        "w25q32dw",
        "w25q80bl",
        "w25q128",
        "w25q256",
    ],
    probe: probe_nor,
};

/// `spinand_drv`.
pub const SPI_NAND: SpiDriver = SpiDriver {
    name: "spi-nand",
    of_match: &["spi-nand"],
    acpi_match: &[],
    id_table: &["spi-nand"],
    probe: probe_nand,
};

/// Register both drivers. Called when the storage facade is composed:
/// driver-list state, not an initcall.
pub fn register_spi_drivers() {
    client::register_driver(SPI_NOR);
    client::register_driver(SPI_NAND);
}

/// `devm_regulator_get_enable(dev, "vcc")`: the enabled rail, for the caller
/// to disable when the probe fails; a bound flash keeps it on for good. No
/// `vcc-supply` means the board has no switch for it.
fn enable_vcc(client: &SpiClient) -> Result<Option<Regulator>, ProbeError> {
    let Some(node) = client.of_node() else {
        return Ok(None);
    };
    narf_regulator::register_dt_fixed_regulators(node.blob);
    match narf_regulator::enable_dt_supply(node.blob, &node.path, "vcc") {
        Ok(rail) => Ok(Some(rail)),
        Err(RegulatorError::NotFound) => Ok(None),
        Err(RegulatorError::Deferred) => {
            Err(ProbeError::Other("deferred, vcc supply not registered"))
        }
        Err(_) => Err(ProbeError::BadDevice),
    }
}

fn probe_nor(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    let vcc = enable_vcc(client)?;
    publish(client, spi_nor::new_device).inspect_err(|_| {
        if let Some(rail) = &vcc {
            let _ = rail.disable();
        }
    })
}

fn probe_nand(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    publish(client, spinand::new_device)
}

type Identify = fn(&str, Box<dyn SpiMem>) -> Result<Arc<MtdInfo>, MtdError>;

/// Log why the device is left alone. Not [`ProbeError::Other`], which asks
/// for another try.
fn refuse(client: &SpiClient, why: &str) -> ProbeError {
    let _ = writeln!(narf_console::Writer, "  {}: {why}", client.name());
    ProbeError::BadDevice
}

/// Claim the device, let `identify` build the master, and register it with
/// its partitions.
fn publish(client: &Arc<SpiClient>, identify: Identify) -> Result<(), ProbeError> {
    let dev = client.claim().map_err(|e| match e {
        SpiClaimError::Unsupported => {
            refuse(client, "the SPI controller cannot run flash operations")
        }
        _ => refuse(client, "the SPI device cannot be claimed"),
    })?;
    let mem = SpiDeviceMem::new(dev, client.max_message_size());
    let master = identify(client.name(), Box::new(mem)).map_err(|e| match e {
        MtdError::NoDevice => refuse(client, "no known flash chip answered"),
        _ => ProbeError::BadDevice,
    })?;
    if let Some(path) = client.sysfs_path() {
        master.set_dev_parent(&path);
    }
    let of_node = client.of_node().map(|n| (n.blob, n.path.to_string()));
    let data = ParserData {
        of_node: of_node.as_ref().map(|(blob, path)| (*blob, path.as_str())),
        mtdparts: None,
    };
    partitions::device_parse_register(&master, None, &data, &[])
        .map(|_| ())
        .map_err(|_| ProbeError::BadDevice)
}
