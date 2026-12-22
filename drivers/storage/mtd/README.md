# drivers/storage/mtd — Memory Technology Device core

`narf-drivers-storage-mtd` is the MTD core, a Rust rewrite of Linux
`drivers/mtd/mtdcore.c` and `mtdpart.c`: the `MtdInfo` device model
over a flash driver's `MtdOps`, the `mtd_idr`-style registry with
user notifiers, partitions, the `mtdparts=` (`cmdlinepart`) and DT
`fixed-partitions` (`ofpart`) parsers, `mtd_device_parse_register()`
and the `mtdram` RAM test device; and the user interface of
`mtdchar.c` and `mtdcore.c`: `/dev/mtdN` / `/dev/mtdNro` with the
`mtd-abi.h` ioctls (`src/chardev.rs`), `/proc/mtd` (`src/procfs.rs`)
and `/sys/class/mtd` (`src/class.rs`); and the `mtdblock` block
devices with their erase-block write cache (`src/mtdblock.rs`).

The first flash driver lives here too: CFI NOR with the Intel and
AMD command sets (`src/cfi.rs`, from `chips/cfi_probe.c`,
`gen_probe.c`, `cfi_cmdset_0001.c` and `cfi_cmdset_0002.c`), the
`cfi-flash` DT binding (`src/physmap.rs`, from
`maps/physmap-core.c`) and `mtdconcat.c` (`src/concat.rs`) for
flash nodes with several banks. SPI NOR is the second
(`src/spi_nor.rs` and `src/sfdp.rs`, from `spi-nor/core.c` and
`sfdp.c`), over the 1-1-1 `spi-mem` ops of `src/spi_mem.rs`, which
also adapts a `narf-drivers-spi` device. Raw NAND is the third
(`src/rawnand.rs`, from `nand/raw/nand_base.c`, `nand_ids.c`,
`nand_onfi.c` and the memory BBT of `nand_bbt.c`), with software
Hamming ECC in `src/nand_hamming.rs` (`ecc-sw-hamming.c`); a NAND
controller implements `NandController::exec_op()` and calls
`rawnand::new_device()`. SPI NAND is the fourth (`src/spinand.rs`,
from `nand/spi/core.c`, `nand/core.c`, `nand/bbt.c` and the Winbond,
Macronix, GigaDevice, Micron and Toshiba part files), over the same
`spi-mem` ops. `src/spi_drivers.rs` holds the SPI drivers that bind
both kinds to the devices the SPI core creates from the Devicetree and
ACPI, and publishes them with their partitions.

UBI sits on top (`src/ubi/`, from `drivers/mtd/ubi`): attaching a
raw-flash MTD device scans its erase and volume headers, and volumes
of logical eraseblocks are then read, written, atomically changed,
updated, created, re-sized, renamed and removed through
`ubi::UbiDevice` and `ubi::UbiVolumeDesc`, with wear-leveling,
scrubbing and bad-block handling underneath. Erase and wear-leveling
work runs at the end of the call that queued it, not in a thread.

It has no initcalls, so the storage facade always links it: the
devfs provider and `/proc/mtd` are set up on the first device
registration, and the facade registers the `cfi-flash` DT match and
the SPI flash drivers when it is composed. Other flash drivers build on it in separate crates.

- Spec: [`../specification/spec.md`](../specification/spec.md)
- Smokes: `src/tests.rs`, `src/tests_cfi.rs`,
  `src/tests_spi_nor.rs`, `src/tests_spi_drivers.rs`,
  `src/tests_rawnand.rs`, `src/tests_spinand.rs`
  and `src/tests_ubi.rs`, subsystem
  `drivers/storage/mtd`
