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

It has no initcalls, so the storage facade always links it: the
devfs provider and `/proc/mtd` are set up on the first device
registration. Flash drivers build on it in separate crates.

- Spec: [`../specification/spec.md`](../specification/spec.md)
- Smokes: `src/tests.rs`, subsystem `drivers/storage/mtd`
