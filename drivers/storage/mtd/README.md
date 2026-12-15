# drivers/storage/mtd — Memory Technology Device core

`narf-drivers-storage-mtd` is the MTD core, a Rust rewrite of Linux
`drivers/mtd/mtdcore.c` and `mtdpart.c`: the `MtdInfo` device model
over a flash driver's `MtdOps`, the `mtd_idr`-style registry with
user notifiers, partitions, the `mtdparts=` (`cmdlinepart`) and DT
`fixed-partitions` (`ofpart`) parsers, `mtd_device_parse_register()`
and the `mtdram` RAM test device.

It has no initcalls, so the storage facade always links it. Flash
drivers, `/dev/mtdN`, `/proc/mtd`, `/sys/class/mtd` and `mtdblock`
build on it in separate crates or modules.

- Spec: [`../specification/spec.md`](../specification/spec.md)
- Smokes: `src/tests.rs`, subsystem `drivers/storage/mtd`
