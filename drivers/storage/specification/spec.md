# narf-drivers-storage — non-NVMe storage drivers

## Sources (public only)

All driver code is derived strictly from the references below.
**No GPL Linux source consulted.**

### AHCI

- **Serial ATA AHCI Specification, Revision 1.3.1** — Intel.
  Public document. §3 Generic Host Control register block, §4
  Port register block, §5 command list / FIS structure.

### SDHCI

- **SD Host Controller Simplified Specification, Version 3.00** —
  SD Association. Public document (sdcard.org). §2 standard register
  map, §2.2.5 Transfer Mode, §2.2.6 Command, §2.2.9 Present State,
  §2.2.14 Clock Control, §2.2.16 Software Reset, §2.2.18 Normal
  Interrupt Status, §3.6 reset sequence, §3.7 SD bus power on.

### eMMC

- **JEDEC Standard JESD84-B51 — "Embedded Multi-Media Card (e•MMC)
  Electrical Standard (5.1)"** — JEDEC. Public.
  §6.4.2 (CMD1 SEND_OP_COND OCR: busy bit 31, sector-mode bit 30,
  2.7–3.6 V window). §6.6.1 (SWITCH / CMD6) and §6.6.2.2
  (CMD13 verification: Tran state + ready-for-data, SWITCH_ERROR).
  §6.6.4 (SWITCH command argument layout — Access:2 / Index:8 /
  Value:8 / CmdSet:8). §6.6.5 (HS200 / HS400 timing flags).
  §6.13 (device status: CURRENT_STATE bits [12:9], SWITCH_ERROR
  bit 7, READY_FOR_DATA bit 8). §6.6.22 (RPMB authenticated
  frames: Table 17 frame layout, Table 18 request/response
  types, Tables 19/20 operation results, §6.6.22.3 HMAC-SHA-256
  over frame bytes [283:0], §6.6.22.4 CMD23 + CMD18/CMD25
  accesses with CMD23 bit 31 = reliable write). §6.6.7.1 /
  §6.6.8.1 (CMD23 pre-defined block count terminates the
  transfer; no CMD12).
  §7.4 (EXT_CSD register, 512 bytes; field offsets in Table 93:
  REV=192, CARD_TYPE=196, BUS_WIDTH=183, HS_TIMING=185,
  PARTITION_CONFIG=179, BOOT_SIZE_MULT=226, RPMB_SIZE_MULT=168,
  SEC_COUNT=212, PRE_EOL_INFO=267, DEVICE_LIFE_TIME_EST_TYP_A=268,
  DEVICE_LIFE_TIME_EST_TYP_B=269, GP_SIZE_MULT_1..4=143/146/149/152,
  HC_WP_GRP_SIZE=221, HC_ERASE_GRP_SIZE=224, ERASE_GROUP_DEF=175,
  PARTITIONING_SUPPORT=160, RST_n_FUNCTION=162).
  §7.4.89 (GP partition size = GP_SIZE_MULT × HC_WP_GRP_SIZE ×
  HC_ERASE_GRP_SIZE × 512 KiB).

### SD protocol (CSD / CID / responses)

- **SD Physical Layer Simplified Specification, Version 8.00** —
  SD Association. Public document (sdcard.org).
  §4.9 R1/R3/R6/R7 response formats. §4.10 R1 status bit definitions.
  §5.1 OCR layout. §5.2 CID layout (manufacturer ID, OEM, product
  name, revision, serial, MDT). §5.3.2 CSD v1.0 capacity formula
  (C_SIZE × 2^(C_SIZE_MULT+2) × 2^READ_BL_LEN). §5.3.3 CSD v2.0
  capacity formula ((C_SIZE+1) × 512 KiB). SCR register fields
  (SD_SPEC, SD_BUS_WIDTHS — v4.10 Tables 5-17 / 5-21) + ACMD51
  SEND_SCR and ACMD6 SET_BUS_WIDTH (argument 2 = 4-bit, valid
  only in transfer state after CMD7).

### UFS / UFSHCI 3.0

- **JEDEC JESD223D — Universal Flash Storage Host Controller
  Interface (UFSHCI)**, Version 3.0, January 2018.
  <https://www.jedec.org/standards-documents/docs/jesd223d>
- **JEDEC JESD220D — Universal Flash Storage (UFS)**, Version 3.1,
  March 2020.
  <https://www.jedec.org/standards-documents/docs/jesd220d>

### MTD (`mtd`)

- **Linux `drivers/mtd/`** (v7.4-rc7), GPL-2.0-or-later: the `mtd`
  crate is a credited derived work of `mtdcore.c`, `mtdpart.c`,
  `mtdchar.c`, `mtdblock.c`, `mtd_blkdevs.c`, `mtdconcat.c`, `parsers/cmdlinepart.c`, `parsers/ofpart_core.c`,
  `devices/mtdram.c`, `chips/cfi_probe.c`, `chips/gen_probe.c`,
  `chips/cfi_util.c`, `chips/cfi_cmdset_0001.c`,
  `chips/cfi_cmdset_0002.c`, `maps/physmap-core.c`,
  `spi-nor/core.c`, `spi-nor/core.h`, `spi-nor/otp.c`, `spi-nor/sfdp.c`,
  `spi-nor/sfdp.h`, `spi-nor/gigadevice.c`, `spi-nor/macronix.c`,
  `spi-nor/winbond.c`, `include/linux/mtd/spi-nor.h`,
  `nand/raw/nand_base.c`, `nand/raw/nand_ids.c`,
  `nand/raw/nand_onfi.c`, `nand/raw/nand_bbt.c`,
  `nand/raw/nand_timings.c`, `nand/ecc.c`, `nand/ecc-sw-hamming.c`,
  `include/linux/mtd/rawnand.h`, `include/linux/mtd/onfi.h`,
  `nand/core.c`, `nand/bbt.c`, `nand/spi/core.c`, `nand/spi/otp.c`,
  `nand/spi/gigadevice.c`, `nand/spi/macronix.c`,
  `nand/spi/micron.c`, `nand/spi/toshiba.c`, `nand/spi/winbond.c`,
  `include/linux/mtd/nand.h`, `include/linux/mtd/spinand.h`,
  `include/linux/mtd/mtd.h`, `include/linux/mtd/cfi.h` and
  `include/uapi/mtd/mtd-abi.h`, and of `ubi/attach.c`, `ubi/io.c`,
  `ubi/eba.c`, `ubi/wl.c`, `ubi/wl.h`, `ubi/vtbl.c`, `ubi/vmt.c`,
  `ubi/upd.c`, `ubi/kapi.c`, `ubi/misc.c`, `ubi/build.c`,
  `ubi/cdev.c`, `ubi/ubi.h`, `ubi/ubi-media.h`,
  `include/linux/mtd/ubi.h` and `include/uapi/mtd/ubi-user.h`
  (per-file credit headers), with the provider side of
  `drivers/nvmem/core.c` (GPL-2.0, in `nvmem.rs`), the
  op encoding of `drivers/spi/spi-mem.c` and
  `include/linux/spi/spi-mem.h`. The
  "no GPL source" note above covers the other drivers only (and not
  ata_piix, the SCSI layer, PVSCSI and Fusion-MPT below).
- **Devicetree `mtd/partitions/fixed-partitions.yaml`** and
  **`mtd/mtd-physmap.yaml`** bindings.

### ata_piix and SCSI disk layer (`core::scsi_cmd`, `core::scsi_disk`) with PVSCSI and Fusion-MPT

- **Linux v6.8** `drivers/ata/ata_piix.c`, `libata-core.c`,
  `libata-eh.c`, `libata-sff.c`, `libata-scsi.c`, `include/linux/ata.h`
  (GPL-2.0-or-later): credited derived work — timing tables, port maps,
  taskfile and bus-master protocols, transfer-mode selection, quirks and
  error recovery.
- **T13 ATA/ATAPI-7**, **SFF-8038i** — IDENTIFY words, taskfile protocols
  and the bus-master register layout.

- **Linux v6.8** `drivers/scsi/scsi_lib.c`, `drivers/scsi/scsi_error.c`,
  `drivers/scsi/sd.c`, `include/scsi/scsi_proto.h` (GPL-2.0): credited
  derived work — command timeouts, sense and host-status dispositions,
  cache, FUA and discard rules.
- **Linux v6.8** `drivers/scsi/vmw_pvscsi.c`, `drivers/scsi/vmw_pvscsi.h`
  (GPL-2.0-only): credited derived work.
- **Linux v6.8** `drivers/message/fusion/{mptbase,mptscsih,mptspi,mptsas}.c`,
  `drivers/message/fusion/lsi/mpi*.h` (GPL-2.0-only) and
  `drivers/scsi/scsi_transport_spi.c` (GPL-2.0-or-later): credited derived
  work.
- **T10 SPC-4 / SBC-3** — CDB, mode page, VPD page and sense layouts.

## Scope

### Landed
- **SCSI disk layer** (`core::scsi_disk`): a host driver implements
  `ScsiHost` — `limits()`, `dma()`, `submit(ScsiCmd) -> BoxedScsi`,
  `execute(&ScsiCmd) -> ScsiResult` — and hands each logical unit to
  `ScsiDisk::attach()` and `publish()`. The layer discovers capacity
  (READ CAPACITY 16, then 10), write cache, write protection and DPOFUA
  (MODE SENSE), limits, rotation and provisioning (VPD B0h/B1h/B2h);
  serves `BlockDeviceSync` through bounce buffers and `BlockQueue`,
  including `submit_sg`, from caller memory; emulates FUA by a cache
  drain where DPOFUA is absent; and discards by UNMAP or WRITE SAME(16).
  Contract: a host completes each command exactly once, reports a
  timed-out command only after the device can no longer touch its memory,
  and treats a dropped `submit` future as a request to cancel — the
  command's `Payload` stays referenced until the device is done with it.
  `ScsiHost::unit_changed` reports unit attentions; the host answers by
  calling `revalidate()` from process context. A CD-ROM (peripheral type
  5) attaches the same way and is published as `sr<N>`: read-only,
  removable, 2048-byte blocks, no commands queued to an empty drive.
  A `ScsiBlock` belongs to the medium that was in the drive when it was
  made: once that medium is gone, every read, write, flush and discard of
  it, and every further chunk or retry of one under way, fails.
  `spawn_media_monitor()` runs the one task that asks published drives for
  media events (`GET EVENT STATUS NOTIFICATION`, else TEST UNIT READY),
  revalidates a changed one, registers it again under its name with a new
  `ScsiBlock`, and replaces its partitions by those of the new medium; the
  storage facade starts it at `Stage::Late` (`scsi-media-monitor`) when a
  driver that can have such drives probed.
- **SCSI units** (`core::scsi_unit`): `publish()` also registers every disk and
  CD-ROM drive as a SCSI logical unit (`narf_block::scsi_device`), for
  `/dev/sg*` and `SG_IO`, and `publish_other()` a unit of another type (tape,
  changer), which has nothing else. `ScsiDisk::pass_through` sends such a
  command once and passes its outcome on with the sense bytes as they came; it
  takes note of a unit attention and rereads the disk after a MODE SELECT. A
  host sends them with `execute_long()`, which lets other tasks run however
  long the command may take and enforces its timeout without help from another
  task, and offers `reset()` for `SG_SCSI_RESET`. A command moves 512 KiB at
  most.
  `ScsiHost::address()` says which channel and id users know a target by; the
  default is channel 0 and the target number.
- **Unit scan** (`core::scsi_scan`): `units(host, target)` lists a target's
  logical units, by REPORT LUNS or one after the other. `Units` has their
  numbers and says whether the list is `complete`; if not, some of them could
  not be asked, and units that are published and not on it stay.
  `ScanError::NoTarget` means that nobody answered, `Unknown` that the host could
  not ask, and then what is published stays too.
- **Waiting for a lock across a command**: a lock that a driver keeps while it
  waits for the device is a `narf_scheduler::device_lock::DeviceLock`. Its holder
  is neither preempted nor has a task polled on top of it, and whoever waits for
  the lock yields where that is possible. The request gates of AHCI and SDHCI,
  the rtsx controllers, the MTD chips and the error recovery of PVSCSI and
  Fusion-MPT are such locks. The bounce buffers of `ScsiDisk` and the ata_piix
  channel use its parts, `KeepCpu` and `give_way()`.
- **ATA disks as SCSI units** (`core::satl`): libata's SCSI translation over an
  `AtaPort`, shared by `ahci` and `ata_piix`.
- **IDENTIFY decoders** (`core::ata_id`): size, strings, topology, features,
  TRIM payload and the flush choice, shared by `ahci` (which re-exports
  them) and `ata_piix`.
- **ata_piix** (x86_64): every function of Linux's `piix_pci_tbl` in native,
  legacy or mixed mode; PIO, multiword and Ultra DMA timing per drive, cable
  detection and laptop overrides, SATA port maps and SIDPR presence; one
  command per channel, completed by interrupt (INTx, or ISA IRQ 14/15) with
  a poll for lost ones; ATA read, write, flush, TRIM and packet commands;
  timeouts, channel reset, retry with slow-down, and the check that the
  device behind a reset channel is still the same, sector count and sector size
  included; a packet device that moves more than 16 KiB past the command's
  buffer (`ATAPI_MAX_DRAIN`) fails the command; suspend, resume and
  shutdown. Its disks are SCSI units through `satl` (commands of 64 KiB at
  most, by PIO on a disk without DMA) and its packet devices by PACKET. The
  write cache is reported as it is, also after a user switched it, and a disk
  put to sleep is reset when next used. At shutdown a user's command is given
  up after 10 s, and the caches are written. Built in only.
- **PVSCSI** (`pvscsi`): request/completion/message rings, 256 or 1024
  commands of up to 128 segments (four of them only for synchronous callers, as
  a queued one keeps its slot until its task has run), request-kick coalescing where
  the device offers it, MSI-X / MSI / INTx with a polled fallback,
  hot-plug, abort → device → bus → adapter reset escalation, suspend,
  resume and shutdown. Built in only.
- **Fusion-MPT** (`mptfusion`): the parallel 53C1030 and 53C1035 (Linux
  `mptspi`, ATTO's board included) and the serial SAS1064 to SAS1078
  (`mptsas`). Up to 117 commands of up to 128 segments, as many per unit as
  the target takes; INTx, or MSI / MSI-X where no line is routed, with a
  polled fallback. A command that times out is aborted, then its unit, target
  and bus are reset, then the controller's queues, then the chip, which the
  two functions of a dual chip share. A controller without flash gets its
  firmware back. Parallel SCSI: transfer parameters from what adapter, board
  settings and target allow, then domain validation, again after each reset of
  the controller; enclosure processors are made known to the RAID firmware.
  SAS: devices, expanders and volumes that come and go, commands held back
  during discovery and kept while a device may return, queue depths, and
  commands that a target dropped. Members of an integrated RAID volume are SCSI
  units for tools only, on channel 1. Suspend, resume and shutdown. Built in
  only.
- **Network block devices** (`nbd`): `/dev/nbd<N>` (block major 43, 32 minors
  each), a disk behind a stream socket that a user program connected. Set-up by
  the `NBD_*` ioctls (`NBD_DO_IT` returns when the device is disconnected) and by
  the generic netlink family `nbd` (connect, disconnect, reconfigure, status, and
  the multicast group for dead connections). Reads, writes, flush, FUA and trim
  as far as the server has them; 128 commands per connection, up to 32 MiB
  each, without a bounce buffer; several connections, with a command of a
  dead one sent again on another, or once a new socket arrives within the
  dead-connection timeout; command timeouts; devices that go when they are
  disconnected or closed; partitions; `pid` and `backend` in sysfs, and
  `/sys/kernel/debug/nbd`. The sockets are the device's until it is disconnected,
  whatever becomes of the program that connected it. A mount, a partition, a swap
  area or a mapping has the device open (`BlockDeviceSync::open`), as whoever has
  the node open does. LINUX-GAP: an unconnected device is a node without a disk
  in the block layer, as an unbound loop device is; a disk that was opened before a disconnect stays dead and does
  not lead to the next server; `NBD_SET_SOCK` on a running device is `EBUSY`,
  where v6.8 adds a socket that nothing receives from. Boot parameters
  `nbd.nbds_max` (16) and `nbd.max_part` (16; 0 for no partitions). As in Linux
  there is no driver at all with values that need more minors than there are.
  Built in only.
- **MTD core** (`mtd`): the `mtd_info` model (`MtdInfo` over a
  driver's `MtdOps`: read with ECC report, write, erase, OOB, bad
  blocks, lock/unlock, sync) with `mtdcore.c`'s bounds, read-only,
  write-alignment and ECC rules (`-EUCLEAN` at `bitflip_threshold`
  becomes `ReadStatus::needs_scrub`, `-EBADMSG` after the data
  copy, ECC statistics counted up the partition chain); a registry
  numbering devices like `mtd_idr` (lowest free index, 128 max) with
  `register_mtd_user` add/remove notifiers; partitions with
  `allocate_partition()`'s rules (`MTDPART_OFS_APPEND` / `NXTBLK` /
  `RETAIN`, `SIZ_FULL`, truncation, out-of-reach records kept for
  numbering, erase size from overlapped erase regions, forced
  read-only on unaligned bounds, bad block scan); `mtdparts=`
  (`cmdlinepart`, ids and names containing `:`, last definition
  wins) and DT `fixed-partitions` / legacy child nodes (`ofpart`);
  `mtd_device_parse_register()` (cmdlinepart, then ofpart, then the
  driver's table, then the bare device); and the `mtdram` RAM test
  device.
- **MTD user interface** (`mtd`): `/dev/mtdN` and `/dev/mtdNro`
  (char major 90, minors `2N` / `2N + 1`) with `mtdchar.c`'s open
  rules, end-of-device clipping, ECC-error reads that still return
  the data, `fixed_size_llseek()`, and the `mtd-abi.h` ioctls
  (`MEMGETINFO`, `MEMERASE(64)`, `MEM{READ,WRITE}OOB(64)`,
  `MEMREAD`, `MEMWRITE`, `MEMLOCK`/`MEMUNLOCK`/`MEMISLOCKED`, erase
  regions, bad blocks, `ECCGETSTATS`, `MTDFILEMODE`, `BLKRRPART`,
  and the OTP requests `OTPSELECT`, `OTPGETREGIONCOUNT`,
  `OTPGETREGIONINFO`, `OTPLOCK` and `OTPERASE`, after which `read`
  and `write` reach the factory or user OTP area through the
  `mtd_*_prot_*` wrappers; flash-changing ones need a writable
  descriptor);
  `/proc/mtd` (`mtd_proc_show()`); and `/sys/class/mtd/mtdN` with
  the `mtd_attrs` group (writable `bitflip_threshold`), partition
  `offset`, `dev`/`uevent` (`DEVTYPE=mtd`) and the `mtdNro` twin,
  placed under `mtd->dev.parent` like `get_device_parent()`. Set up
  on the first registration, so the crate still has no initcalls.
  The legacy layout ioctls are `EOPNOTSUPP` (no driver has them),
  `BLKPG` is not offered, and `MTDFILEMODE` and `OTPSELECT` do not
  rewind the descriptor.
- **MTD NVMEM providers** (`mtd`): every registered MTD device is a
  read-only, root-only NVMEM device of its own name under its class
  device (`mtd_nvmem_add()`), and a flash with OTP areas also gets
  `user-otpN` and `factory-otpN` devices on its physical parent,
  sized by the sum of the regions (`mtd_otp_nvmem_add()`, with
  `-ENODATA` meaning none). Each has `nvmem` (0400, `-ERANGE` past
  the end), `type` and the `/sys/bus/nvmem/devices/` link; in-kernel
  readers use `nvmem_device_read()` and `nvmem_device_cell_read()`
  semantics. No Devicetree consumer, legacy fixed cell or
  `nvmem-layout` reaches them yet.
- **mtdblock** (`mtd`): `mtdblockN` in the block registry for every
  MTD device but absent ones and UBI volumes, with 512-byte sectors,
  read-only without `MTD_WRITEABLE`, and `mtdblock.c`'s one-erase-
  block write-back cache (read, change, erase and program; whole
  blocks written directly; no cache without erase). It advertises a
  volatile write cache whose flush writes the block back and syncs.
  It takes the registry's major 259, not 31, and writes back on
  flush or removal rather than on last close.
- **CFI NOR flash and physmap** (`mtd`): `cfi_probe` finds the bus
  geometry the way `genprobe_new_chip()` does (interleave from one
  chip per byte down, device type x8 to x32, commands replicated per
  lane and addresses scaled, the x16-in-x8 unlock tweak), enters
  query mode with `cfi_qry_mode_on()`'s five sequences, reads the
  identification table and JEDEC ID, and counts chip sets along the
  map with alias detection. Erase regions come from the table per
  chip, scaled by the interleave; top-boot AMD parts are swapped from
  the primary extended query. The Intel command set (`0x0001`, also
  `0x0003` and `0x0200`) programs words, erases blocks with the
  status-register errno mapping and retries, and locks, unlocks and
  reads block lock status; the AMD set (`0x0002`, `0x0701`) programs
  and sector-erases with the unlock cycles, `chip_good()` polling and
  the `0xF0` reset and retries. `mtd_concat_create()` joins several
  banks (uniform erase size gives no regions, otherwise merged runs).
  The `cfi-flash` DT binding (`physmap-core.c`) maps each `reg` bank,
  requires `bank-width`, names banks `linux,mtd-name` or
  `<address>.<node>`, concatenates, and registers through
  `mtd_device_parse_register()`. Its DT match is registered when the
  facade is composed (no initcall), so QEMU aarch64 `virt` gets
  `0.flash`: 128 MiB of 256 KiB blocks from two banks of two x16
  chips. Intel parts read the primary extended query and expose
  their protection registers as OTP areas, walked as
  `cfi_intelext_otp_walk()` does: every factory or user group of
  every protection field on every chip set, read in read-identifier
  mode, programmed with `0xC0` and locked a whole group at a time
  (`EXDEV` otherwise); a part without them answers `ENODATA`. AMD
  parts get the `cfi_amdstd_otp_walk()` hooks: the Micron M29EW's
  256-byte Secured Silicon region per chip set is factory locked or
  user lockable (query byte 3, bit 7), read and programmed between
  the `0x88` entry and `0x90`/`0x00` exit, and locked whole through
  the lock register; the `fixup_use_secsi` AMD IDs read 8 SecSi bytes
  per chip set instead, and other AMD parts have no OTP area.
  Buffered writes, erase suspend, XIP, the other vendor fixups and
  the JEDEC and ROM probes are not ported.
- **SPI NOR flash** (`mtd`): `spi_nor` reads the JEDEC ID (`0x9F`),
  matches the Winbond, Macronix and GigaDevice parts of the vendor
  tables, and otherwise takes any chip with an SFDP signature as
  `spi-nor-generic`. Parameters start from the defaults of
  `spi_nor_init_default_params()` (256-byte pages, Read and Fast
  Read, Page Program, 4 KiB and sector erases) and are overridden by
  SFDP: the newest BFPT (address bytes, density, erase types, page
  size, the 4-byte mode method and soft reset) and the 4BAIT, whose
  failure rolls back only that table. `spi_nor_setup()`'s choices
  follow: Fast Read first, the 4 KiB uniform erase
  (`MTD_SPI_NOR_USE_4K_SECTORS`), 4-byte addresses above 16 MiB with
  4-byte opcodes when the 4BAIT has them and otherwise EN4B,
  WREN + EN4B or the bank register. Writes are split at pages and at
  the controller's limit (`spi_mem_adjust_op_size()`), each page
  program and erase is WREN, the operation and a 40 s WIP poll, and a
  whole-chip erase is the die erase. Operations go through a
  `SpiMem` (`spi-mem` ops in the 1-1-1 protocol); `SpiDeviceMem`
  runs them over a `narf-drivers-spi` device lease. The SPI drivers in
  `spi_drivers` (`spi-nor`, `spi-nand`) bind the flash devices the SPI
  core creates from the Devicetree or ACPI and register the master
  with its partitions; a controller with its own flash interface
  calls `spi_nor::new_device()` itself. Erases must be
  aligned to the erase size at both ends (Linux checks only the
  length). Parts that describe security registers (the Winbond
  `w25q32dw`, `w25q32jwm`, `w25q512nwq` and `w25q512nwm`) get the
  `otp.c` user OTP area: three 256-byte registers seen back to back,
  read with `RSECR`, programmed with `PSECR` (refused when a
  register in the range is locked), erased whole with `ESECR`, and
  locked for good through the SR2 lock bits with a read-back check.
  The sector map table and non-uniform erase, block protection,
  quad/octal/DTR modes, vendor fixups, soft reset and suspend are not
  ported.
- **Raw NAND flash** (`mtd`): `rawnand` drives a parallel NAND chip
  through a controller's `exec_op()` (`NandController` running
  command, address, data and wait-ready instructions).
  `nand_detect()` resets the chip, reads the ID twice (a mismatch is
  no device), matches the full-ID and large-page extended-ID entries
  of `nand_flash_ids[]` and the manufacturer table, and otherwise
  reads the ONFI parameter page (three copies, CRC-16 with the
  bit-wise majority as recovery) for the geometry, the ECC
  requirement and tR/tPROG/tBERS; other timeouts are SDR mode 0.
  `nand_scan_tail()`'s choices follow: software Hamming ECC
  (`ecc-sw-hamming.c`, 3 bytes per 256- or 512-byte step) with the
  large-page Hamming OOB layout for 64 and 128 OOB bytes, or no ECC
  with every OOB byte after the marker free; `oobavail` from the free
  regions and a bitflip threshold of `DIV_ROUND_UP(strength * 3, 4)`.
  Page reads (`READ0`/`READSTART`) correct each step and report
  corrected and uncorrectable steps; page programs (`SEQIN`/
  `PAGEPROG`) fill `oob_poi` with the ECC and any user OOB (place,
  auto or raw); erases are `ERASE1`/`ERASE2`; every program and erase
  checks the status FAIL bit, and the write-protect bit is checked
  first (`-EIO` for data and erase, `-EROFS` for an OOB write). The
  bad block table lives in memory, built from each block's
  first-page marker, and `block_markbad()` erases the block, writes
  the marker and marks it worn. A controller driver calls
  `rawnand::new_device()` and registers the result. Only 8-bit,
  large-page, single-target chips are driven; 16-bit and small-page
  chips, JEDEC detection, the ONFI extended parameter page,
  manufacturer hooks, subpage I/O, the page cache, read retry,
  hardware and on-die ECC, software BCH, the on-flash BBT and
  second/last-page markers are not ported. An OOB transfer across
  pages applies the OOB offset to the first page only.
- **SPI NAND flash** (`mtd`): `spinand` resets the chip, reads its
  ID with no address, with an address byte and with a dummy byte in
  turn (`spinand_id_detect()`) and matches the Winbond, Macronix,
  GigaDevice, Micron and Toshiba part tables (Winbond's W25N0xJW and
  W35N parts, which need `configure_chip` or octal I/O, are left
  out). `spinand_init_flash()` follows on every die: cache the
  configuration register, leave OTP mode, the vendor init (Winbond
  buffer-read mode, Micron continuous read off), clear QE (only 1-1-1
  operations run) and unlock all blocks. Pages are read with PAGE
  READ, a 400 ms status poll and Fast Read from Cache (3-byte
  columns for GigaDevice "F" parts) and written with Program Load
  (Random Program Load for any further chunk the controller splits
  off) and Program Execute, whole page plus OOB, with the on-die ECC
  switched per request and off for raw access. The ECC verdict is
  decoded by the part's hook (generic, Winbond/Toshiba feature
  `0x30`, Macronix and GigaDevice `READ ECCSR`, GigaDevice STATUS2
  and three-bit fields, Micron's three-bit field) into corrected,
  max-bitflip and failed counts; the bitflip threshold is 3/4 of the
  strength. Plane bits in the column (where the part asks), the
  W25M and Micron die selects, the part's OOB layout for
  `MTD_OPS_AUTO_OOB`, the two-byte bad-block marker, the lazily
  filled in-memory table of `nanddev_bbt`, `nanddev_mtd_erase()`
  stopping at bad, reserved or failing blocks and a raw zero-marker
  `markbad` are as in Linux. A controller driver calls
  `spinand::new_device()` with a `SpiMem` and registers the result.
  OTP pages follow `otp.c`: the Micron MT29F2G01ABAGD's two factory
  and twelve user pages (each a page and its OOB) are read and
  programmed raw with the configuration register's OTP bit set, a
  range past the area is refused whole, and the user area is locked
  by a Program Execute in the vendor's lock state and reads as all
  zeros there once locked. Linux tests each step of
  `mt29f2g01abagd_otp_lock()` the wrong way round and so never
  issues the program; narf issues it.
  Continuous read, read retry, the randomizer, quad/dual/octal
  I/O, the other vendors' tables and an on-flash BBT are not ported.
- **UBI** (`mtd::ubi`): `attach_mtd_dev()` scans every PEB's EC and
  VID headers (`attach.c`), picks the newer copy of each LEB by
  sequence number and data CRC so an atomic change cut short by a
  power loss keeps the old data, formats empty or corrupted PEBs,
  reads the two-copy volume table from the layout volume (`vtbl.c`)
  and builds the LEB-to-PEB tables (`eba.c`) and the wear-leveling
  trees with the protection queue (`wl.c`). Writes go to PEBs picked
  by erase counter; a failed program is moved to a fresh PEB, PEBs
  with bitflips are scrubbed, a PEB whose erase fails is marked bad
  and replaced from the bad-block reserve (20 per 1024 by default),
  and a used PEB worn less than a free one by the WL threshold has
  its data moved. Volumes are created, removed, re-sized and renamed
  as `vmt.c` and the `UBI_IOCMKVOL` / `UBI_IOCRMVOL` /
  `UBI_IOCRSVOL` / `UBI_IOCRNVOL` checks do; static volumes are
  written with the update-marker flow of `upd.c` and CRC-checked on
  first open; the in-kernel API of `kapi.c` (`ubi_open_volume()`
  modes, `ubi_leb_read/write/change/erase/map/unmap`,
  `ubi_is_mapped`) is `UbiDevice` and `UbiVolumeDesc`. Unlike Linux
  there is no background thread: queued erases and moves run at the
  end of the call that queued them, under a per-device lock. Fastmap,
  the `/dev/ubiN` character devices, sysfs, debugfs, gluebi,
  `ubiblock`, volume notifiers and the `ubi.mtd=` parameter are not
  ported, so nothing attaches UBI at boot yet.
- **JFFS2 on MTD** (`drivers/fs/jffs2`): `mount -t jffs2` over an
  MTD device (`mtd:<name>`, `mtdN`, `/dev/mtdN`, `/dev/mtdblockN`), a
  port of Linux `fs/jffs2`. A mount scans every erase block and builds
  the inodes in memory; images from Linux and `mkfs.jffs2` mount as
  they are. Read-write on NOR, RAM and other devices that program at
  any offset, with `jffs2_reserve_space()`'s reserves and garbage
  collection on demand; NAND mounts read-only. See
  `drivers/fs/jffs2/specification/spec.md`.
- **UBIFS on UBI** (`drivers/fs/ubifs`): `mount -t ubifs -o ro` over a
  UBI volume (`ubiX_Y`, `ubiY`, `ubiX:NAME`, `ubi:NAME`, with `!` for
  `:` and an optional `/dev/` prefix), a read-only port of Linux
  `fs/ubifs`. A mount reads the superblock and master node (recovering
  a torn master write), loads the whole index, replays the journal and,
  after an unclean unmount, drops the torn tail of the last buds,
  deletes unlinked orphans and fixes file sizes in memory, as Linux does
  on a read-only mount. LZO, zlib and zstd data; authenticated and
  encrypted images are refused. A read-write mount is `EROFS`. See
  `drivers/fs/ubifs/specification/spec.md`.
- **AHCI** (`ahci`): binds `8086:2922` / `8086:3a22` by ID and every
  `01:06:01` controller by class (Linux's generic `ahci_pci_tbl` entry; e.g.
  AMD 600-series `1022:43f6`, which Linux drives as `board_ahci` with no
  quirks). HBA bring-up `hba_global_init(&impl AhciRegs) -> Result<HbaConfig,
  AhciError>` mirrors Linux `ahci_save_initial_config` + `ahci_reset_controller`
  (AE with 5 retries, CAP / CAP2 / PI / port-capability save, GHC.HR with a 1 s
  bound, restore) plus the AHCI §10.6.3 BIOS/OS handoff (`BiosHandoff`);
  `effective_port_map(cap, vs, pi)` is Linux's PI cross-check / fabrication.
  Each implemented port is deinitialised, given a FIS receive area, spun up,
  COMRESET (`sata_link_debounce`, `SATA_DEB_TIMING_NORMAL`) and waited on for
  BSY (10 s) before its signature is classified. `Ahci::{cap2, handoff,
  block_port, capacity}`; `identify_n_sectors`. Every probed controller
  installs in the controller registry (deduplicated by bus address) and
  every ATA-disk port is IDENTIFYed and published as its own `sata<n>`
  block device with a `DiskIdentity` (transport `ata`, the udev path
  `<pci address>-ata-<port>`, ports from 1, empty without a PCI address, model /
  serial / firmware) and a partition scan (`sata<n>p<m>`) (#931).
  The name + identity mapping is the pure `plan_publication` helper
  (names dense `sata<n>` from the boot-global counter run); the
  model-level smoke asserts its density, identity, and agreement for
  multi-port and multi-HBA inputs (#980).
  `AhciBlockSync` is per-disk (controller + port); its transfers chunk
  at the per-controller 128 KiB DMA transfer buffer, so the block
  surface takes any request size the registry contract allows (#930).
  Its block is the disk's logical sector (`DiskInfo::sector_bytes`,
  `identify_sector_bytes`: IDENTIFY words 106, 117 and 118), 512 bytes to
  64 KiB, which every LBA, count and range counts; a disk with sectors of
  another size has a capacity of zero.
  IDENTIFY features (`AtaFeatures` via `identify_ata_features`) drive
  real FLUSH CACHE / FLUSH CACHE EXT, WRITE DMA FUA EXT (write + flush
  emulation where unsupported), and DATA SET MANAGEMENT TRIM, with the
  block adapter advertising Discard only for TRIM-capable disks (#841).
  The driver registers `ahci` with the `power` device_pm fan-out:
  suspend flushes + idles every published disk (failure aborts the
  suspend) and turns the HBA's interrupts off for D3; resume writes the
  registers that only firmware programs (CAP, CAP2, PI, the port capability
  bits) back from bring-up, re-runs the HBA init sequence and revalidates each
  disk's capacity + sector size + model + serial (`disk_identity_matches`) before
  serving I/O again; a mismatch keeps the controller suspended
  rather than serving a stranger's disk under the old name (#932, #981). Only the
  first installed HBA owns an IRQ (the ISR is a single-controller
  design); later HBAs poll. An HBA without CAP.S64A gets its DMA
  buffers below 4 GiB via the masked allocator. New
  `AhciError::AhciEnableFailed`.
  Every ATA disk and every ATAPI drive is also a SCSI logical unit
  (`narf_block::scsi_device`), for `/dev/sg*` and `SG_IO`: an ATA disk through
  `core::satl`, which is libata's SCSI translation (INQUIRY with its pages, MODE
  SENSE/SELECT, READ/WRITE/VERIFY, SYNCHRONIZE CACHE, START STOP UNIT, ATA
  PASS-THROUGH 12 and 16), an ATAPI drive by PACKET. Their commands take the port as the
  block layer's do, in turn. A command moves 128 KiB at most. Not translated: zoned disks, command duration
  limits, NCQ, SECURITY PROTOCOL IN/OUT; WRITE SAME is refused to `SG_IO`, as
  in Linux.
- **SDHCI** (`sdhci`): full controller bring-up — software reset,
  power on at 3.3 V, supply 400 kHz init clock, run the SD
  identification sequence (CMD0 / CMD8 / ACMD41 / CMD2 / CMD3 / CMD7
  / CMD16), then negotiate the data path (#837): raise the SD clock
  to the 25 MHz default-speed maximum from the Capabilities base
  clock, widen the bus to 4-bit (ACMD51 SCR probe + ACMD6
  SET_BUS_WIDTH + Host Control), and serve multi-block CMD18 / CMD25
  transfers with Auto-CMD12 — SDMA / ADMA2 through a host-owned
  coherent bounce buffer when the Capabilities admit it (ADMA
  preferred, SDMA boundary restart at 512 KiB, PIO fallback on DMA
  error), PIO multi-block otherwise. Single-block PIO `read_block` /
  `write_block` on top of CMD17 / CMD24 remains for 1-block callers;
  error reporting via NIS_ERROR + EIS (+ ADMA Error Status).
  UHS-I (#838, stacked on #837): after the bus-width step, ACMD41
  S18R + CMD11 1.8 V signalling switch (HOST_CONTROL2 VDD_180, DAT
  checks, 5 ms / 1 ms Linux settles), CMD6 switch-function query
  then mode switch (SDR12 / SDR25 / SDR50 / SDR104 / DDR50, picked
  by card support + Capabilities_1 + base clock, SDR104 > DDR50 >
  SDR50 > SDR25), CMD19 tuning (40-iteration / 150 ms budget) for
  SDR50/SDR104 with SDR25 fallback on failure, DDR50 tuning failure
  non-fatal; a failed switch power-cycles the card and re-identifies
  at 3.3 V without UHS. Fixture-validated end to end (S18A, switch
  status, tuning engine, DAT levels, power-cycle recovery).
  An SD probe that times out on CMD55 falls through to the eMMC
  sequence instead of failing the probe (an eMMC card ignores
  APP_CMD) — see the eMMC bullet. Identified cards are published as
  `sdhci0` with a partition scan (`sdhci0p<m>`) (#834). An empty slot at probe installs the
  controller with no card known instead of failing probe, and a
  Stage::Late poll task reconciles the Present State card level
  with the known card: identify-on-insert, teardown-on-remove
  (parent + partitions withdrawn, CMD/DAT lines reset) (#836). The
  Card Insertion / Removal status bits (§2.2.18) are acknowledged
  but the Present State level is authoritative. Register access runs through an
  `SdhciTransport` seam (BAR0 MMIO in production), so the
  identify → negotiate → publish conversation is fixture-modelled
  end to end, including a modelled DMA engine that walks the
  driver's real ADMA table / SDMA address. The driver registers
  `sdhci` with the `power` device_pm fan-out: suspend refuses new
  I/O, drains the controller and cuts the SD clock + card power (a
  busy DAT line aborts the suspend), resume re-runs the bring-up
  hardware sequence and re-identifies the card, revalidating CID +
  capacity + CCS before serving I/O again; a mismatch keeps the
  controller suspended, and a card removed while suspended
  unpublishes `sdhci0` instead of leaving a phantom. After 5 s idle
  the monitor gates the card clock + power; the next block I/O
  ungates synchronously (#839). An eMMC runs its own sequence there
  (`mmc_init_card`) and must come back with the same CID + capacity.
  `sdhci::acpi` takes the hosts in the ACPI tables of Intel chips
  (`sdhci-acpi.c`), found by `narf_power::sdhci_acpi`: polled PIO, 3.3 V
  only. Their own power goes in a system sleep and while the monitor
  gates the card (`pm::HostPower`). The driver has one controller: the
  eMMC host comes first, and every other host is left off. Not done:
  the `_DSM` of the voltage switch (`intel_dsm`) and a card detection by
  GPIO (`mmc_gpiod_request_cd`).
- **RTSX** (`rtsx`): Realtek PCIe SD card reader — probe, card
  identify (real CID/CSD decoded via `sd_proto`), single-block
  CMD17 / CMD24 block I/O over the ping-pong buffer. Cards are
  published as `mmcblk0` with real CID sysfs identity and a
  partition scan (`mmcblk0p<m>`); card removal withdraws the
  partitions together with the parent (#834).
  The driver registers `rtsx` with the `power` device_pm fan-out:
  suspend powers the slot down (clock + card power off, SSC down,
  BIER 0), resume re-inits the chip and re-identifies the card,
  revalidating CID + capacity + capacity class before serving I/O
  again; a mismatch keeps the controller suspended, and a card
  removed while suspended unregisters `mmcblk0` (the poll task
  registers whatever is inserted next). After 5 s idle the poll
  task gates a `Ready` slot; the next block I/O ungates
  synchronously. An empty slot is never gated, so insertions keep
  being detected (#839).
- **eMMC** (`emmc` decoder + `sdhci::emmc` driver): clean-room
  JEDEC JESD84-B51 EXT_CSD register decoder. Parses revision,
  CARD_TYPE flags (HS_26 / HS_52 / HS200 / HS400 with 1V8 + 1V2
  variants), bus width, HS_TIMING, PARTITION_CONFIG (active boot
  partition + currently accessed partition), BOOT/RPMB partition
  sizes (mult × 128 KiB), GP partition sizes (§7.4.89 formula),
  user-area capacity from SEC_COUNT, PRE_EOL_INFO + per-area life-
  time estimation. Builder for the SWITCH (CMD6) argument used to
  rewrite individual EXT_CSD bytes (Access=Write Byte). The driver
  identifies an eMMC card on the SDHCI host (CMD0 / CMD1 polled to
  OCR-ready / CMD2 / CMD3 / CMD9 / CMD7 / CMD8 SEND_EXT_CSD, with
  the CSD capacity fallback when SEC_COUNT is 0), pins
  PARTITION_CONFIG to the user area with a CMD6 + CMD13-verified
  SWITCH, and publishes the user area as `emmc0` with a partition
  scan (`emmc0p<m>`), the boot partitions as `emmc0boot0` /
  `emmc0boot1`, and each configured general-purpose partition as
  `emmc0gp<m>`; every I/O through a hardware partition switches the
  card to that partition first (cached, verified by CMD13). RPMB is
  decoded and sized but not published as a plain block device: it
  admits only authenticated frames (§6.6.22), implemented in
  `sdhci::rpmb` as single-frame (256 B) operations — key program,
  authenticated counter read, authenticated data read/write with
  HMAC-SHA-256 and a fresh nonce per read, result readback with
  the counter+1 check — over CMD23 + CMD18/CMD25; the key is
  supplied per operation and never stored. (#827, #1622)
- **SD protocol decoders** (`sd_proto`): pure parsers for R1, R6, R7
  responses; CID register (manufacturer + OEM + product name + serial
  + MDT); CSD register (both v1.0 and v2.0 capacity formulas + read /
  write block lengths); SCR register (SD_SPEC + SD_BUS_WIDTHS, the
  4-bit precondition for ACMD6). Driver-agnostic; covered by deterministic
  smoke tests independent of MMIO.

### Out of scope (deferred)
- ata_piix: the 82450NX host-bridge errata, 4 KiB-sector PIO blocks
  (`READ MULTIPLE`), hot-plug of SATA drives.
- SCSI disk layer: LUNs other than 0, peripheral types other than
  disks and CD-ROMs, CD writing, tray control and audio, protection information (T10 PI), persistent
  reservations, zoned devices. `megaraid`,
  `mpt3sas`, `smartpqi`, `virtio-scsi` and `usb-storage` keep their own
  SCSI paths.
- 3.3 V High-Speed 50 MHz switch (the follow-on to the UHS-I work
  in #838); CMD6 driver-strength / current-limit selection (cards
  stay at default strength); re-tuning (Capabilities retuning modes
  / timer not wired — tuning runs once at bring-up); HS200 / HS400
  for eMMC (needs the eMMC driver, #827).
- eMMC EXT_CSD (JEDEC JESD84-B51) — landed when an eMMC fabric is
  exercised end-to-end.
- RPMB multi-frame transfers (512 B / 8 KB, §6.6.22.4.3) and the
  authenticated device-configuration accesses (0x0006/0x0007,
  §6.6.22.4.5/§6.6.22.4.6) — the single-frame protocol is landed;
  these are extensions, not the protocol itself.
- MTD: OTP areas on SPI NAND, `BLKPG` partition editing
  on `/dev/mtdN`,
  SPI NOR and SPI NAND beyond the 1-1-1 protocol, SPI NOR beyond
  uniform erase, raw NAND beyond 8-bit large-page single-target chips
  with Hamming or no ECC, software BCH ECC, the on-flash BBT,
  SLC-on-MLC emulation, UBI fastmap, character devices and
  `ubiblock`, UBIFS writes, other partition parsers (RedBoot, AFS, TRX,
  ...)
  and Devicetree NVMEM cells on MTD providers. Each comes as its own
  change.


## 3. Public interface — requester-scoped DMA

AHCI retains a `DmaDevice` per HBA for link initialization, persistent
command/transfer buffers, IDENTIFY, flush, trim and later SCSI requests.
Register-model helpers `identify_device_for`, `flush_cache_for` and
`dsm_trim_for` take `&DmaDevice`; legacy helpers are direct-DMA fixtures.
`DmaStage::phys` is the device address (an IOVA under translation), despite
its historical name. CPU access resolves a checked range of the HBA's owned
buffers and never converts an IOVA to `PhysAddr`.

SDHCI `DmaEngine::new_for(&dma, mode, constraint)` and
`Sdhci::bring_up_transport_for(dma, io, broken_cd, constraint)` preserve
requester context through lazy allocation and reinitialization. A translated
address is already a device address and must not be translated again through
a physical `dma-ranges` window. Missing DMA metadata permits PIO; it never
permits unscoped DMA. RTSX command buffers and Fusion-MPT's 1078 masked
allocation also use their probed requester contexts.

GS201 UFS (`ufs`, panther #5687) is the requester-scoped extreme:
DMA is fail-closed until the Samsung SysMMU lane (#5680) attaches a
domain — the bootloader-left-open S2MPU state authorizes no DMA in
either direction — and write-class DMA additionally requires the
partition policy's authorization (never-write list, `userdata`
read-only guard, single designated sacrificial rootfs, raw-LBA
confinement). Inline crypto is carried as opaque CCI grants issued
only after SysMMU attach; the driver holds no key material. A
transfer-queue slot whose read-back descriptor was tampered with, or
whose transfer timed out, is quarantined — not completed late, not
reused — until an explicit operator reset after controller reset /
confirmed quiescence; timeout frees nothing.
