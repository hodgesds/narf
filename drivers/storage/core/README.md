# drivers/storage/core — Shared storage-driver helpers

`narf-drivers-storage-core` holds the leaf modules the storage drivers
and their smokes share, so no driver re-implements protocol decoding or
request gating. It is a library crate, not a driver: it binds no PCI
device itself, and per-driver crates depend on it (the
`narf-drivers-storage` facade re-exports it).

- `src/sd_proto.rs` — pure, MMIO-free decoders for SD responses and
  registers: R1/R1b status, R6, R7, CID, and CSD (v1.0 and v2.0 capacity
  formulas), from the SD Physical Layer Simplified Specification.
- `src/emmc.rs` — eMMC EXT_CSD register decoder from JEDEC JESD84-B51
  (card revision, bus width, partition and boot/RPMB sizes, user
  capacity, lifetime/health estimates).
- `src/ufs.rs` — UFSHCI 3.0 register layout plus UTP transfer-descriptor
  and UPIU codecs (JESD223D/JESD220D), the bytes-on-the-wire layer.
- `src/ufshci_driver.rs` — the UFSHCI host driver (#938): probe/platform
  glue (clocks + LVDS PHY seam), UTRL/UTMRL DMA submission, SCSI-command
  UPIU data path, and LUN enumeration to block registration with
  partition scan, fixture-validated against a UFSHCI register model.
  The companion `ufs_command_upiu` / `ufs_doorbell` / `ufs_lun` /
  `ufshci_host` modules hold the builder, allocator, publication
  decision and host state machine it composes.
- `src/req_gate.rs` — per-device request gate (`ReqGate`): mutual
  exclusion for a synchronous transfer spins on a per-device
  `AtomicBool` without masking interrupts, instead of holding the
  driver's global spinlock across the whole device round-trip.
- `src/ata_id.rs` — decoders for IDENTIFY DEVICE data (size, model, features,
  topology, cache and TRIM support) and the payloads and command choices that
  follow from it; shared by `ahci` and `ata_piix`.
- `src/scsi_cmd.rs` — SCSI commands as a host sees them (`ScsiCmd`,
  `ScsiResult`), CDB builders, parsers for the capacity, mode, VPD and sense
  data a disk returns, and the retry decision for each outcome. Derived from
  Linux `drivers/scsi/{scsi_lib,scsi_error,sd}.c`.
- `src/scsi_disk.rs` — the disk on top of a SCSI host: a host driver
  implements `ScsiHost` (queue a command, or run it synchronously) and gets
  capacity and cache discovery, retries, scatter-gather and bounce handling,
  flush, FUA, discard, and block-device publication. CD-ROM drives are
  published read-only as `sr<N>`; one task polls them all for media changes.
  Handles and partitions belong to one medium: after a swap the old ones
  fail and the registry has new ones.
- `src/scsi_unit.rs` — the units of such a host as SCSI devices for `/dev/sg*`
  and `SG_IO` (`narf_block::scsi_device`).
- `src/satl.rs` — libata's SCSI translation, which makes ATA disks SCSI devices
  too; shared by `ahci` and `ata_piix`.

- Spec: [`../specification/spec.md`](../specification/spec.md)
