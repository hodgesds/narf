# drivers/storage/ata_piix — Intel PIIX/ICH IDE

IDE controllers of the Intel PIIX, PIIX4 and ICH chipsets, and the SATA ports
of an ICH5–ICH10 whose firmware chose IDE mode. It is the IDE controller of
QEMU's `pc` machine, VirtualBox and VMware. Derived from Linux v6.8
`drivers/ata/ata_piix.c` and the parts of libata it needs (GPL-2.0-or-later).
x86_64 only.

- `src/chip.rs` — controller generations, SATA port maps, timing registers.
- `src/id.rs` — IDENTIFY data beyond the shared decoders, known-bad devices,
  the policy that slows a failing device down.
- `src/sff.rs` — the taskfile, packet and bus-master protocols of a channel.
- `src/channel.rs` — a channel and its devices: identification, transfer
  modes, commands with retry, recovery.
- `src/disk.rs` — ATA disks as block devices, packet devices as units of a
  SCSI host.
- `src/pci.rs` — probe, interrupts, suspend, resume and shutdown.
- `src/tests.rs` — the pure tables, the channel against software drives that
  can misbehave, and live I/O.

Disks are published as `ata<N>`, CD-ROM drives as `sr<N>` by the shared SCSI
layer (`narf_drivers_storage_core::scsi_disk`), read-only, with media changes
noticed. Drives run the fastest PIO, multiword or Ultra DMA mode that the
drive, the cable and the controller share; a transfer that fails is retried
after a channel reset, and a drive that keeps failing is moved to a slower
mode. A channel carries one command at a time, as the hardware does.

`/dev/sg*` and `SG_IO` reach every device: disks through the shared SCSI
translation (`narf_drivers_storage_core::satl`, with ATA PASS-THROUGH for
`smartctl` and `hdparm`), packet devices as they are.

Not covered: 82450NX bridge errata (`piix_no_dma` on that host bridge),
burning or tray control, media with sectors other than 2048 bytes, and a
`.ko`. `[drivers.storage] ata_piix = "y" | "n"`.

Live test, on the default `q35` machine:

```
NARF_QEMU_EXTRA="-device piix4-ide,id=pi0 \
  -drive if=none,id=ide0,file=ide0.img,format=raw,discard=unmap \
  -device ide-hd,bus=pi0.0,drive=ide0 \
  -drive if=none,id=cd0,file=cd.iso,format=raw,media=cdrom,readonly=on \
  -device ide-cd,bus=pi0.1,drive=cd0" \
cargo narf test test --kernel-tests-only --subsystem drivers/storage/ata_piix
```

- Spec: [`../specification/spec.md`](../specification/spec.md)
