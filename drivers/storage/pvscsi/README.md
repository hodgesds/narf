# drivers/storage/pvscsi — VMware PVSCSI

Paravirtual SCSI adapter (15ad:07c0) of VMware ESX, Workstation and Fusion,
also emulated by QEMU (`-device pvscsi`). Derived from Linux v6.8
`drivers/scsi/vmw_pvscsi.{c,h}` (GPL-2.0-only).

- `src/ring.rs` — register offsets, command descriptors, and the encodings of
  the request, completion, SG and message rings.
- `src/adapter.rs` — the adapter: one command slot per request-ring entry,
  the interrupt handler, error recovery, hot-plug and power management.
- `src/pci.rs` — PCI probe: BAR, DMA mask, and an MSI-X, MSI or INTx vector.
- `src/tests.rs` — layout smokes, a software device model for the paths QEMU's
  device never takes (timeouts, ignored aborts, a full ring), and live I/O.

Disks are found on LUN 0 of each target and published by the shared SCSI disk
layer (`narf_drivers_storage_core::scsi_disk`) as `scsi<N>`, with partitions as
`scsi<N>p<M>`. Requests are queued up to the ring size (256 or 1024 commands,
of which four are kept for synchronous callers) with up to 128 segments each.

A command that overruns its deadline is aborted; if the abort does not end it,
the driver resets the device, then the bus, then the adapter. Suspend and
shutdown drain in-flight commands and every disk's write cache first; suspend is
refused if a cache cannot be drained, and shutdown ends commands that take too
long, for the sake of the caches.

Built in only (`[drivers.storage] pvscsi = "y" | "n"`): there is no `.ko`.
CD-ROM drives are published as `sr<N>`; other peripheral types (tape,
changers) are to be had by `/dev/sg*` only, like the disks and drives
themselves.

Live test, with scratch images:

```
NARF_QEMU_EXTRA="-device pvscsi,id=pv0 \
  -drive if=none,id=sd0,file=scsi0.img,format=raw,discard=unmap \
  -device scsi-hd,bus=pv0.0,scsi-id=0,drive=sd0" \
cargo narf test test --kernel-tests-only --subsystem drivers/storage/pvscsi
```

- Spec: [`../specification/spec.md`](../specification/spec.md)
