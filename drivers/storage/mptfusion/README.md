# drivers/storage/mptfusion — LSI Fusion-MPT host adapters

SCSI host adapters whose firmware takes whole commands as messages: the
parallel LSI 53C1030 and 53C1035 (Linux `mptspi`), and the serial SAS1064,
SAS1068 and SAS1078 (`mptsas`). VMware's "LSI Logic Parallel" and "LSI Logic
SAS", VirtualBox's SCSI and SAS controllers and QEMU's `mptsas1068` are such
adapters. The Fibre Channel and target-mode members of the family are not
supported.

| File | What |
| ---- | ---- |
| `mpi.rs` | Messages, scatter lists, configuration pages, events |
| `ioc.rs` | Doorbell, resets, firmware download, bring-up |
| `adapter.rs` | Queues, interrupts, the interface to the SCSI layer |
| `recovery.rs` | Task management, resets, suspend, resume, shutdown |
| `config.rs` | Reading and writing configuration pages |
| `spi.rs` | Parallel SCSI: negotiation and domain validation |
| `sas.rs` | SAS: devices that come and go |
| `raid.rs` | Integrated RAID volumes and their members |
| `units.rs` | Scanning, publishing, the monitor task |
| `pci.rs` | PCI probe |
| `tests.rs` | A software controller, and live I/O on QEMU's |

Derived from Linux v6.8 `drivers/message/fusion`; each file names its sources.

Test on QEMU with `-device mptsas1068,id=m0 -drive
file=disk.img,if=none,id=d0,format=raw -device scsi-hd,bus=m0.0,drive=d0`.

- Spec: [`../specification/spec.md`](../specification/spec.md)
