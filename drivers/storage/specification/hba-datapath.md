<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: NARF contributors -->
<!-- Linux kernel credits: see LICENSES.md. -->

# RAID HBA datapath grounding (#3955)

Slice 1 record. Each family crate now carries a `wire` module
compiled into both builds, fixture-tested, encoding only what
the named existing spec grounds. Probe behaviour is unchanged:
all three decline without touching hardware, `"m"` stays a hard
error in `configs.rs`, and vmd `"m"` stays withheld until
autoload-before-root is proven for a boot disk behind VMD.

| Family | Grounded source (named in-tree) | Encoded in slice 1 | Deliberately not encoded |
|---|---|---|---|
| megaraid | Linux `drivers/scsi/megaraid/megaraid_sas.h` | MFI cmd opcodes, FW state mask/READY/OPERATIONAL/FAULT, 64-byte DCMD frame layout, direction flags, `MR_DCMD_CTRL_GET_INFO`, completion sentinel | Inbound queue port / outbound doorbell offsets (legacy MFI vs Fusion MPI2.5 generation choice), LD enumeration |
| mpt3sas | Linux `drivers/scsi/mpt3sas/mpi/mpi2_ioc.h`, `mpi2.h` | IOCFacts admission (reply frame >= 16 dwords, queue maxima), IOCInit queue-plan bounds | Doorbell/IOC-state registers, diagnostic unlock, reply-queue transport, SCSI IO path |
| smartpqi | Linux `drivers/scsi/smartpqi/smartpqi.h`, `smartpqi_init.c` | Queue-create admission (16-byte element-length units, power-of-two elements, DMA addresses), bring-up stage order | SIS mode-transition register sequence, config-table walk, admin IU transport, RAID/AIO IO paths |

Next slice per family, in order: transport bring-up owning
hardware end to end (never reset-and-drop), enumeration
(logical drives / targets / LUNs), block publish through the
module block KABI, then the `[drivers.storage]` `"m"` row.
Validation needs the HBAs; no datapath is claimed before that.
