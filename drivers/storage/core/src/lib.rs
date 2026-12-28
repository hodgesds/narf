// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared helpers for NARF storage drivers.
//!
//! The leaf modules the storage drivers and smokes share: SD/MMC protocol
//! (`sd_proto`), eMMC (`emmc`), RPMB authenticated frames (`rpmb`), UFS
//! (`ufs`, `ufshci_driver`), the request gate (`req_gate`), ATA IDENTIFY
//! data (`ata_id`), ATA disks and ATAPI drives as SCSI devices (`satl`), and SCSI
//! disks and CD-ROM drives over any host adapter (`scsi_cmd`, `scsi_disk`,
//! `scsi_unit`). Per-driver crates depend on this; the `narf-drivers-storage`
//! facade re-exports it. Mirrors
//! `narf-drivers-net-core`.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
extern crate alloc;
pub mod ata_id;
pub mod emmc;
pub mod req_gate;
pub mod rpmb;
pub mod satl;
pub mod scsi_cmd;
pub mod scsi_disk;
pub mod scsi_scan;
pub mod scsi_unit;
pub mod sd_proto;
pub mod ufs;
pub mod ufs_command_upiu;
pub mod ufs_doorbell;
pub mod ufs_lun;
pub mod ufshci_driver;
pub mod ufshci_host;
