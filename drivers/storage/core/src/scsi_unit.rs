// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/scsi_scan.c (scsi_add_lun),
// drivers/scsi/scsi_ioctl.c (sg_io), v6.8.
// Linux kernel credits: see LICENSES.md.

//! Logical units of any [`ScsiHost`] in the SCSI device registry.
//!
//! `/dev/sg*` and the `SG_IO` ioctls send commands of their own to what is
//! registered there. For a disk or CD-ROM drive they share the unit with
//! [`ScsiDisk`], which has to hear what their unit attentions say. A unit of
//! any other type, such as a tape drive, is reached only this way.

use alloc::sync::Arc;

use narf_block::scsi_device::{
    self, host_status, ResetScope, ScsiData, ScsiDevice, ScsiInfo, ScsiTransport,
};
use narf_lib::id::DomainId;

use crate::scsi_cmd::{DataDir, HostStatus, ScsiCmd, ScsiResult};
use crate::scsi_disk::{Attachment, Inquiry, ScsiDisk, ScsiHost};
use narf_lib::tcb_arena::TcbArc;

/// Most bytes one command moves: its buffer is contiguous.
const MAX_TRANSFER: u32 = 512 * 1024;
const PAGE: u32 = 4096;
/// Limit of a command whose sender names none.
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// The way to one logical unit.
struct Unit {
    host: Arc<dyn ScsiHost>,
    target: u32,
    lun: u8,
    disk: Option<Arc<ScsiDisk>>,
}

fn max_transfer(host: &dyn ScsiHost) -> u32 {
    host.limits().max_transfer_bytes.min(MAX_TRANSFER)
}

/// What a finished command that asked for `len` bytes looks like to whoever
/// reads sense data for themselves.
fn result(r: &ScsiResult, len: usize) -> scsi_device::ScsiResult {
    let host = match r.host {
        HostStatus::Ok => {
            return scsi_device::ScsiResult::device(r.status, r.resid, r.raw_sense.as_slice())
        }
        HostStatus::NoConnect => host_status::DID_NO_CONNECT,
        HostStatus::Reset => host_status::DID_RESET,
        // A suspended adapter: the unit is there, only not to be had now.
        HostStatus::BusBusy | HostStatus::Offline => host_status::DID_BUS_BUSY,
        HostStatus::TimedOut => host_status::DID_TIME_OUT,
        HostStatus::Error => host_status::DID_ERROR,
    };
    scsi_device::ScsiResult::host(host, len as u32)
}

impl ScsiTransport for Unit {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, timeout_ms: u32) -> scsi_device::ScsiResult {
        let len = data.len();
        let refused = scsi_device::ScsiResult::host(host_status::DID_ERROR, len as u32);
        // `shost->max_cmd_len`.
        if cdb.is_empty() || cdb.len() > 16 || len > max_transfer(&*self.host) as usize {
            return refused;
        }
        let timeout_ms = match timeout_ms {
            0 => DEFAULT_TIMEOUT_MS,
            ms => u64::from(ms),
        };
        let mut c = ScsiCmd::new(self.target, self.lun, cdb, timeout_ms);
        let mut buf = None;
        if len != 0 {
            let Ok(b) = narf_io::dma_alloc_coherent(self.host.dma(), len, DomainId::DRIVER_1)
            else {
                return refused;
            };
            let b = Arc::new(b);
            let dir = match &data {
                ScsiData::Out(from) => {
                    // SAFETY: a fresh buffer of at least `len` bytes, ours
                    // alone until the command goes out.
                    unsafe {
                        core::ptr::copy_nonoverlapping(from.as_ptr(), b.cpu_mut_ptr::<u8>(), len);
                    }
                    DataDir::Out
                }
                _ => DataDir::In,
            };
            c = c.with_buffer(dir, &b, len);
            buf = Some(b);
        }
        let r = match &self.disk {
            Some(disk) => disk.pass_through(&c),
            None => self.host.execute_long(&c),
        };
        if let (HostStatus::Ok, ScsiData::In(to), Some(b)) = (r.host, data, &buf) {
            let got = len - (r.resid as usize).min(len);
            // SAFETY: the command is over, so the device is done with the
            // buffer; `got` is within both.
            unsafe {
                core::ptr::copy_nonoverlapping(b.cpu_ptr::<u8>(), to.as_mut_ptr(), got);
            }
        }
        result(&r, len)
    }

    fn max_transfer(&self) -> u32 {
        max_transfer(&*self.host)
    }

    fn reset(&self, scope: ResetScope) -> bool {
        self.host.reset(self.target, scope)
    }
}

/// How the registry and sysfs describe the unit at `target`:`lun`.
pub(crate) fn info(
    host: &dyn ScsiHost,
    at: &Attachment,
    target: u32,
    lun: u8,
    inquiry: &Inquiry,
) -> ScsiInfo {
    let depth = host.limits().queue_depth.min(u32::from(u16::MAX)) as u16;
    let (channel, id) = host.address(target);
    let mut info = ScsiInfo {
        host_no: at.host_no,
        channel,
        id,
        lun: lun.into(),
        host_name: at.host_name,
        proc_name: at.proc_name,
        emulated: at.emulated,
        unique_id: at.unique_id,
        bus_name: at.bus_name(),
        cmd_per_lun: depth,
        queue_depth: depth,
        sg_tablesize: (max_transfer(host) / PAGE) as u16,
        sysfs_parent: at.sysfs_parent.clone(),
        ..Default::default()
    };
    info.set_inquiry(inquiry);
    info
}

/// Register the unit `disk` is, under the name it has as a block device.
pub(crate) fn add_disk(disk: &Arc<ScsiDisk>, info: ScsiInfo) -> TcbArc<ScsiDevice> {
    let unit = Unit {
        host: Arc::clone(disk.host()),
        target: disk.target(),
        lun: disk.lun(),
        disk: Some(Arc::clone(disk)),
    };
    scsi_device::add(info, Arc::new(unit))
}

/// Register a unit that has no driver of its own. Take it away with
/// [`scsi_device::remove`].
pub fn publish_other(
    host: Arc<dyn ScsiHost>,
    target: u32,
    lun: u8,
    inquiry: &Inquiry,
    at: &Attachment,
) -> TcbArc<ScsiDevice> {
    let info = info(&*host, at, target, lun, inquiry);
    let unit = Unit {
        host,
        target,
        lun,
        disk: None,
    };
    scsi_device::add(info, Arc::new(unit))
}
