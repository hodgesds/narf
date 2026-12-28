// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/sg.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! `/dev/sg*` through the syscall boundary, as sg3_utils use it: open with
//! `O_EXCL`, `SG_IO`, and write(2), ppoll(2) and read(2) of a request whose
//! header points to the command, the data and the sense buffer.
use crate::abi_test_support::*;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_block::scsi_device::{self, ScsiData, ScsiDevice, ScsiInfo, ScsiResult, ScsiTransport};
use narf_filesystem::scsi_ioctl::{SgIoHdr, INTERFACE_ID, SG_IO, SG_IO_HDR_LEN};
use narf_lib::tcb_arena::TcbArc;

const EFAULT: i64 = -14;
const EAGAIN: i64 = -11;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const ENOTTY: i64 = -25;

const POLLIN: u16 = 0x001;
const POLLOUT: u16 = 0x004;

const O_EXCL: u32 = 0o200;

/// READ(10) reads bytes of 0x5a; anything else is an ILLEGAL REQUEST.
struct Unit;

impl ScsiTransport for Unit {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, _timeout_ms: u32) -> ScsiResult {
        match (cdb[0], data) {
            (0x28, ScsiData::In(to)) => {
                to.fill(0x5a);
                ScsiResult::good(0)
            }
            _ => ScsiResult::check(false, 5, 0x20, 0),
        }
    }

    fn max_transfer(&self) -> u32 {
        65536
    }
}

struct Fixture {
    device: TcbArc<ScsiDevice>,
    path: Vec<u8>,
}

impl Fixture {
    fn new() -> Result<Self, &'static str> {
        narf_filesystem::scsi_generic::populate_scsi_generic_class();
        let before = narf_filesystem::scsi_generic::names();
        let device = scsi_device::add(
            ScsiInfo {
                host_no: scsi_device::alloc_host_numbers(1),
                sysfs_parent: String::from("pcifffd:00/fffd:00:02.0"),
                ..Default::default()
            },
            Arc::new(Unit),
        );
        let new = narf_filesystem::scsi_generic::names()
            .into_iter()
            .find(|n| !before.contains(n));
        let Some(name) = new else {
            scsi_device::remove(&device);
            return Err("no /dev/sg* for a SCSI device");
        };
        let path = alloc::format!("/dev/{name}\0").into_bytes();
        Ok(Self { device, path })
    }

    fn open(&self, flags: u32) -> Option<i64> {
        call_open(self.path.as_ptr() as u64, flags.into())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        scsi_device::remove(&self.device);
    }
}

fn close(fd: u32) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn read(fd: u32, buf: &mut [u8]) -> Option<i64> {
    call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    )
}

fn write(fd: u32, buf: &[u8]) -> Option<i64> {
    call(
        Syscall::Write.raw(),
        a2(fd as u64, buf.as_ptr() as u64, buf.len() as u64),
    )
}

fn revents(fd: u32) -> Result<u16, &'static str> {
    let mut pollfd = [0u8; 8];
    pollfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pollfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_ne_bytes());
    let timeout = [0u64; 2];
    match call(
        Syscall::Ppoll.raw(),
        a4(pollfd.as_mut_ptr() as u64, 1, timeout.as_ptr() as u64, 0, 8),
    ) {
        Some(n) if n >= 0 => Ok(u16::from_ne_bytes([pollfd[6], pollfd[7]])),
        _ => Err("ppoll failed"),
    }
}

fn smoke_sg_through_syscalls() -> TestResult {
    const O_RDWR: u32 = crate::fd::O_RDWR;
    const O_NONBLOCK: u32 = crate::fd::O_NONBLOCK;
    with_setup(|| {
        let fixture = Fixture::new()?;
        if fixture.open(O_EXCL) != Some(EPERM) {
            return Err("O_EXCL with O_RDONLY is not EPERM");
        }
        let fd = match fixture.open(O_RDWR | O_EXCL | O_NONBLOCK) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("open(/dev/sg*, O_RDWR | O_EXCL | O_NONBLOCK) failed"),
        };
        let r = (|| {
            if fixture.open(O_RDWR | O_NONBLOCK) != Some(EBUSY) {
                return Err("an open beside O_EXCL is not EBUSY");
            }
            let cdb = [0x28u8, 0, 0, 0, 0, 0, 0, 0, 1, 0];
            let mut data = alloc::vec![0u8; 512];
            let mut sense = [0u8; 32];
            let mut header = SgIoHdr {
                interface_id: INTERFACE_ID,
                dxfer_direction: -3,
                cmd_len: cdb.len() as u8,
                mx_sb_len: sense.len() as u8,
                dxfer_len: data.len() as u32,
                dxferp: data.as_mut_ptr() as u64,
                cmdp: cdb.as_ptr() as u64,
                sbp: sense.as_mut_ptr() as u64,
                timeout: 1_000,
                pack_id: 3,
                ..Default::default()
            };
            let sg_io = |header: &SgIoHdr| {
                let mut raw = header.to_bytes();
                let r = call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, SG_IO.into(), raw.as_mut_ptr() as u64),
                );
                (r, SgIoHdr::parse(&raw))
            };
            let (r, done) = sg_io(&header);
            if r != Some(0) || (done.status, done.info) != (0, 0) || data != [0x5a; 512] {
                return Err("SG_IO of READ(10)");
            }
            header.cmdp = 0x0000_8000_0000_0000;
            if sg_io(&header).0 != Some(EFAULT) {
                return Err("SG_IO with a bad command pointer is not EFAULT");
            }
            header.cmdp = cdb.as_ptr() as u64;

            // The same in two steps.
            data.fill(0);
            let mut raw = header.to_bytes();
            if read(fd, &mut raw) != Some(EAGAIN) || revents(fd)? != POLLOUT {
                return Err("a read without a request is not EAGAIN");
            }
            if write(fd, &raw) != Some(SG_IO_HDR_LEN as i64) {
                return Err("write of a request");
            }
            let end = narf_time::wall::monotonic_ns() + 2_000_000_000;
            while revents(fd)? & POLLIN == 0 {
                if narf_time::wall::monotonic_ns() > end {
                    return Err("the answer does not come");
                }
                narf_scheduler::poll_one_round();
            }
            if read(fd, &mut raw) != Some(SG_IO_HDR_LEN as i64)
                || SgIoHdr::parse(&raw).pack_id != 3
                || data != [0x5a; 512]
            {
                return Err("read of an answer");
            }

            // TEST UNIT READY, which this device does not know.
            let cdb = [0u8; 6];
            header = SgIoHdr {
                dxfer_direction: -1,
                cmd_len: cdb.len() as u8,
                dxfer_len: 0,
                dxferp: 0,
                cmdp: cdb.as_ptr() as u64,
                ..header
            };
            let (r, done) = sg_io(&header);
            if r != Some(0)
                || (done.status, done.driver_status, done.sb_len_wr) != (2, 8, 18)
                || (sense[2], sense[12]) != (5, 0x20)
            {
                return Err("sense data of SG_IO");
            }
            // An ioctl of another kind (`scsi_ioctl` says EINVAL).
            let tcgets = call(Syscall::Ioctl.raw(), a2(fd as u64, 0x5401, 0));
            if !matches!(tcgets, Some(EINVAL | ENOTTY)) {
                return Err("an unknown ioctl");
            }
            Ok(())
        })();
        close(fd);
        let again = fixture.open(O_RDWR | O_NONBLOCK);
        if let Some(fd @ 0..) = again {
            close(fd as u32);
        }
        r?;
        if !matches!(again, Some(0..)) {
            return Err("open after the O_EXCL file is closed");
        }
        // A task with another credential than the opener's, as a set-user-ID
        // program has one, gets nothing done with the descriptor.
        let Some(fd @ 0..) = fixture.open(O_RDWR | O_NONBLOCK) else {
            return Err("a third open");
        };
        drop_to_unprivileged_uid()?;
        let mut raw = [0u8; SG_IO_HDR_LEN];
        let read = read(fd as u32, &mut raw);
        let written = write(fd as u32, &raw);
        close(fd as u32);
        if (read, written) != (Some(EPERM), Some(EPERM)) {
            return Err("read and write with another credential than the opener's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/scsi-generic", smoke_sg_through_syscalls);
