// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/{sg.c,scsi_ioctl.c}, v6.8.
// Linux kernel credits: see LICENSES.md.

//! `/dev/sg*` and the SCSI ioctls of a block device, with a logical unit that
//! keeps its sectors in memory. The errnos and their order are those of
//! `drivers/scsi/sg.c` and `scsi_ioctl.c`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_block::disk_policy::{DiskPolicy, __set_policy_for_test};
use narf_block::partition::PartitionBlockDevice;
use narf_block::scsi_device::{
    self, host_status, ResetScope, ScsiData, ScsiDevice, ScsiInfo, ScsiResult, ScsiTransport,
};
use narf_block::{registry, BlockDeviceSync, BlockIoError};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{
    EAGAIN, EDOM, EFAULT, EINVAL, EIO, EMSGSIZE, ENODEV, ENOSYS, ENOTTY, EPERM, EROFS,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::scsi_ioctl::{SgIoHdr, INTERFACE_ID, SG_IO, SG_IO_HDR_LEN};
use crate::sysfs::{get_root, Kobject};
use crate::{FileOps, FsError, FsInstance, IoctlContext, UserIo, POLL_HUP, POLL_IN, POLL_OUT};

type Outcome = Result<(), &'static str>;

const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_EXCL: u32 = 0o200;
const O_NONBLOCK: u32 = 0o4000;

// ── A logical unit in memory ───────────────────────────────────────────

struct Unit {
    sectors: IrqSafeSpinLock<Vec<u8>>,
    sent: IrqSafeSpinLock<Vec<Vec<u8>>>,
    resets: IrqSafeSpinLock<Vec<ResetScope>>,
}

const MEDIUM_NOT_PRESENT: (u8, u8, u8) = (2, 0x3a, 0);

impl ScsiTransport for Unit {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, _timeout_ms: u32) -> ScsiResult {
        self.sent.lock().push(cdb.to_vec());
        let at = usize::from(cdb.get(5).copied().unwrap_or(0)) * 512;
        let mut sectors = self.sectors.lock();
        match (cdb[0], data) {
            (0x12, ScsiData::In(to)) => {
                let len = to.len().min(36);
                to[..len].fill(b'I');
                ScsiResult::good((to.len() - len) as u32)
            }
            (0x28, ScsiData::In(to)) => {
                to.copy_from_slice(&sectors[at..at + to.len()]);
                ScsiResult::good(0)
            }
            (0x2a, ScsiData::Out(from)) => {
                sectors[at..at + from.len()].copy_from_slice(from);
                ScsiResult::good(0)
            }
            (0x1b | 0x1e, _) => ScsiResult::good(0),
            (0xff, data) => ScsiResult::host(host_status::DID_TIME_OUT, data.len() as u32),
            (_, data) => {
                let (key, asc, ascq) = MEDIUM_NOT_PRESENT;
                let mut r = ScsiResult::check(false, key, asc, ascq);
                r.resid = data.len() as u32;
                r
            }
        }
    }

    fn max_transfer(&self) -> u32 {
        8192
    }

    fn reset(&self, scope: ResetScope) -> bool {
        self.resets.lock().push(scope);
        scope == ResetScope::Bus
    }
}

/// A registered unit, taken away at the end.
struct Rig {
    unit: Arc<Unit>,
    device: Arc<ScsiDevice>,
}

const SYSFS_PARENT: &str = "pcifffd:00/fffd:00:01.0/smoke-hba";

impl Rig {
    fn new(disk: Option<&str>) -> Self {
        crate::scsi_generic::populate_scsi_generic_class();
        __set_policy_for_test(Some(DiskPolicy::All));
        let unit = Arc::new(Unit {
            sectors: IrqSafeSpinLock::new((0..16 * 512).map(|i| (i / 512) as u8).collect()),
            sent: IrqSafeSpinLock::new(Vec::new()),
            resets: IrqSafeSpinLock::new(Vec::new()),
        });
        let info = ScsiInfo {
            host_no: scsi_device::alloc_host_numbers(1),
            channel: 1,
            id: 2,
            lun: 3,
            removable: true,
            version: 5,
            vendor: *b"NARF    ",
            product: *b"SMOKE UNIT      ",
            revision: *b"0001",
            host_name: "smoke-hba",
            proc_name: "smoke_hba",
            unique_id: 77,
            bus_name: String::from("fffd:00:01.0"),
            cmd_per_lun: 4,
            queue_depth: 9,
            sg_tablesize: 2,
            disk: disk.map(String::from),
            sysfs_parent: String::from(SYSFS_PARENT),
            ..Default::default()
        };
        let device = scsi_device::add(info, unit.clone());
        Self { unit, device }
    }

    /// The name of its node, as sysfs says it.
    fn name(&self) -> Option<String> {
        let link = self.sysfs()?.get_symlink("generic")?;
        link.strip_prefix("scsi_generic/").map(String::from)
    }

    fn sysfs(&self) -> Option<Arc<Kobject>> {
        crate::sysfs::block_host::scsi_kobject(self.device.info())
    }

    fn node(&self) -> Result<Arc<dyn FileOps>, &'static str> {
        let name = self.name().ok_or("no `generic` link in sysfs")?;
        lookup(&name).ok_or("no node in /dev")
    }

    fn open(&self, flags: u32, user: &User) -> Result<Arc<dyn FileOps>, &'static str> {
        match self.node()?.open_with(flags, user) {
            Ok(Some(file)) => Ok(file),
            _ => Err("open failed"),
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        scsi_device::remove(&self.device);
        __set_policy_for_test(None);
    }
}

fn lookup(name: &str) -> Option<Arc<dyn FileOps>> {
    crate::devfs::DevFs::new().root().lookup(name)
}

/// A block device of the same name as a unit's disk.
#[derive(Debug)]
struct Disk;

impl BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        1 << 16
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), BlockIoError> {
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), BlockIoError> {
        Ok(())
    }
}

// ── The caller ─────────────────────────────────────────────────────────

fn now<F: Future>(f: F) -> Option<F::Output> {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// A caller with some memory, from [`BASE`] on.
struct User {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    fsuid: u32,
    raw_io: bool,
    writable: bool,
}

const BASE: u64 = 0x20_0000;
/// Where the pieces of a request are, from [`BASE`].
const HDR: usize = 0;
const CDB: usize = 0x100;
const SENSE: usize = 0x200;
const IOV: usize = 0x300;
const DATA: usize = 0x1000;

impl User {
    fn new(raw_io: bool, writable: bool) -> Self {
        Self {
            bytes: IrqSafeSpinLock::new(alloc::vec![0; 0x4000]),
            fsuid: 1000,
            raw_io,
            writable,
        }
    }

    fn put(&self, at: usize, data: &[u8]) {
        self.bytes.lock()[at..at + data.len()].copy_from_slice(data);
    }

    fn get(&self, at: usize, len: usize) -> Vec<u8> {
        self.bytes.lock()[at..at + len].to_vec()
    }

    fn int(&self, at: usize) -> i32 {
        let b = self.get(at, 4);
        i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }

    fn header(&self) -> SgIoHdr {
        let mut raw = [0u8; SG_IO_HDR_LEN];
        raw.copy_from_slice(&self.get(HDR, SG_IO_HDR_LEN));
        SgIoHdr::parse(&raw)
    }

    /// A request for `cdb` with `len` bytes of data at [`DATA`].
    fn request(&self, cdb: &[u8], direction: i32, len: u32) -> SgIoHdr {
        self.put(CDB, cdb);
        SgIoHdr {
            interface_id: INTERFACE_ID,
            dxfer_direction: direction,
            cmd_len: cdb.len() as u8,
            mx_sb_len: 32,
            dxfer_len: len,
            dxferp: BASE + DATA as u64,
            cmdp: BASE + CDB as u64,
            sbp: BASE + SENSE as u64,
            timeout: 1_000,
            ..Default::default()
        }
    }
}

impl IoctlContext for User {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        let at = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let bytes = self.bytes.lock();
        let from = bytes.get(at..).and_then(|b| b.get(..destination.len()));
        destination.copy_from_slice(from.ok_or(FsError::BadAddress)?);
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        let at = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let mut bytes = self.bytes.lock();
        let to = bytes.get_mut(at..).and_then(|b| b.get_mut(..source.len()));
        to.ok_or(FsError::BadAddress)?.copy_from_slice(source);
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        false
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn capable(&self, _cap: u32) -> bool {
        self.raw_io
    }

    fn fsuid(&self) -> Option<u32> {
        Some(self.fsuid)
    }
}

/// An ioctl with its argument at `at`, and an errno told apart from a value.
fn ioctl(file: &Arc<dyn FileOps>, cmd: u32, at: usize, user: &User) -> Result<u64, i64> {
    match now(file.ioctl_user(cmd, BASE + at as u64, user)) {
        Some(Ok(value)) if (value as i64) < 0 => Err(-(value as i64)),
        Some(Ok(value)) => Ok(value),
        Some(Err(FsError::Unsupported)) => Err(ENOTTY),
        _ => Err(0),
    }
}

/// `SG_IO` with `hdr`.
fn sg_io(file: &Arc<dyn FileOps>, hdr: SgIoHdr, user: &User) -> Result<SgIoHdr, i64> {
    user.put(HDR, &hdr.to_bytes());
    ioctl(file, SG_IO, HDR, user).map(|_| user.header())
}

fn user_io(file: &Arc<dyn FileOps>) -> Result<&dyn UserIo, &'static str> {
    file.user_io().ok_or("an open /dev/sg* takes user memory")
}

/// Run what is queued until `file` has something to read.
fn wait_readable(file: &Arc<dyn FileOps>) -> bool {
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    while narf_time::monotonic_ns() < end {
        if file.poll_readiness() & POLL_IN != 0 {
            return true;
        }
        narf_scheduler::poll_one_round();
    }
    false
}

fn verdict(r: Outcome) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

macro_rules! check {
    ($cond:expr, $what:literal) => {
        if !$cond {
            return Err($what);
        }
    };
}

const READ: [u8; 10] = [0x28, 0, 0, 0, 0, 5, 0, 0, 1, 0];
const WRITE: [u8; 10] = [0x2a, 0, 0, 0, 0, 5, 0, 0, 1, 0];
const TO_DEV: i32 = -2;
const FROM_DEV: i32 = -3;
const NONE: i32 = -1;

// ── Tests ──────────────────────────────────────────────────────────────

fn sysfs_and_removal() -> Outcome {
    let rig = Rig::new(None);
    let user = User::new(true, true);
    let name = rig.name().ok_or("no `generic` link in sysfs")?;
    let class = get_root()
        .get_child("class")
        .and_then(|c| c.get_child("scsi_generic"))
        .ok_or("no class")?;
    let unit = rig.device.info().name();
    let host = rig.device.info().host_no;
    let dir = format!("{SYSFS_PARENT}/host{host}/target{host}:1:2/{unit}/scsi_generic/{name}");
    check!(
        class.get_symlink(&name) == Some(format!("../../devices/{dir}")),
        "class link"
    );
    let node = rig
        .sysfs()
        .and_then(|d| d.get_child("scsi_generic"))
        .and_then(|g| g.get_child(&name))
        .ok_or("class device")?;
    check!(
        node.get_symlink("device") == Some(format!("../../../{unit}")),
        "device link"
    );
    let dev = node.attr_show("dev").ok_or("no `dev`")?;
    check!(
        dev == format!("21:{}\n", name.trim_start_matches("sg")),
        "device number"
    );
    check!(
        rig.sysfs().and_then(|d| d.attr_show("type")).as_deref() == Some("0\n"),
        "attributes of the SCSI device"
    );

    let file = rig.open(O_RDWR, &user)?;
    let node = rig.node()?;
    scsi_device::remove(&rig.device);
    check!(rig.sysfs().is_none(), "the SCSI device must leave sysfs");
    check!(
        class.get_symlink(&name).is_none(),
        "and so must the class link"
    );
    check!(lookup(&name).is_none(), "and the node /dev");
    check!(
        matches!(node.open_with(O_RDWR, &user), Err(FsError::NoDevice)),
        "open of a device that is gone"
    );
    check!(file.poll_readiness() & POLL_HUP != 0, "POLLHUP");
    let io = user_io(&file)?;
    check!(io.read_user(BASE, 88, &user) == Err(ENODEV), "read");
    check!(io.write_user(BASE, 88, &user) == Err(ENODEV), "write");
    let hdr = user.request(&READ, FROM_DEV, 512);
    check!(sg_io(&file, hdr, &user) == Err(ENODEV), "SG_IO");
    // The number is not given again before the file is closed.
    let other = Rig::new(None);
    check!(other.name().is_some_and(|n| n != name), "a minor in use");
    drop(file);
    let third = Rig::new(None);
    check!(third.name() == Some(name), "a minor that is free");
    Ok(())
}

fn smoke_sg_sysfs_and_removal() -> TestResult {
    verdict(sysfs_and_removal())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_sysfs_and_removal);

fn open_rules() -> Outcome {
    let rig = Rig::new(None);
    let user = User::new(true, true);
    let node = rig.node()?;
    let open = |flags| node.open_with(flags, &user).map(|_| ());
    check!(
        open(O_RDONLY | O_EXCL) == Err(FsError::OperationNotPermitted),
        "O_EXCL without write access"
    );
    let first = rig.open(O_RDWR, &user)?;
    check!(open(O_RDWR) == Ok(()), "a second open");
    check!(
        open(O_RDWR | O_EXCL) == Err(FsError::WouldBlock),
        "O_EXCL waits for the others"
    );
    check!(
        open(O_RDWR | O_EXCL | O_NONBLOCK) == Err(FsError::Busy),
        "or is EBUSY"
    );
    drop(first);
    let exclusive = rig.open(O_RDWR | O_EXCL, &user)?;
    check!(
        open(O_RDONLY) == Err(FsError::WouldBlock)
            && open(O_RDONLY | O_NONBLOCK) == Err(FsError::Busy),
        "others wait for O_EXCL"
    );
    drop(exclusive);
    check!(open(O_RDONLY) == Ok(()), "until it is closed");
    Ok(())
}

fn smoke_sg_open_rules() -> TestResult {
    verdict(open_rules())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_open_rules);

fn sg_io_on_both() -> Outcome {
    let snapshot = registry::__snapshot_for_test();
    registry::register_block_device("smoke-sgdisk", Arc::new(Disk));
    let result = (|| -> Outcome {
        let rig = Rig::new(Some("smoke-sgdisk"));
        let user = User::new(true, true);
        let block = crate::devfs_block::lookup_block_file("smoke-sgdisk").ok_or("no disk")?;
        for file in [rig.open(O_RDWR, &user)?, block] {
            user.put(DATA, &[0; 4096]);
            let done =
                sg_io(&file, user.request(&READ, FROM_DEV, 512), &user).map_err(|_| "READ(10)")?;
            check!(
                (done.status, done.resid, done.info, done.sb_len_wr) == (0, 0, 0, 0),
                "a good command"
            );
            check!(
                user.get(DATA, 512) == [5; 512] && user.get(DATA + 512, 1) == [0],
                "the data of a read"
            );
            // Only part of the room is filled; the rest stays as it is.
            user.put(DATA, &[0x77; 64]);
            let hdr = user.request(&[0x12, 0, 0, 0, 64, 0], FROM_DEV, 64);
            let done = sg_io(&file, hdr, &user).map_err(|_| "INQUIRY")?;
            check!(
                done.resid == 28 && user.get(DATA, 37)[35..] == [b'I', 0x77],
                "a short transfer"
            );
            // In two pieces, the second longer than what is left.
            let mut iov = [0u8; 32];
            iov[..8].copy_from_slice(&(BASE + 0x2000).to_ne_bytes());
            iov[8..16].copy_from_slice(&100u64.to_ne_bytes());
            iov[16..24].copy_from_slice(&(BASE + 0x3000).to_ne_bytes());
            iov[24..].copy_from_slice(&4096u64.to_ne_bytes());
            user.put(IOV, &iov);
            user.put(0x2000, &[1; 101]);
            user.put(0x3000, &[2; 512]);
            let mut hdr = user.request(&WRITE, TO_DEV, 512);
            (hdr.dxferp, hdr.iovec_count) = (BASE + IOV as u64, 2);
            sg_io(&file, hdr, &user).map_err(|_| "WRITE(10)")?;
            {
                let sectors = rig.unit.sectors.lock();
                let sector = &sectors[5 * 512..6 * 512];
                check!(
                    sector[..100] == [1; 100] && sector[100..] == [2; 412],
                    "data in pieces"
                );
            }
            rig.unit.sectors.lock()[5 * 512..6 * 512].fill(5);
            // A failure, with its sense data.
            let done = sg_io(&file, user.request(&[0; 6], NONE, 0), &user)
                .map_err(|_| "TEST UNIT READY")?;
            check!(
                (done.status, done.masked_status, done.driver_status) == (2, 1, 8)
                    && done.info & 1 == 1,
                "CHECK CONDITION"
            );
            check!(
                done.sb_len_wr >= 18
                    && user.get(SENSE, 13)[2] == 2
                    && user.get(SENSE, 13)[12] == 0x3a,
                "sense data"
            );
            let done = sg_io(&file, user.request(&[0xff; 6], NONE, 0), &user)
                .map_err(|_| "a command that times out")?;
            check!(
                done.host_status == u16::from(host_status::DID_TIME_OUT) && done.info & 1 == 1,
                "host status"
            );
            // Pointers that lead nowhere.
            let mut hdr = user.request(&READ, FROM_DEV, 512);
            hdr.cmdp = 0x10;
            check!(
                sg_io(&file, hdr, &user) == Err(EFAULT),
                "a bad command pointer"
            );
            let mut hdr = user.request(&READ, FROM_DEV, 512);
            hdr.dxferp = 0x10;
            check!(
                sg_io(&file, hdr, &user) == Err(EFAULT),
                "a bad data pointer"
            );
            let hdr = user.request(&READ[..5], FROM_DEV, 512);
            check!(sg_io(&file, hdr, &user) == Err(EMSGSIZE), "a short command");
        }
        // Where the two differ.
        let sg = rig.open(O_RDWR, &user)?;
        let block = crate::devfs_block::lookup_block_file("smoke-sgdisk").ok_or("no disk")?;
        let mut hdr = user.request(&READ, FROM_DEV, 512);
        hdr.interface_id = 7;
        check!(
            sg_io(&sg, hdr, &user) == Err(ENOSYS) && sg_io(&block, hdr, &user) == Err(EINVAL),
            "another interface"
        );
        let hdr = user.request(&READ, FROM_DEV, 8704);
        check!(
            sg_io(&sg, hdr, &user) == Err(EINVAL) && sg_io(&block, hdr, &user) == Err(EIO),
            "more than the host takes"
        );
        Ok(())
    })();
    registry::__restore_for_test(snapshot);
    result
}

fn smoke_sg_io_on_sg_and_block_device() -> TestResult {
    verdict(sg_io_on_both())
}
kernel_test_in!(
    "filesystem/scsi_generic",
    smoke_sg_io_on_sg_and_block_device
);

fn who_may_send_what() -> Outcome {
    let rig = Rig::new(Some("smoke-sgdisk"));
    const VENDOR: [u8; 6] = [0xc1, 0, 0, 0, 0, 0];
    for (flags, raw_io, writable, read, write, vendor) in [
        // Open for both, `/dev/sg*` takes anything.
        (O_RDWR, false, true, Ok(()), Ok(()), Ok(())),
        (O_RDONLY, false, false, Ok(()), Err(EPERM), Err(EPERM)),
        (O_WRONLY, false, true, Ok(()), Ok(()), Err(EPERM)),
        (O_RDONLY, true, false, Ok(()), Ok(()), Ok(())),
    ] {
        let user = User::new(raw_io, writable);
        let file = rig.open(flags, &user)?;
        let send = |cdb: &[u8], direction, len| {
            sg_io(&file, user.request(cdb, direction, len), &user).map(|_| ())
        };
        check!(send(&READ, FROM_DEV, 512) == read, "who may read");
        check!(send(&WRITE, TO_DEV, 512) == write, "who may write");
        check!(send(&VENDOR, NONE, 0) == vendor, "who may do anything");
    }
    // A protected disk is, for root too.
    let user = User::new(true, true);
    let file = rig.open(O_RDWR, &user)?;
    __set_policy_for_test(Some(DiskPolicy::RootRo));
    let sent = rig.unit.sent.lock().len();
    let write = sg_io(&file, user.request(&WRITE, TO_DEV, 512), &user);
    let vendor = sg_io(&file, user.request(&VENDOR, NONE, 0), &user);
    let untouched = rig.unit.sent.lock().len() == sent;
    let read = sg_io(&file, user.request(&READ, FROM_DEV, 512), &user);
    __set_policy_for_test(Some(DiskPolicy::All));
    check!(
        write == Err(EROFS) && vendor == Err(EROFS) && untouched && read.is_ok(),
        "a protected disk"
    );
    // A file that somebody else opened.
    let mut other = User::new(true, true);
    other.fsuid = 0;
    let io = user_io(&file)?;
    check!(
        io.read_user(BASE, 88, &other) == Err(EPERM)
            && io.write_user(BASE, 88, &other) == Err(EPERM),
        "read and write by others than the opener"
    );
    Ok(())
}

fn smoke_sg_command_permissions() -> TestResult {
    verdict(who_may_send_what())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_command_permissions);

fn write_then_read() -> Outcome {
    let rig = Rig::new(None);
    let user = User::new(true, true);
    let file = rig.open(O_RDWR, &user)?;
    let io = user_io(&file)?;
    let send = |mut hdr: SgIoHdr, pack_id: i32| {
        (hdr.pack_id, hdr.usr_ptr) = (pack_id, 0xabc);
        user.put(HDR, &hdr.to_bytes());
        io.write_user(BASE, SG_IO_HDR_LEN, &user)
    };
    check!(
        io.read_user(BASE, 88, &user) == Err(EAGAIN),
        "nothing to read"
    );
    check!(
        send(user.request(&READ, FROM_DEV, 512), 41) == Ok(88),
        "write"
    );
    check!(wait_readable(&file), "the answer must come");
    // The data are the caller's only with the read.
    check!(user.get(DATA, 1) == [0], "data before the read");
    check!(
        ioctl(&file, 0x227d, IOV, &user) == Ok(0),
        "SG_GET_NUM_WAITING"
    );
    check!(user.int(IOV) == 1, "one answer waits");
    check!(ioctl(&file, 0x227c, IOV, &user) == Ok(0), "SG_GET_PACK_ID");
    check!(user.int(IOV) == 41, "the oldest pack_id");
    check!(
        ioctl(&file, 0x2286, DATA + 512, &user) == Ok(0),
        "SG_GET_REQUEST_TABLE"
    );
    let table = user.get(DATA + 512, 48);
    check!(
        table[..4] == [2, 0, 0, 0] && table[4] == 41 && table[8..10] == [0xbc, 0x0a],
        "the request in the table"
    );
    check!(table[24..] == [0; 24], "and no other");
    check!(io.read_user(BASE, 88, &user) == Ok(88), "read");
    let done = user.header();
    check!(
        (done.pack_id, done.usr_ptr, done.status) == (41, 0xabc, 0),
        "the header of the answer"
    );
    check!(user.get(DATA, 512) == [5; 512], "the data of the answer");
    check!(
        file.poll_readiness() & (POLL_IN | POLL_OUT) == POLL_OUT,
        "nothing is left to read"
    );

    // By pack_id: a second request's answer before the first's.
    user.put(IOV, &1i32.to_ne_bytes());
    check!(
        ioctl(&file, 0x227b, IOV, &user) == Ok(0),
        "SG_SET_FORCE_PACK_ID"
    );
    for id in [7, 8] {
        check!(send(user.request(&[0; 6], NONE, 0), id) == Ok(88), "write");
    }
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    loop {
        ioctl(&file, 0x227d, IOV, &user).map_err(|_| "SG_GET_NUM_WAITING")?;
        if user.int(IOV) == 2 {
            break;
        }
        check!(narf_time::monotonic_ns() < end, "both answers must come");
        narf_scheduler::poll_one_round();
    }
    for id in [8, 7] {
        let mut hdr = user.request(&[0; 6], NONE, 0);
        // `reply_len` of the old header: negative for the new one.
        (hdr.dxfer_direction, hdr.pack_id) = (-1, id);
        user.put(HDR, &hdr.to_bytes());
        check!(io.read_user(BASE, 88, &user) == Ok(88), "read by pack_id");
        let done = user.header();
        check!(
            (done.pack_id, done.masked_status, done.driver_status) == (id, 1, 8),
            "the answer that was asked for"
        );
    }

    // No more than 16 at once, or 1 without command queuing.
    for id in 0..16 {
        check!(send(user.request(&[0; 6], NONE, 0), id) == Ok(88), "write");
    }
    check!(
        send(user.request(&[0; 6], NONE, 0), 16) == Err(EDOM),
        "a 17th request"
    );
    check!(file.poll_readiness() & POLL_OUT == 0, "no room to write");
    Ok(())
}

fn smoke_sg_write_then_read() -> TestResult {
    verdict(write_then_read())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_write_then_read);

fn old_interface() -> Outcome {
    let rig = Rig::new(None);
    let user = User::new(true, true);
    let file = rig.open(O_RDWR, &user)?;
    let io = user_io(&file)?;
    // `struct sg_header`: pack_len, reply_len, pack_id; the command; data.
    let send = |reply_len: i32, cdb: &[u8], data: &[u8]| {
        let mut old = [0u8; 36];
        old[4..8].copy_from_slice(&reply_len.to_ne_bytes());
        old[8..12].copy_from_slice(&5i32.to_ne_bytes());
        user.put(0, &old);
        user.put(36, cdb);
        user.put(36 + cdb.len(), data);
        io.write_user(BASE, 36 + cdb.len() + data.len(), &user)
    };
    check!(send(36 + 512, &READ, &[]) == Ok(46), "READ(10)");
    check!(send(36, &[0; 6], &[]) == Err(EDOM), "one at a time");
    check!(wait_readable(&file), "the answer must come");
    check!(io.read_user(BASE, 36 + 512, &user) == Ok(548), "its length");
    check!(
        user.int(4) == 548 && user.int(8) == 5 && user.int(12) == 0 && user.int(16) == 0,
        "its header"
    );
    check!(user.get(36, 512) == [5; 512], "its data");

    check!(
        send(36, &WRITE, &[9; 512]) == Ok(36 + 10 + 512),
        "WRITE(10)"
    );
    check!(wait_readable(&file), "the answer must come");
    check!(io.read_user(BASE, 36, &user) == Ok(36), "its length");
    check!(rig.unit.sectors.lock()[5 * 512] == 9, "what is written");

    check!(send(36, &[0; 6], &[]) == Ok(42), "TEST UNIT READY");
    check!(wait_readable(&file), "the answer must come");
    check!(io.read_user(BASE, 36, &user) == Ok(36), "its length");
    let bits = user.int(16) as u32;
    check!(
        (bits >> 1) & 0x1f == 1 && (bits >> 14) & 0xff == 8 && user.get(20, 3) == [0x70, 0, 2],
        "status and sense data in the header"
    );
    check!(
        io.write_user(BASE, 35, &user) == Err(EIO) && send(36, &READ[..9], &[]) == Err(EIO),
        "less than a header, or than a command"
    );
    Ok(())
}

fn smoke_sg_old_interface() -> TestResult {
    verdict(old_interface())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_old_interface);

fn other_ioctls() -> Outcome {
    let rig = Rig::new(None);
    let user = User::new(true, true);
    let file = rig.open(O_RDWR, &user)?;
    let host = rig.device.info().host_no;
    let get = |cmd| ioctl(&file, cmd, IOV, &user).map(|_| user.int(IOV));
    let set = |cmd, value: i32| {
        user.put(IOV, &value.to_ne_bytes());
        ioctl(&file, cmd, IOV, &user).map(|_| ())
    };
    check!(get(0x2282) == Ok(30527), "SG_GET_VERSION_NUM");
    check!(ioctl(&file, 0x2202, 0, &user) == Ok(6000), "SG_GET_TIMEOUT");
    check!(
        set(0x2201, 200) == Ok(()) && ioctl(&file, 0x2202, 0, &user) == Ok(200),
        "SG_SET_TIMEOUT"
    );
    check!(set(0x2201, -1) == Err(EIO), "a negative timeout");
    check!(get(0x2272) == Ok(8192), "SG_GET_RESERVED_SIZE");
    check!(
        set(0x2275, 1) == Ok(()) && get(0x2272) == Ok(4096),
        "SG_SET_RESERVED_SIZE"
    );
    check!(set(0x2275, -1) == Err(EINVAL), "a negative size");
    check!(get(0x227f) == Ok(2), "SG_GET_SG_TABLESIZE");
    check!(get(0x1267) == Ok(8192), "BLKSECTGET");
    check!(get(0x2270) == Ok(0), "SG_GET_COMMAND_Q");
    check!(ioctl(&file, 0x2276, IOV, &user) == Ok(0), "SG_GET_SCSI_ID");
    let words: Vec<i32> = (0..5).map(|i| user.int(IOV + 4 * i)).collect();
    check!(
        words == [host as i32, 1, 2, 3, 0] && user.int(IOV + 20) == 4 | (9 << 16),
        "struct sg_scsi_id"
    );
    check!(
        ioctl(&file, 0x5382, IOV, &user) == Ok(0),
        "SCSI_IOCTL_GET_IDLUN"
    );
    check!(
        user.int(IOV) as u32 == 2 | (3 << 8) | (1 << 16) | (host << 24) && user.int(IOV + 4) == 77,
        "struct scsi_idlun"
    );
    check!(get(0x5386) == Ok(host as i32), "SCSI_IOCTL_GET_BUS_NUMBER");
    // How far a reset goes: device, target, and the bus, which does it.
    check!(set(0x2284, 1) == Ok(()), "SG_SCSI_RESET");
    check!(
        *rig.unit.resets.lock() == [ResetScope::Device, ResetScope::Target, ResetScope::Bus],
        "a reset that goes further"
    );
    check!(set(0x2284, 0x101) == Err(EIO), "and one that must not");
    // SCSI_IOCTL_SEND_COMMAND: READ(10) of a sector.
    let mut command = [0u8; 18];
    command[4..8].copy_from_slice(&512i32.to_ne_bytes());
    command[8..].copy_from_slice(&READ);
    user.put(DATA, &command);
    check!(
        ioctl(&file, 1, DATA, &user) == Ok(0),
        "SCSI_IOCTL_SEND_COMMAND"
    );
    check!(user.get(DATA + 8, 512) == [5; 512], "its data");
    // What only a file open for both may ask.
    let reader = User::new(true, false);
    let read_only = rig.open(O_RDONLY, &reader)?;
    check!(
        ioctl(&read_only, 0x5380, 0, &reader) == Err(EPERM)
            && ioctl(&file, 0x5380, 0, &user) == Ok(0),
        "an ioctl that sg does not know"
    );
    check!(
        rig.unit.sent.lock().last().map(|c| c[..5].to_vec()) == Some(alloc::vec![0x1e, 0, 0, 0, 1]),
        "PREVENT ALLOW MEDIUM REMOVAL"
    );
    Ok(())
}

fn smoke_sg_other_ioctls() -> TestResult {
    verdict(other_ioctls())
}
kernel_test_in!("filesystem/scsi_generic", smoke_sg_other_ioctls);

fn partitions_and_other_disks() -> Outcome {
    let snapshot = registry::__snapshot_for_test();
    registry::register_block_device("smoke-sgdisk", Arc::new(Disk));
    registry::register_partition_device(
        "smoke-sgdisk1",
        "smoke-sgdisk",
        Arc::new(PartitionBlockDevice::new(Arc::new(Disk), 8, 16)),
        None,
    );
    registry::register_block_device("smoke-other", Arc::new(Disk));
    let result = (|| -> Outcome {
        let _rig = Rig::new(Some("smoke-sgdisk"));
        let file =
            |name: &str| crate::devfs_block::lookup_block_file(name).ok_or("no block device");
        let (part, other) = (file("smoke-sgdisk1")?, file("smoke-other")?);
        let (root, user) = (User::new(true, true), User::new(false, true));
        let read = |file: &Arc<dyn FileOps>, who: &User| {
            sg_io(file, who.request(&READ, FROM_DEV, 512), who).map(|h| h.status)
        };
        check!(read(&part, &user) == Err(ENOTTY), "a partition, for users");
        check!(read(&part, &root) == Ok(0), "and for root");
        check!(
            read(&other, &root) == Err(ENOTTY),
            "a disk that is not SCSI"
        );
        Ok(())
    })();
    registry::__restore_for_test(snapshot);
    result
}

fn smoke_scsi_ioctl_partitions_and_other_disks() -> TestResult {
    verdict(partitions_and_other_disks())
}
kernel_test_in!(
    "filesystem/scsi_generic",
    smoke_scsi_ioctl_partitions_and_other_disks
);
