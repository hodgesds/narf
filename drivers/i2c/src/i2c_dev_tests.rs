// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i2c-dev smokes: adapter numbering and publication, the `/dev/i2c-N`
//! ioctls round-tripping through a fake EEPROM adapter, PEC, the
//! arbitration-loss retry loop, and `new_device` / `delete_device`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use narf_filesystem::sysfs::{get_root, Kobject};
use narf_filesystem::{FileOps, FsError, IoctlContext};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::smbus::{I2cFunc, SmbusOp};
use crate::xfer::*;
use crate::{I2cBus, I2cError, I2cOp};
use narf_lib::tcb_arena::TcbArc;

fn run<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

/// A 24C02-style EEPROM at 0x50: a write's first byte sets the address
/// pointer and the rest is stored from there; a read returns bytes from
/// the pointer on. Every other address NAKs. `arb_losses` makes the next
/// transfers report an arbitration loss.
#[derive(Debug)]
struct FakeEeprom {
    name: String,
    mem: IrqSafeSpinLock<[u8; 256]>,
    ptr: AtomicU32,
    arb_losses: AtomicU32,
    calls: AtomicU32,
}

impl FakeEeprom {
    fn new(name: &str) -> Arc<Self> {
        Arc::new(Self {
            name: String::from(name),
            mem: IrqSafeSpinLock::new([0; 256]),
            ptr: AtomicU32::new(0),
            arb_losses: AtomicU32::new(0),
            calls: AtomicU32::new(0),
        })
    }
}

#[async_trait]
impl I2cBus for FakeEeprom {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self
            .arb_losses
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(I2cError::ArbLost);
        }
        if addr != 0x50 {
            return Err(I2cError::Nack);
        }
        let mut mem = self.mem.lock();
        for op in ops.iter_mut() {
            match op {
                I2cOp::Write(w) => {
                    if let Some((&p, rest)) = w.split_first() {
                        let mut at = usize::from(p);
                        for &b in rest {
                            mem[at & 0xff] = b;
                            at += 1;
                        }
                        self.ptr
                            .store(u32::from(p) + rest.len() as u32, Ordering::Relaxed);
                    }
                }
                I2cOp::Read(r) => {
                    let mut at = self.ptr.load(Ordering::Relaxed) as usize;
                    for b in r.iter_mut() {
                        *b = mem[at & 0xff];
                        at += 1;
                    }
                    self.ptr.store(at as u32, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_name(&self) -> &str {
        "NARF fake EEPROM adapter"
    }
}

/// An SMBus-only host: byte-data transactions natively, no raw I2C.
#[derive(Debug)]
struct FakeSmbusHost {
    reg: IrqSafeSpinLock<u8>,
}

#[async_trait]
impl I2cBus for FakeSmbusHost {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Unsupported)
    }

    fn name(&self) -> &str {
        "fake-smbus-host"
    }

    async fn smbus_xfer(&self, addr: u8, op: SmbusOp<'_>) -> Result<(), I2cError> {
        if addr != 0x2d {
            return Err(I2cError::Nack);
        }
        match op {
            SmbusOp::ReadByteData { cmd: 7, out } => *out = *self.reg.lock(),
            SmbusOp::WriteByteData { cmd: 7, value } => *self.reg.lock() = value,
            _ => return Err(I2cError::Unsupported),
        }
        Ok(())
    }

    fn functionality(&self) -> I2cFunc {
        I2cFunc::SMBUS_BYTE_DATA
    }
}

/// Kernel memory standing in for the caller's address space.
struct Mem;

impl IoctlContext for Mem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if address == 0 {
            return Err(FsError::BadAddress);
        }
        // SAFETY: the smokes pass addresses of live local buffers at
        // least `destination.len()` long.
        unsafe {
            core::ptr::copy_nonoverlapping(
                address as *const u8,
                destination.as_mut_ptr(),
                destination.len(),
            )
        };
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if address == 0 {
            return Err(FsError::BadAddress);
        }
        // SAFETY: as in `read`, for `source.len()` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(source.as_ptr(), address as *mut u8, source.len())
        };
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        false
    }
}

fn ioctl(f: &TcbArc<dyn FileOps>, cmd: u32, arg: u64) -> i64 {
    match run(f.ioctl_user(cmd, arg, &Mem)) {
        Ok(v) => v as i64,
        Err(_) => i64::MIN,
    }
}

fn ptr<T>(v: &mut T) -> u64 {
    v as *mut T as u64
}

fn walk(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = get_root();
    for c in path.split('/').filter(|c| !c.is_empty()) {
        k = k.get_child(c)?;
    }
    Some(k)
}

/// `struct i2c_msg` on 64-bit: addr, flags, len, pad, buf.
#[repr(C)]
struct RawMsg {
    addr: u16,
    flags: u16,
    len: u16,
    _pad: u16,
    buf: u64,
}

/// `struct i2c_rdwr_ioctl_data`.
#[repr(C)]
struct RawRdwr {
    msgs: u64,
    nmsgs: u32,
    _pad: u32,
}

/// `struct i2c_smbus_ioctl_data`.
#[repr(C)]
struct RawSmbus {
    read_write: u8,
    command: u8,
    _pad: u16,
    size: u32,
    data: u64,
}

fn smbus(f: &TcbArc<dyn FileOps>, rw: u8, cmd: u8, size: u32, data: &mut [u8; 34]) -> i64 {
    let mut a = RawSmbus {
        read_write: rw,
        command: cmd,
        _pad: 0,
        size,
        data: data.as_mut_ptr() as u64,
    };
    ioctl(f, I2C_SMBUS, ptr(&mut a))
}

fn with_adapter<R>(f: impl FnOnce(&Arc<registry::I2cAdapter>, &Arc<FakeEeprom>) -> R) -> R {
    let _isolated = registry::__isolate_for_test();
    let bus = FakeEeprom::new("\\_SB.FAKE");
    let adapter = registry::add_adapter(bus.clone()).expect("fresh registry");
    f(&adapter, &bus)
}

fn smoke_i2c_dev_numbers_and_publishes_adapters() -> TestResult {
    let isolated = registry::__isolate_for_test();
    let r = (|| {
        let a = registry::add_adapter(FakeEeprom::new("a")).ok_or("add a")?;
        let b = registry::add_adapter(FakeEeprom::new("b")).ok_or("add b")?;
        if (a.nr(), b.nr()) != (0, 1) {
            return Err("adapters must take i2c-0 and i2c-1");
        }
        if registry::add_adapter(FakeEeprom::new("a")).is_some() {
            return Err("a duplicate name must be refused");
        }
        let dir = walk("devices/i2c-0").ok_or("parentless adapter not at /sys/devices/i2c-0")?;
        if dir.attr_show("name").as_deref() != Some("NARF fake EEPROM adapter\n")
            || dir.attr_mode("new_device") != Some(0o200)
            || dir.attr_mode("delete_device") != Some(0o200)
            || dir.attr_show("uevent").as_deref() != Some("")
            || dir.get_symlink("subsystem").as_deref() != Some("../../bus/i2c")
        {
            return Err("adapter attrs differ from i2c_adapter_groups");
        }
        if walk("bus/i2c/devices")
            .and_then(|d| d.get_symlink("i2c-0"))
            .as_deref()
            != Some("../../../devices/i2c-0")
            || walk("class/i2c-dev")
                .and_then(|d| d.get_symlink("i2c-1"))
                .as_deref()
                != Some("../../devices/i2c-1/i2c-dev/i2c-1")
            || walk("dev/char")
                .and_then(|d| d.get_symlink("89:1"))
                .as_deref()
                != Some("../../devices/i2c-1/i2c-dev/i2c-1")
        {
            return Err("bus/class/devnum links wrong");
        }
        let cdev = walk("devices/i2c-1/i2c-dev/i2c-1").ok_or("class device missing")?;
        if cdev.attr_show("dev").as_deref() != Some("89:1\n")
            || cdev.attr_show("name").as_deref() != Some("NARF fake EEPROM adapter\n")
            || cdev.attr_show("uevent").as_deref() != Some("MAJOR=89\nMINOR=1\nDEVNAME=i2c-1\n")
            || cdev.get_symlink("device").as_deref() != Some("../../../i2c-1")
            || cdev.get_symlink("subsystem").as_deref() != Some("../../../../class/i2c-dev")
        {
            return Err("i2c-dev class device differs from i2cdev_attach_adapter");
        }
        let node = lookup("i2c-1").ok_or("/dev/i2c-1 missing")?;
        if node.rdev() != narf_filesystem::devfs::linux_makedev(89, 1)
            || node.stat().mode.perms != 0o600
            || node.owners() != (0, 0)
            || lookup("i2c-01").is_some()
            || lookup("i2c-2").is_some()
        {
            return Err("/dev/i2c-1 identity differs from devtmpfs");
        }
        if !enumerate().iter().any(|(n, _)| n == "i2c-0") {
            return Err("devfs enumeration lacks i2c-0");
        }
        // i2c_del_adapter frees the number: the next adapter reuses it.
        registry::del_adapter(&a);
        if walk("devices/i2c-0").is_some()
            || lookup("i2c-0").is_some()
            || walk("class/i2c-dev")
                .and_then(|d| d.get_symlink("i2c-0"))
                .is_some()
        {
            return Err("a deleted adapter left nodes behind");
        }
        let c = registry::add_adapter(FakeEeprom::new("c")).ok_or("add c")?;
        if c.nr() != 0 {
            return Err("idr_alloc must hand out the lowest free number");
        }
        Ok(())
    })();
    drop(isolated);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers-i2c/i2c-dev",
    smoke_i2c_dev_numbers_and_publishes_adapters
);

/// Run the other tasks until `done` holds; false when it does not within
/// `ms`.
fn rounds_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = narf_time::Deadline::after_ms(ms);
    while !done() {
        if end.expired() {
            return false;
        }
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
    true
}

/// `i2c_del_adapter` waits for whoever still uses the adapter, and the number
/// is not given to another one before. A caller that cannot sleep goes on, and
/// the bus gets nothing more from an open file.
fn smoke_i2c_del_adapter_waits_for_its_users() -> TestResult {
    let isolated = registry::__isolate_for_test();
    let r = (|| {
        let bus: Arc<dyn I2cBus> = FakeEeprom::new("first");
        let first = registry::add_adapter(bus.clone()).ok_or("add the first")?;
        let file = open_client(&first).map_err(|_| "open")?;
        let client = client::new_client_device(&bus, 0x51, "24c02").map_err(|_| "client")?;
        let got = registry::get_adapter(0).ok_or("get_adapter")?;
        if ioctl(&file, I2C_SLAVE, 0x50) != 0 {
            return Err("I2C_SLAVE 0x50");
        }

        let returned = Arc::new(AtomicU32::new(0));
        let (task, going) = (returned.clone(), first.clone());
        narf_scheduler::spawn_stackful_with_spec(
            async move {
                let removed = registry::del_adapter(&going);
                task.store(if removed { 1 } else { 2 }, Ordering::Release);
            },
            narf_scheduler::TaskSpec::kernel_any(),
            narf_scheduler::StackfulOptions::default(),
        );
        let back = || returned.load(Ordering::Acquire) != 0;
        if !rounds_until(2_000, || lookup("i2c-0").is_none()) {
            return Err("the node of a removed adapter stayed");
        }
        if rounds_until(20, back) {
            return Err("the removal did not wait for its users");
        }
        // As in Linux, what was open goes on; nothing new begins.
        if run(file.write(0, &[0x10, 0xaa])) != Ok(2) {
            return Err("an open file stopped before its adapter was gone");
        }
        if registry::get_adapter(0).is_some()
            || registry::count() != 0
            || open_client(&first).is_ok()
            || client::new_client_device(&bus, 0x52, "24c02").is_ok()
        {
            return Err("an adapter that is being removed took a new user");
        }
        let second = registry::add_adapter(FakeEeprom::new("second")).ok_or("add the second")?;
        if second.nr() != 1 {
            return Err("the number of an adapter in use was given away");
        }
        drop(client);
        drop(got);
        if rounds_until(20, back) {
            return Err("the removal did not wait for the open file");
        }
        drop(file);
        if !rounds_until(2_000, back) || returned.load(Ordering::Acquire) != 1 {
            return Err("the removal did not end with its last user");
        }

        // This caller has no stack to sleep on.
        let file = open_client(&second).map_err(|_| "open the second")?;
        if !registry::del_adapter(&second) || registry::del_adapter(&second) {
            return Err("an adapter is removed once");
        }
        if run(file.write(0, &[0x10, 0xaa])) != Err(FsError::NoDevice) {
            return Err("a transfer reached the bus of a removed adapter");
        }
        let third = registry::add_adapter(FakeEeprom::new("third")).ok_or("add the third")?;
        let fourth = registry::add_adapter(FakeEeprom::new("fourth")).ok_or("add the fourth")?;
        if (third.nr(), fourth.nr()) != (0, 2) {
            return Err("only the number of the open adapter is taken");
        }
        drop(file);
        let mut freed = false;
        for _ in 0..100 {
            let _ = rounds_until(5, || false);
            let next = registry::add_adapter(FakeEeprom::new("next")).ok_or("add the next")?;
            freed = next.nr() == 1;
            registry::del_adapter(&next);
            if freed {
                break;
            }
        }
        if !freed {
            return Err("the last close did not free the number");
        }
        Ok(())
    })();
    drop(isolated);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers-i2c/i2c-dev",
    smoke_i2c_del_adapter_waits_for_its_users
);

fn smoke_i2c_dev_ioctls_round_trip_eeprom() -> TestResult {
    let r = with_adapter(|adapter, bus| -> Result<(), &'static str> {
        let f = open_client(adapter).map_err(|_| "open")?;
        let mut funcs = 0u64;
        if ioctl(&f, I2C_FUNCS, ptr(&mut funcs)) != 0
            || funcs != u64::from(I2cFunc::EMULATED.bits())
        {
            return Err("I2C_FUNCS must report the adapter functionality");
        }
        // Plain write/read through the I2C_SLAVE address.
        if ioctl(&f, I2C_SLAVE, 0x50) != 0 {
            return Err("I2C_SLAVE 0x50");
        }
        if run(f.write(0, &[0x10, 0xaa, 0xbb, 0xcc])) != Ok(4)
            || bus.mem.lock()[0x10..0x13] != [0xaa, 0xbb, 0xcc]
        {
            return Err("write() must send the buffer as one message");
        }
        let _ = run(f.write(0, &[0x10]));
        let mut out = [0u8; 3];
        if run(f.read(0, &mut out)) != Ok(3) || out != [0xaa, 0xbb, 0xcc] {
            return Err("read() must receive from the client address");
        }
        // I2C_RDWR: write the offset, read four bytes, one STOP.
        let mut off = [0x11u8];
        let mut data = [0u8; 4];
        let mut msgs = [
            RawMsg {
                addr: 0x50,
                flags: 0,
                len: 1,
                _pad: 0,
                buf: off.as_mut_ptr() as u64,
            },
            RawMsg {
                addr: 0x50,
                flags: I2C_M_RD,
                len: 4,
                _pad: 0,
                buf: data.as_mut_ptr() as u64,
            },
        ];
        let mut rdwr = RawRdwr {
            msgs: msgs.as_mut_ptr() as u64,
            nmsgs: 2,
            _pad: 0,
        };
        if ioctl(&f, I2C_RDWR, ptr(&mut rdwr)) != 2 || data != [0xbb, 0xcc, 0, 0] {
            return Err("I2C_RDWR must return the message count and the read data");
        }
        // Two targets in one transfer: EINVAL, as the DesignWare core.
        msgs[1].addr = 0x51;
        if ioctl(&f, I2C_RDWR, ptr(&mut rdwr)) != -(EINVAL as i64) {
            return Err("mixed targets must be EINVAL");
        }
        msgs[0].addr = 0x51;
        if ioctl(&f, I2C_RDWR, ptr(&mut rdwr)) != -(EREMOTEIO as i64) {
            return Err("a NAK from an I2C master must be EREMOTEIO");
        }
        rdwr.nmsgs = 0;
        if ioctl(&f, I2C_RDWR, ptr(&mut rdwr)) != -(EINVAL as i64) {
            return Err("nmsgs 0 must be EINVAL");
        }
        rdwr.nmsgs = I2C_RDWR_IOCTL_MAX_MSGS + 1;
        if ioctl(&f, I2C_RDWR, ptr(&mut rdwr)) != -(EINVAL as i64) {
            return Err("more than 42 messages must be EINVAL");
        }
        // SMBus: byte data, word data, I2C block, process call.
        let mut d = [0u8; 34];
        d[0] = 0x5a;
        if smbus(&f, I2C_SMBUS_WRITE, 0x20, I2C_SMBUS_BYTE_DATA, &mut d) != 0
            || bus.mem.lock()[0x20] != 0x5a
        {
            return Err("byte-data write");
        }
        d = [0; 34];
        if smbus(&f, I2C_SMBUS_READ, 0x20, I2C_SMBUS_BYTE_DATA, &mut d) != 0 || d[0] != 0x5a {
            return Err("byte-data read");
        }
        d[..2].copy_from_slice(&0x1234u16.to_le_bytes());
        if smbus(&f, I2C_SMBUS_WRITE, 0x30, I2C_SMBUS_WORD_DATA, &mut d) != 0
            || bus.mem.lock()[0x30..0x32] != [0x34, 0x12]
        {
            return Err("word data is little-endian");
        }
        d = [0; 34];
        d[0] = 3;
        if smbus(&f, I2C_SMBUS_READ, 0x10, I2C_SMBUS_I2C_BLOCK_DATA, &mut d) != 0
            || d[..4] != [3, 0xaa, 0xbb, 0xcc]
        {
            return Err("I2C block read");
        }
        d[0] = 0;
        if smbus(&f, I2C_SMBUS_READ, 0x10, I2C_SMBUS_I2C_BLOCK_DATA, &mut d) != -(EINVAL as i64) {
            return Err("an I2C block of 0 bytes must be EINVAL");
        }
        d = [0; 34];
        d[..2].copy_from_slice(&0xbeefu16.to_le_bytes());
        // EEPROM: the proc call stores the word at 0x40, then reads 0x42.
        bus.mem.lock()[0x42..0x44].copy_from_slice(&[0x0d, 0xf0]);
        if smbus(&f, I2C_SMBUS_WRITE, 0x40, I2C_SMBUS_PROC_CALL, &mut d) != 0
            || u16::from_le_bytes([d[0], d[1]]) != 0xf00d
        {
            return Err("process call must write the word and return the reply");
        }
        // Block read needs I2C_M_RECV_LEN, which this adapter lacks.
        if smbus(&f, I2C_SMBUS_READ, 0x10, I2C_SMBUS_BLOCK_DATA, &mut d) != -(EOPNOTSUPP as i64) {
            return Err("SMBus block read without RECV_LEN must be EOPNOTSUPP");
        }
        if smbus(&f, 2, 0x10, I2C_SMBUS_BYTE_DATA, &mut d) != -(EINVAL as i64)
            || smbus(&f, I2C_SMBUS_READ, 0x10, 9, &mut d) != -(EINVAL as i64)
        {
            return Err("bad read_write / size must be EINVAL");
        }
        // Address checks and flags.
        if ioctl(&f, I2C_SLAVE, 0x80) != -(EINVAL as i64)
            || ioctl(&f, I2C_TENBIT, 1) != 0
            || ioctl(&f, I2C_SLAVE, 0x3ff) != 0
            || ioctl(&f, I2C_SLAVE, 0x400) != -(EINVAL as i64)
            || run(f.read(0, &mut out)) != Err(FsError::Unsupported)
            || ioctl(&f, I2C_TENBIT, 0) != 0
        {
            return Err("I2C_SLAVE range / I2C_TENBIT differ from i2cdev_ioctl");
        }
        if ioctl(&f, 0x0799, 0) != -(ENOTTY as i64) {
            return Err("an unknown ioctl must be ENOTTY");
        }
        Ok(())
    });
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers-i2c/i2c-dev",
    smoke_i2c_dev_ioctls_round_trip_eeprom
);

fn smoke_i2c_dev_smbus_pec() -> TestResult {
    let r = with_adapter(|adapter, bus| -> Result<(), &'static str> {
        let f = open_client(adapter).map_err(|_| "open")?;
        if ioctl(&f, I2C_SLAVE, 0x50) != 0 || ioctl(&f, I2C_PEC, 1) != 0 {
            return Err("I2C_SLAVE / I2C_PEC");
        }
        // Write byte data: the device receives cmd, value, PEC over
        // (addr<<1 | W), cmd, value — the EEPROM stores the PEC after it.
        let mut d = [0u8; 34];
        d[0] = 0x77;
        if smbus(&f, I2C_SMBUS_WRITE, 0x60, I2C_SMBUS_BYTE_DATA, &mut d) != 0 {
            return Err("PEC byte-data write");
        }
        let want = smbus_pec(0, &[0xa0, 0x60, 0x77]);
        if bus.mem.lock()[0x60..0x62] != [0x77, want] {
            return Err("the PEC byte must follow the data (i2c_smbus_add_pec)");
        }
        // Read byte data: PEC over W addr, cmd, R addr, data.
        let pec = smbus_pec(0, &[0xa0, 0x70, 0xa1, 0x33]);
        bus.mem.lock()[0x70..0x72].copy_from_slice(&[0x33, pec]);
        d = [0; 34];
        if smbus(&f, I2C_SMBUS_READ, 0x70, I2C_SMBUS_BYTE_DATA, &mut d) != 0 || d[0] != 0x33 {
            return Err("a good PEC must verify");
        }
        bus.mem.lock()[0x71] = pec ^ 1;
        if smbus(&f, I2C_SMBUS_READ, 0x70, I2C_SMBUS_BYTE_DATA, &mut d) != -(EBADMSG as i64) {
            return Err("a bad PEC must be EBADMSG (i2c_smbus_check_pec)");
        }
        // CRC-8 known value: SMBus PEC of "123456789" is 0xF4.
        if smbus_pec(0, b"123456789") != 0xf4 {
            return Err("crc8 polynomial");
        }
        Ok(())
    });
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers-i2c/i2c-dev", smoke_i2c_dev_smbus_pec);

fn smoke_i2c_dev_retries_bound_and_smbus_only() -> TestResult {
    let r = with_adapter(|adapter, bus| -> Result<(), &'static str> {
        let f = open_client(adapter).map_err(|_| "open")?;
        let _ = ioctl(&f, I2C_SLAVE, 0x50);
        let mut d = [0u8; 34];
        // retries = 0: one arbitration loss fails the transfer.
        bus.arb_losses.store(1, Ordering::Release);
        if smbus(&f, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, &mut d) != -(EAGAIN as i64) {
            return Err("arbitration loss without retries must be EAGAIN");
        }
        if ioctl(&f, I2C_RETRIES, 3) != 0 || adapter.retries() != 3 {
            return Err("I2C_RETRIES");
        }
        bus.arb_losses.store(2, Ordering::Release);
        let before = bus.calls.load(Ordering::Relaxed);
        if smbus(&f, I2C_SMBUS_READ, 0, I2C_SMBUS_BYTE_DATA, &mut d) != 0
            || bus.calls.load(Ordering::Relaxed) - before != 3
        {
            return Err("the core must retry an arbitration loss");
        }
        if ioctl(&f, I2C_TIMEOUT, 25) != 0
            || adapter.timeout_ms() != 250
            || ioctl(&f, I2C_TIMEOUT, (i32::MAX / 10) as u64 + 1) != -(EINVAL as i64)
            || ioctl(&f, I2C_RETRIES, i32::MAX as u64 + 1) != -(EINVAL as i64)
        {
            return Err("I2C_TIMEOUT is in 10 ms units, bounded like Linux");
        }
        // A bound client makes I2C_SLAVE busy; FORCE takes it anyway; an
        // unbound client does not.
        let client =
            crate::client::new_client_device(adapter.bus(), 0x50, "at24").map_err(|_| "client")?;
        if ioctl(&f, I2C_SLAVE, 0x50) != 0 {
            return Err("an unbound client must not make the address busy");
        }
        client.mark_bound();
        if ioctl(&f, I2C_SLAVE, 0x50) != -(EBUSY as i64) || ioctl(&f, I2C_SLAVE_FORCE, 0x50) != 0 {
            return Err("a bound client: I2C_SLAVE EBUSY, I2C_SLAVE_FORCE 0");
        }
        Ok(())
    });
    let r = r.and_then(|()| {
        let _isolated = registry::__isolate_for_test();
        let host = Arc::new(FakeSmbusHost {
            reg: IrqSafeSpinLock::new(0),
        });
        let adapter = registry::add_adapter(host).ok_or("add smbus host")?;
        let f = open_client(&adapter).map_err(|_| "open smbus host")?;
        let _ = ioctl(&f, I2C_SLAVE, 0x2d);
        let mut d = [0u8; 34];
        d[0] = 0x42;
        let mut msgs = RawRdwr {
            msgs: d.as_mut_ptr() as u64,
            nmsgs: 1,
            _pad: 0,
        };
        let res = if smbus(&f, I2C_SMBUS_WRITE, 7, I2C_SMBUS_BYTE_DATA, &mut d) != 0
            || smbus(&f, I2C_SMBUS_READ, 7, I2C_SMBUS_BYTE_DATA, &mut d) != 0
            || d[0] != 0x42
        {
            Err("native SMBus byte data")
        } else if ioctl(&f, I2C_RDWR, ptr(&mut msgs)) != -(EOPNOTSUPP as i64)
            || run(f.write(0, &[1])) != Err(FsError::Unsupported)
        {
            Err("an SMBus-only adapter refuses raw I2C")
        } else if smbus(&f, I2C_SMBUS_READ, 7, I2C_SMBUS_WORD_DATA, &mut d) != -(EOPNOTSUPP as i64)
        {
            Err("a size the host lacks is EOPNOTSUPP")
        } else {
            let _ = ioctl(&f, I2C_SLAVE, 0x2e);
            if smbus(&f, I2C_SMBUS_READ, 7, I2C_SMBUS_BYTE_DATA, &mut d) != -(ENXIO as i64) {
                Err("an SMBus host NAK must be ENXIO")
            } else {
                Ok(())
            }
        };
        res
    });
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers-i2c/i2c-dev",
    smoke_i2c_dev_retries_bound_and_smbus_only
);

fn smoke_i2c_dev_new_and_delete_device() -> TestResult {
    let r = with_adapter(|adapter, _bus| -> Result<(), &'static str> {
        let dir = walk("devices/i2c-0").ok_or("adapter dir")?;
        let store = |attr: &str, s: &str| dir.attr_store(attr, s.as_bytes());
        if store("new_device", "eeprom 0x50\n") != Some(Ok(())) {
            return Err("new_device must instantiate");
        }
        let c = walk("devices/i2c-0/0-0050").ok_or("client device 0-0050 missing")?;
        if c.attr_show("name").as_deref() != Some("eeprom\n")
            || c.attr_show("modalias").as_deref() != Some("i2c:eeprom\n")
            || c.attr_show("uevent").as_deref() != Some("MODALIAS=i2c:eeprom\n")
            || walk("bus/i2c/devices")
                .and_then(|d| d.get_symlink("0-0050"))
                .as_deref()
                != Some("../../../devices/i2c-0/0-0050")
        {
            return Err("client device attrs / bus link wrong");
        }
        if store("new_device", "eeprom 80\n") != Some(Err(FsError::Busy)) {
            return Err("decimal 80 is 0x50: busy");
        }
        for bad in [
            "eeprom",
            "eeprom 0x51 extra",
            "eeprom zz",
            "abcdefghijklmnopqrst 0x51",
            "eeprom 0x00",
        ] {
            if store("new_device", bad) != Some(Err(FsError::InvalidData)) {
                return Err("malformed new_device must be EINVAL");
            }
        }
        if store("new_device", "dummy 0121\n") != Some(Ok(()))
            || walk("devices/i2c-0/0-0051").is_none()
        {
            return Err("%hi: a leading 0 is octal");
        }
        if crate::client::clients_of(adapter.bus()).len() != 2 {
            return Err("two userspace clients");
        }
        if store("delete_device", "0x50\n") != Some(Ok(()))
            || walk("devices/i2c-0/0-0050").is_some()
            || store("delete_device", "0x50") != Some(Err(FsError::NotFound))
        {
            return Err("delete_device removes once, then ENOENT");
        }
        // Kernel-instantiated clients are not userspace's to delete.
        let _ = crate::client::new_client_device(adapter.bus(), 0x52, "spd5118");
        if store("delete_device", "0x52\n") != Some(Err(FsError::NotFound)) {
            return Err("a kernel client must not be deletable");
        }
        Ok(())
    });
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers-i2c/i2c-dev", smoke_i2c_dev_new_and_delete_device);

/// A device object the ACPI scan published with a modalias and no
/// physical node: `(dev_name, handle)`.
fn free_acpi_device() -> Option<(String, String)> {
    use narf_filesystem::sysfs::acpi_bus::*;
    narf_aml::acpi_scan::scanned()?.iter().find_map(|d| {
        let h = d.handle.clone()?;
        (acpi_device_kobj(&h).is_some()
            && acpi_device_modalias(&h).is_some()
            && acpi_primary_physical_node(&h).is_none())
        .then(|| (d.name.clone(), h))
    })
}

/// A client enumerated from ACPI (`i2c_acpi_register_device`): named
/// `i2c-<ACPI name>` (`i2c_dev_set_name`), the companion's modalias
/// (`modalias_show`, `i2c_device_uevent`), and bound to it
/// (`firmware_node` / `physical_node`) until it is unregistered. It has a
/// `power/wakeup` file while its driver made it a wakeup device. Without
/// an ACPI device on this machine, the name and the `i2c:` modalias.
fn smoke_i2c_dev_acpi_client() -> TestResult {
    use narf_filesystem::sysfs::acpi_bus::{acpi_device_kobj, acpi_device_modalias};
    let found = free_acpi_device();
    let r = with_adapter(|adapter, _bus| -> Result<(), &'static str> {
        let (name, handle) = found
            .clone()
            .unwrap_or_else(|| (String::from("NARFT002:00"), String::from("\\_SB.NONE")));
        let client = crate::client::new_acpi_client_device(
            adapter.bus(),
            0x2c,
            crate::client::AcpiBoardInfo {
                name: name.clone(),
                handle: handle.clone(),
                irq: None,
            },
        )
        .map_err(|_| "ACPI client refused")?;
        let dir_name = alloc::format!("i2c-{name}");
        let dir = walk(&alloc::format!("devices/i2c-0/{dir_name}"))
            .ok_or("ACPI client not named i2c-<ACPI name>")?;
        if dir.attr_show("name") != Some(alloc::format!("{name}\n"))
            || walk("bus/i2c/devices")
                .and_then(|d| d.get_symlink(&dir_name))
                .as_deref()
                != Some(alloc::format!("../../../devices/i2c-0/{dir_name}").as_str())
            || crate::i2c_dev::client_sysfs_path(&client).as_deref() != Some(dir.path().as_str())
        {
            return Err("ACPI client name / bus link / path");
        }
        let adev = acpi_device_kobj(&handle);
        let modalias = acpi_device_modalias(&handle).unwrap_or(alloc::format!("i2c:{name}"));
        if dir.attr_show("modalias") != Some(alloc::format!("{modalias}\n"))
            || dir.attr_show("uevent") != Some(alloc::format!("MODALIAS={modalias}\n"))
        {
            return Err("ACPI client modalias is not the companion's");
        }
        match &adev {
            Some(adev) => {
                let apath = adev.path();
                let depth = apath.split('/').filter(|c| !c.is_empty()).count() - 2;
                let back = alloc::format!("../../{}", apath.trim_start_matches("/sys/devices/"));
                let fwd = alloc::format!("{}i2c-0/{dir_name}", "../".repeat(depth));
                if dir.get_symlink("firmware_node") != Some(back)
                    || adev.get_symlink("physical_node") != Some(fwd)
                {
                    return Err("firmware_node / physical_node of an ACPI client");
                }
            }
            None => {
                if dir.get_symlink("firmware_node").is_some() {
                    return Err("firmware_node without an ACPI device");
                }
            }
        }
        if crate::client::find_client(adapter.bus(), 0x2c).is_none_or(|c| !Arc::ptr_eq(&c, &client))
        {
            return Err("find_client misses the ACPI client");
        }
        // `device_init_wakeup` by the driver's probe and remove.
        let device = client.init_wakeup(true);
        let shown = dir.get_child("power").and_then(|p| p.attr_show("wakeup"));
        let source = narf_bus::wakeup::wakeup_source(device).map(|(_, name)| name);
        client.init_wakeup(false);
        let gone = dir
            .get_child("power")
            .and_then(|p| p.attr_show("wakeup"))
            .is_none();
        if shown.as_deref() != Some("enabled\n") || source.as_deref() != Some(dir_name.as_str()) {
            return Err("a client that can wake the system has no power/wakeup or no source");
        }
        if !gone || narf_bus::wakeup::device_may_wakeup(device) {
            return Err("the remove left the client a wakeup device");
        }
        crate::client::unregister_device(&client);
        if walk(&alloc::format!("devices/i2c-0/{dir_name}")).is_some()
            || adev.is_some_and(|a| a.get_symlink("physical_node").is_some())
        {
            return Err("unregistering left the device or its physical_node");
        }
        Ok(())
    });
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers-i2c/i2c-dev", smoke_i2c_dev_acpi_client);

fn smoke_i2c_dev_errno_defaults() -> TestResult {
    let i2c = I2cFunc::EMULATED;
    let smb = I2cFunc::SMBUS_BYTE_DATA;
    if default_errno(i2c, I2cError::Nack) != EREMOTEIO
        || default_errno(smb, I2cError::Nack) != ENXIO
        || default_errno(i2c, I2cError::ArbLost) != EAGAIN
        || default_errno(i2c, I2cError::Timeout) != ETIMEDOUT
        || default_errno(i2c, I2cError::Unsupported) != EOPNOTSUPP
        || default_errno(i2c, I2cError::Abort(1)) != EIO
    {
        return TestResult::Fail("I2cError errno mapping differs from the Linux drivers");
    }
    let _ = Box::new(0u8);
    let _: Vec<u8> = Vec::new();
    TestResult::Pass
}
kernel_test_in!("drivers-i2c/i2c-dev", smoke_i2c_dev_errno_defaults);
