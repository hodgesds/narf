// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Expected behaviour follows Linux v6.8 drivers/watchdog/watchdog_dev.c and
// drivers/watchdog/i6300esb.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the watchdog nodes and the i6300ESB driver.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_filesystem::sysfs::Kobject;
use narf_filesystem::{FileOps, FsError, IoctlContext};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::class::{
    register_watchdog, unregister_watchdog, watchdog_device, WatchdogDevice, WatchdogError,
    WatchdogInfo, WatchdogStatus,
};
use crate::dev::{lookup, nodes, option, Node};
use crate::i6300esb::{self, Esb, Regs};
use narf_lib::tcb_arena::TcbArc;

// ── the nodes over a model device ─────────────────────────────────────

/// A timer from 2 to 100 s that counts what it is told.
#[derive(Debug, Default)]
struct Model {
    armed: AtomicBool,
    secs: AtomicU32,
    pets: AtomicU32,
    locked: AtomicBool,
}

impl Model {
    fn state(&self) -> (bool, u32, u32) {
        (
            self.armed.load(Ordering::Acquire),
            self.secs.load(Ordering::Acquire),
            self.pets.load(Ordering::Acquire),
        )
    }
}

impl WatchdogDevice for Model {
    fn name(&self) -> &str {
        "model"
    }
    fn set_timeout(&self, secs: u32) -> Result<(), WatchdogError> {
        self.secs.store(secs, Ordering::Release);
        self.armed.store(true, Ordering::Release);
        Ok(())
    }
    fn pet(&self) {
        self.pets.fetch_add(1, Ordering::AcqRel);
    }
    fn stop(&self) {
        if !self.locked.load(Ordering::Acquire) {
            self.armed.store(false, Ordering::Release);
        }
    }
    fn status(&self) -> WatchdogStatus {
        WatchdogStatus {
            armed: self.armed.load(Ordering::Acquire),
            timed_out: false,
            second_timeout: false,
            timeleft_secs: 7,
            no_reboot_control: false,
        }
    }
    fn info(&self) -> WatchdogInfo {
        WatchdogInfo {
            min_timeout: 2,
            max_timeout: 100,
            timeout: 20,
            bootstatus: option::CARD_RESET,
            timeleft: true,
            ..WatchdogInfo::new("Model timer")
        }
    }
    fn lock(&self) {
        self.locked.store(true, Ordering::Release);
    }
}

struct User(IrqSafeSpinLock<Vec<u8>>);
impl User {
    fn new(v: u32) -> Self {
        let mut b = vec![0xEE; 40];
        b[..4].copy_from_slice(&v.to_ne_bytes());
        Self(IrqSafeSpinLock::new(b))
    }
    fn word(&self) -> u32 {
        let b = self.0.lock();
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }
}
impl IoctlContext for User {
    fn read(&self, at: u64, to: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let b = self.0.lock();
        let at = at as usize;
        to.copy_from_slice(b.get(at..at + to.len()).ok_or(FsError::BadAddress)?);
        Ok(())
    }
    fn write(&self, at: u64, from: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let mut b = self.0.lock();
        let at = at as usize;
        b.get_mut(at..at + from.len())
            .ok_or(FsError::BadAddress)?
            .copy_from_slice(from);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

fn ioctl(f: &TcbArc<dyn FileOps>, cmd: u32, arg: u32) -> Result<u32, FsError> {
    let u = User::new(arg);
    narf_scheduler::block_on_spin(f.ioctl_user(cmd, 0, &u))?;
    Ok(u.word())
}
fn write(f: &TcbArc<dyn FileOps>, data: &[u8]) -> Result<usize, FsError> {
    narf_scheduler::block_on_spin(f.write(0, data))
}

/// A registered model with its node in `/dev`, removed at the end.
struct Bench {
    dev: Arc<Model>,
    node: Arc<Node>,
}
impl Bench {
    fn new(dev: Arc<Model>) -> Option<Self> {
        register_watchdog(dev.clone());
        let node = nodes().into_iter().find(|n| n.device().name() == "model")?;
        Some(Self { dev, node })
    }
    fn open(&self) -> Result<TcbArc<dyn FileOps>, FsError> {
        lookup(&self.node.name())
            .ok_or(FsError::NotFound)?
            .open_instance_checked(true)?
            .ok_or(FsError::NotFound)
    }
    fn dir(&self) -> Option<TcbArc<Kobject>> {
        // The class directory has a link to it.
        let name = self.node.name();
        narf_filesystem::sysfs::class_register("watchdog").get_symlink(&name)?;
        narf_filesystem::sysfs::get_root()
            .get_child("devices")?
            .get_child("virtual")?
            .get_child("watchdog")?
            .get_child(&name)
    }
    fn attr(&self, name: &str) -> Option<String> {
        self.dir()?.attr_show(name)
    }
}
impl Drop for Bench {
    fn drop(&mut self) {
        unregister_watchdog("model");
    }
}

/// Opening starts the timer, writing pings it, and only a `V` in the last
/// write lets the close stop it.
fn smoke_watchdog_open_write_close() -> TestResult {
    let Some(b) = Bench::new(Arc::default()) else {
        return TestResult::Fail("model not registered");
    };
    kt_assert_eq!(b.dev.state(), (false, 0, 0));
    let f = b.open();
    kt_assert!(f.is_ok());
    let Ok(f) = f else {
        return TestResult::Fail("open");
    };
    kt_assert_eq!(b.dev.state(), (true, 20, 0));
    kt_assert_eq!(b.open().err(), Some(FsError::Busy));
    kt_assert_eq!(write(&f, b""), Ok(0));
    kt_assert_eq!(b.dev.state().2, 0);
    // A `V` is revoked by a write without one.
    kt_assert_eq!(write(&f, b"xVx"), Ok(3));
    kt_assert_eq!(write(&f, b"\n"), Ok(1));
    kt_assert_eq!(b.dev.state().2, 2);
    drop(f);
    // The unexpected close leaves one last period.
    kt_assert_eq!(b.dev.state(), (true, 20, 3));

    // The next opener takes the running timer over and may stop it.
    let Ok(f) = b.open() else {
        return TestResult::Fail("reopen");
    };
    kt_assert_eq!(write(&f, b"V"), Ok(1));
    drop(f);
    kt_assert!(!b.dev.state().0);
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_watchdog_open_write_close);

fn smoke_watchdog_ioctls() -> TestResult {
    let Some(b) = Bench::new(Arc::default()) else {
        return TestResult::Fail("model not registered");
    };
    let Ok(f) = b.open() else {
        return TestResult::Fail("open");
    };
    // WDIOC_GETSUPPORT: struct watchdog_info.
    let u = User::new(0);
    kt_assert!(narf_scheduler::block_on_spin(f.ioctl_user(0x8028_5700, 0, &u)).is_ok());
    {
        let b = u.0.lock();
        kt_assert_eq!(&b[..8], &[0x80, 0x81, 0, 0, 0, 0, 0, 0]);
        kt_assert_eq!(&b[8..20], b"Model timer\0");
        kt_assert_eq!(&b[20..], &[0; 20]);
    }
    // SETTIMEOUT reads and writes; out of range changes nothing.
    kt_assert_eq!(ioctl(&f, 0xC004_5706, 50), Ok(50));
    kt_assert_eq!(b.dev.state().1, 50);
    for bad in [0, 1, 101, u32::MAX] {
        kt_assert_eq!(ioctl(&f, 0xC004_5706, bad), Err(FsError::InvalidData));
    }
    kt_assert_eq!(ioctl(&f, 0x8004_5707, 0), Ok(50));
    kt_assert_eq!(ioctl(&f, 0x8004_570A, 0), Ok(7));
    // The ping flag is there once.
    kt_assert_eq!(ioctl(&f, 0x8004_5705, 0), Ok(0));
    kt_assert_eq!(ioctl(&f, 0x8004_5701, 0), Ok(0x8020));
    kt_assert_eq!(ioctl(&f, 0x8004_5701, 0), Ok(0x0020));
    kt_assert_eq!(ioctl(&f, 0x8004_5702, 0), Ok(0x0020));
    // DISABLECARD, ENABLECARD.
    kt_assert!(ioctl(&f, 0x8004_5704, 1).is_ok());
    kt_assert!(!b.dev.state().0);
    kt_assert!(ioctl(&f, 0x8004_5704, 2).is_ok());
    kt_assert_eq!((b.dev.state().0, b.dev.state().1), (true, 50));
    // No pretimeout, and nothing beyond.
    kt_assert_eq!(ioctl(&f, 0x8004_5709, 9), Ok(0));
    kt_assert_eq!(
        ioctl(&f, 0xC004_5708, 5),
        Err(FsError::OperationNotSupported)
    );
    kt_assert_eq!(ioctl(&f, 0x8004_5733, 0), Err(FsError::Unsupported));
    // An open file outlives its device.
    unregister_watchdog("model");
    kt_assert!(!b.dev.state().0);
    kt_assert_eq!(write(&f, b"x"), Err(FsError::NoDevice));
    kt_assert_eq!(ioctl(&f, 0x8004_5707, 0), Err(FsError::NoDevice));
    kt_assert_eq!(b.open().err(), Some(FsError::NotFound));
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_watchdog_ioctls);

/// `nowayout` is one way, and wins over the magic close.
fn smoke_watchdog_nowayout_and_sysfs() -> TestResult {
    let Some(b) = Bench::new(Arc::default()) else {
        return TestResult::Fail("model not registered");
    };
    for (name, want) in [
        ("identity", "Model timer\n"),
        ("options", "0x8180\n"),
        ("fw_version", "0\n"),
        ("min_timeout", "2\n"),
        ("max_timeout", "100\n"),
        ("timeout", "20\n"),
        ("timeleft", "7\n"),
        ("bootstatus", "32\n"),
        ("state", "inactive\n"),
        ("status", "0x20\n"),
        ("nowayout", "0\n"),
    ] {
        kt_assert_eq!(b.attr(name).as_deref(), Some(want));
    }
    let Some(dir) = b.dir() else {
        return TestResult::Fail("no class directory");
    };
    kt_assert!(matches!(dir.attr_store("nowayout", b"2"), Some(Err(_))));
    kt_assert!(matches!(dir.attr_store("nowayout", b"1\n"), Some(Ok(()))));
    kt_assert_eq!(b.attr("nowayout").as_deref(), Some("1\n"));
    kt_assert!(matches!(dir.attr_store("nowayout", b"0\n"), Some(Err(_))));

    let Ok(f) = b.open() else {
        return TestResult::Fail("open");
    };
    kt_assert_eq!(b.attr("state").as_deref(), Some("active\n"));
    // The hardware is locked too, and nothing stops the timer now.
    kt_assert!(b.dev.locked.load(Ordering::Acquire));
    kt_assert_eq!(ioctl(&f, 0x8004_5704, 1), Err(FsError::Busy));
    kt_assert_eq!(write(&f, b"V"), Ok(1));
    kt_assert_eq!(b.attr("status").as_deref(), Some("0x8120\n"));
    drop(f);
    kt_assert!(b.dev.state().0);
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_watchdog_nowayout_and_sysfs);

/// A timer the firmware started gets the timeout the kernel feeds it by.
fn smoke_watchdog_already_running() -> TestResult {
    let dev = Arc::new(Model::default());
    dev.armed.store(true, Ordering::Release);
    let Some(b) = Bench::new(dev) else {
        return TestResult::Fail("model not registered");
    };
    kt_assert_eq!((b.dev.state().0, b.dev.state().1), (true, 20));
    kt_assert_eq!(b.attr("state").as_deref(), Some("inactive\n"));
    // Names are matched to the letter.
    let id = b.node.name();
    let id = id.trim_start_matches("watchdog");
    for bad in [
        alloc::format!("watchdog0{id}"),
        alloc::format!("watchdog+{id}"),
        String::from("watchdogs"),
        String::from("dog"),
    ] {
        kt_assert!(lookup(&bad).is_none());
    }
    kt_assert_eq!(lookup("watchdog").is_some(), lookup("watchdog0").is_some());
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_watchdog_already_running);

// ── i6300ESB ──────────────────────────────────────────────────────────

#[derive(Debug)]
struct Chip {
    timers: [u32; 2],
    config: u16,
    lock: u8,
    fired: bool,
    /// How much of the unlock sequence was seen.
    unlock: usize,
    reloads: u32,
}
/// The registers as the datasheet (Intel 300641, 15) has them: a timer
/// register or the reload register takes a write only right after 0x80, 0x86.
#[derive(Clone, Debug)]
struct ChipRegs(Arc<IrqSafeSpinLock<Chip>>);

impl Regs for ChipRegs {
    fn read16(&self, off: u64) -> u16 {
        let c = self.0.lock();
        if off == i6300esb::RELOAD && c.fired {
            i6300esb::RELOAD_TIMEOUT
        } else {
            0
        }
    }
    fn write16(&self, off: u64, v: u16) {
        let mut c = self.0.lock();
        if off != i6300esb::RELOAD {
            return;
        }
        if v == i6300esb::UNLOCK[0] {
            c.unlock = 1;
        } else if c.unlock == 2 {
            c.unlock = 0;
            if v & i6300esb::RELOAD_RELOAD != 0 {
                c.reloads += 1;
            }
            if v & i6300esb::RELOAD_TIMEOUT != 0 {
                c.fired = false;
            }
        } else if v == i6300esb::UNLOCK[c.unlock] {
            c.unlock += 1;
        } else {
            c.unlock = 0;
        }
    }
    fn write32(&self, off: u64, v: u32) {
        let mut c = self.0.lock();
        if core::mem::take(&mut c.unlock) == 2 {
            c.timers[usize::from(off == i6300esb::TIMER2)] = v;
        }
    }
    fn set_config(&self, v: u16) {
        self.0.lock().config = v;
    }
    fn lock_byte(&self) -> u8 {
        self.0.lock().lock
    }
    fn set_lock_byte(&self, v: u8) {
        let mut c = self.0.lock();
        if c.lock & i6300esb::LOCK_LOCK == 0 {
            c.lock = v;
        }
    }
}

fn smoke_i6300esb_registers() -> TestResult {
    let regs = ChipRegs(Arc::new(IrqSafeSpinLock::new(Chip {
        timers: [0xFFFFF; 2],
        config: 0,
        lock: i6300esb::LOCK_ENABLE,
        fired: true,
        unlock: 0,
        reloads: 0,
    })));
    let d = Esb::new(regs.clone());
    // The last reset was ours; the timer the firmware left is off.
    kt_assert_eq!(d.info().bootstatus, option::CARD_RESET);
    kt_assert!(!d.status().armed && !d.status().second_timeout);
    kt_assert_eq!(regs.0.lock().config, 3);

    for bad in [0, 2047, u32::MAX] {
        kt_assert_eq!(d.set_timeout(bad), Err(WatchdogError::InvalidTimeout));
    }
    kt_assert!(d.set_timeout(2046).is_ok());
    // Half of it on each timer, in units of 1/1024 s.
    kt_assert_eq!(regs.0.lock().timers, [1023 * 1024; 2]);
    kt_assert!(d.status().armed);
    let before = regs.0.lock().reloads;
    d.pet();
    kt_assert_eq!(regs.0.lock().reloads, before + 1);
    d.stop();
    kt_assert!(!d.status().armed);
    // Once locked, the enable bit stays.
    kt_assert!(d.set_timeout(10).is_ok());
    d.lock();
    d.stop();
    kt_assert!(d.status().armed);
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_i6300esb_registers);

/// QEMU's device, through `/dev`: it runs, reloads and stops. Letting it
/// expire would reset the machine.
fn smoke_i6300esb_live() -> TestResult {
    let Some(d) = watchdog_device("i6300esb") else {
        return TestResult::Skip("no i6300ESB (QEMU -device i6300esb)");
    };
    let Some(n) = nodes()
        .into_iter()
        .find(|n| n.device().name() == "i6300esb")
    else {
        return TestResult::Fail("no node");
    };
    let f = lookup(&n.name()).map(|i| i.open_instance_checked(true));
    let Some(Ok(Some(f))) = f else {
        return TestResult::Fail("open");
    };
    let armed = d.status().armed;
    let set = ioctl(&f, 0xC004_5706, 60);
    let ping = write(&f, b"x");
    let last = write(&f, b"V");
    drop(f);
    kt_assert!(armed);
    kt_assert_eq!((set, ping, last), (Ok(60), Ok(1), Ok(1)));
    kt_assert!(!d.status().armed);
    kt_assert_eq!(d.info().bootstatus, 0);
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_i6300esb_live);

/// The node that the class makes for a timer whose driver registers it from
/// its own domain is opened, and dropped, by a system call.
fn smoke_watchdog_of_a_driver() -> TestResult {
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;
    {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_3);
        register_watchdog(narf_lib::sync::shared_arc(Model::default()));
    }
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let device = watchdog_device("model");
    let node = nodes()
        .into_iter()
        .find(|node| node.device().name() == "model");
    unregister_watchdog("model");
    let (Some(device), Some(node)) = (device, node) else {
        return TestResult::Fail("the timer has no node");
    };
    kt_assert!(narf_memory::is_shared(&*device) && narf_memory::is_shared(&*node));
    device.pet();
    device.stop();
    kt_assert!(!device.status().armed);
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog", smoke_watchdog_of_a_driver);
