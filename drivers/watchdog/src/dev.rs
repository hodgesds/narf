// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Copyright 2008-2011 Alan Cox <alan@lxorguk.ukuu.org.uk>
// SPDX-FileCopyrightText: Copyright 2008-2011 Wim Van Sebroeck <wim@iguana.be>
// Adapted from Linux v6.8 drivers/watchdog/watchdog_dev.c and
// watchdog_core.c. Modified for NARF on 2026-12-22.
// Linux kernel credits: see LICENSES.md.

//! The watchdog core: `/dev/watchdog`, `/dev/watchdog<N>` and
//! `/sys/class/watchdog/watchdog<N>/` over every registered
//! [`WatchdogDevice`].
//!
//! Opening a node starts its timer and any write or `WDIOC_KEEPALIVE`
//! reloads it. Closing stops it only when the last write held the magic
//! `V` and `nowayout` is clear; otherwise the machine resets unless some
//! process opens the node again in time. A timer the firmware left running
//! is kept alive by the kernel until userspace first opens it.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::devfs::{char_device_inode, linux_makedev, register_provider, DeviceProvider};
use narf_filesystem::sysfs::class_glue::class_device_virtual;
use narf_filesystem::sysfs::{
    class_device_unregister, class_register, kobject_add_attr, kobject_add_fallible_writable_attr,
    kobject_add_uevent_attr, kobject_emit_uevent, register_char_dev_link,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_scheduler::{Priority, SchedClass, TaskSpec};

use crate::class::{WatchdogDevice, WatchdogInfo};

/// `MISC_MAJOR`, `WATCHDOG_MINOR`: `/dev/watchdog`, the first device.
const MISC: (u32, u32) = (10, 130);
/// The major `/proc/devices` gives the class.
const MAJOR: u32 = 135;

/// `WDIOF_*` (`include/uapi/linux/watchdog.h`).
pub mod option {
    /// The last reset was the watchdog's.
    pub const CARD_RESET: u32 = 0x0020;
    pub const SET_TIMEOUT: u32 = 0x0080;
    pub const MAGIC_CLOSE: u32 = 0x0100;
    pub const KEEPALIVE_PING: u32 = 0x8000;
    /// The reasons for a reset, all of them.
    pub(super) const RESET_REASONS: u32 = 0x007F;
    /// What the core gives every device.
    pub(super) const SUPPORTED: u32 = SET_TIMEOUT | MAGIC_CLOSE | KEEPALIVE_PING;
}

/// `WDIOC_*` (`include/uapi/linux/watchdog.h`).
mod ioc {
    pub const GETSUPPORT: u32 = 0x8028_5700;
    pub const GETSTATUS: u32 = 0x8004_5701;
    pub const GETBOOTSTATUS: u32 = 0x8004_5702;
    pub const SETOPTIONS: u32 = 0x8004_5704;
    pub const KEEPALIVE: u32 = 0x8004_5705;
    pub const SETTIMEOUT: u32 = 0xC004_5706;
    pub const GETTIMEOUT: u32 = 0x8004_5707;
    pub const SETPRETIMEOUT: u32 = 0xC004_5708;
    pub const GETPRETIMEOUT: u32 = 0x8004_5709;
    pub const GETTIMELEFT: u32 = 0x8004_570A;
    /// `WDIOS_*`, the argument of `SETOPTIONS`.
    pub const DISABLE_CARD: u32 = 1;
    pub const ENABLE_CARD: u32 = 2;
}

/// `wdd->status`, `wd_data->status` and the timeout in force.
#[derive(Copy, Clone, Debug)]
struct State {
    timeout: u32,
    /// Userspace started the timer (`WDOG_ACTIVE`).
    active: bool,
    /// The timer counts, whoever started it (`WDOG_HW_RUNNING`).
    running: bool,
    nowayout: bool,
    /// Pinged since the status was last read.
    pinged: bool,
    /// The last write held a `V`.
    may_stop: bool,
    open: bool,
    /// The device was unregistered (`wd_data->wdd == NULL`).
    gone: bool,
}

/// A registered watchdog (`struct watchdog_core_data`).
#[derive(Debug)]
pub(crate) struct Node {
    id: u32,
    dev: Arc<dyn WatchdogDevice>,
    info: WatchdogInfo,
    state: IrqSafeSpinLock<State>,
}

static NODES: SharedRegistryLock<Vec<Arc<Node>>> = SharedRegistryLock::new(Vec::new());

/// Every registered device, by id.
pub(crate) fn nodes() -> Vec<Arc<Node>> {
    NODES.lock().clone()
}

fn node(id: u32) -> Option<Arc<Node>> {
    NODES.lock().iter().find(|n| n.id == id).cloned()
}

impl Node {
    pub(crate) fn new(id: u32, dev: Arc<dyn WatchdogDevice>) -> Arc<Self> {
        let info = dev.info();
        let running = dev.status().armed;
        Arc::new(Self {
            id,
            dev,
            info,
            state: IrqSafeSpinLock::new(State {
                timeout: info.timeout,
                active: false,
                running,
                nowayout: false,
                pinged: false,
                may_stop: false,
                open: false,
                gone: false,
            }),
        })
    }

    pub(crate) fn device(&self) -> Arc<dyn WatchdogDevice> {
        self.dev.clone()
    }

    pub(crate) fn name(&self) -> String {
        format!("watchdog{}", self.id)
    }

    fn arm(&self, s: &State) -> Result<(), FsError> {
        self.dev
            .set_timeout(s.timeout)
            .map_err(|_| FsError::InvalidData)?;
        if s.nowayout {
            self.dev.lock();
        }
        Ok(())
    }

    /// `watchdog_start`.
    fn start(&self, s: &mut State) -> Result<(), FsError> {
        if s.active {
            return Ok(());
        }
        s.pinged = true;
        self.arm(s)?;
        s.active = true;
        s.running = true;
        Ok(())
    }

    /// `watchdog_stop`.
    fn stop(&self, s: &mut State) -> Result<(), FsError> {
        if !s.active {
            return Ok(());
        }
        if s.nowayout {
            narf_console::write_str(&format!(
                "{}: nowayout prevents watchdog being stopped!\n",
                self.name()
            ));
            return Err(FsError::Busy);
        }
        self.dev.stop();
        // A timer that hardware or firmware locked goes on.
        s.running = self.dev.status().armed;
        if s.running {
            return Err(FsError::Busy);
        }
        s.active = false;
        Ok(())
    }

    /// `watchdog_ping`.
    fn ping(&self, s: &mut State) {
        if s.running {
            s.pinged = true;
            self.dev.pet();
        }
    }

    /// `watchdog_set_timeout`.
    fn set_timeout(&self, s: &mut State, secs: u32) -> Result<(), FsError> {
        let i = &self.info;
        let invalid = secs > u32::MAX / 1000
            || secs == 0
            || secs < i.min_timeout
            || (i.max_timeout != 0 && secs > i.max_timeout);
        if invalid {
            return Err(FsError::InvalidData);
        }
        let old = core::mem::replace(&mut s.timeout, secs);
        if s.running {
            if let Err(e) = self.arm(s) {
                s.timeout = old;
                return Err(e);
            }
        }
        Ok(())
    }

    /// `watchdog_get_status`.
    fn status(&self, s: &mut State) -> u32 {
        let mut v = self.info.bootstatus & option::RESET_REASONS;
        if s.may_stop {
            v |= option::MAGIC_CLOSE;
        }
        if core::mem::take(&mut s.pinged) {
            v |= option::KEEPALIVE_PING;
        }
        v
    }

    /// The state of a device that is still there.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> Result<R, FsError>) -> Result<R, FsError> {
        let mut s = self.state.lock();
        if s.gone {
            return Err(FsError::NoDevice);
        }
        f(&mut s)
    }

    /// `watchdog_open`: one opener at a time.
    pub(crate) fn open(self: &Arc<Self>) -> Result<OpenNode, FsError> {
        self.with(|s| {
            if s.open {
                return Err(FsError::Busy);
            }
            self.start(s)?;
            s.open = true;
            Ok(())
        })?;
        Ok(OpenNode(self.clone()))
    }

    /// `watchdog_release`.
    fn release(&self) {
        let _ = self.with(|s| {
            let stopped = if !s.active {
                Ok(())
            } else if core::mem::take(&mut s.may_stop) {
                self.stop(s)
            } else {
                Err(FsError::Busy)
            };
            if stopped.is_err() {
                narf_console::write_str(&format!("{}: watchdog did not stop!\n", self.name()));
                self.ping(s);
            }
            s.open = false;
            Ok(())
        });
    }

    fn write(&self, data: &[u8]) -> Result<usize, FsError> {
        if data.is_empty() {
            return Ok(0);
        }
        self.with(|s| {
            s.may_stop = data.contains(&b'V');
            self.ping(s);
            Ok(data.len())
        })
    }

    /// `watchdog_ioctl`: what to store through the argument, if anything.
    fn ioctl(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<(), FsError> {
        let read = || {
            let mut b = [0u8; 4];
            ctx.read(arg, &mut b).map(|()| u32::from_ne_bytes(b))
        };
        let write = |v: u32| ctx.write(arg, &v.to_ne_bytes());
        match cmd {
            ioc::GETSUPPORT => {
                // struct watchdog_info: options, firmware_version, identity.
                let mut b = [0u8; 40];
                b[..4].copy_from_slice(&option::SUPPORTED.to_ne_bytes());
                let id = self.info.identity.as_bytes();
                let n = id.len().min(32);
                b[8..8 + n].copy_from_slice(&id[..n]);
                self.with(|_| Ok(()))?;
                ctx.write(arg, &b)
            }
            ioc::GETSTATUS => write(self.with(|s| Ok(self.status(s)))?),
            ioc::GETBOOTSTATUS => write(self.with(|_| Ok(self.info.bootstatus))?),
            ioc::SETOPTIONS => {
                let v = read()?;
                self.with(|s| {
                    if v & ioc::DISABLE_CARD != 0 {
                        self.stop(s)?;
                    }
                    if v & ioc::ENABLE_CARD != 0 {
                        self.start(s)?;
                    }
                    Ok(())
                })
            }
            ioc::KEEPALIVE => self.with(|s| {
                self.ping(s);
                Ok(())
            }),
            ioc::SETTIMEOUT => {
                let v = read()?;
                write(self.with(|s| {
                    self.set_timeout(s, v)?;
                    self.ping(s);
                    Ok(s.timeout)
                })?)
            }
            ioc::GETTIMEOUT => write(self.with(|s| Ok(s.timeout))?),
            ioc::GETTIMELEFT if self.info.timeleft => {
                write(self.with(|_| Ok(self.dev.status().timeleft_secs))?)
            }
            ioc::GETTIMELEFT | ioc::SETPRETIMEOUT => Err(FsError::OperationNotSupported),
            ioc::GETPRETIMEOUT => write(self.with(|_| Ok(0))?),
            _ => Err(FsError::Unsupported),
        }
    }

    /// `nowayout_store`: it can be set, never cleared.
    fn store_nowayout(&self, data: &[u8]) -> Result<(), FsError> {
        let on = match data.trim_ascii() {
            b"0" => false,
            b"1" => true,
            _ => return Err(FsError::InvalidData),
        };
        self.with(|s| {
            if s.nowayout && !on {
                return Err(FsError::OperationNotPermitted);
            }
            s.nowayout = on;
            if on && s.active {
                self.dev.lock();
            }
            Ok(())
        })
    }

    /// Stop the timer behind userspace's back; `resume` or a reset follows.
    fn halt(&self) {
        let s = self.state.lock();
        if s.running && !s.gone {
            self.dev.stop();
        }
    }

    fn resume(&self) {
        let s = self.state.lock();
        if !s.gone {
            self.dev.resume();
            if s.running {
                let _ = self.arm(&s);
            }
        }
    }
}

/// An open node. Dropping it is the close.
#[derive(Debug)]
pub(crate) struct OpenNode(Arc<Node>);

impl Drop for OpenNode {
    fn drop(&mut self) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.0.release();
    }
}

fn node_stat() -> Stat {
    Stat {
        size: 0,
        blocks: 0,
        mode: Mode {
            file_type: FileType::Special,
            perms: 0o600,
        },
        mtime_cycles: 0,
    }
}

/// The file behind an open of either name of a node.
#[derive(Debug)]
struct WatchdogFile {
    open: OpenNode,
    rdev: u64,
}

impl FileOps for WatchdogFile {
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.rdev
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        char_device_inode(self.rdev)
    }
    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        node_stat()
    }
    fn is_stream(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }
    fn can_poll(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        false
    }
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async move { self.open.0.write(buf) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { self.open.0.ioctl(cmd, arg, ctx).map(|()| 0) })
    }
}

/// A node as `/dev` shows it, before anyone opens it.
#[derive(Debug)]
struct WatchdogInode {
    node: Arc<Node>,
    rdev: u64,
}

impl FileOps for WatchdogInode {
    fn rdev(&self) -> u64 {
        self.rdev
    }
    fn ino(&self) -> u64 {
        char_device_inode(self.rdev)
    }
    fn stat(&self) -> Stat {
        node_stat()
    }
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(Some(TcbArc::new(WatchdogFile {
            open: self.node.open()?,
            rdev: self.rdev,
        })))
    }
}

pub(crate) fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let (id, (major, minor)) = match name.strip_prefix("watchdog")? {
        "" => (0, MISC),
        n => {
            let id: u32 = n.parse().ok()?;
            if format!("{id}") != n {
                return None;
            }
            (id, (MAJOR, id))
        }
    };
    Some(TcbArc::new(WatchdogInode {
        node: node(id)?,
        rdev: linux_makedev(major, minor),
    }))
}

fn enumerate() -> Vec<(String, FileType)> {
    let mut out: Vec<_> = nodes()
        .iter()
        .map(|n| (n.name(), FileType::Special))
        .collect();
    if node(0).is_some() {
        out.push(("watchdog".to_string(), FileType::Special));
    }
    out
}

/// `wdt_attrs`.
fn publish(n: &Arc<Node>) {
    let name = n.name();
    let Some(k) = class_device_virtual("watchdog", &name) else {
        return;
    };
    let text = |attr, v: String| kobject_add_attr(&k, attr, move || v.clone());
    let (minor, info) = (n.id, n.info);
    text("dev", format!("{MAJOR}:{minor}\n"));
    text("options", format!("{:#x}\n", option::SUPPORTED));
    text("fw_version", "0\n".to_string());
    text("identity", format!("{}\n", info.identity));
    text("min_timeout", format!("{}\n", info.min_timeout));
    text("max_timeout", format!("{}\n", info.max_timeout));
    text("bootstatus", format!("{}\n", info.bootstatus));
    let live = |attr, show: fn(&Node, &mut State) -> String| {
        let n = n.clone();
        kobject_add_attr(&k, attr, move || {
            n.with(|s| Ok(show(&n, s))).unwrap_or_default()
        });
    };
    live("state", |_, s| {
        let state = if s.active { "active\n" } else { "inactive\n" };
        state.to_string()
    });
    live("timeout", |_, s| format!("{}\n", s.timeout));
    live("status", |n, s| format!("{:#x}\n", n.status(s)));
    if info.timeleft {
        live("timeleft", |n, _| {
            format!("{}\n", n.dev.status().timeleft_secs)
        });
    }
    let (show, store) = (n.clone(), n.clone());
    kobject_add_fallible_writable_attr(
        &k,
        "nowayout",
        move || show.with(|s| Ok(format!("{}\n", u32::from(s.nowayout)))),
        move |data| store.store_nowayout(data),
    );
    kobject_add_uevent_attr(
        &k,
        format!("MAJOR={MAJOR}\nMINOR={minor}\nDEVNAME={name}\n"),
    );
    register_char_dev_link(MAJOR, minor, "watchdog", &name);
    kobject_emit_uevent(&k, UeventAction::Add);

    // `/dev/watchdog` is a misc device in front of the first watchdog.
    if n.id == 0 {
        if let Some(k) = class_device_virtual("misc", "watchdog") {
            let (major, minor) = MISC;
            kobject_add_attr(&k, "dev", move || format!("{major}:{minor}\n"));
            kobject_add_uevent_attr(
                &k,
                format!("MAJOR={major}\nMINOR={minor}\nDEVNAME=watchdog\n"),
            );
            register_char_dev_link(major, minor, "misc", "watchdog");
            kobject_emit_uevent(&k, UeventAction::Add);
        }
    }
}

/// `watchdog_ping_work` before userspace takes over: keep alive a timer
/// that ran when its driver found it.
async fn keep_until_opened(n: Arc<Node>) {
    loop {
        let ms = {
            let s = n.state.lock();
            if s.gone || s.active || !s.running {
                return;
            }
            n.dev.pet();
            // Never without a sleep: this is a SCHED_FIFO task.
            u64::from(s.timeout).max(1) * 500
        };
        narf_time::sleep_until(narf_time::Deadline::after_ms(ms)).await;
    }
}

/// `watchdog_register_device`.
pub(crate) fn register(dev: Arc<dyn WatchdogDevice>) {
    // Opened by any program, pinged by `watchdogd` and halted by the power
    // code: all of what follows is shared.
    narf_memory::debug_assert_shared(&*dev);
    let _shared = SharedAllocScope::enter();
    let n = {
        let mut g = NODES.lock();
        if let Some(i) = g.iter().position(|n| n.dev.name() == dev.name()) {
            let n = Node::new(g[i].id, dev);
            g[i].state.lock().gone = true;
            g[i] = n.clone();
            n
        } else {
            let id = (0..).find(|id| g.iter().all(|n| n.id != *id)).unwrap_or(0);
            let n = Node::new(id, dev);
            g.push(n.clone());
            g.sort_by_key(|n| n.id);
            n
        }
    };
    register_provider(DeviceProvider {
        name: "watchdog",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
    narf_power::system::register_shutdown_hook("watchdog", || {
        for n in nodes() {
            n.halt();
        }
    });
    narf_power::device_pm::register_device_pm(
        "watchdog",
        || {
            for n in nodes() {
                n.halt();
            }
            Ok(())
        },
        || {
            for n in nodes() {
                n.resume();
            }
            Ok(())
        },
    );
    publish(&n);
    let s = *n.state.lock();
    if s.running {
        // Give it the timeout the keepalives are paced by.
        let _ = n.arm(&s);
        // `watchdogd`: any CPU, SCHED_FIFO (`sched_set_fifo`, priority 50), so
        // that neither other work nor one stuck CPU lets the timer run out.
        narf_scheduler::spawn_with_spec(
            keep_until_opened(n),
            TaskSpec {
                class: SchedClass::Realtime,
                priority: Priority(-50),
                ..TaskSpec::kernel_any()
            },
        );
    }
}

/// `watchdog_unregister_device`, with `WDOG_STOP_ON_UNREGISTER`.
pub(crate) fn unregister(name: &str) {
    let mut g = NODES.lock();
    let Some(i) = g.iter().position(|n| n.dev.name() == name) else {
        return;
    };
    let n = g.remove(i);
    drop(g);
    {
        let mut s = n.state.lock();
        if s.running {
            n.dev.stop();
        }
        s.gone = true;
    }
    let _ = class_device_unregister(&class_register("watchdog"), &n.name());
    if n.id == 0 {
        let _ = class_device_unregister(&class_register("misc"), "watchdog");
    }
}
