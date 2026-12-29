// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
// Modified 2026-12-24: rewritten in Rust for NARF; a device is published as a
// disk only while it is connected, and what a set-up holds is given back by
// the task that lets go of it last.
// Linux kernel credits: see LICENSES.md.

//! The devices (`struct nbd_device`), and how they come and go: opening one
//! makes a set-up ([`Config`]) that lives until everyone who holds it is gone,
//! that is whoever has the device open, the receivers, and the set-up itself
//! when netlink made it.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::killable::interruptible;
use narf_filesystem::stream_socket::KeptSocket;
use narf_filesystem::{devfs_block, stream_socket, FileOps, FsError};
use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::disk::Disk;
use crate::proto::{Reply, FLAG_CAN_MULTI_CONN, REPLY_LEN, REQUEST_LEN};
use crate::queue::{Answer, Config, Next, Session, State, Tick, DEFAULT_BLOCK_SIZE};
use crate::wait::{until, watching};

/// `NBD_MAJOR`.
pub const MAJOR: u32 = 43;
/// `nbds_max`: the devices there are to begin with.
const DEFAULT_DEVICES: u32 = 16;
/// `max_part`, before it is rounded up to what the minor numbers allow.
const DEFAULT_PARTITIONS: u32 = 16;
/// `DISK_MAX_PARTS` and `MINORBITS`.
const MAX_PARTITIONS: u32 = 256;
const MINOR_BITS: u32 = 20;
const SECOND: u64 = 1_000_000_000;

/// Bits of a minor number that tell the partition (`part_shift`).
static PART_SHIFT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(5);

fn part_shift() -> u32 {
    PART_SHIFT.load(core::sync::atomic::Ordering::Relaxed)
}

/// The highest number that a device may have.
pub fn max_index() -> u32 {
    ((1 << MINOR_BITS) - 1) >> part_shift()
}

struct DeviceState {
    config: Option<Arc<Config>>,
    /// Who holds `config` (`config_refs`).
    refs: usize,
    /// Who has the disk or a partition of it open (`disk_openers`): open
    /// files, mounts, swap areas and mapped devices.
    opens: usize,
    /// It goes when nothing uses it (`NBD_DESTROY_ON_DISCONNECT`).
    temporary: bool,
    /// It was told to disconnect (`NBD_DISCONNECT_REQUESTED`).
    disconnect_requested: bool,
    /// It is no longer in the table.
    gone: bool,
    /// Tasks that look for partitions, which is no use of the disk.
    scans: usize,
}

/// `struct nbd_device`.
pub struct Device {
    pub index: u32,
    pub name: &'static str,
    state: IrqSafeSpinLock<DeviceState>,
    /// Held while a set-up is changed or given up. Whoever takes it may wait.
    config_lock: Mutex<Option<TcbArc<Disk>>>,
}

impl core::fmt::Debug for Device {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Device")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// `nbd_index_idr`, by number.
static DEVICES: SharedRegistryLock<Vec<Arc<Device>>> = SharedRegistryLock::new(Vec::new());
/// Names, which outlive their devices.
static NAMES: SharedRegistryLock<Vec<(u32, &'static str)>> = SharedRegistryLock::new(Vec::new());

fn name_of(index: u32) -> &'static str {
    let mut names = NAMES.lock();
    if let Some((_, name)) = names.iter().find(|(i, _)| *i == index) {
        return name;
    }
    let name = narf_lib::shared_alloc::shared_static_str(&format!("nbd{index}"));
    names.push((index, name));
    name
}

/// Every device, by number.
pub fn devices() -> Vec<Arc<Device>> {
    DEVICES.lock().clone()
}

pub fn find(index: u32) -> Option<Arc<Device>> {
    DEVICES.lock().iter().find(|d| d.index == index).cloned()
}

/// A number without a sign or superfluous zeros.
fn number(digits: &str) -> Option<u32> {
    let plain = digits.bytes().all(|b| b.is_ascii_digit());
    let short = digits.len() == 1 || !digits.starts_with('0');
    (plain && short).then(|| digits.parse().ok()).flatten()
}

/// The device called `name`.
pub fn by_name(name: &str) -> Option<Arc<Device>> {
    find(number(name.strip_prefix("nbd")?)?)
}

/// Major and minor of the disk or partition `name`.
pub fn device_number(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("nbd")?;
    let (index, partition) = match rest.split_once('p') {
        Some((index, partition)) => (number(index)?, number(partition)?),
        None => (number(rest)?, 0),
    };
    let known = partition < 1 << part_shift() && index <= max_index();
    known.then(|| (MAJOR, index << part_shift() | partition))
}

/// The bits for the partition that `nbd.max_part` and `nbd.nbds_max` come to.
/// `None` if the minor numbers do not suffice for them.
pub(crate) fn split_minors(partitions: u32, devices: u32) -> Option<u32> {
    let shift = u32::BITS - partitions.leading_zeros();
    let fits = partitions < MAX_PARTITIONS && devices <= 1 << (MINOR_BITS - shift.min(MINOR_BITS));
    fits.then_some(shift)
}

/// `nbd_init`: read the module's parameters and make the devices. False if
/// that is not possible, and there is no such driver then.
pub fn init() -> bool {
    let args = narf_boot::args();
    let partitions = args
        .parse_value("nbd.max_part")
        .unwrap_or(DEFAULT_PARTITIONS);
    let devices = args.parse_value("nbd.nbds_max").unwrap_or(DEFAULT_DEVICES);
    let Some(shift) = split_minors(partitions, devices) else {
        let _ = writeln!(
            narf_console::Writer,
            "nbd: no driver: nbd.max_part={partitions} and nbd.nbds_max={devices} are too many"
        );
        return false;
    };
    PART_SHIFT.store(shift, core::sync::atomic::Ordering::Relaxed);
    for index in 0..devices {
        let _ = add(Some(index));
    }
    true
}

/// `nbd_dev_add`: a new device, with the lowest free number unless `index`
/// says which.
fn add(index: Option<u32>) -> Result<Arc<Device>, FsError> {
    let mut devices = DEVICES.lock();
    let taken = |index: u32| devices.iter().any(|d| d.index == index);
    let index = match index {
        Some(index) if taken(index) => return Err(FsError::AlreadyExists),
        Some(index) => index,
        None => (0..=max_index())
            .find(|&index| !taken(index))
            .ok_or(FsError::NoSpace)?,
    };
    let device = narf_lib::sync::shared_arc(Device {
        index,
        name: name_of(index),
        state: IrqSafeSpinLock::new(DeviceState {
            config: None,
            refs: 0,
            opens: 0,
            temporary: false,
            disconnect_requested: false,
            gone: false,
            scans: 0,
        }),
        config_lock: Mutex::new(None),
    });
    let at = devices.partition_point(|d| d.index < index);
    devices.insert(at, device.clone());
    Ok(device)
}

/// Everything there is to know about a new connection (`nbd_genl_connect`).
#[derive(Default)]
pub struct Setup {
    pub index: Option<u32>,
    pub bytes: Option<u64>,
    pub block_size: Option<u64>,
    /// In seconds.
    pub timeout: Option<u64>,
    pub dead_conn_timeout: Option<u64>,
    pub server_flags: Option<u32>,
    /// Go when disconnected; disconnect when closed.
    pub client_flags: Option<(bool, bool)>,
    pub sockets: Vec<TcbArc<dyn FileOps>>,
    pub backend: Option<alloc::string::String>,
    pub pid: u32,
}

impl core::fmt::Debug for Setup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Setup")
            .field("index", &self.index)
            .field("bytes", &self.bytes)
            .field("sockets", &self.sockets.len())
            .finish_non_exhaustive()
    }
}

/// `nbd_get_socket`: only a stream socket will do. It is ours from here on,
/// even if the program that gave it ends.
fn get_socket(config: &Config, file: &TcbArc<dyn FileOps>) -> Result<Arc<KeptSocket>, FsError> {
    let socket = KeptSocket::new(file.clone());
    if socket.is_none() {
        config.say("Unsupported socket: should be TCP or UNIX.");
    }
    socket.map(Arc::new).ok_or(FsError::InvalidData)
}

fn seconds(s: u64) -> u64 {
    s.saturating_mul(SECOND)
}

/// Connect a device over netlink. Gives its number.
pub async fn connect(setup: Setup) -> Result<u32, FsError> {
    let (device, config) = loop {
        let device = match setup.index {
            Some(index) => match find(index) {
                Some(device) if device.is_going() => return Err(FsError::InvalidData),
                Some(device) => device,
                None => add(Some(index))?,
            },
            None => match devices().into_iter().find(|d| d.is_unused()) {
                Some(device) => device,
                None => add(None)?,
            },
        };
        match device.take_unused() {
            Ok(config) => break (device, config),
            // Someone else was faster.
            Err(_) if setup.index.is_none() => {}
            Err(e) => return Err(e),
        }
    };
    let index = device.index;
    let result = {
        // Its last set-up may be on its way out still.
        let mut disk = device.config_lock.lock().await;
        device.connect_locked(&config, &mut disk, setup)
    };
    device.put().await;
    device.remove_if_unused();
    result.map(|()| index)
}

/// Tell the server that this is all, and let go of the set-up
/// (`nbd_genl_disconnect`).
pub async fn disconnect(index: u32) -> Result<(), FsError> {
    let device = find(index).ok_or(FsError::InvalidData)?;
    if let Some(config) = device.hold() {
        device.disconnect_and_put(&config).await;
        device.put().await;
    }
    Ok(())
}

/// Change a connected device, or give new sockets to its dead connections
/// (`nbd_genl_reconfigure`).
pub async fn reconfigure(setup: Setup) -> Result<(), FsError> {
    let device = setup.index.and_then(find).ok_or(FsError::InvalidData)?;
    let Some(config) = device.hold() else {
        return Err(FsError::InvalidData);
    };
    let result = {
        let mut disk = device.config_lock.lock().await;
        device.reconfigure_locked(&config, &mut disk, setup)
    };
    device.put().await;
    device.remove_if_unused();
    result
}

/// Has a device open, with the set-up that it had then, until this is dropped.
#[derive(Debug)]
pub struct Opener {
    device: Arc<Device>,
    pub config: Arc<Config>,
}

impl Drop for Opener {
    fn drop(&mut self) {
        self.device.close(&self.config);
    }
}

impl Device {
    /// It was told to disconnect, and goes once it has.
    fn is_going(&self) -> bool {
        let st = self.state.lock();
        st.gone || (st.temporary && st.disconnect_requested)
    }

    /// `nbd_find_get_unused` would take it.
    fn is_unused(&self) -> bool {
        let st = self.state.lock();
        st.refs == 0 && !st.temporary && !st.gone
    }

    /// There is a set-up (what `NBD_CMD_STATUS` calls connected).
    pub fn is_connected(&self) -> bool {
        self.state.lock().refs != 0
    }

    pub fn is_open(&self) -> bool {
        self.state.lock().opens != 0
    }

    /// Partitions are being looked for.
    #[cfg(feature = "kernel-test")]
    pub fn is_scanning(&self) -> bool {
        self.state.lock().scans != 0
    }

    /// The set-up, to look at.
    pub fn config(&self) -> Option<Arc<Config>> {
        self.state.lock().config.clone()
    }

    /// Make a set-up and hold it, if there is none.
    fn take_unused(&self) -> Result<Arc<Config>, FsError> {
        let mut st = self.state.lock();
        if st.gone {
            return Err(FsError::InvalidData);
        }
        if st.refs != 0 {
            return Err(FsError::Busy);
        }
        let config = Config::new(self.index, self.name);
        st.refs = 1;
        st.disconnect_requested = false;
        st.config = Some(config.clone());
        Ok(config)
    }

    /// Hold the set-up if there is one (`nbd_get_config_unlocked`).
    fn hold(&self) -> Option<Arc<Config>> {
        let mut st = self.state.lock();
        let config = st.config.clone()?;
        st.refs += 1;
        Some(config)
    }

    /// `nbd_open`.
    pub fn open(self: &Arc<Self>) -> Result<Opener, FsError> {
        let mut st = self.state.lock();
        if st.gone {
            return Err(FsError::NoDeviceAddress);
        }
        st.opens += 1;
        st.refs += 1;
        let new = || Config::new(self.index, self.name);
        Ok(Opener {
            device: self.clone(),
            config: st.config.get_or_insert_with(new).clone(),
        })
    }

    /// Open the disk of `config`. `None` if that is a former set-up.
    pub fn open_with(self: &Arc<Self>, config: &Arc<Config>) -> Option<Opener> {
        let mut st = self.state.lock();
        if !st.config.as_ref().is_some_and(|c| Arc::ptr_eq(c, config)) {
            return None;
        }
        st.opens += 1;
        st.refs += 1;
        Some(Opener {
            device: self.clone(),
            config: config.clone(),
        })
    }

    /// `nbd_release`.
    fn close(self: &Arc<Self>, config: &Config) {
        let last = {
            let mut st = self.state.lock();
            st.opens -= 1;
            st.opens == 0
        };
        if last {
            config.with(State::closed);
        }
        if self.put_early() {
            return;
        }
        let device = self.clone();
        if narf_filesystem::wait_sync_can_complete() {
            narf_filesystem::wait_sync(device.put());
        } else {
            narf_scheduler::spawn(async move { device.put().await });
        }
    }

    /// Let go of the set-up, unless this is the last hold.
    fn put_early(&self) -> bool {
        let mut st = self.state.lock();
        let more = st.refs > 1;
        if more {
            st.refs -= 1;
        }
        more
    }

    /// Let go of the set-up; whoever does so last clears up
    /// (`nbd_config_put`).
    async fn put(self: &Arc<Self>) {
        if self.put_early() {
            return;
        }
        let mut disk = self.config_lock.lock().await;
        let config = {
            let mut st = self.state.lock();
            st.refs -= 1;
            if st.refs != 0 {
                return;
            }
            st.config.take()
        };
        let Some(config) = config else {
            return;
        };
        crate::attrs::hide(self.name);
        config.with(|st, after| st.end(after));
        if let Some(disk) = disk.take() {
            self.withdraw(&disk);
        }
        drop(disk);
        self.remove_if_unused();
    }

    fn withdraw(&self, disk: &Disk) {
        if disk.resize(0) != 0 {
            devfs_block::disk_changed(self.name, false);
        }
        devfs_block::del_disk(self.name);
    }

    /// A device that goes on disconnect goes when nothing uses it any more.
    fn remove_if_unused(&self) {
        let mut devices = DEVICES.lock();
        let mut st = self.state.lock();
        if st.temporary && st.refs == 0 && st.opens == 0 && !st.gone {
            st.gone = true;
            devices.retain(|d| d.index != self.index);
        }
    }

    fn connect_locked(
        self: &Arc<Self>,
        config: &Arc<Config>,
        disk: &mut Option<TcbArc<Disk>>,
        setup: Setup,
    ) -> Result<(), FsError> {
        config.with(|st, _| st.bound = true);
        self.apply(config, disk, &setup)?;
        for file in &setup.sockets {
            let socket = get_socket(config, file)?;
            config.with(|st, _| st.add_connection(socket));
        }
        // The disk has this attribute if it was connected this way, whether a
        // name was given or not.
        let backend = setup.backend.unwrap_or_default();
        config.with(|st, _| st.backend = Some(backend));
        self.start(config, disk, setup.pid)?;
        self.state.lock().refs += 1;
        config.with(|st, _| st.self_ref = true);
        Ok(())
    }

    fn reconfigure_locked(
        self: &Arc<Self>,
        config: &Arc<Config>,
        disk: &mut Option<TcbArc<Disk>>,
        setup: Setup,
    ) -> Result<(), FsError> {
        let (running, backend) = config.read(|st| (st.bound && st.pid != 0, st.backend.clone()));
        if !running {
            config.say("not configured, cannot reconfigure");
            return Err(FsError::InvalidData);
        }
        if let Some(backend) = backend.filter(|name| !name.is_empty()) {
            if setup.backend.as_ref() != Some(&backend) {
                config.say(&format!("backend image doesn't match with {backend}"));
                return Err(FsError::InvalidData);
            }
        }
        self.apply(config, disk, &setup)?;
        for file in &setup.sockets {
            let socket = get_socket(config, file)?;
            let session = config.with(|st, after| {
                let session = st.reconnect(after, &socket)?;
                after.say(alloc::string::String::from("reconnected socket"));
                Some(session)
            });
            match session {
                Some(session) => self.serve(config, session),
                // All connections live.
                None => break,
            }
        }
        Ok(())
    }

    /// What connecting and reconfiguring set alike.
    fn apply(
        self: &Arc<Self>,
        config: &Arc<Config>,
        disk: &mut Option<TcbArc<Disk>>,
        setup: &Setup,
    ) -> Result<(), FsError> {
        // `nbd_genl_size_set`.
        let (bytes, block_size) = config.read(|st| (st.bytes, u64::from(st.block_size)));
        let new = (
            setup.bytes.unwrap_or(bytes),
            setup.block_size.unwrap_or(block_size),
        );
        if new != (bytes, block_size) {
            self.set_size(config, disk, new.0, new.1)?;
        }
        config.with(|st, _| {
            if let Some(timeout) = setup.timeout {
                st.timeout = seconds(timeout);
            }
            if let Some(timeout) = setup.dead_conn_timeout {
                st.dead_conn_timeout = seconds(timeout);
            }
            // The server does not change its mind while it is connected.
            if let Some(flags) = setup.server_flags.filter(|_| st.pid == 0) {
                st.flags = flags;
            }
            if let Some((_, on_close)) = setup.client_flags {
                st.disconnect_on_close = on_close;
            }
        });
        if let Some((temporary, _)) = setup.client_flags {
            self.state.lock().temporary = temporary;
        }
        Ok(())
    }

    /// `nbd_set_size`.
    fn set_size(
        self: &Arc<Self>,
        config: &Arc<Config>,
        disk: &mut Option<TcbArc<Disk>>,
        bytes: u64,
        block_size: u64,
    ) -> Result<(), FsError> {
        let block_size = match block_size {
            0 => u64::from(DEFAULT_BLOCK_SIZE),
            given => given,
        };
        let valid = (512..=narf_memory::PAGE_SIZE).contains(&block_size)
            && block_size.is_power_of_two()
            && i64::try_from(bytes).is_ok();
        if !valid {
            return Err(FsError::InvalidData);
        }
        let started = config.with(|st, _| {
            st.bytes = bytes;
            st.block_size = block_size as u32;
            st.pid != 0
        });
        if started {
            self.show(config, disk);
        }
        Ok(())
    }

    /// Publish the disk, or its new size.
    fn show(self: &Arc<Self>, config: &Arc<Config>, disk: &mut Option<TcbArc<Disk>>) {
        let (bytes, block_size) = config.read(|st| (st.bytes, st.block_size));
        match disk {
            Some(disk) if disk.block_size() == block_size => {
                let old = disk.resize(bytes);
                devfs_block::disk_changed(self.name, old != 0 && bytes != 0 && old != bytes);
            }
            _ => {
                if disk.take().is_some() {
                    devfs_block::del_disk(self.name);
                }
                let new = Disk::new(self, config, bytes, block_size);
                devfs_block::add_disk(self.name, new.clone());
                devfs_block::disk_changed(self.name, false);
                *disk = Some(new);
            }
        }
        // Reading takes the server's help, and the caller may be the one who
        // runs it.
        self.state.lock().scans += 1;
        let device = self.clone();
        narf_scheduler::spawn_stackful(async move {
            narf_block::registry::check_block_device(device.name);
            // `GD_NEED_PART_SCAN`.
            if part_shift() != 0 {
                devfs_block::read_partitions(device.name);
            }
            device.state.lock().scans -= 1;
        });
    }

    /// `nbd_start_device`.
    fn start(
        self: &Arc<Self>,
        config: &Arc<Config>,
        disk: &mut Option<TcbArc<Disk>>,
        pid: u32,
    ) -> Result<(), FsError> {
        let sessions = config.with(|st, after| {
            if st.pid != 0 {
                return Err(FsError::Busy);
            }
            if st.connections() == 0 {
                return Err(FsError::InvalidData);
            }
            if st.connections() > 1 && st.flags & FLAG_CAN_MULTI_CONN == 0 {
                after.say(alloc::string::String::from(
                    "server does not support multiple connections per device.",
                ));
                return Err(FsError::InvalidData);
            }
            Ok(st.start(pid))
        })?;
        for session in sessions {
            self.serve(config, session);
        }
        narf_scheduler::spawn(keep_time(self.clone(), config.clone()));
        crate::attrs::show(self.name, config);
        self.show(config, disk);
        Ok(())
    }

    /// Start the tasks of a connection. The receiver holds the set-up.
    fn serve(self: &Arc<Self>, config: &Arc<Config>, session: Session) {
        self.state.lock().refs += 1;
        let session = Arc::new(session);
        // Memory may be free only once a request has gone out and its answer is in
        // (`memalloc_noreclaim_save` in `__sock_xmit`).
        let spared = narf_memory::context::AllocFlags::MEMALLOC;
        narf_scheduler::spawn(narf_memory::context::scoped(
            spared,
            send(config.clone(), session.clone()),
        ));
        narf_scheduler::spawn(narf_memory::context::scoped(
            spared,
            receive(self.clone(), config.clone(), session),
        ));
    }

    /// `nbd_disconnect`: tell the server.
    async fn say_goodbye(&self, config: &Config) {
        self.state.lock().disconnect_requested = true;
        let all = config.with(|st, after| {
            after.say(alloc::string::String::from("NBD_DISCONNECT"));
            st.disconnect_requested = true;
            st.say_goodbye(after)
        });
        for said in all {
            // A server that does not read may never have it.
            if interruptible(said.wait()).await.is_none() {
                break;
            }
        }
    }

    /// `nbd_disconnect_and_put`.
    async fn disconnect_and_put(self: &Arc<Self>, config: &Config) {
        let held = {
            let _disk = self.config_lock.lock().await;
            self.say_goodbye(config).await;
            config.with(State::shut_down);
            config.receivers_gone().await;
            config.with(|st, after| {
                st.clear_sockets(after);
                st.bound = false;
                core::mem::take(&mut st.self_ref)
            })
        };
        if held {
            self.put().await;
        }
    }

    /// `nbd_bdev_reset`: the disk has no size any more, unless someone else is
    /// at it.
    fn reset(&self, disk: &mut Option<TcbArc<Disk>>) {
        if self.state.lock().opens > 1 {
            return;
        }
        if let Some(disk) = disk.take() {
            self.withdraw(&disk);
        }
    }

    // ── ioctl ───────────────────────────────────────────────────────────

    /// `nbd_ioctl`, for the file that `config` was opened with.
    pub async fn ioctl(
        self: &Arc<Self>,
        config: &Arc<Config>,
        cmd: u32,
        arg: u64,
        context: &dyn narf_filesystem::IoctlContext,
    ) -> Result<u64, FsError> {
        if !context.capable(CAP_SYS_ADMIN) {
            return Err(FsError::OperationNotPermitted);
        }
        let mut disk = self.config_lock.lock().await;
        // Netlink's devices are netlink's, but for getting rid of them.
        if config.read(|st| st.bound) && !matches!(cmd, NBD_DISCONNECT | NBD_CLEAR_SOCK) {
            config.say("Cannot use ioctl interface on a netlink controlled device.");
            return Err(FsError::InvalidData);
        }
        let (bytes, block_size) = config.read(|st| (st.bytes, u64::from(st.block_size)));
        match cmd {
            NBD_DISCONNECT => self.say_goodbye(config).await,
            NBD_CLEAR_SOCK => {
                let held = config.with(|st, after| {
                    st.clear_sockets(after);
                    core::mem::take(&mut st.self_ref)
                });
                self.reset(&mut disk);
                drop(disk);
                if held {
                    self.put().await;
                }
            }
            NBD_SET_SOCK => {
                let fd = i32::try_from(arg).map_err(|_| FsError::InvalidData)?;
                let socket = get_socket(config, &context.file(fd)?)?;
                let task = narf_scheduler::current_task_id().raw();
                config.with(|st, after| {
                    let owner = *st.setup_task.get_or_insert(task);
                    // Linux adds a socket to a device that runs, but nothing
                    // would receive from it.
                    if owner != task || st.pid != 0 {
                        after.say(alloc::string::String::from(
                            "Device being setup by another task",
                        ));
                        return Err(FsError::Busy);
                    }
                    st.add_connection(socket.clone());
                    Ok(())
                })?;
            }
            NBD_SET_BLKSIZE => self.set_size(config, &mut disk, bytes, arg)?,
            NBD_SET_SIZE => self.set_size(config, &mut disk, arg, block_size)?,
            NBD_SET_SIZE_BLOCKS => {
                let bytes = arg.checked_mul(block_size).ok_or(FsError::InvalidData)?;
                self.set_size(config, &mut disk, bytes, block_size)?;
            }
            NBD_SET_TIMEOUT => config.with(|st, _| st.timeout = seconds(arg)),
            NBD_SET_FLAGS => config.with(|st, _| st.flags = arg as u32),
            NBD_DO_IT => {
                self.start(config, &mut disk, context.process_id())?;
                drop(disk);
                let mut result = Ok(0);
                if interruptible(config.receivers_gone()).await.is_none() {
                    config.with(|st, after| {
                        st.shut_down(after);
                        st.clear_queue(after);
                    });
                    config.receivers_gone().await;
                    result = Err(FsError::Interrupted);
                }
                let mut disk = self.config_lock.lock().await;
                self.reset(&mut disk);
                if config.read(|st| st.disconnect_requested) {
                    result = Ok(0);
                }
                return result;
            }
            // Of no use for long.
            NBD_CLEAR_QUE | NBD_PRINT_DEBUG => {}
            _ => return Err(FsError::NotATty),
        }
        Ok(0)
    }
}

const CAP_SYS_ADMIN: u32 = 21;
const NBD_SET_SOCK: u32 = 0xab00;
const NBD_SET_BLKSIZE: u32 = 0xab01;
const NBD_SET_SIZE: u32 = 0xab02;
const NBD_DO_IT: u32 = 0xab03;
const NBD_CLEAR_SOCK: u32 = 0xab04;
const NBD_CLEAR_QUE: u32 = 0xab05;
const NBD_PRINT_DEBUG: u32 = 0xab06;
const NBD_SET_SIZE_BLOCKS: u32 = 0xab07;
const NBD_DISCONNECT: u32 = 0xab08;
const NBD_SET_TIMEOUT: u32 = 0xab09;
const NBD_SET_FLAGS: u32 = 0xab0a;

// ── tasks ───────────────────────────────────────────────────────────────

/// The sender of a connection (`nbd_send_cmd`, `send_disconnects`).
async fn send(config: Arc<Config>, s: Arc<Session>) {
    let stop = || s.link.is_dead();
    loop {
        match until(&s.link.tx, || config.next_to_send(s.conn, &s.link)).await {
            Next::Stop => return,
            Next::Goodbye(goodbye) => {
                let header = crate::proto::request(crate::proto::Op::Disconnect, 0, 0, 0);
                let pieces = |at: usize, f: &mut dyn FnMut(&[u8]) -> usize| {
                    f(&header[at..]);
                };
                let sent = stream_socket::send_all(
                    &**s.file,
                    s.link.id,
                    REQUEST_LEN,
                    false,
                    &stop,
                    &pieces,
                );
                if watching(&s.link.tx, sent).await.is_err() {
                    config.say("Send disconnect failed");
                }
                drop(goodbye);
            }
            Next::Send(sending) => {
                let data = match sending.cmd.op.is_write() {
                    true => sending.cmd.len as usize,
                    false => 0,
                };
                let pieces = |at: usize, f: &mut dyn FnMut(&[u8]) -> usize| {
                    match at.checked_sub(REQUEST_LEN) {
                        Some(at) => f(sending.cmd.outgoing(at)),
                        None => f(&sending.header[at..]),
                    };
                };
                let sent = stream_socket::send_all(
                    &**s.file,
                    s.link.id,
                    REQUEST_LEN + data,
                    false,
                    &stop,
                    &pieces,
                );
                let ok = watching(&s.link.tx, sent).await.is_ok();
                config.sent(s.conn, &s.link, &sending, ok);
            }
        }
    }
}

/// The receiver of a connection (`recv_work`).
async fn receive(device: Arc<Device>, config: Arc<Config>, s: Arc<Session>) {
    while receive_one(&config, &s).await {}
    config.receiver_returns(s.conn, &s.link);
    device.put().await;
}

/// Take one reply. `false` when no more can be expected.
async fn receive_one(config: &Config, s: &Session) -> bool {
    let stop = || s.link.is_dead();
    let (link, id) = (&s.link, s.link.id + 1);
    let mut raw = [0; REPLY_LEN];
    let mut header = |at: usize, f: &mut dyn FnMut(&mut [u8]) -> usize| {
        f(&mut raw[at..]);
    };
    let got = stream_socket::recv_exact(&**s.file, id, REPLY_LEN, &stop, &mut header);
    if let Err(e) = watching(&link.rx, got).await {
        if !config.read(State::disconnected) {
            config.say(&format!("Receive control failed (result {e:?})"));
        }
        return false;
    }
    let reply = match Reply::decode(&raw) {
        Ok(reply) => reply,
        Err(magic) => {
            config.say(&format!("Wrong magic ({magic:#x})"));
            return false;
        }
    };
    let answer = until(&link.rx, || match config.answer(s.conn, link, reply) {
        Answer::Early => None,
        answer => Some(answer),
    });
    let (slot, cmd) = match answer.await {
        Answer::Done => return true,
        Answer::Data(slot, cmd) => (slot, cmd),
        Answer::Early | Answer::Bad => return false,
    };
    let mut pieces = |at: usize, f: &mut dyn FnMut(&mut [u8]) -> usize| cmd.incoming(at, f);
    let got = stream_socket::recv_exact(&**s.file, id, cmd.len as usize, &stop, &mut pieces);
    let ok = watching(&link.rx, got).await.is_ok();
    config.received(slot, ok);
    ok
}

/// Looks after what takes too long, and after a device that is to be
/// disconnected when it is closed.
async fn keep_time(device: Arc<Device>, config: Arc<Config>) {
    loop {
        let (at, closed) = match config.tick() {
            Tick::Over => return,
            Tick::Until { at, closed } => (at, closed),
        };
        // If it is open again, closing it comes next.
        if closed && !device.is_open() {
            let (device, config) = (device.clone(), config.clone());
            // The requests under way still have their deadlines.
            narf_scheduler::spawn(async move { device.disconnect_and_put(&config).await });
        }
        config.sleep_until(at).await;
    }
}
