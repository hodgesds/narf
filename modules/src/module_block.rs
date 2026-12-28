// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module-backed block devices: the kernel half of the `narf_blk_*` exports.
//!
//! A loadable storage driver registers one disk per namespace with
//! [`register`]. The disk joins the ordinary block registry
//! (`narf_block::register_block_device`), so `/dev/<name>`, partition
//! scanning and filesystems reach it like any built-in disk.
//!
//! Requests are synchronous, the same shape as the built-in polled drivers
//! (`NvmeBlockSync`, `AhciBlockSync`): [`BlockDeviceSync::read`] or `write`
//! calls the module's request callback through the module call gate (its
//! load-time domain, pinned `Live`) and returns once the callback does. The
//! module moves sector data with [`copy`], between the caller's buffer and
//! either one of its own DMA buffers (PCI drivers) or module memory it hands
//! the export (USB drivers, whose transfers already copy through module
//! memory). No kernel pointer is ever handed to module text.
//!
//! One request per disk is in flight at a time, and a request larger than
//! the module's `max_blocks` is split here. On unload, [`retire_owner`]
//! fails new requests, waits out the running one, and unregisters every
//! disk before the bus context and module text go away; [`retire_token`]
//! does the same for one device when the bus retires its context.
//!
//! Over a system sleep the disks of a device whose driver registered a PM
//! callback take no new request (`module_pm`): [`hold_token`] waits for the
//! running one before the driver suspends, and [`release_token`] lets the
//! others go on after it resumed.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_block::registry::{BlockCaps, BlockDeviceSync, BlockIoError, HeldBack};
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;

/// Module request callback. Runs in the module's domain, performs the whole
/// request, and returns 0 or a negative errno.
pub type RequestFn = extern "C" fn(cookie: u64, request: u64, op: u32, lba: u64, count: u32) -> i32;

/// Read `count` blocks at `lba`: the module copies them out with [`copy`].
pub const OP_READ: u32 = 0;
/// Write `count` blocks at `lba`: the module copies them in with [`copy`].
pub const OP_WRITE: u32 = 1;
/// Drain the device's volatile write cache (`lba` and `count` are 0).
pub const OP_FLUSH: u32 = 2;

/// Completed writes may sit in a volatile cache until [`OP_FLUSH`].
pub const FLAG_VOLATILE_CACHE: u32 = 1 << 0;
/// The medium refuses writes.
pub const FLAG_READ_ONLY: u32 = 1 << 1;
const KNOWN_FLAGS: u32 = FLAG_VOLATILE_CACHE | FLAG_READ_ONLY;

/// Largest single request a module may advertise (`max_blocks * lba_size`).
pub const MAX_REQUEST_BYTES: u64 = 1 << 20;
/// Disks one module may register.
pub const MAX_DISKS_PER_OWNER: usize = 8;
/// Longest disk name (`nvme12n34`, `mmcblk0`, ...).
pub const MAX_NAME: usize = 31;
/// How long unload waits for a running request before unregistering.
const RETIRE_WAIT_NS: u64 = 5_000_000_000;
/// How long a system sleep waits for a running request.
const HOLD_MS: u64 = 30_000; // linux: n/a (Linux has no limit)
/// How long a request on a held disk waits if its caller cannot leave the CPU.
const HELD_WAIT_MS: u64 = 2_000; // linux: n/a (callers sleep in Linux)

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EBUSY: i32 = -16;
const EEXIST: i32 = -17;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;

struct Disk {
    owner: u64,
    token: u64,
    name: &'static str,
    lba_size: u32,
    capacity: u64,
    max_blocks: u32,
    flags: u32,
    request: RequestFn,
    cookie: u64,
    alive: AtomicBool,
    busy: AtomicBool,
    /// A system sleep holds new requests back.
    held: AtomicBool,
}

/// One request while its callback runs. `buf`/`len` is the caller's buffer
/// for this chunk; it is valid exactly as long as the entry exists.
struct Active {
    id: u64,
    owner: u64,
    token: u64,
    write: bool,
    buf: usize,
    len: usize,
    copying: bool,
}

static DISKS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<Disk>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static ACTIVE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Active>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// Interned disk names. The block registry keys on `&'static str`; reusing
/// the leaked string keeps load/unload cycles from leaking more.
static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

fn intern(name: &str) -> &'static str {
    let mut names = NAMES.lock();
    if let Some(existing) = names.iter().find(|n| **n == name) {
        return existing;
    }
    let leaked: &'static str = crate::leak_tcb_str(name);
    names.push(leaked);
    leaked
}

fn valid_name(name: &[u8]) -> Option<&str> {
    if name.is_empty() || name.len() > MAX_NAME || !name[0].is_ascii_lowercase() {
        return None;
    }
    if !name
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    core::str::from_utf8(name).ok()
}

/// Geometry and callback a module registers a disk with.
#[derive(Clone, Copy, Debug)]
pub struct DiskSpec {
    /// Bytes per logical block: a power of two in 512..=65536.
    pub lba_size: u32,
    /// Capacity in logical blocks.
    pub capacity: u64,
    /// Largest request the module accepts, in blocks.
    pub max_blocks: u32,
    /// `FLAG_*` bits.
    pub flags: u32,
    /// Called for every request.
    pub request: RequestFn,
    /// Passed back to `request` unchanged.
    pub cookie: u64,
}

/// Register a module-backed disk for the device behind `token`: a PCI
/// probe context or a USB one.
pub fn register(owner: u64, token: u64, name: &[u8], spec: DiskSpec) -> i32 {
    if !narf_bus::module_device_live(owner, token)
        && !narf_bus::module_usb::context_live(owner, token)
    {
        return ENODEV;
    }
    register_unchecked(owner, token, name, spec)
}

/// [`register`] without the bus-context check; the in-kernel smokes use it
/// with owner ids no module can have.
pub(crate) fn register_unchecked(owner: u64, token: u64, name: &[u8], spec: DiskSpec) -> i32 {
    let Some(name) = valid_name(name) else {
        return EINVAL;
    };
    let DiskSpec {
        lba_size,
        capacity,
        max_blocks,
        flags,
        ..
    } = spec;
    if !narf_block::is_valid_block_size(lba_size)
        || capacity == 0
        || max_blocks == 0
        || u64::from(max_blocks) * u64::from(lba_size) > MAX_REQUEST_BYTES
        || flags & !KNOWN_FLAGS != 0
    {
        return EINVAL;
    }
    let disk = {
        let mut disks = DISKS.lock();
        if disks.iter().filter(|d| d.owner == owner).count() >= MAX_DISKS_PER_OWNER {
            return ENOSPC;
        }
        if disks.iter().any(|d| d.name == name)
            || narf_block::block_devices().iter().any(|d| d.name == name)
        {
            return EEXIST;
        }
        let disk = narf_lib::tcb_arena::TcbArc::new(Disk {
            owner,
            token,
            name: intern(name),
            lba_size,
            capacity,
            max_blocks,
            flags,
            request: spec.request,
            cookie: spec.cookie,
            alive: AtomicBool::new(true),
            busy: AtomicBool::new(false),
            held: AtomicBool::new(false),
        });
        disks.push(disk.clone());
        disk
    };
    // Outside the lock: registration may read the disk (disk policy), which
    // re-enters this module's request callback.
    narf_block::register_block_device(disk.name, Arc::new(ModuleDisk(disk.clone())));
    0
}

/// The module side of one copy.
#[derive(Clone, Copy, Debug)]
pub enum Endpoint {
    /// One of the module's bus DMA buffers, at a byte offset.
    Dma { handle: u64, offset: u64 },
    /// Module memory the export was handed; `len` bytes long, readable for
    /// a read request and writable for a write request.
    Module(usize),
}

/// Copy one range of the running request. `to_request` = a read (module
/// side to the caller's buffer); otherwise a write (caller's buffer to the
/// module side). Only the module that owns the request, for the device it
/// registered the disk on, may copy, and only while the request callback
/// runs.
pub fn copy(
    owner: u64,
    token: u64,
    request: u64,
    endpoint: Endpoint,
    range: core::ops::Range<usize>,
    to_request: bool,
) -> i32 {
    let (req_off, len) = (range.start, range.end.saturating_sub(range.start));
    let (buf, write) = {
        let mut active = ACTIVE.lock();
        let Some(entry) = active
            .iter_mut()
            .find(|a| a.id == request && a.owner == owner && a.token == token)
        else {
            return EINVAL;
        };
        if entry.write == to_request || len == 0 || range.end > entry.len {
            return EINVAL;
        }
        if entry.copying {
            return EBUSY;
        }
        entry.copying = true;
        (entry.buf + req_off, entry.write)
    };
    let rc = if write {
        // SAFETY: `buf..buf+len` lies inside the caller's buffer for this
        // request (checked above). The caller is blocked inside the request
        // callback for as long as the entry exists, and `copying` excludes
        // a second concurrent copy, so this is the only access.
        let src = unsafe { core::slice::from_raw_parts(buf as *const u8, len) };
        match endpoint {
            Endpoint::Dma { handle, offset } => {
                narf_bus::module_dma_write(owner, token, handle, offset, src)
            }
            Endpoint::Module(dst) => {
                // SAFETY: the export's caller promises `len` writable bytes
                // of module memory at `dst`, disjoint from kernel buffers.
                unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, len) };
                0
            }
        }
    } else {
        // SAFETY: as above; a read request's buffer is the caller's `&mut`.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len) };
        match endpoint {
            Endpoint::Dma { handle, offset } => {
                narf_bus::module_dma_read(owner, token, handle, offset, dst)
            }
            Endpoint::Module(src) => {
                // SAFETY: the export's caller promises `len` readable bytes of
                // module memory at `src`.
                unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), len) };
                0
            }
        }
    };
    if let Some(entry) = ACTIVE.lock().iter_mut().find(|a| a.id == request) {
        entry.copying = false;
    }
    rc
}

/// Fail new requests on every disk `owner` registered, wait out a running
/// one, and unregister them. Called on unload before the bus context goes.
pub fn retire_owner(owner: u64) {
    retire_where(|d| d.owner == owner, "unload");
}

/// Retire the disks registered for one device context: the bus reports
/// every retired PCI or USB context here (unplug, reprobe, declined probe).
pub fn retire_token(owner: u64, token: u64) {
    retire_where(|d| d.owner == owner && d.token == token, "device removal");
}

fn retire_where(matches: impl Fn(&Disk) -> bool, why: &str) {
    let retired: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<Disk>> = {
        let mut disks = DISKS.lock();
        let mut retired = narf_lib::tcb_arena::TcbVec::new();
        disks.retain(|d| {
            if matches(d) {
                retired.push(d.clone());
                false
            } else {
                true
            }
        });
        retired
    };
    for disk in &retired {
        disk.alive.store(false, Ordering::Release);
    }
    // A request that a sleep holds back fails now.
    release(&retired);
    for disk in &retired {
        let idle = narf_scheduler::responsive_spin_until(
            || !disk.busy.load(Ordering::Acquire),
            narf_time::Deadline::after_ns(RETIRE_WAIT_NS),
        );
        if !idle {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  modules: {} still has a block request running at {why}",
                disk.name
            );
        }
        narf_block::unregister_block_device(disk.name);
    }
}

type Disks = narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<Disk>>;

fn disks_of(owner: u64, token: u64) -> Disks {
    let mut found = Disks::new();
    for disk in DISKS.lock().iter() {
        if disk.owner == owner && disk.token == token {
            found.push(disk.clone());
        }
    }
    found
}

/// Have new requests to the disks of one device wait, and wait for the end of a
/// running one (`usb_stor_suspend` takes `dev_mutex`). False if that one does
/// not end; the disks take requests again then.
pub async fn hold_token(owner: u64, token: u64) -> bool {
    let disks = disks_of(owner, token);
    for disk in &disks {
        disk.held.store(true, Ordering::SeqCst);
    }
    let deadline = narf_time::Deadline::after_ms(HOLD_MS);
    while disks.iter().any(|d| d.busy.load(Ordering::SeqCst)) {
        if deadline.expired() {
            release(&disks);
            return false;
        }
        narf_time::sleep_ms(1).await;
    }
    true
}

/// End [`hold_token`].
pub fn release_token(owner: u64, token: u64) {
    release(&disks_of(owner, token));
}

fn release(disks: &Disks) {
    for disk in disks {
        disk.held.store(false, Ordering::SeqCst);
    }
    RELEASED.wake(1);
}

/// Woken when a held disk takes requests again.
static RELEASED: WaitQueue = WaitQueue::new();
static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);

/// The wait of [`BlockDeviceSync::held_back`].
struct Released {
    disk: narf_lib::tcb_arena::TcbArc<Disk>,
    id: u64,
}

impl Future for Released {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Registered before the look, so the release is not missed.
        RELEASED
            .arm(self.id, 1, cx.waker(), || {
                u32::from(!self.disk.held.load(Ordering::SeqCst))
            })
            .map(|_| ())
    }
}

impl Drop for Released {
    fn drop(&mut self) {
        RELEASED.disarm(self.id);
    }
}

fn errno_to_io(rc: i32) -> BlockIoError {
    match rc {
        ENODEV => BlockIoError::DeviceRemoved,
        EROFS => BlockIoError::ReadOnly,
        _ => BlockIoError::DriverError,
    }
}

/// The device of a disk, kept awake for one request (`scsi_autopm_get_device`).
struct Awake {
    /// The device is a USB one, which runtime PM may suspend.
    usb: Option<(u64, u64)>,
}

impl Awake {
    fn new(disk: &Disk) -> Result<Self, BlockIoError> {
        let (owner, token) = (disk.owner, disk.token);
        let awake = match narf_bus::module_usb::autopm_get_now(owner, token) {
            // Not a USB device, or one that is gone, as the request finds out.
            ENODEV => return Ok(Self { usb: None }),
            rc if rc < 0 => return Err(errno_to_io(rc)),
            rc => (
                rc != 0,
                Self {
                    usb: Some((owner, token)),
                },
            ),
        };
        match awake {
            // Its driver has yet to take it up again.
            (true, _) if !crate::module_pm::resume_after_reset(owner, token) => {
                Err(BlockIoError::DriverError)
            }
            (_, awake) => Ok(awake),
        }
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        if let Some((owner, token)) = self.usb {
            let _ = narf_bus::module_usb::autopm_put(owner, token);
        }
    }
}

struct ModuleDisk(narf_lib::tcb_arena::TcbArc<Disk>);

impl core::fmt::Debug for ModuleDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleDisk")
            .field("name", &self.0.name)
            .field("owner", &self.0.owner)
            .finish()
    }
}

impl ModuleDisk {
    /// Take the disk for one request, once no other runs and no system sleep
    /// holds it. A caller that the sleep itself waits for fails at once, and one
    /// that cannot leave its CPU after a while.
    fn take(&self) -> Result<(), BlockIoError> {
        let disk = &self.0;
        let deadline = narf_time::Deadline::after_ms(HELD_WAIT_MS);
        loop {
            while disk
                .busy
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
                .is_err()
            {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            let alive = disk.alive.load(Ordering::Acquire);
            if alive && !disk.held.load(Ordering::SeqCst) {
                return Ok(());
            }
            disk.busy.store(false, Ordering::Release);
            if !alive {
                return Err(BlockIoError::DeviceRemoved);
            }
            while disk.held.load(Ordering::SeqCst) {
                if narf_power::device_pm::in_transition() {
                    return Err(BlockIoError::DriverError);
                }
                if !narf_scheduler::cooperative_yield() {
                    if deadline.expired() {
                        return Err(BlockIoError::DriverError);
                    }
                    narf_lib::sync::service_masked_spin();
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Run one request (at most `max_blocks`) through the module.
    fn submit(
        &self,
        op: u32,
        lba: u64,
        count: u32,
        buf: usize,
        len: usize,
    ) -> Result<(), BlockIoError> {
        let disk = &self.0;
        // A request issued from inside this module's own context (disk policy
        // reading the disk while the probe registers it) is already pinned and
        // in the module's domain, so it skips the gate. It still takes the
        // per-disk slot: no export a request callback can reach reads a disk,
        // so the slot is never held by the same call chain.
        let nested = crate::symbols::current_execution_id().0 == disk.owner;
        self.take()?;
        let awake = match Awake::new(disk) {
            Ok(awake) => awake,
            Err(e) => {
                disk.busy.store(false, Ordering::Release);
                return Err(e);
            }
        };
        let id = NEXT_REQUEST.fetch_add(1, Ordering::Relaxed);
        ACTIVE.lock().push(Active {
            id,
            owner: disk.owner,
            token: disk.token,
            write: op == OP_WRITE,
            buf,
            len,
            copying: false,
        });
        let (request, cookie) = (disk.request, disk.cookie);
        let rc = if nested {
            request(cookie, id, op, lba, count)
        } else {
            crate::call_in_module_context(disk.owner, || request(cookie, id, op, lba, count))
        };
        ACTIVE.lock().retain(|a| a.id != id);
        drop(awake);
        disk.busy.store(false, Ordering::Release);
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_io(rc))
        }
    }

    fn transfer(
        &self,
        op: u32,
        lba: u64,
        n_blocks: u16,
        buf: usize,
        buf_len: usize,
    ) -> Result<(), BlockIoError> {
        let disk = &self.0;
        let n = u64::from(n_blocks);
        if n == 0 {
            return Ok(());
        }
        if lba.checked_add(n).is_none_or(|end| end > disk.capacity) {
            return Err(BlockIoError::OutOfRange);
        }
        let block = disk.lba_size as usize;
        if buf_len < n as usize * block {
            return Err(BlockIoError::BufferTooSmall);
        }
        let mut done = 0u64;
        while done < n {
            let count = (n - done).min(u64::from(disk.max_blocks));
            let off = done as usize * block;
            self.submit(
                op,
                lba + done,
                count as u32,
                buf + off,
                count as usize * block,
            )?;
            done += count;
        }
        Ok(())
    }
}

impl BlockDeviceSync for ModuleDisk {
    fn lba_size(&self) -> u32 {
        self.0.lba_size
    }

    fn capacity(&self) -> u64 {
        self.0.capacity
    }

    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.transfer(OP_READ, lba, n_blocks, out.as_mut_ptr() as usize, out.len())
    }

    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        if self.0.flags & FLAG_READ_ONLY != 0 {
            return Err(BlockIoError::ReadOnly);
        }
        self.transfer(OP_WRITE, lba, n_blocks, data.as_ptr() as usize, data.len())
    }

    fn is_read_only(&self) -> bool {
        self.0.flags & FLAG_READ_ONLY != 0
    }

    fn flush(&self) -> Result<(), BlockIoError> {
        if self.0.flags & FLAG_VOLATILE_CACHE == 0 {
            return Ok(());
        }
        self.submit(OP_FLUSH, 0, 0, 0, 0)
    }

    fn held_back(&self) -> Option<HeldBack> {
        if !self.0.held.load(Ordering::SeqCst) {
            return None;
        }
        Some(Box::pin(Released {
            disk: self.0.clone(),
            id: NEXT_WAITER.fetch_add(1, Ordering::Relaxed),
        }))
    }

    fn has_real_flush(&self) -> bool {
        self.0.flags & FLAG_VOLATILE_CACHE != 0
    }

    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: self.0.flags & FLAG_VOLATILE_CACHE != 0,
            fua: false,
        }
    }
}

/// The module that owns the disk named `name`, if one is registered.
/// The mount layer resolves a mount source (`/dev/<name>`) through
/// this to pin the owner while the mount holds the disk — Linux
/// `bdev.c:994` (`try_module_get(disk->fops->owner)` on open).
pub fn owner_of_disk(name: &str) -> Option<u64> {
    DISKS
        .lock()
        .iter()
        .find(|d| d.name == name)
        .map(|d| d.owner)
}

/// Whether a sleep holds back every disk of one device, which has at least one
/// (test introspection).
pub fn __held_for_test(owner: u64, token: u64) -> bool {
    let disks = disks_of(owner, token);
    !disks.is_empty() && disks.iter().all(|d| d.held.load(Ordering::SeqCst))
}

/// Disks `owner` has registered (test introspection).
pub fn __disk_count_for_test(owner: u64) -> usize {
    DISKS.lock().iter().filter(|d| d.owner == owner).count()
}

#[doc(hidden)]
#[path = "module_block_tests.rs"]
mod tests;
