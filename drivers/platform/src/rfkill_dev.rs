// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/rfkill` (misc 10:242): the rfkill event and control channel.
//!
//! NetworkManager, wpa_supplicant, `systemd-rfkill` (which saves and
//! restores soft blocks across boots), the `rfkill` tool and desktop
//! airplane-mode toggles all use this node, not sysfs. Semantics follow
//! Linux `net/rfkill/core.c`:
//!
//! - Every open gets its own event queue. It starts with one `ADD` event per
//!   registered radio (`rfkill_fop_open`). Every later register,
//!   unregister and state change appends `ADD`, `DEL` or `CHANGE` to every
//!   open queue.
//! - `read` returns one `struct rfkill_event_ext` (`idx`, `type`, `op`,
//!   `soft`, `hard`, `hard_block_reasons`, 9 bytes), truncated to the
//!   caller's count and to `RFKILL_IOCTL_MAX_SIZE`, which is 8 bytes (no
//!   `hard_block_reasons`) until a program sets it. It blocks on an empty
//!   queue; `O_NONBLOCK` gets `EAGAIN`.
//! - `write` takes an event of at least 7 bytes. `RFKILL_OP_CHANGE` sets the
//!   soft block of radio `idx` when its type matches (or the type is
//!   `RFKILL_TYPE_ALL`). `RFKILL_OP_CHANGE_ALL` sets it on every radio of
//!   that type. Other ops are `EINVAL`. A hard block is reported but never
//!   cleared from here.
//! - `poll` is readable while the queue holds events, and writable otherwise.
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Poll;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat, POLL_IN, POLL_OUT};
use narf_lib::readiness::Readiness;
use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_map::TcbChunks;

/// `enum rfkill_operation`.
pub const OP_ADD: u8 = 0;
pub const OP_DEL: u8 = 1;
pub const OP_CHANGE: u8 = 2;
pub const OP_CHANGE_ALL: u8 = 3;
/// `RFKILL_TYPE_ALL`.
pub const TYPE_ALL: u8 = 0;
/// `NUM_RFKILL_TYPES`.
pub(crate) const NUM_TYPES: u8 = 9;
/// `sizeof(struct rfkill_event_ext)`.
pub const EVENT_SIZE: usize = 9;
/// `RFKILL_EVENT_SIZE_V1`.
const EVENT_SIZE_V1: usize = 8;
/// `RFKILL_HARD_BLOCK_SIGNAL`.
pub const HARD_BLOCK_SIGNAL: u8 = 1;
/// `RFKILL_IOCTL_NOINPUT` = `_IO('R', 1)`.
const IOCTL_NOINPUT: u32 = 0x5201;
/// `RFKILL_IOCTL_MAX_SIZE` = `_IOW('R', 2, __u32)`.
const IOCTL_MAX_SIZE: u32 = 0x4004_5202;
/// `MAX_RFKILL_EVENT`: with more than these outstanding, a reader gets no new
/// event until it has read some.
const QUEUE_LIMIT: usize = 1000;

/// `struct rfkill_event_ext`, host byte order as Linux copies it.
pub fn encode(idx: u32, rtype: u8, op: u8, soft: bool, hard: bool) -> [u8; EVENT_SIZE] {
    let mut event = [0; EVENT_SIZE];
    event[..4].copy_from_slice(&idx.to_ne_bytes());
    event[4] = rtype;
    event[5] = op;
    event[6] = u8::from(soft);
    event[7] = u8::from(hard);
    event[8] = if hard { HARD_BLOCK_SIGNAL } else { 0 };
    event
}

/// One open of `/dev/rfkill`.
#[derive(Debug)]
pub struct RfkillFile {
    /// Grown by whoever changes a radio, read by the program: shared.
    queue: SharedRegistryLock<VecDeque<[u8; EVENT_SIZE]>>,
    readiness: Readiness,
    max_size: AtomicUsize,
}

static READERS: SharedRegistryLock<TcbChunks<TcbWeak<RfkillFile>>> =
    SharedRegistryLock::new(TcbChunks::new());

impl RfkillFile {
    /// A new reader whose queue starts with `initial` (the `ADD` events of
    /// the radios registered now), subscribed to every later event.
    /// The caller holds the radio registry lock, so no event is lost or
    /// doubled between the snapshot and the subscription.
    pub(crate) fn open_with(initial: Vec<[u8; EVENT_SIZE]>) -> TcbArc<Self> {
        let file = TcbArc::new(Self {
            readiness: Readiness::new(if initial.is_empty() {
                POLL_OUT
            } else {
                POLL_IN
            }),
            queue: SharedRegistryLock::new(initial.into_iter().collect()),
            max_size: AtomicUsize::new(EVENT_SIZE_V1),
        });
        let mut readers = READERS.lock();
        readers.retain(|reader| reader.strong_count() > 0);
        readers.push(TcbArc::downgrade(&file));
        file
    }

    fn push(&self, event: [u8; EVENT_SIZE]) {
        {
            let mut queue = self.queue.lock();
            if queue.len() > QUEUE_LIMIT {
                return;
            }
            queue.push_back(event);
            // With the queue locked, as in `pop`: the level is of this queue.
            self.readiness.set(POLL_IN, POLL_OUT);
        }
    }

    fn pop(&self, buf: &mut [u8]) -> Option<usize> {
        let mut queue = self.queue.lock();
        let event = queue.pop_front()?;
        if queue.is_empty() {
            self.readiness.set(POLL_OUT, POLL_IN);
        }
        let size = buf
            .len()
            .min(EVENT_SIZE)
            .min(self.max_size.load(Ordering::Relaxed));
        buf[..size].copy_from_slice(&event[..size]);
        Some(size)
    }

    /// `RFKILL_IOC_MAX_SIZE`: the most that a read or write of this file
    /// transfers.
    pub(crate) fn set_max_size(&self, size: u32) -> Result<(), FsError> {
        let size = size as usize;
        if !(EVENT_SIZE_V1..=usize::from(u8::MAX)).contains(&size) {
            return Err(FsError::InvalidData);
        }
        self.max_size.store(size, Ordering::Relaxed);
        Ok(())
    }

    /// Test-only: whether every domain can read this reader and its queue.
    #[doc(hidden)]
    pub fn __is_shared(&self) -> bool {
        let queue = self.queue.lock();
        narf_memory::is_shared(self) && narf_memory::is_shared(queue.as_slices().0)
    }
}

/// Append `event` to every open reader (`rfkill_send_events`).
/// Called with the radio registry lock held, after the state changed.
pub(crate) fn broadcast(event: [u8; EVENT_SIZE]) {
    let readers: TcbChunks<TcbArc<RfkillFile>> = {
        let mut readers = READERS.lock();
        readers.retain(|reader| reader.strong_count() > 0);
        readers.iter().filter_map(TcbWeak::upgrade).collect()
    };
    for reader in readers {
        reader.push(event);
    }
}

/// A parsed write: `(idx, type, op, soft)`.
pub(crate) fn parse_write(buf: &[u8], max_size: usize) -> Result<(u32, u8, u8, bool), FsError> {
    if buf.len() < EVENT_SIZE_V1 - 1 {
        return Err(FsError::InvalidData);
    }
    let size = buf.len().min(EVENT_SIZE).min(max_size);
    let mut event = [0u8; EVENT_SIZE];
    event[..size].copy_from_slice(&buf[..size]);
    let idx = u32::from_ne_bytes(event[..4].try_into().unwrap());
    let (rtype, op, soft) = (event[4], event[5], event[6] != 0);
    if rtype >= NUM_TYPES || !matches!(op, OP_CHANGE | OP_CHANGE_ALL) {
        return Err(FsError::InvalidData);
    }
    Ok((idx, rtype, op, soft))
}

impl FileOps for RfkillFile {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let __inner = {
            Box::pin(core::future::poll_fn(move |cx| {
                if let Some(size) = self.pop(buf) {
                    return Poll::Ready(Ok(size));
                }
                // Register, then re-check under the cell: an event pushed in
                // between either is seen here or wakes this waker.
                let id = self as *const Self as u64;
                match self.readiness.arm(id, POLL_IN, cx.waker()) {
                    Poll::Ready(_) => match self.pop(buf) {
                        Some(size) => Poll::Ready(Ok(size)),
                        None => Poll::Pending,
                    },
                    Poll::Pending => Poll::Pending,
                }
            }))
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_0, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let __inner = {
            Box::pin(async move {
                let max_size = self.max_size.load(Ordering::Relaxed);
                let (idx, rtype, op, soft) = parse_write(buf, max_size)?;
                crate::rfkill::apply_user_change(idx, rtype, op == OP_CHANGE_ALL, soft);
                // What was taken, so that a program sees which version of the
                // event this kernel knows.
                Ok(buf.len().min(EVENT_SIZE).min(max_size))
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_0, __inner)
    }

    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        true
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        f(&self.readiness);
        true
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        self.readiness.mask()
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        stat()
    }

    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        narf_filesystem::devfs::linux_makedev(10, 242)
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_0
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            match cmd {
                // rfkill-input key handling is not in this kernel; the
                // request to disable it needs nothing.
                IOCTL_NOINPUT => Ok(0),
                IOCTL_MAX_SIZE => {
                    let mut size = [0u8; 4];
                    context.read(arg, &mut size)?;
                    self.set_max_size(u32::from_ne_bytes(size))?;
                    Ok(0)
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

fn stat() -> Stat {
    Stat {
        size: 0,
        blocks: 0,
        mode: Mode {
            file_type: FileType::Special,
            perms: 0o644,
        },
        mtime_cycles: 0,
    }
}

/// The stable `/dev/rfkill` inode; each `open(2)` gets its own reader.
#[derive(Debug)]
struct RfkillNode;

impl FileOps for RfkillNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn stat(&self) -> Stat {
        stat()
    }
    fn rdev(&self) -> u64 {
        narf_filesystem::devfs::linux_makedev(10, 242)
    }
    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }
    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(crate::rfkill::open_reader() as TcbArc<dyn FileOps>)
    }
}

/// Register the `/dev/rfkill` node.
pub fn register() {
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "rfkill",
        lookup: |name| (name == "rfkill").then(|| TcbArc::new(RfkillNode) as TcbArc<dyn FileOps>),
        lookup_dir: |_| None,
        enumerate: || alloc::vec![(alloc::string::String::from("rfkill"), FileType::Special)],
    });
}
