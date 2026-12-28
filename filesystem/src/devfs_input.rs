// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/` subdirectory and per-device event-file nodes.
//!
//! Bridges the `narf-input` evdev event-routing layer (Wave 12) to
//! userspace.  Each registered `DeviceId` in the global `ROUTER` is
//! exposed as `/dev/input/eventN` where N = `DeviceId.0 - 1` (ids
//! start at 1 and are issued monotonically).
//!
//! Linux reference: `drivers/input/evdev.c`
//!   — `evdev_read` (line ~441): block until events available, then
//!     drain the per-client ring into the user buffer in fixed-size
//!     `input_event` chunks.
//!
//! # ABI
//!
//! On the wire each read/write returns a multiple of the **24-byte**
//! Linux `struct input_event` (64-bit kernel layout) so unmodified
//! evdev programs (evtest, libinput) work unchanged.  The internal
//! `EvdevEvent` stays 16 bytes; `read` packs each into a 24-byte Linux
//! record and `write` unpacks the 24-byte records back.
//!
//! ```c
//! struct input_event {
//!     struct timeval time;  // { long tv_sec; long tv_usec; } = 16 bytes
//!     __u16 type; __u16 code; __s32 value;   // 8 bytes
//! };                                          // 24 bytes total
//! ```
//!
//! Each open has its own queue. A read of an empty one is would-block:
//! `-EAGAIN` on an O_NONBLOCK fd, otherwise the syscall layer parks the
//! reader on the queue's readiness until an event arrives.
//!
//! # Layout
//!
//! ```text
//! /dev/input/
//!   event0   ← DeviceId(1), bound to ROUTER
//!   event1   ← DeviceId(2)
//!   ...
//!   js0      ← the first device that is a joystick
//!   mouse0   ← the first that points at something
//!   mice     ← all of those
//! ```
//!
//! The `EVIOC*` ioctls are in [`evdev_ioctl`], `js*`, `mouse*` and `mice` in
//! [`legacy`], `/dev/uinput` in [`uinput`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::mem;
use narf_lib::tcb_arena::TcbVec;

use narf_input::evdev::{
    syn, DeviceCaps, DeviceId, EvdevEvent, EventClock, EventType, Reader, ROUTER,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::devfs::{runtime_renames, RuntimeName};
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

mod evdev_ioctl;
pub(crate) mod evdev_tests;
pub(crate) mod legacy;
mod legacy_tests;
mod uinput;
pub(crate) mod uinput_tests;

pub use uinput::UinputControlFile;

use legacy::LegacyNode;

/// Owner and permission bits of one `/dev/input` node.
#[derive(Clone, Copy)]
struct NodeMeta {
    uid: u32,
    gid: u32,
    perms: u16,
}

/// Which node a [`NodeMeta`] is of. All but `mice` are named by their
/// device, since `jsN` and `mouseN` may be another's later on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKey {
    Event(DeviceId),
    Joystick(DeviceId),
    Mouse(DeviceId),
    Mice,
}

impl NodeKey {
    /// Linux `drivers/input/evdev.c` creates event nodes root-owned at 0660;
    /// udev assigns the `input` group afterwards. The other nodes have
    /// devtmpfs's own 0600 until then.
    fn default_meta(self) -> NodeMeta {
        let perms = match self {
            Self::Event(_) => 0o660,
            Self::Joystick(_) | Self::Mouse(_) | Self::Mice => 0o600,
        };
        NodeMeta {
            uid: 0,
            gid: 0,
            perms,
        }
    }
}

/// Per-node ownership and permissions. A node absent from the table carries
/// [`NodeKey::default_meta`].
///
/// This CANNOT live on `InputEventFile`: every `open("/dev/input/eventN")`
/// builds a fresh one (see the type's docs), so a chown recorded on the
/// instance would vanish when udev's fd closed and be invisible to the next
/// opener. Linux keeps it on the inode; this table is that inode state.
///
/// Why it matters: udev applies `GROUP="input", MODE="0660"` to every evdev
/// node (50-udev-default.rules). Without a writable owner, `set_owners`
/// returned the trait default `Unsupported`, which udev reported as
///
/// ```text
/// event1: Failed to set owner/mode of /dev/input/event1 to uid=0,
///         gid=104, mode=0660: Operation not supported
/// ```
///
/// and the node stayed root:root. The mode was already 0660, so the failure
/// looked cosmetic — but 0660 root:root is unopenable by the compositor
/// running as uid 1000, which is the same shape as the DRM-node EACCES that
/// supplementary-group DAC support was added for.
///
/// Entries are never removed. That is safe only because `narf-input` issues
/// device ids monotonically and never recycles them, so a replugged device
/// gets a fresh node rather than inheriting the previous occupant's uid/gid —
/// an invariant pinned by `smoke_evdev_device_ids_are_never_recycled`.
static EVDEV_NODE_META: IrqSafeSpinLock<TcbVec<(NodeKey, NodeMeta)>> =
    IrqSafeSpinLock::new(TcbVec::new());

fn node_meta(node: NodeKey) -> NodeMeta {
    EVDEV_NODE_META
        .lock()
        .iter()
        .find(|(key, _)| *key == node)
        .map_or_else(|| node.default_meta(), |(_, meta)| *meta)
}

fn node_meta_update(node: NodeKey, f: impl FnOnce(&mut NodeMeta)) {
    let mut table = EVDEV_NODE_META.lock();
    if let Some(entry) = table.iter_mut().find(|(key, _)| *key == node) {
        f(&mut entry.1);
        return;
    }
    let mut meta = node.default_meta();
    f(&mut meta);
    table.push((node, meta));
}

// ── Event-record sizes ────────────────────────────────────────────────────────

/// In-memory size of one internal `EvdevEvent` (16 bytes).
/// `size_of::<EvdevEvent>()` = 8 (time) + 2 (type) + 2 (code) + 4 (value).
const EVDEV_EVENT_SIZE: usize = mem::size_of::<EvdevEvent>();

// The internal event must stay 16 bytes; the wire format is the 24-byte
// Linux record built by `pack_linux_event`.  This const assertion fails
// the build if the internal layout ever drifts.
const _: () = assert!(EVDEV_EVENT_SIZE == 16);

/// Wire size of one Linux `struct input_event` on a 64-bit kernel (24 bytes):
/// `timeval` (2 × 8-byte long = 16) + type (2) + code (2) + value (4).
/// Ref: `include/uapi/linux/input.h` `struct input_event`.
pub(crate) const LINUX_INPUT_EVENT_SIZE: usize = 24;

// ── Linux input_event packing ─────────────────────────────────────────────────

/// Pack one internal `EvdevEvent` into a 24-byte Linux `input_event`.
///
/// The internal `time` is monotonic **nanoseconds** (`narf_time::monotonic_ns`);
/// we split it into the `timeval` seconds/microseconds fields:
/// `tv_sec = ns / 1e9`, `tv_usec = (ns % 1e9) / 1000`.
///
/// Getting the UNIT right matters: libinput derives pointer velocity from the
/// time delta between consecutive events. If `time` were raw TSC cycles
/// (~3.3e9/s) packed as if it were microseconds, every dt would be ~3300×
/// too large, velocity ~3300× too small, and the pointer-accel curve would
/// map it to ~0 px — input is read but the cursor never moves.
fn pack_linux_event(ev: &EvdevEvent) -> [u8; LINUX_INPUT_EVENT_SIZE] {
    pack_record(ev.time, ev.type_ as u16, ev.code, ev.value)
}

/// [`pack_linux_event`] for a type that is not a device's, which only
/// `/dev/uinput` has.
fn pack_record(time: u64, type_: u16, code: u16, value: i32) -> [u8; LINUX_INPUT_EVENT_SIZE] {
    let mut out = [0u8; LINUX_INPUT_EVENT_SIZE];
    let tv_sec = (time / 1_000_000_000) as i64;
    let tv_usec = ((time % 1_000_000_000) / 1_000) as i64;
    out[0..8].copy_from_slice(&tv_sec.to_le_bytes());
    out[8..16].copy_from_slice(&tv_usec.to_le_bytes());
    out[16..18].copy_from_slice(&type_.to_le_bytes());
    out[18..20].copy_from_slice(&code.to_le_bytes());
    out[20..24].copy_from_slice(&value.to_le_bytes());
    out
}

/// Unpack a 24-byte Linux `input_event` into an internal `EvdevEvent`.
///
/// Returns `None` if the `type` field is not a recognised `EV_*` code.
/// The `timeval` is collapsed back to a monotonic-ns u64
/// (`tv_sec * 1e9 + tv_usec * 1000`); uinput callers normally zero it and
/// let the kernel timestamp, but we preserve whatever they sent.
fn unpack_linux_event(buf: &[u8]) -> Option<EvdevEvent> {
    if buf.len() < LINUX_INPUT_EVENT_SIZE {
        return None;
    }
    let tv_sec = i64::from_le_bytes(buf[0..8].try_into().ok()?);
    let tv_usec = i64::from_le_bytes(buf[8..16].try_into().ok()?);
    let raw_type = u16::from_le_bytes(buf[16..18].try_into().ok()?);
    let code = u16::from_le_bytes(buf[18..20].try_into().ok()?);
    let value = i32::from_le_bytes(buf[20..24].try_into().ok()?);
    let type_ = EventType::from_raw(raw_type)?;
    let time = (tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add((tv_usec as u64).wrapping_mul(1_000));
    Some(EvdevEvent {
        time,
        type_,
        code,
        value,
    })
}

/// Whether the device declares event type `type_`.
fn has_type(caps: &DeviceCaps, type_: EventType) -> bool {
    caps.evbit & (1 << (type_ as u16)) != 0
}

// ── EVIOC* ioctl decoding ─────────────────────────────────────────────────────

/// Linux `_IOC` field accessors.  An ioctl `cmd` packs
/// `dir(2) | size(14) | type(8) | nr(8)`.
/// Ref: `include/uapi/asm-generic/ioctl.h`.
mod ioc {
    pub const fn dir(cmd: u32) -> u32 {
        (cmd >> 30) & 0x3
    }
    pub const fn size(cmd: u32) -> u32 {
        (cmd >> 16) & 0x3FFF
    }
    pub const fn typ(cmd: u32) -> u32 {
        (cmd >> 8) & 0xFF
    }
    pub const fn nr(cmd: u32) -> u32 {
        cmd & 0xFF
    }
}

/// evdev ioctl type byte (`'E'`).  Ref: `include/uapi/linux/input.h`.
const EVIOC_TYPE: u32 = b'E' as u32;

/// Render an identity string the way the string `EVIOCG*` ioctls do:
/// bytes plus a trailing NUL, truncated by the caller to the user's
/// requested length. An empty stored string falls back so a device
/// never reports an empty name.
fn identity_bytes(value: &str, fallback: &str) -> Vec<u8> {
    let text = if value.is_empty() { fallback } else { value };
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    bytes
}

// ── InputEventFile ────────────────────────────────────────────────────────────

/// Whether the underlying device was created by uinput or by a
/// hardware driver. `write()` differs by kind: uinput files accept
/// event injection; hardware files accept only the output records
/// of `write_hardware_led`. The kind also keys the
/// `/dev/input/by-*` alias naming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Hardware,
    UserDevice,
}

/// `/dev/input/eventN`: one open of it (Linux `struct evdev_client`), or the
/// prototype a devfs lookup returns.
///
/// The prototype has no client, so a `stat` or an `O_PATH` open neither
/// takes the events waiting for the first real opener nor counts as a
/// reader of the device. `open(2)` turns it into a client through
/// [`FileOps::open_instance_checked`].
///
/// Ref: `evdev.c` `struct evdev_client` (line 36).
pub struct InputEventFile {
    device_id: DeviceId,
    /// Minor number (0-based index) — stored for `stat()`.
    event_num: u32,
    kind: DeviceKind,
    /// This open's client: its queue, masks, clock, grab and poll state.
    /// `None` on the prototype.
    reader: Option<Reader>,
}

impl core::fmt::Debug for InputEventFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InputEventFile")
            .field("device_id", &self.device_id)
            .field("event_num", &self.event_num)
            .field("kind", &self.kind)
            .field("open", &self.reader.is_some())
            .finish()
    }
}

impl InputEventFile {
    /// Create a new file bound to `device_id`, as `open(2)` does
    /// (`evdev_open`).
    ///
    /// Returns `None` if the device is not found in `ROUTER` (e.g.
    /// it was removed between enumeration and open).
    pub fn open(device_id: DeviceId, kind: DeviceKind) -> Option<Self> {
        let reader = ROUTER.open_reader(device_id)?;
        // A Linux client's timestamps are CLOCK_REALTIME until
        // EVIOCSCLOCKID says otherwise.
        reader.start_on_clock(EventClock::Realtime);
        Some(Self {
            device_id,
            event_num: device_id.0.saturating_sub(1),
            kind,
            reader: Some(reader),
        })
    }

    /// The node itself, without a client. `None` if there is no such
    /// device.
    fn prototype(device_id: DeviceId, kind: DeviceKind) -> Option<Self> {
        ROUTER.device_ids().contains(&device_id).then(|| Self {
            device_id,
            event_num: device_id.0.saturating_sub(1),
            kind,
            reader: None,
        })
    }

    /// End this client, if it has effects its driver has to be told to
    /// erase, and return the telling.
    fn take_effects(&mut self) -> Option<impl Future<Output = ()> + Send + 'static> {
        let node = {
            let reader = self.reader.as_ref().filter(|reader| reader.is_valid())?;
            let left = reader
                .node()
                .ff()
                .is_some_and(|ff| ff.disown(reader.client_id()));
            left.then(|| Arc::clone(reader.node()))?
        };
        // The client is gone, whatever its effects still wait for.
        self.reader = None;
        Some(async move {
            if let Some(ff) = node.ff() {
                ff.flush_closed().await;
            }
        })
    }

    fn reader(&self) -> Result<&Reader, FsError> {
        // Only an O_PATH descriptor has no client, and the syscall layer
        // refuses I/O on those first.
        self.reader.as_ref().ok_or(FsError::BadFd)
    }

    /// `evdev_read`, short of the wait: whole events only, `-ENODEV` once
    /// the device is gone or this client revoked, would-block while the
    /// queue is empty.
    fn read_events(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        let reader = self.reader()?;
        if !buf.is_empty() && buf.len() < LINUX_INPUT_EVENT_SIZE {
            return Err(FsError::InvalidData);
        }
        if !reader.is_valid() || reader.is_revoked() {
            return Err(FsError::NoDevice);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut read = 0;
        for record in buf.chunks_exact_mut(LINUX_INPUT_EVENT_SIZE) {
            let Some(event) = reader.read_event() else {
                break;
            };
            record.copy_from_slice(&pack_linux_event(&event));
            read += LINUX_INPUT_EVENT_SIZE;
        }
        if read == 0 {
            return Err(FsError::WouldBlock);
        }
        Ok(read)
    }
}

impl FileOps for InputEventFile {
    /// Read queued events into `buf` as 24-byte Linux `input_event`
    /// records. An empty queue is `WouldBlock`: `-EAGAIN` for an
    /// `O_NONBLOCK` caller, while a blocking read parks on this client's
    /// readiness and comes back for the event itself, so each event is
    /// delivered once. `offset` is ignored (event stream, not seekable).
    ///
    /// Ref: `evdev.c::evdev_read`.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let result = self.read_events(buf);
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// Write events into the device.
    ///
    /// UserDevice (uinput) files accept a buffer of 24-byte Linux
    /// `input_event` records, unpack each into an internal
    /// `EvdevEvent`, and inject them via `ROUTER.dispatch` — that
    /// injection is the uinput contract. Records with an
    /// unrecognised `EV_*` type are skipped but still counted as
    /// consumed (Linux uinput is equally lenient).
    ///
    /// Hardware devices take the narrow exception in
    /// [`Self::write_hardware_led`]: LED, sound and force-feedback records.
    /// Arbitrary input injection into a hardware device stays
    /// impossible — the pre-#768 blanket denial is preserved for
    /// everything except that one path. (Linux's own `evdev_write`
    /// injects any event type into hardware devices; NARF
    /// deliberately narrows this, with access already gated by the
    /// device node's permissions.)
    ///
    /// Ref: `uinput.c::uinput_write` (line ~502);
    /// `evdev.c::evdev_write` + `input.c::input_inject_event`.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                let reader = self.reader()?;
                if !reader.is_valid() || reader.is_revoked() {
                    return Err(FsError::NoDevice);
                }
                if self.kind == DeviceKind::Hardware {
                    return self.write_hardware_led(buf);
                }
                if buf.len() % LINUX_INPUT_EVENT_SIZE != 0 {
                    return Err(FsError::InvalidPath);
                }
                let mut consumed = 0usize;
                let count = buf.len() / LINUX_INPUT_EVENT_SIZE;
                for i in 0..count {
                    let src = &buf[i * LINUX_INPUT_EVENT_SIZE..(i + 1) * LINUX_INPUT_EVENT_SIZE];
                    if let Some(mut ev) = unpack_linux_event(src) {
                        // `input_event` stamps it; the writer's clock may be
                        // any.
                        ev.time = narf_time::monotonic_ns();
                        ROUTER.dispatch(self.device_id, ev);
                    }
                    consumed += LINUX_INPUT_EVENT_SIZE;
                }
                Ok(consumed)
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// The hardware-device write path: what a client may send *to* a
    /// device, keyboard LEDs, sounds and force feedback, and nothing else.
    ///
    /// The buffer must consist solely of `EV_LED` and `EV_SND` records for
    /// LEDs and sounds the device declares, and `EV_FF` records (play or
    /// stop an effect, set the gain) for a device that has effects, with the
    /// `SYN_REPORT`s that make them readable to other clients. The whole
    /// buffer is validated before any record is dispatched, so a denied
    /// write changes no state. Anything else — an `EV_KEY` record above
    /// all, a mixed buffer, a code the device does not declare, any record
    /// for a device with no such outputs, or a malformed length — is
    /// `PermissionDenied`. Another client's grab does not matter: the
    /// clients of a device are one `input_handle`. Accepted records flow
    /// through `ROUTER.dispatch`, which updates the core's state, plays the
    /// effects and fires the producer's output hook.
    fn write_hardware_led(&self, buf: &[u8]) -> Result<usize, FsError> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        if buf.len() % LINUX_INPUT_EVENT_SIZE != 0 {
            return Err(FsError::PermissionDenied);
        }
        let caps = ROUTER.caps(self.device_id).ok_or(FsError::NotFound)?;
        let mut events = Vec::with_capacity(buf.len() / LINUX_INPUT_EVENT_SIZE);
        for record in buf.chunks_exact(LINUX_INPUT_EVENT_SIZE) {
            let mut ev = unpack_linux_event(record).ok_or(FsError::PermissionDenied)?;
            let allowed = match ev.type_ {
                EventType::Led => caps.ledbit.get(ev.code),
                EventType::Snd => caps.sndbit.get(ev.code),
                EventType::Ff => has_type(&caps, EventType::Ff),
                // On its own too: some programs write an event at a time.
                EventType::Syn => {
                    let outputs = [EventType::Led, EventType::Snd, EventType::Ff];
                    ev.code == syn::SYN_REPORT
                        && outputs.iter().any(|&type_| has_type(&caps, type_))
                }
                _ => false,
            };
            if !allowed {
                return Err(FsError::PermissionDenied);
            }
            // `input_inject_event` stamps events itself.
            ev.time = narf_time::monotonic_ns();
            events.push(ev);
        }
        for ev in events {
            ROUTER.dispatch(self.device_id, ev);
        }
        Ok(buf.len())
    }

    /// Stat: character device, mode 0o060660 (device file, input group
    /// convention rw-rw----).  Major 13 = Linux input (evdev) major.
    ///
    /// Ref: Linux `drivers/input/evdev.c` — evdev uses major 13.
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let meta = node_meta(NodeKey::Event(self.device_id));
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                // 0o060660: device file (0o060000) | rw-rw---- (0o660).
                // Linux assigns gid=input (typically 999) and mode 0660.
                // Read from the shared node table so a udev chmod sticks.
                perms: meta.perms,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let meta = node_meta(NodeKey::Event(self.device_id));
        (meta.uid, meta.gid)
    }

    /// `chown` — udev's `GROUP="input"` assignment. Persisted in
    /// [`EVDEV_NODE_META`] so it survives this fd's close and is visible to
    /// the compositor's later open.
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            node_meta_update(NodeKey::Event(self.device_id), |meta| {
                meta.uid = uid;
                meta.gid = gid;
            });
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// `chmod` — udev's `MODE="0660"`. Masked to the permission bits;
    /// the file type is fixed by the node.
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            node_meta_update(NodeKey::Event(self.device_id), |meta| {
                meta.perms = perms & 0o7777;
            });
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        // Linux INPUT_MAJOR = 13; evdev minors start at 64 (event<N> = 64+N).
        // dev_t = (major << 8) | minor for this small-number range. libinput
        // matches this against udev's MAJOR:MINOR for the opened fd.
        let major = 13u64;
        let minor = 64 + self.event_num as u64;
        (major << 8) | minor
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// `evdev_poll`: readable while this client has events queued, writable
    /// while the device exists, `POLLHUP | POLLERR` once it is gone or the
    /// client revoked.
    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.reader.as_ref().map_or(0, |r| r.readiness().mask())
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        match self.reader.as_ref().map(Reader::readiness) {
            Some(cell) => {
                f(cell);
                true
            }
            None => false,
        }
    }

    /// The read path answers at once — events or would-block — so `sys_read`
    /// polls it once and parks on the readiness cell.
    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    /// An event stream: no file position (`stream_open`).
    fn is_stream(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        self.open_instance_checked(false).ok().flatten()
    }

    /// `evdev_open`: a fresh client, or `-ENODEV` when the device went away
    /// after the lookup.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        let file = Self::open(self.device_id, self.kind).ok_or(FsError::NoDevice)?;
        Ok(Some(Arc::new(file)))
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { evdev_ioctl::evdev_ioctl(self.reader()?, cmd, arg, context).await })
    }
}

impl Drop for InputEventFile {
    /// `evdev_release`: a client's force-feedback effects go with the last
    /// descriptor of its open file. Linux lets that close wait for the
    /// driver; here a task sees to it.
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        if let Some(erased) = self.take_effects() {
            narf_scheduler::spawn(erased);
        }
    }
}

// ── DevInputDir ───────────────────────────────────────────────────────────────

/// `/dev/input/` directory node.
///
/// `lookup("eventN")` maps to `DeviceId(N+1)` and creates a fresh
/// `InputEventFile` bound to that id if the device is still alive.
/// `jsN`, `mouseN` and `mice` are [`legacy::LegacyInputFile`]s.
///
/// Device kind defaults to `Hardware`; the `UserDevice` path is wired
/// separately when a uinput device is created (future work — for now
/// all devices opened via path are `Hardware` unless the caller
/// explicitly marks them via `open_with_kind`).
#[derive(Debug)]
pub struct DevInputDir;

/// Which alias namespace a `/dev/input/by-*` directory serves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum InputAliasKind {
    ById,
    ByPath,
}

/// Sanitize one alias component the way udev does: anything outside
/// `[A-Za-z0-9._-]` becomes `_`.
fn sanitize_alias(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    while out.starts_with('_') {
        out.remove(0);
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("narf-input");
    }
    out
}

/// The class suffix udev-style alias names carry (`-event-touchpad`,
/// `-event-kbd`, …), derived from the device's properties/caps.
fn alias_class_suffix(caps: &narf_input::evdev::DeviceCaps) -> &'static str {
    use narf_input::evdev::{key, prop};
    if caps.has_prop(prop::BUTTONPAD) {
        "-event-touchpad"
    } else if caps.has_prop(prop::DIRECT) && caps.keybit.get(key::BTN_TOOL_PEN) {
        "-event-tablet"
    } else if caps.has_prop(prop::DIRECT) && caps.keybit.get(key::BTN_TOUCH) {
        "-event-touchscreen"
    } else if caps.evbit & (1 << (narf_input::evdev::EventType::Rel as u16)) != 0
        || caps.keybit.get(key::BTN_LEFT)
    {
        "-event-mouse"
    } else if crate::sysfs::is_joystick(caps) {
        "-event-joystick"
    } else if caps.evbit & (1 << (narf_input::evdev::EventType::Key as u16)) != 0 {
        "-event-kbd"
    } else {
        "-event"
    }
}

/// The alias name for one registered device in one namespace, or
/// `None` when the namespace cannot name it (by-path needs a phys).
fn input_alias_name(kind: InputAliasKind, caps: &narf_input::evdev::DeviceCaps) -> Option<String> {
    match kind {
        InputAliasKind::ById => {
            let bus_name = match caps.id.bustype {
                narf_input::evdev::bus::USB => "usb",
                narf_input::evdev::bus::I2C => "i2c",
                narf_input::evdev::bus::I8042 => "serio",
                narf_input::evdev::bus::PCI => "pci",
                _ => "virtual",
            };
            let mut name = alloc::format!("{}-", bus_name);
            if caps.id.vendor != 0 || caps.id.product != 0 {
                name.push_str(&alloc::format!(
                    "{:04x}-{:04x}-",
                    caps.id.vendor,
                    caps.id.product
                ));
            }
            name.push_str(&sanitize_alias(&caps.name));
            if !caps.uniq.is_empty() {
                name.push('-');
                name.push_str(&sanitize_alias(&caps.uniq));
            }
            name.push_str(alias_class_suffix(caps));
            Some(name)
        }
        InputAliasKind::ByPath => {
            if caps.phys.is_empty() {
                return None;
            }
            let mut name = sanitize_alias(&caps.phys);
            name.push_str(alias_class_suffix(caps));
            Some(name)
        }
    }
}

static INPUT_BY_ID_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
static INPUT_BY_PATH_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());

pub(crate) fn __reset_input_links_for_test() {
    INPUT_BY_ID_LINKS.lock().clear();
    INPUT_BY_PATH_LINKS.lock().clear();
}

/// One `/dev/input/by-id` or `/dev/input/by-path` directory. Entries
/// are symlinks to `../eventN` and the like, regenerated from the live
/// router on every lookup/enumeration so replug + removal stay consistent.
/// Also supports dynamic symlink creation and unlinking by udev.
#[derive(Debug)]
struct DevInputAliasDir {
    kind: InputAliasKind,
}

impl DevInputAliasDir {
    fn dynamic_map(&self) -> &'static IrqSafeSpinLock<crate::devfs::DynamicMap> {
        match self.kind {
            InputAliasKind::ById => &INPUT_BY_ID_LINKS,
            InputAliasKind::ByPath => &INPUT_BY_PATH_LINKS,
        }
    }

    /// The generated aliases, each with the name of its node.
    ///
    /// udev's `60-persistent-input.rules` gives the nodes beside `eventN`
    /// the same name without `event-`.
    fn entries(&self) -> Vec<(String, String)> {
        let mut entries = Vec::new();
        for node in ROUTER.nodes() {
            let caps = node.current_caps();
            let Some(alias) = input_alias_name(self.kind, &caps) else {
                continue;
            };
            let class = alias_class_suffix(&caps);
            if let Some(class) = class.strip_prefix("-event-") {
                let stem = alias.strip_suffix(class).unwrap_or(&alias);
                let stem = stem.strip_suffix("event-").unwrap_or(stem);
                for legacy in LegacyNode::of(&node) {
                    entries.push((alloc::format!("{stem}{class}"), legacy.name()));
                }
            }
            let event = alloc::format!("event{}", node.id.0.saturating_sub(1));
            entries.push((alias, event));
        }
        entries
    }
}

impl DirOps for DevInputAliasDir {
    fn ino(&self) -> u64 {
        match self.kind {
            InputAliasKind::ById => 21,
            InputAliasKind::ByPath => 22,
        }
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(file) = crate::devfs::dynamic_lookup_file(self.dynamic_map(), name) {
            return Some(file);
        }
        let (_, node) = self.entries().into_iter().find(|(n, _)| n == name)?;
        Some(crate::devfs::symlink_file(
            name,
            alloc::format!("../{node}"),
        ))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(
            self.enumerate(0, usize::MAX)
                .into_iter()
                .map(|(name, file_type)| DirEntry {
                    name: alloc::borrow::Cow::Owned(name),
                    file_type,
                }),
        )
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut list = crate::devfs::dynamic_enumerate(self.dynamic_map());
        for (name, _) in self.entries() {
            if !list.iter().any(|(n, _)| n == &name) {
                list.push((name, FileType::Symlink));
            }
        }
        list.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { Ok(self.enumerate(cursor, max)) })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let result = crate::devfs::dynamic_symlink(self.dynamic_map(), name, target);
        Box::pin(async move { result })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(self.dynamic_map(), name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_rename(self.dynamic_map(), old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        let kernel = self.entries().iter().any(|(link, _)| link == name);
        Some(RuntimeName::alias(self.dynamic_map(), kernel))
    }

    runtime_renames!();
}

impl DirOps for DevInputDir {
    fn ino(&self) -> u64 {
        20
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        // Accept "eventN" where N is the 0-based device index.
        let Some(n_str) = name.strip_prefix("event") else {
            return LegacyNode::lookup(name).map(|file| Arc::new(file) as Arc<dyn FileOps>);
        };
        let n: u32 = n_str.parse().ok()?;
        let device_id = DeviceId(n.checked_add(1)?);
        let file = InputEventFile::prototype(device_id, DeviceKind::Hardware)?;
        Some(Arc::new(file) as Arc<dyn FileOps>)
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        match name {
            "by-id" => Some(Arc::new(DevInputAliasDir {
                kind: InputAliasKind::ById,
            })),
            "by-path" => Some(Arc::new(DevInputAliasDir {
                kind: InputAliasKind::ByPath,
            })),
            _ => None,
        }
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // `DirEntry` requires `&'static str`; for dynamically-named
        // entries we return empty from `iter()` and override `enumerate()`.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut entries: Vec<(String, FileType)> = alloc::vec![
            (String::from("by-id"), FileType::Dir),
            (String::from("by-path"), FileType::Dir),
            (LegacyNode::Mice.name(), FileType::Special),
        ];
        for node in ROUTER.nodes() {
            let n = node.id.0.saturating_sub(1);
            entries.push((alloc::format!("event{}", n), FileType::Special));
            for legacy in LegacyNode::of(&node) {
                entries.push((legacy.name(), FileType::Special));
            }
        }
        entries.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { Ok(self.enumerate(cursor, max)) })
    }
}

// ── Identity publication (issues #764/#769) ───────────────────────────────────
// A registered device with a real transport identity must surface
// by-id / by-path aliases that resolve to its event node.
fn smoke_evdev_identity_aliases() -> narf_kernel_test::TestResult {
    use narf_input::evdev::{bus, prop, DeviceCaps, InputId, ROUTER};
    use narf_kernel_test::TestResult;

    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "ELAN09BD I2C-HID Touchpad",
        "i2c-ELAN0001/input0",
        "",
        InputId::new(bus::I2C, 0x04F3, 0x3045, 0x0001),
    );
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
    caps.add_key(narf_input::evdev::key::BTN_TOUCH);
    let (id, _node) = ROUTER.register_device(caps);

    let dir = DevInputDir;
    let names: Vec<String> = dir.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
    if !names.iter().any(|n| n == "by-id") || !names.iter().any(|n| n == "by-path") {
        ROUTER.unregister_device(id);
        return TestResult::Fail("/dev/input must enumerate by-id and by-path");
    }

    let by_id = match dir.lookup_dir("by-id") {
        Some(d) => d,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("by-id directory missing");
        }
    };
    let aliases: Vec<String> = by_id.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
    let alias = match aliases
        .iter()
        .find(|n| n.contains("04f3-3045") && n.ends_with("-event-touchpad"))
    {
        Some(a) => a.clone(),
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("by-id touchpad alias missing");
        }
    };
    match by_id.lookup(&alias) {
        Some(f) if f.stat().mode.file_type == FileType::Symlink => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("by-id alias must resolve to a symlink");
        }
    }

    let by_path = match dir.lookup_dir("by-path") {
        Some(d) => d,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("by-path directory missing");
        }
    };
    if !by_path
        .enumerate(0, 64)
        .iter()
        .any(|(n, _)| n.starts_with("i2c-ELAN0001_input0") && n.ends_with("-event-touchpad"))
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("by-path touchpad alias missing");
    }
    ROUTER.unregister_device(id);
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/devfs_input", smoke_evdev_identity_aliases);

// ── USB identity publication (issue #874) ───────────────────────────────────
// A USB HID device whose caps carry descriptor identity (BUS_USB +
// idVendor/idProduct/bcdDevice, product name, usb-{port} phys) must
// surface by-id / by-path aliases built from that identity — not from
// the synthetic fallback. Two identical devices on different ports
// share one by-id alias (uniq is empty, mirroring I2C-HID) but must
// get DISTINCT by-path aliases: a name-only identity would collide.
fn smoke_evdev_usb_identity_aliases() -> narf_kernel_test::TestResult {
    use narf_input::evdev::{bus, DeviceCaps, InputId, ROUTER};
    use narf_kernel_test::TestResult;

    // Mouse 1: Logitech receiver on root port 2.
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "Logitech USB Receiver",
        "usb-2",
        "",
        InputId::new(bus::USB, 0x046D, 0xC52B, 0x0111),
    );
    caps.add_rel(narf_input::evdev::rel::REL_X);
    caps.add_rel(narf_input::evdev::rel::REL_Y);
    caps.add_key(narf_input::evdev::key::BTN_LEFT);
    let (id1, _node) = ROUTER.register_device(caps);

    // Mouse 2: identical vendor/product/name, different port.
    let mut caps2 = DeviceCaps::new();
    caps2.set_identity(
        "Logitech USB Receiver",
        "usb-3",
        "",
        InputId::new(bus::USB, 0x046D, 0xC52B, 0x0111),
    );
    caps2.add_rel(narf_input::evdev::rel::REL_X);
    caps2.add_rel(narf_input::evdev::rel::REL_Y);
    caps2.add_key(narf_input::evdev::key::BTN_LEFT);
    let (id2, _node) = ROUTER.register_device(caps2);

    let mut fail: Option<&str> = None;
    let dir = DevInputDir;
    let names: Vec<String> = dir.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
    if !names.iter().any(|n| n == "by-id") || !names.iter().any(|n| n == "by-path") {
        fail = Some("/dev/input must enumerate by-id and by-path");
    }
    let mut by_id_alias: Option<String> = None;
    if fail.is_none() {
        match dir.lookup_dir("by-id") {
            Some(d) => {
                let aliases: Vec<String> = d.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
                by_id_alias = aliases
                    .iter()
                    .find(|n| n.contains("046d-c52b") && n.ends_with("-event-mouse"))
                    .cloned();
                if by_id_alias.is_none() {
                    fail = Some("by-id USB mouse alias missing");
                }
            }
            None => fail = Some("by-id directory missing"),
        }
    }
    if fail.is_none() {
        match dir.lookup_dir("by-path") {
            Some(d) => {
                let by_path_aliases: Vec<String> =
                    d.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
                if !by_path_aliases
                    .iter()
                    .any(|n| n.starts_with("usb-2") && n.ends_with("-event-mouse"))
                {
                    fail = Some("by-path alias for port-2 mouse missing");
                } else if !by_path_aliases
                    .iter()
                    .any(|n| n.starts_with("usb-3") && n.ends_with("-event-mouse"))
                {
                    fail = Some("by-path alias for port-3 mouse missing");
                }
            }
            None => fail = Some("by-path directory missing"),
        }
    }
    if fail.is_none() {
        // The shared by-id alias must resolve to a symlink.
        let by_id = dir.lookup_dir("by-id").expect("by-id checked above");
        match by_id.lookup(by_id_alias.as_deref().unwrap_or("")) {
            Some(f) if f.stat().mode.file_type == FileType::Symlink => {}
            _ => fail = Some("by-id alias must resolve to a symlink"),
        }
    }
    ROUTER.unregister_device(id1);
    ROUTER.unregister_device(id2);
    match fail {
        Some(m) => TestResult::Fail(m),
        None => TestResult::Pass,
    }
}
narf_kernel_test::kernel_test_in!("filesystem/devfs_input", smoke_evdev_usb_identity_aliases);

fn smoke_devfs_input_dynamic_symlink_create_and_unlink() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    __reset_input_links_for_test();
    let dir = DevInputDir;
    let Some(by_path) = dir.lookup_dir("by-path") else {
        return TestResult::Fail("/dev/input/by-path directory missing");
    };
    let name = "platform-narf-test-kbd";
    let target = "../event0";

    // 1. symlink creation
    let sym = match narf_scheduler::block_on(by_path.symlink(name, target)) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("by-path.symlink failed"),
    };
    if sym.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("created entry is not a symlink");
    }

    // 2. lookup finds the dynamic symlink
    let found = match by_path.lookup(name) {
        Some(f) => f,
        None => return TestResult::Fail("lookup failed to find dynamic symlink"),
    };
    if found.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("lookup found entry is not a symlink");
    }

    // 3. enumerate includes the dynamic symlink
    let entries = by_path.enumerate(0, 64);
    if !entries
        .iter()
        .any(|(n, t)| n == name && *t == FileType::Symlink)
    {
        return TestResult::Fail("enumerate did not include dynamic symlink");
    }

    // 4. unlink
    if narf_scheduler::block_on(by_path.unlink(name)).is_err() {
        return TestResult::Fail("by-path.unlink failed");
    }

    // 5. verify lookup no longer finds it
    if by_path.lookup(name).is_some() {
        return TestResult::Fail("dynamic symlink survived unlink");
    }

    __reset_input_links_for_test();
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/devfs_input",
    smoke_devfs_input_dynamic_symlink_create_and_unlink
);

fn smoke_input_alias_atomic_udev_publication() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let result = (|| {
        for kind in ["by-id", "by-path"] {
            let Some(dir) = DevInputDir.lookup_dir(kind) else {
                return TestResult::Fail("input alias directory missing");
            };
            if narf_scheduler::block_on(dir.symlink("narf-udev-alias", "../event0")).is_err() {
                return TestResult::Fail("input initial alias create failed");
            }
            let stage =
                match narf_scheduler::block_on(dir.symlink(".#narf-udev-stage", "../event1")) {
                    Ok(stage) => stage,
                    Err(_) => return TestResult::Fail("input staged alias create failed"),
                };
            if narf_scheduler::block_on(dir.rename(".#narf-udev-stage", "narf-udev-alias")).is_err()
                || dir.lookup(".#narf-udev-stage").is_some()
            {
                return TestResult::Fail("input alias publication failed");
            }
            let Some(alias) = DevInputDir
                .lookup_dir(kind)
                .and_then(|fresh| fresh.lookup("narf-udev-alias"))
            else {
                return TestResult::Fail("published input alias missing after lookup");
            };
            let mut target = [0; 32];
            if alias.ino() != stage.ino()
                || !matches!(narf_scheduler::block_on(alias.read(0, &mut target)), Ok(n)
                    if &target[..n] == b"../event1")
            {
                return TestResult::Fail("input alias lost target or inode during rename");
            }
        }
        TestResult::Pass
    })();
    for kind in ["by-id", "by-path"] {
        if let Some(dir) = DevInputDir.lookup_dir(kind) {
            let _ = narf_scheduler::block_on(dir.unlink("narf-udev-alias"));
            let _ = narf_scheduler::block_on(dir.unlink(".#narf-udev-stage"));
        }
    }
    result
}
narf_kernel_test::kernel_test_in!(
    "filesystem/devfs_alias",
    smoke_input_alias_atomic_udev_publication
);

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod devfs_input_unit {
    use super::*;

    /// Verify the event file size constant matches Linux's `struct input_event`.
    #[test]
    fn evdev_event_size_is_16() {
        assert_eq!(
            EVDEV_EVENT_SIZE, 16,
            "EvdevEvent must be 16 bytes to match Linux ABI"
        );
    }
}

// ── EV_REP / EVIOCGREP+EVIOCSREP (kernel test, Refs #4139) ───────────────────
fn smoke_evdev_rep_defaults_and_set() -> narf_kernel_test::TestResult {
    use narf_input::evdev::{rep, DeviceCaps, EventType, ROUTER};
    use narf_kernel_test::TestResult;
    let mut caps = DeviceCaps::new();
    caps.add_key(narf_input::evdev::key::KEY_A);
    caps.add_rep();
    if !caps.has(EventType::Rep, rep::REP_DELAY)
        || !caps.has(EventType::Rep, rep::REP_PERIOD)
        || caps.evbit & (1 << (EventType::Rep as u16)) == 0
    {
        return TestResult::Fail("add_rep must set repbit + EV_REP evbit");
    }
    let (id, _node) = ROUTER.register_device(caps);
    let ok = ROUTER
        .device_state(id)
        .map(|st| st.rep == [rep::REP_DEFAULT_DELAY_MS, rep::REP_DEFAULT_PERIOD_MS])
        .unwrap_or(false)
        && ROUTER.set_rep(id, 500, 50)
        && ROUTER
            .device_state(id)
            .map(|st| st.rep == [500, 50])
            .unwrap_or(false);
    ROUTER.unregister_device(id);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("EV_REP defaults/set_rep round-trip failed")
    }
}
narf_kernel_test::kernel_test_in!("filesystem/devfs_input", smoke_evdev_rep_defaults_and_set);
