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
//! ```
//!
//! `/dev/input/mice` (multiplexed mouse) is deferred to a later wave.
//! The `EVIOC*` ioctls are in [`evdev_ioctl`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem;

use narf_input::evdev::{syn, DeviceId, EvdevEvent, EventClock, EventType, Reader, ROUTER};
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

mod evdev_ioctl;
pub(crate) mod evdev_tests;

/// Owner and permission bits of one evdev node.
#[derive(Clone, Copy)]
struct EvdevNodeMeta {
    uid: u32,
    gid: u32,
    perms: u16,
}

impl EvdevNodeMeta {
    /// Linux `drivers/input/evdev.c` creates event nodes root-owned at 0660;
    /// udev assigns the `input` group afterwards.
    const DEFAULT: Self = Self {
        uid: 0,
        gid: 0,
        perms: 0o660,
    };
}

/// Per-event-node ownership and permissions, keyed by event number. A node
/// absent from the table carries [`EvdevNodeMeta::DEFAULT`].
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
static EVDEV_NODE_META: IrqSafeSpinLock<Vec<(u32, EvdevNodeMeta)>> =
    IrqSafeSpinLock::new(Vec::new());

fn evdev_meta(event_num: u32) -> EvdevNodeMeta {
    EVDEV_NODE_META
        .lock()
        .iter()
        .find(|(n, _)| *n == event_num)
        .map(|(_, meta)| *meta)
        .unwrap_or(EvdevNodeMeta::DEFAULT)
}

fn evdev_meta_update(event_num: u32, f: impl FnOnce(&mut EvdevNodeMeta)) {
    let mut table = EVDEV_NODE_META.lock();
    if let Some(entry) = table.iter_mut().find(|(n, _)| *n == event_num) {
        f(&mut entry.1);
        return;
    }
    let mut meta = EvdevNodeMeta::DEFAULT;
    f(&mut meta);
    table.push((event_num, meta));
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
    let mut out = [0u8; LINUX_INPUT_EVENT_SIZE];
    let tv_sec = (ev.time / 1_000_000_000) as i64;
    let tv_usec = ((ev.time % 1_000_000_000) / 1_000) as i64;
    out[0..8].copy_from_slice(&tv_sec.to_le_bytes());
    out[8..16].copy_from_slice(&tv_usec.to_le_bytes());
    out[16..18].copy_from_slice(&(ev.type_ as u16).to_le_bytes());
    out[18..20].copy_from_slice(&ev.code.to_le_bytes());
    out[20..24].copy_from_slice(&ev.value.to_le_bytes());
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

// ── User-pointer copy (uinput ioctls) ─────────────────────────────────────────────
//
// Mirrors the pattern in `devfs_pty.rs`: the SMAP/STAC bracket is opened
// per access so a CPL=0 store into a user-only PTE doesn't fault once
// CR4.SMAP=1.  See `[[project_user_cstr_page_safety]]`.

/// Copy `dst.len()` bytes from the user buffer at `uptr`, for the uinput
/// setup ioctls.
///
/// # Safety
/// `uptr` must be a valid user-space pointer with at least `dst.len()`
/// readable bytes, or null (rejected).
#[cfg(target_arch = "x86_64")]
unsafe fn copy_from_user_bytes(uptr: usize, dst: &mut [u8]) -> Result<(), FsError> {
    if uptr == 0 {
        return Err(FsError::InvalidData);
    }
    // SAFETY: caller guarantees `uptr` is a valid readable user pointer
    // of at least `dst.len()` bytes; `with_user_access` opens the SMAP
    // window and the byte copy stays within that range.
    unsafe {
        narf_arch::x86_64::smap::with_user_access(|| {
            core::ptr::copy_nonoverlapping(uptr as *const u8, dst.as_mut_ptr(), dst.len());
        });
    }
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn copy_from_user_bytes(uptr: usize, dst: &mut [u8]) -> Result<(), FsError> {
    if uptr == 0 {
        return Err(FsError::InvalidData);
    }
    // SAFETY: caller guarantees `uptr` is a valid readable user pointer
    // of at least `dst.len()` bytes (no SMAP outside x86_64).
    unsafe {
        core::ptr::copy_nonoverlapping(uptr as *const u8, dst.as_mut_ptr(), dst.len());
    }
    Ok(())
}

/// Read a NUL-terminated user string of at most `max` bytes (the
/// `UI_SET_PHYS` argument shape). Stops at the first NUL; a string
/// with no NUL in `max` bytes is truncated, matching how the kernel
/// bounds `strncpy_from_user` for this ioctl.
fn read_user_c_string(uptr: usize, max: usize) -> Result<String, FsError> {
    let mut out = Vec::new();
    for i in 0..max {
        let mut byte = [0u8; 1];
        // SAFETY: `uptr + i` walks the caller's string one byte at a
        // time and stops at its NUL; the caller (the ioctl layer) has
        // validated `uptr` as a user pointer for this request.
        unsafe { copy_from_user_bytes(uptr + i, &mut byte)? };
        if byte[0] == 0 {
            break;
        }
        out.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Apply a `struct uinput_setup` image (92 bytes: `input_id` +
/// `name[80]` + `ff_effects_max`) to `caps`. Pure over the byte image
/// so kernel tests can pin the wire layout without a user pointer.
fn apply_uinput_setup(caps: &mut DeviceCaps, setup: &[u8]) -> Result<(), FsError> {
    if setup.len() < 92 {
        return Err(FsError::InvalidData);
    }
    let le16 = |off: usize| u16::from_le_bytes([setup[off], setup[off + 1]]);
    let name_bytes = &setup[8..88];
    let stop = name_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_bytes.len());
    let name = String::from_utf8_lossy(&name_bytes[..stop]).into_owned();
    // Direct field assignment (not `set_identity`): a uinput setup
    // carries no phys/uniq, so those keep whatever UI_SET_PHYS set.
    caps.name = name;
    caps.id = narf_input::evdev::InputId::new(le16(0), le16(2), le16(4), le16(6));
    Ok(())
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
/// event injection; hardware files accept only the LED-output
/// records of `write_hardware_led`. The kind also keys the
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
        let result = self.read_events(buf);
        Box::pin(async move { result })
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
    /// [`Self::write_hardware_led`]: LED output records only.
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
    }

    /// The hardware-device write path: keyboard LED output, and
    /// nothing else.
    ///
    /// The buffer must consist *solely* of `EV_LED` records whose
    /// codes the device declares in its ledbit, and the `SYN_REPORT`s
    /// that make them readable to other clients. The whole buffer is
    /// validated before any record is dispatched, so a denied write
    /// changes no state. Anything else — an `EV_KEY` record above
    /// all, a mixed buffer, an LED code the device does not declare,
    /// any record for a device with no LEDs, or a malformed length —
    /// is `PermissionDenied`, exactly as every hardware write was
    /// before the LED path existed. A write is ignored while another
    /// client holds the grab (`input_inject_event`). Accepted
    /// records flow through `ROUTER.dispatch`, which updates the
    /// core LED bitmap and fires the producer's output hook (the
    /// i8042 Set-LEDs exchange / I2C-HID Output report sync).
    fn write_hardware_led(&self, buf: &[u8]) -> Result<usize, FsError> {
        if buf.len() % LINUX_INPUT_EVENT_SIZE != 0 {
            return Err(FsError::PermissionDenied);
        }
        let caps = ROUTER.caps(self.device_id).ok_or(FsError::NotFound)?;
        let count = buf.len() / LINUX_INPUT_EVENT_SIZE;
        let mut events = alloc::vec::Vec::with_capacity(count);
        for i in 0..count {
            let src = &buf[i * LINUX_INPUT_EVENT_SIZE..(i + 1) * LINUX_INPUT_EVENT_SIZE];
            let mut ev = unpack_linux_event(src).ok_or(FsError::PermissionDenied)?;
            let allowed = match ev.type_ {
                EventType::Led => caps.ledbit.get(ev.code),
                // On its own too: some programs write an event at a time.
                EventType::Syn => {
                    ev.code == syn::SYN_REPORT && caps.evbit & (1 << EventType::Led as u16) != 0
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
        if !self.reader()?.is_grabbed_by_another() {
            for ev in events {
                ROUTER.dispatch(self.device_id, ev);
            }
        }
        Ok(buf.len())
    }

    /// Stat: character device, mode 0o060660 (device file, input group
    /// convention rw-rw----).  Major 13 = Linux input (evdev) major.
    ///
    /// Ref: Linux `drivers/input/evdev.c` — evdev uses major 13.
    fn stat(&self) -> Stat {
        let meta = evdev_meta(self.event_num);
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
        let meta = evdev_meta(self.event_num);
        (meta.uid, meta.gid)
    }

    /// `chown` — udev's `GROUP="input"` assignment. Persisted in
    /// [`EVDEV_NODE_META`] so it survives this fd's close and is visible to
    /// the compositor's later open.
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        evdev_meta_update(self.event_num, |meta| {
            meta.uid = uid;
            meta.gid = gid;
        });
        Box::pin(async { Ok(()) })
    }

    /// `chmod` — udev's `MODE="0660"`. Masked to the permission bits;
    /// the file type is fixed by the node.
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        evdev_meta_update(self.event_num, |meta| meta.perms = perms & 0o7777);
        Box::pin(async { Ok(()) })
    }

    fn rdev(&self) -> u64 {
        // Linux INPUT_MAJOR = 13; evdev minors start at 64 (event<N> = 64+N).
        // dev_t = (major << 8) | minor for this small-number range. libinput
        // matches this against udev's MAJOR:MINOR for the opened fd.
        let major = 13u64;
        let minor = 64 + self.event_num as u64;
        (major << 8) | minor
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// `evdev_poll`: readable while this client has events queued, writable
    /// while the device exists, `POLLHUP | POLLERR` once it is gone or the
    /// client revoked.
    fn poll_readiness(&self) -> u32 {
        self.reader.as_ref().map_or(0, |r| r.readiness().mask())
    }

    fn readiness(&self) -> Option<&Readiness> {
        self.reader.as_ref().map(Reader::readiness)
    }

    /// The read path answers at once — events or would-block — so `sys_read`
    /// polls it once and parks on the readiness cell.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    /// An event stream: no file position (`stream_open`).
    fn is_stream(&self) -> bool {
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

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        let result = self
            .reader()
            .and_then(|reader| evdev_ioctl::evdev_ioctl(reader, cmd, arg, context));
        Box::pin(async move { result })
    }
}

// ── UinputControlFile (/dev/uinput) ────────────────────────────────────────────
//
// The userspace input-injection control device.  Tools like ydotool/wtype
// open `/dev/uinput`, declare the device's capabilities via a sequence of
// `UI_SET_*BIT` ioctls, then `UI_DEV_CREATE` to register a virtual device.
// Afterwards they `write()` packed 24-byte Linux `input_event` records,
// which are routed through `ROUTER.dispatch()` to whichever reader opened
// the newly-created `/dev/input/eventN` node.
//
// Linux ref: `drivers/input/misc/uinput.c`, `include/uapi/linux/uinput.h`.

use narf_input::evdev::{DeviceCaps, DeviceNode};

/// uinput ioctl type byte (`'U'` = 0x55). `UINPUT_IOCTL_BASE` in
/// `include/uapi/linux/uinput.h`.
const UINPUT_TYPE: u32 = b'U' as u32; // 0x55

/// uinput ioctl `nr` values. Ref: `include/uapi/linux/uinput.h`.
const UI_DEV_CREATE: u32 = 1; // _IO('U', 1)
const UI_DEV_DESTROY: u32 = 2; // _IO('U', 2)
const UI_DEV_SETUP: u32 = 3; // _IOW('U', 3, struct uinput_setup)
const UI_SET_EVBIT: u32 = 100; // _IOW('U', 100, int)
const UI_SET_KEYBIT: u32 = 101; // _IOW('U', 101, int)
const UI_SET_RELBIT: u32 = 102; // _IOW('U', 102, int)
const UI_SET_ABSBIT: u32 = 103; // _IOW('U', 103, int)
const UI_SET_MSCBIT: u32 = 104; // _IOW('U', 104, int)
const UI_SET_LEDBIT: u32 = 105; // _IOW('U', 105, int)
const UI_SET_SNDBIT: u32 = 106; // _IOW('U', 106, int)
const UI_SET_SWBIT: u32 = 109; // _IOW('U', 109, int)
const UI_SET_PHYS: u32 = 108; // _IOW('U', 108, char*)
const UI_SET_PROPBIT: u32 = 110; // _IOW('U', 110, int)

/// Mutable state behind the control file's lock.
struct UinputInner {
    /// Capabilities accumulated via `UI_SET_*BIT` before `UI_DEV_CREATE`.
    caps: DeviceCaps,
    /// `Some` once `UI_DEV_CREATE` has registered the virtual device with
    /// `ROUTER`; `None` before creation or after `UI_DEV_DESTROY`.
    created: Option<(DeviceId, Arc<DeviceNode>)>,
}

/// `/dev/uinput` — the userspace input-injection control device.
///
/// A single top-level character node (not a directory).  One open file
/// owns one virtual input device for its lifetime: capability ioctls
/// build up `DeviceCaps`, `UI_DEV_CREATE` registers it with `ROUTER`
/// (so it appears as `/dev/input/eventN`), `write()` injects events, and
/// `UI_DEV_DESTROY` tears it down.
///
/// State is held behind an `IrqSafeSpinLock`; the lock scope is kept tight
/// and is never held across an `.await` (the ioctl path is synchronous and
/// `write` only takes the lock to read the stored id, never across dispatch
/// suspension — `dispatch` itself is synchronous).
///
/// Ref: `drivers/input/misc/uinput.c`.
pub struct UinputControlFile {
    inner: IrqSafeSpinLock<UinputInner>,
}

impl core::fmt::Debug for UinputControlFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let g = self.inner.lock();
        f.debug_struct("UinputControlFile")
            .field("created", &g.created.as_ref().map(|(id, _)| *id))
            .finish_non_exhaustive()
    }
}

impl Default for UinputControlFile {
    fn default() -> Self {
        Self::new()
    }
}

impl UinputControlFile {
    /// Create a fresh, un-set-up control file (no device registered yet).
    /// Each `open("/dev/uinput")` produces one of these.
    pub fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(UinputInner {
                caps: DeviceCaps::new(),
                created: None,
            }),
        }
    }
}

impl FileOps for UinputControlFile {
    /// Inject events into the created virtual device.
    ///
    /// Mirrors `InputEventFile::write` for `UserDevice`: requires a device
    /// to have been created (else `PermissionDenied`, as Linux returns
    /// `-ENODEV` before `UI_DEV_CREATE`), requires `buf.len()` to be a
    /// multiple of 24, and routes each unpacked record via `ROUTER.dispatch`.
    ///
    /// The stored `DeviceId` is read under the lock and the lock is dropped
    /// before any dispatch loop — the lock is never held across `.await`.
    ///
    /// Ref: `uinput.c::uinput_write` → `uinput_inject_events`.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // Snapshot the created device id under a tight lock, then release.
            let id = {
                let g = self.inner.lock();
                match g.created.as_ref() {
                    Some((id, _)) => *id,
                    None => return Err(FsError::PermissionDenied),
                }
            };
            if buf.len() % LINUX_INPUT_EVENT_SIZE != 0 {
                return Err(FsError::InvalidPath);
            }
            let mut consumed = 0usize;
            let count = buf.len() / LINUX_INPUT_EVENT_SIZE;
            for i in 0..count {
                let src = &buf[i * LINUX_INPUT_EVENT_SIZE..(i + 1) * LINUX_INPUT_EVENT_SIZE];
                if let Some(mut ev) = unpack_linux_event(src) {
                    ev.time = narf_time::monotonic_ns();
                    ROUTER.dispatch(id, ev);
                }
                consumed += LINUX_INPUT_EVENT_SIZE;
            }
            Ok(consumed)
        })
    }

    /// Reads drain pending force-feedback requests. NARF never synthesises
    /// any, so this always comes back empty — but "empty" must NOT be
    /// reported as a 0-byte read.
    ///
    /// `read() == 0` on a character device means END OF FILE: the reader
    /// concludes the device went away and stops. Linux's uinput blocks an
    /// empty read (or returns EAGAIN on an O_NONBLOCK fd) and only ever
    /// returns 0 at a genuine hangup. The old comment here called EOF "the
    /// safe answer"; it is the opposite — it is a phantom hangup, exactly
    /// the bug that left the `foot` terminal blank when PtyMaster::read
    /// returned 0 on an empty ring, and that broke GLib's dbus line-read
    /// when a pipe did the same.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // uinput has no end-of-file: an empty read waits for a force-feedback
        // request. NARF synthesises none, so this is always would-block —
        // deliberately, and matching Linux, where the wait is equally
        // unbounded until a client uploads an effect. Reporting a hangup that
        // did not happen is the worse failure: the reader tears the device
        // down.
        Box::pin(async move { Err(FsError::WouldBlock) })
    }

    /// An O_NONBLOCK reader must get EAGAIN, not a phantom EOF. `sys_read`
    /// turns a 0-byte result into EAGAIN when this is set, which is what an
    /// FF-aware client polling the control fd expects.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    /// Stat: character device, mode 0660 (matches `/dev/uinput` on Linux,
    /// owned by root:input, crw-rw----).  Major 10, minor 223 on Linux;
    /// we report a generic Special node.
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(10, 223)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// uinput control ioctls.
    ///
    /// Decodes the `_IOC` word; only the `'U'` (0x55) type is handled.
    /// `UI_SET_*BIT` arguments are passed by *value* (the keycode/axis
    /// itself), not as a user pointer — so no user memory is dereferenced
    /// for those.  Unknown `'U'` requests are accepted (return 0) to match
    /// uinput's lenient setup contract; non-`'U'` types return `Unsupported`.
    ///
    /// Ref: `uinput.c::uinput_ioctl_handler`.
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        if ioc::typ(cmd) != UINPUT_TYPE {
            return Err(FsError::Unsupported);
        }
        let nr = ioc::nr(cmd);
        let mut g = self.inner.lock();
        match nr {
            UI_DEV_CREATE => {
                // Register the accumulated caps with ROUTER. Idempotent: if a
                // device is already created, leave it in place (Linux returns
                // -EINVAL on double-create, but accepting is harmless here).
                if g.created.is_none() {
                    let caps = g.caps.clone();
                    let (id, node) = ROUTER.register_device(caps);
                    g.created = Some((id, node));
                }
                Ok(0)
            }
            UI_DEV_DESTROY => {
                if let Some((id, _node)) = g.created.take() {
                    ROUTER.unregister_device(id);
                }
                // Reset caps so the same fd can build a fresh device.
                g.caps = DeviceCaps::new();
                Ok(0)
            }
            UI_SET_EVBIT => {
                // EV_* type bit: the evbit is derived implicitly from the
                // per-type SET_*BIT calls, so accept and no-op here.
                let _ = arg;
                Ok(0)
            }
            UI_SET_KEYBIT => {
                // arg IS the keycode (passed by value, not a pointer).
                g.caps.add_key(arg as u16);
                Ok(0)
            }
            UI_SET_RELBIT => {
                g.caps.add_rel(arg as u16);
                Ok(0)
            }
            UI_SET_ABSBIT => {
                g.caps.add_abs(arg as u16);
                Ok(0)
            }
            UI_SET_PROPBIT => {
                // arg IS the INPUT_PROP_* code (passed by value).
                g.caps.add_prop(arg as u16);
                Ok(0)
            }
            UI_SET_PHYS => {
                // arg is a `char *` to the device's phys string.
                let phys = read_user_c_string(arg, 128)?;
                g.caps.phys = phys;
                Ok(0)
            }
            UI_DEV_SETUP => {
                // arg is a `struct uinput_setup *`: input_id + name[80]
                // + ff_effects_max. The name/id land on the created
                // device's identity instead of being discarded.
                let mut setup = [0u8; 92];
                // SAFETY: `arg` is the user `struct uinput_setup *`
                // validated by the syscall layer before dispatch.
                unsafe { copy_from_user_bytes(arg, &mut setup)? };
                apply_uinput_setup(&mut g.caps, &setup)?;
                Ok(0)
            }
            UI_SET_MSCBIT => {
                // Accept; misc bits aren't modelled in DeviceCaps.
                Ok(0)
            }
            UI_SET_LEDBIT => {
                g.caps.add_led(arg as u16);
                Ok(0)
            }
            UI_SET_SNDBIT => {
                g.caps.add_snd(arg as u16);
                Ok(0)
            }
            UI_SET_SWBIT => {
                g.caps.add_sw(arg as u16);
                Ok(0)
            }
            // uinput is lenient about unknown setup-style requests.
            _ => Ok(0),
        }
    }
}

// ── DevInputDir ───────────────────────────────────────────────────────────────

/// `/dev/input/` directory node.
///
/// `lookup("eventN")` maps to `DeviceId(N+1)` and creates a fresh
/// `InputEventFile` bound to that id if the device is still alive.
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
    IrqSafeSpinLock::new(alloc::collections::BTreeMap::new());
static INPUT_BY_PATH_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(alloc::collections::BTreeMap::new());

pub(crate) fn __reset_input_links_for_test() {
    INPUT_BY_ID_LINKS.lock().clear();
    INPUT_BY_PATH_LINKS.lock().clear();
}

/// One `/dev/input/by-id` or `/dev/input/by-path` directory. Entries
/// are symlinks to `../eventN`, regenerated from the live router on
/// every lookup/enumeration so replug + removal stay consistent.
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

    fn entries(&self) -> Vec<(String, DeviceId)> {
        narf_input::evdev::snapshot_devices()
            .iter()
            .filter_map(|snap| input_alias_name(self.kind, &snap.caps).map(|name| (name, snap.id)))
            .collect()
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
        let (_, id) = self.entries().into_iter().find(|(n, _)| n == name)?;
        let event_n = id.0.saturating_sub(1);
        Some(crate::devfs::symlink_file(
            name,
            alloc::format!("../event{}", event_n),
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
}

impl DirOps for DevInputDir {
    fn ino(&self) -> u64 {
        20
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        // Accept "eventN" where N is the 0-based device index.
        let n_str = name.strip_prefix("event")?;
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
        ];
        for id in ROUTER.device_ids() {
            let n = id.0.saturating_sub(1);
            entries.push((alloc::format!("event{}", n), FileType::Special));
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
// by-id / by-path aliases that resolve to its event node, and a
// uinput setup image must land its name/id on the caps.
fn smoke_evdev_identity_aliases_and_uinput_setup() -> narf_kernel_test::TestResult {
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

    // uinput_setup wire image: input_id{0x1234,0x5678,0x9abc,0x0001} +
    // name "Test Virtual Pad" + ff_effects_max.
    let mut setup = [0u8; 92];
    setup[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    setup[2..4].copy_from_slice(&0x5678u16.to_le_bytes());
    setup[4..6].copy_from_slice(&0x9abcu16.to_le_bytes());
    setup[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
    setup[8..8 + 16].copy_from_slice(b"Test Virtual Pad");
    let mut ucaps = DeviceCaps::new();
    if apply_uinput_setup(&mut ucaps, &setup).is_err() {
        return TestResult::Fail("uinput setup image rejected");
    }
    if ucaps.name != "Test Virtual Pad" || ucaps.id != InputId::new(0x1234, 0x5678, 0x9abc, 0x0001)
    {
        return TestResult::Fail("uinput setup name/id did not land on caps");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_identity_aliases_and_uinput_setup
);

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
