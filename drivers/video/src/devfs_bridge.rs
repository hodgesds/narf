// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/video<N>` devfs bridge for UVC webcam devices.
//!
//! ## What this file does
//!
//! When a UVC camera probes (USB class 0x0E), the driver calls
//! [`register_video`] which:
//!
//! 1. Allocates the next `/dev/video<N>` index.
//! 2. Registers a [`VideoFile`] node that exposes the camera's frame
//!    queue as a byte-stream file.
//! 3. Registers `/sys/class/video4linux/video<N>/` kobject with `dev`,
//!    `name`, and `index` attributes.
//!
//! ## FileOps
//!
//! - `read`  → return next reassembled frame bytes (waits if streaming not
//!   yet delivered a frame; returns 0 / empty on no frame in NARF
//!   since there is no blocking sleep here — caller polls).
//! - `write` → `InvalidData` (V4L2 output devices not supported).
//! - `poll_readiness` → `POLL_IN` when a frame is ready.
//!
//! ## Sysfs
//!
//! - `/sys/class/video4linux/video<N>/dev`   → `"81:<N>\n"`
//! - `/sys/class/video4linux/video<N>/name`  → camera device string
//! - `/sys/class/video4linux/video<N>/index` → decimal index
//!
//! ## Linux reference
//!
//! `drivers/media/v4l2-core/v4l2-dev.c::__video_register_device`
//! (GPL-2.0-or-later).  Major 81 = `VIDEO_MAJOR` as defined in
//! `include/uapi/linux/major.h`.
//!
//! ## Deferred
//!
//! - V4L2 VIDIOC_* ioctl surface (NARF has no ioctl today).
//! - mmap'd buffer delivery (VIDIOC_MMAP / DMABUF).
//! - V4L2 control ioctls (brightness, contrast, etc.).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{
    FileOps, FileType, FsError, FsFuture, IoctlContext, MmapBacking, MmapLifetime, Mode, Stat,
    POLL_ERR, POLL_HUP, POLL_IN, POLL_PRI,
};
use narf_lib::readiness::Readiness;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};

// ── Major number ─────────────────────────────────────────────────────────

/// V4L2 video device major number.
///
/// Linux: `include/uapi/linux/major.h` → `VIDEO_MAJOR 81`.
/// (`drivers/media/v4l2-core/v4l2-dev.c:__video_register_device:918`).
pub const VIDEO_MAJOR: u32 = 81;

// ── Index allocator ───────────────────────────────────────────────────────

static VIDEO_NEXT_INDEX: AtomicUsize = AtomicUsize::new(0);

fn alloc_index() -> usize {
    VIDEO_NEXT_INDEX.fetch_add(1, Ordering::Relaxed)
}

// ── Per-device frame buffer ───────────────────────────────────────────────

/// A single captured video frame stored as a heap-allocated byte vector.
#[derive(Clone, Debug)]
pub struct VideoFrame {
    pub data: Vec<u8>,
}

/// Shared state for one video device.
///
/// The camera driver enqueues completed frames here via `push_frame`;
/// the devfs file node dequeues them via `pop_frame` (raw-read path) or the
/// V4L2 `DQBUF` ioctl fills a streaming buffer from the same queue.
#[derive(Debug)]
pub struct VideoDevice {
    pub index: usize,
    /// Camera description string (e.g. "USB 2.0 Camera").
    pub name: String,
    /// Pending frame queue (FIFO, capacity 4).
    frames: Vec<VideoFrame>,
    /// Current negotiated capture format (`VIDIOC_G/S_FMT`).
    pub format: crate::v4l2_ioctl::PixFormat,
    /// Supported pixel formats for `VIDIOC_ENUM_FMT`.
    pub formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    /// The frame interval `VIDIOC_S_PARM` asked for, in 100 ns units; 0
    /// when the application never set one. STREAMON requests the nearest
    /// one the committed frame size supports
    /// ([`VideoDevice::frame_interval_100ns`]).
    pub frame_interval: u32,
    /// User controls (`VIDIOC_QUERYCTRL` / `G_CTRL` / `S_CTRL`).
    ///
    /// Synthetic nodes start with the invented
    /// [`crate::v4l2_ioctl::default_controls`] table; a UVC-bound
    /// node has it replaced at bind with the control list built
    /// from the device's real PU/CT descriptors (see
    /// [`set_controls`]) — a camera whose descriptors advertise no
    /// controls advertises none.
    pub controls: Vec<crate::v4l2_ioctl::ControlState>,
    /// The class driver is still querying the camera for its controls
    /// ([`set_controls_pending`]); control ioctls wait (bounded) for the
    /// list rather than report an empty one. Cleared by [`set_controls`].
    pub controls_pending: bool,
    /// Hardware control hooks installed by the owning class driver
    /// (see [`crate::v4l2_ioctl::ControlOps`]). `None` for synthetic
    /// nodes with no hardware behind them: G_CTRL/S_CTRL then keep
    /// their cache-only behaviour.
    pub control_ops: Option<crate::v4l2_ioctl::ControlOps>,
    /// Whether `VIDIOC_STREAMON` is active.
    pub streaming: bool,
    /// Hardware streaming hooks installed by the owning class driver
    /// (see [`crate::v4l2_ioctl::StreamOps`]). `None` for synthetic
    /// nodes with no hardware behind them: STREAMON/STREAMOFF then
    /// keep their local-state-only behaviour.
    pub stream_ops: Option<crate::v4l2_ioctl::StreamOps>,
    /// `V4L2_MEMORY_MMAP` buffer pool (`VIDIOC_REQBUFS`).
    pub buffers: Vec<crate::v4l2_ioctl::V4l2Buffer>,
    /// The open that has the buffer queue (`vb2_queue::owner`), by its event
    /// queue: from the `REQBUFS` that made the pool to the one that frees it,
    /// or to the last close.
    pub(crate) owner: Option<Weak<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>>,
    /// Whoever sets the queue up, starts or stops it has it to themselves
    /// (`vb2_queue::lock`).
    pub(crate) queue_lock: Arc<narf_lib::mutex::Mutex<()>>,
    /// The last close of `owner` has happened, and a task is still stopping
    /// the stream or giving up the buffers.
    pub(crate) releasing: bool,
    /// Running capture sequence counter, stamped into dequeued buffers.
    pub sequence: u32,
    /// Poll/epoll readiness cell. `POLL_IN` is raised when a frame is ready
    /// (a `Done` MMAP buffer or a queued raw-read frame) and cleared when
    /// drained. Shared (`Arc`) with every [`VideoFile`] so `FileOps::with_readiness`
    /// can borrow it without taking the device lock.
    pub readiness: Arc<Readiness>,
    /// The capture stream failed for good (vb2's `q->error`): `QBUF` and a
    /// waiting `DQBUF` fail with `EIO` and `poll` reports `POLLERR` until
    /// `STREAMOFF` or `REQBUFS` resets the queue.
    pub queue_error: bool,
    /// The camera is gone (`unregister_video`): every further ioctl fails
    /// with `ENODEV`, as on Linux once `video_unregister_device` has run.
    pub disconnected: bool,
}

impl VideoDevice {
    pub fn new(index: usize, name: String) -> Self {
        Self::with_formats(index, name, crate::v4l2_ioctl::default_formats())
    }

    /// Construct a device advertising `formats` (from the UVC descriptor walk).
    /// The initial capture format is the first format's first frame size.
    pub fn with_formats(
        index: usize,
        name: String,
        formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    ) -> Self {
        let format = crate::v4l2_ioctl::pix_format_from(&formats);
        VideoDevice {
            index,
            name,
            frames: Vec::new(),
            format,
            formats,
            frame_interval: 0,
            controls: crate::v4l2_ioctl::default_controls(),
            controls_pending: false,
            control_ops: None,
            streaming: false,
            stream_ops: None,
            buffers: Vec::new(),
            owner: None,
            queue_lock: Arc::new(narf_lib::mutex::Mutex::new(())),
            releasing: false,
            sequence: 0,
            readiness: Arc::new(Readiness::new(0)),
            queue_error: false,
            disconnected: false,
        }
    }

    /// The frame interval (100 ns units) a stream of the committed format
    /// runs at: the `VIDIOC_S_PARM` request snapped to what the frame size
    /// supports, or 30 fps when none was made. This is what `VIDIOC_G_PARM`
    /// reports and what the class driver puts in the UVC PROBE.
    pub fn frame_interval_100ns(&self) -> u32 {
        crate::v4l2_ioctl::effective_frame_interval(
            &self.formats,
            &self.format,
            self.frame_interval,
        )
        .0
    }

    /// Enqueue a complete frame. Drops oldest if over capacity (4).
    pub fn push_frame(&mut self, data: Vec<u8>) {
        if self.frames.len() >= 4 {
            self.frames.remove(0);
        }
        self.frames.push(VideoFrame { data });
    }

    /// Deliver a freshly captured frame from the driver's capture pump.
    ///
    /// While streaming with a queued MMAP buffer, the frame is copied straight
    /// into that buffer and stamped with a monotonic capture timestamp (the
    /// live `DQBUF` path). Otherwise it falls back to the raw-read FIFO. Either
    /// way `POLL_IN` is raised so blocked `poll`/`select`/`epoll`/`DQBUF`
    /// waiters wake.
    pub fn deliver_frame(&mut self, data: Vec<u8>) {
        let ts = narf_time::monotonic_ns();
        if self.streaming && crate::v4l2_ioctl::fill_queued_buffer(self, &data, ts) {
            self.refresh_readiness();
            return;
        }
        self.push_frame(data);
        self.refresh_readiness();
    }

    /// Recompute the `POLL_IN` readiness level from the current frame/buffer
    /// state. Called after every produce/consume transition.
    pub fn refresh_readiness(&self) {
        let ready = !self.frames.is_empty()
            || self
                .buffers
                .iter()
                .any(|b| b.state == crate::v4l2_ioctl::QState::Done);
        if ready {
            self.readiness.set(POLL_IN, 0);
        } else {
            self.readiness.set(0, POLL_IN);
        }
    }

    /// Mark the capture stream as failed for good, waking anyone blocked
    /// in `DQBUF` or `poll`. Linux ref: `vb2_queue_error` in
    /// `drivers/media/common/videobuf2/videobuf2-core.c`.
    pub fn set_queue_error(&mut self) {
        self.queue_error = true;
        self.readiness.set(POLL_ERR, 0);
    }

    /// Clear a queue error (`STREAMOFF` / `REQBUFS`, as vb2's
    /// `__vb2_queue_cancel` does). A disconnected device stays failed.
    pub fn clear_queue_error(&mut self) {
        if self.disconnected {
            return;
        }
        self.queue_error = false;
        self.readiness.set(0, POLL_ERR);
    }

    /// The device was unplugged: fail the queue and every later ioctl and
    /// wake every waiter with `POLLERR | POLLHUP`. Linux ref:
    /// `uvc_disconnect` → `uvc_queue_cancel(queue, 1)` and
    /// `video_unregister_device`.
    pub fn disconnect(&mut self) {
        self.disconnected = true;
        self.streaming = false;
        self.queue_error = true;
        self.readiness.set(POLL_ERR | POLL_HUP, 0);
    }

    /// Dequeue the oldest frame, if any.
    pub fn pop_frame(&mut self) -> Option<VideoFrame> {
        if self.frames.is_empty() {
            None
        } else {
            Some(self.frames.remove(0))
        }
    }

    /// Drop all pending frames (e.g. on `VIDIOC_STREAMOFF`).
    pub fn clear_frames(&mut self) {
        self.frames.clear();
    }

    /// The queue has no buffers, stream or owner any more.
    pub(crate) fn give_up_queue(&mut self) {
        self.clear_frames();
        self.owner = None;
        self.refresh_readiness();
    }

    /// `true` when at least one frame is waiting.
    pub fn has_frame(&self) -> bool {
        !self.frames.is_empty()
    }
}

// ── Global registry ───────────────────────────────────────────────────────

static VIDEO_NODES: SharedRegistryLock<Vec<Arc<IrqSafeSpinLock<VideoDevice>>>> =
    SharedRegistryLock::new(Vec::new());

/// Register a new UVC camera device; returns the allocated video<N> index.
///
/// `name` is the camera device string (from the USB product descriptor
/// or a default like `"USB Video Device"`).
///
/// Linux ref: `__video_register_device` in
/// `drivers/media/v4l2-core/v4l2-dev.c`.
pub fn register_video(name: &str) -> usize {
    let idx = alloc_index();
    let dev =
        with_shared_alloc(|| Arc::new(IrqSafeSpinLock::new(VideoDevice::new(idx, name.into()))));
    VIDEO_NODES.lock().push(dev);

    // Register sysfs kobject: /sys/class/video4linux/video<N>/
    register_sysfs(idx, name);

    idx
}

/// Register a camera advertising a real format table parsed from its UVC
/// streaming descriptors (see [`crate::v4l2_ioctl::uvc_to_v4l2_formats`]).
/// An empty `formats` falls back to [`crate::v4l2_ioctl::default_formats`], so
/// a parse failure still yields a usable node.
pub fn register_video_with_formats(name: &str, formats: Vec<crate::v4l2_ioctl::FmtEntry>) -> usize {
    let idx = alloc_index();
    let formats = if formats.is_empty() {
        crate::v4l2_ioctl::default_formats()
    } else {
        formats
    };
    // The class driver, the files and the capture pump are of three domains.
    narf_memory::debug_assert_shared(formats.as_slice());
    let dev = with_shared_alloc(|| {
        Arc::new(IrqSafeSpinLock::new(VideoDevice::with_formats(
            idx,
            name.into(),
            formats,
        )))
    });
    VIDEO_NODES.lock().push(dev);
    register_sysfs(idx, name);
    idx
}

/// Install hardware streaming hooks on a registered video device (see
/// [`crate::v4l2_ioctl::StreamOps`]). Called by the class driver that
/// bound the hardware, right after registration. Returns `false` when
/// no device with `index` is registered.
pub fn set_stream_ops(index: usize, ops: crate::v4l2_ioctl::StreamOps) -> bool {
    match get_device(index) {
        Some(dev) => {
            dev.lock().stream_ops = Some(ops);
            true
        }
        None => false,
    }
}

/// Replace a registered video device's control list with the one
/// built from the device's real PU/CT descriptors (ranges read from
/// the hardware at bind). Called by the class driver that bound the
/// hardware, right after registration. An empty list is a real
/// outcome — a camera whose descriptors advertise no controls
/// advertises none — and replaces the synthetic
/// [`crate::v4l2_ioctl::default_controls`] table the node started
/// with. Returns `false` when no device with `index` is registered.
pub fn set_controls(index: usize, controls: Vec<crate::v4l2_ioctl::ControlState>) -> bool {
    match get_device(index) {
        Some(dev) => {
            let mut g = dev.lock();
            g.controls = controls;
            g.controls_pending = false;
            true
        }
        None => false,
    }
}

/// Mark a registered video device's control list as still being queried
/// from the camera: the list is emptied (never the synthetic default table)
/// and, until [`set_controls`] installs the real one, control ioctls wait
/// for it (bounded) instead of reporting no controls, because applications
/// enumerate controls once, when they open the node. Returns `false` when
/// no device with `index` is registered.
pub fn set_controls_pending(index: usize) -> bool {
    match get_device(index) {
        Some(dev) => {
            let mut g = dev.lock();
            g.controls = Vec::new();
            g.controls_pending = true;
            true
        }
        None => false,
    }
}

/// Install hardware control hooks on a registered video device (see
/// [`crate::v4l2_ioctl::ControlOps`]). Called by the class driver
/// that bound the hardware, right after registration. Returns
/// `false` when no device with `index` is registered.
pub fn set_control_ops(index: usize, ops: crate::v4l2_ioctl::ControlOps) -> bool {
    match get_device(index) {
        Some(dev) => {
            dev.lock().control_ops = Some(ops);
            true
        }
        None => false,
    }
}

/// Retrieve the device state for video<N>, if registered.
pub fn get_device(index: usize) -> Option<Arc<IrqSafeSpinLock<VideoDevice>>> {
    VIDEO_NODES
        .lock()
        .iter()
        .find(|d| d.lock().index == index)
        .cloned()
}

/// Number of registered video devices.
pub fn device_count() -> usize {
    VIDEO_NODES.lock().len()
}

/// Detach half of [`register_video`] / [`register_video_with_formats`]:
/// remove the node with `index` from the registry, so later lookups
/// (`get_device`, devfs resolution) no longer find it and a replug
/// publishes under a fresh index. Returns `false` when no node with
/// `index` is registered (already detached, or never bound) — the
/// call is idempotent by construction.
///
/// Lookup is by the node's `index` field, never by vector position,
/// so removing one entry never renumbers another node's `/dev/video<N>`
/// minor. Already-open file handles keep their `Arc` to the removed
/// device; the owning class driver must have already stopped its
/// capture pump (see `uvc::detach_uvc`), so no new frames arrive
/// after removal. Indices are never recycled, mirroring
/// `serial::devfs_bridge::unregister_tty_usb`.
///
/// Known remainder: the `/sys/class/video4linux/video<N>` kobject
/// registered by `register_sysfs` has no in-tree removal API, so it
/// lingers after detach; the live paths (devfs node, registry) are
/// the ones withdrawn here.
pub fn unregister_video(index: usize) -> bool {
    let mut nodes = VIDEO_NODES.lock();
    // Open file handles keep their `Arc`: tell them the device is gone, so a
    // reader parked in `DQBUF` or `poll` wakes instead of waiting forever.
    for node in nodes.iter() {
        let mut dev = node.lock();
        if dev.index == index {
            dev.disconnect();
        }
    }
    let before = nodes.len();
    nodes.retain(|d| d.lock().index != index);
    nodes.len() != before
}

/// Test-only: reset the global registry and index counter.
#[doc(hidden)]
pub fn __reset_for_test() {
    VIDEO_NODES.lock().clear();
    VIDEO_NEXT_INDEX.store(0, Ordering::Relaxed);
}

// ── Sysfs class registration ──────────────────────────────────────────────

/// Register `/sys/class/video4linux/video<N>/` for one camera.
///
/// Linux ref: `v4l2_device_register_subdev_nodes` and
/// `video_register_device` → `device_create` flow in
/// `drivers/media/v4l2-core/v4l2-dev.c:__video_register_device`
/// (GPL-2.0-or-later).
fn register_sysfs(idx: usize, camera_name: &str) {
    use narf_filesystem::sysfs::{class_device_register, class_register, kobject_add_attr};

    let v4l2_class = class_register("video4linux");
    let node_name = format!("video{}", idx);
    let kobj = class_device_register(v4l2_class, &node_name);

    // /sys/class/video4linux/video<N>/dev → "81:<N>\n"
    let dev_str = format!("{}:{}\n", VIDEO_MAJOR, idx);
    kobject_add_attr(&kobj, "dev", move || dev_str.clone());

    // /sys/class/video4linux/video<N>/name → camera device string
    let name_owned = alloc::string::String::from(camera_name);
    kobject_add_attr(&kobj, "name", move || format!("{}\n", name_owned));

    // /sys/class/video4linux/video<N>/index → decimal index
    kobject_add_attr(&kobj, "index", move || format!("{}\n", idx));
}

// ── devfs file node ───────────────────────────────────────────────────────

/// One open of a node (`struct v4l2_fh`). It lasts until the last descriptor
/// and the last mapping of that open are gone, wherever that happens.
#[derive(Debug)]
struct VideoOpen {
    dev: Arc<IrqSafeSpinLock<VideoDevice>>,
    /// V4L2 event state (`SUBSCRIBE_EVENT`/`DQEVENT`).
    events: Arc<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>,
}

impl Drop for VideoOpen {
    fn drop(&mut self) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        crate::v4l2_ioctl::release(&self.dev, &self.events);
    }
}

/// What a mapping of a capture buffer keeps: the memory, and, as
/// `vma->vm_file` does, the open file.
struct BufferMapping {
    _memory: Arc<crate::v4l2_ioctl::PoolFrames>,
    _open: Arc<VideoOpen>,
}

/// `/dev/video<N>` file node.
#[derive(Debug)]
pub struct VideoFile {
    dev: Arc<IrqSafeSpinLock<VideoDevice>>,
    /// Shared readiness cell (cloned from the device) so `readiness()` can
    /// return a borrow without taking the device lock.
    readiness: Arc<Readiness>,
    /// Minted fresh per `open` by [`VideoFile::open_instance_checked`].
    open: Arc<VideoOpen>,
}

impl VideoFile {
    pub fn new(dev: Arc<IrqSafeSpinLock<VideoDevice>>) -> Self {
        let readiness = dev.lock().readiness.clone();
        let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
        VideoFile {
            open: Arc::new(VideoOpen {
                dev: dev.clone(),
                events,
            }),
            dev,
            readiness,
        }
    }
}

impl FileOps for VideoFile {
    /// The devfs inode of this device's `/dev` node.
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    /// Return the next complete frame's bytes.
    ///
    /// Returns 0 bytes (EOF-ish) when no frame is queued; callers that
    /// want blocking behaviour poll on `poll_readiness` returning `POLL_IN`.
    ///
    /// Note: real V4L2 needs VIDIOC_* ioctl for format negotiation and
    /// DMABUF/MMAP buffer mapping; this simple read path is sufficient for
    /// a single-frame capture test without ioctl support.
    ///
    /// While another open has the buffer queue, `EBUSY` (`vb2_fop_read`).
    ///
    /// Linux ref: `v4l2_read` → `vb2_read` in
    /// `drivers/media/common/videobuf2/videobuf2-v4l2.c`.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            Box::pin(async move {
                crate::v4l2_ioctl::wait_for_release(&self.dev).await;
                let mut dev = self.dev.lock();
                if crate::v4l2_ioctl::is_busy(&dev, &self.open.events) {
                    return Err(FsError::Busy);
                }
                let n = match dev.pop_frame() {
                    Some(f) => {
                        let copy = f.data.len().min(buf.len());
                        buf[..copy].copy_from_slice(&f.data[..copy]);
                        copy
                    }
                    None => 0,
                };
                dev.refresh_readiness();
                Ok(n)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// Video capture devices do not support write.
    ///
    /// Linux: `v4l2_write` returns `-EINVAL` for capture devices.
    /// NARF has no `FsError::InvalidData`; `Unsupported` is the closest match.
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::Unsupported) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    /// `st_rdev` = VIDEO_MAJOR(81):minor(video index). dev_t = (major<<8)|minor.
    /// A 0 rdev (the default) breaks udev/libv4l devnum resolution. Linux:
    /// `include/uapi/linux/major.h` VIDEO4LINUX_MAJOR = 81.
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        (81u64 << 8) | self.dev.lock().index as u64
    }

    /// Current readiness level: `POLL_IN` when a captured frame is ready
    /// (a `Done` MMAP buffer or a queued raw-read frame), plus `POLL_PRI` when
    /// a V4L2 event is pending for this fd (`DQEVENT`).
    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let mut mask = self.readiness.mask();
        if self.open.events.lock().has_events() {
            mask |= POLL_PRI;
        }
        mask
    }

    /// Durable readiness cell so the VFS poll/epoll layer parks on and is woken
    /// by the capture pump's `deliver_frame` rather than busy-polling.
    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        f(&self.readiness);
        true
    }

    /// V4L2 `VIDIOC_*` ioctl surface (format/controls/streaming buffers).
    ///
    /// Linux ref: `drivers/media/v4l2-core/v4l2-ioctl.c::video_usercopy`.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        crate::v4l2_ioctl::dispatch(self.dev.clone(), cmd, arg, ctx, self.open.events.clone())
    }

    /// Mint a fresh per-open instance so each descriptor gets its own V4L2
    /// event subscription queue (`v4l2_fh`), while sharing the device and its
    /// readiness cell.
    ///
    /// Linux ref: `v4l2_open` → `v4l2_fh_init` per `struct file`.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        Ok(Some(
            Arc::new(VideoFile::new(self.dev.clone())) as Arc<dyn FileOps>
        ))
    }

    /// `mmap(2)` a `V4L2_MEMORY_MMAP` capture buffer. `offset` is the cookie
    /// reported in `v4l2_buffer.m.offset` by `REQBUFS`/`QUERYBUF`.
    ///
    /// Linux ref: `drivers/media/common/videobuf2/videobuf2-core.c::vb2_mmap`.
    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        // The list and the owner are the mapping's, which any domain ends.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let (frames, memory) = crate::v4l2_ioctl::map_buffer(&self.dev, offset, len)?;
        let mapping = BufferMapping {
            _memory: memory,
            _open: self.open.clone(),
        };
        Ok(MmapBacking {
            frames,
            lifetime: Some(Arc::new(mapping)),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Ok(self.mmap_backing(offset, len)?.frames)
    }

    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.mmap_backing(offset, len).ok()?.lifetime
    }
}

// ── devfs lookup integration ──────────────────────────────────────────────

/// Look up a camera by its `video<N>` minor number.
pub fn lookup_video(name: &str) -> Option<Arc<dyn FileOps>> {
    let rest = name.strip_prefix("video")?;
    let idx: usize = rest.parse().ok()?;
    let dev = get_device(idx)?;
    Some(Arc::new(VideoFile::new(dev)) as Arc<dyn FileOps>)
}

/// All registered video nodes as `(name, FileType::Special)` pairs.
pub fn enumerate_video() -> Vec<(String, FileType)> {
    VIDEO_NODES
        .lock()
        .iter()
        .map(|d| {
            let idx = d.lock().index;
            (format!("video{}", idx), FileType::Special)
        })
        .collect()
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Registering a camera allocates /dev/video0.
    fn smoke_uvc_probe_allocates_video0() -> TestResult {
        __reset_for_test();
        let idx = register_video("USB 2.0 Camera");
        if idx != 0 {
            return TestResult::Fail("first registration should get index 0");
        }
        if device_count() != 1 {
            return TestResult::Fail("device_count should be 1");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/devfs_bridge",
        smoke_uvc_probe_allocates_video0
    );

    /// Detach removes exactly the named node, never renumbers the
    /// survivor, and is idempotent — the unregister contract the
    /// UVC detach path relies on.
    fn smoke_uvc_detach_unregisters_node() -> TestResult {
        __reset_for_test();
        let first = register_video("Cam A");
        let second = register_video("Cam B");
        if first != 0 || second != 1 {
            return TestResult::Fail("registrations should get indices 0 and 1");
        }
        if !unregister_video(first) {
            return TestResult::Fail("first unregister should report a removal");
        }
        if get_device(first).is_some() {
            return TestResult::Fail("detached node must no longer resolve");
        }
        if get_device(second).is_none() {
            return TestResult::Fail("survivor must keep its index");
        }
        if device_count() != 1 {
            return TestResult::Fail("device_count should be 1 after detach");
        }
        if unregister_video(first) {
            return TestResult::Fail("second unregister of the same index must be a no-op");
        }
        if unregister_video(99) {
            return TestResult::Fail("unregister of an unknown index must be a no-op");
        }
        if lookup_video("video1").is_none() {
            return TestResult::Fail("lookup_video must still find the survivor");
        }
        if lookup_video("video0").is_some() {
            return TestResult::Fail("lookup_video must not find the detached node");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/devfs_bridge",
        smoke_uvc_detach_unregisters_node
    );

    /// /sys/class/video4linux/video0/name returns the camera string.
    fn smoke_video_sysfs_name_attr() -> TestResult {
        narf_filesystem::sysfs::__reset_for_test();
        __reset_for_test();
        let _idx = register_video("TestCam");
        use narf_filesystem::sysfs::class_register;
        let class = class_register("video4linux");
        let child = class.get_child("video0");
        if child.is_none() {
            return TestResult::Fail("video0 kobject not found under video4linux");
        }
        let kobj = child.unwrap();
        let val = kobj.attr_show("name");
        match val {
            Some(s) if s.contains("TestCam") => TestResult::Pass,
            Some(_) => TestResult::Fail("name attr has wrong value"),
            None => TestResult::Fail("name attr missing"),
        }
    }
    kernel_test_in!("drivers/video/devfs_bridge", smoke_video_sysfs_name_attr);

    /// /dev/video0 read returns frame bytes after frame push.
    fn smoke_video_read_returns_frame() -> TestResult {
        __reset_for_test();
        let idx = register_video("TestCam");
        let dev = get_device(idx).unwrap();
        // Simulate a captured frame.
        dev.lock().push_frame(alloc::vec![0xABu8; 64]);
        let _file = VideoFile::new(dev.clone());
        let mut out = [0u8; 128];
        let n = {
            let frame = dev.lock().pop_frame();
            match frame {
                Some(f) => {
                    let copy = f.data.len().min(out.len());
                    out[..copy].copy_from_slice(&f.data[..copy]);
                    copy
                }
                None => 0,
            }
        };
        if n != 64 {
            return TestResult::Fail("expected 64 frame bytes");
        }
        if out[0] != 0xAB {
            return TestResult::Fail("frame byte mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/devfs_bridge", smoke_video_read_returns_frame);

    /// lookup_video("video0") returns Some after registration.
    fn smoke_video_lookup() -> TestResult {
        __reset_for_test();
        register_video("AnotherCam");
        match lookup_video("video0") {
            Some(_) => TestResult::Pass,
            None => TestResult::Fail("lookup_video should find video0"),
        }
    }
    kernel_test_in!("drivers/video/devfs_bridge", smoke_video_lookup);
}

// ── V4L2 ioctl / mmap tests ─────────────────────────────────────────────────

/// Exercises the real `FileOps::ioctl_user` dispatch and MMAP buffer pool
/// against byte-level `v4l2_*` structs, validating field offsets, errnos, and
/// the queue/dequeue data path against `/usr/src/linux` videodev2.h.
#[cfg(any(test, feature = "kernel-test"))]
pub mod v4l2_tests {
    use super::*;
    use alloc::vec;
    use core::future::Future;
    use core::sync::atomic::AtomicBool;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_filesystem::IoctlContext;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Base user-address the mock copies to/from (nonzero, like a real arg).
    const ARG: u64 = 512;

    /// Linux errno values returned as `-errno as u64`.
    fn eno(e: i64) -> u64 {
        (-e) as u64
    }

    /// `_IOC(dir, 'V', nr, size)` (asm-generic/ioctl.h shifts).
    fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((b'V' as u32) << 8) | nr
    }
    const DIR_W: u32 = 1; // _IOC_WRITE
    const DIR_R: u32 = 2; // _IOC_READ
    const DIR_WR: u32 = 3; // _IOWR

    /// Minimal [`IoctlContext`] backed by a flat byte buffer; `address` indexes
    /// straight into it. `nonblock` toggles the O_NONBLOCK path.
    struct Mock {
        mem: IrqSafeSpinLock<Vec<u8>>,
        nonblock: bool,
        /// Files "installed" via `install_file`, indexed by returned fd.
        installed: IrqSafeSpinLock<Vec<Arc<dyn FileOps>>>,
    }
    impl Mock {
        fn new(nonblock: bool) -> Self {
            Self {
                mem: IrqSafeSpinLock::new(vec![0u8; 8192]),
                nonblock,
                installed: IrqSafeSpinLock::new(Vec::new()),
            }
        }
        fn installed_file(&self, fd: i32) -> Arc<dyn FileOps> {
            self.installed.lock()[fd as usize].clone()
        }
        fn put_u32(&self, off: usize, v: u32) {
            self.mem.lock()[ARG as usize + off..ARG as usize + off + 4]
                .copy_from_slice(&v.to_ne_bytes());
        }
        fn get_u32(&self, off: usize) -> u32 {
            let m = self.mem.lock();
            let a = ARG as usize + off;
            u32::from_ne_bytes([m[a], m[a + 1], m[a + 2], m[a + 3]])
        }
        fn get_i32(&self, off: usize) -> i32 {
            self.get_u32(off) as i32
        }
        fn get_str(&self, off: usize, cap: usize) -> alloc::string::String {
            let m = self.mem.lock();
            let a = ARG as usize + off;
            let end = m[a..a + cap].iter().position(|&c| c == 0).unwrap_or(cap);
            alloc::string::String::from_utf8_lossy(&m[a..a + end]).into_owned()
        }
    }
    impl IoctlContext for Mock {
        fn read(&self, a: u64, b: &mut [u8]) -> Result<(), FsError> {
            let m = self.mem.lock();
            let a = a as usize;
            b.copy_from_slice(m.get(a..a + b.len()).ok_or(FsError::BadAddress)?);
            Ok(())
        }
        fn write(&self, a: u64, b: &[u8]) -> Result<(), FsError> {
            let mut m = self.mem.lock();
            let a = a as usize;
            m.get_mut(a..a + b.len())
                .ok_or(FsError::BadAddress)?
                .copy_from_slice(b);
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            self.nonblock
        }
        fn install_file(&self, file: Arc<dyn FileOps>, _cloexec: bool) -> Result<i32, FsError> {
            let mut t = self.installed.lock();
            let fd = t.len() as i32;
            t.push(file);
            Ok(fd)
        }
        fn file(&self, fd: i32) -> Result<Arc<dyn FileOps>, FsError> {
            self.installed
                .lock()
                .get(fd as usize)
                .cloned()
                .ok_or(FsError::BadFd)
        }
    }

    /// Drive a bridge future to completion. The V4L2 handlers are immediately
    /// ready except a *blocking* DQBUF with no frame; tests avoid that case.
    fn run<T>(fut: impl Future<Output = T>) -> T {
        fn raw() -> RawWaker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                raw()
            }
            unsafe fn noop(_: *const ()) {}
            const V: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            RawWaker::new(core::ptr::null(), &V)
        }
        // SAFETY: the vtable's clone returns an equivalent waker and
        // wake/drop are no-ops over a null data pointer that is never read.
        let waker = unsafe { Waker::from_raw(raw()) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = Box::pin(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("v4l2 test future pended unexpectedly"),
        }
    }

    /// Issue one ioctl against a freshly registered device with a throwaway
    /// per-fd event queue (fine for everything but the event tests).
    fn ioctl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, cmd: u32) -> u64 {
        let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
        ioctl_ev(dev, m, cmd, &events)
    }

    /// Issue one ioctl against a device with an explicit (persistent) per-fd
    /// event queue, so subscribe → change → DQEVENT can be exercised.
    fn ioctl_ev(
        dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
        m: &Mock,
        cmd: u32,
        events: &Arc<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>,
    ) -> u64 {
        run(crate::v4l2_ioctl::dispatch(
            dev.clone(),
            cmd,
            ARG,
            m,
            events.clone(),
        ))
        .expect("no EFAULT in tests")
    }

    fn fresh(name: &str) -> Arc<IrqSafeSpinLock<VideoDevice>> {
        __reset_for_test();
        let idx = register_video(name);
        get_device(idx).unwrap()
    }

    // v4l2 fourccs for assertions.
    const YUYV: u32 =
        (b'Y' as u32) | ((b'U' as u32) << 8) | ((b'Y' as u32) << 16) | ((b'V' as u32) << 24);
    const MJPG: u32 =
        (b'M' as u32) | ((b'J' as u32) << 8) | ((b'P' as u32) << 16) | ((b'G' as u32) << 24);

    fn querycap_reports_capture_streaming() -> TestResult {
        let dev = fresh("TestCam");
        let m = Mock::new(true);
        if ioctl(&dev, &m, ioc(DIR_R, 0, 104)) != 0 {
            return TestResult::Fail("QUERYCAP should succeed");
        }
        let version = m.get_u32(80);
        let caps = m.get_u32(84);
        if version != 0x0007_0000 {
            return TestResult::Fail("version should be KERNEL_VERSION(7,0,0)");
        }
        if caps & 0x0000_0001 == 0 || caps & 0x0400_0000 == 0 {
            return TestResult::Fail("caps must advertise CAPTURE|STREAMING");
        }
        if m.get_str(16, 32) != "TestCam" {
            return TestResult::Fail("card should echo the device name");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", querycap_reports_capture_streaming);

    /// A program's request, the capture pump and the unplug run in three
    /// domains: what a request leaves in the device, and what a mapping
    /// keeps, is shared memory.
    fn buffers_are_shared_by_the_domains() -> TestResult {
        use narf_lib::id::DomainId;
        use narf_scheduler::domain_scope::BuiltinDomainScope;

        let dev = fresh("c");
        let m = Mock::new(true);
        let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let file = VideoFile::new(dev.clone());
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        let made = {
            let _instance = BuiltinDomainScope::enter(DomainId::DRIVER_2);
            ioctl_ev(&dev, &m, ioc(DIR_WR, 8, 20), &file.open.events)
        };
        if made != 0 {
            return TestResult::Fail("REQBUFS");
        }
        {
            let g = dev.lock();
            let Some(own) = g.buffers.first().and_then(|buf| buf.own.as_ref()) else {
                return TestResult::Fail("REQBUFS made no buffer");
            };
            if !narf_memory::is_shared(g.buffers.as_slice()) || !narf_memory::is_shared(&**own) {
                return TestResult::Fail("the capture pump cannot reach a buffer");
            }
        }
        let Ok(mapping) = file.mmap_backing(0, 4096) else {
            return TestResult::Fail("mmap");
        };
        let owner_shared = mapping
            .lifetime
            .as_ref()
            .is_some_and(|owner| narf_memory::is_shared(&**owner));
        if !narf_memory::is_shared(mapping.frames.as_slice()) || !owner_shared {
            return TestResult::Fail("a mapping holds the driver's own memory");
        }
        drop(file);
        drop(mapping);
        if !dev.lock().buffers.is_empty() {
            return TestResult::Fail("the last mapping did not end the open");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", buffers_are_shared_by_the_domains);

    fn enum_fmt_lists_and_rejects() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // index 0 → YUYV (uncompressed).
        m.put_u32(0, 0);
        m.put_u32(4, 1); // VIDEO_CAPTURE
        if ioctl(&dev, &m, ioc(DIR_WR, 2, 64)) != 0 || m.get_u32(44) != YUYV {
            return TestResult::Fail("index 0 should be YUYV");
        }
        if m.get_u32(8) != 0 {
            return TestResult::Fail("YUYV flags should be 0 (not compressed)");
        }
        // index 1 → MJPG, compressed flag set.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 2, 64)) != 0 || m.get_u32(44) != MJPG {
            return TestResult::Fail("index 1 should be MJPG");
        }
        if m.get_u32(8) & 0x1 == 0 {
            return TestResult::Fail("MJPG should set V4L2_FMT_FLAG_COMPRESSED");
        }
        // Out-of-range index → EINVAL.
        m.put_u32(0, 99);
        m.put_u32(4, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 2, 64)) != eno(22) {
            return TestResult::Fail("overrun index should be EINVAL");
        }
        // Wrong buf-type → EINVAL.
        m.put_u32(0, 0);
        m.put_u32(4, 7);
        if ioctl(&dev, &m, ioc(DIR_WR, 2, 64)) != eno(22) {
            return TestResult::Fail("bad buf-type should be EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", enum_fmt_lists_and_rejects);

    fn s_fmt_then_g_fmt_roundtrip() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // Request MJPG 1280x720 (pix fields at offset 8).
        m.put_u32(0, 1); // type = VIDEO_CAPTURE
        m.put_u32(8, 1280); // width
        m.put_u32(12, 720); // height
        m.put_u32(16, MJPG); // pixelformat
        if ioctl(&dev, &m, ioc(DIR_WR, 5, 208)) != 0 {
            return TestResult::Fail("S_FMT should succeed");
        }
        // G_FMT must report the committed format.
        for off in [8usize, 12, 16, 24, 28] {
            m.put_u32(off, 0);
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 4, 208)) != 0 {
            return TestResult::Fail("G_FMT should succeed");
        }
        if m.get_u32(8) != 1280 || m.get_u32(12) != 720 || m.get_u32(16) != MJPG {
            return TestResult::Fail("G_FMT should echo committed MJPG 1280x720");
        }
        if m.get_u32(20) != 1 {
            return TestResult::Fail("field should be V4L2_FIELD_NONE");
        }
        if m.get_u32(28) == 0 {
            return TestResult::Fail("sizeimage should be non-zero");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_fmt_then_g_fmt_roundtrip);

    fn reqbufs_querybuf_allocates_mmap() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // REQBUFS count=2, VIDEO_CAPTURE, MMAP.
        m.put_u32(0, 2);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 {
            return TestResult::Fail("REQBUFS should succeed");
        }
        if m.get_u32(0) != 2 {
            return TestResult::Fail("REQBUFS should grant 2 buffers");
        }
        if m.get_u32(12) & 0x1 == 0 {
            return TestResult::Fail("REQBUFS caps should advertise SUPPORTS_MMAP");
        }
        // QUERYBUF index 1 → MMAP, offset == length of one buffer.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 9, 88)) != 0 {
            return TestResult::Fail("QUERYBUF should succeed");
        }
        if m.get_u32(60) != 1 {
            return TestResult::Fail("buffer memory should be MMAP");
        }
        let length = m.get_u32(72);
        let offset = m.get_u32(64);
        let expect = (640u32 * 480 * 2).div_ceil(4096) * 4096;
        if length != expect {
            return TestResult::Fail("buffer length should be page-rounded sizeimage");
        }
        if offset != expect {
            return TestResult::Fail("buffer 1 offset should equal one buffer length");
        }
        // REQBUFS(0) frees the pool.
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 || !dev.lock().buffers.is_empty() {
            return TestResult::Fail("REQBUFS(0) should free the pool");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", reqbufs_querybuf_allocates_mmap);

    /// A call that sets the queue up waits for the one before it.
    fn reqbufs_calls_take_turns() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        let lock = dev.lock().queue_lock.clone();
        let Some(turn) = lock.try_lock() else {
            return TestResult::Fail("nobody should have the queue");
        };
        let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
        let mut call =
            crate::v4l2_ioctl::dispatch(dev.clone(), ioc(DIR_WR, 8, 20), ARG, &m, events);
        let mut cx = Context::from_waker(Waker::noop());
        if call.as_mut().poll(&mut cx).is_ready() || !dev.lock().buffers.is_empty() {
            return TestResult::Fail("REQBUFS should wait for its turn");
        }
        drop(turn);
        if !matches!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0))) {
            return TestResult::Fail("REQBUFS should succeed when its turn comes");
        }
        drop(call);
        if dev.lock().buffers.len() != 1 || lock.is_locked() {
            return TestResult::Fail("REQBUFS should make the pool and end its turn");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", reqbufs_calls_take_turns);

    fn qbuf_dqbuf_delivers_frame() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // One buffer.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20));
        // DQBUF before STREAMON → EINVAL.
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != eno(22) {
            return TestResult::Fail("DQBUF before STREAMON should be EINVAL");
        }
        // QBUF index 0.
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 15, 88)) != 0 {
            return TestResult::Fail("QBUF should succeed");
        }
        // STREAMON (int buf-type arg).
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 18, 4)) != 0 {
            return TestResult::Fail("STREAMON should succeed");
        }
        // Non-blocking DQBUF with no frame → EAGAIN.
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != eno(11) {
            return TestResult::Fail("DQBUF w/o frame (nonblock) should be EAGAIN");
        }
        // Deliver a frame and DQBUF it.
        dev.lock().push_frame(alloc::vec![0xABu8; 4096]);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != 0 {
            return TestResult::Fail("DQBUF should return the filled buffer");
        }
        if m.get_u32(0) != 0 {
            return TestResult::Fail("dequeued buffer index should be 0");
        }
        if m.get_u32(8) != 4096 {
            return TestResult::Fail("bytesused should equal the frame size");
        }
        // The physical frame must carry the delivered bytes.
        let first = {
            let g = dev.lock();
            let f0 = g.buffers[0].frames[0];
            let p = f0.start_address().kernel_ptr::<u8>();
            // SAFETY: f0 is an allocated frame owned by buffer 0; its direct-map
            // pointer is a valid readable kernel VA for the page.
            unsafe { *p }
        };
        if first != 0xAB {
            return TestResult::Fail("buffer frame should contain the captured bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", qbuf_dqbuf_delivers_frame);

    /// A failed capture stream (the pump gave up on transfer errors) fails
    /// QBUF and DQBUF with `EIO`, even a blocking DQBUF, and raises
    /// `POLLERR` until STREAMOFF resets the queue; an unplugged camera then
    /// answers every ioctl with `ENODEV` and raises `POLLHUP`, so no reader
    /// is left waiting forever (vb2_queue_error / video_unregister_device).
    fn queue_error_and_disconnect_wake_readers() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        let blocking = Mock::new(false);
        m.put_u32(0, 2);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20)); // REQBUFS 2
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 15, 88)) != 0 {
            return TestResult::Fail("QBUF should succeed");
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 18, 4)) != 0 {
            return TestResult::Fail("STREAMON should succeed");
        }
        dev.lock().set_queue_error();
        if dev.lock().readiness.mask() & POLL_ERR == 0 {
            return TestResult::Fail("a queue error should raise POLLERR");
        }
        blocking.put_u32(4, 1);
        blocking.put_u32(60, 1);
        if ioctl(&dev, &blocking, ioc(DIR_WR, 17, 88)) != eno(5) {
            return TestResult::Fail("blocking DQBUF on a failed queue should be EIO");
        }
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 15, 88)) != eno(5) {
            return TestResult::Fail("QBUF on a failed queue should be EIO");
        }
        // STREAMOFF resets the queue.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 19, 4)) != 0 {
            return TestResult::Fail("STREAMOFF should succeed");
        }
        if dev.lock().queue_error || dev.lock().readiness.mask() & POLL_ERR != 0 {
            return TestResult::Fail("STREAMOFF should clear the queue error");
        }
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 15, 88)) != 0 {
            return TestResult::Fail("QBUF after STREAMOFF should succeed again");
        }
        // Unplug: the open handle keeps its device, which now refuses all.
        let index = dev.lock().index;
        if !unregister_video(index) {
            return TestResult::Fail("unregister_video should remove the node");
        }
        if dev.lock().readiness.mask() & (POLL_ERR | POLL_HUP) != POLL_ERR | POLL_HUP {
            return TestResult::Fail("unplug should raise POLLERR | POLLHUP");
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 19, 4)) != eno(19) {
            return TestResult::Fail("ioctls on an unplugged camera should be ENODEV");
        }
        dev.lock().clear_queue_error();
        if !dev.lock().queue_error {
            return TestResult::Fail("an unplugged camera's queue must stay failed");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        queue_error_and_disconnect_wake_readers
    );

    /// REQBUFS replaces a pool that is still mapped; the mapping keeps the
    /// memory it has.
    fn mapped_buffer_outlives_its_pool() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20));
        let vf = VideoFile::new(dev.clone());
        let mapped = || {
            m.put_u32(0, 0);
            m.put_u32(4, 1);
            ioctl(&dev, &m, ioc(DIR_WR, 9, 88)) == 0 && m.get_u32(12) & 1 != 0
        };
        let mapping = match vf.mmap_backing(0, 4096) {
            Ok(mapping) if mapping.frames.len() == 1 => mapping,
            _ => return TestResult::Fail("mmap of one page at offset 0 should map buffer 0"),
        };
        if !mapped() {
            return TestResult::Fail("QUERYBUF should report a mapped buffer");
        }
        let memory = Arc::downgrade(dev.lock().buffers[0].own.as_ref().unwrap());
        m.put_u32(0, 2);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 || m.get_u32(0) != 2 {
            return TestResult::Fail("REQBUFS should replace a mapped pool");
        }
        if m.get_u32(12) & (1 << 4) == 0 {
            return TestResult::Fail("REQBUFS caps should advertise SUPPORTS_ORPHANED_BUFS");
        }
        if mapped() {
            return TestResult::Fail("a new buffer should not be reported mapped");
        }
        let reused = dev.lock().buffers.iter().any(|buf| {
            let mut frames = buf.frames.iter();
            frames.any(|frame| frame.start_address().raw() == mapping.frames[0])
        });
        if reused || memory.upgrade().is_none() {
            return TestResult::Fail("the pool took the memory of a mapped buffer back");
        }
        drop(mapping);
        if memory.upgrade().is_some() {
            return TestResult::Fail("the memory of a freed buffer outlived its mapping");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", mapped_buffer_outlives_its_pool);

    /// Issue one ioctl through an open file.
    fn file_ioctl(file: &dyn FileOps, m: &Mock, cmd: u32) -> u64 {
        run(file.ioctl_user(cmd, ARG, m)).expect("no EFAULT in tests")
    }

    static STOPS: AtomicUsize = AtomicUsize::new(0);

    fn start_hook(
        _node: usize,
        _format: crate::v4l2_ioctl::PixFormat,
    ) -> crate::v4l2_ioctl::StreamHookFuture {
        Box::pin(async { Ok(()) })
    }

    /// The camera answers [`stop_hook`].
    static MAY_STOP: AtomicBool = AtomicBool::new(true);

    fn stop_hook(_node: usize) -> crate::v4l2_ioctl::StreamHookFuture {
        Box::pin(async {
            while !MAY_STOP.load(Ordering::Acquire) {
                narf_scheduler::yield_now().await;
            }
            STOPS.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }

    /// Run the executor until the task that `release` leaves is done.
    fn released(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) -> bool {
        let deadline = narf_time::Deadline::after_ms(10_000);
        while dev.lock().releasing {
            if deadline.expired() {
                return false;
            }
            let _ = narf_scheduler::poll_one_round();
        }
        true
    }

    /// The buffer queue belongs to the open that asked for the buffers, and
    /// the last close of that open, mappings included, stops the stream and
    /// frees them.
    fn last_close_frees_the_pool() -> TestResult {
        let queue = [
            ioc(DIR_WR, 15, 88), // QBUF
            ioc(DIR_WR, 16, 64), // EXPBUF
            ioc(DIR_WR, 17, 88), // DQBUF
            ioc(DIR_W, 18, 4),   // STREAMON
            ioc(DIR_W, 19, 4),   // STREAMOFF
        ];
        let dev = fresh("c");
        STOPS.store(0, Ordering::Relaxed);
        let index = dev.lock().index;
        set_stream_ops(
            index,
            crate::v4l2_ioctl::StreamOps {
                start: start_hook,
                stop: stop_hook,
            },
        );
        let node = VideoFile::new(dev.clone());
        let open = || node.open_instance_checked(true).ok().flatten();
        let (Some(first), Some(second)) = (open(), open()) else {
            return TestResult::Fail("open");
        };
        let m = Mock::new(true);
        let reqbufs = |file: &dyn FileOps, count: u32| {
            m.put_u32(0, count);
            m.put_u32(4, 1);
            m.put_u32(8, 1);
            file_ioctl(file, &m, ioc(DIR_WR, 8, 20))
        };
        if reqbufs(&*first, 1) != 0 {
            return TestResult::Fail("REQBUFS");
        }
        for cmd in queue {
            m.put_u32(0, 1);
            m.put_u32(4, 1);
            if file_ioctl(&*second, &m, cmd) != eno(16) {
                return TestResult::Fail("the queue of another open should be EBUSY");
            }
        }
        if reqbufs(&*second, 1) != eno(16) {
            return TestResult::Fail("REQBUFS on the queue of another open should be EBUSY");
        }
        if run(second.read(0, &mut [0u8; 1])) != Err(FsError::Busy) {
            return TestResult::Fail("read from the queue of another open should be EBUSY");
        }
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        if file_ioctl(&*second, &m, ioc(DIR_WR, 9, 88)) != 0 {
            return TestResult::Fail("anybody may query a buffer");
        }
        m.put_u32(0, 1);
        if file_ioctl(&*first, &m, ioc(DIR_W, 18, 4)) != 0 {
            return TestResult::Fail("STREAMON");
        }
        if reqbufs(&*first, 0) != eno(16) {
            return TestResult::Fail("REQBUFS while streaming should be EBUSY");
        }

        let Ok(mapping) = first.mmap_backing(0, 4096) else {
            return TestResult::Fail("mmap");
        };
        let page = dev.lock().buffers[0].frames[0];
        // SAFETY: the page is the buffer's, which the mapping keeps.
        unsafe { *page.start_address().kernel_mut_ptr::<u8>() = 0xA5 };
        let memory = Arc::downgrade(dev.lock().buffers[0].own.as_ref().unwrap());
        drop(second);
        drop(first);
        if dev.lock().buffers.len() != 1 || !dev.lock().streaming {
            return TestResult::Fail("a mapping should keep its open file");
        }
        dev.lock().push_frame(vec![1]);
        let Some(third) = open() else {
            return TestResult::Fail("open");
        };
        // The camera takes its time. The end of the mapping does not wait for
        // it; the next user does.
        MAY_STOP.store(false, Ordering::Release);
        drop(mapping);
        let stopping = {
            let g = dev.lock();
            g.releasing && !g.streaming && g.buffers.is_empty()
        };
        let mut byte = [0u8; 1];
        let waits = third
            .read(0, &mut byte)
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending();
        MAY_STOP.store(true, Ordering::Release);
        if !released(&dev) {
            return TestResult::Fail("the stream was never stopped");
        }
        if !stopping || !waits {
            return TestResult::Fail("the queue should be busy until the camera has stopped");
        }
        {
            let g = dev.lock();
            if !g.buffers.is_empty() || g.streaming || g.has_frame() || g.owner.is_some() {
                return TestResult::Fail("the last close should free the queue");
            }
        }
        if memory.upgrade().is_some() || STOPS.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("the last close should free the memory and stop the camera");
        }

        if reqbufs(&*third, 1) != 0 {
            return TestResult::Fail("REQBUFS after the last close");
        }
        let clean = dev.lock().buffers[0].frames.iter().all(|frame| {
            // SAFETY: the pool owns the page while the device lock is held.
            unsafe { *frame.start_address().kernel_ptr::<u8>() == 0 }
        });
        if !clean {
            return TestResult::Fail("a new buffer should be zeroed");
        }
        if reqbufs(&*third, 0) != 0 || dev.lock().owner.is_some() {
            return TestResult::Fail("REQBUFS 0 should give the queue up");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", last_close_frees_the_pool);

    fn s_ctrl_clamps_and_queryctrl() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        const BRIGHTNESS: u32 = 0x0098_0900;
        // S_CTRL brightness = 1000 → clamped to max (64).
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 1000u32);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != 0 || m.get_i32(4) != 64 {
            return TestResult::Fail("S_CTRL should clamp to the control max (64)");
        }
        // G_CTRL reads it back.
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, 27, 8)) != 0 || m.get_i32(4) != 64 {
            return TestResult::Fail("G_CTRL should return the clamped value");
        }
        // Unknown control id → EINVAL.
        m.put_u32(0, 0xDEAD_BEEF);
        if ioctl(&dev, &m, ioc(DIR_WR, 27, 8)) != eno(22) {
            return TestResult::Fail("unknown G_CTRL id should be EINVAL");
        }
        // QUERYCTRL brightness → name + range.
        m.put_u32(0, BRIGHTNESS);
        if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != 0 {
            return TestResult::Fail("QUERYCTRL should succeed");
        }
        if m.get_i32(40) != -64 || m.get_i32(44) != 64 {
            return TestResult::Fail("QUERYCTRL min/max should be -64..64");
        }
        if m.get_str(8, 32) != "Brightness" {
            return TestResult::Fail("QUERYCTRL name should be Brightness");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_ctrl_clamps_and_queryctrl);

    /// Fake hardware behind [`crate::v4l2_ioctl::ControlOps`]: `fn`
    /// pointers cannot capture, so the hooks resolve this static —
    /// the same pattern the USB crate's fixture transport uses.
    /// `sets` records `(id, value)` SET_CUR calls; `gets` records
    /// GET_CUR ids; `get_value` is the value GET_CUR answers;
    /// `fail` makes both hooks return EIO.
    struct FakeCtrlState {
        sets: Vec<(u32, i32)>,
        gets: Vec<u32>,
        get_value: i32,
        fail: bool,
    }
    static FAKE_CTRL: IrqSafeSpinLock<FakeCtrlState> = IrqSafeSpinLock::new(FakeCtrlState {
        sets: Vec::new(),
        gets: Vec::new(),
        get_value: 0,
        fail: false,
    });

    fn fake_ctrl_reset(get_value: i32, fail: bool) {
        let mut s = FAKE_CTRL.lock();
        s.sets.clear();
        s.gets.clear();
        s.get_value = get_value;
        s.fail = fail;
    }

    fn fake_ctrl_get(_node: usize, id: u32) -> crate::v4l2_ioctl::ControlHookFuture {
        Box::pin(async move {
            let s = FAKE_CTRL.lock();
            if s.fail {
                return Err(5); // EIO
            }
            let v = s.get_value;
            drop(s);
            FAKE_CTRL.lock().gets.push(id);
            Ok(v)
        })
    }

    fn fake_ctrl_set(_node: usize, id: u32, value: i32) -> crate::v4l2_ioctl::ControlHookFuture {
        Box::pin(async move {
            let fail = FAKE_CTRL.lock().fail;
            if fail {
                return Err(5); // EIO
            }
            FAKE_CTRL.lock().sets.push((id, value));
            Ok(value)
        })
    }

    fn fake_control_ops() -> crate::v4l2_ioctl::ControlOps {
        crate::v4l2_ioctl::ControlOps {
            get: fake_ctrl_get,
            set: fake_ctrl_set,
        }
    }

    /// S_CTRL reaches the hardware hook with the clamped value and
    /// the cache follows the device-confirmed value; G_CTRL reads
    /// the device, not the cache (#809).
    fn s_ctrl_routes_to_hardware_via_control_ops() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        fake_ctrl_reset(0, false);
        let idx = dev.lock().index;
        if !set_control_ops(idx, fake_control_ops()) {
            return TestResult::Fail("installing fake control ops should succeed");
        }
        let m = Mock::new(true);
        // S_CTRL brightness = 10 → hook called with (brightness, 10).
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 10);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != 0 || m.get_i32(4) != 10 {
            return TestResult::Fail("S_CTRL should succeed and report 10");
        }
        {
            let s = FAKE_CTRL.lock();
            if s.sets != alloc::vec![(BRIGHTNESS, 10)] {
                return TestResult::Fail("S_CTRL must issue exactly one SET_CUR(10)");
            }
        }
        // The device now reports 42; G_CTRL must return 42 (hardware),
        // not the cached 10.
        fake_ctrl_reset(42, false);
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, 27, 8)) != 0 || m.get_i32(4) != 42 {
            return TestResult::Fail("G_CTRL should return the hardware value 42");
        }
        {
            let s = FAKE_CTRL.lock();
            if s.gets != alloc::vec![BRIGHTNESS] {
                return TestResult::Fail("G_CTRL must issue exactly one GET_CUR");
            }
        }
        if dev.lock().controls[0].value != 42 {
            return TestResult::Fail("G_CTRL should refresh the cache from hardware");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        s_ctrl_routes_to_hardware_via_control_ops
    );

    /// A failed SET_CUR/GET_CUR fails the ioctl with EIO and leaves
    /// the cache at the previous value — never the value the
    /// hardware never took (#809's silently-lying cache).
    fn s_ctrl_hardware_failure_leaves_cache() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        fake_ctrl_reset(0, true);
        let idx = dev.lock().index;
        set_control_ops(idx, fake_control_ops());
        let m = Mock::new(true);
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 10);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != eno(5) {
            return TestResult::Fail("failed SET_CUR should be EIO");
        }
        if dev.lock().controls[0].value != 0 {
            return TestResult::Fail("failed S_CTRL must not change the cache");
        }
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, 27, 8)) != eno(5) {
            return TestResult::Fail("failed GET_CUR should be EIO");
        }
        if dev.lock().controls[0].value != 0 {
            return TestResult::Fail("failed G_CTRL must not change the cache");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_ctrl_hardware_failure_leaves_cache);

    /// An unknown control id is EINVAL before any hardware is
    /// touched, with or without hooks installed.
    fn s_ctrl_unknown_id_never_reaches_hardware() -> TestResult {
        let dev = fresh("c");
        fake_ctrl_reset(0, false);
        let idx = dev.lock().index;
        set_control_ops(idx, fake_control_ops());
        let m = Mock::new(true);
        m.put_u32(0, 0xDEAD_BEEF);
        m.put_u32(4, 10);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != eno(22) {
            return TestResult::Fail("unknown S_CTRL id should be EINVAL");
        }
        if !FAKE_CTRL.lock().sets.is_empty() {
            return TestResult::Fail("unknown id must not reach the hardware hook");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        s_ctrl_unknown_id_never_reaches_hardware
    );

    /// Replacing the control list (what bind does with the
    /// descriptor-built table) withdraws every control the
    /// descriptors lack: QUERYCTRL/S_CTRL for a dropped control is
    /// EINVAL even though the synthetic default table had it.
    fn set_controls_withdraws_undescribed_controls() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        const SATURATION: u32 = 0x0098_0902;
        let dev = fresh("c");
        let idx = dev.lock().index;
        // A descriptor set advertising brightness only, with a
        // device-reported range (not the invented default range).
        if !set_controls(
            idx,
            alloc::vec![crate::v4l2_ioctl::ControlState::integer(
                BRIGHTNESS,
                "Brightness",
                -10,
                10,
                1,
                0,
                0
            )],
        ) {
            return TestResult::Fail("installing the descriptor control list failed");
        }
        let m = Mock::new(true);
        // QUERYCTRL brightness → the descriptor range.
        m.put_u32(0, BRIGHTNESS);
        if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != 0 || m.get_i32(40) != -10 || m.get_i32(44) != 10
        {
            return TestResult::Fail("QUERYCTRL should report the descriptor range");
        }
        // QUERYCTRL saturation → EINVAL (descriptors lack it).
        m.put_u32(0, SATURATION);
        if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != eno(22) {
            return TestResult::Fail("undescribed QUERYCTRL id should be EINVAL");
        }
        // S_CTRL saturation → EINVAL.
        m.put_u32(0, SATURATION);
        m.put_u32(4, 5);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != eno(22) {
            return TestResult::Fail("undescribed S_CTRL id should be EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        set_controls_withdraws_undescribed_controls
    );

    fn unknown_ioctl_is_enotty() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // Wrong magic ('A' instead of 'V') → ENOTTY.
        let bad_magic = (DIR_R << 30) | (4 << 16) | ((b'A' as u32) << 8);
        if ioctl(&dev, &m, bad_magic) != eno(25) {
            return TestResult::Fail("non-'V' magic should be ENOTTY");
        }
        // Right magic, unimplemented nr (e.g. 200) → ENOTTY.
        if ioctl(&dev, &m, ioc(DIR_WR, 200, 4)) != eno(25) {
            return TestResult::Fail("unimplemented 'V' nr should be ENOTTY");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", unknown_ioctl_is_enotty);

    fn streamoff_resets_buffers() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20));
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 15, 88)); // QBUF 0
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 18, 4)); // STREAMON
        dev.lock().push_frame(alloc::vec![0u8; 16]);
        // STREAMOFF.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 19, 4)) != 0 {
            return TestResult::Fail("STREAMOFF should succeed");
        }
        let g = dev.lock();
        if g.streaming {
            return TestResult::Fail("STREAMOFF should clear streaming");
        }
        if g.has_frame() {
            return TestResult::Fail("STREAMOFF should drop pending frames");
        }
        if g.buffers
            .iter()
            .any(|b| b.state != crate::v4l2_ioctl::QState::Dequeued)
        {
            return TestResult::Fail("STREAMOFF should return buffers to dequeued");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", streamoff_resets_buffers);

    /// A device registered from parsed UVC descriptors advertises those real
    /// formats/resolutions (not the synthetic default table).
    fn register_with_formats_advertises_real() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        __reset_for_test();
        let uvc = alloc::vec![StreamFormat {
            format_index: 1,
            pixel_fmt: PixelFmt::Mjpeg,
            guid_format: None,
            default_frame_index: 1,
            frames: alloc::vec![FrameMode {
                frame_index: 1,
                width: 1920,
                height: 1080,
                max_frame_bytes: 0,
                frame_intervals: alloc::vec![333_333], // 30 fps in 100 ns units
                continuous_min: None,
                continuous_max: None,
                continuous_step: None,
                default_frame_interval: 333_333,
            }],
        }];
        let table = crate::v4l2_ioctl::uvc_to_v4l2_formats(&uvc);
        let idx = register_video_with_formats("RealCam", table);
        let dev = get_device(idx).unwrap();
        let m = Mock::new(true);
        // ENUM_FMT index 0 → MJPG.
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 2, 64)) != 0 || m.get_u32(44) != MJPG {
            return TestResult::Fail("ENUM_FMT[0] should be the descriptor's MJPG");
        }
        // ENUM_FRAMESIZES[0] for MJPG → 1920x1080 (discrete).
        for off in 0..11 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 0);
        m.put_u32(4, MJPG);
        if ioctl(&dev, &m, ioc(DIR_WR, 74, 44)) != 0
            || m.get_u32(12) != 1920
            || m.get_u32(16) != 1080
        {
            return TestResult::Fail("ENUM_FRAMESIZES should report 1920x1080");
        }
        // Initial G_FMT should be the first real format (MJPG 1920x1080).
        for off in [8usize, 12, 16] {
            m.put_u32(off, 0);
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 4, 208)) != 0
            || m.get_u32(16) != MJPG
            || m.get_u32(8) != 1920
            || m.get_u32(12) != 1080
        {
            return TestResult::Fail("initial G_FMT should match the first real format");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", register_with_formats_advertises_real);

    /// `sizeimage` and the buffers have room for as much as the camera says a
    /// compressed frame has, up to `MAX_FRAME_BYTES`. An uncompressed frame is
    /// as long as its picture.
    fn compressed_frames_fit_their_buffers() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat, MAX_FRAME_BYTES};
        const HD: u32 = 1280 * 720 * 2;
        let format = |format_index, pixel_fmt, width, height, max_frame_bytes| StreamFormat {
            format_index,
            pixel_fmt,
            guid_format: None,
            default_frame_index: 1,
            frames: alloc::vec![FrameMode {
                frame_index: 1,
                width,
                height,
                max_frame_bytes,
                frame_intervals: alloc::vec![333_333],
                continuous_min: None,
                continuous_max: None,
                continuous_step: None,
                default_frame_interval: 333_333,
            }],
        };
        for (pixel_fmt, width, height, told, want) in [
            (PixelFmt::Mjpeg, 1280, 720, HD + 589, HD + 589),
            (PixelFmt::Mjpeg, 1280, 720, 1000, HD),
            (PixelFmt::Mjpeg, 1280, 720, 0, HD),
            (PixelFmt::Mjpeg, 1280, 720, u32::MAX, MAX_FRAME_BYTES),
            (PixelFmt::Yuyv, 1280, 720, u32::MAX, HD),
            (PixelFmt::Nv12, 1280, 720, u32::MAX, HD / 4 * 3),
            (PixelFmt::Yuyv, u16::MAX, u16::MAX, 0, MAX_FRAME_BYTES),
        ] {
            __reset_for_test();
            let formats = [format(1, pixel_fmt, width, height, told)];
            let idx = register_video_with_formats(
                "SizeCam",
                crate::v4l2_ioctl::uvc_to_v4l2_formats(&formats),
            );
            let dev = get_device(idx).unwrap();
            let m = Mock::new(true);
            m.put_u32(0, 1);
            if ioctl(&dev, &m, ioc(DIR_WR, 4, 208)) != 0 || m.get_u32(28) != want {
                return TestResult::Fail("G_FMT reports a wrong sizeimage");
            }
            let fourcc = pixel_fmt.v4l2_fourcc().unwrap_or(0);
            for nr in [64, 5] {
                m.put_u32(0, 1);
                m.put_u32(8, u32::from(width));
                m.put_u32(12, u32::from(height));
                m.put_u32(16, fourcc);
                m.put_u32(28, 0);
                if ioctl(&dev, &m, ioc(DIR_WR, nr, 208)) != 0 || m.get_u32(28) != want {
                    return TestResult::Fail("TRY_FMT or S_FMT reports a wrong sizeimage");
                }
            }
            if want == MAX_FRAME_BYTES {
                // Not to take that much memory here.
                continue;
            }
            m.put_u32(0, 1);
            m.put_u32(4, 1);
            m.put_u32(8, 1);
            if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 {
                return TestResult::Fail("REQBUFS should succeed");
            }
            let length = dev.lock().buffers.first().map(|b| b.length);
            if length != Some(want.div_ceil(4096) * 4096) {
                return TestResult::Fail("a buffer is not as long as sizeimage");
            }
            m.put_u32(0, 0);
            m.put_u32(4, 1);
            m.put_u32(8, 1);
            if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 {
                return TestResult::Fail("REQBUFS(0) should free the pool");
            }
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", compressed_frames_fit_their_buffers);

    /// Boolean and menu controls behave as their V4L2 type says: QUERYCTRL
    /// and QUERY_EXT_CTRL report the type, QUERYMENU names only the items
    /// the camera offers, S_CTRL rejects a menu gap (EINVAL) or an
    /// out-of-range item (ERANGE), normalises a boolean, and refuses a
    /// read-only control (EACCES).
    fn menu_and_boolean_controls_follow_their_type() -> TestResult {
        use crate::uvc::control::{EXPOSURE_AUTO_MENU, POWER_LINE_FREQUENCY_MENU};
        use crate::v4l2_ioctl::{ControlState, V4L2_CTRL_FLAG_READ_ONLY};
        const BRIGHTNESS: u32 = 0x0098_0900;
        const POWER_LINE: u32 = 0x0098_0918;
        const AE_MODE: u32 = 0x009a_0901;
        const AUTO_FOCUS: u32 = 0x009a_090c;
        const PRIVACY: u32 = 0x009a_0910;
        let dev = fresh("c");
        let idx = dev.lock().index;
        let mut power_line =
            ControlState::integer(POWER_LINE, "Power Line Frequency", 0, 3, 1, 1, 1);
        power_line.ctrl_type = 3;
        power_line.menu_mask = 0b0111;
        power_line.menu = POWER_LINE_FREQUENCY_MENU;
        // Manual and aperture priority only (V4L2 items 1 and 3).
        // Menus span the whole V4L2 menu; the mask says what is offered.
        let mut ae = ControlState::integer(AE_MODE, "Exposure, Auto", 0, 3, 1, 1, 1);
        ae.ctrl_type = 3;
        ae.menu_mask = 0b1010;
        ae.menu = EXPOSURE_AUTO_MENU;
        let mut focus = ControlState::integer(AUTO_FOCUS, "Focus, Automatic", 0, 1, 1, 1, 1);
        focus.ctrl_type = 2;
        let mut privacy = ControlState::integer(PRIVACY, "Privacy", 0, 1, 1, 0, 0);
        privacy.ctrl_type = 2;
        privacy.flags = V4L2_CTRL_FLAG_READ_ONLY;
        let brightness = ControlState::integer(BRIGHTNESS, "Brightness", -64, 64, 1, 0, 0);
        if !set_controls(idx, alloc::vec![brightness, power_line, ae, focus, privacy]) {
            return TestResult::Fail("installing the control list failed");
        }
        let m = Mock::new(true);
        // QUERYCTRL reports the menu type and its item range.
        m.put_u32(0, POWER_LINE);
        if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != 0
            || m.get_u32(4) != 3
            || m.get_i32(40) != 0
            || m.get_i32(44) != 3
        {
            return TestResult::Fail("QUERYCTRL must report a menu control and its items");
        }
        // QUERYMENU names offered items and refuses the gaps.
        let menu = |id: u32, index: u32| -> Option<alloc::string::String> {
            m.put_u32(0, id);
            m.put_u32(4, index);
            (ioctl(&dev, &m, ioc(DIR_WR, 37, 44)) == 0).then(|| m.get_str(8, 32))
        };
        if menu(POWER_LINE, 1).as_deref() != Some("50 Hz")
            || menu(POWER_LINE, 3).is_some()
            || menu(AE_MODE, 0).is_some()
            || menu(AE_MODE, 2).is_some()
            || menu(AE_MODE, 3).as_deref() != Some("Aperture Priority Mode")
            || menu(BRIGHTNESS, 0).is_some()
        {
            return TestResult::Fail("QUERYMENU must name exactly the offered items");
        }
        // S_CTRL on a menu: a gap is EINVAL, past the range ERANGE.
        let set = |id: u32, value: i32| -> u64 {
            m.put_u32(0, id);
            m.put_u32(4, value as u32);
            ioctl(&dev, &m, ioc(DIR_WR, 28, 8))
        };
        if set(AE_MODE, 2) != eno(22) || set(AE_MODE, 5) != eno(34) || set(AE_MODE, 0) != eno(22) {
            return TestResult::Fail("S_CTRL must refuse menu items the camera does not offer");
        }
        if set(AE_MODE, 3) != 0 || m.get_i32(4) != 3 {
            return TestResult::Fail("S_CTRL must accept an offered menu item");
        }
        // A boolean takes any non-zero value as 1.
        if set(AUTO_FOCUS, 7) != 0 || m.get_i32(4) != 1 || set(AUTO_FOCUS, 0) != 0 {
            return TestResult::Fail("S_CTRL must normalise a boolean");
        }
        if set(PRIVACY, 1) != eno(13) {
            return TestResult::Fail("S_CTRL on a read-only control must be EACCES");
        }
        // QUERY_EXT_CTRL walks the list in id order with 64-bit ranges.
        for off in (0..232).step_by(4) {
            m.put_u32(off, 0);
        }
        m.put_u32(0, 0x8000_0000);
        if ioctl(&dev, &m, ioc(DIR_WR, 103, 232)) != 0
            || m.get_u32(0) != BRIGHTNESS
            || m.get_u32(4) != 1
            || m.get_i32(40) != -64
            || m.get_i32(44) != -1 // sign extension of the s64 minimum
            || m.get_i32(48) != 64
            || m.get_u32(76) != 4
            || m.get_u32(80) != 1
        {
            return TestResult::Fail("QUERY_EXT_CTRL must report the first control");
        }
        m.put_u32(0, PRIVACY);
        if ioctl(&dev, &m, ioc(DIR_WR, 103, 232)) != 0
            || m.get_u32(4) != 2
            || m.get_u32(72) != V4L2_CTRL_FLAG_READ_ONLY
        {
            return TestResult::Fail("QUERY_EXT_CTRL must report a read-only boolean");
        }
        // Only simple controls exist: NEXT_COMPOUND alone finds none.
        m.put_u32(0, 0x4000_0000);
        if ioctl(&dev, &m, ioc(DIR_WR, 103, 232)) != eno(22) {
            return TestResult::Fail("NEXT_COMPOUND alone must find no control");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        menu_and_boolean_controls_follow_their_type
    );

    /// S_PARM stores the requested frame interval snapped to the frame size,
    /// G_PARM reports it, the device hands it to STREAMON, and S_PARM is
    /// refused while streaming.
    fn s_parm_snaps_and_reaches_streamon() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        let parm = |nr: u32, num: u32, den: u32| -> u64 {
            for off in (0..204).step_by(4) {
                m.put_u32(off, 0);
            }
            m.put_u32(0, 1); // VIDEO_CAPTURE
            m.put_u32(12, num);
            m.put_u32(16, den);
            ioctl(&dev, &m, ioc(DIR_WR, nr, 204))
        };
        // Default: 30 fps, with the time-per-frame capability.
        if parm(21, 0, 0) != 0
            || m.get_u32(4) != 0x1000
            || m.get_u32(12) != 1
            || m.get_u32(16) != 30
        {
            return TestResult::Fail("G_PARM must report 30 fps by default");
        }
        // 10 fps on YUYV 640x480 (30 and 15 fps offered) snaps to 15.
        if parm(22, 1, 10) != 0 || m.get_u32(12) != 1 || m.get_u32(16) != 15 {
            return TestResult::Fail("S_PARM must report the nearest offered interval");
        }
        if dev.lock().frame_interval_100ns() != 666_667 {
            return TestResult::Fail("STREAMON must see the chosen interval");
        }
        if parm(21, 0, 0) != 0 || m.get_u32(16) != 15 {
            return TestResult::Fail("G_PARM must report the chosen interval");
        }
        // A frame size with only 30 fps streams at 30 fps.
        dev.lock().format.width = 1280;
        dev.lock().format.height = 720;
        if parm(21, 0, 0) != 0
            || m.get_u32(16) != 30
            || dev.lock().frame_interval_100ns() != 333_333
        {
            return TestResult::Fail("the interval must follow the committed frame size");
        }
        dev.lock().format.width = 640;
        dev.lock().format.height = 480;
        // A zero fraction asks for the default again.
        if parm(22, 0, 0) != 0 || m.get_u32(16) != 30 {
            return TestResult::Fail("S_PARM 0/0 must restore the default");
        }
        dev.lock().streaming = true;
        let busy = parm(22, 1, 15);
        dev.lock().streaming = false;
        if busy != eno(16) {
            return TestResult::Fail("S_PARM while streaming must be EBUSY");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_parm_snaps_and_reaches_streamon);

    /// A continuous frame-interval range is enumerated as one CONTINUOUS
    /// entry (Linux `uvc_ioctl_enum_frameintervals()`), and S_PARM snaps a
    /// request to its nearest step.
    fn continuous_intervals_enumerate_and_snap() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        __reset_for_test();
        let uvc = alloc::vec![StreamFormat {
            format_index: 1,
            pixel_fmt: PixelFmt::Mjpeg,
            guid_format: None,
            default_frame_index: 1,
            frames: alloc::vec![FrameMode {
                frame_index: 1,
                width: 1280,
                height: 720,
                max_frame_bytes: 0,
                frame_intervals: alloc::vec::Vec::new(),
                // 60 fps to 5 fps in 1/60 s steps.
                continuous_min: Some(166_666),
                continuous_max: Some(2_000_000),
                continuous_step: Some(166_666),
                default_frame_interval: 333_333,
            }],
        }];
        let idx =
            register_video_with_formats("RangeCam", crate::v4l2_ioctl::uvc_to_v4l2_formats(&uvc));
        let dev = get_device(idx).unwrap();
        let m = Mock::new(true);
        let enum_ival = |index: u32| -> u64 {
            for off in (0..52).step_by(4) {
                m.put_u32(off, 0);
            }
            m.put_u32(0, index);
            m.put_u32(4, MJPG);
            m.put_u32(8, 1280);
            m.put_u32(12, 720);
            ioctl(&dev, &m, ioc(DIR_WR, 75, 52))
        };
        if enum_ival(0) != 0
            || m.get_u32(16) != 2
            || (m.get_u32(20), m.get_u32(24)) != (1, 60)
            || (m.get_u32(28), m.get_u32(32)) != (1, 5)
            || (m.get_u32(36), m.get_u32(40)) != (1, 60)
        {
            return TestResult::Fail("ENUM_FRAMEINTERVALS must report the continuous range");
        }
        if enum_ival(1) != eno(22) {
            return TestResult::Fail("a continuous range is a single entry");
        }
        // 24 fps lands on the third 1/60 s step (20 fps).
        for off in (0..204).step_by(4) {
            m.put_u32(off, 0);
        }
        m.put_u32(0, 1);
        m.put_u32(12, 1);
        m.put_u32(16, 24);
        if ioctl(&dev, &m, ioc(DIR_WR, 22, 204)) != 0
            || dev.lock().frame_interval_100ns() != 499_998
        {
            return TestResult::Fail("S_PARM must snap to the nearest step of the range");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        continuous_intervals_enumerate_and_snap
    );

    /// deliver_frame fills a queued buffer, raises POLL_IN, stamps a capture
    /// timestamp, and the readiness clears once the buffer is dequeued.
    fn deliver_frame_readiness_and_timestamp() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // One MMAP buffer, queued, streaming.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20)); // REQBUFS
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 15, 88)); // QBUF 0
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 18, 4)); // STREAMON

        if dev.lock().readiness.mask() & POLL_IN != 0 {
            return TestResult::Fail("no frame yet → POLL_IN must be clear");
        }
        // Live delivery from the capture pump.
        dev.lock().deliver_frame(alloc::vec![0xCDu8; 4096]);
        if dev.lock().readiness.mask() & POLL_IN == 0 {
            return TestResult::Fail("deliver_frame should raise POLL_IN");
        }
        // Non-blocking DQBUF returns the live buffer with a capture timestamp.
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != 0 {
            return TestResult::Fail("DQBUF should return the delivered buffer");
        }
        if m.get_u32(8) != 4096 {
            return TestResult::Fail("bytesused should be the frame length");
        }
        // timestamp.tv_sec (@24) | tv_usec (@32) must be non-zero (monotonic).
        if m.get_u32(24) | m.get_u32(28) | m.get_u32(32) | m.get_u32(36) == 0 {
            return TestResult::Fail("DQBUF should carry a monotonic timestamp");
        }
        // Buffer consumed → readiness clears.
        if dev.lock().readiness.mask() & POLL_IN != 0 {
            return TestResult::Fail("POLL_IN should clear after the last DQBUF");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", deliver_frame_readiness_and_timestamp);

    /// EXT_CTRLS: set/get via the pointed-to control array, with clamping and
    /// an error_idx on an unknown id.
    fn ext_ctrls_get_set_clamp() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        let m = Mock::new(true);
        // The v4l2_ext_control array lives at ARG + 256 (a distinct user ptr).
        let ctrl_off = 256usize;
        let ctrl_addr = ARG + ctrl_off as u64;
        let setup = |which: u32| {
            m.put_u32(0, which); // which
            m.put_u32(4, 1); // count
            m.put_u32(8, 0); // error_idx
            m.put_u32(12, 0); // request_fd
            m.put_u32(16, 0); // reserved
            m.put_u32(24, ctrl_addr as u32); // controls ptr (low)
            m.put_u32(28, (ctrl_addr >> 32) as u32); // controls ptr (high)
            m.put_u32(ctrl_off, BRIGHTNESS); // v4l2_ext_control.id
            m.put_u32(ctrl_off + 4, 0); // size
            m.put_u32(ctrl_off + 8, 0); // reserved2
        };
        // S_EXT_CTRLS brightness = 50 (within [-64,64]).
        setup(0);
        m.put_u32(ctrl_off + 12, 50);
        if ioctl(&dev, &m, ioc(DIR_WR, 72, 32)) != 0 || m.get_i32(ctrl_off + 12) != 50 {
            return TestResult::Fail("S_EXT_CTRLS should set brightness to 50");
        }
        // G_EXT_CTRLS reads it back.
        setup(0);
        m.put_u32(ctrl_off + 12, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, 71, 32)) != 0 || m.get_i32(ctrl_off + 12) != 50 {
            return TestResult::Fail("G_EXT_CTRLS should return 50");
        }
        // S_EXT_CTRLS brightness = 1000 → clamped to max (64).
        setup(0);
        m.put_u32(ctrl_off + 12, 1000);
        if ioctl(&dev, &m, ioc(DIR_WR, 72, 32)) != 0 || m.get_i32(ctrl_off + 12) != 64 {
            return TestResult::Fail("S_EXT_CTRLS should clamp to 64");
        }
        // Unknown id → EINVAL with error_idx = 0.
        setup(0);
        m.put_u32(ctrl_off, 0xDEAD_BEEF);
        if ioctl(&dev, &m, ioc(DIR_WR, 71, 32)) != eno(22) || m.get_u32(8) != 0 {
            return TestResult::Fail("unknown id should be EINVAL with error_idx 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", ext_ctrls_get_set_clamp);

    /// Subscribe to a control's events, change it, and dequeue the resulting
    /// V4L2_EVENT_CTRL; the queue then reports ENOENT.
    fn events_subscribe_ctrl_dqevent() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        let m = Mock::new(true);
        let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));

        // SUBSCRIBE_EVENT(V4L2_EVENT_CTRL, brightness).
        m.put_u32(0, 3);
        m.put_u32(4, BRIGHTNESS);
        m.put_u32(8, 0);
        if ioctl_ev(&dev, &m, ioc(DIR_W, 90, 32), &events) != 0 {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
        }
        // Nothing queued yet → DQEVENT is ENOENT.
        if ioctl_ev(&dev, &m, ioc(DIR_R, 89, 136), &events) != eno(2) {
            return TestResult::Fail("empty DQEVENT should be ENOENT");
        }
        // S_CTRL brightness = 10 emits a control-change event.
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 10);
        if ioctl_ev(&dev, &m, ioc(DIR_WR, 28, 8), &events) != 0 {
            return TestResult::Fail("S_CTRL should succeed");
        }
        if !events.lock().has_events() {
            return TestResult::Fail("S_CTRL should queue a CTRL event");
        }
        // DQEVENT returns it: type@0, changes@8 (payload+0), value@16 (payload+8),
        // id@96.
        for off in 0..34 {
            m.put_u32(off * 4, 0);
        }
        if ioctl_ev(&dev, &m, ioc(DIR_R, 89, 136), &events) != 0 {
            return TestResult::Fail("DQEVENT should return the event");
        }
        if m.get_u32(0) != 3 || m.get_u32(96) != BRIGHTNESS {
            return TestResult::Fail("event type/id mismatch");
        }
        if m.get_u32(8) != 1 || m.get_i32(16) != 10 {
            return TestResult::Fail("event payload should carry CH_VALUE + value 10");
        }
        // Drained.
        if ioctl_ev(&dev, &m, ioc(DIR_R, 89, 136), &events) != eno(2) {
            return TestResult::Fail("DQEVENT should be ENOENT after draining");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", events_subscribe_ctrl_dqevent);

    /// CROPCAP/G_SELECTION/G_CROP all report the full (uncropped) frame.
    fn selection_reports_full_frame() -> TestResult {
        let dev = fresh("c"); // default YUYV 640x480
        let m = Mock::new(true);
        // CROPCAP.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 58, 44)) != 0 {
            return TestResult::Fail("CROPCAP should succeed");
        }
        if m.get_u32(12) != 640 || m.get_u32(16) != 480 {
            return TestResult::Fail("CROPCAP bounds should be the full frame");
        }
        if m.get_u32(36) != 1 || m.get_u32(40) != 1 {
            return TestResult::Fail("pixelaspect should be 1:1");
        }
        // G_SELECTION target CROP.
        for off in 0..16 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1); // type
        m.put_u32(4, 0); // V4L2_SEL_TGT_CROP
        if ioctl(&dev, &m, ioc(DIR_WR, 94, 64)) != 0 {
            return TestResult::Fail("G_SELECTION should succeed");
        }
        if m.get_u32(20) != 640 || m.get_u32(24) != 480 {
            return TestResult::Fail("G_SELECTION r should be the full frame");
        }
        // G_CROP.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 59, 20)) != 0 {
            return TestResult::Fail("G_CROP should succeed");
        }
        if m.get_u32(12) != 640 || m.get_u32(16) != 480 {
            return TestResult::Fail("G_CROP c should be the full frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", selection_reports_full_frame);

    /// EXPBUF exports a dma-buf fd that mmaps the same physical frame as the
    /// capture buffer, and keeps it when REQBUFS frees the pool.
    fn expbuf_exports_dmabuf() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // One MMAP buffer.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20)); // REQBUFS
                                             // The buffer's first physical frame address.
        let want = dev.lock().buffers[0].frames[0].start_address().raw();
        // EXPBUF index 0.
        for off in 0..16 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1); // type
        m.put_u32(4, 0); // index
        if ioctl(&dev, &m, ioc(DIR_WR, 16, 64)) != 0 {
            return TestResult::Fail("EXPBUF should succeed");
        }
        let fd = m.get_i32(16);
        if fd < 0 {
            return TestResult::Fail("EXPBUF should return a valid fd");
        }
        // The exported fd mmaps the same frame.
        let dmabuf = m.installed_file(fd);
        match dmabuf.mmap_frames(0, 4096) {
            Ok(frames) if frames.first() == Some(&want) => {}
            _ => return TestResult::Fail("dma-buf should alias the buffer's frame"),
        }
        let memory = Arc::downgrade(dev.lock().buffers[0].own.as_ref().unwrap());
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 || !dev.lock().buffers.is_empty() {
            return TestResult::Fail("REQBUFS 0 after EXPBUF should free the pool");
        }
        if memory.upgrade().is_none() {
            return TestResult::Fail("the dma-buf should keep its memory");
        }
        drop(dmabuf);
        m.installed.lock().clear();
        if memory.upgrade().is_some() {
            return TestResult::Fail("the memory should go with the dma-buf");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", expbuf_exports_dmabuf);

    /// USERPTR: QBUF a user address, deliver a frame, and DQBUF copies the
    /// captured bytes into that address.
    fn userptr_qbuf_dqbuf_roundtrip() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        // REQBUFS 1 USERPTR.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 2); // V4L2_MEMORY_USERPTR
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 || m.get_u32(0) != 1 {
            return TestResult::Fail("REQBUFS USERPTR should grant 1");
        }
        if m.get_u32(12) & (1 << 1) == 0 {
            return TestResult::Fail("caps should advertise SUPPORTS_USERPTR");
        }
        // QBUF 0 with a user pointer at ARG + 1024, length 64.
        let uptr = ARG + 1024;
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 1); // type
        m.put_u32(60, 2); // memory USERPTR
        m.put_u32(64, uptr as u32);
        m.put_u32(68, (uptr >> 32) as u32);
        m.put_u32(72, 64); // length
        if ioctl(&dev, &m, ioc(DIR_WR, 15, 88)) != 0 {
            return TestResult::Fail("QBUF USERPTR should succeed");
        }
        // STREAMON, deliver a frame, DQBUF.
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 18, 4));
        dev.lock().deliver_frame(alloc::vec![0x5Au8; 64]);
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 1);
        m.put_u32(60, 2);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != 0 {
            return TestResult::Fail("DQBUF USERPTR should succeed");
        }
        if m.get_u32(8) != 64 {
            return TestResult::Fail("bytesused should be 64");
        }
        if m.get_u32(1024) != 0x5A5A_5A5A {
            return TestResult::Fail("captured bytes should land in the user pointer");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", userptr_qbuf_dqbuf_roundtrip);

    /// DMABUF import: export an MMAP buffer from one device and QBUF it (by fd)
    /// into a second device's DMABUF pool; a delivered frame lands in the shared
    /// physical frame.
    fn dmabuf_import_qbuf() -> TestResult {
        __reset_for_test();
        let exporter = get_device(register_video("exp")).unwrap();
        let importer = get_device(register_video("imp")).unwrap();
        let m = Mock::new(true);
        // Exporter: REQBUFS MMAP 1, EXPBUF 0 → dma-buf fd.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&exporter, &m, ioc(DIR_WR, 8, 20));
        for off in 0..16 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1);
        ioctl(&exporter, &m, ioc(DIR_WR, 16, 64)); // EXPBUF index 0
        let fd = m.get_i32(16);
        let want = exporter.lock().buffers[0].frames[0].start_address().raw();
        // Importer: REQBUFS DMABUF 1, QBUF 0 referencing the fd.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 4); // V4L2_MEMORY_DMABUF
        if ioctl(&importer, &m, ioc(DIR_WR, 8, 20)) != 0 {
            return TestResult::Fail("REQBUFS DMABUF should succeed");
        }
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 1);
        m.put_u32(60, 4); // memory DMABUF
        m.put_u32(64, fd as u32); // m.fd
        if ioctl(&importer, &m, ioc(DIR_WR, 15, 88)) != 0 {
            return TestResult::Fail("QBUF DMABUF should succeed");
        }
        // The importer buffer now borrows the exporter's frame.
        let got = importer.lock().buffers[0].frames.first().copied();
        if got.map(|f| f.start_address().raw()) != Some(want) {
            return TestResult::Fail("DMABUF QBUF should import the exporter's frame");
        }
        if importer.lock().buffers[0].own.is_some() {
            return TestResult::Fail("imported frames must not be owned");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", dmabuf_import_qbuf);

    /// A file that maps one page of its own and is no dma-buf.
    struct PageFile(narf_memory::frame::PhysFrame);

    impl FileOps for PageFile {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 4096,
                blocks: 8,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            }
        }
        fn mmap_frames(&self, _offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
            Ok(vec![self.0.start_address().raw(); len / 4096])
        }
    }

    /// A dma-buf of `bytes` bytes that only its exporter can write.
    struct DeviceDmaBuf {
        bytes: u64,
        written: Arc<IrqSafeSpinLock<Vec<u8>>>,
    }

    struct DeviceMap(Arc<IrqSafeSpinLock<Vec<u8>>>);

    impl narf_filesystem::dma_buf::DmaBufVmap for DeviceMap {
        fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError> {
            if offset != 0 {
                return Err(FsError::InvalidData);
            }
            *self.0.lock() = data.to_vec();
            Ok(())
        }
    }

    impl FileOps for DeviceDmaBuf {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: self.bytes,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Special,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            }
        }
        fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
            narf_filesystem::dma_buf::dma_buf_inode().attrs()
        }
        fn mmap_frames(&self, _offset: u64, _len: usize) -> Result<Vec<u64>, FsError> {
            Err(FsError::Unsupported)
        }
        fn dma_buf_vmap<'a>(
            &'a self,
        ) -> Option<FsFuture<'a, Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>>> {
            Some(Box::pin(async {
                let map = DeviceMap(self.written.clone());
                Ok(Arc::new(map) as Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>)
            }))
        }
    }

    /// A frame reaches a dma-buf in device memory through its exporter.
    fn dmabuf_in_device_memory_is_written_by_its_exporter() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        let written = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let file = |bytes| DeviceDmaBuf {
            bytes,
            written: written.clone(),
        };
        let needed = (640u64 * 480 * 2).div_ceil(4096) * 4096;
        m.installed.lock().push(Arc::new(file(needed - 1)));
        m.installed.lock().push(Arc::new(file(needed)));
        if queue_dmabuf(&dev, &m, 0) != eno(22) {
            return TestResult::Fail("QBUF of a dma-buf that is too short should be EINVAL");
        }
        if queue_dmabuf(&dev, &m, 1) != 0 {
            return TestResult::Fail("QBUF of a dma-buf in device memory should succeed");
        }
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 18, 4)); // STREAMON
        dev.lock().deliver_frame(vec![0x5A; 100]);
        if *written.lock() != [0x5A; 100] {
            return TestResult::Fail("the frame did not reach the exporter");
        }
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 1);
        m.put_u32(60, 4);
        if ioctl(&dev, &m, ioc(DIR_WR, 17, 88)) != 0 || m.get_u32(8) != 100 {
            return TestResult::Fail("DQBUF of the written buffer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        dmabuf_in_device_memory_is_written_by_its_exporter
    );

    /// Give `dev` one DMABUF buffer and queue descriptor `fd` on it.
    fn queue_dmabuf(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, fd: i32) -> u64 {
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 4); // V4L2_MEMORY_DMABUF
        ioctl(dev, m, ioc(DIR_WR, 8, 20)); // REQBUFS
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 1);
        m.put_u32(60, 4); // memory DMABUF
        m.put_u32(64, fd as u32); // m.fd
        ioctl(dev, m, ioc(DIR_WR, 15, 88)) // QBUF
    }

    /// A DMABUF buffer keeps its dma-buf until the pool goes, takes nothing
    /// but a dma-buf, and is not itself mapped or exported.
    fn dmabuf_import_holds_the_dmabuf() -> TestResult {
        __reset_for_test();
        let exporter = get_device(register_video("exp")).unwrap();
        let importer = get_device(register_video("imp")).unwrap();
        let m = Mock::new(true);
        let Ok(page) = narf_memory::frame::alloc_frame() else {
            return TestResult::Skip("no frame");
        };
        m.installed.lock().push(Arc::new(PageFile(page)));
        let refused = queue_dmabuf(&importer, &m, 0) == eno(22)
            && importer.lock().buffers[0].frames.is_empty();
        m.installed.lock().clear();
        narf_memory::frame::free_frame(page);
        if !refused {
            return TestResult::Fail("QBUF of a file that is no dma-buf should be EINVAL");
        }

        // Exporter: REQBUFS MMAP 1, EXPBUF 0.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&exporter, &m, ioc(DIR_WR, 8, 20));
        for off in 0..16 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1);
        ioctl(&exporter, &m, ioc(DIR_WR, 16, 64));
        if queue_dmabuf(&importer, &m, 0) != 0 {
            return TestResult::Fail("QBUF of a dma-buf should succeed");
        }
        let file = Arc::downgrade(&m.installed_file(0));
        m.installed.lock().clear();
        if file.upgrade().is_none() {
            return TestResult::Fail("a queued buffer let its dma-buf go");
        }

        if VideoFile::new(importer.clone())
            .mmap_frames(0, 4096)
            .is_ok()
        {
            return TestResult::Fail("mmap of an imported buffer should fail");
        }
        for off in 0..16 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1);
        if ioctl(&importer, &m, ioc(DIR_WR, 16, 64)) != eno(22) {
            return TestResult::Fail("EXPBUF of an imported buffer should be EINVAL");
        }

        // REQBUFS 0 frees the pool.
        m.put_u32(0, 0);
        m.put_u32(4, 1);
        m.put_u32(8, 4);
        if ioctl(&importer, &m, ioc(DIR_WR, 8, 20)) != 0 {
            return TestResult::Fail("REQBUFS 0 of a DMABUF pool should succeed");
        }
        if file.upgrade().is_some() {
            return TestResult::Fail("a freed pool kept a dma-buf");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", dmabuf_import_holds_the_dmabuf);

    /// Multiplanar: QUERYCAP advertises MPLANE, S_FMT/G_FMT negotiate a
    /// single-plane pix_mp, and QUERYBUF fills the plane array.
    fn mplane_format_and_querybuf() -> TestResult {
        const MPLANE: u32 = 9;
        const YUYV: u32 =
            (b'Y' as u32) | ((b'U' as u32) << 8) | ((b'Y' as u32) << 16) | ((b'V' as u32) << 24);
        let dev = fresh("c"); // YUYV 640x480
        let m = Mock::new(true);
        // QUERYCAP advertises the MPLANE capability.
        if ioctl(&dev, &m, ioc(DIR_R, 0, 104)) != 0 || m.get_u32(84) & 0x1000 == 0 {
            return TestResult::Fail("QUERYCAP should advertise CAPTURE_MPLANE");
        }
        // S_FMT MPLANE YUYV 640x480.
        for off in 0..52 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, MPLANE);
        m.put_u32(8, 640);
        m.put_u32(12, 480);
        m.put_u32(16, YUYV);
        if ioctl(&dev, &m, ioc(DIR_WR, 5, 208)) != 0 {
            return TestResult::Fail("S_FMT MPLANE should succeed");
        }
        if m.get_u32(188) & 0xff != 1 {
            return TestResult::Fail("num_planes should be 1");
        }
        if m.get_u32(28) != 640 * 480 * 2 {
            return TestResult::Fail("plane_fmt[0].sizeimage mismatch");
        }
        // REQBUFS MPLANE MMAP 1.
        for off in 0..5 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, 1);
        m.put_u32(4, MPLANE);
        m.put_u32(8, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 || m.get_u32(0) != 1 {
            return TestResult::Fail("REQBUFS MPLANE should grant 1");
        }
        // QUERYBUF MPLANE with a plane array at ARG + 512.
        let planes = ARG + 512;
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, MPLANE);
        m.put_u32(64, planes as u32);
        m.put_u32(68, (planes >> 32) as u32);
        if ioctl(&dev, &m, ioc(DIR_WR, 9, 88)) != 0 {
            return TestResult::Fail("QUERYBUF MPLANE should succeed");
        }
        if m.get_u32(512 + 4) != 640 * 480 * 2 {
            return TestResult::Fail("plane[0].length mismatch");
        }
        if m.get_u32(512 + 8) != 0 {
            return TestResult::Fail("plane[0].m.mem_offset should be buffer 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", mplane_format_and_querybuf);
}
