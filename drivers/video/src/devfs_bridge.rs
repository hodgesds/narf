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
//! 1. Takes the lowest free `/dev/video<N>` number.
//! 2. Registers a [`VideoFile`] node, whose ioctls and mappings
//!    ([`crate::v4l2_ioctl`]) stream the camera's frames.
//! 3. Publishes the node in sysfs (`node_sysfs.rs`).
//!
//! ## FileOps
//!
//! - `read`, `write` → `EINVAL`: `uvc_fops` has neither.
//! - `poll_readiness_for` → `POLL_IN` when a frame is ready, `POLL_PRI` for an
//!   event.
//!
//! ## Linux reference
//!
//! `drivers/media/v4l2-core/v4l2-dev.c::__video_register_device`
//! (GPL-2.0-or-later).  Major 81 = `VIDEO_MAJOR` as defined in
//! `include/uapi/linux/major.h`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use core::future::Future;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::Kobject;
use narf_filesystem::{
    FileOps, FileType, FsError, FsFuture, IoctlContext, MmapBacking, MmapLifetime, Mode, Stat,
    POLL_ERR, POLL_HUP, POLL_IN, POLL_PRI, POLL_RDNORM,
};
use narf_lib::readiness::Readiness;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};

use crate::uvc::commit::VsProbeCommit;

#[path = "node_sysfs.rs"]
mod node_sysfs;

// ── Major number ─────────────────────────────────────────────────────────

/// V4L2 video device major number.
///
/// Linux: `include/uapi/linux/major.h` → `VIDEO_MAJOR 81`.
/// (`drivers/media/v4l2-core/v4l2-dev.c:__video_register_device:918`).
pub const VIDEO_MAJOR: u32 = 81;

/// What `poll` says of a frame that waits.
const READABLE: u32 = POLL_IN | POLL_RDNORM;

// ── Index allocator ───────────────────────────────────────────────────────

/// `VIDEO_NUM_DEVICES`: how many nodes there can be.
const MAX_NODES: usize = 256;

/// The numbers in use (`devnode_nums`). A number is free again once its node is
/// unregistered and nobody has it open any more.
static NUMBERS: SharedRegistryLock<Vec<(usize, Weak<SharedDevice>)>> =
    SharedRegistryLock::new(Vec::new());

type SharedDevice = IrqSafeSpinLock<VideoDevice>;

/// Give the device that `new` makes the lowest free number, and register it.
/// `None` if all numbers are taken. The device is shared memory: the class driver,
/// the files and the capture pump are of three domains.
fn add_node(new: impl FnOnce(usize) -> VideoDevice) -> Option<usize> {
    let mut numbers = NUMBERS.lock();
    numbers.retain(|(_, node)| node.strong_count() != 0);
    let number = (0..MAX_NODES).find(|n| numbers.iter().all(|(taken, _)| taken != n))?;
    let node = Arc::new(IrqSafeSpinLock::new(new(number)));
    numbers.push((number, Arc::downgrade(&node)));
    drop(numbers);
    VIDEO_NODES.lock().push(node);
    Some(number)
}

// ── Per-device state ──────────────────────────────────────────────────────

/// Shared state for one video device.
///
/// The camera driver hands completed frames to `deliver_frame`, which fills
/// the first queued buffer; the V4L2 `DQBUF` ioctl gives that to the reader.
#[derive(Debug)]
pub struct VideoDevice {
    pub index: usize,
    /// Camera description string (e.g. "USB 2.0 Camera").
    pub name: String,
    /// What the nodes of the camera say of it.
    pub(crate) camera: CameraInfo,
    /// Current negotiated capture format (`VIDIOC_G/S_FMT`).
    pub format: crate::v4l2_ioctl::PixFormat,
    /// Supported pixel formats for `VIDIOC_ENUM_FMT`.
    pub formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    /// What the camera answered when it was last asked for a format or an
    /// interval (`uvc_streaming::ctrl`), which `VIDIOC_STREAMON` commits it
    /// to. While it has not answered, `max_payload_transfer_size` is 0.
    pub control: VsProbeCommit,
    /// `bFormatIndex` of the format that stands in for one the camera does
    /// not have (`uvc_streaming::def_format`).
    pub(crate) default_format: u8,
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
    /// Whoever reads or sets controls has them to themselves
    /// (`uvc_video_chain::ctrl_mutex`).
    pub(crate) control_lock: Arc<narf_lib::mutex::Mutex<()>>,
    /// The camera's units, which have its controls ([`set_extension_units`]).
    pub(crate) extension_units: Option<Arc<dyn crate::v4l2_ioctl::ExtensionUnits>>,
    /// What is known of the controls of its extension units (`uvc_control::info`).
    pub(crate) unit_infos: Vec<crate::v4l2_ioctl::UnitInfo>,
    /// How many controls applications mapped, of all chains of the camera
    /// (`uvc_device::nmappings`).
    pub(crate) mapped: Arc<AtomicU32>,
    /// The controls of those that applications mapped (`UVCIOC_CTRL_MAP`).
    pub(crate) mappings: Vec<Arc<crate::v4l2_ioctl::Mapping>>,
    /// The files that set a control which the camera is still at
    /// ([`crate::v4l2_ioctl::INFO_ASYNCHRONOUS`], `uvc_control::handle`).
    pub(crate) setters: Vec<(u32, Weak<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>)>,
    /// What is known of the camera's controls.
    pub(crate) known: Vec<crate::v4l2_ioctl::Known>,
    /// The first node of the same chain of units (`uvc_video_chain`), if this is not
    /// it: the controls, who subscribed to them and what was set are there for all.
    pub(crate) chain: Option<Arc<SharedDevice>>,
    /// The first nodes of the chains of the camera, one list for all its nodes
    /// (`uvc_device::chains`).
    pub(crate) chains: Arc<IrqSafeSpinLock<Vec<Weak<SharedDevice>>>>,
    /// What wakes the readers of the other nodes of the chain, at the first one.
    pub(crate) siblings: Vec<Arc<Readiness>>,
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
    /// How many opens there are of each `enum v4l2_priority`
    /// (`v4l2_prio_state`), of all nodes of the camera.
    pub(crate) opens: Arc<IrqSafeSpinLock<[usize; 4]>>,
    /// Who needs the camera to answer.
    pub(crate) uses: Arc<Uses>,
    /// Set for the metadata node of a camera, which has no pictures.
    pub(crate) meta: Option<crate::v4l2_ioctl::MetaStream>,
    /// The metadata node of this camera. Its lock is taken after this one.
    pub(crate) meta_node: Option<Arc<SharedDevice>>,
    /// The files that subscribed to events.
    pub(crate) listeners: Vec<Weak<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>>,
    /// Whoever sets the queue up, starts or stops it has it to themselves
    /// (`vb2_queue::lock`).
    pub(crate) queue_lock: Arc<narf_lib::mutex::Mutex<()>>,
    /// The last close of `owner` has happened, and a task is still stopping
    /// the stream or giving up the buffers.
    pub(crate) releasing: bool,
    /// Number of the next frame since `STREAMON`, whether a buffer waits for it
    /// or not.
    pub sequence: u32,
    /// What the frames of the stream have come to ([`crate::stream_stats`]).
    pub(crate) stats: crate::stream_stats::StreamStats,
    /// How many buffers were queued so far, which gives each its place.
    pub(crate) turns: u64,
    /// A `DQBUF` waits for a frame.
    pub(crate) waiting_in_dqbuf: bool,
    /// No buffer was queued since the queue was set up or stopped.
    pub(crate) waiting_for_buffers: bool,
    /// Poll/epoll readiness cell. `POLL_IN` is raised when a frame is ready
    /// (a `Done` buffer) and cleared when drained. Shared (`Arc`) with every
    /// [`VideoFile`] so `FileOps::with_readiness` can borrow it without taking
    /// the device lock.
    pub readiness: Arc<Readiness>,
    /// The capture stream failed for good (vb2's `q->error`): `QBUF` and a
    /// waiting `DQBUF` fail with `EIO` and `poll` reports `POLLERR` until
    /// `STREAMOFF` or `REQBUFS` resets the queue.
    pub queue_error: bool,
    /// The camera is gone (`unregister_video`): every further ioctl fails
    /// with `ENODEV`, as on Linux once `video_unregister_device` has run.
    pub disconnected: bool,
}

/// What a camera's class driver knows of the device, which its nodes tell.
#[derive(Clone, Debug, Default)]
pub struct CameraInfo {
    /// `uvc_device::name`, of which nodes tell up to 31 bytes.
    pub name: String,
    /// `usb_make_path`: `usb-<controller>-<port>`. Empty if it is not known.
    pub bus_info: String,
    /// The sysfs directory of the interface that the nodes belong to. Without one
    /// they are under `/sys/devices/virtual`.
    pub parent: Option<TcbArc<Kobject>>,
    /// Its inputs, each with its name and whether it is a camera. `None` for one
    /// that does not lead to a terminal. Without any there is one camera.
    pub inputs: Vec<Option<(String, bool)>>,
    /// The ids of the units and input terminals of its chain, in the order in which
    /// a request goes to them (`uvc_video_chain::entities`).
    pub units: Vec<u8>,
    /// The unit that chooses the input, if the camera has one that may be asked.
    pub selector: Option<u8>,
    /// The camera refuses to be asked for a format without the frame size that it
    /// last answered (`UVC_QUIRK_PROBE_EXTRAFIELDS`).
    pub wants_frame_size: bool,
    /// The start of a stream has the camera forget its controls
    /// (`UVC_QUIRK_RESTORE_CTRLS_ON_INIT`).
    pub forgets_controls: bool,
    /// A node that streams from the same chain of units, with which this one shares
    /// the controls and the priorities of its files.
    pub chain_of: Option<usize>,
    /// Another node of the same camera, whatever chain of units it streams from.
    pub camera_of: Option<usize>,
    /// The ids of all units and input terminals of the camera, in the order of their
    /// descriptors (`uvc_device::entities`).
    pub entities: Vec<u8>,
    /// Where the device is (`usb_device::devpath`), for the log.
    pub path: String,
    /// The directory of the stream in debugfs, `<bus>-<device>-<interface>`. Without one
    /// it has no file `stats`.
    pub stats_name: String,
}

impl VideoDevice {
    pub fn new(index: usize, name: String) -> Self {
        Self::with_formats(index, name, crate::v4l2_ioctl::default_formats())
    }

    /// Construct a device advertising `formats` (from the UVC descriptor walk).
    /// The initial capture format is the first format's first frame size,
    /// until [`Self::set_control`] knows better.
    pub fn with_formats(
        index: usize,
        name: String,
        formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    ) -> Self {
        let (format, control) = crate::v4l2_ioctl::initial_format(&formats, None);
        VideoDevice {
            index,
            camera: CameraInfo {
                name: name.clone(),
                ..Default::default()
            },
            name,
            format,
            formats,
            control,
            default_format: control.format_index,
            controls: crate::v4l2_ioctl::default_controls(),
            controls_pending: false,
            control_lock: Arc::new(narf_lib::mutex::Mutex::new(())),
            extension_units: None,
            unit_infos: Vec::new(),
            mapped: Arc::default(),
            mappings: Vec::new(),
            setters: Vec::new(),
            known: Vec::new(),
            chain: None,
            chains: Arc::new(IrqSafeSpinLock::new(Vec::new())),
            siblings: Vec::new(),
            streaming: false,
            stream_ops: None,
            buffers: Vec::new(),
            owner: None,
            opens: Arc::new(IrqSafeSpinLock::new([0; 4])),
            uses: Arc::default(),
            meta: None,
            meta_node: None,
            listeners: Vec::new(),
            queue_lock: Arc::new(narf_lib::mutex::Mutex::new(())),
            releasing: false,
            sequence: 0,
            stats: Default::default(),
            turns: 0,
            waiting_in_dqbuf: false,
            waiting_for_buffers: true,
            readiness: Arc::new(Readiness::new(0)),
            queue_error: false,
            disconnected: false,
        }
    }

    /// Start from `control`, what the camera streams unless it is told
    /// otherwise. If that is none of the node's formats, it starts from the
    /// first of them, which the camera has not been asked for.
    fn set_control(&mut self, control: VsProbeCommit) {
        let initial = crate::v4l2_ioctl::initial_format(&self.formats, Some(control));
        (self.format, self.control) = initial;
        self.default_format = self.control.format_index;
    }

    /// Something came for files that subscribed, of this node or another of the chain.
    pub(crate) fn wake_subscribers(&self) {
        for readiness in self.siblings.iter().chain([&self.readiness]) {
            readiness.notify(POLL_PRI);
        }
    }

    /// `v4l2_prio_max`: the highest priority of an open, 0 without one.
    pub(crate) fn highest_priority(&self) -> u32 {
        let highest = self.opens.lock().iter().rposition(|opens| *opens != 0);
        highest.unwrap_or(0) as u32
    }

    /// Deliver a freshly captured frame of a camera that numbers none, as the one
    /// after the last and with the time that it is now.
    pub fn deliver_frame(&mut self, data: Vec<u8>) {
        self.deliver(&data, self.sequence, narf_time::monotonic_ns(), false);
    }

    /// Deliver a frame of the camera that [`crate::uvc::Decoder`] put together,
    /// under the number and the time that it has. One that is damaged says so
    /// (`uvc_queue_buffer_complete`).
    ///
    /// The frame is copied straight into the first queued buffer, and `POLL_IN`
    /// is raised so blocked `poll`/`select`/`epoll`/`DQBUF` waiters wake. A
    /// frame that no buffer waits for is lost (`uvc_queue_get_current_buffer`).
    /// The metadata of the frame ([`crate::v4l2_ioctl::deliver_header`]) goes
    /// with it. A frame without a time is an iSight's, whose metadata node hears
    /// of nothing (`uvc_video_decode_isight`).
    pub fn deliver(&mut self, data: &[u8], sequence: u32, timestamp: u64, damaged: bool) {
        if !self.streaming {
            return;
        }
        self.sequence = sequence.wrapping_add(1);
        let filled =
            crate::v4l2_ioctl::fill_queued_buffer(self, data, timestamp, sequence, damaged);
        let Some(failed) = filled else {
            return;
        };
        // `vb2_buffer_done` wakes for every frame, not for the first alone.
        self.readiness.set_event(READABLE, 0, READABLE);
        if let Some(meta) = self.meta_node.as_ref().filter(|_| timestamp != 0) {
            // The video node comes first, then its metadata node.
            let mut meta = meta.lock_nested(1);
            if crate::v4l2_ioctl::complete_metadata(&mut meta, timestamp, sequence, failed) {
                meta.readiness.set_event(READABLE, 0, READABLE);
            }
        }
    }

    /// The length of the longest buffer, 0 without one.
    pub fn longest_buffer(&self) -> u32 {
        let lengths = self.buffers.iter().map(|buf| buf.length);
        lengths.max().unwrap_or(0)
    }

    /// `__vb2_queue_cancel`: nothing streams, and every buffer is userspace's.
    /// Whoever waits for a frame hears of it.
    pub(crate) fn cancel_queue(&mut self) {
        self.streaming = false;
        self.waiting_for_buffers = true;
        self.clear_queue_error();
        for buf in &mut self.buffers {
            buf.cancel();
        }
        if let Some(meta) = &mut self.meta {
            meta.forget();
        }
        self.refresh_readiness();
        self.readiness.notify(READABLE | POLL_ERR);
    }

    /// Recompute the `POLL_IN` readiness level from the current buffer
    /// state. Called after every produce/consume transition.
    pub fn refresh_readiness(&self) {
        let ready = self
            .buffers
            .iter()
            .any(|b| b.state == crate::v4l2_ioctl::QState::Done);
        if ready {
            self.readiness.set(READABLE, 0);
        } else {
            self.readiness.set(0, READABLE);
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
    /// `__vb2_queue_cancel` does).
    pub fn clear_queue_error(&mut self) {
        self.queue_error = false;
        self.readiness.set(0, POLL_ERR);
    }

    /// `vb2_video_unregister_device`: the camera is gone. Every later ioctl is
    /// `ENODEV` and `poll` says so, the stream is over, and the queue has no owner
    /// and no buffers, which the caller lets go of without the device lock.
    #[must_use]
    pub(crate) fn disconnect(&mut self) -> Vec<crate::v4l2_ioctl::V4l2Buffer> {
        self.disconnected = true;
        self.cancel_queue();
        let buffers = core::mem::take(&mut self.buffers);
        self.give_up_queue();
        self.readiness.set(POLL_ERR | POLL_HUP, 0);
        buffers
    }

    /// The queue has no buffers, stream or owner any more.
    pub(crate) fn give_up_queue(&mut self) {
        self.owner = None;
        self.refresh_readiness();
    }
}

// ── Global registry ───────────────────────────────────────────────────────

static VIDEO_NODES: SharedRegistryLock<Vec<Arc<IrqSafeSpinLock<VideoDevice>>>> =
    SharedRegistryLock::new(Vec::new());

/// Register a new UVC camera device; returns the number of its node, or
/// `usize::MAX`, which no node has, if there is none left.
///
/// `name` is the camera device string (from the USB product descriptor
/// or a default like `"USB Video Device"`).
///
/// Linux ref: `__video_register_device` in
/// `drivers/media/v4l2-core/v4l2-dev.c`.
pub fn register_video(name: &str) -> usize {
    let Some(idx) = add_node(|idx| VideoDevice::new(idx, name.into())) else {
        return usize::MAX;
    };
    node_sysfs::publish(idx, 0, name, None);
    idx
}

/// Register a camera advertising a real format table parsed from its UVC
/// streaming descriptors (see [`crate::v4l2_ioctl::uvc_to_v4l2_formats`]).
/// An empty `formats` falls back to [`crate::v4l2_ioctl::default_formats`], so
/// a parse failure still yields a usable node. `control` is what the camera
/// says it streams by default, if it did.
pub fn register_video_with_formats(
    name: &str,
    formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    control: Option<VsProbeCommit>,
) -> usize {
    let camera = CameraInfo {
        name: name.into(),
        ..Default::default()
    };
    register_camera(camera, formats, control)
}

/// [`register_video_with_formats`] for a camera of which `camera` tells.
pub fn register_camera(
    camera: CameraInfo,
    formats: Vec<crate::v4l2_ioctl::FmtEntry>,
    control: Option<VsProbeCommit>,
) -> usize {
    let formats = if formats.is_empty() {
        with_shared_alloc(crate::v4l2_ioctl::default_formats)
    } else {
        formats
    };
    // The class driver, the files and the capture pump are of three domains.
    narf_memory::debug_assert_shared(formats.as_slice());
    let chain = camera.chain_of.and_then(get_device);
    let chain = chain.map(|first| controls_of(&first));
    let begins = chain.is_none();
    let chains = camera.camera_of.and_then(get_device);
    let chains = chains.map(|other| {
        let other = other.lock();
        (other.chains.clone(), other.mapped.clone())
    });
    let new = |idx| {
        let mut dev = VideoDevice::with_formats(idx, camera.name.clone(), formats);
        dev.camera = camera.clone();
        if let Some(control) = control {
            dev.set_control(control);
        }
        if let Some((chains, mapped)) = chains {
            (dev.chains, dev.mapped) = (chains, mapped);
        }
        if let Some(first) = chain {
            {
                let mut first = first.lock();
                dev.opens = first.opens.clone();
                first.siblings.push(dev.readiness.clone());
            }
            dev.controls = Vec::new();
            dev.chain = Some(first);
        }
        dev
    };
    let Some(idx) = add_node(new) else {
        return usize::MAX;
    };
    if let Some(dev) = get_device(idx).filter(|_| begins) {
        let chains = dev.lock().chains.clone();
        with_shared_alloc(|| chains.lock().push(Arc::downgrade(&dev)));
    }
    crate::stream_stats::publish(idx, &camera.stats_name);
    node_sysfs::publish(idx, 0, &camera.name, camera.parent.as_ref());
    add_meta_node(idx, &camera);
    idx
}

/// `uvc_meta_register`: give the camera of node `video` a metadata node. It has to do
/// without if there is no number left.
fn add_meta_node(video: usize, camera: &CameraInfo) {
    let Some(dev) = get_device(video) else {
        return;
    };
    let opens = dev.lock().opens.clone();
    let new = |idx| {
        let mut meta = VideoDevice::new(idx, camera.name.clone());
        meta.camera = camera.clone();
        crate::v4l2_ioctl::MetaStream::attach(&mut meta);
        meta.opens = opens;
        meta
    };
    let Some(number) = add_node(new) else {
        return;
    };
    let meta = get_device(number);
    dev.lock().meta_node = meta;
    node_sysfs::publish(number, 1, &camera.name, camera.parent.as_ref());
}

/// The metadata node of the camera of node `index` has `format` too, as
/// `uvc_meta_init` finds it. False if there is no such node.
pub fn add_metadata_format(index: usize, format: u32) -> bool {
    let meta = get_device(index).and_then(|dev| dev.lock().meta_node.clone());
    let Some(meta) = meta else {
        return false;
    };
    let mut meta = meta.lock();
    let Some(stream) = &mut meta.meta else {
        return false;
    };
    with_shared_alloc(|| stream.add_format(format));
    true
}

/// Start a registered video device from what its camera streams by default,
/// which `defaults` asks it for. If an application has chosen a format by then,
/// that one stays, and the camera is not asked.
pub async fn set_default_stream(
    index: usize,
    defaults: impl Future<Output = Option<VsProbeCommit>>,
) {
    let Some(dev) = get_device(index) else {
        return;
    };
    let queue_lock = dev.lock().queue_lock.clone();
    let _turn = queue_lock.lock().await;
    let asked = {
        let g = dev.lock();
        g.control.max_payload_transfer_size != 0 || !g.buffers.is_empty()
    };
    if asked {
        return;
    }
    if let Some(control) = defaults.await {
        dev.lock().set_control(control);
    }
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

/// Who needs a camera to answer (`uvc_device::status_users`): the requests that ask it
/// for something, for as long as they take, and how many there were so far.
#[derive(Debug, Default)]
pub(crate) struct Uses {
    now: AtomicU32,
    all: AtomicU32,
}

/// The node that has the controls of the chain that `dev` streams from.
pub(crate) fn controls_of(dev: &Arc<SharedDevice>) -> Arc<SharedDevice> {
    let first = dev.lock().chain.clone();
    first.unwrap_or_else(|| dev.clone())
}

/// One use of a camera (`uvc_pm_get`), which ends with this (`uvc_pm_put`).
#[derive(Debug)]
pub(crate) struct CameraUse(Arc<Uses>);

impl CameraUse {
    pub(crate) fn of(dev: &SharedDevice) -> Self {
        let uses = dev.lock().uses.clone();
        uses.now.fetch_add(1, Ordering::SeqCst);
        uses.all.fetch_add(1, Ordering::SeqCst);
        CameraUse(uses)
    }
}

impl Drop for CameraUse {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether node `index` needs its camera now: it streams, a request asks the camera
/// for something, or the camera takes its time to set a control for a file that is
/// still open. With that goes how many such requests there were so far.
pub fn camera_uses(index: usize) -> (bool, u32) {
    let Some(dev) = get_device(index) else {
        return (false, 0);
    };
    let dev = dev.lock();
    let mut setters = dev.setters.iter();
    let waits = setters.any(|(_, file)| file.strong_count() != 0);
    let asks = dev.uses.now.load(Ordering::SeqCst) != 0;
    let all = dev.uses.all.load(Ordering::SeqCst);
    (dev.streaming || waits || asks, all)
}

#[doc(hidden)]
/// Test-only: as if a request asked the camera of `/dev/video<index>` for something,
/// or was over.
pub fn __use_for_test(index: usize, used: bool) {
    if let Some(dev) = get_device(index) {
        let uses = dev.lock().uses.clone();
        if uses.now.swap(u32::from(used), Ordering::SeqCst) == 0 && used {
            uses.all.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Replace a registered video device's control list with the one
/// built from the device's real PU/CT descriptors, for whose ranges the
/// hardware is asked when they are needed. Called by the class driver that bound the
/// hardware, right after registration. An empty list is a real
/// outcome — a camera whose descriptors advertise no controls
/// advertises none — and replaces the synthetic
/// [`crate::v4l2_ioctl::default_controls`] table the node started
/// with. Returns `false` when no device with `index` is registered.
pub fn set_controls(index: usize, controls: Vec<crate::v4l2_ioctl::ControlState>) -> bool {
    match get_device(index) {
        Some(dev) => {
            let mut g = dev.lock();
            // Those that applications mapped stay.
            let old = core::mem::replace(&mut g.controls, controls);
            let is_mapped = |c: &crate::v4l2_ioctl::ControlState| {
                c.place.is_some_and(|place| place.control.is_none())
            };
            with_shared_alloc(|| g.controls.extend(old.into_iter().filter(is_mapped)));
            g.sort_controls();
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

/// The camera of a registered video device was reset: the controls that programs set, of
/// all its chains, are set again (`uvc_ctrl_restore_values` in `uvc_reset_resume`).
pub async fn restore_controls(index: usize) {
    if let Some(dev) = get_device(index) {
        crate::v4l2_ioctl::set_controls_again(&dev).await;
    }
}

/// `usb_device::devpath` of the camera of a registered video device.
pub fn path_of(index: usize) -> Option<String> {
    let dev = get_device(index)?;
    let path = dev.lock().camera.path.clone();
    Some(path)
}

/// Tell the units of the camera of a registered video device, which its controls and
/// `UVCIOC_CTRL_QUERY` ask. Called by the class driver, right after registration.
/// Returns `false` when no device with `index` is registered.
pub fn set_extension_units(
    index: usize,
    units: Arc<dyn crate::v4l2_ioctl::ExtensionUnits>,
) -> bool {
    match get_device(index) {
        Some(dev) => {
            let mut g = dev.lock();
            g.extension_units = Some(units);
            g.unit_infos.clear();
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

/// Detach half of [`register_video`] / [`register_video_with_formats`]
/// (`uvc_unregister_video`): the node with `index` goes from the registry, `/dev`
/// and sysfs, and its queue is given up. Returns `false` when no node with
/// `index` is registered (already detached, or never bound).
///
/// Lookup is by the node's `index` field, never by vector position, so removing
/// one entry never renumbers another node. Who has the node open keeps the
/// device: its ioctls are `ENODEV`, `poll` says `POLLHUP`, and a `DQBUF` that waits
/// is `EINVAL`. The number is free again after the last close. The class driver
/// must have stopped its capture pump already.
pub fn unregister_video(index: usize) -> bool {
    let Some(meta) = unregister_node(index) else {
        return false;
    };
    // A metadata node has none of its own.
    if let Some(meta) = meta {
        unregister_node(meta);
    }
    true
}

/// The part of [`unregister_video`] for one node. Gives the number of its metadata node,
/// if it has one, or `None` if no node with `index` is registered.
fn unregister_node(index: usize) -> Option<Option<usize>> {
    let node = {
        let mut nodes = VIDEO_NODES.lock();
        let at = nodes.iter().position(|d| d.lock().index == index);
        at.map(|at| nodes.remove(at))
    }?;
    let (parent, stats_name, is_meta) = {
        let dev = node.lock();
        let camera = &dev.camera;
        let is_meta = dev.meta.is_some();
        (camera.parent.clone(), camera.stats_name.clone(), is_meta)
    };
    node_sysfs::withdraw(index, parent.as_ref());
    let (buffers, meta) = {
        let mut dev = node.lock();
        (dev.disconnect(), dev.meta_node.take())
    };
    if !is_meta {
        crate::stream_stats::withdraw(&stats_name);
    }
    // An exporter may have more to do when its dma-buf goes.
    if buffers.iter().any(|buf| buf.is_imported()) {
        narf_scheduler::spawn(async move { drop(buffers) });
    }
    Some(meta.map(|meta| meta.lock().index))
}

/// Test-only: reset the global registry and the numbers.
#[doc(hidden)]
pub fn __reset_for_test() {
    VIDEO_NODES.lock().clear();
    NUMBERS.lock().clear();
}

// ── devfs file node ───────────────────────────────────────────────────────

/// One open of a node (`struct v4l2_fh`). It lasts until the last descriptor
/// and the last mapping of that open are gone, wherever that happens.
#[derive(Debug)]
struct VideoOpen {
    dev: Arc<IrqSafeSpinLock<VideoDevice>>,
    /// V4L2 event state (`SUBSCRIBE_EVENT`/`DQEVENT`) and priority.
    events: Arc<IrqSafeSpinLock<crate::v4l2_ioctl::FdEvents>>,
    /// Counted in [`VideoDevice::opens`]. The devfs node itself is not.
    counted: bool,
}

impl Drop for VideoOpen {
    fn drop(&mut self) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        if self.counted {
            let opens = self.dev.lock().opens.clone();
            let mut opens = opens.lock();
            let priority = self.events.lock().priority as usize;
            opens[priority] = opens[priority].saturating_sub(1);
        }
        crate::v4l2_ioctl::release(&self.dev, &self.events);
        if self.counted {
            crate::uvc_dbg!(Calls, "uvc_v4l2_release");
        }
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
        Self::with(dev, false)
    }

    fn with(dev: Arc<IrqSafeSpinLock<VideoDevice>>, counted: bool) -> Self {
        let events = crate::v4l2_ioctl::FdEvents::new();
        let readiness = {
            let dev = dev.lock();
            if counted {
                dev.opens.lock()[events.priority as usize] += 1;
            }
            dev.readiness.clone()
        };
        VideoFile {
            open: Arc::new(VideoOpen {
                dev: dev.clone(),
                events: Arc::new(IrqSafeSpinLock::new(events)),
                counted,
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

    /// `v4l2_read` of a device whose driver reads nothing.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = Box::pin(async move { Err(FsError::InvalidData) });
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// `v4l2_write`, as [`Self::read`].
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = Box::pin(async move { Err(FsError::InvalidData) });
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

    /// All that [`Self::poll_readiness_for`] knows.
    fn poll_readiness(&self) -> u32 {
        self.poll_readiness_for(0, u32::MAX)
    }

    /// `v4l2_poll` and `vb2_poll`. Whoever asks for frames is told of one, or of
    /// an error where none will come: while nothing streams, no buffer was queued
    /// yet, or the queue failed. `POLL_PRI` is for an event of this file
    /// (`DQEVENT`), and alone for a file that asks for no frames. Without its
    /// camera the node says all but that there is a frame.
    fn poll_readiness_for(&self, _offset: u64, interest: u32) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let mut mask = 0;
        {
            let dev = self.dev.lock();
            if dev.disconnected {
                return POLL_ERR | POLL_HUP | POLL_PRI;
            }
            if interest & READABLE != 0 {
                let idle = !dev.streaming || dev.waiting_for_buffers;
                mask = if idle || dev.queue_error {
                    POLL_ERR
                } else {
                    self.readiness.mask() & READABLE
                };
            }
        }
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

    /// The cell knows only of frames and of a queue that failed. The rest of
    /// [`Self::poll_readiness`] counts too for who starts to wait.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        // The error of the queue is for who waits for frames.
        let on_cell = match interest & READABLE {
            0 => interest & !POLL_ERR,
            _ => interest,
        };
        let armed = self.readiness.arm(task_id, on_cell, waker);
        let ready = self.poll_readiness_for(0, interest) & interest;
        if ready == 0 {
            return Some(armed);
        }
        self.readiness.disarm(task_id);
        Some(core::task::Poll::Ready(ready))
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let _ = self.readiness.arm_persistent(id, interest, waker);
        Some(self.poll_readiness_for(0, interest) & interest)
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let _ = self.readiness.arm_persistent_exclusive(id, interest, waker);
        Some(self.poll_readiness_for(0, interest) & interest)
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
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        crate::uvc_dbg!(Calls, "uvc_v4l2_open");
        Ok(Some(
            TcbArc::new(VideoFile::with(self.dev.clone(), true)) as TcbArc<dyn FileOps>
        ))
    }

    /// `vb2_mmap`: a buffer is mapped shared and readable.
    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        const PROT_READ: u32 = 1;
        const MAP_SHARED: u32 = 1;
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if self.dev.lock().disconnected {
            return Err(FsError::NoDevice);
        }
        if flags & MAP_SHARED == 0 || prot & PROT_READ == 0 {
            return Err(FsError::InvalidData);
        }
        Ok(prot)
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
pub fn lookup_video(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let rest = name.strip_prefix("video")?;
    let idx: usize = rest.parse().ok()?;
    let dev = get_device(idx)?;
    Some(TcbArc::new(VideoFile::new(dev)) as TcbArc<dyn FileOps>)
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

    /// The directory of a node in sysfs.
    fn node_kobject(name: &str) -> Option<TcbArc<narf_filesystem::sysfs::Kobject>> {
        let devices = narf_filesystem::sysfs::sysfs_root().get_child("devices")?;
        let class = devices.get_child("virtual")?.get_child("video4linux")?;
        class.get_child(name)
    }

    /// A node is in sysfs with what udev asks for, and gone with its camera.
    fn nodes_come_and_go_in_sysfs() -> TestResult {
        use narf_filesystem::sysfs::{class_register, sysfs_root};
        use narf_filesystem::uevent::{UeventAction, UeventReader};
        narf_filesystem::sysfs::__reset_for_test();
        __reset_for_test();
        let first = register_video("Cam A");
        let second = register_video("A camera with a name of more than 31 bytes");
        let Some(kobj) = node_kobject("video1") else {
            return TestResult::Fail("video1 has no directory");
        };
        for (attr, want) in [
            ("name", "A camera with a name of more th\n"),
            ("index", "0\n"),
            ("dev", "81:1\n"),
            ("dev_debug", "0\n"),
            ("uevent", "MAJOR=81\nMINOR=1\nDEVNAME=video1\n"),
        ] {
            if kobj.attr_show(attr).as_deref() != Some(want) {
                return TestResult::Fail("a node should have the attributes of v4l2-dev");
            }
        }
        for (text, taken, now) in [
            ("0x1f\n", true, "31\n"),
            ("010", true, "8\n"),
            ("65536", false, "8\n"),
            ("-1", false, "8\n"),
        ] {
            let stored = kobj.attr_store("dev_debug", text.as_bytes());
            if stored.is_some_and(|r| r.is_ok()) != taken
                || kobj.attr_show("dev_debug").as_deref() != Some(now)
            {
                return TestResult::Fail("dev_debug should take a number of 16 bits");
            }
        }
        let mut events = UeventReader::new();
        let chars = || sysfs_root().get_child("dev")?.get_child("char");
        let linked = || chars().is_some_and(|dir| dir.get_symlink("81:1").is_some());
        if !linked() || !unregister_video(second) {
            return TestResult::Fail("/sys/dev/char should know the node");
        }
        let class = class_register("video4linux");
        if linked() || class.get_symlink("video1").is_some() || node_kobject("video1").is_some() {
            return TestResult::Fail("a node should leave nothing in sysfs");
        }
        let removed = events.drain(16).into_iter().any(|event| {
            event.action == UeventAction::Remove
                && event.devpath == "/devices/virtual/video4linux/video1"
                && event.subsystem == "video4linux"
        });
        if !removed {
            return TestResult::Fail("the end of a node should be a uevent");
        }
        unregister_video(first);
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/devfs_bridge", nodes_come_and_go_in_sysfs);

    /// `devnode_find`: the lowest free number, and it is free after the last close.
    fn numbers_are_used_again() -> TestResult {
        __reset_for_test();
        let first = register_video("Cam A");
        let second = register_video("Cam B");
        let open = VideoFile::new(get_device(first).unwrap());
        unregister_video(first);
        let third = register_video("Cam C");
        drop(open);
        let fourth = register_video("Cam D");
        for index in [second, third, fourth] {
            unregister_video(index);
        }
        if (first, second, third, fourth) != (0, 1, 2, 0) {
            return TestResult::Fail("a number should be free after the last close");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/devfs_bridge", numbers_are_used_again);

    /// /sys/class/video4linux/video0/name returns the camera string.
    fn smoke_video_sysfs_name_attr() -> TestResult {
        narf_filesystem::sysfs::__reset_for_test();
        __reset_for_test();
        let _idx = register_video("TestCam");
        use narf_filesystem::sysfs::class_register;
        let class = class_register("video4linux");
        if class.get_symlink("video0").as_deref()
            != Some("../../devices/virtual/video4linux/video0")
        {
            return TestResult::Fail("video0 should be linked under video4linux");
        }
        let Some(kobj) = node_kobject("video0") else {
            return TestResult::Fail("video0 has no directory");
        };
        let val = kobj.attr_show("name");
        match val {
            Some(s) if s.contains("TestCam") => TestResult::Pass,
            Some(_) => TestResult::Fail("name attr has wrong value"),
            None => TestResult::Fail("name attr missing"),
        }
    }
    kernel_test_in!("drivers/video/devfs_bridge", smoke_video_sysfs_name_attr);

    /// A camera has neither `read` nor `write`.
    fn smoke_video_has_no_read_or_write() -> TestResult {
        __reset_for_test();
        let idx = register_video("TestCam");
        let file = VideoFile::new(get_device(idx).unwrap());
        let mut byte = [0u8; 1];
        if narf_scheduler::block_on(file.read(0, &mut byte)) != Err(FsError::InvalidData)
            || narf_scheduler::block_on(file.write(0, &byte)) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("read and write should be EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/devfs_bridge",
        smoke_video_has_no_read_or_write
    );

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
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_filesystem::IoctlContext;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::address_space::UserPagePin;
    use narf_memory::frame::{alloc_frame, free_frame, PhysFrame};

    mod compat32;
    mod controls;
    mod formats;
    mod limits;
    mod mappings;
    mod metadata;
    mod unit_controls;
    mod units;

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
        /// The caller is a 32-bit program.
        compat: bool,
        /// Files "installed" via `install_file`, indexed by returned fd.
        installed: IrqSafeSpinLock<Vec<TcbArc<dyn FileOps>>>,
        /// The pages that are mapped at [`PAGES`].
        pages: Vec<PhysFrame>,
    }

    /// Where the pages of a [`Mock`] are.
    const PAGES: u64 = 0x10_0000;

    impl Drop for Mock {
        fn drop(&mut self) {
            for page in self.pages.drain(..) {
                free_frame(page);
            }
        }
    }
    impl Mock {
        fn new(nonblock: bool) -> Self {
            Self {
                mem: IrqSafeSpinLock::new(vec![0u8; 8192]),
                nonblock,
                compat: false,
                installed: IrqSafeSpinLock::new(Vec::new()),
                pages: Vec::new(),
            }
        }
        /// With `count` zeroed pages.
        fn with_pages(count: usize) -> Option<Self> {
            let mut mock = Self::new(true);
            for _ in 0..count {
                let page = alloc_frame().ok()?;
                // SAFETY: the page is new and nobody else's.
                unsafe {
                    core::ptr::write_bytes(page.start_address().kernel_mut_ptr::<u8>(), 0, 4096);
                }
                mock.pages.push(page);
            }
            Some(mock)
        }
        /// The byte at `at` of the pages.
        fn page_byte(&self, at: usize) -> u8 {
            let page = self.pages[at / 4096].start_address();
            // SAFETY: the page is this mock's, and `at % 4096` is within it.
            unsafe { *page.kernel_ptr::<u8>().add(at % 4096) }
        }
        fn installed_file(&self, fd: i32) -> TcbArc<dyn FileOps> {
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
            narf_lib::context::might_fault();
            let m = self.mem.lock();
            let a = a as usize;
            b.copy_from_slice(m.get(a..a + b.len()).ok_or(FsError::BadAddress)?);
            Ok(())
        }
        fn write(&self, a: u64, b: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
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
        fn in_compat_syscall(&self) -> bool {
            self.compat
        }
        fn install_file(&self, file: TcbArc<dyn FileOps>, _cloexec: bool) -> Result<i32, FsError> {
            let mut t = self.installed.lock();
            let fd = t.len() as i32;
            t.push(file);
            Ok(fd)
        }
        fn file(&self, fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
            self.installed
                .lock()
                .get(fd as usize)
                .cloned()
                .ok_or(FsError::BadFd)
        }
        fn pin_user_pages(
            &self,
            address: u64,
            pages: u64,
            _writable: bool,
        ) -> Result<Vec<UserPagePin>, FsError> {
            let first = address.checked_sub(PAGES).ok_or(FsError::BadAddress)? / 4096;
            let range = first as usize..(first + pages) as usize;
            let pages = self.pages.get(range).ok_or(FsError::BadAddress)?;
            let pin = |page: &PhysFrame| {
                // SAFETY: the mock has the page, which came from `alloc_frame`,
                // and gives it back with `free_frame`.
                unsafe { UserPagePin::retain_ram(page.start_address()) }
            };
            Ok(pages.iter().map(pin).collect())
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

    /// Bytes of a frame of the camera that [`small`] makes.
    const SMALL: u32 = 48 * 32 * 2;

    /// A camera whose frames take less than a page.
    fn small() -> Arc<IrqSafeSpinLock<VideoDevice>> {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        __reset_for_test();
        let format = StreamFormat {
            format_index: 1,
            pixel_fmt: PixelFmt::Yuyv,
            frame_len: Default::default(),
            guid_format: None,
            default_frame_index: 1,
            color: None,
            frames: vec![FrameMode {
                frame_index: 1,
                width: 48,
                height: 32,
                max_frame_bytes: SMALL,
                frame_intervals: vec![333_333],
                continuous_min: None,
                continuous_max: None,
                continuous_step: None,
                default_frame_interval: 333_333,
            }],
        };
        let formats = crate::v4l2_ioctl::uvc_to_v4l2_formats(&[format]);
        let idx = register_video_with_formats("SmallCam", formats, None);
        get_device(idx).unwrap()
    }

    /// REQBUFS.
    fn request(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, count: u32, memory: u32) -> u64 {
        m.put_u32(0, count);
        m.put_u32(4, 1);
        m.put_u32(8, memory);
        ioctl(dev, m, ioc(DIR_WR, 8, 20))
    }

    const QUERYBUF: u32 = 9;
    const QBUF: u32 = 15;
    const DQBUF: u32 = 17;
    const PREPARE_BUF: u32 = 93;

    /// The request `nr` on MMAP buffer `index`.
    fn on_buffer(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, nr: u32, index: u32) -> u64 {
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, index);
        m.put_u32(4, 1);
        m.put_u32(60, 1);
        ioctl(dev, m, ioc(DIR_WR, nr, 88))
    }

    /// STREAMON or STREAMOFF.
    fn stream(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, on: bool) -> u64 {
        m.put_u32(0, 1);
        ioctl(dev, m, ioc(DIR_W, if on { 18 } else { 19 }, 4))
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
        // DEVICE_CAPS | STREAMING | EXT_PIX_FORMAT | VIDEO_CAPTURE, and of the
        // node itself all but the first.
        if caps != 0x8420_0001 || m.get_u32(88) != 0x0420_0001 {
            return TestResult::Fail("caps are not those of uvcvideo");
        }
        if m.get_str(0, 16) != "uvcvideo" {
            return TestResult::Fail("driver should be uvcvideo");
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
        if m.get_u32(12) != 0x17 {
            return TestResult::Fail("REQBUFS caps should be those of a camera on Linux");
        }
        // QUERYBUF index 1 → MMAP, with a cookie of its own.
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
        if length != 640 * 480 * 2 {
            return TestResult::Fail("buffer length should be sizeimage");
        }
        if offset != 1 << 15 {
            return TestResult::Fail("the cookie should say which buffer it is");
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
        dev.lock().deliver_frame(alloc::vec![0xABu8; 4096]);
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
        // Unplug: the open handle keeps its device, which now refuses all. Whoever
        // waits for a frame hears that nothing streams.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 18, 4)) != 0 {
            return TestResult::Fail("STREAMON should succeed again");
        }
        let file = VideoFile::new(dev.clone());
        let waker = Waker::from(Arc::new(Wakes(AtomicUsize::new(0))));
        let mut cx = Context::from_waker(&waker);
        blocking.put_u32(4, 1);
        blocking.put_u32(60, 1);
        let mut call = file.ioctl_user(ioc(DIR_WR, 17, 88), ARG, &blocking);
        if call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQBUF should wait for a frame");
        }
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
        if !matches!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(e)) if e == eno(22)) {
            return TestResult::Fail("a DQBUF that waited should be EINVAL");
        }
        let g = dev.lock();
        if g.streaming || !g.buffers.is_empty() || g.owner.is_some() {
            return TestResult::Fail("an unplugged camera should have no queue");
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

    /// What the camera answers to a PROBE, and what it was asked for so far.
    static ANSWER: IrqSafeSpinLock<Result<VsProbeCommit, i64>> = IrqSafeSpinLock::new(Err(5));
    static ASKED: IrqSafeSpinLock<Vec<VsProbeCommit>> = IrqSafeSpinLock::new(Vec::new());
    /// What STREAMON committed it to.
    static STARTED: IrqSafeSpinLock<Option<VsProbeCommit>> = IrqSafeSpinLock::new(None);

    fn probe_hook(_node: usize, wish: VsProbeCommit) -> crate::v4l2_ioctl::ProbeHookFuture {
        Box::pin(async move {
            ASKED.lock().push(wish);
            *ANSWER.lock()
        })
    }

    fn start_hook(_node: usize, control: VsProbeCommit) -> crate::v4l2_ioctl::StreamHookFuture {
        Box::pin(async move {
            *STARTED.lock() = Some(control);
            Ok(())
        })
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

    const HOOKS: crate::v4l2_ioctl::StreamOps = crate::v4l2_ioctl::StreamOps {
        probe: probe_hook,
        start: start_hook,
        stop: stop_hook,
    };

    /// TRY_FMT, S_FMT and S_PARM ask the camera and report its answer; STREAMON
    /// commits it to the last one that an application set.
    fn formats_are_what_the_camera_answers() -> TestResult {
        let dev = fresh("c");
        dev.lock().stream_ops = Some(HOOKS);
        ASKED.lock().clear();
        *STARTED.lock() = None;
        let m = Mock::new(true);
        // (error, width, sizeimage) of a request for 700x500 YUYV.
        let format = |nr: u32| {
            m.put_u32(0, 1);
            m.put_u32(8, 700);
            m.put_u32(12, 500);
            m.put_u32(16, YUYV);
            let error = ioctl(&dev, &m, ioc(DIR_WR, nr, 208));
            (error, m.get_u32(8), m.get_u32(28))
        };
        let mut answer = VsProbeCommit {
            hint: 1,
            format_index: 1,
            frame_index: 2,
            frame_interval: 666_666,
            max_video_frame_size: 12_345,
            max_payload_transfer_size: 800,
            ..Default::default()
        };
        *ANSWER.lock() = Ok(answer);
        let wish = VsProbeCommit {
            hint: 1,
            format_index: 1,
            frame_index: 1,
            frame_interval: 333_333,
            ..Default::default()
        };
        if format(64) != (0, 1280, 12_345) || *ASKED.lock() != [wish] {
            return TestResult::Fail("TRY_FMT should report what the camera makes of 640x480");
        }
        if format(4) != (0, 640, 640 * 480 * 2) {
            return TestResult::Fail("TRY_FMT should change nothing");
        }
        if format(5) != (0, 1280, 12_345) || format(4) != (0, 1280, 12_345) {
            return TestResult::Fail("S_FMT should set what the camera answered");
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 21, 204)) != 0 || m.get_u32(16) != 15 {
            return TestResult::Fail("the interval should be the camera's");
        }
        // An index that no descriptor has stands for what it was asked for.
        answer.frame_index = 9;
        *ANSWER.lock() = Ok(answer);
        if format(5) != (0, 640, 12_345) {
            return TestResult::Fail("an unknown frame should leave the chosen one");
        }
        *ANSWER.lock() = Err(5);
        if format(5).0 != eno(5) || format(64).0 != eno(5) || format(4) != (0, 640, 12_345) {
            return TestResult::Fail("a format the camera refuses should be EIO and not be set");
        }
        // With buffers the format stays, but the camera has its say first.
        m.put_u32(0, 1);
        m.put_u32(4, 1);
        m.put_u32(8, 1);
        ioctl(&dev, &m, ioc(DIR_WR, 8, 20));
        if format(5).0 != eno(5) {
            return TestResult::Fail("S_FMT with buffers should ask the camera first");
        }
        *ANSWER.lock() = Ok(answer);
        if format(5).0 != eno(16) || format(64).0 != 0 {
            return TestResult::Fail("S_FMT with buffers should be EBUSY");
        }
        ASKED.lock().clear();
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 18, 4)) != 0 || *STARTED.lock() != Some(answer) {
            return TestResult::Fail("STREAMON should commit the camera to its answer");
        }
        if !ASKED.lock().is_empty() {
            return TestResult::Fail("nothing should ask the camera again");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", formats_are_what_the_camera_answers);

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
        *ANSWER.lock() = Ok(dev.lock().control);
        dev.lock().stream_ops = Some(HOOKS);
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
        let waits = third
            .ioctl_user(ioc(DIR_WR, 8, 20), ARG, &m)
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
            if !g.buffers.is_empty() || g.streaming || g.owner.is_some() {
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

    /// S_CTRL reaches the camera with the clamped value, and G_CTRL says what the
    /// camera says (#809).
    fn s_ctrl_routes_to_hardware() -> TestResult {
        use unit_controls::{integer, FakeUnits, GET_CUR, SET_CUR};
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        let units = FakeUnits::of(&dev);
        let index = dev.lock().index;
        let brightness = integer(2, crate::uvc::ControlId::Brightness);
        set_controls(index, vec![brightness]);
        let m = Mock::new(true);
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 200);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != 0 || m.get_i32(4) != 100 {
            return TestResult::Fail("S_CTRL should succeed and report 100");
        }
        if units.asked() != [(SET_CUR, 2, 2, vec![100, 0])] {
            return TestResult::Fail("S_CTRL must issue exactly one SET_CUR(100)");
        }
        units.hold((2, 2), &[42, 0]);
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, 27, 8)) != 0 || m.get_i32(4) != 42 {
            return TestResult::Fail("G_CTRL should return the camera's value 42");
        }
        if units.asked() != [(GET_CUR, 2, 2, Vec::new())] {
            return TestResult::Fail("G_CTRL must issue exactly one GET_CUR");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_ctrl_routes_to_hardware);

    /// A failed SET_CUR or GET_CUR fails the ioctl with its errno, and a value that the
    /// camera never took is told to nobody (#809).
    fn s_ctrl_hardware_failure_is_told() -> TestResult {
        use unit_controls::{integer, FakeUnits, GET_CUR, SET_CUR};
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        let units = FakeUnits::of(&dev);
        let index = dev.lock().index;
        let brightness = integer(2, crate::uvc::ControlId::Brightness);
        set_controls(index, vec![brightness]);
        units.refuse((SET_CUR, 2, 2), 5);
        units.refuse((GET_CUR, 2, 2), 5);
        let m = Mock::new(true);
        let ask = |nr: u32, value: u32| {
            m.put_u32(0, BRIGHTNESS);
            m.put_u32(4, value);
            (ioctl(&dev, &m, ioc(DIR_WR, nr, 8)), m.get_i32(4))
        };
        if ask(28, 10).0 != eno(5) || ask(27, 7).0 != eno(5) {
            return TestResult::Fail("a failed request to the camera should be EIO");
        }
        units.forgive();
        if ask(27, 7) != (0, 0) {
            return TestResult::Fail("G_CTRL should tell the value from before");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_ctrl_hardware_failure_is_told);

    /// An unknown control id is EINVAL before the camera is asked.
    fn s_ctrl_unknown_id_never_reaches_hardware() -> TestResult {
        let dev = fresh("c");
        let units = unit_controls::FakeUnits::of(&dev);
        let m = Mock::new(true);
        m.put_u32(0, 0xDEAD_BEEF);
        m.put_u32(4, 10);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != eno(22) {
            return TestResult::Fail("unknown S_CTRL id should be EINVAL");
        }
        if !units.asked().is_empty() {
            return TestResult::Fail("unknown id must not reach the camera");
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
        dev.lock().deliver_frame(alloc::vec![0u8; 16]);
        // STREAMOFF.
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 19, 4)) != 0 {
            return TestResult::Fail("STREAMOFF should succeed");
        }
        let g = dev.lock();
        if g.streaming {
            return TestResult::Fail("STREAMOFF should clear streaming");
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
            frame_len: Default::default(),
            guid_format: None,
            default_frame_index: 1,
            color: None,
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
        let idx = register_video_with_formats("RealCam", table, None);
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
    /// compressed frame has. An uncompressed frame is as long as its picture.
    fn compressed_frames_fit_their_buffers() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        const HD: u32 = 1280 * 720 * 2;
        let format = |format_index, pixel_fmt, width, height, max_frame_bytes| StreamFormat {
            format_index,
            pixel_fmt,
            frame_len: Default::default(),
            guid_format: None,
            default_frame_index: 1,
            color: None,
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
            (PixelFmt::Mjpeg, 1280, 720, u32::MAX, u32::MAX),
            (PixelFmt::Yuyv, 1280, 720, u32::MAX, HD),
            (PixelFmt::Nv12, 1280, 720, u32::MAX, HD / 4 * 3),
            (PixelFmt::Yuyv, u16::MAX, u16::MAX, 0, u32::MAX),
        ] {
            __reset_for_test();
            let formats = [format(1, pixel_fmt, width, height, told)];
            let idx = register_video_with_formats(
                "SizeCam",
                crate::v4l2_ioctl::uvc_to_v4l2_formats(&formats),
                None,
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
            if want == u32::MAX {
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
            if length != Some(want) {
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
        // A boolean goes from 0 to 1.
        for (value, taken) in [(7, 1), (-1, 0), (0, 0)] {
            if set(AUTO_FOCUS, value) != 0 || m.get_i32(4) != taken {
                return TestResult::Fail("S_CTRL must clamp a boolean");
            }
        }
        if set(PRIVACY, 1) != eno(13) {
            return TestResult::Fail("S_CTRL on a read-only control must be EACCES");
        }
        // QUERY_EXT_CTRL walks the list in id order with 64-bit ranges.
        for off in (0..232).step_by(4) {
            m.put_u32(off, 0);
        }
        // The heading of the user controls comes first.
        m.put_u32(0, 0x8000_0000);
        if ioctl(&dev, &m, ioc(DIR_WR, 103, 232)) != 0
            || m.get_u32(0) != 0x0098_0001
            || m.get_u32(4) != 6
            || m.get_u32(72) != 0x44
        {
            return TestResult::Fail("QUERY_EXT_CTRL must report the class first");
        }
        m.put_u32(0, 0x8000_0000 | 0x0098_0001);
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

    /// S_PARM sets the interval of the frame size that is nearest to the
    /// request, G_PARM reports it, and S_PARM is refused while streaming.
    fn s_parm_snaps_to_the_frame_size() -> TestResult {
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
        if dev.lock().control.frame_interval != 666_666 {
            return TestResult::Fail("STREAMON must see the chosen interval");
        }
        if parm(21, 0, 0) != 0 || m.get_u32(16) != 15 {
            return TestResult::Fail("G_PARM must report the chosen interval");
        }
        // No fraction is the longest interval, a zero one the shortest.
        if parm(22, 0, 1) != 0 || m.get_u32(16) != 30 {
            return TestResult::Fail("S_PARM 0/1 must be the fastest rate");
        }
        if parm(22, 0, 0) != 0 || m.get_u32(16) != 15 {
            return TestResult::Fail("S_PARM 0/0 must be the slowest rate");
        }
        // A new format starts with its default.
        m.put_u32(0, 1);
        m.put_u32(8, 1280);
        m.put_u32(12, 720);
        m.put_u32(16, YUYV);
        if ioctl(&dev, &m, ioc(DIR_WR, 5, 208)) != 0
            || parm(21, 0, 0) != 0
            || m.get_u32(16) != 30
            || dev.lock().control.frame_interval != 333_333
        {
            return TestResult::Fail("the interval must follow the committed frame size");
        }
        dev.lock().streaming = true;
        let busy = parm(22, 1, 15);
        dev.lock().streaming = false;
        if busy != eno(16) {
            return TestResult::Fail("S_PARM while streaming must be EBUSY");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", s_parm_snaps_to_the_frame_size);

    /// A continuous frame-interval range is enumerated as one STEPWISE
    /// entry (Linux `uvc_ioctl_enum_frameintervals()`), and S_PARM snaps a
    /// request to its nearest step.
    fn continuous_intervals_enumerate_and_snap() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        __reset_for_test();
        let uvc = alloc::vec![StreamFormat {
            format_index: 1,
            pixel_fmt: PixelFmt::Mjpeg,
            frame_len: Default::default(),
            guid_format: None,
            default_frame_index: 1,
            color: None,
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
        let table = crate::v4l2_ioctl::uvc_to_v4l2_formats(&uvc);
        let idx = register_video_with_formats("RangeCam", table, None);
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
            || m.get_u32(16) != 3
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
            || dev.lock().control.frame_interval != 499_998
        {
            return TestResult::Fail("S_PARM must snap to the nearest step of the range");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/video/v4l2",
        continuous_intervals_enumerate_and_snap
    );

    /// Frames of one size are listed once, with the intervals of all of them,
    /// and S_PARM finds the frame that has the interval. The colours are those
    /// of the descriptor.
    fn frames_of_one_size_count_once() -> TestResult {
        use crate::uvc::{FrameMode, PixelFmt, StreamFormat};
        __reset_for_test();
        let frame = |frame_index, width, interval| FrameMode {
            frame_index,
            width,
            height: 480,
            max_frame_bytes: 0,
            frame_intervals: alloc::vec![interval],
            continuous_min: None,
            continuous_max: None,
            continuous_step: None,
            default_frame_interval: interval,
        };
        let uvc = [StreamFormat {
            format_index: 3,
            pixel_fmt: PixelFmt::Yuyv,
            frame_len: Default::default(),
            guid_format: None,
            default_frame_index: 1,
            color: Some([4, 7, 1]),
            frames: alloc::vec![
                frame(1, 640, 333_333),
                frame(2, 640, 166_666),
                frame(3, 320, 333_333),
            ],
        }];
        let control = VsProbeCommit {
            format_index: 3,
            frame_index: 3,
            frame_interval: 333_333,
            max_video_frame_size: 320 * 480 * 2,
            max_payload_transfer_size: 1024,
            ..Default::default()
        };
        let table = crate::v4l2_ioctl::uvc_to_v4l2_formats(&uvc);
        let idx = register_video_with_formats("DoubleCam", table, Some(control));
        let dev = get_device(idx).unwrap();
        let m = Mock::new(true);
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 4, 208)) != 0 || m.get_u32(8) != 320 {
            return TestResult::Fail("the node should start with what the camera streams");
        }
        // colorspace, ycbcr_enc, xfer_func: SMPTE 170M, BT.709, sRGB.
        if (m.get_u32(32), m.get_u32(44), m.get_u32(52)) != (1, 2, 2) {
            return TestResult::Fail("the colours should be the descriptor's");
        }
        let size = |index: u32| {
            m.put_u32(0, index);
            m.put_u32(4, YUYV);
            (ioctl(&dev, &m, ioc(DIR_WR, 74, 44)) == 0).then(|| m.get_u32(12))
        };
        if (size(0), size(1), size(2)) != (Some(640), Some(320), None) {
            return TestResult::Fail("ENUM_FRAMESIZES should list each size once");
        }
        let rate = |index: u32| {
            m.put_u32(0, index);
            m.put_u32(4, YUYV);
            m.put_u32(8, 640);
            m.put_u32(12, 480);
            (ioctl(&dev, &m, ioc(DIR_WR, 75, 52)) == 0).then(|| m.get_u32(24))
        };
        if (rate(0), rate(1), rate(2)) != (Some(30), Some(60), None) {
            return TestResult::Fail("ENUM_FRAMEINTERVALS should list those of both frames");
        }
        m.put_u32(0, 1);
        m.put_u32(8, 640);
        m.put_u32(12, 480);
        m.put_u32(16, YUYV);
        ioctl(&dev, &m, ioc(DIR_WR, 5, 208));
        let first = dev.lock().control.frame_index;
        m.put_u32(0, 1);
        m.put_u32(12, 1);
        m.put_u32(16, 60);
        ioctl(&dev, &m, ioc(DIR_WR, 22, 204));
        let control = dev.lock().control;
        if first != 1 || (control.frame_index, control.frame_interval) != (2, 166_666) {
            return TestResult::Fail("S_PARM should take the frame that has the interval");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", frames_of_one_size_count_once);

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

    /// CREATE_BUFS adds buffers of a size that the caller chooses to the queue,
    /// if a frame fits in them and they are of the queue's kind.
    fn create_bufs_adds_to_the_queue() -> TestResult {
        let dev = small();
        let m = Mock::new(true);
        let create = |count: u32, memory: u32, size: u32| {
            for off in 0..64 {
                m.put_u32(off * 4, 0);
            }
            m.put_u32(4, count);
            m.put_u32(8, memory);
            m.put_u32(16, 1); // format.type
            m.put_u32(44, size); // format.fmt.pix.sizeimage
            ioctl(&dev, &m, ioc(DIR_WR, 92, 256))
        };
        let made = || (m.get_u32(0), m.get_u32(4));
        if create(0, 1, 0) != 0 || made() != (0, 0) {
            return TestResult::Fail("CREATE_BUFS of no buffer is a question");
        }
        if m.get_u32(224) != 0x97 || m.get_u32(232) != 32 {
            return TestResult::Fail("CREATE_BUFS should tell what the queue can do");
        }
        if create(2, 1, SMALL) != 0 || made() != (0, 2) {
            return TestResult::Fail("CREATE_BUFS should make two buffers");
        }
        if create(1, 1, 8192) != 0 || made() != (2, 1) {
            return TestResult::Fail("CREATE_BUFS should add a longer buffer");
        }
        for (memory, size) in [(1, 0), (1, SMALL - 1), (2, SMALL), (3, SMALL)] {
            if create(1, memory, size) != eno(22) {
                return TestResult::Fail("another kind of buffer or a short one is EINVAL");
            }
        }
        // More than there is RAM is ENOMEM before any of it is taken.
        let pages = narf_memory::frame::stats().total;
        if pages < 1 << 20 && create(1, 1, u32::MAX) != eno(12) {
            return TestResult::Fail("a buffer is no longer than there is memory for");
        }
        if dev.lock().buffers.len() != 3 {
            return TestResult::Fail("a refused buffer should leave the queue alone");
        }
        if on_buffer(&dev, &m, QUERYBUF, 2) != 0
            || m.get_u32(64) != 2 << 15
            || m.get_u32(72) != 8192
        {
            return TestResult::Fail("QUERYBUF should tell the new buffer");
        }
        if create(100, 1, SMALL) != 0 || made() != (3, 29) {
            return TestResult::Fail("a queue should have up to 32 buffers");
        }
        if create(1, 1, SMALL) != eno(105) {
            return TestResult::Fail("CREATE_BUFS on a full queue should be ENOBUFS");
        }
        if request(&dev, &m, 0, 1) != 0 || !dev.lock().buffers.is_empty() {
            return TestResult::Fail("REQBUFS 0 should free them all");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", create_bufs_adds_to_the_queue);

    /// A buffer is prepared once and queued once, and STREAMOFF gives it back.
    fn buffers_change_state_as_in_videobuf2() -> TestResult {
        const STATE: u32 = 0x407; // MAPPED, QUEUED, DONE, PREPARED
        let dev = small();
        let m = Mock::new(true);
        if request(&dev, &m, 2, 1) != 0 {
            return TestResult::Fail("REQBUFS should succeed");
        }
        if on_buffer(&dev, &m, PREPARE_BUF, 0) != 0 || m.get_u32(12) & STATE != 0x400 {
            return TestResult::Fail("PREPARE_BUF should prepare the buffer");
        }
        if on_buffer(&dev, &m, PREPARE_BUF, 0) != eno(22) {
            return TestResult::Fail("PREPARE_BUF of a prepared buffer should be EINVAL");
        }
        if on_buffer(&dev, &m, QBUF, 0) != 0 || m.get_u32(12) & STATE != 2 {
            return TestResult::Fail("QBUF should queue a prepared buffer");
        }
        for nr in [QBUF, PREPARE_BUF] {
            if on_buffer(&dev, &m, nr, 0) != eno(22) || on_buffer(&dev, &m, nr, 2) != eno(22) {
                return TestResult::Fail("a queued buffer and one that is not there are EINVAL");
            }
            // The other kinds of memory.
            for memory in [0, 2, 4] {
                m.put_u32(0, 1);
                m.put_u32(60, memory);
                if ioctl(&dev, &m, ioc(DIR_WR, nr, 88)) != eno(22) {
                    return TestResult::Fail("a buffer of another kind should be EINVAL");
                }
            }
        }
        for (nr, want) in [(QBUF, 53), (PREPARE_BUF, 22)] {
            m.put_u32(0, 1);
            m.put_u32(12, 0x80_0000); // V4L2_BUF_FLAG_REQUEST_FD
            m.put_u32(60, 1);
            if ioctl(&dev, &m, ioc(DIR_WR, nr, 88)) != eno(want) {
                return TestResult::Fail("a camera takes no media requests");
            }
        }
        // Nothing streams yet, but the buffer comes back all the same.
        if stream(&dev, &m, false) != 0
            || on_buffer(&dev, &m, QUERYBUF, 0) != 0
            || m.get_u32(12) & STATE != 0
        {
            return TestResult::Fail("STREAMOFF should give the buffer back");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", buffers_change_state_as_in_videobuf2);

    /// Buffers are filled and dequeued in the order in which they were queued.
    /// A frame that no buffer waits for is counted, and one that does not fit
    /// is marked.
    fn frames_fill_buffers_in_turn() -> TestResult {
        let dev = small();
        let m = Mock::new(true);
        if request(&dev, &m, 3, 1) != 0 || stream(&dev, &m, true) != 0 {
            return TestResult::Fail("REQBUFS and STREAMON should succeed");
        }
        let deliver = |bytes: u32| dev.lock().deliver_frame(vec![0x11; bytes as usize]);
        let queue = |index| on_buffer(&dev, &m, QBUF, index) == 0;
        deliver(1); // 0, lost
        if !queue(2) || !queue(0) {
            return TestResult::Fail("QBUF should succeed");
        }
        deliver(10); // 1
        deliver(SMALL + 1); // 2
        deliver(20); // 3, lost
        if !queue(1) {
            return TestResult::Fail("QBUF should succeed");
        }
        deliver(30); // 4
        for (index, bytes, sequence, error) in [(2, 10, 1, 0), (0, SMALL, 2, 0x40), (1, 30, 4, 0)] {
            if on_buffer(&dev, &m, DQBUF, 0) != 0 {
                return TestResult::Fail("DQBUF should succeed");
            }
            let got = (
                m.get_u32(0),
                m.get_u32(8),
                m.get_u32(56),
                m.get_u32(12) & 0x47,
            );
            if got != (index, bytes, sequence, error) {
                return TestResult::Fail("DQBUF should give the frames in their order");
            }
        }
        if on_buffer(&dev, &m, DQBUF, 0) != eno(11) {
            return TestResult::Fail("DQBUF of a stream with no buffer queued should be EAGAIN");
        }
        // The next stream counts from 0.
        if stream(&dev, &m, false) != 0 || stream(&dev, &m, true) != 0 || !queue(1) {
            return TestResult::Fail("the stream should start again");
        }
        deliver(5);
        if on_buffer(&dev, &m, DQBUF, 0) != 0 || m.get_u32(56) != 0 {
            return TestResult::Fail("STREAMON should start the count again");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", frames_fill_buffers_in_turn);

    /// Counts how often it is woken.
    struct Wakes(AtomicUsize);

    impl alloc::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// One DQBUF at a time waits, until there is a frame or none will come.
    fn dqbuf_waits_for_a_frame() -> TestResult {
        let dev = small();
        let m = Mock::new(true);
        let blocking = Mock::new(false);
        blocking.put_u32(4, 1);
        blocking.put_u32(60, 1);
        let dqbuf = || {
            let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
            let cmd = ioc(DIR_WR, DQBUF, 88);
            crate::v4l2_ioctl::dispatch(dev.clone(), cmd, ARG, &blocking, events)
        };
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        if request(&dev, &m, 1, 1) != 0 || stream(&dev, &m, true) != 0 {
            return TestResult::Fail("REQBUFS and STREAMON should succeed");
        }

        let mut call = dqbuf();
        if call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQBUF should wait for a frame");
        }
        if !matches!(dqbuf().as_mut().poll(&mut cx), Poll::Ready(Ok(e)) if e == eno(16)) {
            return TestResult::Fail("a second DQBUF should be EBUSY");
        }
        if on_buffer(&dev, &m, QBUF, 0) != 0 {
            return TestResult::Fail("QBUF while a DQBUF waits should succeed");
        }
        dev.lock().deliver_frame(vec![0x22; 7]);
        if wakes.0.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("a frame should wake DQBUF");
        }
        if !matches!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0))) || blocking.get_u32(8) != 7 {
            return TestResult::Fail("DQBUF should give the frame");
        }
        drop(call);

        let mut call = dqbuf();
        if call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQBUF should wait for the next frame");
        }
        wakes.0.store(0, Ordering::Relaxed);
        if stream(&dev, &m, false) != 0 || wakes.0.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("STREAMOFF should wake DQBUF");
        }
        if !matches!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(e)) if e == eno(22)) {
            return TestResult::Fail("DQBUF should be EINVAL once the stream is off");
        }
        drop(call);

        // One that is given up leaves nothing.
        if stream(&dev, &m, true) != 0 || dqbuf().as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQBUF should wait in the next stream");
        }
        if dev.lock().waiting_in_dqbuf {
            return TestResult::Fail("nobody waits any more");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", dqbuf_waits_for_a_frame);

    /// `poll` reports an error where no frame will come, and to who waits for
    /// events alone nothing but an event.
    fn poll_tells_whether_a_frame_will_come() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        const EVENTS: u32 = POLL_PRI | POLL_ERR | POLL_HUP;
        let dev = small();
        let m = Mock::new(true);
        let file = VideoFile::new(dev.clone());
        let ask = |interest: u32| file.poll_readiness_for(0, interest) & interest;
        let arm = |interest: u32| file.arm_readiness(1, interest, Waker::noop());
        // POLLIN and POLLRDNORM say the same.
        for frames in [POLL_IN | POLL_ERR, POLL_RDNORM | POLL_ERR] {
            if ask(frames) != POLL_ERR || arm(frames) != Some(Poll::Ready(POLL_ERR)) {
                return TestResult::Fail("a camera that does not stream should be POLLERR");
            }
        }
        if ask(EVENTS) != 0 || arm(EVENTS) != Some(Poll::Pending) {
            return TestResult::Fail("who asks for events should wait for one");
        }
        if request(&dev, &m, 1, 1) != 0 || stream(&dev, &m, true) != 0 {
            return TestResult::Fail("REQBUFS and STREAMON should succeed");
        }
        if file.poll_readiness() != POLL_ERR {
            return TestResult::Fail("a stream that never had a buffer should be POLLERR");
        }
        if on_buffer(&dev, &m, QBUF, 0) != 0 {
            return TestResult::Fail("QBUF should succeed");
        }
        if file.poll_readiness() != 0 || arm(POLL_IN | POLL_ERR) != Some(Poll::Pending) {
            return TestResult::Fail("poll should wait for a frame");
        }
        dev.lock().deliver_frame(vec![0; 8]);
        if file.poll_readiness() != POLL_IN | POLL_RDNORM
            || arm(POLL_RDNORM | POLL_ERR) != Some(Poll::Ready(POLL_RDNORM))
            || arm(EVENTS) != Some(Poll::Pending)
        {
            return TestResult::Fail("poll should tell of the frame");
        }
        dev.lock().set_queue_error();
        if ask(POLL_IN | POLL_ERR) != POLL_ERR || arm(EVENTS) != Some(Poll::Pending) {
            return TestResult::Fail("a queue that failed is for who waits for frames");
        }
        if stream(&dev, &m, false) != 0 || file.poll_readiness() != POLL_ERR {
            return TestResult::Fail("STREAMOFF should take the frame back");
        }
        // SUBSCRIBE_EVENT(V4L2_EVENT_CTRL, V4L2_CID_BRIGHTNESS), then S_CTRL by
        // another file.
        m.put_u32(0, 3);
        m.put_u32(4, BRIGHTNESS);
        m.put_u32(8, 0);
        if file_ioctl(&file, &m, ioc(DIR_W, 90, 32)) != 0 || ask(EVENTS) != 0 {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
        }
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 21);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != 0
            || ask(EVENTS) != POLL_PRI
            || arm(EVENTS) != Some(Poll::Ready(POLL_PRI))
            || ask(POLL_IN | EVENTS) != POLL_ERR | POLL_PRI
        {
            return TestResult::Fail("poll should tell of the event");
        }
        file.disarm_readiness(1);
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", poll_tells_whether_a_frame_will_come);

    /// Every frame wakes who watches the file, also while there is one that
    /// nobody took (`EPOLLET`).
    fn every_frame_wakes_the_watcher() -> TestResult {
        let dev = small();
        let m = Mock::new(true);
        let file = VideoFile::new(dev.clone());
        if request(&dev, &m, 2, 1) != 0
            || stream(&dev, &m, true) != 0
            || on_buffer(&dev, &m, QBUF, 0) != 0
            || on_buffer(&dev, &m, QBUF, 1) != 0
        {
            return TestResult::Fail("the stream should start");
        }
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        if file.arm_readiness_persistent(1, POLL_IN | POLL_ERR, &waker) != Some(0) {
            return TestResult::Fail("there is no frame yet");
        }
        for want in 1..=2 {
            dev.lock().deliver_frame(vec![0; 8]);
            if wakes.0.load(Ordering::Relaxed) != want {
                return TestResult::Fail("a frame should wake the watcher once");
            }
        }
        file.disarm_readiness(1);
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", every_frame_wakes_the_watcher);

    /// A buffer is mapped by its cookie, shared and readable, and no further
    /// than it goes.
    fn mmap_takes_a_whole_buffer() -> TestResult {
        let dev = small();
        let m = Mock::new(true);
        let file = VideoFile::new(dev.clone());
        if request(&dev, &m, 2, 1) != 0 {
            return TestResult::Fail("REQBUFS should succeed");
        }
        // PROT_READ 1, PROT_WRITE 2; MAP_SHARED 1, MAP_PRIVATE 2
        for (prot, flags, allowed) in [(3, 1, true), (1, 1, true), (3, 2, false), (2, 1, false)] {
            if file.validate_mmap(0, 4096, prot, flags).is_ok() != allowed {
                return TestResult::Fail("a mapping should be shared and readable");
            }
        }
        let want = dev.lock().buffers[1].frames[0].start_address().raw();
        if file.mmap_frames(1 << 15, 4096).ok() != Some(vec![want]) {
            return TestResult::Fail("the cookie should map its buffer");
        }
        if file.mmap_frames(4096, 4096).is_ok() || file.mmap_frames(0, 8192).is_ok() {
            return TestResult::Fail("no buffer is there");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", mmap_takes_a_whole_buffer);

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
        // Unknown id → EINVAL before any control is read: error_idx = count.
        setup(0);
        m.put_u32(ctrl_off, 0xDEAD_BEEF);
        if ioctl(&dev, &m, ioc(DIR_WR, 71, 32)) != eno(22) || m.get_u32(8) != 1 {
            return TestResult::Fail("unknown id should be EINVAL with error_idx 1");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", ext_ctrls_get_set_clamp);

    /// The request `nr` (71 G, 72 S, 73 TRY_EXT_CTRLS) for the controls
    /// `wanted`. Returns the values, and the `error_idx`.
    fn ext_ctrls(
        dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
        m: &Mock,
        nr: u32,
        which: u32,
        wanted: &[(u32, i32)],
    ) -> (u64, Vec<i32>, u32) {
        const AT: usize = 256;
        for (off, value) in [
            (0, which),
            (4, wanted.len() as u32),
            (8, 77),
            (12, 0),
            (16, 0),
        ] {
            m.put_u32(off, value);
        }
        m.put_u32(24, ARG as u32 + AT as u32);
        m.put_u32(28, 0);
        for (i, (id, value)) in wanted.iter().enumerate() {
            m.put_u32(AT + i * 20, *id);
            m.put_u32(AT + i * 20 + 4, 0);
            m.put_u32(AT + i * 20 + 8, 0);
            m.put_u32(AT + i * 20 + 12, *value as u32);
        }
        let ret = ioctl(dev, m, ioc(DIR_WR, nr, 32));
        let values = (0..wanted.len()).map(|i| m.get_i32(AT + i * 20 + 12));
        (ret, values.collect(), m.get_u32(8))
    }

    /// A request for several controls tells which one failed, and changes
    /// nothing unless all of it is good.
    fn ext_ctrls_are_checked_first() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        const CONTRAST: u32 = 0x0098_0901;
        const UNKNOWN: u32 = 0x0098_0980;
        const USER: u32 = 0x0098_0000;
        let dev = fresh("c");
        let m = Mock::new(true);
        let good = [(BRIGHTNESS, 5), (CONTRAST, 100)];
        if ext_ctrls(&dev, &m, 72, USER, &good) != (0, vec![5, 64], 0) {
            return TestResult::Fail("S_EXT_CTRLS of a class should set both");
        }
        let bad = [(BRIGHTNESS, 7), (UNKNOWN, 1)];
        // A request to read looks no further ahead than the first control that
        // can be read (`uvc_ctrl_check_access`).
        for (nr, index) in [(71, 1), (72, 2), (73, 1)] {
            let (ret, _, at) = ext_ctrls(&dev, &m, nr, 0, &bad);
            if ret != eno(22) || at != index {
                return TestResult::Fail("error_idx should say how far the request came");
            }
        }
        // The heading of a class has no value.
        if ext_ctrls(&dev, &m, 71, 0, &[(USER | 1, 0)]).0 != eno(13) {
            return TestResult::Fail("G_EXT_CTRLS of a heading should be EACCES");
        }
        let both = [(BRIGHTNESS, 0), (CONTRAST, 0)];
        // A control that does not tell its limits has none to ask for.
        if ext_ctrls(&dev, &m, 71, 0x0f02_0000, &both) != (eno(22), vec![0, 0], 2) {
            return TestResult::Fail("G_EXT_CTRLS of no minimum should be EINVAL");
        }
        for control in &mut dev.lock().controls {
            control.flags |= crate::v4l2_ioctl::V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
        }
        for (which, want) in [
            (0, [5, 64]),
            (0x0f00_0000, [0, 32]),  // default
            (0x0f02_0000, [-64, 0]), // minimum
            (0x0f03_0000, [64, 64]), // maximum
        ] {
            if ext_ctrls(&dev, &m, 71, which, &both) != (0, want.to_vec(), 0) {
                return TestResult::Fail("G_EXT_CTRLS should tell the values and their limits");
            }
            let refused = ext_ctrls(&dev, &m, 72, which, &both);
            if which != 0 && (refused.0 != eno(22) || refused.2 != 2) {
                return TestResult::Fail("the limits cannot be set");
            }
            // Put back what the first round changed.
            ext_ctrls(&dev, &m, 72, 0, &good);
        }
        // Media requests, and a class that the controls are not of.
        for which in [0x0f01_0000, 0x009a_0000] {
            if ext_ctrls(&dev, &m, 71, which, &both).0 != eno(22) {
                return TestResult::Fail("G_EXT_CTRLS of another class should be EINVAL");
            }
        }
        m.put_u32(0, 0);
        m.put_u32(4, 1025);
        if ioctl(&dev, &m, ioc(DIR_WR, 71, 32)) != eno(22) {
            return TestResult::Fail("a request has up to 1024 controls");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", ext_ctrls_are_checked_first);

    /// A control that another one has is marked and cannot be set, unless the
    /// request takes it over. A value goes to the nearest step.
    fn automatic_controls_keep_theirs() -> TestResult {
        use crate::v4l2_ioctl::ControlState;
        const AE_MODE: u32 = 0x009a_0901;
        const EXPOSURE: u32 = 0x009a_0902;
        let dev = fresh("c");
        let m = Mock::new(true);
        let mut ae = ControlState::integer(AE_MODE, "Auto Exposure", 0, 3, 1, 3, 3);
        ae.ctrl_type = 3;
        ae.menu_mask = 0b1010;
        ae.menu = crate::uvc::control::EXPOSURE_AUTO_MENU;
        let exposure = ControlState::integer(EXPOSURE, "Exposure Time, Absolute", 1, 100, 10, 1, 1);
        let index = dev.lock().index;
        if !set_controls(index, vec![ae, exposure]) {
            return TestResult::Fail("installing the control list failed");
        }
        let inactive = || {
            m.put_u32(0, EXPOSURE);
            ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) == 0 && m.get_u32(56) & 0x10 != 0
        };
        if !inactive() || ext_ctrls(&dev, &m, 72, 0, &[(EXPOSURE, 21)]).0 != eno(13) {
            return TestResult::Fail("the camera has the exposure");
        }
        m.put_u32(0, EXPOSURE);
        m.put_u32(4, 21);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != eno(13) {
            return TestResult::Fail("S_CTRL of what the camera has should be EACCES");
        }
        if ext_ctrls(&dev, &m, 73, 0, &[(EXPOSURE, 21)]) != (0, vec![21], 0) {
            return TestResult::Fail("TRY_EXT_CTRLS looks at the value alone");
        }
        let both = [(AE_MODE, 1), (EXPOSURE, 21)];
        if ext_ctrls(&dev, &m, 72, 0, &both) != (0, vec![1, 21], 0) || inactive() {
            return TestResult::Fail("a request may take the exposure over");
        }
        // An exposure time has no sign, so that one below 0 is a large one
        // (`clamp_t(u32, …)` in `uvc_ctrl_clamp`).
        for (value, taken) in [(-5, 100), (0, 1), (15, 11), (16, 21), (99, 100), (200, 100)] {
            if ext_ctrls(&dev, &m, 72, 0, &[(EXPOSURE, value)]) != (0, vec![taken], 0) {
                return TestResult::Fail("a value should go to the nearest step");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", automatic_controls_keep_theirs);

    /// While an open has a higher priority, the others change nothing.
    fn priority_keeps_others_out() -> TestResult {
        let dev = fresh("c");
        let m = Mock::new(true);
        let node = VideoFile::new(dev.clone());
        let open = || node.open_instance_checked(true).ok().flatten();
        let (Some(first), Some(second)) = (open(), open()) else {
            return TestResult::Fail("open");
        };
        let set = |file: &dyn FileOps, priority: u32| {
            m.put_u32(0, priority);
            file_ioctl(file, &m, ioc(DIR_W, 68, 4))
        };
        let highest = || {
            let got = file_ioctl(&*second, &m, ioc(DIR_R, 67, 4)) == 0;
            got.then(|| m.get_u32(0))
        };
        let brightness = |file: &dyn FileOps| {
            m.put_u32(0, 0x0098_0900);
            m.put_u32(4, 3);
            file_ioctl(file, &m, ioc(DIR_WR, 28, 8))
        };
        if highest() != Some(2) || set(&*first, 0) != eno(22) || set(&*first, 4) != eno(22) {
            return TestResult::Fail("an open should start with the default priority");
        }
        if set(&*first, 3) != 0 || highest() != Some(3) {
            return TestResult::Fail("S_PRIORITY should succeed");
        }
        if brightness(&*second) != eno(16) || set(&*second, 3) != eno(16) {
            return TestResult::Fail("a lower priority should be EBUSY");
        }
        m.put_u32(0, 0x0098_0900);
        if brightness(&*first) != 0 || file_ioctl(&*second, &m, ioc(DIR_WR, 27, 8)) != 0 {
            return TestResult::Fail("the owner may change it, and all may read it");
        }
        drop(first);
        if highest() != Some(2) || brightness(&*second) != 0 {
            return TestResult::Fail("the priority should go with its open");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", priority_keeps_others_out);

    /// A file hears of what others do to the controls that it subscribed to,
    /// once for each control.
    fn events_subscribe_ctrl_dqevent() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        const CONTRAST: u32 = 0x0098_0901;
        let dev = fresh("c");
        let m = Mock::new(true);
        let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
        let subscribe = |nr: u32, ev_type: u32, id: u32, flags: u32| {
            m.put_u32(0, ev_type);
            m.put_u32(4, id);
            m.put_u32(8, flags);
            ioctl_ev(&dev, &m, ioc(DIR_W, nr, 32), &events)
        };
        let set = |id: u32, value: u32| {
            m.put_u32(0, id);
            m.put_u32(4, value);
            // By another file.
            ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) == 0
        };
        // type@0, u@8 (changes, type, value@16), pending@72, sequence@76, id@96
        let dequeue = || match ioctl_ev(&dev, &m, ioc(DIR_R, 89, 136), &events) {
            0 if m.get_u32(0) == 3 => Ok([96, 8, 16, 72, 76].map(|off| m.get_u32(off))),
            e => Err(e),
        };
        if subscribe(90, 2, 0, 0) != eno(22) || subscribe(90, 3, 0xDEAD, 0) != eno(22) {
            return TestResult::Fail("a camera has events of its controls alone");
        }
        if subscribe(90, 3, BRIGHTNESS, 0) != 0 || subscribe(90, 3, 0x0098_0001, 1) != 0 {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
        }
        if dequeue() != Err(eno(2)) {
            return TestResult::Fail("empty DQEVENT should be ENOENT");
        }
        // V4L2_EVENT_SUB_FL_SEND_INITIAL: its value and flags.
        if subscribe(90, 3, CONTRAST, 1) != 0 || dequeue() != Ok([CONTRAST, 3, 32, 0, 1]) {
            return TestResult::Fail("the control's state should come first");
        }
        if !set(BRIGHTNESS, 10) || !set(CONTRAST, 5) || !set(BRIGHTNESS, 11) {
            return TestResult::Fail("S_CTRL should succeed");
        }
        // The second change of the brightness took the place of the first.
        if dequeue() != Ok([CONTRAST, 1, 5, 1, 3]) || dequeue() != Ok([BRIGHTNESS, 1, 11, 0, 4]) {
            return TestResult::Fail("each control should have one event with its last value");
        }
        // What the file does itself it knows, unless it asks to be told.
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 12);
        if ioctl_ev(&dev, &m, ioc(DIR_WR, 28, 8), &events) != 0 || events.lock().has_events() {
            return TestResult::Fail("a file should not hear of its own change");
        }
        if !set(BRIGHTNESS, 13) || subscribe(91, 3, BRIGHTNESS, 0) != 0 {
            return TestResult::Fail("UNSUBSCRIBE_EVENT should succeed");
        }
        if dequeue() != Err(eno(2)) {
            return TestResult::Fail("an event should go with its subscription");
        }
        // V4L2_EVENT_SUB_FL_ALLOW_FEEDBACK
        if subscribe(90, 3, BRIGHTNESS, 2) != 0 {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed again");
        }
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 14);
        if ioctl_ev(&dev, &m, ioc(DIR_WR, 28, 8), &events) != 0
            || dequeue() != Ok([BRIGHTNESS, 1, 14, 0, 6])
        {
            return TestResult::Fail("a file that asks for it should hear of its own change");
        }
        // V4L2_EVENT_ALL
        if subscribe(91, 0, 0, 0) != 0 || events.lock().has_subscriptions() {
            return TestResult::Fail("UNSUBSCRIBE_EVENT should take them all");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", events_subscribe_ctrl_dqevent);

    /// A blocking DQEVENT waits for a change, and `poll` tells of it.
    fn dqevent_waits_for_an_event() -> TestResult {
        const BRIGHTNESS: u32 = 0x0098_0900;
        let dev = fresh("c");
        let m = Mock::new(true);
        let blocking = Mock::new(false);
        let file = VideoFile::new(dev.clone());
        m.put_u32(0, 3);
        m.put_u32(4, BRIGHTNESS);
        m.put_u32(8, 0);
        if file_ioctl(&file, &m, ioc(DIR_W, 90, 32)) != 0 {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
        }
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut call = file.ioctl_user(ioc(DIR_R, 89, 136), ARG, &blocking);
        if call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQEVENT should wait");
        }
        m.put_u32(0, BRIGHTNESS);
        m.put_u32(4, 9);
        if ioctl(&dev, &m, ioc(DIR_WR, 28, 8)) != 0 || wakes.0.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("a change should wake DQEVENT");
        }
        if file.poll_readiness_for(0, POLL_PRI | POLL_ERR) != POLL_PRI {
            return TestResult::Fail("poll should tell of the event");
        }
        if !matches!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0))) || blocking.get_u32(16) != 9 {
            return TestResult::Fail("DQEVENT should give the event");
        }
        drop(call);
        // Without its camera the wait goes on (`v4l2_event_dequeue` looks for an
        // event alone), and the next request is ENODEV.
        let mut call = file.ioctl_user(ioc(DIR_R, 89, 136), ARG, &blocking);
        if call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("DQEVENT should wait for the next event");
        }
        let index = dev.lock().index;
        if !unregister_video(index) || call.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("the end of the camera is no event");
        }
        drop(call);
        if file_ioctl(&file, &m, ioc(DIR_R, 89, 136)) != eno(19) {
            return TestResult::Fail("DQEVENT should be ENODEV without the camera");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", dqevent_waits_for_an_event);

    /// CROPCAP and the two crop limits of G_SELECTION report the full frame.
    /// A camera has no crop rectangle and nothing sets one.
    fn selection_reports_full_frame() -> TestResult {
        let dev = fresh("c"); // default YUYV 640x480
        let m = Mock::new(true);
        // CROPCAP, with the multi-planar type too, which comes back as it was.
        for buf_type in [9, 1] {
            m.put_u32(0, buf_type);
            if ioctl(&dev, &m, ioc(DIR_WR, 58, 44)) != 0 || m.get_u32(0) != buf_type {
                return TestResult::Fail("CROPCAP should succeed");
            }
        }
        if m.get_u32(12) != 640 || m.get_u32(16) != 480 {
            return TestResult::Fail("CROPCAP bounds should be the full frame");
        }
        if m.get_u32(36) != 1 || m.get_u32(40) != 1 {
            return TestResult::Fail("pixelaspect should be 1:1");
        }
        // G_SELECTION: CROP, CROP_DEFAULT, CROP_BOUNDS, COMPOSE.
        for (buf_type, target, want) in [
            (1, 0, eno(22)),
            (1, 1, 0),
            (1, 2, 0),
            (1, 0x100, eno(22)),
            (9, 1, 0),
            (13, 1, eno(22)),
        ] {
            for off in 0..16 {
                m.put_u32(off * 4, 0);
            }
            m.put_u32(0, buf_type);
            m.put_u32(4, target);
            if ioctl(&dev, &m, ioc(DIR_WR, 94, 64)) != want {
                return TestResult::Fail("G_SELECTION knows the crop limits alone");
            }
            if want == 0 && (m.get_u32(20), m.get_u32(24)) != (640, 480) {
                return TestResult::Fail("G_SELECTION r should be the full frame");
            }
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_WR, 59, 20)) != eno(22) {
            return TestResult::Fail("G_CROP should be EINVAL");
        }
        // S_CROP and S_SELECTION.
        for cmd in [ioc(DIR_W, 60, 20), ioc(DIR_WR, 95, 64)] {
            if ioctl(&dev, &m, cmd) != eno(25) {
                return TestResult::Fail("a camera has no way to set a crop rectangle");
            }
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
        // Exported for reading only, and for both.
        let export = |plane: u32, flags: u32| {
            m.put_u32(0, 1);
            m.put_u32(4, 0);
            m.put_u32(8, plane);
            m.put_u32(12, flags);
            ioctl(&dev, &m, ioc(DIR_WR, 16, 64))
        };
        for (flags, prot) in [(0, 5), (2, 7)] {
            let exported = export(0, flags) == 0;
            if !exported || m.installed_file(m.get_i32(16)).mmap_max_prot(0) != prot {
                return TestResult::Fail("a dma-buf is writable only if it is exported so");
            }
        }
        if export(1, 0) != eno(22) || export(0, 0o4000) != eno(22) {
            return TestResult::Fail("EXPBUF of another plane or with other flags is EINVAL");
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

    /// A frame goes straight to the application's memory, which may start
    /// anywhere in a page and is held from QBUF on.
    fn userptr_qbuf_dqbuf_roundtrip() -> TestResult {
        const AT: usize = 3000;
        let dev = small();
        let Some(m) = Mock::with_pages(2) else {
            return TestResult::Skip("no pages");
        };
        if request(&dev, &m, 1, 2) != 0 || m.get_u32(0) != 1 {
            return TestResult::Fail("REQBUFS USERPTR should grant 1");
        }
        let queue = |address: u64, length: u32| {
            for off in 0..22 {
                m.put_u32(off * 4, 0);
            }
            m.put_u32(4, 1); // type
            m.put_u32(60, 2); // memory USERPTR
            m.put_u32(64, address as u32);
            m.put_u32(68, (address >> 32) as u32);
            m.put_u32(72, length);
            ioctl(&dev, &m, ioc(DIR_WR, QBUF, 88))
        };
        let address = PAGES + AT as u64;
        if queue(address, SMALL - 1) != eno(22) {
            return TestResult::Fail("memory that a frame does not fit in should be EINVAL");
        }
        if queue(address + 4096, SMALL) != eno(14) || queue(1000, SMALL) != eno(14) {
            return TestResult::Fail("memory that is not there should be EFAULT");
        }
        // Refused memory takes along what the buffer had.
        if queue(address, SMALL) != 0 || stream(&dev, &m, true) != 0 {
            return TestResult::Fail("memory that a frame fits in should be taken");
        }
        if stream(&dev, &m, false) != 0 || queue(1000, SMALL) != eno(14) {
            return TestResult::Fail("STREAMOFF should give the buffer back");
        }
        let left = {
            let g = dev.lock();
            let buf = &g.buffers[0];
            [buf.frames.len(), buf.pins.len(), buf.length as usize]
        };
        if left != [0, 0, 0] {
            return TestResult::Fail("a buffer kept memory after a refused QBUF");
        }
        if stream(&dev, &m, true) != 0 {
            return TestResult::Fail("STREAMON should succeed");
        }
        // The second time the memory is held already.
        for byte in [0x5A, 0xA5] {
            if queue(address, SMALL) != 0 {
                return TestResult::Fail("QBUF USERPTR should succeed");
            }
            dev.lock().deliver_frame(vec![byte; SMALL as usize]);
            for off in 0..22 {
                m.put_u32(off * 4, 0);
            }
            m.put_u32(4, 1);
            m.put_u32(60, 2);
            if ioctl(&dev, &m, ioc(DIR_WR, DQBUF, 88)) != 0 {
                return TestResult::Fail("DQBUF USERPTR should succeed");
            }
            if m.get_u32(8) != SMALL
                || m.get_u32(64) != address as u32
                || m.get_u32(68) != 0
                || m.get_u32(72) != SMALL
            {
                return TestResult::Fail("DQBUF should tell the frame and where it is");
            }
            let end = AT + SMALL as usize;
            let bytes = [AT - 1, AT, 4095, 4096, end - 1, end].map(|at| m.page_byte(at));
            if bytes != [0, byte, byte, byte, byte, 0] {
                return TestResult::Fail("the frame should fill the memory and no more");
            }
        }
        if stream(&dev, &m, false) != 0 || request(&dev, &m, 0, 2) != 0 {
            return TestResult::Fail("the queue should be given up");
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
        m.installed.lock().push(TcbArc::new(file(needed - 1)));
        m.installed.lock().push(TcbArc::new(file(needed)));
        if queue_dmabuf(&dev, &m, 0) != eno(22) {
            return TestResult::Fail("QBUF of a dma-buf that is too short should be EINVAL");
        }
        m.put_u32(72, needed as u32); // length
        if ioctl(&dev, &m, ioc(DIR_WR, QBUF, 88)) != eno(14) {
            return TestResult::Fail("a dma-buf shorter than is said should be EFAULT");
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
        m.installed.lock().push(TcbArc::new(PageFile(page)));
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
        let file = TcbArc::downgrade(&m.installed_file(0));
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

    /// A camera has the single-planar capture queue alone, and a request is
    /// known by its whole number.
    fn single_planar_queue_and_exact_requests() -> TestResult {
        const MPLANE: u32 = 9;
        let dev = fresh("c");
        let m = Mock::new(true);
        // (nr, size, offset of the buffer type)
        for (nr, size, at) in [
            (2, 64, 4),
            (4, 208, 0),
            (5, 208, 0),
            (64, 208, 0),
            (8, 20, 4),
            (9, 88, 4),
            (15, 88, 4),
            (17, 88, 4),
            (21, 204, 0),
            (22, 204, 0),
        ] {
            for off in 0..52 {
                m.put_u32(off * 4, 0);
            }
            m.put_u32(at, MPLANE);
            if ioctl(&dev, &m, ioc(DIR_WR, nr, size)) != eno(22) {
                return TestResult::Fail("the multi-planar queue should be EINVAL");
            }
            // The same number with another size or direction.
            m.put_u32(at, 1);
            if ioctl(&dev, &m, ioc(DIR_WR, nr, size - 4)) != eno(25)
                || ioctl(&dev, &m, ioc(DIR_W, nr, size)) != eno(25)
            {
                return TestResult::Fail("another size or direction is another request");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/v4l2", single_planar_queue_and_exact_requests);
}
