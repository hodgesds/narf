// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB class-driver registration for loadable modules.
//!
//! `bus` sits below the USB stack, so it cannot reach the USB class-driver
//! registry directly. The registry (`narf-drivers-usb`) installs one
//! permanent [`Host`] at boot; the `narf_register_usb_driver` kernel-ABI
//! export forwards through it, and the module loader's unload path calls
//! [`unregister_module_usb_drivers`] before it unmaps module text — the same
//! ordering contract as [`crate::unregister_module_pci_drivers`].
//!
//! A module's probe never runs directly: the USB dispatcher calls it through
//! [`call_module_usb_probe`], i.e. the module subsystem's probe call gate,
//! which pins the module Live and enters its effective protection domain.
//!
//! Once a probe accepts a device, the module drives it through the
//! [`Datapath`] hooks below (URB-style control/bulk/interrupt requests and a
//! module-backed serial node), which the same USB stack installs.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::driver_match::{call_module_probe, intern_name, ModuleCallbackFn, ModuleProbeFn};

/// Match on `(idVendor, idProduct)`. Linux `USB_DEVICE_ID_MATCH_DEVICE`.
pub const MATCH_VENDOR_PRODUCT: u16 = 1 << 0;
/// Match an interface's `bInterfaceClass`. Linux `USB_DEVICE_ID_MATCH_INT_CLASS`.
pub const MATCH_INT_CLASS: u16 = 1 << 1;
/// Match an interface's `bInterfaceSubClass`.
pub const MATCH_INT_SUBCLASS: u16 = 1 << 2;
/// Match an interface's `bInterfaceProtocol`.
pub const MATCH_INT_PROTOCOL: u16 = 1 << 3;
/// Every flag that selects devices.
pub const MATCH_ALL: u16 =
    MATCH_VENDOR_PRODUCT | MATCH_INT_CLASS | MATCH_INT_SUBCLASS | MATCH_INT_PROTOCOL;
/// Not a match: the driver has a `reset_resume` (Linux `struct usb_driver`).
/// After a system sleep in which a device lost its state, the kernel resets it,
/// sets its configuration and its endpoints again, and keeps it bound. The
/// device's RESUME callback says so (`narf_register_device_pm`). Without the
/// flag such a device is unbound and probed again.
pub const DRIVER_RESET_RESUME: u16 = 1 << 4;
/// Not a match: the driver supports autosuspend (Linux `struct usb_driver`).
/// Runtime PM may suspend its device when nobody holds a reference
/// ([`autopm_get`]), no request of it is pending and its disks are idle.
/// Without the flag the device stays awake while the driver has it.
pub const DRIVER_SUPPORTS_AUTOSUSPEND: u16 = 1 << 5;
/// Not a match: the driver has `disable_hub_initiated_lpm` (Linux
/// `struct usb_driver`). Only its device itself may move the link into U1 or
/// U2, and not the port that it is on.
pub const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;
const DRIVER_FLAGS: u16 =
    DRIVER_RESET_RESUME | DRIVER_SUPPORTS_AUTOSUSPEND | DRIVER_DISABLE_HUB_INITIATED_LPM;

/// One validated module match entry. Fields a flag does not select are
/// "match any"; without [`MATCH_VENDOR_PRODUCT`] the VID/PID are 0, the USB
/// registry's explicit wildcard (VID 0 is not assignable to a device).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModuleUsbMatch {
    pub vendor_id: u16,
    pub product_id: u16,
    pub class: Option<u8>,
    pub subclass: Option<u8>,
    pub protocol: Option<u8>,
    /// [`DRIVER_RESET_RESUME`] was set.
    pub reset_resume: bool,
    /// [`DRIVER_SUPPORTS_AUTOSUSPEND`] was set.
    pub supports_autosuspend: bool,
    /// [`DRIVER_DISABLE_HUB_INITIATED_LPM`] was set.
    pub disable_hub_initiated_lpm: bool,
}

impl ModuleUsbMatch {
    /// Build a match from the export's flag-encoded arguments. `-EINVAL` for
    /// unknown flags, no match flag at all (a module may not claim every device),
    /// or a vendor/product match on the reserved VID 0.
    pub fn from_flags(
        flags: u16,
        vendor_id: u16,
        product_id: u16,
        class: u8,
        subclass: u8,
        protocol: u8,
    ) -> Result<Self, i32> {
        if flags & MATCH_ALL == 0 || flags & !(MATCH_ALL | DRIVER_FLAGS) != 0 {
            return Err(-22);
        }
        let by_id = flags & MATCH_VENDOR_PRODUCT != 0;
        if by_id && vendor_id == 0 {
            return Err(-22);
        }
        Ok(Self {
            vendor_id: if by_id { vendor_id } else { 0 },
            product_id: if by_id { product_id } else { 0 },
            class: (flags & MATCH_INT_CLASS != 0).then_some(class),
            subclass: (flags & MATCH_INT_SUBCLASS != 0).then_some(subclass),
            protocol: (flags & MATCH_INT_PROTOCOL != 0).then_some(protocol),
            reset_resume: flags & DRIVER_RESET_RESUME != 0,
            supports_autosuspend: flags & DRIVER_SUPPORTS_AUTOSUSPEND != 0,
            disable_hub_initiated_lpm: flags & DRIVER_DISABLE_HUB_INITIATED_LPM != 0,
        })
    }
}

/// Permanent, kernel-resident registry adapter. No hook may point into
/// unloadable text. `register` returns 0 or a negative errno; `unregister`
/// removes every match `owner` registered and must be idempotent.
#[derive(Debug)]
pub struct Host {
    pub register:
        fn(owner: u64, name: &'static str, m: ModuleUsbMatch, probe: ModuleProbeFn) -> i32,
    pub unregister: fn(owner: u64),
}

static HOST: AtomicUsize = AtomicUsize::new(0);

/// Install the USB registry adapter. One host for the kernel's lifetime:
/// re-installing the same host is a no-op success, a different one `-EBUSY`.
pub fn register(host: &'static Host) -> Result<(), i32> {
    let new = host as *const Host as usize;
    match HOST.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(old) if old == new => Ok(()),
        Err(_) => Err(-16),
    }
}

fn host() -> Option<&'static Host> {
    let raw = HOST.load(Ordering::Acquire);
    // SAFETY: only `register` stores here, and it stores a `&'static Host`.
    (raw != 0).then(|| unsafe { &*(raw as *const Host) })
}

/// Register a module's USB match. Reached from the `narf_register_usb_driver`
/// export. `-EINVAL` for a null probe, `-ENODEV` when this kernel has no USB
/// stack (no host installed), otherwise the host's result.
///
/// # Safety
/// `probe` must be a valid [`ModuleProbeFn`] address that stays mapped for as
/// long as the match is registered (the loader unregisters it before unmap).
pub unsafe fn register_module_usb_driver(
    owner: u64,
    name: &str,
    m: ModuleUsbMatch,
    probe: usize,
) -> i32 {
    if probe == 0 {
        return -22;
    }
    let Some(host) = host() else {
        return -19;
    };
    // SAFETY: the caller promises `probe` is a valid `ModuleProbeFn` address.
    let thunk: ModuleProbeFn = unsafe { core::mem::transmute(probe) };
    (host.register)(owner, intern_name(name), m, thunk)
}

/// Remove every USB match owned by one loadable module. The caller runs the
/// module's exit hook first and calls this before unmapping module text.
pub fn unregister_module_usb_drivers(owner: u64) {
    if let Some(host) = host() {
        (host.unregister)(owner);
    }
}

/// Call a module's USB probe through the module subsystem's call gate.
/// `-ENODEV` when no gate is installed: module text never runs without it.
pub fn call_module_usb_probe(owner: u64, probe: ModuleProbeFn, dev_token: u64) -> i32 {
    call_module_probe(owner, probe, dev_token, 0)
}

#[doc(hidden)]
/// Test-only: forget the installed host so a smoke can prove `-ENODEV`.
pub fn __reset_host_for_test() {
    HOST.store(0, Ordering::Release);
}

// ── Transfer datapath (URB-style submit / poll / cancel) ────────────
//
// A module's USB probe runs inside the async attach cascade, and module
// text cannot produce or await a `Future`. So every transfer is a
// kernel-owned request ("URB"): the module submits it and gets an opaque,
// never-reused id; the USB stack runs the transfer in its own tasks; when
// the request reaches a terminal state the kernel optionally calls the
// module's completion callback (task context, through the module callback
// gate); the module collects the result with `poll`. The module never sees
// a `USBDevice`, a DMA page or a kernel pointer, and every transfer buffer
// is kernel memory: an unloaded module's text and data are never a DMA
// target.

/// Largest single transfer or control data stage. One xHCI endpoint page.
pub const MAX_TRANSFER: usize = 4096;
/// Largest isochronous IN transfer: what an endpoint sends in one service interval. A
/// SuperSpeed one has up to 48 KiB, three bursts of 16 packets of 1024 bytes; one of
/// SuperSpeedPlus says itself how much it has, for which an Endpoint Context has 24 bits
/// (Max ESIT Payload, xHCI 1.2 §6.2.3.8). A request is held to what its endpoint was
/// configured with, so a module gets no more memory than the descriptors call for.
pub const MAX_INTERVAL: usize = 0xff_ffff;
/// Largest configuration descriptor copied to a module.
pub const MAX_CONFIG_DESCRIPTOR: usize = 4096;
/// Most endpoints one `configure` request may name (DCI 2..=31).
pub const MAX_CONFIGURE_ENDPOINTS: usize = 30;
/// Largest frame a module video node accepts in one delivery: what a
/// camera's frame has at most (`narf_drivers_video::uvc::MAX_FRAME_BYTES`).
pub const MAX_VIDEO_FRAME: usize = i32::MAX as usize;

/// What a module says of a frame that it delivers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VideoFrameInfo {
    /// How many frames the camera began before this one.
    pub sequence: u32,
    /// When it was captured, by the monotonic clock in nanoseconds.
    pub timestamp: u64,
    /// Something of it is missing or wrong.
    pub damaged: bool,
    /// The stream has ended, and this is no frame.
    pub ended: bool,
}

/// `(owner, token, node, info, data)`. See [`video_frame`].
pub type VideoFrameHook =
    fn(owner: u64, token: u64, node: u32, info: VideoFrameInfo, data: &[u8]) -> i32;

/// The payload header that comes before some of a camera's data: `(owner, token,
/// node, when, usb_frame, header)`. See [`video_header`].
pub type VideoHeaderHook =
    fn(owner: u64, token: u64, node: u32, when: u64, usb_frame: u16, header: &[u8]) -> i32;

/// One line for the log about the camera behind a node: `(owner, token, node, named,
/// line)`. See [`video_log`].
pub type VideoLogHook = fn(owner: u64, token: u64, node: u32, named: bool, line: &str) -> i32;

/// The longest line of [`video_log`].
pub const MAX_VIDEO_LOG: usize = 512;

/// What the stream of a node has come to: `(owner, token, node, words)`. See
/// [`video_stats`].
pub type VideoStatsHook = fn(owner: u64, token: u64, node: u32, words: &[u32; VIDEO_STATS]) -> i32;

/// How many numbers [`video_stats`] has.
pub const VIDEO_STATS: usize = 15;

/// Optional task-context completion notification. The callback is module
/// text and only ever runs through [`call_module_usb_callback`].
#[derive(Copy, Clone, Debug)]
pub struct Completion {
    /// `extern "C" fn(cookie) -> i32`; the return value is ignored.
    pub callback: Option<ModuleCallbackFn>,
    pub cookie: u64,
}

/// `(owner, token, setup, data, timeout_ms, done)` → request id. See [`control`], which
/// has no `timeout_ms`, and [`control_msg`].
pub type ControlHook = fn(
    owner: u64,
    token: u64,
    setup: [u8; 8],
    data: &[u8],
    timeout_ms: Option<u32>,
    done: Completion,
) -> Result<u64, i32>;

/// `(owner, token, node, seq, out)`. See [`video_ctrl_data`].
pub type VideoCtrlDataHook =
    fn(owner: u64, token: u64, node: u32, seq: u32, out: &mut [u8]) -> Result<(), i32>;

/// `(owner, token, endpoint, data, len, done)` → request id. See [`transfer`].
pub type TransferHook = fn(
    owner: u64,
    token: u64,
    endpoint: u8,
    data: &[u8],
    len: usize,
    done: Completion,
) -> Result<u64, i32>;

/// Permanent, kernel-resident datapath hooks, installed by the USB stack.
/// Every hook re-validates `(owner, token)` against a context the stack
/// minted for that module's probe; a forged or stale token is `-ENODEV`.
/// `poll` returns `(status, length)`: `-EAGAIN` pending, `-ENOBUFS` with the
/// required length (the result is retained), otherwise the terminal status,
/// after which the request id is consumed.
#[derive(Debug)]
pub struct Datapath {
    /// `(0, len)` after copying, or `(-ENOBUFS, required_len)`.
    pub config_descriptor: fn(owner: u64, token: u64, out: &mut [u8]) -> (i32, usize),
    pub configure:
        fn(owner: u64, token: u64, endpoints: &[u8], done: Completion) -> Result<u64, i32>,
    pub control: ControlHook,
    pub transfer: TransferHook,
    pub poll: fn(owner: u64, token: u64, urb: u64, out: &mut [u8]) -> (i32, usize),
    pub cancel: fn(owner: u64, token: u64, urb: u64) -> i32,
    pub serial_register:
        fn(owner: u64, token: u64, family: u32, kick: Completion) -> Result<u32, i32>,
    pub serial_tx: fn(owner: u64, token: u64, port: u32, out: &mut [u8]) -> Result<usize, i32>,
    pub serial_rx: fn(owner: u64, token: u64, port: u32, data: &[u8]) -> Result<usize, i32>,
    /// Poll one callback-less bulk/interrupt request inline until it is
    /// terminal (0, then collect it with `poll`) or `timeout_ns` passes.
    pub wait: fn(owner: u64, token: u64, urb: u64, timeout_ns: u64) -> i32,
    /// Whether `owner` holds a live context for `token`.
    pub context_live: fn(owner: u64, token: u64) -> bool,
    /// Select an alternate setting: `(owner, token, interface, alt, done)`
    /// → request id. See [`set_interface`].
    pub set_interface:
        fn(owner: u64, token: u64, iface: u8, alt: u8, done: Completion) -> Result<u64, i32>,
    /// Publish a module-backed `/dev/video<N>`; see [`video_register`].
    pub video_register:
        fn(owner: u64, token: u64, vs_iface: u8, event: Completion) -> Result<u32, i32>,
    /// `[seq, op, payload, frame]` of the request waiting on the node.
    pub video_request: fn(owner: u64, token: u64, node: u32) -> Result<[u32; 4], i32>,
    /// Answer request `seq` on the node.
    pub video_done: fn(owner: u64, token: u64, node: u32, seq: u32, status: i32) -> i32,
    /// Deliver one frame to the node.
    pub video_frame: VideoFrameHook,
    /// Deliver one payload header to the node.
    pub video_header: VideoHeaderHook,
    pub video_log: VideoLogHook,
    pub video_stats: VideoStatsHook,
    /// The number of the current USB frame; see [`frame_number`].
    pub frame_number: fn(owner: u64, token: u64) -> i32,
    /// `[seq, bRequest, selector, unit, length, data]` of the control
    /// request waiting on the node.
    pub video_ctrl_request: fn(owner: u64, token: u64, node: u32) -> Result<[u32; 6], i32>,
    /// Copy out what control request `seq` on the node sends to the camera.
    pub video_ctrl_data: VideoCtrlDataHook,
    /// Answer control request `seq` on the node with `status` and the bytes read.
    pub video_ctrl_done:
        fn(owner: u64, token: u64, node: u32, seq: u32, status: i32, data: &[u8]) -> i32,
    /// See [`take_reset`].
    pub take_reset: fn(owner: u64, token: u64) -> bool,
    /// See [`rebind`].
    pub rebind: fn(owner: u64, token: u64),
    /// See [`autopm_get`].
    pub autopm_get: fn(owner: u64, token: u64, done: Completion) -> Result<u64, i32>,
    /// See [`autopm_get_now`].
    pub autopm_get_now: fn(owner: u64, token: u64) -> i32,
    /// See [`autopm_put`].
    pub autopm_put: fn(owner: u64, token: u64) -> i32,
    /// See [`needs_remote_wakeup`].
    pub needs_remote_wakeup: fn(owner: u64, token: u64, on: bool) -> i32,
}

static DATAPATH: AtomicUsize = AtomicUsize::new(0);

/// Install the USB stack's datapath hooks. Same one-host rule as
/// [`register`]: the same table is a no-op success, a different one `-EBUSY`.
pub fn register_datapath(datapath: &'static Datapath) -> Result<(), i32> {
    let new = datapath as *const Datapath as usize;
    match DATAPATH.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(old) if old == new => Ok(()),
        Err(_) => Err(-16),
    }
}

fn datapath() -> Result<&'static Datapath, i32> {
    let raw = DATAPATH.load(Ordering::Acquire);
    if raw == 0 {
        return Err(-19);
    }
    // SAFETY: only `register_datapath` stores here, and it stores a
    // `&'static Datapath`.
    Ok(unsafe { &*(raw as *const Datapath) })
}

/// Copy the configuration descriptor the device was probed with:
/// `(0, len)`, or `(-ENOBUFS, required_len)` with nothing copied.
pub fn config_descriptor(owner: u64, token: u64, out: &mut [u8]) -> (i32, usize) {
    match datapath() {
        Ok(d) => (d.config_descriptor)(owner, token, out),
        Err(e) => (e, 0),
    }
}

/// Request xHCI endpoint configuration for endpoint addresses taken from
/// the probed configuration descriptor. Attributes come from that
/// descriptor, never from the module.
pub fn configure(owner: u64, token: u64, endpoints: &[u8], done: Completion) -> Result<u64, i32> {
    if endpoints.is_empty() || endpoints.len() > MAX_CONFIGURE_ENDPOINTS {
        return Err(-22);
    }
    (datapath()?.configure)(owner, token, endpoints, done)
}

/// Submit one control transfer on EP0. Direction comes from bit 7 of
/// `bmRequestType`; an OUT data stage is copied before this returns.
pub fn control(
    owner: u64,
    token: u64,
    setup: [u8; 8],
    data: &[u8],
    done: Completion,
) -> Result<u64, i32> {
    if data.len() > MAX_TRANSFER {
        return Err(-22);
    }
    (datapath()?.control)(owner, token, setup, data, None, done)
}

/// [`control`] with a limit of its own (`usb_control_msg` of Linux): the request ends with
/// `-ETIMEDOUT` if it takes longer than `timeout_ms`, the wait for the requests before it
/// included. 0 is no limit.
pub fn control_msg(
    owner: u64,
    token: u64,
    setup: [u8; 8],
    data: &[u8],
    timeout_ms: u32,
    done: Completion,
) -> Result<u64, i32> {
    if data.len() > MAX_TRANSFER {
        return Err(-22);
    }
    (datapath()?.control)(owner, token, setup, data, Some(timeout_ms), done)
}

/// Submit one bulk or interrupt transfer on a configured endpoint. For IN
/// endpoints `len` is the receive capacity and `data` is empty; for OUT
/// endpoints `data` is copied before this returns.
pub fn transfer(
    owner: u64,
    token: u64,
    endpoint: u8,
    data: &[u8],
    len: usize,
    done: Completion,
) -> Result<u64, i32> {
    let most = if endpoint & 0x80 != 0 {
        MAX_INTERVAL
    } else {
        MAX_TRANSFER
    };
    if endpoint & 0x0f == 0 || len == 0 || len > most {
        return Err(-22);
    }
    (datapath()?.transfer)(owner, token, endpoint, data, len, done)
}

/// Poll one request; see [`Datapath`] for the status contract.
pub fn poll(owner: u64, token: u64, urb: u64, out: &mut [u8]) -> (i32, usize) {
    match datapath() {
        Ok(d) => (d.poll)(owner, token, urb, out),
        Err(e) => (e, 0),
    }
}

/// Request cancellation. The request stays pollable until it is terminal.
pub fn cancel(owner: u64, token: u64, urb: u64) -> i32 {
    match datapath() {
        Ok(d) => (d.cancel)(owner, token, urb),
        Err(e) => e,
    }
}

/// Publish a `/dev/ttyUSB<N>` node backed by this module device. `kick`
/// runs (task context, module gate) whenever a writer queues bytes.
pub fn serial_register(owner: u64, token: u64, family: u32, kick: Completion) -> Result<u32, i32> {
    (datapath()?.serial_register)(owner, token, family, kick)
}

/// Take queued TX bytes written to the module's serial node.
pub fn serial_tx(owner: u64, token: u64, port: u32, out: &mut [u8]) -> Result<usize, i32> {
    (datapath()?.serial_tx)(owner, token, port, out)
}

/// Deliver received bytes to readers of the module's serial node.
pub fn serial_rx(owner: u64, token: u64, port: u32, data: &[u8]) -> Result<usize, i32> {
    if data.len() > MAX_TRANSFER {
        return Err(-22);
    }
    (datapath()?.serial_rx)(owner, token, port, data)
}

/// Wait for one request submitted without a completion callback by
/// polling it inline, so the wait never depends on another task being
/// scheduled. 0 once it is terminal (collect it with [`poll`]); `-ETIMEDOUT`;
/// `-EINVAL` for an unknown request, one with a callback, or a timeout
/// outside 1 ns..=1 s; `-EOPNOTSUPP` for control/configure requests, which
/// complete in kernel tasks and are collected through their callback.
pub fn wait(owner: u64, token: u64, urb: u64, timeout_ns: u64) -> i32 {
    if timeout_ns == 0 || timeout_ns > 1_000_000_000 {
        return -22;
    }
    match datapath() {
        Ok(d) => (d.wait)(owner, token, urb, timeout_ns),
        Err(e) => e,
    }
}

/// Select alternate setting `alt` of interface `iface` (Linux
/// `usb_set_interface`). The kernel drops the endpoints the interface's
/// previous alternate setting configured, configures the new setting's
/// endpoints from the probed configuration descriptor (this is the only way
/// a module reaches an isochronous IN endpoint, whose address repeats
/// across alternate settings), then sends `SET_INTERFACE`. `-EBUSY` while a
/// request is still pending on an endpoint being dropped.
pub fn set_interface(
    owner: u64,
    token: u64,
    iface: u8,
    alt: u8,
    done: Completion,
) -> Result<u64, i32> {
    (datapath()?.set_interface)(owner, token, iface, alt, done)
}

/// Publish a `/dev/video<N>` node backed by this device's UVC
/// VideoStreaming interface `vs_iface`. The kernel builds the node's format
/// table from that interface's descriptors; `event` (required) runs, task
/// context and module gate, whenever `VIDIOC_STREAMON`/`STREAMOFF` posts a
/// request for the module (read it with [`video_request`], answer it with
/// [`video_done`]) and whenever a control request waits on the node (read it
/// with [`video_ctrl_request`], answer it with [`video_ctrl_done`]). One
/// node per device context (`-EBUSY`).
pub fn video_register(owner: u64, token: u64, vs_iface: u8, event: Completion) -> Result<u32, i32> {
    (datapath()?.video_register)(owner, token, vs_iface, event)
}

/// The request waiting on a module video node as `[seq, op, payload, frame]`:
/// op 1 starts the stream that the camera was committed to, whose payload
/// transfers have up to `payload` bytes and whose frames up to `frame`; op 2
/// stops it. `-EAGAIN` when none is waiting.
pub fn video_request(owner: u64, token: u64, node: u32) -> Result<[u32; 4], i32> {
    (datapath()?.video_request)(owner, token, node)
}

/// Answer request `seq`: 0 lets the ioctl succeed, a negative errno fails
/// it with that error.
pub fn video_done(owner: u64, token: u64, node: u32, seq: u32, status: i32) -> i32 {
    match datapath() {
        Ok(d) => (d.video_done)(owner, token, node, seq, status),
        Err(e) => e,
    }
}

/// Largest payload a video-node control request carries: as much as a control
/// transfer has. A control of an Extension Unit is as long as the camera says.
pub const MAX_VIDEO_CTRL: usize = MAX_TRANSFER;

/// The class request waiting on a module video node, as
/// `[seq, bRequest, selector, unit, length, data]`: SET_CUR (0x01) with
/// `length` bytes, or a GET_* (0x81..=0x87) reading `length` bytes. `data` is
/// the first four bytes of a SET_CUR, little-endian; [`video_ctrl_data`]
/// copies all of them. The module sends the request to its VideoControl
/// interface, for that interface itself if `unit` is 0x100, or to its
/// VideoStreaming interface if `unit` is 0 (`wValue = selector << 8`, `wIndex =
/// (unit & 0xff) << 8 | interface`), and answers
/// with [`video_ctrl_done`]. `-EAGAIN` when none is waiting.
pub fn video_ctrl_request(owner: u64, token: u64, node: u32) -> Result<[u32; 6], i32> {
    (datapath()?.video_ctrl_request)(owner, token, node)
}

/// Copy the bytes that control request `seq`, a SET_CUR, sends to the camera.
/// `out` is as long as the request says; otherwise, and for a request that is
/// not waiting any more, `-EINVAL`.
pub fn video_ctrl_data(
    owner: u64,
    token: u64,
    node: u32,
    seq: u32,
    out: &mut [u8],
) -> Result<(), i32> {
    (datapath()?.video_ctrl_data)(owner, token, node, seq, out)
}

/// Answer control request `seq`: 0 with the bytes a GET read (at most
/// [`MAX_VIDEO_CTRL`]), or a negative errno.
pub fn video_ctrl_done(
    owner: u64,
    token: u64,
    node: u32,
    seq: u32,
    status: i32,
    data: &[u8],
) -> i32 {
    if data.len() > MAX_VIDEO_CTRL {
        return -22;
    }
    match datapath() {
        Ok(d) => (d.video_ctrl_done)(owner, token, node, seq, status, data),
        Err(e) => e,
    }
}

/// Deliver one reassembled frame (at most [`MAX_VIDEO_FRAME`] bytes) to the
/// node's readers, who get what `info` says of it; it is copied before this
/// returns. A stream that ended has no data.
pub fn video_frame(owner: u64, token: u64, node: u32, info: VideoFrameInfo, data: &[u8]) -> i32 {
    if data.is_empty() != info.ended || data.len() > MAX_VIDEO_FRAME {
        return -22;
    }
    match datapath() {
        Ok(d) => (d.video_frame)(owner, token, node, info, data),
        Err(e) => e,
    }
}

/// Deliver one payload header of a camera (`bHeaderLength` bytes, more than 2) to
/// the metadata node beside `node`, before the frame that it belongs to. It came
/// at `when`, by the clock that the frames have, in the USB frame `usb_frame`.
pub fn video_header(
    owner: u64,
    token: u64,
    node: u32,
    when: u64,
    usb_frame: u16,
    header: &[u8],
) -> i32 {
    if !(3..=255).contains(&header.len()) || usize::from(header[0]) != header.len() {
        return -22;
    }
    match datapath() {
        Ok(d) => (d.video_header)(owner, token, node, when, usb_frame, header),
        Err(e) => e,
    }
}

/// Tell the log `line`, of up to [`MAX_VIDEO_LOG`] bytes, about the camera behind `node` at
/// `KERN_DEBUG`, behind the camera's name if it is `named`. The module asks its own
/// parameter whether to.
pub fn video_log(owner: u64, token: u64, node: u32, named: bool, line: &str) -> i32 {
    if !(1..=MAX_VIDEO_LOG).contains(&line.len()) {
        return -22;
    }
    match datapath() {
        Ok(d) => (d.video_log)(owner, token, node, named, line),
        Err(e) => e,
    }
}

/// Tell what the stream of `node` has come to since it started, for its file `stats` in
/// debugfs: the frames, packets, empty ones, those with an error and with a broken header;
/// the frames with an early, an initial and a constant PTS; those with enough SCRs and
/// with differing ones; how many USB frames went by, the last, the least and the greatest
/// of them; and 1 once there was a packet.
pub fn video_stats(owner: u64, token: u64, node: u32, words: &[u32; VIDEO_STATS]) -> i32 {
    match datapath() {
        Ok(d) => (d.video_stats)(owner, token, node, words),
        Err(e) => e,
    }
}

/// The number of the USB frame that the device's controller is in (0..=2047).
/// `-EOPNOTSUPP` if the controller does not tell.
pub fn frame_number(owner: u64, token: u64) -> i32 {
    match datapath() {
        Ok(d) => (d.frame_number)(owner, token),
        Err(e) => e,
    }
}

/// Whether `owner` holds a live USB context for `token`. Subsystem sinks
/// outside the USB stack (module block disks) gate registration on it.
pub fn context_live(owner: u64, token: u64) -> bool {
    datapath().is_ok_and(|d| (d.context_live)(owner, token))
}

/// Whether the device was reset and set up again since the last call: its
/// driver has to take it up again ([`DRIVER_RESET_RESUME`]).
pub fn take_reset(owner: u64, token: u64) -> bool {
    datapath().is_ok_and(|d| (d.take_reset)(owner, token))
}

/// Have the USB stack unbind the device from its driver and probe it again,
/// because the driver could not go on after a reset.
pub fn rebind(owner: u64, token: u64) {
    if let Ok(d) = datapath() {
        (d.rebind)(owner, token);
    }
}

/// `usb_autopm_get_interface`: the driver uses the device from now on, so that
/// runtime PM does not suspend it until [`autopm_put`]. The request that this
/// returns ends once the device is awake. Its length is 1 if the device was
/// reset to wake it: its address, configuration and endpoints are set up, and
/// the rest of its state is gone. If it fails, no reference is held.
pub fn autopm_get(owner: u64, token: u64, done: Completion) -> Result<u64, i32> {
    (datapath()?.autopm_get)(owner, token, done)
}

/// [`autopm_get`] for a kernel user of the device that cannot await, such as a
/// request to the driver's disk. 1 if the device was reset, 0, or an errno.
pub fn autopm_get_now(owner: u64, token: u64) -> i32 {
    match datapath() {
        Ok(d) => (d.autopm_get_now)(owner, token),
        Err(e) => e,
    }
}

/// `usb_autopm_put_interface`: the end of one [`autopm_get`].
pub fn autopm_put(owner: u64, token: u64) -> i32 {
    match datapath() {
        Ok(d) => (d.autopm_put)(owner, token),
        Err(e) => e,
    }
}

/// `intf->needs_remote_wakeup`: whether the device has to wake the host by
/// itself while runtime PM has suspended it. One that cannot stays awake.
pub fn needs_remote_wakeup(owner: u64, token: u64, on: bool) -> i32 {
    match datapath() {
        Ok(d) => (d.needs_remote_wakeup)(owner, token, on),
        Err(e) => e,
    }
}

/// Run a module completion/kick callback through the module callback gate
/// (pins the module Live, enters its effective domain). `-ENODEV` without a
/// gate or once the module is no longer Live: module text never runs then.
pub fn call_module_usb_callback(owner: u64, callback: ModuleCallbackFn, cookie: u64) -> i32 {
    crate::driver_match::call_module_callback(owner, callback, cookie)
}

#[doc(hidden)]
/// Test-only: forget the installed datapath so a smoke can prove `-ENODEV`.
pub fn __reset_datapath_for_test() {
    DATAPATH.store(0, Ordering::Release);
}
