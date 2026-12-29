// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `uvcvideo.ko`: the loadable UVC camera driver.
//!
//! It owns the camera through the module USB datapath (`narf_usb_*`
//! KSYMTAB exports) and publishes the same `/dev/video<N>` node the
//! built-in binder does, through `narf_usb_video_register`. The kernel
//! builds the node's format table from the camera's own descriptors; this
//! module answers the node's STREAMON / STREAMOFF requests and feeds it
//! reassembled frames.
//!
//! A device may have several cameras, and a camera several streams
//! (`crate::topology`). Each stream has a node and a state of its own; the default
//! pipe of the device is for one of them at a time.
//!
//! Per stream:
//!
//! 1. **probe** reads the configuration descriptor, finds the streams of the
//!    cameras and every alternate setting of theirs, and sends
//!    SET_CONFIGURATION. Then each interface is put in alternate setting 0.
//! 2. **register** publishes `/dev/video<N>`, once that is done for all of them,
//!    and waits for requests.
//! 3. **STREAMON**: the kernel has committed the camera to a stream by then
//!    (see 6) and says how large its payloads and frames get. SET_INTERFACE
//!    selects the least-bandwidth alternate setting whose packets fit
//!    `dwMaxPayloadTransferSize` (`uvc_init_video_isoc()`), or the bulk
//!    alternate. Only then is the request answered, so a stream that cannot
//!    start fails the ioctl.
//! 4. **streaming** keeps [`TD_DEPTH`] transfers posted on the streaming
//!    endpoint and feeds what completes, in submission order, to the shared
//!    [`Decoder`]; each frame goes to the node with its number, its time and
//!    whether it is damaged.
//! 5. **STREAMOFF** cancels the posted transfers, drains them and selects
//!    alternate setting 0 before it answers.
//! 6. **requests to the camera**: the kernel builds the node's V4L2 control
//!    list itself, as it does the format table, and negotiates the formats.
//!    It sends each class request it needs, to a Processing Unit or Camera
//!    Terminal or, PROBE and COMMIT, to the VideoStreaming interface, through
//!    the node's control relay (`narf_usb_video_ctrl_request`). This module
//!    only carries a request to the interface and answers with the result
//!    (`narf_usb_video_ctrl_done`), between its own EP0 requests, so
//!    brightness and the other controls work while streaming as they do
//!    built in.
//!
//! Everything runs from completion callbacks and a 1 ms poller in the
//! module's own domain; nothing blocks.
//!
//! The kernel listens to the VideoControl status endpoint itself. Neither this
//! driver nor the built-in one serves still images.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_module_rt::printkln;
use narf_module_rt::sync::SpinLock;

use crate::clock::Host;
use crate::decode::{self, Decoder, DecoderConfig, Frame};
use crate::messages::{tell, Flag};
use crate::negotiate::{self, Link, StreamingAlt};
use crate::payload::ReassemblyConfig;
use crate::quirks;
use crate::streaming::parse_streaming_descriptors;
use crate::topology;

const NAME: &[u8] = b"uvcvideo-module";

/// `usb_device_id` match flags: interface class and subclass, Linux
/// `uvc_ids`' `USB_INTERFACE_INFO(USB_CLASS_VIDEO, 1, 0)` row.
const MATCH_INTERFACE: u16 = (1 << 1) | (1 << 2);
const CLASS_VIDEO: u8 = 0x0E;
const SUBCLASS_VIDEOCONTROL: u8 = 0x01;

/// Standard and UVC class requests.
const STD_REQ_CLEAR_FEATURE: u8 = 0x01;
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
const UVC_SET_CUR: u8 = 0x01;
const RT_CLASS_INTERFACE_OUT: u8 = 0x21;
const RT_CLASS_INTERFACE_IN: u8 = 0xA1;

/// `narf_usb_video_request` operations.
const VIDEO_OP_START: u32 = 1;
const VIDEO_OP_STOP: u32 = 2;
/// With a start: every frame of the stream has as many bytes as the request
/// says. [`quirks::DECODING`] and [`Link::BITS`] go with it too.
const VIDEO_START_FIXED: u32 = 1 << 8;

/// `narf_usb_video_frame` flags.
const FRAME_DAMAGED: u64 = 1;
const STREAM_ENDED: u64 = 2;

/// The unit of a relayed request to the VideoControl interface itself.
const VC_INTERFACE: u32 = 0x100;

/// Largest control payload the relay carries
/// (`narf_bus::module_usb::MAX_VIDEO_CTRL`).
const CTRL_MAX: usize = 4096;

/// Largest configuration descriptor the datapath hands out
/// (`narf_bus::module_usb::MAX_CONFIG_DESCRIPTOR`).
const CONFIG_BUF: usize = 4096;
/// Largest single transfer the datapath accepts (`MAX_TRANSFER`).
const MAX_TRANSFER: usize = 4096;
/// The same for one of an isochronous endpoint (`MAX_INTERVAL`).
const MAX_INTERVAL: usize = 0xff_ffff;
/// Streaming transfers kept posted: the xHCI isochronous pipeline depth.
const TD_DEPTH: usize = 4;
/// Consecutive failed transfers after which a bulk stream has ended. Packets
/// that an isochronous endpoint loses never end it.
const MAX_STREAM_ERRORS: u32 = 8;

const EAGAIN: i32 = -11;
const EIO: i32 = -5;
const ENOMEM: i32 = -12;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOBUFS: i32 = -105;

unsafe extern "C" {
    #[allow(clippy::too_many_arguments)]
    fn narf_register_usb_driver(
        name: *const u8,
        name_len: usize,
        match_flags: u16,
        vendor: u16,
        product: u16,
        class: u8,
        subclass: u8,
        protocol: u8,
        probe: usize,
    ) -> i32;
    fn narf_usb_config_descriptor(dev: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn narf_usb_control_msg(
        dev: u64,
        setup: *const u8,
        data: *const u8,
        len: usize,
        timeout_ms: u32,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_submit(
        dev: u64,
        endpoint: u8,
        data: *const u8,
        len: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_poll(dev: u64, urb: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    fn narf_usb_cancel(dev: u64, urb: u64) -> i32;
    fn narf_usb_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_usb_set_interface(
        dev: u64,
        iface: u8,
        alt: u8,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_video_register(
        dev: u64,
        vs_iface: u8,
        event: usize,
        cookie: u64,
        out_node: *mut u32,
    ) -> i32;
    fn narf_usb_video_request(dev: u64, node: u32, out: *mut u32) -> i32;
    fn narf_usb_video_done(dev: u64, node: u32, seq: u32, status: i32) -> i32;
    fn narf_usb_video_frame(
        dev: u64,
        node: u32,
        info: *const u64,
        data: *const u8,
        len: usize,
    ) -> i32;
    fn narf_usb_video_header(
        dev: u64,
        node: u32,
        info: *const u64,
        data: *const u8,
        len: usize,
    ) -> i32;
    fn narf_usb_video_log(dev: u64, node: u32, named: u32, line: *const u8, len: usize) -> i32;
    fn narf_usb_video_stats(dev: u64, node: u32, words: *const u32, len: usize) -> i32;
    fn narf_usb_frame_number(dev: u64) -> i32;
    fn narf_wall_time(out_secs: *mut i64, out_nanos: *mut u32) -> i32;
    fn narf_usb_video_ctrl_request(dev: u64, node: u32, out: *mut u32) -> i32;
    fn narf_usb_video_ctrl_data(dev: u64, node: u32, seq: u32, out: *mut u8, len: usize) -> i32;
    fn narf_usb_video_ctrl_done(
        dev: u64,
        node: u32,
        seq: u32,
        status: i32,
        data: *const u8,
        len: usize,
    ) -> i32;
}

// ── USB requests ────────────────────────────────────────────────────────

fn setup_packet(request_type: u8, request: u8, value: u16, index: u16, length: u16) -> [u8; 8] {
    let [v0, v1] = value.to_le_bytes();
    let [i0, i1] = index.to_le_bytes();
    let [l0, l1] = length.to_le_bytes();
    [request_type, request, v0, v1, i0, i1, l0, l1]
}

/// How many milliseconds the camera has for a request, but for one about the settings of a
/// stream (`UVC_CTRL_CONTROL_TIMEOUT`, `USB_CTRL_SET_TIMEOUT`).
const CONTROL_TIMEOUT_MS: u32 = 5_000;

/// The same for the settings of a stream, 0 for no limit (`uvc_timeout_param`).
fn streaming_timeout() -> u32 {
    let chosen = narf_module_rt::param::get("timeout").ok();
    let chosen = chosen.and_then(|text| text.trim_end().parse().ok());
    chosen.unwrap_or(CONTROL_TIMEOUT_MS)
}

/// Submit one EP0 request, for which the camera has `timeout_ms`. `data` is the OUT data
/// stage. How much an IN request reads is what `setup` says, and it is there when the
/// request is collected.
fn submit_control(token: u64, setup: [u8; 8], data: &[u8], timeout_ms: u32) -> Result<u64, i32> {
    let mut urb = 0u64;
    let (ptr, len) = if data.is_empty() {
        (core::ptr::null(), 0)
    } else {
        (data.as_ptr(), data.len())
    };
    // SAFETY: `setup` names 8 bytes and `ptr` `len` readable bytes (null for
    // none), both copied before return; `kick` is this module's callback;
    // `urb` is a live local.
    let rc = unsafe {
        narf_usb_control_msg(
            token,
            setup.as_ptr(),
            ptr,
            len,
            timeout_ms,
            kick as *const () as usize,
            token,
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

fn submit_in(token: u64, endpoint: u8, len: usize) -> Result<u64, i32> {
    let mut urb = 0u64;
    // SAFETY: IN transfer, so no data pointer; `kick` is this module's
    // callback; `urb` is a live local.
    let rc = unsafe {
        narf_usb_submit(
            token,
            endpoint,
            core::ptr::null(),
            len,
            kick as *const () as usize,
            token,
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

fn set_interface(token: u64, iface: u8, alt: u8) -> Result<u64, i32> {
    let mut urb = 0u64;
    // SAFETY: `kick` is this module's callback; `urb` is a live local.
    let rc = unsafe {
        narf_usb_set_interface(
            token,
            iface,
            alt,
            kick as *const () as usize,
            token,
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

/// Poll one request: `None` while pending, else the terminal status and
/// (for IN) the bytes copied into `buf`.
fn collect(token: u64, urb: u64, buf: &mut [u8]) -> Option<Result<usize, i32>> {
    let mut got = 0usize;
    let (ptr, len) = if buf.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        (buf.as_mut_ptr(), buf.len())
    };
    // SAFETY: `ptr` names `len` writable bytes (null when 0) and `got` is
    // a live local; `urb` is this module's own request on `token`.
    match unsafe { narf_usb_poll(token, urb, ptr, len, &mut got) } {
        EAGAIN => None,
        0 => Some(Ok(got.min(buf.len()))),
        error => Some(Err(error)),
    }
}

/// The parameter `trace` (`uvc_dbg_param`).
static TRACE: AtomicU32 = AtomicU32::new(0);

/// Take over the parameters. They may change at any time, so this comes with the start of
/// a stream and with every frame.
fn read_params() {
    let value = |name: &str| narf_module_rt::param::get(name).unwrap_or_default();
    let set = |text: &str| !matches!(text.trim_end(), "" | "0" | "n" | "N");
    if let Some(real) = decode::parse_clock(value("clock").trim_end()) {
        decode::REAL_TIME.store(real, Ordering::Relaxed);
    }
    decode::HW_TIMESTAMPS.store(set(&value("hwtimestamps")), Ordering::Relaxed);
    decode::NO_DROP.store(set(&value("nodrop")), Ordering::Relaxed);
    let trace = value("trace").trim_end().parse().unwrap_or(0);
    TRACE.store(trace, Ordering::Relaxed);
}

/// The host that the packets of the camera with this token arrive at, and the
/// node that they are for.
struct Arrival(u64, Option<u32>);

impl Host for Arrival {
    fn now(&self) -> u64 {
        if !decode::REAL_TIME.load(Ordering::Relaxed) {
            return narf_module_rt::time::now_ns();
        }
        let (mut secs, mut nanos) = (0i64, 0u32);
        // SAFETY: both are live locals.
        let _ = unsafe { narf_wall_time(&mut secs, &mut nanos) };
        (secs as u64)
            .wrapping_mul(1_000_000_000)
            .wrapping_add(u64::from(nanos))
    }

    fn frame_number(&self) -> Option<u16> {
        // SAFETY: the token is this module's own.
        u16::try_from(unsafe { narf_usb_frame_number(self.0) }).ok()
    }

    fn header(&self, header: &[u8]) {
        let Some(node) = self.1 else {
            return;
        };
        let info = [self.now(), u64::from(self.frame_number().unwrap_or(0))];
        // SAFETY: `info` and `header` are live and readable; the kernel copies
        // them.
        let _ = unsafe {
            narf_usb_video_header(self.0, node, info.as_ptr(), header.as_ptr(), header.len())
        };
    }

    fn traces(&self, flag: Flag) -> bool {
        TRACE.load(Ordering::Relaxed) & flag as u32 != 0
    }

    fn say(&self, named: bool, line: fmt::Arguments<'_>) {
        let Some(node) = self.1 else {
            return;
        };
        let line = alloc::format!("{line}");
        // SAFETY: `line` is live, readable UTF-8; the kernel copies it.
        let _ = unsafe {
            narf_usb_video_log(self.0, node, u32::from(named), line.as_ptr(), line.len())
        };
    }
}

// ── Device state ────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for the configuration and for the default pipe.
    Start,
    /// The first SET_INTERFACE to alternate 0 in flight.
    Settle,
    /// Waiting for the other streams to be as far.
    Settled,
    /// `/dev/video<N>` published; waiting for STREAMON.
    Idle,
    /// SET_INTERFACE to the streaming alternate in flight.
    SetAlt,
    /// Transfers posted, frames flowing.
    Streaming,
    /// Streaming transfers cancelled; collecting them.
    Drain,
    /// The request that ends the stream in flight.
    Park,
    /// Gave up (refused configuration, detach, unload).
    Failed,
}

/// One stream of the device.
#[derive(Debug)]
struct State {
    phase: Phase,
    /// Another stream has a request on the default pipe, which takes one at a
    /// time.
    pipe_taken: bool,
    vc_iface: u8,
    vs_iface: u8,
    /// The interface has no other setting to change to.
    one_setting: bool,
    node: Option<u32>,
    /// The EP0 / SET_INTERFACE request in flight.
    setup_urb: u64,
    /// The node request being acted on, and the answer to give it once
    /// the stream is parked again (teardown after a failed start or a
    /// STREAMOFF).
    seq: u32,
    answer: Option<i32>,
    /// The most bytes in a payload transfer and in a frame of the stream that
    /// starts.
    max_payload: u32,
    max_frame: u32,
    /// Every frame has `max_frame` bytes.
    fixed: bool,
    /// What the camera is known for, as far as its frames go.
    quirks: u32,
    /// What its settings carry depends on that.
    link: Link,
    alt: Option<StreamingAlt>,
    td_len: usize,
    /// Where a transfer of that many bytes is collected, while the camera streams.
    packet: Vec<u8>,
    /// Streaming transfers, oldest first: payloads are fed in submission
    /// order.
    tds: VecDeque<u64>,
    decoder: Decoder,
    stream_errors: u32,
    /// The relayed control request in flight (0 when none), its sequence
    /// number, and its IN length (0 for SET_CUR).
    ctrl_urb: u64,
    ctrl_seq: u32,
    ctrl_in: usize,
}

impl State {
    /// The stream of VideoStreaming interface `vs_iface` of the camera with
    /// VideoControl interface `vc_iface`.
    fn new(vc_iface: u8, vs_iface: u8) -> Self {
        State {
            phase: Phase::Start,
            pipe_taken: false,
            vc_iface,
            vs_iface,
            one_setting: false,
            node: None,
            setup_urb: 0,
            seq: 0,
            answer: None,
            max_payload: 0,
            max_frame: 0,
            fixed: false,
            quirks: 0,
            link: Link::default(),
            alt: None,
            td_len: 0,
            packet: Vec::new(),
            tds: VecDeque::new(),
            decoder: Decoder::new(DecoderConfig::default()),
            stream_errors: 0,
            ctrl_urb: 0,
            ctrl_seq: 0,
            ctrl_in: 0,
        }
    }

    fn on_pipe(&self) -> bool {
        self.setup_urb != 0 || self.ctrl_urb != 0
    }
}

/// The streams of a device.
#[derive(Debug)]
struct Streams {
    /// SET_CONFIGURATION in flight, before anything else (0 when done).
    config_urb: u64,
    all: Vec<State>,
}

#[derive(Debug)]
struct Device {
    token: u64,
    /// Its configuration descriptor.
    config: Vec<u8>,
    state: SpinLock<Streams>,
}

static DEVICES: SpinLock<Vec<Arc<Device>>> = SpinLock::new(Vec::new());

fn device(token: u64) -> Option<Arc<Device>> {
    DEVICES.lock().iter().find(|d| d.token == token).cloned()
}

impl Device {
    /// Advance the state machine. Runs from the 1 ms poller, every
    /// completion and every node request; a contended lock means another
    /// CPU is already here.
    fn service(&self) {
        let Some(mut streams) = self.state.try_lock() else {
            return;
        };
        if streams.config_urb != 0 && !self.configured(&mut streams) {
            return;
        }
        let all = &mut streams.all;
        for at in 0..all.len() {
            let mut others = all.iter().enumerate().filter(|(other, _)| *other != at);
            let pipe_taken = others.any(|(_, other)| other.on_pipe());
            let mut phases = all.iter().map(|stream| stream.phase);
            let settled = !phases.any(|phase| matches!(phase, Phase::Start | Phase::Settle));
            if let Some(stream) = all.get_mut(at) {
                stream.pipe_taken = pipe_taken;
                self.advance(stream, settled);
            }
        }
    }

    /// Whether the device has its configuration. Without one, no stream does.
    fn configured(&self, streams: &mut Streams) -> bool {
        let Some(result) = collect(self.token, streams.config_urb, &mut []) else {
            return false;
        };
        streams.config_urb = 0;
        if let Err(error) = result {
            printkln!("uvcvideo.ko: SET_CONFIGURATION failed ({error})");
            for stream in &mut streams.all {
                stream.phase = Phase::Failed;
            }
        }
        result.is_ok()
    }

    /// Advance one stream. `settled` says that all are past their first request.
    fn advance(&self, state: &mut State, settled: bool) {
        match state.phase {
            Phase::Start => self.settle(state),
            Phase::Settle => self.settled(state),
            Phase::Settled if settled => self.publish(state),
            Phase::Settled => {}
            Phase::Idle => self.idle(state),
            Phase::SetAlt => self.set_alt_done(state),
            Phase::Streaming => self.stream(state),
            Phase::Drain => self.drain(state),
            Phase::Park => self.park_done(state),
            Phase::Failed => {}
        }
        if !matches!(
            state.phase,
            Phase::Start | Phase::Settle | Phase::Settled | Phase::Failed
        ) {
            self.control(state);
        }
    }

    /// Carry the node's control requests: finish the one in flight, or
    /// take up a new one while no other EP0 request of ours is pending.
    fn control(&self, state: &mut State) {
        let Some(node) = state.node else {
            return;
        };
        if state.ctrl_urb != 0 {
            let mut buf = vec![0u8; state.ctrl_in];
            let Some(result) = collect(self.token, state.ctrl_urb, &mut buf) else {
                return;
            };
            state.ctrl_urb = 0;
            let (status, len) = match result {
                Ok(n) => (0, n),
                Err(error) => (error, 0),
            };
            // SAFETY: `buf` names `len` readable bytes; a stale `seq` is
            // refused harmlessly.
            let _ = unsafe {
                narf_usb_video_ctrl_done(
                    self.token,
                    node,
                    state.ctrl_seq,
                    status,
                    buf.as_ptr(),
                    len,
                )
            };
            return;
        }
        // New requests only between our own EP0 requests: the default
        // pipe takes one transfer at a time.
        if state.setup_urb != 0
            || state.pipe_taken
            || !matches!(state.phase, Phase::Idle | Phase::Streaming)
        {
            return;
        }
        let mut words = [0u32; 6];
        // SAFETY: `words` is six writable, aligned `u32`s.
        let rc = unsafe { narf_usb_video_ctrl_request(self.token, node, words.as_mut_ptr()) };
        let [seq, request, selector, unit, len, _] = words;
        if rc != 0 || seq == state.ctrl_seq {
            return;
        }
        state.ctrl_seq = seq;
        let len = len as usize;
        let out = request == u32::from(UVC_SET_CUR);
        // Only class requests to a Processing Unit or Camera Terminal on this
        // camera's VideoControl interface, to that interface itself (unit 0x100)
        // or to its VideoStreaming interface (unit 0): SET_CUR or a GET_*.
        let mut valid = (out || (0x81..=0x87).contains(&request))
            && unit <= VC_INTERFACE
            && (1..=255).contains(&selector)
            && (1..=CTRL_MAX).contains(&len);
        let mut bytes = vec![0u8; if valid && out { len } else { 0 }];
        if valid && out {
            // SAFETY: `bytes` names `len` writable bytes.
            let rc =
                unsafe { narf_usb_video_ctrl_data(self.token, node, seq, bytes.as_mut_ptr(), len) };
            valid = rc == 0;
        }
        if !valid {
            // SAFETY: no data; a stale `seq` is refused harmlessly.
            let _ = unsafe {
                narf_usb_video_ctrl_done(self.token, node, seq, EINVAL, core::ptr::null(), 0)
            };
            return;
        }
        let interface = if unit == 0 {
            state.vs_iface
        } else {
            state.vc_iface
        };
        let setup = setup_packet(
            if out {
                RT_CLASS_INTERFACE_OUT
            } else {
                RT_CLASS_INTERFACE_IN
            },
            request as u8,
            (selector as u16) << 8,
            ((unit as u16 & 0xff) << 8) | u16::from(interface),
            len as u16,
        );
        let timeout = if unit == 0 {
            streaming_timeout()
        } else {
            CONTROL_TIMEOUT_MS
        };
        // A GET has no `bytes`.
        match submit_control(self.token, setup, &bytes, timeout) {
            Ok(urb) => {
                state.ctrl_urb = urb;
                state.ctrl_in = if out { 0 } else { len };
            }
            Err(error) => {
                // SAFETY: no data; a stale `seq` is refused harmlessly.
                let _ = unsafe {
                    narf_usb_video_ctrl_done(self.token, node, seq, error, core::ptr::null(), 0)
                };
            }
        }
    }

    /// Some cameras misbehave unless this is the first request to the interface
    /// (`uvc_video_init`). A camera that refuses it is there already.
    fn settle(&self, state: &mut State) {
        if state.pipe_taken {
            return;
        }
        match set_interface(self.token, state.vs_iface, 0) {
            Ok(urb) => {
                state.setup_urb = urb;
                state.phase = Phase::Settle;
            }
            Err(_) => state.phase = Phase::Settled,
        }
    }

    fn settled(&self, state: &mut State) {
        if collect(self.token, state.setup_urb, &mut []).is_some() {
            state.setup_urb = 0;
            state.phase = Phase::Settled;
        }
    }

    /// Publish `/dev/video<N>`.
    fn publish(&self, state: &mut State) {
        let mut node = 0u32;
        // SAFETY: `kick` is this module's callback; `node` is a live local.
        // The kernel builds the node's formats from the probed descriptors.
        let rc = unsafe {
            narf_usb_video_register(
                self.token,
                state.vs_iface,
                kick as *const () as usize,
                self.token,
                &mut node,
            )
        };
        if rc != 0 {
            printkln!("uvcvideo.ko: video node registration refused ({rc})");
            state.phase = Phase::Failed;
            return;
        }
        state.node = Some(node);
        state.phase = Phase::Idle;
        printkln!("uvcvideo.ko: camera bound /dev/video{node}");
    }

    /// The node's waiting request, `[seq, op, payload, frame]`,
    /// when it is one this module has not taken up yet. A retired context
    /// (the camera was unplugged) fails the device, so the poller stops.
    fn new_request(&self, state: &mut State) -> Option<[u32; 4]> {
        let node = state.node?;
        let mut words = [0u32; 4];
        // SAFETY: `words` is four writable, aligned `u32`s.
        let rc = unsafe { narf_usb_video_request(self.token, node, words.as_mut_ptr()) };
        if rc == ENODEV {
            self.fail(state);
            return None;
        }
        (rc == 0 && words[0] != state.seq).then_some(words)
    }

    fn answer(&self, state: &State, seq: u32, status: i32) {
        if let Some(node) = state.node {
            // SAFETY: this module's own node on `token`. A stale `seq`
            // (the request was superseded) is refused harmlessly.
            let _ = unsafe { narf_usb_video_done(self.token, node, seq, status) };
        }
    }

    fn idle(&self, state: &mut State) {
        // A relayed control request owns EP0 until it completes, and so does one
        // of another stream.
        if state.ctrl_urb != 0 || state.pipe_taken {
            return;
        }
        let Some([seq, op, max_payload, max_frame]) = self.new_request(state) else {
            return;
        };
        state.seq = seq;
        let details = op & (VIDEO_START_FIXED | quirks::DECODING | Link::BITS);
        match op & !details {
            VIDEO_OP_START => {
                state.max_payload = max_payload;
                state.max_frame = max_frame;
                state.fixed = details & VIDEO_START_FIXED != 0;
                state.quirks = details & quirks::DECODING;
                state.link = Link::from_bits(details);
                self.start(state);
            }
            // Already stopped.
            VIDEO_OP_STOP => self.answer(state, seq, 0),
            _ => self.answer(state, seq, EINVAL),
        }
    }

    /// STREAMON: select the alternate setting for the stream that the camera is
    /// committed to.
    fn start(&self, state: &mut State) {
        read_params();
        let host = Arrival(self.token, state.node);
        let required = state.max_payload;
        let alts = negotiate::streaming_alts(&self.config, state.vs_iface, state.link);
        let alt = negotiate::select_alt(&alts, required);
        if !state.one_setting {
            negotiate::tell_choice(&host, required, alt.as_ref());
        }
        let Some(alt) = alt else {
            printkln!("uvcvideo.ko: no alternate setting carries {required}-byte payloads");
            self.answer(state, state.seq, EIO);
            return;
        };
        if state.one_setting {
            // Its endpoint is there since the interface was settled.
            state.alt = Some(alt);
            self.begin(state);
            return;
        }
        match set_interface(self.token, state.vs_iface, alt.alt) {
            Ok(urb) => {
                state.alt = Some(alt);
                state.setup_urb = urb;
                state.phase = Phase::SetAlt;
            }
            Err(error) => {
                printkln!("uvcvideo.ko: SET_INTERFACE refused ({error})");
                let status = if error == ENODEV { ENODEV } else { EIO };
                self.answer(state, state.seq, status);
            }
        }
    }

    fn set_alt_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Err(error)) => {
                // The datapath may have configured the new endpoints
                // before the request failed: park on alternate 0.
                printkln!("uvcvideo.ko: SET_INTERFACE failed ({error})");
                state.setup_urb = 0;
                self.teardown(state, if error == ENOMEM { ENOMEM } else { EIO });
            }
            Some(Ok(_)) => {
                state.setup_urb = 0;
                self.begin(state);
            }
        }
    }

    /// Post the transfers of the stream whose setting is selected.
    fn begin(&self, state: &mut State) {
        let Some(alt) = state.alt else {
            self.teardown(state, EIO);
            return;
        };
        // An isochronous request carries one service interval
        // (one payload); a payload may take several bulk ones.
        state.td_len = if alt.isoch {
            (alt.payload as usize).clamp(1, MAX_INTERVAL)
        } else {
            negotiate::bulk_transfer_len(state.max_payload, alt.payload, MAX_TRANSFER)
        };
        let host = Arrival(self.token, state.node);
        state.packet = Vec::new();
        if state.packet.try_reserve_exact(state.td_len).is_err() {
            tell!(
                host,
                Video,
                "Failed to allocate URB buffers ({} bytes per packet)",
                alt.payload
            );
            self.teardown(state, ENOMEM);
            return;
        }
        state.packet.resize(state.td_len, 0);
        let packet = (alt.payload as usize).max(1);
        tell!(
            host,
            Video,
            "Allocated {TD_DEPTH} URB buffers of {}x{packet} bytes each",
            state.td_len.div_ceil(packet)
        );
        state.decoder = Decoder::new(DecoderConfig {
            bounds: ReassemblyConfig::bounded(state.max_frame),
            frame_bytes: state.fixed.then_some(state.max_frame),
            max_payload: state.max_payload,
            quirks: state.quirks,
        });
        state.stream_errors = 0;
        if let Err(error) = self.refill(state) {
            printkln!("uvcvideo.ko: streaming transfer refused ({error})");
            self.teardown(state, if error == ENOMEM { ENOMEM } else { EIO });
            return;
        }
        state.phase = Phase::Streaming;
        self.answer(state, state.seq, 0);
    }

    /// Keep [`TD_DEPTH`] streaming transfers posted.
    fn refill(&self, state: &mut State) -> Result<(), i32> {
        let Some(alt) = state.alt else {
            return Err(EINVAL);
        };
        while state.tds.len() < TD_DEPTH {
            let urb = submit_in(self.token, alt.endpoint, state.td_len)?;
            state.tds.push_back(urb);
        }
        Ok(())
    }

    /// Collect finished transfers in order, deliver whole frames, re-post,
    /// and take up STREAMOFF.
    fn stream(&self, state: &mut State) {
        let mut packet = core::mem::take(&mut state.packet);
        let isoch = state.alt.is_some_and(|alt| alt.isoch);
        let node = state.node;
        let host = Arrival(self.token, node);
        let mut heard = false;
        while let Some(&urb) = state.tds.front() {
            let Some(result) = collect(self.token, urb, &mut packet) else {
                break;
            };
            heard = true;
            state.tds.pop_front();
            let mut done = |frame| self.deliver(node, &frame);
            match result {
                // Nothing in a service interval is that the camera had nothing
                // to send, and nothing in a bulk transfer may end a payload.
                Ok(n) => {
                    state.stream_errors = 0;
                    let data = packet.get(..n).unwrap_or(&[]);
                    if isoch {
                        state.decoder.packet(data, &host, &mut done);
                    } else {
                        state.decoder.transfer(data, state.td_len, &host, &mut done);
                    }
                }
                Err(ENODEV) => {
                    self.fail(state);
                    return;
                }
                Err(error) => {
                    if isoch {
                        tell!(host, Frame, "USB isochronous frame lost ({error})");
                    }
                    state.decoder.lost();
                    state.stream_errors = state.stream_errors.saturating_add(1);
                }
            }
        }
        state.packet = packet;
        if let Some(node) = node.filter(|_| heard) {
            let words = state.decoder.totals().words();
            // SAFETY: `words` is live, readable and aligned; the kernel copies it.
            let _ = unsafe { narf_usb_video_stats(self.token, node, words.as_ptr(), words.len()) };
        }
        if !isoch && state.stream_errors >= MAX_STREAM_ERRORS {
            printkln!("uvcvideo.ko: streaming endpoint keeps failing; stopping");
            self.hand_over(node, [0, 0, STREAM_ENDED], &[]);
            self.teardown(state, 0);
            return;
        }
        let request = self.new_request(state);
        if state.phase == Phase::Failed {
            return;
        }
        if let Some([seq, op, ..]) = request {
            state.seq = seq;
            match op {
                VIDEO_OP_STOP => {
                    self.teardown(state, 0);
                    return;
                }
                // STREAMON while streaming: the V4L2 layer never asks.
                _ => self.answer(state, seq, EBUSY),
            }
        }
        if let Err(error) = self.refill(state) {
            if error == ENODEV {
                self.fail(state);
            }
        }
    }

    fn deliver(&self, node: Option<u32>, frame: &Frame) {
        let flags = if frame.damaged { FRAME_DAMAGED } else { 0 };
        let info = [u64::from(frame.sequence), frame.timestamp, flags];
        self.hand_over(node, info, &frame.data);
        read_params();
    }

    fn hand_over(&self, node: Option<u32>, info: [u64; 3], data: &[u8]) {
        let Some(node) = node else {
            return;
        };
        // SAFETY: `info` and `data` are live and readable; the kernel copies
        // them.
        let _ = unsafe {
            narf_usb_video_frame(self.token, node, info.as_ptr(), data.as_ptr(), data.len())
        };
    }

    /// Cancel the streaming transfers, park the interface on alternate 0
    /// and answer the current request with `status`.
    fn teardown(&self, state: &mut State, status: i32) {
        for &urb in &state.tds {
            // SAFETY: this module's own pending request on `token`.
            let _ = unsafe { narf_usb_cancel(self.token, urb) };
        }
        state.answer = Some(status);
        state.phase = Phase::Drain;
        self.drain(state);
    }

    fn drain(&self, state: &mut State) {
        while let Some(&urb) = state.tds.front() {
            match collect(self.token, urb, &mut []) {
                None => return,
                Some(Err(ENODEV)) => {
                    self.fail(state);
                    return;
                }
                Some(_) => {
                    state.tds.pop_front();
                }
            }
        }
        // A relayed control request or another stream still holds EP0;
        // the last request waits for it rather than fail against the busy default
        // pipe.
        if state.ctrl_urb != 0 || state.pipe_taken {
            return;
        }
        let sent = match state.alt {
            // Nothing says how a camera with one setting learns that its stream has
            // ended. Windows clears the halt of the endpoint, and Linux with it.
            Some(alt) if state.one_setting => {
                let address = u16::from(alt.endpoint);
                let setup = setup_packet(0x02, STD_REQ_CLEAR_FEATURE, 0, address, 0);
                submit_control(self.token, setup, &[], CONTROL_TIMEOUT_MS)
            }
            _ => set_interface(self.token, state.vs_iface, 0),
        };
        match sent {
            Ok(urb) => {
                state.setup_urb = urb;
                state.phase = Phase::Park;
            }
            Err(error) => {
                printkln!("uvcvideo.ko: the end of a stream was refused ({error})");
                self.parked(state);
            }
        }
    }

    fn park_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(result) => {
                if let Err(error) = result {
                    printkln!("uvcvideo.ko: the camera refused the end of a stream ({error})");
                }
                self.parked(state);
            }
        }
    }

    fn parked(&self, state: &mut State) {
        state.setup_urb = 0;
        state.alt = None;
        state.packet = Vec::new();
        state.decoder = Decoder::new(DecoderConfig::default());
        state.phase = Phase::Idle;
        let status = state.answer.take().unwrap_or(0);
        self.answer(state, state.seq, status);
    }

    /// Stop for good: cancel the streaming transfers and leave EP0 to the other
    /// streams. The kernel withdraws the node when it retires the USB context.
    fn fail(&self, state: &mut State) {
        for &urb in &state.tds {
            // SAFETY: this module's own pending request on `token`.
            let _ = unsafe { narf_usb_cancel(self.token, urb) };
        }
        state.tds.clear();
        state.setup_urb = 0;
        if state.ctrl_urb != 0 {
            // SAFETY: this module's own pending request on `token`.
            let _ = unsafe { narf_usb_cancel(self.token, state.ctrl_urb) };
            state.ctrl_urb = 0;
            if let Some(node) = state.node {
                // Fail the waiting control ioctl now rather than at its
                // timeout. SAFETY: no data; a stale `seq` is refused.
                let _ = unsafe {
                    narf_usb_video_ctrl_done(
                        self.token,
                        node,
                        state.ctrl_seq,
                        EIO,
                        core::ptr::null(),
                        0,
                    )
                };
            }
        }
        state.phase = Phase::Failed;
    }
}

// ── Callbacks ───────────────────────────────────────────────────────────

/// Completion callback, node-request event and 1 ms poller: service the
/// camera. A failed camera is forgotten and its poller stops.
extern "C" fn kick(token: u64) -> i32 {
    let Some(device) = device(token) else {
        return ENODEV;
    };
    device.service();
    let failed = device.state.try_lock().is_some_and(|streams| {
        let mut all = streams.all.iter();
        all.all(|stream| stream.phase == Phase::Failed)
    });
    if failed {
        DEVICES.lock().retain(|d| d.token != token);
        return 1;
    }
    0
}

// ── Probe ───────────────────────────────────────────────────────────────

fn probe(token: u64) -> Result<(), i32> {
    let mut config = vec![0u8; CONFIG_BUF];
    let mut len = 0usize;
    // SAFETY: `config` names its length in writable bytes; `len` is a live
    // local.
    let rc =
        unsafe { narf_usb_config_descriptor(token, config.as_mut_ptr(), config.len(), &mut len) };
    if rc == ENOBUFS {
        printkln!("uvcvideo.ko: configuration descriptor larger than {CONFIG_BUF} bytes");
        return Err(ENODEV);
    }
    if rc != 0 {
        return Err(rc);
    }
    config.truncate(len.min(CONFIG_BUF));
    let &[_, 0x02, _, _, _, config_value, ..] = config.as_slice() else {
        return Err(ENODEV);
    };
    let mut all = Vec::new();
    for camera in topology::cameras(&config) {
        for stream in &camera.streams {
            let formats = parse_streaming_descriptors(&stream.descriptors);
            if formats.is_ok_and(|formats| !formats.is_empty()) {
                let mut state = State::new(camera.control, stream.interface);
                state.one_setting = negotiate::one_setting(&config, stream.interface);
                all.push(state);
            }
        }
    }
    if all.is_empty() {
        printkln!("uvcvideo.ko: camera advertises no streaming formats");
        return Err(ENODEV);
    }
    let device = Arc::new(Device {
        token,
        config,
        state: SpinLock::new(Streams { config_urb: 0, all }),
    });
    {
        let mut devices = DEVICES.lock();
        // A re-probe of the same token (reattach) replaces the stale entry.
        devices.retain(|d| d.token != token);
        devices.push(device.clone());
    }
    let setup = setup_packet(
        0x00,
        STD_REQ_SET_CONFIGURATION,
        u16::from(config_value),
        0,
        0,
    );
    // The completion can run `kick` on another CPU before the submit returns.
    // It must not see a request id that is not stored yet: `kick` leaves a
    // locked state to the next pass of the poller.
    let submitted = {
        let mut state = device.state.lock();
        submit_control(token, setup, &[], CONTROL_TIMEOUT_MS).map(|urb| state.config_urb = urb)
    };
    let started = submitted.and_then(|()| {
        // SAFETY: `kick` is this module's poller callback; the token is
        // this probe's USB context.
        match unsafe { narf_usb_spawn_poller(token, kick as *const () as usize, token) } {
            0 => Ok(()),
            error => Err(error),
        }
    });
    if let Err(error) = started {
        DEVICES.lock().retain(|d| d.token != token);
        return Err(error);
    }
    Ok(())
}

extern "C" fn probe_c(token: u64, _reserved: u64) -> i32 {
    probe(token).map_or_else(|error| error, |()| 0)
}

pub(crate) fn register() -> i32 {
    // SAFETY: `NAME` is 'static; `probe_c` has the USB probe ABI. The
    // loader withdraws the match before unmapping this image.
    unsafe {
        narf_register_usb_driver(
            NAME.as_ptr(),
            NAME.len(),
            MATCH_INTERFACE,
            0,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOCONTROL,
            0,
            probe_c as *const () as usize,
        )
    }
}

pub(crate) fn exit() {
    let devices = DEVICES.lock().clone();
    for device in devices {
        for stream in &mut device.state.lock().all {
            device.fail(stream);
        }
    }
    DEVICES.lock().clear();
}
