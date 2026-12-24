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
//! Per camera:
//!
//! 1. **probe** reads the configuration descriptor, finds the
//!    VideoControl / VideoStreaming pair (`crate::probe_uvc`), the formats
//!    (`crate::parse_streaming_descriptors`), the UVC version and clock
//!    from the VC header and every streaming alternate setting, then sends
//!    SET_CONFIGURATION.
//! 2. **register** publishes `/dev/video<N>` and waits for requests.
//! 3. **STREAMON** runs the same negotiation as the built-in driver and
//!    as Linux `uvc_video_start_streaming()`: PROBE SET_CUR with the
//!    format the application set, PROBE GET_CUR, COMMIT SET_CUR with the
//!    camera's answer as [`negotiate::fixup`] corrects it, then
//!    SET_INTERFACE to the least-bandwidth
//!    alternate setting whose packets fit `dwMaxPayloadTransferSize`
//!    (`uvc_init_video_isoc()`), or to the bulk alternate. Only then does
//!    it answer the request, so a refused format fails the ioctl.
//! 4. **streaming** keeps [`TD_DEPTH`] transfers posted on the streaming
//!    endpoint and feeds every completed payload, in submission order, to
//!    the shared [`FrameReassembler`]; each whole frame goes to the node.
//! 5. **STREAMOFF** cancels the posted transfers, drains them and selects
//!    alternate setting 0 before it answers.
//! 6. **controls**: the kernel builds the node's V4L2 control list itself,
//!    as it does the format table, and sends each Processing Unit / Camera
//!    Terminal class request it needs through the node's control relay
//!    (`narf_usb_video_ctrl_request`). This module only carries a request
//!    to its VideoControl interface and answers with the result
//!    (`narf_usb_video_ctrl_done`), between its own EP0 requests, so
//!    brightness and the other controls work while streaming as they do
//!    built in.
//!
//! Everything runs from completion callbacks and a 1 ms poller in the
//! module's own domain; nothing blocks.
//!
//! STREAMON requests the frame interval the application chose with
//! `VIDIOC_S_PARM` (`narf_usb_video_interval`), snapped to what the frame
//! supports.
//!
//! Not forwarded yet (built-in only too): still images and the
//! VideoControl status endpoint.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_module_rt::printkln;
use narf_module_rt::sync::SpinLock;

use crate::commit::VsProbeCommit;
use crate::descriptor::VcHeader;
use crate::negotiate::{self, StreamingAlt};
use crate::payload::{FrameReassembler, PushResult, ReassemblyConfig};
use crate::probe::probe_uvc;
use crate::streaming::{parse_streaming_descriptors, PixelFmt, StreamFormat};

const NAME: &[u8] = b"uvcvideo-module";

/// `usb_device_id` match flags: interface class and subclass, Linux
/// `uvc_ids`' `USB_INTERFACE_INFO(USB_CLASS_VIDEO, 1, 0)` row.
const MATCH_INTERFACE: u16 = (1 << 1) | (1 << 2);
const CLASS_VIDEO: u8 = 0x0E;
const SUBCLASS_VIDEOCONTROL: u8 = 0x01;

/// Standard and UVC class requests.
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
const UVC_SET_CUR: u8 = 0x01;
const UVC_GET_CUR: u8 = 0x81;
const VS_PROBE_CONTROL: u8 = 0x01;
const VS_COMMIT_CONTROL: u8 = 0x02;
const RT_CLASS_INTERFACE_OUT: u8 = 0x21;
const RT_CLASS_INTERFACE_IN: u8 = 0xA1;

/// `narf_usb_video_request` operations.
const VIDEO_OP_START: u32 = 1;
const VIDEO_OP_STOP: u32 = 2;

/// Largest control payload the relay carries (UVC standard controls are at
/// most 4 bytes; GET_LEN answers 2).
const CTRL_MAX: usize = 8;

/// Largest configuration descriptor the datapath hands out
/// (`narf_bus::module_usb::MAX_CONFIG_DESCRIPTOR`).
const CONFIG_BUF: usize = 4096;
/// Largest single transfer the datapath accepts (`MAX_TRANSFER`).
const MAX_TRANSFER: usize = 4096;
/// Largest frame the video node takes (`narf_bus::module_usb::MAX_VIDEO_FRAME`).
const MAX_VIDEO_FRAME: u32 = 32 << 20;
/// Streaming transfers kept posted: the xHCI isochronous pipeline depth.
const TD_DEPTH: usize = 4;
/// Consecutive failed streaming transfers before the stream is torn down.
const MAX_STREAM_ERRORS: u32 = 32;

const EAGAIN: i32 = -11;
const ENOMEM: i32 = -12;
const EIO: i32 = -5;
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
    fn narf_usb_control(
        dev: u64,
        setup: *const u8,
        data: *const u8,
        len: usize,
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
    fn narf_usb_video_frame(dev: u64, node: u32, data: *const u8, len: usize) -> i32;
    fn narf_usb_video_interval(dev: u64, node: u32, out: *mut u32) -> i32;
    fn narf_usb_video_ctrl_request(dev: u64, node: u32, out: *mut u32) -> i32;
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

/// Submit one EP0 request; `data` is the OUT data stage, `in_len` the IN
/// length (0 for an OUT request).
fn submit_control(token: u64, setup: [u8; 8], data: &[u8], in_len: usize) -> Result<u64, i32> {
    let mut urb = 0u64;
    let (ptr, len) = if data.is_empty() {
        (core::ptr::null(), in_len)
    } else {
        (data.as_ptr(), data.len())
    };
    // SAFETY: `setup` names 8 bytes and `ptr` `len` readable bytes for an
    // OUT stage (null for IN), both copied before return; `kick` is this
    // module's callback; `urb` is a live local.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            ptr,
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

// ── Device state ────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// SET_CONFIGURATION in flight.
    SetConfig,
    /// `/dev/video<N>` published; waiting for STREAMON.
    Idle,
    /// PROBE SET_CUR in flight.
    ProbeSet,
    /// PROBE GET_CUR in flight.
    ProbeGet,
    /// COMMIT SET_CUR in flight.
    Commit,
    /// SET_INTERFACE to the streaming alternate in flight.
    SetAlt,
    /// Transfers posted, frames flowing.
    Streaming,
    /// Streaming transfers cancelled; collecting them.
    Drain,
    /// SET_INTERFACE alternate 0 in flight.
    Park,
    /// Gave up (refused configuration, detach, unload).
    Failed,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    vc_iface: u8,
    vs_iface: u8,
    bcd_uvc: u16,
    clock_frequency: u32,
    formats: Vec<StreamFormat>,
    alts: Vec<StreamingAlt>,
    node: Option<u32>,
    /// The EP0 / SET_INTERFACE request in flight.
    setup_urb: u64,
    /// The node request being acted on, and the answer to give it once
    /// the stream is parked again (teardown after a failed start or a
    /// STREAMOFF).
    seq: u32,
    answer: Option<i32>,
    accepted: Option<VsProbeCommit>,
    alt: Option<StreamingAlt>,
    td_len: usize,
    /// Where a finished streaming transfer is copied, `td_len` bytes while a
    /// stream runs.
    packet: Vec<u8>,
    /// Streaming transfers, oldest first: payloads are fed in submission
    /// order.
    tds: VecDeque<u64>,
    reassembler: FrameReassembler,
    stream_errors: u32,
    /// The relayed control request in flight (0 when none), its sequence
    /// number, and its IN length (0 for SET_CUR).
    ctrl_urb: u64,
    ctrl_seq: u32,
    ctrl_in: usize,
}

#[derive(Debug)]
struct Device {
    token: u64,
    state: SpinLock<State>,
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
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        match state.phase {
            Phase::SetConfig => self.set_config_done(&mut state),
            Phase::Idle => self.idle(&mut state),
            Phase::ProbeSet => self.probe_set_done(&mut state),
            Phase::ProbeGet => self.probe_get_done(&mut state),
            Phase::Commit => self.commit_done(&mut state),
            Phase::SetAlt => self.set_alt_done(&mut state),
            Phase::Streaming => self.stream(&mut state),
            Phase::Drain => self.drain(&mut state),
            Phase::Park => self.park_done(&mut state),
            Phase::Failed => {}
        }
        if !matches!(state.phase, Phase::SetConfig | Phase::Failed) {
            self.control(&mut state);
        }
    }

    /// Carry the node's control requests: finish the one in flight, or
    /// take up a new one while no other EP0 request of ours is pending.
    fn control(&self, state: &mut State) {
        let Some(node) = state.node else {
            return;
        };
        if state.ctrl_urb != 0 {
            let mut buf = [0u8; CTRL_MAX];
            let in_len = state.ctrl_in;
            let Some(result) = collect(self.token, state.ctrl_urb, &mut buf[..in_len]) else {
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
        if state.setup_urb != 0 || !matches!(state.phase, Phase::Idle | Phase::Streaming) {
            return;
        }
        let mut words = [0u32; 6];
        // SAFETY: `words` is six writable, aligned `u32`s.
        let rc = unsafe { narf_usb_video_ctrl_request(self.token, node, words.as_mut_ptr()) };
        let [seq, request, selector, unit, len, data] = words;
        if rc != 0 || seq == state.ctrl_seq {
            return;
        }
        state.ctrl_seq = seq;
        let len = len as usize;
        // Only Processing Unit / Camera Terminal class requests on this
        // camera's VideoControl interface: SET_CUR or a GET_*.
        let valid = (request == u32::from(UVC_SET_CUR) || (0x81..=0x87).contains(&request))
            && (1..=255).contains(&unit)
            && (1..=255).contains(&selector)
            && (1..=CTRL_MAX).contains(&len)
            && (request != u32::from(UVC_SET_CUR) || len <= 4);
        if !valid {
            // SAFETY: no data; a stale `seq` is refused harmlessly.
            let _ = unsafe {
                narf_usb_video_ctrl_done(self.token, node, seq, EINVAL, core::ptr::null(), 0)
            };
            return;
        }
        let out = request == u32::from(UVC_SET_CUR);
        let setup = setup_packet(
            if out {
                RT_CLASS_INTERFACE_OUT
            } else {
                RT_CLASS_INTERFACE_IN
            },
            request as u8,
            (selector as u16) << 8,
            ((unit as u16) << 8) | u16::from(state.vc_iface),
            len as u16,
        );
        let bytes = data.to_le_bytes();
        let submitted = if out {
            submit_control(self.token, setup, &bytes[..len], 0)
        } else {
            submit_control(self.token, setup, &[], len)
        };
        match submitted {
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

    fn set_config_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Ok(_)) => {
                state.setup_urb = 0;
                let mut node = 0u32;
                // SAFETY: `kick` is this module's callback; `node` is a
                // live local. The kernel builds the node's formats from
                // the probed descriptors.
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
                printkln!(
                    "uvcvideo.ko: UVC {}.{:02x} camera bound /dev/video{node}",
                    state.bcd_uvc >> 8,
                    state.bcd_uvc & 0xff
                );
            }
            Some(Err(error)) => {
                printkln!("uvcvideo.ko: SET_CONFIGURATION failed ({error})");
                state.phase = Phase::Failed;
            }
        }
    }

    /// The node's waiting request, `[seq, op, fourcc, width, height]`,
    /// when it is one this module has not taken up yet. A retired context
    /// (the camera was unplugged) fails the device, so the poller stops.
    fn new_request(&self, state: &mut State) -> Option<[u32; 5]> {
        let node = state.node?;
        let mut words = [0u32; 5];
        // SAFETY: `words` is five writable, aligned `u32`s.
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
        // A relayed control request owns EP0 until it completes.
        if state.ctrl_urb != 0 {
            return;
        }
        let Some([seq, op, fourcc, width, height]) = self.new_request(state) else {
            return;
        };
        state.seq = seq;
        match op {
            VIDEO_OP_START => self.start(state, fourcc, width, height),
            // Already stopped.
            VIDEO_OP_STOP => self.answer(state, seq, 0),
            _ => self.answer(state, seq, EINVAL),
        }
    }

    /// STREAMON: PROBE SET_CUR with the committed format.
    fn start(&self, state: &mut State, fourcc: u32, width: u32, height: u32) {
        // The frame interval VIDIOC_S_PARM chose (30 fps by default); 0,
        // or a refused read, streams at the frame's default interval.
        let mut interval = 0u32;
        if let Some(node) = state.node {
            // SAFETY: `interval` is a live local.
            if unsafe { narf_usb_video_interval(self.token, node, &mut interval) } != 0 {
                interval = 0;
            }
        }
        let Some(selection) =
            negotiate::select_format(&state.formats, fourcc, width, height, interval)
        else {
            self.answer(state, state.seq, EINVAL);
            return;
        };
        let v15 = state.bcd_uvc >= 0x0110;
        let desired = VsProbeCommit {
            hint: 1,
            format_index: selection.format_index,
            frame_index: selection.frame_index,
            frame_interval: selection.frame_interval,
            clock_frequency: if v15 { state.clock_frequency } else { 0 },
            framing_info: 0,
            preferred_version: if v15 { 0x10 } else { 0 },
            min_version: if v15 { 0x10 } else { 0 },
            max_version: if v15 { 0x10 } else { 0 },
            ..Default::default()
        };
        let bytes = desired.encode_for(state.bcd_uvc);
        let setup = setup_packet(
            RT_CLASS_INTERFACE_OUT,
            UVC_SET_CUR,
            u16::from(VS_PROBE_CONTROL) << 8,
            u16::from(state.vs_iface),
            bytes.len() as u16,
        );
        match submit_control(self.token, setup, &bytes, 0) {
            Ok(urb) => {
                state.setup_urb = urb;
                state.phase = Phase::ProbeSet;
            }
            Err(error) => self.answer(state, state.seq, error),
        }
    }

    /// End a start that failed before any alternate setting was selected.
    fn start_failed(&self, state: &mut State, what: &str, error: i32) {
        printkln!("uvcvideo.ko: {what} failed ({error})");
        state.setup_urb = 0;
        state.phase = Phase::Idle;
        let status = if error == ENODEV { ENODEV } else { EIO };
        self.answer(state, state.seq, status);
    }

    fn probe_set_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Err(error)) => self.start_failed(state, "PROBE SET_CUR", error),
            Some(Ok(_)) => {
                let len = VsProbeCommit::len_for(state.bcd_uvc);
                let setup = setup_packet(
                    RT_CLASS_INTERFACE_IN,
                    UVC_GET_CUR,
                    u16::from(VS_PROBE_CONTROL) << 8,
                    u16::from(state.vs_iface),
                    len as u16,
                );
                match submit_control(self.token, setup, &[], len) {
                    Ok(urb) => {
                        state.setup_urb = urb;
                        state.phase = Phase::ProbeGet;
                    }
                    Err(error) => self.start_failed(state, "PROBE GET_CUR", error),
                }
            }
        }
    }

    fn probe_get_done(&self, state: &mut State) {
        let mut buf = [0u8; VsProbeCommit::LEN_V15];
        match collect(self.token, state.setup_urb, &mut buf) {
            None => {}
            Some(Err(error)) => self.start_failed(state, "PROBE GET_CUR", error),
            Some(Ok(n)) => {
                let Some(accepted) = self.validate(state, buf.get(..n).unwrap_or(&[])) else {
                    self.start_failed(state, "PROBE negotiation", EINVAL);
                    return;
                };
                let bytes = accepted.encode_for(state.bcd_uvc);
                let setup = setup_packet(
                    RT_CLASS_INTERFACE_OUT,
                    UVC_SET_CUR,
                    u16::from(VS_COMMIT_CONTROL) << 8,
                    u16::from(state.vs_iface),
                    bytes.len() as u16,
                );
                match submit_control(self.token, setup, &bytes, 0) {
                    Ok(urb) => {
                        state.accepted = Some(accepted);
                        state.setup_urb = urb;
                        state.phase = Phase::Commit;
                    }
                    Err(error) => self.start_failed(state, "COMMIT SET_CUR", error),
                }
            }
        }
    }

    /// The camera's PROBE answer, checked exactly as the built-in binder
    /// checks it (`negotiate_and_activate_video_stream_with`), then corrected.
    fn validate(&self, state: &State, bytes: &[u8]) -> Option<VsProbeCommit> {
        if bytes.len() < VsProbeCommit::len_for(state.bcd_uvc) {
            return None;
        }
        let mut accepted = VsProbeCommit::decode(bytes).ok()?;
        if bytes.len() >= VsProbeCommit::LEN_V15 {
            if !accepted.accepted_versions_valid() {
                return None;
            }
            let stream_based = state.formats.iter().any(|f| {
                f.format_index == accepted.format_index && f.pixel_fmt == PixelFmt::StreamBased
            });
            if stream_based && !accepted.accepted_framing_valid() {
                return None;
            }
        }
        negotiate::fixup(&mut accepted, &state.formats, &state.alts, state.bcd_uvc);
        Some(accepted)
    }

    fn commit_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Err(error)) => self.start_failed(state, "COMMIT SET_CUR", error),
            Some(Ok(_)) => {
                let required = state.accepted.map_or(0, |a| a.max_payload_transfer_size);
                let Some(alt) = negotiate::select_alt(&state.alts, required) else {
                    printkln!("uvcvideo.ko: no alternate setting carries {required}-byte payloads");
                    self.start_failed(state, "bandwidth selection", EIO);
                    return;
                };
                match set_interface(self.token, state.vs_iface, alt.alt) {
                    Ok(urb) => {
                        state.alt = Some(alt);
                        state.setup_urb = urb;
                        state.phase = Phase::SetAlt;
                    }
                    Err(error) => self.start_failed(state, "SET_INTERFACE", error),
                }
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
                self.teardown(state, EIO);
            }
            Some(Ok(_)) => {
                state.setup_urb = 0;
                let (Some(alt), Some(accepted)) = (state.alt, state.accepted) else {
                    self.teardown(state, EIO);
                    return;
                };
                // An isochronous request carries one service interval
                // (one payload); a bulk request one payload transfer.
                let wanted = if alt.isoch {
                    alt.payload
                } else {
                    accepted.max_payload_transfer_size
                };
                state.td_len = (wanted as usize).clamp(1, MAX_TRANSFER);
                let stream_based = state.formats.iter().any(|f| {
                    f.format_index == accepted.format_index && f.pixel_fmt == PixelFmt::StreamBased
                });
                // The kernel takes no larger frame. A compressed format's bound
                // is a worst case that its frames stay below, so it is capped;
                // an uncompressed frame above the limit can't be streamed.
                let size = accepted.max_video_frame_size;
                let raw = state.formats.iter().any(|f| {
                    f.format_index == accepted.format_index
                        && f.pixel_fmt.bits_per_pixel().is_some()
                });
                let frame_bound = match size {
                    0 => MAX_VIDEO_FRAME,
                    _ => size.min(MAX_VIDEO_FRAME),
                };
                state.reassembler = FrameReassembler::with_config(ReassemblyConfig {
                    max_frame_size: frame_bound,
                    stream_based,
                    framing_info: accepted.framing_info,
                });
                if raw && size > MAX_VIDEO_FRAME {
                    printkln!("uvcvideo.ko: {size}-byte frames are over the limit");
                    self.teardown(state, EINVAL);
                    return;
                }
                // Every uncompressed frame has the full size, so take its
                // memory now. A compressed one's buffer grows as frames need.
                state.packet = Vec::new();
                if state.packet.try_reserve_exact(state.td_len).is_err()
                    || (raw && size != 0 && state.reassembler.reserve_frame().is_err())
                {
                    printkln!("uvcvideo.ko: no memory to stream {size}-byte frames");
                    self.teardown(state, ENOMEM);
                    return;
                }
                state.packet.resize(state.td_len, 0);
                state.stream_errors = 0;
                if let Err(error) = self.refill(state) {
                    printkln!("uvcvideo.ko: streaming transfer refused ({error})");
                    self.teardown(state, EIO);
                    return;
                }
                state.phase = Phase::Streaming;
                self.answer(state, state.seq, 0);
            }
        }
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
        while let Some(&urb) = state.tds.front() {
            let Some(result) = collect(self.token, urb, &mut state.packet) else {
                break;
            };
            state.tds.pop_front();
            match result {
                Ok(n) if n != 0 => {
                    state.stream_errors = 0;
                    let payload = state.packet.get(..n).unwrap_or(&[]);
                    if state.reassembler.push(payload) == PushResult::FrameComplete {
                        // The buffer stays for the next frame, as Linux's vb2
                        // buffers stay until STREAMOFF.
                        self.deliver(state, &state.reassembler.buffer);
                        state.reassembler.buffer.clear();
                    }
                }
                // An empty service interval: the camera had nothing to send.
                Ok(_) => {}
                Err(ENODEV) => {
                    state.phase = Phase::Failed;
                    return;
                }
                Err(_) => state.stream_errors += 1,
            }
        }
        if state.stream_errors >= MAX_STREAM_ERRORS {
            printkln!("uvcvideo.ko: streaming endpoint keeps failing; stopping");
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
                state.phase = Phase::Failed;
            }
        }
    }

    fn deliver(&self, state: &State, frame: &[u8]) {
        let Some(node) = state.node else {
            return;
        };
        if frame.is_empty() {
            return;
        }
        // SAFETY: `frame` is a live, readable slice; the kernel copies it.
        let _ = unsafe { narf_usb_video_frame(self.token, node, frame.as_ptr(), frame.len()) };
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
                    state.phase = Phase::Failed;
                    return;
                }
                Some(_) => {
                    state.tds.pop_front();
                }
            }
        }
        // A relayed control request still holds EP0; SET_INTERFACE waits
        // for it rather than fail against the busy default pipe.
        if state.ctrl_urb != 0 {
            return;
        }
        match set_interface(self.token, state.vs_iface, 0) {
            Ok(urb) => {
                state.setup_urb = urb;
                state.phase = Phase::Park;
            }
            Err(error) => {
                printkln!("uvcvideo.ko: SET_INTERFACE 0 refused ({error})");
                self.parked(state);
            }
        }
    }

    fn park_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(result) => {
                if let Err(error) = result {
                    printkln!("uvcvideo.ko: SET_INTERFACE 0 failed ({error})");
                }
                self.parked(state);
            }
        }
    }

    fn parked(&self, state: &mut State) {
        state.setup_urb = 0;
        state.alt = None;
        state.accepted = None;
        state.reassembler = FrameReassembler::new();
        state.packet = Vec::new();
        state.phase = Phase::Idle;
        let status = state.answer.take().unwrap_or(0);
        self.answer(state, state.seq, status);
    }

    /// Stop for good: cancel the streaming transfers. The kernel withdraws
    /// the node when it retires the USB context.
    fn fail(&self, state: &mut State) {
        for &urb in &state.tds {
            // SAFETY: this module's own pending request on `token`.
            let _ = unsafe { narf_usb_cancel(self.token, urb) };
        }
        state.tds.clear();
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
    let failed = device
        .state
        .try_lock()
        .is_some_and(|s| s.phase == Phase::Failed);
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
    let found = probe_uvc(&config).map_err(|_| ENODEV)?;
    let formats = parse_streaming_descriptors(&found.vs_cs_blob).map_err(|_| ENODEV)?;
    if formats.is_empty() {
        printkln!("uvcvideo.ko: camera advertises no streaming formats");
        return Err(ENODEV);
    }
    let (bcd_uvc, clock_frequency) = VcHeader::parse(&found.vc_cs_blob)
        .map(|h| (h.bcd_uvc, h.clock_frequency))
        .unwrap_or((0x0100, 0));
    let alts = negotiate::streaming_alts(&config, found.vs_interface);
    let device = Arc::new(Device {
        token,
        state: SpinLock::new(State {
            phase: Phase::SetConfig,
            vc_iface: found.vc_interface,
            vs_iface: found.vs_interface,
            bcd_uvc,
            clock_frequency,
            formats,
            alts,
            node: None,
            setup_urb: 0,
            seq: 0,
            answer: None,
            accepted: None,
            alt: None,
            td_len: 0,
            packet: Vec::new(),
            tds: VecDeque::new(),
            reassembler: FrameReassembler::new(),
            stream_errors: 0,
            ctrl_urb: 0,
            ctrl_seq: 0,
            ctrl_in: 0,
        }),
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
    let started = submit_control(token, setup, &[], 0).and_then(|urb| {
        device.state.lock().setup_urb = urb;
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
        device.fail(&mut device.state.lock());
    }
    DEVICES.lock().clear();
}
