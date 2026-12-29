// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Video Class (UVC) codec: the hardware-free half of the webcam driver.
//!
//! Descriptor parsing, control mapping, payload reassembly and pixel-format
//! helpers, with no kernel dependency. Two drivers link it: the built-in UVC
//! driver (through `narf-drivers-video`, which re-exports this crate as
//! `narf_drivers_video::uvc`) and the loadable `uvcvideo.ko`
//! (`narf-drivers-video-uvcvideo`), which runs against the module KABI and so
//! may not depend on any kernel crate.
//!
//! ## Module structure
//!
//! - [`descriptor`] — VC/VS class-specific descriptor parsing (VC_HEADER,
//!   INPUT/OUTPUT_TERMINAL, PROCESSING_UNIT, EXTENSION_UNIT, VS_FORMAT_*,
//!   VS_FRAME_*).
//! - [`commit`] — the VS PROBE/COMMIT payload (26-, 34- and 48-byte forms).
//! - [`control`] — UVC class request codes (GET_CUR/SET_CUR/…) and
//!   probe/commit payload encoding (26-, 34- and 48-byte variants).
//! - [`streaming`] — VS descriptor blob walker; produces `StreamFormat`
//!   lists used by the V4L2 surface.
//! - [`probe`] — USB class 0x0E detection; walks config descriptor to locate
//!   VC and VS interfaces and their class-specific descriptor blobs.
//! - [`topology`] — the cameras of a configuration, their chains of units and
//!   terminals, and what each of them streams.
//! - [`payload`] — UVC payload header decoder (BFH byte) and frame
//!   reassembler (FID/EOF state machine).
//! - [`decode`] — from the transfers of a stream to numbered frames, which both
//!   drivers deliver.
//! - [`clock`] — a frame's time by the camera's own clock.
//! - [`messages`] — what the parameter `trace` has the log told of.
//! - [`story`] — what it is told of a camera's descriptors.
//! - [`xfer`] — Isochronous transfer depth scheduler + bulk fallback.
//! - [`negotiate`] — format, frame and alternate-setting selection for
//!   STREAMON, shared by both drivers.
//! - [`quirks`] — what is known of single cameras.
//! - [`format`] — Pixel-format decoders (YUYV→RGBA, NV12→RGBA, MJPEG
//!   passthrough).
//!
//! ## References
//!
//! - USB Device Class Definition for Video Devices, Revision 1.5 (USB-IF,
//!   March 2012) — public specification.
//! - Linux GPL reference: `drivers/media/usb/uvc/` — consulted for
//!   algorithm structure after the 2026-05-20 GPL-2.0-or-later relicense.

//! ## Builds
//!
//! * `builtin` (default): the codec only. The built-in driver lives in
//!   `narf-drivers-usb` (`uvc`) and is registered by the USB attach
//!   cascade, so [`register`] does nothing here.
//! * `module`: `cargo narf build build-module --package
//!   narf-drivers-video-uvcvideo --no-default-features --features module`
//!   builds `uvcvideo.ko`, a working camera driver over the `narf_usb_*`
//!   datapath exports that publishes `/dev/video<N>` (see `module_probe`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_driver_macros::narf_driver;

pub mod clock;
pub mod commit;
pub mod control;
pub mod decode;
pub mod descriptor;
pub mod format;
pub mod messages;
pub mod negotiate;
pub mod payload;
pub mod probe;
pub mod quirks;
pub mod story;
pub mod streaming;
pub mod topology;
pub mod vendor;
pub mod xfer;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "uvcvideo",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB Video Class (UVC) webcam",
        target_domain: "input",
        required_caps: "BusDevice:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

/// The parameters of [`decode`], and four that the kernel reads, as the built-in
/// driver has them.
#[cfg(feature = "module")]
#[used]
#[link_section = ".narf_kparams"]
static KPARAMS: [u8; 110] = *b"clock=CLOCK_MONOTONIC\nhwtimestamps=0\nnodrop=1\n\
allow_privacy_override=N\nquirks=4294967295\ntimeout=5000\ntrace=0\n";

/// Built-in: the USB attach cascade binds cameras (`narf-drivers-usb`).
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    0
}

/// Module: register the Video Class interface match.
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

// Re-export the most commonly used types.
pub use descriptor::{
    DescError, ExtensionUnit, FormatFrameBased, FormatMjpeg, FormatStreamBased, FormatUncompressed,
    FrameFrameBased, FrameMjpeg, FrameUncompressed, InputTerminal, OutputTerminal, ProcessingUnit,
    SelectorUnit, VcHeader, VsInputHeader, CS_INTERFACE, GUID_FORMAT_NV12, GUID_FORMAT_YUY2,
    ITT_CAMERA, OTT_VENDOR_SPECIFIC, TT_STREAMING, USB_CLASS_VIDEO,
    USB_VIDEO_SUBCLASS_VIDEOCONTROL, USB_VIDEO_SUBCLASS_VIDEOSTREAMING, VC_EXTENSION_UNIT,
    VC_HEADER, VC_INPUT_TERMINAL, VC_OUTPUT_TERMINAL, VC_PROCESSING_UNIT, VC_SELECTOR_UNIT,
    VS_FORMAT_FRAME_BASED, VS_FORMAT_MJPEG, VS_FORMAT_STREAM_BASED, VS_FORMAT_UNCOMPRESSED,
    VS_FRAME_FRAME_BASED, VS_FRAME_MJPEG, VS_FRAME_UNCOMPRESSED, VS_INPUT_HEADER,
};

pub use control::{
    bm_request_type, route_control, supported_controls, w_index, w_value, ControlId, ControlRange,
    Field, BM_REQUEST_TYPE_CLASS_IN, BM_REQUEST_TYPE_CLASS_OUT, GET_CUR, GET_DEF, GET_INFO,
    GET_LEN, GET_MAX, GET_MIN, GET_RES, PU_BRIGHTNESS_CONTROL, PU_CONTRAST_CONTROL,
    PU_GAIN_CONTROL, PU_SATURATION_CONTROL, PU_WHITE_BALANCE_TEMPERATURE_CONTROL, SET_CUR,
    VS_COMMIT_CONTROL, VS_PROBE_CONTROL,
};

pub use streaming::{
    flatten_formats, parse_streaming_descriptors, FormatDescriptor, FrameLen, FrameMode, PixelFmt,
    RawFormat, StreamFormat, StreamingError,
};

pub use probe::{is_video_interface, probe_uvc, EndpointInfo, ProbeError, UvcProbeResult};

pub use clock::{Clock, Host};
pub use decode::{Decoder, DecoderConfig, Frame};

pub use payload::{
    FrameReassembler, PayloadError, PayloadHeader, PushResult, ReassemblyConfig, BFH_EOF, BFH_EOH,
    BFH_ERR, BFH_FID, BFH_PTS, BFH_SCR, BFH_STI, FRAMING_EOF, FRAMING_FID, MAX_FRAME_BYTES,
};

pub use xfer::{
    CompletedFrame, IsocScheduler, StreamHandle, StreamStats, TransferMode, ISOC_DEPTH,
    ISOC_PACKET_SIZE,
};

pub use format::{
    is_valid_mjpeg, nv12_frame_size, nv12_to_rgba, passthrough, yuyv_frame_size, yuyv_to_rgba,
    DecodedFrame,
};
