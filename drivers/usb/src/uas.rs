// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Attached SCSI (UAS / UASP) — detection, streams
//! negotiation, and the Information Unit codecs (#833).
//!
//! This module identifies UAS interfaces in a Configuration
//! Descriptor blob, negotiates the bulk-stream count the host
//! controller and the device can both support, and encodes/decodes
//! the Command / Sense / Response / Task Management IUs (the tag
//! is the stream ID). The live queued transport that moves SCSI
//! commands over the four pipes is
//! [`crate::uas_transport`]; the attach cascade binds UAS first
//! and falls back to the BOT alternate setting when negotiation
//! or the UAS bind fails, so a UAS device keeps working either
//! way — with queueing when streams negotiate.
//!
//! ## References
//!
//! - "Universal Serial Bus Mass Storage Class — USB Attached SCSI
//!   Protocol (UASP)", USB-IF rev 1.0, and T10 "USB Attached SCSI"
//!   (INCITS 471 / ISO/IEC 14776-251): the interface triple
//!   (class 0x08, subclass 0x06, protocol 0x62), the four pipes, and
//!   the Pipe Usage descriptor that names them.
//! - Linux `drivers/usb/storage/uas.c` + `uas-detect.h` (upstream):
//!   `uas_is_interface` (the triple above), `uas_find_uas_alt_setting`
//!   (first UAS alternate setting of the interface wins),
//!   `uas_find_endpoints` (pipes are assigned by Pipe Usage
//!   descriptors, `pipe_id` 1..=4, never by endpoint number or
//!   descriptor order), `uas_configure_endpoints` (streams are
//!   allocated on the status + data-IN + data-OUT pipes only —
//!   `usb_alloc_streams(intf, eps + 1, 3, ...)` — the command pipe
//!   never carries a stream ID; the UAS tag *is* the stream ID,
//!   1-based, stream 0 reserved), and `MAX_CMNDS` (256) as the
//!   stream count UAS asks for. On a SuperSpeed device whose host
//!   controller cannot do streams, Linux declines UAS outright
//!   (`uas_use_uas_driver` returns 0 when `!hcd->can_do_streams`);
//!   [`prefer_uas`] mirrors that gate.
//! - USB 3.0 §4.4.6.4, §8.12.1.4 (bulk streams) and §9.6.7
//!   (SuperSpeed Endpoint Companion descriptor): `bmAttributes`
//!   bits 4:0 carry the stream count as a power of two
//!   (`usb_ss_max_streams`: 0 if the field is 0, else `1 << field`).
//!   Linux `Documentation/driver-api/usb/bulk-streams.rst`: stream
//!   ID 0 is reserved, usable IDs are 1..=N, and fewer than two
//!   streams must not be requested.
//! - xHCI 1.2 §5.3.6 Table 5-13 (HCCPARAMS1 `MaxPSASize`: the
//!   Primary Stream Array holds `2^(MaxPSASize+1)` entries; 0 means
//!   streams are not supported) and §6.2.3 Table 6-8 (Endpoint
//!   Context `MaxPStreams`, bits 14:10: 0 means no streams and the TR
//!   Dequeue Pointer references a Transfer Ring; 1..=15 means the
//!   Primary Stream Array holds `2^(MaxPStreams+1)` entries and the
//!   TR Dequeue Pointer must reference a Primary Stream Context
//!   Array).
//!
//! ## Deliberate deviations from Linux
//!
//! - Two endpoints claiming the same pipe ID, a pipe whose endpoint
//!   direction contradicts the UAS pipe table, or a non-bulk endpoint
//!   inside a UAS alternate setting are all rejected here
//!   ([`UasError::DuplicatePipe`], [`UasError::PipeDirectionMismatch`],
//!   [`UasError::NonBulkEndpoint`]). Linux's `uas_find_endpoints`
//!   last-wins a duplicate pipe ID, never checks direction, and never
//!   checks transfer type, so a lying device could make it build a
//!   nonsense pipe that only fails later, on the wire. Failing at
//!   detection is cheaper and the device falls back to BOT.
//! - [`find_uas_endpoints`] requires exactly the four pipes to be
//!   bound; it does not require the interface's `bNumEndpoints` to
//!   be 4, so an extra endpoint in the alternate setting is ignored
//!   rather than fatal. The four pipes are what the transport needs.

use crate::xhci::{cap, EndpointConfig, EndpointKind, SsCompanion};

/// Interface class for USB Mass Storage (USB 2.0 §9.6.5;
/// Linux `USB_CLASS_MASS_STORAGE`).
pub const UAS_INTERFACE_CLASS: u8 = 0x08;
/// Interface subclass: SCSI transparent command set
/// (Linux `USB_SC_SCSI`).
pub const UAS_INTERFACE_SUBCLASS: u8 = 0x06;
/// Interface protocol: USB Attached SCSI (Linux `USB_PR_UAS`;
/// `lsusb` shows this as `bInterfaceProtocol 98`).
pub const UAS_INTERFACE_PROTOCOL: u8 = 0x62;

/// Pipe Usage descriptor type (Linux `USB_DT_PIPE_USAGE`,
/// "From the T10 UAS specification", `include/uapi/linux/usb/ch9.h`).
pub const USB_DT_PIPE_USAGE: u8 = 0x24;
/// SuperSpeed Endpoint Companion descriptor type (Linux
/// `USB_DT_SS_ENDPOINT_COMP`, `include/uapi/linux/usb/ch9.h`).
pub const USB_DT_SS_ENDPOINT_COMP: u8 = 0x30;

/// Pipe IDs (UASP pipe table; Linux `uas_configure_endpoints`
/// assigns `eps[0]`..`eps[3]` to these in order).
pub const UAS_PIPE_COMMAND: u8 = 1;
pub const UAS_PIPE_STATUS: u8 = 2;
pub const UAS_PIPE_DATA_IN: u8 = 3;
pub const UAS_PIPE_DATA_OUT: u8 = 4;

/// Stream count UAS asks the host controller for (Linux `MAX_CMNDS`:
/// 256 tags; `can_queue` is the negotiated depth minus the two
/// reserved tags).
pub const UAS_REQUESTED_STREAMS: u32 = 256;

/// True iff `(class, subclass, protocol)` is the UAS triple.
/// Mirrors Linux `uas_is_interface` in `uas-detect.h`.
pub const fn is_uas_interface(class: u8, subclass: u8, protocol: u8) -> bool {
    class == UAS_INTERFACE_CLASS
        && subclass == UAS_INTERFACE_SUBCLASS
        && protocol == UAS_INTERFACE_PROTOCOL
}

/// Detection failure. Every variant degrades to the same outcome the
/// tree already has: the device binds BOT (or is left unbound) — a
/// UAS detection failure must never take storage offline.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UasError {
    /// No `(0x08, 0x06, 0x62)` interface anywhere in the blob.
    NoUasInterface,
    /// A UAS alternate setting was found but not all four pipes
    /// (command / status / data-in / data-out) could be bound from
    /// its Pipe Usage descriptors.
    EndpointsMissing,
    /// An endpoint inside a UAS alternate setting is not bulk.
    NonBulkEndpoint,
    /// A pipe's endpoint direction contradicts the UAS pipe table
    /// (command and data-out must be OUT; status and data-in IN).
    PipeDirectionMismatch,
    /// Two endpoints claim the same pipe ID.
    DuplicatePipe,
    /// A SuperSpeed companion or Pipe Usage descriptor is too short
    /// to read the field it exists to carry.
    MalformedDescriptor,
}

/// A complete UAS alternate setting: the four bulk pipes, identified
/// by their Pipe Usage IDs (never by endpoint number or descriptor
/// order — Linux `uas_find_endpoints`), plus each pipe's stream
/// capacity from its SuperSpeed Endpoint Companion descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UasEndpointSet {
    /// `bInterfaceNumber` of the matched interface.
    pub interface: u8,
    /// `bAlternateSetting` of the matched setting. This is the value
    /// a bind must pass to SET_INTERFACE (USB 2.0 §9.4.10) — the
    /// BOT path never selects an alternate setting explicitly, so a
    /// UAS bind must not inherit its default.
    pub alt_setting: u8,
    /// Pipe 1: bulk OUT, carries Command IUs.
    pub command_out: EndpointConfig,
    /// Pipe 2: bulk IN, carries Sense / Response / Status IUs.
    pub status_in: EndpointConfig,
    /// Pipe 3: bulk IN, carries read data.
    pub data_in: EndpointConfig,
    /// Pipe 4: bulk OUT, carries write data.
    pub data_out: EndpointConfig,
    /// Maximum streams per pipe, pipe order
    /// `[command, status, data-in, data-out]`: `2^bmAttributes`
    /// from each endpoint's SuperSpeed companion (`usb_ss_max_streams`),
    /// 0 when the endpoint has no companion or reports no streams.
    /// The command pipe's entry is recorded but never negotiated:
    /// Linux allocates streams on the other three pipes only.
    pub max_streams: [u32; 4],
}

/// Device-side stream capacity from one SuperSpeed companion
/// `bmAttributes` byte. Mirrors Linux `usb_ss_max_streams`
/// (`include/uapi/linux/usb/ch9.h`): the low five bits are the
/// exponent; 0 means the endpoint does not support streams.
pub const fn device_max_streams(bm_attributes: u8) -> u32 {
    let field = bm_attributes & 0x1f;
    if field == 0 {
        0
    } else {
        1u32 << field
    }
}

/// Negotiated stream-array size: the most the host controller, the
/// device, and the request can all agree on, rounded down to a power
/// of two. The count is the Primary Stream Array size (Linux
/// `num_streams`): it includes reserved stream ID 0, so usable tags
/// are `1..count` and a count of 2 would queue exactly one command
/// — no queueing at all. Returns `None` below 4 (three usable
/// tags: at least two commands plus the task-management tag).
pub fn negotiate_stream_count(hc_max: u32, dev_max: u32, requested: u32) -> Option<u32> {
    let min = hc_max.min(dev_max).min(requested);
    if min < 4 {
        return None;
    }
    // Largest power of two <= min.
    Some(1u32 << (u32::BITS - 1 - min.leading_zeros()))
}

/// Endpoint Context `MaxPStreams` value for a negotiated stream count
/// (xHCI 1.2 §6.2.3 Table 6-8: the Primary Stream Array holds
/// `2^(MaxPStreams+1)` entries, so `MaxPStreams = log2(count) - 1`).
/// `None` unless `count` is a power of two in `4..=65536`
/// (`MaxPStreams` 0 means *no streams*, so a 2-entry array cannot
/// be encoded; valid values are 1..=15). The caller must pass a
/// count already clamped to the host controller's `MaxPSASize`, so
/// the result never exceeds what the HC advertises.
pub const fn max_pstreams_encode(stream_count: u32) -> Option<u8> {
    if !stream_count.is_power_of_two() || stream_count < 4 {
        return None;
    }
    let exponent = stream_count.trailing_zeros();
    if exponent > 16 {
        return None;
    }
    Some((exponent - 1) as u8)
}

/// The negotiated stream configuration for a [`UasEndpointSet`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UasStreams {
    /// Primary Stream Array size, including reserved stream 0:
    /// usable stream IDs (UAS tags) are `1..count`.
    pub count: u32,
    /// Endpoint Context `MaxPStreams` value for `count`.
    pub max_pstreams: u8,
}

impl UasStreams {
    /// Usable tags: `count - 1` (stream 0 is reserved).
    pub const fn usable_tags(&self) -> u32 {
        self.count - 1
    }
}

/// Negotiate streams for a detected UAS setting against the host
/// controller's `MaxPSASize` (HCCPARAMS1, already decoded by
/// [`cap::HccParams1::decode`]). The device side is the minimum over
/// the three streamed pipes — status, data-in, data-out — because
/// Linux allocates one stream array shared by exactly those three
/// (`usb_alloc_streams(intf, eps + 1, 3, ...)`); the command pipe
/// takes no streams, so its companion capacity is ignored here.
/// Returns `None` when no usable stream count survives, in which case
/// the caller must not prefer UAS on a SuperSpeed link (Linux
/// `uas_use_uas_driver`: no streams ⇒ no UAS).
pub fn negotiate_streams(
    max_psa_size: u8,
    set: &UasEndpointSet,
    requested: u32,
) -> Option<UasStreams> {
    let hc_max = cap::hc_max_streams(max_psa_size);
    // Pipes [command, status, data-in, data-out]: stream the last three.
    let dev_max = set.max_streams[1]
        .min(set.max_streams[2])
        .min(set.max_streams[3]);
    let count = negotiate_stream_count(hc_max, dev_max, requested)?;
    let max_pstreams = max_pstreams_encode(count)?;
    Some(UasStreams {
        count,
        max_pstreams,
    })
}

/// Binding preference: `Some((set, streams))` when the configuration
/// blob carries a complete UAS alternate setting *and* the host
/// controller and the device can negotiate a usable stream array
/// for it, `None` otherwise. `None` means "stay on BOT", never
/// "fail the bind": the MSC attach tries UAS first and falls back
/// to the BOT alternate setting on any UAS bind failure.
/// `requested` is the stream-array size to ask for; the attach
/// path caps it at 32 entries (31 tags) to bound the per-stream
/// ring/DMA allocation.
pub fn prefer_uas(
    cfg: &[u8],
    max_psa_size: u8,
    requested: u32,
) -> Option<(UasEndpointSet, UasStreams)> {
    let set = find_uas_endpoints(cfg).ok()?;
    let streams = negotiate_streams(max_psa_size, &set, requested)?;
    Some((set, streams))
}

/// Walk a Configuration Descriptor (§9.6.3) blob looking for the
/// first interface whose `bInterfaceClass:SubClass:Protocol` is the
/// UAS triple, plus its four bulk pipes. Pipe roles come only from
/// the Pipe Usage descriptors that follow each endpoint descriptor
/// (Linux `uas_find_endpoints`); endpoint numbers and descriptor
/// order are never consulted. The first UAS alternate setting wins
/// (Linux `uas_find_uas_alt_setting`); if its pipes are incomplete
/// the search fails rather than falling through to a later setting.
///
/// `cfg` is the descriptor blob fetched via
/// `Xhci::get_config_descriptor`, the same blob
/// [`crate::msc::find_bot_endpoints`] walks for BOT.
pub fn find_uas_endpoints(cfg: &[u8]) -> Result<UasEndpointSet, UasError> {
    let mut i = 0usize;
    let mut in_uas = false;
    let mut iface = 0u8;
    let mut alt = 0u8;
    // Pipes in pipe-ID order: [command, status, data-in, data-out].
    let mut pipes: [Option<EndpointConfig>; 4] = [None; 4];
    let mut pipe_streams: [u32; 4] = [0; 4];
    // Endpoint descriptor most recently seen inside the UAS alternate
    // setting, awaiting its companion / pipe-usage descriptors.
    let mut pending: Option<PendingEndpoint> = None;

    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let dtype = cfg[i + 1];
        match dtype {
            // Interface Descriptor (§9.6.5) — bLength 9, dtype 4.
            //   +2 bInterfaceNumber, +3 bAlternateSetting,
            //   +5 bInterfaceClass, +6 bInterfaceSubClass,
            //   +7 bInterfaceProtocol.
            // Any interface descriptor ends the alternate setting in
            // progress: finalize it (first UAS setting wins).
            4 => {
                if in_uas {
                    return finish_uas(iface, alt, pipes, pipe_streams);
                }
                if len >= 9 && is_uas_interface(cfg[i + 5], cfg[i + 6], cfg[i + 7]) {
                    in_uas = true;
                    iface = cfg[i + 2];
                    alt = cfg[i + 3];
                    pipes = [None; 4];
                    pipe_streams = [0; 4];
                }
                pending = None;
            }
            // Endpoint Descriptor (§9.6.6) — bLength 7, dtype 5.
            //   +2 bEndpointAddress (bit 7 = IN)
            //   +3 bmAttributes (bits[1:0] = transfer type; 2 = bulk)
            //   +4..=5 wMaxPacketSize.
            // A UAS alternate setting carries bulk endpoints only.
            5 => {
                if !in_uas {
                    pending = None;
                } else if len < 7 {
                    return Err(UasError::MalformedDescriptor);
                } else {
                    let ep_addr = cfg[i + 2];
                    let attr = cfg[i + 3];
                    let mps = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]);
                    if attr & 0x03 != 2 {
                        return Err(UasError::NonBulkEndpoint);
                    }
                    let kind = if ep_addr & 0x80 != 0 {
                        EndpointKind::BulkIn
                    } else {
                        EndpointKind::BulkOut
                    };
                    pending = Some(PendingEndpoint {
                        ep: EndpointConfig {
                            ep_addr,
                            max_packet: mps,
                            kind,
                            interval: 0,

                            companion: None,
                        },
                        max_streams: 0,
                        pipe_usage_seen: false,
                        bound_slot: None,
                    });
                }
            }
            // SuperSpeed Endpoint Companion (§9.6.7) — bLength 6,
            // dtype 0x30: +2 bMaxBurst, +3 bmAttributes,
            // +4..=5 wBytesPerInterval. Belongs to the pending
            // endpoint; ignored when there is none to attach to.
            // It may follow the endpoint's Pipe Usage descriptor
            // instead of preceding it, so when this endpoint has
            // already bound a pipe the recorded capacity is updated
            // in place rather than lost.
            USB_DT_SS_ENDPOINT_COMP => {
                if in_uas {
                    if len < 6 {
                        return Err(UasError::MalformedDescriptor);
                    }
                    if let Some(p) = pending.as_mut() {
                        p.max_streams = device_max_streams(cfg[i + 3]);
                        // Retain the companion itself: configure
                        // needs bMaxBurst for the Endpoint Context,
                        // in whichever descriptor order it arrived.
                        p.ep.companion = SsCompanion::parse(&cfg[i..i + len]);
                        if let Some(slot) = p.bound_slot {
                            pipe_streams[slot] = p.max_streams;
                            if let Some(pipe) = pipes[slot].as_mut() {
                                pipe.companion = p.ep.companion;
                            }
                        }
                    }
                }
            }
            // Pipe Usage (T10 UAS) — bLength 4, dtype 0x24:
            // +2 bPipeID (1..=4). Belongs to the pending endpoint.
            // Only the first Pipe Usage descriptor per endpoint is
            // honoured (Linux breaks out of the extra-descriptor
            // walk at the first one); an out-of-range pipe ID is
            // ignored, as in Linux.
            USB_DT_PIPE_USAGE => {
                if in_uas {
                    if len < 3 {
                        return Err(UasError::MalformedDescriptor);
                    }
                    if let Some(p) = pending.as_mut() {
                        if !p.pipe_usage_seen {
                            p.pipe_usage_seen = true;
                            let pipe_id = cfg[i + 2];
                            if (1..=4).contains(&pipe_id) {
                                let slot = (pipe_id - 1) as usize;
                                if pipes[slot].is_some() {
                                    return Err(UasError::DuplicatePipe);
                                }
                                if !pipe_direction_ok(pipe_id, p.ep.ep_addr) {
                                    return Err(UasError::PipeDirectionMismatch);
                                }
                                pipes[slot] = Some(p.ep);
                                pipe_streams[slot] = p.max_streams;
                                p.bound_slot = Some(slot);
                            }
                        }
                    }
                }
            }
            // Anything else ends the pending endpoint's descriptor
            // run (configuration, class-specific, ...).
            _ => {
                pending = None;
            }
        }
        i += len;
    }
    if in_uas {
        return finish_uas(iface, alt, pipes, pipe_streams);
    }
    Err(UasError::NoUasInterface)
}

/// The UAS pipe table's direction for a pipe ID: command (1) and
/// data-out (4) are OUT, status (2) and data-in (3) are IN.
const fn pipe_direction_ok(pipe_id: u8, ep_addr: u8) -> bool {
    let is_in = ep_addr & 0x80 != 0;
    match pipe_id {
        UAS_PIPE_COMMAND | UAS_PIPE_DATA_OUT => !is_in,
        UAS_PIPE_STATUS | UAS_PIPE_DATA_IN => is_in,
        _ => false,
    }
}

/// One endpoint descriptor seen inside a UAS alternate setting,
/// waiting for the companion / pipe-usage descriptors that follow it
/// in the blob.
#[derive(Copy, Clone, Debug)]
struct PendingEndpoint {
    ep: EndpointConfig,
    /// Streams from this endpoint's SuperSpeed companion (0 if none).
    max_streams: u32,
    /// A Pipe Usage descriptor was already seen for this endpoint.
    pipe_usage_seen: bool,
    /// Pipe slot this endpoint bound (if its Pipe Usage descriptor
    /// already arrived), so a later companion can update the
    /// recorded stream capacity in place.
    bound_slot: Option<usize>,
}

fn finish_uas(
    interface: u8,
    alt_setting: u8,
    pipes: [Option<EndpointConfig>; 4],
    pipe_streams: [u32; 4],
) -> Result<UasEndpointSet, UasError> {
    match pipes {
        [Some(command_out), Some(status_in), Some(data_in), Some(data_out)] => Ok(UasEndpointSet {
            interface,
            alt_setting,
            command_out,
            status_in,
            data_in,
            data_out,
            max_streams: pipe_streams,
        }),
        _ => Err(UasError::EndpointsMissing),
    }
}

// ── Information Units (#833) ────────────────────────────────────
//
// Wire layouts per T10 UAS / UASP rev 1.0 as mirrored by Linux
// `drivers/usb/storage/uas.c` (`struct iu`, `struct command_iu`,
// `struct sense_iu`, `struct response_iu`, `struct task_mgmt_iu`):
// every IU starts with iu_id, a reserved byte, and the big-endian
// 16-bit tag. The tag is the stream ID on the status/data pipes
// (1-based; stream 0 is reserved), which is why the allocator below
// never hands out 0 and caps at the negotiated stream count.

/// Command IU id (host → device, command pipe).
pub const IU_ID_COMMAND: u8 = 0x01;
/// Sense IU id (device → host, status pipe): SCSI status + sense.
pub const IU_ID_SENSE: u8 = 0x03;
/// Response IU id (device → host, status pipe): task-mgmt response.
pub const IU_ID_RESPONSE: u8 = 0x04;
/// Task Management IU id (host → device, command pipe).
pub const IU_ID_TASK_MGMT: u8 = 0x05;
/// Read Ready IU id: device is ready to send read data.
pub const IU_ID_READ_READY: u8 = 0x06;
/// Write Ready IU id: device is ready to receive write data.
pub const IU_ID_WRITE_READY: u8 = 0x07;

/// Fixed Command IU size with a 16-byte CDB; longer CDBs extend it
/// by `add_cdb_len` 4-byte units.
pub const COMMAND_IU_LEN: usize = 32;
/// Fixed Sense IU size before the sense data itself.
pub const SENSE_IU_HEADER_LEN: usize = 16;

/// Task management functions (UAS task-mgmt IU byte 4; Linux
/// `TMF_ABORT_TASK` and friends in uas.c).
pub const TMF_ABORT_TASK: u8 = 0x01;
pub const TMF_ABORT_TASK_SET: u8 = 0x02;
pub const TMF_CLEAR_TASK_SET: u8 = 0x04;
pub const TMF_LOGICAL_UNIT_RESET: u8 = 0x08;
pub const TMF_I_T_NEXUS_RESET: u8 = 0x10;
pub const TMF_CLEAR_ACA: u8 = 0x40;
pub const TMF_QUERY_TASK: u8 = 0x80;

/// Response codes in a Response IU (Linux `RC_TMF_COMPLETE` etc.).
pub const RC_TMF_COMPLETE: u8 = 0x00;
pub const RC_INVALID_INFO_UNIT: u8 = 0x02;
pub const RC_TMF_NOT_SUPPORTED: u8 = 0x04;
pub const RC_TMF_FAILED: u8 = 0x05;
pub const RC_TMF_SUCCEEDED: u8 = 0x08;
pub const RC_INCORRECT_LOGICAL_UNIT_NUMBER: u8 = 0x09;

/// Encode a Command IU for `tag`/`lun`/`cdb` into `out`, returning
/// the IU length. CDBs up to 16 bytes fit the fixed 32-byte IU;
/// longer CDBs set `add_cdb_len` (extra length in 4-byte units,
/// rounded up, zero-padded) exactly as Linux `uas_submit_urb` does.
/// `None` for tag 0 (reserved stream), an empty CDB, or a short
/// output buffer — the caller keeps the command on BOT rather than
/// emit a malformed IU.
pub fn encode_command_iu(tag: u16, lun: u64, cdb: &[u8], out: &mut [u8]) -> Option<usize> {
    if tag == 0 || cdb.is_empty() {
        return None;
    }
    let add_cdb_len = cdb.len().saturating_sub(16).div_ceil(4);
    if add_cdb_len > u8::MAX as usize {
        return None;
    }
    let total = COMMAND_IU_LEN + add_cdb_len * 4;
    let buf = out.get_mut(..total)?;
    buf.fill(0);
    buf[0] = IU_ID_COMMAND;
    buf[2..4].copy_from_slice(&tag.to_be_bytes());
    // Byte 4: priority (bits 7:5) + task attribute (bits 2:0);
    // simple task, default priority, as Linux sends.
    buf[4] = 0;
    buf[6] = add_cdb_len as u8;
    buf[8..16].copy_from_slice(&lun.to_be_bytes());
    buf[16..16 + cdb.len()].copy_from_slice(cdb);
    Some(total)
}

/// Encode a Task Management IU (16 bytes) for `function` against
/// `task_tag` (0 for set-wide functions) on `lun`.
pub fn encode_task_mgmt_iu(
    tag: u16,
    function: u8,
    task_tag: u16,
    lun: u64,
    out: &mut [u8],
) -> Option<usize> {
    if tag == 0 {
        return None;
    }
    let buf = out.get_mut(..16)?;
    buf.fill(0);
    buf[0] = IU_ID_TASK_MGMT;
    buf[2..4].copy_from_slice(&tag.to_be_bytes());
    buf[4] = function;
    buf[6..8].copy_from_slice(&task_tag.to_be_bytes());
    buf[8..16].copy_from_slice(&lun.to_be_bytes());
    Some(16)
}

/// A decoded status-pipe IU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StatusIu {
    /// SCSI completion: status byte plus sense-data length; the
    /// sense bytes follow the 16-byte header in the same transfer.
    Sense {
        tag: u16,
        status: u8,
        sense_len: u16,
    },
    /// Task-management response.
    Response { tag: u16, response_code: u8 },
    /// Device ready to send read data for `tag`.
    ReadReady { tag: u16 },
    /// Device ready to receive write data for `tag`.
    WriteReady { tag: u16 },
}

impl StatusIu {
    pub const fn tag(&self) -> u16 {
        match *self {
            StatusIu::Sense { tag, .. }
            | StatusIu::Response { tag, .. }
            | StatusIu::ReadReady { tag }
            | StatusIu::WriteReady { tag } => tag,
        }
    }
}

/// Decode one status-pipe IU. `None` for a truncated IU, tag 0, or
/// an iu_id that does not belong on the status pipe (command and
/// task-mgmt IUs arriving here are a lying device, not a status).
pub fn decode_status_iu(buf: &[u8]) -> Option<StatusIu> {
    if buf.len() < 4 {
        return None;
    }
    let tag = u16::from_be_bytes([buf[2], buf[3]]);
    if tag == 0 {
        return None;
    }
    match buf[0] {
        IU_ID_SENSE => {
            if buf.len() < SENSE_IU_HEADER_LEN {
                return None;
            }
            // Bytes 4..6 status qualifier, 6 status, 7..14 reserved,
            // 14..16 sense length (big-endian).
            let sense_len = u16::from_be_bytes([buf[14], buf[15]]);
            if buf.len() < SENSE_IU_HEADER_LEN + sense_len as usize {
                return None;
            }
            Some(StatusIu::Sense {
                tag,
                status: buf[6],
                sense_len,
            })
        }
        IU_ID_RESPONSE => {
            if buf.len() < 8 {
                return None;
            }
            Some(StatusIu::Response {
                tag,
                response_code: buf[7],
            })
        }
        IU_ID_READ_READY => Some(StatusIu::ReadReady { tag }),
        IU_ID_WRITE_READY => Some(StatusIu::WriteReady { tag }),
        _ => None,
    }
}

/// Tag allocator: tags are stream IDs, so the usable set is
/// `1..=stream_count` (capped at [`UAS_REQUESTED_STREAMS`], the
/// 256-tag ceiling Linux asks for). Lowest-free allocation keeps
/// the in-flight set dense; freeing an unallocated or out-of-range
/// tag is a no-op the caller can treat as a device lie already
/// handled by dropping the IU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagAllocator {
    stream_count: u16,
    in_use: [u64; 4],
}

impl TagAllocator {
    /// `None` unless `stream_count` is in `2..=256` (a negotiated
    /// count below two cannot carry a tag; see
    /// [`negotiate_stream_count`]).
    pub fn new(stream_count: u32) -> Option<Self> {
        if !(2..=UAS_REQUESTED_STREAMS).contains(&stream_count) {
            return None;
        }
        Some(Self {
            stream_count: stream_count as u16,
            in_use: [0; 4],
        })
    }

    pub const fn stream_count(&self) -> u16 {
        self.stream_count
    }

    pub fn alloc(&mut self) -> Option<u16> {
        for tag in 1..=self.stream_count {
            if !self.is_in_use(tag) {
                self.set(tag, true);
                return Some(tag);
            }
        }
        None
    }

    pub fn free(&mut self, tag: u16) {
        if (1..=self.stream_count).contains(&tag) {
            self.set(tag, false);
        }
    }

    pub fn is_in_use(&self, tag: u16) -> bool {
        if !(1..=self.stream_count).contains(&tag) {
            return false;
        }
        let bit = u32::from(tag - 1);
        self.in_use[(bit / 64) as usize] & (1u64 << (bit % 64)) != 0
    }

    pub fn in_flight(&self) -> u32 {
        self.in_use.iter().map(|w| w.count_ones()).sum()
    }

    fn set(&mut self, tag: u16, used: bool) {
        let bit = u32::from(tag - 1);
        let word = &mut self.in_use[(bit / 64) as usize];
        if used {
            *word |= 1u64 << (bit % 64);
        } else {
            *word &= !(1u64 << (bit % 64));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    // ── Fixture builders: byte-exact descriptor shapes ──────────
    // Layouts follow the USB 2.0 §9.6 / USB 3.0 §9.6.7 descriptor
    // tables and the Linux gadget UAS function (endpoint, companion,
    // pipe-usage per endpoint). Values are the spec's, not the code's:
    // the assertions below check the finder against these bytes.

    fn config(total_len: u16) -> Vec<u8> {
        let mut v = alloc::vec![9, 0x02];
        v.extend_from_slice(&total_len.to_le_bytes());
        v.extend_from_slice(&[1, 1, 0, 0x80, 250]);
        v
    }

    /// Wrap an interface/body blob in a configuration descriptor
    /// whose `wTotalLength` is the real blob length.
    fn wrap(body: &[u8]) -> Vec<u8> {
        let total = (9 + body.len()) as u16;
        let mut v = config(total);
        v.extend_from_slice(body);
        v
    }

    fn iface(num: u8, alt: u8, n_eps: u8, class: u8, sub: u8, proto: u8) -> Vec<u8> {
        alloc::vec![9, 0x04, num, alt, n_eps, class, sub, proto, 0]
    }

    fn ep(addr: u8, mps: u16) -> Vec<u8> {
        let mut v = alloc::vec![7, 0x05, addr, 0x02];
        v.extend_from_slice(&mps.to_le_bytes());
        v.push(0);
        v
    }

    fn ep_with_type(addr: u8, attr: u8, mps: u16) -> Vec<u8> {
        let mut v = alloc::vec![7, 0x05, addr, attr];
        v.extend_from_slice(&mps.to_le_bytes());
        v.push(0);
        v
    }

    /// SuperSpeed companion: bLength 6, dtype 0x30, bMaxBurst 0,
    /// bmAttributes, wBytesPerInterval 0.
    fn ss_comp(bm_attributes: u8) -> Vec<u8> {
        alloc::vec![6, USB_DT_SS_ENDPOINT_COMP, 0, bm_attributes, 0, 0]
    }

    /// Pipe Usage: bLength 4, dtype 0x24, bPipeID, reserved 0.
    fn pipe_usage(id: u8) -> Vec<u8> {
        alloc::vec![4, USB_DT_PIPE_USAGE, id, 0]
    }

    /// One UAS endpoint in blob order: endpoint + companion +
    /// pipe-usage. `streams` is the companion bmAttributes field.
    fn uas_ep(addr: u8, streams: u8, pipe: u8) -> Vec<u8> {
        let mut v = ep(addr, 1024);
        v.extend_from_slice(&ss_comp(streams));
        v.extend_from_slice(&pipe_usage(pipe));
        v
    }

    /// Dual-alternate-setting enclosure (the shape Linux's
    /// `uas_find_uas_alt_setting` exists for): interface 0 alt 0 is
    /// BOT, alt 1 is UAS. The UAS endpoints are deliberately listed
    /// in shuffled descriptor order — data-out first, command third —
    /// so any finder that assigns roles by endpoint number or by
    /// descriptor order answers differently from the Pipe Usage
    /// assignment and fails this test.
    fn dual_alt_blob() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 2, 0x08, 0x06, 0x50));
        v.extend_from_slice(&ep(0x81, 1024));
        v.extend_from_slice(&ss_comp(0));
        v.extend_from_slice(&ep(0x02, 1024));
        v.extend_from_slice(&ss_comp(0));
        v.extend_from_slice(&iface(0, 1, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x04, 5, UAS_PIPE_DATA_OUT));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        wrap(&v)
    }

    /// UAS-only device: one alternate setting, alt 0, no companions
    /// (a USB 2.0-speed UAS device reports no stream capacity).
    fn uas_only_blob() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        for (addr, pipe) in [
            (0x01, UAS_PIPE_COMMAND),
            (0x82, UAS_PIPE_STATUS),
            (0x83, UAS_PIPE_DATA_IN),
            (0x04, UAS_PIPE_DATA_OUT),
        ] {
            v.extend_from_slice(&ep(addr, 512));
            v.extend_from_slice(&pipe_usage(pipe));
        }
        wrap(&v)
    }

    #[test]
    fn dual_alt_finds_uas_setting_by_pipe_usage() {
        let set = find_uas_endpoints(&dual_alt_blob()).unwrap();
        assert_eq!(set.interface, 0);
        assert_eq!(set.alt_setting, 1);
        // Roles come from the Pipe Usage descriptors, not from the
        // shuffled descriptor order (data-out was listed first).
        assert_eq!(set.command_out.ep_addr, 0x01);
        assert_eq!(set.status_in.ep_addr, 0x82);
        assert_eq!(set.data_in.ep_addr, 0x83);
        assert_eq!(set.data_out.ep_addr, 0x04);
        assert_eq!(set.command_out.kind, EndpointKind::BulkOut);
        assert_eq!(set.status_in.kind, EndpointKind::BulkIn);
        assert_eq!(set.data_in.kind, EndpointKind::BulkIn);
        assert_eq!(set.data_out.kind, EndpointKind::BulkOut);
        // bmAttributes 5 on every companion => 2^5 = 32 streams.
        assert_eq!(set.max_streams, [32, 32, 32, 32]);
        // The BOT alternate's endpoints must not leak into the set.
        assert_ne!(set.command_out.ep_addr, 0x02);
        assert_ne!(set.status_in.ep_addr, 0x81);
    }

    #[test]
    fn pipe_usage_before_companion_still_records_streams() {
        // Same endpoint run, descriptors in the other order:
        // endpoint, pipe-usage, then companion. The capacity must
        // still land on the bound pipe.
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        for (addr, pipe) in [
            (0x01, UAS_PIPE_COMMAND),
            (0x82, UAS_PIPE_STATUS),
            (0x83, UAS_PIPE_DATA_IN),
            (0x04, UAS_PIPE_DATA_OUT),
        ] {
            v.extend_from_slice(&ep(addr, 1024));
            v.extend_from_slice(&pipe_usage(pipe));
            v.extend_from_slice(&ss_comp(5));
        }
        let v = wrap(&v);
        let set = find_uas_endpoints(&v).unwrap();
        assert_eq!(set.max_streams, [32, 32, 32, 32]);
    }

    #[test]
    fn uas_only_alt_zero_binds_without_companions() {
        let set = find_uas_endpoints(&uas_only_blob()).unwrap();
        assert_eq!((set.interface, set.alt_setting), (0, 0));
        assert_eq!(set.max_streams, [0, 0, 0, 0]);
    }

    #[test]
    fn bot_only_blob_is_not_uas() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 2, 0x08, 0x06, 0x50));
        v.extend_from_slice(&ep(0x81, 512));
        v.extend_from_slice(&ep(0x02, 512));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::NoUasInterface));
    }

    #[test]
    fn empty_and_truncated_blobs_fail_cleanly() {
        assert_eq!(find_uas_endpoints(&[]), Err(UasError::NoUasInterface));
        // Cut the dual-alt blob off inside the UAS setting, after
        // only two pipes have been bound.
        let mut v = dual_alt_blob();
        v.truncate(9 + 9 + 7 + 6 + 7 + 6 + 9 + 7 + 6 + 4 + 7 + 6 + 4);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::EndpointsMissing));
    }

    #[test]
    fn missing_pipe_usage_is_endpoints_missing() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        // Three pipes only: data-out has no Pipe Usage descriptor,
        // so it stays unbound even though the endpoint is present.
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        v.extend_from_slice(&ep(0x04, 1024));
        v.extend_from_slice(&ss_comp(5));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::EndpointsMissing));
    }

    #[test]
    fn out_of_range_pipe_id_is_ignored_like_linux() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        // Pipe ID 5 is outside 1..=4: ignored, data-out unbound.
        v.extend_from_slice(&uas_ep(0x04, 5, 5));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::EndpointsMissing));
    }

    #[test]
    fn duplicate_pipe_id_fails() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        // Second endpoint claiming pipe 1 (command).
        v.extend_from_slice(&uas_ep(0x04, 5, UAS_PIPE_COMMAND));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::DuplicatePipe));
    }

    #[test]
    fn pipe_direction_mismatch_fails() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        // Command pipe (1) on an IN endpoint: contradicts the table.
        v.extend_from_slice(&uas_ep(0x81, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        v.extend_from_slice(&uas_ep(0x04, 5, UAS_PIPE_DATA_OUT));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::PipeDirectionMismatch));
    }

    #[test]
    fn non_bulk_endpoint_in_uas_setting_fails() {
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        // Interrupt endpoint (bmAttributes 0x03) as data-out.
        v.extend_from_slice(&ep_with_type(0x04, 0x03, 1024));
        v.extend_from_slice(&ss_comp(5));
        v.extend_from_slice(&pipe_usage(UAS_PIPE_DATA_OUT));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::NonBulkEndpoint));
    }

    #[test]
    fn truncated_companion_and_pipe_usage_fail() {
        // Companion claiming dtype 0x30 with bLength 4 (< 6).
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&ep(0x01, 1024));
        v.extend_from_slice(&[4, USB_DT_SS_ENDPOINT_COMP, 0, 5]);
        v.extend_from_slice(&pipe_usage(UAS_PIPE_COMMAND));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::MalformedDescriptor));
        // Pipe Usage claiming dtype 0x24 with bLength 2 (< 3).
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&ep(0x01, 1024));
        v.extend_from_slice(&[2, USB_DT_PIPE_USAGE]);
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::MalformedDescriptor));
    }

    #[test]
    fn second_interface_after_uas_does_not_disturb_the_set() {
        // A composite device: UAS on interface 0, then a BOT
        // interface 1. The finder finalizes at interface 1 and
        // still returns the UAS set (first UAS setting wins).
        let mut v = dual_alt_blob();
        v.extend_from_slice(&iface(1, 0, 2, 0x08, 0x06, 0x50));
        v.extend_from_slice(&ep(0x85, 512));
        v.extend_from_slice(&ep(0x06, 512));
        // The appended interface changes the real total length.
        let total = v.len() as u16;
        v[2..4].copy_from_slice(&total.to_le_bytes());
        let set = find_uas_endpoints(&v).unwrap();
        assert_eq!((set.interface, set.alt_setting), (0, 1));
        // And a UAS interface that is NOT first still wins over an
        // earlier non-storage interface.
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 1, 0x03, 0x01, 0x02));
        v.extend_from_slice(&ep_with_type(0x81, 0x03, 8));
        v.extend_from_slice(&iface(1, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        v.extend_from_slice(&uas_ep(0x04, 5, UAS_PIPE_DATA_OUT));
        let v = wrap(&v);
        let set = find_uas_endpoints(&v).unwrap();
        assert_eq!((set.interface, set.alt_setting), (1, 0));
    }

    #[test]
    fn first_uas_setting_wins_even_when_incomplete() {
        // Two UAS interfaces: the first is incomplete. Linux takes
        // the first UAS alternate setting, so detection fails rather
        // than falling through to the complete second one.
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 2, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&iface(1, 0, 4, 0x08, 0x06, 0x62));
        v.extend_from_slice(&uas_ep(0x01, 5, UAS_PIPE_COMMAND));
        v.extend_from_slice(&uas_ep(0x82, 5, UAS_PIPE_STATUS));
        v.extend_from_slice(&uas_ep(0x83, 5, UAS_PIPE_DATA_IN));
        v.extend_from_slice(&uas_ep(0x04, 5, UAS_PIPE_DATA_OUT));
        let v = wrap(&v);
        assert_eq!(find_uas_endpoints(&v), Err(UasError::EndpointsMissing));
    }

    #[test]
    fn stream_counts_follow_the_spec_encodings() {
        // Device side: usb_ss_max_streams — 0 stays 0, else 1<<field.
        assert_eq!(device_max_streams(0), 0);
        assert_eq!(device_max_streams(1), 2);
        assert_eq!(device_max_streams(5), 32);
        assert_eq!(device_max_streams(16), 65536);
        // Host side: HCCPARAMS1 MaxPSASize — 0 means no streams,
        // else the PSA holds 2^(n+1) entries (xHCI §5.3.6).
        assert_eq!(cap::hc_max_streams(0), 0);
        assert_eq!(cap::hc_max_streams(1), 4);
        assert_eq!(cap::hc_max_streams(5), 64);
        assert_eq!(cap::hc_max_streams(15), 65536);
        // Negotiation: min of the three, rounded down to a power
        // of two, at least two streams.
        assert_eq!(negotiate_stream_count(65536, 32, 256), Some(32));
        assert_eq!(negotiate_stream_count(64, 32, 256), Some(32));
        assert_eq!(negotiate_stream_count(32, 64, 256), Some(32));
        assert_eq!(negotiate_stream_count(65536, 32, 16), Some(16));
        assert_eq!(negotiate_stream_count(65536, 32, 20), Some(16));
        assert_eq!(negotiate_stream_count(4, 4, 4), Some(4));
        assert_eq!(negotiate_stream_count(3, 3, 3), None);
        assert_eq!(negotiate_stream_count(2, 32, 256), None);
        assert_eq!(negotiate_stream_count(0, 32, 256), None);
        assert_eq!(negotiate_stream_count(65536, 0, 256), None);
        assert_eq!(negotiate_stream_count(65536, 1, 256), None);
        assert_eq!(negotiate_stream_count(65536, 32, 1), None);
        // MaxPStreams encode: PSA entries 2^(v+1) = count.
        assert_eq!(max_pstreams_encode(2), None);
        assert_eq!(max_pstreams_encode(4), Some(1));
        assert_eq!(max_pstreams_encode(32), Some(4));
        assert_eq!(max_pstreams_encode(65536), Some(15));
        assert_eq!(max_pstreams_encode(0), None);
        assert_eq!(max_pstreams_encode(1), None);
        assert_eq!(max_pstreams_encode(3), None);
        assert_eq!(max_pstreams_encode(131072), None);
        // EP Context dword-0 field: MaxPStreams at bits 14:10
        // (Linux EP_MAXPSTREAMS macro; xHCI §6.2.3 Table 6-8).
        assert_eq!(crate::xhci::ep_context_max_pstreams_field(0), 0);
        assert_eq!(crate::xhci::ep_context_max_pstreams_field(1), 0x400);
        assert_eq!(crate::xhci::ep_context_max_pstreams_field(4), 0x1000);
        assert_eq!(crate::xhci::ep_context_max_pstreams_field(15), 0x3c00);
    }

    #[test]
    fn negotiate_streams_uses_the_three_streamed_pipes() {
        let set = find_uas_endpoints(&dual_alt_blob()).unwrap();
        // HC MaxPSASize 5 => 64 streams; device 32 on every pipe;
        // request 256 => 32 streams, MaxPStreams 4.
        let streams = negotiate_streams(5, &set, UAS_REQUESTED_STREAMS).unwrap();
        assert_eq!(
            streams,
            UasStreams {
                count: 32,
                max_pstreams: 4,
            }
        );
        // HC without streams => no negotiation.
        assert_eq!(negotiate_streams(0, &set, UAS_REQUESTED_STREAMS), None);
        // A setting whose status pipe reports no streams caps the
        // negotiation at zero even if the data pipes offer 32: the
        // shared stream array needs all three streamed pipes.
        let mut limited = set.clone();
        limited.max_streams[1] = 0;
        assert_eq!(negotiate_streams(5, &limited, UAS_REQUESTED_STREAMS), None);
        // The command pipe's capacity is irrelevant: it takes no
        // streams, so zeroing it changes nothing.
        let mut cmd_zero = set.clone();
        cmd_zero.max_streams[0] = 0;
        assert_eq!(
            negotiate_streams(5, &cmd_zero, UAS_REQUESTED_STREAMS),
            Some(UasStreams {
                count: 32,
                max_pstreams: 4,
            })
        );
    }

    #[test]
    fn prefer_uas_is_the_binding_decision() {
        // Dual-alt enclosure + a stream-capable HC: prefer UAS.
        let (set, streams) = prefer_uas(&dual_alt_blob(), 5, UAS_REQUESTED_STREAMS)
            .expect("dual-alt enclosure should prefer UAS");
        assert_eq!((set.interface, set.alt_setting), (0, 1));
        assert_eq!(streams.count, 32);
        // Same blob, HC without streams: stay on BOT.
        assert_eq!(prefer_uas(&dual_alt_blob(), 0, UAS_REQUESTED_STREAMS), None);
        // BOT-only blob: stay on BOT.
        let mut v = Vec::new();
        v.extend_from_slice(&iface(0, 0, 2, 0x08, 0x06, 0x50));
        v.extend_from_slice(&ep(0x81, 512));
        v.extend_from_slice(&ep(0x02, 512));
        let v = wrap(&v);
        assert_eq!(prefer_uas(&v, 5, UAS_REQUESTED_STREAMS), None);
        // UAS-only device with no stream capacity: no UAS preference
        // (SuperSpeed UAS without streams is not attempted; the
        // device keeps its BOT path if it has one).
        assert_eq!(prefer_uas(&uas_only_blob(), 5, UAS_REQUESTED_STREAMS), None);
    }

    #[test]
    fn command_iu_layout_is_byte_exact() {
        let mut buf = [0xffu8; 64];
        let cdb = [0x28, 0, 0, 0, 0x10, 0, 0, 0, 8, 0]; // READ(10)
        let len = encode_command_iu(0x0102, 3, &cdb, &mut buf).expect("encode");
        assert_eq!(len, COMMAND_IU_LEN);
        assert_eq!(buf[0], IU_ID_COMMAND);
        assert_eq!(&buf[2..4], &[0x01, 0x02]); // tag, big-endian
        assert_eq!(buf[6], 0); // add_cdb_len
        assert_eq!(&buf[8..16], &3u64.to_be_bytes()); // LUN
        assert_eq!(&buf[16..26], &cdb);
        assert!(buf[26..32].iter().all(|&b| b == 0)); // CDB padding
                                                      // Tag 0 is the reserved stream; empty CDB and short buffers refuse.
        assert_eq!(encode_command_iu(0, 0, &cdb, &mut buf), None);
        assert_eq!(encode_command_iu(1, 0, &[], &mut buf), None);
        assert_eq!(encode_command_iu(1, 0, &cdb, &mut buf[..16]), None);
    }

    #[test]
    fn command_iu_long_cdb_extends_by_four_byte_units() {
        let mut buf = [0u8; 64];
        let cdb = [0xaau8; 20];
        let len = encode_command_iu(7, 0, &cdb, &mut buf).expect("encode");
        assert_eq!(len, 36);
        assert_eq!(buf[6], 1); // (20-16) rounded up to one 4-byte unit
        assert_eq!(&buf[16..36], &cdb);
        let cdb = [0xbbu8; 17];
        let len = encode_command_iu(7, 0, &cdb, &mut buf).expect("encode");
        assert_eq!(len, 36); // 1 extra byte still costs a whole unit
        assert_eq!(buf[6], 1);
        assert!(buf[33..36].iter().all(|&b| b == 0));
    }

    #[test]
    fn status_iu_decode_covers_the_status_pipe() {
        let mut sense = [0u8; 16 + 18];
        sense[0] = IU_ID_SENSE;
        sense[2..4].copy_from_slice(&9u16.to_be_bytes());
        sense[6] = 0x02; // CHECK CONDITION
        sense[14..16].copy_from_slice(&18u16.to_be_bytes());
        assert_eq!(
            decode_status_iu(&sense),
            Some(StatusIu::Sense {
                tag: 9,
                status: 0x02,
                sense_len: 18,
            })
        );
        // Truncated sense data is a lying device, not a completion.
        assert_eq!(decode_status_iu(&sense[..20]), None);

        let resp = [IU_ID_RESPONSE, 0, 0, 5, 0, 0, 0, RC_TMF_SUCCEEDED];
        assert_eq!(
            decode_status_iu(&resp),
            Some(StatusIu::Response {
                tag: 5,
                response_code: RC_TMF_SUCCEEDED,
            })
        );
        assert_eq!(
            decode_status_iu(&[IU_ID_READ_READY, 0, 0, 5]),
            Some(StatusIu::ReadReady { tag: 5 })
        );
        assert_eq!(
            decode_status_iu(&[IU_ID_WRITE_READY, 0, 0, 5]),
            Some(StatusIu::WriteReady { tag: 5 })
        );
        // Command IUs and tag 0 never belong on the status pipe.
        assert_eq!(decode_status_iu(&[IU_ID_COMMAND, 0, 0, 5]), None);
        assert_eq!(decode_status_iu(&[IU_ID_READ_READY, 0, 0, 0]), None);
        assert_eq!(decode_status_iu(&[IU_ID_READ_READY, 0]), None);
    }

    #[test]
    fn task_mgmt_iu_layout_and_tag_allocator() {
        let mut buf = [0xffu8; 16];
        let len = encode_task_mgmt_iu(4, TMF_ABORT_TASK, 9, 2, &mut buf).expect("encode");
        assert_eq!(len, 16);
        assert_eq!(buf[0], IU_ID_TASK_MGMT);
        assert_eq!(&buf[2..4], &[0, 4]);
        assert_eq!(buf[4], TMF_ABORT_TASK);
        assert_eq!(&buf[6..8], &[0, 9]); // task tag
        assert_eq!(&buf[8..16], &2u64.to_be_bytes());

        assert!(TagAllocator::new(1).is_none());
        assert!(TagAllocator::new(257).is_none());
        let mut tags = TagAllocator::new(4).expect("allocator");
        assert_eq!(tags.alloc(), Some(1));
        assert_eq!(tags.alloc(), Some(2));
        assert_eq!(tags.alloc(), Some(3));
        tags.free(2);
        assert_eq!(tags.alloc(), Some(2)); // lowest free wins
        assert_eq!(tags.alloc(), Some(4));
        assert_eq!(tags.alloc(), None); // queue full at stream count
        assert_eq!(tags.in_flight(), 4);
        tags.free(0); // reserved stream: no-op
        tags.free(99); // out of range: no-op
        assert_eq!(tags.in_flight(), 4);
        tags.free(4);
        assert!(!tags.is_in_use(4));
        assert_eq!(tags.alloc(), Some(4));
    }
}

// ── SCSI sense-data parsing (Sense IU payload) ───────────────────

/// Decoded SCSI sense data: the fields the block layer needs to
/// classify a CHECK CONDITION completion (SPC sense formats).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SenseInfo {
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
    /// Fixed-format information field (valid when the VALID bit
    /// was set); `None` for descriptor format / invalid field.
    pub information: Option<u32>,
    /// Deferred error (0x71/0x73) rather than current (0x70/0x72).
    pub deferred: bool,
}

/// Parse sense data from a Sense IU payload. Returns `None` on a
/// truncated buffer or an unknown response code — never guesses.
pub fn parse_sense_data(buf: &[u8]) -> Option<SenseInfo> {
    match *buf.first()? & 0x7f {
        // Fixed format: key at byte 2 low nibble, information at
        // 3..7 (VALID = byte 0 bit 7), ASC/ASCQ at 12/13.
        code @ (0x70 | 0x71) => {
            if buf.len() < 14 {
                return None;
            }
            Some(SenseInfo {
                sense_key: buf[2] & 0x0f,
                asc: buf[12],
                ascq: buf[13],
                information: (buf[0] & 0x80 != 0)
                    .then(|| u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]])),
                deferred: code == 0x71,
            })
        }
        // Descriptor format: key at byte 1, ASC/ASCQ at 2/3.
        code @ (0x72 | 0x73) => {
            if buf.len() < 4 {
                return None;
            }
            Some(SenseInfo {
                sense_key: buf[1] & 0x0f,
                asc: buf[2],
                ascq: buf[3],
                information: None,
                deferred: code == 0x73,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod sense_parse_tests {
    use super::*;

    #[test]
    fn fixed_and_descriptor_sense_parse() {
        let mut fixed = [0u8; 18];
        fixed[0] = 0xf0; // VALID + current fixed format
        fixed[2] = 0x05; // ILLEGAL REQUEST
        fixed[3..7].copy_from_slice(&0x1234u32.to_be_bytes());
        fixed[12] = 0x20; // INVALID COMMAND OPERATION CODE
        let info = parse_sense_data(&fixed).expect("fixed sense");
        assert_eq!((info.sense_key, info.asc, info.ascq), (0x05, 0x20, 0x00));
        assert_eq!(info.information, Some(0x1234));
        assert!(!info.deferred);

        let desc = [0x73u8, 0x02, 0x3a, 0x00, 0x00];
        let info = parse_sense_data(&desc).expect("descriptor sense");
        assert_eq!((info.sense_key, info.asc), (0x02, 0x3a));
        assert!(info.deferred && info.information.is_none());

        assert_eq!(parse_sense_data(&[0x70, 0x00]), None);
        assert_eq!(parse_sense_data(&[0x7f; 18]), None);
        assert_eq!(parse_sense_data(&[]), None);
    }
}

// ── Ready IU + task-mgmt response class (#833) ───────────────────

/// A READ READY / WRITE READY IU: the device asking the host to
/// move data for `tag` on the data pipe. Fixed 8-byte layout
/// (IU id, reserved, big-endian tag, reserved).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReadyIu {
    pub write: bool,
    pub tag: u16,
}

pub fn decode_ready_iu(buf: &[u8]) -> Option<ReadyIu> {
    if buf.len() < 8 {
        return None;
    }
    let write = match buf[0] {
        IU_ID_READ_READY => false,
        IU_ID_WRITE_READY => true,
        _ => return None,
    };
    Some(ReadyIu {
        write,
        tag: u16::from_be_bytes([buf[2], buf[3]]),
    })
}

/// What a task-management Response IU code means for the waiter:
/// only `Complete`/`Succeeded` release the tag as done; the rest
/// keep the error visible instead of collapsing to success.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TmfOutcome {
    Complete,
    Rejected,
    Failed,
}

pub fn classify_tmf_response(code: u8) -> Option<TmfOutcome> {
    Some(match code {
        RC_TMF_COMPLETE | RC_TMF_SUCCEEDED => TmfOutcome::Complete,
        RC_INVALID_INFO_UNIT | RC_TMF_NOT_SUPPORTED | RC_INCORRECT_LOGICAL_UNIT_NUMBER => {
            TmfOutcome::Rejected
        }
        RC_TMF_FAILED => TmfOutcome::Failed,
        _ => return None,
    })
}

#[cfg(test)]
mod uas_ready_iu_tests {
    use super::*;

    #[test]
    fn ready_iu_and_tmf_classification() {
        let read = [IU_ID_READ_READY, 0, 0x12, 0x34, 0, 0, 0, 0];
        assert_eq!(
            decode_ready_iu(&read),
            Some(ReadyIu {
                write: false,
                tag: 0x1234
            })
        );
        let write = [IU_ID_WRITE_READY, 0, 0, 7, 0, 0, 0, 0];
        assert_eq!(
            decode_ready_iu(&write).map(|r| (r.write, r.tag)),
            Some((true, 7))
        );
        assert_eq!(decode_ready_iu(&read[..4]), None);
        assert_eq!(decode_ready_iu(&[IU_ID_COMMAND; 8]), None);

        assert_eq!(
            classify_tmf_response(RC_TMF_COMPLETE),
            Some(TmfOutcome::Complete)
        );
        assert_eq!(
            classify_tmf_response(RC_TMF_NOT_SUPPORTED),
            Some(TmfOutcome::Rejected)
        );
        assert_eq!(
            classify_tmf_response(RC_TMF_FAILED),
            Some(TmfOutcome::Failed)
        );
        assert_eq!(classify_tmf_response(0x7f), None);
    }
}
