// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The metadata node of a camera: a queue of its own, with a buffer for every
//! frame of the video node that has the frame's payload headers.
//!
//! Linux ref: `drivers/media/usb/uvc/uvc_metadata.c`, and `uvc_video_decode_meta`
//! and `uvc_video_next_buffers` in `uvc_video.c` there (v7.4).

use super::*;

/// `V4L2_BUF_TYPE_META_CAPTURE`
pub(super) const V4L2_BUF_TYPE_META_CAPTURE: u32 = 13;
/// `V4L2_META_FMT_UVC`: the standard part of each header.
const V4L2_META_FMT_UVC: u32 = fourcc(b'U', b'V', b'C', b'H');
/// `UVC_METADATA_BUF_MIN_SIZE`
const MIN_BUFFER_SIZE: u32 = 10240;

/// `UVC_STREAM_PTS` and `UVC_STREAM_SCR` of a payload header.
const HEADER_PTS: u8 = 1 << 2;
const HEADER_SCR: u8 = 1 << 3;

/// What a metadata node has besides its queue. The size of its buffers is where a
/// video node has the size of its frames.
#[derive(Debug)]
pub struct MetaStream {
    dataformat: u32,
    /// `struct uvc_meta_buf` after `struct uvc_meta_buf`, for the frame that is
    /// under way.
    blocks: Vec<u8>,
    /// A header did not fit.
    failed: bool,
    /// The source clock of the last header that was kept.
    last_scr: [u8; 6],
}

impl MetaStream {
    /// Make `dev` the metadata node of a camera.
    pub(crate) fn attach(dev: &mut VideoDevice) {
        dev.formats.clear();
        dev.controls.clear();
        dev.control.max_video_frame_size = MIN_BUFFER_SIZE;
        dev.meta = Some(MetaStream {
            dataformat: V4L2_META_FMT_UVC,
            blocks: Vec::new(),
            failed: false,
            last_scr: [0; 6],
        });
    }

    /// The frame that was under way does not end any more.
    pub(crate) fn forget(&mut self) {
        self.blocks.clear();
        self.failed = false;
    }
}

/// The requests of `uvc_meta_ioctl_ops`.
pub(super) fn knows(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_QUERYCAP
            | VIDIOC_G_PRIORITY
            | VIDIOC_S_PRIORITY
            | VIDIOC_ENUM_FMT
            | VIDIOC_G_FMT
            | VIDIOC_S_FMT
            | VIDIOC_TRY_FMT
            | VIDIOC_REQBUFS
            | VIDIOC_QUERYBUF
            | VIDIOC_QBUF
            | VIDIOC_DQBUF
            | VIDIOC_CREATE_BUFS
            | VIDIOC_PREPARE_BUF
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
    )
}

/// `uvc_meta_v4l2_enum_formats`, `_get_format`, `_try_format` and `_set_format`.
pub(super) fn format(dev: &IrqSafeSpinLock<VideoDevice>, cmd: u32, b: &mut [u8]) -> u64 {
    let mut guard = dev.lock();
    let g = &mut *guard;
    let Some(meta) = &mut g.meta else {
        return errno(ENOTTY);
    };
    if cmd == VIDIOC_ENUM_FMT {
        if rd_u32(b, 0) != 0 {
            return errno(EINVAL);
        }
        b[8..].fill(0);
        wr_cstr(b, 12, 32, "UVC Payload Header Metadata"); // description
        wr_u32(b, 44, V4L2_META_FMT_UVC); // pixelformat
        return 0;
    }
    let mut size = g.control.max_video_frame_size;
    if cmd != VIDIOC_G_FMT {
        // There is one format, which stands in for all others.
        size = rd_u32(b, 12).max(MIN_BUFFER_SIZE);
    }
    if cmd == VIDIOC_S_FMT {
        if !g.buffers.is_empty() {
            return errno(EBUSY);
        }
        g.control.max_video_frame_size = size;
    }
    b.fill(0);
    wr_u32(b, 0, V4L2_BUF_TYPE_META_CAPTURE); // type
    wr_u32(b, 8, meta.dataformat); // fmt.meta.dataformat
    wr_u32(b, 12, size); // fmt.meta.buffersize
    0
}

/// `uvc_video_decode_meta`: the camera behind video node `index` sent a payload
/// with the header `header`, all of `bHeaderLength` bytes of it, in the USB frame
/// `sof` at `ns`, by the clock that its frames have. The class driver calls this
/// for each payload of the frame that it hands to [`VideoDevice::deliver`]
/// afterwards.
pub fn deliver_header(index: usize, header: &[u8], sof: u16, ns: u64) {
    let Some(video) = crate::devfs_bridge::get_device(index) else {
        return;
    };
    let video = video.lock();
    // Without a buffer for the frame its headers are not looked at.
    if !video.streaming || first_in(&video, QState::Queued).is_none() {
        return;
    }
    if let Some(meta) = &video.meta_node {
        take_header(&mut meta.lock(), header, sof, ns);
    }
}

/// Keep `header` for the first queued buffer, unless it says nothing new.
fn take_header(g: &mut VideoDevice, header: &[u8], sof: u16, ns: u64) {
    if !g.streaming || header.len() <= 2 {
        return;
    }
    let Some(buffer) = first_in(g, QState::Queued) else {
        return;
    };
    let room = g.buffers[buffer].length as usize;
    let Some(meta) = &mut g.meta else {
        return;
    };
    let scr_at = if header[1] & HEADER_PTS != 0 { 6 } else { 2 };
    let has_scr = header[1] & HEADER_SCR != 0;
    let standard = if has_scr { scr_at + 6 } else { scr_at };
    let length = if meta.dataformat == V4L2_META_FMT_UVC {
        standard
    } else {
        header.len()
    };
    if header.len() < standard {
        return;
    }
    let scr = &header[scr_at..standard];
    if length == standard && (!has_scr || *scr == meta.last_scr[..]) {
        return;
    }
    if room.saturating_sub(meta.blocks.len()) < length + 8 + 2 {
        meta.failed = true;
        return;
    }
    if has_scr {
        meta.last_scr.copy_from_slice(scr);
    }
    // ns, sof, length, flags, buf
    meta.blocks.extend_from_slice(&ns.to_ne_bytes());
    meta.blocks.extend_from_slice(&sof.to_ne_bytes());
    meta.blocks.extend_from_slice(&header[..length]);
}

/// `uvc_video_next_buffers`: the frame with number `sequence`, captured at `ts_ns`,
/// is complete, and with it the first queued buffer of its metadata. `failed` if
/// the frame is damaged. Returns whether there was a buffer.
pub(crate) fn complete(g: &mut VideoDevice, ts_ns: u64, sequence: u32, failed: bool) -> bool {
    if !g.streaming {
        return false;
    }
    let buffer = first_in(g, QState::Queued);
    let (Some(buffer), Some(meta)) = (buffer, &mut g.meta) else {
        return false;
    };
    let buf = &mut g.buffers[buffer];
    let used = match meta.blocks.is_empty() {
        true => Some(0),
        false => buf.fill(&meta.blocks),
    };
    buf.failed = failed || meta.failed || used.is_none();
    buf.bytesused = used.unwrap_or(0);
    buf.sequence = sequence;
    buf.timestamp_ns = ts_ns;
    buf.state = QState::Done;
    meta.forget();
    true
}
