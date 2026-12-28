// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a camera and the kernel agree to stream: the PROBE and COMMIT controls
//! of a VideoStreaming interface.
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_video.c` (`uvc_get_video_ctrl`,
//! `uvc_probe_video`, `uvc_video_init`). The answers are the camera's word, and
//! `fixup_control` corrects those that its descriptors contradict.

use alloc::vec::Vec;

use narf_drivers_video::uvc::commit::VsProbeCommit;
use narf_drivers_video::uvc::control::{
    GET_CUR, GET_DEF, GET_MAX, GET_MIN, VS_COMMIT_CONTROL, VS_PROBE_CONTROL,
};
use narf_drivers_video::uvc::negotiate::fixup_control;
use narf_drivers_video::uvc::StreamFormat;

use crate::uvc_ctrl::UvcControlPipe;

/// Linux errno values (asm-generic).
const EIO: i64 = 5;
const ENOSPC: i64 = 28;

/// A VideoStreaming interface, as far as its controls depend on it. The pipe
/// that goes with it addresses that interface, whose controls are of unit 0.
#[derive(Debug)]
pub(crate) struct StreamingInterface {
    pub(crate) formats: Vec<StreamFormat>,
    /// `bcdUVC` of the VideoControl header, which sizes the controls.
    pub(crate) uvc_version: u16,
    /// The most bytes that an alternate setting carries in an interval
    /// (`uvc_streaming::maxpsize`). `None` where the camera streams over a bulk
    /// endpoint, which has no such limit.
    pub(crate) max_payload: Option<u32>,
}

impl StreamingInterface {
    /// `uvc_set_video_ctrl`.
    async fn set<P: UvcControlPipe>(
        &self,
        pipe: &P,
        selector: u8,
        control: &VsProbeCommit,
    ) -> Result<(), i64> {
        let data = control.encode_for(self.uvc_version);
        pipe.set(selector, 0, &data).await.map_err(|()| EIO)
    }

    /// `uvc_get_video_ctrl` of the PROBE control. `None` when the camera does
    /// not answer, or too little.
    async fn get<P: UvcControlPipe>(&self, pipe: &P, request: u8) -> Option<VsProbeCommit> {
        let mut data = [0u8; VsProbeCommit::LEN_V15];
        let size = VsProbeCommit::len_for(self.uvc_version);
        let answer = pipe.get(request, VS_PROBE_CONTROL, 0, &mut data[..size]);
        let len = answer.await.ok()?;
        if len == 2 && matches!(request, GET_MIN | GET_MAX) {
            // Some cameras answer these with `wCompQuality` alone.
            return Some(VsProbeCommit {
                comp_quality: u16::from_le_bytes([data[0], data[1]]),
                ..Default::default()
            });
        }
        // A camera may leave out what only UVC 1.5 has.
        if len < size.min(VsProbeCommit::LEN_V11) {
            return None;
        }
        let mut control = VsProbeCommit::decode(data.get(..len)?).ok()?;
        fixup_control(&self.formats, &mut control);
        Some(control)
    }

    /// `uvc_video_init`: what the camera streams unless it is told otherwise.
    pub(crate) async fn defaults<P: UvcControlPipe>(&self, pipe: &P) -> Option<VsProbeCommit> {
        // Not every camera has defaults; the others keep what they have.
        if let Some(control) = self.get(pipe, GET_DEF).await {
            let _ = self.set(pipe, VS_PROBE_CONTROL, &control).await;
        }
        self.get(pipe, GET_CUR).await
    }

    /// Ask the camera for `control` once, and answer what it makes of it.
    pub(crate) async fn exchange<P: UvcControlPipe>(
        &self,
        pipe: &P,
        control: &VsProbeCommit,
    ) -> Result<VsProbeCommit, i64> {
        self.set(pipe, VS_PROBE_CONTROL, control).await?;
        self.get(pipe, GET_CUR).await.ok_or(EIO)
    }

    /// `uvc_probe_video`: what the camera streams when it is asked for `wish`.
    /// If no alternate setting carries as much as it wants to send, it is
    /// asked once more, to compress as far as it can. `ENOSPC` where it does
    /// not say how far that is.
    pub(crate) async fn probe<P: UvcControlPipe>(
        &self,
        pipe: &P,
        mut wish: VsProbeCommit,
    ) -> Result<VsProbeCommit, i64> {
        // The limits hold for what the camera was asked for last.
        self.set(pipe, VS_PROBE_CONTROL, &wish).await?;
        let min = self.get(pipe, GET_MIN).await;
        let max = match min {
            Some(_) => self.get(pipe, GET_MAX).await,
            None => None,
        };
        let limits = min.zip(max);
        if let Some((_, max)) = limits {
            wish.comp_quality = max.comp_quality;
        }
        let mut control = self.exchange(pipe, &wish).await?;
        let fits = |control: &VsProbeCommit| {
            let max_payload = self.max_payload.unwrap_or(u32::MAX);
            control.max_payload_transfer_size <= max_payload
        };
        if !fits(&control) {
            let (min, max) = limits.ok_or(ENOSPC)?;
            control.key_frame_rate = min.key_frame_rate;
            control.p_frame_rate = min.p_frame_rate;
            control.comp_quality = max.comp_quality;
            control.comp_window_size = min.comp_window_size;
            control = self.exchange(pipe, &control).await?;
        }
        Ok(control)
    }

    /// `uvc_commit_video`: have the camera stream `control`, an answer of its.
    pub(crate) async fn commit<P: UvcControlPipe>(
        &self,
        pipe: &P,
        control: &VsProbeCommit,
    ) -> Result<(), i64> {
        self.set(pipe, VS_COMMIT_CONTROL, control).await
    }
}
