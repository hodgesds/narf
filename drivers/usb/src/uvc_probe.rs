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
use narf_drivers_video::uvc::negotiate::{fit_bandwidth, fixup_control, Bandwidth};
use narf_drivers_video::uvc::quirks::{PROBE_DEF, PROBE_MINMAX, SHIFTED_FORMAT};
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
    /// What there is to carry its frames.
    pub(crate) bandwidth: Bandwidth,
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
        pipe.set(selector, 0, &data).await.map_err(|_| EIO)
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
        if self.has(SHIFTED_FORMAT) && control.hint > 255 {
            let told = (control.hint, control.format_index);
            [_, control.format_index] = control.hint.to_le_bytes();
            narf_drivers_video::uvc_dbg!(
                Video,
                "Correct USB video probe response from {{bmHint: 0x{:04x}, bFormatIndex: {}}} \
                 to {{bmHint: 0x0001, bFormatIndex: {}}}",
                told.0,
                told.1,
                control.format_index
            );
            control.hint = 1;
        }
        fixup_control(&self.formats, &mut control);
        fit_bandwidth(&self.formats, self.bandwidth, &mut control);
        Some(control)
    }

    fn has(&self, quirk: u32) -> bool {
        self.bandwidth.quirks & quirk != 0
    }

    /// `uvc_video_init`: what the camera streams unless it is told otherwise.
    /// `None` if it does not say, which is no camera to work with.
    pub(crate) async fn defaults<P: UvcControlPipe>(&self, pipe: &P) -> Option<VsProbeCommit> {
        // Not every camera has defaults; the others keep what they have.
        if !self.has(PROBE_DEF) {
            if let Some(control) = self.get(pipe, GET_DEF).await {
                let _ = self.set(pipe, VS_PROBE_CONTROL, &control).await;
            }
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

    /// `uvc_probe_video`: what the camera streams when it is asked for `wish`,
    /// with the best quality that it has. An answer in a format of the camera
    /// is held to what an alternate setting carries. If it wants more in one
    /// that its descriptors do not name, it is asked once more, to compress as
    /// far as it can. `EIO` if it does not answer, for its limits too unless
    /// it is known not to tell them (`PROBE_MINMAX`), and then `ENOSPC` in
    /// place of the second time.
    pub(crate) async fn probe<P: UvcControlPipe>(
        &self,
        pipe: &P,
        mut wish: VsProbeCommit,
    ) -> Result<VsProbeCommit, i64> {
        // The limits hold for what the camera was asked for last.
        self.set(pipe, VS_PROBE_CONTROL, &wish).await?;
        let mut limits = None;
        if !self.has(PROBE_MINMAX) {
            let min = self.get(pipe, GET_MIN).await.ok_or(EIO)?;
            let max = self.get(pipe, GET_MAX).await.ok_or(EIO)?;
            wish.comp_quality = max.comp_quality;
            limits = Some((min, max));
        }
        let most = self.bandwidth.most.unwrap_or(u32::MAX);
        for _ in 0..2 {
            wish = self.exchange(pipe, &wish).await?;
            if wish.max_payload_transfer_size <= most {
                break;
            }
            let (min, max) = limits.ok_or(ENOSPC)?;
            wish.key_frame_rate = min.key_frame_rate;
            wish.p_frame_rate = min.p_frame_rate;
            wish.comp_quality = max.comp_quality;
            wish.comp_window_size = min.comp_window_size;
        }
        Ok(wish)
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
