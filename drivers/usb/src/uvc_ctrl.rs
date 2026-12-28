// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UVC Processing Unit and Camera Terminal controls over any VideoControl
//! EP0 path.
//!
//! Both camera drivers use this: the built-in binder over its own xHCI
//! transport ([`crate::uvc`]), and the loadable `uvcvideo.ko` through the
//! control relay of its module-backed node ([`crate::module_video`]), where
//! the module carries each class request to the camera. Either way the
//! kernel decides which requests to send and turns the answers into the
//! V4L2 control list, so both nodes advertise the same controls.
//!
//! Each control is read the way Linux `uvc_ctrl.c` reads it for its V4L2
//! type (`uvc_ctrl_mappings[]` / `uvc_ctrl_populate_cache()`):
//!
//! * **integer**: GET_MIN, GET_MAX, GET_DEF, GET_CUR, and GET_RES for the
//!   step (a device that cannot answer GET_RES gets step 1);
//! * **boolean** (the `*_AUTO` controls, auto-exposure priority, privacy):
//!   GET_CUR, and GET_DEF except for auto-exposure priority and privacy,
//!   where UVC makes it optional and Linux never asks (their default is
//!   0); a camera that stalls GET_DEF keeps its current value as the
//!   default. UVC defines no range for them, and a camera may stall
//!   GET_MIN, which used to drop these controls altogether;
//! * **menu**: the range is the whole V4L2 menu, as Linux
//!   `__uvc_query_v4l2_ctrl()` reports it, and the items the camera offers
//!   form the menu mask. Auto exposure reads its supported modes from
//!   GET_RES (UVC 1.5 §4.2.2.1.2 has no GET_MIN/GET_MAX for it) and reports
//!   V4L2 menu indexes instead of `bAutoExposureMode` bits; power-line
//!   frequency reads GET_MIN/GET_MAX for its items, falling back to the UVC
//!   1.1 set (disabled, 50 Hz, 60 Hz) when the camera answers neither.
//!
//! GET_INFO tells whether a control can be set.
//!
//! The payload length comes from GET_LEN when the camera answers it, and
//! from the UVC 1.5 control tables when it does not (UVC requires GET_LEN
//! only of extension units; Linux never asks for standard controls).

use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::uvc::control::{
    ae_mode_menu_mask, decode_control_value, encode_control_value, power_line_menu_mask,
    route_control, supported_controls, ControlKind, GET_CUR, GET_DEF, GET_INFO, GET_LEN, GET_MAX,
    GET_MIN, GET_RES,
};
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    ControlState, V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX, V4L2_CTRL_FLAG_READ_ONLY,
};

const EIO: i64 = 5;
const EINVAL: i64 = 22;

/// The VideoControl interface's default pipe, as the control code sees it:
/// class requests addressed to one unit.
pub trait UvcControlPipe: Sync {
    /// Class GET_* `request` for `selector` on `unit`, reading up to
    /// `buf.len()` bytes; returns the byte count read.
    fn get<'a>(
        &'a self,
        request: u8,
        selector: u8,
        unit: u8,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, ()>> + Send + 'a;
    /// SET_CUR of `data` for `selector` on `unit`.
    fn set<'a>(
        &'a self,
        selector: u8,
        unit: u8,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), ()>> + Send + 'a;
}

/// One descriptor-advertised control with its hardware-reported
/// range, ready to install as a V4L2 [`ControlState`].
#[derive(Debug, Clone, Copy)]
pub struct BoundUvcControl {
    pub id: ControlId,
    /// Payload length in bytes (1, 2, or 4).
    pub len: u8,
    pub state: ControlState,
}

/// Issue one GET_* request and return exactly `len` payload bytes. `None`
/// on transfer failure or a short read.
async fn query<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    selector: u8,
    unit: u8,
    len: usize,
) -> Option<Vec<u8>> {
    let mut buf = alloc::vec![0u8; len];
    let n = pipe.get(request, selector, unit, &mut buf).await.ok()?;
    if n < len {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

/// GET_* decoded to an integer at the control's length.
async fn query_value<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    selector: u8,
    unit: u8,
    len: u8,
) -> Option<i32> {
    let bytes = query(pipe, request, selector, unit, usize::from(len)).await?;
    decode_control_value(&bytes)
}

/// The payload length of one control: the GET_LEN answer when the camera
/// gives one, else the UVC table size. `None` when GET_LEN names a length
/// no single V4L2 integer can carry.
async fn control_len<P: UvcControlPipe>(
    pipe: &P,
    id: ControlId,
    selector: u8,
    unit: u8,
) -> Option<u8> {
    match query(pipe, GET_LEN, selector, unit, 2).await {
        Some(bytes) => {
            let len = u16::from_le_bytes([bytes[0], bytes[1]]);
            matches!(len, 1 | 2 | 4).then_some(len as u8)
        }
        None => Some(id.spec_len()),
    }
}

/// Query the hardware ranges for every control the PU/CT bitmaps advertise
/// and build the V4L2 control list from them. A control whose required
/// answers fail, whose range is inverted, or whose menu is empty is
/// skipped, never advertised with an invented range.
pub async fn query_controls<P: UvcControlPipe>(
    pipe: &P,
    pu_unit_id: u8,
    pu_bitmap: u32,
    ct_unit_id: u8,
    ct_bitmap: u32,
) -> Vec<BoundUvcControl> {
    let mut out = Vec::new();
    for id in supported_controls(pu_bitmap, ct_bitmap) {
        let Some((unit, selector)) = route_control(id, pu_unit_id, ct_unit_id) else {
            continue;
        };
        let Some(len) = control_len(pipe, id, selector, unit).await else {
            continue;
        };
        if let Some(mut state) = query_one(pipe, id, selector, unit, len).await {
            // `uvc_ctrl_get_flags`: D1 says that SET_CUR is supported. A camera
            // that doesn't answer has all that UVC gives the control.
            let info = query(pipe, GET_INFO, selector, unit, 1).await;
            if info.is_some_and(|info| info[0] & 2 == 0) {
                state.flags |= V4L2_CTRL_FLAG_READ_ONLY;
            }
            if id.kind() == ControlKind::Integer || id == ControlId::PowerLineFrequency {
                state.flags |= V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
            }
            out.push(BoundUvcControl { id, len, state });
        }
    }
    out
}

async fn query_one<P: UvcControlPipe>(
    pipe: &P,
    id: ControlId,
    selector: u8,
    unit: u8,
    len: u8,
) -> Option<ControlState> {
    let kind = id.kind();
    let mut state = ControlState::integer(id.v4l2_id(), id.name(), 0, 0, 1, 0, 0);
    state.ctrl_type = kind.v4l2_type();
    match kind {
        ControlKind::Integer => {
            let min = query_value(pipe, GET_MIN, selector, unit, len).await?;
            let max = query_value(pipe, GET_MAX, selector, unit, len).await?;
            let def = query_value(pipe, GET_DEF, selector, unit, len).await?;
            let cur = query_value(pipe, GET_CUR, selector, unit, len).await?;
            if min > max {
                return None;
            }
            // GET_RES (step); a device that cannot answer it gets step 1.
            let step = query_value(pipe, GET_RES, selector, unit, len)
                .await
                .filter(|&s| s > 0)
                .unwrap_or(1);
            state.min = min;
            state.max = max;
            state.step = step;
            state.default = def;
            state.value = cur.clamp(min, max);
        }
        ControlKind::Boolean => {
            let cur = query_value(pipe, GET_CUR, selector, unit, len).await?;
            // Linux `uvc_ctrls[]` gives auto-exposure priority and privacy
            // no GET_DEF (UVC makes it optional for them) and reports a
            // default of 0; the other booleans answer it.
            let def = if matches!(id, ControlId::AePriority | ControlId::Privacy) {
                0
            } else {
                query_value(pipe, GET_DEF, selector, unit, len)
                    .await
                    .unwrap_or(cur)
            };
            state.max = 1;
            state.default = i32::from(def != 0);
            state.value = i32::from(cur != 0);
        }
        ControlKind::Menu => {
            let mask = if id == ControlId::AeMode {
                ae_mode_menu_mask(query_value(pipe, GET_RES, selector, unit, len).await?)
            } else {
                let min = query_value(pipe, GET_MIN, selector, unit, len).await;
                let max = query_value(pipe, GET_MAX, selector, unit, len).await;
                match (min, max) {
                    (Some(min), Some(max)) if min <= max => power_line_menu_mask(min, max),
                    _ => power_line_menu_mask(0, 2),
                }
            };
            if mask == 0 {
                return None;
            }
            let min = 0;
            let max = id.menu_names().len() as i32 - 1;
            let offered =
                |v: Option<i32>| v.filter(|&v| (min..=max).contains(&v) && mask & (1u64 << v) != 0);
            let def_raw = query_value(pipe, GET_DEF, selector, unit, len).await?;
            let cur_raw = query_value(pipe, GET_CUR, selector, unit, len).await?;
            // An unoffered default falls back to the first offered item.
            let def = offered(id.uvc_to_v4l2(def_raw)).unwrap_or(mask.trailing_zeros() as i32);
            state.min = min;
            state.max = max;
            state.default = def;
            state.value = offered(id.uvc_to_v4l2(cur_raw)).unwrap_or(def);
            state.menu_mask = mask;
            state.menu = id.menu_names();
        }
    }
    Some(state)
}

/// GET_CUR for one bound control, as the V4L2 value. `Err` carries the
/// positive errno the ioctl fails with.
pub async fn get_value<P: UvcControlPipe>(
    pipe: &P,
    control: ControlId,
    len: u8,
    pu_unit_id: u8,
    ct_unit_id: u8,
) -> Result<i32, i64> {
    let (unit, selector) = route_control(control, pu_unit_id, ct_unit_id).ok_or(EIO)?;
    let raw = query_value(pipe, GET_CUR, selector, unit, len)
        .await
        .ok_or(EIO)?;
    // A mode with no menu item passes through raw, as on Linux.
    let value = control.uvc_to_v4l2(raw).unwrap_or(raw);
    Ok(if control.kind() == ControlKind::Boolean {
        i32::from(value != 0)
    } else {
        value
    })
}

/// SET_CUR for one bound control from its (already validated) V4L2 value;
/// returns the value the device took. The device echoes nothing on
/// SET_CUR, so the value sent is the confirmed one.
pub async fn set_value<P: UvcControlPipe>(
    pipe: &P,
    control: ControlId,
    len: u8,
    pu_unit_id: u8,
    ct_unit_id: u8,
    value: i32,
) -> Result<i32, i64> {
    let (unit, selector) = route_control(control, pu_unit_id, ct_unit_id).ok_or(EIO)?;
    let raw = control.v4l2_to_uvc(value).ok_or(EINVAL)?;
    let mut payload = [0u8; 4];
    if !encode_control_value(raw, len, &mut payload) {
        return Err(EIO);
    }
    pipe.set(selector, unit, &payload[..usize::from(len)])
        .await
        .map_err(|_| EIO)?;
    Ok(value)
}
