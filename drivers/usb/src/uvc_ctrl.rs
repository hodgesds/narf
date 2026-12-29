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
//! Each control is read the way Linux v7.4 reads it for its V4L2 type
//! (`uvc_ctrl_mappings[]` / `uvc_ctrl_populate_cache()`):
//!
//! * **integer**: GET_MIN, GET_MAX, GET_DEF, GET_CUR, and GET_RES for the
//!   step (a device that cannot answer GET_RES gets step 1);
//! * **boolean** (the `*_AUTO` controls, auto-exposure priority, privacy):
//!   GET_CUR, and GET_DEF except for auto-exposure priority and privacy,
//!   where UVC makes it optional and Linux never asks (their default is
//!   0); a camera that stalls GET_DEF keeps its current value as the
//!   default. UVC defines no range for them;
//! * **menu**: auto exposure reads its supported modes from GET_RES (UVC 1.5
//!   §4.2.2.1.2 has no GET_MIN/GET_MAX for it) and reports V4L2 menu indexes
//!   instead of `bAutoExposureMode` bits. What a camera offers against the
//!   flicker of the power line is what it lets be set
//!   (`power_line_menu`).
//!
//! GET_INFO tells whether a control can be set.
//!
//! A UVC control may hold several V4L2 controls. Then each request goes to
//! the camera once, and the V4L2 controls are fields of the one answer; a
//! set reads the control first and leaves its other fields as they are. A
//! control has the size that UVC gives it. An answer that is shorter goes on
//! with zeroes (`uvc_query_ctrl`), and one with nothing in it is none.

use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::uvc::control::{
    ae_mode_menu_mask, power_line_menu_mask, route_control, supported_controls, ControlKind,
    GET_CUR, GET_DEF, GET_INFO, GET_MAX, GET_MIN, GET_RES,
};
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    ControlState, V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX, V4L2_CTRL_FLAG_READ_ONLY,
    V4L2_CTRL_FLAG_WRITE_ONLY,
};

const EIO: i64 = 5;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;

/// The most bytes that a standard control has: pan and tilt.
const MAX_SIZE: usize = 8;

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
    /// The bytes of the UVC control that it is in.
    pub len: u8,
    pub state: ControlState,
}

/// Issue one GET_* request for a control of `len` bytes. `None` if the
/// transfer fails or carries nothing.
async fn query<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    selector: u8,
    unit: u8,
    len: usize,
) -> Option<[u8; MAX_SIZE]> {
    let mut data = [0u8; MAX_SIZE];
    let got = pipe.get(request, selector, unit, data.get_mut(..len)?);
    let got = got.await.ok()?;
    data.get_mut(got..)?.fill(0);
    (got != 0).then_some(data)
}

/// What one UVC control answers, while its fields are read.
struct Answers<'a, P> {
    pipe: &'a P,
    unit: u8,
    selector: u8,
    len: usize,
    /// The requests that the camera had, with their answers.
    known: Vec<(u8, Option<[u8; MAX_SIZE]>)>,
}

impl<P: UvcControlPipe> Answers<'_, P> {
    async fn data(&mut self, request: u8) -> Option<[u8; MAX_SIZE]> {
        if let Some(&(_, answer)) = self.known.iter().find(|(asked, _)| *asked == request) {
            return answer;
        }
        let len = if request == GET_INFO { 1 } else { self.len };
        let answer = query(self.pipe, request, self.selector, self.unit, len).await;
        self.known.push((request, answer));
        answer
    }

    /// The field of `id` in the answer to `request`.
    async fn value(&mut self, id: ControlId, request: u8) -> Option<i32> {
        let data = self.data(request).await?;
        id.field().get(request, &data)
    }
}

/// The items of the power line menu that a camera has
/// (`uvc_ctrl_filter_plf_mapping`): one that refuses to have the filter off
/// has 50 and 60 Hz only, and one of UVC 1.5 may have the automatic choice.
/// It gets back the setting that it had. `None` if it does not tell that.
async fn power_line_menu<P: UvcControlPipe>(
    pipe: &P,
    selector: u8,
    unit: u8,
    uvc_version: u16,
) -> Option<u64> {
    let had = query(pipe, GET_CUR, selector, unit, 1).await?[0];
    if pipe.set(selector, unit, &[0]).await.is_err() {
        return Some(power_line_menu_mask(1, 2));
    }
    let auto = uvc_version >= 0x0150 && pipe.set(selector, unit, &[3]).await.is_ok();
    // The camera had this setting already, so there is nothing to do if it
    // refuses it.
    let _ = pipe.set(selector, unit, &[had]).await;
    Some(power_line_menu_mask(0, if auto { 3 } else { 2 }))
}

/// Query the hardware ranges for every control the PU/CT bitmaps advertise
/// and build the V4L2 control list from them. A control whose required
/// answers fail, whose range is inverted, or whose menu is empty is
/// skipped, never advertised with an invented range.
pub async fn query_controls<P: UvcControlPipe>(
    pipe: &P,
    uvc_version: u16,
    pu_unit_id: u8,
    pu_bitmap: u32,
    ct_unit_id: u8,
    ct_bitmap: u32,
) -> Vec<BoundUvcControl> {
    let mut out: Vec<BoundUvcControl> = Vec::new();
    let mut answers = Answers {
        pipe,
        unit: 0,
        selector: 0,
        len: 0,
        known: Vec::new(),
    };
    for id in supported_controls(pu_bitmap, ct_bitmap) {
        let Some((unit, selector)) = route_control(id, pu_unit_id, ct_unit_id) else {
            continue;
        };
        // The first of two UVC controls for one of V4L2 is the one.
        if out.iter().any(|other| other.state.id == id.v4l2_id()) {
            continue;
        }
        let len = id.spec_len();
        if (answers.unit, answers.selector) != (unit, selector) {
            answers.known.clear();
        }
        answers.unit = unit;
        answers.selector = selector;
        answers.len = usize::from(len);
        if let Some(mut state) = query_one(&mut answers, id, uvc_version).await {
            // `uvc_ctrl_get_flags`: D1 says that SET_CUR is supported. A camera
            // that doesn't answer has all that UVC gives the control.
            let info = answers.data(GET_INFO).await;
            if info.is_some_and(|info| info[0] & 2 == 0) {
                state.flags |= V4L2_CTRL_FLAG_READ_ONLY;
            }
            if !id.has_value() {
                state.flags |= V4L2_CTRL_FLAG_WRITE_ONLY;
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
    camera: &mut Answers<'_, P>,
    id: ControlId,
    uvc_version: u16,
) -> Option<ControlState> {
    let kind = id.kind();
    let mut state = ControlState::integer(id.v4l2_id(), id.name(), 0, 0, 1, 0, 0);
    state.ctrl_type = kind.v4l2_type();
    match kind {
        // UVC gives it neither a range nor a value.
        ControlKind::Integer if id == ControlId::IrisRelative => state.step = 0,
        ControlKind::Integer => {
            let mut min = camera.value(id, GET_MIN).await?;
            let max = camera.value(id, GET_MAX).await?;
            let def = camera.value(id, GET_DEF).await?;
            let cur = if id.has_value() {
                camera.value(id, GET_CUR).await?
            } else {
                0
            };
            if id.is_speed() {
                min = -max;
            }
            if min > max {
                return None;
            }
            // GET_RES (step); a device that cannot answer it gets step 1.
            let step = camera
                .value(id, GET_RES)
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
            let cur = camera.value(id, GET_CUR).await?;
            // Linux `uvc_ctrls[]` gives auto-exposure priority and privacy
            // no GET_DEF (UVC makes it optional for them) and reports a
            // default of 0; the other booleans answer it.
            let def = if matches!(id, ControlId::AePriority | ControlId::Privacy) {
                0
            } else {
                camera.value(id, GET_DEF).await.unwrap_or(cur)
            };
            state.max = 1;
            state.default = i32::from(def != 0);
            state.value = i32::from(cur != 0);
        }
        ControlKind::Menu => {
            let mask = if id == ControlId::AeMode {
                ae_mode_menu_mask(camera.value(id, GET_RES).await?)
            } else {
                power_line_menu(camera.pipe, camera.selector, camera.unit, uvc_version).await?
            };
            if mask == 0 {
                return None;
            }
            // The least and the greatest item that UVC gives the menu. The
            // auto exposure has all four, and those that the camera lacks are
            // gaps.
            let (min, max) = if id == ControlId::AeMode {
                (0, id.menu_names().len() as i32 - 1)
            } else {
                (mask.trailing_zeros() as i32, mask.ilog2() as i32)
            };
            let offered =
                |v: Option<i32>| v.filter(|&v| (min..=max).contains(&v) && mask & (1u64 << v) != 0);
            let def_raw = camera.value(id, GET_DEF).await?;
            let cur_raw = camera.value(id, GET_CUR).await?;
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
    if !control.has_value() {
        return Err(EACCES);
    }
    let data = query(pipe, GET_CUR, selector, unit, usize::from(len));
    let data = data.await.ok_or(EIO)?;
    let raw = control.field().get(GET_CUR, &data).ok_or(EIO)?;
    // A mode with no menu item passes through raw, as on Linux.
    let value = control.uvc_to_v4l2(raw).unwrap_or(raw);
    Ok(if control.kind() == ControlKind::Boolean {
        i32::from(value != 0)
    } else {
        value
    })
}

/// SET_CUR for one bound control from its (already validated) V4L2 value;
/// returns the value the device took. What else the UVC control holds stays
/// as the camera has it. The device echoes nothing on SET_CUR, so the value
/// sent is the confirmed one.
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
    let field = control.field();
    let len = usize::from(len);
    let mut data = [0u8; MAX_SIZE];
    if !field.is_whole() && control.has_value() {
        let now = query(pipe, GET_CUR, selector, unit, len);
        data = now.await.ok_or(EIO)?;
    }
    let data = data.get_mut(..len).ok_or(EIO)?;
    if !field.set(raw, data) {
        return Err(EIO);
    }
    pipe.set(selector, unit, data).await.map_err(|_| EIO)?;
    Ok(value)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_drivers_video::uvc::control::SET_CUR;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// `CT_PANTILT_ABSOLUTE_CONTROL`.
    const PAN_TILT: u8 = 0x0D;
    const POWER_LINE: u8 = 0x05;

    /// A camera with a pan and a tilt, a gain that it answers with one byte,
    /// and a power line filter that takes `filters`.
    struct Camera {
        filters: &'static [u8],
        filter: IrqSafeSpinLock<u8>,
        place: IrqSafeSpinLock<[u8; 8]>,
        asked: IrqSafeSpinLock<Vec<(u8, u8)>>,
    }

    impl Camera {
        fn new(filters: &'static [u8]) -> Self {
            Camera {
                filters,
                filter: IrqSafeSpinLock::new(2),
                place: IrqSafeSpinLock::new([5, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff]),
                asked: IrqSafeSpinLock::new(Vec::new()),
            }
        }

        fn answer(&self, request: u8, selector: u8) -> Vec<u8> {
            let place = |pan: i32, tilt: i32| {
                let mut data = pan.to_le_bytes().to_vec();
                data.extend_from_slice(&tilt.to_le_bytes());
                data
            };
            match (selector, request) {
                (_, GET_INFO) => alloc::vec![3],
                (PAN_TILT, GET_CUR) => self.place.lock().to_vec(),
                (PAN_TILT, GET_MIN) => place(-100, -50),
                (PAN_TILT, GET_MAX) => place(100, 50),
                (PAN_TILT, GET_RES) => place(1, 2),
                (PAN_TILT, _) => place(0, 0),
                (POWER_LINE, GET_CUR) => alloc::vec![*self.filter.lock()],
                (POWER_LINE, _) => alloc::vec![1],
                (_, GET_MAX) => alloc::vec![200],
                (_, GET_MIN) => alloc::vec![1],
                _ => alloc::vec![9],
            }
        }

        fn count(&self, request: u8, selector: u8) -> usize {
            let asked = self.asked.lock();
            asked.iter().filter(|&&a| a == (request, selector)).count()
        }
    }

    impl UvcControlPipe for Camera {
        async fn get(
            &self,
            request: u8,
            selector: u8,
            _unit: u8,
            buf: &mut [u8],
        ) -> Result<usize, ()> {
            self.asked.lock().push((request, selector));
            let answer = self.answer(request, selector);
            let len = answer.len().min(buf.len());
            buf[..len].copy_from_slice(&answer[..len]);
            Ok(len)
        }

        async fn set(&self, selector: u8, _unit: u8, data: &[u8]) -> Result<(), ()> {
            self.asked.lock().push((SET_CUR, selector));
            if selector == PAN_TILT {
                *self.place.lock() = data.try_into().map_err(|_| ())?;
            } else if self.filters.contains(&data[0]) {
                *self.filter.lock() = data[0];
            } else {
                return Err(());
            }
            Ok(())
        }
    }

    /// Pan and tilt come from one answer to each request, and a set of one
    /// leaves the other. An answer that is too short goes on with zeroes.
    fn smoke_uvc_fields_of_one_control() -> TestResult {
        let camera = Camera::new(&[]);
        // PU D9 is the gain, CT D11 the pan and the tilt.
        let controls = query_controls(&camera, 0x0100, 2, 1 << 9, 1, 1 << 11);
        let controls = narf_scheduler::block_on(controls);
        let found: Vec<(ControlId, i32, i32, i32, i32)> = controls
            .iter()
            .map(|c| (c.id, c.state.min, c.state.max, c.state.step, c.state.value))
            .collect();
        let expected = [
            (ControlId::Gain, 1, 200, 9, 9),
            (ControlId::PanAbsolute, -100, 100, 1, 5),
            (ControlId::TiltAbsolute, -50, 50, 2, -3),
        ];
        if found != expected {
            return TestResult::Fail("both fields must have their own range and value");
        }
        for request in [GET_CUR, GET_MIN, GET_MAX, GET_RES, GET_DEF, GET_INFO] {
            if camera.count(request, PAN_TILT) != 1 {
                return TestResult::Fail("a control must be asked once for all of its fields");
            }
        }
        let tilt = ControlId::TiltAbsolute;
        let set = narf_scheduler::block_on(set_value(&camera, tilt, 8, 2, 1, -4));
        if set != Ok(-4) || *camera.place.lock() != [5, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff] {
            return TestResult::Fail("a new tilt must leave the pan");
        }
        let zoom = get_value(&camera, ControlId::ZoomContinuous, 3, 2, 1);
        if narf_scheduler::block_on(zoom) != Err(EACCES) {
            return TestResult::Fail("a movement has no value to read");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_fields_of_one_control);

    /// The power line menu has what the camera takes, and the camera keeps
    /// its setting.
    fn smoke_uvc_power_line_menu_is_what_the_camera_takes() -> TestResult {
        // (what the camera takes, its UVC, the items, the least, the greatest)
        let cases: [(&'static [u8], u16, u64, i32, i32); 4] = [
            (&[1, 2], 0x0150, 0b0110, 1, 2),
            (&[0, 1, 2], 0x0150, 0b0111, 0, 2),
            (&[0, 1, 2, 3], 0x0100, 0b0111, 0, 2),
            (&[0, 1, 2, 3], 0x0150, 0b1111, 0, 3),
        ];
        for (filters, version, mask, min, max) in cases {
            let camera = Camera::new(filters);
            let controls = query_controls(&camera, version, 2, 1 << 10, 0, 0);
            let controls = narf_scheduler::block_on(controls);
            let [control] = controls.as_slice() else {
                return TestResult::Fail("the power line filter must be there");
            };
            let state = &control.state;
            if (state.menu_mask, state.min, state.max) != (mask, min, max) || state.value != 2 {
                return TestResult::Fail("the menu must have the items that the camera takes");
            }
            if *camera.filter.lock() != 2 {
                return TestResult::Fail("the camera must have its setting back");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_power_line_menu_is_what_the_camera_takes
    );
}
