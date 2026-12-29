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
//!   0). UVC defines no range for them;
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
//!
//! Which V4L2 controls there are is found here. What a program reads and sets is
//! up to the V4L2 layer (`drivers/video/src/unit_controls.rs`), which has each
//! control's unit and selector from here.

use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::uvc::control::{
    ae_mode_menu_mask, power_line_menu_mask, supported_controls, ControlKind, GET_CUR, GET_DEF,
    GET_INFO, GET_MAX, GET_MIN, GET_RES, SET_CUR,
};
use narf_drivers_video::uvc::quirks::known_info;
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    ControlState, INFO_ASYNCHRONOUS, INFO_AUTO_UPDATE, V4L2_CTRL_FLAG_DISABLED,
    V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX, V4L2_CTRL_FLAG_READ_ONLY, V4L2_CTRL_FLAG_WRITE_ONLY,
};

const EIO: i64 = 5;
const EACCES: i64 = 13;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const ERANGE: i64 = 34;
const EREMOTE: i64 = 66;

/// The most bytes that a standard control has: pan and tilt.
const MAX_SIZE: usize = 8;

/// The VideoControl interface's default pipe, as the control code sees it:
/// class requests addressed to one unit. A request that fails has a positive
/// errno, `EPIPE` if the camera refused it.
pub trait UvcControlPipe: Sync {
    /// Class GET_* `request` for `selector` on `unit`, reading up to
    /// `buf.len()` bytes; returns the byte count read.
    fn get<'a>(
        &'a self,
        request: u8,
        selector: u8,
        unit: u8,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, i64>> + Send + 'a;
    /// SET_CUR of `data` for `selector` on `unit`.
    fn set<'a>(
        &'a self,
        selector: u8,
        unit: u8,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), i64>> + Send + 'a;
    /// Why the camera refused the last request: GET_CUR of
    /// `VC_REQUEST_ERROR_CODE_CONTROL` of the interface itself (UVC 1.5
    /// §4.2.1.2).
    fn refusal(&self) -> impl Future<Output = Result<u8, i64>> + Send + '_;
}

/// `uvc_query_ctrl`: send the class request `request` for control `selector` of
/// `unit`, SET_CUR with `data`, and any other for as many bytes as `data` has. An
/// answer that is too short goes on with zeroes, but for GET_INFO, and one with
/// nothing in it is none. What the camera says of a request that it refuses
/// becomes the errno.
pub async fn query_ctrl<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    unit: u8,
    selector: u8,
    data: &mut [u8],
) -> Result<(), i64> {
    let error = if request == SET_CUR {
        let sent = pipe.set(selector, unit, data).await;
        match sent {
            Ok(()) => return Ok(()),
            Err(error) => error,
        }
    } else {
        let answer = pipe.get(request, selector, unit, data).await;
        match answer {
            Ok(got) if got == data.len() => return Ok(()),
            Ok(got) if got != 0 && request != GET_INFO => {
                data.get_mut(got..).ok_or(EPIPE)?.fill(0);
                return Ok(());
            }
            Ok(_) => return Err(EPIPE),
            Err(error) => error,
        }
    };
    if error != EPIPE {
        return Err(error);
    }
    Err(match pipe.refusal().await? {
        // Not ready.
        1 => EBUSY,
        // Wrong state.
        2 => EACCES,
        // Power.
        3 => EREMOTE,
        // Out of range.
        4 => ERANGE,
        // No such unit, control or request, which its descriptors promised.
        5..=7 => EIO,
        // A value that is within the range, but not one of the control's.
        8 => EINVAL,
        _ => EPIPE,
    })
}

/// A unit or terminal of a camera that has controls of the standard.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControlUnit {
    pub id: u8,
    /// It is a Camera Terminal, not a Processing Unit.
    pub terminal: bool,
    /// `bmControls`
    pub controls: u32,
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
    let answer = read(pipe, request, selector, unit, len);
    answer.await.ok()
}

/// One of the limits of a control (`uvc_ctrl_populate_cache`). If something went wrong
/// on the way, the camera is asked once more (`MAX_QUERY_RETRIES`).
async fn limit<P: UvcControlPipe>(
    camera: &mut Answers<'_, P>,
    id: ControlId,
    request: u8,
) -> Result<i32, i64> {
    let first = camera.known.iter().all(|(asked, _)| *asked != request);
    let mut data = camera.data(request).await;
    if first && data == Err(EIO) {
        camera.known.retain(|(asked, _)| *asked != request);
        data = camera.data(request).await;
    }
    id.field().get(request, &data?).ok_or(EIO)
}

/// [`query`], with the errno of a request that fails.
async fn read<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    selector: u8,
    unit: u8,
    len: usize,
) -> Result<[u8; MAX_SIZE], i64> {
    let mut data = [0u8; MAX_SIZE];
    let place = data.get_mut(..len).ok_or(EIO)?;
    query_ctrl(pipe, request, unit, selector, place).await?;
    Ok(data)
}

/// What one UVC control answers, while its fields are read.
struct Answers<'a, P> {
    pipe: &'a P,
    unit: u8,
    selector: u8,
    len: usize,
    /// The requests that the camera had, with their answers.
    known: Vec<(u8, Result<[u8; MAX_SIZE], i64>)>,
}

impl<P: UvcControlPipe> Answers<'_, P> {
    async fn data(&mut self, request: u8) -> Result<[u8; MAX_SIZE], i64> {
        if let Some(&(_, answer)) = self.known.iter().find(|(asked, _)| *asked == request) {
            return answer;
        }
        let len = if request == GET_INFO { 1 } else { self.len };
        let answer = read(self.pipe, request, self.selector, self.unit, len).await;
        self.known.push((request, answer));
        answer
    }

    /// The field of `id` in the answer to `request`.
    async fn value(&mut self, id: ControlId, request: u8) -> Option<i32> {
        let data = self.data(request).await.ok()?;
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

/// Query the hardware ranges for every control that `units` say they have, and build
/// the V4L2 control list from them, in the order of the units and of their descriptors
/// (`uvc_ctrl_init_chain`). Several of them may have one id, which is that of the first
/// for a program (`uvc_find_control`). A control whose limits the camera
/// does not tell is listed as [`disabled`], never with an invented range. One whose
/// range is inverted, or whose menu is empty, is skipped.
pub async fn query_controls<P: UvcControlPipe>(
    pipe: &P,
    uvc_version: u16,
    units: &[ControlUnit],
) -> Vec<ControlState> {
    let mut out: Vec<ControlState> = Vec::new();
    for unit in units.iter().filter(|unit| unit.id != 0) {
        let mut answers = Answers {
            pipe,
            unit: unit.id,
            selector: 0,
            len: 0,
            known: Vec::new(),
        };
        for id in unit.standard_controls() {
            let (selector, _) = id.selector_and_is_ct();
            if answers.selector != selector {
                answers.known.clear();
            }
            answers.selector = selector;
            answers.len = usize::from(id.spec_len());
            if let Some(state) = query_one(&mut answers, id, uvc_version).await {
                let state = with_flags(&mut answers, id, state).await;
                out.push(state.of(unit.id, id));
            }
        }
    }
    out
}

impl ControlUnit {
    /// Its controls that V4L2 has, as `bmControls` has them (`uvc_entity::controls`).
    fn standard_controls(&self) -> Vec<ControlId> {
        let mut ids = match self.terminal {
            true => supported_controls(0, self.controls),
            false => supported_controls(self.controls, 0),
        };
        ids.sort_by_key(|id| id.bm_controls_bit());
        ids
    }
}

/// `state` with what GET_INFO says of the control.
async fn with_flags<P: UvcControlPipe>(
    answers: &mut Answers<'_, P>,
    id: ControlId,
    mut state: ControlState,
) -> ControlState {
    // `uvc_ctrl_get_flags`: D1 says that SET_CUR is supported. A camera
    // that doesn't answer has all that UVC gives the control.
    let info = answers.data(GET_INFO).await.ok();
    if info.is_some_and(|info| info[0] & 2 == 0) {
        state.flags |= V4L2_CTRL_FLAG_READ_ONLY;
    }
    if !id.has_value() {
        state.flags |= V4L2_CTRL_FLAG_WRITE_ONLY;
    }
    if let Some([info, ..]) = info {
        state.info = info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
    }
    if id.kind() == ControlKind::Integer || id == ControlId::PowerLineFrequency {
        state.flags |= V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
    }
    state
}

/// Take what is known of `controls` in place of what the camera with the ids `ids`
/// says of them (`uvc_ctrl_fixup_flags`).
pub(crate) fn correct_flags(ids: (u16, u16), controls: &mut [ControlState]) {
    for control in controls {
        let known = control
            .place
            .and_then(|place| known_info(ids, place.unit, place.selector));
        if let Some(info) = known {
            control.flags &= !V4L2_CTRL_FLAG_READ_ONLY;
            control.info = info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
        }
    }
}

/// `__uvc_query_v4l2_ctrl`: a control whose limits the camera does not tell is there,
/// but not for use.
fn disabled(mut state: ControlState, errno: i64) -> ControlState {
    state.step = 0;
    state.flags |= V4L2_CTRL_FLAG_DISABLED;
    state.errno = errno;
    state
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
            let mut limits = [0; 3];
            for (limit_of, request) in limits.iter_mut().zip([GET_DEF, GET_MIN, GET_MAX]) {
                match limit(camera, id, request).await {
                    Ok(value) => *limit_of = value,
                    Err(errno) => return Some(disabled(state, errno)),
                }
            }
            let [def, mut min, max] = limits;
            let cur = if id.has_value() {
                camera.value(id, GET_CUR).await.unwrap_or(def)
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
            state.max = 1;
            // Linux `uvc_ctrls[]` gives auto-exposure priority and privacy
            // no GET_DEF (UVC makes it optional for them) and reports a
            // default of 0; the other booleans answer it.
            let def = if matches!(id, ControlId::AePriority | ControlId::Privacy) {
                0
            } else {
                match limit(camera, id, GET_DEF).await {
                    Ok(def) => def,
                    Err(_) => {
                        // It can be set nevertheless (`uvc_ctrl_clamp`).
                        state.flags |= V4L2_CTRL_FLAG_DISABLED;
                        return Some(state);
                    }
                }
            };
            let cur = camera.value(id, GET_CUR).await?;
            state.default = i32::from(def != 0);
            state.value = i32::from(cur != 0);
        }
        ControlKind::Menu => {
            let mask = if id == ControlId::AeMode {
                match limit(camera, id, GET_RES).await {
                    Ok(modes) => ae_mode_menu_mask(modes),
                    Err(errno) => return Some(disabled(state, errno)),
                }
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

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_drivers_video::v4l2_ioctl::Place;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// `CT_PANTILT_ABSOLUTE_CONTROL`.
    const PAN_TILT: u8 = 0x0D;
    const POWER_LINE: u8 = 0x05;

    fn processing(id: u8, controls: u32) -> ControlUnit {
        ControlUnit {
            id,
            terminal: false,
            controls,
        }
    }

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
        ) -> Result<usize, i64> {
            self.asked.lock().push((request, selector));
            let answer = self.answer(request, selector);
            let len = answer.len().min(buf.len());
            buf[..len].copy_from_slice(&answer[..len]);
            Ok(len)
        }

        async fn set(&self, selector: u8, _unit: u8, data: &[u8]) -> Result<(), i64> {
            self.asked.lock().push((SET_CUR, selector));
            if selector == PAN_TILT {
                *self.place.lock() = data.try_into().map_err(|_| EPIPE)?;
            } else if self.filters.contains(&data[0]) {
                *self.filter.lock() = data[0];
            } else {
                return Err(EPIPE);
            }
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(4)
        }
    }

    /// A control whose limits the camera does not tell is listed, and cannot be set.
    fn smoke_uvc_a_control_without_limits_is_disabled() -> TestResult {
        // Brightness, and the switch for an automatic white balance.
        let camera = Refusing(Some(7));
        let bits = 1 | 1 << 12;
        let units = [processing(2, bits)];
        let controls = narf_scheduler::block_on(query_controls(&camera, 0x0100, &units));
        let [control, switch] = controls.as_slice() else {
            return TestResult::Fail("the controls should be listed");
        };
        if switch.flags & V4L2_CTRL_FLAG_DISABLED == 0 || switch.validate(1) != Ok(1) {
            return TestResult::Fail("a switch without a default is marked, and can be set");
        }
        if control.flags & V4L2_CTRL_FLAG_DISABLED == 0 || (control.min, control.max) != (0, 0) {
            return TestResult::Fail("the control should be marked");
        }
        if control.errno == 0 || control.validate(0) != Err(control.errno) {
            return TestResult::Fail("to set it should fail as its limits did");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_a_control_without_limits_is_disabled
    );

    /// A camera that refuses everything, and has a word for why. Without one the
    /// request that asks for it fails too.
    struct Refusing(Option<u8>);

    impl UvcControlPipe for Refusing {
        async fn get(&self, request: u8, _: u8, _: u8, _: &mut [u8]) -> Result<usize, i64> {
            // This one is not refused: the answer is lost.
            if request == GET_MAX {
                Err(110)
            } else {
                Err(EPIPE)
            }
        }

        async fn set(&self, _: u8, _: u8, _: &[u8]) -> Result<(), i64> {
            Err(EPIPE)
        }

        async fn refusal(&self) -> Result<u8, i64> {
            self.0.ok_or(71)
        }
    }

    /// What the camera says of a request that it refuses becomes the errno.
    fn smoke_uvc_refused_controls_say_why() -> TestResult {
        let codes = [
            (0, EPIPE),
            (1, 16),
            (2, 13),
            (3, 66),
            (4, 34),
            (5, EIO),
            (6, EIO),
            (7, EIO),
            (8, EINVAL),
            (9, EPIPE),
            (0xff, EPIPE),
        ];
        for (code, errno) in codes {
            let camera = Refusing(Some(code));
            for request in [GET_CUR, SET_CUR] {
                let mut data = [0u8; 2];
                let refused = query_ctrl(&camera, request, 2, 4, &mut data);
                if narf_scheduler::block_on(refused) != Err(errno) {
                    return TestResult::Fail("wrong errno for what the camera says");
                }
            }
        }
        let mut data = [0u8; 2];
        let lost = query_ctrl(&Refusing(Some(4)), GET_MAX, 2, 4, &mut data);
        if narf_scheduler::block_on(lost) != Err(110) {
            return TestResult::Fail("a transfer that fails is no refusal");
        }
        let silent = query_ctrl(&Refusing(None), GET_CUR, 2, 4, &mut data);
        if narf_scheduler::block_on(silent) != Err(71) {
            return TestResult::Fail("without a reason the errno is that of the second request");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_refused_controls_say_why);

    /// Pan and tilt come from one answer to each request. An answer that is too short
    /// goes on with zeroes.
    fn smoke_uvc_fields_of_one_control() -> TestResult {
        let camera = Camera::new(&[]);
        // PU D9 is the gain, CT D11 the pan and the tilt.
        let terminal = ControlUnit {
            terminal: true,
            ..processing(1, 1 << 11)
        };
        let units = [processing(2, 1 << 9), terminal];
        let controls = query_controls(&camera, 0x0100, &units);
        let controls = narf_scheduler::block_on(controls);
        let found: Vec<(Option<Place>, i32, i32, i32, i32)> = controls
            .iter()
            .map(|c| (c.place, c.min, c.max, c.step, c.value))
            .collect();
        let at = |unit: u8, id: ControlId| Some(Place::standard(unit, id));
        let expected = [
            (at(2, ControlId::Gain), 1, 200, 9, 9),
            (at(1, ControlId::PanAbsolute), -100, 100, 1, 5),
            (at(1, ControlId::TiltAbsolute), -50, 50, 2, -3),
        ];
        if found != expected {
            return TestResult::Fail("both fields must have their own range and value");
        }
        for request in [GET_CUR, GET_MIN, GET_MAX, GET_RES, GET_DEF, GET_INFO] {
            if camera.count(request, PAN_TILT) != 1 {
                return TestResult::Fail("a control must be asked once for all of its fields");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_fields_of_one_control);

    /// A chain may have several Camera Terminals, whose controls are all there, and a
    /// unit two controls for one V4L2 id.
    fn smoke_uvc_every_unit_has_its_controls() -> TestResult {
        use ControlId::{WhiteBalanceAuto, WhiteBalanceComponentAuto, Zoom};
        let input = |id: u8| [18, 0x24, 0x02, id, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 2, 0];
        let mut chain = alloc::vec![12, 0x24, 0x05, 2, 7, 0, 0, 3, 0, 0b11_0000, 0, 0];
        chain.extend([8, 0x24, 0x04, 7, 2, 1, 4, 0]);
        chain.extend(input(1));
        chain.extend(input(4));
        let units = crate::uvc::control_units(&chain);
        let camera = Camera::new(&[]);
        let controls = narf_scheduler::block_on(query_controls(&camera, 0x0100, &units));
        let places: Vec<Option<Place>> = controls.iter().map(|c| c.place).collect();
        let expected = [
            (2, WhiteBalanceAuto),
            (2, WhiteBalanceComponentAuto),
            (1, Zoom),
            (4, Zoom),
        ];
        if places != expected.map(|(unit, id)| Some(Place::standard(unit, id))) {
            return TestResult::Fail("each unit should have the controls that it describes");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_every_unit_has_its_controls);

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
            let units = [processing(2, 1 << 10)];
            let controls = narf_scheduler::block_on(query_controls(&camera, version, &units));
            let [control] = controls.as_slice() else {
                return TestResult::Fail("the power line filter must be there");
            };
            if (control.menu_mask, control.min, control.max) != (mask, min, max)
                || control.value != 2
            {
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
