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
//! * **integer**: GET_DEF, GET_MIN, GET_MAX, and GET_RES for the step. They are
//!   listed as the camera says them, even if the least value is above the
//!   greatest;
//! * **boolean** (the `*_AUTO` controls, auto-exposure priority, privacy):
//!   GET_DEF except for auto-exposure priority and privacy,
//!   where UVC makes it optional and Linux never asks (their default is
//!   0). UVC defines no range for them;
//! * **bit mask** (what the camera adjusts by the region of interest): GET_DEF,
//!   GET_MIN and GET_MAX, which has the bits that there are;
//! * **menu**: auto exposure reads its supported modes from GET_RES (UVC 1.5
//!   §4.2.2.1.2 has no GET_MIN/GET_MAX for it) and reports V4L2 menu indexes
//!   instead of `bAutoExposureMode` bits. What a camera offers against the
//!   flicker of the power line is what it lets be set
//!   (`power_line_menu`).
//!
//! GET_INFO tells whether a control can be read and set, and whether it changes by
//! itself.
//!
//! A UVC control may hold several V4L2 controls. Then each request goes to
//! the camera once, and the V4L2 controls are fields of the one answer. A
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
    V4L2_CTRL_FLAG_HAS_PAYLOAD, V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX, V4L2_CTRL_FLAG_READ_ONLY,
    V4L2_CTRL_FLAG_WRITE_ONLY,
};

const EIO: i64 = 5;
const EACCES: i64 = 13;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const ERANGE: i64 = 34;
const EREMOTE: i64 = 66;

/// The most bytes that a standard control has: the region of interest.
const MAX_SIZE: usize = 10;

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

/// Query the hardware ranges for every control that `units` of the camera with the ids
/// `ids` say they have, and build the V4L2 control list from them, in the order of the
/// units and of their descriptors (`uvc_ctrl_init_chain`). Several of them may have one
/// id, which is that of the first for a program (`uvc_find_control`). A control whose
/// limits the camera does not tell is listed as disabled, never with an invented
/// range.
pub async fn query_controls<P: UvcControlPipe>(
    pipe: &P,
    uvc_version: u16,
    ids: (u16, u16),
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
            // What the camera says wrongly is known.
            let info = match known_info(ids, unit.id, selector) {
                Some(info) => Some(info),
                None => answers.data(GET_INFO).await.ok().map(|info| info[0]),
            };
            if let Some(state) = query_one(&mut answers, id, uvc_version).await {
                out.push(with_flags(id, state, info).of(unit.id, id));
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

/// `uvc_ctrl_get_flags`: `state` with what GET_INFO says of the control, `info`. If the
/// camera does not answer that, the control can do all that UVC gives it.
fn with_flags(id: ControlId, mut state: ControlState, info: Option<u8>) -> ControlState {
    const CAP_GET: u8 = 1 << 0;
    const CAP_SET: u8 = 1 << 1;
    let mut usual = CAP_SET;
    if id.has_value() {
        usual |= CAP_GET;
    }
    if id.changes_by_itself() {
        usual |= INFO_AUTO_UPDATE;
    }
    let info = info.unwrap_or(usual);
    if info & CAP_GET == 0 {
        state.flags |= V4L2_CTRL_FLAG_WRITE_ONLY;
    }
    if info & CAP_SET == 0 {
        state.flags |= V4L2_CTRL_FLAG_READ_ONLY;
    }
    state.info = info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
    // UVC has GET_MIN and GET_MAX for these alone.
    let ranged = matches!(
        id.kind(),
        ControlKind::Integer | ControlKind::Bitmask | ControlKind::Rect
    );
    if ranged && id != ControlId::IrisRelative {
        state.flags |= V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
    }
    state
}

/// `__uvc_query_v4l2_ctrl`: a control whose limits the camera does not tell is there,
/// but marked. A request that needs them fails with `errno`.
fn disabled(mut state: ControlState, errno: i64) -> ControlState {
    state.step = 0;
    state.flags |= V4L2_CTRL_FLAG_DISABLED;
    state.errno = errno;
    state
}

/// `__uvc_queryctrl_boundaries`: what the camera says of the limits of control `id`.
/// `None` for a power line filter that does not tell its setting.
async fn query_one<P: UvcControlPipe>(
    camera: &mut Answers<'_, P>,
    id: ControlId,
    uvc_version: u16,
) -> Option<ControlState> {
    let kind = id.kind();
    let mut state = ControlState::integer(id.v4l2_id(), id.name(), 0, 0, 0, 0, 0);
    state.ctrl_type = kind.v4l2_type();
    state.menu = id.menu_names();
    if id == ControlId::PowerLineFrequency {
        let menu = power_line_menu(camera.pipe, camera.selector, camera.unit, uvc_version);
        state.menu_mask = menu.await?;
    }
    // Which limits UVC gives the control (`uvc_ctrls`).
    let requests: &[u8] = match kind {
        ControlKind::Integer if id == ControlId::IrisRelative => &[],
        ControlKind::Integer => &[GET_DEF, GET_MIN, GET_MAX, GET_RES],
        ControlKind::Boolean if matches!(id, ControlId::AePriority | ControlId::Privacy) => &[],
        ControlKind::Menu if id == ControlId::AeMode => &[GET_DEF, GET_RES],
        ControlKind::Boolean | ControlKind::Menu => &[GET_DEF],
        ControlKind::Bitmask => &[GET_DEF, GET_MIN, GET_MAX],
        // Its limits have the same form as its value, and are asked for with it.
        ControlKind::Rect => {
            state.flags |= V4L2_CTRL_FLAG_HAS_PAYLOAD;
            return Some(state);
        }
    };
    let mut answers = [0; 4];
    for (answer, request) in answers.iter_mut().zip(requests) {
        match limit(camera, id, *request).await {
            Ok(value) => *answer = value,
            Err(errno) => return Some(disabled(state, errno)),
        }
    }
    let [def, ..] = answers;
    // A mode with no menu item is as the camera says it.
    state.default = id.uvc_to_v4l2(def).unwrap_or(def);
    match kind {
        ControlKind::Integer => {
            let [_, min, max, step] = answers;
            state.min = if id.is_speed() { -max } else { min };
            state.max = max;
            state.step = step;
        }
        ControlKind::Boolean => (state.max, state.step) = (1, 1),
        // The bits that the camera has (`uvc_get_ctrl_bitmap`).
        ControlKind::Bitmask => state.max = answers[2],
        ControlKind::Rect => {}
        ControlKind::Menu => {
            state.step = 1;
            if id == ControlId::AeMode {
                // The auto exposure has all four items, and those that the camera lacks
                // are gaps.
                state.menu_mask = ae_mode_menu_mask(answers[1]);
                state.max = id.menu_names().len() as i32 - 1;
            } else {
                state.min = state.menu_mask.trailing_zeros() as i32;
                state.max = state.menu_mask.ilog2() as i32;
            }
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
        let controls = narf_scheduler::block_on(query_controls(&camera, 0x0100, (0, 0), &units));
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
        let controls = query_controls(&camera, 0x0100, (0, 0), &units);
        let controls = narf_scheduler::block_on(controls);
        let found: Vec<(Option<Place>, i32, i32, i32)> = controls
            .iter()
            .map(|c| (c.place, c.min, c.max, c.step))
            .collect();
        let at = |unit: u8, id: ControlId| Some(Place::standard(unit, id));
        let expected = [
            (at(2, ControlId::Gain), 1, 200, 9),
            (at(1, ControlId::PanAbsolute), -100, 100, 1),
            (at(1, ControlId::TiltAbsolute), -50, 50, 2),
        ];
        if found != expected {
            return TestResult::Fail("both fields must have their own range");
        }
        if camera.count(GET_CUR, PAN_TILT) != 0 {
            return TestResult::Fail("nobody wants to know the value yet");
        }
        for request in [GET_MIN, GET_MAX, GET_RES, GET_DEF, GET_INFO] {
            if camera.count(request, PAN_TILT) != 1 {
                return TestResult::Fail("a control must be asked once for all of its fields");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_fields_of_one_control);

    /// A camera that answers each request for a control with the same value.
    struct Limits([(u8, u32); 4]);

    impl UvcControlPipe for Limits {
        async fn get(&self, request: u8, _: u8, _: u8, buf: &mut [u8]) -> Result<usize, i64> {
            let found = self.0.iter().find(|(asked, _)| *asked == request);
            let value = found.ok_or(EPIPE)?.1.to_le_bytes();
            let len = buf.len().min(value.len());
            buf[..len].copy_from_slice(&value[..len]);
            Ok(len)
        }

        async fn set(&self, _: u8, _: u8, _: &[u8]) -> Result<(), i64> {
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(4)
        }
    }

    /// `__uvc_queryctrl_boundaries` and `uvc_ctrl_clamp`: a control has the limits that
    /// the camera says, whatever they are.
    fn smoke_uvc_limits_are_as_the_camera_says_them() -> TestResult {
        let gain = |limits: [(u8, u32); 4]| {
            let units = [processing(2, 1 << 9)];
            let camera = Limits(limits);
            let controls = query_controls(&camera, 0x0100, (0, 0), &units);
            narf_scheduler::block_on(controls).first().copied()
        };
        let inverted = [(GET_DEF, 7), (GET_MIN, 10), (GET_MAX, 5), (GET_RES, 0)];
        let Some(control) = gain(inverted) else {
            return TestResult::Fail("a control with an inverted range is listed");
        };
        let limits = (control.min, control.max, control.step, control.default);
        if limits != (10, 5, 0, 7) || control.flags & V4L2_CTRL_FLAG_DISABLED != 0 {
            return TestResult::Fail("the range should be the camera's");
        }
        // The camera does not answer to GET_INFO, so the control can do all.
        if control.flags & (V4L2_CTRL_FLAG_READ_ONLY | V4L2_CTRL_FLAG_WRITE_ONLY) != 0 {
            return TestResult::Fail("without GET_INFO the control has what UVC gives it");
        }
        if [3, 5, 7, 12].map(|value| control.validate(value)) != [Ok(10), Ok(5), Ok(5), Ok(5)] {
            return TestResult::Fail("a value should be held to that range as in Linux");
        }
        // The step is one of the limits.
        let stepless = [(GET_DEF, 7), (GET_MIN, 1), (GET_MAX, 9), (GET_INFO, 3)];
        let state = gain(stepless);
        if state.is_none_or(|c| c.errno != ERANGE || c.flags & V4L2_CTRL_FLAG_DISABLED == 0) {
            return TestResult::Fail("a control whose step is refused should be marked");
        }
        // All of the bits count without a sign.
        let units = [ControlUnit {
            terminal: true,
            ..processing(1, 1 << 3)
        }];
        let wide = [
            (GET_DEF, 7),
            (GET_MIN, 1),
            (GET_MAX, u32::MAX),
            (GET_RES, 1),
        ];
        let camera = Limits(wide);
        let controls = query_controls(&camera, 0x0100, (0, 0), &units);
        let controls = narf_scheduler::block_on(controls);
        let time = controls.first().map(|c| (c.max, c.validate(500)));
        if time != Some((-1, Ok(500))) {
            return TestResult::Fail("the greatest exposure time has no sign");
        }
        // The region of interest has a rectangle and a bit mask.
        let units = [ControlUnit {
            terminal: true,
            ..processing(1, 1 << 21)
        }];
        let controls = query_controls(&camera, 0x0150, (0, 0), &units);
        let controls = narf_scheduler::block_on(controls);
        let payloads = controls
            .iter()
            .map(|c| c.flags & V4L2_CTRL_FLAG_HAS_PAYLOAD);
        if !payloads.eq([V4L2_CTRL_FLAG_HAS_PAYLOAD, 0]) {
            return TestResult::Fail("the region of interest has two controls");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_limits_are_as_the_camera_says_them
    );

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
        let controls = narf_scheduler::block_on(query_controls(&camera, 0x0100, (0, 0), &units));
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
            let controls =
                narf_scheduler::block_on(query_controls(&camera, version, (0, 0), &units));
            let [control] = controls.as_slice() else {
                return TestResult::Fail("the power line filter must be there");
            };
            if (control.menu_mask, control.min, control.max) != (mask, min, max) {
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
