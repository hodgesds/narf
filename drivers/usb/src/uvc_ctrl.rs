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
//! The camera tells the limits of a control when a request first needs them, by those
//! requests that Linux v7.4 has for it (`uvc_ctrls[]`, [`limit_requests`]):
//!
//! * **integer**: GET_DEF, GET_MIN, GET_MAX, and GET_RES for the step;
//! * **boolean** (the `*_AUTO` controls, auto-exposure priority, privacy):
//!   GET_DEF except for auto-exposure priority and privacy,
//!   where UVC makes it optional and Linux never asks (their default is
//!   0). UVC defines no range for them;
//! * **bit mask** (what the camera adjusts by the region of interest): GET_DEF,
//!   GET_MIN and GET_MAX, which has the bits that there are;
//! * **menu**: auto exposure tells its modes by GET_RES (UVC 1.5
//!   §4.2.2.1.2 has no GET_MIN/GET_MAX for it). What a camera offers against the
//!   flicker of the power line is what it lets be set
//!   (`power_line_menu`), which is tried here.
//!
//! GET_INFO tells whether a control can be read and set, and whether it changes by
//! itself.
//!
//! A UVC control may hold several V4L2 controls. Then each request goes to
//! the camera once, and the V4L2 controls are fields of the one answer. A
//! control has the size that UVC gives it. An answer that is shorter goes on
//! with zeroes (`uvc_query_ctrl`), and one with nothing in it is none.
//!
//! Which V4L2 controls there are is found here. Their limits, and what a program reads
//! and sets, are up to the V4L2 layer (`drivers/video/src/unit_controls.rs`), which has
//! each control's unit and selector from here.

use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::uvc::control::{
    power_line_menu_mask, supported_controls, ControlKind, GET_CUR, GET_INFO, SET_CUR,
};
use narf_drivers_video::uvc::quirks::known_info;
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    ControlState, ASK_DEF, ASK_MAX, ASK_MIN, ASK_RES, INFO_ASYNCHRONOUS, INFO_AUTO_UPDATE,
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

/// Issue one GET_* request for a control of one byte. `None` if the transfer fails or
/// carries nothing.
async fn query<P: UvcControlPipe>(pipe: &P, request: u8, selector: u8, unit: u8) -> Option<u8> {
    let mut data = [0u8];
    let answer = query_ctrl(pipe, request, unit, selector, &mut data).await;
    answer.ok().map(|()| data[0])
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
    let had = query(pipe, GET_CUR, selector, unit).await?;
    if pipe.set(selector, unit, &[0]).await.is_err() {
        return Some(power_line_menu_mask(1, 2));
    }
    let auto = uvc_version >= 0x0150 && pipe.set(selector, unit, &[3]).await.is_ok();
    // The camera had this setting already, so there is nothing to do if it
    // refuses it.
    let _ = pipe.set(selector, unit, &[had]).await;
    Some(power_line_menu_mask(0, if auto { 3 } else { 2 }))
}

/// The V4L2 controls that `units` of the camera with the ids `ids` say they have, in the
/// order of the units and of their descriptors (`uvc_ctrl_init_chain`), each with what
/// GET_INFO says of it. Several of them may have one id, which is that of the first for a
/// program (`uvc_find_control`). The camera is not asked for the limits: the V4L2 layer
/// does that when a request first needs them.
pub async fn query_controls<P: UvcControlPipe>(
    pipe: &P,
    uvc_version: u16,
    ids: (u16, u16),
    units: &[ControlUnit],
) -> Vec<ControlState> {
    let mut out: Vec<ControlState> = Vec::new();
    for unit in units.iter().filter(|unit| unit.id != 0) {
        // The last selector, and what the camera said of it.
        let mut said = (0, None);
        for id in unit.standard_controls() {
            let (selector, _) = id.selector_and_is_ct();
            if said.0 != selector {
                // What the camera says wrongly is known.
                let info = match known_info(ids, unit.id, selector) {
                    Some(info) => Some(info),
                    None => query(pipe, GET_INFO, selector, unit.id).await,
                };
                said = (selector, info);
            }
            let mut state = described(id);
            if id == ControlId::PowerLineFrequency {
                // One that does not tell its setting is left out.
                let menu = power_line_menu(pipe, selector, unit.id, uvc_version).await;
                let Some(menu) = menu.filter(|menu| *menu != 0) else {
                    continue;
                };
                state.menu_mask = menu;
                state.min = menu.trailing_zeros() as i32;
                state.max = menu.ilog2() as i32;
            }
            out.push(with_flags(id, state, said.1).of(unit.id, id));
        }
    }
    out
}

/// Which selector each bit of `bmControls` of a Camera Terminal and of a Processing Unit
/// stands for (`uvc_ctrls`), 0 for one without a control.
const TERMINAL_SELECTORS: [u8; 22] = [
    1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 8, 17, 0, 0, 20,
];
const PROCESSING_SELECTORS: [u8; 18] = [
    2, 3, 6, 7, 8, 9, 10, 12, 1, 4, 5, 16, 11, 13, 14, 15, 17, 18,
];

/// What `uvc_ctrl_init_ctrl` has the log say of the standard controls of `units`, of the
/// camera at `path`: each control that UVC names, and the V4L2 controls among `controls`
/// that are its fields.
pub(crate) fn tell_controls(path: &str, units: &[ControlUnit], controls: &[ControlState]) {
    use narf_drivers_video::trace::{is_on, Flag, Guid};
    use narf_drivers_video::v4l2_ioctl::{control_name, standard_guid};
    if !is_on(Flag::Control) {
        return;
    }
    for unit in units.iter().filter(|unit| unit.id != 0) {
        let selectors = match unit.terminal {
            true => &TERMINAL_SELECTORS[..],
            false => &PROCESSING_SELECTORS[..],
        };
        let guid = standard_guid(unit.terminal);
        let guid = Guid(&guid);
        for (bit, selector) in selectors.iter().enumerate() {
            if *selector == 0 || unit.controls & (1 << bit) == 0 {
                continue;
            }
            narf_drivers_video::uvc_dbg!(
                Control,
                "Added control {guid}/{selector} to device {path} entity {}",
                unit.id
            );
            let fields = controls.iter().filter(|control| {
                let place = control.place;
                place.is_some_and(|place| (place.unit, place.selector) == (unit.id, *selector))
            });
            for field in fields {
                narf_drivers_video::uvc_dbg!(
                    Control,
                    "Adding mapping '{}' to control {guid}/{selector}",
                    control_name(field.id)
                );
            }
        }
    }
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

/// The requests by which UVC has a control tell its limits (`UVC_CTRL_FLAG_GET_DEF` and
/// the like in `uvc_ctrls`).
fn limit_requests(id: ControlId) -> u8 {
    match (id, id.kind()) {
        (ControlId::IrisRelative | ControlId::AePriority | ControlId::Privacy, _) => 0,
        (ControlId::AeMode, _) => ASK_DEF | ASK_RES,
        (_, ControlKind::Integer) => ASK_DEF | ASK_MIN | ASK_MAX | ASK_RES,
        (_, ControlKind::Boolean | ControlKind::Menu) => ASK_DEF,
        (_, ControlKind::Bitmask | ControlKind::Rect) => ASK_DEF | ASK_MIN | ASK_MAX,
    }
}

/// Control `id`, as far as UVC says what it is.
fn described(id: ControlId) -> ControlState {
    let mut state = ControlState::integer(id.v4l2_id(), id.name(), 0, 0, 0, 0, 0);
    state.ctrl_type = id.kind().v4l2_type();
    state.menu = id.menu_names();
    state.asks = limit_requests(id);
    match id.kind() {
        ControlKind::Boolean => (state.max, state.step) = (1, 1),
        ControlKind::Menu => {
            state.step = 1;
            state.max = state.menu.len() as i32 - 1;
            state.menu_mask = (1 << state.menu.len()) - 1;
        }
        ControlKind::Rect => state.flags |= V4L2_CTRL_FLAG_HAS_PAYLOAD,
        ControlKind::Integer | ControlKind::Bitmask => {}
    }
    state
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_drivers_video::uvc::control::GET_MAX;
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

    /// A camera whose power line filter takes `filters`, and which tells what each control
    /// can do.
    struct Camera {
        filters: &'static [u8],
        filter: IrqSafeSpinLock<u8>,
        asked: IrqSafeSpinLock<Vec<(u8, u8)>>,
    }

    impl Camera {
        fn new(filters: &'static [u8]) -> Self {
            Camera {
                filters,
                filter: IrqSafeSpinLock::new(2),
                asked: IrqSafeSpinLock::new(Vec::new()),
            }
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
            *buf.first_mut().ok_or(EPIPE)? = match (request, selector) {
                (GET_INFO, _) => 3,
                (GET_CUR, POWER_LINE) => *self.filter.lock(),
                _ => return Err(EPIPE),
            };
            Ok(1)
        }

        async fn set(&self, selector: u8, _unit: u8, data: &[u8]) -> Result<(), i64> {
            self.asked.lock().push((SET_CUR, selector));
            if !self.filters.contains(&data[0]) {
                return Err(EPIPE);
            }
            *self.filter.lock() = data[0];
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(4)
        }
    }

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

    /// Pan and tilt are fields of one control, of which the camera is asked once what it
    /// can do. It is not asked for limits before a program needs them.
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
        let found: Vec<(Option<Place>, u8)> = controls.iter().map(|c| (c.place, c.asks)).collect();
        let all = ASK_DEF | ASK_MIN | ASK_MAX | ASK_RES;
        let expected = [
            (2, ControlId::Gain),
            (1, ControlId::PanAbsolute),
            (1, ControlId::TiltAbsolute),
        ];
        if found != expected.map(|(unit, id)| (Some(Place::standard(unit, id)), all)) {
            return TestResult::Fail("each field should be a control that has its limits asked");
        }
        const GAIN: u8 = 0x04;
        if *camera.asked.lock() != [(GET_INFO, GAIN), (GET_INFO, PAN_TILT)] {
            return TestResult::Fail("each UVC control should be asked for GET_INFO alone, once");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_fields_of_one_control);

    /// `uvc_ctrls`: by which requests a control tells its limits, and what it can do if the
    /// camera does not answer to GET_INFO.
    fn smoke_uvc_controls_are_what_uvc_gives_them() -> TestResult {
        // The auto exposure and its priority, and the region of interest, which has a
        // rectangle and a bit mask.
        let units = [ControlUnit {
            terminal: true,
            ..processing(1, 1 << 1 | 1 << 2 | 1 << 21)
        }];
        let camera = Refusing(Some(7));
        let controls = query_controls(&camera, 0x0150, (0, 0), &units);
        let controls = narf_scheduler::block_on(controls);
        let asks: Vec<u8> = controls.iter().map(|c| c.asks).collect();
        let range = ASK_DEF | ASK_MIN | ASK_MAX;
        if asks != [ASK_DEF | ASK_RES, 0, range, range] {
            return TestResult::Fail("each control should be asked for what UVC gives it");
        }
        let cannot = V4L2_CTRL_FLAG_READ_ONLY | V4L2_CTRL_FLAG_WRITE_ONLY;
        if controls.iter().any(|c| c.flags & cannot != 0) {
            return TestResult::Fail("without GET_INFO the control has what UVC gives it");
        }
        let payloads = controls
            .iter()
            .map(|c| c.flags & V4L2_CTRL_FLAG_HAS_PAYLOAD);
        if !payloads.eq([0, 0, V4L2_CTRL_FLAG_HAS_PAYLOAD, 0]) {
            return TestResult::Fail("only the rectangle is no number");
        }
        let modes = controls.first().map(|c| (c.min, c.max, c.menu_mask));
        if modes != Some((0, 3, 0b1111)) {
            return TestResult::Fail("the menu has all modes before the camera says otherwise");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_controls_are_what_uvc_gives_them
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
