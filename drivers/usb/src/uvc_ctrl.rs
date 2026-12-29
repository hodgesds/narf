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

use alloc::vec::Vec;
use core::future::Future;

use narf_drivers_video::uvc::control::{
    ae_mode_menu_mask, power_line_menu_mask, route_control, supported_controls, ControlKind,
    GET_CUR, GET_DEF, GET_INFO, GET_MAX, GET_MIN, GET_RES, SET_CUR,
};
use narf_drivers_video::uvc::quirks::known_info;
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    Committed, ControlState, INFO_ASYNCHRONOUS, INFO_AUTO_UPDATE, V4L2_CTRL_FLAG_DISABLED,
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
    let answer = read(pipe, request, selector, unit, len);
    answer.await.ok()
}

/// One of the limits of a control (`uvc_ctrl_populate_cache`). A camera that does not
/// tell is asked once more, and says why.
async fn limit<P: UvcControlPipe>(
    camera: &mut Answers<'_, P>,
    id: ControlId,
    request: u8,
) -> Result<i32, i64> {
    if let Some(value) = camera.value(id, request).await {
        return Ok(value);
    }
    let again = read(
        camera.pipe,
        request,
        camera.selector,
        camera.unit,
        camera.len,
    );
    let data = again.await?;
    camera.known.retain(|(asked, _)| *asked != request);
    camera.known.push((request, Some(data)));
    id.field().get(request, &data).ok_or(EIO)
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
/// and build the V4L2 control list from them. A control whose limits the camera
/// does not tell is listed as [`disabled`], never with an invented range. One whose
/// range is inverted, or whose menu is empty, is skipped.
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
            if let Some([info, ..]) = info {
                state.info = info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
            }
            if id.kind() == ControlKind::Integer || id == ControlId::PowerLineFrequency {
                state.flags |= V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
            }
            out.push(BoundUvcControl { id, len, state });
        }
    }
    out
}

/// Take what is known of the controls `bound` of units `pu` and `ct` in place of what
/// the camera with the ids `ids` says of them (`uvc_ctrl_fixup_flags`).
pub(crate) fn correct_flags(ids: (u16, u16), (pu, ct): (u8, u8), bound: &mut [BoundUvcControl]) {
    for control in bound {
        let route = route_control(control.id, pu, ct);
        let known = route.and_then(|(unit, selector)| known_info(ids, unit, selector));
        if let Some(info) = known {
            control.state.flags &= !V4L2_CTRL_FLAG_READ_ONLY;
            control.state.info = info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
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
    let data = read(pipe, GET_CUR, selector, unit, usize::from(len)).await?;
    value_of(control, &data).ok_or(EIO)
}

/// What V4L2 calls the value of `control` in `data`, the whole UVC control that it
/// is in. `None` if that is too short.
pub(crate) fn value_of(control: ControlId, data: &[u8]) -> Option<i32> {
    let raw = control.field().get(GET_CUR, data)?;
    // A mode with no menu item passes through raw, as on Linux.
    let value = control.uvc_to_v4l2(raw).unwrap_or(raw);
    Some(if control.kind() == ControlKind::Boolean {
        i32::from(value != 0)
    } else {
        value
    })
}

/// One UVC control that a request changes, and the V4L2 controls in it.
struct Write {
    /// It is one of the Camera Terminal, not of the Processing Unit.
    terminal: bool,
    unit: u8,
    selector: u8,
    /// Its bit in `bmControls`.
    bit: u32,
    len: usize,
    data: [u8; MAX_SIZE],
    /// The place in the request of the first of `ids`.
    first: usize,
    ids: Vec<u32>,
}

/// Set the controls `values`, each a V4L2 id with an (already validated) value,
/// as one request (`uvc_ctrl_set` of each, `__uvc_ctrl_commit`). `bound` has the
/// camera's controls with their lengths.
///
/// What else a UVC control holds stays as the camera has it, and it goes to the
/// camera once with all fields that the request changes. The Processing Unit's
/// come first, each unit's in the order of its descriptor. What follows one that
/// the camera refuses is not sent. Without `commit` nothing is.
pub async fn set_values<P: UvcControlPipe>(
    pipe: &P,
    bound: &[(ControlId, u8)],
    (pu_unit_id, ct_unit_id): (u8, u8),
    values: &[(u32, i32)],
    commit: bool,
) -> Result<Committed, (i64, usize)> {
    let mut writes: Vec<Write> = Vec::new();
    for (at, &(id, value)) in values.iter().enumerate() {
        let found = bound.iter().find(|(control, _)| control.v4l2_id() == id);
        let &(control, len) = found.ok_or((EINVAL, at))?;
        let route = route_control(control, pu_unit_id, ct_unit_id);
        let (unit, selector) = route.ok_or((EIO, at))?;
        let (_, terminal) = control.selector_and_is_ct();
        let raw = control.v4l2_to_uvc(value).ok_or((EINVAL, at))?;
        let field = control.field();
        let len = usize::from(len);
        let known = writes
            .iter()
            .position(|write| (write.terminal, write.selector) == (terminal, selector));
        let known = match known {
            Some(known) => known,
            None => {
                let data = if field.is_whole() || !control.has_value() {
                    [0; MAX_SIZE]
                } else {
                    let now = read(pipe, GET_CUR, selector, unit, len).await;
                    now.map_err(|e| (e, at))?
                };
                writes.push(Write {
                    terminal,
                    unit,
                    selector,
                    bit: control.bm_controls_bit(),
                    len,
                    data,
                    first: at,
                    ids: Vec::new(),
                });
                writes.len() - 1
            }
        };
        let write = &mut writes[known];
        let data = write.data.get_mut(..len).ok_or((EIO, at))?;
        if !field.set(raw, data) {
            return Err((EIO, at));
        }
        write.ids.push(id);
    }
    let mut committed = Committed::default();
    if !commit {
        return Ok(committed);
    }
    writes.sort_by_key(|write| (write.terminal, write.bit));
    for terminal in [false, true] {
        let begin = committed.taken.len();
        for write in writes.iter_mut().filter(|write| write.terminal == terminal) {
            let data = write.data.get_mut(..write.len).unwrap_or(&mut []);
            let sent = query_ctrl(pipe, SET_CUR, write.unit, write.selector, data).await;
            if let Err(errno) = sent {
                committed.failed = Some((errno, write.first));
                return Ok(committed);
            }
            let ids = write.ids.iter().map(|id| (*id, false));
            committed.taken.extend(ids);
        }
        for (_, whole) in &mut committed.taken[begin..] {
            *whole = true;
        }
    }
    Ok(committed)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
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
        let controls = narf_scheduler::block_on(query_controls(&camera, 0x0100, 2, bits, 0, 0));
        let [control, switch] = controls.as_slice() else {
            return TestResult::Fail("the controls should be listed");
        };
        let switch = &switch.state;
        if switch.flags & V4L2_CTRL_FLAG_DISABLED == 0 || switch.validate(1) != Ok(1) {
            return TestResult::Fail("a switch without a default is marked, and can be set");
        }
        let state = &control.state;
        if state.flags & V4L2_CTRL_FLAG_DISABLED == 0 || (state.min, state.max) != (0, 0) {
            return TestResult::Fail("the control should be marked");
        }
        if state.errno == 0 || state.validate(0) != Err(state.errno) {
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
            let get = get_value(&camera, ControlId::Gain, 2, 2, 1);
            let gain = (ControlId::Gain, 2);
            let values = [(ControlId::Gain.v4l2_id(), 5)];
            let set = narf_scheduler::block_on(set_values(&camera, &[gain], (2, 1), &values, true));
            let refused = Committed {
                taken: Vec::new(),
                failed: Some((errno, 0)),
            };
            if narf_scheduler::block_on(get) != Err(errno) || set != Ok(refused) {
                return TestResult::Fail("wrong errno for what the camera says");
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
        let values = [(tilt.v4l2_id(), -4)];
        let set = set_values(&camera, &[(tilt, 8)], (2, 1), &values, true);
        let taken = Committed {
            taken: alloc::vec![(tilt.v4l2_id(), true)],
            failed: None,
        };
        if narf_scheduler::block_on(set) != Ok(taken)
            || *camera.place.lock() != [5, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff]
        {
            return TestResult::Fail("a new tilt must leave the pan");
        }
        let zoom = get_value(&camera, ControlId::ZoomContinuous, 3, 2, 1);
        if narf_scheduler::block_on(zoom) != Err(EACCES) {
            return TestResult::Fail("a movement has no value to read");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_fields_of_one_control);

    /// A camera that notes what is set, and refuses one control.
    struct Setting {
        refused: (u8, u8),
        sent: IrqSafeSpinLock<Vec<(u8, u8, Vec<u8>)>>,
    }

    impl UvcControlPipe for Setting {
        async fn get(&self, _: u8, _: u8, _: u8, buf: &mut [u8]) -> Result<usize, i64> {
            buf.fill(0);
            Ok(buf.len())
        }

        async fn set(&self, selector: u8, unit: u8, data: &[u8]) -> Result<(), i64> {
            if (unit, selector) == self.refused {
                return Err(EPIPE);
            }
            self.sent.lock().push((unit, selector, data.to_vec()));
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(4)
        }
    }

    /// One request sends each UVC control once, with all of its fields, in the
    /// order of the units and their descriptors, and stops at a refusal.
    fn smoke_uvc_a_request_sets_controls_in_order() -> TestResult {
        use ControlId::{Brightness, Contrast, Gain, PanAbsolute, TiltAbsolute, Zoom};
        let bound = [
            (Brightness, 2),
            (Contrast, 2),
            (Gain, 2),
            (Zoom, 2),
            (PanAbsolute, 8),
            (TiltAbsolute, 8),
        ];
        let ids = [TiltAbsolute, Zoom, Gain, PanAbsolute, Contrast, Brightness];
        let values: Vec<(u32, i32)> = (1..).zip(ids).map(|(v, id)| (id.v4l2_id(), v)).collect();
        let run = |refused: (u8, u8), commit: bool| {
            let camera = Setting {
                refused,
                sent: IrqSafeSpinLock::new(Vec::new()),
            };
            let set = set_values(&camera, &bound, (2, 1), &values, commit);
            let set = narf_scheduler::block_on(set);
            let sent: Vec<(u8, u8, Vec<u8>)> = camera.sent.lock().clone();
            (set, sent)
        };
        // Units 2 and 1, by the bits of `bmControls`.
        let all = [
            (2, 0x02, alloc::vec![6, 0]),
            (2, 0x03, alloc::vec![5, 0]),
            (2, 0x04, alloc::vec![3, 0]),
            (1, 0x0B, alloc::vec![2, 0]),
            (1, PAN_TILT, alloc::vec![4, 0, 0, 0, 1, 0, 0, 0]),
        ];
        let (set, sent) = run((0, 0), true);
        let whole = set.is_ok_and(|set| {
            set.failed.is_none() && set.taken.len() == 6 && set.taken.iter().all(|t| t.1)
        });
        if !whole || sent != all {
            return TestResult::Fail("each control must go once, in the order of the units");
        }
        let (set, sent) = run((0, 0), false);
        if set != Ok(Committed::default()) || !sent.is_empty() {
            return TestResult::Fail("a try must send nothing");
        }
        // The camera refuses pan and tilt, of which the tilt is named first.
        let (set, sent) = run((1, PAN_TILT), true);
        let Ok(set) = set else {
            return TestResult::Fail("a refusal comes with what was set before");
        };
        let told: Vec<bool> = set.taken.iter().map(|taken| taken.1).collect();
        if set.failed != Some((ERANGE, 0)) || told != [true, true, true, false] || sent != all[..4]
        {
            return TestResult::Fail("a refusal must name the control and end the request");
        }
        let (set, sent) = run((2, 0x03), true);
        let after = set.is_ok_and(|set| set.failed == Some((ERANGE, 4)) && set.taken.len() == 1);
        if !after || sent != all[..1] {
            return TestResult::Fail("nothing must follow a refusal, of another unit either");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_a_request_sets_controls_in_order
    );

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
