// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The controls of a camera's units: a V4L2 control is a field of a UVC control, which
//! is read and set as a whole. What a UVC control was when it was last read or set is
//! kept, and the camera is asked again only for one that changes by itself. Its limits are
//! asked for when a request first needs them, and kept once the camera told all of them.
//!
//! Linux ref: `uvc_ctrl_populate_cache`, `__uvc_ctrl_load_cur`, `__uvc_ctrl_get`,
//! `uvc_ctrl_set` and `uvc_ctrl_commit_entity` in `drivers/media/usb/uvc/uvc_ctrl.c`
//! (v7.4).

use narf_filesystem::killable::killable;

use super::extension_unit::{GET_CUR, GET_DEF, GET_MAX, GET_MIN, GET_RES, SET_CUR};
use super::*;
use crate::uvc::control::{ae_mode_menu_mask, ControlKind};

/// Which UVC control a V4L2 control is in, and which of its fields it is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The unit or terminal, by its id.
    pub unit: u8,
    pub selector: u8,
    /// Which of the standard's controls it is. `None` for one that is mapped
    /// ([`Mapping`]).
    pub control: Option<ControlId>,
}

impl Place {
    /// Control `control` of the standard, in `unit`.
    pub fn standard(unit: u8, control: ControlId) -> Self {
        Place {
            unit,
            selector: control.selector_and_is_ct().0,
            control: Some(control),
        }
    }

    /// Its place among the controls of the unit (`uvc_control::index`).
    fn index(&self) -> u32 {
        match self.control {
            Some(control) => control.bm_controls_bit(),
            None => u32::from(self.selector).wrapping_sub(1),
        }
    }

    /// The GUID of its unit (`uvc_control_info::entity`), one of `units` if it is a control
    /// of an extension unit.
    fn guid(&self, units: &[ExtensionUnit]) -> [u8; 16] {
        match self.control {
            Some(control) => standard_guid(control.selector_and_is_ct().1),
            None => {
                let unit = units.iter().find(|unit| unit.id == self.unit);
                unit.map_or([0; 16], |unit| unit.guid)
            }
        }
    }

    fn is(&self, (unit, selector): (u8, u8)) -> bool {
        (self.unit, self.selector) == (unit, selector)
    }
}

/// `UVC_GUID_UVC_CAMERA` for a `terminal`, and otherwise `UVC_GUID_UVC_PROCESSING`.
pub const fn standard_guid(terminal: bool) -> [u8; 16] {
    let mut guid = [0; 16];
    guid[14] = !terminal as u8;
    guid[15] = 1;
    guid
}

/// The requests for the limits of a UVC control, in their order. Bit *i* of
/// [`ControlState::asks`] stands for the one at *i*.
const LIMITS: [u8; 4] = [GET_DEF, GET_MIN, GET_MAX, GET_RES];

/// `UVC_CTRL_FLAG_GET_DEF` and the like, in [`ControlState::asks`].
pub const ASK_DEF: u8 = 1 << 0;
pub const ASK_MIN: u8 = 1 << 1;
pub const ASK_MAX: u8 = 1 << 2;
pub const ASK_RES: u8 = 1 << 3;

/// What a camera answers to [`LIMITS`].
pub(super) type Told = [Vec<u8>; 4];

/// What is known of a UVC control (`struct uvc_control`).
#[derive(Debug)]
pub(crate) struct Known {
    /// Its unit and selector.
    place: (u8, u8),
    /// `UVC_CTRL_DATA_CURRENT`
    data: Vec<u8>,
    /// What `data` was before a program last asked for another value
    /// (`UVC_CTRL_DATA_BACKUP`).
    backup: Vec<u8>,
    /// It is what `data` says, so the camera need not be asked.
    loaded: bool,
    /// The limits, as far as the camera told them.
    limits: Told,
    /// It told all of them (`uvc_control::cached`).
    cached: bool,
    /// A program set it or tried a value, and a camera that forgets its controls has it
    /// set again (`uvc_control::modified`, `UVC_CTRL_FLAG_RESTORE`).
    restored: bool,
}

/// How the field holds its value.
#[derive(Clone)]
enum Codec {
    Standard(ControlId),
    Mapped(Arc<Mapping>),
}

/// A V4L2 control as a field of a UVC control (`struct uvc_control_mapping`).
#[derive(Clone)]
pub(super) struct Field {
    /// The unit and the selector.
    place: (u8, u8),
    codec: Codec,
    /// `UVC_CTRL_FLAG_GET_CUR`
    readable: bool,
    /// [`ControlState::asks`]
    asks: u8,
    /// Who carries requests to the units. `None` without a camera.
    units: Option<Arc<dyn ExtensionUnits>>,
}

impl VideoDevice {
    /// The field that `control` is. `None` for a control that no unit has.
    pub(super) fn field_of(&self, control: &ControlState) -> Option<Field> {
        let place = control.place?;
        let codec = match place.control {
            Some(id) => Codec::Standard(id),
            None => {
                let mapping = self.mappings.iter().find(|m| m.is(control))?;
                Codec::Mapped(mapping.clone())
            }
        };
        Some(Field {
            place: (place.unit, place.selector),
            codec,
            readable: control.flags & V4L2_CTRL_FLAG_WRITE_ONLY == 0,
            asks: control.asks,
            units: self.extension_units.clone(),
        })
    }

    /// Put the controls in the order in which a request goes to the camera: that of the
    /// units in the chain, and of the controls in each (`uvc_video_chain::entities`,
    /// `uvc_entity::controls`). The first control with an id is the one that has it.
    pub(crate) fn sort_controls(&mut self) {
        let units = &self.camera.units;
        if units.is_empty() {
            return;
        }
        self.controls.sort_by_key(|control| {
            let place = control.place?;
            let unit = units.iter().position(|unit| *unit == place.unit);
            Some((unit.unwrap_or(usize::MAX), place.index()))
        });
    }

    /// The control with `id`.
    pub(super) fn control_with(&self, id: u32) -> Option<ControlState> {
        self.controls.iter().find(|c| c.id == id).copied()
    }

    /// What is kept of the UVC control at `place`.
    fn known_at(&mut self, place: (u8, u8), size: usize) -> &mut Known {
        let at = self.known.iter().position(|known| known.place == place);
        let at = at.unwrap_or_else(|| {
            self.known.push(Known {
                place,
                data: vec![0; size],
                backup: vec![0; size],
                loaded: false,
                limits: LIMITS.map(|_| vec![0; size]),
                cached: false,
                restored: false,
            });
            self.known.len() - 1
        });
        &mut self.known[at]
    }

    /// The UVC control at `place` may have another value.
    pub(super) fn unload(&mut self, place: (u8, u8)) {
        self.known
            .iter_mut()
            .filter(|known| known.place == place)
            .for_each(|known| known.loaded = false);
    }

    /// A request is over (`uvc_ctrl_commit_entity`): what is known of the controls of
    /// the units `which` that change by themselves counts no more, and neither does
    /// what stands in for one that cannot be read.
    pub(super) fn request_is_over(&mut self, which: impl Fn(u8) -> bool) {
        let places = self.controls.iter().filter_map(|control| {
            let fleeting = control.info & INFO_AUTO_UPDATE != 0
                || control.flags & V4L2_CTRL_FLAG_WRITE_ONLY != 0;
            let place = control
                .place
                .filter(|place| fleeting && which(place.unit))?;
            Some((place.unit, place.selector))
        });
        let places: Vec<(u8, u8)> = places.collect();
        for place in places {
            self.unload(place);
        }
    }

    /// The UVC controls of `unit` that a camera has to be told again, each with its
    /// selector and its data, in their order.
    fn values_to_restore(&self, unit: u8) -> Vec<(u8, Vec<u8>)> {
        let restored = self.known.iter();
        let restored = restored.filter(|known| known.restored && known.place.0 == unit);
        let mut values: Vec<_> = restored
            .map(|known| (known.place.1, known.data.clone()))
            .collect();
        values.sort_by_key(|(selector, _)| {
            let mut controls = self.controls.iter();
            controls.position(|c| c.place.is_some_and(|own| own.is((unit, *selector))))
        });
        values
    }

    /// The camera did not take what stands for the UVC control at `place`.
    fn take_back(&mut self, place: (u8, u8)) {
        let mut known = self.known.iter_mut();
        if let Some(known) = known.find(|known| known.place == place) {
            known.data.clone_from(&known.backup);
        }
    }

    /// The controls in the UVC control at `place`, which has `data` now, each with its
    /// value.
    pub(super) fn values_in(&self, place: (u8, u8), data: &[u8]) -> Vec<(ControlState, i32)> {
        let there = self.controls.iter();
        let there = there.filter(|c| c.place.is_some_and(|own| own.is(place)));
        there
            .filter_map(|c| Some((*c, self.field_of(c)?.value(data))))
            .collect()
    }
}

/// `uvc_ctrl_restore_values` for one unit: have the camera set again what programs set of
/// the controls of `unit`, which is in the chain of `dev`. False if it refuses one, after
/// which it is told nothing more.
pub(super) async fn restore_unit(dev: &IrqSafeSpinLock<VideoDevice>, unit: u8) -> bool {
    let turn = dev.lock().control_lock.clone();
    let Some(_turn) = killable(turn.lock()).await else {
        return false;
    };
    let (units, values) = {
        let g = dev.lock();
        (g.extension_units.clone(), g.values_to_restore(unit))
    };
    let Some(units) = units else {
        return true;
    };
    if crate::trace::is_on(crate::trace::Flag::Control) {
        tell_restored(dev, unit, &units.units(), &values);
    }
    let mut taken = true;
    for (selector, data) in values {
        if taken {
            let sent = units.query(SET_CUR, unit, selector, data).await;
            taken = sent.is_ok();
        }
        if !taken {
            dev.lock().take_back((unit, selector));
        }
    }
    dev.lock().request_is_over(|other| other == unit);
    taken
}

/// The log is told which controls of `unit` are set again, before the camera is.
fn tell_restored(
    dev: &IrqSafeSpinLock<VideoDevice>,
    unit: u8,
    units: &[ExtensionUnit],
    values: &[(u8, Vec<u8>)],
) {
    for (selector, _) in values {
        let place = {
            let g = dev.lock();
            let mut places = g.controls.iter().filter_map(|control| control.place);
            places.find(|place| place.is((unit, *selector)))
        };
        if let Some(place) = place {
            let (guid, index) = (place.guid(units), place.index());
            let guid = crate::trace::Guid(&guid);
            crate::uvc_dbg!(Control, "restoring control {guid}/{index}/{selector}");
        }
    }
}

impl Field {
    /// The bytes of the UVC control.
    fn size(&self) -> usize {
        match &self.codec {
            Codec::Standard(id) => usize::from(id.spec_len()),
            Codec::Mapped(mapping) => mapping.size(),
        }
    }

    /// Whether the UVC control has nothing else.
    fn is_whole(&self) -> bool {
        match &self.codec {
            Codec::Standard(id) => id.field().is_whole(),
            Codec::Mapped(mapping) => mapping.is_whole(),
        }
    }

    /// What V4L2 calls the value in `data`, which is that of the UVC control
    /// (`uvc_mapping_get_s32`).
    fn value(&self, data: &[u8]) -> i32 {
        match &self.codec {
            // A rectangle is none.
            Codec::Standard(id) if id.kind() == ControlKind::Rect => 0,
            Codec::Standard(id) => id.value_in(data).unwrap_or(0),
            Codec::Mapped(mapping) => mapping.value(data),
        }
    }

    /// Put `value` into `data` (`uvc_mapping_set_s32`).
    pub(super) fn put(&self, value: i32, data: &mut [u8]) {
        match &self.codec {
            Codec::Standard(id) => id.put_in(value, data),
            Codec::Mapped(mapping) => mapping.put(value, data),
        }
    }

    /// Whether a camera that forgets its controls has it set again.
    fn is_restored(&self) -> bool {
        match &self.codec {
            Codec::Standard(id) => id.is_restored(),
            Codec::Mapped(mapping) => mapping.is_restored(),
        }
    }

    /// `__uvc_ctrl_load_cur`: what the UVC control is. The camera is asked if that is not
    /// known. One that cannot be read is zeroes.
    pub(super) async fn load(&self, dev: &IrqSafeSpinLock<VideoDevice>) -> Result<Vec<u8>, i64> {
        let mut data = {
            let mut g = dev.lock();
            let known = g.known_at(self.place, self.size());
            if known.loaded {
                return Ok(known.data.clone());
            }
            vec![0; self.size()]
        };
        if self.readable {
            let units = self.units.as_ref().ok_or(EIO)?;
            let (unit, selector) = self.place;
            data = units.query(GET_CUR, unit, selector, data).await?;
        }
        let mut g = dev.lock();
        let known = g.known_at(self.place, self.size());
        known.data.clone_from(&data);
        known.loaded = true;
        Ok(data)
    }

    /// `uvc_ctrl_populate_cache`: ask the camera for the limits that the UVC control has.
    async fn populate(&self, dev: &IrqSafeSpinLock<VideoDevice>) -> Result<(), i64> {
        let units = self.units.as_ref().ok_or(EIO)?;
        let (unit, selector) = self.place;
        for (at, request) in LIMITS.into_iter().enumerate() {
            if self.asks & (1 << at) == 0 {
                continue;
            }
            let answer = units.query(request, unit, selector, vec![0; self.size()]);
            let answer = match answer.await {
                // Some cameras choke on this one for a maker's control, and do without.
                Err(_) if request == GET_RES && matches!(self.codec, Codec::Mapped(_)) => {
                    vec![0; self.size()]
                }
                answer => answer?,
            };
            dev.lock().known_at(self.place, self.size()).limits[at] = answer;
        }
        dev.lock().known_at(self.place, self.size()).cached = true;
        Ok(())
    }

    /// `uvc_mapping_get_xctrl_compound`: the answer to `request`, one of [`LIMITS`], for
    /// the UVC control. The camera is asked each time.
    pub(super) async fn limit(
        &self,
        dev: &IrqSafeSpinLock<VideoDevice>,
        request: u8,
    ) -> Result<Vec<u8>, i64> {
        self.populate(dev).await?;
        let at = LIMITS.iter().position(|limit| *limit == request);
        let at = at.ok_or(EINVAL)?;
        Ok(dev.lock().known_at(self.place, self.size()).limits[at].clone())
    }

    /// `control`, which is this field, with its limits. The camera is asked for them if it
    /// has not told them yet.
    pub(super) async fn limited(
        &self,
        dev: &IrqSafeSpinLock<VideoDevice>,
        control: ControlState,
    ) -> Result<ControlState, i64> {
        if self.asks == 0 || !self.has_camera() {
            return Ok(control);
        }
        let cached = dev.lock().known_at(self.place, self.size()).cached;
        if !cached {
            self.populate(dev).await?;
        }
        let mut g = dev.lock();
        let told = &g.known_at(self.place, self.size()).limits;
        Ok(match &self.codec {
            Codec::Standard(id) => standard_limits(*id, control, told),
            Codec::Mapped(mapping) => mapping.limits(control, told),
        })
    }

    /// `__uvc_ctrl_get`.
    pub(super) async fn get(&self, dev: &IrqSafeSpinLock<VideoDevice>) -> Result<i32, i64> {
        if !self.readable {
            return Err(EACCES);
        }
        Ok(self.value(&self.load(dev).await?))
    }

    /// `uvc_ctrl_set`: a program wants the control to have another value.
    pub(super) fn note_modified(&self, dev: &IrqSafeSpinLock<VideoDevice>) {
        let mut g = dev.lock();
        g.known_at(self.place, self.size()).restored |= self.is_restored();
    }

    /// Whether there is a camera to ask.
    pub(super) fn has_camera(&self) -> bool {
        self.units.is_some()
    }
}

/// `__uvc_queryctrl_boundaries`: `control`, which is `id` of the standard, with the limits
/// that the camera `told`. They are listed as it says them, even if the least value is
/// above the greatest.
fn standard_limits(id: ControlId, mut control: ControlState, told: &Told) -> ControlState {
    let [def, min, max, step] =
        [0, 1, 2, 3].map(|at| id.field().get(LIMITS[at], &told[at]).unwrap_or(0));
    // A mode with no menu item is as the camera says it.
    control.default = id.uvc_to_v4l2(def).unwrap_or(def);
    match id.kind() {
        ControlKind::Integer => {
            control.min = if id.is_speed() {
                max.wrapping_neg()
            } else {
                min
            };
            (control.max, control.step) = (max, step);
        }
        // The bits that the camera has (`uvc_get_ctrl_bitmap`).
        ControlKind::Bitmask => control.max = max,
        // The menu has all four modes, and those that the camera lacks are gaps.
        ControlKind::Menu if id == ControlId::AeMode => {
            control.menu_mask = ae_mode_menu_mask(step);
        }
        ControlKind::Boolean | ControlKind::Menu | ControlKind::Rect => {}
    }
    control
}

/// A UVC control that a request changes (`uvc_control::dirty`).
pub(super) struct Dirty {
    /// One of its fields. `None` for a control without a camera behind it.
    field: Option<Field>,
    data: Vec<u8>,
    /// The place in the request of the first of `ids`.
    pub(super) first: usize,
    /// The V4L2 controls that the request changes with it.
    pub(super) ids: Vec<u32>,
}

impl Dirty {
    pub(super) fn unit(&self) -> Option<u8> {
        self.field.as_ref().map(|field| field.place.0)
    }

    /// Have the camera set it. What is known of it is that then, or what it was before.
    pub(super) async fn send(&self, dev: &IrqSafeSpinLock<VideoDevice>) -> Result<(), i64> {
        let Some(field) = &self.field else {
            return Ok(());
        };
        let units = field.units.as_ref().ok_or(EIO)?;
        let (unit, selector) = field.place;
        let sent = units.query(SET_CUR, unit, selector, self.data.clone());
        sent.await?;
        let mut g = dev.lock();
        let known = g.known_at(field.place, field.size());
        known.data.clone_from(&self.data);
        Ok(())
    }
}

/// The controls that a request changes, with nothing sent yet.
#[derive(Default)]
pub(super) struct Changes(Vec<Dirty>);

impl Changes {
    /// The data that the request has for the UVC control of `field`, which is that of the
    /// control with `id`, at `at` in the request. What else the UVC control holds stays,
    /// for which the camera is asked if that is not known.
    pub(super) async fn data_of(
        &mut self,
        dev: &IrqSafeSpinLock<VideoDevice>,
        field: Option<&Field>,
        (at, id): (usize, u32),
    ) -> Result<&mut Vec<u8>, i64> {
        let place = field.map(|field| field.place);
        let same = |other: &Dirty| {
            let other = other.field.as_ref();
            other.is_some_and(|other| Some(other.place) == place)
        };
        let known = match self.0.iter().position(same) {
            Some(known) => known,
            None => {
                let data = match field {
                    Some(field) if field.is_whole() => vec![0; field.size()],
                    Some(field) => field.load(dev).await?,
                    None => Vec::new(),
                };
                if let Some(field) = field {
                    let mut g = dev.lock();
                    let known = g.known_at(field.place, field.size());
                    known.backup.clone_from(&known.data);
                }
                self.0.push(Dirty {
                    field: field.cloned(),
                    data,
                    first: at,
                    ids: Vec::new(),
                });
                self.0.len() - 1
            }
        };
        let dirty = &mut self.0[known];
        dirty.ids.push(id);
        Ok(&mut dirty.data)
    }

    /// Those of each unit, in the order in which `dev` has its controls.
    pub(super) fn by_unit(mut self, dev: &VideoDevice) -> Vec<Vec<Dirty>> {
        self.0.sort_by_key(|dirty| {
            let mut controls = dev.controls.iter();
            controls.position(|c| dirty.ids.first() == Some(&c.id))
        });
        let mut units: Vec<Vec<Dirty>> = Vec::new();
        for dirty in self.0 {
            match units.last_mut() {
                Some(unit) if unit[0].unit() == dirty.unit() => unit.push(dirty),
                _ => units.push(vec![dirty]),
            }
        }
        units
    }
}
