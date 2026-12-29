// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The controls of a camera's units: a V4L2 control is a field of a UVC control, which
//! is read and set as a whole.
//!
//! Linux ref: `__uvc_ctrl_load_cur`, `__uvc_ctrl_get`, `uvc_ctrl_set` and
//! `uvc_ctrl_commit_entity` in `drivers/media/usb/uvc/uvc_ctrl.c` (v7.4).

use super::extension_unit::{GET_CUR, SET_CUR};
use super::*;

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

    fn is(&self, (unit, selector): (u8, u8)) -> bool {
        (self.unit, self.selector) == (unit, selector)
    }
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
            Codec::Standard(id) => id.value_in(data).unwrap_or(0),
            Codec::Mapped(mapping) => mapping.value(data),
        }
    }

    /// Put `value` into `data` (`uvc_mapping_set_s32`).
    fn put(&self, value: i32, data: &mut [u8]) {
        match &self.codec {
            Codec::Standard(id) => id.put_in(value, data),
            Codec::Mapped(mapping) => mapping.put(value, data),
        }
    }

    /// `__uvc_ctrl_load_cur`: what the UVC control is. One that does not tell it is
    /// zeroes.
    async fn load(&self) -> Result<Vec<u8>, i64> {
        let data = vec![0; self.size()];
        if !self.readable {
            return Ok(data);
        }
        let units = self.units.as_ref().ok_or(EIO)?;
        let (unit, selector) = self.place;
        units.query(GET_CUR, unit, selector, data).await
    }

    /// `__uvc_ctrl_get`.
    pub(super) async fn get(&self) -> Result<i32, i64> {
        if !self.readable {
            return Err(EACCES);
        }
        Ok(self.value(&self.load().await?))
    }

    /// Whether there is a camera to ask.
    pub(super) fn has_camera(&self) -> bool {
        self.units.is_some()
    }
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

    /// Have the camera set it.
    pub(super) async fn send(&self) -> Result<(), i64> {
        let Some(field) = &self.field else {
            return Ok(());
        };
        let units = field.units.as_ref().ok_or(EIO)?;
        let (unit, selector) = field.place;
        let sent = units.query(SET_CUR, unit, selector, self.data.clone());
        sent.await.map(|_| ())
    }
}

/// The controls that a request changes, with nothing sent yet.
#[derive(Default)]
pub(super) struct Changes(Vec<Dirty>);

impl Changes {
    /// `uvc_ctrl_set`: give the control with `id`, at `at` in the request, the value
    /// `value`, which is good. What else the UVC control holds stays, for which the
    /// camera is asked.
    pub(super) async fn set(
        &mut self,
        field: Option<Field>,
        (at, id): (usize, u32),
        value: i32,
    ) -> Result<(), i64> {
        let field = field.filter(Field::has_camera);
        let place = field.as_ref().map(|field| field.place);
        let same = |other: &Dirty| {
            let other = other.field.as_ref();
            other.is_some_and(|other| Some(other.place) == place)
        };
        let known = match self.0.iter().position(same) {
            Some(known) => known,
            None => {
                let data = match &field {
                    Some(field) if field.is_whole() => vec![0; field.size()],
                    Some(field) => field.load().await?,
                    None => Vec::new(),
                };
                self.0.push(Dirty {
                    field: field.clone(),
                    data,
                    first: at,
                    ids: Vec::new(),
                });
                self.0.len() - 1
            }
        };
        let dirty = &mut self.0[known];
        if let Some(field) = &field {
            field.put(value, &mut dirty.data);
        }
        dirty.ids.push(id);
        Ok(())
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
