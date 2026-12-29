// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `UVCIOC_CTRL_MAP`: an application gives a field of a control of one of the
//! camera's extension units a V4L2 id. From then on it is a control of the node
//! like the others.
//!
//! Linux ref: `uvc_ioctl_xu_ctrl_map` and `uvc_control_add_xu_mapping` in
//! `drivers/media/usb/uvc/uvc_v4l2.c`; `uvc_ctrl_add_mapping`,
//! `uvc_get_le_value`, `uvc_set_le_value`, `uvc_ctrl_clamp` and
//! `uvc_ctrl_populate_cache` in `uvc_ctrl.c` there (v7.4).

use alloc::string::String;

#[path = "standard_units.rs"]
mod standard;
pub use standard::map_standard;

use super::extension_unit::{self as unit, CAP_GET, CAP_SET};
use super::unit_controls::Told;
use super::*;

pub(super) const UVCIOC_CTRL_MAP: u32 = 0xC060_7520;
pub(super) const UVCIOC_CTRL_MAP32: u32 = 0xC058_7520;

const EEXIST: i64 = 17;

/// `UVC_MAX_CONTROL_MAPPINGS`, for one camera.
const MAX_MAPPINGS: u32 = 1024;
/// `UVC_MAX_CONTROL_MENU_ENTRIES`
const MAX_MENU: u32 = 32;
/// `V4L2_CTRL_ID_MASK`
const ID_MASK: u32 = 0x0fff_ffff;
/// `struct uvc_menu_info`: a value, and a name of 32 bytes.
const SZ_MENU_INFO: usize = 36;

const V4L2_CTRL_TYPE_BUTTON: u32 = 4;

/// `UVC_CTRL_DATA_TYPE_SIGNED` and `UVC_CTRL_DATA_TYPE_BITMASK`, the last one
/// that an application may name.
const DATA_SIGNED: u32 = 1;
const DATA_BITMASK: u32 = 5;

/// `struct uvc_control_mapping`, of a control of an extension unit.
#[derive(Debug)]
pub struct Mapping {
    id: u32,
    name: String,
    kind: u32,
    data_type: u32,
    unit: u8,
    selector: u8,
    /// The bytes of the whole control.
    len: usize,
    /// GET_INFO of the control.
    info: u8,
    /// Where the field begins, and how many bits it has.
    offset: usize,
    bits: usize,
    /// What the items of a menu are for the camera, with their names.
    menu: Vec<(u32, Option<String>)>,
    /// Whether the camera may be asked for GET_RES.
    has_resolution: bool,
    /// A camera that forgets its controls has it set again.
    restored: bool,
}

impl Mapping {
    /// The field in `data`, which is that of the whole control
    /// (`uvc_get_le_value`).
    fn raw(&self, data: &[u8]) -> i32 {
        let mut value = 0u32;
        for bit in 0..self.bits {
            let at = self.offset + bit;
            let byte = data.get(at / 8).copied().unwrap_or(0);
            value |= u32::from((byte >> (at % 8)) & 1) << bit;
        }
        if self.data_type == DATA_SIGNED && (1..32).contains(&self.bits) {
            let unused = 32 - self.bits;
            return ((value << unused) as i32) >> unused;
        }
        value as i32
    }

    /// What V4L2 calls the field in `data`, an answer to GET_CUR or GET_DEF: the
    /// place in the menu, if the value is one of a menu.
    pub(super) fn value(&self, data: &[u8]) -> i32 {
        let raw = self.raw(data);
        let mut items = self.menu.iter();
        let item = items.position(|(value, _)| *value as i32 == raw);
        item.map_or(raw, |item| item as i32)
    }

    /// Put `value` into `data`, which is that of the whole control, and leave
    /// the rest (`uvc_set_le_value`).
    pub(super) fn put(&self, value: i32, data: &mut [u8]) {
        let value = match self.kind {
            V4L2_CTRL_TYPE_MENU => {
                let item = self.menu.get(value as usize);
                item.map_or(value as u32, |(value, _)| *value)
            }
            // A button is pressed whatever the value is.
            V4L2_CTRL_TYPE_BUTTON => u32::MAX,
            _ => value as u32,
        };
        for bit in 0..self.bits {
            let at = self.offset + bit;
            if let Some(byte) = data.get_mut(at / 8) {
                let mask = 1 << (at % 8);
                *byte = (*byte & !mask) | if (value >> bit) & 1 != 0 { mask } else { 0 };
            }
        }
    }

    /// Whether the camera says by GET_RES which items of the menu it has.
    pub(super) fn tells_items(&self) -> bool {
        self.data_type == DATA_BITMASK
    }

    /// The name of item `item` of the menu.
    pub(super) fn item_name(&self, item: u32) -> Option<&str> {
        let (_, name) = self.menu.get(item as usize)?;
        name.as_deref()
    }

    /// Whether it is what `control` stands for.
    pub(super) fn is(&self, control: &ControlState) -> bool {
        control.id == self.id && control.place == Some(self.place())
    }

    fn place(&self) -> Place {
        Place {
            unit: self.unit,
            selector: self.selector,
            control: None,
        }
    }

    /// The bytes of the UVC control.
    pub(super) fn size(&self) -> usize {
        self.len
    }

    pub(super) fn is_restored(&self) -> bool {
        self.restored
    }

    /// Whether the UVC control has nothing but this field.
    pub(super) fn is_whole(&self) -> bool {
        self.bits == self.len * 8
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// `uvc_ctrl_clamp`: the value that the camera gets for `value`, by the limits that
    /// `limits` has.
    pub(super) fn clamp(&self, limits: &ControlState, value: i32) -> Result<i32, i64> {
        match self.kind {
            V4L2_CTRL_TYPE_INTEGER => Ok(limits.nearest(self.data_type == DATA_SIGNED, value)),
            V4L2_CTRL_TYPE_BOOLEAN => Ok(value.clamp(0, 1)),
            V4L2_CTRL_TYPE_MENU => {
                if !(0..self.menu.len() as i32).contains(&value) {
                    return Err(ERANGE);
                }
                if limits.menu_mask & (1u64 << value) == 0 {
                    return Err(EINVAL);
                }
                Ok(value)
            }
            _ => Ok(value),
        }
    }

    /// What the control is (`__uvc_query_v4l2_ctrl`), before the camera tells its limits.
    fn state(&self) -> ControlState {
        let mut state = ControlState::integer(self.id, "", 0, 0, 0, 0, 0);
        state.place = Some(self.place());
        state.ctrl_type = self.kind;
        state.flags = V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
        state.info = self.info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
        state.asks = ASK_DEF | ASK_MIN | ASK_MAX;
        if self.has_resolution {
            state.asks |= ASK_RES;
        }
        if self.info & CAP_GET == 0 {
            state.flags |= V4L2_CTRL_FLAG_WRITE_ONLY;
        }
        if self.info & CAP_SET == 0 {
            state.flags |= V4L2_CTRL_FLAG_READ_ONLY;
        }
        match self.kind {
            V4L2_CTRL_TYPE_MENU => {
                state.max = self.menu.len() as i32 - 1;
                state.step = 1;
                state.menu_mask = (1u64 << self.menu.len()) - 1;
                for (at, (value, name)) in self.menu.iter().enumerate() {
                    if *value == u32::MAX && name.is_none() {
                        state.menu_mask &= !(1 << at);
                    }
                }
            }
            V4L2_CTRL_TYPE_BOOLEAN => (state.max, state.step) = (1, 1),
            _ => {}
        }
        state
    }

    /// `__uvc_queryctrl_boundaries`: `control`, which stands for this, with the limits that
    /// the camera `told`.
    pub(super) fn limits(&self, mut control: ControlState, told: &Told) -> ControlState {
        let [default, min, max, resolution] = told;
        control.default = self.value(default);
        let resolution = self.raw(resolution);
        match self.kind {
            V4L2_CTRL_TYPE_INTEGER => {
                (control.min, control.max) = (self.raw(min), self.raw(max));
                control.step = resolution;
            }
            V4L2_CTRL_TYPE_MENU if self.tells_items() => {
                for (at, (value, _)) in self.menu.iter().enumerate() {
                    if resolution as u32 & value == 0 {
                        control.menu_mask &= !(1 << at);
                    }
                }
            }
            _ => {}
        }
        control
    }
}

/// The text of a field that ends with a NUL or with the field.
fn text(field: &[u8]) -> String {
    let len = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..len]).into_owned()
}

/// The menu of `count` items at `address` (`uvc_control_add_xu_mapping`).
fn read_menu(
    ctx: &dyn IoctlContext,
    id: u32,
    address: u64,
    count: u32,
) -> Result<Vec<(u32, Option<String>)>, i64> {
    if !(1..=MAX_MENU).contains(&count) {
        return Err(EINVAL);
    }
    let mut raw = vec![0u8; count as usize * SZ_MENU_INFO];
    ctx.read(address, &mut raw).map_err(|_| EACCES)?;
    // The names of V4L2's own menus are V4L2's.
    let standard = names::menu(id);
    let items = raw.chunks_exact(SZ_MENU_INFO).enumerate();
    let items = items.map(|(at, item)| {
        let name = match standard {
            Some(names) => names.get(at).map(|name| String::from(*name)),
            None => Some(text(&item[4..SZ_MENU_INFO - 1])),
        };
        (rd_u32(item, 0), name)
    });
    Ok(items.collect())
}

/// `UVCIOC_CTRL_MAP` in either layout. `None` if `cmd` is another request, or the
/// node a metadata node.
pub(super) async fn ctrl_map(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<Option<u64>, FsError> {
    let short = match cmd {
        UVCIOC_CTRL_MAP => false,
        UVCIOC_CTRL_MAP32 if ctx.in_compat_syscall() => true,
        _ => return Ok(None),
    };
    if dev.lock().meta.is_some() {
        return Ok(None);
    }
    let mut b = [0u8; 96];
    let (menu, count) = if short {
        ctx.read(arg, &mut b[..88])?;
        (u64::from(rd_u32(&b, 64)), rd_u32(&b, 68))
    } else {
        ctx.read(arg, &mut b)?;
        (rd_u64(&b, 64), rd_u32(&b, 72))
    };
    match add(dev, ctx, &mut b, menu, count).await {
        Ok(()) => {}
        Err(ERESTARTSYS) => return Err(FsError::Restart),
        Err(e) => return Ok(Some(errno(e))),
    }
    if short {
        b[72..88].fill(0); // reserved
        ctx.write(arg, &b[..64])?;
        ctx.write(arg + 68, &b[68..88])?;
    } else {
        ctx.write(arg, &b)?;
    }
    Ok(Some(0))
}

/// `uvc_ioctl_xu_ctrl_map` and `uvc_ctrl_add_mapping` for the
/// `struct uvc_xu_control_mapping` in `b`.
async fn add(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    ctx: &dyn IoctlContext,
    b: &mut [u8; 96],
    menu: u64,
    count: u32,
) -> Result<(), i64> {
    let id = rd_u32(b, 0);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&b[36..52]);
    let [selector, bits, offset] = [b[52], b[53], b[54]];
    let (kind, data_type) = (rd_u32(b, 56), rd_u32(b, 60));
    if data_type > DATA_BITMASK {
        crate::uvc_dbg!(Control, "Unsupported UVC data type {data_type}");
        return Err(EINVAL);
    }
    if unit::is_refused(&guid, selector) {
        return Err(EACCES);
    }
    let name: String = match names::control(id) {
        Some(name) => name.into(),
        None if b[4] == 0 => return Err(EINVAL),
        None => {
            b[35] = 0;
            text(&b[4..36])
        }
    };
    let menu = match kind {
        V4L2_CTRL_TYPE_INTEGER | V4L2_CTRL_TYPE_BOOLEAN | V4L2_CTRL_TYPE_BUTTON => Vec::new(),
        V4L2_CTRL_TYPE_MENU => read_menu(ctx, id, menu, count)?,
        _ => {
            crate::uvc_dbg!(Control, "Unsupported V4L2 control type {kind}");
            return Err(ENOTTY);
        }
    };
    if id & !ID_MASK != 0 {
        cannot_add(&name, format_args!("control id 0x{id:08x} is invalid"));
        return Err(EINVAL);
    }
    let units = dev.lock().extension_units.clone().ok_or(ENOENT)?;
    let found = units.units().into_iter();
    let mut found = found.filter(|unit| unit.guid == guid);
    let entity = found.find(|unit| unit.has(selector)).ok_or(ENOENT)?;
    let unit = entity.id;

    wait_for_controls(dev).await;
    let turn = dev.lock().control_lock.clone();
    let turn = interruptible(turn.lock()).await;
    let _turn = turn.ok_or(ERESTARTSYS)?;
    let known = unit::control_info(dev, &*units, &entity, selector).await;
    let known = known.map_err(|_| ENOENT)?;
    let (len, info) = (known.len, known.info);
    let (bits, offset) = (usize::from(bits), usize::from(offset));
    if bits > 32 || offset + bits > len * 8 {
        return Err(EINVAL);
    }
    let (is_there, all) = {
        let g = dev.lock();
        let mut same = g.mappings.iter();
        let is_there = same.any(|m| (m.unit, m.selector, m.id) == (unit, selector, id));
        (is_there, g.mapped.clone())
    };
    if is_there {
        cannot_add(&name, format_args!("control id 0x{id:08x} already exists"));
        return Err(EEXIST);
    }
    // So that an application cannot have memory without end.
    let one_more = |mapped: u32| (mapped < MAX_MAPPINGS).then_some(mapped + 1);
    let counted = all.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_more);
    if counted.is_err() {
        cannot_add(
            &name,
            format_args!("maximum mappings count ({MAX_MAPPINGS}) exceeded"),
        );
        return Err(ENOMEM);
    }
    let mapping = Mapping {
        id,
        name,
        kind,
        data_type,
        unit,
        selector,
        len,
        info,
        offset,
        bits,
        menu,
        has_resolution: known.has_resolution,
        restored: false,
    };
    put_in(dev, &guid, mapping);
    Ok(())
}

/// Why `uvc_ctrl_add_mapping` has no place for the mapping `name`.
fn cannot_add(name: &str, why: core::fmt::Arguments<'_>) {
    crate::uvc_dbg!(Control, "Can't add mapping '{name}', {why}");
}

/// `__uvc_ctrl_add_mapping`: from now on `mapping`, of a control of the unit with `guid`,
/// is a control of the node.
fn put_in(dev: &IrqSafeSpinLock<VideoDevice>, guid: &[u8; 16], mapping: Mapping) {
    let state = mapping.state();
    let mapping = Arc::new(mapping);
    {
        let mut g = dev.lock();
        g.mappings.push(mapping.clone());
        g.controls.push(state);
        g.sort_controls();
    }
    crate::uvc_dbg!(
        Control,
        "Adding mapping '{}' to control {}/{}",
        mapping.name,
        crate::trace::Guid(guid),
        mapping.selector
    );
}
