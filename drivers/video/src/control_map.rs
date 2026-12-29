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

use super::extension_unit::{self as unit, CAP_GET, CAP_SET, GET_CUR, SET_CUR};
use super::extension_unit::{GET_DEF, GET_MAX, GET_MIN, GET_RES};
use super::*;

pub(super) const UVCIOC_CTRL_MAP: u32 = 0xC060_7520;
pub(super) const UVCIOC_CTRL_MAP32: u32 = 0xC058_7520;

const EEXIST: i64 = 17;

/// `UVC_MAX_CONTROL_MAPPINGS`, for one camera.
const MAX_MAPPINGS: usize = 1024;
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
    /// GET_RES, by which a menu of `DATA_BITMASK` says what it has.
    resolution: i32,
    /// Why the camera does not tell the limits.
    broken: Option<i64>,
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
    fn value(&self, data: &[u8]) -> i32 {
        let raw = self.raw(data);
        let mut items = self.menu.iter();
        let item = items.position(|(value, _)| *value as i32 == raw);
        item.map_or(raw, |item| item as i32)
    }

    /// Put `value` into `data`, which is that of the whole control, and leave
    /// the rest (`uvc_set_le_value`).
    fn put(&self, value: i32, data: &mut [u8]) {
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

    /// Whether the camera has item `item` of the menu.
    fn has_item(&self, item: u32) -> bool {
        let Some((value, name)) = self.menu.get(item as usize) else {
            return false;
        };
        // A gap in one of V4L2's own menus.
        if *value == u32::MAX && name.is_none() {
            return false;
        }
        self.data_type != DATA_BITMASK || self.resolution as u32 & value != 0
    }

    /// The name of item `item`, if the camera has it (`uvc_query_v4l2_menu`).
    pub(super) fn item_name(&self, item: u32) -> Result<&str, i64> {
        let (_, name) = self.menu.get(item as usize).ok_or(EINVAL)?;
        if let (DATA_BITMASK, Some(errno)) = (self.data_type, self.broken) {
            return Err(errno);
        }
        let name = name.as_deref().filter(|_| self.has_item(item));
        name.ok_or(EINVAL)
    }

    /// Whether it is what `control` stands for.
    pub(super) fn is(&self, control: &ControlState) -> bool {
        control.mapped && control.id == self.id
    }

    /// Its id and value, if it is a field of control `selector` of `unit`, which has
    /// `data` now.
    pub(super) fn event(&self, (unit, selector): (u8, u8), data: &[u8]) -> Option<(u32, i32)> {
        let is_it = (self.unit, self.selector) == (unit, selector);
        is_it.then(|| (self.id, self.value(data)))
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// `uvc_ctrl_clamp`: the value that the camera gets for `value`.
    pub(super) fn clamp(&self, limits: &ControlState, value: i32) -> Result<i32, i64> {
        match self.kind {
            V4L2_CTRL_TYPE_INTEGER => {
                if let Some(errno) = self.broken {
                    return Err(errno);
                }
                let (min, max) = (limits.min, limits.max);
                let step = (limits.step as u32).max(1);
                let above = value.wrapping_sub(min) as u32;
                let steps = above.wrapping_add(step / 2) / step;
                let value = min.wrapping_add(steps.wrapping_mul(step) as i32);
                // The greatest one wins, where a camera has them the wrong way.
                Ok(if self.data_type == DATA_SIGNED {
                    let value = value.max(min);
                    value.min(max)
                } else {
                    let value = (value as u32).max(min as u32);
                    value.min(max as u32) as i32
                })
            }
            V4L2_CTRL_TYPE_BOOLEAN => Ok(value.clamp(0, 1)),
            V4L2_CTRL_TYPE_MENU => {
                if !(0..self.menu.len() as i32).contains(&value) {
                    return Err(ERANGE);
                }
                if let (DATA_BITMASK, Some(errno)) = (self.data_type, self.broken) {
                    return Err(errno);
                }
                if self.has_item(value as u32) {
                    Ok(value)
                } else {
                    Err(EINVAL)
                }
            }
            _ => Ok(value),
        }
    }

    /// Ask the camera for the limits (`uvc_ctrl_populate_cache`), and tell what
    /// the control is (`__uvc_query_v4l2_ctrl`).
    async fn state(&mut self, units: &dyn ExtensionUnits) -> ControlState {
        let mut state = ControlState::integer(self.id, "", 0, 0, 0, 0, 0);
        state.mapped = true;
        state.ctrl_type = self.kind;
        state.flags = V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
        state.info = self.info & (INFO_AUTO_UPDATE | INFO_ASYNCHRONOUS);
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
        let mut answer = self.limits(units).await;
        if answer == Err(EIO) {
            answer = self.limits(units).await;
        }
        match answer {
            Ok([default, min, max, resolution]) => {
                state.default = self.value(&default);
                self.resolution = self.raw(&resolution);
                if self.kind == V4L2_CTRL_TYPE_INTEGER {
                    (state.min, state.max) = (self.raw(&min), self.raw(&max));
                    state.step = self.resolution;
                }
            }
            Err(errno) => {
                self.broken = Some(errno);
                state.flags |= V4L2_CTRL_FLAG_DISABLED;
            }
        }
        state
    }

    async fn limits(&self, units: &dyn ExtensionUnits) -> Result<[Vec<u8>; 4], i64> {
        let ask = |request: u8| units.query(request, self.unit, self.selector, vec![0; self.len]);
        let default = ask(GET_DEF).await?;
        let min = ask(GET_MIN).await?;
        let max = ask(GET_MAX).await?;
        // Some cameras choke on this one, and do without.
        let resolution = if self.has_resolution {
            ask(GET_RES).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok([default, min, max, resolution])
    }

    /// GET_CUR of the whole control. Zeroes if it does not tell what it is.
    async fn load(&self, units: &dyn ExtensionUnits) -> Result<Vec<u8>, i64> {
        let data = vec![0; self.len];
        if self.info & CAP_GET == 0 {
            return Ok(data);
        }
        units.query(GET_CUR, self.unit, self.selector, data).await
    }

    /// `__uvc_ctrl_get`.
    pub(super) async fn get(&self, units: &dyn ExtensionUnits) -> Result<i32, i64> {
        if self.info & CAP_GET == 0 {
            return Err(EACCES);
        }
        Ok(self.value(&self.load(units).await?))
    }
}

/// One control of a unit that a request changes, and the V4L2 controls in it.
pub(super) struct Write {
    unit: u8,
    selector: u8,
    data: Vec<u8>,
    /// The place in the request of the first of `ids`.
    first: usize,
    ids: Vec<u32>,
}

/// `uvc_ctrl_set` of those of `wanted` that are in `mappings`, each with its
/// place there. Reads what else the controls hold, and sends nothing yet. They
/// come in the order of the units, and of the controls in each.
pub(super) async fn prepare(
    units: &dyn ExtensionUnits,
    mappings: &[(usize, Arc<Mapping>)],
    wanted: &[(u32, i32)],
) -> Result<Vec<Write>, (i64, usize)> {
    let mut writes: Vec<Write> = Vec::new();
    for (at, mapping) in mappings {
        let (id, value) = wanted[*at];
        let place = (mapping.unit, mapping.selector);
        let mut known = writes.iter();
        let known = match known.position(|write| (write.unit, write.selector) == place) {
            Some(known) => known,
            None => {
                let data = if mapping.bits == mapping.len * 8 {
                    vec![0; mapping.len]
                } else {
                    mapping.load(units).await.map_err(|e| (e, *at))?
                };
                writes.push(Write {
                    unit: mapping.unit,
                    selector: mapping.selector,
                    data,
                    first: *at,
                    ids: Vec::new(),
                });
                writes.len() - 1
            }
        };
        mapping.put(value, &mut writes[known].data);
        writes[known].ids.push(id);
    }
    let order: Vec<u8> = units.units().iter().map(|unit| unit.id).collect();
    writes.sort_by_key(|write| {
        (
            order.iter().position(|id| *id == write.unit),
            write.selector,
        )
    });
    Ok(writes)
}

/// `uvc_ctrl_commit_entity` for the units: send `writes` until the camera refuses
/// one.
pub(super) async fn commit(
    units: &dyn ExtensionUnits,
    writes: Vec<Write>,
    committed: &mut Committed,
) {
    // Where the controls of the present unit begin in `taken`.
    let mut begin = (None, 0);
    for write in writes {
        if begin.0 != Some(write.unit) {
            for (_, whole) in &mut committed.taken[begin.1..] {
                *whole = true;
            }
            begin = (Some(write.unit), committed.taken.len());
        }
        let sent = units.query(SET_CUR, write.unit, write.selector, write.data);
        if let Err(errno) = sent.await {
            committed.failed = Some((errno, write.first));
            return;
        }
        committed
            .taken
            .extend(write.ids.iter().map(|id| (*id, false)));
    }
    for (_, whole) in &mut committed.taken[begin.1..] {
        *whole = true;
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
        _ => return Err(ENOTTY),
    };
    if id & !ID_MASK != 0 {
        return Err(EINVAL);
    }
    let units = dev.lock().extension_units.clone().ok_or(ENOENT)?;
    let found = units.units().into_iter();
    let mut found = found.filter(|unit| unit.guid == guid);
    let unit = found.find(|unit| unit.has(selector)).ok_or(ENOENT)?.id;

    wait_for_controls(dev).await;
    let turn = dev.lock().control_lock.clone();
    let turn = interruptible(turn.lock()).await;
    let _turn = turn.ok_or(ERESTARTSYS)?;
    let known = unit::control_info(&*units, unit, selector).await;
    let (len, info) = known.map_err(|_| ENOENT)?;
    let (bits, offset) = (usize::from(bits), usize::from(offset));
    if bits > 32 || offset + bits > len * 8 {
        return Err(EINVAL);
    }
    {
        let g = dev.lock();
        let mut same = g.mappings.iter();
        if same.any(|m| (m.unit, m.selector, m.id) == (unit, selector, id)) {
            return Err(EEXIST);
        }
        // So that an application cannot have memory without end.
        if g.mappings.len() >= MAX_MAPPINGS {
            return Err(ENOMEM);
        }
    }
    let mut mapping = Mapping {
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
        has_resolution: true,
        resolution: 0,
        broken: None,
    };
    let state = mapping.state(&*units).await;
    let mut g = dev.lock();
    g.mappings.push(Arc::new(mapping));
    g.controls.push(state);
    Ok(())
}
