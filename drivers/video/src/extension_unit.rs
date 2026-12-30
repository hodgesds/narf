// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `UVCIOC_CTRL_QUERY`: a request of an application to a control of one of the
//! camera's extension units.
//!
//! Linux ref: `uvc_xu_ctrl_query` and `uvc_ctrl_init_xu_ctrl` in
//! `drivers/media/usb/uvc/uvc_ctrl.c`, `uvc_v4l2_compat_ioctl32` in `uvc_v4l2.c`
//! there (v7.4).

use alloc::string::String;

use narf_filesystem::sysfs::param_set_bool;

use super::*;
use crate::trace::Guid;

pub(super) const UVCIOC_CTRL_QUERY: u32 = 0xC010_7521;
pub(super) const UVCIOC_CTRL_QUERY32: u32 = 0xC00C_7521;

const EBADRQC: i64 = 56;

// Requests of the USB video class.
pub(super) const SET_CUR: u8 = 0x01;
pub(super) const GET_CUR: u8 = 0x81;
pub(super) const GET_MIN: u8 = 0x82;
pub(super) const GET_MAX: u8 = 0x83;
pub(super) const GET_RES: u8 = 0x84;
const GET_LEN: u8 = 0x85;
pub(super) const GET_INFO: u8 = 0x86;
pub(super) const GET_DEF: u8 = 0x87;

/// `UVC_CONTROL_CAP_GET` and `UVC_CONTROL_CAP_SET`
pub(super) const CAP_GET: u8 = 1 << 0;
pub(super) const CAP_SET: u8 = 1 << 1;

/// The controls that could turn off what shows that the camera is on, by the unit's
/// GUID and selector (`uvc_ctrl_is_privacy_control`).
const PRIVACY_CONTROLS: [([u8; 16], u8); 2] = [
    (
        [
            0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xab, 0x49, 0xb8, 0xcc, 0xb3, 0x85, 0x5e, 0x8d,
            0x22, 0x1f,
        ],
        1,
    ),
    (
        [
            0x21, 0x2d, 0xe5, 0xff, 0x30, 0x80, 0x2c, 0x4e, 0x82, 0xd9, 0xf5, 0x87, 0xd0, 0x05,
            0x40, 0xbd,
        ],
        9,
    ),
];

/// An extension unit as its descriptor has it.
#[derive(Clone, Debug)]
pub struct ExtensionUnit {
    /// `bUnitID`
    pub id: u8,
    /// `guidExtensionCode`
    pub guid: [u8; 16],
    /// `bmControls`: bit 0 stands for selector 1.
    pub controls: Vec<u8>,
}

impl ExtensionUnit {
    /// Whether its descriptor names control `selector`.
    pub fn has(&self, selector: u8) -> bool {
        let bit = usize::from(selector).wrapping_sub(1);
        let byte = self.controls.get(bit / 8);
        byte.is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
    }
}

/// The value of a parameter of uvcvideo, of the built-in driver or of the module.
pub fn parameter(name: &str) -> Option<String> {
    let module = narf_filesystem::sysfs::find_module_kobject("uvcvideo")?;
    module.get_child("parameters")?.attr_show(name)
}

/// Whether control `selector` of the unit with `guid` is not for applications,
/// as long as the parameter `allow_privacy_override` does not say otherwise.
pub fn is_refused(guid: &[u8; 16], selector: u8) -> bool {
    if !PRIVACY_CONTROLS.contains(&(*guid, selector)) {
        return false;
    }
    let allowed = parameter("allow_privacy_override");
    let allowed = allowed.map(|text| param_set_bool(text.trim_end().as_bytes()));
    !matches!(allowed, Some(Ok(true)))
}

/// What a request to a unit gives back, or an errno.
pub type UnitHookFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, i64>> + Send>>;

/// The units of a camera, which its class driver knows.
pub trait ExtensionUnits: Send + Sync + core::fmt::Debug {
    /// Its extension units.
    fn units(&self) -> Vec<ExtensionUnit>;

    /// `uvc_query_ctrl`: the class request `request` to control `selector` of
    /// `unit`, whatever unit or terminal that is, with `data` as its data stage.
    /// Answers those bytes, which the camera has replaced if it is one of the GET
    /// requests.
    fn query(&self, request: u8, unit: u8, selector: u8, data: Vec<u8>) -> UnitHookFuture;
}

/// What a control of an extension unit is (`uvc_control_info`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnitInfo {
    /// The unit and the selector.
    pub(super) place: (u8, u8),
    /// The bytes of the control.
    pub(super) len: usize,
    /// GET_INFO of it.
    pub(super) info: u8,
    /// Whether the camera may be asked for GET_RES.
    pub(super) has_resolution: bool,
}

/// What is known of the control at `place`.
pub(super) fn known_info(dev: &IrqSafeSpinLock<VideoDevice>, place: (u8, u8)) -> Option<UnitInfo> {
    let g = dev.lock();
    let mut known = g.unit_infos.iter();
    known.find(|known| known.place == place).copied()
}

/// `uvc_ctrl_init_xu_ctrl`: what control `selector` of the extension unit `entity` is. The
/// camera is asked for its length and its GET_INFO when the control is first used. For who
/// has the controls to itself.
pub(super) async fn control_info(
    dev: &IrqSafeSpinLock<VideoDevice>,
    units: &dyn ExtensionUnits,
    entity: &ExtensionUnit,
    selector: u8,
) -> Result<UnitInfo, i64> {
    let place = (entity.id, selector);
    if let Some(known) = known_info(dev, place) {
        return Ok(known);
    }
    let guid = Guid(&entity.guid);
    let said = units.query(GET_LEN, entity.id, selector, vec![0; 2]).await;
    let said = said.and_then(|said| <[u8; 2]>::try_from(&said[..]).map_err(|_| EIO));
    let len = said.map(u16::from_le_bytes).inspect_err(|e| {
        crate::uvc_dbg!(
            Control,
            "GET_LEN failed on control {guid}/{selector} ({})",
            -e
        );
    })?;
    let said = units.query(GET_INFO, entity.id, selector, vec![0; 1]).await;
    let said = said.and_then(|said| said.first().copied().ok_or(EIO));
    let info = said.inspect_err(|e| {
        crate::uvc_dbg!(
            Control,
            "Failed to get flags for control {guid}/{selector} ({})",
            -e
        );
    })?;
    crate::uvc_dbg!(
        Control,
        "XU control {guid}/{selector} queried: len {len}, flags {{ get {} set {} auto {} }}",
        u8::from(info & CAP_GET != 0),
        u8::from(info & CAP_SET != 0),
        u8::from(info & INFO_AUTO_UPDATE != 0)
    );
    let known = UnitInfo {
        place,
        len: usize::from(len),
        info,
        has_resolution: true,
    };
    let added = add_info(dev, &entity.guid, known);
    added.inspect_err(|_| {
        let path = dev.lock().camera.path.clone();
        crate::uvc_dbg!(
            Control,
            "Failed to initialize control {guid}/{selector} on device {path} entity {}",
            entity.id
        );
    })?;
    Ok(known)
}

/// `uvc_ctrl_add_info`: from now on it is known what a control of the unit with `guid` is.
pub(super) fn add_info(
    dev: &IrqSafeSpinLock<VideoDevice>,
    guid: &[u8; 16],
    info: UnitInfo,
) -> Result<(), i64> {
    let path = {
        let mut g = dev.lock();
        g.unit_infos.try_reserve(1).map_err(|_| ENOMEM)?;
        g.unit_infos.push(info);
        g.camera.path.clone()
    };
    let (unit, selector) = info.place;
    crate::uvc_dbg!(
        Control,
        "Added control {}/{selector} to device {path} entity {unit}",
        Guid(guid)
    );
    Ok(())
}

/// `UVCIOC_CTRL_QUERY` in either layout. `None` if `cmd` is another request, or
/// the node a metadata node.
pub(super) async fn ctrl_query(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<Option<u64>, FsError> {
    let len = match cmd {
        UVCIOC_CTRL_QUERY => 16,
        UVCIOC_CTRL_QUERY32 if ctx.in_compat_syscall() => 12,
        _ => return Ok(None),
    };
    let units = {
        let g = dev.lock();
        if g.meta.is_some() {
            return Ok(None);
        }
        g.extension_units.clone()
    };
    let mut b = [0u8; 16];
    ctx.read(arg, &mut b[..len])?;
    let at = if len == 16 {
        rd_u64(&b, 8)
    } else {
        u64::from(rd_u32(&b, 8))
    };
    let (unit, selector, request) = (b[0], b[1], b[2]);
    let asked = usize::from(u16::from_ne_bytes([b[4], b[5]]));

    let Some(units) = units else {
        return Ok(Some(errno(ENOENT)));
    };
    let found = units.units().into_iter().find(|entity| entity.id == unit);
    let Some(entity) = found else {
        crate::uvc_dbg!(Control, "Extension unit {unit} not found");
        return Ok(Some(errno(ENOENT)));
    };
    let guid = Guid(&entity.guid);
    if !entity.has(selector) {
        crate::uvc_dbg!(Control, "Control {guid}/{selector} not found");
        return Ok(Some(errno(ENOENT)));
    }
    if is_refused(&entity.guid, selector) {
        crate::uvc_dbg!(
            Control,
            "Blocking access to privacy related Control {guid}/{selector}"
        );
        return Ok(Some(errno(EACCES)));
    }
    let turn = dev.lock().control_lock.clone();
    let turn = interruptible(turn.lock()).await;
    let _turn = turn.ok_or(FsError::Restart)?;
    let Ok(known) = control_info(dev, &*units, &entity, selector).await else {
        return Ok(Some(errno(ENOENT)));
    };
    let (length, info) = (known.len, known.info);
    let (size, allowed) = match request {
        GET_CUR => (length, info & CAP_GET != 0),
        SET_CUR => (length, info & CAP_SET != 0),
        GET_MIN | GET_MAX | GET_DEF => (length, true),
        GET_RES => (length, known.has_resolution),
        GET_LEN => (2, true),
        GET_INFO => (1, true),
        _ => return Ok(Some(errno(EINVAL))),
    };
    if size != asked {
        return Ok(Some(errno(ENOBUFS)));
    }
    if !allowed {
        return Ok(Some(errno(EBADRQC)));
    }
    let mut data = vec![0u8; size];
    if request == SET_CUR {
        ctx.read(at, &mut data)?;
    }
    let data = match units.query(request, unit, selector, data).await {
        Ok(data) if data.len() == size => data,
        Ok(_) => return Ok(Some(errno(EIO))),
        Err(e) => return Ok(Some(errno(e))),
    };
    if request != SET_CUR {
        ctx.write(at, &data)?;
    }
    ctx.write(arg, &b[..len])?;
    Ok(Some(0))
}
