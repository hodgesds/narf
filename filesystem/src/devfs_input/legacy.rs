// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/input/jsN`, `/dev/input/mouseN` and `/dev/input/mice`, the input
//! nodes from before evdev.
//!
//! What they read is made in `narf_input::joydev` and
//! `narf_input::mousedev`. Here are the files: their names and numbers, the
//! order of errors, and the `JSIOC*` requests. Unlike those of `eventN`, the
//! numbers are used again after their device is gone, so a node stands for
//! whichever device has its number when it is opened.
//!
//! Follows Linux `drivers/input/joydev.c` and `drivers/input/mousedev.c`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_input::evdev::{DeviceId, DeviceNode, ROUTER};
use narf_input::joydev::{
    JoystickReader, AXIS_CODES, BUTTON_CODES, JS_CORR_SIZE, JS_EVENT_SIZE, JS_GLUE_CORR,
    JS_GLUE_SIZE, JS_STATE_SIZE,
};
use narf_input::mousedev::{MouseReader, MICE_MINOR, MOUSE_MINOR_BASE};

use super::evdev_ioctl::write;
use super::{identity_bytes, ioc, node_meta, node_meta_update, NodeKey, NodeMeta};
use crate::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat, POLL_IN};

/// One of these nodes, by its number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum LegacyNode {
    Joystick(u32),
    Mouse(u32),
    Mice,
}

impl LegacyNode {
    /// The nodes `node` has. `mice` belongs to none.
    pub(crate) fn of(node: &DeviceNode) -> impl Iterator<Item = Self> {
        let mouse = node.mouse().map(|mouse| Self::Mouse(mouse.number()));
        let joystick = node.joystick().map(|js| Self::Joystick(js.number()));
        mouse.into_iter().chain(joystick)
    }

    /// Its name under `/dev/input`.
    pub(crate) fn name(self) -> String {
        match self {
            Self::Joystick(n) => format!("js{n}"),
            Self::Mouse(n) => format!("mouse{n}"),
            Self::Mice => String::from("mice"),
        }
    }

    /// The node of that name, whether or not a device has it.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        let node = if name == "mice" {
            Self::Mice
        } else if let Some(n) = name.strip_prefix("js") {
            Self::Joystick(n.parse().ok()?)
        } else {
            Self::Mouse(name.strip_prefix("mouse")?.parse().ok()?)
        };
        // Not "js00" or "js+1".
        (node.name() == name).then_some(node)
    }

    /// Its minor, of major 13.
    pub(crate) fn minor(self) -> u32 {
        match self {
            Self::Joystick(n) => n,
            Self::Mouse(n) => MOUSE_MINOR_BASE + n,
            Self::Mice => MICE_MINOR,
        }
    }

    /// The device that has it now. None for `mice`.
    fn device(self) -> Option<Arc<DeviceNode>> {
        let mut nodes = ROUTER.nodes().into_iter();
        nodes.find(|node| Self::of(node).any(|n| n == self))
    }

    fn key(self, device: DeviceId) -> NodeKey {
        match self {
            Self::Joystick(_) => NodeKey::Joystick(device),
            Self::Mouse(_) => NodeKey::Mouse(device),
            Self::Mice => NodeKey::Mice,
        }
    }

    /// The node of that name, if there is one.
    pub(super) fn lookup(name: &str) -> Option<LegacyInputFile> {
        let node = Self::parse(name)?;
        let exists = node == Self::Mice || node.device().is_some();
        exists.then_some(LegacyInputFile { node, open: None })
    }
}

/// An open of one of them.
#[derive(Debug)]
enum Client {
    Joystick(JoystickReader),
    Mouse(MouseReader),
}

/// `/dev/input/jsN`, `mouseN` or `mice`: one open of it, or the prototype a
/// devfs lookup returns, which has no client and follows no device.
#[derive(Debug)]
pub(crate) struct LegacyInputFile {
    node: LegacyNode,
    /// With the device it is open on: 0, which is none, for `mice`.
    open: Option<(DeviceId, Client)>,
}

impl LegacyInputFile {
    /// `joydev_open` and `mousedev_open`; `-ENODEV` with no such device.
    fn open(node: LegacyNode) -> Result<Self, FsError> {
        let (id, client) = if node == LegacyNode::Mice {
            (DeviceId(0), Some(Client::Mouse(MouseReader::open_mice())))
        } else {
            let device = node.device().ok_or(FsError::NoDevice)?;
            let id = device.id;
            let client = match node {
                LegacyNode::Joystick(_) => JoystickReader::open(device).map(Client::Joystick),
                _ => MouseReader::open(device).map(Client::Mouse),
            };
            (id, client)
        };
        let client = client.ok_or(FsError::NoDevice)?;
        Ok(Self {
            node,
            open: Some((id, client)),
        })
    }

    fn client(&self) -> Result<&Client, FsError> {
        // Only an O_PATH descriptor has no client, and the syscall layer
        // refuses I/O on those first.
        let (_, client) = self.open.as_ref().ok_or(FsError::BadFd)?;
        Ok(client)
    }

    /// What its owner and mode are kept under. A new device's node starts
    /// afresh.
    fn meta_key(&self) -> NodeKey {
        let id = match &self.open {
            Some((id, _)) => *id,
            None => self.node.device().map_or(DeviceId(0), |device| device.id),
        };
        self.node.key(id)
    }

    fn meta(&self) -> NodeMeta {
        node_meta(self.meta_key())
    }
}

/// `joydev_read`, short of the wait.
fn read_joystick(js: &JoystickReader, buf: &mut [u8]) -> Result<usize, FsError> {
    if !js.node().is_alive() {
        return Err(FsError::NoDevice);
    }
    if buf.len() < JS_EVENT_SIZE {
        return Err(FsError::InvalidData);
    }
    if buf.len() == JS_STATE_SIZE {
        // How version 0.x drivers were read, which had one size for it.
        buf.copy_from_slice(&js.read_state());
        return Ok(JS_STATE_SIZE);
    }
    match js.read_events(buf) {
        0 => Err(FsError::WouldBlock),
        len => Ok(len),
    }
}

/// `mousedev_read`, short of the wait.
fn read_mouse(mouse: &MouseReader, buf: &mut [u8]) -> Result<usize, FsError> {
    if !mouse.is_valid() {
        return Err(FsError::NoDevice);
    }
    if buf.is_empty() && mouse.readiness().mask() & POLL_IN != 0 {
        return Ok(0);
    }
    match mouse.read(buf) {
        0 => Err(FsError::WouldBlock),
        len => Ok(len),
    }
}

impl FileOps for LegacyInputFile {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let result = self.client().and_then(|client| match client {
                Client::Joystick(js) => read_joystick(js, buf),
                Client::Mouse(mouse) => read_mouse(mouse, buf),
            });
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// A mouse takes PS/2 commands. A joystick has no `write`, which is
    /// `-EINVAL`.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let result = self.client().and_then(|client| match client {
                Client::Joystick(_) => Err(FsError::InvalidData),
                Client::Mouse(mouse) => {
                    mouse.write(buf);
                    Ok(buf.len())
                }
            });
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: self.meta().perms,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let meta = self.meta();
        (meta.uid, meta.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            node_meta_update(self.meta_key(), |meta| {
                meta.uid = uid;
                meta.gid = gid;
            });
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            node_meta_update(self.meta_key(), |meta| meta.perms = perms & 0o7777);
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        (13 << 8) | u64::from(self.node.minor())
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// `joydev_poll` and `mousedev_poll`.
    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.readiness_mask().unwrap_or(0)
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        match self.client().ok().map(|client| match client {
            Client::Joystick(js) => js.readiness(),
            Client::Mouse(mouse) => mouse.readiness(),
        }) {
            Some(cell) => {
                f(cell);
                true
            }
            None => false,
        }
    }

    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn is_stream(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        self.open_instance_checked(false).ok().flatten()
    }

    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(Some(TcbArc::new(Self::open(self.node)?)))
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        let result = self.client().and_then(|client| match client {
            Client::Joystick(js) => joydev_ioctl(js, cmd, arg, context),
            // No `unlocked_ioctl`: `-ENOTTY`.
            Client::Mouse(_) => Err(FsError::NotATty),
        });
        Box::pin(async move { result })
    }
}

// ── Joystick requests ─────────────────────────────────────────────────

const fn js(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'j' as u32) << 8) | nr
}

const WRITE: u32 = 1;
const READ: u32 = 2;

// `include/uapi/linux/joystick.h`.
const JSIOCGVERSION: u32 = js(READ, 0x01, 4);
const JSIOCGAXES: u32 = js(READ, 0x11, 1);
const JSIOCGBUTTONS: u32 = js(READ, 0x12, 1);
const JSIOCSCORR: u32 = js(WRITE, 0x21, JS_CORR_SIZE as u32);
const JSIOCGCORR: u32 = js(READ, 0x22, JS_CORR_SIZE as u32);
// These take a buffer of any size, which is not part of the match.
const JSIOCGNAME: u32 = js(READ, 0x13, 0);
const JSIOCSAXMAP: u32 = js(WRITE, 0x31, 0);
const JSIOCGAXMAP: u32 = js(READ, 0x32, 0);
const JSIOCSBTNMAP: u32 = js(WRITE, 0x33, 0);
const JSIOCGBTNMAP: u32 = js(READ, 0x34, 0);
const SIZE_MASK: u32 = 0x3fff << 16;

/// `JS_VERSION`.
const JS_VERSION: u32 = 0x02_0100;

/// Requests of version 0.x drivers, for fields of `struct
/// JS_DATA_SAVE_TYPE`.
///
/// LINUX-GAP: `JS_GET_CAL` never reaches Linux's driver, whose VFS takes
/// number 2 for `FIGETBSZ`.
const JS_SET_CAL: u32 = 1;
const JS_GET_CAL: u32 = 2;
const JS_SET_TIMEOUT: u32 = 3;
const JS_GET_TIMEOUT: u32 = 4;
const JS_SET_TIMELIMIT: u32 = 5;
const JS_GET_TIMELIMIT: u32 = 6;
const JS_GET_ALL: u32 = 7;
const JS_SET_ALL: u32 = 8;

/// `joydev_ioctl`.
fn joydev_ioctl(
    js: &JoystickReader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    if !js.node().is_alive() {
        return Err(FsError::NoDevice);
    }
    match cmd {
        JS_SET_CAL..=JS_SET_ALL => version_0_ioctl(js, cmd, arg, ctx),
        JSIOCGVERSION => write(ctx, arg, &JS_VERSION.to_ne_bytes()).map(|()| 0),
        JSIOCGAXES => write(ctx, arg, &[js.axes() as u8]).map(|()| 0),
        JSIOCGBUTTONS => write(ctx, arg, &[js.buttons() as u8]).map(|()| 0),
        // One `struct js_corr` for each axis, whatever the size in the
        // request.
        JSIOCSCORR => {
            js.set_corrections(&read_vec(ctx, arg, js.axes() * JS_CORR_SIZE)?);
            Ok(0)
        }
        JSIOCGCORR => write(ctx, arg, &js.corrections()).map(|()| 0),
        _ => sized_ioctl(js, cmd, arg, ctx),
    }
}

fn read_vec(ctx: &dyn IoctlContext, address: u64, len: usize) -> Result<Vec<u8>, FsError> {
    let mut bytes = alloc::vec![0; len];
    if len != 0 {
        ctx.read(address, &mut bytes)
            .map_err(|_| FsError::BadAddress)?;
    }
    Ok(bytes)
}

/// "Process variable-sized commands", which return how much they copied.
fn sized_ioctl(
    js: &JoystickReader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let len = ioc::size(cmd) as usize;
    let copy_out = |bytes: &[u8]| {
        let bytes = &bytes[..len.min(bytes.len())];
        write(ctx, arg, bytes).map(|()| bytes.len() as u64)
    };
    match cmd & !SIZE_MASK {
        JSIOCSAXMAP => {
            let map = read_vec(ctx, arg, len.min(AXIS_CODES))?;
            js.set_axis_map(&map)
                .map(|()| 0)
                .map_err(|_| FsError::InvalidData)
        }
        JSIOCGAXMAP => copy_out(&js.axis_map()),
        JSIOCSBTNMAP => {
            if len % 2 != 0 {
                return Err(FsError::InvalidData);
            }
            let bytes = read_vec(ctx, arg, len.min(BUTTON_CODES * 2))?;
            let codes = bytes.chunks_exact(2);
            let map: Vec<u16> = codes.map(|c| u16::from_ne_bytes([c[0], c[1]])).collect();
            js.set_button_map(&map)
                .map(|()| 0)
                .map_err(|_| FsError::InvalidData)
        }
        JSIOCGBTNMAP => {
            let map = js.button_map();
            let bytes: Vec<u8> = map.iter().flat_map(|code| code.to_ne_bytes()).collect();
            copy_out(&bytes)
        }
        JSIOCGNAME => copy_out(&identity_bytes(&js.node().caps.name, "narf-input")),
        _ => Err(FsError::InvalidData),
    }
}

fn version_0_ioctl(
    js: &JoystickReader,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    // JS_CORR, JS_TIMEOUT, JS_TIMELIMIT and all of it.
    let field = match cmd {
        JS_SET_CAL | JS_GET_CAL => JS_GLUE_CORR..JS_GLUE_CORR + JS_STATE_SIZE,
        JS_SET_TIMEOUT | JS_GET_TIMEOUT => 0..4,
        JS_SET_TIMELIMIT | JS_GET_TIMELIMIT => 16..24,
        _ => 0..JS_GLUE_SIZE,
    };
    match cmd {
        JS_GET_CAL | JS_GET_TIMEOUT | JS_GET_TIMELIMIT | JS_GET_ALL => {
            write(ctx, arg, &js.glue()[field]).map(|()| 0)
        }
        _ => {
            let bytes = read_vec(ctx, arg, field.len())?;
            js.set_glue(field.start, &bytes);
            Ok(0)
        }
    }
}
