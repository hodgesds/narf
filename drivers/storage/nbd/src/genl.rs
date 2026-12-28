// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/nbd-netlink.h
// Modified 2026-12-24: rewritten in Rust for NARF on its generic netlink; the
// sockets of a request are looked up before anything is changed.
// Linux kernel credits: see LICENSES.md.

//! The generic netlink family `nbd`, through which `nbd-client` and others
//! connect devices without a process that stays.

use narf_lib::tcb_arena::TcbArc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::{wait_sync, FileOps, FsError};
use narf_net::netlink_generic::{
    publish_event, register_context_handler, register_family, GenlFamily, GenlMulticastGroup,
    GenlOperation, GenlReply, RequestContext,
};

use crate::device::{self, Setup};

/// Linux gives out the number of the family and that of its group; here they
/// are fixed, as for the other families.
pub const FAMILY: u16 = 0x20;
pub const GROUP: u32 = 60;
/// `init_net`, where dead connections are announced.
const INIT_NET: u64 = 0;

pub const CMD_CONNECT: u8 = 1;
pub const CMD_DISCONNECT: u8 = 2;
pub const CMD_RECONFIGURE: u8 = 3;
pub const CMD_LINK_DEAD: u8 = 4;
pub const CMD_STATUS: u8 = 5;

pub const ATTR_INDEX: u16 = 1;
pub const ATTR_SIZE_BYTES: u16 = 2;
pub const ATTR_BLOCK_SIZE_BYTES: u16 = 3;
pub const ATTR_TIMEOUT: u16 = 4;
pub const ATTR_SERVER_FLAGS: u16 = 5;
pub const ATTR_CLIENT_FLAGS: u16 = 6;
pub const ATTR_SOCKETS: u16 = 7;
pub const ATTR_DEAD_CONN_TIMEOUT: u16 = 8;
pub const ATTR_DEVICE_LIST: u16 = 9;
pub const ATTR_BACKEND_IDENTIFIER: u16 = 10;
const ATTR_MAX: u16 = ATTR_BACKEND_IDENTIFIER;

/// In a socket list, and in one of its items.
pub const SOCK_ITEM: u16 = 1;
pub const SOCK_FD: u16 = 1;
/// In a device list, and in one of its items.
pub const DEVICE_ITEM: u16 = 1;
pub const DEVICE_INDEX: u16 = 1;
pub const DEVICE_CONNECTED: u16 = 2;

/// `NBD_CFLAG_*`.
pub const CFLAG_DESTROY_ON_DISCONNECT: u64 = 1 << 0;
pub const CFLAG_DISCONNECT_ON_CLOSE: u64 = 1 << 1;

const EPERM: i32 = 1;
const EIO: i32 = 5;
const ENXIO: i32 = 6;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;

fn errno(e: FsError) -> i32 {
    match e {
        FsError::NoDeviceAddress => ENXIO,
        FsError::BadFd => EBADF,
        FsError::OutOfMemory => ENOMEM,
        FsError::Busy => EBUSY,
        FsError::AlreadyExists => EEXIST,
        FsError::InvalidData => EINVAL,
        FsError::NoSpace => ENOSPC,
        _ => EIO,
    }
}

/// `nla_for_each_attr`: the type and the bytes of each attribute.
pub fn attributes(mut raw: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let head = raw.get(..4)?;
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        // Without the flags `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER`.
        let kind = u16::from_ne_bytes([head[2], head[3]]) & 0x3fff;
        let data = raw.get(4..len)?;
        raw = raw.get((len + 3) & !3..).unwrap_or(&[]);
        Some((kind, data))
    })
}

pub fn put(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The attributes of a request, by type; of several of a type the last one.
struct Attributes<'a>([Option<&'a [u8]>; ATTR_MAX as usize + 1]);

impl<'a> Attributes<'a> {
    /// `nla_parse_deprecated` with `nbd_attr_policy`.
    fn parse(raw: &'a [u8]) -> Result<Self, i32> {
        let mut all = [None; ATTR_MAX as usize + 1];
        for (kind, data) in attributes(raw) {
            let least = match kind {
                1 => 4,
                2..=6 | ATTR_DEAD_CONN_TIMEOUT => 8,
                ATTR_SOCKETS | ATTR_DEVICE_LIST if !data.is_empty() => 4,
                _ => 0,
            };
            if data.len() < least {
                return Err(ERANGE);
            }
            if let Some(place) = all.get_mut(usize::from(kind)) {
                *place = Some(data);
            }
        }
        Ok(Self(all))
    }

    fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.0[usize::from(kind)]
    }

    fn u32(&self, kind: u16) -> Option<u32> {
        self.get(kind).and_then(word)
    }

    fn u64(&self, kind: u16) -> Option<u64> {
        let raw = self.get(kind)?;
        raw.first_chunk().map(|raw| u64::from_ne_bytes(*raw))
    }

    /// The sockets of the caller that the request names.
    fn sockets(&self) -> Result<Vec<TcbArc<dyn FileOps>>, i32> {
        let mut found = Vec::new();
        for (kind, item) in attributes(self.get(ATTR_SOCKETS).unwrap_or(&[])) {
            if kind != SOCK_ITEM {
                return Err(EINVAL);
            }
            let fd = attributes(item).filter(|(kind, _)| *kind == SOCK_FD).last();
            let Some((_, fd)) = fd else {
                continue;
            };
            let fd = i32::try_from(word(fd).ok_or(EINVAL)?).map_err(|_| EINVAL)?;
            found.push(narf_filesystem::caller_file(fd).map_err(errno)?);
        }
        Ok(found)
    }

    fn setup(&self) -> Result<Setup, i32> {
        let backend = self.get(ATTR_BACKEND_IDENTIFIER).map(|raw| {
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).into_owned()
        });
        let client_flags = self.u64(ATTR_CLIENT_FLAGS).map(|flags| {
            (
                flags & CFLAG_DESTROY_ON_DISCONNECT != 0,
                flags & CFLAG_DISCONNECT_ON_CLOSE != 0,
            )
        });
        Ok(Setup {
            index: self.u32(ATTR_INDEX),
            bytes: self.u64(ATTR_SIZE_BYTES),
            block_size: self.u64(ATTR_BLOCK_SIZE_BYTES),
            timeout: self.u64(ATTR_TIMEOUT),
            dead_conn_timeout: self.u64(ATTR_DEAD_CONN_TIMEOUT),
            server_flags: self.u64(ATTR_SERVER_FLAGS).map(|flags| flags as u32),
            client_flags,
            sockets: self.sockets()?,
            backend,
            pid: narf_filesystem::procfs::current_pid() as u32,
        })
    }
}

fn word(raw: &[u8]) -> Option<u32> {
    raw.first_chunk().map(|raw| u32::from_ne_bytes(*raw))
}

fn index_reply(command: u8, index: u32) -> GenlReply {
    let mut attrs = Vec::new();
    put(&mut attrs, ATTR_INDEX, &index.to_ne_bytes());
    GenlReply { command, attrs }
}

/// `nbd_genl_status`: which devices there are, or whether one is connected.
fn status(index: Option<u32>) -> GenlReply {
    let mut list = Vec::new();
    // -1 asks for all, as asking for none does.
    let index = index.filter(|&index| index != u32::MAX);
    for device in device::devices() {
        if index.is_some_and(|index| index != device.index) {
            continue;
        }
        let mut item = Vec::new();
        put(&mut item, DEVICE_INDEX, &device.index.to_ne_bytes());
        put(
            &mut item,
            DEVICE_CONNECTED,
            &[u8::from(device.is_connected())],
        );
        put(&mut list, DEVICE_ITEM, &item);
    }
    let mut attrs = Vec::new();
    put(&mut attrs, ATTR_DEVICE_LIST, &list);
    GenlReply {
        command: CMD_STATUS,
        attrs,
    }
}

fn handle(
    command: u8,
    raw: &[u8],
    dump: bool,
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    if dump {
        return Err(EOPNOTSUPP);
    }
    let attrs = Attributes::parse(raw)?;
    let index = attrs.u32(ATTR_INDEX);
    if command == CMD_STATUS {
        return Ok(vec![status(index)]);
    }
    if !context.init_sys_admin {
        return Err(EPERM);
    }
    match command {
        CMD_CONNECT => {
            // Too large a number has no minor numbers left. -1 is no number.
            if index.is_some_and(|index| index > device::max_index()) {
                return Err(EINVAL);
            }
            if attrs.get(ATTR_SOCKETS).is_none() || attrs.get(ATTR_SIZE_BYTES).is_none() {
                return Err(EINVAL);
            }
            let index = wait_sync(device::connect(attrs.setup()?)).map_err(errno)?;
            Ok(vec![index_reply(CMD_CONNECT, index)])
        }
        CMD_DISCONNECT => {
            let index = index.ok_or(EINVAL)?;
            wait_sync(device::disconnect(index)).map_err(errno)?;
            Ok(Vec::new())
        }
        CMD_RECONFIGURE => {
            index.ok_or(EINVAL)?;
            wait_sync(device::reconfigure(attrs.setup()?)).map_err(errno)?;
            Ok(Vec::new())
        }
        _ => Err(EOPNOTSUPP),
    }
}

fn no_context(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
    Err(EOPNOTSUPP)
}

/// `nbd_mcast_index`: tell the listeners that a connection of the device died.
pub fn link_dead(index: u32) {
    publish_event(FAMILY, GROUP, INIT_NET, index_reply(CMD_LINK_DEAD, index));
}

/// `genl_register_family(&nbd_genl_family)`.
pub fn register() {
    const DO: u32 = 1 << 1;
    static OPERATIONS: [GenlOperation; 4] = [
        GenlOperation {
            command: CMD_CONNECT,
            flags: DO,
        },
        GenlOperation {
            command: CMD_DISCONNECT,
            flags: DO,
        },
        GenlOperation {
            command: CMD_RECONFIGURE,
            flags: DO,
        },
        GenlOperation {
            command: CMD_STATUS,
            flags: DO,
        },
    ];
    static GROUPS: [GenlMulticastGroup; 1] = [GenlMulticastGroup {
        name: "nbd_mc_group",
        id: GROUP,
    }];
    let family = GenlFamily {
        id: FAMILY,
        name: "nbd",
        version: 1,
        max_attr: u32::from(ATTR_MAX),
        operations: &OPERATIONS,
        groups: &GROUPS,
        handler: no_context,
    };
    if register_family(family) {
        register_context_handler(FAMILY, handle);
    }
}
