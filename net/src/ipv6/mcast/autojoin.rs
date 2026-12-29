// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Groups that a device joins because an address that it is given is one
//! (`IFA_F_MCAUTOJOIN`, `ip address add ... autojoin`; `ipv6_mc_config`, `inet6_addr_add`,
//! `inet6_addr_del`, net/ipv6/addrconf.c of v6.17). A socket of the kernel is in them.

use narf_lib::errno::{EADDRINUSE, EADDRNOTAVAIL, EINVAL, ENOMEM};
use narf_lib::tcb_arena::{TcbString, TcbVec};

use super::Mode;
use crate::ipv6::addrs::IFA_F_MCAUTOJOIN;
use crate::per_net::PerNet;

/// What the socket is in (`net->ipv6.mc_autojoin_sk`): the group, by the kernel's own name
/// of the device.
static JOINED: PerNet<TcbVec<(TcbString, [u8; 16])>> = PerNet::new(TcbVec::new());

/// As many as the option memory of a socket has room for.
const MOST: usize = 131_071 / 56;

/// `inet6_addr_add`: have `add` give the device `name` the new address `addr`, whose
/// `flags` say whether it is a group that the device is to join. A group is no address
/// otherwise.
pub(crate) fn add_address(
    net_ns_id: u64,
    name: &str,
    addr: &[u8; 16],
    flags: u32,
    add: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    if flags & IFA_F_MCAUTOJOIN == 0 {
        // `ipv6_add_addr`.
        return if addr[0] == 0xff {
            Err(EADDRNOTAVAIL as i32)
        } else {
            add()
        };
    }
    join(net_ns_id, name, addr)?;
    let added = add();
    if added.is_err() {
        end_address(net_ns_id, name, addr);
    }
    added
}

fn join(net_ns_id: u64, name: &str, group: &[u8; 16]) -> Result<(), i32> {
    if group[0] != 0xff {
        return Err(EINVAL as i32);
    }
    {
        let joined = JOINED.of(net_ns_id);
        let joined = joined.lock();
        if joined
            .iter()
            .any(|(on, known)| on.as_str() == name && known == group)
        {
            return Err(EADDRINUSE as i32);
        }
        if joined.len() >= MOST {
            return Err(ENOMEM as i32);
        }
    }
    super::join(net_ns_id, name, group, Mode::Exclude)?;
    let new = (TcbString::from(name), *group);
    JOINED.of_mut(net_ns_id).lock().push(new);
    Ok(())
}

/// `inet6_addr_del`: the address `addr` was taken from the device.
pub(crate) fn end_address(net_ns_id: u64, name: &str, addr: &[u8; 16]) {
    let gone = {
        let joined = JOINED.of(net_ns_id);
        let mut joined = joined.lock();
        let at = joined
            .iter()
            .position(|(on, known)| on.as_str() == name && known == addr);
        at.map(|at| joined.remove(at))
    };
    if gone.is_some() {
        let _ = super::leave(net_ns_id, name, addr);
    }
}

/// The device is gone, and its groups with it.
pub(super) fn remove_device(net_ns_id: u64, name: &str) {
    let joined = JOINED.of(net_ns_id);
    joined.lock().retain(|(on, _)| on.as_str() != name);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    JOINED.remove(net_ns_id);
}
