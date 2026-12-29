// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Groups that a device joins because an address that it is given is one
//! (`IFA_F_MCAUTOJOIN`, `ip address add ... autojoin`; `ip_mc_autojoin_config`,
//! net/ipv4/devinet.c of v7.4). A socket of the kernel is in them.

use narf_lib::errno::{EADDRINUSE, EINVAL, ENOBUFS};
use narf_lib::sysctl::ipv4_net::{self as settings, NetKey};
use narf_lib::tcb_arena::{TcbString, TcbVec};

use super::{Addr, Mode};
use crate::ip_local::is_multicast;
use crate::ipv6::addrs::IFA_F_MCAUTOJOIN;
use crate::per_net::PerNet;

/// What the socket is in (`net->ipv4.mc_autojoin_sk`): the group, by the kernel's own name
/// of the device.
static JOINED: PerNet<TcbVec<(TcbString, Addr)>> = PerNet::new(TcbVec::new());

/// `inet_rtm_newaddr`: have `add` give the device `name` an address that it does not have
/// yet. `addr` is that of the other end of the link, if there is one, and `flags` say
/// whether it is a group that the device is to join; where it cannot, `msg` says so.
pub(crate) fn add_address(
    net_ns_id: u64,
    name: &str,
    (addr, flags): (&Addr, u32),
    msg: &mut Option<&'static str>,
    add: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    let joins = flags & IFA_F_MCAUTOJOIN != 0;
    if joins {
        if let Err(errno) = join(net_ns_id, name, addr) {
            *msg = Some("ipv4: Multicast auto join failed");
            return Err(errno);
        }
    }
    let added = add();
    if joins && added.is_err() {
        end_address(net_ns_id, name, addr);
    }
    added
}

/// `ip_mc_join_group` of the socket.
fn join(net_ns_id: u64, name: &str, group: &Addr) -> Result<(), i32> {
    if !is_multicast(*group) {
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
        let most = settings::get(net_ns_id, NetKey::IgmpMaxMemberships);
        if i64::from(most) <= joined.len() as i64 {
            return Err(ENOBUFS as i32);
        }
    }
    super::join(net_ns_id, name, group, Mode::Exclude)?;
    let new = (TcbString::from(name), *group);
    JOINED.of_mut(net_ns_id).lock().push(new);
    Ok(())
}

/// `inet_rtm_deladdr`: the address `addr` was taken from the device.
pub(crate) fn end_address(net_ns_id: u64, name: &str, addr: &Addr) {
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
