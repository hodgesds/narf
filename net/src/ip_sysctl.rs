// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/sysctl_net_ipv4.c, net/ipv6/sysctl_net_ipv6.c.
// Linux kernel credits: see LICENSES.md.

//! Settings of IPv4 and IPv6 sockets that each network namespace has for itself
//! (`net->ipv4`, `net->ipv6.sysctl`). Their files are in `narf-userspace`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::errno;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4::IP_DEFAULT_TTL;

use crate::tcb_map::TcbMap;

/// One of the settings, each a number of 8 bits (`proc_dou8vec_minmax`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// `net.ipv6.bindv6only`: what `IPV6_V6ONLY` of a new socket is.
    BindV6Only,
    /// `net.ipv4.tcp_reflect_tos`: a connection has the type of service, or the
    /// traffic class, of the SYN that asked for it.
    TcpReflectTos,
    /// `net.ipv4.ip_no_pmtu_disc`: what counts of an ICMP error "fragmentation needed"
    /// ([`crate::ip_pmtu`]), and whether new sockets have IP_PMTUDISC_DONT.
    NoPmtuDisc,
    /// `net.ipv4.ip_default_ttl` of another namespace than the initial one, 0 until it
    /// is set ([`default_ttl`]).
    DefaultTtl,
}

const KEYS: usize = 4;

impl Key {
    /// The largest value that a write may set.
    fn most(self) -> u8 {
        match self {
            Self::BindV6Only | Self::NoPmtuDisc | Self::DefaultTtl => u8::MAX,
            Self::TcpReflectTos => 1,
        }
    }
}

/// The settings of the namespaces where one was set. All start at 0.
static SET: IrqSafeSpinLock<TcbMap<u64, [u8; KEYS]>> = IrqSafeSpinLock::new(TcbMap::new());

/// `key` of namespace `net_ns_id`.
pub fn get(net_ns_id: u64, key: Key) -> u8 {
    SET.lock()
        .get(&net_ns_id)
        .map_or(0, |values| values[key as usize])
}

/// What the file of `key` shows.
pub fn show(net_ns_id: u64, key: Key) -> String {
    format!("{}\n", get(net_ns_id, key))
}

/// A write to the file of `key`: `EINVAL` for what is no number or out of range.
pub fn store(net_ns_id: u64, key: Key, text: &str) -> Result<(), i32> {
    let value = text.trim().parse::<u8>().ok();
    let value = value
        .filter(|value| *value <= key.most())
        .ok_or(errno::EINVAL as i32)?;
    SET.lock().entry(net_ns_id).or_default()[key as usize] = value;
    Ok(())
}

/// `IPDEFTTL`.
const IPDEFTTL: u8 = 64;

/// Whether another namespace than the initial one was given a TTL. Until then no packet
/// looks for it.
static TTL_SET: AtomicBool = AtomicBool::new(false);

/// `net->ipv4.sysctl_ip_default_ttl`: the TTL of what namespace `net_ns_id` sends where
/// no socket says another one (`ip4_dst_hoplimit`).
pub fn default_ttl(net_ns_id: u64) -> u8 {
    if net_ns_id == 0 {
        return narf_lib::sysctl::ipv4::ip_default_ttl();
    }
    if !TTL_SET.load(Ordering::Relaxed) {
        return IPDEFTTL;
    }
    match get(net_ns_id, Key::DefaultTtl) {
        0 => IPDEFTTL,
        ttl => ttl,
    }
}

/// What the file `ip_default_ttl` shows.
pub fn show_default_ttl(net_ns_id: u64) -> String {
    format!("{}\n", default_ttl(net_ns_id))
}

/// A write to it: `EINVAL` but for a number from 1 to 255.
pub fn store_default_ttl(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let ttl = text.trim().parse::<u8>().ok();
    let ttl = ttl.filter(|ttl| *ttl != 0).ok_or(errno::EINVAL as i32)?;
    if net_ns_id == 0 {
        IP_DEFAULT_TTL.store(u32::from(ttl), Ordering::Relaxed);
        return Ok(());
    }
    SET.lock().entry(net_ns_id).or_default()[Key::DefaultTtl as usize] = ttl;
    TTL_SET.store(true, Ordering::Relaxed);
    Ok(())
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    SET.lock().remove(&net_ns_id);
}
