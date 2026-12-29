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
    /// `net.ipv6.auto_flowlabels`, one more than its value, 0 until it is set
    /// ([`auto_flow_labels`]).
    AutoFlowLabels,
    /// `net.ipv6.flowlabel_state_ranges`: the flow labels that the kernel makes have the
    /// highest bit, as those that nobody keeps a state for.
    FlowLabelStateRanges,
    /// `net.ipv6.flowlabel_reflect`: which answers have the flow label of what they answer
    /// ([`crate::ipv6::flowlabel::Reflect`]).
    FlowLabelReflect,
}

const KEYS: usize = 7;

impl Key {
    /// The largest value that a write may set.
    fn most(self) -> u8 {
        match self {
            Self::BindV6Only | Self::NoPmtuDisc | Self::DefaultTtl | Self::FlowLabelStateRanges => {
                u8::MAX
            }
            Self::TcpReflectTos => 1,
            // `IP6_AUTO_FLOW_LABEL_MAX`.
            Self::AutoFlowLabels => 3,
            // `flowlabel_reflect_max`.
            Self::FlowLabelReflect => 7,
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
    let kept = match key {
        Key::AutoFlowLabels => value + 1,
        _ => value,
    };
    SET.lock().entry(net_ns_id).or_default()[key as usize] = kept;
    if matches!(
        key,
        Key::AutoFlowLabels | Key::FlowLabelStateRanges | Key::FlowLabelReflect
    ) {
        LABELS_SET.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Whether a namespace was given one of the settings for flow labels. Until then no packet
/// looks for them.
static LABELS_SET: AtomicBool = AtomicBool::new(false);

/// `net.ipv6.auto_flowlabels`: 0 for no flow labels but those that sockets name, 1 for some
/// unless a socket does not want them, 2 only if one does, and 3 always.
fn auto_flow_labels(net_ns_id: u64) -> u8 {
    /// `IP6_DEFAULT_AUTO_FLOW_LABELS`.
    const DEFAULT: u8 = 1;
    if !LABELS_SET.load(Ordering::Relaxed) {
        return DEFAULT;
    }
    match get(net_ns_id, Key::AutoFlowLabels) {
        0 => DEFAULT,
        set => set - 1,
    }
}

/// What the file `auto_flowlabels` shows.
pub fn show_auto_flow_labels(net_ns_id: u64) -> String {
    format!("{}\n", auto_flow_labels(net_ns_id))
}

/// `net.ipv6.flowlabel_reflect`.
pub(crate) fn reflected_flow_labels(net_ns_id: u64) -> u8 {
    match LABELS_SET.load(Ordering::Relaxed) {
        true => get(net_ns_id, Key::FlowLabelReflect),
        false => 0,
    }
}

/// `ip6_autoflowlabel`: what `IPV6_AUTOFLOWLABEL` reads for a socket of namespace
/// `net_ns_id` that set it to `asked`, if it did.
pub fn auto_flow_label(net_ns_id: u64, asked: Option<bool>) -> bool {
    // `ip6_default_np_autolabel`.
    asked.unwrap_or_else(|| matches!(auto_flow_labels(net_ns_id), 1 | 3))
}

/// `ip6_make_flowlabel`: whether a packet of such a socket that names no flow label gets one.
pub(crate) fn makes_flow_label(net_ns_id: u64, asked: Option<bool>) -> bool {
    match auto_flow_labels(net_ns_id) {
        0 => false,
        3 => true,
        _ => auto_flow_label(net_ns_id, asked),
    }
}

/// The flow label that a packet with the hash `hash` gets then.
pub(crate) fn flow_label_of(net_ns_id: u64, hash: u32) -> u32 {
    /// `IPV6_FLOWLABEL_STATELESS_FLAG`.
    const STATELESS: u32 = 0x0008_0000;
    let word = u32::from_be_bytes(hash.rotate_left(16).to_ne_bytes());
    let label = word & crate::ipv6::tx_headers::FLOWLABEL_MASK;
    let ranges =
        LABELS_SET.load(Ordering::Relaxed) && get(net_ns_id, Key::FlowLabelStateRanges) != 0;
    if ranges {
        label | STATELESS
    } else {
        label
    }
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
