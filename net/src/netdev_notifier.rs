// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The network device notifier chain — Linux `netdev_chain`
//! (`net/core/dev.c`: `register_netdevice_notifier`,
//! `unregister_netdevice_notifier`, `register_netdevice_notifier_net`,
//! `call_netdevice_notifiers`; `kernel/notifier.c` for the chain itself).
//!
//! A [`NotifierBlock`] is a `'static` callback with a priority; blocks run
//! highest priority first, in registration order within a priority, and a
//! return value with [`NOTIFY_STOP_MASK`] ends the walk
//! (`notifier_call_chain`). Per-namespace blocks
//! ([`register_netdevice_notifier_net`]) run before the global ones, as
//! `call_netdevice_notifiers_info` does.
//!
//! The events the interface registry raises (`NETDEV_*` values are
//! Linux's `enum netdev_cmd`):
//!
//! | event | raised by |
//! |---|---|
//! | `NETDEV_REGISTER` | a new registration (`register_netdevice`); a namespace move, in the new namespace (`__dev_change_net_namespace`) |
//! | `NETDEV_GOING_DOWN`, `NETDEV_DOWN` | an `IFF_UP` → down transition (`__dev_close_many`), and an up device's unregistration |
//! | `NETDEV_PRE_UP` | before a down device's `ndo_open` (`__dev_open`); can veto |
//! | `NETDEV_UP` | a down → `IFF_UP` transition (`__dev_open`) |
//! | `NETDEV_UNREGISTER` | `unregister` (`unregister_netdevice_many_notify`); a namespace move, in the old namespace |
//! | `NETDEV_CHANGE` | a carrier change while up (`linkwatch_do_dev` → `netif_state_change`) |
//! | `NETDEV_PRECHANGEMTU` | before an MTU change (`netif_set_mtu_ext`); can veto |
//! | `NETDEV_CHANGEMTU` | an MTU change (`netif_set_mtu_ext`), with the old MTU; an errno puts the old MTU back |
//! | `NETDEV_PRE_CHANGEADDR` | before a MAC set, with the new address (`netif_pre_changeaddr_notify`); can veto |
//! | `NETDEV_CHANGEADDR` | a MAC change (`netif_set_mac_address`) |
//! | `NETDEV_FEAT_CHANGE` | an active-feature change (`netdev_features_change` from ethtool SFEATURES / FEATURES_SET and `netdev_update_features`) |
//! | `NETDEV_PRECHANGEUPPER`, `NETDEV_CHANGEUPPER` | an upper-device link or unlink ([`crate::netdev_adj`]), with [`NetdevNotifierInfo::upper`] |
//!
//! The in-tree listeners NARF had before the chain (`raw_sock`'s
//! `packet_notifier`, the 8021q VID-0 hook) keep their fixed place in
//! those paths; the chain runs after them. Notifiers run with no registry
//! lock held; NARF has no rtnl, so a notifier must tolerate a device that
//! changed again (or went away) before it runs, and must not block.
//! Registration replays `NETDEV_REGISTER` (+ `NETDEV_UP` for up devices)
//! for every existing device and unregistration synthesizes
//! `NETDEV_GOING_DOWN` / `NETDEV_DOWN` / `NETDEV_UNREGISTER`, so a
//! listener sees a consistent device list (Linux has no boot-phase
//! exemption here: the registry exists before any notifier).
//!
//! `NETDEV_PRE_UP` vetoes an open ([`crate::iface::try_set_link_state`],
//! `AdminHandle::set_link`), `NETDEV_PRECHANGEMTU` an MTU change and
//! `NETDEV_PRE_CHANGEADDR` a MAC change ([`crate::iface::try_set_mtu`] /
//! [`crate::iface::try_set_mac`], `AdminHandle::set_mtu` / `set_mac`): a
//! notifier's errno is the caller's and nothing changes.

use crate::iface::NetIfaceSnapshot;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

// `enum netdev_cmd` (include/linux/netdevice.h).
pub const NETDEV_UP: u32 = 1;
pub const NETDEV_DOWN: u32 = 2;
pub const NETDEV_REBOOT: u32 = 3;
pub const NETDEV_CHANGE: u32 = 4;
pub const NETDEV_REGISTER: u32 = 5;
pub const NETDEV_UNREGISTER: u32 = 6;
pub const NETDEV_CHANGEMTU: u32 = 7;
pub const NETDEV_CHANGEADDR: u32 = 8;
pub const NETDEV_PRE_CHANGEADDR: u32 = 9;
pub const NETDEV_GOING_DOWN: u32 = 10;
pub const NETDEV_CHANGENAME: u32 = 11;
pub const NETDEV_FEAT_CHANGE: u32 = 12;
pub const NETDEV_BONDING_FAILOVER: u32 = 13;
pub const NETDEV_PRE_UP: u32 = 14;
pub const NETDEV_PRE_TYPE_CHANGE: u32 = 15;
pub const NETDEV_POST_TYPE_CHANGE: u32 = 16;
pub const NETDEV_POST_INIT: u32 = 17;
pub const NETDEV_PRE_UNINIT: u32 = 18;
pub const NETDEV_RELEASE: u32 = 19;
pub const NETDEV_NOTIFY_PEERS: u32 = 20;
pub const NETDEV_JOIN: u32 = 21;
pub const NETDEV_CHANGEUPPER: u32 = 22;
pub const NETDEV_RESEND_IGMP: u32 = 23;
pub const NETDEV_PRECHANGEMTU: u32 = 24;
pub const NETDEV_CHANGEINFODATA: u32 = 25;
pub const NETDEV_BONDING_INFO: u32 = 26;
pub const NETDEV_PRECHANGEUPPER: u32 = 27;
pub const NETDEV_CHANGELOWERSTATE: u32 = 28;
pub const NETDEV_UDP_TUNNEL_PUSH_INFO: u32 = 29;
pub const NETDEV_UDP_TUNNEL_DROP_INFO: u32 = 30;
pub const NETDEV_CHANGE_TX_QUEUE_LEN: u32 = 31;
pub const NETDEV_CVLAN_FILTER_PUSH_INFO: u32 = 32;
pub const NETDEV_CVLAN_FILTER_DROP_INFO: u32 = 33;
pub const NETDEV_SVLAN_FILTER_PUSH_INFO: u32 = 34;
pub const NETDEV_SVLAN_FILTER_DROP_INFO: u32 = 35;
pub const NETDEV_OFFLOAD_XSTATS_ENABLE: u32 = 36;
pub const NETDEV_OFFLOAD_XSTATS_DISABLE: u32 = 37;
pub const NETDEV_OFFLOAD_XSTATS_REPORT_USED: u32 = 38;
pub const NETDEV_OFFLOAD_XSTATS_REPORT_DELTA: u32 = 39;
pub const NETDEV_XDP_FEAT_CHANGE: u32 = 40;

/// Linux `netdev_cmd_to_name`.
pub const fn netdev_cmd_to_name(cmd: u32) -> &'static str {
    match cmd {
        NETDEV_UP => "NETDEV_UP",
        NETDEV_DOWN => "NETDEV_DOWN",
        NETDEV_REBOOT => "NETDEV_REBOOT",
        NETDEV_CHANGE => "NETDEV_CHANGE",
        NETDEV_REGISTER => "NETDEV_REGISTER",
        NETDEV_UNREGISTER => "NETDEV_UNREGISTER",
        NETDEV_CHANGEMTU => "NETDEV_CHANGEMTU",
        NETDEV_CHANGEADDR => "NETDEV_CHANGEADDR",
        NETDEV_PRE_CHANGEADDR => "NETDEV_PRE_CHANGEADDR",
        NETDEV_GOING_DOWN => "NETDEV_GOING_DOWN",
        NETDEV_CHANGENAME => "NETDEV_CHANGENAME",
        NETDEV_FEAT_CHANGE => "NETDEV_FEAT_CHANGE",
        NETDEV_BONDING_FAILOVER => "NETDEV_BONDING_FAILOVER",
        NETDEV_PRE_UP => "NETDEV_PRE_UP",
        NETDEV_PRE_TYPE_CHANGE => "NETDEV_PRE_TYPE_CHANGE",
        NETDEV_POST_TYPE_CHANGE => "NETDEV_POST_TYPE_CHANGE",
        NETDEV_POST_INIT => "NETDEV_POST_INIT",
        NETDEV_PRE_UNINIT => "NETDEV_PRE_UNINIT",
        NETDEV_RELEASE => "NETDEV_RELEASE",
        NETDEV_NOTIFY_PEERS => "NETDEV_NOTIFY_PEERS",
        NETDEV_JOIN => "NETDEV_JOIN",
        NETDEV_CHANGEUPPER => "NETDEV_CHANGEUPPER",
        NETDEV_RESEND_IGMP => "NETDEV_RESEND_IGMP",
        NETDEV_PRECHANGEMTU => "NETDEV_PRECHANGEMTU",
        NETDEV_CHANGEINFODATA => "NETDEV_CHANGEINFODATA",
        NETDEV_BONDING_INFO => "NETDEV_BONDING_INFO",
        NETDEV_PRECHANGEUPPER => "NETDEV_PRECHANGEUPPER",
        NETDEV_CHANGELOWERSTATE => "NETDEV_CHANGELOWERSTATE",
        NETDEV_UDP_TUNNEL_PUSH_INFO => "NETDEV_UDP_TUNNEL_PUSH_INFO",
        NETDEV_UDP_TUNNEL_DROP_INFO => "NETDEV_UDP_TUNNEL_DROP_INFO",
        NETDEV_CHANGE_TX_QUEUE_LEN => "NETDEV_CHANGE_TX_QUEUE_LEN",
        NETDEV_CVLAN_FILTER_PUSH_INFO => "NETDEV_CVLAN_FILTER_PUSH_INFO",
        NETDEV_CVLAN_FILTER_DROP_INFO => "NETDEV_CVLAN_FILTER_DROP_INFO",
        NETDEV_SVLAN_FILTER_PUSH_INFO => "NETDEV_SVLAN_FILTER_PUSH_INFO",
        NETDEV_SVLAN_FILTER_DROP_INFO => "NETDEV_SVLAN_FILTER_DROP_INFO",
        NETDEV_OFFLOAD_XSTATS_ENABLE => "NETDEV_OFFLOAD_XSTATS_ENABLE",
        NETDEV_OFFLOAD_XSTATS_DISABLE => "NETDEV_OFFLOAD_XSTATS_DISABLE",
        NETDEV_OFFLOAD_XSTATS_REPORT_USED => "NETDEV_OFFLOAD_XSTATS_REPORT_USED",
        NETDEV_OFFLOAD_XSTATS_REPORT_DELTA => "NETDEV_OFFLOAD_XSTATS_REPORT_DELTA",
        NETDEV_XDP_FEAT_CHANGE => "NETDEV_XDP_FEAT_CHANGE",
        _ => "UNKNOWN_NETDEV_EVENT",
    }
}

// `include/linux/notifier.h`.
pub const NOTIFY_DONE: i32 = 0x0000;
pub const NOTIFY_OK: i32 = 0x0001;
pub const NOTIFY_STOP_MASK: i32 = 0x8000;
pub const NOTIFY_BAD: i32 = NOTIFY_STOP_MASK | 0x0002;
pub const NOTIFY_STOP: i32 = NOTIFY_OK | NOTIFY_STOP_MASK;

/// Linux `notifier_from_errno` (`err` is a negative errno or 0).
pub const fn notifier_from_errno(err: i32) -> i32 {
    if err != 0 {
        NOTIFY_STOP_MASK | (NOTIFY_OK - err)
    } else {
        NOTIFY_OK
    }
}

/// Linux `notifier_to_errno`: the negative errno a notifier encoded, or 0.
pub const fn notifier_to_errno(ret: i32) -> i32 {
    let ret = ret & !NOTIFY_STOP_MASK;
    if ret > NOTIFY_OK {
        NOTIFY_OK - ret
    } else {
        0
    }
}

/// Linux `struct netdev_notifier_info` (+ the `_info_ext` MTU and the
/// `_changeupper_info` of `NETDEV_PRECHANGEUPPER` / `NETDEV_CHANGEUPPER`):
/// the device as it was when the event was raised.
#[derive(Clone, Copy, Debug)]
pub struct NetdevNotifierInfo<'a> {
    pub dev: &'a NetIfaceSnapshot,
    /// `NETDEV_CHANGEMTU`: the MTU before the change
    /// (`call_netdevice_notifiers_mtu`'s `info.ext.mtu`).
    pub old_mtu: Option<u32>,
    /// `NETDEV_PRECHANGEUPPER` / `NETDEV_CHANGEUPPER`: the upper device and
    /// the kind of link change (`netdev_notifier_info_to_changeupper_info`).
    pub upper: Option<&'a crate::netdev_adj::ChangeUpperInfo>,
    /// `NETDEV_PRE_CHANGEADDR`: the address being set
    /// (`netdev_notifier_pre_changeaddr_info.dev_addr`).
    pub new_addr: Option<[u8; 6]>,
}

impl<'a> NetdevNotifierInfo<'a> {
    /// The plain `struct netdev_notifier_info` for `dev`.
    pub const fn new(dev: &'a NetIfaceSnapshot) -> Self {
        Self {
            dev,
            old_mtu: None,
            upper: None,
            new_addr: None,
        }
    }
}

/// Linux `struct notifier_block`: `notifier_call(event, info)` returns a
/// `NOTIFY_*` value (or [`notifier_from_errno`]).
#[derive(Debug)]
pub struct NotifierBlock {
    pub notifier_call: fn(event: u32, info: &NetdevNotifierInfo<'_>) -> i32,
    /// Higher runs first (`notifier_chain_register`).
    pub priority: i32,
}

/// One registered block: `None` is the global `netdev_chain`, `Some(ns)`
/// that namespace's `net->netdev_chain`.
type Link = (Option<u64>, &'static NotifierBlock);

static CHAIN: IrqSafeSpinLock<TcbVec<Link>> = IrqSafeSpinLock::new(TcbVec::new());

const EEXIST: i32 = 17;
const ENOENT: i32 = 2;

/// Linux `notifier_chain_register`: before the first block of lower
/// priority; the same block twice is -EEXIST.
fn chain_register(ns: Option<u64>, nb: &'static NotifierBlock) -> Result<(), i32> {
    let mut chain = CHAIN.lock();
    if chain.iter().any(|(n, b)| *n == ns && core::ptr::eq(*b, nb)) {
        return Err(EEXIST);
    }
    let at = chain
        .iter()
        .position(|(n, b)| *n == ns && nb.priority > b.priority)
        .unwrap_or(chain.len());
    chain.insert(at, (ns, nb));
    Ok(())
}

/// Linux `notifier_chain_unregister`: -ENOENT when absent.
fn chain_unregister(ns: Option<u64>, nb: &'static NotifierBlock) -> Result<(), i32> {
    let mut chain = CHAIN.lock();
    let at = chain
        .iter()
        .position(|(n, b)| *n == ns && core::ptr::eq(*b, nb))
        .ok_or(ENOENT)?;
    chain.remove(at);
    Ok(())
}

/// Linux `call_netdevice_notifier`: one block, one event.
fn call_one(nb: &NotifierBlock, event: u32, dev: &NetIfaceSnapshot) -> i32 {
    (nb.notifier_call)(event, &NetdevNotifierInfo::new(dev))
}

/// Linux `call_netdevice_register_notifiers`: `NETDEV_REGISTER`, then
/// `NETDEV_UP` for an up device. Returns the REGISTER errno.
fn replay_register(nb: &NotifierBlock, dev: &NetIfaceSnapshot) -> i32 {
    let err = notifier_to_errno(call_one(nb, NETDEV_REGISTER, dev));
    if err != 0 {
        return err;
    }
    if dev.link_up {
        call_one(nb, NETDEV_UP, dev);
    }
    0
}

/// Linux `call_netdevice_unregister_notifiers`: `NETDEV_GOING_DOWN` +
/// `NETDEV_DOWN` for an up device, then `NETDEV_UNREGISTER`.
fn replay_unregister(nb: &NotifierBlock, dev: &NetIfaceSnapshot) {
    if dev.link_up {
        call_one(nb, NETDEV_GOING_DOWN, dev);
        call_one(nb, NETDEV_DOWN, dev);
    }
    call_one(nb, NETDEV_UNREGISTER, dev);
}

/// The devices a block of `ns` sees (`for_each_net` + `for_each_netdev`).
fn devices(ns: Option<u64>) -> Vec<NetIfaceSnapshot> {
    let mut all = crate::iface::snapshot_every_namespace();
    if let Some(ns) = ns {
        all.retain(|d| d.net_ns_id == ns);
    }
    all
}

fn register_in(ns: Option<u64>, nb: &'static NotifierBlock) -> Result<(), i32> {
    chain_register(ns, nb)?;
    let devs = devices(ns);
    for (i, dev) in devs.iter().enumerate() {
        let err = replay_register(nb, dev);
        if err != 0 {
            // rollback: `for_each_netdev_continue_reverse` from the
            // device before the failed one.
            for done in devs[..i].iter().rev() {
                replay_unregister(nb, done);
            }
            let _ = chain_unregister(ns, nb);
            return Err(-err);
        }
    }
    Ok(())
}

fn unregister_in(ns: Option<u64>, nb: &'static NotifierBlock) -> Result<(), i32> {
    chain_unregister(ns, nb)?;
    for dev in devices(ns) {
        replay_unregister(nb, &dev);
    }
    Ok(())
}

/// Linux `register_netdevice_notifier`: add `nb` to the global chain and
/// replay `NETDEV_REGISTER` (+ `NETDEV_UP`) for every existing device; a
/// replayed REGISTER that fails rolls the earlier devices back (DOWN /
/// UNREGISTER) and removes `nb` again. `Err` carries the positive errno
/// (`EEXIST` for a block already registered).
pub fn register_netdevice_notifier(nb: &'static NotifierBlock) -> Result<(), i32> {
    register_in(None, nb)
}

/// Linux `unregister_netdevice_notifier`: remove `nb` and synthesize
/// `NETDEV_GOING_DOWN` / `NETDEV_DOWN` / `NETDEV_UNREGISTER` for every
/// device to it. `Err(ENOENT)` when it was not registered.
pub fn unregister_netdevice_notifier(nb: &'static NotifierBlock) -> Result<(), i32> {
    unregister_in(None, nb)
}

/// Linux `register_netdevice_notifier_net`: `nb` sees only the devices
/// and events of network namespace `net_ns_id`, before the global chain.
pub fn register_netdevice_notifier_net(
    net_ns_id: u64,
    nb: &'static NotifierBlock,
) -> Result<(), i32> {
    register_in(Some(net_ns_id), nb)
}

/// Linux `unregister_netdevice_notifier_net`.
pub fn unregister_netdevice_notifier_net(
    net_ns_id: u64,
    nb: &'static NotifierBlock,
) -> Result<(), i32> {
    unregister_in(Some(net_ns_id), nb)
}

/// Linux `call_netdevice_notifiers_info`: the device namespace's chain,
/// then (unless a block stopped it) the global one; returns the last
/// block's value (`NOTIFY_DONE` for an empty chain). No lock is held
/// while a block runs. The first of the global ones is rtnetlink's
/// (`rtnetlink_dev_notifier`), whatever priority others have.
pub fn call_netdevice_notifiers_info(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
    let _stack = crate::crossing::into_stack();
    // `__dev_open` and `netif_set_mac_address` do this next to their events.
    if matches!(event, NETDEV_UP | NETDEV_CHANGEADDR) {
        crate::ip_output::add_device_randomness(&info.dev.mac);
    }
    let blocks: Vec<Link> = {
        let chain = CHAIN.lock();
        let ns = info.dev.net_ns_id;
        chain
            .iter()
            .filter(|(n, _)| *n == Some(ns))
            .chain(chain.iter().filter(|(n, _)| n.is_none()))
            .copied()
            .collect()
    };
    let mut ret = NOTIFY_DONE;
    let mut ns_part = true;
    for (n, nb) in blocks {
        if ns_part && n.is_none() {
            ns_part = false;
            // `if (ret & NOTIFY_STOP_MASK) return ret;` between chains.
            if ret & NOTIFY_STOP_MASK != 0 {
                return ret;
            }
            crate::netlink_route::rtnetlink_event(event, info.dev);
        }
        ret = (nb.notifier_call)(event, info);
        if ret & NOTIFY_STOP_MASK != 0 {
            if n.is_some() {
                return ret;
            }
            break;
        }
    }
    if ns_part {
        crate::netlink_route::rtnetlink_event(event, info.dev);
    }
    ret
}

/// Linux `call_netdevice_notifiers(val, dev)`.
pub fn call_netdevice_notifiers(event: u32, dev: &NetIfaceSnapshot) -> i32 {
    call_netdevice_notifiers_info(event, &NetdevNotifierInfo::new(dev))
}

/// Linux `call_netdevice_notifiers_mtu(val, dev, old_mtu)`.
pub fn call_netdevice_notifiers_mtu(event: u32, dev: &NetIfaceSnapshot, old_mtu: u32) -> i32 {
    call_netdevice_notifiers_info(
        event,
        &NetdevNotifierInfo {
            old_mtu: Some(old_mtu),
            ..NetdevNotifierInfo::new(dev)
        },
    )
}

/// [`call_netdevice_notifiers`] for the device currently named `name`
/// (nothing when it is gone).
pub fn call_netdevice_notifiers_by_name(event: u32, name: &str) -> i32 {
    match crate::iface::lookup(name) {
        Some(dev) => call_netdevice_notifiers(event, &dev),
        None => NOTIFY_DONE,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::string::String;
    use narf_kernel_test::{kernel_test_in, TestResult};

    type Seen = (char, u32, String, Option<u32>);
    static LOG: IrqSafeSpinLock<Vec<Seen>> = IrqSafeSpinLock::new(Vec::new());
    const PREFIX: &str = "nbtest";
    const STOP_EVENT: u32 = 99;
    fn record(tag: char, event: u32, info: &NetdevNotifierInfo<'_>) {
        if info.dev.name.starts_with(PREFIX) {
            LOG.lock()
                .push((tag, event, info.dev.name.clone(), info.old_mtu));
        }
    }
    fn a_call(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        record('a', event, info);
        NOTIFY_DONE
    }
    fn b_call(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        record('b', event, info);
        if event == STOP_EVENT {
            NOTIFY_STOP
        } else {
            NOTIFY_OK
        }
    }
    /// Refuses the registration replay of the device named `nbtest-veto…`.
    fn veto_call(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        record('v', event, info);
        if event == NETDEV_REGISTER && info.dev.name.starts_with("nbtestveto") {
            notifier_from_errno(-16)
        } else {
            NOTIFY_DONE
        }
    }
    static A: NotifierBlock = NotifierBlock {
        notifier_call: a_call,
        priority: 0,
    };
    static B: NotifierBlock = NotifierBlock {
        notifier_call: b_call,
        priority: 10,
    };
    static VETO: NotifierBlock = NotifierBlock {
        notifier_call: veto_call,
        priority: 0,
    };
    fn take() -> Vec<Seen> {
        core::mem::take(&mut *LOG.lock())
    }
    fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
        Ok(())
    }
    fn ev(tag: char, event: u32, name: &str, mtu: Option<u32>) -> Seen {
        (tag, event, String::from(name), mtu)
    }

    /// Linux `register_netdevice_notifier` / `call_netdevice_notifiers`
    /// semantics and the events the interface registry raises.
    fn smoke_netdev_notifier_chain_follows_linux() -> TestResult {
        let result = (|| {
            take();
            if notifier_to_errno(notifier_from_errno(-16)) != -16
                || notifier_to_errno(NOTIFY_OK) != 0
                || notifier_to_errno(NOTIFY_STOP) != 0
                || netdev_cmd_to_name(NETDEV_FEAT_CHANGE) != "NETDEV_FEAT_CHANGE"
            {
                return Err("notifier errno helpers wrong");
            }
            let dev = crate::iface::register("nbtest%d", [2, 0x4e, 0x42, 0, 0, 1], send);
            crate::iface::set_link_state(&dev, true);
            // The replay: REGISTER + UP for the existing up device.
            register_netdevice_notifier(&A).map_err(|_| "register A")?;
            if register_netdevice_notifier(&A) != Err(17) {
                return Err("double registration not -EEXIST");
            }
            if take()
                != [
                    ev('a', NETDEV_REGISTER, &dev, None),
                    ev('a', NETDEV_UP, &dev, None),
                ]
            {
                return Err("registration replay wrong");
            }
            // B (priority 10) runs before A.
            register_netdevice_notifier(&B).map_err(|_| "register B")?;
            take();
            crate::iface::set_link_state(&dev, false);
            if take()
                != [
                    ev('b', NETDEV_GOING_DOWN, &dev, None),
                    ev('a', NETDEV_GOING_DOWN, &dev, None),
                    ev('b', NETDEV_DOWN, &dev, None),
                    ev('a', NETDEV_DOWN, &dev, None),
                ]
            {
                return Err("IFF_UP -> down not GOING_DOWN then DOWN by priority");
            }
            // `__dev_open`: NETDEV_PRE_UP before `ndo_open`, NETDEV_UP after.
            crate::iface::set_link_state(&dev, true);
            if take()
                != [
                    ev('b', NETDEV_PRE_UP, &dev, None),
                    ev('a', NETDEV_PRE_UP, &dev, None),
                    ev('b', NETDEV_UP, &dev, None),
                    ev('a', NETDEV_UP, &dev, None),
                ]
            {
                return Err("down -> IFF_UP not NETDEV_PRE_UP then NETDEV_UP");
            }
            // NOTIFY_STOP ends the walk.
            if call_netdevice_notifiers_by_name(STOP_EVENT, &dev) != NOTIFY_STOP
                || take() != [ev('b', STOP_EVENT, &dev, None)]
            {
                return Err("NOTIFY_STOP did not stop the chain");
            }
            unregister_netdevice_notifier(&B).map_err(|_| "unregister B")?;
            if unregister_netdevice_notifier(&B) != Err(2) {
                return Err("second unregister not -ENOENT");
            }
            if take()
                != [
                    ev('b', NETDEV_GOING_DOWN, &dev, None),
                    ev('b', NETDEV_DOWN, &dev, None),
                    ev('b', NETDEV_UNREGISTER, &dev, None),
                ]
            {
                return Err("unregistration did not synthesize DOWN / UNREGISTER");
            }
            // CHANGEMTU with the old MTU; an unchanged MTU is silent.
            let old_mtu = crate::iface::lookup(&dev).map(|d| d.mtu).ok_or("lookup")?;
            crate::iface::set_mtu(&dev, old_mtu - 100);
            crate::iface::set_mtu(&dev, old_mtu - 100);
            // `netif_set_mtu_ext`: NETDEV_PRECHANGEMTU, then NETDEV_CHANGEMTU.
            if take()
                != [
                    ev('a', NETDEV_PRECHANGEMTU, &dev, None),
                    ev('a', NETDEV_CHANGEMTU, &dev, Some(old_mtu)),
                ]
            {
                return Err("NETDEV_CHANGEMTU wrong");
            }
            crate::iface::set_mac(&dev, [2, 0x4e, 0x42, 0, 0, 2]);
            // `netif_set_mac_address`: NETDEV_PRE_CHANGEADDR, then
            // NETDEV_CHANGEADDR.
            if take()
                != [
                    ev('a', NETDEV_PRE_CHANGEADDR, &dev, None),
                    ev('a', NETDEV_CHANGEADDR, &dev, None),
                ]
            {
                return Err("NETDEV_CHANGEADDR missing");
            }
            // A carrier change while up is NETDEV_CHANGE, once.
            crate::iface::set_link_metadata(&dev, true, Some(1000), None);
            crate::iface::set_link_metadata(&dev, true, Some(1000), None);
            if take() != [ev('a', NETDEV_CHANGE, &dev, None)] {
                return Err("carrier change not NETDEV_CHANGE");
            }
            // A driver feature change is NETDEV_FEAT_CHANGE.
            crate::iface::set_hw_features(&dev, 1 << 39, 1 << 39);
            crate::iface::set_hw_features(&dev, 1 << 39, 1 << 39);
            if take() != [ev('a', NETDEV_FEAT_CHANGE, &dev, None)] {
                return Err("feature change not NETDEV_FEAT_CHANGE");
            }
            // A failing replay rolls back and leaves the block out.
            let veto = crate::iface::register("nbtestveto%d", [2, 0x4e, 0x42, 0, 0, 3], send);
            take();
            if register_netdevice_notifier(&VETO) != Err(16) {
                crate::iface::unregister(&veto);
                return Err("vetoed replay not -EBUSY");
            }
            let seen = take();
            let of = |n: &str| -> Vec<u32> {
                seen.iter()
                    .filter(|s| s.0 == 'v' && s.2 == n)
                    .map(|s| s.1)
                    .collect()
            };
            // The earlier up device: REGISTER, UP, then the rollback
            // (`call_netdevice_unregister_notifiers`); the vetoing one only
            // its REGISTER.
            if of(&dev)
                != [
                    NETDEV_REGISTER,
                    NETDEV_UP,
                    NETDEV_GOING_DOWN,
                    NETDEV_DOWN,
                    NETDEV_UNREGISTER,
                ]
                || of(&veto) != [NETDEV_REGISTER]
            {
                crate::iface::unregister(&veto);
                return Err("vetoed replay did not roll back");
            }
            crate::iface::unregister(&veto);
            take();
            if call_netdevice_notifiers_by_name(NETDEV_CHANGE, &dev) != NOTIFY_DONE
                || take().iter().any(|s| s.0 == 'v')
            {
                return Err("a vetoed block stayed registered");
            }
            // unregister of an up device: GOING_DOWN, DOWN, UNREGISTER;
            // a new registration: REGISTER.
            crate::iface::unregister(&dev);
            if take()
                != [
                    ev('a', NETDEV_GOING_DOWN, &dev, None),
                    ev('a', NETDEV_DOWN, &dev, None),
                    ev('a', NETDEV_UNREGISTER, &dev, None),
                ]
            {
                return Err("unregister of an up device wrong");
            }
            let again = crate::iface::register("nbtest%d", [2, 0x4e, 0x42, 0, 0, 4], send);
            let seen = take();
            crate::iface::unregister(&again);
            if seen != [ev('a', NETDEV_REGISTER, &again, None)] {
                return Err("registration not NETDEV_REGISTER");
            }
            Ok(())
        })();
        let _ = unregister_netdevice_notifier(&A);
        let _ = unregister_netdevice_notifier(&B);
        take();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "net/netdev-notifier",
        smoke_netdev_notifier_chain_follows_linux
    );

    /// Events of `nbopen*` devices: notifier events, and `OPEN` / `STOP` for
    /// the driver's fallible hook, in order.
    static OPEN_LOG: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());
    static OPEN_FAIL: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
    static PRE_UP_VETO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    const OPEN: u32 = 1000;
    const STOP: u32 = 1001;
    fn ndo(name: &str, up: bool) -> core::result::Result<(), i32> {
        if name.starts_with("nbopen") {
            OPEN_LOG.lock().push(if up { OPEN } else { STOP });
        }
        match OPEN_FAIL.load(core::sync::atomic::Ordering::Relaxed) {
            e if up && e != 0 => Err(e),
            _ => Ok(()),
        }
    }
    fn open_events(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        if !info.dev.name.starts_with("nbopen")
            || !matches!(
                event,
                NETDEV_PRE_UP | NETDEV_UP | NETDEV_GOING_DOWN | NETDEV_DOWN
            )
        {
            return NOTIFY_DONE;
        }
        OPEN_LOG.lock().push(event);
        if event == NETDEV_PRE_UP && PRE_UP_VETO.load(core::sync::atomic::Ordering::Relaxed) {
            return notifier_from_errno(-1);
        }
        NOTIFY_DONE
    }
    static OPEN_NB: NotifierBlock = NotifierBlock {
        notifier_call: open_events,
        priority: 0,
    };
    /// A device that `netif_device_present` reports detached.
    #[derive(Debug)]
    struct Absent;
    impl crate::iface::DeviceControl for Absent {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> core::result::Result<(), i32> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
            Some(self)
        }
    }
    impl crate::nic::NicControl for Absent {
        fn device_present(&self) -> bool {
            false
        }
    }

    /// Linux `__dev_open` / `netif_open` / `__dev_close_many` on the admin
    /// path: `netif_device_present` (-ENODEV) before NETDEV_PRE_UP, a
    /// PRE_UP veto, a failing `ndo_open` returned to the caller with
    /// `IFF_UP` left clear and no NETDEV_UP, nothing for a device already
    /// up, and NETDEV_GOING_DOWN / `ndo_stop` / NETDEV_DOWN on close.
    fn smoke_netdev_open_is_fallible_and_vetoable() -> TestResult {
        use crate::AdminError::DeviceError;
        use core::sync::atomic::Ordering::Relaxed;
        let dev = crate::iface::register("nbopen%d", [2, 0x4e, 0x42, 0, 1, 1], send);
        let result = (|| {
            crate::iface::set_ndo_open_stop(&dev, ndo);
            register_netdevice_notifier(&OPEN_NB).map_err(|_| "register")?;
            let take = || core::mem::take(&mut *OPEN_LOG.lock());
            let up = || crate::iface::lookup(&dev).is_some_and(|d| d.link_up);
            take();
            OPEN_FAIL.store(5, Relaxed);
            if crate::iface::try_set_link_state(&dev, true) != Err(5)
                || up()
                || take() != [NETDEV_PRE_UP, OPEN]
            {
                return Err("failing ndo_open not returned, or IFF_UP set");
            }
            let admin = crate::stack::kernel_admin(&dev).ok_or("admin")?;
            if admin.set_link(true) != Err(DeviceError(5)) || up() {
                return Err("admin open did not return the driver's errno");
            }
            take();
            OPEN_FAIL.store(0, Relaxed);
            if admin.set_link(true).is_err() || !up() || take() != [NETDEV_PRE_UP, OPEN, NETDEV_UP]
            {
                return Err("open not PRE_UP, ndo_open, UP");
            }
            if admin.set_link(true).is_err() || !take().is_empty() {
                return Err("opening an up device did something");
            }
            if admin.set_link(false).is_err()
                || up()
                || take() != [NETDEV_GOING_DOWN, STOP, NETDEV_DOWN]
            {
                return Err("close not GOING_DOWN, ndo_stop, DOWN");
            }
            PRE_UP_VETO.store(true, Relaxed);
            let vetoed = admin.set_link(true);
            PRE_UP_VETO.store(false, Relaxed);
            if vetoed != Err(DeviceError(1)) || up() || take() != [NETDEV_PRE_UP] {
                return Err("a NETDEV_PRE_UP veto did not stop the open");
            }
            crate::iface::set_device_control(&dev, narf_lib::tcb_arena::TcbArc::new(Absent));
            if admin.set_link(true) != Err(DeviceError(19)) || up() || !take().is_empty() {
                return Err("a detached device's open not -ENODEV before PRE_UP");
            }
            Ok(())
        })();
        let _ = unregister_netdevice_notifier(&OPEN_NB);
        OPEN_FAIL.store(0, core::sync::atomic::Ordering::Relaxed);
        crate::iface::unregister(&dev);
        OPEN_LOG.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "net/netdev-notifier",
        smoke_netdev_open_is_fallible_and_vetoable
    );

    /// `(event, mtu or old MTU, address)` of `nbmtu*` devices.
    type MtuSeen = (u32, u32, [u8; 6]);
    static MTU_LOG: IrqSafeSpinLock<Vec<MtuSeen>> = IrqSafeSpinLock::new(Vec::new());
    /// The event (and, for CHANGEMTU, the new MTU) `mtu_veto` refuses.
    static MTU_VETO: IrqSafeSpinLock<Option<(u32, u32)>> = IrqSafeSpinLock::new(None);
    fn mtu_events(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        if !info.dev.name.starts_with("nbmtu")
            || !matches!(
                event,
                NETDEV_PRECHANGEMTU | NETDEV_CHANGEMTU | NETDEV_PRE_CHANGEADDR | NETDEV_CHANGEADDR
            )
        {
            return NOTIFY_DONE;
        }
        let value = info.old_mtu.unwrap_or(info.dev.mtu);
        MTU_LOG
            .lock()
            .push((event, value, info.new_addr.unwrap_or(info.dev.mac)));
        let veto = *MTU_VETO.lock();
        match veto {
            Some((e, mtu)) if e == event && (mtu == 0 || mtu == info.dev.mtu) => {
                notifier_from_errno(-16)
            }
            _ => NOTIFY_DONE,
        }
    }
    static MTU_NB: NotifierBlock = NotifierBlock {
        notifier_call: mtu_events,
        priority: 0,
    };

    /// Linux `netif_set_mtu_ext` / `netif_set_mac_address` veto events, on
    /// the kernel path and the admin path: NETDEV_PRECHANGEMTU refuses
    /// before anything changes; a NETDEV_CHANGEMTU errno puts the old MTU
    /// back and notifies again with the refused one as the old MTU;
    /// NETDEV_PRE_CHANGEADDR carries the new address and refuses; an
    /// unchanged MTU raises nothing; a detached device is -ENODEV.
    fn smoke_netdev_mtu_and_address_vetoes() -> TestResult {
        let mac = [2, 0x4e, 0x42, 0, 2, 1];
        let new_mac = [2, 0x4e, 0x42, 0, 2, 2];
        let dev = crate::iface::register("nbmtu%d", mac, send);
        let result = (|| {
            register_netdevice_notifier(&MTU_NB).map_err(|_| "register")?;
            let take = || core::mem::take(&mut *MTU_LOG.lock());
            let snap = || crate::iface::lookup(&dev).ok_or("lookup");
            take();
            *MTU_VETO.lock() = Some((NETDEV_PRECHANGEMTU, 0));
            if crate::iface::try_set_mtu(&dev, 1400) != Err(16)
                || snap()?.mtu != 1500
                || take() != [(NETDEV_PRECHANGEMTU, 1500, mac)]
            {
                return Err("NETDEV_PRECHANGEMTU veto not honoured");
            }
            // CHANGEMTU refuses 1400: back to 1500, notified again.
            *MTU_VETO.lock() = Some((NETDEV_CHANGEMTU, 1400));
            if crate::iface::try_set_mtu(&dev, 1400) != Err(16)
                || snap()?.mtu != 1500
                || take()
                    != [
                        (NETDEV_PRECHANGEMTU, 1500, mac),
                        (NETDEV_CHANGEMTU, 1500, mac),
                        (NETDEV_CHANGEMTU, 1400, mac),
                    ]
            {
                return Err("a NETDEV_CHANGEMTU errno did not roll the MTU back");
            }
            // The same on the admin path (a registry-only device).
            let admin = crate::stack::kernel_admin(&dev).ok_or("admin")?;
            if admin.set_mtu(1400) != Err(crate::AdminError::DeviceError(16))
                || snap()?.mtu != 1500
                || take().len() != 3
            {
                return Err("admin MTU change not rolled back on a CHANGEMTU errno");
            }
            *MTU_VETO.lock() = None;
            if admin.set_mtu(1500).is_err() || !take().is_empty() {
                return Err("an unchanged MTU raised events");
            }
            *MTU_VETO.lock() = Some((NETDEV_PRE_CHANGEADDR, 0));
            if crate::iface::try_set_mac(&dev, new_mac) != Err(16)
                || admin.set_mac(new_mac) != Err(crate::AdminError::DeviceError(16))
                || snap()?.mac != mac
                || take()
                    != [
                        (NETDEV_PRE_CHANGEADDR, 1500, new_mac),
                        (NETDEV_PRE_CHANGEADDR, 1500, new_mac),
                    ]
            {
                return Err("NETDEV_PRE_CHANGEADDR veto or its address wrong");
            }
            *MTU_VETO.lock() = None;
            if admin.set_mac(new_mac).is_err()
                || snap()?.mac != new_mac
                || take()
                    != [
                        (NETDEV_PRE_CHANGEADDR, 1500, new_mac),
                        (NETDEV_CHANGEADDR, 1500, new_mac),
                    ]
            {
                return Err("MAC change not PRE_CHANGEADDR then CHANGEADDR");
            }
            crate::iface::set_device_control(&dev, narf_lib::tcb_arena::TcbArc::new(Absent));
            if crate::iface::try_set_mtu(&dev, 1400) != Err(19)
                || crate::iface::try_set_mac(&dev, mac) != Err(19)
                || !take().is_empty()
            {
                return Err("a detached device's MTU / MAC change not -ENODEV");
            }
            Ok(())
        })();
        let _ = unregister_netdevice_notifier(&MTU_NB);
        *MTU_VETO.lock() = None;
        crate::iface::unregister(&dev);
        MTU_LOG.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/netdev-notifier", smoke_netdev_mtu_and_address_vetoes);

    /// `(event, namespace)` of `nbns*` devices.
    static NS_LOG: IrqSafeSpinLock<Vec<(u32, u64)>> = IrqSafeSpinLock::new(Vec::new());
    fn ns_events(event: u32, info: &NetdevNotifierInfo<'_>) -> i32 {
        if info.dev.name.starts_with("nbns") {
            NS_LOG.lock().push((event, info.dev.net_ns_id));
        }
        NOTIFY_DONE
    }
    static NS_NB: NotifierBlock = NotifierBlock {
        notifier_call: ns_events,
        priority: 0,
    };

    /// Linux `__dev_change_net_namespace` on `AdminHandle::move_to_net_ns`:
    /// an up device is closed first (GOING_DOWN, DOWN), NETDEV_UNREGISTER is
    /// raised in the old namespace and NETDEV_REGISTER in the new one, the
    /// address lists are flushed and the device arrives down; the same
    /// namespace does nothing; `lo` cannot move (-EINVAL).
    fn smoke_netdev_namespace_move_events() -> TestResult {
        const NS: u64 = 0x5e75;
        let dev = crate::iface::register("nbns%d", [2, 0x4e, 0x42, 0, 3, 1], send);
        let result = (|| {
            register_netdevice_notifier(&NS_NB).map_err(|_| "register")?;
            let admin = crate::stack::kernel_admin(&dev).ok_or("admin")?;
            let ifindex = crate::iface::ifindex_of(&dev).ok_or("ifindex")?;
            crate::iface::set_link_state(&dev, true);
            crate::iface::dev_hw_addr_add(0, ifindex, [0x33, 0x33, 0, 0, 0, 1], false)
                .map_err(|_| "mc add")?;
            NS_LOG.lock().clear();
            admin.move_to_net_ns(NS).map_err(|_| "move")?;
            let seen = core::mem::take(&mut *NS_LOG.lock());
            if seen
                != [
                    (NETDEV_GOING_DOWN, 0),
                    (NETDEV_DOWN, 0),
                    (NETDEV_UNREGISTER, 0),
                    (NETDEV_REGISTER, NS),
                ]
            {
                return Err("move not close, UNREGISTER (old ns), REGISTER (new ns)");
            }
            let moved = crate::iface::lookup(&dev).ok_or("lookup")?;
            if moved.net_ns_id != NS
                || moved.link_up
                || !crate::iface::dev_hw_addrs(NS, ifindex).is_empty()
            {
                return Err("moved device still up or kept its address lists");
            }
            if admin.move_to_net_ns(NS).is_err() || !NS_LOG.lock().is_empty() {
                return Err("a move to the same namespace did something");
            }
            admin.move_to_net_ns(0).map_err(|_| "move back")?;
            if core::mem::take(&mut *NS_LOG.lock())
                != [(NETDEV_UNREGISTER, NS), (NETDEV_REGISTER, 0)]
            {
                return Err("a down device's move not UNREGISTER then REGISTER");
            }
            // `loopback_net_init` registers every namespace's `lo`; the
            // kernel-test boot skips `install_net_stack`, so the initial
            // namespace's exists only once a smoke registers it. Without it
            // the move is -ENODEV, before `netns_immutable` is reached.
            crate::iface::register_loopback_iface();
            if crate::stack::kernel_admin("lo")
                .ok_or("lo admin")?
                .move_to_net_ns(NS)
                != Err(crate::AdminError::DeviceError(22))
            {
                return Err("lo moved (netns_immutable)");
            }
            Ok(())
        })();
        let _ = unregister_netdevice_notifier(&NS_NB);
        crate::iface::unregister(&dev);
        NS_LOG.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/netdev-notifier", smoke_netdev_namespace_move_events);
}
