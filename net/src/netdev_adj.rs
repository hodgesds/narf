// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Upper / lower device links — Linux `dev->adj_list` (`net/core/dev.c`):
//! `netdev_upper_dev_link`, `netdev_master_upper_dev_link`,
//! `netdev_upper_dev_unlink` (`__netdev_upper_dev_link` /
//! `__netdev_upper_dev_unlink`, `__netdev_adjacent_dev_insert` /
//! `__netdev_adjacent_dev_remove`), the queries `netdev_has_upper_dev`,
//! `netdev_has_upper_dev_all_rcu`, `netdev_has_any_upper_dev`,
//! `netdev_has_any_lower_dev`, `netdev_master_upper_dev_get`, the
//! immediate-neighbour iterators (`netdev_for_each_upper_dev_rcu`,
//! `netdev_for_each_lower_dev`) and the walkers
//! `netdev_walk_all_upper_dev_rcu` / `netdev_walk_all_lower_dev`, with the
//! nesting levels (`upper_level` / `lower_level`, `MAX_NEST_DEV`).
//!
//! A device is named by its [`DevUid`], which it keeps for its
//! lifetime and across namespace moves; link and unlink take the device
//! snapshots their `NETDEV_PRECHANGEUPPER` / `NETDEV_CHANGEUPPER`
//! notifications carry (`struct netdev_notifier_changeupper_info`), as
//! Linux passes the `struct net_device`.
//!
//! Like Linux, link and unlink run under [`crate::rtnl::rtnl_lock`], which
//! also orders them against every other graph change; the adjacency lists
//! sit behind their own short lock, and notifiers run with only rtnl held.
//! Readers take a copy of the lists (Linux walks them under RCU).
//!
//! The `upper_<name>` / `lower_<name>` / `master` sysfs links
//! (`netdev_adjacent_sysfs_add`) are made by the filesystem crate, which
//! [`install_sysfs_links_hook`] tells of a change and which asks
//! [`sysfs_links`] what a device has.
//!
//! Not modelled: the adjacency `private` pointer and lockdep's
//! `nested_level`.

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::iface::{DevUid, NetIfaceSnapshot};
use crate::netdev_notifier as nn;

/// Linux `MAX_NEST_DEV`: the deepest stack of devices.
pub const MAX_NEST_DEV: u8 = 8;

const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EMLINK: i32 = 31;

/// Linux `struct netdev_adjacent`: one neighbour on an upper or lower list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adjacent {
    /// The neighbour's uid (`adj->dev`).
    pub uid: DevUid,
    /// `adj->master`: the master link, always first on the upper list.
    pub master: bool,
    /// `adj->ref_nr`.
    pub ref_nr: u16,
    /// `adj->ignore` (`netdev_adjacent_dev_disable`).
    ignore: bool,
}

/// A device's `adj_list` and nesting levels.
#[derive(Clone, Debug)]
struct Node {
    upper: TcbChunks<Adjacent>,
    lower: TcbChunks<Adjacent>,
    /// `dev->upper_level`: 1 + the deepest upper's.
    upper_level: u8,
    /// `dev->lower_level`: 1 + the deepest lower's.
    lower_level: u8,
}

impl Node {
    /// `alloc_netdev_mqs`: `upper_level = 1`, `lower_level = 1`.
    const fn new() -> Self {
        Self {
            upper: TcbChunks::new(),
            lower: TcbChunks::new(),
            upper_level: 1,
            lower_level: 1,
        }
    }

    /// A device with no neighbours and the initial levels needs no entry.
    fn is_default(&self) -> bool {
        self.upper.is_empty()
            && self.lower.is_empty()
            && self.upper_level == 1
            && self.lower_level == 1
    }
}

type Graph = TcbMap<DevUid, Node>;

/// Every device with a neighbour (or a non-initial level), by uid.
static GRAPH: IrqSafeSpinLock<Graph> = IrqSafeSpinLock::new(TcbMap::new());

/// `struct netdev_notifier_changeupper_info` beyond `info.dev` (the lower
/// device): the upper device, whether the link is the master link, and
/// whether it is being made (`linking`) or removed.
#[derive(Clone, Debug)]
pub struct ChangeUpperInfo {
    pub upper_dev: NetIfaceSnapshot,
    pub master: bool,
    pub linking: bool,
}

fn list(g: &Graph, dev: DevUid, upper: bool) -> &TcbChunks<Adjacent> {
    static EMPTY: TcbChunks<Adjacent> = TcbChunks::new();
    match g.get(&dev) {
        Some(n) if upper => &n.upper,
        Some(n) => &n.lower,
        None => &EMPTY,
    }
}

fn levels(g: &Graph, dev: DevUid) -> (u8, u8) {
    g.get(&dev)
        .map_or((1, 1), |n| (n.upper_level, n.lower_level))
}

fn node_mut(g: &mut Graph, dev: DevUid) -> &mut Node {
    g.entry(dev).or_insert_with(Node::new)
}

fn prune(g: &mut Graph, dev: DevUid) {
    if g.get(&dev).is_some_and(Node::is_default) {
        g.remove(&dev);
    }
}

/// The walk of `netdev_walk_all_upper_dev_rcu` / `netdev_walk_all_lower_dev`
/// (`skip_ignored`: the `__netdev_walk_all_*` forms, which pass over
/// disabled links), ported step for step: depth-first from `dev`, calling
/// `f` on each device reached; a non-zero return ends the walk with it.
/// Linux's loop calls `fn` again on an intermediate device each time it
/// backtracks to it, and so does this.
fn walk(
    g: &Graph,
    dev: DevUid,
    upper: bool,
    skip_ignored: bool,
    f: &mut dyn FnMut(DevUid) -> i32,
) -> i32 {
    let mut stack: Vec<(DevUid, usize)> = Vec::new();
    let (mut now, mut iter) = (dev, 0usize);
    loop {
        if now != dev {
            let ret = f(now);
            if ret != 0 {
                return ret;
            }
        }
        let mut next = None;
        let adj = list(g, now, upper);
        while iter < adj.len() {
            let a = adj[iter];
            iter += 1;
            if skip_ignored && a.ignore {
                continue;
            }
            // `dev_stack[cur] = now; iter_stack[cur++] = iter;`
            stack.push((now, iter));
            next = Some((a.uid, 0));
            break;
        }
        let (n, i) = match next {
            Some(step) => step,
            None => match stack.pop() {
                Some(step) => step,
                None => return 0,
            },
        };
        now = n;
        iter = i;
    }
}

/// `__netdev_has_upper_dev`: `upper` is reachable upwards from `dev`.
fn has_upper(g: &Graph, dev: DevUid, upper: DevUid, skip_ignored: bool) -> bool {
    walk(g, dev, true, skip_ignored, &mut |d| i32::from(d == upper)) != 0
}

/// `__netdev_master_upper_dev_get`: the master link unless disabled.
fn master_get(g: &Graph, dev: DevUid, skip_ignored: bool) -> Option<DevUid> {
    let first = list(g, dev, true).get(0)?;
    (first.master && !(skip_ignored && first.ignore)).then_some(first.uid)
}

/// `__netdev_upper_depth` / `__netdev_lower_depth`.
fn depth(g: &Graph, dev: DevUid, upper: bool) -> u8 {
    list(g, dev, upper)
        .iter()
        .filter(|a| !a.ignore)
        .map(|a| {
            let (up, low) = levels(g, a.uid);
            if upper {
                up
            } else {
                low
            }
        })
        .max()
        .unwrap_or(0)
}

/// `__netdev_update_upper_level(dev)` + `__netdev_walk_all_lower_dev(dev,
/// __netdev_update_upper_level)`, then `__netdev_update_lower_level(upper)`
/// + `__netdev_walk_all_upper_dev(upper, __netdev_update_lower_level)`.
fn update_levels(g: &mut Graph, dev: DevUid, upper: DevUid) {
    let mut lowers = TcbChunks::from_iter([dev]);
    walk(g, dev, false, true, &mut |d| {
        lowers.push(d);
        0
    });
    for d in lowers {
        let level = depth(g, d, true) + 1;
        node_mut(g, d).upper_level = level;
        prune(g, d);
    }
    let mut uppers = TcbChunks::from_iter([upper]);
    walk(g, upper, true, true, &mut |d| {
        uppers.push(d);
        0
    });
    for d in uppers {
        let level = depth(g, d, false) + 1;
        node_mut(g, d).lower_level = level;
        prune(g, d);
    }
}

/// `__netdev_adjacent_dev_insert`: one more reference on an existing
/// neighbour, else a new one, the master link at the head of the list.
fn insert(g: &mut Graph, dev: DevUid, adj: DevUid, upper: bool, master: bool) {
    let node = node_mut(g, dev);
    let list = if upper {
        &mut node.upper
    } else {
        &mut node.lower
    };
    if let Some(a) = list.iter_mut().find(|a| a.uid == adj) {
        a.ref_nr += 1;
        return;
    }
    let a = Adjacent {
        uid: adj,
        master,
        ref_nr: 1,
        ignore: false,
    };
    if master {
        list.insert(0, a);
    } else {
        list.push(a);
    }
}

/// `__netdev_adjacent_dev_remove`: drop `ref_nr` references (a missing
/// neighbour is Linux's "Adjacency does not exist" WARN and nothing else).
fn remove(g: &mut Graph, dev: DevUid, adj: DevUid, ref_nr: u16, upper: bool) {
    let Some(node) = g.get_mut(&dev) else {
        return;
    };
    let list = if upper {
        &mut node.upper
    } else {
        &mut node.lower
    };
    let Some(i) = list.iter().position(|a| a.uid == adj) else {
        return;
    };
    if list[i].ref_nr > ref_nr {
        list[i].ref_nr -= ref_nr;
        return;
    }
    list.remove(i);
    prune(g, dev);
}

/// `__netdev_adjacent_dev_link_neighbour`.
fn link_neighbour(g: &mut Graph, dev: DevUid, upper: DevUid, master: bool) {
    insert(g, dev, upper, true, master);
    insert(g, upper, dev, false, false);
}

/// `__netdev_adjacent_dev_unlink_neighbour`.
fn unlink_neighbour(g: &mut Graph, dev: DevUid, upper: DevUid) {
    remove(g, dev, upper, 1, true);
    remove(g, upper, dev, 1, false);
}

static SYSFS_HOOK: IrqSafeSpinLock<Option<fn(&str)>> = IrqSafeSpinLock::new(None);

/// Install what brings the sysfs links of the device named to it up to date.
pub fn install_sysfs_links_hook(sync: fn(&str)) {
    *SYSFS_HOOK.lock() = Some(sync);
}

/// `netdev_adjacent_sysfs_add` / `netdev_adjacent_sysfs_del` on both ends of
/// a link.
fn sysfs_sync(names: &[&str]) {
    let hook = *SYSFS_HOOK.lock();
    if let Some(sync) = hook {
        for name in names {
            sync(name);
        }
    }
}

/// `netdev_adjacent_del_links` / `netdev_adjacent_add_links` for device `dev`
/// that changed its network namespace, `netdev_adjacent_rename_links` for one
/// that changed its name.
pub(crate) fn sysfs_resync(dev: &NetIfaceSnapshot) {
    let mut near = netdev_upper_devs(dev.uid);
    near.extend(netdev_lower_devs(dev.uid));
    for other in near.into_iter().filter_map(crate::iface::lookup_uid) {
        sysfs_sync(&[&dev.name, &other.name]);
    }
}

/// The adjacency links in the sysfs directory of the device that the kernel calls
/// `name`, each with the device it leads to by its `ifname`: `upper_<ifname>` and
/// `lower_<ifname>` for its neighbours in the same network namespace
/// (`netdev_adjacent_is_neigh_list`), and `master`.
pub fn sysfs_links(name: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    let Some(dev) = crate::iface::lookup(name) else {
        return links;
    };
    for (prefix, up) in [("upper", true), ("lower", false)] {
        for a in near(dev.uid, up) {
            let Some(other) = crate::iface::lookup_uid(a.uid) else {
                continue;
            };
            if other.net_ns_id != dev.net_ns_id {
                continue;
            }
            if a.master && prefix == "upper" {
                links.push((String::from("master"), String::from(&*other.ifname)));
            }
            let link = alloc::format!("{prefix}_{}", other.ifname);
            links.push((link, String::from(&*other.ifname)));
        }
    }
    links
}

fn changeupper(event: u32, dev: &NetIfaceSnapshot, info: &ChangeUpperInfo) -> i32 {
    nn::notifier_to_errno(nn::call_netdevice_notifiers_info(
        event,
        &nn::NetdevNotifierInfo {
            upper: Some(info),
            ..nn::NetdevNotifierInfo::new(dev)
        },
    ))
}

/// `__netdev_upper_dev_link`. `Err` carries the positive errno.
fn upper_dev_link(
    dev: &NetIfaceSnapshot,
    upper_dev: &NetIfaceSnapshot,
    master: bool,
) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let (d, u) = (dev.uid, upper_dev.uid);
    if d == u {
        return Err(EBUSY);
    }
    {
        let g = GRAPH.lock();
        // "To prevent loops, check if dev is not upper device to upper_dev."
        if has_upper(&g, u, d, true) {
            return Err(EBUSY);
        }
        if u32::from(levels(&g, d).1) + u32::from(levels(&g, u).0) > u32::from(MAX_NEST_DEV) {
            return Err(EMLINK);
        }
        if !master {
            if has_upper(&g, d, u, true) {
                return Err(EEXIST);
            }
        } else if let Some(m) = master_get(&g, d, true) {
            return Err(if m == u { EEXIST } else { EBUSY });
        }
    }
    let info = ChangeUpperInfo {
        upper_dev: upper_dev.clone(),
        master,
        linking: true,
    };
    let err = changeupper(nn::NETDEV_PRECHANGEUPPER, dev, &info);
    if err != 0 {
        return Err(-err);
    }
    link_neighbour(&mut GRAPH.lock(), d, u, master);
    let err = changeupper(nn::NETDEV_CHANGEUPPER, dev, &info);
    if err != 0 {
        // rollback:
        unlink_neighbour(&mut GRAPH.lock(), d, u);
        return Err(-err);
    }
    update_levels(&mut GRAPH.lock(), d, u);
    sysfs_sync(&[&dev.name, &upper_dev.name]);
    Ok(())
}

/// Linux `netdev_upper_dev_link(dev, upper_dev)`: make `upper_dev` an upper
/// device of `dev` (a VLAN or MACsec device on its real device). -EBUSY for
/// the device itself or a loop, -EMLINK past [`MAX_NEST_DEV`], -EEXIST when
/// `upper_dev` is already above `dev`; a `NETDEV_PRECHANGEUPPER` /
/// `NETDEV_CHANGEUPPER` notifier's error fails it (the second rolls the link
/// back). `Err` carries the positive errno.
pub fn netdev_upper_dev_link(
    dev: &NetIfaceSnapshot,
    upper_dev: &NetIfaceSnapshot,
) -> Result<(), i32> {
    upper_dev_link(dev, upper_dev, false)
}

/// Linux `netdev_master_upper_dev_link`: as [`netdev_upper_dev_link`] for the
/// one master link a device may have (-EEXIST when `upper_dev` is already its
/// master, -EBUSY when another device is).
pub fn netdev_master_upper_dev_link(
    dev: &NetIfaceSnapshot,
    upper_dev: &NetIfaceSnapshot,
) -> Result<(), i32> {
    upper_dev_link(dev, upper_dev, true)
}

/// What the notifiers of an unlink hear. On the heap and out of line: the
/// caller is on the kernel's deepest call path.
#[inline(never)]
fn unlink_info(upper_dev: &NetIfaceSnapshot, master: bool) -> Box<ChangeUpperInfo> {
    Box::new(ChangeUpperInfo {
        upper_dev: upper_dev.clone(),
        master,
        linking: false,
    })
}

/// Linux `netdev_upper_dev_unlink`: `NETDEV_PRECHANGEUPPER`, the link goes,
/// `NETDEV_CHANGEUPPER` (`linking` false; neither can refuse), levels
/// recomputed.
pub fn netdev_upper_dev_unlink(dev: &NetIfaceSnapshot, upper_dev: &NetIfaceSnapshot) {
    let _rtnl = crate::rtnl::rtnl_lock();
    let (d, u) = (dev.uid, upper_dev.uid);
    let master = netdev_master_upper_dev_get(d) == Some(u);
    let info = unlink_info(upper_dev, master);
    changeupper(nn::NETDEV_PRECHANGEUPPER, dev, &info);
    unlink_neighbour(&mut GRAPH.lock(), d, u);
    sysfs_sync(&[&dev.name, &upper_dev.name]);
    changeupper(nn::NETDEV_CHANGEUPPER, dev, &info);
    update_levels(&mut GRAPH.lock(), d, u);
}

/// Linux `netdev_has_upper_dev`: `upper_dev` is above `dev` (the walk is
/// over the whole upper stack, as Linux's implementation does).
pub fn netdev_has_upper_dev(dev: DevUid, upper_dev: DevUid) -> bool {
    has_upper(&GRAPH.lock(), dev, upper_dev, false)
}

/// Linux `netdev_has_upper_dev_all_rcu`.
pub fn netdev_has_upper_dev_all_rcu(dev: DevUid, upper_dev: DevUid) -> bool {
    netdev_has_upper_dev(dev, upper_dev)
}

/// Linux `netdev_has_any_upper_dev`.
pub fn netdev_has_any_upper_dev(dev: DevUid) -> bool {
    !list(&GRAPH.lock(), dev, true).is_empty()
}

/// Linux `netdev_has_any_lower_dev`.
pub fn netdev_has_any_lower_dev(dev: DevUid) -> bool {
    !list(&GRAPH.lock(), dev, false).is_empty()
}

/// Linux `netdev_master_upper_dev_get`: the master upper device's uid.
pub fn netdev_master_upper_dev_get(dev: DevUid) -> Option<DevUid> {
    master_get(&GRAPH.lock(), dev, false)
}

/// A copy of one list of `dev`.
fn near(dev: DevUid, upper: bool) -> Vec<Adjacent> {
    narf_lib::sync::snapshot_pre_reserved(
        || GRAPH.lock(),
        |graph| list(graph, dev, upper).len(),
        |graph, near| near.extend(list(graph, dev, upper).iter()),
    )
}

/// `f` on what [`walk`] reaches from `dev`, with no lock held.
fn walk_all(dev: DevUid, upper: bool, f: &mut dyn FnMut(DevUid) -> i32) -> i32 {
    let mut reached = TcbChunks::new();
    walk(&GRAPH.lock(), dev, upper, false, &mut |d| {
        reached.push(d);
        0
    });
    reached
        .into_iter()
        .map(f)
        .find(|ret| *ret != 0)
        .unwrap_or(0)
}

/// The immediate upper devices of `dev` in list order (master first):
/// `netdev_for_each_upper_dev_rcu`.
pub fn netdev_upper_devs(dev: DevUid) -> Vec<DevUid> {
    near(dev, true).iter().map(|a| a.uid).collect()
}

/// The immediate lower devices of `dev` in list order:
/// `netdev_for_each_lower_dev`.
pub fn netdev_lower_devs(dev: DevUid) -> Vec<DevUid> {
    near(dev, false).iter().map(|a| a.uid).collect()
}

/// `dev`'s upper list as Linux keeps it (neighbour, master, `ref_nr`).
pub fn netdev_upper_adjacent(dev: DevUid) -> Vec<Adjacent> {
    near(dev, true)
}

/// Linux `netdev_walk_all_upper_dev_rcu`: `f` on every device above `dev`
/// (depth first; see [`walk`] for the repeat visit of intermediate
/// devices); a non-zero return stops the walk and is returned. `f` runs
/// with no lock held, over the lists as they were when the walk began.
pub fn netdev_walk_all_upper_dev(dev: DevUid, f: &mut dyn FnMut(DevUid) -> i32) -> i32 {
    walk_all(dev, true, f)
}

/// Linux `netdev_walk_all_lower_dev`: as [`netdev_walk_all_upper_dev`]
/// downwards.
pub fn netdev_walk_all_lower_dev(dev: DevUid, f: &mut dyn FnMut(DevUid) -> i32) -> i32 {
    walk_all(dev, false, f)
}

/// `dev->upper_level` / `dev->lower_level`.
pub fn netdev_levels(dev: DevUid) -> (u8, u8) {
    levels(&GRAPH.lock(), dev)
}

/// `unregister_netdevice_many_notify`'s `WARN_ON(netdev_has_any_upper_dev)`
/// / `WARN_ON(netdev_has_any_lower_dev)`, run after `NETDEV_UNREGISTER`:
/// the notifiers must have unlinked the device. Whatever links remain are
/// dropped (with the neighbours' levels recomputed) so a later device with
/// a reused uid starts with none. Returns whether any remained.
pub(crate) fn netdev_unregistered(dev: DevUid) -> bool {
    let mut g = GRAPH.lock();
    let Some(node) = g.remove(&dev) else {
        return false;
    };
    let had = !node.upper.is_empty() || !node.lower.is_empty();
    for a in &node.upper {
        remove(&mut g, a.uid, dev, u16::MAX, false);
    }
    for a in &node.lower {
        remove(&mut g, a.uid, dev, u16::MAX, true);
    }
    for a in node.upper.iter().chain(node.lower.iter()) {
        update_levels(&mut g, a.uid, a.uid);
    }
    drop(g);
    for a in node.upper.iter().chain(node.lower.iter()) {
        if let Some(other) = crate::iface::lookup_uid(a.uid) {
            sysfs_sync(&[&other.name]);
        }
    }
    had
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const PREFIX: &str = "adjtest";
    type Seen = (u32, String, String, bool, bool);
    static LOG: IrqSafeSpinLock<Vec<Seen>> = IrqSafeSpinLock::new(Vec::new());
    /// The upper device whose link `veto` refuses, and with which event.
    static VETO: IrqSafeSpinLock<Option<(u32, String)>> = IrqSafeSpinLock::new(None);

    fn record(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
        let Some(up) = info.upper else {
            return nn::NOTIFY_DONE;
        };
        if !info.dev.name.starts_with(PREFIX) {
            return nn::NOTIFY_DONE;
        }
        LOG.lock().push((
            event,
            info.dev.name.clone(),
            up.upper_dev.name.clone(),
            up.master,
            up.linking,
        ));
        let veto = VETO.lock().clone();
        match veto {
            Some((e, name)) if e == event && name == up.upper_dev.name && up.linking => {
                nn::notifier_from_errno(-95)
            }
            _ => nn::NOTIFY_DONE,
        }
    }
    static NB: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: record,
        priority: 0,
    };
    fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
        Ok(())
    }

    /// Linux `__netdev_upper_dev_link` / `__netdev_upper_dev_unlink` and the
    /// adjacency queries: errnos, notifier order and veto, levels, walk
    /// order (with the repeat visit), unregistration cleanup.
    fn smoke_netdev_adjacency_follows_linux() -> TestResult {
        let devs: Vec<String> = (0..4)
            .map(|i| crate::iface::register("adjtest%d", [2, 0x41, 0x44, 0, 0, i], send))
            .collect();
        let snap = |i: usize| crate::iface::lookup(&devs[i]);
        let result = (|| -> core::result::Result<(), &'static str> {
            let (a, b, c, d) = (
                snap(0).ok_or("a")?,
                snap(1).ok_or("b")?,
                snap(2).ok_or("c")?,
                snap(3).ok_or("d")?,
            );
            let _ = nn::register_netdevice_notifier(&NB);
            LOG.lock().clear();
            if netdev_upper_dev_link(&a, &a) != Err(EBUSY) {
                return Err("self link not -EBUSY");
            }
            // a -> b -> c.
            netdev_upper_dev_link(&a, &b).map_err(|_| "link a b")?;
            netdev_upper_dev_link(&b, &c).map_err(|_| "link b c")?;
            let seen = core::mem::take(&mut *LOG.lock());
            let want = [
                (nn::NETDEV_PRECHANGEUPPER, &a.name, &b.name),
                (nn::NETDEV_CHANGEUPPER, &a.name, &b.name),
                (nn::NETDEV_PRECHANGEUPPER, &b.name, &c.name),
                (nn::NETDEV_CHANGEUPPER, &b.name, &c.name),
            ];
            if seen.len() != want.len()
                || seen
                    .iter()
                    .zip(want.iter())
                    .any(|(s, w)| s.0 != w.0 || &s.1 != w.1 || &s.2 != w.2 || s.3 || !s.4)
            {
                return Err("PRECHANGEUPPER / CHANGEUPPER not raised in order");
            }
            if netdev_upper_dev_link(&a, &b) != Err(EEXIST)
                || netdev_upper_dev_link(&a, &c) != Err(EEXIST)
            {
                return Err("an existing upper (direct or stacked) not -EEXIST");
            }
            if netdev_upper_dev_link(&c, &a) != Err(EBUSY) {
                return Err("a loop not -EBUSY");
            }
            if !netdev_has_upper_dev(a.uid, c.uid)
                || netdev_has_upper_dev(c.uid, a.uid)
                || !netdev_has_any_upper_dev(a.uid)
                || netdev_has_any_upper_dev(c.uid)
                || !netdev_has_any_lower_dev(c.uid)
                || netdev_upper_devs(a.uid) != [b.uid]
                || netdev_lower_devs(c.uid) != [b.uid]
            {
                return Err("adjacency queries wrong");
            }
            // Levels: a is 3 below the top, c 3 above the bottom.
            if netdev_levels(a.uid) != (3, 1)
                || netdev_levels(b.uid) != (2, 2)
                || netdev_levels(c.uid) != (1, 3)
            {
                return Err("upper_level / lower_level wrong");
            }
            // The walk from a visits b, c, then b again on the way back.
            let mut order = Vec::new();
            netdev_walk_all_upper_dev(a.uid, &mut |x| {
                order.push(x);
                0
            });
            if order != [b.uid, c.uid, b.uid] {
                return Err("upper walk order not Linux's");
            }
            order.clear();
            if netdev_walk_all_lower_dev(c.uid, &mut |x| {
                order.push(x);
                i32::from(x == a.uid) * 7
            }) != 7
                || order != [b.uid, a.uid]
            {
                return Err("lower walk / early stop wrong");
            }
            // Master links: first on the list, one per device.
            netdev_master_upper_dev_link(&a, &d).map_err(|_| "master link")?;
            // The sysfs links of a and of b.
            let link = |kind: &str, to: &NetIfaceSnapshot| {
                (alloc::format!("{kind}_{}", to.name), to.name.clone())
            };
            let master = (String::from("master"), d.name.clone());
            if sysfs_links(&a.name) != [master, link("upper", &d), link("upper", &b)]
                || sysfs_links(&b.name) != [link("upper", &c), link("lower", &a)]
            {
                return Err("the sysfs links do not follow the adjacency");
            }
            if netdev_master_upper_dev_get(a.uid) != Some(d.uid)
                || netdev_upper_devs(a.uid) != [d.uid, b.uid]
                || netdev_master_upper_dev_link(&a, &d) != Err(EEXIST)
                || netdev_master_upper_dev_link(&a, &c) != Err(EBUSY)
            {
                return Err("master link rules wrong");
            }
            LOG.lock().clear();
            netdev_upper_dev_unlink(&a, &d);
            let seen = core::mem::take(&mut *LOG.lock());
            if seen.len() != 2 || !seen.iter().all(|s| s.3 && !s.4) {
                return Err("unlink of the master not PRECHANGEUPPER + CHANGEUPPER, master");
            }
            // A CHANGEUPPER veto rolls back; a PRECHANGEUPPER one links
            // nothing.
            *VETO.lock() = Some((nn::NETDEV_CHANGEUPPER, d.name.clone()));
            if netdev_upper_dev_link(&c, &d) != Err(95) || netdev_has_any_upper_dev(c.uid) {
                return Err("CHANGEUPPER veto not rolled back");
            }
            *VETO.lock() = Some((nn::NETDEV_PRECHANGEUPPER, d.name.clone()));
            LOG.lock().clear();
            if netdev_upper_dev_link(&c, &d) != Err(95) || LOG.lock().len() != 1 {
                return Err("PRECHANGEUPPER veto did not stop the link");
            }
            *VETO.lock() = None;
            // Unlink b -> c: levels fall back.
            netdev_upper_dev_unlink(&b, &c);
            if netdev_levels(a.uid) != (2, 1) || netdev_levels(c.uid) != (1, 1) {
                return Err("levels not recomputed on unlink");
            }
            // Unregistering b drops its remaining link to a.
            crate::iface::unregister(&b.name);
            if netdev_has_any_upper_dev(a.uid) || netdev_levels(a.uid) != (1, 1) {
                return Err("unregistration left a link behind");
            }
            Ok(())
        })();
        let _ = nn::unregister_netdevice_notifier(&NB);
        *VETO.lock() = None;
        LOG.lock().clear();
        for name in &devs {
            crate::iface::unregister(name);
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/netdev-adj", smoke_netdev_adjacency_follows_linux);

    struct Prog;
    impl crate::bypass::classifier::XdpProgram for Prog {
        fn name(&self) -> &str {
            "adj-test"
        }
        fn run(&self, _: &str, frame: &mut [u8]) -> (crate::bypass::classifier::XdpAction, usize) {
            (crate::bypass::classifier::XdpAction::Pass, frame.len())
        }
        fn id(&self) -> u32 {
            0xad7
        }
    }

    fn xdp(iface: &str, on: bool) -> i32 {
        use crate::bypass::classifier::{ClassifyError, XDP_FLAGS_SKB_MODE};
        let prog: Option<alloc::sync::Arc<dyn crate::bypass::classifier::XdpProgram>> =
            on.then(|| alloc::sync::Arc::new(Prog) as _);
        match crate::bypass::classifier::dev_change_xdp_fd(iface, prog, None, XDP_FLAGS_SKB_MODE) {
            Ok(()) => 0,
            Err(ClassifyError::Attach { errno, .. }) | Err(ClassifyError::Device(errno)) => errno,
            Err(_) => -1,
        }
    }

    /// VLAN (`register_vlan_dev` / `unregister_vlan_dev`) and MACsec
    /// (`macsec_newlink` / `macsec_common_dellink`) devices are upper devices
    /// of their real device, unlinked when they go (with it, or alone), and
    /// `dev_xdp_attach` refuses a program under an upper device that has
    /// one ("Cannot attach when an upper device already has a program",
    /// -EEXIST).
    fn smoke_vlan_macsec_xdp_on_the_device_graph() -> TestResult {
        use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};
        let real = crate::iface::register("adjreal%d", [2, 0x41, 0x52, 0, 0, 1], send);
        let mut vlan = Vec::new();
        let result = (|| -> core::result::Result<(), &'static str> {
            let r = crate::iface::lookup(&real).ok_or("real")?;
            let vlan_ops = rtnl_link_ops_get("vlan").ok_or("vlan kind")?;
            let macsec_ops = rtnl_link_ops_get("macsec").ok_or("macsec kind")?;
            let vid = |id: u16| {
                let mut data = alloc::vec![6, 0, 1, 0];
                data.extend_from_slice(&id.to_ne_bytes());
                data.extend_from_slice(&[0, 0]);
                data
            };
            let req = |name: &'static str| LinkReq {
                ifname: Some(name),
                link: Some(r.ifindex),
                ..LinkReq::default()
            };
            vlan.push((vlan_ops.newlink)(&req("adjvlan7"), Some(&vid(7))).map_err(|_| "vlan 7")?);
            let macsec = (macsec_ops.newlink)(&req("adjmacsec0"), None).map_err(|_| "macsec")?;
            let index = |n: &str| crate::iface::uid_of(n).unwrap_or(DevUid::NONE);
            let (v7, m) = (index(&vlan[0]), index(&macsec));
            if netdev_upper_devs(r.uid) != [v7, m]
                || netdev_lower_devs(v7) != [r.uid]
                || netdev_lower_devs(m) != [r.uid]
                || netdev_levels(r.uid) != (2, 1)
            {
                return Err("VLAN / MACsec devices not upper devices of the real one");
            }
            if xdp(&vlan[0], true) != 0 {
                return Err("generic XDP on the VLAN device refused");
            }
            if xdp(&real, true) != EEXIST {
                return Err("XDP under an upper device's program not -EEXIST");
            }
            if xdp(&vlan[0], false) != 0 || xdp(&real, true) != 0 || xdp(&real, false) != 0 {
                return Err("XDP attach / detach after the upper's program went failed");
            }
            (vlan_ops.dellink.ok_or("vlan dellink")?)(&vlan[0]).map_err(|_| "vlan del")?;
            if netdev_upper_devs(r.uid) != [m] || netdev_has_any_lower_dev(v7) {
                return Err("VLAN dellink did not unlink");
            }
            vlan.clear();
            vlan.push((vlan_ops.newlink)(&req("adjvlan8"), Some(&vid(8))).map_err(|_| "vlan 8")?);
            let v8 = index(&vlan[0]);
            // The real device takes its VLAN and MACsec devices with it.
            crate::iface::unregister(&real);
            if crate::iface::lookup(&vlan[0]).is_some() || crate::iface::lookup(&macsec).is_some() {
                return Err("upper devices outlived the real device");
            }
            if [r.uid, v8, m]
                .iter()
                .any(|d| netdev_has_any_upper_dev(*d) || netdev_has_any_lower_dev(*d))
            {
                return Err("links outlived the devices");
            }
            Ok(())
        })();
        for v in &vlan {
            let _ = xdp(v, false);
            if let Some(ops) = rtnl_link_ops_get("vlan").and_then(|o| o.dellink) {
                let _ = ops(v);
            }
        }
        let _ = xdp(&real, false);
        crate::iface::unregister(&real);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/netdev-adj", smoke_vlan_macsec_xdp_on_the_device_graph);
}
