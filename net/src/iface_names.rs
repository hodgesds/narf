// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The names of network devices: `dev_valid_name` and `dev_get_valid_name`
//! (`net/core/dev.c`), and `IFLA_IFNAME` of `ifla_policy`
//! (`net/core/rtnetlink.c`).
//!
//! A device has two names. The one that programs see belongs to its network
//! namespace and can change ([`NetIfaceEntry::ifname`]). The other one, the key,
//! is the kernel's own: unique in the machine, and never changed
//! ([`NetIfaceEntry::name`]). Drivers, the stack and every table of devices use
//! the key. The two are the same text unless another device had that key when
//! this one was made. What a program gives or reads is translated where it comes
//! in or goes out: [`dev_get_by_name`], [`key_by_name`], [`ifname_in`].

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use super::rename::NET_NAME_RENAMED;
use super::{
    boot_names, index, snapshot, Claim, NetIfaceEntry, NetIfaceSnapshot, Reserved, IFACES,
    LOOPBACK_IFINDEX, NAMESPACE_LOOPBACKS, RESERVED, RETIRED,
};

const ENOMEM: i32 = 12;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENFILE: i32 = 23;
const ERANGE: i32 = 34;

/// The size of a device name with its NUL.
pub const IFNAMSIZ: usize = 16;

/// The most devices that a network namespace other than the initial one has.
/// Linux has no number, only the memory cgroup of the task that makes a device
/// (`alloc_netdev_mqs`), to which it is charged here too. All devices are in one
/// list here, which is what the number is for.
const MAX_DEVICES: usize = 4096;

/// Whether namespace `net_ns_id` may have one device more (`ENOMEM`).
pub(crate) fn check_room(net_ns_id: u64) -> Result<(), i32> {
    room_in(IFACES.lock().as_deref().unwrap_or(&[]), net_ns_id)
}

/// [`check_room`] under the lock that adds the device.
#[inline(never)]
pub(super) fn room_in(entries: &[NetIfaceEntry], net_ns_id: u64) -> Result<(), i32> {
    room_beside(entries.iter().map(|entry| entry.net_ns_id), net_ns_id)
}

/// Whether there is room beside devices of the namespaces `held`.
fn room_beside(held: impl Iterator<Item = u64>, net_ns_id: u64) -> Result<(), i32> {
    if net_ns_id == 0 {
        return Ok(());
    }
    if held.filter(|of| *of == net_ns_id).count() >= MAX_DEVICES {
        return Err(ENOMEM);
    }
    Ok(())
}

/// `dev_valid_name`: 1 to `IFNAMSIZ - 1` bytes, not `.` or `..`, without `/`,
/// `:` and what the kernel's `isspace` takes for white space.
pub fn dev_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < IFNAMSIZ
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| matches!(b, 0 | b'\t'..=b'\r' | b' ' | b'/' | b':' | 0xa0))
}

/// The string of an `IFLA_IFNAME`, an `NLA_STRING` of at most `IFNAMSIZ - 1`
/// bytes (`ERANGE`), up to its first NUL (`nla_strscpy`). NARF keeps names as
/// text, so one that is no UTF-8 is `EINVAL`.
pub fn ifname_attr(raw: &[u8]) -> Result<&str, i32> {
    if raw.is_empty() || raw.strip_suffix(&[0]).unwrap_or(raw).len() >= IFNAMSIZ {
        return Err(ERANGE);
    }
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).map_err(|_| EINVAL)
}

/// What `dev_get_valid_name` asks of the name `want` of a new device before it
/// looks at the others: `dev_valid_name`; one `%d` and no other `%`
/// (`__dev_alloc_name`); and no name that has a meaning of its own below
/// `net.ipv4.conf` (`sysctl_dev_name_is_allowed`). Not part of
/// `register_inner`, which is on the kernel's deepest call path.
#[inline(never)]
pub(super) fn check_new(want: &str) -> Result<(), i32> {
    if !dev_valid_name(want) || matches!(want, "all" | "default") {
        return Err(EINVAL);
    }
    match want.split_once('%') {
        Some((_, after)) if !after.starts_with('d') || after.contains('%') => Err(EINVAL),
        _ => Ok(()),
    }
}

/// `dev_alloc_name`: a name with `%d` takes the lowest number that is free; any
/// other name is used as it is.
fn alloc_name(pattern: &str, mac: Option<[u8; 6]>, used: impl Fn(&str) -> bool) -> String {
    boot_names::allocate(narf_boot::args(), pattern, mac, used)
}

/// What the locks over the devices give a look at.
#[derive(Clone, Copy)]
struct Held<'a> {
    entries: &'a [NetIfaceEntry],
    /// The devices that drivers have in [`crate::registry`]. One that is not also
    /// in `entries` has its key for its name, in the initial namespace.
    drivers: &'a [crate::Entry],
    reserved: &'a [Reserved],
}

impl Held<'_> {
    /// `netdev_name_in_use(net, name)`: a device of namespace `net_ns_id` has the
    /// name, or it is kept for one.
    fn in_use(&self, net_ns_id: u64, name: &str) -> bool {
        let has = |entry: &NetIfaceEntry| entry.net_ns_id == net_ns_id && *entry.ifname == *name;
        let kept = |held: &Reserved| held.net_ns_id == net_ns_id && held.name == name;
        let known = |key: &str| self.entries.iter().any(|entry| entry.name == key);
        self.entries.iter().any(has)
            || RETIRED.lock().iter().any(has)
            || self.reserved.iter().any(kept)
            || NAMESPACE_LOOPBACKS
                .lock()
                .get(&net_ns_id)
                .is_some_and(|lo| has(&lo.entry))
            || net_ns_id == 0
                && self
                    .drivers
                    .iter()
                    .any(|entry| entry.name == name && !known(&entry.name))
    }

    /// `dev_prep_valid_name` for a name that [`check_new`] let pass: the name, or
    /// the one that its template gives (`ENFILE` for one that does not fit).
    fn valid_name(&self, net_ns_id: u64, want: &str) -> Result<String, i32> {
        let name = alloc_name(want, None, |name| self.in_use(net_ns_id, name));
        if name.len() >= IFNAMSIZ {
            return Err(ENFILE);
        }
        if self.in_use(net_ns_id, &name) {
            return Err(EEXIST);
        }
        Ok(name)
    }

    /// The name in namespace `net_ns_id` of a device that moves there, now `ifname`:
    /// that one if it is free there, else what `pat` gives (`EEXIST` without one).
    fn name_for(&self, net_ns_id: u64, ifname: &str, pat: Option<&str>) -> Result<String, i32> {
        if !self.in_use(net_ns_id, ifname) {
            return Ok(String::from(ifname));
        }
        let pat = pat.ok_or(EEXIST)?;
        check_new(pat)?;
        self.valid_name(net_ns_id, pat)
    }

    /// The key of a new device of the name `name`: the same text, or one that no
    /// device can have for a name if something is kept under it already.
    fn new_key(&self, name: &str) -> String {
        static SERIAL: AtomicU64 = AtomicU64::new(1);
        let taken = self.entries.iter().any(|entry| entry.name == name)
            || RETIRED.lock().iter().any(|entry| entry.name == name)
            || self.reserved.iter().any(|held| held.key == name)
            || self.drivers.iter().any(|entry| entry.name == name);
        if !taken {
            return String::from(name);
        }
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        alloc::format!("{name}:{serial}")
    }
}

/// The key and the name of a device that is registered.
pub(super) struct Settled {
    pub(super) key: String,
    pub(super) ifname: String,
    /// The name is numbered by the kernel (`NET_NAME_ENUM`).
    pub(super) enumerated: bool,
}

/// `dev_get_valid_name` under the locks that add the device. For user space: a
/// name that fits in `IFNAMSIZ` (`ENFILE`) and that no device of the namespace has
/// (`EEXIST`). A
/// driver gets the entry of its earlier registration or of its reservation by its
/// key; any other name that is taken gives it the next free `eth%d` one.
#[inline(never)]
pub(super) fn settle(
    entries: &[NetIfaceEntry],
    drivers: &[crate::Entry],
    want: &str,
    mac: [u8; 6],
    claim: Claim,
) -> Result<Settled, (String, i32)> {
    let reserved = RESERVED.lock();
    let held = Held {
        entries,
        drivers,
        reserved: &reserved,
    };
    let enumerated = want.contains("%d");
    let settled = |key: &str, ifname: &str| Settled {
        key: String::from(key),
        ifname: String::from(ifname),
        enumerated: false,
    };
    match claim {
        Claim::User { net_ns_id, kept } => {
            let refuse = |errno: i32| (String::from(want), errno);
            room_in(entries, net_ns_id).map_err(refuse)?;
            if kept {
                // The driver calls the device by the key of [`keep_name`], and may
                // have it with the frame rings already.
                if entries.iter().any(|entry| entry.name == want) {
                    return Err(refuse(EEXIST));
                }
                let name = reserved.iter().find(|held| held.key == want);
                return match name {
                    Some(name) if !name.requested => Err(refuse(EEXIST)),
                    Some(name) => Ok(settled(want, &name.name)),
                    None if (Held {
                        drivers: &[],
                        ..held
                    })
                    .in_use(net_ns_id, want) =>
                    {
                        Err(refuse(EEXIST))
                    }
                    None => Ok(settled(want, want)),
                };
            }
            let ifname = alloc_name(want, Some(mac), |name| held.in_use(net_ns_id, name));
            if ifname.len() >= IFNAMSIZ {
                return Err((ifname, ENFILE));
            }
            if held.in_use(net_ns_id, &ifname) {
                return Err((ifname, EEXIST));
            }
            Ok(Settled {
                key: held.new_key(&ifname),
                ifname,
                enumerated,
            })
        }
        Claim::Driver => {
            let mine = |entry: &&NetIfaceEntry| entry.name == want && !entry.requested;
            if let Some(entry) = entries.iter().find(mine) {
                return Ok(settled(want, &entry.ifname));
            }
            if let Some(entry) = RETIRED.lock().iter().find(mine) {
                return Ok(settled(want, &entry.ifname));
            }
            let kept = reserved.iter().find(|held| held.key == want);
            if let Some(kept) = kept.filter(|kept| !kept.requested) {
                return Ok(settled(want, &kept.name));
            }
            // The driver may have put it with the frame rings under this name.
            let held = Held {
                drivers: &[],
                ..held
            };
            // It registers in the initial namespace.
            let ifname = alloc_name(want, Some(mac), |name| held.in_use(0, name));
            if held.in_use(0, &ifname) {
                let ifname = alloc_name("eth%d", Some(mac), |name| held.in_use(0, name));
                return Ok(Settled {
                    key: held.new_key(&ifname),
                    ifname,
                    enumerated: true,
                });
            }
            Ok(Settled {
                key: held.new_key(&ifname),
                ifname,
                enumerated,
            })
        }
    }
}

/// The key and the name that are kept for a driver which asks for `pattern`
/// before it registers. A name without `%d` is a key that the driver has had.
pub(super) fn reserve(
    entries: &[NetIfaceEntry],
    reserved: &[Reserved],
    pattern: &str,
    mac: Option<[u8; 6]>,
) -> (String, String) {
    let held = Held {
        entries,
        drivers: &[],
        reserved,
    };
    if !pattern.contains("%d") {
        let known = entries.iter().find(|entry| entry.name == pattern);
        let name = known.map_or(pattern, |entry| &entry.ifname);
        return (String::from(pattern), String::from(name));
    }
    let name = alloc_name(pattern, mac, |name| held.in_use(0, name));
    (held.new_key(&name), name)
}

/// Whether `key` is that of a [`KeptName`].
pub(super) fn is_kept(key: &str) -> bool {
    let reserved = RESERVED.lock();
    reserved
        .iter()
        .any(|held| held.requested && held.key == key)
}

/// `__dev_get_by_name(net, name)`: the device that programs in namespace
/// `net_ns_id` call `name`.
pub fn dev_get_by_name(net_ns_id: u64, name: &str) -> Option<NetIfaceSnapshot> {
    if net_ns_id != 0 {
        if let Some(lo) = NAMESPACE_LOOPBACKS.lock().get(&net_ns_id) {
            if *lo.entry.ifname == *name {
                return Some(snapshot(&lo.entry));
            }
        }
    }
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    entries
        .iter()
        .find(|entry| entry.net_ns_id == net_ns_id && *entry.ifname == *name)
        .map(snapshot)
}

/// The key of the device that programs in namespace `net_ns_id` call `name`,
/// also of one that only a driver of frame rings has.
pub fn key_by_name(net_ns_id: u64, name: &str) -> Option<String> {
    if let Some(dev) = dev_get_by_name(net_ns_id, name) {
        return Some(dev.name);
    }
    let driver = net_ns_id == 0 && crate::registry().with_interface(name, |_| ()).is_some();
    (driver && super::lookup(name).is_none()).then(|| String::from(name))
}

/// The name in a key that no registered device has: what stands before `:<n>`.
fn name_in_key(key: &str) -> &str {
    key.split_once(':').map_or(key, |(name, _)| name)
}

/// The name that programs see for the device of the key `key`; the name in
/// the key for one that is not registered. Each namespace has its own `lo`, so
/// for one that may be a loopback device see [`ifname_in`].
pub fn ifname_of(key: &str) -> Arc<str> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    entries
        .iter()
        .find(|entry| entry.name == key)
        .map_or_else(|| Arc::from(name_in_key(key)), |entry| entry.ifname.clone())
}

/// [`ifname_of`] for a device of namespace `net_ns_id`, which may be its `lo`.
pub fn ifname_in(net_ns_id: u64, key: &str) -> Arc<str> {
    if net_ns_id != 0 && key == "lo" {
        if let Some(lo) = super::by_index_in(net_ns_id, LOOPBACK_IFINDEX) {
            return lo.ifname;
        }
    }
    ifname_of(key)
}

/// The index of a device and its name as a firewall rule compares it
/// (`nft_meta_store_ifindex`, `nft_meta_store_ifname`), under one lock and
/// without an allocation: a packet asks for them. No device is 0 and "".
pub(crate) fn meta_of(net_ns_id: u64, key: &str) -> (u32, [u8; IFNAMSIZ]) {
    use crate::nft_expr::ifname;
    if key.is_empty() {
        return (0, ifname(""));
    }
    if net_ns_id != 0 && key == "lo" {
        if let Some(lo) = NAMESPACE_LOOPBACKS.lock().get(&net_ns_id) {
            return (LOOPBACK_IFINDEX, ifname(&lo.entry.ifname));
        }
    }
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    match entries.iter().find(|entry| entry.name == key) {
        Some(entry) => (entry.ifindex, ifname(&entry.ifname)),
        None if key == "lo" => (LOOPBACK_IFINDEX, ifname(key)),
        None => (0, ifname(name_in_key(key))),
    }
}

/// The name of a device that a driver makes for user space, from the request to
/// [`super::register_requested`]. It is free again when this is dropped. It holds
/// the key of the device.
#[derive(Debug)]
#[must_use = "the name is free again when this is dropped"]
pub struct KeptName(String);

impl KeptName {
    /// What the driver calls the device ([`NetIfaceEntry::name`]).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The driver has registered the device, and the name is the device's.
    pub fn registered(mut self) {
        self.0.clear();
    }
}

impl Drop for KeptName {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            RESERVED
                .lock()
                .retain(|held| !held.requested || held.key.as_str() != self.0.as_str());
        }
    }
}

/// `dev_get_valid_name` for a device that a driver is about to make: nobody else
/// gets the name meanwhile. `EINVAL`, `ENFILE` and `EEXIST` as for any new device.
pub fn keep_name(want: &str) -> Result<KeptName, i32> {
    check_new(want)?;
    let typed = crate::registry().inner.lock();
    let g = IFACES.lock();
    let mut reserved = RESERVED.lock();
    let held = Held {
        entries: g.as_deref().unwrap_or(&[]),
        drivers: &typed,
        reserved: &reserved,
    };
    let name = held.valid_name(0, want)?;
    let key = held.new_key(&name);
    reserved.push(Reserved {
        key: narf_lib::tcb_arena::TcbString::copy_from_str(&key),
        net_ns_id: 0,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        requested: true,
        ifindex: None,
    });
    Ok(KeptName(key))
}

/// The name and the number that a device gets in the namespace that it is about to
/// move to. Nobody else there gets them until this is dropped.
#[derive(Debug)]
pub(super) struct KeptPlace {
    _kept: KeptName,
    /// [`NetIfaceEntry::ifname`] there.
    pub(super) ifname: String,
    /// [`NetIfaceEntry::ifindex`] there.
    pub(super) ifindex: u32,
}

/// The place in namespace `net_ns_id` of the device `dev` that is about to move
/// there: its name if that is free there, else what `pat` gives (`EEXIST` without
/// one), and its number ([`index::reserve_for_move`]).
#[inline(never)]
pub(super) fn keep_in(
    net_ns_id: u64,
    dev: &NetIfaceSnapshot,
    pat: Option<&str>,
    new_ifindex: Option<u32>,
) -> Result<KeptPlace, i32> {
    let typed = crate::registry().inner.lock();
    let g = IFACES.lock();
    let mut reserved = RESERVED.lock();
    let held = Held {
        entries: g.as_deref().unwrap_or(&[]),
        drivers: &typed,
        reserved: &reserved,
    };
    let ifname = held.name_for(net_ns_id, &dev.ifname, pat)?;
    let ifindex =
        index::reserve_for_move(held.entries, &reserved, net_ns_id, dev.ifindex, new_ifindex)?;
    reserved.push(Reserved {
        key: narf_lib::tcb_arena::TcbString::copy_from_str(&dev.name),
        net_ns_id,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&ifname),
        requested: true,
        ifindex: Some(ifindex),
    });
    Ok(KeptPlace {
        _kept: KeptName(dev.name.clone()),
        ifname,
        ifindex,
    })
}

/// The name part of `dev_change_name`: the device `key` of namespace `net_ns_id`
/// has the name `want`, or what its template gives. Its old name is kept until
/// the [`KeptName`] is dropped.
#[inline(never)]
pub(super) fn rename(net_ns_id: u64, key: &str, want: &str) -> Result<KeptName, i32> {
    check_new(want)?;
    let typed = crate::registry().inner.lock();
    let mut g = IFACES.lock();
    let mut reserved = RESERVED.lock();
    let entries = g.as_deref_mut().unwrap_or(&mut []);
    let held = Held {
        entries,
        drivers: &typed,
        reserved: &reserved,
    };
    let name = held.valid_name(net_ns_id, want)?;
    let old = write_in(entries, net_ns_id, key, &name, NET_NAME_RENAMED)?;
    reserved.push(Reserved {
        key: narf_lib::tcb_arena::TcbString::copy_from_str(key),
        net_ns_id,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&old),
        requested: true,
        ifindex: None,
    });
    Ok(KeptName(String::from(key)))
}

/// `dev->name` and `dev->name_assign_type` as they were before [`rename`].
pub(super) fn write(
    net_ns_id: u64,
    key: &str,
    name: &str,
    name_assign_type: u8,
) -> Result<(), i32> {
    let mut g = IFACES.lock();
    let entries = g.as_deref_mut().unwrap_or(&mut []);
    write_in(entries, net_ns_id, key, name, name_assign_type).map(drop)
}

/// Write both under the lock over `entries`; the name that the device had.
fn write_in(
    entries: &mut [NetIfaceEntry],
    net_ns_id: u64,
    key: &str,
    name: &str,
    name_assign_type: u8,
) -> Result<Arc<str>, i32> {
    let write = |entry: &mut NetIfaceEntry| {
        let old = entry.ifname.clone();
        entry.set_ifname(name);
        entry.name_assign_type = name_assign_type;
        old
    };
    super::walk::changed(net_ns_id, super::walk::Counted::Devices);
    if net_ns_id != 0 && key == "lo" {
        let mut loopbacks = NAMESPACE_LOOPBACKS.lock();
        let lo = loopbacks.get_mut(&net_ns_id).ok_or(ENODEV)?;
        return Ok(write(&mut lo.entry));
    }
    entries
        .iter_mut()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.name == key)
        .map(write)
        .ok_or(ENODEV)
}

/// What [`keep_in`] says for the registered device `key`, before anything is
/// changed for the move. It takes no number.
pub(crate) fn check_move(
    net_ns_id: u64,
    key: &str,
    pat: Option<&str>,
    new_ifindex: Option<u32>,
) -> Result<(), i32> {
    let dev = super::lookup(key).ok_or(ENODEV)?;
    if dev.net_ns_id == net_ns_id {
        return Ok(());
    }
    let typed = crate::registry().inner.lock();
    let g = IFACES.lock();
    let reserved = RESERVED.lock();
    let held = Held {
        entries: g.as_deref().unwrap_or(&[]),
        drivers: &typed,
        reserved: &reserved,
    };
    held.name_for(net_ns_id, &dev.ifname, pat)?;
    match new_ifindex {
        Some(new) => index::dev_index_reserve(held.entries, &reserved, net_ns_id, new).map(drop),
        None => Ok(()),
    }
}

/// `default_device_exit_net`: what a device whose namespace ends takes for a name
/// if the initial one has a device of its name: `dev<ifindex>`, else `dev%d`.
pub(crate) fn exit_pattern(ifindex: u32) -> String {
    let name = alloc::format!("dev{ifindex}");
    match dev_get_by_name(0, &name) {
        None => name,
        Some(_) => String::from("dev%d"),
    }
}

/// The name in the initial namespace of the device `entry`, which goes there with
/// the end of its own, under the lock that moves it.
pub(super) fn on_exit(entries: &[NetIfaceEntry], entry: &NetIfaceEntry) -> String {
    let reserved = RESERVED.lock();
    let held = Held {
        entries,
        drivers: &[],
        reserved: &reserved,
    };
    let used = |name: &str| held.in_use(0, name);
    if !used(&entry.ifname) {
        return String::from(&*entry.ifname);
    }
    let name = alloc::format!("dev{}", entry.ifindex);
    if used(&name) {
        alloc_name("dev%d", None, used)
    } else {
        name
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::iface;
    use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A namespace of these tests alone.
    const NET: u64 = 0x6e61_6d65;
    const CARD: &str = "namecard0";
    const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x61];
    /// `IFLA_XFRM_IF_ID` 0x6e61, `IFLA_VXLAN_ID` 0x6e61, and `IFLA_VLAN_ID` 97.
    const XFRM: &[u8] = &[8, 0, 2, 0, 0x61, 0x6e, 0, 0];
    const VXLAN: &[u8] = &[8, 0, 1, 0, 0x61, 0x6e, 0, 0];
    const VLAN: &[u8] = &[6, 0, 1, 0, 97, 0, 0, 0];
    /// The link kinds that need no other device, with their data.
    const KINDS: [(&str, Option<&[u8]>); 7] = [
        ("wireguard", None),
        ("xfrm", Some(XFRM)),
        ("vxlan", Some(VXLAN)),
        ("dummy", None),
        ("bridge", None),
        ("bond", None),
        ("veth", None),
    ];

    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    fn outcome(r: Result<(), &'static str>) -> TestResult {
        crate::release_network_namespace(NET);
        iface::unregister(CARD);
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    /// `newlink` of `kind` for a device `name` of the namespace [`NET`].
    fn newlink(kind: &str, name: &str, data: Option<&[u8]>) -> Result<(), i32> {
        newlink_in(NET, kind, name, data)
    }

    fn newlink_in(net_ns_id: u64, kind: &str, name: &str, data: Option<&[u8]>) -> Result<(), i32> {
        let ops = rtnl_link_ops_get(kind).ok_or(95)?;
        let req = LinkReq {
            ifname: Some(name),
            net_ns_id,
            ..LinkReq::default()
        };
        (ops.newlink)(&req, data).map(drop)
    }

    fn remove_dummy(key: &str) {
        if let Some(dellink) = rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink) {
            let _ = dellink(key);
        }
    }

    /// The same from the initial namespace, over the device `link`.
    fn newlink_from_initial(
        kind: &str,
        name: &str,
        link: Option<u32>,
        data: Option<&[u8]>,
    ) -> Result<(), i32> {
        let ops = rtnl_link_ops_get(kind).ok_or(95)?;
        let req = LinkReq {
            ifname: Some(name),
            link,
            target_ns: Some(NET),
            ..LinkReq::default()
        };
        (ops.newlink)(&req, data).map(drop)
    }

    /// `register_netdevice`: a new device never takes the place of one of its
    /// namespace that has its name.
    fn smoke_new_device_leaves_the_one_of_its_name() -> TestResult {
        crate::create_network_namespace(NET);
        iface::register(CARD, MAC, discard);
        outcome((|| {
            let card = iface::lookup_in(0, CARD).ok_or("no card")?;
            for (kind, data) in KINDS {
                if newlink_in(0, kind, CARD, data) != Err(EEXIST) {
                    return Err("a name that a device has not -EEXIST");
                }
                let same = iface::lookup_in(0, CARD)
                    .is_some_and(|now| now.ifindex == card.ifindex && now.mac == MAC);
                if !same {
                    return Err("a refused request changed the device of that name");
                }
            }
            let reserved = iface::reserve_name("nameheld%d");
            let held = iface::try_register(reserved, MAC, discard, 0);
            // The reservation ends with the registration it was made for.
            iface::register(reserved, MAC, discard);
            iface::unregister(reserved);
            if held != Err(EEXIST) {
                return Err("a name that is reserved for a driver not -EEXIST");
            }
            // A driver's own registration takes over its earlier one.
            iface::register(CARD, MAC, discard);
            if iface::lookup_in(0, CARD).map(|now| now.ifindex) != Some(card.ifindex) {
                return Err("a driver that registers again lost its device");
            }
            // It takes over nothing that user space made.
            newlink("dummy", "namedriver0", None).map_err(|_| "dummy refused")?;
            let made = iface::lookup_in(NET, "namedriver0").ok_or("no dummy")?;
            let given = iface::register("namedriver0", MAC, discard);
            let apart = given != "namedriver0"
                && iface::lookup_in(0, &given).is_some()
                && iface::lookup_in(NET, "namedriver0").map(|now| now.ifindex)
                    == Some(made.ifindex);
            iface::unregister(&given);
            if !apart {
                return Err("a driver's device took the place of one that user space made");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/iface", smoke_new_device_leaves_the_one_of_its_name);

    /// `__dev_get_by_name(net, name)`: every namespace may have a device of the
    /// name, each is found in its own, and one that is there keeps what it has.
    fn smoke_each_namespace_has_its_own_names() -> TestResult {
        crate::create_network_namespace(NET);
        iface::register(CARD, MAC, discard);
        outcome((|| {
            let card = dev_get_by_name(0, CARD).ok_or("no card")?;
            if key_by_name(NET, CARD).is_some() {
                return Err("a device was found by its name in another namespace");
            }
            for (kind, data) in KINDS {
                newlink(kind, CARD, data).map_err(|_| "a name free in the namespace refused")?;
                let made = dev_get_by_name(NET, CARD).ok_or("the new device is not found")?;
                let now = dev_get_by_name(0, CARD).ok_or("the card is gone")?;
                if made.name == card.name
                    || made.uid == card.uid
                    || *made.ifname != *CARD
                    || made.stats.name != CARD
                    || now.name != card.name
                    || now.uid != card.uid
                {
                    return Err("two devices of one name are not told apart");
                }
                if *ifname_of(&made.name) != *CARD || !dev_valid_name(&made.ifname) {
                    return Err("the kernel's own name of a device is its visible one");
                }
                if newlink(kind, CARD, data) != Err(EEXIST) {
                    return Err("a name that a device of the namespace has not -EEXIST");
                }
                let dellink = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink);
                dellink.ok_or("dellink")?(&made.name).map_err(|_| "dellink failed")?;
                if dev_get_by_name(NET, CARD).is_some() || dev_get_by_name(0, CARD).is_none() {
                    return Err("deleting a device touched the other one of its name");
                }
            }
            // A template counts the names of its own namespace.
            newlink("dummy", "namecnt%d", None).map_err(|_| "template refused")?;
            newlink_in(0, "dummy", "namecnt%d", None).map_err(|_| "template refused")?;
            let both = dev_get_by_name(NET, "namecnt0").zip(dev_get_by_name(0, "namecnt0"));
            if let Some((_, mine)) = &both {
                remove_dummy(&mine.name);
            }
            let (theirs, mine) = both.ok_or("a template counted another namespace's names")?;
            if theirs.name == mine.name {
                return Err("two devices of one key");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/iface", smoke_each_namespace_has_its_own_names);

    /// `__dev_change_net_namespace`: a device keeps its name when it moves; where
    /// that is taken it needs another one, and without one it stays as it is.
    fn smoke_moved_device_finds_a_name() -> TestResult {
        crate::create_network_namespace(NET);
        let result = (|| -> Result<(), &'static str> {
            iface::register(CARD, MAC, discard);
            newlink("dummy", CARD, None).map_err(|_| "dummy refused")?;
            let card = dev_get_by_name(0, CARD).ok_or("no card")?;
            let there = dev_get_by_name(NET, CARD).ok_or("no dummy")?;
            let move_to = iface::dev_change_net_namespace_as;
            if move_to(CARD, NET, None, None) != Err(EEXIST)
                || move_to(CARD, NET, Some(CARD), None) != Err(EEXIST)
                || move_to(CARD, NET, Some("a/b"), None) != Err(EINVAL)
            {
                return Err("a move to a taken name was not refused");
            }
            let now = dev_get_by_name(0, CARD);
            if now.map(|dev| (dev.uid, dev.ifindex)) != Some((card.uid, card.ifindex)) {
                return Err("a refused move changed the device");
            }
            move_to(CARD, NET, Some("namemv%d"), None)
                .map_err(|_| "a move with a template refused")?;
            let moved = dev_get_by_name(NET, "namemv0").ok_or("the template gave no name")?;
            if moved.name != CARD || moved.uid != card.uid || moved.link_up {
                return Err("the moved device is another one");
            }
            if dev_get_by_name(0, CARD).is_some()
                || dev_get_by_name(NET, CARD).map(|dev| dev.uid) != Some(there.uid)
            {
                return Err("the move touched a device of the name");
            }
            // The name is free here, so the template is not used.
            move_to(CARD, 0, Some("nameback%d"), None).map_err(|_| "the move back failed")?;
            let back = dev_get_by_name(0, "namemv0").map(|dev| dev.uid);
            if back != Some(card.uid) {
                return Err("a device with a free name lost it");
            }
            Ok(())
        })();
        outcome(result)
    }
    kernel_test_in!("net/iface", smoke_moved_device_finds_a_name);

    /// `default_device_exit_net`: a device that comes back to the initial
    /// namespace keeps its name, or is `dev<ifindex>` if that is taken, or the
    /// first free `dev%d`.
    fn smoke_device_comes_home_from_an_ended_namespace() -> TestResult {
        const HELD: [&str; 3] = ["namehome0", "namehome1", "namehome2"];
        crate::create_network_namespace(NET);
        let mut mine: Vec<String> = Vec::new();
        let mut run = || -> Result<(), &'static str> {
            for name in HELD {
                iface::register(name, MAC, discard);
                iface::dev_change_net_namespace(name, NET).map_err(|_| "move refused")?;
            }
            let index = |name| iface::ifindex_of(name).ok_or("no index");
            let second = alloc::format!("dev{}", index(HELD[1])?);
            let third = alloc::format!("dev{}", index(HELD[2])?);
            for name in [HELD[1], HELD[2], third.as_str()] {
                newlink_in(0, "dummy", name, None).map_err(|_| "dummy refused")?;
                mine.extend(key_by_name(0, name));
            }
            crate::release_network_namespace(NET);
            if *ifname_of(HELD[0]) != *HELD[0]
                || *ifname_of(HELD[1]) != *second
                || !ifname_of(HELD[2]).starts_with("dev")
                || *ifname_of(HELD[2]) == *third
            {
                return Err("a device came home with a wrong name");
            }
            for name in HELD {
                let dev = iface::lookup_in(0, name).ok_or("a device did not come home")?;
                let found = dev_get_by_name(0, &dev.ifname).map(|dev| dev.ifindex);
                if found != Some(dev.ifindex) {
                    return Err("two devices of the initial namespace have one name");
                }
            }
            Ok(())
        };
        let result = run();
        for name in mine {
            remove_dummy(&name);
        }
        for name in HELD {
            iface::unregister(name);
        }
        outcome(result)
    }
    kernel_test_in!("net/iface", smoke_device_comes_home_from_an_ended_namespace);

    /// A device that its driver took back for a rebind comes home with the end of
    /// its namespace, as one that is registered does.
    fn smoke_retired_device_comes_home_too() -> TestResult {
        const AWAY: &str = "nameaway0";
        crate::create_network_namespace(NET);
        iface::register(AWAY, MAC, discard);
        let result = (|| -> Result<(), &'static str> {
            let ifindex = iface::ifindex_of(AWAY).ok_or("no device")?;
            iface::dev_change_net_namespace(AWAY, NET).map_err(|_| "move refused")?;
            if !iface::retire_for_rebind(AWAY) {
                return Err("the device was not taken back");
            }
            crate::release_network_namespace(NET);
            if iface::register(AWAY, MAC, discard) != AWAY {
                return Err("the driver got another device");
            }
            let dev = iface::lookup(AWAY).ok_or("the device is gone")?;
            if dev.ifindex != ifindex || dev.net_ns_id != 0 || *dev.ifname != *AWAY {
                return Err("the device is not in the initial namespace");
            }
            Ok(())
        })();
        iface::unregister(AWAY);
        outcome(result)
    }
    kernel_test_in!("net/iface", smoke_retired_device_comes_home_too);

    /// `cfg80211_register_netdevice`: the name of a device that a driver makes for
    /// user space is nobody else's from the request on, and the device is one of
    /// user space's.
    fn smoke_kept_name_is_the_requested_devices() -> TestResult {
        const NAME: &str = "namekept0";
        fn refuse(_: u64, _: &[u8], _: crate::TxMeta) -> Result<(), ()> {
            Err(())
        }
        crate::create_network_namespace(NET);
        let result = (|| -> Result<(), &'static str> {
            let kept = iface::keep_name("namekept%d").map_err(|_| "a free name refused")?;
            if kept.as_str() != NAME {
                return Err("the template did not take the first number");
            }
            if iface::keep_name(NAME).err() != Some(EEXIST)
                || newlink_in(0, "dummy", NAME, None) != Err(EEXIST)
            {
                return Err("a kept name given to another device");
            }
            let given = iface::register(NAME, MAC, discard);
            iface::unregister(&given);
            if given == NAME {
                return Err("a driver's own device took a kept name");
            }
            if iface::register_requested(NAME, MAC, 1, refuse).as_deref() != Ok(NAME) {
                return Err("the device did not get the name kept for it");
            }
            kept.registered();
            let given = iface::register(NAME, MAC, discard);
            if given == NAME {
                return Err("a driver's own device took the place of a requested one");
            }
            iface::unregister(&given);
            iface::unregister(NAME);
            // A request that failed leaves the name free.
            drop(iface::keep_name(NAME).map_err(|_| "a released name refused")?);
            newlink("dummy", NAME, None).map_err(|_| "a dropped name is not free")
        })();
        iface::unregister(NAME);
        outcome(result)
    }
    kernel_test_in!("net/iface", smoke_kept_name_is_the_requested_devices);

    /// `__dev_alloc_name`: a template whose next name does not fit in `IFNAMSIZ`
    /// is `ENFILE`.
    fn smoke_name_templates_end_with_ifnamsiz() -> TestResult {
        let kept: Vec<_> = (0..100)
            .map(|n| iface::keep_name(&alloc::format!("name-is-full-{n}")))
            .collect();
        let next = iface::try_register("name-is-full-%d", MAC, discard, 0);
        if let Ok(name) = &next {
            iface::unregister(name);
        }
        if kept.iter().any(Result::is_err) || next != Err(ENFILE) {
            return TestResult::Fail("a name past IFNAMSIZ was not refused with ENFILE");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_name_templates_end_with_ifnamsiz);

    /// `dev_valid_name`, `__dev_alloc_name` and `sysctl_dev_name_is_allowed` for
    /// every link kind.
    fn smoke_names_that_no_device_has() -> TestResult {
        crate::create_network_namespace(NET);
        outcome((|| {
            let bad = [
                "",
                ".",
                "..",
                "a/b",
                "a:b",
                "a b",
                "a\nb",
                "a\x0bb",
                "a\0b",
                "sixteen-bytes-xx",
                "all",
                "default",
                "a%db%d",
                "a%s",
                "a%",
            ];
            for (kind, data) in KINDS {
                for name in bad {
                    if newlink(kind, name, data) != Err(EINVAL) {
                        return Err("a name that no device may have not -EINVAL");
                    }
                }
                let made = newlink(kind, "fifteen-bytes-%", data);
                if made != Err(EINVAL) {
                    return Err("a lone % not -EINVAL");
                }
                if newlink(kind, "fifteen-bytes-x", data) != Ok(()) {
                    return Err("a name of 15 bytes refused");
                }
                let ops = rtnl_link_ops_get(kind).ok_or("kind")?;
                let dellink = ops.dellink.ok_or("dellink")?;
                dellink("fifteen-bytes-x").map_err(|_| "dellink failed")?;
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/iface", smoke_names_that_no_device_has);

    /// `dev_net_set` before `register_netdevice`: a new device is one of the
    /// namespace that it is made for when `NETDEV_REGISTER` tells of it, and it
    /// was never one of another.
    fn smoke_new_device_registers_in_its_namespace() -> TestResult {
        use crate::netdev_notifier as nn;
        use core::sync::atomic::{AtomicU32, Ordering};
        const DEV: &str = "namens0";
        static HERE: AtomicU32 = AtomicU32::new(0);
        static ELSEWHERE: AtomicU32 = AtomicU32::new(0);
        fn count(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
            if info.dev.name == DEV {
                let here = event == nn::NETDEV_REGISTER && info.dev.net_ns_id == NET;
                let other = info.dev.net_ns_id != NET || event == nn::NETDEV_UNREGISTER;
                HERE.fetch_add(u32::from(here), Ordering::Relaxed);
                ELSEWHERE.fetch_add(u32::from(other), Ordering::Relaxed);
            }
            nn::NOTIFY_DONE
        }
        static COUNT: nn::NotifierBlock = nn::NotifierBlock {
            notifier_call: count,
            priority: 0,
        };
        crate::create_network_namespace(NET);
        let registered = nn::register_netdevice_notifier(&COUNT);
        iface::register(CARD, MAC, discard);
        let result = (|| -> Result<(), &'static str> {
            registered.map_err(|_| "no notifier")?;
            for (kind, data) in KINDS {
                HERE.store(0, Ordering::Relaxed);
                ELSEWHERE.store(0, Ordering::Relaxed);
                newlink(kind, DEV, data).map_err(|_| "newlink failed")?;
                if HERE.load(Ordering::Relaxed) != 1 || ELSEWHERE.load(Ordering::Relaxed) != 0 {
                    return Err("a new device was not registered in its namespace alone");
                }
                let dellink = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink);
                dellink.ok_or("dellink")?(DEV).map_err(|_| "dellink failed")?;
            }
            // Asked for from the initial namespace, over a device of that one.
            let link = iface::ifindex_of(CARD);
            for (kind, data) in [("vlan", Some(VLAN)), ("macsec", None), ("macvlan", None)] {
                HERE.store(0, Ordering::Relaxed);
                ELSEWHERE.store(0, Ordering::Relaxed);
                newlink_from_initial(kind, DEV, link, data).map_err(|_| "newlink failed")?;
                if HERE.load(Ordering::Relaxed) != 1 || ELSEWHERE.load(Ordering::Relaxed) != 0 {
                    return Err("a device over another was not registered in its namespace alone");
                }
                let dellink = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink);
                dellink.ok_or("dellink")?(DEV).map_err(|_| "dellink failed")?;
            }
            // `xfrmi_newlink`: the interface is one of the namespace it is made in.
            newlink_from_initial("xfrm", DEV, None, Some(XFRM)).map_err(|_| "xfrm failed")?;
            if newlink("xfrm", "namens1", Some(XFRM)) != Err(EEXIST) {
                return Err("an xfrm interface belongs to the namespace of the request");
            }
            Ok(())
        })();
        let _ = nn::unregister_netdevice_notifier(&COUNT);
        outcome(result)
    }
    kernel_test_in!("net/iface", smoke_new_device_registers_in_its_namespace);

    /// A namespace other than the initial one has [`MAX_DEVICES`] devices at most,
    /// and those of others do not count.
    fn smoke_namespace_has_room_for_so_many_devices() -> TestResult {
        let full = || core::iter::repeat_n(NET, MAX_DEVICES);
        if room_beside(full(), NET) != Err(ENOMEM) {
            return TestResult::Fail("one device more than the limit");
        }
        if room_beside(full().skip(1), NET).is_err()
            || room_beside(full(), NET + 1).is_err()
            || room_beside(core::iter::repeat_n(0, MAX_DEVICES), 0).is_err()
        {
            return TestResult::Fail("a device within the limit refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_namespace_has_room_for_so_many_devices);

    /// `ifla_policy` for `IFLA_IFNAME`.
    fn smoke_ifname_attribute() -> TestResult {
        let ok: [(&[u8], &str); 5] = [
            (b"eth0\0", "eth0"),
            (b"eth0", "eth0"),
            (b"\0", ""),
            (b"eth0\0x\0", "eth0"),
            (b"fifteen-bytes-x\0", "fifteen-bytes-x"),
        ];
        if ok.iter().any(|(raw, name)| ifname_attr(raw) != Ok(*name)) {
            return TestResult::Fail("IFLA_IFNAME read wrong");
        }
        if ifname_attr(b"") != Err(ERANGE)
            || ifname_attr(b"sixteen-bytes-xx") != Err(ERANGE)
            || ifname_attr(b"sixteen-bytes-xx\0") != Err(ERANGE)
        {
            return TestResult::Fail("IFLA_IFNAME of a wrong length not -ERANGE");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_ifname_attribute);
}
