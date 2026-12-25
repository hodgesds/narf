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

use super::{
    boot_names, snapshot, Claim, NetIfaceEntry, NetIfaceSnapshot, Reserved, IFACES,
    LOOPBACK_IFINDEX, NAMESPACE_LOOPBACKS, RESERVED, RETIRED,
};

const ENOMEM: i32 = 12;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENFILE: i32 = 23;
const ERANGE: i32 = 34;

/// The size of a device name with its NUL.
pub const IFNAMSIZ: usize = 16;

/// The most devices that a network namespace other than the initial one has.
/// Linux has no number: it charges a device to the memory cgroup of the task that
/// makes it (`alloc_netdev_mqs`), which NARF does for user memory only. All
/// devices are in one list here, which is why this is not more.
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
    /// `netdev_name_in_use`: a device has the name, or it is kept for one.
    fn in_use(&self, name: &str) -> bool {
        let has = |entry: &NetIfaceEntry| *entry.ifname == *name;
        self.entries.iter().any(has)
            || RETIRED.lock().iter().any(has)
            || self.reserved.iter().any(|held| held.name == name)
            || self.drivers.iter().any(|entry| {
                entry.name == name && !self.entries.iter().any(|known| known.name == entry.name)
            })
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
/// name that fits in `IFNAMSIZ` (`ENFILE`) and that no device has (`EEXIST`). A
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
                    .in_use(want) =>
                    {
                        Err(refuse(EEXIST))
                    }
                    None => Ok(settled(want, want)),
                };
            }
            let ifname = alloc_name(want, Some(mac), |name| held.in_use(name));
            if ifname.len() >= IFNAMSIZ {
                return Err((ifname, ENFILE));
            }
            if held.in_use(&ifname) {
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
            let ifname = alloc_name(want, Some(mac), |name| held.in_use(name));
            if held.in_use(&ifname) {
                let ifname = alloc_name("eth%d", Some(mac), |name| held.in_use(name));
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
    let name = alloc_name(pattern, mac, |name| held.in_use(name));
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
pub(crate) fn meta_of(net_ns_id: u64, key: &str) -> (u32, u128) {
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
                .retain(|held| !held.requested || held.key != self.0);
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
    let name = alloc_name(want, None, |name| held.in_use(name));
    if name.len() >= IFNAMSIZ {
        return Err(ENFILE);
    }
    if held.in_use(&name) {
        return Err(EEXIST);
    }
    let key = held.new_key(&name);
    reserved.push(Reserved {
        key: key.clone(),
        name,
        requested: true,
    });
    Ok(KeptName(key))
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
        let ops = rtnl_link_ops_get(kind).ok_or(95)?;
        let req = LinkReq {
            ifname: Some(name),
            net_ns_id: NET,
            ..LinkReq::default()
        };
        (ops.newlink)(&req, data).map(drop)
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

    /// `register_netdevice`: a new device never takes the place of one that has
    /// its name, whatever namespace that one is in.
    fn smoke_new_device_leaves_the_one_of_its_name() -> TestResult {
        crate::create_network_namespace(NET);
        iface::register(CARD, MAC, discard);
        outcome((|| {
            let card = iface::lookup_in(0, CARD).ok_or("no card")?;
            for (kind, data) in KINDS {
                if newlink(kind, CARD, data) != Err(EEXIST) {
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
                || newlink("dummy", NAME, None) != Err(EEXIST)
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
