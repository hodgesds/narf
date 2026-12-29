// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Whose the entries of sysfs are.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin;

use crate::sysfs::{
    self, get_root, install_bridge_port_attrs, install_net_snapshot_hook, sync_net_iface,
    BridgePortHooks, Kobject, NetIfaceInfo, SysFs,
};
use crate::{net_owner, FileOps, FsError, FsInstance, NsOwner};

type Outcome = Result<(), &'static str>;

fn report(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// A network namespace that no test beside these has.
const NET_NS: u64 = 0x5f5_0001;
const ROOT: (u32, u32) = (701_000, 702_000);

/// A user namespace whose root is the host's until `uid` and `gid` are mapped.
#[derive(Debug, Default)]
struct UserNs {
    uid: AtomicU32,
    gid: AtomicU32,
}

impl UserNs {
    fn map(&self, (uid, gid): (u32, u32)) {
        self.uid.store(uid, Ordering::Relaxed);
        self.gid.store(gid, Ordering::Relaxed);
    }
}

impl NsOwner for UserNs {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn root_ids(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Relaxed),
            self.gid.load(Ordering::Relaxed),
        )
    }
}

/// The host's user and group id of `path` in the sysfs of `net_ns`.
fn owner(net_ns: u64, path: &str) -> Option<(u32, u32)> {
    let (dir, name) = path.rsplit_once('/')?;
    let mut parent = SysFs::of_net_ns(net_ns).root();
    for component in dir.split('/') {
        parent = parent.lookup_dir(component)?;
    }
    let as_file = parent.lookup(name)?.owners();
    // A directory says the same of itself as its parent does.
    let as_dir = parent.lookup_dir(name).map(|dir| dir.dir_owners());
    as_dir
        .is_none_or(|as_dir| as_dir == as_file)
        .then_some(as_file)
}

fn dev(key: &str, net_ns: u64, name: &str) -> NetIfaceInfo {
    NetIfaceInfo {
        key: key.to_string(),
        net_ns,
        name: name.to_string(),
        ..NetIfaceInfo::default()
    }
}

/// Run `body` with an empty sysfs and [`NET_NS`], which belongs to the given user
/// namespace.
fn with_net_ns(body: impl FnOnce(&UserNs) -> Outcome) -> TestResult {
    sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    install_net_snapshot_hook(Vec::new);
    let user_ns = Arc::new(UserNs::default());
    net_owner::register(NET_NS, Some(user_ns.clone()));
    let outcome = body(&user_ns);
    net_owner::unregister(NET_NS);
    install_net_snapshot_hook(Vec::new);
    sysfs::__reset_for_test();
    crate::uevent::__reset_for_test();
    report(outcome)
}

fn devices_belong_to_root_of_the_namespace(user_ns: &UserNs) -> Outcome {
    fn before() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("own0", NET_NS, "own0"), dev("own2", 0, "own2")]
    }
    fn after() -> Vec<NetIfaceInfo> {
        alloc::vec![
            dev("own0", NET_NS, "own0"),
            dev("own1", NET_NS, "own1"),
            dev("own2", 0, "own2"),
        ]
    }
    fn renamed_and_moved() -> Vec<NetIfaceInfo> {
        alloc::vec![
            dev("own0", NET_NS, "old0"),
            dev("own1", 0, "own1"),
            dev("own2", NET_NS, "own2"),
        ]
    }
    let publish = |devices: fn() -> Vec<NetIfaceInfo>| {
        install_net_snapshot_hook(devices);
        for key in ["own0", "own1", "own2"] {
            sync_net_iface(key, false);
        }
    };
    publish(before);
    user_ns.map(ROOT);
    publish(after);
    // `net_ns_get_ownership` counts when an entry is made.
    for (net_ns, name, whose) in [
        (NET_NS, "own0", (0, 0)),
        (NET_NS, "own1", ROOT),
        (0, "own2", (0, 0)),
    ] {
        for path in ["", "/mtu", "/uevent", "/statistics", "/statistics/rx_bytes"] {
            let path = alloc::format!("devices/virtual/net/{name}{path}");
            if owner(net_ns, &path) != Some(whose) {
                return Err("a file of a network device does not belong to its namespace's root");
            }
        }
        if owner(net_ns, &alloc::format!("class/net/{name}")) != Some(whose) {
            return Err("the link of a device does not belong to whom the device does");
        }
        let class = alloc::format!("devices/virtual/net/{name}/subsystem");
        if owner(net_ns, &class) != Some((0, 0)) {
            return Err("a link to the class does not belong to the host's root");
        }
    }
    for path in ["class/net", "devices/virtual/net", "devices/virtual"] {
        if owner(NET_NS, path) != Some((0, 0)) {
            return Err("a directory of no device does not belong to the host's root");
        }
    }
    // `device_rename` changes nobody's files, `netdev_change_owner` does.
    publish(renamed_and_moved);
    for (net_ns, name, whose) in [
        (NET_NS, "old0", (0, 0)),
        (0, "own1", (0, 0)),
        (NET_NS, "own2", ROOT),
    ] {
        let link = alloc::format!("class/net/{name}");
        let file = alloc::format!("devices/virtual/net/{name}/statistics/tx_bytes");
        if owner(net_ns, &link) != Some(whose) || owner(net_ns, &file) != Some(whose) {
            return Err("a renamed or moved device belongs to the wrong root");
        }
    }
    Ok(())
}

/// `netdev_change_owner`, `net_ns_get_ownership`: whose the files of a network
/// device are, through a new name and a new namespace.
fn smoke_sysfs_net_device_owner() -> TestResult {
    with_net_ns(devices_belong_to_root_of_the_namespace)
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_net_device_owner);

fn bridge_port_owners(user_ns: &UserNs) -> Outcome {
    fn devices() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("ownbr", NET_NS, "ownbr"), dev("ownp", NET_NS, "ownp")]
    }
    user_ns.map(ROOT);
    install_net_snapshot_hook(devices);
    for key in ["ownbr", "ownp"] {
        sync_net_iface(key, false);
    }
    let net = "devices/virtual/net";
    for (path, whose) in [
        ("ownp/brport", ROOT),
        ("ownp/brport/priority", ROOT),
        ("ownp/brport/bridge", ROOT),
        ("ownbr/bridge", ROOT),
        ("ownbr/bridge/root_id", ROOT),
        ("ownbr/brforward", ROOT),
        // `kobject_create_and_add("brif", ...)`.
        ("ownbr/brif", (0, 0)),
        ("ownbr/brif/ownp", ROOT),
    ] {
        if owner(NET_NS, &alloc::format!("{net}/{path}")) != Some(whose) {
            return Err("a file of a bridge or its port belongs to the wrong root");
        }
    }
    Ok(())
}

/// `brport_ktype` tells whose `brport` is, and `brif` has no ktype that does.
fn smoke_sysfs_bridge_port_owner() -> TestResult {
    let installed = install_bridge_port_attrs(Some(BridgePortHooks {
        is_bridge: |key| key == "ownbr",
        bridge_of: |key| (key == "ownp").then(|| String::from("ownbr")),
        attrs: &[("priority", 0o644)],
        show: |_, _| Some(String::from("32\n")),
        store: |_, _, _| Ok(()),
        bridge_attrs: &[("root_id", 0o444)],
        bridge_show: |_, _| Some(String::from("8000.020000000001\n")),
        bridge_store: |_, _, _| Ok(()),
        bridge_forward: |_, _, _| Ok(0),
    }));
    let result = with_net_ns(bridge_port_owners);
    let _ = install_bridge_port_attrs(installed);
    result
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_bridge_port_owner);

fn chown_and_chmod_stay(_user_ns: &UserNs) -> Outcome {
    fn device() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("own3", 0, "own3")]
    }
    fn renamed() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("own3", 0, "new3")]
    }
    fn moved() -> Vec<NetIfaceInfo> {
        alloc::vec![dev("own3", NET_NS, "new3")]
    }
    let file_in = |net_ns, device: &str, name: &str| -> Result<TcbArc<dyn FileOps>, &'static str> {
        let mut dir = SysFs::of_net_ns(net_ns).root();
        for component in ["devices", "virtual", "net", device] {
            dir = dir.lookup_dir(component).ok_or("no device")?;
        }
        dir.lookup(name).ok_or("no file")
    };
    let file = |device: &str, name: &str| file_in(0, device, name);
    let is = |file: &TcbArc<dyn FileOps>, owners: (u32, u32), perms: u16| {
        file.owners() == owners && file.stat().mode.perms == perms
    };
    install_net_snapshot_hook(device);
    sync_net_iface("own3", false);
    let statistics = file("own3", "statistics")?;
    if !is(&statistics, (0, 0), 0o755) {
        return Err("a new directory is not the root's with mode 0755");
    }
    let uevent = file("own3", "uevent")?;
    for changed in [&uevent, &statistics] {
        if block_on_spin(changed.set_owners(1000, 1001)).is_err()
            || block_on_spin(changed.set_perms(0o600)).is_err()
        {
            return Err("chown or chmod of an entry failed");
        }
    }
    install_net_snapshot_hook(renamed);
    sync_net_iface("own3", false);
    // Another lookup finds what was set, under the new name too.
    if !is(&file("new3", "uevent")?, (1000, 1001), 0o600)
        || !is(&file("new3", "statistics")?, (1000, 1001), 0o600)
        || !is(&file("new3", "ifindex")?, (0, 0), 0o444)
    {
        return Err("what chown and chmod set did not stay with the entry");
    }
    // Root of that namespace is the host's as well: `netdev_change_owner` has
    // nothing to change.
    install_net_snapshot_hook(moved);
    sync_net_iface("own3", false);
    if !is(&file_in(NET_NS, "new3", "uevent")?, (1000, 1001), 0o600) {
        return Err("a file changed hands between namespaces with the same root");
    }
    Ok(())
}

/// `kernfs_iop_setattr`: an entry keeps the owner and the mode it was given.
fn smoke_sysfs_chown_and_chmod() -> TestResult {
    with_net_ns(chown_and_chmod_stay)
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_chown_and_chmod);

/// KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK: a file opens for what its mode allows
/// somebody and it has a function for, whoever opens it.
fn smoke_sysfs_open_for_what_the_mode_allows() -> TestResult {
    use super::may_open;
    const O_RDONLY: u32 = 0;
    const O_WRONLY: u32 = 1;
    const O_RDWR: u32 = 2;
    for (perms, stores, flags, opens) in [
        (0o444, false, O_RDONLY, true),
        (0o444, true, O_WRONLY, false),
        (0o644, false, O_WRONLY, false),
        (0o644, true, O_RDWR, true),
        (0o200, true, O_WRONLY, true),
        (0o200, true, O_RDONLY, false),
        (0o200, true, O_RDWR, false),
        // Opened for neither (`OPEN_FMODE`).
        (0, false, 3, true),
    ] {
        let expected = if opens {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        };
        if may_open(perms, stores, flags) != expected {
            return TestResult::Fail("an attribute opens for what it does not do");
        }
    }
    // What no network device is in belongs to the host's root.
    let kobj = Kobject::new_child(get_root(), "narf-open-smoke");
    let owner = kobj.owner_of(super::SELF);
    get_root().remove_child("narf-open-smoke");
    if owner != (0, 0) {
        return TestResult::Fail("a new directory does not belong to the host's root");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_open_for_what_the_mode_allows
);
