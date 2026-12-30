// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mount propagation across namespaces ([`crate::propagation`]).
//!
//! Every fixture is a mount namespace built here with its own root, so
//! nothing reaches the initial namespace's table. Expectations are those of
//! `Documentation/filesystems/sharedsubtree.rst` and `fs/pnode.c`.

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::propagation::{CloneFor, MountPropagation, PropagationInfo};
use crate::{
    bootstrap_mount_authority, mnt_flags, DirOps, FsError, FsInstance, MemFs, MntPropagation,
    MountNamespace, NsOwner,
};
use narf_lib::tcb_arena::TcbArc;

type Outcome = Result<(), &'static str>;

fn report(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Mount a fresh in-memory filesystem at `path`, on top.
fn mount(ns: &MountNamespace, path: &str, name: &'static str) -> Outcome {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new(name));
    ns.mount_arc_on_top(&bootstrap_mount_authority(), path, fs, 0, None)
        .map(|_| ())
        .map_err(|_| "mounting an in-memory filesystem failed")
}

/// A namespace holding a root and one shared mount at `/s`.
fn shared_ns() -> Result<Arc<MountNamespace>, &'static str> {
    let ns = MountNamespace::from_mounts(&[], None, None);
    mount(&ns, "/", "prop-root")?;
    mount(&ns, "/s", "prop-shared")?;
    if !ns.change_propagation_at("/s", MntPropagation::Shared, false) {
        return Err("/s was not found to make it shared");
    }
    Ok(ns)
}

fn has(ns: &MountNamespace, path: &str) -> bool {
    ns.list().iter().any(|mount| mount == path)
}

/// The name of the filesystem a walk to `path` reaches.
fn reached(ns: &MountNamespace, path: &str) -> Option<String> {
    ns.fs_arc_at(path).map(|fs| String::from(fs.name()))
}

/// What mountinfo reports of the topmost mount at `path`.
fn info(ns: &MountNamespace, path: &str) -> Result<PropagationInfo, &'static str> {
    ns.list_mountinfo()
        .into_iter()
        .rev()
        .find(|row| row.2 == path)
        .map(|row| row.9)
        .ok_or("a mount is missing from mountinfo")
}

fn slave_receives_and_does_not_send() -> Outcome {
    let host = shared_ns()?;
    let service = host.snapshot();
    let group = info(&host, "/s")?.shared;
    if group == 0 || info(&service, "/s")?.shared != group {
        return Err("a namespace's copy of a shared mount is not its peer");
    }
    service.change_propagation_at("/s", MntPropagation::Slave, false);
    let slave = info(&service, "/s")?;
    if slave.shared != 0 || slave.master != group {
        return Err("a slave mount does not name its old peers as its master");
    }
    mount(&host, "/s/from-host", "prop-from-host")?;
    if !has(&service, "/s/from-host") {
        return Err("a mount under the master did not reach the slave");
    }
    let (sent, received) = (
        info(&host, "/s/from-host")?,
        info(&service, "/s/from-host")?,
    );
    if sent.shared == 0 || received.shared != 0 || received.master != sent.shared {
        return Err("the slave's copy is not a slave of the mount it was copied from");
    }
    mount(&service, "/s/from-service", "prop-from-service")?;
    if has(&host, "/s/from-service") {
        return Err("a mount under the slave reached its master");
    }
    // The unmount follows the mount, one way.
    if service.unmount("/s/from-host").is_err() || !has(&host, "/s/from-host") {
        return Err("an unmount under the slave reached its master");
    }
    mount(&host, "/s/again", "prop-again")?;
    if host.unmount("/s/again").is_err() || has(&service, "/s/again") {
        return Err("an unmount under the master did not reach the slave");
    }
    Ok(())
}

fn smoke_propagation_slave_receives_and_does_not_send() -> TestResult {
    report(slave_receives_and_does_not_send())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_slave_receives_and_does_not_send
);

fn copies_are_peers() -> Outcome {
    let one = shared_ns()?;
    let two = one.snapshot();
    mount(&one, "/s/x", "prop-x")?;
    let group = info(&one, "/s/x")?.shared;
    if group == 0 || info(&two, "/s/x")?.shared != group {
        return Err("a propagated copy is not a peer of the mount it copies");
    }
    // So what is mounted under either of them propagates in turn.
    mount(&two, "/s/x/y", "prop-y")?;
    if !has(&one, "/s/x/y") {
        return Err("a mount under a propagated copy did not propagate");
    }
    if one.unmount("/s/x/y").is_err() || has(&two, "/s/x/y") {
        return Err("an unmount did not reach the peer");
    }
    Ok(())
}

fn smoke_propagation_copies_are_peers() -> TestResult {
    report(copies_are_peers())
}
kernel_test_in!("filesystem/propagation", smoke_propagation_copies_are_peers);

fn shared_slave_passes_on() -> Outcome {
    let host = shared_ns()?;
    let middle = host.snapshot();
    middle.change_propagation_at("/s", MntPropagation::Slave, false);
    middle.change_propagation_at("/s", MntPropagation::Shared, false);
    let peer = middle.snapshot();
    let below = middle.snapshot();
    below.change_propagation_at("/s", MntPropagation::Slave, false);
    let (top, mid) = (info(&host, "/s")?.shared, info(&middle, "/s")?);
    if mid.master != top || mid.shared == 0 || mid.shared == top {
        return Err("a slave made shared does not keep its master and get a group of its own");
    }
    mount(&host, "/s/x", "prop-x")?;
    let sent = info(&host, "/s/x")?.shared;
    let (a, b) = (info(&middle, "/s/x")?, info(&peer, "/s/x")?);
    if a.master != sent || a.shared == 0 || a != b {
        return Err("the copies in a shared slave group are not one group below the source");
    }
    let last = info(&below, "/s/x")?;
    if last.shared != 0 || last.master != a.shared {
        return Err("a slave of a slave is not given a slave of its master's copy");
    }
    mount(&peer, "/s/y", "prop-y")?;
    if !has(&middle, "/s/y") || !has(&below, "/s/y") || has(&host, "/s/y") {
        return Err("a mount in the middle group must reach its peers and slaves only");
    }
    // The middle group's last members leave: its slave belongs to the top.
    middle.change_propagation_at("/s", MntPropagation::Private, false);
    peer.change_propagation_at("/s", MntPropagation::Private, false);
    if info(&below, "/s")?.master != top {
        return Err("a group without members did not hand its slave to its master");
    }
    mount(&host, "/s/z", "prop-z")?;
    if !has(&below, "/s/z") || has(&middle, "/s/z") || has(&peer, "/s/z") {
        return Err("only the remaining slave must receive");
    }
    Ok(())
}

fn smoke_propagation_shared_slave_passes_on() -> TestResult {
    report(shared_slave_passes_on())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_shared_slave_passes_on
);

fn unbindable_is_not_bound() -> Outcome {
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    mount(&ns, "/", "prop-root")?;
    mount(&ns, "/tree", "prop-tree")?;
    mount(&ns, "/tree/kept", "prop-kept")?;
    mount(&ns, "/tree/out", "prop-out")?;
    mount(&ns, "/tree/out/below", "prop-below")?;
    ns.change_propagation_at("/tree/out", MntPropagation::Unbindable, false);
    if !info(&ns, "/tree/out")?.unbindable {
        return Err("mountinfo does not report the mount as unbindable");
    }
    if !matches!(
        ns.bind_mount_on_top(&auth, "/tree/out", "/copy"),
        Err(FsError::InvalidData)
    ) || !matches!(
        ns.bind_mount_on_top(&auth, "/tree/out/dir", "/copy"),
        Err(FsError::InvalidData)
    ) {
        return Err("an unbindable mount was bound");
    }
    let tree = ns
        .clone_mount_tree("/tree", true, CloneFor::Bind)
        .map_err(|_| "a tree with an unbindable mount below its root was refused")?;
    let mut paths = tree.iter().map(|mount| mount.path.as_str());
    if paths.next() != Some("") || paths.next() != Some("/kept") || paths.next().is_some() {
        return Err("a recursive bind must leave out the unbindable mount and what is on it");
    }
    if ns.mount_tree_on_top(&auth, "/copy", tree).is_err()
        || reached(&ns, "/copy/kept").as_deref() != Some("prop-kept")
        || reached(&ns, "/copy/out").as_deref() != Some("prop-tree")
    {
        return Err("the recursive bind did not attach the rest of the tree");
    }
    ns.change_propagation_at("/tree/out", MntPropagation::Private, false);
    if ns.bind_mount_on_top(&auth, "/tree/out", "/copy2").is_err() {
        return Err("a mount made private again could not be bound");
    }
    Ok(())
}

fn smoke_propagation_unbindable_is_not_bound() -> TestResult {
    report(unbindable_is_not_bound())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_unbindable_is_not_bound
);

/// The owner of a namespace a container made for itself.
#[derive(Debug)]
struct OtherUserNs;

impl NsOwner for OtherUserNs {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn ns_id(&self) -> u64 {
        0x5eed
    }
}

fn other_user_ns_is_a_slave() -> Outcome {
    let host = shared_ns()?;
    let container = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    let (theirs, ours) = (info(&container, "/s")?, info(&host, "/s")?);
    if theirs.shared != 0 || theirs.master != ours.shared {
        return Err("a copy in another user namespace is a peer of the host's mount");
    }
    mount(&container, "/s/x", "prop-x")?;
    if has(&host, "/s/x") {
        return Err("a mount made in another user namespace reached the host");
    }
    mount(&host, "/s/y", "prop-y")?;
    if !has(&container, "/s/y") {
        return Err("a host mount did not reach the other user namespace");
    }
    // A copy within that user namespace is an ordinary one.
    let nested = container.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    if info(&nested, "/s")?.master != ours.shared {
        return Err("a slave's copy is not a slave of the same master");
    }
    Ok(())
}

fn smoke_propagation_other_user_ns_is_a_slave() -> TestResult {
    report(other_user_ns_is_a_slave())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_other_user_ns_is_a_slave
);

fn copy_goes_beneath() -> Outcome {
    let host = shared_ns()?;
    let service = host.snapshot();
    service.change_propagation_at("/s", MntPropagation::Slave, false);
    mount(&service, "/s/dir/deep", "prop-deep")?;
    mount(&service, "/s/dir", "prop-own")?;
    mount(&service, "/s/dir/on-own", "prop-on-own")?;
    mount(&host, "/s/dir", "prop-host")?;
    // `mnt_change_mountpoint`: the slave's own mount stays on top.
    if reached(&service, "/s/dir").as_deref() != Some("prop-own")
        || reached(&service, "/s/dir/on-own").as_deref() != Some("prop-on-own")
    {
        return Err("a propagated copy covered the mount already at its mountpoint");
    }
    if service.unmount("/s/dir/on-own").is_err() || service.unmount("/s/dir").is_err() {
        return Err("the slave's own mounts could not be unmounted");
    }
    // The copy covers the mount made below its mountpoint before it.
    if reached(&service, "/s/dir/deep").as_deref() != Some("prop-host") {
        return Err("the copy is not what the slave's own mount covered");
    }
    // A cover is no obstacle to the unmount, and drops to the mountpoint.
    mount(&service, "/s/dir", "prop-cover")?;
    if host.unmount("/s/dir").is_err()
        || reached(&service, "/s/dir").as_deref() != Some("prop-cover")
    {
        return Err("the covering mount did not survive the unmount beneath it");
    }
    if service.unmount("/s/dir").is_err()
        || reached(&service, "/s/dir").as_deref() != Some("prop-shared")
        || reached(&service, "/s/dir/deep").as_deref() != Some("prop-deep")
    {
        return Err("the unmount beneath the cover did not take the copy");
    }
    Ok(())
}

fn smoke_propagation_copy_goes_beneath() -> TestResult {
    report(copy_goes_beneath())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_copy_goes_beneath
);

fn busy_copy_stays() -> Outcome {
    let host = shared_ns()?;
    let service = host.snapshot();
    service.change_propagation_at("/s", MntPropagation::Slave, false);
    mount(&host, "/s/x", "prop-x")?;
    mount(&service, "/s/x/mine", "prop-mine")?;
    if !host.propagated_unmounts("/s/x").is_empty() {
        return Err("a copy with a mount on it counts as unmounted with its source");
    }
    if host.unmount("/s/x").is_err() || !has(&service, "/s/x") || !has(&service, "/s/x/mine") {
        return Err("an unmount took a copy that has a mount on it");
    }
    // A lazy unmount takes a tree, and each of its copies.
    mount(&host, "/s/t", "prop-t")?;
    mount(&host, "/s/t/u", "prop-u")?;
    if !has(&service, "/s/t/u") {
        return Err("a mount below a propagated one did not propagate");
    }
    let copies = host.propagated_unmounts("/s/t/u");
    if copies.len() != 1 || copies[0].own || copies[0].path != "/s/t/u" {
        return Err("the copy an unmount would take is not reported");
    }
    if host.unmount_tree("/s/t").is_err() || has(&service, "/s/t") || has(&service, "/s/t/u") {
        return Err("a lazy unmount left copies behind");
    }
    // What is mounted over a copy moves down to the mount below it, which
    // then has a mount on it that stays.
    mount(&host, "/s/t", "prop-t")?;
    mount(&host, "/s/t/u", "prop-u")?;
    mount(&service, "/s/t/u", "prop-mine")?;
    let covered = service.list().len();
    if host.unmount_tree("/s/t").is_err()
        || service.list().len() != covered - 1
        || reached(&service, "/s/t").as_deref() != Some("prop-t")
        || reached(&service, "/s/t/u").as_deref() != Some("prop-mine")
    {
        return Err("a lazy unmount took the mount below one that stays");
    }
    // Something else mounted where the copy was goes with the original.
    mount(&host, "/s/y", "prop-y")?;
    if service.unmount("/s/y").is_err() {
        return Err("unmounting a copy failed");
    }
    mount(&service, "/s/y", "prop-mine")?;
    if host.unmount("/s/y").is_err() || has(&service, "/s/y") {
        return Err("an unmount did not take what replaced its copy");
    }
    Ok(())
}

fn smoke_propagation_busy_copy_stays() -> TestResult {
    report(busy_copy_stays())
}
kernel_test_in!("filesystem/propagation", smoke_propagation_busy_copy_stays);

fn bind_joins_the_group() -> Outcome {
    let ns = shared_ns()?;
    let auth = bootstrap_mount_authority();
    mount(&ns, "/s/sub", "prop-sub")?;
    // A bind of a directory of a shared mount is its peer, and receives what
    // is mounted below that directory.
    if ns.bind_mount_on_top(&auth, "/s", "/whole").is_err()
        || ns.bind_mount_on_top(&auth, "/s/sub", "/part").is_err()
    {
        return Err("binding a shared mount failed");
    }
    if info(&ns, "/whole")?.shared != info(&ns, "/s")?.shared
        || info(&ns, "/part")?.shared != info(&ns, "/s/sub")?.shared
    {
        return Err("a bind of a shared mount is not in its peer group");
    }
    mount(&ns, "/s/x", "prop-x")?;
    if !has(&ns, "/whole/x") || has(&ns, "/part/x") {
        return Err("a mount did not appear in every bind of its parent, and there alone");
    }
    mount(&ns, "/part/y", "prop-y")?;
    if !has(&ns, "/s/sub/y") {
        return Err("a mount under a bind did not reach the mount it was bound from");
    }
    // A recursive bind attaches as one tree: its own mounts are not
    // propagated back to where they came from.
    let tree = ns
        .clone_mount_tree("/s", true, CloneFor::Bind)
        .map_err(|_| "cloning a shared tree failed")?;
    let mounts = tree.len();
    let before = ns.list().len();
    if ns.mount_tree_on_top(&auth, "/again", tree).is_err()
        || ns.list().len() != before + mounts
        || !has(&ns, "/again/sub/y")
    {
        return Err("a recursive bind did not attach its tree exactly once");
    }
    Ok(())
}

fn smoke_propagation_bind_joins_the_group() -> TestResult {
    report(bind_joins_the_group())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_bind_joins_the_group
);

fn move_rules() -> Outcome {
    let host = shared_ns()?;
    let service = host.snapshot();
    mount(&host, "/s/x", "prop-x")?;
    // `do_move_mount`: not out of a shared mount.
    if !matches!(host.move_mount("/s/x", "/moved"), Err(FsError::InvalidData)) {
        return Err("a mount was moved out of a shared parent");
    }
    mount(&host, "/from", "prop-from")?;
    mount(&host, "/from/child", "prop-child")?;
    host.change_propagation_at("/from/child", MntPropagation::Unbindable, false);
    if !matches!(host.move_mount("/from", "/s/to"), Err(FsError::InvalidData)) {
        return Err("an unbindable mount was moved onto a shared one");
    }
    host.change_propagation_at("/from/child", MntPropagation::Private, false);
    if host.move_mount("/from", "/s/to").is_err() {
        return Err("a private tree could not be moved onto a shared mount");
    }
    if has(&host, "/from") || !has(&host, "/s/to/child") || !has(&service, "/s/to/child") {
        return Err("a moved tree did not arrive at its target and at the target's peers");
    }
    let moved = info(&host, "/s/to/child")?;
    if moved.shared == 0 || info(&service, "/s/to/child")?.shared != moved.shared {
        return Err("a tree moved onto a shared mount did not become shared");
    }
    Ok(())
}

fn smoke_propagation_move_rules() -> TestResult {
    report(move_rules())
}
kernel_test_in!("filesystem/propagation", smoke_propagation_move_rules);

fn recursive_change_and_group_copy() -> Outcome {
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    mount(&ns, "/", "prop-root")?;
    mount(&ns, "/a", "prop-a")?;
    mount(&ns, "/a/b", "prop-b")?;
    mount(&ns, "/c", "prop-c")?;
    ns.change_propagation_at("/a", MntPropagation::Shared, true);
    let (a, b) = (info(&ns, "/a")?, info(&ns, "/a/b")?);
    if a.shared == 0 || b.shared == 0 || a.shared == b.shared || info(&ns, "/c")?.shared != 0 {
        return Err("a recursive change must give each mount below its own group, and no other");
    }
    if ns.change_propagation_at("/a/none", MntPropagation::Shared, false) {
        return Err("a directory that is not a mountpoint was made shared");
    }
    // MOVE_MOUNT_SET_GROUP.
    ns.change_propagation_at("/a", MntPropagation::Private, false);
    if ns.bind_mount_on_top(&auth, "/a", "/d").is_err() {
        return Err("binding a private mount failed");
    }
    ns.change_propagation_at("/a", MntPropagation::Shared, false);
    if ns.share_group("/a", "/c").is_ok() {
        return Err("mounts of two filesystems were put in one group");
    }
    if ns.share_group("/a", "/d").is_err()
        || info(&ns, "/d")?.shared != info(&ns, "/a")?.shared
        || ns.share_group("/a", "/d").is_ok()
    {
        return Err("a private mount of the same filesystem must join the group once");
    }
    Ok(())
}

fn smoke_propagation_recursive_change_and_group_copy() -> TestResult {
    report(recursive_change_and_group_copy())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_recursive_change_and_group_copy
);

/// The optional fields as mountinfo spells them, `propagate_from` only where
/// the master has no mount the reader can see.
fn smoke_propagation_info_renders_like_mountinfo() -> TestResult {
    let render = |shared, master, dominating, unbindable| {
        alloc::format!(
            "{}",
            PropagationInfo {
                shared,
                master,
                dominating,
                unbindable,
            }
        )
    };
    if !render(0, 0, 0, false).is_empty()
        || render(7, 0, 0, false) != "shared:7"
        || render(7, 3, 3, false) != "shared:7 master:3"
        || render(0, 3, 1, false) != "master:3 propagate_from:1"
        || render(0, 3, 0, false) != "master:3"
        || render(0, 0, 0, true) != "unbindable"
    {
        return TestResult::Fail("the propagation fields are not mountinfo's");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_info_renders_like_mountinfo
);

/// A mount at the root of a namespace covers every path, so a copy never goes
/// there: `mount --make-rshared /; mount --bind / /b; mount -t tmpfs t /b`
/// leaves `/` as it was.
fn root_is_not_covered() -> Outcome {
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    mount(&ns, "/", "prop-root")?;
    ns.change_propagation_at("/", MntPropagation::Shared, false);
    let other = ns.snapshot();
    if ns.bind_mount_on_top(&auth, "/", "/b").is_err() {
        return Err("binding the root failed");
    }
    mount(&ns, "/b", "prop-over")?;
    if reached(&ns, "/b").as_deref() != Some("prop-over")
        || reached(&ns, "/").as_deref() != Some("prop-root")
        || reached(&ns, "/dir").as_deref() != Some("prop-root")
        || reached(&other, "/").as_deref() != Some("prop-root")
    {
        return Err("a mount on a bind of the root covered the root");
    }
    // Below the root it propagates as everywhere else.
    if ns.unmount("/b").is_err() {
        return Err("the mount on the bind could not be unmounted");
    }
    mount(&ns, "/b/x", "prop-x")?;
    if !has(&ns, "/x") || !has(&other, "/x") {
        return Err("a mount below a bind of the root did not reach the root");
    }
    Ok(())
}

fn smoke_propagation_root_is_not_covered() -> TestResult {
    report(root_is_not_covered())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_root_is_not_covered
);

/// `tree_contains_unbindable` holds for a detached tree as for a moved one.
fn detached_unbindable_tree() -> Outcome {
    let ns = shared_ns()?;
    let auth = bootstrap_mount_authority();
    mount(&ns, "/from", "prop-from")?;
    mount(&ns, "/from/child", "prop-child")?;
    let mut tree = ns
        .clone_mount_tree("/from", true, CloneFor::Detached)
        .map_err(|_| "cloning a private tree failed")?;
    if let Some(child) = tree.last_mut() {
        child.propagation.change(MntPropagation::Unbindable);
    }
    let before = ns.list().len();
    if !matches!(
        ns.mount_tree_on_top(&auth, "/s/to", tree.clone()),
        Err(FsError::InvalidData)
    ) || ns.list().len() != before
    {
        return Err("a detached tree with an unbindable mount was attached to a shared mount");
    }
    if ns.mount_tree_on_top(&auth, "/to", tree).is_err() || !has(&ns, "/to/child") {
        return Err("a detached tree with an unbindable mount belongs on a private mount");
    }
    Ok(())
}

fn smoke_propagation_detached_unbindable_tree() -> TestResult {
    report(detached_unbindable_tree())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_detached_unbindable_tree
);

/// A mount a later one hides is not at its path for anyone.
fn hidden_mount_is_not_found() -> Outcome {
    let ns = shared_ns()?;
    mount(&ns, "/a", "prop-a")?;
    mount(&ns, "/a/b", "prop-b")?;
    mount(&ns, "/a", "prop-cover")?;
    if ns.change_propagation_at("/a/b", MntPropagation::Shared, false)
        || !matches!(ns.move_mount("/a/b", "/z"), Err(FsError::NotFound))
        || ns.share_group("/s", "/a/b").is_ok()
    {
        return Err("an operation reached a mount that another one hides");
    }
    let tree = ns
        .clone_mount_tree("/a", true, CloneFor::Bind)
        .map_err(|_| "cloning the covering mount failed")?;
    if tree.len() != 1 {
        return Err("a recursive clone brought back a mount that its source hides");
    }
    Ok(())
}

fn smoke_propagation_hidden_mount_is_not_found() -> TestResult {
    report(hidden_mount_is_not_found())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_hidden_mount_is_not_found
);

/// A mount can leave as many empty groups behind as a caller likes. They must
/// neither pile up nor take a stack frame each when they are dropped.
fn long_chain_of_empty_groups() -> Outcome {
    let mut state = MountPropagation::default();
    state.change(MntPropagation::Shared);
    for _ in 0..50_000 {
        let mut next = state.clone();
        next.change(MntPropagation::Slave);
        next.change(MntPropagation::Shared);
        state = next;
    }
    if !state.is_shared() {
        return Err("a slave made shared is not shared");
    }
    drop(state);
    Ok(())
}

fn smoke_propagation_long_chain_of_empty_groups() -> TestResult {
    report(long_chain_of_empty_groups())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_long_chain_of_empty_groups
);

/// Two receivers in one table, one on the other below the mountpoint: the
/// outer copy hides the inner receiver, and the copy on that.
fn copies_on_nested_receivers() -> Outcome {
    let ns = shared_ns()?;
    let auth = bootstrap_mount_authority();
    if ns.bind_mount_on_top(&auth, "/s", "/a").is_err()
        || ns.bind_mount_on_top(&auth, "/s", "/a/x/in").is_err()
    {
        return Err("binding a shared mount failed");
    }
    let before = ns.list();
    mount(&ns, "/s/x", "prop-over")?;
    let at = |path: &str| ns.list().iter().rposition(|mount| mount == path);
    let (outer, inner) = (at("/a/x"), at("/a/x/in/x"));
    if outer.is_none() || inner.is_none() || outer < inner {
        return Err("the copy on the outer mount does not hide the one on the inner");
    }
    if reached(&ns, "/a/x/in").as_deref() != Some("prop-over") {
        return Err("a mount below the mountpoint shows through the copy");
    }
    if ns.unmount("/s/x").is_err() || ns.list() != before {
        return Err("an unmount did not take exactly the copies");
    }
    if reached(&ns, "/a/x/in").as_deref() != Some("prop-shared") {
        return Err("a hidden mount did not appear again");
    }
    Ok(())
}

fn smoke_propagation_copies_on_nested_receivers() -> TestResult {
    report(copies_on_nested_receivers())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_copies_on_nested_receivers
);

/// An unmount leaves alone what someone mounted where a copy would be, whether
/// the copy was made ([`Survey::spare_roots`]) or not.
fn unmount_takes_only_copies() -> Outcome {
    let ns = shared_ns()?;
    let auth = bootstrap_mount_authority();
    if ns.bind_mount_on_top(&auth, "/s", "/a").is_err() {
        return Err("binding a shared mount failed");
    }
    ns.change_propagation_at("/a", MntPropagation::Slave, false);
    mount(&ns, "/s", "prop-over")?;
    mount(&ns, "/a", "prop-own")?;
    if ns.unmount("/s").is_err() || reached(&ns, "/s").as_deref() != Some("prop-shared") {
        return Err("the shared mount could not be uncovered");
    }
    if reached(&ns, "/a").as_deref() != Some("prop-own") {
        return Err("an unmount took a mount that is no copy");
    }
    if ns.unmount("/a").is_err() || reached(&ns, "/a").as_deref() != Some("prop-shared") {
        return Err("a copy was left behind");
    }
    Ok(())
}

fn smoke_propagation_unmount_takes_only_copies() -> TestResult {
    report(unmount_takes_only_copies())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_unmount_takes_only_copies
);

/// `lock_mnt_tree` of what a namespace in another user namespace is made with.
fn other_user_ns_keeps_mounts_in_place() -> Outcome {
    let host = shared_ns()?;
    mount(&host, "/s/over", "prop-over")?;
    let container = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    // A copy for the same user namespace is locked as the one it is of.
    let nested = container.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    let locked = |mount: &crate::propagation::TreeMount| mount.flags & mnt_flags::LOCKED != 0;
    for ns in [&container, &nested] {
        let refused = [
            ns.unmount("/s/over"),
            ns.unmount_tree("/s"),
            ns.unmount_tree("/"),
            ns.move_mount("/s/over", "/moved"),
        ];
        if !refused
            .iter()
            .all(|refused| matches!(refused, Err(FsError::InvalidData)))
        {
            return Err("a locked mount could be taken from its place");
        }
        if !matches!(
            ns.clone_mount_tree("/s", false, CloneFor::Bind),
            Err(FsError::InvalidData)
        ) {
            return Err("a mount was cloned without the one locked on it");
        }
        let tree = ns
            .clone_mount_tree("/s", true, CloneFor::Bind)
            .map_err(|_| "a locked tree could not be cloned whole")?;
        if tree.len() != 2 || locked(&tree[0]) || !locked(&tree[1]) {
            return Err("a clone of a locked tree is not locked below its root");
        }
        mount(ns, "/own", "prop-own")?;
        if !ns.pivot_is_refused("/", "/s", "/s") || ns.pivot_is_refused("/", "/own", "/own") {
            return Err("a pivot to a locked root is not what is refused");
        }
        if ns.move_mount("/own", "/moved").is_err() || ns.unmount("/moved").is_err() {
            return Err("the namespace's own mount could not be moved and unmounted");
        }
        // Left out of a recursive clone, it would not be in its place either.
        ns.change_propagation_at("/s/over", MntPropagation::Unbindable, false);
        if !matches!(
            ns.clone_mount_tree("/s", true, CloneFor::Bind),
            Err(FsError::OperationNotPermitted)
        ) {
            return Err("an unbindable mount was left out though it is locked");
        }
    }
    // The host is free to do as before, and that takes no lock away.
    if host.unmount("/s/over").is_err() || has(&host, "/s/over") {
        return Err("the host could not unmount its own mount");
    }
    if !has(&container, "/s/over") || !has(&nested, "/s/over") {
        return Err("an unmount by the host uncovered what a lock covers");
    }
    Ok(())
}

fn smoke_propagation_other_user_ns_keeps_mounts_in_place() -> TestResult {
    report(other_user_ns_keeps_mounts_in_place())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_other_user_ns_keeps_mounts_in_place
);

/// `lock_mnt_tree` of a tree that propagates: it can be unmounted, but only as
/// a whole, by the namespace that got it and by the one it comes from.
fn propagated_tree_is_locked_below_its_root() -> Outcome {
    let host = shared_ns()?;
    let one = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    let two = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    let peer = host.snapshot();
    mount(&host, "/from", "prop-from")?;
    mount(&host, "/from/in", "prop-in")?;
    if host.move_mount("/from", "/s/to").is_err() {
        return Err("moving a tree onto a shared mount failed");
    }
    for ns in [&one, &two, &peer] {
        if !has(ns, "/s/to/in") {
            return Err("a moved tree did not propagate");
        }
    }
    if !matches!(one.unmount("/s/to/in"), Err(FsError::InvalidData)) {
        return Err("a mount of a propagated tree could be taken from its place");
    }
    if one.unmount_tree("/s/to").is_err() || has(&one, "/s/to/in") {
        return Err("a propagated tree could not be unmounted");
    }
    if peer.unmount("/s/to/in").is_err() || has(&host, "/s/to/in") {
        return Err("a tree is locked in a namespace of the same user namespace");
    }
    if !has(&two, "/s/to/in") {
        return Err("an unmount took a mount without the one it is locked to");
    }
    Ok(())
}

fn smoke_propagation_tree_is_locked_below_its_root() -> TestResult {
    report(propagated_tree_is_locked_below_its_root())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_tree_is_locked_below_its_root
);

/// An unmount of a whole tree takes its copies, locked as they are.
fn unmount_takes_a_locked_tree_whole() -> Outcome {
    let host = shared_ns()?;
    let container = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    mount(&host, "/from", "prop-from")?;
    mount(&host, "/from/in", "prop-in")?;
    if host.move_mount("/from", "/s/to").is_err() || !has(&container, "/s/to/in") {
        return Err("a moved tree did not propagate");
    }
    if host.unmount_tree("/s/to").is_err() || has(&container, "/s/to") {
        return Err("an unmount of a tree did not take its copy");
    }
    if has(&container, "/s/to/in") {
        return Err("an unmount of a tree left a mount of its copy behind");
    }
    Ok(())
}

fn smoke_propagation_unmount_takes_a_locked_tree_whole() -> TestResult {
    report(unmount_takes_a_locked_tree_whole())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_unmount_takes_a_locked_tree_whole
);

/// `path_pivot_root`: the lock of the old root holds the new one, and the old
/// one can be unmounted from where it was put.
fn pivot_hands_the_lock_over() -> Outcome {
    let host = MountNamespace::from_mounts(&[], None, None);
    mount(&host, "/", "prop-root")?;
    mount(&host, "/system", "prop-system")?;
    mount(&host, "/system/data", "prop-data")?;
    let container = host.snapshot_owned_by(Some(Arc::new(OtherUserNs)));
    mount(&container, "/system/new", "prop-new")?;
    if container
        .attach_old_root("/system", "/system/new", "/system/new/old")
        .is_err()
    {
        return Err("attaching the old root failed");
    }
    // What stays at the old paths is marked, here and in a copy of the
    // namespace; what was moved and what is made from it is not.
    let left_behind = |ns: &MountNamespace, path: &str| {
        (ns.mount_flags_exact(path)).is_some_and(|flags| flags & mnt_flags::LEFT_BEHIND != 0)
    };
    for ns in [&container, &container.snapshot()] {
        if !["/", "/system", "/system/data"]
            .iter()
            .all(|path| left_behind(ns, path))
        {
            return Err("a mount outside the new root still counts as one");
        }
        if ["/system/new", "/system/new/old", "/system/new/old/data"]
            .iter()
            .any(|path| left_behind(ns, path))
        {
            return Err("a mount in the new root does not count as one");
        }
        let clone = ns
            .clone_mount_tree("/system/data", true, CloneFor::Bind)
            .map_err(|_| "a mount outside the new root could not be cloned")?;
        if clone[0].flags & mnt_flags::LEFT_BEHIND != 0 {
            return Err("a clone does not count as a mount");
        }
    }
    if !matches!(
        container.unmount_tree("/system/new"),
        Err(FsError::InvalidData)
    ) {
        return Err("the new root does not have the lock of the old one");
    }
    if !matches!(
        container.unmount("/system/new/old/data"),
        Err(FsError::InvalidData)
    ) {
        return Err("a mount below the old root lost its lock");
    }
    if container.unmount_tree("/system/new/old").is_err() {
        return Err("the old root could not be unmounted");
    }
    Ok(())
}

fn smoke_propagation_pivot_hands_the_lock_over() -> TestResult {
    report(pivot_hands_the_lock_over())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_pivot_hands_the_lock_over
);

/// What is mounted outside the root of the first process counts as no mount,
/// also in a copy of the namespace.
fn mounts_outside_the_first_root_do_not_count() -> Outcome {
    let host = MountNamespace::from_mounts(&[], None, None);
    for path in ["/", "/proc", "/mnt2", "/mnt", "/mnt/proc"] {
        mount(&host, path, "prop-left")?;
    }
    host.store().leave_outside("/mnt/");
    for ns in [&host, &host.snapshot()] {
        for (path, outside) in [
            ("/", true),
            ("/proc", true),
            ("/mnt2", true),
            ("/mnt", false),
            ("/mnt/proc", false),
        ] {
            let flags = ns.mount_flags_exact(path).ok_or("a mount is missing")?;
            if (flags & mnt_flags::LEFT_BEHIND != 0) != outside {
                return Err("the wrong mounts count as outside the first root");
            }
        }
    }
    Ok(())
}

fn smoke_propagation_mounts_outside_the_first_root_do_not_count() -> TestResult {
    report(mounts_outside_the_first_root_do_not_count())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_mounts_outside_the_first_root_do_not_count
);

/// A filesystem that remembers whether a spinlock was held when the mount
/// table asked it something.
struct Asked {
    fs: MemFs,
    in_spinlock: AtomicBool,
}

impl Asked {
    fn note(&self) {
        if narf_lib::context::atomic_reason().is_some() {
            self.in_spinlock.store(true, Ordering::Release);
        }
    }
}

impl FsInstance for Asked {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.fs.root()
    }

    fn name(&self) -> &str {
        "prop-asked"
    }

    fn show_root(&self) -> String {
        self.note();
        String::from("/")
    }

    fn show_options(&self) -> String {
        self.note();
        String::new()
    }
}

/// `fs.mount-max` lets a namespace have 100000 mounts. What works on the table
/// allocates by their number, so it does that with no spinlock held.
fn table_is_not_behind_a_spinlock() -> Outcome {
    let host = shared_ns()?;
    let peer = host.snapshot();
    let asked = TcbArc::new(Asked {
        fs: MemFs::new("prop-asked"),
        in_spinlock: AtomicBool::new(false),
    });
    let authority = bootstrap_mount_authority();
    let check = |why: &'static str| {
        if asked.in_spinlock.swap(false, Ordering::AcqRel) {
            Err(why)
        } else {
            Ok(())
        }
    };
    host.mount_arc_on_top(&authority, "/s/a", asked.clone(), 0, None)
        .map_err(|_| "mounting the asking filesystem failed")?;
    mount(&host, "/s/a/b", "prop-below")?;
    if !has(&peer, "/s/a/b") {
        return Err("a mount did not reach the peer");
    }
    check("an attach works on the mount table with a spinlock held")?;
    if host.list_mountinfo().len() != 4 {
        return Err("mountinfo does not list each mount once");
    }
    check("mountinfo is made with a spinlock held")?;
    host.unmount_tree("/s/a")
        .map_err(|_| "the unmount of a tree failed")?;
    if has(&peer, "/s/a") || has(&peer, "/s/a/b") {
        return Err("an unmount did not reach the peer");
    }
    check("an unmount works on the mount table with a spinlock held")
}

fn smoke_propagation_table_is_not_behind_a_spinlock() -> TestResult {
    report(table_is_not_behind_a_spinlock())
}
kernel_test_in!(
    "filesystem/propagation",
    smoke_propagation_table_is_not_behind_a_spinlock
);
