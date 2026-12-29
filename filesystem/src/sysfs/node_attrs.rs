// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: fs/kernfs/inode.c (kernfs_iop_setattr),
// fs/kernfs/symlink.c (kernfs_create_link), fs/sysfs/file.c
// (sysfs_change_owner), lib/kobject.c (kobject_get_ownership),
// net/core/net-sysfs.c (netdev_change_owner).
// Linux kernel credits: see LICENSES.md.

//! Whose the entries of sysfs are, and what `chown` and `chmod` set of them.
//!
//! What is made below the directory of a network device belongs to root of the
//! user namespace that the device's network namespace belongs to, all else to the
//! host's root.

use super::{Kobject, SysNetDir};
use narf_lib::tcb_arena::TcbArc;
use crate::net_owner;
use crate::tcb_map::ArenaString;
use crate::{FsError, FsFuture};
use alloc::boxed::Box;
use alloc::sync::Arc;

/// The name under which a directory keeps its own [`NodeAttrs`].
pub(super) const SELF: &str = "";

/// `kernfs_iattrs`: what an entry has that its kobject does not say.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct NodeAttrs {
    owner: Option<(u32, u32)>,
    mode: Option<u16>,
}

/// `kobject_get_ownership` of what is made in `parent`, for the sysfs of `net_ns`
/// alone if that is given.
pub(super) fn first_owner(parent: &Kobject, net_ns: Option<u64>) -> (u32, u32) {
    let net_ns = net_ns.or_else(|| parent.device_net_ns());
    net_ns.map_or((0, 0), net_owner::root_of)
}

/// A directory below a network device whose ktype has no `get_ownership`: the
/// host's root's, with all that is in it.
pub(super) fn get_or_create_host_child(parent: &TcbArc<Kobject>, name: &str) -> TcbArc<Kobject> {
    let dir = super::get_or_create_child(parent, name);
    *dir.owner.lock() = (0, 0);
    dir
}

/// `kernfs_fop_open` of a hierarchy with KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK, with
/// the `flags` of open(2): nobody opens an attribute for what no bit of its mode
/// `perms` allows, or for writing if it does not store.
pub(super) fn may_open(perms: u16, stores: bool, flags: u32) -> Result<(), FsError> {
    // `OPEN_FMODE`: FMODE_READ is 1 and FMODE_WRITE 2.
    let mode = flags.wrapping_add(1) & 3;
    let no_write = mode & 2 != 0 && (perms & 0o222 == 0 || !stores);
    let no_read = mode & 1 != 0 && perms & 0o444 == 0;
    if no_write || no_read {
        return Err(FsError::PermissionDenied);
    }
    Ok(())
}

impl Kobject {
    /// The network namespace of the network device that the directory is below.
    fn device_net_ns(&self) -> Option<u64> {
        let mut kobj = self;
        loop {
            if kobj.net_ns.is_some() {
                return kobj.net_ns;
            }
            kobj = kobj.parent.as_deref()?;
        }
    }

    /// The host's user and group id of the directory or its attribute `name`.
    pub(super) fn owner_of(&self, name: &str) -> (u32, u32) {
        self.set_owner(name).unwrap_or_else(|| *self.owner.lock())
    }

    fn set_owner(&self, name: &str) -> Option<(u32, u32)> {
        self.nodes.lock().get(name).and_then(|node| node.owner)
    }

    /// The permission bits that `chmod` gave the entry `name`.
    pub(super) fn mode_of(&self, name: &str) -> Option<u16> {
        self.nodes.lock().get(name).and_then(|node| node.mode)
    }

    fn change_node(&self, name: &str, change: impl FnOnce(&mut NodeAttrs)) {
        let name = ArenaString::copy_from_str(name);
        change(self.nodes.lock().get_or_insert_default(name));
    }

    pub(super) fn chown<'a>(&self, name: &str, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        self.change_node(name, |node| node.owner = Some((uid, gid)));
        Box::pin(async { Ok(()) })
    }

    pub(super) fn chmod<'a>(&self, name: &str, perms: u16) -> FsFuture<'a, ()> {
        self.change_node(name, |node| node.mode = Some(perms));
        Box::pin(async { Ok(()) })
    }

    /// `kernfs_create_link`: the link `name` to the directory `to` by the path
    /// `target`. A new one belongs to whom that directory belongs to.
    pub(super) fn link_to(&self, name: &str, to: &Self, target: &str) {
        if self.get_symlink(name).is_some_and(|now| now == target) {
            return;
        }
        self.add_symlink(name, target);
        let owner = to.owner_of(SELF);
        self.change_node(name, |node| node.owner = Some(owner));
    }

    /// This directory takes the place of `before`, of the same device under
    /// another name or in another network namespace: what `chmod` set stays, and
    /// with `owners` whose each entry is.
    pub(super) fn take_nodes(&self, before: &Self, owners: bool) {
        if owners {
            let owner = *before.owner.lock();
            *self.owner.lock() = owner;
        }
        let nodes = before.nodes.lock().clone();
        for (name, node) in nodes.iter() {
            self.change_node(name.as_str(), |now| {
                now.mode = node.mode;
                if owners {
                    now.owner = node.owner;
                }
            });
        }
        let children = self.children.lock().clone();
        for child in children.iter() {
            if let Some(before) = before.get_child(child.name()) {
                child.take_nodes(&before, owners);
            }
        }
    }
}

/// A symlink of a directory.
#[derive(Clone, Debug)]
pub(super) struct LinkNode {
    pub(super) dir: SysNetDir,
    pub(super) name: ArenaString,
}

impl LinkNode {
    /// The host's user and group id: its first ones are those of the directory that
    /// it leads to, which are the host's root's for all but a network device's.
    pub(super) fn owner(&self) -> (u32, u32) {
        let (kobj, name) = (&self.dir.kobj, self.name.as_str());
        let link = kobj.symlink_in(name, self.dir.sb.net_ns);
        link.and_then(|link| link.owner)
            .or_else(|| kobj.set_owner(name))
            .unwrap_or((0, 0))
    }

    pub(super) fn chown<'a>(&self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let (kobj, name) = (&self.dir.kobj, self.name.as_str());
        if kobj.set_net_link_owner(name, self.dir.sb.net_ns, (uid, gid)) {
            return Box::pin(async { Ok(()) });
        }
        if kobj.get_symlink(name).is_none() {
            return Box::pin(async { Err(FsError::NotFound) });
        }
        kobj.chown(name, uid, gid)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "node_attrs_tests.rs"]
mod tests;
