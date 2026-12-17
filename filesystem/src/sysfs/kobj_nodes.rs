// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A kobject directory's entries, and the name index lookups read.
//!
//! Linux keeps every node of a kernfs directory (subdirectories, attribute
//! files and links alike) in one rbtree, `kernfs_node::dir.children`,
//! ordered by (`kernfs_name_hash`, name): `kernfs_find_ns` finds a name with
//! one O(log n) search and `kernfs_fop_readdir` lists the tree in that order
//! (fs/kernfs/dir.c, v7.1). Writers take `kernfs_rwsem` for write, lookups
//! take it for read.
//!
//! A kobject keeps its children, text attributes, binary attributes and
//! links in [`KobjNodes`], written under the kobject's own lock, and
//! publishes them as one [`NodeIndex`] in the kernfs order. Lookups, reads
//! and readdir read the published index under RCU and take no lock. A change
//! clears the index; the next VFS lookup, read or readdir builds it again, so
//! a driver registering a hundred attributes pays for one build, not one per
//! attribute. The build copies the entries under the lock and sorts them
//! outside it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{BinAttrRead, FallibleAttrShow, Kobject};
use crate::{kernfs_name_hash, FileType, ReaddirEntry, KERNFS_DIR_POS_END};

/// A symlink in a kobject directory: its name and its target, stored
/// verbatim as `readlink` returns it.
pub(super) struct SysLink {
    pub(super) name: String,
    pub(super) target: String,
}

/// What one name in a kobject directory is: a kernfs node.
#[derive(Clone)]
pub(super) enum SysNode {
    Dir(Arc<Kobject>),
    Attr(&'static str, FallibleAttrShow),
    BinAttr(&'static str, BinAttrRead),
    Link(Arc<SysLink>),
}

impl SysNode {
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Dir(kobj) => kobj.name(),
            Self::Attr(name, _) | Self::BinAttr(name, _) => name,
            Self::Link(link) => &link.name,
        }
    }

    pub(super) fn file_type(&self) -> FileType {
        match self {
            Self::Dir(_) => FileType::Dir,
            Self::Attr(..) | Self::BinAttr(..) => FileType::File,
            Self::Link(_) => FileType::Symlink,
        }
    }

    /// The order of the kinds that share a name. kernfs refuses a second
    /// node under a name (`kernfs_add_one`: -EEXIST); the kobject API has
    /// always let a child, an attribute, a binary attribute and a link
    /// share one, and listed them in this order.
    fn rank(&self) -> u8 {
        match self {
            Self::Dir(_) => 0,
            Self::Attr(..) => 1,
            Self::BinAttr(..) => 2,
            Self::Link(_) => 3,
        }
    }
}

/// A kobject directory's entries, written under `Kobject::nodes`.
#[derive(Default)]
pub(super) struct KobjNodes {
    /// Bumped by every change, so an index built from a copy taken before
    /// a change is not published after it.
    pub(super) generation: u64,
    /// Children in registration order: `child_names` and the coldplug walk
    /// list them so.
    pub(super) children: Vec<Arc<Kobject>>,
    /// The children by name. A name registered twice keeps both, and the
    /// first registered is the one a lookup finds until it is removed.
    by_name: BTreeMap<String, Vec<Arc<Kobject>>>,
    pub(super) attrs: BTreeMap<&'static str, FallibleAttrShow>,
    pub(super) bin_attrs: BTreeMap<&'static str, BinAttrRead>,
    pub(super) symlinks: BTreeMap<String, Arc<SysLink>>,
}

impl KobjNodes {
    pub(super) fn add_child(&mut self, child: Arc<Kobject>) {
        self.by_name
            .entry(String::from(child.name()))
            .or_default()
            .push(child.clone());
        self.children.push(child);
    }

    /// Remove the child `name` resolves to and hand it back, so the caller
    /// drops it after releasing the lock.
    pub(super) fn remove_child(&mut self, name: &str) -> Option<Arc<Kobject>> {
        let named = self.by_name.get_mut(name)?;
        let removed = named.remove(0);
        if named.is_empty() {
            self.by_name.remove(name);
        }
        if let Some(at) = self
            .children
            .iter()
            .position(|child| Arc::ptr_eq(child, &removed))
        {
            self.children.remove(at);
        }
        Some(removed)
    }

    /// The child `name` resolves to.
    pub(super) fn child(&self, name: &str) -> Option<&Arc<Kobject>> {
        self.by_name.get(name).and_then(|named| named.first())
    }

    /// Every node, unsorted, for [`NodeIndex::build`]: the part of a build
    /// that runs under the lock.
    pub(super) fn snapshot(&self) -> Vec<SysNode> {
        let mut nodes = Vec::with_capacity(
            self.by_name.len() + self.attrs.len() + self.bin_attrs.len() + self.symlinks.len(),
        );
        nodes.extend(
            self.by_name
                .values()
                .filter_map(|named| named.first())
                .map(|child| SysNode::Dir(child.clone())),
        );
        nodes.extend(
            self.attrs
                .iter()
                .map(|(&name, show)| SysNode::Attr(name, show.clone())),
        );
        nodes.extend(
            self.bin_attrs
                .iter()
                .map(|(&name, read)| SysNode::BinAttr(name, read.clone())),
        );
        nodes.extend(self.symlinks.values().cloned().map(SysNode::Link));
        nodes
    }
}

/// [`KobjNodes`] as published for lookups: every node, sorted by
/// ([`kernfs_name_hash`], name, kind), which is `kernfs_node::dir.children`
/// order and so the directory's readdir order.
pub(super) struct NodeIndex {
    nodes: Vec<(u64, SysNode)>,
}

impl NodeIndex {
    /// Sort a [`KobjNodes::snapshot`] into the kernfs order.
    pub(super) fn build(nodes: Vec<SysNode>) -> Self {
        let mut nodes: Vec<(u64, SysNode)> = nodes
            .into_iter()
            .map(|node| (kernfs_name_hash(node.name()), node))
            .collect();
        nodes.sort_unstable_by(|(a_hash, a), (b_hash, b)| {
            (*a_hash, a.name(), a.rank()).cmp(&(*b_hash, b.name(), b.rank()))
        });
        Self { nodes }
    }

    /// Every node named `name`, in kind order: `kernfs_find_ns`.
    fn named(&self, name: &str) -> &[(u64, SysNode)] {
        let hash = kernfs_name_hash(name);
        let start = self
            .nodes
            .partition_point(|(at, node)| (*at, node.name()) < (hash, name));
        let len = self.nodes[start..]
            .iter()
            .take_while(|(at, node)| *at == hash && node.name() == name)
            .count();
        &self.nodes[start..start + len]
    }

    pub(super) fn dir(&self, name: &str) -> Option<&Arc<Kobject>> {
        self.named(name).iter().find_map(|(_, node)| match node {
            SysNode::Dir(child) => Some(child),
            _ => None,
        })
    }

    pub(super) fn attr(&self, name: &str) -> Option<(&'static str, &FallibleAttrShow)> {
        self.named(name).iter().find_map(|(_, node)| match node {
            SysNode::Attr(key, show) => Some((*key, show)),
            _ => None,
        })
    }

    pub(super) fn bin_attr(&self, name: &str) -> Option<(&'static str, &BinAttrRead)> {
        self.named(name).iter().find_map(|(_, node)| match node {
            SysNode::BinAttr(key, read) => Some((*key, read)),
            _ => None,
        })
    }

    pub(super) fn link(&self, name: &str) -> Option<&Arc<SysLink>> {
        self.named(name).iter().find_map(|(_, node)| match node {
            SysNode::Link(link) => Some(link),
            _ => None,
        })
    }

    /// The node a by-name lookup returns: an attribute, then a binary
    /// attribute, then a link, then a child directory.
    pub(super) fn resolve(&self, name: &str) -> Option<&SysNode> {
        self.named(name)
            .iter()
            .map(|(_, node)| node)
            .min_by_key(|node| match node {
                SysNode::Attr(..) => 0,
                SysNode::BinAttr(..) => 1,
                SysNode::Link(_) => 2,
                SysNode::Dir(_) => 3,
            })
    }

    /// Every node, in readdir order.
    pub(super) fn nodes(&self) -> impl Iterator<Item = &SysNode> {
        self.nodes.iter().map(|(_, node)| node)
    }

    /// `kernfs_fop_readdir` from position `pos`: a name's position is its
    /// hash, so a read resumes at the first name whose hash is at least
    /// `pos`, and each entry's `next` is the hash of the one after it.
    /// What [`crate::readdir_by_name_hash`] computes, read from the sorted
    /// index instead of collecting and sorting every name per call.
    pub(super) fn readdir(&self, pos: u64, max: usize) -> Vec<ReaddirEntry> {
        if pos >= KERNFS_DIR_POS_END {
            return Vec::new();
        }
        let listed = &self.nodes[self.nodes.partition_point(|(hash, _)| *hash < pos)..];
        listed
            .iter()
            .enumerate()
            .take(max)
            .map(|(at, (_, node))| ReaddirEntry {
                name: String::from(node.name()),
                file_type: node.file_type(),
                next: listed
                    .get(at + 1)
                    .map_or(KERNFS_DIR_POS_END, |(hash, _)| *hash),
            })
            .collect()
    }
}
