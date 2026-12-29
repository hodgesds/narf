// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VFS nodes: `BtrfsNode` implements both `FileOps` and `DirOps` (a btrfs inode
//! is one or the other by mode), and `BtrfsVolume` implements `FsInstance`.
//!
//! Like the squashfs driver, all real work is async: the sync `lookup`/`iter`
//! surfaces return empty and the VFS drives `*_async` instead.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, FsIoctlReply,
    FsQuotaInherit, FsStat, FsStatx, FsStatxTimestamp, Mode, NewDirAttrs, ReaddirEntry, Stat,
    DIR_POS_FIRST, DIR_POS_MAX,
};

use crate::btree;
use crate::checksum::name_hash;
use crate::dir::{decode_nameable_items, DirEntry as BtrfsDirEntry};
use crate::format::{self, BtrfsKey};
use crate::inode::InodeItem;
use crate::out_of_line::boxed;
use crate::volume::BtrfsVolume;
use crate::write::RenameOpts;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// Linux `STATX_BASIC_STATS` — the fields this driver populates.
const STATX_BASIC_STATS: u32 = 0x7ff;
/// Linux `STATX_BTIME`: `btrfs_getattr` reports the inode's `otime` as btime.
const STATX_BTIME: u32 = 0x800;

/// Legacy `_IOW(BTRFS_IOCTL_MAGIC, 14, struct btrfs_ioctl_vol_args)`.
pub(crate) const BTRFS_IOC_SUBVOL_CREATE: u32 = 0x5000_940e;
/// `_IOW(BTRFS_IOCTL_MAGIC, 24, struct btrfs_ioctl_vol_args_v2)`.
pub(crate) const BTRFS_IOC_SUBVOL_CREATE_V2: u32 = 0x5000_9418;
/// Legacy `_IOW(BTRFS_IOCTL_MAGIC, 15, struct btrfs_ioctl_vol_args)`.
pub(crate) const BTRFS_IOC_SNAP_DESTROY: u32 = 0x5000_940f;
/// `_IOW(BTRFS_IOCTL_MAGIC, 63, struct btrfs_ioctl_vol_args_v2)`.
pub(crate) const BTRFS_IOC_SNAP_DESTROY_V2: u32 = 0x5000_943f;
/// `_IOR(BTRFS_IOCTL_MAGIC, 25, __u64)` from Linux `uapi/linux/btrfs.h`.
pub(crate) const BTRFS_IOC_SUBVOL_GETFLAGS: u32 = 0x8008_9419;
/// `_IOW(BTRFS_IOCTL_MAGIC, 26, __u64)` from Linux `uapi/linux/btrfs.h`.
pub(crate) const BTRFS_IOC_SUBVOL_SETFLAGS: u32 = 0x4008_941a;
/// Full- and simple-qgroup administration ioctls from Linux `uapi/linux/btrfs.h`.
pub(crate) const BTRFS_IOC_QUOTA_CTL: u32 = 0xc010_9428;
pub(crate) const BTRFS_IOC_QGROUP_ASSIGN: u32 = 0x4018_9429;
pub(crate) const BTRFS_IOC_QGROUP_CREATE: u32 = 0x4010_942a;
// This historical UAPI is encoded `_IOR` even though the structure is input.
pub(crate) const BTRFS_IOC_QGROUP_LIMIT: u32 = 0x8030_942b;
pub(crate) const BTRFS_IOC_QUOTA_RESCAN: u32 = 0x4040_942c;
pub(crate) const BTRFS_IOC_QUOTA_RESCAN_STATUS: u32 = 0x8040_942d;
pub(crate) const BTRFS_IOC_QUOTA_RESCAN_WAIT: u32 = 0x0000_942e;
/// Userspace flag returned by `BTRFS_IOC_SUBVOL_GETFLAGS`. This is distinct
/// from bit 0 in the on-disk `btrfs_root_item.flags` field.
pub(crate) const BTRFS_SUBVOL_RDONLY: u64 = 1 << 1;
/// Attach the new subvolume's level-0 qgroup to inherited parent qgroups.
pub(crate) const BTRFS_SUBVOL_QGROUP_INHERIT: u64 = 1 << 2;

/// A new directory, the root of a subvolume too, where no caller is known.
pub(crate) const SUBVOL_ROOT_ATTRS: NewDirAttrs = NewDirAttrs {
    perms: 0o755,
    uid: 0,
    gid: 0,
};

fn parse_qgroup_inherit(
    input: &[u8],
    flags: u64,
) -> Result<Option<crate::write::QgroupInherit>, FsError> {
    if flags & BTRFS_SUBVOL_QGROUP_INHERIT == 0 {
        if input.len() != 4096 {
            return Err(FsError::InvalidData);
        }
        return Ok(None);
    }
    let size = usize::try_from(u64::from_ne_bytes(
        input[24..32].try_into().map_err(|_| FsError::InvalidData)?,
    ))
    .map_err(|_| FsError::InvalidData)?;
    if !(72..=4096).contains(&size) || input.len() != 4096 + size {
        return Err(FsError::InvalidData);
    }
    let inherit = &input[4096..];
    let inherit_flags = u64::from_ne_bytes(inherit[0..8].try_into().unwrap());
    let count = usize::try_from(u64::from_ne_bytes(inherit[8..16].try_into().unwrap()))
        .map_err(|_| FsError::InvalidData)?;
    let ref_copies = u64::from_ne_bytes(inherit[16..24].try_into().unwrap());
    let excl_copies = u64::from_ne_bytes(inherit[24..32].try_into().unwrap());
    if inherit_flags & !1 != 0
        || ref_copies != 0
        || excl_copies != 0
        || size != 72usize.saturating_add(count.saturating_mul(8))
    {
        return Err(FsError::InvalidData);
    }
    let mut limit = [0u64; 5];
    for (idx, value) in limit.iter_mut().enumerate() {
        let off = 32 + idx * 8;
        *value = u64::from_ne_bytes(inherit[off..off + 8].try_into().unwrap());
    }
    if limit[0] & !0x3f != 0 {
        return Err(FsError::InvalidData);
    }
    let mut parents = Vec::with_capacity(count);
    for idx in 0..count {
        let off = 72 + idx * 8;
        parents.push(u64::from_ne_bytes(
            inherit[off..off + 8].try_into().unwrap(),
        ));
    }
    Ok(Some(crate::write::QgroupInherit {
        flags: inherit_flags,
        parents,
        limit,
    }))
}

/// Convert a packed userspace `dev_t` (as `mknod` delivers it) to the raw kernel
/// `dev_t` btrfs stores on disk — Linux `new_decode_dev` followed by `MKDEV`
/// (`(major << 20) | minor`). Keeps NARF-created device nodes readable by a real
/// kernel with the right major/minor.
fn glibc_to_kernel_dev(dev: u64) -> u64 {
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 0xff) | ((dev >> 12) & 0xf_ff00);
    (major << 20) | (minor & 0xf_ffff)
}

/// Run an allocating mutation `$op` (a `Result`-valued `.await` expression); if it
/// fails with `NoSpace`, grow the filesystem by one chunk and retry.
/// `grow_add_chunk` returns `NoSpace` once the device is truly full, which then
/// propagates. Bounded so a persistently-failing op can't loop forever.
macro_rules! autogrow {
    // A data operation: the caller holds the inode's lock; joins beside
    // every other operation.
    ($vol:expr, $op:expr) => {
        autogrow!(@with begin_data_op, $vol, $op)
    };
    // A namespace change: the caller holds its directories' and inodes'
    // locks; queues behind other namespace changes, then joins.
    (namespace, $vol:expr, $op:expr) => {
        autogrow!(@with begin_op, $vol, $op)
    };
    // Administrative work (subvolumes, snapshots, quotas): queues, then
    // closes the transaction to every other operation.
    (admin, $vol:expr, $op:expr) => {
        autogrow!(@with begin_admin, $vol, $op)
    };
    (@with $begin:ident, $vol:expr, $op:expr) => {{
        if !$vol.admits_writes() {
            return Err(FsError::ReadOnly);
        }
        // From the operation's first read to its staging.
        let _op = $vol.$begin().await?;
        if !$vol.admits_writes() {
            return Err(FsError::ReadOnly);
        }
        // No orphan eviction on the way in: an unlinked inode is evicted at
        // its last reference (`BtrfsVolume::run_delayed_iputs`), not by
        // whichever writer comes next.
        let mut r = $op;
        let mut tries = 0u32;
        // Under `narf.disks=root-rw` the whole-tree-repacking growth path is
        // never used on a production root; a chunk is allocated the way
        // Linux allocates one instead (`write::root_rw_grow`, path COW only),
        // of the type that ran short, and a device with no room left is
        // ENOSPC.
        let root_rw = crate::rw_gate::active_profile() == crate::rw_gate::Profile::RootRw;
        while tries < 4 && matches!(r, Err(FsError::NoSpace)) {
            let grown = if root_rw {
                crate::write::root_rw_grow(&$vol).await
            } else {
                crate::write::grow_add_chunk(&$vol).await
            };
            tries += 1;
            match grown {
                Ok(()) => {}
                // The device is full: what unlinked files still hold is all
                // there is left to have.
                Err(FsError::NoSpace) if $vol.orphan_count() > 0 => tries = 4,
                Err(error) => return Err(error),
            }
            // Out of space: evicted orphans give their space back (Linux
            // `flush_space` waits for the delayed iputs before it grows).
            r = match $vol.reap_orphans().await {
                Ok(()) => $op,
                Err(error) => Err(error),
            };
        }
        r
    }};
}

/// Run a filesystem-wide administrative mutation `$op` that does not go
/// through [`autogrow!`]: gated by [`BtrfsVolume::admits_admin_writes`] before
/// and after taking the operation lock, exactly as `autogrow!` gates ordinary
/// writes, then serialised with them.
macro_rules! admin_op {
    ($vol:expr, $op:expr) => {{
        if !$vol.admits_admin_writes() {
            return Err(FsError::ReadOnly);
        }
        let _op = $vol.begin_admin().await?;
        if !$vol.admits_admin_writes() {
            return Err(FsError::ReadOnly);
        }
        $op
    }};
}

/// Take the locks a namespace change in one directory holds (Linux
/// `inode_lock` of the directory, then of the inodes named in it, as
/// `do_unlinkat` takes them): `$dir` (a directory node), then the inodes
/// `$children` (`(directory node, name)`) name, looked up once the directory
/// is locked, in [`sorted_anchors`]'s order. Every namespace change locks from the root of
/// the tree down, before joining the transaction (never while joined:
/// [`crate::txn_gate`]). One that locks two directories — of two parents
/// ([`BtrfsNode::two_dirs_in_order`]) or a rename, whose names may both be
/// directories — holds the filesystem's rename lock before any of them. A data
/// operation takes only its own inode's.
macro_rules! namespace_locks {
    ($vol:expr, dir: $dir:expr, children: [$($child:expr),*]) => {
        let mut __found: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        namespace_locks!($vol, dir: $dir, children: [$($child),*] => __found);
    };
    // The same, adding the inode numbers of the children found to `$found`
    // (a `Vec<u64>` of the caller's): the inodes an unlink, an rmdir or a
    // rename may leave without links.
    ($vol:expr, dir: $dir:expr, children: [$($child:expr),*] => $found:ident) => {
        let __dir_guard = crate::volume::killable($dir.anchor.content_lock.lock()).await?;
        let mut __children = alloc::vec::Vec::new();
        $(
            let (dir, name) = $child;
            if let Some(anchor) = dir.named_anchor(&$vol, name).await? {
                if anchor.ino() != $dir.ino {
                    __children.push(anchor);
                }
            }
        )*
        let __children = crate::node::sorted_anchors(__children);
        let mut __child_guards = alloc::vec::Vec::with_capacity(__children.len());
        for anchor in &__children {
            __child_guards.push(crate::volume::killable(anchor.content_lock.lock()).await?);
        }
        $found.extend(__children.iter().map(|anchor| anchor.ino()));
    };
}

/// `anchors` in the order their locks are taken, each once: directories first
/// (Linux `lock_two_nondirectories` comes after every directory's lock), as an
/// operation inside one of them locks it before a file it names, which may be
/// another name of the file here; then by inode number.
pub(crate) fn sorted_anchors(
    mut anchors: Vec<Arc<crate::volume::MmapAnchor>>,
) -> Vec<Arc<crate::volume::MmapAnchor>> {
    anchors.sort_by_key(|a| (!a.inode.lock().is_dir(), a.ino()));
    anchors.dedup_by_key(|a| a.ino());
    anchors
}

/// A running mutation of one inode's shared metadata
/// ([`BtrfsNode::begin_inode_update`]).
struct InodeUpdate<'a>(&'a crate::volume::MmapAnchor);

impl<'a> InodeUpdate<'a> {
    fn begin(anchor: &'a crate::volume::MmapAnchor) -> Self {
        let _cached = anchor.inode.lock();
        anchor
            .update_seq
            .fetch_add(1, core::sync::atomic::Ordering::Release);
        Self(anchor)
    }
}

impl Drop for InodeUpdate<'_> {
    fn drop(&mut self) {
        let _cached = self.0.inode.lock();
        self.0
            .update_seq
            .fetch_add(1, core::sync::atomic::Ordering::Release);
    }
}

/// A running mutation of one file's content
/// ([`BtrfsNode::begin_content_update`]).
struct ContentUpdate<'a, B: BlockDevice + 'static> {
    _inode: InodeUpdate<'a>,
    node: &'a BtrfsNode<B>,
    vol: &'a BtrfsVolume<B>,
}

impl<B: BlockDevice + 'static> Drop for ContentUpdate<'_, B> {
    fn drop(&mut self) {
        self.node.bump_cache_generation(self.vol);
    }
}

/// Run the lock-free read `$body` against `$root`, the root `$node` samples,
/// and retry it from the tree's current root if it failed
/// ([`crate::volume::may_be_stale`]) while the root moved underneath it: a
/// block of the sampled tree was freed and reused (Linux
/// `verify_parent_transid` and a fresh search). A failure against an unchanged
/// root is real corruption and is returned.
macro_rules! with_root_retry {
    ($node:expr, $vol:expr, |$root:ident| $body:expr) => {{
        // The sampled root stays pinned against reallocation while the body
        // walks from it (`BtrfsVolume::pin_live_root`).
        let mut _pin = $node.pin_root(&$vol);
        let mut $root = match &_pin {
            Some(pin) => pin.root(),
            None => $node.root(&$vol),
        };
        let mut tries = 0u32;
        loop {
            match $body {
                Err(error) if tries < 4 && crate::volume::may_be_stale(error) => {
                    let next = $node.pin_root(&$vol);
                    let fresh = match &next {
                        Some(pin) => pin.root(),
                        None => $node.fresh_root(&$vol).await?,
                    };
                    if fresh == $root {
                        break Err(error);
                    }
                    _pin = next;
                    $root = fresh;
                    tries += 1;
                }
                other => break other,
            }
        }
    }};
}

/// What a mutation on a node may do (issue #3275): Linux
/// writes `/mnt/home/file` where `home` is a nested
/// subvolume in the same mount; NARF refuses every nested
/// mutation with `ReadOnly`. The fix operates through a
/// view for the node's tree (`BtrfsNode::write_volume`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NestedWriteAction {
    /// Mounted subvolume: write directly, as today.
    Direct,
    /// Nested subvolume with a live view and no read-only
    /// flag: write through the view for its tree.
    ThroughView,
    /// Nested subvolume flagged read-only, or no view for
    /// its tree yet: refuse `ReadOnly`, as today.
    ReadOnly,
}

/// Decide a mutation on a node in tree `tree_root`
/// (`None` = mounted subvolume).
pub fn nested_write_action(
    tree_root: Option<u64>,
    subvolume_readonly: bool,
    view_available: bool,
) -> NestedWriteAction {
    match tree_root {
        None => NestedWriteAction::Direct,
        Some(_) if subvolume_readonly || !view_available => NestedWriteAction::ReadOnly,
        Some(_) => NestedWriteAction::ThroughView,
    }
}

/// One btrfs inode presented to the VFS. A node records the fs tree it lives in:
/// `None` is the mounted subvolume (resolved dynamically from the live volume,
/// so a COW write's new root is observed), `Some(root)` pins a nested
/// subvolume's fs-tree root reached by descending a `ROOT_ITEM` directory entry.
#[derive(Debug)]
pub struct BtrfsNode<B: BlockDevice + 'static> {
    vol: TcbWeak<BtrfsVolume<B>>,
    tree_root: Option<u64>,
    tree_id: Option<u64>,
    ino: u64,
    /// Shared inode metadata and lifetime, held by every lookup and mapping.
    anchor: Arc<crate::volume::MmapAnchor>,
}

impl<B: BlockDevice + 'static> BtrfsNode<B> {
    pub fn new(
        vol: TcbWeak<BtrfsVolume<B>>,
        tree_root: Option<u64>,
        ino: u64,
        inode: InodeItem,
    ) -> TcbArc<Self> {
        let volume = vol.upgrade().expect("node constructed from a live volume");
        let anchor = volume.mmap_anchor(volume.fs_tree_id(), ino, inode);
        TcbArc::new(BtrfsNode {
            vol,
            tree_root,
            tree_id: None,
            ino,
            anchor,
        })
    }

    fn new_in_subvolume(
        vol: TcbWeak<BtrfsVolume<B>>,
        tree_root: u64,
        tree_id: u64,
        ino: u64,
        inode: InodeItem,
    ) -> TcbArc<Self> {
        let volume = vol.upgrade().expect("node constructed from a live volume");
        let anchor = volume.mmap_anchor(tree_id, ino, inode);
        TcbArc::new(BtrfsNode {
            vol,
            tree_root: Some(tree_root),
            tree_id: Some(tree_id),
            ino,
            anchor,
        })
    }

    /// Snapshot of the cached inode.
    fn inode(&self) -> InodeItem {
        *self.anchor.inode.lock()
    }

    /// `st_blocks` (`btrfs_getattr`): the bytes the inode's extents account
    /// for, in whole sectors. A sparse file has fewer than its size, a
    /// preallocated one more; a directory has none.
    fn blocks(&self) -> u64 {
        let sector = self
            .volume()
            .map_or(4096, |vol| u64::from(vol.sectorsize()));
        self.inode().nbytes.div_ceil(sector).saturating_mul(sector) / 512
    }

    /// Publish `inode`, as a mutator under the operation lock.
    fn cache_inode(&self, inode: InodeItem) {
        let mut cached = self.anchor.inode.lock();
        *cached = inode;
        self.anchor
            .live_size
            .store(inode.size, core::sync::atomic::Ordering::Release);
    }

    /// Publish what a lock-free refresh read from the tree, unless a mutation
    /// of this inode is running or moved `seq` since the refresh began: the
    /// mutation owns the shared metadata then, and this read may predate it.
    pub(crate) fn publish_refreshed(&self, seq: u64, inode: InodeItem) -> bool {
        let mut cached = self.anchor.inode.lock();
        if seq & 1 != 0
            || self
                .anchor
                .update_seq
                .load(core::sync::atomic::Ordering::Acquire)
                != seq
        {
            return false;
        }
        *cached = inode;
        self.anchor
            .live_size
            .store(inode.size, core::sync::atomic::Ordering::Release);
        true
    }

    /// The inode's current update sequence (see `MmapAnchor::update_seq`).
    #[cfg(feature = "kernel-test")]
    pub(crate) fn update_seq(&self) -> u64 {
        self.anchor
            .update_seq
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// `stat`'s view of the tree. Like `btrfs_getattr` this never waits for a
    /// transaction: the shared inode stays authoritative while a mutation of
    /// it runs.
    async fn refresh_inode(&self) -> Result<InodeItem, FsError> {
        let vol = self.vol.upgrade().ok_or(FsError::NotFound)?;
        let _reader = vol.begin_reader();
        let seq = self
            .anchor
            .update_seq
            .load(core::sync::atomic::Ordering::Acquire);
        let inode = with_root_retry!(self, vol, |root| vol.load_inode_in(root, self.ino).await)?;
        self.publish_refreshed(seq, inode);
        Ok(inode)
    }

    /// Mark a mutation of this inode's metadata in flight, under the
    /// operation lock (which keeps these from nesting).
    fn begin_inode_update(&self) -> InodeUpdate<'_> {
        InodeUpdate::begin(&self.anchor)
    }

    /// [`Self::begin_inode_update`] for a mutation of the file's bytes or
    /// length: also moves the page-fill epoch on both sides of it.
    fn begin_content_update<'a>(&'a self, vol: &'a BtrfsVolume<B>) -> ContentUpdate<'a, B> {
        self.bump_cache_generation(vol);
        ContentUpdate {
            _inode: self.begin_inode_update(),
            node: self,
            vol,
        }
    }

    /// Change mode / owners / timestamps of this inode and refresh the cache
    /// (`btrfs_setattr` -> `btrfs_update_inode`).
    async fn change_attrs(&self, change: crate::write::AttrChange) -> Result<(), FsError> {
        let vol = self.write_volume()?;
        // Linux `inode_lock` around `setattr`.
        let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
        autogrow!(
            vol,
            async {
                let _update = self.begin_inode_update();
                let updated = crate::write::set_inode_attrs(&vol, self.ino, change).await?;
                self.cache_inode(updated);
                Ok(())
            }
            .await
        )
    }

    /// `chmod`/`fchmod` (`btrfs_setattr` with `ATTR_MODE`): the permission
    /// and special bits, ctime, then `posix_acl_chmod` — all under one hold
    /// of the inode lock, as Linux holds `inode_lock` across `notify_change`.
    async fn chmod(&self, perms: u16) -> Result<(), FsError> {
        let vol = self.write_volume()?;
        let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
        let change = crate::write::AttrChange {
            perms: Some(perms),
            ..Default::default()
        };
        autogrow!(
            vol,
            async {
                let _update = self.begin_inode_update();
                let updated = crate::write::set_inode_attrs(&vol, self.ino, change).await?;
                self.cache_inode(updated);
                Ok(())
            }
            .await
        )?;
        self.acl_chmod_locked(&vol, perms).await
    }

    /// `posix_acl_chmod`, with the inode lock held: after a mode change to
    /// `perms`, rewrite the stored access ACL with `__posix_acl_chmod_masq`
    /// — owner and other entries from the outer triplets, the group triplet
    /// on the mask (on `group::` without one), named entries untouched — and
    /// store it as `btrfs_set_acl` does. No ACL, nothing to do.
    async fn acl_chmod_locked(
        &self,
        vol: &TcbArc<BtrfsVolume<B>>,
        perms: u16,
    ) -> Result<(), FsError> {
        use narf_filesystem::{AclType, PosixAcl};
        let raw = match <Self as FileOps>::get_xattr(self, AclType::Access.xattr_name()).await {
            Ok(raw) => raw,
            Err(FsError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        };
        let Some(mut acl) = PosixAcl::from_xattr(&raw)? else {
            return Ok(());
        };
        acl.chmod_masq(perms)?;
        self.set_acl_locked(vol, AclType::Access, Some(acl)).await
    }

    /// `set_posix_acl` → `btrfs_set_acl` for the ACL named by `ty`: `Some`
    /// sets it from its uapi `value`, `None` (removexattr, or an empty or
    /// zero-entry value) removes it.
    ///
    /// * The value decodes first (`do_set_acl`): a bad header or entry is
    ///   `EINVAL`, an unknown version `EOPNOTSUPP`.
    /// * A default ACL on a non-directory is `EACCES` (`set_posix_acl`,
    ///   before any other check), its removal a no-op.
    /// * The ACL must be valid (`posix_acl_valid`): `EINVAL`.
    /// * An access ACL sets the mode (`posix_acl_update_mode`): the mode's
    ///   permission bits become the ACL's, setgid goes unless the caller is
    ///   in the group or holds `CAP_FSETID`, and an ACL the mode expresses
    ///   exactly is removed rather than stored.
    /// * The xattr and the inode item (mode, ctime) are written in one
    ///   commit, as `btrfs_setxattr_trans` does; removing an absent ACL
    ///   succeeds (`btrfs_setxattr` without `XATTR_REPLACE`).
    async fn set_acl(
        &self,
        ty: narf_filesystem::AclType,
        value: Option<&[u8]>,
    ) -> Result<(), FsError> {
        let acl = match value {
            Some(v) if !v.is_empty() => narf_filesystem::PosixAcl::from_xattr(v)?,
            _ => None,
        };
        let vol = self.write_volume()?;
        // Linux `inode_lock` around `set_posix_acl`.
        let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
        self.set_acl_locked(&vol, ty, acl).await
    }

    /// [`Self::set_acl`] with the decoded ACL and the inode lock held.
    async fn set_acl_locked(
        &self,
        vol: &TcbArc<BtrfsVolume<B>>,
        ty: narf_filesystem::AclType,
        acl: Option<narf_filesystem::PosixAcl>,
    ) -> Result<(), FsError> {
        use narf_filesystem::AclType;
        let inode = self.inode();
        if ty == AclType::Default && !inode.is_dir() {
            return match acl {
                Some(_) => Err(FsError::PermissionDenied),
                None => Ok(()),
            };
        }
        let (stored, perms) = match acl {
            Some(acl) => {
                acl.valid()?;
                if ty == AclType::Access {
                    let (mode, stored) = narf_filesystem::posix_acl_update_mode(
                        inode.perms(),
                        acl,
                        narf_filesystem::caller_in_group_or_capable(inode.uid, inode.gid),
                    )?;
                    (stored, Some(mode))
                } else {
                    (Some(acl), None)
                }
            }
            None => (None, None),
        };
        let blob = stored.map(|acl| acl.to_xattr());
        if let Some(blob) = &blob {
            crate::write::check_xattr_size(vol, ty.xattr_name(), blob)?;
        }
        let vol = TcbArc::clone(vol);
        autogrow!(
            vol,
            async {
                let _update = self.begin_inode_update();
                let updated = crate::write::set_acl_xattr_item(
                    &vol,
                    self.ino,
                    ty.xattr_name(),
                    blob.as_deref(),
                    perms,
                )
                .await?;
                self.cache_inode(updated);
                Ok(())
            }
            .await
        )
    }

    /// The volume this node reads through. `NotFound` once the filesystem was
    /// unmounted. A deleted subvolume's tree stays for as long as a node of it
    /// does ([`crate::dead_roots`]).
    fn volume(&self) -> Result<TcbArc<BtrfsVolume<B>>, FsError> {
        self.vol.upgrade().ok_or(FsError::NotFound)
    }

    /// The volume a mutation of this node operates through
    /// (#3275): the mounted view for a mounted-subvolume node,
    /// a view rooted at the node's own tree for a nested one.
    /// `ReadOnly` when the mount is read-only, the subvolume
    /// carries `BTRFS_ROOT_SUBVOL_RDONLY`, or the tree is not
    /// tracked live (descent tracks it; an untracked tree's
    /// pinned root may be stale, so writing through it could
    /// resurrect a superseded tree).
    fn write_volume(&self) -> Result<TcbArc<BtrfsVolume<B>>, FsError> {
        let vol = self.volume()?;
        let Some(id) = self.tree_id else {
            return Ok(vol);
        };
        let flags = vol.subvol_flags(id);
        let action = nested_write_action(
            self.tree_root,
            flags.is_some_and(|f| f & format::ROOT_SUBVOL_RDONLY != 0),
            flags.is_some(),
        );
        if action != NestedWriteAction::ThroughView || vol.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        Ok(vol.view_for_nested(id))
    }

    /// A child node created in this node's tree, inheriting
    /// the tree pin: a file created inside a nested subvolume
    /// lives in that subvolume, not the mounted one.
    fn child_node(&self, ino: u64, inode: InodeItem) -> TcbArc<BtrfsNode<B>> {
        // The parent mount's weak, never the write view's: the
        // view is dropped when the creating call returns, and
        // the child must outlive it.
        match (self.tree_root, self.tree_id) {
            (Some(root), Some(id)) => {
                BtrfsNode::new_in_subvolume(self.vol.clone(), root, id, ino, inode)
            }
            _ => BtrfsNode::new(self.vol.clone(), None, ino, inode),
        }
    }

    /// The `(fs tree, inode)` key this node's content generation is
    /// tracked under in the shared core — the same key
    /// `mmap_backing_identity` anchors identity under, resolved the
    /// same way (the node's own tree for a pinned subvolume, else the
    /// volume view's fs tree).
    fn generation_key(&self, vol: &BtrfsVolume<B>) -> (u64, u64) {
        (self.tree_id.unwrap_or_else(|| vol.fs_tree_id()), self.ino)
    }

    /// Record a content mutation of this inode (see
    /// `VolCore::bump_cache_generation`).
    fn bump_cache_generation(&self, vol: &BtrfsVolume<B>) {
        let (tree, ino) = self.generation_key(vol);
        vol.bump_cache_generation(tree, ino);
    }

    /// Exact on-disk atime/ctime/mtime for the stat path. The ns→cycles→ns
    /// round trip behind [`Stat::mtime_cycles`] is not exact, so `stat` and
    /// `statx` take `mtime_ns` from here; fontconfig compares a font
    /// directory's `st_mtim` to the nanosecond.
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            // LINUX-GAP: a read does not move it (`btrfs_dirty_inode`). Every
            // change of an inode is a tree update here, which a read would
            // have to wait for.
            atime_ns: self.inode().atime_ns(),
            ctime_ns: self.inode().ctime_ns(),
            mtime_ns: self.inode().mtime_ns(),
            has_times: true,
            nlink: self.inode().nlink,
            // LINUX-GAP: they cannot be changed (`btrfs_fileattr_set`).
            flags: Some(self.inode().fs_flags()),
            // `btrfs_getattr`.
            statx_flags: narf_filesystem::FS_APPEND_FL
                | narf_filesystem::FS_COMPR_FL
                | narf_filesystem::FS_IMMUTABLE_FL
                | narf_filesystem::FS_NODUMP_FL,
            ..Default::default()
        }
    }

    /// `new_dir` is for the root directory of a subvolume that `cmd` makes.
    fn ioctl_async_impl<'a>(
        &'a self,
        cmd: u32,
        input: &'a [u8],
        out_size: usize,
        new_dir: NewDirAttrs,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            if crate::info_ioctl::handles(cmd) {
                let vol = self.volume()?;
                // The tree `BTRFS_IOC_TREE_SEARCH` with `tree_id` 0 searches.
                let own_id = self.tree_id.unwrap_or_else(|| vol.fs_tree_id());
                // The live root, not the one the descent into a nested
                // subvolume pinned: every write since then moved it.
                let own_root = self.fresh_root(&vol).await?;
                return crate::info_ioctl::dispatch(&vol, (own_id, own_root), cmd, input, out_size)
                    .await;
            }
            match cmd {
                BTRFS_IOC_SUBVOL_GETFLAGS if out_size != core::mem::size_of::<u64>() => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_SUBVOL_SETFLAGS
                    if out_size != 0 || input.len() != core::mem::size_of::<u64>() =>
                {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_SUBVOL_CREATE if out_size != 0 || input.len() != 4096 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_SUBVOL_CREATE_V2 if out_size != 0 || input.len() < 4096 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_SNAP_DESTROY | BTRFS_IOC_SNAP_DESTROY_V2
                    if out_size != 0 || input.len() != 4096 =>
                {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QUOTA_CTL if input.len() != 16 || out_size != 16 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QGROUP_ASSIGN if input.len() != 24 || out_size != 0 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QGROUP_CREATE if input.len() != 16 || out_size != 0 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QGROUP_LIMIT if input.len() != 48 || out_size != 48 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QUOTA_RESCAN if input.len() != 64 || out_size != 0 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QUOTA_RESCAN_STATUS if !input.is_empty() || out_size != 64 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_QUOTA_RESCAN_WAIT if !input.is_empty() || out_size != 0 => {
                    return Err(FsError::InvalidData);
                }
                BTRFS_IOC_SUBVOL_GETFLAGS
                | BTRFS_IOC_SUBVOL_SETFLAGS
                | BTRFS_IOC_SUBVOL_CREATE
                | BTRFS_IOC_SUBVOL_CREATE_V2
                | BTRFS_IOC_SNAP_DESTROY
                | BTRFS_IOC_SNAP_DESTROY_V2
                | BTRFS_IOC_QUOTA_CTL
                | BTRFS_IOC_QGROUP_ASSIGN
                | BTRFS_IOC_QGROUP_CREATE
                | BTRFS_IOC_QGROUP_LIMIT
                | BTRFS_IOC_QUOTA_RESCAN
                | BTRFS_IOC_QUOTA_RESCAN_STATUS
                | BTRFS_IOC_QUOTA_RESCAN_WAIT => {}
                _ => return Err(FsError::Unsupported),
            }
            let vol = self.volume()?;
            match cmd {
                BTRFS_IOC_SUBVOL_GETFLAGS => {
                    // Flags operate only on an explicitly mounted subvolume root.
                    if self.tree_root.is_some()
                        || self.ino != format::FIRST_FREE_OBJECTID
                        || self.inode().file_type() != FileType::Dir
                    {
                        return Err(FsError::InvalidData);
                    }
                    let flags = if vol.fs_tree_flags() & format::ROOT_SUBVOL_RDONLY != 0 {
                        BTRFS_SUBVOL_RDONLY
                    } else {
                        0
                    };
                    Ok(FsIoctlReply {
                        result: 0,
                        output: flags.to_ne_bytes().to_vec(),
                    })
                }
                BTRFS_IOC_SUBVOL_SETFLAGS => {
                    if self.tree_root.is_some()
                        || self.ino != format::FIRST_FREE_OBJECTID
                        || self.inode().file_type() != FileType::Dir
                    {
                        return Err(FsError::InvalidData);
                    }
                    let flags =
                        u64::from_ne_bytes(input.try_into().map_err(|_| FsError::InvalidData)?);
                    if flags & !BTRFS_SUBVOL_RDONLY != 0 {
                        return Err(FsError::InvalidData);
                    }
                    let mut disk_flags = vol.fs_tree_flags();
                    if flags & BTRFS_SUBVOL_RDONLY != 0 {
                        disk_flags |= format::ROOT_SUBVOL_RDONLY;
                    } else {
                        disk_flags &= !format::ROOT_SUBVOL_RDONLY;
                    }
                    // Clearing RDONLY is the point of this ioctl, so the
                    // subvolume's own flag cannot gate it; everything else
                    // that makes a filesystem unwritable does.
                    admin_op!(vol, crate::write::set_subvol_flags(&vol, disk_flags).await)?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_SUBVOL_CREATE | BTRFS_IOC_SUBVOL_CREATE_V2 => {
                    // Creation is relative to the directory fd, but only a
                    // directory in the explicitly mounted live tree is mutable.
                    if self.tree_root.is_some() || self.inode().file_type() != FileType::Dir {
                        return Err(FsError::ReadOnly);
                    }
                    let (name_offset, readonly, inherit) = if cmd == BTRFS_IOC_SUBVOL_CREATE_V2 {
                        let flags = u64::from_ne_bytes(
                            input[16..24].try_into().map_err(|_| FsError::InvalidData)?,
                        );
                        if flags & !(BTRFS_SUBVOL_RDONLY | BTRFS_SUBVOL_QGROUP_INHERIT) != 0 {
                            return Err(FsError::InvalidData);
                        }
                        (
                            56usize,
                            flags & BTRFS_SUBVOL_RDONLY != 0,
                            parse_qgroup_inherit(input, flags)?,
                        )
                    } else {
                        (8usize, false, None)
                    };
                    let raw_name = input.get(name_offset..4096).ok_or(FsError::InvalidData)?;
                    let end = raw_name
                        .iter()
                        .position(|&byte| byte == 0)
                        .ok_or(FsError::InvalidData)?;
                    let name =
                        core::str::from_utf8(&raw_name[..end]).map_err(|_| FsError::InvalidData)?;
                    let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
                    autogrow!(
                        admin,
                        vol,
                        crate::write::create_subvolume_with_qgroup(
                            &vol,
                            self.ino,
                            name,
                            readonly,
                            inherit.clone(),
                            new_dir,
                        )
                        .await
                    )?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_SNAP_DESTROY | BTRFS_IOC_SNAP_DESTROY_V2 => {
                    if self.tree_root.is_some() || self.inode().file_type() != FileType::Dir {
                        return Err(FsError::ReadOnly);
                    }
                    let (name, subvolid) = if cmd == BTRFS_IOC_SNAP_DESTROY_V2 {
                        let flags = u64::from_ne_bytes(
                            input[16..24].try_into().map_err(|_| FsError::InvalidData)?,
                        );
                        if flags & !(1 << 4) != 0 {
                            return Err(FsError::InvalidData);
                        }
                        if flags & (1 << 4) != 0 {
                            let id = u64::from_ne_bytes(
                                input[56..64].try_into().map_err(|_| FsError::InvalidData)?,
                            );
                            (None, Some(id))
                        } else {
                            (Some(parse_subvol_name(&input[56..])?), None)
                        }
                    } else {
                        (Some(parse_subvol_name(&input[8..])?), None)
                    };
                    let _path_mutation = match name.as_deref() {
                        Some(name) => narf_filesystem::begin_path_mutation(self, &[name]),
                        None => narf_filesystem::begin_path_mutation(self, &[]),
                    };
                    autogrow!(
                        admin,
                        vol,
                        crate::write::destroy_subvolume(&vol, self.ino, name.as_deref(), subvolid,)
                            .await
                    )?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_QUOTA_CTL => {
                    if self.tree_root.is_some() || self.inode().file_type() != FileType::Dir {
                        return Err(FsError::ReadOnly);
                    }
                    let command = u64::from_ne_bytes(input[0..8].try_into().unwrap());
                    match command {
                        1 => autogrow!(admin, vol, crate::write::quota_enable(&vol).await)?,
                        2 => admin_op!(vol, crate::write::quota_disable(&vol).await)?,
                        4 => autogrow!(admin, vol, crate::write::quota_enable_simple(&vol).await)?,
                        _ => return Err(FsError::InvalidData),
                    }
                    let status = match crate::write::quota_status(&vol).await {
                        Ok((flags, _)) => flags,
                        Err(FsError::NotFound) if command == 2 => 0,
                        Err(err) => return Err(err),
                    };
                    let mut output = alloc::vec![0u8; 16];
                    output[0..8].copy_from_slice(&command.to_ne_bytes());
                    output[8..16].copy_from_slice(&status.to_ne_bytes());
                    Ok(FsIoctlReply { result: 0, output })
                }
                BTRFS_IOC_QGROUP_CREATE => {
                    let create = u64::from_ne_bytes(input[0..8].try_into().unwrap());
                    let id = u64::from_ne_bytes(input[8..16].try_into().unwrap());
                    match create {
                        0 => admin_op!(vol, crate::write::qgroup_destroy_admin(&vol, id).await)?,
                        1 => autogrow!(
                            admin,
                            vol,
                            crate::write::qgroup_create_admin(&vol, id).await
                        )?,
                        _ => return Err(FsError::InvalidData),
                    }
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_QGROUP_ASSIGN => {
                    let assign = u64::from_ne_bytes(input[0..8].try_into().unwrap());
                    if assign > 1 {
                        return Err(FsError::InvalidData);
                    }
                    let src = u64::from_ne_bytes(input[8..16].try_into().unwrap());
                    let dst = u64::from_ne_bytes(input[16..24].try_into().unwrap());
                    autogrow!(
                        admin,
                        vol,
                        crate::write::qgroup_assign_admin(&vol, assign != 0, src, dst).await
                    )?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_QGROUP_LIMIT => {
                    let id = u64::from_ne_bytes(input[0..8].try_into().unwrap());
                    let mut limit = [0u64; 5];
                    for (idx, value) in limit.iter_mut().enumerate() {
                        let off = 8 + idx * 8;
                        *value = u64::from_ne_bytes(input[off..off + 8].try_into().unwrap());
                    }
                    autogrow!(
                        admin,
                        vol,
                        crate::write::qgroup_limit_admin(&vol, id, limit).await
                    )?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_QUOTA_RESCAN => {
                    if input.iter().any(|byte| *byte != 0) {
                        return Err(FsError::InvalidData);
                    }
                    autogrow!(admin, vol, crate::write::quota_rescan(&vol).await)?;
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                BTRFS_IOC_QUOTA_RESCAN_STATUS => {
                    let (flags, progress) = match crate::write::quota_status(&vol).await {
                        Ok(status) => status,
                        Err(FsError::NotFound) => (0, 0),
                        Err(err) => return Err(err),
                    };
                    let mut output = alloc::vec![0u8; 64];
                    // NARF rescans synchronously, so bit 0 (RESCAN) is clear
                    // once this call can observe the committed status.
                    output[0..8].copy_from_slice(&(flags & 2).to_ne_bytes());
                    output[8..16].copy_from_slice(&progress.to_ne_bytes());
                    Ok(FsIoctlReply { result: 0, output })
                }
                BTRFS_IOC_QUOTA_RESCAN_WAIT => {
                    // Rescans are synchronous; all prior accounting is already
                    // durable when the ioctl returns.
                    Ok(FsIoctlReply {
                        result: 0,
                        output: Vec::new(),
                    })
                }
                _ => unreachable!(),
            }
        })
    }

    fn snapshot_impl<'a>(
        &'a self,
        source: TcbArc<dyn DirOps>,
        name: &'a str,
        readonly: bool,
        inherit: Option<crate::write::QgroupInherit>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.tree_root.is_some() || self.inode().file_type() != FileType::Dir {
                return Err(FsError::ReadOnly);
            }
            // NARF's O(1) snapshot shares the source's ROOT block between two
            // root items. Linux never shares a root block (it copies the root
            // and adds a reference to each child, `btrfs_copy_root`) and never
            // treats one as shared (`btrfs_block_can_be_shared`), so a Linux
            // kernel writing either subvolume afterwards would free blocks the
            // other still uses. Never create that shape on a production root:
            // snapper/snap-pac then fail cleanly (EOPNOTSUPP, nothing
            // created) and pacman carries on.
            if !crate::write::SNAPSHOTS_LINUX_SHAPED
                && crate::rw_gate::active_profile() == crate::rw_gate::Profile::RootRw
            {
                return Err(FsError::Unsupported);
            }
            let source = source
                .as_any()
                .and_then(|a| a.downcast_ref::<BtrfsNode<B>>())
                .ok_or(FsError::CrossDevice)?;
            if source.ino != format::FIRST_FREE_OBJECTID
                || source.inode().file_type() != FileType::Dir
            {
                return Err(FsError::InvalidData);
            }
            let vol = self.volume()?;
            let source_vol = source.volume()?;
            if !TcbArc::ptr_eq(&vol, &source_vol) {
                return Err(FsError::CrossDevice);
            }
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            // Only the source's id: its live root is looked up inside the
            // administrative span. Sampled here, it could be superseded and
            // its blocks recycled by an operation staging while this one
            // waits for the transaction to close (#3941).
            let source_id = source.tree_id.unwrap_or_else(|| vol.fs_tree_id());
            autogrow!(
                admin,
                vol,
                async {
                    crate::write::create_snapshot_with_qgroup(
                        &vol,
                        self.ino,
                        source_id,
                        name,
                        readonly,
                        inherit.clone(),
                    )
                    .await
                }
                .await
            )?;
            Ok(())
        })
    }

    /// The fs-tree root this node reads from: a pinned subvolume root, or the
    /// live default fs-tree root.
    fn root(&self, vol: &BtrfsVolume<B>) -> u64 {
        // A tracked nested tree's live root, not the root the
        // descent pinned: writes through a view (or another
        // mount) move it, and the pinned root is superseded.
        match self.tree_id {
            Some(id) => vol
                .live_subvol_root(id)
                .unwrap_or_else(|| self.tree_root.unwrap_or(0)),
            None => vol.fs_tree_root().0,
        }
    }

    /// The live root this node reads from, pinned against reallocation
    /// while the pin lives; `None` for a fixed (`tree_root`) root or a
    /// subvolume no mount tracks, which are read unpinned.
    fn pin_root(&self, vol: &BtrfsVolume<B>) -> Option<crate::volume::RootPin<B>> {
        // Tracked trees (mounted or nested, #3275) pin their
        // live root; an untracked nested tree reads unpinned.
        vol.pin_live_root(self.tree_id)
    }

    /// The tree's root as of now, for a read that found a block which no
    /// longer belongs to the root it sampled (see [`btree::verify_child`]).
    async fn fresh_root(&self, vol: &BtrfsVolume<B>) -> Result<u64, FsError> {
        match self.tree_id {
            None => Ok(vol.fs_tree_root().0),
            Some(id) => match vol.live_subvol_root(id) {
                Some(root) => Ok(root),
                None => {
                    let (root_tree, _) = vol.root_tree_root();
                    Ok(crate::roots::find_root(vol, root_tree, id).await?.0)
                }
            },
        }
    }

    /// Move `old_name` to `new_name` in `new_dir`, a directory of the same
    /// filesystem, and for an inode of the same subvolume.
    async fn rename_into(
        &self,
        old_name: &str,
        new_dir: &dyn DirOps,
        new_name: &str,
        opts: RenameOpts,
    ) -> Result<(), FsError> {
        let dest = new_dir
            .as_any()
            .and_then(|a| a.downcast_ref::<BtrfsNode<B>>())
            .ok_or(FsError::CrossDevice)?;
        let _source_path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name]);
        let _destination_path_mutation = narf_filesystem::begin_path_mutation(dest, &[new_name]);
        self.rename_between(old_name, dest, new_name, opts).await
    }

    /// `btrfs_rename`: [`Self::rename_into`] with the paths marked as changing.
    async fn rename_between(
        &self,
        old_name: &str,
        dest: &Self,
        new_name: &str,
        opts: RenameOpts,
    ) -> Result<(), FsError> {
        let vol = self.write_volume()?;
        let dest_vol = dest.write_volume()?;
        if !Arc::ptr_eq(vol.core(), dest_vol.core()) {
            return Err(FsError::CrossDevice);
        }
        let one_tree = vol.fs_tree_id() == dest_vol.fs_tree_id();
        let mut victims = Vec::new();
        let result = async {
            // Also within one directory: the two names may both be
            // directories. With it held, nobody else locks two unrelated
            // directories, such as two of different subvolumes.
            let _rename = crate::volume::killable(vol.rename_lock().lock()).await?;
            let dirs = if !one_tree {
                alloc::vec![Arc::clone(&self.anchor), Arc::clone(&dest.anchor)]
            } else if dest.ino == self.ino {
                alloc::vec![Arc::clone(&self.anchor)]
            } else {
                Vec::from(self.two_dirs_in_order(&vol, dest).await?)
            };
            let mut _dir_guards = Vec::with_capacity(dirs.len());
            for dir in &dirs {
                _dir_guards.push(crate::volume::killable(dir.content_lock.lock()).await?);
            }
            let source = self.find_child(old_name).await?;
            let subvol = source.location.item_type != format::INODE_ITEM_KEY;
            // "we only allow rename subvolume link between subvolumes"
            if !one_tree && !subvol {
                return Err(FsError::CrossDevice);
            }
            let moved = self.named_anchor(&vol, old_name).await?;
            let replaced = dest.named_anchor(&dest_vol, new_name).await?;
            // `do_renameat2`'s `trap` tests, before either inode is
            // locked: one that is an ancestor of a directory held here
            // would be locked child first, against an rmdir coming down.
            // In one directory neither can be, and between two subvolumes the
            // one replaced has at least the other subvolume in it.
            if one_tree && dest.ino != self.ino {
                if let Some(moved) = &moved {
                    if crate::write::is_live_ancestor(&vol, moved.ino(), dest.ino).await? {
                        return Err(FsError::InvalidData);
                    }
                }
                if let Some(replaced) = &replaced {
                    if crate::write::is_live_ancestor(&vol, replaced.ino(), self.ino).await? {
                        return Err(FsError::Busy); // -ENOTEMPTY
                    }
                }
            }
            let mut children = sorted_anchors(moved.into_iter().chain(replaced).collect());
            // A damaged directory may name itself.
            children.retain(|child| dirs.iter().all(|dir| !Arc::ptr_eq(dir, child)));
            let mut _child_guards = Vec::with_capacity(children.len());
            for child in &children {
                _child_guards.push(crate::volume::killable(child.content_lock.lock()).await?);
            }
            victims.extend(children.iter().map(|child| child.ino()));
            if subvol {
                if !dest_vol.admits_writes() {
                    return Err(FsError::ReadOnly);
                }
                let (old, new) = ((self.ino, old_name), (dest.ino, new_name));
                autogrow!(
                    admin,
                    vol,
                    crate::write::exchange::rename_subvol(&vol, old, &dest_vol, new, opts).await
                )
            } else if dest.ino == self.ino {
                autogrow!(
                    namespace,
                    vol,
                    crate::write::rename_same_dir(&vol, self.ino, old_name, new_name, opts).await
                )
            } else {
                autogrow!(
                    namespace,
                    vol,
                    crate::write::rename_cross_dir(
                        &vol, self.ino, dest.ino, old_name, new_name, opts
                    )
                    .await
                )
            }
        }
        .await;
        // A replaced target's last link.
        dest_vol.evict_unlinked(&victims).await;
        result
    }

    /// `btrfs_rename_exchange`: `old_name` and `new_name` of `new_dir` swap what
    /// they lead to. The other directory may be in another subvolume of the
    /// filesystem when both names lead to subvolumes.
    async fn exchange_with(
        &self,
        old_name: &str,
        new_dir: &dyn DirOps,
        new_name: &str,
    ) -> Result<(), FsError> {
        let dest = new_dir
            .as_any()
            .and_then(|a| a.downcast_ref::<BtrfsNode<B>>())
            .ok_or(FsError::CrossDevice)?;
        let vol = self.write_volume()?;
        let dest_vol = dest.write_volume()?;
        if !Arc::ptr_eq(vol.core(), dest_vol.core()) {
            return Err(FsError::CrossDevice);
        }
        let _source_path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name]);
        let _destination_path_mutation = narf_filesystem::begin_path_mutation(dest, &[new_name]);
        // With the rename lock held, nobody else locks two unrelated
        // directories, such as two of different subvolumes.
        let _rename = crate::volume::killable(vol.rename_lock().lock()).await?;
        let one_tree = vol.fs_tree_id() == dest_vol.fs_tree_id();
        let dirs = if !one_tree {
            alloc::vec![Arc::clone(&self.anchor), Arc::clone(&dest.anchor)]
        } else if dest.ino == self.ino {
            alloc::vec![Arc::clone(&self.anchor)]
        } else {
            Vec::from(self.two_dirs_in_order(&vol, dest).await?)
        };
        let mut _dir_guards = Vec::with_capacity(dirs.len());
        for dir in &dirs {
            _dir_guards.push(crate::volume::killable(dir.content_lock.lock()).await?);
        }
        let subvols = [
            self.find_child(old_name).await?.location.item_type != format::INODE_ITEM_KEY,
            dest.find_child(new_name).await?.location.item_type != format::INODE_ITEM_KEY,
        ];
        if !one_tree && subvols != [true, true] {
            return Err(FsError::CrossDevice);
        }
        let moved = self.named_anchor(&vol, old_name).await?;
        let other = dest.named_anchor(&dest_vol, new_name).await?;
        // `do_renameat2`'s `trap` tests, before either inode is locked: one
        // that is an ancestor of a directory held here would be locked child
        // first, against an rmdir coming down.
        for (child, into) in [(&moved, dest.ino), (&other, self.ino)] {
            if let Some(child) = child {
                if crate::write::is_live_ancestor(&vol, child.ino(), into).await? {
                    return Err(FsError::InvalidData);
                }
            }
        }
        let children = sorted_anchors(moved.into_iter().chain(other).collect());
        let mut _child_guards = Vec::with_capacity(children.len());
        for child in &children {
            _child_guards.push(crate::volume::killable(child.content_lock.lock()).await?);
        }
        if !dest_vol.admits_writes() {
            return Err(FsError::ReadOnly);
        }
        let (old, new) = ((self.ino, old_name), (dest.ino, new_name));
        if subvols == [false, false] {
            autogrow!(
                namespace,
                vol,
                crate::write::exchange::exchange_inodes(&vol, old, new).await
            )
        } else {
            autogrow!(
                admin,
                vol,
                crate::write::exchange::exchange_subvols(&vol, old, &dest_vol, new).await
            )
        }
    }

    /// This directory's and `dest`'s anchors in the order their locks are
    /// taken: an ancestor before its descendant (Linux `lock_two_directories`),
    /// as every operation inside one directory locks it before a directory it
    /// names. By inode number alone, a rename out of a directory whose number
    /// is below its parent's locked child then parent, and deadlocked with an
    /// rmdir of that child.
    ///
    /// The caller holds the filesystem's rename lock (`s_vfs_rename_mutex`):
    /// the two stand as they are found until it lets go, and nobody else locks
    /// two unrelated directories, in this order or the other.
    async fn two_dirs_in_order(
        &self,
        vol: &BtrfsVolume<B>,
        dest: &Self,
    ) -> Result<[Arc<crate::volume::MmapAnchor>; 2], FsError> {
        let (source, dest_first) = (
            Arc::clone(&self.anchor),
            crate::write::is_live_ancestor(vol, dest.ino, self.ino).await?,
        );
        let dest = Arc::clone(&dest.anchor);
        Ok(if dest_first {
            [dest, source]
        } else {
            [source, dest]
        })
    }

    /// The anchor (and lock) of the inode `name` names in this directory, if
    /// it names one of this tree's inodes.
    pub(crate) async fn named_anchor(
        &self,
        vol: &BtrfsVolume<B>,
        name: &str,
    ) -> Result<Option<Arc<crate::volume::MmapAnchor>>, FsError> {
        let entry = match self.find_child(name).await {
            Ok(entry) => entry,
            Err(FsError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        if entry.location.item_type != format::INODE_ITEM_KEY {
            return Ok(None);
        }
        let ino = entry.location.objectid;
        let inode = vol.load_inode(ino).await?;
        Ok(Some(vol.mmap_anchor(vol.fs_tree_id(), ino, inode)))
    }

    /// Resolve a name to its directory entry via the CRC32C-hashed `DIR_ITEM`.
    async fn find_child(&self, name: &str) -> Result<BtrfsDirEntry, FsError> {
        let vol = self.volume()?;
        let key = BtrfsKey::new(
            self.ino,
            format::DIR_ITEM_KEY,
            u64::from(name_hash(name.as_bytes())),
        );
        let body = with_root_retry!(self, vol, |root| btree::find_item(&*vol, root, &key).await)?
            .ok_or(FsError::NotFound)?;
        decode_nameable_items(&body)?
            .into_iter()
            .find(|e| e.name == name)
            .ok_or(FsError::NotFound)
    }

    /// `btrfs_lookup`: resolve `name` to a node holding its inode, without
    /// waiting for a writer or a commit (Linux takes the directory's
    /// `i_rwsem` shared, which a transaction commit never holds).
    ///
    /// Each namespace operation stages atomically, so the tree shows a name
    /// before or after it, never between. What the lock used to rule out is
    /// the inode going away between the two reads here: an unlink or
    /// replacing rename plus final eviction. The anchor `load_child` takes
    /// stops an eviction that has not begun; one already past that point
    /// marked the inode evicting, so start over against the current tree.
    /// Evictions of other inodes never send a lookup back.
    async fn lookup_child(&self, name: &str) -> Result<TcbArc<BtrfsNode<B>>, FsError> {
        let vol = self.volume()?;
        let _reader = vol.begin_reader();
        let tree = self.tree_id.unwrap_or_else(|| vol.fs_tree_id());
        loop {
            let result = match self.find_child(name).await {
                Ok(entry) => self.load_child(&vol, &entry).await,
                Err(error) => Err(error),
            };
            // Only an eviction of the very inode resolved sends the lookup
            // back: its anchor came too late to stop it, and the name it
            // came by is gone or going.
            match &result {
                Ok(node) if vol.is_evicting(tree, node.ino) => {
                    vol.note_lookup_retry();
                    // Yield before retrying: the eviction this lookup
                    // is waiting out may be queued on this CPU, and a
                    // retry loop whose tree reads complete from cache
                    // never lets it run — the lookup spins, the
                    // eviction starves, and a delete that is making
                    // progress looks hung.
                    crate::write::step_break().await;
                }
                _ => return result,
            }
        }
    }

    /// Load the node named by `entry`. An `INODE_ITEM` location is an inode in
    /// this same tree; a `ROOT_ITEM` location is a nested subvolume — resolve its
    /// tree in the root tree and enter it at its root directory (inode 256).
    async fn load_child(
        &self,
        vol: &TcbArc<BtrfsVolume<B>>,
        entry: &BtrfsDirEntry,
    ) -> Result<TcbArc<BtrfsNode<B>>, FsError> {
        match entry.location.item_type {
            format::INODE_ITEM_KEY => {
                let ino = entry.child_objectid();
                let child = with_root_retry!(self, vol, |root| vol.load_inode_in(root, ino).await)?;
                // Inherit this node's tree (default or a pinned subvolume).
                match (self.tree_root, self.tree_id) {
                    (Some(root), Some(id)) => Ok(BtrfsNode::new_in_subvolume(
                        vol.self_weak.clone(),
                        root,
                        id,
                        ino,
                        child,
                    )),
                    (None, None) => Ok(BtrfsNode::new(vol.self_weak.clone(), None, ino, child)),
                    _ => Err(FsError::InvalidData),
                }
            }
            format::ROOT_ITEM_KEY => {
                let (root_tree, _) = vol.root_tree_root();
                let (subvol_root, lvl, flags) =
                    crate::roots::find_live_root(&**vol, root_tree, entry.location.objectid)
                        .await?
                        .ok_or(FsError::NotFound)?;
                // Track it live (#3275): its root follows commits
                // and mutations can take a view of its tree.
                vol.track_subvol(entry.location.objectid, subvol_root, lvl, flags);
                if vol.subvol_is_dead(entry.location.objectid) {
                    return Err(FsError::NotFound);
                }
                let ino = format::FIRST_FREE_OBJECTID;
                let child = vol.load_inode_in(subvol_root, ino).await?;
                let node = BtrfsNode::new_in_subvolume(
                    vol.self_weak.clone(),
                    subvol_root,
                    entry.location.objectid,
                    ino,
                    child,
                );
                // Deleted meanwhile, and nothing held it before this node.
                if vol.subvol_is_dropped(entry.location.objectid) {
                    return Err(FsError::NotFound);
                }
                Ok(node)
            }
            _ => Err(FsError::NotFound),
        }
    }
}

fn parse_subvol_name(raw: &[u8]) -> Result<String, FsError> {
    let end = raw
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(FsError::InvalidData)?;
    let name = core::str::from_utf8(&raw[..end]).map_err(|_| FsError::InvalidData)?;
    if name.is_empty() || name.len() > 255 || name.contains('/') {
        return Err(FsError::InvalidData);
    }
    Ok(name.into())
}

impl<B: BlockDevice + 'static> FileOps for BtrfsNode<B> {
    fn inode_flags(&self) -> u32 {
        self.inode().fs_flags()
    }

    fn forbid_first_link(&self) {
        self.anchor
            .linkable
            .store(false, core::sync::atomic::Ordering::Release);
    }

    /// For [`DirOps::link_node`], which has to know its own files.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    /// `st_rdev`. An overlay knows a whiteout by it.
    fn rdev(&self) -> u64 {
        let (major, minor) = self.inode().rdev_major_minor();
        narf_filesystem::devfs::linux_makedev(major, minor)
    }

    /// `chrdev_open`: no driver has the number of a whiteout, 0/0.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if self.stat().mode.file_type == FileType::Special && self.rdev() == 0 {
            return Err(FsError::NoDeviceAddress);
        }
        Ok(None)
    }

    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let vol = self.volume()?;
            // No operation lock: a read never waits for a writer or a commit,
            // as `btrfs_file_read_iter` never waits for a transaction. Size
            // and extents come from one root, so the read sees a whole
            // operation or none of it, and the reader guard keeps what that
            // root names on disk until it is done.
            let _reader = vol.begin_reader();
            let mut size = self
                .anchor
                .live_size
                .load(core::sync::atomic::Ordering::Acquire);
            if offset >= size {
                // If past cached EOF, check if a concurrent write or tree change grew the file.
                if let Ok(inode) = self.refresh_inode().await {
                    size = inode.size;
                }
            }
            with_root_retry!(self, vol, |root| {
                crate::extent::read_file(&vol, root, self.ino, size, offset, buf).await
            })
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // Nested-subvolume files write through a view of their
            // tree (#3275, `write_volume`). The COW write path itself
            // (`write::cow_write_file`) handles overwrite / partial / append /
            // grow of a single-regular-extent file and rejects the rest.
            let vol = self.write_volume()?;
            // Linux `inode_lock` around a buffered write.
            let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
            // Free space in pieces too short for the write's extents is used
            // only once the filesystem cannot grow: Linux allocates a chunk
            // before `find_free_extent` answers -ENOSPC, and only then does
            // `btrfs_reserve_extent` ask for less.
            let mut split = false;
            loop {
                let result = async {
                    autogrow!(
                        vol,
                        async {
                            // Invalidate before bytes move and again after: a
                            // page fill runs beside this write, and bytes it
                            // read at either epoch must not stay current once
                            // it is done. Partial errors must invalidate
                            // retained pages too.
                            let _update = self.begin_content_update(&vol);
                            let inode = self.inode();
                            let result = crate::write::cow_write_file(
                                &vol, self.ino, &inode, offset, buf, split,
                            )
                            .await;
                            self.cache_inode(vol.load_inode(self.ino).await?);
                            result
                        }
                        .await
                    )
                }
                .await;
                match result {
                    Err(FsError::NoSpace) if !split => split = true,
                    other => return other,
                }
            }
        })
    }

    /// `ftruncate`/`O_TRUNC` (`btrfs_setattr` with `ATTR_SIZE`).
    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !self.inode().is_regular() {
                return Err(FsError::Unsupported);
            }
            let vol = self.write_volume()?;
            if !vol.admits_writes() {
                return Err(FsError::ReadOnly);
            }
            // Linux `inode_lock`: the whole truncate, whose steps take the
            // volume's operation lock one at a time (`write::locked_step`).
            let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
            // The epoch, visible EOF and PTE revoke all belong to this
            // serialized mutation, before retiring its extents.
            let update = self.begin_content_update(&vol);
            let old_size = self
                .anchor
                .live_size
                .load(core::sync::atomic::Ordering::Relaxed);
            let shrinks = len < old_size;
            if shrinks {
                self.anchor
                    .live_size
                    .store(len, core::sync::atomic::Ordering::Relaxed);
                if let Err(error) = narf_filesystem::unmap_mapping_range(self, len) {
                    self.cache_inode(vol.load_inode(self.ino).await?);
                    return Err(error);
                }
            }
            let result = crate::write::truncate_file(&vol, self.ino, len).await;
            self.cache_inode(vol.load_inode(self.ino).await?);
            drop(update);
            // Twice, as `truncate_pagecache` unmaps twice: a fault that
            // passed its EOF check before the store above is not excluded by
            // any lock and may have installed a retired page since the first
            // pass.
            if shrinks {
                narf_filesystem::unmap_mapping_range(self, len)?;
            }
            result
        })
    }

    fn fallocate_modes(&self) -> u32 {
        use crate::write::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_ZERO_RANGE};
        FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE
    }

    /// `fallocate(2)` (`btrfs_fallocate`).
    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !self.inode().is_regular() {
                return Err(FsError::Unsupported);
            }
            let vol = self.write_volume()?;
            if !vol.admits_writes() {
                return Err(FsError::ReadOnly);
            }
            // Linux `inode_lock`, as for truncate: its steps take the
            // operation lock one at a time.
            let inode_lock = crate::volume::killable(self.anchor.content_lock.lock()).await?;
            {
                // Epochs as for write. A staged fallocate can change bytes
                // before returning an error, so invalidate before its first
                // stage.
                let _update = self.begin_content_update(&vol);
                let result = crate::write::fallocate_file(&vol, self.ino, mode, offset, len).await;
                self.cache_inode(vol.load_inode(self.ino).await?);
                result?;
            }
            drop(inode_lock);
            if mode & (crate::write::FALLOC_FL_PUNCH_HOLE | crate::write::FALLOC_FL_ZERO_RANGE) != 0
            {
                // The range's extents were deallocated or converted to
                // unwritten: revoke installed PTEs from its first page, or
                // a mapped page keeps serving the pre-punch bytes. A fault
                // after this point reads the new (holed/zeroed) state.
                narf_filesystem::unmap_mapping_range(
                    self,
                    (offset / narf_filesystem::PAGE_SIZE as u64)
                        * narf_filesystem::PAGE_SIZE as u64,
                )?;
            }
            Ok(())
        })
    }

    /// `fsync` and `fdatasync` (Linux `btrfs_sync_file`, whose `datasync`
    /// argument changes nothing that matters here: both log the same inode
    /// state — the file's size and the extent items naming its new data —
    /// since a device flush alone makes nothing of a written file durable:
    /// its tree nodes are on the device, but no superblock names them).
    ///
    /// The change is made durable by the tree-log
    /// ([`BtrfsVolume::fsync_file`]): a log tree holding this inode's items,
    /// named by a rewrite of the last committed superblock, and replayed at
    /// the next mount. The transaction commits only where Linux's would
    /// (`BTRFS_LOG_FORCE_COMMIT`) or where the log does not carry the change
    /// yet ([`crate::write::tree_log`]).
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // Through a view of the file's own tree: the volume a nested
            // subvolume's node holds is the mounted one's, whose tree has no
            // change of this inode to make durable. Not `write_volume`: a
            // read-only subvolume's file has nothing to write, and its
            // `fsync` succeeds.
            let vol = self.vol.upgrade().ok_or(FsError::NotFound)?;
            // `btrfs_log_inode_parent`: an inode of a deleted root is not
            // logged, the transaction is committed instead.
            if vol.subvol_is_dead(self.tree_id.unwrap_or_else(|| vol.fs_tree_id())) {
                return vol.sync_to_disk_exclusive().await;
            }
            let vol = match self.tree_id {
                Some(id) => vol.view_for_nested(id),
                None => vol,
            };
            vol.fsync_file(self.ino, &self.anchor.content_lock).await
        })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self
                .anchor
                .live_size
                .load(core::sync::atomic::Ordering::Relaxed),
            blocks: self.blocks(),
            mode: Mode {
                file_type: self.inode().file_type(),
                perms: self.inode().perms(),
            },
            // The on-disk `btrfs_timespec`, not 0 (every btrfs file claimed
            // 1970). The exact value travels in `InodeAttrs::mtime_ns`.
            mtime_cycles: narf_filesystem::wall_ns_to_cycles(self.inode().mtime_ns()),
        }
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move {
            self.refresh_inode().await?;
            Ok(self.stat())
        })
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    /// Each subvolume numbers its inodes from the start.
    fn inode_key(&self) -> narf_filesystem::InodeKey {
        narf_filesystem::InodeKey {
            dev: 0,
            space: self.anchor.tree,
            ino: self.ino,
        }
    }

    /// One identity per inode, not per open: two opens of a journal file
    /// (journald writing, `journalctl` reading) must map the same
    /// `MAP_SHARED` pages, as they share one page cache on Linux.
    fn mmap_backing_identity(&self) -> usize {
        Arc::as_ptr(&self.anchor) as *const () as usize
    }

    /// Generic-fallback mmap opt-in for regular files. The mutation
    /// surface is closed (issue #680's enumeration): bytes or length
    /// change only through `write`, `truncate` and `fallocate` on a
    /// node of this volume's trees — each bumps before it mutates —
    /// through the write engine when an inode is destroyed (a final
    /// `unlink`, a rename whose destination is destroyed, both bump
    /// there), or at `create`, which bumps the new inode's key.
    /// Inode numbers and tree ids are given once while the
    /// filesystem is mounted, and COW guarantees a write never
    /// mutates a shared extent in place, so no path changes one
    /// file's bytes under another file's key. Every node of one
    /// inode reports the same value, so a mutation through any one
    /// open invalidates pages retained through any other.
    /// Non-regular files stay on the conservative `None` behaviour.
    fn mmap_cache_generation(&self) -> Option<u64> {
        if !self.inode().is_regular() {
            return None;
        }
        let vol = self.volume().ok()?;
        let (tree, ino) = self.generation_key(&vol);
        Some(vol.cache_generation(tree, ino))
    }

    fn owners(&self) -> (u32, u32) {
        let inode = self.inode();
        (inode.uid, inode.gid)
    }

    /// `chown`/`fchown` (`btrfs_setattr` with `ATTR_UID|ATTR_GID`): a
    /// non-directory loses `S_ISUID`, and `S_ISGID` when group-executable
    /// (`should_remove_suid`); ctime moves.
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(self.change_attrs(crate::write::AttrChange {
            uid: Some(uid),
            gid: Some(gid),
            ..Default::default()
        }))
    }

    /// `chmod`/`fchmod`: the permission and special bits; the file type in
    /// `S_IFMT` never changes. ctime moves. Then, as `btrfs_setattr` ends
    /// with `posix_acl_chmod`, the access ACL follows the new mode.
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(self.chmod(perms))
    }

    /// `utimensat`/`futimens` (`None` = `UTIME_OMIT`). ctime moves.
    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(self.change_attrs(crate::write::AttrChange {
            atime_ns,
            mtime_ns,
            ..Default::default()
        }))
    }

    /// Synchronous callers (overlayfs copy-up) cannot await: drive the
    /// update by spinning, which is safe from inside an executor poll where
    /// `block_on` is not. The update completes without waiting unless
    /// another CPU is mid-operation on this filesystem.
    fn set_times(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        narf_filesystem::wait_sync(self.set_times_async(atime_ns, mtime_ns))
    }

    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        _arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.ioctl_async_impl(cmd, input, out_size, SUBVOL_ROOT_ATTRS)
    }

    fn statx_async<'a>(&'a self, _flags: u32, _mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move {
            self.refresh_inode().await?;
            let ts = |seconds, nanoseconds| FsStatxTimestamp {
                seconds,
                nanoseconds,
            };
            let (rdev_major, rdev_minor) = self.inode().rdev_major_minor();
            Ok(FsStatx {
                mask: STATX_BASIC_STATS | STATX_BTIME,
                block_size: self.volume().map(|v| v.sectorsize()).unwrap_or(4096),
                nlink: self.inode().nlink,
                uid: self.inode().uid,
                gid: self.inode().gid,
                mode: (self.inode().mode & 0xffff) as u16,
                ino: self.ino,
                size: self
                    .anchor
                    .live_size
                    .load(core::sync::atomic::Ordering::Relaxed),
                blocks: self.blocks(),
                // `btrfs_getattr`: each timespec as stored, otime as btime.
                atime: ts(self.inode().atime_sec, self.inode().atime_nsec),
                btime: ts(self.inode().otime_sec, self.inode().otime_nsec),
                ctime: ts(self.inode().ctime_sec, self.inode().ctime_nsec),
                mtime: ts(self.inode().mtime_sec, self.inode().mtime_nsec),
                rdev_major,
                rdev_minor,
                ..FsStatx::default()
            })
        })
    }

    /// `btrfs_xattr_handlers`: the two POSIX ACL names go through
    /// [`Self::set_acl`] (`btrfs_set_acl`, which ignores `XATTR_CREATE` /
    /// `XATTR_REPLACE` as `do_set_acl` does); every other name is stored as
    /// given.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ty) = narf_filesystem::AclType::from_xattr_name(name) {
                return self.set_acl(ty, Some(value)).await;
            }
            let vol = self.write_volume()?;
            crate::write::check_xattr_size(&vol, name, value)?;
            let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
            autogrow!(
                vol,
                crate::write::set_xattr_item(&vol, self.ino, name, value, flags).await
            )
        })
    }

    /// `vfs_remove_acl` → `btrfs_set_acl(NULL)` for an ACL name (absent is
    /// not an error); `ENODATA` for any other absent name.
    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ty) = narf_filesystem::AclType::from_xattr_name(name) {
                return self.set_acl(ty, None).await;
            }
            let vol = self.write_volume()?;
            let _inode = crate::volume::killable(self.anchor.content_lock.lock()).await?;
            autogrow!(
                vol,
                crate::write::remove_xattr_item(&vol, self.ino, name).await
            )
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let vol = self.volume()?;
            // XATTR_ITEM shares the DIR_ITEM key scheme: keyed by the CRC32C
            // hash of the attribute name.
            let key = BtrfsKey::new(
                self.ino,
                format::XATTR_ITEM_KEY,
                u64::from(name_hash(name.as_bytes())),
            );
            let body = with_root_retry!(self, vol, |root| btree::find_item(&*vol, root, &key)
                .await)?
            .ok_or(FsError::NotFound)?;
            decode_nameable_items(&body)?
                .into_iter()
                .find(|e| e.name == name)
                .map(|e| e.value)
                .ok_or(FsError::NotFound)
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let vol = self.volume()?;
            let items = with_root_retry!(self, vol, |root| {
                btree::collect_for(&*vol, root, self.ino, format::XATTR_ITEM_KEY).await
            })?;
            // Linux listxattr format: NUL-terminated names concatenated.
            let mut out = Vec::new();
            for (_key, body) in &items {
                for entry in decode_nameable_items(body)? {
                    out.extend_from_slice(entry.name.as_bytes());
                    out.push(0);
                }
            }
            Ok(out)
        })
    }
}

impl<B: BlockDevice + 'static> DirOps for BtrfsNode<B> {
    fn dir_inode_flags(&self) -> u32 {
        self.inode().fs_flags()
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        <Self as FileOps>::inode_key(self)
    }

    /// A directory's `fsync`/`syncfs` makes every returned write durable, as
    /// a file's does (see [`FileOps::fsync`] above): `sync(2)`, `syncfs` on a
    /// directory fd and `fsync` of a directory after a rename all land here.
    /// `fdatasync` of a directory is no weaker: its entries are metadata,
    /// and they are durable only once committed.
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let vol = self.vol.upgrade().ok_or(FsError::NotFound)?;
            vol.sync_to_disk_exclusive().await
        })
    }

    /// `syncfs(2)`, and the generic `sync(2)` / pre-shutdown sync of every
    /// mounted filesystem: commit the running transaction, write the
    /// superblock (pre-flush, FUA primary, mirrors), then flush once more so
    /// the mirror copies are durable too before the caller powers off.
    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let vol = self.vol.upgrade().ok_or(FsError::NotFound)?;
            vol.sync_fs().await
        })
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            self.vol.as_ptr() as *const () as usize,
            self.tree_id.unwrap_or(0),
            self.ino,
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Lookups are async (tree reads), but the synchronous VFS API must
        // still resolve real entries: OverlayFS consults its lower layers
        // through it (the session-writable root over a read-only btrfs root),
        // as do bind-mount source resolution and exec path checks. In a
        // system call the wait parks the task ([`narf_filesystem::wait_sync`]):
        // spinning here once held a CPU whose own tasks the lock it waited
        // for had been handed to, and the filesystem stopped.
        //
        // The VFS walks call `try_lookup`, which reports a failure as such;
        // this `Option` form is for callers that only ask whether a name
        // resolves.
        self.try_lookup(name).ok()
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }

    /// `btrfs_lookup`'s outcomes: the node, `NotFound` for a name the tree
    /// does not hold, or the error that stopped the lookup — `Io` from the
    /// device or for a damaged block, `Interrupted` when this task was killed
    /// while it waited, `InvalidData` for items that contradict each other.
    /// Only `NotFound` may become a negative dentry.
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        narf_filesystem::wait_sync(self.lookup_async(name))
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        narf_filesystem::wait_sync(self.lookup_dir_async(name))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.lookup_child(name).await? as TcbArc<dyn FileOps>) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let node = self.lookup_child(name).await?;
            if !node.inode().is_dir() {
                return Err(FsError::NotFound);
            }
            Ok(node as TcbArc<dyn DirOps>)
        })
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let vol = self.volume()?;
            // DIR_INDEX gives stable readdir order.
            let items = with_root_retry!(self, vol, |root| {
                btree::collect_for(&*vol, root, self.ino, format::DIR_INDEX_KEY).await
            })?;
            // `cursor` counts the entries shown, as the caller does: a name
            // left out must not shift the ones after it.
            let mut out = Vec::new();
            let mut skip = cursor;
            for (_key, body) in &items {
                for entry in decode_nameable_items(body)? {
                    if out.len() == max {
                        return Ok(out);
                    }
                    if skip > 0 {
                        skip -= 1;
                        continue;
                    }
                    out.push((entry.name.clone(), entry.file_type()));
                }
            }
            Ok(out)
        })
    }

    /// `btrfs_real_readdir`: the position of an entry is its `DIR_INDEX` key
    /// offset — assigned once when the name is linked, never reused, and
    /// untouched by the unlink of any other name — so the walk resumes at
    /// `(ino, DIR_INDEX, pos)` and an unlink between two reads cannot shift
    /// what is left. An entry's `next` is its index + 1 (`ctx->pos++` after
    /// `dir_emit`); after the last entry the position becomes `INT_MAX`
    /// (`LLONG_MAX` once indexes reach it), Linux's guard against returning
    /// entries created after the listing reached its end.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            const INT_MAX: u64 = i32::MAX as u64;
            let vol = self.volume()?;
            let mut from = pos.max(DIR_POS_FIRST);
            loop {
                let (items, more) = with_root_retry!(self, vol, |root| {
                    btree::collect_range(&*vol, root, self.ino, format::DIR_INDEX_KEY, from, max)
                        .await
                })?;
                let last = items.len();
                let mut out = Vec::with_capacity(last);
                for (n, (key, body)) in items.iter().enumerate() {
                    let next = if n + 1 == last && !more {
                        if key.offset.saturating_add(1) >= INT_MAX {
                            DIR_POS_MAX
                        } else {
                            INT_MAX
                        }
                    } else {
                        key.offset.saturating_add(1).min(DIR_POS_MAX)
                    };
                    for entry in decode_nameable_items(body)? {
                        out.push(ReaddirEntry {
                            name: entry.name.clone(),
                            file_type: entry.file_type(),
                            next,
                        });
                    }
                }
                // Nothing to show for a stretch of names that cannot be shown:
                // an empty answer would end the listing there.
                match items.last() {
                    Some((key, _)) if out.is_empty() && more => {
                        from = key.offset.saturating_add(1);
                    }
                    _ => return Ok(out),
                }
            }
        })
    }

    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        _arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.ioctl_async_impl(cmd, input, out_size, SUBVOL_ROOT_ATTRS)
    }

    fn ioctl_new_dir_async<'a>(
        &'a self,
        cmd: u32,
        _arg: u64,
        input: &'a [u8],
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.ioctl_async_impl(cmd, input, 0, attrs)
    }

    fn snapshot_async<'a>(
        &'a self,
        source: TcbArc<dyn DirOps>,
        name: &'a str,
        readonly: bool,
    ) -> FsFuture<'a, ()> {
        self.snapshot_impl(source, name, readonly, None)
    }

    fn snapshot_with_quota_async<'a>(
        &'a self,
        source: TcbArc<dyn DirOps>,
        name: &'a str,
        readonly: bool,
        quota: FsQuotaInherit,
    ) -> FsFuture<'a, ()> {
        self.snapshot_impl(
            source,
            name,
            readonly,
            Some(crate::write::QgroupInherit {
                flags: quota.flags,
                parents: quota.parents,
                limit: quota.limit,
            }),
        )
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_with_attrs(name, 0o644, 0, 0)
    }

    /// `btrfs_create`: the inode item has its owner and mode before a
    /// directory entry names it.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            // Nested-subvolume directories write through a view of
            // their tree (#3275, `write_volume`).
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: []);
            autogrow!(
                namespace,
                vol,
                async {
                    let (ino, inode) =
                        crate::write::create_file(&vol, self.ino, name, perms, (uid, gid)).await?;
                    vol.bump_cache_generation(vol.fs_tree_id(), ino);
                    // Pin before releasing the locks: another task may immediately
                    // unlink the new name, but this returned handle must survive.
                    Ok(self.child_node(ino, inode) as TcbArc<dyn FileOps>)
                }
                .await
            )
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            let mut victims = Vec::new();
            let result = async {
                namespace_locks!(vol, dir: self, children: [(self, name)] => victims);
                autogrow!(
                    namespace,
                    vol,
                    crate::write::unlink_file(&vol, self.ino, name).await
                )
            }
            .await;
            // The last link gone and no handle held: this is the final iput.
            vol.evict_unlinked(&victims).await;
            result
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        self.mkdir_with_attrs(name, SUBVOL_ROOT_ATTRS)
    }

    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: []);
            autogrow!(
                namespace,
                vol,
                async {
                    let (ino, inode) = crate::write::mkdir_dir(&vol, self.ino, name, attrs).await?;
                    Ok(self.child_node(ino, inode) as TcbArc<dyn DirOps>)
                }
                .await
            )
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            let mut victims = Vec::new();
            let result = async {
                namespace_locks!(vol, dir: self, children: [(self, name)] => victims);
                autogrow!(
                    namespace,
                    vol,
                    crate::write::rmdir_dir(&vol, self.ino, name).await
                )
            }
            .await;
            vol.evict_unlinked(&victims).await;
            result
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            self.rename_between(old_name, self, new_name, RenameOpts::default())
                .await
        })
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        if flags == RENAME_EXCHANGE {
            return Box::pin(self.exchange_with(old_name, new_dir, new_name));
        }
        if flags & !RENAME_NOREPLACE != 0 {
            return Box::pin(async { Err(FsError::Unsupported) });
        }
        let opts = RenameOpts {
            noreplace: flags & RENAME_NOREPLACE != 0,
            whiteout: None,
        };
        Box::pin(self.rename_into(old_name, new_dir, new_name, opts))
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    /// `btrfs_rename` with `RENAME_WHITEOUT`.
    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        let opts = RenameOpts {
            noreplace,
            whiteout: Some(owner),
        };
        Box::pin(self.rename_into(old_name, new_dir, new_name, opts))
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[new_name]);
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: [(self, old_name)]);
            autogrow!(
                namespace,
                vol,
                crate::write::link_node(&vol, self.ino, self.ino, old_name, new_name).await
            )
        })
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let dest = new_dir
                .as_any()
                .and_then(|a| a.downcast_ref::<BtrfsNode<B>>())
                .ok_or(FsError::CrossDevice)?;
            // Hard links do not cross subvolume trees (#3275).
            if dest.tree_id != self.tree_id {
                return Err(FsError::CrossDevice);
            }
            let vol = self.write_volume()?;
            let dest_vol = dest.volume()?;
            if !Arc::ptr_eq(vol.core(), dest_vol.core()) {
                return Err(FsError::CrossDevice);
            }
            let _path_mutation = narf_filesystem::begin_path_mutation(dest, &[new_name]);
            if dest.ino == self.ino {
                namespace_locks!(vol, dir: self, children: [(self, old_name)]);
                return autogrow!(
                    namespace,
                    vol,
                    crate::write::link_node(&vol, self.ino, dest.ino, old_name, new_name).await
                );
            }
            // Two directories, so ordered as a rename's are.
            let _rename = crate::volume::killable(vol.rename_lock().lock()).await?;
            let dirs = self.two_dirs_in_order(&vol, dest).await?;
            let mut _dir_guards = Vec::with_capacity(dirs.len());
            for dir in &dirs {
                _dir_guards.push(crate::volume::killable(dir.content_lock.lock()).await?);
            }
            let Some(linked) = self.named_anchor(&vol, old_name).await? else {
                return Err(FsError::NotFound);
            };
            // Refused before it is locked: a directory may be an ancestor of
            // one held here.
            if vol.load_inode(linked.ino()).await?.is_dir() {
                return Err(FsError::OperationNotPermitted);
            }
            let _linked = crate::volume::killable(linked.content_lock.lock()).await?;
            autogrow!(
                namespace,
                vol,
                crate::write::link_node(&vol, self.ino, dest.ino, old_name, new_name).await
            )
        })
    }

    /// `linkat(2)` of an open file: `vfs_link`, then `btrfs_link`.
    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            use core::sync::atomic::Ordering;
            let source = node
                .as_any()
                .and_then(|any| any.downcast_ref::<BtrfsNode<B>>())
                .ok_or(FsError::CrossDevice)?;
            // Not to another filesystem, nor to another subvolume of this one.
            let (own, theirs) = (self.volume()?, source.volume()?);
            if !Arc::ptr_eq(own.core(), theirs.core())
                || self.generation_key(&own).0 != source.generation_key(&theirs).0
            {
                return Err(FsError::CrossDevice);
            }
            if source.inode().is_dir() {
                return Err(FsError::OperationNotPermitted);
            }
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: []);
            let _linked = crate::volume::killable(source.anchor.content_lock.lock()).await?;
            autogrow!(
                namespace,
                vol,
                async {
                    let linkable = source.anchor.linkable.load(Ordering::Acquire);
                    let _update = source.begin_inode_update();
                    let linked =
                        crate::write::link_inode(&vol, source.ino, self.ino, name, linkable)
                            .await?;
                    source.cache_inode(linked);
                    source.anchor.linkable.store(false, Ordering::Release);
                    Ok(())
                }
                .await
            )
        })
    }

    fn supports_tmpfile(&self) -> bool {
        true
    }

    /// `btrfs_tmpfile`: a file under an orphan item, which the last close
    /// evicts unless [`Self::link_node`] gave it a name.
    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let vol = self.write_volume()?;
            autogrow!(
                namespace,
                vol,
                async {
                    let perms = (mode & 0o7777) as u16;
                    let (ino, inode) =
                        crate::write::create_tmpfile(&vol, self.ino, perms, (uid, gid)).await?;
                    let tree = vol.fs_tree_id();
                    vol.bump_cache_generation(tree, ino);
                    // Held before the orphan is noted: nothing evicts it now.
                    let node = self.child_node(ino, inode);
                    node.anchor
                        .linkable
                        .store(true, core::sync::atomic::Ordering::Release);
                    vol.note_orphan(tree, ino);
                    Ok(node as TcbArc<dyn FileOps>)
                }
                .await
            )
        })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.symlink_with_owner(name, target, 0, 0)
    }

    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: []);
            autogrow!(
                namespace,
                vol,
                async {
                    let (ino, inode) =
                        crate::write::symlink_node(&vol, self.ino, name, target, (uid, gid))
                            .await?;
                    Ok(self.child_node(ino, inode) as TcbArc<dyn FileOps>)
                }
                .await
            )
        })
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, file_type, rdev, 0o600, 0, 0)
    }

    /// `btrfs_mknod`.
    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            // Map the VFS file type to the mode's `S_IF*` bits and the on-disk
            // `BTRFS_FT_*` directory-entry type.
            let (ifmt, ft) = match file_type {
                FileType::Special => (0o020000, format::FT_CHRDEV), // S_IFCHR
                FileType::Block => (0o060000, format::FT_BLKDEV),   // S_IFBLK
                FileType::Fifo => (0o010000, format::FT_FIFO),      // S_IFIFO
                FileType::Socket => (0o140000, format::FT_SOCK),    // S_IFSOCK
                _ => return Err(FsError::Unsupported),
            };
            let mode = ifmt | u32::from(perms & 0o7777);
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            // `rdev` arrives as the packed userspace `dev_t`; btrfs stores the raw
            // kernel `dev_t`. FIFOs carry no device number.
            let kdev = if rdev == 0 {
                0
            } else {
                glibc_to_kernel_dev(rdev)
            };
            let vol = self.write_volume()?;
            namespace_locks!(vol, dir: self, children: []);
            autogrow!(
                namespace,
                vol,
                async {
                    let owner = (uid, gid);
                    let (ino, inode) =
                        crate::write::mknod_node(&vol, self.ino, name, mode, ft, kdev, owner)
                            .await?;
                    Ok(self.child_node(ino, inode) as TcbArc<dyn FileOps>)
                }
                .await
            )
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, FileType::Socket, 0, perms, uid, gid)
    }

    fn dir_mode(&self) -> u16 {
        self.inode().perms()
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        FileOps::set_times_async(self, atime_ns, mtime_ns)
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        <Self as FileOps>::set_perms(self, perms)
    }

    fn dir_owners(&self) -> (u32, u32) {
        (self.inode().uid, self.inode().gid)
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        <Self as FileOps>::set_owners(self, uid, gid)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory inode's on-disk mtime. Without it every btrfs directory
    /// stat'd as the epoch, so fontconfig judged each font cache stale and
    /// rescanned every font on application start.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.inode().mtime_ns()
    }

    /// `btrfs_get_acl(dir, ACL_TYPE_DEFAULT)` for the create path's
    /// `posix_acl_create` (`btrfs_new_inode_prepare`). btrfs stores the ACL
    /// as its `system.posix_acl_default` xattr item in the uapi format, so
    /// the item's value is the blob the VFS decodes.
    ///
    /// Without it nothing created in a btrfs directory inherited its
    /// default ACL: every system journal journald rotated into
    /// `/var/log/journal/<id>` came out without the `group:wheel` /
    /// `group:adm` read entries tmpfiles' default ACL hands down.
    fn default_acl(&self) -> Option<Vec<u8>> {
        narf_filesystem::wait_sync(<Self as FileOps>::get_xattr(
            self,
            narf_filesystem::XATTR_NAME_POSIX_ACL_DEFAULT,
        ))
        .ok()
    }

    /// The directory's own xattr store, which is the inode's — the same
    /// items [`FileOps::set_xattr`] writes, ACL names included. `mkdir`
    /// stores a new directory's inherited access and default ACLs here
    /// (`btrfs_init_inode_security`); answering `Unsupported` dropped them.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        <Self as FileOps>::set_xattr(self, name, value, flags)
    }

    /// Linux's btrfs serves a directory's xattrs with the same handlers as
    /// a file's. This is what `acl_of_dir` reads for `may_create` /
    /// `may_delete`: answering `Unsupported` made every btrfs directory's
    /// access ACL invisible to them.
    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        <Self as FileOps>::get_xattr(self, name)
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        <Self as FileOps>::list_xattr(self)
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        <Self as FileOps>::remove_xattr(self, name)
    }
}

impl<B: BlockDevice + 'static> BtrfsVolume<B> {
    async fn reconfigure_impl(
        &self,
        sb_flags: u64,
        sb_mask: u64,
        options: &str,
    ) -> Result<(), FsError> {
        use narf_filesystem::sb_flags::RDONLY;
        let mut want_ro = (sb_mask & RDONLY != 0).then_some(sb_flags & RDONLY != 0);
        for option in options.split(',') {
            match option {
                "ro" => want_ro = Some(true),
                "rw" => want_ro = Some(false),
                _ => {}
            }
        }
        let rest: alloc::vec::Vec<&str> = options
            .split(',')
            .filter(|o| !o.is_empty() && *o != "ro" && *o != "rw")
            .collect();
        let mut parsed = crate::mount_opts::parse(&rest.join(","))?;
        // Boxed out of line: the remount sub-futures are large, and built
        // inline for `mount_wait` (whose `Box::pin` poll LLVM inlines into
        // the caller) they made this future's poll frame 11,112 bytes, over
        // the 8 KiB kernel stack-frame budget. See `crate::out_of_line`.
        // `btrfs_check_options`, on what the mount has and what it is given.
        crate::mount_opts::MountOptions {
            nologreplay: parsed.nologreplay || self.mount_options().nologreplay,
            ..Default::default()
        }
        .check(want_ro.unwrap_or_else(|| self.is_read_only()))?;
        match want_ro {
            Some(true) if !self.is_read_only() => {
                narf_filesystem::fs_registry::mount_wait(boxed!(self.remount_read_only()))?;
            }
            Some(false) if self.is_read_only() => {
                let this = self.self_weak.upgrade().ok_or(FsError::NotFound)?;
                narf_filesystem::fs_registry::mount_wait(boxed!(this.ensure_sharing_checked()))?;
                narf_filesystem::fs_registry::mount_wait(boxed!(this.remount_read_write()))?;
            }
            _ => {}
        }
        let current = self.mount_options();
        // `btrfs_info_to_ctx`: a remount starts from the mounted options,
        // so anything it does not name — `ssd` (asked for or
        // device-derived), `commit=`, `compress=`, ... — stays in force
        // and in `show_options` instead of silently dropping out of the
        // rendering while the behaviour continues.
        parsed.inherit_from(&current);
        parsed.subvol = current.subvol;
        parsed.read_only = self.is_read_only();
        self.set_mount_options(parsed);
        Ok(())
    }
}

impl<B: BlockDevice + 'static> FsInstance for BtrfsVolume<B> {
    /// Every mount is a view of its own, of one `fs_info`.
    fn inode_identity(&self) -> usize {
        Arc::as_ptr(self.core()) as *const () as usize
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        let inode = self.root_inode().expect("btrfs root inode cached at mount");
        // `None` = mounted subvolume, resolved dynamically so a COW write's new
        // fs-tree root is observed by subsequent reads.
        BtrfsNode::new(
            self.self_weak.clone(),
            None,
            format::FIRST_FREE_OBJECTID,
            inode,
        ) as TcbArc<dyn DirOps>
    }

    fn name(&self) -> &str {
        "btrfs"
    }

    /// `btrfs_statfs`: the big-endian words of the filesystem UUID folded
    /// in pairs, with the subvolume's root id mixed in so subvolumes differ
    /// (the mounted subvolume's; a nested subvolume below it reports the
    /// same here).
    fn statfs_fsid(&self) -> Option<u64> {
        let fsid = self.fsid();
        let word = |i: usize| u32::from_be_bytes(fsid[i..i + 4].try_into().unwrap_or([0; 4]));
        let root = self.mounted_subvol_id();
        let val0 = word(0) ^ word(8) ^ (root >> 32) as u32;
        let val1 = word(4) ^ word(12) ^ root as u32;
        Some(u64::from(val0) | (u64::from(val1) << 32))
    }

    /// `statfs` (Linux `btrfs_statfs`): the device size over the data
    /// profile's copies; free, everything the space infos do not hold in
    /// use less the global reserve; available, what the data block groups
    /// still hold plus what new data chunks could take of the unallocated
    /// device space ([`crate::space_info::statfs_blocks`]). Read from the
    /// block groups of the last commit, so a deletion shows once the commit
    /// that frees its extents publishes. `f_files` and `f_ffree` are 0, as
    /// btrfs has no inode table to count.
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async move {
            let block_size = self.sectorsize();
            let report = crate::space_info::report(self).await?;
            let (blocks, blocks_free, blocks_available) =
                crate::space_info::statfs_blocks(&report, block_size.max(1).trailing_zeros());
            Ok(FsStat {
                blocks,
                blocks_free,
                blocks_available,
                files: 0,
                files_free: 0,
                block_size,
                name_len: 255,
                fragment_size: block_size,
            })
        })
    }

    /// A volume the write-safety gate (or the disk policy) made read-only is
    /// read-only for every mount of it: the VFS then refuses writes with
    /// EROFS and reports `ro` in mountinfo.
    fn always_read_only(&self) -> bool {
        self.is_read_only()
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        self.reconfigure_sb(0, 0, options)
    }

    /// `mount -o remount` (Linux `btrfs_reconfigure`). `systemd-remount-fs`
    /// remounts `/` with its fstab options (`subvol=/@,compress=zstd:1`, ...)
    /// and `systemd-shutdown` remounts it `ro` before poweroff. Accept what a
    /// mount accepts; like Linux, `subvol=`/`subvolid=` cannot change on
    /// remount and are ignored, everything else replaces the recorded run-time
    /// options. `SB_RDONLY` flipping on (in `sb_flags`, or `ro` in the data)
    /// commits and makes the filesystem read-only (`btrfs_remount_ro`);
    /// flipping off makes it writable again (`btrfs_remount_rw`), refused
    /// with `ReadOnly` where a read-write mount would be (disk policy,
    /// write-safety gate, an aborted transaction).
    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        narf_filesystem::wait_sync(self.reconfigure_sb_async(sb_flags, sb_mask, options))
    }

    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        Box::pin(self.reconfigure_impl(sb_flags, sb_mask, options))
    }

    fn show_options(&self) -> alloc::string::String {
        let options = self.mount_options();
        let mut out = options.render();
        let id = self.mounted_subvol_id();
        out.push_str(&alloc::format!(",subvolid={id}"));
        // `btrfs_show_options`: `subvol=` is the mounted subvolume's path,
        // however the mount selected it.
        if let Some(path) = self.mounted_subvol_path() {
            out.push_str(&alloc::format!(",subvol={path}"));
        }
        out
    }

    /// `btrfs_show_devname`: the filesystem's device.
    fn show_devname(&self) -> Option<alloc::string::String> {
        self.device_name()
    }

    /// The mount's root is the subvolume's root directory, which mountinfo
    /// names by the subvolume's path (`/@`).
    fn show_root(&self) -> alloc::string::String {
        self.mounted_subvol_path()
            .unwrap_or_else(|| alloc::string::String::from("/"))
    }
}
