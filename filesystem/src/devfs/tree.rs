// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The directories of devtmpfs, and what programs do to them.
//!
//! In Linux the kernel makes a node in devtmpfs once, when a device is added,
//! and takes it away when the device goes, if it is still there. Between the
//! two it is a node like any other, in a tmpfs: root gives it another name,
//! puts it into another directory, exchanges or removes it.
//!
//! Here a driver answers which nodes it has whenever it is asked (a *view*, a
//! [`DirOps`] that only looks up and lists). A [`DynamicDirectory`] is the
//! directory that programs see. It has the path of the view whose nodes it
//! shows, the nodes that programs put into it, and the names at which the view
//! has a node that is no longer there ([`Names::gone`]). A device that got
//! another name is a [`MovedDevice`], which finds the driver's node by its
//! first name. A directory of the kernel that gets another name takes along
//! what is in it now ([`Leaving`]) and stands for no view any more; its old name
//! comes back when the kernel adds a device below it ([`node_added`]).

use super::*;
use crate::tcb_map::{list_locked, TcbSet};
use alloc::collections::BTreeSet;
use core::sync::atomic::AtomicBool;
use narf_lib::tcb_arena::TcbWeak;

#[derive(Clone)]
enum DynamicNode {
    Node(Arc<MknodNode>),
    Symlink {
        target: ArenaString,
        inode: u64,
    },
    Directory(TcbArc<DynamicDirectory>),
    /// A device of the kernel that is not where the kernel made it.
    Device(TcbArc<MovedDevice>),
}

impl DynamicNode {
    fn file_type(&self) -> FileType {
        match self {
            DynamicNode::Node(node) => node.metadata.lock().file_type,
            DynamicNode::Symlink { .. } => FileType::Symlink,
            DynamicNode::Directory(_) => FileType::Dir,
            DynamicNode::Device(device) => device.remains.metadata.lock().file_type,
        }
    }

    fn is_dir(&self) -> bool {
        matches!(self, DynamicNode::Directory(_))
    }

    /// The node, if it is no directory.
    fn file(self) -> Option<TcbArc<dyn FileOps>> {
        match self {
            DynamicNode::Node(node) => Some(TcbArc::new(MknodFile { node })),
            DynamicNode::Symlink { target, inode } => {
                Some(TcbArc::new(DevSymlink { target, inode }))
            }
            DynamicNode::Directory(_) => None,
            DynamicNode::Device(device) => Some(device.file()),
        }
    }
}

/// A device of the kernel under another name than its own.
struct MovedDevice {
    /// Where the kernel has it, below `/dev`.
    path: ArenaString,
    /// What is left when the driver has it no more. Linux keeps such a node,
    /// and an open of it is `ENXIO`.
    remains: Arc<MknodNode>,
}

impl MovedDevice {
    fn node(path: ArenaString, inode: u64, metadata: MknodMetadata) -> DynamicNode {
        let metadata = IrqSafeSpinLock::new(metadata);
        DynamicNode::Device(TcbArc::new(Self {
            path,
            remains: Arc::new(MknodNode { inode, metadata }),
        }))
    }

    fn file(&self) -> TcbArc<dyn FileOps> {
        let (dir, name) = split(&self.path);
        let rdev = self.remains.metadata.lock().rdev;
        let node = view_at(dir).and_then(|view| view.lookup(name));
        node.filter(|node| node.rdev() == rdev).unwrap_or_else(|| {
            TcbArc::new(MknodFile {
                node: self.remains.clone(),
            })
        })
    }
}

/// The names of a directory.
#[derive(Default)]
struct Names {
    /// What programs made or put here.
    here: TcbMap<ArenaString, DynamicNode>,
    /// Names that the view of the directory has a node for, but which was
    /// renamed or removed, or gave way to one that is `here`.
    gone: TcbSet<ArenaString>,
}

impl Names {
    /// What has `name`, and whether that is `kernel`, the node that the view
    /// has for it.
    fn find(&self, name: &str, kernel: &Option<DynamicNode>) -> Option<(DynamicNode, bool)> {
        if let Some(node) = self.here.get(name) {
            return Some((node.clone(), false));
        }
        let kernel = kernel.as_ref().filter(|_| !self.gone.contains(name))?;
        Some((kernel.clone(), true))
    }

    /// Nothing has `name` from now on, which `kernel` says that the view has.
    fn take(&mut self, name: &str, kernel: bool) -> Option<DynamicNode> {
        if kernel {
            KERNEL_NAMES_CHANGED.store(true, Ordering::Release);
            self.gone.insert(name.into());
        }
        self.here.remove(name)
    }

    /// `node` has `name` from now on. `path` is that of the view.
    fn put(&mut self, name: &str, node: DynamicNode, path: Option<&ArenaString>, kernel: bool) {
        self.take(name, kernel);
        if let (DynamicNode::Device(device), Some(path), true) = (&node, path, kernel) {
            if device.path == below(path, name) {
                // Back where it was.
                self.gone.remove(name);
                return;
            }
        }
        self.here.insert(name.into(), node);
    }
}

/// What a directory itself knows of a name.
enum Own {
    Node(DynamicNode),
    Gone,
    /// As the view says, if there is one.
    AsViewed,
}

/// A directory of devtmpfs.
pub struct DynamicDirectory {
    inode: u64,
    owners: (u32, u32),
    perms: IrqSafeSpinLock<u16>,
    names: IrqSafeSpinLock<Names>,
    this: TcbWeak<DynamicDirectory>,
    /// The directory that has this one, `None` for the root. Changes under
    /// [`TREE`].
    parent: IrqSafeSpinLock<Option<TcbWeak<DynamicDirectory>>>,
    /// Has no name any more, and takes none (`IS_DEADDIR`). Changes with
    /// `names` locked.
    removed: AtomicBool,
    /// The path below `/dev` of the view whose nodes are here. `None` where a
    /// program made the directory or gave it another name. Changes under
    /// [`TREE`].
    view: IrqSafeSpinLock<Option<ArenaString>>,
}

/// Before the locks of the names of two directories, in either order, and
/// before those of a directory and of one in it. It has the role of
/// `s_vfs_rename_mutex`.
static TREE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The directory that shows each view, by the path of the view. Nothing else is
/// locked with it held.
static VIEWED: IrqSafeSpinLock<TcbMap<ArenaString, TcbArc<DynamicDirectory>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Whether a node of the kernel was ever renamed or removed.
static KERNEL_NAMES_CHANGED: AtomicBool = AtomicBool::new(false);

/// Whether [`node_added`] and [`node_removed`] have anything to do.
pub(crate) fn follows_devices() -> bool {
    KERNEL_NAMES_CHANGED.load(Ordering::Acquire)
}

impl core::fmt::Debug for DynamicDirectory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DynamicDirectory")
            .field("inode", &self.inode)
            .finish_non_exhaustive()
    }
}

/// The path of `name` in the directory `dir`, both below `/dev`.
fn below(dir: &str, name: &str) -> ArenaString {
    let mut path = ArenaString::copy_from_str(dir);
    if !dir.is_empty() {
        path.push('/');
    }
    path.push_str(name);
    path
}

/// The directory and the name of a path below `/dev`.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// The view at `path`, as the drivers have it.
fn view_at(path: &str) -> Option<TcbArc<dyn DirOps>> {
    let mut view: TcbArc<dyn DirOps> = TcbArc::new(KernelRoot);
    for name in path.split('/').filter(|name| !name.is_empty()) {
        view = view.lookup_dir(name)?;
    }
    Some(view)
}

/// The directory that shows the view at `path`, if there is a view.
fn viewed(path: &str, parent: &TcbWeak<DynamicDirectory>) -> Option<TcbArc<DynamicDirectory>> {
    let view = view_at(path)?;
    let known = VIEWED.lock().get(path).cloned();
    Some(known.unwrap_or_else(|| show(path, &*view, Some(parent.clone()))))
}

fn show(
    path: &str,
    view: &dyn DirOps,
    parent: Option<TcbWeak<DynamicDirectory>>,
) -> TcbArc<DynamicDirectory> {
    let inode = match view.ino() {
        0 => named_inode(path, 3),
        inode => inode,
    };
    let (perms, owners) = (view.dir_mode(), view.dir_owners());
    let made = DynamicDirectory::new(inode, perms, owners, parent, Some(path.into()));
    let mut viewed = VIEWED.lock();
    viewed.get_or_insert(path.into(), made).clone()
}

/// The root of devtmpfs.
pub(super) fn root() -> TcbArc<DynamicDirectory> {
    let known = VIEWED.lock().get("").cloned();
    known.unwrap_or_else(|| show("", &KernelRoot, None))
}

/// The directory that shows the view at `path`, if anybody looked at it yet.
pub(crate) fn directory_of(path: &str) -> Option<TcbArc<DynamicDirectory>> {
    VIEWED.lock().get(path).cloned()
}

/// Forget what programs did (test isolation).
pub(super) fn reset_for_test() {
    // Freed with the lock free.
    let _viewed = core::mem::take(&mut *VIEWED.lock());
}

/// Whether `node` is directory `of` or one that `of` is somewhere below. The
/// caller holds [`TREE`].
fn is_above(node: &DynamicNode, of: &DynamicDirectory) -> bool {
    let DynamicNode::Directory(top) = node else {
        return false;
    };
    let mut at = Some(of.this.clone());
    while let Some(dir) = at.take().and_then(|dir| dir.upgrade()) {
        if TcbArc::ptr_eq(&dir, top) {
            return true;
        }
        at = dir.parent.lock().clone();
    }
    false
}

async fn read_link(node: &dyn FileOps) -> Option<ArenaString> {
    let size = usize::try_from(node.stat().size).ok()?;
    let mut target = alloc::vec![0; size.min(4096)];
    let read = node.read(0, &mut target).await.ok()?;
    let target = core::str::from_utf8(target.get(..read)?).ok()?;
    Some(target.into())
}

impl DynamicDirectory {
    fn new(
        inode: u64,
        perms: u16,
        owners: (u32, u32),
        parent: Option<TcbWeak<DynamicDirectory>>,
        view: Option<ArenaString>,
    ) -> TcbArc<Self> {
        // Whoever looks first may be a driver.
        narf_lib::sync::with_shared_alloc(|| {
            TcbArc::new_cyclic(|this| Self {
                inode,
                owners,
                perms: IrqSafeSpinLock::new(perms & 0o7777),
                names: IrqSafeSpinLock::new(Names::default()),
                this: this.clone(),
                parent: IrqSafeSpinLock::new(parent),
                removed: AtomicBool::new(false),
                view: IrqSafeSpinLock::new(view),
            })
        })
    }

    /// A directory that `parent` gets, which shows no view.
    fn empty_in(parent: &TcbWeak<Self>, perms: u16) -> TcbArc<Self> {
        let inode = NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed);
        Self::new(inode, perms, (0, 0), Some(parent.clone()), None)
    }

    fn path(&self) -> Option<ArenaString> {
        self.view.lock().clone()
    }

    fn view(&self) -> Option<TcbArc<dyn DirOps>> {
        let path = self.path()?;
        view_at(&path)
    }

    fn own(&self, name: &str) -> Own {
        let names = self.names.lock();
        match names.here.get(name) {
            Some(node) => Own::Node(node.clone()),
            None if names.gone.contains(name) => Own::Gone,
            None => Own::AsViewed,
        }
    }

    /// Whether the view has a node for `name`, and a directory. It may be gone.
    fn viewed_kind(&self, name: &str) -> Option<bool> {
        let view = self.view()?;
        if view.lookup(name).is_some() {
            return Some(false);
        }
        view.lookup_dir(name).map(|_| true)
    }

    /// Forget that `name` is gone if the view does not have it either, so that
    /// the next device of that name is there.
    fn forget_if_unviewed(&self, name: &str) {
        if self.viewed_kind(name).is_none() {
            self.names.lock().gone.remove(name);
        }
    }

    fn file(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        match self.own(name) {
            Own::Node(DynamicNode::Node(node)) => {
                // One that a program made ahead of the driver, with the number
                // that the device has.
                let made = *node.metadata.lock();
                let driver = (self.view().filter(|_| made.rdev != 0))
                    .and_then(|view| view.lookup(name))
                    .filter(|driver| {
                        driver.rdev() == made.rdev && driver.stat().mode.file_type == made.file_type
                    });
                driver.or_else(|| DynamicNode::Node(node).file())
            }
            Own::Node(node) => node.file(),
            Own::Gone => {
                self.forget_if_unviewed(name);
                None
            }
            Own::AsViewed => self.view()?.lookup(name),
        }
    }

    fn directory(&self, name: &str) -> Option<TcbArc<Self>> {
        match self.own(name) {
            Own::Node(DynamicNode::Directory(dir)) => Some(dir),
            Own::Node(_) => None,
            Own::Gone => {
                self.forget_if_unviewed(name);
                None
            }
            Own::AsViewed => {
                let path = self.path()?;
                viewed(&below(&path, name), &self.this)
            }
        }
    }

    /// `viewed`, what the view lists, as it is after what programs did.
    fn listed(&self, mut viewed: Vec<(String, FileType)>) -> Vec<(String, FileType)> {
        let own = list_locked(
            &self.names,
            |names| names.here.len() + names.gone.len(),
            |names, out| {
                let here = names.here.iter();
                out.extend(
                    here.map(|(name, node)| (String::from(name.as_str()), Some(node.file_type()))),
                );
                let gone = names.gone.iter();
                out.extend(gone.map(|name| (String::from(name.as_str()), None)));
            },
        )
        .unwrap_or_default();
        let known: BTreeSet<&str> = own.iter().map(|(name, _)| name.as_str()).collect();
        viewed.retain(|(name, _)| !known.contains(name.as_str()));
        drop(known);
        viewed.extend(
            own.into_iter()
                .filter_map(|(name, kind)| Some((name, kind?))),
        );
        viewed
    }

    fn all(&self) -> Vec<(String, FileType)> {
        let viewed = self.view().map(|view| view.enumerate(0, usize::MAX));
        self.listed(viewed.unwrap_or_default())
    }

    /// Give `node` the free name `name`.
    fn insert(&self, name: &str, node: DynamicNode) -> Result<(), FsError> {
        if !valid_leaf_name(name) {
            return Err(FsError::InvalidPath);
        }
        let viewed = self.viewed_kind(name).is_some();
        let mut names = self.names.lock();
        if self.removed.load(Ordering::Acquire) {
            return Err(FsError::NotFound);
        }
        if names.here.contains_key(name) || (viewed && !names.gone.contains(name)) {
            return Err(FsError::Busy);
        }
        names.here.insert(name.into(), node);
        Ok(())
    }

    fn make_node(
        &self,
        name: &str,
        metadata: MknodMetadata,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let node = Arc::new(MknodNode {
            inode: NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed),
            metadata: IrqSafeSpinLock::new(metadata),
        });
        self.insert(name, DynamicNode::Node(node.clone()))?;
        Ok(TcbArc::new(MknodFile { node }))
    }

    fn make_symlink(&self, name: &str, target: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        let inode = NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed);
        let target = ArenaString::copy_from_str(target);
        let node = DynamicNode::Symlink {
            target: target.clone(),
            inode,
        };
        self.insert(name, node)?;
        Ok(TcbArc::new(DevSymlink { target, inode }))
    }

    fn make_dir(&self, name: &str, perms: u16) -> Result<TcbArc<Self>, FsError> {
        let dir = Self::empty_in(&self.this, perms);
        self.insert(name, DynamicNode::Directory(dir.clone()))?;
        Ok(dir)
    }

    /// `shmem_unlink`.
    fn remove_file(&self, name: &str) -> Result<(), FsError> {
        let viewed = self.viewed_kind(name);
        // Goes once the lock, which keeps interrupts off, is free.
        let _node;
        let mut names = self.names.lock();
        match names.here.get(name) {
            Some(node) if node.is_dir() => return Err(FsError::Busy),
            Some(_) => {}
            None if names.gone.contains(name) => return Err(FsError::NotFound),
            None => match viewed {
                Some(false) => {}
                Some(true) => return Err(FsError::Busy),
                None => return Err(FsError::NotFound),
            },
        }
        _node = names.take(name, viewed.is_some());
        Ok(())
    }

    /// `shmem_rmdir`.
    fn remove_dir(&self, name: &str) -> Result<(), FsError> {
        let viewed = self.viewed_kind(name).is_some();
        let Some(dir) = self.directory(name) else {
            return Err(if self.file(name).is_some() {
                FsError::InvalidPath
            } else {
                FsError::NotFound
            });
        };
        let lists = !dir.all().is_empty();
        let _tree = TREE.lock();
        let mut names = self.names.lock();
        let is_it = match names.here.get(name) {
            Some(DynamicNode::Directory(here)) => TcbArc::ptr_eq(here, &dir),
            Some(_) => false,
            None => viewed && !names.gone.contains(name),
        };
        if !is_it {
            return Err(FsError::NotFound);
        }
        // `TREE` keeps the two as they are, the one above the other.
        dir.retire(lists, 1)?;
        names.take(name, viewed);
        Ok(())
    }

    /// Have this directory, which is empty unless the view `lists` a node, take
    /// no name any more. The caller holds [`TREE`] and the names of one
    /// directory above, or of two (`nesting`).
    fn retire(&self, lists: bool, nesting: u8) -> Result<(), FsError> {
        let names = self.names.lock_nested(nesting);
        if lists || !names.here.is_empty() {
            return Err(FsError::Busy);
        }
        self.removed.store(true, Ordering::Release);
        drop(names);
        let path = self.view.lock().take();
        if let Some(path) = path {
            VIEWED.lock().remove(&path);
        }
        Ok(())
    }

    /// The node that the view has for `name`, as one that can go elsewhere.
    async fn kernel_node(&self, name: &str) -> Option<DynamicNode> {
        let path = below(&self.path()?, name);
        let file = self.view()?.lookup(name);
        let Some(file) = file else {
            return viewed(&path, &self.this).map(DynamicNode::Directory);
        };
        let mode = file.stat().mode;
        let inode = file.ino();
        if mode.file_type == FileType::Symlink {
            let target = read_link(&*file).await?;
            return Some(DynamicNode::Symlink { target, inode });
        }
        let (uid, gid) = file.owners();
        let metadata = MknodMetadata {
            file_type: mode.file_type,
            rdev: file.rdev(),
            perms: mode.perms,
            uid,
            gid,
        };
        Some(MovedDevice::node(path, inode, metadata))
    }

    /// Drop the symlinks whose target `leads` there, and have the view's nodes
    /// of the names back, and of `freed`.
    pub(crate) fn drop_symlinks(&self, leads: impl Fn(&str) -> bool, freed: &[&str]) {
        let mut names = self.names.lock();
        let Names { here, gone } = &mut *names;
        here.retain(|name, node| {
            let dead = matches!(&*node, DynamicNode::Symlink { target, .. } if leads(target));
            if dead {
                gone.remove(name);
            }
            !dead
        });
        for name in freed {
            gone.remove(*name);
        }
    }
}

/// A directory of the kernel that gets another name, and those below it. It
/// takes along the nodes that it has now, and the view gets another directory,
/// which has none of them.
struct Leaving {
    dir: TcbArc<DynamicDirectory>,
    path: ArenaString,
    nodes: Vec<(String, DynamicNode)>,
    /// For the nodes that the view has from now on, at the old name.
    next: TcbArc<DynamicDirectory>,
}

impl Leaving {
    /// What has to be done for `node` to leave directory `parent`.
    async fn of(node: Option<&DynamicNode>, parent: &TcbWeak<DynamicDirectory>) -> Vec<Self> {
        let mut all = Vec::new();
        let mut todo = Vec::new();
        if let Some(DynamicNode::Directory(dir)) = node {
            todo.push((dir.clone(), parent.clone()));
        }
        while let Some((dir, parent)) = todo.pop() {
            let Some(path) = dir.path() else {
                continue;
            };
            let listed = view_at(&path).map(|view| view.enumerate(0, usize::MAX));
            let next = DynamicDirectory::empty_in(&parent, 0o755);
            *next.view.lock() = Some(path.clone());
            let mut nodes = Vec::new();
            for (name, _) in listed.unwrap_or_default() {
                next.names.lock().gone.insert(name.as_str().into());
                let Some(node) = dir.kernel_node(&name).await else {
                    continue;
                };
                if let DynamicNode::Directory(inner) = &node {
                    todo.push((inner.clone(), next.this.clone()));
                }
                nodes.push((name, node));
            }
            all.push(Self {
                dir,
                path,
                nodes,
                next,
            });
        }
        all
    }

    /// The caller holds [`TREE`] and the names of the directories between which
    /// the outermost of `all` moves. No other rename can hold a directory below.
    fn commit(all: Vec<Self>) {
        for Self {
            dir,
            path,
            nodes,
            next,
        } in all
        {
            let mut names = dir.names.lock_nested(2);
            for (name, node) in nodes {
                if !names.here.contains_key(name.as_str()) && !names.gone.contains(name.as_str()) {
                    names.here.insert(name.as_str().into(), node);
                }
            }
            *dir.view.lock() = None;
            names.gone.clear();
            drop(names);
            VIEWED.lock().insert(path, next);
        }
    }
}

/// `shmem_rename2`, which devtmpfs has with `CONFIG_TMPFS`: `RENAME_NOREPLACE`,
/// `RENAME_EXCHANGE` and, with the user and group of `whiteout`,
/// `RENAME_WHITEOUT`.
async fn rename_into(
    from: &DynamicDirectory,
    old_name: &str,
    new_dir: &dyn DirOps,
    new_name: &str,
    flags: u32,
    whiteout: Option<(u32, u32)>,
) -> Result<(), FsError> {
    let to = new_dir.devtmpfs_dir().ok_or(FsError::CrossDevice)?;
    if !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE) {
        return Err(FsError::Unsupported);
    }
    if !valid_leaf_name(new_name) {
        return Err(FsError::InvalidPath);
    }
    let kernel_old = from.kernel_node(old_name).await;
    let kernel_new = to.kernel_node(new_name).await;
    let leaving_old = Leaving::of(kernel_old.as_ref(), &from.this).await;
    let leaving_new = if flags == RENAME_EXCHANGE {
        Leaving::of(kernel_new.as_ref(), &to.this).await
    } else {
        Vec::new()
    };
    let new_lists = match &kernel_new {
        Some(DynamicNode::Directory(dir)) => !dir.all().is_empty(),
        _ => false,
    };
    // `shmem_whiteout`, with no lock held.
    let whiteout = whiteout.map(|(uid, gid)| {
        let metadata = MknodMetadata {
            file_type: FileType::Special,
            rdev: 0,
            perms: 0,
            uid,
            gid,
        };
        DynamicNode::Node(Arc::new(MknodNode {
            inode: NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed),
            metadata: IrqSafeSpinLock::new(metadata),
        }))
    });
    let rename = Rename {
        from,
        old_name,
        kernel_old,
        leaving_old,
        to: &to,
        new_name,
        kernel_new,
        leaving_new,
        new_lists,
    };
    rename.commit(flags, whiteout)
}

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;

/// A rename, with everything that it asked the drivers before the locks.
struct Rename<'a> {
    from: &'a DynamicDirectory,
    old_name: &'a str,
    /// What the views have at the two names. Either may be gone.
    kernel_old: Option<DynamicNode>,
    leaving_old: Vec<Leaving>,
    to: &'a DynamicDirectory,
    new_name: &'a str,
    kernel_new: Option<DynamicNode>,
    leaving_new: Vec<Leaving>,
    /// `kernel_new` is a directory with something in it.
    new_lists: bool,
}

impl Rename<'_> {
    fn commit(self, flags: u32, whiteout: Option<DynamicNode>) -> Result<(), FsError> {
        let Self {
            from,
            old_name,
            kernel_old,
            leaving_old,
            to,
            new_name,
            kernel_new,
            leaving_new,
            new_lists,
        } = self;
        // Goes once the locks, which keep interrupts off, are free.
        let _gone;
        let _tree = TREE.lock();
        let one_dir = core::ptr::eq(from, to);
        let mut source = from.names.lock();
        // `TREE` lets no other rename take the two the other way round.
        let mut target = (!one_dir).then(|| to.names.lock_nested(1));
        let (moved, old_is_kernel) =
            (source.find(old_name, &kernel_old)).ok_or(FsError::NotFound)?;
        if one_dir && old_name == new_name {
            return if flags == RENAME_NOREPLACE {
                Err(FsError::AlreadyExists)
            } else {
                Ok(())
            };
        }
        let names: &Names = match &target {
            Some(target) => target,
            None => &source,
        };
        let there = names.find(new_name, &kernel_new);
        if is_above(&moved, to) {
            return Err(FsError::InvalidPath);
        }
        let (from_path, to_path) = (from.path(), to.path());
        let (viewed_old, viewed_new) = (kernel_old.is_some(), kernel_new.is_some());
        let adopt = |node: &DynamicNode, by: &DynamicDirectory| {
            if let DynamicNode::Directory(dir) = node {
                *dir.parent.lock() = Some(by.this.clone());
            }
        };
        if flags == RENAME_EXCHANGE {
            let (there, new_is_kernel) = there.ok_or(FsError::NotFound)?;
            if is_above(&there, from) {
                return Err(FsError::InvalidPath);
            }
            if old_is_kernel {
                Leaving::commit(leaving_old);
            }
            if new_is_kernel {
                Leaving::commit(leaving_new);
            }
            adopt(&there, from);
            adopt(&moved, to);
            source.put(old_name, there, from_path.as_ref(), viewed_old);
            let names: &mut Names = match &mut target {
                Some(target) => target,
                None => &mut source,
            };
            names.put(new_name, moved, to_path.as_ref(), viewed_new);
            _gone = None;
            return Ok(());
        }
        if there.is_some() && flags == RENAME_NOREPLACE {
            return Err(FsError::AlreadyExists);
        }
        if to.removed.load(Ordering::Acquire) {
            return Err(FsError::NotFound);
        }
        if let Some((there, new_is_kernel)) = &there {
            if there.is_dir() != moved.is_dir() || is_above(there, from) {
                return Err(FsError::Busy);
            }
            if let DynamicNode::Directory(dir) = there {
                dir.retire(*new_is_kernel && new_lists, 2)?;
            }
        }
        if old_is_kernel {
            Leaving::commit(leaving_old);
        }
        adopt(&moved, to);
        source.take(old_name, viewed_old);
        let names: &mut Names = match &mut target {
            Some(target) => target,
            None => &mut source,
        };
        names.put(new_name, moved, to_path.as_ref(), viewed_new);
        if let Some(whiteout) = whiteout {
            source.put(old_name, whiteout, from_path.as_ref(), viewed_old);
        }
        _gone = there;
        Ok(())
    }
}

/// `devtmpfs_create_node`: the device with `rdev` is there, which the kernel
/// calls `path`. A node that a program has put there stays (`EEXIST`).
pub(crate) fn node_added(path: &str, file_type: FileType, rdev: u64) {
    let (above, name) = split(path);
    let mut dir = root();
    // `create_path`.
    for part in above.split('/').filter(|part| !part.is_empty()) {
        if matches!(dir.own(part), Own::Gone) {
            dir.names.lock().gone.remove(part);
        }
        let next = (dir.directory(part)).map_or_else(|| dir.make_dir(part, 0o755), Ok);
        let Ok(next) = next else {
            return;
        };
        dir = next;
    }
    if dir.path().is_some_and(|of| *of == *above) {
        dir.names.lock().gone.remove(name);
        return;
    }
    // Another directory took the place of the one that shows the node.
    let node = narf_lib::sync::with_shared_alloc(|| {
        let inode = device_inode(rdev, if file_type == FileType::Block { 2 } else { 1 });
        MovedDevice::node(path.into(), inode, MknodMetadata::device(file_type, rdev))
    });
    let _ = dir.insert(name, node);
}

/// `devtmpfs_delete_node`: the device that the kernel calls `path` goes. Its
/// node goes along if it is there; under another name it stays.
pub(crate) fn node_removed(path: &str) {
    let (above, name) = split(path);
    let mut dir = root();
    for part in above.split('/').filter(|part| !part.is_empty()) {
        let Some(next) = dir.directory(part) else {
            return;
        };
        dir = next;
    }
    // Goes once the lock is free.
    let _node;
    let mut names = dir.names.lock();
    let is_it = matches!(names.here.get(name), Some(DynamicNode::Device(device))
        if *device.path == *path);
    _node = if is_it { names.here.remove(name) } else { None };
}

impl DirOps for DynamicDirectory {
    fn ino(&self) -> u64 {
        self.inode
    }

    fn dir_mode(&self) -> u16 {
        *self.perms.lock()
    }

    fn set_dir_mode(&self, perms: u16) {
        *self.perms.lock() = perms & 0o7777;
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.owners
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.file(name)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.directory(name).map(|dir| dir as TcbArc<dyn DirOps>)
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        match (self.own(name), self.view()) {
            (Own::AsViewed, Some(view)) => view.try_lookup(name),
            _ => self.file(name).ok_or(FsError::NotFound),
        }
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        self.lookup_dir(name).ok_or(FsError::NotFound)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            match (self.own(name), self.view()) {
                (Own::AsViewed, Some(view)) => view.lookup_async(name).await,
                _ => self.file(name).ok_or(FsError::NotFound),
            }
        })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(self.all().into_iter().map(|(name, file_type)| DirEntry {
            name: alloc::borrow::Cow::Owned(name),
            file_type,
        }))
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        // In pages of what is left of the two sources, not of each.
        self.all().into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let viewed = match self.view() {
                Some(view) => match view.enumerate_async(0, usize::MAX).await {
                    Ok(entries) => entries,
                    // A view without an async listing still has a sync one.
                    Err(FsError::Unsupported) => view.enumerate(0, usize::MAX),
                    Err(error) => return Err(error),
                },
                None => Vec::new(),
            };
            let all = self.listed(viewed);
            Ok(all.into_iter().skip(cursor).take(max).collect())
        })
    }

    /// udev makes the nodes of a coldplug with it (Linux `shmem_mknod`). A
    /// FIFO or a file is not made here: the caller falls back to a plain file.
    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            if !matches!(file_type, FileType::Special | FileType::Block) {
                return Err(FsError::Unsupported);
            }
            // The caller's mode and owners follow (`DirOps::mknod_with_attrs`).
            self.make_node(name, MknodMetadata::device(file_type, rdev))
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
        Box::pin(async move {
            let metadata = MknodMetadata {
                file_type: FileType::Socket,
                rdev: 0,
                perms: perms & 0o7777,
                uid,
                gid,
            };
            self.make_node(name, metadata)
        })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let result = self.make_symlink(name, target);
        Box::pin(async move { result })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let result = self.make_dir(name, 0o755);
        Box::pin(async move { result.map(|dir| dir as TcbArc<dyn DirOps>) })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = self.remove_file(name);
        Box::pin(async move { result })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = self.remove_dir(name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(rename_into(self, old_name, self, new_name, 0, None))
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(rename_into(self, old_name, new_dir, new_name, flags, None))
    }

    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        let (flags, whiteout) = (u32::from(noreplace), Some(owner));
        Box::pin(rename_into(
            self, old_name, new_dir, new_name, flags, whiteout,
        ))
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    fn devtmpfs_dir(&self) -> Option<TcbArc<DynamicDirectory>> {
        self.this.upgrade()
    }
}

#[cfg(feature = "kernel-test")]
mod tests;
