// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The debugfs entry tree: directories, show/store files, binary files and
//! symlinks that drivers create under `/sys/kernel/debug` without writing
//! their own `DirOps`/`FileOps` (Linux `fs/debugfs/inode.c`
//! `debugfs_create_dir` / `debugfs_create_file` / `debugfs_create_symlink`
//! / `debugfs_remove_recursive`, with `fs/seq_file.c::single_open`'s show
//! callback for text files).
//!
//! Every node takes its inode number from [`super::alloc_ino`] when it is
//! created (Linux `debugfs_get_inode` → `get_next_ino()`), so a node keeps
//! its number while it exists and a recreated one gets a fresh number.
//!
//! Several owners can share one directory: [`DebugDir::dir`] returns the
//! existing directory of that name or creates it (DRM core and the Intel
//! HDCP module both fill `dri/<device>/`). An owner whose entries follow
//! live state that changes after boot (cards, connectors) registers a
//! refresh hook on a directory ([`DebugDir::set_refresh`]); the hooks run,
//! without any tree lock held, before the VFS looks a name up in or lists
//! that directory, and bring the owner's entries up to date with the
//! idempotent builder calls below.

use crate::tcb_map::ArenaString;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::task::Poll;
use narf_lib::sync::{
    lock_with_spare, shared_arc, shared_box, snapshot_pre_reserved, IrqSafeSpinLock,
};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_scheduler::callback_gate::CallbackGate;
use narf_scheduler::domain_scope::NestedDomainScope;

use crate::published::{self, Published};
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// A text file's show callback (`single_open`'s `show(struct seq_file *)`)
/// as the file keeps it: the file's text, or the read's error.
pub type ShowFn = dyn Fn() -> Result<String, FsError> + Send + Sync;
/// A show callback that waits (on hardware, on a driver's service pass).
pub type ShowAsyncFn = dyn Fn() -> FsFuture<'static, String> + Send + Sync;
/// A write handler: takes the whole written buffer; success consumes it.
pub type StoreFn = dyn Fn(&[u8]) -> Result<(), FsError> + Send + Sync;
/// A binary file's positioned read (`file_operations.read` with `*ppos`).
pub type ReadAtFn = dyn Fn(u64, &mut [u8]) -> Result<usize, FsError> + Send + Sync;
/// A binary file's positioned write; the bytes it took.
pub type WriteAtFn = dyn Fn(u64, &[u8]) -> Result<usize, FsError> + Send + Sync;

/// Takes the whole content of a binary file.
pub type CaptureFn = dyn Fn() -> FsFuture<'static, Vec<u8>> + Send + Sync;

enum Show {
    Sync(Box<ShowFn>),
    Async(Box<ShowAsyncFn>),
}

enum Body {
    /// A `single_open` text file: rendered on a read at offset 0, later
    /// offsets continue that rendering.
    Text {
        show: Option<Show>,
        store: Option<Arc<StoreFn>>,
    },
    /// A positioned binary file.
    Binary {
        read: Arc<ReadAtFn>,
        write: Option<Arc<WriteAtFn>>,
    },
    /// A binary file taken whole, as a text file is rendered.
    Capture(Box<CaptureFn>),
}

/// A file to create with [`DebugDir::create_file`]: its mode (Linux
/// debugfs files are usually root-only, 0400 or 0600; DRM's are 0444), its
/// `st_size` and how it reads and writes.
pub struct DebugFile {
    mode: u16,
    size: u64,
    /// See [`DebugFile::at_open`].
    at_open: bool,
    body: Body,
}

impl core::fmt::Debug for DebugFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DebugFile")
            .field("mode", &self.mode)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl DebugFile {
    /// A text file rendered by `show` (`debugfs_create_file` with a
    /// `DEFINE_SHOW_ATTRIBUTE` fops). Writes fail unless [`Self::store`]
    /// adds a handler.
    pub fn show<F>(mode: u16, show: F) -> Self
    where
        F: Fn(&mut String) -> Result<(), FsError> + Send + Sync + 'static,
    {
        let show = Published::new(show);
        Self {
            mode,
            size: 0,
            at_open: false,
            body: Body::Text {
                show: Some(Show::Sync(shared_box(move || {
                    show.text(|show| {
                        let mut text = String::new();
                        show(&mut text)?;
                        Ok(text)
                    })
                }))),
                store: None,
            },
        }
    }

    /// A text file whose show waits.
    pub fn show_async<F>(mode: u16, show: F) -> Self
    where
        F: Fn() -> FsFuture<'static, String> + Send + Sync + 'static,
    {
        let show = Published::new(show);
        Self {
            mode,
            size: 0,
            at_open: false,
            body: Body::Text {
                show: Some(Show::Async(shared_box(move || {
                    show.text_async(|show| show())
                }))),
                store: None,
            },
        }
    }

    /// A write-only file (a show-less fops with `.write`); reads fail.
    pub fn store_only<F>(mode: u16, store: F) -> Self
    where
        F: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
    {
        Self {
            mode,
            size: 0,
            at_open: false,
            body: Body::Text {
                show: None,
                store: Some(published::store(store)),
            },
        }
    }

    /// A binary file of `size` bytes read through `read`
    /// (`debugfs_create_file_size`).
    pub fn binary<F>(mode: u16, size: u64, read: F) -> Self
    where
        F: Fn(u64, &mut [u8]) -> Result<usize, FsError> + Send + Sync + 'static,
    {
        Self {
            mode,
            size,
            at_open: false,
            body: Body::Binary {
                read: published::read(read),
                write: None,
            },
        }
    }

    /// A binary file with an `open` that fills a buffer and a `read` from it.
    /// `capture` runs on a read at offset 0, and may wait. Later offsets
    /// continue what it took.
    pub fn capture<F>(mode: u16, capture: F) -> Self
    where
        F: Fn() -> FsFuture<'static, Vec<u8>> + Send + Sync + 'static,
    {
        let capture = Published::new(capture);
        Self {
            mode,
            size: 0,
            at_open: false,
            body: Body::Capture(shared_box(move || capture.bytes_async(|capture| capture()))),
        }
    }

    /// A file of [`Self::show`] whose text is made when it is opened, and stays what it
    /// was then for that open (an `.open` that keeps the text in `private_data`).
    pub fn at_open(mut self) -> Self {
        self.at_open = true;
        self
    }

    /// Give a text file a write handler.
    pub fn store<F>(mut self, store: F) -> Self
    where
        F: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
    {
        if let Body::Text { store: slot, .. } = &mut self.body {
            *slot = Some(published::store(store));
        }
        self
    }

    /// Give a binary file a positioned write handler.
    pub fn write_at<F>(mut self, write: F) -> Self
    where
        F: Fn(u64, &[u8]) -> Result<usize, FsError> + Send + Sync + 'static,
    {
        if let Body::Binary { write: slot, .. } = &mut self.body {
            *slot = Some(published::write(write));
        }
        self
    }
}

struct FileNode {
    ino: u64,
    mode: u16,
    size: u64,
    at_open: bool,
    /// Who is in a callback of `body` (`debugfs_fsdata::active_users`).
    gate: CallbackGate,
    body: Body,
}

/// What an open file answers once it is removed (`debugfs_file_get`).
const REMOVED: FsError = FsError::Io(narf_block::BlockError::IOError);

impl FileNode {
    /// Run `call`, a callback of the file. Its removal waits for that.
    fn run<R>(&self, call: impl FnOnce() -> Result<R, FsError>) -> Result<R, FsError> {
        self.gate.run(call).unwrap_or(Err(REMOVED))
    }
}

struct SymlinkNode {
    ino: u64,
    target: ArenaString,
}

/// A refresh hook (see [`DebugDir::set_refresh`]) and the protection domain
/// that set it, where it runs: what it creates is published from there.
type Refresh = (fn(), Option<narf_lib::id::DomainId>);

pub(super) struct DirNode {
    ino: u64,
    entries: IrqSafeSpinLock<TcbVec<(ArenaString, Node)>>,
    refresh: IrqSafeSpinLock<TcbVec<(&'static str, Refresh)>>,
}

#[derive(Clone)]
enum Node {
    Dir(Arc<DirNode>),
    File(Arc<FileNode>),
    Symlink(Arc<SymlinkNode>),
    /// A hand-written subtree ([`DebugDir::mount`], [`super::register_dir`]).
    Mounted(TcbArc<dyn DirOps>),
}

impl Node {
    fn file_type(&self) -> FileType {
        match self {
            Node::Dir(_) | Node::Mounted(_) => FileType::Dir,
            Node::File(_) => FileType::File,
            Node::Symlink(_) => FileType::Symlink,
        }
    }
    fn ino(&self) -> u64 {
        match self {
            Node::Dir(d) => d.ino,
            Node::File(f) => f.ino,
            Node::Symlink(s) => s.ino,
            Node::Mounted(m) => m.ino(),
        }
    }
}

impl Node {
    /// Let no callback here or below begin any more (`__debugfs_file_removed`).
    fn close(&self) {
        match self {
            Node::File(file) => file.gate.close(),
            Node::Dir(dir) => dir.for_nodes(Node::close),
            Node::Symlink(_) | Node::Mounted(_) => {}
        }
    }

    /// Wait for those that run, but for the caller's own.
    fn drain(&self) {
        match self {
            Node::File(file) => {
                file.gate.close_and_wait();
            }
            Node::Dir(dir) => dir.for_nodes(Node::drain),
            Node::Symlink(_) | Node::Mounted(_) => {}
        }
    }
}

impl DirNode {
    /// Call `f` for each entry, with no lock held.
    fn for_nodes(&self, f: fn(&Node)) {
        let mut next = 0;
        loop {
            let node = self.entries.lock().get(next).map(|(_, node)| node.clone());
            let Some(node) = node else { break };
            f(&node);
            next += 1;
        }
    }

    pub(super) fn new(ino: u64) -> Self {
        Self {
            ino,
            entries: IrqSafeSpinLock::new(TcbVec::new()),
            refresh: IrqSafeSpinLock::new(TcbVec::new()),
        }
    }

    fn get(&self, name: &str) -> Option<Node> {
        self.entries
            .lock()
            .iter()
            .find(|(n, _)| n.as_str() == name)
            .map(|(_, node)| node.clone())
    }

    /// Insert `node` as `name` unless the name is taken.
    fn insert(&self, name: &str, node: Node) -> Result<(), FsError> {
        if !valid_name(name) {
            return Err(FsError::InvalidPath);
        }
        let mut entries = lock_with_spare(|| self.entries.lock(), 1);
        if entries.iter().any(|(n, _)| n.as_str() == name) {
            return Err(FsError::AlreadyExists);
        }
        entries.push((ArenaString::copy_from_str(name), node));
        Ok(())
    }

    /// Run the refresh hooks with no lock held.
    fn run_refresh(&self) {
        let hooks: Vec<Refresh> = self.refresh.lock().iter().map(|(_, h)| *h).collect();
        for (hook, publisher) in hooks {
            let _scope = publisher.map(NestedDomainScope::enter);
            hook();
        }
    }
}

/// A component name: non-empty, no `/`, not `.` or `..`.
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

/// The tree under `/sys/kernel/debug` (beside the fixed `sched/`).
static ROOT: IrqSafeSpinLock<Option<Arc<DirNode>>> = IrqSafeSpinLock::new(None);

pub(super) fn root_node() -> Arc<DirNode> {
    ROOT.lock()
        .get_or_insert_with(|| shared_arc(DirNode::new(super::DEBUGFS_ROOT_INO)))
        .clone()
}

/// A debugfs directory (the `struct dentry *` `debugfs_create_dir`
/// returns). Cloning shares the directory.
#[derive(Clone)]
pub struct DebugDir(Arc<DirNode>);

impl core::fmt::Debug for DebugDir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("DebugDir").field(&self.0.ino).finish()
    }
}

impl DebugDir {
    /// `/sys/kernel/debug` itself (a NULL parent). `sched` is the fixed
    /// tree's and cannot be created here.
    pub fn root() -> Self {
        Self(root_node())
    }

    fn is_root(&self) -> bool {
        self.0.ino == super::DEBUGFS_ROOT_INO
    }

    fn reserved(&self, name: &str) -> bool {
        self.is_root() && (name == "sched" || name == super::TRACING)
    }

    /// The directory's inode number.
    pub fn ino(&self) -> u64 {
        self.0.ino
    }

    /// `debugfs_create_dir(name, self)`: a new empty directory;
    /// `AlreadyExists` when the name is taken.
    pub fn create_dir(&self, name: &str) -> Result<DebugDir, FsError> {
        if self.reserved(name) {
            return Err(FsError::AlreadyExists);
        }
        let dir = shared_arc(DirNode::new(super::alloc_ino()));
        self.0.insert(name, Node::Dir(dir.clone()))?;
        Ok(DebugDir(dir))
    }

    /// The directory `name`, created if absent: the shared form several
    /// owners use for one directory. `None` when `name` is invalid or is
    /// taken by something other than a tree directory.
    pub fn dir(&self, name: &str) -> Option<DebugDir> {
        loop {
            match self.0.get(name) {
                Some(Node::Dir(dir)) => return Some(DebugDir(dir)),
                Some(_) => return None,
                None => match self.create_dir(name) {
                    Ok(dir) => return Some(dir),
                    // Lost a race with another creator: take theirs.
                    Err(FsError::AlreadyExists) if !self.reserved(name) => continue,
                    Err(_) => return None,
                },
            }
        }
    }

    /// The existing tree directory `name`.
    pub fn child(&self, name: &str) -> Option<DebugDir> {
        match self.0.get(name)? {
            Node::Dir(dir) => Some(DebugDir(dir)),
            _ => None,
        }
    }

    /// Whether `name` exists here.
    pub fn contains(&self, name: &str) -> bool {
        self.reserved(name) || self.0.get(name).is_some()
    }

    /// The names of this directory's entries, in creation order.
    pub fn names(&self) -> Vec<String> {
        snapshot_pre_reserved(
            || self.0.entries.lock(),
            |entries| entries.len(),
            |entries, names| names.extend(entries.iter().map(|(n, _)| String::from(n.as_str()))),
        )
    }

    /// `debugfs_create_file(name, file.mode, self, ...)`; `AlreadyExists`
    /// when the name is taken.
    pub fn create_file(&self, name: &str, file: DebugFile) -> Result<(), FsError> {
        if self.reserved(name) {
            return Err(FsError::AlreadyExists);
        }
        let node = shared_arc(FileNode {
            ino: super::alloc_ino(),
            mode: file.mode & 0o7777,
            size: file.size,
            at_open: file.at_open,
            gate: CallbackGate::new(),
            body: file.body,
        });
        self.0.insert(name, Node::File(node))
    }

    /// Create `name` from `make` unless it already exists (a refresh
    /// hook's idempotent form). Whether this call created it.
    pub fn ensure_file(&self, name: &str, make: impl FnOnce() -> DebugFile) -> bool {
        !self.contains(name) && self.create_file(name, make()).is_ok()
    }

    /// `debugfs_create_symlink(name, self, target)`: `target` is returned
    /// verbatim by `readlink` and resolved relative to this directory.
    pub fn create_symlink(&self, name: &str, target: &str) -> Result<(), FsError> {
        if self.reserved(name) {
            return Err(FsError::AlreadyExists);
        }
        let node = shared_arc(SymlinkNode {
            ino: super::alloc_ino(),
            target: ArenaString::copy_from_str(target),
        });
        self.0.insert(name, Node::Symlink(node))
    }

    /// The target of symlink `name`.
    pub fn symlink_target(&self, name: &str) -> Option<String> {
        match self.0.get(name)? {
            Node::Symlink(s) => Some(String::from(s.target.as_str())),
            _ => None,
        }
    }

    /// Place a hand-written directory at `name` (its entries take numbers
    /// from [`super::alloc_ino`] and carry [`super::attrs`]).
    pub fn mount(&self, name: &str, dir: TcbArc<dyn DirOps>) -> Result<(), FsError> {
        if self.reserved(name) {
            return Err(FsError::AlreadyExists);
        }
        self.0.insert(name, Node::Mounted(dir))
    }

    /// `debugfs_lookup_and_remove(name, self)`: remove `name` and, for a
    /// directory, everything under it (`debugfs_remove_recursive`).
    /// Nothing if absent. Open files answer `-EIO` from then on.
    ///
    /// When this returns nobody is in a callback of the files any more, except
    /// for the caller's own, or if the caller may not sleep or has a lock
    /// ([`CallbackGate::close_and_wait`]).
    pub fn remove(&self, name: &str) {
        let node = {
            let mut entries = self.0.entries.lock();
            let at = entries.iter().position(|(n, _)| n.as_str() == name);
            at.map(|at| entries.remove(at))
        };
        // Its callbacks hold a driver's own objects: not with the lock held.
        if let Some((_, node)) = node {
            node.close();
            node.drain();
        }
    }

    /// Remove every entry (`debugfs_remove_recursive` of the contents).
    pub fn clear(&self) {
        // As in [`Self::remove`].
        let entries = core::mem::take(&mut *self.0.entries.lock());
        for (_, node) in entries.iter() {
            node.close();
        }
        for (_, node) in entries.iter() {
            node.drain();
        }
    }

    /// Register `owner`'s refresh hook on this directory, replacing an
    /// earlier hook of the same owner. The hook runs before the VFS looks
    /// up or lists names here, with no tree lock held, and must only make
    /// idempotent builder calls ([`Self::dir`], [`Self::ensure_file`],
    /// [`Self::remove`]); it must not reach the VFS.
    pub fn set_refresh(&self, owner: &'static str, hook: fn()) {
        let hook = (hook, published::publisher());
        let mut hooks = self.0.refresh.lock();
        match hooks.iter_mut().find(|(o, _)| *o == owner) {
            Some(slot) => slot.1 = hook,
            None => hooks.push((owner, hook)),
        }
    }

    /// Drop `owner`'s refresh hook.
    pub fn clear_refresh(&self, owner: &'static str) {
        self.0.refresh.lock().retain(|(o, _)| *o != owner);
    }

    /// This directory as the VFS sees it.
    pub fn dir_ops(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(TreeDir(self.0.clone()))
    }
}

/// Copy `text` from `offset` into `buf`; the bytes copied (0 at or past
/// the end).
pub fn copy_at(text: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(text.len());
    let n = buf.len().min(text.len() - start);
    buf[..n].copy_from_slice(&text[start..start + n]);
    n
}

// ── VFS view ─────────────────────────────────────────────────────────────

fn dcache_identity(ino: u64) -> (usize, u64, u64) {
    (super::attrs().dev as usize, 0, ino)
}

/// A tree directory as `DirOps`. The root's lookups go through
/// [`super::DebugRoot`], which keeps the fixed `sched/` first.
pub(super) struct TreeDir(pub(super) Arc<DirNode>);

impl TreeDir {
    pub(super) fn list(&self) -> Vec<(String, FileType)> {
        self.0.run_refresh();
        let shown = |(n, node): &(ArenaString, Node)| (String::from(n.as_str()), node.file_type());
        snapshot_pre_reserved(
            || self.0.entries.lock(),
            |entries| entries.len(),
            |entries, listed| listed.extend(entries.iter().map(shown)),
        )
    }
}

impl DirOps for TreeDir {
    fn ino(&self) -> u64 {
        self.0.ino
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        dcache_identity(self.0.ino)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.0.run_refresh();
        match self.0.get(name)? {
            Node::File(file) => Some(TcbArc::new(OpenFile {
                node: file,
                text: IrqSafeSpinLock::new(None),
            })),
            Node::Symlink(link) => Some(TcbArc::new(LinkFile(link))),
            Node::Dir(_) | Node::Mounted(_) => None,
        }
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.0.run_refresh();
        match self.0.get(name)? {
            Node::Dir(dir) => Some(TcbArc::new(TreeDir(dir))),
            Node::Mounted(dir) => Some(dir),
            Node::File(_) | Node::Symlink(_) => None,
        }
    }
    fn entry_ino(&self, name: &str) -> Option<u64> {
        self.0.get(name).map(|node| node.ino())
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(self.list().into_iter().map(|(name, file_type)| DirEntry {
            name: name.into(),
            file_type,
        }))
    }
    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        self.list().into_iter().skip(cursor).take(max).collect()
    }
}

/// One open of a tree file. A text file keeps the rendering its read at
/// offset 0 made, so reading on continues the same text (`seq_read`). A
/// captured file keeps its content in the same way.
struct OpenFile {
    node: Arc<FileNode>,
    text: IrqSafeSpinLock<Option<Arc<Vec<u8>>>>,
}

impl OpenFile {
    /// What a callback of the file gives later. A removal waits for a poll that
    /// runs, and ends the callback at the next one (`debugfs_enter_cancellation`).
    async fn finish<T>(&self, mut content: FsFuture<'static, T>) -> Result<T, FsError> {
        core::future::poll_fn(|cx| {
            let polled = self.node.gate.run(|| Future::poll(content.as_mut(), cx));
            polled.unwrap_or(Poll::Ready(Err(REMOVED)))
        })
        .await
    }

    async fn rendered(&self, offset: u64) -> Result<Arc<Vec<u8>>, FsError> {
        let cached = if offset == 0 && !self.node.at_open {
            None
        } else {
            self.text.lock().clone()
        };
        if let Some(text) = cached {
            return Ok(text);
        }
        let text = match &self.node.body {
            Body::Text {
                show: Some(Show::Sync(show)),
                ..
            } => self.node.run(show)?.into_bytes(),
            Body::Text {
                show: Some(Show::Async(show)),
                ..
            } => {
                let text = self.node.run(|| Ok(show()))?;
                self.finish(text).await?.into_bytes()
            }
            Body::Capture(capture) => {
                let content = self.node.run(|| Ok(capture()))?;
                self.finish(content).await?
            }
            // Linux: a fops without .read fails the read with EINVAL.
            Body::Text { show: None, .. } | Body::Binary { .. } => {
                return Err(FsError::InvalidData);
            }
        };
        let text = Arc::new(text);
        *self.text.lock() = Some(text.clone());
        Ok(text)
    }
}

impl FileOps for OpenFile {
    fn ino(&self) -> u64 {
        self.node.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::attrs()
    }
    /// The text of a file of [`DebugFile::at_open`] is made here.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let show = match &self.node.body {
            Body::Text {
                show: Some(Show::Sync(show)),
                ..
            } if self.node.at_open => show,
            _ => return Ok(None),
        };
        let text = Arc::new(self.node.run(show)?.into_bytes());
        Ok(Some(TcbArc::new(OpenFile {
            node: self.node.clone(),
            text: IrqSafeSpinLock::new(Some(text)),
        })))
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        if let Body::Binary { read, .. } = &self.node.body {
            let result = self.node.run(|| read(offset, buf));
            return Box::pin(async move { result });
        }
        Box::pin(async move {
            let text = self.rendered(offset).await?;
            Ok(copy_at(&text, offset, buf))
        })
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = match &self.node.body {
            Body::Text {
                store: Some(store), ..
            } => {
                if buf.is_empty() {
                    Ok(0)
                } else {
                    self.node.run(|| store(buf)).map(|()| buf.len())
                }
            }
            Body::Binary {
                write: Some(write), ..
            } => self.node.run(|| write(offset, buf)),
            _ => Err(FsError::PermissionDenied),
        };
        Box::pin(async move { result })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: self.node.size,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: self.node.mode,
            },
            mtime_cycles: 0,
        }
    }
}

/// A tree symlink: `stat` reports `Symlink` and `read` returns the target
/// (the shape the VFS walker and `readlink` take, as sysfs links do).
struct LinkFile(Arc<SymlinkNode>);

impl FileOps for LinkFile {
    fn ino(&self) -> u64 {
        self.0.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let n = copy_at(self.0.target.as_bytes(), offset, buf);
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: self.0.target.len() as u64,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Symlink,
                // debugfs_create_symlink: S_IFLNK | S_IRWXUGO.
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }
}
