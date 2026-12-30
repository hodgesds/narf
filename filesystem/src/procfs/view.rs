// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: fs/proc/root.c (proc_fill_super), fs/proc/base.c
// (proc_pid_ns, proc_pid_lookup, proc_pid_readdir), fs/proc/self.c.
// Linux kernel credits: see LICENSES.md.

//! A proc filesystem shows the processes of the PID namespace that it was mounted
//! for (`proc_fs_info::pid_ns`), whoever reads it.
//!
//! The renderers of this module ask the process hooks about "the reader". A
//! [`ProcFsOf`] hands out its directories and files as [`Viewed`]: for as long as a
//! call to one runs, and for each poll of what it returns, the calling task sees
//! processes as the namespace of the filesystem does ([`PidView`]). A bare
//! [`ProcFs`](super::ProcFs) shows each reader its own namespace.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_lib::readiness::Readiness;
use narf_lib::sync::OnceLock;
use narf_lib::tcb_arena::TcbArc;

use super::ProcRoot;
use crate::{
    DirEntry, DirOps, FileOps, FsError, FsFuture, FsInstance, InodeAttrs, InodeKey, ReaddirEntry,
    Stat,
};

/// The PID namespace of a proc filesystem.
pub trait PidView: fmt::Debug + Send + Sync {
    /// Until [`Self::leave`] the calling task sees processes as this namespace does.
    /// `false`, and nothing to leave, if it does so anyway.
    fn enter(&self) -> bool;
    fn leave(&self);
}

type View = Arc<dyn PidView>;

struct Inside<'a>(&'a dyn PidView);

impl Drop for Inside<'_> {
    fn drop(&mut self) {
        self.0.leave();
    }
}

fn enter(view: &View) -> Option<Inside<'_>> {
    view.enter().then(|| Inside(view.as_ref()))
}

/// The initial PID namespace, for what the kernel mounts itself.
static INITIAL: OnceLock<View> = OnceLock::new();

/// Install the initial PID namespace.
pub fn install_initial_pid_view(view: Arc<dyn PidView>) {
    let _ = INITIAL.set(view);
}

/// proc, for one PID namespace.
#[derive(Clone, Debug)]
pub struct ProcFsOf {
    /// `None` is the initial one.
    view: Option<View>,
}

impl ProcFsOf {
    /// The filesystem that shows the namespace of `view`, `None` for the initial one.
    #[must_use]
    pub fn new(view: Option<Arc<dyn PidView>>) -> Self {
        Self { view }
    }
}

impl FsInstance for ProcFsOf {
    fn root(&self) -> TcbArc<dyn DirOps> {
        match self.view.as_ref().or_else(|| INITIAL.get()) {
            Some(view) => dir(TcbArc::new(ProcRoot), view),
            None => TcbArc::new(ProcRoot),
        }
    }
    fn name(&self) -> &str {
        super::ProcFs.name()
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::PROC
    }
    /// `proc_get_tree`: every mount makes one.
    fn superblock_identity(&self) -> (usize, u64) {
        (self.backing_identity(), 0)
    }
}

/// A node of a [`ProcFsOf`] whose renderer asks about processes.
struct Viewed<T: ?Sized> {
    inner: TcbArc<T>,
    view: View,
}

impl<T: ?Sized> fmt::Debug for Viewed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Viewed")
            .field("view", &self.view)
            .finish_non_exhaustive()
    }
}

fn dir(inner: TcbArc<dyn DirOps>, view: &View) -> TcbArc<dyn DirOps> {
    if !inner.shows_processes() {
        return inner;
    }
    let view = view.clone();
    TcbArc::new(Viewed { inner, view })
}

fn file(inner: TcbArc<dyn FileOps>, view: &View) -> TcbArc<dyn FileOps> {
    if !inner.shows_processes() {
        return inner;
    }
    let view = view.clone();
    TcbArc::new(Viewed { inner, view })
}

/// A future that is polled within the view.
struct Within<'a, T> {
    view: &'a View,
    inner: FsFuture<'a, T>,
}

impl<T> Future for Within<'_, T> {
    type Output = Result<T, FsError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _inside = enter(this.view);
        this.inner.as_mut().poll(cx)
    }
}

impl<T: ?Sized> Viewed<T> {
    fn run<R>(&self, call: impl FnOnce(&T) -> R) -> R {
        let _inside = enter(&self.view);
        call(&self.inner)
    }

    fn later<'a, R: 'a>(&'a self, call: impl FnOnce(&'a T) -> FsFuture<'a, R>) -> FsFuture<'a, R> {
        let _inside = enter(&self.view);
        Box::pin(Within {
            view: &self.view,
            inner: call(&self.inner),
        })
    }
}

// What the directories of procfs have of their own; the rest is the trait's.
impl DirOps for Viewed<dyn DirOps> {
    fn shows_processes(&self) -> bool {
        true
    }
    fn ino(&self) -> u64 {
        self.run(DirOps::ino)
    }
    fn inode_key(&self) -> InodeKey {
        self.run(DirOps::inode_key)
    }
    fn inode_attrs(&self) -> InodeAttrs {
        self.run(DirOps::inode_attrs)
    }
    fn dir_mode(&self) -> u16 {
        self.run(DirOps::dir_mode)
    }
    fn dir_owners(&self) -> (u32, u32) {
        self.run(DirOps::dir_owners)
    }
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        self.inner.as_any()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let found = self.run(|inner| inner.lookup(name))?;
        Some(file(found, &self.view))
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let found = self.run(|inner| inner.lookup_dir(name))?;
        Some(dir(found, &self.view))
    }
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        let found = self.run(|inner| inner.try_lookup(name))?;
        Ok(file(found, &self.view))
    }
    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        let found = self.run(|inner| inner.try_lookup_dir(name))?;
        Ok(dir(found, &self.view))
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // All of it at once: the caller goes through it outside the view.
        let entries: Vec<DirEntry> = self.run(|inner| inner.iter().collect());
        Box::new(entries.into_iter())
    }
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        self.later(|inner| inner.readdir_async(pos, max))
    }
}

// What the files of procfs have of their own; the rest is the trait's.
impl FileOps for Viewed<dyn FileOps> {
    fn shows_processes(&self) -> bool {
        true
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.later(|inner| inner.read(offset, buf))
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        self.later(|inner| inner.write(offset, buf))
    }
    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        self.later(|inner| inner.truncate(len))
    }
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        self.later(|inner| inner.set_owners(uid, gid))
    }
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.later(|inner| inner.set_perms(perms))
    }
    fn stat(&self) -> Stat {
        self.run(FileOps::stat)
    }
    fn ino(&self) -> u64 {
        self.run(FileOps::ino)
    }
    fn inode_key(&self) -> InodeKey {
        self.run(FileOps::inode_key)
    }
    fn inode_attrs(&self) -> InodeAttrs {
        self.run(FileOps::inode_attrs)
    }
    fn owners(&self) -> (u32, u32) {
        self.run(FileOps::owners)
    }
    fn permission(&self, read: bool, write: bool) -> Option<bool> {
        self.run(|inner| inner.permission(read, write))
    }
    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
        self.run(|inner| inner.llseek_pos(offset, whence, pos))
    }
    fn unsigned_offsets(&self) -> bool {
        self.inner.unsigned_offsets()
    }
    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        let opened = self.run(FileOps::open_instance)?;
        Some(file(opened, &self.view))
    }
    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let opened = self.run(|inner| inner.open_instance_checked(write))?;
        Ok(opened.map(|opened| file(opened, &self.view)))
    }
    fn poll_readiness(&self) -> u32 {
        self.run(FileOps::poll_readiness)
    }
    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        self.run(|inner| inner.acknowledge_poll_readiness(readiness))
    }
    fn with_readiness(&self, f: &mut dyn FnMut(&Readiness)) -> bool {
        self.inner.with_readiness(f)
    }
    fn arm_readiness(&self, task_id: u64, interest: u32, waker: &Waker) -> Option<Poll<u32>> {
        self.inner.arm_readiness(task_id, interest, waker)
    }
    fn arm_readiness_persistent(&self, id: u64, interest: u32, waker: &Waker) -> Option<u32> {
        self.inner.arm_readiness_persistent(id, interest, waker)
    }
    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.inner.disarm_readiness(task_id)
    }
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        self.inner.as_any()
    }
}
