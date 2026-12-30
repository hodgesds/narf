// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5): fs/namei.c (`link_path_walk`, `may_lookup`,
// `step_into`, `nd_jump_link`).

//! The path of a system call, walked and checked once.
//!
//! Linux's walk ends at a dentry, and the call then works on that. Here the
//! walk renders a path, and the call looks that up again wherever it needs the
//! object. In between somebody may move a directory away and put another one, or
//! a symlink, in its place, and then what was checked is not what is used.
//!
//! So a [`CheckedPath`] keeps where its walk ended ([`Place`]), listed under the
//! task for as long as it lives. The functions that look a path up by name
//! (`current_resolve_absolute`, `current_resolve_parent_absolute`,
//! `resolve_parent_dir_async`, `resolve_dir_absolute`, ...) ask for the place of
//! the path first and go on from the directory the walk stood in. What came
//! before the last component is not walked again. What is asked about the mount
//! of the path (`current_mount_flags_at`, `current_mount_id_at`,
//! `current_fs_arc_at`, ...) is answered for the one the walk ended on.
//!
//! There is no place for a path on procfs, where nobody moves a directory, but for
//! the link to an open file that no name leads to: its place is that file. Nor is
//! there one where the walk had no dentry to start from.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{
    Dentry, DirOps, FileOps, FileType, FsError, FsInstance, HeldInode, MountLink, PinnedSearch,
    PinnedTarget, SuperActive,
};

#[allow(unused_imports)]
use super::*;
use crate::fd::Description;
use narf_lib::tcb_arena::TcbArc;

/// The way from a directory that a walk ended at to the one above it.
enum Above {
    /// It is the root of its mount: its name is in another one.
    MountRoot,
    In {
        dir: TcbArc<Dentry>,
        name: String,
    },
}

/// What a walk ended at.
enum End {
    /// A name that was looked up in `dir`: that of a file, of a symlink that
    /// was not followed, or one that is not there.
    Name {
        dir: TcbArc<Dentry>,
        name: String,
    },
    Directory {
        dir: TcbArc<Dentry>,
        above: Above,
    },
    /// The walk stopped before the last component, so no such file was there.
    Nothing,
    /// A `/proc/<pid>` link to an open file that no name leads to: its own is
    /// gone or covered, or it never had one. The path is that of the link.
    OpenFile {
        file: TcbArc<dyn FileOps>,
        opened: Description,
    },
}

/// Where the walk of `path` ended.
pub(super) struct Place {
    path: String,
    mount: MountLink,
    end: End,
}

/// `path` without a trailing slash.
fn bare(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" => path,
        trimmed => trimmed,
    }
}

impl Place {
    fn of(path: &str, walked: &PinnedResolved) -> Option<Self> {
        // The stand-in for a mount point that its filesystem does not have
        // leads nowhere.
        if walked.mount.fs.name() == "proc" || walked.dir.is_mountpoint_placeholder() {
            return None;
        }
        let dir = TcbArc::clone(&walked.dir);
        let end = match (&walked.target, walked.remaining.as_slice()) {
            (Some(PinnedTarget::Directory), _) => Self::directory(dir, &walked.mount)?,
            // "/" has no component to walk.
            (None, []) if walked.error == Some(FsError::InvalidPath) => {
                Self::directory(dir, &walked.mount)?
            }
            // No walk follows a symlink that is mounted on the name. The lookup
            // of the object does.
            (Some(PinnedTarget::Leaf { symlink: true, .. }), _)
                if table_mount_identity_at(bare(path)).is_some_and(|(_, is_root)| is_root) =>
            {
                return None;
            }
            (Some(PinnedTarget::Leaf { name, .. }), _) | (None, [name]) => End::Name {
                dir,
                name: name.clone(),
            },
            (None, [_, _, ..]) if walked.error == Some(FsError::NotFound) => End::Nothing,
            _ => return None,
        };
        Some(Self {
            path: String::from(bare(path)),
            mount: walked.mount.clone(),
            end,
        })
    }

    /// `None` for the root of a tree that is not the root of `mount`: nothing
    /// says what it is in.
    fn directory(dir: TcbArc<Dentry>, mount: &MountLink) -> Option<End> {
        let above = if TcbArc::ptr_eq(&dir, &mount.root) {
            Above::MountRoot
        } else {
            // Moved or removed right after the walk, it is not there any more,
            // and the lookup of the name there says so.
            let (parent, name) = dir.looked_up_in()?;
            Above::In { dir: parent, name }
        };
        Some(End::Directory { dir, above })
    }

    /// The open file that the walk landed on, where no name leads to it.
    pub(super) fn open_file(&self) -> Option<(&TcbArc<dyn FileOps>, &Description)> {
        match &self.end {
            End::OpenFile { file, opened } => Some((file, opened)),
            _ => None,
        }
    }

    /// The directory that the last component is in, and that component. `None`
    /// if there is no such directory.
    ///
    /// The walk of `.` has not searched it. So whoever looks the name up there
    /// asks [`DirOps::admits_caller`] first, as the resolvers of
    /// `narf_filesystem` do.
    pub(super) fn parent(&self) -> Option<(TcbArc<dyn DirOps>, &str)> {
        match &self.end {
            End::Name { dir, name }
            | End::Directory {
                above: Above::In { dir, name },
                ..
            } => Some((dir.directory()?, name.as_str())),
            _ => None,
        }
    }

    pub(super) fn fs(&self) -> &dyn FsInstance {
        &*self.mount.fs
    }

    /// The id of the mount that the walk ended on.
    pub(super) fn walked_mount_id(&self) -> u64 {
        self.mount.id
    }

    /// The id of the mount that the path leads to, and whether the path is the
    /// root of it.
    pub(super) fn mount_identity(&self) -> (u64, bool) {
        match &self.end {
            // Something may be mounted on the name, which only the table shows.
            End::Name { .. } => match table_mount_identity_at(&self.path) {
                Some((id, true)) => (id, true),
                _ => (self.mount.id, false),
            },
            End::Directory { above, .. } => (self.mount.id, matches!(above, Above::MountRoot)),
            End::Nothing => (self.mount.id, false),
            End::OpenFile { opened, .. } => opened
                .name()
                .and_then(|name| name.mount_id.map(|id| (id, name.mount_root)))
                .unwrap_or((self.mount.id, false)),
        }
    }

    /// The mount `id` that [`Self::mount_identity`] named. One that was unmounted
    /// since is as the walk found it.
    fn mount_link(&self, id: u64) -> MountLink {
        if id == self.mount.id {
            return self.mount.clone();
        }
        match current_mount_namespace() {
            Some(ns) => ns.mount_by_id(id),
            None => narf_filesystem::registry().mount_by_id(id),
        }
        .unwrap_or_else(|| self.mount.clone())
    }

    /// The filesystem of the mount that the path leads to.
    pub(super) fn mount_fs(&self) -> TcbArc<dyn FsInstance> {
        if let Some((_, opened)) = self.open_file() {
            let superblock = opened.mount_reference();
            if let Some(fs) = superblock.as_deref().and_then(SuperActive::filesystem) {
                return TcbArc::clone(fs);
            }
        }
        self.mount_link(self.mount_identity().0).fs
    }

    /// [`Self::mount_identity`] with a reference on the superblock of the mount.
    pub(super) fn mount_reference(&self) -> (u64, bool, TcbArc<SuperActive>) {
        let (id, is_root) = self.mount_identity();
        let superblock = self
            .open_file()
            .and_then(|(_, opened)| opened.mount_reference());
        if let Some(superblock) = superblock {
            return (id, is_root, superblock);
        }
        (id, is_root, self.mount_link(id).active)
    }

    /// The `MNT_*` flags of the mount that the path leads to. A remount may have
    /// changed them since the walk.
    pub(super) fn mount_flags(&self) -> u64 {
        use narf_filesystem::{mnt_flags, sb_flags};
        if let Some((_, opened)) = self.open_file() {
            let superblock = opened.mount_reference();
            let read_only = superblock.is_some_and(|sb| sb.sb_flags() & sb_flags::RDONLY != 0);
            return opened.name().map_or(0, |name| name.mount_flags())
                | if read_only { mnt_flags::READONLY } else { 0 };
        }
        let (id, _) = self.mount_identity();
        let ns = current_mount_namespace();
        let table = match ns.as_ref() {
            Some(ns) => ns.store(),
            None => narf_filesystem::registry(),
        };
        table.flags_of(id).unwrap_or_else(|| {
            let read_only = sb_flags::of(&self.mount.fs) & sb_flags::RDONLY != 0;
            self.mount.flags | if read_only { mnt_flags::READONLY } else { 0 }
        })
    }

    /// The directory the walk ended at, if it is one.
    pub(super) fn end_directory(&self) -> Option<&TcbArc<Dentry>> {
        match &self.end {
            End::Directory { dir, .. } => Some(dir),
            _ => None,
        }
    }

    /// `current_resolve_absolute_with_root_identity` from here on: `resolve`
    /// gets the directory and the name instead of the root of the mount and the
    /// whole way.
    pub(super) fn resolve<R, F>(&self, resolve: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str, (u64, bool)) -> R,
    {
        let id = self.mount.id;
        match &self.end {
            // Something may be mounted on the name, which only the table shows.
            End::Name { dir, name } => {
                current_resolve_absolute_with_root_identity(&self.path, |fs, root, rel, on| {
                    if rel.is_empty() {
                        resolve(fs, root, rel, on)
                    } else {
                        resolve(self.fs(), TcbArc::clone(dir), name, (id, false))
                    }
                })
            }
            End::Directory { dir, above } => match above {
                Above::MountRoot => Some(resolve(self.fs(), TcbArc::clone(dir), "", (id, true))),
                Above::In { dir, name } => {
                    Some(resolve(self.fs(), TcbArc::clone(dir), name, (id, false)))
                }
            },
            End::Nothing | End::OpenFile { .. } => None,
        }
    }
}

/// The places of the paths that each task is working on.
static PLACES: TaskMapTable<Vec<Arc<Place>>> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// Keeps a [`Place`] listed.
struct Listed {
    task: u64,
    place: Arc<Place>,
}

impl Listed {
    fn new(task: u64, place: Place) -> Self {
        let place = Arc::new(place);
        PLACES[task_map_shard(task)]
            .map
            .lock()
            .get_or_insert_with(BTreeMap::new)
            .entry(task)
            .or_default()
            .push(Arc::clone(&place));
        Self { task, place }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        // `self` still refers to the place, so nothing is freed under the lock.
        let mut shard = PLACES[task_map_shard(self.task)].map.lock();
        let Some(tasks) = shard.as_mut() else {
            return;
        };
        let Some(places) = tasks.get_mut(&self.task) else {
            return;
        };
        places.retain(|place| !Arc::ptr_eq(place, &self.place));
        if places.is_empty() {
            tasks.remove(&self.task);
        }
    }
}

/// A task that was killed on its way through a call never got to drop its
/// [`CheckedPath`]s.
pub(super) fn forget_task(task: u64) {
    drop(task_map_take(&PLACES, task));
}

/// Where the walk of `path` ended, if the calling task has it checked.
pub(super) fn place_of(path: &str) -> Option<Arc<Place>> {
    let task = current_task_id();
    let path = bare(path);
    let shard = PLACES[task_map_shard(task)].map.lock();
    let places = shard.as_ref()?.get(&task)?;
    places
        .iter()
        .rev()
        .find(|place| place.path == path)
        .cloned()
}

/// The open file that the walk of `path` landed on, if the calling task has it
/// checked and no name leads there: what the lookup of the path is to find.
pub(crate) fn open_file_at(path: &str) -> Option<(TcbArc<dyn FileOps>, Description)> {
    let place = place_of(path)?;
    let (file, opened) = place.open_file()?;
    Some((TcbArc::clone(file), Arc::clone(opened)))
}

/// The place of `path`, for a lookup of the directory that its last component
/// is in. The root of a mount is in none that its place knows.
pub(super) fn parent_place_of(path: &str) -> Option<Arc<Place>> {
    place_of(path).filter(|place| {
        !matches!(
            place.end,
            End::Directory {
                above: Above::MountRoot,
                ..
            }
        )
    })
}

/// Whether the calling task has the walk of `path` checked. Its links were
/// followed then, as far as they are to be: one that a lookup finds now was not
/// there.
pub(crate) fn is_walked(path: &str) -> bool {
    place_of(path).is_some()
}

/// Whether `found`, which has the name `path`, is not the directory that the
/// walk of `path` ended at.
pub(super) fn is_replaced(path: &str, found: &TcbArc<dyn FileOps>) -> bool {
    let Some(place) = place_of(path) else {
        return false;
    };
    let Some(held) = place.end_directory().and_then(|dir| dir.directory()) else {
        return false;
    };
    if found.stat().mode.file_type != FileType::Dir {
        return true;
    }
    found
        .as_dir()
        .is_some_and(|dir| HeldInode::Dir(dir).is_another(&HeldInode::Dir(held)))
}

/// A path whose walk was allowed, in host coordinates.
///
/// While it lives, looking it up by name leads to where the walk ended (see the
/// module's documentation).
pub(crate) struct CheckedPath {
    path: String,
    /// How the walk ended; `None` where there was no dentry walk.
    walked: Option<Box<PinnedResolved>>,
    /// Where a second walk along `path` starts.
    search: PinnedSearch,
    creds: PtraceCreds,
    listed: Option<Listed>,
    /// The link to an open file led here, and not a name.
    jumped: bool,
}

/// Where the final link of a [`CheckedPath`] leads.
enum Landing {
    /// No link, or one that stands for an object without a path.
    Here,
    There(Box<CheckedPath>),
    /// The dentries of the walk do not say: [`CheckedPath::expand`] walks again.
    Unknown,
}

impl core::ops::Deref for CheckedPath {
    type Target = str;
    fn deref(&self) -> &str {
        &self.path
    }
}

/// `user_path_at(AT_FDCWD, path, 0)`: the walk of `path`, in the caller's view,
/// with every directory on the way searched. Where the walk starts at a
/// descriptor or at the target of a magic link, `start` says so.
///
/// A final symlink is not followed ([`CheckedPath::follow`]). The last component
/// need not be there, nor what comes before it: the lookup of the path then says
/// what is wrong. Errors are negative errnos: `-EACCES`, `-ELOOP`, or that of a
/// filesystem that could not answer. A filesystem that does not admit the caller
/// ([`DirOps::admits_caller`]) is `-EACCES` before it is asked for a name.
pub(crate) fn walk_path(task: u64, path: &str, start: WalkStart) -> Result<CheckedPath, i64> {
    walk_path_as(task, path, start, PtraceCreds::Fs)
}

/// [`walk_path`] by the ids that `creds` names.
fn walk_path_as(
    task: u64,
    path: &str,
    start: WalkStart,
    creds: PtraceCreds,
) -> Result<CheckedPath, i64> {
    let (path, search, walked) = walk_from_pin_searchable(task, path, start, creds)?;
    // What a scope makes of the path is for the walk that enforces it.
    if current_resolve_scope().is_none() {
        refused_walk(walked.as_ref())?;
    }
    Ok(CheckedPath::new(task, path, search, walked, creds))
}

/// `user_path_at(dirfd, raw, 0)`: see [`walk_path`].
pub(crate) fn walk_path_at(task: u64, dirfd: i64, raw: &str) -> Result<CheckedPath, i64> {
    let (path, start) = resolve_at_path_from(task, dirfd, raw)?;
    walk_path(task, &path, start)
}

/// `user_path_at(dirfd, "", LOOKUP_EMPTY)`: the file `dirfd` is open on, or the
/// working directory for `AT_FDCWD`.
pub(crate) fn walk_empty_path(task: u64, dirfd: i64) -> Result<CheckedPath, i64> {
    const AT_FDCWD: i32 = -100;
    if dirfd as i32 == AT_FDCWD {
        return walk_path(task, ".", WalkStart::cwd(task));
    }
    let fd = u32::try_from(dirfd as i32).map_err(|_| -EBADF)?;
    let path = fd_path_for_task(task, fd).ok_or(-EBADF)?;
    if !path.starts_with('/') {
        // The name of a file that no path leads to.
        return Ok(CheckedPath::unwalked(path));
    }
    let start = WalkStart::at(&path, fd_inode(task, fd));
    walk_path(task, &path, start)
}

/// [`walk_path`] of a name that is to be walked as it is written: see
/// [`literal_dots_check`]. Also returns whether it ends in `/`, `/.` or `/..`,
/// and so names a directory; a final symlink was followed then.
pub(crate) fn walk_literal_path(
    task: u64,
    path: &str,
    start: WalkStart,
    creds: PtraceCreds,
) -> Result<(CheckedPath, bool), i64> {
    let walked = walk_path_as(task, path, start, creds)?;
    if !literal_dots_check(task, path, creds).map_err(|errno| -errno)? {
        return Ok((walked, false));
    }
    // What the link leads to is not told before the way there is allowed.
    let walked = walked.follow_to_open_file(false)?;
    if let Some(ProcFdLanding::Object(ops)) = walked.link_landing(creds) {
        if ops.as_dir().is_none() {
            return Err(-ENOTDIR);
        }
        return Ok((walked, true));
    }
    match stat_ino_path_dir_aware_ext(&walked, walked.follows(true)) {
        Ok((stat, ..)) if stat.mode.file_type == FileType::Dir => Ok((walked, true)),
        Ok(_) => Err(-ENOTDIR),
        Err(error) => Err(-path_lookup_errno(&walked, Some(error))),
    }
}

/// The errno of a walk that was refused, or could not be carried out. It looked
/// no further, so whatever lies behind was not checked.
fn refused_walk(walked: Option<&PinnedResolved>) -> Result<(), i64> {
    match walked.and_then(|walked| walked.error) {
        Some(FsError::SymlinkLoop) => Err(-ELOOP),
        Some(FsError::CrossDevice) => Err(-EXDEV),
        Some(FsError::PermissionDenied) => Err(-EACCES),
        Some(error) if error.stops_lookup() => Err(-copy_fs_errno(error)),
        _ => Ok(()),
    }
}

impl CheckedPath {
    fn new(
        task: u64,
        path: String,
        search: PinnedSearch,
        walked: Option<PinnedResolved>,
        creds: PtraceCreds,
    ) -> Self {
        let place = walked
            .as_ref()
            .and_then(|walked| Place::of(&path, walked))
            .filter(|_| current_resolve_scope().is_none());
        Self {
            path,
            walked: walked.map(Box::new),
            search,
            creds,
            listed: place.map(|place| Listed::new(task, place)),
            jumped: false,
        }
    }

    /// A path that is not one to walk from the root.
    pub(crate) fn unwalked(path: String) -> Self {
        Self {
            path,
            walked: None,
            search: new_search(0, None),
            creds: PtraceCreds::Fs,
            listed: None,
            jumped: false,
        }
    }

    /// The path alone. Looking it up leads to whatever is there by then.
    pub(crate) fn into_path(self) -> String {
        self.path
    }

    /// `LOOKUP_FOLLOW`: go on along a final symlink. The way it leads is checked
    /// like the way to it.
    ///
    /// `-ENOENT` where that is the link to an open file, of a descriptor or that a
    /// program runs from, which has lost its name. Linux does find the file, but
    /// whoever calls this goes on by the path, which is that of the link: see
    /// [`Self::follow_to_open_file`].
    pub(crate) fn follow(self) -> Result<Self, i64> {
        self.follow_to_open_file(false)?.with_a_name()
    }

    /// The link to an open file that the walk ended at: `(owning task, link)`.
    pub(crate) fn open_link(&self) -> Option<(u64, OpenLink)> {
        let walked = self.walked.as_deref()?;
        match &walked.target {
            Some(PinnedTarget::MagicLink { name }) if walked.remaining.is_empty() => {
                proc_open_link_in(&walked.dir, name)
            }
            _ => None,
        }
    }

    /// [`Self::open_link`], or the one that the walk ended at without following
    /// it.
    pub(crate) fn link_at_end(&self) -> Option<(u64, OpenLink)> {
        let walked = self.walked.as_deref()?;
        match &walked.target {
            Some(PinnedTarget::Leaf {
                name,
                symlink: true,
            }) if self.ends_at_symlink() => proc_open_link_in(&walked.dir, name),
            _ => self.open_link(),
        }
    }

    /// Whether the last directory that the walk was in is one of a procfs, so
    /// that a name below `/proc` is what it looks like. A path that no dentry
    /// walk took is given the benefit of the doubt.
    pub(crate) fn is_in_procfs(&self) -> bool {
        self.walked.as_deref().is_none_or(|walked| {
            walked
                .dir
                .directory()
                .is_some_and(|dir| dir.inode_attrs().dev == narf_filesystem::procfs::proc_dev())
        })
    }

    /// Whether the walk ended at a symlink, which it did not follow. One that is
    /// mounted there does not count: the lookup of the object follows that.
    pub(crate) fn ends_at_symlink(&self) -> bool {
        let target = self.walked.as_deref().map(|walked| &walked.target);
        matches!(target, Some(Some(PinnedTarget::Leaf { symlink: true, .. })))
            && !table_mount_identity_at(bare(&self.path)).is_some_and(|(_, is_root)| is_root)
    }

    /// Where [`Self::open_link`] leads.
    pub(crate) fn link_landing(&self, creds: PtraceCreds) -> Option<ProcFdLanding> {
        let (owner, link) = self.open_link()?;
        open_link_landing(current_task_id(), owner, link, creds)
    }

    /// `-ENOENT` at the link to an open file that has lost its name. Apart, for
    /// the sake of the stack.
    #[inline(never)]
    pub(crate) fn with_a_name(self) -> Result<Self, i64> {
        let lost = |walked: &PinnedResolved| {
            let Some(PinnedTarget::MagicLink { name }) = &walked.target else {
                return false;
            };
            let open_file = proc_open_link_in(&walked.dir, name)
                .and_then(|(owner, link)| linked_file(owner, link));
            // A pipe or a socket never had one.
            open_file.is_some_and(|(ops, description)| {
                internal_file_path(&*ops).is_some() || description.name().is_some()
            })
        };
        if self.walked.as_deref().is_some_and(lost) {
            return Err(-ENOENT);
        }
        Ok(self)
    }

    /// [`Self::follow`] for a call that acts on the file and does not need a name
    /// for it. Where the walk ends at the link to an open file that no name leads
    /// to, looking the path up finds that file. `-ENOENT` where the link leads to
    /// none. With `stop_at_exe` it stops at a `/proc/<pid>/exe` link, for a caller
    /// that tells the mount of the running file from that of the link.
    pub(crate) fn follow_to_open_file(self, stop_at_exe: bool) -> Result<Self, i64> {
        let followed = match self.landing(stop_at_exe)? {
            Landing::Here => self,
            Landing::There(path) => *path,
            Landing::Unknown => self.expand(true)?,
        };
        if followed.leads_nowhere() {
            return Err(-ENOENT);
        }
        followed.at_open_file()
    }

    /// Where the walk ended at a link to an open file, that is its place, unless
    /// a name leads there as well.
    #[inline(never)]
    fn at_open_file(mut self) -> Result<Self, i64> {
        let Some((owner, link)) = self.open_link().filter(|_| self.listed.is_none()) else {
            return Ok(self);
        };
        let task = current_task_id();
        match open_link_landing(task, owner, link, self.creds) {
            Some(ProcFdLanding::Refused) => return Err(-EACCES),
            Some(ProcFdLanding::Object(_)) => {}
            _ => return Ok(self),
        }
        let mount = self.walked.as_deref().map(|walked| walked.mount.clone());
        let Some((mount, (file, opened))) = mount.zip(linked_file(owner, link)) else {
            return Err(-ENOENT);
        };
        // Asked again with the file in hand: `owner` may have started another
        // program since, and the file may be one of that.
        if !may_follow_proc_fd(task, owner, self.creds) {
            return Err(-EACCES);
        }
        let place = Place {
            path: String::from(bare(&self.path)),
            mount,
            end: End::OpenFile { file, opened },
        };
        self.listed = Some(Listed::new(task, place));
        Ok(self)
    }

    /// Whether the walk ended at a link to an open file, and there is none: a
    /// kernel thread runs no program, and a descriptor may be closed by now.
    #[inline(never)]
    fn leads_nowhere(&self) -> bool {
        self.open_link()
            .is_some_and(|(owner, link)| linked_file(owner, link).is_none())
    }

    /// Where the final link leads, by the dentries of the walk. Apart from
    /// [`Self::follow_to_open_file`], and boxed, for the sake of the stack: exec follows
    /// the link of an interpreter far down on it.
    #[inline(never)]
    fn landing(&self, stop_at_exe: bool) -> Result<Landing, i64> {
        let task = current_task_id();
        let Some(walked) = &self.walked else {
            return Ok(Landing::Unknown);
        };
        let link = match &walked.target {
            Some(PinnedTarget::Leaf {
                name,
                symlink: true,
            }) => Some(name.clone()),
            Some(PinnedTarget::MagicLink { .. }) => None,
            _ => return Ok(Landing::Here),
        };
        let scope = narf_filesystem::PinnedScope {
            stop_at_exe,
            ..Default::default()
        };
        let creds = self.creds;
        let mut search = new_search(0, None);
        let resolved = if let Some(link) = link {
            let Some(bound) = root_pin(task).or_else(|| initial_fs_path(task)) else {
                return Ok(Landing::Unknown);
            };
            let dir = FsPath {
                dentry: TcbArc::clone(&walked.dir),
                mount_id: walked.mount.id,
                active: Some(TcbArc::clone(&walked.mount.active)),
            };
            let found = run_pinned_walk(dir, bound, &link, true, scope, Some(&mut search));
            let Some(found) = found else {
                // The mount is gone, or the directory was moved.
                return Ok(Landing::Unknown);
            };
            jump_magic_link(task, &found, true, scope, Some(&mut search), creds).or(Some(found))
        } else {
            jump_magic_link(task, walked, true, scope, Some(&mut search), creds)
        };
        may_search_all(task, &mut search, creds)?;
        refused_walk(resolved.as_ref())?;
        let Some(resolved) = resolved else {
            // A descriptor without a path: the link stands for its object.
            return Ok(Landing::Here);
        };
        let path = resolved.host_path.clone();
        let next = search_after(&resolved);
        let mut there = Self::new(task, path, next, Some(resolved), creds);
        there.jumped = search.landed;
        Ok(Landing::There(Box::new(there)))
    }

    /// [`Self::follow`] by way of a second walk along the path, which is also
    /// the one that a `RESOLVE_*` scope is enforced on. With `follow` unset only
    /// the scope is.
    pub(crate) fn expand(mut self, follow: bool) -> Result<Self, i64> {
        let task = current_task_id();
        let search = Some(&mut self.search);
        let resolved = resolve_vfs_symlink_path_impl(&self.path, follow, false, search, self.creds);
        may_search_all(task, &mut self.search, self.creds)?;
        let mut expanded = Self::expanded(task, resolved, self.creds)?;
        expanded.jumped = self.jumped || self.search.landed;
        Ok(expanded)
    }

    /// The end of [`Self::expand`], off the stack of the walk.
    #[inline(never)]
    fn expanded(
        task: u64,
        resolved: Result<(String, Option<PinnedResolved>), i64>,
        creds: PtraceCreds,
    ) -> Result<Self, i64> {
        let (path, walked) = resolved?;
        refused_walk(walked.as_ref())?;
        let place = walked.as_ref().and_then(|walked| Place::of(&path, walked));
        Ok(Self {
            path,
            walked: walked.map(Box::new),
            search: new_search(0, None),
            creds,
            listed: place.map(|place| Listed::new(task, place)),
            jumped: false,
        })
    }

    /// Whether the walk ended by the link to an open file (`nd_jump_link`), so
    /// that no name was looked up in a directory for the last component.
    pub(crate) fn jumped(&self) -> bool {
        self.jumped
    }

    /// `LOOKUP_FOLLOW` for the lookup of the object, when the caller asked for
    /// it. A link that the walk followed needs no more of it: it may have landed
    /// on a symlink. What is left are the links that lead to an object, and a
    /// path that no dentry walk took.
    pub(crate) fn follows(&self, follow: bool) -> bool {
        follow && self.listed.is_none()
    }
}
