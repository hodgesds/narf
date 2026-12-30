// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux-compatible union filesystem core.
//!
//! NARF uses regular `.wh.<name>` marker files because not every writable
//! backend can create Linux overlayfs's character-device/xattr whiteouts.
//! The markers are an internal representation and are never exposed through
//! the merged view. `.wh..wh..opq` provides opaque-directory semantics.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::TcbWeak;

use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;

use crate::overlay_access::{LayerAccess, OverlayMounter, XATTR_NAME_CAPS};
use crate::overlay_redirect::{parse_redirect, Redirect, REDIRECT_MAX};
pub use crate::overlay_redirect::{OverlayOpts, OverlayRequest, RedirectMode};
use crate::{
    AclType, DirEntry, DirOps, FileAttr, FileOps, FileType, FsError, FsFuture, FsInstance,
    FsIoctlReply, FsMappingRange, FsStatx, InodeAttrs, InodeKey, NewDirAttrs, NewTimes, Stat,
    StatSync, WallNs, FS_PRIVILEGED_FL,
};
use narf_lib::tcb_arena::TcbArc;

/// Prefix used by NARF's backing-store whiteout representation.
pub const WHITEOUT_PREFIX: &str = ".wh.";
/// Marker stored inside an opaque directory.
pub const OPAQUE_MARKER: &str = ".wh..wh..opq";

const COPY_CHUNK_SIZE: usize = 64 * 1024;

/// A symlink's target is at most a page, as `PATH_MAX`.
const SYMLINK_MAX: u64 = 4096;

/// Lookups that names changed under before one holds the names still
/// (`read_seqbegin_or_lock`).
const UNLOCKED_LOOKUPS: usize = 2;

fn whiteout_name(name: &str) -> String {
    let mut value = String::with_capacity(WHITEOUT_PREFIX.len() + name.len());
    value.push_str(WHITEOUT_PREFIX);
    value.push_str(name);
    value
}

/// Linux overlayfs's on-disk whiteout (`ovl_is_whiteout`): a character
/// device with device number 0/0. NARF creates its own whiteouts as
/// `.wh.` markers, but a layer produced by Linux — a docker overlay2
/// diff directory, an extracted image layer — carries this form, and it
/// must hide the name in every layer below it exactly as a marker does.
fn is_linux_whiteout(file: &dyn FileOps) -> bool {
    file.stat().mode.file_type == FileType::Special && file.rdev() == 0
}

fn valid_visible_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.starts_with(WHITEOUT_PREFIX)
}

fn is_opaque(dir: &dyn DirOps) -> bool {
    dir.lookup(OPAQUE_MARKER).is_some()
}

// A block-backed layer (ext4) resolves entries only through `lookup_async` /
// `lookup_dir_async`: its synchronous `lookup` answers `None` for anything not
// cached yet. So every probe on an asynchronous path goes through the `_async`
// forms, or the layer's files are missing from the overlay (an ext4 home's
// `~/.config` vanished, black-screening the Plasma session).

// Layer probes. As in `ovl_lookup_single` only an error that says there is no
// such entry reads as absence: any other (EIO, a killed caller's EINTR, a dead
// FUSE daemon) would let a lower name show through a whiteout, or make a
// directory look empty, and the VFS would cache the miss.

fn probe<T>(result: Result<T, FsError>) -> Result<Option<T>, FsError> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(
            FsError::NotFound
            | FsError::NameTooLong
            // The name is something else.
            | FsError::InvalidPath
            | FsError::IsADirectory
            // The filesystem has no such lookup. `Unsupported` is not here:
            // a synchronous lookup says so where only the asynchronous one
            // can answer, and FUSE for an errno it does not know.
            | FsError::NotImplemented
            | FsError::OperationNotSupported,
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

fn probe_file(dir: &dyn DirOps, name: &str) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
    probe(dir.try_lookup(name))
}

fn probe_dir(dir: &dyn DirOps, name: &str) -> Result<Option<TcbArc<dyn DirOps>>, FsError> {
    probe(dir.try_lookup_dir(name))
}

fn probe_whiteout(dir: &dyn DirOps, name: &str) -> Result<bool, FsError> {
    Ok(probe_file(dir, &whiteout_name(name))?.is_some())
}

async fn probe_file_async(
    dir: &dyn DirOps,
    name: &str,
) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
    probe(dir.lookup_async(name).await)
}

async fn probe_dir_async(
    dir: &dyn DirOps,
    name: &str,
) -> Result<Option<TcbArc<dyn DirOps>>, FsError> {
    probe(dir.lookup_dir_async(name).await)
}

async fn probe_whiteout_async(dir: &dyn DirOps, name: &str) -> Result<bool, FsError> {
    Ok(probe_file_async(dir, &whiteout_name(name)).await?.is_some())
}

async fn probe_opaque_async(dir: &dyn DirOps) -> Result<bool, FsError> {
    if probe_file_async(dir, OPAQUE_MARKER).await?.is_some() {
        return Ok(true);
    }
    Ok(has_opaque_xattr(dir).await)
}

/// Linux overlayfs's on-disk opaque-directory mark (`ovl_is_opaque`):
/// the `trusted.overlay.opaque` xattr set to `"y"` — or, on a
/// `userxattr` mount (rootless podman, where `trusted.*` is not
/// writable), `user.overlay.opaque`. A layer produced by Linux carries
/// this form, not NARF's `.wh..wh..opq` marker; without recognising it,
/// names from layers below an opaque directory leak into the merged
/// view. Both names are probed regardless of mount options: a layer
/// does not record which form its creator used, and either mark means
/// the same thing. Async only — `get_xattr` has no synchronous form,
/// so the sync probes keep seeing the marker form alone.
async fn has_opaque_xattr(dir: &dyn DirOps) -> bool {
    for name in ["trusted.overlay.opaque", "user.overlay.opaque"] {
        if dir.get_xattr(name).await.is_ok_and(|value| value == b"y") {
            return true;
        }
    }
    false
}

/// Finish a lookup from a synchronous entry point. An in-memory layer answers
/// at the first poll. A block-backed one, or a rename in progress, has to be
/// waited for, as those filesystems wait in their own synchronous lookups.
fn wait_layers<T>(mut lookup: FsFuture<'_, T>) -> Result<T, FsError> {
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match lookup.as_mut().poll(&mut context) {
        core::task::Poll::Ready(result) => result,
        core::task::Poll::Pending => crate::wait_sync(lookup),
    }
}

/// What every directory of one overlay mount shares.
struct OverlayMount {
    opts: OverlayOpts,
    /// The upper layer's root; `None` in a read-only overlay.
    upper: Option<TcbArc<dyn DirOps>>,
    /// The lower layers' roots, where a [`Redirect::FromRoot`] starts.
    root_lowers: TcbVec<Layer>,
    /// Whether every layer admits the mounter ([`DirOps::admits_caller`]).
    /// Whoever uses the overlay, its layers are used with the mounter's
    /// credential (`ovl_permission`, `ovl_override_creds`). The overlay's own
    /// mode check is the VFS's, whatever a layer's [`DirOps::mode_check`] is.
    admitted: bool,
    /// Held while a directory is copied up or a name is created, renamed or
    /// removed, so none of them sees a name, or an [`UpperDir`]'s place in the
    /// tree, change under it.
    layout: Mutex<()>,
    /// Odd while names change ([`Changing`]). A lookup reads several layers,
    /// so one that saw this change in between starts again: what it found may
    /// be half of a rename. A finished copy-up counts as a change as well: a
    /// lookup that missed the copy must not take the lower one for current.
    changes: AtomicU64,
    /// Numbers the names of copies that are to have none.
    unnamed: AtomicU64,
    /// The lower regular files that were copied up and are still held, by the
    /// key of the copy: Linux's inode hash, which a lookup of the copy by any
    /// name finds the `ovl_inode` in (`ovl_get_inode`).
    copies: IrqSafeSpinLock<TcbMap<InodeKey, TcbWeak<OverlayFile>>>,
    /// Whether there was one yet. Until then a lookup takes no lock.
    has_copies: AtomicBool,
    /// Asked before anything is looked up, read or changed in a layer.
    access: LayerAccess,
}

/// The names of a mount are changing. Made and dropped with `layout` held.
struct Changing<'a>(&'a OverlayMount);

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        self.0.changes.fetch_add(1, Ordering::AcqRel);
    }
}

impl OverlayMount {
    /// `ovl_get_layers`, `ovl_get_upper`: one deeper than the deepest layer.
    fn stack_depth(&self) -> u32 {
        let lowers = self.root_lowers.iter().map(|lower| &lower.dir);
        let layers = self.upper.iter().chain(lowers);
        let deepest = layers.map(|dir| dir.fs_stack_depth()).max().unwrap_or(0);
        deepest.saturating_add(1)
    }

    fn changing(&self) -> Changing<'_> {
        self.changes.fetch_add(1, Ordering::AcqRel);
        Changing(self)
    }

    /// Have the lookups under way start again, as something was copied up. Its
    /// `UpperDir` or `OverlayFile` knows the copy and is still held, so a
    /// lookup that starts from here on finds one or the other.
    fn copied(&self) {
        self.changes.fetch_add(2, Ordering::AcqRel);
    }

    /// The file that `upper`, which a lookup found in the upper layer, is the
    /// copy of, if anybody still holds it from before the copy-up.
    fn copied_from(&self, upper: &dyn FileOps) -> Option<TcbArc<OverlayFile>> {
        if !self.has_copies.load(Ordering::Acquire) {
            return None;
        }
        let key = upper.inode_key();
        self.copies.lock().get(&key).and_then(TcbWeak::upgrade)
    }

    /// The change counter, once no change is under way.
    async fn settled(&self) -> u64 {
        loop {
            let seen = self.changes.load(Ordering::Acquire);
            if seen % 2 == 0 {
                return seen;
            }
            drop(self.layout.lock().await);
        }
    }

    /// Whether what was found since the counter read `seen` still holds. A
    /// caller that holds `layout` has no `seen`: nothing changes under it.
    fn unchanged(&self, seen: Option<u64>) -> bool {
        seen.is_none_or(|seen| self.changes.load(Ordering::Acquire) == seen)
    }

    /// [`Self::unchanged`], asked after a look into a table of [`Weak`]s:
    /// where the entry was gone, a change made before it went is seen.
    fn still_unchanged(&self, seen: Option<u64>) -> bool {
        // Pairs with the release of the last `Arc`.
        core::sync::atomic::fence(Ordering::Acquire);
        self.unchanged(seen)
    }

    /// The xattr that marks a directory of this mount's upper opaque, if the
    /// mounter may set it.
    fn opaque_xattr(&self) -> Option<&'static str> {
        self.opts.redirect_xattr?;
        Some(if self.opts.userxattr {
            "user.overlay.opaque"
        } else {
            "trusted.overlay.opaque"
        })
    }

    /// The prefix of the xattrs that are the overlay's own
    /// (`ovl_is_private_xattr`).
    fn private_xattrs(&self) -> &'static str {
        if self.opts.userxattr {
            "user.overlay."
        } else {
            "trusted.overlay."
        }
    }

    /// Whatever was just made at `name` in the upper directory `dir` belongs to
    /// the mounter until it is given its owners.
    async fn claim(
        &self,
        dir: &dyn DirOps,
        name: &str,
        file: TcbArc<dyn FileOps>,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        if let Some((uid, gid)) = self.access.ids().filter(|ids| *ids != file.owners()) {
            if let Err(error) = file.set_owners(uid, gid).await {
                let _ = dir.unlink(name).await;
                return Err(error);
            }
        }
        Ok(file)
    }

    /// Make the empty file `name` in the upper directory `dir`.
    async fn make_file(
        &self,
        dir: &dyn DirOps,
        name: &str,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let file = match self.access.ids() {
            Some((uid, gid)) => dir.create_with_attrs(name, 0o600, uid, gid).await?,
            None => return dir.create_with_attrs(name, 0o600, 0, 0).await,
        };
        self.claim(dir, name, file).await
    }

    /// Mark a directory opaque: nothing at its path in the layers below shows.
    async fn mark_new_opaque(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        match self.make_file(dir, OPAQUE_MARKER).await {
            Ok(_) | Err(FsError::Busy) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// [`Self::mark_new_opaque`] for a directory that was there before.
    async fn mark_opaque(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        self.access.modify(dir).await?;
        self.mark_new_opaque(dir).await
    }

    /// Ask whether `name` may be removed from the upper directory `dir`, or
    /// replaced there, if it has it (`may_delete`).
    async fn may_remove(&self, dir: &dyn DirOps, name: &str) -> Result<(), FsError> {
        if !self.access.is_checked() {
            return Ok(());
        }
        let owners = match probe_dir_async(dir, name).await? {
            Some(found) => Some(found.dir_owners()),
            None => (probe_file_async(dir, name).await?).map(|file| file.owners()),
        };
        match owners {
            Some(owners) => self.access.remove(dir, owners),
            None => Ok(()),
        }
    }

    /// Remove `file`, which was made at `name` in the upper directory `dir`.
    /// By now the name may be something else's: a lower layer can take its
    /// time to answer.
    async fn discard(
        &self,
        dir: &dyn DirOps,
        name: &str,
        file: &dyn FileOps,
    ) -> Result<(), FsError> {
        if self.access.is_checked() {
            match probe_file_async(dir, name).await? {
                Some(there)
                    if there.inode_key() == file.inode_key() && file.inode_key().ino != 0 => {}
                _ => return Ok(()),
            }
            self.access.remove(dir, file.owners())?;
        }
        dir.unlink(name).await
    }

    /// Remove the whiteouts and the opaque mark of an upper directory whose
    /// merged view is empty (`ovl_cleanup_whiteouts`).
    async fn clear_internal_entries(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        for (name, file_type) in dir.enumerate_async(0, usize::MAX).await? {
            let internal = name.starts_with(WHITEOUT_PREFIX)
                || (file_type == FileType::Special
                    && dir
                        .lookup_async(&name)
                        .await
                        .is_ok_and(|file| is_linux_whiteout(file.as_ref())));
            if internal {
                self.may_remove(dir, &name).await?;
                dir.unlink(&name).await?;
            }
        }
        Ok(())
    }

    /// The redirect a layer's directory carries (`ovl_get_redirect_xattr`).
    async fn redirect_of(&self, dir: &dyn DirOps) -> Result<Option<Redirect>, FsError> {
        let Some(xattr) = self.opts.redirect_xattr else {
            return Ok(None);
        };
        match dir.get_xattr(xattr).await {
            Ok(value) => parse_redirect(&value).map(Some).ok_or(FsError::InvalidData),
            // `ovl_get_redirect_xattr`: only these mean that there is none.
            Err(
                FsError::NoData
                | FsError::NotFound
                | FsError::Unsupported
                | FsError::OperationNotSupported,
            ) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// One lower layer's part of a merged directory.
#[derive(Clone)]
struct Layer {
    /// The layer's position in the mount's `lowerdir` list.
    index: usize,
    dir: TcbArc<dyn DirOps>,
}

/// Where an [`UpperDir`] is in the overlay tree.
#[derive(Clone)]
enum Place {
    Root,
    Child {
        parent: TcbArc<UpperDir>,
        name: ArenaString,
    },
    /// Removed or replaced: nothing can be created under it any more.
    Removed,
}

/// The upper-layer side of one overlay directory, Linux's `ovl_inode` for a
/// directory. A lower-only directory has no upper one yet; a mutation walks
/// to the nearest existing upper ancestor and creates the missing chain.
///
/// Every lookup of a directory returns the same `UpperDir` while any of them
/// is held (`children`), so a handle opened before a rename follows the
/// directory to its new place, and a copy-up below it does not recreate the
/// old name.
struct UpperDir {
    mount: Arc<OverlayMount>,
    dir: IrqSafeSpinLock<Option<TcbArc<dyn DirOps>>>,
    lower_metadata: Option<TcbArc<dyn DirOps>>,
    place: IrqSafeSpinLock<Place>,
    /// The redirect stored on `dir` (`ovl_dentry_get_redirect`).
    redirect: IrqSafeSpinLock<Option<Redirect>>,
    children: IrqSafeSpinLock<TcbMap<ArenaString, TcbWeak<UpperDir>>>,
    /// The lower files looked up here that are still held.
    files: IrqSafeSpinLock<TcbMap<ArenaString, TcbWeak<OverlayFile>>>,
}

impl UpperDir {
    fn new(
        mount: Arc<OverlayMount>,
        place: Place,
        dir: Option<TcbArc<dyn DirOps>>,
        redirect: Option<Redirect>,
        lower_metadata: Option<TcbArc<dyn DirOps>>,
    ) -> TcbArc<Self> {
        TcbArc::new(Self {
            mount,
            dir: IrqSafeSpinLock::new(dir),
            lower_metadata,
            place: IrqSafeSpinLock::new(place),
            redirect: IrqSafeSpinLock::new(redirect),
            children: IrqSafeSpinLock::new(TcbMap::new()),
            files: IrqSafeSpinLock::new(TcbMap::new()),
        })
    }

    /// The upper side of the child directory `name`, which a lookup just
    /// found to be `dir` (carrying `redirect`) in the upper layer. `None` when
    /// names changed since the lookup read `seen`.
    fn child(
        self: &TcbArc<Self>,
        name: &str,
        dir: Option<TcbArc<dyn DirOps>>,
        redirect: Option<Redirect>,
        lower_metadata: Option<TcbArc<dyn DirOps>>,
        seen: Option<u64>,
    ) -> Option<TcbArc<Self>> {
        let known = {
            let mut children = self.children.lock();
            let known = children.get(name).and_then(TcbWeak::upgrade);
            if !self.mount.still_unchanged(seen) {
                // `known` may be the last reference, whose drop takes the lock.
                drop(children);
                return None;
            }
            match known {
                Some(known) => known,
                None => {
                    let place = Place::Child {
                        parent: TcbArc::clone(self),
                        name: ArenaString::copy_from_str(name),
                    };
                    let mount = Arc::clone(&self.mount);
                    let child = Self::new(mount, place, dir, redirect, lower_metadata);
                    children.insert(ArenaString::copy_from_str(name), TcbArc::downgrade(&child));
                    return Some(child);
                }
            }
        };
        if let Some(dir) = dir {
            known.publish(dir);
        }
        if redirect.is_some() {
            *known.redirect.lock() = redirect;
        }
        Some(known)
    }

    /// The file `name`, which a lookup in the directory that `dir` is the key
    /// of just found to be `lower` in a lower layer, with its metadata in the
    /// upper file `metacopy` if there is one. `None` when names changed since
    /// the lookup read `seen`.
    ///
    /// Every lookup returns the same [`OverlayFile`] while any of them is
    /// held, so all of them see the copy that a write, or a rename, through
    /// one of them makes (Linux keeps it in the one `ovl_inode`).
    fn file(
        self: &TcbArc<Self>,
        dir: InodeKey,
        name: &str,
        lower: TcbArc<dyn FileOps>,
        metacopy: Option<TcbArc<dyn FileOps>>,
        seen: u64,
    ) -> Option<TcbArc<OverlayFile>> {
        let key = match &self.mount.upper {
            Some(_) => split_key(dir, name, lower.as_ref()),
            // Nothing is ever copied up.
            None => lower_key(lower.inode_key(), lower.inode_attrs().dev),
        };
        let mut files = self.files.lock();
        let known = files.get(name).and_then(TcbWeak::upgrade);
        if !self.mount.still_unchanged(Some(seen)) {
            // `known` may be the last reference, whose drop takes the lock.
            drop(files);
            return None;
        }
        if known.is_some() {
            return known;
        }
        let place = (TcbArc::clone(self), name.to_string());
        let file = OverlayFile::new(key, place, lower, metacopy);
        files.insert(ArenaString::copy_from_str(name), TcbArc::downgrade(&file));
        Some(file)
    }

    /// The held lower file `name`, if there is one.
    fn known_file(&self, name: &str) -> Option<TcbArc<OverlayFile>> {
        self.files.lock().get(name).and_then(TcbWeak::upgrade)
    }

    /// Take the lower file `name` out of the tree, as it was removed, moved or
    /// replaced. A copy-up of it that has yet to run gets no name.
    fn forget_file(&self, name: &str) {
        let file = self.files.lock().remove(name);
        if let Some(file) = file.and_then(|file| file.upgrade()) {
            let old = file.place.lock().take();
            drop(old);
        }
    }

    fn is_removed(&self) -> bool {
        matches!(*self.place.lock(), Place::Removed)
    }

    fn get(&self) -> Option<TcbArc<dyn DirOps>> {
        self.dir.lock().clone()
    }

    fn place(&self) -> Place {
        self.place.lock().clone()
    }

    fn publish(&self, candidate: TcbArc<dyn DirOps>) -> TcbArc<dyn DirOps> {
        let mut slot = self.dir.lock();
        if let Some(existing) = slot.as_ref() {
            return TcbArc::clone(existing);
        }
        *slot = Some(TcbArc::clone(&candidate));
        candidate
    }

    /// Take the child `name` out of the tree, as its directory was removed
    /// or replaced.
    fn forget_child(&self, name: &str) {
        let child = self.children.lock().remove(name);
        if let Some(child) = child.and_then(|child| child.upgrade()) {
            // The old place holds this directory; drop it outside the lock.
            let old = core::mem::replace(&mut *child.place.lock(), Place::Removed);
            drop(old);
        }
    }

    /// Follow a rename of this directory to `name` in `parent`.
    fn move_to(self: &TcbArc<Self>, parent: &TcbArc<UpperDir>, name: &str) {
        let place = Place::Child {
            parent: TcbArc::clone(parent),
            name: ArenaString::copy_from_str(name),
        };
        let old = core::mem::replace(&mut *self.place.lock(), place);
        if let Place::Child { parent, name } = &old {
            let mut children = parent.children.lock();
            // An exchange may have put the other directory here already.
            if children
                .get(name)
                .is_some_and(|child| core::ptr::eq(child.as_ptr(), TcbArc::as_ptr(self)))
            {
                children.remove(name);
            }
        }
        parent
            .children
            .lock()
            .insert(ArenaString::copy_from_str(name), TcbArc::downgrade(self));
    }

    /// Whether this directory is `ancestor` or somewhere below it.
    fn is_within(self: &TcbArc<Self>, ancestor: &TcbArc<UpperDir>) -> bool {
        let mut cursor = TcbArc::clone(self);
        loop {
            if TcbArc::ptr_eq(&cursor, ancestor) {
                return true;
            }
            match cursor.place() {
                Place::Child { parent, .. } => cursor = parent,
                Place::Root | Place::Removed => return false,
            }
        }
    }

    fn ensure<'a>(self: &'a TcbArc<Self>) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            if let Some(dir) = self.get() {
                return Ok(dir);
            }
            let _layout = self.mount.layout.lock().await;
            self.ensure_locked().await
        })
    }

    /// [`UpperDir::ensure`] for a caller that holds the mount's `layout`.
    fn ensure_locked<'a>(self: &'a TcbArc<Self>) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let mut missing: Vec<(TcbArc<UpperDir>, ArenaString)> = Vec::new();
            let mut cursor = TcbArc::clone(self);
            let mut parent_dir = loop {
                if let Some(dir) = cursor.get() {
                    break dir;
                }
                let (parent, name) = match cursor.place() {
                    Place::Child { parent, name } => (parent, name),
                    Place::Root => return Err(FsError::ReadOnly),
                    Place::Removed => return Err(FsError::NotFound),
                };
                missing.push((cursor, name));
                cursor = parent;
            };

            for (slot, name) in missing.iter().rev() {
                // The owners are read once: a layer may answer otherwise later.
                let lower = match slot.lower_metadata.as_ref() {
                    Some(lower) => {
                        let (uid, gid) = copied_owners(lower.dir_owners())?;
                        if !parent_dir.can_own(uid, gid) {
                            return Err(FsError::Overflow);
                        }
                        self.mount.access.give((uid, gid))?;
                        Some(((uid, gid), lower.dir_mode(), dir_times(lower.as_ref())))
                    }
                    None => None,
                };
                self.mount.access.modify(parent_dir.as_ref()).await?;
                let parent_times = dir_times(parent_dir.as_ref());
                let created = match parent_dir.mkdir(name).await {
                    Ok(dir) => {
                        let copied = match lower {
                            Some((owners, mode, times)) => {
                                set_dir_metadata(dir.as_ref(), owners, mode, times).await
                            }
                            None => Ok(()),
                        };
                        if let Err(error) = copied {
                            let _ = parent_dir.rmdir(name).await;
                            return Err(error);
                        }
                        dir
                    }
                    // Someone made it in the layer itself, past the overlay:
                    // its owners and mode are theirs.
                    Err(FsError::Busy) => parent_dir
                        .lookup_dir_async(name)
                        .await
                        .map_err(|_| FsError::Busy)?,
                    Err(error) => return Err(error),
                };
                // Copying up changes nothing that the overlay shows
                // (`ovl_copy_up_one`: "Restore timestamps on parent").
                if slot.lower_metadata.is_some() {
                    let _ = set_dir_times(parent_dir.as_ref(), parent_times).await;
                }
                parent_dir = slot.publish(created);
                self.mount.copied();
            }
            Ok(parent_dir)
        })
    }

    /// Record on this copied-up directory where its lower part is, before a
    /// rename takes it from there (`ovl_set_redirect`). `samedir` is whether
    /// the rename stays inside one directory, where the present name is
    /// enough. A redirect the directory already has stays valid, unless it
    /// is a sibling name and the parent now changes.
    async fn set_redirect(self: &TcbArc<Self>, samedir: bool) -> Result<(), FsError> {
        let present = self.redirect.lock().clone();
        match present {
            Some(Redirect::FromRoot(_)) => return Ok(()),
            Some(Redirect::Sibling(_)) if samedir => return Ok(()),
            _ => {}
        }
        let redirect = match self.place() {
            Place::Child { name, .. } if samedir => Redirect::Sibling(name),
            _ => Redirect::FromRoot(
                self.lower_path()?
                    .into_iter()
                    .map(|c| ArenaString::copy_from_str(&c))
                    .collect(),
            ),
        };
        let value = redirect.to_value();
        // Whatever keeps the redirect from being stored — a path that is too
        // long, an upper filesystem without xattrs — leaves the caller to
        // copy the tree.
        let xattr = self.mount.opts.redirect_xattr;
        let (Some(xattr), Some(dir), true) = (xattr, self.get(), value.len() <= REDIRECT_MAX)
        else {
            return Err(FsError::CrossDevice);
        };
        (self.mount.access.modify(dir.as_ref()).await).map_err(|_| FsError::CrossDevice)?;
        dir.set_xattr(xattr, value.as_bytes(), 0)
            .await
            .map_err(|_| FsError::CrossDevice)?;
        *self.redirect.lock() = Some(redirect);
        Ok(())
    }

    /// The path of this directory's lower part from the layer roots: its own
    /// path with every renamed component replaced by its redirect
    /// (`ovl_get_redirect`).
    fn lower_path(self: &TcbArc<Self>) -> Result<Vec<String>, FsError> {
        let mut reversed = Vec::new();
        let mut cursor = TcbArc::clone(self);
        loop {
            let (parent, name) = match cursor.place() {
                Place::Child { parent, name } => (parent, name),
                Place::Root => break,
                Place::Removed => return Err(FsError::NotFound),
            };
            let redirect = cursor.redirect.lock().clone();
            match redirect {
                None => reversed.push(String::from(name.as_str())),
                Some(Redirect::Sibling(name)) => reversed.push(String::from(name.as_str())),
                Some(Redirect::FromRoot(path)) => {
                    reversed.extend(path.into_iter().rev().map(|c| String::from(c.as_str())));
                    break;
                }
            }
            cursor = parent;
        }
        reversed.reverse();
        Ok(reversed)
    }
}

/// Dropping a directory can drop its parent, and so on up: taken one at a
/// time, since the path is as deep as userspace made it.
impl Drop for UpperDir {
    fn drop(&mut self) {
        let mut place = core::mem::replace(&mut *self.place.lock(), Place::Removed);
        while let Place::Child { parent, name } = place {
            forget_dropped(&parent.children, &name);
            let Some(parent) = TcbArc::into_inner(parent) else {
                break;
            };
            place = core::mem::replace(&mut *parent.place.lock(), Place::Removed);
        }
    }
}

/// Remove the entry of something being dropped from its directory's table,
/// unless the name has been given to something else.
fn forget_dropped<K, Q, T>(table: &IrqSafeSpinLock<TcbMap<K, TcbWeak<T>>>, name: &Q)
where
    K: Ord + core::borrow::Borrow<Q>,
    Q: Ord + ?Sized,
{
    let mut table = table.lock();
    if table
        .get(name)
        .is_some_and(|entry| entry.strong_count() == 0)
    {
        table.remove(name);
    }
}

/// One name being looked up through the layers, Linux's `ovl_lookup_data`.
struct DirSearch {
    /// What to look up next: one name, or a path from the layer roots once
    /// a [`Redirect::FromRoot`] was met.
    path: Vec<String>,
    from_root: bool,
    /// Nothing below the layer just searched may be merged.
    stop: bool,
    /// The redirect on the last directory found, if any was met.
    redirect: Option<Redirect>,
}

impl DirSearch {
    fn new(name: &str) -> Self {
        Self {
            path: alloc::vec![name.to_string()],
            from_root: false,
            stop: false,
            redirect: None,
        }
    }

    /// Look the path up in one layer from `base` (`ovl_lookup_layer`), and
    /// note what its directories say about the layers below. `last` is
    /// whether there are none.
    async fn layer(
        &mut self,
        mount: &OverlayMount,
        base: &TcbArc<dyn DirOps>,
        last: bool,
    ) -> Result<Option<TcbArc<dyn DirOps>>, FsError> {
        let mut dir = TcbArc::clone(base);
        // Counted from the end: a redirect can change what is before it.
        let mut left = self.path.len();
        loop {
            let at = self.path.len() - left;
            let Some(name) = self.path.get(at).cloned() else {
                return Ok(Some(dir));
            };
            mount.access.search(dir.as_ref()).await?;
            // Directory first: a block-backed filesystem answers `lookup`
            // for directories too.
            let Some(found) = probe_dir_async(dir.as_ref(), &name).await? else {
                // A whiteout or a non-directory hides what is below it.
                if probe_file_async(dir.as_ref(), &name).await?.is_some()
                    || probe_whiteout_async(dir.as_ref(), &name).await?
                {
                    self.stop = true;
                }
                return Ok(None);
            };
            let inside = core::mem::replace(&mut dir, found);
            left -= 1;
            if last {
                continue;
            }
            if probe_opaque_async(dir.as_ref()).await? {
                self.stop = true;
                continue;
            }
            let Some(redirect) = mount.redirect_of(dir.as_ref()).await? else {
                // A whiteout beside a directory: one made over a deleted lower
                // directory, or one being removed, that did not get further.
                // Either way it has nothing below it. (One renamed to here
                // has a redirect if it has.)
                if probe_whiteout_async(inside.as_ref(), &name).await? {
                    self.stop = true;
                }
                continue;
            };
            match &redirect {
                Redirect::Sibling(name) => self.path[at] = String::from(name.as_str()),
                Redirect::FromRoot(path) => {
                    let rest = self.path.split_off(at + 1);
                    self.path = path
                        .iter()
                        .map(|c| String::from(c.as_str()))
                        .chain(rest)
                        .collect();
                    self.from_root = true;
                    // An opaque ancestor says nothing about another path.
                    self.stop = false;
                }
            }
            self.redirect = Some(redirect);
        }
    }
}

/// Give `dir`, a new directory, the owners and mode of the one it is a copy of.
async fn set_dir_metadata(
    dir: &dyn DirOps,
    (uid, gid): (u32, u32),
    mode: u16,
    times: Option<LayerTimes>,
) -> Result<(), FsError> {
    // The owners first: until it has them, an ID mapping may not let the mode
    // be set.
    dir.set_dir_owners_async(uid, gid).await?;
    dir.set_dir_mode_async(mode).await?;
    set_dir_times(dir, times).await
}

/// The atime and mtime of an inode in a layer.
type LayerTimes = (WallNs, WallNs);

/// The times `attrs` has, if its filesystem keeps them.
fn exact_times(attrs: InodeAttrs) -> Option<LayerTimes> {
    attrs.has_times.then_some((attrs.atime_ns, attrs.mtime_ns))
}

fn dir_times(dir: &dyn DirOps) -> Option<LayerTimes> {
    exact_times(dir.inode_attrs())
}

/// `ovl_set_timestamps`. A layer that keeps no times is left alone.
async fn set_dir_times(dir: &dyn DirOps, times: Option<LayerTimes>) -> Result<(), FsError> {
    let Some((atime, mtime)) = times else {
        return Ok(());
    };
    match dir.set_dir_times_async(Some(atime), Some(mtime)).await {
        Ok(()) | Err(FsError::Unsupported) => Ok(()),
        Err(error) => Err(error),
    }
}

/// What an overlay shows of the times and flags of an inode that `attrs`
/// describes. LINUX-GAP: only the flags of a file that is in the upper layer
/// can be changed (`ovl_fileattr_set`), and a copy there starts without them
/// (`ovl_copy_fileattr`).
/// LINUX-GAP: `st_dev` and `st_nlink` are not the overlay's own yet.
fn shown_attrs(attrs: InodeAttrs) -> InodeAttrs {
    InodeAttrs {
        atime_ns: attrs.atime_ns,
        ctime_ns: attrs.ctime_ns,
        mtime_ns: attrs.mtime_ns,
        has_times: attrs.has_times,
        // Not shown while it is not `tracked`, but an overlay on this one asks.
        nlink: attrs.nlink,
        flags: attrs.flags,
        statx_flags: attrs.statx_flags,
        ..InodeAttrs::default()
    }
}

/// The owners of a copy. `ovl_copy_up_one` is `EOVERFLOW` for an inode that
/// the lower layer's ID mapping leaves without one.
fn copied_owners(owners: (u32, u32)) -> Result<(u32, u32), FsError> {
    if crate::has_unmapped_id(owners) {
        return Err(FsError::Overflow);
    }
    Ok(owners)
}

/// A mounted overlay. A missing upper creates Linux's read-only lower-only
/// form; attempts to mutate it return `ReadOnly`.
pub struct OverlayFs {
    name: &'static str,
    mount: Arc<OverlayMount>,
    root_upper: TcbArc<UpperDir>,
    /// Filesystem instances whose directories are layers here. A layer's
    /// `DirOps` need not keep its instance alive (btrfs nodes hold only a
    /// weak volume reference), so an overlay built from `instance.root()`
    /// owns the instance too.
    pinned: TcbVec<TcbArc<dyn FsInstance>>,
    /// The superblocks that the layers are on (`clone_private_mount`): an
    /// unmount of one goes ahead, and the overlay has it until its own.
    layer_mounts: IrqSafeSpinLock<TcbVec<TcbArc<crate::SuperActive>>>,
}

impl fmt::Debug for OverlayFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayFs")
            .field("name", &self.name)
            .field("writable", &self.mount.upper.is_some())
            .field("lowers", &self.mount.root_lowers.len())
            .finish()
    }
}

impl OverlayFs {
    /// Construct a writable overlay. `lowers[0]` has the highest priority.
    pub fn new(
        name: &'static str,
        upper: TcbArc<dyn DirOps>,
        lowers: Vec<TcbArc<dyn DirOps>>,
    ) -> Self {
        Self::from_layers(name, Some(upper), lowers)
    }

    /// Construct a read-only overlay from lower layers.
    pub fn new_read_only(name: &'static str, lowers: Vec<TcbArc<dyn DirOps>>) -> Self {
        Self::from_layers(name, None, lowers)
    }

    fn from_layers(
        name: &'static str,
        upper: Option<TcbArc<dyn DirOps>>,
        mut lowers: Vec<TcbArc<dyn DirOps>>,
    ) -> Self {
        if let Some(opaque) = lowers.iter().position(|lower| is_opaque(lower.as_ref())) {
            lowers.truncate(opaque + 1);
        }
        let root_lowers = lowers
            .into_iter()
            .enumerate()
            .map(|(index, dir)| Layer { index, dir })
            .collect();
        let (mount, root_upper) = Self::assemble(
            upper,
            root_lowers,
            OverlayOpts::default(),
            LayerAccess::default(),
        );
        Self {
            name,
            mount,
            root_upper,
            pinned: TcbVec::new(),
            layer_mounts: IrqSafeSpinLock::new(TcbVec::new()),
        }
    }

    fn assemble(
        upper: Option<TcbArc<dyn DirOps>>,
        root_lowers: TcbVec<Layer>,
        opts: OverlayOpts,
        access: LayerAccess,
    ) -> (Arc<OverlayMount>, TcbArc<UpperDir>) {
        let admitted = (upper.iter())
            .chain(root_lowers.iter().map(|lower| &lower.dir))
            .all(|dir| dir.admits_caller());
        let mount = Arc::new(OverlayMount {
            opts,
            admitted,
            upper: upper.clone(),
            root_lowers,
            layout: Mutex::new(()),
            changes: AtomicU64::new(0),
            unnamed: AtomicU64::new(0),
            copies: IrqSafeSpinLock::new(TcbMap::new()),
            has_copies: AtomicBool::new(false),
            access,
        });
        let root_upper = UpperDir::new(Arc::clone(&mount), Place::Root, upper, None, None);
        (mount, root_upper)
    }

    /// Mount options with on-disk semantics: redirect_dir, metacopy,
    /// userxattr.
    pub fn with_options(self, opts: OverlayOpts) -> Self {
        let access = self.mount.access.clone();
        self.reassembled(opts, access)
    }

    /// Do what is done in the layers with these credentials. `None` is for a
    /// mount that no check would refuse anything, like the kernel's own.
    pub fn mounted_by(self, mounter: Option<Arc<dyn OverlayMounter>>) -> Self {
        let opts = self.mount.opts;
        self.reassembled(opts, LayerAccess::new(mounter))
    }

    fn reassembled(mut self, opts: OverlayOpts, access: LayerAccess) -> Self {
        let lowers = self.mount.root_lowers.clone();
        let (mount, root_upper) = Self::assemble(self.root_upper.get(), lowers, opts, access);
        self.mount = mount;
        self.root_upper = root_upper;
        self
    }

    /// Keep `instance` alive for as long as this overlay: its root (or a
    /// directory in it) is one of the layers.
    pub fn pin_instance(mut self, instance: TcbArc<dyn FsInstance>) -> Self {
        self.pinned.push(instance);
        self
    }

    /// Keep the superblocks of the layers active for as long as this overlay.
    pub fn on_mounts(mut self, layers: Vec<TcbArc<crate::SuperActive>>) -> Self {
        self.layer_mounts = IrqSafeSpinLock::new(layers.into_iter().collect());
        self
    }
}

impl FsInstance for OverlayFs {
    /// `ovl_put_super` -> `ovl_free_fs`.
    fn put_super(&self) -> Vec<TcbArc<crate::SuperActive>> {
        core::mem::take(&mut *self.layer_mounts.lock())
            .into_iter()
            .collect()
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(OverlayDir {
            upper: TcbArc::clone(&self.root_upper),
            lowers: self.mount.root_lowers.clone(),
            mount: Arc::clone(&self.mount),
        })
    }

    fn name(&self) -> &str {
        self.name
    }

    /// `overlay`, except that the overlay owning its lower instance stands in
    /// for that filesystem (see `magic`).
    fn fs_type(&self) -> &str {
        match self.pinned.first() {
            Some(lower) => lower.fs_type(),
            None => "overlay",
        }
    }

    fn statfs_fsid(&self) -> Option<u64> {
        self.pinned.first().and_then(|lower| lower.statfs_fsid())
    }

    /// `ovl_statfs` reports `OVERLAYFS_SUPER_MAGIC`. The overlay that owns
    /// its lower instance stands in for that filesystem instead — the
    /// session-writable root over an installed btrfs root is that btrfs to
    /// everything above it (see `reconfigure`) — so it reports the lower's.
    fn magic(&self) -> u64 {
        match self.pinned.first() {
            Some(lower) => lower.magic(),
            None => crate::super_magic::OVERLAYFS_SUPER_MAGIC,
        }
    }

    /// An overlay that owns its lower instance stands in for that filesystem:
    /// the session-writable root over an installed btrfs root. A remount with
    /// the installed fstab's options (`systemd-remount-fs` runs `mount -o
    /// remount /`) is validated and recorded by the lower, which never
    /// becomes writable through this. Without an owned lower, Linux overlayfs
    /// accepts no reconfiguration parameters either.
    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        match self.pinned.first() {
            Some(lower) => lower.reconfigure(options),
            None => Err(FsError::Unsupported),
        }
    }

    fn show_options(&self) -> alloc::string::String {
        self.pinned
            .first()
            .map(|lower| lower.show_options())
            .unwrap_or_default()
    }
}

struct OverlayDir {
    upper: TcbArc<UpperDir>,
    /// The lower directories merged here, topmost first. With an upper one
    /// the directory is Linux's `OVL_TYPE_MERGE`.
    lowers: TcbVec<Layer>,
    mount: Arc<OverlayMount>,
}

/// A free name something is about to be made at. No name changes meanwhile.
struct NewName<'a> {
    /// Set where a whiteout is involved. Without one a lookup finds nothing,
    /// or what was made, and need not wait.
    changing: Option<Changing<'a>>,
    _layout: MutexGuard<'a, ()>,
    /// The upper directory to make it in.
    upper: TcbArc<dyn DirOps>,
}

struct ChildLayers {
    upper: Option<TcbArc<dyn DirOps>>,
    /// The redirect on `upper`.
    redirect: Option<Redirect>,
    lowers: TcbVec<Layer>,
}

/// Where a name that is not a directory was found.
enum FoundFile {
    Upper(TcbArc<dyn FileOps>),
    Lower(TcbArc<dyn FileOps>),
    /// The metadata in the upper layer and the data in a lower one.
    Metacopy {
        upper: TcbArc<dyn FileOps>,
        lower: TcbArc<dyn FileOps>,
    },
}

/// What a name in a merged directory is, for a rename.
enum Entry {
    Dir(TcbArc<OverlayDir>),
    /// Anything but a directory.
    File(TcbArc<dyn FileOps>),
}

impl fmt::Debug for OverlayDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayDir")
            .field("upper_present", &self.upper.get().is_some())
            .field("lowers", &self.lowers.len())
            .finish()
    }
}

impl OverlayDir {
    fn upper_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        self.upper.get()
    }

    /// The directory whose attributes the merged one has.
    fn top_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        self.upper_dir()
            .or_else(|| self.lowers.first().map(|lower| TcbArc::clone(&lower.dir)))
    }

    /// Whether the xattr `name` of the real directory is one of this directory
    /// too. The overlay's own are not (`ovl_own_xattr_get`). LINUX-GAP: nor are
    /// POSIX ACLs.
    fn shows_xattr(&self, name: &str) -> bool {
        !name.starts_with(self.mount.private_xattrs()) && AclType::from_xattr_name(name).is_none()
    }

    /// The upper directory, to change its xattr `name` as the mounter
    /// (`ovl_xattr_set`). LINUX-GAP: the xattrs that a lower directory has are
    /// not copied up with it.
    async fn upper_for_xattr(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        if !self.shows_xattr(name) {
            return Err(FsError::Unsupported);
        }
        let upper = self.upper.ensure().await?;
        self.mount.access.modify(upper.as_ref()).await?;
        Ok(upper)
    }

    /// The upper directory, to make or remove names in, for a caller that
    /// holds the mount's `layout`.
    async fn upper_to_modify(&self) -> Result<TcbArc<dyn DirOps>, FsError> {
        let upper = self.upper.ensure_locked().await?;
        self.mount.access.modify(upper.as_ref()).await?;
        Ok(upper)
    }

    /// Ask whether `old_name` may be moved from one upper directory to
    /// `new_name` in another (`may_delete`, `may_create`).
    async fn may_move(
        &self,
        source: &dyn DirOps,
        old_name: &str,
        target: &dyn DirOps,
        new_name: &str,
    ) -> Result<(), FsError> {
        self.mount.access.modify(source).await?;
        self.mount.access.modify(target).await?;
        self.mount.may_remove(source, old_name).await?;
        self.mount.may_remove(target, new_name).await
    }

    /// The lower directories merged here. A handle to a directory that was
    /// removed or replaced has none: its lower part is under a whiteout.
    fn lowers(&self) -> &[Layer] {
        if self.upper.is_removed() {
            &[]
        } else {
            &self.lowers
        }
    }

    /// The merged directory's names, sorted — `ovl_dir_read_merged`. Layers
    /// are read top-down with ASYNC enumeration, so a block-backed (ext4)
    /// lower's entries are listed: its synchronous `enumerate` returns
    /// nothing that is not already cached, and an ext4 home's ~/.config used
    /// to list empty through the overlay. A whiteout hides the name in the
    /// layers below it and an opaque directory ends the walk.
    async fn merged_entries(&self) -> Result<Vec<(String, FileType)>, FsError> {
        let mut merged = BTreeMap::new();
        let mut hidden = BTreeSet::new();
        let mut layers = Vec::new();
        if let Some(upper) = self.upper_dir() {
            layers.push(upper);
        }
        layers.extend(self.lowers().iter().map(|lower| TcbArc::clone(&lower.dir)));

        for layer in layers {
            self.mount.access.list(layer.as_ref()).await?;
            let entries = layer.enumerate_async(0, usize::MAX).await?;
            // A Linux-created opaque directory carries the xattr form,
            // not the marker entry scanned for below.
            let mut opaque = has_opaque_xattr(layer.as_ref()).await;
            let mut markers = Vec::new();
            let mut whiteouts = BTreeSet::new();
            for (name, file_type) in &entries {
                if name == OPAQUE_MARKER {
                    opaque = true;
                } else if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                    markers.push(target.to_string());
                } else if *file_type == FileType::Special
                    && layer
                        .lookup_async(name)
                        .await
                        .is_ok_and(|file| is_linux_whiteout(file.as_ref()))
                {
                    whiteouts.insert(name.clone());
                }
            }
            for (name, file_type) in entries {
                if name.starts_with(WHITEOUT_PREFIX)
                    || whiteouts.contains(&name)
                    || hidden.contains(&name)
                    || merged.contains_key(&name)
                {
                    continue;
                }
                merged.insert(name, file_type);
            }
            // A marker hides the name in the layers below, not an entry
            // beside it: a rename writes one before it moves the entry.
            hidden.extend(markers);
            hidden.extend(whiteouts);
            if opaque {
                break;
            }
        }
        Ok(merged.into_iter().collect())
    }

    /// Whether a lower layer holds `name`, so that it shows once the upper
    /// entry goes (`ovl_lower_positive`). When a layer cannot be asked:
    /// "Assume something is there, we just couldn't access it."
    async fn lower_positive(&self, name: &str) -> bool {
        for lower in self.lowers() {
            let lower = lower.dir.as_ref();
            if self.mount.access.search(lower).await.is_err() {
                return true;
            }
            // Dir before file: a block-backed FS (ext2) answers `lookup` for
            // directories too.
            match probe_dir_async(lower, name).await {
                Ok(None) => {}
                Ok(Some(_)) | Err(_) => return true,
            }
            match probe_file_async(lower, name).await {
                Ok(None) => {}
                // A Linux whiteout is a deletion, not a positive entry.
                Ok(Some(file)) => return !is_linux_whiteout(file.as_ref()),
                Err(_) => return true,
            }
            match probe_whiteout_async(lower, name).await {
                Ok(false) => {}
                Ok(true) => return false,
                Err(_) => return true,
            }
        }
        false
    }

    fn lower_file(&self, name: &str) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        for lower in self.lowers() {
            let lower = lower.dir.as_ref();
            if probe_dir(lower, name)?.is_some() {
                return Ok(None);
            }
            if let Some(file) = probe_file(lower, name)? {
                return Ok(if is_linux_whiteout(file.as_ref()) {
                    None
                } else {
                    Some(file)
                });
            }
            if probe_whiteout(lower, name)? {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Async counterpart of [`lower_file`], for a block-backed (ext4) lower whose
    /// entries only resolve through `lookup_async`.
    async fn lower_file_async(&self, name: &str) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        for lower in self.lowers() {
            let lower = lower.dir.as_ref();
            self.mount.access.search(lower).await?;
            if probe_dir_async(lower, name).await?.is_some() {
                return Ok(None);
            }
            if let Some(file) = probe_file_async(lower, name).await? {
                return Ok(if is_linux_whiteout(file.as_ref()) {
                    None
                } else {
                    Some(file)
                });
            }
            if probe_whiteout_async(lower, name).await? {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Replace a Linux whiteout at `name` in `upper`, this directory's upper
    /// one, by a marker, which leaves the name free and the lower entry hidden.
    async fn free_name(&self, upper: &dyn DirOps, name: &str) -> Result<(), FsError> {
        if probe_file_async(upper, name)
            .await?
            .is_some_and(|file| is_linux_whiteout(file.as_ref()))
        {
            self.mount.may_remove(upper, name).await?;
            self.create_whiteout(upper, name).await?;
            upper.unlink(name).await?;
        }
        Ok(())
    }

    /// Drop the marker beside `name`, which `upper` now has an entry at: that
    /// hides the lower one by itself. One left behind only costs a directory
    /// entry.
    async fn drop_marker(&self, upper: &dyn DirOps, name: &str) {
        let marker = whiteout_name(name);
        if upper.lookup_async(&marker).await.is_ok()
            && self.mount.may_remove(upper, &marker).await.is_ok()
        {
            let _ = upper.unlink(&marker).await;
        }
    }

    /// Whether there was none yet, so that undoing this means removing it.
    async fn create_whiteout(&self, upper: &dyn DirOps, name: &str) -> Result<bool, FsError> {
        match self.mount.make_file(upper, &whiteout_name(name)).await {
            Ok(_) => Ok(true),
            Err(FsError::Busy) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Wait for a copy-up of `name` under way. For an operation about to take
    /// `layout`, which every lookup may wait for, and wait for the copy then.
    async fn finish_copy_up(&self, name: &str) {
        if let Some(file) = self.upper.known_file(name) {
            drop(file.copying.lock().await);
        }
    }

    /// [`OverlayDir::find_file`] through the layers' synchronous lookups.
    fn find_file_sync(&self, name: &str) -> Result<Option<FoundFile>, FsError> {
        if let Some(upper) = self.upper_dir() {
            if let Some(file) = probe_file(upper.as_ref(), name)? {
                // Only the asynchronous form can read the xattr of a metacopy.
                if self.mount.opts.metacopy && file.stat().mode.file_type == FileType::File {
                    return Err(FsError::Unsupported);
                }
                return Ok((!is_linux_whiteout(file.as_ref())).then_some(FoundFile::Upper(file)));
            }
            if probe_dir(upper.as_ref(), name)?.is_some() || probe_whiteout(upper.as_ref(), name)? {
                return Ok(None);
            }
        }
        Ok(self.lower_file(name)?.map(FoundFile::Lower))
    }

    /// Look `name` up in every layer as something other than a directory.
    /// Every layer is read through its async path: a block-backed (ext4) one
    /// answers a synchronous lookup only for what is cached already.
    async fn find_file(&self, name: &str) -> Result<Option<FoundFile>, FsError> {
        if let Some(upper) = self.upper_dir() {
            self.mount.access.search(upper.as_ref()).await?;
            if let Some(file) = probe_file_async(upper.as_ref(), name).await? {
                if is_linux_whiteout(file.as_ref()) {
                    return Ok(None);
                }
                // metacopy (#4118): the upper file is metadata only; data
                // lives in the lower of the same name.
                if self.mount.opts.metacopy && file.stat().mode.file_type == FileType::File {
                    let mark = overlay_metacopy_xattr_name(self.mount.opts.userxattr);
                    if optional_xattr(file.as_ref(), mark).await?.is_some() {
                        let lower = self.lower_file_async(name).await?;
                        let lower = lower
                            .filter(|lower| lower.stat().mode.file_type == FileType::File)
                            // "metacopy with no lower data found - abort lookup"
                            .ok_or(FsError::Io(crate::BlockError::IOError))?;
                        return Ok(Some(FoundFile::Metacopy { upper: file, lower }));
                    }
                }
                return Ok(Some(FoundFile::Upper(file)));
            }
            if probe_dir_async(upper.as_ref(), name).await?.is_some()
                || probe_whiteout_async(upper.as_ref(), name).await?
            {
                return Ok(None);
            }
        }
        Ok(self.lower_file_async(name).await?.map(FoundFile::Lower))
    }

    /// The file for what a lookup of `name` found. `None` when names changed
    /// since it read `seen`, and it has to look again.
    fn adopt_file(
        &self,
        name: &str,
        found: Result<Option<FoundFile>, FsError>,
        seen: u64,
    ) -> Option<Result<TcbArc<dyn FileOps>, FsError>> {
        let file = match found {
            // An upper file that a copy-up has yet to finish: the lower one is
            // still what the name is, and a rename has to wait for the copy.
            Ok(Some(FoundFile::Upper(file))) => match self.upper.known_file(name) {
                Some(copying) if copying.copied_up().is_none() => {
                    Ok(copying as TcbArc<dyn FileOps>)
                }
                // Who holds a file from before its copy-up and who looks it up
                // now have the same inode.
                _ => Ok(match self.mount.copied_from(file.as_ref()) {
                    Some(held) => held as TcbArc<dyn FileOps>,
                    None => file,
                }),
            },
            Ok(Some(FoundFile::Lower(lower))) => {
                let file = self.upper.file(self.inode_key(), name, lower, None, seen)?;
                return Some(Ok(file as TcbArc<dyn FileOps>));
            }
            Ok(Some(FoundFile::Metacopy { upper, lower })) => {
                let file = self
                    .upper
                    .file(self.inode_key(), name, lower, Some(upper), seen)?;
                return Some(Ok(file as TcbArc<dyn FileOps>));
            }
            Ok(None) => Err(FsError::NotFound),
            Err(error) => Err(error),
        };
        self.mount.unchanged(Some(seen)).then_some(file)
    }

    /// [`DirOps::lookup_async`] for a caller that holds the mount's `layout`.
    async fn lookup_locked(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        loop {
            // Only copies of files can finish meanwhile, one each.
            let seen = self.mount.changes.load(Ordering::Acquire);
            let found = self.find_file(name).await;
            if let Some(file) = self.adopt_file(name, found, seen) {
                return file;
            }
        }
    }

    /// Copy up `file`, a lookup's result in this mount.
    async fn copy_up_file(&self, file: &dyn FileOps) -> Result<(), FsError> {
        let lower = file
            .as_any()
            .and_then(|any| any.downcast_ref::<OverlayFile>())
            // A layer can be a directory of another overlay.
            .filter(|file| Arc::ptr_eq(&file.mount, &self.mount));
        match lower {
            Some(file) => file.ensure_copied_up().await.map(|_| ()),
            None => Ok(()),
        }
    }

    /// Whether the upper file `name` holds metadata alone. LINUX-GAP: moving
    /// one needs a redirect on the file, which NARF does not write, so it gets
    /// its data first.
    async fn is_metacopy(&self, name: &str) -> Result<bool, FsError> {
        if !self.mount.opts.metacopy {
            return Ok(false);
        }
        let Some(upper) = self.upper_dir() else {
            return Ok(false);
        };
        let mark = overlay_metacopy_xattr_name(self.mount.opts.userxattr);
        match probe_file_async(upper.as_ref(), name).await? {
            Some(file) => Ok(optional_xattr(file.as_ref(), mark).await?.is_some()),
            None => Ok(false),
        }
    }

    /// The directories merged at `name`, following redirects (`ovl_lookup`).
    /// `None` when the name is absent, deleted, or not a directory.
    async fn child_layers(&self, name: &str) -> Result<Option<ChildLayers>, FsError> {
        let follows = self.mount.opts.redirect.follows();
        let mut search = DirSearch::new(name);
        let upper = match self.upper_dir() {
            Some(dir) => {
                let last = !follows && self.lowers().is_empty();
                search.layer(&self.mount, &dir, last).await?
            }
            None => None,
        };
        let redirect = search.redirect.clone();

        let root_lowers = &self.mount.root_lowers;
        let mut at_root = search.from_root;
        let mut layers: &[Layer] = if at_root { root_lowers } else { self.lowers() };
        let mut lowers = Vec::new();
        let mut next = 0;
        while !search.stop {
            let Some(layer) = layers.get(next) else {
                break;
            };
            next += 1;
            // A redirect can lead back to a layer this directory is not in,
            // so only the bottom layer is known to be the last.
            let last = if follows {
                layer.index + 1 == root_lowers.len()
            } else {
                next == layers.len()
            };
            let Some(dir) = search.layer(&self.mount, &layer.dir, last).await? else {
                continue;
            };
            // Following a redirect is like following a symlink into the
            // lower layer without its permission checks, so a mount that
            // did not enable it refuses the directory.
            if search.redirect.is_some() && !follows {
                return Err(FsError::OperationNotPermitted);
            }
            lowers.push(Layer {
                index: layer.index,
                dir,
            });
            if search.from_root && !at_root {
                at_root = true;
                next = layer.index + 1;
                layers = root_lowers;
            }
        }
        if upper.is_none() && lowers.is_empty() {
            return Ok(None);
        }
        Ok(Some(ChildLayers {
            upper,
            redirect,
            lowers: lowers.into_iter().collect(),
        }))
    }

    /// The merged directory for what a lookup of `name` found. `None` when
    /// names changed since it read `seen`, and it has to look again.
    fn adopt_dir(
        &self,
        name: &str,
        found: Result<Option<ChildLayers>, FsError>,
        seen: Option<u64>,
    ) -> Option<Result<Option<TcbArc<OverlayDir>>, FsError>> {
        let child = match found {
            Ok(Some(child)) => child,
            Ok(None) => return self.mount.unchanged(seen).then_some(Ok(None)),
            Err(error) => return self.mount.unchanged(seen).then_some(Err(error)),
        };
        let metadata = child.lowers.first().map(|lower| TcbArc::clone(&lower.dir));
        let upper = self
            .upper
            .child(name, child.upper, child.redirect, metadata, seen)?;
        Some(Ok(Some(TcbArc::new(OverlayDir {
            upper,
            lowers: child.lowers.into_iter().collect(),
            mount: Arc::clone(&self.mount),
        }))))
    }

    /// The merged directory at `name`, for a caller that holds the mount's
    /// `layout`.
    async fn child_dir_locked(&self, name: &str) -> Result<Option<TcbArc<OverlayDir>>, FsError> {
        let found = self.child_layers(name).await;
        self.adopt_dir(name, found, None).unwrap_or(Ok(None))
    }

    /// What `name` is, for a caller that holds the mount's `layout`.
    async fn entry(&self, name: &str) -> Result<Option<Entry>, FsError> {
        if let Some(dir) = self.child_dir_locked(name).await? {
            return Ok(Some(Entry::Dir(dir)));
        }
        match self.lookup_locked(name).await {
            Ok(file) => Ok(Some(Entry::File(file))),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Whether a lookup finds anything at `name`.
    async fn exists(&self, name: &str) -> Result<bool, FsError> {
        match self.lookup_async(name).await {
            Ok(_) => return Ok(true),
            Err(FsError::NotFound) => {}
            Err(error) => return Err(error),
        }
        match self.lookup_dir_async(name).await {
            Ok(_) => Ok(true),
            Err(FsError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Whether a rename can move `entry` (`ovl_can_move`): a directory with
    /// a lower part only where redirects may be created.
    fn can_move(&self, entry: &Entry) -> bool {
        match entry {
            Entry::Dir(dir) => dir.lowers.is_empty() || self.mount.opts.redirect.creates(),
            Entry::File(_) => true,
        }
    }

    /// Copy up `entry`, for a rename that holds the mount's `layout`.
    async fn copy_up_entry(&self, entry: &Entry) -> Result<(), FsError> {
        match entry {
            Entry::Dir(dir) => dir.upper.ensure_locked().await.map(|_| ()),
            Entry::File(file) => self.copy_up_file(file.as_ref()).await,
        }
    }

    /// Make a copied-up directory keep its contents, and only those, when it
    /// moves into `parent`: a redirect to its lower part, or for one without
    /// a lower part an opaque mark, as its new name may exist in a lower
    /// layer.
    async fn settle_for_move(&self, parent: &OverlayDir, samedir: bool) -> Result<(), FsError> {
        if !self.lowers.is_empty() {
            return self.upper.set_redirect(samedir).await;
        }
        if parent.lowers.is_empty() {
            return Ok(());
        }
        let dir = self.upper.get().ok_or(FsError::NotFound)?;
        (self.mount.mark_opaque(dir.as_ref()).await).map_err(|_| FsError::CrossDevice)
    }

    /// `ovl_rename`.
    async fn rename_entry(
        &self,
        old_name: &str,
        destination: &OverlayDir,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        if self.mount.upper.is_none() {
            return Err(FsError::ReadOnly);
        }
        if !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE) {
            return Err(FsError::Unsupported);
        }
        if !valid_visible_name(old_name) || !valid_visible_name(new_name) {
            return Err(FsError::InvalidPath);
        }
        let exchange = flags == RENAME_EXCHANGE;
        let samedir = TcbArc::ptr_eq(&self.upper, &destination.upper);
        if exchange && !self.supports_exchange() {
            return Err(FsError::Unsupported);
        }
        if samedir && old_name == new_name {
            return self
                .exists(old_name)
                .await?
                .then_some(())
                .ok_or(FsError::NotFound);
        }

        // A file's data is copied before anything is locked: every lookup in
        // the mount waits for a rename. What fails here fails again below.
        if exchange || !(flags == RENAME_NOREPLACE && destination.exists(new_name).await?) {
            if let Ok(file) = self.lookup_async(old_name).await {
                let _ = self.copy_up_file(file.as_ref()).await;
            }
        }
        if exchange {
            if let Ok(file) = destination.lookup_async(new_name).await {
                let _ = destination.copy_up_file(file.as_ref()).await;
            }
        }

        // A copy-up of the file being replaced must not put it back.
        destination.finish_copy_up(new_name).await;

        let _layout = self.mount.layout.lock().await;
        let _changing = self.mount.changing();
        if self.upper.is_removed() || destination.upper.is_removed() {
            return Err(FsError::NotFound);
        }
        let source = self.entry(old_name).await?.ok_or(FsError::NotFound)?;
        let target = destination.entry(new_name).await?;
        if !self.can_move(&source)
            || self.is_metacopy(old_name).await?
            || (exchange && destination.is_metacopy(new_name).await?)
        {
            return Err(FsError::CrossDevice);
        }
        if let Entry::Dir(dir) = &source {
            if destination.upper.is_within(&dir.upper) {
                return Err(FsError::InvalidPath);
            }
        }
        if let Some(Entry::Dir(dir)) = &target {
            if self.upper.is_within(&dir.upper) {
                return Err(FsError::InvalidPath);
            }
        }

        if exchange {
            let target = target.ok_or(FsError::NotFound)?;
            if !self.can_move(&target) {
                return Err(FsError::CrossDevice);
            }
            let source_upper = self.upper_to_modify().await?;
            let target_upper = destination.upper_to_modify().await?;
            self.copy_up_entry(&source).await?;
            destination.copy_up_entry(&target).await?;
            self.may_move(
                source_upper.as_ref(),
                old_name,
                target_upper.as_ref(),
                new_name,
            )
            .await?;
            if let Entry::Dir(dir) = &source {
                dir.settle_for_move(destination, samedir).await?;
            }
            if let Entry::Dir(dir) = &target {
                dir.settle_for_move(self, samedir).await?;
            }
            source_upper
                .rename_to(old_name, target_upper.as_ref(), new_name, flags)
                .await?;
            self.upper.forget_file(old_name);
            destination.upper.forget_file(new_name);
            if let Entry::Dir(dir) = &source {
                dir.upper.move_to(&destination.upper, new_name);
            }
            if let Entry::Dir(dir) = &target {
                dir.upper.move_to(&self.upper, old_name);
            }
            return Ok(());
        }

        if target.is_some() && flags == RENAME_NOREPLACE {
            return Err(FsError::Busy);
        }
        match (&source, &target) {
            (Entry::Dir(_), Some(Entry::File(_))) | (Entry::File(_), Some(Entry::Dir(_))) => {
                return Err(FsError::InvalidPath);
            }
            _ => {}
        }
        if let Some(Entry::Dir(dir)) = &target {
            if !dir.enumerate_async(0, 1).await?.is_empty() {
                return Err(FsError::Busy);
            }
        }

        let source_upper = self.upper_to_modify().await?;
        let target_upper = destination.upper_to_modify().await?;
        // The caller takes `Unsupported` for a filesystem that cannot rename
        // at all, and replaces the target by other means. Here the upper has
        // no such file type: the caller has to copy the source.
        self.copy_up_entry(&source)
            .await
            .map_err(|error| match error {
                FsError::Unsupported => FsError::CrossDevice,
                error => error,
            })?;
        if let Entry::Dir(dir) = &source {
            dir.settle_for_move(destination, samedir).await?;
        }
        // Nor may one that started since.
        let replaced = destination.upper.known_file(new_name);
        let _copying = match &replaced {
            Some(file) => Some(file.copying.lock().await),
            None => None,
        };
        let covers_lower = self.lower_positive(old_name).await;
        // The last to be asked before the change, as the copy and the lower
        // layers may have taken long (`ovl_rename` looks both names up again
        // under `lock_rename`).
        self.may_move(
            source_upper.as_ref(),
            old_name,
            target_upper.as_ref(),
            new_name,
        )
        .await?;
        // Linux renames and whites out the source in one step. Writing the
        // whiteout first gives the same outcome at every point in between:
        // the entry beside it is what lookup finds until it has moved, and
        // the lower one never shows through.
        let marked = covers_lower
            && self
                .create_whiteout(source_upper.as_ref(), old_name)
                .await?;
        let emptied = match &source {
            Entry::Dir(_) => {
                destination
                    .clear_for_directory(target_upper.as_ref(), new_name)
                    .await
            }
            Entry::File(_) => Ok(None),
        };
        let renamed = match &emptied {
            Err(error) => Err(*error),
            Ok(_) if samedir => source_upper.rename(old_name, new_name).await,
            Ok(_) => {
                source_upper
                    .rename_to(old_name, target_upper.as_ref(), new_name, 0)
                    .await
            }
        };
        if let Err(error) = renamed {
            if marked {
                let _ = source_upper.unlink(&whiteout_name(old_name)).await;
            }
            // The target stays, and as empty as it was.
            if let Ok(Some(target)) = &emptied {
                let _ = self.mount.mark_opaque(target.as_ref()).await;
            }
            return Err(error);
        }
        self.upper.forget_file(old_name);
        destination.upper.forget_file(new_name);
        if let Some(Entry::Dir(_)) = &target {
            destination.upper.forget_child(new_name);
        }
        if let Entry::Dir(dir) = &source {
            dir.upper.move_to(&destination.upper, new_name);
        }
        destination
            .drop_marker(target_upper.as_ref(), new_name)
            .await;
        Ok(())
    }

    /// Make room in `upper`, this directory's upper one, for a directory to
    /// take `name`: it can replace only an empty directory, not a Linux
    /// whiteout and not one holding whiteouts of its own. Returns the
    /// directory emptied, which the caller marks opaque again if it stays.
    async fn clear_for_directory(
        &self,
        upper: &dyn DirOps,
        name: &str,
    ) -> Result<Option<TcbArc<dyn DirOps>>, FsError> {
        if let Some(dir) = probe_dir_async(upper, name).await? {
            self.empty_directory(dir.as_ref()).await?;
            return Ok(Some(dir));
        }
        self.free_name(upper, name).await?;
        Ok(None)
    }

    /// Remove what hides lower entries from the upper directory `dir`, whose
    /// merged view is empty. It is marked opaque first, in the form that
    /// leaves it empty, so that a crash before it goes does not bring back
    /// what was deleted from it.
    async fn empty_directory(&self, dir: &dyn DirOps) -> Result<(), FsError> {
        if self.mount.access.is_checked() {
            // What is in it is all there is to ask about.
            if dir.enumerate_async(0, 1).await?.is_empty() {
                return Ok(());
            }
            self.mount.access.modify(dir).await?;
        }
        if let Some(xattr) = self.mount.opaque_xattr() {
            // Where the upper filesystem has no such xattr there is a moment
            // in which only the whiteout of the directory's own name, or the
            // caller's undoing, keeps its lower part hidden.
            let _ = dir.set_xattr(xattr, b"y", 0).await;
        }
        let cleared = self.mount.clear_internal_entries(dir).await;
        if cleared.is_err() {
            let _ = self.mount.mark_new_opaque(dir).await;
        }
        cleared
    }

    /// Make the directory `name`, the caller's with `attrs`, or else the
    /// mounter's.
    async fn make_directory(
        &self,
        name: &str,
        attrs: Option<NewDirAttrs>,
    ) -> Result<TcbArc<dyn DirOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        let _layout = self.mount.layout.lock().await;
        let _changing = self.mount.changing();
        if self.upper.is_removed() {
            return Err(FsError::NotFound);
        }
        if self.entry(name).await?.is_some() {
            return Err(FsError::Busy);
        }
        let upper = self.upper_to_modify().await?;
        // `ovl_create_over_whiteout`: a directory made where a lower one
        // was deleted starts empty, so it is opaque. The whiteout goes
        // last, when the new directory hides the lower one by itself.
        self.clear_for_directory(upper.as_ref(), name).await?;
        let over_whiteout = probe_whiteout_async(upper.as_ref(), name).await?;
        let created = match (attrs, self.mount.access.ids()) {
            (Some(attrs), _) => upper.mkdir_with_attrs(name, attrs).await?,
            // The mounter's.
            (None, Some((uid, gid))) => {
                let attrs = NewDirAttrs {
                    perms: 0o755,
                    uid,
                    gid,
                };
                upper.mkdir_with_attrs(name, attrs).await?
            }
            (None, None) => upper.mkdir(name).await?,
        };
        if over_whiteout {
            if let Err(error) = self.mount.mark_new_opaque(created.as_ref()).await {
                let _ = upper.rmdir(name).await;
                return Err(error);
            }
            self.drop_marker(upper.as_ref(), name).await;
        }
        let merged = self.child_dir_locked(name).await?;
        Ok(merged.ok_or(FsError::NotFound)? as TcbArc<dyn DirOps>)
    }

    /// Get ready to make something at `name`, once that is known to be free. A
    /// whiteout of a lower entry stays until the new one is there
    /// ([`OverlayDir::created`]), so a create that fails does not bring that
    /// entry back (`ovl_create_over_whiteout`).
    async fn new_name(&self, name: &str) -> Result<NewName<'_>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        let layout = self.mount.layout.lock().await;
        if self.upper.is_removed() {
            return Err(FsError::NotFound);
        }
        if self.entry(name).await?.is_some() {
            return Err(FsError::Busy);
        }
        let upper = self.upper_to_modify().await?;
        // Nothing but a whiteout is left at a name that is free.
        let special = probe_file_async(upper.as_ref(), name).await?.is_some();
        let hidden = special || probe_whiteout_async(upper.as_ref(), name).await?;
        let changing = hidden.then(|| self.mount.changing());
        if special {
            self.free_name(upper.as_ref(), name).await?;
        }
        Ok(NewName {
            changing,
            _layout: layout,
            upper,
        })
    }

    /// Something was made at `name`, which `at` is for.
    async fn created(&self, at: NewName<'_>, name: &str) {
        if at.changing.is_some() {
            self.drop_marker(at.upper.as_ref(), name).await;
        }
    }

    /// `ovl_link`.
    async fn link_entry(
        &self,
        old_name: &str,
        destination: &OverlayDir,
        new_name: &str,
    ) -> Result<(), FsError> {
        // The data is copied before anything is locked, as for a rename.
        if self.lookup_dir_async(old_name).await.is_ok() {
            return Err(FsError::InvalidPath);
        }
        let source = self.lookup_async(old_name).await?;
        let copied = self.copy_up_file(source.as_ref()).await;
        if self.is_metacopy(old_name).await? {
            return Err(FsError::CrossDevice);
        }
        copied?;

        let at = destination.new_name(new_name).await?;
        let source = self.entry(old_name).await?.ok_or(FsError::NotFound)?;
        if matches!(source, Entry::Dir(_)) {
            return Err(FsError::InvalidPath);
        }
        let source_upper = self.upper.ensure_locked().await?;
        self.copy_up_entry(&source).await?;
        // Once more: the copy may have taken long.
        self.mount.access.modify(at.upper.as_ref()).await?;
        if TcbArc::ptr_eq(&self.upper, &destination.upper) {
            source_upper.link(old_name, new_name).await?;
        } else {
            source_upper
                .link_to(old_name, at.upper.as_ref(), new_name)
                .await?;
        }
        destination.created(at, new_name).await;
        Ok(())
    }

    async fn remove_entry(&self, name: &str, directory: bool) -> Result<(), FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        // A copy-up of the file must not put it back.
        self.finish_copy_up(name).await;
        let _layout = self.mount.layout.lock().await;
        let _changing = self.mount.changing();
        match self.entry(name).await?.ok_or(FsError::NotFound)? {
            Entry::Dir(_) if !directory => return Err(FsError::InvalidPath),
            Entry::File(_) if directory => return Err(FsError::InvalidPath),
            Entry::Dir(dir) => {
                if !dir.enumerate_async(0, 1).await?.is_empty() {
                    return Err(FsError::Busy);
                }
            }
            Entry::File(_) => {}
        }
        // Nor may one that started since.
        let removed = self.upper.known_file(name);
        let _copying = match &removed {
            Some(file) => Some(file.copying.lock().await),
            None => None,
        };

        // The whiteout goes first, so the lower entry never shows through: the
        // upper one beside it is what lookup finds until it is gone.
        let covers_lower = self.lower_positive(name).await;
        let upper = self.upper_to_modify().await?;
        self.mount.may_remove(upper.as_ref(), name).await?;
        let marked = covers_lower && self.create_whiteout(upper.as_ref(), name).await?;
        if let Err(error) = self.remove_upper(upper.as_ref(), name, directory).await {
            if marked {
                let _ = upper.unlink(&whiteout_name(name)).await;
            }
            return Err(error);
        }
        if directory {
            self.upper.forget_child(name);
        } else {
            self.upper.forget_file(name);
        }
        Ok(())
    }

    /// Remove `name` from `upper`, this directory's upper one, if it is there.
    async fn remove_upper(
        &self,
        upper: &dyn DirOps,
        name: &str,
        directory: bool,
    ) -> Result<(), FsError> {
        if directory {
            let Some(dir) = probe_dir_async(upper, name).await? else {
                return Ok(());
            };
            // An empty merged directory may contain only whiteouts.
            self.empty_directory(dir.as_ref()).await?;
            let removed = upper.rmdir(name).await;
            if removed.is_err() {
                let _ = self.mount.mark_opaque(dir.as_ref()).await;
            }
            return removed;
        }
        match probe_file_async(upper, name).await? {
            Some(_) => upper.unlink(name).await,
            None => Ok(()),
        }
    }
}

/// The merged listing an open overlay directory reads from — Linux's
/// `ovl_dir_cache`: the names of every layer, whiteouts and the entries they
/// hide removed, from the open's first read or last rewind.
struct OverlayDirCache {
    entries: Vec<(String, FileType)>,
}

/// The key of an inode that comes from a lower layer. The layers' inode
/// numbers may meet each other's and the upper layer's, which keeps `dev` 0.
fn lower_key(key: InodeKey, layer_dev: u64) -> InodeKey {
    const LOWER: u64 = 1 << 63;
    let dev = if key.dev == 0 { layer_dev } else { key.dev };
    InodeKey {
        dev: LOWER | dev,
        ..key
    }
}

/// The key of the file that shows `lower`, with the name `name` in the directory
/// `dir` of an overlay. A copy-up breaks the hard links of a lower file, so each
/// of its names is an inode of its own from the start (`ovl_hash_bylower`).
fn split_key(dir: InodeKey, name: &str, lower: &dyn FileOps) -> InodeKey {
    const SPLIT: u64 = 1 << 62;
    let attrs = lower.inode_attrs();
    let key = lower_key(lower.inode_key(), attrs.dev);
    if key.ino == 0 || attrs.nlink < 2 {
        return key;
    }
    // FNV-1a over the inode number space, the directory and the name: the same
    // for every lookup, whether or not the file is held between them.
    let numbers = [key.space, dir.dev, dir.space, dir.ino].map(u64::to_le_bytes);
    let bytes = numbers.iter().flatten().chain(name.as_bytes());
    let space = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    });
    InodeKey {
        dev: key.dev | SPLIT,
        space,
        ..key
    }
}

const NO_INODE_KEY: InodeKey = InodeKey {
    dev: 0,
    space: 0,
    ino: 0,
};

impl DirOps for OverlayDir {
    fn fs_stack_depth(&self) -> u32 {
        self.mount.stack_depth()
    }

    fn can_own(&self, uid: u32, gid: u32) -> bool {
        // `ovl_create_or_link` makes it in the upper layer, whose mount may
        // have an ID mapping. Asking with an id that is none is how such a
        // mount is told from others, so that answer is the upper layer's.
        (crate::has_unmapped_id((uid, gid)) || self.mount.access.maps((uid, gid)))
            && (self.mount.upper.as_ref()).is_none_or(|upper| upper.can_own(uid, gid))
    }

    fn admits_caller(&self) -> bool {
        self.mount.admitted
    }

    fn ino(&self) -> u64 {
        self.upper_dir().map_or_else(
            || self.lowers.first().map_or(0, |lower| lower.dir.ino()),
            |dir| dir.ino(),
        )
    }

    /// `ovl_get_inode` hashes a directory by its lower inode, which a copy-up
    /// leaves in place, and by its upper one only when it has no lower.
    fn inode_key(&self) -> InodeKey {
        match self.lowers.first() {
            Some(lower) => lower_key(lower.dir.inode_key(), lower.dir.inode_attrs().dev),
            None => self
                .upper_dir()
                .map_or(NO_INODE_KEY, |upper| upper.inode_key()),
        }
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::NotFound);
        }
        // Only the asynchronous form can wait for a rename in progress, or for
        // the ACL of a directory it has to ask about.
        let seen = self.mount.changes.load(Ordering::Acquire);
        if seen % 2 == 0 && !self.mount.access.is_checked() {
            let found = self.find_file_sync(name);
            // `Unsupported` is a layer that answers only asynchronously.
            if !matches!(found, Err(FsError::Unsupported)) {
                if let Some(file) = self.adopt_file(name, found, seen) {
                    return file;
                }
            }
        }
        wait_layers(self.lookup_async(name))
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            if !valid_visible_name(name) {
                return Err(FsError::NotFound);
            }
            for _ in 0..UNLOCKED_LOOKUPS {
                let seen = self.mount.settled().await;
                let found = self.find_file(name).await;
                if let Some(file) = self.adopt_file(name, found, seen) {
                    return file;
                }
            }
            let _layout = self.mount.layout.lock().await;
            self.lookup_locked(name).await
        })
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::NotFound);
        }
        // Opacity and redirects are xattrs, which only an async read reaches.
        wait_layers(self.lookup_dir_async(name))
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            if !valid_visible_name(name) {
                return Err(FsError::NotFound);
            }
            for _ in 0..UNLOCKED_LOOKUPS {
                let seen = self.mount.settled().await;
                let found = self.child_layers(name).await;
                if let Some(child) = self.adopt_dir(name, found, Some(seen)) {
                    return Ok(child?.ok_or(FsError::NotFound)? as TcbArc<dyn DirOps>);
                }
            }
            let _layout = self.mount.layout.lock().await;
            let child = self.child_dir_locked(name).await?;
            Ok(child.ok_or(FsError::NotFound)? as TcbArc<dyn DirOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        if self.mount.access.is_checked() {
            return wait_layers(self.enumerate_async(cursor, max)).unwrap_or_default();
        }
        let mut merged = BTreeMap::new();
        let mut hidden = BTreeSet::new();
        let mut layers = Vec::new();
        if let Some(upper) = self.upper_dir() {
            layers.push(upper);
        }
        layers.extend(self.lowers().iter().map(|lower| TcbArc::clone(&lower.dir)));

        for layer in layers {
            let entries = layer.enumerate(0, usize::MAX);
            let mut opaque = false;
            let mut markers = Vec::new();
            let mut whiteouts = BTreeSet::new();
            for (name, file_type) in &entries {
                if name == OPAQUE_MARKER {
                    opaque = true;
                } else if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                    markers.push(target.to_string());
                } else if *file_type == FileType::Special
                    && layer
                        .lookup(name)
                        .is_some_and(|file| is_linux_whiteout(file.as_ref()))
                {
                    whiteouts.insert(name.clone());
                }
            }
            for (name, file_type) in entries {
                if name.starts_with(WHITEOUT_PREFIX)
                    || whiteouts.contains(&name)
                    || hidden.contains(&name)
                    || merged.contains_key(&name)
                {
                    continue;
                }
                merged.insert(name, file_type);
            }
            // A marker hides the name in the layers below, not an entry
            // beside it: a rename writes one before it moves the entry.
            hidden.extend(markers);
            hidden.extend(whiteouts);
            if opaque {
                break;
            }
        }
        merged.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let merged = self.merged_entries().await?;
            Ok(merged.into_iter().skip(cursor).take(max).collect())
        })
    }

    /// Linux `ovl_iterate` for a merged directory: the listing is read from
    /// every layer once, when the open directory is first read or is
    /// rewound to its start, and kept with the open file (`ovl_dir_cache`,
    /// held by `ovl_dir_file`); later reads of that open serve positions in
    /// it. Names created or removed after the listing was taken change no
    /// other name's position: like Linux, the open sees them after a rewind.
    fn readdir_stream_async<'a>(
        &'a self,
        stream: &'a crate::DirStream,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        Box::pin(async move {
            let first = pos.max(crate::DIR_POS_FIRST);
            if first >= crate::DIR_POS_MAX {
                return Ok(Vec::new());
            }
            let cache = match stream.get::<OverlayDirCache>() {
                // `ovl_dir_reset` drops the cache on a rewind; a read past
                // the start keeps the one its earlier positions came from.
                Some(cache) if first > crate::DIR_POS_FIRST => cache,
                _ => {
                    let cache = TcbArc::new(OverlayDirCache {
                        entries: self.merged_entries().await?,
                    });
                    stream.set(Some(cache.clone()));
                    cache
                }
            };
            // `ovl_seek_cursor`: a position counts entries of the listing.
            let skip = usize::try_from(first - crate::DIR_POS_FIRST).unwrap_or(usize::MAX);
            Ok(cache
                .entries
                .iter()
                .zip(crate::DIR_POS_FIRST + 1..)
                .skip(skip)
                .take(max)
                .map(|((name, file_type), next)| crate::ReaddirEntry {
                    name: name.clone(),
                    file_type: *file_type,
                    next: next.min(crate::DIR_POS_MAX),
                })
                .collect())
        })
    }

    fn dir_mode(&self) -> u16 {
        self.upper_dir().map_or_else(
            || {
                self.lowers
                    .first()
                    .map_or(0o755, |lower| lower.dir.dir_mode())
            },
            |dir| dir.dir_mode(),
        )
    }

    fn set_dir_mode(&self, perms: u16) {
        if let Some(upper) = self.upper_dir() {
            if self.mount.access.own(upper.dir_owners()).is_ok() {
                upper.set_dir_mode(perms);
            }
        }
    }

    // `ovl_update_time`: of the upper directory. A lower one stays as it is.
    fn dir_atime_needs_update(&self, relatime: bool) -> bool {
        let upper = self.upper_dir();
        upper.is_some_and(|dir| dir.dir_atime_needs_update(relatime))
    }

    fn update_dir_atime(&self) {
        if let Some(upper) = self.upper_dir() {
            upper.update_dir_atime();
        }
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.top_dir()
            .map_or_else(InodeAttrs::default, |dir| shown_attrs(dir.inode_attrs()))
    }

    fn dir_mtime_ns(&self) -> WallNs {
        self.top_dir().map_or(0, |dir| dir.dir_mtime_ns())
    }

    // `ovl_getattr` asks the real inode with `vfs_getattr`.
    fn dir_attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.top_dir()
            .is_some_and(|dir| dir.dir_attrs_due(mask, sync))
    }

    fn refresh_mode<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move {
            match self.top_dir() {
                Some(dir) => dir.refresh_mode().await,
                None => Ok(()),
            }
        })
    }

    /// `ovl_copyflags` from the real inode.
    fn dir_inode_flags(&self) -> u32 {
        self.top_dir().map_or(0, |dir| dir.dir_inode_flags())
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            self.mount.access.own(upper.dir_owners())?;
            upper.set_dir_times_async(atime_ns, mtime_ns).await
        })
    }

    fn set_new_dir_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            self.mount.access.own(upper.dir_owners())?;
            upper.set_new_dir_times(times).await
        })
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            self.mount.access.own(upper.dir_owners())?;
            upper.set_dir_mode_async(perms).await
        })
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.upper_dir().map_or_else(
            || {
                self.lowers
                    .first()
                    .map_or((0, 0), |lower| lower.dir.dir_owners())
            },
            |dir| dir.dir_owners(),
        )
    }

    fn set_dir_owners(&self, uid: u32, gid: u32) {
        if let Some(upper) = self.upper_dir() {
            if (self.mount.access.chown(upper.dir_owners(), (uid, gid))).is_ok() {
                upper.set_dir_owners(uid, gid);
            }
        }
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            self.mount.access.chown(upper.dir_owners(), (uid, gid))?;
            upper.set_dir_owners_async(uid, gid).await
        })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper_for_xattr(name).await?;
            let owners = upper.dir_owners();
            let value = self.mount.access.xattr(name, value.to_vec(), owners)?;
            let value = value.ok_or(FsError::OperationNotPermitted)?;
            upper.set_xattr(name, &value, flags).await
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if !self.shows_xattr(name) {
                return Err(FsError::Unsupported);
            }
            let dir = self.top_dir().ok_or(FsError::NotFound)?;
            dir.get_xattr(name).await
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let dir = self.top_dir().ok_or(FsError::NotFound)?;
            let names = dir.list_xattr().await?;
            let mut shown = Vec::with_capacity(names.len());
            for name in names.split_inclusive(|byte| *byte == 0) {
                let text = core::str::from_utf8(name).unwrap_or_default();
                if self.shows_xattr(text.trim_end_matches('\0')) {
                    shown.extend_from_slice(name);
                }
            }
            Ok(shown)
        })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper_for_xattr(name).await?;
            upper.remove_xattr(name).await
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(upper) = self.upper_dir() {
                upper.fsync(data_only).await
            } else if let Some(lower) = self.lowers.first() {
                lower.dir.fsync(data_only).await
            } else {
                Ok(())
            }
        })
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(upper) = self.upper_dir() {
                upper.syncfs().await
            } else if let Some(lower) = self.lowers.first() {
                lower.dir.syncfs().await
            } else {
                Ok(())
            }
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.remove_entry(name, false).await })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at.upper.create(name).await?;
            let created = self.mount.claim(at.upper.as_ref(), name, created).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at.upper.create_with_attrs(name, perms, uid, gid).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at.upper.create_socket(name, perms).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at
                .upper
                .create_socket_with_attrs(name, perms, uid, gid)
                .await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            self.mount.access.mknod(file_type, rdev)?;
            let at = self.new_name(name).await?;
            let created = at.upper.mknod(name, file_type, rdev).await?;
            let created = self.mount.claim(at.upper.as_ref(), name, created).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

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
            self.mount.access.mknod(file_type, rdev)?;
            let at = self.new_name(name).await?;
            let made = (at.upper).mknod_with_attrs(name, file_type, rdev, perms, uid, gid);
            let created = made.await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(self.make_directory(name, None))
    }

    /// `ovl_create_or_link` makes the directory with the caller's ids.
    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(self.make_directory(name, Some(attrs)))
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.remove_entry(name, true).await })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at.upper.symlink(name, target).await?;
            let created = self.mount.claim(at.upper.as_ref(), name, created).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let at = self.new_name(name).await?;
            let created = at.upper.symlink_with_owner(name, target, uid, gid).await?;
            self.created(at, name).await;
            Ok(created)
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(self.rename_entry(old_name, self, new_name, 0))
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let destination = new_dir
                .as_any()
                .and_then(|any| any.downcast_ref::<OverlayDir>())
                .filter(|dir| Arc::ptr_eq(&self.mount, &dir.mount))
                .ok_or(FsError::CrossDevice)?;
            self.rename_entry(old_name, destination, new_name, flags)
                .await
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(self.link_entry(old_name, self, new_name))
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let destination = new_dir
                .as_any()
                .and_then(|any| any.downcast_ref::<OverlayDir>())
                .filter(|dir| Arc::ptr_eq(&self.mount, &dir.mount))
                .ok_or(FsError::CrossDevice)?;
            self.link_entry(old_name, destination, new_name).await
        })
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // The upper layer knows its own file, not what the overlay shows it
            // as. Copied before anything is locked, as in `link_entry`.
            let copy = match (node.as_any())
                .and_then(|any| any.downcast_ref::<OverlayFile>())
                .filter(|file| Arc::ptr_eq(&file.mount, &self.mount))
            {
                Some(file) if file.is_gone() => return Err(FsError::NotFound),
                Some(file) => Some(file.ensure_copied_up().await?),
                None => None,
            };
            let node = copy.unwrap_or(node);
            let at = self.new_name(name).await?;
            at.upper.link_node(name, node).await?;
            self.created(at, name).await;
            Ok(())
        })
    }

    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            self.mount.access.modify(upper.as_ref()).await?;
            upper.tmpfile(mode, uid, gid).await
        })
    }

    fn supports_exchange(&self) -> bool {
        (self.mount.upper.as_ref()).is_some_and(|upper| upper.supports_exchange())
    }

    fn supports_tmpfile(&self) -> bool {
        self.upper_dir().is_some_and(|dir| dir.supports_tmpfile())
    }
}

/// A file whose data is in a lower layer only, or was when it was looked up.
/// One is shared by every holder of the name ([`UpperDir::file`]), and once it is
/// copied up by every holder of the copy ([`OverlayMount::copies`]).
struct OverlayFile {
    this: TcbWeak<OverlayFile>,
    mount: Arc<OverlayMount>,
    /// The directory and name a copy-up puts it at; `None` once that name was
    /// removed, moved or replaced.
    place: IrqSafeSpinLock<Option<(TcbArc<UpperDir>, String)>>,
    lower: TcbArc<dyn FileOps>,
    /// What the file is told by if its inode is not the metacopy's.
    key: InodeKey,
    /// The upper file that has the metadata, and gets the data when the file
    /// is copied up (`metacopy=on`).
    metacopy: Option<TcbArc<dyn FileOps>>,
    upper_file: IrqSafeSpinLock<Option<TcbArc<dyn FileOps>>>,
    /// Held while the file is copied up, and while its name is taken away.
    /// `layout` is never waited for under it.
    copying: Mutex<()>,
}

impl fmt::Debug for OverlayFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayFile")
            .field("copied_up", &self.upper_file.lock().is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for OverlayFile {
    fn drop(&mut self) {
        let place = self.place.lock().take();
        if let Some((dir, name)) = place {
            forget_dropped(&dir.files, name.as_str());
        }
        let copy = self.upper_file.lock().take();
        if let Some(copy) = copy {
            forget_dropped(&self.mount.copies, &copy.inode_key());
        }
    }
}

impl OverlayFile {
    fn new(
        key: InodeKey,
        place: (TcbArc<UpperDir>, String),
        lower: TcbArc<dyn FileOps>,
        metacopy: Option<TcbArc<dyn FileOps>>,
    ) -> TcbArc<Self> {
        TcbArc::new_cyclic(|this| Self {
            this: TcbWeak::clone(this),
            mount: Arc::clone(&place.0.mount),
            place: IrqSafeSpinLock::new(Some(place)),
            lower,
            key,
            metacopy,
            upper_file: IrqSafeSpinLock::new(None),
            copying: Mutex::new(()),
        })
    }

    /// The copy-up is done: `copy` has the data from now on, and a lookup that
    /// finds it finds this file. It knows it first, so that no lookup takes the
    /// copy for another file.
    fn publish_copy(&self, copy: &TcbArc<dyn FileOps>) {
        let key = copy.inode_key();
        // A special file is its driver's, which every open asks anew.
        if key.ino != 0 && copy.stat().mode.file_type == FileType::File {
            let this = TcbWeak::clone(&self.this);
            self.mount.copies.lock().insert(key, this);
            self.mount.has_copies.store(true, Ordering::Release);
        }
        *self.upper_file.lock() = Some(TcbArc::clone(copy));
    }

    /// Whether its name was removed before there was a copy (`i_nlink == 0`).
    fn is_gone(&self) -> bool {
        self.place.lock().is_none() && self.copied_up().is_none()
    }

    fn copied_up(&self) -> Option<TcbArc<dyn FileOps>> {
        self.upper_file.lock().clone()
    }

    /// The file that has the data (`ovl_path_realdata`).
    fn active(&self) -> TcbArc<dyn FileOps> {
        self.copied_up()
            .unwrap_or_else(|| TcbArc::clone(&self.lower))
    }

    /// The file that has the metadata (`ovl_path_real`).
    fn inode(&self) -> TcbArc<dyn FileOps> {
        match &self.metacopy {
            Some(upper) => TcbArc::clone(upper),
            None => self.active(),
        }
    }

    /// The upper file of a metacopy that has yet to get its data. Its size and
    /// blocks are those of the data.
    fn stub(&self) -> Option<&TcbArc<dyn FileOps>> {
        let stub = self.metacopy.as_ref()?;
        self.copied_up().is_none().then_some(stub)
    }

    /// The file that takes an ioctl: only a special file, whose driver does.
    /// `ovl_file_operations` has no `.unlocked_ioctl`, and a filesystem's own
    /// ioctl could change the lower file. LINUX-GAP: a file that is in the
    /// upper layer, or was copied there, takes that layer's.
    fn ioctl_file(&self) -> Result<TcbArc<dyn FileOps>, FsError> {
        if let Some(copy) = self.copied_up() {
            return Ok(copy);
        }
        match self.lower.stat().mode.file_type {
            FileType::File => Err(FsError::Unsupported),
            _ => Ok(TcbArc::clone(&self.lower)),
        }
    }

    async fn copy_regular_data(
        lower: &dyn FileOps,
        upper: &dyn FileOps,
        size: u64,
    ) -> Result<(), FsError> {
        let mut offset = 0u64;
        let mut buffer = alloc::vec![0u8; COPY_CHUNK_SIZE];
        while offset < size {
            let wanted = core::cmp::min(buffer.len() as u64, size - offset) as usize;
            let read = lower.read(offset, &mut buffer[..wanted]).await?;
            if read == 0 {
                break;
            }
            let mut written = 0usize;
            while written < read {
                let count = upper
                    .write(offset + written as u64, &buffer[written..read])
                    .await?;
                if count == 0 {
                    return Err(FsError::Io(crate::BlockError::IOError));
                }
                written += count;
            }
            offset += read as u64;
        }
        Ok(())
    }

    /// `ovl_copy_xattr`.
    async fn copy_xattrs(&self, upper: &dyn FileOps, owners: (u32, u32)) -> Result<(), FsError> {
        let lower = self.lower.as_ref();
        let names = match lower.list_xattr().await {
            Ok(names) => names,
            Err(FsError::Unsupported) => return Ok(()),
            Err(error) => return Err(error),
        };
        for raw_name in names
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
        {
            let name = core::str::from_utf8(raw_name).map_err(|_| FsError::InvalidData)?;
            if name.starts_with(self.mount.private_xattrs()) {
                continue;
            }
            let value = lower.get_xattr(name).await?;
            if let Some(value) = self.mount.access.xattr(name, value, owners)? {
                upper.set_xattr(name, &value, 0).await?;
            }
        }
        Ok(())
    }

    async fn ensure_copied_up(&self) -> Result<TcbArc<dyn FileOps>, FsError> {
        loop {
            if let Some(file) = self.copied_up() {
                return Ok(file);
            }
            // Before `copying`: this may wait for `layout`.
            let place = self.place.lock().clone();
            if let Some((dir, _)) = place {
                if let Err(error) = dir.ensure().await {
                    // Removed since, with the file in it.
                    if self.place.lock().is_none() {
                        continue;
                    }
                    return Err(error);
                }
            }
            let _copying = self.copying.lock().await;
            if let Some(file) = self.copied_up() {
                return Ok(file);
            }
            if let Some(upper) = &self.metacopy {
                self.fill_metacopy(upper).await?;
                self.publish_copy(upper);
                self.mount.copied();
                return Ok(TcbArc::clone(upper));
            }
            // Before anything is made. The owners are read once: a layer may
            // answer otherwise later.
            let owners = copied_owners(self.lower.owners())?;
            self.mount.access.give(owners)?;
            if self.lower.stat().mode.file_type == FileType::File {
                self.lower_has_data().await?;
                self.mount.access.read(self.lower.as_ref()).await?;
            }
            let place = self.place.lock().clone();
            let copied = match place {
                Some((dir, name)) => {
                    let Some(upper) = dir.get() else {
                        continue;
                    };
                    self.copy_to(upper.as_ref(), &name, owners).await
                }
                None => self.copy_unnamed(owners).await,
            };
            if let Ok(copied) = &copied {
                self.publish_copy(copied);
            }
            // Also when it failed: a lookup may have found the beginning of
            // the copy, which is gone.
            self.mount.copied();
            return copied;
        }
    }

    /// Refuse to copy a lower file that is metadata alone itself. LINUX-GAP:
    /// its data is in a layer further down, which lookup does not go to. Reads
    /// show what the file has, and a copy would make that final.
    async fn lower_has_data(&self) -> Result<(), FsError> {
        let opts = &self.mount.opts;
        let mark = overlay_metacopy_xattr_name(opts.userxattr);
        if opts.metacopy && optional_xattr(self.lower.as_ref(), mark).await?.is_some() {
            return Err(FsError::OperationNotSupported);
        }
        Ok(())
    }

    /// Give `upper`, which has the metadata alone, the data as well
    /// (`ovl_copy_up_meta_inode_data`). The mark goes last: until then the
    /// lower file has the data, whatever `upper` holds.
    async fn fill_metacopy(&self, upper: &TcbArc<dyn FileOps>) -> Result<(), FsError> {
        let opts = &self.mount.opts;
        let mark = overlay_metacopy_xattr_name(opts.userxattr);
        if optional_xattr(upper.as_ref(), mark).await?.is_none() {
            // It has its data by now.
            return Ok(());
        }
        // LINUX-GAP: lookup takes the lower file of the same name for the
        // data, also where a redirect says that it is somewhere else.
        if let Some(redirect) = opts.redirect_xattr {
            if optional_xattr(upper.as_ref(), redirect).await?.is_some() {
                return Err(FsError::OperationNotSupported);
            }
        }
        self.lower_has_data().await?;
        let upper = self.adopt(TcbArc::clone(upper))?;
        self.mount.access.read(self.lower.as_ref()).await?;

        // Writing may change what the file has already, also when it fails.
        let perms = upper.stat_async().await?.mode.perms;
        let times = file_times(upper.as_ref());
        let caps = optional_xattr(upper.as_ref(), XATTR_NAME_CAPS).await?;
        let size = self.lower.stat().size;
        let lower = self.lower.as_ref();
        let mut copied = Self::copy_regular_data(lower, upper.as_ref(), size).await;
        if copied.is_ok() && upper.stat_async().await?.size != size {
            copied = upper.truncate(size).await;
        }
        if upper.stat_async().await?.mode.perms != perms {
            upper.set_perms(perms).await?;
        }
        if let Some(caps) = caps {
            upper.set_xattr(XATTR_NAME_CAPS, &caps, 0).await?;
        }
        set_file_times(upper.as_ref(), times).await?;
        copied?;
        match upper.fsync(false).await {
            // A FUSE server may have none.
            Ok(()) | Err(FsError::Unsupported) => {}
            Err(error) => return Err(error),
        }
        upper.remove_xattr(mark).await
    }

    /// Take a file that is in the upper layer already for the copy.
    fn adopt(&self, existing: TcbArc<dyn FileOps>) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.mount.access.own(existing.owners())?;
        // `may_delete`, which Linux's rename of the copy to this name asks.
        if self.mount.access.is_checked() && existing.inode_flags() & FS_PRIVILEGED_FL != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(existing)
    }

    /// Copy the file to `name` in `upper`. One that is there already is an
    /// earlier copy, or was made in the layer itself, past the overlay: then
    /// it has to be the mounter's.
    async fn copy_to(
        &self,
        upper: &dyn DirOps,
        name: &str,
        owners: (u32, u32),
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.mount.access.modify(upper).await?;
        if let Some(existing) = probe_file_async(upper, name).await? {
            return self.adopt(existing);
        }
        let parent_times = dir_times(upper);
        let file = match self.create_in(upper, name).await {
            Err(FsError::Busy) => {
                return self.adopt(upper.lookup_async(name).await?);
            }
            created => created?,
        };
        if let Err(error) = self.fill(file.as_ref(), owners).await {
            let _ = self.mount.discard(upper, name, file.as_ref()).await;
            return Err(error);
        }
        // Copying up changes nothing that the overlay shows.
        let _ = set_dir_times(upper, parent_times).await;
        Ok(file)
    }

    /// Copy a file whose name is gone, for a holder that still writes to it:
    /// the copy has no name either (`ovl_copy_up_tmpfile`).
    async fn copy_unnamed(&self, owners: (u32, u32)) -> Result<TcbArc<dyn FileOps>, FsError> {
        let upper = self.mount.upper.as_ref().ok_or(FsError::ReadOnly)?;
        self.mount.access.modify(upper.as_ref()).await?;
        let stat = self.lower.stat();
        if stat.mode.file_type == FileType::File && upper.supports_tmpfile() {
            let (uid, gid) = self.mount.access.ids().unwrap_or((0, 0));
            let perms = u32::from(stat.mode.perms);
            let file = upper.tmpfile(perms, uid, gid).await?;
            // Its `i_nlink` is 0, and it has no name to come.
            file.forbid_first_link();
            self.fill(file.as_ref(), owners).await?;
            return Ok(file);
        }
        // No lookup shows a name with this prefix, and it is gone at once.
        let number = self.mount.unnamed.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("{WHITEOUT_PREFIX}.copy.{number}");
        self.mount.may_remove(upper.as_ref(), &name).await?;
        match upper.unlink(&name).await {
            // Left by a crash.
            Ok(()) | Err(FsError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let file = self.create_in(upper.as_ref(), &name).await?;
        let filled = self.fill(file.as_ref(), owners).await;
        self.mount
            .discard(upper.as_ref(), &name, file.as_ref())
            .await?;
        filled.map(|()| file)
    }

    /// Create an empty file of the lower one's type.
    async fn create_in(
        &self,
        upper: &dyn DirOps,
        name: &str,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let stat = self.lower.stat();
        let created = match stat.mode.file_type {
            FileType::File => return self.mount.make_file(upper, name).await,
            FileType::Symlink => {
                // The size is what the lower layer says.
                if stat.size > SYMLINK_MAX {
                    return Err(FsError::NameTooLong);
                }
                let mut target = alloc::vec![0u8; stat.size as usize];
                let read = self.lower.read(0, &mut target).await?;
                target.truncate(read);
                let target = core::str::from_utf8(&target).map_err(|_| FsError::InvalidData)?;
                // Once more: the lower layer may have taken long.
                self.mount.access.modify(upper).await?;
                upper.symlink(name, target).await?
            }
            FileType::Socket => upper.create_socket(name, stat.mode.perms).await?,
            file_type => {
                let rdev = self.lower.rdev();
                self.mount.access.mknod(file_type, rdev)?;
                upper.mknod(name, file_type, rdev).await?
            }
        };
        self.mount.claim(upper, name, created).await
    }

    /// Give `upper`, a new file, the lower one's data and metadata, and
    /// `owners`, which are the lower one's as they were checked.
    async fn fill(&self, upper: &dyn FileOps, owners: (u32, u32)) -> Result<(), FsError> {
        let stat = self.lower.stat();
        let times = file_times(self.lower.as_ref());
        if stat.mode.file_type == FileType::File {
            Self::copy_regular_data(self.lower.as_ref(), upper, stat.size).await?;
        }
        upper.set_owners(owners.0, owners.1).await?;
        upper.set_perms(stat.mode.perms).await?;
        self.copy_xattrs(upper, owners).await?;
        set_file_times(upper, times).await
    }
}

/// The xattr `name` of `file`, which may have none. Any other error is not
/// taken for that (`ovl_check_metacopy_xattr`).
async fn optional_xattr(file: &dyn FileOps, name: &str) -> Result<Option<Vec<u8>>, FsError> {
    match file.get_xattr(name).await {
        Ok(value) => Ok(Some(value)),
        Err(
            FsError::NoData
            | FsError::NotFound
            | FsError::Unsupported
            | FsError::OperationNotSupported,
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The metadata `inode` of a file whose data is somewhere else.
fn with_data_of(inode: Stat, data: Stat) -> Stat {
    Stat {
        size: data.size,
        blocks: data.blocks,
        ..inode
    }
}

/// The times of `file`, if it keeps any.
///
/// `ovl_set_timestamps` copies the lower inode's atime and mtime exactly.
/// Prefer the filesystem's own nanoseconds: `mtime_cycles` is a calibrated
/// ns→cycles projection, and the mult/shift pair is not an exact inverse, so a
/// round trip through it could move the copied mtime by a few nanoseconds.
fn file_times(file: &dyn FileOps) -> Option<LayerTimes> {
    exact_times(file.inode_attrs()).or_else(|| {
        let cycles = file.stat().mtime_cycles;
        let ns = WallNs::from(narf_time::cycles_to_ns(cycles));
        (cycles != 0).then_some((ns, ns))
    })
}

/// [`set_dir_times`] for anything but a directory.
async fn set_file_times(file: &dyn FileOps, times: Option<LayerTimes>) -> Result<(), FsError> {
    let Some((atime, mtime)) = times else {
        return Ok(());
    };
    match file.set_times_async(Some(atime), Some(mtime)).await {
        Ok(()) | Err(FsError::Unsupported) => Ok(()),
        Err(error) => Err(error),
    }
}

impl FileOps for OverlayFile {
    fn admits_caller(&self) -> bool {
        self.mount.admitted
    }

    fn fs_stack_depth(&self) -> u32 {
        self.mount.stack_depth()
    }

    /// `ovl_copyflags` from the real inode.
    fn inode_flags(&self) -> u32 {
        self.inode().inode_flags()
    }

    /// `ovl_fileattr_set`. LINUX-GAP: for a file that is not copied up yet
    /// there is no copy-up here, as it can wait.
    fn fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.copied_up().ok_or(FsError::Unsupported)?;
            upper.fileattr_set(attr).await
        })
    }

    /// `ovl_file_operations` sets no `.poll`, so an overlaid regular file is
    /// not pollable — the overlay does not change what the inode is. Decided
    /// per inode, so a special file showing through stays pollable.
    fn can_poll(&self) -> bool {
        crate::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buffer: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.active().read(offset, buffer).await })
    }

    fn read_ahead_pages(&self) -> Option<u32> {
        self.active().read_ahead_pages()
    }

    fn read_ahead<'a>(&'a self, offset: u64, len: u64, needed: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().read_ahead(offset, len, needed).await })
    }

    fn write<'a>(&'a self, offset: u64, buffer: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.ensure_copied_up().await?.write(offset, buffer).await })
    }

    fn write_with_options<'a>(
        &'a self,
        offset: u64,
        buffer: &'a [u8],
        options: crate::WriteOptions,
    ) -> FsFuture<'a, usize> {
        Box::pin(async move {
            self.ensure_copied_up()
                .await?
                .write_with_options(offset, buffer, options)
                .await
        })
    }

    fn positioned(&self) -> bool {
        self.active().positioned()
    }

    fn status_flags_changed(&self, flags: u32, mask: u32) {
        self.active().status_flags_changed(flags, mask)
    }

    fn kills_suidgid(&self) -> bool {
        self.active().kills_suidgid()
    }

    fn stat(&self) -> Stat {
        match self.stub() {
            Some(stub) => with_data_of(stub.stat(), self.lower.stat()),
            None => self.active().stat(),
        }
    }

    fn ino(&self) -> u64 {
        self.inode().ino()
    }

    // LINUX-GAP: `ovl_get_inode` keeps the lower inode's identity for good,
    // through the origin the upper file records. NARF records none, so it keeps
    // it for as long as the file is held ([`OverlayMount::copies`]).
    fn inode_key(&self) -> InodeKey {
        match &self.metacopy {
            Some(upper) => upper.inode_key(),
            None => self.key,
        }
    }

    // `ovl_file_accessed`: of the upper file. A lower one stays as it is.
    fn atime_needs_update(&self, relatime: bool) -> bool {
        let upper = self.metacopy.clone().or_else(|| self.copied_up());
        upper.is_some_and(|file| file.atime_needs_update(relatime))
    }

    fn update_atime(&self) {
        if let Some(upper) = self.metacopy.clone().or_else(|| self.copied_up()) {
            upper.update_atime();
        }
    }

    /// The upper file of a metacopy, which stays the inode when it gets its
    /// data, or the copy. LINUX-GAP: a lower file's are not passed on.
    fn inode_attrs(&self) -> InodeAttrs {
        match &self.metacopy {
            Some(upper) => upper.inode_attrs(),
            None => match self.copied_up() {
                Some(upper) => upper.inode_attrs(),
                None => shown_attrs(self.lower.inode_attrs()),
            },
        }
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move {
            let Some(stub) = self.stub() else {
                return self.active().stat_async().await;
            };
            let data = self.lower.stat_async().await?;
            Ok(with_data_of(stub.stat_async().await?, data))
        })
    }

    fn statx_async<'a>(&'a self, flags: u32, mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move {
            let Some(stub) = self.stub() else {
                return self.active().statx_async(flags, mask).await;
            };
            let data = self.lower.stat_async().await?;
            let statx = stub.statx_async(flags, mask).await?;
            Ok(FsStatx {
                size: data.size,
                blocks: data.blocks,
                ..statx
            })
        })
    }

    fn owners(&self) -> (u32, u32) {
        self.inode().owners()
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.truncate(len).await })
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.set_owners(uid, gid).await })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.set_perms(perms).await })
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.ensure_copied_up().await?;
            upper.set_times_async(atime_ns, mtime_ns).await
        })
    }

    fn set_new_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.set_new_times(times).await })
    }

    // `ovl_getattr`: of the real inode, and of the lower one as well where that
    // has the data.
    fn attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        match self.stub() {
            Some(stub) => stub.attrs_due(mask, sync) || self.lower.attrs_due(mask, sync),
            None => self.active().attrs_due(mask, sync),
        }
    }

    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let Some(stub) = self.stub() else {
                return self.active().refresh_attrs().await;
            };
            self.lower.refresh_attrs().await?;
            stub.refresh_attrs().await
        })
    }

    fn flush<'a>(&'a self, lock_owner: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().flush(lock_owner).await })
    }

    /// `ovl_flush` calls the real file's hook if it has one.
    fn has_flush(&self) -> bool {
        self.active().has_flush()
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().fsync(data_only).await })
    }

    fn fsync_range<'a>(&'a self, start: u64, end: u64, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().fsync_range(start, end, data_only).await })
    }

    fn sync_file_range<'a>(&'a self, start: u64, end: u64, flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().sync_file_range(start, end, flags).await })
    }

    fn cachestat_range(&self, first: u64, last: u64) -> Option<crate::CacheStat> {
        self.active().cachestat_range(first, last)
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().syncfs().await })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.ensure_copied_up()
                .await?
                .set_xattr(name, value, flags)
                .await
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            // The overlay's own, as in `list_xattr`.
            if self.stub().is_some() && name.starts_with(self.mount.private_xattrs()) {
                return Err(FsError::NoData);
            }
            self.inode().get_xattr(name).await
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let names = self.inode().list_xattr().await?;
            if self.stub().is_none() {
                return Ok(names);
            }
            // The mark, which a copy of the file must not get (`ovl_listxattr`).
            let private = self.mount.private_xattrs().as_bytes();
            Ok(names
                .split_inclusive(|byte| *byte == 0)
                .filter(|name| !name.starts_with(private))
                .flatten()
                .copied()
                .collect())
        })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.remove_xattr(name).await })
    }

    fn access_acl_present(&self) -> Option<bool> {
        self.inode().access_acl_present()
    }

    fn access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        Box::pin(async move { self.inode().access(mask, real_ids).await })
    }

    fn fallocate_modes(&self) -> u32 {
        // "Update mode": `ovl_fallocate` calls `file_remove_privs` before it asks
        // the real file.
        u32::MAX
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.ensure_copied_up()
                .await?
                .fallocate(mode, offset, len)
                .await
        })
    }

    fn seek<'a>(&'a self, offset: u64, whence: u32) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().seek(offset, whence).await })
    }

    fn seek_end<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().seek_end().await })
    }

    fn bmap<'a>(&'a self, block: u64, block_size: u32) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().bmap(block, block_size).await })
    }

    fn setup_mapping<'a>(
        &'a self,
        file_offset: u64,
        len: u64,
        flags: u64,
        memory_offset: u64,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.ensure_copied_up()
                .await?
                .setup_mapping(file_offset, len, flags, memory_offset)
                .await
        })
    }

    fn remove_mappings<'a>(&'a self, ranges: &'a [FsMappingRange]) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().remove_mappings(ranges).await })
    }

    fn poll_readiness(&self) -> u32 {
        self.active().poll_readiness()
    }

    fn poll_readiness_at(&self, offset: u64) -> u32 {
        self.active().poll_readiness_at(offset)
    }

    fn poll_readiness_for(&self, offset: u64, interest: u32) -> u32 {
        self.active().poll_readiness_for(offset, interest)
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        self.active().acknowledge_poll_readiness(readiness)
    }

    fn poll_deadline(&self) -> Option<u64> {
        self.active().poll_deadline()
    }

    fn readiness_notifies(&self) -> bool {
        self.active().readiness_notifies()
    }

    fn poll_requires_rescan(&self) -> bool {
        self.active().poll_requires_rescan()
    }

    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.active().arm_readiness(id, interest, waker)
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.active().arm_readiness_persistent(id, interest, waker)
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        self.active().disarm_readiness(id)
    }

    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        let file = self.ioctl_file()?;
        let _instance_scope = crate::ioctl_domain::enter_instance(file.ioctl_domain());
        file.ioctl(cmd, arg)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.ioctl_file()
            .map(|f| f.ioctl_domain())
            .unwrap_or(narf_lib::id::DomainId::FRAME)
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            self.ioctl_file()?
                .ioctl_user_scoped(cmd, arg, context)
                .await
        })
    }

    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            self.ioctl_file()?
                .ioctl_async_scoped(cmd, arg, input, out_size)
                .await
        })
    }

    fn mmap_is_ram(&self) -> bool {
        self.active().mmap_is_ram()
    }

    fn mmap_is_bpf_ram(&self) -> bool {
        self.active().mmap_is_bpf_ram()
    }

    fn is_shmem(&self) -> bool {
        self.active().is_shmem()
    }

    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        self.active().with_shared_policy(f)
    }

    fn supports_mmap_fault(&self) -> bool {
        self.active().supports_mmap_fault()
    }

    fn mmap_fault_policy(&self) -> crate::MmapFaultPolicy {
        self.active().mmap_fault_policy()
    }

    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().mmap_fault_async(offset).await })
    }

    fn mmap_backing_identity(&self) -> usize {
        self.active().mmap_backing_identity()
    }

    /// The copy that Linux makes when the file is opened to write (`ovl_open`).
    ///
    /// LINUX-GAP: the open itself makes none here. A descriptor open for
    /// writing shows the lower file until something changes the file or maps
    /// it like this, so the errors of a copy-up come then, and a shared
    /// mapping that a reader made since the open stays on the lower file.
    fn prepare_shared_writable_mmap<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        if self.lower.stat().mode.file_type != FileType::File {
            return None;
        }
        Some(Box::pin(async move {
            let file = self.ensure_copied_up().await?;
            // The upper layer may be an overlay as well.
            let next = file.prepare_shared_writable_mmap();
            match next {
                Some(prepared) => prepared.await,
                None => Ok(()),
            }
        }))
    }

    fn prepare_shared_mmap<'a>(&'a self, offset: u64, len: usize) -> Option<FsFuture<'a, ()>> {
        let file = self.active();
        let waits = file.prepare_shared_mmap(offset, len).is_some();
        waits.then(|| -> FsFuture<'a, ()> {
            Box::pin(async move {
                let next = file.prepare_shared_mmap(offset, len);
                match next {
                    Some(prepared) => prepared.await,
                    None => Ok(()),
                }
            })
        })
    }

    /// Pin whichever layer is active at publication. A later copy-up (a
    /// write through this same overlay file) flips `active()` for the
    /// read/write path only; it must not retarget faults in a mapping that
    /// already exists, or one VMA would silently mix lower and upper
    /// pages. Linux `ovl_mmap` pins the real file the same way.
    fn mmap_pinned_file(&self, _own: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        self.active()
    }

    fn splice_read_page(
        &self,
        offset: u64,
        max: usize,
    ) -> Result<Option<crate::pipe_buffer::SplicePage>, FsError> {
        self.active().splice_read_page(offset, max)
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        self.active().mmap_frames(offset, len)
    }

    fn validate_mmap(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        self.active().validate_mmap(offset, len, prot, flags)
    }

    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn crate::MmapLifetime>> {
        self.active().mmap_lifetime(offset, len)
    }

    fn mmap_backing(&self, offset: u64, len: usize) -> Result<crate::MmapBacking, FsError> {
        self.active().mmap_backing(offset, len)
    }
    fn mmap_object(&self, offset: u64, len: usize) -> Option<Result<crate::MmapObject, FsError>> {
        self.active().mmap_object(offset, len)
    }
    fn mmap_shared_backing(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
    ) -> Result<crate::MmapBacking, FsError> {
        self.active().mmap_shared_backing(offset, len, prot)
    }
    fn mmap_max_prot(&self, offset: u64) -> u32 {
        self.active().mmap_max_prot(offset)
    }
    fn mmap_shared_max_prot(&self, offset: u64, prot: u32) -> u32 {
        self.active().mmap_shared_max_prot(offset, prot)
    }
    fn mmap_vm_flags(&self, offset: u64) -> crate::MmapVmFlags {
        self.active().mmap_vm_flags(offset)
    }
    fn chooses_mmap_address(&self) -> bool {
        self.active().chooses_mmap_address()
    }

    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError> {
        self.active().mmap_fault(offset)
    }

    fn rdev(&self) -> u64 {
        self.active().rdev()
    }

    fn write_should_block(&self) -> bool {
        self.active().write_should_block()
    }

    fn pipe_capacity(&self) -> Option<usize> {
        self.active().pipe_capacity()
    }

    fn is_stream(&self) -> bool {
        self.active().is_stream()
    }

    fn block_on_input(&self) -> bool {
        self.active().block_on_input()
    }

    fn nonblock_read_eagain(&self) -> bool {
        self.active().nonblock_read_eagain()
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// `lowerdir+` fsconfig append-form decision (#4118), pure
/// for the mount-option parser: the new mount API appends
/// one lower layer per `lowerdir+` key, while the legacy
/// `lowerdir=` form carries the whole colon-separated stack
/// and a second occurrence replaces (legacy) or refuses.
/// Mixing the two forms in one mount is refused rather than
/// guessed — layer order is visibility order, and guessing
/// it leaks or hides files.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LowerdirForm {
    /// No lowerdir seen yet.
    None,
    /// Legacy `lowerdir=a:b:c`.
    Legacy,
    /// fsconfig `lowerdir+` appends.
    Append,
}

/// Decide the form after one more lowerdir key, or `None`
/// when the forms are mixed.
pub fn lowerdir_form_next(current: LowerdirForm, append_key: bool) -> Option<LowerdirForm> {
    match (current, append_key) {
        (LowerdirForm::None, false) => Some(LowerdirForm::Legacy),
        (LowerdirForm::None, true) => Some(LowerdirForm::Append),
        (LowerdirForm::Legacy, false) => Some(LowerdirForm::Legacy),
        (LowerdirForm::Append, true) => Some(LowerdirForm::Append),
        (LowerdirForm::Legacy, true) | (LowerdirForm::Append, false) => None,
    }
}

#[cfg(test)]
mod w2l5_lowerdir_form_tests {
    use super::{lowerdir_form_next, LowerdirForm};

    #[test]
    fn mixing_forms_refused() {
        assert_eq!(
            lowerdir_form_next(LowerdirForm::None, true),
            Some(LowerdirForm::Append)
        );
        assert_eq!(
            lowerdir_form_next(LowerdirForm::Append, true),
            Some(LowerdirForm::Append)
        );
        assert_eq!(lowerdir_form_next(LowerdirForm::Append, false), None);
        assert_eq!(lowerdir_form_next(LowerdirForm::Legacy, true), None);
        assert_eq!(
            lowerdir_form_next(LowerdirForm::Legacy, false),
            Some(LowerdirForm::Legacy)
        );
    }
}

const fn overlay_metacopy_xattr_name(userxattr: bool) -> &'static str {
    if userxattr {
        "user.overlay.metacopy"
    } else {
        "trusted.overlay.metacopy"
    }
}
