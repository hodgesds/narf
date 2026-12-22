// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux-compatible union filesystem core.
//!
//! NARF uses regular `.wh.<name>` marker files because not every writable
//! backend can create Linux overlayfs's character-device/xattr whiteouts.
//! The markers are an internal representation and are never exposed through
//! the merged view. `.wh..wh..opq` provides opaque-directory semantics.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    DirEntry, DirOps, FileLock, FileOps, FileType, FsError, FsFuture, FsInstance, FsIoctlReply,
    FsMappingRange, FsStatx, InodeKey, Stat,
};

/// Prefix used by NARF's backing-store whiteout representation.
pub const WHITEOUT_PREFIX: &str = ".wh.";
/// Marker stored inside an opaque directory.
pub const OPAQUE_MARKER: &str = ".wh..wh..opq";

const COPY_CHUNK_SIZE: usize = 64 * 1024;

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

fn has_whiteout(dir: &dyn DirOps, name: &str) -> bool {
    dir.lookup(&whiteout_name(name)).is_some()
}

fn is_opaque(dir: &dyn DirOps) -> bool {
    dir.lookup(OPAQUE_MARKER).is_some()
}

// Async counterparts of the two probes above. A block-backed lower (ext4) only
// resolves entries through `lookup_async`/`lookup_dir_async` — its synchronous
// `lookup` returns `None` for anything not already cached — so every lower probe
// on the async lookup/traverse path MUST go through these, or the lower's files
// are invisible through the overlay (e.g. an ext4 home's `~/.config` vanished,
// black-screening the Plasma session).
async fn has_whiteout_async(dir: &dyn DirOps, name: &str) -> bool {
    dir.lookup_async(&whiteout_name(name)).await.is_ok()
}

// Layer probes for the lookup paths. A layer whose lookup could not be
// carried out (EIO, a killed caller's EINTR, ENOMEM) fails the overlay
// lookup with that error, as `ovl_lookup_single` does, rather than reading
// as "absent in this layer": that would let a lower name show through a
// whiteout, or hide an existing name, and the VFS would cache the miss.
// Any other error keeps reading as absence, as before.

fn probe<T>(result: Result<T, FsError>) -> Result<Option<T>, FsError> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.is_walk_failure() => Err(error),
        Err(_) => Ok(None),
    }
}

fn probe_file(dir: &dyn DirOps, name: &str) -> Result<Option<Arc<dyn FileOps>>, FsError> {
    probe(dir.try_lookup(name))
}

fn probe_dir(dir: &dyn DirOps, name: &str) -> Result<Option<Arc<dyn DirOps>>, FsError> {
    probe(dir.try_lookup_dir(name))
}

fn probe_whiteout(dir: &dyn DirOps, name: &str) -> Result<bool, FsError> {
    Ok(probe_file(dir, &whiteout_name(name))?.is_some())
}

fn probe_opaque(dir: &dyn DirOps) -> Result<bool, FsError> {
    Ok(probe_file(dir, OPAQUE_MARKER)?.is_some())
}

async fn probe_file_async(
    dir: &dyn DirOps,
    name: &str,
) -> Result<Option<Arc<dyn FileOps>>, FsError> {
    probe(dir.lookup_async(name).await)
}

async fn probe_dir_async(dir: &dyn DirOps, name: &str) -> Result<Option<Arc<dyn DirOps>>, FsError> {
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

/// Lazily materialized upper-directory path. Each lower-only descendant has
/// one slot pointing at its parent slot; a mutation walks to the nearest
/// existing upper ancestor and creates the missing directory chain.
struct UpperDir {
    dir: IrqSafeSpinLock<Option<Arc<dyn DirOps>>>,
    parent: Option<Arc<UpperDir>>,
    name: Option<String>,
    lower_metadata: Option<Arc<dyn DirOps>>,
}

impl UpperDir {
    fn root(dir: Option<Arc<dyn DirOps>>) -> Arc<Self> {
        Arc::new(Self {
            dir: IrqSafeSpinLock::new(dir),
            parent: None,
            name: None,
            lower_metadata: None,
        })
    }

    fn child(
        parent: Arc<Self>,
        name: &str,
        dir: Option<Arc<dyn DirOps>>,
        lower_metadata: Option<Arc<dyn DirOps>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dir: IrqSafeSpinLock::new(dir),
            parent: Some(parent),
            name: Some(name.to_string()),
            lower_metadata,
        })
    }

    fn get(&self) -> Option<Arc<dyn DirOps>> {
        self.dir.lock().clone()
    }

    fn publish(&self, candidate: Arc<dyn DirOps>) -> Arc<dyn DirOps> {
        let mut slot = self.dir.lock();
        if let Some(existing) = slot.as_ref() {
            return Arc::clone(existing);
        }
        *slot = Some(Arc::clone(&candidate));
        candidate
    }

    fn ensure<'a>(self: &'a Arc<Self>) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move {
            if let Some(dir) = self.get() {
                return Ok(dir);
            }

            let mut missing: Vec<(Arc<UpperDir>, String)> = Vec::new();
            let mut cursor = Arc::clone(self);
            let mut parent_dir = loop {
                if let Some(dir) = cursor.get() {
                    break dir;
                }
                let parent = cursor.parent.as_ref().ok_or(FsError::ReadOnly)?;
                let name = cursor.name.as_ref().ok_or(FsError::ReadOnly)?.clone();
                missing.push((Arc::clone(&cursor), name));
                cursor = Arc::clone(parent);
            };

            for (slot, name) in missing.into_iter().rev() {
                if let Some(existing) = slot.get() {
                    parent_dir = existing;
                    continue;
                }
                let created = match parent_dir.mkdir(&name).await {
                    Ok(dir) => dir,
                    Err(FsError::Busy) => parent_dir
                        .lookup_dir_async(&name)
                        .await
                        .map_err(|_| FsError::Busy)?,
                    Err(error) => return Err(error),
                };
                if let Some(lower) = slot.lower_metadata.as_ref() {
                    created.set_dir_mode_async(lower.dir_mode()).await?;
                    let (uid, gid) = lower.dir_owners();
                    created.set_dir_owners_async(uid, gid).await?;
                }
                parent_dir = slot.publish(created);
            }
            Ok(parent_dir)
        })
    }
}

/// A mounted overlay. A missing upper creates Linux's read-only lower-only
/// form; attempts to mutate it return `ReadOnly`.
pub struct OverlayFs {
    name: &'static str,
    upper: Option<Arc<dyn DirOps>>,
    lowers: Vec<Arc<dyn DirOps>>,
    opts: OverlayOpts,
    mount_id: Arc<()>,
    /// Filesystem instances whose directories are layers here. A layer's
    /// `DirOps` need not keep its instance alive (btrfs nodes hold only a
    /// weak volume reference), so an overlay built from `instance.root()`
    /// owns the instance too.
    pinned: Vec<Arc<dyn FsInstance>>,
}

impl fmt::Debug for OverlayFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayFs")
            .field("name", &self.name)
            .field("writable", &self.upper.is_some())
            .field("lowers", &self.lowers.len())
            .finish()
    }
}

impl OverlayFs {
    /// Construct a writable overlay. `lowers[0]` has the highest priority.
    pub fn new(name: &'static str, upper: Arc<dyn DirOps>, lowers: Vec<Arc<dyn DirOps>>) -> Self {
        Self::from_layers(name, Some(upper), lowers)
    }

    /// Construct a read-only overlay from lower layers.
    pub fn new_read_only(name: &'static str, lowers: Vec<Arc<dyn DirOps>>) -> Self {
        Self::from_layers(name, None, lowers)
    }

    fn from_layers(
        name: &'static str,
        upper: Option<Arc<dyn DirOps>>,
        mut lowers: Vec<Arc<dyn DirOps>>,
    ) -> Self {
        if let Some(opaque) = lowers.iter().position(|lower| is_opaque(lower.as_ref())) {
            lowers.truncate(opaque + 1);
        }
        Self {
            name,
            upper,
            lowers,
            opts: OverlayOpts::default(),
            mount_id: Arc::new(()),
            pinned: Vec::new(),
        }
    }

    /// Keep `instance` alive for as long as this overlay: its root (or a
    /// directory in it) is one of the layers.
    /// Mount options with on-disk semantics (#4118): redirect_dir,
    /// metacopy, index, volatile, userxattr.
    pub fn with_options(mut self, opts: OverlayOpts) -> Self {
        self.opts = opts;
        self
    }

    pub fn pin_instance(mut self, instance: Arc<dyn FsInstance>) -> Self {
        self.pinned.push(instance);
        self
    }
}

impl FsInstance for OverlayFs {
    fn root(&self) -> Arc<dyn DirOps> {
        Arc::new(OverlayDir {
            upper: UpperDir::root(self.upper.clone()),
            lowers: self.lowers.clone(),
            root_lowers: self.lowers.clone(),
            opts: self.opts,
            mount_id: Arc::clone(&self.mount_id),
            writable: self.upper.is_some(),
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LayerKind {
    File,
    Dir,
}

struct OverlayDir {
    upper: Arc<UpperDir>,
    lowers: Vec<Arc<dyn DirOps>>,
    /// Layer roots, for resolving a redirect xattr's
    /// layer-relative target path (#4118).
    root_lowers: Vec<Arc<dyn DirOps>>,
    opts: OverlayOpts,
    mount_id: Arc<()>,
    writable: bool,
}

struct ChildLayers {
    upper: Option<Arc<dyn DirOps>>,
    lowers: Vec<Arc<dyn DirOps>>,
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
    fn upper_dir(&self) -> Option<Arc<dyn DirOps>> {
        self.upper.get()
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
        layers.extend(self.lowers.iter().cloned());

        for layer in layers {
            let entries = layer.enumerate_async(0, usize::MAX).await?;
            // A Linux-created opaque directory carries the xattr form,
            // not the marker entry scanned for below.
            let mut opaque = has_opaque_xattr(layer.as_ref()).await;
            for (name, file_type) in &entries {
                if name == OPAQUE_MARKER {
                    opaque = true;
                } else if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                    hidden.insert(target.to_string());
                } else if *file_type == FileType::Special
                    && layer
                        .lookup_async(name)
                        .await
                        .is_ok_and(|file| is_linux_whiteout(file.as_ref()))
                {
                    hidden.insert(name.clone());
                }
            }
            for (name, file_type) in entries {
                if name.starts_with(WHITEOUT_PREFIX)
                    || hidden.contains(&name)
                    || merged.contains_key(&name)
                {
                    continue;
                }
                merged.insert(name, file_type);
            }
            if opaque {
                break;
            }
        }
        Ok(merged.into_iter().collect())
    }

    /// Which layer, if any, positively holds `name` in a lower (a file or a
    /// directory), stopping at the first whiteout. Async so a block-backed
    /// (ext4) lower is probed through the async path. (The sync counterpart was
    /// removed once every caller — remove_entry / rename / link — became async.)
    async fn lower_kind_async(&self, name: &str) -> Option<LayerKind> {
        for lower in &self.lowers {
            if has_whiteout_async(lower.as_ref(), name).await {
                return None;
            }
            // Dir before file: a block-backed FS (ext2) answers `lookup` for
            // directories too, so a file-first probe would misclassify a dir.
            if lower.lookup_dir_async(name).await.is_ok() {
                return Some(LayerKind::Dir);
            }
            if let Ok(file) = lower.lookup_async(name).await {
                // A Linux whiteout is a deletion, not a positive entry.
                return if is_linux_whiteout(file.as_ref()) {
                    None
                } else {
                    Some(LayerKind::File)
                };
            }
        }
        None
    }

    /// Async "does the upper layer already hold `name` as a plain file?" — used by
    /// the copy-up decision on rename/link so a block-backed layer is probed via
    /// the async path.
    async fn upper_has_file_async(&self, name: &str) -> bool {
        match self.upper_dir() {
            Some(dir) => dir.lookup_async(name).await.is_ok(),
            None => false,
        }
    }

    fn lower_file(&self, name: &str) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        for lower in &self.lowers {
            if probe_whiteout(lower.as_ref(), name)? || probe_dir(lower.as_ref(), name)?.is_some() {
                return Ok(None);
            }
            if let Some(file) = probe_file(lower.as_ref(), name)? {
                return Ok(if is_linux_whiteout(file.as_ref()) {
                    None
                } else {
                    Some(file)
                });
            }
        }
        Ok(None)
    }

    /// Async counterpart of [`lower_file`], for a block-backed (ext4) lower whose
    /// entries only resolve through `lookup_async`.
    async fn lower_file_async(&self, name: &str) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        for lower in &self.lowers {
            if probe_whiteout_async(lower.as_ref(), name).await?
                || probe_dir_async(lower.as_ref(), name).await?.is_some()
            {
                return Ok(None);
            }
            if let Some(file) = probe_file_async(lower.as_ref(), name).await? {
                return Ok(if is_linux_whiteout(file.as_ref()) {
                    None
                } else {
                    Some(file)
                });
            }
        }
        Ok(None)
    }

    async fn remove_whiteout(&self, upper: &dyn DirOps, name: &str) -> Result<(), FsError> {
        // A Linux-format whiteout occupying the name itself must go too,
        // or recreating the name in the upper layer is Busy.
        if upper
            .lookup_async(name)
            .await
            .is_ok_and(|file| is_linux_whiteout(file.as_ref()))
        {
            match upper.unlink(name).await {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        if has_whiteout(upper, name) {
            match upper.unlink(&whiteout_name(name)).await {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn create_whiteout(&self, upper: &dyn DirOps, name: &str) -> Result<(), FsError> {
        match upper.create(&whiteout_name(name)).await {
            Ok(_) | Err(FsError::Busy) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn copy_up_file(&self, name: &str) -> Result<Arc<dyn FileOps>, FsError> {
        if let Some(upper) = self.upper_dir() {
            if let Ok(file) = upper.lookup_async(name).await {
                if !is_linux_whiteout(file.as_ref()) {
                    return Ok(file);
                }
            }
        }
        let lower = self
            .lower_file_async(name)
            .await?
            .ok_or(FsError::NotFound)?;
        OverlayFile::new(Arc::clone(&self.upper), name.to_string(), lower)
            .ensure_copied_up()
            .await
    }

    fn child_layers(&self, name: &str) -> Result<Option<ChildLayers>, FsError> {
        let upper = self.upper_dir();
        if let Some(dir) = upper.as_ref() {
            if probe_file(dir.as_ref(), name)?.is_some() {
                return Ok(None);
            }
        }
        let upper_child = match upper.as_ref() {
            Some(dir) => probe_dir(dir.as_ref(), name)?,
            None => None,
        };
        if upper_child.is_none() {
            if let Some(dir) = upper.as_ref() {
                if probe_whiteout(dir.as_ref(), name)? {
                    return Ok(None);
                }
            }
        }

        let mut children = Vec::new();
        let upper_opaque = match upper_child.as_ref() {
            Some(dir) => probe_opaque(dir.as_ref())?,
            None => false,
        };
        if !upper_opaque {
            for lower in &self.lowers {
                if probe_whiteout(lower.as_ref(), name)? {
                    break;
                }
                // Check DIR first: a block-backed FS (ext2) answers `lookup` for
                // directories too, so `lookup(name).is_some()` cannot distinguish
                // a file from a directory. `lookup_dir` is dir-only.
                if let Some(dir) = probe_dir(lower.as_ref(), name)? {
                    let opaque = probe_opaque(dir.as_ref())?;
                    children.push(dir);
                    if opaque {
                        break;
                    }
                    continue;
                }
                // Not a directory here; a plain file masks any deeper-lower dir.
                if probe_file(lower.as_ref(), name)?.is_some() {
                    break;
                }
            }
        }
        if upper_child.is_none() && children.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ChildLayers {
                upper: upper_child,
                lowers: children,
            }))
        }
    }

    /// Async counterpart of [`child_layers`], for a block-backed (ext4) lower.
    async fn child_layers_async(&self, name: &str) -> Result<Option<ChildLayers>, FsError> {
        let upper = self.upper_dir();
        if let Some(dir) = upper.as_ref() {
            if probe_file_async(dir.as_ref(), name).await?.is_some() {
                return Ok(None);
            }
        }
        let upper_child = match upper.as_ref() {
            Some(dir) => probe_dir_async(dir.as_ref(), name).await?,
            None => None,
        };
        if upper_child.is_none() {
            if let Some(dir) = upper.as_ref() {
                if probe_whiteout_async(dir.as_ref(), name).await? {
                    return Ok(None);
                }
            }
        }

        let mut children = Vec::new();
        let upper_opaque = match upper_child.as_ref() {
            Some(dir) => probe_opaque_async(dir.as_ref()).await?,
            None => false,
        };
        if !upper_opaque {
            for lower in &self.lowers {
                if probe_whiteout_async(lower.as_ref(), name).await? {
                    break;
                }
                // Check DIR first: a block-backed FS (ext2) answers `lookup` for
                // directories too, so a file-first probe would treat an ext2
                // subdirectory (e.g. ~/.config) as a file and refuse to merge it.
                if let Some(dir) = probe_dir_async(lower.as_ref(), name).await? {
                    let opaque = probe_opaque_async(dir.as_ref()).await?;
                    children.push(dir);
                    if opaque {
                        break;
                    }
                    continue;
                }
                // Not a directory here; a plain file masks any deeper-lower dir.
                if probe_file_async(lower.as_ref(), name).await?.is_some() {
                    break;
                }
            }
        }
        if upper_child.is_none() && children.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ChildLayers {
                upper: upper_child,
                lowers: children,
            }))
        }
    }

    async fn prepare_create(&self, name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        // Async probes: a block-backed lower's existing entry must block a
        // conflicting create (a sync probe would miss it and let the create
        // shadow the lower).
        if self.lookup_async(name).await.is_ok() || self.lookup_dir_async(name).await.is_ok() {
            return Err(FsError::Busy);
        }
        let upper = self.upper.ensure().await?;
        self.remove_whiteout(upper.as_ref(), name).await?;
        Ok(upper)
    }

    async fn prepare_destination(&self, name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        let upper = self.upper.ensure().await?;
        self.remove_whiteout(upper.as_ref(), name).await?;
        Ok(upper)
    }

    async fn remove_entry(&self, name: &str, directory: bool) -> Result<(), FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::InvalidPath);
        }
        // Async layer probes so a block-backed (ext4) lower's entry is seen —
        // otherwise the emptiness check and the whiteout decision are wrong.
        let visible_dir = self.lookup_dir_async(name).await.ok();
        let visible_file = self.lookup_async(name).await.ok();
        if directory {
            let child = visible_dir.ok_or_else(|| {
                if visible_file.is_some() {
                    FsError::InvalidPath
                } else {
                    FsError::NotFound
                }
            })?;
            if !child.enumerate_async(0, 1).await?.is_empty() {
                return Err(FsError::Busy);
            }
        } else if visible_file.is_none() {
            return Err(if visible_dir.is_some() {
                FsError::InvalidPath
            } else {
                FsError::NotFound
            });
        }

        let lower_positive = self.lower_kind_async(name).await.is_some();
        let upper = self.upper.ensure().await?;
        if directory {
            if let Ok(raw_child) = upper.lookup_dir_async(name).await {
                // An empty merged directory may contain only internal markers.
                for (marker, _) in raw_child.enumerate_async(0, usize::MAX).await? {
                    if marker.starts_with(WHITEOUT_PREFIX) {
                        raw_child.unlink(&marker).await?;
                    }
                }
                upper.rmdir(name).await?;
            }
        } else if upper.lookup_async(name).await.is_ok() {
            upper.unlink(name).await?;
        }
        if lower_positive {
            self.create_whiteout(upper.as_ref(), name).await?;
        }
        Ok(())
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

const NO_INODE_KEY: InodeKey = InodeKey {
    dev: 0,
    space: 0,
    ino: 0,
};

impl DirOps for OverlayDir {
    fn ino(&self) -> u64 {
        self.upper_dir().map_or_else(
            || self.lowers.first().map_or(0, |dir| dir.ino()),
            |dir| dir.ino(),
        )
    }

    /// `ovl_get_inode` hashes a directory by its lower inode, which a copy-up
    /// leaves in place, and by its upper one only when it has no lower.
    fn inode_key(&self) -> InodeKey {
        match self.lowers.first() {
            Some(lower) => lower_key(lower.inode_key(), lower.inode_attrs().dev),
            None => self
                .upper_dir()
                .map_or(NO_INODE_KEY, |upper| upper.inode_key()),
        }
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<Arc<dyn FileOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::NotFound);
        }
        if let Some(upper) = self.upper_dir() {
            if let Some(file) = probe_file(upper.as_ref(), name)? {
                if is_linux_whiteout(file.as_ref()) {
                    return Err(FsError::NotFound);
                }
                return Ok(file);
            }
            if probe_dir(upper.as_ref(), name)?.is_some() || probe_whiteout(upper.as_ref(), name)? {
                return Err(FsError::NotFound);
            }
        }
        self.lower_file(name)?
            .map(|file| {
                Arc::new(OverlayFile::new(
                    Arc::clone(&self.upper),
                    name.to_string(),
                    file,
                )) as Arc<dyn FileOps>
            })
            .ok_or(FsError::NotFound)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        // Mirror `lookup`, but resolve every layer through the async path so a
        // block-backed (ext4) lower is actually visible. `lookup` alone (which
        // the previous impl wrapped) uses synchronous lower probes that a block
        // FS answers `None` to unless already cached.
        Box::pin(async move {
            if !valid_visible_name(name) {
                return Err(FsError::NotFound);
            }
            if let Some(upper) = self.upper_dir() {
                if let Some(file) = probe_file_async(upper.as_ref(), name).await? {
                    if is_linux_whiteout(file.as_ref()) {
                        return Err(FsError::NotFound);
                    }
                    // metacopy (#4118): the upper file is metadata
                    // only; data lives in the lower of the same
                    // name. Serve the lower file so reads see the
                    // real bytes, not the empty metacopy stub.
                    if self.opts.metacopy {
                        let xattr = overlay_metacopy_xattr_name(self.opts.userxattr);
                        if file.get_xattr(xattr).await.is_ok() {
                            if let Some(lower) = self.lower_file_async(name).await? {
                                return Ok(lower);
                            }
                        }
                    }
                    return Ok(file);
                }
                if probe_dir_async(upper.as_ref(), name).await?.is_some()
                    || probe_whiteout_async(upper.as_ref(), name).await?
                {
                    return Err(FsError::NotFound);
                }
            }
            self.lower_file_async(name)
                .await?
                .map(|file| {
                    Arc::new(OverlayFile::new(
                        Arc::clone(&self.upper),
                        name.to_string(),
                        file,
                    )) as Arc<dyn FileOps>
                })
                .ok_or(FsError::NotFound)
        })
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }

    fn try_lookup_dir(&self, name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        if !valid_visible_name(name) {
            return Err(FsError::NotFound);
        }
        let child = self.child_layers(name)?.ok_or(FsError::NotFound)?;
        let metadata = child.lowers.first().cloned();
        Ok(Arc::new(OverlayDir {
            upper: UpperDir::child(Arc::clone(&self.upper), name, child.upper, metadata),
            lowers: child.lowers,
            root_lowers: self.root_lowers.clone(),
            opts: self.opts,
            mount_id: Arc::clone(&self.mount_id),
            writable: self.writable,
        }))
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        // Mirror `lookup_dir` via the async layer probes so an ext4 lower's
        // subdirectories (e.g. ~/.config/kdedefaults) resolve.
        Box::pin(async move {
            if !valid_visible_name(name) {
                return Err(FsError::NotFound);
            }
            let mut child = self
                .child_layers_async(name)
                .await?
                .ok_or(FsError::NotFound)?;
            // redirect_dir (#4118): an upper directory carrying a
            // redirect xattr names the lower directory it was
            // renamed from; merge that lower subtree instead of
            // the same-named one. The value is layer content, so
            // it goes through the validated parser — an escaping
            // or absolute target is corruption, not a redirect.
            if self.opts.redirect_dir {
                if let Some(upper_child) = child.upper.as_ref() {
                    let xattr = overlay_redirect_xattr_name(self.opts.userxattr);
                    if let Ok(value) = upper_child.get_xattr(xattr).await {
                        if overlay_redirect_verdict(&value) == OverlayRedirectVerdict::Follow {
                            let target = core::str::from_utf8(&value).unwrap_or("");
                            let mut redirected = Vec::new();
                            for root in &self.root_lowers {
                                let mut dir = Arc::clone(root);
                                let mut ok = true;
                                for part in target.split('/') {
                                    match dir.lookup_dir_async(part).await {
                                        Ok(next) => dir = next,
                                        Err(_) => {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                                if ok {
                                    redirected.push(dir);
                                }
                            }
                            if !redirected.is_empty() {
                                child.lowers = redirected;
                            }
                        }
                    }
                }
            }
            let metadata = child.lowers.first().cloned();
            Ok(Arc::new(OverlayDir {
                upper: UpperDir::child(Arc::clone(&self.upper), name, child.upper, metadata),
                lowers: child.lowers,
                root_lowers: self.root_lowers.clone(),
                opts: self.opts,
                mount_id: Arc::clone(&self.mount_id),
                writable: self.writable,
            }) as Arc<dyn DirOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut merged = BTreeMap::new();
        let mut hidden = BTreeSet::new();
        let mut layers = Vec::new();
        if let Some(upper) = self.upper_dir() {
            layers.push(upper);
        }
        layers.extend(self.lowers.iter().cloned());

        for layer in layers {
            let entries = layer.enumerate(0, usize::MAX);
            let mut opaque = false;
            for (name, file_type) in &entries {
                if name == OPAQUE_MARKER {
                    opaque = true;
                } else if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                    hidden.insert(target.to_string());
                } else if *file_type == FileType::Special
                    && layer
                        .lookup(name)
                        .is_some_and(|file| is_linux_whiteout(file.as_ref()))
                {
                    hidden.insert(name.clone());
                }
            }
            for (name, file_type) in entries {
                if name.starts_with(WHITEOUT_PREFIX)
                    || hidden.contains(&name)
                    || merged.contains_key(&name)
                {
                    continue;
                }
                merged.insert(name, file_type);
            }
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
                    let cache = Arc::new(OverlayDirCache {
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
            || self.lowers.first().map_or(0o755, |dir| dir.dir_mode()),
            |dir| dir.dir_mode(),
        )
    }

    fn set_dir_mode(&self, perms: u16) {
        if let Some(upper) = self.upper_dir() {
            upper.set_dir_mode(perms);
        }
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            upper.set_dir_mode_async(perms).await
        })
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.upper_dir().map_or_else(
            || self.lowers.first().map_or((0, 0), |dir| dir.dir_owners()),
            |dir| dir.dir_owners(),
        )
    }

    fn set_dir_owners(&self, uid: u32, gid: u32) {
        if let Some(upper) = self.upper_dir() {
            upper.set_dir_owners(uid, gid);
        }
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.upper.ensure().await?;
            upper.set_dir_owners_async(uid, gid).await
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(upper) = self.upper_dir() {
                upper.fsync(data_only).await
            } else if let Some(lower) = self.lowers.first() {
                lower.fsync(data_only).await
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
                lower.syncfs().await
            } else {
                Ok(())
            }
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.remove_entry(name, false).await })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.create(name).await
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.create_socket(name, perms).await
        })
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.create_socket_with_attrs(name, perms, uid, gid).await
        })
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.mknod(name, file_type, rdev).await
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.mkdir(name).await
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.remove_entry(name, true).await })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            upper.symlink(name, target).await
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if !valid_visible_name(old_name) || !valid_visible_name(new_name) {
                return Err(FsError::InvalidPath);
            }
            if old_name == new_name {
                return (self.lookup_async(old_name).await.is_ok()
                    || self.lookup_dir_async(old_name).await.is_ok())
                .then_some(())
                .ok_or(FsError::NotFound);
            }
            let lower_positive = self.lower_kind_async(old_name).await.is_some();
            let source_is_dir = self.lookup_dir_async(old_name).await.is_ok();
            if source_is_dir && lower_positive && !self.opts.redirect_dir {
                // Linux's default redirect_dir=off behavior is EXDEV for a
                // lower or merged directory; with redirect_dir=on the
                // rename proceeds and the old name is whiteouted below.
                return Err(FsError::CrossDevice);
            }
            if !source_is_dir && self.lookup_async(old_name).await.is_err() {
                return Err(FsError::NotFound);
            }
            if !source_is_dir && !self.upper_has_file_async(old_name).await {
                self.copy_up_file(old_name).await?;
            }
            let upper = self.prepare_destination(new_name).await?;
            upper.rename(old_name, new_name).await?;
            if lower_positive {
                self.create_whiteout(upper.as_ref(), old_name).await?;
            }
            Ok(())
        })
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
                .filter(|dir| Arc::ptr_eq(&self.mount_id, &dir.mount_id))
                .ok_or(FsError::CrossDevice)?;
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if flags & !0x3 != 0 || flags == 0x3 {
                return Err(FsError::Unsupported);
            }
            let lower_positive = self.lower_kind_async(old_name).await.is_some();
            let source_is_dir = self.lookup_dir_async(old_name).await.is_ok();
            if source_is_dir && lower_positive && !self.opts.redirect_dir {
                return Err(FsError::CrossDevice);
            }
            if !source_is_dir && self.lookup_async(old_name).await.is_err() {
                return Err(FsError::NotFound);
            }
            if flags == 0x2
                && (lower_positive || destination.lower_kind_async(new_name).await.is_some())
            {
                return Err(FsError::Unsupported);
            }
            if flags == 0x1
                && (destination.lookup_async(new_name).await.is_ok()
                    || destination.lookup_dir_async(new_name).await.is_ok())
            {
                return Err(FsError::Busy);
            }
            if !source_is_dir && !self.upper_has_file_async(old_name).await {
                self.copy_up_file(old_name).await?;
            }
            let source_upper = self.upper.ensure().await?;
            let destination_upper = destination.prepare_destination(new_name).await?;
            source_upper
                .rename_to(old_name, destination_upper.as_ref(), new_name, flags)
                .await?;
            if lower_positive {
                self.create_whiteout(source_upper.as_ref(), old_name)
                    .await?;
            }
            Ok(())
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.lookup_dir_async(old_name).await.is_ok() {
                return Err(FsError::InvalidPath);
            }
            if !self.upper_has_file_async(old_name).await {
                self.copy_up_file(old_name).await?;
            }
            let upper = self.prepare_create(new_name).await?;
            upper.link(old_name, new_name).await
        })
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
                .filter(|dir| Arc::ptr_eq(&self.mount_id, &dir.mount_id))
                .ok_or(FsError::CrossDevice)?;
            if self.lookup_dir_async(old_name).await.is_ok() {
                return Err(FsError::InvalidPath);
            }
            if !self.upper_has_file_async(old_name).await {
                self.copy_up_file(old_name).await?;
            }
            let source_upper = self.upper.ensure().await?;
            let destination_upper = destination.prepare_create(new_name).await?;
            source_upper
                .link_to(old_name, destination_upper.as_ref(), new_name)
                .await
        })
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn link_node<'a>(&'a self, name: &'a str, node: Arc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.prepare_create(name).await?;
            let linked = upper.link_node(name, node).await;
            // The name stays gone when it could not be given to the node: a
            // lower file it was hiding must not come back.
            if linked.is_err() && self.lower_kind_async(name).await.is_some() {
                self.create_whiteout(upper.as_ref(), name).await?;
            }
            linked
        })
    }

    fn tmpfile<'a>(&'a self, mode: u32) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move { self.upper.ensure().await?.tmpfile(mode).await })
    }

    fn supports_tmpfile(&self) -> bool {
        self.upper_dir().is_some_and(|dir| dir.supports_tmpfile())
    }
}

struct OverlayFile {
    upper: Arc<UpperDir>,
    name: String,
    lower: Arc<dyn FileOps>,
    upper_file: IrqSafeSpinLock<Option<Arc<dyn FileOps>>>,
}

impl fmt::Debug for OverlayFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayFile")
            .field("name", &self.name)
            .field("copied_up", &self.upper_file.lock().is_some())
            .finish()
    }
}

impl OverlayFile {
    fn new(upper: Arc<UpperDir>, name: String, lower: Arc<dyn FileOps>) -> Self {
        Self {
            upper,
            name,
            lower,
            upper_file: IrqSafeSpinLock::new(None),
        }
    }

    fn copied_up(&self) -> Option<Arc<dyn FileOps>> {
        self.upper_file.lock().clone()
    }

    fn active(&self) -> Arc<dyn FileOps> {
        self.copied_up().unwrap_or_else(|| Arc::clone(&self.lower))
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

    async fn copy_xattrs(lower: &dyn FileOps, upper: &dyn FileOps) -> Result<(), FsError> {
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
            let value = lower.get_xattr(name).await?;
            upper.set_xattr(name, &value, 0).await?;
        }
        Ok(())
    }

    async fn ensure_copied_up(&self) -> Result<Arc<dyn FileOps>, FsError> {
        if let Some(file) = self.copied_up() {
            return Ok(file);
        }
        let upper_dir = self.upper.ensure().await?;
        if let Some(existing) = upper_dir.lookup(&self.name) {
            let mut slot = self.upper_file.lock();
            *slot = Some(Arc::clone(&existing));
            return Ok(existing);
        }

        let stat = self.lower.stat();
        let create_result = match stat.mode.file_type {
            FileType::File => upper_dir.create(&self.name).await,
            FileType::Symlink => {
                let mut target = alloc::vec![0u8; stat.size as usize];
                let read = self.lower.read(0, &mut target).await?;
                target.truncate(read);
                let target = core::str::from_utf8(&target).map_err(|_| FsError::InvalidData)?;
                upper_dir.symlink(&self.name, target).await
            }
            FileType::Socket => upper_dir.create_socket(&self.name, stat.mode.perms).await,
            file_type => {
                upper_dir
                    .mknod(&self.name, file_type, self.lower.rdev())
                    .await
            }
        };
        let upper_file = match create_result {
            Ok(file) => file,
            Err(FsError::Busy) => {
                let existing = upper_dir.lookup(&self.name).ok_or(FsError::Busy)?;
                let mut slot = self.upper_file.lock();
                *slot = Some(Arc::clone(&existing));
                return Ok(existing);
            }
            Err(error) => return Err(error),
        };

        let copy_result = async {
            if stat.mode.file_type == FileType::File {
                Self::copy_regular_data(self.lower.as_ref(), upper_file.as_ref(), stat.size)
                    .await?;
            }
            let (uid, gid) = self.lower.owners();
            upper_file.set_owners(uid, gid).await?;
            upper_file.set_perms(stat.mode.perms).await?;
            // `ovl_set_timestamps` copies the lower inode's mtime exactly.
            // Prefer the filesystem's own nanoseconds: `mtime_cycles` is a
            // calibrated ns→cycles projection, and the mult/shift pair is
            // not an exact inverse, so a round trip through it could move
            // the copied mtime by a few nanoseconds.
            let attrs = self.lower.inode_attrs();
            let mtime_ns = if attrs.tracked && attrs.mtime_ns != 0 {
                Some(attrs.mtime_ns)
            } else if stat.mtime_cycles != 0 {
                Some(narf_time::cycles_to_ns(stat.mtime_cycles))
            } else {
                None
            };
            if mtime_ns.is_some() {
                upper_file.set_times(None, mtime_ns)?;
            }
            Self::copy_xattrs(self.lower.as_ref(), upper_file.as_ref()).await?;
            Ok(())
        }
        .await;
        if let Err(error) = copy_result {
            let _ = upper_dir.unlink(&self.name).await;
            return Err(error);
        }

        let mut slot = self.upper_file.lock();
        if let Some(existing) = slot.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *slot = Some(Arc::clone(&upper_file));
        Ok(upper_file)
    }
}

impl FileOps for OverlayFile {
    /// `ovl_file_operations` sets no `.poll`, so an overlaid regular file is
    /// not pollable — the overlay does not change what the inode is. Decided
    /// per inode, so a special file showing through stays pollable.
    fn can_poll(&self) -> bool {
        crate::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buffer: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.active().read(offset, buffer).await })
    }

    fn write<'a>(&'a self, offset: u64, buffer: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.ensure_copied_up().await?.write(offset, buffer).await })
    }

    fn stat(&self) -> Stat {
        self.active().stat()
    }

    fn ino(&self) -> u64 {
        self.active().ino()
    }

    // LINUX-GAP: `ovl_get_inode` keeps the lower inode's identity across the
    // copy-up of a file, through the origin the upper file records. NARF
    // records none, so a file looked up after its copy-up is another inode.
    fn inode_key(&self) -> InodeKey {
        lower_key(self.lower.inode_key(), self.lower.inode_attrs().dev)
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move { self.active().stat_async().await })
    }

    fn statx_async<'a>(&'a self, flags: u32, mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move { self.active().statx_async(flags, mask).await })
    }

    fn owners(&self) -> (u32, u32) {
        self.active().owners()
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
        Box::pin(async move { self.active().get_xattr(name).await })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.active().list_xattr().await })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { self.ensure_copied_up().await?.remove_xattr(name).await })
    }

    fn access<'a>(&'a self, mask: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { self.active().access(mask).await })
    }

    fn get_lock<'a>(&'a self, owner: u64, lock: FileLock) -> FsFuture<'a, FileLock> {
        Box::pin(async move { self.active().get_lock(owner, lock).await })
    }

    fn set_lock<'a>(&'a self, owner: u64, lock: FileLock, wait: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.ensure_copied_up()
                .await?
                .set_lock(owner, lock, wait)
                .await
        })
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
        self.active().ioctl(cmd, arg)
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().ioctl_user(cmd, arg, context).await })
    }

    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move { self.active().ioctl_async(cmd, arg, input, out_size).await })
    }

    fn mmap_is_ram(&self) -> bool {
        self.active().mmap_is_ram()
    }

    fn is_shmem(&self) -> bool {
        self.active().is_shmem()
    }

    fn supports_mmap_fault(&self) -> bool {
        self.active().supports_mmap_fault()
    }

    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        Box::pin(async move { self.active().mmap_fault_async(offset).await })
    }

    fn mmap_backing_identity(&self) -> usize {
        self.active().mmap_backing_identity()
    }

    /// Pin whichever layer is active at publication. A later copy-up (a
    /// write through this same overlay file) flips `active()` for the
    /// read/write path only; it must not retarget faults in a mapping that
    /// already exists, or one VMA would silently mix lower and upper
    /// pages. Linux `ovl_mmap` pins the real file the same way.
    fn mmap_pinned_file(&self, _own: Arc<dyn FileOps>) -> Arc<dyn FileOps> {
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
    fn mmap_vm_flags(&self, offset: u64) -> crate::MmapVmFlags {
        self.active().mmap_vm_flags(offset)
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

/// Overlay mount options with on-disk semantics (#4118),
/// threaded from the mount parser into lookup: `redirect_dir`
/// follows `trusted.overlay.redirect` (or `user.*` under
/// userxattr) into the lower layers, `metacopy` reads file data
/// from the lower named by the metacopy xattr, `index` recognises
/// origin xattrs, `volatile` relaxes sync durability.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayOpts {
    pub redirect_dir: bool,
    pub metacopy: bool,
    pub index: bool,
    pub volatile: bool,
    pub userxattr: bool,
}

impl OverlayOpts {
    /// Fold one parsed remainder option into the mount options.
    pub fn apply(&mut self, opt: OverlayRemainderOpt) {
        match opt {
            OverlayRemainderOpt::Metacopy(on) => self.metacopy = on,
            OverlayRemainderOpt::Index(on) => self.index = on,
            OverlayRemainderOpt::Volatile(on) => self.volatile = on,
            OverlayRemainderOpt::RedirectDir(mode) => {
                self.redirect_dir = matches!(mode, RedirectDirMode::On | RedirectDirMode::Follow)
            }
        }
    }
}

/// Overlay mount options whose semantics are the #4118
/// remainder, parsed with their Linux value domains
/// (Documentation/filesystems/overlayfs.rst): `metacopy`,
/// `index` and `volatile` are on/off; `redirect_dir` takes
/// on/off/follow/nofollow. Parsing is exact so an unsupported
/// value is refused at mount instead of silently ignored when
/// the semantics land.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OverlayRemainderOpt {
    Metacopy(bool),
    Index(bool),
    Volatile(bool),
    RedirectDir(RedirectDirMode),
}

/// `redirect_dir=` value domain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RedirectDirMode {
    On,
    Off,
    Follow,
    NoFollow,
}

fn on_off(value: &str) -> Option<bool> {
    match value {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// Parse one `key=value` overlay remainder option; `None` for
/// an unknown key or a value outside its domain.
pub fn parse_overlay_remainder_opt(field: &str) -> Option<OverlayRemainderOpt> {
    let (key, value) = field.split_once('=')?;
    Some(match key {
        "metacopy" => OverlayRemainderOpt::Metacopy(on_off(value)?),
        "index" => OverlayRemainderOpt::Index(on_off(value)?),
        "volatile" => OverlayRemainderOpt::Volatile(on_off(value)?),
        "redirect_dir" => OverlayRemainderOpt::RedirectDir(match value {
            "on" => RedirectDirMode::On,
            "off" => RedirectDirMode::Off,
            "follow" => RedirectDirMode::Follow,
            "nofollow" => RedirectDirMode::NoFollow,
            _ => return None,
        }),
        _ => return None,
    })
}

/// Whether enabling this option changes on-disk semantics a
/// later mount without it would misread. The semantics are
/// implemented in lookup (redirect following, metacopy data
/// source, index origin recognition), so mount accepts these
/// values and threads them through [`OverlayOpts`] instead of
/// refusing them (#4118).
pub fn overlay_opt_needs_semantics(opt: OverlayRemainderOpt) -> bool {
    match opt {
        OverlayRemainderOpt::Metacopy(on) => on,
        OverlayRemainderOpt::Index(on) => on,
        OverlayRemainderOpt::Volatile(_) => false,
        OverlayRemainderOpt::RedirectDir(mode) => mode != RedirectDirMode::Off,
    }
}

#[cfg(test)]
mod lanef_overlay_opt_tests {
    use super::*;

    #[test]
    fn overlay_remainder_option_domains() {
        assert_eq!(
            parse_overlay_remainder_opt("metacopy=on"),
            Some(OverlayRemainderOpt::Metacopy(true))
        );
        assert_eq!(
            parse_overlay_remainder_opt("redirect_dir=follow"),
            Some(OverlayRemainderOpt::RedirectDir(RedirectDirMode::Follow))
        );
        assert_eq!(parse_overlay_remainder_opt("index=yes"), None);
        assert_eq!(parse_overlay_remainder_opt("bogus=on"), None);
        assert!(overlay_opt_needs_semantics(OverlayRemainderOpt::Index(
            true
        )));
        assert!(!overlay_opt_needs_semantics(OverlayRemainderOpt::Volatile(
            true
        )));
        assert!(!overlay_opt_needs_semantics(
            OverlayRemainderOpt::RedirectDir(RedirectDirMode::Off)
        ));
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

/// overlayfs redirect-xattr value domain (#4118; Linux
/// `ovl_get_redirect` / `ovl_set_redirect`, fs/overlayfs/dir.c +
/// xattr.c): with `redirect_dir=on`, a cross-directory rename leaves
/// `trusted.overlay.redirect` (or `user.overlay.redirect` under
/// userxattr) on the upper dentry holding the lower path relative to
/// the overlay root. A layer created that way and mounted with
/// redirect following off leaks the old name; the value must be
/// validated before it is ever followed — absolute paths, `..`
/// escapes, and empty values are corruption, not redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayRedirectVerdict {
    /// Relative path inside the overlay root; follow it.
    Follow,
    /// Empty value: no redirect (xattr present but cleared).
    Absent,
    /// Absolute path: Linux stores relative; refuse.
    RefuseAbsolute,
    /// `..` component would escape the overlay root.
    RefuseEscape,
    /// NUL or newline in the value: not a path Linux wrote.
    RefuseMalformed,
    /// Longer than PATH_MAX.
    RefuseTooLong,
}

pub const OVERLAY_REDIRECT_MAX: usize = 4096;

pub fn overlay_redirect_verdict(value: &[u8]) -> OverlayRedirectVerdict {
    if value.is_empty() {
        return OverlayRedirectVerdict::Absent;
    }
    if value.len() > OVERLAY_REDIRECT_MAX {
        return OverlayRedirectVerdict::RefuseTooLong;
    }
    if value.iter().any(|&b| b == 0 || b == b'\n') {
        return OverlayRedirectVerdict::RefuseMalformed;
    }
    if value[0] == b'/' {
        return OverlayRedirectVerdict::RefuseAbsolute;
    }
    // Component-wise escape check: a literal ".." component anywhere
    // can climb out of the root once joined.
    for component in value.split(|&b| b == b'/') {
        if component == b".." {
            return OverlayRedirectVerdict::RefuseEscape;
        }
        if component.is_empty() {
            return OverlayRedirectVerdict::RefuseMalformed;
        }
    }
    OverlayRedirectVerdict::Follow
}

/// Which xattr name carries the redirect for this mount: trusted.*
/// normally, user.* under `userxattr` (rootless). Reading the wrong
/// namespace's xattr must not follow it — a user-writable
/// `user.overlay.redirect` on a trusted mount is an escape attempt.
pub const fn overlay_redirect_xattr_name(userxattr: bool) -> &'static str {
    if userxattr {
        "user.overlay.redirect"
    } else {
        "trusted.overlay.redirect"
    }
}

pub const fn overlay_opaque_xattr_name(userxattr: bool) -> &'static str {
    if userxattr {
        "user.overlay.opaque"
    } else {
        "trusted.overlay.opaque"
    }
}

pub const fn overlay_metacopy_xattr_name(userxattr: bool) -> &'static str {
    if userxattr {
        "user.overlay.metacopy"
    } else {
        "trusted.overlay.metacopy"
    }
}

/// Opaque-xattr value domain: Linux writes exactly "y"; anything else
/// is not opaque (and a longer value is malformed, not truthy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayOpaqueVerdict {
    Opaque,
    NotOpaque,
    Malformed,
}

pub fn overlay_opaque_verdict(value: &[u8]) -> OverlayOpaqueVerdict {
    match value {
        b"y" => OverlayOpaqueVerdict::Opaque,
        b"" | b"n" => OverlayOpaqueVerdict::NotOpaque,
        _ => OverlayOpaqueVerdict::Malformed,
    }
}

/// Whether a rename may use redirect_dir instead of EXDEV: only when
/// the mount enables it (`on`/`follow` for reading existing
/// redirects, `on` for creating new ones), the source is a directory
/// (Linux redirects directories; files copy-up), and upper/lower are
/// on filesystems that support the xattr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayRedirectDirMode {
    Off,
    On,
    Follow,
    NoFollow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayRenameVerdict {
    /// Same-directory rename: ordinary upper rename.
    SameDir,
    /// Cross-directory directory rename via redirect xattr.
    Redirect,
    /// Cross-directory rename refused `-EXDEV`.
    RefuseExdev,
}

pub fn overlay_rename_verdict(
    mode: OverlayRedirectDirMode,
    same_directory: bool,
    source_is_dir: bool,
    xattr_supported: bool,
) -> OverlayRenameVerdict {
    if same_directory {
        return OverlayRenameVerdict::SameDir;
    }
    if mode == OverlayRedirectDirMode::On && source_is_dir && xattr_supported {
        OverlayRenameVerdict::Redirect
    } else {
        OverlayRenameVerdict::RefuseExdev
    }
}

/// Whether an existing redirect xattr is followed at lookup:
/// `on` and `follow` follow, `off`/`nofollow` ignore (and the old
/// name leaks — the documented #4118 layer hazard).
pub const fn overlay_redirect_followed(mode: OverlayRedirectDirMode) -> bool {
    matches!(
        mode,
        OverlayRedirectDirMode::On | OverlayRedirectDirMode::Follow
    )
}

#[cfg(test)]
mod wave3_overlay_redirect_tests {
    use super::*;

    #[test]
    fn redirect_value_domain() {
        assert_eq!(
            overlay_redirect_verdict(b"lower/dir/name"),
            OverlayRedirectVerdict::Follow
        );
        assert_eq!(
            overlay_redirect_verdict(b""),
            OverlayRedirectVerdict::Absent
        );
        assert_eq!(
            overlay_redirect_verdict(b"/etc/passwd"),
            OverlayRedirectVerdict::RefuseAbsolute
        );
        assert_eq!(
            overlay_redirect_verdict(b"a/../../etc"),
            OverlayRedirectVerdict::RefuseEscape
        );
        assert_eq!(
            overlay_redirect_verdict(b"a//b"),
            OverlayRedirectVerdict::RefuseMalformed
        );
        assert_eq!(
            overlay_redirect_verdict(b"a\0b"),
            OverlayRedirectVerdict::RefuseMalformed
        );
    }

    #[test]
    fn xattr_namespaces() {
        assert_eq!(
            overlay_redirect_xattr_name(false),
            "trusted.overlay.redirect"
        );
        assert_eq!(overlay_redirect_xattr_name(true), "user.overlay.redirect");
        assert_eq!(overlay_opaque_xattr_name(true), "user.overlay.opaque");
        assert_eq!(
            overlay_metacopy_xattr_name(false),
            "trusted.overlay.metacopy"
        );
    }

    #[test]
    fn opaque_domain() {
        assert_eq!(overlay_opaque_verdict(b"y"), OverlayOpaqueVerdict::Opaque);
        assert_eq!(
            overlay_opaque_verdict(b"n"),
            OverlayOpaqueVerdict::NotOpaque
        );
        assert_eq!(
            overlay_opaque_verdict(b"yes"),
            OverlayOpaqueVerdict::Malformed
        );
    }

    #[test]
    fn rename_matrix() {
        assert_eq!(
            overlay_rename_verdict(OverlayRedirectDirMode::Off, true, true, true),
            OverlayRenameVerdict::SameDir
        );
        assert_eq!(
            overlay_rename_verdict(OverlayRedirectDirMode::On, false, true, true),
            OverlayRenameVerdict::Redirect
        );
        assert_eq!(
            overlay_rename_verdict(OverlayRedirectDirMode::Follow, false, true, true),
            OverlayRenameVerdict::RefuseExdev
        );
        assert_eq!(
            overlay_rename_verdict(OverlayRedirectDirMode::On, false, false, true),
            OverlayRenameVerdict::RefuseExdev
        );
        assert!(overlay_redirect_followed(OverlayRedirectDirMode::Follow));
        assert!(!overlay_redirect_followed(OverlayRedirectDirMode::NoFollow));
    }
}
