// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystems that require the calling task's namespace or descriptor table.
use super::*;
use narf_filesystem::{FileSystemType, FsError, FsInstance, MountOwner, MountRequest};
use narf_lib::sync::Once;
use narf_lib::tcb_arena::TcbArc;

/// Composition point for the Linux ABI's linked filesystem drivers. No
/// constructor runs here, so fsopen can query support without side effects.
pub(crate) fn register_mount_types() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        narf_drivers_fs_fat::register_fstypes();
        narf_drivers_fs_ext2::register_fstypes();
        narf_drivers_fs_btrfs::register_fstypes();
        narf_drivers_fs_squashfs::register_fstypes();
        narf_drivers_fs_exfat::register_fstypes();
        narf_drivers_fs_minix::register_fstypes();
        narf_drivers_fs_jffs2::register_fstypes();
        narf_drivers_fs_ubifs::register_fstypes();
        narf_drivers_fs_iso9660::register_fstypes();
        narf_drivers_fs_udf::register_fstypes();
        #[cfg(target_arch = "x86_64")]
        if narf_arch::x86_64::rdt::caps().l3_cat {
            narf_filesystem::register_fs_type(FileSystemType::new(
                "resctrl",
                crate::resctrl::mount,
            ));
        }
        narf_filesystem::register_fs_type(
            FileSystemType::new("overlay", build_overlay).owned_by(MountOwner::User),
        );
        narf_filesystem::register_fs_type(
            FileSystemType::new("overlayfs", build_overlay)
                .owned_by(MountOwner::User)
                .alias(),
        );
        let mut fuse = FileSystemType::new("fuse", build_fuse).owned_by(MountOwner::User);
        fuse.subtypes = true;
        narf_filesystem::register_fs_type(fuse);
        narf_filesystem::register_fs_type(FileSystemType::of_namespace(
            "mqueue",
            MountOwner::Ipc,
            |_, made_in| Ok(crate::mqueue::mount_namespace(made_in)),
        ));
    });
}

/// Split legacy overlayfs `lowerdir=` values. Linux treats an unescaped colon
/// as a layer separator and permits `\:` and `\\` in pathnames.
fn parse_overlay_lowerdirs(value: &str) -> Option<alloc::vec::Vec<alloc::string::String>> {
    let mut layers = alloc::vec::Vec::new();
    let mut layer = alloc::string::String::new();
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            layer.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            if layer.is_empty() {
                return None;
            }
            layers.push(core::mem::take(&mut layer));
        } else {
            layer.push(ch);
        }
    }
    if escaped || layer.is_empty() {
        return None;
    }
    layers.push(layer);
    Some(layers)
}

/// The directory a layer option names.
struct OverlayLayer {
    path: alloc::string::String,
    dir: TcbArc<dyn narf_filesystem::DirOps>,
    /// Keeps the mount's superblock active (`ofs->fs`, `ovl_upper_mnt`).
    mount: TcbArc<narf_filesystem::SuperActive>,
    /// `__mnt_is_readonly` of the mount that `dir` was found on.
    read_only: bool,
}

impl OverlayLayer {
    /// `clone_private_mount`: `InvalidData` where something is locked in place
    /// at or below `path`, as the layer does not show what is mounted there.
    fn new(
        path: alloc::string::String,
        dir: TcbArc<dyn narf_filesystem::DirOps>,
        mount: &narf_filesystem::MountLink,
    ) -> Result<Self, FsError> {
        if current_has_locked_children(mount.id, &path) {
            return Err(FsError::InvalidData);
        }
        let read_only = mount.flags & narf_filesystem::mnt_flags::READONLY != 0
            || narf_filesystem::sb_flags::of(&mount.fs) & narf_filesystem::sb_flags::RDONLY != 0;
        Ok(Self {
            path,
            dir,
            mount: TcbArc::clone(&mount.active),
            read_only,
        })
    }
}

/// The directory at `path`, no link followed, with its mount. Which mount that
/// is can change at any time, so its flags are looked up by its id.
fn overlay_layer_at(path: &str) -> Result<OverlayLayer, FsError> {
    let (dir, mount_id) =
        current_resolve_absolute_with_root_identity(path, |fs, root, rel, (mount_id, _)| {
            if rel.is_empty() && fs.root_file().is_some() {
                return None;
            }
            let dentry = poll_blocking(narf_filesystem::resolve_directory_dentry_async(root, rel))
                .and_then(Result::ok)?;
            Some((dentry.directory()?, mount_id))
        })
        .flatten()
        .ok_or(FsError::NotFound)?;
    let mount = match current_mount_namespace() {
        Some(ns) => ns.mount_by_id(mount_id),
        None => narf_filesystem::registry().mount_by_id(mount_id),
    }
    .ok_or(FsError::NotFound)?;
    OverlayLayer::new(path.into(), dir, &mount)
}

/// The directory a layer option names, looked up as the mounter
/// (`ovl_mount_dir`). With `checked` it is the one that the walk reached and
/// no other: what a path leads to can change between two walks.
fn overlay_layer(path: &str, checked: bool) -> Result<OverlayLayer, FsError> {
    let task = current_task_id();
    let walk_error = |errno: i64| match -errno {
        EACCES => FsError::PermissionDenied,
        ELOOP => FsError::SymlinkLoop,
        _ => FsError::NotFound,
    };
    let pinned = resolve_dir_from_pin_searchable(task, path).map_err(walk_error)?;
    if let Some(resolved) = pinned {
        if let Some(dir) = (resolved.target_dentry()).and_then(|dentry| dentry.directory()) {
            return OverlayLayer::new(resolved.host_path, dir, &resolved.mount);
        }
    }
    // By its path, for a task without a root to walk from.
    if checked && (root_pin(task).is_some() || initial_fs_path(task).is_some()) {
        return Err(FsError::NotFound);
    }
    let walked = walk_path(task, path, WalkStart::default())
        .and_then(CheckedPath::follow)
        .map_err(walk_error)?;
    overlay_layer_at(&walked)
}

fn build_overlay(r: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let opts = if r.options.is_empty() {
        r.source
    } else {
        r.options
    };
    let mut lowerdirs: Option<alloc::vec::Vec<alloc::string::String>> = None;
    let mut upperdir: Option<&str> = None;
    let mut workdir: Option<&str> = None;
    let mut valid_options = true;
    let mut request = narf_filesystem::overlayfs::OverlayRequest::default();
    for kv in opts.split(',') {
        let kv = kv.trim();
        if let Some(v) = kv.strip_prefix("lowerdir+=") {
            // Linux fsconfig append form (`ovl_fs_params` lowerdir+):
            // one additional lower layer per occurrence, appended
            // after the layers already named (lower priority than
            // every `lowerdir=` layer). The value is a single path:
            // colons are pathname bytes here, not separators, and
            // the `\:`/`\\` escapes of the legacy form still apply.
            if v.is_empty() {
                valid_options = false;
                break;
            }
            let mut layer = alloc::string::String::new();
            let mut escaped = false;
            for ch in v.chars() {
                if escaped {
                    layer.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else {
                    layer.push(ch);
                }
            }
            if escaped || layer.is_empty() {
                valid_options = false;
                break;
            }
            lowerdirs
                .get_or_insert_with(alloc::vec::Vec::new)
                .push(layer);
        } else if let Some(v) = kv.strip_prefix("lowerdir=") {
            // Colon-separated, highest-priority first (Linux order).
            // A `lowerdir=` after `lowerdir+=` appends would silently
            // reorder layer priority; Linux takes the parameters in
            // order, so refuse the mix rather than guess.
            if lowerdirs.is_some() {
                valid_options = false;
                break;
            }
            lowerdirs = parse_overlay_lowerdirs(v);
            if lowerdirs.is_none() {
                valid_options = false;
                break;
            }
        } else if let Some(v) = kv.strip_prefix("upperdir=") {
            if upperdir.is_some() || v.is_empty() {
                valid_options = false;
                break;
            }
            upperdir = Some(v);
        } else if let Some(v) = kv.strip_prefix("workdir=") {
            if workdir.is_some() || v.is_empty() {
                valid_options = false;
                break;
            }
            workdir = Some(v);
        } else if matches!(
            kv,
            // Linux overlay parameters (`fs/overlayfs/super.c`
            // `ovl_parameter_spec`) at the values that select exactly the
            // behaviour NARF implements: no index, no nfs_export file
            // handles, no xino bits, no uuid xattr. Runtimes pass these
            // explicitly (docker/podman assemble the full option string),
            // so refusing them refused the mount, not a feature.
            "index=off"
                // LINUX-GAP: accepted, but there is no inode index, so
                // hard-linked lower names are copied up separately.
                | "index=on"
                | "nfs_export=off"
                | "xino=off"
                | "uuid=off"
                // `volatile` (buildkit's overlay mount): Linux
                // promises no sync durability for the upper layer.
                // NARF's overlay performs no syncfs/fsync ordering
                // on the upper either, so accepting it claims no
                // guarantee it does not already withhold; the
                // on-disk layout is unchanged.
                | "volatile"
                | "volatile=on"
                | "volatile=off"
        ) {
            // Accepted: the value is the implemented behaviour.
        } else if request.parse(kv).is_some() {
            // redirect_dir, metacopy and userxattr: settled against each
            // other below, once all of them are known.
        } else if matches!(
            kv,
            // `default_permissions`: permission checks run against
            // the underlying files, which is what the VFS already
            // does. `xino=auto`/`uuid=auto` permit the off
            // behaviour Linux itself may choose.
            "default_permissions" | "xino=auto" | "uuid=auto"
        ) {
            // Accepted: the value is the implemented behaviour.
        } else if !kv.is_empty() {
            // Do not silently claim support for overlay features whose
            // persistence/security semantics NARF does not implement
            // (nfs_export=on, verity=on, ...), or a value outside an
            // option's domain.
            valid_options = false;
            break;
        }
    }
    let lowerdirs = match (valid_options, lowerdirs) {
        (true, Some(layers)) if !layers.is_empty() => layers,
        _ => {
            return Err(FsError::InvalidData);
        }
    };
    if upperdir.is_some() != workdir.is_some() {
        return Err(FsError::InvalidData);
    }
    let overlay_opts = request.resolve(upperdir.is_some(), capable(CAP_SYS_ADMIN))?;

    let mut lowers: alloc::vec::Vec<TcbArc<dyn narf_filesystem::DirOps>> = alloc::vec::Vec::new();
    let mut resolved_lower_paths = alloc::vec::Vec::new();
    let mut mounts = alloc::vec::Vec::new();
    let mounter = super::overlay_cred::current_mounter();
    let checked = mounter.is_some();
    for lp in &lowerdirs {
        let layer = overlay_layer(lp, checked)?;
        resolved_lower_paths.push(layer.path);
        lowers.push(layer.dir);
        mounts.push(layer.mount);
    }
    let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> = match (upperdir, workdir)
    {
        (Some(upper_path), Some(work_path)) => {
            let upper = overlay_layer(upper_path, checked)?;
            let work = overlay_layer(work_path, checked)?;
            // Linux requires separate work/upper subtrees. NARF does not
            // yet expose a filesystem identity through DirOps, so the
            // stronger same-superblock check remains an audited gap.
            if upper.path == work.path
                || resolved_lower_paths
                    .iter()
                    .any(|lower| lower == &upper.path || lower == &work.path)
            {
                return Err(FsError::InvalidData);
            }
            // `ovl_mount_dir_check`: "filesystem on %s is read-only".
            if upper.read_only || work.read_only {
                return Err(FsError::InvalidData);
            }
            // LINUX-GAP: `ovl_make_workdir` makes its directory in there, and
            // where the mounter may not, the overlay is mounted read-only.
            poll_blocking(narf_filesystem::overlay_access::may_modify_dir(
                mounter.clone(),
                &*work.dir,
            ))
            .unwrap_or(Err(FsError::PermissionDenied))?;
            if !work.dir.enumerate(0, 1).is_empty() {
                return Err(FsError::InvalidData);
            }
            mounts.push(upper.mount);
            mounts.push(work.mount);
            narf_lib::tcb_arena::TcbArc::new(
                narf_filesystem::OverlayFs::new("overlay", upper.dir, lowers)
                    .with_options(overlay_opts)
                    .mounted_by(mounter)
                    .on_mounts(mounts),
            )
        }
        (None, None) => narf_lib::tcb_arena::TcbArc::new(
            narf_filesystem::OverlayFs::new_read_only("overlay", lowers)
                .with_options(overlay_opts)
                .mounted_by(mounter)
                .on_mounts(mounts),
        ),
        _ => unreachable!(),
    };
    Ok(fs)
}

fn build_fuse(r: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let options = narf_filesystem::fuse_conn::FuseMountOptions::parse(r.options)?;
    let task = current_task_id();
    // `make_kuid`/`make_kgid`: `fuse_parse_param` refuses an id that the
    // mounter's user namespace does not map.
    let user_id = uid_from_user(task, options.user_id).ok_or(FsError::InvalidData)?;
    let group_id = gid_from_user(task, options.group_id).ok_or(FsError::InvalidData)?;
    let ops = fd::with_table(task, |t| t.get(options.fd).map(|e| e.ops.clone()));
    let conn = match ops {
        Some(Some(o)) => match narf_filesystem::fuse_conn::DevFuse::connection_of(&o) {
            Some(c) => c,
            None => {
                return Err(FsError::InvalidData);
            }
        },
        _ => {
            return Err(FsError::InvalidData);
        }
    };
    // The superblock's subtype: the `fuse.<subtype>` type name, or a
    // `subtype=` option on a plain `fuse` mount (`fuse_parse_param`).
    let subtype = r
        .fs_type
        .strip_prefix("fuse.")
        .or_else(|| {
            r.options
                .split(',')
                .find_map(|kv| kv.trim().strip_prefix("subtype="))
        })
        .filter(|subtype| !subtype.is_empty())
        .unwrap_or("fuse");
    let fs = narf_lib::tcb_arena::TcbArc::new(
        narf_filesystem::fuse_conn::FuseFs::new(subtype, conn).with_access(
            narf_filesystem::fuse_conn::FuseAccess {
                user_id,
                group_id,
                options,
                user_ns: ns_owner_for(task),
            },
        ),
    );
    // FUSE_INIT is driven in the BACKGROUND, and the mount is published
    // without waiting for it — this is what Linux does.
    // `fuse_fill_super` calls `fuse_send_init()`, which submits INIT via
    // `fuse_simple_background()` and returns; `process_init_reply()`
    // later sets `fc->initialized` from the reply callback
    // (`fs/fuse/inode.c`).
    //
    // Awaiting INIT inline here deadlocked every real mount. The only
    // process that can answer FUSE_INIT is the daemon, and a daemon
    // that issues mount(2) from the same thread it services /dev/fuse
    // on — which libfuse's `fuse_mount` does — is sitting inside THIS
    // syscall. Nobody reads the request, the bounded synchronous bridge
    // expires, and the mount fails: xdg-document-portal's
    // "fuse init failed: Can't mount path /run/narf-plasma/doc" on
    // every Fedora Plasma boot, after which it span on the descriptors
    // it had staged for the mount and burned a core through session
    // startup.
    //
    // `init()`'s own doc says it must be awaited CONCURRENTLY with the
    // daemon; a spawned task is what makes that true. INIT itself is queued
    // before the mount returns (`fuse_send_init`), ahead of any later
    // request, so the daemon still negotiates before
    // it serves traffic, and a failed negotiation leaves the connection
    // uninitialized exactly as an aborted Linux connection would.
    if let Ok(unique) = fs.send_init() {
        let init_fs = narf_lib::tcb_arena::TcbArc::clone(&fs);
        narf_scheduler::spawn(async move {
            let _ = init_fs.process_init_reply(unique).await;
        });
    }
    let fs_dyn: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> = fs;
    Ok(fs_dyn)
}
