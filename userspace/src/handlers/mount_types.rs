// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Filesystems that require the calling task's namespace or descriptor table.
use super::*;
use narf_filesystem::{FileSystemType, FsError, FsInstance, MountRequest};
use narf_lib::sync::Once;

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
        narf_filesystem::register_fs_type(FileSystemType::new("overlay", build_overlay));
        narf_filesystem::register_fs_type(FileSystemType::new("overlayfs", build_overlay).alias());
        let mut fuse = FileSystemType::new("fuse", build_fuse);
        fuse.subtypes = true;
        narf_filesystem::register_fs_type(fuse);
        narf_filesystem::register_fs_type(FileSystemType::new("mqueue", |_| {
            Ok(crate::mqueue::mount_current_namespace())
        }));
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

/// The directory a layer option names, looked up as the mounter
/// (`ovl_mount_dir`), and its path.
fn overlay_layer(
    path: &str,
) -> Result<(alloc::string::String, Arc<dyn narf_filesystem::DirOps>), FsError> {
    let task = current_task_id();
    let (path, search) = resolve_from_pin_searchable(task, path, WalkStart::default())
        .map_err(|_| FsError::PermissionDenied)?;
    // Where the last component is a link, the way it leads is walked too.
    let followed = match resolve_vfs_symlink_path_searchable(&path, true, search) {
        Ok(followed) => followed,
        Err(errno) if errno == -EACCES => return Err(FsError::PermissionDenied),
        Err(_) => path.clone(),
    };
    if let Some(dir) = resolve_dir_absolute(&followed) {
        return Ok((followed, dir));
    }
    let dir = resolve_dir_absolute(&path).ok_or(FsError::NotFound)?;
    Ok((path, dir))
}

fn build_overlay(r: &MountRequest<'_>) -> Result<Arc<dyn FsInstance>, FsError> {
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

    let mut lowers: alloc::vec::Vec<alloc::sync::Arc<dyn narf_filesystem::DirOps>> =
        alloc::vec::Vec::new();
    let mut resolved_lower_paths = alloc::vec::Vec::new();
    for lp in &lowerdirs {
        let (path, dir) = overlay_layer(lp)?;
        resolved_lower_paths.push(path);
        lowers.push(dir);
    }
    let mounter = super::overlay_cred::current_mounter();
    let fs: alloc::sync::Arc<dyn narf_filesystem::FsInstance> = match (upperdir, workdir) {
        (Some(upper_path), Some(work_path)) => {
            let (upper_path, upper) = overlay_layer(upper_path)?;
            let (work_path, work) = overlay_layer(work_path)?;
            // Linux requires separate work/upper subtrees. NARF does not
            // yet expose a filesystem identity through DirOps, so the
            // stronger same-superblock check remains an audited gap.
            if upper_path == work_path
                || resolved_lower_paths
                    .iter()
                    .any(|lower| lower == &upper_path || lower == &work_path)
            {
                return Err(FsError::InvalidData);
            }
            // `ovl_get_upper`: "Upper layer read-only ...", and
            // `ovl_get_workdir` wants to write as well.
            if mnt_want_write(&upper_path).is_err() || mnt_want_write(&work_path).is_err() {
                return Err(FsError::ReadOnly);
            }
            // LINUX-GAP: `ovl_make_workdir` makes its directory in there, and
            // where the mounter may not, the overlay is mounted read-only.
            poll_blocking(narf_filesystem::overlay_access::may_modify_dir(
                mounter.clone(),
                &*work,
            ))
            .unwrap_or(Err(FsError::PermissionDenied))?;
            if !work.enumerate(0, 1).is_empty() {
                return Err(FsError::InvalidData);
            }
            alloc::sync::Arc::new(
                narf_filesystem::OverlayFs::new("overlay", upper, lowers)
                    .with_options(overlay_opts)
                    .mounted_by(mounter),
            )
        }
        (None, None) => alloc::sync::Arc::new(
            narf_filesystem::OverlayFs::new_read_only("overlay", lowers)
                .with_options(overlay_opts)
                .mounted_by(mounter),
        ),
        _ => unreachable!(),
    };
    Ok(fs)
}

fn build_fuse(r: &MountRequest<'_>) -> Result<Arc<dyn FsInstance>, FsError> {
    let fd_opt = r
        .options
        .split(',')
        .find_map(|kv| kv.trim().strip_prefix("fd="))
        .and_then(|v| v.trim().parse::<u32>().ok());
    let fd = match fd_opt {
        Some(fd) => fd,
        None => {
            return Err(FsError::InvalidData);
        }
    };
    let task = current_task_id();
    let ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone()));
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
    let fs = alloc::sync::Arc::new(narf_filesystem::fuse_conn::FuseFs::new(subtype, conn));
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
    // daemon; a spawned task is what makes that true. INIT is enqueued
    // ahead of any later request, so the daemon still negotiates before
    // it serves traffic, and a failed negotiation leaves the connection
    // uninitialized exactly as an aborted Linux connection would.
    let init_fs = alloc::sync::Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        let _ = init_fs.init().await;
    });
    let fs_dyn: alloc::sync::Arc<dyn narf_filesystem::FsInstance> = fs;
    Ok(fs_dyn)
}
