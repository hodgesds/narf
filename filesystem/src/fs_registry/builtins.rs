// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Core filesystem constructors. Namespace-dependent backends register from
//! userspace; storage backends register from their driver crates.

use super::{FileSystemType, MadeIn, MountOwner, MountRequest};
use crate::{FsError, FsInstance};
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbVec;

type Built = Result<Arc<dyn FsInstance>, FsError>;

fn tmpfs(r: &MountRequest<'_>) -> Built {
    Ok(Arc::new(crate::TmpFs::from_options(
        r.options, r.uid, r.gid,
    )?))
}
fn ramfs(r: &MountRequest<'_>) -> Built {
    Ok(Arc::new(crate::RamFs::from_options(
        r.options, r.uid, r.gid,
    )?))
}
fn devpts(r: &MountRequest<'_>) -> Built {
    Ok(Arc::new(crate::devfs_pty::DevPtsFs::from_options(
        r.options,
        r.uid,
        r.gid,
        r.initial_namespace,
    )?))
}
fn efivarfs(r: &MountRequest<'_>) -> Built {
    Ok(Arc::new(crate::EfivarFs::from_options(
        r.options, r.uid, r.gid,
    )?))
}

/// `proc_get_tree`: it shows the PID namespace that the context was made in.
fn proc(_r: &MountRequest<'_>, made_in: &MadeIn) -> Built {
    let view = made_in.pid_ns();
    Ok(Arc::new(crate::procfs::view::ProcFsOf::new(view)))
}

fn cgroup(_r: &MountRequest<'_>, _made_in: &MadeIn) -> Built {
    #[cfg(feature = "cgroup")]
    {
        // cgroup2's options are the hierarchy's flags (`cgroup_get_tree` →
        // `apply_cgroup_root_flags`).
        if _r.fs_type == "cgroup2" {
            let flags = crate::cgroupfs::root_flags::parse(_r.options)?;
            crate::cgroupfs::root_flags::apply(flags);
        }
        Ok(Arc::new(_made_in.cgroup_ns().map_or_else(
            crate::CgroupFs::for_mounter,
            crate::CgroupFs::in_namespace,
        )))
    }
    #[cfg(not(feature = "cgroup"))]
    {
        Ok(Arc::new(crate::MemFs::new("cgroup2")))
    }
}

// The owners are those of Linux 7.0, where bpf (since 6.9) and binfmt_misc
// (since 6.7) have FS_USERNS_MOUNT too.
pub(super) fn types() -> TcbVec<FileSystemType> {
    let mut types = TcbVec::new();
    types.extend_from_slice(&[
        FileSystemType::new("tmpfs", tmpfs).owned_by(MountOwner::User),
        FileSystemType::new("shmfs", tmpfs)
            .owned_by(MountOwner::User)
            .alias(),
        FileSystemType::new("shm", tmpfs)
            .owned_by(MountOwner::User)
            .alias(),
        FileSystemType::new("ramfs", ramfs).owned_by(MountOwner::User),
        FileSystemType::of_namespace("proc", MountOwner::Pid, proc),
        FileSystemType::of_namespace("procfs", MountOwner::Pid, proc).alias(),
        FileSystemType::of_net("sysfs", crate::SysFs::for_mount),
        FileSystemType::new("devtmpfs", |_| Ok(Arc::new(crate::DevFs::new()))),
        FileSystemType::new("devfs", |_| Ok(Arc::new(crate::DevFs::new()))).alias(),
        FileSystemType::of_namespace("cgroup2", MountOwner::Cgroup, cgroup),
        FileSystemType::of_namespace("cgroup", MountOwner::Cgroup, cgroup),
        FileSystemType::new("bpf", |_| Ok(Arc::new(crate::bpffs::BpfFs::new())))
            .owned_by(MountOwner::User),
        FileSystemType::new("bpffs", |_| Ok(Arc::new(crate::bpffs::BpfFs::new())))
            .owned_by(MountOwner::User)
            .alias(),
        FileSystemType::new("devpts", devpts).owned_by(MountOwner::User),
        FileSystemType::new("debugfs", |_| Ok(Arc::new(crate::debugfs::DebugFs::new()))),
        FileSystemType::new("efivarfs", efivarfs),
    ]);
    // Existing compatibility placeholders remain explicitly registered. They
    // provide directories only, not the semantics of their Linux namesakes.
    types.push(FileSystemType::new("memfs", |_| Ok(Arc::new(crate::MemFs::new("memfs")))).alias());
    // securityfs is real (its files are registered by the subsystems that
    // own them); it keeps its place here so `/proc/filesystems` order holds.
    types.push(FileSystemType::new("securityfs", |_| {
        Ok(Arc::new(crate::securityfs::SecurityFs::new()))
    }));
    types.push(FileSystemType::new("tracefs", |_| {
        Ok(Arc::new(crate::tracefs::TraceFs::new()))
    }));
    types.push(FileSystemType::new("configfs", |_| {
        Ok(Arc::new(crate::MemFs::new("configfs")))
    }));
    types.push(FileSystemType::new("fusectl", |_| {
        Ok(Arc::new(crate::MemFs::new("fusectl")))
    }));
    // pstore is real too, and keeps its place.
    types.push(FileSystemType::new("pstore", crate::pstore::mount));
    types.push(FileSystemType::new("hugetlbfs", |_| {
        Ok(Arc::new(crate::MemFs::new("hugetlbfs")))
    }));
    types.push(
        FileSystemType::new("binfmt_misc", |_| {
            Ok(Arc::new(crate::MemFs::new("binfmt_misc")))
        })
        .owned_by(MountOwner::User),
    );
    types.push(FileSystemType::new("autofs", |_| {
        Ok(Arc::new(crate::MemFs::new("autofs")))
    }));
    types
}
