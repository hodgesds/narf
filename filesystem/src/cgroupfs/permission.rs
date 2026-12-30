// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who may move a task from one cgroup to another.
//!
//! Linux `kernel/cgroup/cgroup.c`: `cgroup_procs_write_permission` asks for
//! write permission on the `cgroup.procs` of the common ancestor of the two
//! cgroups, and `nsdelegate` for both to be in the mover's cgroup namespace.
//! A write to `cgroup.procs` or `cgroup.threads` asks this of whoever opened
//! the file (`of->file->f_cred`, `ctx->ns`), whoever writes to it later;
//! `clone3(CLONE_INTO_CGROUP)` asks it of the caller.

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::{caller_pid, cgroup_namespace_of, root_flags, Cgroup, CgroupNamespace, CoreFile};
use crate::FsError;

/// A credential, as far as a cgroup file needs it. The crate above this one
/// has the credentials.
pub trait Credential: Send + Sync {
    /// `inode_permission(inode, MAY_WRITE)` for a file that belongs to `uid`
    /// and `gid` and has the permission bits `perms`.
    fn may_write(&self, uid: u32, gid: u32, perms: u16) -> bool;

    /// `current_fsuid()` and `current_fsgid()`.
    fn fsids(&self) -> (u32, u32);
}

/// `current_cred()`.
pub type CurrentCredHook = fn() -> TcbArc<dyn Credential>;

static CURRENT_CRED_HOOK: IrqSafeSpinLock<Option<CurrentCredHook>> = IrqSafeSpinLock::new(None);

/// Install [`CurrentCredHook`]. Until then only the kernel itself is there to
/// move tasks.
pub fn install_current_cred_hook(hook: CurrentCredHook) {
    *CURRENT_CRED_HOOK.lock() = Some(hook);
}

/// Test seam: put `hook` in place of the installed one and return that, so a
/// case can restore it.
#[doc(hidden)]
pub fn __test_swap_current_cred_hook(hook: Option<CurrentCredHook>) -> Option<CurrentCredHook> {
    core::mem::replace(&mut *CURRENT_CRED_HOOK.lock(), hook)
}

/// The credential and the cgroup namespace that a move is judged by. `None`
/// is the kernel's own, which nothing is refused to.
#[derive(Clone)]
pub(super) struct Mover {
    cred: Option<TcbArc<dyn Credential>>,
    ns: Option<Arc<CgroupNamespace>>,
}

impl Mover {
    /// The current task.
    pub(super) fn current() -> Self {
        let hook = *CURRENT_CRED_HOOK.lock();
        Mover {
            cred: hook.map(|current_cred| current_cred()),
            ns: caller_pid().map(cgroup_namespace_of),
        }
    }

    pub(super) fn ns(&self) -> Option<&Arc<CgroupNamespace>> {
        self.ns.as_ref()
    }

    /// Whom a file belongs to that the mover makes appear (`cgroup_add_file`).
    pub(super) fn fsids(&self) -> (u32, u32) {
        self.cred.as_ref().map_or((0, 0), |cred| cred.fsids())
    }

    /// `cgroup_may_write`: write permission on the `cgroup.procs` of `cg`.
    pub(super) fn may_write(&self, cg: &Cgroup) -> Result<(), FsError> {
        let Some(cred) = &self.cred else {
            return Ok(());
        };
        let ino = cg.attr_ino(CoreFile::Procs.file_name());
        let (uid, gid) = cg.attr_owners(ino);
        let perms = cg.file_modes.lock().get(&ino).copied();
        if cred.may_write(uid, gid, perms.unwrap_or(super::WRITABLE_ATTR_PERMS)) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// `cgroup_procs_write_permission`.
    pub(super) fn may_migrate(&self, src: &Arc<Cgroup>, dst: &Arc<Cgroup>) -> Result<(), FsError> {
        let common = common_ancestor(src, dst).ok_or(FsError::PermissionDenied)?;
        self.may_write(common)?;
        root_flags::check_migration(self.ns(), src, dst)
    }
}

/// The lowest cgroup that both `a` and `b` are at or below. There is one for
/// any two cgroups of the hierarchy.
fn common_ancestor<'a>(mut a: &'a Arc<Cgroup>, mut b: &'a Arc<Cgroup>) -> Option<&'a Arc<Cgroup>> {
    while !Arc::ptr_eq(a, b) {
        let (a_depth, b_depth) = (a.depth, b.depth);
        if a_depth >= b_depth {
            a = a.parent.as_ref()?;
        }
        if b_depth >= a_depth {
            b = b.parent.as_ref()?;
        }
    }
    Some(a)
}
