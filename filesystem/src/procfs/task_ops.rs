// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the files of `/proc/<pid>/` and `/proc/<pid>/task/<tid>/` ask the
//! process layer about one task, and the access checks that Linux's
//! `fs/proc/base.c` makes before it answers.

use alloc::string::String;
use alloc::sync::Weak;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, MmUser};

use crate::FsError;

/// `MAX_RT_PRIO`.
const MAX_RT_PRIO: i32 = 100;

/// The priority half of a `task_struct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcPriority {
    /// `p->prio`: what it runs at, inherited from a PI waiter or its own. 120 +
    /// nice, 99 - the real-time priority, or -1 for a deadline task.
    pub prio: i32,
    pub nice: i32,
    pub rt_priority: u32,
    pub policy: u32,
}

impl Default for ProcPriority {
    fn default() -> Self {
        Self {
            prio: 120,
            nice: 0,
            rt_priority: 0,
            policy: 0,
        }
    }
}

impl ProcPriority {
    /// `task_prio`: field 18 of `stat`.
    pub(super) fn user_prio(&self) -> i32 {
        self.prio - MAX_RT_PRIO
    }
}

/// The process layer, as procfs needs it. `task` is an outer number: the pid of
/// a process, or the tid of any thread. "The caller" is the running task.
pub trait ProcTaskOps: Sync {
    /// `get_proc_task`: it is there, alive or a zombie.
    fn exists(&self, task: u64) -> bool;

    /// Group of a registered non-leader, by outer Linux TID. A leader
    /// or an unknown number has no separate thread binding.
    fn nonleader_tgid(&self, tid: u64) -> Option<u64>;

    /// Tells `task` from every other that has or had its number
    /// (`struct pid`); 0 if it is not there.
    fn instance(&self, task: u64) -> u64;

    /// `ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS)` by the caller.
    fn may_access(&self, task: u64) -> bool;

    /// `capable(CAP_SYS_ADMIN)` of the caller.
    fn sys_admin(&self) -> bool;

    /// The task's mm: `get_task_mm`, or with `check` `mm_access(task,
    /// PTRACE_MODE_READ_FSCREDS)`. [`FsError::NoSuchProcess`] for a task
    /// without one, [`FsError::PermissionDenied`] if the caller may not,
    /// [`FsError::Interrupted`] if it was killed while it waited for an exec.
    fn mm(&self, task: u64, check: bool) -> Result<MmUser, FsError>;

    /// The children `task` itself created and did not wait for yet, as the
    /// caller numbers them.
    fn children(&self, task: u64) -> Vec<u64>;

    /// `(loginuid, sessionid)`, the first as the caller's user namespace names
    /// it.
    fn audit(&self, task: u64) -> Result<(u32, u32), FsError>;

    /// "if (current != pid_task(proc_pid(inode), PIDTYPE_PID)) return -EPERM".
    fn may_set_loginuid(&self, task: u64) -> Result<(), FsError>;

    /// The rest of `proc_loginuid_write`, after the number was parsed.
    fn set_loginuid(&self, task: u64, uid: u32) -> Result<(), FsError>;

    /// `__set_oom_adj(value, legacy = true)`.
    fn set_oom_adj_legacy(&self, task: u64, value: i16) -> Result<(), FsError>;

    /// `proc_resctrl_show`.
    fn resctrl_groups(&self, task: u64) -> Result<String, FsError>;

    /// `proc_pid_arch_status`.
    fn arch_status(&self, task: u64) -> String;
}

static OPS: IrqSafeSpinLock<Option<&'static dyn ProcTaskOps>> = IrqSafeSpinLock::new(None);

/// Install the process layer, in place of the one this returns.
pub fn install_proc_task_ops(
    ops: Option<&'static dyn ProcTaskOps>,
) -> Option<&'static dyn ProcTaskOps> {
    core::mem::replace(&mut *OPS.lock(), ops)
}

/// [`FsError::NoSuchProcess`] before there are processes.
pub(super) fn ops() -> Result<&'static dyn ProcTaskOps, FsError> {
    (*OPS.lock()).ok_or(FsError::NoSuchProcess)
}

/// For tests of single nodes, which have no task behind them: every task is
/// there, its own caller, and without an mm. What was installed comes back with
/// the drop.
pub(crate) struct AllowAll(Option<&'static dyn ProcTaskOps>);

impl AllowAll {
    pub(crate) fn install() -> Self {
        Self(install_proc_task_ops(Some(&AllowAllOps)))
    }
}

impl Drop for AllowAll {
    fn drop(&mut self) {
        install_proc_task_ops(self.0.take());
    }
}

struct AllowAllOps;

impl ProcTaskOps for AllowAllOps {
    fn nonleader_tgid(&self, _tid: u64) -> Option<u64> {
        None
    }

    fn instance(&self, task: u64) -> u64 {
        task
    }

    fn exists(&self, _task: u64) -> bool {
        true
    }
    fn may_access(&self, _task: u64) -> bool {
        true
    }
    fn sys_admin(&self) -> bool {
        true
    }
    fn mm(&self, _task: u64, _check: bool) -> Result<MmUser, FsError> {
        Err(FsError::NoSuchProcess)
    }
    fn children(&self, _task: u64) -> Vec<u64> {
        alloc::vec![12, 34]
    }
    fn audit(&self, _task: u64) -> Result<(u32, u32), FsError> {
        Ok((u32::MAX, u32::MAX))
    }
    fn may_set_loginuid(&self, _task: u64) -> Result<(), FsError> {
        Ok(())
    }
    fn set_loginuid(&self, _task: u64, _uid: u32) -> Result<(), FsError> {
        Ok(())
    }
    fn set_oom_adj_legacy(&self, _task: u64, _value: i16) -> Result<(), FsError> {
        Ok(())
    }
    fn resctrl_groups(&self, _task: u64) -> Result<String, FsError> {
        Ok(String::from("res:\nmon:\n"))
    }
    fn arch_status(&self, _task: u64) -> String {
        String::new()
    }
}

/// `lock_trace`, for what was read of `task` already. Linux keeps an exec away
/// between the check and the read; here the check comes last. The credential of
/// a new program is in place before anything of it can be read, so what a caller
/// may not see of it is refused.
pub(super) fn may_trace(task: u64) -> Result<(), FsError> {
    if ops()?.may_access(task) {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

/// `proc_fd_access_allowed`, and `mm_access` on what is no mm.
pub(super) fn may_access(task: u64) -> Result<(), FsError> {
    if ops()?.may_access(task) {
        Ok(())
    } else {
        Err(FsError::PermissionDenied)
    }
}

/// What [`BoundMm::open`] found.
#[derive(Clone, Debug)]
enum Opened {
    /// Nothing: nobody opened this node, and it follows the task.
    No,
    /// A task without an mm, a kernel thread or a zombie.
    Without,
    On(Weak<AddressSpace>),
}

/// The mm that an open file describes: `proc_mem_open(inode, PTRACE_MODE_READ)`
/// at open(2). An exec gives the task another mm, perhaps one the opener may not
/// look at, and the file stays with the old one, which is empty then.
#[derive(Debug)]
pub(super) struct BoundMm(IrqSafeSpinLock<Opened>);

impl BoundMm {
    pub(super) const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Opened::No))
    }

    /// `__mem_open`, where a task without an mm is ESRCH.
    pub(super) fn open(&self, task: u64) -> Result<(), FsError> {
        let mm = ops()?.mm(task, true)?;
        *self.0.lock() = Opened::On(alloc::sync::Arc::downgrade(mm.arc()));
        Ok(())
    }

    /// `proc_maps_open`, where its file is there and empty.
    pub(super) fn open_maps(&self, task: u64) -> Result<(), FsError> {
        match self.open(task) {
            Err(FsError::NoSuchProcess) if ops()?.exists(task) => {
                *self.0.lock() = Opened::Without;
                Ok(())
            }
            result => result,
        }
    }

    /// `mmget_not_zero(file->private_data)`. `None` once the memory is gone.
    pub(super) fn get(&self, task: u64) -> Option<MmUser> {
        let opened = self.0.lock().clone();
        match opened {
            Opened::No => ops().ok()?.mm(task, false).ok(),
            Opened::Without => None,
            Opened::On(mm) => mm.upgrade()?.mmget_not_zero(),
        }
    }

    /// Whether `task` still runs in the mm this file was opened on. Asked after
    /// its state was read, the answer covers all of it.
    pub(super) fn still(&self, task: u64) -> bool {
        let opened = self.0.lock().clone();
        let bound = match opened {
            Opened::No => return true,
            Opened::Without => return false,
            Opened::On(mm) => mm,
        };
        ops().is_ok_and(|ops| {
            ops.mm(task, false)
                .is_ok_and(|mm| core::ptr::eq(bound.as_ptr(), alloc::sync::Arc::as_ptr(mm.arc())))
        })
    }
}
