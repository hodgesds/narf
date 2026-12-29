// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: kernel/cgroup/cgroup.c (cgroup_sk_alloc, cgroup_sk_clone),
// include/linux/cgroup.h (sock_cgroup_ptr).
// Linux kernel credits: see LICENSES.md.

//! The cgroup of a socket (`sk->sk_cgrp_data`): that of the task which made it, wherever
//! the task goes later. An accepted socket has that of its listener.

use super::*;

/// The id of the cgroup that a socket is in which the current task makes, 0 where there are
/// no cgroups (`cgroup_sk_alloc`).
pub(super) fn of_new_socket() -> AtomicU64 {
    #[cfg(feature = "cgroup")]
    let id = {
        use crate::handlers::{current_task_id, task_to_linux_tid_raw, task_to_pid_raw};
        let task = current_task_id();
        let pid = task_to_pid_raw(task);
        let tid = task_to_linux_tid_raw(task).or(pid).unwrap_or(task);
        narf_filesystem::cgroupfs::task_cgroup_id(pid, tid)
    };
    #[cfg(not(feature = "cgroup"))]
    let id = 0;
    AtomicU64::new(id)
}

impl SocketFile {
    /// `cgroup_id(sock_cgroup_ptr(&sk->sk_cgrp_data))`.
    pub(super) fn cgroup_id(&self) -> u64 {
        self.sk_cgroup.load(Ordering::Acquire)
    }

    /// `cgroup_sk_clone`: this socket is one that `listener` accepts.
    pub(super) fn inherit_cgroup(&self, listener: &Self) {
        self.sk_cgroup
            .store(listener.cgroup_id(), Ordering::Release);
    }
}
