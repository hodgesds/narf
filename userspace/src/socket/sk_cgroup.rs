// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: kernel/cgroup/cgroup.c (cgroup_sk_alloc, cgroup_sk_clone),
// include/linux/cgroup.h (sock_cgroup_ptr).
// Linux kernel credits: see LICENSES.md.

//! The cgroup of a socket (`sk->sk_cgrp_data`): that of the task which made it, wherever
//! the task goes later. An accepted socket has that of its listener. A cgroup that was
//! removed is not gone before its last socket is.

use super::*;

/// The id of the cgroup that a socket is in which the current task makes, 0 where there are
/// no cgroups (`cgroup_sk_alloc`).
pub(super) fn of_new_socket() -> AtomicU64 {
    #[cfg(feature = "cgroup")]
    let id = {
        let (pid, tid) = maker();
        narf_filesystem::cgroupfs::task_cgroup_id(pid, tid)
    };
    #[cfg(not(feature = "cgroup"))]
    let id = 0;
    AtomicU64::new(id)
}

/// The cgroup of [`of_new_socket`], which the socket keeps from being gone.
#[cfg(feature = "cgroup")]
pub(super) fn kept_by_new_socket() -> SockCgroup {
    let (pid, tid) = maker();
    SockCgroup::of_task(pid, tid)
}

/// The process and the thread id of the current task, as the hierarchy knows them.
#[cfg(feature = "cgroup")]
fn maker() -> (Option<u64>, u64) {
    crate::perf_event::cgroup_member_ids(crate::handlers::current_task_id())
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
        #[cfg(feature = "cgroup")]
        {
            let cgroup = listener.cgroup.lock().clone();
            let before = { core::mem::replace(&mut *self.cgroup.lock(), cgroup) };
            drop(before);
        }
    }
}
