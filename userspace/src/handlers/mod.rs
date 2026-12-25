// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Core syscall handler bodies.
//!
//! POSIX-shaped syscall implementations behind the `Syscall` enum.
//! Each handler runs in trap context after the arch trap stub has
//! saved user registers and the `TrapContext` bridge is constructed.
//!
//! - `Open` — resolves an absolute or per-mount path through the
//!   VFS registry, allocates a new fd in the calling task's
//!   `FdTable`, returns the fd.
//! - `Read` / `Write` — look up the fd in the per-task table,
//!   poll the resulting `FileOps::{read,write}` to completion via
//!   `poll_once` (Stage-4 in-memory FSes resolve on first poll),
//!   advance the per-fd offset, return bytes transferred. fd 1/2
//!   bypass the table and write directly to the kernel console.
//! - `Close` / `Dup` / `Dup2` / `Fcntl` — direct fd-table operations.
//! - `Mmap` / `Munmap` — manipulate the calling task's `AddressSpace`.
//! - `ExitTask` — rewrites the trap frame (via
//!   `redirect_to_kernel`) to a landing pad the kernel publishes
//!   through `set_exit_landing`.
//! - `Yield` / `Sleep` — no-op Ok.
//!
//! `install_core_syscalls(table)` drops every handler above into a
//! freshly-built `SyscallTable` so kernels that want the common
//! set don't each have to wire every slot.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

mod futex_queue;
mod message_buffer;
// Cold failure evidence follows Linux fs/namei.c and fs/namespace.c lookup
// ordering at b90c984d615e8ce2af96f5b1411a962d83fed2ad; no dispatch hook.
mod pressure_ns_diag;
use message_buffer::MessageBuffer;

use narf_lib::tracepoint::SignalResult;
use narf_memory::{AddressSpace, HugeRegion, Region, RegionPerms, VirtAddr};

use crate::cred::UidGid;
use crate::fork_signals::{ForkSignals, GroupSend};
use crate::posix_timer::SleepTarget;

use crate::{
    fd, RawFnHandler, SigDeliveryParams, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
    TrapContext,
};

#[allow(unused_imports)]
pub(crate) use crate::errno::to_ret as errno_ret;
#[allow(unused_imports)]
pub(crate) use crate::errno::*;

// Keep the implementation fragments in this module's scope: the syscall
// handlers deliberately share private state and helpers, and turning the
// fragments into child modules would widen that internal visibility.
include!("core.inc.rs");
include!("compat.inc.rs");
include!("sched_policy.inc.rs");

mod checked_path;
pub(crate) use checked_path::{
    is_walked, open_file_at, walk_empty_path, walk_literal_path, walk_path, walk_path_at,
    CheckedPath,
};

pub(crate) mod mount_types;
mod overlay_cred;
pub(crate) mod remote_vm;
pub use remote_vm::proc_mem_open;
pub(crate) use remote_vm::{process_vm_transfer, ptrace_access_vm, task_mm};

pub(crate) mod phc;

#[cfg(feature = "kernel-test")]
mod read_options_tests;

#[cfg(feature = "kernel-test")]
mod futex_clock_tests;

#[cfg(feature = "kernel-test")]
mod futex_completion_tests;

#[cfg(feature = "kernel-test")]
mod futex_priority_tests;

#[cfg(feature = "kernel-test")]
mod futex_wake_handoff_tests;

#[cfg(feature = "kernel-test")]
mod fs_errno_tests;

#[cfg(all(feature = "kernel-test", feature = "native-ring"))]
mod native_authority_tests;
