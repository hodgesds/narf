// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What execve does with the memory of the old program in `vm_committed_as`.
//!
//! Linux lets go of the old `mm` in `setup_new_exec` (`exec_mm_put_old`), before the
//! first segment of the new program is mapped, so `vm.overcommit_memory` is asked about
//! the new program alone. Here the old address space is there until the new one is
//! complete. It stops counting at the same point as in Linux, if nobody but the process
//! runs in it: a vfork parent, or another process with the same memory, keeps it
//! counted, as `mm_users` does.

use alloc::sync::Arc;

use narf_memory::AddressSpace;

/// The address space of a program that execve replaces, whose mappings do not count any
/// more. Without [`Self::finish`] the program was not replaced, and they do again.
#[derive(Debug)]
pub(crate) struct OldProgram(Option<Arc<AddressSpace>>);

impl OldProgram {
    /// The calling thread of process `pid` executes a program, and does not go back to
    /// the old one.
    pub(crate) fn give_up(pid: u64) -> Self {
        let space =
            crate::handlers::current_address_space().filter(|space| !runs_elsewhere(space, pid));
        if let Some(space) = &space {
            space.count_committed(false);
        }
        Self(space)
    }

    /// Process `pid` is about to leave the address space, and has no other thread. One
    /// of them may have made a process that shares the memory just before it ended.
    pub(crate) fn finish(mut self, pid: u64) {
        if let Some(space) = self.0.take() {
            if runs_elsewhere(&space, pid) {
                space.count_committed(true);
            }
        }
    }
}

impl Drop for OldProgram {
    fn drop(&mut self) {
        if let Some(space) = self.0.take() {
            space.count_committed(true);
        }
    }
}

/// Whether a task of another process than `pid` runs in `space`.
fn runs_elsewhere(space: &Arc<AddressSpace>, pid: u64) -> bool {
    if space.scheduler_user_tasks() == 0 {
        return false;
    }
    if space.scheduler_user_tasks() == 1
        && crate::handlers::current_address_space()
            .is_some_and(|current| current.identity() == space.identity())
    {
        // The caller alone.
        return false;
    }
    let mut elsewhere = false;
    crate::task::for_each_identity(|other, process| {
        elsewhere = process != pid
            && crate::handlers::address_space_of_task(other)
                .is_some_and(|theirs| theirs.identity() == space.identity());
        !elsewhere
    });
    elsewhere
}
