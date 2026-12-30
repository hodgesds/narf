// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A worker for the address spaces that lose their last user in a pass of reclaim.
//!
//! Reclaim keeps an address space with [`narf_memory::LateUser`] while it unmaps a page
//! there. If the last task leaves meanwhile, the end of the address space falls to reclaim,
//! which must not do it: it may hold what that needs. A worker does (Linux `mmput_async`).

use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

/// Have the memory crate hand such address spaces to the worker. Call once at boot, before
/// kswapd runs.
pub fn install() {
    narf_memory::set_last_user_hook(|| {
        // SAFETY: the work is a static.
        unsafe { workqueue::queue_work(workqueue::system_unbound_wq(), &LAST_USERS) };
    });
}

/// Ends the address spaces whose last user was one that reclaimed.
static LAST_USERS: WorkStruct = WorkStruct::new(WorkFn::Sync(put_last_users));

fn put_last_users(_: WorkRef) {
    narf_memory::put_last_users();
}
