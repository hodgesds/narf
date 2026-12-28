// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! This crate's mint authority (#1538): the scheduler is the
//! task creator, so its creator is the root creator.
//! Crate-private: code outside this crate cannot obtain it,
//! and it is never installed into a task table.

use narf_capabilities::{Cap, Create};
use narf_lib::sync::SharedRegistryLock;

/// Root creator provenance (#2543/#1538): the scheduler is
/// the task creator; it mints its `Cap<Task, Create>` once
/// at first use (task preparation, with `native-ring`) and
/// holds it kernel-side forever. It is never installed into
/// any task table.
pub(crate) fn creator() -> Cap<crate::Task, Create> {
    static CREATOR: SharedRegistryLock<Option<Cap<crate::Task, Create>>> =
        SharedRegistryLock::new(None);
    let mut slot = CREATOR.lock();
    if let Some(cap) = *slot {
        return cap;
    }
    // Primordial mint (#1538): the root creator is claimed
    // exactly once, here, by the task creator; there is no
    // ungated path left to mint it (or anything else) with.
    let cap = narf_capabilities::claim_root_creator::<crate::Task>()
        .expect("root creator claimed exactly once (#1538)");
    *slot = Some(cap);
    cap
}
