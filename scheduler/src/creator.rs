// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! This crate's mint authority (#1538): the scheduler is the
//! task creator, so its creator is the root creator claimed
//! once by `authority::root_creator` and held kernel-side.
//! Crate-private: code outside this crate cannot obtain it,
//! and it is never installed into a task table.

pub(crate) fn creator() -> narf_capabilities::Cap<crate::Task, narf_capabilities::Create> {
    crate::authority::root_creator()
}
