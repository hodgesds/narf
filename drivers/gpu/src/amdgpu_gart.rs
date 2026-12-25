// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a job's ring packets write in VMID 0 besides the driver's own fences.

/// What a frame writes in VMID 0 besides the driver's own fences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RingWrites {
    /// Invalidate VMID 0's translations first, then write this 64-bit value at
    /// this address.
    pub flush: Option<(u64, u64)>,
    /// `job->uf_addr` and `job->uf_sequence`.
    pub user_fence: Option<(u64, u64)>,
}
