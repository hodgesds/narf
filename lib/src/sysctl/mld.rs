// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.mld_*` (`ipv6_rotable`, net/ipv6/sysctl_net_ipv6.c of v6.17): one for the
//! machine, in the files of the initial network namespace.

use core::sync::atomic::{AtomicI32, Ordering};

/// `net.ipv6.mld_max_msf`: how many sources a socket can have in the filter of a group.
pub static MAX_MSF: AtomicI32 = AtomicI32::new(64);
/// `net.ipv6.mld_qrv`: how often a change of the groups is reported where no querier
/// says that (RFC 3810 §9.1), at least 1.
pub static QRV: AtomicI32 = AtomicI32::new(2);

/// [`MAX_MSF`] as it is compared: less than 0 is no limit.
pub fn max_msf() -> usize {
    usize::try_from(MAX_MSF.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
}
