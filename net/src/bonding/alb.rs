// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Load accounting for `balance-tlb` and `balance-alb`
//! (`drivers/net/bonding/bond_alb.c`).
//!
//! Each frame goes to the usable slave that sent the fewest bytes. Linux
//! assigns flows (`tlb_choose_channel`) and moves them every ten seconds, and
//! balances received traffic with the ARP replies the bond sends (`rlb`);
//! neither is here yet.

use super::BondState;
use crate::iface::DevUid;

/// The usable slave with the fewest bytes sent.
pub(super) fn least_loaded(s: &BondState) -> Option<DevUid> {
    s.slaves
        .iter()
        .filter(|sl| s.usable.contains(&sl.uid))
        .min_by_key(|sl| sl.tx_bytes)
        .map(|sl| sl.uid)
}

/// Count a frame of `len` bytes for the slave `uid`.
pub(super) fn account(s: &mut BondState, uid: DevUid, len: usize) {
    if let Some(sl) = s.slave_mut(uid) {
        sl.tx_bytes = sl.tx_bytes.saturating_add(len as u64);
    }
}
