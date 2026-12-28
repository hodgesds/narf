// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_mtu_probe) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! The search for the largest segment that gets through, in a transfer.

use super::*;
use narf_lib::sysctl::tcp::INITIAL;

fn search_in_a_transfer() -> Result<(), &'static str> {
    reset();
    INITIAL.mtu_probing.set(2);
    let c = open()?;
    let sizes = || {
        let of = |t: &tcp_core::Tcb| (tcp_core::path_mss(t), u32::from(t.opts.peer_mss));
        __with_tcb(c.client, of).ok_or("the connection is gone")
    };
    let (first, largest) = sizes()?;
    if first >= largest {
        return Err("a connection that searches does not begin with small segments");
    }
    transfer(c.client, c.server, &pattern(400_000, 77), BUDGET_BULK)?;
    let (found, _) = sizes()?;
    if largest - found >= INITIAL.probe_threshold.unsigned() {
        return Err("the largest size that gets through was not found");
    }
    Ok(())
}

/// `net.ipv4.tcp_mtu_probing` 2: a connection begins with segments of `tcp_base_mss` and
/// finds out what the path takes with its own data, none of which gets lost.
fn smoke_tcp_e2e_mtu_probing() -> TestResult {
    let result = search_in_a_transfer();
    narf_lib::sysctl::tcp::__reset_for_test();
    finish(result)
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_mtu_probing);
