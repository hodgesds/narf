// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for `local_ports`: the per-namespace settings and the order
//! in which `bind()`, `connect()` and UDP are given ports. Each uses a
//! namespace id of its own and forgets it afterwards.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::EINVAL;

use crate::local_ports::{self as lp, LocalPorts};

const REFUSED: Result<(), i32> = Err(EINVAL as i32);

/// Run `body` in the namespace `id`, which starts and ends unconfigured.
fn in_namespace(id: u64, body: impl FnOnce(u64) -> Result<(), &'static str>) -> TestResult {
    lp::remove_namespace(id);
    let result = body(id);
    lp::remove_namespace(id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Every port `pick` gives while the earlier ones stay taken.
fn drain(mut pick: impl FnMut(&[u16]) -> Option<u16>) -> Vec<u16> {
    let mut given = Vec::new();
    while let Some(port) = pick(&given) {
        given.push(port);
    }
    given
}

/// `ipv4_local_port_range` / `ipv4_privileged_ports`: what is stored reads
/// back, bad values change nothing, and no other namespace notices.
fn smoke_local_port_sysctls_are_checked_and_per_namespace() -> TestResult {
    in_namespace(0x6c70_0001, |ns| {
        if lp::show_range(ns) != "32768\t60999\n" || lp::show_unprivileged_start(ns) != "1024\n" {
            return Err("a new namespace does not start with the defaults");
        }
        for bad in [
            "",
            "5000 4000",
            "1000 2000",
            "0 2000",
            "2000 65536",
            "2000 x",
        ] {
            if lp::store_range(ns, bad) != REFUSED {
                return Err("a bad range was not refused with EINVAL");
            }
        }
        if lp::range(ns) != lp::DEFAULT_RANGE {
            return Err("a refused range was stored");
        }
        if lp::store_range(ns, "2000 3000").is_err()
            || lp::store_range(ns, "2500").is_err()
            || lp::range(ns) != (2500, 3000)
        {
            return Err("one number does not set the lower bound alone");
        }
        if lp::store_unprivileged_start(ns, "2501") != REFUSED
            || lp::store_unprivileged_start(ns, "80").is_err()
            || lp::requires_bind_service(ns, 80)
            || !lp::requires_bind_service(ns, 79)
        {
            return Err("ip_unprivileged_port_start is not what was allowed");
        }
        if lp::store_range(ns, "80 3000").is_err() {
            return Err("the range may start where unprivileged ports do");
        }
        if lp::store_range(ns, "0x100 01000").is_err() || lp::range(ns) != (256, 512) {
            return Err("hexadecimal and octal numbers are not taken");
        }
        if !lp::requires_bind_service(ns + 1, 80) || lp::range(ns + 1) != lp::DEFAULT_RANGE {
            return Err("another namespace changed too");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/local_ports",
    smoke_local_port_sysctls_are_checked_and_per_namespace
);

/// `proc_do_large_bitmap`: lists and ranges merge, a write replaces the
/// list, an empty line clears it. No walk gives out a reserved port.
fn smoke_reserved_local_ports_are_never_given() -> TestResult {
    in_namespace(0x6c70_0002, |ns| {
        if lp::show_reserved(ns) != "\n" {
            return Err("a new namespace has reserved ports");
        }
        if lp::store_reserved(ns, "9,5-7,8,1,20-30,25").is_err()
            || lp::show_reserved(ns) != "1,5-9,20-30\n"
        {
            return Err("ports and ranges do not read back merged");
        }
        for bad in ["7-5", "65536", "1,,2", "a", "1-", "1 2"] {
            if lp::store_reserved(ns, bad) != REFUSED {
                return Err("a bad list was not refused with EINVAL");
            }
        }
        if lp::store_range(ns, "40000 40009").is_err()
            || lp::store_reserved(ns, "40000,40003-40005,65535").is_err()
        {
            return Err("cannot set the range and the reserved ports");
        }
        let free: [u16; 6] = [40001, 40002, 40006, 40007, 40008, 40009];
        let ports = LocalPorts::of(ns, 0);
        for mut given in [
            drain(|t| ports.bind_port(false, |p, _| t.contains(&p))),
            drain(|t| ports.bind_port(true, |p, _| t.contains(&p))),
            drain(|t| ports.connect_port(7, |p| t.contains(&p))),
            drain(|t| ports.udp_port(|p| t.contains(&p))),
        ] {
            given.sort_unstable();
            if given != free {
                return Err("a walk gave a reserved port or missed a free one");
            }
        }
        if lp::append_reserved(ns, "40002,40006-40009\n").is_err()
            || lp::show_reserved(ns) != "40000,40002-40009,65535\n"
        {
            return Err("a second write does not add to the list");
        }
        if lp::store_reserved(ns, "").is_err() || lp::show_reserved(ns) != "\n" {
            return Err("an empty line does not clear the list");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/local_ports",
    smoke_reserved_local_ports_are_never_given
);

/// `inet_csk_find_open_port` and `__inet_hash_connect` prefer ports of
/// opposite parity, and a socket with SO_REUSEADDR the lower half.
fn smoke_bind_and_connect_prefer_opposite_parity() -> TestResult {
    in_namespace(0x6c70_0003, |ns| {
        if lp::store_range(ns, "40000 40019").is_err() {
            return Err("cannot set the range");
        }
        let ports = LocalPorts::of(ns, 0);
        let bound = drain(|t| ports.bind_port(false, |p, _| t.contains(&p)));
        let connected = drain(|t| ports.connect_port(3, |p| t.contains(&p)));
        if bound.len() != 20 || connected.len() != 20 {
            return Err("a walk does not cover the range");
        }
        if bound[..10].iter().any(|p| p % 2 == 0) || bound[10..].iter().any(|p| p % 2 != 0) {
            return Err("bind() did not take the odd ports first");
        }
        if connected[..10].iter().any(|p| p % 2 != 0) || connected[10..].iter().any(|p| p % 2 == 0)
        {
            return Err("connect() did not take the even ports first");
        }
        let reuse = drain(|t| ports.bind_port(true, |p, _| t.contains(&p)));
        if reuse.len() != 20 || reuse[..10].iter().any(|p| *p >= 40010) {
            return Err("SO_REUSEADDR did not take the lower half first");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/local_ports",
    smoke_bind_and_connect_prefer_opposite_parity
);

/// `inet_sk_get_local_port_range`: IP_LOCAL_PORT_RANGE narrows the
/// namespace's range and never widens it, and `connect()` then takes both
/// parities in turn.
fn smoke_socket_port_range_narrows_the_namespace() -> TestResult {
    in_namespace(0x6c70_0004, |ns| {
        if lp::store_range(ns, "40000 40019").is_err() {
            return Err("cannot set the range");
        }
        let bounds = |low: u32, high: u32| {
            let ports = LocalPorts::of(ns, low | (high << 16));
            let given = drain(|t| ports.connect_port(1, |p| t.contains(&p)));
            (given.iter().min().copied(), given.iter().max().copied())
        };
        if bounds(40005, 40008) != (Some(40005), Some(40008)) {
            return Err("the socket's own range does not apply");
        }
        if bounds(0, 40003).1 != Some(40003) || bounds(40017, 0).0 != Some(40017) {
            return Err("one bound alone does not apply");
        }
        if bounds(39000, 50000) != (Some(40000), Some(40019)) {
            return Err("the socket's own range reaches past the namespace's");
        }
        let mut looked_at = Vec::new();
        let ports = LocalPorts::of(ns, 40000 | (40019 << 16));
        let none = ports.connect_port(1, |p| {
            looked_at.push(p);
            true
        });
        let steps = looked_at.windows(2).filter(|w| w[1] == w[0] + 1).count();
        if none.is_some() || looked_at.len() != 20 || steps < 18 {
            return Err("connect() skips ports of the socket's own range");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/local_ports",
    smoke_socket_port_range_narrows_the_namespace
);

/// `ip_autobind_reuse`: the ports are asked for again once none is left, and
/// only if the namespace says so.
fn smoke_autobind_reuse_asks_again() -> TestResult {
    in_namespace(0x6c70_0005, |ns| {
        if lp::store_range(ns, "40000 40003").is_err() || lp::show_autobind_reuse(ns) != "0\n" {
            return Err("cannot set the range, or ports are shared by default");
        }
        let only_when_shared = || LocalPorts::of(ns, 0).bind_port(true, |_, relax| !relax);
        if only_when_shared().is_some() {
            return Err("a port was shared by default");
        }
        if lp::store_autobind_reuse(ns, "2") != REFUSED
            || lp::store_autobind_reuse(ns, "1").is_err()
            || only_when_shared().is_none()
        {
            return Err("ip_autobind_reuse does not share a port");
        }
        Ok(())
    })
}
kernel_test_in!("net/local_ports", smoke_autobind_reuse_asks_again);
