// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `IPV6_ADDR_PREFERENCES`: which of a device's addresses a socket gets.

use super::*;
use alloc::string::String;
use narf_net::ipv6::{addrs, route};

const NIC: &str = "abi-srcpref";
const IPV6_ADDR_PREFERENCES: u64 = 72;
const TMP: i32 = 0x1;
const PUBLIC: i32 = 0x2;

/// `fd00:0:0:7d::host`.
const fn ula(host: u8) -> [u8; 16] {
    [0xfd, 0, 0, 0, 0, 0, 0, 0x7d, 0, 0, 0, 0, 0, 0, 0, host]
}
const STABLE: [u8; 16] = ula(1);
const TEMPORARY: [u8; 16] = ula(2);

/// The source that a new socket with `prefs` gets by connect(2).
fn source(kind: u64, prefs: Option<i32>) -> Result<[u8; 16], &'static str> {
    let fd = sockopt_socket(so::AF_INET6, kind | SOCK_NONBLOCK)?;
    let result = (|| {
        if let Some(prefs) = prefs {
            if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_ADDR_PREFERENCES, prefs)? != 0 {
                return Err("setsockopt(IPV6_ADDR_PREFERENCES) failed");
            }
        }
        let peer = sockaddr_in6(ula(9), 34_131, 0);
        let _ = call(
            Syscall::SocketConnect.raw(),
            a2(fd, peer.as_ptr() as u64, peer.len() as u64),
        );
        let mut name = [0u8; 28];
        let mut len = 28u32.to_ne_bytes();
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, name.as_mut_ptr() as u64, len.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("getsockname failed");
        }
        let mut ip = [0; 16];
        ip.copy_from_slice(&name[8..24]);
        Ok(ip)
    })();
    sockopt_close(&[fd]);
    result
}

/// `ip6_datagram_dst_update`, `tcp_v6_connect`: the source is chosen by the preferences of
/// the socket, and by `use_tempaddr` where it has none.
fn smoke_abi_source_by_addr_preferences() -> TestResult {
    with_setup(|| {
        narf_net::iface::register(NIC, [0x02, 0, 0, 0, 0x7d, 1], |_, _| Ok(()));
        narf_net::iface::set_link_state(NIC, true);
        for addr in [STABLE, TEMPORARY] {
            addrs::add_in(
                0,
                addrs::Ipv6IfAddr {
                    iface: String::from(NIC),
                    addr,
                    prefix_len: 64,
                    state: addrs::AddrState::Preferred,
                    scope: addrs::scope_of(&addr),
                    preferred_deadline_ns: u64::MAX,
                    valid_deadline_ns: u64::MAX,
                    temporary: addr == TEMPORARY,
                },
            );
        }
        route::add_in(
            0,
            route::Route {
                prefix: ula(0),
                prefix_len: 64,
                gateway: None,
                iface: String::from(NIC),
                metric: 256,
                valid_deadline_ns: 0,
                protocol: route::RTPROT_KERNEL,
                pref: route::PREF_MEDIUM,
            },
        );
        let result = (|| {
            for kind in [SOCK_DGRAM, SOCK_STREAM] {
                if source(kind, None)? != STABLE || source(kind, Some(PUBLIC))? != STABLE {
                    return Err("a socket got a temporary address that it did not ask for");
                }
                if source(kind, Some(TMP))? != TEMPORARY {
                    return Err("a socket that prefers temporary addresses got the public one");
                }
            }
            Ok(())
        })();
        route::remove_in(0, &ula(0), 64, NIC);
        for addr in [STABLE, TEMPORARY] {
            addrs::remove_in(0, NIC, &addr);
        }
        narf_net::iface::unregister(NIC);
        result
    })
}
kernel_test_in!(
    "syscall_abi/addr-preferences",
    smoke_abi_source_by_addr_preferences
);
