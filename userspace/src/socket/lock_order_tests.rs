// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/core/sock.c (lock_sock),
// net/ipv4/tcp.c (do_tcp_getsockopt, tcp_get_info, tcp_set_window_clamp),
// net/ipv4/ip_sockglue.c (do_ip_getsockopt)
// Linux kernel credits: see LICENSES.md.

//! A socket's `state` is taken before its `options`, on every path, and not at
//! all by what a packet asks a TCP socket.

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::xfrm::sock::XfrmSock;

use super::{
    inet6_dgram, SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_INET, AF_INET6,
    AF_NETLINK, AF_UNIX, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP, IPV6_MTU, IP_MTU,
    NETLINK_ROUTE, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_NETLINK, SOL_SOCKET,
    TCP_FASTOPEN_NO_COOKIE, TCP_INFO, TCP_WINDOW_CLAMP,
};
use crate::lock_order_test::{on_lock_wait, order_of, Order};

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

/// `getsockopt`, and how it takes `state` once it has taken `options`.
fn get(socket: &SocketFile, level: u32, name: u32, buf: &mut [u8]) -> (SocketOpResult, Order) {
    order_of(&socket.options, &socket.state, || {
        socket.handle_getsockopt(level, name, buf)
    })
}

/// No option of any socket family is read by taking `state` with `options`
/// held.
fn smoke_getsockopt_takes_state_before_options() -> TestResult {
    let sockets = [
        (AF_INET, SOCK_STREAM, IPPROTO_TCP),
        (AF_INET, SOCK_DGRAM, IPPROTO_UDP),
        (AF_INET, SOCK_RAW, IPPROTO_UDP),
        (AF_INET6, SOCK_STREAM, IPPROTO_TCP),
        (AF_INET6, SOCK_DGRAM, IPPROTO_UDP),
        (AF_INET6, SOCK_RAW, IPPROTO_UDP),
        (AF_UNIX, SOCK_STREAM, 0),
        (AF_NETLINK, SOCK_RAW, NETLINK_ROUTE),
    ];
    let levels = [
        SOL_SOCKET,
        IPPROTO_IP,
        IPPROTO_IPV6,
        IPPROTO_TCP,
        IPPROTO_UDP,
        SOL_NETLINK,
    ];
    let mut apart = 0;
    for (domain, kind, protocol) in sockets {
        let socket = SocketFile::with_protocol(domain, kind, protocol);
        for level in levels {
            for name in 0..100 {
                match get(&socket, level, name, &mut [0u8; 288]).1 {
                    Order::Never => {}
                    Order::Apart => apart += 1,
                    Order::Nested => {
                        return TestResult::Fail("a getsockopt took state with options held")
                    }
                }
            }
        }
    }
    if apart == 0 {
        return TestResult::Fail("no getsockopt took both locks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_getsockopt_takes_state_before_options
);

/// What the options that go by the state of the connection answer.
fn smoke_sockopts_that_go_by_the_state() -> TestResult {
    verdict((|| {
        let tcp = SocketFile::with_protocol(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        let mut info = [0xffu8; 288];
        let (result, order) = get(&tcp, IPPROTO_TCP, TCP_INFO, &mut info);
        if order != Order::Apart {
            return Err("TCP_INFO took state with options held");
        }
        // TCP_CLOSE, and every counter zero.
        if !matches!(result, SocketOpResult::OptValue { n: 288 })
            || info[0] != 7
            || info[1..].iter().any(|&byte| byte != 0)
        {
            return Err("TCP_INFO of a fresh socket is not that of a closed one");
        }
        for (domain, level, name, connected_mtu) in [
            (AF_INET, IPPROTO_IP, IP_MTU, 1500u32),
            (AF_INET6, IPPROTO_IPV6, IPV6_MTU, 1280),
        ] {
            let udp = SocketFile::with_protocol(domain, SOCK_DGRAM, IPPROTO_UDP);
            let mut mtu = [0u8; 4];
            let (result, order) = get(&udp, level, name, &mut mtu);
            if order != Order::Apart
                || !matches!(result, SocketOpResult::Err(SockError::NotConnected))
            {
                return Err("the path MTU of an unconnected socket is not ENOTCONN");
            }
            if !matches!(connect(&udp, loopback(domain, 9)), SocketOpResult::Ok(_)) {
                udp.unregister();
                return Err("connect to loopback failed");
            }
            let (result, order) = get(&udp, level, name, &mut mtu);
            udp.unregister();
            if order != Order::Apart
                || !matches!(result, SocketOpResult::OptValue { n: 4 })
                || u32::from_ne_bytes(mtu) != connected_mtu
            {
                return Err("the path MTU of a connected socket is wrong");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("userspace/socket", smoke_sockopts_that_go_by_the_state);

/// The options that only a closed or a listening socket takes are checked and
/// stored without taking `state` with `options` held.
fn smoke_setsockopt_takes_state_before_options() -> TestResult {
    verdict((|| {
        let tcp = SocketFile::with_protocol(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        tcp.options.lock().tcp_window_clamp = 4096;
        for (name, value) in [(TCP_WINDOW_CLAMP, 0u32), (TCP_FASTOPEN_NO_COOKIE, 1)] {
            let (result, order) = order_of(&tcp.options, &tcp.state, || {
                tcp.handle_setsockopt(IPPROTO_TCP, name, &value.to_ne_bytes())
            });
            if order != Order::Apart {
                return Err("a setsockopt took state with options held");
            }
            if !matches!(result, SocketOpResult::Ok(_)) {
                return Err("a closed socket refused the option");
            }
        }
        let options = tcp.options.lock();
        if options.tcp_window_clamp != 0 || !options.tcp_fastopen_no_cookie {
            return Err("the option was not stored");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "userspace/socket",
    smoke_setsockopt_takes_state_before_options
);

/// The loopback address of `domain`, with `port`.
fn loopback(domain: u16, port: u16) -> SockAddr {
    let mut body = port.to_be_bytes().to_vec();
    if domain == AF_INET {
        body.extend_from_slice(&[127, 0, 0, 1]);
        body.resize(14, 0);
    } else {
        // sin6_flowinfo, `::1`, sin6_scope_id.
        body.resize(2 + 4 + 15, 0);
        body.push(1);
        body.resize(26, 0);
    }
    SockAddr {
        family: domain,
        body,
    }
}

fn connect(socket: &Arc<SocketFile>, addr: SockAddr) -> SocketOpResult {
    socket.dispatch_op(SocketOp::Connect { addr })
}

/// The lookup of the socket that a UDP over IPv6 packet is for looks at each
/// socket's options and state one after the other: a delivery to the same
/// socket on another CPU has `state` and goes for `options`.
fn smoke_udp6_lookup_does_not_nest_options_and_state() -> TestResult {
    const PORT: u16 = 47_321;
    const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let socket = SocketFile::with_protocol(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    let bound = socket.dispatch_op(SocketOp::Bind {
        addr: loopback(AF_INET6, PORT),
    });
    if !matches!(bound, SocketOpResult::Ok(_)) {
        return TestResult::Fail("bind to loopback failed");
    }
    let ns = socket.net_ns_id();
    let (found, order) = order_of(&socket.options, &socket.state, || {
        inet6_dgram::sends(ns, LOOPBACK, PORT, LOOPBACK, 9, 0)
    });
    socket.unregister();
    if !found {
        return TestResult::Fail("the lookup missed the bound socket");
    }
    if order != Order::Apart {
        return TestResult::Fail("the lookup took state with options held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_udp6_lookup_does_not_nest_options_and_state
);

/// A packet asks the sockets with an IPsec policy for their bindings. A TCP
/// socket has none, and says so without its `state`: a listener that closes
/// sends with that lock held.
fn smoke_xfrm_binding_of_a_tcp_socket_takes_no_lock() -> TestResult {
    let tcp = SocketFile::with_protocol(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    let mut waited = false;
    let binding = narf_lib::sync::without_interrupts(|| {
        let mut state = Some(tcp.state.lock());
        on_lock_wait(
            || {
                waited = true;
                state = None;
            },
            || tcp.xfrm_binding(),
        )
    });
    if waited {
        return TestResult::Fail("the binding of a TCP socket waited for its state");
    }
    if binding.is_some() {
        return TestResult::Fail("a TCP socket has a binding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_xfrm_binding_of_a_tcp_socket_takes_no_lock
);
