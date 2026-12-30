// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/core/sock.c (lock_sock),
// net/ipv4/tcp.c (do_tcp_getsockopt, tcp_get_info, tcp_set_window_clamp),
// net/ipv4/ip_sockglue.c (do_ip_getsockopt), net/ipv4/af_inet.c
// (inet_dgram_connect), net/ipv6/ipv6_sockglue.c (do_ipv6_setsockopt),
// net/ipv6/af_inet6.c (__inet6_bind)
// Linux kernel credits: see LICENSES.md.

//! A socket's `state` is taken before its `options`, on every path, and not at
//! all by what a packet asks a TCP socket. What Linux does under one
//! `lock_sock` lets no other call on the socket in between.

use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::tcp::core::{
    __install_test_tcb, __with_tcb, __with_tcb_mut, established_in, lookup_tcb, remove_tcb,
    snapshot_in, Tcb,
};
use narf_net::tcp_stack::{getsockopt_int, release, TcpState};
use narf_net::xfrm::sock::{user_policy, SockBinding, XfrmSock, IP_XFRM_POLICY};

use super::inet6_dgram::{self, INET6_DGRAM_BOUND};
use super::sockopt::{SO_MAX_PACING_RATE, SO_OOBINLINE, SO_PRIORITY};
use super::{
    make_sockaddr_in, make_sockaddr_in6, SockAddr, SockError, SocketFile, SocketOp, SocketOpResult,
    SocketState, AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV6_MTU, IPV6_V6ONLY, IP_MTU, IP_TOS, NETLINK_ROUTE, SOCK_DGRAM, SOCK_RAW,
    SOCK_STREAM, SOL_NETLINK, SOL_SOCKET, SO_KEEPALIVE, SO_SNDBUF, TCP_DEFER_ACCEPT,
    TCP_FASTOPEN_NO_COOKIE, TCP_INFO, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_LINGER2, TCP_MAXSEG,
    TCP_NODELAY, TCP_NOTSENT_LOWAT, TCP_WINDOW_CLAMP,
};
use crate::lock_order_test::{on_lock_wait, order_of, when_waiting, Order};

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

fn set(socket: &SocketFile, level: u32, name: u32, value: u32) -> SocketOpResult {
    socket.handle_setsockopt(level, name, &value.to_ne_bytes())
}

/// Run `option` for 100 option numbers on six levels of eight kinds of socket.
/// It says how it takes `state` once it has taken `options`: never with
/// `options` held.
fn every_option(option: impl Fn(&SocketFile, u32, u32) -> Order) -> Result<(), &'static str> {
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
                match option(&socket, level, name) {
                    Order::Never => {}
                    Order::Apart => apart += 1,
                    Order::Nested => return Err("an option took state with options held"),
                }
            }
        }
    }
    if apart == 0 {
        return Err("no option took both locks");
    }
    Ok(())
}

/// No option of any socket family is read by taking `state` with `options`
/// held.
fn smoke_getsockopt_takes_state_before_options() -> TestResult {
    verdict(every_option(|socket, level, name| {
        get(socket, level, name, &mut [0u8; 288]).1
    }))
}
kernel_test_in!(
    "userspace/socket",
    smoke_getsockopt_takes_state_before_options
);

/// Nor is one set so, whatever comes of it.
fn smoke_no_setsockopt_nests_state_in_options() -> TestResult {
    verdict(every_option(|socket, level, name| {
        order_of(&socket.options, &socket.state, || {
            set(socket, level, name, 1)
        })
        .1
    }))
}
kernel_test_in!(
    "userspace/socket",
    smoke_no_setsockopt_nests_state_in_options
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
        // TCP_CLOSE, and nothing counted.
        if !matches!(result, SocketOpResult::OptValue { n: 288 })
            || info[0] != 7
            || info[120..148].iter().any(|&byte| byte != 0)
        {
            return Err("TCP_INFO of a fresh socket is not that of a closed one");
        }
        for (domain, level, name, connected_mtu) in [
            (AF_INET, IPPROTO_IP, IP_MTU, 65_535u32),
            (AF_INET6, IPPROTO_IPV6, IPV6_MTU, 65_536),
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

const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// The loopback address of `domain`, with `port`.
fn loopback(domain: u16, port: u16) -> SockAddr {
    if domain == AF_INET {
        make_sockaddr_in(u32::from_be_bytes([127, 0, 0, 1]), port)
    } else {
        make_sockaddr_in6(LOOPBACK6, port)
    }
}

fn bind(socket: &TcbArc<SocketFile>, addr: SockAddr) -> SocketOpResult {
    socket.dispatch_op(SocketOp::Bind { addr })
}

fn connect(socket: &TcbArc<SocketFile>, addr: SockAddr) -> SocketOpResult {
    socket.dispatch_op(SocketOp::Connect { addr })
}

/// The lookup of the socket that a UDP over IPv6 packet is for looks at each
/// socket's options and state one after the other: a delivery to the same
/// socket on another CPU has `state` and goes for `options`.
fn smoke_udp6_lookup_does_not_nest_options_and_state() -> TestResult {
    const PORT: u16 = 47_321;
    let socket = SocketFile::with_protocol(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    let bound = bind(&socket, loopback(AF_INET6, PORT));
    if !matches!(bound, SocketOpResult::Ok(_)) {
        return TestResult::Fail("bind to loopback failed");
    }
    let ns = socket.net_ns_id();
    let lookup = || inet6_dgram::sends(ns, LOOPBACK6, PORT, LOOPBACK6, 9, 0);
    let (found, after_options) = order_of(&socket.options, &socket.state, lookup);
    let (found_again, after_state) = order_of(&socket.state, &socket.options, lookup);
    socket.unregister();
    if !found || !found_again {
        return TestResult::Fail("the lookup missed the bound socket");
    }
    if after_options == Order::Nested {
        return TestResult::Fail("the lookup took state with options held");
    }
    if after_state != Order::Apart {
        return TestResult::Fail("the lookup did not take options after it let go of state");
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
    if binding.is_some() || tcp.xfrm_proto().is_some() {
        return TestResult::Fail("a TCP socket has a binding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_xfrm_binding_of_a_tcp_socket_takes_no_lock
);

/// IPV6_V6ONLY looks at the port and stores its value with the lock held that
/// every bind of the socket takes, so no bind comes in between.
fn smoke_v6only_is_checked_and_stored_under_one_lock() -> TestResult {
    verdict((|| {
        for (kind, protocol) in [(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)] {
            let socket = SocketFile::with_protocol(AF_INET6, kind, protocol);
            let set = || set(&socket, IPPROTO_IPV6, IPV6_V6ONLY, 1);
            let (result, order) = order_of(&socket.state, &socket.options, set);
            if !matches!(result, SocketOpResult::Ok(_)) || !socket.options.lock().ipv6_v6only {
                return Err("an unbound socket refused IPV6_V6ONLY");
            }
            if order != Order::Nested {
                return Err("IPV6_V6ONLY let go of state before it stored the value");
            }
            if kind == SOCK_DGRAM
                && order_of(&INET6_DGRAM_BOUND, &socket.options, set).1 != Order::Nested
            {
                return Err("IPV6_V6ONLY let go of the bound sockets before it stored the value");
            }
        }
        Ok(())
    })())
}
kernel_test_in!(
    "userspace/socket",
    smoke_v6only_is_checked_and_stored_under_one_lock
);

/// IPV6_V6ONLY is refused by every socket that has a port or a protocol
/// number, connected stream sockets and raw sockets among them.
fn smoke_v6only_is_refused_with_a_port() -> TestResult {
    let connected = SocketFile::with_protocol(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    *connected.state.lock() = SocketState::Inet6Wired {
        tcb_id: 0,
        peer_addr: LOOPBACK6,
        peer_port: 9,
    };
    let raw = SocketFile::with_protocol(AF_INET6, SOCK_RAW, IPPROTO_UDP);
    let refused = [&connected, &raw].into_iter().all(|socket| {
        matches!(
            set(socket, IPPROTO_IPV6, IPV6_V6ONLY, 1),
            SocketOpResult::Err(SockError::InvalidArg)
        )
    });
    *connected.state.lock() = SocketState::Fresh;
    if !refused {
        return TestResult::Fail("a socket with a port took IPV6_V6ONLY");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_v6only_is_refused_with_a_port);

/// A UDP over IPv6 bind goes by the IPV6_V6ONLY that the socket has when the
/// bound sockets are locked, and so does a connect to an IPv4 address. Another
/// CPU sets the option while they wait for that lock.
fn smoke_udp6_bind_goes_by_the_latest_v6only() -> TestResult {
    const PORT: u16 = 47_322;
    let only = |socket: &SocketFile| set(socket, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    let mapped = {
        let mut addr = [0u8; 16];
        addr[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        make_sockaddr_in6(addr, 9)
    };
    let [bound, connected] =
        [(); 2].map(|()| SocketFile::with_protocol(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
    let v4 = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    let (bind6, set_for_bind) = when_waiting(
        &INET6_DGRAM_BOUND,
        || only(&bound),
        || bind(&bound, make_sockaddr_in6([0; 16], PORT)),
    );
    let bind4 = bind(&v4, make_sockaddr_in(0, PORT));
    let (connect6, set_for_connect) = when_waiting(
        &INET6_DGRAM_BOUND,
        || only(&connected),
        || connect(&connected, mapped),
    );
    for socket in [&bound, &connected, &v4] {
        socket.unregister();
    }

    if ![set_for_bind, set_for_connect]
        .iter()
        .all(|set| matches!(set, Some(SocketOpResult::Ok(_))))
        || !matches!(bind6, SocketOpResult::Ok(_))
    {
        return TestResult::Fail("the bind or the option was refused");
    }
    if !matches!(bind4, SocketOpResult::Ok(_)) {
        return TestResult::Fail("an IPv6-only bind kept IPv4 off its port");
    }
    if !matches!(connect6, SocketOpResult::Err(SockError::NetUnreach)) {
        return TestResult::Fail("an IPv6-only socket connected to an IPv4 address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_udp6_bind_goes_by_the_latest_v6only
);

/// Of two binds of one UDP over IPv6 socket at the same time, one is refused
/// and leaves nothing behind.
fn smoke_udp6_socket_is_bound_once() -> TestResult {
    const PORTS: [u16; 2] = [47_323, 47_324];
    let socket = SocketFile::with_protocol(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    let [late, early] = PORTS.map(|port| loopback(AF_INET6, port));
    let (late, early) = when_waiting(
        &INET6_DGRAM_BOUND,
        || bind(&socket, early),
        || bind(&socket, late),
    );
    let ns = socket.net_ns_id();
    let bound = PORTS.map(|port| {
        INET6_DGRAM_BOUND
            .lock()
            .as_ref()
            .is_some_and(|map| map.contains_key(&(ns, port)))
    });
    socket.unregister();
    if !matches!(early, Some(SocketOpResult::Ok(_))) {
        return TestResult::Fail("the first bind was refused");
    }
    if !matches!(late, SocketOpResult::Err(SockError::InvalidArg)) || bound != [false, true] {
        return TestResult::Fail("a socket was bound twice");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket", smoke_udp6_socket_is_bound_once);

/// A socket that a disconnect left without a port can be bound again
/// (`inet->inet_num` is 0), and keeps what it has received.
fn smoke_udp6_socket_is_bound_again_after_a_disconnect() -> TestResult {
    const PORT: u16 = 47_325;
    let socket = SocketFile::with_protocol(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    let unspec = SockAddr {
        family: super::AF_UNSPEC,
        body: alloc::vec::Vec::new(),
    };
    let steps = [
        connect(&socket, loopback(AF_INET6, 9)),
        connect(&socket, unspec),
        bind(&socket, loopback(AF_INET6, PORT)),
    ];
    let twice = bind(&socket, loopback(AF_INET6, PORT + 1));
    let port = match &*socket.state.lock() {
        SocketState::Inet6Dgram { local_port, .. } => *local_port,
        _ => 0,
    };
    socket.unregister();
    if !steps.iter().all(|r| matches!(r, SocketOpResult::Ok(_))) || port != PORT {
        return TestResult::Fail("a disconnected socket could not be bound");
    }
    if !matches!(twice, SocketOpResult::Err(SockError::InvalidArg)) {
        return TestResult::Fail("a bound socket was bound again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_udp6_socket_is_bound_again_after_a_disconnect
);

const LOCAL: [u8; 4] = [10, 211, 7, 1];
const REMOTE: [u8; 4] = [10, 211, 7, 2];

/// A TCP socket and a TCB for it, which it does not know of yet.
struct Connection {
    socket: TcbArc<SocketFile>,
    tcb: u32,
}

impl Connection {
    fn new(port: u16) -> Self {
        Self {
            socket: SocketFile::with_protocol(AF_INET, SOCK_STREAM, IPPROTO_TCP),
            tcb: __install_test_tcb(LOCAL, port, REMOTE, 9, TcpState::SynSent),
        }
    }

    fn begin(&self) -> SocketOpResult {
        let wired = SocketState::InetWired {
            tcb_id: self.tcb,
            peer_addr: u32::from_be_bytes(REMOTE),
            peer_port: 9,
        };
        self.socket.inet_connect_begun(self.tcb, wired)
    }

    fn tcb_has(&self, seen: fn(&Tcb) -> bool) -> bool {
        __with_tcb(self.tcb, seen).unwrap_or(false)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // So the socket does not close the TCB, which would send.
        *self.socket.state.lock() = SocketState::Fresh;
        crate::handlers::clear_tcb_owner(self.tcb);
        remove_tcb(self.tcb);
        release(self.tcb);
    }
}

/// An option that is set while a connect begins reaches the connection,
/// whichever of the two comes first.
fn smoke_option_set_during_a_connect_reaches_the_connection() -> TestResult {
    type Case = (u32, u32, u32, fn(&Tcb) -> bool);
    let cases: [Case; 10] = [
        (IPPROTO_TCP, TCP_NODELAY, 1, |t| !t.nagle_enabled),
        (IPPROTO_TCP, TCP_KEEPIDLE, 77, |t| {
            t.keepalive_idle_ns == 77_000_000_000
        }),
        (IPPROTO_TCP, TCP_LINGER2, 500, |t| t.linger2_secs == 120),
        (IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4096, |t| {
            t.notsent_lowat == 4096
        }),
        (IPPROTO_IP, IP_TOS, 0x10, |t| {
            t.priority == narf_net::txq::rt_tos2priority(0x10)
        }),
        (SOL_SOCKET, SO_KEEPALIVE, 1, |t| t.keepalive_enabled),
        (SOL_SOCKET, SO_PRIORITY, 5, |t| t.priority == 5),
        (SOL_SOCKET, SO_SNDBUF, 20_000, |t| {
            t.send_buf.limit == 40_000
        }),
        (SOL_SOCKET, SO_MAX_PACING_RATE, 125_000, |t| {
            t.max_pacing_rate == 125_000
        }),
        (SOL_SOCKET, SO_OOBINLINE, 1, |t| t.urgent.inline()),
    ];
    verdict((|| {
        for (level, name, value, seen) in cases {
            // The connect waits for `state`: the option comes first.
            let c = Connection::new(31_126);
            if c.tcb_has(seen) {
                return Err("a new TCB has the option already");
            }
            let set = |c: &Connection| set(&c.socket, level, name, value);
            let (begun, option) = when_waiting(&c.socket.state, || set(&c), || c.begin());
            if !matches!(begun, SocketOpResult::Err(SockError::InProgress))
                || !matches!(option, Some(SocketOpResult::Ok(_)))
            {
                return Err("the connect or the option was refused");
            }
            if !c.tcb_has(seen) {
                return Err("an option set before the connection was published is lost");
            }

            // The option waits for `options`: the connect comes first.
            let c = Connection::new(31_127);
            let begin = || {
                let free = c.socket.state.try_lock().is_some();
                free.then(|| c.begin())
            };
            let (option, begun) = when_waiting(&c.socket.options, begin, || set(&c));
            if !matches!(
                begun,
                Some(Some(SocketOpResult::Err(SockError::InProgress)))
            ) || !matches!(option, SocketOpResult::Ok(_))
            {
                return Err("the option kept the connect out, or one was refused");
            }
            if !c.tcb_has(seen) {
                return Err("an option stored after the connect began is lost");
            }
        }
        Ok(())
    })())
}
kernel_test_in!(
    "userspace/socket",
    smoke_option_set_during_a_connect_reaches_the_connection
);

/// A connection gets the value that the socket stored, not the one that the
/// call named, and none from a call that was refused. A listener's TCB gets
/// its options too.
fn smoke_tcb_gets_the_stored_option() -> TestResult {
    verdict((|| {
        let c = Connection::new(31_126);
        if !matches!(c.begin(), SocketOpResult::Err(SockError::InProgress)) {
            return Err("the connect did not begin");
        }
        let keepcnt = __with_tcb(c.tcb, |t| t.keepalive_cnt);
        if !matches!(
            set(&c.socket, IPPROTO_TCP, TCP_KEEPCNT, 200),
            SocketOpResult::Err(SockError::InvalidArg)
        ) || __with_tcb(c.tcb, |t| t.keepalive_cnt) != keepcnt
        {
            return Err("the connection took a value that the socket refused");
        }
        // 0 is the default.
        for value in [1000, 0] {
            if !matches!(
                set(&c.socket, IPPROTO_TCP, TCP_MAXSEG, value),
                SocketOpResult::Ok(_)
            ) {
                return Err("TCP_MAXSEG was refused");
            }
            let stored = c.socket.options.lock().tcp_maxseg;
            if __with_tcb(c.tcb, |t| u32::from(t.opts.user_mss)) != Some(stored) {
                return Err("the connection does not have the segment size of the socket");
            }
        }

        let listener = Connection::new(31_127);
        *listener.socket.state.lock() = SocketState::InetListener {
            addr: 0,
            port: 31_127,
            backlog: 1,
            pending: Default::default(),
            listen_id: Some(listener.tcb),
            listening: true,
        };
        let _ = set(&listener.socket, IPPROTO_TCP, TCP_DEFER_ACCEPT, 3);
        let stored = listener.socket.options.lock().tcp_defer_accept;
        let of_tcb = getsockopt_int(listener.tcb, narf_net::tcp_stack::TCP_DEFER_ACCEPT);
        if stored == 0 || of_tcb != Ok(stored as i32) {
            return Err("an option set on a listener did not reach its TCB");
        }
        Ok(())
    })())
}
kernel_test_in!("userspace/socket", smoke_tcb_gets_the_stored_option);

/// A socket with an IPsec policy, at `LOCAL` and `OWNED_PORT`.
struct Owner {
    proto: Option<u8>,
    /// The socket whose packet asks, and whether its `state` was locked.
    sender: TcbArc<SocketFile>,
    asked: AtomicBool,
    locked: AtomicBool,
}

const OWNED_PORT: u16 = 31_128;
/// The namespace of the TCBs that `listen` and `__install_test_tcb` make.
const TCB_NS: u64 = 0;

impl XfrmSock for Owner {
    fn xfrm_proto(&self) -> Option<u8> {
        self.proto
    }

    fn xfrm_binding(&self) -> Option<SockBinding> {
        self.asked.store(true, Ordering::Release);
        let locked = self.sender.state.try_lock().is_none();
        self.locked.store(locked, Ordering::Release);
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&LOCAL);
        Some(SockBinding {
            net_ns_id: TCB_NS,
            family: AF_INET,
            proto: narf_net::xfrm::uapi::IPPROTO_TCP,
            addr,
            port: OWNED_PORT,
        })
    }
}

/// A listener that closes with a connection in its queue resets that one with
/// `state` locked. The reset looks for a socket policy, and asks no socket that
/// has no binding, which is what every TCP socket says of itself: not the
/// listener, and none that it could be the last to let go of.
fn smoke_closing_listener_asks_no_tcp_socket_for_a_policy() -> TestResult {
    use narf_net::xfrm::uapi::{
        Selector, UserpolicyInfo, IPPROTO_TCP, USERPOLICY_INFO_LEN, XFRM_POLICY_OUT,
    };

    let nic = narf_net::iface::register("lockrst%d", [2, 0, 0, 0, 0x4c, 1], |_, _| Ok(()));
    let listener = SocketFile::with_protocol(AF_INET, SOCK_STREAM, super::IPPROTO_TCP);
    let owners = [Some(IPPROTO_TCP), None].map(|proto| {
        TcbArc::new(Owner {
            proto,
            sender: listener.clone(),
            asked: AtomicBool::new(false),
            locked: AtomicBool::new(false),
        })
    });
    let result = (|| -> Result<(), &'static str> {
        let mut policy = [0u8; USERPOLICY_INFO_LEN];
        UserpolicyInfo {
            sel: Selector {
                family: AF_INET,
                ..Default::default()
            },
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        }
        .write(&mut policy);
        for owner in &owners {
            let sock: TcbArc<dyn XfrmSock> = owner.clone();
            let sock: TcbWeak<dyn XfrmSock> = TcbArc::downgrade(&sock);
            user_policy(&sock, TCB_NS, AF_INET, IP_XFRM_POLICY, Some(&policy))
                .map_err(|_| "setup: the policy was refused")?;
        }

        let listen_id = narf_net::tcp_stack::listen([0; 4], OWNED_PORT, 1)
            .map_err(|()| "setup: kernel-stack listen failed")?;
        let child = __install_test_tcb(LOCAL, OWNED_PORT, REMOTE, 9, TcpState::Established);
        let _ = __with_tcb_mut(child, |t| {
            t.parent_listener = Some(listen_id);
            t.egress = None;
            t.oif = narf_net::iface::ifindex_of(&nic).unwrap_or(0);
        });
        let _ = __with_tcb_mut(listen_id, |t| t.accept_queue.push_back(child));
        *listener.state.lock() = SocketState::InetListener {
            addr: 0,
            port: OWNED_PORT,
            backlog: 1,
            pending: Default::default(),
            listen_id: Some(listen_id),
            listening: true,
        };
        listener.unregister();
        if __with_tcb(child, |_| ()).is_some() {
            return Err("the queued connection outlived its listener");
        }
        let [tcp, unbound] = &owners;
        if !tcp.asked.load(Ordering::Acquire) || !tcp.locked.load(Ordering::Acquire) {
            return Err("the reset did not look for a policy with the listener locked");
        }
        if unbound.asked.load(Ordering::Acquire) {
            return Err("the reset asked a socket that has no binding");
        }
        Ok(())
    })();
    for owner in &owners {
        let sock: TcbArc<dyn XfrmSock> = owner.clone();
        let _ = user_policy(
            &TcbArc::downgrade(&sock),
            TCB_NS,
            AF_INET,
            IP_XFRM_POLICY,
            None,
        );
    }
    narf_net::iface::unregister(&nic);
    verdict(result)
}
kernel_test_in!(
    "userspace/socket",
    smoke_closing_listener_asks_no_tcp_socket_for_a_policy
);

/// `accept` looks up a connection with its listener locked. So whoever lists the
/// connections locks none of them with the table held: `/proc/net/tcp` and the
/// counters would wait for that listener, and `accept` for the table. The test
/// harness fails a test in which the checker of lock orders finds that.
fn smoke_listing_connections_locks_none_under_the_table() -> TestResult {
    let connection = __install_test_tcb(LOCAL, 7_341, REMOTE, 9, TcpState::Established);
    verdict((|| {
        let tcb = lookup_tcb(connection).ok_or("the connection is not in the table")?;
        let locked = tcb.lock();
        let found = lookup_tcb(connection).is_some();
        drop(locked);
        drop(tcb);
        let listed = snapshot_in(TCB_NS).iter().any(|row| row.id == connection);
        let counted = established_in(TCB_NS) != 0;
        remove_tcb(connection);
        if !found || !listed || !counted {
            return Err("the connection is missing from a listing");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "userspace/socket",
    smoke_listing_connections_locks_none_under_the_table
);
