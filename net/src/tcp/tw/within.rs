// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_time_wait,
// tcp_timewait_state_process), net/ipv4/tcp_ipv4.c (tcp_twsk_unique, tcp_v4_rcv),
// net/ipv4/inet_hashtables.c (__inet_check_established) of v7.4.

//! What is left of a connection between two sockets of this host.
//!
//! Its end that sent the first FIN waits here like any other. No segment comes to it:
//! [`super::super::within_host`] says what became of the other end.

use core::net::SocketAddr;

use super::*;

/// The end of a connection within the host that sent the first FIN, as its socket had it.
#[derive(Clone, Copy, Debug)]
pub struct Left {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    /// It is an AF_INET6 socket's.
    pub inet6: bool,
    pub v6only: bool,
    /// `sk_bound_dev_if`.
    pub oif: u32,
    /// `sk_mark`.
    pub mark: u32,
    pub sharing: PortSharing,
}

/// One that waits.
#[derive(Clone, Copy, Debug)]
pub(in crate::tcp) struct Entry {
    key: Key,
    number: u64,
}

fn flow_of(net_ns_id: u64, local: SocketAddr, peer: SocketAddr) -> Flow {
    Flow::new(
        net_ns_id,
        (peer.ip(), peer.port()),
        (local.ip(), local.port()),
    )
}

/// `tcp_time_wait`: `left` waits in `state` for `wait_ns`, with `timestamps` if its
/// segments had them. `None` if the namespace may have no more. `port_bound` says that its
/// port came from a bind().
pub(in crate::tcp) fn enter(
    (net_ns_id, ctl): (u64, &Tunables),
    left: &Left,
    timestamps: bool,
    port_bound: bool,
    state: TcpState,
    wait_ns: u64,
) -> Option<Entry> {
    if !take_place(net_ns_id, ctl.max_tw_buckets.unsigned()) {
        mib::add(net_ns_id, Mib::TimeWaitOverflow, 1);
        return None;
    }
    let mut opts = OptionsState::new();
    opts.timestamps_active = timestamps;
    opts.store_ts_recent(tsval_now(), narf_time::now_cycles().max(1));
    let sock = TwSock {
        number: NEXT_NUMBER.fetch_add(1, Ordering::Relaxed),
        id: 0,
        state,
        snd_nxt: 0,
        rcv_nxt: 0,
        rcv_wnd: 0,
        opts,
        last_oow_ack_cycles: 0,
        entered_ms: now_ms(),
        ends: timer::jiffies() + timer::ns_to_jiffies(wait_ns),
        by: RouteBy {
            mark: left.mark,
            ..RouteBy::default()
        },
        tos: 0,
        flow_label: 0,
        txhash: 0,
        inet6: left.inet6,
        v6only: left.v6only,
    };
    let user = PortUser {
        addr: match left.local.ip() {
            IpAddr::V4(addr) => LocalAddr::V4(addr.octets()),
            IpAddr::V6(addr) => LocalAddr::V6(addr.octets()),
        },
        v6only: left.v6only,
        oif: left.oif,
        sharing: left.sharing,
        time_wait: true,
    };
    let entry = Entry {
        key: (flow_of(net_ns_id, left.local, left.peer), left.oif),
        number: sock.number,
    };
    schedule(entry.key, sock, port_bound, user, wait_ns);
    Some(entry)
}

/// `tcp_timewait_state_process`: the other end's FIN comes to one in FIN-WAIT-2, which is in
/// TIME-WAIT from now on. Whether it still waited.
pub(in crate::tcp) fn fin_came(entry: &Entry) -> bool {
    let shard = entry.key.0.shard();
    let mut socks = shard.socks.lock();
    let sock = socks.by_flow.get_mut(&entry.key);
    let Some(sock) = sock.filter(|sock| sock.number == entry.number) else {
        return false;
    };
    sock.state = TcpState::TimeWait;
    sock.entered_ms = now_ms();
    socks.wait_again(entry.key, shard);
    true
}

/// A reset has ended the connection.
pub(in crate::tcp) fn end(entry: &Entry) {
    kill(&entry.key, entry.number);
}

/// `__inet_check_established`: a connect within the host from `from` to `to`, whose port the
/// kernel has `picked` or which was bound to it, takes over what is left of a connection
/// with these ends. Whether it may.
pub(in crate::tcp) fn take(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    oif: u32,
    picked: bool,
) -> bool {
    take_over(&flow_of(net_ns_id, from, to), oif, picked).is_ok()
}

/// Whether what is left of a connection keeps such a connect off, whose port the kernel is
/// about to pick.
pub(in crate::tcp) fn keeps(net_ns_id: u64, from: SocketAddr, to: SocketAddr, oif: u32) -> bool {
    is_taken(&flow_of(net_ns_id, from, to), oif, true)
}

/// `TCP_TW_SYN`: a listener has taken the SYN from `from` to `to`, which arrived on the
/// device `dif`, so that the connection before it is over at that end too.
pub(in crate::tcp) fn reopened(net_ns_id: u64, from: SocketAddr, to: SocketAddr, dif: u32) {
    let flow = flow_of(net_ns_id, to, from);
    let before = {
        let mut socks = flow.shard().socks.lock();
        let key = socks.find(&flow, dif);
        key.and_then(|key| socks.remove(&key).map(|sock| (key, sock)))
    };
    if let Some((key, sock)) = before {
        over(&key, &sock);
    }
}
