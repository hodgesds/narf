// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SOL_SOCKET` socket options — split out of the parent `sockopt` module with no
//! behaviour change. Dispatch, shared helpers, and option-name constants stay
//! in `sockopt.rs`; this file holds just the SO_* set/get methods.

use super::*;

impl SocketFile {
    pub(super) fn sol_socket_set(&self, name: u32, value: &[u8]) -> Option<SocketOpResult> {
        let val = ip6_val(value);
        let on = val != 0;
        // sk_setsockopt's lockless switch.
        let r = match name {
            // `sock_set_timestamping`.
            SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW => {
                return Some(self.set_so_timestamping(name, value));
            }
            SO_PRIORITY => {
                if (0..=6).contains(&val) || net_raw_or_admin() {
                    self.options.lock().ext.priority = val as u32;
                    self.update_tcb(|id, opts| {
                        let _ = narf_net::tcp::core::set_priority(id, opts.ext.priority);
                    });
                    OK
                } else {
                    EPERM_R
                }
            }
            SO_BUSY_POLL => {
                if val < 0 {
                    return Some(EINVAL_R);
                }
                self.options.lock().ext.busy_poll = val as u32;
                OK
            }
            SO_PREFER_BUSY_POLL => {
                if on && !capable(crate::handlers::CAP_NET_ADMIN) {
                    return Some(EPERM_R);
                }
                self.options.lock().ext.prefer_busy_poll = on;
                OK
            }
            SO_BUSY_POLL_BUDGET => {
                let mut o = self.options.lock();
                if val as i64 > i64::from(o.ext.busy_poll_budget)
                    && !capable(crate::handlers::CAP_NET_ADMIN)
                {
                    return Some(EPERM_R);
                }
                if !(0..=i32::from(u16::MAX)).contains(&val) {
                    return Some(EINVAL_R);
                }
                o.ext.busy_poll_budget = val as u32;
                OK
            }
            SO_MAX_PACING_RATE => {
                // `ulval = (val == ~0U) ? ~0UL : (unsigned int)val`, then the
                // full unsigned long when optlen covers one.
                let mut rate = if val == -1 {
                    u64::MAX
                } else {
                    u64::from(val as u32)
                };
                if value.len() >= 8 {
                    rate = u64::from_ne_bytes(value[..8].try_into().unwrap_or([0; 8]));
                }
                // `sk->sk_max_pacing_rate`: caps the TCP pacing rate
                // EDT stamps are spaced by under the `fq` qdisc.
                self.options.lock().ext.max_pacing_rate = rate;
                self.update_tcb(|id, opts| {
                    let _ = narf_net::tcp::core::set_max_pacing_rate(id, opts.ext.max_pacing_rate);
                });
                OK
            }
            SO_TXREHASH => {
                if !self.is_tcp() {
                    return Some(EOPNOTSUPP_R);
                }
                if !(-1..=1).contains(&val) {
                    return Some(EINVAL_R);
                }
                let mut v = val as u8;
                if v == SOCK_TXREHASH_DEFAULT {
                    v = self.tcp_sysctls().txrehash.get() as u8;
                }
                self.options.lock().ext.txrehash = v;
                self.give_label6();
                OK
            }
            SO_PEEK_OFF => return None,
            SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW => match sock_set_timeout(value) {
                Ok(t) => {
                    self.options.lock().ext.rcvtimeo = t;
                    OK
                }
                Err(e) => SocketOpResult::Err(e),
            },
            SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => match sock_set_timeout(value) {
                Ok(t) => {
                    self.options.lock().ext.sndtimeo = t;
                    OK
                }
                Err(e) => SocketOpResult::Err(e),
            },
            // The locked switch.
            SO_DEBUG => {
                if on && !capable(crate::handlers::CAP_NET_ADMIN) {
                    return Some(SocketOpResult::Err(SockError::Access));
                }
                self.options.lock().ext.debug = on;
                OK
            }
            SO_REUSEPORT => {
                if on && !matches!(self.domain, AF_INET | AF_INET6) {
                    return Some(EOPNOTSUPP_R);
                }
                self.options.lock().reuseport = on;
                self.update_bind();
                self.update_choice();
                OK
            }
            SO_DONTROUTE => {
                // SO_DONTROUTE (SOCK_LOCALROUTE): enforced on the
                // IPv4 UDP send path (gateway routes refused
                // ENETUNREACH, #4093); TCP connect / IPv6 remain
                // remainder.
                self.options.lock().ext.dontroute = on;
                OK
            }
            SO_SNDBUF | SO_SNDBUFFORCE => {
                let requested = if name == SO_SNDBUFFORCE {
                    if !capable(crate::handlers::CAP_NET_ADMIN) {
                        return Some(EPERM_R);
                    }
                    val.max(0) as u32
                } else {
                    (val as u32).min(WMEM_MAX.load(Ordering::Relaxed))
                };
                let v = requested.min((i32::MAX / 2) as u32);
                // `__sock_set_sndbuf`: the doubled size, and SOCK_SNDBUF_LOCK
                // in `sk_userlocks` (reported by SO_BUF_LOCK).
                let sndbuf = (v * 2).max(SOCK_MIN_SNDBUF);
                {
                    let mut o = self.options.lock();
                    o.sndbuf = sndbuf;
                    o.ext.buf_lock |= SOCK_SNDBUF_LOCK;
                }
                self.update_tcb(|id, opts| {
                    let _ = narf_net::tcp::core::set_buffer_limits(id, Some(opts.sndbuf), None);
                });
                // `sk->sk_write_space(sk)`: a raised limit wakes writers.
                self.unix_sndbuf_changed(sndbuf as usize);
                self.bt_buffers_changed();
                OK
            }
            SO_RCVBUF | SO_RCVBUFFORCE => {
                let requested = if name == SO_RCVBUFFORCE {
                    if !capable(crate::handlers::CAP_NET_ADMIN) {
                        return Some(EPERM_R);
                    }
                    val.max(0)
                } else {
                    (val as u32).min(RMEM_MAX.load(Ordering::Relaxed)) as i32
                };
                // `__sock_set_rcvbuf`.
                let v = requested.min(i32::MAX / 2) as u32;
                let rcvbuf = (v * 2).max(SOCK_MIN_RCVBUF);
                {
                    let mut o = self.options.lock();
                    o.rcvbuf = rcvbuf;
                    o.ext.buf_lock |= SOCK_RCVBUF_LOCK;
                }
                self.update_tcb(|id, opts| {
                    let _ = narf_net::tcp::core::set_buffer_limits(id, None, Some(opts.rcvbuf));
                });
                if self.kind == SOCK_STREAM {
                    self.window_within_host(false);
                }
                self.bt_buffers_changed();
                OK
            }
            SO_OOBINLINE => {
                // SO_OOBINLINE (SOCK_URGINLINE): urgent data is
                // delivered inline in the normal stream (#4124);
                // the wired-TCB URG pointer remains the remainder.
                self.options.lock().ext.oobinline = on;
                self.update_tcb(|id, opts| {
                    narf_net::tcp_stack::set_oobinline(id, opts.ext.oobinline);
                });
                OK
            }
            SO_NO_CHECK => {
                // `sk->sk_no_check_tx = valbool`: an IPv4 UDP datagram goes
                // out with a zero checksum (`udp_send_skb`), and a GSO send
                // is refused with EINVAL.
                self.options.lock().ext.no_check = on;
                OK
            }
            SO_BSDCOMPAT | SO_CNX_ADVICE => OK,
            SO_RCVLOWAT => {
                let mut v = if val < 0 { i32::MAX } else { val };
                if self.is_tcp() {
                    // `tcp_set_rcvlowat`: at most what a full buffer offers, that of
                    // SO_RCVBUF or the largest that tcp_rmem allows.
                    let o = self.options.lock();
                    let most = match o.ext.buf_lock & SOCK_RCVBUF_LOCK {
                        0 => self.tcp_sysctls().rmem[2].unsigned(),
                        _ => o.rcvbuf,
                    };
                    v = v.min((most / 2) as i32);
                }
                // `sk_setsockopt` SO_RCVLOWAT: stream readiness and
                // blocking reads wait for this many buffered bytes
                // (`tcp_poll` / `sock_rcvlowat`); datagram poll does not
                // consult it (Linux `datagram_poll`).
                self.options.lock().ext.rcvlowat = if v == 0 { 1 } else { v };
                self.update_tcb(|id, opts| {
                    let _ = narf_net::tcp::core::set_rcvlowat(id, opts.ext.rcvlowat);
                });
                OK
            }
            SO_DETACH_FILTER => {
                let mut o = self.options.lock();
                if o.ext.filter_locked {
                    return Some(EPERM_R);
                }
                // `sk_detach_filter`: either kind of `sk_filter` goes.
                let classic = o.classic_filter.take().is_some();
                let bpf = o.bpf_filter.take().is_some();
                if !classic && !bpf {
                    return Some(SocketOpResult::Err(SockError::NoEntry));
                }
                OK
            }
            SO_LOCK_FILTER => {
                let mut o = self.options.lock();
                if o.ext.filter_locked && !on {
                    return Some(EPERM_R);
                }
                o.ext.filter_locked = on;
                OK
            }
            SO_MARK => {
                if !net_raw_or_admin() {
                    return Some(EPERM_R);
                }
                // sk_mark: fwmark policy routing (route::fib_rules)
                // and nft `meta mark` matching consume it (#4093).
                self.options.lock().ext.mark = val as u32;
                self.update_tcb(|id, opts| {
                    let _ = narf_net::tcp::core::set_route_by(id, self.route_by(opts));
                });
                OK
            }
            SO_RCVMARK | SO_RCVPRIORITY | SO_RXQ_OVFL | SO_WIFI_STATUS | SO_NOFCS
            | SO_SELECT_ERR_QUEUE => {
                // LINUX-GAP: sk_setsockopt socket flags — stored and
                // reported; the matching ancillary data / behaviour is not
                // generated, but for SO_RXQ_OVFL of a UDP socket
                // (`recv_drops_cmsg`).
                let mut o = self.options.lock();
                match name {
                    SO_RCVMARK => o.ext.rcvmark = on,
                    SO_RCVPRIORITY => o.ext.rcvpriority = on,
                    SO_RXQ_OVFL => o.ext.rxq_ovfl = on,
                    SO_WIFI_STATUS => o.ext.wifi_status = on,
                    SO_NOFCS => o.ext.nofcs = on,
                    _ => o.ext.select_err_queue = on,
                }
                OK
            }
            SO_PASSCRED => {
                if !self.may_scm_recv() {
                    return Some(EOPNOTSUPP_R);
                }
                self.set_passcred(on);
                OK
            }
            SO_PASSSEC => {
                if !self.may_scm_recv() {
                    return Some(EOPNOTSUPP_R);
                }
                self.options.lock().ext.passsec = on;
                OK
            }
            SO_PASSPIDFD | SO_PASSRIGHTS => {
                if self.domain != AF_UNIX {
                    return Some(EOPNOTSUPP_R);
                }
                let mut o = self.options.lock();
                if name == SO_PASSPIDFD {
                    // LINUX-GAP: sk_setsockopt SO_PASSPIDFD — stored and
                    // reported; no SCM_PIDFD is attached on receive.
                    o.ext.passpidfd = on;
                } else {
                    // LINUX-GAP: sk_setsockopt SO_PASSRIGHTS — stored and
                    // reported; SCM_RIGHTS delivery is not refused when off.
                    o.ext.passrights = on;
                }
                OK
            }
            SO_INCOMING_CPU => {
                self.set_incoming_cpu(val);
                OK
            }
            SO_ATTACH_REUSEPORT_CBPF => self
                .attach_reuseport_cbpf(value)
                .map_or_else(SocketOpResult::Err, |()| OK),
            SO_ATTACH_REUSEPORT_EBPF => self
                .attach_reuseport_ebpf(value)
                .map_or_else(SocketOpResult::Err, |()| OK),
            SO_DETACH_REUSEPORT_BPF => self
                .detach_reuseport()
                .map_or_else(SocketOpResult::Err, |()| OK),
            SO_BINDTOIFINDEX => {
                // `sock_bindtoindex_locked`: re-binding a bound socket needs
                // CAP_NET_RAW; a negative index is EINVAL; the index itself
                // is never looked up.
                let mut o = self.options.lock();
                if o.bindtodevice_index != 0 && !capable(crate::handlers::CAP_NET_RAW) {
                    return Some(EPERM_R);
                }
                if val < 0 {
                    return Some(EINVAL_R);
                }
                o.bindtodevice_index = val as u32;
                drop(o);
                self.update_bound_device();
                OK
            }
            SO_BUF_LOCK => {
                if val & !SOCK_BUF_LOCK_MASK != 0 {
                    return Some(EINVAL_R);
                }
                self.options.lock().ext.buf_lock = val;
                OK
            }
            SO_RESERVE_MEM => {
                if val < 0 {
                    return Some(EINVAL_R);
                }
                // LINUX-GAP: sock_reserve_memory — the reservation is
                // recorded (rounded to pages) but NARF has no socket memory
                // accounting to pre-charge.
                let pages = (val as u32).div_ceil(4096);
                self.options.lock().ext.reserve_mem = (pages * 4096) as i32;
                OK
            }
            SO_TXTIME => {
                if value.len() != 8 {
                    return Some(EINVAL_R);
                }
                let clockid = i32::from_ne_bytes(value[0..4].try_into().unwrap_or([0; 4]));
                let flags = u32::from_ne_bytes(value[4..8].try_into().unwrap_or([0; 4]));
                if flags & !0x3 != 0 {
                    return Some(EINVAL_R);
                }
                if clockid != 1 && !capable(crate::handlers::CAP_NET_ADMIN) {
                    return Some(EPERM_R);
                }
                let valid_clock = matches!(clockid, 0 | 1 | 11)
                    || crate::handlers::phc::clock(clockid, false).is_ok();
                if !valid_clock {
                    return Some(EINVAL_R);
                }
                let mut o = self.options.lock();
                o.ext.txtime_enabled = true;
                o.ext.txtime_clockid = clockid;
                o.ext.txtime_flags = flags;
                OK
            }
            SO_INQ if self.domain == AF_UNIX => {
                // `unix_setsockopt`: exactly an int, stream only, 0 or 1.
                if value.len() != 4 || self.kind != SOCK_STREAM || !(0..=1).contains(&val) {
                    return Some(EINVAL_R);
                }
                // LINUX-GAP: unix_setsockopt SO_INQ — stored; recvmsg does
                // not attach SCM_INQ.
                self.options.lock().ext.unix_inq = on;
                OK
            }
            _ => return None,
        };
        Some(r)
    }

    pub(super) fn sol_socket_get(&self, name: u32, buf: &mut [u8]) -> Option<SocketOpResult> {
        let o = self.options.lock();
        let r = match name {
            SO_DEBUG => put_int(buf, o.ext.debug as i32),
            SO_DONTROUTE => put_int(buf, o.ext.dontroute as i32),
            SO_OOBINLINE => put_int(buf, o.ext.oobinline as i32),
            SO_NO_CHECK => put_int(buf, o.ext.no_check as i32),
            SO_PRIORITY => put_int(buf, o.ext.priority as i32),
            SO_BSDCOMPAT => put_int(buf, 0),
            SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW => put_bytes(buf, &sock_get_timeout(o.ext.rcvtimeo)),
            SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => put_bytes(buf, &sock_get_timeout(o.ext.sndtimeo)),
            SO_RCVLOWAT => put_int(buf, o.ext.rcvlowat),
            SO_SNDLOWAT => put_int(buf, 1),
            SO_PASSCRED => {
                if !self.may_scm_recv() {
                    return Some(EOPNOTSUPP_R);
                }
                put_int(buf, self.passcred.load(Ordering::Acquire) as i32)
            }
            SO_PASSPIDFD | SO_PASSRIGHTS => {
                if self.domain != AF_UNIX {
                    return Some(EOPNOTSUPP_R);
                }
                let v = if name == SO_PASSPIDFD {
                    o.ext.passpidfd
                } else {
                    o.ext.passrights
                };
                put_int(buf, v as i32)
            }
            SO_PASSSEC => {
                if !self.may_scm_recv() {
                    return Some(EOPNOTSUPP_R);
                }
                put_int(buf, o.ext.passsec as i32)
            }
            SO_MARK => put_int(buf, o.ext.mark as i32),
            SO_RCVMARK => put_int(buf, o.ext.rcvmark as i32),
            SO_RCVPRIORITY => put_int(buf, o.ext.rcvpriority as i32),
            SO_RXQ_OVFL => put_int(buf, o.ext.rxq_ovfl as i32),
            SO_WIFI_STATUS => put_int(buf, o.ext.wifi_status as i32),
            SO_NOFCS => put_int(buf, o.ext.nofcs as i32),
            SO_PEEK_OFF => {
                if !self.has_peek_off() {
                    return Some(EOPNOTSUPP_R);
                }
                // SO_PEEK_OFF is never set (see sol_socket_set), so it is
                // still the `sk_peek_off = -1` of `sock_init_data_uid`.
                put_int(buf, -1)
            }
            SO_LOCK_FILTER => put_int(buf, o.ext.filter_locked as i32),
            SO_BPF_EXTENSIONS => put_int(buf, SKF_AD_MAX),
            SO_SELECT_ERR_QUEUE => put_int(buf, o.ext.select_err_queue as i32),
            SO_BUSY_POLL => put_int(buf, o.ext.busy_poll as i32),
            SO_PREFER_BUSY_POLL => put_int(buf, o.ext.prefer_busy_poll as i32),
            SO_MAX_PACING_RATE => {
                if buf.len() >= 8 {
                    put_bytes(buf, &o.ext.max_pacing_rate.to_ne_bytes())
                } else {
                    put_int(
                        buf,
                        o.ext.max_pacing_rate.min(u64::from(u32::MAX)) as u32 as i32,
                    )
                }
            }
            SO_INCOMING_CPU => {
                // It takes other locks.
                drop(o);
                put_int(buf, self.incoming_cpu())
            }
            SO_INCOMING_NAPI_ID => put_int(buf, 0),
            SO_MEMINFO => {
                // LINUX-GAP: sk_get_meminfo — the counters that are not set
                // here read 0.
                let mut m = [0u8; SK_MEMINFO_VARS * 4];
                // SK_MEMINFO_OPTMEM.
                m[24..28].copy_from_slice(&(self.optmem_with(&o) as u32).to_ne_bytes());
                m[4..8].copy_from_slice(&o.rcvbuf.to_ne_bytes());
                m[12..16].copy_from_slice(&o.sndbuf.to_ne_bytes());
                // SK_MEMINFO_DROPS.
                m[32..36].copy_from_slice(&self.drops().to_ne_bytes());
                // SK_MEMINFO_WMEM_ALLOC, which takes other locks.
                drop(o);
                m[8..12].copy_from_slice(&(self.unix_outq_len() as u32).to_ne_bytes());
                put_bytes(buf, &m)
            }
            SO_COOKIE => {
                if buf.len() < 8 {
                    return Some(EINVAL_R);
                }
                drop(o);
                put_bytes(buf, &self.sock_cookie().to_ne_bytes())
            }
            SO_NETNS_COOKIE => {
                if buf.len() != 8 {
                    return Some(EINVAL_R);
                }
                put_bytes(buf, &(self.net_ns_id() + 1).to_ne_bytes())
            }
            SO_ZEROCOPY => put_int(buf, 0),
            SO_TXTIME => {
                let mut raw = [0u8; 8];
                raw[0..4].copy_from_slice(&o.ext.txtime_clockid.to_ne_bytes());
                raw[4..8].copy_from_slice(&o.ext.txtime_flags.to_ne_bytes());
                put_bytes(buf, &raw)
            }
            // `lv = sizeof(struct so_timestamping)`.
            SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW => {
                put_bytes(buf, &self.get_so_timestamping(name))
            }
            SO_BINDTOIFINDEX => put_int(buf, o.bindtodevice_index as i32),
            SO_BUF_LOCK => put_int(buf, o.ext.buf_lock),
            SO_RESERVE_MEM => put_int(buf, o.ext.reserve_mem),
            SO_TXREHASH => {
                if !self.is_tcp() {
                    return Some(EOPNOTSUPP_R);
                }
                put_int(buf, i32::from(o.ext.txrehash))
            }
            SO_PEERNAME => {
                drop(o);
                let Some(peer) = self.peer_addr() else {
                    return Some(SocketOpResult::Err(SockError::NotConnected));
                };
                let mut raw = Vec::with_capacity(2 + peer.body.len());
                raw.extend_from_slice(&peer.family.to_ne_bytes());
                raw.extend_from_slice(&peer.body);
                // `if (lv < len) return -EINVAL;`
                if raw.len() < buf.len() {
                    return Some(EINVAL_R);
                }
                put_bytes(buf, &raw)
            }
            _ => return None,
        };
        Some(r)
    }

    /// `sock_gen_cookie`: a stable, unique, non-zero id per socket.
    pub(crate) fn sock_cookie(&self) -> u64 {
        let mut o = self.options.lock();
        if o.ext.cookie == 0 {
            o.ext.cookie = NEXT_SOCK_COOKIE.fetch_add(1, Ordering::Relaxed);
        }
        o.ext.cookie
    }
}
