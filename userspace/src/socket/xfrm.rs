// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_user.c (xfrm_netlink_rcv,
// xfrm_nlmsg_multicast), net/xfrm/xfrm_state.c (xfrm_user_policy),
// net/ipv4/udp.c (UDP_ENCAP), net/xfrm/xfrm_proc.c
// (xfrm_statistics_seq_show)
// Linux kernel credits: see LICENSES.md.

//! The socket side of IPsec: `NETLINK_XFRM` sockets over
//! [`narf_net::xfrm::netlink`], and the identity the xfrm layer uses to
//! find a socket that set a socket policy or `UDP_ENCAP`.
use super::*;

use narf_net::xfrm::sock::{SockBinding, XfrmSock};

impl XfrmSock for SocketFile {
    fn xfrm_proto(&self) -> Option<u8> {
        let ping = matches!(self.protocol, IPPROTO_ICMP | IPPROTO_ICMPV6);
        (self.kind == SOCK_DGRAM && !ping).then_some(narf_net::xfrm::uapi::IPPROTO_UDP)
    }

    fn xfrm_binding(&self) -> Option<SockBinding> {
        // Only UDP sockets have one here. A TCP listener that closes
        // resets its connections with `state` held, and would wait for itself.
        self.xfrm_proto()?;
        let net_ns_id = self.net_ns_id();
        let state = self.state.lock();
        let (family, proto, addr, port) = match &*state {
            SocketState::InetDgram {
                local_addr,
                local_port,
                ..
            } => {
                let mut a = [0u8; 16];
                a[..4].copy_from_slice(&local_addr.to_be_bytes());
                (AF_INET, narf_net::xfrm::uapi::IPPROTO_UDP, a, *local_port)
            }
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                ..
            } => (
                AF_INET6,
                narf_net::xfrm::uapi::IPPROTO_UDP,
                *local_addr,
                *local_port,
            ),
            _ => return None,
        };
        Some(SockBinding {
            net_ns_id,
            family,
            proto,
            addr,
            port,
        })
    }
}

impl SocketFile {
    /// This socket as the xfrm layer holds it.
    pub(super) fn xfrm_weak(&self) -> Weak<dyn XfrmSock> {
        self.self_weak.clone()
    }

    /// This socket is bound to `port` now, or with 0 to none. Call with `state`
    /// locked, so that the xfrm layer hears of changes in their order.
    pub(super) fn xfrm_port_changed(&self, port: u16) {
        narf_net::xfrm::sock::port_changed(&self.xfrm_weak(), port);
    }

    /// The socket closes.
    pub(super) fn release_xfrm(&self) {
        narf_net::xfrm::sock::forget(&self.xfrm_weak());
    }

    /// `setsockopt(IP_XFRM_POLICY / IPV6_XFRM_POLICY / *_IPSEC_POLICY)`.
    pub(super) fn set_xfrm_policy(&self, optname: i32, data: Option<&[u8]>) -> Result<(), u32> {
        narf_net::xfrm::sock::user_policy(
            &self.xfrm_weak(),
            self.net_ns_id(),
            self.domain,
            optname,
            data,
        )
        .map_err(|e| e as u32)
    }

    /// `setsockopt(UDP_ENCAP)`.
    pub(super) fn set_udp_encap(&self, val: i32) -> Result<(), u32> {
        narf_net::xfrm::sock::set_udp_encap(&self.xfrm_weak(), self.net_ns_id(), val)
            .map_err(|e| e as u32)
    }

    /// `getsockopt(UDP_ENCAP)`.
    pub(super) fn udp_encap(&self) -> u16 {
        narf_net::xfrm::sock::udp_encap(&self.xfrm_weak())
    }

    /// `xfrm_nlmsg_multicast`: queue a kernel event on every
    /// `NETLINK_XFRM` socket in `group` that hears `net_ns_id`. Whether any took it.
    pub(super) fn broadcast_netlink_xfrm(net_ns_id: u64, group: u32, message: &[u8]) -> bool {
        let targets: Vec<Arc<Self>> = {
            let mut sockets = NETLINK_SOCKETS.lock();
            sockets.retain(|weak| weak.strong_count() != 0);
            sockets.iter().filter_map(Weak::upgrade).collect()
        };
        let mut delivered = false;
        for socket in targets {
            if socket.protocol != NETLINK_XFRM
                || !socket.netlink_memberships.lock().contains(&group)
            {
                continue;
            }
            if let Some(origin) = socket.hear_namespace(net_ns_id, group) {
                delivered |= socket.queue_netlink_multicast(origin, message);
            }
        }
        narf_net::readiness::notify(0);
        delivered
    }

    pub(super) fn dispatch_netlink_xfrm(self: &Arc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.bind_netlink(&addr),
            SocketOp::Connect { addr } => self.connect_netlink(&addr),
            SocketOp::Send { buf, addr, .. } => {
                if let Some(result) = self.send_netlink_user(buf, addr.as_ref(), None) {
                    return result;
                }
                let portid = self.ensure_netlink_portid();
                for (request, answer) in netlink_queue::requests(buf, portid, false) {
                    let replies = answer.unwrap_or_else(|| {
                        narf_net::xfrm::netlink::handle(
                            self.net_ns_id(),
                            self.netlink_net_admin(),
                            portid,
                            request,
                        )
                    });
                    if let Err(error) = self.queue_netlink_replies(request, replies) {
                        return SocketOpResult::Err(error);
                    }
                }
                narf_net::readiness::notify(0);
                SocketOpResult::Ok(buf.len() as u64)
            }
            SocketOp::Recv { buf, flags } => {
                let message = {
                    let mut state = self.state.lock();
                    match &mut *state {
                        SocketState::NetlinkXfrm { replies } => {
                            if flags & MSG_PEEK != 0 {
                                replies.front().cloned()
                            } else {
                                replies.pop_front()
                            }
                        }
                        _ => return SocketOpResult::Err(SockError::InvalidArg),
                    }
                };
                match message {
                    Some(message) => {
                        let group = self.record_queued_netlink_group(flags, message.len());
                        let n = buf.len().min(message.len());
                        buf[..n].copy_from_slice(&message[..n]);
                        let peer = Some(Self::netlink_sockaddr(0, Self::netlink_group_mask(group)));
                        if n < message.len() {
                            SocketOpResult::ReceivedTruncated {
                                copied: n,
                                full_len: message.len(),
                                peer,
                            }
                        } else {
                            SocketOpResult::Received { n, peer }
                        }
                    }
                    None => SocketOpResult::Err(SockError::WouldBlock),
                }
            }
            SocketOp::Shutdown { how: _ } => SocketOpResult::Ok(0),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }
}

/// `/proc/net/xfrm_stat` (`xfrm_statistics_seq_show`): each
/// `LINUX_MIB_XFRM*` counter of the reader's namespace.
fn render_xfrm_stat(net_ns_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, v) in narf_net::xfrm::stat_snapshot(net_ns_id) {
        out.extend_from_slice(alloc::format!("{name:<24}\t{v}\n").as_bytes());
    }
    out
}

/// `xfrm_proc_init`: register `/proc/net/xfrm_stat`.
pub(crate) fn install_proc() {
    narf_filesystem::procfs::net::register_table("net/xfrm_stat", render_xfrm_stat);
}

/// An errno from the xfrm layer as a socket result.
fn xfrm_result(r: Result<(), u32>) -> SocketOpResult {
    use narf_net::xfrm::state::{EINVAL, EMSGSIZE, ENOPROTOOPT, EOPNOTSUPP, EPERM};
    match r.map_err(|e| e as i32) {
        Ok(()) => SocketOpResult::Ok(0),
        Err(EMSGSIZE) => SocketOpResult::Err(SockError::MsgSize),
        Err(EOPNOTSUPP) => SocketOpResult::Err(SockError::NotSupported),
        Err(ENOPROTOOPT) => SocketOpResult::Err(SockError::NoProtoOpt),
        Err(EPERM) => SocketOpResult::Err(SockError::PermDenied),
        Err(EINVAL) => SocketOpResult::Err(SockError::InvalidArg),
        // PF_KEY's compile_policy: -ELOOP past six templates, -ENOBUFS
        // when no reqid is left.
        Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
    }
}

impl SocketFile {
    /// `IP_XFRM_POLICY` and friends: an empty value clears both
    /// directions (`xfrm_user_policy` with a null `optval`).
    pub(super) fn xfrm_policy_opt(&self, name: u32, value: &[u8]) -> SocketOpResult {
        xfrm_result(self.set_xfrm_policy(name as i32, (!value.is_empty()).then_some(value)))
    }

    /// `UDP_ENCAP`.
    pub(super) fn udp_encap_opt(&self, val: i32) -> SocketOpResult {
        xfrm_result(self.set_udp_encap(val))
    }
}
