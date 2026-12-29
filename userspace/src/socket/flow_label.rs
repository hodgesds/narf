// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an AF_INET6 socket says of flow labels: `IPV6_AUTOFLOWLABEL`, `IPV6_FLOWINFO_SEND` and
//! `IPV6_FLOWLABEL_MGR` (`ipv6_flowlabel_opt`, `ipv6_flowlabel_opt_get`,
//! net/ipv6/ip6_flowlabel.c of v7.4). [`narf_net::ipv6::flowlabel`] has the labels.

use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_net::ipv6::flowlabel::{self, Caller, Reflect, Request, FLAG_REFLECT, FLAG_REMOTE};
use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::tcp::flow_label::{self as connection, SocketLabel};

use super::{SockAddr, SockError, SockOptions, SocketFile};

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EINVAL: i32 = 22;
const ENOPROTOOPT: i32 = 92;

/// `IPV6_FL_A_GET`, `IPV6_FL_A_PUT`, `IPV6_FL_A_RENEW`.
const GET: u8 = 0;
const PUT: u8 = 1;
const RENEW: u8 = 2;

/// How long the options of a label may be.
const OPTIONS_MAX: usize = 64 * 1024;
/// How much of a request is looked at: one that is as long has too long options.
pub(crate) const FLOW_LABEL_REQUEST_MAX: usize = Request::LEN + OPTIONS_MAX + 1;

/// `inet6_create`: whether a new socket of namespace `net_ns_id` has the labels of its peers.
pub(super) fn reflects(net_ns_id: u64) -> bool {
    flowlabel::reflects(net_ns_id, Reflect::Established)
}

/// What a socket with `options` says for its connections.
pub(super) fn of_connection(options: &SockOptions) -> SocketLabel {
    SocketLabel {
        auto: options.ext.ipv6_autoflowlabel.into(),
        reflects: options.ext.ipv6_repflow,
        keeps: options.ext.txrehash == 0,
        own: options.ext.ipv6_flow_label,
    }
}

impl SocketFile {
    /// The connection of the socket has what its options say of labels.
    pub(super) fn give_label6(&self) {
        self.update_tcb(|id, options| {
            let _ = narf_net::tcp::core::set_ip_fields(id, options.ip_fields());
        });
    }

    /// The label that `addr`, a `sockaddr_in6`, names for a packet or a connection, 0 for
    /// none and without `IPV6_FLOWINFO_SEND` (`udpv6_sendmsg`, `rawv6_sendmsg`,
    /// `tcp_v6_connect`). EINVAL for one that the socket may not have (`fl6_sock_lookup`).
    pub(super) fn label_named_by(&self, addr: &SockAddr) -> Result<u32, SockError> {
        // Behind the port.
        let flowinfo = addr.body.get(2..6).and_then(|raw| raw.first_chunk::<4>());
        let label = flowinfo.map_or(0, |raw| u32::from_be_bytes(*raw) & flowlabel::MASK);
        let options = self.options.lock();
        // A raw socket takes an address without a family for one.
        let is_ipv6 = matches!(addr.family, super::AF_INET6 | super::AF_UNSPEC);
        if label == 0 || !is_ipv6 || !options.ext.ipv6_flowinfo_send {
            return Ok(0);
        }
        let held = &options.ext.ipv6_flow_labels;
        held.may_use(self.net_ns_id(), label)
            .then_some(label)
            .ok_or(SockError::InvalidArg)
    }

    /// [`Self::label_named_by`] for `connect`: the packets of the socket have the label from
    /// then on (`np->flow_label`).
    pub(super) fn connect_with_label_of(&self, addr: &SockAddr) -> Result<(), SockError> {
        let label = self.label_named_by(addr)?;
        self.options.lock().ext.ipv6_flow_label = label;
        Ok(())
    }

    /// `inet6_getname`: the name `peer` of the other end has the label of the socket, with
    /// `IPV6_FLOWINFO_SEND`.
    pub(super) fn with_label(&self, mut peer: SockAddr) -> SockAddr {
        let options = self.options.lock();
        if peer.family == super::AF_INET6 && options.ext.ipv6_flowinfo_send {
            if let Some(flowinfo) = peer.body.get_mut(2..6) {
                flowinfo.copy_from_slice(&options.ext.ipv6_flow_label.to_be_bytes());
            }
        }
        peer
    }

    fn is_tcp6(&self) -> bool {
        self.kind == super::SOCK_STREAM && matches!(self.protocol, 0 | super::IPPROTO_TCP)
    }

    fn flow_label_caller(&self) -> Caller {
        let task = crate::handlers::current_task_id();
        Caller {
            task,
            user: crate::cred::read(task, |cred| cred.ids.euid),
            is_host_admin: crate::handlers::capable(crate::handlers::CAP_NET_ADMIN),
            is_net_admin: self.task_net_admin(task),
        }
    }

    /// `fl_create`: the extension headers that are to go with a label, as `messages`, the
    /// control messages behind its request, say.
    #[inline(never)]
    fn flow_label_options(&self, messages: &[u8]) -> Result<TxHeaders, i32> {
        if messages.len() > OPTIONS_MAX {
            return Err(EINVAL);
        }
        let messages = crate::handlers::ip_messages(messages).map_err(|errno| errno as i32)?;
        let said = self.read_send_ctl6(&messages, 0, 0);
        said.map(|ipc| ipc.headers).map_err(SockError::errno)
    }

    /// `ipv6_flowlabel_opt`: set `IPV6_FLOWLABEL_MGR`. Returns the label that a request
    /// which names none is given.
    pub(crate) fn flow_label_set(&self, value: &[u8]) -> Result<Option<u32>, i32> {
        let request = Request::decode(value.first_chunk().ok_or(EINVAL)?);
        let net_ns_id = self.net_ns_id();
        let reflect = request.flags & FLAG_REFLECT != 0;
        match request.action {
            GET if reflect => {
                if net6::is_on(net_ns_id, NetKey::FlowlabelConsistency) {
                    return Err(EPERM);
                }
                if !self.is_tcp6() {
                    return Err(ENOPROTOOPT);
                }
                self.options.lock().ext.ipv6_repflow = true;
                self.give_label6();
                Ok(None)
            }
            GET => {
                flowlabel::check(net_ns_id, request.label)?;
                let options = self.flow_label_options(&value[Request::LEN..])?;
                let caller = self.flow_label_caller();
                let held = &mut self.options.lock().ext.ipv6_flow_labels;
                let label = held.get_with(net_ns_id, &request, &caller, &options)?;
                Ok((request.label == 0).then_some(label))
            }
            PUT if reflect => {
                if !self.is_tcp6() {
                    return Err(ENOPROTOOPT);
                }
                if !core::mem::take(&mut self.options.lock().ext.ipv6_repflow) {
                    return Err(ESRCH);
                }
                self.give_label6();
                Ok(None)
            }
            PUT => {
                let held = &mut self.options.lock().ext.ipv6_flow_labels;
                held.put(request.label).map(|()| None)
            }
            RENEW => {
                let caller = self.flow_label_caller();
                let held = &self.options.lock().ext.ipv6_flow_labels;
                let renewed = held.renew(net_ns_id, &request, &caller);
                renewed.map(|()| None)
            }
            _ => Err(EINVAL),
        }
    }

    /// `ipv6_flowlabel_opt_get`: the label of the socket, or with `IPV6_FL_F_REMOTE` that of
    /// its peer. `buf` has the request, and then the answer. Returns how long that is.
    pub(super) fn flow_label_get(&self, buf: &mut [u8]) -> Result<usize, i32> {
        let raw = buf.first_chunk_mut::<{ Request::LEN }>().ok_or(EINVAL)?;
        let request = Request::decode(raw);
        if request.action != GET {
            return Err(EINVAL);
        }
        let labels = self.kernel_tcb_id().and_then(connection::of);
        let (own, peer) = labels.unwrap_or((0, 0));
        let of = |label| Request {
            label,
            ..Request::default()
        };
        let options = self.options.lock();
        let answer = if request.flags & FLAG_REMOTE != 0 {
            of(peer)
        } else if options.ext.ipv6_repflow {
            of(own)
        } else {
            options.ext.ipv6_flow_labels.describe(own)?
        };
        *raw = answer.encode();
        Ok(Request::LEN)
    }
}
