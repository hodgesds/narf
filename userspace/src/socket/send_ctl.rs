// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (ip_cmsg_send),
// net/ipv6/datagram.c (ip6_datagram_send_ctl), include/net/ip.h (ipcm_init_sk),
// include/net/ipv6.h (ipcm6_init_sk).
// Linux kernel credits: see LICENSES.md.

//! The control messages of `sendmsg(2)` at `SOL_IP` and `SOL_IPV6`, and what a
//! datagram, a raw or a ping socket sends one message with.

use super::confirm::WayFlags;
use super::*;
use crate::handlers::{current_task_id, CAP_NET_RAW};
use narf_net::ip_options::{self, IpOptions};
use narf_net::ipv6::tx_headers::{TxHeaders, FLOWLABEL_MASK};

const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;
/// `IPV6_FLOWINFO_MASK`.
const FLOWINFO_MASK: u32 = 0x0fff_ffff;
/// `sizeof(struct in6_pktinfo)`.
const IN6_PKTINFO_LEN: usize = 20;

/// The most bytes of control messages that `IPV6_2292PKTOPTIONS` takes.
pub(crate) const PKTOPTIONS_MAX: usize = 64 * 1024;

/// One control message.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    level: i32,
    kind: i32,
    data: Vec<u8>,
}

/// The control messages at `SOL_IP` and `SOL_IPV6` of one `sendmsg(2)`, in order, and
/// its `SO_MARK`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SendIpCmsg {
    records: Vec<Record>,
    pub(crate) mark: Option<u32>,
    /// What the flags of the send say of its way ([`Self::with_flags`]).
    way: WayFlags,
}

impl SendIpCmsg {
    /// Add the message `kind` at `level` with `data`, unless it is of another level.
    pub(crate) fn push(&mut self, level: i32, kind: i32, data: &[u8]) {
        if matches!(level, SOL_IP | SOL_IPV6) {
            self.records.push(Record {
                level,
                kind,
                data: data.to_vec(),
            });
        }
    }

    /// `for_each_cmsghdr`: the messages in the control buffer `control`.
    fn of_control(control: &[u8]) -> Result<Self, SockError> {
        const HEADER: usize = 16;
        let mut all = Self::default();
        let mut rest = control;
        while let Some((header, _)) = rest.split_first_chunk::<HEADER>() {
            let word = |at: usize| {
                let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
                i32::from_ne_bytes(bytes)
            };
            // The upper half of the length is behind the lower one on both architectures.
            let len = word(0) as u32 as usize;
            if word(4) != 0 || len < HEADER || len > rest.len() {
                return Err(SockError::InvalidArg);
            }
            all.push(word(8), word(12), &rest[HEADER..len]);
            rest = rest.get(len.next_multiple_of(8)..).unwrap_or_default();
        }
        Ok(all)
    }

    /// The same for a send with `flags`.
    pub(super) fn with_flags(self, flags: u32) -> Self {
        let way = WayFlags::of(flags);
        Self { way, ..self }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty() && self.mark.is_none()
    }
}

/// `struct ipcm_cookie`: what a message is sent with over IPv4.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Ipc4 {
    /// What the flags of the send say of its way.
    pub(super) way: WayFlags,
    /// `ipc->oif`, 0 where no message names a device.
    pub(super) oif: u32,
    /// `ipc->addr`: the source that a message names.
    pub(super) source: Option<u32>,
    pub(super) ttl: Option<u8>,
    pub(super) tos: Option<u8>,
    /// `ipc->sockc.mark`, where it is not that of the socket.
    pub(super) mark: Option<u32>,
    /// `ipc->protocol`, of a socket for IPPROTO_RAW.
    pub(super) protocol: Option<u8>,
    /// `ipc->opt`, else those of the socket.
    pub(super) options: Option<Arc<IpOptions>>,
}

impl Ipc4 {
    /// `faddr`: where a message for `dest` is sent first, and what the header says of
    /// it. A source route has no destination of its own (EINVAL).
    pub(super) fn route_to(&self, dest: u32) -> Result<(u32, Option<HeaderOptions>), SockError> {
        let Some(options) = &self.options else {
            return Ok((dest, None));
        };
        let first = u32::from_be_bytes(options.first_hop(dest.to_be_bytes()));
        if first != dest && dest == 0 {
            return Err(SockError::InvalidArg);
        }
        Ok((first, Some((options.clone(), dest.to_be_bytes()))))
    }

    /// `RT_SCOPE_LINK` of `ip_sendmsg_scope`: only a neighbour is a destination.
    pub(super) fn is_strict(&self) -> bool {
        self.options.as_ref().is_some_and(|options| options.strict)
    }
}

/// The options of an IPv4 header, and the destination in the end.
pub(super) type HeaderOptions = (Arc<IpOptions>, [u8; 4]);

/// `struct ipcm6_cookie` and what the messages add to the flow: what a message is sent
/// with over IPv6.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Ipc6 {
    /// What the flags of the send say of its way.
    pub(super) way: WayFlags,
    /// `fl6->flowi6_oif` as the messages leave it, 0 for none.
    pub(super) oif: u32,
    /// `fl6->saddr` where a message names it.
    pub(super) source: Option<[u8; 16]>,
    /// `None` takes that of the socket and of the route.
    pub(super) hop_limit: Option<u8>,
    pub(super) traffic_class: u8,
    pub(super) dontfrag: bool,
    /// `ipc6->sockc.mark`, where it is not that of the socket.
    pub(super) mark: Option<u32>,
    pub(super) headers: TxHeaders,
}

/// An `int`, and nothing else, in `min..=max`.
fn exact_int(data: &[u8], min: i32, max: i32) -> Result<i32, SockError> {
    <[u8; 4]>::try_from(data)
        .ok()
        .map(i32::from_ne_bytes)
        .filter(|value| (min..=max).contains(value))
        .ok_or(SockError::InvalidArg)
}

/// A routing header, which a message may give of type 2 alone (RFC 6275).
fn routing(data: &[u8]) -> Result<Vec<u8>, SockError> {
    const TYPE_2: u8 = 2;
    match data {
        [_, 2, TYPE_2, 1, ..] if data.len() >= 24 => Ok(data[..24].to_vec()),
        _ => Err(SockError::InvalidArg),
    }
}

/// Whether a socket may have the routing header `header`: one of type 2, or for segment
/// routing (`seg6_validate_srh`).
fn is_routing(header: &[u8]) -> bool {
    const SEGMENTS: u8 = 4;
    let [_, len, kind, left, last, ..] = *header else {
        return false;
    };
    if kind != SEGMENTS {
        return routing(header).is_ok();
    }
    if (usize::from(len) + 1) * 8 != header.len() || left > last || last >= len / 2 {
        return false;
    }
    // What follows the segments is a list of types and lengths.
    let mut rest = &header[8 + 16 * (usize::from(last) + 1)..];
    while let [_, len, ..] = rest {
        match rest.get(2 + usize::from(*len)..) {
            Some(next) => rest = next,
            None => return false,
        }
    }
    rest.is_empty()
}

impl SocketFile {
    /// `ns_capable(sock_net(sk)->user_ns, CAP_NET_RAW)`.
    pub(super) fn may_net_raw(&self) -> bool {
        self.task_net_capable(current_task_id(), CAP_NET_RAW)
    }

    /// An extension header (`struct ipv6_opt_hdr`), as long as it says.
    fn extension(&self, data: &[u8]) -> Result<Vec<u8>, SockError> {
        let len = match data {
            [_, len, ..] => (usize::from(*len) + 1) * 8,
            _ => return Err(SockError::InvalidArg),
        };
        let header = data.get(..len).ok_or(SockError::InvalidArg)?;
        if !self.may_net_raw() {
            return Err(SockError::PermDenied);
        }
        Ok(header.to_vec())
    }

    /// `ip_options_get`: the options `given`, or EINVAL.
    pub(super) fn ip_options_get(&self, given: &[u8]) -> Result<IpOptions, SockError> {
        let ns = self.net_ns_id();
        // `inet_addr_type` == RTN_UNICAST.
        let is_unicast = |addr: [u8; 4]| {
            addr[0] != 0
                && addr[0] & 0xf0 != 0xe0
                && !narf_net::iface::is_broadcast_in(ns, addr)
                && !narf_net::iface::is_local_addr_in(ns, addr)
        };
        IpOptions::compile(given, self.may_net_raw(), is_unicast).ok_or(SockError::InvalidArg)
    }

    /// `ip_cmsg_send`: what the messages `cmsg` say for a send over IPv4, which are for
    /// an AF_INET6 socket too if they name a v4-mapped source.
    pub(super) fn ip_cmsg_send(&self, cmsg: &SendIpCmsg) -> Result<Ipc4, SockError> {
        const IP_TOS: i32 = 1;
        const IP_TTL: i32 = 2;
        const IP_RETOPTS: i32 = 7;
        const IP_PKTINFO: i32 = 8;
        const IP_PROTOCOL: i32 = 52;
        let mut ipc = Ipc4 {
            options: self.options.lock().ext.ip_options.clone(),
            mark: cmsg.mark,
            way: cmsg.way,
            ..Ipc4::default()
        };
        for Record { level, kind, data } in &cmsg.records {
            if *level == SOL_IPV6 {
                if *kind == IPV6_PKTINFO as i32 && self.domain == AF_INET6 {
                    let (address, ifindex) = pktinfo6(data)?;
                    let source = inet6_dgram::mapped_v4(&address).ok_or(SockError::InvalidArg)?;
                    ipc.name(u32::from_be_bytes(source), ifindex);
                }
                continue;
            }
            match *kind {
                IP_RETOPTS => {
                    let given = &data[..data.len().min(ip_options::MAX_LEN)];
                    ipc.options = Some(Arc::new(self.ip_options_get(given)?));
                }
                IP_PKTINFO => {
                    let info =
                        <[u8; 12]>::try_from(&data[..]).map_err(|_| SockError::InvalidArg)?;
                    let [a, b, c, d, spec_dst @ .., _, _, _, _] = info;
                    ipc.name(
                        u32::from_be_bytes(spec_dst),
                        u32::from_ne_bytes([a, b, c, d]),
                    );
                }
                IP_TTL => ipc.ttl = Some(exact_int(data, 1, 255)? as u8),
                IP_TOS => {
                    ipc.tos = Some(match data[..] {
                        [tos] => tos,
                        _ => exact_int(data, 0, 255)? as u8,
                    });
                }
                IP_PROTOCOL => ipc.protocol = Some(exact_int(data, 1, 255)? as u8),
                _ => return Err(SockError::InvalidArg),
            }
        }
        ipc.options = ipc.options.filter(|options| !options.is_empty());
        Ok(ipc)
    }

    /// `ipv6_set_opt_hdr`: the extension header that every packet of this socket has, of
    /// the kind `name`; none with an empty `value`.
    pub(super) fn set_sticky_header(&self, name: u32, value: &[u8]) -> Result<(), SockError> {
        const ROUTING: u32 = sockopt::IPV6_RTHDR;
        // Its length counts 8 bytes each, without the first.
        const MAX_LEN: usize = 8 * 255;
        if name != ROUTING && !self.may_net_raw() {
            return Err(SockError::PermDenied);
        }
        let header: &[u8] = if value.is_empty() {
            &[]
        } else {
            let len = value.get(1).map_or(0, |len| (usize::from(*len) + 1) * 8);
            if value.len() % 8 != 0 || value.len() > MAX_LEN || len > value.len() {
                return Err(SockError::InvalidArg);
            }
            if name == ROUTING && !is_routing(value) {
                return Err(SockError::InvalidArg);
            }
            &value[..len]
        };
        let mut o = self.options.lock();
        let mut headers = o.ext.ipv6_headers.take().unwrap_or_default();
        let all = Arc::make_mut(&mut headers);
        let place = match name {
            sockopt::IPV6_HOPOPTS => &mut all.hop,
            sockopt::IPV6_RTHDRDSTOPTS => &mut all.dst0,
            ROUTING => &mut all.routing,
            _ => &mut all.dst1,
        };
        *place = header.to_vec();
        if *headers != TxHeaders::default() {
            o.ext.ipv6_headers = Some(headers);
        }
        drop(o);
        self.sticky_headers_were_set();
        Ok(())
    }

    /// `IPV6_2292PKTOPTIONS`: every packet of this socket has the extension headers that the
    /// control messages in `value` give, and none with an empty `value`. What else they say
    /// is looked at, and counts for nothing.
    pub(super) fn set_pktoptions(&self, value: &[u8]) -> Result<(), SockError> {
        if value.len() > PKTOPTIONS_MAX {
            return Err(SockError::InvalidArg);
        }
        let messages = SendIpCmsg::of_control(value)?;
        let oif = self.options.lock().bindtodevice_index;
        let given = self.read_send_ctl6(&messages, oif, 0)?.headers;
        let headers = TxHeaders {
            flow_label: 0,
            ..given
        };
        let sticky = (headers != TxHeaders::default()).then(|| Arc::new(headers));
        self.options.lock().ext.ipv6_headers = sticky;
        self.sticky_headers_were_set();
        Ok(())
    }

    /// `ipv6_update_options`: a connection or listener has the extension headers of this
    /// socket from its next segment on. They take room from the data.
    fn sticky_headers_were_set(&self) {
        self.update_tcb(|id, options| {
            narf_net::tcp::ext_headers::set(id, options.ext.ipv6_headers.as_deref());
        });
        if let Some(end) = self.end_within_host() {
            let options = self.options.lock();
            // Without any the segments stay as they were.
            if options.ext.ipv6_headers.is_some() {
                end.set_extension(options.sticky_headers_len(), false);
            }
        }
    }

    /// `fl6->flowi6_oif` before the control messages: the scope of the destination,
    /// the device that the socket is bound to, or that of its IPV6_PKTINFO; 0 for none.
    pub(super) fn oif6(&self, scope_id: u32) -> u32 {
        let o = self.options.lock();
        [scope_id, o.bindtodevice_index, o.ext.ipv6_sticky_pktinfo.1]
            .into_iter()
            .find(|dev| *dev != 0)
            .unwrap_or(0)
    }

    /// `fl6->flowlabel` before the control messages: `sin6_flowinfo` of `addr`, where a
    /// send names its destination, with IPV6_FLOWINFO_SEND; else that of the connect.
    /// EINVAL for a label that the socket may not have.
    pub(super) fn flowinfo_to(&self, addr: Option<&SockAddr>) -> Result<Flowinfo, SockError> {
        let Some(addr) = addr else {
            let word = self.options.lock().ext.ipv6_flow_label;
            return Ok(Flowinfo { word, named: false });
        };
        let label = self.label_named_by(addr)?;
        let sends = self.options.lock().ext.ipv6_flowinfo_send;
        let class = flowinfo_of(addr) & !FLOWLABEL_MASK;
        let word = if sends { class | label } else { 0 };
        Ok(Flowinfo { word, named: true })
    }

    /// `ipcm6_init_sk` and `ip6_datagram_send_ctl`: what this socket and the messages
    /// `cmsg` say for a send over IPv6 that is to leave by device `oif`, 0 for any.
    /// `flowinfo` is that of the destination.
    pub(super) fn ip6_datagram_send_ctl(
        &self,
        cmsg: &SendIpCmsg,
        oif: u32,
        flowinfo: Flowinfo,
    ) -> Result<Ipc6, SockError> {
        let sticky = self.options.lock().ext.ipv6_headers.clone();
        let mut ipc = self.read_send_ctl6(cmsg, oif, flowinfo.word)?;
        let label = ipc.headers.flow_label;
        let has_messages = !cmsg.records.is_empty();
        // `txopt_get`: the messages give all headers or none.
        if ipc.headers.is_none() {
            let sticky = sticky.map_or_else(TxHeaders::default, |headers| (*headers).clone());
            ipc.headers = TxHeaders {
                flow_label: label,
                ..sticky
            };
        }
        // `fl6_sock_lookup` of the label that they or the address name.
        if label != 0 && (has_messages || flowinfo.named) {
            let ns = self.net_ns_id();
            let o = self.options.lock();
            let held = &o.ext.ipv6_flow_labels;
            if has_messages && !held.may_use(ns, label) {
                return Err(SockError::InvalidArg);
            }
            ipc.headers = held.merge(label, ipc.headers);
        }
        Ok(ipc)
    }

    /// `ip6_datagram_send_ctl`: what the messages `cmsg` say, besides what the socket
    /// does, but for its extension headers.
    pub(super) fn read_send_ctl6(
        &self,
        cmsg: &SendIpCmsg,
        oif: u32,
        flowinfo: u32,
    ) -> Result<Ipc6, SockError> {
        const IPV6_HOPOPTS: i32 = 54;
        const IPV6_RTHDRDSTOPTS: i32 = 55;
        const IPV6_RTHDR: i32 = 57;
        const IPV6_DSTOPTS: i32 = 59;
        const HOPOPTS_2292: i32 = sockopt::IPV6_2292HOPOPTS as i32;
        const DSTOPTS_2292: i32 = sockopt::IPV6_2292DSTOPTS as i32;
        const RTHDR_2292: i32 = sockopt::IPV6_2292RTHDR as i32;
        const HOPLIMIT_2292: i32 = sockopt::IPV6_2292HOPLIMIT as i32;
        const PKTINFO_2292: i32 = sockopt::IPV6_2292PKTINFO as i32;
        const TCLASS: i32 = sockopt::IPV6_TCLASS as i32;
        const FLOWINFO: i32 = sockopt::IPV6_FLOWINFO as i32;
        const HOPLIMIT: i32 = IPV6_HOPLIMIT as i32;
        const PKTINFO: i32 = IPV6_PKTINFO as i32;
        const DONTFRAG: i32 = IPV6_DONTFRAG as i32;
        let (class, dontfrag) = {
            let o = self.options.lock();
            (o.ext.ipv6_tclass as u8, o.ipv6_dontfrag)
        };
        let mut ipc = Ipc6 {
            oif,
            traffic_class: class,
            dontfrag,
            mark: cmsg.mark,
            way: cmsg.way,
            ..Ipc6::default()
        };
        let mut flowinfo = flowinfo & FLOWINFO_MASK;
        let given = &mut ipc.headers;
        for Record { kind, data, .. } in cmsg.records.iter().filter(|r| r.level == SOL_IPV6) {
            match *kind {
                PKTINFO | PKTINFO_2292 => {
                    let (address, ifindex) = pktinfo6(data)?;
                    self.check_pktinfo6(&address, ifindex, ipc.oif)?;
                    if ifindex != 0 {
                        ipc.oif = ifindex;
                    }
                    if address != [0; 16] {
                        ipc.source = Some(address);
                    }
                }
                FLOWINFO => {
                    let word = data.get(..4).ok_or(SockError::InvalidArg)?;
                    let word = word
                        .iter()
                        .fold(0, |word, byte| (word << 8) | u32::from(*byte));
                    if flowinfo != 0 && word & !FLOWINFO_MASK != 0 {
                        return Err(SockError::InvalidArg);
                    }
                    flowinfo = word & FLOWINFO_MASK;
                }
                IPV6_HOPOPTS | HOPOPTS_2292 => {
                    if !given.hop.is_empty() {
                        return Err(SockError::InvalidArg);
                    }
                    given.hop = self.extension(data)?;
                }
                DSTOPTS_2292 => {
                    let header = self.extension(data)?;
                    if !given.dst1.is_empty() {
                        return Err(SockError::InvalidArg);
                    }
                    given.dst1 = header;
                }
                IPV6_DSTOPTS => given.dst1 = self.extension(data)?,
                IPV6_RTHDRDSTOPTS => given.dst0 = self.extension(data)?,
                IPV6_RTHDR | RTHDR_2292 => {
                    given.routing = routing(data)?;
                    if *kind == RTHDR_2292 && !given.dst1.is_empty() {
                        given.dst0 = core::mem::take(&mut given.dst1);
                    }
                }
                HOPLIMIT | HOPLIMIT_2292 => {
                    ipc.hop_limit = u8::try_from(exact_int(data, -1, 255)?).ok();
                }
                TCLASS => {
                    let named = u8::try_from(exact_int(data, -1, 255)?);
                    ipc.traffic_class = named.unwrap_or(class);
                }
                DONTFRAG => ipc.dontfrag = exact_int(data, 0, 1)? != 0,
                _ => return Err(SockError::InvalidArg),
            }
        }
        ipc.headers.flow_label = flowinfo & FLOWLABEL_MASK;
        Ok(ipc)
    }
}

/// `fl6->flowlabel` of a send before its control messages.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Flowinfo {
    word: u32,
    /// The destination names it, not the connect.
    named: bool,
}

impl Ipc6 {
    /// Put what this says into `options`, those that the send goes by.
    pub(super) fn apply(&self, options: &mut SockOptions) {
        options.ext.ipv6_tclass = i32::from(self.traffic_class);
        options.ipv6_dontfrag = self.dontfrag;
        options.ext.mark = self.mark.unwrap_or(options.ext.mark);
        if let Some(hop_limit) = self.hop_limit {
            options.ipv6_unicast_hops = i32::from(hop_limit);
            options.ext.ipv6_mcast_hops = i32::from(hop_limit);
        }
    }
}

impl Ipc4 {
    /// The source and the device of a packet information, 0 for neither.
    fn name(&mut self, source: u32, ifindex: u32) {
        self.source = Some(source).filter(|source| *source != 0);
        if ifindex != 0 {
            self.oif = ifindex;
        }
    }
}

/// `sin6_flowinfo & IPV6_FLOWINFO_MASK`.
fn flowinfo_of(addr: &SockAddr) -> u32 {
    let word = addr.body.get(2..6).and_then(|word| word.try_into().ok());
    word.map_or(0, u32::from_be_bytes) & FLOWINFO_MASK
}

/// The address and the device of a `struct in6_pktinfo`.
fn pktinfo6(data: &[u8]) -> Result<([u8; 16], u32), SockError> {
    let info = data.get(..IN6_PKTINFO_LEN).ok_or(SockError::InvalidArg)?;
    let (mut address, mut ifindex) = ([0; 16], [0; 4]);
    address.copy_from_slice(&info[..16]);
    ifindex.copy_from_slice(&info[16..]);
    Ok((address, u32::from_ne_bytes(ifindex)))
}
