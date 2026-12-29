// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (udp_recvmsg, __first_packet_length,
// first_packet_length, udp_ioctl, udp_poll), net/ipv6/udp.c (udpv6_recvmsg).
// Linux kernel credits: see LICENSES.md.

//! What waits in the receive queue of a UDP socket may have a checksum that nobody has
//! looked at ([`UdpSum`]). A datagram is given to a program only if it is right: a receive
//! call, `SIOCINQ` and `poll` of a socket that waits drop wrong ones from the head of the
//! queue, and give back what those took of the receive buffer.

use super::*;
use narf_net::udp_rx::{checksum_is_wrong, UdpSum};

/// A control message: its level, type and data.
type Cmsg = (i32, i32, Vec<u8>);

/// A datagram in a receive queue.
pub(super) trait Queued {
    /// `!udp_lib_checksum_complete(skb)`.
    fn is_right(&mut self) -> bool;
    /// What the receive buffer is charged for it (`skb->truesize`).
    fn truesize(&self) -> usize;
}

impl Queued for DgramPacket {
    fn is_right(&mut self) -> bool {
        self.sum.is_right(&self.payload)
    }

    fn truesize(&self) -> usize {
        self.payload.len() + inet_dgram::DGRAM_TRUESIZE_OVERHEAD
    }
}

impl Queued for DgramPacket6 {
    fn is_right(&mut self) -> bool {
        self.sum.is_right(&self.payload)
    }

    fn truesize(&self) -> usize {
        DgramPacket6::truesize(self)
    }
}

/// Take the datagram at the head of `inbox`, charged to `rmem`, if its checksum is wrong. If
/// this gives nothing, the first one is right or the queue is empty.
pub(super) fn take_wrong<P: Queued>(inbox: &mut VecDeque<P>, rmem: &mut UdpRmem) -> Option<P> {
    if inbox.front_mut()?.is_right() {
        return None;
    }
    let wrong = inbox.pop_front()?;
    rmem.release(wrong.truesize());
    Some(wrong)
}

impl SocketFile {
    /// `udp_drops_inc`, `sk_drops_inc`: this UDP or raw socket has dropped a datagram that was
    /// for it.
    pub(super) fn count_drop(&self) {
        self.sk_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// `sk_drops_read`: how many datagrams this UDP or raw socket has dropped, but those of a
    /// raw ICMPv6 socket, which the network stack counts ([`Self::all_drops`]).
    pub(super) fn drops(&self) -> u32 {
        self.sk_drops.load(Ordering::Relaxed)
    }

    /// [`Self::drops`] of any socket.
    pub(super) fn all_drops(&self) -> u32 {
        let id = match &*self.state.lock() {
            SocketState::Inet6Raw { icmp6_sock_id, .. } => *icmp6_sock_id,
            _ => None,
        };
        let more = id.map_or(0, |id| narf_net::ipv6::icmp6_sock::queued_and_drops(id).1);
        self.drops().wrapping_add(more)
    }

    /// `sock_skb_set_dropcount`: what a datagram that is queued now says of those before it,
    /// if `SO_RXQ_OVFL` asks for that.
    pub(super) fn dropcount(&self) -> u32 {
        if self.options.lock().ext.rxq_ovfl {
            self.drops()
        } else {
            0
        }
    }

    /// `sock_recv_drops`: the control message of a datagram that came after `dropcount`
    /// others were dropped.
    pub(crate) fn recv_drops_cmsg(&self, dropcount: u32) -> Option<Cmsg> {
        let asked = dropcount != 0 && self.options.lock().ext.rxq_ovfl;
        let data = dropcount.to_ne_bytes();
        asked.then(|| {
            (
                SOL_SOCKET as i32,
                sockopt::SO_RXQ_OVFL as i32,
                data.to_vec(),
            )
        })
    }

    /// `sk->sk_filter`.
    pub(super) fn udp_filter(&self) -> Option<narf_net::raw_sock::SkFilter> {
        self.options.lock().sk_filter()
    }

    /// Whether a datagram may be queued whose checksum is `sum`: a socket filter sees only
    /// right ones (`udp_queue_rcv_one_skb`, `udpv6_queue_rcv_one_skb`), and one without any is
    /// for `UDP_NO_CHECK6_RX` (`udpv6_rcv`). `ipv6` is whether it came over IPv6.
    pub(super) fn takes_sum(&self, sum: &mut UdpSum, payload: &[u8], ipv6: bool) -> bool {
        if *sum == UdpSum::Right {
            return true;
        }
        let filtered = self.udp_filter().is_some();
        let no_check6 = self.options.lock().ext.udp_no_check6_rx;
        if *sum == UdpSum::Missing && no_check6 {
            // `udp_get_no_check6_rx`.
            *sum = UdpSum::Right;
            return true;
        }
        if !filtered && *sum != UdpSum::Missing || sum.is_right(payload) {
            return true;
        }
        if *sum != UdpSum::Missing {
            self.count_drop();
        }
        checksum_is_wrong(self.net_ns_id(), ipv6);
        false
    }

    /// `csum_copy_err` of `udp_recvmsg` and `udpv6_recvmsg`: a receive call has dropped a
    /// datagram that came over IPv6, or not, and starts over for the next.
    #[cold]
    pub(super) fn dropped_at_the_read(&self, ipv6: bool) {
        self.count_drop();
        checksum_is_wrong(self.net_ns_id(), ipv6);
        crate::handlers::cond_resched();
    }

    /// `first_packet_length`: how long the first datagram is that a program can read. Wrong
    /// ones before it are dropped. They are in the counters of IPv4, also those of an AF_INET6
    /// socket. `None` without one, and for a socket that is none of UDP.
    pub(super) fn first_packet_length(&self) -> Option<usize> {
        loop {
            let mut state = self.state.lock();
            let (wrong, next) = match &mut *state {
                SocketState::InetDgram { inbox, rmem, .. } => {
                    let wrong = take_wrong(inbox, rmem).is_some();
                    (wrong, inbox.front().map(|next| next.payload.len()))
                }
                SocketState::Inet6Dgram { inbox, rmem, .. } => {
                    let wrong = take_wrong(inbox, rmem).is_some();
                    (wrong, inbox.front().map(|next| next.payload.len()))
                }
                _ => return None,
            };
            if !wrong {
                return next;
            }
            if next.is_none() {
                // Under the lock of the state, as a receive call does it.
                self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
            }
            drop(state);
            self.count_drop();
            checksum_is_wrong(self.net_ns_id(), false);
        }
    }

    /// `udp_poll`: "Check for false positives due to checksum errors". Only for a socket that
    /// waits, as another one may ask in vain, and not after `SHUT_RD`.
    pub(super) fn check_before_poll(&self) {
        if self.is_inet_dgram()
            && !self.is_nonblock()
            && self.sk_shutdown() & inet_dgram::RCV_SHUTDOWN == 0
        {
            let _ = self.first_packet_length();
        }
    }
}
