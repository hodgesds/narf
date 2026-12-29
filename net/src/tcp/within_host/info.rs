// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (tcp_get_info), net/ipv4/tcp_input.c
// (tcp_rtt_estimator, tcp_update_pacing_rate), net/ipv4/tcp_output.c
// (__tcp_transmit_skb) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What TCP_INFO says of an end of a connection within the host.
//!
//! No segment is lost, and no more of them are on the way than the first congestion window
//! allows, so that the congestion state stays as it began. The round trip is that of the
//! handshake.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use super::rate::{Clock, Rate};
use super::{End, DELACK_NS, MS, RTO_NS};
use crate::sock_tstamp::{Reported, TcpOptStats};
use crate::tcp::core::TcpInfoSnapshot;

/// `TCP_INIT_CWND`.
pub(super) const INIT_CWND: u32 = 10;
/// `TCP_INFINITE_SSTHRESH`.
const INFINITE_SSTHRESH: u32 = 0x7fff_ffff;

/// What one side has sent and received so far.
#[derive(Debug, Default)]
pub(super) struct Traffic {
    pub(super) segs_out: AtomicU32,
    pub(super) segs_in: AtomicU32,
    pub(super) data_segs_out: AtomicU32,
    pub(super) data_segs_in: AtomicU32,
    pub(super) bytes_sent: AtomicU64,
    /// `lsndtime`: when it sent data last, or was connected.
    pub(super) sent_ns: AtomicU64,
    /// `rcv_tstamp`: when it had an ACK last.
    pub(super) acked_ns: AtomicU64,
    pub(super) rate: Rate,
    /// `TCP_CHRONO_BUSY`: it has data that is not sent or not acknowledged.
    pub(super) busy: Clock,
    /// `TCP_CHRONO_RWND_LIMITED`: the other side has no room for that.
    pub(super) no_room: Clock,
}

/// `struct tcp_info` of an end, but for what the socket layer knows: the state and what
/// waits to be read.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub tcb: TcpInfoSnapshot,
    pub last_data_sent_ms: u32,
    pub last_data_recv_ms: u32,
    pub last_ack_recv_ms: u32,
    /// Bytes a second, before SO_MAX_PACING_RATE.
    pub pacing_rate: u64,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub data_segs_out: u32,
    pub data_segs_in: u32,
    pub min_rtt_us: u32,
    pub delivered: u32,
    /// Bytes a second, and whether the program sent less than could go.
    pub delivery_rate: u64,
    pub is_app_limited: bool,
    pub busy_us: u64,
    pub rwnd_limited_us: u64,
}

impl End {
    /// `tcp_get_info` at `now` (nanoseconds).
    pub fn info(&self, now: u64) -> Info {
        let connection = &*self.connection;
        connection.run_timers(now);
        let (side, other) = (self.side(), self.other());
        let (own, theirs) = (&side.traffic, &other.traffic);
        let (window_scaling, timestamps, sack) = connection.options;
        let scale = match window_scaling {
            true => connection.ctl.window_scale(),
            false => 0,
        };
        let bits = [(timestamps, 1u8), (sack, 2), (window_scaling, 4)];
        let options = bits.into_iter().filter(|(on, _)| *on);
        let mss = self.mss();
        let rtt = connection.rtt_us.load(Relaxed);
        let unacked = other.unacked.load(Relaxed);
        let on_the_way = unacked.div_ceil(mss);
        let sent = own.bytes_sent.load(Relaxed);
        let data_segs_out = own.data_segs_out.load(Relaxed);
        let fins = [side, other].map(|side| u64::from(side.finished.load(Relaxed)));
        // The SYN counts for the end that sent it alone, since a request had the other one's.
        let syn = u64::from(self.at == 0);
        let since = |then: u64| u32::try_from(now.saturating_sub(then) / MS).unwrap_or(u32::MAX);
        let connected = connection.connected_ns.load(Relaxed);
        let received = side.received_ns.load(Relaxed);
        let window = side.window.load(Relaxed);
        Info {
            tcb: TcpInfoSnapshot {
                state: 0,
                ca_state: 0,
                retransmits: 0,
                probes: 0,
                // "It is alive without keepalive": each probe for room was answered.
                backoff: side
                    .probes
                    .load(Relaxed)
                    .min(connection.ctl.retries2.unsigned()) as u8,
                options: options.map(|(_, bit)| bit).sum(),
                snd_wscale: scale,
                rcv_wscale: scale,
                rto_us: ((RTO_NS / 1000) as u32 + rtt).div_ceil(1000) * 1000,
                ato_us: match received {
                    0 => 0,
                    _ => (DELACK_NS / 1000) as u32,
                },
                snd_mss: mss,
                rcv_mss: side.rcv_mss.load(Relaxed),
                unacked: on_the_way,
                pmtu: connection.mtu(),
                rtt_us: rtt,
                // `tp->mdev_us >> 2`, which starts as twice the round trip.
                rttvar_us: rtt / 2,
                snd_ssthresh: INFINITE_SSTHRESH,
                snd_cwnd: INIT_CWND,
                advmss: side.advmss,
                reordering: connection.ctl.reordering.unsigned(),
                rcv_space: 0,
                total_retrans: 0,
                notsent_bytes: side.unsent.load(Relaxed),
                snd_wnd: other.window.load(Relaxed),
                rcv_wnd: window,
                rcv_ssthresh: window,
            },
            last_data_sent_ms: since(own.sent_ns.load(Relaxed).max(connected)),
            last_data_recv_ms: since(received.max(connected)),
            last_ack_recv_ms: since(own.acked_ns.load(Relaxed).max(connected)),
            // `tcp_update_pacing_rate` in slow start.
            pacing_rate: own.rate.paced().unwrap_or_else(|| {
                u64::from(mss)
                    * 10_000
                    * u64::from(connection.ctl.pacing_ss_ratio.unsigned())
                    * u64::from(INIT_CWND.max(on_the_way))
                    / u64::from(rtt.max(1))
            }),
            bytes_acked: syn + sent.saturating_sub(u64::from(unacked)) + fins[0],
            bytes_received: theirs.bytes_sent.load(Relaxed) + fins[1],
            bytes_sent: sent,
            segs_out: own.segs_out.load(Relaxed),
            segs_in: own.segs_in.load(Relaxed),
            data_segs_out,
            data_segs_in: own.data_segs_in.load(Relaxed),
            min_rtt_us: rtt,
            delivered: (1 + data_segs_out).saturating_sub(on_the_way),
            delivery_rate: own.rate.of(mss),
            is_app_limited: own.rate.is_app_limited(),
            busy_us: own.busy.us(now),
            rwnd_limited_us: own.no_room.us(now),
        }
    }

    /// `tcp_get_timestamping_opt_stats` at `now` (nanoseconds), for a segment and an ACK of
    /// which is `reported` that. SO_MAX_PACING_RATE is `most`.
    pub fn opt_stats(&self, now: u64, most: u64, reported: Reported) -> TcpOptStats {
        let info = self.info(now);
        let unsent = info.tcb.notsent_bytes;
        TcpOptStats {
            busy_us: info.busy_us,
            rwnd_limited_us: info.rwnd_limited_us,
            data_segs_out: info.data_segs_out.into(),
            pacing_rate: info.pacing_rate.min(most),
            delivery_rate: info.delivery_rate,
            delivery_rate_app_limited: info.is_app_limited.into(),
            snd_cwnd: info.tcb.snd_cwnd,
            reordering: info.tcb.reordering,
            min_rtt_us: info.min_rtt_us,
            snd_ssthresh: info.tcb.snd_ssthresh,
            delivered: info.delivered,
            sndq_size: unsent + self.other().unacked.load(Relaxed),
            bytes_sent: info.bytes_sent,
            srtt_us: info.tcb.rtt_us,
            bytes_notsent: unsent,
            edt_ns: reported.edt_ns,
            ack_ttl: reported.ack_ttl,
            // No segment is lost or late, and none has another way.
            ..TcpOptStats::default()
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_scheduler::narf_time::monotonic_ns;

    use super::*;

    /// `tcp_get_info` of both ends: what they have sent, received and acknowledged.
    fn tcp_info_within_the_host() -> TestResult {
        const NET: u64 = 0x7769_746c;
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, [0; 2]);
        end.opened();
        other.established();
        other.accepted();
        let now = monotonic_ns();
        let (info, theirs) = (end.info(now), other.info(now));
        // The SYN and the ACK, and the SYN-ACK.
        kt_assert_eq!((info.segs_out, info.segs_in), (2, 1));
        kt_assert_eq!((theirs.segs_out, theirs.segs_in), (0, 2));
        kt_assert_eq!((info.bytes_acked, theirs.bytes_acked), (1, 0));
        kt_assert_eq!(info.tcb.snd_cwnd, 10);
        kt_assert_eq!(info.tcb.snd_ssthresh, 0x7fff_ffff);
        kt_assert_eq!(info.tcb.options, 7);
        kt_assert!(
            info.tcb.rtt_us != 0 && info.pacing_rate != 0,
            "no round trip"
        );
        // Two segments of half a window, which are acknowledged at once.
        end.sent(65_536, false);
        let now = monotonic_ns() + 5 * MS;
        let (info, theirs) = (end.info(now), other.info(now));
        kt_assert_eq!((info.data_segs_out, theirs.data_segs_in), (2, 2));
        kt_assert_eq!((info.segs_out, info.segs_in), (4, 2));
        kt_assert_eq!((info.bytes_sent, info.bytes_acked), (65_536, 65_537));
        kt_assert_eq!(theirs.bytes_received, 65_536);
        kt_assert_eq!((info.tcb.unacked, info.delivered), (0, 3));
        kt_assert_eq!((info.tcb.ato_us, theirs.tcb.ato_us), (0, 40_000));
        kt_assert_eq!(theirs.tcb.rcv_mss, 32_768);
        kt_assert!(
            info.last_data_sent_ms >= 5,
            "the time of the last data is wrong"
        );
        // An answer that waits for its ACK, and what waits for more.
        other.sent(100, false);
        other.set_cork(true);
        other.sent(100, false);
        let theirs = other.info(monotonic_ns());
        kt_assert_eq!(theirs.bytes_sent, 100);
        kt_assert_eq!(theirs.tcb.notsent_bytes, 100);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", tcp_info_within_the_host);
}
