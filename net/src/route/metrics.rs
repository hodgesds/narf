// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/metrics.c (ip_metrics_convert),
// net/core/rtnetlink.c (rtnetlink_put_metrics), net/ipv4/fib_semantics.c
// (fib_metrics_match), include/net/dst.h (dst_metric_locked), include/net/route.h
// (ip4_dst_hoplimit), net/ipv6/ip6_output.c (ip6_dst_hoplimit) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The metrics of a route (RTA_METRICS): what whoever made it knows of the path, for
//! the connections that take it. A route of either address family has them.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::errno::EINVAL;
use narf_lib::sysctl::tcp::{congestion_control_by_name, CONGESTION_CONTROLS};
use narf_lib::tcb_arena::TcbArc;

use crate::netlink_route::{push_rtattr, RTA_METRICS};

/// The attributes in RTA_METRICS, `RTAX_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Metric {
    /// A bit for each of the others: a connection keeps to that value instead of
    /// finding out its own.
    Lock = 1,
    Mtu = 2,
    Window = 3,
    /// In eighths of a millisecond (`tcp_metrics` of old kernels, and iproute2).
    Rtt = 4,
    /// In quarters of a millisecond.
    RttVar = 5,
    SsThresh = 6,
    Cwnd = 7,
    AdvMss = 8,
    Reordering = 9,
    HopLimit = 10,
    InitCwnd = 11,
    Features = 12,
    RtoMin = 13,
    InitRwnd = 14,
    QuickAck = 15,
    CcAlgo = 16,
    FastOpenNoCookie = 17,
}

/// `RTAX_MAX`.
const COUNT: usize = Metric::FastOpenNoCookie as usize;
/// `RTAX_FEATURE_MASK`.
const FEATURES: u32 = 0x1f;
/// `TCP_CA_NAME_MAX`.
const NAME_MAX: usize = 16;

/// The value of each [`Metric`]; 0 is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics([u32; COUNT]);

/// The attributes in `raw`, each its type and its value (`nla_for_each_attr`).
fn attributes(raw: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut rest = raw;
    core::iter::from_fn(move || {
        let &[a, b, c, d, ..] = rest else {
            return None;
        };
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let value = rest.get(4..len)?;
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        let kind = u16::from_ne_bytes([c, d]) & 0x3fff;
        Some((usize::from(kind), value))
    })
}

/// `tcp_ca_get_key_by_name`: the number of an algorithm, 0 for one that is not there.
fn algorithm(name: &[u8]) -> u32 {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    let name = core::str::from_utf8(&name[..end.min(NAME_MAX - 1)]).ok();
    name.and_then(congestion_control_by_name)
        .map_or(0, |at| at as u32 + 1)
}

impl Metrics {
    /// `ip_metrics_convert`: those in the value of RTA_METRICS.
    pub(crate) fn parse(raw: &[u8], msg: &mut Option<&'static str>) -> Result<Self, i32> {
        let mut refuse = |text: &'static str| {
            *msg = Some(text);
            Err(EINVAL as i32)
        };
        let mut metrics = Self::default();
        for (kind, value) in attributes(raw).filter(|(kind, _)| *kind != 0) {
            if kind > COUNT {
                return refuse("Invalid metric type");
            }
            let given = if kind == Metric::CcAlgo as usize {
                match algorithm(value) {
                    0 => return refuse("Unknown tcp congestion algorithm"),
                    key => key,
                }
            } else {
                let Ok(value) = <[u8; 4]>::try_from(value) else {
                    return refuse("Invalid attribute in metrics");
                };
                u32::from_ne_bytes(value)
            };
            if kind == Metric::Features as usize && given & !FEATURES != 0 {
                return refuse("Unknown flag set in feature mask in metrics attribute");
            }
            let most = match kind {
                k if k == Metric::AdvMss as usize => 65_535 - 40,
                k if k == Metric::Mtu as usize => 65_535 - 15,
                k if k == Metric::HopLimit as usize => 255,
                _ => u32::MAX,
            };
            metrics.0[kind - 1] = given.min(most);
        }
        Ok(metrics)
    }

    /// `fib_metrics_match`: whether they have every value that the RTA_METRICS `raw` of
    /// an RTM_DELROUTE names.
    pub(crate) fn matches(&self, raw: &[u8]) -> bool {
        attributes(raw)
            .filter(|(kind, _)| *kind != 0)
            .all(|(kind, value)| {
                let asked = if kind == Metric::CcAlgo as usize {
                    Some(algorithm(value))
                } else {
                    <[u8; 4]>::try_from(value).ok().map(u32::from_ne_bytes)
                };
                asked.is_some() && self.0.get(kind - 1).copied() == asked
            })
    }

    /// `rtnetlink_put_metrics`: add RTA_METRICS to the message `body`, if there are any.
    pub(crate) fn push(&self, body: &mut Vec<u8>) {
        let mut nest = Vec::new();
        for (at, &value) in self.0.iter().enumerate().filter(|(_, value)| **value != 0) {
            let kind = at as u16 + 1;
            if kind != Metric::CcAlgo as u16 {
                push_rtattr(&mut nest, kind, &value.to_ne_bytes());
            } else if let Some(name) = CONGESTION_CONTROLS.get(value as usize - 1) {
                let name: Vec<u8> = name.bytes().chain([0]).collect();
                push_rtattr(&mut nest, kind, &name);
            }
        }
        if !nest.is_empty() {
            push_rtattr(body, RTA_METRICS, &nest);
        }
    }

    /// `dst_metric_raw`: 0 is none.
    pub fn get(&self, metric: Metric) -> u32 {
        self.0[metric as usize - 1]
    }

    pub fn set(&mut self, metric: Metric, value: u32) {
        self.0[metric as usize - 1] = value;
    }

    /// `dst_metric_locked`.
    pub fn is_locked(&self, metric: Metric) -> bool {
        self.get(Metric::Lock) & (1 << metric as u16) != 0
    }

    /// Those that count for each packet.
    pub(crate) fn for_packets(&self, by_gateway: bool) -> PacketMetrics {
        // `ip_metrics_convert` bounds both.
        PacketMetrics {
            mtu: self.get(Metric::Mtu) as u16,
            hop_limit: self.get(Metric::HopLimit) as u8,
            mtu_locked: self.is_locked(Metric::Mtu),
            by_gateway,
        }
    }

    /// The algorithm that connections of the route have (`tcp_ca_dst_init`).
    pub fn congestion_control(&self) -> Option<&'static str> {
        let at = (self.get(Metric::CcAlgo) as usize).checked_sub(1)?;
        CONGESTION_CONTROLS.get(at).copied()
    }
}

/// What a route says for the header and the length of each packet that takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketMetrics {
    /// `RTAX_MTU`, 0 for none.
    mtu: u16,
    /// `RTAX_HOPLIMIT`, 0 for none.
    hop_limit: u8,
    /// `dst_metric_locked(dst, RTAX_MTU)`.
    pub mtu_locked: bool,
    /// `rt_uses_gateway`.
    pub by_gateway: bool,
}

impl PacketMetrics {
    /// `dst_metric_raw(dst, RTAX_MTU)`.
    pub fn mtu(&self) -> Option<u32> {
        (self.mtu != 0).then_some(u32::from(self.mtu))
    }

    /// `ip4_dst_hoplimit`: the TTL of the packets that namespace `net_ns_id` sends by the
    /// route.
    pub fn ttl(&self, net_ns_id: u64) -> u8 {
        self.hop_limit()
            .unwrap_or_else(|| crate::ip_sysctl::default_ttl(net_ns_id))
    }

    /// `dst_metric_raw(dst, RTAX_HOPLIMIT)`.
    pub fn hop_limit(&self) -> Option<u8> {
        (self.hop_limit != 0).then_some(self.hop_limit)
    }

    /// `ip6_dst_hoplimit`: the hop limit of the packets that go by the route out of
    /// `device`.
    pub fn hop_limit6(&self, net_ns_id: u64, device: &str) -> u8 {
        self.hop_limit()
            .unwrap_or_else(|| crate::ipv6::conf::hop_limit(net_ns_id, device))
    }
}

/// A route of IPv6 has had one of [`PacketMetrics`] since the boot. Until then no packet
/// looks for them.
static FOR_PACKETS: AtomicBool = AtomicBool::new(false);

/// Whether some route has metrics that count for each packet.
#[inline]
pub(crate) fn count_for_packets() -> bool {
    FOR_PACKETS.load(Ordering::Relaxed)
}

/// The metrics as a route holds them (`struct dst_metrics`): copies of the route share
/// them, and most routes have none (`dst_default_metrics`).
#[derive(Clone, Debug, Default)]
pub(crate) struct Held(Option<TcbArc<Metrics>>);

impl Held {
    pub(crate) fn get(&self) -> Metrics {
        self.0.as_deref().copied().unwrap_or_default()
    }

    /// [`Metrics::get`].
    #[inline]
    pub(crate) fn metric(&self, metric: Metric) -> u32 {
        self.0.as_deref().map_or(0, |held| held.get(metric))
    }

    /// Those for each packet of a route through a gateway, or to a neighbour.
    #[inline]
    pub(crate) fn for_packets(&self, by_gateway: bool) -> PacketMetrics {
        let of = |held: &TcbArc<Metrics>| held.for_packets(by_gateway);
        self.0.as_ref().map_or_else(Default::default, of)
    }
}

impl From<Metrics> for Held {
    fn from(metrics: Metrics) -> Self {
        if metrics.for_packets(false) != PacketMetrics::default() {
            FOR_PACKETS.store(true, Ordering::Relaxed);
        }
        Self((metrics != Metrics::default()).then(|| TcbArc::new(metrics)))
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    /// One attribute with a number.
    fn number(kind: u16, value: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        push_rtattr(&mut raw, kind, &value.to_ne_bytes());
        raw
    }

    /// `ip_metrics_convert` and `rtnetlink_put_metrics`: what a request names is held
    /// within its bounds and shown again, and a request that names something else is
    /// refused.
    fn metrics_are_taken_and_shown() -> TestResult {
        let mut raw = [number(1, 1 << 7), number(7, 20), number(8, 70_000)].concat();
        push_rtattr(&mut raw, 16, b"bbr\0");
        let mut msg = None;
        let metrics = Metrics::parse(&raw, &mut msg).unwrap_or_default();
        kt_assert!(
            metrics.is_locked(Metric::Cwnd) && !metrics.is_locked(Metric::SsThresh),
            "RTAX_LOCK does not lock the metric it names"
        );
        kt_assert_eq!(metrics.get(Metric::Cwnd), 20);
        kt_assert_eq!(metrics.get(Metric::AdvMss), 65_495);
        kt_assert_eq!(metrics.congestion_control(), Some("bbr"));
        let mut shown = Vec::new();
        metrics.push(&mut shown);
        kt_assert!(
            shown[2..4] == RTA_METRICS.to_ne_bytes(),
            "the metrics are not in RTA_METRICS"
        );
        kt_assert_eq!(
            Metrics::parse(&shown[4..], &mut msg).unwrap_or_default(),
            metrics
        );
        kt_assert_eq!(msg, None);
        let mut none = Vec::new();
        Metrics::default().push(&mut none);
        kt_assert!(none.is_empty(), "a route without metrics shows some");
        for raw in [
            number(18, 1),
            number(12, 0x20),
            number(16, 1),
            [6, 0, 7, 0, 1, 0].into(),
        ] {
            kt_assert!(
                Metrics::parse(&raw, &mut None).is_err(),
                "a metric that Linux refuses was taken"
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("net/route/metrics", metrics_are_taken_and_shown);

    /// `fib_metrics_match`: a delete names some of the metrics, or none.
    fn a_delete_matches_the_metrics_it_names() -> TestResult {
        let mut metrics = Metrics::default();
        metrics.set(Metric::Cwnd, 20);
        metrics.set(Metric::SsThresh, 30);
        kt_assert!(metrics.matches(&[]), "no metric named is any");
        kt_assert!(metrics.matches(&number(7, 20)), "the right metric named");
        kt_assert!(!metrics.matches(&number(7, 21)), "another value named");
        kt_assert!(!metrics.matches(&number(9, 3)), "a metric it has not");
        kt_assert!(!metrics.matches(&number(18, 0)), "no metric at all");
        TestResult::Pass
    }
    kernel_test_in!("net/route/metrics", a_delete_matches_the_metrics_it_names);
}
