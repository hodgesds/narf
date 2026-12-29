// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_ethtool.c
// Modified 2026-12-24: rewritten in Rust over NARF's `NicControl`.
// Linux kernel credits: see LICENSES.md.

//! `ethtool` for the adapter: statistics, rings, queues, interrupt delays,
//! and how flows are spread.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_net::nic::{
    self, Channels, Coalesce, LinkKsettings, LinkSettings, NicControl, Pause, RingBounds,
    RingParam, RxfhSet, Settings, SettingsBounds, Statistic, TxPush,
};
use narf_net::rss::RssConfig;

use crate::adapter::{Adapter, MIN_RING};
use crate::hw::{flow, hash_field, HashFunction, RSS_KEY, RSS_TABLE};
use crate::netdev::{errno, Port, EINVAL, EOPNOTSUPP};

/// `ENA_LLQ_HEADER` and `ENA_LLQ_LARGE_HEADER`.
pub const PUSH_HEADER: u32 = 96;
pub const PUSH_LARGE_HEADER: u32 = 224;

/// `RXH_*`.
const RXH_L2DA: u32 = 1 << 1;
const RXH_IP_SRC: u32 = 1 << 4;
const RXH_IP_DST: u32 = 1 << 5;
const RXH_L4_B_0_1: u32 = 1 << 6;
const RXH_L4_B_2_3: u32 = 1 << 7;
const RXH_MAP: [(u32, u16); 5] = [
    (RXH_L2DA, hash_field::L2_DA),
    (RXH_IP_DST, hash_field::L3_DA),
    (RXH_IP_SRC, hash_field::L3_SA),
    (RXH_L4_B_2_3, hash_field::L4_DP),
    (RXH_L4_B_0_1, hash_field::L4_SP),
];

const NETIF_F_RXCSUM: u64 = 1 << 40;

/// What the driver counts, by Linux's names. A counter for something this
/// driver does not do stays zero, as tools look for the name.
fn software_stats(dev: &Adapter, out: &mut Vec<Statistic>) {
    let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let configured = dev.with_config(|c| usize::from(c.queues));
    for (q, queue) in dev.queues[..dev.rings()].iter().enumerate() {
        let is_xdp = q >= configured;
        let t = queue.tx_stats();
        let kind = if is_xdp { "xdp_tx" } else { "tx" };
        for (name, value) in [
            ("cnt", t.packets),
            ("bytes", t.bytes),
            ("queue_stop", t.stopped),
            ("queue_wakeup", t.woken),
            ("dma_mapping_err", 0),
            ("linearize", 0),
            ("linearize_failed", 0),
            ("napi_comp", t.polls_done),
            ("tx_poll", t.polls),
            ("doorbells", t.doorbells),
            ("prepare_ctx_err", t.invalid),
            ("bad_req_id", t.bad_req_id),
            ("llq_buffer_copy", t.pushed),
            ("missed_tx", t.missed),
            ("unmask_interrupt", t.unmasked),
        ] {
            out.push(Statistic {
                name: format!("queue_{q}_{kind}_{name}"),
                value,
            });
        }
        if is_xdp {
            continue;
        }
        let r = queue.rx_stats();
        let x = &queue.xdp;
        for (name, value) in [
            ("cnt", r.packets),
            ("bytes", r.bytes),
            ("rx_copybreak_pkt", 0),
            ("csum_good", r.csum_good),
            ("refil_partial", r.refill_partial),
            ("csum_bad", r.csum_bad),
            ("page_alloc_fail", 0),
            ("skb_alloc_fail", 0),
            ("dma_mapping_err", 0),
            ("bad_desc_num", r.bad_desc_num),
            ("bad_req_id", r.bad_req_id),
            ("empty_rx_ring", r.empty),
            ("csum_unchecked", r.csum_unchecked),
            ("xdp_aborted", read(&x.aborted)),
            ("xdp_drop", read(&x.drop)),
            ("xdp_pass", read(&x.pass)),
            ("xdp_tx", read(&x.tx)),
            ("xdp_invalid", read(&x.invalid)),
            ("xdp_redirect", read(&x.redirect)),
        ] {
            out.push(Statistic {
                name: format!("queue_{q}_rx_{name}"),
                value,
            });
        }
    }
    let a = &dev.com.stats;
    for (name, counter) in [
        ("aborted_cmd", &a.aborted),
        ("submitted_cmd", &a.submitted),
        ("completed_cmd", &a.completed),
        ("out_of_space", &a.out_of_space),
        ("no_completion", &a.no_completion),
    ] {
        out.push(Statistic {
            name: format!("ena_admin_q_{name}"),
            value: read(counter),
        });
    }
}

fn global_stats(dev: &Adapter) -> Vec<Statistic> {
    let s = &dev.stats;
    [
        ("tx_timeout", &s.tx_timeout),
        ("suspend", &s.suspend),
        ("resume", &s.resume),
        ("wd_expired", &s.wd_expired),
        ("interface_up", &s.interface_up),
        ("interface_down", &s.interface_down),
        ("admin_q_pause", &s.admin_q_pause),
    ]
    .into_iter()
    .map(|(name, c)| Statistic {
        name: name.to_string(),
        value: c.load(Ordering::Relaxed),
    })
    .collect()
}

/// `ena_dump_stats_ex` into a buffer: what goes into the area the device
/// shows whoever looks into a broken instance.
pub fn debug_text(dev: &Adapter) -> String {
    let mut stats = global_stats(dev);
    software_stats(dev, &mut stats);
    let mut text = String::new();
    for s in stats {
        let _ = writeln!(text, "{} {}", s.name, s.value);
    }
    text
}

/// The device's name for a kind of traffic. `Err` as `ena_get_rss_hash`.
fn flow_of(flow_type: u8) -> Result<usize, i32> {
    match u32::from(flow_type) {
        nic::TCP_V4_FLOW => Ok(flow::TCP4),
        nic::UDP_V4_FLOW => Ok(flow::UDP4),
        nic::TCP_V6_FLOW => Ok(flow::TCP6),
        nic::UDP_V6_FLOW => Ok(flow::UDP6),
        nic::IPV4_FLOW => Ok(flow::IP4),
        nic::IPV6_FLOW => Ok(flow::IP6),
        nic::ETHER_FLOW => Ok(flow::NOT_IP),
        // SCTP, and AH and ESP together, over IPv4 and IPv6.
        3 | 4 | 7 | 8 => Err(EOPNOTSUPP),
        _ => Err(EINVAL),
    }
}

/// A ring size as the driver takes it (`ena_set_ringparam`).
fn ring_size(asked: u32) -> u32 {
    1 << asked.max(MIN_RING).ilog2()
}

impl Port {
    /// The rings, with the push mode, as `ena_set_ringparam` has it.
    fn resize(&self, ring: RingParam, large: bool) -> Result<(), i32> {
        let (tx, rx) = (ring_size(ring.tx_pending), ring_size(ring.rx_pending));
        let same = self
            .dev
            .with_config(|c| c.tx == tx && c.rx == rx && c.large_llq == large);
        if same {
            return Ok(());
        }
        let r = self.dev.resize(tx, rx, large).map_err(errno);
        self.publish();
        r
    }
}

impl NicControl for Port {
    fn settings(&self) -> Result<Settings, i32> {
        let link = self.dev.link_info();
        Ok(self.dev.with_config(|c| Settings {
            rx_entries: c.rx,
            tx_entries: c.tx,
            channels: c.queues,
            coalesce_us: c.rx_usecs,
            rss: RssConfig {
                key: c.rss.key.to_vec(),
                indirection: c.rss.table.to_vec(),
            },
            link: LinkSettings {
                advertised: 0,
                autoneg: link.is_some_and(|l| l.autoneg),
                speed_mbps: link.map_or(0, |l| l.speed_mbps),
                full_duplex: true,
            },
            pause: Pause::default(),
            eee: false,
            wake: 0,
        }))
    }
    fn bounds(&self) -> SettingsBounds {
        let shape = self.dev.shape();
        let ring = |max| RingBounds {
            min: MIN_RING.min(max),
            max,
            multiple: 1,
        };
        SettingsBounds {
            max_queues: shape.max_queues,
            rx_ring: ring(shape.max_rx),
            tx_ring: ring(shape.max_tx),
            coalesce_max: shape.delay_unit.map_or(0, |u| u32::from(u) * 0x7FFF),
            rss_key_len: RSS_KEY as u16,
            rss_indirection_len: RSS_TABLE as u16,
            link_modes: 0,
            forced_link_modes: 0,
            forced_rejects_eee: false,
            wake_modes: 0,
            other_channels: Some(0),
        }
    }
    fn supported_link_modes(&self) -> u32 {
        0
    }
    fn permanent_mac(&self) -> Result<[u8; 6], i32> {
        Ok(self.dev.mac)
    }

    /// `ena_get_ethtool_stats`.
    fn statistics(&self) -> Result<Vec<Statistic>, i32> {
        let mut out = global_stats(&self.dev);
        let attr = self.dev.shape().attr;
        if attr.has_eni_stats() {
            let values = match self.dev.enter() {
                Ok(_gate) => self.dev.com.eni_stats(&attr).unwrap_or_default(),
                Err(_) => Default::default(),
            };
            for (what, value) in ["bw_in", "bw_out", "pps", "conntrack", "linklocal"]
                .into_iter()
                .zip(values)
            {
                out.push(Statistic {
                    name: format!("{what}_allowance_exceeded"),
                    value,
                });
            }
        }
        software_stats(&self.dev, &mut out);
        Ok(out)
    }

    /// `ena_get_link_ksettings`.
    fn link_ksettings(&self) -> Result<LinkKsettings, i32> {
        self.dev.refresh_link();
        let link = self.dev.link_info().ok_or(EOPNOTSUPP)?;
        Ok(LinkKsettings {
            supported: if link.autoneg {
                1 << nic::ETHTOOL_LINK_MODE_AUTONEG
            } else {
                0
            },
            autoneg: link.autoneg,
            speed_mbps: Some(link.speed_mbps),
            full_duplex: Some(true),
            ..LinkKsettings::default()
        })
    }

    // ── interrupt delays ──────────────────────────────────────────────

    fn coalesce_supported(&self) -> Option<u32> {
        Some(nic::ETHTOOL_COALESCE_USECS | nic::ETHTOOL_COALESCE_USE_ADAPTIVE_RX)
    }
    fn coalesce(&self) -> Result<Coalesce, i32> {
        self.dev.shape().delay_unit.ok_or(EOPNOTSUPP)?;
        Ok(self.dev.with_config(|c| Coalesce {
            rx_usecs: c.rx_usecs,
            tx_usecs: c.tx_usecs,
            ..Coalesce::default()
        }))
    }
    /// `ena_set_coalesce`: kept in the device's unit, so what it rounds off
    /// is not reported back.
    fn set_coalesce(&self, c: Coalesce) -> Result<(), i32> {
        let unit = u32::from(self.dev.shape().delay_unit.ok_or(EOPNOTSUPP)?);
        let _gate = self
            .dev
            .adjust(|config| {
                config.rx_usecs = c.rx_usecs / unit * unit;
                config.tx_usecs = c.tx_usecs / unit * unit;
            })
            .map_err(errno)?;
        self.dev.apply_delays();
        Ok(())
    }
    fn adaptive_rx(&self) -> bool {
        self.dev.with_config(|c| c.adaptive)
    }
    fn set_adaptive_rx(&self, on: bool) -> Result<(), i32> {
        let _gate = self.dev.adjust(|c| c.adaptive = on).map_err(errno)?;
        self.dev.apply_delays();
        Ok(())
    }

    // ── rings and queues ──────────────────────────────────────────────

    fn set_ringparam(&self, ring: RingParam) -> Result<(), i32> {
        self.resize(ring, self.dev.with_config(|c| c.large_llq))
    }
    fn tx_push(&self) -> Option<TxPush> {
        let shape = self.dev.shape();
        Some(match shape.llq {
            Some(layout) => TxPush {
                on: true,
                len: layout.max_header() as u32,
                max: if shape.large_llq {
                    PUSH_LARGE_HEADER
                } else {
                    PUSH_HEADER
                },
            },
            None => TxPush::default(),
        })
    }
    fn set_ringparam_push(&self, ring: RingParam, push: TxPush) -> Result<(), i32> {
        let on = self.dev.shape().llq.is_some();
        if push.on != on {
            return Err(EINVAL);
        }
        let large = match push.len {
            0 => self.dev.with_config(|c| c.large_llq),
            _ if !on => return Err(EOPNOTSUPP),
            PUSH_HEADER => false,
            PUSH_LARGE_HEADER => true,
            _ => return Err(EINVAL),
        };
        self.resize(ring, large)
    }

    /// `ena_set_channels`.
    fn set_channels(&self, ch: Channels) -> Result<(), i32> {
        if ch.rx_count != 0 || ch.tx_count != 0 {
            return Err(EINVAL);
        }
        // `ena_xdp_allowed` and the rest: the adapter checks.
        let queues = u16::try_from(ch.combined_count).map_err(|_| EINVAL)?;
        if queues == self.dev.with_config(|c| c.queues) {
            return Ok(());
        }
        let name = self.name();
        let r = self
            .dev
            .reconfigure(|c| {
                c.queues = queues;
                // A table the user wrote does not reach past the queues left:
                // the core checked.
                if narf_net::ethtool::rss_indir_user_size(name) == 0 {
                    c.rss.spread(queues);
                }
            })
            .map_err(errno);
        self.features_changed();
        self.publish();
        r
    }

    // ── spreading flows ───────────────────────────────────────────────

    fn rss_supported(&self) -> bool {
        self.dev.shape().attr.has_indirection()
    }
    fn rss_hash_function(&self) -> u8 {
        match self.dev.with_config(|c| c.rss.function) {
            HashFunction::Toeplitz => nic::ETH_RSS_HASH_TOP,
            HashFunction::Crc32 => nic::ETH_RSS_HASH_CRC32,
        }
    }
    /// `ena_set_rxfh`.
    fn set_rxfh(&self, rxfh: &RxfhSet<'_>) -> Result<(), i32> {
        let function = match rxfh.hfunc {
            nic::ETH_RSS_HASH_NO_CHANGE => None,
            nic::ETH_RSS_HASH_TOP => Some(HashFunction::Toeplitz),
            nic::ETH_RSS_HASH_CRC32 => Some(HashFunction::Crc32),
            _ => return Err(EOPNOTSUPP),
        };
        self.dev
            .set_rss(|rss| {
                for (slot, q) in rss.table.iter_mut().zip(rxfh.indir.unwrap_or(&[])) {
                    *slot = *q as u8;
                }
                if let Some(key) = rxfh.key.filter(|k| k.len() == RSS_KEY) {
                    rss.key.copy_from_slice(key);
                }
                rss.function = function.unwrap_or(rss.function);
            })
            .map_err(errno)
    }
    /// `ena_get_rss_hash`.
    fn rxfh_fields(&self, flow_type: u8) -> Result<u32, i32> {
        let kind = flow_of(flow_type)?;
        if !self.dev.shape().attr.has_hash_fields() {
            return Err(EOPNOTSUPP);
        }
        let fields = self.dev.with_config(|c| c.rss.fields[kind]);
        Ok(RXH_MAP
            .iter()
            .filter(|(_, f)| fields & f != 0)
            .fold(0, |bits, (rxh, _)| bits | rxh))
    }
    /// `ena_set_rss_hash`.
    fn set_rxfh_fields(&self, flow_type: u8, bits: u32) -> Result<(), i32> {
        let kind = flow_of(flow_type)?;
        let fields = RXH_MAP
            .iter()
            .filter(|(rxh, _)| bits & rxh != 0)
            .fold(0, |fields, (_, f)| fields | f);
        self.dev
            .set_rss(|rss| rss.fields[kind] = fields)
            .map_err(errno)
    }

    /// Checksums of received frames are the stack's to believe or not.
    fn set_features(&self, features: u64, changed: u64) -> Result<(), i32> {
        if changed & NETIF_F_RXCSUM != 0 {
            let on = features & NETIF_F_RXCSUM != 0;
            self.dev
                .adjust(|c| c.rx_checksum = on)
                .map(drop)
                .map_err(errno)?;
        }
        Ok(())
    }
    fn device_present(&self) -> bool {
        !self.dev.removed.load(Ordering::Acquire)
    }
}
