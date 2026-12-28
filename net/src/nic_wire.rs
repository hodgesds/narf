// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared native/module adapter for single-queue RTL8125 controls.
use crate::{iface, nic, nic_protocol as p};
use alloc::{string::ToString, vec, vec::Vec};

/// Transport validates lifetime and holds runtime power before entering the
/// driver. Its callback must not retain the borrowed buffer.
pub trait Transport: core::fmt::Debug + Send + Sync {
    fn request(&self, op: u32, data: &mut [u8]) -> nic::Result<()>;
}
#[derive(Debug)]
pub struct Control<T: Transport>(pub T);
#[path = "nic_wire_tests.rs"]
mod tests;
impl<T: Transport> Control<T> {
    fn state(&self) -> nic::Result<[u8; p::STATE_LEN]> {
        let mut b = [0; p::STATE_LEN];
        self.0.request(p::GET, &mut b)?;
        Ok(b)
    }
}
impl<T: Transport> iface::DeviceControl for Control<T> {
    fn configure(&self, c: &iface::DeviceConfig) -> Result<(), i32> {
        // Longer lists do not go through the transport: every group then, and the
        // stack asks for promiscuous mode if a unicast address is among them.
        let whole = c.addresses.len() <= 4096;
        let addresses: &[iface::HwAddr] = if whole { &c.addresses } else { &[] };
        let mut b = vec![0; 16 + addresses.len() * 8];
        p::put(&mut b, 0, c.mtu);
        b[4..10].copy_from_slice(&c.mac);
        b[10] = u8::from(c.promiscuous);
        b[11] = u8::from(c.all_multicast || !whole);
        for (slot, addr) in b[16..].chunks_exact_mut(8).zip(addresses) {
            slot[..6].copy_from_slice(&addr.addr);
            slot[6] = u8::from(addr.unicast);
        }
        self.0.request(p::CONFIGURE, &mut b).map_err(|e| -e)
    }
    fn nic(&self) -> Option<&dyn nic::NicControl> {
        Some(self)
    }
}
impl<T: Transport> nic::NicControl for Control<T> {
    fn pause_status(&self) -> nic::Result<nic::Pause> {
        let b = self.state()?;
        let status = p::get(&b, 40);
        Ok(nic::Pause {
            autoneg: p::get(&b, 4) & p::AN != 0,
            rx: status & 4 != 0,
            tx: status & 8 != 0,
        })
    }
    fn registers_version(&self) -> u32 {
        0
    }
    fn channels_supported(&self) -> bool {
        false
    }
    fn fixed_rings(&self) -> Option<(u32, u32)> {
        Some((256, 256))
    }
    fn rss_supported(&self) -> bool {
        false
    }
    fn coalesce(&self) -> nic::Result<nic::Coalesce> {
        Err(95)
    }
    fn eee_supported_modes(&self) -> u32 {
        self.state()
            .map(|b| {
                if p::get(&b, 44) & 0x7cf == 0x609 {
                    0x18
                } else {
                    0x38
                }
            })
            .unwrap_or(0)
    }
    fn eee_tx_lpi_timer(&self) -> nic::Result<u32> {
        let b = self.state()?;
        let speed = p::get(&b, 8);
        Ok(if speed == 0 {
            0
        } else {
            (p::get(&b, 16) + 14 + 32) * 8 / speed
        })
    }
    fn set_eee(&self, eee: nic::KeeeSet) -> nic::Result<()> {
        let mut b = self.state()?;
        let flags = (p::get(&b, 4) & !(p::EEE | 64))
            | if eee.eee_enabled { p::EEE } else { 0 }
            | if eee.tx_lpi_enabled { 64 } else { 0 };
        p::put(&mut b, 4, flags);
        let advertised = nic::link_modes_from_ethtool(eee.advertised);
        if nic::link_modes_to_ethtool(advertised) != eee.advertised {
            return Err(22);
        }
        if advertised != 0 {
            p::put(&mut b, 28, advertised);
        }
        self.0.request(p::SET, &mut b)
    }
    fn settings(&self) -> nic::Result<nic::Settings> {
        let b = self.state()?;
        let f = p::get(&b, 4);
        Ok(nic::Settings {
            rx_entries: 256,
            tx_entries: 256,
            channels: 1,
            coalesce_us: 0,
            rss: crate::rss::RssConfig::standard(1, 128),
            link: nic::LinkSettings {
                advertised: p::get(&b, 0),
                autoneg: f & p::AN != 0,
                speed_mbps: p::get(&b, 8),
                full_duplex: f & p::FULL != 0,
            },
            pause: nic::Pause {
                autoneg: f & p::PAUSE_AN != 0,
                rx: f & p::PAUSE_RX != 0,
                tx: f & p::PAUSE_TX != 0,
            },
            eee: f & p::EEE != 0,
            wake: p::get(&b, 12),
        })
    }
    fn set_settings(&self, s: nic::Settings) -> nic::Result<()> {
        if s.rx_entries != 256
            || s.tx_entries != 256
            || s.channels != 1
            || s.coalesce_us != 0
            || s.rss != crate::rss::RssConfig::standard(1, 128)
        {
            return Err(95);
        }
        let mut b = self.state()?;
        p::put(&mut b, 0, s.link.advertised);
        let tx_lpi = p::get(&b, 4) & 64;
        p::put(
            &mut b,
            4,
            (u32::from(s.link.autoneg) * p::AN)
                | (u32::from(s.link.full_duplex) * p::FULL)
                | (u32::from(s.pause.autoneg) * p::PAUSE_AN)
                | (u32::from(s.pause.rx) * p::PAUSE_RX)
                | (u32::from(s.pause.tx) * p::PAUSE_TX)
                | (u32::from(s.eee) * p::EEE)
                | tx_lpi,
        );
        p::put(&mut b, 8, s.link.speed_mbps);
        p::put(&mut b, 12, s.wake);
        self.0.request(p::SET, &mut b)
    }
    fn eee_status(&self) -> nic::Result<nic::EeeStatus> {
        let b = self.state()?;
        Ok(nic::EeeStatus {
            advertised: p::get(&b, 32),
            partner: p::get(&b, 36),
            active: p::get(&b, 40) & 1 != 0,
            tx_lpi: p::get(&b, 40) & 2 != 0,
        })
    }
    fn statistics(&self) -> nic::Result<Vec<nic::Statistic>> {
        let mut b = vec![0; p::COUNTERS.len() * 8];
        self.0.request(p::STATS, &mut b)?;
        Ok(p::COUNTERS
            .iter()
            .zip(b.chunks_exact(8))
            .map(|((name, _, _), v)| nic::Statistic {
                name: name.to_string(),
                value: u64::from_le_bytes(v.try_into().unwrap()),
            })
            .collect())
    }
    fn registers(&self) -> nic::Result<Vec<u32>> {
        let mut b = vec![0; 256];
        self.0.request(p::REGS, &mut b)?;
        Ok(b.chunks_exact(4)
            .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
            .collect())
    }
    fn permanent_mac(&self) -> nic::Result<[u8; 6]> {
        let mut b = [0; 6];
        self.0.request(p::PERMANENT, &mut b)?;
        Ok(b)
    }
    fn restart_link(&self) -> nic::Result<()> {
        self.0.request(p::RESTART, &mut [])
    }
    fn check_coalesce(&self, _: u32, _: u32) -> nic::Result<()> {
        Err(95)
    }
}
