// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! RTL8125 PHY link handling, compared with genphy_read_status,
//! rtlgen_decode_physr, phy_check_link_status and rtl_enable_tx_lpi.
use super::*;
use crate::phy_access::{PhyAccess, PhyError};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkPhase {
    #[default]
    Down,
    Negotiating,
    Running,
    Suspended,
    Fault,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub phase: LinkPhase,
    pub speed_mbps: u32,
    pub full_duplex: bool,
    pub rx_pause: bool,
    pub tx_pause: bool,
    pub tx_lpi: bool,
}
impl LinkInfo {
    pub fn carrier(self) -> bool {
        self.phase == LinkPhase::Running
    }
}
pub(super) struct LinkState {
    pub info: LinkInfo,
    pub next: Option<narf_time::Deadline>,
    pub mac_status: u8,
    pub applied_lpi: Option<bool>,
}
impl LinkState {
    pub fn new() -> Self {
        Self {
            info: LinkInfo::default(),
            next: None,
            mac_status: 0,
            applied_lpi: None,
        }
    }
}

fn resolve_pause(local: u16, partner: u16) -> (bool, bool) {
    // IEEE 802.3 table 28B-3 / Linux mii_resolve_flowctrl_fdx.
    if local & partner & 0x0400 != 0 {
        (true, true)
    } else if local & partner & 0x0800 != 0 {
        (
            local & 0x0400 != 0,
            local & 0x0400 == 0 && partner & 0x0400 != 0,
        )
    } else {
        (false, false)
    }
}

fn sample(phy: &PhyAccess<'_>, mac_up: bool) -> Result<LinkInfo, PhyError> {
    let mut info = LinkInfo::default();
    let bmcr = phy.mdio_read(0)?;
    // Read the latch-low BMSR twice; never infer a negotiated link merely
    // from MAC PHYStatus or from the administrative advertisement.
    let _ = phy.mdio_read(1)?;
    let bmsr = phy.mdio_read(1)?;
    if bmcr & 0x8c00 != 0 || !mac_up || bmsr & 4 == 0 {
        return Ok(info);
    }
    if bmcr & 0x0200 != 0 || (bmcr & 0x1000 != 0 && bmsr & 0x20 == 0) {
        info.phase = LinkPhase::Negotiating;
        return Ok(info);
    }
    // RTL_PHYSR is MII register 0x1a, the same OCP address as page
    // 0xa43/reg 0x12. Linux uses its duplex bit too, including downshift.
    let status = phy.mdio_read(0x1a)?;
    let Some(speed) = crate::phy_access::rtlgen_decode_speed(status) else {
        return Ok(info);
    };
    info.phase = LinkPhase::Running;
    info.speed_mbps = speed;
    info.full_duplex = status & 8 != 0;
    if bmcr & 0x1000 != 0 && info.full_duplex {
        (info.rx_pause, info.tx_pause) = resolve_pause(phy.mdio_read(4)?, phy.mdio_read(5)?);
        // Linux checks common EEE ability for the negotiated speed/duplex,
        // not just whether any advertised EEE modes intersect.
        let (adv, lp, bit) = match speed {
            100 => (0xa5d0, 0xa5d2, 2),
            1000 => (0xa5d0, 0xa5d2, 4),
            2500 => (0xa6d4, 0xa6d0, 1),
            5000 => (0xa6d4, 0xa6d0, 2),
            10000 => (0xa5d0, 0xa5d2, 8),
            _ => return Ok(info),
        };
        info.tx_lpi = phy.phy_ocp_read(adv)? & phy.phy_ocp_read(lp)? & bit != 0;
    }
    Ok(info)
}

impl RtlNic {
    pub fn link_info(&self) -> LinkInfo {
        self.link.lock().info
    }

    /// Run only in task context with exclusive PHY/MAC control ownership.
    /// The caller invokes on LinkChg or at least once per second. Packet-only
    /// drains never call this function.
    pub(crate) fn poll_link(&self, force: bool) -> Result<LinkInfo, PhyError> {
        if !self.datapath_ready() {
            return Ok(LinkInfo::default());
        }
        let Some(_control) = self.try_control() else {
            return Ok(self.link_info());
        };
        // A PM transition may have completed between the first gate and
        // acquiring control. Never start an OCP transaction in D3.
        if !self.datapath_ready() {
            return Ok(self.link_info());
        }
        let status = self.phy_status();
        {
            let state = self.link.lock();
            if !force && state.mac_status == status && state.next.is_some_and(|d| !d.expired()) {
                return Ok(state.info);
            }
        }
        let phy = PhyAccess::new(&self.mmio);
        let sampled = sample(&phy, status & PHYSTAT_LINKSTS != 0).map(|mut info| {
            info.tx_lpi &= self.tx_lpi_enabled();
            info
        });
        let info = sampled.as_ref().copied().unwrap_or(LinkInfo {
            phase: LinkPhase::Fault,
            ..LinkInfo::default()
        });
        let applied = self.link.lock().applied_lpi;
        let update = (|| {
            if applied != Some(info.tx_lpi) {
                let old = phy.mac_ocp_read(0xe040)?;
                phy.mac_ocp_write(0xe040, (old & !3) | if info.tx_lpi { 3 } else { 0 })?;
                if self.chip_kind == ChipKind::Rtl8125A {
                    let old = phy.mac_ocp_read(0xeb62)?;
                    phy.mac_ocp_write(0xeb62, (old & !6) | if info.tx_lpi { 6 } else { 0 })?;
                }
            }
            Ok::<_, PhyError>(())
        })();
        let info = if update.is_ok() {
            info
        } else {
            LinkInfo {
                phase: LinkPhase::Fault,
                ..LinkInfo::default()
            }
        };
        let mut state = self.link.lock();
        state.info = info;
        state.mac_status = status;
        state.applied_lpi = update.is_ok().then_some(info.tx_lpi);
        state.next = Some(narf_time::Deadline::after_ms(1000));
        update.and(sampled)
    }

    pub(super) fn program_aspm_latency(&self) -> Result<(), NicError> {
        // Linux rtl_set_def_aspm_entry_latency: config byte 0x70f = 0x27.
        // Use its CSI fallback because the module's config window deliberately
        // excludes extended configuration. Preserve the other three bytes.
        let command = 0xf000 | (u32::from(self.pci_function) << 16) | 0x070c;
        // SAFETY: controller owns CSI during stopped MAC initialization.
        unsafe {
            self.mmio.write32(0x68, command);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: CSI read completion sets bit 31.
            || unsafe { self.mmio.read32(0x68) } & (1 << 31) != 0,
            narf_time::Deadline::after_ms(1),
        ) {
            return Err(NicError::Other("CSI latency read timeout"));
        }
        // SAFETY: completed CSI read and a byte-preserving config write.
        unsafe {
            let old = self.mmio.read32(0x64);
            if old == u32::MAX {
                return Err(NicError::Other("CSI config inaccessible"));
            }
            self.mmio.write32(0x64, (old & 0x00ff_ffff) | 0x2700_0000);
            self.mmio.write32(0x68, command | (1 << 31));
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: CSI write completion clears bit 31.
            || unsafe { self.mmio.read32(0x68) } & (1 << 31) == 0,
            narf_time::Deadline::after_ms(1),
        ) {
            return Err(NicError::Other("CSI latency write timeout"));
        }
        Ok(())
    }
}
