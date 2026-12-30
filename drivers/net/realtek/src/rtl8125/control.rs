// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! Common hardware controls for the built-in and loadable RTL8125 driver.
use super::*;
use crate::phy_access::PhyAccess;
#[path = "../../../../../net/src/nic_protocol.rs"]
pub(crate) mod protocol;
#[cfg(not(feature = "builtin"))]
use alloc::sync::Arc as TcbArc;
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;
use protocol as p;

#[derive(Clone, Copy)]
pub(super) struct Policy {
    advertised: u32,
    flags: u32,
    speed: u32,
    eee_adv: u32,
    pub mac: [u8; 6],
    filter: [u32; 2],
    accept: u32,
}
impl Policy {
    pub fn new(mac: [u8; 6], kind: ChipKind) -> Self {
        Self {
            advertised: advertised_modes(kind),
            flags: 0x7f,
            speed: 0,
            eee_adv: if kind == ChipKind::Rtl8127A {
                0xf8
            } else {
                0x38
            },
            mac,
            filter: [u32::MAX; 2],
            accept: RCR_APM | RCR_AB | RCR_AM,
        }
    }
}

fn advertised_modes(kind: ChipKind) -> u32 {
    if kind == ChipKind::Rtl8127A {
        0xff
    } else {
        0x3f
    }
}

// Linux v7.4-rc6 drivers/net/phy/realtek/realtek_main.c, rtl822x_config_aneg,
// and include/uapi/linux/mdio.h. Added the VER_80 advertisement on 2026-12-13.
pub(super) fn multigig_advertisement(kind: ChipKind, advertised: u32) -> u16 {
    let advertised = advertised & advertised_modes(kind);
    (if advertised & 32 != 0 { 0x0080 } else { 0 })
        | (if advertised & 64 != 0 { 0x0100 } else { 0 })
        | (if advertised & 128 != 0 { 0x1000 } else { 0 })
}
fn multicast_bit(mac: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in mac {
        for bit in 0..8 {
            let carry = (crc >> 31) ^ u32::from((byte >> bit) & 1);
            crc <<= 1;
            if carry != 0 {
                crc ^= 0x04c1_1db7;
            }
        }
    }
    crc >> 26
}
impl RtlNic {
    pub(crate) fn control_request(&self, op: u32, b: &mut [u8]) -> Result<(), i32> {
        let _control = self.try_control().ok_or(16)?;
        if !self.datapath_ready() {
            return Err(16);
        }
        match op {
            p::GET if b.len() == p::STATE_LEN => {
                let policy = *self.policy.lock();
                let info = self.link_info();
                b.fill(0);
                p::put(b, 0, policy.advertised);
                p::put(b, 4, policy.flags);
                p::put(
                    b,
                    8,
                    if policy.flags & p::AN != 0 {
                        info.speed_mbps
                    } else {
                        policy.speed
                    },
                );
                p::put(b, 12, u32::from(self.wol_opts().0));
                p::put(b, 16, *self.mtu.lock());
                b[20..26].copy_from_slice(&policy.mac);
                p::put(b, 28, policy.eee_adv & self.eee_modes());
                let phy = PhyAccess::new(&self.mmio);
                let modes = |a: u16, c: u16| {
                    (u32::from(a & 2 != 0) << 3)
                        | (u32::from(a & 4 != 0) << 4)
                        | (u32::from(c & 1 != 0) << 5)
                        | (u32::from(c & 2 != 0) << 6)
                        | (u32::from(a & 8 != 0) << 7)
                };
                p::put(
                    b,
                    32,
                    modes(
                        phy.phy_ocp_read(0xa5d0).map_err(|_| 5)?,
                        phy.phy_ocp_read(0xa6d4).map_err(|_| 5)?,
                    ),
                );
                p::put(
                    b,
                    36,
                    modes(
                        phy.phy_ocp_read(0xa5d2).map_err(|_| 5)?,
                        phy.phy_ocp_read(0xa6d0).map_err(|_| 5)?,
                    ),
                );
                let mode = match info.speed_mbps {
                    100 => 8,
                    1000 => 16,
                    2500 => 32,
                    5000 => 64,
                    10000 => 128,
                    _ => 0,
                };
                let active =
                    info.carrier() && info.full_duplex && p::get(b, 32) & p::get(b, 36) & mode != 0;
                p::put(
                    b,
                    40,
                    u32::from(active)
                        | if policy.flags & 64 != 0 { 2 } else { 0 }
                        | (u32::from(info.rx_pause) << 2)
                        | (u32::from(info.tx_pause) << 3),
                );
                p::put(b, 44, self.xid);
                Ok(())
            }
            p::SET if b.len() == p::STATE_LEN => {
                let old = *self.policy.lock();
                let mtu = *self.mtu.lock();
                let mut next = old;
                next.advertised = p::get(b, 0);
                next.flags = p::get(b, 4);
                next.speed = p::get(b, 8);
                next.eee_adv = p::get(b, 28);
                let wake = p::get(b, 12);
                if next.flags & !0x7f != 0
                    || next.eee_adv & !self.eee_modes() != 0
                    || next.advertised & !advertised_modes(self.chip_kind) != 0
                    || wake & !0x2f != 0
                    || (next.flags & p::AN != 0 && next.advertised == 0)
                    || (next.flags & p::AN == 0
                        && (!matches!(next.speed, 10 | 100 | 1000)
                            || (next.speed == 1000 && next.flags & p::FULL == 0)))
                {
                    return Err(22);
                }
                if mtu > 1500
                    && next.flags & (p::PAUSE_RX | p::PAUSE_TX)
                        != old.flags & (p::PAUSE_RX | p::PAUSE_TX)
                {
                    return Err(95);
                }
                // r8169 delegates pause to PHY advertisement; forced MAC pause
                // is not a separate supported mode.
                next.flags = (next.flags & !p::PAUSE_AN)
                    | if next.flags & p::AN != 0 {
                        p::PAUSE_AN
                    } else {
                        0
                    };
                let changed = next.eee_adv != (old.eee_adv & self.eee_modes())
                    || next.advertised != old.advertised
                    || next.flags != old.flags
                    || (next.flags & p::AN == 0 && next.speed != old.speed);
                if changed && self.apply_policy(next, mtu).is_err() {
                    if self.apply_policy(old, mtu).is_err() {
                        self.failed.store(true, Ordering::Release);
                    }
                    return Err(5);
                }
                if self
                    .program_wol(crate::features::WolOpts(wake as u8))
                    .is_err()
                {
                    let restored = self.apply_policy(old, mtu);
                    if restored.is_err() || self.program_wol(self.wol_opts()).is_err() {
                        self.failed.store(true, Ordering::Release);
                    }
                    return Err(5);
                }
                *self.policy.lock() = next;
                *self.wol_opts.lock() = crate::features::WolOpts(wake as u8);
                if changed {
                    self.link.lock().next = None;
                }
                Ok(())
            }
            p::CONFIGURE if b.len() >= 16 && (b.len() - 16) % 8 == 0 => {
                let program = crate::features::mtu_transition(self.mac_version_opt(), p::get(b, 0))
                    .map_err(|_| 22)?;
                let mut next = *self.policy.lock();
                next.mac.copy_from_slice(&b[4..10]);
                if mac_is_invalid(next.mac) || next.mac[0] & 1 != 0 || b[10] > 1 || b[11] > 1 {
                    return Err(22);
                }
                next.accept = RCR_APM | RCR_AB;
                next.filter = [0; 2];
                if b[10] != 0 || b[11] != 0 {
                    next.filter = [u32::MAX; 2];
                    next.accept |= RCR_AM;
                }
                if b[10] != 0 {
                    next.accept |= 1;
                }
                for a in b[16..].chunks_exact(8) {
                    if a[6] != 0 {
                        if a[..6] != next.mac {
                            next.accept |= 1;
                        }
                    } else {
                        if a[0] & 1 == 0 {
                            return Err(22);
                        }
                        let bit = multicast_bit(&a[..6]);
                        next.filter[(bit >> 5) as usize] |= 1 << (bit & 31);
                        next.accept |= RCR_AM;
                    }
                }
                // RTL8125 byte/word order for the 64-bit multicast CRC table.
                next.filter = [next.filter[1].swap_bytes(), next.filter[0].swap_bytes()];
                let old_mtu = *self.mtu.lock();
                if program.mtu != old_mtu && self.apply_policy(next, program.mtu).is_err() {
                    let old = *self.policy.lock();
                    if self.apply_policy(old, old_mtu).is_err() {
                        self.failed.store(true, Ordering::Release);
                    }
                    return Err(5);
                }
                self.program_mtu(program);
                self.program_receive(next);
                *self.mtu.lock() = program.mtu;
                *self.policy.lock() = next;
                p::put(
                    b,
                    12,
                    u32::from(program.tx_checksum) | (u32::from(program.tso) << 1),
                );
                Ok(())
            }
            p::PERMANENT if b.len() == 6 => {
                b.copy_from_slice(&self.mac);
                Ok(())
            }
            p::RESTART if b.is_empty() => {
                if self.policy.lock().flags & p::AN == 0 {
                    return Err(22);
                }
                PhyAccess::new(&self.mmio).restart_aneg().map_err(|_| 5)?;
                self.link.lock().next = None;
                Ok(())
            }
            p::REGS if b.len() == 256 => {
                for off in (0..256).step_by(4) {
                    // SAFETY: live D0 BAR, control serialized against PM.
                    p::put(b, off, unsafe { self.mmio.read32(off as u64) });
                }
                Ok(())
            }
            p::STATS if b.len() == p::COUNTERS.len() * 8 => self.read_counters(b),
            _ => Err(95),
        }
    }
    fn eee_modes(&self) -> u32 {
        match self.chip_kind {
            ChipKind::Rtl8125A => 0x18,
            ChipKind::Rtl8127A => 0xf8,
            _ => 0x38,
        }
    }
    pub(super) fn tx_lpi_enabled(&self) -> bool {
        self.policy.lock().flags & 64 != 0
    }
    pub(super) fn apply_saved_policy(&self) -> Result<(), NicError> {
        let policy = *self.policy.lock();
        let mtu = *self.mtu.lock();
        self.apply_policy(policy, mtu).map_err(NicError::Phy)
    }
    fn apply_policy(&self, policy: Policy, mtu: u32) -> Result<(), crate::phy_access::PhyError> {
        let mut phy = PhyAccess::new(&self.mmio);
        let adv = policy.advertised;
        let rx = policy.flags & p::PAUSE_RX != 0;
        let tx = policy.flags & p::PAUSE_TX != 0;
        let pause = if mtu > 1500 {
            0
        } else {
            (u16::from(rx) * 0x400) | (u16::from(rx != tx) * 0x800)
        };
        phy.mdio_write(
            4,
            (phy.mdio_read(4)? & !0xde0) | ((adv as u16 & 15) << 5) | pause | 1,
        )?;
        phy.mdio_write(
            9,
            (phy.mdio_read(9)? & !0x300) | if adv & 16 != 0 { 0x200 } else { 0 },
        )?;
        phy.phy_ocp_modify(
            0xa5d4,
            multigig_advertisement(self.chip_kind, u32::MAX),
            multigig_advertisement(self.chip_kind, adv),
        )?;
        phy.advertise_eee(if policy.flags & p::EEE != 0 {
            let mut caps = self.eee_caps();
            caps.fd_100 &= policy.eee_adv & 8 != 0;
            caps.fd_1000 &= policy.eee_adv & 16 != 0;
            caps.fd_2500 &= policy.eee_adv & 32 != 0;
            caps.fd_5000 &= policy.eee_adv & 64 != 0;
            caps.fd_10000 &= policy.eee_adv & 128 != 0;
            caps
        } else {
            crate::features::EeeCaps::default()
        })?;
        let bmcr = if policy.flags & p::AN != 0 {
            0x1200
        } else {
            (if policy.flags & p::FULL != 0 {
                0x100
            } else {
                0
            }) | match policy.speed {
                100 => 0x2000,
                1000 => 0x40,
                _ => 0,
            }
        };
        phy.mdio_write(0, bmcr)?;
        let mut link = self.link.lock();
        link.next = None;
        link.info = LinkInfo::default();
        Ok(())
    }
    pub(super) fn program_receive(&self, policy: Policy) {
        // SAFETY: caller owns MAC control; no hardware waits under a ring lock.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            self.mmio.write32(
                REG_IDR0,
                u32::from_le_bytes(policy.mac[..4].try_into().unwrap()),
            );
            self.mmio.write32(
                REG_IDR0 + 4,
                u32::from(u16::from_le_bytes([policy.mac[4], policy.mac[5]])),
            );
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
            self.mmio.write32(REG_MAR0 + 4, policy.filter[1]);
            self.mmio.write32(REG_MAR0, policy.filter[0]);
            self.mmio
                .write32(REG_RCR, (self.mmio.read32(REG_RCR) & !0xf) | policy.accept);
        }
    }
    fn read_counters(&self, b: &mut [u8]) -> Result<(), i32> {
        let dma = self.counter_dma.as_ref().ok_or(5)?;
        // SAFETY: serialized D0 registers, dedicated persistent DMA buffer.
        unsafe {
            if self.mmio.read8(REG_CR) & CR_RE == 0 || self.mmio.read32(0x10) & 9 != 0 {
                return Err(16);
            }
            let addr = dma.dma_addr().raw();
            self.mmio.write32(0x14, (addr >> 32) as u32);
            let _ = self.mmio.read8(REG_CR);
            self.mmio.write32(0x10, addr as u32);
            fence(Ordering::Release);
            self.mmio.write32(0x10, addr as u32 | 8);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: control owns the live dump command.
            || unsafe { self.mmio.read32(0x10) } & 9 == 0,
            narf_time::Deadline::after_ms(10),
        ) {
            return Err(110);
        }
        fence(Ordering::Acquire);
        for (out, (_, off, width)) in b.chunks_exact_mut(8).zip(p::COUNTERS) {
            let mut bytes = [0; 8];
            for (i, byte) in bytes.iter_mut().enumerate().take(*width) {
                // SAFETY: hardware completed writing the 192-byte tally area.
                *byte = unsafe { dma.cpu_ptr_at::<u8>((off + i) as u64).read_volatile() };
            }
            out.copy_from_slice(&bytes);
        }
        Ok(())
    }
}

#[cfg(feature = "builtin")]
#[derive(Debug)]
pub struct Native(pub TcbArc<RtlNic>);
#[cfg(feature = "builtin")]
impl narf_net::nic_wire::Transport for Native {
    fn request(&self, op: u32, data: &mut [u8]) -> Result<(), i32> {
        let run = || {
            self.0.control_request(op, data)?;
            if op == p::CONFIGURE {
                let program =
                    crate::features::mtu_transition(self.0.mac_version_opt(), *self.0.mtu.lock())
                        .map_err(|_| 22)?;
                narf_net::iface::set_offloads(self.0.ifname(), offloads_for_program(program));
            }
            Ok(())
        };
        narf_power::driver_pm::lookup(self.0.ifname())
            .ok_or(19)?
            .access(run)
    }
}
