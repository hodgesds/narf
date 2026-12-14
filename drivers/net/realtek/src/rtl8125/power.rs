// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2002 ShuChen <shuchen@realtek.com.tw>
// Copyright (c) 2003 - 2007 Francois Romieu <romieu@fr.zoreil.com>
// Copyright (c) a lot of people too. Please respect their work.
// SPDX-FileCopyrightText: NARF contributors
// Linux source: drivers/net/ethernet/realtek/r8169_main.c (v7.4-rc6).
// Modified for NARF on 2026-12-13. See LICENSES.md.

//! Linux r8169 down/up, rtlgen_resume, WoL and revision-specific PM.
//! Control ownership spans the transition; no IRQ-off lock spans a wait.
use super::*;
use crate::{features::WolOpts, phy_access::PhyAccess};

impl RtlNic {
    fn bus_power(&self, op: u32, arg: u32) -> Result<i32, NicError> {
        #[cfg(feature = "module")]
        {
            // SAFETY: endpoint token belongs to this bound module instance.
            let rc = unsafe { crate::platform::ffi::narf_pci_power(self.device_token, op, arg) };
            if rc < 0 {
                Err(NicError::Other("PCI power transition failed"))
            } else {
                Ok(rc)
            }
        }
        #[cfg(feature = "builtin")]
        {
            let power = self
                .pci_power
                .lock()
                .clone()
                .ok_or(NicError::Other("PCI power owner absent"))?;
            let error = |_| NicError::Other("PCI power transition failed");
            if op == 0 && self.saved_msix.lock().is_none() {
                if let Some(table) = &mut *self.msix.lock() {
                    // SAFETY: sources masked, table owned by this controller.
                    let saved = unsafe { table.save_power_state() }
                        .map_err(|_| NicError::Other("MSI-X save failed"))?;
                    *self.saved_msix.lock() = Some(saved);
                }
            }
            match op {
                0 => power.park().map_err(error)?,
                1 => power.suspend(arg).map_err(error)?,
                2 => {
                    power.resume().map_err(error)?;
                    if let (Some(table), Some(saved)) =
                        (&mut *self.msix.lock(), &*self.saved_msix.lock())
                    {
                        // SAFETY: D0 and BARs restored; sources remain masked.
                        unsafe { table.restore_power_state(saved) }
                            .map_err(|_| NicError::Other("MSI-X restore failed"))?;
                    }
                }
                3 => {
                    power.enable().map_err(error)?;
                    self.saved_msix.lock().take();
                }
                4 => return power.wake_pending().map(i32::from).map_err(error),
                5 => return power.aspm_enabled().map(i32::from).map_err(error),
                6 => power.disable_l1().map_err(error)?,
                _ => return Err(NicError::Other("invalid PCI power operation")),
            }
            Ok(0)
        }
    }

    /// One kernel/module PM ABI: 0 idle,1 resume,2 PME,3 saved WoL;
    /// 0x100|WAKE_* suspend, with bit16 for platform-owned PME.
    pub(crate) fn power_event(&self, event: u32) -> i32 {
        if event == 2 {
            return self.bus_power(4, 0).unwrap_or(-5);
        }
        if event == 3 {
            return i32::from(self.wol_opts().0);
        }
        if event & !0x3f == 0x200 {
            return match self.set_wol_opts(WolOpts(event as u8)) {
                Ok(()) => 0,
                Err(NicError::Suspended) => -16,
                Err(_) => -22,
            };
        }
        if event == 0 {
            let Some(_control) = self.try_control() else {
                return -16;
            };
            return if self.datapath_ready()
                && !self.dash.load(Ordering::Acquire)
                && !self.link_info().carrier()
                && self.phy_status() & 2 == 0
                && self.tx.lock().used == 0
            {
                0
            } else {
                -16
            };
        }
        let result = if event == 1 {
            self.resume()
        } else if event & !0x1003f == 0x100 {
            self.suspend_with_wake(WolOpts(event as u8), event & 0x10000 != 0, event == 0x101)
        } else {
            return -22;
        };
        match result {
            Ok(()) => 0,
            Err(NicError::Suspended) => -16,
            Err(_) => -5,
        }
    }
    pub fn suspend(&self) -> Result<(), NicError> {
        self.suspend_with_wake(self.wol_opts(), false, false)
    }
    fn suspend_with_wake(
        &self,
        wake: WolOpts,
        platform_wake: bool,
        runtime: bool,
    ) -> Result<(), NicError> {
        let _control = self.try_control().ok_or(NicError::Suspended)?;
        if self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.phy_ready.load(Ordering::Acquire) || !wake.is_valid() {
            return Err(NicError::Suspended);
        }
        if runtime
            && (self.dash.load(Ordering::Acquire)
                || self.link_info().carrier()
                || self.phy_status() & 2 != 0
                || self.tx.lock().used != 0)
        {
            return Err(NicError::Suspended);
        }
        {
            let _io = self.io_gate.lock();
            self.suspended.store(true, Ordering::Release);
            // SAFETY: D0, serialized against short MMIO users and hard IRQ.
            unsafe {
                self.mmio.write32(REG_IMR_8125, 0);
                self.mmio.write32(REG_ISR_8125, u32::MAX);
            }
        }
        drop(self.tx.lock());
        drop(self.rx_head.lock());
        self.link.lock().info = LinkInfo {
            phase: LinkPhase::Suspended,
            ..LinkInfo::default()
        };
        #[cfg(feature = "builtin")]
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        let result = (|| {
            self.bus_power(0, 0)?; // Linux pci_clear_master before cleanup/reset.
            self.stop_hardware()?;
            self.clear_rings();
            let phy = PhyAccess::new(&self.mmio);
            phy.mac_ocp_write(
                0xc0ac,
                phy.mac_ocp_read(0xc0ac).map_err(NicError::Phy)? & !0x1f80,
            )
            .map_err(NicError::Phy)?;
            self.program_wol(wake)?;
            if wake.0 != 0 {
                self.speed_down()?;
                // SAFETY: WoL reception doesn't use host DMA; PCI mastering is off.
                unsafe {
                    self.mmio.write32(
                        REG_RCR,
                        self.mmio.read32(REG_RCR) | RCR_APM | RCR_AM | RCR_AB,
                    );
                    self.mmio.write32(0xf0, self.mmio.read32(0xf0) & !(1 << 19));
                }
            } else if !self.dash.load(Ordering::Acquire) {
                phy.phy_ocp_modify(0xa400, 0, 0x0800)
                    .map_err(NicError::Phy)?;
            }
            if self.dash.load(Ordering::Acquire) && wake.0 == 0 {
                self.dash_notify(false)?;
            }
            self.bus_power(
                1,
                if wake.0 == 0 {
                    0
                } else if platform_wake {
                    2
                } else {
                    1
                },
            )?;
            Ok(())
        })();
        #[cfg(feature = "builtin")]
        {
            self.tx_queue.reset();
            self.tx_queue.run_wakeups();
        }
        if result.is_err() && self.resume_inner().is_err() {
            self.failed.store(true, Ordering::Release);
            self.phy_ready.store(false, Ordering::Release);
        }
        result
    }
    pub fn resume(&self) -> Result<(), NicError> {
        let _control = self.try_control().ok_or(NicError::Suspended)?;
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let result = self.resume_inner();
        if result.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        result
    }
    fn resume_inner(&self) -> Result<(), NicError> {
        self.bus_power(2, 0)?;
        self.reset_mac()?;
        // Hardware no longer references old descriptors. Never clear OWN on
        // an unconfirmed reset, including rollback after failed suspend.
        self.clear_rings();
        // SAFETY: D0, BME off, controller exclusively owns the config window.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            self.mmio.write32(
                REG_IDR0,
                u32::from_le_bytes(self.mac[..4].try_into().unwrap()),
            );
            self.mmio.write32(
                REG_IDR0 + 4,
                u32::from(u16::from_le_bytes([self.mac[4], self.mac[5]])),
            );
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
        }
        if self.dash.load(Ordering::Acquire) {
            self.dash_notify(true)?;
        }
        // Retained parsed firmware makes resume independent of filesystems,
        // large firmware broker transfers, and storage suspend ordering.
        let code = self
            .firmware
            .lock()
            .clone()
            .ok_or(NicError::Other("PHY firmware not retained"))?;
        configure_phy(&self.mmio, self.chip_kind, &code).map_err(NicError::Phy)?;
        if *self.mtu.lock() > 1500 {
            PhyAccess::new(&self.mmio)
                .phy_ocp_modify(0xa408, 0x0c00, 0)
                .map_err(NicError::Phy)?;
        }
        self.finish_phy_setup()?;
        self.program_wol(self.wol_opts())?;
        self.bus_power(3, 0)?;
        self.failed.store(false, Ordering::Release);
        self.phy_ready.store(true, Ordering::Release);
        self.link.lock().info = LinkInfo {
            phase: LinkPhase::Negotiating,
            ..LinkInfo::default()
        };
        #[cfg(feature = "builtin")]
        {
            self.tx_queue.reset();
            self.tx_queue.run_wakeups();
        }
        self.suspended.store(false, Ordering::Release);
        Ok(())
    }
    fn speed_down(&self) -> Result<(), NicError> {
        let mut phy = PhyAccess::new(&self.mmio);
        let bmsr = phy.mdio_read(1).map_err(NicError::Phy)?;
        if bmsr & 0x24 != 0x24 {
            return Ok(());
        }
        let peer = phy.mdio_read(5).map_err(NicError::Phy)?;
        let mask = if peer & 0x60 != 0 {
            0x60
        } else if peer & 0x180 != 0 {
            0x180
        } else {
            return Ok(());
        };
        let adv = phy.mdio_read(4).map_err(NicError::Phy)?;
        phy.mdio_write(4, adv & (!0x01e0 | mask))
            .map_err(NicError::Phy)?;
        let gig = phy.mdio_read(9).map_err(NicError::Phy)?;
        phy.mdio_write(9, gig & !0x0300).map_err(NicError::Phy)?;
        phy.phy_ocp_modify(
            0xa5d4,
            super::control::multigig_advertisement(self.chip_kind, u32::MAX),
            0,
        )
        .map_err(NicError::Phy)?;
        phy.mdio_write(0, 0x1200).map_err(NicError::Phy)
    }
    pub(super) fn initialize_management(&self) -> Result<(), NicError> {
        if self.chip_kind == ChipKind::Rtl8125Bp {
            let enabled = self.eri_oob(0x128, None)? & 1 != 0;
            self.dash.store(enabled, Ordering::Release);
            if enabled {
                self.dash_notify(true)?;
            }
        }
        Ok(())
    }
    fn dash_notify(&self, start: bool) -> Result<(), NicError> {
        self.eri_oob(0x14, Some(if start { 5 } else { 6 }))?;
        self.eri_oob(0x18, Some(0))?;
        self.eri_oob(0x10, Some(1))?;
        Ok(())
    }
    fn eri_oob(&self, address: u32, data: Option<u32>) -> Result<u32, NicError> {
        let command = 0x20000 | address | if data.is_some() { 0x80001000 } else { 0xf000 };
        // SAFETY: ERI OOB access serialized by control; bounded Linux handshake.
        unsafe {
            if let Some(data) = data {
                self.mmio.write32(0x70, data);
            }
            self.mmio.write32(0x74, command);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: same live ERI command register.
            || (unsafe { self.mmio.read32(0x74) } & 0x80000000 != 0) == data.is_none(),
            narf_time::Deadline::after_ms(1),
        ) {
            return Err(NicError::Phy(crate::phy_access::PhyError::OcpTimeout));
        }
        // SAFETY: read handshake completed or posted write finished.
        Ok(unsafe { self.mmio.read32(0x70) })
    }
    pub(super) fn program_aspm(&self) -> Result<(), NicError> {
        let phy = PhyAccess::new(&self.mmio);
        // rtl_aspm_is_safe: firmware must flag L1 safe. Otherwise retain the
        // Linux endpoint workaround before considering the platform policy.
        if phy.mac_ocp_read(0xc0b2).map_err(NicError::Phy)? & 0xf == 0 {
            self.bus_power(6, 0)?;
        }
        if self.bus_power(5, 0)? == 0 {
            return Ok(());
        }
        // Linux v7.4-rc6 drivers/net/ethernet/realtek/r8169_main.c,
        // rtl_enable_ltr. The VER_80 table was added on 2026-12-13.
        let ltr_8125 = [
            (0xcdd0, 0x9003),
            (0xcdd2, 0x889c),
            (0xcdd8, 0x9003),
            (0xcdd4, 0x8c30),
            (0xcdda, 0x9003),
            (0xcdd6, 0x9003),
            (0xcddc, 0x9003),
            (0xcde8, 0x883e),
            (0xcdea, 0x9003),
            (0xcdec, 0x889c),
            (0xcdee, 0x9003),
            (0xcdf0, 0x8c09),
            (0xcdf2, 0x9003),
        ];
        let ltr_8127 = [
            (0xcdd0, 0x9003),
            (0xcdd2, 0x8c09),
            (0xcdd8, 0x9003),
            (0xcdd4, 0x9003),
            (0xcdda, 0x9003),
            (0xcdd6, 0x9003),
            (0xcddc, 0x9003),
            (0xcde8, 0x887a),
            (0xcdea, 0x9003),
            (0xcdec, 0x8c09),
            (0xcdee, 0x9003),
            (0xcdf0, 0x8a62),
            (0xcdf2, 0x9003),
            (0xcdf4, 0x883e),
            (0xcdf6, 0x9003),
            (0xcdf8, 0x8849),
            (0xcdfa, 0x9003),
        ];
        let ver80 = self.chip_kind == ChipKind::Rtl8127A;
        let ltr: &[(u32, u16)] = if ver80 { &ltr_8127 } else { &ltr_8125 };
        for &(addr, value) in ltr {
            phy.mac_ocp_write(addr, value).map_err(NicError::Phy)?;
        }
        for (addr, clear, set) in [
            (0xe034, 0, 0xc000),
            (0xe0a2, 0, 1),
            (
                0xe032,
                if ver80 { 0 } else { 3 },
                if ver80 { 0x4000 } else { 0x4001 },
            ),
            (0xe094, 0xff00, 0),
            (0xe092, 0xff, 4),
        ] {
            phy.mac_ocp_write(
                addr,
                (phy.mac_ocp_read(addr).map_err(NicError::Phy)? & !clear) | set,
            )
            .map_err(NicError::Phy)?;
        }
        // SAFETY: start_hardware holds the config write window and control gate.
        unsafe {
            if ver80 {
                self.mmio.write8(
                    REG_INT_CFG0_8125,
                    self.mmio.read8(REG_INT_CFG0_8125) | INT_CFG0_CLKREQEN,
                );
            } else {
                self.mmio.write8(0x53, self.mmio.read8(0x53) | 0x80);
            }
            self.mmio.write8(0x56, self.mmio.read8(0x56) | 1);
        }
        Ok(())
    }
}
#[cfg(feature = "builtin")]
impl narf_power::driver_pm::DriverPowerOps for RtlNic {
    fn power_event(&self, event: u32) -> i32 {
        self.power_event(event)
    }
}
