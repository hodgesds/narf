// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Endpoint-owned D3hot transitions. BARs and PCIe controls are restored with
//! mastering disabled; the driver alone decides when rebuilt DMA may run.
use super::*;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Clone, Debug)]
struct Snapshot {
    header: SavedPciConfig,
    controls: narf_lib::tcb_arena::TcbVec<(u64, u16)>,
}

#[derive(Debug)]
pub struct DevicePower {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    saved: IrqSafeSpinLock<Option<Snapshot>>,
    pme_owned: AtomicBool,
}
impl DevicePower {
    pub fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Self {
        Self {
            cap,
            device,
            saved: IrqSafeSpinLock::new(None),
            pme_owned: AtomicBool::new(false),
        }
    }
    fn access<T>(&self, f: impl FnOnce(PhysAddr) -> Result<T, PciError>) -> Result<T, PciError> {
        struct Access<F>(PhysAddr, F);
        impl<T, F: FnOnce(PhysAddr) -> Result<T, PciError>> CapOp<BusDeviceCap, Write> for Access<F> {
            type Output = Result<T, PciError>;
            fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
                Ok((self.1)(self.0))
            }
        }
        self.cap.invoke(Access(pcie_cfg_phys(&self.device)?, f))?
    }
    /// Save controls before parking bus mastering. No lock spans a wait.
    pub fn park(&self) -> Result<(), PciError> {
        if self.saved.lock().is_none() {
            let mut header = save_config(&self.cap, &self.device)?;
            if header.command == u16::MAX {
                return Err(PciError::NotReady);
            }
            header.command =
                (header.command | cmd::MEM_SPACE | cmd::INTX_DISABLE) & !cmd::BUS_MASTER;
            let controls = self.access(|cfg| {
                let mut controls = narf_lib::tcb_arena::TcbVec::new();
                // SAFETY: live endpoint authority; bounded standard cap walk.
                if let Ok(Some(off)) = unsafe { crate::pci_cap::find_cap(&self.device, 0x10) } {
                    if off > 0xc4 {
                        return Err(PciError::BadOffset);
                    }
                    // Save control words only, never adjacent W1C status.
                    // SAFETY: complete, aligned PCIe capability above.
                    unsafe {
                        controls.push((off + 8, cfg_read16(cfg, off + 8) & !(1 << 15)));
                        if cfg_read16(cfg, off + 2) & 0xf >= 2 {
                            controls.push((off + 0x28, cfg_read16(cfg, off + 0x28)));
                            controls.push((off + 0x30, cfg_read16(cfg, off + 0x30)));
                        }
                        controls.push((off + 0x10, cfg_read16(cfg, off + 0x10) & !0x30));
                    }
                }
                let read = self.cap.derive().map_err(|_| PciError::AuthorityRevoked)?;
                for (id, words) in [(0x18, &[4u64, 6][..]), (0x1e, &[12u64, 14, 8, 10][..])] {
                    if let Some(hdr) = crate::pci_cap_ext::find_cap(&read, &self.device, id)
                        .map_err(|_| PciError::NotReady)?
                    {
                        if hdr.offset + 16 > 4096 {
                            return Err(PciError::BadOffset);
                        }
                        for word in words {
                            let off = hdr.offset + word;
                            // SAFETY: bounded LTR/L1SS control/timing registers.
                            controls.push((off, unsafe { cfg_read16(cfg, off) }));
                        }
                    }
                }
                Ok(controls)
            })?;
            *self.saved.lock() = Some(Snapshot { header, controls });
        }
        let command = clear_command(&self.cap, &self.device, cmd::BUS_MASTER)?;
        if command == u16::MAX || read_command(&self.cap, &self.device)? & cmd::BUS_MASTER != 0 {
            return Err(PciError::NotReady);
        }
        Ok(())
    }
    /// Enter D3hot. wake=1 owns endpoint PME (runtime); wake=2 means an
    /// external system wake owner has already armed endpoint + platform.
    pub fn suspend(&self, wake: u32) -> Result<(), PciError> {
        if wake > 2 || self.saved.lock().is_none() {
            return Err(PciError::NotReady);
        }
        if wake == 1 {
            let armed = pme::arm(&self.cap, &self.device, pme::WakeState::D3Hot);
            // A failed receipt can follow a successful PME_ENABLE write.
            // Retain that ownership until rollback observes a successful disarm.
            if armed.is_ok() || armed == Err(pme::PmeError::Readback) {
                self.pme_owned.store(true, Ordering::Release);
            }
            armed.map_err(|_| PciError::NotReady)?;
        }
        set_power_state(&self.cap, &self.device, PciPowerState::D3Hot)?;
        settle();
        if power_state(&self.cap, &self.device)? != Some(PciPowerState::D3Hot) {
            return Err(PciError::NotReady);
        }
        Ok(())
    }
    /// D0 and BAR/control restore, including after system power loss. Keeps
    /// BME clear; MSI-X and DMA rings must be restored before `enable`.
    pub fn resume(&self) -> Result<(), PciError> {
        clear_command(&self.cap, &self.device, cmd::BUS_MASTER)?;
        set_power_state(&self.cap, &self.device, PciPowerState::D0)?;
        settle();
        if power_state(&self.cap, &self.device)? != Some(PciPowerState::D0) {
            return Err(PciError::NotReady);
        }
        let snapshot = self.saved.lock().clone();
        if let Some(saved) = snapshot {
            restore_config(&self.cap, &self.device, &saved.header)?;
            self.access(|cfg| {
                for (off, value) in saved.controls {
                    // SAFETY: saved validated control word, never W1C status.
                    unsafe { cfg_write16(cfg, off, value) };
                }
                Ok(())
            })?;
        }
        if self.pme_owned.load(Ordering::Acquire) {
            pme::disarm(&self.cap, &self.device).map_err(|_| PciError::NotReady)?;
            self.pme_owned.store(false, Ordering::Release);
        }
        Ok(())
    }
    pub fn enable(&self) -> Result<(), PciError> {
        set_command(
            &self.cap,
            &self.device,
            cmd::MEM_SPACE | cmd::BUS_MASTER | cmd::INTX_DISABLE,
        )?;
        let command = read_command(&self.cap, &self.device)?;
        if command == u16::MAX || command & 0x406 != 0x406 {
            return Err(PciError::NotReady);
        }
        self.saved.lock().take();
        Ok(())
    }
    pub fn wake_pending(&self) -> Result<bool, PciError> {
        let read = self.cap.derive().map_err(|_| PciError::AuthorityRevoked)?;
        pme::status(&read, &self.device)
            .map(|s| s.pending)
            .map_err(|_| PciError::NotReady)
    }
    /// Linux r8169's unsafe-L1 workaround. Only this endpoint is changed;
    /// disabling either side prevents entry without claiming its shared bridge.
    pub fn disable_l1(&self) -> Result<(), PciError> {
        crate::pci_express::clear_and_set_link_control(&self.cap, &self.device, 2, 0)
            .map(|_| ())
            .map_err(|_| PciError::NotReady)
    }
    /// Follow the existing platform policy, never enable a shared bridge.
    pub fn aspm_enabled(&self) -> Result<bool, PciError> {
        let read = self.cap.derive().map_err(|_| PciError::AuthorityRevoked)?;
        let parent = crate::pci_express::parent_link_control(&read, &self.device)
            .map_err(|_| PciError::NotReady)?
            .unwrap_or(0);
        self.access(|cfg| {
            // SAFETY: live authority and bounded cap walker.
            let Some(off) = (unsafe { crate::pci_cap::find_cap(&self.device, 0x10) })
                .ok()
                .flatten()
            else {
                return Ok(false);
            };
            if off > 0xec {
                return Err(PciError::BadOffset);
            }
            // SAFETY: validated Link Control word.
            let link = unsafe { cfg_read16(cfg, off + 0x10) };
            Ok(link != u16::MAX && link & parent & 3 != 0)
        })
    }
}
fn settle() {
    let deadline = narf_time::Deadline::after_ms(PM_D3HOT_DELAY_MS);
    narf_scheduler::responsive_spin_until(
        || deadline.expired(),
        narf_time::Deadline::after_ms(PM_D3HOT_DELAY_MS + 1),
    );
}
