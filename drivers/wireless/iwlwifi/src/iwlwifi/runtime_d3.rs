// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! WoWLAN D3 transport: Linux `pcie/gen1_2/trans.c::iwl_trans_pcie_d3_suspend`
//! and `iwl_trans_pcie_d3_resume` for a unified image (`reset == false`), on
//! the 22000 (AX200/AX201), AX210 and Bz/Sc families.
//!
//! The firmware stays alive in D3 and every DMA allocation stays published
//! for it; nothing is released. From AX210 on, both directions end with the
//! Sx handshake (`iwl_pcie_d3_handshake`): AX210 rings
//! `UREG_DOORBELL_TO_ISR6` (a UMAC peripheral, SUSPEND bit 18 / RESUME bit
//! 19), Bz and later write `CSR_IPC_SLEEP_CONTROL` (3 / 0), and the
//! firmware answers with an `MSIX_HW_INT_CAUSES_REG_WAKEUP` interrupt whose
//! `prph_info->sleep_notif` reads `IWL_D3_SLEEP_STATUS_SUSPEND` (0xD3) or
//! `_RESUME` (0xD0) (`iwl_pcie_irq_msix_handler`), within two seconds. A
//! firmware error interrupt while waiting is `IWL_SX_ERROR` (-EIO).
use super::rx_rfh::CompletionFormat;
use super::*;

/// `CSR_IPC_SLEEP_CONTROL` (`iwl-csr.h`) and its two values.
const CSR_IPC_SLEEP_CONTROL: u32 = 0x114;
const IPC_SLEEP_CONTROL_SUSPEND: u32 = 3;
const IPC_SLEEP_CONTROL_RESUME: u32 = 0;
/// `UREG_DOORBELL_TO_ISR6` plus the AX210 `umac_prph_offset` (0x300000),
/// and its SUSPEND/RESUME bits (`iwl-prph.h`).
const UREG_DOORBELL_TO_ISR6: u32 = 0xA05C04 + 0x300000;
const DOORBELL_SUSPEND: u32 = 1 << 18;
const DOORBELL_RESUME: u32 = 1 << 19;
/// `UREG_CHICK` (+ UMAC offset) and `UREG_CHICK_MSIX_ENABLE`.
const UREG_CHICK: u32 = 0xA05C00 + 0x300000;
const UREG_CHICK_MSIX_ENABLE: u32 = 1 << 25;
/// `IWL_D3_SLEEP_STATUS_{SUSPEND,RESUME}`.
pub(in crate::iwlwifi) const SLEEP_STATUS_SUSPEND: u32 = 0xd3;
pub(in crate::iwlwifi) const SLEEP_STATUS_RESUME: u32 = 0xd0;
/// `struct iwl_prph_info::sleep_notif` offset (boot_stage_mirror,
/// ipc_status_mirror, sleep_notif, reserved).
const PRPH_INFO_SLEEP_NOTIF: usize = 8;
/// `MSIX_HW_INT_CAUSES_REG_WAKEUP` / `_RF_KILL`.
const HW_CAUSE_WAKEUP: u32 = 1 << 1;
const HW_CAUSE_RF_KILL: u32 = 1 << 7;
/// `iwl_pcie_d3_handshake`'s `wait_event_timeout(.., 2 * HZ)`.
const SX_TIMEOUT_MS: u64 = 2000;
/// `CSR_GP_CNTRL` bits (`iwl-csr.h`): MAC_CLOCK_READY, INIT_DONE,
/// MAC_ACCESS_REQ, and the Bz MAC_INIT / MAC_STATUS / BZ_MAC_ACCESS_REQ.
const GP_MAC_CLOCK_READY: u32 = 1 << 0;
const GP_INIT_DONE: u32 = 1 << 2;
const GP_BZ_MAC_INIT: u32 = 1 << 6;
const GP_BZ_MAC_STATUS: u32 = 1 << 20;
const GP_BZ_MAC_ACCESS_REQ: u32 = 1 << 21;

impl Hardware {
    /// `trans->mac_cfg->device_family >= IWL_DEVICE_FAMILY_AX210`: the Sx
    /// doorbell handshake exists (`iwl_pcie_d3_handshake`).
    pub(in crate::iwlwifi) fn gen3_d3_transport(&self) -> bool {
        matches!(self.format, CompletionFormat::Ax210 | CompletionFormat::Bz)
    }

    /// `iwl_trans_pcie_d3_suspend(trans, reset = false)`: set
    /// `CSR_HW_IF_CONFIG_REG_PERSISTENCE`, run the AX210+ handshake, then
    /// `iwl_pcie_d3_complete_suspend` masks interrupts and clears the MAC
    /// access request and INIT_DONE (Bz: BZ_MAC_ACCESS_REQ and MAC_INIT).
    /// `iwl_pcie_set_pwr` is a no-op without APMG on all of these families.
    pub(in crate::iwlwifi) async fn d3_suspend(&mut self) -> Result<(), &'static str> {
        if self.failed || self.in_d3 || !(self.d3_transport_supported() || self.gen3_d3_transport())
        {
            return Err("D3 suspend without a live WoWLAN transport");
        }
        // The RAM fixture never arms a physical transport.
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) && !self.armed {
            self.in_d3 = true;
            return Ok(());
        }
        if !self.armed {
            return Err("D3 suspend without a live transport");
        }
        let value = self.mmio.read(super::super::regs::CSR_HW_IF_CONFIG_REG);
        self.mmio.write(
            super::super::regs::CSR_HW_IF_CONFIG_REG,
            value | D3_PERSISTENCE,
        );
        // Linux returns the handshake error before completing suspend; the
        // caller fails the owner and restarts.
        if let Err(error) = self.d3_handshake(true).await {
            self.fail();
            return Err(error);
        }
        if let Some(interrupts) = &mut self.interrupts {
            interrupts.mask();
        }
        self.mmio.write(super::super::regs::CSR_INT_MASK, 0);
        let (access, init) = if self.format == CompletionFormat::Bz {
            (GP_BZ_MAC_ACCESS_REQ, GP_BZ_MAC_INIT)
        } else {
            (GP_CNTRL_MAC_ACCESS_REQ, GP_INIT_DONE)
        };
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        self.mmio
            .write(super::super::regs::CSR_GP_CNTRL, value & !(access | init));
        self.in_d3 = true;
        Ok(())
    }

    /// `iwl_trans_pcie_d3_resume(trans, reset = false)`: request MAC access,
    /// `iwl_pcie_gen1_2_activate_nic` (INIT_DONE then MAC_CLOCK_READY; Bz:
    /// BZ_MAC_ACCESS_REQ | MAC_INIT then MAC_STATUS), `iwl_pcie_conf_msix_hw`
    /// (`UREG_CHICK_MSIX_ENABLE` and the IVAR tables) and interrupt enable,
    /// then `CSR_RESET_REG_FLAG_NEVO_RESET` ("device was reset during
    /// suspend") fails so the caller restarts, and finally the AX210+
    /// resume handshake.
    ///
    /// Linux then clears `CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ` because its
    /// runtime takes MAC access on demand. This transport holds the access
    /// request for as long as it runs (`Hardware::start`), so on AX210 and
    /// later the resumed transport keeps it, exactly as before suspend; the
    /// 22000 path keeps the Linux release it has always performed.
    pub(in crate::iwlwifi) async fn d3_resume(&mut self) -> Result<(), &'static str> {
        if !self.in_d3 {
            return Err("D3 resume without D3 suspend");
        }
        self.in_d3 = false;
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) && !self.armed {
            return if self.failed {
                Err("device was reset during suspend")
            } else {
                Ok(())
            };
        }
        let bz = self.format == CompletionFormat::Bz;
        let gen3 = self.gen3_d3_transport();
        let access = if bz {
            GP_BZ_MAC_ACCESS_REQ
        } else {
            GP_CNTRL_MAC_ACCESS_REQ
        };
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        self.mmio
            .write(super::super::regs::CSR_GP_CNTRL, value | access);
        let (request, ready) = if bz {
            (GP_BZ_MAC_ACCESS_REQ | GP_BZ_MAC_INIT, GP_BZ_MAC_STATUS)
        } else {
            (GP_INIT_DONE, GP_MAC_CLOCK_READY)
        };
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        self.mmio
            .write(super::super::regs::CSR_GP_CNTRL, value | request);
        if let Err(error) = self
            .poll_register(super::super::regs::CSR_GP_CNTRL, ready, ready, 25)
            .await
        {
            self.fail();
            return Err(error);
        }
        if gen3 {
            // iwl_pcie_conf_msix_hw: the device stays enabled, so the UMAC
            // MSI-X selector is rewritten before the cause tables.
            super::super::transport::prph_write_ax210(
                &mut self.mmio,
                UREG_CHICK,
                UREG_CHICK_MSIX_ENABLE,
            );
        }
        let queues = self.receive_queue_count();
        if let Some(interrupts) = &mut self.interrupts {
            let enabled = interrupts.enable(bz).and_then(|()| {
                if queues > 1 {
                    interrupts.receive_queues(queues)
                } else {
                    Ok(())
                }
            });
            if let Err(error) = enabled {
                self.fail();
                return Err(error);
            }
        }
        if !gen3 {
            let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
            self.mmio.write(
                super::super::regs::CSR_GP_CNTRL,
                value & !GP_CNTRL_MAC_ACCESS_REQ,
            );
        }
        if self.mmio.read(super::super::regs::CSR_RESET) & super::super::regs::csr_reset::NEVO_RESET
            != 0
        {
            self.fail();
            return Err("device was reset during suspend");
        }
        if let Err(error) = self.d3_handshake(false).await {
            self.fail();
            return Err(error);
        }
        Ok(())
    }

    /// `iwl_pcie_d3_handshake`: no-op before AX210. The wake cause counts
    /// only after the doorbell (Linux `IWL_SX_WAITING`); either sleep status
    /// completes it, as in `iwl_pcie_irq_msix_handler`. RX keeps draining
    /// while waiting so resume notifications are retained in order.
    async fn d3_handshake(&mut self, suspend: bool) -> Result<(), &'static str> {
        if !self.gen3_d3_transport() {
            return Ok(());
        }
        if self.format == CompletionFormat::Ax210 {
            let bit = if suspend {
                DOORBELL_SUSPEND
            } else {
                DOORBELL_RESUME
            };
            super::super::transport::prph_write_ax210(&mut self.mmio, UREG_DOORBELL_TO_ISR6, bit);
        } else {
            let value = if suspend {
                IPC_SLEEP_CONTROL_SUSPEND
            } else {
                IPC_SLEEP_CONTROL_RESUME
            };
            self.mmio.write(CSR_IPC_SLEEP_CONTROL, value);
        }
        let deadline = narf_time::Deadline::after_ms(SX_TIMEOUT_MS);
        loop {
            let activity = self.activity();
            let causes = self.sx_causes();
            if causes.fatal(self.format == CompletionFormat::Bz) {
                if causes.fh != u32::MAX && causes.hw != u32::MAX {
                    self.dump_error_logs();
                }
                return Err(if suspend {
                    "FW error while entering D3"
                } else {
                    "FW error while exiting D3"
                });
            }
            if causes.hw & HW_CAUSE_RF_KILL != 0 {
                let killed = self.mmio.read(super::super::regs::CSR_GP_CNTRL) & (1 << 27) == 0;
                self.set_hw_rfkill(killed);
            }
            if causes.hw & HW_CAUSE_WAKEUP != 0
                && matches!(
                    self.sleep_notification(),
                    Some(SLEEP_STATUS_SUSPEND | SLEEP_STATUS_RESUME)
                )
            {
                return Ok(());
            }
            // Resume notifications may already be arriving.
            self.poll()?;
            if deadline.expired() {
                return Err(if suspend {
                    "Timeout entering D3"
                } else {
                    "Timeout exiting D3"
                });
            }
            activity.await;
        }
    }

    /// The handshake (and the forced-NMI wait after a command timeout,
    /// `sync_nmi`) consumes the interrupt causes itself. Without an
    /// installed MSI-X owner (only the RAM model) the latched cause
    /// registers are read and acknowledged directly.
    pub(super) fn sx_causes(&mut self) -> super::super::iwl_msix::Causes {
        if let Some(interrupts) = &self.interrupts {
            return interrupts.take_causes();
        }
        use super::super::iwl_msix::{CSR_MSIX_FH_INT_CAUSES_AD, CSR_MSIX_HW_INT_CAUSES_AD};
        let causes = super::super::iwl_msix::Causes {
            fh: self.mmio.read(CSR_MSIX_FH_INT_CAUSES_AD),
            hw: self.mmio.read(CSR_MSIX_HW_INT_CAUSES_AD),
        };
        if causes.fh != u32::MAX && causes.hw != u32::MAX {
            self.mmio.write(CSR_MSIX_FH_INT_CAUSES_AD, causes.fh);
            self.mmio.write(CSR_MSIX_HW_INT_CAUSES_AD, causes.hw);
        }
        causes
    }

    /// `le32_to_cpu(trans_pcie->prph_info->sleep_notif)`.
    fn sleep_notification(&self) -> Option<u32> {
        let info = self.resources.boot._info.as_ref()?;
        dma_barrier();
        // SAFETY: the prph_info page is a live coherent allocation of 4096
        // bytes retained with the boot image; firmware writes it, the host
        // only reads one aligned 32-bit word inside it.
        let value = unsafe {
            core::ptr::read_volatile(info.as_ptr().add(PRPH_INFO_SLEEP_NOTIF).cast::<u32>())
        };
        Some(u32::from_le(value))
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_d3_tests.rs"]
mod tests;
