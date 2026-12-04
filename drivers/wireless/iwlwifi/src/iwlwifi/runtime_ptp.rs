// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! GP2 timer read for the PTP clock (ptp.rs): `iwl_read_prph` of
//! `gp2_reg_addr` under `__iwl_trans_pcie_grab_nic_access`, with the
//! family's PRPH address mask (`iwl_trans_prph_msk`).
use super::*;

/// `CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ` / `_MAC_CLOCK_READY` /
/// `_GOING_TO_SLEEP`, and the Bz-family `_BZ_MAC_ACCESS_REQ` / `_MAC_STATUS`.
const MAC_ACCESS_REQ: u32 = 1 << 3;
const MAC_CLOCK_READY: u32 = 1 << 0;
const GOING_TO_SLEEP: u32 = 1 << 4;
const BZ_MAC_ACCESS_REQ: u32 = 1 << 21;
const MAC_STATUS: u32 = 1 << 20;
/// Bounded `iwl_poll_bits_mask(.., 15000)`: a PHC read is a synchronous
/// clock read, so the wake poll is a short register-read loop.
const NIC_ACCESS_READS: usize = 1000;

impl Hardware {
    /// `iwl_mld_get_systime` / `iwl_mvm_get_systime`: GP2 in µs, or an
    /// errno (EIO failed transport, EBUSY NIC asleep, EINVAL 0x5a5a5a5a).
    pub(in crate::iwlwifi) fn read_gp2(&mut self) -> Result<u32, i32> {
        if self.failed {
            return Err(5);
        }
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return Err(95);
        }
        let qu = self.format == rx_rfh::CompletionFormat::Qu;
        let bz = self.bz.is_some() || self.mld_station;
        let (address, mask) = if qu {
            (super::super::ptp::GP2_REG_22000, 0x000f_ffff)
        } else {
            (super::super::ptp::GP2_REG_AX210, 0x00ff_ffff)
        };
        let (request, ready_mask, ready) = if bz {
            (BZ_MAC_ACCESS_REQ, MAC_STATUS, MAC_STATUS)
        } else {
            (
                MAC_ACCESS_REQ,
                MAC_CLOCK_READY | GOING_TO_SLEEP,
                MAC_CLOCK_READY,
            )
        };
        let control = super::super::regs::CSR_GP_CNTRL;
        let prior = self.mmio.read(control);
        if prior == u32::MAX {
            return Err(5);
        }
        compiler_fence(Ordering::SeqCst);
        self.mmio.write(control, prior | request);
        compiler_fence(Ordering::SeqCst);
        let awake = (0..NIC_ACCESS_READS).any(|_| self.mmio.read(control) & ready_mask == ready);
        let value = awake.then(|| {
            self.mmio.write(
                super::super::regs::HBUS_TARG_PRPH_RADDR,
                (address & mask) | (3 << 24),
            );
            compiler_fence(Ordering::SeqCst);
            self.mmio.read(super::super::regs::HBUS_TARG_PRPH_RDAT)
        });
        // iwl_trans_pcie_release_nic_access: drop only our own request.
        if prior & request == 0 {
            let current = self.mmio.read(control);
            self.mmio.write(control, current & !request);
        }
        compiler_fence(Ordering::SeqCst);
        let gp2 = value.ok_or(16)?;
        if gp2 == super::super::ptp::GP2_INVALID {
            return Err(22);
        }
        Ok(gp2)
    }
}
