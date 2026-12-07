// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Gen3 D3 transport (`iwl_trans_pcie_d3_suspend/resume` with
//! `iwl_pcie_d3_handshake`) against the RAM transport: the register writes
//! land in private RAM, and the firmware side of the Sx handshake is the
//! latched MSI-X wake cause plus `prph_info->sleep_notif`.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(test: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match test() {
        Ok(()) => TestResult::Pass,
        Err("iwlwifi DMA allocation failed") => {
            TestResult::Skip("iwlwifi fixture DMA allocation failed")
        }
        Err(error) => TestResult::Fail(error),
    }
}

const GP: u32 = super::super::super::regs::CSR_GP_CNTRL;
const HW_CAUSES: u32 = super::super::super::iwl_msix::CSR_MSIX_HW_INT_CAUSES_AD;

/// Firmware's answer: the wake interrupt with `sleep_notif`.
fn answer(hardware: &Hardware, firmware: &mut model::Firmware, status: u32) {
    write_dma(
        hardware.resources.boot._info.as_ref().unwrap(),
        PRPH_INFO_SLEEP_NOTIF,
        &status.to_le_bytes(),
    );
    firmware.register(HW_CAUSES, HW_CAUSE_WAKEUP);
}

fn armed(format: CompletionFormat) -> Result<(Hardware, model::Firmware), &'static str> {
    let (mut hardware, firmware) = model::create_for_format(false, format)?;
    // Model only: the simulated arming programs no physical device.
    hardware.armed = true;
    Ok((hardware, firmware))
}

fn release(mut hardware: Hardware) {
    hardware.armed = false;
    // SAFETY: the private RAM constructor never programmed a device.
    unsafe { model::destroy(hardware) };
}

fn smoke_iwl_d3_ax210_doorbell_suspend_and_resume() -> TestResult {
    check(|| {
        let (mut hardware, mut firmware) = armed(CompletionFormat::Ax210)?;
        if !hardware.gen3_d3_transport() || hardware.d3_transport_supported() {
            return Err("AX210 is not a Gen3 D3 transport");
        }
        firmware.register(
            GP,
            GP_CNTRL_MAC_ACCESS_REQ | GP_INIT_DONE | GP_MAC_CLOCK_READY,
        );
        answer(&hardware, &mut firmware, SLEEP_STATUS_SUSPEND);
        narf_scheduler::block_on_spin(hardware.d3_suspend())?;
        let suspended = hardware.in_d3
            && hardware
                .mmio
                .read(super::super::super::regs::CSR_HW_IF_CONFIG_REG)
                & D3_PERSISTENCE
                != 0
            && hardware
                .mmio
                .read(super::super::super::regs::HBUS_TARG_PRPH_WADDR)
                == (UREG_DOORBELL_TO_ISR6 & 0xff_ffff) | (3 << 24)
            && hardware
                .mmio
                .read(super::super::super::regs::HBUS_TARG_PRPH_WDAT)
                == DOORBELL_SUSPEND
            && hardware.mmio.read(GP) & (GP_CNTRL_MAC_ACCESS_REQ | GP_INIT_DONE) == 0
            && hardware.mmio.read(super::super::super::regs::CSR_INT_MASK) == 0;
        if !suspended {
            release(hardware);
            return Err("AX210 D3 suspend did not ring SUSPEND and drop MAC access");
        }
        // Commands are refused while firmware owns the device.
        if narf_scheduler::block_on_spin(hardware.command(0, 0xd3, &[0; 12])).is_ok() {
            release(hardware);
            return Err("D3 transport accepted a host command");
        }
        firmware.register(GP, GP_MAC_CLOCK_READY);
        answer(&hardware, &mut firmware, SLEEP_STATUS_RESUME);
        let resumed = narf_scheduler::block_on_spin(hardware.d3_resume());
        let valid = resumed.is_ok()
            && !hardware.in_d3
            && !hardware.failed
            && hardware.mmio.read(super::super::super::regs::HBUS_TARG_PRPH_WDAT) == DOORBELL_RESUME
            // The transport keeps its MAC access request while running.
            && hardware.mmio.read(GP) & (GP_CNTRL_MAC_ACCESS_REQ | GP_INIT_DONE)
                == GP_CNTRL_MAC_ACCESS_REQ | GP_INIT_DONE;
        release(hardware);
        if !valid {
            return Err("AX210 D3 resume did not reactivate the NIC and ring RESUME");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_iwl_d3_ax210_doorbell_suspend_and_resume
);

fn smoke_iwl_d3_bz_sleep_control_suspend_and_resume() -> TestResult {
    check(|| {
        let (mut hardware, mut firmware) = armed(CompletionFormat::Bz)?;
        firmware.register(GP, GP_BZ_MAC_ACCESS_REQ | GP_BZ_MAC_INIT | GP_BZ_MAC_STATUS);
        answer(&hardware, &mut firmware, SLEEP_STATUS_SUSPEND);
        narf_scheduler::block_on_spin(hardware.d3_suspend())?;
        let suspended = hardware.mmio.read(CSR_IPC_SLEEP_CONTROL) == IPC_SLEEP_CONTROL_SUSPEND
            && hardware.mmio.read(GP) & (GP_BZ_MAC_ACCESS_REQ | GP_BZ_MAC_INIT) == 0
            && hardware
                .mmio
                .read(super::super::super::regs::CSR_HW_IF_CONFIG_REG)
                & D3_PERSISTENCE
                != 0;
        if !suspended {
            release(hardware);
            return Err("Bz D3 suspend did not write IPC sleep control and drop MAC access");
        }
        firmware.register(GP, GP_BZ_MAC_STATUS);
        answer(&hardware, &mut firmware, SLEEP_STATUS_RESUME);
        let resumed = narf_scheduler::block_on_spin(hardware.d3_resume());
        let valid = resumed.is_ok()
            && hardware.mmio.read(CSR_IPC_SLEEP_CONTROL) == IPC_SLEEP_CONTROL_RESUME
            && hardware.mmio.read(GP) & (GP_BZ_MAC_ACCESS_REQ | GP_BZ_MAC_INIT)
                == GP_BZ_MAC_ACCESS_REQ | GP_BZ_MAC_INIT;
        release(hardware);
        if !valid {
            return Err("Bz D3 resume did not activate the NIC and clear IPC sleep control");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_iwl_d3_bz_sleep_control_suspend_and_resume
);

fn smoke_iwl_d3_handshake_errors_fail_the_transport() -> TestResult {
    check(|| {
        // A firmware error interrupt while waiting is IWL_SX_ERROR.
        let (mut hardware, mut firmware) = armed(CompletionFormat::Ax210)?;
        firmware.register(HW_CAUSES, 1 << 25); // MSIX_HW_INT_CAUSES_REG_SW_ERR
        let error = narf_scheduler::block_on_spin(hardware.d3_suspend());
        let valid =
            error == Err("FW error while entering D3") && hardware.failed && !hardware.in_d3;
        release(hardware);
        if !valid {
            return Err("D3 handshake ignored a firmware error");
        }
        // A wake interrupt without a sleep status never completes it.
        let (mut hardware, mut firmware) = armed(CompletionFormat::Bz)?;
        answer(&hardware, &mut firmware, 0);
        let error = narf_scheduler::block_on_spin(hardware.d3_suspend());
        let valid = error == Err("Timeout entering D3") && hardware.failed && !hardware.in_d3;
        release(hardware);
        if !valid {
            return Err("D3 handshake completed without a sleep notification");
        }
        // A device reset during suspend fails resume before the handshake.
        let (mut hardware, mut firmware) = armed(CompletionFormat::Ax210)?;
        answer(&hardware, &mut firmware, SLEEP_STATUS_SUSPEND);
        narf_scheduler::block_on_spin(hardware.d3_suspend())?;
        firmware.register(GP, GP_MAC_CLOCK_READY);
        firmware.register(
            super::super::super::regs::CSR_RESET,
            super::super::super::regs::csr_reset::NEVO_RESET,
        );
        let error = narf_scheduler::block_on_spin(hardware.d3_resume());
        let valid = error == Err("device was reset during suspend") && hardware.failed;
        release(hardware);
        if !valid {
            return Err("D3 resume missed the NEVO reset");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_iwl_d3_handshake_errors_fail_the_transport
);
