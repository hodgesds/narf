// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2020 NXP
// Linux sources for portions of this file:
// - drivers/firmware/arm_scmi/transports/smc.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/firmware/arm_scmi/transports/smc.c
//   Original authors: Peng Fan, Nikunj Kela
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. smc_chan_setup and smc_send_message are adapted
// from that file.

//! SCMI firmware that is called: once a message is in the shared memory, an SMC or
//! HVC instruction has the secure firmware or the hypervisor answer it.
//!
//! The answer is there when the call returns. Firmware with an interrupt `a2p` may
//! return earlier, and the transport waits for the status of the channel either way.

use narf_firmware::scmi::{ScmiError, Status};

use super::{DtError, MailboxDoorbell, NodeInfo, Shmem, SmtChannel};

pub const COMPATIBLE: &str = "arm,scmi-smc";
pub const COMPATIBLE_PARAM: &str = "arm,scmi-smc-param";
pub const COMPATIBLE_QCOM: &str = "qcom,scmi-smc";

/// How the devicetree says that the firmware is called.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// `arm,smc-id`.
    pub function: u32,
    pub arguments: Arguments,
}

/// What tells the firmware which channel is meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Arguments {
    /// Nothing, for the function has one only.
    None,
    /// `arm,scmi-smc-param`: the page and the offset of the shared memory.
    Memory,
    /// `qcom,scmi-smc`: a capability, which the hypervisor left in the last eight
    /// bytes of the shared memory.
    Capability,
}

pub(super) fn parse_call(node: &NodeInfo) -> Result<Call, DtError> {
    let arguments = if node.compatible(COMPATIBLE_QCOM) {
        Arguments::Capability
    } else if node.compatible(COMPATIBLE_PARAM) {
        Arguments::Memory
    } else {
        Arguments::None
    };
    Ok(Call {
        function: node.u32_prop("arm,smc-id").ok_or(DtError::BadSmcId)?,
        arguments,
    })
}

/// Calls a function of the firmware. Returns `a0`, which is 0 unless the firmware
/// does not have the function.
pub type Invoke = fn(function: u32, arguments: [u64; 2]) -> u64;

/// `struct scmi_smc`.
#[derive(Debug)]
pub struct Firmware {
    function: u32,
    arguments: [u64; 2],
    invoke: Invoke,
}

impl Firmware {
    /// `smc_chan_setup` for the channel in `shmem`, which is mapped as `channel`.
    pub fn new(call: Call, shmem: &Shmem, channel: &dyn SmtChannel) -> Self {
        Self::with(call, shmem, channel, invoke())
    }

    pub(super) fn with(
        call: Call,
        shmem: &Shmem,
        channel: &dyn SmtChannel,
        invoke: Invoke,
    ) -> Self {
        /// `SHMEM_SHIFT`: a page of 4 KiB, whatever the kernel uses.
        const SHIFT: u32 = 12;
        let arguments = match call.arguments {
            Arguments::None => [0, 0],
            Arguments::Memory => [shmem.phys >> SHIFT, shmem.phys & ((1 << SHIFT) - 1)],
            Arguments::Capability => {
                let mut capability = [0; 8];
                channel.read(channel.channel_len() - 8, &mut capability);
                [u64::from_le_bytes(capability), 0]
            }
        };
        Self {
            function: call.function,
            arguments,
            invoke,
        }
    }
}

impl MailboxDoorbell for Firmware {
    /// `smc_send_message`, after the message is written.
    fn ring(&self, _specifier: &[u32]) -> Result<(), ScmiError> {
        match (self.invoke)(self.function, self.arguments) {
            0 => Ok(()),
            _ => Err(ScmiError::Status(Status::NotSupported)),
        }
    }
}

/// `SMCCC_RET_NOT_SUPPORTED`.
fn nobody(_function: u32, _arguments: [u64; 2]) -> u64 {
    u64::MAX
}

/// `arm_smccc_1_1_invoke`. Firmware that does not know version 1.1 of the convention
/// is not called, for then nothing says which instruction reaches it.
#[cfg(target_arch = "aarch64")]
fn invoke() -> Invoke {
    use narf_arch::aarch64::{psci, smccc};
    fn call(function: u32, [first, second]: [u64; 2]) -> u64 {
        let mut regs = [u64::from(function), first, second, 0, 0, 0, 0, 0];
        // SAFETY: EL1, and `invoke` found firmware behind this conduit. The shared
        // memory that the call is about stays mapped.
        unsafe {
            match psci::conduit() {
                psci::Conduit::Smc => smccc::smc_call(&mut regs),
                psci::Conduit::Hvc => smccc::hvc_call(&mut regs),
            }
        }
        regs[0]
    }
    match psci::smccc_version() >= psci::SMCCC_VERSION_1_1 {
        true => call,
        false => nobody,
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn invoke() -> Invoke {
    nobody
}
