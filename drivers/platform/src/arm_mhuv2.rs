// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2020 ARM Ltd.
// Copyright (C) 2020 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/mailbox/arm_mhuv2.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/mailbox/arm_mhuv2.c
//   Original authors: Viresh Kumar, Tushar Khandelwal
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! Arm's Message Handling Unit, version 2: up to 124 channel windows of 32 bits. A
//! frame either sends or receives, and each is a device of its own.
//!
//! The devicetree says how the windows are used. In one for doorbells each bit is a
//! mailbox. Windows can also carry data, which none of the users here sends: those
//! only count when a mailbox is looked up.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_firmware::scmi::ScmiError;

use crate::mailbox::{self, Channel, Interrupted, Listeners, Registers};
use crate::scmi::{register_mailbox_doorbell, MailboxDoorbell, Received, POLL_BUDGET};

const COMPATIBLE_SENDER: &str = "arm,mhuv2-tx";
const COMPATIBLE_RECEIVER: &str = "arm,mhuv2-rx";

/// The size of a channel window.
const WINDOW: usize = 0x20;
/// `mhu2_send_ch_wn_reg`: the bits that are not taken yet, and what sets them.
const STAT: usize = 0x0;
const STAT_SET: usize = 0xc;
/// `mhu2_recv_ch_wn_reg`: the bits that are set and interrupt, what clears a bit, and
/// what has bits interrupt or not.
const STAT_MASKED: usize = 0x4;
const STAT_CLEAR: usize = 0x8;
const MASK_SET: usize = 0x14;
const MASK_CLEAR: usize = 0x18;

/// `mhu_cfg`: how many windows there are, in the low seven bits.
const CONFIG: usize = 0xf80;
/// `access_request` and `access_ready`, of a sender.
const ACCESS_REQUEST: usize = 0xf88;
const ACCESS_READY: usize = 0xf8c;
/// `int_en`. Bit 2 is the combined interrupt of all windows, from version 2.1 on.
const INTERRUPT_ENABLE: usize = 0xf98;
const COMBINED: u32 = 1 << 2;
/// `aidr`: the minor version in the low four bits.
const ARCHITECTURE: usize = 0xfcc;
const SIZE: u64 = 0xfd0;

/// How long the receiver may take to wake up.
const READY_NS: u64 = 1_000_000_000;

/// `enum mhuv2_transport_protocol`.
const DOORBELL: u32 = 0;
const DATA_TRANSFER: u32 = 1;

/// `struct mhuv2`.
#[derive(Debug)]
pub(crate) struct MhuV2 {
    registers: Arc<dyn Registers>,
    sends: bool,
    /// `arm,mhuv2-protocols`: a protocol and how many windows it has, in their order.
    protocols: Vec<(u32, u32)>,
    listeners: Listeners,
}

impl MhuV2 {
    /// `mhuv2_tx_init`, `mhuv2_rx_init` and `mhuv2_parse_channels`, without the
    /// interrupt. `None` if the hardware and the devicetree do not fit, or the
    /// receiver does not wake up in time.
    pub(crate) fn new(
        registers: Arc<dyn Registers>,
        sends: bool,
        protocols: &[u32],
    ) -> Option<Self> {
        let windows = registers.read(CONFIG) & 0x7f;
        if protocols.is_empty() || protocols.len() % 2 != 0 {
            return None;
        }
        // `mhuv2_verify_protocol`.
        let protocols: Vec<(u32, u32)> = protocols
            .chunks_exact(2)
            .map(|pair| (pair[0], pair[1]))
            .collect();
        let mut used = 0u32;
        for &(protocol, count) in &protocols {
            if count == 0 || !matches!(protocol, DOORBELL | DATA_TRANSFER) {
                return None;
            }
            used = used.saturating_add(count);
        }
        if used > windows {
            return None;
        }
        if sends {
            registers.write(ACCESS_REQUEST, 1);
            let end = narf_time::monotonic_ns().saturating_add(READY_NS);
            while registers.read(ACCESS_READY) == 0 {
                if narf_time::monotonic_ns() > end {
                    say("receiver not ready");
                    return None;
                }
                core::hint::spin_loop();
            }
        } else {
            for window in 0..windows as usize {
                registers.write(window * WINDOW + MASK_SET, u32::MAX);
            }
            if registers.read(ARCHITECTURE) & 0xf != 0 {
                let enabled = registers.read(INTERRUPT_ENABLE);
                registers.write(INTERRUPT_ENABLE, enabled | COMBINED);
            }
        }
        Some(Self {
            registers,
            sends,
            protocols,
            listeners: Listeners::new(),
        })
    }

    /// `mhuv2_mbox_fw_xlate`: the first cell counts the windows for doorbells and the
    /// groups of windows for data, the second is the bit.
    fn channel(&self, specifier: &[u32]) -> Result<Channel, ScmiError> {
        let &[mut offset, doorbell] = specifier else {
            return Err(ScmiError::Transport);
        };
        if doorbell >= u32::BITS {
            return Err(ScmiError::Transport);
        }
        let mut before = 0;
        for &(protocol, windows) in &self.protocols {
            let channels = match protocol {
                DOORBELL => windows,
                _ => 1,
            };
            if offset < channels {
                if protocol != DOORBELL {
                    break;
                }
                return Ok(Channel {
                    window: (before + offset) as usize,
                    doorbell,
                });
            }
            offset -= channels;
            before += windows;
        }
        Err(ScmiError::Transport)
    }
}

impl MailboxDoorbell for MhuV2 {
    /// `mhuv2_sender_send_data` and `mhuv2_doorbell_send_data`. A bit that the other
    /// side has not taken yet cannot ring again.
    fn ring(&self, specifier: &[u32]) -> Result<(), ScmiError> {
        let channel = self.channel(specifier)?;
        if !self.sends {
            return Err(ScmiError::Transport);
        }
        let at = channel.window * WINDOW;
        // `mhuv2_doorbell_last_tx_done`.
        if !(0..POLL_BUDGET).any(|_| self.registers.read(at + STAT) & channel.bit() == 0) {
            return Err(ScmiError::Transport);
        }
        self.registers.write(at + STAT_SET, channel.bit());
        Ok(())
    }

    /// `mhuv2_doorbell_rx_startup`.
    fn listen(&self, specifier: &[u32], received: Received) -> Result<(), ScmiError> {
        let channel = self.channel(specifier)?;
        if self.sends {
            return Err(ScmiError::Transport);
        }
        self.listeners.add(channel, received)?;
        self.registers
            .write(channel.window * WINDOW + MASK_CLEAR, channel.bit());
        Ok(())
    }
}

impl Interrupted for MhuV2 {
    /// `mhuv2_receiver_interrupt`. Only the bits that somebody listens to interrupt.
    fn interrupt(&self, _index: usize) -> bool {
        let mut handled = false;
        for at in 0.. {
            let Some((channel, received)) = self.listeners.get(at) else {
                break;
            };
            let window = channel.window * WINDOW;
            if self.registers.read(window + STAT_MASKED) & channel.bit() == 0 {
                continue;
            }
            // `mhuv2_doorbell_read_data`, first: it may ring again after that.
            self.registers.write(window + STAT_CLEAR, channel.bit());
            received();
            handled = true;
        }
        handled
    }
}

/// Register the DT match.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "arm-mhuv2-tx",
        compatible: &[COMPATIBLE_SENDER],
        probe: |blob, path| probe(blob, path, true),
    });
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "arm-mhuv2-rx",
        compatible: &[COMPATIBLE_RECEIVER],
        probe: |blob, path| probe(blob, path, false),
    });
}

/// `dev_err`.
fn say(what: &str) {
    let _ = writeln!(narf_console::Writer, "  arm-mhuv2: {what}");
}

/// `mhuv2_probe`.
fn probe(blob: &'static [u8], path: &str, sends: bool) -> Result<(), ProbeError> {
    let phandle = mailbox::cell(blob, path, "phandle").ok_or(ProbeError::BadDevice)?;
    let protocols = mailbox::cells(blob, path, "arm,mhuv2-protocols");
    let registers = mailbox::map(blob, path, SIZE)?;
    let mhu = MhuV2::new(registers, sends, &protocols.unwrap_or_default());
    let mhu = Arc::new(mhu.ok_or(ProbeError::BadDevice)?);
    // Only a receiver needs its interrupt: who sends looks at the bit.
    if !sends {
        let (number, request_irq) = mailbox::interrupts(blob, path, "mhuv2-rx");
        mailbox::serve(number, mhu.clone());
        if !request_irq(0) {
            mailbox::retire(number);
            return Err(ProbeError::BadDevice);
        }
    }
    register_mailbox_doorbell(phandle, mhu);
    Ok(())
}
