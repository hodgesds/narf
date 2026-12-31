// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2015 Fujitsu Semiconductor Ltd.
// Copyright (C) 2015 Linaro Ltd.
// Copyright (C) 2020 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/mailbox/arm_mhu.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/mailbox/arm_mhu.c
//   Original author: Jassi Brar
// - drivers/mailbox/arm_mhu_db.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/mailbox/arm_mhu_db.c
//   Original author: Sudeep Holla
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! Arm's Message Handling Unit: three registers of 32 bits in each direction, whose
//! bits interrupt the other side.
//!
//! `arm,mhu` has one mailbox for each register. In `arm,mhu-doorbell` each bit is a
//! mailbox of its own. The three are for low priority, high priority and the secure
//! world, which nobody touches before somebody uses it.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::ProbeError;
use narf_firmware::scmi::ScmiError;

use crate::mailbox::{self, Channel, Interrupted, Listeners, Registers, RequestIrq};
use crate::scmi::{register_mailbox_doorbell, MailboxDoorbell, Received};

const COMPATIBLE: &str = "arm,mhu";
const COMPATIBLE_DOORBELL: &str = "arm,mhu-doorbell";

/// `INTR_STAT_OFS`, `INTR_SET_OFS` and `INTR_CLR_OFS`.
const STAT: usize = 0x0;
const SET: usize = 0x8;
const CLEAR: usize = 0x10;

/// `MHU_LP_OFFSET`, `MHU_HP_OFFSET` and `MHU_SEC_OFFSET`: what comes in.
const RECEIVE: [usize; 3] = [0x0, 0x20, 0x200];
/// `TX_REG_OFFSET`: what goes out, from there.
const SEND: usize = 0x100;
const SIZE: u64 = 0x314;

/// `struct arm_mhu`.
pub(crate) struct Mhu {
    registers: Arc<dyn Registers>,
    /// Each bit is a mailbox.
    doorbells: bool,
    request_irq: RequestIrq,
    /// The mailboxes in use, one bit each.
    started: [AtomicU32; 3],
    /// The registers whose interrupt is requested.
    requested: AtomicU32,
    listeners: Listeners,
}

impl core::fmt::Debug for Mhu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mhu")
            .field("doorbells", &self.doorbells)
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

impl Mhu {
    pub(crate) fn new(
        registers: Arc<dyn Registers>,
        doorbells: bool,
        request_irq: RequestIrq,
    ) -> Self {
        Self {
            registers,
            doorbells,
            request_irq,
            started: [const { AtomicU32::new(0) }; 3],
            requested: AtomicU32::new(0),
            listeners: Listeners::new(),
        }
    }

    /// `mhu_db_mbox_xlate`, and `of_mbox_index_xlate` for a register as a whole, for
    /// which its lowest bit stands.
    fn channel(&self, specifier: &[u32]) -> Result<Channel, ScmiError> {
        let (window, doorbell) = match (specifier, self.doorbells) {
            (&[window], false) => (window, 0),
            (&[window, doorbell], true) => (window, doorbell),
            _ => return Err(ScmiError::Transport),
        };
        if window as usize >= RECEIVE.len() || doorbell >= u32::BITS {
            return Err(ScmiError::Transport);
        }
        Ok(Channel {
            window: window as usize,
            doorbell,
        })
    }

    /// `mhu_startup` and `mhu_db_startup`, for a mailbox that nobody has used yet:
    /// what the boot loader left there is not for the kernel.
    fn start(&self, channel: Channel) {
        let bit = channel.bit();
        if self.started[channel.window].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
            return;
        }
        let receive = RECEIVE[channel.window];
        if self.doorbells {
            self.registers.write(receive + CLEAR, bit);
        } else {
            let left = self.registers.read(receive + SEND + STAT);
            self.registers.write(receive + SEND + CLEAR, left);
        }
    }
}

impl MailboxDoorbell for Mhu {
    /// `mhu_send_data` and `mhu_db_send_data`. A whole register carries a value, of
    /// which SCMI only needs that it is not 0.
    fn ring(&self, specifier: &[u32]) -> Result<(), ScmiError> {
        let channel = self.channel(specifier)?;
        self.start(channel);
        let at = RECEIVE[channel.window] + SEND + SET;
        self.registers.write(at, channel.bit());
        Ok(())
    }

    fn listen(&self, specifier: &[u32], received: Received) -> Result<(), ScmiError> {
        let channel = self.channel(specifier)?;
        self.start(channel);
        self.listeners.add(channel, received)?;
        let window = 1 << channel.window;
        if self.requested.fetch_or(window, Ordering::AcqRel) & window == 0
            && !(self.request_irq)(channel.window)
        {
            self.requested.fetch_and(!window, Ordering::AcqRel);
            self.listeners.remove(channel);
            return Err(ScmiError::Transport);
        }
        Ok(())
    }
}

impl Interrupted for Mhu {
    /// `mhu_rx_interrupt` and `mhu_db_mbox_rx_handler`. The bits are cleared before
    /// anybody looks, for the other side may ring again as soon as that is done. Those
    /// that nobody listens to would interrupt for ever.
    fn interrupt(&self, index: usize) -> bool {
        let receive = RECEIVE[index];
        let mut bits = self.registers.read(receive + STAT);
        if bits == 0 {
            return false;
        }
        self.registers.write(receive + CLEAR, bits);
        if !self.doorbells {
            bits = 1;
        }
        while bits != 0 {
            let channel = Channel {
                window: index,
                doorbell: bits.trailing_zeros(),
            };
            bits &= bits - 1;
            if let Some(received) = self.listeners.of(channel) {
                received();
            }
        }
        true
    }
}

/// Register the DT match.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "arm-mhu",
        compatible: &[COMPATIBLE, COMPATIBLE_DOORBELL],
        probe,
    });
}

/// `mhu_probe` and `mhu_db_probe`.
fn probe(blob: &'static [u8], path: &str) -> Result<(), ProbeError> {
    let cell = |name: &str| mailbox::cell(blob, path, name);
    // Two cells name a register and a bit of it.
    let doorbells = match cell("#mbox-cells") {
        Some(1) => false,
        Some(2) => true,
        _ => return Err(ProbeError::BadDevice),
    };
    let phandle = cell("phandle").ok_or(ProbeError::BadDevice)?;
    let registers = mailbox::map(blob, path, SIZE)?;
    let (number, request_irq) = mailbox::interrupts(blob, path, "mhu_link");
    let mhu = Arc::new(Mhu::new(registers, doorbells, request_irq));
    mailbox::serve(number, mhu.clone());
    register_mailbox_doorbell(phandle, mhu);
    Ok(())
}
