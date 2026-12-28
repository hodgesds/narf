// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018-2024 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/firmware/arm_scmi/driver.c, shmem.c, transports/mailbox.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/firmware/arm_scmi/driver.c
//   Original authors: Sudeep Holla, Cristian Marussi
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. scmi_rx_callback, scmi_handle_notification,
// shmem_fetch_notification and mailbox_clear_channel are adapted from those files.
// Who listens is called in the interrupt, without the queue of notify.c.

//! What the SCMI firmware says by itself. It has a channel of its own for that,
//! which it rings in the other direction.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use narf_firmware::scmi::{
    MessageHeader, MessageType, ScmiError, SMT_CHANNEL_FREE, SMT_FLAG_INTERRUPT, SMT_HEADER_LEN,
};

use super::{MailboxDoorbell, SmtChannel};

/// The most words of a notification that anybody here asks for.
const MAX_WORDS: usize = 4;

/// A message of the firmware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub protocol: u8,
    pub message: u8,
    /// How long the payload is, in bytes. `words` is the start of it.
    pub len: usize,
    pub words: [u32; MAX_WORDS],
}

/// A mailbox and which of its channels.
pub type End = (Arc<dyn MailboxDoorbell>, Vec<u32>);

/// The channel for the messages of the firmware.
#[derive(Debug)]
pub struct Receiver {
    /// Where the messages are.
    pub channel: Arc<dyn SmtChannel>,
    /// What rings when there is one.
    pub mailbox: End,
    /// Where to ring once it is read, if the firmware wants that.
    pub answer: End,
}

impl Receiver {
    fn word(&self, offset: usize) -> u32 {
        let mut word = [0; 4];
        self.channel.read(offset, &mut word);
        u32::from_le_bytes(word)
    }

    /// `shmem_fetch_notification`.
    fn fetch(&self, header: MessageHeader) -> Notification {
        let len = (self.word(20) as usize).saturating_sub(4);
        let len = len.min(self.channel.channel_len() - SMT_HEADER_LEN - 4);
        let word = |at: usize| match at * 4 < len {
            true => self.word(SMT_HEADER_LEN + 4 + at * 4),
            false => 0,
        };
        Notification {
            protocol: header.protocol_id,
            message: header.message_id,
            len,
            words: core::array::from_fn(word),
        }
    }

    /// `scmi_rx_callback`: the firmware rang.
    fn receive(&self, heard: &dyn Fn(&Notification)) {
        fence(Ordering::SeqCst);
        let header = MessageHeader::unpack(self.word(SMT_HEADER_LEN));
        match header {
            Some(header) if header.message_type == MessageType::Notification => {
                heard(&self.fetch(header));
            }
            // Nobody waits for the answer to a command here.
            Some(header) if header.message_type == MessageType::DelayedResponse => {}
            _ => return,
        }
        // `mailbox_clear_channel`: the firmware may write the next one.
        fence(Ordering::SeqCst);
        self.channel.write(4, &SMT_CHANNEL_FREE.to_le_bytes());
        if self.word(16) & SMT_FLAG_INTERRUPT != 0 {
            let (mailbox, channel) = &self.answer;
            // A mailbox that only receives has no way to answer.
            let _ = mailbox.ring(channel);
        }
    }

    /// Have `heard` called with each notification, in the interrupt of the mailbox.
    pub fn listen(
        self,
        heard: impl Fn(&Notification) + Send + Sync + 'static,
    ) -> Result<(), ScmiError> {
        let (mailbox, channel) = self.mailbox.clone();
        mailbox.listen(&channel, Arc::new(move || self.receive(&heard)))
    }
}
