// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the mailbox controllers, on registers that behave like theirs.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{Interrupted, Registers};
use crate::arm_mhu::Mhu;
use crate::arm_mhuv2::MhuV2;
use crate::scmi::{MailboxDoorbell, Received};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Mhu,
    Sender,
    Receiver,
}

#[derive(Debug)]
struct Hardware {
    kind: Kind,
    words: IrqSafeSpinLock<Vec<u32>>,
    /// The highest offset below 0x400 that anybody touched.
    highest: AtomicU32,
}

impl Hardware {
    fn new(kind: Kind) -> Arc<Self> {
        Arc::new(Self {
            kind,
            words: IrqSafeSpinLock::new(alloc::vec![0; 0x400]),
            highest: AtomicU32::new(0),
        })
    }

    fn get(&self, offset: usize) -> u32 {
        self.words.lock()[offset / 4]
    }

    fn set(&self, offset: usize, value: u32) {
        self.words.lock()[offset / 4] = value;
    }

    fn touch(&self, offset: usize) {
        if offset < 0x400 {
            self.highest.fetch_max(offset as u32, Ordering::Relaxed);
        }
    }
}

impl Registers for Hardware {
    fn read(&self, offset: usize) -> u32 {
        self.touch(offset);
        let window = offset & !0x1f;
        match (self.kind, offset & 0x1f) {
            // `stat_masked`.
            (Kind::Receiver, 0x4) if offset < 0xf80 => self.get(window) & !self.get(window + 0x10),
            _ => self.get(offset),
        }
    }

    fn write(&self, offset: usize, value: u32) {
        self.touch(offset);
        let window = offset & !0x1f;
        let (at, set) = match (self.kind, offset & 0x1f) {
            _ if offset >= 0xf80 => return self.set(offset, value),
            (Kind::Mhu, 0x8) | (Kind::Sender, 0xc) => (window, true),
            (Kind::Mhu, 0x10) | (Kind::Receiver, 0x8) => (window, false),
            // The mask of a receiver.
            (Kind::Receiver, 0x14) => (window + 0x10, true),
            (Kind::Receiver, 0x18) => (window + 0x10, false),
            _ => return self.set(offset, value),
        };
        let old = self.get(at);
        self.set(at, if set { old | value } else { old & !value });
    }
}

/// Somebody who counts.
fn counter() -> (Arc<AtomicU32>, Received) {
    let count = Arc::new(AtomicU32::new(0));
    let counted = count.clone();
    let received = move || {
        counted.fetch_add(1, Ordering::Relaxed);
    };
    (count, Arc::new(received))
}

/// `mhu_db_send_data`, `mhu_db_startup` and `mhu_db_mbox_rx_handler`.
fn smoke_mhu_doorbells() -> TestResult {
    let hardware = Hardware::new(Kind::Mhu);
    // Left by the boot loader, in the register for high priority.
    hardware.set(0x20, 0b110);
    let requests = Arc::new(AtomicU32::new(0));
    let requested = requests.clone();
    // Only the first interrupt works.
    let request_irq = Box::new(move |index: usize| {
        requested.fetch_add(1, Ordering::Relaxed);
        index == 0
    });
    let mhu = Mhu::new(hardware.clone(), true, request_irq);
    if mhu.ring(&[0, 3]).is_err() || mhu.ring(&[1, 1]).is_err() {
        return TestResult::Fail("a mailbox does not ring");
    }
    if (hardware.get(0x100), hardware.get(0x120)) != (1 << 3, 1 << 1) {
        return TestResult::Fail("another bit rings than Linux's");
    }
    if hardware.get(0x20) != 0b100 {
        return TestResult::Fail("a new mailbox is not cleared, or another one is");
    }
    let wrong: [&[u32]; 4] = [&[3, 0], &[0, 32], &[0], &[0, 0, 0]];
    if wrong.iter().any(|specifier| mhu.ring(specifier).is_ok()) {
        return TestResult::Fail("a mailbox rings that there is not");
    }
    let ((first, on_first), (second, on_second)) = (counter(), counter());
    if mhu.listen(&[0, 5], on_first).is_err()
        || mhu.listen(&[0, 7], on_second.clone()).is_err()
        || requests.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("two mailboxes of one register do not share its interrupt");
    }
    if mhu.listen(&[0, 7], on_second.clone()).is_ok() || mhu.listen(&[1, 7], on_second).is_ok() {
        return TestResult::Fail("somebody listens without an interrupt, or twice");
    }
    // One that is listened to, and one that is not.
    hardware.set(0, (1 << 5) | (1 << 6));
    if !mhu.interrupt(0) || hardware.get(0) != 0 || mhu.interrupt(0) {
        return TestResult::Fail("the interrupt does not end");
    }
    let counts = [first, second].map(|count| count.load(Ordering::Relaxed));
    if counts != [1, 0] {
        return TestResult::Fail("the wrong mailbox is told");
    }
    // An access to the secure register could stop the machine.
    if hardware.highest.load(Ordering::Relaxed) >= 0x200 {
        return TestResult::Fail("the secure register is touched");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mailbox", smoke_mhu_doorbells);

/// `mhu_startup`, `mhu_send_data` and `mhu_rx_interrupt`.
fn smoke_mhu_whole_registers() -> TestResult {
    let hardware = Hardware::new(Kind::Mhu);
    hardware.set(0x100, 0xff);
    let mhu = Mhu::new(hardware.clone(), false, Box::new(|_| true));
    if mhu.ring(&[0]).is_err() || hardware.get(0x100) != 1 {
        return TestResult::Fail("the register keeps what the boot loader left");
    }
    // It is cleared once only: the other side may not have looked yet.
    hardware.set(0x100, 0b10);
    if mhu.ring(&[0]).is_err() || hardware.get(0x100) != 0b11 || mhu.ring(&[0, 0]).is_ok() {
        return TestResult::Fail("a register does not ring as in Linux");
    }
    let (count, received) = counter();
    hardware.set(0x20, 0x8000_0001);
    if mhu.listen(&[1], received).is_err() || !mhu.interrupt(1) || hardware.get(0x20) != 0 {
        return TestResult::Fail("the register does not interrupt");
    }
    if count.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a value is not one message");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mailbox", smoke_mhu_whole_registers);

/// `mhuv2_mbox_of_xlate`, `mhuv2_doorbell_send_data`, `mhuv2_doorbell_rx_startup` and
/// `mhuv2_receiver_interrupt`.
fn smoke_mhuv2_windows() -> TestResult {
    // Data in two windows, two windows of doorbells, one for data, one for doorbells.
    let protocols = [1, 2, 0, 2, 1, 1, 0, 1];
    let frame = |kind: Kind, windows: u32, minor: u32, protocols: &[u32]| {
        let hardware = Hardware::new(kind);
        hardware.set(0xf80, windows);
        hardware.set(0xf8c, 1);
        hardware.set(0xfcc, 0x10 | minor);
        let mhu = MhuV2::new(hardware.clone(), kind == Kind::Sender, protocols);
        mhu.map(|mhu| (hardware, mhu))
    };
    let Some((hardware, sender)) = frame(Kind::Sender, 7, 1, &protocols) else {
        return TestResult::Fail("a sender does not come up");
    };
    if hardware.get(0xf88) != 1 {
        return TestResult::Fail("the receiver is not asked to wake up");
    }
    // (first cell, window)
    for (offset, window) in [(1, 2), (2, 3), (4, 5)] {
        if sender.ring(&[offset, 9]).is_err() || hardware.get(window * 0x20) != 1 << 9 {
            return TestResult::Fail("a doorbell is in another window than in Linux");
        }
    }
    let wrong: [&[u32]; 5] = [&[0, 0], &[3, 0], &[5, 0], &[1, 32], &[1]];
    if wrong.iter().any(|specifier| sender.ring(specifier).is_ok()) {
        return TestResult::Fail("a mailbox rings that is no doorbell");
    }
    let Some((hardware, receiver)) = frame(Kind::Receiver, 7, 1, &protocols) else {
        return TestResult::Fail("a receiver does not come up");
    };
    let ((count, received), (_, other)) = (counter(), counter());
    if receiver.ring(&[1, 0]).is_ok() || sender.listen(&[1, 0], other).is_ok() {
        return TestResult::Fail("a frame works in both directions");
    }
    if receiver.listen(&[4, 1], received).is_err() || hardware.get(0xf98) != 1 << 2 {
        return TestResult::Fail("a receiver does not interrupt");
    }
    let masks = [2, 5].map(|window: usize| hardware.get(window * 0x20 + 0x10));
    if masks != [u32::MAX, !0b10] {
        return TestResult::Fail("other bits interrupt than those that somebody listens to");
    }
    hardware.set(5 * 0x20, 0b110);
    if !receiver.interrupt(0) || hardware.get(5 * 0x20) != 0b100 || receiver.interrupt(0) {
        return TestResult::Fail("the interrupt does not end");
    }
    if count.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("who listens is not told once");
    }
    // Version 2.0 has no interrupt for all windows.
    let old = frame(Kind::Receiver, 7, 0, &protocols);
    if old.is_none_or(|(hardware, _)| hardware.get(0xf98) != 0) {
        return TestResult::Fail("an old receiver is asked for what it does not have");
    }
    // Too few windows, half a pair, no window, an unknown protocol, nothing.
    let wrong: [(u32, &[u32]); 5] = [
        (5, &protocols),
        (7, &[0, 1, 0]),
        (7, &[0, 0]),
        (7, &[2, 1]),
        (7, &[]),
    ];
    for (windows, protocols) in wrong {
        if frame(Kind::Sender, windows, 1, protocols).is_some() {
            return TestResult::Fail("a frame comes up that Linux refuses");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mailbox", smoke_mhuv2_windows);
