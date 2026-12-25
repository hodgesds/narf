// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2019 Synopsys, Inc. and/or its affiliates.
// Copyright (c) 2021 Pengutronix, Oleksij Rempel <kernel@pengutronix.de>
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/net/core/selftests.c
// Modified 2026-12-24: rewritten in Rust for NARF.
// Linux kernel credits: see LICENSES.md.

//! `ethtool -t`: frames sent round through the PHY.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_net::nic::Diagnostic;
use narf_time::Deadline;

use super::chip::Chip;
use super::net::Port;

pub const COUNT: usize = 7;

/// `net_selftests`.
const NAMES: [&str; COUNT] = [
    " 1. Carrier",
    " 2. PHY dev is present",
    " 3. PHY internal loopback, enab",
    " 4. PHY internal loopback, UDP",
    " 5. PHY internal loopback, MTU",
    " 6. PHY internal loopback, TCP",
    " 7. PHY internal loopback, disa",
];

/// `NET_LB_TIMEOUT`.
const TIMEOUT_MS: u64 = 200;
const MAGIC: [u8; 8] = 0xdead_cafe_cafe_dead_u64.to_be_bytes();
const ETHERNET: usize = 14;
const IPV4: usize = 20;
const UDP: usize = 8;
const TCP: usize = 20;
/// `struct netsfhdr`: version, magic, id.
const MARK: usize = 13;

/// What a test waits for.
#[derive(Debug)]
pub struct Listener {
    expected: IrqSafeSpinLock<Option<Expected>>,
    /// 0 nothing is expected, 1 waiting, 2 it came.
    state: AtomicU8,
}

#[derive(Clone, Copy, Debug)]
struct Expected {
    to: [u8; 6],
    tcp: bool,
    id: u8,
}

impl Listener {
    pub const fn new() -> Self {
        Self {
            expected: IrqSafeSpinLock::new(None),
            state: AtomicU8::new(0),
        }
    }
    /// `net_test_loopback_validate`. Every received frame passes here.
    pub fn hear(&self, frame: &[u8]) {
        if self.state.load(Ordering::Acquire) != 1 {
            return;
        }
        if self.expected.lock().is_some_and(|e| e.is(frame)) {
            self.state.store(2, Ordering::Release);
        }
    }
}

impl Default for Listener {
    fn default() -> Self {
        Self::new()
    }
}

impl Expected {
    fn is(&self, frame: &[u8]) -> bool {
        let transport = if self.tcp { TCP } else { UDP };
        let mark = ETHERNET + IPV4 + transport;
        let Some(mark) = frame.get(mark..mark + MARK) else {
            return false;
        };
        let protocol = if self.tcp { 6 } else { 17 };
        frame[..6] == self.to
            && frame[12..15] == [0x08, 0x00, 0x45]
            && frame[ETHERNET + 9] == protocol
            && mark[4..12] == MAGIC
            && mark[12] == self.id
    }
}

/// `net_test_get_skb`. `size`: the whole frame's, if it is to be longer.
fn frame(e: &Expected, size: usize) -> Vec<u8> {
    let transport = if e.tcp { TCP } else { UDP };
    let size = size.max(ETHERNET + IPV4 + transport + MARK);
    let mut f = vec![0u8; size];
    f[..6].copy_from_slice(&e.to);
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    let ip = &mut f[ETHERNET..];
    let total = (size - ETHERNET) as u16;
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[8] = 32;
    ip[9] = if e.tcp { 6 } else { 17 };
    let sum = narf_net::pkt::ip_checksum(&ip[..IPV4]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let body = &mut ip[IPV4..];
    let mark = &mut body[transport..transport + MARK];
    mark[4..12].copy_from_slice(&MAGIC);
    mark[12] = e.id;
    let at = if e.tcp {
        body[12] = 5 << 4;
        16
    } else {
        body[4..6].copy_from_slice(&(total - IPV4 as u16).to_be_bytes());
        6
    };
    let sum = narf_net::pkt_tcp::ipv4_pseudo_checksum_proto([0; 4], [0; 4], ip[9], &ip[IPV4..]);
    ip[IPV4 + at..IPV4 + at + 2].copy_from_slice(&sum.to_be_bytes());
    f
}

/// `__net_test_loopback`.
async fn round_trip(port: &Port, tcp: bool, id: u8, size: usize) -> bool {
    let expected = Expected {
        to: port.station_address(),
        tcp,
        id,
    };
    let listener = &port.selftest;
    *listener.expected.lock() = Some(expected);
    listener.state.store(1, Ordering::Release);
    if port.send(&frame(&expected, size)).is_ok() {
        let until = Deadline::after_ms(TIMEOUT_MS);
        while listener.state.load(Ordering::Acquire) != 2 && !until.expired() {
            narf_time::sleep_ms(1).await;
        }
    }
    listener.state.swap(0, Ordering::AcqRel) == 2
}

/// `net_selftest`: which tests passed.
pub async fn run(port: &Port, chip: &mut Chip) -> [bool; COUNT] {
    let mut passed = [
        port.link_up(),
        chip.has_phy(),
        false,
        false,
        false,
        false,
        false,
    ];
    if !port.is_open() || !chip.has_phy() {
        return passed;
    }
    passed[2] = chip.set_loopback(true).await.is_ok();
    passed[3] = round_trip(port, false, 0, 0).await;
    passed[4] = round_trip(port, false, 1, port.mtu() as usize).await;
    passed[5] = round_trip(port, true, 2, 0).await;
    passed[6] = chip.set_loopback(false).await.is_ok();
    passed
}

pub fn results(passed: [bool; COUNT]) -> Vec<Diagnostic> {
    NAMES
        .into_iter()
        .zip(passed)
        .map(|(name, passed)| Diagnostic { name, passed })
        .collect()
}
