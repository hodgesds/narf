// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of `narf_usb4_native_control`: the platform USB4
//! `_OSC` ownership handshake a Thunderbolt module must win before
//! it starts NHI ring 0, mirroring the built-in CM's
//! `drivers/thunderbolt/src/firmware.rs` (Linux `drivers/acpi/bus.c`
//! and USB4 `_OSC`): platform `_OSC` must grant USB4 capability
//! (bit 18), then the USB4 `_OSC` query/commit pair ANDs the
//! requested tunnel mask (USB3|DP|PCIe|XDomain) with firmware's
//! grant. The result is cached: `_OSC` is a platform-wide,
//! once-per-boot negotiation, and a second commit from another
//! module (or a reloaded one) must observe the same grant rather
//! than renegotiate against firmware.

use alloc::vec::Vec;
use narf_aml::Value;
use narf_lib::sync::IrqSafeSpinLock;

/// USB4 `_OSC` control bits requested: USB3, DisplayPort, PCIe
/// tunnelling and XDomain connections (bits 0..3).
pub const CONTROL_REQUEST: u32 = 0x0F;

/// Cached handshake outcome: `None` = not yet negotiated,
/// `Some(None)` = firmware refused, `Some(Some(mask))` = grant.
static GRANT: IrqSafeSpinLock<Option<Option<u32>>> = IrqSafeSpinLock::new(None);

fn handshake(uuid: [u8; 16], caps: &[u32]) -> Option<Vec<u32>> {
    let mut input = caps.to_vec();
    for query in [true, false] {
        input[0] = u32::from(query);
        let bytes: Vec<u8> = input.iter().flat_map(|v| v.to_le_bytes()).collect();
        let value = narf_aml::eval::evaluate_method(
            "\\_SB._OSC",
            &[
                Value::Buffer(narf_aml::shared_bytes(&uuid)),
                Value::Integer(1),
                Value::Integer(caps.len() as u64),
                Value::Buffer(narf_aml::shared_bytes(&bytes)),
            ],
        )
        .ok()?;
        let Value::Buffer(bytes) = value else {
            return None;
        };
        if bytes.len() != caps.len() * 4 {
            return None;
        }
        let output: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        if output[0] & 0x0e != 0 || (!query && output[0] & 0x10 != 0) {
            return None;
        }
        for i in 1..input.len() {
            input[i] &= output[i];
        }
    }
    Some(input)
}

fn negotiate() -> Option<u32> {
    let platform = handshake(
        [
            0x6e, 0xb0, 0x11, 0x08, 0x27, 0x4a, 0xf9, 0x44, 0x8d, 0x60, 0x3c, 0xbb, 0xc2, 0x2e,
            0x7b, 0x48,
        ],
        &[0, 1 << 18],
    )?;
    if platform[1] & (1 << 18) == 0 {
        return None;
    }
    let usb = handshake(
        [
            0x3a, 0xd1, 0xa0, 0x23, 0xab, 0x26, 0x6c, 0x48, 0x9c, 0x5f, 0x0f, 0xfa, 0x52, 0x5a,
            0x57, 0x5a,
        ],
        &[0, 0, CONTROL_REQUEST],
    )?;
    (usb[2] != 0).then_some(usb[2])
}

/// The granted USB4 native-control mask, negotiating on first call.
/// Task context only (AML evaluation), no IRQ lock held by caller;
/// the cache lock is dropped across the handshake and rechecked, so
/// a racing second caller observes the first caller's grant.
pub fn native_control() -> Option<u32> {
    if let Some(cached) = *GRANT.lock() {
        return cached;
    }
    let grant = negotiate();
    let mut slot = GRANT.lock();
    if slot.is_none() {
        *slot = Some(grant);
    }
    slot.unwrap_or(grant)
}
