// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel smokes for the USB Bluetooth (btusb) driver.
//!
//! Moved verbatim from `narf-drivers-usb`'s `tests.rs` when btusb became its
//! own dual-build crate; the test group names (`drivers/usb/btusb`) are
//! unchanged so existing `--subsystem` filters keep selecting them.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

// ── btusb ──────────────────────────────────────────────────────────

/// The USB-IF Wireless Controllers class triple for a Bluetooth
/// programming interface (Vol 4 Part B + USB-IF v1.0).
fn smoke_btusb_class_triple_constants() -> TestResult {
    use crate::btusb::{USB_CLASS_WIRELESS, USB_PROTOCOL_BLUETOOTH, USB_SUBCLASS_RF};
    if USB_CLASS_WIRELESS != 0xE0 || USB_SUBCLASS_RF != 0x01 || USB_PROTOCOL_BLUETOOTH != 0x01 {
        return TestResult::Fail("btusb class triple drift");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_class_triple_constants);

/// Build a synthetic Configuration Descriptor declaring a
/// 0xE0/0x01/0x01 interface with the three required endpoints —
/// interrupt-IN, bulk-IN, bulk-OUT — and check that `find_bt_endpoints`
/// extracts them in the right order. Wire layout per USB 2.0
/// §9.6.3 / §9.6.5 / §9.6.6 — the same shape btusb sees on attach.
fn smoke_btusb_find_endpoints_minimal_descriptor() -> TestResult {
    use crate::btusb::find_bt_endpoints;
    use crate::xhci::EndpointKind;

    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xE0, 0x01, 0x01, 0]);
    // EP1 IN, interrupt — event endpoint (mps=16, bInterval=1).
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    // EP2 IN, bulk — ACL-IN (mps=64).
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    // EP2 OUT, bulk — ACL-OUT (mps=64).
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;

    let eps = match find_bt_endpoints(&cfg) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("find_bt_endpoints did not match"),
    };
    if eps.interface != 0 || eps.config_value != 1 {
        return TestResult::Fail("interface / configValue mismatch");
    }
    if eps.event_in.ep_addr != 0x81 || !matches!(eps.event_in.kind, EndpointKind::InterruptIn) {
        return TestResult::Fail("event-IN mis-identified");
    }
    if eps.acl_in.ep_addr != 0x82 || !matches!(eps.acl_in.kind, EndpointKind::BulkIn) {
        return TestResult::Fail("ACL-IN mis-identified");
    }
    if eps.acl_out.ep_addr != 0x02 || !matches!(eps.acl_out.kind, EndpointKind::BulkOut) {
        return TestResult::Fail("ACL-OUT mis-identified");
    }
    if eps.event_in.max_packet != 16 || eps.acl_in.max_packet != 64 {
        return TestResult::Fail("max-packet sizes did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_find_endpoints_minimal_descriptor
);

/// A configuration descriptor with a non-Bluetooth interface (e.g.
/// HID 0x03/0x01/0x01) must NOT match — returns `NotBluetooth`.
fn smoke_btusb_find_endpoints_rejects_non_bluetooth_interface() -> TestResult {
    use crate::btusb::{find_bt_endpoints, BtUsbError};
    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 1, 0x03, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;
    match find_bt_endpoints(&cfg) {
        Err(BtUsbError::NotBluetooth) => TestResult::Pass,
        Ok(_) => TestResult::Fail("matched a non-Bluetooth interface"),
        Err(_) => TestResult::Fail("wrong error variant"),
    }
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_find_endpoints_rejects_non_bluetooth_interface
);

/// A Bluetooth interface missing its bulk-OUT endpoint must be
/// rejected — Stage 0 requires all three (event-IN + bulk-IN +
/// bulk-OUT) to build a usable transport.
fn smoke_btusb_find_endpoints_rejects_missing_bulk_out() -> TestResult {
    use crate::btusb::{find_bt_endpoints, BtUsbError};
    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 2, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;
    match find_bt_endpoints(&cfg) {
        Err(BtUsbError::NotBluetooth) => TestResult::Pass,
        Ok(_) => TestResult::Fail("matched without bulk-OUT"),
        Err(_) => TestResult::Fail("wrong error variant"),
    }
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_find_endpoints_rejects_missing_bulk_out
);

/// On QEMU's default TCG x86_64 there's no USB Bluetooth controller,
/// so `attached_count` should be 0 after the supervisor's enumeration
/// passes.
fn smoke_btusb_no_bluetooth_on_qemu() -> TestResult {
    if crate::btusb::attached_count() != 0 {
        return TestResult::Fail("btusb registry should be empty on QEMU TCG");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_no_bluetooth_on_qemu);

/// Build a synthetic Configuration Descriptor for a Bluetooth USB
/// adapter in the shape real adapters use (USB 2.0 §9.6.3 / §9.6.5 /
/// §9.6.6; Vol 4 Part B §2.1): interface 0 alt 0 carries the base
/// three endpoints (interrupt-IN events, bulk-IN/OUT ACL); each
/// further alternate adds an isoch IN/OUT pair at the SAME endpoint
/// addresses (0x83 IN / 0x03 OUT) with a growing `wMaxPacketSize`.
///
/// The sizes are test vectors chosen to exercise alternate
/// selection (9 / 17 / 25 bytes, including the 3-byte SCO header),
/// not a capture from a specific device.
fn btusb_cfg_with_sco_alts() -> alloc::vec::Vec<u8> {
    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    // Interface 0, alt 0, 3 endpoints — no isoch endpoints.
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    // Interface 0, alt 1, 5 endpoints — isoch pair, mps 9.
    cfg.extend_from_slice(&[9, 0x04, 0, 1, 5, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x83, 0x01, 0x09, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x03, 0x01, 0x09, 0x00, 0x01]);
    // Interface 0, alt 2, 5 endpoints — isoch pair, mps 17.
    cfg.extend_from_slice(&[9, 0x04, 0, 2, 5, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x83, 0x01, 0x11, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x03, 0x01, 0x11, 0x00, 0x01]);
    // Interface 0, alt 3, 5 endpoints — isoch pair, mps 25.
    cfg.extend_from_slice(&[9, 0x04, 0, 3, 5, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x83, 0x01, 0x19, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x03, 0x01, 0x19, 0x00, 0x01]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;
    cfg
}

/// `find_bt_endpoints` records the SCO isoch endpoints of every
/// alternate setting — addresses, kinds, max-packet sizes — while
/// the base three endpoints still resolve from alt 0, and
/// alternate selection picks the smallest sufficient budget (or
/// the largest, for the bind-time choice).
fn smoke_btusb_find_endpoints_records_sco_alts() -> TestResult {
    use crate::btusb::find_bt_endpoints;
    use crate::xhci::EndpointKind;

    let cfg = btusb_cfg_with_sco_alts();
    let eps = match find_bt_endpoints(&cfg) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("find_bt_endpoints did not match SCO descriptor"),
    };
    if eps.event_in.ep_addr != 0x81 || eps.acl_in.ep_addr != 0x82 || eps.acl_out.ep_addr != 0x02 {
        return TestResult::Fail("base endpoints mis-identified under SCO alts");
    }
    if eps.sco_alt_count() != 3 || !eps.has_sco() {
        return TestResult::Fail("expected 3 SCO alternates");
    }
    for (idx, (want_alt, want_mps)) in [(1u8, 9u16), (2, 17), (3, 25)].iter().enumerate() {
        let Some(alt) = eps.sco_alts[idx] else {
            return TestResult::Fail("missing SCO alternate");
        };
        if alt.alt_setting != *want_alt {
            return TestResult::Fail("SCO alternate number mismatch");
        }
        let (Some(sco_in), Some(sco_out)) = (alt.sco_in, alt.sco_out) else {
            return TestResult::Fail("SCO alternate missing a direction");
        };
        if sco_in.ep_addr != 0x83 || !matches!(sco_in.kind, EndpointKind::IsochIn) {
            return TestResult::Fail("SCO-IN mis-identified");
        }
        if sco_out.ep_addr != 0x03 || !matches!(sco_out.kind, EndpointKind::IsochOut) {
            return TestResult::Fail("SCO-OUT mis-identified");
        }
        if sco_in.max_packet != *want_mps || sco_out.max_packet != *want_mps {
            return TestResult::Fail("SCO max-packet did not round-trip");
        }
        if !alt.is_complete() || alt.packet_budget() != Some(*want_mps) {
            return TestResult::Fail("SCO alternate budget mismatch");
        }
    }
    // Smallest sufficient alternate for each payload size
    // (packet = payload + 3-byte SCO header).
    if eps.sco_alt_for_payload(6).map(|a| a.alt_setting) != Some(1) {
        return TestResult::Fail("6-byte SCO payload did not select alt 1");
    }
    if eps.sco_alt_for_payload(14).map(|a| a.alt_setting) != Some(2) {
        return TestResult::Fail("14-byte SCO payload did not select alt 2");
    }
    if eps.sco_alt_for_payload(22).map(|a| a.alt_setting) != Some(3) {
        return TestResult::Fail("22-byte SCO payload did not select alt 3");
    }
    if eps.sco_alt_for_payload(23).is_some() {
        return TestResult::Fail("oversize SCO payload selected an alternate");
    }
    // Bind-time choice: largest budget.
    if eps.best_sco_alt().map(|a| a.alt_setting) != Some(3) {
        return TestResult::Fail("bind-time SCO alternate is not alt 3");
    }
    if eps.best_sco_alt().and_then(|a| a.packet_budget()) != Some(25) {
        return TestResult::Fail("bind-time SCO budget mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_find_endpoints_records_sco_alts
);

/// The minimal Stage-0 descriptor (alt 0 only) still resolves, with
/// an empty SCO table: a device with no isoch endpoints binds for
/// ACL/events, and SCO is refused at the transport, not at discovery.
fn smoke_btusb_find_endpoints_no_sco_alts() -> TestResult {
    use crate::btusb::find_bt_endpoints;

    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;

    let eps = match find_bt_endpoints(&cfg) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("find_bt_endpoints did not match"),
    };
    if eps.sco_alt_count() != 0 || eps.has_sco() {
        return TestResult::Fail("alt-0-only descriptor reported SCO alternates");
    }
    if eps.best_sco_alt().is_some() || eps.sco_alt_for_payload(0).is_some() {
        return TestResult::Fail("no-SCO descriptor selected an alternate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_find_endpoints_no_sco_alts);

/// A half-populated alternate (isoch-OUT but no isoch-IN) is
/// recorded so diagnostics can show what the device offered, but
/// is never selectable — SCO is bidirectional.
fn smoke_btusb_sco_partial_alt_not_selectable() -> TestResult {
    use crate::btusb::find_bt_endpoints;

    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    // Interface 0, alt 1 — isoch-OUT only, no isoch-IN.
    cfg.extend_from_slice(&[9, 0x04, 0, 1, 4, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x03, 0x01, 0x09, 0x00, 0x01]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;

    let eps = match find_bt_endpoints(&cfg) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("find_bt_endpoints did not match"),
    };
    if eps.sco_alt_count() != 1 {
        return TestResult::Fail("partial SCO alternate not recorded");
    }
    if eps.has_sco() || eps.best_sco_alt().is_some() || eps.sco_alt_for_payload(0).is_some() {
        return TestResult::Fail("half-populated SCO alternate treated as usable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_sco_partial_alt_not_selectable
);

/// A transport with no isoch endpoints refuses every SCO operation
/// with `Unsupported` — without touching the xHC. The old code
/// answered `Ok(())` on `send_sco` by routing SCO to bulk-OUT.
fn smoke_btusb_sco_transport_fails_closed_without_isoch() -> TestResult {
    use crate::btusb::__test_transport_without_sco;
    use narf_bluetooth::transport::{HciTransport, TransportError};

    let t = __test_transport_without_sco(0, 1);
    if t.sco_available() || t.sco_alt_setting().is_some() {
        return TestResult::Fail("no-SCO transport reported SCO available");
    }
    if t.send_sco(&[0x01, 0x00, 0x02, 0x11, 0x22]) != Err(TransportError::Unsupported) {
        return TestResult::Fail("send_sco without isoch endpoints did not fail closed");
    }
    if t.recv_sco() != Err(TransportError::Unsupported) {
        return TestResult::Fail("recv_sco without isoch endpoints did not fail closed");
    }
    if t.select_sco_alt_setting(0) != Err(TransportError::Unsupported) {
        return TestResult::Fail("alt selection without isoch endpoints did not fail closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_sco_transport_fails_closed_without_isoch
);

/// Scripted SCO conversation against the fixture descriptor: an
/// outbound `ScoData` packet is encoded, checked against the
/// selected alternate's isoch budget, and the same wire bytes are
/// decoded as the inbound packet — the send/recv framing the isoch
/// endpoints carry, without live hardware.
fn smoke_btusb_sco_packet_conversation() -> TestResult {
    use crate::btusb::find_bt_endpoints;
    use narf_bluetooth::hci::ScoData;

    let cfg = btusb_cfg_with_sco_alts();
    let eps = match find_bt_endpoints(&cfg) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("find_bt_endpoints did not match SCO descriptor"),
    };
    // Outbound: 6 payload bytes on handle 1, correct status.
    let mut payload: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    payload.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    let out = ScoData {
        handle: 0x0001,
        packet_status: 0,
        data: payload,
    };
    let encoded = out.encode();
    if encoded.len() != 9 || encoded[0] != 0x01 || encoded[1] != 0x00 || encoded[2] != 0x06 {
        return TestResult::Fail("SCO packet header did not encode");
    }
    // Smallest fitting alternate is alt 1 (budget 9); the 9-byte
    // packet fits exactly, and the bind-time (largest) alternate
    // fits it with room.
    let Some(alt1) = eps.sco_alt_for_payload(6) else {
        return TestResult::Fail("no alternate fits the outbound SCO packet");
    };
    if alt1.alt_setting != 1 {
        return TestResult::Fail("outbound SCO packet picked the wrong alternate");
    }
    if encoded.len() > alt1.packet_budget().unwrap_or(0) as usize {
        return TestResult::Fail("outbound SCO packet exceeds its alternate's budget");
    }
    if encoded.len()
        > eps
            .best_sco_alt()
            .and_then(|a| a.packet_budget())
            .unwrap_or(0) as usize
    {
        return TestResult::Fail("outbound SCO packet exceeds the bind-time budget");
    }
    // Inbound: the same wire bytes arrive on isoch-IN; decode them.
    let inbound = match ScoData::decode(&encoded) {
        Some(p) => p,
        None => return TestResult::Fail("inbound SCO packet did not decode"),
    };
    if inbound.handle != 0x0001 || inbound.packet_status != 0 || inbound.data != out.data {
        return TestResult::Fail("inbound SCO packet contents mismatch");
    }
    // Oversize: a 23-byte payload needs 26 bytes on the wire and
    // fits no alternate — refused, never truncated.
    if eps.sco_alt_for_payload(23).is_some() {
        return TestResult::Fail("oversize SCO packet selected an alternate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_sco_packet_conversation);

/// WCN6855 vendor version data is a fixed 20-byte little-endian record. The
/// multi-NVM flag combines chip/platform bytes into the board-specific suffix.
fn smoke_btusb_qca_version_and_board_id() -> TestResult {
    use crate::btusb_qca::QcaVersion;

    let mut raw = [0u8; 20];
    raw[0..4].copy_from_slice(&0x0013_0201u32.to_le_bytes());
    raw[4..8].copy_from_slice(&7u32.to_le_bytes());
    raw[8..12].copy_from_slice(&0x400C_1211u32.to_le_bytes());
    raw[12] = 0x01;
    raw[13] = 0x0A;
    raw[14..16].copy_from_slice(&0x8000u16.to_le_bytes());
    let Some(version) = QcaVersion::decode(&raw) else {
        return TestResult::Fail("WCN6855 version record did not decode");
    };
    if version.rom_version != 0x0013_0201 || version.board_id() != 0x010A {
        return TestResult::Fail("WCN6855 version or board ID decoded incorrectly");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_qca_version_and_board_id);

/// Runtime NVM selection includes both the GlobalFoundries variant and the
/// board ID, while the rampatch is selected only by ROM version.
fn smoke_btusb_qca_firmware_names() -> TestResult {
    use crate::btusb_qca::{firmware_names, QcaVersion};

    let names = firmware_names(QcaVersion {
        rom_version: 0x0013_0201,
        ram_version: 0x400C_1211,
        chip_id: 0x01,
        platform_id: 0x0A,
        flag: 0x8000,
        ..QcaVersion::default()
    });
    if names.rampatch != "qca/rampatch_usb_00130201.bin" {
        return TestResult::Fail("WCN6855 rampatch name is wrong");
    }
    if names.nvm != "qca/nvm_usb_00130201_gf_010a.bin" {
        return TestResult::Fail("WCN6855 NVM name is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_qca_firmware_names);

/// The rampatch header embeds high/low ROM halves followed by the patch
/// revision. Reject a stale patch even when its ROM identity matches.
fn smoke_btusb_qca_rampatch_validation() -> TestResult {
    use crate::btusb_qca::{validate_rampatch_image, QcaError, QcaVersion};

    let version = QcaVersion {
        rom_version: 0x0013_0201,
        patch_version: 6,
        ..QcaVersion::default()
    };
    let mut image = [0u8; 40];
    image[16..18].copy_from_slice(&0x0013u16.to_le_bytes());
    image[18..20].copy_from_slice(&0x0201u16.to_le_bytes());
    image[20..22].copy_from_slice(&7u16.to_le_bytes());
    if validate_rampatch_image(&image, version).is_err() {
        return TestResult::Fail("valid WCN6855 rampatch header rejected");
    }
    image[20..22].copy_from_slice(&6u16.to_le_bytes());
    if validate_rampatch_image(&image, version) != Err(QcaError::FirmwareInvalid) {
        return TestResult::Fail("stale WCN6855 rampatch accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_qca_rampatch_validation);

fn smoke_btusb_qca_rome_and_wcn785x() -> TestResult {
    use crate::btusb_qca::{firmware_names, validate_rampatch_image, QcaError, QcaVersion};
    use narf_bluetooth::btusb_quirks::{firmware_paths, identify, Quirk};
    for (vid, pid, quirk) in [
        (0x0cf3, 0x535b, Quirk::QualcommRome),
        (0x13d3, 0x3501, Quirk::QualcommRome),
        (0x0cf3, 0xe700, Quirk::QualcommWcn6855),
        (0x10ab, 0x9f09, Quirk::QualcommWcn6855),
        (0x04ca, 0x3a27, Quirk::QualcommWcn6855),
        (0x2c7c, 0x0132, Quirk::QualcommWcn6855),
    ] {
        if identify(vid, pid) != Some(quirk) || identify(0xffff, pid).is_some() {
            return TestResult::Fail("Qualcomm USB match is not exact");
        }
    }
    for (rom, len, off) in [
        (0x100, 20, 8),
        (0x101, 20, 8),
        (0x200, 28, 16),
        (0x201, 28, 16),
        (0x300, 28, 16),
        (0x302, 28, 16),
        (0x0019_0200, 40, 16),
    ] {
        let version = QcaVersion {
            rom_version: rom,
            chip_id: 0xff,
            platform_id: 0xff,
            flag: 0x8000,
            ..QcaVersion::default()
        };
        let quirk = if rom > 0xffff {
            Quirk::QualcommWcn6855
        } else {
            Quirk::QualcommRome
        };
        let names = firmware_names(version);
        if version.board_id() != 0
            || !firmware_paths(quirk).iter().any(|(patch, nvm)| {
                names.rampatch.strip_prefix("qca/") == Some(*patch)
                    && names.nvm.strip_prefix("qca/") == *nvm
            })
        {
            return TestResult::Fail("ROM firmware candidates or invalid board sentinel");
        }
        let mut image = [0u8; 40];
        image[off..off + 2].copy_from_slice(&((rom >> 16) as u16).to_le_bytes());
        image[off + 2..off + 4].copy_from_slice(&(rom as u16).to_le_bytes());
        image[off + 4] = 1;
        if validate_rampatch_image(&image[..len], version).is_err()
            || validate_rampatch_image(&image[..len - 1], version) != Err(QcaError::FirmwareInvalid)
        {
            return TestResult::Fail("incorrect rampatch header size or offset");
        }
        image[off + 2] ^= 1;
        if validate_rampatch_image(&image, version) != Err(QcaError::FirmwareInvalid) {
            return TestResult::Fail("mismatched Qualcomm ROM accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_qca_rome_and_wcn785x);

/// HCI Command Complete retains its leading Status byte. Keep the USB
/// Stage-0 parser aligned with the shared Bluetooth controller parser.
fn smoke_btusb_local_version_skips_status() -> TestResult {
    use crate::btusb::{
        apply_bd_addr_return, apply_buffer_size_return, controller_info_from_version_return,
    };

    let ret = [
        0x00, // Status
        0x0C, // HCI version 5.3
        0x10, 0x00, // HCI revision 0x0010
        0x0C, // LMP version
        0xD7, 0x00, // Qualcomm company ID 0x00d7
        0x34, 0x12, // LMP subversion 0x1234
    ];
    let info = match controller_info_from_version_return(&ret) {
        Ok(info) => info,
        Err(_) => return TestResult::Fail("valid Read Local Version response rejected"),
    };
    if info.hci_version != 0x0C
        || info.hci_revision != 0x0010
        || info.manufacturer != 0x00D7
        || info.lmp_subversion != 0x1234
    {
        return TestResult::Fail("Read Local Version response shifted by status byte");
    }
    let mut info = info;
    if apply_bd_addr_return(&mut info, &[0, 1, 2, 3, 4, 5, 6]).is_err()
        || info.bd_addr != [1, 2, 3, 4, 5, 6]
    {
        return TestResult::Fail("Read BD_ADDR response decoded incorrectly");
    }
    if apply_buffer_size_return(&mut info, &[0, 0x40, 0x01, 0x20, 0x10, 0, 8, 0]).is_err()
        || info.acl_data_mtu != 0x0140
        || info.sco_data_mtu != 0x20
        || info.acl_total_num != 16
        || info.sco_total_num != 8
    {
        return TestResult::Fail("Read Buffer Size response decoded incorrectly");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_local_version_skips_status);

/// The transport's SCO paths are called from inside executor polls —
/// the HCI pump task's `pump_once` calls `recv_sco` every step — where
/// the halting `block_on` panics ("called from inside executor poll").
/// They poll a staged iso TD or bridge with `block_on_spin`, as the ACL
/// paths do, so each returns inside a task poll. The device is absent
/// (an idle slot), so every transfer fails fast.
fn smoke_btusb_sco_paths_run_inside_an_executor_poll() -> TestResult {
    use crate::btusb::__test_transport_with_sco;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_bluetooth::hci::Event;
    use narf_bluetooth::transport::HciTransport;

    let Some(c) = crate::xhci::first_controller() else {
        return TestResult::Skip("no xHCI controller");
    };
    let slot = c.max_slots();
    if c.device_generation(slot).is_some() {
        return TestResult::Skip("no idle slot");
    }
    let t = Arc::new(__test_transport_with_sco(c.id(), slot));
    // A SCO link is up, so `recv_sco` stages an iso-IN TD.
    t.__test_note_event(&Event {
        code: 0x2c,
        params: alloc::vec![0, 0x40, 0x00, 1, 2, 3, 4, 5, 6, 0x02, 0, 0, 0, 0, 0, 0, 0],
    });
    let done = Arc::new(AtomicUsize::new(0));
    {
        let t = t.clone();
        let done = done.clone();
        let _ = narf_scheduler::spawn(async move {
            let _ = t.recv_sco();
            let _ = t.send_sco(&[0x40, 0x00, 1, 0xAA]);
            // Switching down to alt 2 issues SET_INTERFACE.
            let _ = t.select_sco_alt_setting(0);
            done.store(1, Ordering::Release);
        });
    }
    let finished = narf_scheduler::responsive_spin_until(
        || {
            let _ = narf_scheduler::poll_one_round();
            done.load(Ordering::Acquire) == 1
        },
        narf_time::Deadline::after_ms(3_000),
    );
    if !finished {
        return TestResult::Fail("SCO transport calls did not return inside an executor poll");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/sco",
    smoke_btusb_sco_paths_run_inside_an_executor_poll
);

// ── hci_usb (shared with btusb.ko) ─────────────────────────────────

/// A combo device's configuration: a vendor interface first, then the HCI
/// interface's alternate setting 0 (interrupt-IN, bulk pair) and an SCO
/// alternate setting with isochronous endpoints that must not be picked.
fn hci_usb_config() -> alloc::vec::Vec<u8> {
    let mut cfg = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 3, 2, 0, 0xE0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 3, 0, 1, 0xFF, 0xFF, 0xFF, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x85, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[9, 0x04, 1, 1, 2, 0xE0, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x83, 0x01, 0x09, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x03, 0x01, 0x09, 0x00, 0x01]);
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    cfg
}

/// `parse_hci_endpoints` picks the HCI interface's alternate setting 0 and
/// its interrupt-IN / bulk-IN / bulk-OUT endpoints, skipping another
/// interface's bulk endpoint and the SCO isochronous alternate setting,
/// and rejects truncated or endpoint-less descriptors.
fn smoke_hci_usb_parse_endpoints() -> TestResult {
    use crate::hci_usb::{parse_hci_endpoints, HciEndpoints};
    let cfg = hci_usb_config();
    let want = HciEndpoints {
        config_value: 2,
        interface: 0,
        event_in: 0x81,
        event_max_packet: 16,
        acl_in: 0x82,
        acl_out: 0x02,
    };
    if parse_hci_endpoints(&cfg) != Some(want) {
        return TestResult::Fail("HCI endpoints mis-identified");
    }
    // Cut inside the bulk-OUT endpoint descriptor.
    if parse_hci_endpoints(&cfg[..9 + 9 + 7 + 9 + 7 + 7 + 3]).is_some() {
        return TestResult::Fail("truncated descriptor parsed");
    }
    // Drop the bulk-OUT endpoint: no transport without it.
    let mut no_out = cfg[..9 + 9 + 7 + 9 + 7 + 7].to_vec();
    no_out[4] = 2;
    if parse_hci_endpoints(&no_out).is_some() {
        return TestResult::Fail("HCI interface without bulk-OUT accepted");
    }
    if parse_hci_endpoints(&[9, 0x04, 0, 0, 3, 0xE0, 1, 1, 0]).is_some() {
        return TestResult::Fail("descriptor without a configuration header accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_hci_usb_parse_endpoints);

/// HCI Command transfers: the class OUT SETUP packet and the
/// parameter-length check that keeps a malformed command off the wire.
fn smoke_hci_usb_command_framing() -> TestResult {
    use crate::hci_usb::{command_is_well_formed, command_setup};
    if command_setup(0, 3) != [0x20, 0, 0, 0, 0, 0, 3, 0] {
        return TestResult::Fail("HCI_Reset SETUP packet wrong");
    }
    if command_setup(2, 258) != [0x20, 0, 0, 0, 2, 0, 0x02, 0x01] {
        return TestResult::Fail("wIndex / wLength encoding wrong");
    }
    let reset = [0x03, 0x0c, 0x00];
    let mut long = alloc::vec![0u8; 258];
    long[2] = 255;
    let ok = command_is_well_formed(&reset)
        && command_is_well_formed(&long)
        && !command_is_well_formed(&[0x03, 0x0c])
        && !command_is_well_formed(&[0x03, 0x0c, 0x01])
        && !command_is_well_formed(&[0x03, 0x0c, 0x00, 0x00]);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("command length check wrong")
    }
}
kernel_test_in!("drivers/usb/btusb", smoke_hci_usb_command_framing);

/// Reassembly: an event split over interrupt transfers, two ACL packets
/// in one bulk transfer with a third split across the next, and a header
/// declaring more than the stream allows (dropped, then framing resumes on
/// the next transfer).
fn smoke_hci_usb_reassembly() -> TestResult {
    use crate::hci_usb::{Reassembler, Stream};
    use alloc::vec::Vec;

    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut events = Reassembler::new(Stream::Event);
    // Command Complete for HCI_Read_BD_ADDR: 2 + 10 bytes, 16-byte packets
    // would carry it whole; split it 5 / 7 like a full-speed endpoint.
    let event = [0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 1, 2, 3, 4, 5, 6];
    let mut sink = |p: &[u8]| packets.push(p.to_vec());
    if !events.push(&event[..5], &mut sink) || events.pending() != 5 {
        return TestResult::Fail("partial event not held");
    }
    if !events.push(&event[5..], &mut sink) || events.pending() != 0 {
        return TestResult::Fail("event not completed");
    }
    if packets != [event.to_vec()] {
        return TestResult::Fail("event bytes changed in reassembly");
    }

    packets.clear();
    let mut acl = Reassembler::new(Stream::Acl);
    let a = [0x01, 0x20, 0x02, 0x00, 0xaa, 0xbb];
    let b = [0x01, 0x10, 0x01, 0x00, 0xcc];
    let c = [0x02, 0x20, 0x03, 0x00, 0xdd, 0xee, 0xff];
    let mut first = Vec::new();
    first.extend_from_slice(&a);
    first.extend_from_slice(&b);
    first.extend_from_slice(&c[..2]);
    let mut sink = |p: &[u8]| packets.push(p.to_vec());
    if !acl.push(&first, &mut sink) || acl.pending() != 2 {
        return TestResult::Fail("ACL transfer with two packets not split");
    }
    if !acl.push(&c[2..], &mut sink) || acl.pending() != 0 {
        return TestResult::Fail("split ACL packet not completed");
    }
    if packets != [a.to_vec(), b.to_vec(), c.to_vec()] {
        return TestResult::Fail("ACL packets mis-framed");
    }

    packets.clear();
    // 0xffff + 4 bytes is past the 4 KiB limit: unframeable.
    let mut sink = |p: &[u8]| packets.push(p.to_vec());
    if acl.push(&[0x01, 0x20, 0xff, 0xff, 0x00], &mut sink) || acl.pending() != 0 {
        return TestResult::Fail("oversized ACL header not rejected");
    }
    if !acl.push(&a, &mut sink) || packets != [a.to_vec()] {
        return TestResult::Fail("framing did not resume after a desync");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_hci_usb_reassembly);

/// Broadcom patchram dongles expose the HCI interface as vendor
/// class 0xFF / 0x01 / 0x01. It is taken only when the caller says
/// the device is one Linux binds that way, and the interface class
/// comes back so setup can route it.
fn smoke_btusb_vendor_class_hci_interface() -> TestResult {
    use crate::btusb::{find_bt_endpoints, find_hci_endpoints, BtUsbError};

    let mut cfg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0xC0, 50]);
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xFF, 0x01, 0x01, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01]);
    cfg.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00]);
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00]);
    let total = cfg.len() as u16;
    cfg[2] = (total & 0xFF) as u8;
    cfg[3] = (total >> 8) as u8;

    if !matches!(find_bt_endpoints(&cfg), Err(BtUsbError::NotBluetooth)) {
        return TestResult::Fail("plain discovery took a vendor-class interface");
    }
    if !matches!(
        find_hci_endpoints(&cfg, false),
        Err(BtUsbError::NotBluetooth)
    ) {
        return TestResult::Fail("vendor-class interface taken without opt-in");
    }
    match find_hci_endpoints(&cfg, true) {
        Ok((eps, 0xFF)) if eps.event_in.ep_addr == 0x81 && eps.acl_out.ep_addr == 0x02 => {}
        _ => return TestResult::Fail("vendor-class HCI interface not found"),
    }
    // A Bluetooth-class interface still reports class 0xE0.
    cfg[14] = 0xE0;
    match find_hci_endpoints(&cfg, true) {
        Ok((_, 0xE0)) => TestResult::Pass,
        _ => TestResult::Fail("Bluetooth-class interface misreported"),
    }
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_vendor_class_hci_interface);

/// Broadcom patch names follow Linux `btbcm_initialize`: the chip
/// named by the lmp subversion, then the generic `BCM` file, both
/// with the USB IDs the controller reports through 0xFC5A.
fn smoke_btusb_bcm_patch_names() -> TestResult {
    use crate::btusb_bcm::{patch_names, usb_product_from_return, BcmError};

    let named = patch_names(0x220e, 0x0a5c, 0x21e8);
    if named != ["brcm/BCM20702A1-0a5c-21e8.hcd", "brcm/BCM-0a5c-21e8.hcd"] {
        return TestResult::Fail("BCM20702A1 patch names wrong");
    }
    if patch_names(0x1234, 0x0b05, 0x17cb) != ["brcm/BCM-0b05-17cb.hcd"] {
        return TestResult::Fail("unknown chip must try only the generic name");
    }
    if usb_product_from_return(&[0x00, 0x5c, 0x0a, 0xe8, 0x21]) != Ok((0x0a5c, 0x21e8)) {
        return TestResult::Fail("Read USB Product decode wrong");
    }
    if usb_product_from_return(&[0x00, 0x5c, 0x0a]) != Err(BcmError::BadUsbProduct) {
        return TestResult::Fail("short Read USB Product accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_bcm_patch_names);

/// Realtek setup picks the chip from what the controller reports
/// (Linux `btrtl_match_ic` over the USB rows of `ic_id_table`), not
/// from its USB product id, and every file a row can load is one
/// the quirk table lists for staging.
fn smoke_btusb_rtl_chip_from_local_version() -> TestResult {
    use crate::btusb_rtl::{build_download, match_ic, RtlError, IC_TABLE, LMP_8723A};
    use narf_bluetooth::btusb_quirks::{firmware_paths, Quirk};

    match match_ic(0x8761, 0xb, 0xa) {
        Some(ic) if ic.fw_names == ["rtl8761bu_fw.bin"] => {}
        _ => return TestResult::Fail("8761BU row did not match"),
    }
    // 8761CU's HCI version is a wildcard.
    match match_ic(0x8761, 0xe, 0x42) {
        Some(ic) if ic.fw_names == ["rtl8761cu_fw.bin"] => {}
        _ => return TestResult::Fail("8761CU did not match any HCI version"),
    }
    match match_ic(0x8852, 0xc, 0xc) {
        Some(ic) if ic.fw_names == ["rtl8852cu_fw_v2.bin", "rtl8852cu_fw.bin"] => {}
        _ => return TestResult::Fail("8852C does not try the _v2 file first"),
    }
    match match_ic(0x8822, 0xb, 0x7) {
        Some(ic) if ic.config_needed => {}
        _ => return TestResult::Fail("8822B must need its config file"),
    }
    // A patched controller no longer reports its ROM subversion,
    // and a UART-only row (8761B UART: hci ver 0xa, rev 0xb is the
    // USB one) never matches a different version.
    if match_ic(0x9999, 0xb, 0xa).is_some() || match_ic(0x8761, 0xb, 0x6).is_some() {
        return TestResult::Fail("unknown chip matched a row");
    }

    let staged = firmware_paths(Quirk::Realtek);
    for ic in IC_TABLE {
        for name in ic.fw_names {
            if !staged.iter().any(|(fw, _)| fw == name) {
                return TestResult::Fail("Realtek firmware name missing from quirk table");
            }
        }
        if let Some(cfg) = ic.cfg_name {
            if !staged.iter().any(|(_, c)| *c == Some(cfg)) {
                return TestResult::Fail("Realtek config name missing from quirk table");
            }
        }
    }

    // 8723A downloads its raw image, and refuses an epatch file.
    let Some(rtl8723a) = match_ic(LMP_8723A, 0xb, 0x6) else {
        return TestResult::Fail("8723A row did not match");
    };
    if rtl8723a.has_rom_version {
        return TestResult::Fail("8723A has no ROM version");
    }
    if build_download(rtl8723a, b"rawimage", None, 0, 0).as_deref() != Ok(&b"rawimage"[..]) {
        return TestResult::Fail("8723A image was not downloaded raw");
    }
    if build_download(rtl8723a, b"Realtech1234", None, 0, 0) != Err(RtlError::FirmwareInvalid) {
        return TestResult::Fail("8723A accepted an epatch file");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_rtl_chip_from_local_version);

/// Intel Read Version: the reply format picks the legacy or TLV path
/// (Linux `btintel_setup_combined`), the TLV hardware platform sits in
/// bits 8..16 of CNVI_BT, and firmware names follow Linux's
/// `btintel_get_fw_name_tlv` / `btintel_get_fw_name`.
fn smoke_btusb_intel_version_and_firmware_names() -> TestResult {
    use crate::btusb_intel::{
        cnvx_top_pack, is_legacy_version, legacy_firmware_base, tlv_firmware_base,
        uses_provisioned_fallback, IntelVersion, IntelVersionTlv,
    };

    // Legacy `intel_version`: status, platform 0x37, variant 0x11
    // (JfP), hw rev 0x10, fw variant 0x06 (bootloader), fw rev 0x22,
    // build 1 / week 2 / year 3, patch 0.
    let legacy = [0x00, 0x37, 0x11, 0x10, 0x06, 0x22, 0x01, 0x02, 0x03, 0x00];
    if !is_legacy_version(&legacy) {
        return TestResult::Fail("legacy Read Version reply not recognised");
    }
    let Some(ver) = IntelVersion::parse(&legacy) else {
        return TestResult::Fail("legacy Read Version reply did not parse");
    };
    if legacy_firmware_base(&ver, None).as_deref() != Some("ibt-17-16-34") {
        return TestResult::Fail("JfP firmware name wrong");
    }
    // SfP (0x0b) names its image by the boot params' device revision.
    let sfp = IntelVersion {
        hw_variant: 0x0b,
        ..ver
    };
    if legacy_firmware_base(&sfp, None).is_some()
        || legacy_firmware_base(&sfp, Some(16)).as_deref() != Some("ibt-11-16")
    {
        return TestResult::Fail("SfP firmware name wrong");
    }
    // A ROM part (WP, 0x07) has no bootloader image name.
    let wp = IntelVersion {
        hw_variant: 0x07,
        ..ver
    };
    if legacy_firmware_base(&wp, Some(16)).is_some() {
        return TestResult::Fail("ROM part named a bootloader image");
    }

    // TLV: CNVI_BT 0x0017_3700 is platform 0x37, variant 0x17 (TyP).
    let mut tlv = alloc::vec![0x00u8];
    tlv.extend_from_slice(&[0x10, 4]); // CNVI_TOP: type 0x410, step 0
    tlv.extend_from_slice(&0x0000_0410u32.to_le_bytes());
    tlv.extend_from_slice(&[0x11, 4]); // CNVR_TOP: type 0x410, step 0
    tlv.extend_from_slice(&0x0000_0410u32.to_le_bytes());
    tlv.extend_from_slice(&[0x12, 4]);
    tlv.extend_from_slice(&0x0017_3700u32.to_le_bytes());
    tlv.extend_from_slice(&[0x1C, 1, 0x01]); // IMAGE_TYPE: bootloader
    if is_legacy_version(&tlv) {
        return TestResult::Fail("TLV reply taken for legacy");
    }
    let Some(tver) = IntelVersionTlv::parse(&tlv) else {
        return TestResult::Fail("TLV Read Version reply did not parse");
    };
    if tver.hw_platform() != 0x37 || tver.hw_variant() != 0x17 {
        return TestResult::Fail("TLV platform / variant decoded from wrong bits");
    }
    if tlv_firmware_base(&tver) != "ibt-0041-0041" {
        return TestResult::Fail("TLV firmware name wrong");
    }
    // The step nibble (bits 24..28) packs below the type, then swaps.
    if cnvx_top_pack(0x0200_0400) != 0x0240 {
        return TestResult::Fail("CNVx top step packed wrong");
    }

    // Only the PIDs the provisioned pairs were staged for fall back.
    if !uses_provisioned_fallback(0x0032) || uses_provisioned_fallback(0x0037) {
        return TestResult::Fail("provisioned firmware fallback scope wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_intel_version_and_firmware_names
);

/// Intel TLV tags follow Linux's `enum intel_tlv_type` (IMAGE_TYPE
/// 0x1C, MIN_FW 0x2D, SBE_TYPE 0x2F, FW_ID 0x50, …), and hw variants
/// 0x1E and later name an intermediate loader in the ROM bootloader
/// and the operational image by firmware id after it.
fn smoke_btusb_intel_tlv_tags_and_iml_names() -> TestResult {
    use crate::btusb_intel::{
        dsbr_params, dsbr_required, tlv_firmware_base, tlv_variant_supported, IntelVersionTlv,
    };

    // Scorpius Peak (variant 0x1F), CNVi top type 0xA00 step 0, CNVr
    // top type 0xA10 step 1, in its ROM bootloader.
    let mut tlv = alloc::vec![0x00u8];
    tlv.extend_from_slice(&[0x10, 4]);
    tlv.extend_from_slice(&0x0000_0a00u32.to_le_bytes());
    tlv.extend_from_slice(&[0x11, 4]);
    tlv.extend_from_slice(&0x0100_0a10u32.to_le_bytes());
    tlv.extend_from_slice(&[0x12, 4]);
    tlv.extend_from_slice(&0x001f_3700u32.to_le_bytes());
    tlv.extend_from_slice(&[0x16, 2, 0x05, 0x00]); // DEV_REV_ID
    tlv.extend_from_slice(&[0x1C, 1, 0x01]); // IMAGE_TYPE: bootloader
    tlv.extend_from_slice(&[0x1D, 2, 0x10, 0x19]); // TIME_STAMP
    tlv.extend_from_slice(&[0x1F, 4, 0x07, 0, 0, 0]); // BUILD_NUM
    tlv.extend_from_slice(&[0x2D, 3, 0x2a, 0x30, 0x18]); // MIN_FW
    tlv.extend_from_slice(&[0x2E, 1, 0x00]); // LIMITED_CCE
    tlv.extend_from_slice(&[0x2F, 1, 0x01]); // SBE_TYPE: ECDSA
    let Some(mut ver) = IntelVersionTlv::parse(&tlv) else {
        return TestResult::Fail("Scorpius Peak version did not parse");
    };
    if ver.img_type != 0x01
        || ver.sbe_type != 0x01
        || ver.dev_rev_id != 5
        || (
            ver.min_fw_build_nn,
            ver.min_fw_build_cw,
            ver.min_fw_build_yy,
        ) != (0x2a, 0x30, 0x18)
    {
        return TestResult::Fail("TLV fields read from the wrong tags");
    }
    if !tlv_variant_supported(ver.hw_variant()) || tlv_variant_supported(0x20) {
        return TestResult::Fail("TLV variant list wrong");
    }
    if tlv_firmware_base(&ver) != "ibt-00a0-01a1-iml" {
        return TestResult::Fail("ROM bootloader of an IML part named the wrong image");
    }
    if dsbr_required(&ver) {
        return TestResult::Fail("DSBR sent from the ROM bootloader");
    }

    // The IML boots and reports img_type 0x02 and its firmware id.
    let mut iml = tlv.clone();
    iml.extend_from_slice(&[0x1C, 1, 0x02]);
    iml.extend_from_slice(&[0x50, 6]);
    iml.extend_from_slice(b"0180\0\0");
    ver = match IntelVersionTlv::parse(&iml) {
        Some(v) => v,
        None => return TestResult::Fail("IML version did not parse"),
    };
    if ver.fw_id != "0180" || tlv_firmware_base(&ver) != "ibt-00a0-01a1-0180" {
        return TestResult::Fail("operational image not named by firmware id");
    }
    if !dsbr_required(&ver) || dsbr_params(0x0000_0051) != [0x01, 0x05] {
        return TestResult::Fail("Scorpius Peak IML DSBR wrong");
    }
    // No firmware id: the plain name.
    ver.fw_id.clear();
    if tlv_firmware_base(&ver) != "ibt-00a0-01a1" {
        return TestResult::Fail("IML without firmware id named the wrong image");
    }
    // Pre-IML parts never take the -iml name.
    ver.cnvi_bt = 0x0017_3700;
    ver.img_type = 0x01;
    if tlv_firmware_base(&ver) != "ibt-00a0-01a1" {
        return TestResult::Fail("pre-IML part asked for an IML image");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb",
    smoke_btusb_intel_tlv_tags_and_iml_names
);

/// Intel legacy ROM parts: the `.bseq` patch names Linux tries, the
/// parse of its scripted command / expected event pairs, and the
/// initial reset the broken-LED parts get.
fn smoke_btusb_intel_rom_patch() -> TestResult {
    use crate::btusb_intel::{
        bseq_steps, needs_initial_reset, rom_patch_names, BseqStep, IntelVersion,
    };

    // WP (0x07) ROM: platform 0x37, hw rev 0x10, fw variant 0x01,
    // fw rev 0x0e, build 0x0b week 0x2c year 0x0f, unpatched.
    let Some(ver) =
        IntelVersion::parse(&[0x00, 0x37, 0x07, 0x10, 0x01, 0x0e, 0x0b, 0x2c, 0x0f, 0x00])
    else {
        return TestResult::Fail("ROM version did not parse");
    };
    let [exact, default] = rom_patch_names(&ver);
    if exact != "intel/ibt-hw-37.7.10-fw-1.e.b.2c.f.bseq" || default != "intel/ibt-hw-37.7.bseq" {
        return TestResult::Fail("ROM patch names wrong");
    }

    // Two steps: a Command Complete-answered command with two events
    // listed (the last one counts), then the patch-load command.
    let file: alloc::vec::Vec<u8> = alloc::vec![
        0x01, 0x11, 0xfc, 0x02, 0x01, 0x00, // cmd 0xfc11 [01 00]
        0x02, 0x0f, 0x04, 0x00, 0x01, 0x11, 0xfc, // CS (skipped)
        0x02, 0x0e, 0x04, 0x01, 0x11, 0xfc, 0x00, // CC
        0x01, 0x8e, 0xfc, 0x01, 0xaa, // cmd 0xfc8e [aa]
        0x02, 0xff, 0x02, 0x1b, 0x00, // vendor event
    ];
    let Some(steps) = bseq_steps(&file) else {
        return TestResult::Fail("well-formed bseq refused");
    };
    let want = [
        BseqStep {
            opcode: 0xfc11,
            params: (4, 2),
            event: 0x0e,
            event_params: (16, 4),
        },
        BseqStep {
            opcode: 0xfc8e,
            params: (24, 1),
            event: 0xff,
            event_params: (28, 2),
        },
    ];
    if steps != want {
        return TestResult::Fail("bseq steps parsed wrong");
    }
    // A command with no expected event, or a truncated record, is corrupt.
    if bseq_steps(&file[..21]).is_some() || bseq_steps(&file[..29]).is_some() {
        return TestResult::Fail("corrupt bseq accepted");
    }
    if bseq_steps(&[0x02, 0x0e, 0x00]).is_some() {
        return TestResult::Fail("bseq starting with an event accepted");
    }

    if !needs_initial_reset(0x07dc) || !needs_initial_reset(0x0aa7) || needs_initial_reset(0x0032) {
        return TestResult::Fail("initial reset scope wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_intel_rom_patch);

/// Intel bootloader plumbing: bulk-IN bytes split into whole events,
/// a later Read Version reply merges over the earlier one as in Linux,
/// and the legacy boot params carry limited CCE at byte 21.
fn smoke_btusb_intel_bootloader_plumbing() -> TestResult {
    use crate::btusb_intel::{take_event, IntelBootParams, IntelVersionTlv};

    // Two events, the second split across deliveries.
    let mut bytes = alloc::vec![0x0e, 0x04, 0x01, 0x09, 0xfc, 0x00, 0xff, 0x05, 0x06];
    let Some(first) = take_event(&mut bytes) else {
        return TestResult::Fail("whole bulk-IN event not taken");
    };
    if first.code != 0x0e || first.params != [0x01, 0x09, 0xfc, 0x00] {
        return TestResult::Fail("bulk-IN event decoded wrong");
    }
    if take_event(&mut bytes).is_some() || bytes != [0xff, 0x05, 0x06] {
        return TestResult::Fail("partial bulk-IN event taken early or lost");
    }
    bytes.extend_from_slice(&[0x00, 0x09, 0xfc, 0x00]);
    match take_event(&mut bytes) {
        Some(event) if event.code == 0xff && event.params == [0x06, 0x00, 0x09, 0xfc, 0x00] => {}
        _ => return TestResult::Fail("reassembled bulk-IN event wrong"),
    }
    if !bytes.is_empty() {
        return TestResult::Fail("bulk-IN bytes left after the last event");
    }

    // ROM bootloader version, then an IML reply without SBE_TYPE.
    let mut rom = alloc::vec![0x00u8];
    rom.extend_from_slice(&[0x12, 4]);
    rom.extend_from_slice(&0x001f_3700u32.to_le_bytes());
    rom.extend_from_slice(&[0x1C, 1, 0x01, 0x2F, 1, 0x01]);
    let Some(mut ver) = IntelVersionTlv::parse(&rom) else {
        return TestResult::Fail("ROM version did not parse");
    };
    if ver.update(&[0x00, 0x1C, 1, 0x02]).is_none() || ver.img_type != 0x02 || ver.sbe_type != 0x01
    {
        return TestResult::Fail("later version reply did not merge over the earlier one");
    }
    if ver.update(&[0x01]).is_some() {
        return TestResult::Fail("failed Read Version accepted");
    }

    let mut params = alloc::vec![0u8; 23];
    params[4] = 0x10;
    params[21] = 0x01;
    match IntelBootParams::parse(&params) {
        Some(boot) if boot.dev_revid == 0x10 && boot.limited_cce == 0x01 => {}
        _ => return TestResult::Fail("boot params decoded wrong"),
    }
    if IntelBootParams::parse(&[0u8; 24]).is_some() {
        return TestResult::Fail("boot params of the wrong length accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb", smoke_btusb_intel_bootloader_plumbing);
