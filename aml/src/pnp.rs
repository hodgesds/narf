// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PnP device query: match devices by `_HID`, filter by `_STA`,
//! decode `_CRS` resources.
//!
//! The namespace builder already knows every `Device` node and its
//! `_HID` (string or EISA-integer form) plus `_CRS` evaluation
//! ([`crate::prt_crs::evaluate_crs_for`], `Name` and `Method` forms).
//! This module combines those into the one query PnP consumers need:
//! "give me every device with this HID and the I/O base + IRQ the
//! firmware assigned it".
//!
//! Reference: ACPI 6.5 §5.6.7 (`_HID` / EISA IDs), §6.1 (`_STA`
//! status; bit 0 = present — a device whose `_STA` reports the
//! present bit clear is not enumerated), §6.4 (`_CRS` resource
//! templates). Linux consumer reference for the serial case:
//! `drivers/tty/serial/8250/8250_acpi.c`; Linux's ACPI core
//! (`acpi_bus_get_status` / `acpi_bus_check_add`) likewise skips
//! devices whose present bit is clear, and assumes a device with
//! no `_STA` at all is present. `_STA` is evaluated via
//! [`crate::prt_crs::evaluate_sta_for`] (`Method` returning an
//! integer, or `Name` holding an integer).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::resource::ResourceItem;

/// One PnP device's firmware-declared resources.
///
/// Only devices with an I/O base in `_CRS` are returned (see
/// [`pnp_devices`]); `irq` is `None` when `_CRS` carries no IRQ
/// descriptor (polled device).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PnpDevice {
    /// Full namespace path (e.g. `\_SB.COM1`).
    pub path: String,
    /// I/O-port base from the first `Io` / `FixedIo` descriptor.
    pub io_base: Option<u16>,
    /// IRQ line from the first `Irq` / `ExtendedIrq` descriptor.
    pub irq: Option<u8>,
}

/// Find every PnP device that carries `id` among its PnP IDs (its
/// `_HID` or any `_CID`) and decode its `_CRS` into I/O base + IRQ.
///
/// Linux binds PnP drivers through `pnpacpi`, which gives each ACPI
/// device the list of its PnP-shaped IDs (`_HID` first, then every
/// `_CID`) and matches a driver's table against all of them
/// (`drivers/pnp/driver.c` `compare_pnp_id`). Firmware routinely
/// puts the standard class ID in `_CID` behind a vendor `_HID` — a
/// ThinkPad's PS/2 TrackPoint is `_HID` `LEN0068`, `_CID`
/// `PNP0F13` — so a `_HID`-only match misses those devices. The
/// comparison follows [`compare_pnp_id`].
///
/// Devices whose `_STA` reports not-present (present bit 0 clear)
/// are skipped, as are devices without an I/O base in `_CRS` — no
/// `_CRS` at all, an unevaluatable `_CRS`, or a `_CRS` with no I/O
/// descriptor. Devices with no `_STA` at all keep today's behavior
/// (present); so does a device whose `_STA` exists but cannot be
/// evaluated — see [`device_present`].
///
/// Returns an empty `Vec` when the namespace hasn't been built yet
/// (graceful no-op for early-boot callers); never panics.
///
/// IRQ decoding: for a small `Irq` descriptor the lowest set bit of
/// the mask wins; for `ExtendedIrq` the first GSI that fits in a
/// `u8` wins.
pub fn pnp_devices(id: &str) -> Vec<PnpDevice> {
    let mut out = Vec::new();
    for path in crate::list_all_device_paths() {
        if !pnp_ids(&path).iter().any(|own| compare_pnp_id(own, id)) {
            continue;
        }
        if !device_present(&path) {
            continue;
        }
        let Ok(items) = crate::prt_crs::evaluate_crs_for(&path) else {
            continue;
        };
        let Some(io_base) = io_base_of(&items) else {
            continue;
        };
        out.push(PnpDevice {
            path,
            io_base: Some(io_base),
            irq: irq_of(&items),
        });
    }
    out
}

/// One ACPI device's firmware-declared resources, for the
/// non-PnP-shaped IDs ARM firmware uses (`ARMH0011` PL011,
/// `ARMH0002` PL061, ...): 4-letter vendor + 4-digit IDs that
/// [`pnp_devices`] deliberately never returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiDevice {
    /// Full namespace path (e.g. `\_SB.UAR0`).
    pub path: String,
    /// MMIO base from the first memory descriptor in `_CRS`
    /// (`Memory32Fixed` base, or an `AddressSpace` memory window's
    /// minimum), `None` when `_CRS` carries none.
    pub mmio_base: Option<u64>,
    /// First GSI from an `ExtendedIrq` descriptor, `None` when
    /// `_CRS` carries none.
    pub gsi: Option<u32>,
}

/// Find every present device whose `_HID` or a `_CID` equals `id`
/// (case-insensitive, whole-string — ACPI IDs are not PnP IDs and
/// carry no wildcard rule) and decode its `_CRS` MMIO base + GSI.
/// This is the AML device-discovery query the aarch64 ACPI boot
/// path binds ARMH* devices through (#3222, full AML in one
/// programme): Linux `acpi_device` matching by `_HID`/`_CID`
/// (`acpi_match_device_ids`), `_STA` present-bit filtered exactly
/// as [`pnp_devices`]. Empty when the namespace is not built.
pub fn acpi_devices(id: &str) -> Vec<AcpiDevice> {
    let mut out = Vec::new();
    for path in crate::list_all_device_paths() {
        let ids = crate::device_hid(&path)
            .into_iter()
            .chain(crate::device_cids(&path));
        if !ids.into_iter().any(|own| own.eq_ignore_ascii_case(id)) {
            continue;
        }
        if !device_present(&path) {
            continue;
        }
        let items =
            crate::prt_crs::evaluate_crs_for(&path).unwrap_or_else(|_| crate::shared::shared_vec());
        out.push(AcpiDevice {
            path,
            mmio_base: mmio_base_of(&items),
            gsi: gsi_of(&items),
        });
    }
    out
}

fn mmio_base_of(items: &[ResourceItem]) -> Option<u64> {
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, .. } if *base != 0 => {
                return Some(u64::from(*base));
            }
            // AddressSpace kind 0 = memory (ACPI 6.5 §6.4.3.5).
            ResourceItem::AddressSpace32 { kind: 0, min, .. } if *min != 0 => {
                return Some(u64::from(*min));
            }
            ResourceItem::AddressSpace64 { kind: 0, min, .. } if *min != 0 => {
                return Some(*min);
            }
            _ => {}
        }
    }
    None
}

fn gsi_of(items: &[ResourceItem]) -> Option<u32> {
    for item in items {
        if let ResourceItem::ExtendedIrq { gsis, .. } = item {
            if let Some(&gsi) = gsis.first() {
                return Some(gsi);
            }
        }
    }
    None
}

/// The device's PnP ID list, as Linux `pnpacpi_add_device` builds
/// it: every `_HID` / `_CID` entry that is shaped like a PnP ID
/// ([`is_pnp_id`]), `_HID` first, duplicates dropped. Empty when the
/// device has no PnP-shaped ID (`ACPI0003`, `LNXPWRBN`, `INTC1055`
/// and other ACPI-only IDs never become PnP devices in Linux).
pub fn pnp_ids(device_path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let hid = crate::device_hid(device_path);
    for id in hid.into_iter().chain(crate::device_cids(device_path)) {
        if is_pnp_id(&id) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Linux `ispnpidacpi` (`drivers/pnp/pnpacpi/core.c`): three
/// uppercase letters followed by four uppercase hex digits.
pub fn is_pnp_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 7
        && b[..3].iter().all(u8::is_ascii_uppercase)
        && b[3..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
}

/// Linux `compare_pnp_id` (`drivers/pnp/driver.c`): `dev_id` (one of
/// a device's PnP IDs) matches the driver-table ID `want` when both
/// are 7 characters, the 3-letter vendor prefix is byte-equal, and
/// each of the 4 product digits is equal ignoring ASCII case or is
/// an `X` wildcard on either side. `ANYDEVS` matches everything.
/// Driver tables are written in mixed case (`"PNP0f13"`), which is
/// why the product half compares case-insensitively.
pub fn compare_pnp_id(dev_id: &str, want: &str) -> bool {
    let (a, b) = (dev_id.as_bytes(), want.as_bytes());
    if b.len() != 7 {
        return false;
    }
    if b == b"ANYDEVS" {
        return true;
    }
    if a.len() != 7 || a[..3] != b[..3] {
        return false;
    }
    a[3..]
        .iter()
        .zip(&b[3..])
        .all(|(x, y)| *x == b'X' || *y == b'X' || x.eq_ignore_ascii_case(y))
}

/// Whether the device at `device_path` is present per `_STA`
/// (ACPI 6.5 §6.1, bit 0).
///
/// No `_STA` object → present: the spec mandates that a device
/// without `_STA` is assumed present, enabled, shown, and
/// functioning, and Linux's `acpi_bus_get_status` makes the same
/// assumption. An `_STA` that exists but cannot be evaluated
/// (evaluator limitation, malformed return) is likewise treated
/// as present rather than silently dropping a device the
/// evaluator could not assess — the serial consumer already
/// tolerates absent hardware (its `init()` fails and the port
/// is skipped), so the fail-open direction only risks a
/// redundant probe, never a lost device.
fn device_present(device_path: &str) -> bool {
    match crate::prt_crs::evaluate_sta_for(device_path) {
        Ok(sta) => sta & crate::prt_crs::STA_DEVICE_PRESENT != 0,
        Err(_) => true,
    }
}

/// First `Io` (`min`) / `FixedIo` (`base`) descriptor in `_CRS`.
fn io_base_of(items: &[ResourceItem]) -> Option<u16> {
    for item in items {
        match item {
            ResourceItem::Io { min, .. } => return Some(*min),
            ResourceItem::FixedIo { base, .. } => return Some(*base),
            _ => {}
        }
    }
    None
}

/// First `Irq` (lowest set mask bit) / `ExtendedIrq` (first fitting GSI).
fn irq_of(items: &[ResourceItem]) -> Option<u8> {
    for item in items {
        match item {
            ResourceItem::Irq { mask, .. } => {
                if *mask != 0 {
                    return Some(mask.trailing_zeros() as u8);
                }
            }
            ResourceItem::ExtendedIrq { gsis, .. } => {
                for &gsi in gsis {
                    if let Ok(irq) = u8::try_from(gsi) {
                        return Some(irq);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

// ── Smokes ──────────────────────────────────────────────────────────────
//
// Fake-AML fixtures built with the same helpers as
// `strict_tests` (`package`/`device`): 2-byte PkgLength form.
// EISA encodings per ACPI 6.5 §5.6.7 (verified against
// `eisa_id_from_u32`): PNP0501 = 0x0105_D041.

/// 2-byte PkgLength form: `opcode | len | payload`.
fn pkg(opcode: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = payload.len() + 2;
    assert!(length < 4096);
    let mut bytes = opcode.to_vec();
    bytes.push(0x40 | (length as u8 & 15));
    bytes.push((length >> 4) as u8);
    bytes.extend_from_slice(payload);
    bytes
}

/// `DeviceOp(name) { body }`.
fn device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut payload = name.to_vec();
    payload.extend_from_slice(body);
    pkg(&[0x5B, 0x82], &payload)
}

/// `Name(_HID, <EISA integer>)` — the form real firmware uses
/// (QEMU: `Name (_HID, EisaId ("PNP0501"))`).
fn hid_name_eisa(eisa: u32) -> Vec<u8> {
    let mut v = alloc::vec![0x08, b'_', b'H', b'I', b'D', 0x0C];
    v.extend_from_slice(&eisa.to_le_bytes());
    v
}

/// `Name(_HID, "<string>")`.
fn hid_name_string(s: &str) -> Vec<u8> {
    let mut v = alloc::vec![0x08, b'_', b'H', b'I', b'D', 0x0D];
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// `Name(_CRS, Buffer(<size>) { <res_bytes> })`.
/// BufferOp PkgLength covers size-TermArg (2) + bytes + itself (1).
fn crs_name(res_bytes: &[u8]) -> Vec<u8> {
    let pkg_len = res_bytes.len() + 3;
    assert!(pkg_len < 0x40);
    let mut v = alloc::vec![0x08, b'_', b'C', b'R', b'S', 0x11];
    v.push(pkg_len as u8);
    v.push(0x0A); // BytePrefix: size TermArg
    v.push(res_bytes.len() as u8);
    v.extend_from_slice(res_bytes);
    v
}

/// COM-port resource template: IO desc (base) + IRQ desc (mask) + EndTag.
fn com_resources(base: u16, irq_mask: u16) -> Vec<u8> {
    alloc::vec![
        0x47,
        0x01, // IO desc, Decode16
        (base & 0xFF) as u8,
        (base >> 8) as u8,
        (base & 0xFF) as u8,
        (base >> 8) as u8,
        0x08,
        0x08, // alignment, length
        0x22, // IRQ desc
        (irq_mask & 0xFF) as u8,
        (irq_mask >> 8) as u8,
        0x79,
        0x00, // EndTag
    ]
}

/// COM-port template with a FixedIo descriptor instead of Io.
fn com_resources_fixed_io(base: u16, irq_mask: u16) -> Vec<u8> {
    alloc::vec![
        0x4B, // FixedIo desc
        (base & 0xFF) as u8,
        (base >> 8) as u8,
        0x08, // length
        0x22, // IRQ desc
        (irq_mask & 0xFF) as u8,
        (irq_mask >> 8) as u8,
        0x79,
        0x00, // EndTag
    ]
}

/// COM-port template with an ExtendedIrq descriptor instead of Irq.
fn com_resources_ext_irq(base: u16, gsi: u32) -> Vec<u8> {
    alloc::vec![
        0x47,
        0x01, // IO desc, Decode16
        (base & 0xFF) as u8,
        (base >> 8) as u8,
        (base & 0xFF) as u8,
        (base >> 8) as u8,
        0x08,
        0x08, // alignment, length
        0x89,
        0x06,
        0x00, // ExtendedIrq, payload len 6
        0x00, // flags
        0x01, // count
        (gsi & 0xFF) as u8,
        ((gsi >> 8) & 0xFF) as u8,
        ((gsi >> 16) & 0xFF) as u8,
        ((gsi >> 24) & 0xFF) as u8,
        0x79,
        0x00, // EndTag
    ]
}

/// Fake namespace with two PNP0501 UARTs (Io+Irq, FixedIo+Irq,
/// plus an ExtendedIrq one), a non-PNP0501 decoy, and a PNP0501
/// device with no `_CRS` at all.
fn fake_pnp0501_namespace() -> Vec<u8> {
    let mut body = Vec::new();
    let mut com1 = hid_name_eisa(0x0105_D041);
    com1.extend_from_slice(&crs_name(&com_resources(0x3F8, 0x0010)));
    body.extend_from_slice(&device(b"COM1", &com1));
    let mut com2 = hid_name_eisa(0x0105_D041);
    com2.extend_from_slice(&crs_name(&com_resources_fixed_io(0x2F8, 0x0008)));
    body.extend_from_slice(&device(b"COM2", &com2));
    let mut com4 = hid_name_eisa(0x0105_D041);
    com4.extend_from_slice(&crs_name(&com_resources_ext_irq(0x2E8, 4)));
    body.extend_from_slice(&device(b"COM4", &com4));
    let mut kbd = hid_name_string("PNP0303");
    kbd.extend_from_slice(&crs_name(&com_resources(0x0060, 0x0002)));
    body.extend_from_slice(&device(b"KBD0", &kbd));
    body.extend_from_slice(&device(b"COM3", &hid_name_eisa(0x0105_D041)));
    body
}

/// `pnp_devices("PNP0501")` finds all three UARTs with the right
/// base/irq, ignores the PNP0303 decoy, and drops the `_CRS`-less
/// PNP0501 device.
fn smoke_pnp_devices_finds_pnp0501() -> TestResult {
    crate::__reset_for_test();
    if crate::__parse_body_for_test(&fake_pnp0501_namespace(), "\\").is_err() {
        return TestResult::Fail("pnp: fake namespace parse failed");
    }
    let devs = pnp_devices("PNP0501");
    if devs.len() != 3 {
        return TestResult::Fail("pnp: expected 3 PNP0501 devices");
    }
    let expect: [(&str, u16, u8); 3] = [
        ("\\COM1", 0x3F8, 4),
        ("\\COM2", 0x2F8, 3),
        ("\\COM4", 0x2E8, 4),
    ];
    for (path, base, irq) in expect {
        let Some(d) = devs.iter().find(|d| d.path == path) else {
            return TestResult::Fail("pnp: expected device missing");
        };
        if d.io_base != Some(base) || d.irq != Some(irq) {
            return TestResult::Fail("pnp: base/irq mismatch");
        }
    }
    // The HID filter works both ways: the decoy is findable by its
    // own HID, so its absence from the PNP0501 result is a real
    // filter verdict, not a parse failure.
    let decoys = pnp_devices("PNP0303");
    if decoys.len() != 1 || decoys[0].path != "\\KBD0" {
        return TestResult::Fail("pnp: decoy not found by its own HID");
    }
    TestResult::Pass
}
kernel_test_in!("aml/pnp", smoke_pnp_devices_finds_pnp0501);

/// Empty / not-yet-built namespace: graceful empty result, no panic.
fn smoke_pnp_devices_empty_namespace() -> TestResult {
    crate::__reset_for_test();
    if !pnp_devices("PNP0501").is_empty() {
        return TestResult::Fail("pnp: empty namespace should yield no devices");
    }
    TestResult::Pass
}
kernel_test_in!("aml/pnp", smoke_pnp_devices_empty_namespace);

/// `Method(_STA, 0, NotSerialized) { Return(<imm>) }`.
/// Single-byte PkgLength form (total < 64): 1 (PkgLength) + 4
/// (name) + 1 (flags) + body (`ReturnOp` + immediate).
fn sta_method(imm: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![0xA4]; // ReturnOp
    body.extend_from_slice(imm);
    let pkg_len = 1 + 4 + 1 + body.len();
    let mut v = alloc::vec![0x14, pkg_len as u8, b'_', b'S', b'T', b'A', 0x00];
    v.extend_from_slice(&body);
    v
}

/// `Name(_STA, <integer literal>)`.
fn sta_name(imm: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![0x08, b'_', b'S', b'T', b'A'];
    v.extend_from_slice(imm);
    v
}

/// Fake namespace for the `_STA` filter: COM1 (Method `_STA`
/// returning 0x0F — present) and COM3 (Name `_STA` holding 0x0F —
/// present) are kept; COM2 (Method `_STA` returning 0) and COM4
/// (Name `_STA` holding 0) are dropped; COM6 (Method `_STA`
/// returning 0x0E — enabled/UI/functioning but present bit clear)
/// is dropped, pinning the "bit 0 only" rule; COM5 (no `_STA` at
/// all) is kept, pinning the assumed-present default.
fn fake_pnp0501_sta_namespace() -> Vec<u8> {
    let mut body = Vec::new();
    let mut com1 = hid_name_eisa(0x0105_D041);
    com1.extend_from_slice(&crs_name(&com_resources(0x3F8, 0x0010)));
    com1.extend_from_slice(&sta_method(&[0x0A, 0x0F])); // Return(Byte 0x0F)
    body.extend_from_slice(&device(b"COM1", &com1));
    let mut com2 = hid_name_eisa(0x0105_D041);
    com2.extend_from_slice(&crs_name(&com_resources(0x2F8, 0x0008)));
    com2.extend_from_slice(&sta_method(&[0x00])); // Return(Zero)
    body.extend_from_slice(&device(b"COM2", &com2));
    let mut com3 = hid_name_eisa(0x0105_D041);
    com3.extend_from_slice(&crs_name(&com_resources(0x2E8, 0x0010)));
    com3.extend_from_slice(&sta_name(&[0x0A, 0x0F])); // Name(_STA, 0x0F)
    body.extend_from_slice(&device(b"COM3", &com3));
    let mut com4 = hid_name_eisa(0x0105_D041);
    com4.extend_from_slice(&crs_name(&com_resources(0x3E8, 0x0008)));
    com4.extend_from_slice(&sta_name(&[0x00])); // Name(_STA, Zero)
    body.extend_from_slice(&device(b"COM4", &com4));
    let mut com5 = hid_name_eisa(0x0105_D041);
    com5.extend_from_slice(&crs_name(&com_resources(0x2E0, 0x0008)));
    body.extend_from_slice(&device(b"COM5", &com5));
    let mut com6 = hid_name_eisa(0x0105_D041);
    com6.extend_from_slice(&crs_name(&com_resources(0x2F0, 0x0008)));
    com6.extend_from_slice(&sta_method(&[0x0A, 0x0E])); // Return(Byte 0x0E)
    body.extend_from_slice(&device(b"COM6", &com6));
    body
}

/// `pnp_devices("PNP0501")` honors `_STA`: only the present
/// devices (COM1, COM3, COM5) are returned.
fn smoke_pnp_devices_honors_sta() -> TestResult {
    crate::__reset_for_test();
    if crate::__parse_body_for_test(&fake_pnp0501_sta_namespace(), "\\").is_err() {
        return TestResult::Fail("pnp: fake _STA namespace parse failed");
    }
    let devs = pnp_devices("PNP0501");
    if devs.len() != 3 {
        return TestResult::Fail("pnp: expected 3 present PNP0501 devices");
    }
    let expect: [(&str, u16, u8); 3] = [
        ("\\COM1", 0x3F8, 4),
        ("\\COM3", 0x2E8, 4),
        ("\\COM5", 0x2E0, 3),
    ];
    for (path, base, irq) in expect {
        let Some(d) = devs.iter().find(|d| d.path == path) else {
            return TestResult::Fail("pnp: expected present device missing");
        };
        if d.io_base != Some(base) || d.irq != Some(irq) {
            return TestResult::Fail("pnp: present device base/irq mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aml/pnp", smoke_pnp_devices_honors_sta);

/// `Name(_CID, <EISA integer>)`.
fn cid_name_eisa(eisa: u32) -> Vec<u8> {
    let mut v = alloc::vec![0x08, b'_', b'C', b'I', b'D', 0x0C];
    v.extend_from_slice(&eisa.to_le_bytes());
    v
}

/// A vendor `_HID` with the class ID in `_CID` is found by the class
/// ID, exactly as Linux's pnpacpi + `compare_pnp_id` binds it: UART1
/// is `_HID` "ABC0123" with `_CID` PNP0501; MOU0 is a ThinkPad-style
/// `_HID` LEN0068 with `_CID` PNP0F13. A `_CID`-only match does not
/// leak to other IDs, and an ACPI-only `_HID` is not a PnP device.
fn smoke_pnp_devices_match_cid() -> TestResult {
    let mut body = Vec::new();
    let mut uart = hid_name_string("ABC0123");
    uart.extend_from_slice(&cid_name_eisa(0x0105_D041)); // PNP0501
    uart.extend_from_slice(&crs_name(&com_resources(0x3E8, 0x0010)));
    body.extend_from_slice(&device(b"UAR1", &uart));
    let mut mou = hid_name_eisa(0x6800_AE30); // LEN0068
    mou.extend_from_slice(&cid_name_eisa(0x130F_D041)); // PNP0F13
    mou.extend_from_slice(&crs_name(&com_resources(0x0060, 0x1000)));
    body.extend_from_slice(&device(b"MOU0", &mou));
    let mut acpi_only = hid_name_string("ACPI0003");
    acpi_only.extend_from_slice(&crs_name(&com_resources(0x02E0, 0x0008)));
    body.extend_from_slice(&device(b"ADP1", &acpi_only));

    crate::__reset_for_test();
    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("pnp: fake _CID namespace parse failed");
    }
    let uarts = pnp_devices("PNP0501");
    if uarts.len() != 1 || uarts[0].path != "\\UAR1" || uarts[0].io_base != Some(0x3E8) {
        return TestResult::Fail("pnp: _CID PNP0501 device not found");
    }
    if !pnp_devices("ABC0123").iter().any(|d| d.path == "\\UAR1") {
        return TestResult::Fail("pnp: device not found by its own _HID");
    }
    // Driver tables spell IDs in mixed case ("PNP0f13").
    let mice = pnp_devices("PNP0f13");
    if mice.len() != 1 || mice[0].path != "\\MOU0" {
        return TestResult::Fail("pnp: _CID PNP0F13 device not found");
    }
    if pnp_ids("\\MOU0") != ["LEN0068", "PNP0F13"] {
        return TestResult::Fail("pnp: id list must be _HID then _CID");
    }
    if !pnp_ids("\\ADP1").is_empty() || !pnp_devices("ACPI0003").is_empty() {
        return TestResult::Fail("pnp: ACPI-only _HID must not be a PnP device");
    }
    TestResult::Pass
}
kernel_test_in!("aml/pnp", smoke_pnp_devices_match_cid);

/// `compare_pnp_id` / `is_pnp_id` follow Linux byte for byte.
fn smoke_pnp_compare_id_matches_linux() -> TestResult {
    let cases: [(&str, &str, bool); 8] = [
        ("PNP0F13", "PNP0f13", true),  // product digits ignore case
        ("PNP0F13", "pnp0F13", false), // vendor prefix is exact
        ("PNP0F13", "PNP0F1X", true),  // X wildcard in the table
        ("PNP0F1X", "PNP0F13", true),  // X wildcard on the device
        ("PNP0F13", "PNP0F12", false),
        ("PNP0F13", "ANYDEVS", true),
        ("PNP0F13", "PNP0F1", false), // table ids are 7 chars
        ("PNP0F1", "PNP0F13", false),
    ];
    for (dev, want, expect) in cases {
        if compare_pnp_id(dev, want) != expect {
            return TestResult::Fail("pnp: compare_pnp_id diverges from Linux");
        }
    }
    let ids: [(&str, bool); 6] = [
        ("PNP0501", true),
        ("LEN0068", true),
        ("ACPI0003", false), // 8 chars
        ("INT33A1", true),
        ("PNP0f13", false), // lowercase hex is not a firmware PnP ID
        ("LNXPWRB", false), // 'R', 'B' are not hex
    ];
    for (id, expect) in ids {
        if is_pnp_id(id) != expect {
            return TestResult::Fail("pnp: is_pnp_id diverges from Linux ispnpidacpi");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aml/pnp", smoke_pnp_compare_id_matches_linux);
