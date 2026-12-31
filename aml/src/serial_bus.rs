// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux counterparts: drivers/acpi/scan.c
// (acpi_device_enumeration_by_parent, acpi_device_set_enumerated,
// acpi_set_modalias), drivers/acpi/bus.c (__acpi_match_device,
// acpi_of_match_device), drivers/acpi/property.c (acpi_init_of_compatible)
// and the interrupt lookups of drivers/i2c/i2c-core-acpi.c and
// drivers/spi/spi.c.
// Linux kernel credits: see LICENSES.md.

//! What the I2C, SPI and serdev cores share when they create devices for
//! ACPI nodes with `SerialBus` resources.
//!
//! A device behind a serial bus is created by that bus's controller, not
//! by the namespace scan. Each core walks the scanned devices, keeps those
//! whose `_CRS` names its controller, and marks them enumerated so no
//! second bus creates them again. The pieces that do not depend on the bus
//! live here: which devices a controller may create
//! ([`enumerated_by_parent`]), resolving a `ResourceSource`
//! ([`resolve_resource_source`]), the device's interrupt
//! ([`irq_from_resources`]), its driver-matching identity ([`AcpiIdentity`])
//! and the enumerated mark ([`set_enumerated`]).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::acpi_scan::{AcpiDevice, BusType, ACPI_DT_NAMESPACE_HID, ACPI_VIDEO_HID};
use crate::resource::ResourceItem;
use crate::Value;

/// `ignore_serial_bus_ids` (`acpi_device_enumeration_by_parent`): devices
/// with `SerialBus` resources that a platform driver enumerates instead
/// (serial-multi-instantiate and the like).
pub const IGNORE_SERIAL_BUS_IDS: [&str; 16] = [
    "AWDZ8399", "BSG1160", "BSG2150", "CSC3551", "CSC3554", "CSC3556", "CSC3557", "INT33FE",
    "INT3515", "TXNW2781", "CLSA0100", "CLSA0101", "CLSA0102", "MSHW0028", "BCM4752", "LNV4752",
];

/// `ACPI_STA_DEVICE_PRESENT`.
const STA_PRESENT: u64 = 0x01;

/// The interrupt a serial-bus device's `_CRS` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcpiIrq {
    /// A GSI, with the descriptor's wake capability.
    Gsi { gsi: u32, wake_capable: bool },
    /// Pin `pin` of the GPIO controller `controller` (its namespace path).
    Gpio {
        controller: String,
        pin: u16,
        wake_capable: bool,
    },
}

/// Whether a serial-bus controller may create a device for `dev`: a
/// `Device` object, not `LNXVIDEO`, not one of [`IGNORE_SERIAL_BUS_IDS`].
/// Presence is the caller's check, since the buses differ on it.
pub fn enumerated_by_parent(dev: &AcpiDevice) -> bool {
    dev.bus_type == BusType::Device
        && dev.handle.is_some()
        && !dev
            .ids
            .iter()
            .any(|id| id == ACPI_VIDEO_HID || IGNORE_SERIAL_BUS_IDS.contains(&id.as_str()))
}

/// `adev->status.present`, which the SPI and serdev cores require.
pub fn status_present(dev: &AcpiDevice) -> bool {
    dev.status & STA_PRESENT != 0
}

/// A NameSeg as the namespace stores it: trailing `_` padding dropped.
fn seg(s: &str) -> &str {
    let t = s.trim_end_matches('_');
    if t.is_empty() {
        &s[..1.min(s.len())]
    } else {
        t
    }
}

/// `acpi_get_handle(scope, path)` as a namespace path: `path` absolute or
/// relative to `scope` (`^` climbs, no search up the tree), `None` when no
/// such object exists.
pub fn resolve_resource_source(scope: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let rest = match path.strip_prefix('\\') {
        Some(abs) => abs,
        None => {
            parts.extend(
                scope
                    .trim_start_matches('\\')
                    .split('.')
                    .filter(|s| !s.is_empty()),
            );
            let mut rel = path;
            while let Some(up) = rel.strip_prefix('^') {
                parts.pop()?;
                rel = up;
            }
            rel
        }
    };
    parts.extend(rest.split('.').filter(|s| !s.is_empty()).map(seg));
    if parts.is_empty() {
        return None;
    }
    let mut out = String::from("\\");
    out.push_str(&parts.join("."));
    crate::find_node(&out).map(|_| out)
}

/// The first `Interrupt` / `IRQ` descriptor of `items`, else the first
/// `GpioInt` (`acpi_dev_gpio_irq_wake_get(adev, 0)`).
pub fn irq_from_resources(items: &[ResourceItem]) -> Option<AcpiIrq> {
    let first_interrupt = items.iter().find_map(|item| match item {
        ResourceItem::Irq { mask, flags } if *mask != 0 => Some(AcpiIrq::Gsi {
            gsi: mask.trailing_zeros(),
            // IRQ descriptor information byte, bit 5: Wake Capability.
            wake_capable: flags.is_some_and(|f| f & 0x20 != 0),
        }),
        // Extended Interrupt flags: bit 0 consumer, bit 4 Wake Capability.
        ResourceItem::ExtendedIrq { flags, gsis } if flags & 0x01 != 0 => {
            gsis.first().map(|&gsi| AcpiIrq::Gsi {
                gsi,
                wake_capable: flags & 0x10 != 0,
            })
        }
        _ => None,
    });
    first_interrupt.or_else(|| {
        items.iter().find_map(|item| match item {
            ResourceItem::GpioInt {
                pins,
                resource_source,
                wake,
                ..
            } => pins.first().map(|&pin| AcpiIrq::Gpio {
                controller: resource_source.to_string(),
                pin,
                wake_capable: *wake,
            }),
            _ => None,
        })
    })
}

// ── Driver matching ─────────────────────────────────────────────────

/// What a driver matches an ACPI device on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcpiIdentity {
    /// `_HID` and every `_CID`, in order.
    pub ids: Vec<String>,
    /// The `_DSD` `compatible` strings of a `PRP0001` device; empty for
    /// any other device, whose `compatible` Linux never matches on.
    pub compatible: Vec<String>,
}

impl AcpiIdentity {
    /// The identity of `dev`. Evaluates `_DSD` for a `PRP0001` device.
    pub fn of(dev: &AcpiDevice) -> Self {
        let of_namespace = dev.ids.iter().any(|id| id == ACPI_DT_NAMESPACE_HID);
        let compatible = match dev.handle.as_deref() {
            Some(handle) if of_namespace => dsd_compatible(handle),
            _ => Vec::new(),
        };
        Self {
            ids: dev.ids.clone(),
            compatible,
        }
    }

    /// `__acpi_match_device`: an ID of the device is in `acpi_ids`, or it
    /// is a `PRP0001` device and one of its `compatible` strings is in
    /// `of_ids`.
    pub fn matches(&self, acpi_ids: &[&str], of_ids: &[&str]) -> bool {
        self.ids.iter().any(|id| acpi_ids.contains(&id.as_str()))
            || self.compatible.iter().any(|c| of_ids.contains(&c.as_str()))
    }

    /// `acpi_set_modalias(adev, acpi_device_hid(adev), ..)`: the first
    /// `compatible` string without its vendor prefix for a `PRP0001`
    /// device, else the first ID.
    pub fn modalias(&self) -> &str {
        match self.compatible.first() {
            Some(c) => c.split_once(',').map_or(c.as_str(), |(_, name)| name),
            None => self.ids.first().map_or("", String::as_str),
        }
    }
}

/// The `_DSD` device-properties UUID
/// (daffd814-6eba-4d8c-8a91-bc9bbf4aa301), in ACPI buffer byte order.
pub const DEVICE_PROPERTIES_UUID: [u8; 16] = [
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
];

/// `prp_guids`: the UUIDs of a property package. Linux takes every property
/// under each of them.
const PROPERTY_UUIDS: [[u8; 16]; 6] = [
    DEVICE_PROPERTIES_UUID,
    // Hotplug in D3: 6211e2c0-58a3-4af3-90e1-927a4e0c55a4.
    [
        0xc0, 0xe2, 0x11, 0x62, 0xa3, 0x58, 0xf3, 0x4a, 0x90, 0xe1, 0x92, 0x7a, 0x4e, 0x0c, 0x55,
        0xa4,
    ],
    // External facing port: efcc06cc-73ac-4bc3-bff0-76143807c389.
    [
        0xcc, 0x06, 0xcc, 0xef, 0xac, 0x73, 0xc3, 0x4b, 0xbf, 0xf0, 0x76, 0x14, 0x38, 0x07, 0xc3,
        0x89,
    ],
    // Thunderbolt, IMR_VALID: c44d002f-69f9-4e7d-a904-a7baabdf43f7.
    [
        0x2f, 0x00, 0x4d, 0xc4, 0xf9, 0x69, 0x7d, 0x4e, 0xa9, 0x04, 0xa7, 0xba, 0xab, 0xdf, 0x43,
        0xf7,
    ],
    // Thunderbolt, WAKE_SUPPORTED: 6c501103-c189-4296-ba72-9bf5a26ebe5d.
    [
        0x03, 0x11, 0x50, 0x6c, 0x89, 0xc1, 0x96, 0x42, 0xba, 0x72, 0x9b, 0xf5, 0xa2, 0x6e, 0xbe,
        0x5d,
    ],
    // Storage device needs D3: 5025030f-842f-4ab4-a561-99a5189762d0.
    [
        0x0f, 0x03, 0x25, 0x50, 0x2f, 0x84, 0xb4, 0x4a, 0xa5, 0x61, 0x99, 0xa5, 0x18, 0x97, 0x62,
        0xd0,
    ],
];

/// `acpi_extract_properties`: the `(name, value)` pairs of every
/// device-properties package in a `_DSD` value. Malformed entries are
/// skipped, as `acpi_properties_format_valid` rejects them.
pub fn dsd_device_properties(dsd: &Value) -> Vec<(String, Value)> {
    let Value::Package(dsd) = dsd else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pair in dsd.chunks_exact(2) {
        let (Value::Buffer(uuid), Value::Package(props)) = (&pair[0], &pair[1]) else {
            continue;
        };
        if !PROPERTY_UUIDS.iter().any(|known| uuid.as_slice() == known) {
            continue;
        }
        for prop in props {
            if let Value::Package(kv) = prop {
                if let [Value::String(key), value] = kv.as_slice() {
                    out.push((key.to_string(), value.clone()));
                }
            }
        }
    }
    out
}

/// `acpi_init_of_compatible`: the `compatible` property of the device at
/// `handle`, a string or a package of strings. Runs AML.
fn dsd_compatible(handle: &str) -> Vec<String> {
    let mut path = String::from(handle);
    path.push_str("._DSD");
    let Ok(dsd) = crate::eval::evaluate_object_with_references(&path, &[]) else {
        return Vec::new();
    };
    let value = dsd_device_properties(&dsd)
        .into_iter()
        .find(|(name, _)| name == "compatible")
        .map(|(_, value)| value);
    match value {
        Some(Value::String(s)) => alloc::vec![s.to_string()],
        Some(Value::Package(list)) => list
            .into_iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ── The enumerated mark ─────────────────────────────────────────────

/// Which bus core created a device for an ACPI node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SerialBusKind {
    I2c,
    Spi,
    Uart,
}

/// Arena-backed: devices are marked enumerated from bus-core
/// probe in driver domains and checked from others.
pub(crate) type Marks =
    narf_lib::tcb_arena::TcbVec<(narf_lib::tcb_arena::TcbString, SerialBusKind)>;

static ENUMERATED: IrqSafeSpinLock<Marks> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Test-only: replace the marks, returning the old ones.
#[cfg(feature = "kernel-test")]
pub(crate) fn __swap_marks_for_test(marks: Marks) -> Marks {
    core::mem::replace(&mut *ENUMERATED.lock(), marks)
}

/// `acpi_device_set_enumerated`: `bus` creates the device of `handle`.
/// `false`, changing nothing, when another device already did
/// (`acpi_device_enumerated`).
pub fn set_enumerated(handle: &str, bus: SerialBusKind) -> bool {
    let mut marks = ENUMERATED.lock();
    if marks.iter().any(|(h, _)| h.as_str() == handle) {
        return false;
    }
    marks.push((narf_lib::tcb_arena::TcbString::copy_from_str(handle), bus));
    true
}

/// The bus whose core created the device of `handle`.
pub fn enumerated(handle: &str) -> Option<SerialBusKind> {
    ENUMERATED
        .lock()
        .iter()
        .find(|(h, _)| h.as_str() == handle)
        .map(|(_, bus)| *bus)
}

/// `acpi_device_clear_enumerated`, for a device `bus` removed.
pub fn clear_enumerated(handle: &str, bus: SerialBusKind) {
    ENUMERATED
        .lock()
        .retain(|(h, b)| !(h.as_str() == handle && *b == bus));
}

#[cfg(feature = "kernel-test")]
#[path = "serial_bus_tests.rs"]
mod tests;
