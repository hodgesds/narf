// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID-over-I2C device quirks + ACPI blacklist (issue #2813).
//!
//! Linux keys per-device i2c-hid behaviour on the HID descriptor
//! VID:PID via `i2c_hid_quirks[]` — not on the ACPI `_HID`
//! prefix — and refuses to bind two ACPI IDs outright via
//! `i2c_hid_acpi_blacklist[]`. NARF had neither table: every
//! blacklisted device bound as a normal touchpad, and quirked
//! devices got the generic reset / input path (a
//! `NO_IRQ_AFTER_RESET` device spins the full 1000 ms reset poll
//! and then fails; a `BAD_INPUT_SIZE` device's reports are
//! dropped as short).
//!
//! Linux references (`torvalds/linux`, v7.4-rc5):
//!
//! - `drivers/hid/i2c-hid/i2c-hid-core.c:47-53` — quirk bit
//!   defines (`I2C_HID_QUIRK_*`, `BIT(0)` … `BIT(7)`).
//! - `drivers/hid/i2c-hid/i2c-hid-core.c:120-158` — the
//!   `i2c_hid_quirks[]` table, reproduced below in full. No row
//!   is invented: the issue's draft named 0x06CB:0x8258 for
//!   `BAD_INPUT_SIZE` and 0x27C6:0x0D42 for
//!   `NO_IRQ_AFTER_RESET`, but neither row exists in Linux —
//!   0x8258 appears nowhere in the Linux HID tree, and 0x0D42
//!   carries only `DELAY_WAKEUP_AFTER_RESUME`.
//! - `drivers/hid/i2c-hid/i2c-hid-core.c:506-529` —
//!   `i2c_hid_finish_hwreset`: `NO_IRQ_AFTER_RESET` sleeps
//!   100 ms instead of waiting up to 1000 ms for the reset IRQ,
//!   and `NO_WAKEUP_AFTER_RESET` skips the post-reset
//!   `SET_POWER(ON)`.
//! - `drivers/hid/i2c-hid/i2c-hid-core.c:530-579` —
//!   `i2c_hid_get_input`: `BOGUS_IRQ` drops a `0xffff` length,
//!   `BAD_INPUT_SIZE` clamps an out-of-range length to the
//!   bytes actually read instead of dropping the report.
//! - `drivers/hid/i2c-hid/i2c-hid-core.c:991,1017,1028,1099` —
//!   the suspend/resume/probe quirk sites
//!   (`NO_SLEEP_ON_SUSPEND`, `DELAY_WAKEUP_AFTER_RESUME`,
//!   `RESET_ON_RESUME`, `RE_POWER_ON`).
//! - `drivers/hid/i2c-hid/i2c-hid-acpi.c:38-55` — the ACPI
//!   blacklist (`CHPN0001`, `IDEA5002`), applied at `:135`;
//!   `:160-165` — the match table (`PNP0C50` / `ACPI0C50`
//!   only, no vendor prefixes).
//!
//! Consumption (which quirk bites where):
//! - `NO_IRQ_AFTER_RESET`, `BAD_INPUT_SIZE`, `BOGUS_IRQ` — wired
//!   here, in [`crate::i2c_hid::I2cHidDriver::reset`] /
//!   `read_input_report`.
//! - `NO_WAKEUP_AFTER_RESET` — no separate consumer, by
//!   construction: NARF's `reset()` powers the device on *before*
//!   RESET (Linux `i2c_hid_start_hwreset`), and the #2814
//!   same-state short-circuit in `set_power` means the post-reset
//!   wakeup Linux skips for this quirk is never sent in the first
//!   place. If that short-circuit ever goes away, the quirk must
//!   gate the post-reset `SET_POWER(ON)` in `reset_transport` /
//!   `bring_up`.
//! - `DELAY_WAKEUP_AFTER_RESUME` — wired in
//!   [`crate::i2c_hid_pm`] via
//!   [`crate::hid_goodix::needs_delayed_wakeup_after_resume`],
//!   which delegates to this table.
//! - `RESET_ON_RESUME` — wired in [`crate::i2c_hid_pm`]'s resume
//!   path (issue #2816, Linux `i2c_hid_core_resume`): only a
//!   device with this quirk is RESET on resume; every other
//!   device just gets `SET_POWER(ON)`.
//! - `NO_SLEEP_ON_SUSPEND`, `RE_POWER_ON` — table rows present so
//!   the lookup is complete, but their behaviour lives on the
//!   suspend/probe paths owned by issue #2815; they are not
//!   consumed yet and must not be silently dropped from the table
//!   when that lane lands.

/// `HID_ANY_ID` (`include/linux/hid.h`): wildcard product ID —
/// the quirk applies to every product of the vendor.
pub const HID_ANY_ID: u16 = 0x0000;

/// Per-device i2c-hid quirk bits. Bit values match Linux
/// `I2C_HID_QUIRK_*` (`i2c-hid-core.c:47-53`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct I2cHidQuirks(pub u32);

impl I2cHidQuirks {
    /// No quirks.
    pub const NONE: Self = Self(0);
    /// `I2C_HID_QUIRK_NO_IRQ_AFTER_RESET` (`BIT(0)`): the
    /// device never raises the reset-completion IRQ; sleep
    /// 100 ms after RESET instead of waiting for it.
    pub const NO_IRQ_AFTER_RESET: Self = Self(1 << 0);
    /// `I2C_HID_QUIRK_BOGUS_IRQ` (`BIT(1)`): the device raises
    /// IRQs with no data (`ret_size == 0xffff`); drop them.
    pub const BOGUS_IRQ: Self = Self(1 << 1);
    /// `I2C_HID_QUIRK_RESET_ON_RESUME` (`BIT(2)`): resume
    /// RESETs the device instead of only powering it on.
    pub const RESET_ON_RESUME: Self = Self(1 << 2);
    /// `I2C_HID_QUIRK_BAD_INPUT_SIZE` (`BIT(3)`): the device
    /// reports a bogus input length; clamp to the bytes
    /// actually read instead of dropping the report.
    pub const BAD_INPUT_SIZE: Self = Self(1 << 3);
    /// `I2C_HID_QUIRK_NO_WAKEUP_AFTER_RESET` (`BIT(4)`):
    /// skip the post-reset `SET_POWER(ON)` wakeup.
    pub const NO_WAKEUP_AFTER_RESET: Self = Self(1 << 4);
    /// `I2C_HID_QUIRK_NO_SLEEP_ON_SUSPEND` (`BIT(5)`):
    /// suspend does not send `SET_POWER(SLEEP)`.
    pub const NO_SLEEP_ON_SUSPEND: Self = Self(1 << 5);
    /// `I2C_HID_QUIRK_DELAY_WAKEUP_AFTER_RESUME` (`BIT(6)`):
    /// resume waits 1500 ms before waking the device.
    pub const DELAY_WAKEUP_AFTER_RESUME: Self = Self(1 << 6);
    /// `I2C_HID_QUIRK_RE_POWER_ON` (`BIT(7)`): re-issue
    /// `SET_POWER(ON)` after probe.
    pub const RE_POWER_ON: Self = Self(1 << 7);

    /// Empty set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Union of two quirk sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `other`'s bits are all set.
    pub fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Whether any quirk bit is set.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// One row of Linux `i2c_hid_quirks[]`: the HID descriptor
/// VID:PID plus the quirk set Linux applies to it. A product of
/// [`HID_ANY_ID`] matches every product of the vendor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct I2cHidQuirkRow {
    pub vendor: u16,
    pub product: u16,
    pub quirks: I2cHidQuirks,
}

/// Linux `i2c_hid_quirks[]` (`i2c-hid-core.c:120-158`, v7.4-rc5),
/// in Linux's order. Vendor/product IDs from
/// `drivers/hid/hid-ids.h`.
pub const I2C_HID_QUIRKS: &[I2cHidQuirkRow] = &[
    I2cHidQuirkRow {
        vendor: 0x0911,  // I2C_VENDOR_ID_HANTICK
        product: 0x5288, // I2C_PRODUCT_ID_HANTICK_5288
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET.union(I2cHidQuirks::BAD_INPUT_SIZE),
    },
    I2cHidQuirkRow {
        vendor: 0x103c,  // I2C_VENDOR_ID_ITE
        product: 0x184f, // I2C_DEVICE_ID_ITE_VOYO_WINPAD_A15
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET,
    },
    I2cHidQuirkRow {
        vendor: 0x048d,  // USB_VENDOR_ID_ITE
        product: 0x83db, // I2C_DEVICE_ID_ITE_LENOVO_YOGA_SLIM_7X_G11_KEYBOARD
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET,
    },
    I2cHidQuirkRow {
        vendor: 0x2386,  // I2C_VENDOR_ID_RAYDIUM
        product: 0x3118, // I2C_PRODUCT_ID_RAYDIUM_3118
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET,
    },
    I2cHidQuirkRow {
        vendor: 0x044e, // USB_VENDOR_ID_ALPS_JP
        product: HID_ANY_ID,
        quirks: I2cHidQuirks::RESET_ON_RESUME,
    },
    I2cHidQuirkRow {
        vendor: 0x06cb,  // I2C_VENDOR_ID_SYNAPTICS
        product: 0x7a13, // I2C_PRODUCT_ID_SYNAPTICS_SYNA2393
        quirks: I2cHidQuirks::RESET_ON_RESUME,
    },
    I2cHidQuirkRow {
        vendor: 0x048d,  // USB_VENDOR_ID_ITE
        product: 0x837a, // I2C_DEVICE_ID_ITE_LENOVO_LEGION_Y720
        quirks: I2cHidQuirks::BAD_INPUT_SIZE,
    },
    I2cHidQuirkRow {
        vendor: 0x0488,  // I2C_VENDOR_ID_CIRQUE
        product: 0x1063, // I2C_PRODUCT_ID_CIRQUE_1063
        quirks: I2cHidQuirks::NO_SLEEP_ON_SUSPEND,
    },
    I2cHidQuirkRow {
        vendor: 0x0488,  // I2C_VENDOR_ID_CIRQUE
        product: 0xd0c1, // I2C_PRODUCT_ID_CIRQUE_D0C1
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET,
    },
    I2cHidQuirkRow {
        vendor: 0x6243, // I2C_VENDOR_ID_QTEC
        product: HID_ANY_ID,
        quirks: I2cHidQuirks::RE_POWER_ON,
    },
    I2cHidQuirkRow {
        vendor: 0x04f3, // USB_VENDOR_ID_ELAN
        product: HID_ANY_ID,
        quirks: I2cHidQuirks::NO_WAKEUP_AFTER_RESET.union(I2cHidQuirks::BOGUS_IRQ),
    },
    I2cHidQuirkRow {
        vendor: 0x27c6,  // I2C_VENDOR_ID_GOODIX
        product: 0x0d42, // I2C_DEVICE_ID_GOODIX_0D42
        quirks: I2cHidQuirks::DELAY_WAKEUP_AFTER_RESUME,
    },
    I2cHidQuirkRow {
        vendor: 0x36b6,  // I2C_VENDOR_ID_BLTP
        product: 0xc001, // I2C_PRODUCT_ID_BLTP7853
        quirks: I2cHidQuirks::NO_IRQ_AFTER_RESET,
    },
];

/// Look up the quirk set for a HID descriptor VID:PID
/// (Linux `i2c_hid_lookup_quirk`, `i2c-hid-core.c:168-180`).
/// A `HID_ANY_ID` row matches any product of its vendor; the
/// LAST matching row wins (Linux assigns, it does not OR).
/// Unknown devices get no quirks.
pub fn quirks_for(vendor: u16, product: u16) -> I2cHidQuirks {
    let mut quirks = I2cHidQuirks::empty();
    for row in I2C_HID_QUIRKS {
        if row.vendor == vendor && (row.product == HID_ANY_ID || row.product == product) {
            quirks = row.quirks;
        }
    }
    quirks
}

/// Linux `i2c_hid_acpi_blacklist[]`
/// (`i2c-hid-acpi.c:38-55`, v7.4-rc5): ACPI `_HID`s that must
/// never bind to i2c-hid even when they declare `PNP0C50` /
/// `ACPI0C50` in `_CID`.
pub const I2C_HID_ACPI_BLACKLIST: &[&str] = &[
    // CHPN0001 — Chipone ICN8505 controller: has a _CID of
    // PNP0C50 but is not HID compatible.
    "CHPN0001",
    // IDEA5002 — causes high interrupt usage and spurious
    // wakeups from suspend.
    "IDEA5002",
];

/// Whether an ACPI `_HID` is on the i2c-hid blacklist.
pub fn is_acpi_blacklisted(acpi_hid: &str) -> bool {
    I2C_HID_ACPI_BLACKLIST.contains(&acpi_hid)
}
