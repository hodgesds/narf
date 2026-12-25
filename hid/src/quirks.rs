// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 2007 Jiri Kosina
// SPDX-FileCopyrightText: 2007 Paul Walmsley
// Linux kernel credits: see LICENSES.md.

//! What single HID devices need done differently, and which are not HID
//! devices at all for the kernel (Linux `drivers/hid/hid-quirks.c`,
//! `include/linux/hid.h`, ids from `drivers/hid/hid-ids.h`; adapted December
//! 2026).
//!
//! Whoever starts a device asks [`ignored`] first and then [`lookup`]. What
//! the flags do here:
//!
//! - in the input driver (hid-generic): `NOTOUCH` and `NOINVERT`, which it
//!   sets itself, `BADPAD`, `MULTI_INPUT`,
//!   `HIDINPUT_FORCE`, `INPUT_PER_APP`, `X_INVERT`, `Y_INVERT`,
//!   `SKIP_OUTPUT_REPORTS`, `INCREMENT_USAGE_ON_DUPLICATE` and `NOGET`;
//! - in USB HID: `FULLSPEED_INTERVAL`, `NO_OUTPUT_REPORTS_ON_INTR_EP`,
//!   `SKIP_OUTPUT_REPORT_ID` and `NOGET`;
//! - `ALWAYS_POLL` and `NO_INIT_REPORTS` ask for what NARF does with every
//!   device: a bound interface is polled whether it is open or not, and no
//!   report is asked for only because a device was found;
//! - `HIDDEV_FORCE` is about a device file that NARF does not have.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const NOTOUCH: u32 = 1 << 1;
pub const IGNORE: u32 = 1 << 2;
pub const NOGET: u32 = 1 << 3;
pub const HIDDEV_FORCE: u32 = 1 << 4;
pub const BADPAD: u32 = 1 << 5;
pub const MULTI_INPUT: u32 = 1 << 6;
pub const HIDINPUT_FORCE: u32 = 1 << 7;
pub const ALWAYS_POLL: u32 = 1 << 10;
pub const INPUT_PER_APP: u32 = 1 << 11;
pub const X_INVERT: u32 = 1 << 12;
pub const Y_INVERT: u32 = 1 << 13;
pub const SKIP_OUTPUT_REPORTS: u32 = 1 << 16;
pub const SKIP_OUTPUT_REPORT_ID: u32 = 1 << 17;
pub const NO_OUTPUT_REPORTS_ON_INTR_EP: u32 = 1 << 18;
pub const INCREMENT_USAGE_ON_DUPLICATE: u32 = 1 << 20;
pub const NOINVERT: u32 = 1 << 21;
pub const IGNORE_SPECIAL_DRIVER: u32 = 1 << 22;
pub const FULLSPEED_INTERVAL: u32 = 1 << 28;
pub const NO_INIT_REPORTS: u32 = 1 << 29;
pub const NO_IGNORE: u32 = 1 << 30;

/// `BUS_USB`.
pub const BUS_USB: u16 = 0x03;
/// `BUS_BLUETOOTH`.
pub const BUS_BLUETOOTH: u16 = 0x05;
/// `BUS_I2C`.
pub const BUS_I2C: u16 = 0x18;

/// What tells one device from another (`struct hid_device_id`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Id {
    /// `BUS_*`.
    pub bus: u16,
    pub vendor: u16,
    pub product: u16,
}

/// `usbhid.quirks=`: at most this many devices (`MAX_USBHID_BOOT_QUIRKS`).
pub const MAX_BOOT_QUIRKS: usize = 4;

/// `dquirks_list`: vendor, product and flags of a USB device in one number, 0
/// for a free place.
static DYNAMIC: [AtomicU64; MAX_BOOT_QUIRKS] = [const { AtomicU64::new(0) }; MAX_BOOT_QUIRKS];

/// `hid.ignore_special_drivers`.
static IGNORE_SPECIAL_DRIVERS: AtomicBool = AtomicBool::new(false);

/// `hid_quirks_init` for USB: `list` takes the place of the devices named
/// before. Those past [`MAX_BOOT_QUIRKS`] are left out.
pub fn set_dynamic(list: &[(u16, u16, u32)]) {
    for (at, place) in DYNAMIC.iter().enumerate() {
        let packed = list.get(at).map_or(0, |&(vendor, product, flags)| {
            (u64::from(vendor) << 48) | (u64::from(product) << 32) | u64::from(flags)
        });
        place.store(packed, Ordering::Release);
    }
}

/// `hid_exists_dquirk`.
fn dynamic(id: Id) -> Option<u32> {
    if id.bus != BUS_USB || (id.vendor, id.product) == (0, 0) {
        return None;
    }
    DYNAMIC
        .iter()
        .map(|place| place.load(Ordering::Acquire))
        .find(|packed| (packed >> 48) as u16 == id.vendor && (packed >> 32) as u16 == id.product)
        .map(|packed| packed as u32)
}

/// Set `hid.ignore_special_drivers`: devices found from now on get neither a
/// corrected descriptor nor the keys and events of their own driver.
pub fn set_ignore_special_drivers(ignore: bool) {
    IGNORE_SPECIAL_DRIVERS.store(ignore, Ordering::Release);
}

pub fn ignore_special_drivers() -> bool {
    IGNORE_SPECIAL_DRIVERS.load(Ordering::Acquire)
}

/// Whether `id` may have the driver written for it (`hid_check_device_match`).
pub fn takes_special_driver(id: Id) -> bool {
    !ignore_special_drivers() && lookup(id, 0) & IGNORE_SPECIAL_DRIVER == 0
}

/// `hid_lookup_quirk`: the flags of a device. `version` is its `bcdDevice`, 0
/// if unknown.
pub fn lookup(id: Id, version: u16) -> u32 {
    if id.bus == BUS_USB && version != 0 {
        // "These Jabra speakerphones will mess up if version is too old": a
        // firmware from before they worked as HID devices.
        let least = match (id.vendor, id.product) {
            (0x0b0e, 0x0412) => 0x0111,
            (0x0b0e, 0x0420) => 0x0214,
            _ => 0,
        };
        if version < least {
            return IGNORE;
        }
    }
    // "NCR devices must not be queried for reports"
    if id.bus == BUS_USB && id.vendor == 0x0404 && (0x0300..=0x03ff).contains(&id.product) {
        return NO_INIT_REPORTS;
    }
    if let Some(flags) = dynamic(id) {
        return flags;
    }
    QUIRKS
        .iter()
        .find(|(bus, vendor, products, _)| {
            (*bus, *vendor) == (id.bus, id.vendor)
                && (products.is_empty() || products.contains(&id.product))
        })
        .map_or(0, |&(_, _, _, flags)| flags)
}

/// What [`ignored`] looks at besides the ids.
#[derive(Copy, Clone, Debug, Default)]
pub struct Details<'a> {
    /// `bcdDevice`, 0 if unknown.
    pub version: u16,
    /// `bInterfaceProtocol` of a USB interface (`hdev->type`).
    pub protocol: Option<u8>,
    pub name: &'a str,
}

/// `hid_ignore`: a device that no HID driver takes, because another kind of
/// driver or a program drives it. It has no `/dev/hidraw` file and no input.
///
/// Linux also leaves the mouse interface of an Apple laptop's touch pad alone,
/// for the drivers of those pads. NARF has none, and lets it be the mouse it
/// says it is.
pub fn ignored(id: Id, details: &Details<'_>) -> bool {
    let flags = lookup(id, details.version);
    if flags & NO_IGNORE != 0 {
        return false;
    }
    if flags & IGNORE != 0 {
        return true;
    }
    let product = id.product;
    if id.bus == BUS_BLUETOOTH {
        return (id.vendor, product) == (0x0458, 0x0058);
    }
    if id.bus != BUS_USB {
        return false;
    }
    match id.vendor {
        // Code Mercenaries IO-Warrior.
        0x07c0 if (0x1500..=0x15ff).contains(&product) => true,
        // Logitech Harmony remotes.
        0x046d if (0xc110..=0xc14f).contains(&product) => true,
        // The Keene FM transmitter, which has the ids of Logitech's AudioHub
        // speaker: "HOLTEK  B-LINK USB Audio  ".
        0x046d if product == 0x0a0e => details
            .name
            .split_whitespace()
            .eq(["HOLTEK", "B-LINK", "USB", "Audio"]),
        // SoundGraph iMON.
        0x15c2 if (0x0034..=0x0046).contains(&product) => true,
        // Hanwang tablets.
        0x0b57 if (0x5000..=0x8fff).contains(&product) => true,
        // The YUREX leg shake sensor, whose ids others have too.
        0x0c45 if product == 0x1010 => details.protocol == Some(0),
        // Velleman K8055 and K8061.
        0x10cf if (0x5500..=0x5503).contains(&product) => true,
        0x10cf if (0x8061..=0x8068).contains(&product) => true,
        // The Masterkit MA901 radio, whose ids are V-USB's shared ones.
        0x16c0 if product == 0x05df => {
            details.version == 0x0100 && details.name.starts_with("www.masterkit.ru MA901")
        }
        vendor => IGNORED
            .iter()
            .any(|(of, products)| *of == vendor && products.contains(&product)),
    }
}

/// `hid_ignore_list`, for USB.
const IGNORED: &[(u16, &[u16])] = &[
    (0x0460, &[0x0004, 0x0008]),                              // Acecad
    (0x06e1, &[0xa155]),                                      // ADS Tech radio
    (0x08ca, &[1, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24]),       // Aiptek
    (0x16ca, &[0x1502]),                                      // AIRcable
    (0x058f, &[0x9720]),                                      // Alcor serial
    (0x0b05, &[0x1726, 0x175b]),                              // Asus LCM
    (0x07ca, &[0xb800]),                                      // AVerMedia radio
    (0x12cf, &[0x7111]),                                      // Axentia radio
    (0x0c98, &[0x1140]),                                      // Berkshire watchdog
    (0x1677, &[0x0103]),                                      // CIDC
    (0x10c4, &[0x818a, 0x8244]),                              // Cygnal radios
    (0x0d8c, &[0x000e]),                                      // CM109 phone
    (0x04b4, &[0x5500, 0x7417]),                              // Cypress
    (0x10c5, &[0x819a]),                                      // DealExtreme radio
    (0x1163, &[0x0100, 0x0200]),                              // DeLorme GPS
    (0x0d7f, &[0x0100]),                                      // P5 glove
    (0x0664, &[0x0306, 0x0309]),                              // ETT touch screens
    (0x0dfc, &[0x0001, 0x0002]),                              // General Touch
    (0x06c2, GLAB),                                           // Phidgets
    (0x08f2, &[0x007f, 0x00ce, 0x00f4]),                      // GoTop tablets
    (0x0971, &[0x2005]),                                      // Huey
    (0x077d, &[0x0410, 0x04aa, 0x627a]),                      // Griffin
    (0x078c, GTCO),                                           // GTCO tablets
    (0x0718, &[0xd000]),                                      // Disc Stakka
    (0x0b0e, &[0x9350]),                                      // Jabra GN9350E
    (0x084e, &[0x1001]),                                      // KB Gear JamStudio
    (0x1b80, &[0xd700]),                                      // KWorld radio
    (0x0458, &[0x5003]),                                      // Genius G-Pen 560
    (0x0f11, LD_DIDACTIC),                                    // LD Didactic
    (0x09db, &[0x0076, 0x007a]),                              // Measurement Computing
    (0x04d8, &[0x0032, 0x0033, 0x0042, 0xf2f7]),              // Microchip
    (0x0400, &[0xc359]),                                      // Harmony
    (0x0a07, &[100, 120, 130, 200, 208, 218, 300, 308, 318]), // Ontrak ADU
    (0x134c, &[1, 2, 3, 4]),                                  // PanJit
    (0x0471, &[0x0617]),                                      // Philips radio dongle
    (0x0d9f, &[0x0002]),                                      // Powercom UPS
    (0x08f7, &[1, 2, 3, 4, 6]),                               // Vernier
    (0x6993, &[0xb001]),                                      // Yealink phone
    (0x04f2, &[0xb824, 0xb82c, 0xb882]),                      // Chicony cameras
    (0x0408, &[0x5473]),                                      // Quanta camera
    (0x2122, &[0x1234]),                                      // Petzl headlamp
];

const GLAB: &[u16] = &[
    0x0038, 0x0039, 0x0040, 0x0044, 0x0045, 0x0051, 0x0053, 0x0058,
];

const GTCO: &[u16] = &[
    0x0090, 0x0100, 0x0101, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0200, 0x0201, 0x0202,
    0x0203, 0x0204, 0x0205, 0x0206, 0x0207, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0305, 0x0306,
    0x0307, 0x0308, 0x0309, 0x0400, 0x0401, 0x0402, 0x0403, 0x0404, 0x0405, 0x0500, 0x0501, 0x0502,
    0x0503, 0x0504, 0x1000, 0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006, 0x1007,
];

const LD_DIDACTIC: &[u16] = &[
    0x1000, 0x1001, 0x1010, 0x1011, 0x1020, 0x1021, 0x1031, 0x1032, 0x1033, 0x1035, 0x1038, 0x1040,
    0x1042, 0x1043, 0x1080, 0x1081, 0x1090, 0x10a0, 0x10b0, 0x1100, 0x1101, 0x1110, 0x1200, 0x1210,
    0x2000, 0x2010, 0x2020, 0x2030, 0x2040, 0x2050, 0x2051, 0x2060, 0x2070, 0x2080, 0x2090, 0x20a0,
];

/// Bus, vendor, its products (all of them for `&[]`) and the flags.
type Row = (u16, u16, &'static [u16], u32);

/// `hid_quirks`.
const QUIRKS: &[Row] = &[
    (BUS_USB, 0x2dc8, &[0x6009], ALWAYS_POLL),
    (BUS_USB, 0x06d6, &[0x0025, 0x0026], BADPAD),
    (BUS_USB, 0x125f, &[0x7505, 0x7506], ALWAYS_POLL),
    (BUS_USB, 0x15a4, &[0x9016], FULLSPEED_INTERVAL),
    (BUS_USB, 0x1a2c, &[0x0002], NOGET),
    (BUS_USB, 0x1a2c, &[0x0023, 0x0027], NO_INIT_REPORTS),
    (BUS_USB, 0x09e8, &[0x0031], NO_INIT_REPORTS),
    (BUS_USB, 0x2011, &[0x0715], NO_INIT_REPORTS),
    (BUS_USB, 0x0433, &[0x1101], BADPAD),
    (BUS_USB, 0x046b, &[0xff10], ALWAYS_POLL),
    (BUS_USB, 0x05ac, &[0x024f], ALWAYS_POLL),
    (
        BUS_USB,
        0x0557,
        &[
            0x2004, 0x2202, 0x2204, 0x2205, 0x2208, 0x2213, 0x2220, 0x8021,
        ],
        NOGET,
    ),
    (BUS_USB, 0x04f2, &[0xb19d, 0x0618], MULTI_INPUT),
    (BUS_USB, 0x04f2, &[0x1053, 0x0939], ALWAYS_POLL),
    (BUS_USB, 0x05fe, &[0x0014], BADPAD),
    (
        BUS_USB,
        0x068e,
        &[
            0x001c, 0x0051, 0x00d3, 0x00f1, 0x00f2, 0x00f3, 0x00f4, 0x00ff,
        ],
        NOGET,
    ),
    (BUS_USB, 0x2516, &[0x01b7], ALWAYS_POLL),
    (
        BUS_USB,
        0x1b1c,
        &[0x1b09, 0x1b12, 0x1b13, 0x1b17],
        NO_INIT_REPORTS,
    ),
    (
        BUS_USB,
        0x1b1c,
        &[0x1b11, 0x1b15, 0x1b34, 0x1b38, 0x1b39, 0x1b3e],
        NO_INIT_REPORTS | ALWAYS_POLL,
    ),
    (BUS_USB, 0x041e, &[0x322c], NOGET),
    (BUS_USB, 0x413c, &[0x301a, 0x4503], ALWAYS_POLL),
    (BUS_USB, 0x0c0b, &[0x5fab], NOGET),
    (BUS_USB, 0x289b, &[0x0002, 0x0003], MULTI_INPUT),
    (BUS_USB, 0x0079, &[0x0006], INCREMENT_USAGE_ON_DUPLICATE),
    (
        BUS_USB,
        0x0079,
        &[0x1800, 0x1801, 0x1803, 0x1843, 0x1844, 0x1846],
        MULTI_INPUT,
    ),
    (BUS_USB, 0x0eef, &[0x0001], MULTI_INPUT | NOGET),
    (BUS_USB, 0x04f3, &[], ALWAYS_POLL),
    (BUS_USB, 0x04e7, &[0x0020], NOGET),
    (BUS_USB, 0x2006, &[0x0118], MULTI_INPUT),
    (BUS_USB, 0x22b9, &[0x0006, 0x2968], MULTI_INPUT),
    (BUS_USB, 0x147a, &[0xe03e], NO_INIT_REPORTS),
    (BUS_USB, 0x15a2, &[0x004f], NOGET),
    (BUS_USB, 0x0547, &[0x7000], NO_INIT_REPORTS),
    (BUS_USB, 0x0e8f, &[0x3010, 0x3013], MULTI_INPUT),
    (
        BUS_BLUETOOTH,
        0x27f8,
        &[0x0bbe],
        INCREMENT_USAGE_ON_DUPLICATE,
    ),
    (BUS_USB, 0x27f8, &[0x0bbf], INCREMENT_USAGE_ON_DUPLICATE),
    (
        BUS_USB,
        0x078b,
        &[0x0010, 0x0020, 0x0030],
        BADPAD | MULTI_INPUT,
    ),
    (BUS_USB, 0x04d9, &[0xa096], NO_INIT_REPORTS),
    (BUS_USB, 0x04d9, &[0xa293], ALWAYS_POLL),
    (BUS_BLUETOOTH, 0x03f0, &[0x464a], MULTI_INPUT),
    (
        BUS_USB,
        0x03f0,
        &[0x0a4a, 0x0b4a, 0x134a, 0x094a, 0x0941, 0x0641, 0x1f4a],
        ALWAYS_POLL,
    ),
    (BUS_USB, 0x1cb6, &[0x6680], MULTI_INPUT),
    (BUS_USB, 0x1292, &[0x4745], MULTI_INPUT),
    (BUS_USB, 0x0458, &[0x0137], ALWAYS_POLL),
    (
        BUS_USB,
        0x0458,
        &[0x5011, 0x5013, 0x5015, 0x5019, 0x501a],
        MULTI_INPUT,
    ),
    (BUS_USB, 0x17ef, &[0x6184, 0x61ed], MULTI_INPUT),
    (
        BUS_USB,
        0x17ef,
        &[0x600e, 0x608d, 0x6019, 0x602e, 0x6093],
        ALWAYS_POLL,
    ),
    (
        BUS_USB,
        0x046d,
        &[0xc548, 0xc007, 0xc077, 0xc01a, 0xc05a, 0xc06a],
        ALWAYS_POLL,
    ),
    (BUS_USB, 0x046d, &[0xc24d, 0x0882], NOGET),
    (BUS_USB, 0x16d0, &[0x0bcc], MULTI_INPUT),
    (BUS_USB, 0x045e, &[0x0783, 0x00cb], ALWAYS_POLL),
    (
        BUS_USB,
        0x045e,
        &[0x07da, 0x07de, 0x0799, 0x07a7, 0x07a9],
        NO_INIT_REPORTS,
    ),
    (BUS_USB, 0x8282, &[0x3201], MULTI_INPUT),
    (BUS_USB, 0x1770, &[0xff00], NO_INIT_REPORTS),
    (BUS_USB, 0x1781, &[0x0a9d], MULTI_INPUT),
    (BUS_USB, 0x08b7, &[0x0001], BADPAD),
    (BUS_USB, 0x073e, &[0x0301], BADPAD),
    (BUS_USB, 0x1870, &[0x0110], NO_INIT_REPORTS),
    (BUS_USB, 0x1926, &[0x0003], MULTI_INPUT),
    (BUS_USB, 0x0603, &[0x1602], NO_INIT_REPORTS),
    (BUS_USB, 0x1b96, &[0x1500], NO_INIT_REPORTS),
    (
        BUS_USB,
        0x0810,
        &[0x0001],
        MULTI_INPUT | SKIP_OUTPUT_REPORTS,
    ),
    (BUS_USB, 0x14e1, &[0x1610, 0x1640], NOGET),
    (BUS_USB, 0x05f3, &[0x00ff], HIDINPUT_FORCE),
    (BUS_USB, 0x093a, &[0x8001, 0x8002, 0x8003], NO_INIT_REPORTS),
    (BUS_USB, 0x093a, &[0x2510], ALWAYS_POLL),
    (
        BUS_USB,
        0x0461,
        &[0x4d22, 0x4e2a, 0x4d0f, 0x4d65, 0x4e22],
        ALWAYS_POLL,
    ),
    (BUS_USB, 0x05af, &[0x3062], NOGET),
    (BUS_USB, 0x0408, &[0x3001, 0x3003, 0x3008], NOGET),
    (BUS_USB, 0x0bda, &[0x0152], NO_INIT_REPORTS),
    (
        BUS_USB,
        0xf000,
        &[0x0003, 0x00f1],
        INCREMENT_USAGE_ON_DUPLICATE,
    ),
    (BUS_USB, 0x06a3, &[0xff17], BADPAD),
    (
        BUS_USB,
        0x06a3,
        &[0x075c, 0x0255, 0x0762, 0x0b6a],
        INCREMENT_USAGE_ON_DUPLICATE,
    ),
    (BUS_USB, 0x1395, &[0x002c], NOGET),
    (BUS_USB, 0x1c4f, &[0x0002], NO_INIT_REPORTS),
    (BUS_USB, 0x066f, &[0x3780], NOGET),
    (BUS_USB, 0x0457, &[0x1030, 0x0817, 0x9200], NOGET),
    (BUS_USB, 0x0457, &[0x1013], NO_INIT_REPORTS),
    (BUS_USB, 0x0430, &[0xcdab], NOGET),
    (BUS_USB, 0x05e0, &[0x0800, 0x1300], NOGET),
    (
        BUS_USB,
        0x06cb,
        &[0x0ac3, 0x0af8, 0x1d10, 0x1ac3, 0x5710, 0x2819, 0x6e21],
        NO_INIT_REPORTS,
    ),
    (BUS_USB, 0x0663, &[0x0103], BADPAD),
    (BUS_USB, 0x1bfd, &[0x1688], MULTI_INPUT),
    (BUS_USB, 0x25aa, &[0x8882, 0x8883], NOGET),
    (BUS_USB, 0x062a, &[0x0201], NOGET),
    (BUS_USB, 0x5543, &[0x6001, 0x0064], MULTI_INPUT),
    (BUS_USB, 0x2179, &[0x0004], MULTI_INPUT),
    (BUS_USB, 0x145f, &[0x0212], MULTI_INPUT | HIDINPUT_FORCE),
    (BUS_USB, 0x0483, &[0xa355], ALWAYS_POLL),
    (BUS_USB, 0x172f, &[0x0500, 0x0501, 0x0502], MULTI_INPUT),
    (BUS_USB, 0x6677, &[0x8802], NOGET | MULTI_INPUT),
    (BUS_USB, 0x0925, &[0x8800], NOGET | MULTI_INPUT),
    (BUS_USB, 0x16c0, &[0x05e1], MULTI_INPUT),
];

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn usb(vendor: u16, product: u16) -> Id {
        Id {
            bus: BUS_USB,
            vendor,
            product,
        }
    }

    /// The table by bus, vendor and product, a vendor's whole row, the
    /// devices looked at by version, and a device named on the command line,
    /// whose flags take the table's place.
    fn smoke_hid_quirk_lookup() -> TestResult {
        let bluetooth = Id {
            bus: BUS_BLUETOOTH,
            ..usb(0x03f0, 0x464a)
        };
        let table = [
            (usb(0x0eef, 0x0001), MULTI_INPUT | NOGET),
            (usb(0x04f3, 0x1234), ALWAYS_POLL),
            (usb(0x0404, 0x0333), NO_INIT_REPORTS),
            (usb(0x046d, 0xc52b), 0),
            (bluetooth, MULTI_INPUT),
            (usb(0x03f0, 0x464a), 0),
        ];
        if table.iter().any(|&(id, flags)| lookup(id, 0) != flags) {
            return TestResult::Fail("the table's flags must be found by bus, vendor and product");
        }
        let speaker = usb(0x0b0e, 0x0412);
        if lookup(speaker, 0x0110) != IGNORE || lookup(speaker, 0x0111) != 0 {
            return TestResult::Fail("a speakerphone is ignored before version 1.11");
        }
        let before = DYNAMIC
            .each_ref()
            .map(|place| place.load(Ordering::Acquire));
        set_dynamic(&[(0x0eef, 0x0001, BADPAD), (0x1234, 0x5678, IGNORE)]);
        let named = lookup(usb(0x0eef, 0x0001), 0) == BADPAD
            && ignored(usb(0x1234, 0x5678), &Details::default())
            && lookup(usb(0, 0), 0) == 0;
        set_dynamic(&[]);
        let gone = lookup(usb(0x0eef, 0x0001), 0) == MULTI_INPUT | NOGET;
        for (place, was) in DYNAMIC.iter().zip(before) {
            place.store(was, Ordering::Release);
        }
        if !named || !gone {
            return TestResult::Fail("flags from the command line take the table's place");
        }
        TestResult::Pass
    }
    kernel_test_in!("hid/quirks", smoke_hid_quirk_lookup);

    fn smoke_hid_ignore() -> TestResult {
        let plain = Details::default();
        let sensor = Details {
            protocol: Some(0),
            ..plain
        };
        let radio = Details {
            version: 0x0100,
            name: "www.masterkit.ru MA901RC",
            ..plain
        };
        let transmitter = Details {
            name: "HOLTEK  B-LINK USB Audio  ",
            ..plain
        };
        let speaker = Details {
            name: "HOLTEK  AudioHub Speaker",
            ..plain
        };
        let left_alone = [
            (usb(0x046d, 0x0a0e), transmitter),
            (usb(0x077d, 0x0410), plain),
            (usb(0x046d, 0xc121), plain),
            (usb(0x078c, 0x1007), plain),
            (usb(0x0c45, 0x1010), sensor),
            (usb(0x16c0, 0x05df), radio),
        ];
        let taken = [
            (usb(0x046d, 0x0a0e), speaker),
            (usb(0x046d, 0xc52b), plain),
            (usb(0x0c45, 0x1010), plain),
            (usb(0x16c0, 0x05df), plain),
            // The Griffin knob's ids on another bus.
            (
                Id {
                    bus: BUS_I2C,
                    ..usb(0x077d, 0x0410)
                },
                plain,
            ),
        ];
        if left_alone.iter().any(|(id, d)| !ignored(*id, d)) {
            return TestResult::Fail("a device on the list has no HID driver");
        }
        if taken.iter().any(|(id, d)| ignored(*id, d)) {
            return TestResult::Fail("a device that is not meant keeps its HID driver");
        }
        TestResult::Pass
    }
    kernel_test_in!("hid/quirks", smoke_hid_ignore);
}
