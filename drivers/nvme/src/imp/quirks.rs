// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/nvme/host/nvme.h (GPL-2.0): enum nvme_quirks, nvme_quirk_name.
// - drivers/nvme/host/pci.c (GPL-2.0): nvme_id_table, the parameters noacpi and
//   quirks, check_vendor_combination_bug, detect_dynamic_quirks,
//   nvme_pci_alloc_dev.
// - drivers/nvme/host/core.c (GPL-2.0): core_quirks, quirk_matches.
// Linux kernel credits: see LICENSES.md.

//! What is special about a controller.
//!
//! The quirks of a controller come from its PCI ID, from the machine it is in,
//! from the firmware (`acpi_storage_d3`, not with `nvme.noacpi`), from the
//! command line and from its model and firmware revision, in this order.
//! `nvme.quirks=VID:DID:name,^name-VID:DID:name` turns quirks of a controller on
//! and, with `^`, off. A string with an error in it changes nothing, as in Linux.
//!
//! The names of all quirks of Linux are known. These act here: `no_apst`,
//! `no_deepest_ps`, `disable_write_zeroes`, `simple_suspend` and
//! `force_no_simple_suspend`. The others are about commands and transfers that
//! NARF does not make, or are decided where the driver needs them.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_firmware_smbios::DmiField;

/// A set of quirks (`enum nvme_quirks`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Quirks(u32);

impl Quirks {
    pub(super) const NO_APST: Self = Self(1 << 4);
    pub(super) const NO_DEEPEST_PS: Self = Self(1 << 5);
    pub(super) const DISABLE_WRITE_ZEROES: Self = Self(1 << 9);
    pub(super) const SIMPLE_SUSPEND: Self = Self(1 << 10);
    pub(super) const FORCE_NO_SIMPLE_SUSPEND: Self = Self(1 << 20);
    pub(super) const NONE: Self = Self(0);

    pub(super) const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
    pub(super) const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// `nvme_quirk_name`, by bit.
const NAMES: [&str; 26] = [
    "stripe_size",
    "identify_cns",
    "deallocate_zeroes",
    "delay_before_chk_rdy",
    "no_apst",
    "no_deepest_ps",
    "qdepth_one",
    "medium_prio_sq",
    "ignore_dev_subnqn",
    "disable_write_zeroes",
    "simple_suspend",
    "single_vector",
    "128_bytes_sqes",
    "shared_tags",
    "no_temp_thresh_change",
    "no_ns_desc_list",
    "dma_address_bits_48",
    "skip_cid_gen",
    "bogus_nid",
    "no_secondary_temp_thresh",
    "force_no_simple_suspend",
    "broken_msi",
    "dmapool_align_512",
    "admin_page_align",
    "no_fua",
    "apst_buf_512",
];

/// One entry of `nvme.quirks` (`struct quirk_entry`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Entry {
    vendor: u16,
    device: u16,
    on: u32,
    off: u32,
}

/// `nvme_parse_quirk_entry`, with `nvme_parse_quirk_names`.
fn parse_entry(text: &str) -> Option<Entry> {
    let mut fields = text.split(':');
    let mut id = || {
        let digits = fields.next()?;
        let digits = digits.strip_prefix("0x").unwrap_or(digits);
        u16::from_str_radix(digits, 16).ok()
    };
    let mut entry = Entry {
        vendor: id()?,
        device: id()?,
        on: 0,
        off: 0,
    };
    for name in fields.next()?.split(',').take_while(|n| !n.is_empty()) {
        let (name, set) = match name.strip_prefix('^') {
            Some(name) => (name, &mut entry.off),
            None => (name, &mut entry.on),
        };
        *set |= 1 << NAMES.iter().position(|n| *n == name)?;
    }
    Some(entry)
}

/// `quirks_param_set`: every entry, or none when one of them is wrong.
fn parse(text: &str) -> Option<Vec<Entry>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    text.split('-').map(parse_entry).collect()
}

/// `noacpi` and `quirks` of the command line.
#[derive(Clone, Debug, Default)]
pub(super) struct Parameters {
    no_acpi: bool,
    entries: Vec<Entry>,
}

impl Parameters {
    pub(super) fn read() -> Self {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        let args = narf_boot::args();
        let mut parameters = Self::default();
        for value in args.values("nvme.quirks") {
            match parse(value) {
                Some(entries) => parameters.entries = entries,
                None if !REPORTED.swap(true, Ordering::AcqRel) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "nvme: failed to parse quirk string {value}"
                    );
                }
                None => {}
            }
        }
        // `param_set_bool`; a parameter without a value is true.
        for value in args.values("nvme.noacpi") {
            match value.as_bytes() {
                [b'y' | b'Y' | b't' | b'T' | b'1', ..] | [b'o' | b'O', b'n' | b'N', ..] => {
                    parameters.no_acpi = true;
                }
                [b'n' | b'N' | b'f' | b'F' | b'0', ..] | [b'o' | b'O', b'f' | b'F', ..] => {
                    parameters.no_acpi = false;
                }
                _ => {}
            }
        }
        parameters.no_acpi |= args.has_flag("nvme.noacpi");
        parameters
    }
}

/// The quirks of `nvme_id_table` that act here.
fn by_id(vendor: u16, device: u16) -> Quirks {
    let mut quirks = Quirks::NONE;
    if matches!(
        (vendor, device),
        (0x8086, 0xf1a5) // Intel 600P/P3100
            | (0x126f, 0x1001 | 0x2262) // Silicon Motion
            | (0x15b7, 0x5009) // Sandisk SN550
            | (0x1cc1, 0x8201) // ADATA SX8200PNP
            | (0x2646, 0x2262 | 0x2263) // Kingston SKC2000, A2000
            | (0x1e49, 0x0021 | 0x0041) // ZHITAI TiPro5000, TiPro7000
            | (0x025e, 0xf1ac) // Solidigm P44 Pro
    ) {
        quirks = quirks.with(Quirks::NO_DEEPEST_PS);
    }
    if super::write_zeroes_is_broken(vendor, device) {
        quirks = quirks.with(Quirks::DISABLE_WRITE_ZEROES);
    }
    quirks
}

/// `check_vendor_combination_bug`: the quirk of the controller
/// `vendor`:`device` in the machine that `dmi` describes.
fn by_machine<'a>(vendor: u16, device: u16, dmi: impl Fn(DmiField) -> Option<&'a [u8]>) -> Quirks {
    let is = |field, wanted: &str| dmi(field) == Some(wanted.as_bytes());
    let board = |names: &[&str]| names.iter().any(|name| is(DmiField::BoardName, name));
    match (vendor, device) {
        // Samsung SM951, PM951 and 950 Pro leave the bus in two Dell laptops.
        (0x144d, 0xa802)
            if is(DmiField::SysVendor, "Dell Inc.")
                && (is(DmiField::ProductName, "XPS 15 9550")
                    || is(DmiField::ProductName, "Precision 5510")) =>
        {
            return Quirks::NO_DEEPEST_PS;
        }
        // Samsung 960 Evo.
        (0x144d, 0xa804)
            if is(DmiField::BoardVendor, "ASUSTeK COMPUTER INC.")
                && board(&["PRIME B350M-A", "PRIME Z370-A"]) =>
        {
            return Quirks::NO_APST;
        }
        (0x144d, 0xa801 | 0xa808 | 0xa809) | (0x1e0f, 0x0001)
            if is(DmiField::BoardVendor, "LENOVO") && board(&["LNVNB161216"]) =>
        {
            return Quirks::SIMPLE_SUSPEND;
        }
        // Kingston NV1 and A2000.
        (0x2646, 0x2263 | 0x500f)
            if board(&["NS5X_NS7XAU", "NS5x_7xAU", "NS5x_7xPU", "PH4PRX1_PH6PRX1"]) =>
        {
            return Quirks::FORCE_NO_SIMPLE_SUSPEND;
        }
        // Samsung 990 Evo: more than 2 W in the sleep.
        (0x144d, 0xa80d)
            if board(&[
                "DN50Z-140HC-YD",
                "GMxPXxx",
                "GXxMRXx",
                "NS5X_NS7XAU",
                "PH4PG31",
                "PH4PRX1_PH6PRX1",
                "PH6PG01_PH6PG71",
            ]) =>
        {
            return Quirks::FORCE_NO_SIMPLE_SUSPEND;
        }
        _ => {}
    }
    // The controller leaves the bus after hours of idling.
    if board(&["LXKT-ZXEG-N6"]) {
        return Quirks::NO_APST;
    }
    Quirks::NONE
}

/// The quirks a controller has when it is found (`nvme_pci_alloc_dev`).
/// `storage_d3` is `acpi_storage_d3`.
pub(super) fn of_function<'a>(
    vendor: u16,
    device: u16,
    dmi: impl Fn(DmiField) -> Option<&'a [u8]>,
    parameters: &Parameters,
    storage_d3: impl FnOnce() -> bool,
) -> Quirks {
    let mut quirks = by_id(vendor, device).with(by_machine(vendor, device, dmi));
    if !parameters.no_acpi && !quirks.has(Quirks::FORCE_NO_SIMPLE_SUSPEND) && storage_d3() {
        quirks = quirks.with(Quirks::SIMPLE_SUSPEND);
    }
    if let Some(entry) = parameters
        .entries
        .iter()
        .find(|e| (e.vendor, e.device) == (vendor, device))
    {
        quirks = Quirks((quirks.0 | entry.on) & !entry.off);
    }
    quirks
}

/// `core_quirks`: what the model and the firmware revision add.
pub(super) fn of_model(vendor: u16, model: &[u8], firmware: &[u8]) -> Quirks {
    // `string_matches`: padded with spaces.
    let is = |text: &[u8], wanted: &str| text.trim_ascii_end() == wanted.as_bytes();
    match vendor {
        0x1179 if is(model, "THNSF5256GPUK TOSHIBA") => Quirks::NO_APST,
        // LiteON CL1-3D*-Q11: this firmware has a race around the sleep.
        0x14a4 if is(firmware, "22301111") => Quirks::SIMPLE_SUSPEND,
        0x1e0f if is(model, "KCD6XVUL6T40") => Quirks::NO_APST,
        0x144d if is(model, "Samsung Portable SSD X5") => Quirks::NO_DEEPEST_PS,
        _ => Quirks::NONE,
    }
}

mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    type Strings = [(DmiField, &'static str)];

    fn quirks(
        id: (u16, u16),
        strings: &Strings,
        parameters: &Parameters,
        storage_d3: bool,
    ) -> Quirks {
        let dmi = |field| {
            strings
                .iter()
                .find(|(f, _)| *f == field)
                .map(|(_, s)| s.as_bytes())
        };
        of_function(id.0, id.1, dmi, parameters, || storage_d3)
    }

    fn smoke_nvme_quirks_by_machine_and_model() -> TestResult {
        let plain = Parameters::default();
        let c640 = [
            (DmiField::BoardVendor, "LENOVO"),
            (DmiField::BoardName, "LNVNB161216"),
        ];
        let of = |id, strings: &Strings, d3| quirks(id, strings, &plain, d3);
        kt_assert_eq!(of((0x144d, 0xa808), &c640, false), Quirks::SIMPLE_SUSPEND);
        kt_assert_eq!(of((0x144d, 0xa80a), &c640, false), Quirks::NONE);
        kt_assert_eq!(of((0x144d, 0xa80a), &c640, true), Quirks::SIMPLE_SUSPEND);
        // The machine is better off without the D3 that its firmware wants.
        let tuxedo = [(DmiField::BoardName, "GXxMRXx")];
        kt_assert_eq!(
            of((0x144d, 0xa80d), &tuxedo, true),
            Quirks::FORCE_NO_SIMPLE_SUSPEND
        );
        let dell = [
            (DmiField::SysVendor, "Dell Inc."),
            (DmiField::ProductName, "XPS 15 9550"),
        ];
        kt_assert_eq!(of((0x144d, 0xa802), &dell, false), Quirks::NO_DEEPEST_PS);
        kt_assert_eq!(of((0x2646, 0x2262), &[], false), Quirks::NO_DEEPEST_PS);
        kt_assert_eq!(
            of_model(0x14a4, b"CL1-3D256-Q11", b"22301111"),
            Quirks::SIMPLE_SUSPEND
        );
        kt_assert_eq!(of_model(0x14a4, b"CL1", b"22301112"), Quirks::NONE);
        kt_assert_eq!(
            of_model(0x1e0f, b"KCD6XVUL6T40       ", b"0101"),
            Quirks::NO_APST
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/nvme/quirks",
        smoke_nvme_quirks_by_machine_and_model
    );

    fn smoke_nvme_quirks_from_the_command_line() -> TestResult {
        let Some(entries) =
            parse("144d:a80a:simple_suspend,^no_apst-1c5c:1504:no_apst,no_deepest_ps")
        else {
            return TestResult::Fail("a valid quirk string was refused");
        };
        kt_assert_eq!(entries.len(), 2);
        let parameters = Parameters {
            no_acpi: true,
            entries,
        };
        let n60z = [(DmiField::BoardName, "LXKT-ZXEG-N6")];
        // The machine turns APST off, and the command line on again.
        kt_assert_eq!(
            quirks((0x144d, 0xa80a), &n60z, &parameters, false),
            Quirks::SIMPLE_SUSPEND
        );
        let hynix = quirks((0x1c5c, 0x1504), &[], &parameters, true);
        kt_assert!(hynix.has(Quirks::NO_APST) && hynix.has(Quirks::NO_DEEPEST_PS));
        kt_assert!(hynix.has(Quirks::DISABLE_WRITE_ZEROES));
        // noacpi: the firmware's wish for D3 does not count.
        kt_assert!(!hynix.has(Quirks::SIMPLE_SUSPEND));
        for wrong in [
            "144d",
            "144d:a80a",
            "144d:zzzz:no_apst",
            "144d:a80a:no_such",
            "-",
        ] {
            kt_assert!(parse(wrong).is_none());
        }
        kt_assert_eq!(parse("").map(|e| e.len()), Some(0));
        kt_assert_eq!(NAMES[9], "disable_write_zeroes");
        kt_assert_eq!(NAMES[20], "force_no_simple_suspend");
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/nvme/quirks",
        smoke_nvme_quirks_from_the_command_line
    );
}
