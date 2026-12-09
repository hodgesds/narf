// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Finding a device's ACPI child by `_ADR`, beside the ACPI firmware-node
//! backend ([`crate::fwnode_acpi`]).
//!
//! Linux ref: `drivers/acpi/glue.c` (`acpi_find_child_device`,
//! `acpi_find_child`, `check_one_child`, `find_child_checks`) and the
//! `pnp.type` flags `drivers/acpi/scan.c::acpi_set_pnp_ids` sets
//! (`bus_address` from a valid `_ADR`, `platform_id` from a valid `_HID`,
//! `backlight` from `acpi_is_video_device`).
//!
//! A child is any `Device` directly under the parent, in namespace order
//! (`acpi_dev_for_each_child`).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_drivers_extcon::fwnode::{fwnode_children, Fwnode};

use crate::fwnode_acpi::acpi_parent;

/// `FIND_CHILD_MIN_SCORE`, `_MID_`, `_MAX_`.
const FIND_CHILD_MIN_SCORE: i32 = 1;
const FIND_CHILD_MID_SCORE: i32 = 2;
const FIND_CHILD_MAX_SCORE: i32 = 3;
/// `-ENODEV`: the child is not a candidate at all.
const NOT_A_CANDIDATE: i32 = -19;

/// What [`acpi_find_child`] reads about one child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiChildFacts {
    /// `pnp.bus_address`, when `_ADR` evaluated (`pnp.type.bus_address`).
    pub adr: Option<u64>,
    /// `acpi_has_method(handle, "_STA")`.
    pub has_sta: bool,
    /// `acpi_device_is_present`: `_STA` present or functional.
    pub present: bool,
    /// `pnp.type.platform_id`: a valid `_HID`.
    pub platform_id: bool,
    /// `pnp.type.backlight`: `acpi_is_video_device` matched.
    pub backlight: bool,
    /// `acpi_dev_has_children`.
    pub has_children: bool,
}

/// `find_child_checks`.
fn find_child_checks(child: &AcpiChildFacts, check_children: bool) -> i32 {
    if check_children && !child.has_children {
        return NOT_A_CANDIDATE;
    }
    if !child.has_sta {
        // Backlight objects without _STA beat other objects with the
        // same _ADR.
        return if child.backlight {
            FIND_CHILD_MID_SCORE
        } else {
            FIND_CHILD_MIN_SCORE
        };
    }
    if !child.present {
        return NOT_A_CANDIDATE;
    }
    // A device with a valid _HID is less likely to be the bus device.
    if child.platform_id {
        return FIND_CHILD_MIN_SCORE;
    }
    FIND_CHILD_MAX_SCORE
}

/// `acpi_find_child` over the children's facts, in walk order: the first
/// child whose `_ADR` is `address`, replaced by a later one with a better
/// [`find_child_checks`] score when `check_sta` or `check_children` asks
/// for scoring. Returns the chosen index.
pub fn acpi_find_child(
    children: &[AcpiChildFacts],
    address: u64,
    check_children: bool,
    check_sta: bool,
) -> Option<usize> {
    let mut found: Option<usize> = None;
    let mut score = 0;
    for (i, child) in children.iter().enumerate() {
        if child.adr != Some(address) {
            continue;
        }
        let Some(prev) = found else {
            found = Some(i);
            if !(check_sta || check_children) {
                break;
            }
            continue;
        };
        if score == 0 {
            score = find_child_checks(&children[prev], check_children);
            if score == FIND_CHILD_MAX_SCORE {
                break;
            }
        }
        let s = find_child_checks(child, check_children);
        if s > score {
            found = Some(i);
            if s == FIND_CHILD_MAX_SCORE {
                break;
            }
            score = s;
        }
    }
    found
}

fn has_object(path: &str, name: &str) -> bool {
    narf_aml::find_node(&format!("{path}.{name}")).is_some()
}

/// `acpi_is_video_device`: any of the video-switching, ROM or POST
/// methods (the backlight walk only adds a capability bit).
fn is_video_device(path: &str) -> bool {
    has_object(path, "_DOD")
        || has_object(path, "_DOS")
        || has_object(path, "_ROM")
        || (has_object(path, "_VPO") && has_object(path, "_GPD") && has_object(path, "_SPD"))
}

/// The facts of the namespace `Device` at `path`.
fn facts(path: &str, devices: &[String]) -> AcpiChildFacts {
    let adr = if has_object(path, "_ADR") {
        match narf_aml::eval::evaluate_object(&format!("{path}._ADR"), &[]) {
            Ok(Value::Integer(v)) => Some(v),
            _ => None,
        }
    } else {
        None
    };
    let has_sta = has_object(path, "_STA");
    AcpiChildFacts {
        adr,
        has_sta,
        present: has_sta && narf_aml::device_status(path).is_ok_and(|sta| sta & 0x9 != 0),
        platform_id: narf_aml::device_hid(path).is_some(),
        backlight: is_video_device(path),
        has_children: devices
            .iter()
            .any(|d| acpi_parent(d).as_deref() == Some(path)),
    }
}

/// `acpi_find_child_device(parent, address, check_children)`: the child
/// `Device` of the namespace node `parent` whose `_ADR` is `address`
/// (with `_STA` scoring among duplicates), by absolute path.
pub fn acpi_find_child_device(parent: &str, address: u64, check_children: bool) -> Option<String> {
    let devices = narf_aml::list_all_device_paths();
    let children: Vec<&String> = devices
        .iter()
        .filter(|d| acpi_parent(d).as_deref() == Some(parent))
        .collect();
    let facts: Vec<AcpiChildFacts> = children.iter().map(|c| facts(c, &devices)).collect();
    acpi_find_child(&facts, address, check_children, true).map(|i| children[i].clone())
}

/// `device_get_next_child_node` walked over a device whose firmware node
/// is the namespace node `parent`: its child nodes, in order.
pub fn acpi_child_nodes(parent: &str) -> Vec<Fwnode> {
    fwnode_children(&Fwnode::Acpi(String::from(parent)))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn child(adr: Option<u64>, has_sta: bool, present: bool, platform_id: bool) -> AcpiChildFacts {
        AcpiChildFacts {
            adr,
            has_sta,
            present,
            platform_id,
            backlight: false,
            has_children: false,
        }
    }

    /// `check_one_child`: the first `_ADR` match unless a later duplicate
    /// scores better; an absent duplicate never wins; no `_STA` with a
    /// video device beats no `_STA` alone.
    fn smoke_acpi_find_child_scores_duplicates() -> TestResult {
        let only = [
            child(Some(2), false, false, false),
            child(Some(0x1f), false, false, false),
        ];
        if acpi_find_child(&only, 0x1f, false, true) != Some(1)
            || acpi_find_child(&only, 0x30, false, true).is_some()
        {
            return TestResult::Fail("a single _ADR match must be found, a missing one not");
        }
        // First has no _STA (MIN), second is present without _HID (MAX).
        let dup = [
            child(Some(0x1f), false, false, false),
            child(Some(0x1f), true, true, false),
        ];
        if acpi_find_child(&dup, 0x1f, false, true) != Some(1) {
            return TestResult::Fail("a present duplicate must beat one without _STA");
        }
        if acpi_find_child(&dup, 0x1f, false, false) != Some(0) {
            return TestResult::Fail("without check_sta the first match must stop the walk");
        }
        // An absent duplicate (-ENODEV) never replaces the first.
        let absent = [
            child(Some(0x1f), false, false, false),
            child(Some(0x1f), true, false, false),
        ];
        if acpi_find_child(&absent, 0x1f, false, true) != Some(0) {
            return TestResult::Fail("an absent duplicate must not win");
        }
        // A present duplicate with a _HID scores MIN, so it does not
        // replace a first match without _STA (also MIN).
        let hid = [
            child(Some(0x1f), false, false, false),
            child(Some(0x1f), true, true, true),
        ];
        if acpi_find_child(&hid, 0x1f, false, true) != Some(0) {
            return TestResult::Fail("an equal score must keep the first match");
        }
        let mut video = child(Some(0x1f), false, false, false);
        video.backlight = true;
        let vid = [child(Some(0x1f), false, false, false), video];
        if acpi_find_child(&vid, 0x1f, false, true) != Some(1) {
            return TestResult::Fail("a video device without _STA must beat a plain one");
        }
        // check_children: a childless first match is not a candidate.
        let mut parent = child(Some(0x1f), true, true, false);
        parent.has_children = true;
        let kids = [child(Some(0x1f), true, true, false), parent];
        if acpi_find_child(&kids, 0x1f, true, true) != Some(1) {
            return TestResult::Fail("check_children must prefer the child with children");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usbpd/acpi-glue",
        smoke_acpi_find_child_scores_duplicates
    );
}
