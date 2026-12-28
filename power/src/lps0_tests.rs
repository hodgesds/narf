// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A `_DSM` that answers function 0 with a fixed mask per UUID (or fails)
/// and records every other call.
struct Fake {
    masks: Vec<([u8; 16], Option<Vec<u8>>)>,
    calls: Vec<(&'static str, u64, u32)>,
}
impl Fake {
    fn new(masks: &[([u8; 16], Option<&[u8]>)]) -> Self {
        Self {
            masks: masks
                .iter()
                .map(|(u, m)| (*u, m.map(<[u8]>::to_vec)))
                .collect(),
            calls: Vec::new(),
        }
    }
}
fn name(uuid: [u8; 16]) -> &'static str {
    match uuid {
        UUID_AMD => "amd",
        UUID_MICROSOFT => "ms",
        UUID_INTEL => "intel",
        _ => "?",
    }
}
impl Dsm for Fake {
    fn path(&self) -> &str {
        "\\_SB.PEP"
    }
    fn call(&mut self, uuid: [u8; 16], revision: u64, function: u32) -> Option<Value> {
        if function == 0 {
            let (_, mask) = self.masks.iter().find(|(u, _)| *u == uuid)?;
            return mask
                .as_deref()
                .map(|m| Value::Buffer(narf_aml::shared_bytes(m)));
        }
        self.calls.push((name(uuid), revision, function));
        Some(Value::Buffer(narf_aml::shared_vec_of([0])))
    }
}

/// `guid_parse` byte order for the three LPS0 UUIDs.
fn lps0_uuids_follow_guid_parse() -> TestResult {
    if UUID_AMD
        != [
            0x52, 0x24, 0xf3, 0xe3, 0xbc, 0xfe, 0xce, 0x43, 0x90, 0x39, 0x93, 0x21, 0x22, 0xd3,
            0x77, 0x21,
        ]
        || UUID_MICROSOFT[..4] != [0x56, 0x0d, 0xe0, 0x11]
        || UUID_INTEL[4..8] != [0xd2, 0x6c, 0xe2, 0x11]
    {
        return TestResult::Fail("LPS0 UUID byte order");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_uuids_follow_guid_parse);

/// An AMD laptop with both UUIDs (the common Rembrandt-to-Phoenix shape):
/// prepare runs screen off (AMD, then Microsoft), AMD entry, then the
/// Microsoft Modern Standby entry pair; restore runs AMD exit, the Microsoft
/// exit sequence, then screen on (Microsoft, then AMD). All at revision 0.
fn lps0_amd_sequence_follows_acpi_s2idle() -> TestResult {
    let all: &[u8] = &[0xff, 0x03];
    let mut dsm = Fake::new(&[(UUID_AMD, Some(&[0x3f])), (UUID_MICROSOFT, Some(all))]);
    let Some(lps0) = Lps0::attach(&mut dsm, true, Some("AMDI0007")) else {
        return TestResult::Fail("attach");
    };
    if (lps0.vendor, lps0.microsoft) != (Some(0x3f), Some(0x3ff)) {
        return TestResult::Fail("masks");
    }
    lps0.prepare_late(&mut dsm);
    let prepare = [
        ("amd", 0, 4),
        ("ms", 0, 3),
        ("amd", 0, 2),
        ("ms", 0, 7),
        ("ms", 0, 5),
    ];
    if dsm.calls != prepare {
        return TestResult::Fail("prepare_late order");
    }
    dsm.calls.clear();
    lps0.restore_early(&mut dsm);
    let restore = [
        ("amd", 0, 3),
        ("ms", 0, 6),
        ("ms", 0, 9),
        ("ms", 0, 8),
        ("ms", 0, 4),
        ("amd", 0, 5),
    ];
    if dsm.calls != restore {
        return TestResult::Fail("restore_early order");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_amd_sequence_follows_acpi_s2idle);

/// The masks gate each call. The Picasso HIDs shift an AMD mask above 0x3
/// left by one and set bit 0, and a failed or malformed function 0 leaves
/// that UUID unused. With both failed, nothing attaches. Intel uses its
/// own UUID at revision 1, its entry after the Microsoft pair.
fn lps0_masks_quirks_and_intel() -> TestResult {
    let mut dsm = Fake::new(&[(UUID_AMD, Some(&[0x1f])), (UUID_MICROSOFT, None)]);
    let picasso = Lps0::attach(&mut dsm, true, Some("AMDI0005")).map(|l| l.vendor);
    let mut dsm = Fake::new(&[(UUID_AMD, Some(&[0x03])), (UUID_MICROSOFT, None)]);
    let small = Lps0::attach(&mut dsm, true, Some("AMD0004")).map(|l| l.vendor);
    if picasso != Some(Some(0x3f)) || small != Some(Some(0x03)) {
        return TestResult::Fail("Picasso off-by-one");
    }
    // Only screen off and LPS0 entry listed (bits 2 and 4 of AMD's).
    let mut dsm = Fake::new(&[(UUID_AMD, Some(&[0x14])), (UUID_MICROSOFT, Some(&[]))]);
    let lps0 = Lps0::attach(&mut dsm, true, None).unwrap();
    lps0.prepare_late(&mut dsm);
    lps0.restore_early(&mut dsm);
    if lps0.microsoft.is_some() || dsm.calls != [("amd", 0, 4), ("amd", 0, 2)] {
        return TestResult::Fail("a call outside its mask, or an empty mask buffer accepted");
    }
    let mut dsm = Fake::new(&[(UUID_AMD, None), (UUID_MICROSOFT, Some(&[1, 2, 3, 4, 5]))]);
    if Lps0::attach(&mut dsm, true, None).is_some() {
        return TestResult::Fail("attached with no valid mask");
    }
    let mut dsm = Fake::new(&[(UUID_INTEL, Some(&[0x7e])), (UUID_MICROSOFT, Some(&[0x80]))]);
    let intel = Lps0::attach(&mut dsm, false, None).unwrap();
    intel.prepare_late(&mut dsm);
    if dsm.calls != [("intel", 1, 3), ("ms", 1, 7), ("intel", 1, 5)] {
        return TestResult::Fail("Intel prepare_late");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_masks_quirks_and_intel);

fn package<const N: usize>(values: [Value; N]) -> Value {
    Value::Package(narf_aml::shared_vec_of(values))
}
fn text(value: &str) -> Value {
    Value::String(value.into())
}
const fn int(value: u64) -> Value {
    Value::Integer(value)
}
fn constraint(path: &str, min_dstate: u8) -> Constraint {
    Constraint {
        path: String::from(path),
        min_dstate,
    }
}

/// `lpi_device_get_constraints_amd` and `lpi_device_get_constraints`: the entries
/// that are enabled and complete, in the firmware's two shapes.
fn lps0_constraints_follow_the_firmware_lists() -> TestResult {
    let amd = [
        int(0),
        int(3),
        package([
            package([int(1), text("\\_SB_.PCI0.GP17.XHC0"), int(0), int(3)]),
            package([int(0), text("\\_SB_.PCI0.GP17.XHC1"), int(0), int(3)]),
            package([int(1), text("\\_SB_.PCI0.GP17.ACP_"), int(0), int(4)]),
            package([int(1), text("\\_SB_.PCI0.LPC0"), int(0), int(0)]),
            package([int(1)]),
        ]),
        // "Duplicate constraints list".
        package([package([int(1), text("\\_SB_.PCI0.GPP0"), int(0), int(3)])]),
    ];
    if constraints_amd(&amd)
        != [
            constraint("\\_SB.PCI0.GP17.XHC0", 3),
            constraint("\\_SB.PCI0.GP17.ACP", 4),
        ]
    {
        return TestResult::Fail("AMD's list");
    }
    let intel = [
        package([
            text("\\_SB_.PCI0.XHC_"),
            int(1),
            package([int(0), package([int(0xff), int(3)])]),
        ]),
        package([
            text("\\_SB_.PCI0.SATA"),
            int(0),
            package([int(0), package([int(0xff), int(3)])]),
        ]),
        // "Incomplete constraint defined".
        package([text("\\_SB_.PCI0.HECI"), int(1), package([int(0)])]),
    ];
    if constraints_intel(&intel) != [constraint("\\_SB.PCI0.XHC", 3)] {
        return TestResult::Fail("Intel's list");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_constraints_follow_the_firmware_lists);

/// `lpi_check_constraints`: a device that is not down far enough is named with
/// both states, and one that is down says nothing.
fn lps0_names_the_device_that_is_up() -> TestResult {
    if constraint_message(3, true, 0).as_deref()
        != Some("LPI: Constraint not met; min power state:D3hot current power state:D0")
    {
        return TestResult::Fail("a device in D0 was not named");
    }
    // A device in an unknown state is not known to be up.
    if [3, 4, 0xff]
        .into_iter()
        .any(|state| constraint_message(3, true, state).is_some())
    {
        return TestResult::Fail("a device that is down was named");
    }
    if constraint_message(3, false, 0).as_deref() != Some("LPI: Device not power manageable") {
        return TestResult::Fail("a device without power management");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_names_the_device_that_is_up);

/// A sleep begins with the display engine on, until the graphics driver turns it
/// off.
fn lps0_display_is_on_when_a_sleep_begins() -> TestResult {
    set_display_off(true);
    begin();
    let on = !display_off();
    set_display_off(true);
    let off = display_off();
    set_display_off(false);
    if !on || !off {
        return TestResult::Fail("the state of the last sleep was kept");
    }
    TestResult::Pass
}
kernel_test_in!("power/lps0", lps0_display_is_on_when_a_sleep_begins);
