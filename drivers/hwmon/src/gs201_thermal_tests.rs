// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the GS201 TMU sensors: a tree mirroring the stock
//! GS201 Devicetree shape parsed in the M0 audit (BIG/MID logical
//! sensors sharing the `0x100a0000` window, `BIG_THERMAL` zone
//! with cold/control/hot trips and a cooling-map to the ACME
//! domain), readout screening over a fixture ACPM transport, and
//! the vendor-threshold throttling model.

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    claimed_subwindow, parse_cpu_mask, parse_node, screen_temp_mc, AcpmTmuTransport, DtError,
    Gs201Tmu, NoTransport, ThrottleState,
};
use crate::HwmonDevice;

const BIG_PHANDLE: u32 = 0x189;
const ACME_BIG_PHANDLE: u32 = 0x18b;
const CONTROL_TRIP_PHANDLE: u32 = 0x18a;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Stock-shaped tree: root `#address-cells = <2>`, `#size-cells =
/// <1>`; BIG (id 0, pause 115/110 C, hardlimit 105/103 C) and MID
/// (id 1) at the same window; `BIG_THERMAL` zone with the stock
/// trip ladder subset and the control-trip cooling-map.
fn gs201_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let reg = be(&[0, 0x100a_0000, 0x800]);
    let irq = be(&[0, 0x321, 4]);
    let big_ph = be(&[BIG_PHANDLE]);
    let mid_ph = be(&[0x18c]);
    let pause = be(&[115]);
    let resume = be(&[110]);
    let hard = be(&[105]);
    let hard_clr = be(&[103]);
    let polling = be(&[50]);
    let sustainable = be(&[2000]);
    let k_po = be(&[60]);
    let k_pu = be(&[60]);
    let k_i = be(&[50]);
    let sensors = be(&[BIG_PHANDLE]);
    let cold = be(&[(-20_000i32) as u32]);
    let control = be(&[95_000]);
    let hot = be(&[120_000]);
    let hyst = be(&[5_000]);
    let control_ph = be(&[CONTROL_TRIP_PHANDLE]);
    let cooling = be(&[ACME_BIG_PHANDLE, 0, 0]);
    let trip_children = [
        TreeNode {
            name: "big-cold",
            props: &[
                ("temperature", &cold[..]),
                ("hysteresis", &hyst[..]),
                ("type", b"active\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "big-control-temp",
            props: &[
                ("temperature", &control[..]),
                ("hysteresis", &hyst[..]),
                ("type", b"passive\0"),
                ("phandle", &control_ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "big-hot",
            props: &[
                ("temperature", &hot[..]),
                ("hysteresis", &hyst[..]),
                ("type", b"hot\0"),
            ],
            children: &[],
        },
    ];
    let map_children = [TreeNode {
        name: "map0",
        props: &[("trip", &control_ph[..]), ("cooling-device", &cooling[..])],
        children: &[],
    }];
    let zone_children = [
        TreeNode {
            name: "trips",
            props: &[],
            children: &trip_children,
        },
        TreeNode {
            name: "cooling-maps",
            props: &[],
            children: &map_children,
        },
    ];
    let zones_children = [TreeNode {
        name: "BIG",
        props: &[
            ("zone_name", b"BIG_THERMAL\0"),
            ("thermal-sensors", &sensors[..]),
        ],
        children: &zone_children,
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "BIG@100A0000",
                props: &[
                    ("compatible", b"samsung,gs201-tmu-v2\0"),
                    ("reg", &reg[..]),
                    ("interrupts", &irq[..]),
                    ("tmu_name", b"BIG\0"),
                    ("id", &zero[..]),
                    ("pause_threshold", &pause[..]),
                    ("resume_threshold", &resume[..]),
                    ("pause_cpus", b"6-7\0"),
                    ("hardlimit_threshold", &hard[..]),
                    ("hardlimit_clr_threshold", &hard_clr[..]),
                    ("#thermal-sensor-cells", &zero[..]),
                    ("polling_delay_on", &polling[..]),
                    ("sustainable_power", &sustainable[..]),
                    ("k_po", &k_po[..]),
                    ("k_pu", &k_pu[..]),
                    ("k_i", &k_i[..]),
                    ("phandle", &big_ph[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "MID@100A0000",
                props: &[
                    ("compatible", b"samsung,gs201-tmu-v2\0"),
                    ("reg", &reg[..]),
                    ("interrupts", &irq[..]),
                    ("tmu_name", b"MID\0"),
                    ("id", &one[..]),
                    ("#thermal-sensor-cells", &zero[..]),
                    ("phandle", &mid_ph[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "thermal-zones",
                props: &[],
                children: &zones_children,
            },
        ],
    )
}

fn smoke_gs201_thermal_parse_stock_shape() -> TestResult {
    let blob = gs201_tree();
    let dt = match parse_node(&blob, "/BIG@100A0000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("gs201-tmu-v2 BIG node did not parse"),
    };
    if dt.reg != 0x100a_0000
        || dt.reg_size != 0x800
        || dt.interrupt != Some((0, 0x321, 4))
        || dt.name != "BIG"
        || dt.id != 0
        || dt.phandle != Some(BIG_PHANDLE)
        || dt.pause_mc != Some(115_000)
        || dt.resume_mc != Some(110_000)
        || dt.pause_cpu_mask != 0b1100_0000
        || dt.hardlimit_mc != Some(105_000)
        || dt.hardlimit_clr_mc != Some(103_000)
        || dt.polling_delay_on_ms != Some(50)
        || dt.sustainable_power_mw != Some(2000)
        || dt.pi_gains != Some((60, 60, 50))
    {
        return TestResult::Fail("gs201-tmu-v2 BIG parse mismatch");
    }
    // MID shares the window; it is a distinct logical sensor.
    let mid = match parse_node(&blob, "/MID@100A0000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("gs201-tmu-v2 MID node did not parse"),
    };
    if mid.id != 1 || mid.reg != dt.reg || mid.pause_mc.is_some() {
        return TestResult::Fail("gs201-tmu-v2 MID parse mismatch");
    }
    // The zone binds by phandle, trips map warn=control/hot, and
    // the cooling-map names the ACME domain phandle.
    let zone = match crate::thermal_of::thermal_of_zone_find(&blob, BIG_PHANDLE, 0) {
        Ok(z) => z,
        Err(_) => return TestResult::Fail("BIG_THERMAL zone not found for BIG sensor"),
    };
    if zone.name != "BIG"
        || zone.thresholds() != (95_000, 120_000)
        || zone.cooling_maps.len() != 1
        || zone.cooling_maps[0].trip_phandle != CONTROL_TRIP_PHANDLE
        || zone.cooling_maps[0].cooling_phandle != ACME_BIG_PHANDLE
        || zone.cooling_maps[0].min_state != 0
        || zone.cooling_maps[0].max_state != 0
    {
        return TestResult::Fail("BIG_THERMAL zone/cooling-map mismatch");
    }
    if parse_node(&blob, "/thermal-zones/BIG") != Err(DtError::NotOurs) {
        return TestResult::Fail("thermal zone claimed as a sensor");
    }
    if parse_cpu_mask("0-3,6") != 0b0100_1111 || parse_cpu_mask("bogus") != 0 {
        return TestResult::Fail("cpulist parse mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/gs201-thermal",
    smoke_gs201_thermal_parse_stock_shape
);

/// Fixture ACPM transport: one canned reading per sensor id.
#[derive(Debug)]
struct FixtureTransport(Option<i32>);

impl AcpmTmuTransport for FixtureTransport {
    fn read_temp_deg(&self, _sensor_id: u32) -> Option<i32> {
        self.0
    }
}

fn smoke_gs201_thermal_readout_screening() -> TestResult {
    let blob = gs201_tree();
    let dt = match parse_node(&blob, "/BIG@100A0000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("BIG node did not parse"),
    };
    // No transport: readout unresolved, never fabricated.
    let dev = Gs201Tmu::new(NoTransport, dt.clone());
    if dev.read_temp("temp1").is_some() || !dev.register_tz() {
        return TestResult::Fail("unresolved readout produced a temperature");
    }
    // ACPM whole degrees -> mC, screened against the trip span.
    let dev = Gs201Tmu::new(FixtureTransport(Some(62)), dt.clone())
        .with_trip_span(Some(-20_000), Some(120_000));
    if dev.read_temp("temp1") != Some(62_000) || dev.read_temp("temp2").is_some() {
        return TestResult::Fail("ACPM readout conversion mismatch");
    }
    // Implausible firmware values are refused, not clamped into
    // a plausible-looking temperature.
    for bad in [Some(200), Some(-80), None] {
        let dev = Gs201Tmu::new(FixtureTransport(bad), dt.clone())
            .with_trip_span(Some(-20_000), Some(120_000));
        if dev.temp_mc().is_some() {
            return TestResult::Fail("implausible ACPM reading accepted");
        }
    }
    if screen_temp_mc(140_000, Some(-20_000), Some(120_000)) != Some(140_000)
        || screen_temp_mc(140_001, Some(-20_000), Some(120_000)).is_some()
    {
        return TestResult::Fail("screening margin mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/gs201-thermal",
    smoke_gs201_thermal_readout_screening
);

fn smoke_gs201_thermal_throttle_model() -> TestResult {
    let blob = gs201_tree();
    let dt = match parse_node(&blob, "/BIG@100A0000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("BIG node did not parse"),
    };
    use ThrottleState::*;
    let cases = [
        (60_000, Normal, Normal),
        (104_999, Normal, Normal),
        (105_000, Normal, HardLimit),
        // Hardlimit hysteresis: holds until below the clear trip.
        (104_000, HardLimit, HardLimit),
        (102_999, HardLimit, Normal),
        (115_000, Normal, PauseCpus),
        // Pause hysteresis: holds until below resume, then the
        // still-crossed hardlimit takes over.
        (112_000, PauseCpus, PauseCpus),
        (109_999, PauseCpus, HardLimit),
        (90_000, PauseCpus, Normal),
    ];
    for (temp, prev, want) in cases {
        if dt.evaluate(temp, prev) != want {
            return TestResult::Fail("throttling model mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/gs201-thermal",
    smoke_gs201_thermal_throttle_model
);

/// Sibling sensors over one TMU-top window reuse the first sensor's
/// claim whole or in part; a range escaping the claimed window, or
/// naming another window, is not covered by it and must claim (and
/// be refused busy on any overlap) rather than share unreserved
/// bytes.
fn smoke_gs201_thermal_claimed_window_reuse() -> TestResult {
    let windows = [narf_bus::MmioRegion::over_memory(0x100a_0000, 0x800)];
    let exact = claimed_subwindow(&windows, 0x100a_0000, 0x800);
    let part = claimed_subwindow(&windows, 0x100a_0400, 0x400);
    let exact_ok = matches!(exact, Some(w) if w.phys.raw() == 0x100a_0000 && w.len == 0x800);
    let part_ok = matches!(part, Some(w) if w.phys.raw() == 0x100a_0400 && w.len == 0x400);
    if !exact_ok || !part_ok {
        return TestResult::Fail("a sibling sensor did not reuse the claimed window");
    }
    for (reg, size) in [
        (0x100a_0000, 0x1000), // escapes past the end
        (0x1009_f800, 0x800),  // ends where the window begins
        (0x100b_0000, 0x800),  // the other TMU-top window
        (0x100a_0000, 0),      // empty
    ] {
        if claimed_subwindow(&windows, reg, size).is_some() {
            return TestResult::Fail("an uncovered range reused the claimed window");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/gs201-thermal",
    smoke_gs201_thermal_claimed_window_reuse
);

/// Fixture encoding/transport: words are test inputs
/// proving routing, not a TMU encoding claim.
#[derive(Debug)]
struct FixtureEncoding;

impl super::TmuEncoding for FixtureEncoding {
    fn encode_read_temp(
        &self,
        sensor_id: u32,
    ) -> Option<narf_drivers_platform::gs201_acpm::AcpmMessage> {
        Some(narf_drivers_platform::gs201_acpm::AcpmMessage {
            words: alloc::vec![sensor_id],
            response_words: 1,
        })
    }
    fn decode_read_temp(
        &self,
        _sensor_id: u32,
        response: &narf_drivers_platform::gs201_acpm::AcpmResponse,
    ) -> Option<i32> {
        response.words.first().map(|word| *word as i32)
    }
}

#[derive(Debug)]
struct FixtureSeamTransport;

impl narf_drivers_platform::gs201_acpm::AcpmTransport for FixtureSeamTransport {
    fn transact(
        &self,
        _channel: u32,
        message: &narf_drivers_platform::gs201_acpm::AcpmMessage,
    ) -> Result<
        narf_drivers_platform::gs201_acpm::AcpmResponse,
        narf_drivers_platform::gs201_acpm::AcpmError,
    > {
        Ok(narf_drivers_platform::gs201_acpm::AcpmResponse {
            words: alloc::vec![40 + message.words[0]],
        })
    }
}

fn smoke_gs201_thermal_seam_adapter() -> TestResult {
    use narf_drivers_platform::gs201_acpm::{AcpmCensus, AcpmSeam, ChannelUse};
    let census = AcpmCensus {
        channels: alloc::vec![ChannelUse {
            path: alloc::string::String::from("/acpm_tmu"),
            compatible: None,
            channel: 9,
        }],
        ..AcpmCensus::default()
    };
    // Mock encoding + proven seam + stated channel.
    let transport = super::SeamTmuTransport::new(
        AcpmSeam::new(census.clone(), Some(FixtureSeamTransport), true),
        FixtureEncoding,
        9,
    );
    if transport.read_temp_deg(2) != Some(42) {
        return TestResult::Fail("seam adapter readout routing");
    }
    // Production shape: unproven encoding, no transport,
    // encoding-unproven seam — unresolved, never invented.
    let production = super::SeamTmuTransport::new(
        AcpmSeam::<narf_drivers_platform::gs201_acpm::NoTransport>::new(
            census.clone(),
            None,
            false,
        ),
        super::UnprovenEncoding,
        9,
    );
    if production.read_temp_deg(0).is_some() {
        return TestResult::Fail("production adapter fabricates readout");
    }
    // Unknown channel: refusal is None, not a guess.
    let wrong = super::SeamTmuTransport::new(
        AcpmSeam::new(census, Some(FixtureSeamTransport), true),
        FixtureEncoding,
        7,
    );
    if wrong.read_temp_deg(0).is_some() {
        return TestResult::Fail("unknown channel readout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/hwmon/gs201-thermal",
    smoke_gs201_thermal_seam_adapter
);
