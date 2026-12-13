// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the Broadcom thermal sensors: Pi 4 shaped tree
//! (AVS monitor + zone coefficients from Linux `bcm2711.dtsi`),
//! a BCM283x TSENS tree, conversion validity, and the TSENS
//! firmware-unconfigured init sequence over a register model.

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{parse_node, temp_from_status, BcmThermal, DtError, Kind, Mmio32};
use crate::HwmonDevice;

const THERMAL_PHANDLE: u32 = 0x2a;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` with the three `bcm2711.dtsi` ranges
/// windows, `avs-monitor@7d5d2000` (reg 0xf00) holding the
/// reg-less `brcm,bcm2711-thermal` child, and a cpu-thermal zone
/// carrying `coefficients = <(-487) 410040>` and a critical trip.
fn pi4_tree(coefficients: bool) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000, //
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000, //
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let avs_reg = be(&[0x7d5d_2000, 0xf00]);
    let phandle = be(&[THERMAL_PHANDLE]);
    let sensors = be(&[THERMAL_PHANDLE]);
    let coeffs = be(&[(-487i32) as u32, 410_040]);
    let polling = be(&[1000]);
    let zero = be(&[0]);
    let trip_temp = be(&[110_000]);
    let thermal_children = [TreeNode {
        name: "thermal",
        props: &[
            ("compatible", b"brcm,bcm2711-thermal\0"),
            ("phandle", &phandle[..]),
            ("#thermal-sensor-cells", &zero[..]),
        ],
        children: &[],
    }];
    let soc_children = [TreeNode {
        name: "avs-monitor@7d5d2000",
        props: &[("reg", &avs_reg[..])],
        children: &thermal_children,
    }];
    let trip_children = [TreeNode {
        name: "cpu-crit",
        props: &[("temperature", &trip_temp[..]), ("type", b"critical\0")],
        children: &[],
    }];
    let zone_children = [TreeNode {
        name: "trips",
        props: &[],
        children: &trip_children,
    }];
    let mut zone_props: Vec<(&str, &[u8])> = alloc::vec![
        ("polling-delay", &polling[..]),
        ("thermal-sensors", &sensors[..]),
    ];
    if coefficients {
        zone_props.push(("coefficients", &coeffs[..]));
    }
    let zones_children = [TreeNode {
        name: "cpu-thermal",
        props: &zone_props,
        children: &zone_children,
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "soc",
                props: &[
                    ("#address-cells", &one[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", &soc_ranges[..]),
                ],
                children: &soc_children,
            },
            TreeNode {
                name: "thermal-zones",
                props: &[],
                children: &zones_children,
            },
        ],
    )
}

fn smoke_bcm_thermal_parse_pi4_avs() -> TestResult {
    let blob = pi4_tree(true);
    let dt = match parse_node(&blob, "/soc/avs-monitor@7d5d2000/thermal") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("bcm2711-thermal node did not parse"),
    };
    if dt.kind != Kind::AvsRo
        || dt.reg != 0xfd5d_2000
        || dt.reg_size != 0xf00
        || dt.phandle != Some(THERMAL_PHANDLE)
        || dt.coefficients != Some((-487, 410_040))
        || dt.trip_temp != Some(110_000)
    {
        return TestResult::Fail("bcm2711-thermal parse mismatch");
    }
    // Without zone coefficients the conversion is unresolved,
    // never defaulted.
    let blob = pi4_tree(false);
    let dt = match parse_node(&blob, "/soc/avs-monitor@7d5d2000/thermal") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("coefficient-less node did not parse"),
    };
    if dt.coefficients.is_some() {
        return TestResult::Fail("coefficients invented for a zone without them");
    }
    if parse_node(&blob, "/soc/avs-monitor@7d5d2000") != Err(DtError::NotOurs) {
        return TestResult::Fail("avs-monitor parent claimed as the sensor");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bcm-thermal", smoke_bcm_thermal_parse_pi4_avs);

/// BCM283x shape: `thermal@7e212000`, reg 0x8, under the same
/// `/soc` ranges (CPU 0xfe212000).
fn tsens_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let reg = be(&[0x7e21_2000, 0x8]);
    let phandle = be(&[THERMAL_PHANDLE]);
    let zero = be(&[0]);
    let soc_children = [TreeNode {
        name: "thermal@7e212000",
        props: &[
            ("compatible", b"brcm,bcm2837-thermal\0"),
            ("reg", &reg[..]),
            ("phandle", &phandle[..]),
            ("#thermal-sensor-cells", &zero[..]),
            ("status", b"okay\0"),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_bcm_thermal_parse_tsens() -> TestResult {
    let blob = tsens_tree();
    let dt = match parse_node(&blob, "/soc/thermal@7e212000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("bcm2837-thermal node did not parse"),
    };
    if dt.kind != Kind::Tsens || dt.reg != 0xfe21_2000 || dt.reg_size != 0x8 {
        return TestResult::Fail("bcm2837-thermal parse mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bcm-thermal", smoke_bcm_thermal_parse_tsens);

fn smoke_bcm_thermal_conversion() -> TestResult {
    // AVS RO: code 700, slope -487, offset 410040 ->
    // 410040 - 340900 = 69140 mC. Either valid bit suffices;
    // neither means no reading. Negative clamps to 0.
    let coeffs = Some((-487, 410_040));
    if temp_from_status(Kind::AvsRo, (1 << 10) | 700, coeffs) != Some(69_140)
        || temp_from_status(Kind::AvsRo, (1 << 16) | 700, coeffs) != Some(69_140)
        || temp_from_status(Kind::AvsRo, 700, coeffs).is_some()
        || temp_from_status(Kind::AvsRo, (1 << 10) | 0x3ff, coeffs) != Some(0)
    {
        return TestResult::Fail("AVS RO conversion mismatch");
    }
    // TSENS: VALID bit 10 only; no clamp.
    if temp_from_status(Kind::Tsens, (1 << 10) | 700, coeffs) != Some(69_140)
        || temp_from_status(Kind::Tsens, (1 << 11) | 700, coeffs).is_some()
        || temp_from_status(Kind::Tsens, (1 << 10) | 0x3ff, coeffs) != Some(-88_161)
    {
        return TestResult::Fail("TSENS conversion mismatch");
    }
    // Unresolved conversion: valid code, no coefficients, no temp.
    if temp_from_status(Kind::AvsRo, (1 << 10) | 700, None).is_some()
        || temp_from_status(Kind::Tsens, (1 << 10) | 700, None).is_some()
    {
        return TestResult::Fail("temperature reported without coefficients");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bcm-thermal", smoke_bcm_thermal_conversion);

#[derive(Debug)]
struct Model {
    regs: IrqSafeSpinLock<[u32; 4]>,
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
}

impl Model {
    fn new(ctl: u32, stat: u32) -> Self {
        Self {
            regs: IrqSafeSpinLock::new([ctl, stat, 0, 0]),
            writes: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl Mmio32 for Model {
    fn read32(&self, offset: u64) -> u32 {
        self.regs.lock()[(offset / 4) as usize]
    }
    fn write32(&self, offset: u64, value: u32) {
        self.writes.lock().push((offset, value));
        self.regs.lock()[(offset / 4) as usize] = value;
    }
}

fn smoke_bcm_thermal_tsens_init() -> TestResult {
    let blob = tsens_tree();
    let mut dt = match parse_node(&blob, "/soc/thermal@7e212000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("tsens node did not parse"),
    };
    dt.coefficients = Some((-538, 407_000));
    dt.trip_temp = Some(80_000);
    // Firmware left RSTB clear: Linux programs CTL in two writes.
    // THOLD code = (80000 - 407000) / -538 = 607 (truncated).
    let dev = BcmThermal::new(Model::new(0, (1 << 10) | 700), dt);
    dev.init_tsens();
    let want_ctl = (1 << 2) | (1 << 26) | (0xfe << 18) | (607 << 8);
    if dev.io.writes.lock().clone() != alloc::vec![(0, want_ctl), (0, want_ctl | (1 << 1))] {
        return TestResult::Fail("TSENS init sequence mismatch");
    }
    if dev.read_temp("temp1") != Some(407_000 - 538 * 700)
        || dev.read_temp("temp2").is_some()
        || !dev.register_tz()
        || dev.of_node_phandle() != Some(THERMAL_PHANDLE)
    {
        return TestResult::Fail("TSENS hwmon surface mismatch");
    }
    // Firmware-configured block (RSTB set): untouched.
    let dev = BcmThermal::new(Model::new(1 << 1, 0), dt);
    dev.init_tsens();
    if !dev.io.writes.lock().is_empty() {
        return TestResult::Fail("firmware-configured TSENS was reprogrammed");
    }
    // No trip temperature: no guessed THOLD, block untouched.
    dt.trip_temp = None;
    let dev = BcmThermal::new(Model::new(0, 0), dt);
    dev.init_tsens();
    if !dev.io.writes.lock().is_empty() {
        return TestResult::Fail("TSENS programmed without a trip temperature");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/hwmon/bcm-thermal", smoke_bcm_thermal_tsens_init);
