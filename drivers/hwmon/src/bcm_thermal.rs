// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/thermal/broadcom/bcm2835_thermal.c (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/thermal/broadcom/bcm2835_thermal.c
//   Original authors: Martin Sperl
// - drivers/thermal/broadcom/bcm2711_thermal.c (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/thermal/broadcom/bcm2711_thermal.c
//   Original authors: Stefan Wahren
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi, bcm283x.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom SoC temperature sensors: BCM2835/2836/2837 TSENS and
//! the BCM2711 (Pi 4) AVS RO monitor, as hwmon devices feeding the
//! Devicetree thermal zones ([`crate::thermal_of`]).
//!
//! Issue #3573 named `brcm,bcm2835-thermal` at `thermal@7e212000`
//! as the Pi 4 node. That is the pre-Pi-4 shape. On the BCM2711 the
//! sensor is a child with no `reg` of its own:
//!
//! ```text
//! avs_monitor: avs-monitor@7d5d2000 {
//!     reg = <0x7d5d2000 0xf00>;
//!     thermal: thermal {
//!         compatible = "brcm,bcm2711-thermal";
//!         #thermal-sensor-cells = <0>;
//!     };
//! };
//! ```
//!
//! (Linux `bcm2711.dtsi`; bus `0x7d5d2000` translates through the
//! `/soc` ranges window `0x7c000000 -> 0xfc000000` to CPU
//! `0xfd5d2000`.) This driver claims both shapes so the same code
//! serves Pi 1-3 (TSENS) and Pi 4 (AVS RO).
//!
//! ## Conversion: coefficients come from the tree, never from here
//!
//! Neither Linux driver hardcodes a slope/offset. Both read the
//! thermal zone's `coefficients = <slope offset>` property
//! (`thermal_zone_get_slope` / `thermal_zone_get_offset`) and
//! compute `temp_mC = slope * code + offset`. The Pi 4 zone carries
//! `coefficients = <(-487) 410040>`; the BCM283x zone carries its
//! own pair. [`crate::thermal_of`] does not parse `coefficients`,
//! so this driver parses the zone that references its phandle at
//! probe time. A node whose zone carries no coefficients still
//! registers (the zone machinery sees the sensor), but
//! `read_temp` returns `None`: an unconverted code is not a
//! temperature, and inventing constants here is exactly the
//! failure this avoids. That state is reported in the probe log
//! line, not silently papered over.
//!
//! ## Register maps (pinned to the Linux drivers above)
//!
//! TSENS (`reg` size 0x8): `TSENSCTL` +0x00, `TSENSSTAT` +0x04.
//! STAT data bits 9:0, VALID bit 10, INTERRUPT bit 11. CTL: PRWDW
//! bit 0, RSTB bit 1, CTRL bits 4:2 (default 1), EN_INT bit 5,
//! DIRECT bit 6, CLR_INT bit 7, THOLD bits 17:8, RSTDELAY bits
//! 25:18, REGULEN bit 26. Linux leaves a firmware-configured block
//! alone and only programs CTL (two writes: value, then value|RSTB)
//! when RSTB is clear, using the zone's first trip temperature for
//! THOLD and `0xfe` for RSTDELAY. This driver mirrors that; with
//! no trip temperature in the tree it does not guess one and
//! leaves the block as firmware left it.
//!
//! AVS RO (parent `reg`, size 0xf00): `AVS_RO_TEMP_STATUS` +0x200,
//! data bits 9:0, valid mask bits 16 and 10 (either set means
//! valid, per Linux). A negative converted value clamps to 0,
//! also per Linux. The block needs no programming.
//!
//! ## Deliberate omissions
//!
//! - Clocks: TSENS has a `clocks` phandle (BCM2835_CLOCK_TSENS);
//!   there is no clock framework (#1052), so the firmware-left
//!   clock state stands, as with the PL011 console and SDHCI.
//! - Interrupts / trip notification: neither Linux driver binds
//!   an IRQ for these nodes; zones poll (`polling-delay`).
//!   Throttling policy is firmware-side on Pi.
//! - The TSENS clock-rate sanity warning (1.92-5 MHz in Linux)
//!   needs the clock framework; not modelled.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

/// `of_match_table` rows this driver claims, in Linux table order
/// (bcm2835_thermal first, then bcm2711_thermal).
pub const DT_COMPATIBLE: [&str; 4] = [
    "brcm,bcm2835-thermal",
    "brcm,bcm2836-thermal",
    "brcm,bcm2837-thermal",
    "brcm,bcm2711-thermal",
];

/// Which sensor block a node is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// BCM2835/2836/2837 TSENS (`bcm2835_thermal.c`).
    Tsens,
    /// BCM2711 AVS RO (`bcm2711_thermal.c`).
    AvsRo,
}

impl Kind {
    fn of_compatible(compatible: &str) -> Option<Self> {
        match compatible {
            "brcm,bcm2835-thermal" | "brcm,bcm2836-thermal" | "brcm,bcm2837-thermal" => {
                Some(Self::Tsens)
            }
            "brcm,bcm2711-thermal" => Some(Self::AvsRo),
            _ => None,
        }
    }

    /// Linux driver name (the hwmon `name` attribute).
    pub fn driver_name(self) -> &'static str {
        match self {
            Self::Tsens => "bcm2835_thermal",
            Self::AvsRo => "bcm2711_thermal",
        }
    }

    /// Offset of the status register carrying the code + valid bit.
    fn status_offset(self) -> u64 {
        match self {
            Self::Tsens => TSENSSTAT,
            Self::AvsRo => AVS_RO_TEMP_STATUS,
        }
    }
}

// TSENS registers / fields (bcm2835_thermal.c).
const TSENSCTL: u64 = 0x00;
const TSENSSTAT: u64 = 0x04;
const TSENSCTL_RSTB: u32 = 1 << 1;
const TSENSCTL_CTRL_SHIFT: u32 = 2;
const TSENSCTL_CTRL_DEFAULT: u32 = 1;
const TSENSCTL_THOLD_SHIFT: u32 = 8;
const TSENSCTL_RSTDELAY_SHIFT: u32 = 18;
const TSENSCTL_REGULEN: u32 = 1 << 26;
const TSENSSTAT_DATA_MASK: u32 = 0x3ff;
const TSENSSTAT_VALID: u32 = 1 << 10;

// AVS RO registers / fields (bcm2711_thermal.c).
const AVS_RO_TEMP_STATUS: u64 = 0x200;
const AVS_RO_VALID_MASK: u32 = (1 << 16) | (1 << 10);
const AVS_RO_DATA_MASK: u32 = 0x3ff;

/// One parsed DT sensor node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtThermal {
    pub kind: Kind,
    pub reg: u64,
    pub reg_size: u64,
    /// The node's phandle: what a zone's `thermal-sensors` names.
    pub phandle: Option<u32>,
    /// Zone `coefficients = <slope offset>`, when the referencing
    /// zone carries them. `None` is the unresolved-conversion
    /// state: reads return `None` (see module docs).
    pub coefficients: Option<(i32, i32)>,
    /// First trip `temperature` (mC) of the referencing zone:
    /// Linux's THOLD source for a firmware-unconfigured TSENS.
    pub trip_temp: Option<i32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// The referencing zone's `coefficients` and first trip
/// temperature: the `/thermal-zones` child whose
/// `thermal-sensors` first cell is `phandle` (Linux
/// `of_thermal_zone_find` + the zone's coefficient/trip parsing).
fn zone_params(blob: &[u8], phandle: u32) -> (Option<(i32, i32)>, Option<i32>) {
    // First pass: find the zone path + its coefficients.
    let mut zone: Option<(String, Option<(i32, i32)>)> = None;
    fdt::walk_nodes(blob, |path, props| {
        if zone.is_some() || path.depth() != 2 || path.segment(0) != Some("thermal-zones") {
            return;
        }
        let mut sensors = None;
        let mut coefficients = None;
        for (name, value) in props {
            match name {
                "thermal-sensors" => sensors = cells_of(value).next(),
                "coefficients" => {
                    let mut it = cells_of(value);
                    if let (Some(slope), Some(offset)) = (it.next(), it.next()) {
                        coefficients = Some((slope as i32, offset as i32));
                    }
                }
                _ => {}
            }
        }
        if sensors == Some(phandle) {
            zone = Some((path_string(path), coefficients));
        }
    });
    let Some((zone_path, coefficients)) = zone else {
        return (None, None);
    };
    // Second pass: the zone's first trip temperature, in tree
    // order (`<zone>/trips/<trip>` children).
    let trips_prefix = alloc::format!("{zone_path}/trips/");
    let mut trip_temp = None;
    fdt::walk_nodes(blob, |path, props| {
        if trip_temp.is_some() {
            return;
        }
        let p = path_string(path);
        if p.starts_with(&trips_prefix) && p[trips_prefix.len()..].find('/').is_none() {
            for (name, value) in props {
                if name == "temperature" {
                    trip_temp = cells_of(value).next().map(|v| v as i32);
                }
            }
        }
    });
    (coefficients, trip_temp)
}

/// Parse the sensor node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtThermal, DtError> {
    let mut found: Option<Result<DtThermal, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || path_string(node_path) != path {
            return;
        }
        found = Some(parse_props(blob, path, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    path: &str,
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtThermal, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut kind = None;
    let mut reg = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                fdt::for_each_compatible_string(value, |c| {
                    if kind.is_none() {
                        kind = Kind::of_compatible(c);
                    }
                });
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            _ => {}
        }
    }
    let kind = kind.ok_or(DtError::NotOurs)?;
    // The AVS RO child has no reg: the register window is its
    // parent's (Linux gets it through the syscon regmap).
    let (reg, reg_size) = match kind {
        Kind::Tsens => reg.filter(|(_, size)| *size >= 8).ok_or(DtError::BadReg)?,
        Kind::AvsRo => {
            let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("/");
            let parent = if parent.is_empty() { "/" } else { parent };
            fdt::node_reg(blob, parent, 0)
                .filter(|(_, size)| *size > AVS_RO_TEMP_STATUS)
                .ok_or(DtError::BadReg)?
        }
    };
    let phandle = fdt::prop_phandle(props);
    let (coefficients, trip_temp) = match phandle {
        Some(ph) => zone_params(blob, ph),
        None => (None, None),
    };
    Ok(DtThermal {
        kind,
        reg,
        reg_size,
        phandle,
        coefficients,
        trip_temp,
    })
}

/// Convert a raw status register to millidegrees Celsius, or
/// `None` when the code is not valid or the conversion is
/// unresolved (no zone coefficients). Pure: the fixture surface.
pub fn temp_from_status(kind: Kind, status: u32, coefficients: Option<(i32, i32)>) -> Option<i32> {
    let (slope, offset) = coefficients?;
    let code = match kind {
        Kind::Tsens => {
            if status & TSENSSTAT_VALID == 0 {
                return None;
            }
            status & TSENSSTAT_DATA_MASK
        }
        Kind::AvsRo => {
            if status & AVS_RO_VALID_MASK == 0 {
                return None;
            }
            status & AVS_RO_DATA_MASK
        }
    };
    // Linux: `temp = slope * code + offset` (mC); the AVS RO
    // driver additionally clamps a negative result to 0.
    let temp = slope.checked_mul(code as i32)?.checked_add(offset)?;
    Some(match kind {
        Kind::Tsens => temp,
        Kind::AvsRo => temp.max(0),
    })
}

/// Linux `bcm2835_thermal_temp2adc`: inverse conversion for the
/// THOLD field, clamped to the 10-bit code range.
fn temp_to_code(temp: i32, slope: i32, offset: i32) -> u32 {
    if slope == 0 {
        return 0;
    }
    let code = (temp - offset) / slope;
    code.clamp(0, TSENSSTAT_DATA_MASK as i32) as u32
}

/// 32-bit MMIO backend. Production is the ioremapped window; the
/// fixture is a register model.
pub trait Mmio32: Send + Sync + core::fmt::Debug {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// Production backend over an ioremapped DT window.
#[derive(Debug)]
pub struct RealMmio {
    region: narf_bus::MmioRegion,
}

impl RealMmio {
    /// # Safety
    /// `region` must be this sensor's exclusively-owned register
    /// window, as described by its DT node.
    pub unsafe fn new(region: narf_bus::MmioRegion) -> Self {
        Self { region }
    }
}

impl Mmio32 for RealMmio {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: offsets are the pinned status/control registers,
        // inside the window parse_node validated; the probe owns
        // the node exclusively (bus DT-match binds it at most once).
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: same ownership; only TSENSCTL is ever written.
        unsafe { self.region.write32(offset, value) }
    }
}

/// The hwmon device: one temperature channel (`temp1`), registered
/// as a thermal-zone sensor (`HWMON_C_REGISTER_TZ` shape) so
/// [`crate::thermal_of`] binds the zone that references it.
#[derive(Debug)]
pub struct BcmThermal<I: Mmio32> {
    io: I,
    dt: DtThermal,
}

impl<I: Mmio32> BcmThermal<I> {
    pub fn new(io: I, dt: DtThermal) -> Self {
        Self { io, dt }
    }

    /// Linux TSENS probe tail: program CTL only when firmware
    /// left the block in reset (RSTB clear), and only when the
    /// tree gives both coefficients and a trip temperature to
    /// derive THOLD from. Otherwise leave the block untouched.
    pub fn init_tsens(&self) {
        if self.dt.kind != Kind::Tsens {
            return;
        }
        if self.io.read32(TSENSCTL) & TSENSCTL_RSTB != 0 {
            return;
        }
        let (Some((slope, offset)), Some(trip)) = (self.dt.coefficients, self.dt.trip_temp) else {
            return;
        };
        let mut val = (TSENSCTL_CTRL_DEFAULT << TSENSCTL_CTRL_SHIFT) | TSENSCTL_REGULEN;
        val |= 0xfe << TSENSCTL_RSTDELAY_SHIFT;
        val |= temp_to_code(trip, slope, offset) << TSENSCTL_THOLD_SHIFT;
        self.io.write32(TSENSCTL, val);
        self.io.write32(TSENSCTL, val | TSENSCTL_RSTB);
    }
}

impl<I: Mmio32> crate::HwmonDevice for BcmThermal<I> {
    fn name(&self) -> &str {
        self.dt.kind.driver_name()
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label != "temp1" {
            return None;
        }
        let status = self.io.read32(self.dt.kind.status_offset());
        temp_from_status(self.dt.kind, status, self.dt.coefficients)
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn of_node_phandle(&self) -> Option<u32> {
        self.dt.phandle
    }

    fn register_tz(&self) -> bool {
        true
    }

    fn list_labels(&self) -> Vec<&str> {
        alloc::vec!["temp1"]
    }
}

/// Register the DT match. Called from the hwmon crate's
/// `hwmon-bcm-thermal` `Stage::Subsys` initcall; the
/// `Stage::Device` `probe_all_dt` walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm-thermal",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let dt = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(dt.reg, dt.reg_size, narf_memory::ioremap::MmioAttrs::Device)
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(dt.reg),
        virt: region.va(),
        len: dt.reg_size,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    // SAFETY: mmio is the exclusively-claimed window above.
    let dev = Arc::new(BcmThermal::new(unsafe { RealMmio::new(mmio) }, dt));
    dev.init_tsens();
    let _ = writeln!(
        narf_console::Writer,
        "  {}: {} @ {:#x}{}",
        dt.kind.driver_name(),
        path,
        dt.reg,
        if dt.coefficients.is_none() {
            " (no zone coefficients: temperature unresolved)"
        } else {
            ""
        },
    );
    crate::registry::hwmon_device_register_with_info(
        crate::registry::RegisteredSensor {
            name: dt.kind.driver_name(),
            description: "Broadcom SoC temperature sensor",
            bus_loc: "devicetree",
        },
        dev,
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm_thermal_tests.rs"]
mod tests;
