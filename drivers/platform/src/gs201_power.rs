// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the interfaces modelled here:
// - drivers/regulator/core.c, include/linux/regulator/consumer.h
//   (GPL-2.0) Provider/consumer split and constraint semantics,
//   via the `narf-regulator` framework this module registers into.
// - drivers/pmdomain/core.c, include/linux/pm_domain.h (GPL-2.0)
//   Generic power-domain shape: refcounted power on/off,
//   parent-before-child power-up, reverse power-down.
// - drivers/pmdomain/samsung/exynos-pm-domains.c (GPL-2.0) The
//   older Exynos LOCAL_PWR_CFG/STATUS MMIO model. GS201's
//   `samsung,exynos-pd` compatible matches no mainline binding
//   and its `need_smc` property suggests secure-firmware
//   transitions, so that MMIO model is deliberately NOT assumed
//   here; the transition primitive is a trait whose default
//   refuses.
// - Documentation/devicetree/bindings/regulator/regulator.yaml
//   and .../power/power-domain.yaml (GPL-2.0) `regulator-name`,
//   `regulator-min/max-microvolt`, `regulator-always-on`,
//   `regulator-boot-on`, `*-supply`, `power-domains`,
//   `#power-domain-cells`.
// Modified for NARF. Attribution updated 2026-12-31.

//! GS201 regulators + power domains (Pixel 7 desktop programme,
//! implementation #5736 from design #5679, tracker #5676).
//!
//! Evidence [image: M0 factory DTB + panther overlay, design
//! #5679]: the S2MPG12 (10 BUCK + 28 LDO) and S2MPG13
//! (14 BUCK + 28 LDO) PMICs sit on ACPM-mediated buses
//! (`google,i2c-acpm`), not on an AP I2C bus, so no rail can be
//! read or written until an ACPM IPC transport exists; ACPM
//! also owns the CPU/GPU/MIF/DDR DVFS rails. Of the 80 rails 53
//! are `regulator-always-on` (every BUCK), 2 `regulator-boot-on`,
//! 25 neither, and consumer `*-supply` bindings are sparse.
//! 22 `samsung,exynos-pd` domains carry vendor `cal_id` /
//! `cmu_id` / `need_smc` properties whose semantics are
//! [unknown]; transitions likely go through secure firmware
//! (SMC/cal-if), not plain MMIO.
//!
//! This module therefore implements the design's provisional
//! policy (Daniel-calls D1-D6 on #5679, leans adopted here as
//! the safe default, adoption still Daniel's):
//!
//! - **Read-only probe by default.** [`parse_dt`] / [`probe_dt`]
//!   census the tree (PMICs, rails, domains, consumer reference
//!   counts, ACPM nodes) and touch nothing. Probing registers
//!   locked rail providers so consumers resolve instead of
//!   deferring forever; it claims no MMIO, enables no interrupt
//!   (the S2MPG13 in-band IRQ storm precedent, design §4.5, is
//!   why mask-first is a requirement for any future IRQ lane),
//!   and writes no register.
//! - **Bootloader rails untouched (D1).** Always-on, boot-on,
//!   unknown-consumer, and DVFS-owned rails are bootloader-owned:
//!   `enable` records intent and succeeds without touching
//!   hardware (the bootloader-left-on assumption, disclosed),
//!   while `disable` and `set_voltage` refuse with
//!   [`RegulatorError::BootloaderOwned`] — never silent success.
//! - **ACPM seam fail-closed (D4).** Rail access goes through
//!   [`AcpmPmicTransport`]; probe installs [`SeamPmicTransport`]
//!   over the bound `gs201_acpm` census with
//!   [`UnprovenEncoding`] and no evidenced channel, so every
//!   leg refuses before firmware, and a
//!   rail is only *controllable* when transport, a known
//!   consumer, and per-class approval evidence all hold
//!   ([`Evidence`]). No register map, voltage, or channel number
//!   is invented: DT min/max are constraints, not operating
//!   points, and `voltage_uv` reports 0 (unknown) until a
//!   transport readback says otherwise.
//! - **Power domains (D2).** [`PowerDomains`] is the genpd-shaped
//!   model: refcounted, parent-before-child on power-up,
//!   reverse on power-down, bounded status poll with
//!   timeout-as-error. The transition primitive is
//!   [`PdTransition`]; the default refuses, power-up fails
//!   closed unless [`PdPolicy::AssumeBootloaderOn`] is chosen
//!   explicitly, and gating a domain off additionally requires
//!   its `power-down-ok` property plus gating evidence.
//! - MAX77759 charger/gauge/Type-C is not a rail provider here
//!   (D5, own lane); `s2mpu` Stage-2 protection units are
//!   unrelated to the S2MP PMICs despite the name.
//!
//! Hardware validation: none yet. Fixture/model tests only; no
//! device interaction, no blobs.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_regulator::{Constraints, RegulatorError, RegulatorProvider};

/// Main PMIC compatible (panther overlay).
pub const COMPATIBLE_S2MPG12: &str = "samsung,s2mpg12mfd";
/// Sub PMIC compatible (panther overlay).
pub const COMPATIBLE_S2MPG13: &str = "samsung,s2mpg13mfd";
/// ACPM-mediated I2C bus the PMICs hang off.
pub const COMPATIBLE_ACPM_I2C_BUS: &str = "google,i2c-acpm";
/// ACPM IPC mailbox node.
pub const COMPATIBLE_ACPM_IPC: &str = "google,gs-acpm-ipc";
/// Vendor power-domain compatible (no mainline binding).
pub const COMPATIBLE_EXYNOS_PD: &str = "samsung,exynos-pd";

/// Panther census evidence (design #5679 §1-§3), for
/// [`Census::check_panther_census`]. These are expected values
/// to compare a parsed tree against, never inputs to the model.
pub mod panther {
    /// Total S2MP rails (38 + 42).
    pub const RAILS: usize = 80;
    /// `regulator-always-on` rails.
    pub const ALWAYS_ON: usize = 53;
    /// `regulator-boot-on` rails.
    pub const BOOT_ON: usize = 2;
    /// Rails with neither property.
    pub const NEITHER: usize = 25;
    /// `samsung,exynos-pd` domains.
    pub const POWER_DOMAINS: usize = 22;
}

/// Which Samsung PMIC a rail belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Chip {
    /// S2MPG12 main PMIC: 10 BUCK + 28 LDO [image].
    S2mpg12,
    /// S2MPG13 sub PMIC: 14 BUCK + 28 LDO [image].
    S2mpg13,
}

impl Chip {
    /// (buck, ldo) rail counts from the design census.
    pub fn expected_rails(self) -> (usize, usize) {
        match self {
            Chip::S2mpg12 => (10, 28),
            Chip::S2mpg13 => (14, 28),
        }
    }
}

/// Rail converter kind, from the DT node name. Anything else is
/// carried as-is rather than guessed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RailKind {
    Buck,
    Ldo,
    Other,
}

/// One S2MP rail as the tree describes it. Voltages are DT
/// constraint bounds, not operating points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RailDesc {
    pub chip: Chip,
    /// Full DT path of the rail node.
    pub path: String,
    /// Node name (unit address stripped).
    pub node_name: String,
    /// `regulator-name`, else the node name: the supply name
    /// the rail registers under.
    pub name: String,
    /// `schematic-name` (what the rail feeds), when stated.
    pub schematic_name: Option<String>,
    /// `subsys-name`, when stated.
    pub subsys_name: Option<String>,
    pub kind: RailKind,
    pub phandle: Option<u32>,
    pub min_uv: Option<u32>,
    pub max_uv: Option<u32>,
    pub always_on: bool,
    pub boot_on: bool,
    /// `regulator-initial-mode`, raw. Vendor encoding,
    /// semantics [unknown]; carried, never interpreted.
    pub initial_mode: Option<u32>,
    /// Consumer `*-supply` references naming this rail.
    pub consumer_refs: u32,
    pub status_ok: bool,
}

impl RailDesc {
    /// DVFS-owned rails (design §4.1): CPU/MIF/INT/GPU/memory
    /// operating points belong to ACPM DVFS. Identified by
    /// schematic name; these stay locked under every evidence
    /// combination in this module.
    pub fn dvfs_owned(&self) -> bool {
        matches!(
            self.schematic_name.as_deref(),
            Some(
                "VDD_MIF"
                    | "VDD_CPUCL0"
                    | "VDD_CPUCL1"
                    | "VDD_CPUCL2"
                    | "VDD_INT"
                    | "VDD_INT_M"
                    | "VDD_G3D"
                    | "VDD_G3D_L2"
                    | "VDD2H_MEM"
                    | "VDDQ_MEM"
                    | "VDD2L_MEM"
                    | "VDD_TPU"
            )
        )
    }

    /// Why this rail must not be touched, under `evidence`.
    /// `None` means controllable in principle; the provider
    /// still needs a live transport to act.
    pub fn lock_reason(&self, evidence: &Evidence) -> Option<LockReason> {
        if self.dvfs_owned() {
            return Some(LockReason::DvfsOwned);
        }
        if self.always_on {
            return Some(LockReason::AlwaysOn);
        }
        if self.boot_on {
            return Some(LockReason::BootOn);
        }
        if self.consumer_refs == 0 {
            return Some(LockReason::UnknownConsumer);
        }
        if !evidence.acpm_transport {
            return Some(LockReason::NoTransport);
        }
        if !evidence.class_approved {
            return Some(LockReason::ClassNotApproved);
        }
        None
    }

    pub fn is_locked(&self, evidence: &Evidence) -> bool {
        self.lock_reason(evidence).is_some()
    }
}

/// Why a rail is bootloader-owned / untouchable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockReason {
    /// ACPM DVFS owns the operating point.
    DvfsOwned,
    AlwaysOn,
    BootOn,
    /// No DT consumer names it; who needs it is unknown.
    UnknownConsumer,
    /// No ACPM transport exists to reach the PMIC.
    NoTransport,
    /// No per-class approval evidence yet (design D1).
    ClassNotApproved,
}

/// Evidence legs that must all hold before any rail may be
/// controlled (design D1/D4). Default: none hold.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// An ACPM IPC transport exists and its PMIC channel map
    /// is evidenced.
    pub acpm_transport: bool,
    /// The rail class has been approved for control after
    /// readback identified its consumer and operating point.
    pub class_approved: bool,
}

/// One PMIC MFD node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmicDesc {
    pub chip: Chip,
    pub path: String,
    pub phandle: Option<u32>,
    /// `reg` (bus address/window) when stated, raw.
    pub reg: Option<(u64, u64)>,
    /// Parent node is a `google,i2c-acpm` bus: register access
    /// is ACPM-firmware-mediated, not AP I2C.
    pub on_acpm_bus: bool,
    pub status_ok: bool,
}

/// An ACPM node (IPC mailbox or MFD bus), as data only: no
/// channel semantics are assumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpmNode {
    pub path: String,
    pub reg: Option<(u64, u64)>,
}

/// One `samsung,exynos-pd` domain. Vendor properties are raw
/// first cells; semantics [unknown], never interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdDesc {
    /// Node name (unit address stripped).
    pub name: String,
    pub path: String,
    pub phandle: Option<u32>,
    pub reg: Option<(u64, u64)>,
    /// Index of the enclosing PD node in the census, when
    /// nested (`dpu` in `disp`, `embedded_g3d` in `g3d`, ...).
    pub parent: Option<usize>,
    pub cal_id: Option<u32>,
    pub cmu_id: Option<u32>,
    /// Presence/first cell of `need_smc`: suggests transitions
    /// go through secure firmware.
    pub need_smc: Option<u32>,
    pub skip_idle_ip: bool,
    /// `power-down-ok` first cell, when stated (`hsi0` only
    /// [image]). Opt-in evidence for gating; absence means
    /// never gate.
    pub power_down_ok: Option<u32>,
    /// Consumer `power-domains` references naming this domain.
    pub consumer_refs: u32,
    pub status_ok: bool,
}

/// The parsed platform census. Pure data; parsing touches no
/// hardware.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Census {
    pub pmics: Vec<PmicDesc>,
    pub rails: Vec<RailDesc>,
    pub power_domains: Vec<PdDesc>,
    pub acpm_ipc: Option<AcpmNode>,
    pub acpm_buses: Vec<AcpmNode>,
    /// `regulator-fixed` nodes seen (registered by the
    /// regulator framework itself, counted here for the map).
    pub fixed_regulators: usize,
}

impl Census {
    pub fn always_on(&self) -> usize {
        self.rails.iter().filter(|r| r.always_on).count()
    }

    pub fn boot_on(&self) -> usize {
        self.rails.iter().filter(|r| r.boot_on).count()
    }

    pub fn neither(&self) -> usize {
        self.rails
            .iter()
            .filter(|r| !r.always_on && !r.boot_on)
            .count()
    }

    pub fn locked(&self, evidence: &Evidence) -> usize {
        self.rails.iter().filter(|r| r.is_locked(evidence)).count()
    }

    /// Compare against the panther design census. Returns the
    /// list of mismatches (empty = the tree matches the
    /// evidence). A mismatch is reported, never papered over
    /// by adjusting the model.
    pub fn check_panther_census(&self) -> Vec<&'static str> {
        let mut bad = Vec::new();
        if self.rails.len() != panther::RAILS {
            bad.push("rail count != 80");
        }
        if self.always_on() != panther::ALWAYS_ON {
            bad.push("always-on count != 53");
        }
        if self.boot_on() != panther::BOOT_ON {
            bad.push("boot-on count != 2");
        }
        if self.neither() != panther::NEITHER {
            bad.push("neither count != 25");
        }
        if self.power_domains.len() != panther::POWER_DOMAINS {
            bad.push("power-domain count != 22");
        }
        for chip in [Chip::S2mpg12, Chip::S2mpg13] {
            let (bucks, ldos) = chip.expected_rails();
            let got_bucks = self
                .rails
                .iter()
                .filter(|r| r.chip == chip && r.kind == RailKind::Buck)
                .count();
            let got_ldos = self
                .rails
                .iter()
                .filter(|r| r.chip == chip && r.kind == RailKind::Ldo)
                .count();
            if got_bucks != bucks || got_ldos != ldos {
                bad.push("per-chip buck/ldo count mismatch");
            }
        }
        if self.pmics.iter().any(|p| !p.on_acpm_bus) {
            bad.push("a PMIC is not on an ACPM bus");
        }
        bad
    }

    /// Structural sanity: firmware fiction must not become a
    /// rail map. Duplicate names/phandles or inverted voltage
    /// constraints refuse the whole census.
    pub fn validate(&self) -> Result<(), DtError> {
        for (i, rail) in self.rails.iter().enumerate() {
            if let (Some(lo), Some(hi)) = (rail.min_uv, rail.max_uv) {
                if lo == 0 || lo > hi {
                    return Err(DtError::BadRail);
                }
            }
            for other in &self.rails[i + 1..] {
                if rail.name == other.name {
                    return Err(DtError::DuplicateRail);
                }
                if rail.phandle.is_some() && rail.phandle == other.phandle {
                    return Err(DtError::DuplicateRail);
                }
            }
        }
        for (i, pd) in self.power_domains.iter().enumerate() {
            if let Some(parent) = pd.parent {
                if parent >= self.power_domains.len() || parent == i {
                    return Err(DtError::BadPowerDomain);
                }
            }
            for other in &self.power_domains[i + 1..] {
                if pd.phandle.is_some() && pd.phandle == other.phandle {
                    return Err(DtError::DuplicatePowerDomain);
                }
            }
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No S2MP PMIC and no exynos-pd node: not this platform.
    NotGs201Power,
    BadRail,
    DuplicateRail,
    BadPowerDomain,
    DuplicatePowerDomain,
}

// ── Devicetree census ─────────────────────────────────────────────

struct RawNode {
    path: String,
    parent_path: String,
    props: Vec<(String, Vec<u8>)>,
}

impl RawNode {
    fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    fn compatible(&self, compat: &str) -> bool {
        self.prop("compatible")
            .is_some_and(|v| fdt::compatible_matches(v, compat))
    }

    fn first_cell(&self, name: &str) -> Option<u32> {
        let v = self.prop(name)?;
        let b = v.get(..4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string_prop(&self, name: &str) -> Option<String> {
        let v = self.prop(name)?;
        core::str::from_utf8(v)
            .ok()
            .map(|s| String::from(s.trim_end_matches('\0')))
            .filter(|s| !s.is_empty())
    }

    fn phandle(&self) -> Option<u32> {
        self.first_cell("phandle")
            .or_else(|| self.first_cell("linux,phandle"))
    }

    fn status_ok(&self) -> bool {
        match self.string_prop("status").as_deref() {
            None | Some("okay") | Some("ok") => true,
            Some(_) => false,
        }
    }

    fn node_name(&self) -> String {
        let last = self.path.rsplit('/').next().unwrap_or("");
        String::from(last.split('@').next().unwrap_or(last))
    }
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

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&path[..i]),
    }
}

/// `reg` as (address, size) under the parent's cells. The
/// walker supplies parent cells; a malformed `reg` is `None`,
/// never a guessed window.
fn reg_of(node: &RawNode, cells: fdt::Cells) -> Option<(u64, u64)> {
    cells.read_one_reg(node.prop("reg")?, 0)
}

fn rail_kind(node_name: &str) -> RailKind {
    let lower: String = node_name.chars().map(|c| c.to_ascii_lowercase()).collect();
    if lower.contains("buck") {
        RailKind::Buck
    } else if lower.contains("ldo") {
        RailKind::Ldo
    } else {
        RailKind::Other
    }
}

/// Census the tree: PMICs, their rail children, exynos-pd
/// domains (with nesting), ACPM nodes, and consumer reference
/// counts. Generic — everything is bound from compatibles and
/// properties, nothing panther-hardcoded. Read-only.
pub fn parse_dt(blob: &[u8]) -> Result<Census, DtError> {
    let mut nodes: Vec<RawNode> = Vec::new();
    let mut cells_by_path: Vec<(String, fdt::Cells)> = Vec::new();
    fdt::walk_with_cells(blob, |path, props, cells| {
        let p = path_string(path);
        cells_by_path.push((p.clone(), cells));
        nodes.push(RawNode {
            parent_path: parent_of(&p),
            path: p,
            props: props
                .map(|(name, value)| (String::from(name), Vec::from(value)))
                .collect(),
        });
    });
    let cells_of = |path: &str| -> fdt::Cells {
        cells_by_path
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, c)| *c)
            .unwrap_or(fdt::Cells::DEFAULT)
    };

    let mut census = Census::default();
    // PMICs and ACPM nodes first: rail parentage and the
    // on-ACPM-bus fact depend on them.
    let mut pmic_paths: Vec<(String, Chip)> = Vec::new();
    for node in &nodes {
        let chip = if node.compatible(COMPATIBLE_S2MPG12) {
            Some(Chip::S2mpg12)
        } else if node.compatible(COMPATIBLE_S2MPG13) {
            Some(Chip::S2mpg13)
        } else {
            None
        };
        if let Some(chip) = chip {
            let on_acpm_bus = nodes
                .iter()
                .find(|n| n.path == node.parent_path)
                .is_some_and(|parent| parent.compatible(COMPATIBLE_ACPM_I2C_BUS));
            pmic_paths.push((node.path.clone(), chip));
            census.pmics.push(PmicDesc {
                chip,
                path: node.path.clone(),
                phandle: node.phandle(),
                reg: reg_of(node, cells_of(&node.path)),
                on_acpm_bus,
                status_ok: node.status_ok(),
            });
        }
        if node.compatible(COMPATIBLE_ACPM_IPC) {
            census.acpm_ipc = Some(AcpmNode {
                path: node.path.clone(),
                reg: reg_of(node, cells_of(&node.path)),
            });
        }
        if node.compatible(COMPATIBLE_ACPM_I2C_BUS) {
            census.acpm_buses.push(AcpmNode {
                path: node.path.clone(),
                reg: reg_of(node, cells_of(&node.path)),
            });
        }
        if node.compatible("regulator-fixed") {
            census.fixed_regulators += 1;
        }
    }

    // Rails: direct children of a PMIC that describe a rail.
    // Other MFD children (rtc/gpio/key) carry no regulator
    // properties and are not rails.
    for node in &nodes {
        let Some((_, chip)) = pmic_paths
            .iter()
            .find(|(path, _)| *path == node.parent_path)
        else {
            continue;
        };
        let is_rail = node.prop("regulator-name").is_some()
            || node.prop("regulator-min-microvolt").is_some()
            || node.prop("regulator-max-microvolt").is_some()
            || node.prop("regulator-always-on").is_some()
            || node.prop("regulator-boot-on").is_some()
            || rail_kind(&node.node_name()) != RailKind::Other;
        if !is_rail {
            continue;
        }
        let node_name = node.node_name();
        census.rails.push(RailDesc {
            chip: *chip,
            path: node.path.clone(),
            name: node
                .string_prop("regulator-name")
                .unwrap_or_else(|| node_name.clone()),
            node_name: node_name.clone(),
            schematic_name: node.string_prop("schematic-name"),
            subsys_name: node.string_prop("subsys-name"),
            kind: rail_kind(&node_name),
            phandle: node.phandle(),
            min_uv: node.first_cell("regulator-min-microvolt"),
            max_uv: node.first_cell("regulator-max-microvolt"),
            always_on: node.prop("regulator-always-on").is_some(),
            boot_on: node.prop("regulator-boot-on").is_some(),
            initial_mode: node.first_cell("regulator-initial-mode"),
            consumer_refs: 0,
            status_ok: node.status_ok(),
        });
    }

    // Power domains, in tree order; parent = nearest enclosing
    // PD node (nesting is the parent/child evidence [image]).
    let pd_paths: Vec<String> = nodes
        .iter()
        .filter(|n| n.compatible(COMPATIBLE_EXYNOS_PD))
        .map(|n| n.path.clone())
        .collect();
    for node in &nodes {
        if !node.compatible(COMPATIBLE_EXYNOS_PD) {
            continue;
        }
        let parent = pd_paths
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                node.path.len() > p.len()
                    && node.path.starts_with(p.as_str())
                    && node.path.as_bytes()[p.len()] == b'/'
            })
            .max_by_key(|(_, p)| p.len())
            .map(|(i, _)| i);
        census.power_domains.push(PdDesc {
            name: node.node_name(),
            path: node.path.clone(),
            phandle: node.phandle(),
            reg: reg_of(node, cells_of(&node.path)),
            parent,
            cal_id: node.first_cell("cal_id"),
            cmu_id: node.first_cell("cmu_id"),
            need_smc: node
                .first_cell("need_smc")
                .or_else(|| node.prop("need_smc").map(|_| 0)),
            skip_idle_ip: node.prop("skip-idle-ip").is_some(),
            power_down_ok: node
                .first_cell("power-down-ok")
                .or_else(|| node.prop("power-down-ok").map(|_| 0)),
            consumer_refs: 0,
            status_ok: node.status_ok(),
        });
    }

    if census.pmics.is_empty() && census.power_domains.is_empty() {
        return Err(DtError::NotGs201Power);
    }

    // Consumer references: `*-supply` cells naming a rail,
    // `power-domains` cells naming a domain. Only cells that
    // match a known phandle count, so specifier arguments
    // (GS201 states `#power-domain-cells = <0>`) cannot be
    // miscounted as consumers.
    for node in &nodes {
        for (name, value) in &node.props {
            let is_supply = narf_regulator::supply_name_from_property(name).is_some();
            let is_pd = name == "power-domains";
            if !is_supply && !is_pd {
                continue;
            }
            for cell in value.chunks_exact(4) {
                let phandle = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
                if is_supply {
                    if let Some(rail) = census.rails.iter_mut().find(|r| r.phandle == Some(phandle))
                    {
                        rail.consumer_refs += 1;
                    }
                } else if let Some(pd) = census
                    .power_domains
                    .iter_mut()
                    .find(|d| d.phandle == Some(phandle))
                {
                    pd.consumer_refs += 1;
                }
            }
        }
    }

    census.validate()?;
    Ok(census)
}

/// Read-only probe: census + validate, nothing registered,
/// nothing touched. The default entry point.
pub fn probe_dt(blob: &[u8]) -> Result<Census, DtError> {
    parse_dt(blob)
}

// ── ACPM seam ─────────────────────────────────────────────────────

/// What a transport readback reports. `voltage_uv: None` is
/// "not measured", never a guessed operating point.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RailReadback {
    pub enabled: bool,
    pub voltage_uv: Option<u32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// No transport / channel not evidenced. Fail-closed.
    Unavailable,
    /// Firmware refused the request.
    Refused,
    /// No reply within the transport's bound.
    Timeout,
}

impl From<TransportError> for RegulatorError {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Unavailable => RegulatorError::Unavailable,
            TransportError::Refused | TransportError::Timeout => RegulatorError::Provider,
        }
    }
}

/// The ACPM-mediated PMIC access seam. A real implementation
/// is the ACPM IPC lane (design D4 remainder): it owns the
/// mailbox protocol, channel map, and any register encoding,
/// none of which is evidenced yet — so this trait speaks in
/// rails, not registers, and invents no constants.
pub trait AcpmPmicTransport: Send + Sync + core::fmt::Debug {
    /// Read-only state query. The only operation a probe may
    /// perform.
    fn read_rail(&self, rail: &RailDesc) -> Result<RailReadback, TransportError>;
    fn set_enabled(&self, rail: &RailDesc, on: bool) -> Result<(), TransportError>;
    /// Set within the framework-clipped window, returning the
    /// actual voltage chosen.
    fn set_voltage_uv(
        &self,
        rail: &RailDesc,
        min_uv: u32,
        max_uv: u32,
    ) -> Result<u32, TransportError>;
}

/// The default transport: none. Every operation refuses
/// `Unavailable` without touching hardware.
#[derive(Debug)]
pub struct NoTransport;

impl AcpmPmicTransport for NoTransport {
    fn read_rail(&self, _rail: &RailDesc) -> Result<RailReadback, TransportError> {
        Err(TransportError::Unavailable)
    }
    fn set_enabled(&self, _rail: &RailDesc, _on: bool) -> Result<(), TransportError> {
        Err(TransportError::Unavailable)
    }
    fn set_voltage_uv(
        &self,
        _rail: &RailDesc,
        _min_uv: u32,
        _max_uv: u32,
    ) -> Result<u32, TransportError> {
        Err(TransportError::Unavailable)
    }
}

/// S2MP-over-ACPM message encoding: rail operation to
/// [`crate::gs201_acpm::AcpmMessage`] and back. Owned by
/// whoever evidences the encoding (firmware documentation
/// or silicon readout); this module invents no register,
/// voltage, or channel constant, so the production
/// implementation is [`UnprovenEncoding`].
pub trait PmicEncoding: Send + Sync + core::fmt::Debug {
    fn encode_read(
        &self,
        rail: &RailDesc,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError>;
    fn decode_read(
        &self,
        rail: &RailDesc,
        response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<RailReadback, TransportError>;
    fn encode_set_enabled(
        &self,
        rail: &RailDesc,
        on: bool,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError>;
    fn encode_set_voltage(
        &self,
        rail: &RailDesc,
        min_uv: u32,
        max_uv: u32,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError>;
    fn decode_set_voltage(
        &self,
        rail: &RailDesc,
        response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<u32, TransportError>;
}

/// No evidenced encoding: every operation refuses
/// `Unavailable` before a message exists, so nothing can
/// reach firmware on a guessed layout.
#[derive(Debug)]
pub struct UnprovenEncoding;

impl PmicEncoding for UnprovenEncoding {
    fn encode_read(
        &self,
        _rail: &RailDesc,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Err(TransportError::Unavailable)
    }
    fn decode_read(
        &self,
        _rail: &RailDesc,
        _response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<RailReadback, TransportError> {
        Err(TransportError::Unavailable)
    }
    fn encode_set_enabled(
        &self,
        _rail: &RailDesc,
        _on: bool,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Err(TransportError::Unavailable)
    }
    fn encode_set_voltage(
        &self,
        _rail: &RailDesc,
        _min_uv: u32,
        _max_uv: u32,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Err(TransportError::Unavailable)
    }
    fn decode_set_voltage(
        &self,
        _rail: &RailDesc,
        _response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<u32, TransportError> {
        Err(TransportError::Unavailable)
    }
}

/// [`AcpmPmicTransport`] over the `gs201_acpm` seam: an
/// encoding plus the channel that carries PMIC traffic.
/// The channel is an evidenced parameter, not a constant:
/// the stock tree states no `acpm-ipc-channel` on the
/// `google,i2c-acpm` buses, so production passes `None`
/// and every operation refuses `Unavailable` until the
/// channel map is evidenced. Seam refusals map
/// fail-closed; a timeout stays a timeout.
pub struct SeamPmicTransport<T, E>
where
    T: crate::gs201_acpm::AcpmTransport,
    E: PmicEncoding,
{
    seam: crate::gs201_acpm::AcpmSeam<T>,
    encoding: E,
    channel: Option<u32>,
}

impl<T, E> core::fmt::Debug for SeamPmicTransport<T, E>
where
    T: crate::gs201_acpm::AcpmTransport,
    E: PmicEncoding,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeamPmicTransport")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

impl<T, E> SeamPmicTransport<T, E>
where
    T: crate::gs201_acpm::AcpmTransport,
    E: PmicEncoding,
{
    pub fn new(seam: crate::gs201_acpm::AcpmSeam<T>, encoding: E, channel: Option<u32>) -> Self {
        Self {
            seam,
            encoding,
            channel,
        }
    }

    fn send(
        &self,
        message: crate::gs201_acpm::AcpmMessage,
    ) -> Result<crate::gs201_acpm::AcpmResponse, TransportError> {
        let channel = self.channel.ok_or(TransportError::Unavailable)?;
        self.seam.send(channel, &message).map_err(|error| {
            use crate::gs201_acpm::AcpmError;
            match error {
                AcpmError::Timeout | AcpmError::QueueFull => TransportError::Timeout,
                AcpmError::EncodingUnproven
                | AcpmError::NoTransport
                | AcpmError::UnknownChannel
                | AcpmError::InvalidDeviceTree => TransportError::Unavailable,
                _ => TransportError::Refused,
            }
        })
    }
}

impl<T, E> AcpmPmicTransport for SeamPmicTransport<T, E>
where
    T: crate::gs201_acpm::AcpmTransport,
    E: PmicEncoding,
{
    fn read_rail(&self, rail: &RailDesc) -> Result<RailReadback, TransportError> {
        let response = self.send(self.encoding.encode_read(rail)?)?;
        self.encoding.decode_read(rail, &response)
    }
    fn set_enabled(&self, rail: &RailDesc, on: bool) -> Result<(), TransportError> {
        self.send(self.encoding.encode_set_enabled(rail, on)?)?;
        Ok(())
    }
    fn set_voltage_uv(
        &self,
        rail: &RailDesc,
        min_uv: u32,
        max_uv: u32,
    ) -> Result<u32, TransportError> {
        let response = self.send(self.encoding.encode_set_voltage(rail, min_uv, max_uv)?)?;
        self.encoding.decode_set_voltage(rail, &response)
    }
}

/// The production adapter shape: bound ACPM census seam
/// (encoding unproven, no transport), unproven PMIC
/// encoding, no evidenced channel. Installed at probe so
/// the wiring is real and every leg refuses distinctly;
/// `None` when no ACPM census has bound.
pub fn production_transport() -> Option<Arc<dyn AcpmPmicTransport>> {
    let census = crate::gs201_acpm::bound()?;
    let seam =
        crate::gs201_acpm::AcpmSeam::<crate::gs201_acpm::NoTransport>::new(census, None, false);
    Some(Arc::new(SeamPmicTransport::new(
        seam,
        UnprovenEncoding,
        None,
    )))
}

/// Read-only probe over a transport: one `read_rail` per rail,
/// never a `set_*`. With no transport every rail reports
/// `Unavailable` and nothing is attempted.
pub fn probe_readonly(
    census: &Census,
    transport: Option<&dyn AcpmPmicTransport>,
) -> Vec<(String, Result<RailReadback, TransportError>)> {
    census
        .rails
        .iter()
        .map(|rail| {
            let result = match transport {
                Some(t) => t.read_rail(rail),
                None => Err(TransportError::Unavailable),
            };
            (rail.name.clone(), result)
        })
        .collect()
}

// ── Locked-rail provider ──────────────────────────────────────────

#[derive(Copy, Clone, Debug, Default)]
struct ProviderState {
    readback: Option<RailReadback>,
    /// A consumer enabled a locked rail: intent recorded, the
    /// bootloader-left-on state stands (disclosed assumption).
    assumed_on: bool,
}

/// One S2MP rail as a `narf-regulator` provider. Locked rails
/// (the default for every rail today) refuse disable and
/// voltage changes with [`RegulatorError::BootloaderOwned`];
/// controllable rails delegate to the ACPM transport and fail
/// closed when it is absent despite the evidence claim.
pub struct Gs201RailProvider {
    rail: RailDesc,
    evidence: Evidence,
    transport: Option<Arc<dyn AcpmPmicTransport>>,
    state: IrqSafeSpinLock<ProviderState>,
}

impl core::fmt::Debug for Gs201RailProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gs201RailProvider")
            .field("rail", &self.rail.name)
            .field("lock_reason", &self.lock_reason())
            .field("transport", &self.transport.is_some())
            .finish_non_exhaustive()
    }
}

impl Gs201RailProvider {
    pub fn new(
        rail: RailDesc,
        evidence: Evidence,
        transport: Option<Arc<dyn AcpmPmicTransport>>,
    ) -> Self {
        Self {
            rail,
            evidence,
            transport,
            state: IrqSafeSpinLock::new(ProviderState::default()),
        }
    }

    pub fn rail(&self) -> &RailDesc {
        &self.rail
    }

    pub fn lock_reason(&self) -> Option<LockReason> {
        self.rail.lock_reason(&self.evidence)
    }

    /// Read-only state query through the transport; updates
    /// the cached readback. Never writes.
    pub fn probe_readonly(&self) -> Result<RailReadback, RegulatorError> {
        let transport = self.transport.as_ref().ok_or(RegulatorError::Unavailable)?;
        let readback = transport.read_rail(&self.rail)?;
        self.state.lock().readback = Some(readback);
        Ok(readback)
    }

    fn transport(&self) -> Result<&Arc<dyn AcpmPmicTransport>, RegulatorError> {
        self.transport.as_ref().ok_or(RegulatorError::Unavailable)
    }
}

impl RegulatorProvider for Gs201RailProvider {
    fn enable(&self) -> Result<(), RegulatorError> {
        if self.lock_reason().is_some() {
            // Bootloader-left-on: record intent, touch nothing.
            // Consumers resolve and run on firmware state, and
            // the assumption is visible in the lock reason.
            self.state.lock().assumed_on = true;
            return Ok(());
        }
        self.transport()?.set_enabled(&self.rail, true)?;
        let mut state = self.state.lock();
        state.assumed_on = true;
        if let Some(readback) = &mut state.readback {
            readback.enabled = true;
        }
        Ok(())
    }

    fn disable(&self) -> Result<(), RegulatorError> {
        if self.lock_reason().is_some() {
            return Err(RegulatorError::BootloaderOwned);
        }
        self.transport()?.set_enabled(&self.rail, false)?;
        let mut state = self.state.lock();
        state.assumed_on = false;
        if let Some(readback) = &mut state.readback {
            readback.enabled = false;
        }
        Ok(())
    }

    fn set_voltage_uv(&self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError> {
        if self.lock_reason().is_some() {
            return Err(RegulatorError::BootloaderOwned);
        }
        let chosen = self
            .transport()?
            .set_voltage_uv(&self.rail, min_uv, max_uv)?;
        let mut state = self.state.lock();
        match &mut state.readback {
            Some(readback) => readback.voltage_uv = Some(chosen),
            None => {
                state.readback = Some(RailReadback {
                    enabled: state.assumed_on,
                    voltage_uv: Some(chosen),
                });
            }
        }
        Ok(chosen)
    }

    fn voltage_uv(&self) -> u32 {
        // 0 = unknown: no readback, no invented operating point.
        self.state
            .lock()
            .readback
            .and_then(|r| r.voltage_uv)
            .unwrap_or(0)
    }

    fn is_enabled(&self) -> bool {
        let state = *self.state.lock();
        match state.readback {
            Some(readback) => readback.enabled,
            // Locked rails stand as the bootloader left them;
            // controllable rails report only recorded intent.
            None => state.assumed_on || self.lock_reason().is_some(),
        }
    }
}

/// Outcome of registering a census into the regulator
/// framework.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisterReport {
    pub registered: usize,
    /// Already registered (idempotent re-probe).
    pub already: usize,
    /// No phandle or no usable DT voltage window: census-only,
    /// never registered under invented constraints.
    pub refused_no_range: usize,
    pub locked: usize,
    pub controllable: usize,
}

/// Register every rail that states a phandle and a usable
/// voltage window, under its DT supply name and constraints.
/// Locked rails register too — consumers must resolve and be
/// refused distinctly, not defer forever — and registration
/// enables always-on/boot-on rails through the provider,
/// which for locked rails touches nothing.
pub fn register_rails(
    census: &Census,
    evidence: Evidence,
    transport: Option<Arc<dyn AcpmPmicTransport>>,
) -> RegisterReport {
    let mut report = RegisterReport::default();
    for rail in &census.rails {
        if rail.is_locked(&evidence) {
            report.locked += 1;
        } else {
            report.controllable += 1;
        }
        let (Some(phandle), Some(min_uv), Some(max_uv)) = (rail.phandle, rail.min_uv, rail.max_uv)
        else {
            report.refused_no_range += 1;
            continue;
        };
        if min_uv == 0 || min_uv > max_uv {
            report.refused_no_range += 1;
            continue;
        }
        if narf_regulator::provider_registered(phandle) {
            report.already += 1;
            continue;
        }
        let provider = narf_lib::sync::shared_arc(Gs201RailProvider::new(
            rail.clone(),
            evidence,
            transport.clone(),
        ));
        let constraints = Constraints {
            min_uv,
            max_uv,
            always_on: rail.always_on,
            boot_on: rail.boot_on,
        };
        match narf_regulator::register_provider(phandle, &rail.name, provider, constraints) {
            Ok(_) => report.registered += 1,
            Err(RegulatorError::Duplicate) => report.already += 1,
            Err(_) => report.refused_no_range += 1,
        }
    }
    report
}

// ── Power-domain model ────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdState {
    On,
    Off,
    /// Status semantics not evidenced / not readable.
    Unknown,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdError {
    NotFound,
    /// Domain is `status = "disabled"` in the tree.
    Disabled,
    /// No transition primitive (SMC/cal-if/MMIO undecided).
    TransitionUnavailable,
    /// Gating off refused: no `power-down-ok`, or no gating
    /// evidence, or no primitive. Refcounts are unchanged.
    GatingRefused,
    UnbalancedPowerDown,
    /// Bounded status poll expired; success is never assumed.
    Timeout,
    /// The primitive refused the transition.
    PrimitiveRefused,
}

/// The PD transition primitive seam. Whether GS201 transitions
/// are SMC, ACPM, or MMIO is [unknown] (design §3); a real
/// implementation is that evidence lane. This trait speaks in
/// domains, not registers or SMC ids.
pub trait PdTransition: Send + Sync + core::fmt::Debug {
    fn power_on(&self, pd: &PdDesc) -> Result<(), PdError>;
    fn power_off(&self, pd: &PdDesc) -> Result<(), PdError>;
    fn status(&self, pd: &PdDesc) -> Result<PdState, PdError>;
}

/// The default primitive: none. Every transition refuses.
#[derive(Debug)]
pub struct NoTransition;

impl PdTransition for NoTransition {
    fn power_on(&self, _pd: &PdDesc) -> Result<(), PdError> {
        Err(PdError::TransitionUnavailable)
    }
    fn power_off(&self, _pd: &PdDesc) -> Result<(), PdError> {
        Err(PdError::TransitionUnavailable)
    }
    fn status(&self, _pd: &PdDesc) -> Result<PdState, PdError> {
        Err(PdError::TransitionUnavailable)
    }
}

/// Evidence legs for domain transitions (design D2/D6).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PdEvidence {
    /// The transition primitive and its status semantics are
    /// evidenced on silicon.
    pub primitive_evidenced: bool,
    /// Gating domains off is approved (plugged-in desktop
    /// lean is no gating until D2 exit).
    pub gating_approved: bool,
}

/// What power-up does when no primitive can prove the domain
/// is on.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PdPolicy {
    /// Refuse: a driver must not touch a block whose domain
    /// state is unknown (design §6).
    #[default]
    FailClosed,
    /// Record the bootloader-left-on assumption explicitly and
    /// proceed. The assumption stays queryable
    /// ([`PowerDomains::is_assumed_on`]) so it is visible when
    /// it breaks; power-down still refuses without gating
    /// evidence.
    AssumeBootloaderOn,
}

/// Bounded status poll: at most `max_polls` status reads,
/// timeout-as-error, never spin-unbounded, never assume
/// success. `max_polls == 0` skips polling (the primitive's
/// own return is the verdict).
pub fn poll_status(
    transition: &dyn PdTransition,
    pd: &PdDesc,
    want: PdState,
    max_polls: u32,
) -> Result<(), PdError> {
    for _ in 0..max_polls {
        if transition.status(pd)? == want {
            return Ok(());
        }
    }
    if max_polls == 0 {
        Ok(())
    } else {
        Err(PdError::Timeout)
    }
}

/// Refcounted power-domain tree (genpd shape). Power-up walks
/// parent-before-child, power-down reverse; a parent stays up
/// while any child holds it. Interior refcounts: consumers in
/// every domain share one tree.
#[derive(Debug)]
pub struct PowerDomains {
    domains: Vec<PdDesc>,
    policy: PdPolicy,
    counts: IrqSafeSpinLock<Vec<u32>>,
    assumed_on: IrqSafeSpinLock<Vec<bool>>,
}

impl PowerDomains {
    /// Build from a census. Parent indices must be in range
    /// and acyclic, or the tree is refused whole.
    pub fn new(domains: Vec<PdDesc>, policy: PdPolicy) -> Result<Self, DtError> {
        for (i, pd) in domains.iter().enumerate() {
            let mut cursor = pd.parent;
            let mut hops = 0usize;
            while let Some(parent) = cursor {
                if parent >= domains.len() || parent == i || hops > domains.len() {
                    return Err(DtError::BadPowerDomain);
                }
                hops += 1;
                cursor = domains[parent].parent;
            }
        }
        let len = domains.len();
        Ok(Self {
            domains,
            policy,
            counts: IrqSafeSpinLock::new(alloc::vec![0; len]),
            assumed_on: IrqSafeSpinLock::new(alloc::vec![false; len]),
        })
    }

    pub fn domains(&self) -> &[PdDesc] {
        &self.domains
    }

    pub fn policy(&self) -> PdPolicy {
        self.policy
    }

    pub fn index_of_name(&self, name: &str) -> Option<usize> {
        self.domains.iter().position(|d| d.name == name)
    }

    pub fn index_of_phandle(&self, phandle: u32) -> Option<usize> {
        self.domains.iter().position(|d| d.phandle == Some(phandle))
    }

    pub fn refcount(&self, index: usize) -> u32 {
        self.counts.lock().get(index).copied().unwrap_or(0)
    }

    pub fn is_assumed_on(&self, index: usize) -> bool {
        self.assumed_on.lock().get(index).copied().unwrap_or(false)
    }

    /// Root-to-domain chain (power-up order).
    fn chain(&self, index: usize) -> Result<Vec<usize>, PdError> {
        if index >= self.domains.len() {
            return Err(PdError::NotFound);
        }
        let mut chain = Vec::new();
        let mut cursor = Some(index);
        while let Some(i) = cursor {
            chain.push(i);
            cursor = self.domains[i].parent;
        }
        chain.reverse();
        Ok(chain)
    }

    /// Refcounted power-up of `index` and its ancestors,
    /// parent first. A domain already held is not
    /// re-transitioned. On failure, domains this call started
    /// are rolled back (refcount dropped, and powered off in
    /// reverse when they reach zero and a primitive exists);
    /// domains held before the call are untouched.
    pub fn power_up(
        &self,
        index: usize,
        transition: Option<&dyn PdTransition>,
        evidence: PdEvidence,
        max_polls: u32,
    ) -> Result<(), PdError> {
        let chain = self.chain(index)?;
        for &i in &chain {
            if !self.domains[i].status_ok {
                return Err(PdError::Disabled);
            }
        }
        let mut started: Vec<usize> = Vec::new();
        for &i in &chain {
            let held = self.counts.lock()[i] > 0;
            if !held {
                let result = self.start_one(i, transition, evidence, max_polls);
                if let Err(e) = result {
                    self.rollback(&started, transition, max_polls);
                    return Err(e);
                }
                started.push(i);
            }
            self.counts.lock()[i] += 1;
        }
        Ok(())
    }

    fn start_one(
        &self,
        index: usize,
        transition: Option<&dyn PdTransition>,
        evidence: PdEvidence,
        max_polls: u32,
    ) -> Result<(), PdError> {
        match transition {
            Some(primitive) if evidence.primitive_evidenced => {
                primitive.power_on(&self.domains[index])?;
                poll_status(primitive, &self.domains[index], PdState::On, max_polls)
            }
            _ => match self.policy {
                PdPolicy::FailClosed => Err(PdError::TransitionUnavailable),
                PdPolicy::AssumeBootloaderOn => {
                    self.assumed_on.lock()[index] = true;
                    Ok(())
                }
            },
        }
    }

    fn rollback(&self, started: &[usize], transition: Option<&dyn PdTransition>, max_polls: u32) {
        for &i in started.iter().rev() {
            let mut counts = self.counts.lock();
            counts[i] = counts[i].saturating_sub(1);
            let zero = counts[i] == 0;
            drop(counts);
            if zero {
                self.assumed_on.lock()[i] = false;
                if let Some(primitive) = transition {
                    // Best effort: the original error is the
                    // verdict the caller sees.
                    let _ = primitive.power_off(&self.domains[i]);
                    let _ = poll_status(primitive, &self.domains[i], PdState::Off, max_polls);
                }
            }
        }
    }

    /// Drop one power-up reference, child first. Domains
    /// reaching zero gate off only with `power-down-ok` +
    /// gating evidence + an evidenced primitive; otherwise
    /// the whole call refuses [`PdError::GatingRefused`] with
    /// refcounts unchanged, so a consumer never loses its
    /// reference to a refusal.
    pub fn power_down(
        &self,
        index: usize,
        transition: Option<&dyn PdTransition>,
        evidence: PdEvidence,
        max_polls: u32,
    ) -> Result<(), PdError> {
        let chain = self.chain(index)?;
        {
            let counts = self.counts.lock();
            if counts[index] == 0 {
                return Err(PdError::UnbalancedPowerDown);
            }
            // Pre-check gating for every domain this call
            // would take to zero, before mutating anything.
            for &i in &chain {
                if counts[i] == 1 {
                    let may_gate = self.domains[i].power_down_ok.is_some()
                        && evidence.gating_approved
                        && evidence.primitive_evidenced
                        && transition.is_some();
                    if !may_gate {
                        return Err(PdError::GatingRefused);
                    }
                }
            }
        }
        for &i in chain.iter().rev() {
            let zero = {
                let mut counts = self.counts.lock();
                counts[i] -= 1;
                counts[i] == 0
            };
            if zero {
                self.assumed_on.lock()[i] = false;
                // Pre-check proved a primitive exists here.
                if let Some(primitive) = transition {
                    primitive.power_off(&self.domains[i])?;
                    poll_status(primitive, &self.domains[i], PdState::Off, max_polls)?;
                }
            }
        }
        Ok(())
    }
}

// ── DT binding ────────────────────────────────────────────────────

struct BoundPower {
    census: Census,
    domains: Arc<PowerDomains>,
    report: RegisterReport,
}

static BOUND: IrqSafeSpinLock<Option<BoundPower>> = IrqSafeSpinLock::new(None);

/// The bound census, once a PMIC/PD node has probed.
pub fn bound_census() -> Option<Census> {
    BOUND.lock().as_ref().map(|b| b.census.clone())
}

/// The bound power-domain tree (fail-closed policy), once
/// probed.
pub fn bound_domains() -> Option<Arc<PowerDomains>> {
    BOUND.lock().as_ref().map(|b| b.domains.clone())
}

/// Rail registration report from probe.
pub fn bound_report() -> Option<RegisterReport> {
    BOUND.lock().as_ref().map(|b| b.report)
}

/// Register the DT matches. The Stage::Device walk binds the
/// PMIC MFD and exynos-pd nodes; the first probe censuses the
/// whole tree, registers locked rails (no transport, no
/// evidence — bootloader state untouched, no MMIO claim, no
/// IRQ), and builds the fail-closed domain tree. Later probes
/// are no-ops. On a tree without these nodes nothing binds.
/// Note: claiming the MFD node means a future S2MP GPIO/RTC/key
/// driver merges into this probe rather than matching the same
/// node twice.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-pmic",
        compatible: &[COMPATIBLE_S2MPG12, COMPATIBLE_S2MPG13],
        probe: dt_probe,
    });
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-pd",
        compatible: &[COMPATIBLE_EXYNOS_PD],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), narf_bus::ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let census = parse_dt(blob).map_err(|e| match e {
        DtError::NotGs201Power => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    let report = register_rails(&census, Evidence::default(), production_transport());
    let domains = PowerDomains::new(census.power_domains.clone(), PdPolicy::FailClosed)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mismatches = census.check_panther_census();
    let _ = writeln!(
        narf_console::Writer,
        "  gs201-power: {} PMIC(s), {} rails ({} always-on, {} boot-on, {} locked, {} registered), \
         {} power domains; bootloader rails untouched{}",
        census.pmics.len(),
        census.rails.len(),
        census.always_on(),
        census.boot_on(),
        report.locked,
        report.registered,
        census.power_domains.len(),
        if mismatches.is_empty() {
            ""
        } else {
            " (census differs from panther evidence)"
        },
    );
    let mut bound = BOUND.lock();
    if bound.is_none() {
        *bound = Some(BoundPower {
            census,
            domains: Arc::new(domains),
            report,
        });
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_power_tests.rs"]
mod tests;
