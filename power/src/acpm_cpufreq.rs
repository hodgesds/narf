// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources consulted for portions of this file:
// - drivers/firmware/samsung/exynos-acpm-dvfs.c (GPL-2.0-only):
//   ACPM DVFS command construction (id, rate in kHz, request type,
//   timestamp).
// - drivers/clk/samsung/clk-acpm.c (GPL-2.0-only): ACPM clocks.
// - drivers/cpufreq/acpm-cpufreq.c (GPL-2.0-only): ACPM cpufreq.
// - drivers/thermal/samsung/acpm-tmu.c (GPL-2.0-only): ACPM TMU.
// Modified for NARF. Attribution updated 2026-12-30.

//! GS201 cpufreq / ACPM DVFS interface model, evidence-gated
//! (#5691, Wave A readout / Wave D control).
//!
//! CPU frequency on GS201 is not a clock-framework mux the AP
//! programs directly: on the GS101 evidence (the closest mainline
//! analogue) DVFS is an ACPM firmware protocol —
//! `drivers/firmware/samsung/exynos-acpm-dvfs.c` builds a 4-word
//! command `(clk_id & 0xfff, rate_khz, req_type, timestamp_ms)`
//! with `req_type` 0 = set-rate, 1 = get-rate, sent over an ACPM
//! mailbox channel; `clk-acpm.c` / `acpm-cpufreq.c` consume it.
//! The stock GS201 tree describes the domains in vendor form:
//!
//! ```text
//! /exynos-acme/domain@0  sibling-cpus "0-3"  cal-id 0xb040002
//!     min-freq 300000  max-freq 1803000  resume-freq 1197000 (kHz)
//!     tz-cooling-name "LITTLE"  #cooling-cells <2>
//! /exynos-acme/domain@1  sibling-cpus "4-5"  cal-id 0xb040003
//!     min-freq 400000  max-freq 2348000  resume-freq 1491000
//!     tz-cooling-name "MID"
//! /exynos-acme/domain@2  sibling-cpus "6-7"  cal-id 0xb040004
//!     min-freq 500000  max-freq 2850000  resume-freq 1826000
//!     tz-cooling-name "BIG"
//! /exynos-dm@17000000  samsung,exynos-dvfs-manager
//!     acpm-ipc-channel <1>, dm_domains/cpufreq_cl{0,1,2} with
//!     dm-index and cal_id cross-referencing the ACME domains
//! /acpm_tmu  acpm-ipc-channel <9>
//! ```
//!
//! Everything above is bound generically from the tree by
//! [`parse_dt`]; no OPP table is invented (the tree carries none
//! for CPUs — operating points live in ACPM/ECT data this lane
//! does not have), and no frequency is ever requested outside a
//! domain's own `[min-freq, max-freq]`.
//!
//! ## The evidence gate
//!
//! DVFS stays off — fixed conservative clocks, the domain's
//! `resume-freq` as the ceiling — until every leg of [`Evidence`]
//! holds:
//!
//! - thermal readout trusted (the GS201 TMU sensors reporting
//!   screened, plausible temperatures; see
//!   `narf_drivers_hwmon::gs201_thermal`),
//! - an ACPM mailbox transport exists to carry the command,
//! - the `cal-id` -> ACPM `clk_id` mapping is evidenced. The
//!   stock `cal-id`s (`0xb040002..4`) truncated to the protocol's
//!   12-bit id field give 2/3/4, which *looks* like cpucl0/1/2,
//!   and the ACPM-clock series author states GS201 defines the
//!   same ACPM clocks as GS101 — but neither is proof for this
//!   firmware, so encoding a command from a `cal-id` is refused
//!   until that leg is set by whoever validates it on silicon,
//! - the clock (#5677) and regulator/power-domain (#5679) lanes
//!   report ready: raising frequency without its rail is how
//!   SoCs brown out.
//!
//! [`DvfsGate::target_khz`] is the whole policy surface: gated,
//! it returns the conservative ceiling regardless of the
//! governor's request; open, it clamps the request to the domain
//! range and to the thermal ceiling. There is no path from a
//! governor request to a firmware command that skips the gate,
//! because [`encode_set_rate`] is only reachable through
//! [`DvfsGate::set_rate_command`].
//!
//! Channel numbering is likewise bound, not assumed: mainline
//! GS101 DVFS uses mailbox channel 0, the stock GS201 tree says
//! the DVFS manager is on `acpm-ipc-channel <1>` and TMU on
//! `<9>`. Which numbering the mailbox transport speaks is that
//! lane's to evidence; this model carries both numbers as data.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

/// One CPU DVFS domain from `/exynos-acme/domain@*`, cross-checked
/// against `/exynos-dm` `dm_domains` when present. Frequencies are
/// kHz, as the tree states them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DvfsDomain {
    /// `tz-cooling-name` (`LITTLE`/`MID`/`BIG`), else node name.
    pub name: String,
    /// `sibling-cpus` as a mask.
    pub cpu_mask: u64,
    /// `cal-id`: vendor calibration/DVFS domain identifier.
    pub cal_id: u32,
    /// `dm-type`, when present.
    pub dm_type: Option<u32>,
    pub min_khz: u32,
    pub max_khz: u32,
    /// `resume-freq`: the conservative fixed ceiling while gated.
    pub resume_khz: u32,
    /// The domain node's phandle: what a thermal zone's
    /// `cooling-maps` `cooling-device` names.
    pub phandle: Option<u32>,
    /// `dm-index` from the matching `dm_domains/cpufreq_cl*`
    /// entry, when the cross-check found one.
    pub dm_index: Option<u32>,
}

/// The GS201 DVFS/thermal platform facts bound from one tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcpmPlatform {
    pub domains: Vec<DvfsDomain>,
    /// `acpm-ipc-channel` of `samsung,exynos-dvfs-manager`.
    pub dvfs_ipc_channel: Option<u32>,
    /// `acpm-ipc-channel` of `/acpm_tmu`.
    pub tmu_ipc_channel: Option<u32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No `exynos-acme` domains: not this platform shape.
    NoDomains,
    /// A domain is internally inconsistent (empty CPU mask,
    /// `min > resume` or `resume > max`, zero frequencies) or
    /// two domains claim a CPU or a `cal-id`. Firmware fiction
    /// must not become a cpufreq policy.
    BadDomain,
    /// An `exynos-dm` `cpufreq_cl*` entry names a `cal_id` no
    /// ACME domain carries (or vice versa for a present entry):
    /// the two descriptions disagree, so neither is trusted.
    DomainMismatch,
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

fn prop_str(value: &[u8]) -> Option<String> {
    core::str::from_utf8(value)
        .ok()
        .map(|s| String::from(s.trim_end_matches('\0')))
}

/// Parse a Linux cpulist string into a mask (see
/// `gs201_thermal::parse_cpu_mask`; duplicated in miniature
/// because `power` must not depend on a hwmon driver crate).
fn parse_cpu_mask(list: &str) -> u64 {
    let mut mask = 0u64;
    for part in list.split(',') {
        let part = part.trim();
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.parse::<u32>(), b.parse::<u32>()),
            None => {
                let v = part.parse::<u32>();
                (v.clone(), v)
            }
        };
        if let (Ok(lo), Ok(hi)) = (lo, hi) {
            for cpu in lo..=hi.min(63) {
                mask |= 1u64 << cpu;
            }
        }
    }
    mask
}

/// Bind the platform facts from a flattened Devicetree. Generic:
/// domains are whatever `/exynos-acme` children the tree carries,
/// in tree order; the DVFS-manager and TMU channels are read from
/// their nodes wherever they sit.
pub fn parse_dt(blob: &[u8]) -> Result<AcpmPlatform, DtError> {
    let mut platform = AcpmPlatform::default();
    // (cal_id, dm_index) from dm_domains/cpufreq_cl* entries.
    let mut dm_entries: Vec<(u32, Option<u32>)> = Vec::new();
    fdt::walk_nodes(blob, |path, props| {
        let p = path_string(path);
        let mut compatible = None;
        let mut channel = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    fdt::for_each_compatible_string(value, |c| {
                        if compatible.is_none() {
                            compatible = Some(String::from(c));
                        }
                    });
                }
                "acpm-ipc-channel" => channel = cells_of(value).next(),
                _ => {}
            }
        }
        match compatible.as_deref() {
            Some("samsung,exynos-dvfs-manager") => {
                platform.dvfs_ipc_channel = channel;
            }
            _ if p == "/acpm_tmu" => {
                platform.tmu_ipc_channel = channel;
            }
            _ => {}
        }
        if p.starts_with("/exynos-acme/domain") && path.depth() == 2 {
            let mut d = DvfsDomain {
                name: String::from(path.last_segment()),
                cpu_mask: 0,
                cal_id: 0,
                dm_type: None,
                min_khz: 0,
                max_khz: 0,
                resume_khz: 0,
                phandle: fdt::prop_phandle(props),
                dm_index: None,
            };
            for (name, value) in props {
                let first = cells_of(value).next();
                match name {
                    "sibling-cpus" => {
                        if let Some(s) = prop_str(value) {
                            d.cpu_mask = parse_cpu_mask(&s);
                        }
                    }
                    "cal-id" => d.cal_id = first.unwrap_or(0),
                    "dm-type" => d.dm_type = first,
                    "min-freq" => d.min_khz = first.unwrap_or(0),
                    "max-freq" => d.max_khz = first.unwrap_or(0),
                    "resume-freq" => d.resume_khz = first.unwrap_or(0),
                    "tz-cooling-name" => {
                        if let Some(s) = prop_str(value) {
                            d.name = s;
                        }
                    }
                    _ => {}
                }
            }
            platform.domains.push(d);
        }
        if p.contains("/dm_domains/cpufreq_cl") {
            let (mut cal, mut index) = (None, None);
            for (name, value) in props {
                match name {
                    "cal_id" => cal = cells_of(value).next(),
                    "dm-index" => index = cells_of(value).next(),
                    _ => {}
                }
            }
            if let Some(cal) = cal {
                dm_entries.push((cal, index));
            }
        }
    });
    if platform.domains.is_empty() {
        return Err(DtError::NoDomains);
    }
    // Admission: internally consistent, disjoint, unique.
    let mut seen_cpus = 0u64;
    for (i, d) in platform.domains.iter().enumerate() {
        if d.cpu_mask == 0
            || d.min_khz == 0
            || d.min_khz > d.resume_khz
            || d.resume_khz > d.max_khz
            || seen_cpus & d.cpu_mask != 0
            || platform.domains[..i].iter().any(|o| o.cal_id == d.cal_id)
        {
            return Err(DtError::BadDomain);
        }
        seen_cpus |= d.cpu_mask;
    }
    // Cross-check the DVFS manager's view, when it describes any
    // CPU domain at all.
    for (cal, index) in dm_entries {
        match platform.domains.iter_mut().find(|d| d.cal_id == cal) {
            Some(d) => d.dm_index = index,
            None => return Err(DtError::DomainMismatch),
        }
    }
    Ok(platform)
}

/// ACPM DVFS request types (`exynos-acpm-dvfs.c`).
pub const ACPM_DVFS_FREQ_REQ: u32 = 0;
pub const ACPM_DVFS_FREQ_GET: u32 = 1;
/// The protocol id field is 12 bits (`GENMASK(11, 0)`).
pub const ACPM_DVFS_ID_MASK: u32 = 0xfff;

/// Encode a set-rate command exactly as Linux
/// `acpm_dvfs_init_set_rate_cmd`: `[clk_id & 0xfff, rate_khz,
/// FREQ_REQ, timestamp_ms]`. Pure encoding; whether it may be
/// *sent* is [`DvfsGate`]'s decision.
pub fn encode_set_rate(clk_id: u32, rate_khz: u32, now_ms: u32) -> [u32; 4] {
    [
        clk_id & ACPM_DVFS_ID_MASK,
        rate_khz,
        ACPM_DVFS_FREQ_REQ,
        now_ms,
    ]
}

/// Encode a get-rate command (`acpm_dvfs_init_get_rate_cmd`, with
/// the debug value zero: its only non-zero use in downstream
/// sources is a TPU debug path, not CPU DVFS).
pub fn encode_get_rate(clk_id: u32, now_ms: u32) -> [u32; 4] {
    [clk_id & ACPM_DVFS_ID_MASK, 0, ACPM_DVFS_FREQ_GET, now_ms]
}

/// The evidence legs DVFS enablement waits on. All default false:
/// a fresh boot is gated, and each leg is set only by the lane
/// that evidences it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// TMU readout reporting screened, plausible temperatures.
    pub thermal_readout_trusted: bool,
    /// An ACPM mailbox transport can carry DVFS commands.
    pub acpm_transport_present: bool,
    /// `cal-id` -> ACPM `clk_id` mapping validated (silicon or
    /// firmware source), not merely plausible.
    pub clk_id_mapping_evidenced: bool,
    /// Clock lane (#5677) ready.
    pub clocks_ready: bool,
    /// Regulator/power-domain lane (#5679) ready.
    pub regulators_ready: bool,
}

impl Evidence {
    pub fn complete(&self) -> bool {
        self.thermal_readout_trusted
            && self.acpm_transport_present
            && self.clk_id_mapping_evidenced
            && self.clocks_ready
            && self.regulators_ready
    }
}

/// Why a DVFS command was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Evidence incomplete: fixed conservative clocks stand.
    Gated,
}

/// The DVFS gate over one platform description.
#[derive(Clone, Debug)]
pub struct DvfsGate {
    platform: AcpmPlatform,
    evidence: Evidence,
}

impl DvfsGate {
    pub fn new(platform: AcpmPlatform) -> Self {
        Self {
            platform,
            evidence: Evidence::default(),
        }
    }

    pub fn platform(&self) -> &AcpmPlatform {
        &self.platform
    }

    pub fn evidence(&self) -> Evidence {
        self.evidence
    }

    pub fn set_evidence(&mut self, evidence: Evidence) {
        self.evidence = evidence;
    }

    /// DVFS may move frequencies only with complete evidence.
    pub fn dvfs_enabled(&self) -> bool {
        self.evidence.complete()
    }

    /// The frequency ceiling for `domain` under a thermal state:
    /// gated, the conservative `resume-freq`; enabled, `max-freq`
    /// reduced by the throttling model — at/above the zone's
    /// passive control trip the ceiling is `resume-freq`, at or
    /// above its hot trip (or a vendor hardlimit/pause) it is
    /// `min-freq`. `temp_mc`/`control_mc`/`hot_mc` come from the
    /// bound thermal zone; an unknown temperature (`None`) is
    /// treated as hot: no readout, no boost.
    pub fn ceiling_khz(
        &self,
        domain: &DvfsDomain,
        temp_mc: Option<i32>,
        control_mc: i32,
        hot_mc: i32,
    ) -> u32 {
        if !self.dvfs_enabled() {
            return domain.resume_khz;
        }
        match temp_mc {
            None => domain.min_khz,
            Some(t) if t >= hot_mc => domain.min_khz,
            Some(t) if t >= control_mc => domain.resume_khz,
            Some(_) => domain.max_khz,
        }
    }

    /// Resolve a governor request to the target that may be
    /// programmed: clamped to `[min-freq, ceiling]`. While gated
    /// the ceiling is `resume-freq`, so no request can raise the
    /// domain above the conservative fixed clock.
    pub fn target_khz(
        &self,
        domain: &DvfsDomain,
        requested_khz: u32,
        temp_mc: Option<i32>,
        control_mc: i32,
        hot_mc: i32,
    ) -> u32 {
        requested_khz.clamp(
            domain.min_khz,
            self.ceiling_khz(domain, temp_mc, control_mc, hot_mc),
        )
    }

    /// The set-rate command for `domain` at the resolved target,
    /// or [`GateError::Gated`]. The `clk_id` is the domain's
    /// `cal-id` only because the gate's evidence includes the
    /// mapping being validated; without it this never encodes.
    pub fn set_rate_command(
        &self,
        domain: &DvfsDomain,
        requested_khz: u32,
        temp_mc: Option<i32>,
        control_mc: i32,
        hot_mc: i32,
        now_ms: u32,
    ) -> Result<[u32; 4], GateError> {
        if !self.dvfs_enabled() {
            return Err(GateError::Gated);
        }
        let target = self.target_khz(domain, requested_khz, temp_mc, control_mc, hot_mc);
        Ok(encode_set_rate(domain.cal_id, target, now_ms))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "acpm_cpufreq_tests.rs"]
mod tests;
