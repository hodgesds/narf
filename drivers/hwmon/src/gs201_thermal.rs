// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources consulted for portions of this file:
// - drivers/thermal/samsung/acpm-tmu.c (GPL-2.0-only), GS101 ACPM TMU:
//   hybrid AP/ACPM model, temperature acquisition delegated to ACPM
//   firmware over IPC, AP MMIO restricted to interrupt-pending regs.
// - drivers/firmware/samsung/exynos-acpm-tmu.c (GPL-2.0-only).
// - Documentation/devicetree/bindings/thermal/google,gs101-tmu-top.yaml.
// Modified for NARF. Attribution updated 2026-12-30.

//! GS201 (Pixel 7 / panther) thermal sensors: readout first (#5691).
//!
//! The stock GS201 Devicetree (parsed from the factory image in the
//! M0 audit, `~/workspace/pixel7-m0/`) describes seven logical TMU
//! sensors, each its own node, sharing two register windows:
//!
//! ```text
//! BIG@100A0000    samsung,gs201-tmu-v2  id 0  irq SPI 0x321
//! MID@100A0000    samsung,gs201-tmu-v2  id 1  irq SPI 0x321
//! LITTLE@100A0000 samsung,gs201-tmu-v2  id 2  irq SPI 0x321
//! G3D@100B0000    samsung,gs201-tmu-v2  id 3  irq SPI 0x322
//! ISP@100A0000    samsung,gs201-tmu-v2  id 4  irq SPI 0x321
//! TPU@100B0000    samsung,gs201-tmu-v2  id 5  irq SPI 0x322
//! AUR@100B0000    samsung,gs201-tmu-v2  id 6  irq SPI 0x322
//! ```
//!
//! (`reg` size `0x800`, `#thermal-sensor-cells = <0>`, plus vendor
//! policy properties: `pause_threshold`/`resume_threshold` in whole
//! degrees C with `pause_cpus`, `hardlimit_threshold` /
//! `hardlimit_clr_threshold`, `polling_delay_on`,
//! `sustainable_power` and the `use-pi-thermal` gains.) Each sensor
//! is named by exactly one `/thermal-zones` child (`BIG_THERMAL`,
//! `MID_THERMAL`, ...; trips from a -20 C cold trip through a 95 C
//! passive control trip to a 120 C hot trip, `cooling-maps` binding
//! the control trip to the matching `exynos-acme` cpufreq domain),
//! so [`crate::thermal_of`] binds the zones once this driver
//! registers each sensor as a hwmon temperature channel.
//!
//! ## Readout is ACPM firmware's, not MMIO's
//!
//! Mainline Linux has no GS201 TMU driver; the closest evidence is
//! the GS101 ACPM TMU (`drivers/thermal/samsung/acpm-tmu.c`): a
//! hybrid model where ACPM firmware owns sensor initialisation,
//! threshold configuration and temperature acquisition over the
//! ACPM IPC protocol, and the AP's direct MMIO access is restricted
//! to the interrupt-pending registers. The stock GS201 tree agrees
//! in shape: an `/acpm_tmu` node carrying `acpm-ipc-channel = <9>`
//! beside the `google,gs-acpm-ipc` mailbox node. No register in the
//! TMU window is therefore read for temperature here, and no
//! GS101 register offset (e.g. its `INTPEND(i) = i*0x50 + 0xf8`) is
//! assumed to hold on GS201: that equivalence is unproven and is
//! silicon work, disclosed as such.
//!
//! Temperature consequently arrives through the [`AcpmTmuTransport`]
//! seam, in whole degrees C as the GS101 ACPM protocol returns it
//! (Linux multiplies by 1000 for the thermal core). The ACPM
//! mailbox transport model exists (#5730), and probe now wires
//! [`SeamTmuTransport`] over the bound census on the channel the
//! tree states for `/acpm_tmu` — but with [`UnprovenEncoding`],
//! no installed transport, and an encoding-unproven seam, so
//! readout stays *unresolved*: `read_temp` returns `None`,
//! exactly as an unconverted BCM sensor does, and the probe log
//! says so. A fabricated temperature would be worse
//! than none: the cpufreq evidence gate in
//! `narf_power::acpm_cpufreq` keys DVFS enablement on trusted
//! readout, and it must never open on invented data.
//!
//! ## What is modelled now
//!
//! - Generic DT binding of every `samsung,gs201-tmu-v2` node
//!   (address, IRQ, id, name, vendor thresholds, pause CPU mask,
//!   polling, sustainable power, PI gains) — nothing panther-
//!   hardcoded beyond the compatible string.
//! - The shared-window claim: several logical sensors share one
//!   TMU-top window, so the first sensor to probe claims and
//!   reserves that window for this driver (`claim_mmio`, held for
//!   good) and its siblings reuse the claimed region. The window
//!   is never mapped unreserved, and no other driver can claim
//!   any part of it meanwhile.
//! - Trip/threshold evaluation with hysteresis over the parsed
//!   vendor thresholds ([`Gs201Tmu::evaluate`]): the throttling
//!   model the cpufreq ceiling consumes. Policy, not hardware
//!   fact, and labelled so.
//! - Plausibility screening of ACPM readings ([`screen_temp_mc`]):
//!   a reading outside the zone's own trip span (cold..hot, with
//!   margin) is not trusted.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

/// `of_match_table` rows this driver claims. Only the stock GS201
/// compatible: the mainline GS101 binding (`google,gs101-tmu-top`,
/// `#thermal-sensor-cells = <1>`, one node for all clusters) is a
/// different shape and is evidence for the ACPM model, not a node
/// this driver silently accepts.
pub const DT_COMPATIBLE: [&str; 1] = ["samsung,gs201-tmu-v2"];

/// One parsed `samsung,gs201-tmu-v2` node. Temperatures from the
/// vendor properties are whole degrees C in the tree; they are
/// stored here in millidegrees to match the thermal core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtTmu {
    /// `reg`, translated to a CPU physical address.
    pub reg: u64,
    pub reg_size: u64,
    /// First `interrupts` cell triple `(type, number, flags)` as
    /// written; GIC SPI numbers stay as the tree states them.
    pub interrupt: Option<(u32, u32, u32)>,
    /// `tmu_name` (`BIG`, `MID`, ...), else the node name.
    pub name: String,
    /// `id`: the logical sensor id the ACPM protocol addresses.
    pub id: u32,
    /// The node's phandle: what a zone's `thermal-sensors` names.
    pub phandle: Option<u32>,
    /// `pause_threshold` (mC): at/above it, `pause_cpus` park.
    pub pause_mc: Option<i32>,
    /// `resume_threshold` (mC): paused CPUs resume below it.
    pub resume_mc: Option<i32>,
    /// `pause_cpus` as a CPU mask (`"6-7"` -> bits 6 and 7).
    pub pause_cpu_mask: u64,
    /// `hardlimit_threshold` (mC): deepest cooling state.
    pub hardlimit_mc: Option<i32>,
    /// `hardlimit_clr_threshold` (mC): hardlimit clears below it.
    pub hardlimit_clr_mc: Option<i32>,
    /// `polling_delay_on` (ms), the vendor poll cadence.
    pub polling_delay_on_ms: Option<u32>,
    /// `sustainable_power` (mW) for the power-allocator governor.
    pub sustainable_power_mw: Option<u32>,
    /// `use-pi-thermal` gains `(k_po, k_pu, k_i)`, when present.
    pub pi_gains: Option<(u32, u32, u32)>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    /// `#thermal-sensor-cells` is not `<0>`: a different binding
    /// shape (e.g. the GS101 one-node form), refused rather than
    /// misbound.
    BadSensorCells,
    /// No `id`: the ACPM protocol addresses sensors by id, and
    /// guessing one from node order would read the wrong cluster.
    MissingId,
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

/// Parse a Linux cpulist string (`"6-7"`, `"0-3,6"`, `"4"`) into a
/// mask. Malformed input yields the mask accumulated so far with
/// the bad element skipped: `pause_cpus` is policy data, and a
/// typo there must not fail the sensor probe.
pub fn parse_cpu_mask(list: &str) -> u64 {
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
                if cpu < 64 {
                    mask |= 1u64 << cpu;
                }
            }
        }
    }
    mask
}

/// Parse the sensor node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtTmu, DtError> {
    let mut found: Option<Result<DtTmu, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || path_string(node_path) != path {
            return;
        }
        found = Some(parse_props(path, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    path: &str,
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtTmu, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut interrupt = None;
    let mut name = None;
    let mut id = None;
    let mut sensor_cells = None;
    let mut pause = None;
    let mut resume = None;
    let mut pause_cpus = None;
    let mut hardlimit = None;
    let mut hardlimit_clr = None;
    let mut polling = None;
    let mut sustainable = None;
    let (mut k_po, mut k_pu, mut k_i) = (None, None, None);
    for (prop, value) in props {
        let first = cells_of(value).next();
        match prop {
            "compatible" => {
                fdt::for_each_compatible_string(value, |c| {
                    ours |= DT_COMPATIBLE.contains(&c);
                });
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => {
                let mut it = cells_of(value);
                if let (Some(t), Some(n), Some(f)) = (it.next(), it.next(), it.next()) {
                    interrupt = Some((t, n, f));
                }
            }
            "tmu_name" => {
                name = core::str::from_utf8(value)
                    .ok()
                    .map(|s| String::from(s.trim_end_matches('\0')));
            }
            "id" => id = first,
            "#thermal-sensor-cells" => sensor_cells = first,
            // Vendor thresholds are whole degrees C.
            "pause_threshold" => pause = first.map(|v| v as i32 * 1000),
            "resume_threshold" => resume = first.map(|v| v as i32 * 1000),
            "pause_cpus" => {
                pause_cpus = core::str::from_utf8(value)
                    .ok()
                    .map(|s| parse_cpu_mask(s.trim_end_matches('\0')));
            }
            "hardlimit_threshold" => hardlimit = first.map(|v| v as i32 * 1000),
            "hardlimit_clr_threshold" => hardlimit_clr = first.map(|v| v as i32 * 1000),
            "polling_delay_on" => polling = first,
            "sustainable_power" => sustainable = first,
            "k_po" => k_po = first,
            "k_pu" => k_pu = first,
            "k_i" => k_i = first,
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    if sensor_cells != Some(0) {
        return Err(DtError::BadSensorCells);
    }
    let (reg, reg_size) = reg.filter(|(_, size)| *size >= 4).ok_or(DtError::BadReg)?;
    let id = id.ok_or(DtError::MissingId)?;
    let name = name.unwrap_or_else(|| {
        String::from(
            path.rsplit('/')
                .next()
                .unwrap_or(path)
                .split('@')
                .next()
                .unwrap_or(path),
        )
    });
    Ok(DtTmu {
        reg,
        reg_size,
        interrupt,
        name,
        id,
        phandle: fdt::prop_phandle(props),
        pause_mc: pause,
        resume_mc: resume,
        pause_cpu_mask: pause_cpus.unwrap_or(0),
        hardlimit_mc: hardlimit,
        hardlimit_clr_mc: hardlimit_clr,
        polling_delay_on_ms: polling,
        sustainable_power_mw: sustainable,
        pi_gains: match (k_po, k_pu, k_i) {
            (Some(a), Some(b), Some(c)) => Some((a, b, c)),
            _ => None,
        },
    })
}

/// The ACPM TMU transport seam. Whole degrees C, as the GS101
/// ACPM protocol returns (`acpm_tmu_get_temp` multiplies by 1000);
/// `None` is a failed or refused read, never a guess.
pub trait AcpmTmuTransport: Send + Sync + core::fmt::Debug {
    fn read_temp_deg(&self, sensor_id: u32) -> Option<i32>;
}

/// No transport: readout unresolved, disclosed at probe.
#[derive(Debug)]
pub struct NoTransport;

impl AcpmTmuTransport for NoTransport {
    fn read_temp_deg(&self, _sensor_id: u32) -> Option<i32> {
        None
    }
}

/// TMU-over-ACPM message encoding: sensor id to
/// [`narf_drivers_platform::gs201_acpm::AcpmMessage`] and
/// back to whole degrees C. Owned by whoever evidences
/// the GS201 encoding; the GS101 command layout is not
/// assumed to hold here, so the production implementation
/// is [`UnprovenEncoding`] and no command word is invented.
pub trait TmuEncoding: Send + Sync + core::fmt::Debug {
    fn encode_read_temp(
        &self,
        sensor_id: u32,
    ) -> Option<narf_drivers_platform::gs201_acpm::AcpmMessage>;
    fn decode_read_temp(
        &self,
        sensor_id: u32,
        response: &narf_drivers_platform::gs201_acpm::AcpmResponse,
    ) -> Option<i32>;
}

/// No evidenced encoding: readout refuses before a
/// message exists.
#[derive(Debug)]
pub struct UnprovenEncoding;

impl TmuEncoding for UnprovenEncoding {
    fn encode_read_temp(
        &self,
        _sensor_id: u32,
    ) -> Option<narf_drivers_platform::gs201_acpm::AcpmMessage> {
        None
    }
    fn decode_read_temp(
        &self,
        _sensor_id: u32,
        _response: &narf_drivers_platform::gs201_acpm::AcpmResponse,
    ) -> Option<i32> {
        None
    }
}

/// [`AcpmTmuTransport`] over the `gs201_acpm` seam, on
/// the channel the tree states for `/acpm_tmu`. Any
/// refusal or failure is `None` — unresolved readout,
/// never a fabricated temperature for the DVFS gate.
pub struct SeamTmuTransport<T, E>
where
    T: narf_drivers_platform::gs201_acpm::AcpmTransport,
    E: TmuEncoding,
{
    seam: narf_drivers_platform::gs201_acpm::AcpmSeam<T>,
    encoding: E,
    channel: u32,
}

impl<T, E> core::fmt::Debug for SeamTmuTransport<T, E>
where
    T: narf_drivers_platform::gs201_acpm::AcpmTransport,
    E: TmuEncoding,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeamTmuTransport")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

impl<T, E> SeamTmuTransport<T, E>
where
    T: narf_drivers_platform::gs201_acpm::AcpmTransport,
    E: TmuEncoding,
{
    pub fn new(
        seam: narf_drivers_platform::gs201_acpm::AcpmSeam<T>,
        encoding: E,
        channel: u32,
    ) -> Self {
        Self {
            seam,
            encoding,
            channel,
        }
    }
}

impl<T, E> AcpmTmuTransport for SeamTmuTransport<T, E>
where
    T: narf_drivers_platform::gs201_acpm::AcpmTransport,
    E: TmuEncoding,
{
    fn read_temp_deg(&self, sensor_id: u32) -> Option<i32> {
        let message = self.encoding.encode_read_temp(sensor_id)?;
        let response = self.seam.send(self.channel, &message).ok()?;
        self.encoding.decode_read_temp(sensor_id, &response)
    }
}

/// Production transport shape for probe: the seam adapter
/// when the ACPM census bound and states an `/acpm_tmu`
/// channel (encoding unproven, no transport — readout
/// stays unresolved), else [`NoTransport`]. The channel
/// comes from the census, never a hardcoded 9.
#[derive(Debug)]
pub enum ProductionTransport {
    Seam(SeamTmuTransport<narf_drivers_platform::gs201_acpm::NoTransport, UnprovenEncoding>),
    None(NoTransport),
}

impl AcpmTmuTransport for ProductionTransport {
    fn read_temp_deg(&self, sensor_id: u32) -> Option<i32> {
        match self {
            Self::Seam(transport) => transport.read_temp_deg(sensor_id),
            Self::None(transport) => transport.read_temp_deg(sensor_id),
        }
    }
}

impl ProductionTransport {
    /// Bind from the ACPM census, when it has probed.
    /// Returns the transport and the stated TMU channel.
    pub fn from_bound_census() -> (Self, Option<u32>) {
        let Some(census) = narf_drivers_platform::gs201_acpm::bound() else {
            return (Self::None(NoTransport), None);
        };
        let channel = census
            .channels
            .iter()
            .find(|use_| use_.path == "/acpm_tmu")
            .map(|use_| use_.channel);
        match channel {
            Some(channel) => {
                let seam = narf_drivers_platform::gs201_acpm::AcpmSeam::new(census, None, false);
                (
                    Self::Seam(SeamTmuTransport::new(seam, UnprovenEncoding, channel)),
                    Some(channel),
                )
            }
            None => (Self::None(NoTransport), None),
        }
    }
}

/// Screen an ACPM reading (mC) against the zone's own trip span:
/// below the cold trip or above the hot trip by more than
/// `margin_mc` it is firmware fiction, not a temperature, and the
/// caller must not feed it to a zone or a DVFS gate. `None` bounds
/// leave that side unscreened.
pub fn screen_temp_mc(temp_mc: i32, cold_mc: Option<i32>, hot_mc: Option<i32>) -> Option<i32> {
    const MARGIN_MC: i32 = 20_000;
    if let Some(cold) = cold_mc {
        if temp_mc < cold.saturating_sub(MARGIN_MC) {
            return None;
        }
    }
    if let Some(hot) = hot_mc {
        if temp_mc > hot.saturating_add(MARGIN_MC) {
            return None;
        }
    }
    Some(temp_mc)
}

/// Throttling state from the vendor thresholds, with the
/// hysteresis the tree itself states (`resume_threshold` below
/// `pause_threshold`, `hardlimit_clr_threshold` below
/// `hardlimit_threshold`). This is NARF's policy model over DT
/// data, not a claim about vendor firmware behaviour.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThrottleState {
    /// Below every threshold.
    Normal,
    /// At/above `hardlimit_threshold`: deepest cooling.
    HardLimit,
    /// At/above `pause_threshold`: park `pause_cpu_mask`.
    PauseCpus,
}

impl DtTmu {
    /// Evaluate `temp_mc` against the thresholds, given the
    /// previous state for hysteresis. Pause outranks hardlimit
    /// (on the stock tree pause is 115 C, hardlimit 105 C).
    pub fn evaluate(&self, temp_mc: i32, prev: ThrottleState) -> ThrottleState {
        if let Some(pause) = self.pause_mc {
            let resume = self.resume_mc.unwrap_or(pause);
            if temp_mc >= pause || (prev == ThrottleState::PauseCpus && temp_mc >= resume) {
                return ThrottleState::PauseCpus;
            }
        }
        if let Some(hard) = self.hardlimit_mc {
            let clr = self.hardlimit_clr_mc.unwrap_or(hard);
            if temp_mc >= hard || (prev == ThrottleState::HardLimit && temp_mc >= clr) {
                return ThrottleState::HardLimit;
            }
        }
        ThrottleState::Normal
    }
}

/// The hwmon device: one temperature channel (`temp1`) per logical
/// sensor, registered as a thermal-zone sensor so
/// [`crate::thermal_of`] binds the zone that references it.
#[derive(Debug)]
pub struct Gs201Tmu<T: AcpmTmuTransport> {
    transport: T,
    dt: DtTmu,
    /// Zone trip span for screening, when the referencing zone
    /// was found at probe: `(cold, hot)` in mC.
    trip_span: (Option<i32>, Option<i32>),
}

impl<T: AcpmTmuTransport> Gs201Tmu<T> {
    pub fn new(transport: T, dt: DtTmu) -> Self {
        Self {
            transport,
            dt,
            trip_span: (None, None),
        }
    }

    pub fn with_trip_span(mut self, cold_mc: Option<i32>, hot_mc: Option<i32>) -> Self {
        self.trip_span = (cold_mc, hot_mc);
        self
    }

    pub fn dt(&self) -> &DtTmu {
        &self.dt
    }

    /// Screened temperature in mC, or `None` when readout is
    /// unresolved or implausible.
    pub fn temp_mc(&self) -> Option<i32> {
        let deg = self.transport.read_temp_deg(self.dt.id)?;
        screen_temp_mc(deg.checked_mul(1000)?, self.trip_span.0, self.trip_span.1)
    }
}

impl<T: AcpmTmuTransport> crate::HwmonDevice for Gs201Tmu<T> {
    fn name(&self) -> &str {
        "gs201_thermal"
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label != "temp1" {
            return None;
        }
        self.temp_mc()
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

/// TMU-top windows this driver has claimed, one entry per distinct
/// window. The claim behind each entry is held for good
/// ([`narf_bus::MmioClaim::keep`]): the sensors bound over a window
/// never unbind, so the reservation outlives every probe and no
/// other driver can claim any part of the window meanwhile.
static CLAIMED_WINDOWS: narf_lib::sync::IrqSafeSpinLock<Vec<narf_bus::MmioRegion>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());

/// The part of an already-claimed window that `reg..reg + size`
/// names, when a claimed window covers it whole. A range that only
/// partly overlaps a claimed window is not covered: it is a
/// different window shape than the tree describes, and the claim
/// below refuses it as busy rather than sharing bytes nobody
/// reserved.
fn claimed_subwindow(
    windows: &[narf_bus::MmioRegion],
    reg: u64,
    size: u64,
) -> Option<narf_bus::MmioRegion> {
    windows.iter().find_map(|window| {
        let offset = reg.checked_sub(window.phys.raw())?;
        window.subregion(offset, size)
    })
}

/// Claim the TMU-top window `reg..reg + size` for this driver, or
/// reuse the claim a sibling sensor already made over it. Several
/// logical sensors share one window (BIG/MID/LITTLE/ISP at
/// `0x100a0000` on the stock tree), so the window is reserved once,
/// under the driver's name, and every sensor over it maps through
/// that one reservation — never mapped unreserved, and never
/// claimed per sensor, which the second sensor would lose as busy.
fn claim_window(reg: u64, size: u64) -> Result<narf_bus::MmioRegion, narf_bus::ProbeError> {
    let claimed = {
        let windows = CLAIMED_WINDOWS.lock();
        claimed_subwindow(&windows, reg, size)
    };
    if let Some(window) = claimed {
        return Ok(window);
    }
    // SAFETY: the DT node describes this sensor's window, and the
    // claim refuses a window over System RAM or one another driver
    // holds. Nothing is read through the mapping yet.
    let window = unsafe { narf_bus::claim_mmio(reg, size, "gs201-thermal") }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    CLAIMED_WINDOWS.lock().push(window);
    Ok(window)
}

/// Register the DT match. Called from the hwmon crate's
/// `hwmon-gs201-thermal` `Stage::Subsys` initcall; the
/// `Stage::Device` `probe_all_dt` walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-thermal",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let dt = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    // Several logical sensors share one TMU-top window (BIG/MID/
    // LITTLE/ISP at 0x100a0000 on the stock tree): the first of
    // them claims and reserves the window for this driver, and
    // the rest reuse that claim (see `claim_window`). Nothing is
    // read from it yet: on the GS101 evidence the AP may touch
    // only interrupt-pending registers, and the GS201 offsets are
    // unproven. Claiming now reserves the binding shape for the
    // IRQ lane without inventing registers.
    let _window = claim_window(dt.reg, dt.reg_size)?;
    // Zone trip span for screening, when a zone references us.
    let (cold, hot) = match dt.phandle {
        Some(ph) => match crate::thermal_of::thermal_of_zone_find(blob, ph, 0) {
            Ok(zone) => {
                let cold = zone.trips.iter().map(|t| t.temperature).min();
                let hot = zone
                    .trips
                    .iter()
                    .filter(|t| t.kind == crate::thermal_of::TripType::Hot)
                    .map(|t| t.temperature)
                    .max()
                    .or_else(|| zone.trips.iter().map(|t| t.temperature).max());
                (cold, hot)
            }
            Err(_) => (None, None),
        },
        None => (None, None),
    };
    let (transport, tmu_channel) = ProductionTransport::from_bound_census();
    let _ = writeln!(
        narf_console::Writer,
        "  gs201_thermal: {} ({}) id {} @ {:#x} (ACPM readout unresolved: \
         encoding unproven, tmu channel {:?})",
        dt.name,
        path,
        dt.id,
        dt.reg,
        tmu_channel,
    );
    let dev = Arc::new(Gs201Tmu::new(transport, dt).with_trip_span(cold, hot));
    crate::registry::hwmon_device_register_with_info(
        crate::registry::RegisteredSensor {
            name: "gs201_thermal",
            description: "GS201 thermal sensor (ACPM readout)",
            bus_loc: "devicetree",
        },
        dev,
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_thermal_tests.rs"]
mod tests;
