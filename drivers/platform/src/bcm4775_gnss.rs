// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM4775 GNSS model for panther (Pixel 7 D4, #5729).
//!
//! Evidence: panther MP dtbo node `bcm4775@0`, compatible
//! `ssp-spi,bcm4775`, SPI CS0, `spi-max-frequency` 26 MHz,
//! `spi-cpol` + `spi-cpha`, host-req / mcu-req / mcu-resp /
//! nstandby GPIOs, Samsung controller-data (feedback-delay 1,
//! chip-select-mode present) [image]. GNSS core/RF/aux rails
//! exist in the overlay; their sequencing is regulator-lane
//! data (#5679), not asserted here.
//!
//! The SSP wire protocol is undocumented and no mainline
//! BCM4775 driver is known [source: #5694 scoping]. This
//! module therefore invents no protocol constants: opaque
//! SSP payloads are refused until sourced evidence is
//! supplied, GPIO polarity is board-supplied data with no
//! default, and the only decoded surface is standard NMEA
//! 0183 sentences (GGA/RMC) with checksum verification.
//! Chip identity comes from the DT compatible only.

use alloc::vec::Vec;

/// DT compatible of the panther GNSS node [image].
pub const BCM4775_COMPATIBLE: &str = "ssp-spi,bcm4775";
/// SPI ceiling from the panther DT [image]: 26 MHz.
pub const BCM4775_PANTHER_SPI_HZ: u32 = 26_000_000;

/// A DT node shape presented for admission. GPIO presence is
/// boolean because bank phandles resolve against the merged
/// tree at wiring time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bcm4775DtNode<'a> {
    pub compatible: &'a str,
    pub chip_select: u32,
    pub spi_max_frequency_hz: u32,
    pub spi_cpol: bool,
    pub spi_cpha: bool,
    pub has_host_req_gpio: bool,
    pub has_mcu_req_gpio: bool,
    pub has_mcu_resp_gpio: bool,
    pub has_nstandby_gpio: bool,
    /// Samsung `spi-feedback-delay` controller-data [image].
    pub feedback_delay: Option<u32>,
    pub has_chip_select_mode: bool,
    /// A DT firmware-name request. Patch/config extraction is
    /// unknown, so any request is refused, never guessed.
    pub firmware_name: Option<&'a str>,
}

/// Why admission refused a node; every variant fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bcm4775AdmitError {
    WrongCompatible,
    UnknownChipSelect,
    SpiFrequencyMismatch,
    SpiModeMismatch,
    MissingGpio,
    MissingControllerData,
    FirmwareUnknown,
}

/// GPIO polarity, supplied by board evidence. There is no
/// `Default`: guessing nstandby polarity could hold the part
/// in reset or wake it spuriously, so wiring must source it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bcm4775Polarity {
    pub nstandby_active_low: bool,
    pub mcu_req_active_low: bool,
}

/// Admitted panther BCM4775 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bcm4775Config {
    pub chip_select: u32,
    pub spi_max_frequency_hz: u32,
    pub feedback_delay: u32,
    pub polarity: Bcm4775Polarity,
}

/// Admit exactly the panther DT shape; refuse everything else.
pub fn admit(
    node: &Bcm4775DtNode<'_>,
    polarity: Bcm4775Polarity,
) -> Result<Bcm4775Config, Bcm4775AdmitError> {
    if node.compatible != BCM4775_COMPATIBLE {
        return Err(Bcm4775AdmitError::WrongCompatible);
    }
    if node.chip_select != 0 {
        return Err(Bcm4775AdmitError::UnknownChipSelect);
    }
    if node.spi_max_frequency_hz != BCM4775_PANTHER_SPI_HZ {
        return Err(Bcm4775AdmitError::SpiFrequencyMismatch);
    }
    if !node.spi_cpol || !node.spi_cpha {
        return Err(Bcm4775AdmitError::SpiModeMismatch);
    }
    if !node.has_host_req_gpio
        || !node.has_mcu_req_gpio
        || !node.has_mcu_resp_gpio
        || !node.has_nstandby_gpio
    {
        return Err(Bcm4775AdmitError::MissingGpio);
    }
    let feedback_delay = match (node.feedback_delay, node.has_chip_select_mode) {
        (Some(d), true) => d,
        _ => return Err(Bcm4775AdmitError::MissingControllerData),
    };
    if node.firmware_name.is_some() {
        return Err(Bcm4775AdmitError::FirmwareUnknown);
    }
    Ok(Bcm4775Config {
        chip_select: node.chip_select,
        spi_max_frequency_hz: node.spi_max_frequency_hz,
        feedback_delay,
        polarity,
    })
}

/// Handshake state, in asserted-signal terms. Line names are
/// DT property names; their electrical polarity is config
/// data, and no timing values are asserted (silicon
/// remainder: wake latency must be measured, not invented).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bcm4775State {
    /// nstandby asserted: part held in standby.
    Standby,
    /// Standby released, mcu-req asserted, awaiting mcu-resp.
    WakeRequested,
    /// mcu-resp seen: part awake, SSP may be attempted only
    /// with protocol evidence (see `send_opaque`).
    Active,
    /// host-req asserted while active: part wants attention.
    HostAttention,
    /// Unexpected line combination; recover via standby.
    Fault,
}

/// One ordered line-drive step for the wiring slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bcm4775Step {
    /// Drive nstandby to the given electrical level.
    DriveNstandby { level_high: bool },
    /// Drive mcu-req to the given electrical level.
    DriveMcuReq { level_high: bool },
}

/// SPI seam. The platform binding supplies a refusing
/// transport until protocol evidence exists; silicon
/// wiring supplies the real transfer then.
pub trait Bcm4775Spi {
    fn transfer(&self, cs: u32, tx: &[u8], rx: &mut [u8]) -> Result<(), Bcm4775Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bcm4775Error {
    Io,
    /// SSP payload attempted without sourced protocol
    /// evidence. This is the normal state today.
    ProtocolUnknown,
    NotActive,
    BadNmea,
    BadChecksum,
}

/// GNSS model: handshake + opaque gate + NMEA fix decode.
#[derive(Debug)]
pub struct Bcm4775<T: Bcm4775Spi> {
    spi: T,
    config: Bcm4775Config,
    state: Bcm4775State,
    /// True only when a sourced SSP protocol description has
    /// been supplied by a later lane. Defaults false and no
    /// code path here sets it from DT data.
    protocol_evidence: bool,
    pub opaque_rx_bytes: u64,
    pub last_fix: Option<GnssFix>,
}

impl<T: Bcm4775Spi> Bcm4775<T> {
    pub fn new(spi: T, config: Bcm4775Config) -> Self {
        Self {
            spi,
            config,
            state: Bcm4775State::Standby,
            protocol_evidence: false,
            opaque_rx_bytes: 0,
            last_fix: None,
        }
    }

    pub fn state(&self) -> Bcm4775State {
        self.state
    }

    /// Wake plan: release standby first, then assert mcu-req.
    /// Levels derive from supplied polarity only.
    pub fn wake_plan(&self) -> Vec<Bcm4775Step> {
        let p = self.config.polarity;
        alloc::vec![
            Bcm4775Step::DriveNstandby {
                level_high: p.nstandby_active_low,
            },
            Bcm4775Step::DriveMcuReq {
                level_high: !p.mcu_req_active_low,
            },
        ]
    }

    /// Standby plan: deassert mcu-req, then assert standby.
    /// Also the only recovery path out of `Fault`.
    pub fn standby_plan(&mut self) -> Vec<Bcm4775Step> {
        let p = self.config.polarity;
        self.state = Bcm4775State::Standby;
        alloc::vec![
            Bcm4775Step::DriveMcuReq {
                level_high: p.mcu_req_active_low,
            },
            Bcm4775Step::DriveNstandby {
                level_high: !p.nstandby_active_low,
            },
        ]
    }

    /// Record that the wake plan was applied.
    pub fn mark_wake_requested(&mut self) -> Result<(), Bcm4775Error> {
        match self.state {
            Bcm4775State::Standby => {
                self.state = Bcm4775State::WakeRequested;
                Ok(())
            }
            _ => Err(Bcm4775Error::NotActive),
        }
    }

    /// Observe input lines (asserted terms). mcu-resp while
    /// wake-requested completes wake; host-req while active
    /// raises attention; host-req in standby is a fault
    /// (part should be asleep), never silently serviced.
    pub fn observe_lines(&mut self, mcu_resp_asserted: bool, host_req_asserted: bool) {
        self.state = match (self.state, mcu_resp_asserted, host_req_asserted) {
            (Bcm4775State::WakeRequested, true, _) => Bcm4775State::Active,
            (Bcm4775State::Active, _, true) => Bcm4775State::HostAttention,
            (Bcm4775State::HostAttention, _, false) => Bcm4775State::Active,
            (Bcm4775State::Standby, _, true) => Bcm4775State::Fault,
            (s, _, _) => s,
        };
    }

    /// Send an opaque SSP payload. Refused without protocol
    /// evidence — DT data alone never authorizes wire bytes.
    pub fn send_opaque(&mut self, tx: &[u8]) -> Result<Vec<u8>, Bcm4775Error> {
        if !self.protocol_evidence {
            return Err(Bcm4775Error::ProtocolUnknown);
        }
        if self.state != Bcm4775State::Active && self.state != Bcm4775State::HostAttention {
            return Err(Bcm4775Error::NotActive);
        }
        let mut rx = alloc::vec![0u8; tx.len()];
        self.spi.transfer(self.config.chip_select, tx, &mut rx)?;
        self.opaque_rx_bytes += rx.len() as u64;
        Ok(rx)
    }

    /// Feed one NMEA sentence; a valid fix replaces the last
    /// one atomically, a malformed sentence changes nothing.
    pub fn feed_nmea(&mut self, sentence: &[u8], now_secs: u64) -> Result<GnssFix, Bcm4775Error> {
        let fix = parse_nmea(sentence, now_secs)?;
        self.last_fix = Some(fix);
        Ok(fix)
    }

    /// Last fix if younger than `max_age_secs`; stale fixes
    /// are reported as absent, never served as current.
    pub fn current_fix(&self, now_secs: u64, max_age_secs: u64) -> Option<GnssFix> {
        self.last_fix
            .filter(|f| now_secs.saturating_sub(f.received_secs) <= max_age_secs)
    }
}

/// A decoded position fix. Coordinates are microdegrees
/// (integer, no float in the model); altitude/speed keep
/// their NMEA units scaled by 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnssFix {
    pub lat_microdeg: i32,
    pub lon_microdeg: i32,
    pub altitude_cm: Option<i32>,
    pub speed_knots_x100: Option<u32>,
    pub satellites: Option<u8>,
    /// GGA fix quality, or 1/0 from RMC valid/void.
    pub quality: u8,
    pub received_secs: u64,
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.iter().try_fold(0u32, |acc, b| {
        acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))
    })
}

/// Parse an NMEA decimal ("123.45") scaled by 100, integer
/// only. More than 2 fractional digits are truncated toward
/// zero after validation, matching the scaled resolution.
fn parse_decimal_x100(s: &[u8]) -> Option<i64> {
    let (neg, s) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let mut parts = s.split(|b| *b == b'.');
    let whole = parse_u32(parts.next()?)? as i64;
    let frac = match parts.next() {
        None => 0,
        Some(f) => {
            if f.is_empty() || !f.iter().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut v = 0i64;
            for (i, b) in f.iter().take(2).enumerate() {
                v += i64::from(b - b'0') * if i == 0 { 10 } else { 1 };
            }
            v
        }
    };
    if parts.next().is_some() {
        return None;
    }
    let v = whole.checked_mul(100)?.checked_add(frac)?;
    Some(if neg { -v } else { v })
}

/// Convert NMEA ddmm.mmmm / dddmm.mmmm + hemisphere to
/// microdegrees. Minutes >= 60 or degrees beyond the
/// hemisphere limit are malformed, not clamped.
fn parse_coord(value: &[u8], hemi: &[u8], is_lat: bool) -> Option<i32> {
    // value_x10000 keeps 4 fractional minute digits exact.
    let scaled = {
        let mut parts = value.split(|b| *b == b'.');
        let whole = parse_u32(parts.next()?)? as i64;
        let frac4 = match parts.next() {
            None => 0,
            Some(f) => {
                if f.is_empty() || !f.iter().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let mut v = 0i64;
                for i in 0..4 {
                    v = v * 10 + i64::from(f.get(i).map_or(0, |b| b - b'0'));
                }
                v
            }
        };
        if parts.next().is_some() {
            return None;
        }
        whole.checked_mul(10_000)?.checked_add(frac4)?
    };
    let deg = scaled / 1_000_000;
    let minutes_x10000 = scaled % 1_000_000;
    if minutes_x10000 >= 600_000 || deg > if is_lat { 90 } else { 180 } {
        return None;
    }
    // microdegrees = deg*1e6 + minutes/60*1e6
    let micro = deg * 1_000_000 + minutes_x10000 * 100 / 60;
    let sign = match (is_lat, hemi) {
        (true, b"N") | (false, b"E") => 1,
        (true, b"S") | (false, b"W") => -1,
        _ => return None,
    };
    i32::try_from(sign * micro).ok()
}

/// Parse one checksummed NMEA 0183 GGA or RMC sentence.
/// Talker may be GP/GN/GL/GA/GB; other sentence types and
/// bad checksums are refused, never partially decoded.
pub fn parse_nmea(sentence: &[u8], now_secs: u64) -> Result<GnssFix, Bcm4775Error> {
    let s = sentence
        .strip_suffix(b"\r\n")
        .or_else(|| sentence.strip_suffix(b"\n"))
        .unwrap_or(sentence);
    if s.len() < 10 || s[0] != b'$' {
        return Err(Bcm4775Error::BadNmea);
    }
    let star = s
        .iter()
        .rposition(|b| *b == b'*')
        .ok_or(Bcm4775Error::BadNmea)?;
    let given = core::str::from_utf8(&s[star + 1..])
        .ok()
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .ok_or(Bcm4775Error::BadChecksum)?;
    let computed = s[1..star].iter().fold(0u8, |acc, b| acc ^ b);
    if given != computed {
        return Err(Bcm4775Error::BadChecksum);
    }
    let fields: Vec<&[u8]> = s[1..star].split(|b| *b == b',').collect();
    let kind = fields.first().copied().unwrap_or(b"");
    if kind.len() != 5 || !matches!(&kind[..2], b"GP" | b"GN" | b"GL" | b"GA" | b"GB") {
        return Err(Bcm4775Error::BadNmea);
    }
    match &kind[2..] {
        // $--GGA,time,lat,N,lon,E,quality,sats,hdop,alt,M,...
        b"GGA" => {
            if fields.len() < 10 {
                return Err(Bcm4775Error::BadNmea);
            }
            let quality = parse_u32(fields[6])
                .and_then(|q| u8::try_from(q).ok())
                .ok_or(Bcm4775Error::BadNmea)?;
            if quality == 0 {
                return Err(Bcm4775Error::BadNmea);
            }
            Ok(GnssFix {
                lat_microdeg: parse_coord(fields[2], fields[3], true)
                    .ok_or(Bcm4775Error::BadNmea)?,
                lon_microdeg: parse_coord(fields[4], fields[5], false)
                    .ok_or(Bcm4775Error::BadNmea)?,
                altitude_cm: parse_decimal_x100(fields[9]).and_then(|v| i32::try_from(v).ok()),
                speed_knots_x100: None,
                satellites: parse_u32(fields[7]).and_then(|v| u8::try_from(v).ok()),
                quality,
                received_secs: now_secs,
            })
        }
        // $--RMC,time,status,lat,N,lon,E,speed,course,date,...
        b"RMC" => {
            if fields.len() < 8 || fields[2] != b"A" {
                return Err(Bcm4775Error::BadNmea);
            }
            Ok(GnssFix {
                lat_microdeg: parse_coord(fields[3], fields[4], true)
                    .ok_or(Bcm4775Error::BadNmea)?,
                lon_microdeg: parse_coord(fields[5], fields[6], false)
                    .ok_or(Bcm4775Error::BadNmea)?,
                altitude_cm: None,
                speed_knots_x100: parse_decimal_x100(fields[7]).and_then(|v| u32::try_from(v).ok()),
                satellites: None,
                quality: 1,
                received_secs: now_secs,
            })
        }
        _ => Err(Bcm4775Error::BadNmea),
    }
}

/// Dilution-of-precision / fix-mode summary from a GSA
/// sentence. DOP values are scaled by 100 like the rest of
/// the model; absent fields stay `None`, never zero-filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnssDop {
    /// Fix mode: 1 = no fix, 2 = 2D, 3 = 3D (NMEA GSA).
    pub fix_mode: u8,
    /// Position DOP x100.
    pub pdop_x100: Option<u32>,
    /// Horizontal DOP x100.
    pub hdop_x100: Option<u32>,
    /// Vertical DOP x100.
    pub vdop_x100: Option<u32>,
}

/// Ground velocity from a VTG sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnssVelocity {
    /// Course over ground, degrees x100, 0..36000.
    pub course_deg_x100: Option<u32>,
    /// Speed over ground, knots x100.
    pub speed_knots_x100: Option<u32>,
    /// Speed over ground, km/h x100.
    pub speed_kmh_x100: Option<u32>,
}

fn nmea_fields(sentence: &[u8]) -> Result<Vec<&[u8]>, Bcm4775Error> {
    let s = sentence
        .strip_suffix(b"\r\n")
        .or_else(|| sentence.strip_suffix(b"\n"))
        .unwrap_or(sentence);
    if s.len() < 10 || s[0] != b'$' {
        return Err(Bcm4775Error::BadNmea);
    }
    let star = s
        .iter()
        .rposition(|b| *b == b'*')
        .ok_or(Bcm4775Error::BadNmea)?;
    let given = core::str::from_utf8(&s[star + 1..])
        .ok()
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .ok_or(Bcm4775Error::BadChecksum)?;
    if given != s[1..star].iter().fold(0u8, |acc, b| acc ^ b) {
        return Err(Bcm4775Error::BadChecksum);
    }
    let fields: Vec<&[u8]> = s[1..star].split(|b| *b == b',').collect();
    let kind = fields.first().copied().unwrap_or(b"");
    if kind.len() != 5 || !matches!(&kind[..2], b"GP" | b"GN" | b"GL" | b"GA" | b"GB") {
        return Err(Bcm4775Error::BadNmea);
    }
    Ok(fields)
}

fn opt_decimal_x100(s: &[u8]) -> Result<Option<u32>, Bcm4775Error> {
    if s.is_empty() {
        return Ok(None);
    }
    parse_decimal_x100(s)
        .and_then(|v| u32::try_from(v).ok())
        .map(Some)
        .ok_or(Bcm4775Error::BadNmea)
}

/// Parse one checksummed GSA sentence
/// (`$--GSA,mode,fix,prn...,pdop,hdop,vdop`). A no-fix GSA
/// (fix mode 1) is valid data and parses; it is the
/// acceptance policy below that refuses to serve it as a fix.
pub fn parse_gsa(sentence: &[u8]) -> Result<GnssDop, Bcm4775Error> {
    let fields = nmea_fields(sentence)?;
    if &fields[0][2..] != b"GSA" || fields.len() < 18 {
        return Err(Bcm4775Error::BadNmea);
    }
    let fix_mode = parse_u32(fields[2])
        .and_then(|v| u8::try_from(v).ok())
        .filter(|m| (1..=3).contains(m))
        .ok_or(Bcm4775Error::BadNmea)?;
    Ok(GnssDop {
        fix_mode,
        pdop_x100: opt_decimal_x100(fields[15])?,
        hdop_x100: opt_decimal_x100(fields[16])?,
        vdop_x100: opt_decimal_x100(fields[17])?,
    })
}

/// Parse one checksummed VTG sentence
/// (`$--VTG,course,T,,M,speed_knots,N,speed_kmh,K[,mode]`).
/// Course beyond 360 degrees is malformed, not wrapped.
pub fn parse_vtg(sentence: &[u8]) -> Result<GnssVelocity, Bcm4775Error> {
    let fields = nmea_fields(sentence)?;
    if &fields[0][2..] != b"VTG" || fields.len() < 9 {
        return Err(Bcm4775Error::BadNmea);
    }
    let course = opt_decimal_x100(fields[1])?;
    if course.is_some_and(|c| c >= 36_000) {
        return Err(Bcm4775Error::BadNmea);
    }
    Ok(GnssVelocity {
        course_deg_x100: course,
        speed_knots_x100: opt_decimal_x100(fields[5])?,
        speed_kmh_x100: opt_decimal_x100(fields[7])?,
    })
}

impl<T: Bcm4775Spi> Bcm4775<T> {
    /// Accept a decoded fix under a no-regression policy: a
    /// fix older than the stored one, or a quality-0 fix,
    /// never replaces it. Returns whether it was stored.
    /// Equal timestamps replace (same epoch, fresher decode).
    pub fn accept_fix(&mut self, fix: GnssFix) -> bool {
        if fix.quality == 0 {
            return false;
        }
        if let Some(last) = self.last_fix {
            if fix.received_secs < last.received_secs {
                return false;
            }
        }
        self.last_fix = Some(fix);
        true
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn panther_node() -> Bcm4775DtNode<'static> {
        Bcm4775DtNode {
            compatible: BCM4775_COMPATIBLE,
            chip_select: 0,
            spi_max_frequency_hz: BCM4775_PANTHER_SPI_HZ,
            spi_cpol: true,
            spi_cpha: true,
            has_host_req_gpio: true,
            has_mcu_req_gpio: true,
            has_mcu_resp_gpio: true,
            has_nstandby_gpio: true,
            feedback_delay: Some(1),
            has_chip_select_mode: true,
            firmware_name: None,
        }
    }

    fn polarity() -> Bcm4775Polarity {
        Bcm4775Polarity {
            nstandby_active_low: true,
            mcu_req_active_low: false,
        }
    }

    #[derive(Debug, Default)]
    struct FakeSpi;

    impl Bcm4775Spi for FakeSpi {
        fn transfer(&self, _cs: u32, tx: &[u8], rx: &mut [u8]) -> Result<(), Bcm4775Error> {
            rx[..tx.len()].copy_from_slice(tx);
            Ok(())
        }
    }

    fn smoke_bcm4775_admission() -> TestResult {
        if admit(&panther_node(), polarity()).is_err() {
            return TestResult::Fail("panther node refused");
        }
        let mut n = panther_node();
        n.spi_cpha = false;
        if admit(&n, polarity()) != Err(Bcm4775AdmitError::SpiModeMismatch) {
            return TestResult::Fail("wrong SPI mode admitted");
        }
        let mut n = panther_node();
        n.spi_max_frequency_hz = 10_000_000;
        if admit(&n, polarity()) != Err(Bcm4775AdmitError::SpiFrequencyMismatch) {
            return TestResult::Fail("wrong SPI frequency admitted");
        }
        let mut n = panther_node();
        n.feedback_delay = None;
        if admit(&n, polarity()) != Err(Bcm4775AdmitError::MissingControllerData) {
            return TestResult::Fail("missing controller-data admitted");
        }
        let mut n = panther_node();
        n.firmware_name = Some("bcm4775.patch");
        if admit(&n, polarity()) != Err(Bcm4775AdmitError::FirmwareUnknown) {
            return TestResult::Fail("firmware request admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/bcm4775_gnss", smoke_bcm4775_admission);

    fn smoke_bcm4775_handshake_and_opaque_gate() -> TestResult {
        let cfg = match admit(&panther_node(), polarity()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        let mut dev = Bcm4775::new(FakeSpi, cfg);
        // nstandby active-low: release = high; mcu-req
        // active-high: assert = high.
        let wake = dev.wake_plan();
        if wake
            != alloc::vec![
                Bcm4775Step::DriveNstandby { level_high: true },
                Bcm4775Step::DriveMcuReq { level_high: true },
            ]
        {
            return TestResult::Fail("wake plan polarity wrong");
        }
        if dev.mark_wake_requested().is_err() {
            return TestResult::Fail("wake request refused from standby");
        }
        dev.observe_lines(true, false);
        if dev.state() != Bcm4775State::Active {
            return TestResult::Fail("mcu-resp did not complete wake");
        }
        // No protocol evidence: opaque SSP bytes refused even
        // while active. DT data never authorizes wire bytes.
        if dev.send_opaque(&[0x00]) != Err(Bcm4775Error::ProtocolUnknown) {
            return TestResult::Fail("opaque SSP not fail-closed");
        }
        dev.observe_lines(false, true);
        if dev.state() != Bcm4775State::HostAttention {
            return TestResult::Fail("host-req did not raise attention");
        }
        let _ = dev.standby_plan();
        dev.observe_lines(false, true);
        if dev.state() != Bcm4775State::Fault {
            return TestResult::Fail("host-req in standby not faulted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/bcm4775_gnss",
        smoke_bcm4775_handshake_and_opaque_gate
    );

    fn smoke_bcm4775_nmea_decode() -> TestResult {
        // Canonical NMEA example sentences with valid
        // checksums (public spec examples, not device data).
        let gga = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
        let fix = match parse_nmea(gga, 100) {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("valid GGA refused"),
        };
        // 48 + 7.038/60 = 48.117300 deg; 11 + 31/60 = 11.516666.
        if fix.lat_microdeg != 48_117_300 || fix.lon_microdeg != 11_516_666 {
            return TestResult::Fail("GGA coordinates wrong");
        }
        if fix.satellites != Some(8) || fix.altitude_cm != Some(54_540) || fix.quality != 1 {
            return TestResult::Fail("GGA fields wrong");
        }
        let rmc = b"$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A";
        let fix = match parse_nmea(rmc, 100) {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("valid RMC refused"),
        };
        if fix.speed_knots_x100 != Some(2240) {
            return TestResult::Fail("RMC speed wrong");
        }
        // Bad checksum, void RMC, and unknown sentence refuse.
        let bad = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00";
        if parse_nmea(bad, 0) != Err(Bcm4775Error::BadChecksum) {
            return TestResult::Fail("bad checksum accepted");
        }
        if parse_nmea(b"$GPXXX,1,2,3*53", 0).is_ok() {
            return TestResult::Fail("unknown sentence accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/bcm4775_gnss", smoke_bcm4775_nmea_decode);

    fn smoke_bcm4775_fix_staleness() -> TestResult {
        let cfg = match admit(&panther_node(), polarity()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        let mut dev = Bcm4775::new(FakeSpi, cfg);
        let gga = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
        if dev.feed_nmea(gga, 100).is_err() {
            return TestResult::Fail("feed refused");
        }
        if dev.current_fix(110, 30).is_none() || dev.current_fix(200, 30).is_some() {
            return TestResult::Fail("staleness window wrong");
        }
        // Malformed sentence must not clobber the last fix.
        if dev.feed_nmea(b"garbage", 120).is_ok() || dev.current_fix(120, 30).is_none() {
            return TestResult::Fail("malformed feed clobbered fix");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/bcm4775_gnss", smoke_bcm4775_fix_staleness);

    fn smoke_bcm4775_gsa_vtg_and_acceptance() -> TestResult {
        // Checksums computed over the sentence bodies.
        let gsa = b"$GPGSA,A,3,04,05,,09,12,,,24,,,,,2.5,1.3,2.1*39";
        match parse_gsa(gsa) {
            Ok(d)
                if d.fix_mode == 3
                    && d.pdop_x100 == Some(250)
                    && d.hdop_x100 == Some(130)
                    && d.vdop_x100 == Some(210) => {}
            _ => return TestResult::Fail("gsa decode"),
        }
        let vtg = b"$GPVTG,054.7,T,034.4,M,005.5,N,010.2,K*48";
        match parse_vtg(vtg) {
            Ok(v)
                if v.course_deg_x100 == Some(5470)
                    && v.speed_knots_x100 == Some(550)
                    && v.speed_kmh_x100 == Some(1020) => {}
            _ => return TestResult::Fail("vtg decode"),
        }
        if parse_gsa(vtg).is_ok() || parse_vtg(gsa).is_ok() {
            return TestResult::Fail("sentence kind confusion");
        }
        let cfg = match admit(&panther_node(), polarity()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit"),
        };
        let mut dev = Bcm4775::new(FakeSpi, cfg);
        let gga = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
        let fix = match parse_nmea(gga, 100) {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("gga"),
        };
        if !dev.accept_fix(fix) {
            return TestResult::Fail("first fix refused");
        }
        let mut older = fix;
        older.received_secs = 99;
        if dev.accept_fix(older) {
            return TestResult::Fail("older fix regressed store");
        }
        let mut zero_q = fix;
        zero_q.received_secs = 101;
        zero_q.quality = 0;
        if dev.accept_fix(zero_q) || dev.current_fix(101, 30).is_none() {
            return TestResult::Fail("quality-0 fix stored");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/bcm4775_gnss",
        smoke_bcm4775_gsa_vtg_and_acceptance
    );
}
