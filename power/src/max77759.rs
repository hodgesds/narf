// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources consulted for portions of this file:
// - drivers/mfd/max77759.c, include/linux/mfd/max77759.h
//   (GPL-2.0-only): TOP/MaxQ/charger register maps, charger I2C
//   sub-device address, PMIC_ID value.
// - drivers/power/supply/max77759_charger.c (GPL-2.0-only,
//   upstream series): charger detail/mode fields, CHGCC /
//   CHG_CV_PRM / CHGIN_ILIM encodings and limits.
// - drivers/power/supply/max17042_battery.c,
//   include/linux/power/max17042_battery.h (GPL-2.0-or-later):
//   ModelGauge register map and readout scaling, MAX77759
//   fuel-gauge register ranges and task-period handling.
// - drivers/power/supply/max1720x_battery.c (GPL-2.0-only,
//   upstream series): MAX77759 DevName type mask.
// - drivers/usb/typec/tcpm/tcpci.c, include/linux/usb/tcpci.h
//   (GPL-2.0-only): TCPCI CC_STATUS / POWER_STATUS layout.
// Modified for NARF. Attribution updated 2026-12-31.

//! MAX77759 gauge / charger / Type-C model for panther (#5686,
//! Wave B readout, Wave C charger control).
//!
//! The MAX77759 is one package with several independent I2C
//! sub-blocks; `pmic@66` in the stock tree is only the TOP/MaxQ
//! block. The documented addresses are:
//!
//! ```text
//! 0x66  TOP + MaxQ      PMIC_ID/REVISION, INTSRC, TOPSYS, MaxQ
//! 0x69  charger         CHG_INT..CHG_CNFG_19 (0xb0..=0xcc)
//! 0x36  fuel gauge      ModelGauge m5, 16-bit registers
//! 0x25  TCPC            usb-typec@25, maxim,max77759-tcpci
//! ```
//!
//! (TOP/charger split and the `0x69` charger sub-device address
//! are from Linux `drivers/mfd/max77759.c`; the fuel-gauge and
//! TCPC addresses are the stock/gs101 DT nodes `fuel-gauge@36`
//! and `usb-typec@25`. The panther overlay carrying these nodes
//! is not in this tree yet, so binding is by explicit address
//! constants, not by invented DT parsing.)
//!
//! ## Ordering: gauge before charger control
//!
//! This is safety-relevant. Readout ([`read_gauge`],
//! [`read_charger_status`], [`read_typec_role`]) is always
//! available and never writes. Charger *control* is present
//! only behind [`ChargeGate`], which defaults to read-only:
//! a charge plan (the register writes that would start or
//! re-rate charging) can only be produced when every leg of
//! [`Evidence`] holds — silicon validation, a trusted gauge
//! (identity checked, battery present, no POR/model-reset
//! flag, plausible values), battery temperature inside the
//! guard band, state of charge below the 80% desk limit, and
//! a valid charger input with a healthy battery detail. The
//! one write plan that is never gated is stopping the charger
//! ([`stop_plan`]): turning charging off must not depend on
//! trusting the gauge.
//!
//! No battery model is loaded here. The ModelGauge model
//! registers (`0x80..=0xaf`) are locked in hardware and the
//! stock model data is per-pack; loading it is a named
//! remainder, and a gauge that reports POR (model reset) is
//! therefore *untrusted* for control until that lands and is
//! validated on silicon. Likewise the shunt resistor value is
//! board data this lane does not have for panther: current and
//! charge readout are `None` until [`GaugeConfig::rsense_uohm`]
//! is supplied from the tree, never guessed.
//!
//! Everything here is a host/fixture model over the
//! [`Max77759Bus`] seam. No device interaction happens in this
//! lane; silicon validation is disclosed as outstanding in
//! [`Evidence::silicon_validated`], which defaults to `false`.
//! [`probe_readonly`] is the whole-part probe (identity, then
//! gauge/charger/Type-C, then the supply projection),
//! [`service_irq_readonly`] the INTSRC dispatch; both are
//! read-only. Named remainder: DT binding/probe wiring once
//! the panther overlay nodes are in-tree, IRQ clear semantics,
//! battery-model load, MaxQ GPIO/NVMEM, wireless charging,
//! PD/TCPM policy, JEITA programming, silicon validation.

/// TOP/MaxQ block (`pmic@66`).
pub const ADDR_PMIC_TOP: u8 = 0x66;
/// Charger block (own I2C sub-device address).
pub const ADDR_CHARGER: u8 = 0x69;
/// Fuel-gauge block (`fuel-gauge@36`).
pub const ADDR_FUEL_GAUGE: u8 = 0x36;
/// TCPC block (`usb-typec@25`).
pub const ADDR_TCPC: u8 = 0x25;

/// `PMIC_ID` value identifying a MAX77759 (Linux mfd driver:
/// `MAX77759_CHIP_ID = 59`).
pub const PMIC_ID_MAX77759: u8 = 59;

// TOP registers (8-bit, at [`ADDR_PMIC_TOP`]).
pub const REG_PMIC_ID: u8 = 0x00;
pub const REG_PMIC_REVISION: u8 = 0x01;
pub const REG_OTP_REVISION: u8 = 0x02;
pub const REG_INTSRC: u8 = 0x22;
pub const REG_TOPSYS_INT: u8 = 0x24;
/// `INTSRC` bit: charger interrupt pending.
pub const INTSRC_CHGR: u8 = 1 << 0;
/// `INTSRC` bit: TOPSYS interrupt pending.
pub const INTSRC_TOPSYS: u8 = 1 << 1;
/// `INTSRC` bit: MaxQ interrupt pending.
pub const INTSRC_MAXQ: u8 = 1 << 3;

// Charger registers (8-bit, at [`ADDR_CHARGER`], 0xb0..=0xcc;
// 0xb4..=0xb8 are read-only in hardware).
pub const REG_CHG_INT: u8 = 0xb0;
pub const REG_CHG_INT2: u8 = 0xb1;
pub const REG_CHG_INT_OK: u8 = 0xb4;
pub const REG_CHG_DETAILS_00: u8 = 0xb5;
pub const REG_CHG_DETAILS_01: u8 = 0xb6;
pub const REG_CHG_DETAILS_02: u8 = 0xb7;
pub const REG_CHG_DETAILS_03: u8 = 0xb8;
pub const REG_CHG_CNFG_00: u8 = 0xb9;
pub const REG_CHG_CNFG_02: u8 = 0xbb;
pub const REG_CHG_CNFG_04: u8 = 0xbd;
pub const REG_CHG_CNFG_06: u8 = 0xbf;
pub const REG_CHG_CNFG_09: u8 = 0xc2;

// Fuel-gauge registers (16-bit, at [`ADDR_FUEL_GAUGE`],
// ModelGauge map shared with max17042/max1720x).
pub const FG_STATUS: u8 = 0x00;
pub const FG_REPCAP: u8 = 0x05;
pub const FG_REPSOC: u8 = 0x06;
pub const FG_AGE: u8 = 0x07;
pub const FG_TEMP: u8 = 0x08;
pub const FG_VCELL: u8 = 0x09;
pub const FG_CURRENT: u8 = 0x0a;
pub const FG_AVG_CURRENT: u8 = 0x0b;
pub const FG_FULLCAP: u8 = 0x10;
pub const FG_TTE: u8 = 0x11;
pub const FG_CYCLES: u8 = 0x17;
pub const FG_DESIGNCAP: u8 = 0x18;
pub const FG_AVG_VCELL: u8 = 0x19;
pub const FG_TTF: u8 = 0x20;
pub const FG_DEVNAME: u8 = 0x21;
pub const FG_FULLCAPNOM: u8 = 0x23;
pub const FG_TASKPERIOD: u8 = 0x3c;
pub const FG_FSTAT: u8 = 0x3d;

/// `STATUS` bit: power-on reset — the model was reset and its
/// learned state is gone.
pub const FG_STATUS_POR: u16 = 1 << 1;
/// `STATUS` bit: battery absent.
pub const FG_STATUS_BATT_ABSENT: u16 = 1 << 3;
/// DevName type field (`GENMASK(15, 9)`) for MAX77759.
pub const FG_DEVNAME_TYPE_MAX77759: u16 = 0x31;
/// Default ModelGauge task period the scaling formulas assume.
pub const FG_DEFAULT_TASK_PERIOD: u16 = 5760;

// TCPCI registers (8-bit, at [`ADDR_TCPC`]).
pub const TCPC_CC_STATUS: u8 = 0x1d;
pub const TCPC_POWER_STATUS: u8 = 0x1e;

/// How a bus transaction failed, as reported by the transport.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BusFault {
    /// Address or data NACK: nothing answered there.
    Nack,
    /// Transaction timed out / bus stuck.
    Timeout,
    /// Any other transport error.
    Other,
}

/// Failure classification: what kind of problem this is and
/// therefore what a caller may do about it. Readout failures
/// must never be silently promoted into charger control.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FailureClass {
    /// Bus/transport failure; retry may succeed. Gauge state
    /// is unknown, so control stays gated.
    TransientBus,
    /// The part at the address is not a MAX77759 (or the gauge
    /// identity disagrees). Retrying will not help.
    PermanentIdentity,
    /// Readout succeeded but values are implausible or the
    /// model state is untrusted (POR, absent battery).
    UntrustedData,
    /// A safety gate refused charger control. This is the
    /// system working as intended, not an error to retry past.
    SafetyGate,
    /// Hardware reported a reserved/unknown encoding.
    ReservedEncoding,
}

/// Errors from readout and from the charge gate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Bus transaction failed.
    Bus {
        /// I2C address addressed.
        addr: u8,
        /// Register addressed.
        reg: u8,
        /// Transport fault.
        fault: BusFault,
    },
    /// `PMIC_ID` (or gauge DevName type) is not a MAX77759.
    IdentityMismatch {
        /// Value read.
        got: u16,
    },
    /// Gauge reports no battery.
    BatteryAbsent,
    /// Gauge reports POR: model reset, readout untrusted for
    /// control until the model is restored/validated.
    ModelReset,
    /// A readout field is outside its plausible range.
    Implausible {
        /// Field name.
        field: &'static str,
    },
    /// Hardware reported a reserved encoding.
    Reserved {
        /// Register read.
        reg: u8,
        /// Raw value.
        value: u8,
    },
    /// Charger control refused by the safety gate.
    Gate(GateError),
}

impl Error {
    /// Classify this failure for caller policy/logging.
    pub fn class(&self) -> FailureClass {
        match self {
            Error::Bus { .. } => FailureClass::TransientBus,
            Error::IdentityMismatch { .. } => FailureClass::PermanentIdentity,
            Error::BatteryAbsent | Error::ModelReset | Error::Implausible { .. } => {
                FailureClass::UntrustedData
            }
            Error::Reserved { .. } => FailureClass::ReservedEncoding,
            Error::Gate(_) => FailureClass::SafetyGate,
        }
    }
}

/// The I2C seam. A real adapter driver implements this over
/// the GS201 HSI2C bus; fixtures implement it over a register
/// file. 16-bit gauge registers are little-endian on the wire
/// (regmap `REGMAP_ENDIAN_NATIVE` on aarch64 in Linux).
pub trait Max77759Bus {
    /// Read one 8-bit register.
    fn read8(&mut self, addr: u8, reg: u8) -> Result<u8, BusFault>;
    /// Write one 8-bit register.
    fn write8(&mut self, addr: u8, reg: u8, value: u8) -> Result<(), BusFault>;
    /// Read one 16-bit (fuel-gauge) register.
    fn read16(&mut self, addr: u8, reg: u8) -> Result<u16, BusFault>;
}

fn bus8<B: Max77759Bus>(bus: &mut B, addr: u8, reg: u8) -> Result<u8, Error> {
    bus.read8(addr, reg)
        .map_err(|fault| Error::Bus { addr, reg, fault })
}

fn bus16<B: Max77759Bus>(bus: &mut B, addr: u8, reg: u8) -> Result<u16, Error> {
    bus.read16(addr, reg)
        .map_err(|fault| Error::Bus { addr, reg, fault })
}

/// Identity readout from the TOP block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// `PMIC_ID` (59 for MAX77759).
    pub pmic_id: u8,
    /// `PMIC_REVISION`.
    pub pmic_revision: u8,
    /// `OTP_REVISION`.
    pub otp_revision: u8,
    /// Raw `INTSRC` snapshot.
    pub intsrc: u8,
}

/// Read and check TOP identity. A mismatch is
/// [`FailureClass::PermanentIdentity`]: whatever answered at
/// `0x66` is not this part, and no other block may be trusted
/// on its say-so.
pub fn read_identity<B: Max77759Bus>(bus: &mut B) -> Result<Identity, Error> {
    let pmic_id = bus8(bus, ADDR_PMIC_TOP, REG_PMIC_ID)?;
    if pmic_id != PMIC_ID_MAX77759 {
        return Err(Error::IdentityMismatch {
            got: u16::from(pmic_id),
        });
    }
    Ok(Identity {
        pmic_id,
        pmic_revision: bus8(bus, ADDR_PMIC_TOP, REG_PMIC_REVISION)?,
        otp_revision: bus8(bus, ADDR_PMIC_TOP, REG_OTP_REVISION)?,
        intsrc: bus8(bus, ADDR_PMIC_TOP, REG_INTSRC)?,
    })
}

/// Board data the gauge readout needs. `rsense_uohm` is the
/// current-sense shunt in micro-ohms from the board/tree;
/// `None` (the default) means current/charge are reported as
/// unknown rather than scaled by a guessed resistor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GaugeConfig {
    /// Shunt resistor, micro-ohms, if known for this board.
    pub rsense_uohm: Option<u32>,
}

/// One fuel-gauge snapshot, in power-supply units.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GaugeReadout {
    /// Raw `STATUS`.
    pub status: u16,
    /// Battery present (`STATUS` BattAbsent clear).
    pub present: bool,
    /// Model reset (`STATUS` POR set): untrusted for control.
    pub model_reset: bool,
    /// State of charge, percent (RepSOC integer part).
    pub capacity_percent: u8,
    /// Cell voltage, microvolts (VCell, 78.125 uV/LSB).
    pub voltage_uv: u32,
    /// Average cell voltage, microvolts.
    pub voltage_avg_uv: u32,
    /// Battery temperature, deci-degrees Celsius (1/256 C/LSB).
    pub temp_deci_c: i32,
    /// Instantaneous current, microamps (positive = charging),
    /// if the shunt value is known.
    pub current_ua: Option<i32>,
    /// Average current, microamps, if the shunt is known.
    pub current_avg_ua: Option<i32>,
    /// Remaining charge, microamp-hours, if the shunt is known.
    pub charge_now_uah: Option<u32>,
    /// Learned full charge, microamp-hours, if known.
    pub charge_full_uah: Option<u32>,
    /// Design charge, microamp-hours, if known.
    pub charge_full_design_uah: Option<u32>,
    /// Cycle count in percent of a full cycle (Cycles raw;
    /// 100 = one full cycle, per the max17042 datasheet
    /// semantics — whole-cycle conversion is the caller's).
    pub cycles_percent: u16,
    /// Age/health raw register (percent in the high byte on
    /// the max17042 family; reported raw, not interpreted).
    pub age_raw: u16,
    /// Time to empty, seconds; `None` when the gauge reports
    /// the `0xffff` sentinel (e.g. while charging).
    pub time_to_empty_s: Option<u32>,
    /// Time to full, seconds; `None` on the sentinel.
    pub time_to_full_s: Option<u32>,
    /// Task period in effect (scaling input for charge).
    pub task_period: u16,
}

impl GaugeReadout {
    /// Whether this readout may be trusted for charger
    /// control: battery present, model not reset, and the
    /// headline values plausible for a single Li-ion cell.
    /// Plausibility bounds are NARF policy, not silicon
    /// limits: 2.5–4.6 V, -20..80 C, SOC <= 100%.
    pub fn trusted_for_control(&self) -> Result<(), Error> {
        if !self.present {
            return Err(Error::BatteryAbsent);
        }
        if self.model_reset {
            return Err(Error::ModelReset);
        }
        if self.capacity_percent > 100 {
            return Err(Error::Implausible {
                field: "capacity_percent",
            });
        }
        if !(2_500_000..=4_600_000).contains(&self.voltage_uv) {
            return Err(Error::Implausible {
                field: "voltage_uv",
            });
        }
        if !(-200..=800).contains(&self.temp_deci_c) {
            return Err(Error::Implausible {
                field: "temp_deci_c",
            });
        }
        Ok(())
    }
}

fn charge_uah(raw: u16, cfg: &GaugeConfig, task_period: u16) -> Option<u32> {
    // Linux max17042: data * 5_000_000 / r_sns(uohm), with the
    // MAX77759 task-period correction data *= period / 5760.
    let rsense = cfg.rsense_uohm?;
    if rsense == 0 || task_period == 0 {
        return None;
    }
    let v = u64::from(raw) * 5_000_000 * u64::from(task_period)
        / u64::from(FG_DEFAULT_TASK_PERIOD)
        / u64::from(rsense);
    u32::try_from(v).ok()
}

fn current_ua(raw: u16, cfg: &GaugeConfig) -> Option<i32> {
    // Linux max17042: sign_extend(data) * 1_562_500 / r_sns.
    let rsense = cfg.rsense_uohm?;
    if rsense == 0 {
        return None;
    }
    let v = i64::from(raw as i16) * 1_562_500 / i64::from(rsense);
    i32::try_from(v).ok()
}

fn time_s(raw: u16) -> Option<u32> {
    // Linux max17042: data * 5625 / 1000 seconds, 0xffff is
    // the not-meaningful sentinel.
    if raw == u16::MAX {
        None
    } else {
        Some(u32::from(raw) * 5625 / 1000)
    }
}

/// Read the fuel gauge. Read-only; never writes, never loads
/// a model. Identity (DevName type) is checked first so a
/// different gauge at `0x36` is a permanent-identity failure,
/// not plausible-looking battery data.
pub fn read_gauge<B: Max77759Bus>(bus: &mut B, cfg: &GaugeConfig) -> Result<GaugeReadout, Error> {
    let devname = bus16(bus, ADDR_FUEL_GAUGE, FG_DEVNAME)?;
    if devname >> 9 != FG_DEVNAME_TYPE_MAX77759 {
        return Err(Error::IdentityMismatch { got: devname });
    }
    let status = bus16(bus, ADDR_FUEL_GAUGE, FG_STATUS)?;
    let repsoc = bus16(bus, ADDR_FUEL_GAUGE, FG_REPSOC)?;
    let vcell = bus16(bus, ADDR_FUEL_GAUGE, FG_VCELL)?;
    let avg_vcell = bus16(bus, ADDR_FUEL_GAUGE, FG_AVG_VCELL)?;
    let temp = bus16(bus, ADDR_FUEL_GAUGE, FG_TEMP)?;
    let task_period = bus16(bus, ADDR_FUEL_GAUGE, FG_TASKPERIOD)?;
    Ok(GaugeReadout {
        status,
        present: status & FG_STATUS_BATT_ABSENT == 0,
        model_reset: status & FG_STATUS_POR != 0,
        capacity_percent: (repsoc >> 8) as u8,
        // 78.125 uV/LSB = *625/8 (Linux max17042).
        voltage_uv: u32::from(vcell) * 625 / 8,
        voltage_avg_uv: u32::from(avg_vcell) * 625 / 8,
        // 1/256 C/LSB to deci-C (Linux max17042).
        temp_deci_c: i32::from(temp as i16) * 10 / 256,
        current_ua: current_ua(bus16(bus, ADDR_FUEL_GAUGE, FG_CURRENT)?, cfg),
        current_avg_ua: current_ua(bus16(bus, ADDR_FUEL_GAUGE, FG_AVG_CURRENT)?, cfg),
        charge_now_uah: charge_uah(bus16(bus, ADDR_FUEL_GAUGE, FG_REPCAP)?, cfg, task_period),
        charge_full_uah: charge_uah(bus16(bus, ADDR_FUEL_GAUGE, FG_FULLCAP)?, cfg, task_period),
        charge_full_design_uah: charge_uah(
            bus16(bus, ADDR_FUEL_GAUGE, FG_DESIGNCAP)?,
            cfg,
            task_period,
        ),
        cycles_percent: bus16(bus, ADDR_FUEL_GAUGE, FG_CYCLES)?,
        age_raw: bus16(bus, ADDR_FUEL_GAUGE, FG_AGE)?,
        time_to_empty_s: time_s(bus16(bus, ADDR_FUEL_GAUGE, FG_TTE)?),
        time_to_full_s: time_s(bus16(bus, ADDR_FUEL_GAUGE, FG_TTF)?),
        task_period,
    })
}

/// Charger input (CHGIN/VBUS) detail, `CHG_DETAILS_00[6:5]`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChginDetail {
    /// VBUS below undervoltage threshold.
    Undervoltage,
    /// VBUS present but marginal vs battery/system voltage.
    Marginal,
    /// VBUS above overvoltage threshold.
    Overvoltage,
    /// VBUS valid for charging.
    Valid,
}

/// Battery detail, `CHG_DETAILS_01[6:4]`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BatDetail {
    /// No battery, charger suspended.
    NoBattery,
    /// Battery below trickle threshold.
    Dead,
    /// Charging suspended on timer fault.
    TimerFault,
    /// Battery okay.
    Okay,
    /// Battery okay but below minimum system voltage.
    Undervoltage,
    /// Battery overvoltage.
    Overvoltage,
    /// Battery overcurrent.
    Overcurrent,
    /// Battery-only mode, level unavailable.
    BatteryOnly,
}

/// Charger state detail, `CHG_DETAILS_01[3:0]`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChgDetail {
    /// Prequalification (trickle).
    Prequal,
    /// Fast-charge constant current.
    ConstantCurrent,
    /// Fast-charge constant voltage.
    ConstantVoltage,
    /// Top-off.
    TopOff,
    /// Charge done.
    Done,
    /// Timer fault.
    TimerFault,
    /// Suspended: battery removal/thermal.
    SuspendedBatteryThermal,
    /// Off: input invalid or charger disabled.
    Off,
    /// Off: watchdog timer expired.
    OffWatchdog,
    /// Suspended under JEITA control.
    SuspendedJeita,
}

/// Charger mode, `CHG_CNFG_00[3:0]`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChargerMode {
    /// Charger off.
    Off,
    /// Buck charging on (`0x5`).
    ChargeBuckOn,
    /// OTG boost on (`0xa`): sourcing VBUS.
    OtgBoostOn,
}

/// One charger-status snapshot (read-only registers plus the
/// programmed mode/limits read back).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChargerStatus {
    /// `CHG_INT_OK`: CHG_OK and CHGIN_OK both set.
    pub input_valid: bool,
    /// Input detail.
    pub chgin: ChginDetail,
    /// Battery detail.
    pub bat: BatDetail,
    /// Charger state detail.
    pub chg: ChgDetail,
    /// `CHG_DETAILS_02` CHGIN status bit.
    pub chgin_present: bool,
    /// Programmed mode.
    pub mode: ChargerMode,
    /// Programmed fast-charge current limit, microamps.
    pub charge_current_ua: u32,
    /// Programmed float (CV) voltage, millivolts; `None` when
    /// the field holds a value outside both documented ranges.
    pub float_voltage_mv: Option<u32>,
    /// Programmed input current limit, microamps.
    pub input_limit_ua: u32,
}

/// Decode the CHGCC field (`CHG_CNFG_02[5:0]`): 133.33 mA
/// floor, 66.67 mA steps from selector offset 2, 4 A ceiling
/// (Linux max77759 charger linear range).
pub fn decode_charge_current_ua(field: u8) -> u32 {
    if field <= 2 {
        133_330
    } else {
        133_330 + u32::from(field - 2) * 66_670
    }
}

/// Encode a fast-charge current request, clamped to the
/// hardware range and rounded *down* to a selector step so a
/// plan never exceeds the requested/limit current.
pub fn encode_charge_current_ua(request_ua: u32) -> u8 {
    let clamped = request_ua.clamp(133_330, 4_000_000);
    let steps = (clamped - 133_330) / 66_670;
    (2 + steps).min(0x3f) as u8
}

/// Decode the CHG_CV_PRM field (`CHG_CNFG_04[5:0]`): selectors
/// `0x00..=0x32` are 4.00–4.50 V in 10 mV steps, `0x38..=0x39`
/// are 3.8/3.9 V; anything else is undocumented.
pub fn decode_float_voltage_mv(field: u8) -> Option<u32> {
    match field {
        0x00..=0x32 => Some(4000 + u32::from(field) * 10),
        0x38 => Some(3800),
        0x39 => Some(3900),
        _ => None,
    }
}

/// Encode a float-voltage request, clamped to 3.8–4.5 V and
/// rounded down so a plan never exceeds the limit voltage.
pub fn encode_float_voltage_mv(request_mv: u32) -> u8 {
    let clamped = request_mv.clamp(3800, 4500);
    if clamped < 4000 {
        if clamped < 3900 {
            0x38
        } else {
            0x39
        }
    } else {
        ((clamped - 4000) / 10) as u8
    }
}

/// Decode the CHGIN_ILIM field (`CHG_CNFG_09[6:0]`): 100 mA
/// floor, 25 mA steps from selector offset 3, 3.2 A ceiling.
pub fn decode_input_limit_ua(field: u8) -> u32 {
    if field <= 3 {
        100_000
    } else {
        (100_000 + u32::from(field - 3) * 25_000).min(3_200_000)
    }
}

/// Encode an input-limit request, clamped and rounded down.
pub fn encode_input_limit_ua(request_ua: u32) -> u8 {
    let clamped = request_ua.clamp(100_000, 3_200_000);
    let steps = (clamped - 100_000) / 25_000;
    (3 + steps).min(0x7f) as u8
}

/// Read charger status. Read-only. Reserved detail/mode
/// encodings are [`FailureClass::ReservedEncoding`], never
/// guessed at.
pub fn read_charger_status<B: Max77759Bus>(bus: &mut B) -> Result<ChargerStatus, Error> {
    let int_ok = bus8(bus, ADDR_CHARGER, REG_CHG_INT_OK)?;
    let details00 = bus8(bus, ADDR_CHARGER, REG_CHG_DETAILS_00)?;
    let details01 = bus8(bus, ADDR_CHARGER, REG_CHG_DETAILS_01)?;
    let details02 = bus8(bus, ADDR_CHARGER, REG_CHG_DETAILS_02)?;
    let cnfg00 = bus8(bus, ADDR_CHARGER, REG_CHG_CNFG_00)?;
    let cnfg02 = bus8(bus, ADDR_CHARGER, REG_CHG_CNFG_02)?;
    let cnfg04 = bus8(bus, ADDR_CHARGER, REG_CHG_CNFG_04)?;
    let cnfg09 = bus8(bus, ADDR_CHARGER, REG_CHG_CNFG_09)?;

    let chgin = match (details00 >> 5) & 0x3 {
        0 => ChginDetail::Undervoltage,
        1 => ChginDetail::Marginal,
        2 => ChginDetail::Overvoltage,
        _ => ChginDetail::Valid,
    };
    let bat = match (details01 >> 4) & 0x7 {
        0 => BatDetail::NoBattery,
        1 => BatDetail::Dead,
        2 => BatDetail::TimerFault,
        3 => BatDetail::Okay,
        4 => BatDetail::Undervoltage,
        5 => BatDetail::Overvoltage,
        6 => BatDetail::Overcurrent,
        _ => BatDetail::BatteryOnly,
    };
    let chg = match details01 & 0xf {
        0 => ChgDetail::Prequal,
        1 => ChgDetail::ConstantCurrent,
        2 => ChgDetail::ConstantVoltage,
        3 => ChgDetail::TopOff,
        4 => ChgDetail::Done,
        6 => ChgDetail::TimerFault,
        7 => ChgDetail::SuspendedBatteryThermal,
        8 => ChgDetail::Off,
        11 => ChgDetail::OffWatchdog,
        12 => ChgDetail::SuspendedJeita,
        v => {
            return Err(Error::Reserved {
                reg: REG_CHG_DETAILS_01,
                value: v,
            })
        }
    };
    let mode = match cnfg00 & 0xf {
        0 => ChargerMode::Off,
        0x5 => ChargerMode::ChargeBuckOn,
        0xa => ChargerMode::OtgBoostOn,
        v => {
            return Err(Error::Reserved {
                reg: REG_CHG_CNFG_00,
                value: v,
            })
        }
    };
    Ok(ChargerStatus {
        // CHG_INT_OK: CHGIN_OK bit6, CHG_OK bit4.
        input_valid: int_ok & (1 << 6) != 0 && int_ok & (1 << 4) != 0,
        chgin,
        bat,
        chg,
        chgin_present: details02 & (1 << 5) != 0,
        mode,
        charge_current_ua: decode_charge_current_ua(cnfg02 & 0x3f),
        float_voltage_mv: decode_float_voltage_mv(cnfg04 & 0x3f),
        input_limit_ua: decode_input_limit_ua(cnfg09 & 0x7f),
    })
}

/// Which CC pin is the active (non-VCONN) line.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcPin {
    /// CC1 active.
    Cc1,
    /// CC2 active.
    Cc2,
}

/// Type-C role readout for the DWC3 glue (#5682): what the
/// connector is doing, decoded from TCPCI `CC_STATUS` +
/// `POWER_STATUS`. This is a readout seam only — role
/// *switching* belongs to TCPM/DWC3 policy, not here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypecRole {
    /// Nothing attached (both CC open, no VBUS sourcing).
    Detached,
    /// Partner is a source (Rp seen / VBUS sinking): we are
    /// the sink, DWC3 runs as gadget (UFP).
    SinkGadget {
        /// Active CC pin.
        pin: CcPin,
        /// Advertised Rp current class from CC state:
        /// 0 = default, 1 = 1.5 A, 2 = 3.0 A.
        rp_class: u8,
    },
    /// Partner is a sink (Rd seen / VBUS sourcing): we are
    /// the source, DWC3 runs as host (DFP).
    SourceHost {
        /// Active CC pin.
        pin: CcPin,
    },
    /// Both CC lines show Ra (audio accessory) or both show
    /// Rd (debug accessory): no USB data role.
    Accessory,
    /// Encodings disagree (e.g. sourcing and sinking both
    /// reported, or CC state contradicts power status):
    /// DWC3 must not pick a role from this.
    Ambiguous,
}

/// Full Type-C snapshot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecReadout {
    /// Decoded role for DWC3.
    pub role: TypecRole,
    /// Raw CC1 state field.
    pub cc1: u8,
    /// Raw CC2 state field.
    pub cc2: u8,
    /// VBUS present (`POWER_STATUS` bit2).
    pub vbus_present: bool,
    /// Sourcing VBUS (bit4).
    pub sourcing_vbus: bool,
    /// Sinking VBUS (bit0).
    pub sinking_vbus: bool,
    /// VCONN present (bit1).
    pub vconn_present: bool,
}

/// Decode a TCPCI snapshot. CC state values are
/// role-dependent in TCPCI (as sink: 1/2/3 = Rp
/// default/1.5A/3A; as source: 1 = Ra, 2 = Rd), so the
/// power-status sourcing/sinking bits disambiguate; when they
/// cannot, the result is [`TypecRole::Ambiguous`], never a
/// guess.
pub fn decode_typec(cc_status: u8, power_status: u8) -> TypecReadout {
    let cc1 = cc_status & 0x3;
    let cc2 = (cc_status >> 2) & 0x3;
    let sourcing = power_status & (1 << 4) != 0;
    let sinking = power_status & (1 << 0) != 0;
    let role = if sourcing && sinking {
        TypecRole::Ambiguous
    } else if cc1 == 0 && cc2 == 0 {
        if sourcing || sinking {
            TypecRole::Ambiguous
        } else {
            TypecRole::Detached
        }
    } else if sinking {
        // We sink: a non-open CC is the partner's Rp.
        match (cc1, cc2) {
            (v, 0) => TypecRole::SinkGadget {
                pin: CcPin::Cc1,
                rp_class: v - 1,
            },
            (0, v) => TypecRole::SinkGadget {
                pin: CcPin::Cc2,
                rp_class: v - 1,
            },
            _ => TypecRole::Ambiguous,
        }
    } else if sourcing {
        // We source: 2 = partner Rd, 1 = Ra (cable/accessory).
        match (cc1, cc2) {
            (2, 0) | (2, 1) => TypecRole::SourceHost { pin: CcPin::Cc1 },
            (0, 2) | (1, 2) => TypecRole::SourceHost { pin: CcPin::Cc2 },
            (1, 1) | (2, 2) => TypecRole::Accessory,
            _ => TypecRole::Ambiguous,
        }
    } else {
        // Attached-looking CC but no power role yet (attach
        // debounce / DRP toggle): not a DWC3 role yet.
        TypecRole::Ambiguous
    };
    TypecReadout {
        role,
        cc1,
        cc2,
        vbus_present: power_status & (1 << 2) != 0,
        sourcing_vbus: sourcing,
        sinking_vbus: sinking,
        vconn_present: power_status & (1 << 1) != 0,
    }
}

/// Read the Type-C role snapshot from the TCPC block.
pub fn read_typec_role<B: Max77759Bus>(bus: &mut B) -> Result<TypecReadout, Error> {
    let cc = bus8(bus, ADDR_TCPC, TCPC_CC_STATUS)?;
    let power = bus8(bus, ADDR_TCPC, TCPC_POWER_STATUS)?;
    Ok(decode_typec(cc, power))
}

/// Explicit charger limits. Defaults are NARF desk policy:
/// 80% charge cap, 0–45 C battery guard band, float voltage
/// capped at the upstream driver's 4.30 V default. These are
/// policy ceilings, not silicon maxima; a plan is clamped to
/// the tighter of request, limit, and hardware range.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChargeLimits {
    /// Desk charge limit, percent SOC. Charging is refused
    /// at or above this.
    pub desk_limit_percent: u8,
    /// Battery temperature guard, low bound, deci-C.
    pub temp_min_deci_c: i32,
    /// Battery temperature guard, high bound, deci-C.
    pub temp_max_deci_c: i32,
    /// Fast-charge current ceiling, microamps.
    pub max_charge_current_ua: u32,
    /// Float voltage ceiling, millivolts.
    pub max_float_voltage_mv: u32,
    /// Input current limit ceiling, microamps.
    pub max_input_limit_ua: u32,
}

impl Default for ChargeLimits {
    fn default() -> Self {
        Self {
            desk_limit_percent: 80,
            temp_min_deci_c: 0,
            temp_max_deci_c: 450,
            max_charge_current_ua: 2_266_770,
            max_float_voltage_mv: 4300,
            max_input_limit_ua: 3_000_000,
        }
    }
}

/// Evidence legs for charger control. All default to `false`:
/// control is off/read-only until each leg is set by whoever
/// validated it. `silicon_validated` in particular must only
/// be set after on-device validation of gauge readout and
/// charger behaviour — it is not settable by readout success
/// alone in this lane.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// Charger control validated on panther silicon.
    pub silicon_validated: bool,
    /// Battery model trusted (stock model present/restored;
    /// a POR gauge fails this via [`GaugeReadout`]).
    pub battery_model_trusted: bool,
}

/// Why the gate refused charger control.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Silicon validation leg not set: read-only until then.
    NotSiliconValidated,
    /// Battery-model leg not set.
    ModelNotTrusted,
    /// Gauge readout untrusted (absent/POR/implausible).
    GaugeUntrusted,
    /// SOC at/above the desk limit.
    DeskLimitReached {
        /// SOC seen, percent.
        soc_percent: u8,
        /// Limit in effect, percent.
        limit_percent: u8,
    },
    /// Battery temperature outside the guard band.
    TempOutOfGuard {
        /// Temperature seen, deci-C.
        temp_deci_c: i32,
    },
    /// Charger input not valid (no/invalid VBUS).
    InputInvalid,
    /// Battery detail is not healthy enough to charge.
    BatteryUnhealthy {
        /// Detail seen.
        bat: BatDetail,
    },
    /// Charger is in OTG boost (sourcing VBUS); buck charging
    /// must not be planned over it.
    OtgActive,
    /// OTG boost requested while buck charging is active:
    /// stop charging first, never flip modes under load.
    BuckActive,
    /// OTG boost requested while a valid external VBUS input
    /// is present: sourcing into a live input is refused.
    VbusInputPresent,
    /// TCPC role is not source/host: boost only follows a
    /// clean DFP decision, never a guessed role.
    NotSourceHost,
    /// SOC below the boost floor: the battery must keep a
    /// reserve; sourcing VBUS into a peripheral is optional
    /// load, not a reason to drain the phone.
    SocBelowBoostFloor {
        /// SOC seen, percent.
        soc_percent: u8,
        /// Floor in effect, percent.
        floor_percent: u8,
    },
}

/// One register write in a charge plan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegWrite {
    /// I2C address.
    pub addr: u8,
    /// Register.
    pub reg: u8,
    /// Mask of bits this write owns (read-modify-write).
    pub mask: u8,
    /// Value for the masked bits.
    pub value: u8,
}

/// A gated charge plan: the writes that set limits and enter
/// buck-charge mode, in order (limits first, mode last, so
/// charging never starts at stale limits). Produced only by
/// [`ChargeGate::plan_charge`]; applying it is the caller's
/// bus work, read-modify-write per [`RegWrite::mask`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChargePlan {
    /// Writes to apply, in order.
    pub writes: [RegWrite; 4],
    /// Effective (clamped, selector-rounded) charge current.
    pub charge_current_ua: u32,
    /// Effective float voltage.
    pub float_voltage_mv: u32,
    /// Effective input limit.
    pub input_limit_ua: u32,
}

/// The stop plan: mode off. Never gated — stopping charging
/// must not depend on gauge trust or silicon evidence.
pub fn stop_plan() -> RegWrite {
    RegWrite {
        addr: ADDR_CHARGER,
        reg: REG_CHG_CNFG_00,
        mask: 0x0f,
        value: 0,
    }
}

/// Charger control gate. Defaults to read-only
/// ([`Evidence::default`]); there is no path from a request
/// to a charge plan that skips the gate.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ChargeGate {
    /// Evidence legs.
    pub evidence: Evidence,
    /// Limits in effect.
    pub limits: ChargeLimits,
}

/// What the caller asks for; clamped to limits/hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChargeRequest {
    /// Requested fast-charge current, microamps.
    pub charge_current_ua: u32,
    /// Requested float voltage, millivolts.
    pub float_voltage_mv: u32,
    /// Requested input limit, microamps.
    pub input_limit_ua: u32,
}

impl ChargeGate {
    /// Whether control is enabled at all (both evidence legs).
    pub fn control_enabled(&self) -> bool {
        self.evidence.silicon_validated && self.evidence.battery_model_trusted
    }

    /// Plan starting/re-rating buck charging, or refuse.
    /// Checks, in order: evidence legs, gauge trust, desk
    /// limit, temperature guard, input validity, battery
    /// health, OTG conflict. Any refusal is
    /// [`FailureClass::SafetyGate`] via [`Error::Gate`].
    pub fn plan_charge(
        &self,
        gauge: &GaugeReadout,
        status: &ChargerStatus,
        request: &ChargeRequest,
    ) -> Result<ChargePlan, Error> {
        if !self.evidence.silicon_validated {
            return Err(Error::Gate(GateError::NotSiliconValidated));
        }
        if !self.evidence.battery_model_trusted {
            return Err(Error::Gate(GateError::ModelNotTrusted));
        }
        gauge
            .trusted_for_control()
            .map_err(|_| Error::Gate(GateError::GaugeUntrusted))?;
        if gauge.capacity_percent >= self.limits.desk_limit_percent {
            return Err(Error::Gate(GateError::DeskLimitReached {
                soc_percent: gauge.capacity_percent,
                limit_percent: self.limits.desk_limit_percent,
            }));
        }
        if gauge.temp_deci_c < self.limits.temp_min_deci_c
            || gauge.temp_deci_c > self.limits.temp_max_deci_c
        {
            return Err(Error::Gate(GateError::TempOutOfGuard {
                temp_deci_c: gauge.temp_deci_c,
            }));
        }
        if !status.input_valid || status.chgin != ChginDetail::Valid {
            return Err(Error::Gate(GateError::InputInvalid));
        }
        if status.bat != BatDetail::Okay {
            return Err(Error::Gate(GateError::BatteryUnhealthy { bat: status.bat }));
        }
        if status.mode == ChargerMode::OtgBoostOn {
            return Err(Error::Gate(GateError::OtgActive));
        }

        let cc_field = encode_charge_current_ua(
            request
                .charge_current_ua
                .min(self.limits.max_charge_current_ua),
        );
        let cv_field = encode_float_voltage_mv(
            request
                .float_voltage_mv
                .min(self.limits.max_float_voltage_mv),
        );
        let ilim_field =
            encode_input_limit_ua(request.input_limit_ua.min(self.limits.max_input_limit_ua));
        Ok(ChargePlan {
            writes: [
                RegWrite {
                    addr: ADDR_CHARGER,
                    reg: REG_CHG_CNFG_02,
                    mask: 0x3f,
                    value: cc_field,
                },
                RegWrite {
                    addr: ADDR_CHARGER,
                    reg: REG_CHG_CNFG_04,
                    mask: 0x3f,
                    value: cv_field,
                },
                RegWrite {
                    addr: ADDR_CHARGER,
                    reg: REG_CHG_CNFG_09,
                    mask: 0x7f,
                    value: ilim_field,
                },
                RegWrite {
                    addr: ADDR_CHARGER,
                    reg: REG_CHG_CNFG_00,
                    mask: 0x0f,
                    value: 0x5,
                },
            ],
            charge_current_ua: decode_charge_current_ua(cc_field),
            float_voltage_mv: decode_float_voltage_mv(cv_field).unwrap_or(0),
            input_limit_ua: decode_input_limit_ua(ilim_field),
        })
    }
}

/// A gated OTG-boost plan: the single mode write that enters
/// `OtgBoostOn` (`CHG_CNFG_00[3:0] = 0xa`, the documented
/// encoding [`ChargerMode`] already decodes), plus the stop
/// write that leaves it. No boost current limit is planned:
/// no such field is established in this model, and inventing
/// one would be worse than stating the seam — the silicon
/// lane adds it with cited evidence or the hardware default
/// is measured and recorded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BoostPlan {
    /// Write entering OTG boost.
    pub start: RegWrite,
    /// Write leaving OTG boost (mode off). Never gated.
    pub stop: RegWrite,
}

/// OTG VBUS-boost gate (#5682 remainder, #5686 OTG-denied
/// lean): sourcing VBUS is denied by default and authorised
/// only against the same evidence legs as charger control,
/// plus a clean source/host TCPC decision, a trusted gauge,
/// SOC at/above the boost floor, battery temperature inside
/// the guard band, healthy battery detail, no buck charging,
/// and no valid external VBUS input to source into.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BoostGate {
    /// Evidence legs (shared with [`ChargeGate`]).
    pub evidence: Evidence,
    /// Temperature guard band source.
    pub limits: ChargeLimits,
    /// Minimum SOC to source VBUS, percent. Desk policy
    /// (reserve for the phone itself), not a silicon limit.
    pub min_soc_percent: u8,
}

impl Default for BoostGate {
    fn default() -> Self {
        Self {
            evidence: Evidence::default(),
            limits: ChargeLimits::default(),
            min_soc_percent: 20,
        }
    }
}

impl BoostGate {
    /// Whether boost control is enabled at all (both legs).
    pub fn control_enabled(&self) -> bool {
        self.evidence.silicon_validated && self.evidence.battery_model_trusted
    }

    /// Plan entering OTG boost, or refuse. Checks, in order:
    /// evidence legs, TCPC source/host role, gauge trust, SOC
    /// floor, temperature guard, battery health, buck
    /// conflict, external VBUS input. Already boosting is a
    /// refusal too (`OtgActive`): re-planning a live boost
    /// hides who owns it.
    pub fn plan_otg_boost(
        &self,
        gauge: &GaugeReadout,
        status: &ChargerStatus,
        role: TypecRole,
    ) -> Result<BoostPlan, Error> {
        if !self.evidence.silicon_validated {
            return Err(Error::Gate(GateError::NotSiliconValidated));
        }
        if !self.evidence.battery_model_trusted {
            return Err(Error::Gate(GateError::ModelNotTrusted));
        }
        if !matches!(role, TypecRole::SourceHost { .. }) {
            return Err(Error::Gate(GateError::NotSourceHost));
        }
        gauge
            .trusted_for_control()
            .map_err(|_| Error::Gate(GateError::GaugeUntrusted))?;
        if gauge.capacity_percent < self.min_soc_percent {
            return Err(Error::Gate(GateError::SocBelowBoostFloor {
                soc_percent: gauge.capacity_percent,
                floor_percent: self.min_soc_percent,
            }));
        }
        if gauge.temp_deci_c < self.limits.temp_min_deci_c
            || gauge.temp_deci_c > self.limits.temp_max_deci_c
        {
            return Err(Error::Gate(GateError::TempOutOfGuard {
                temp_deci_c: gauge.temp_deci_c,
            }));
        }
        if status.bat != BatDetail::Okay {
            return Err(Error::Gate(GateError::BatteryUnhealthy { bat: status.bat }));
        }
        match status.mode {
            ChargerMode::ChargeBuckOn => return Err(Error::Gate(GateError::BuckActive)),
            ChargerMode::OtgBoostOn => return Err(Error::Gate(GateError::OtgActive)),
            ChargerMode::Off => {}
        }
        if status.input_valid && status.chgin == ChginDetail::Valid {
            return Err(Error::Gate(GateError::VbusInputPresent));
        }
        Ok(BoostPlan {
            start: RegWrite {
                addr: ADDR_CHARGER,
                reg: REG_CHG_CNFG_00,
                mask: 0x0f,
                value: 0xa,
            },
            stop: stop_plan(),
        })
    }
}

/// Apply a plan's writes read-modify-write over the bus seam.
/// Stopping ([`stop_plan`]) uses the same path with one write.
pub fn apply_writes<B: Max77759Bus>(bus: &mut B, writes: &[RegWrite]) -> Result<(), Error> {
    for w in writes {
        let cur = bus8(bus, w.addr, w.reg)?;
        let next = (cur & !w.mask) | (w.value & w.mask);
        bus.write8(w.addr, w.reg, next)
            .map_err(|fault| Error::Bus {
                addr: w.addr,
                reg: w.reg,
                fault,
            })?;
    }
    Ok(())
}

/// Decoded TOP `INTSRC`: which sub-blocks report a pending
/// interrupt. Bits outside the documented CHGR/TOPSYS/MaxQ
/// set are reported as `unknown_bits`, never masked away —
/// an undocumented source is a finding, not noise.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntSrc {
    pub raw: u8,
    pub charger: bool,
    pub topsys: bool,
    pub maxq: bool,
    pub unknown_bits: u8,
}

pub fn decode_intsrc(raw: u8) -> IntSrc {
    IntSrc {
        raw,
        charger: raw & INTSRC_CHGR != 0,
        topsys: raw & INTSRC_TOPSYS != 0,
        maxq: raw & INTSRC_MAXQ != 0,
        unknown_bits: raw & !(INTSRC_CHGR | INTSRC_TOPSYS | INTSRC_MAXQ),
    }
}

/// One read-only IRQ service pass. Charger pending reads
/// `CHG_INT` raw plus the decoded charger status; TOPSYS
/// pending reads `TOPSYS_INT` raw (its bit semantics are not
/// evidenced in this tree, so none are invented); MaxQ is
/// named pending only. Nothing is written: interrupt-clear
/// semantics are not evidenced here, and clearing an IRQ we
/// cannot decode would hide the event from whoever can.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrqReport {
    pub intsrc: IntSrc,
    pub charger_int_raw: Option<u8>,
    pub charger: Option<ChargerStatus>,
    pub topsys_int_raw: Option<u8>,
}

pub fn service_irq_readonly<B: Max77759Bus>(bus: &mut B) -> Result<IrqReport, Error> {
    let intsrc = decode_intsrc(bus8(bus, ADDR_PMIC_TOP, REG_INTSRC)?);
    let (charger_int_raw, charger) = if intsrc.charger {
        (
            Some(bus8(bus, ADDR_CHARGER, REG_CHG_INT)?),
            Some(read_charger_status(bus)?),
        )
    } else {
        (None, None)
    };
    let topsys_int_raw = if intsrc.topsys {
        Some(bus8(bus, ADDR_PMIC_TOP, REG_TOPSYS_INT)?)
    } else {
        None
    };
    Ok(IrqReport {
        intsrc,
        charger_int_raw,
        charger,
        topsys_int_raw,
    })
}

/// Power-supply status projection (Linux `POWER_SUPPLY_STATUS_*`
/// shape) from gauge + charger + Type-C readout. Pure decode;
/// it authorises nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SupplyStatus {
    Charging,
    Discharging,
    Full,
    NotCharging,
    Unknown,
}

/// The consumer-facing supply snapshot a power-supply class
/// registration would publish. `capacity_percent` is `None`
/// when the battery is absent — a percentage for a missing
/// pack would be fiction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SupplyReadout {
    pub status: SupplyStatus,
    pub present: bool,
    pub capacity_percent: Option<u8>,
    pub voltage_uv: u32,
    pub temp_deci_c: i32,
    pub current_ua: Option<i32>,
    pub input_valid: bool,
    pub typec_role: TypecRole,
}

pub fn project_supply(
    gauge: &GaugeReadout,
    charger: &ChargerStatus,
    typec: &TypecReadout,
) -> SupplyReadout {
    let status = if !gauge.present {
        SupplyStatus::Unknown
    } else if charger.mode == ChargerMode::OtgBoostOn {
        SupplyStatus::Discharging
    } else if charger.input_valid && charger.chg == ChgDetail::Done {
        SupplyStatus::Full
    } else if charger.mode == ChargerMode::ChargeBuckOn
        && matches!(
            charger.chg,
            ChgDetail::Prequal
                | ChgDetail::ConstantCurrent
                | ChgDetail::ConstantVoltage
                | ChgDetail::TopOff
        )
    {
        SupplyStatus::Charging
    } else if charger.input_valid || charger.chgin_present {
        // Input present but the charger is off/suspended/done
        // without a valid-input full verdict: not charging,
        // and not discharging into a live input either.
        SupplyStatus::NotCharging
    } else {
        SupplyStatus::Discharging
    };
    SupplyReadout {
        status,
        present: gauge.present,
        capacity_percent: gauge.present.then_some(gauge.capacity_percent),
        voltage_uv: gauge.voltage_uv,
        temp_deci_c: gauge.temp_deci_c,
        current_ua: gauge.current_ua,
        input_valid: charger.input_valid,
        typec_role: typec.role,
    }
}

/// Whole-part read-only probe report, in safety order:
/// identity first (a wrong part at `0x66` stops the probe
/// before any other block is trusted), then gauge, charger
/// and Type-C readout, then the supply projection. Probe
/// writes nothing and produces no charge/boost plan — control
/// stays behind [`ChargeGate`]/[`BoostGate`] with their
/// evidence legs defaulting false.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    pub identity: Identity,
    pub gauge: GaugeReadout,
    pub charger: ChargerStatus,
    pub typec: TypecReadout,
    pub supply: SupplyReadout,
}

pub fn probe_readonly<B: Max77759Bus>(
    bus: &mut B,
    cfg: &GaugeConfig,
) -> Result<ProbeReport, Error> {
    let identity = read_identity(bus)?;
    let gauge = read_gauge(bus, cfg)?;
    let charger = read_charger_status(bus)?;
    let typec = read_typec_role(bus)?;
    let supply = project_supply(&gauge, &charger, &typec);
    Ok(ProbeReport {
        identity,
        gauge,
        charger,
        typec,
        supply,
    })
}

#[cfg(feature = "kernel-test")]
#[path = "max77759_tests.rs"]
mod tests;
