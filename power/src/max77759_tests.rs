// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the MAX77759 model (#5686): identity and
//! gauge scaling against Linux `max17042_battery.c` formulas,
//! charger detail decode and selector encodings against
//! `max77759_charger.c`, TCPCI role decode for the DWC3 seam,
//! and the charger-control gate — default read-only, 80% desk
//! limit, temperature guard, trusted-gauge requirement — with
//! failure classification for every refusal path. Fixture
//! values are arithmetic vectors, not panther measurements.

extern crate alloc;

use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

// Fixture bodies return `Result<(), &'static str>` for `?`
// ergonomics; each `smoke_*` wrapper maps that onto
// `TestResult` so the kernel-test registry can run them.

use super::{
    apply_writes, decode_charge_current_ua, decode_float_voltage_mv, decode_input_limit_ua,
    decode_intsrc, decode_typec, encode_charge_current_ua, encode_float_voltage_mv,
    encode_input_limit_ua, probe_readonly, project_supply, read_charger_status, read_gauge,
    read_identity, read_typec_role, service_irq_readonly, stop_plan, BatDetail, BoostGate,
    BusFault, CcPin, ChargeGate, ChargeLimits, ChargeRequest, ChargerMode, ChgDetail, ChginDetail,
    Error, Evidence, FailureClass, GateError, GaugeConfig, Max77759Bus, SupplyStatus, TypecRole,
    ADDR_CHARGER, ADDR_FUEL_GAUGE, ADDR_PMIC_TOP, ADDR_TCPC, FG_AGE, FG_AVG_CURRENT, FG_AVG_VCELL,
    FG_CURRENT, FG_CYCLES, FG_DESIGNCAP, FG_DEVNAME, FG_FULLCAP, FG_REPCAP, FG_REPSOC, FG_STATUS,
    FG_TASKPERIOD, FG_TEMP, FG_TTE, FG_TTF, FG_VCELL, REG_CHG_CNFG_00, REG_CHG_CNFG_02,
    REG_CHG_CNFG_04, REG_CHG_CNFG_09, REG_CHG_DETAILS_00, REG_CHG_DETAILS_01, REG_CHG_DETAILS_02,
    REG_CHG_INT, REG_CHG_INT_OK, REG_INTSRC, REG_OTP_REVISION, REG_PMIC_ID, REG_PMIC_REVISION,
    REG_TOPSYS_INT, TCPC_CC_STATUS, TCPC_POWER_STATUS,
};

/// Register-file fixture bus with fault injection and a write
/// log, so tests can prove readout never writes and refused
/// plans write nothing.
#[derive(Default)]
struct FixtureBus {
    regs8: Vec<(u8, u8, u8)>,
    regs16: Vec<(u8, u8, u16)>,
    writes: Vec<(u8, u8, u8)>,
    fault_addr: Option<u8>,
}

impl FixtureBus {
    fn set8(&mut self, addr: u8, reg: u8, value: u8) {
        self.regs8.retain(|&(a, r, _)| !(a == addr && r == reg));
        self.regs8.push((addr, reg, value));
    }
    fn set16(&mut self, addr: u8, reg: u8, value: u16) {
        self.regs16.retain(|&(a, r, _)| !(a == addr && r == reg));
        self.regs16.push((addr, reg, value));
    }
    fn get8(&self, addr: u8, reg: u8) -> u8 {
        self.regs8
            .iter()
            .find(|&&(a, r, _)| a == addr && r == reg)
            .map(|&(_, _, v)| v)
            .unwrap_or(0)
    }
}

impl Max77759Bus for FixtureBus {
    fn read8(&mut self, addr: u8, reg: u8) -> Result<u8, BusFault> {
        if self.fault_addr == Some(addr) {
            return Err(BusFault::Nack);
        }
        Ok(self.get8(addr, reg))
    }
    fn write8(&mut self, addr: u8, reg: u8, value: u8) -> Result<(), BusFault> {
        if self.fault_addr == Some(addr) {
            return Err(BusFault::Nack);
        }
        self.writes.push((addr, reg, value));
        self.set8(addr, reg, value);
        Ok(())
    }
    fn read16(&mut self, addr: u8, reg: u8) -> Result<u16, BusFault> {
        if self.fault_addr == Some(addr) {
            return Err(BusFault::Nack);
        }
        Ok(self
            .regs16
            .iter()
            .find(|&&(a, r, _)| a == addr && r == reg)
            .map(|&(_, _, v)| v)
            .unwrap_or(0))
    }
}

/// Healthy gauge fixture: 65% SOC, 4.0 V, 25 C, charging.
/// Scaling vectors double-checked in the readout test.
fn gauge_bus() -> FixtureBus {
    let mut bus = FixtureBus::default();
    bus.set16(ADDR_FUEL_GAUGE, FG_DEVNAME, 0x31 << 9);
    bus.set16(ADDR_FUEL_GAUGE, FG_STATUS, 0);
    bus.set16(ADDR_FUEL_GAUGE, FG_REPSOC, 65 << 8);
    // 51200 * 625 / 8 = 4_000_000 uV.
    bus.set16(ADDR_FUEL_GAUGE, FG_VCELL, 51_200);
    bus.set16(ADDR_FUEL_GAUGE, FG_AVG_VCELL, 51_200);
    // 6400 / 256 = 25.0 C.
    bus.set16(ADDR_FUEL_GAUGE, FG_TEMP, 6400);
    bus.set16(ADDR_FUEL_GAUGE, FG_TASKPERIOD, 5760);
    bus.set16(ADDR_FUEL_GAUGE, FG_CURRENT, 1854);
    bus.set16(ADDR_FUEL_GAUGE, FG_AVG_CURRENT, 1854);
    bus.set16(ADDR_FUEL_GAUGE, FG_REPCAP, 5630);
    bus.set16(ADDR_FUEL_GAUGE, FG_FULLCAP, 8660);
    bus.set16(ADDR_FUEL_GAUGE, FG_DESIGNCAP, 9048);
    bus.set16(ADDR_FUEL_GAUGE, FG_CYCLES, 250);
    bus.set16(ADDR_FUEL_GAUGE, FG_AGE, 0x5c17);
    bus.set16(ADDR_FUEL_GAUGE, FG_TTE, 0xffff);
    bus.set16(ADDR_FUEL_GAUGE, FG_TTF, 1600);
    bus
}

/// Healthy charger fixture: valid input, battery okay,
/// constant-current charging at the upstream default limits.
fn charger_bus() -> FixtureBus {
    let mut bus = gauge_bus();
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, (1 << 6) | (1 << 4));
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_00, 3 << 5);
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_01, (3 << 4) | 1);
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_02, 1 << 5);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0x5);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_02, 34);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_04, 30);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_09, 119);
    bus
}

fn rsense() -> GaugeConfig {
    GaugeConfig {
        rsense_uohm: Some(10_000),
    }
}

fn open_gate() -> ChargeGate {
    ChargeGate {
        evidence: Evidence {
            silicon_validated: true,
            battery_model_trusted: true,
        },
        limits: ChargeLimits::default(),
    }
}

fn request() -> ChargeRequest {
    ChargeRequest {
        charge_current_ua: 4_000_000,
        float_voltage_mv: 4500,
        input_limit_ua: 3_200_000,
    }
}

fn smoke_identity() -> TestResult {
    match smoke_identity_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_identity_inner() -> Result<(), &'static str> {
    let mut bus = FixtureBus::default();
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_ID, 59);
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_REVISION, 2);
    bus.set8(ADDR_PMIC_TOP, REG_OTP_REVISION, 1);
    bus.set8(ADDR_PMIC_TOP, REG_INTSRC, 0x1);
    let id = read_identity(&mut bus).map_err(|_| "identity read failed")?;
    if id.pmic_id != 59 || id.pmic_revision != 2 || id.intsrc != 1 {
        return Err("identity fields wrong");
    }
    if !bus.writes.is_empty() {
        return Err("readout wrote to the bus");
    }
    // Wrong part at 0x66: permanent identity failure.
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_ID, 42);
    match read_identity(&mut bus) {
        Err(e) if e.class() == FailureClass::PermanentIdentity => {}
        _ => return Err("identity mismatch not classified permanent"),
    }
    // Nothing answers: transient bus failure.
    bus.fault_addr = Some(ADDR_PMIC_TOP);
    match read_identity(&mut bus) {
        Err(e) if e.class() == FailureClass::TransientBus => Ok(()),
        _ => Err("nack not classified transient"),
    }
}

fn smoke_gauge_readout() -> TestResult {
    match smoke_gauge_readout_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gauge_readout_inner() -> Result<(), &'static str> {
    let mut bus = gauge_bus();
    let g = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    if g.capacity_percent != 65 || g.voltage_uv != 4_000_000 || g.temp_deci_c != 250 {
        return Err("gauge headline scaling wrong");
    }
    // 1854 * 1_562_500 / 10_000 = 289_687 uA charging.
    if g.current_ua != Some(289_687) || g.current_avg_ua != Some(289_687) {
        return Err("gauge current scaling wrong");
    }
    // 8660 * 5_000_000 / 10_000 = 4_330_000 uAh; design 9048.
    if g.charge_full_uah != Some(4_330_000)
        || g.charge_full_design_uah != Some(4_524_000)
        || g.charge_now_uah != Some(2_815_000)
    {
        return Err("gauge charge scaling wrong");
    }
    if g.time_to_empty_s.is_some() || g.time_to_full_s != Some(9000) {
        return Err("gauge time sentinel/scaling wrong");
    }
    if g.cycles_percent != 250 || !g.present || g.model_reset {
        return Err("gauge status decode wrong");
    }
    g.trusted_for_control()
        .map_err(|_| "healthy gauge not trusted")?;
    if !bus.writes.is_empty() {
        return Err("gauge readout wrote to the bus");
    }
    Ok(())
}

fn smoke_gauge_no_rsense_and_task_period() -> TestResult {
    match smoke_gauge_no_rsense_and_task_period_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gauge_no_rsense_and_task_period_inner() -> Result<(), &'static str> {
    // Unknown shunt: current/charge unknown, never guessed;
    // SOC/voltage/temp still read.
    let mut bus = gauge_bus();
    let g = read_gauge(&mut bus, &GaugeConfig::default()).map_err(|_| "gauge read failed")?;
    if g.current_ua.is_some() || g.charge_now_uah.is_some() || g.capacity_percent != 65 {
        return Err("missing rsense must yield unknown current/charge");
    }
    // Half task period halves charge scaling (MAX77759
    // task-period correction), current unscaled.
    bus.set16(ADDR_FUEL_GAUGE, FG_TASKPERIOD, 2880);
    let g = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    if g.charge_full_uah != Some(2_165_000) || g.current_ua != Some(289_687) {
        return Err("task-period charge correction wrong");
    }
    Ok(())
}

fn smoke_gauge_untrusted() -> TestResult {
    match smoke_gauge_untrusted_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gauge_untrusted_inner() -> Result<(), &'static str> {
    // POR: model reset, untrusted data.
    let mut bus = gauge_bus();
    bus.set16(ADDR_FUEL_GAUGE, FG_STATUS, 1 << 1);
    let g = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match g.trusted_for_control() {
        Err(e) if e.class() == FailureClass::UntrustedData => {}
        _ => return Err("POR gauge trusted for control"),
    }
    // Battery absent.
    bus.set16(ADDR_FUEL_GAUGE, FG_STATUS, 1 << 3);
    let g = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    if g.present || g.trusted_for_control().is_ok() {
        return Err("absent battery trusted");
    }
    // Implausible voltage (1.0 V cell).
    bus.set16(ADDR_FUEL_GAUGE, FG_STATUS, 0);
    bus.set16(ADDR_FUEL_GAUGE, FG_VCELL, 12_800);
    let g = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match g.trusted_for_control() {
        Err(Error::Implausible {
            field: "voltage_uv",
        }) => {}
        _ => return Err("implausible voltage trusted"),
    }
    // Wrong gauge identity at 0x36.
    bus.set16(ADDR_FUEL_GAUGE, FG_DEVNAME, 0x20 << 9);
    match read_gauge(&mut bus, &rsense()) {
        Err(e) if e.class() == FailureClass::PermanentIdentity => Ok(()),
        _ => Err("gauge identity mismatch not permanent"),
    }
}

fn smoke_charger_status() -> TestResult {
    match smoke_charger_status_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_charger_status_inner() -> Result<(), &'static str> {
    let mut bus = charger_bus();
    let s = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    if !s.input_valid
        || s.chgin != ChginDetail::Valid
        || s.bat != BatDetail::Okay
        || s.chg != ChgDetail::ConstantCurrent
        || !s.chgin_present
        || s.mode != ChargerMode::ChargeBuckOn
    {
        return Err("charger detail decode wrong");
    }
    if s.charge_current_ua != 2_266_770
        || s.float_voltage_mv != Some(4300)
        || s.input_limit_ua != 3_000_000
    {
        return Err("charger limit readback wrong");
    }
    if !bus.writes.is_empty() {
        return Err("charger readout wrote to the bus");
    }
    // Reserved CHG detail (5) and reserved mode (1) are
    // classified, never guessed.
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_01, (3 << 4) | 5);
    match read_charger_status(&mut bus) {
        Err(e) if e.class() == FailureClass::ReservedEncoding => {}
        _ => return Err("reserved chg detail not classified"),
    }
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_01, (3 << 4) | 1);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 1);
    match read_charger_status(&mut bus) {
        Err(e) if e.class() == FailureClass::ReservedEncoding => Ok(()),
        _ => Err("reserved mode not classified"),
    }
}

fn smoke_selector_encodings() -> TestResult {
    match smoke_selector_encodings_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_selector_encodings_inner() -> Result<(), &'static str> {
    // Round-trip at documented points, clamp at hardware
    // ceilings, round down so plans never exceed a limit.
    if decode_charge_current_ua(encode_charge_current_ua(2_266_770)) != 2_266_770
        || decode_charge_current_ua(encode_charge_current_ua(9_000_000)) > 4_000_000
        || decode_charge_current_ua(encode_charge_current_ua(199_999)) > 199_999
        || decode_charge_current_ua(encode_charge_current_ua(1)) != 133_330
    {
        return Err("charge-current selector wrong");
    }
    if decode_float_voltage_mv(encode_float_voltage_mv(4300)) != Some(4300)
        || decode_float_voltage_mv(encode_float_voltage_mv(4299)) != Some(4290)
        || decode_float_voltage_mv(encode_float_voltage_mv(3900)) != Some(3900)
        || decode_float_voltage_mv(encode_float_voltage_mv(3800)) != Some(3800)
        || decode_float_voltage_mv(0x33).is_some()
    {
        return Err("float-voltage selector wrong");
    }
    if decode_input_limit_ua(encode_input_limit_ua(3_000_000)) != 3_000_000
        || decode_input_limit_ua(encode_input_limit_ua(124_999)) != 100_000
        || decode_input_limit_ua(encode_input_limit_ua(9_000_000)) != 3_200_000
    {
        return Err("input-limit selector wrong");
    }
    Ok(())
}

fn smoke_typec_role() -> TestResult {
    match smoke_typec_role_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_typec_role_inner() -> Result<(), &'static str> {
    // Detached.
    if decode_typec(0, 0).role != TypecRole::Detached {
        return Err("detached decode wrong");
    }
    // Sink/gadget: Rp 3A on CC1, sinking + VBUS present.
    let r = decode_typec(3, (1 << 2) | 1);
    if r.role
        != (TypecRole::SinkGadget {
            pin: CcPin::Cc1,
            rp_class: 2,
        })
        || !r.vbus_present
        || !r.sinking_vbus
    {
        return Err("sink gadget decode wrong");
    }
    // Sink on CC2, Rp default.
    if decode_typec(1 << 2, 1).role
        != (TypecRole::SinkGadget {
            pin: CcPin::Cc2,
            rp_class: 0,
        })
    {
        return Err("sink cc2 decode wrong");
    }
    // Source/host: Rd on CC1, Ra on CC2 (cable), sourcing.
    if decode_typec(2 | (1 << 2), 1 << 4).role != (TypecRole::SourceHost { pin: CcPin::Cc1 }) {
        return Err("source host decode wrong");
    }
    // Audio accessory: Ra both sides while sourcing.
    if decode_typec(1 | (1 << 2), 1 << 4).role != TypecRole::Accessory {
        return Err("accessory decode wrong");
    }
    // Contradictions are ambiguous, never a guessed role.
    if decode_typec(2, (1 << 4) | 1).role != TypecRole::Ambiguous
        || decode_typec(2, 0).role != TypecRole::Ambiguous
        || decode_typec(0, 1).role != TypecRole::Ambiguous
    {
        return Err("ambiguous decode wrong");
    }
    // Bus path.
    let mut bus = FixtureBus::default();
    bus.set8(ADDR_TCPC, TCPC_CC_STATUS, 3);
    bus.set8(ADDR_TCPC, TCPC_POWER_STATUS, (1 << 2) | 1);
    let r = read_typec_role(&mut bus).map_err(|_| "typec read failed")?;
    if !matches!(r.role, TypecRole::SinkGadget { .. }) || !bus.writes.is_empty() {
        return Err("typec bus readout wrong or wrote");
    }
    Ok(())
}

fn smoke_gate_default_read_only() -> TestResult {
    match smoke_gate_default_read_only_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gate_default_read_only_inner() -> Result<(), &'static str> {
    let mut bus = charger_bus();
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    // Default gate: no evidence, control off, refusal is a
    // safety-gate classification and writes nothing.
    let gate = ChargeGate::default();
    if gate.control_enabled() {
        return Err("default gate enabled control");
    }
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::NotSiliconValidated)) => {}
        _ => return Err("default gate did not refuse on silicon leg"),
    }
    // Silicon leg alone is not enough: model leg next.
    let gate = ChargeGate {
        evidence: Evidence {
            silicon_validated: true,
            battery_model_trusted: false,
        },
        limits: ChargeLimits::default(),
    };
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(e) if e.class() == FailureClass::SafetyGate => {}
        _ => return Err("model leg not enforced"),
    }
    if !bus.writes.is_empty() {
        return Err("refused plan wrote to the bus");
    }
    Ok(())
}

fn smoke_gate_limits() -> TestResult {
    match smoke_gate_limits_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gate_limits_inner() -> Result<(), &'static str> {
    let gate = open_gate();
    let mut bus = charger_bus();
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;

    // Desk limit: 80% SOC refuses, 79% plans.
    bus.set16(ADDR_FUEL_GAUGE, FG_REPSOC, 80 << 8);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::DeskLimitReached {
            soc_percent: 80, ..
        })) => {}
        _ => return Err("80% desk limit not enforced"),
    }
    bus.set16(ADDR_FUEL_GAUGE, FG_REPSOC, 79 << 8);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    gate.plan_charge(&gauge, &status, &request())
        .map_err(|_| "79% SOC refused")?;

    // Temperature guard: 46 C and -1 C refuse, 45 C plans.
    bus.set16(ADDR_FUEL_GAUGE, FG_TEMP, 46 * 256);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::TempOutOfGuard { temp_deci_c: 460 })) => {}
        _ => return Err("hot battery not guarded"),
    }
    bus.set16(ADDR_FUEL_GAUGE, FG_TEMP, (-256i16) as u16);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    if gate.plan_charge(&gauge, &status, &request()).is_ok() {
        return Err("cold battery not guarded");
    }
    bus.set16(ADDR_FUEL_GAUGE, FG_TEMP, 45 * 256);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    gate.plan_charge(&gauge, &status, &request())
        .map_err(|_| "45C boundary refused")?;

    // POR gauge refuses even with evidence legs set.
    bus.set16(ADDR_FUEL_GAUGE, FG_STATUS, 1 << 1);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::GaugeUntrusted)) => Ok(()),
        _ => Err("POR gauge planned a charge"),
    }
}

fn smoke_gate_input_battery_otg() -> TestResult {
    match smoke_gate_input_battery_otg_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_gate_input_battery_otg_inner() -> Result<(), &'static str> {
    let gate = open_gate();
    let mut bus = charger_bus();
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;

    // Input invalid.
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, 0);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::InputInvalid)) => {}
        _ => return Err("invalid input planned"),
    }
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, (1 << 6) | (1 << 4));

    // Dead battery detail.
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_01, (1 << 4) | 1);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::BatteryUnhealthy {
            bat: BatDetail::Dead,
        })) => {}
        _ => return Err("dead battery planned"),
    }
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_01, (3 << 4) | 1);

    // OTG boost active: buck plan must not ride over it.
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0xa);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_charge(&gauge, &status, &request()) {
        Err(Error::Gate(GateError::OtgActive)) => Ok(()),
        _ => Err("OTG conflict planned"),
    }
}

fn smoke_plan_and_apply() -> TestResult {
    match smoke_plan_and_apply_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_plan_and_apply_inner() -> Result<(), &'static str> {
    let gate = open_gate();
    let mut bus = charger_bus();
    // Unrelated bits in target registers must survive RMW.
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_02, 0xc0);
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0xf0);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    // Over-limit request clamps to desk limits, not hardware.
    let plan = gate
        .plan_charge(&gauge, &status, &request())
        .map_err(|_| "healthy plan refused")?;
    if plan.charge_current_ua != 2_266_770
        || plan.float_voltage_mv != 4300
        || plan.input_limit_ua != 3_000_000
    {
        return Err("plan not clamped to limits");
    }
    // Limits first, mode last.
    if plan.writes[3].reg != REG_CHG_CNFG_00 || plan.writes[3].value != 0x5 {
        return Err("mode write not last");
    }
    apply_writes(&mut bus, &plan.writes).map_err(|_| "apply failed")?;
    if bus.get8(ADDR_CHARGER, REG_CHG_CNFG_02) != 0xc0 | 34
        || bus.get8(ADDR_CHARGER, REG_CHG_CNFG_04) != 30
        || bus.get8(ADDR_CHARGER, REG_CHG_CNFG_09) != 119
        || bus.get8(ADDR_CHARGER, REG_CHG_CNFG_00) != 0xf0 | 0x5
    {
        return Err("applied writes wrong or clobbered bits");
    }
    // Stop is never gated.
    let stop = stop_plan();
    apply_writes(&mut bus, &[stop]).map_err(|_| "stop apply failed")?;
    if bus.get8(ADDR_CHARGER, REG_CHG_CNFG_00) != 0xf0 {
        return Err("stop did not clear mode");
    }
    Ok(())
}

fn smoke_boost_gate() -> TestResult {
    match smoke_boost_gate_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_boost_gate_inner() -> Result<(), &'static str> {
    // Boost-ready fixture: healthy gauge, charger off, no
    // valid external VBUS input, source/host role.
    let mut bus = charger_bus();
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0);
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, 0);
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_00, 0);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    let host = TypecRole::SourceHost { pin: CcPin::Cc1 };

    // Default gate denies: OTG boost is off until evidence lands.
    match BoostGate::default().plan_otg_boost(&gauge, &status, host) {
        Err(Error::Gate(GateError::NotSiliconValidated)) => {}
        _ => return Err("default boost gate authorised VBUS"),
    }
    let gate = BoostGate {
        evidence: Evidence {
            silicon_validated: true,
            battery_model_trusted: true,
        },
        ..BoostGate::default()
    };
    // Non-host roles never boost, including ambiguous.
    for role in [
        TypecRole::Detached,
        TypecRole::Accessory,
        TypecRole::Ambiguous,
        TypecRole::SinkGadget {
            pin: CcPin::Cc1,
            rp_class: 2,
        },
    ] {
        match gate.plan_otg_boost(&gauge, &status, role) {
            Err(Error::Gate(GateError::NotSourceHost)) => {}
            _ => return Err("non-host role planned boost"),
        }
    }
    // Healthy plan: mode 0xa start, ungated stop.
    let plan = gate
        .plan_otg_boost(&gauge, &status, host)
        .map_err(|_| "healthy boost refused")?;
    if plan.start.reg != REG_CHG_CNFG_00 || plan.start.value != 0xa || plan.stop.value != 0 {
        return Err("boost plan writes wrong");
    }
    // Buck active / already boosting / live VBUS input refuse.
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0x5);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_otg_boost(&gauge, &status, host) {
        Err(Error::Gate(GateError::BuckActive)) => {}
        _ => return Err("buck-active boost planned"),
    }
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0xa);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_otg_boost(&gauge, &status, host) {
        Err(Error::Gate(GateError::OtgActive)) => {}
        _ => return Err("re-planned live boost"),
    }
    bus.set8(ADDR_CHARGER, REG_CHG_CNFG_00, 0);
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, (1 << 6) | (1 << 4));
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_00, 3 << 5);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    match gate.plan_otg_boost(&gauge, &status, host) {
        Err(Error::Gate(GateError::VbusInputPresent)) => {}
        _ => return Err("boost into live VBUS input planned"),
    }
    // Low SOC refuses; floor boundary passes.
    bus.set8(ADDR_CHARGER, REG_CHG_INT_OK, 0);
    bus.set8(ADDR_CHARGER, REG_CHG_DETAILS_00, 0);
    let status = read_charger_status(&mut bus).map_err(|_| "charger read failed")?;
    bus.set16(ADDR_FUEL_GAUGE, FG_REPSOC, 19 << 8);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    match gate.plan_otg_boost(&gauge, &status, host) {
        Err(Error::Gate(GateError::SocBelowBoostFloor {
            soc_percent: 19,
            floor_percent: 20,
        })) => {}
        _ => return Err("low-SOC boost planned"),
    }
    bus.set16(ADDR_FUEL_GAUGE, FG_REPSOC, 20 << 8);
    let gauge = read_gauge(&mut bus, &rsense()).map_err(|_| "gauge read failed")?;
    gate.plan_otg_boost(&gauge, &status, host)
        .map_err(|_| "floor-boundary boost refused")?;
    Ok(())
}

fn probe_bus() -> FixtureBus {
    let mut bus = charger_bus();
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_ID, 59);
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_REVISION, 2);
    bus.set8(ADDR_PMIC_TOP, REG_OTP_REVISION, 1);
    bus.set8(ADDR_PMIC_TOP, REG_INTSRC, 0);
    // Sink/gadget: CC1 Rp 1.5A class, sinking + VBUS present.
    bus.set8(ADDR_TCPC, TCPC_CC_STATUS, 2);
    bus.set8(ADDR_TCPC, TCPC_POWER_STATUS, (1 << 2) | 1);
    bus
}

fn smoke_probe_irq_and_supply() -> TestResult {
    match smoke_probe_irq_and_supply_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn smoke_probe_irq_and_supply_inner() -> Result<(), &'static str> {
    let mut bus = probe_bus();
    let report = probe_readonly(&mut bus, &rsense()).map_err(|_| "probe failed")?;
    if report.identity.pmic_id != 59
        || report.supply.status != SupplyStatus::Charging
        || report.supply.capacity_percent != Some(65)
        || !report.supply.input_valid
        || !matches!(
            report.supply.typec_role,
            TypecRole::SinkGadget { rp_class: 1, .. }
        )
    {
        return Err("probe/supply projection wrong");
    }
    if !bus.writes.is_empty() {
        return Err("probe wrote to the bus");
    }
    // Wrong TOP identity stops probe before other blocks.
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_ID, 42);
    if probe_readonly(&mut bus, &rsense()).is_ok() || !bus.writes.is_empty() {
        return Err("probe accepted wrong identity or wrote");
    }
    bus.set8(ADDR_PMIC_TOP, REG_PMIC_ID, 59);

    // IRQ dispatch: charger + TOPSYS + an unknown bit, all
    // reported, nothing cleared/written.
    bus.set8(ADDR_PMIC_TOP, REG_INTSRC, 0x43);
    bus.set8(ADDR_CHARGER, REG_CHG_INT, 0x5a);
    bus.set8(ADDR_PMIC_TOP, REG_TOPSYS_INT, 0xa5);
    let irq = service_irq_readonly(&mut bus).map_err(|_| "irq service failed")?;
    if !irq.intsrc.charger
        || !irq.intsrc.topsys
        || irq.intsrc.maxq
        || irq.intsrc.unknown_bits != 0x40
        || irq.charger_int_raw != Some(0x5a)
        || irq.topsys_int_raw != Some(0xa5)
        || irq.charger.is_none()
        || !bus.writes.is_empty()
    {
        return Err("irq dispatch wrong or wrote");
    }
    if decode_intsrc(0).unknown_bits != 0 || !decode_intsrc(0x8).maxq {
        return Err("intsrc decode wrong");
    }

    // Supply status matrix over mutated copies.
    let gauge = report.gauge;
    let typec = report.typec;
    let mut charger = report.charger;
    charger.chg = ChgDetail::Done;
    if project_supply(&gauge, &charger, &typec).status != SupplyStatus::Full {
        return Err("done+valid input not Full");
    }
    charger.mode = ChargerMode::OtgBoostOn;
    if project_supply(&gauge, &charger, &typec).status != SupplyStatus::Discharging {
        return Err("otg boost not Discharging");
    }
    charger.mode = ChargerMode::Off;
    charger.chg = ChgDetail::SuspendedJeita;
    if project_supply(&gauge, &charger, &typec).status != SupplyStatus::NotCharging {
        return Err("suspended with input not NotCharging");
    }
    charger.input_valid = false;
    charger.chgin_present = false;
    charger.chg = ChgDetail::Off;
    if project_supply(&gauge, &charger, &typec).status != SupplyStatus::Discharging {
        return Err("no input not Discharging");
    }
    let mut absent = gauge;
    absent.present = false;
    let supply = project_supply(&absent, &charger, &typec);
    if supply.status != SupplyStatus::Unknown || supply.capacity_percent.is_some() {
        return Err("absent battery must be Unknown with no capacity");
    }
    Ok(())
}

kernel_test_in!("power/max77759", smoke_identity);
kernel_test_in!("power/max77759", smoke_gauge_readout);
kernel_test_in!("power/max77759", smoke_gauge_no_rsense_and_task_period);
kernel_test_in!("power/max77759", smoke_gauge_untrusted);
kernel_test_in!("power/max77759", smoke_charger_status);
kernel_test_in!("power/max77759", smoke_selector_encodings);
kernel_test_in!("power/max77759", smoke_typec_role);
kernel_test_in!("power/max77759", smoke_gate_default_read_only);
kernel_test_in!("power/max77759", smoke_gate_limits);
kernel_test_in!("power/max77759", smoke_gate_input_battery_otg);
kernel_test_in!("power/max77759", smoke_plan_and_apply);
kernel_test_in!("power/max77759", smoke_boost_gate);
kernel_test_in!("power/max77759", smoke_probe_irq_and_supply);
