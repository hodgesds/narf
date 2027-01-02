// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ST21NFC NFCC model for panther (Pixel 7 D4, #5728).
//!
//! Evidence: panther MP dtbo node `st21nfc@8`, compatible
//! `st,st21nfc`, I2C reg `0x08`, status `ok`, `nfc_ref_clk`
//! clock, irq/reset/clkreq/pidle GPIOs, `st,pidle_active_low`
//! [image]. The eSE nodes (`st,st54spi` / `st,st33spi`) are
//! separate devices and are out of scope: admission refuses
//! them rather than conflating NFCC and secure element.
//!
//! Chip identity comes from the DT compatible only. No ST
//! vendor NCI extensions, firmware format, or register map is
//! asserted here: vendor-group (GID 0xF) and NFCEE-group
//! messages fail closed until sourced evidence exists. The
//! protocol surface is the existing NCI 1.0 core in this
//! crate; card emulation (listen mode) is refused by policy.

use alloc::vec::Vec;

use crate::{
    core_init, core_reset, rf_discover, CoreInitResponse, NciMessage, NfcError, RfDiscoverEntry,
    NCI_GID_CORE, NCI_GID_NFCEE_MGMT, NCI_GID_PROPRIETARY, NCI_GID_RF_MGMT, NCI_MT_CMD, NCI_MT_NTF,
    NCI_MT_RSP, NCI_OID_CORE_INIT, NCI_OID_CORE_RESET, NCI_OID_RF_DISCOVER, NCI_RESET_RESET_CONFIG,
    NCI_STATUS_OK,
};

/// DT compatible of the panther NFCC node [image].
pub const ST21NFC_COMPATIBLE: &str = "st,st21nfc";
/// I2C address from the panther DT `reg` property [image].
/// This is board data, not a silicon default: admission for
/// any other address is refused as an unknown board shape.
pub const ST21NFC_PANTHER_I2C_ADDR: u8 = 0x08;
/// DT clock name for the NFC reference clock [image].
pub const ST21NFC_REF_CLK_NAME: &str = "nfc_ref_clk";

/// A DT node shape presented for admission. GPIO/clock
/// presence is boolean because bank phandles resolve against
/// the merged tree at wiring time; nothing here hard-codes a
/// bank, pin, or clock id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St21DtNode<'a> {
    pub compatible: &'a str,
    pub i2c_addr: u8,
    pub status_ok: bool,
    pub clock_name: Option<&'a str>,
    pub has_irq_gpio: bool,
    pub has_reset_gpio: bool,
    pub has_clkreq_gpio: bool,
    pub has_pidle_gpio: bool,
    pub pidle_active_low: bool,
    /// A DT firmware-name request. Firmware format/extraction
    /// is unknown, so any request is refused, never guessed.
    pub firmware_name: Option<&'a str>,
}

/// Why admission refused a node. Every variant is fail-closed:
/// no partially-admitted configuration exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St21AdmitError {
    WrongCompatible,
    /// eSE node presented as NFCC; out of scope by design.
    SecureElementOutOfScope,
    UnknownBoardAddress,
    StatusNotOk,
    MissingRefClock,
    MissingGpio,
    FirmwareUnknown,
}

/// Admitted panther ST21NFC configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct St21Config {
    pub i2c_addr: u8,
    pub pidle_active_low: bool,
}

/// Admit exactly the panther DT shape; refuse everything else.
pub fn admit(node: &St21DtNode<'_>) -> Result<St21Config, St21AdmitError> {
    if node.compatible == "st,st54spi" || node.compatible == "st,st33spi" {
        return Err(St21AdmitError::SecureElementOutOfScope);
    }
    if node.compatible != ST21NFC_COMPATIBLE {
        return Err(St21AdmitError::WrongCompatible);
    }
    if node.i2c_addr != ST21NFC_PANTHER_I2C_ADDR {
        return Err(St21AdmitError::UnknownBoardAddress);
    }
    if !node.status_ok {
        return Err(St21AdmitError::StatusNotOk);
    }
    if node.clock_name != Some(ST21NFC_REF_CLK_NAME) {
        return Err(St21AdmitError::MissingRefClock);
    }
    if !node.has_irq_gpio || !node.has_reset_gpio || !node.has_clkreq_gpio || !node.has_pidle_gpio {
        return Err(St21AdmitError::MissingGpio);
    }
    if node.firmware_name.is_some() {
        return Err(St21AdmitError::FirmwareUnknown);
    }
    Ok(St21Config {
        i2c_addr: node.i2c_addr,
        pidle_active_low: node.pidle_active_low,
    })
}

/// One ordered power-sequencing step. Plans are data so the
/// wiring slice applies them through real clock/GPIO seams
/// and fixture tests can assert ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St21PowerStep {
    /// Assert reset (hold NFCC in reset).
    AssertReset,
    /// Enable `nfc_ref_clk`.
    EnableRefClock,
    /// Drive pidle to its inactive level.
    PidleInactive { level_high: bool },
    /// Release reset.
    ReleaseReset,
    /// Drive pidle to its active level (low-power idle).
    PidleActive { level_high: bool },
    /// Disable `nfc_ref_clk`.
    DisableRefClock,
}

impl St21Config {
    fn pidle_active_level(&self) -> bool {
        !self.pidle_active_low
    }

    /// Power-on: reset held while the reference clock starts,
    /// pidle inactive before reset release.
    pub fn power_on_plan(&self) -> Vec<St21PowerStep> {
        alloc::vec![
            St21PowerStep::AssertReset,
            St21PowerStep::EnableRefClock,
            St21PowerStep::PidleInactive {
                level_high: !self.pidle_active_level(),
            },
            St21PowerStep::ReleaseReset,
        ]
    }

    /// Enter pidle low-power state (session must be idle).
    pub fn pidle_enter_plan(&self) -> Vec<St21PowerStep> {
        alloc::vec![St21PowerStep::PidleActive {
            level_high: self.pidle_active_level(),
        }]
    }

    /// Leave pidle; reference clock is already running.
    pub fn pidle_exit_plan(&self) -> Vec<St21PowerStep> {
        alloc::vec![St21PowerStep::PidleInactive {
            level_high: !self.pidle_active_level(),
        }]
    }

    /// Power-off is the exact reverse discipline: reset first,
    /// clock last, so the NFCC never runs clockless out of
    /// reset or clocked into an undefined state.
    pub fn power_off_plan(&self) -> Vec<St21PowerStep> {
        alloc::vec![
            St21PowerStep::AssertReset,
            St21PowerStep::PidleActive {
                level_high: self.pidle_active_level(),
            },
            St21PowerStep::DisableRefClock,
        ]
    }
}

/// I2C + IRQ seam. The platform binding supplies the I2C
/// half over the client registry; silicon wiring supplies
/// the IRQ line state.
pub trait St21I2c {
    fn write(&self, addr: u8, bytes: &[u8]) -> Result<(), NfcError>;
    fn read(&self, addr: u8, buf: &mut [u8]) -> Result<usize, NfcError>;
    fn irq_asserted(&self) -> bool;
}

/// Session state. `Fault` is terminal until a fresh
/// CORE_RESET: an unexpected message never advances state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St21Session {
    Idle,
    AwaitResetRsp,
    AwaitInitRsp,
    Ready,
    AwaitDiscoverRsp,
    Discovering,
    Fault,
}

/// NCI session model over the crate NCI core.
#[derive(Debug)]
pub struct St21Driver<T: St21I2c> {
    bus: T,
    config: St21Config,
    session: St21Session,
    /// Manufacturer id reported by CORE_INIT_RSP, recorded
    /// verbatim. It is never asserted against a guessed ST
    /// value; silicon evidence supplies any expectation.
    pub manufacturer_id: Option<u8>,
    /// Pidle low-power state entered via
    /// [`St21Driver::enter_pidle`]. While true, no NCI
    /// command may be sent: the NFCC must be woken first.
    pidle: bool,
}

impl<T: St21I2c> St21Driver<T> {
    pub fn new(bus: T, config: St21Config) -> Self {
        Self {
            bus,
            config,
            session: St21Session::Idle,
            manufacturer_id: None,
            pidle: false,
        }
    }

    pub fn session(&self) -> St21Session {
        self.session
    }

    /// The transport seam, for wiring to report IRQ edges.
    pub fn bus(&self) -> &T {
        &self.bus
    }

    /// The admitted configuration's power-on plan, for the
    /// wiring slice to apply through clock/GPIO seams.
    pub fn config_power_on_plan(&self) -> Vec<St21PowerStep> {
        self.config.power_on_plan()
    }

    fn send(&self, msg: &NciMessage) -> Result<(), NfcError> {
        self.bus.write(self.config.i2c_addr, &msg.encode())
    }

    /// Begin (or recover) a session with CORE_RESET. Legal
    /// from any state; this is the only exit from `Fault`.
    pub fn start_reset(&mut self) -> Result<(), NfcError> {
        if self.pidle {
            return Err(NfcError::UnknownOpcode);
        }
        self.send(&core_reset(NCI_RESET_RESET_CONFIG))?;
        self.session = St21Session::AwaitResetRsp;
        self.manufacturer_id = None;
        Ok(())
    }

    /// Start RF discovery (poll modes only). Listen-mode
    /// entries are card emulation and are refused; unknown
    /// tech/mode values are refused rather than passed on.
    pub fn start_discover(&mut self, entries: &[RfDiscoverEntry]) -> Result<(), NfcError> {
        if self.pidle || self.session != St21Session::Ready {
            return Err(NfcError::UnknownOpcode);
        }
        if entries.is_empty()
            || entries.iter().any(|e| {
                !matches!(
                    e.rf_tech_mode,
                    crate::NCI_NFC_A_PASSIVE_POLL_MODE
                        | crate::NCI_NFC_B_PASSIVE_POLL_MODE
                        | crate::NCI_NFC_F_PASSIVE_POLL_MODE
                        | crate::NCI_NFC_V_PASSIVE_POLL_MODE
                )
            })
        {
            return Err(NfcError::UnknownOpcode);
        }
        self.send(&rf_discover(entries))?;
        self.session = St21Session::AwaitDiscoverRsp;
        Ok(())
    }

    /// Read one NCI message if IRQ is asserted. Header first,
    /// then exactly the declared payload; a short or overlong
    /// transfer is an error, never a truncated message.
    pub fn poll_message(&mut self) -> Result<Option<NciMessage>, NfcError> {
        if !self.bus.irq_asserted() {
            return Ok(None);
        }
        let mut hdr = [0u8; 3];
        if self.bus.read(self.config.i2c_addr, &mut hdr)? != 3 {
            self.session = St21Session::Fault;
            return Err(NfcError::ShortResponse);
        }
        let len = hdr[2] as usize;
        let mut buf = alloc::vec![0u8; 3 + len];
        buf[..3].copy_from_slice(&hdr);
        if len > 0 && self.bus.read(self.config.i2c_addr, &mut buf[3..])? != len {
            self.session = St21Session::Fault;
            return Err(NfcError::LengthMismatch);
        }
        let msg = NciMessage::decode(&buf)?;
        self.on_message(&msg)?;
        Ok(Some(msg))
    }

    /// Advance the session on a received message. Vendor and
    /// NFCEE groups, commands from the NFCC, fragmented
    /// control packets, and out-of-order responses all fault.
    pub fn on_message(&mut self, msg: &NciMessage) -> Result<(), NfcError> {
        if msg.gid == NCI_GID_PROPRIETARY || msg.gid == NCI_GID_NFCEE_MGMT || msg.pbf {
            self.session = St21Session::Fault;
            return Err(NfcError::UnknownOpcode);
        }
        if msg.mt == NCI_MT_CMD {
            self.session = St21Session::Fault;
            return Err(NfcError::UnknownOpcode);
        }
        let ok_status = msg.payload.first() == Some(&NCI_STATUS_OK);
        match (self.session, msg.mt, msg.gid, msg.oid) {
            (St21Session::AwaitResetRsp, NCI_MT_RSP, NCI_GID_CORE, NCI_OID_CORE_RESET)
                if ok_status =>
            {
                self.send(&core_init())?;
                self.session = St21Session::AwaitInitRsp;
                Ok(())
            }
            (St21Session::AwaitInitRsp, NCI_MT_RSP, NCI_GID_CORE, NCI_OID_CORE_INIT) => {
                match CoreInitResponse::from_message(msg) {
                    Ok(rsp) => {
                        self.manufacturer_id = Some(rsp.manufacturer_id);
                        self.session = St21Session::Ready;
                        Ok(())
                    }
                    Err(e) => {
                        self.session = St21Session::Fault;
                        Err(e)
                    }
                }
            }
            (St21Session::AwaitDiscoverRsp, NCI_MT_RSP, NCI_GID_RF_MGMT, NCI_OID_RF_DISCOVER)
                if ok_status =>
            {
                self.session = St21Session::Discovering;
                Ok(())
            }
            // Unsolicited notifications while discovering are
            // surfaced to the caller by poll_message; tag-level
            // decode is the userspace-facing remainder, so the
            // session state does not guess at their meaning.
            (St21Session::Discovering, NCI_MT_NTF, NCI_GID_RF_MGMT, _) => Ok(()),
            _ => {
                self.session = St21Session::Fault;
                Err(NfcError::UnknownOpcode)
            }
        }
    }
}

impl<T: St21I2c> St21Driver<T> {
    /// Whether the NFCC is in pidle low-power state.
    pub fn in_pidle(&self) -> bool {
        self.pidle
    }

    /// Enter pidle, returning the power plan for wiring to
    /// apply. Legal only from a quiescent session (`Idle` or
    /// `Ready`): entering pidle mid-discovery or with a
    /// response outstanding would strand the session, so it
    /// refuses and state does not move.
    pub fn enter_pidle(&mut self) -> Result<Vec<St21PowerStep>, NfcError> {
        if self.pidle || !matches!(self.session, St21Session::Idle | St21Session::Ready) {
            return Err(NfcError::UnknownOpcode);
        }
        self.pidle = true;
        Ok(self.config.pidle_enter_plan())
    }

    /// Leave pidle, returning the wake plan. The reference
    /// clock kept running, so the session resumes where it
    /// was; no CORE_RESET is needed or sent.
    pub fn exit_pidle(&mut self) -> Result<Vec<St21PowerStep>, NfcError> {
        if !self.pidle {
            return Err(NfcError::UnknownOpcode);
        }
        self.pidle = false;
        Ok(self.config.pidle_exit_plan())
    }

    /// Power-off plan, gated on session discipline: from
    /// `Fault` or `Idle`/`Ready` only. Powering off under an
    /// outstanding response or active discovery refuses;
    /// reset or finish discovery first. Clears pidle and
    /// returns the session to `Idle`.
    pub fn power_off_plan(&mut self) -> Result<Vec<St21PowerStep>, NfcError> {
        if !matches!(
            self.session,
            St21Session::Idle | St21Session::Ready | St21Session::Fault
        ) {
            return Err(NfcError::UnknownOpcode);
        }
        self.pidle = false;
        self.session = St21Session::Idle;
        self.manufacturer_id = None;
        Ok(self.config.power_off_plan())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::cell::RefCell;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::{NCI_MT_RSP, NCI_NFC_A_PASSIVE_POLL_MODE};

    fn panther_node() -> St21DtNode<'static> {
        St21DtNode {
            compatible: ST21NFC_COMPATIBLE,
            i2c_addr: ST21NFC_PANTHER_I2C_ADDR,
            status_ok: true,
            clock_name: Some(ST21NFC_REF_CLK_NAME),
            has_irq_gpio: true,
            has_reset_gpio: true,
            has_clkreq_gpio: true,
            has_pidle_gpio: true,
            pidle_active_low: true,
            firmware_name: None,
        }
    }

    #[derive(Debug, Default)]
    struct FakeBus {
        rx: RefCell<Vec<u8>>,
        tx: RefCell<Vec<u8>>,
    }

    impl St21I2c for FakeBus {
        fn write(&self, _addr: u8, bytes: &[u8]) -> Result<(), NfcError> {
            self.tx.borrow_mut().extend_from_slice(bytes);
            Ok(())
        }
        fn read(&self, _addr: u8, buf: &mut [u8]) -> Result<usize, NfcError> {
            let mut rx = self.rx.borrow_mut();
            let n = buf.len().min(rx.len());
            buf[..n].copy_from_slice(&rx[..n]);
            rx.drain(..n);
            Ok(n)
        }
        fn irq_asserted(&self) -> bool {
            !self.rx.borrow().is_empty()
        }
    }

    fn rsp(gid: u8, oid: u8, payload: Vec<u8>) -> Vec<u8> {
        NciMessage {
            mt: NCI_MT_RSP,
            pbf: false,
            gid,
            oid,
            payload,
        }
        .encode()
    }

    fn smoke_st21_admission() -> TestResult {
        if admit(&panther_node()).is_err() {
            return TestResult::Fail("panther node refused");
        }
        let mut n = panther_node();
        n.compatible = "st,st54spi";
        if admit(&n) != Err(St21AdmitError::SecureElementOutOfScope) {
            return TestResult::Fail("eSE not refused as out of scope");
        }
        let mut n = panther_node();
        n.i2c_addr = 0x29;
        if admit(&n) != Err(St21AdmitError::UnknownBoardAddress) {
            return TestResult::Fail("unknown address admitted");
        }
        let mut n = panther_node();
        n.clock_name = None;
        if admit(&n) != Err(St21AdmitError::MissingRefClock) {
            return TestResult::Fail("missing ref clock admitted");
        }
        let mut n = panther_node();
        n.has_pidle_gpio = false;
        if admit(&n) != Err(St21AdmitError::MissingGpio) {
            return TestResult::Fail("missing gpio admitted");
        }
        let mut n = panther_node();
        n.firmware_name = Some("st21nfc_fw.bin");
        if admit(&n) != Err(St21AdmitError::FirmwareUnknown) {
            return TestResult::Fail("firmware request admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nfc", smoke_st21_admission);

    fn smoke_st21_power_plans() -> TestResult {
        let cfg = match admit(&panther_node()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        // pidle_active_low: inactive level is high, active low.
        let on = cfg.power_on_plan();
        if on.first() != Some(&St21PowerStep::AssertReset)
            || on.last() != Some(&St21PowerStep::ReleaseReset)
            || !on.contains(&St21PowerStep::PidleInactive { level_high: true })
        {
            return TestResult::Fail("power-on plan wrong");
        }
        if cfg.pidle_enter_plan() != vec![St21PowerStep::PidleActive { level_high: false }] {
            return TestResult::Fail("pidle polarity wrong");
        }
        let off = cfg.power_off_plan();
        if off.first() != Some(&St21PowerStep::AssertReset)
            || off.last() != Some(&St21PowerStep::DisableRefClock)
        {
            return TestResult::Fail("power-off plan wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nfc", smoke_st21_power_plans);

    fn smoke_st21_session_happy_path() -> TestResult {
        let cfg = match admit(&panther_node()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        let bus = FakeBus::default();
        let mut drv = St21Driver::new(bus, cfg);
        if drv.start_reset().is_err() {
            return TestResult::Fail("reset send failed");
        }
        drv.bus.rx.borrow_mut().extend_from_slice(&rsp(
            NCI_GID_CORE,
            NCI_OID_CORE_RESET,
            vec![NCI_STATUS_OK],
        ));
        if drv.poll_message().is_err() || drv.session() != St21Session::AwaitInitRsp {
            return TestResult::Fail("reset rsp did not advance to init");
        }
        // CORE_INIT_RSP: status, features(4), then 7 bytes,
        // manufacturer id at offset 11 (recorded, not asserted).
        let mut payload = vec![NCI_STATUS_OK, 0x10, 0, 0, 0, 1, 0, 0, 255, 0, 0, 0x42];
        drv.bus.rx.borrow_mut().extend_from_slice(&rsp(
            NCI_GID_CORE,
            NCI_OID_CORE_INIT,
            payload.clone(),
        ));
        payload.clear();
        if drv.poll_message().is_err() || drv.session() != St21Session::Ready {
            return TestResult::Fail("init rsp did not reach Ready");
        }
        if drv.manufacturer_id != Some(0x42) {
            return TestResult::Fail("manufacturer id not recorded verbatim");
        }
        let entry = RfDiscoverEntry {
            rf_tech_mode: NCI_NFC_A_PASSIVE_POLL_MODE,
            frequency: 0,
        };
        if drv.start_discover(&[entry]).is_err() {
            return TestResult::Fail("discover refused in Ready");
        }
        drv.bus.rx.borrow_mut().extend_from_slice(&rsp(
            NCI_GID_RF_MGMT,
            NCI_OID_RF_DISCOVER,
            vec![NCI_STATUS_OK],
        ));
        if drv.poll_message().is_err() || drv.session() != St21Session::Discovering {
            return TestResult::Fail("discover rsp did not advance");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nfc", smoke_st21_session_happy_path);

    fn smoke_st21_session_fail_closed() -> TestResult {
        let cfg = match admit(&panther_node()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        let mut drv = St21Driver::new(FakeBus::default(), cfg);
        // Vendor-group message faults, never advances.
        let vendor = NciMessage {
            mt: NCI_MT_NTF,
            pbf: false,
            gid: NCI_GID_PROPRIETARY,
            oid: 0,
            payload: vec![],
        };
        if drv.on_message(&vendor).is_ok() || drv.session() != St21Session::Fault {
            return TestResult::Fail("vendor message not fail-closed");
        }
        // Listen-mode (card emulation) discovery is refused
        // even in Ready; use an unknown tech value as proxy
        // and confirm state does not move.
        let mut drv = St21Driver::new(FakeBus::default(), cfg);
        drv.session = St21Session::Ready;
        let bad = RfDiscoverEntry {
            rf_tech_mode: 0x7f,
            frequency: 0,
        };
        if drv.start_discover(&[bad]).is_ok() || drv.session() != St21Session::Ready {
            return TestResult::Fail("unknown tech mode admitted");
        }
        // Out-of-order response faults.
        let ooo = NciMessage {
            mt: NCI_MT_RSP,
            pbf: false,
            gid: NCI_GID_CORE,
            oid: NCI_OID_CORE_INIT,
            payload: vec![NCI_STATUS_OK],
        };
        if drv.on_message(&ooo).is_ok() || drv.session() != St21Session::Fault {
            return TestResult::Fail("out-of-order rsp not fail-closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nfc", smoke_st21_session_fail_closed);

    fn smoke_st21_pidle_discipline() -> TestResult {
        let cfg = match admit(&panther_node()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit"),
        };
        let mut drv = St21Driver::new(FakeBus::default(), cfg);
        // Idle: pidle enter/exit round-trips, double-enter refuses.
        if drv.enter_pidle().is_err() || !drv.in_pidle() {
            return TestResult::Fail("pidle enter");
        }
        if drv.enter_pidle().is_ok() {
            return TestResult::Fail("double pidle admitted");
        }
        // No NCI command leaves while in pidle.
        if drv.start_reset().is_ok() || drv.session() != St21Session::Idle {
            return TestResult::Fail("reset sent from pidle");
        }
        if drv.exit_pidle().is_err() || drv.in_pidle() || drv.exit_pidle().is_ok() {
            return TestResult::Fail("pidle exit");
        }
        // Mid-discovery pidle and power-off both refuse.
        drv.session = St21Session::Discovering;
        if drv.enter_pidle().is_ok() || drv.power_off_plan().is_ok() {
            return TestResult::Fail("pidle/power-off under discovery");
        }
        if drv.session() != St21Session::Discovering {
            return TestResult::Fail("refusal moved session");
        }
        // Fault is recoverable by power-off, landing in Idle.
        drv.session = St21Session::Fault;
        if drv.power_off_plan().is_err() || drv.session() != St21Session::Idle {
            return TestResult::Fail("fault power-off");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nfc", smoke_st21_pidle_discipline);
}
