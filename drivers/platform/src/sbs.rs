// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Smart Battery Subsystem (SBS) driver — clean-room.
//!
//! Specifications (SBS Implementers Forum + ACPI):
//!
//! * **Smart Battery Data Specification** rev 1.1 — the battery
//!   command set, `BatteryMode` / `BatteryStatus` bit layouts,
//!   unit scaling, block-string format.
//! * **Smart Battery Selector Specification** rev 1.1 —
//!   `SelectorState()` (0x01) and `SelectorInfo()` (0x04) on the
//!   selector device.
//! * **Smart Battery Charger Specification** rev 1.1 §6.1.9 — a
//!   charger with embedded selector functions exposes them at
//!   `selector command | 0x20` on the charger address, and
//!   advertises the fact in `ChargerSpecInfo()` (0x11) bit 4.
//! * **Smart Battery System Manager Specification** rev 1.0 —
//!   `BatterySystemState()` (0x01) on the System Manager.
//! * **ACPI 6.4 §10.1** — the `ACPI0002` subsystem: `_SBS`
//!   returns the maximum number of batteries supported (0 = a
//!   single battery and no manager/selector); fixed SMBus
//!   addresses (Table 10.1): host 0x08, charger 0x09, System
//!   Manager / Selector 0x0A, battery 0x0B.
//! * **SMBus Specification 3.0** — Read/Write Word and Read Block
//!   framing (low byte first; a block read leads with a count
//!   byte consumed by the host controller, not part of the string).
//!
//! An SBS machine has **no** control-method battery (`PNP0C0A`):
//! the battery lives behind the SMBus host at the fixed address
//! 0x0B. This driver discovers the `ACPI0002` subsystem, probes
//! the battery (or batteries, behind a selector / system
//! manager), and publishes each battery through the same
//! surfaces the control-method driver uses:
//!
//! * `narf_power::register_source` — one `PowerSource` per slot;
//! * the power service's battery provider (see
//!   `power_service::battery_snapshot`) falls back to
//!   [`snapshots`] when no `PNP0C0A` device exists, yielding
//!   the same `(BatteryInfo, BatteryState)` pair in the same
//!   units — consumers of `narf_power::service::snapshot()` see
//!   one battery abstraction regardless of transport.
//!
//! Failure discipline: a battery that NAKs its probe is simply
//! absent. Values a battery does return are published as read,
//! as Linux's `drivers/power/supply/sbs-battery.c` does: zero
//! capacities, temperature or voltage and a nonzero
//! `BatteryStatus` error code do not hide the pack, a relative
//! state of charge above 100 % is clamped to 100, and identity
//! strings trust the SMBus block count. [`SbsError::Garbage`] is
//! reserved for answers that cannot be decoded or attributed (an
//! out-of-range block length, a selector routing to the wrong
//! pack) — no value is ever fabricated to fill a gap.
//!
//! Polling: status changes are surfaced through the
//! `narf_power::battery` notify fan-out (0x80 StatusChanged /
//! CapacityLow), driven from [`SbsBattery::poll`], which the
//! snapshot path invokes opportunistically — the same effective
//! cadence as the control-method `_BST` path. AC notifications also
//! schedule a one-second delayed poll of every pack.
//!
//! Alert path: a pack, charger or manager raising the SMBus
//! Alarm Notify (Host Notify to the host address 0x08, ACPI
//! §10.1.1) is latched by the ICH host's Host Notify receiver
//! (`crate::smbus::take_host_notify`) and drained at the top of
//! [`snapshots`] / [`poll_all`]. An alert from a subsystem
//! address (0x09 charger, 0x0A manager/selector, 0x0B battery)
//! refreshes every pack and emits one unconditional 0x80 —
//! Linux `sbs_alert` → `power_supply_changed`
//! (drivers/power/supply/sbs-battery.c) and `sbsm_alert`
//! forwarding to its batteries (sbs-manager.c). Alerts from
//! other addresses are dropped, as Linux drops a host notify
//! with no client at that address. Delivery latency is bounded
//! by the poll cadence: the host probe masks INTx and no IRQ
//! handler is registered for it yet (see `crate::smbus`).
//!
//! GPIO battery-detect is not wired: Linux's detect GPIO is a
//! device-tree property of the standalone sbs-battery /
//! sbs-manager clients; an `ACPI0002` subsystem defines no
//! detect pin, and this crate has no GPIO dependency or pin
//! assignment to ground one on. Presence stays probe-based
//! (selector `OK_TO_USE` / battery NAK), as in Linux's ACPI
//! SBS driver.
//!
//! Capacity units: `BatteryMode.CAPACITY_MODE` selects whether the
//! capacity registers read in mA / mAh or 10 mW / 10 mWh, and
//! firmware may flip it at any time. As Linux's
//! `sbs_get_battery_capacity` does, every live capacity read forces
//! the unit family it wants, reads, and restores the pack's mode
//! (`read_capacity_word`). The shared snapshot keeps the family the
//! pack used at enumeration; the per-pack sysfs node exposes both the
//! `charge_*` and the `energy_*` properties.
//!
//! PEC (SMBus packet error checking) is negotiated per battery as
//! Linux's `sbs_update_presence` does: `SpecificationInfo()` is read
//! without PEC, and a battery whose version field is 3 ("1.1 with
//! PEC") has every later transaction at 0x0B framed with PEC, which
//! the ICH host appends and checks in hardware (`smbus::Smbus::*_pec`).
//! Selector, manager and charger traffic never uses PEC, and a host
//! without hardware PEC runs the same reads without it, as i801 does.
//! The DesignWare I2C host is not wired
//! as a transport here — ACPI0002 subsystems hang off the SMBus
//! host by definition (ACPI §10.1); the [`SbsTransport`] seam is
//! where an I2C-backed transport would attach.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_acpi::battery::{
    canonical_technology_name, BatteryInfo, BatteryState, BatteryStatus, BatteryTech, PowerUnit,
};
use narf_aml::eval::evaluate_method;
use narf_aml::find_all_devices_by_hid;
use narf_power::battery::BatteryTripEvent;
use narf_power::{register_source, BatteryCapacityLevel, PowerSource, PowerSourceType};
use narf_scheduler::device_lock::DeviceLock;

use crate::smbus::SmbusError;

#[path = "sbs_charger.rs"]
mod charger;

// ── Fixed SMBus addresses (ACPI 6.4 Table 10.1) ─────────────────

/// SMBus host — the target of the Alarm Notify / Host Notify
/// protocol. The host never answers as a client at this
/// address; a notify *from* it is not a subsystem alert.
pub const ADDR_HOST: u8 = 0x08;
/// Smart Battery Charger.
pub const ADDR_CHARGER: u8 = 0x09;
/// Smart Battery System Manager **or** Selector (same address;
/// the device answers either `BatterySystemState()` or the
/// selector command set).
pub const ADDR_MANAGER_OR_SELECTOR: u8 = 0x0A;
/// Smart Battery. All batteries in a multi-battery subsystem
/// share this address; the selector routes it.
pub const ADDR_BATTERY: u8 = 0x0B;

// ── Battery command set (SBS Data Specification, Table 3.1) ─────

pub const CMD_MANUFACTURER_ACCESS: u8 = 0x00;
pub const CMD_REMAINING_CAPACITY_ALARM: u8 = 0x01;
pub const CMD_REMAINING_TIME_ALARM: u8 = 0x02;
pub const CMD_BATTERY_MODE: u8 = 0x03;
pub const CMD_AT_RATE: u8 = 0x04;
pub const CMD_TEMPERATURE: u8 = 0x08;
pub const CMD_VOLTAGE: u8 = 0x09;
pub const CMD_CURRENT: u8 = 0x0A;
pub const CMD_AVERAGE_CURRENT: u8 = 0x0B;
pub const CMD_MAX_ERROR: u8 = 0x0C;
pub const CMD_RELATIVE_STATE_OF_CHARGE: u8 = 0x0D;
pub const CMD_ABSOLUTE_STATE_OF_CHARGE: u8 = 0x0E;
pub const CMD_REMAINING_CAPACITY: u8 = 0x0F;
pub const CMD_FULL_CHARGE_CAPACITY: u8 = 0x10;
pub const CMD_RUN_TIME_TO_EMPTY: u8 = 0x11;
pub const CMD_AVERAGE_TIME_TO_EMPTY: u8 = 0x12;
pub const CMD_AVERAGE_TIME_TO_FULL: u8 = 0x13;
pub const CMD_CHARGING_CURRENT: u8 = 0x14;
pub const CMD_CHARGING_VOLTAGE: u8 = 0x15;
pub const CMD_BATTERY_STATUS: u8 = 0x16;
pub const CMD_CYCLE_COUNT: u8 = 0x17;
pub const CMD_DESIGN_CAPACITY: u8 = 0x18;
pub const CMD_DESIGN_VOLTAGE: u8 = 0x19;
pub const CMD_SPECIFICATION_INFO: u8 = 0x1A;
pub const CMD_MANUFACTURE_DATE: u8 = 0x1B;
pub const CMD_SERIAL_NUMBER: u8 = 0x1C;
pub const CMD_MANUFACTURER_NAME: u8 = 0x20;
pub const CMD_DEVICE_NAME: u8 = 0x21;
pub const CMD_DEVICE_CHEMISTRY: u8 = 0x22;
pub const CMD_MANUFACTURER_DATA: u8 = 0x23;

/// `SpecificationInfo()` version field value for "Smart Battery Data
/// Specification 1.1 with optional PEC support" (SBS Data
/// Specification §5.1.25; Linux `SBS_VERSION_1_1_WITH_PEC`).
pub const SPEC_VERSION_1_1_WITH_PEC: u8 = 3;

/// `RunTimeToEmpty()` value meaning "not available" (the battery
/// is charging, or cannot estimate).
pub const RUN_TIME_UNAVAILABLE: u16 = 0xFFFF;

// ── Charger commands used by this driver (SBCS) ─────────────────

/// `ChargerSpecInfo()` on the charger.
pub const CMD_CHARGER_SPEC_INFO: u8 = 0x11;
/// ChargerSpecInfo bit 4: the charger also implements the System
/// Manager / Selector functions (ACPI 6.4 §10.1.1.2).
pub const CHARGER_SPEC_INFO_SELECTOR_SUPPORT: u16 = 1 << 4;

// ── Selector / System Manager commands (SBSS / SBSM) ────────────

/// `SelectorState()` on a selector; `BatterySystemState()` on a
/// System Manager. Same address + command by design.
pub const CMD_SELECTOR_STATE: u8 = 0x01;
/// `SelectorInfo()` on a selector.
pub const CMD_SELECTOR_INFO: u8 = 0x04;
/// SelectorState bits 0–3: `OK_TO_USE_x` — one bit per battery
/// position. A bit reads zero when the battery is not present,
/// and is set automatically on insertion (SBSS §SelectorState).
pub const SELECTOR_OK_TO_USE_MASK: u16 = 0x000F;
/// SelectorState bits 12–15: the host sets exactly one bit to select
/// which battery answers at 0x0B (Linux `sbsm_select` writes
/// `BIT(11 + chan)` for chan 1..4, drivers/power/supply/sbs-manager.c,
/// Karl-Heinz Schneider). Bits 4–7 carry the charge-battery nibble.
/// An earlier revision used bits 8–11 here, which a real manager
/// ignores.
pub const SELECTOR_USE_NEXT_MASK: u16 = 0xF000;
/// Bit position of the battery-select nibble.
pub const SELECTOR_USE_NEXT_SHIFT: u32 = 12;

/// `BatteryMode()` bits (SBS Data Specification §5.1.4). Only
/// the bits this driver consumes or reports are named.
pub mod battery_mode {
    /// The battery contains an internal charge controller.
    pub const INTERNAL_CHARGE_CONTROLLER: u16 = 1 << 0;
    /// CONDITION_FLAG: the pack requests a conditioning
    /// (calibration) cycle. Linux `sbs_bat_needs_calibration`
    /// reports it as `POWER_SUPPLY_HEALTH_CALIBRATION_REQUIRED`.
    pub const CONDITION_FLAG: u16 = 1 << 7;
    /// The internal charge controller is enabled.
    pub const CHARGE_CONTROLLER_ENABLED: u16 = 1 << 8;
    /// This is the primary battery in a multi-battery system.
    pub const PRIMARY_BATTERY: u16 = 1 << 9;
    /// CHARGER_MODE: suppress the pack's ChargingCurrent/ChargingVoltage broadcasts.
    pub const DISABLE_CHARGER_BROADCASTS: u16 = 1 << 14;
    /// Set: capacity values (`RemainingCapacityAlarm`, `AtRate`,
    /// `RemainingCapacity`, `FullChargeCapacity`,
    /// `DesignCapacity`) are in 10 mW / 10 mWh units. Clear:
    /// mA / mAh. `Current()` is always mA either way (SBS Data
    /// Specification §5.1.11).
    pub const CAPACITY_MODE: u16 = 1 << 15;
}

/// `BatteryStatus()` bits (SBS Data Specification §5.1.21).
pub mod battery_status {
    pub const OVER_CHARGED_ALARM: u16 = 1 << 15;
    pub const TERMINATE_CHARGE_ALARM: u16 = 1 << 14;
    pub const OVER_TEMP_ALARM: u16 = 1 << 12;
    pub const TERMINATE_DISCHARGE_ALARM: u16 = 1 << 11;
    pub const REMAINING_CAPACITY_ALARM: u16 = 1 << 9;
    pub const REMAINING_TIME_ALARM: u16 = 1 << 8;
    pub const INITIALIZED: u16 = 1 << 7;
    pub const DISCHARGING: u16 = 1 << 6;
    pub const FULLY_CHARGED: u16 = 1 << 5;
    pub const FULLY_DISCHARGED: u16 = 1 << 4;
    /// Bits 0–3: error code of the most recent operation
    /// (Appendix C; 0 = OK). It describes the previous SMBus
    /// transaction, not the pack's data, so it is reported but
    /// never grounds for refusing a read (Linux ignores it).
    pub const ERROR_CODE_MASK: u16 = 0x000F;
}

// ── Errors ──────────────────────────────────────────────────────

/// Typed SBS failure. `NotPresent` is the healthy "no battery
/// here" outcome; `Garbage` is a device that answered but whose
/// data failed validation — the two are never conflated, and
/// neither is ever papered over with fabricated values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbsError {
    /// No SMBus host controller has been probed on this machine.
    NoController,
    /// Transport-level failure other than a NAK (bus error,
    /// timeout, framing error on the host controller).
    Transport(SmbusError),
    /// The addressed device did not acknowledge (SMBus NAK) —
    /// the slot / device is absent.
    NotPresent,
    /// The device answered, but its data failed validation.
    Garbage(&'static str),
    /// The subsystem shape is outside what this driver models.
    Unsupported(&'static str),
}

impl From<SmbusError> for SbsError {
    fn from(e: SmbusError) -> Self {
        match e {
            // DEV_ERR on the ICH host is a NAK: the addressed
            // device is not there (or refused the command).
            SmbusError::DeviceError => SbsError::NotPresent,
            other => SbsError::Transport(other),
        }
    }
}

// ── Transport seam ──────────────────────────────────────────────

/// The SMBus conversations the SBS stack needs, abstracted so
/// fixtures can script a spec-shaped device and the production
/// path can ride the ICH SMBus host. A second backing (e.g. a
/// DesignWare I2C client using SMBus-compatible framing) can
/// attach at this seam without touching the codec.
pub trait SbsTransport {
    /// SMBus Read Word at (`addr`, `cmd`), low byte first.
    fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError>;
    /// SMBus Write Word at (`addr`, `cmd`), low byte first.
    fn write_word(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError>;
    /// SMBus Read Block at (`addr`, `cmd`); returns the payload
    /// bytes that followed the on-wire count byte. For SBS identity
    /// strings the first returned byte is the first character.
    fn read_block(&self, addr: u8, cmd: u8) -> Result<Vec<u8>, SbsError>;
    /// Frame every later transaction at [`ADDR_BATTERY`] with SMBus
    /// PEC (`enabled`) or without it — the battery client's
    /// `I2C_CLIENT_PEC` flag in Linux. Other addresses never use PEC.
    /// A transport without PEC framing ignores the request, as i801
    /// ignores `I2C_CLIENT_PEC` on a host without hardware PEC.
    fn set_battery_pec(&self, enabled: bool) {
        let _ = enabled;
    }
}

/// Production transport over the platform crate's ICH SMBus host
/// controller. Every call borrows the probed controller through
/// `smbus::with_controller`; the only state is the battery
/// address's PEC flag, kept in `ICH_BATTERY_PEC` because the one
/// SMBus host has one 0x0B client.
#[derive(Debug)]
pub struct IchSmbusTransport;

/// PEC flag for [`ADDR_BATTERY`] on the ICH host
/// ([`SbsTransport::set_battery_pec`]). Set and used under the SBS
/// subsystem lock, together with the slot selection it belongs to.
static ICH_BATTERY_PEC: AtomicBool = AtomicBool::new(false);

/// Whether a transaction at `addr` on the ICH host carries PEC.
fn ich_pec(addr: u8) -> bool {
    addr == ADDR_BATTERY && ICH_BATTERY_PEC.load(Ordering::Relaxed)
}

/// Linux drivers/power/supply/sbs-battery.c budgets one attempt plus
/// i2c_retry_count; sbs-manager.c budgets three attempts total. NARF
/// uses one retry for battery reads until firmware config is available.
/// Each attempt independently borrows the controller. Writes are never
/// replayed: a failed acknowledgement does not prove a write failed.
fn retry_read<T>(addr: u8, mut read: impl FnMut() -> Result<T, SbsError>) -> Result<T, SbsError> {
    let attempts = if addr == ADDR_BATTERY { 2 } else { 3 };
    for _ in 1..attempts {
        match read() {
            Err(
                SbsError::NotPresent
                | SbsError::Transport(
                    SmbusError::Busy
                    | SmbusError::DeviceError
                    | SmbusError::BusError
                    | SmbusError::Failed
                    | SmbusError::Timeout
                    | SmbusError::PecError,
                ),
            ) => (),
            result => return result,
        }
    }
    read()
}

impl SbsTransport for IchSmbusTransport {
    fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError> {
        let pec = ich_pec(addr);
        retry_read(addr, || {
            match crate::smbus::with_controller(|c| c.read_word_data_pec(addr, cmd, pec)) {
                Some(r) => r.map_err(SbsError::from),
                None => Err(SbsError::NoController),
            }
        })
    }

    fn write_word(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError> {
        let pec = ich_pec(addr);
        match crate::smbus::with_controller(|c| c.write_word_data_pec(addr, cmd, value, pec)) {
            Some(r) => r.map_err(SbsError::from),
            None => Err(SbsError::NoController),
        }
    }

    fn read_block(&self, addr: u8, cmd: u8) -> Result<Vec<u8>, SbsError> {
        let pec = ich_pec(addr);
        let mut buf = [0u8; 32];
        retry_read(addr, || {
            match crate::smbus::with_controller(|c| c.read_block_data_pec(addr, cmd, &mut buf, pec))
            {
                Some(Ok(n)) => Ok(buf[..n].to_vec()),
                Some(Err(e)) => Err(SbsError::from(e)),
                None => Err(SbsError::NoController),
            }
        })
    }

    fn set_battery_pec(&self, enabled: bool) {
        ICH_BATTERY_PEC.store(enabled, Ordering::Relaxed);
    }
}

// ── Spec decoders (pure) ────────────────────────────────────────

/// `SpecificationInfo()` (SBS Data Specification §5.1.25):
/// revision (bits 0–3), version (bits 4–7), voltage scale
/// (bits 8–11), current scale (bits 12–15). The scales describe
/// the raw register units of the broadcast values; the command
/// functions this driver reads (`Voltage()`, `Current()`, …)
/// already return engineering units (mV / mA, capacities in
/// mAh or 10 mWh under `CAPACITY_MODE`), so the scales are
/// decoded and exposed here rather than applied a second time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecificationInfo {
    pub revision: u8,
    pub version: u8,
    pub v_scale: u8,
    pub ip_scale: u8,
}

impl SpecificationInfo {
    pub fn decode(raw: u16) -> Self {
        Self {
            revision: (raw & 0x0F) as u8,
            version: ((raw >> 4) & 0x0F) as u8,
            v_scale: ((raw >> 8) & 0x0F) as u8,
            ip_scale: ((raw >> 12) & 0x0F) as u8,
        }
    }

    /// The battery implements SMBus PEC (version 3, "1.1 with PEC";
    /// Linux `SBS_VERSION_1_1_WITH_PEC`).
    pub fn supports_pec(&self) -> bool {
        self.version == SPEC_VERSION_1_1_WITH_PEC
    }
}

/// `ManufactureDate()` (SBS Data Specification §5.1.26):
/// `(year − 1980) × 512 + month × 32 + day` — day in bits 0–4,
/// month in bits 5–8, years since 1980 in bits 9–15.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManufactureDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl ManufactureDate {
    pub fn decode(raw: u16) -> Self {
        Self {
            day: (raw & 0x1F) as u8,
            month: ((raw >> 5) & 0x0F) as u8,
            year: 1980 + (raw >> 9),
        }
    }
}

/// Decode the counted text returned by the SMBus transport. As in Linux
/// `drivers/power/supply/sbs-battery.c:sbs_read_string_data`, the native
/// block-read path does not consume another length byte. Stop at NUL;
/// replace invalid text/control characters rather than discarding a pack
/// over a display label or publishing terminal control sequences.
pub fn decode_block_string(payload: &[u8]) -> Result<String, SbsError> {
    if !(1..=32).contains(&payload.len()) {
        return Err(SbsError::Garbage("SBS block outside SMBus length range"));
    }
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    Ok(String::from_utf8_lossy(&payload[..end])
        .chars()
        .map(|c| {
            if c.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect())
}

// ── Typed battery views ─────────────────────────────────────────

/// Static battery information, decoded from the SBS command set
/// with units normalised: capacities and the capacity alarm are
/// in mAh, or in mWh when `capacity_in_10mw_units` is set (the
/// raw 10 mW-unit values have already been multiplied by 10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbsInfo {
    /// `BatteryMode.CAPACITY_MODE` at enumeration: raw capacity
    /// units were 10 mWh rather than mAh. This fixes the unit
    /// family reported here; live capacity reads force it (see
    /// `read_capacity_word`), so a later firmware flip never makes
    /// the scaling stale. `Current()` stays mA in both families;
    /// the watts-mode rate is derived from it and the voltage
    /// (see [`SbsStatus::to_battery_state`]).
    pub capacity_in_10mw_units: bool,
    pub design_capacity: u32,
    pub full_charge_capacity: u32,
    pub design_voltage_mv: u32,
    pub cycle_count: u16,
    pub serial_number: u16,
    pub manufacture_date: ManufactureDate,
    pub specification_info: SpecificationInfo,
    /// `RemainingCapacityAlarm()` threshold, scaled like the
    /// capacities. This is the threshold at which the battery
    /// raises `REMAINING_CAPACITY_ALARM`.
    pub capacity_alarm: u32,
    pub manufacturer_name: String,
    pub device_name: String,
    pub device_chemistry: String,
}

impl SbsInfo {
    pub fn power_unit(&self) -> PowerUnit {
        if self.capacity_in_10mw_units {
            PowerUnit::MilliWatt
        } else {
            PowerUnit::MilliAmp
        }
    }

    /// Map onto the shared battery-info surface the control-
    /// method battery publishes, so power-service consumers see
    /// one shape. SBS has a single alarm threshold where `_BIF`
    /// has separate warning/low fields; it is reported in both.
    /// The chemistry string is mapped through the same canonical
    /// technology table Linux's SBS driver uses
    /// (`sbs_get_chemistry`, `drivers/power/supply/sbs-battery.c:841-875`,
    /// pinned v7.4-rc5 `fe6ff8d5`), so the shared surface carries
    /// Linux's vocabulary, not the raw firmware string (Refs #2733).
    /// The raw string stays available as `device_chemistry`.
    pub fn to_battery_info(&self) -> BatteryInfo {
        BatteryInfo {
            power_unit: self.power_unit(),
            design_capacity: self.design_capacity,
            last_full_capacity: self.full_charge_capacity,
            // Smart batteries are rechargeable by construction
            // (the subsystem includes a charger).
            technology: BatteryTech::Secondary,
            design_voltage_mv: self.design_voltage_mv,
            design_capacity_warning: self.capacity_alarm,
            design_capacity_low: self.capacity_alarm,
            model_number: self.device_name.clone(),
            serial_number: alloc::format!("{:04x}", self.serial_number),
            battery_type: String::from(canonical_technology_name(&self.device_chemistry)),
            oem_info: self.manufacturer_name.clone(),
        }
    }
}

/// Dynamic battery state, decoded from the SBS command set.
/// `current` is signed (positive = charging, per the Data
/// Specification §5.1.11) and always in mA: `CAPACITY_MODE`
/// changes only the capacity registers, never `Current()`.
/// `remaining_capacity` is in the capacity units of
/// [`SbsInfo`], unscaled (apply the ×10 via `SbsInfo` when
/// mapping; see [`SbsStatus::to_battery_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbsStatus {
    /// Raw `BatteryStatus()` word.
    pub status_word: u16,
    /// Error code field of the status word (bits 0–3), as read.
    /// Informational only: a nonzero code does not refuse the read.
    pub error_code: u8,
    /// `Temperature()` in 0.1 °K units.
    pub temperature_01k: u16,
    /// `Voltage()` in mV.
    pub voltage_mv: u16,
    /// `Current()` — signed; positive while charging.
    pub current: i32,
    /// `RelativeStateOfCharge()` in percent, 0–100 (clamped, as Linux).
    pub relative_state_of_charge: u8,
    /// `RemainingCapacity()`, read in the unit family of
    /// `SbsInfo::capacity_in_10mw_units` whatever mode the pack is in.
    pub remaining_capacity: u32,
    /// `RunTimeToEmpty()` in minutes; `None` when the battery
    /// reports 0xFFFF (unavailable).
    pub run_time_to_empty_min: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChargeState {
    Full,
    Idle,
    Charging,
    Discharging,
}

impl SbsStatus {
    pub fn is_discharging(&self) -> bool {
        self.status_word & battery_status::DISCHARGING != 0
    }

    pub fn is_fully_charged(&self) -> bool {
        self.status_word & battery_status::FULLY_CHARGED != 0
    }

    pub fn is_fully_discharged(&self) -> bool {
        self.status_word & battery_status::FULLY_DISCHARGED != 0
    }

    pub fn capacity_alarm(&self) -> bool {
        self.status_word & battery_status::REMAINING_CAPACITY_ALARM != 0
    }

    /// Linux sbs_get_battery_property(CAPACITY_LEVEL), independent of
    /// the current correction. NARF also honors the pack's explicit
    /// remaining-capacity alarm (#2746), not a guessed percent threshold.
    pub fn capacity_level(&self, info: &SbsInfo) -> BatteryCapacityLevel {
        if self.status_word & battery_status::INITIALIZED == 0 {
            BatteryCapacityLevel::Unknown
        } else if self.is_fully_charged() {
            BatteryCapacityLevel::Full
        } else if self.is_fully_discharged() || self.capacity_alarm() {
            BatteryCapacityLevel::Critical
        } else if info.capacity_alarm != 0
            && self.remaining_in_info_units(info) <= info.capacity_alarm
        {
            // A measured threshold is Low, not a firmware critical-state bit.
            // Compare like units; SBS RemainingCapacityAlarm(0) disables it.
            // Compare Linux acpi_battery_get_property(CAPACITY_LEVEL):
            // https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/acpi/battery.c
            BatteryCapacityLevel::Low
        } else {
            BatteryCapacityLevel::Normal
        }
    }

    fn remaining_in_info_units(&self, info: &SbsInfo) -> u32 {
        self.remaining_capacity * if info.capacity_in_10mw_units { 10 } else { 1 }
    }

    /// Temperature in milli-°C: 0.1 °K units → °C is
    /// `raw / 10 − 273.15`.
    pub fn temperature_mc(&self) -> i32 {
        self.temperature_01k as i32 * 100 - 273_150
    }

    /// Linux's sbs_get_battery_property and sbs_status_correct
    /// ([sbs-battery.c](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-battery.c)).
    /// Current breaks a full flag's tie; for other active packs the
    /// status word, not the current sign, determines direction.
    fn charge_state(&self) -> ChargeState {
        if self.is_fully_charged() {
            match self.current.cmp(&0) {
                core::cmp::Ordering::Less => ChargeState::Discharging,
                core::cmp::Ordering::Greater => ChargeState::Charging,
                core::cmp::Ordering::Equal => ChargeState::Full,
            }
        } else if self.current == 0 {
            ChargeState::Idle
        } else if self.is_discharging() {
            ChargeState::Discharging
        } else {
            ChargeState::Charging
        }
    }

    /// Map onto the shared surface: magnitude rate and direction bits.
    /// The rate follows `info`'s unit family: mA in charge mode,
    /// mW in watts mode. `Current()` is mA in both families
    /// (SBS Data Specification §5.1.11; `CAPACITY_MODE` changes
    /// only the capacity registers), so the watts-mode rate is
    /// derived as |current| × present voltage, as Linux's ACPI
    /// SBS driver computes power (`drivers/acpi/sbs.c`) — not
    /// current × 10, which would assume a 10 V pack.
    pub fn to_battery_state(&self, info: &SbsInfo) -> BatteryState {
        let present_rate = if info.capacity_in_10mw_units {
            // mA × mV / 1000 = mW. Widen before multiplying: a
            // full-scale current and voltage overflow u32.
            let mw = u64::from(self.current.unsigned_abs()) * u64::from(self.voltage_mv) / 1000;
            u32::try_from(mw).unwrap_or(u32::MAX)
        } else {
            self.current.unsigned_abs()
        };
        let remaining = self.remaining_in_info_units(info);
        let (mut bits, remaining) = match self.charge_state() {
            // The shared surface represents Full by last-full capacity
            // with neither direction bit. Keep measured capacity otherwise.
            ChargeState::Full => (0, info.full_charge_capacity),
            ChargeState::Idle => (0, remaining),
            ChargeState::Charging => (BatteryStatus::CHARGING, remaining),
            ChargeState::Discharging => (BatteryStatus::DISCHARGING, remaining),
        };
        // The policy-facing snapshot reserves this bit for fully discharged.
        // Alarm levels remain independently observable via the per-pack API.
        if self.is_fully_discharged() {
            bits |= BatteryStatus::CRITICAL;
        }
        BatteryState {
            status: BatteryStatus(bits),
            present_rate,
            remaining_capacity: remaining,
            present_voltage_mv: self.voltage_mv as u32,
        }
    }
}

// ── Selector / manager ──────────────────────────────────────────

/// Where the selector functions live: on the standalone device
/// at 0x0A, or embedded in the charger at 0x09 with the command
/// codes offset by 0x20 (SBCS §6.1.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorKind {
    Standalone,
    ChargerEmbedded,
}

impl SelectorKind {
    fn state_cmd(self) -> (u8, u8) {
        match self {
            SelectorKind::Standalone => (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE),
            SelectorKind::ChargerEmbedded => (ADDR_CHARGER, CMD_SELECTOR_STATE | 0x20),
        }
    }

    fn info_cmd(self) -> (u8, u8) {
        match self {
            SelectorKind::Standalone => (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_INFO),
            SelectorKind::ChargerEmbedded => (ADDR_CHARGER, CMD_SELECTOR_INFO | 0x20),
        }
    }
}

/// `SelectorInfo()` (SBSS §5.3): bits 0–3 are the per-position
/// supported mask, bits 4–7 the specification revision
/// (1 = 1.0, 2 = 1.1, 3 = 1.1 with PEC), bit 8 reports whether
/// the selector reports charger status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectorInfo {
    pub supported_mask: u8,
    pub revision: u8,
    pub charging_indicator: bool,
}

impl SelectorInfo {
    pub fn decode(raw: u16) -> Self {
        Self {
            supported_mask: (raw & 0x0F) as u8,
            revision: ((raw >> 4) & 0x0F) as u8,
            charging_indicator: raw & (1 << 8) != 0,
        }
    }
}

fn selector_state<T: SbsTransport>(t: &T, kind: SelectorKind) -> Result<u16, SbsError> {
    let (addr, cmd) = kind.state_cmd();
    t.read_word(addr, cmd)
}

fn selector_info<T: SbsTransport>(t: &T, kind: SelectorKind) -> Result<SelectorInfo, SbsError> {
    let (addr, cmd) = kind.info_cmd();
    Ok(SelectorInfo::decode(t.read_word(addr, cmd)?))
}

/// Point the selector at `slot`: read-modify-write of
/// `SelectorState()` replacing only the battery-select nibble (bits 12–15).
/// A no-op when the slot is already selected, so repeated polls
/// don't generate bus traffic.
fn selector_select<T: SbsTransport>(t: &T, kind: SelectorKind, slot: u8) -> Result<(), SbsError> {
    let cur = selector_state(t, kind)?;
    let next = (cur & !SELECTOR_USE_NEXT_MASK)
        | (((1u16 << slot) << SELECTOR_USE_NEXT_SHIFT) & SELECTOR_USE_NEXT_MASK);
    if next != cur {
        let (addr, cmd) = kind.state_cmd();
        t.write_word(addr, cmd, next)?;
    }
    Ok(())
}

/// What, if anything, multiplexes the battery address 0x0B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagerKind {
    /// Single battery (or no working manager): 0x0B is direct.
    None,
    /// A selector routes 0x0B per `SelectorState()`.
    Selector(SelectorKind),
    /// A System Manager answers `BatterySystemState()` but has
    /// no selector command set; it multiplexes autonomously, so
    /// only the battery it presents is published.
    SystemManager,
}

/// Send one event to the `narf_power::battery` subscribers.
fn announce(event: BatteryTripEvent) {
    match event {
        BatteryTripEvent::CapacityLow => narf_power::battery::notify_capacity_low(),
        BatteryTripEvent::StatusChanged => narf_power::battery::notify(0x80),
        BatteryTripEvent::InfoChanged => narf_power::battery::notify(0x81),
    }
}

impl PollOutcome {
    /// What the subscribers are to hear of this poll. Without
    /// `changes` only the CapacityLow edge: the alert path emits
    /// one unconditional 0x80 for the whole subsystem (Linux
    /// `power_supply_changed`), so per-pack change notifies would
    /// double-report.
    fn events(&self, changes: bool) -> impl Iterator<Item = BatteryTripEvent> {
        let changed = (self.status_changed && changes).then_some(BatteryTripEvent::StatusChanged);
        let low = self.capacity_low.then_some(BatteryTripEvent::CapacityLow);
        changed.into_iter().chain(low)
    }
}

// ── Battery ─────────────────────────────────────────────────────

/// Outcome of one [`SbsBattery::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollOutcome {
    /// The status word or effective charge state changed (the
    /// first successful poll always reports a change).
    pub status_changed: bool,
    /// `REMAINING_CAPACITY_ALARM` rose on this poll.
    pub capacity_low: bool,
    /// The freshly-read status.
    pub status: SbsStatus,
}

/// One smart battery behind a transport. Owns its static info
/// (read once at enumeration) and re-reads dynamic state on
/// demand.
#[derive(Debug)]
pub struct SbsBattery<T: SbsTransport> {
    transport: Arc<T>,
    slot: u8,
    selector: Option<SelectorKind>,
    /// Transactions with this battery carry SMBus PEC
    /// ([`negotiate_pec`]).
    pec: bool,
    info: SbsInfo,
    last_status: Option<(u16, ChargeState)>,
}

impl<T: SbsTransport> SbsBattery<T> {
    pub fn slot(&self) -> u8 {
        self.slot
    }

    /// Whether this battery's transactions carry SMBus PEC.
    pub fn pec(&self) -> bool {
        self.pec
    }

    pub fn info(&self) -> &SbsInfo {
        &self.info
    }

    /// Based on Linux's [sbs_disable_charger_broadcasts](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-battery.c).
    /// Leave firmware policy untouched unless explicitly requested.
    fn configure_charger_broadcasts(&self, disable: bool) -> Result<(), SbsError> {
        if !disable {
            return Ok(());
        }
        self.select_and_verify()?;
        let mode = self.transport.read_word(ADDR_BATTERY, CMD_BATTERY_MODE)?;
        let next = mode | battery_mode::DISABLE_CHARGER_BROADCASTS;
        if mode != next {
            self.transport
                .write_word(ADDR_BATTERY, CMD_BATTERY_MODE, next)?;
        }
        Ok(())
    }

    /// Read the full static info set from the battery currently
    /// addressed at 0x0B (selection, if any, is the caller's
    /// job). Like Linux, numeric values are taken as read — a
    /// zero design or full-charge capacity or design voltage does
    /// not hide the pack — and block strings trust the SMBus count.
    fn read_info(t: &T) -> Result<SbsInfo, SbsError> {
        let mode = t.read_word(ADDR_BATTERY, CMD_BATTERY_MODE)?;
        let capacity_in_10mw_units = mode & battery_mode::CAPACITY_MODE != 0;
        let scale: u32 = if capacity_in_10mw_units { 10 } else { 1 };
        let specification_info =
            SpecificationInfo::decode(t.read_word(ADDR_BATTERY, CMD_SPECIFICATION_INFO)?);
        let design_capacity = t.read_word(ADDR_BATTERY, CMD_DESIGN_CAPACITY)? as u32 * scale;
        let full_charge_capacity =
            t.read_word(ADDR_BATTERY, CMD_FULL_CHARGE_CAPACITY)? as u32 * scale;
        let design_voltage_mv = t.read_word(ADDR_BATTERY, CMD_DESIGN_VOLTAGE)? as u32;
        let cycle_count = t.read_word(ADDR_BATTERY, CMD_CYCLE_COUNT)?;
        let serial_number = t.read_word(ADDR_BATTERY, CMD_SERIAL_NUMBER)?;
        let manufacture_date =
            ManufactureDate::decode(t.read_word(ADDR_BATTERY, CMD_MANUFACTURE_DATE)?);
        let capacity_alarm =
            t.read_word(ADDR_BATTERY, CMD_REMAINING_CAPACITY_ALARM)? as u32 * scale;
        let manufacturer_name = read_block_string(t, CMD_MANUFACTURER_NAME)?;
        let device_name = read_block_string(t, CMD_DEVICE_NAME)?;
        let device_chemistry = read_block_string(t, CMD_DEVICE_CHEMISTRY)?;
        Ok(SbsInfo {
            capacity_in_10mw_units,
            design_capacity,
            full_charge_capacity,
            design_voltage_mv,
            cycle_count,
            serial_number,
            manufacture_date,
            specification_info,
            capacity_alarm,
            manufacturer_name,
            device_name,
            device_chemistry,
        })
    }

    /// If this battery lives behind a selector, select its slot
    /// and then verify the battery now answering at 0x0B is the
    /// one enumerated for the slot (serial number match). The
    /// check defeats a selector that silently failed to route:
    /// the driver would otherwise publish one battery's data
    /// under another slot's identity.
    fn select_and_verify(&self) -> Result<(), SbsError> {
        // Every slot answers at 0x0B, so the PEC flag follows the
        // battery being addressed, like Linux's per-client flag.
        self.transport.set_battery_pec(self.pec);
        if let Some(kind) = self.selector {
            selector_select(&*self.transport, kind, self.slot)?;
            let serial = self.transport.read_word(ADDR_BATTERY, CMD_SERIAL_NUMBER)?;
            if serial != self.info.serial_number {
                return Err(SbsError::Garbage(
                    "selector did not route to the enumerated battery (serial mismatch)",
                ));
            }
        }
        Ok(())
    }

    /// Read the dynamic state. As in Linux's `sbs_get_property`,
    /// values are reported as read: a nonzero status error code or
    /// a zero temperature or voltage is not refused, and a
    /// state-of-charge above 100 % is clamped to 100.
    pub fn read_status(&self) -> Result<SbsStatus, SbsError> {
        self.select_and_verify()?;
        let t = &*self.transport;
        let status_word = t.read_word(ADDR_BATTERY, CMD_BATTERY_STATUS)?;
        let error_code = (status_word & battery_status::ERROR_CODE_MASK) as u8;
        let temperature_01k = t.read_word(ADDR_BATTERY, CMD_TEMPERATURE)?;
        let voltage_mv = t.read_word(ADDR_BATTERY, CMD_VOLTAGE)?;
        let current = t.read_word(ADDR_BATTERY, CMD_CURRENT)? as i16 as i32;
        // Linux clamps rather than refuses: "the spec says [0,100]
        // but some batteries return >100" (`sbs_get_battery_property`,
        // drivers/power/supply/sbs-battery.c, `min(ret, 100)`).
        let rsoc = t
            .read_word(ADDR_BATTERY, CMD_RELATIVE_STATE_OF_CHARGE)?
            .min(100);
        // Force the unit family `info` reports in: firmware may have
        // flipped CAPACITY_MODE since enumeration.
        let remaining_capacity =
            read_capacity_word(t, CMD_REMAINING_CAPACITY, self.info.capacity_in_10mw_units)? as u32;
        let rte = t.read_word(ADDR_BATTERY, CMD_RUN_TIME_TO_EMPTY)?;
        Ok(SbsStatus {
            status_word,
            error_code,
            temperature_01k,
            voltage_mv,
            current,
            relative_state_of_charge: rsoc as u8,
            remaining_capacity,
            run_time_to_empty_min: if rte == RUN_TIME_UNAVAILABLE {
                None
            } else {
                Some(rte)
            },
        })
    }

    /// Poll the battery and drive the `narf_power::battery`
    /// notify fan-out: 0x80 (`StatusChanged`) when the status
    /// word or effective charge state changed, and `CapacityLow` on the rising edge of
    /// `REMAINING_CAPACITY_ALARM`. This is the SBS counterpart
    /// of the control-method battery's ACPI Notify handling.
    pub fn poll(&mut self) -> Result<PollOutcome, SbsError> {
        let outcome = self.poll_quietly()?;
        outcome.events(true).for_each(announce);
        Ok(outcome)
    }

    /// [`SbsBattery::poll`] without the fan-out, for a caller that
    /// has the subsystem locked: a subscriber may read a battery.
    /// It announces [`PollOutcome::events`] once that is over.
    fn poll_quietly(&mut self) -> Result<PollOutcome, SbsError> {
        let status = self.read_status()?;
        let key = (status.status_word, status.charge_state());
        let status_changed = self.last_status != Some(key);
        let was_alarm = self
            .last_status
            .is_some_and(|(w, _)| w & battery_status::REMAINING_CAPACITY_ALARM != 0);
        let capacity_low = status.capacity_alarm() && !was_alarm;
        self.last_status = Some(key);
        Ok(PollOutcome {
            status_changed,
            capacity_low,
            status,
        })
    }

    /// `(info, state)` in the shared surface, from a fresh
    /// status read. `None` when the read fails validation.
    pub fn snapshot(&self) -> Option<(BatteryInfo, BatteryState)> {
        let status = self.read_status().ok()?;
        Some((
            self.info.to_battery_info(),
            status.to_battery_state(&self.info),
        ))
    }
}

fn read_block_string<T: SbsTransport>(t: &T, cmd: u8) -> Result<String, SbsError> {
    decode_block_string(&t.read_block(ADDR_BATTERY, cmd)?)
}

/// Settle time after a `CAPACITY_MODE` switch, Linux
/// `sbs_set_capacity_mode`'s `usleep_range(1000, 2000)` lower bound.
const CAPACITY_MODE_SETTLE_US: u64 = 1000;

/// Linux `sbs_set_capacity_mode` (drivers/power/supply/sbs-battery.c):
/// put the pack answering at 0x0B into the requested capacity
/// unit family (`watts`: 10 mWh, otherwise mAh), touching only
/// `CAPACITY_MODE`, and return the family it was in. A switch is
/// followed by the settle delay before any capacity register is read.
fn set_capacity_mode<T: SbsTransport>(t: &T, watts: bool) -> Result<bool, SbsError> {
    let mode = t.read_word(ADDR_BATTERY, CMD_BATTERY_MODE)?;
    let was_watts = mode & battery_mode::CAPACITY_MODE != 0;
    if was_watts != watts {
        let next = if watts {
            mode | battery_mode::CAPACITY_MODE
        } else {
            mode & !battery_mode::CAPACITY_MODE
        };
        t.write_word(ADDR_BATTERY, CMD_BATTERY_MODE, next)?;
        let _ = narf_scheduler::responsive_spin_until(
            || false,
            narf_time::Deadline::after_us(CAPACITY_MODE_SETTLE_US),
        );
    }
    Ok(was_watts)
}

/// Linux `sbs_get_battery_capacity`: read capacity register `cmd` of
/// the pack answering at 0x0B in the requested unit family, whatever
/// mode its firmware left it in, then restore that mode. Selection and
/// serialisation (Linux's `mode_lock`) are the caller's: every caller
/// holds the subsystem lock, or owns the transport during discovery.
/// Unlike Linux, the mode is restored even when the read fails.
fn read_capacity_word<T: SbsTransport>(t: &T, cmd: u8, watts: bool) -> Result<u16, SbsError> {
    let was_watts = set_capacity_mode(t, watts)?;
    let value = t.read_word(ADDR_BATTERY, cmd);
    if was_watts != watts {
        set_capacity_mode(t, was_watts)?;
    }
    value
}

/// Decide PEC for the battery now answering at 0x0B, as Linux's
/// `sbs_update_presence` does: read `SpecificationInfo()` without
/// PEC and enable PEC only for version 3 ("1.1 with PEC"). A failed
/// read falls back to no PEC. The transport is left set to the
/// result, so the reads that follow use it.
fn negotiate_pec<T: SbsTransport>(t: &T) -> bool {
    t.set_battery_pec(false);
    let pec = t
        .read_word(ADDR_BATTERY, CMD_SPECIFICATION_INFO)
        .is_ok_and(|raw| SpecificationInfo::decode(raw).supports_pec());
    t.set_battery_pec(pec);
    pec
}

// ── Subsystem discovery ─────────────────────────────────────────

/// A discovered SBS subsystem: the batteries that probed and
/// validated, in slot order. Batteries that NAK or return
/// garbage are simply not here — discovery is infallible
/// because per-slot failure is an ordinary outcome (an empty
/// battery bay), not an error.
#[derive(Debug)]
pub struct SbsSubsystem<T: SbsTransport> {
    manager: ManagerKind,
    charger_info: Option<charger::SpecInfo>,
    batteries: Vec<SbsBattery<T>>,
}

impl<T: SbsTransport> SbsSubsystem<T> {
    pub fn manager(&self) -> ManagerKind {
        self.manager
    }

    pub fn charger_present(&self) -> bool {
        self.charger_info.is_some()
    }

    pub fn batteries(&self) -> &[SbsBattery<T>] {
        &self.batteries
    }

    pub fn batteries_mut(&mut self) -> &mut [SbsBattery<T>] {
        &mut self.batteries
    }

    /// Handle one drained Host Notify. An alert from a
    /// subsystem address refreshes every pack and emits one
    /// unconditional 0x80 StatusChanged — Linux `sbs_alert`
    /// calls `power_supply_changed` without diffing first,
    /// and `sbsm_alert` forwards a manager alert to its
    /// batteries; the charger address is included because a
    /// charger state change alters charge state. Any other
    /// address is not ours and is dropped. Returns how many
    /// packs refreshed, or `None` when the alert was not a
    /// subsystem address. The notify data word carries no
    /// SBS-defined payload and is not interpreted.
    pub fn handle_host_notify(&mut self, notify: crate::smbus::HostNotify) -> Option<usize> {
        if !is_sbs_alert_addr(notify.addr) {
            return None;
        }
        Some(self.refresh_after_alert())
    }

    /// Refresh every pack after an alert and emit the single
    /// unconditional StatusChanged. Per-pack change notifies
    /// are suppressed so subscribers see one event per alert,
    /// however many packs changed (or none).
    pub fn refresh_after_alert(&mut self) -> usize {
        let mut events = Vec::new();
        let n = self.poll_quietly(false, &mut events).len();
        events.push(BatteryTripEvent::StatusChanged);
        events.into_iter().for_each(announce);
        n
    }

    /// Poll every pack in slot order. `events` gets what the
    /// subscribers are to hear once the subsystem is unlocked, with
    /// `changes` as in [`PollOutcome::events`].
    fn poll_quietly(
        &mut self,
        changes: bool,
        events: &mut Vec<BatteryTripEvent>,
    ) -> Vec<(BatteryInfo, BatteryState)> {
        self.batteries
            .iter_mut()
            .filter_map(|bat| {
                let outcome = bat.poll_quietly().ok()?;
                events.extend(outcome.events(changes));
                Some((
                    bat.info().to_battery_info(),
                    outcome.status.to_battery_state(bat.info()),
                ))
            })
            .collect()
    }
}

/// Whether a Host Notify source address belongs to the SBS
/// subsystem (charger / manager-or-selector / battery).
pub fn is_sbs_alert_addr(addr: u8) -> bool {
    matches!(addr, ADDR_CHARGER | ADDR_MANAGER_OR_SELECTOR | ADDR_BATTERY)
}

/// Run subsystem discovery over `transport`. `sbs_count` is the
/// value of the ACPI `_SBS` method (0 = single battery, no
/// manager/selector; ≥1 = a System Manager or Selector is
/// present and up to that many batteries are supported).
pub fn discover<T: SbsTransport>(transport: Arc<T>, sbs_count: u8) -> SbsSubsystem<T> {
    // Charger: presence + the embedded-selector indication
    // (ChargerSpecInfo bit 4). Any error reads as "no charger
    // answering" — battery probing below is the authoritative
    // path, and a charger is not required for it.
    let charger_info = transport
        .read_word(ADDR_CHARGER, CMD_CHARGER_SPEC_INFO)
        .ok()
        .map(charger::SpecInfo);
    let charger_embedded = charger_info.is_some_and(|info| info.selector());

    let mut manager = ManagerKind::None;
    let mut supported_mask: u8 = 0x01;
    if sbs_count >= 1 {
        if let Ok(info) = selector_info(&*transport, SelectorKind::Standalone) {
            manager = ManagerKind::Selector(SelectorKind::Standalone);
            supported_mask = info.supported_mask;
        } else if charger_embedded {
            if let Ok(info) = selector_info(&*transport, SelectorKind::ChargerEmbedded) {
                manager = ManagerKind::Selector(SelectorKind::ChargerEmbedded);
                supported_mask = info.supported_mask;
            }
        }
        if manager == ManagerKind::None
            && transport
                .read_word(ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE)
                .is_ok()
        {
            manager = ManagerKind::SystemManager;
        }
    }

    let selector = match manager {
        ManagerKind::Selector(kind) => Some(kind),
        _ => None,
    };
    let slots: Vec<u8> = match manager {
        ManagerKind::Selector(_) => (0..sbs_count.min(4))
            .filter(|&s| supported_mask & (1u8 << s) != 0)
            .collect(),
        _ => alloc::vec![0],
    };

    // Presence via OK_TO_USE on selector systems: a clear bit
    // means the position is empty — don't even select the slot.
    // If the state read fails, fall back to probing every slot.
    let presence = match selector {
        Some(kind) => selector_state(&*transport, kind)
            .map(|w| (w & SELECTOR_OK_TO_USE_MASK) as u8)
            .unwrap_or(0xFF),
        None => 0xFF,
    };

    let mut batteries: Vec<SbsBattery<T>> = Vec::new();
    let mut seen_serials: Vec<u16> = Vec::new();
    for slot in slots {
        if presence & (1u8 << slot) == 0 {
            continue;
        }
        if let Some(kind) = selector {
            if selector_select(&*transport, kind, slot).is_err() {
                continue;
            }
        }
        let pec = negotiate_pec(&*transport);
        let info = match SbsBattery::read_info(&*transport) {
            Ok(info) => info,
            Err(_) => continue,
        };
        // A second slot answering with an earlier slot's serial
        // is the selector failing to route (one battery visible
        // twice). Publishing it would report the same battery as
        // two distinct ones — reject the duplicate.
        if seen_serials.contains(&info.serial_number) {
            continue;
        }
        seen_serials.push(info.serial_number);
        batteries.push(SbsBattery {
            transport: transport.clone(),
            slot,
            selector,
            pec,
            info,
            last_status: None,
        });
    }

    SbsSubsystem {
        manager,
        charger_info,
        batteries,
    }
}

// ── Production wiring ───────────────────────────────────────────

#[path = "sbs_pack_supply.rs"]
mod pack_supply;

#[path = "sbs_pm.rs"]
mod pm;

/// Held across a whole conversation with a pack, dozens of SMBus transactions.
/// No event is announced with it held.
static SUBSYSTEM: DeviceLock<Option<SbsSubsystem<IchSmbusTransport>>> = DeviceLock::new(None);

/// `PowerSource` facade over one discovered SBS battery. Reads
/// are live (each call runs the SMBus conversation, like the
/// control-method driver's per-call `_BST` evaluation); a
/// failed read falls back to the last polled state-of-charge
/// rather than inventing one, and to 0 (the control-method
/// driver's failure convention) when nothing was ever read.
#[derive(Debug)]
pub struct SbsPowerSource {
    slot: u8,
    name: &'static str,
}

impl SbsPowerSource {
    fn with_status<R>(&self, f: impl FnOnce(SbsStatus, &SbsInfo) -> R) -> Option<R> {
        let guard = SUBSYSTEM.lock();
        let bat = guard
            .as_ref()?
            .batteries
            .iter()
            .find(|b| b.slot() == self.slot)?;
        Some(f(bat.read_status().ok()?, bat.info()))
    }
}

impl PowerSource for SbsPowerSource {
    fn source_type(&self) -> PowerSourceType {
        PowerSourceType::Battery
    }

    /// Live `RelativeStateOfCharge`. A failed read (a pulled pack, a
    /// bus error) reads as 0, as the control-method battery source does
    /// for a battery `_STA` reports absent: Linux derives SBS presence
    /// from the read succeeding and reports an absent pack as having no
    /// data (`acpi_battery_get_property`), never its last reading.
    fn capacity_percent(&self) -> u8 {
        self.with_status(|st, _| st.relative_state_of_charge)
            .unwrap_or(0)
    }

    fn is_charging(&self) -> bool {
        self.with_status(|st, _| st.charge_state() == ChargeState::Charging)
            .unwrap_or(false)
    }

    fn capacity_level(&self) -> Option<BatteryCapacityLevel> {
        self.with_status(|st, info| st.capacity_level(info))
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Drain latched Host Notifies from the ICH receiver,
/// returning whether any came from a subsystem address.
/// Bounded: the hardware latches one notify at a time, so a
/// handful of drains covers a burst without spinning on a
/// device that notifies continuously. Drained before the
/// subsystem lock is taken — the receiver drain takes the
/// controller lock, and the transport path takes it under the
/// subsystem lock, so the two are never held together here.
fn drain_sbs_alerts() -> bool {
    let mut alerted = false;
    for _ in 0..8 {
        match crate::smbus::take_host_notify() {
            Some(notify) => alerted |= is_sbs_alert_addr(notify.addr),
            None => break,
        }
    }
    alerted
}

/// Poll every SBS pack once in slot order, omitting failed reads.
/// A latched subsystem alert is drained first and reported as
/// one unconditional StatusChanged; the snapshot poll itself
/// is the refresh, so per-pack change notifies are suppressed
/// for that pass.
pub fn snapshots() -> Vec<(BatteryInfo, BatteryState)> {
    let alerted = drain_sbs_alerts();
    let mut events = Vec::new();
    let packs = {
        let mut guard = SUBSYSTEM.lock();
        let Some(sub) = guard.as_mut() else {
            return Vec::new();
        };
        if alerted {
            events.push(BatteryTripEvent::StatusChanged);
        }
        sub.poll_quietly(!alerted, &mut events)
    };
    // The subsystem is unlocked: a subscriber may read a battery.
    events.into_iter().for_each(announce);
    packs
}

#[path = "sbs_ac_poll.rs"]
mod ac_poll;

#[path = "sbs_manager_supply.rs"]
mod manager_supply;

/// Poll every discovered SBS battery, driving the notify
/// fan-out. Returns how many batteries polled successfully.
/// A latched subsystem alert turns the pass into an alert
/// refresh: every pack re-read, one unconditional
/// StatusChanged (see [`snapshots`]).
pub fn poll_all() -> usize {
    snapshots().len()
}

/// Explicit opt-in; arguments after Linux's `--` belong to init.
fn disable_charger_broadcasts_requested(cmdline: &str) -> bool {
    narf_boot::KernelCmdline::new(cmdline)
        .tokens()
        .take_while(|t| *t != "--")
        .filter_map(|t| t.strip_prefix("sbs.disable_charger_broadcasts="))
        .last()
        == Some("1")
}

/// Stage::Late init: discover the `ACPI0002` subsystem and
/// publish its batteries. Runs at Stage::Late because discovery
/// needs the probed SMBus host controller (PCI probes land at
/// Stage::Device, after this crate's Stage::Subsys initcalls)
/// and must precede the power-service wiring that consumes
/// [`snapshots`]. No-op on machines without an SBS
/// subsystem or without a probed SMBus host.
pub fn init() {
    let Some(dev) = find_all_devices_by_hid("ACPI0002").into_iter().next() else {
        return;
    };
    if !crate::smbus::is_probed() {
        return;
    }
    // `_SBS` returns the maximum number of batteries supported
    // (ACPI 6.4 §10.1.3). A missing/failing `_SBS` reads as the
    // conservative single-battery, no-manager shape.
    let sbs_count = evaluate_method(&alloc::format!("{}._SBS", dev.path), &[])
        .ok()
        .map(|v| (v.as_integer().min(4)) as u8)
        .unwrap_or(0);
    let sub = discover(Arc::new(IchSmbusTransport), sbs_count);
    let disable = disable_charger_broadcasts_requested(narf_boot::cmdline());
    const NAMES: &[&str] = &["SBS0", "SBS1", "SBS2", "SBS3"];
    let has_packs = !sub.batteries().is_empty();
    for bat in sub.batteries() {
        if let Err(error) = bat.configure_charger_broadcasts(disable) {
            // An optional configuration failure does not invalidate telemetry.
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "sbs: slot {}: could not disable charger broadcasts: {error:?}",
                bat.slot()
            );
        }
        let name = NAMES.get(bat.slot() as usize).copied().unwrap_or("SBSX");
        pack_supply::publish(&dev.path, name, bat.slot(), bat.info());
        register_source(TcbArc::new(SbsPowerSource {
            slot: bat.slot(),
            name,
        }));
    }
    if let Some(info) = sub.charger_info {
        charger::publish(&dev.path, info);
    }
    if manager_supply::has_manager(sub.manager()) {
        let ltc1760 = manager_supply::ltc1760_requested(narf_boot::cmdline());
        manager_supply::publish(&dev.path, ltc1760);
    }
    let ti_packs = sub
        .batteries()
        .iter()
        .any(|bat| pm::is_ti_bq20zx5(&bat.info().device_name));
    *SUBSYSTEM.lock() = Some(sub);
    if has_packs {
        ac_poll::subscribe();
    }
    // Linux `sbs_suspend` puts TI bq20z65/bq20z75 gauges to sleep.
    if ti_packs {
        pm::register();
    }
}

// ── Fixtures ────────────────────────────────────────────────────
//
// The fake bus scripts the SBS conversation from the
// specifications: a battery is a raw command→register map (the
// values below are the on-wire words, e.g. Current −1500 mA is
// 0xFA24), block payloads contain the counted bytes only, a selector
// routes the shared 0x0B address according to the USE_NEXT
// nibble it was last written, and every transaction is logged
// so tests can pin ordering (selection write before the reads
// it routes). Nothing in the fake knows how the driver decodes
// — expectations are asserted on the driver's typed output.

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    fn smoke_sbs_bounded_read_retries() -> TestResult {
        let mut calls = 0;
        let result = retry_read(ADDR_BATTERY, || {
            calls += 1;
            if calls == 1 {
                Err(SbsError::NotPresent)
            } else {
                Ok(42)
            }
        });
        if result != Ok(42) || calls != 2 {
            return TestResult::Fail("transient battery NAK did not recover");
        }
        for (addr, limit) in [(ADDR_BATTERY, 2), (ADDR_MANAGER_OR_SELECTOR, 3)] {
            let mut calls = 0;
            let result = retry_read(addr, || {
                calls += 1;
                Err::<(), _>(SbsError::NotPresent)
            });
            if result != Err(SbsError::NotPresent) || calls != limit {
                return TestResult::Fail("absent device did not exhaust its exact read budget");
            }
        }
        let mut calls = 0;
        let result = retry_read(ADDR_BATTERY, || {
            calls += 1;
            Err::<(), _>(SbsError::NoController)
        });
        if result != Err(SbsError::NoController) || calls != 1 {
            return TestResult::Fail("missing host controller was retried");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_bounded_read_retries);

    macro_rules! check {
        ($cond:expr, $msg:expr) => {
            if !($cond) {
                return TestResult::Fail($msg);
            }
        };
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Op {
        ReadWord,
        WriteWord,
        ReadBlock,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct LogEntry {
        op: Op,
        addr: u8,
        cmd: u8,
        /// Word read/written, or block payload length.
        value: u32,
        ok: bool,
        /// The transaction was framed with PEC.
        pec: bool,
    }

    #[derive(Debug)]
    struct FakeBattery {
        words: Vec<(u8, u16)>,
        /// Registers that answer differently while `CAPACITY_MODE` is
        /// set (capacities in 10 mWh); `words` answers otherwise.
        watt_words: Vec<(u8, u16)>,
        blocks: Vec<(u8, Vec<u8>)>,
    }

    impl FakeBattery {
        fn word(&self, cmd: u8) -> Option<u16> {
            let lookup = |table: &[(u8, u16)], cmd: u8| {
                table.iter().find(|(c, _)| *c == cmd).map(|(_, v)| *v)
            };
            let watts = lookup(self.words.as_slice(), CMD_BATTERY_MODE)
                .is_some_and(|mode| mode & battery_mode::CAPACITY_MODE != 0);
            watts
                .then(|| lookup(self.watt_words.as_slice(), cmd))
                .flatten()
                .or_else(|| lookup(self.words.as_slice(), cmd))
        }

        fn block(&self, cmd: u8) -> Option<&[u8]> {
            self.blocks
                .iter()
                .find(|(c, _)| *c == cmd)
                .map(|(_, v)| v.as_slice())
        }

        fn set_word(&mut self, cmd: u8, value: u16) {
            if let Some(e) = self.words.iter_mut().find(|(c, _)| *c == cmd) {
                e.1 = value;
            } else {
                self.words.push((cmd, value));
            }
        }
    }

    #[derive(Debug)]
    struct FakeSelector {
        /// SelectorInfo() word returned verbatim.
        info: u16,
        /// Stored USE_NEXT nibble (already shifted).
        use_next: u16,
        /// Slot currently routed to the battery address.
        routed: usize,
        embedded: bool,
    }

    #[derive(Debug)]
    struct FakeInner {
        batteries: Vec<Option<FakeBattery>>,
        selector: Option<FakeSelector>,
        manager_state: Option<u16>,
        charger_spec_info: Option<u16>,
        /// PEC flag for 0x0B, as last set by the driver.
        battery_pec: bool,
        log: Vec<LogEntry>,
    }

    impl FakeInner {
        /// Whether a transaction at `addr` goes out with PEC.
        fn pec(&self, addr: u8) -> bool {
            addr == ADDR_BATTERY && self.battery_pec
        }

        /// A PEC transaction with a battery that does not implement
        /// PEC (SpecificationInfo version other than 3) gets no PEC
        /// byte back, so the host's check fails.
        fn pec_mismatch(&self, addr: u8) -> bool {
            self.pec(addr)
                && self.routed_battery().is_some_and(|bat| {
                    bat.word(CMD_SPECIFICATION_INFO)
                        .is_none_or(|raw| !SpecificationInfo::decode(raw).supports_pec())
                })
        }

        /// SelectorState as the device composes it: OK_TO_USE
        /// bits track physical presence; USE_NEXT is whatever
        /// the host last wrote.
        fn selector_state(&self) -> u16 {
            let mut ok_to_use = 0u16;
            for (i, b) in self.batteries.iter().enumerate() {
                if b.is_some() {
                    ok_to_use |= 1 << i;
                }
            }
            let use_next = self.selector.as_ref().map(|s| s.use_next).unwrap_or(0);
            ok_to_use | use_next
        }

        fn routed_battery(&self) -> Option<&FakeBattery> {
            let routed = self.selector.as_ref().map(|s| s.routed).unwrap_or(0);
            self.batteries.get(routed).and_then(|b| b.as_ref())
        }

        fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError> {
            match addr {
                ADDR_CHARGER => {
                    if cmd == CMD_CHARGER_SPEC_INFO {
                        return self.charger_spec_info.ok_or(SbsError::NotPresent);
                    }
                    if let Some(sel) = &self.selector {
                        if sel.embedded {
                            if cmd == CMD_SELECTOR_STATE | 0x20 {
                                return Ok(self.selector_state());
                            }
                            if cmd == CMD_SELECTOR_INFO | 0x20 {
                                return Ok(sel.info);
                            }
                        }
                    }
                    Err(SbsError::NotPresent)
                }
                ADDR_MANAGER_OR_SELECTOR => {
                    if let Some(sel) = &self.selector {
                        if !sel.embedded {
                            if cmd == CMD_SELECTOR_STATE {
                                return Ok(self.selector_state());
                            }
                            if cmd == CMD_SELECTOR_INFO {
                                return Ok(sel.info);
                            }
                        }
                    }
                    if cmd == CMD_SELECTOR_STATE {
                        if let Some(state) = self.manager_state {
                            return Ok(state);
                        }
                    }
                    Err(SbsError::NotPresent)
                }
                ADDR_BATTERY if self.pec_mismatch(addr) => {
                    Err(SbsError::Transport(SmbusError::PecError))
                }
                ADDR_BATTERY => match self.routed_battery() {
                    Some(bat) => bat
                        .word(cmd)
                        .ok_or(SbsError::Garbage("fake battery: unmodelled word command")),
                    None => Err(SbsError::NotPresent),
                },
                _ => Err(SbsError::NotPresent),
            }
        }

        fn write_word(&mut self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError> {
            if self.pec_mismatch(addr) {
                return Err(SbsError::Transport(SmbusError::PecError));
            }
            if (addr, cmd) == (ADDR_BATTERY, CMD_BATTERY_MODE) {
                let slot = self.selector.as_ref().map_or(0, |s| s.routed);
                let bat = self
                    .batteries
                    .get_mut(slot)
                    .and_then(Option::as_mut)
                    .ok_or(SbsError::NotPresent)?;
                bat.set_word(cmd, value);
                return Ok(());
            }
            let target = match self.selector.as_ref() {
                Some(sel) if sel.embedded => (ADDR_CHARGER, CMD_SELECTOR_STATE | 0x20),
                Some(_) => (ADDR_MANAGER_OR_SELECTOR, CMD_SELECTOR_STATE),
                None => return Err(SbsError::NotPresent),
            };
            if (addr, cmd) != target {
                return Err(SbsError::Unsupported("fake bus: unexpected write target"));
            }
            let sel = self.selector.as_mut().expect("selector checked above");
            sel.use_next = value & SELECTOR_USE_NEXT_MASK;
            let bits = sel.use_next >> SELECTOR_USE_NEXT_SHIFT;
            if bits.count_ones() == 1 {
                sel.routed = bits.trailing_zeros() as usize;
            }
            Ok(())
        }

        fn read_block(&self, addr: u8, cmd: u8) -> Result<Vec<u8>, SbsError> {
            if addr != ADDR_BATTERY {
                return Err(SbsError::NotPresent);
            }
            if self.pec_mismatch(addr) {
                return Err(SbsError::Transport(SmbusError::PecError));
            }
            match self.routed_battery() {
                Some(bat) => bat
                    .block(cmd)
                    .map(|p| p.to_vec())
                    .ok_or(SbsError::Garbage("fake battery: unmodelled block command")),
                None => Err(SbsError::NotPresent),
            }
        }
    }

    #[derive(Debug)]
    struct FakeBus {
        inner: IrqSafeSpinLock<FakeInner>,
    }

    impl FakeBus {
        fn new(
            batteries: Vec<Option<FakeBattery>>,
            selector: Option<FakeSelector>,
            manager_state: Option<u16>,
            charger_spec_info: Option<u16>,
        ) -> Self {
            Self {
                inner: IrqSafeSpinLock::new(FakeInner {
                    batteries,
                    selector,
                    manager_state,
                    charger_spec_info,
                    battery_pec: false,
                    log: Vec::new(),
                }),
            }
        }

        fn log(&self) -> Vec<LogEntry> {
            self.inner.lock().log.clone()
        }

        fn set_word(&self, slot: usize, cmd: u8, value: u16) {
            let mut inner = self.inner.lock();
            if let Some(Some(bat)) = inner.batteries.get_mut(slot) {
                bat.set_word(cmd, value);
            }
        }
    }

    impl SbsTransport for FakeBus {
        fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError> {
            let mut inner = self.inner.lock();
            let result = inner.read_word(addr, cmd);
            let value = result.as_ref().map(|v| *v as u32).unwrap_or(0);
            let pec = inner.pec(addr);
            inner.log.push(LogEntry {
                op: Op::ReadWord,
                addr,
                cmd,
                value,
                ok: result.is_ok(),
                pec,
            });
            result
        }

        fn write_word(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError> {
            let mut inner = self.inner.lock();
            let result = inner.write_word(addr, cmd, value);
            let pec = inner.pec(addr);
            inner.log.push(LogEntry {
                op: Op::WriteWord,
                addr,
                cmd,
                value: value as u32,
                ok: result.is_ok(),
                pec,
            });
            result
        }

        fn read_block(&self, addr: u8, cmd: u8) -> Result<Vec<u8>, SbsError> {
            let mut inner = self.inner.lock();
            let result = inner.read_block(addr, cmd);
            let value = result.as_ref().map(|p| p.len() as u32).unwrap_or(0);
            let pec = inner.pec(addr);
            inner.log.push(LogEntry {
                op: Op::ReadBlock,
                addr,
                cmd,
                value,
                ok: result.is_ok(),
                pec,
            });
            result
        }

        fn set_battery_pec(&self, enabled: bool) {
            self.inner.lock().battery_pec = enabled;
        }
    }

    fn block_string(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    /// Battery A: discharging at 1500 mA, 63 % of a 4870 mAh
    /// full charge (3068 mAh left), 25.05 °C, made 2024-06-15.
    fn battery_a() -> FakeBattery {
        FakeBattery {
            words: vec![
                (CMD_BATTERY_MODE, 0x0001),
                (CMD_REMAINING_CAPACITY_ALARM, 487),
                (CMD_TEMPERATURE, 2982),
                (CMD_VOLTAGE, 12345),
                (CMD_CURRENT, (-1500i16) as u16),
                (CMD_RELATIVE_STATE_OF_CHARGE, 63),
                (CMD_REMAINING_CAPACITY, 3068),
                (CMD_FULL_CHARGE_CAPACITY, 4870),
                (CMD_RUN_TIME_TO_EMPTY, 122),
                (CMD_BATTERY_STATUS, 0x00C0),
                (CMD_CYCLE_COUNT, 132),
                (CMD_DESIGN_CAPACITY, 5200),
                (CMD_DESIGN_VOLTAGE, 11100),
                (CMD_SPECIFICATION_INFO, 0x0011),
                (CMD_MANUFACTURE_DATE, 22735),
                (CMD_SERIAL_NUMBER, 0x1234),
            ],
            watt_words: Vec::new(),
            blocks: vec![
                (CMD_MANUFACTURER_NAME, block_string("SBS-IF")),
                (CMD_DEVICE_NAME, block_string("NARFBOOK-1")),
                (CMD_DEVICE_CHEMISTRY, block_string("LION")),
            ],
        }
    }

    /// Battery B: charging at 2000 mA, 80 % of 5000 mAh. Every
    /// value differs from battery A, so a driver that reads the
    /// wrong battery behind the selector cannot pass.
    fn battery_b() -> FakeBattery {
        FakeBattery {
            words: vec![
                (CMD_BATTERY_MODE, 0x0001),
                (CMD_REMAINING_CAPACITY_ALARM, 500),
                (CMD_TEMPERATURE, 3000),
                (CMD_VOLTAGE, 11800),
                (CMD_CURRENT, 2000),
                (CMD_RELATIVE_STATE_OF_CHARGE, 80),
                (CMD_REMAINING_CAPACITY, 4000),
                (CMD_FULL_CHARGE_CAPACITY, 5000),
                (CMD_RUN_TIME_TO_EMPTY, RUN_TIME_UNAVAILABLE),
                (CMD_BATTERY_STATUS, 0x0080),
                (CMD_CYCLE_COUNT, 45),
                (CMD_DESIGN_CAPACITY, 5500),
                (CMD_DESIGN_VOLTAGE, 10800),
                (CMD_SPECIFICATION_INFO, 0x0011),
                (CMD_MANUFACTURE_DATE, 22735),
                (CMD_SERIAL_NUMBER, 0x2345),
            ],
            watt_words: Vec::new(),
            blocks: vec![
                (CMD_MANUFACTURER_NAME, block_string("SBS-IF")),
                (CMD_DEVICE_NAME, block_string("NARFBOOK-2")),
                (CMD_DEVICE_CHEMISTRY, block_string("LION")),
            ],
        }
    }

    fn smoke_sbs_single_battery_end_to_end() -> TestResult {
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a())],
            None,
            None,
            Some(0x0000),
        ));
        let sub = discover(bus.clone(), 0);
        check!(
            sub.manager() == ManagerKind::None,
            "no manager for _SBS = 0"
        );
        check!(sub.charger_present(), "charger answered ChargerSpecInfo");
        check!(sub.batteries().len() == 1, "one battery published");
        let bat = &sub.batteries()[0];
        let info = bat.info();
        check!(info.design_capacity == 5200, "design capacity");
        check!(info.full_charge_capacity == 4870, "full charge capacity");
        check!(info.design_voltage_mv == 11100, "design voltage");
        check!(info.cycle_count == 132, "cycle count");
        check!(info.serial_number == 0x1234, "serial number");
        check!(
            info.manufacture_date
                == ManufactureDate {
                    year: 2024,
                    month: 6,
                    day: 15
                },
            "manufacture date decode"
        );
        check!(
            info.specification_info
                == SpecificationInfo {
                    revision: 1,
                    version: 1,
                    v_scale: 0,
                    ip_scale: 0
                },
            "specification info decode"
        );
        check!(info.capacity_alarm == 487, "capacity alarm");
        check!(!info.capacity_in_10mw_units, "capacity mode is mA");
        check!(info.manufacturer_name == "SBS-IF", "manufacturer name");
        check!(info.device_name == "NARFBOOK-1", "device name");
        check!(info.device_chemistry == "LION", "chemistry");

        let st = match bat.read_status() {
            Ok(st) => st,
            Err(_) => return TestResult::Fail("status read must succeed"),
        };
        check!(st.voltage_mv == 12345, "voltage");
        check!(
            st.current == -1500,
            "signed current, negative = discharging"
        );
        check!(
            st.relative_state_of_charge == 63,
            "relative state of charge"
        );
        check!(st.remaining_capacity == 3068, "remaining capacity");
        check!(st.run_time_to_empty_min == Some(122), "run time to empty");
        check!(st.temperature_mc() == 25050, "temperature in milli-C");
        check!(st.is_discharging(), "discharging bit decoded");

        let (binfo, bstate) = match bat.snapshot() {
            Some(p) => p,
            None => return TestResult::Fail("snapshot must succeed"),
        };
        check!(binfo.power_unit == PowerUnit::MilliAmp, "mapped power unit");
        check!(
            binfo.design_capacity == 5200 && binfo.last_full_capacity == 4870,
            "mapped capacities"
        );
        check!(binfo.model_number == "NARFBOOK-1", "mapped model");
        check!(binfo.serial_number == "1234", "mapped hexadecimal serial");
        check!(binfo.battery_type == "Li-ion", "mapped chemistry");
        check!(binfo.oem_info == "SBS-IF", "mapped oem");
        check!(
            bstate.status.contains(BatteryStatus::DISCHARGING),
            "mapped discharging"
        );
        check!(bstate.present_rate == 1500, "mapped rate is the magnitude");
        check!(bstate.remaining_capacity == 3068, "mapped remaining");
        check!(bstate.present_voltage_mv == 12345, "mapped voltage");

        // Conversation shape: the PEC negotiation's
        // SpecificationInfo read comes first (Linux
        // `sbs_update_presence`), then units (BatteryMode before
        // any capacity is interpreted), and the Current read is
        // pinned to the exact on-wire word for −1500 mA.
        let log = bus.log();
        let mut batt = log.iter().filter(|e| e.addr == ADDR_BATTERY);
        check!(
            matches!(batt.next(), Some(e) if e.op == Op::ReadWord && e.cmd == CMD_SPECIFICATION_INFO && !e.pec),
            "first battery transaction must be the PEC-less SpecificationInfo read"
        );
        check!(
            matches!(batt.next(), Some(e) if e.op == Op::ReadWord && e.cmd == CMD_BATTERY_MODE),
            "second battery transaction must be the BatteryMode read"
        );
        check!(
            !bat.pec() && !log.iter().any(|e| e.pec),
            "a version 1 (1.1 without PEC) battery must never get PEC"
        );
        let cur = log
            .iter()
            .find(|e| e.op == Op::ReadWord && e.addr == ADDR_BATTERY && e.cmd == CMD_CURRENT);
        check!(
            matches!(cur, Some(e) if e.ok && e.value == 0xFA24),
            "current word pinned byte-for-byte"
        );
        check!(
            log.iter()
                .any(|e| e.op == Op::ReadBlock && e.cmd == CMD_DEVICE_CHEMISTRY),
            "chemistry block read happened"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_single_battery_end_to_end);

    fn smoke_sbs_capacity_mode_scaling() -> TestResult {
        let mut a = battery_a();
        a.set_word(CMD_BATTERY_MODE, 0x8001); // CAPACITY_MODE set
        a.set_word(CMD_DESIGN_CAPACITY, 440); // 440 × 10 mWh
        a.set_word(CMD_FULL_CHARGE_CAPACITY, 400);
        a.set_word(CMD_REMAINING_CAPACITY, 200);
        // Current() is mA even in watts mode (Data Specification
        // §5.1.11); the mW rate comes from current × voltage.
        a.set_word(CMD_VOLTAGE, 12000);
        a.set_word(CMD_CURRENT, (-1500i16) as u16); // −1500 mA
        a.set_word(CMD_REMAINING_CAPACITY_ALARM, 40);
        a.set_word(CMD_RELATIVE_STATE_OF_CHARGE, 50);
        let bus = Arc::new(FakeBus::new(vec![Some(a)], None, None, None));
        let sub = discover(bus, 0);
        check!(sub.batteries().len() == 1, "battery published");
        let bat = &sub.batteries()[0];
        check!(bat.info().capacity_in_10mw_units, "capacity mode flag set");
        check!(
            bat.info().design_capacity == 4400,
            "design capacity scaled to mWh"
        );
        check!(
            bat.info().full_charge_capacity == 4000,
            "full charge scaled"
        );
        check!(bat.info().capacity_alarm == 400, "alarm scaled");
        check!(
            bat.info().power_unit() == PowerUnit::MilliWatt,
            "power unit mW"
        );
        let st = match bat.read_status() {
            Ok(st) => st,
            Err(_) => return TestResult::Fail("status read must succeed"),
        };
        let mapped = st.to_battery_state(bat.info());
        check!(mapped.remaining_capacity == 2000, "remaining scaled to mWh");
        // 1500 mA × 12000 mV / 1000 = 18000 mW, not 1500 × 10.
        check!(
            mapped.present_rate == 18000,
            "watts-mode rate is current × voltage in mW"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_capacity_mode_scaling);

    /// Linux sbs_get_battery_capacity forces CAPACITY_MODE per read and
    /// restores it (#2749): a firmware flip after enumeration must not
    /// change the units of a live read, and both families stay readable.
    fn smoke_sbs_capacity_mode_forced_per_read() -> TestResult {
        let mut a = battery_a(); // mA mode at enumeration
        a.watt_words = vec![
            (CMD_REMAINING_CAPACITY, 3700),
            (CMD_FULL_CHARGE_CAPACITY, 5900),
            (CMD_DESIGN_CAPACITY, 6300),
        ];
        let bus = Arc::new(FakeBus::new(vec![Some(a)], None, None, None));
        let sub = discover(bus.clone(), 0);
        let t: &FakeBus = &bus;
        let Some(bat) = sub.batteries().first() else {
            return TestResult::Fail("battery must be discovered");
        };
        check!(!bat.info().capacity_in_10mw_units, "enumerated in mA mode");
        let mode = |bus: &FakeBus| bus.read_word(ADDR_BATTERY, CMD_BATTERY_MODE);
        let mode_writes = |bus: &FakeBus| {
            bus.log()
                .into_iter()
                .filter(|e| {
                    e.op == Op::WriteWord && e.addr == ADDR_BATTERY && e.cmd == CMD_BATTERY_MODE
                })
                .map(|e| e.value)
                .collect::<Vec<_>>()
        };

        // A steady pack is not written to.
        check!(
            matches!(bat.read_status(), Ok(st) if st.remaining_capacity == 3068),
            "remaining capacity read in mAh"
        );
        check!(
            mode_writes(t).is_empty(),
            "matching mode must not be rewritten"
        );

        // Firmware flips to 10 mWh units after enumeration.
        bus.set_word(0, CMD_BATTERY_MODE, 0x8001);
        let Ok(st) = bat.read_status() else {
            return TestResult::Fail("status read after a mode flip failed");
        };
        check!(
            st.remaining_capacity == 3068
                && st.to_battery_state(bat.info()).remaining_capacity == 3068,
            "a flipped mode must not leak 10 mWh units into the mAh snapshot"
        );
        check!(
            mode(t) == Ok(0x8001) && mode_writes(t) == [0x0001, 0x8001],
            "force mA for the read, then restore the firmware's mode"
        );

        // Both unit families come from the same registers.
        for (cmd, mah, cwh) in [
            (CMD_REMAINING_CAPACITY, 3068, 3700),
            (CMD_FULL_CHARGE_CAPACITY, 4870, 5900),
            (CMD_DESIGN_CAPACITY, 5200, 6300),
        ] {
            check!(
                read_capacity_word(t, cmd, false) == Ok(mah)
                    && read_capacity_word(t, cmd, true) == Ok(cwh),
                "capacity register read in the wrong unit family"
            );
        }
        check!(
            mode(t) == Ok(0x8001),
            "family reads leave the mode as found"
        );

        // A failed read still hands the pack back in its own mode.
        check!(
            read_capacity_word(t, CMD_AT_RATE, false).is_err() && mode(t) == Ok(0x8001),
            "mode must be restored after a failed capacity read"
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_capacity_mode_forced_per_read
    );

    fn smoke_sbs_absent_battery_not_published() -> TestResult {
        let bus = Arc::new(FakeBus::new(vec![None], None, None, None));
        let sub = discover(bus, 0);
        check!(
            sub.batteries().is_empty(),
            "NAKing battery must not be published"
        );
        check!(!sub.charger_present(), "no charger answered");
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_absent_battery_not_published
    );

    fn smoke_sbs_zero_values_published() -> TestResult {
        // Linux publishes whatever the pack reports; zeros do not
        // hide it (#2736).
        let mut a = battery_a();
        for cmd in [
            CMD_DESIGN_CAPACITY,
            CMD_FULL_CHARGE_CAPACITY,
            CMD_DESIGN_VOLTAGE,
            CMD_TEMPERATURE,
            CMD_VOLTAGE,
        ] {
            a.set_word(cmd, 0);
        }
        let bus = Arc::new(FakeBus::new(vec![Some(a)], None, None, None));
        let sub = discover(bus, 0);
        check!(
            sub.batteries().len() == 1,
            "zero capacities and design voltage must not hide the pack"
        );
        let bat = &sub.batteries()[0];
        let info = bat.info();
        check!(
            info.design_capacity == 0
                && info.full_charge_capacity == 0
                && info.design_voltage_mv == 0,
            "zero info values must be reported as read"
        );
        check!(
            matches!(
                bat.read_status(),
                Ok(st) if st.temperature_01k == 0 && st.voltage_mv == 0
            ),
            "zero temperature and voltage must be reported as read"
        );
        check!(
            bat.snapshot().is_some(),
            "a pack reporting zeros still publishes a snapshot"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_zero_values_published);

    fn smoke_sbs_rsoc_above_100_clamped() -> TestResult {
        // Linux: `min(ret, 100)` — some batteries report >100.
        let mut a = battery_a();
        a.set_word(CMD_RELATIVE_STATE_OF_CHARGE, 140);
        let bus = Arc::new(FakeBus::new(vec![Some(a)], None, None, None));
        let sub = discover(bus, 0);
        check!(sub.batteries().len() == 1, "info alone is publishable");
        check!(
            matches!(
                sub.batteries()[0].read_status(),
                Ok(st) if st.relative_state_of_charge == 100
            ),
            "state of charge above 100 percent must clamp to 100"
        );
        check!(
            sub.batteries()[0].snapshot().is_some(),
            "a clamped battery still publishes a snapshot"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_rsoc_above_100_clamped);

    fn smoke_sbs_current_corrects_charge_state() -> TestResult {
        let bus = Arc::new(FakeBus::new(vec![Some(battery_a())], None, None, None));
        let mut sub = discover(bus.clone(), 0);
        let Some(bat) = sub.batteries_mut().first_mut() else {
            return TestResult::Fail("battery must be discovered");
        };
        let f = battery_status::FULLY_CHARGED;
        let d = battery_status::DISCHARGING;
        let charging = BatteryStatus::CHARGING;
        let discharging = BatteryStatus::DISCHARGING;
        // Raw flags, signed current, expected direction, remaining, poll edge.
        bus.set_word(0, CMD_REMAINING_CAPACITY, 4800);
        for (flags, current, direction, remaining, changed) in [
            (f | d, 0i16, 0, 4870, true),
            (f | d, -12, discharging, 4800, true),
            (f | d, -13, discharging, 4800, false),
            (f | d, 12, charging, 4800, true),
            (f, 0, 0, 4870, true),
            (d, 0, 0, 4800, true),
            (d, 12, discharging, 4800, true),
            (0, -12, charging, 4800, true),
            (0, 0, 0, 4800, true),
        ] {
            bus.set_word(0, CMD_BATTERY_STATUS, flags | battery_status::INITIALIZED);
            bus.set_word(0, CMD_CURRENT, current as u16);
            let Ok(out) = bat.poll() else {
                return TestResult::Fail("status poll failed");
            };
            let state = out.status.to_battery_state(bat.info());
            check!(state.status.0 == direction, "incorrect direction bits");
            check!(
                state.remaining_capacity == remaining,
                "incorrect remaining capacity"
            );
            check!(
                out.status_changed == changed && !out.capacity_low,
                "incorrect notification edge"
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_current_corrects_charge_state
    );

    fn smoke_sbs_status_error_code_reported() -> TestResult {
        // The error code describes the last SMBus command; Linux
        // ignores it, so it must not refuse the status (#2736).
        let mut a = battery_a();
        a.set_word(CMD_BATTERY_STATUS, 0x00C7); // error code 7 = UnknownError
        let bus = Arc::new(FakeBus::new(vec![Some(a)], None, None, None));
        let sub = discover(bus, 0);
        check!(sub.batteries().len() == 1, "info alone is publishable");
        check!(
            matches!(
                sub.batteries()[0].read_status(),
                Ok(st) if st.error_code == 7 && st.relative_state_of_charge == 63
            ),
            "nonzero status error code must be reported, not refused"
        );
        check!(
            sub.batteries()[0].snapshot().is_some(),
            "a nonzero error code still publishes a snapshot"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_status_error_code_reported);

    fn smoke_sbs_counted_block_strings() -> TestResult {
        check!(
            decode_block_string(b"SBS-IF").as_deref() == Ok("SBS-IF"),
            "lost first character of counted text"
        );
        check!(
            decode_block_string(b"A\0padding").as_deref() == Ok("A"),
            "NUL padding leaked into label"
        );
        check!(
            decode_block_string(b"X\xff\x1b").as_deref() == Ok("X��"),
            "unusable label bytes should not reject a pack"
        );
        check!(
            decode_block_string(&[b'x'; 32]).is_ok(),
            "32-byte payload rejected"
        );
        check!(
            decode_block_string(&[]).is_err() && decode_block_string(&[b'x'; 33]).is_err(),
            "invalid SMBus length accepted"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_counted_block_strings);

    fn smoke_sbs_alarm_poll_notifies() -> TestResult {
        let bus = Arc::new(FakeBus::new(vec![Some(battery_a())], None, None, None));
        let mut sub = discover(bus.clone(), 0);
        check!(sub.batteries().len() == 1, "battery published");
        let bat = &mut sub.batteries_mut()[0];
        let o1 = match bat.poll() {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("first poll must succeed"),
        };
        check!(
            o1.status_changed && !o1.capacity_low,
            "first poll reports a change, no alarm"
        );
        bus.set_word(0, CMD_BATTERY_STATUS, 0x02C0); // + REMAINING_CAPACITY_ALARM
        let o2 = match bat.poll() {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("second poll must succeed"),
        };
        check!(
            o2.status_changed && o2.capacity_low,
            "alarm rising edge must report capacity_low"
        );
        check!(o2.status.capacity_alarm(), "alarm bit decoded in outcome");
        let o3 = match bat.poll() {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("third poll must succeed"),
        };
        check!(
            !o3.status_changed && !o3.capacity_low,
            "steady state must be quiet (edge, not level)"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_alarm_poll_notifies);

    fn smoke_sbs_host_notify_alert() -> TestResult {
        // Address classification: charger / manager / battery
        // are subsystem alerts; the host address itself and
        // unrelated devices are not.
        for (addr, want) in [
            (ADDR_HOST, false),
            (ADDR_CHARGER, true),
            (ADDR_MANAGER_OR_SELECTOR, true),
            (ADDR_BATTERY, true),
            (0x50, false),
        ] {
            check!(
                is_sbs_alert_addr(addr) == want,
                "alert address classification drifted"
            );
        }
        let bus = Arc::new(FakeBus::new(vec![Some(battery_a())], None, None, None));
        let mut sub = discover(bus.clone(), 0);
        check!(sub.batteries().len() == 1, "battery published");
        // A foreign notify is dropped without touching the pack.
        let foreign = crate::smbus::HostNotify {
            addr: 0x50,
            data: 0,
        };
        check!(
            sub.handle_host_notify(foreign).is_none(),
            "foreign host notify must be dropped"
        );
        check!(
            sub.batteries()[0].last_status.is_none(),
            "foreign notify must not refresh packs"
        );
        // A battery alert refreshes the pack (last_status
        // latched) even though nothing was polled before.
        let alert = crate::smbus::HostNotify {
            addr: ADDR_BATTERY,
            data: 0,
        };
        match sub.handle_host_notify(alert) {
            Some(1) => {}
            _ => return TestResult::Fail("battery alert must refresh one pack"),
        }
        check!(
            sub.batteries()[0].last_status.is_some(),
            "alert refresh must latch pack status"
        );
        // A manager alert forwards to the packs the same way
        // (Linux sbsm_alert), after a status change.
        bus.set_word(0, CMD_BATTERY_STATUS, 0x02C0);
        let mgr = crate::smbus::HostNotify {
            addr: ADDR_MANAGER_OR_SELECTOR,
            data: 0xFFFF,
        };
        match sub.handle_host_notify(mgr) {
            Some(1) => {}
            _ => return TestResult::Fail("manager alert must refresh packs"),
        }
        match sub.batteries()[0].last_status {
            Some((0x02C0, _)) => {}
            _ => return TestResult::Fail("manager alert refresh missed new status"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_host_notify_alert);

    fn smoke_sbs_capacity_level() -> TestResult {
        use battery_status::{
            FULLY_CHARGED as F, FULLY_DISCHARGED as D, INITIALIZED as I,
            REMAINING_CAPACITY_ALARM as A,
        };
        use BatteryCapacityLevel::{Critical, Full, Normal, Unknown};
        let bus = Arc::new(FakeBus::new(vec![Some(battery_a())], None, None, None));
        let sub = discover(bus.clone(), 0);
        let Some(bat) = sub.batteries().first() else {
            return TestResult::Fail("battery must be discovered");
        };
        for (flags, expected) in [
            (0, Unknown),
            (F | A, Unknown),
            (I, Normal),
            (I | D, Critical),
            (I | A, Critical),
            (I | F | D | A, Full),
        ] {
            bus.set_word(0, CMD_BATTERY_STATUS, flags);
            check!(
                bat.read_status().map(|s| s.capacity_level(bat.info())) == Ok(expected),
                "wrong capacity level"
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_capacity_level);

    fn smoke_sbs_low_threshold_is_not_critical() -> TestResult {
        use battery_status::{
            FULLY_DISCHARGED as D, INITIALIZED as I, REMAINING_CAPACITY_ALARM as A,
        };
        use BatteryCapacityLevel::{Critical, Low, Normal};
        for mode in [0, battery_mode::CAPACITY_MODE] {
            let mut pack = battery_a();
            pack.set_word(CMD_BATTERY_MODE, mode);
            pack.set_word(CMD_REMAINING_CAPACITY_ALARM, 100);
            let bus = Arc::new(FakeBus::new(vec![Some(pack)], None, None, None));
            let sub = discover(bus.clone(), 0);
            let Some(bat) = sub.batteries().first() else {
                return TestResult::Fail("pack not discovered");
            };
            for (remaining, flags, level, critical) in [
                (101, I, Normal, false),
                (100, I, Low, false),
                (99, I, Low, false),
                (99, I | A, Critical, false),
                (101, I | D, Critical, true),
            ] {
                bus.set_word(0, CMD_REMAINING_CAPACITY, remaining);
                bus.set_word(0, CMD_BATTERY_STATUS, flags);
                let Ok(st) = bat.read_status() else {
                    return TestResult::Fail("status read failed");
                };
                check!(
                    st.capacity_level(bat.info()) == level
                        && st.to_battery_state(bat.info()).is_critical() == critical,
                    "threshold, hardware alarm, and fully discharged must remain distinct"
                );
            }
            let mut info = bat.info().clone();
            info.capacity_alarm = 0;
            bus.set_word(0, CMD_REMAINING_CAPACITY, 0);
            bus.set_word(0, CMD_BATTERY_STATUS, I);
            check!(
                bat.read_status()
                    .is_ok_and(|st| st.capacity_level(&info) == Normal
                        && !st.to_battery_state(&info).is_critical()),
                "zero alarm is disabled"
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_low_threshold_is_not_critical
    );

    fn smoke_sbs_selector_two_batteries() -> TestResult {
        let selector = FakeSelector {
            info: 0x0023, // supports A+B, selector spec rev 1.1
            use_next: 0x1000,
            routed: 0,
            embedded: false,
        };
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a()), Some(battery_b())],
            Some(selector),
            None,
            Some(0x0000),
        ));
        let sub = discover(bus.clone(), 2);
        check!(
            sub.manager() == ManagerKind::Selector(SelectorKind::Standalone),
            "standalone selector detected"
        );
        check!(sub.batteries().len() == 2, "both batteries published");
        check!(sub.batteries()[0].slot() == 0, "slot 0 first");
        check!(sub.batteries()[1].slot() == 1, "slot 1 second");
        check!(
            sub.batteries()[1].info().serial_number == 0x2345,
            "slot 1 enumerated battery B, not A twice"
        );
        let st_b = match sub.batteries()[1].read_status() {
            Ok(st) => st,
            Err(_) => return TestResult::Fail("slot 1 status must succeed"),
        };
        check!(
            st_b.remaining_capacity == 4000,
            "slot 1 reads battery B's capacity (masking check)"
        );
        check!(
            st_b.run_time_to_empty_min.is_none(),
            "0xFFFF run time is unavailable"
        );
        let st_a = match sub.batteries()[0].read_status() {
            Ok(st) => st,
            Err(_) => return TestResult::Fail("slot 0 status must succeed"),
        };
        check!(
            st_a.remaining_capacity == 3068,
            "slot 0 still reads battery A"
        );

        // The selection write for B must precede the first read
        // that returned B's data.
        let log = bus.log();
        let write_idx = log.iter().position(|e| {
            e.op == Op::WriteWord
                && e.addr == ADDR_MANAGER_OR_SELECTOR
                && e.cmd == CMD_SELECTOR_STATE
                && (e.value & 0xF000) == 0x2000
        });
        check!(
            write_idx.is_some(),
            "driver must select battery B via USE_NEXT"
        );
        let design_b_idx = log.iter().position(|e| {
            e.op == Op::ReadWord
                && e.addr == ADDR_BATTERY
                && e.cmd == CMD_DESIGN_CAPACITY
                && e.value == 5500
        });
        check!(design_b_idx.is_some(), "battery B design capacity was read");
        check!(
            write_idx.unwrap() < design_b_idx.unwrap(),
            "selection write must precede battery B reads"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_selector_two_batteries);

    fn smoke_sbs_charger_broadcast_policy() -> TestResult {
        let opt = disable_charger_broadcasts_requested;
        check!(
            !opt("")
                && !opt("sbs.disable_charger_broadcasts=0")
                && !opt("-- sbs.disable_charger_broadcasts=1")
                && !opt("sbs.disable_charger_broadcasts=yes")
                && opt("quiet sbs.disable_charger_broadcasts=1"),
            "opt-in boot option"
        );
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a()), Some(battery_b())],
            Some(FakeSelector {
                info: 0x0023,
                use_next: 0x1000,
                routed: 0,
                embedded: false,
            }),
            None,
            None,
        ));
        let sub = discover(bus.clone(), 2);
        let [a, b] = sub.batteries() else {
            return TestResult::Fail("two batteries required");
        };
        bus.set_word(0, CMD_BATTERY_MODE, 0x8201);
        bus.set_word(1, CMD_BATTERY_MODE, 0x0101);
        let before = bus.log().len();
        check!(
            a.configure_charger_broadcasts(false).is_ok() && bus.log().len() == before,
            "default must not touch the bus"
        );
        check!(
            a.configure_charger_broadcasts(true).is_ok()
                && a.configure_charger_broadcasts(true).is_ok()
                && b.configure_charger_broadcasts(true).is_ok(),
            "opt-in must succeed for both slots"
        );
        // A replaced/misrouted pack must not receive the old slot's policy write.
        bus.set_word(0, CMD_SERIAL_NUMBER, 0xbeef);
        bus.set_word(0, CMD_BATTERY_MODE, 0x8201);
        check!(
            a.configure_charger_broadcasts(true).is_err(),
            "identity mismatch must fail"
        );
        let writes: Vec<_> = bus
            .log()
            .into_iter()
            .filter(|e| {
                e.op == Op::WriteWord && e.addr == ADDR_BATTERY && e.cmd == CMD_BATTERY_MODE
            })
            .map(|e| e.value)
            .collect();
        check!(
            writes == [0xc201, 0x4101],
            "set only bit 14 on each routed battery, once"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_charger_broadcast_policy);

    fn smoke_sbs_selector_absent_slot_skipped() -> TestResult {
        let selector = FakeSelector {
            info: 0x0023,
            use_next: 0x1000,
            routed: 0,
            embedded: false,
        };
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a()), None],
            Some(selector),
            None,
            Some(0x0000),
        ));
        let sub = discover(bus.clone(), 2);
        check!(
            sub.batteries().len() == 1,
            "only the present battery published"
        );
        check!(
            sub.batteries()[0].slot() == 0,
            "published battery is slot 0"
        );
        check!(
            !bus.log().iter().any(|e| e.op == Op::WriteWord),
            "an absent slot (OK_TO_USE clear) must never be selected"
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_selector_absent_slot_skipped
    );

    fn smoke_sbs_charger_embedded_selector() -> TestResult {
        let selector = FakeSelector {
            info: 0x0023,
            use_next: 0x1000,
            routed: 0,
            embedded: true,
        };
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a()), Some(battery_b())],
            Some(selector),
            None,
            Some(0x0010), // ChargerSpecInfo bit 4: selector embedded in charger
        ));
        let sub = discover(bus.clone(), 2);
        check!(
            sub.manager() == ManagerKind::Selector(SelectorKind::ChargerEmbedded),
            "charger-embedded selector detected"
        );
        check!(sub.batteries().len() == 2, "both batteries published");
        let st_b = match sub.batteries()[1].read_status() {
            Ok(st) => st,
            Err(_) => return TestResult::Fail("slot 1 status must succeed"),
        };
        check!(st_b.remaining_capacity == 4000, "slot 1 reads battery B");
        check!(
            bus.log()
                .iter()
                .any(|e| e.op == Op::ReadWord && e.addr == ADDR_CHARGER && e.cmd == 0x24),
            "SelectorInfo must be read at charger command 0x24"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_charger_embedded_selector);

    fn smoke_sbs_charger_without_battery() -> TestResult {
        let empty = |spec| Arc::new(FakeBus::new(vec![None], None, None, spec));
        let sub = discover(empty(Some(0x0013)), 0);
        check!(
            sub.batteries().is_empty(),
            "charger must not imply a battery"
        );
        check!(
            sub.charger_info.is_some_and(|info| info.0 == 0x0013),
            "preserve the charger's capabilities without a pack"
        );
        check!(
            !discover(empty(None), 0).charger_present(),
            "absent charger must not be published"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_charger_without_battery);

    fn smoke_sbs_system_manager_presented_battery() -> TestResult {
        // A System Manager answers BatterySystemState (0x01) but
        // has no SelectorInfo; _SBS says two batteries fit, but
        // the manager multiplexes autonomously — only the
        // presented battery is published.
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a())],
            None,
            Some(0x0003),
            Some(0x0000),
        ));
        let sub = discover(bus, 2);
        check!(
            sub.manager() == ManagerKind::SystemManager,
            "system manager detected"
        );
        check!(
            sub.batteries().len() == 1,
            "only the presented battery published"
        );
        check!(
            sub.batteries()[0].info().serial_number == 0x1234,
            "presented battery is battery A"
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform-sbs",
        smoke_sbs_system_manager_presented_battery
    );

    /// Battery A as a "1.1 with PEC" part (SpecificationInfo
    /// version 3, revision 1).
    fn battery_a_pec() -> FakeBattery {
        let mut a = battery_a();
        a.set_word(CMD_SPECIFICATION_INFO, 0x0031);
        a
    }

    fn smoke_sbs_pec_negotiated_per_battery() -> TestResult {
        // Linux `sbs_update_presence` (#2752): SpecificationInfo is
        // read without PEC, and only version 3 turns PEC on for the
        // battery. The fake fails a PEC transaction with a pack
        // that does not implement PEC, as a real host's check would.
        check!(
            SpecificationInfo::decode(0x0031).supports_pec()
                && !SpecificationInfo::decode(0x0011).supports_pec()
                && !SpecificationInfo::decode(0x0021).supports_pec(),
            "only version 3 is 1.1 with PEC"
        );

        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a_pec())],
            None,
            None,
            Some(0x0000),
        ));
        let sub = discover(bus.clone(), 0);
        check!(sub.batteries().len() == 1, "PEC battery published");
        let bat = &sub.batteries()[0];
        check!(bat.pec(), "a version 3 battery must use PEC");
        check!(
            bat.info().device_chemistry == "LION",
            "identity strings read under PEC"
        );
        check!(
            matches!(bat.read_status(), Ok(st) if st.remaining_capacity == 3068),
            "status read under PEC"
        );
        let log = bus.log();
        let mut batt = log.iter().filter(|e| e.addr == ADDR_BATTERY);
        check!(
            matches!(batt.next(), Some(e) if e.cmd == CMD_SPECIFICATION_INFO && !e.pec),
            "the negotiation read goes without PEC"
        );
        check!(
            batt.all(|e| e.pec && e.ok),
            "every later battery transaction carries PEC"
        );
        check!(
            !log.iter().any(|e| e.addr != ADDR_BATTERY && e.pec),
            "charger traffic never carries PEC"
        );

        // Behind a selector the flag follows the addressed pack.
        let bus = Arc::new(FakeBus::new(
            vec![Some(battery_a_pec()), Some(battery_b())],
            Some(FakeSelector {
                info: 0x0023,
                use_next: 0x1000,
                routed: 0,
                embedded: false,
            }),
            None,
            None,
        ));
        let sub = discover(bus.clone(), 2);
        let [a, b] = sub.batteries() else {
            return TestResult::Fail("two batteries required");
        };
        check!(a.pec() && !b.pec(), "PEC follows each pack's version");
        check!(
            b.read_status().is_ok() && a.read_status().is_ok() && b.read_status().is_ok(),
            "alternating status reads succeed"
        );
        let log = bus.log();
        check!(
            log.iter().filter(|e| e.addr == ADDR_BATTERY).all(|e| e.ok),
            "no battery transaction went out with the other pack's flag"
        );
        check!(
            !log.iter().any(|e| e.addr != ADDR_BATTERY && e.pec),
            "selector traffic never carries PEC"
        );
        let remaining = |value: u32| {
            log.iter()
                .filter(|e| e.cmd == CMD_REMAINING_CAPACITY && e.value == value)
                .map(|e| e.pec)
                .collect::<Vec<_>>()
        };
        check!(remaining(3068) == [true], "pack A status read with PEC");
        check!(
            remaining(4000) == [false, false],
            "pack B status reads without PEC"
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_pec_negotiated_per_battery);
}
