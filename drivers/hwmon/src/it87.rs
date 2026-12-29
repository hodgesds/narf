// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ITE IT87xx Super-I/O Hardware Monitor driver.
//!
//! Ref: Linux `drivers/hwmon/it87.c`.

extern crate alloc;

use alloc::vec::Vec;

use crate::isa::{IndexData, SuperIo};
#[cfg(target_arch = "x86_64")]
use crate::registry;

pub const IT8705F_ID: u16 = 0x8705;
pub const IT8712F_ID: u16 = 0x8712;
pub const IT8716F_ID: u16 = 0x8716;
pub const IT8718F_ID: u16 = 0x8718;
pub const IT8720F_ID: u16 = 0x8720;
pub const IT8721F_ID: u16 = 0x8721;
pub const IT8726F_ID: u16 = 0x8726;
pub const IT8728F_ID: u16 = 0x8728;
pub const IT8732F_ID: u16 = 0x8732;
pub const IT8792E_ID: u16 = 0x8733;
pub const IT8603E_ID: u16 = 0x8603;
pub const IT8620E_ID: u16 = 0x8620;
pub const IT8622E_ID: u16 = 0x8622;
pub const IT8628E_ID: u16 = 0x8628;

pub const SIO_INDEX_STD: u16 = 0x2E;
pub const SIO_INDEX_ALT: u16 = 0x4E;

/// `DEVID`, high byte; the low byte is at 0x21.
pub const SIO_CHIP_ID: u8 = 0x20;

// Super-I/O logical-device / config registers (it87.c:73-80,168-169,200,206).
/// Logical device select register (`DEV`, it87.c:73).
pub const SIO_LDN_SELECT: u8 = 0x07;
/// LDN of the Environment Controller / PME device holding the fan/temp regs
/// (`PME`, it87.c:75).
pub const SIO_LDN_EC: u8 = 0x04;
/// Activation register for the EC logical device (`IT87_ACT_REG`, it87.c:168).
pub const SIO_ACT_REG: u8 = 0x30;
/// Base-address register (high byte); low byte is 0x61 (`IT87_BASE_REG`, it87.c:169).
pub const SIO_BASE_REG: u8 = 0x60;
/// I/O window size reserved by the EC; the base is aligned to this
/// (`IT87_EXTENT`, it87.c:200).
pub const IT87_EXTENT: u16 = 8;

// Offsets from the EC base address to the ISA index/data register pair.
/// Offset of the EC index and data ports from the ISA base (`IT87_EC_OFFSET`, it87.c:206).
pub const IT87_EC_OFFSET: u16 = 5;

// EC register map (it87.c:244-258).
/// Base of the temperature registers: `IT87_REG_TEMP(nr) = 0x29 + nr` (it87.c:258).
pub const IT87_REG_TEMP_BASE: u8 = 0x29;
/// Base of the voltage (VIN) registers: `IT87_REG_VIN[]` starts at 0x20 (it87.c:255).
pub const IT87_REG_VIN_BASE: u8 = 0x20;
/// Fan tachometer low bytes `IT87_REG_FAN[]` (it87.c:244).
pub const IT87_REG_FAN: [u8; 6] = [0x0d, 0x0e, 0x0f, 0x80, 0x82, 0x4c];
/// Fan tachometer high bytes `IT87_REG_FANX[]` (16-bit fans, it87.c:246).
pub const IT87_REG_FANX: [u8; 6] = [0x18, 0x19, 0x1a, 0x81, 0x83, 0x4d];
/// PWM duty-cycle control registers `IT87_REG_PWM[]` (it87.c:252).
pub const IT87_REG_PWM: [u8; 6] = [0x15, 0x16, 0x17, 0x7f, 0xa7, 0xaf];
/// Main fan control register `IT87_REG_FAN_MAIN_CTRL` (it87.c:250).
pub const IT87_REG_FAN_MAIN_CTRL: u8 = 0x13;
/// Fan control mode register `IT87_REG_FAN_CTL` (it87.c:251).
pub const IT87_REG_FAN_CTL: u8 = 0x14;

/// Default ADC LSB for IT87xx voltage inputs, in 1/10 mV units.
///
/// `adc_lsb()` (it87.c:641-655) returns 160 for the common (non-12mV,
/// non-10.9mV) case; `in_from_reg()` (it87.c:663-666) computes
/// `DIV_ROUND_CLOSEST(raw * lsb, 10)`, i.e. `raw * 160 / 10 == raw * 16` mV.
pub const IT87_ADC_LSB: i32 = 160;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum It87Chip {
    It8705F,
    It8712F,
    It8716F,
    It8718F,
    It8720F,
    It8721F,
    It8726F,
    It8728F,
    It8732F,
    It8792E,
    It8603E,
    It8620E,
    It8622E,
    It8628E,
    Unknown(u16),
}

impl It87Chip {
    pub fn from_id(id: u16) -> Self {
        match id {
            IT8705F_ID => It87Chip::It8705F,
            IT8712F_ID => It87Chip::It8712F,
            IT8716F_ID => It87Chip::It8716F,
            IT8718F_ID => It87Chip::It8718F,
            IT8720F_ID => It87Chip::It8720F,
            IT8721F_ID => It87Chip::It8721F,
            IT8726F_ID => It87Chip::It8726F,
            IT8728F_ID => It87Chip::It8728F,
            IT8732F_ID => It87Chip::It8732F,
            IT8792E_ID => It87Chip::It8792E,
            IT8603E_ID => It87Chip::It8603E,
            IT8620E_ID => It87Chip::It8620E,
            IT8622E_ID => It87Chip::It8622E,
            IT8628E_ID => It87Chip::It8628E,
            other => It87Chip::Unknown(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            It87Chip::It8705F => "IT8705F",
            It87Chip::It8712F => "IT8712F",
            It87Chip::It8716F => "IT8716F",
            It87Chip::It8718F => "IT8718F",
            It87Chip::It8720F => "IT8720F",
            It87Chip::It8721F => "IT8721F",
            It87Chip::It8726F => "IT8726F",
            It87Chip::It8728F => "IT8728F",
            It87Chip::It8732F => "IT8732F",
            It87Chip::It8792E => "IT8792E",
            It87Chip::It8603E => "IT8603E",
            It87Chip::It8620E => "IT8620E",
            It87Chip::It8622E => "IT8622E",
            It87Chip::It8628E => "IT8628E",
            It87Chip::Unknown(_) => "IT87xxUnknown",
        }
    }

    pub fn num_fans(self) -> u8 {
        match self {
            It87Chip::It8705F | It87Chip::It8712F => 3,
            It87Chip::It8603E => 3,
            It87Chip::It8620E | It87Chip::It8622E | It87Chip::It8628E => 6,
            _ => 5, // most modern variants have 5 or 6 fans
        }
    }

    pub fn num_temps(self) -> u8 {
        match self {
            It87Chip::It8705F | It87Chip::It8712F => 3,
            _ => 6,
        }
    }
}

/// `DRVNAME`.
const NAME: &str = "it87";

/// A chip in configuration mode. It leaves the mode, and the ports go to the
/// next driver, when this drops (`superio_enter`, `superio_exit`).
#[derive(Debug)]
struct Configuration(SuperIo);

impl Configuration {
    fn enter(index_port: u16) -> Option<Self> {
        let ports = SuperIo::claim(index_port, NAME)?;
        ports.index(0x87);
        ports.index(0x01);
        ports.index(0x55);
        ports.index(if index_port == SIO_INDEX_ALT {
            0xAA
        } else {
            0x55
        });
        Some(Self(ports))
    }
}

impl Drop for Configuration {
    fn drop(&mut self) {
        self.0.write(0x02, 0x02);
    }
}

/// The chip at `index_port`, and where its hardware monitor is
/// (`it87_find`), which is `None` when that is not activated.
pub fn find(index_port: u16) -> Option<(It87Chip, u16, Option<u16>)> {
    let chip = Configuration::enter(index_port)?;
    let ports = &chip.0;
    let id = ports.read16(SIO_CHIP_ID);
    let kind = It87Chip::from_id(id);
    if matches!(kind, It87Chip::Unknown(_)) {
        return None;
    }
    ports.write(SIO_LDN_SELECT, SIO_LDN_EC);
    let active = ports.read(SIO_ACT_REG) & 0x01 != 0;
    let base = ports.read16(SIO_BASE_REG) & !(IT87_EXTENT - 1);
    Some((kind, id, (active && base != 0).then_some(base)))
}

/// Convert a 16-bit fan tachometer count into RPM.
///
/// Clean-room port of `FAN16_FROM_REG` (it87.c:686-687): the 16-bit divider is
/// fixed at 2, so `rpm = 1350000 / (count * 2)`. A count of 0 means "no reading"
/// and 0xFFFF means "stalled / 0 RPM"; both map to `None` here (callers treat a
/// missing/zero reading identically).
pub fn fan16_to_rpm(count: u16) -> Option<u32> {
    if count == 0 || count == 0xffff {
        return None;
    }
    Some(1_350_000 / (count as u32 * 2))
}

/// Convert an 8-bit fan tachometer count into RPM for legacy 8-bit fans.
///
/// Clean-room port of `FAN_FROM_REG` (it87.c:683-684): `rpm = 1350000 /
/// (count * divisor)`. A count of 0 means "no reading" and 255 means "0 RPM";
/// both map to `None`.
pub fn fan8_to_rpm(count: u8, divisor: u8) -> Option<u32> {
    if count == 0 || count == 255 || divisor == 0 {
        return None;
    }
    Some(1_350_000 / (count as u32 * divisor as u32))
}

/// Convert a raw 8-bit VIN register value into millivolts.
///
/// Clean-room port of `in_from_reg()` (it87.c:663-666) for the common ADC LSB
/// of 160 (1/10 mV units): `mV = DIV_ROUND_CLOSEST(raw * 160, 10) == raw * 16`.
/// Rails with a resistor divider (e.g. in3/AVCC, in7/VSB, in8/Vbat) double the
/// LSB in `adc_lsb()` (it87.c:641-655); that per-rail scaling is not applied in
/// this first cut, so divided rails read half their true voltage.
pub fn vin_from_reg(raw: u8) -> i32 {
    // DIV_ROUND_CLOSEST(raw * 160, 10).
    (raw as i32 * IT87_ADC_LSB + 5) / 10
}

/// Convert a raw signed 8-bit temperature register value into millidegrees C.
///
/// Clean-room port of `TEMP_FROM_REG` (it87.c:691): `TEMP_FROM_REG(val) =
/// val * 1000`, where `val` is read as a signed byte.
pub fn temp_from_reg(raw: u8) -> i32 {
    (raw as i8 as i32) * 1000
}

pub const TEMP_LABELS: &[&str] = &["temp1", "temp2", "temp3", "temp4", "temp5", "temp6"];
pub const FAN_LABELS: &[&str] = &["fan1", "fan2", "fan3", "fan4", "fan5", "fan6"];
pub const VOLT_LABELS: &[&str] = &["in0", "in1", "in2", "in3", "in4", "in5", "in6", "in7"];

#[derive(Debug)]
pub struct It87Hwmon {
    pub chip: It87Chip,
    pub chip_id: u16,
    pub index_port: u16,
    /// The registers of the hardware monitor. `None` when the chip has it
    /// switched off, and every reading is missing then.
    ec: Option<IndexData>,
}

impl It87Hwmon {
    pub fn new(chip: It87Chip, chip_id: u16, index_port: u16, ec: Option<IndexData>) -> Self {
        Self {
            chip,
            chip_id,
            index_port,
            ec,
        }
    }

    /// Whether this chip exposes 16-bit fan tachometers.
    ///
    /// `has_16bit_fans()` keys off `FEAT_16BIT_FANS` (it87.c:517); the IT8705F
    /// and IT8712F are the legacy 8-bit-only parts, everything else here carries
    /// the feature bit.
    pub fn has_16bit_fans(&self) -> bool {
        !matches!(self.chip, It87Chip::It8705F | It87Chip::It8712F)
    }

    /// The duty register of the channel that `label` names, if the chip has
    /// it.
    fn pwm_register(&self, label: &str) -> Option<u8> {
        let idx = FAN_LABELS.iter().position(|&l| l == label)?;
        if idx >= usize::from(self.chip.num_fans()) {
            return None;
        }
        IT87_REG_PWM.get(idx).copied()
    }
}

impl crate::HwmonDevice for It87Hwmon {
    fn name(&self) -> &str {
        "it87"
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        let idx = TEMP_LABELS.iter().position(|&l| l == label)?;
        if idx >= self.chip.num_temps() as usize {
            return None;
        }
        // IT87_REG_TEMP(nr) = 0x29 + nr (it87.c:258), read as signed byte.
        let raw = self.ec.as_ref()?.read(IT87_REG_TEMP_BASE + idx as u8);
        Some(temp_from_reg(raw))
    }

    fn read_fan(&self, label: &str) -> Option<u32> {
        let idx = FAN_LABELS.iter().position(|&l| l == label)?;
        if idx >= self.chip.num_fans() as usize {
            return None;
        }
        if idx >= IT87_REG_FAN.len() {
            return None;
        }
        let ec = self.ec.as_ref()?;
        if self.has_16bit_fans() {
            // count = low | (high << 8) (it87.c:914-918), then FAN16_FROM_REG.
            let count = ec.locked(|pair| {
                u16::from_le_bytes([pair.read(IT87_REG_FAN[idx]), pair.read(IT87_REG_FANX[idx])])
            });
            return fan16_to_rpm(count);
        }
        // Legacy 8-bit tach with a fixed divisor of 2 as a sane default
        // (FAN_FROM_REG, it87.c:683-684); exact per-fan divisor lives in
        // IT87_REG_FAN_DIV which the first cut does not decode.
        fan8_to_rpm(ec.read(IT87_REG_FAN[idx]), 2)
    }

    fn read_voltage(&self, label: &str) -> Option<i32> {
        let idx = VOLT_LABELS.iter().position(|&l| l == label)?;
        // IT87_REG_VIN[] starts at 0x20 (it87.c:255); plain 16 mV/LSB scale.
        let raw = self.ec.as_ref()?.read(IT87_REG_VIN_BASE + idx as u8);
        Some(vin_from_reg(raw))
    }

    fn set_fan(&self, label: &str, level: u8) -> bool {
        let (Some(register), Some(ec)) = (self.pwm_register(label), self.ec.as_ref()) else {
            return false;
        };
        // Best-effort PWM duty write to IT87_REG_PWM[nr] (it87.c:252). A fully
        // correct write would first put the channel in manual mode via
        // IT87_REG_FAN_MAIN_CTRL / IT87_REG_FAN_CTL; we only set the duty and
        // trust that firmware left the channel in manual (software) mode.
        ec.write(register, level);
        true
    }

    fn read_pwm(&self, label: &str) -> Option<u8> {
        // Read the live duty back out of IT87_REG_PWM[nr] (it87.c:252).
        let register = self.pwm_register(label)?;
        Some(self.ec.as_ref()?.read(register))
    }

    fn supports_fan_control(&self, label: &str) -> bool {
        self.ec.is_some() && self.pwm_register(label).is_some()
    }

    fn list_labels(&self) -> Vec<&str> {
        let mut v: Vec<&str> = Vec::new();
        for &l in TEMP_LABELS.iter().take(self.chip.num_temps() as usize) {
            v.push(l);
        }
        for &l in FAN_LABELS.iter().take(self.chip.num_fans() as usize) {
            v.push(l);
        }
        for &l in VOLT_LABELS {
            v.push(l);
        }
        v
    }
}

pub fn register_isa_driver() {
    #[cfg(target_arch = "x86_64")]
    use core::fmt::Write as _;
    #[cfg(target_arch = "x86_64")]
    {
        for index_port in [SIO_INDEX_STD, SIO_INDEX_ALT] {
            let Some((chip, chip_id, base)) = find(index_port) else {
                continue;
            };
            let _ = writeln!(
                narf_console::Writer,
                "  it87: {} (id=0x{:04X}) at 0x{:02X}, ec_base=0x{:04X}",
                chip.name(),
                chip_id,
                index_port,
                base.unwrap_or(0)
            );
            let ec = match base {
                Some(base) => {
                    // The bus prints who has the ports.
                    let Some(ec) = IndexData::claim(base + IT87_EC_OFFSET, NAME) else {
                        return;
                    };
                    Some(ec)
                }
                None => None,
            };
            registry::register(registry::RegisteredSensor {
                name: NAME,
                description: chip.name(),
                bus_loc: "isa",
            });
            registry::register_device(narf_lib::sync::shared_arc(It87Hwmon::new(
                chip, chip_id, index_port, ec,
            )));
            return;
        }
        let _ = writeln!(narf_console::Writer, "  it87: no chip found");
    }
}
