// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! lm75 / ina226 bind smokes (#3755 remainder 4): probe against
//! register models, and the published sysfs attributes — including
//! the curr/power channels the hwmon trait gained for INA226.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_drivers_i2c::client::{self, I2cClient};
use narf_drivers_i2c::smbus::{I2cFunc, SmbusOp};
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::{ina219, ina226, lm75, sht3x, HwmonDevice};

/// One modelled chip: 16-bit big-endian registers plus byte
/// registers (the LM75 CONF byte).
#[derive(Clone, Debug)]
struct Chip {
    addr: u8,
    words: [u16; 256],
    bytes: [u8; 256],
    /// SHT3x measurement reply for raw-I2C transfers, if this chip
    /// is one.
    sht_reply: Option<[u8; 6]>,
}

/// An SMBus host carrying chip models. Word transfers carry the
/// SMBus little-endian assembly of the big-endian wire bytes, so a
/// device register `0x1900` reads back through
/// `read_word_swapped` as `0x1900`.
#[derive(Debug)]
struct ChipBus {
    chips: IrqSafeSpinLock<Vec<Chip>>,
    nack: AtomicBool,
}

impl ChipBus {
    fn new(chips: Vec<Chip>) -> Arc<Self> {
        Arc::new(Self {
            chips: IrqSafeSpinLock::new(chips),
            nack: AtomicBool::new(false),
        })
    }

    fn word(&self, addr: u8, reg: u8) -> u16 {
        self.chips
            .lock()
            .iter()
            .find(|c| c.addr == addr)
            .expect("chip")
            .words[usize::from(reg)]
    }

    fn byte(&self, addr: u8, reg: u8) -> u8 {
        self.chips
            .lock()
            .iter()
            .find(|c| c.addr == addr)
            .expect("chip")
            .bytes[usize::from(reg)]
    }
}

#[async_trait]
impl I2cBus for ChipBus {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if self.nack.load(Ordering::SeqCst) {
            return Err(I2cError::Nack);
        }
        let chips = self.chips.lock();
        let chip = chips
            .iter()
            .find(|c| c.addr == addr)
            .ok_or(I2cError::Nack)?;
        let reply = chip.sht_reply.ok_or(I2cError::Unsupported)?;
        for op in ops.iter_mut() {
            if let I2cOp::Read(buf) = op {
                buf.copy_from_slice(&reply[..buf.len().min(6)]);
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "i2c-sensor-model"
    }

    fn functionality(&self) -> I2cFunc {
        I2cFunc::I2C | I2cFunc::SMBUS_BYTE_DATA | I2cFunc::SMBUS_WORD_DATA
    }

    async fn smbus_xfer(&self, addr: u8, op: SmbusOp<'_>) -> Result<(), I2cError> {
        if self.nack.load(Ordering::SeqCst) {
            return Err(I2cError::Nack);
        }
        let mut chips = self.chips.lock();
        let chip = chips
            .iter_mut()
            .find(|c| c.addr == addr)
            .ok_or(I2cError::Nack)?;
        match op {
            SmbusOp::ReadByteData { cmd, out } => *out = chip.bytes[usize::from(cmd)],
            SmbusOp::WriteByteData { cmd, value } => chip.bytes[usize::from(cmd)] = value,
            SmbusOp::ReadWordData { cmd, out } => *out = chip.words[usize::from(cmd)].swap_bytes(),
            SmbusOp::WriteWordData { cmd, value } => {
                chip.words[usize::from(cmd)] = value.swap_bytes()
            }
            _ => return Err(I2cError::Unsupported),
        }
        Ok(())
    }
}

fn client_on(bus: &Arc<ChipBus>, addr: u8, kind: &'static str) -> Arc<I2cClient> {
    let dynbus: Arc<dyn I2cBus> = bus.clone();
    client::new_client_device(&dynbus, addr, kind).expect("client")
}

fn teardown() {
    client::__reset_for_test();
    crate::registry::__reset_devices_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn hwmon0() -> Option<TcbArc<narf_filesystem::sysfs::Kobject>> {
    narf_filesystem::sysfs::sysfs_root()
        .get_child("class")
        .and_then(|c| c.get_child("hwmon"))
        .and_then(|h| h.get_child("hwmon0"))
}

fn lm75_chip(addr: u8) -> Chip {
    let mut chip = Chip {
        addr,
        words: [0; 256],
        bytes: [0; 256],
        sht_reply: None,
    };
    chip.words[usize::from(lm75::REG_TEMP)] = 0x1900; // 25.0 °C
    chip.words[usize::from(lm75::REG_MAX)] = 0x5000; // 80.0 °C Tos
    chip.words[usize::from(lm75::REG_HYST)] = 0x4b00; // 75.0 °C Thyst
    chip
}

fn smoke_lm75_bind_and_sysfs() -> TestResult {
    teardown();
    // A tmp75 (programmable resolution) and a client of a kind no
    // chip table claims.
    let bus = ChipBus::new(alloc::vec![lm75_chip(0x48), lm75_chip(0x49)]);
    client_on(&bus, 0x48, "tmp75");
    client_on(&bus, 0x49, "not-a-sensor");
    let bound = lm75::bind_clients();
    crate::sysfs_bridge::populate_hwmon_class();
    let result = (|| {
        if bound != 1 {
            return Err("exactly the tmp75 client must bind");
        }
        // Probe programmed the 12-bit resolution field into CONF.
        if bus.byte(0x48, lm75::REG_CONF) != 3 << 5 {
            return Err("tmp75 probe must program 12-bit resolution");
        }
        let k = hwmon0().ok_or("tmp75 did not publish as hwmon0")?;
        if k.attr_show("name").as_deref() != Some("tmp75\n")
            || k.attr_show("temp1_input").as_deref() != Some("25000\n")
            || k.attr_show("temp1_max").as_deref() != Some("80000\n")
            || k.attr_show("temp1_max_hyst").as_deref() != Some("75000\n")
            || k.attr_show("temp1_label").is_some()
        {
            return Err("lm75 sysfs attributes differ from Linux lm75.c");
        }
        // Writable limits round-trip through the registers, clamped.
        if k.attr_store("temp1_max", b"90000\n") != Some(Ok(()))
            || k.attr_show("temp1_max").as_deref() != Some("90000\n")
            || k.attr_store("temp1_max_hyst", b"999000") != Some(Ok(()))
            || k.attr_show("temp1_max_hyst").as_deref() != Some("125000\n")
        {
            return Err("temp1_max/max_hyst must store clamped mc_to_reg values");
        }
        // A device that stops answering: empty show, ENXIO store.
        bus.nack.store(true, Ordering::SeqCst);
        if k.attr_show("temp1_input").as_deref() != Some("")
            || k.attr_store("temp1_max", b"80000") != Some(Err(FsError::NoDeviceAddress))
        {
            return Err("a NACKing lm75 must render empty and store ENXIO");
        }
        Ok(())
    })();
    teardown();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/hwmon/lm75", smoke_lm75_bind_and_sysfs);

fn ina226_chip(addr: u8) -> Chip {
    let mut chip = Chip {
        addr,
        words: [0; 256],
        bytes: [0; 256],
        sht_reply: None,
    };
    chip.words[usize::from(ina226::REG_MANUFACTURER_ID)] = ina226::MANUFACTURER_ID;
    chip.words[usize::from(ina226::REG_DIE_ID)] = ina226::DIE_ID;
    chip.words[usize::from(ina226::REG_SHUNT_VOLTAGE)] = 10000; // 25 mV
    chip.words[usize::from(ina226::REG_BUS_VOLTAGE)] = 9600; // 12 V
    chip.words[usize::from(ina226::REG_CURRENT)] = 1500;
    chip.words[usize::from(ina226::REG_POWER)] = 720;
    chip
}

fn smoke_ina226_bind_voltage_only() -> TestResult {
    teardown();
    let mut impostor = ina226_chip(0x41);
    impostor.words[usize::from(ina226::REG_DIE_ID)] = 0x2300; // INA230 die
    let bus = ChipBus::new(alloc::vec![ina226_chip(0x40), impostor]);
    client_on(&bus, 0x40, "ina226");
    client_on(&bus, 0x41, "ina226");
    let bound = ina226::bind_clients();
    crate::sysfs_bridge::populate_hwmon_class();
    let result = (|| {
        if bound != 1 {
            return Err("the INA230-die impostor must not bind as ina226");
        }
        if bus.word(0x40, ina226::REG_CONFIG) != ina226::config::DEFAULT {
            return Err("probe must write the default config");
        }
        let k = hwmon0().ok_or("ina226 did not publish as hwmon0")?;
        if k.attr_show("name").as_deref() != Some("ina226\n")
            || k.attr_show("in0_input").as_deref() != Some("25\n")
            || k.attr_show("in1_input").as_deref() != Some("12000\n")
        {
            return Err("ina226 in0/in1 differ from ina2xx channel order");
        }
        // No shunt known: curr/power must not publish at all.
        if k.attr_show("curr1_input").is_some() || k.attr_show("power1_input").is_some() {
            return Err("uncalibrated ina226 must not publish curr/power");
        }
        // update_interval: probe's avg=1 config reports 2 ms;
        // storing 35 ms programs AVG field 2 (16 averages) and
        // preserves the rest of the config register; a negative
        // store is refused and changes nothing.
        if k.attr_show("update_interval").as_deref() != Some("2\n")
            || k.attr_store("update_interval", b"35\n") != Some(Ok(()))
            || k.attr_show("update_interval").as_deref() != Some("35\n")
            || bus.word(0x40, ina226::REG_CONFIG)
                != ina226::config::DEFAULT | (2 << ina226::config::AVG_SHIFT)
            || k.attr_store("update_interval", b"-5\n") != Some(Err(FsError::InvalidData))
            || bus.word(0x40, ina226::REG_CONFIG)
                != ina226::config::DEFAULT | (2 << ina226::config::AVG_SHIFT)
        {
            return Err("ina226 update_interval must program the AVG field");
        }
        Ok(())
    })();
    teardown();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/hwmon/ina226", smoke_ina226_bind_voltage_only);

fn smoke_ina226_calibrated_current_power() -> TestResult {
    teardown();
    let bus = ChipBus::new(alloc::vec![ina226_chip(0x40)]);
    let client = client_on(&bus, 0x40, "ina226");
    // 2 mΩ shunt, 1 mA current LSB -> CALIBRATION 2560.
    let dev = narf_scheduler::block_on_spin(ina226::probe_with_shunt(&client, 2000, 1000));
    let result = (|| {
        let dev = dev.map_err(|_| "calibrated probe must bind")?;
        if bus.word(0x40, ina226::REG_CALIBRATION) != 2560 {
            return Err("probe_with_shunt must program CALIBRATION");
        }
        if dev.read_current("curr1") != Some(1500)
            || dev.read_power("power1") != Some(18_000_000)
            || dev.list_labels() != ["in0", "in1", "curr1", "power1"]
        {
            return Err("calibrated curr/power decode wrong");
        }
        // A shunt pair with no valid calibration refuses.
        let bad = narf_scheduler::block_on_spin(ina226::probe_with_shunt(&client, 0, 1000));
        if bad.is_ok() {
            return Err("zero shunt must refuse, not fabricate calibration");
        }
        // Publish through the bridge: curr1/power1 sysfs channels.
        crate::registry::register_device(Arc::new(dev));
        crate::sysfs_bridge::populate_hwmon_class();
        let k = hwmon0().ok_or("calibrated ina226 did not publish")?;
        if k.attr_show("curr1_input").as_deref() != Some("1500\n")
            || k.attr_show("power1_input").as_deref() != Some("18000000\n")
        {
            return Err("curr1/power1 sysfs channels wrong");
        }
        Ok(())
    })();
    teardown();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/hwmon/ina226",
    smoke_ina226_calibrated_current_power
);

fn smoke_sht3x_bind_and_sysfs() -> TestResult {
    teardown();
    // 25.0 C / 40 %RH (raw 0x6666 both words), plus an impostor
    // whose humidity CRC is wrong: it must not bind.
    let mut good = lm75_chip(0x44);
    let mut reply = [0x66, 0x66, 0, 0x66, 0x66, 0];
    reply[2] = sht3x::crc8(&reply[0..2]);
    reply[5] = sht3x::crc8(&reply[3..5]);
    good.sht_reply = Some(reply);
    let mut bad = lm75_chip(0x45);
    reply[5] ^= 1;
    bad.sht_reply = Some(reply);
    let bus = ChipBus::new(alloc::vec![good, bad]);
    client_on(&bus, 0x44, "sht31");
    client_on(&bus, 0x45, "sht31");
    let bound = sht3x::bind_clients();
    crate::sysfs_bridge::populate_hwmon_class();
    let result = (|| {
        if bound != 1 {
            return Err("exactly the CRC-valid sht31 must bind");
        }
        let k = hwmon0().ok_or("sht31 did not publish as hwmon0")?;
        if k.attr_show("name").as_deref() != Some("sht31\n")
            || k.attr_show("temp1_input").as_deref() != Some("25000\n")
            || k.attr_show("humidity1_input").as_deref() != Some("40000\n")
            || k.attr_show("temp1_label").is_some()
        {
            return Err("sht3x sysfs attributes differ from Linux sht3x.c");
        }
        // update_interval: single-shot (0) at bind; storing an
        // unsupported 300 ms programs the next faster periodic
        // rate (250 ms) and reads keep answering from fetch;
        // storing 0 breaks back to single-shot.
        if k.attr_show("update_interval").as_deref() != Some("0\n")
            || k.attr_store("update_interval", b"300\n") != Some(Ok(()))
            || k.attr_show("update_interval").as_deref() != Some("250\n")
            || k.attr_show("temp1_input").as_deref() != Some("25000\n")
            || k.attr_store("update_interval", b"0\n") != Some(Ok(()))
            || k.attr_show("update_interval").as_deref() != Some("0\n")
            || k.attr_show("temp1_input").as_deref() != Some("25000\n")
            || k.attr_store("update_interval", b"-1\n") != Some(Err(FsError::InvalidData))
        {
            return Err("sht3x update_interval must switch periodic mode");
        }
        Ok(())
    })();
    teardown();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/hwmon/sht3x", smoke_sht3x_bind_and_sysfs);

fn ina219_chip(addr: u8) -> Chip {
    let mut chip = Chip {
        addr,
        words: [0; 256],
        bytes: [0; 256],
        sht_reply: None,
    };
    chip.words[usize::from(ina219::REG_SHUNT_VOLTAGE)] = 2500; // 25 mV
    chip.words[usize::from(ina219::REG_BUS_VOLTAGE)] = 3000 << 3; // 12 V
    chip.words[usize::from(ina219::REG_CURRENT)] = 1500;
    chip.words[usize::from(ina219::REG_POWER)] = 900;
    chip
}

fn smoke_ina219_bind_and_calibrated() -> TestResult {
    teardown();
    // Voltage-only bind: no ID registers exist to check, so the
    // explicitly instantiated client binds and publishes in0/in1
    // with INA219 scaling (10 uV shunt LSB, bus >> 3 x 4 mV).
    let bus = ChipBus::new(alloc::vec![ina219_chip(0x40)]);
    let client = client_on(&bus, 0x40, "ina219");
    let bound = ina219::bind_clients();
    crate::sysfs_bridge::populate_hwmon_class();
    let result = (|| {
        if bound != 1 {
            return Err("the ina219 client must bind");
        }
        if bus.word(0x40, ina219::REG_CONFIG) != ina219::config::DEFAULT {
            return Err("probe must write the default config");
        }
        let k = hwmon0().ok_or("ina219 did not publish as hwmon0")?;
        if k.attr_show("name").as_deref() != Some("ina219\n")
            || k.attr_show("in0_input").as_deref() != Some("25\n")
            || k.attr_show("in1_input").as_deref() != Some("12000\n")
        {
            return Err("ina219 in0/in1 differ from ina2xx channel order");
        }
        if k.attr_show("curr1_input").is_some() || k.attr_show("power1_input").is_some() {
            return Err("uncalibrated ina219 must not publish curr/power");
        }
        // Calibrated path: 2 mOhm shunt, 1 mA current LSB ->
        // CALIBRATION 20480 (INA219 constant, not INA226's 2560),
        // curr 1500 mA, power 18 W at the 20x power LSB.
        let dev = narf_scheduler::block_on_spin(ina219::probe_with_shunt(&client, 2000, 1000))
            .map_err(|_| "calibrated probe must bind")?;
        if bus.word(0x40, ina219::REG_CALIBRATION) != 20480 {
            return Err("probe_with_shunt must program CALIBRATION");
        }
        if dev.read_current("curr1") != Some(1500)
            || dev.read_power("power1") != Some(18_000_000)
            || dev.list_labels() != ["in0", "in1", "curr1", "power1"]
        {
            return Err("calibrated curr/power decode wrong");
        }
        let bad = narf_scheduler::block_on_spin(ina219::probe_with_shunt(&client, 0, 1000));
        if bad.is_ok() {
            return Err("zero shunt must refuse, not fabricate calibration");
        }
        Ok(())
    })();
    teardown();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/hwmon/ina219", smoke_ina219_bind_and_calibrated);
