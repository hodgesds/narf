// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel 82801 (ICH/PCH) SMBus controller driver.
//!
//! Ref: Linux `drivers/i2c/busses/i2c-i801.c`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use async_trait::async_trait;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusDevice, BusDeviceCap, MatchKind, MmioRegion, PciMatch};
use narf_capabilities::{Cap, Write};
use narf_lib::mutex::Mutex as AsyncMutex;
use narf_power::device_pm::{DevicePmError, DevicePmOps};

use crate::dw_pm::{hold_bus, AdapterSleep};
use crate::{I2cBus, I2cError, I2cOp};

pub const I801_VENDOR: u16 = 0x8086;

// Device IDs for the PCH generations NARF binds. Sourced from the
// `i801_ids[]` table in Linux `drivers/i2c/busses/i2c-i801.c`; every
// one of these decodes the same SMBus host-controller register block
// behind BAR4, so a single `probe` covers the lot.
pub const I801_DID_LYNX_POINT: u16 = 0x8c22;
pub const I801_DID_SUNRISE_POINT_H: u16 = 0xa123;
pub const I801_DID_KABY_LAKE: u16 = 0xa2a3;
/// Cannon Lake-H (300-series desktop PCH).
pub const I801_DID_CANNON_LAKE_H: u16 = 0xa323;
/// Cannon Lake-LP (Whiskey Lake / Coffee Lake mobile).
pub const I801_DID_CANNON_LAKE_LP: u16 = 0x9da3;
/// Comet Lake-LP.
pub const I801_DID_COMET_LAKE_LP: u16 = 0x02a3;
/// Comet Lake-H.
pub const I801_DID_COMET_LAKE_H: u16 = 0x06a3;
/// Ice Lake-LP.
pub const I801_DID_ICE_LAKE_LP: u16 = 0x34a3;
/// Tiger Lake-LP.
pub const I801_DID_TIGER_LAKE_LP: u16 = 0xa0a3;
/// Tiger Lake-H.
pub const I801_DID_TIGER_LAKE_H: u16 = 0x43a3;
/// Alder Lake-S.
pub const I801_DID_ALDER_LAKE_S: u16 = 0x7aa3;
/// Alder Lake-P.
pub const I801_DID_ALDER_LAKE_P: u16 = 0x51a3;
/// Alder Lake-M.
pub const I801_DID_ALDER_LAKE_M: u16 = 0x54a3;
/// Raptor Lake-S.
pub const I801_DID_RAPTOR_LAKE_S: u16 = 0x7a23;
/// Meteor Lake-P (Core Ultra Series 1 mobile SoC-attached SMBus).
pub const I801_DID_METEOR_LAKE_P: u16 = 0x7e22;
/// Meteor Lake-S SoC.
pub const I801_DID_METEOR_LAKE_SOC_S: u16 = 0xae22;
/// Meteor Lake-S PCH.
pub const I801_DID_METEOR_LAKE_PCH_S: u16 = 0x7f23;
/// Arrow Lake-H.
pub const I801_DID_ARROW_LAKE_H: u16 = 0x7722;
/// Jasper Lake.
pub const I801_DID_JASPER_LAKE: u16 = 0x4da3;
/// Wildcat Lake-U — the Panther Lake sibling PCH.
pub const I801_DID_WILDCAT_LAKE_U: u16 = 0x4d22;
/// Panther Lake-H (Core Ultra Series 3) — the SMBus controller on
/// the Minisforum MS-03 at `00:1f.4`.
pub const I801_DID_PANTHER_LAKE_H: u16 = 0xe322;
/// Panther Lake-P.
pub const I801_DID_PANTHER_LAKE_P: u16 = 0xe422;

/// Every PCI device ID this driver claims. Kept as one `const` so
/// `register_pci_driver` and the match-table smoke read the same
/// list — no drift between code and test.
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    I801_DID_LYNX_POINT,
    I801_DID_SUNRISE_POINT_H,
    I801_DID_KABY_LAKE,
    I801_DID_CANNON_LAKE_H,
    I801_DID_CANNON_LAKE_LP,
    I801_DID_COMET_LAKE_LP,
    I801_DID_COMET_LAKE_H,
    I801_DID_ICE_LAKE_LP,
    I801_DID_TIGER_LAKE_LP,
    I801_DID_TIGER_LAKE_H,
    I801_DID_ALDER_LAKE_S,
    I801_DID_ALDER_LAKE_P,
    I801_DID_ALDER_LAKE_M,
    I801_DID_RAPTOR_LAKE_S,
    I801_DID_METEOR_LAKE_P,
    I801_DID_METEOR_LAKE_SOC_S,
    I801_DID_METEOR_LAKE_PCH_S,
    I801_DID_ARROW_LAKE_H,
    I801_DID_JASPER_LAKE,
    I801_DID_WILDCAT_LAKE_U,
    I801_DID_PANTHER_LAKE_H,
    I801_DID_PANTHER_LAKE_P,
];

const SMBBAR: usize = 4;

const SMBHSTSTS: u32 = 0x0;
const SMBHSTCNT: u32 = 0x2;
const SMBHSTCMD: u32 = 0x3;
const SMBHSTADD: u32 = 0x4;
const SMBHSTDAT0: u32 = 0x5;
const SMBHSTDAT1: u32 = 0x6;
const SMBHSTSTS_FAILED: u8 = 1 << 4;
const SMBHSTSTS_BUS_ERR: u8 = 1 << 3;
const SMBHSTSTS_DEV_ERR: u8 = 1 << 2;
const SMBHSTSTS_INTR: u8 = 1 << 1;
const SMBHSTSTS_HOST_BUSY: u8 = 1 << 0;

const SMBHSTCNT_START: u8 = 1 << 6;
const SMBHSTCNT_KILL: u8 = 1 << 1;

/// The host configuration byte, in PCI configuration space.
const SMBHSTCFG: u16 = 0x40;
const SMBHSTCFG_HST_EN: u8 = 1 << 0;
const SMBHSTCFG_I2C_EN: u8 = 1 << 2;

/// SMBHSTCNT size field for Quick (Linux `I801_QUICK`).
const I801_QUICK: u8 = 0x00;
const I801_BYTE: u8 = 0x04;
const I801_BYTE_DATA: u8 = 0x08;
const I801_WORD_DATA: u8 = 0x0C;

const TRANSFER_TIMEOUT_POLLS: u32 = 100_000;

/// Register programming for a single-op write, as Linux
/// `i801_access` lays it out: `(SMBHSTCMD, SMBHSTDAT0, SMBHSTDAT1,
/// SMBHSTCNT size field)`, `None` for a length with no SMBus
/// protocol. One byte is Send Byte (the byte is the command);
/// two is Write Byte Data; three is Write Word Data, the word
/// little-endian in DAT0/DAT1 — the shape `smbus::emulate` builds
/// for `WriteWordData`, which this host previously refused.
pub(crate) fn plan_write(data: &[u8]) -> Option<(u8, Option<u8>, Option<u8>, u8)> {
    match data {
        [cmd] => Some((*cmd, None, None, I801_BYTE_DATA)),
        [cmd, value] => Some((*cmd, Some(*value), None, I801_BYTE_DATA)),
        [cmd, lo, hi] => Some((*cmd, Some(*lo), Some(*hi), I801_WORD_DATA)),
        _ => None,
    }
}

/// Register programming for Quick: `(SMBHSTADD, SMBHSTCNT size
/// field)` — the address R/W bit is the only payload (Linux
/// `i801_access` I2C_SMBUS_QUICK).
pub(crate) fn plan_quick(addr: u8, read: bool) -> (u8, u8) {
    ((addr << 1) | u8::from(read), I801_QUICK)
}

#[derive(Debug)]
pub struct I801Smbus {
    name: String,
    /// `"SMBus I801 adapter at <pci_name>"` (`i801_probe`); the registry
    /// key keeps NARF's `smbus-i801-<bdf>` name.
    adapter_name: String,
    /// `/sys/devices/` path of the PCI function.
    parent: Option<String>,
    /// The PCI function's ACPI companion (`acpi_use_parent_companion`).
    companion: Option<String>,
    mmio: MmioRegion,
    bus: AsyncMutex<()>,
    sleep: AdapterSleep,
    pub(crate) enabled: AtomicBool,
}

impl I801Smbus {
    pub fn new(name: String, mmio: MmioRegion) -> Self {
        Self {
            adapter_name: name.clone(),
            name,
            parent: None,
            companion: None,
            mmio,
            bus: AsyncMutex::new(()),
            sleep: AdapterSleep::new(),
            enabled: AtomicBool::new(true),
        }
    }

    unsafe fn read8(&self, off: u32) -> u8 {
        // SAFETY: MMIO access is valid
        unsafe { narf_arch::mmio::read8(self.mmio.virt + off as u64) }
    }

    unsafe fn write8(&self, off: u32, val: u8) {
        // SAFETY: MMIO access is valid
        unsafe { narf_arch::mmio::write8(self.mmio.virt + off as u64, val) }
    }

    fn check_status(&self) -> Result<(), I2cError> {
        // SAFETY: MMIO access is valid
        let sts = unsafe { self.read8(SMBHSTSTS) };
        if sts & SMBHSTSTS_FAILED != 0 {
            // SAFETY: MMIO access is valid
            unsafe { self.write8(SMBHSTSTS, SMBHSTSTS_FAILED) };
            return Err(I2cError::BadHardware);
        }
        if sts & SMBHSTSTS_BUS_ERR != 0 {
            // SAFETY: MMIO access is valid
            unsafe { self.write8(SMBHSTSTS, SMBHSTSTS_BUS_ERR) };
            return Err(I2cError::ArbLost);
        }
        if sts & SMBHSTSTS_DEV_ERR != 0 {
            // SAFETY: MMIO access is valid
            unsafe { self.write8(SMBHSTSTS, SMBHSTSTS_DEV_ERR) };
            return Err(I2cError::Nack);
        }
        Ok(())
    }

    async fn wait_ready(&self) -> Result<(), I2cError> {
        for _ in 0..TRANSFER_TIMEOUT_POLLS {
            // SAFETY: MMIO access is valid
            let sts = unsafe { self.read8(SMBHSTSTS) };
            if sts & SMBHSTSTS_HOST_BUSY == 0 {
                return Ok(());
            }
            narf_scheduler::yield_now().await;
        }
        Err(I2cError::Timeout)
    }

    async fn wait_intr(&self) -> Result<(), I2cError> {
        for _ in 0..TRANSFER_TIMEOUT_POLLS {
            // SAFETY: MMIO access is valid
            let sts = unsafe { self.read8(SMBHSTSTS) };
            if sts & (SMBHSTSTS_INTR | SMBHSTSTS_DEV_ERR | SMBHSTSTS_BUS_ERR | SMBHSTSTS_FAILED)
                != 0
            {
                return Ok(());
            }
            narf_scheduler::yield_now().await;
        }
        Err(I2cError::Timeout)
    }
}

#[async_trait]
impl I2cBus for I801Smbus {
    /// The SMBus sizes `transfer` maps onto host transactions: receive
    /// byte (`Read[1]`), byte-data read/write (`Write[1]+Read[1]`,
    /// `Write[2]`) and word-data read/write (`Write[1]+Read[2]`,
    /// `Write[3]`). Not raw I2C: this host runs SMBus protocols only.
    /// Block sizes remain unimplemented (Linux `i801` runs
    /// them via the block buffer / E32B); Quick is native in
    /// [`I2cBus::smbus_xfer`] below.
    fn functionality(&self) -> crate::smbus::I2cFunc {
        use crate::smbus::I2cFunc;
        I2cFunc::SMBUS_QUICK
            | I2cFunc::SMBUS_READ_BYTE
            | I2cFunc::SMBUS_BYTE_DATA
            | I2cFunc::SMBUS_WORD_DATA
    }

    async fn smbus_xfer(&self, addr: u8, op: crate::smbus::SmbusOp<'_>) -> Result<(), I2cError> {
        // Quick has no I2cOp encoding, so the emulated path
        // refuses it; run it natively (size field 0, R/W bit
        // is the payload). Everything else keeps the
        // emulated mapping onto `transfer`.
        let crate::smbus::SmbusOp::Quick { read } = op else {
            return crate::smbus::emulate(self, addr, op).await;
        };
        if !self.enabled.load(Ordering::Acquire) {
            return Err(I2cError::BadHardware);
        }
        let _bus_guard = self.bus.lock().await;
        self.sleep.check(&self.name)?;
        self.wait_ready().await?;
        // SAFETY: MMIO access is valid
        unsafe {
            self.write8(
                SMBHSTSTS,
                SMBHSTSTS_INTR | SMBHSTSTS_DEV_ERR | SMBHSTSTS_BUS_ERR | SMBHSTSTS_FAILED,
            );
            let (add, size) = plan_quick(addr, read);
            self.write8(SMBHSTADD, add);
            self.write8(SMBHSTCNT, size | SMBHSTCNT_START);
        }
        self.wait_intr().await?;
        self.check_status()?;
        // SAFETY: MMIO access is valid
        unsafe {
            self.write8(SMBHSTSTS, SMBHSTSTS_INTR);
        }
        Ok(())
    }

    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(I2cError::BadHardware);
        }
        let _bus_guard = self.bus.lock().await;
        self.sleep.check(&self.name)?;

        self.wait_ready().await?;

        // Clear status
        // SAFETY: MMIO access is valid
        unsafe {
            self.write8(
                SMBHSTSTS,
                SMBHSTSTS_INTR | SMBHSTSTS_DEV_ERR | SMBHSTSTS_BUS_ERR | SMBHSTSTS_FAILED,
            );
        }

        // SMBus doesn't support generic I2C transfers nicely. We try to map it to SMBus commands.
        // For simplicity, we implement Byte Read and Byte Write.
        if ops.len() == 1 {
            match &mut ops[0] {
                I2cOp::Write(data) => {
                    // Send Byte / Write Byte Data / Write Word Data
                    // (see `plan_write`).
                    let Some((cmd, dat0, dat1, size)) = plan_write(data) else {
                        return Err(I2cError::BadHardware);
                    };
                    // SAFETY: MMIO access is valid
                    unsafe {
                        self.write8(SMBHSTADD, addr << 1);
                        self.write8(SMBHSTCMD, cmd);
                        if let Some(value) = dat0 {
                            self.write8(SMBHSTDAT0, value);
                        }
                        if let Some(value) = dat1 {
                            self.write8(SMBHSTDAT1, value);
                        }
                        self.write8(SMBHSTCNT, size | SMBHSTCNT_START);
                    }
                }
                I2cOp::Read(buf) => {
                    if buf.len() == 1 {
                        // SAFETY: MMIO access is valid
                        unsafe {
                            self.write8(SMBHSTADD, (addr << 1) | 1);
                            self.write8(SMBHSTCNT, I801_BYTE | SMBHSTCNT_START);
                        }
                    } else {
                        return Err(I2cError::BadHardware);
                    }
                }
            }
        } else if ops.len() == 2 {
            let (first, second) = ops.split_at_mut(1);
            if let (I2cOp::Write(w), I2cOp::Read(r)) = (&first[0], &mut second[0]) {
                if w.len() == 1 && r.len() == 1 {
                    // SMBus Read Byte
                    // SAFETY: MMIO access is valid
                    unsafe {
                        self.write8(SMBHSTADD, (addr << 1) | 1);
                        self.write8(SMBHSTCMD, w[0]);
                        self.write8(SMBHSTCNT, I801_BYTE_DATA | SMBHSTCNT_START);
                    }
                } else if w.len() == 1 && r.len() == 2 {
                    // SMBus Read Word
                    // SAFETY: MMIO access is valid
                    unsafe {
                        self.write8(SMBHSTADD, (addr << 1) | 1);
                        self.write8(SMBHSTCMD, w[0]);
                        self.write8(SMBHSTCNT, I801_WORD_DATA | SMBHSTCNT_START);
                    }
                } else {
                    return Err(I2cError::BadHardware);
                }
            } else {
                return Err(I2cError::BadHardware);
            }
        } else {
            return Err(I2cError::BadHardware);
        }

        self.wait_intr().await?;
        self.check_status()?;

        // Clear INTR
        // SAFETY: MMIO access is valid
        unsafe {
            self.write8(SMBHSTSTS, SMBHSTSTS_INTR);
        }

        // Read back data if needed
        if ops.len() == 1 {
            if let I2cOp::Read(buf) = &mut ops[0] {
                if buf.len() == 1 {
                    // SAFETY: MMIO access is valid
                    buf[0] = unsafe { self.read8(SMBHSTDAT0) };
                }
            }
        } else if ops.len() == 2 {
            if let I2cOp::Read(buf) = &mut ops[1] {
                if buf.len() == 1 {
                    // SAFETY: MMIO access is valid
                    buf[0] = unsafe { self.read8(SMBHSTDAT0) };
                } else if buf.len() == 2 {
                    // SAFETY: MMIO access is valid
                    buf[0] = unsafe { self.read8(SMBHSTDAT0) };
                    // SAFETY: MMIO access is valid
                    buf[1] = unsafe { self.read8(SMBHSTDAT1) };
                }
            }
        }

        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    fn acpi_companion(&self) -> Option<String> {
        self.companion.clone()
    }
}

/// `i801_pm_ops`: the host controller in a system sleep. The driver enables no
/// Host Notify, so there is none to disable.
pub(crate) struct I801Pm {
    smbus: Arc<I801Smbus>,
    /// Writes `SMBHSTCFG`.
    configure: Box<dyn Fn(u8) + Send + Sync>,
    /// What the firmware had set up before the driver.
    original_hstcfg: u8,
    original_hstcnt: u8,
}

impl I801Pm {
    /// Take the host over from the firmware, whose `SMBHSTCFG` is
    /// `original_hstcfg`.
    pub(crate) fn new(
        smbus: Arc<I801Smbus>,
        original_hstcfg: u8,
        configure: Box<dyn Fn(u8) + Send + Sync>,
    ) -> Self {
        // SAFETY: MMIO access is valid
        let original_hstcnt = unsafe { smbus.read8(SMBHSTCNT) } & !SMBHSTCNT_KILL;
        let pm = Self {
            smbus,
            configure,
            original_hstcfg,
            original_hstcnt,
        };
        pm.setup_hstcfg();
        pm
    }

    /// `i801_setup_hstcfg`: SMBus timing, and the host on.
    fn setup_hstcfg(&self) {
        (self.configure)((self.original_hstcfg & !SMBHSTCFG_I2C_EN) | SMBHSTCFG_HST_EN);
    }
}

impl DevicePmOps for I801Pm {
    /// `i801_suspend`: the firmware gets back what it had set up.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let _bus = hold_bus(&self.smbus.bus).ok_or(DevicePmError::Busy)?;
        self.smbus.sleep.mark(true);
        // SAFETY: MMIO access is valid
        unsafe { self.smbus.write8(SMBHSTCNT, self.original_hstcnt) };
        (self.configure)(self.original_hstcfg);
        Ok(())
    }
    /// `i801_resume`.
    fn resume(&self) -> Result<(), DevicePmError> {
        self.setup_hstcfg();
        self.smbus.sleep.mark(false);
        Ok(())
    }
}

/// `pci_name` and the root-bus `/sys/devices/` path of a PCI function.
pub(crate) fn pci_names(addr: narf_bus::PcieAddr) -> (String, String) {
    let slot = format!(
        "{:04x}:{:02x}:{:02x}.{}",
        addr.segment, addr.bus, addr.device, addr.function
    );
    let path = format!("pci{:04x}:{:02x}/{slot}", addr.segment, addr.bus);
    (slot, path)
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::IO_SPACE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: MMIO access is valid
    let mmio = unsafe { narf_bus::map_bar(&device, SMBBAR as u8) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    let name = match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => {
            format!(
                "smbus-i801-{:02x}:{:02x}.{}",
                addr.bus, addr.device, addr.function
            )
        }
        _ => String::from("smbus-i801-unknown"),
    };
    let mut smbus = I801Smbus::new(name.clone(), mmio);
    if let narf_bus::BusKind::Pcie { addr, .. } = device.kind {
        let (slot, path) = pci_names(addr);
        // LINUX-GAP: the IDF variant ("SMBus I801 IDF adapter") is not
        // probed; NARF binds the main function only.
        smbus.adapter_name = format!("SMBus I801 adapter at {slot}");
        // i801_probe: `adapter.dev.parent = &dev->dev`, then
        // acpi_use_parent_companion.
        smbus.companion = crate::adapter_parent::pci_function_companion(&path);
        smbus.parent = Some(path);
    }
    let driver = Arc::new(smbus);
    let original_hstcfg = narf_bus::pci::read_config8(&cap, &device, SMBHSTCFG)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let pm = I801Pm::new(
        driver.clone(),
        original_hstcfg,
        Box::new(move |value| {
            let _ = narf_bus::pci::write_config8(&cap, &device, SMBHSTCFG, value);
        }),
    );

    crate::registry::register_unique(driver);
    narf_power::pci_pm::register_pci_driver_pm(
        &name,
        narf_power::pci_pm::PciDevPm::new(cap, device),
        Arc::new(pm),
    );

    let _ = core::fmt::write(
        &mut narf_console::Writer,
        format_args!("  i801: detected at {} \n", name),
    );
    Ok(())
}

pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(PciMatch {
            name: "i801_smbus",
            kind: MatchKind::VendorDevice {
                vendor: I801_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

#[doc(hidden)]
pub fn __new_for_test(name: String, mmio: MmioRegion) -> I801Smbus {
    I801Smbus::new(name, mmio)
}
