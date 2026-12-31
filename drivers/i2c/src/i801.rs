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
use alloc::vec::Vec;
use async_trait::async_trait;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{
    Bar, BarKind, BusAddr, BusDevice, BusDeviceCap, MatchKind, MmioRegion, PciMatch, SystemState,
};
use narf_capabilities::{Cap, Write};
use narf_lib::id::DomainId;
use narf_lib::mutex::{Mutex as AsyncMutex, MutexGuard};
use narf_lib::sync::SharedRegistryLock;
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_time::Deadline;

use crate::dw_pm::{hold_bus, AdapterSleep};
use crate::piix4::{HwPortIo, PortIo};
use crate::{I2cBus, I2cError, I2cOp};

pub const I801_VENDOR: u16 = 0x8086;

// Device IDs for the PCH generations NARF binds. Sourced from the
// `i801_ids[]` table in Linux `drivers/i2c/busses/i2c-i801.c`; every
// one of these decodes the same SMBus host-controller register block,
// so a single `probe` covers the lot.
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

/// The registers in memory, on the parts that have them there.
const SMBBAR_MMIO: u8 = 0;
/// The registers as I/O ports. Every part has these.
const SMBBAR: u8 = 4;

const SMBHSTSTS: u16 = 0;
const SMBHSTCNT: u16 = 2;
const SMBHSTCMD: u16 = 3;
const SMBHSTADD: u16 = 4;
const SMBHSTDAT0: u16 = 5;
const SMBHSTDAT1: u16 = 6;
const SMBAUXCTL: u16 = 13;

const SMBHSTSTS_BYTE_DONE: u8 = 1 << 7;
const SMBHSTSTS_INUSE_STS: u8 = 1 << 6;
const SMBHSTSTS_FAILED: u8 = 1 << 4;
const SMBHSTSTS_BUS_ERR: u8 = 1 << 3;
const SMBHSTSTS_DEV_ERR: u8 = 1 << 2;
const SMBHSTSTS_INTR: u8 = 1 << 1;
const SMBHSTSTS_HOST_BUSY: u8 = 1 << 0;
const STATUS_ERROR_FLAGS: u8 = SMBHSTSTS_FAILED | SMBHSTSTS_BUS_ERR | SMBHSTSTS_DEV_ERR;
const STATUS_FLAGS: u8 = SMBHSTSTS_BYTE_DONE | SMBHSTSTS_INTR | STATUS_ERROR_FLAGS;

const SMBHSTCNT_START: u8 = 1 << 6;
const SMBHSTCNT_KILL: u8 = 1 << 1;

const SMBAUXCTL_CRC: u8 = 1 << 0;
const SMBAUXCTL_E32B: u8 = 1 << 1;

/// The host configuration byte, in PCI configuration space.
const SMBHSTCFG: u16 = 0x40;
const SMBHSTCFG_HST_EN: u8 = 1 << 0;
const SMBHSTCFG_I2C_EN: u8 = 1 << 2;

/// SMBHSTCNT size field for Quick (Linux `I801_QUICK`).
const I801_QUICK: u8 = 0x00;
const I801_BYTE: u8 = 0x04;
const I801_BYTE_DATA: u8 = 0x08;
const I801_WORD_DATA: u8 = 0x0C;

/// `adapter.timeout`, `HZ / 5`.
const TIMEOUT_MS: u64 = 200;

/// Register programming for a single-op write, as Linux
/// `i801_access` lays it out: `(SMBHSTCMD, SMBHSTDAT0, SMBHSTDAT1,
/// SMBHSTCNT size field)`, `None` for a length with no SMBus
/// protocol. One byte is Send Byte (the byte is the command);
/// two is Write Byte Data; three is Write Word Data, the word
/// little-endian in DAT0/DAT1 — the shape `smbus::emulate` builds
/// for `WriteWordData`, which this host previously refused.
pub(crate) fn plan_write(data: &[u8]) -> Option<(u8, Option<u8>, Option<u8>, u8)> {
    match data {
        [cmd] => Some((*cmd, None, None, I801_BYTE)),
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

/// Which BAR has the registers, as `i801_probe` picks it: BAR 0 if it is memory,
/// and else BAR 4. `None` if the firmware gave BAR 4 no address, which it needs
/// in both cases.
fn register_bar(smbbar: Option<Bar>, mmio: Option<Bar>) -> Option<Bar> {
    let smbbar = smbbar.filter(|bar| bar.phys.raw() != 0)?;
    Some(
        mmio.filter(|bar| bar.kind != BarKind::Io && bar.phys.raw() != 0)
            .unwrap_or(smbbar),
    )
}

/// The first and the last I/O port of `bar`. `None` for memory, and on a machine
/// without such ports.
fn port_range(bar: &Bar) -> Option<(u16, u16)> {
    if bar.kind != BarKind::Io || cfg!(not(target_arch = "x86_64")) {
        return None;
    }
    let last = bar.phys.raw().checked_add(bar.size.checked_sub(1)?)?;
    Some((bar.phys.raw().try_into().ok()?, last.try_into().ok()?))
}

/// The registers of a host.
#[derive(Debug)]
enum Window {
    Memory(MmioRegion),
    Ports { io: Arc<dyn PortIo>, base: u16 },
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
    window: Window,
    bus: AsyncMutex<()>,
    sleep: AdapterSleep,
    pub(crate) enabled: AtomicBool,
    /// `acpi_reserved`: AML uses the registers, so the driver must not.
    reserved: AtomicBool,
}

impl I801Smbus {
    pub fn new(name: String, mmio: MmioRegion) -> Self {
        Self::with_window(name, Window::Memory(mmio))
    }

    fn with_window(name: String, window: Window) -> Self {
        Self {
            adapter_name: name.clone(),
            name,
            parent: None,
            companion: None,
            window,
            bus: AsyncMutex::new(()),
            sleep: AdapterSleep::new(),
            enabled: AtomicBool::new(true),
            reserved: AtomicBool::new(false),
        }
    }

    fn read8(&self, off: u16) -> u8 {
        match &self.window {
            // SAFETY: the window is mapped and holds every register.
            Window::Memory(mmio) => unsafe { narf_arch::mmio::read8(mmio.virt + u64::from(off)) },
            Window::Ports { io, base } => io.inb(base + off),
        }
    }

    fn write8(&self, off: u16, val: u8) {
        match &self.window {
            Window::Memory(mmio) => {
                // SAFETY: the window is mapped and holds every register.
                unsafe { narf_arch::mmio::write8(mmio.virt + u64::from(off), val) }
            }
            Window::Ports { io, base } => io.outb(base + off, val),
        }
    }

    /// The status, once `done` holds for it. `Busy` if AML takes the host over.
    async fn wait(&self, done: fn(u8) -> bool) -> Result<u8, I2cError> {
        let deadline = Deadline::after_ms(TIMEOUT_MS);
        loop {
            if self.reserved.load(Ordering::Acquire) {
                return Err(I2cError::Busy);
            }
            let expired = deadline.expired();
            let status = self.read8(SMBHSTSTS);
            if done(status) {
                return Ok(status);
            }
            if expired {
                return Err(I2cError::Timeout);
            }
            narf_scheduler::yield_now().await;
        }
    }

    /// Start of `i801_access`, with `i801_check_pre`: the bus, and an idle host
    /// with a clean status.
    async fn begin(&self) -> Result<MutexGuard<'_, ()>, I2cError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(I2cError::BadHardware);
        }
        let bus = self.bus.lock().await;
        self.sleep.check(&self.name)?;
        self.wait(|status| status & SMBHSTSTS_HOST_BUSY == 0)
            .await
            .map_err(|_| I2cError::Busy)?;
        self.write8(SMBHSTSTS, STATUS_FLAGS);
        Ok(bus)
    }

    /// End of `i801_access`: the firmware may use the host again.
    fn end(&self) {
        if !self.reserved.load(Ordering::Acquire) {
            self.write8(SMBHSTSTS, SMBHSTSTS_INUSE_STS | STATUS_FLAGS);
        }
    }

    /// `i801_transaction` and `i801_check_post`: run `xact` and wait for its end.
    async fn run(&self, xact: u8) -> Result<(), I2cError> {
        // i801_wait_intr
        fn ended(status: u8) -> bool {
            status & SMBHSTSTS_HOST_BUSY == 0 && status & (STATUS_ERROR_FLAGS | SMBHSTSTS_INTR) != 0
        }
        self.write8(SMBHSTCNT, xact | SMBHSTCNT_START);
        let status = match self.wait(ended).await {
            Err(I2cError::Timeout) => {
                // Stop the command, or the host stays busy.
                self.write8(SMBHSTCNT, SMBHSTCNT_KILL);
                if self.wait(ended).await != Err(I2cError::Busy) {
                    self.write8(SMBHSTCNT, 0);
                }
                return Err(I2cError::Timeout);
            }
            other => other?,
        };
        if status & SMBHSTSTS_FAILED != 0 {
            Err(I2cError::BadHardware)
        } else if status & SMBHSTSTS_BUS_ERR != 0 {
            Err(I2cError::ArbLost)
        } else if status & SMBHSTSTS_DEV_ERR != 0 {
            Err(I2cError::Nack)
        } else {
            Ok(())
        }
    }

    /// `i801_simple_transaction`: `ops` as the SMBus transaction that has the
    /// same messages.
    async fn simple(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let xact = match &*ops {
            // Send Byte / Write Byte Data / Write Word Data (see `plan_write`).
            [I2cOp::Write(data)] => {
                let (cmd, dat0, dat1, size) = plan_write(data).ok_or(I2cError::Unsupported)?;
                self.write8(SMBHSTADD, addr << 1);
                self.write8(SMBHSTCMD, cmd);
                if let Some(value) = dat0 {
                    self.write8(SMBHSTDAT0, value);
                }
                if let Some(value) = dat1 {
                    self.write8(SMBHSTDAT1, value);
                }
                size
            }
            // Receive Byte.
            [I2cOp::Read(buf)] if buf.len() == 1 => {
                self.write8(SMBHSTADD, (addr << 1) | 1);
                I801_BYTE
            }
            // Read Byte Data / Read Word Data.
            [I2cOp::Write(cmd), I2cOp::Read(buf)]
                if cmd.len() == 1 && matches!(buf.len(), 1 | 2) =>
            {
                self.write8(SMBHSTADD, (addr << 1) | 1);
                self.write8(SMBHSTCMD, cmd[0]);
                if buf.len() == 1 {
                    I801_BYTE_DATA
                } else {
                    I801_WORD_DATA
                }
            }
            _ => return Err(I2cError::Unsupported),
        };
        self.run(xact).await?;
        if let Some(I2cOp::Read(buf)) = ops.last_mut() {
            for (byte, off) in buf.iter_mut().zip([SMBHSTDAT0, SMBHSTDAT1]) {
                *byte = self.read8(off);
            }
        }
        Ok(())
    }

    /// `i801_acpi_io_handler`: AML is about to use the registers. From now on the
    /// host belongs to the firmware. A transfer in progress ends first, unless it
    /// takes too long.
    fn leave_to_firmware(&self) {
        use core::fmt::Write as _;
        if self.reserved.load(Ordering::Acquire) {
            return;
        }
        let _bus = hold_bus(&self.bus);
        if !self.reserved.swap(true, Ordering::AcqRel) {
            let _ = writeln!(
                narf_console::Writer,
                "  i801: {}: BIOS is accessing SMBus registers, driver access inhibited",
                self.name
            );
        }
    }
}

#[async_trait]
impl I2cBus for I801Smbus {
    /// The SMBus sizes `transfer` maps onto host transactions: receive and
    /// send byte (`Read[1]`, `Write[1]`), byte-data read/write
    /// (`Write[1]+Read[1]`, `Write[2]`) and word-data read/write
    /// (`Write[1]+Read[2]`, `Write[3]`). Not raw I2C: this host runs SMBus
    /// protocols only. Block sizes remain unimplemented (Linux `i801` runs
    /// them via the block buffer / E32B); Quick is native in
    /// [`I2cBus::smbus_xfer`] below.
    fn functionality(&self) -> crate::smbus::I2cFunc {
        use crate::smbus::I2cFunc;
        I2cFunc::SMBUS_QUICK
            | I2cFunc::SMBUS_BYTE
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
        let _bus = self.begin().await?;
        let (add, size) = plan_quick(addr, read);
        self.write8(SMBHSTADD, add);
        let result = self.run(size).await;
        self.end();
        result
    }

    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let _bus = self.begin().await?;
        let result = self.simple(addr, ops).await;
        self.end();
        result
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
        let mut pm = Self {
            smbus,
            configure,
            original_hstcfg,
            original_hstcnt: 0,
        };
        pm.setup_hstcfg();
        // Clear special mode bits.
        let auxctl = pm.smbus.read8(SMBAUXCTL);
        pm.smbus
            .write8(SMBAUXCTL, auxctl & !(SMBAUXCTL_CRC | SMBAUXCTL_E32B));
        pm.original_hstcnt = pm.smbus.read8(SMBHSTCNT) & !SMBHSTCNT_KILL;
        pm
    }

    /// `i801_setup_hstcfg`: SMBus timing, and the host on.
    fn setup_hstcfg(&self) {
        (self.configure)((self.original_hstcfg & !SMBHSTCFG_I2C_EN) | SMBHSTCFG_HST_EN);
    }

    /// `i801_restore_regs`: the firmware gets back what it had set up.
    fn restore_regs(&self) {
        self.smbus.write8(SMBHSTCNT, self.original_hstcnt);
        (self.configure)(self.original_hstcfg);
    }

    /// `i801_shutdown`: some machines hang in a reboot or a power-off with other
    /// settings than those of the firmware.
    fn shutdown(&self) {
        let _bus = hold_bus(&self.smbus.bus);
        self.smbus.sleep.mark(true);
        self.restore_regs();
    }
}

impl DevicePmOps for I801Pm {
    /// `i801_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let _bus = hold_bus(&self.smbus.bus).ok_or(DevicePmError::Busy)?;
        self.smbus.sleep.mark(true);
        self.restore_regs();
        Ok(())
    }
    /// `i801_resume`.
    fn resume(&self) -> Result<(), DevicePmError> {
        self.setup_hstcfg();
        self.smbus.sleep.mark(false);
        Ok(())
    }
}

/// A host that a probe has bound.
#[derive(Clone)]
struct Host {
    addr: BusAddr,
    /// The I/O ports of the registers, which AML can use as well.
    ports: Option<(u16, u16)>,
    pm: TcbArc<I801Pm>,
}

static HOSTS: SharedRegistryLock<Vec<Host>> = SharedRegistryLock::new(Vec::new());

/// The host that `is` picks. The lock is free again when this returns.
fn host(is: impl Fn(&Host) -> bool) -> Option<Host> {
    HOSTS.lock().iter().find(|host| is(host)).cloned()
}

/// AML of the PCI function is about to use `port`.
fn firmware_access(port: u16) {
    if let Some(host) = host(|h| {
        h.ports
            .is_some_and(|(first, last)| (first..=last).contains(&port))
    }) {
        host.pm.smbus.leave_to_firmware();
    }
}

fn shutdown(device: BusDevice, _cap: Cap<BusDeviceCap, Write>, _state: SystemState) {
    if let Some(host) = host(|h| h.addr == device.addr) {
        host.pm.shutdown();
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

    // SAFETY: the probe owns the function and its configuration space.
    let smbbar = unsafe { narf_bus::read_bar(&device, SMBBAR) }.ok();
    // SAFETY: as above.
    let mmio = unsafe { narf_bus::read_bar(&device, SMBBAR_MMIO) }.ok();
    let Some(bar) = register_bar(smbbar, mmio) else {
        let _ = core::fmt::write(
            &mut narf_console::Writer,
            format_args!("  i801: SMBus base address uninitialized, upgrade BIOS\n"),
        );
        return Err(narf_bus::ProbeError::BadDevice);
    };
    let ports = smbbar.as_ref().and_then(port_range);
    let window = if bar.kind == BarKind::Io {
        let (base, _) = ports.ok_or(narf_bus::ProbeError::BadDevice)?;
        Window::Ports {
            io: Arc::new(HwPortIo),
            base,
        }
    } else {
        // SAFETY: as above.
        let mmio = unsafe { narf_bus::map_bar(&device, bar.idx) }
            .map_err(|_| narf_bus::ProbeError::BadDevice)?;
        Window::Memory(mmio)
    };

    let name = match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => {
            format!(
                "smbus-i801-{:02x}:{:02x}.{}",
                addr.bus, addr.device, addr.function
            )
        }
        _ => String::from("smbus-i801-unknown"),
    };
    let mut smbus = I801Smbus::with_window(name.clone(), window);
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
    // i801_acpi_probe: without an ACPI device to watch, the ports must not be in
    // any region of AML.
    let companion = smbus.companion.clone();
    if let (None, Some((first, last))) = (&companion, ports) {
        if narf_aml::oregion::system_io_region_overlaps(first, last) {
            let _ = core::fmt::write(
                &mut narf_console::Writer,
                format_args!("  i801: {name}: ports {first:#x}-{last:#x} belong to ACPI\n"),
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    }
    let driver = Arc::new(smbus);
    let original_hstcfg = narf_bus::pci::read_config8(&cap, &device, SMBHSTCFG)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let pm = TcbArc::new(I801Pm::new(
        driver.clone(),
        original_hstcfg,
        Box::new(move |value| {
            let _ = narf_bus::pci::write_config8(&cap, &device, SMBHSTCFG, value);
        }),
    ));
    {
        let mut hosts = HOSTS.lock();
        hosts.retain(|host| host.addr != device.addr);
        hosts.push(Host {
            addr: device.addr,
            ports,
            pm: pm.clone(),
        });
    }
    if let (Some(companion), Some((first, last))) = (&companion, ports) {
        narf_aml::oregion::claim_system_io(
            companion,
            first,
            last,
            firmware_access,
            DomainId::DRIVER_3,
        );
    }

    crate::registry::register_unique(driver);
    narf_power::pci_pm::register_pci_driver_pm(
        &name,
        narf_power::pci_pm::PciDevPm::new(cap, device),
        pm,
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
    narf_bus::register_pci_shutdown("i801_smbus", shutdown);
}

#[doc(hidden)]
pub fn __new_for_test(name: String, mmio: MmioRegion) -> I801Smbus {
    I801Smbus::new(name, mmio)
}

#[cfg(feature = "kernel-test")]
#[path = "i801_tests.rs"]
mod tests;
