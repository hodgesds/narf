// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ARM PrimeCell PL031 RTC, registered with the RTC class
//! core ([`narf_filesystem::rtc_class`]) as `rtc0`'s hardware on aarch64.
//!
//! Port of Linux drivers/rtc/rtc-pl031.c for the original ARM part
//! (`arm_pl031`): `pl031_read_time`, `pl031_set_time`, `pl031_set_alarm`,
//! `pl031_alarm_irq_enable`, `pl031_interrupt` and `pl031_probe`, with
//! the AMBA bus pieces the probe leans on — drivers/amba/bus.c
//! `amba_read_periphid` (the PrimeCell
//! identification registers at the end of the window, or the DT
//! `arm,primecell-periphid` override) and `amba_lookup` against
//! `pl031_ids` — and drivers/of/device.c `of_device_make_bus_id` for the
//! device name (`9010000.pl031`).
//!
//! The register map and bits are `narf_time::rtc::pl031`'s; this module
//! adds the time, the alarm and the interrupt.
//!
//! **Discovery.** The node is the devicetree's `arm,pl031` (QEMU `virt`,
//! Juno, FVP): `reg` translated through every parent bus's `ranges`
//! (`of_address_to_resource`), the first interrupt through
//! `of_irq_parse_one` to a GIC SPI, requested as a shared-line action
//! (`request_irq(adev->irq[0], pl031_interrupt, 0, "rtc-pl031", ldata)`).
//! The SPI is armed for system wake (`devm_pm_set_wake_irq` on a device
//! `device_init_wakeup` enabled).
//!
//! **Time base.** Once bound as rtc0 the counter sets the system clock
//! (`rtc_hctosys`, [`narf_time::hctosys`]), so `/sys/class/rtc/rtc0/
//! hctosys` reads 1. The class core keeps alarms in NARF wall-clock
//! seconds, which a later `settimeofday` moves off the counter, so an
//! alarm is written at `RTCDR + (alarm − wall_now)` and must land in the
//! counter's 32-bit range (`range_max = U32_MAX`, `rtc_valid_range`'s
//! ERANGE).
//!
//! LINUX-GAP: the ST Micro derivatives (`stv1_pl031`, `stv2_pl031`:
//! clockwatch, the weekday fix and stv2's calendar registers) are not
//! bound; only the ARM id `0x00041031` is. A node without an interrupt is
//! left unbound too: Linux registers it without `RTC_FEATURE_ALARM`, which
//! is what NARF's `rtc0` already is without alarm hardware. Only the first
//! `arm,pl031` node is bound, as the class core has one `rtc0`. The
//! `apb_pclk` clock and the bus resets `amba_read_periphid` enables are not
//! modelled (NARF has no clock framework; firmware leaves them on).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::rtc_class::{self, errno::ERANGE, RtcHardware};
use narf_firmware_fdt::{self as fdt, Cells};
use narf_interrupts::dispatch::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::rtc::pl031::regs::{RTCCR, RTCDR, RTCICR, RTCIMSC, RTCLR, RTCMIS, RTCMR};
use narf_time::rtc::pl031::{RTCCR_START, RTCIMSC_ALARM};

/// `RTC_CR_EN`: the counter enable bit.
const RTC_CR_EN: u32 = RTCCR_START;
/// `RTC_BIT_AI`: the alarm interrupt bit of IMSC / RIS / MIS / ICR.
const RTC_BIT_AI: u32 = RTCIMSC_ALARM;
/// `AMBA_CID`: the PrimeCell component id.
pub const AMBA_CID: u32 = 0xb105_f00d;
/// `pl031_ids[0]`: the ARM part, matched under mask `0x000fffff`.
const ARM_PL031_ID: u32 = 0x0004_1031;
const ARM_PL031_MASK: u32 = 0x000f_ffff;
/// The ST derivatives' ids (mask `0x00ffffff`), recognised but not bound.
const ST_PL031_IDS: [u32; 2] = [0x0018_0031, 0x0028_0031];
const ST_PL031_MASK: u32 = 0x00ff_ffff;
/// The devicetree compatible the node carries (`arm,pl031`, then
/// `arm,primecell`).
pub const COMPATIBLE: &str = "arm,pl031";
/// `pl031_driver.drv.name`.
pub const DRIVER_NAME: &str = "rtc-pl031";

/// 32-bit register access to a PL031 window (MMIO in production, a
/// register model in the smokes).
pub trait Pl031Io: Send + Sync {
    /// `readl(base + off)`.
    fn read(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write(&self, off: usize, val: u32);
}

/// The ioremapped window.
struct Mmio {
    va: usize,
}

impl Pl031Io for Mmio {
    fn read(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as Device memory
        // for the kernel's lifetime; every offset used is inside it and
        // 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write(&self, off: usize, val: u32) {
        // SAFETY: as in `read`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// Which `pl031_ids` entry a peripheral id matches (`amba_lookup`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `arm_pl031`.
    Arm,
    /// `stv1_pl031` / `stv2_pl031` (not bound, see the module notes).
    St,
}

/// `amba_lookup(pl031_ids, dev)`: `(periphid & mask) == id`.
pub fn match_periphid(periphid: u32) -> Option<Variant> {
    if periphid & ARM_PL031_MASK == ARM_PL031_ID {
        Some(Variant::Arm)
    } else if ST_PL031_IDS.contains(&(periphid & ST_PL031_MASK)) {
        Some(Variant::St)
    } else {
        None
    }
}

/// `amba_read_periphid`: PeriphID0..3 at `size - 0x20`, CellID0..3 at
/// `size - 0x10`, the low byte of each word; the peripheral id counts only
/// with the PrimeCell component id (0 otherwise, which is ENODEV).
pub fn read_periphid(io: &dyn Pl031Io, size: u64) -> u32 {
    let Ok(size) = usize::try_from(size) else {
        return 0;
    };
    if size < 0x20 {
        return 0;
    }
    let word =
        |base: usize| (0..4).fold(0u32, |id, i| id | (io.read(base + 4 * i) & 0xff) << (i * 8));
    let pid = word(size - 0x20);
    let cid = word(size - 0x10);
    if cid == AMBA_CID {
        pid
    } else {
        0
    }
}

// ── The device ─────────────────────────────────────────────────────────

/// One bound PL031 (`struct pl031_local`).
pub struct Pl031 {
    io: Box<dyn Pl031Io>,
    /// `dev_name(&adev->dev)`.
    bus_id: String,
    /// Dispatch vector of the requested interrupt + 1 (0 = none), for the
    /// wake-delivery check.
    vector: AtomicU16,
}

impl core::fmt::Debug for Pl031 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pl031")
            .field("bus_id", &self.bus_id)
            .finish_non_exhaustive()
    }
}

impl Pl031 {
    /// A PL031 on `io` named `bus_id`.
    pub fn new(io: Box<dyn Pl031Io>, bus_id: &str) -> Self {
        Self {
            io,
            bus_id: String::from(bus_id),
            vector: AtomicU16::new(0),
        }
    }

    /// `pl031_read_time`: the counter, in seconds.
    pub fn read_time(&self) -> u32 {
        self.io.read(RTCDR)
    }

    /// `pl031_probe`'s `RTC_CR` write: start the counter.
    fn enable_counter(&self) {
        let cr = self.io.read(RTCCR);
        self.io.write(RTCCR, cr | RTC_CR_EN);
    }

    /// `pl031_interrupt`: an asserted alarm is cleared and handed to the
    /// class core (`rtc_update_irq(rtc, 1, RTC_AF | RTC_IRQF)`, whose timer
    /// work accounts it); any other interrupt is not ours.
    pub fn handle_interrupt(&self) -> IrqStatus {
        let rtcmis = self.io.read(RTCMIS);
        if rtcmis & RTC_BIT_AI == 0 {
            return IrqStatus::None;
        }
        self.io.write(RTCICR, RTC_BIT_AI);
        IRQS.fetch_add(1, Ordering::AcqRel);
        if let Some(v) = self.vector.load(Ordering::Acquire).checked_sub(1) {
            narf_interrupts::wake::note_delivery(v as u8);
        }
        rtc_class::hw_alarm_irq();
        IrqStatus::Handled
    }
}

impl RtcHardware for Pl031 {
    fn driver_name(&self) -> &str {
        DRIVER_NAME
    }

    fn device_name(&self) -> &str {
        &self.bus_id
    }

    /// `rtc_valid_range` (`range_min` 0, `range_max` U32_MAX) on the alarm
    /// in counter time, then `pl031_set_alarm`: RTC_MR, then
    /// `pl031_alarm_irq_enable(alarm->enabled)`.
    fn set_alarm(&self, at: i64, now: i64, enabled: bool) -> Result<(), i32> {
        let target = i64::from(self.read_time())
            .checked_add(at.checked_sub(now).ok_or(ERANGE)?)
            .ok_or(ERANGE)?;
        let target = u32::try_from(target).map_err(|_| ERANGE)?;
        self.io.write(RTCMR, target);
        self.alarm_irq_enable(enabled)
    }

    /// `pl031_read_time`: the counter is the RTC's time, in seconds.
    fn read_time(&self) -> Result<i64, i32> {
        Ok(i64::from(self.read_time()))
    }

    /// `pl031_set_time`: `rtc_valid_range` (`range_min` 0, `range_max`
    /// U32_MAX) is ERANGE outside it, then the load register takes the new
    /// counter value. An armed alarm's match register is left as Linux
    /// leaves it; the class core's next alarm programming re-derives it
    /// from the new counter (and its software timer still fires the
    /// wall-clock alarm meanwhile).
    fn set_time(&self, at: i64) -> Result<(), i32> {
        let at = u32::try_from(at).map_err(|_| ERANGE)?;
        self.io.write(RTCLR, at);
        Ok(())
    }

    /// `pl031_alarm_irq_enable`: clear a pending alarm, then set or clear
    /// its mask bit.
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32> {
        self.io.write(RTCICR, RTC_BIT_AI);
        let imsc = self.io.read(RTCIMSC);
        let imsc = if enabled {
            imsc | RTC_BIT_AI
        } else {
            imsc & !RTC_BIT_AI
        };
        self.io.write(RTCIMSC, imsc);
        Ok(())
    }

    /// `devm_device_init_wakeup`: the PL031 always wakes.
    fn can_wake(&self) -> bool {
        true
    }
}

/// Alarm interrupts [`Pl031::handle_interrupt`] took.
static IRQS: AtomicU64 = AtomicU64::new(0);
/// The bound PL031: kept for the kernel's lifetime (its address is the
/// interrupt action's cookie).
static BOUND: IrqSafeSpinLock<Option<TcbArc<Pl031>>> = IrqSafeSpinLock::new(None);
/// The requested shared line, kept so the action stays installed.
static LINE: IrqSafeSpinLock<Option<narf_interrupts::shared_intx::SharedLine>> =
    IrqSafeSpinLock::new(None);

/// Alarm interrupts taken so far.
pub fn irq_count() -> u64 {
    IRQS.load(Ordering::Acquire)
}

/// The PL031 bound at boot, if any.
pub fn bound() -> Option<TcbArc<Pl031>> {
    BOUND.lock().clone()
}

/// The interrupt action (`pl031_interrupt`); `cookie` is the bound
/// device's address.
fn pl031_interrupt(cookie: u64) -> IrqStatus {
    // SAFETY: the cookie is the `TcbArc<Pl031>` that `BOUND` keeps for the
    // kernel's lifetime; the action is never freed.
    let dev = unsafe { &*(cookie as *const Pl031) };
    dev.handle_interrupt()
}

// ── Devicetree ─────────────────────────────────────────────────────────

/// What the probe needs from one enabled `arm,pl031` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pl031Node {
    /// The node's full path, `/pl031@9010000`.
    pub path: String,
    /// `adev->res`: the CPU physical window.
    pub base: u64,
    pub size: u64,
    /// `of_device_make_bus_id`: `<translated base, hex>.<node name>`.
    pub bus_id: String,
    /// `arm,primecell-periphid`, when the DT overrides the id registers.
    pub periphid: Option<u32>,
    /// `adev->irq[0]` as a GIC SPI: `(INTID, level)`.
    pub irq: Option<(u32, bool)>,
}

/// Up to two cells (`#address-cells` / `#size-cells` ≤ 2) as a u64.
fn read_cells(value: &[u8], off: usize, cells: u32) -> Option<u64> {
    if cells > 2 {
        return None;
    }
    (0..cells as usize).try_fold(0u64, |acc, i| {
        let at = off + 4 * i;
        let b = value.get(at..at + 4)?;
        Some(acc << 32 | u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
    })
}

/// One node on the path to the PL031: its `ranges` (None when absent) and
/// the cells its own `reg` is written in (its parent's).
#[derive(Clone)]
struct Level {
    ranges: Option<Vec<u8>>,
    cells: Cells,
}

/// `of_translate_address`: from the node's bus up to the root, each
/// parent's `ranges` maps the child address into its own space — empty is
/// the identity, absent (below the root) is untranslatable.
fn translate(mut addr: u64, levels: &[Level]) -> Option<u64> {
    // levels[last] is the PL031; levels[i] for i < last are its parents.
    for i in (0..levels.len().saturating_sub(1)).rev() {
        let bus = &levels[i];
        let child = levels[i + 1].cells;
        let parent = bus.cells;
        let ranges = bus.ranges.as_ref()?;
        if ranges.is_empty() {
            continue;
        }
        let entry = 4 * (child.address + parent.address + child.size) as usize;
        if entry == 0 {
            return None;
        }
        let mut hit = None;
        for off in (0..ranges.len() / entry).map(|n| n * entry) {
            let caddr = read_cells(ranges, off, child.address)?;
            let paddr = read_cells(ranges, off + 4 * child.address as usize, parent.address)?;
            let size = read_cells(
                ranges,
                off + 4 * (child.address + parent.address) as usize,
                child.size,
            )?;
            if addr >= caddr && addr - caddr < size {
                hit = Some(paddr.checked_add(addr - caddr)?);
                break;
            }
        }
        addr = hit?;
    }
    Some(addr)
}

/// Every enabled `arm,pl031` node of `blob`, in tree order.
pub fn find_nodes(blob: &[u8]) -> Vec<Pl031Node> {
    struct Found {
        segments: Vec<String>,
        reg: Option<(u64, u64)>,
        periphid: Option<u32>,
        levels: Vec<Level>,
    }
    let mut stack: Vec<Level> = Vec::new();
    let mut found: Vec<Found> = Vec::new();
    fdt::walk_with_cells(blob, |path, props, cells| {
        let depth = path.depth() as usize;
        stack.truncate(depth.saturating_sub(1));
        let mut ranges = None;
        let mut compatible = false;
        let mut reg = None;
        let mut periphid = None;
        for (name, value) in props {
            match name {
                "ranges" => ranges = Some(value.to_vec()),
                "compatible" => compatible = fdt::compatible_matches(value, COMPATIBLE),
                "reg" => reg = cells.read_one_reg(value, 0),
                "arm,primecell-periphid" if value.len() >= 4 => {
                    periphid = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
                }
                _ => {}
            }
        }
        stack.push(Level { ranges, cells });
        if !compatible || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        found.push(Found {
            segments: (0..depth)
                .map(|i| String::from(path.segment(i).unwrap_or("")))
                .collect(),
            reg,
            periphid,
            levels: stack.clone(),
        });
    });
    found
        .into_iter()
        .filter_map(|f| {
            let (addr, size) = f.reg?;
            let base = translate(addr, &f.levels)?;
            let name = f.segments.last()?;
            let node_name = name.split('@').next().unwrap_or(name);
            let segs: Vec<&str> = f.segments.iter().map(String::as_str).collect();
            let irq = narf_interrupts::of_irq::NodeId::by_path(blob, &segs)
                .and_then(|id| narf_interrupts::of_irq::of_irq_parse_one(blob, id, 0))
                .filter(|irq| narf_interrupts::of_irq::is_gic(blob, irq.controller))
                .and_then(|irq| narf_interrupts::of_irq::gic_spi(&irq));
            let mut path = String::new();
            for s in &f.segments {
                path.push('/');
                path.push_str(s);
            }
            Some(Pl031Node {
                path,
                base,
                size,
                bus_id: format!("{base:x}.{node_name}"),
                periphid: f.periphid,
                irq,
            })
        })
        .collect()
}

// ── Probe ──────────────────────────────────────────────────────────────

/// Why [`probe`] did not bind a node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// `devm_ioremap` failed (ENOMEM).
    Map,
    /// No PrimeCell id, or an id `pl031_ids` does not carry (ENODEV).
    NoDevice(u32),
    /// An ST derivative (not ported).
    StVariant(u32),
    /// No interrupt: no alarm to register.
    NoIrq,
    /// `request_irq` failed (its errno).
    Irq(i32),
    /// A PL031 is already bound.
    Busy,
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "{args}");
}

/// `pl031_probe` for `node`: map it, check its id, start the counter,
/// request its interrupt and register the alarm with the class core.
pub fn probe(node: &Pl031Node) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Err(ProbeError::Busy);
    }
    // SAFETY: the window is the PL031's `reg` as the devicetree describes
    // it; this probe is its only user.
    let claim = unsafe { narf_bus::claim_mmio(node.base, node.size, &node.bus_id) }
        .map_err(|_| ProbeError::Map)?;
    let io = Box::new(Mmio {
        va: claim.region().virt as usize,
    });
    let periphid = node
        .periphid
        .unwrap_or_else(|| read_periphid(&*io, node.size));
    match match_periphid(periphid) {
        Some(Variant::Arm) => {}
        Some(Variant::St) => return Err(ProbeError::StVariant(periphid)),
        None => return Err(ProbeError::NoDevice(periphid)),
    }
    let Some((intid, level)) = node.irq else {
        return Err(ProbeError::NoIrq);
    };
    let dev = TcbArc::new(Pl031::new(io, &node.bus_id));
    dev.enable_counter();
    // SAFETY: the GIC is up before the initcalls run, and the INTID is
    // where this node's interrupt resolves.
    let line = unsafe {
        narf_interrupts::shared_intx::SharedLine::get_spi(
            intid,
            narf_interrupts::shared_intx::Trigger {
                level,
                active_low: false,
            },
        )
    }
    .map_err(|e| ProbeError::Irq(e.errno()))?;
    let cookie = TcbArc::as_ptr(&dev) as u64;
    *BOUND.lock() = Some(dev.clone());
    let action = narf_interrupts::IrqAction {
        name: DRIVER_NAME,
        cookie,
        handler: pl031_interrupt,
        domain: narf_lib::id::DomainId::ACPI,
    };
    if let Err(e) = line.request_irq(action) {
        *BOUND.lock() = None;
        return Err(ProbeError::Irq(e.errno()));
    }
    claim.keep();
    dev.vector
        .store(u16::from(line.vector()) + 1, Ordering::Release);
    // `devm_pm_set_wake_irq` on a wakeup-enabled device.
    let _ = narf_interrupts::wake::enable_irq_wake(line.vector());
    *LINE.lock() = Some(line);
    rtc_class::register_hardware(dev.clone());
    log(format_args!(
        "{DRIVER_NAME} {}: registered as rtc0",
        node.bus_id
    ));
    // `rtc_hctosys`: rtc0's counter sets the system clock.
    narf_time::hctosys::rtc_hctosys(
        &format!("{DRIVER_NAME} {}", node.bus_id),
        Ok(i64::from(dev.read_time())),
    );
    Ok(())
}

/// The `rtc-pl031` initcall: bind the boot devicetree's first enabled
/// `arm,pl031` node. `false` when there is none or it does not bind.
pub fn init() -> bool {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let Some(phys) = narf_bus::boot_dtb() else {
        return false;
    };
    // SAFETY: the boot path reserved the DTB in RAM the direct map covers;
    // `discover` checks the header and bounds the slice by `totalsize`.
    let Some(blob) = (unsafe { fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }) else {
        return false;
    };
    let Some(node) = find_nodes(blob).into_iter().next() else {
        return false;
    };
    match probe(&node) {
        Ok(()) => true,
        Err(e) => {
            log(format_args!(
                "{DRIVER_NAME} {}: not bound: {e:?}",
                node.bus_id
            ));
            false
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "rtc_pl031_tests.rs"]
mod tests;
