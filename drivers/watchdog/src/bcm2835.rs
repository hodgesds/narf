// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/watchdog/bcm2835_wdt.c (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/watchdog/bcm2835_wdt.c
//   Original authors: Lubomir Rintel
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom BCM2835 PM watchdog (`bcm2835_wdt.c`), the Pi 4
//! watchdog inside the PM block.
//!
//! Linux binds this through the PM MFD: the DT node
//! `watchdog@7e100000` carries `compatible = "brcm,bcm2711-pm",
//! "brcm,bcm2835-pm-wdt"` (older trees: `"brcm,bcm2835-pm",
//! "brcm,bcm2835-pm-wdt"`), `reg = <0x7e100000 0x114>, ...`, and
//! the watchdog child gets the first window as its base. NARF has
//! no PM MFD / power-domain driver, so this driver claims the
//! node by the watchdog compatible only (`brcm,bcm2835-pm-wdt`)
//! and uses `reg[0]`. Claiming `brcm,bcm2711-pm` /
//! `brcm,bcm2835-pm` would squat on the future power-domain /
//! reset driver; the bus DT-match binds a node at most once, so
//! that driver will need the node split or a shared PM owner —
//! flagged here rather than silently pre-empted.
//!
//! ## Register map (pinned to `bcm2835_wdt.c`)
//!
//! | Register | Offset | Pinned fact |
//! |----------|--------|-------------|
//! | PM_RSTC  | +0x1c  | WRCFG bits 5:4; FULL_RESET = 0x20; RESET = 0x102 |
//! | PM_RSTS  | +0x20  | firmware partition / halt signalling (not touched) |
//! | PM_WDOG  | +0x24  | TIME_SET mask 0x000f_ffff; ticks = secs << 16 |
//!
//! Every write carries `PM_PASSWORD` (0x5a00_0000) in the top
//! byte. Start: write WDOG timeout, then RSTC with WRCFG cleared
//! to FULL_RESET. Stop: write RSTC = PASSWORD | RESET. Running:
//! RSTC & FULL_RESET. Time left: (WDOG & TIME_SET) >> 16. Timeout
//! range is Linux's: min 1 s, max `0x000f_ffff >> 16` = 15 s.
//! Pet is start again with the programmed timeout (Linux's
//! keepalive ping reaches the same start path).
//!
//! ## Deliberate omissions
//!
//! - Restart / power-off handlers: Linux registers both on this
//!   block (10-tick WDOG + FULL_RESET; RSTS halt partition
//!   0x555). NARF's reboot/power-off wiring is not this slice;
//!   the watchdog trait has no restart operation. Noted as
//!   remainder, not half-wired.
//! - `timeout-sec` DT property / heartbeat parameter: the class
//!   trait arms explicitly via `set_timeout`; probe does not arm.
//!   A watchdog the firmware left running is kept alive by
//!   [`crate::dev`] until userspace opens it.
//! - PM clocks / power domains: no clock framework (#1052).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::class::{WatchdogDevice, WatchdogError, WatchdogInfo, WatchdogStatus};

/// The watchdog compatible this driver claims (see module docs
/// for why the PM compatibles are not claimed).
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2835-pm-wdt"];

const PM_RSTC: u64 = 0x1c;
const PM_WDOG: u64 = 0x24;
const PM_PASSWORD: u32 = 0x5a00_0000;
const PM_WDOG_TIME_SET: u32 = 0x000f_ffff;
const PM_RSTC_WRCFG_CLR: u32 = 0xffff_ffcf;
const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x20;
const PM_RSTC_RESET: u32 = 0x102;

/// Linux `min_timeout` / `max_timeout` for this block, seconds.
pub const MIN_TIMEOUT_SECS: u32 = 1;
pub const MAX_TIMEOUT_SECS: u32 = PM_WDOG_TIME_SET >> 16;

/// One parsed DT watchdog node, `reg[0]` translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtWatchdog {
    pub reg: u64,
    pub reg_size: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Parse the watchdog node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtWatchdog, DtError> {
    let mut found: Option<Result<DtWatchdog, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || path_string(node_path) != path {
            return;
        }
        found = Some(parse_props(props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtWatchdog, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                if fdt::compatible_matches(value, DT_COMPATIBLE[0]) {
                    ours = true;
                }
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    // The window must cover PM_WDOG (+0x24, 4 bytes).
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= PM_WDOG + 4)
        .ok_or(DtError::BadReg)?;
    Ok(DtWatchdog { reg, reg_size })
}

/// 32-bit MMIO backend. Production is the ioremapped window; the
/// fixture is a register model.
pub trait Mmio32: Send + Sync + core::fmt::Debug {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// Production backend over an ioremapped DT window.
#[derive(Debug)]
pub struct RealMmio {
    region: narf_bus::MmioRegion,
}

impl RealMmio {
    /// # Safety
    /// `region` must be this watchdog's exclusively-owned PM
    /// window, as described by its DT node.
    pub unsafe fn new(region: narf_bus::MmioRegion) -> Self {
        Self { region }
    }
}

impl Mmio32 for RealMmio {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: offsets are PM_RSTC/PM_WDOG, inside the window
        // parse_node validated; the probe owns the node
        // exclusively (bus DT-match binds it at most once).
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: same ownership; writes carry PM_PASSWORD as
        // Linux's do.
        unsafe { self.region.write32(offset, value) }
    }
}

/// The PM watchdog device. `timeout` remembers the last armed
/// value for `pet` (Linux keeps it in `wdog->timeout`).
#[derive(Debug)]
pub struct Bcm2835Watchdog<I: Mmio32> {
    io: I,
    timeout: IrqSafeSpinLock<Option<u32>>,
}

impl<I: Mmio32> Bcm2835Watchdog<I> {
    pub fn new(io: I) -> Self {
        Self {
            io,
            timeout: IrqSafeSpinLock::new(None),
        }
    }

    /// Linux `bcm2835_wdt_start`.
    fn start(&self, secs: u32) {
        self.io
            .write32(PM_WDOG, PM_PASSWORD | ((secs << 16) & PM_WDOG_TIME_SET));
        let cur = self.io.read32(PM_RSTC);
        self.io.write32(
            PM_RSTC,
            PM_PASSWORD | (cur & PM_RSTC_WRCFG_CLR) | PM_RSTC_WRCFG_FULL_RESET,
        );
    }

    fn is_running(&self) -> bool {
        self.io.read32(PM_RSTC) & PM_RSTC_WRCFG_FULL_RESET != 0
    }
}

impl<I: Mmio32> WatchdogDevice for Bcm2835Watchdog<I> {
    fn name(&self) -> &str {
        "bcm2835-wdt"
    }

    fn set_timeout(&self, secs: u32) -> Result<(), WatchdogError> {
        if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&secs) {
            return Err(WatchdogError::InvalidTimeout);
        }
        *self.timeout.lock() = Some(secs);
        self.start(secs);
        Ok(())
    }

    fn pet(&self) {
        // Linux's keepalive ping re-runs start with the
        // programmed timeout. Never armed: nothing to reload,
        // and arming here would invent a timeout.
        let secs = *self.timeout.lock();
        if let Some(secs) = secs {
            self.start(secs);
        }
    }

    fn stop(&self) {
        // Linux `bcm2835_wdt_stop`.
        self.io.write32(PM_RSTC, PM_PASSWORD | PM_RSTC_RESET);
        *self.timeout.lock() = None;
    }

    fn info(&self) -> WatchdogInfo {
        WatchdogInfo {
            min_timeout: MIN_TIMEOUT_SECS,
            max_timeout: MAX_TIMEOUT_SECS,
            timeout: MAX_TIMEOUT_SECS,
            timeleft: true,
            ..WatchdogInfo::new("Broadcom BCM2835 Watchdog timer")
        }
    }

    fn status(&self) -> WatchdogStatus {
        let armed = self.is_running();
        WatchdogStatus {
            armed,
            // The PM block has no first/second-timeout latches in
            // the Linux driver: expiry is a full reset.
            timed_out: false,
            second_timeout: false,
            timeleft_secs: if armed {
                (self.io.read32(PM_WDOG) & PM_WDOG_TIME_SET) >> 16
            } else {
                0
            },
            // Expiry always full-resets (WRCFG_FULL_RESET is what
            // start programs); there is no NO_REBOOT-style gate
            // this driver leaves uncontrolled.
            no_reboot_control: false,
        }
    }
}

/// Register the DT match. Called from the watchdog crate's
/// `watchdog-bcm2835` `Stage::Subsys` initcall; the
/// `Stage::Device` `probe_all_dt` walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-wdt",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let dt = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(dt.reg, dt.reg_size, narf_memory::ioremap::MmioAttrs::Device)
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(dt.reg),
        virt: region.va(),
        len: dt.reg_size,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    // SAFETY: mmio is the exclusively-claimed window above.
    let dev = Arc::new(Bcm2835Watchdog::new(unsafe { RealMmio::new(mmio) }));
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-wdt: {} @ {:#x} (running: {})",
        path,
        dt.reg,
        dev.is_running(),
    );
    crate::class::register_watchdog(dev);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_tests.rs"]
mod tests;
