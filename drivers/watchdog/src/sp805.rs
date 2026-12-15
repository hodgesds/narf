// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/watchdog/sp805_wdt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/watchdog/sp805_wdt.c
// Modified for NARF. Attribution updated 2026-12-14.

//! ARM PrimeCell SP805 watchdog register model.
//!
//! #1057 / #3755 remainder, following the SBSA GWDT model in
//! [`crate::sbsa`]: pure functions computing the exact register
//! writes Linux's `sp805_wdt.c` performs. Probe wiring (DT
//! `arm,sp805` -> class registration, clock acquisition, IRQ for
//! the first-stage interrupt) is the follow-on slice; nothing
//! here touches MMIO yet.
//!
//! ## Register map (pinned to `sp805_wdt.c` / ARM DDI 0270)
//!
//! | Register   | Offset | Notes |
//! |------------|--------|-------|
//! | WDTLOAD    | 0x000  | reload value, in watchdog clock ticks |
//! | WDTVALUE   | 0x004  | current counter value (read-only) |
//! | WDTCONTROL | 0x008  | INTEN bit0, RESEN bit1 |
//! | WDTINTCLR  | 0x00C  | write any value to clear interrupt + reload |
//! | WDTRIS     | 0x010  | raw interrupt status |
//! | WDTMIS     | 0x014  | masked interrupt status |
//! | WDTLOCK    | 0xC00  | write [`UNLOCK_MAGIC`] to unlock, 0 to lock |
//! | PeriphID0  | 0xFE0  | part number low byte (0x05) |
//! | PeriphID1  | 0xFE4  | part number high nibble (0x8) |
//!
//! Two-stage semantics: when the counter reaches zero the
//! interrupt asserts (first stage) and the counter reloads; if
//! the interrupt is not cleared before it reaches zero again and
//! RESEN is set, the system resets (second stage). Linux
//! programs `WDTLOAD = timeout * clk_rate` and enables both
//! INTEN and RESEN on start, so the programmed timeout is the
//! first-stage period.

use crate::class::WatchdogError;

/// DT compatible this driver will claim when probe wiring lands.
pub const DT_COMPATIBLE: [&str; 1] = ["arm,sp805"];

/// WDTLOAD: reload value.
pub const WDTLOAD: u64 = 0x000;
/// WDTVALUE: current counter value.
pub const WDTVALUE: u64 = 0x004;
/// WDTCONTROL: INTEN/RESEN.
pub const WDTCONTROL: u64 = 0x008;
/// WDTINTCLR: interrupt clear + reload.
pub const WDTINTCLR: u64 = 0x00C;
/// WDTRIS: raw interrupt status.
pub const WDTRIS: u64 = 0x010;
/// WDTMIS: masked interrupt status.
pub const WDTMIS: u64 = 0x014;
/// WDTLOCK: lock register.
pub const WDTLOCK: u64 = 0xC00;
/// PeriphID0.
pub const PERIPHID0: u64 = 0xFE0;
/// PeriphID1.
pub const PERIPHID1: u64 = 0xFE4;

/// `WDTCONTROL_INTEN` — interrupt enable (first stage).
pub const CONTROL_INTEN: u32 = 1 << 0;
/// `WDTCONTROL_RESEN` — reset enable (second stage).
pub const CONTROL_RESEN: u32 = 1 << 1;

/// `WDTLOCK` unlock value (`0x1ACCE551` in `sp805_wdt.c`).
pub const UNLOCK_MAGIC: u32 = 0x1ACC_E551;
/// Writing this to WDTLOCK re-locks the register block.
pub const LOCK_VALUE: u32 = 0;

/// SP805 part number as split across PeriphID0/PeriphID1:
/// PID0 = 0x05, PID1 low nibble = 0x8 (part 0x805).
pub const PART_NUMBER: u32 = 0x805;

/// One register write the wiring slice must perform, in order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegWrite {
    pub offset: u64,
    pub value: u32,
}

/// Decode the part number from PeriphID0/PeriphID1 samples.
/// Returns `true` only for the SP805 part number; the wiring
/// slice must refuse to bind anything else (PrimeCell ID check).
pub fn is_sp805(periphid0: u32, periphid1: u32) -> bool {
    let part = (periphid0 & 0xFF) | ((periphid1 & 0xF) << 8);
    part == PART_NUMBER
}

/// SP805 model state: clock rate + programmed timeout, mirroring
/// what `sp805_wdt.c` keeps in `struct sp805_wdt`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Sp805 {
    /// Watchdog clock rate in Hz.
    pub clk_hz: u64,
    /// Programmed first-stage timeout in seconds (0 = never armed).
    pub timeout_secs: u32,
    /// WDTLOAD value for `timeout_secs`.
    pub load: u32,
}

impl Sp805 {
    /// `clk_hz == 0` is refused: every timeout computation
    /// multiplies by it and Linux fails probe without a clock.
    pub fn new(clk_hz: u64) -> Option<Self> {
        if clk_hz == 0 {
            return None;
        }
        Some(Self {
            clk_hz,
            timeout_secs: 0,
            load: 0,
        })
    }

    /// Largest first-stage timeout whose load fits WDTLOAD.
    pub fn max_timeout_secs(&self) -> u64 {
        u64::from(u32::MAX) / self.clk_hz
    }

    /// `sp805_wdt_set_timeout`: load = timeout * clk_rate,
    /// refused when it is 0 or overflows the 32-bit WDTLOAD.
    /// Returns the unlock + WDTLOAD + re-lock write sequence
    /// Linux performs around every register update.
    pub fn set_timeout(&mut self, secs: u32) -> Result<[RegWrite; 3], WatchdogError> {
        let load = u64::from(secs) * self.clk_hz;
        if secs == 0 || load == 0 || load > u64::from(u32::MAX) {
            return Err(WatchdogError::InvalidTimeout);
        }
        self.timeout_secs = secs;
        self.load = load as u32;
        Ok([
            RegWrite {
                offset: WDTLOCK,
                value: UNLOCK_MAGIC,
            },
            RegWrite {
                offset: WDTLOAD,
                value: self.load,
            },
            RegWrite {
                offset: WDTLOCK,
                value: LOCK_VALUE,
            },
        ])
    }

    /// `sp805_wdt_start`: unlock, load, enable INTEN|RESEN,
    /// re-lock. Refused until a timeout has been programmed —
    /// starting with WDTLOAD = 0 would interrupt immediately.
    pub fn start(&self) -> Result<[RegWrite; 4], WatchdogError> {
        if self.load == 0 {
            return Err(WatchdogError::InvalidTimeout);
        }
        Ok([
            RegWrite {
                offset: WDTLOCK,
                value: UNLOCK_MAGIC,
            },
            RegWrite {
                offset: WDTLOAD,
                value: self.load,
            },
            RegWrite {
                offset: WDTCONTROL,
                value: CONTROL_INTEN | CONTROL_RESEN,
            },
            RegWrite {
                offset: WDTLOCK,
                value: LOCK_VALUE,
            },
        ])
    }

    /// `sp805_wdt_stop`: unlock, clear WDTCONTROL, re-lock.
    pub fn stop(&self) -> [RegWrite; 3] {
        [
            RegWrite {
                offset: WDTLOCK,
                value: UNLOCK_MAGIC,
            },
            RegWrite {
                offset: WDTCONTROL,
                value: 0,
            },
            RegWrite {
                offset: WDTLOCK,
                value: LOCK_VALUE,
            },
        ]
    }

    /// `sp805_wdt_keepalive` / ping: writing WDTINTCLR clears
    /// the first-stage interrupt and reloads the counter. Linux
    /// writes 1; any value works.
    pub fn pet(&self) -> [RegWrite; 3] {
        [
            RegWrite {
                offset: WDTLOCK,
                value: UNLOCK_MAGIC,
            },
            RegWrite {
                offset: WDTINTCLR,
                value: 1,
            },
            RegWrite {
                offset: WDTLOCK,
                value: LOCK_VALUE,
            },
        ]
    }

    /// Seconds left in the current stage from a WDTVALUE sample.
    pub fn timeleft_secs(&self, wdtvalue: u32) -> u64 {
        u64::from(wdtvalue) / self.clk_hz
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_sp805_register_map() -> TestResult {
        if WDTLOAD != 0x000
            || WDTVALUE != 0x004
            || WDTCONTROL != 0x008
            || WDTINTCLR != 0x00C
            || WDTRIS != 0x010
            || WDTMIS != 0x014
            || WDTLOCK != 0xC00
            || CONTROL_INTEN != 1
            || CONTROL_RESEN != 2
            || UNLOCK_MAGIC != 0x1ACC_E551
        {
            return TestResult::Fail("SP805 register map differs from sp805_wdt.c");
        }
        if !is_sp805(0x05, 0x08) || is_sp805(0x05, 0x09) || is_sp805(0x00, 0x08) {
            return TestResult::Fail("SP805 PeriphID part-number decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sp805_register_map);

    fn smoke_sp805_timeout_programming() -> TestResult {
        // 1 MHz watchdog clock: 60 s -> load 60,000,000.
        let mut w = match Sp805::new(1_000_000) {
            Some(w) => w,
            None => return TestResult::Fail("SP805 model refused 1MHz"),
        };
        if w.start().is_ok() {
            return TestResult::Fail("SP805 start before set_timeout accepted");
        }
        let writes = match w.set_timeout(60) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("60s SP805 timeout refused"),
        };
        if writes[0].offset != WDTLOCK
            || writes[0].value != UNLOCK_MAGIC
            || writes[1].offset != WDTLOAD
            || writes[1].value != 60_000_000
            || writes[2].offset != WDTLOCK
            || writes[2].value != LOCK_VALUE
            || w.timeout_secs != 60
        {
            return TestResult::Fail("SP805 set_timeout write sequence wrong");
        }
        // max = floor((2^32-1)/1MHz) = 4294 s.
        if w.max_timeout_secs() != 4294
            || w.set_timeout(4295).is_ok()
            || w.set_timeout(0).is_ok()
            || Sp805::new(0).is_some()
        {
            return TestResult::Fail("SP805 timeout bounds wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sp805_timeout_programming);

    fn smoke_sp805_start_stop_pet() -> TestResult {
        let mut w = match Sp805::new(32_768) {
            Some(w) => w,
            None => return TestResult::Fail("SP805 model refused 32kHz"),
        };
        if w.set_timeout(10).is_err() {
            return TestResult::Fail("10s SP805 timeout refused");
        }
        let start = match w.start() {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("SP805 start refused after timeout"),
        };
        if start[1].value != 327_680
            || start[2].offset != WDTCONTROL
            || start[2].value != (CONTROL_INTEN | CONTROL_RESEN)
        {
            return TestResult::Fail("SP805 start sequence wrong");
        }
        if w.stop()[1].offset != WDTCONTROL
            || w.stop()[1].value != 0
            || w.pet()[1].offset != WDTINTCLR
        {
            return TestResult::Fail("SP805 stop/pet sequence wrong");
        }
        if w.timeleft_secs(327_680) != 10 || w.timeleft_secs(0) != 0 {
            return TestResult::Fail("SP805 timeleft wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sp805_start_stop_pet);
}
