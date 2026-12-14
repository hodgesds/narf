// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/watchdog/sbsa_gwdt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/watchdog/sbsa_gwdt.c
//   Original authors: Fu Wei, Suravee Suthikulpanit, Al Stone, Timur Tabi
// Modified for NARF. Attribution updated 2026-12-14.

//! ARM SBSA Generic Watchdog (GWDT) register model.
//!
//! #1057 remainder: the watchdog class has iTCO (WDDT) and BCM2835
//! PM providers, but no SBSA GWDT and no SP805 — the two ARM
//! server/embedded standards. This slice is the SBSA register
//! model as pure functions: given the counter frequency, the IDR
//! version and a system-counter sample, it computes the exact
//! register writes Linux's `sbsa_gwdt.c` performs. Probe wiring
//! (ACPI GTDT / DT `arm,sbsa-gwdt` frames -> class registration)
//! and SP805 are the follow-on slices in #3755; nothing here
//! touches MMIO yet.
//!
//! ## Register map (pinned to `sbsa_gwdt.c`)
//!
//! | Frame   | Register | Offset | Notes |
//! |---------|----------|--------|-------|
//! | refresh | WRR      | 0x000  | write 0 to pet |
//! | control | WCS      | 0x000  | EN bit0, WS0 bit1, WS1 bit2 |
//! | control | WOR      | 0x008  | stage offset, in counter ticks |
//! | control | WCV      | 0x010  | compare value (64-bit) |
//! | both    | W_IIDR   | 0xFCC  | implementer id |
//! | both    | W_IDR    | 0xFD0  | version in bits 19:16 |
//!
//! Two-stage semantics (Linux header comment): each stage lasts
//! WOR ticks; WS0 is the alert interrupt, WS1 the reset. In
//! single-stage mode WS0 is ignored, so the timeout to reset is
//! `2 * WOR`; in two-stage mode the (pre)timeout is `WOR`.
//! Version 0 WOR is 32 bits; version 1 (BSA 1.0) widens it to 48.

use crate::class::WatchdogError;

/// DT compatible this driver will claim when probe wiring lands.
pub const DT_COMPATIBLE: [&str; 1] = ["arm,sbsa-gwdt"];

/// Refresh frame: Watchdog Refresh Register.
pub const WRR: u64 = 0x000;
/// Control frame: Watchdog Control and Status Register.
pub const WCS: u64 = 0x000;
/// Control frame: Watchdog Offset Register.
pub const WOR: u64 = 0x008;
/// Control frame: Watchdog Compare Value Register.
pub const WCV: u64 = 0x010;
/// Refresh/control frame: Implementer Identification Register.
pub const W_IIDR: u64 = 0xFCC;
/// Refresh/control frame: Identification Register.
pub const W_IDR: u64 = 0xFD0;

/// `SBSA_GWDT_WCS_EN`.
pub const WCS_EN: u32 = 1 << 0;
/// `SBSA_GWDT_WCS_WS0` — first-stage (alert) status.
pub const WCS_WS0: u32 = 1 << 1;
/// `SBSA_GWDT_WCS_WS1` — second-stage (reset) status.
pub const WCS_WS1: u32 = 1 << 2;

/// `SBSA_GWDT_VERSION_MASK` / `SBSA_GWDT_VERSION_SHIFT` in W_IDR.
pub const IDR_VERSION_MASK: u32 = 0xF;
pub const IDR_VERSION_SHIFT: u32 = 16;

/// Which frame a register write targets. The frames are separate
/// MMIO windows (refresh is typically accessible from a lower
/// privilege level than control).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Refresh,
    Control,
}

/// One register write the wiring slice must perform, in order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegWrite {
    pub frame: Frame,
    pub offset: u64,
    pub value: u64,
}

/// SBSA GWDT model state: everything `sbsa_gwdt.c` keeps in
/// `struct sbsa_gwdt` that affects register programming.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SbsaGwdt {
    /// W_IDR version (0 = 32-bit WOR, >=1 = 48-bit WOR).
    pub version: u32,
    /// System counter frequency in Hz (`arch_timer_get_cntfrq`).
    pub freq_hz: u64,
    /// Two-stage mode: WS0 alert at `timeout`, reset one stage
    /// later. Single-stage: reset at `timeout`, WS0 ignored.
    pub two_stage: bool,
    /// Programmed timeout in seconds (0 = never armed).
    pub timeout_secs: u32,
}

impl SbsaGwdt {
    /// Build from a W_IDR sample and the counter frequency.
    /// `freq_hz == 0` is refused: every timeout computation
    /// divides by it (Linux fails probe when cntfrq is 0).
    pub fn new(idr: u32, freq_hz: u64, two_stage: bool) -> Option<Self> {
        if freq_hz == 0 {
            return None;
        }
        Some(Self {
            version: (idr >> IDR_VERSION_SHIFT) & IDR_VERSION_MASK,
            freq_hz,
            two_stage,
            timeout_secs: 0,
        })
    }

    /// WOR width in bits for this version.
    pub fn wor_bits(&self) -> u32 {
        if self.version == 0 {
            32
        } else {
            48
        }
    }

    /// Largest timeout in seconds whose WOR fits the register:
    /// single-stage halves the tick count per stage.
    pub fn max_timeout_secs(&self) -> u64 {
        let max_wor = (1u64 << self.wor_bits()) - 1;
        let ticks = if self.two_stage {
            max_wor
        } else {
            max_wor.saturating_mul(2)
        };
        ticks / self.freq_hz
    }

    /// `sbsa_gwdt_set_timeout`: WOR = timeout ticks per stage,
    /// WCV = now + WOR. Returns the two control-frame writes.
    pub fn set_timeout(
        &mut self,
        secs: u32,
        now_counter: u64,
    ) -> Result<[RegWrite; 2], WatchdogError> {
        if secs == 0 || u64::from(secs) > self.max_timeout_secs() {
            return Err(WatchdogError::InvalidTimeout);
        }
        let ticks = u64::from(secs) * self.freq_hz;
        let wor = if self.two_stage { ticks } else { ticks / 2 };
        if wor == 0 {
            return Err(WatchdogError::InvalidTimeout);
        }
        self.timeout_secs = secs;
        Ok([
            RegWrite {
                frame: Frame::Control,
                offset: WOR,
                value: wor,
            },
            RegWrite {
                frame: Frame::Control,
                offset: WCV,
                value: now_counter.wrapping_add(wor),
            },
        ])
    }

    /// `sbsa_gwdt_start`: writing WCS with EN set also refreshes.
    pub fn start(&self) -> RegWrite {
        RegWrite {
            frame: Frame::Control,
            offset: WCS,
            value: u64::from(WCS_EN),
        }
    }

    /// `sbsa_gwdt_stop`: clear EN (WS0/WS1 status bits are
    /// written back as 0, which does not clear latched status on
    /// SBSA hardware — Linux writes plain 0 too).
    pub fn stop(&self) -> RegWrite {
        RegWrite {
            frame: Frame::Control,
            offset: WCS,
            value: 0,
        }
    }

    /// `sbsa_gwdt_keepalive`: write 0 to the refresh frame's WRR.
    pub fn pet(&self) -> RegWrite {
        RegWrite {
            frame: Frame::Refresh,
            offset: WRR,
            value: 0,
        }
    }

    /// `sbsa_gwdt_get_timeleft`: `WOR + (WCV - now)` ticks while
    /// in the first stage; once WCV has passed, the remaining
    /// second stage is `WOR - (now - WCV)`. Saturates at 0.
    pub fn timeleft_secs(&self, wor: u64, wcv: u64, now_counter: u64) -> u64 {
        let ticks = if now_counter < wcv {
            wor.saturating_add(wcv - now_counter)
        } else {
            wor.saturating_sub(now_counter - wcv)
        };
        // Single-stage callers asked for the full 2*WOR span; the
        // formula above already spans both stages.
        ticks / self.freq_hz
    }
}

/// Decoded WCS status bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WcsStatus {
    pub enabled: bool,
    pub ws0: bool,
    pub ws1: bool,
}

/// Decode a WCS sample.
pub fn decode_wcs(wcs: u32) -> WcsStatus {
    WcsStatus {
        enabled: wcs & WCS_EN != 0,
        ws0: wcs & WCS_WS0 != 0,
        ws1: wcs & WCS_WS1 != 0,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_sbsa_register_map() -> TestResult {
        if WRR != 0x000
            || WCS != 0x000
            || WOR != 0x008
            || WCV != 0x010
            || W_IIDR != 0xFCC
            || W_IDR != 0xFD0
            || WCS_EN != 1
            || WCS_WS0 != 2
            || WCS_WS1 != 4
        {
            return TestResult::Fail("SBSA GWDT register map differs from sbsa_gwdt.c");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sbsa_register_map);

    fn smoke_sbsa_timeout_programming() -> TestResult {
        // 24 MHz counter (typical arch timer), version 0, single-stage:
        // 10 s timeout -> WOR = 5 s of ticks, WCV = now + WOR.
        let mut w = match SbsaGwdt::new(0, 24_000_000, false) {
            Some(w) => w,
            None => return TestResult::Fail("SBSA model refused 24MHz v0"),
        };
        if w.wor_bits() != 32 {
            return TestResult::Fail("v0 WOR must be 32-bit");
        }
        let writes = match w.set_timeout(10, 1_000_000) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("10s SBSA timeout refused"),
        };
        if writes[0].offset != WOR
            || writes[0].value != 120_000_000
            || writes[1].offset != WCV
            || writes[1].value != 121_000_000
            || w.timeout_secs != 10
        {
            return TestResult::Fail("single-stage WOR/WCV programming wrong");
        }
        // Two-stage: WOR carries the full timeout.
        let mut w2 = match SbsaGwdt::new(1 << IDR_VERSION_SHIFT, 24_000_000, true) {
            Some(w) => w,
            None => return TestResult::Fail("SBSA model refused v1"),
        };
        if w2.version != 1 || w2.wor_bits() != 48 {
            return TestResult::Fail("v1 WOR must be 48-bit");
        }
        match w2.set_timeout(10, 0) {
            Ok(v) if v[0].value == 240_000_000 => {}
            _ => return TestResult::Fail("two-stage WOR programming wrong"),
        }
        if w.set_timeout(0, 0).is_ok() || SbsaGwdt::new(0, 0, false).is_some() {
            return TestResult::Fail("zero timeout/freq accepted");
        }
        // v0 single-stage max: 2*(2^32-1)/24MHz = 357 s.
        if w.max_timeout_secs() != 357 || w.set_timeout(358, 0).is_ok() {
            return TestResult::Fail("SBSA max timeout bound wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sbsa_timeout_programming);

    fn smoke_sbsa_pet_start_stop_timeleft() -> TestResult {
        let w = match SbsaGwdt::new(0, 1_000_000, false) {
            Some(w) => w,
            None => return TestResult::Fail("SBSA model refused 1MHz"),
        };
        if w.pet().frame != Frame::Refresh
            || w.pet().offset != WRR
            || w.start().value != u64::from(WCS_EN)
            || w.stop().value != 0
        {
            return TestResult::Fail("SBSA pet/start/stop writes wrong");
        }
        // WOR=5s ticks, WCV at t=5s: at t=0 timeleft spans both
        // stages (10 s); at t=7s, 3 s of stage two remain.
        if w.timeleft_secs(5_000_000, 5_000_000, 0) != 10
            || w.timeleft_secs(5_000_000, 5_000_000, 7_000_000) != 3
            || w.timeleft_secs(5_000_000, 5_000_000, 99_000_000) != 0
        {
            return TestResult::Fail("SBSA timeleft computation wrong");
        }
        let st = decode_wcs(WCS_EN | WCS_WS0);
        if !st.enabled || !st.ws0 || st.ws1 {
            return TestResult::Fail("WCS decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/watchdog", smoke_sbsa_pet_start_stop_timeleft);
}
