// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PC CMOS RTC's alarm, registered with the RTC class core
//! ([`narf_filesystem::rtc_class`]) as `rtc0`'s hardware.
//!
//! Port of the alarm half of Linux drivers/rtc/rtc-cmos.c:
//! `cmos_wake_setup` (the FADT `DAY_ALRM` / `MON_ALRM` / `CENTURY`
//! indexes), `cmos_validate_alarm`, `cmos_set_alarm`,
//! `cmos_alarm_irq_enable`, `cmos_interrupt`, and the ACPI RTC fixed
//! event as the alarm interrupt (`rtc_wake_on`, `rtc_wake_off`,
//! `rtc_handler`).
//!
//! **Interrupt.** Linux takes the alarm on IRQ 8, or — `use_acpi_alarm`,
//! the default on Intel firmware from 2015 and AMD from 2021 when the FADT
//! does not set `FIXED_RTC` — on the ACPI RTC fixed event. NARF does not
//! route IRQ 8, so it always runs the `use_acpi_alarm` way: arming the
//! alarm sets `RTC_EN` in PM1 (after clearing `RTC_STS`); the SCI's RTC
//! status reaches [`rtc_handler`] through the platform event funnel
//! (`PlatformEvent::RtcAlarm`). The same enable bit is what wakes the
//! machine from s2idle (the SCI is in the s2idle wake set) and from S3, so
//! `rtcwake -m mem` / `-m freeze` work through `/sys/class/rtc/rtc0/
//! wakealarm` or `RTC_WKALM_SET`. A platform whose FADT sets `FIXED_RTC`
//! does not report the RTC in PM1; there the class core's own timer still
//! delivers the alarm while running.
//!
//! **Time base.** The class core keeps alarms in NARF wall-clock seconds;
//! the CMOS may run in UTC or local time, so an alarm is written at
//! `cmos_now + (alarm − wall_now)`.

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_arch::x86_64::rtc as cmos;
use narf_filesystem::devfs_rtc::rtc_time_from_unix;
use narf_filesystem::rtc_class::{self, errno::EINVAL, month_days, tm_to_time64, RtcHardware};
use narf_lib::sync::IrqSafeSpinLock;

const EIO: i32 = 5;
const ETIMEDOUT: i32 = 110;

/// `RTC_IRQF` and the `RTC_PF | RTC_AF | RTC_UF` flags of Status C.
const RTC_IRQF: u8 = 0x80;
const RTC_IRQ_FLAGS: u8 = 0x70;
/// `RTC_AIE` in Status B, and `RTC_AF` in Status C.
const RTC_AIE: u8 = 0x20;

/// `rtc_lock`: the CMOS index/data port pair.
static CMOS_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The CMOS RTC's alarm (`struct cmos_rtc`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmosRtc {
    /// CMOS index of the day-of-month alarm, 0 for none.
    pub day_alrm: u8,
    /// CMOS index of the month alarm, 0 for none.
    pub mon_alrm: u8,
    /// CMOS index of the century byte, 0 for none.
    pub century: u8,
    /// Whether the ACPI RTC event carries the alarm (an FADT exists).
    pub acpi_alarm: bool,
}

impl CmosRtc {
    /// `cmos_wake_setup`: the FADT's alarm and century indexes, dropping a
    /// month alarm without a day alarm ("bogus FADT month_alarm").
    pub fn from_fadt(day_alarm: u8, month_alarm: u8, century: u8) -> Self {
        let mon_alrm = if month_alarm != 0 && day_alarm == 0 {
            let _ = writeln!(
                narf_console::Writer,
                "rtc_cmos rtc_cmos: bogus FADT month_alarm ({month_alarm})"
            );
            0
        } else {
            month_alarm
        };
        Self {
            day_alrm: day_alarm,
            mon_alrm,
            century,
            acpi_alarm: true,
        }
    }

    /// `cmos_read_time` in seconds of the CMOS calendar.
    fn read_time(&self) -> Result<i64, i32> {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::read_now_fadt(self.century) }
            .map(|t| t.to_unix_seconds())
            .map_err(|_| EIO)
    }
}

/// `cmos_validate_alarm`: how far ahead the alarm registers reach — one
/// day with hour/minute/second alone, up to the same day next month with
/// the day alarm, next year with the month alarm too. `now` and `alarm`
/// are seconds in the CMOS calendar.
pub fn validate_alarm(day_alrm: u8, mon_alrm: u8, now: i64, alarm: i64) -> Result<(), i32> {
    let limit = if day_alrm == 0 {
        now + 24 * 60 * 60 - 1
    } else {
        let mut max = rtc_time_from_unix(now);
        if mon_alrm == 0 {
            if max.tm_mon == 11 {
                max.tm_mon = 0;
                max.tm_year += 1;
            } else {
                max.tm_mon += 1;
            }
        } else {
            max.tm_year += 1;
        }
        max.tm_mday = max
            .tm_mday
            .min(month_days(max.tm_mon, i64::from(max.tm_year) + 1900));
        tm_to_time64(&max) - 1
    };
    if alarm > limit {
        return Err(EINVAL);
    }
    Ok(())
}

/// The alarm registers for CMOS-calendar second `at`.
pub fn alarm_regs(at: i64) -> cmos::AlarmRegs {
    let tm = rtc_time_from_unix(at);
    cmos::AlarmRegs {
        second: Some(tm.tm_sec as u8),
        minute: Some(tm.tm_min as u8),
        hour: Some(tm.tm_hour as u8),
        mday: Some(tm.tm_mday as u8),
        month: Some((tm.tm_mon + 1) as u8),
    }
}

/// `rtc_wake_on`: clear, then enable, the ACPI RTC event.
fn wake_on() {
    narf_acpi::events::clear_fixed_event(narf_acpi::events::ACPI_EVENT_RTC);
    narf_acpi::events::set_fixed_event_enabled(narf_acpi::events::ACPI_EVENT_RTC, true);
}

/// `rtc_wake_off`.
fn wake_off() {
    narf_acpi::events::set_fixed_event_enabled(narf_acpi::events::ACPI_EVENT_RTC, false);
}

impl RtcHardware for CmosRtc {
    fn driver_name(&self) -> &str {
        "rtc_cmos"
    }

    /// LINUX-GAP: on ACPI machines Linux binds the PNP0B00 device and
    /// names it `00:0N`; NARF has no PNP bus, so this is the name of the
    /// fallback platform device (`add_rtc_cmos`).
    fn device_name(&self) -> &str {
        "rtc_cmos"
    }

    /// `cmos_set_alarm`.
    fn set_alarm(&self, at: i64, now: i64, enabled: bool) -> Result<(), i32> {
        let cmos_now = self.read_time()?;
        let target = cmos_now + (at - now);
        validate_alarm(self.day_alrm, self.mon_alrm, cmos_now, target)?;
        {
            let _g = CMOS_LOCK.lock();
            // SAFETY: CMOS_LOCK serialises the index/data ports.
            unsafe {
                cmos::write_alarm(&alarm_regs(target), self.day_alrm, self.mon_alrm, enabled)
            }
            .map_err(|_| ETIMEDOUT)?;
        }
        // `cmos_irq_disable(RTC_AIE)` then, when enabled,
        // `cmos_irq_enable(RTC_AIE)`, each with the ACPI event.
        if self.acpi_alarm {
            if enabled {
                wake_on();
            } else {
                wake_off();
            }
        }
        Ok(())
    }

    /// `cmos_alarm_irq_enable`.
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32> {
        {
            let _g = CMOS_LOCK.lock();
            // SAFETY: CMOS_LOCK serialises the index/data ports.
            unsafe { cmos::set_alarm_irq(enabled) };
        }
        if self.acpi_alarm {
            if enabled {
                wake_on();
            } else {
                wake_off();
            }
        }
        Ok(())
    }

    /// `device_init_wakeup(dev, true)`: "RTC always wakes from S1/S2/S3".
    fn can_wake(&self) -> bool {
        self.acpi_alarm
    }

    /// rtc-cmos resets the periodic rate to 1024 Hz.
    fn default_irq_freq(&self) -> u32 {
        1024
    }
}

/// `cmos_interrupt`: read (clear) Status C, keep the flags whose
/// interrupt is enabled, make a fired alarm one-shot (AIE off), and run
/// the class core's timer work for any interrupt.
pub fn cmos_interrupt() -> u8 {
    let irqstat = {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe {
            let flags = cmos::ack_irq_flags();
            let irqstat = flags & (cmos::irq_enables() | RTC_IRQF);
            if irqstat & RTC_AIE != 0 {
                cmos::set_alarm_irq(false);
            }
            irqstat
        }
    };
    if irqstat & RTC_IRQF != 0 && irqstat & RTC_IRQ_FLAGS != 0 {
        rtc_class::hw_alarm_irq();
    }
    irqstat
}

/// `rtc_handler`, the ACPI RTC event: quiesce the event before the timer
/// work can arm the next alarm, then take the interrupt.
pub fn rtc_handler() {
    narf_acpi::events::clear_fixed_event(narf_acpi::events::ACPI_EVENT_RTC);
    wake_off();
    cmos_interrupt();
}

/// Probe: an FADT that does not say "no CMOS RTC", and a clock that
/// answers. Turns off whatever interrupts firmware left on, subscribes to
/// the RTC event and registers the alarm with the class core.
pub fn init() -> bool {
    // Without an FADT there is no ACPI RTC event, and IRQ 8 is not routed:
    // no alarm interrupt (Linux clears RTC_FEATURE_ALARM without an IRQ).
    let Some(fadt) = narf_acpi::fadt_pm() else {
        return false;
    };
    // `x86_platform.legacy.rtc` from IAPC_BOOT_ARCH.
    if fadt.no_cmos_rtc {
        return false;
    }
    let rtc = CmosRtc::from_fadt(fadt.day_alarm, fadt.month_alarm, fadt.century);
    if rtc.read_time().is_err() {
        return false;
    }
    {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::disable_irqs() };
    }
    wake_off();
    crate::ec::subscribe_platform_event(|event| {
        if event == crate::ec::PlatformEvent::RtcAlarm {
            rtc_handler();
        }
    });
    rtc_class::register_hardware(Arc::new(rtc));
    // `rtc_hctosys`: rtc0's time sets the system clock (again: the boot
    // path's CMOS anchor is the persistent clock, not hctosys).
    narf_time::hctosys::rtc_hctosys("rtc_cmos rtc_cmos", rtc.read_time());
    if fadt.fixed_rtc {
        let _ = writeln!(
            narf_console::Writer,
            "rtc_cmos rtc_cmos: RTC can wake from S4"
        );
    }
    true
}

#[cfg(feature = "kernel-test")]
#[path = "rtc_cmos_tests.rs"]
mod tests;
