// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/watchdog.c (watchdog_sysctls and the boot
// parameters)

//! The settings of the lockup detectors: Linux's boot parameters, and the
//! `/proc/sys/kernel` files that change them while the system runs.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{hardlockup_panic_setup, WATCHDOG_THRESH_SECS};

/// One of `watchdog_sysctls`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockupKnob {
    /// `kernel.watchdog`: both detectors.
    Watchdog,
    /// `kernel.nmi_watchdog`: the hard-lockup detector.
    NmiWatchdog,
    /// `kernel.soft_watchdog`: the soft-lockup detector.
    SoftWatchdog,
    /// `kernel.watchdog_thresh`, seconds.
    WatchdogThresh,
    /// `kernel.softlockup_panic`: panic once a CPU has been stuck for so many
    /// soft-lockup thresholds. 0 never does.
    SoftlockupPanic,
    /// `kernel.hardlockup_panic`: a hard lockup panics.
    HardlockupPanic,
}

impl LockupKnob {
    pub const ALL: [Self; 6] = [
        Self::Watchdog,
        Self::NmiWatchdog,
        Self::SoftWatchdog,
        Self::WatchdogThresh,
        Self::SoftlockupPanic,
        Self::HardlockupPanic,
    ];

    /// The file under `/proc/sys`.
    pub const fn path(self) -> &'static str {
        match self {
            Self::Watchdog => "kernel/watchdog",
            Self::NmiWatchdog => "kernel/nmi_watchdog",
            Self::SoftWatchdog => "kernel/soft_watchdog",
            Self::WatchdogThresh => "kernel/watchdog_thresh",
            Self::SoftlockupPanic => "kernel/softlockup_panic",
            Self::HardlockupPanic => "kernel/hardlockup_panic",
        }
    }

    /// The largest value it takes; the smallest is 0.
    pub const fn max(self) -> u32 {
        match self {
            Self::WatchdogThresh => 60,
            Self::SoftlockupPanic => i32::MAX as u32,
            _ => 1,
        }
    }
}

/// What the detectors do now ([`LockupConfig::settings`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LockupSettings {
    /// `watchdog_thresh` in ns; 0 while both detectors are off.
    pub thresh_ns: u64,
    /// Report soft lockups.
    pub soft: bool,
    /// Report hard lockups.
    pub hard: bool,
    /// See [`LockupKnob::SoftlockupPanic`].
    pub softlockup_panic: u32,
    pub hardlockup_panic: bool,
}

impl LockupSettings {
    /// Whether a CPU that did not schedule for `stuck_ns` panics the kernel
    /// (`thresh_count >= softlockup_panic`).
    pub fn soft_lockup_panics(&self, stuck_ns: u64) -> bool {
        let soft_thresh = self.thresh_ns.saturating_mul(2);
        self.softlockup_panic != 0
            && stuck_ns
                .checked_div(soft_thresh)
                .is_some_and(|count| count >= u64::from(self.softlockup_panic))
    }
}

/// The detectors' settings.
#[derive(Debug)]
pub struct LockupConfig {
    /// The kernel was built with the detectors.
    built: AtomicBool,
    /// `watchdog_user_enabled`
    user: AtomicBool,
    /// `watchdog_softlockup_user_enabled`
    soft: AtomicBool,
    /// `watchdog_hardlockup_user_enabled`
    hard: AtomicBool,
    thresh_secs: AtomicU32,
    softlockup_panic: AtomicU32,
    hardlockup_panic: AtomicBool,
}

/// The settings of the detectors this kernel runs.
pub static LOCKUP_CONFIG: LockupConfig = LockupConfig::new();

impl LockupConfig {
    /// Linux's defaults.
    pub const fn new() -> Self {
        Self {
            built: AtomicBool::new(false),
            user: AtomicBool::new(true),
            soft: AtomicBool::new(true),
            hard: AtomicBool::new(true),
            thresh_secs: AtomicU32::new(WATCHDOG_THRESH_SECS as u32),
            softlockup_panic: AtomicU32::new(0),
            hardlockup_panic: AtomicBool::new(false),
        }
    }

    /// The detectors run in this kernel, with these boot parameters:
    /// `nowatchdog`, `nosoftlockup`, `watchdog_thresh=`, `softlockup_panic=`,
    /// `nmi_watchdog=`, and the `sysctl.` form of every [`LockupKnob`], which
    /// counts more. A value that is no number, or that the knob does not take,
    /// is ignored.
    pub fn start<'a>(&self, words: impl Iterator<Item = &'a str>) {
        let mut sysctls = [None; LockupKnob::ALL.len()];
        for word in words.take_while(|word| *word != "--") {
            let (key, value) = word.split_once('=').unwrap_or((word, ""));
            let number = value.parse::<u32>().ok();
            match key {
                "nowatchdog" => self.set(LockupKnob::Watchdog, 0),
                "nosoftlockup" => self.set(LockupKnob::SoftWatchdog, 0),
                "watchdog_thresh" => {
                    if let Some(secs) = number {
                        self.set(LockupKnob::WatchdogThresh, secs);
                    }
                }
                "softlockup_panic" => {
                    if let Some(count) = number {
                        self.set(LockupKnob::SoftlockupPanic, count);
                    }
                }
                "nmi_watchdog" => {
                    let param = hardlockup_panic_setup(value);
                    self.set(LockupKnob::NmiWatchdog, param.enabled.into());
                    self.set(LockupKnob::HardlockupPanic, param.panic.into());
                }
                _ => {
                    let name = key.strip_prefix("sysctl.").unwrap_or("");
                    let named = |knob: &LockupKnob| {
                        let dotted = |b: u8| if b == b'/' { b'.' } else { b };
                        name.bytes().map(dotted).eq(knob.path().bytes().map(dotted))
                    };
                    let knob = LockupKnob::ALL.iter().position(named);
                    if let (Some(at), Some(value)) = (knob, number) {
                        if value <= LockupKnob::ALL[at].max() {
                            sysctls[at] = Some(value);
                        }
                    }
                }
            }
        }
        for (knob, value) in LockupKnob::ALL.into_iter().zip(sysctls) {
            if let Some(value) = value {
                self.set(knob, value);
            }
        }
        self.built.store(true, Ordering::Release);
    }

    /// Whether the detectors run in this kernel.
    pub fn is_built(&self) -> bool {
        self.built.load(Ordering::Acquire)
    }

    /// The value the knob's file shows (`proc_watchdog_common`): a detector
    /// counts as on only while [`LockupKnob::Watchdog`] is.
    pub fn get(&self, knob: LockupKnob) -> u32 {
        let on = |flag: &AtomicBool| flag.load(Ordering::Relaxed);
        let user = on(&self.user);
        match knob {
            LockupKnob::Watchdog => (user && (on(&self.soft) || on(&self.hard))).into(),
            LockupKnob::NmiWatchdog => (user && on(&self.hard)).into(),
            LockupKnob::SoftWatchdog => (user && on(&self.soft)).into(),
            LockupKnob::WatchdogThresh => self.thresh_secs.load(Ordering::Relaxed),
            LockupKnob::SoftlockupPanic => self.softlockup_panic.load(Ordering::Relaxed),
            LockupKnob::HardlockupPanic => on(&self.hardlockup_panic).into(),
        }
    }

    /// Set the knob. The next check round follows it.
    pub fn set(&self, knob: LockupKnob, value: u32) {
        let flag = |flag: &AtomicBool| flag.store(value != 0, Ordering::Relaxed);
        match knob {
            LockupKnob::Watchdog => flag(&self.user),
            LockupKnob::NmiWatchdog => flag(&self.hard),
            LockupKnob::SoftWatchdog => flag(&self.soft),
            LockupKnob::WatchdogThresh => self.thresh_secs.store(value, Ordering::Relaxed),
            LockupKnob::SoftlockupPanic => self.softlockup_panic.store(value, Ordering::Relaxed),
            LockupKnob::HardlockupPanic => flag(&self.hardlockup_panic),
        }
    }

    /// All of it for one check round. Loads only, so a timer tick may ask.
    pub fn settings(&self) -> LockupSettings {
        let on = self.get(LockupKnob::Watchdog) != 0;
        let secs = if on {
            self.get(LockupKnob::WatchdogThresh)
        } else {
            0
        };
        LockupSettings {
            thresh_ns: u64::from(secs) * 1_000_000_000,
            soft: self.get(LockupKnob::SoftWatchdog) != 0,
            hard: self.get(LockupKnob::NmiWatchdog) != 0,
            softlockup_panic: self.get(LockupKnob::SoftlockupPanic),
            hardlockup_panic: self.get(LockupKnob::HardlockupPanic) != 0,
        }
    }
}

impl Default for LockupConfig {
    fn default() -> Self {
        Self::new()
    }
}
