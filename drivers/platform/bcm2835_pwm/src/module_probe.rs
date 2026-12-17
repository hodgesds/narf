// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module datapath: resolve the PWM clock (applying
//! `assigned-clock-rates` as the DT core would), register as the
//! node's PWM controller, drive CTL/RNG/DAT from the callback —
//! the built-in controller's sequencing exactly.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::dt::{clk, ffi, register_dt, DtDevice, Lock};
use crate::{ticks, CHANNELS, REG_WINDOW};

const REG_CTL: u64 = 0x00;
const REG_RNG1: u64 = 0x10;
const REG_DAT1: u64 = 0x14;
const REG_RNG2: u64 = 0x20;
const REG_DAT2: u64 = 0x24;
const CTL_PWEN: u32 = 1 << 0;
const CTL_POLA: u32 = 1 << 4;
const CTL_MSEN: u32 = 1 << 7;

fn ctl_mask(channel: u32) -> u32 {
    if channel == 0 {
        0xbf // bit 6 is global CLRF, never a channel-1 side effect
    } else {
        0xff << 8
    }
}

#[derive(Clone, Copy)]
struct Config {
    inversed: bool,
}

#[derive(Default)]
struct State {
    config: [Option<Config>; 2],
    enabled: [bool; 2],
}

struct Pwm {
    dev: DtDevice,
    rate_hz: Option<u64>,
    clock: Option<(u32, Vec<u32>)>,
    clock_held: bool,
    state: Lock<State>,
}

impl core::fmt::Debug for Pwm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pwm")
            .field("rate_hz", &self.rate_hz)
            .finish_non_exhaustive()
    }
}

static DEVICES: Lock<Vec<Arc<Pwm>>> = Lock::new(Vec::new());

impl Pwm {
    fn write_ctl(&self, channel: u32, bits: u32) {
        let ctl = self.dev.read32(REG_CTL);
        let next = (ctl & !ctl_mask(channel)) | ((bits << (channel * 8)) & ctl_mask(channel));
        self.dev.write32(REG_CTL, next);
    }

    fn ctl_bits(config: &Config, enabled: bool) -> u32 {
        let mut bits = CTL_MSEN;
        if config.inversed {
            bits |= CTL_POLA;
        }
        if enabled {
            bits |= CTL_PWEN;
        }
        bits
    }

    fn op(&self, op: u32, channel: u32, frequency_hz: u32, duty_ns: u64, polarity: u32) -> i32 {
        if channel >= CHANNELS {
            return -22;
        }
        let mut state = self.state.lock();
        match op {
            0 => {
                let Some(rate) = self.rate_hz else {
                    return -5; // no stated clock rate: refuse, never guess
                };
                let Some((rng, dat)) = ticks(rate, frequency_hz, duty_ns) else {
                    return -22;
                };
                let config = Config {
                    inversed: polarity != 0,
                };
                let enabled = state.enabled[channel as usize];
                if enabled {
                    self.write_ctl(channel, Self::ctl_bits(&config, false));
                }
                self.dev
                    .write32(if channel == 0 { REG_RNG1 } else { REG_RNG2 }, rng);
                self.dev
                    .write32(if channel == 0 { REG_DAT1 } else { REG_DAT2 }, dat);
                self.write_ctl(channel, Self::ctl_bits(&config, enabled));
                state.config[channel as usize] = Some(config);
                0
            }
            1 => {
                let Some(config) = state.config[channel as usize] else {
                    return -22;
                };
                self.write_ctl(channel, Self::ctl_bits(&config, true));
                state.enabled[channel as usize] = true;
                0
            }
            2 => {
                self.write_ctl(channel, CTL_MSEN);
                state.enabled[channel as usize] = false;
                0
            }
            _ => -22,
        }
    }
}

extern "C" fn pwm_callback(
    cookie: u64,
    op: u32,
    channel: u32,
    frequency_hz: u32,
    duty_ns: u64,
    polarity: u32,
) -> i32 {
    let Some(pwm) = DEVICES
        .lock()
        .iter()
        .find(|d| d.dev.token == cookie)
        .cloned()
    else {
        return -19;
    };
    pwm.op(op, channel, frequency_hz, duty_ns, polarity)
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    let dev = DtDevice::new(token);
    if dev.reg_len().is_none_or(|len| len < REG_WINDOW) || dev.phandle() == 0 {
        return -19;
    }
    let clock = dev.clock();
    let assigned = dev.prop_u32("assigned-clock-rates");
    // Apply assigned-clock-rates before enabling, then record the
    // rate the clock actually reports. Any failure leaves the
    // rate unstated and set_config refusing (built-in posture).
    let mut clock_held = false;
    let rate_hz = clock.as_ref().and_then(|(phandle, spec)| {
        if let Some(assigned) = assigned {
            clk::set_rate(*phandle, spec, u64::from(assigned)).ok()?;
        }
        clk::prepare_enable(*phandle, spec).ok()?;
        clock_held = true;
        clk::rate(*phandle, spec).ok().filter(|rate| *rate != 0)
    });
    if rate_hz.is_none() && clock_held {
        if let Some((phandle, spec)) = &clock {
            let _ = clk::disable_unprepare(*phandle, spec);
        }
        clock_held = false;
    }
    let pwm = Arc::new(Pwm {
        dev,
        rate_hz,
        clock,
        clock_held,
        state: Lock::new(State::default()),
    });
    DEVICES.lock().push(pwm.clone());
    // SAFETY: static callback; unload unregisters before unmap.
    let rc = unsafe {
        ffi::narf_pwm_register_controller(
            token,
            CHANNELS,
            pwm_callback as *const () as usize,
            token,
        )
    };
    if rc != 0 {
        DEVICES.lock().retain(|d| d.dev.token != token);
        return rc;
    }
    narf_module_rt::printkln!(
        "bcm2835-pwm: controller registered, clock rate {}",
        rate_hz.unwrap_or(0)
    );
    0
}

pub fn register() -> i32 {
    register_dt(b"bcm2835-pwm", crate::COMPATIBLE.as_bytes(), probe)
}

pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for pwm in devices {
        // SAFETY: token belongs to this module's registration.
        let _ = unsafe { ffi::narf_pwm_unregister_controller(pwm.dev.token) };
        for channel in 0..CHANNELS {
            pwm.write_ctl(channel, CTL_MSEN);
        }
        if pwm.clock_held {
            if let Some((phandle, spec)) = &pwm.clock {
                let _ = clk::disable_unprepare(*phandle, spec);
            }
        }
    }
}
