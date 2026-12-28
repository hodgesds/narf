// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module datapath: bind the PCM node, resolve its clock, own
//! the registers. Configure/start/stop mirror the built-in
//! interface; no codec/card consumer exists in either build yet,
//! so nothing programs a stream at probe (built-in parity).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::sync::SleepingLock;

use crate::dt::{clk, register_dt, DtDevice, Lock};
use crate::{program, Config, REG_WINDOW};

const REG_CS: u64 = 0x00;
const REG_MODE: u64 = 0x08;
const REG_RXC: u64 = 0x0c;
const REG_TXC: u64 = 0x10;
const REG_DREQ: u64 = 0x14;
const REG_INTEN: u64 = 0x18;
const REG_INTSTC: u64 = 0x1c;
const CS_EN: u32 = 1 << 0;
const CS_RXON: u32 = 1 << 1;
const CS_TXON: u32 = 1 << 2;
const CS_TXCLR: u32 = 1 << 3;
const CS_RXCLR: u32 = 1 << 4;
const CS_TXERR: u32 = 1 << 15;
const CS_RXERR: u32 = 1 << 16;
const CS_SYNC: u32 = 1 << 24;
const CS_STBY: u32 = 1 << 25;

#[derive(Default)]
struct State {
    config: Option<Config>,
    achieved_bclk_hz: Option<u64>,
    tx_running: bool,
    rx_running: bool,
    clock_enabled: bool,
}

struct I2s {
    dev: DtDevice,
    clock: Option<(u32, Vec<u32>)>,
    /// Held while the clock is prepared, which may sleep.
    state: SleepingLock<State>,
}

impl core::fmt::Debug for I2s {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("I2s").finish_non_exhaustive()
    }
}

static DEVICES: Lock<Vec<Arc<I2s>>> = Lock::new(Vec::new());

impl I2s {
    fn update_cs(&self, mask: u32, value: u32) {
        let cs = self.dev.read32(REG_CS);
        self.dev.write32(REG_CS, (cs & !mask) | (value & mask));
    }

    /// `hw_params`: set BCLK when master, program RXC/TXC/MODE/
    /// DREQ and the CS DMA thresholds. Does not enable the block.
    #[allow(dead_code)] // No codec/card consumer yet, as built-in.
    fn configure(&self, config: Config) -> Result<(), i32> {
        let prog = program(&config).ok_or(-22)?;
        let mut state = self.state.lock();
        if state.tx_running || state.rx_running {
            return Err(-16);
        }
        let mut achieved = None;
        if config.bit_clock_master {
            let (phandle, spec) = self.clock.as_ref().ok_or(-61)?;
            if state.clock_enabled {
                let _ = clk::disable_unprepare(*phandle, spec);
                state.clock_enabled = false;
            }
            achieved = Some(clk::set_rate(*phandle, spec, prog.bclk_hz)?);
            if achieved == Some(0) {
                return Err(-61);
            }
        }
        self.dev.write32(REG_RXC, prog.rxc);
        self.dev.write32(REG_TXC, prog.txc);
        self.dev.write32(REG_MODE, prog.mode);
        self.dev.write32(REG_DREQ, prog.dreq);
        self.update_cs(prog.cs_dma_bits, prog.cs_dma_bits);
        state.config = Some(config);
        state.achieved_bclk_hz = achieved;
        Ok(())
    }

    #[allow(dead_code)]
    fn start(&self, playback: bool) -> Result<(), i32> {
        let mut state = self.state.lock();
        let config = state.config.ok_or(-22)?;
        self.update_cs(CS_EN, CS_EN);
        self.update_cs(CS_STBY, CS_STBY);
        if config.bit_clock_master && !state.clock_enabled {
            let (phandle, spec) = self.clock.as_ref().ok_or(-61)?;
            clk::prepare_enable(*phandle, spec)?;
            state.clock_enabled = true;
        }
        self.clear_fifo(playback);
        if playback {
            self.update_cs(CS_TXON, CS_TXON);
            state.tx_running = true;
        } else {
            self.update_cs(CS_RXON, CS_RXON);
            state.rx_running = true;
        }
        Ok(())
    }

    fn stop(&self, playback: bool) {
        let mut state = self.state.lock();
        if playback {
            self.update_cs(CS_TXON, 0);
            state.tx_running = false;
        } else {
            self.update_cs(CS_RXON, 0);
            state.rx_running = false;
        }
        if !state.tx_running && !state.rx_running {
            if state.clock_enabled {
                if let Some((phandle, spec)) = &self.clock {
                    let _ = clk::disable_unprepare(*phandle, spec);
                }
                state.clock_enabled = false;
            }
            self.update_cs(CS_EN, 0);
        }
    }

    fn clear_fifo(&self, playback: bool) {
        let (on, clr) = if playback {
            (CS_TXON, CS_TXCLR)
        } else {
            (CS_RXON, CS_RXCLR)
        };
        self.update_cs(on, 0);
        self.update_cs(clr, clr);
        let sync = self.dev.read32(REG_CS) & CS_SYNC;
        self.update_cs(CS_SYNC, !sync);
        for _ in 0..1000 {
            if self.dev.read32(REG_CS) & CS_SYNC != sync {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    let dev = DtDevice::new(token);
    if dev.reg_len().is_none_or(|len| len < REG_WINDOW) {
        return -19;
    }
    // An unresolved clock still binds: slave mode needs no rate,
    // master mode refuses honestly (built-in posture).
    let clock = dev.clock();
    let clock_resolved = clock
        .as_ref()
        .is_some_and(|(phandle, spec)| clk::rate(*phandle, spec).is_ok());
    let i2s = Arc::new(I2s {
        dev,
        clock,
        state: SleepingLock::new(State::default()),
    });
    // Quiesce: interrupts masked, latched errors cleared, block
    // disabled until a consumer configures a stream.
    i2s.dev.write32(REG_INTEN, 0);
    i2s.dev.write32(REG_INTSTC, 0xf);
    i2s.update_cs(CS_TXERR | CS_RXERR, CS_TXERR | CS_RXERR);
    i2s.update_cs(CS_EN | CS_TXON | CS_RXON, 0);
    if i2s.dev.failed() {
        return -5;
    }
    DEVICES.lock().push(i2s);
    narf_module_rt::printkln!(
        "bcm2835-i2s: bound, clock {} (no codec/card yet)",
        if clock_resolved {
            "resolved"
        } else {
            "unresolved"
        }
    );
    0
}

pub fn register() -> i32 {
    register_dt(b"bcm2835-i2s", crate::COMPATIBLE.as_bytes(), probe)
}

pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for i2s in devices {
        i2s.stop(true);
        i2s.stop(false);
        i2s.dev.write32(REG_INTEN, 0);
    }
}
