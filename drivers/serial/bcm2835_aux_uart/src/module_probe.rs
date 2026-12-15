// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module datapath: clock first (prepare/enable ungates the
//! block in `AUX_ENABLES`; the divisor derives from the reported
//! rate), then program 8-bit polled mode and publish in the
//! serial registry — the built-in probe's order and posture.
//! Without a resolvable clock the probe defers (-EPROBE_DEFER),
//! never a hardcoded rate.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::dt::{clk, ffi, register_dt, DtDevice, Lock};
use crate::{achieved_baud, divisor_for, DEFAULT_BAUD, REG_WINDOW};

const REG_IO: u64 = 0x00;
const REG_IER: u64 = 0x04;
const REG_LCR: u64 = 0x0c;
const REG_LSR: u64 = 0x14;
const REG_CNTL: u64 = 0x20;
const REG_BAUD: u64 = 0x28;
const LCR_8BIT: u32 = 1 << 0;
const LSR_DATA_READY: u32 = 1 << 0;
const LSR_TX_EMPTY: u32 = 1 << 5;
const CNTL_RXEN: u32 = 1 << 0;
const CNTL_TXEN: u32 = 1 << 1;
/// Serial registry family id for the mini-UART.
const FAMILY_BCM2835_AUX: u32 = 2;

struct MiniUart {
    dev: DtDevice,
    clock: (u32, Vec<u32>),
    clock_hz: u32,
    baud: u32,
}

impl core::fmt::Debug for MiniUart {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MiniUart")
            .field("clock_hz", &self.clock_hz)
            .field("baud", &self.baud)
            .finish_non_exhaustive()
    }
}

static DEVICES: Lock<Vec<Arc<MiniUart>>> = Lock::new(Vec::new());

impl MiniUart {
    fn configure(&self, baud: u32) -> Result<u32, i32> {
        let divisor = divisor_for(self.clock_hz, baud).ok_or(-22)?;
        self.dev.write32(REG_CNTL, 0);
        self.dev.write32(REG_IER, 0);
        self.dev.write32(REG_LCR, LCR_8BIT);
        self.dev.write32(REG_BAUD, u32::from(divisor));
        self.dev.write32(REG_CNTL, CNTL_RXEN | CNTL_TXEN);
        Ok(achieved_baud(self.clock_hz, divisor))
    }

    #[allow(dead_code)] // Polled consumer surface, as built-in.
    fn write_byte(&self, byte: u8) {
        while self.dev.read32(REG_LSR) & LSR_TX_EMPTY == 0 {
            core::hint::spin_loop();
        }
        self.dev.write32(REG_IO, u32::from(byte));
    }

    #[allow(dead_code)]
    fn read_byte(&self) -> Option<u8> {
        if self.dev.read32(REG_LSR) & LSR_DATA_READY == 0 {
            return None;
        }
        Some(self.dev.read32(REG_IO) as u8)
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    let dev = DtDevice::new(token);
    if dev.reg_len().is_none_or(|len| len < REG_WINDOW) {
        return -19;
    }
    let Some(clock) = dev.clock() else {
        return -517; // -EPROBE_DEFER: no clock described/resolved
    };
    if clk::prepare_enable(clock.0, &clock.1).is_err() {
        return -517;
    }
    let clock_hz = clk::rate(clock.0, &clock.1)
        .ok()
        .filter(|rate| *rate != 0 && *rate <= u64::from(u32::MAX))
        .map(|rate| rate as u32);
    let Some(clock_hz) = clock_hz else {
        let _ = clk::disable_unprepare(clock.0, &clock.1);
        return -517;
    };
    let baud = dev
        .prop_u32("current-speed")
        .filter(|speed| *speed != 0)
        .unwrap_or(DEFAULT_BAUD);
    let uart = Arc::new(MiniUart {
        dev,
        clock,
        clock_hz,
        baud,
    });
    let achieved = match uart.configure(baud) {
        Ok(achieved) => achieved,
        Err(e) => {
            let _ = clk::disable_unprepare(uart.clock.0, &uart.clock.1);
            return e;
        }
    };
    if uart.dev.failed() {
        let _ = clk::disable_unprepare(uart.clock.0, &uart.clock.1);
        return -5;
    }
    DEVICES.lock().push(uart.clone());
    // SAFETY: static name; base/virt derive from the DT context.
    let rc = unsafe {
        ffi::narf_serial_register_dt(
            token,
            FAMILY_BCM2835_AUX,
            2,
            clock_hz,
            baud,
            b"AUXUART-0".as_ptr(),
            9,
        )
    };
    if rc != 0 {
        DEVICES.lock().retain(|d| d.dev.token != token);
        let _ = clk::disable_unprepare(uart.clock.0, &uart.clock.1);
        return rc;
    }
    narf_module_rt::printkln!(
        "bcm2835-aux-uart: bound, clock {clock_hz} Hz, baud {baud} (achieved {achieved})"
    );
    0
}

pub fn register() -> i32 {
    register_dt(b"bcm2835-aux-uart", crate::COMPATIBLE.as_bytes(), probe)
}

pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for uart in devices {
        // SAFETY: token belongs to this module's registration.
        let _ = unsafe { ffi::narf_serial_unregister_dt(uart.dev.token) };
        uart.dev.write32(REG_CNTL, 0);
        let _ = clk::disable_unprepare(uart.clock.0, &uart.clock.1);
    }
}
