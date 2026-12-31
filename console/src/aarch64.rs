// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 early-console UART backends: PL011, and the BCM2835
//! mini-UART for a Raspberry Pi whose firmware points
//! `stdout-path` at it (Bluetooth owning the PL011). The base and
//! family come from the devicetree (`boot::aarch64::select_console`);
//! QEMU `virt`'s PL011 at 0x0900_0000 is only the fallback when the
//! tree names none the boot map covers.
//!
//! PL011 register layout (offsets from MMIO base):
//!   0x000: DR      — data
//!   0x018: FR      — flag (bit 5 TXFF, bit 7 TXFE)
//!   0x024: IBRD    — integer baud divisor
//!   0x028: FBRD    — fractional baud divisor
//!   0x02C: LCR_H   — line control
//!   0x030: CR      — control (bit 0 UARTEN, bit 8 TXE, bit 9 RXE)
//!
//! Mini-UART register layout (BCM2835 ARM Peripherals §2.2; the
//! 16550-like block at regshift 2, same offsets the probed driver
//! in `drivers/serial/src/bcm2835_aux_uart.rs` uses):
//!   0x000: IO      — data
//!   0x004: IER     — interrupt enable
//!   0x00C: LCR     — line control (bit 0: 8-bit)
//!   0x014: LSR     — line status (bit 0 data ready, bit 5 TX empty)
//!   0x020: CNTL    — control (bit 0 RXEN, bit 1 TXEN)
//!   0x028: BAUD    — baud divisor (never written here, see `init`)

use super::UartKind;
use narf_arch::aarch64::mmio::{read_u32, write_u32};

const DR: usize = 0x000;
const FR: usize = 0x018;
const IBRD: usize = 0x024;
const FBRD: usize = 0x028;
const LCR_H: usize = 0x02C;
const CR: usize = 0x030;

const FR_TXFF: u32 = 1 << 5;
const FR_RXFE: u32 = 1 << 4;

const CR_UARTEN: u32 = 1 << 0;
const CR_TXE: u32 = 1 << 8;
const CR_RXE: u32 = 1 << 9;

// Mini-UART offsets/fields (see module docs).
const AUX_IO: usize = 0x000;
const AUX_IER: usize = 0x004;
const AUX_LCR: usize = 0x00C;
const AUX_LSR: usize = 0x014;
const AUX_CNTL: usize = 0x020;

const AUX_LCR_8BIT: u32 = 1 << 0;
const AUX_LSR_DATA_READY: u32 = 1 << 0;
const AUX_LSR_TX_EMPTY: u32 = 1 << 5;
const AUX_CNTL_RXEN: u32 = 1 << 0;
const AUX_CNTL_TXEN: u32 = 1 << 1;

/// Initialise the console UART to 8N1.
///
/// PL011: a UART the firmware already enabled is left at its line
/// settings, only making sure TX and RX are on: the divisors depend
/// on a UARTCLK the devicetree may not state (the Raspberry Pi 4's
/// is not 24 MHz and its exact rate is unresolved, so reprogramming
/// from an assumed clock would garble the baud rate). Linux's
/// `pl011` earlycon never reprograms the line either. A UART left
/// disabled gets the full sequence at 115200 baud, with divisors
/// derived from `clock_hz` when the tree states one; without a
/// stated clock the QEMU `virt` 24 MHz assumption stands — QEMU
/// resets its PL011 with UARTEN clear and states no other rate in
/// older trees, and it is the only target that reaches this path
/// without firmware having configured the UART first.
///
/// Mini-UART: the BAUD divisor is never written. Its input is the
/// aux clock, whose rate only the clock framework can resolve
/// (CPRMAN VPU parent through the aux gate), and that framework
/// does not exist this early; deriving a divisor from an assumed
/// core frequency is exactly the gibberish-console bug the probed
/// driver refuses. `stdout-path` naming the mini-UART is the
/// evidence firmware enabled the aux gate and programmed the baud
/// (Pi `enable_uart`), so init only masks interrupts (the shared
/// AUX IRQ has no demux yet; I/O polls), selects 8-bit, and enables
/// RX/TX. The probed `bcm2835_aux_uart` driver later re-derives
/// the divisor from the resolved clock at its probe.
///
/// # Safety
/// `base` points at a register block of the `kind` UART the CPU
/// can reach.
pub unsafe fn init(base: usize, kind: UartKind, clock_hz: Option<u32>) {
    match kind {
        UartKind::Pl011 => {
            // SAFETY: caller contract; PL011 sequence below.
            unsafe { init_pl011(base, clock_hz) }
        }
        UartKind::Bcm2835Aux => {
            // SAFETY: caller contract; mini-UART sequence below.
            unsafe { init_aux(base) }
        }
        UartKind::Uart16550 => debug_assert!(false, "16550 is the x86_64 backend"),
        UartKind::None => {}
    }
}

/// # Safety
/// See `init`.
unsafe fn init_pl011(base: usize, clock_hz: Option<u32>) {
    // SAFETY: MMIO read of CR, and a write that only sets TXE|RXE on an
    // enabled UART.
    unsafe {
        let cr = read_u32((base + CR) as *const u32);
        if cr & CR_UARTEN != 0 {
            write_u32((base + CR) as *mut u32, cr | CR_TXE | CR_RXE);
            return;
        }
    }
    let (ibrd, fbrd) = clock_hz
        .and_then(|hz| super::pl011_baud_divisors(hz, 115_200))
        // QEMU virt fallback: 24 MHz / (16 * 115200) = 13.02.
        .unwrap_or((13, 1));
    // SAFETY: PL011 programming sequence — disable, program divisors, enable.
    unsafe {
        write_u32((base + CR) as *mut u32, 0); // disable UART
        write_u32((base + IBRD) as *mut u32, ibrd);
        write_u32((base + FBRD) as *mut u32, fbrd);
        write_u32((base + LCR_H) as *mut u32, (1 << 4) | (0b11 << 5)); // FIFO, 8 bits
        write_u32((base + CR) as *mut u32, (1 << 9) | (1 << 8) | 1); // RXE|TXE|UARTEN
    }
}

/// # Safety
/// See `init`.
unsafe fn init_aux(base: usize) {
    // SAFETY: mini-UART programming sequence — ungate the block in
    // AUX_ENABLES (at aux_base + 0x04; the UART block sits at
    // aux_base + 0x40, same page), mask IRQ sources, 8-bit line,
    // RX/TX on; BAUD deliberately untouched. Without the enable bit
    // the registers are inert and LSR reads back 0, so polled TX
    // would spin forever on TX-empty — QEMU's raspi4b hands over a
    // DTB naming the mini-UART without firmware having ungated it
    // (Linux's bcm2835aux earlycon sets the same bit). SPI enable
    // bits are preserved.
    unsafe {
        let enables = base.wrapping_sub(0x40 - 0x04);
        let current = read_u32(enables as *const u32);
        write_u32(enables as *mut u32, current | 1);
        write_u32((base + AUX_IER) as *mut u32, 0);
        write_u32((base + AUX_LCR) as *mut u32, AUX_LCR_8BIT);
        write_u32((base + AUX_CNTL) as *mut u32, AUX_CNTL_RXEN | AUX_CNTL_TXEN);
    }
}

/// Non-blocking single-byte RX from the console UART at MMIO
/// `base`: PL011 `FR.RXFE`, mini-UART `LSR` data-ready.
///
/// # Safety
/// See `init`.
pub unsafe fn try_read_byte(base: usize, kind: UartKind) -> Option<u8> {
    // SAFETY: MMIO status + data reads, no side effects on TX state.
    unsafe {
        match kind {
            UartKind::Pl011 => {
                if read_u32((base + FR) as *const u32) & FR_RXFE != 0 {
                    return None;
                }
                Some(read_u32((base + DR) as *const u32) as u8)
            }
            UartKind::Bcm2835Aux => {
                if read_u32((base + AUX_LSR) as *const u32) & AUX_LSR_DATA_READY == 0 {
                    return None;
                }
                Some(read_u32((base + AUX_IO) as *const u32) as u8)
            }
            UartKind::Uart16550 | UartKind::None => None,
        }
    }
}

/// Blocking TX of a byte slice to the console UART at MMIO `base`.
///
/// # Safety
/// See `init`.
pub unsafe fn write_bytes(base: usize, kind: UartKind, bytes: &[u8]) {
    // SAFETY: same contract as `write_bytes_opts`.
    unsafe { write_bytes_opts(base, kind, bytes, true) }
}

/// Blocking TX of a byte slice, optionally expanding LF to CR-LF.
///
/// `translate_lf` separates Linux's two serial paths: the kernel console
/// (`uart_console_write`, `serial_core.c:2081`) hardcodes the CR so panics
/// render without any termios, while a userspace tty write (`uart_write`)
/// transmits exactly what the line discipline produced — OPOST has already
/// run, and a second CR here would emit CR CR LF.
///
/// # Safety
/// See `init`.
pub unsafe fn write_bytes_opts(base: usize, kind: UartKind, bytes: &[u8], translate_lf: bool) {
    for &b in bytes {
        if translate_lf && b == b'\n' {
            // SAFETY: caller contract; one polled byte.
            unsafe { putc(base, kind, b'\r') };
        }
        // SAFETY: caller contract; one polled byte.
        unsafe { putc(base, kind, b) };
    }
}

/// One polled TX byte: PL011 waits out `FR.TXFF`, mini-UART waits
/// for `LSR` TX-empty (the 16550 THRE shape; its TX FIFO is
/// 8-deep, so this is at most one FIFO drain per byte).
///
/// # Safety
/// See `init`.
unsafe fn putc(base: usize, kind: UartKind, byte: u8) {
    // SAFETY: MMIO read/write, volatile via arch/mmio.
    unsafe {
        match kind {
            UartKind::Pl011 => {
                while read_u32((base + FR) as *const u32) & FR_TXFF != 0 {
                    core::hint::spin_loop();
                }
                write_u32((base + DR) as *mut u32, u32::from(byte));
            }
            UartKind::Bcm2835Aux => {
                while read_u32((base + AUX_LSR) as *const u32) & AUX_LSR_TX_EMPTY == 0 {
                    core::hint::spin_loop();
                }
                write_u32((base + AUX_IO) as *mut u32, u32::from(byte));
            }
            UartKind::Uart16550 | UartKind::None => {}
        }
    }
}
