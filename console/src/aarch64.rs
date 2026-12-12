// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PL011 UART backend for aarch64 (QEMU `virt` at 0x0900_0000 by default).
//!
//! Register layout (offsets from MMIO base):
//!   0x000: DR      — data
//!   0x018: FR      — flag (bit 5 TXFF, bit 7 TXFE)
//!   0x024: IBRD    — integer baud divisor
//!   0x028: FBRD    — fractional baud divisor
//!   0x02C: LCR_H   — line control
//!   0x030: CR      — control (bit 0 UARTEN, bit 8 TXE, bit 9 RXE)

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

/// Initialise PL011 to 8N1, 115200 baud assuming a 24 MHz UARTCLK (QEMU virt).
///
/// A UART the firmware already enabled is left at its line settings, only
/// making sure TX and RX are on: the divisors depend on a UARTCLK only the
/// firmware knows (the Raspberry Pi's is 48 MHz, so 24 MHz divisors would
/// halve the baud rate). Linux's `pl011` earlycon never reprograms the line
/// either. QEMU resets the PL011 with UARTEN clear, so it still gets the
/// full sequence below.
///
/// # Safety
/// `base` points at a PL011 MMIO register block the CPU can reach.
pub unsafe fn init(base: usize, kind: UartKind) {
    debug_assert_eq!(kind, UartKind::Pl011);
    // SAFETY: MMIO read of CR, and a write that only sets TXE|RXE on an
    // enabled UART.
    unsafe {
        let cr = read_u32((base + CR) as *const u32);
        if cr & CR_UARTEN != 0 {
            write_u32((base + CR) as *mut u32, cr | CR_TXE | CR_RXE);
            return;
        }
    }
    // SAFETY: PL011 programming sequence — disable, program divisors, enable.
    unsafe {
        write_u32((base + CR) as *mut u32, 0); // disable UART
                                               // 24 MHz / (16 * 115200) = 13.02; ibrd=13, fbrd = round(0.02*64) = 1.
        write_u32((base + IBRD) as *mut u32, 13);
        write_u32((base + FBRD) as *mut u32, 1);
        write_u32((base + LCR_H) as *mut u32, (1 << 4) | (0b11 << 5)); // FIFO, 8 bits
        write_u32((base + CR) as *mut u32, (1 << 9) | (1 << 8) | 1); // RXE|TXE|UARTEN
    }
}

/// Non-blocking single-byte RX from a PL011 at MMIO `base`.
/// `FR.RXFE` set means the RX FIFO is empty.
///
/// # Safety
/// See `init`.
pub unsafe fn try_read_byte(base: usize, kind: UartKind) -> Option<u8> {
    debug_assert_eq!(kind, UartKind::Pl011);
    // SAFETY: MMIO read of FR + DR, no side effects on TX state.
    unsafe {
        if read_u32((base + FR) as *const u32) & FR_RXFE != 0 {
            return None;
        }
        Some(read_u32((base + DR) as *const u32) as u8)
    }
}

/// Blocking TX of a byte slice to a PL011 at MMIO `base`.
///
/// # Safety
/// See `init`.
pub unsafe fn write_bytes(base: usize, kind: UartKind, bytes: &[u8]) {
    // SAFETY: same contract as `write_bytes_opts`.
    unsafe { write_bytes_opts(base, kind, bytes, true) }
}

/// Blocking TX of a byte slice to a PL011, optionally expanding LF to CR-LF.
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
    debug_assert_eq!(kind, UartKind::Pl011);
    for &b in bytes {
        // SAFETY: MMIO read/write, volatile via arch/mmio.
        unsafe {
            while read_u32((base + FR) as *const u32) & FR_TXFF != 0 {
                core::hint::spin_loop();
            }
            if translate_lf && b == b'\n' {
                write_u32((base + DR) as *mut u32, b'\r' as u32);
                while read_u32((base + FR) as *const u32) & FR_TXFF != 0 {
                    core::hint::spin_loop();
                }
                write_u32((base + DR) as *mut u32, b'\n' as u32);
            } else {
                write_u32((base + DR) as *mut u32, b as u32);
            }
        }
    }
}
