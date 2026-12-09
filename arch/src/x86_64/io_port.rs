// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Legacy I/O-port access. Needed for the 16550A UART at 0x3F8 before any
//! MMIO mapping exists.

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

/// Read a byte from I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). Reading a port can have
/// device-visible side effects; the caller must ensure `port` addresses a
/// device that tolerates a byte read and that no conflicting access races it.
#[inline(always)]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `in al, dx` reads from the chipset's I/O fabric; side effect
    // is visible to devices. Caller is responsible for the port semantics.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    value
}

/// Write a byte to I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). A port write drives the
/// I/O fabric and can reprogram hardware; the caller owns the correctness of
/// `port`, `value`, and any required access ordering (e.g. UART DLAB toggles).
#[inline(always)]
pub unsafe fn outb(port: u16, value: u8) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `out dx, al` writes to the chipset's I/O fabric. Callers own
    // port-sequence correctness (e.g. UART DLAB toggles).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read a 16-bit word from I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). Reading a port can have
/// device-visible side effects; the caller must ensure `port` addresses a
/// device that tolerates a word read and that no conflicting access races it.
#[inline(always)]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `in ax, dx` reads from the chipset's I/O fabric.
    unsafe {
        asm!("in ax, dx", out("ax") value, in("dx") port,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    value
}

/// Write a 16-bit word to I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). A port write drives the
/// I/O fabric and can reprogram hardware; the caller owns the correctness of
/// `port`, `value`, and any required access ordering.
#[inline(always)]
pub unsafe fn outw(port: u16, value: u16) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `out dx, ax` writes to the chipset's I/O fabric.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read a 32-bit doubleword from I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). Reading a port can have
/// device-visible side effects; the caller must ensure `port` addresses a
/// device that tolerates a doubleword read and that no conflicting access
/// races it.
#[inline(always)]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `in eax, dx` reads from the chipset's I/O fabric.
    unsafe {
        asm!("in eax, dx", out("eax") value, in("dx") port,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
    value
}

/// Write a 32-bit doubleword to I/O port `port`.
///
/// # Safety
/// Must be called at CPL=0 (or with IOPL permitting). A port write drives the
/// I/O fabric and can reprogram hardware; the caller owns the correctness of
/// `port`, `value`, and any required access ordering.
#[inline(always)]
pub unsafe fn outl(port: u16, value: u32) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `out dx, eax` writes to the chipset's I/O fabric.
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") value,
             options(nomem, nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}
