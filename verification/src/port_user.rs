// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I/O ports and an x86_64 user task (`verification/x86-ports`): `in` and
//! `out` at CPL3, run as real user code in the `ia32_user` harness.

use core::sync::atomic::{AtomicU32, Ordering};

use alloc::vec::Vec;

use narf_arch::x86_64::user_mode::UserState;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_userspace::{
    default_sync_signal_delivery, install_sync_signal_hook, SyncFaultInfo, TrapContext,
};

use crate::ia32_user::{build, run_with, Asm};

/// The ports read. Reading one changes no device state: the POST port, the
/// keyboard controller's status, two UARTs' scratch registers, the PCI
/// configuration address, and the last port, which nothing decodes.
const PORTS: [u16; 6] = [0x80, 0x64, 0x2FF, 0x3FF, 0xCF8, 0xFFFF];
/// Those, and one write to the POST port.
const ACCESSES: u32 = PORTS.len() as u32 + 1;

/// How many #GPs the programs took.
static REFUSED: AtomicU32 = AtomicU32::new(0);

/// The exception hook for the run: a #GP is counted and the instruction that
/// raised it, one byte long here, is stepped over. Everything else is
/// delivered as usual.
fn step_over(ctx: &mut dyn TrapContext, vector: u64, info: SyncFaultInfo) -> bool {
    if vector != 13 {
        return default_sync_signal_delivery(ctx, vector, info);
    }
    REFUSED.fetch_add(1, Ordering::Relaxed);
    let mut state = UserState::default();
    // SAFETY: `state` is a whole UserState, which both calls read or write;
    // the frame is the running task's own.
    unsafe {
        ctx.save_user_state(core::ptr::from_mut(&mut state).cast());
        state.rip += 1;
        ctx.load_user_state(core::ptr::from_ref(&state).cast())
    }
}

/// Read each of `PORTS`, write the POST port, and exit. Everything up to the
/// exit encodes alike in both modes.
fn program(ia32: bool) -> Vec<u8> {
    let mut a = Asm(Vec::new());
    for port in PORTS {
        a.op_imm(&[0xBA], u32::from(port)).op(&[0xEC]); // mov edx, port; in al, dx
    }
    a.op_imm(&[0xBA], 0x80).op(&[0xEE]); //                mov edx, 0x80; out dx, al
    if ia32 {
        // mov eax, 1 (exit); xor ebx, ebx; int 0x80; ud2
        a.op_imm(&[0xB8], 1)
            .op(&[0x31, 0xDB, 0xCD, 0x80, 0x0F, 0x0B]);
    } else {
        // mov eax, 60 (exit); xor edi, edi; syscall; ud2
        a.op_imm(&[0xB8], 60)
            .op(&[0x31, 0xFF, 0x0F, 0x05, 0x0F, 0x0B]);
    }
    a.0
}

/// `in` and `out` raise #GP at CPL3 for every port, in 64-bit and in
/// compatibility mode, and the task carries on from there as from any fault
/// it handles.
fn smoke_x86_64_user_has_no_io_ports() -> TestResult {
    for ia32 in [false, true] {
        let mut programs = match build(&program(ia32), ia32, &[]) {
            Ok(p) => [p],
            Err(why) => return TestResult::Fail(why),
        };
        REFUSED.store(0, Ordering::Relaxed);
        let ran = run_with(&mut programs, false, || install_sync_signal_hook(step_over));
        install_sync_signal_hook(default_sync_signal_delivery);
        if let Err(why) = ran {
            return TestResult::Fail(why);
        }
        if REFUSED.load(Ordering::Relaxed) != ACCESSES {
            return TestResult::Fail("a user task reached an I/O port");
        }
    }
    TestResult::Pass
}
kernel_test_in!("verification/x86-ports", smoke_x86_64_user_has_no_io_ports);
