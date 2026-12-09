// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): arch/x86/kernel/cpu/mce/core.c
//   (exc_machine_check_kernel / exc_machine_check_user → do_machine_check,
//   mce_panic).
//   https://github.com/torvalds/linux/blob/v7.4-rc6/arch/x86/kernel/cpu/mce/core.c

//! The `#MC` (vector 18) continuation of `rust_trap_handler`.
//!
//! The entry is the common trap prologue on the `#MC` IST stack: PKRS (or
//! the CR3 domain root) is already saved into the trap frame's domain prefix
//! and FRAME is active before any Rust runs, and interrupts stay masked.
//! The grading itself is `narf_arch::x86_64::mce_exc::do_machine_check`,
//! which takes no lock, allocates nothing and prints nothing; it touches only
//! the machine-check MSRs, the CPU's static bank table and the lock-free
//! record pool. Only a fatal machine check reaches the console, through the
//! lock-free `TrapWriter`, and then panics.

use narf_arch::x86_64::mce_exc::{self, McAction, McRegs};
use narf_arch::x86_64::trap_frame::TrapFrame;
use narf_console::TrapWriter;

/// Handle a machine-check exception: return to the interrupted context when
/// the error is contained, panic when it is not. Never falls through to the
/// probe or signal paths: a recoverable-probe window must not swallow a
/// machine check.
pub(super) fn machine_check(frame: &TrapFrame) {
    let regs = McRegs {
        ip: frame.rip,
        cs: frame.cs,
    };
    if let McAction::Panic(p) = mce_exc::do_machine_check(&regs) {
        // `mce_panic`: the report, then `panic(msg)`.
        let mut w = TrapWriter;
        mce_exc::write_panic(&mut w, &p);
        panic!("{}", p.msg);
    }
}
