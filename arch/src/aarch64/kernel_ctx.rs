// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AArch64 kernel context switch for scheduler-owned task stacks.

#![allow(dead_code)]

use core::arch::naked_asm;

/// AAPCS64 callee-saved state plus the stack, resume PC, and interrupt mask.
/// Offsets are consumed directly by [`kernel_switch`].
///
/// The callee-saved set includes d8–d15 (the low 64 bits of v8–v15;
/// AAPCS64 §6.1.2 makes only those halves callee-saved). The kernel target
/// is hard-float with Advanced SIMD, so compiled code keeps values there
/// across calls, and a voluntary switch is such a call.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct KernelContext {
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64,
    pub sp: u64,
    pub pc: u64,
    pub daif: u64,
    /// Architecture-owned MTE state. `domain_active == 0` means a fresh or
    /// pre-MTE context that inherits the neutral state already live on entry.
    pub domain_active: u64,
    pub domain_sctlr: u64,
    pub domain_gcr: u64,
    /// `PSTATE.TCO` as it stood in the outgoing context.
    ///
    /// TCO is execution state exactly like `daif` above, and it has to travel
    /// with the context for the same reason: the architecture SETS it on
    /// exception entry so a handler cannot trip a tag fault on its own
    /// accesses, and only `eret` restores it. A switch out of a trap context
    /// never `eret`s, so without carrying it here TCO stayed set for every
    /// subsequent kernel access on this CPU — silently disabling every MTE tag
    /// check, and with it domain isolation.
    pub domain_tco: u64,
    /// d8–d15, in order.
    pub fp_callee: [u64; 8],
}

const _: () = {
    assert!(core::mem::offset_of!(KernelContext, x19) == 0);
    assert!(core::mem::offset_of!(KernelContext, x29) == 80);
    assert!(core::mem::offset_of!(KernelContext, sp) == 88);
    assert!(core::mem::offset_of!(KernelContext, pc) == 96);
    assert!(core::mem::offset_of!(KernelContext, daif) == 104);
    assert!(core::mem::offset_of!(KernelContext, domain_active) == 112);
    assert!(core::mem::offset_of!(KernelContext, domain_sctlr) == 120);
    assert!(core::mem::offset_of!(KernelContext, domain_gcr) == 128);
    assert!(core::mem::offset_of!(KernelContext, domain_tco) == 136);
    assert!(core::mem::offset_of!(KernelContext, fp_callee) == 144);
    assert!(core::mem::size_of::<KernelContext>() == 208);
    assert!(core::mem::align_of::<KernelContext>() == 16);
};

impl KernelContext {
    pub const fn zeroed() -> Self {
        Self {
            x19: 0,
            x20: 0,
            x21: 0,
            x22: 0,
            x23: 0,
            x24: 0,
            x25: 0,
            x26: 0,
            x27: 0,
            x28: 0,
            x29: 0,
            sp: 0,
            pc: 0,
            daif: 0,
            domain_active: 0,
            domain_sctlr: 0,
            domain_gcr: 0,
            // A fresh context has no saved TCO. `kernel_switch` clears TCO on
            // the outgoing side, so a context with `domain_active == 0` is
            // entered with checks live rather than inheriting whatever the
            // last exception left behind.
            domain_tco: 0,
            fp_callee: [0; 8],
        }
    }

    /// Seed a fresh task. `arg` is carried in x19 to the trampoline.
    /// `stack_domain` is accepted for signature parity with x86_64:
    /// domain stacks refuse on aarch64 (an MTE-tagged SP across the
    /// switch does not exist), so a fresh stack here is always
    /// untagged and there is no key to seed rights for.
    pub fn fresh(stack_top: u64, entry: u64, arg: u64, stack_domain: Option<u8>) -> Self {
        let _ = stack_domain;
        Self {
            x19: arg,
            sp: stack_top & !0xF,
            pc: entry,
            // DAIF clear: a fresh task begins with IRQ/FIQ enabled.
            ..Self::zeroed()
        }
    }
}

/// Swap the current AAPCS64 kernel continuation with `incoming`.
///
/// # Safety
/// Both contexts and the incoming stack/PC must remain live. Callers own all
/// per-task address-space, domain-rights, and interrupt-context invariants.
#[unsafe(naked)]
pub unsafe extern "C" fn kernel_switch(out: *mut KernelContext, incoming: *const KernelContext) {
    naked_asm!(
        // Make the save/restore an indivisible execution-state transfer.
        // x12 is caller-saved and carries the original DAIF until it is stored.
        "mrs x12, daif",
        "msr daifset, #0xf",
        // Save live MTE controls, then suspend tag checking before the first
        // outgoing-context store. GCR_EL1 exists only for MTE level >= 2.
        "mrs x9, id_aa64pfr1_el1",
        "ubfx x9, x9, #8, #4",
        "cmp x9, #2",
        "b.lo 3f",
        "mrs x9, sctlr_el1",
        "mrs x10, s3_0_c1_c0_6",
        "mov x11, #0xf",
        "lsl x11, x11, #38",
        "bic x11, x9, x11",
        "msr sctlr_el1, x11",
        "isb",
        "mov x11, #1",
        "str x11, [x0, #112]",
        "str x9, [x0, #120]",
        "str x10, [x0, #128]",
        // PSTATE.TCO travels with the context, and kernel code past this point
        // must run with tag checks live: TCO is set by the architecture on
        // exception entry and only `eret` clears it, so a switch out of a trap
        // context would otherwise leave it set forever. TCO is S3_3_C4_C2_7,
        // spelled by encoding because the mnemonic needs `+mte` on the
        // assembler.
        "mrs x11, S3_3_C4_C2_7",
        "str x11, [x0, #136]",
        "msr S3_3_C4_C2_7, xzr",
        "b 4f",
        "3:",
        "str xzr, [x0, #112]",
        "str xzr, [x0, #120]",
        "str xzr, [x0, #128]",
        "str xzr, [x0, #136]",
        "4:",
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "str x29, [x0, #80]",
        "mov x9, sp",
        "str x9, [x0, #88]",
        "str x30, [x0, #96]",
        "str x12, [x0, #104]",
        "stp d8, d9, [x0, #144]",
        "stp d10, d11, [x0, #160]",
        "stp d12, d13, [x0, #176]",
        "stp d14, d15, [x0, #192]",
        // Complete the TLB and cache maintenance that the outgoing context has
        // issued on this CPU, in case it goes on elsewhere: a DSB there would
        // not wait for it. membarrier relies on it as well (Linux
        // `__switch_to`).
        "dsb ish",
        "ldp x19, x20, [x1, #0]",
        "ldp x21, x22, [x1, #16]",
        "ldp x23, x24, [x1, #32]",
        "ldp x25, x26, [x1, #48]",
        "ldp x27, x28, [x1, #64]",
        "ldr x29, [x1, #80]",
        "ldp d8, d9, [x1, #144]",
        "ldp d10, d11, [x1, #160]",
        "ldp d12, d13, [x1, #176]",
        "ldp d14, d15, [x1, #192]",
        "ldr x9, [x1, #88]",
        "mov sp, x9",
        "ldr x16, [x1, #96]",
        "ldr x17, [x1, #104]",
        "ldr x9, [x1, #112]",
        "cbz x9, 5f",
        "ldr x9, [x1, #120]",
        "ldr x10, [x1, #128]",
        "ldr x11, [x1, #136]",
        "msr s3_0_c1_c0_6, x10",
        "msr sctlr_el1, x9",
        "msr S3_3_C4_C2_7, x11",
        "isb",
        "5:",
        "msr daif, x17",
        "br x16",
    );
}

// ── Kernel-test smokes ─────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The two contexts of [`smoke_aarch64_kernel_switch_preserves_d8_d15`].
#[repr(C)]
struct SwitchPair {
    main: KernelContext,
    task: KernelContext,
}

const _: () = assert!(core::mem::offset_of!(SwitchPair, task) == 208);

/// Test probe: puts sentinels in d8–d15, switches from `pair.main` to
/// `pair.task` (which zeroes d8–d15 and switches back), then stores
/// d8–d15 to `out`.
///
/// # Safety
/// `pair.task` must be a fresh context entering [`d8_d15_switch_task`]
/// with `pair` as its argument; `out` must be valid for writes.
#[unsafe(naked)]
unsafe extern "C" fn d8_d15_switch_probe(pair: *mut SwitchPair, out: *mut [u64; 8]) {
    naked_asm!(
        // An ordinary AAPCS64 frame: the probe preserves its caller's
        // x19, x20 and d8–d15 like any other function.
        "stp x29, x30, [sp, #-96]!",
        "mov x29, sp",
        "stp x19, x20, [sp, #16]",
        "stp d8, d9, [sp, #32]",
        "stp d10, d11, [sp, #48]",
        "stp d12, d13, [sp, #64]",
        "stp d14, d15, [sp, #80]",
        "mov x19, x0",
        "mov x20, x1",
        // Sentinels: dN = 0xF00D_0000_0000_00NN.
        "mov x9, #8",  "movk x9, #0xf00d, lsl #48", "fmov d8, x9",
        "mov x9, #9",  "movk x9, #0xf00d, lsl #48", "fmov d9, x9",
        "mov x9, #10", "movk x9, #0xf00d, lsl #48", "fmov d10, x9",
        "mov x9, #11", "movk x9, #0xf00d, lsl #48", "fmov d11, x9",
        "mov x9, #12", "movk x9, #0xf00d, lsl #48", "fmov d12, x9",
        "mov x9, #13", "movk x9, #0xf00d, lsl #48", "fmov d13, x9",
        "mov x9, #14", "movk x9, #0xf00d, lsl #48", "fmov d14, x9",
        "mov x9, #15", "movk x9, #0xf00d, lsl #48", "fmov d15, x9",
        "mov x0, x19",
        "add x1, x19, #208",
        "bl {switch}",
        "stp d8, d9, [x20, #0]",
        "stp d10, d11, [x20, #16]",
        "stp d12, d13, [x20, #32]",
        "stp d14, d15, [x20, #48]",
        "ldp d8, d9, [sp, #32]",
        "ldp d10, d11, [sp, #48]",
        "ldp d12, d13, [sp, #64]",
        "ldp d14, d15, [sp, #80]",
        "ldp x19, x20, [sp, #16]",
        "ldp x29, x30, [sp], #96",
        "ret",
        switch = sym kernel_switch,
    );
}

/// The task side of [`d8_d15_switch_probe`]: entered with the pair in x19,
/// zeroes d8–d15 and switches back to `pair.main`. Never resumed.
#[unsafe(naked)]
unsafe extern "C" fn d8_d15_switch_task() -> ! {
    naked_asm!(
        "fmov d8, xzr",
        "fmov d9, xzr",
        "fmov d10, xzr",
        "fmov d11, xzr",
        "fmov d12, xzr",
        "fmov d13, xzr",
        "fmov d14, xzr",
        "fmov d15, xzr",
        "add x0, x19, #208",
        "mov x1, x19",
        "bl {switch}",
        "brk #0xd8",
        switch = sym kernel_switch,
    );
}

fn smoke_aarch64_kernel_switch_preserves_d8_d15() -> TestResult {
    // A voluntary switch is a call: AAPCS64 makes d8–d15 callee-saved and
    // the kernel is hard-float, so the switched-out side must get its
    // d8–d15 back even though the other side overwrote them.
    #[repr(C, align(16))]
    struct Stack([u8; 4096]);
    let mut stack = Stack([0; 4096]);
    let mut pair = SwitchPair {
        main: KernelContext::zeroed(),
        task: KernelContext::zeroed(),
    };
    let top = stack.0.as_mut_ptr_range().end as u64;
    let arg = core::ptr::addr_of_mut!(pair) as u64;
    pair.task = KernelContext::fresh(top, d8_d15_switch_task as usize as u64, arg, None);
    // DAIF.{D,A,I,F} set: the task runs with interrupts masked, so nothing
    // lands on its small stack.
    pair.task.daif = 0x3c0;
    let mut out = [0u64; 8];
    // SAFETY: `pair.task` enters `d8_d15_switch_task` with `pair` as its
    // argument on `stack`, which outlives the round trip; the task switches
    // straight back to `pair.main` and is never resumed.
    unsafe { d8_d15_switch_probe(&mut pair, &mut out) };
    for (n, &v) in (8u64..).zip(out.iter()) {
        if v != 0xf00d_0000_0000_0000 | n {
            return TestResult::Fail("d8-d15 did not survive kernel_switch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aarch64", smoke_aarch64_kernel_switch_preserves_d8_d15);
