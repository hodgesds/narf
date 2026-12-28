// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64-specific bring-up.

core::arch::global_asm!(include_str!("boot.S"));
core::arch::global_asm!(include_str!("trap_entry.S"));
core::arch::global_asm!(include_str!("ap_trampoline.S"));

pub mod boot_stack;
pub mod breakpoint;
#[cfg(feature = "kernel-test")]
mod debug_trap_tests;
pub mod gdt;
pub mod idt;
mod mce;
pub mod percpu;
pub mod smp;
pub mod syscall;
pub mod tcb;
pub mod trap;
pub mod user;

/// Install GDT (with TSS) and the IDT. After this returns, CPU exceptions
/// route through `rust_trap_handler`; NMI / #DF / #MC / #VC / #DB land on
/// dedicated IST stacks so stack-overflow recursion and re-fault
/// scenarios don't wedge the kernel.
///
/// # Safety
/// Must run on the BSP, exactly once.
pub unsafe fn init_traps() {
    // Order matters: GDT first because IDT entries name their code
    // selector (KCODE_SEL) and the TSS needs to be loaded before IST
    // slots are meaningful. Per-CPU GS setup depends on TSS.rsp0
    // being populated so it goes after gdt::init.
    // SAFETY: one-shot BSP invariant.
    unsafe {
        gdt::init();
        percpu::init_bsp();
        idt::init();
        // Enable the fast SYSCALL/SYSRET path now that GDT,
        // per-CPU GS, and IDT are all live. After this, user
        // tasks running `syscall` land in
        // `syscall::syscall_entry_x86_64`; `int 0x80` (IDT vector
        // 128) is the i386 system-call gate.
        syscall::enable();
    }
}
