// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KPTI — whether this CPU needs Kernel Page Table Isolation.
//!
//! KPTI is the dual-page-table mitigation for Meltdown (CVE-2017-5754):
//! while a task runs in user mode, the kernel half of the address
//! space is unmapped, so a speculative load can't read kernel memory.
//!
//! NARF does not implement it: every address space carries the kernel
//! half, on every CPU. This module only says what that means for the CPU
//! it runs on. AMD and Hygon parts, and Intel parts that enumerate
//! `RDCL_NO`, do not have the flaw and lose nothing
//! ([`Posture::Native`]); on the others the kernel is unprotected
//! ([`Posture::Vulnerable`]), and the boot log, the posture report,
//! `/proc/cpuinfo` and
//! `/sys/devices/system/cpu/vulnerabilities/meltdown` say so.
//!
//! What an implementation needs is in `arch/specification/cpu-security.md`
//! ("Page-table isolation").
//!
//! References:
//!   * Linux `Documentation/x86/pti.rst`.
//!   * Linux `arch/x86/include/asm/cpufeatures.h` X86_FEATURE_PTI /
//!     X86_BUG_CPU_MELTDOWN.

#![cfg(target_arch = "x86_64")]

use crate::x86_64::cpu_bugs::{CpuBug, CpuFacts};

/// Whether the single page table NARF runs on leaves this CPU's kernel
/// memory open to Meltdown.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Posture {
    /// The CPU does not have the flaw: one page table for kernel and user
    /// is safe, and free at runtime.
    Native,
    /// The CPU has the flaw, or nothing rules it out, and the kernel does
    /// not isolate its page tables.
    Vulnerable,
}

/// Inspect this CPU. One that neither its model nor `RDCL_NO` rules out is
/// taken to have the flaw, as Linux takes it.
pub fn detect() -> Posture {
    if CpuFacts::read().bugs().has(CpuBug::Meltdown) {
        Posture::Vulnerable
    } else {
        Posture::Native
    }
}

/// `true` iff [`detect`] would return [`Posture::Native`].
pub fn native_safe() -> bool {
    detect() == Posture::Native
}
