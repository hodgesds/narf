// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User protection-key (PKU) control.
//!
//! `CR4.PKE` makes the architectural `RDPKRU` and `WRPKRU` instructions
//! available at CPL3.  PKRU is independent of PKS/PKRS: the former constrains
//! user mappings and is task state, while the latter constrains supervisor
//! domains and remains owned by the framekernel domain machinery.

use core::sync::atomic::{compiler_fence, Ordering};

use super::{cpuid::Features, cr};

/// The PKRU of a new program and of a signal handler (`init_pkru_value`):
/// no access through any key but 0.
pub const INIT: u32 = 0x5555_5554;

/// `PKEY_DISABLE_ACCESS` and `PKEY_DISABLE_WRITE`, as bits of a key's two in
/// PKRU.
pub const DISABLE_ACCESS: u32 = 1;
pub const DISABLE_WRITE: u32 = 2;

/// `__pkru_allows_pkey`. Fetches are never restricted.
pub const fn allows(pkru: u32, key: u8, write: bool) -> bool {
    let denies = if write {
        DISABLE_ACCESS | DISABLE_WRITE
    } else {
        DISABLE_ACCESS
    };
    pkru >> (key as u32 * 2) & denies == 0
}

/// `pkru` with the two bits of `key` set to `rights`.
pub const fn with_rights(pkru: u32, key: u8, rights: u32) -> u32 {
    let shift = key as u32 * 2;
    pkru & !(3 << shift) | (rights & 3) << shift
}

/// Give the current task `rights` through `key` (`arch_set_user_pkey_access`).
/// `false` without protection keys.
pub fn set_current_rights(key: u8, rights: u32) -> bool {
    if !enabled() {
        return false;
    }
    // SAFETY: kernel code, and CR4.PKE is set. The register follows the current
    // task: a switch between the two saves and restores it.
    unsafe { write(with_rights(read(), key, rights)) };
    true
}

/// The switch from an interrupted program's PKRU to its signal handler's
/// (`sig_prepare_pkru`, `fpu__clear_user_states`).
///
/// The signal frame goes to a stack that the interrupted code may have no
/// access to, so all keys are open while this lives. Take the interrupted
/// register state first: it has the PKRU that sigreturn restores.
#[derive(Debug)]
pub struct HandlerKeys {
    interrupted: Option<u32>,
}

impl HandlerKeys {
    pub fn open() -> Self {
        let interrupted = enabled().then(|| {
            // SAFETY: kernel code, and CR4.PKE is set on this CPU. The value is
            // the current task's, whose return to user mode this is.
            unsafe {
                let pkru = read();
                write(0);
                pkru
            }
        });
        Self { interrupted }
    }

    /// The frame is written, and the handler runs next. Without this the
    /// interrupted program keeps what it had.
    pub fn enter_handler(mut self) {
        if self.interrupted.is_some() {
            self.interrupted = Some(INIT);
        }
    }
}

impl Drop for HandlerKeys {
    fn drop(&mut self) {
        if let Some(pkru) = self.interrupted {
            // SAFETY: as in `open`, on the same CPU: the return path of a trap
            // does not sleep while it writes a signal frame.
            unsafe { write(pkru) };
        }
    }
}

/// Whether the current CPU advertises user protection keys.
#[inline]
pub fn supported() -> bool {
    // SAFETY: CPUID is legal at CPL0 and this helper is only called by kernel
    // CPU bring-up or scheduler paths.
    unsafe { Features::probe().pku }
}

/// Whether this CPU has enabled architectural PKRU access.
#[inline]
pub fn enabled() -> bool {
    cr::cached_cr4() & cr::CR4_PKE != 0
}

/// Enable PKU on the current CPU and establish the permissive initial PKRU.
///
/// This is deliberately current-CPU scoped: CR4 is per-logical-processor, so
/// BSP bring-up and every AP must call it before that CPU can run userspace.
///
/// Returns `false` without changing architectural state when CPUID does not
/// advertise PKU.
///
/// # Safety
/// CPL0; call before untrusted userspace executes on this CPU.
pub unsafe fn enable_current_cpu() -> bool {
    if !supported() {
        return false;
    }
    // SAFETY: caller guarantees CPL0 and CPUID confirmed CR4.PKE support.
    unsafe {
        let value = cr::read_cr4();
        cr::write_cr4(value | cr::CR4_PKE);
        // A reset or freshly brought-up CPU starts permissive. Make that
        // contract explicit rather than inheriting stale virtual-CPU state.
        write(0);
    }
    true
}

/// Read the current CPU's user PKRU value.
///
/// # Safety
/// CPL0 and [`enabled`] must be true on this CPU.
#[inline]
pub unsafe fn read() -> u32 {
    debug_assert!(enabled(), "RDPKRU requires CR4.PKE");
    let value: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller establishes CR4.PKE. RDPKRU requires ECX=0.
    unsafe {
        core::arch::asm!(
            "rdpkru",
            in("ecx") 0u32,
            out("eax") value,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    value
}

/// Write the current CPU's user PKRU value.
///
/// # Safety
/// CPL0 and [`enabled`] must be true on this CPU. The caller must make the
/// value task-local before another user task can resume on this CPU.
#[inline]
pub unsafe fn write(value: u32) {
    debug_assert!(enabled(), "WRPKRU requires CR4.PKE");
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller establishes CR4.PKE. WRPKRU requires ECX=EDX=0.
    unsafe {
        core::arch::asm!(
            "wrpkru",
            in("eax") value,
            in("ecx") 0u32,
            in("edx") 0u32,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}
