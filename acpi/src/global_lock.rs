// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/acpica/evglock.c
// (acpi_ev_init_global_lock_handler, acpi_ev_acquire_global_lock,
// acpi_ev_release_global_lock) and arch/x86/kernel/acpi/boot.c
// (__acpi_acquire_global_lock, __acpi_release_global_lock).
// Linux kernel credits: see LICENSES.md.

//! The ACPI global lock's hardware half (ACPI 6.5 §5.2.10.1).
//!
//! The lock is the FACS `GlobalLock` dword shared with the firmware: bit 1
//! owned, bit 0 pending. An acquire that finds it owned sets pending; the
//! firmware, on release, sees pending and raises the `GBL` fixed event, and
//! an OS release that finds pending set writes `GBL_RLS` so the firmware
//! learns the same. The OS-side mutex — one owner at a time, recursion by
//! that owner, the AML `\_GL` object — is `narf_aml::sync`'s; it calls
//! [`try_acquire`] on its first acquisition and [`release`] on its last.
//!
//! Without a FACS, or when the `GBL` enable bit does not stick, there is no
//! hardware lock and the OS-side mutex alone is the lock, as ACPICA treats
//! it (`acpi_gbl_global_lock_present`).

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// FACS `GlobalLock` bits.
const GL_PENDING: u32 = 1 << 0;
const GL_OWNED: u32 = 1 << 1;
/// Offset of `GlobalLock` in the FACS.
const FACS_GLOBAL_LOCK: u64 = 16;
/// PM1 control `GBL_RLS` (write-only) and `SLP_EN` (write-only, never set
/// by a read-modify-write).
const PM1_CNT_GBL_RLS: u16 = 1 << 2;
const PM1_CNT_SLP_EN: u16 = 1 << 13;

/// `acpi_gbl_global_lock_present`.
static PRESENT: AtomicBool = AtomicBool::new(false);

/// `__acpi_acquire_global_lock`: take ownership, or mark the lock pending
/// when the firmware owns it. `true` when acquired.
pub fn acquire_word(lock: &AtomicU32) -> bool {
    let mut old = lock.load(Ordering::Relaxed);
    loop {
        let owned = (old & GL_OWNED) >> 1;
        let new = (old & !(GL_OWNED | GL_PENDING)) + GL_OWNED + owned;
        match lock.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return owned == 0,
            Err(seen) => old = seen,
        }
    }
}

/// `__acpi_release_global_lock`: give up ownership; `true` when the
/// firmware was waiting (pending set), so `GBL_RLS` must be written.
pub fn release_word(lock: &AtomicU32) -> bool {
    let mut old = lock.load(Ordering::Relaxed);
    loop {
        let new = old & !(GL_OWNED | GL_PENDING);
        match lock.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return old & GL_PENDING != 0,
            Err(seen) => old = seen,
        }
    }
}

#[cfg(feature = "kernel-test")]
static TEST_WORD: core::sync::atomic::AtomicPtr<AtomicU32> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
#[cfg(feature = "kernel-test")]
static TEST_RELEASES: AtomicU32 = AtomicU32::new(0);

/// The FACS lock dword, through the kernel's map of the FACS.
fn lock_word() -> Option<&'static AtomicU32> {
    #[cfg(feature = "kernel-test")]
    {
        let word = TEST_WORD.load(Ordering::Acquire);
        if !word.is_null() {
            // SAFETY: `__test_lock_word` installed a `'static` word.
            return Some(unsafe { &*word });
        }
    }
    let facs = super::FACS_PHYS.load(Ordering::Acquire);
    if facs == 0 || super::facs_info().is_none_or(|f| f.length < 20) {
        return None;
    }
    let ptr = narf_memory::PhysAddr::new(facs + FACS_GLOBAL_LOCK).kernel_mut_ptr::<u32>();
    // SAFETY: `parse_facs` validated a mapped FACS of at least 64 bytes at
    // `facs`; the FACS is 64-byte aligned, so the dword at +16 is aligned,
    // and the firmware shares it only through atomic read-modify-writes.
    Some(unsafe { AtomicU32::from_ptr(ptr) })
}

/// `acpi_ev_init_global_lock_handler`: with a FACS, install the `GBL`
/// fixed-event handler and enable the event; the lock is present only
/// when the enable bit sticks ("No response from Global Lock hardware,
/// disabling lock" otherwise). Called once the SCI handler is installed.
#[cfg(target_arch = "x86_64")]
pub fn init() -> bool {
    use super::events::{
        install_fixed_event_handler, remove_fixed_event_handler, set_fixed_event_enabled,
        ACPI_EVENT_GLOBAL,
    };
    PRESENT.store(false, Ordering::Release);
    if lock_word().is_none() {
        return false;
    }
    install_fixed_event_handler(ACPI_EVENT_GLOBAL);
    if !set_fixed_event_enabled(ACPI_EVENT_GLOBAL, true) {
        remove_fixed_event_handler(ACPI_EVENT_GLOBAL);
        return false;
    }
    PRESENT.store(true, Ordering::Release);
    true
}

/// Whether the hardware lock is in use.
pub fn present() -> bool {
    PRESENT.load(Ordering::Acquire)
}

/// One `ACPI_ACQUIRE_GLOBAL_LOCK` attempt: `true` when NARF now owns the
/// hardware lock, or when there is none (the OS-side mutex is the lock).
/// A `false` leaves the pending bit set for the firmware's release.
pub fn try_acquire() -> bool {
    if !present() {
        return true;
    }
    lock_word().is_none_or(acquire_word)
}

/// `acpi_ev_release_global_lock`'s hardware step: drop ownership and, if
/// the firmware is waiting, write `GBL_RLS`.
pub fn release() {
    if !present() {
        return;
    }
    if lock_word().is_some_and(release_word) {
        write_gbl_rls();
    }
}

/// `acpi_write_bit_register(ACPI_BITREG_GLOBAL_LOCK_RELEASE, 1)`.
fn write_gbl_rls() {
    #[cfg(feature = "kernel-test")]
    if !TEST_WORD.load(Ordering::Acquire).is_null() {
        TEST_RELEASES.fetch_add(1, Ordering::AcqRel);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let Some(pm) = super::fadt_pm() else {
            return;
        };
        let ports = [pm.pm1a_cnt, pm.pm1b_cnt].map(|p| (p != 0).then_some(p as u16));
        let mut value = 0u16;
        for port in ports.into_iter().flatten() {
            // SAFETY: PM1 control port from a checksummed FADT.
            value |= unsafe { narf_arch::x86_64::io_port::inw(port) };
        }
        let value = (value | PM1_CNT_GBL_RLS) & !PM1_CNT_SLP_EN;
        for port in ports.into_iter().flatten() {
            // SAFETY: as above; SLP_EN stays clear, so no sleep transition.
            unsafe { narf_arch::x86_64::io_port::outw(port, value) };
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (PM1_CNT_GBL_RLS, PM1_CNT_SLP_EN);
}

/// Scoped stand-in for the FACS lock: the hardware lock is "present" and
/// is `word`; `GBL_RLS` writes are counted instead of reaching PM1.
#[cfg(feature = "kernel-test")]
#[derive(Debug)]
pub struct TestLockWord {
    was_present: bool,
}

/// Install `word` as the global lock until the guard drops.
///
/// # Safety
/// Kernel tests only, serialized against every other global-lock user.
#[cfg(feature = "kernel-test")]
pub unsafe fn __test_lock_word(word: &'static AtomicU32) -> TestLockWord {
    TEST_RELEASES.store(0, Ordering::Release);
    TEST_WORD.store(
        word as *const AtomicU32 as *mut AtomicU32,
        Ordering::Release,
    );
    TestLockWord {
        was_present: PRESENT.swap(true, Ordering::AcqRel),
    }
}

#[cfg(feature = "kernel-test")]
impl TestLockWord {
    /// `GBL_RLS` writes since the word was installed.
    pub fn releases(&self) -> u32 {
        TEST_RELEASES.load(Ordering::Acquire)
    }
}

#[cfg(feature = "kernel-test")]
impl Drop for TestLockWord {
    fn drop(&mut self) {
        TEST_WORD.store(core::ptr::null_mut(), Ordering::Release);
        PRESENT.store(self.was_present, Ordering::Release);
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_acpi_global_lock_word() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let word = AtomicU32::new(0xf0);
    // Free: acquired, owned set, upper bits kept.
    if !acquire_word(&word) || word.load(Ordering::Relaxed) != 0xf0 | GL_OWNED {
        return TestResult::Fail("a free global lock must be acquired");
    }
    // Owned by the other side: not acquired, pending set.
    if acquire_word(&word) || word.load(Ordering::Relaxed) != 0xf0 | GL_OWNED | GL_PENDING {
        return TestResult::Fail("an owned global lock must be marked pending");
    }
    // Release reports the waiter and clears both bits.
    if !release_word(&word) || word.load(Ordering::Relaxed) != 0xf0 {
        return TestResult::Fail("release must report pending and free the lock");
    }
    if !acquire_word(&word) || release_word(&word) {
        return TestResult::Fail("an uncontended release has no waiter");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("acpi/global-lock", smoke_acpi_global_lock_word);
