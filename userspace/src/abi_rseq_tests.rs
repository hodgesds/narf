// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `rseq(2)` and the return-to-user work it asks for, against Linux v7.1
//! `kernel/rseq.c` and `include/linux/rseq_entry.h`.
//!
//! The areas are kernel buffers, which the ABI harness admits as user
//! memory, so the critical-section limit (`TASK_SIZE`) is lifted where a
//! case puts a descriptor or an abort handler in one.

use crate::abi_test_support::*;
use crate::rseq::Ids;
use narf_scheduler::rseq as ev;

const SIG: u64 = 0x5305_3053;
const UNREGISTER: u64 = 1;

/// A `struct rseq` with room for the extended fields, 64-byte aligned as
/// `AT_RSEQ_ALIGN` asks. The kernel writes it through its address, so every
/// access here goes through that address too.
#[repr(C, align(64))]
struct Area(core::cell::UnsafeCell<[u8; 64]>);

impl Area {
    fn new() -> Self {
        Self(core::cell::UnsafeCell::new([0xA5; 64]))
    }
    fn addr(&self) -> u64 {
        self.0.get() as u64
    }
    fn u32_at(&self, off: usize) -> u32 {
        // SAFETY: an aligned word inside the area, which outlives the call.
        unsafe { core::ptr::read_volatile((self.addr() as usize + off) as *const u32) }
    }
    fn u64_at(&self, off: usize) -> u64 {
        // SAFETY: as above.
        unsafe { core::ptr::read_volatile((self.addr() as usize + off) as *const u64) }
    }
    fn byte(&self, off: usize) -> u8 {
        // SAFETY: as above.
        unsafe { core::ptr::read_volatile((self.addr() as usize + off) as *const u8) }
    }
    fn set_u32(&self, off: usize, v: u32) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.addr() as usize + off) as *mut u32, v) }
    }
    fn set_u64(&self, off: usize, v: u64) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.addr() as usize + off) as *mut u64, v) }
    }
    /// The ids as the kernel left them: cpu_id_start, cpu_id, node, mm_cid.
    fn ids(&self) -> (u32, u32, u32, u32) {
        (
            self.u32_at(0),
            self.u32_at(4),
            self.u32_at(20),
            self.u32_at(24),
        )
    }
    fn set_ids(&self, cpu: u32, node: u32, cid: u32) {
        self.set_u32(0, cpu);
        self.set_u32(4, cpu);
        self.set_u32(20, node);
        self.set_u32(24, cid);
    }
}

fn rseq(ptr: u64, len: u64, flags: u64, sig: u64) -> Option<i64> {
    call(Syscall::Rseq.raw(), a3(ptr, len, flags, sig))
}

/// `sys_rseq` refuses what `rseq_length_valid` and the flag check refuse,
/// registers a legacy (32-byte) area by writing its initial state, and then
/// answers a second registration as `rseq_reregister` and an unregistration
/// as `rseq_unregister` do.
fn smoke_abi_rseq_register_and_unregister() -> TestResult {
    let area = Area::new();
    let ptr = area.addr();
    let outcome = with_setup(|| {
        if rseq(ptr, 31, 0, SIG) != Some(EINVAL) {
            return Err("a length below 32 is EINVAL");
        }
        if rseq(ptr + 16, 32, 0, SIG) != Some(EINVAL) {
            return Err("a 32-byte area must be 32-byte aligned");
        }
        if rseq(ptr + 32, 33, 0, SIG) != Some(EINVAL) {
            return Err("an extended area must be AT_RSEQ_ALIGN aligned");
        }
        if rseq(ptr, 32, 4, SIG) != Some(EINVAL) {
            return Err("an unknown flag is EINVAL");
        }
        if rseq(ptr, 32, UNREGISTER, SIG) != Some(EINVAL) {
            return Err("unregistering without a registration is EINVAL");
        }
        if rseq(ptr, 32, 0, SIG) != Some(0) {
            return Err("a valid legacy registration succeeds");
        }
        // `rseq_register`'s writes: rseq_cs cleared, no flags, ids
        // uninitialised; nothing past the legacy area.
        if area.ids() != (u32::MAX, u32::MAX, 0, 0) || area.u64_at(8) != 0 || area.u32_at(16) != 0 {
            return Err("registration writes the initial ids, rseq_cs and flags");
        }
        if (28..64).any(|off| area.byte(off) != 0xA5) {
            return Err("a legacy registration leaves the bytes past 28 alone");
        }
        if rseq(ptr, 32, 0, SIG) != Some(EBUSY) {
            return Err("the same registration again is EBUSY");
        }
        if rseq(ptr, 32, 0, SIG + 1) != Some(EPERM) {
            return Err("a registration with another signature is EPERM");
        }
        if rseq(ptr + 32, 32, 0, SIG) != Some(EINVAL) || rseq(ptr, 64, 0, SIG) != Some(EINVAL) {
            return Err("another area while registered is EINVAL");
        }
        if rseq(ptr, 32, UNREGISTER, SIG + 1) != Some(EPERM) {
            return Err("unregistering with another signature is EPERM");
        }
        if rseq(ptr, 64, UNREGISTER, SIG) != Some(EINVAL)
            || rseq(ptr, 32, UNREGISTER | 2, SIG) != Some(EINVAL)
        {
            return Err("unregistering another length, or with other flags, is EINVAL");
        }
        let held = crate::rseq::__test_current().map(|(p, l, s, _)| (p, l, s));
        if held != Some((ptr, 32, SIG as u32)) {
            return Err("the task holds the registration");
        }
        if rseq(ptr, 32, UNREGISTER, SIG) != Some(0) {
            return Err("unregistering the registration succeeds");
        }
        // `rseq_reset_ids`.
        if area.ids() != (0, u32::MAX, 0, 0) {
            return Err("unregistration leaves cpu_id_start 0 and cpu_id -1");
        }
        if crate::rseq::__test_current().map(|(p, ..)| p) != Some(0) {
            return Err("unregistration forgets the area");
        }
        Ok(())
    });
    crate::rseq::__test_reset(FAKE_TASK);
    outcome
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_register_and_unregister);

/// A registration longer than 32 bytes is the V2 ABI on both architectures
/// (`GENERIC_IRQ_ENTRY`), and its event word asks for an update before the
/// task returns to user mode (`rseq_force_update`).
fn smoke_abi_rseq_extended_registration_is_v2() -> TestResult {
    let area = Area::new();
    let ptr = area.addr();
    let outcome = with_setup(|| {
        if rseq(ptr, 33, 2 /* SLICE_EXT_DEFAULT_ON */, SIG) != Some(0) {
            return Err("an extended registration succeeds, with the slice flag accepted");
        }
        let word = crate::task::task_get(FAKE_TASK)
            .map(|t| t.cputime.rseq_events())
            .unwrap_or(0);
        if word & ev::HAS_V2 == 0 || word & (ev::IDS_CHANGED | ev::SCHED_SWITCH) == 0 {
            return Err("an extended registration is V2 and forces an update");
        }
        match crate::rseq::__test_current() {
            Some((p, 33, s, ids)) if p == ptr && s == SIG as u32 && ids.cpu == u32::MAX => Ok(()),
            _ => Err("the task holds the extended registration with ids uninitialised"),
        }
    });
    crate::rseq::__test_reset(FAKE_TASK);
    outcome
}
kernel_test_in!(
    "syscall_abi/rseq",
    smoke_abi_rseq_extended_registration_is_v2
);

/// One return to user mode's work, `rseq_update_usr`: the ids are written;
/// a V2 area whose read-only fields no longer hold what the kernel wrote is
/// fatal; and the critical section is looked at only after an interrupt.
fn smoke_abi_rseq_exit_updates_ids() -> TestResult {
    let new = Ids {
        cpu: 3,
        node: 1,
        cid: 2,
    };
    let fresh = Ids {
        cpu: u32::MAX,
        node: 0,
        cid: 0,
    };
    let switched = ev::SCHED_SWITCH | ev::IDS_CHANGED;
    with_setup(|| {
        let area = Area::new();
        area.set_ids(u32::MAX, 0, 0);
        area.set_u64(8, 0);
        let (ok, _) = crate::rseq::__test_exit_work(
            area.addr(),
            SIG as u32,
            u64::MAX,
            fresh,
            ev::HAS_V2 | switched,
            new,
            0x1000,
        );
        if !ok || area.ids() != (3, 3, 1, 2) {
            return Err("the V2 update writes cpu_id_start, cpu_id, node_id and mm_cid");
        }
        // The thread overwrote cpu_id: V2 dies, a legacy area is rewritten.
        area.set_u32(4, 7);
        let (ok, _) = crate::rseq::__test_exit_work(
            area.addr(),
            SIG as u32,
            u64::MAX,
            new,
            ev::HAS_V2 | switched,
            new,
            0x1000,
        );
        if ok {
            return Err("a V2 area with a changed cpu_id is fatal");
        }
        let (ok, _) = crate::rseq::__test_exit_work(
            area.addr(),
            SIG as u32,
            u64::MAX,
            new,
            ev::HAS_V1 | switched,
            new,
            0x1000,
        );
        if !ok || area.ids() != (3, 3, 1, 2) {
            return Err("a legacy area is rewritten whatever it holds");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_exit_updates_ids);

/// `struct rseq_cs` with the four bytes before `abort_ip` in `code`.
#[repr(C, align(32))]
struct Cs {
    desc: [u64; 4],
    code: [u8; 16],
}

impl Cs {
    fn new(start: u64, len: u64, sig: u32) -> Self {
        let mut cs = Self {
            desc: [0, start, len, 0],
            code: [0; 16],
        };
        cs.code[4..8].copy_from_slice(&sig.to_ne_bytes());
        cs
    }
    fn arm(&mut self) -> u64 {
        let abort = self.code.as_ptr() as u64 + 8;
        self.desc[3] = abort;
        abort
    }
    fn addr(&self) -> u64 {
        self.desc.as_ptr() as u64
    }
}

/// `rseq_update_user_cs`: inside the section the thread resumes at the abort
/// handler and `rseq_cs` is cleared; outside, only cleared. An abort handler
/// without the signature before it, at an address below 4 or at or above
/// `TASK_SIZE`, or a descriptor at or above `TASK_SIZE`, is fatal.
fn smoke_abi_rseq_critical_section_abort() -> TestResult {
    with_setup(|| {
        let area = Area::new();
        let mut cs = Cs::new(0x40_0000, 0x40, SIG as u32);
        let abort = cs.arm();
        area.set_u64(8, cs.addr());
        let inside = crate::rseq::__test_update_user_cs(
            area.addr(),
            SIG as u32,
            u64::MAX,
            0x40_0010,
            cs.addr(),
        );
        if inside != Ok(Some(abort)) || area.u64_at(8) != 0 {
            return Err("an ip inside the section resumes at abort_ip and clears rseq_cs");
        }
        area.set_u64(8, cs.addr());
        let outside = crate::rseq::__test_update_user_cs(
            area.addr(),
            SIG as u32,
            u64::MAX,
            0x40_0040,
            cs.addr(),
        );
        if outside != Ok(None) || area.u64_at(8) != 0 {
            return Err("an ip at the post-commit end is outside: rseq_cs is only cleared");
        }
        if crate::rseq::__test_update_user_cs(
            area.addr(),
            SIG as u32 + 1,
            u64::MAX,
            0x40_0010,
            cs.addr(),
        ) != Err(())
        {
            return Err("an abort_ip without the signature before it is fatal");
        }
        if crate::rseq::__test_update_user_cs(area.addr(), SIG as u32, abort, 0x40_0010, cs.addr())
            != Err(())
        {
            return Err("an abort_ip at or above TASK_SIZE is fatal");
        }
        if crate::rseq::__test_update_user_cs(
            area.addr(),
            SIG as u32,
            cs.addr(),
            0x40_0010,
            cs.addr(),
        ) != Err(())
        {
            return Err("a descriptor at or above TASK_SIZE is fatal");
        }
        cs.desc[3] = 2;
        if crate::rseq::__test_update_user_cs(
            area.addr(),
            SIG as u32,
            u64::MAX,
            0x40_0010,
            cs.addr(),
        ) != Err(())
        {
            return Err("an abort_ip below 4 is fatal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_critical_section_abort);

/// After an interrupt a V2 thread aborts its section; after a system call
/// it does not even look (`rseq_update_usr` with `user_irq` clear). Without
/// an id change, x86_64's inline path (`rseq_exit_user_update`) handles only
/// the section and leaves the ids as they are.
fn smoke_abi_rseq_exit_aborts_only_after_interrupt() -> TestResult {
    let ids = Ids {
        cpu: 0,
        node: 0,
        cid: 0,
    };
    with_setup(|| {
        let area = Area::new();
        area.set_ids(0, 0, 0);
        let mut cs = Cs::new(0x40_0000, 0x40, SIG as u32);
        let abort = cs.arm();
        area.set_u64(8, cs.addr());
        let (ok, ip) = crate::rseq::__test_exit_work(
            area.addr(),
            SIG as u32,
            u64::MAX,
            ids,
            ev::HAS_V2 | ev::SCHED_SWITCH | ev::IDS_CHANGED,
            ids,
            0x40_0010,
        );
        if !ok || ip != 0x40_0010 || area.u64_at(8) != cs.addr() {
            return Err("after a system call the section is left alone");
        }
        area.set_ids(9, 9, 9);
        let (ok, ip) = crate::rseq::__test_exit_work(
            area.addr(),
            SIG as u32,
            u64::MAX,
            Ids {
                cpu: 9,
                node: 9,
                cid: 9,
            },
            ev::HAS_V2 | ev::SCHED_SWITCH | ev::USER_IRQ,
            ids,
            0x40_0010,
        );
        if !ok || ip != abort || area.u64_at(8) != 0 {
            return Err("after an interrupt the section aborts");
        }
        let written = area.ids() == (0, 0, 0, 0);
        if cfg!(target_arch = "x86_64") == written {
            return Err("only the slow path (aarch64) writes ids that did not change");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/rseq",
    smoke_abi_rseq_exit_aborts_only_after_interrupt
);

/// `rseq_signal_deliver`: a legacy registration has its section checked for
/// every signal frame and its ids forced to update; the frame resumes at
/// the abort handler.
fn smoke_abi_rseq_signal_frame_aborts_section() -> TestResult {
    let area = Area::new();
    let ptr = area.addr();
    let mut cs = Cs::new(0x40_0000, 0x40, SIG as u32);
    let abort = cs.arm();
    let outcome = with_setup(|| {
        if rseq(ptr, 32, 0, SIG) != Some(0) {
            return Err("a legacy registration succeeds");
        }
        crate::rseq::__test_set_task_size(FAKE_TASK, u64::MAX);
        crate::rseq::__test_clear_events(FAKE_TASK);
        area.set_u64(8, cs.addr());
        let resumed = crate::rseq::signal_frame_ip(0x40_0008);
        if resumed != abort || area.u64_at(8) != 0 || crate::rseq::take_signal_failure() {
            return Err("the signal frame resumes at the abort handler");
        }
        let word = crate::task::task_get(FAKE_TASK).map_or(0, |t| t.cputime.rseq_events());
        if word & (ev::IDS_CHANGED | ev::SCHED_SWITCH) != ev::IDS_CHANGED | ev::SCHED_SWITCH {
            return Err("a legacy registration updates its ids after a signal");
        }
        // A forged section: the frame keeps the interrupted address and the
        // delivery is told to apply force_sigsegv.
        area.set_u64(8, cs.addr());
        let mut forged = Cs::new(0x40_0000, 0x40, SIG as u32 + 1);
        forged.arm();
        area.set_u64(8, forged.addr());
        if crate::rseq::signal_frame_ip(0x40_0008) != 0x40_0008
            || !crate::rseq::take_signal_failure()
        {
            return Err("a section without the signature fails the signal frame");
        }
        Ok(())
    });
    crate::rseq::__test_reset(FAKE_TASK);
    outcome
}
kernel_test_in!(
    "syscall_abi/rseq",
    smoke_abi_rseq_signal_frame_aborts_section
);

/// `rseq_fork`: a fork child keeps the registration, a CLONE_VM child does
/// not.
fn smoke_abi_rseq_fork_keeps_registration() -> TestResult {
    const CHILD: u64 = 0xC5_1E00;
    const THREAD: u64 = 0xC5_1E01;
    let area = Area::new();
    let ptr = area.addr();
    let outcome = with_setup(|| {
        if rseq(ptr, 32, 0, SIG) != Some(0) {
            return Err("a legacy registration succeeds");
        }
        crate::task::release_task(CHILD);
        crate::task::release_task(THREAD);
        let child = crate::task::Task::new_registered(CHILD, CHILD);
        let thread = crate::task::Task::new_registered(THREAD, THREAD);
        crate::rseq::fork(FAKE_TASK, CHILD, false);
        crate::rseq::fork(FAKE_TASK, THREAD, true);
        let kept = child.rseq.config() == (ptr, 32, SIG as u32)
            && child.cputime.rseq_events() & ev::HAS_V1 != 0;
        let fresh = thread.rseq.config() == (0, 0, 0) && thread.cputime.rseq_events() == 0;
        crate::task::release_task(CHILD);
        crate::task::release_task(THREAD);
        if !kept {
            return Err("a fork child keeps its parent's registration");
        }
        if !fresh {
            return Err("a CLONE_VM child starts unregistered");
        }
        Ok(())
    });
    crate::rseq::__test_reset(FAKE_TASK);
    outcome
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_fork_keeps_registration);

/// The auxv tags glibc reads before it registers.
fn smoke_abi_rseq_auxv_tags() -> TestResult {
    use crate::AuxEntry;
    if AuxEntry::RseqFeatureSize(0).tag() != 27 || AuxEntry::RseqAlign(0).tag() != 28 {
        return TestResult::Fail("AT_RSEQ_FEATURE_SIZE is 27 and AT_RSEQ_ALIGN 28");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_auxv_tags);

/// `PR_RSEQ_SLICE_EXTENSION` as a kernel without
/// `CONFIG_RSEQ_SLICE_EXTENSION` answers it: `EINVAL` with arg4 or arg5 set,
/// `ENOTSUPP` (524) for any request otherwise.
fn smoke_abi_rseq_slice_extension_prctl() -> TestResult {
    const PR_RSEQ_SLICE_EXTENSION: u64 = 79;
    const ENOTSUPP: i64 = -524;
    with_setup(|| {
        let prctl = |a: [u64; 5]| {
            call(
                Syscall::Prctl.raw(),
                SyscallArgs {
                    arg0: a[0],
                    arg1: a[1],
                    arg2: a[2],
                    arg3: a[3],
                    arg4: a[4],
                    ..Default::default()
                },
            )
        };
        for (get_set, arg3) in [(1, 0), (2, 1), (2, 0), (7, 0)] {
            if prctl([PR_RSEQ_SLICE_EXTENSION, get_set, arg3, 0, 0]) != Some(ENOTSUPP) {
                return Err("PR_RSEQ_SLICE_EXTENSION is ENOTSUPP without the extension");
            }
        }
        if prctl([PR_RSEQ_SLICE_EXTENSION, 1, 0, 1, 0]) != Some(EINVAL)
            || prctl([PR_RSEQ_SLICE_EXTENSION, 1, 0, 0, 1]) != Some(EINVAL)
        {
            return Err("PR_RSEQ_SLICE_EXTENSION with arg4 or arg5 is EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/rseq", smoke_abi_rseq_slice_extension_prctl);
