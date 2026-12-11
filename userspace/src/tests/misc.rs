// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `misc` test group (mechanically split from the original flat `tests` module).

#![allow(unused_imports)]
use super::*;

fn smoke_userspace_syscall_table_roundtrip() -> TestResult {
    use crate::{Syscall, SyscallTable};

    // Linux ABI numbering (per-arch).
    //
    // x86_64: numbers per `arch/x86/entry/syscalls/syscall_64.tbl`.
    // aarch64: numbers per `include/uapi/asm-generic/unistd.h`.
    // NARF extensions: 0x4000+ shared on every arch.
    #[cfg(target_arch = "x86_64")]
    {
        if Syscall::Read.raw() != 0 || Syscall::Write.raw() != 1 {
            return TestResult::Fail("x86_64 read/write numbers drifted");
        }
        if Syscall::from_raw(0) != Some(Syscall::Read) {
            return TestResult::Fail("from_raw(0) != Read");
        }
        if Syscall::from_raw(2) != Some(Syscall::OpenFile) {
            return TestResult::Fail("from_raw(2) != OpenFile");
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if Syscall::Read.raw() != 63 || Syscall::Write.raw() != 64 {
            return TestResult::Fail("aarch64 read/write numbers drifted");
        }
        if Syscall::from_raw(56) != Some(Syscall::Openat) {
            return TestResult::Fail("from_raw(56) != Openat");
        }
    }
    // NARF-only syscalls live in 0x4000+ regardless of arch.
    if Syscall::Submit.raw() & 0xFF00 != 0x4000 {
        return TestResult::Fail("Submit not in NARF range");
    }
    if Syscall::Bootstrap.raw() & 0xFF00 != 0x4000 {
        return TestResult::Fail("Bootstrap not in NARF range");
    }
    if Syscall::from_raw(0xDEADBEEF).is_some() {
        return TestResult::Fail("from_raw(0xDEADBEEF) should be None");
    }

    let mut t = SyscallTable::new();
    t.register(Syscall::Submit, "submit");
    t.register(Syscall::Bootstrap, "bootstrap");
    if t.len() != 2 {
        return TestResult::Fail("register did not grow table");
    }
    if t.name_of(Syscall::Submit) != Some("submit") {
        return TestResult::Fail("name_of mismatch");
    }
    if t.name_of(Syscall::Yield).is_some() {
        return TestResult::Fail("unregistered syscall should return None");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_syscall_table_roundtrip);

fn smoke_userspace_native_ring_feature_registration() -> TestResult {
    let mut table = crate::SyscallTable::new();
    crate::install_core_syscalls(&mut table);
    for call in [crate::Syscall::Bootstrap, crate::Syscall::RingKick] {
        if table.name_of(call).is_some() != cfg!(feature = "native-ring") {
            return TestResult::Fail("native ring registration disagrees with feature");
        }
        #[cfg(not(feature = "native-ring"))]
        {
            struct Probe(crate::SyscallArgs, crate::SyscallReturn);
            impl crate::TrapContext for Probe {
                fn args(&self) -> &crate::SyscallArgs {
                    &self.0
                }
                fn set_return(&mut self, ret: crate::SyscallReturn) {
                    self.1 = ret;
                }
                fn user_rsp(&self) -> u64 {
                    0
                }
                fn rip(&self) -> u64 {
                    0
                }
                fn set_rip(&mut self, _: u64) {}
                fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
                    false
                }
            }
            let mut probe = Probe(crate::SyscallArgs::default(), crate::SyscallReturn::ok(0));
            table.dispatch(call, &mut probe);
            if probe.1.status != narf_abi::NarfStatus::InvalidOp || probe.1.value != (-38i64) as u64
            {
                return TestResult::Fail("disabled native ring call did not return ENOSYS");
            }
        }
    }
    for call in [
        crate::Syscall::Read,
        crate::Syscall::Write,
        crate::Syscall::Mmap,
        crate::Syscall::GetPid,
    ] {
        if table.name_of(call).is_none() {
            return TestResult::Fail("Linux-compatible syscall missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/authority",
    smoke_userspace_native_ring_feature_registration
);

#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
fn smoke_userspace_shared_ring_kick_round_trip() -> TestResult {
    // Bootstrap mints a SharedRing pair + maps it into the user
    // AS. Drive it via the kernel-identity-mapped phys (which
    // matches the mapping a user task sees) by pushing a Noop into
    // the shared SQ, calling sys_ring_kick synchronously, and
    // reading the Completion back from the shared CQ.
    use crate::{
        install_address_space_lookup, install_core_syscalls, install_global,
        install_task_id_lookup, kernel_syscall_entry, shared_rings_for,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext, BOOTSTRAP_SHARED_RING_DEPTH,
    };
    use alloc::sync::Arc;
    use narf_abi::{
        NarfStatus, OpCode, SharedConsumer, SharedProducer, SharedRing, Submission, Tag,
    };
    use narf_memory::AddressSpace;

    static USER_AS_SR: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    fn as_lookup() -> Option<Arc<AddressSpace>> {
        USER_AS_SR.lock().clone()
    }
    static FAKE_TASK: u64 = 0xBABE;
    fn task_lookup() -> u64 {
        FAKE_TASK
    }

    // SAFETY: the test harness runs with paging enabled (its `# Safety`
    // precondition); `new_for_user` only allocates a fresh user root that
    // inherits the kernel half, leaving the active address space untouched.
    // SAFETY: Valid memory or trusted environment
    let addr_space = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Fail("new_for_user"),
    };
    *USER_AS_SR.lock() = Some(addr_space);

    install_address_space_lookup(as_lookup);
    install_task_id_lookup(task_lookup);
    // See the note in `tests/signals.rs`: `sys_kill` no longer falls back to
    // treating its target as a raw TaskId, so a harness task needs the same
    // pid mapping and registry entry a real spawn gets.
    crate::handlers::register_task_to_pid(task_lookup(), task_lookup());
    crate::handlers::register_pid_task_mapping(task_lookup(), task_lookup());
    if crate::task::task_get(task_lookup()).is_none() {
        let _ = crate::task::Task::new_registered(task_lookup(), task_lookup());
    }
    crate::fd::__test_reset();
    crate::bootstrap_init();
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }
    let mut ctx = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::Bootstrap.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK) {
        return TestResult::Fail("Bootstrap returned non-Ok");
    }
    let pair = match shared_rings_for(FAKE_TASK) {
        Some(p) => p,
        None => return TestResult::Fail("shared_rings_for None"),
    };

    type SqRing = SharedRing<Submission, BOOTSTRAP_SHARED_RING_DEPTH>;
    type CqRing = narf_abi::Completion;
    type CqRingT = SharedRing<CqRing, BOOTSTRAP_SHARED_RING_DEPTH>;

    // §8 step 5 (#1547): FAKE_TASK never goes through a spawn path,
    // so the scheduler has no domain tag for it — label it a user
    // task (USERSPACE_K) so the Noop passes the domain leg, exactly
    // as a real user task's submission would.
    #[cfg(feature = "kernel-test")]
    narf_scheduler::__set_task_active_domain_for_test(
        narf_scheduler::TaskId(FAKE_TASK),
        narf_lib::id::DomainId::USERSPACE_K,
    );

    // SAFETY: `pair.sq_phys` is the identity-mapped phys base of the SQ ring the
    // Bootstrap syscall just allocated with `BOOTSTRAP_SHARED_RING_DEPTH`, so it is
    // a valid, uniquely-owned `SqRing` for this producer to wrap.
    // SAFETY: Valid memory or trusted environment
    let mut sq_prod = unsafe {
        SharedProducer::<Submission, BOOTSTRAP_SHARED_RING_DEPTH>::from_raw(
            pair.sq_phys.kernel_mut_ptr::<SqRing>(),
        )
    };
    let mut sub = Submission::noop(Tag::new(0xFEED));
    sub.op = OpCode::Noop;
    if sq_prod.try_send(sub).is_err() {
        return TestResult::Fail("shared SQ try_send");
    }

    let mut ctx = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::RingKick.raw(), &mut ctx);
    let processed = match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK => r.value,
        _ => return TestResult::Fail("RingKick non-Ok"),
    };
    if processed != 1 {
        return TestResult::Fail("RingKick processed != 1");
    }

    // SAFETY: `pair.cq_phys` is the identity-mapped phys base of the CQ ring the
    // Bootstrap syscall just allocated with `BOOTSTRAP_SHARED_RING_DEPTH`, so it is
    // a valid, uniquely-owned `CqRingT` for this consumer to wrap.
    // SAFETY: Valid memory or trusted environment
    let mut cq_cons = unsafe {
        SharedConsumer::<CqRing, BOOTSTRAP_SHARED_RING_DEPTH>::from_raw(
            pair.cq_phys.kernel_mut_ptr::<CqRingT>(),
        )
    };
    let comp = match cq_cons.try_recv() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("shared CQ try_recv"),
    };
    if comp.tag != 0xFEED {
        let msg = alloc::format!(
            "comp tag mismatch: got {:#x} want 0xfeed (status {:?}, processed {})",
            comp.tag,
            comp.status,
            processed,
        );
        let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
        return TestResult::Fail(s);
    }
    if comp.status != NarfStatus::Ok {
        return TestResult::Fail("comp status not Ok");
    }

    // §8 step 5, negative leg (#1547): re-label the task into a
    // driver domain and kick a second Noop — the op must not run
    // and the completion must be Forbidden (DomainMismatch).
    #[cfg(feature = "kernel-test")]
    narf_scheduler::__set_task_active_domain_for_test(
        narf_scheduler::TaskId(FAKE_TASK),
        narf_lib::id::DomainId::DRIVER_0,
    );
    let sub2 = Submission::noop(Tag::new(0xFEED2));
    if sq_prod.try_send(sub2).is_err() {
        return TestResult::Fail("shared SQ try_send (wrong-domain)");
    }
    let mut ctx2 = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::RingKick.raw(), &mut ctx2);
    let processed2 = match ctx2.ret {
        Some(r) if r.status == SyscallReturn::OK => r.value,
        _ => return TestResult::Fail("RingKick (wrong-domain) non-Ok"),
    };
    if processed2 != 1 {
        return TestResult::Fail("RingKick (wrong-domain) processed != 1");
    }
    let comp2 = match cq_cons.try_recv() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("shared CQ try_recv (wrong-domain)"),
    };
    if comp2.tag != 0xFEED2 || comp2.status != NarfStatus::Forbidden {
        return TestResult::Fail("wrong-domain completion was not Forbidden");
    }

    *USER_AS_SR.lock() = None;
    crate::fd::__test_reset();
    crate::handlers::__test_bootstrap_reset();
    __test_clear_global();
    TestResult::Pass
}
#[cfg(all(target_arch = "x86_64", not(feature = "user-mode-e2e")))]
#[cfg(feature = "native-ring")]
kernel_test_in!(
    "userspace/authority",
    smoke_userspace_shared_ring_kick_round_trip
);

#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
fn smoke_userspace_bootstrap_rings_round_trip() -> TestResult {
    // Full Bootstrap path: mint config page + ring pair, spawn
    // an `abi::Dispatcher` task on the kernel-side ends, and
    // drive a Noop submission round-trip from the user-side ends
    // (which the test takes via `take_user_ends`).
    use crate::{
        install_address_space_lookup, install_core_syscalls, install_global,
        install_task_id_lookup, kernel_syscall_entry, syscall::__test_clear_global, Syscall,
        SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_abi::{Dispatcher, NarfStatus, Submission, Tag};
    use narf_memory::AddressSpace;

    static USER_AS_RT: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    fn rt_as_lookup() -> Option<Arc<AddressSpace>> {
        USER_AS_RT.lock().clone()
    }
    static FAKE_TASK: u64 = 0xBEEF;
    fn rt_task_lookup() -> u64 {
        FAKE_TASK
    }

    // SAFETY: the test harness runs with paging enabled (its `# Safety`
    // precondition); `new_for_user` only allocates a fresh user root that
    // inherits the kernel half, leaving the active address space untouched.
    // SAFETY: Valid memory or trusted environment
    let addr_space = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Fail("new_for_user failed"),
    };
    *USER_AS_RT.lock() = Some(addr_space);

    install_address_space_lookup(rt_as_lookup);
    install_task_id_lookup(rt_task_lookup);
    crate::bootstrap_init();
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // Fire Bootstrap.
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }
    let mut ctx = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::Bootstrap.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK) {
        *USER_AS_RT.lock() = None;
        __test_clear_global();
        crate::handlers::__test_bootstrap_reset();
        return TestResult::Fail("Bootstrap returned non-Ok");
    }

    // Take the kernel-side ring ends and spawn an abi::Dispatcher
    // on them. Take the user-side ends to drive the rings.
    let kernel_ends = match crate::take_kernel_ends(FAKE_TASK) {
        Some(e) => e,
        None => {
            *USER_AS_RT.lock() = None;
            __test_clear_global();
            crate::handlers::__test_bootstrap_reset();
            return TestResult::Fail("kernel ring ends missing post-Bootstrap");
        }
    };
    let user_ends = match crate::take_user_ends(FAKE_TASK) {
        Some(e) => e,
        None => {
            *USER_AS_RT.lock() = None;
            __test_clear_global();
            crate::handlers::__test_bootstrap_reset();
            return TestResult::Fail("user ring ends missing post-Bootstrap");
        }
    };

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(kernel_ends.sq_drain, kernel_ends.cq_prod);
        d.run().await;
    });
    narf_scheduler::spawn(async move {
        let mut sq = user_ends.sq_prod;
        let mut cq = user_ends.cq_drain;
        // Submit a Noop with tag 0xABCD.
        let tag = Tag::new(0xABCD);
        sq.send(Submission::noop(tag)).await.unwrap();
        let comp = cq.recv().await.unwrap();
        if comp.tag() == tag && comp.status == NarfStatus::Ok {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(2, Ordering::Relaxed);
        }
        // Drop our halves so the dispatcher's recv unblocks-into-EOF
        // and run_until_empty can drain.
        core::mem::drop(sq);
        core::mem::drop(cq);
    });

    narf_scheduler::run_until_empty();

    *USER_AS_RT.lock() = None;
    __test_clear_global();
    crate::handlers::__test_bootstrap_reset();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("completion didn't match submission tag/status"),
        _ => TestResult::Fail("user-side task didn't complete"),
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
kernel_test_in!(
    "userspace/authority",
    smoke_userspace_bootstrap_rings_round_trip
);

fn smoke_userspace_chdir_getcwd_round_trip() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    // Verify the per-task cwd state round-trips through Chdir +
    // Getcwd. Drive both through the synthetic TrapContext path so
    // we exercise install_core_syscalls' slot wiring as well as
    // the handler bodies.
    use crate::{
        cwd_of, install_core_syscalls, install_global, install_task_id_lookup,
        kernel_syscall_entry, syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn,
        SyscallTable, TrapContext,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    static FAKE_TASK: AtomicU64 = AtomicU64::new(0xCDD0);
    fn task_lookup() -> u64 {
        FAKE_TASK.load(Ordering::Relaxed)
    }
    install_task_id_lookup(task_lookup);
    // See the note in `tests/signals.rs`: `sys_kill` no longer falls back to
    // treating its target as a raw TaskId, so a harness task needs the same
    // pid mapping and registry entry a real spawn gets.
    crate::handlers::register_task_to_pid(task_lookup(), task_lookup());
    crate::handlers::register_pid_task_mapping(task_lookup(), task_lookup());
    if crate::task::task_get(task_lookup()).is_none() {
        let _ = crate::task::Task::new_registered(task_lookup(), task_lookup());
    }

    crate::handlers::__test_cwd_reset();
    crate::cwd_init();
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // chdir now validates that the target is a real directory, so back
    // `/foo` with a mounted MemFs. Capture the handle so we can unmount
    // on every exit — a leaked MemFs grows the shared kernel-test heap.
    let foo_mount = {
        use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
        let auth = bootstrap_mount_authority();
        registry()
            .mount(&auth, "/foo", MemFs::with_seeds("foo-test", &[]))
            .ok()
    };
    let unmount_foo = || {
        if let Some(h) = &foo_mount {
            let _ = narf_filesystem::registry().unmount(h, "/foo");
        }
    };

    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    // Default cwd should be `/` even before any Chdir call.
    if cwd_of(FAKE_TASK.load(Ordering::Relaxed)).as_str() != "/" {
        __test_clear_global();
        crate::handlers::__test_cwd_reset();
        unmount_foo();
        return TestResult::Fail("default cwd was not /");
    }

    // Chdir("/foo") — Linux ABI: a single NUL-terminated path in arg0
    // (no length arg).
    let target: &str = "/foo\0";
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: target.as_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Chdir.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK) {
        __test_clear_global();
        crate::handlers::__test_cwd_reset();
        unmount_foo();
        return TestResult::Fail("Chdir(/foo) did not Ok");
    }

    // Getcwd into a 16-byte buffer; expect length 4 and `/foo\0`.
    let mut buf = [0u8; 16];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: buf.as_mut_ptr() as u64,
            arg1: buf.len() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getcwd.raw(), &mut ctx);
    // `fs/d_path.c::SYSCALL_DEFINE2(getcwd)` prepends the NUL before the path
    // (`prepend_char(&b, 0)`), so the returned length COUNTS it: `/foo` is 5,
    // not 4. glibc's getcwd uses this to size its own allocation.
    let len_ok = matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK && r.value == 5);
    let bytes_ok = &buf[..5] == b"/foo\0";

    // Buffer-too-small path: a 3-byte buf can't fit `/foo\0`. The
    // handler must surface InvalidOp without writing past the buf.
    let mut tiny = [0u8; 3];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: tiny.as_mut_ptr() as u64,
            arg1: tiny.len() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getcwd.raw(), &mut ctx);
    // Linux getcwd returns ERANGE when the buffer is too small for the path.
    let small_invalid = matches!(ctx.ret, Some(r) if (r.value as i64) == -34);

    // Nonexistent directory rejected. (Relative paths are now resolved
    // against the cwd; an absolute path with no backing dir fails the
    // existence check.) sys_chdir surfaces failure as `ok((-1i64) as
    // u64)` rather than `invalid_op`: the user-runtime asm wrapper only
    // observes the value register, so the -1 sentinel is the
    // wire-visible "no" the libc shim sees.
    let bad: &str = "/nonexistent\0";
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: bad.as_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Chdir.raw(), &mut ctx);
    // A chdir to a path no mount covers is -ENOENT (`filename_lookup`), not
    // the `-1` sentinel this used to assert.
    let rel_rejected = matches!(
        ctx.ret,
        Some(r) if r.status == SyscallReturn::OK && r.value == (-2i64) as u64,
    );

    __test_clear_global();
    crate::handlers::__test_cwd_reset();
    unmount_foo();

    if !len_ok {
        return TestResult::Fail("Getcwd did not return strlen+1 (5) for `/foo`");
    }
    if !bytes_ok {
        return TestResult::Fail("Getcwd buffer did not match `/foo\\0`");
    }
    if !small_invalid {
        return TestResult::Fail("Getcwd with too-small buf did not surface ERANGE");
    }
    if !rel_rejected {
        return TestResult::Fail("Chdir of an unmounted path did not return -ENOENT");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_chdir_getcwd_round_trip);

fn smoke_userspace_syscall_dispatch_via_global() -> TestResult {
    // Install a global table with a live plain handler for
    // Syscall::Yield; kernel_syscall_entry_plain(104, …) routes
    // to it. Unregistered numbers return -ENOSYS (InvalidOp status).
    use crate::{
        install_global, kernel_syscall_entry_plain, syscall::__test_clear_global, Syscall,
        SyscallArgs, SyscallReturn, SyscallTable,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    __test_clear_global();

    static SEEN_ARG: AtomicU64 = AtomicU64::new(0);
    SEEN_ARG.store(0, Ordering::Relaxed);

    let mut table = SyscallTable::new();
    table.install_fn(Syscall::Yield, "yield", |args: &SyscallArgs| {
        SEEN_ARG.store(args.arg0, Ordering::Relaxed);
        SyscallReturn::ok(args.arg0.wrapping_add(1))
    });
    install_global(table);

    // Happy path.
    let args = SyscallArgs {
        arg0: 0x41,
        ..SyscallArgs::default()
    };
    let r = kernel_syscall_entry_plain(Syscall::Yield.raw(), &args);
    if r != SyscallReturn::ok(0x42) {
        __test_clear_global();
        return TestResult::Fail("registered handler return mismatch");
    }
    if SEEN_ARG.load(Ordering::Relaxed) != 0x41 {
        __test_clear_global();
        return TestResult::Fail("handler did not observe args.arg0");
    }

    // Unknown number → `not_implemented()`: -ENOSYS in the value register,
    // `InvalidOp` still in the status word.
    //
    // This asserted plain `invalid_op()`, whose value is 0. The status half
    // was right and is unchanged; the value half was the bug, because that is
    // the register the Linux ABI returns, so every syscall this kernel does
    // not implement reported success. Both halves are checked separately so a
    // regression names which one moved.
    let r2 = kernel_syscall_entry_plain(999, &args);
    if r2.status != SyscallReturn::INVALID_OP {
        __test_clear_global();
        return TestResult::Fail("unknown number did not surface an InvalidOp status");
    }
    if r2.value == 0 {
        __test_clear_global();
        return TestResult::Fail("unknown syscall number reported success to userspace");
    }
    if r2.value as i64 != -38 {
        __test_clear_global();
        return TestResult::Fail("unknown number did not surface -ENOSYS");
    }

    // Known number without a handler → the same `not_implemented()` answer
    // as an unknown one. This table registered only `Yield`, so `Write` is a
    // name the build knows with nothing installed behind it — which for a
    // caller is indistinguishable from absent, and Linux says -ENOSYS for
    // both (`sys_ni_syscall` serves every unwired entry in its table).
    let r3 = kernel_syscall_entry_plain(Syscall::Write.raw(), &args);
    if r3.status != SyscallReturn::INVALID_OP {
        __test_clear_global();
        return TestResult::Fail("handler-less number did not surface an InvalidOp status");
    }
    if r3.value == 0 {
        __test_clear_global();
        return TestResult::Fail("handler-less syscall number reported success to userspace");
    }
    if r3.value as i64 != -38 {
        __test_clear_global();
        return TestResult::Fail("handler-less number did not surface -ENOSYS");
    }

    // After __test_clear_global there is no table at all — pre-boot /
    // post-shutdown safety. Not the same condition as an absent number, but
    // the answer to "can you run this syscall" is still no, and 0 is the one
    // answer it must not be.
    __test_clear_global();
    let r4 = kernel_syscall_entry_plain(Syscall::Yield.raw(), &args);
    if r4.status != SyscallReturn::INVALID_OP {
        return TestResult::Fail("no global should surface an InvalidOp status");
    }
    if r4.value == 0 {
        return TestResult::Fail("a syscall with no table installed reported success");
    }
    if r4.value as i64 != -38 {
        return TestResult::Fail("no global should surface -ENOSYS");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_syscall_dispatch_via_global);

fn smoke_userspace_raw_handler_dispatch() -> TestResult {
    // Install a RawSyscallHandler and confirm it observes the
    // TrapContext, can set the return, and (on x86_64) can ask to
    // redirect to kernel — though we only exercise the non-redirect
    // path synchronously here since actual redirection requires a
    // live trap frame.
    use crate::{
        install_global, syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn,
        SyscallTable, TrapContext,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    __test_clear_global();
    static SEEN: AtomicU64 = AtomicU64::new(0);
    SEEN.store(0, Ordering::Relaxed);

    let mut t = SyscallTable::new();
    t.install_raw_fn(Syscall::Yield, "yield_raw", |ctx: &mut dyn TrapContext| {
        SEEN.store(ctx.args().arg0, Ordering::Relaxed);
        ctx.set_return(SyscallReturn::ok(ctx.args().arg0.wrapping_add(10)));
    });
    install_global(t);

    // Synthetic TrapContext — not a live trap, just exercising the
    // dispatch path.
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
        redirect_attempts: u32,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            self.redirect_attempts += 1;
            true
        }
    }

    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 5,
            ..Default::default()
        },
        ret: None,
        redirect_attempts: 0,
    };
    crate::kernel_syscall_entry(Syscall::Yield.raw(), &mut ctx);

    if SEEN.load(Ordering::Relaxed) != 5 {
        __test_clear_global();
        return TestResult::Fail("raw handler did not see args.arg0");
    }
    if ctx.ret != Some(SyscallReturn::ok(15)) {
        __test_clear_global();
        return TestResult::Fail("raw handler return not delivered via set_return");
    }

    // Raw handler wins over a plain handler on the same slot.
    __test_clear_global();
    let mut t2 = SyscallTable::new();
    t2.install_fn(Syscall::Sleep, "sleep_plain", |_| SyscallReturn::ok(111));
    t2.install_raw_fn(Syscall::Sleep, "sleep_raw", |ctx: &mut dyn TrapContext| {
        ctx.set_return(SyscallReturn::ok(222));
    });
    install_global(t2);
    let mut ctx2 = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
        redirect_attempts: 0,
    };
    crate::kernel_syscall_entry(Syscall::Sleep.raw(), &mut ctx2);
    if ctx2.ret != Some(SyscallReturn::ok(222)) {
        __test_clear_global();
        return TestResult::Fail("raw handler did not win over plain handler");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_raw_handler_dispatch);

fn smoke_userspace_process_id_and_aux() -> TestResult {
    use crate::{alloc_pid, AuxEntry, ExecImage, ExecKind, ProcessId, Segment, SegmentFlags};

    if ProcessId::KERNEL.raw() != 0 {
        return TestResult::Fail("KERNEL pid reservation wrong");
    }
    let a = alloc_pid();
    let b = alloc_pid();
    if a == b || a.raw() == 0 || b.raw() == 0 {
        return TestResult::Fail("alloc_pid did not mint distinct non-zero ids");
    }

    // Aux tag values match <elf.h>.
    assert!(AuxEntry::Null.tag() == 0);
    assert!(AuxEntry::Entry(0).tag() == 9);
    assert!(AuxEntry::Pagesz(4096).tag() == 6);

    // Segment flags compose.
    let rx = SegmentFlags::READ | SegmentFlags::EXEC;
    if !rx.contains(SegmentFlags::READ) || !rx.contains(SegmentFlags::EXEC) {
        return TestResult::Fail("SegmentFlags::contains broken");
    }
    if rx.contains(SegmentFlags::WRITE) {
        return TestResult::Fail("RX flags should not contain WRITE");
    }

    let mut img = ExecImage::empty(ExecKind::Elf64Dyn);
    img.entry = 0x4000;
    img.segments.push(Segment {
        vaddr: 0x4000,
        file_off: 0,
        file_size: 0x1000,
        mem_size: 0x1000,
        flags: rx,
    });
    if img.entry != 0x4000 || img.segments.len() != 1 {
        return TestResult::Fail("ExecImage assembly broke");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_process_id_and_aux);

fn smoke_userspace_setuid_setgid_round_trip() -> TestResult {
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };

    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    struct CredReset;
    impl Drop for CredReset {
        fn drop(&mut self) {
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_caps_reset();
        }
    }
    let _cred_reset = CredReset;

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_uidgid_reset();

    fn call(s: Syscall, arg0: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        ctx.ret
    }

    // Default identity is (0, 0).
    let u0 = call(Syscall::GetUid, 0).map(|r| r.value).unwrap_or(!0);
    let g0 = call(Syscall::GetGid, 0).map(|r| r.value).unwrap_or(!0);
    if u0 != 0 || g0 != 0 {
        return TestResult::Fail("default uid/gid not (0, 0)");
    }

    // GID FIRST, then uid — the order matters and it is not stylistic.
    // `setuid` away from root clears the capability sets
    // (cap_emulate_setxuid), so a `setgid` afterwards has no CAP_SETGID
    // and is refused. Dropping the group while still privileged and the
    // uid last is the correct privilege-drop sequence; doing it the other
    // way round is the classic bug where a process believes it shed its
    // group membership and did not.
    let _ = call(Syscall::SetGid, 56);
    let u1 = call(Syscall::GetUid, 0).map(|r| r.value).unwrap_or(!0);
    let g1 = call(Syscall::GetGid, 0).map(|r| r.value).unwrap_or(!0);
    if u1 != 0 || g1 != 56 {
        return TestResult::Fail("setgid did not stick / overwrote uid");
    }

    // setuid(1234) → getuid sees 1234; gid unchanged.
    let _ = call(Syscall::SetUid, 1234);
    let u2 = call(Syscall::GetUid, 0).map(|r| r.value).unwrap_or(!0);
    let g2 = call(Syscall::GetGid, 0).map(|r| r.value).unwrap_or(!0);
    if u2 != 1234 || g2 != 56 {
        return TestResult::Fail("setuid did not stick");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_setuid_setgid_round_trip);

fn smoke_userspace_rlimit_round_trip() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, rlimit_init,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };

    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_rlimit_reset();
    rlimit_init();

    // Default RLIMIT_NOFILE (resource 7) is (1024, 524288).
    let mut out = [0u64; 2];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 7,
            arg1: out.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getrlimit.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK && r.value == 0) {
        return TestResult::Fail("getrlimit(NOFILE) did not return OK");
    }
    if out != [1024, 524288] {
        return TestResult::Fail("default RLIMIT_NOFILE not (1024, 524288)");
    }

    // Default RLIMIT_STACK (resource 3) is (8 MiB, INFINITY).
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 3,
            arg1: out.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getrlimit.raw(), &mut ctx);
    if out != [8 * 1024 * 1024, !0u64] {
        return TestResult::Fail("default RLIMIT_STACK not (8 MiB, INFINITY)");
    }

    // setrlimit(NOFILE, (1024, 2048)) sticks across a re-read.
    let new_pair: [u64; 2] = [1024, 2048];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 7,
            arg1: new_pair.as_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Setrlimit.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK && r.value == 0) {
        return TestResult::Fail("setrlimit did not return OK");
    }

    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 7,
            arg1: out.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getrlimit.raw(), &mut ctx);
    if out != [1024, 2048] {
        return TestResult::Fail("setrlimit did not stick");
    }

    // Linux validates the resource number before touching the output pointer
    // and reports the precise errno, EINVAL.
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: 99,
            arg1: out.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Getrlimit.raw(), &mut ctx);
    let bad_resource_rejected = matches!(
        ctx.ret,
        Some(r) if r.status == SyscallReturn::OK && r.value == (-22i64) as u64,
    );
    if !bad_resource_rejected {
        return TestResult::Fail("getrlimit(99) was not rejected");
    }

    crate::handlers::__test_rlimit_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_rlimit_round_trip);

fn smoke_userspace_priority_round_trip() -> TestResult {
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, nice_init,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_nice_reset();
    nice_init();

    fn call(s: Syscall, arg0: u64, arg1: u64, arg2: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                arg1,
                arg2,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        ctx.ret
    }

    // Default nice = 0 → wire value 20 (0 + 20 shift).
    let r = call(Syscall::Getpriority, 0, 0, 0)
        .map(|r| r.value)
        .unwrap_or(!0);
    if r != 20 {
        return TestResult::Fail("default nice wire value not 20");
    }

    // setpriority(PRIO_PROCESS, 0, 5).
    let r = call(Syscall::Setpriority, 0, 0, 5);
    if !matches!(r, Some(rr) if rr.status == SyscallReturn::OK && rr.value == 0) {
        return TestResult::Fail("setpriority(5) did not return OK");
    }

    // Re-read: Linux nice_to_rlimit wire value = 20 - nice = 15.
    let r = call(Syscall::Getpriority, 0, 0, 0)
        .map(|r| r.value)
        .unwrap_or(!0);
    if r != 15 {
        return TestResult::Fail("setpriority did not stick");
    }

    // Linux clamps an out-of-range niceval to MAX_NICE(19) rather than
    // rejecting it, so the call succeeds and the readback reflects the clamp
    // (wire = 20 - 19 = 1).
    let r = call(Syscall::Setpriority, 0, 0, 100);
    if !matches!(r, Some(rr) if rr.status == SyscallReturn::OK && rr.value == 0) {
        return TestResult::Fail("setpriority(100) did not clamp and return OK");
    }
    let r = call(Syscall::Getpriority, 0, 0, 0)
        .map(|r| r.value)
        .unwrap_or(!0);
    if r != 1 {
        return TestResult::Fail("setpriority(100) did not clamp to MAX_NICE(19)");
    }

    // Restoring the default removes the sparse compatibility-state row. This
    // is what lets default-only getpriority traffic stay off the shared table
    // lock. Use the raw hook because Linux correctly forbids an unprivileged
    // task at nice 19 from lowering itself back to nice 0.
    if !crate::handlers::__test_write_current_nice(0) {
        return TestResult::Fail("raw nice reset failed");
    }
    if crate::handlers::__test_nice_storage_len() != 0 {
        return TestResult::Fail("default nice retained a sparse table row");
    }
    let r = call(Syscall::Getpriority, 0, 0, 0)
        .map(|r| r.value)
        .unwrap_or(!0);
    if r != 20 {
        return TestResult::Fail("restored default nice wire value not 20");
    }

    // Out-of-range `which` is -EINVAL, matching Linux
    // SYSCALL_DEFINE2(getpriority)'s `which > PRIO_USER || which <
    // PRIO_PROCESS` rejection.
    //
    // The probe used to be 1 (PRIO_PGRP) with a comment calling it "bad
    // which" — but 1 is not > PRIO_USER(2), so it was never bad in Linux
    // either; it only looked rejected because the scope was unimplemented.
    // 3 is genuinely out of range.
    let r = call(Syscall::Getpriority, 3, 0, 0);
    let bad_which = matches!(
        r,
        Some(rr) if rr.status == SyscallReturn::OK && rr.value == (-22i64) as u64,
    );
    if !bad_which {
        return TestResult::Fail("getpriority(PRIO_PGRP) was not rejected");
    }

    crate::handlers::__test_nice_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_priority_round_trip);

fn smoke_userspace_umask_round_trip() -> TestResult {
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        umask_init, Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_umask_reset();
    umask_init();

    fn call(arg0: u64) -> u64 {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::Umask.raw(), &mut ctx);
        ctx.ret.map(|r| r.value).unwrap_or(!0)
    }

    // First umask call: returns the default 0o022, sets new = 0o077.
    let first = call(0o077);
    if first != 0o022 {
        return TestResult::Fail("first umask did not return default 0o022");
    }
    // Second call: returns the just-set 0o077, sets new = 0o002.
    let second = call(0o002);
    if second != 0o077 {
        return TestResult::Fail("umask did not stick");
    }
    // High bits dropped: 0o7777 → low 9 bits = 0o777.
    let _ = call(0o7777);
    let after = call(0o022);
    if after != 0o777 {
        return TestResult::Fail("umask did not mask to low 9 bits");
    }

    crate::handlers::__test_umask_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_umask_round_trip);

fn smoke_userspace_sched_affinity_round_trip() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    narf_scheduler::__reset_queues_for_test();
    let spec = narf_scheduler::TaskSpec {
        affinity: narf_scheduler::Affinity::any(),
        ..narf_scheduler::TaskSpec::unthrottled()
    };
    let target = narf_scheduler::spawn_with_spec(core::future::pending::<()>(), spec);

    // Linux copies the kernel mask width (`cpumask_size()`), not the
    // caller's entire buffer.
    let mut mask = [0xFFu8; narf_lib::percpu::MAX_CPUS / 8 + 8];
    let size = narf_lib::smp::cpumask_size();
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: target.raw(),
            arg1: mask.len() as u64,
            arg2: mask.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::SchedGetaffinity.raw(), &mut ctx);
    let n = match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK => r.value,
        _ => return TestResult::Fail("sched_getaffinity did not return OK"),
    };
    if n as usize != size {
        return TestResult::Fail("sched_getaffinity byte-count != kernel mask width");
    }
    if narf_lib::cpumask::CpuMask::from_le_bytes(&mask[..size]).0 != narf_lib::smp::online_bitmap()
    {
        return TestResult::Fail("sched_getaffinity did not report online allowed CPUs");
    }
    if mask[size..].iter().any(|&b| b != 0xFF) {
        return TestResult::Fail("sched_getaffinity overwrote beyond kernel mask");
    }

    // sched_setaffinity updates the target task's real hard mask.
    let mut in_mask = [0u8; 16];
    in_mask[0] = 1;
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: target.raw(),
            arg1: in_mask.len() as u64,
            arg2: in_mask.as_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::SchedSetaffinity.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK && r.value == 0) {
        return TestResult::Fail("sched_setaffinity did not return 0");
    }
    if narf_scheduler::task_affinity(target)
        != Some(narf_scheduler::CpuSet::single(narf_scheduler::CpuId::BOOT))
    {
        return TestResult::Fail("sched_setaffinity did not update scheduler state");
    }

    // Tiny size rejected.
    let mut tiny = [0u8; 4];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: target.raw(),
            arg1: tiny.len() as u64,
            arg2: tiny.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::SchedGetaffinity.raw(), &mut ctx);
    let tiny_rejected = matches!(
        ctx.ret,
        Some(r) if r.status == SyscallReturn::OK && r.value == (-22i64) as u64,
    );
    if !tiny_rejected {
        return TestResult::Fail("sched_getaffinity did not reject tiny buf");
    }

    narf_scheduler::__reset_queues_for_test();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_sched_affinity_round_trip);

fn smoke_userspace_prctl_name_round_trip() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, prctl_init,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_prctl_reset();
    prctl_init();

    fn call(op: u64, a: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0: op,
                arg1: a,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::Prctl.raw(), &mut ctx);
        ctx.ret
    }

    // PR_SET_NAME = 15, PR_GET_NAME = 16.
    let want = b"hello-task\0";
    let r = call(15, want.as_ptr() as u64);
    if !matches!(r, Some(rr) if rr.status == SyscallReturn::OK && rr.value == 0) {
        return TestResult::Fail("PR_SET_NAME did not return 0");
    }

    let mut buf = [0u8; 16];
    let r = call(16, buf.as_mut_ptr() as u64);
    if !matches!(r, Some(rr) if rr.status == SyscallReturn::OK && rr.value == 0) {
        return TestResult::Fail("PR_GET_NAME did not return 0");
    }
    if &buf[..10] != b"hello-task" || buf[10] != 0 {
        return TestResult::Fail("PR_GET_NAME did not retrieve the set name");
    }

    // PR_SET_DUMPABLE / PR_GET_DUMPABLE round-trip.
    let _ = call(4, 0); // set dumpable = false
    let r = call(3, 0).map(|r| r.value).unwrap_or(!0);
    if r != 0 {
        return TestResult::Fail("PR_SET_DUMPABLE(false) did not stick");
    }
    let _ = call(4, 1);
    let r = call(3, 0).map(|r| r.value).unwrap_or(!0);
    if r != 1 {
        return TestResult::Fail("PR_SET_DUMPABLE(true) did not stick");
    }

    // Unknown op rejected with -EINVAL (Linux's answer for an unrecognised
    // prctl option; NOT the -1/EPERM sentinel).
    let r = call(99, 0);
    let unknown_rejected = matches!(
        r,
        Some(rr) if rr.status == SyscallReturn::OK && rr.value == (-22i64) as u64,
    );
    if !unknown_rejected {
        return TestResult::Fail("prctl(99) must return -EINVAL");
    }

    // PR_FUTEX_HASH = 78: GET_SLOTS (2) reports NARF's global 64-bucket
    // futex table (`FUTEX_BUCKET_COUNT`); SET_SLOTS (1) and unknown
    // sub-ops are EINVAL (SET_SLOTS is out of scope — there is no
    // per-process private hash to resize).
    let r = call(78, 2);
    let slots_ok = matches!(
        r,
        Some(rr) if rr.status == SyscallReturn::OK && rr.value == 64,
    );
    if !slots_ok {
        return TestResult::Fail("PR_FUTEX_HASH GET_SLOTS did not return 64");
    }
    for sub in [1u64, 99] {
        let r = call(78, sub);
        let rejected = matches!(
            r,
            Some(rr) if rr.status == SyscallReturn::OK && rr.value == (-22i64) as u64,
        );
        if !rejected {
            return TestResult::Fail("PR_FUTEX_HASH non-GET_SLOTS must return -EINVAL");
        }
    }

    crate::handlers::__test_prctl_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_prctl_name_round_trip);

fn smoke_userspace_futex_wait_and_wake_no_op() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel stack/heap pointers as stand-in user buffers.
    // `validate_user_range` confines a real syscall to the user half, so the
    // scoped opt-in is what keeps the fixture working without weakening the
    // production predicate. See `handlers::kernel_buffers_guard`.
    //
    // Required on aarch64 and merely invisible on x86_64: there, kernel data
    // sits in the low identity map (virt == phys, below `USER_VA_LIMIT`), so a
    // kernel pointer satisfies `in_user_half` by accident. aarch64 kernel
    // pointers are `0xFFFF_FF80_…` in the high half and are correctly
    // rejected, so the fixture only worked on one architecture.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // A REAL futex word. This test used to pass `arg0 = 0` and assert that
    // FUTEX_WAIT returned 0 — which only held because the handler special-
    // cased a null word into a "spurious wake". That special case existed,
    // by its own comment, "so wake-path smokes run without a backing
    // mapping": production behaviour bent to suit this fixture, which then
    // pinned the bend in place. `get_futex_key` faults a null word with
    // -EFAULT, so the word is now real and the assertions are the genuine
    // outcomes.
    let word: u32 = 1;
    let uaddr = &word as *const u32 as u64;

    fn call_at(uaddr: u64, op: u64, val: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0: uaddr,
                arg1: op,
                arg2: val,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::Futex.raw(), &mut ctx);
        ctx.ret
    }
    let call = |op: u64| call_at(uaddr, op, 0);

    // FUTEX_WAIT (0) with `*uaddr != val` → -EAGAIN, without blocking:
    // `futex_wait_setup` compares the word against the expected value and
    // bails when they differ, which is how a racing wake is detected. The
    // word is 1 and `val` is 0, so this takes that arm.
    if !matches!(call(0), Some(r) if r.status == SyscallReturn::OK && r.value == (-11i64) as u64) {
        return TestResult::Fail("FUTEX_WAIT on a mismatched word must be -EAGAIN");
    }
    // FUTEX_WAKE (1) → 0 woken; nobody is parked on this word.
    if !matches!(call(1), Some(r) if r.status == SyscallReturn::OK && r.value == 0) {
        return TestResult::Fail("FUTEX_WAKE did not report 0 waiters woken");
    }
    // FUTEX_WAIT | FUTEX_PRIVATE (0x80) — the private bit is stripped, so
    // this behaves exactly as the plain wait above.
    if !matches!(call(0x80), Some(r) if r.status == SyscallReturn::OK && r.value == (-11i64) as u64)
    {
        return TestResult::Fail("FUTEX_WAIT_PRIVATE did not strip the private bit");
    }
    // And the null word the old fixture relied on is -EFAULT.
    if !matches!(call_at(0, 0, 0), Some(r) if r.status == SyscallReturn::OK && r.value == (-14i64) as u64)
    {
        return TestResult::Fail("FUTEX_WAIT on a null word must be -EFAULT");
    }
    // `kernel/futex/syscalls.c::do_futex` falls off its switch to
    // `return -ENOSYS;` for an op it does not implement — the errno that
    // tells a caller "this kernel lacks the operation", which is what glibc
    // uses to pick a fallback path. The `-1` sentinel said EPERM instead.
    let r = call(99);
    let unknown_rejected = matches!(
        r,
        Some(rr) if rr.status == SyscallReturn::OK && rr.value == (-38i64) as u64,
    );
    if !unknown_rejected {
        return TestResult::Fail("futex(99) must return -ENOSYS");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex_wait_and_wake_no_op);

/// FUTEX_WAIT is a seqlock read: the bucket wake generation MUST be sampled
/// BEFORE the futex word is read, so that a FUTEX_WAKE racing between the word
/// read and the waiter's park is caught by the park guard (`futex_gen(uaddr)
/// != park_gen`). Regression for the intermittent SMP lost-wakeup: sampling
/// the generation AFTER the word read captured the POST-wake value, the waiter
/// parked, the guard saw "no change", and a contended pthread mutex/condvar
/// deadlocked (`futex_contend_smoke` hung under the 16-vCPU topology; clean at
/// SMP=1, where no waker can run in the read→park window).
///
/// `futex_wait_seqlock_read` takes the word read as a closure; here the
/// closure BUMPS the generation while it runs, modelling a wake landing
/// EXACTLY during the read. A correct (gen-before-value) implementation
/// returns the PRE-bump generation, so the live generation is now strictly
/// ahead of the snapshot → the guard fires. The old (value-before-gen) bug
/// returned the post-bump generation, equal to the live one → guard misses.
fn smoke_userspace_futex_wait_seqlock_gen_before_value() -> TestResult {
    use crate::handlers::{__test_futex_bump_counter, futex_gen, futex_wait_seqlock_read};

    // A uaddr no other test touches. Reason about deltas, not absolutes: the
    // bucket counter is process-global and never reset.
    const U: u64 = 0x5EC0_1000;
    let base = futex_gen(U);

    // Seqlock read whose word-read closure injects a racing FUTEX_WAKE (a
    // generation bump) at the instant it runs.
    let (gen, val) = match futex_wait_seqlock_read(U, || {
        __test_futex_bump_counter(U); // a wake races DURING the value read
        Some(0x1234)
    }) {
        Some(x) => x,
        None => return TestResult::Fail("seqlock read reported a spurious fault"),
    };

    if val != 0x1234 {
        return TestResult::Fail("seqlock read returned the wrong word value");
    }
    // The generation was sampled BEFORE the closure's bump → equals the
    // pre-read baseline, NOT the bumped value. This is the whole fix.
    if gen != base {
        return TestResult::Fail(
            "gen sampled AFTER the word read — a racing FUTEX_WAKE would be lost",
        );
    }
    // Because the sample predates the bump, the live generation is now ahead
    // of the snapshot → the park guard (`live != park_gen`) fires and the
    // waiter re-checks instead of parking (no lost wake, no SMP deadlock).
    if futex_gen(U) == gen {
        return TestResult::Fail("park guard would MISS the racing wake (gen not advanced)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_userspace_futex_wait_seqlock_gen_before_value
);

/// Complement to the ordering test: with NO wake racing the read, the
/// generation the waiter would park on equals the live generation, so the
/// guard does NOT false-fire (a spurious re-check on every uncontended wait
/// would defeat the point of blocking). Pins that `futex_wait_seqlock_read`
/// only reports a change when one genuinely happened.
fn smoke_userspace_futex_wait_seqlock_no_false_wake() -> TestResult {
    use crate::handlers::{futex_gen, futex_wait_seqlock_read};

    const U: u64 = 0x5EC0_2000;
    let base = futex_gen(U);
    let (gen, val) = match futex_wait_seqlock_read(U, || Some(9)) {
        Some(x) => x,
        None => return TestResult::Fail("seqlock read reported a spurious fault"),
    };
    if val != 9 {
        return TestResult::Fail("seqlock read returned the wrong word value");
    }
    if gen != base {
        return TestResult::Fail("gen snapshot moved without any wake");
    }
    // No race → the park guard sees `live == park_gen` → the waiter parks.
    if futex_gen(U) != gen {
        return TestResult::Fail("live gen advanced with no FUTEX_WAKE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_userspace_futex_wait_seqlock_no_false_wake
);

/// Wake-only addresses must not accumulate heap-backed generation history.
/// The old per-key BTreeMap retained thousands of kmalloc-1024 nodes here.
fn smoke_futex_generation_history_is_bounded() -> TestResult {
    narf_lib::sync::without_interrupts(|| {
        let before = narf_memory::slab::stats().classes[6].in_use;
        for i in 0..16_384 {
            crate::handlers::futex_wake_waiters_for_test(0x6F70_0000 + i * 4, 1);
        }
        let after = narf_memory::slab::stats().classes[6].in_use;
        // Leave room for unrelated boot bookkeeping, not per-address history.
        if after.saturating_sub(before) > 8 {
            return TestResult::Fail("wake-only futex addresses retained heap objects");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "userspace/futex_generation/history",
    smoke_futex_generation_history_is_bounded
);

struct FutexGenerationWake(core::sync::atomic::AtomicU32);

impl alloc::task::Wake for FutexGenerationWake {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
}

/// A shared generation hint must never count as a wake of another key.
/// Exercise the handler-driven queue's exact dequeued/not-dequeued result.
fn smoke_futex_generation_address_collision_keeps_exact_waiters() -> TestResult {
    use crate::handlers::{
        __test_futex_bucket_index, __test_futex_q_new, __test_futex_q_queue,
        __test_futex_q_unqueue, futex_gen, futex_wake_waiters_for_test,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    const A: u64 = 0x6F80_0000;
    let Some(b) = (1..4096)
        .map(|i| A + i * 4)
        .find(|&b| __test_futex_bucket_index(0, b) == __test_futex_bucket_index(0, A))
    else {
        return TestResult::Fail("no colliding futex address found");
    };
    let a_count = Arc::new(FutexGenerationWake(AtomicU32::new(0)));
    let b_count = Arc::new(FutexGenerationWake(AtomicU32::new(0)));
    let a_q = __test_futex_q_new(&[A]);
    let b_q = __test_futex_q_new(&[b]);
    __test_futex_q_queue(&a_q, 0, 0xF670_0001, a_count.clone().into());
    __test_futex_q_queue(&b_q, 0, 0xF670_0002, b_count.clone().into());
    let before = futex_gen(A);
    let woken = futex_wake_waiters_for_test(b, 1);
    let hint_changed = futex_gen(A) != before;
    // Always unqueue both test entries, including on the assertion paths.
    let a_woken = __test_futex_q_unqueue(&a_q, 1, 0xF670_0001);
    let b_woken = __test_futex_q_unqueue(&b_q, 1, 0xF670_0002);
    if !hint_changed {
        return TestResult::Fail("colliding keys did not share the generation hint");
    }
    if woken != 1
        || a_woken.is_some()
        || b_woken != Some(0)
        || a_count.0.load(Ordering::Acquire) != 0
        || b_count.0.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("generation collision woke or dequeued an unrelated address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/futex_generation/collision",
    smoke_futex_generation_address_collision_keeps_exact_waiters
);

fn smoke_futex_generation_namespace_collision_keeps_exact_waiters() -> TestResult {
    use crate::handlers::{
        __test_futex_bucket_index, __test_futex_register_waiter_scoped,
        __test_futex_wake_counter_scoped, __test_futex_wake_scoped,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    const ADDR: u64 = 0x6F90_0000;
    let Some(namespace) = (1..4096)
        .map(|i| i << 3)
        .find(|&ns| __test_futex_bucket_index(ns, ADDR) == __test_futex_bucket_index(0, ADDR))
    else {
        return TestResult::Fail("no colliding futex namespace found");
    };
    let a_count = Arc::new(FutexGenerationWake(AtomicU32::new(0)));
    let b_count = Arc::new(FutexGenerationWake(AtomicU32::new(0)));
    __test_futex_register_waiter_scoped(0, ADDR, 0xF670_0003, a_count.clone().into());
    __test_futex_register_waiter_scoped(namespace, ADDR, 0xF670_0004, b_count.clone().into());
    let before = __test_futex_wake_counter_scoped(0, ADDR);
    let woken = __test_futex_wake_scoped(namespace, ADDR, 1);
    let hint_changed = __test_futex_wake_counter_scoped(0, ADDR) != before;
    let a_before_wake = a_count.0.load(Ordering::Acquire);
    let a_woken = __test_futex_wake_scoped(0, ADDR, u32::MAX);
    let b_remaining = __test_futex_wake_scoped(namespace, ADDR, u32::MAX);
    if !hint_changed {
        return TestResult::Fail("colliding namespaces did not share the generation hint");
    }
    if woken != 1
        || a_before_wake != 0
        || a_woken != 1
        || b_remaining != 0
        || a_count.0.load(Ordering::Acquire) != 1
        || b_count.0.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("generation collision consumed another namespace's wake");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/futex_generation/collision",
    smoke_futex_generation_namespace_collision_keeps_exact_waiters
);

/// `FUTEX_REQUEUE` core semantics: wake up to `nr_wake` waiters on the
/// source word, MOVE up to `nr_requeue` more onto the destination word's
/// queue WITHOUT firing their wakers, and bump the source generation so a
/// registration racing the requeue re-checks. musl's condvar broadcast
/// handoff (`unlock_requeue`: store the barrier word, then requeue the
/// still-parked next waiter onto the mutex) depends on exactly this; the
/// old `_ => -1` arm silently dropped the move and permanently stranded
/// every broadcast waiter past the first (`condbcast_smoke` hang — the
/// permanent form of the SMP scheduler-resume strand).
fn smoke_userspace_futex_requeue_moves_waiters() -> TestResult {
    use crate::handlers::{
        __test_futex_bucket_index, __test_futex_requeue, __test_futex_waiter_count, futex_gen,
        futex_register_waiter, futex_wake_waiters_for_test,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    // Counting waker: an Arc<AtomicU32> bumped by wake/wake_by_ref.
    fn counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` came from Arc::into_raw in counting_waker/clone_raw.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: consumes the refcount handed to this waker.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: caller still owns the waker (and its refcount).
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: consumes the refcount owned by this waker.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: vtable matches the Arc<AtomicU32> representation.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    // Words no other test touches.
    const U1: u64 = 0x5EC0_3000;
    const U2: u64 = 0x5EC0_3004;

    if __test_futex_bucket_index(0, U1) == __test_futex_bucket_index(0, U2) {
        return TestResult::Fail("requeue smoke no longer exercises two futex buckets");
    }

    let c1 = Arc::new(AtomicU32::new(0));
    let c2 = Arc::new(AtomicU32::new(0));
    futex_register_waiter(U1, 9001, counting_waker(c1.clone()));
    futex_register_waiter(U1, 9002, counting_waker(c2.clone()));

    let gen1_before = futex_gen(U1);
    // Wake 1, requeue 1 → BTreeMap order pops the lowest tid (9001) for the
    // wake and moves 9002.
    let (woken, moved) = __test_futex_requeue(U1, U2, 1, 1);
    if (woken, moved) != (1, 1) {
        return TestResult::Fail("requeue did not report (1 woken, 1 moved)");
    }
    if futex_gen(U1) != gen1_before + 1 {
        return TestResult::Fail("requeue did not bump the source wake generation");
    }
    if c1.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("the woken waiter's waker did not fire");
    }
    if c2.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("the REQUEUED waiter was woken — requeue must move, not wake");
    }
    if __test_futex_waiter_count(U1) != 0 || __test_futex_waiter_count(U2) != 1 {
        return TestResult::Fail("waiter queues after requeue are wrong");
    }
    // A later wake on the DESTINATION word reaches the moved waiter.
    if futex_wake_waiters_for_test(U2, u32::MAX) != 1 || c2.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("wake on the destination word did not reach the moved waiter");
    }

    // Also cover the single-lock path when two distinct keys hash to one
    // bucket; requeue must not try to lock that bucket recursively.
    const U3: u64 = 0x5EC0_4000;
    const U4: u64 = 0x5EC0_4044;
    if __test_futex_bucket_index(0, U3) != __test_futex_bucket_index(0, U4) {
        return TestResult::Fail("same-bucket requeue constants no longer share a bucket");
    }
    let c3 = Arc::new(AtomicU32::new(0));
    futex_register_waiter(U3, 9003, counting_waker(c3.clone()));
    if __test_futex_requeue(U3, U4, 0, 1) != (0, 1) {
        return TestResult::Fail("same-bucket requeue did not move one waiter");
    }
    if __test_futex_waiter_count(U3) != 0 || __test_futex_waiter_count(U4) != 1 {
        return TestResult::Fail("same-bucket waiter queues after requeue are wrong");
    }
    if futex_wake_waiters_for_test(U4, 1) != 1 || c3.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("same-bucket destination wake missed moved waiter");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex_requeue_moves_waiters);

/// The handler-driven futex wait (`futex_block`) decides "was I woken" the
/// way Linux's `futex_unqueue` does: a wake REMOVES the entry under the
/// bucket lock, so an entry the waiter finds gone at unqueue time was woken
/// (return 0 / its waitv index) and one still queued was not (timeout,
/// signal, or a spurious wakeup that retries). A requeue must move the
/// entry AND retarget the wait's recorded key under the same locks, or the
/// waiter would look under the old key, miss its entry, and take a wait that
/// was never woken for a woken one — returning 0 while still queued on the
/// destination, where a later wake would then be lost on a ghost.
fn smoke_userspace_futex_block_unqueue_semantics() -> TestResult {
    use crate::handlers::{
        __test_futex_q_names, __test_futex_q_new, __test_futex_q_queue, __test_futex_q_unqueue,
        __test_futex_requeue, __test_futex_waiter_count, futex_wake_waiters_for_test,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` came from Arc::into_raw in counting_waker/clone_raw.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: consumes the refcount handed to this waker.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: caller still owns the waker (and its refcount).
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: consumes the refcount owned by this waker.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: vtable matches the Arc<AtomicU32> representation.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    // Words no other test touches.
    const U1: u64 = 0x5EC0_5000;
    const U2: u64 = 0x5EC0_5004;
    const TID: u64 = 9101;

    // Not woken: the waiter's own unqueue removes the still-queued entry.
    let c = Arc::new(AtomicU32::new(0));
    let q = __test_futex_q_new(&[U1]);
    __test_futex_q_queue(&q, 0, TID, counting_waker(c.clone()));
    if __test_futex_waiter_count(U1) != 1 {
        return TestResult::Fail("futex_queue did not queue the entry");
    }
    if __test_futex_q_unqueue(&q, 1, TID).is_some() {
        return TestResult::Fail("an entry nobody woke was reported woken");
    }
    if __test_futex_waiter_count(U1) != 0 {
        return TestResult::Fail("futex_unqueue left the entry queued");
    }

    // Woken: FUTEX_WAKE counts it (1, not 0) and dequeues it.
    __test_futex_q_queue(&q, 0, TID, counting_waker(c.clone()));
    if futex_wake_waiters_for_test(U1, 1) != 1 || c.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("FUTEX_WAKE did not wake the queued entry");
    }
    if __test_futex_q_unqueue(&q, 1, TID) != Some(0) {
        return TestResult::Fail("a woken entry was not reported woken");
    }
    // ... and a second wake finds nobody (Linux: 0 woken).
    if futex_wake_waiters_for_test(U1, 1) != 0 {
        return TestResult::Fail("a woken entry was still queued for the next wake");
    }

    // Requeued: the entry moves to U2 without a wake, the wait's key follows
    // it, the waiter's unqueue finds it there (not woken), and nothing is
    // left behind on either word.
    let q = __test_futex_q_new(&[U1]);
    __test_futex_q_queue(&q, 0, TID, counting_waker(c.clone()));
    if __test_futex_requeue(U1, U2, 0, 1) != (0, 1) {
        return TestResult::Fail("requeue did not move the futex_block entry");
    }
    if !__test_futex_q_names(&q, 0, U2) {
        return TestResult::Fail("requeue did not retarget the wait's recorded key");
    }
    if c.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("requeue woke the moved entry");
    }
    if __test_futex_q_unqueue(&q, 1, TID).is_some() {
        return TestResult::Fail("a requeued, unwoken entry was reported woken");
    }
    if __test_futex_waiter_count(U1) != 0 || __test_futex_waiter_count(U2) != 0 {
        return TestResult::Fail("unqueue after requeue left a ghost entry");
    }

    // Requeued then woken on the destination: woken.
    let q = __test_futex_q_new(&[U1]);
    __test_futex_q_queue(&q, 0, TID, counting_waker(c.clone()));
    let _ = __test_futex_requeue(U1, U2, 0, 1);
    if futex_wake_waiters_for_test(U2, 1) != 1 {
        return TestResult::Fail("wake on the requeue target missed the moved entry");
    }
    if __test_futex_q_unqueue(&q, 1, TID) != Some(0) {
        return TestResult::Fail("a requeued-then-woken entry was not reported woken");
    }

    // futex_waitv: the index reported is the entry a wake dequeued.
    let q = __test_futex_q_new(&[U1, U2]);
    __test_futex_q_queue(&q, 0, TID, counting_waker(c.clone()));
    __test_futex_q_queue(&q, 1, TID, counting_waker(c.clone()));
    if futex_wake_waiters_for_test(U2, 1) != 1 {
        return TestResult::Fail("wake on waitv entry 1 missed it");
    }
    if __test_futex_q_unqueue(&q, 2, TID) != Some(1) {
        return TestResult::Fail("waitv unqueue did not report index 1");
    }
    if __test_futex_waiter_count(U1) != 0 {
        return TestResult::Fail("waitv unqueue left entry 0 queued");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex_block_unqueue_semantics);

/// The park loop's stay-parked decision (`futex_park_should_stay`) must
/// re-validate the futex WORD, not just the wake generation. A word
/// rewritten WITHOUT a wake on it (musl `unlock_requeue`'s barrier store,
/// robust-owner death) previously re-parked the waiter forever: the ~10 ms
/// wheel backstop woke the task, the gen guard saw "no wake", and the park
/// loop swallowed the re-check inside the kernel without ever re-reading
/// the word — converting a one-tick latency blip into a permanent strand.
fn smoke_userspace_futex_park_word_revalidation() -> TestResult {
    use crate::handlers::futex_park_should_stay;

    // Unchanged gen + unchanged word → keep blocking.
    if !futex_park_should_stay(7, 7, Some(2), 2) {
        return TestResult::Fail("unchanged gen+word must stay parked");
    }
    // A wake generation advanced → proceed (classic gen guard).
    if futex_park_should_stay(8, 7, Some(2), 2) {
        return TestResult::Fail("advanced gen must unpark");
    }
    // The WORD changed with no wake (requeue handoff) → proceed. This is
    // the case that used to strand forever.
    if futex_park_should_stay(7, 7, Some(0), 2) {
        return TestResult::Fail("silently-rewritten word must unpark");
    }
    // Word unreadable (AS torn down / unmapped) → never re-park on memory
    // we cannot re-check.
    if futex_park_should_stay(7, 7, None, 2) {
        return TestResult::Fail("unreadable word must unpark");
    }
    TestResult::Pass
}

fn smoke_userspace_private_futex_namespaces_isolate_same_uaddr() -> TestResult {
    use crate::handlers::{__test_futex_register_waiter_scoped, __test_futex_wake_scoped};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn scoped_counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` was produced by `Arc::into_raw` below; this
            // temporary reconstruction is balanced by converting it back.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: `d` owns one strong reference transferred by the
            // RawWaker contract, which this consuming wake releases.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: the RawWaker retains a live strong reference for the
            // duration of this non-consuming wake.
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: `d` owns the strong reference transferred into the
            // RawWaker and drop is called exactly once for that reference.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: the vtable consistently treats `d` as an Arc<AtomicU32>
        // raw pointer and follows RawWaker ownership rules.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    const UADDR: u64 = 0x7fff_ffff_f450;
    let a = Arc::new(AtomicU32::new(0));
    let b = Arc::new(AtomicU32::new(0));
    __test_futex_register_waiter_scoped(0xA, UADDR, 41, scoped_counting_waker(a.clone()));
    __test_futex_register_waiter_scoped(0xB, UADDR, 42, scoped_counting_waker(b.clone()));

    if __test_futex_wake_scoped(0xA, UADDR, 1) != 1 {
        return TestResult::Fail("private futex wake did not find same-AS waiter");
    }
    if a.load(Ordering::Acquire) != 1 || b.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("private futex wake crossed address-space namespace");
    }
    let _ = __test_futex_wake_scoped(0xB, UADDR, 1);
    TestResult::Pass
}

kernel_test_in!(
    "userspace/futex",
    smoke_userspace_private_futex_namespaces_isolate_same_uaddr
);

/// A `FUTEX_WAIT` that ends WITHOUT a `FUTEX_WAKE` (timeout expiry, pending
/// signal, wheel-full bailout) must remove its waker from the per-uaddr wait
/// queue, exactly like Linux: `__futex_wait` calls `futex_unqueue(&q)` on
/// every non-woken exit path (kernel/futex/waitwake.c — "If we were woken
/// (and unqueued), we succeeded"; otherwise unqueue → -ETIMEDOUT/-ERESTARTSYS),
/// so a later `futex_wake(nr=1)` can only ever wake a CURRENT waiter.
///
/// NARF's park-loop unpark paths (`park_should_block`'s deadline-reached
/// cleanup and `UserTaskFuture::poll`'s twin) clear `futex_uaddr` but never
/// call `futex_drop_waiter_key`, leaving a GHOST entry. A later
/// `FUTEX_WAKE(word, 1)` — e.g. glibc `pthread_cond_signal` — pops the ghost,
/// reports 1 woken, force-clears the ghost task's CURRENT park deadline
/// (`wake_one`), and does NOT wake the real waiter, which then rides the
/// ~10 ms wheel backstop instead of the wake. Drives the REAL
/// `park_should_block` (via `__test_park_should_block`) through a park and a
/// timeout-expiry unpark, then pins the Linux invariant: nothing may remain
/// on the queue.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_futex_timeout_unpark_unqueues_waiter() -> TestResult {
    use crate::handlers::{
        dbg_futex_waiter_registered, futex_gen, futex_wake_waiters_for_test, with_kernel_buffers,
    };
    use crate::user_task::{UserTaskCtx, __test_park_should_block};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` came from Arc::into_raw below; the temporary
            // reconstruction is balanced by converting it back.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: consumes the strong reference owned by this waker.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: the waker retains its strong reference across this call.
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: releases the strong reference owned by this waker.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: vtable matches the Arc<AtomicU32> representation.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    // The futex word lives on the kernel stack; `with_kernel_buffers` lets
    // `futex_read_user_word`'s copy_from_user accept it (same opt-in the ABI
    // smokes use for their fixtures).
    let word: u32 = 7;
    let uaddr = &word as *const u32 as u64;
    let woken = Arc::new(AtomicU32::new(0));
    let waker = counting_waker(woken);
    let uc = UserTaskCtx::new();
    let now = narf_scheduler::narf_time::monotonic_ns();

    // Publish the exact park state sys_futex's FUTEX_WAIT arm publishes
    // (sys_futex.rs): expected value, gen snapshot, uaddr, finite deadline.
    uc.futex_uaddr.store(uaddr, Ordering::Release);
    uc.futex_namespace.store(0, Ordering::Release);
    uc.futex_val.store(7, Ordering::Release);
    uc.futex_park_gen.store(futex_gen(uaddr), Ordering::Release);
    uc.sleep_deadline_ns
        .store(now.saturating_add(60_000_000_000), Ordering::Release);

    let mut sleep_handle = None;
    let tid = crate::handlers::current_task_id();
    let blocked = with_kernel_buffers(|| __test_park_should_block(&uc, &waker, &mut sleep_handle));
    if blocked {
        // Parked: the loop registered our waker on the word's wait queue.
        if !dbg_futex_waiter_registered(0, uaddr, tid) {
            let _ = futex_wake_waiters_for_test(uaddr, u32::MAX);
            return TestResult::Fail("setup: park loop parked without registering the waiter");
        }
        // The timed wait expires (the wheel backstop re-poll re-runs the
        // park decision with the deadline in the past).
        uc.sleep_deadline_ns.store(1, Ordering::Release);
        if with_kernel_buffers(|| __test_park_should_block(&uc, &waker, &mut sleep_handle)) {
            let _ = futex_wake_waiters_for_test(uaddr, u32::MAX);
            return TestResult::Fail("setup: park loop did not break at an expired deadline");
        }
    } else if !dbg_futex_waiter_registered(0, uaddr, tid) {
        // Neither parked nor registered (e.g. a pending signal for the
        // kernel-test tid broke the park before the futex arm ran) — the
        // scenario under test was never reached.
        return TestResult::Fail("setup: park loop never reached the futex arm");
    }

    // The wait ended with NO FUTEX_WAKE on the word. Linux parity
    // (futex_unqueue): the queue is empty; a later FUTEX_WAKE finds nobody.
    let leaked = dbg_futex_waiter_registered(0, uaddr, tid);
    // (Also cleans up the ghost so later tests see a clean global table.)
    let ghost_woken = futex_wake_waiters_for_test(uaddr, u32::MAX);
    if let Some(h) = sleep_handle.take() {
        drop(h);
    }
    if leaked || ghost_woken != 0 {
        return TestResult::Fail(
            "timed-out FUTEX_WAIT left its waker enqueued — a later FUTEX_WAKE(1) \
             wakes a ghost instead of a real waiter (Linux futex_unqueue removes it)",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/futex",
    smoke_userspace_futex_timeout_unpark_unqueues_waiter
);

/// A `CLONE_VFORK` parent sleeps `TASK_KILLABLE` (`wait_for_vfork_done`):
/// a pending non-fatal signal must not end the park, only the child's
/// exec/exit release (or SIGKILL) does. The park loop used to apply its
/// interruptible rule, so with SIGCHLD pending every park returned at once
/// and systemd's PID 1 busy-spun in clone3 on its CPU for seconds, starving
/// the child it was waiting for.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_vfork_wait_ignores_sigchld() -> TestResult {
    use crate::user_task::{UserTaskCtx, __test_park_should_block};
    use core::sync::atomic::Ordering;

    const CHILD: u64 = 0x7ffe_0001;
    const SIGCHLD: u32 = 17;
    let waker = core::task::Waker::noop().clone();
    let uc = UserTaskCtx::new();
    let tid = crate::handlers::current_task_id();
    crate::handlers::vfork_wait_register(CHILD, tid);
    uc.vfork_wait_child.store(CHILD, Ordering::Release);
    uc.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
    let mut sleep_handle = None;

    crate::handlers::raise_signal_pending(tid, SIGCHLD);
    let parked_with_sigchld = __test_park_should_block(&uc, &waker, &mut sleep_handle);
    crate::handlers::clear_signal_pending(tid, SIGCHLD);
    crate::handlers::vfork_child_release(CHILD);
    let parked_after_release = __test_park_should_block(&uc, &waker, &mut sleep_handle);
    crate::handlers::drop_signal_waker(tid);
    if let Some(h) = sleep_handle.take() {
        drop(h);
    }
    if !parked_with_sigchld {
        return TestResult::Fail("a pending SIGCHLD ended the TASK_KILLABLE vfork park");
    }
    if parked_after_release {
        return TestResult::Fail("the vfork park did not end on the child's release");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/futex",
    smoke_userspace_vfork_wait_ignores_sigchld
);

/// The CLONE_CHILD_CLEARTID exit wake must reach a SHARED-namespace waiter.
/// Linux fires it WITHOUT `FUTEX_PRIVATE_FLAG` — kernel/fork.c `mm_release`:
/// `put_user(0, tsk->clear_child_tid); do_futex(tsk->clear_child_tid,
/// FUTEX_WAKE, 1, ...)` — and glibc matches: `pthread_join` waits on the
/// ctid word with `LLL_SHARED` ("The kernel [...] futex wake-up [...] is not
/// private", nptl/pthread_join_common.c). musl's `__tl_lock` waiters on the
/// ctid word (`&__thread_list_lock`) also wait with priv=0. A wake published
/// ONLY in the private (AddressSpace-Arc) namespace therefore never finds
/// these waiters, and every glibc pthread_join degrades to the ~10 ms wheel
/// backstop (`fire_clear_child_tid_on_exit` currently wakes only
/// `futex_key(entry.futex_namespace, uaddr)`).
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_cleartid_exit_wake_reaches_shared_waiter() -> TestResult {
    use crate::handlers::{__test_futex_wake_counter_scoped, __test_set_clear_child_tid_scoped};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` came from Arc::into_raw below; balanced reconstruction.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: consumes the strong reference owned by this waker.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: the waker retains its strong reference across this call.
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: releases the strong reference owned by this waker.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: vtable matches the Arc<AtomicU32> representation.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    const TID: u64 = 71_101;
    const PID: u64 = 71_100;
    const JOINER_TID: u64 = 71_142;
    // A word no other test touches (as_root=0 in the scoped entry skips the
    // word write; the wake still fires — the subject of this test).
    const UADDR: u64 = 0x5EC0_5000;
    // Models the exiting thread's private namespace (an AddressSpace Arc
    // pointer — always nonzero for a real task).
    const PRIVATE_NS: u64 = 0xA51D_0001;

    // Real exit-observer wiring, exactly like smoke_exit_sweeps_task_tables.
    crate::user_task::__test_clear_exit_observers();
    crate::handlers::wait_init();
    crate::handlers::clear_child_tid_init();
    crate::handlers::install_clear_child_tid_observer();

    let task = crate::task::Task::new_registered(TID, PID);
    __test_set_clear_child_tid_scoped(TID, UADDR, PRIVATE_NS);

    // The glibc joiner: FUTEX_WAIT on the ctid word WITHOUT FUTEX_PRIVATE
    // (LLL_SHARED). The ctid word lives in a private mapping, so
    // `get_futex_key` keys that shared op (mm, address) + FUT_OFF_MMSHARED —
    // a different futex from the private op on the same word.
    let shared_ns = crate::handlers::__test_futex_mmshared_namespace(PRIVATE_NS);
    let woken = Arc::new(AtomicU32::new(0));
    crate::handlers::__test_futex_register_waiter_scoped(
        shared_ns,
        UADDR,
        JOINER_TID,
        counting_waker(woken.clone()),
    );
    let shared_gen_before = __test_futex_wake_counter_scoped(shared_ns, UADDR);

    // Thread exit → fire_clear_child_tid_on_exit.
    crate::task::mark_zombie(TID);
    crate::user_task::notify_task_exited(PID, TID);

    let fired = woken.load(Ordering::Acquire) == 1;
    let shared_gen_bumped = __test_futex_wake_counter_scoped(shared_ns, UADDR) != shared_gen_before;

    // Cleanup regardless of outcome: drop an un-woken joiner entry and the
    // test observer wiring so later tests see clean global state.
    let _ = crate::handlers::__test_futex_wake_scoped(shared_ns, UADDR, u32::MAX);
    crate::task::release_task(TID);
    let _ = task;
    crate::user_task::__test_clear_exit_observers();

    if !shared_gen_bumped {
        return TestResult::Fail(
            "CLEARTID exit wake skipped the shared-op key's gen — Linux's \
             mm_release wake carries no FUTEX_PRIVATE_FLAG (kernel/fork.c)",
        );
    }
    if !fired {
        return TestResult::Fail(
            "CLEARTID exit wake never fired the shared-namespace joiner — \
             glibc pthread_join waits with LLL_SHARED and misses a private-only wake",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/futex",
    smoke_userspace_cleartid_exit_wake_reaches_shared_waiter
);

fn smoke_userspace_exited_pthread_does_not_remain_zombie() -> TestResult {
    const PID: u64 = 70_001;
    const LEADER: u64 = 70_101;
    const THREAD: u64 = 70_102;

    crate::handlers::pid_task_map_reset();
    crate::handlers::__test_thread_group_live_reset();
    crate::task::__test_reset_tasks();
    let _leader = crate::task::Task::new_registered(LEADER, PID);
    let _thread = crate::task::Task::new_registered(THREAD, PID);
    crate::handlers::register_pid_task_mapping(PID, LEADER);
    crate::handlers::register_task_to_pid(THREAD, PID);
    crate::handlers::thread_group_live_inc(PID);

    // Drive the real exit fan-out. The tracked group is still live, so this
    // must release only the non-leader task and must not run process teardown.
    crate::user_task::notify_task_exited(PID, THREAD);
    if crate::task::task_get(THREAD).is_some() {
        return TestResult::Fail("exited pthread retained a zombie task entry");
    }
    if crate::task::task_get(LEADER).is_none() {
        return TestResult::Fail("pthread exit released the live process leader");
    }

    crate::task::release_task(LEADER);
    crate::handlers::__test_thread_group_live_reset();
    crate::handlers::pid_task_map_reset();
    TestResult::Pass
}
kernel_test_in!(
    "userspace/process",
    smoke_userspace_exited_pthread_does_not_remain_zombie
);

fn smoke_userspace_task_registry_shards_preserve_lookup_and_iteration() -> TestResult {
    const PID: u64 = 70_201;
    const TID_A: u64 = 70_211;
    const TID_B: u64 = TID_A + 1;

    let _a = crate::task::Task::new_registered(TID_A, PID);
    let _b = crate::task::Task::new_registered(TID_B, PID);
    let lookups = crate::task::task_get(TID_A).is_some() && crate::task::task_get(TID_B).is_some();
    let group_tids = crate::task::thread_group_tids(PID);
    let all_ids = crate::task::task_ids();
    let identities = crate::task::snapshot_identities();
    let iteration = group_tids == [TID_A, TID_B]
        && all_ids.windows(2).all(|pair| pair[0] < pair[1])
        && identities.windows(2).all(|pair| pair[0].0 < pair[1].0)
        && identities
            .iter()
            .any(|&(tid, pid)| tid == TID_A && pid == PID)
        && identities
            .iter()
            .any(|&(tid, pid)| tid == TID_B && pid == PID);

    let removed_a = crate::task::release_task(TID_A).is_some();
    let removed_b = crate::task::release_task(TID_B).is_some();
    if !lookups || !iteration || !removed_a || !removed_b {
        return TestResult::Fail(
            "sharded task registry lost lookup, ordered iteration, or removal",
        );
    }
    if crate::task::task_get(TID_A).is_some() || crate::task::task_get(TID_B).is_some() {
        return TestResult::Fail("task removal left an entry visible in its registry shard");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/process",
    smoke_userspace_task_registry_shards_preserve_lookup_and_iteration
);

kernel_test_in!("userspace", smoke_userspace_futex_park_word_revalidation);

/// The io-waiter LATCH closes the scan->register lost-wake race precisely: a
/// targeted `wake_io_owner` for a task that has not yet registered its waiter
/// records a pending latch instead of dropping the wake, and the task's next
/// `register_io_waiter` consumes it and reports "already woken" (re-execute,
/// don't park) rather than stranding forever. See core.inc.rs `WakerShard`.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_io_waiter_wake_latch() -> TestResult {
    fn noop_waker() -> core::task::Waker {
        fn c(_: *const ()) -> core::task::RawWaker {
            r()
        }
        fn n(_: *const ()) {}
        fn r() -> core::task::RawWaker {
            core::task::RawWaker::new(
                core::ptr::null(),
                &core::task::RawWakerVTable::new(c, n, n, n),
            )
        }
        // SAFETY: the vtable's fns are all no-ops over a null data pointer.
        unsafe { core::task::Waker::from_raw(r()) }
    }
    const TID: u64 = 0x00CA_FE01;
    // Clean slate (clears any waker + latch left by a prior run).
    crate::handlers::drop_io_waiter(TID);

    // NEGATIVE: no prior wake -> register PARKS (returns false) and installs a
    // waiter.
    if crate::handlers::register_io_waiter(TID, noop_waker()) {
        return TestResult::Fail("register with no pending wake must return false (park)");
    }
    crate::handlers::drop_io_waiter(TID);

    // POSITIVE (the fix): a targeted wake with no registered waiter LATCHES; the
    // next register consumes it and returns true (re-execute, don't park) instead
    // of the wake being dropped and the task stranding.
    crate::handlers::wake_io_owner(TID);
    if !crate::handlers::register_io_waiter(TID, noop_waker()) {
        return TestResult::Fail("register after a latched wake_io_owner must return true");
    }

    // NEGATIVE: the latch is one-shot -- a second register (no new wake) parks.
    if crate::handlers::register_io_waiter(TID, noop_waker()) {
        return TestResult::Fail("latch must be one-shot: second register must park (false)");
    }

    // NEGATIVE: drop clears a standing latch -- wake then drop leaves nothing, so
    // the next register parks (a stale latch must not spuriously skip a park).
    crate::handlers::drop_io_waiter(TID);
    crate::handlers::wake_io_owner(TID); // latch set
    crate::handlers::drop_io_waiter(TID); // ...and cleared
    if crate::handlers::register_io_waiter(TID, noop_waker()) {
        return TestResult::Fail("drop must clear the latch (register should park)");
    }
    crate::handlers::drop_io_waiter(TID);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_io_waiter_wake_latch);

/// An own-stack task parks by `kernel_switch`, not the legacy longjmp hook.
/// Requiring that hook before considering the own-stack path turns an
/// infinite `epoll_wait` into a tight stream of successful empty returns.
fn smoke_userspace_own_stack_park_does_not_require_legacy_hook() -> TestResult {
    use crate::epoll::can_park_with_task_context;

    if !can_park_with_task_context(true, false) {
        return TestResult::Fail("own-stack park incorrectly requires legacy yield hook");
    }
    if !can_park_with_task_context(false, true) {
        return TestResult::Fail("legacy park with a yield hook was rejected");
    }
    if can_park_with_task_context(false, false) {
        return TestResult::Fail("park without own-stack or legacy hook was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_userspace_own_stack_park_does_not_require_legacy_hook
);

/// Multi-threaded `exit_group` must run PROCESS-scoped exit observers
/// EXACTLY ONCE — on the group's last thread (`group_dead`) — while
/// THREAD-scoped observers run for EVERY thread. This is Linux's
/// `group_dead = atomic_dec_and_test(&signal->live)` gate. Regression:
/// the OCI container-teardown #UD, where a concurrent multi-thread
/// exit_group ran the per-pid reap once per thread, double-freeing the
/// PID pool and scribbling the observer list into a wild `fn(u64,u64)`
/// slot → ring-0 call to a low garbage address. Drives the fan-out
/// directly through `notify_task_exited` with a 3-thread group.
fn smoke_userspace_exit_observer_group_dead_once() -> TestResult {
    use crate::handlers::{__test_thread_group_live_reset, thread_group_live_inc};
    use crate::user_task::{
        __test_clear_exit_observers, notify_task_exited, register_process_exit_observer,
        register_thread_exit_observer,
    };
    use core::sync::atomic::{AtomicU32, Ordering};

    static THREAD_HITS: AtomicU32 = AtomicU32::new(0);
    static PROCESS_HITS: AtomicU32 = AtomicU32::new(0);

    fn thread_obs(_pid: u64, _tid: u64) {
        THREAD_HITS.fetch_add(1, Ordering::Relaxed);
    }
    fn process_obs(_pid: u64, _tid: u64) {
        PROCESS_HITS.fetch_add(1, Ordering::Relaxed);
    }

    __test_clear_exit_observers();
    __test_thread_group_live_reset();
    THREAD_HITS.store(0, Ordering::Relaxed);
    PROCESS_HITS.store(0, Ordering::Relaxed);
    register_thread_exit_observer(thread_obs);
    register_process_exit_observer(process_obs);

    // Thread group pid=5000 with THREE threads: the implicit main plus
    // two CLONE_THREAD siblings (two `inc`s → tracked live count 3).
    const PID: u64 = 5000;
    thread_group_live_inc(PID); // 2nd thread joins (count 1→2)
    thread_group_live_inc(PID); // 3rd thread joins (count 2→3)

    // First two of the three threads exit (distinct tids, shared pid).
    notify_task_exited(PID, 5000);
    notify_task_exited(PID, 5001);
    // NOT group-dead yet — process teardown must not have fired, or the
    // still-live third thread's process state would be freed under it.
    if PROCESS_HITS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail(
            "process observer fired before the last thread (double-free window)",
        );
    }
    if THREAD_HITS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("thread observer must fire once per exiting thread");
    }
    // Last thread exits → group_dead → process teardown fires ONCE.
    notify_task_exited(PID, 5002);
    if THREAD_HITS.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("thread observer count wrong after the last thread");
    }
    if PROCESS_HITS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("process observer must fire exactly once on group_dead");
    }

    // An untracked single-threaded process is implicitly its own last
    // thread → process teardown fires immediately on its sole exit.
    notify_task_exited(6000, 6000);
    if PROCESS_HITS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("untracked single-threaded exit must be group_dead");
    }
    if THREAD_HITS.load(Ordering::Relaxed) != 4 {
        return TestResult::Fail("thread observer must fire for the single-threaded exit too");
    }

    // Leave the registry cleared so later tests re-wire their own.
    __test_clear_exit_observers();
    __test_thread_group_live_reset();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_exit_observer_group_dead_once);

/// When the last exiting thread of an orphan (or already-reaped) thread group
/// is a non-leader `CLONE_THREAD` sibling, `PID_TO_TASK[pid]` is cleared
/// before `release_exited_thread_task` runs. It must still clean up the
/// sibling's `TASK_TO_LINUX_TID` row (and outer TID / cgroup thread state)
/// rather than returning early on `pid_to_task_raw(pid) == None`.
fn smoke_userspace_release_exited_thread_when_leader_already_reaped() -> TestResult {
    use crate::handlers::{
        __test_forget_thread, __test_register_thread, pid_to_task_raw, release_exited_thread_task,
        task_to_linux_tid_raw,
    };

    const GROUP_PID: u64 = 9_500_000_001;
    const SIB_TID: u64 = 9_500_000_002;
    const SIB_TASK: u64 = 0xDEAD_BEEF_9502;
    const REAPED_LEADER_TASK: u64 = 0xDEAD_BEEF_9501;

    __test_register_thread(SIB_TID, SIB_TASK, GROUP_PID);
    if task_to_linux_tid_raw(SIB_TASK) != Some(SIB_TID) {
        __test_forget_thread(SIB_TASK);
        return TestResult::Fail("synthetic CLONE_THREAD sibling mapping missing");
    }
    if pid_to_task_raw(GROUP_PID).is_some() {
        __test_forget_thread(SIB_TASK);
        return TestResult::Fail("synthetic leader pid unexpectedly present");
    }

    // Reaped-leader task has no TASK_TO_LINUX_TID entry and must be a safe no-op.
    release_exited_thread_task(GROUP_PID, REAPED_LEADER_TASK);
    // Non-leader sibling has TASK_TO_LINUX_TID even with leader already reaped:
    // release_exited_thread_task must clean up its mapping completely.
    release_exited_thread_task(GROUP_PID, SIB_TASK);

    if task_to_linux_tid_raw(SIB_TASK).is_some() {
        __test_forget_thread(SIB_TASK);
        return TestResult::Fail(
            "release_exited_thread_task leaked sibling TASK_TO_LINUX_TID when leader was reaped",
        );
    }
    __test_forget_thread(SIB_TASK);
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_userspace_release_exited_thread_when_leader_already_reaped
);

/// FUTEX_WAKE_OP (op 5) must atomically read-modify-write `*uaddr2` per the
/// encoded op AND wake (up to `val`) waiters on `uaddr` — Linux
/// `futex_wake_op`. Regression: op 5 fell through to the `_ => fail` arm
/// (returned -1, woke nobody), so glibc/Qt pthread_cond_signal dropped its
/// wake and a Qt6 app (kcalc) deadlocked at startup — its worker thread
/// signalled the main thread via FUTEX_WAKE_OP and the main thread never woke.
fn smoke_userspace_futex_wake_op_rmw() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // Encoded op: FUTEX_OP_ADD oparg=5 (newval = *uaddr2 + 5),
    // FUTEX_OP_CMP_GT cmparg=0 (wake uaddr2 waiters iff oldval > 0).
    // Layout: [31:28]=op [27:24]=cmp [23:12]=oparg [11:0]=cmparg.
    let encoded: u64 = (1 << 28) | (4 << 24) | (5 << 12);
    let mut word: u32 = 10;
    let uaddr2 = &mut word as *mut u32 as u64;
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            // uaddr — only a wait-queue key here (no memory access), but it
            // must still be naturally aligned: `get_futex_key` rejects
            // `(address % size) != 0` with -EINVAL. 0xF00D was not.
            arg0: 0xF00C,
            arg1: 5,       // FUTEX_WAKE_OP
            arg2: 1,       // nr_wake
            arg3: 1,       // nr_wake2
            arg4: uaddr2,  // uaddr2 (the RMW target)
            arg5: encoded, // encoded op
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Futex.raw(), &mut ctx);

    // Must succeed with a non-negative woken count (0 here — no waiters),
    // NOT the old -1 "unimplemented op" result.
    match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK && (r.value as i64) >= 0 => {}
        _ => {
            __test_clear_global();
            return TestResult::Fail("FUTEX_WAKE_OP returned an error (op unimplemented?)");
        }
    }
    // The atomic RMW must have applied: 10 + 5 = 15.
    if word != 15 {
        __test_clear_global();
        return TestResult::Fail("FUTEX_WAKE_OP did not RMW *uaddr2 (expected 10+5=15)");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex_wake_op_rmw);

/// `futex_wake_op` operand decoding and error codes, against
/// `kernel/futex/waitwake.c::futex_atomic_op_inuser` and
/// `arch/x86/include/asm/futex.h::arch_futex_atomic_op_inuser`.
///
/// Three divergences this pins, each of which the sibling RMW smoke above
/// passes straight through (it uses a positive oparg, a known op and a
/// known cmp, on an aligned address):
///   * `oparg`/`cmparg` are SIGNED 12-bit fields (`sign_extend32(.., 11)`).
///     Read as unsigned, `FUTEX_OP_ADD` of -1 adds 4095.
///   * an unimplemented op or cmp is -ENOSYS, not -EINVAL.
///   * `uaddr2` goes through `get_futex_key`, so a skewed address is
///     -EINVAL before any RMW happens — it must not silently succeed.
fn smoke_userspace_futex_wake_op_operands() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly
    // and passes it a kernel stack pointer as a stand-in user buffer. See
    // `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // Returns the raw syscall result (negative errno, or the woken count).
    fn wake_op(uaddr2: u64, encoded: u64) -> i64 {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                // Wait-queue key only (no memory access), but still
                // alignment-checked by `get_futex_key`.
                arg0: 0xF00C,
                arg1: 5, // FUTEX_WAKE_OP
                arg2: 1,
                arg3: 1,
                arg4: uaddr2,
                arg5: encoded,
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::Futex.raw(), &mut ctx);
        match ctx.ret {
            Some(r) if r.status == SyscallReturn::OK => r.value as i64,
            _ => i64::MIN,
        }
    }

    const ENOSYS: i64 = -38;
    const EINVAL: i64 = -22;
    // Layout: [31:28]=op [27:24]=cmp [23:12]=oparg [11:0]=cmparg.
    // FUTEX_OP_ADD, FUTEX_OP_CMP_EQ, oparg = -1 as a 12-bit field.
    // cmp is FUTEX_OP_CMP_EQ (0), so only op and oparg are set here.
    let add_minus_one: u64 = (1 << 28) | (0xFFF << 12);
    let mut word: u32 = 10;
    let uaddr2 = &mut word as *mut u32 as u64;

    let r = wake_op(uaddr2, add_minus_one);
    if r < 0 {
        __test_clear_global();
        return TestResult::Fail("FUTEX_OP_ADD with a negative oparg returned an error");
    }
    // Sign-extended: 10 + (-1) = 9. Unsigned would give 10 + 4095 = 4105.
    if word != 9 {
        __test_clear_global();
        return TestResult::Fail("oparg not sign-extended (expected 10 + -1 = 9)");
    }

    // Unimplemented op (5..=7 are unassigned) is -ENOSYS, and must not have
    // touched the word.
    word = 42;
    let bad_op: u64 = (7 << 28) | (5 << 12);
    if wake_op(uaddr2, bad_op) != ENOSYS {
        __test_clear_global();
        return TestResult::Fail("unimplemented FUTEX_WAKE_OP op did not return -ENOSYS");
    }
    if word != 42 {
        __test_clear_global();
        return TestResult::Fail("unimplemented op still modified *uaddr2");
    }

    // Unimplemented cmp is likewise -ENOSYS. Linux applies the op first and
    // only then rejects the comparison, so the word DOES change here.
    word = 1;
    let bad_cmp: u64 = (1 << 28) | (9 << 24) | (5 << 12);
    if wake_op(uaddr2, bad_cmp) != ENOSYS {
        __test_clear_global();
        return TestResult::Fail("unimplemented FUTEX_WAKE_OP cmp did not return -ENOSYS");
    }
    if word != 6 {
        __test_clear_global();
        return TestResult::Fail("unimplemented cmp must still apply the op (expected 1+5=6)");
    }

    // A skewed `uaddr2` is -EINVAL from `get_futex_key`, not a silent
    // success. Offsetting a u32's address by one byte cannot be aligned.
    let mut aligned: u64 = 0;
    let skewed = (&mut aligned as *mut u64 as u64) + 1;
    if wake_op(skewed, (1 << 28) | (5 << 12)) != EINVAL {
        __test_clear_global();
        return TestResult::Fail("misaligned uaddr2 was not rejected with -EINVAL");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex_wake_op_operands);

/// `FUTEX2_NUMA` key derivation, against `kernel/futex/core.c::get_futex_key`
/// (the `FLAGS_NUMA` arms at 581-606).
///
/// A NUMA futex is a PAIR of words — value then node — so it is 8-byte
/// aligned, its node word is validated, and an unnamed node
/// (`FUTEX_NO_NODE`) is resolved to the caller's node and WRITTEN BACK so
/// userspace can read the node it actually got. Accepting the flag and
/// ignoring it, as NARF did, silently skips all three.
fn smoke_userspace_futex2_numa_key() -> TestResult {
    // Kernel-test fixture: drives the syscall entry point directly with a
    // kernel stack pointer as a stand-in user buffer. See
    // `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // `futex_wake(uaddr, mask, nr, flags)` — the simplest futex2 op that
    // derives a key and then returns, with no parking involved.
    fn wake(uaddr: u64, flags: u64) -> i64 {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0: uaddr,
                arg1: 1, // mask (must be non-zero)
                arg2: 1, // nr
                arg3: flags,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::FutexWake.raw(), &mut ctx);
        match ctx.ret {
            Some(r) if r.status == SyscallReturn::OK => r.value as i64,
            _ => i64::MIN,
        }
    }

    const SIZE_U32: u64 = 0x02;
    const NUMA: u64 = 0x04;
    const PRIVATE: u64 = 0x80;
    const EINVAL: i64 = -22;
    let base_flags = SIZE_U32 | PRIVATE;

    // A `u64` gives the natural 8-byte alignment a NUMA futex pair needs.
    // Little-endian layout: low half is the value word, high half the node.
    let mut pair: u64 = 0;
    let base = &mut pair as *mut u64 as u64;

    // A plain (non-NUMA) futex at the same address is 4-byte aligned and
    // fine — this is the control that keeps the cases below meaningful.
    if wake(base, base_flags) < 0 {
        __test_clear_global();
        return TestResult::Fail("plain futex2 wake rejected an aligned address");
    }
    // ... but +4 into the pair is 4-byte aligned and NOT 8, so it is a legal
    // plain futex and an illegal NUMA one.
    if wake(base + 4, base_flags) < 0 {
        __test_clear_global();
        return TestResult::Fail("plain futex2 wake rejected a 4-byte-aligned address");
    }
    if wake(base + 4, base_flags | NUMA) != EINVAL {
        __test_clear_global();
        return TestResult::Fail("NUMA futex at a 4- but not 8-aligned address was not -EINVAL");
    }

    // A node id outside the topology is -EINVAL.
    pair = 999u64 << 32;
    if wake(base, base_flags | NUMA) != EINVAL {
        __test_clear_global();
        return TestResult::Fail("NUMA futex with an out-of-range node was not -EINVAL");
    }
    // A rejected node is left exactly as userspace wrote it: the write-back
    // only ever reports a node the kernel RESOLVED.
    if (pair >> 32) as u32 != 999 {
        __test_clear_global();
        return TestResult::Fail("a rejected node word must not be rewritten");
    }

    // FUTEX_NO_NODE (-1) resolves to the caller's node, and the resolution is
    // written back into the node word.
    pair = 0xFFFF_FFFF_0000_0000;
    let r = wake(base, base_flags | NUMA);
    if r < 0 {
        __test_clear_global();
        return TestResult::Fail("NUMA futex with FUTEX_NO_NODE returned an error");
    }
    let written = (pair >> 32) as u32 as i32;
    if written == -1 {
        __test_clear_global();
        return TestResult::Fail("FUTEX_NO_NODE was not resolved and written back");
    }
    if written != narf_memory::current_cpu_node() as i32 {
        __test_clear_global();
        return TestResult::Fail("node written back is not the caller's node");
    }
    // The value word must be untouched — only the node half is written.
    if pair as u32 != 0 {
        __test_clear_global();
        return TestResult::Fail("NUMA key derivation clobbered the value word");
    }

    // An explicitly named, valid node is accepted and left alone (no
    // write-back: nothing was resolved).
    pair = 0;
    if wake(base, base_flags | NUMA) < 0 {
        __test_clear_global();
        return TestResult::Fail("NUMA futex naming node 0 returned an error");
    }
    if (pair >> 32) as u32 != 0 {
        __test_clear_global();
        return TestResult::Fail("an explicitly named node must not be rewritten");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex2_numa_key);

/// `FUTEX2_MPOL` node resolution, against
/// `kernel/futex/core.c::__futex_key_to_node` and the `FLAGS_MPOL` arm of
/// `get_futex_key` (592-595).
///
/// When userspace does not name a node, MPOL resolves one from the
/// mempolicy covering the address BEFORE the NUMA fallback to the caller's
/// own node. `mbind`ing a range to `MPOL_PREFERRED` of a node that is not
/// the caller's is what separates "MPOL was honoured" from "the flag was
/// ignored and we fell back to the local node".
fn smoke_userspace_futex2_mpol_node() -> TestResult {
    // Kernel-test fixture: drives the syscall entry points directly with a
    // kernel stack pointer as a stand-in user buffer.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    // A single-node topology cannot tell "MPOL picked node N" apart from
    // "we fell back to the local node", so there is nothing to assert.
    let online = narf_memory::online_node_count();
    if online < 2 {
        return TestResult::Skip("needs >= 2 NUMA nodes to discriminate");
    }
    let target = (online - 1) as i32;
    if target == narf_memory::current_cpu_node() as i32 {
        return TestResult::Skip("target node is the local node; not discriminating");
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    fn call6(s: Syscall, a: [u64; 6]) -> i64 {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0: a[0],
                arg1: a[1],
                arg2: a[2],
                arg3: a[3],
                arg4: a[4],
                arg5: a[5],
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        match ctx.ret {
            Some(r) if r.status == SyscallReturn::OK => r.value as i64,
            _ => i64::MIN,
        }
    }

    const SIZE_U32: u64 = 0x02;
    const NUMA: u64 = 0x04;
    const MPOL: u64 = 0x08;
    const PRIVATE: u64 = 0x80;
    const MPOL_PREFERRED: u64 = 1;
    const MPOL_DEFAULT: u64 = 0;

    // A `u64` gives the 8-byte alignment a NUMA futex pair needs; its page
    // is what carries the mbind policy.
    let mut pair: u64 = 0;
    let base = &mut pair as *mut u64 as u64;
    let page = base & !0xFFF;
    let nodemask: u64 = 1u64 << target;
    let mask_ptr = &nodemask as *const u64 as u64;

    // `flags = 0`: no MPOL_MF_STRICT/MOVE, so this records the policy
    // without demanding the range be backed.
    let r = call6(
        Syscall::Mbind,
        [page, 0x1000, MPOL_PREFERRED, mask_ptr, 64, 0],
    );
    if r < 0 {
        __test_clear_global();
        return TestResult::Fail("mbind setup failed; the test cannot conclude anything");
    }

    // FUTEX_NO_NODE in the node word: MPOL must resolve it to the bound
    // node, not to the caller's.
    pair = 0xFFFF_FFFF_0000_0000;
    let woken = call6(
        Syscall::FutexWake,
        [base, 1, 1, SIZE_U32 | PRIVATE | NUMA | MPOL, 0, 0],
    );
    let written = (pair >> 32) as u32 as i32;
    // Reset the range policy before judging, so a failure cannot leak the
    // mbind entry into whatever test runs next.
    let _ = call6(Syscall::Mbind, [page, 0x1000, MPOL_DEFAULT, 0, 64, 0]);

    if woken < 0 {
        __test_clear_global();
        return TestResult::Fail("FUTEX2_MPOL wake returned an error");
    }
    if written == -1 {
        __test_clear_global();
        return TestResult::Fail("MPOL/NUMA futex left FUTEX_NO_NODE unresolved");
    }
    if written != target {
        __test_clear_global();
        return TestResult::Fail("node came from the local CPU, not the mbind policy");
    }

    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_futex2_mpol_node);

fn smoke_userspace_sched_priority_bounds_and_param() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::{
        init_per_task_state, install_core_syscalls, install_global, kernel_syscall_entry,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_sched_param_reset();
    init_per_task_state();

    fn call(s: Syscall, arg0: u64, arg1: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                arg1,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        ctx.ret
    }

    // Bounds: SCHED_OTHER → (0, 0); SCHED_FIFO/RR → (1, 99); bad → -1.
    let max_other = call(Syscall::SchedGetPriorityMax, 0, 0)
        .map(|r| r.value as i64)
        .unwrap_or(99);
    let min_other = call(Syscall::SchedGetPriorityMin, 0, 0)
        .map(|r| r.value as i64)
        .unwrap_or(99);
    if max_other != 0 || min_other != 0 {
        return TestResult::Fail("SCHED_OTHER bounds not (0,0)");
    }
    let max_rr = call(Syscall::SchedGetPriorityMax, 2, 0)
        .map(|r| r.value as i64)
        .unwrap_or(99);
    let min_rr = call(Syscall::SchedGetPriorityMin, 2, 0)
        .map(|r| r.value as i64)
        .unwrap_or(99);
    if max_rr != 99 || min_rr != 1 {
        return TestResult::Fail("SCHED_RR bounds not (1, 99)");
    }
    // `kernel/sched/syscalls.c`: the switch opens `int ret = -EINVAL;` and an
    // unrecognised policy falls through to it. This used to assert the bare
    // -1 sentinel, which reaches a libc as errno 1 (EPERM).
    let bad = call(Syscall::SchedGetPriorityMax, 99, 0)
        .map(|r| r.value)
        .unwrap_or(0);
    if bad != (-22i64) as u64 {
        return TestResult::Fail("bad policy not rejected with -EINVAL");
    }

    // Param round-trip. `__sched_setscheduler` enforces
    //
    //     if (rt_policy(policy) != (attr->sched_priority != 0)) return -EINVAL;
    //
    // and every NARF task is SCHED_OTHER, so 0 is the ONLY accepted value —
    // Linux's own comment beside that line says "valid priority for
    // SCHED_NORMAL, SCHED_BATCH and SCHED_IDLE is 0". This used to set 50
    // and assert it stuck, which is behaviour Linux rejects outright.
    let mut prio: i32 = 0xAB;
    let _ = call(Syscall::SchedGetparam, 0, &mut prio as *mut i32 as u64);
    if prio != 0 {
        return TestResult::Fail("default sched_priority not 0");
    }
    let want: i32 = 0;
    let _ = call(Syscall::SchedSetparam, 0, &want as *const i32 as u64);
    let mut got: i32 = 0xCD;
    let _ = call(Syscall::SchedGetparam, 0, &mut got as *mut i32 as u64);
    if got != 0 {
        return TestResult::Fail("setparam(0) did not stick");
    }
    // An RT priority on a SCHED_OTHER task is refused.
    let rt: i32 = 50;
    let rejected = matches!(
        call(Syscall::SchedSetparam, 0, &rt as *const i32 as u64),
        Some(r) if r.status == SyscallReturn::OK && r.value == (-22i64) as u64,
    );
    if !rejected {
        return TestResult::Fail("setparam(50) on SCHED_OTHER must be -EINVAL");
    }

    crate::handlers::__test_sched_param_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_sched_priority_bounds_and_param);

fn smoke_userspace_pgid_round_trip() -> TestResult {
    use crate::{
        init_per_task_state, install_core_syscalls, install_global, kernel_syscall_entry,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };
    const TASK: u64 = 0x5047_4900;
    const GROUP_MEMBER: u64 = TASK + 1;
    // setpgid rejects task zero. Do not inherit another test's current-task
    // hook, PID mapping, or session state when exercising a real caller.
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            crate::task::release_task(GROUP_MEMBER);
            crate::handlers::__test_reset_task_id_lookup();
            crate::handlers::__test_pgid_reset();
            crate::handlers::__test_sid_reset();
            __test_clear_global();
        }
    }
    let _cleanup = Cleanup;
    crate::install_task_id_lookup(|| TASK);
    crate::handlers::pid_task_map_reset();
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_pgid_reset();
    init_per_task_state();

    fn call(s: Syscall, arg0: u64, arg1: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                arg1,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        ctx.ret
    }

    // Default pgid == this fixture's nonzero process id.
    let pid = call(Syscall::GetPid, 0, 0).map(|r| r.value).unwrap_or(!0);
    let p0 = call(Syscall::Getpgid, 0, 0).map(|r| r.value).unwrap_or(!0);
    if p0 != pid {
        return TestResult::Fail("default pgid != pid");
    }

    // Join an existing group. Linux (kernel/sys.c) only
    // permits this when the process group actually has a live member in the
    // CALLER's session; `if (!g || task_session(g) != task_session(
    // group_leader)) goto out;` is -EPERM otherwise. This step used to pass
    // only because the handler validated nothing and inserted whatever it was
    // given, so the group has to be made real first: a registered task
    // sharing the caller's session the way a fork would.
    crate::task::release_task(GROUP_MEMBER);
    let _member = crate::task::Task::new_registered(GROUP_MEMBER, GROUP_MEMBER);
    crate::handlers::__test_set_pgid(GROUP_MEMBER, GROUP_MEMBER);
    crate::handlers::sid_fork(pid, GROUP_MEMBER);
    if !matches!(call(Syscall::Setpgid, 0, GROUP_MEMBER), Some(result) if result.status == SyscallReturn::OK && result.value == 0)
    {
        return TestResult::Fail("setpgid rejected a group in the caller's session");
    }
    let p1 = call(Syscall::Getpgid, 0, 0).map(|r| r.value).unwrap_or(!0);
    if p1 != GROUP_MEMBER {
        return TestResult::Fail("joining the existing group did not stick");
    }

    // setpgid(0, 0) — pgid resolves to the target's pid (creates
    // a fresh group leader).
    let _ = call(Syscall::Setpgid, 0, 0);
    let p2 = call(Syscall::Getpgid, 0, 0).map(|r| r.value).unwrap_or(!0);
    crate::task::release_task(GROUP_MEMBER);
    if p2 != pid {
        return TestResult::Fail("setpgid(0,0) did not resolve to pid");
    }

    crate::handlers::__test_pgid_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_pgid_round_trip);

fn smoke_userspace_setsid_makes_session_leader() -> TestResult {
    use crate::{
        init_per_task_state, install_core_syscalls, install_global, kernel_syscall_entry,
        syscall::__test_clear_global, Syscall, SyscallArgs, SyscallReturn, SyscallTable,
        TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    crate::handlers::__test_pgid_reset();
    crate::handlers::__test_sid_reset();
    init_per_task_state();

    fn call(s: Syscall, arg0: u64) -> Option<SyscallReturn> {
        let mut ctx = FakeCtx {
            args: SyscallArgs {
                arg0,
                ..SyscallArgs::default()
            },
            ret: None,
        };
        kernel_syscall_entry(s.raw(), &mut ctx);
        ctx.ret
    }

    let pid = call(Syscall::GetPid, 0).map(|r| r.value).unwrap_or(!0);

    // Default sid == pid.
    let s0 = call(Syscall::Getsid, 0).map(|r| r.value).unwrap_or(!0);
    if s0 != pid {
        return TestResult::Fail("default sid != pid");
    }

    // setsid refuses a caller that already LEADS a process group
    // (kernel/sys.c), and a task with no PGID row defaults to leading its
    // own. So the caller has to be put in someone else's group first.
    //
    // This used to drive setpgid(0, 12345) to do it — which only worked
    // because that handler validated nothing and inserted whatever it was
    // given. Now that it enforces Linux's ladder, joining a group with no
    // live member is -EPERM and the caller stayed a group leader, so setsid
    // correctly refused and this test failed at its FIRST assertion. Seed the
    // row directly instead: this smoke is about setsid, not setpgid, and
    // `__test_set_pgid` exists precisely to bypass the syscall plumbing.
    crate::handlers::__test_set_pgid(pid, 12345);

    let new_sid = call(Syscall::Setsid, 0).map(|r| r.value).unwrap_or(!0);
    if new_sid != pid {
        return TestResult::Fail("setsid did not return the caller's pid");
    }

    // Both sid and pgid are now == pid (setsid resets both).
    let s1 = call(Syscall::Getsid, 0).map(|r| r.value).unwrap_or(!0);
    let p1 = call(Syscall::Getpgid, 0).map(|r| r.value).unwrap_or(!0);
    if s1 != pid || p1 != pid {
        return TestResult::Fail("setsid did not reset both sid and pgid to pid");
    }

    crate::handlers::__test_pgid_reset();
    crate::handlers::__test_sid_reset();
    __test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_setsid_makes_session_leader);

// ── ELF helper used by unresolved-symbol tests (relocated from verification) ──

// ── relocated from verification ──

#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_serves_file_ops() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    // Bootstrap mints rings, kernel installs the
    // abi-file-op-bridge, dispatcher runs on the kernel-side
    // ends, user-side task issues an `OpCode::Open` followed by
    // `OpCode::Read` against a stub-FS file mounted under
    // `/test_abi`. The completion's result[0] carries the bytes-
    // read count; the user-mapped buffer holds the file's bytes.
    use crate::{
        abi_file_op_bridge, install_address_space_lookup, install_core_syscalls, install_global,
        install_task_id_lookup, syscall::__test_clear_global, SyscallTable,
    };
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_abi::{Dispatcher, NarfStatus, OpCode, Submission, Tag};
    use narf_capabilities::{Cap, Grant};
    use narf_filesystem::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FsFuture, FsInstance,
        MountPoint, Stat,
    };
    use narf_memory::AddressSpace;

    static FILE_BYTES: &[u8] = b"VFS-via-ABI";
    struct StubFile;
    impl FileOps for StubFile {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move {
                let off = offset as usize;
                if off >= FILE_BYTES.len() {
                    return Ok(0);
                }
                let n = core::cmp::min(buf.len(), FILE_BYTES.len() - off);
                buf[..n].copy_from_slice(&FILE_BYTES[off..off + n]);
                Ok(n)
            })
        }
        fn write<'a>(&'a self, _o: u64, b: &'a [u8]) -> FsFuture<'a, usize> {
            let n = b.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: FILE_BYTES.len() as u64,
                blocks: 1,
                mode: narf_filesystem::Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }
    }
    struct StubDir;
    impl DirOps for StubDir {
        fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
            if name == "f" {
                Some(Arc::new(StubFile))
            } else {
                None
            }
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    struct StubFs;
    impl FsInstance for StubFs {
        fn root(&self) -> Arc<dyn DirOps> {
            Arc::new(StubDir)
        }
        fn name(&self) -> &str {
            "stub_abi"
        }
    }

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/test_abi", StubFs);

    static USER_AS_ABI: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    fn as_lookup() -> Option<Arc<AddressSpace>> {
        USER_AS_ABI.lock().clone()
    }
    static FAKE_TASK: u64 = 0xABBA;
    fn task_lookup() -> u64 {
        FAKE_TASK
    }

    // SAFETY: the test harness runs with paging enabled (its `# Safety`
    // precondition); `new_for_user` only allocates a fresh user root that
    // inherits the kernel half, leaving the active address space untouched.
    // SAFETY: Valid memory or trusted environment
    let addr_space = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Fail("new_for_user failed"),
    };
    *USER_AS_ABI.lock() = Some(addr_space);

    install_address_space_lookup(as_lookup);
    install_task_id_lookup(task_lookup);
    // See the note in `tests/signals.rs`: `sys_kill` no longer falls back to
    // treating its target as a raw TaskId, so a harness task needs the same
    // pid mapping and registry entry a real spawn gets.
    crate::handlers::register_task_to_pid(task_lookup(), task_lookup());
    crate::handlers::register_pid_task_mapping(task_lookup(), task_lookup());
    if crate::task::task_get(task_lookup()).is_none() {
        let _ = crate::task::Task::new_registered(task_lookup(), task_lookup());
    }
    crate::fd::__test_reset();
    crate::bootstrap_init();
    narf_abi::install_file_op_bridge(abi_file_op_bridge);
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // Direct Bootstrap call (test runs in kernel context).
    use crate::{kernel_syscall_entry, Syscall, SyscallArgs, SyscallReturn, TrapContext};
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }
    let mut ctx = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::Bootstrap.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK) {
        return TestResult::Fail("Bootstrap returned non-Ok");
    }

    let kernel_ends = crate::take_kernel_ends(FAKE_TASK).expect("ke");
    let user_ends = crate::take_user_ends(FAKE_TASK).expect("ue");

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    // Stable-static buffers for the path/mount/data so the user
    // task can hand pointers across awaits without lifetime
    // complications.
    static PATH: &[u8] = b"/test_abi/f\0";
    static mut READ_BUF: [u8; 16] = [0u8; 16];

    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(kernel_ends.sq_drain, kernel_ends.cq_prod);
        d.run().await;
    });
    narf_scheduler::spawn(async move {
        let mut sq = user_ends.sq_prod;
        let mut cq = user_ends.cq_drain;

        // Open("/test_abi/f"). Linux open(2) ABI: inline[0] = NUL-
        // terminated absolute path, inline[1] = flags.
        let mut sub = Submission::noop(Tag::new(0x10));
        sub.op = OpCode::OpenFile;
        sub.inline[0] = PATH.as_ptr() as u64;
        sub.inline[1] = 0;
        sq.send(sub).await.unwrap();
        let comp = cq.recv().await.unwrap();
        if comp.status != NarfStatus::Ok || comp.result[0] != 3 {
            OUTCOME.store(2, Ordering::Relaxed);
            core::mem::drop(sq);
            core::mem::drop(cq);
            return;
        }
        let fd = comp.result[0];

        // Read(fd, READ_BUF, 16).
        let mut sub = Submission::noop(Tag::new(0x11));
        sub.op = OpCode::Read;
        sub.inline[0] = fd;
        sub.inline[1] = core::ptr::addr_of_mut!(READ_BUF) as u64;
        sub.inline[2] = 16;
        sq.send(sub).await.unwrap();
        let comp = cq.recv().await.unwrap();
        if comp.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            core::mem::drop(sq);
            core::mem::drop(cq);
            return;
        }
        let n = comp.result[0] as usize;
        // SAFETY: single-threaded test; only this body reads
        // READ_BUF after the syscall populates it. `&raw const`
        // (Rust 2024) avoids the rust_2024_compatibility
        // static_mut_refs lint by going through a raw pointer
        // instead of a `&` reference.
        // SAFETY: Valid memory or trusted environment
        let buf = unsafe { &*core::ptr::addr_of!(READ_BUF) };
        if &buf[..n] == FILE_BYTES {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(4, Ordering::Relaxed);
        }
        core::mem::drop(sq);
        core::mem::drop(cq);
    });

    narf_scheduler::run_until_empty();

    *USER_AS_ABI.lock() = None;
    crate::fd::__test_reset();
    crate::handlers::__test_bootstrap_reset();
    __test_clear_global();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("Open completion was not Ok / fd != 3"),
        3 => TestResult::Fail("Read completion was not Ok"),
        4 => TestResult::Fail("Read bytes mismatched expected payload"),
        _ => TestResult::Fail("user-side task did not complete"),
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
kernel_test_in!("userspace/authority", smoke_abi_dispatcher_serves_file_ops);

#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_serves_mmap() -> TestResult {
    // Same shape as smoke_abi_dispatcher_serves_file_ops, but
    // exercises the Mmap/Munmap ring path. Submit `OpCode::Mmap`
    // for one page → expect `Ok` with a non-zero user vaddr in
    // `result[0]`. Then `OpCode::Munmap` that base → expect `Ok`.
    use crate::{
        abi_file_op_bridge, install_address_space_lookup, install_core_syscalls, install_global,
        install_task_id_lookup, syscall::__test_clear_global, SyscallTable,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_abi::{Dispatcher, NarfStatus, OpCode, Submission, Tag};
    use narf_memory::AddressSpace;

    static USER_AS_MMAP: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    fn as_lookup() -> Option<Arc<AddressSpace>> {
        USER_AS_MMAP.lock().clone()
    }
    static FAKE_TASK: u64 = 0xACAC;
    fn task_lookup() -> u64 {
        FAKE_TASK
    }

    // SAFETY: the test harness runs with paging enabled (its `# Safety`
    // precondition); `new_for_user` only allocates a fresh user root that
    // inherits the kernel half, leaving the active address space untouched.
    // SAFETY: Valid memory or trusted environment
    let addr_space = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Fail("new_for_user failed"),
    };
    *USER_AS_MMAP.lock() = Some(addr_space);

    install_address_space_lookup(as_lookup);
    install_task_id_lookup(task_lookup);
    // See the note in `tests/signals.rs`: `sys_kill` no longer falls back to
    // treating its target as a raw TaskId, so a harness task needs the same
    // pid mapping and registry entry a real spawn gets.
    crate::handlers::register_task_to_pid(task_lookup(), task_lookup());
    crate::handlers::register_pid_task_mapping(task_lookup(), task_lookup());
    if crate::task::task_get(task_lookup()).is_none() {
        let _ = crate::task::Task::new_registered(task_lookup(), task_lookup());
    }
    crate::fd::__test_reset();
    crate::bootstrap_init();
    narf_abi::install_file_op_bridge(abi_file_op_bridge);
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    use crate::{kernel_syscall_entry, Syscall, SyscallArgs, SyscallReturn, TrapContext};
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }
    let mut ctx = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    kernel_syscall_entry(Syscall::Bootstrap.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK) {
        return TestResult::Fail("Bootstrap returned non-Ok");
    }

    let kernel_ends = crate::take_kernel_ends(FAKE_TASK).expect("ke");
    let user_ends = crate::take_user_ends(FAKE_TASK).expect("ue");

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(kernel_ends.sq_drain, kernel_ends.cq_prod);
        d.run().await;
    });
    narf_scheduler::spawn(async move {
        let mut sq = user_ends.sq_prod;
        let mut cq = user_ends.cq_drain;

        // Mmap(hint=0, len=0x1000, prot=0, flags=MAP_PRIVATE|MAP_ANONYMOUS,
        // fd=-1). The flags and fd words are now load-bearing: `do_mmap`'s
        // `switch (flags & MAP_TYPE)` ends in `default: return -EINVAL;`, so a
        // zero flag word has no mapping type and is rejected. This fixture
        // left both slots at 0 and only passed by accident — flags 0 fell
        // through to "private" and fd 0 mapped whatever stdin happened to be.
        let mut sub = Submission::noop(Tag::new(0x20));
        sub.op = OpCode::Mmap;
        sub.inline[0] = 0;
        sub.inline[1] = 0x1000;
        sub.inline[2] = 0;
        sub.inline[3] = 0x22; // MAP_PRIVATE | MAP_ANONYMOUS
        sub.inline[4] = !0u64; // fd = -1
        sq.send(sub).await.unwrap();
        let comp = cq.recv().await.unwrap();
        if comp.status != NarfStatus::Ok || comp.result[0] == 0 {
            OUTCOME.store(2, Ordering::Relaxed);
            core::mem::drop(sq);
            core::mem::drop(cq);
            return;
        }
        let base = comp.result[0];

        // Munmap(base). The v1 native ring op retains its whole-VMA contract;
        // Linux syscall 11 separately takes and validates an explicit length.
        let mut sub = Submission::noop(Tag::new(0x21));
        sub.op = OpCode::Munmap;
        sub.inline[0] = base;
        sq.send(sub).await.unwrap();
        let comp = cq.recv().await.unwrap();
        if comp.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            core::mem::drop(sq);
            core::mem::drop(cq);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq);
        core::mem::drop(cq);
    });

    narf_scheduler::run_until_empty();

    *USER_AS_MMAP.lock() = None;
    crate::fd::__test_reset();
    crate::handlers::__test_bootstrap_reset();
    __test_clear_global();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("Mmap completion was not Ok / vaddr was 0"),
        3 => TestResult::Fail("Munmap completion was not Ok"),
        _ => TestResult::Fail("user-side task did not complete"),
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg(feature = "native-ring")]
kernel_test_in!("userspace/authority", smoke_abi_dispatcher_serves_mmap);

fn smoke_syscall_versioning_dispatch() -> TestResult {
    // Build a private SyscallTable with a v0 + v1 handler for the
    // same syscall number, exercise dispatch_ctx_versioned for both
    // versions, and assert each handler set its own canary value.
    use crate::{
        syscall_number, syscall_pack, syscall_version, RawFnHandler, Syscall, SyscallArgs,
        SyscallReturn, SyscallTable, TrapContext,
    };
    use core::sync::atomic::{AtomicU32, Ordering};

    static V0_SEEN: AtomicU32 = AtomicU32::new(0);
    static V1_SEEN: AtomicU32 = AtomicU32::new(0);
    V0_SEEN.store(0, Ordering::Relaxed);
    V1_SEEN.store(0, Ordering::Relaxed);

    let mut table = SyscallTable::new();
    table.install_raw(
        Syscall::Yield,
        "yield-v0",
        RawFnHandler(|ctx: &mut dyn TrapContext| {
            V0_SEEN.fetch_add(1, Ordering::Relaxed);
            ctx.set_return(SyscallReturn::ok(0xC0DE_0000));
        }),
    );
    table.install_raw_versioned(
        Syscall::Yield,
        1,
        RawFnHandler(|ctx: &mut dyn TrapContext| {
            V1_SEEN.fetch_add(1, Ordering::Relaxed);
            ctx.set_return(SyscallReturn::ok(0xC0DE_0001));
        }),
    );

    // Bit-packing helpers round-trip cleanly.
    let raw = syscall_pack(1, Syscall::Yield);
    if syscall_version(raw) != 1 {
        return TestResult::Fail("version_of did not extract 1");
    }
    if syscall_number(raw) != Syscall::Yield.raw() {
        return TestResult::Fail("number_of did not extract Yield");
    }

    // Manual ctx for dispatch.
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            false
        }
    }
    let mut ctx0 = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    table.dispatch_ctx_versioned(Syscall::Yield, 0, &mut ctx0);
    if ctx0.ret.map(|r| r.value) != Some(0xC0DE_0000) {
        return TestResult::Fail("v0 dispatch did not return v0 sentinel");
    }
    if V0_SEEN.load(Ordering::Relaxed) != 1 || V1_SEEN.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("v0 path did not invoke v0 handler exclusively");
    }

    let mut ctx1 = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    table.dispatch_ctx_versioned(Syscall::Yield, 1, &mut ctx1);
    if ctx1.ret.map(|r| r.value) != Some(0xC0DE_0001) {
        return TestResult::Fail("v1 dispatch did not return v1 sentinel");
    }
    if V1_SEEN.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("v1 path did not invoke v1 handler");
    }

    // Unknown version (v2) falls through to v0 — the documented
    // "if no override, use canonical" rule.
    let mut ctx2 = FakeCtx {
        args: SyscallArgs::default(),
        ret: None,
    };
    table.dispatch_ctx_versioned(Syscall::Yield, 2, &mut ctx2);
    if ctx2.ret.map(|r| r.value) != Some(0xC0DE_0000) {
        return TestResult::Fail("v2 unknown did not fall through to v0");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_syscall_versioning_dispatch);

fn smoke_userspace_sa_nodefer_skips_auto_block() -> TestResult {
    use crate::{
        install_core_syscalls, install_global, install_task_id_lookup, kernel_syscall_entry,
        syscall::__test_clear_global,
    };
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    static FAKE_TASK: AtomicU64 = AtomicU64::new(0xF800);
    static DELIVERED_SIG: AtomicU32 = AtomicU32::new(0);
    fn task_lookup() -> u64 {
        FAKE_TASK.load(Ordering::Relaxed)
    }
    install_task_id_lookup(task_lookup);
    // See the note in `tests/signals.rs`: `sys_kill` no longer falls back to
    // treating its target as a raw TaskId, so a harness task needs the same
    // pid mapping and registry entry a real spawn gets.
    crate::handlers::register_task_to_pid(task_lookup(), task_lookup());
    crate::handlers::register_pid_task_mapping(task_lookup(), task_lookup());
    if crate::task::task_get(task_lookup()).is_none() {
        let _ = crate::task::Task::new_registered(task_lookup(), task_lookup());
    }
    crate::sigaction_init();
    crate::handlers::signal_init();
    __test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // Variant A — handler with SA_NODEFER set. Deliver: mask
    // afterwards must NOT have the signal blocked.
    let mut act = SigGapCtx {
        args: SyscallArgs {
            arg0: 10,
            arg1: 0xC0DE,
            arg2: 0,
            arg3: crate::handlers::SA_NODEFER as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Sigaction.raw(), &mut act);
    // Kill self with SIGUSR1.
    let mut k = SigGapCtx {
        args: SyscallArgs {
            arg0: 0xF800,
            arg1: 10,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Kill.raw(), &mut k);

    // FakeCtx that pretends to return to user — drives delivery.
    struct UserBoundCtx {
        #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
        signum: u32,
    }
    impl TrapContext for UserBoundCtx {
        fn args(&self) -> &SyscallArgs {
            static DUMMY: SyscallArgs = SyscallArgs {
                arg0: 0,
                arg1: 0,
                arg2: 0,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            };
            &DUMMY
        }
        fn set_return(&mut self, _: SyscallReturn) {}
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            false
        }
        fn returning_to_user(&self) -> bool {
            true
        }
        fn deliver_signal(&mut self, p: &crate::SigDeliveryParams) -> bool {
            DELIVERED_SIG.store(p.signum, Ordering::Release);
            true
        }
    }
    let mut ctx = UserBoundCtx { signum: 0 };
    DELIVERED_SIG.store(0, Ordering::Release);
    crate::handlers::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE);
    let _ = ctx;

    let mask_after = crate::handlers::signal_mask_of(0xF800);
    let delivered = DELIVERED_SIG.load(Ordering::Acquire);
    __test_clear_global();
    crate::handlers::__test_sigaction_reset();
    crate::handlers::__test_signal_reset();
    if delivered != 10 {
        return TestResult::Fail("delivery hook did not fire");
    }
    if mask_after & crate::handlers::sig_bit(10) != 0 {
        return TestResult::Fail("SA_NODEFER should NOT auto-block the signal");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_sa_nodefer_skips_auto_block);

/// A per-pid `/proc` hook is handed the outer ProcessId, but per-task state
/// (the fd table, comm, argv, cwd, …) is keyed by TaskId — the hook MUST
/// resolve ProcessId→TaskId via `proc_pid_to_tid`. Regression this pins:
/// `proc_fd_list` keyed straight on the ProcessId returned an empty fd set, so
/// `/proc/self/fd/N` was unresolvable and systemd's
/// `execve("/proc/self/fd/N")` executor spawn EBADF'd, stalling the whole boot
/// (project_pidns_flow_model). Not namespace-gated: the ProcessId≠TaskId split
/// exists in every build.
fn smoke_proc_fd_hook_resolves_processid_to_taskid() -> TestResult {
    let tid = 0x0FD5_C001u64;
    let pid = 0x0FD5_C0DEu64; // a DISTINCT ProcessId

    crate::handlers::register_pid_task_mapping(pid, tid);

    // proc_pid_to_tid maps the ProcessId to its TaskId; an unmapped pid is
    // identity (a bare tid / thread id resolves to itself).
    if crate::handlers::proc_pid_to_tid(pid) != tid {
        return TestResult::Fail("proc_pid_to_tid did not map ProcessId→TaskId");
    }
    if crate::handlers::proc_pid_to_tid(0x0FD5_BEEF) != 0x0FD5_BEEF {
        return TestResult::Fail("proc_pid_to_tid must be identity for an unmapped pid");
    }

    // Open an fd in the TASK's fd table (fresh tables seed stdio at 0,1,2, so
    // the first open lands at fd 3).
    let fd = match crate::fd::install(
        tid,
        crate::fd::FdEntry {
            ops: narf_filesystem::memfs::new_anon_file(),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    ) {
        Some(f) => f,
        None => return TestResult::Fail("with_table open failed"),
    };

    // The hook is handed the ProcessId and must enumerate the TASK's fds.
    // Keyed on the raw ProcessId this returns empty — the executor-spawn bug.
    if !crate::handlers::proc_fd_list(pid).contains(&fd) {
        return TestResult::Fail("proc_fd_list(ProcessId) did not resolve to the task's fd table");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_proc_fd_hook_resolves_processid_to_taskid);

/// `execve("/proc/self/exe")` follows the magic link to the process's own
/// executable (`proc_exe_link` -> `mm->exe_file`). Chromium launches every
/// child process this way; resolving it as an ordinary procfs path made each
/// launch fail ("LaunchProcess: failed to execvp: /proc/self/exe").
fn smoke_execve_proc_self_exe_resolves_to_the_executable() -> TestResult {
    let tid = 0x0E5E_C001u64;
    let pid = 0x0E5E_C0DEu64;
    crate::handlers::register_pid_task_mapping(pid, tid);
    crate::handlers::set_proc_exe(tid, "/usr/lib/chromium/chromium");
    let target = |path: &str| crate::handlers::proc_exe_magic_target(tid, path);
    let want = Some(alloc::string::String::from("/usr/lib/chromium/chromium"));
    let result = (|| {
        if target("/proc/self/exe") != want {
            return Err("/proc/self/exe did not resolve to the executable");
        }
        if target("/proc/thread-self/exe") != want {
            return Err("/proc/thread-self/exe did not resolve to the executable");
        }
        if target(&alloc::format!("/proc/{pid}/exe")) != want {
            return Err("/proc/<pid>/exe did not resolve to the executable");
        }
        // Negative: other magic links and sub-paths are not the exe link.
        if target("/proc/self/cwd").is_some()
            || target("/proc/self/exe/x").is_some()
            || target("/usr/bin/exe").is_some()
        {
            return Err("a non-exe path was treated as /proc/<pid>/exe");
        }
        Ok(())
    })();
    crate::handlers::__test_forget_task_pid(tid);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "userspace",
    smoke_execve_proc_self_exe_resolves_to_the_executable
);

// Linux `task_current_syscall()` / SysRq-T: a blocked task's syscall is
// decoded from the register frame its entry path left at the top of its
// kernel stack (`task_pt_regs()`), never recorded per syscall. One case per
// frame layout, built at the offsets the entry asm uses.
fn smoke_blocked_syscall_decodes_saved_registers() -> TestResult {
    use crate::user_task::UserTaskCtx;
    use core::sync::atomic::Ordering;

    // A 16-byte-aligned stand-in for the task's kernel stack.
    #[repr(C, align(16))]
    struct Stack([u8; 4096]);
    let mut stack = alloc::boxed::Box::new(Stack([0; 4096]));
    let top = stack.0.as_mut_ptr() as u64 + 4096;
    let want = |num: u64| {
        [
            u64::from(crate::syscall::syscall_number(num as u32)),
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
            0x66,
        ]
    };

    let uc = UserTaskCtx::new();
    // Not parked: nothing to report, whatever the frame says.
    if uc.blocked_syscall().is_some() {
        return TestResult::Fail("a task that is not parked reported a blocked syscall");
    }
    uc.parked_in_syscall.store(true, Ordering::Release);

    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::trap_frame::TrapFrame;
        use narf_arch::x86_64::user_mode::UserState;
        // Longjmp model (no own stack): the snapshot in `state`.
        // SAFETY: `state` is a UserState-sized buffer owned by `uc`.
        let st = unsafe { &mut *uc.state.get() };
        (st.rax, st.rdi, st.rsi, st.rdx, st.r10, st.r8, st.r9) =
            (7, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66);
        st.valid = 1;
        if uc.blocked_syscall() != Some(want(7)) {
            return TestResult::Fail("the longjmp-model snapshot was not decoded");
        }

        // `syscall` entry: UserState at top - 24 - 152, zeroed padding above.
        uc.kernel_stack_top.store(top, Ordering::Release);
        let us = (top - 24 - core::mem::size_of::<UserState>() as u64) as *mut UserState;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*us).rax = 232;
            ((*us).rdi, (*us).rsi, (*us).rdx) = (0x11, 0x22, 0x33);
            ((*us).r10, (*us).r8, (*us).r9) = (0x44, 0x55, 0x66);
            (*us).valid = 1;
        }
        if uc.blocked_syscall() != Some(want(232)) {
            return TestResult::Fail("the syscall-entry UserState frame was not decoded");
        }
        // SAFETY: as above.
        unsafe { (*us).valid = 0 };
        if uc.blocked_syscall().is_some() {
            return TestResult::Fail("an unpopulated syscall-entry frame was reported");
        }

        // `int 0x80`: a TrapFrame ending at `top`, its last word the user SS.
        // It is an i386 call: eax, then ebx, ecx, edx, esi, edi, ebp.
        let tf = (top - core::mem::size_of::<TrapFrame>() as u64) as *mut TrapFrame;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*tf).rax = 202;
            ((*tf).rbx, (*tf).rcx, (*tf).rdx) = (0x11, 0x22, 0x33);
            ((*tf).rsi, (*tf).rdi, (*tf).rbp) = (0x44, 0x55, 0x66);
            (*tf).ss = 0x1b;
            (*tf).vector = 0x80;
        }
        if uc.blocked_syscall() != Some(want(202)) {
            return TestResult::Fail("the int 0x80 TrapFrame was not decoded");
        }
        // The same TrapFrame from a page fault: parked outside any syscall.
        // Linux reports nr -1 and only SP and PC; the user's rax (here 202)
        // is not a syscall number and must not be shown as one.
        // SAFETY: as above.
        unsafe {
            (*tf).vector = 14;
            ((*tf).rsp, (*tf).rip) = (0x7fff_0000, 0x4000_1234);
        }
        let not_in = [crate::user_task::NOT_IN_SYSCALL, 0, 0, 0, 0, 0, 0];
        if uc.blocked_syscall() != Some(not_in) {
            return TestResult::Fail("a page-fault park was decoded as a syscall");
        }
        if uc.blocked_syscall_frame().map(|f| (f[7], f[8])) != Some((0x7fff_0000, 0x4000_1234)) {
            return TestResult::Fail("a page-fault park lost its user SP and PC");
        }
        // SAFETY: as above.
        unsafe { (*tf).vector = 0x80 };
    }

    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::aarch64::trap_frame::TrapFrame;
        use narf_arch::aarch64::user_mode::UserState;
        // SAFETY: `state` is a UserState-sized buffer owned by `uc`.
        let st = unsafe { &mut *uc.state.get() };
        st.x[8] = 63;
        st.x[..6].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        st.valid = 1;
        if uc.blocked_syscall() != Some(want(63)) {
            return TestResult::Fail("the longjmp-model snapshot was not decoded");
        }
        // Vector entry: the 816-byte TrapFrame at top - 816.
        uc.kernel_stack_top.store(top, Ordering::Release);
        let tf = (top - core::mem::size_of::<TrapFrame>() as u64) as *mut TrapFrame;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*tf).x8 = 98;
            ((*tf).x0, (*tf).x1, (*tf).x2) = (0x11, 0x22, 0x33);
            ((*tf).x3, (*tf).x4, (*tf).x5) = (0x44, 0x55, 0x66);
        }
        if uc.blocked_syscall() != Some(want(98)) {
            return TestResult::Fail("the vector-entry TrapFrame was not decoded");
        }
    }

    // Woke up: no longer reported, even with a valid frame in place.
    uc.parked_in_syscall.store(false, Ordering::Release);
    if uc.blocked_syscall().is_some() {
        return TestResult::Fail("a task that woke still reported a blocked syscall");
    }
    drop(stack);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/blocked-syscall",
    smoke_blocked_syscall_decodes_saved_registers
);

// A task parked in an `int 0x80` system call is in an i386 call, whatever
// mode it runs in (Linux `syscall_get_nr` / `syscall_get_arguments` for an
// ia32 syscall): the number is eax and the arguments are ebx, ecx, edx,
// esi, edi, ebp, each its low 32 bits.
#[cfg(target_arch = "x86_64")]
fn smoke_blocked_syscall_decodes_int80_as_i386() -> TestResult {
    use crate::user_task::UserTaskCtx;
    use core::sync::atomic::Ordering;
    use narf_arch::x86_64::trap_frame::TrapFrame;

    #[repr(C, align(16))]
    struct Stack([u8; 4096]);
    let mut stack = alloc::boxed::Box::new(Stack([0; 4096]));
    let top = stack.0.as_mut_ptr() as u64 + 4096;
    let uc = UserTaskCtx::new();
    uc.parked_in_syscall.store(true, Ordering::Release);
    uc.kernel_stack_top.store(top, Ordering::Release);
    let tf = (top - core::mem::size_of::<TrapFrame>() as u64) as *mut TrapFrame;
    // SAFETY: inside `stack`, suitably aligned.
    unsafe {
        // i386 nanosleep (162), with garbage above eax.
        (*tf).rax = 0xDEAD_0000_0000_00A2;
        ((*tf).rbx, (*tf).rcx, (*tf).rdx) = (0xFFFF_FFFF_0000_0011, 0x1_0000_0022, 0x33);
        ((*tf).rsi, (*tf).rdi, (*tf).rbp) = (0x44, 0xAAAA_0000_0000_0055, 0x66);
        // The 64-bit argument registers are not i386 arguments.
        ((*tf).r10, (*tf).r8, (*tf).r9) = (0x777, 0x888, 0x999);
        ((*tf).rsp, (*tf).rip) = (0xFFD0_0000, 0x0804_8123);
        ((*tf).cs, (*tf).ss) = (0x23, 0x2B);
        (*tf).vector = 0x80;
    }
    let got = uc.blocked_syscall_frame();
    uc.parked_in_syscall.store(false, Ordering::Release);
    drop(stack);
    let want = [
        162,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        0x66,
        0xFFD0_0000,
        0x0804_8123,
    ];
    if got != Some(want) {
        return TestResult::Fail("an int 0x80 frame was not decoded as an i386 system call");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/ia32-int80",
    smoke_blocked_syscall_decodes_int80_as_i386
);

// `clone(CLONE_SETTLS)` from an i386 task (Linux `set_new_tls` →
// `do_set_thread_area(p, -1, tls, 0)` for a child that has not run): the
// named slot gets the descriptor, and a child FS or GS selector naming that
// slot gets the descriptor's base. No allocation: entry -1 is refused, as
// is anything `tls_desc_okay` refuses.
#[cfg(target_arch = "x86_64")]
fn smoke_ia32_clone_settls_sets_child_slot_and_base() -> TestResult {
    use crate::compat32::tls::set_child_tls;
    use narf_arch::x86_64::segments::UserDesc;
    const EINVAL: i64 = -22;
    let desc = |entry_number, base_addr, flags| UserDesc {
        entry_number,
        base_addr,
        limit: 0xF_FFFF,
        flags,
    };
    // glibc's pthread_create TLS for slot 12, the parent's GS selector.
    let mut segs = crate::UserSegments {
        ds: 0x2B,
        es: 0x2B,
        gs: 0x63,
        ..Default::default()
    };
    let (mut gs_base, mut fs_base) = (0xDEAD_0000u64, None);
    if set_child_tls(
        &mut segs,
        &mut gs_base,
        &mut fs_base,
        &desc(12, 0x0804_C000, 0x51),
    ) != 0
    {
        return TestResult::Fail("a valid CLONE_SETTLS descriptor was refused");
    }
    if segs.tls != [0x08DF_F304_C000_FFFF, 0, 0] {
        return TestResult::Fail("the child's slot 12 does not hold the descriptor");
    }
    if gs_base != 0x0804_C000 || fs_base.is_some() {
        return TestResult::Fail("the child's GS base is not the new descriptor's");
    }
    // A slot no child selector names leaves the bases alone; FS naming slot
    // 13 takes its base.
    segs.fs = 0x6B;
    if set_child_tls(
        &mut segs,
        &mut gs_base,
        &mut fs_base,
        &desc(13, 0x0805_0000, 0x51),
    ) != 0
        || fs_base != Some(0x0805_0000)
        || gs_base != 0x0804_C000
    {
        return TestResult::Fail("an FS selector naming the slot did not take its base");
    }
    let before = segs;
    for bad in [
        desc(u32::MAX, 0x1000, 0x51), // allocation is not allowed for a child
        desc(11, 0x1000, 0x51),       // below GDT_ENTRY_TLS_MIN
        desc(15, 0x1000, 0x51),       // above GDT_ENTRY_TLS_MAX
        desc(14, 0x1000, 0x00),       // 16-bit
    ] {
        if set_child_tls(&mut segs, &mut gs_base, &mut fs_base, &bad) != EINVAL {
            return TestResult::Fail("an invalid CLONE_SETTLS descriptor was not -EINVAL");
        }
    }
    if segs != before {
        return TestResult::Fail("a refused CLONE_SETTLS descriptor changed the child");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/ia32-tls",
    smoke_ia32_clone_settls_sets_child_slot_and_base
);

// `/proc/<pid>/syscall` prints `task_current_syscall()`'s whole result:
// number, six arguments, then the user SP and PC. Both come from the same
// saved frame as the arguments, for every frame layout the decoder handles.
// (It used to read `UserTaskCtx::state`, which own-stack parks in `read`,
// `futex` or `wait4` never refresh, so the frame was an old trap's.)
fn smoke_blocked_syscall_frame_reports_user_sp_and_pc() -> TestResult {
    use crate::user_task::UserTaskCtx;
    use core::sync::atomic::Ordering;

    #[repr(C, align(16))]
    struct Stack([u8; 4096]);
    let mut stack = alloc::boxed::Box::new(Stack([0; 4096]));
    let top = stack.0.as_mut_ptr() as u64 + 4096;
    const SP: u64 = 0x7fff_e000;
    const PC: u64 = 0x0040_2000;
    let want = |num: u64| {
        [
            u64::from(crate::syscall::syscall_number(num as u32)),
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
            0x66,
            SP,
            PC,
        ]
    };
    let uc = UserTaskCtx::new();
    uc.parked_in_syscall.store(true, Ordering::Release);

    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::trap_frame::TrapFrame;
        use narf_arch::x86_64::user_mode::UserState;
        // SAFETY: `state` is a UserState-sized buffer owned by `uc`.
        let st = unsafe { &mut *uc.state.get() };
        (st.rax, st.rdi, st.rsi, st.rdx, st.r10, st.r8, st.r9) =
            (0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66);
        (st.rsp, st.rip, st.valid) = (SP, PC, 1);
        if uc.blocked_syscall_frame() != Some(want(0)) {
            return TestResult::Fail("longjmp-model snapshot: wrong sp/pc");
        }
        uc.kernel_stack_top.store(top, Ordering::Release);
        let us = (top - 24 - core::mem::size_of::<UserState>() as u64) as *mut UserState;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*us).rax = 202;
            ((*us).rdi, (*us).rsi, (*us).rdx) = (0x11, 0x22, 0x33);
            ((*us).r10, (*us).r8, (*us).r9) = (0x44, 0x55, 0x66);
            ((*us).rsp, (*us).rip, (*us).valid) = (SP, PC, 1);
        }
        if uc.blocked_syscall_frame() != Some(want(202)) {
            return TestResult::Fail("syscall-entry UserState: wrong sp/pc");
        }
        // SAFETY: as above.
        unsafe { (*us).valid = 0 };
        let tf = (top - core::mem::size_of::<TrapFrame>() as u64) as *mut TrapFrame;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*tf).rax = 61;
            ((*tf).rbx, (*tf).rcx, (*tf).rdx) = (0x11, 0x22, 0x33);
            ((*tf).rsi, (*tf).rdi, (*tf).rbp) = (0x44, 0x55, 0x66);
            ((*tf).rsp, (*tf).rip, (*tf).ss) = (SP, PC, 0x1b);
            (*tf).vector = 0x80;
        }
        if uc.blocked_syscall_frame() != Some(want(61)) {
            return TestResult::Fail("int 0x80 TrapFrame: wrong sp/pc");
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::aarch64::trap_frame::TrapFrame;
        // SAFETY: `state` is a UserState-sized buffer owned by `uc`.
        let st = unsafe { &mut *uc.state.get() };
        st.x[8] = 63;
        st.x[..6].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        (st.sp, st.pc, st.valid) = (SP, PC, 1);
        if uc.blocked_syscall_frame() != Some(want(63)) {
            return TestResult::Fail("longjmp-model snapshot: wrong sp/pc");
        }
        uc.kernel_stack_top.store(top, Ordering::Release);
        let tf = (top - core::mem::size_of::<TrapFrame>() as u64) as *mut TrapFrame;
        // SAFETY: inside `stack`, suitably aligned.
        unsafe {
            (*tf).x8 = 98;
            ((*tf).x0, (*tf).x1, (*tf).x2) = (0x11, 0x22, 0x33);
            ((*tf).x3, (*tf).x4, (*tf).x5) = (0x44, 0x55, 0x66);
            ((*tf).sp_el0, (*tf).elr) = (SP, PC);
        }
        if uc.blocked_syscall_frame() != Some(want(98)) {
            return TestResult::Fail("vector-entry TrapFrame: wrong sp/pc");
        }
    }

    uc.parked_in_syscall.store(false, Ordering::Release);
    if uc.blocked_syscall_frame().is_some() {
        return TestResult::Fail("a task that woke still reported a frame");
    }
    drop(stack);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/blocked-syscall",
    smoke_blocked_syscall_frame_reports_user_sp_and_pc
);

/// Hung-task detector (Linux `kernel/hung_task.c`): only a task parked in an
/// UNINTERRUPTIBLE wait — a synchronous kernel wait — that has not been
/// woken for `hung_task_timeout_secs` is reported, at most
/// `hung_task_warnings` times. The native-boot false positive was the
/// opposite: an idle desktop whose every task sat in an interruptible park
/// (epoll, poll, futex, nanosleep, wait4) had all of them dumped, every
/// few seconds, as a "stall".
fn smoke_userspace_hung_task_reports_only_uninterruptible_waits() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    const SEC: u64 = 1_000_000_000;
    const TIMEOUT: u64 = crate::task::HUNG_TASK_TIMEOUT_SECS * SEC;
    // Fabricated tids far above anything a kernel-test boot allocates.
    const IDLE: u64 = 0xFACE_D1D0;
    const HUNG: u64 = 0xFACE_D1D1;
    let idle = crate::task::Task::new_registered(IDLE, IDLE);
    let hung = crate::task::Task::new_registered(HUNG, HUNG);
    crate::handlers::set_proc_comm(HUNG, "hungprobe");
    let site = core::panic::Location::caller() as *const _ as usize;
    // An idle event loop: parked in epoll_wait, interruptible.
    idle.uctx.net_io_wait.store(true, Ordering::Relaxed);
    idle.uctx.epoll_wait_fd.store(6, Ordering::Relaxed);
    idle.uctx.park_site.store(site, Ordering::Relaxed);
    idle.uctx.parked_in_syscall.store(true, Ordering::Release);
    // A synchronous filesystem wait, as `park_pending_future` publishes it.
    hung.uctx.uninterruptible_parks.store(1, Ordering::Relaxed);
    hung.uctx.park_site.store(
        site | crate::handlers::PARK_SITE_UNINTERRUPTIBLE,
        Ordering::Relaxed,
    );
    hung.uctx.parked_in_syscall.store(true, Ordering::Release);

    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    let warnings = AtomicU64::new(2);
    let seq = narf_console::klog::next_seq();
    // Far past real uptime so no real task's bookkeeping lines up with it.
    let t0 = 1_000_000 * SEC;
    let first = crate::task::check_hung_tasks(t0, TIMEOUT, &warnings);
    let early = crate::task::check_hung_tasks(t0 + TIMEOUT - SEC, TIMEOUT, &warnings);
    let early_text = narf_console::klog::text_since(seq);
    let due = crate::task::check_hung_tasks(t0 + TIMEOUT, TIMEOUT, &warnings);
    let due_text = narf_console::klog::text_since(seq);
    // Woken and parked again: a new wait, timed afresh.
    hung.uctx.uninterruptible_parks.store(2, Ordering::Relaxed);
    let _ = crate::task::check_hung_tasks(t0 + 2 * TIMEOUT, TIMEOUT, &warnings);
    let rewoken_text = narf_console::klog::text_since(seq);
    // Hung again; the second warning is the last one.
    let _ = crate::task::check_hung_tasks(t0 + 3 * TIMEOUT, TIMEOUT, &warnings);
    let last_text = narf_console::klog::text_since(seq);
    let after_budget = crate::task::check_hung_tasks(t0 + 4 * TIMEOUT, TIMEOUT, &warnings);
    let quiet_text = narf_console::klog::text_since(seq);
    let disabled = crate::task::check_hung_tasks(t0 + 9 * TIMEOUT, 0, &warnings);

    // Cleanup BEFORE asserting so a failure doesn't leak fake parked tasks
    // into the rest of the boot.
    idle.uctx.parked_in_syscall.store(false, Ordering::Release);
    hung.uctx.parked_in_syscall.store(false, Ordering::Release);
    let _ = crate::task::release_task(IDLE);
    let _ = crate::task::release_task(HUNG);

    let probe = alloc::format!("INFO: task hungprobe:{HUNG} blocked for more than 120 seconds.");
    let probe = probe.as_bytes();
    let idle_probe = alloc::format!(":{IDLE} blocked");
    let tail = |text: &[u8], from: usize| text.get(from..).unwrap_or(&[]).to_vec();
    if first != 0 || early != 0 || has(&early_text, b"hungprobe") {
        return TestResult::Fail("reported a task before hung_task_timeout_secs elapsed");
    }
    if due == 0 || !has(&due_text, probe) {
        return TestResult::Fail("an uninterruptible wait past the timeout was not reported");
    }
    if has(&due_text, idle_probe.as_bytes()) {
        return TestResult::Fail("an interruptible (epoll) park was reported as hung");
    }
    if has(&tail(&rewoken_text, due_text.len()), b"hungprobe") {
        return TestResult::Fail("a task woken and parked again was reported as still hung");
    }
    if !has(&tail(&last_text, rewoken_text.len()), probe)
        || !has(&last_text, b"Future hung task reports are suppressed")
    {
        return TestResult::Fail("the last warning was not reported or not marked as the last");
    }
    if after_budget == 0 || has(&tail(&quiet_text, last_text.len()), b"hungprobe") {
        return TestResult::Fail("reported past hung_task_warnings, or stopped counting");
    }
    if disabled != 0 {
        return TestResult::Fail("hung_task_timeout_secs=0 must disable the detector");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/hung_task",
    smoke_userspace_hung_task_reports_only_uninterruptible_waits
);

/// Hung kernel task (Linux `check_hung_uninterruptible_tasks` naming a
/// D-state kthread, "task btrfs-transacti blocked for more than 120
/// seconds"): a kernel task blocked on an async mutex past
/// `hung_task_timeout_secs` is reported with its name, what it waits on and
/// the `lock()` call; a younger wait is not, a zero timeout disables the
/// check, and a wait that ended is never reported.
fn smoke_userspace_hung_task_reports_blocked_kernel_task() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const SEC: u64 = 1_000_000_000;
    const TIMEOUT: u64 = crate::task::HUNG_TASK_TIMEOUT_SECS * SEC;
    static LOCK: narf_lib::mutex::Mutex<()> = narf_lib::mutex::Mutex::new(());
    static TOOK: AtomicBool = AtomicBool::new(false);
    TOOK.store(false, Ordering::Release);
    let Some(holder) = LOCK.try_lock() else {
        return TestResult::Fail("test lock already held");
    };
    let lock_line = line!() + 2;
    let id = narf_scheduler::spawn(async {
        let _held = LOCK.lock().await;
        TOOK.store(true, Ordering::Release);
    });
    let _ = narf_scheduler::poll_one_round();
    let now = narf_scheduler::narf_time::monotonic_ns();
    let warnings = AtomicU64::new(u64::MAX);
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    let mine = alloc::format!(":{} blocked for more than", id.raw());
    let seq = narf_console::klog::next_seq();
    let _ = crate::task::check_hung_kernel_tasks(now + TIMEOUT / 2, TIMEOUT, &warnings);
    let early = narf_console::klog::text_since(seq);
    let due = crate::task::check_hung_kernel_tasks(now + TIMEOUT + SEC, TIMEOUT, &warnings);
    let due_text = narf_console::klog::text_since(seq);
    let disabled = crate::task::check_hung_kernel_tasks(now + 9 * TIMEOUT, 0, &warnings);
    drop(holder);
    let deadline = narf_scheduler::narf_time::monotonic_ns() + SEC;
    while !TOOK.load(Ordering::Acquire) && narf_scheduler::narf_time::monotonic_ns() < deadline {
        let _ = narf_scheduler::poll_one_round();
    }
    let seq = narf_console::klog::next_seq();
    let _ = crate::task::check_hung_kernel_tasks(now + 9 * TIMEOUT, TIMEOUT, &warnings);
    let after = narf_console::klog::text_since(seq);

    let report = alloc::format!(
        "INFO: task smoke_userspace_hung_task_reports_blocked_kernel_task:{} blocked for more than 121 seconds.",
        id.raw()
    );
    let site = alloc::format!("misc.rs:{lock_line} object=");
    if has(&early, mine.as_bytes()) {
        return TestResult::Fail("a kernel wait was reported before hung_task_timeout_secs");
    }
    if due == 0 || !has(&due_text, report.as_bytes()) {
        return TestResult::Fail(
            "a kernel task blocked on a mutex past the timeout was not reported",
        );
    }
    if !has(&due_text, b"wait=\"mutex\" at ") || !has(&due_text, site.as_bytes()) {
        return TestResult::Fail("the hung kernel task's report did not name its mutex wait");
    }
    if disabled != 0 {
        return TestResult::Fail("hung_task_timeout_secs=0 must disable the kernel check");
    }
    if !TOOK.load(Ordering::Acquire) || has(&after, mine.as_bytes()) {
        return TestResult::Fail("a wait that ended was still reported");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/hung_task",
    smoke_userspace_hung_task_reports_blocked_kernel_task
);

/// `mm_release`'s `put_user(0, clear_child_tid)` is a store like any other
/// (`get_user_pages` with `FOLL_WRITE`): a word on a page the thread only
/// read, which maps the zero page, gets a page of its own, and a word on a
/// page shared since fork is cleared in a copy, never in the frame the parent
/// still maps.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_clear_child_tid_writes_a_page_of_its_own() -> TestResult {
    use narf_memory::{AddressSpace, PageAccess, PhysAddr, Region, RegionPerms, VirtAddr};
    const BASE: u64 = 0x0000_0072_0000_0000;
    const TASK: u64 = 0x7A7A_0001;
    // SAFETY: kernel tests have paging and the frame allocator up.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    let space = Arc::new(space);
    let Some(zero) = narf_memory::frame::zero_page() else {
        return TestResult::Skip("no zero page");
    };
    let backing = |space: &AddressSpace, va: u64| {
        space
            .page_backing(VirtAddr::new(va))
            .map_or(PhysAddr::new(0), |(_, phys)| phys)
    };
    let word = |space: &AddressSpace, va: u64| {
        let mut bytes = [0u8; 4];
        let access = narf_memory::RemoteAccess {
            write: false,
            force: false,
            expand_stack: None,
        };
        // SAFETY: a live address space that nobody runs in.
        let read =
            unsafe { space.access_remote(va, narf_memory::RemoteBuf::Read(&mut bytes), access) };
        (read == 4).then(|| u32::from_le_bytes(bytes))
    };
    let check = || -> Result<(), &'static str> {
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: 2 * 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![PhysAddr::new(0); 2].into(),
            })
            .map_err(|_| "map failed")?;
        // SAFETY: a live root; the page lies in the region.
        unsafe { space.demand_alloc_page_for_fault(VirtAddr::new(BASE), PageAccess::Read, 0) }
            .map_err(|_| "load fault failed")?;
        if backing(&space, BASE) != zero {
            return Err("a load did not map the zero page");
        }
        crate::handlers::__test_clear_child_tid_in(TASK, BASE + 16, &space);
        let own = backing(&space, BASE);
        if own.raw() == 0 || own == zero {
            return Err("clear_child_tid did not give the page a frame of its own");
        }
        // SAFETY: the zero page is RAM that is never freed.
        let zeros = unsafe { core::slice::from_raw_parts(zero.kernel_ptr::<u8>(), 4096) };
        if zeros.iter().any(|&byte| byte != 0) {
            return Err("the zero page is not zero");
        }
        // SAFETY: as above.
        if !unsafe { space.write_user_bytes(BASE + 4096 + 8, &0x1234u32.to_le_bytes(), false) } {
            return Err("staging the parent's word failed");
        }
        // SAFETY: as above; nobody runs in either address space.
        let child = Arc::new(unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")?);
        crate::handlers::__test_clear_child_tid_in(TASK, BASE + 4096 + 8, &child);
        if word(&child, BASE + 4096 + 8) != Some(0) {
            return Err("the child's word was not cleared");
        }
        if word(&space, BASE + 4096 + 8) != Some(0x1234) {
            return Err("the child's clear_child_tid reached the parent's frame");
        }
        Ok(())
    };
    let result = check();
    crate::handlers::__test_reset_clear_child_tid();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace",
    smoke_userspace_clear_child_tid_writes_a_page_of_its_own
);
