// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! debugfs `sched/` knob suite.
//!
//! Drives the [`crate::debugfs::DebugFs`] `FsInstance`/`DirOps`/`FileOps`
//! surface directly (no VFS): the `wake_next` / `wake_preempt` feature flags
//! and the `policy` / `steal_strategy` / `quantum_unit` / `classes`
//! selectors round-trip through write→state→read, rejecting unknown
//! values (and `realtime` as a default class) with `EINVAL`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{debugfs::DebugFs, FileOps, FsError, FsInstance};

// The debugfs futures are always immediately ready (each knob is a synchronous
// atomic load/store), so a single poll completes them. Mirrors memfs_tests.
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's no-op fns are sound for a single-threaded test poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local that outlives this block and is not moved.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn read_str(file: &TcbArc<dyn FileOps>) -> String {
    let mut buf = vec![0u8; 64];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

fn sched_knob(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let fs = DebugFs::new();
    fs.root().lookup_dir("sched")?.lookup(name)
}

fn smoke_debugfs_wake_next_toggle() -> TestResult {
    let file = match sched_knob("wake_next") {
        Some(f) => f,
        None => return TestResult::Fail("sched/wake_next knob missing"),
    };
    let initial = narf_scheduler::wake_next_enabled();
    let restore = |on: bool| {
        if on {
            narf_scheduler::enable_wake_next();
        } else {
            narf_scheduler::disable_wake_next();
        }
    };

    // `echo 1` enables; state + read reflect it.
    if poll_once(file.write(0, b"1\n")).map(|r| r.is_ok()) != Some(true) {
        restore(initial);
        return TestResult::Fail("write '1' failed");
    }
    if !narf_scheduler::wake_next_enabled() {
        restore(initial);
        return TestResult::Fail("write '1' did not enable wake-next");
    }
    if read_str(&file) != "1\n" {
        restore(initial);
        return TestResult::Fail("read after enable did not return \"1\\n\"");
    }

    // `echo 0` disables.
    if poll_once(file.write(0, b"0")).map(|r| r.is_ok()) != Some(true) {
        restore(initial);
        return TestResult::Fail("write '0' failed");
    }
    if narf_scheduler::wake_next_enabled() {
        restore(initial);
        return TestResult::Fail("write '0' did not disable wake-next");
    }
    if read_str(&file) != "0\n" {
        restore(initial);
        return TestResult::Fail("read after disable did not return \"0\\n\"");
    }

    restore(initial);
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_wake_next_toggle);

fn smoke_debugfs_quantum_and_classes_writable() -> TestResult {
    // quantum_unit: 0644, unknown name EINVAL with no state change,
    // writing the live unit round-trips. (cycles/instructions depend
    // on hardware validation, so only the live unit is written back.)
    let Some(unit) = sched_knob("quantum_unit") else {
        return TestResult::Fail("quantum_unit knob missing");
    };
    if unit.stat().mode.perms != 0o644 {
        return TestResult::Fail("quantum_unit mode is not 0644");
    }
    let live = narf_scheduler::current_scheduler_quantum_unit();
    let live_name = match live {
        narf_scheduler::QuantumUnit::Nanos => "nanos",
        narf_scheduler::QuantumUnit::Cycles => "cycles",
        narf_scheduler::QuantumUnit::Instructions => "instructions",
    };
    match poll_once(unit.write(0, b"parsecs")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => return TestResult::Fail("quantum_unit accepted an unknown unit"),
    }
    if narf_scheduler::current_scheduler_quantum_unit() != live {
        return TestResult::Fail("rejected quantum_unit write changed the unit");
    }
    match poll_once(unit.write(0, live_name.as_bytes())) {
        Some(Ok(_)) => {}
        _ => return TestResult::Fail("quantum_unit write of the live unit failed"),
    }
    // classes: 0644, a class name sets the default for new tasks,
    // `realtime` and unknown names are EINVAL with no state change.
    let Some(classes) = sched_knob("classes") else {
        return TestResult::Fail("classes knob missing");
    };
    if classes.stat().mode.perms != 0o644 {
        return TestResult::Fail("classes mode is not 0644");
    }
    let saved = narf_scheduler::tunables::default_class();
    let result = (|| {
        match poll_once(classes.write(0, b"batch\n")) {
            Some(Ok(_)) => {}
            _ => return TestResult::Fail("classes write of batch failed"),
        }
        if narf_scheduler::tunables::default_class() != narf_scheduler::SchedClass::Batch {
            return TestResult::Fail("classes write did not set the default class");
        }
        for bad in [&b"realtime"[..], b"urgent"] {
            match poll_once(classes.write(0, bad)) {
                Some(Err(FsError::InvalidData)) => {}
                _ => return TestResult::Fail("classes accepted realtime/unknown"),
            }
        }
        if narf_scheduler::tunables::default_class() != narf_scheduler::SchedClass::Batch {
            return TestResult::Fail("rejected classes write changed the default");
        }
        TestResult::Pass
    })();
    narf_scheduler::tunables::set_default_class(saved);
    result
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_quantum_and_classes_writable
);

// The `quantum_unit` reflector renders the installed policy's scheduling unit
// bracketed first among the fixed option set (Linux block-scheduler style).
// The in-tree defaults are all `QuantumUnit::Nanos`, and `ACTIVE_QUANTUM_UNIT`
// defaults to Nanos even before any install, so it reads
// "[nanos] cycles instructions".
fn smoke_debugfs_quantum_unit_lists_options() -> TestResult {
    let file = match sched_knob("quantum_unit") {
        Some(f) => f,
        None => return TestResult::Fail("sched/quantum_unit knob missing"),
    };
    let value = read_str(&file);
    if value != "[nanos] cycles instructions\n" {
        return TestResult::Fail(
            "quantum_unit reflector did not read \"[nanos] cycles instructions\\n\"",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_quantum_unit_lists_options
);

// The `policy` reflector lists the five built-in policies with the live one
// bracketed first, so the file is both the value and the option list. The
// bracketed token is the live policy (or "(none)" before any install); the
// remaining tokens are the other built-ins, each exactly once.
fn smoke_debugfs_policy_lists_options() -> TestResult {
    let file = match sched_knob("policy") {
        Some(f) => f,
        None => return TestResult::Fail("sched/policy knob missing"),
    };
    let value = read_str(&file);
    let line = match value.strip_suffix('\n') {
        Some(l) => l,
        None => return TestResult::Fail("policy read did not end with a newline"),
    };
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 5 || parts.len() > 6 {
        return TestResult::Fail("policy read did not list the built-in policies");
    }
    let current = match parts[0].strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(c) => c,
        None => return TestResult::Fail("policy read did not bracket the current value first"),
    };
    let names = ["eevdf", "boost", "class", "fifo", "priority"];
    let mut seen = [false; 5];
    for (i, part) in parts.iter().enumerate() {
        let name = if i == 0 { current } else { *part };
        match names.iter().position(|n| n == &name) {
            Some(idx) => {
                if seen[idx] {
                    return TestResult::Fail("policy read listed an option twice");
                }
                seen[idx] = true;
            }
            None => {
                if !(i == 0 && name == "(none)") {
                    return TestResult::Fail("policy read listed an unknown option");
                }
            }
        }
    }
    // With a policy installed all five names appear; pre-install the
    // bracketed "(none)" sits ahead of the same five names.
    if !seen.iter().all(|s| *s) {
        return TestResult::Fail("policy read did not list every built-in");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_policy_lists_options);

// The `policy` selector is writable (scheduling-policies.md §6): writing one
// of the five built-in names installs it (the read-back brackets it first),
// an unknown name fails with EINVAL and leaves the installed policy
// untouched, and the file reports mode 0644. Restores the previously
// installed policy so later smokes start clean.
fn smoke_debugfs_policy_write_selects() -> TestResult {
    let file = match sched_knob("policy") {
        Some(f) => f,
        None => return TestResult::Fail("sched/policy knob missing"),
    };
    if file.stat().mode.perms != 0o644 {
        return TestResult::Fail("sched/policy mode is not 0644");
    }
    let initial = match narf_scheduler::current_scheduler_name() {
        Some(name) => name,
        None => return TestResult::Fail("no scheduler installed"),
    };
    // Pick a built-in that is not the installed one, so the swap is observable.
    let other = if initial == "fifo" {
        "priority"
    } else {
        "fifo"
    };
    if poll_once(file.write(0, other.as_bytes())).map(|r| r.is_ok()) != Some(true) {
        return TestResult::Fail("write of a built-in name failed");
    }
    if narf_scheduler::current_scheduler_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("policy write did not install the named policy");
    }
    let mut expected = String::from("[");
    expected.push_str(other);
    expected.push(']');
    if !read_str(&file).starts_with(&expected) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("policy read did not bracket the newly installed policy");
    }
    // Unknown names fail with EINVAL and change nothing.
    match poll_once(file.write(0, b"bogus")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => {
            let _ = narf_scheduler::install_builtin_policy(initial);
            return TestResult::Fail("policy write accepted an unknown name");
        }
    }
    if narf_scheduler::current_scheduler_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("rejected policy write changed the installed policy");
    }
    if narf_scheduler::install_builtin_policy(initial).is_err()
        || narf_scheduler::current_scheduler_name() != Some(initial)
    {
        return TestResult::Fail("policy write test did not restore the initial policy");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_policy_write_selects);

// The `steal_strategy` selector is writable like `policy`: writing a
// built-in name installs it live (read-back brackets it first, mode
// 0644), an unknown name is EINVAL and changes nothing. Restores the
// previously installed strategy.
fn smoke_debugfs_steal_strategy_write_selects() -> TestResult {
    let file = match sched_knob("steal_strategy") {
        Some(f) => f,
        None => return TestResult::Fail("sched/steal_strategy knob missing"),
    };
    if file.stat().mode.perms != 0o644 {
        return TestResult::Fail("sched/steal_strategy mode is not 0644");
    }
    let initial = match narf_scheduler::current_steal_strategy_name() {
        Some(name) => name,
        None => return TestResult::Fail("no steal strategy installed"),
    };
    let other = if initial == "llc-aware" {
        "numa-aware"
    } else {
        "llc-aware"
    };
    let mut input = String::from(other);
    input.push('\n');
    if poll_once(file.write(0, input.as_bytes())).map(|r| r.is_ok()) != Some(true) {
        return TestResult::Fail("write of a built-in steal strategy failed");
    }
    if narf_scheduler::current_steal_strategy_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_steal_strategy(initial);
        return TestResult::Fail("steal_strategy write did not install the named strategy");
    }
    let mut expected = String::from("[");
    expected.push_str(other);
    expected.push(']');
    if !read_str(&file).starts_with(&expected) {
        let _ = narf_scheduler::install_builtin_steal_strategy(initial);
        return TestResult::Fail("steal_strategy read did not bracket the installed strategy");
    }
    match poll_once(file.write(0, b"bogus")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => {
            let _ = narf_scheduler::install_builtin_steal_strategy(initial);
            return TestResult::Fail("steal_strategy write accepted an unknown name");
        }
    }
    if narf_scheduler::current_steal_strategy_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_steal_strategy(initial);
        return TestResult::Fail("rejected steal_strategy write changed the strategy");
    }
    if narf_scheduler::install_builtin_steal_strategy(initial).is_err()
        || narf_scheduler::current_steal_strategy_name() != Some(initial)
    {
        return TestResult::Fail("steal_strategy test did not restore the initial strategy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_steal_strategy_write_selects
);

// Boolean knobs reject unknown values with EINVAL (Linux `kstrtobool`),
// never a lenient no-op reporting success.
fn smoke_debugfs_bool_knob_rejects_unknown() -> TestResult {
    let file = match sched_knob("wake_next") {
        Some(f) => f,
        None => return TestResult::Fail("sched/wake_next knob missing"),
    };
    let initial = narf_scheduler::wake_next_enabled();
    match poll_once(file.write(0, b"bogus\n")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => return TestResult::Fail("wake_next write accepted an unknown value"),
    }
    if narf_scheduler::wake_next_enabled() != initial {
        return TestResult::Fail("rejected wake_next write changed state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_bool_knob_rejects_unknown
);

// The `classes` file tracks the `policy` file: under a policy that
// dispatches classes (class and eevdf — EEVDF orders by class before
// virtual deadline) it lists them in rank order and the default-class
// write is live; under fifo/priority it reads "(none)" and the write
// is refused with no state change. Read and write must agree.
fn smoke_debugfs_classes_matches_policy() -> TestResult {
    let file = match sched_knob("classes") {
        Some(f) => f,
        None => return TestResult::Fail("sched/classes knob missing"),
    };
    let Some(initial) = narf_scheduler::current_scheduler_name() else {
        return TestResult::Fail("no scheduler installed");
    };
    let saved = narf_scheduler::tunables::default_class();
    narf_scheduler::tunables::set_default_class(narf_scheduler::SchedClass::Default);
    let result = (|| {
        // EEVDF dispatches classes: list + live write.
        if narf_scheduler::install_builtin_policy("eevdf").is_err() {
            return TestResult::Fail("installing eevdf failed");
        }
        if read_str(&file) != "deadline realtime interactive [default] batch idle\n" {
            return TestResult::Fail("classes did not list classes under eevdf");
        }
        match poll_once(file.write(0, b"batch\n")) {
            Some(Ok(_)) => {}
            _ => return TestResult::Fail("classes write under eevdf failed"),
        }
        if narf_scheduler::tunables::default_class() != narf_scheduler::SchedClass::Batch
            || read_str(&file) != "deadline realtime interactive default [batch] idle\n"
        {
            return TestResult::Fail("classes write under eevdf was not visible in the read");
        }
        narf_scheduler::tunables::set_default_class(narf_scheduler::SchedClass::Default);
        // FIFO dispatches no classes: "(none)" and the write is refused.
        if narf_scheduler::install_builtin_policy("fifo").is_err() {
            return TestResult::Fail("installing fifo failed");
        }
        if read_str(&file) != "(none)\n" {
            return TestResult::Fail("classes listed classes under fifo");
        }
        match poll_once(file.write(0, b"batch\n")) {
            Some(Err(FsError::InvalidData)) => {}
            _ => return TestResult::Fail("classes write under fifo was not refused"),
        }
        if narf_scheduler::tunables::default_class() != narf_scheduler::SchedClass::Default {
            return TestResult::Fail("refused classes write changed the default");
        }
        TestResult::Pass
    })();
    narf_scheduler::tunables::set_default_class(saved);
    let _ = narf_scheduler::install_builtin_policy(initial);
    result
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_classes_matches_policy);

// ── Entry tree (`debugfs::DebugDir` / `DebugFile`) ─────────────────────────

fn read_at(file: &TcbArc<dyn FileOps>, offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    match poll_once(file.read(offset, &mut buf)) {
        Some(Ok(n)) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

/// `debugfs_create_dir` / `debugfs_create_file`: a directory of a show
/// file (0400), a show/store file (0600) and a 16-byte binary file reached
/// through the mounted root; names are listed in creation order with
/// stable inode numbers; taken names and `sched` are `AlreadyExists`; a
/// show-only file refuses writes; removal takes the subtree away.
fn smoke_debugfs_tree_files_and_dirs() -> TestResult {
    use crate::debugfs::{DebugDir, DebugFile};
    use crate::FileType;
    use core::sync::atomic::{AtomicU32, Ordering};
    static STORED: AtomicU32 = AtomicU32::new(3);

    const NAME: &str = "narf-test-tree";
    let root = DebugDir::root();
    let finish = |result| {
        DebugDir::root().remove(NAME);
        result
    };
    let Ok(dir) = root.create_dir(NAME) else {
        return finish(TestResult::Fail("create_dir"));
    };
    if root.create_dir(NAME).err() != Some(FsError::AlreadyExists)
        || root.create_dir("sched").err() != Some(FsError::AlreadyExists)
        || root.create_dir("a/b").is_ok()
    {
        return finish(TestResult::Fail("taken, reserved or invalid names"));
    }
    let made = dir
        .create_file(
            "hello",
            DebugFile::show(0o400, |out| {
                out.push_str("hello\n");
                Ok(())
            }),
        )
        .and_then(|()| {
            dir.create_file(
                "value",
                DebugFile::show(0o600, |out| {
                    out.push_str(&alloc::format!("{}\n", STORED.load(Ordering::Relaxed)));
                    Ok(())
                })
                .store(|buf| {
                    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
                    let v = text.trim().parse().map_err(|_| FsError::InvalidData)?;
                    STORED.store(v, Ordering::Relaxed);
                    Ok(())
                }),
            )
        })
        .and_then(|()| {
            dir.create_file(
                "blob",
                DebugFile::binary(0o400, 16, |offset, buf| {
                    let bytes: Vec<u8> = (0u8..16).collect();
                    Ok(crate::debugfs::copy_at(&bytes, offset, buf))
                }),
            )
        });
    if made.is_err()
        || dir
            .create_file("hello", DebugFile::show(0o400, |_| Ok(())))
            .is_ok()
    {
        return finish(TestResult::Fail("create_file"));
    }

    let fs = DebugFs::new();
    let Some(vfs_dir) = fs.root().lookup_dir(NAME) else {
        return finish(TestResult::Fail("directory not reachable from the root"));
    };
    if vfs_dir.ino() != dir.ino() || fs.root().entry_ino(NAME) != Some(dir.ino()) {
        return finish(TestResult::Fail("directory inode number"));
    }
    let listed: Vec<(String, FileType)> = vfs_dir.enumerate(0, 16);
    if listed
        != vec![
            (String::from("hello"), FileType::File),
            (String::from("value"), FileType::File),
            (String::from("blob"), FileType::File),
        ]
    {
        return finish(TestResult::Fail("listing"));
    }
    let (Some(hello), Some(value), Some(blob)) = (
        vfs_dir.lookup("hello"),
        vfs_dir.lookup("value"),
        vfs_dir.lookup("blob"),
    ) else {
        return finish(TestResult::Fail("file lookup"));
    };
    if read_str(&hello) != "hello\n"
        || hello.stat().mode.perms != 0o400
        || hello.stat().size != 0
        || vfs_dir.entry_ino("hello") != Some(hello.ino())
        || vfs_dir.lookup("hello").map(|f| f.ino()) != Some(hello.ino())
    {
        return finish(TestResult::Fail("show file"));
    }
    if poll_once(hello.write(0, b"x")) != Some(Err(FsError::PermissionDenied)) {
        return finish(TestResult::Fail("show-only file took a write"));
    }
    if poll_once(value.write(0, b"42\n")) != Some(Ok(3))
        || STORED.load(Ordering::Relaxed) != 42
        || read_str(&value) != "42\n"
        || value.stat().mode.perms != 0o600
        || poll_once(value.write(0, b"x")) != Some(Err(FsError::InvalidData))
    {
        return finish(TestResult::Fail("show/store file"));
    }
    if read_at(&blob, 4, 4).as_deref() != Some(&[4u8, 5, 6, 7][..])
        || read_at(&blob, 14, 8).as_deref() != Some(&[14u8, 15][..])
        || read_at(&blob, 16, 8).as_deref() != Some(&[][..])
        || blob.stat().size != 16
    {
        return finish(TestResult::Fail("binary file"));
    }
    dir.remove("hello");
    if vfs_dir.lookup("hello").is_some() || dir.names() != ["value", "blob"] {
        return finish(TestResult::Fail("remove"));
    }
    DebugDir::root().remove(NAME);
    if fs.root().lookup_dir(NAME).is_some() {
        return TestResult::Fail("recursive remove");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_tree_files_and_dirs);

/// Shared directories and refresh hooks: two owners reach one directory
/// through `dir()`; an owner's hook runs before a lookup and listing and
/// fills the directory idempotently; symlinks read back their target; a
/// text file keeps its rendering past offset 0 (`seq_read`) and renders
/// afresh at offset 0; an async show is awaited.
fn smoke_debugfs_tree_shared_dirs_and_refresh() -> TestResult {
    use crate::debugfs::{DebugDir, DebugFile};
    use crate::FileType;
    use core::sync::atomic::{AtomicU32, Ordering};
    static RUNS: AtomicU32 = AtomicU32::new(0);
    static RENDERS: AtomicU32 = AtomicU32::new(0);

    const NAME: &str = "narf-test-shared";
    let finish = |result| {
        DebugDir::root().remove(NAME);
        result
    };
    let (Some(a), Some(b)) = (DebugDir::root().dir(NAME), DebugDir::root().dir(NAME)) else {
        return finish(TestResult::Fail("dir()"));
    };
    if a.ino() != b.ino() || DebugDir::root().dir("sched").is_some() {
        return finish(TestResult::Fail("shared directory identity"));
    }
    fn hook() {
        RUNS.fetch_add(1, Ordering::Relaxed);
        if let Some(dir) = crate::debugfs::DebugDir::root().child("narf-test-shared") {
            dir.ensure_file("late", || {
                DebugFile::show(0o444, |out| {
                    out.push_str("late\n");
                    Ok(())
                })
            });
        }
    }
    a.set_refresh("test", hook);
    a.set_refresh("test", hook);
    let made = b
        .create_symlink("link", "../target")
        .and_then(|()| {
            b.create_file(
                "counter",
                DebugFile::show(0o444, |out| {
                    let n = RENDERS.fetch_add(1, Ordering::Relaxed);
                    out.push_str(&alloc::format!("render {n}\n"));
                    Ok(())
                }),
            )
        })
        .and_then(|()| {
            b.create_file(
                "waits",
                DebugFile::show_async(0o400, || Box::pin(async { Ok(String::from("ready\n")) })),
            )
        });
    if made.is_err() {
        return finish(TestResult::Fail("create entries"));
    }
    let fs = DebugFs::new();
    let Some(dir) = fs.root().lookup_dir(NAME) else {
        return finish(TestResult::Fail("shared directory lookup"));
    };
    let before = RUNS.load(Ordering::Relaxed);
    let listed = dir.enumerate(0, 8);
    if RUNS.load(Ordering::Relaxed) <= before
        || listed
            != vec![
                (String::from("link"), FileType::Symlink),
                (String::from("counter"), FileType::File),
                (String::from("waits"), FileType::File),
                (String::from("late"), FileType::File),
            ]
    {
        return finish(TestResult::Fail("refresh hook before listing"));
    }
    let late_ino = dir.entry_ino("late");
    let _ = dir.enumerate(0, 8);
    if dir.entry_ino("late") != late_ino || a.names().len() != 4 {
        return finish(TestResult::Fail("refresh hook not idempotent"));
    }
    match dir.lookup("link") {
        Some(link)
            if link.stat().mode.file_type == FileType::Symlink
                && read_str(&link) == "../target"
                && b.symlink_target("link").as_deref() == Some("../target") => {}
        _ => return finish(TestResult::Fail("symlink")),
    }
    let Some(counter) = dir.lookup("counter") else {
        return finish(TestResult::Fail("counter lookup"));
    };
    let first = read_at(&counter, 0, 3);
    let rest = read_at(&counter, 3, 64);
    let again = read_at(&counter, 0, 64);
    match (first, rest, again) {
        (Some(first), Some(rest), Some(again))
            if [first.as_slice(), rest.as_slice()].concat() == b"render 0\n"[..]
                && again == b"render 1\n"[..] => {}
        _ => return finish(TestResult::Fail("seq_read continuity")),
    }
    match dir.lookup("waits") {
        Some(waits) if read_str(&waits) == "ready\n" => {}
        _ => return finish(TestResult::Fail("async show")),
    }
    a.clear_refresh("test");
    finish(TestResult::Pass)
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_tree_shared_dirs_and_refresh
);

/// A captured file: a read at offset 0 takes the content, and later offsets
/// continue it, also in another open meanwhile.
fn smoke_debugfs_capture_is_read_on_from_one_taking() -> TestResult {
    use crate::debugfs::{DebugDir, DebugFile};
    use core::sync::atomic::{AtomicU8, Ordering};
    const NAME: &str = "narf-test-capture";
    static TAKEN: AtomicU8 = AtomicU8::new(0);
    TAKEN.store(0, Ordering::Release);
    let file = DebugFile::capture(0o644, || {
        let n = TAKEN.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move { Ok(vec![n, 0xff, n]) })
    });
    let root = DebugDir::root();
    root.remove(NAME);
    if root.create_file(NAME, file).is_err() {
        return TestResult::Fail("create_file");
    }
    let open = || DebugFs::new().root().lookup(NAME);
    let read = |file: &TcbArc<dyn FileOps>, offset: u64| {
        let mut buf = [0u8; 4];
        match poll_once(file.read(offset, &mut buf)) {
            Some(Ok(n)) => buf[..n].to_vec(),
            _ => vec![0xee],
        }
    };
    let reads = open().zip(open()).map(|(a, b)| {
        let whole = [read(&a, 0), read(&b, 0)];
        (whole, [read(&a, 2), read(&a, 3), read(&b, 1)])
    });
    root.remove(NAME);
    let whole = [vec![0, 0xff, 0], vec![1, 0xff, 1]];
    if reads != Some((whole, [vec![0], vec![], vec![0xff, 1]])) {
        return TestResult::Fail("an open did not read on in the content it took");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_capture_is_read_on_from_one_taking
);

/// `register_dir` still places a hand-written directory at the root (here
/// the `sched/` one under a second name), refuses a taken name and
/// `sched`, and `unregister_dir` takes it away.
fn smoke_debugfs_register_dir_mounts_hand_written_dirs() -> TestResult {
    const NAME: &str = "narf-test-mounted";
    let fs = DebugFs::new();
    let Some(sched) = fs.root().lookup_dir("sched") else {
        return TestResult::Fail("sched/ missing");
    };
    if crate::debugfs::register_dir(NAME, sched.clone()).is_err() {
        return TestResult::Fail("register_dir");
    }
    let mounted = fs
        .root()
        .lookup_dir(NAME)
        .and_then(|dir| dir.lookup("wake_next"));
    let taken = crate::debugfs::register_dir(NAME, sched.clone());
    let reserved = crate::debugfs::register_dir("sched", sched);
    let listed = fs
        .root()
        .enumerate(0, 64)
        .iter()
        .any(|(name, _)| name == NAME);
    crate::debugfs::unregister_dir(NAME);
    if mounted.is_none() || !listed {
        return TestResult::Fail("mounted directory not reachable");
    }
    if taken != Err(FsError::AlreadyExists) || reserved != Err(FsError::AlreadyExists) {
        return TestResult::Fail("taken or reserved name accepted");
    }
    if fs.root().lookup_dir(NAME).is_some() {
        return TestResult::Fail("unregister_dir");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_register_dir_mounts_hand_written_dirs
);
