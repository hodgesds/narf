// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wave-71 mount(2) / umount2(2) / chroot(2) / pivot_root(2) smokes.
//!
//! Drives the syscall handlers directly through synthetic
//! `TrapContext`s.  String pointers reference kernel-heap buffers —
//! `validate_user_range` already accepts kernel addresses in
//! kernel-test code (see `validate_user_range` doc comment), so the
//! SMAP bracket is silently open and the copy succeeds.
//!
//! Smokes:
//!   1. mount tmpfs at /tmp; resolve_absolute finds the synthetic FS.
//!   2. umount2 /tmp removes the mount.
//!   3. chroot /jail rewrites subsequent path lookups under /jail.
//!   4. pivot_root swaps the root + bind-mounts old root at put_old.
//!
//! Linux refs: fs/namespace.c:do_mount / SyS_umount / SyS_chroot /
//! SyS_pivot_root.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::syscall::{SyscallArgs, SyscallReturn, TrapContext};

// Minimal TrapContext that records the syscall return.
struct StubCtx {
    args: SyscallArgs,
    ret: Option<SyscallReturn>,
}

impl TrapContext for StubCtx {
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
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
}

// Shared task-id lookup shim. Tests set this before invoking the
// syscall path so per-task state lands under a predictable task id.
static SMOKE_TASK: AtomicU64 = AtomicU64::new(0);
fn smoke_task_shim() -> u64 {
    SMOKE_TASK.load(Ordering::Relaxed)
}

fn set_task(id: u64) {
    SMOKE_TASK.store(id, Ordering::Relaxed);
    crate::install_task_id_lookup(smoke_task_shim);
}

/// Create the directory a `mount_args` target names, so the mount has
/// something to graft onto.
///
/// Creates the path the HANDLER will check, not the one the caller typed:
/// `sys_mount` runs the target through `apply_chroot` first, so a case that
/// chroots into /cjail and mounts "/x" is really mounting /cjail/x.
fn ensure_target(target: &[u8]) {
    let bytes = match target.iter().position(|&b| b == 0) {
        Some(n) => &target[..n],
        None => target,
    };
    if let Ok(path) = core::str::from_utf8(bytes) {
        if path.starts_with('/') {
            let resolved = crate::handlers::apply_chroot_for_test(path);
            narf_filesystem::__test_ensure_mount_target(&resolved);
        }
    }
}

/// Install the fixture's writable root (see
/// `narf_filesystem::__test_ensure_mount_target`) before a case snapshots or
/// counts mounts.
///
/// `mount_args` installs it lazily, on the first mount a case makes. The
/// mount smokes reset the registry between cases, so whether it is already
/// there depends on which case ran before. A case that calls
/// `unshare(CLONE_NEWNS)` first then copies a table without the writable root,
/// and every later target is created where its private namespace cannot see
/// it (ENOENT). A case that counts mounts sees the root appear inside its
/// window.
fn ensure_writable_root() {
    narf_filesystem::__test_ensure_mount_target("/");
}

/// `mount_args` without the target-creation step, for the cases whose
/// subject IS the missing target.
fn mount_args_no_target(source: &[u8], target: &[u8], fstype: &[u8], flags: u64) -> SyscallArgs {
    SyscallArgs {
        arg0: source.as_ptr() as u64,
        arg1: target.as_ptr() as u64,
        arg2: fstype.as_ptr() as u64,
        arg3: flags,
        arg4: 0,
        ..Default::default()
    }
}

// Build a SyscallArgs for sys_mount. Linux mount(2) ABI:
// (source, target, fstype, flags, data). All strings are NUL-terminated —
// pass byte literals WITH a trailing `\0`.
fn mount_args(source: &[u8], target: &[u8], fstype: &[u8], flags: u64) -> SyscallArgs {
    // `mount(2)` requires its target to resolve. On a real system the mount
    // point exists because the rootfs shipped it; these smokes drive the
    // handler against an image with no root filesystem, so the fixture
    // provides the equivalent. Cases that want to observe the -ENOENT use
    // `mount_args_no_target`.
    ensure_target(target);
    SyscallArgs {
        arg0: source.as_ptr() as u64,
        arg1: target.as_ptr() as u64,
        arg2: fstype.as_ptr() as u64,
        arg3: flags,
        arg4: 0,
        ..Default::default()
    }
}

fn mount_args_with_data(
    source: &[u8],
    target: &[u8],
    fstype: &[u8],
    flags: u64,
    data: &[u8],
) -> SyscallArgs {
    let mut args = mount_args(source, target, fstype, flags);
    args.arg4 = data.as_ptr() as u64;
    args
}

// Linux umount2(2) ABI: (target, flags), NUL-terminated target.
fn unmount_args(target: &[u8], flags: u64) -> SyscallArgs {
    SyscallArgs {
        arg0: target.as_ptr() as u64,
        arg1: flags,
        ..Default::default()
    }
}

fn path_args(path: &[u8]) -> SyscallArgs {
    SyscallArgs {
        arg0: path.as_ptr() as u64,
        arg1: path.len() as u64,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    }
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn pivot_args(new_root: &[u8], put_old: &[u8]) -> SyscallArgs {
    SyscallArgs {
        arg0: new_root.as_ptr() as u64,
        arg1: put_old.as_ptr() as u64,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    }
}

// ── Smoke 1: mount tmpfs ───────────────────────────────────────────
//
// On a mountpoint of its own, not /tmp: the boot mounts /tmp, and clearing
// it "in case a prior test left it mounted" took the boot's mount away for
// every later test in the image (a getdents test then found /tmp a plain
// directory whose `..` is `/`).
fn smoke_mount_tmpfs() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_01);
    crate::handlers::__test_root_dir_reset();

    const TARGET: &str = "/tmpfs-mount-smoke";
    // A failed run of this test may have left its own mount behind.
    let _ = unmount_for_test(TARGET);

    // Call sys_mount via the syscall dispatcher to exercise the
    // wire-up. Use the lower-level path: we know SyscallTable is set
    // up; if it isn't, fall through to direct handler invocation.
    let source = b"tmpfs\0";
    let target = b"/tmpfs-mount-smoke\0";
    let fstype = b"tmpfs\0";
    let mut ctx = StubCtx {
        args: mount_args(source, target, fstype, 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK && r.value == 0 => {}
        _ => return TestResult::Fail("sys_mount tmpfs returned error"),
    }

    // Verify mount is registered.
    let covered = narf_filesystem::registry()
        .resolve_absolute(TARGET, |fs, _rel| alloc::string::String::from(fs.name()));
    if covered.as_deref() != Some("tmpfs") {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("resolve_absolute did not see the tmpfs mount");
    }

    // Cleanup.
    let _ = unmount_for_test(TARGET);
    TestResult::Pass
}
kernel_test_in!("userspace/mount", smoke_mount_tmpfs);

// Classic mount(2) must carry its filesystem-specific data string all the way
// through sys_mount -> build_fs_with_options -> TmpFs, rather than accepting
// and discarding Linux's tmpfs limits and root metadata.
fn smoke_mount_tmpfs_applies_linux_options() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0a);
    crate::handlers::__test_root_dir_reset();
    const TARGET: &str = "/tmpfs-linux-options";
    let _ = unmount_for_test(TARGET);

    let mut ctx = StubCtx {
        args: mount_args_with_data(
            b"tmpfs\0",
            b"/tmpfs-linux-options\0",
            b"tmpfs\0",
            0,
            b"size=8K,nr_inodes=4,mode=0710,uid=12,gid=34,noswap\0",
        ),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    if !matches!(ctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("tmpfs mount with Linux options failed");
    }

    let checked = narf_filesystem::registry()
        .fs_arc_at(TARGET)
        .and_then(|fs| {
            let root = fs.root();
            let stat = crate::handlers::poll_blocking(fs.statfs())?.ok()?;
            Some((
                fs.name() == "tmpfs",
                root.dir_mode(),
                root.dir_owners(),
                stat.blocks,
                stat.blocks_free,
                stat.files,
                stat.files_free,
            ))
        });
    let _ = unmount_for_test(TARGET);
    match checked {
        Some((true, 0o710, (12, 34), 2, 2, 4, 3)) => TestResult::Pass,
        _ => TestResult::Fail("tmpfs mount options did not reach the filesystem instance"),
    }
}
kernel_test_in!("userspace/mount", smoke_mount_tmpfs_applies_linux_options);

/// Overlay options come from Linux mount(2)'s data pointer, not from the
/// information-free source string. Upper/work pairing is exercised too.
fn smoke_mount_overlay_uses_linux_data_argument() -> TestResult {
    use narf_filesystem::{FsInstance, MemFs};

    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0c);
    crate::handlers::__test_root_dir_reset();
    const LOWER: &str = "/overlay-data-lower";
    const UPPER: &str = "/overlay-data-upper";
    const WORK: &str = "/overlay-data-work";
    const TARGET: &str = "/overlay-data-target";
    for path in [TARGET, WORK, UPPER, LOWER] {
        let _ = unmount_for_test(path);
    }

    let authority = narf_filesystem::bootstrap_mount_authority();
    let lower = Arc::new(MemFs::with_seeds(
        "overlay-data-lower",
        &[("base", b"lower")],
    ));
    let upper = Arc::new(MemFs::new("overlay-data-upper"));
    let work = Arc::new(MemFs::new("overlay-data-work"));
    if narf_filesystem::registry()
        .mount_arc(&authority, LOWER, lower.clone())
        .is_err()
        || narf_filesystem::registry()
            .mount_arc(&authority, UPPER, upper.clone())
            .is_err()
        || narf_filesystem::registry()
            .mount_arc(&authority, WORK, work)
            .is_err()
    {
        return TestResult::Fail("could not mount overlay test layers");
    }

    let mut ctx = StubCtx {
        args: mount_args_with_data(
            b"overlay\0",
            b"/overlay-data-target\0",
            b"overlay\0",
            0,
            b"lowerdir=/overlay-data-lower,upperdir=/overlay-data-upper,workdir=/overlay-data-work\0",
        ),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    if !matches!(ctx.ret, Some(result) if result.value == 0) {
        for path in [WORK, UPPER, LOWER] {
            let _ = unmount_for_test(path);
        }
        return TestResult::Fail("overlay mount ignored or rejected Linux data argument");
    }

    let mounted = narf_filesystem::registry().fs_arc_at(TARGET);
    let root = match mounted {
        Some(fs) if fs.name() == "overlay" => fs.root(),
        _ => return TestResult::Fail("overlay mount did not install an overlay instance"),
    };
    if root.lookup("base").is_none()
        || !matches!(
            crate::handlers::poll_blocking(root.create("local")),
            Some(Ok(_))
        )
        || upper.root().lookup("local").is_none()
        || lower.root().lookup("local").is_some()
    {
        return TestResult::Fail("mounted overlay did not merge/copy into upper");
    }

    for path in [TARGET, WORK, UPPER, LOWER] {
        let _ = unmount_for_test(path);
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_overlay_uses_linux_data_argument
);

/// `redirect_dir=on` through `mount(2)`: a renamed lower directory keeps its
/// contents, also for a later mount of the same layers, and a mount that
/// does not follow redirects refuses the directory with `EPERM` instead of
/// showing it empty.
fn smoke_mount_overlay_redirect_dir_survives_remount() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_42);
    crate::handlers::__test_root_dir_reset();
    let cleanup = || {
        for name in ["target", "work", "upper", "lower"] {
            let _ = unmount_for_test(&alloc::format!("/overlay-redir-{name}"));
        }
    };
    cleanup();
    let outcome = overlay_redirect_steps();
    cleanup();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_overlay_redirect_dir_survives_remount
);

fn overlay_redirect_steps() -> Result<(), &'static str> {
    use narf_filesystem::{DirOps, FsError, FsInstance, MemFs};
    const TARGET: &str = "/overlay-redir-target";

    let lower: Arc<dyn FsInstance> = Arc::new(MemFs::new("overlay-redir-lower"));
    let Some(Ok(dir)) = crate::handlers::poll_blocking(lower.root().mkdir("old")) else {
        return Err("could not seed the lower directory");
    };
    let Some(Ok(_)) = crate::handlers::poll_blocking(dir.create("kept")) else {
        return Err("could not seed the lower file");
    };
    let authority = narf_filesystem::bootstrap_mount_authority();
    let upper: Arc<dyn FsInstance> = Arc::new(MemFs::new("overlay-redir-upper"));
    let work: Arc<dyn FsInstance> = Arc::new(MemFs::new("overlay-redir-work"));
    for (path, fs) in [
        ("/overlay-redir-lower", lower),
        ("/overlay-redir-upper", upper),
        ("/overlay-redir-work", work),
    ] {
        narf_filesystem::registry()
            .mount_arc(&authority, path, fs)
            .map_err(|_| "could not mount the overlay layers")?;
    }

    let mount_with = |mode: &str| -> Option<Arc<dyn DirOps>> {
        let data = alloc::format!(
            "lowerdir=/overlay-redir-lower,upperdir=/overlay-redir-upper,\
             workdir=/overlay-redir-work,redirect_dir={mode}\0"
        );
        let mut ctx = StubCtx {
            args: mount_args_with_data(
                b"overlay\0",
                b"/overlay-redir-target\0",
                b"overlay\0",
                0,
                data.as_bytes(),
            ),
            ret: None,
        };
        crate::handlers::sys_mount_for_test(&mut ctx);
        if ctx.ret.map(|result| result.value) != Some(0) {
            return None;
        }
        let mounted = narf_filesystem::registry().fs_arc_at(TARGET)?;
        Some(mounted.root())
    };
    let kept = |root: &Arc<dyn DirOps>| {
        root.lookup_dir("old").is_none()
            && root
                .lookup_dir("new")
                .is_some_and(|dir| dir.lookup("kept").is_some())
    };

    let on = mount_with("on").ok_or("redirect_dir=on did not mount")?;
    let Some(Ok(())) = crate::handlers::poll_blocking(on.rename("old", "new")) else {
        return Err("renaming a lower directory failed with redirect_dir=on");
    };
    if !kept(&on) {
        return Err("the renamed directory lost its lower contents");
    }
    let _ = unmount_for_test(TARGET);

    // `redirect_dir=off` still follows, as Linux builds by default.
    let off = mount_with("off").ok_or("redirect_dir=off did not mount")?;
    if !kept(&off) {
        return Err("a later mount did not follow the redirect");
    }
    let _ = unmount_for_test(TARGET);

    let nofollow = mount_with("nofollow").ok_or("redirect_dir=nofollow did not mount")?;
    if !matches!(
        nofollow.try_lookup_dir("new"),
        Err(FsError::OperationNotPermitted)
    ) {
        return Err("redirect_dir=nofollow did not refuse a redirected directory");
    }
    Ok(())
}

/// Runtimes assemble the full overlay option string, including Linux
/// parameters at their off values (`metacopy=off,redirect_dir=off,...`).
/// Those must mount; a combination Linux calls conflicting
/// (`ovl_fs_params_verify`) must not.
fn smoke_mount_overlay_accepts_linux_off_options() -> TestResult {
    use narf_filesystem::MemFs;

    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_41);
    crate::handlers::__test_root_dir_reset();
    const LOWER: &str = "/overlay-opts-lower";
    const TARGET: &str = "/overlay-opts-target";
    for path in [TARGET, LOWER] {
        let _ = unmount_for_test(path);
    }
    let authority = narf_filesystem::bootstrap_mount_authority();
    let lower = Arc::new(MemFs::with_seeds(
        "overlay-opts-lower",
        &[("base", b"lower")],
    ));
    if narf_filesystem::registry()
        .mount_arc(&authority, LOWER, lower)
        .is_err()
    {
        return TestResult::Fail("could not mount overlay opts lower layer");
    }
    let mount_with = |data: &'static [u8]| {
        let mut ctx = StubCtx {
            args: mount_args_with_data(
                b"overlay\0",
                b"/overlay-opts-target\0",
                b"overlay\0",
                0,
                data,
            ),
            ret: None,
        };
        crate::handlers::sys_mount_for_test(&mut ctx);
        ctx.ret.map(|r| r.value)
    };
    let off = mount_with(
        b"lowerdir=/overlay-opts-lower,metacopy=off,redirect_dir=nofollow,index=off,nfs_export=off,xino=off,uuid=off,userxattr\0",
    );
    let visible = narf_filesystem::registry()
        .fs_arc_at(TARGET)
        .is_some_and(|fs| fs.root().lookup("base").is_some());
    let _ = unmount_for_test(TARGET);
    let conflicting =
        mount_with(b"lowerdir=/overlay-opts-lower,metacopy=on,redirect_dir=nofollow\0");
    let _ = unmount_for_test(TARGET);
    let _ = unmount_for_test(LOWER);
    if off != Some(0) || !visible {
        return TestResult::Fail("overlay mount with Linux off options was refused");
    }
    if conflicting != Some((-22i64) as u64) {
        return TestResult::Fail("conflicting overlay options were not refused with EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_overlay_accepts_linux_off_options
);

fn smoke_mount_ramfs_has_linux_identity() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0b);
    crate::handlers::__test_root_dir_reset();
    const TARGET: &str = "/ramfs-linux-options";
    let _ = unmount_for_test(TARGET);
    let mut ctx = StubCtx {
        args: mount_args_with_data(
            b"ramfs\0",
            b"/ramfs-linux-options\0",
            b"ramfs\0",
            0,
            b"size=1M,unknown=ignored,mode=0701\0",
        ),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    if !matches!(ctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("ramfs mount failed");
    }
    let checked = narf_filesystem::registry()
        .fs_arc_at(TARGET)
        .and_then(|fs| {
            let stat = crate::handlers::poll_blocking(fs.statfs())?.ok()?;
            Some((
                fs.name() == "ramfs",
                fs.root().dir_mode(),
                stat.blocks,
                stat.files,
            ))
        });
    let _ = unmount_for_test(TARGET);
    match checked {
        Some((true, 0o701, 0, 0)) => TestResult::Pass,
        _ => TestResult::Fail("ramfs identity, mode, or unlimited statfs is wrong"),
    }
}
kernel_test_in!("userspace/mount", smoke_mount_ramfs_has_linux_identity);

// ── Smoke 2: umount2 ──────────────────────────────────────────────
//
// On a mountpoint of its own, not /tmp (see smoke 1): unmounting /tmp took
// the boot's mount away for the rest of the image.
fn smoke_umount_tmpfs() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_02);
    crate::handlers::__test_root_dir_reset();

    const TARGET: &str = "/tmpfs-umount-smoke";
    // A failed run of this test may have left its own mount behind.
    let _ = unmount_for_test(TARGET);

    // Mount.
    let target = b"/tmpfs-umount-smoke\0";
    let mut ctx = StubCtx {
        args: mount_args(b"tmpfs\0", target, b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    if !matches!(ctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("preliminary mount failed");
    }

    // Now sys_umount2 with MNT_DETACH.
    const MNT_DETACH: u64 = 1 << 1;
    let mut uctx = StubCtx {
        args: unmount_args(target, MNT_DETACH),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut uctx);
    match uctx.ret {
        Some(r) if r.value == 0 => {}
        _ => return TestResult::Fail("sys_umount2 failed"),
    }

    // Verify the mount is gone: the path is covered by no mount of its own
    // (`with_mount` matches a mount at exactly this path).
    let still_tmpfs = narf_filesystem::registry()
        .with_mount(TARGET, |fs| fs.name() == "tmpfs")
        .unwrap_or(false);
    if still_tmpfs {
        return TestResult::Fail("the tmpfs mount survived umount2");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/mount", smoke_umount_tmpfs);

// ── Smoke 3: chroot rewrites absolute paths ───────────────────────
fn smoke_chroot_rewrites_paths() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_03;
    set_task(task);
    crate::handlers::__test_root_dir_reset();

    // Mount a tmpfs at /jail so chroot has a real target.
    let _ = unmount_for_test("/jail");
    let mut mctx = StubCtx {
        args: mount_args(b"tmpfs\0", b"/jail\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mctx);
    if !matches!(mctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("preliminary mount /jail failed");
    }

    // sys_chroot("/jail"). chroot(2) takes a single NUL-terminated path
    // (no length arg) — match the real Linux ABI the handler now reads.
    let path = b"/jail\0";
    let mut cctx = StubCtx {
        args: path_args(path),
        ret: None,
    };
    crate::handlers::sys_chroot_for_test(&mut cctx);
    match cctx.ret {
        Some(r) if r.value == 0 => {}
        _ => {
            let _ = unmount_for_test("/jail");
            return TestResult::Fail("sys_chroot(/jail) failed");
        }
    }

    // Per-task root_dir was installed.
    let rd = crate::handlers::root_dir_of(task);
    if rd.as_deref() != Some("/jail") {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test("/jail");
        return TestResult::Fail("root_dir_of(task) did not return /jail");
    }

    // apply_chroot("/") yields "/jail"; apply_chroot("/foo") yields
    // "/jail/foo". We exercise this through the public copy helper
    // by encoding a path and reading it back.
    let rewritten = crate::handlers::apply_chroot_for_test("/foo");
    if rewritten != "/jail/foo" {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test("/jail");
        return TestResult::Fail("apply_chroot did not prefix /jail");
    }

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/jail");
    TestResult::Pass
}
kernel_test_in!("userspace/mount", smoke_chroot_rewrites_paths);

// Direct kernel boot has no userspace chroot launcher. It must nevertheless
// install the exact same per-task root before a dynamic PID 1 starts resolving
// its interpreter and first pathname.
fn smoke_boot_root_is_visible_before_first_task_instruction() -> TestResult {
    const TASK: u64 = 0x71_03_01;
    set_task(TASK);
    crate::handlers::__test_root_dir_reset();

    let installed = crate::handlers::install_root_dir(TASK, "/mnt/");
    let root = crate::handlers::root_dir_of(TASK);
    let resolved = crate::handlers::apply_chroot_for_test("/lib64/ld-linux-x86-64.so.2");

    crate::handlers::__test_root_dir_reset();
    if !installed {
        return TestResult::Fail("direct boot root was rejected");
    }
    if root.as_deref() != Some("/mnt") {
        return TestResult::Fail("direct boot root was not normalized");
    }
    if resolved != "/mnt/lib64/ld-linux-x86-64.so.2" {
        return TestResult::Fail("direct boot root did not resolve PT_INTERP path");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_boot_root_is_visible_before_first_task_instruction
);

// ── Smoke 4: pivot_root swap with put_old bind ────────────────────
#[cfg(feature = "container")]
fn smoke_pivot_root_basic() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_04;
    set_task(task);
    crate::handlers::__test_root_dir_reset();

    // Mount new_root, and create old_root_target as a sub-mount of
    // new_root by mounting another tmpfs there.
    detach_for_test(b"/new_root\0");
    let mut m1 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/new_root\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m1);
    if !matches!(m1.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount /new_root failed");
    }
    let mut m2 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/new_root/old\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m2);
    if !matches!(m2.ret, Some(r) if r.value == 0) {
        detach_for_test(b"/new_root\0");
        return TestResult::Fail("mount /new_root/old failed");
    }

    let mut pctx = StubCtx {
        args: pivot_args(b"/new_root\0", b"/new_root/old\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    match pctx.ret {
        Some(r) if r.value == 0 => {}
        _ => {
            crate::handlers::__test_root_dir_reset();
            detach_for_test(b"/new_root\0");
            return TestResult::Fail("sys_pivot_root failed");
        }
    }

    // After pivot_root, the task's root_dir should be /new_root.
    let rd = crate::handlers::root_dir_of(task);
    if rd.as_deref() != Some("/new_root") {
        crate::handlers::__test_root_dir_reset();
        detach_for_test(b"/new_root\0");
        return TestResult::Fail("root_dir not /new_root after pivot");
    }

    // apply_chroot("/") yields "/new_root"; apply_chroot("/old")
    // yields "/new_root/old" which is the bind-back of the prior
    // root. Resolution under the global registry should see the
    // bind-mount at that path.
    let rewritten = crate::handlers::apply_chroot_for_test("/old");
    if rewritten != "/new_root/old" {
        crate::handlers::__test_root_dir_reset();
        detach_for_test(b"/new_root\0");
        return TestResult::Fail("apply_chroot did not rewrite /old");
    }

    crate::handlers::__test_root_dir_reset();
    detach_for_test(b"/new_root\0");
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_basic);

// ── Smoke 4b: pivot_root(".", ".") — the container idiom ───────────
// systemd's mount_switch_root_pivot (and runc, crun, …) do
// `fchdir(new_root_fd); pivot_root(".", ".")`, passing RELATIVE "." paths.
// pivot_root must resolve them against the cwd, not reject non-absolute
// paths. Rejecting them made systemd-udevd's PrivateMounts=yes sandbox fail
// 226/EXIT_NAMESPACE and restart-loop, wedging Fedora boot before dbus.
#[cfg(feature = "container")]
fn smoke_pivot_root_relative_dot() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_05;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    detach_for_test(b"/new_root2\0");
    let mut m1 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/new_root2\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m1);
    if !matches!(m1.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount /new_root2 failed");
    }

    // cwd := /new_root2 (as systemd does via fchdir on the new-root fd).
    let cwd_path = b"/new_root2\0";
    let mut cd = StubCtx {
        args: SyscallArgs {
            arg0: cwd_path.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_chdir(&mut cd);
    if !matches!(cd.ret, Some(r) if r.value == 0) {
        detach_for_test(b"/new_root2\0");
        return TestResult::Fail("chdir /new_root2 failed");
    }

    // pivot_root(".", ".") — both relative to the cwd.
    let mut pctx = StubCtx {
        args: pivot_args(b".\0", b".\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    let ok = matches!(pctx.ret, Some(r) if r.value == 0)
        && crate::handlers::root_dir_of(task).as_deref() == Some("/new_root2");

    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    // The old root sits stacked on /new_root2 until it is detached; then
    // /new_root2 itself.
    detach_for_test(b"/new_root2\0");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("pivot_root(\".\", \".\") should resolve cwd and swap root")
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_relative_dot);

// The full systemd switch-root sequence: fchdir(new_root); pivot_root(".",".");
// umount2(".", MNT_DETACH). After pivot_root moves the root, the relative "."
// must still resolve to the cwd (the new root) — NOT a doubly-chroot-prefixed
// path. A double prefix made umount2 (and the MS_MOVE fallback) return ENOENT →
// "Failed to set up mount namespacing: No such file or directory" →
// 226/EXIT_NAMESPACE, restart-looping systemd-udevd.
#[cfg(feature = "container")]
fn smoke_pivot_root_switch_root_umount_dot() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_06;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    detach_for_test(b"/swr\0");
    let mut m1 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/swr\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m1);
    if !matches!(m1.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount /swr failed");
    }

    // fchdir-equivalent: cwd := /swr (systemd fchdir's the new-root fd).
    let cwd_path = b"/swr\0";
    let mut cd = StubCtx {
        args: SyscallArgs {
            arg0: cwd_path.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_chdir(&mut cd);
    if !matches!(cd.ret, Some(r) if r.value == 0) {
        detach_for_test(b"/swr\0");
        return TestResult::Fail("chdir /swr failed");
    }

    // pivot_root(".", ".") — moves the root to /swr.
    let mut pctx = StubCtx {
        args: pivot_args(b".\0", b".\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    if !matches!(pctx.ret, Some(r) if r.value == 0) {
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        detach_for_test(b"/swr\0");
        return TestResult::Fail("pivot_root(\".\",\".\") failed");
    }

    // umount2(".", MNT_DETACH=2): "." must resolve to the cwd (the new root),
    // not "/swr/swr", so it finds the mount and returns 0.
    let dot = b".\0";
    let mut um = StubCtx {
        args: SyscallArgs {
            arg0: dot.as_ptr() as u64,
            arg1: 2,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut um);
    let umount_ok = matches!(um.ret, Some(r) if r.value == 0);

    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    detach_for_test(b"/swr\0");

    if umount_ok {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "umount2(\".\") after pivot_root must resolve to the cwd (new root) and return 0",
        )
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_switch_root_umount_dot);

// Build SyscallArgs for a single-word syscall (arg0 only), e.g. unshare(flags).
fn flags_args(flags: u64) -> SyscallArgs {
    SyscallArgs {
        arg0: flags,
        ..Default::default()
    }
}

// Build SyscallArgs for open_tree(dfd, path, flags).
fn open_tree_args(dfd: u64, path: &[u8], flags: u64) -> SyscallArgs {
    SyscallArgs {
        arg0: dfd,
        arg1: path.as_ptr() as u64,
        arg2: flags,
        ..Default::default()
    }
}

// Build SyscallArgs for move_mount(from_dfd, from_path, to_dfd, to_path, flags).
// Every caller moves a detached mount fd named by an empty `from_path`, which
// Linux accepts only with MOVE_MOUNT_F_EMPTY_PATH (without it "" is -ENOENT).
fn move_mount_args(from_dfd: u64, from_path: &[u8], to_dfd: u64, to_path: &[u8]) -> SyscallArgs {
    const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x0000_0004;
    SyscallArgs {
        arg0: from_dfd,
        arg1: from_path.as_ptr() as u64,
        arg2: to_dfd,
        arg3: to_path.as_ptr() as u64,
        arg4: MOVE_MOUNT_F_EMPTY_PATH,
        arg5: 0,
    }
}

// ── Smoke 5: mount-namespace isolation ─────────────────────────────
// unshare(CLONE_NEWNS) snapshots the caller's mount table into a
// private MountNamespace. A tmpfs mounted AFTER the unshare is visible
// to the task (via its namespace) but NOT in the global VfsRegistry or
// to a task that still shares the global view. A mount that existed
// BEFORE the unshare survives in the private snapshot.
// Linux ref: fs/namespace.c:copy_mnt_ns / do_new_mount.
fn smoke_mount_ns_isolation() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_06;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    // Start from a clean private-namespace slot for this task.
    crate::handlers::clear_current_mount_namespace_for_test();

    // A mount that exists BEFORE unshare, in the global registry.
    let _ = unmount_for_test("/pre_ns");
    let mut mpre = StubCtx {
        args: mount_args(b"tmpfs\0", b"/pre_ns\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mpre);
    if !matches!(mpre.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("preliminary global mount /pre_ns failed");
    }

    // unshare(CLONE_NEWNS): snapshot the current (global) table privately.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        let _ = unmount_for_test("/pre_ns");
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    let ns = match crate::handlers::current_mount_namespace() {
        Some(ns) => ns,
        None => {
            let _ = unmount_for_test("/pre_ns");
            return TestResult::Fail("no private mount namespace after unshare");
        }
    };

    // The pre-unshare mount survives in the private snapshot.
    if ns.mount_id_at("/pre_ns").is_none() {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test("/pre_ns");
        return TestResult::Fail("pre-unshare mount missing from snapshot");
    }

    // Now mount a tmpfs AFTER the unshare — it lands in the private ns.
    let mut mpriv = StubCtx {
        args: mount_args(b"tmpfs\0", b"/priv_ns\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mpriv);
    if !matches!(mpriv.ret, Some(r) if r.value == 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test("/pre_ns");
        return TestResult::Fail("private mount /priv_ns failed");
    }

    // Visible in the task's private namespace…  Use an EXACT mount-path check
    // (`list()`), NOT `mount_id_at` — the latter does longest-prefix matching
    // and the root `/` mount always matches as a fallback, so it can't tell
    // whether `/priv_ns` is specifically mounted.
    let seen_priv = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/priv_ns"))
        .unwrap_or(false);
    // …but NOT in the global registry.
    let global_has_priv = narf_filesystem::registry()
        .list()
        .iter()
        .any(|p| p == "/priv_ns");

    // A task that never unshared sees the global registry only. Switch the
    // task-id shim to a different task and confirm it can't see /priv_ns.
    set_task(0x71_06_ff);
    crate::handlers::clear_current_mount_namespace_for_test(); // no-op; other task
    let other_sees_priv = crate::handlers::current_mount_namespace().is_some()
        || narf_filesystem::registry()
            .list()
            .iter()
            .any(|p| p == "/priv_ns");

    // Cleanup: drop the private namespace + the global pre mount.
    set_task(task);
    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/pre_ns");
    // /priv_ns lived only in the (now-dropped) private ns; nothing to unmount
    // globally, but be defensive.
    let _ = unmount_for_test("/priv_ns");

    if !seen_priv {
        return TestResult::Fail("private mount not visible in own namespace");
    }
    if global_has_priv {
        return TestResult::Fail("private mount leaked into global registry");
    }
    if other_sees_priv {
        return TestResult::Fail("private mount visible to a non-unshared task");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/mount", smoke_mount_ns_isolation);

// ── Smoke 5a: fork inherits a private mount namespace ──────────────
// Mount namespaces are a Linux-compat primitive, not a container-only one.
// A child of a process that called unshare(CLONE_NEWNS) must share the exact
// namespace object: each side sees mounts made by the other, while the global
// registry remains unchanged. This mirrors Linux copy_mnt_ns() on fork.
fn smoke_mount_ns_fork_inherits_private_view() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    const PARENT: u64 = 0x0007_106a;
    const CHILD: u64 = 0x0007_106b;
    set_task(PARENT);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(CHILD);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(PARENT);

    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }
    if !mount_ok(b"tmpfs\0", b"/fork_ns_parent\0", b"tmpfs\0", 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        return TestResult::Fail("parent private mount failed");
    }

    crate::handlers::mount_ns_inherit(PARENT, CHILD);
    let parent_ns = crate::handlers::current_mount_namespace();
    set_task(CHILD);
    let child_ns = crate::handlers::current_mount_namespace();
    let child_sees_parent = child_ns
        .as_ref()
        .is_some_and(|ns| ns.list().iter().any(|p| p == "/fork_ns_parent"));
    let shared = match (&parent_ns, &child_ns) {
        (Some(parent), Some(child)) => alloc::sync::Arc::ptr_eq(parent, child),
        _ => false,
    };
    let child_mount_ok = mount_ok(b"tmpfs\0", b"/fork_ns_child\0", b"tmpfs\0", 0);

    set_task(PARENT);
    let parent_sees_child = crate::handlers::current_mount_namespace()
        .is_some_and(|ns| ns.list().iter().any(|p| p == "/fork_ns_child"));
    let global_clean = !registry_has("/fork_ns_parent") && !registry_has("/fork_ns_child");

    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(CHILD);
    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    set_task(PARENT);

    if shared && child_sees_parent && child_mount_ok && parent_sees_child && global_clean {
        TestResult::Pass
    } else {
        TestResult::Fail("fork child did not share the parent's private mount namespace")
    }
}
kernel_test_in!("userspace/mount", smoke_mount_ns_fork_inherits_private_view);

// ── Smoke 5g: umount2 of a private pseudo-fs actually removes it ────
// systemd's mount_private_dev (PrivateDevices=/ProtectProc=/… — userdbd,
// logind, most sandboxed services) builds a private /dev tmpfs+devfs, then
// umount_recursive()s everything under the target before MS_MOVE'ing it into
// place. umount_recursive reads /proc/self/mountinfo, unmounts each entry, and
// LOOPS until none remain. NARF protects the GLOBAL singleton /dev,/proc,/sys
// from a destructive umount by returning success-without-removing — but that
// no-op must NOT apply inside a private mount namespace, where umount pops only
// that namespace's entry. Applying it there left the devfs in mountinfo, so
// umount_recursive spun FOREVER and the service's executor hung before execve
// (Type=notify timeout). Assert umount2 of a private devfs truly removes it.
#[cfg(feature = "container")]
fn smoke_umount_private_pseudofs_actually_removes() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_10;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // unshare(CLONE_NEWNS): private mount table.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // Mount a devfs (a "protected" pseudo-fs name) in the private namespace.
    let _ = unmount_for_test("/priv_dev");
    let mut md = StubCtx {
        args: mount_args(b"devtmpfs\0", b"/priv_dev\0", b"devtmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut md);
    if !matches!(md.ret, Some(r) if r.value == 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        return TestResult::Fail("mount devtmpfs /priv_dev failed");
    }
    let present_before = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/priv_dev"))
        .unwrap_or(false);

    // umount2("/priv_dev", UMOUNT_NOFOLLOW) — must actually pop the entry.
    const UMOUNT_NOFOLLOW: u64 = 0x8;
    let mut um = StubCtx {
        args: unmount_args(b"/priv_dev\0", UMOUNT_NOFOLLOW),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut um);
    let umount_ok = matches!(um.ret, Some(r) if r.value == 0);
    let present_after = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/priv_dev"))
        .unwrap_or(false);

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    if !present_before {
        return TestResult::Fail("private devfs mount was not registered");
    }
    if !umount_ok {
        return TestResult::Fail("umount2 of a private devfs did not return 0");
    }
    if present_after {
        return TestResult::Fail(
            "umount2 no-op'd a private devfs (still mounted) — umount_recursive would loop",
        );
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/mount",
    smoke_umount_private_pseudofs_actually_removes
);

// ── Smoke 5b: pivot_root's put_old bind stays in the private ns ─────
// A systemd service sandbox does `unshare(CLONE_NEWNS)` and only then
// `pivot_root`. The put_old bind pivot_root installs (so the old root is
// reachable from inside the new root) must land in the caller's PRIVATE
// mount table — NOT the global registry. Leaking it globally made every
// executor's root assembly order-dependent: a fresh service's
// find_executable() intermittently hit ENOENT / 203/EXIT_EXEC while a later
// one, snapshotting the polluted global table, happened to succeed.
// Regression guard for the `registry().bind_mount` → `current_bind_mount`
// fix in sys_pivot_root.
#[cfg(feature = "container")]
fn smoke_pivot_root_putold_bind_private() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_0b;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // The new root must exist as a directory before the pivot.
    detach_for_test(b"/pvr_new\0");
    let mut mnr = StubCtx {
        args: mount_args(b"tmpfs\0", b"/pvr_new\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mnr);
    if !matches!(mnr.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount /pvr_new failed");
    }
    // put_old must exist as a directory: pivot_root resolves it with
    // LOOKUP_DIRECTORY and a missing one is -ENOENT, as on Linux.
    let put_old_dir = b"/pvr_new/old\0";
    let mut mk = StubCtx {
        args: SyscallArgs {
            arg0: put_old_dir.as_ptr() as u64,
            arg1: 0o755,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_mkdir(&mut mk);

    // unshare(CLONE_NEWNS): the task now has a private mount table.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        detach_for_test(b"/pvr_new\0");
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // pivot_root(new_root, put_old): binds the prior root (/) at put_old.
    let mut pctx = StubCtx {
        args: pivot_args(b"/pvr_new\0", b"/pvr_new/old\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    let pivot_ok = matches!(pctx.ret, Some(r) if r.value == 0);

    // The put_old bind must be present in the PRIVATE namespace…
    let priv_has_putold = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/pvr_new/old"))
        .unwrap_or(false);
    // …and must NOT have leaked into the global registry.
    let global_has_putold = narf_filesystem::registry()
        .list()
        .iter()
        .any(|p| p == "/pvr_new/old");

    // The pivot happened in the private namespace, which goes with the task's
    // namespace; the global /pvr_new it was made from is detached here.
    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    detach_for_test(b"/pvr_new\0");

    if !pivot_ok {
        return TestResult::Fail("pivot_root in a private namespace failed");
    }
    if !priv_has_putold {
        return TestResult::Fail("put_old bind missing from the private namespace");
    }
    if global_has_putold {
        return TestResult::Fail("put_old bind leaked into the global registry");
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_putold_bind_private);

// ── Smoke 5c: recursive bind of / exposes the whole subtree ────────
// A systemd service sandbox recursively binds the host root
// (`mount("/", "/run/systemd/mount-rootfs", MS_BIND|MS_REC)`) as the first
// step of building its private root, then pivot_roots into it. If the
// recursive bind fails to expose the source's subtree, the sandboxed
// service's find_executable("/usr/lib/systemd/…") hits ENOENT and dies
// 203/EXIT_EXEC. Assert the bound tree resolves a deep source directory.
// Skips gracefully when the boot rootfs lacks /usr (non-distro test images).
#[cfg(feature = "container")]
fn smoke_recursive_bind_exposes_subtree() -> TestResult {
    let task: u64 = 0x71_0c;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // Baseline: only run where the boot rootfs actually has /usr (the Fedora
    // vblk image). Otherwise there is nothing to expose — skip.
    let global_has_usr = narf_filesystem::registry().clone_tree_at("/usr").is_some();
    if !global_has_usr {
        return TestResult::Skip("boot rootfs has no /usr to bind");
    }

    // unshare(CLONE_NEWNS): private mount table.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // Recursive bind: mount("/", "/swr_rb", MS_BIND|MS_REC).
    const MS_BIND: u64 = 0x1000;
    const MS_REC: u64 = 0x4000;
    let _ = unmount_for_test("/swr_rb");
    let mut mb = StubCtx {
        args: mount_args(b"/\0", b"/swr_rb\0", b"none\0", MS_BIND | MS_REC),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mb);
    let bind_ok = matches!(mb.ret, Some(r) if r.value == 0);

    // The bound root must expose the source's /usr subtree at /swr_rb/usr.
    let exposed = crate::handlers::current_mount_namespace()
        .and_then(|ns| ns.clone_tree_at("/swr_rb/usr"))
        .is_some();

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/swr_rb");

    if !bind_ok {
        return TestResult::Fail("recursive bind of / failed");
    }
    if !exposed {
        return TestResult::Fail("recursive bind of / did not expose /usr subtree");
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_recursive_bind_exposes_subtree);

// ── Smoke 5d: full systemd sandbox root swap keeps deep paths resolvable ─
// Reproduces the exact sequence a systemd service sandbox runs after
// unshare(CLONE_NEWNS): recursively bind a source root onto the mount-rootfs
// dir, chdir into it, pivot_root(".", "."), umount2(".", MNT_DETACH). After
// the swap, opening a deep path (systemd does
// open("/usr/lib/systemd/systemd-udevd", O_PATH) in find_executable) must
// still resolve — i.e. apply_chroot() + the private namespace must reach the
// bound subtree. A regression here is a service dying 203/EXIT_EXEC
// ("Unable to locate executable").
#[cfg(feature = "container")]
fn smoke_sandbox_root_swap_deep_path_resolves() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_0d;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // A source root (tmpfs) with a deep subdir, mounted before the unshare so
    // it stands in for the host "/" that the sandbox binds.
    let _ = unmount_for_test("/srcr");
    let mut msrc = StubCtx {
        args: mount_args(b"tmpfs\0", b"/srcr\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msrc);
    if !matches!(msrc.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount /srcr tmpfs failed");
    }
    for dir in [b"/srcr/usr\0".as_slice(), b"/srcr/usr/lib\0".as_slice()] {
        let mut mk = StubCtx {
            args: SyscallArgs {
                arg0: dir.as_ptr() as u64,
                arg1: 0o755,
                ..Default::default()
            },
            ret: None,
        };
        crate::handlers::sys_mkdir(&mut mk);
        // 0 (created) or -EEXIST are both fine.
    }

    // unshare(CLONE_NEWNS).
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        let _ = unmount_for_test("/srcr");
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // Recursively bind the source root onto the mount-rootfs dir.
    const MS_BIND: u64 = 0x1000;
    const MS_REC: u64 = 0x4000;
    let _ = unmount_for_test("/mrfs");
    let mut mb = StubCtx {
        args: mount_args(b"/srcr\0", b"/mrfs\0", b"none\0", MS_BIND | MS_REC),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mb);
    if !matches!(mb.ret, Some(r) if r.value == 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test("/srcr");
        return TestResult::Fail("recursive bind /srcr -> /mrfs failed");
    }

    // systemd opens the new root O_PATH|O_DIRECTORY|O_CLOEXEC (0x290000) and
    // fchdir's THAT fd — not chdir(path). Reproduce faithfully: an O_PATH fd
    // opened through the bind, then fchdir, then pivot_root(".", ".").
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    let nr_path = b"/mrfs\0";
    let mut op = StubCtx {
        args: SyscallArgs {
            arg0: AT_FDCWD,
            arg1: nr_path.as_ptr() as u64,
            arg2: 0x29_0000, // O_PATH|O_DIRECTORY|O_CLOEXEC
            arg3: 0,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_openat(&mut op);
    let nr_fd = match op.ret {
        Some(r) if (r.value as i64) >= 0 => r.value,
        _ => {
            crate::handlers::clear_current_mount_namespace_for_test();
            let _ = unmount_for_test("/mrfs");
            let _ = unmount_for_test("/srcr");
            return TestResult::Fail("openat(/mrfs, O_PATH) failed");
        }
    };
    let mut cd = StubCtx {
        args: SyscallArgs {
            arg0: nr_fd,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_fchdir(&mut cd);
    if !matches!(cd.ret, Some(r) if r.value == 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test("/mrfs");
        let _ = unmount_for_test("/srcr");
        return TestResult::Fail("fchdir(new_root fd) failed");
    }
    let mut pctx = StubCtx {
        args: pivot_args(b".\0", b".\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    let pivot_ok = matches!(pctx.ret, Some(r) if r.value == 0);
    // umount2(".", MNT_DETACH): drop the stacked old root.
    let mut um = StubCtx {
        args: unmount_args(b".\0", 2),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut um);

    // After the swap, root == /mrfs. Opening "/usr/lib" must resolve to the
    // bound source subtree. Mirror open_impl: apply_chroot, then resolve in
    // the private namespace.
    let resolved = crate::handlers::apply_chroot_for_test("/usr/lib");
    let deep_ok = crate::handlers::current_mount_namespace()
        .and_then(|ns| ns.clone_tree_at(&resolved))
        .is_some();

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/mrfs");
    let _ = unmount_for_test("/srcr");

    if !pivot_ok {
        return TestResult::Fail("pivot_root(\".\",\".\") in sandbox failed");
    }
    if !deep_ok {
        return TestResult::Fail("deep path /usr/lib unresolvable after sandbox root swap");
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/mount",
    smoke_sandbox_root_swap_deep_path_resolves
);

// ── Smoke 5e: execve resolves the binary via the PRIVATE namespace ─
// A systemd service sandbox unshare(CLONE_NEWNS)s and binds its rootfs into a
// private mount before pivot_root, so the service binary is reachable ONLY via
// the task's private mount table. execve must resolve namespace-aware (like the
// O_PATH open in find_executable does) — resolving against the GLOBAL registry
// makes a pivoted service's binary invisible → ENOENT → 203/EXIT_EXEC. Mount a
// (bogus) binary ONLY in the private namespace and assert execve does NOT
// return ENOENT: it resolves the bytes, then fails ELF validation with a
// different error. Global-registry resolution would return ENOENT here.
#[cfg(feature = "container")]
fn smoke_execve_resolves_private_ns_binary() -> TestResult {
    let task: u64 = 0x71_0e;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // unshare(CLONE_NEWNS): private mount table.
    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // A memfs holding a non-ELF "binary", mounted ONLY in the private ns.
    // Non-ELF bytes (no \x7fELF magic) so execve rejects at validation without
    // building a user context.
    let junk = [0xAAu8; 128];
    let fs: Arc<dyn narf_filesystem::FsInstance> = Arc::new(narf_filesystem::MemFs::with_programs(
        "pxprog",
        &[("prog", &junk)],
    ));
    let auth = narf_filesystem::bootstrap_mount_authority();
    if crate::handlers::current_mount_arc(&auth, "/pxns_bin", fs).is_err() {
        crate::handlers::clear_current_mount_namespace_for_test();
        return TestResult::Fail("private mount of /pxns_bin failed");
    }

    // Sanity: the path is NOT visible in the global registry.
    let global_has = narf_filesystem::registry()
        .list()
        .iter()
        .any(|p| p == "/pxns_bin");

    // execve("/pxns_bin/prog", ["prog"], []).
    let path = b"/pxns_bin/prog\0";
    let arg0 = b"prog\0";
    let argv: [u64; 2] = [arg0.as_ptr() as u64, 0];
    let envp: [u64; 1] = [0];
    let mut ectx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: argv.as_ptr() as u64,
            arg2: envp.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_execve(&mut ectx);
    // ENOENT (-2) means execve could NOT resolve the private-ns binary.
    let is_enoent = matches!(ectx.ret, Some(r) if (r.value as i64) == -2);

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    if global_has {
        return TestResult::Fail("private mount leaked into global registry");
    }
    if is_enoent {
        return TestResult::Fail(
            "execve resolved binary via global registry, not private ns (ENOENT)",
        );
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_execve_resolves_private_ns_binary);

// ── Smoke 5f: the ELF-interpreter read resolves via the private ns ─
// execve loads a dynamic binary's interpreter (ld.so) via read_path_from_vfs.
// A pivoted service sandbox reaches /lib64/ld-linux-*.so.2 ONLY through its
// private mount namespace; a global-registry read returns None → the PIE loads
// with no interpreter → it jumps to a null entry (#PF faultva=0 rip=0, SIGSEGV)
// before any syscall. Assert the interpreter read sees a file mounted only in
// the private namespace.
#[cfg(feature = "container")]
fn smoke_interp_read_uses_private_ns() -> TestResult {
    let task: u64 = 0x71_0f;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    const CLONE_NEWNS: u64 = 0x0002_0000;
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // A memfs "ld.so" mounted ONLY in the private namespace.
    let payload = b"\x7fELF-fake-interpreter-bytes";
    let fs: Arc<dyn narf_filesystem::FsInstance> = Arc::new(narf_filesystem::MemFs::with_seeds(
        "pxld",
        &[("ld.so", payload.as_slice())],
    ));
    let auth = narf_filesystem::bootstrap_mount_authority();
    if crate::handlers::current_mount_arc(&auth, "/pxinterp", fs).is_err() {
        crate::handlers::clear_current_mount_namespace_for_test();
        return TestResult::Fail("private mount of /pxinterp failed");
    }

    // Global read must miss; namespace-aware read must hit.
    let global_hit = narf_filesystem::registry()
        .resolve_absolute("/pxinterp/ld.so", |fs, rel| {
            crate::handlers::poll_blocking(narf_filesystem::resolve_async(fs.root(), rel))
                .and_then(|r| r.ok())
        })
        .flatten()
        .is_some();
    let ns_read = crate::process::read_path_from_vfs("/pxinterp/ld.so");

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    if global_hit {
        return TestResult::Fail("interpreter leaked into global registry");
    }
    match ns_read {
        Some(bytes) if bytes == payload => TestResult::Pass,
        Some(_) => TestResult::Fail("interpreter read returned wrong bytes"),
        None => TestResult::Fail("interpreter read missed the private-ns file"),
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_interp_read_uses_private_ns);

// ── Smoke 6: pivot_root to a missing new_root fails ────────────────
// pivot_root must reject a new_root that doesn't exist under the prior
// root (returns -1); the task's root_dir must be left untouched.
// Linux ref: fs/namespace.c:do_move_mount / SyS_pivot_root ENOENT path.
#[cfg(feature = "container")]
fn smoke_pivot_root_missing_target() -> TestResult {
    // This fixture hands the syscall kernel pointers as stand-in user
    // buffers, so it needs the same scoped opt-in every other mount smoke
    // takes. Without it the path copy fails and the handler answers -EFAULT
    // before it ever looks at `new_root` — the case this test is named for
    // was never actually exercised. That went unnoticed while both the copy
    // failure and the missing-target failure returned the same `-1`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_07;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    // Ensure the target really doesn't exist.
    detach_for_test(b"/does_not_exist\0");

    let mut pctx = StubCtx {
        args: pivot_args(b"/does_not_exist\0", b"/does_not_exist/old\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);
    // `LOOKUP_DIRECTORY` splits the failure: a name resolving to a
    // non-directory is -ENOTDIR, one resolving to nothing is -ENOENT.
    // `/does_not_exist` is the latter. The old `-1` = EPERM told a container
    // runtime it lacked privilege rather than that the rootfs had not been
    // staged yet.
    let rejected = matches!(pctx.ret, Some(r) if r.value == (-2i64) as u64);
    // root_dir must be unchanged (still the default: no per-task entry).
    let root_untouched = crate::handlers::root_dir_of(task).is_none();

    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    if rejected && root_untouched {
        TestResult::Pass
    } else {
        TestResult::Fail("pivot_root(missing new_root) must fail and leave root unchanged")
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_missing_target);

// ── Smoke 7: pivot_root container idiom via chdir + relative put_old ─
// A different scenario from smoke_pivot_root_relative_dot: chdir into a
// PARENT dir, mount the new root and its put_old target as a sub-mount,
// then pivot_root with a relative new_root and a relative put_old that
// resolve against the cwd. Confirms the root swaps and the old root is
// reachable at the resolved put_old.
#[cfg(feature = "container")]
fn smoke_pivot_root_relative_paths() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_08;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    detach_for_test(b"/stage\0");

    // new_root at /stage/root8, put_old target as a sub-mount below it.
    let mut m0 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/stage\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m0);
    let mut m1 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/stage/root8\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m1);
    let mut m2 = StubCtx {
        args: mount_args(b"tmpfs\0", b"/stage/root8/old\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m2);
    if !matches!(m1.ret, Some(r) if r.value == 0) || !matches!(m2.ret, Some(r) if r.value == 0) {
        detach_for_test(b"/stage\0");
        return TestResult::Fail("staging mounts for relative pivot_root failed");
    }

    // cwd := /stage, then pivot_root("root8", "root8/old") — both relative.
    let cwd_path = b"/stage\0";
    let mut cd = StubCtx {
        args: SyscallArgs {
            arg0: cwd_path.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_chdir(&mut cd);

    let mut pctx = StubCtx {
        args: pivot_args(b"root8\0", b"root8/old\0"),
        ret: None,
    };
    crate::handlers::sys_pivot_root_for_test(&mut pctx);

    let swapped = matches!(pctx.ret, Some(r) if r.value == 0)
        && crate::handlers::root_dir_of(task).as_deref() == Some("/stage/root8");
    // apply_chroot("/old") rewrites to /stage/root8/old — the bind-back
    // of the prior root under the new root.
    let old_reachable = crate::handlers::apply_chroot_for_test("/old") == "/stage/root8/old";

    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    detach_for_test(b"/stage\0");

    if swapped && old_reachable {
        TestResult::Pass
    } else {
        TestResult::Fail("relative pivot_root(root8, root8/old) should swap root + bind old")
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/mount", smoke_pivot_root_relative_paths);

// ── Smoke 8: open_tree(CLONE) → move_mount round-trip ──────────────
// open_tree(dfd, path, OPEN_TREE_CLONE) clones the mount covering a
// path into a detached-mount fd; move_mount then re-attaches that fd at
// a fresh target. Assert the fs resolves at the new target afterward.
// Linux ref: fs/namespace.c:SyS_open_tree / SyS_move_mount.
fn smoke_open_tree_move_mount() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_09;
    set_task(task);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/ot_src");
    let _ = unmount_for_test("/ot_dst");

    // Source mount to clone.
    let mut msrc = StubCtx {
        args: mount_args(b"tmpfs\0", b"/ot_src\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msrc);
    if !matches!(msrc.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("source mount /ot_src failed");
    }

    // open_tree("/ot_src", OPEN_TREE_CLONE) → detached-mount fd.
    const OPEN_TREE_CLONE: u64 = 0x0000_0001;
    let mut otctx = StubCtx {
        args: open_tree_args(0, b"/ot_src\0", OPEN_TREE_CLONE),
        ret: None,
    };
    crate::mount_api::sys_open_tree(&mut otctx);
    let tree_fd = match otctx.ret {
        Some(r) if r.status == SyscallReturn::OK && (r.value as i64) >= 0 => r.value,
        _ => {
            let _ = unmount_for_test("/ot_src");
            return TestResult::Fail("open_tree(CLONE) did not return an fd");
        }
    };

    // move_mount(tree_fd, "", AT_FDCWD, "/ot_dst").
    let mut mmctx = StubCtx {
        args: move_mount_args(tree_fd, b"\0", 0, b"/ot_dst\0"),
        ret: None,
    };
    crate::mount_api::sys_move_mount(&mut mmctx);
    let moved = matches!(mmctx.ret, Some(r) if r.value == 0);

    // The moved subtree resolves at the new target.
    let resolves_at_dst = narf_filesystem::registry()
        .resolve_absolute("/ot_dst", |fs, _rel| alloc::string::String::from(fs.name()))
        .as_deref()
        == Some("tmpfs");

    // Cleanup: close the detached fd (consumed by move_mount already) +
    // both mount points + the task's fd table.
    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/ot_dst");
    let _ = unmount_for_test("/ot_src");

    if moved && resolves_at_dst {
        TestResult::Pass
    } else {
        TestResult::Fail("open_tree(CLONE)+move_mount should re-attach the fs at the new target")
    }
}
kernel_test_in!("userspace/mount", smoke_open_tree_move_mount);

// Regression: `mount_setattr(fd, "", AT_EMPTY_PATH, attr)` targets the mount
// named by the fd — not a path. systemd's new-mount-API sandbox sets a DETACHED
// fsmount/open_tree mount read-only this way BEFORE `move_mount` attaches it.
// NARF used to resolve the EMPTY path, which failed (or hit the wrong mount),
// aborting ProtectProc/PrivateDevices namespacing with EXIT_NAMESPACE — the
// systemd-logind / systemd-userdbd failure that kept the KDE greeter from a
// seat. The attr must be recorded against the detached mount and applied when
// `move_mount` gives it a mount point.
fn smoke_mount_setattr_at_empty_path_detached_mount() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_2a;
    set_task(task);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    let _ = unmount_for_test("/mse_src");
    let _ = unmount_for_test("/mse_dst");

    let mut msrc = StubCtx {
        args: mount_args(b"tmpfs\0", b"/mse_src\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msrc);
    if !matches!(msrc.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("source mount /mse_src failed");
    }
    const OPEN_TREE_CLONE: u64 = 0x0000_0001;
    let mut otctx = StubCtx {
        args: open_tree_args(0, b"/mse_src\0", OPEN_TREE_CLONE),
        ret: None,
    };
    crate::mount_api::sys_open_tree(&mut otctx);
    let tree_fd = match otctx.ret {
        Some(r) if r.status == SyscallReturn::OK && (r.value as i64) >= 0 => r.value,
        _ => {
            let _ = unmount_for_test("/mse_src");
            return TestResult::Fail("open_tree(CLONE) did not return an fd");
        }
    };

    // mount_setattr(tree_fd, "", AT_EMPTY_PATH, { attr_set: MOUNT_ATTR_RDONLY }, 32)
    const AT_EMPTY_PATH: u64 = 0x0000_1000;
    let mut attr = [0u8; 32];
    attr[0..8].copy_from_slice(&1u64.to_ne_bytes()); // attr_set = MOUNT_ATTR_RDONLY
    let empty = b"\0";
    let mut sactx = StubCtx {
        args: SyscallArgs {
            arg0: tree_fd,
            arg1: empty.as_ptr() as u64,
            arg2: AT_EMPTY_PATH,
            arg3: attr.as_ptr() as u64,
            arg4: 32,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::with_kernel_buffers(|| crate::mount_api::sys_mount_setattr(&mut sactx));
    let setattr_ok = matches!(sactx.ret, Some(r) if r.value == 0);

    // move_mount attaches the detached mount and applies the recorded attr.
    let mut mmctx = StubCtx {
        args: move_mount_args(tree_fd, b"\0", 0, b"/mse_dst\0"),
        ret: None,
    };
    crate::mount_api::sys_move_mount(&mut mmctx);
    let moved = matches!(mmctx.ret, Some(r) if r.value == 0);

    let _ = unmount_for_test("/mse_src");
    let _ = unmount_for_test("/mse_dst");

    if !setattr_ok {
        return TestResult::Fail(
            "mount_setattr(fd, AT_EMPTY_PATH) on a detached mount must succeed, not resolve the empty path and fail",
        );
    }
    if !moved {
        return TestResult::Fail("move_mount after mount_setattr(AT_EMPTY_PATH) failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_setattr_at_empty_path_detached_mount
);

// ── Smoke 8b: move_mount onto an OCCUPIED path stacks, not EBUSY ───
// systemd's ProtectHostname= sandbox clones /proc/sys/kernel/domainname with
// open_tree(CLONE) and move_mount()s the read-only copy back over the live
// one. NARF's registry rejected the overmount with EBUSY, so sys_move_mount
// returned -16 and the whole service namespace setup failed with
// 226/EXIT_NAMESPACE (udevd restart-loop, wedging the Fedora boot). With mount
// stacking the overmount succeeds and leaves TWO entries at the target.
// Linux ref: fs/namespace.c:do_move_mount (overmount allowed).
fn smoke_move_mount_overmount_no_ebusy() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_20;
    set_task(task);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/omm_src");
    let _ = unmount_for_test("/omm_dst");
    let _ = unmount_for_test("/omm_dst");

    // A source to clone and an ALREADY-OCCUPIED destination.
    let mut msrc = StubCtx {
        args: mount_args(b"tmpfs\0", b"/omm_src\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msrc);
    let mut mdst = StubCtx {
        args: mount_args(b"tmpfs\0", b"/omm_dst\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mdst);
    if !matches!(msrc.ret, Some(r) if r.value == 0) || !matches!(mdst.ret, Some(r) if r.value == 0)
    {
        return TestResult::Fail("setup mounts failed");
    }

    const OPEN_TREE_CLONE: u64 = 0x0000_0001;
    let mut otctx = StubCtx {
        args: open_tree_args(0, b"/omm_src\0", OPEN_TREE_CLONE),
        ret: None,
    };
    crate::mount_api::sys_open_tree(&mut otctx);
    let tree_fd = match otctx.ret {
        Some(r) if r.status == SyscallReturn::OK && (r.value as i64) >= 0 => r.value,
        _ => {
            crate::fd::detach(task);
            let _ = unmount_for_test("/omm_dst");
            let _ = unmount_for_test("/omm_src");
            return TestResult::Fail("open_tree(CLONE) did not return an fd");
        }
    };

    // move_mount onto the OCCUPIED /omm_dst.
    let mut mmctx = StubCtx {
        args: move_mount_args(tree_fd, b"\0", 0, b"/omm_dst\0"),
        ret: None,
    };
    crate::mount_api::sys_move_mount(&mut mmctx);
    let ret = mmctx.ret.map(|r| r.value as i64);

    // Two stacked entries at /omm_dst now (original + moved-over).
    let count = narf_filesystem::registry()
        .list()
        .iter()
        .filter(|p| p.as_str() == "/omm_dst")
        .count();

    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/omm_dst");
    let _ = unmount_for_test("/omm_dst");
    let _ = unmount_for_test("/omm_src");

    if ret == Some(0) && count == 2 {
        TestResult::Pass
    } else {
        TestResult::Fail("move_mount onto an occupied path must stack (ok + 2 entries), not EBUSY")
    }
}
kernel_test_in!("userspace/mount", smoke_move_mount_overmount_no_ebusy);

// ── Smoke 9: chroot applied exactly once ───────────────────────────
// apply_chroot must prefix the root exactly ONCE — a double-prefix
// ("/jail9/jail9/...") was a real container bug. Also confirm the root
// path itself ("/") maps to the jail root directory, "/jail9", not
// "/jail9/": a stored "<root>/" became "<root>//etc/..." after a nested
// chroot (pacman's chroot("/") then ldconfig's chroot(".")).
fn smoke_chroot_applied_once() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_0a;
    set_task(task);
    crate::handlers::__test_root_dir_reset();

    let _ = unmount_for_test("/jail9");
    let mut mctx = StubCtx {
        args: mount_args(b"tmpfs\0", b"/jail9\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mctx);
    if !matches!(mctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("preliminary mount /jail9 failed");
    }

    let mut cctx = StubCtx {
        args: path_args(b"/jail9\0"),
        ret: None,
    };
    crate::handlers::sys_chroot_for_test(&mut cctx);
    if !matches!(cctx.ret, Some(r) if r.value == 0) {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test("/jail9");
        return TestResult::Fail("sys_chroot(/jail9) failed");
    }

    let once = crate::handlers::apply_chroot_for_test("/etc/passwd") == "/jail9/etc/passwd";
    let root_maps = crate::handlers::apply_chroot_for_test("/") == "/jail9";

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/jail9");

    if once && root_maps {
        TestResult::Pass
    } else {
        TestResult::Fail("apply_chroot must prefix /jail9 exactly once and map / to /jail9")
    }
}
kernel_test_in!("userspace/mount", smoke_chroot_applied_once);

// ── Smoke 10: chroot + `..` escape is contained ────────────────────
// A chrooted task must not break out of its jail via `..`. resolve_cwd_path
// normalizes `..` in the USER view first (so `../../etc` from "/" collapses
// to "/etc") THEN re-roots under the chroot — the result stays under the
// jail, never above it. Also exercises the chroot+cwd interaction: a
// relative path resolves against the cwd and lands under the jail.
fn smoke_chroot_escape_contained() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_0b;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let _ = unmount_for_test("/jailB");
    let mut mctx = StubCtx {
        args: mount_args(b"tmpfs\0", b"/jailB\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mctx);
    if !matches!(mctx.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("preliminary mount /jailB failed");
    }

    let mut cctx = StubCtx {
        args: path_args(b"/jailB\0"),
        ret: None,
    };
    crate::handlers::sys_chroot_for_test(&mut cctx);
    if !matches!(cctx.ret, Some(r) if r.value == 0) {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test("/jailB");
        return TestResult::Fail("sys_chroot(/jailB) failed");
    }

    // An absolute path trying to climb out with `..` collapses to a path
    // still under the jail.
    let escape = crate::handlers::resolve_cwd_path(task, "/../../../etc/shadow");
    let contained = escape == "/jailB/etc/shadow";

    // chroot + cwd: chdir("/work"), then a relative path resolves under
    // the cwd and re-roots under the jail exactly once. chdir(2) validates the
    // target is a real directory, so make `/work` (== /jailB/work under the
    // jail) exist first by mounting a tmpfs there (mount targets are
    // chroot-resolved, so "/work" lands at /jailB/work).
    let mut mwork = StubCtx {
        args: mount_args(b"tmpfs\0", b"/work\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mwork);
    let cwd_path = b"/work\0";
    let mut cd = StubCtx {
        args: SyscallArgs {
            arg0: cwd_path.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_chdir(&mut cd);
    let cd_ok = matches!(cd.ret, Some(r) if r.value == 0);
    let rel = crate::handlers::resolve_cwd_path(task, "sub/file");
    let cwd_ok = cd_ok && rel == "/jailB/work/sub/file";

    let _ = unmount_for_test("/jailB/work");
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/jailB");

    if contained && cwd_ok {
        TestResult::Pass
    } else {
        TestResult::Fail("chroot must contain `..` escapes and re-root cwd-relative paths once")
    }
}
kernel_test_in!("userspace/mount", smoke_chroot_escape_contained);

// ── Flag constants (mirror handlers/mod.rs; Linux mount(2) ABI) ────
const MS_REMOUNT: u64 = 1 << 5; // 0x0020
const MS_BIND: u64 = 1 << 12; // 0x1000
const MS_MOVE: u64 = 1 << 13; // 0x2000
const MS_REC: u64 = 1 << 14; // 0x4000
const MS_PRIVATE: u64 = 1 << 18; // 0x40000
const MS_SLAVE: u64 = 1 << 19; // 0x80000
const CLONE_NEWNS: u64 = 0x0002_0000;

// Convenience: run sys_mount and report whether it returned value==0.
fn mount_ok(source: &[u8], target: &[u8], fstype: &[u8], flags: u64) -> bool {
    let mut ctx = StubCtx {
        args: mount_args(source, target, fstype, flags),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

// True iff `path` is an EXACT mount entry in the global registry. Uses
// `list()`, NOT `mount_id_at` (which longest-prefix-matches and always falls
// back to the root `/` mount — that fallback caused a false test failure).
fn registry_has(path: &str) -> bool {
    narf_filesystem::registry().list().iter().any(|p| p == path)
}

// Name of the FsInstance visible at an absolute path (via the global
// registry), or None if nothing distinct covers it.
fn fs_name_at(path: &str) -> Option<alloc::string::String> {
    narf_filesystem::registry()
        .resolve_absolute(path, |fs, _rel| alloc::string::String::from(fs.name()))
}

// ── Smoke 11: bind mount makes the source subtree visible at dst ───
// mount(src, dst, MS_BIND) forwards dst's root to src's DirOps. A file
// created in the source tmpfs is then reachable through the dst path.
// Linux ref: fs/namespace.c:do_loopback (mount --bind).
fn smoke_bind_mount_file_visible() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0c);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/bind_src");
    let _ = unmount_for_test("/bind_dst");

    if !mount_ok(b"tmpfs\0", b"/bind_src\0", b"tmpfs\0", 0) {
        return TestResult::Fail("mount /bind_src failed");
    }

    // Create a marker file in the source tmpfs root.
    let created = narf_filesystem::registry()
        .resolve_absolute("/bind_src", |fs, _rel| {
            matches!(
                crate::handlers::poll_blocking(fs.root().create("marker")),
                Some(Ok(_))
            )
        })
        .unwrap_or(false);
    if !created {
        let _ = unmount_for_test("/bind_src");
        return TestResult::Fail("could not create marker in /bind_src");
    }

    // Bind /bind_src → /bind_dst.
    if !mount_ok(b"/bind_src\0", b"/bind_dst\0", b"\0", MS_BIND) {
        let _ = unmount_for_test("/bind_src");
        return TestResult::Fail("bind mount /bind_src → /bind_dst failed");
    }

    // The bind is registered at dst and forwards the source fs name.
    let registered = registry_has("/bind_dst");
    let name_ok = fs_name_at("/bind_dst").as_deref() == Some("tmpfs");
    // The marker created via src is visible through dst.
    let visible = narf_filesystem::registry()
        .resolve_absolute("/bind_dst", |fs, _rel| fs.root().lookup("marker").is_some())
        .unwrap_or(false);

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/bind_dst");
    let _ = unmount_for_test("/bind_src");

    if registered && name_ok && visible {
        TestResult::Pass
    } else {
        TestResult::Fail("bind mount must expose the source subtree (incl. its files) at dst")
    }
}
kernel_test_in!("userspace/mount", smoke_bind_mount_file_visible);

// ── Smoke 12: recursive bind (MS_BIND|MS_REC) clones sub-mounts ────
// A mount nested UNDER the source must reappear nested under the target.
// Linux ref: fs/namespace.c:do_loopback with recurse=1 (mount --rbind).
fn smoke_recursive_bind_clones_submount() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0d);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/rb_src/nested");
    let _ = unmount_for_test("/rb_src");
    let _ = unmount_for_test("/rb_dst/nested");
    let _ = unmount_for_test("/rb_dst");

    if !mount_ok(b"tmpfs\0", b"/rb_src\0", b"tmpfs\0", 0)
        || !mount_ok(b"tmpfs\0", b"/rb_src/nested\0", b"tmpfs\0", 0)
    {
        let _ = unmount_for_test("/rb_src/nested");
        let _ = unmount_for_test("/rb_src");
        return TestResult::Fail("staging mounts for recursive bind failed");
    }

    // Recursive bind: /rb_src (+ its /rb_src/nested sub-mount) → /rb_dst.
    if !mount_ok(b"/rb_src\0", b"/rb_dst\0", b"\0", MS_BIND | MS_REC) {
        let _ = unmount_for_test("/rb_src/nested");
        let _ = unmount_for_test("/rb_src");
        return TestResult::Fail("recursive bind /rb_src → /rb_dst failed");
    }

    let dst_root = registry_has("/rb_dst");
    let dst_nested = registry_has("/rb_dst/nested");

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/rb_dst/nested");
    let _ = unmount_for_test("/rb_dst");
    let _ = unmount_for_test("/rb_src/nested");
    let _ = unmount_for_test("/rb_src");

    if dst_root && dst_nested {
        TestResult::Pass
    } else {
        TestResult::Fail("MS_REC bind must clone the nested sub-mount under the target")
    }
}
kernel_test_in!("userspace/mount", smoke_recursive_bind_clones_submount);

// ── Smoke 13: MS_MOVE relocates a mount ────────────────────────────
// mount(old, new, MS_MOVE) detaches the mount at `old` and re-attaches it
// at `new`: it resolves at `new` and no longer at `old`.
// Linux ref: fs/namespace.c:do_move_mount.
fn smoke_move_mount_relocates() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0e);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/mv_from");
    let _ = unmount_for_test("/mv_to");

    if !mount_ok(b"tmpfs\0", b"/mv_from\0", b"tmpfs\0", 0) {
        return TestResult::Fail("mount /mv_from failed");
    }

    // MS_MOVE: source == old path, target == new path, NULL fstype.
    if !mount_ok(b"/mv_from\0", b"/mv_to\0", b"\0", MS_MOVE) {
        let _ = unmount_for_test("/mv_from");
        return TestResult::Fail("MS_MOVE /mv_from → /mv_to failed");
    }

    let at_new = registry_has("/mv_to");
    let gone_from_old = !registry_has("/mv_from");
    let name_ok = fs_name_at("/mv_to").as_deref() == Some("tmpfs");

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/mv_to");
    let _ = unmount_for_test("/mv_from");

    if at_new && gone_from_old && name_ok {
        TestResult::Pass
    } else {
        TestResult::Fail("MS_MOVE must relocate the mount to the new path and clear the old")
    }
}
kernel_test_in!("userspace/mount", smoke_move_mount_relocates);

// ── Smoke 14: a second tmpfs mount on the same path stacks ─────────
// Linux attaches every new filesystem on top of whatever is mounted at the
// target: do_new_mount → do_add_mount refuses only when the top mount there
// already has the same superblock (-EBUSY), and a fresh tmpfs is always a new
// superblock. So the second mount succeeds, the path carries two mounts, and
// one umount pops the upper one and leaves the lower one in place.
// Linux ref: fs/namespace.c:do_add_mount.
fn smoke_double_mount_stacks() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_0f);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    while unmount_for_test("/dbl").is_ok() {}
    let count = || {
        narf_filesystem::registry()
            .list()
            .iter()
            .filter(|p| p.as_str() == "/dbl")
            .count()
    };

    if !mount_ok(b"tmpfs\0", b"/dbl\0", b"tmpfs\0", 0) {
        return TestResult::Fail("first mount /dbl failed");
    }
    let second_ok = mount_ok(b"tmpfs\0", b"/dbl\0", b"tmpfs\0", 0);
    let stacked = count();
    let popped = unmount_for_test("/dbl").is_ok();
    let left = count();

    crate::handlers::__test_root_dir_reset();
    while unmount_for_test("/dbl").is_ok() {}

    if !second_ok {
        TestResult::Fail("a second tmpfs mount onto a mounted path must succeed")
    } else if stacked != 2 {
        TestResult::Fail("a second tmpfs mount must stack (two registry entries)")
    } else if !popped || left != 1 {
        TestResult::Fail("umount must pop only the upper tmpfs")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("userspace/mount", smoke_double_mount_stacks);

// ── Smoke 14b: umount2 pops a mount stacked over a core API fs ─────
// The global /proc, /sys, /dev and cgroup2 are boot singletons NARF keeps
// mounted (a global umount of one is a no-op). That keep-mounted rule is for
// the singleton alone: a filesystem stacked on top of one is an ordinary
// mount, and umount2 of the path must pop it (fs/namespace.c:do_umount on the
// top mount of the path), not answer success and leave it in place.
fn smoke_umount_pops_mount_stacked_over_api_fs() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_10);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    while unmount_for_test("/stk_api").is_ok() {}
    let count = || {
        narf_filesystem::registry()
            .list()
            .iter()
            .filter(|p| p.as_str() == "/stk_api")
            .count()
    };

    if !mount_ok(b"sysfs\0", b"/stk_api\0", b"sysfs\0", 0) {
        return TestResult::Fail("mount sysfs at /stk_api failed");
    }
    if !mount_ok(b"tmpfs\0", b"/stk_api\0", b"tmpfs\0", 0) {
        while unmount_for_test("/stk_api").is_ok() {}
        return TestResult::Fail("mount tmpfs over /stk_api failed");
    }
    let stacked = count();
    let mut u = StubCtx {
        args: unmount_args(b"/stk_api\0", 0),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut u);
    let umount_ok = matches!(u.ret, Some(r) if r.value == 0);
    let left = count();

    crate::handlers::__test_root_dir_reset();
    while unmount_for_test("/stk_api").is_ok() {}

    if stacked != 2 {
        TestResult::Fail("tmpfs over sysfs must stack (two registry entries)")
    } else if !umount_ok || left != 1 {
        TestResult::Fail("umount2 must pop the tmpfs stacked over the sysfs mount")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "userspace/mount",
    smoke_umount_pops_mount_stacked_over_api_fs
);

// ── Smoke 14c: a global umount of a sole proc mount keeps it mounted ──
// The keep-mounted rule for the global API singletons covers /proc too. It
// is keyed on the filesystem's reported type, and procfs reports "proc" (its
// Linux fstype) — a rule spelling it "procfs" matched nothing, so a global
// umount of /proc really removed it.
fn smoke_umount_keeps_sole_global_proc_mount() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_11);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    while unmount_for_test("/keep_proc").is_ok() {}
    if !mount_ok(b"proc\0", b"/keep_proc\0", b"proc\0", 0) {
        return TestResult::Fail("mount proc at /keep_proc failed");
    }
    let mut u = StubCtx {
        args: unmount_args(b"/keep_proc\0", 0),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut u);
    let umount_ok = matches!(u.ret, Some(r) if r.value == 0);
    let kept = registry_has("/keep_proc");

    crate::handlers::__test_root_dir_reset();
    while unmount_for_test("/keep_proc").is_ok() {}

    if !umount_ok {
        TestResult::Fail("global umount2 of the sole proc mount must answer 0")
    } else if !kept {
        TestResult::Fail("global umount2 must keep the sole proc mount mounted")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("userspace/mount", smoke_umount_keeps_sole_global_proc_mount);

// ── Smoke 15: a propagation-only mount call mounts nothing ─────────
// mount(NULL, target, NULL, MS_SLAVE|MS_REC) / MS_PRIVATE changes only the
// propagation type of the mount at the target, and is -EINVAL where there is
// none. Either way there is no new mount.
// systemd does `mount(NULL, "/", NULL, MS_SLAVE|MS_REC, NULL)` right after
// clone(CLONE_NEWNS); failing it aborts the sandbox ("Protocol error").
// Linux ref: fs/namespace.c:do_change_type.
fn smoke_propagation_only_noop() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_10);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // A propagation-only change on "/" (SLAVE|REC) succeeds and adds nothing.
    ensure_writable_root();
    let before = narf_filesystem::registry().list().len();
    let slave_ok = mount_ok(b"\0", b"/\0", b"\0", MS_SLAVE | MS_REC);
    // Nothing is mounted at a plain directory, so its type cannot change.
    narf_filesystem::__test_ensure_mount_target("/prop_none");
    let priv_refused = !mount_ok(b"\0", b"/prop_none\0", b"\0", MS_PRIVATE | MS_REC);
    let after = narf_filesystem::registry().list().len();
    let no_new_mount = !registry_has("/prop_none");
    let count_stable = before == after;

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/prop_none");

    if slave_ok && priv_refused && no_new_mount && count_stable {
        TestResult::Pass
    } else {
        TestResult::Fail("a propagation-only mount call must change a mount and create none")
    }
}
kernel_test_in!("userspace/mount", smoke_propagation_only_noop);

// ── Smoke 16: mount_setattr size validation ────────────────────────
// mount_setattr(dfd, path, flags, attr, size): Linux's v0 record is 32 bytes,
// records above one page return E2BIG, and a nonzero extension must be zero.
// NARF doesn't enforce per-mount attrs, so a valid call just succeeds.
// Linux ref: fs/namespace.c:SyS_mount_setattr (usize check).
fn smoke_mount_setattr_size_validation() -> TestResult {
    set_task(0x71_11);

    const EINVAL: u64 = (-22i64) as u64;
    const E2BIG: u64 = (-7i64) as u64;
    let attr = [0u8; 32];
    // Well-formed: size == 32 (sizeof struct mount_attr) → 0.
    let mut good = StubCtx {
        args: SyscallArgs {
            arg3: attr.as_ptr() as u64,
            arg4: 32,
            ..Default::default()
        },
        ret: None,
    };
    // The attr buffer lives on the kernel stack, which is high-half on
    // aarch64 (TTBR1); `with_kernel_buffers` opts this copy past
    // `validate_user_range`'s user-half check so the well-formed case
    // reaches the field validation on every arch, not just x86_64.
    crate::handlers::with_kernel_buffers(|| crate::mount_api::sys_mount_setattr(&mut good));
    let good_ok = matches!(good.ret, Some(r) if r.value == 0);

    // size == 0 → EINVAL.
    let mut zero = StubCtx {
        args: SyscallArgs {
            arg4: 0,
            ..Default::default()
        },
        ret: None,
    };
    crate::mount_api::sys_mount_setattr(&mut zero);
    let zero_einval = matches!(zero.ret, Some(r) if r.value == EINVAL);

    // size > PAGE_SIZE → E2BIG before the pointer is accessed.
    let mut big = StubCtx {
        args: SyscallArgs {
            arg3: 1,
            arg4: 4097,
            ..Default::default()
        },
        ret: None,
    };
    crate::mount_api::sys_mount_setattr(&mut big);
    let big_e2big = matches!(big.ret, Some(r) if r.value == E2BIG);

    if good_ok && zero_einval && big_e2big {
        TestResult::Pass
    } else {
        TestResult::Fail("mount_setattr: v0 size → 0, size 0 → EINVAL, >page → E2BIG")
    }
}
kernel_test_in!("userspace/mount", smoke_mount_setattr_size_validation);

// ── Smoke 17: mount-namespace snapshot depth ───────────────────────
// A deeper look at unshare(CLONE_NEWNS) than smoke_mount_ns_isolation: a
// mount made AFTER the unshare must live ONLY in the private namespace's
// `list()` and be absent from the GLOBAL registry snapshot; a mount that
// predates the unshare must be present in the private snapshot.
// Linux ref: fs/namespace.c:copy_mnt_ns.
fn smoke_mount_ns_snapshot_depth() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_12;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    // Predates unshare — lands in the global registry.
    let _ = unmount_for_test("/ns_pre");
    if !mount_ok(b"tmpfs\0", b"/ns_pre\0", b"tmpfs\0", 0) {
        return TestResult::Fail("pre-unshare mount /ns_pre failed");
    }

    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        let _ = unmount_for_test("/ns_pre");
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }

    // The pre-existing mount is captured in the private snapshot's list().
    let snapshot_has_pre = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/ns_pre"))
        .unwrap_or(false);

    // A mount made AFTER unshare lands only in the private namespace.
    if !mount_ok(b"tmpfs\0", b"/ns_post\0", b"tmpfs\0", 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test("/ns_pre");
        return TestResult::Fail("post-unshare private mount /ns_post failed");
    }
    let priv_has_post = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == "/ns_post"))
        .unwrap_or(false);
    // …and is invisible in the global registry snapshot.
    let global_lacks_post = !registry_has("/ns_post");

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/ns_pre");
    let _ = unmount_for_test("/ns_post");

    if snapshot_has_pre && priv_has_post && global_lacks_post {
        TestResult::Pass
    } else {
        TestResult::Fail("CLONE_NEWNS snapshot must keep pre-mounts + isolate post-mounts")
    }
}
kernel_test_in!("userspace/mount", smoke_mount_ns_snapshot_depth);

// ── Smoke 18: umount2 real-vs-nonmount return semantics ────────────
// umount2 of a real mount returns 0 and drops it from registry().list();
// umount2 of a path that is not a mount point returns the -1 sentinel
// (SyscallReturn::ok(!0)) and leaves the table unchanged.
// Linux ref: fs/namespace.c:SyS_umount (EINVAL on non-mount).
fn smoke_umount_real_vs_nonmount() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_13);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/um_real");

    if !mount_ok(b"tmpfs\0", b"/um_real\0", b"tmpfs\0", 0) {
        return TestResult::Fail("mount /um_real failed");
    }
    let present_before = registry_has("/um_real");

    // umount2 of the real mount → 0, and it disappears from the registry.
    let mut u1 = StubCtx {
        args: unmount_args(b"/um_real\0", 0),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut u1);
    let real_ok = matches!(u1.ret, Some(r) if r.value == 0);
    let removed = !registry_has("/um_real");

    // umount2 of a path that was never mounted. Linux splits this two ways
    // and so does the handler: `user_path_at` fails first for a name that
    // resolves to nothing (-ENOENT), and only a path that DOES resolve
    // reaches `can_umount`'s "not a mount point" (-EINVAL). `/um_never` is
    // the former. Either way it must not be the -1 sentinel, which reaches
    // userspace as EPERM — also a legitimate umount answer (missing
    // CAP_SYS_ADMIN), and so indistinguishable from a real privilege fault.
    let mut u2 = StubCtx {
        args: unmount_args(b"/um_never\0", 0),
        ret: None,
    };
    crate::handlers::sys_umount2_for_test(&mut u2);
    let nonmount_sentinel = matches!(u2.ret, Some(r) if r.value == (-2i64) as u64);

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/um_real");

    if present_before && real_ok && removed && nonmount_sentinel {
        TestResult::Pass
    } else {
        TestResult::Fail("umount2: real mount → 0 + removed; non-mount → -ENOENT")
    }
}
kernel_test_in!("userspace/mount", smoke_umount_real_vs_nonmount);

// ── Smoke 19: MS_REMOUNT of a live mount succeeds; of nothing → ENOENT ─
// A bind-remount (MS_REMOUNT, NULL fstype) validates the target: an existing
// mount accepts the flag update (0); a path with no mount / dir / file
// returns -ENOENT. NARF doesn't persist per-mount VFS flags, so the update
// is accept-and-record only. systemd read-only-remounts each API fs after
// mounting it.
// Linux ref: fs/namespace.c:do_remount.
fn smoke_remount_flag_update() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_14);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/rmnt");

    if !mount_ok(b"tmpfs\0", b"/rmnt\0", b"tmpfs\0", 0) {
        return TestResult::Fail("mount /rmnt failed");
    }

    // Remount the live mount (NULL fstype) → success (0).
    let remount_live = mount_ok(b"\0", b"/rmnt\0", b"\0", MS_REMOUNT);

    // Remount a path that is neither a mount nor an existing dir/file → ENOENT.
    // Built WITHOUT `mount_args`: that helper creates the target, which is
    // exactly what this assertion needs absent.
    let mut miss = StubCtx {
        args: mount_args_no_target(b"\0", b"/rmnt_missing\0", b"\0", MS_REMOUNT),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut miss);
    let remount_missing_enoent = matches!(miss.ret, Some(r) if r.value == (-2i64) as u64);

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/rmnt");

    if remount_live && remount_missing_enoent {
        TestResult::Pass
    } else {
        TestResult::Fail("MS_REMOUNT: live mount → 0, missing target → -ENOENT")
    }
}
kernel_test_in!("userspace/mount", smoke_remount_flag_update);

// clone3(CLONE_INTO_CGROUP) resolves the cgroup fd's path to a cgroup-relative
// path by stripping the ACTUAL cgroup2 mount prefix from the live mount table —
// cgroup2 is not fixed at /sys/fs/cgroup (systemd can mount it anywhere, and a
// chroot makes the recorded path host-view). A hardcoded "/sys/fs/cgroup" strip
// would miss a cgroup2 mounted elsewhere, so the service would fall back to the
// parent cgroup and PID 1 could not attribute its sd_notify(READY=1) → the unit
// (manager_get_unit_by_pidref_cgroup) → Type=notify start timeout.
#[cfg(feature = "cgroup")]
fn smoke_clone_into_cgroup_rel_path_dynamic() -> TestResult {
    set_task(0x71_40);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let auth = narf_filesystem::bootstrap_mount_authority();
    // Mount cgroup2 at a NON-standard location.
    let _ = unmount_for_test("/oddloc/cg");
    let h = match narf_filesystem::registry().mount_arc(
        &auth,
        "/oddloc/cg",
        alloc::sync::Arc::new(narf_filesystem::CgroupFs::new()),
    ) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount cgroup2 at /oddloc/cg failed"),
    };

    // A path under the (non-standard) cgroup2 mount strips to the cgroup path.
    let rel = crate::handlers::cgroup_rel_path("/oddloc/cg/system.slice/test.service");
    // The mount point itself maps to the cgroup root "/".
    let root_rel = crate::handlers::cgroup_rel_path("/oddloc/cg");
    // A path under NO cgroup2 mount → None (clone3 then inherits the parent cg).
    let none = crate::handlers::cgroup_rel_path("/definitely/not/a/cgroup/x");

    let _ = narf_filesystem::registry().unmount(&h, "/oddloc/cg");

    if rel.as_deref() == Some("/system.slice/test.service")
        && root_rel.as_deref() == Some("/")
        && none.is_none()
    {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "cgroup_rel_path must strip the live cgroup2 mount prefix wherever it is mounted",
        )
    }
}
#[cfg(feature = "cgroup")]
kernel_test_in!("userspace/mount", smoke_clone_into_cgroup_rel_path_dynamic);

// ── Smoke 20: chroot re-roots mount targets into the jail ──────────
// While chrooted to /cjail, mounting "/x" must register at /cjail/x in the
// GLOBAL registry (mount targets are chroot-resolved via apply_chroot). The
// jail-relative "/x" must NOT appear as a top-level registry entry.
// Linux ref: fs/namespace.c:user_path (target resolved under the task root).
fn smoke_chroot_mount_target_rerooted() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_15;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test("/cjail/x");
    let _ = unmount_for_test("/cjail");
    let _ = unmount_for_test("/x");

    if !mount_ok(b"tmpfs\0", b"/cjail\0", b"tmpfs\0", 0) {
        return TestResult::Fail("mount /cjail failed");
    }

    // chroot into /cjail.
    let mut cctx = StubCtx {
        args: path_args(b"/cjail\0"),
        ret: None,
    };
    crate::handlers::sys_chroot_for_test(&mut cctx);
    if !matches!(cctx.ret, Some(r) if r.value == 0) {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test("/cjail");
        return TestResult::Fail("chroot /cjail failed");
    }

    // From inside the jail, mount tmpfs at "/x" — chroot-resolved to /cjail/x.
    let mounted = mount_ok(b"tmpfs\0", b"/x\0", b"tmpfs\0", 0);
    let rerooted = registry_has("/cjail/x");
    // The un-rerooted "/x" must not be a registry entry.
    let no_bare_x = !registry_has("/x");

    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test("/cjail/x");
    let _ = unmount_for_test("/cjail");
    let _ = unmount_for_test("/x");

    if mounted && rerooted && no_bare_x {
        TestResult::Pass
    } else {
        TestResult::Fail("chroot must re-root a mount target into the jail (/cjail/x)")
    }
}
kernel_test_in!("userspace/mount", smoke_chroot_mount_target_rerooted);

// `/proc/self/mountinfo` is part of the mount(2) completion contract: systemd
// rescans it after its mount helper exits and rejects a successful helper when
// the requested `Where=` is absent. A chrooted task must see mountpoints in
// its visible namespace, not the backing registry paths below its chroot.
fn smoke_chrooted_global_mountinfo_uses_visible_paths() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    const PID: u64 = 0x71_17;
    const TASK: u64 = 0x0000_7116;
    const JAIL: &str = "/mountinfo-jail";
    const CHILD: &str = "/mountinfo-jail/sys/kernel/debug";
    set_task(TASK);
    // procfs passes the user-visible ProcessId to the hook; PID 1 in the
    // Fedora boot likewise differs from its scheduler TaskId.
    crate::handlers::register_pid_task_mapping(PID, TASK);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();

    let _ = unmount_for_test(CHILD);
    let _ = unmount_for_test(JAIL);
    if !mount_ok(b"tmpfs\0", b"/mountinfo-jail\0", b"tmpfs\0", 0)
        || !mount_ok(
            b"debugfs\0",
            b"/mountinfo-jail/sys/kernel/debug\0",
            b"debugfs\0",
            0,
        )
        || !crate::handlers::install_root_dir(TASK, JAIL)
    {
        crate::handlers::__test_root_dir_reset();
        let _ = unmount_for_test(CHILD);
        let _ = unmount_for_test(JAIL);
        return TestResult::Fail("mountinfo setup failed");
    }

    let rows = crate::handlers::proc_ns_mountinfo(PID);
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test(CHILD);
    let _ = unmount_for_test(JAIL);

    let rows = match rows {
        Some(rows) => rows,
        None => return TestResult::Fail("chrooted global task did not render mountinfo"),
    };
    let visible_root = rows.lines().any(|line| {
        let mut fields = line.split('\t');
        let _id = fields.next();
        let _parent = fields.next();
        fields.next() == Some("/")
    });
    let visible_child = rows.lines().any(|line| {
        let mut fields = line.split('\t');
        let _id = fields.next();
        let _parent = fields.next();
        fields.next() == Some("/sys/kernel/debug") && fields.next() == Some("debugfs")
    });
    let leaked_backing_path = rows.contains(JAIL);
    if visible_root && visible_child && !leaked_backing_path {
        TestResult::Pass
    } else {
        TestResult::Fail("chrooted mountinfo did not expose visible mount paths")
    }
}
kernel_test_in!(
    "userspace/mount",
    smoke_chrooted_global_mountinfo_uses_visible_paths
);

// ── Smoke: execve's image read must survive a slow (contended) store ─
// The execve image read streams the whole binary through the VFS. On a
// disk-backed filesystem under concurrent block I/O (KDE startup streams
// tens of MB of DSOs while services exec), one read future legitimately
// takes millions of re-polls to complete. Pumping it with the
// budget-capped `poll_blocking` (4M iterations) overruns → execve
// returns EIO for a perfectly healthy binary. Observed in-guest as
//   EXECVE-EIO read overrun off=0 size=1427000
//     path=/mnt/usr/lib/systemd/systemd-executor
// and as bash's "/usr/bin/plasmashell: Input/output error". The overrun
// ALSO drops the in-flight read future — on ext2 that abandons a
// virtio-blk request DMA'ing into a scratch buffer that Drop just
// returned to the pool (the exact hazard `poll_io_to_completion` was
// introduced for, and which the PT_INTERP read already uses).
//
// Fixture: a filesystem whose file read yields Pending ~6M times before
// completing — more than poll_blocking's budget, far under
// poll_io_to_completion's. The exec must reach ELF validation (junk
// bytes → InvalidOp), NOT fail the read with EIO.
fn smoke_execve_image_read_survives_slow_backing_store() -> TestResult {
    use alloc::boxed::Box;
    use narf_filesystem::{
        DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
    };

    /// Future that completes only after `n` Pending polls — a stand-in for
    /// a block-I/O future waiting out a contended device queue.
    struct PendN(u64);
    impl core::future::Future for PendN {
        type Output = ();
        fn poll(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<()> {
            if self.0 == 0 {
                core::task::Poll::Ready(())
            } else {
                self.0 -= 1;
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            }
        }
    }

    // More polls than poll_blocking's 4M budget; trivially inside
    // poll_io_to_completion's 2G backstop.
    const SLOW_READ_PENDS: u64 = 6_000_000;

    struct SlowFile {
        data: Vec<u8>,
    }
    impl FileOps for SlowFile {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move {
                PendN(SLOW_READ_PENDS).await;
                let start = offset as usize;
                if start >= self.data.len() {
                    return Ok(0);
                }
                let n = (self.data.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&self.data[start..start + n]);
                Ok(n)
            })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::ReadOnly) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: self.data.len() as u64,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o755,
                },
                mtime_cycles: 0,
            }
        }
    }

    struct SlowDir {
        file: Arc<SlowFile>,
    }
    impl DirOps for SlowDir {
        fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
            (name == "prog").then(|| self.file.clone() as Arc<dyn FileOps>)
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct SlowFs {
        root: Arc<SlowDir>,
    }
    impl FsInstance for SlowFs {
        fn root(&self) -> Arc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "slowexecfs"
        }
    }

    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_20);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    const TARGET: &str = "/slowexec";
    let _ = unmount_for_test(TARGET);

    // 128 junk bytes: >= the loader's 64-byte minimum, not a shebang, not
    // ELF — so a COMPLETED read reaches ELF validation and fails InvalidOp
    // without ever building a user context.
    let fs: Arc<dyn FsInstance> = Arc::new(SlowFs {
        root: Arc::new(SlowDir {
            file: Arc::new(SlowFile {
                data: alloc::vec![0xAAu8; 128],
            }),
        }),
    });
    let authority = narf_filesystem::bootstrap_mount_authority();
    if narf_filesystem::registry()
        .mount_arc(&authority, TARGET, fs)
        .is_err()
    {
        return TestResult::Fail("mount of /slowexec failed");
    }

    let path = b"/slowexec/prog\0";
    let arg0 = b"prog\0";
    let argv: [u64; 2] = [arg0.as_ptr() as u64, 0];
    let envp: [u64; 1] = [0];
    let mut ectx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: argv.as_ptr() as u64,
            arg2: envp.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_execve(&mut ectx);
    let _ = unmount_for_test(TARGET);

    match ectx.ret {
        // EIO (-5): the image read was aborted by the poll budget — the bug.
        Some(r) if r.status == SyscallReturn::OK && (r.value as i64) == -5 => TestResult::Fail(
            "execve EIO'd a healthy binary on a slow store (image-read poll budget overran)",
        ),
        // Any non-EIO outcome means the read survived the slow store: the junk
        // image fails ELF validation (ENOEXEC) or, on a valid image, execve
        // reaches the no-user-ctx bail. Either way the poll budget didn't overrun.
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("execve on /slowexec/prog returned no status"),
    }
}
kernel_test_in!(
    "userspace/mount",
    smoke_execve_image_read_survives_slow_backing_store
);

/// `umount2(path, MNT_DETACH)` through the syscall, repeated while it
/// succeeds, as a task tidies up after a `pivot_root`. Each call detaches the
/// topmost mount at `path` together with every mount attached below it
/// (`umount_tree`): a new root goes with its put_old and the old root's tree
/// at it, and a stack at one path (the old root `pivot_root(".", ".")` puts
/// on its new root) comes off a layer at a time. A raw registry pop takes the
/// one entry and leaves the mounts below it behind.
#[cfg(feature = "container")]
fn detach_for_test(path: &[u8]) {
    for _ in 0..8 {
        let mut um = StubCtx {
            args: SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: 2,
                ..Default::default()
            },
            ret: None,
        };
        crate::handlers::sys_umount2_for_test(&mut um);
        if !matches!(um.ret, Some(r) if r.value == 0) {
            return;
        }
    }
}

// Helper: unmount a path under a fresh bootstrap handle. The
// registry's unmount is keyed by path; the handle check is the
// authority gate.
fn unmount_for_test(path: &str) -> Result<(), ()> {
    let handle: narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Write> =
        narf_capabilities::Cap::<narf_filesystem::MountPoint, narf_capabilities::Write>::bootstrap(
        );
    narf_filesystem::registry()
        .unmount(&handle, path)
        .map_err(|_| ())
}

// ── Smoke: MS_SHARED / MS_PRIVATE change_type (do_change_type) ──────
// mount(NULL, target, NULL, MS_SHARED) marks the mount at `target` shared —
// gives it a non-zero peer-group id; MS_PRIVATE clears it back to 0. This is
// the make-{shared,private} half of mount propagation (fs/namespace.c:
// do_change_type). Linux mints a distinct group id per make-shared'd mount.
fn smoke_mount_make_shared_then_private() -> TestResult {
    const MS_SHARED: u64 = 1 << 20;
    const MS_PRIVATE: u64 = 1 << 18;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_20);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    const TARGET: &str = "/prop_shared";
    let _ = unmount_for_test(TARGET);

    // A fresh tmpfs mount starts PRIVATE (group id 0).
    let mut m = StubCtx {
        args: mount_args(b"tmpfs\0", b"/prop_shared\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m);
    if !matches!(m.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount tmpfs /prop_shared failed");
    }
    if narf_filesystem::registry().group_id_at(TARGET) != Some(0) {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("fresh mount was not private (group id != 0)");
    }

    // make-shared: mount(NULL, target, NULL, MS_SHARED) → non-zero group id.
    let mut sh = StubCtx {
        args: mount_args(b"\0", b"/prop_shared\0", b"\0", MS_SHARED),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut sh);
    if !matches!(sh.ret, Some(r) if r.value == 0) {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("mount --make-shared returned error");
    }
    let shared_gid = narf_filesystem::registry().group_id_at(TARGET);
    if shared_gid == Some(0) || shared_gid.is_none() {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("make-shared did not assign a non-zero peer-group id");
    }

    // make-private: mount(NULL, target, NULL, MS_PRIVATE) → group id back to 0.
    let mut pv = StubCtx {
        args: mount_args(b"\0", b"/prop_shared\0", b"\0", MS_PRIVATE),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut pv);
    if !matches!(pv.ret, Some(r) if r.value == 0) {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("mount --make-private returned error");
    }
    let private_gid = narf_filesystem::registry().group_id_at(TARGET);
    let _ = unmount_for_test(TARGET);
    if private_gid != Some(0) {
        return TestResult::Fail("make-private did not clear the peer-group id");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/mount", smoke_mount_make_shared_then_private);

// NEGATIVE: do_change_type requires EXACTLY one propagation bit. More than one
// (here MS_SHARED|MS_PRIVATE) is -EINVAL, matching flags_to_propagation_type's
// is_power_of_2 check (fs/namespace.c).
fn smoke_mount_change_type_rejects_multiple_bits() -> TestResult {
    const MS_SHARED: u64 = 1 << 20;
    const MS_PRIVATE: u64 = 1 << 18;
    const EINVAL: u64 = 22;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_21);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    const TARGET: &str = "/prop_badbits";
    let _ = unmount_for_test(TARGET);
    let mut m = StubCtx {
        args: mount_args(b"tmpfs\0", b"/prop_badbits\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m);
    if !matches!(m.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount tmpfs /prop_badbits failed");
    }
    let mut bad = StubCtx {
        args: mount_args(b"\0", b"/prop_badbits\0", b"\0", MS_SHARED | MS_PRIVATE),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut bad);
    let got = bad.ret.map(|r| r.value);
    // Must NOT have changed propagation.
    let still_private = narf_filesystem::registry().group_id_at(TARGET) == Some(0);
    let _ = unmount_for_test(TARGET);
    match got {
        Some(v) if v == (-(EINVAL as i64)) as u64 && still_private => TestResult::Pass,
        _ => {
            TestResult::Fail("change_type with two propagation bits must return -EINVAL and no-op")
        }
    }
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_change_type_rejects_multiple_bits
);

// The peer-inheritance crux: after make-shared, unshare(CLONE_NEWNS) copies the
// mount into the new namespace with the SAME peer-group id — so the two mounts
// are genuine PEERS across namespaces (Linux clone_mnt inherits mnt_group_id for
// a same-user_ns clone). This is what makes a service sandbox's /run a peer of
// the host /run so mounts under it can propagate.
fn smoke_mount_ns_clone_inherits_peer_group() -> TestResult {
    const MS_SHARED: u64 = 1 << 20;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = 0x71_22;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    const TARGET: &str = "/peer_run";
    let _ = unmount_for_test(TARGET);

    // Global shared mount before unshare.
    let mut m = StubCtx {
        args: mount_args(b"tmpfs\0", b"/peer_run\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut m);
    let mut sh = StubCtx {
        args: mount_args(b"\0", b"/peer_run\0", b"\0", MS_SHARED),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut sh);
    let host_gid = narf_filesystem::registry().group_id_at(TARGET);
    if host_gid == Some(0) || host_gid.is_none() {
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("precondition: /peer_run not shared before unshare");
    }

    // unshare(CLONE_NEWNS): the private snapshot must carry the SAME group id.
    ensure_writable_root();
    let mut uctx = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut uctx);
    if !matches!(uctx.ret, Some(r) if r.value == 0) {
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test(TARGET);
        return TestResult::Fail("unshare(CLONE_NEWNS) failed");
    }
    let clone_gid =
        crate::handlers::current_mount_namespace().and_then(|ns| ns.group_id_at(TARGET));

    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test(TARGET);

    match (host_gid, clone_gid) {
        (Some(h), Some(c)) if h == c && c != 0 => TestResult::Pass,
        _ => TestResult::Fail("ns clone did not inherit the peer-group id (not a peer)"),
    }
}
kernel_test_in!("userspace/mount", smoke_mount_ns_clone_inherits_peer_group);

// ── Smoke: mount propagation across peer namespaces (propagate_mnt) ─
// The seat0 mechanism, at the mount level: /shared_run is made shared in the
// global registry; two tasks (A and B) unshare CLONE_NEWNS so each holds a peer
// of it. When A mounts a tmpfs UNDER /shared_run, that mount must PROPAGATE into
// every peer — B's private namespace and the global registry — because the
// parent mount is shared. Without propagation A's sub-mount would be invisible
// to B and the host, which is exactly why logind's /run/systemd/seats never
// reached the udev worker.
fn smoke_mount_propagates_under_shared_to_peers() -> TestResult {
    const MS_SHARED: u64 = 1 << 20;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task_a: u64 = 0x7123a;
    let task_b: u64 = 0x7123b;
    const BASE: &str = "/shared_run";
    const SUB: &str = "/shared_run/sub";

    // Clean slate for both tasks.
    set_task(task_a);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_b);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_a);
    let _ = unmount_for_test(SUB);
    let _ = unmount_for_test(BASE);

    // Global shared base mount (the "host /run").
    let mut mb = StubCtx {
        args: mount_args(b"tmpfs\0", b"/shared_run\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mb);
    let mut sh = StubCtx {
        args: mount_args(b"\0", b"/shared_run\0", b"\0", MS_SHARED),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut sh);
    if narf_filesystem::registry().group_id_at(BASE).unwrap_or(0) == 0 {
        let _ = unmount_for_test(BASE);
        return TestResult::Fail("precondition: /shared_run not shared");
    }

    // Task B unshares first — an EXISTING peer of the global /shared_run.
    set_task(task_b);
    ensure_writable_root();
    let mut ub = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut ub);
    // Task A unshares — another peer — and mounts UNDER the shared base.
    set_task(task_a);
    ensure_writable_root();
    let mut ua = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut ua);
    let mut msub = StubCtx {
        args: mount_args(b"tmpfs\0", b"/shared_run/sub\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msub);
    if !matches!(msub.ret, Some(r) if r.value == 0) {
        set_task(task_a);
        crate::handlers::clear_current_mount_namespace_for_test();
        set_task(task_b);
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = unmount_for_test(SUB);
        let _ = unmount_for_test(BASE);
        return TestResult::Fail("mount /shared_run/sub in task A failed");
    }

    // A's own namespace has the original.
    let a_has = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == SUB))
        .unwrap_or(false);
    // It PROPAGATED into the global registry (the host peer)…
    let global_has = narf_filesystem::registry().list().iter().any(|p| p == SUB);
    // …and into task B's private namespace (the other peer).
    set_task(task_b);
    let b_has = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == SUB))
        .unwrap_or(false);

    // Cleanup.
    set_task(task_a);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_b);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_a);
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test(SUB);
    let _ = unmount_for_test(BASE);

    if !a_has {
        return TestResult::Fail("sub-mount missing from origin namespace");
    }
    if !global_has {
        return TestResult::Fail("sub-mount did not propagate to the global (host) peer");
    }
    if !b_has {
        return TestResult::Fail("sub-mount did not propagate to peer namespace B");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_propagates_under_shared_to_peers
);

// NEGATIVE: a mount under a PRIVATE (non-shared) parent must NOT propagate.
fn smoke_mount_under_private_does_not_propagate() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task_a: u64 = 0x7124a;
    let task_b: u64 = 0x7124b;
    const BASE: &str = "/priv_base";
    const SUB: &str = "/priv_base/sub";
    set_task(task_a);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_b);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_a);
    let _ = unmount_for_test(SUB);
    let _ = unmount_for_test(BASE);

    // Global base mount, left PRIVATE (no make-shared).
    let mut mb = StubCtx {
        args: mount_args(b"tmpfs\0", b"/priv_base\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mb);

    set_task(task_b);
    ensure_writable_root();
    let mut ub = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut ub);
    set_task(task_a);
    ensure_writable_root();
    let mut ua = StubCtx {
        args: flags_args(CLONE_NEWNS),
        ret: None,
    };
    crate::handlers::sys_unshare(&mut ua);
    let mut msub = StubCtx {
        args: mount_args(b"tmpfs\0", b"/priv_base/sub\0", b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut msub);

    set_task(task_b);
    let b_has = crate::handlers::current_mount_namespace()
        .map(|ns| ns.list().iter().any(|p| p == SUB))
        .unwrap_or(false);

    set_task(task_a);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_b);
    crate::handlers::clear_current_mount_namespace_for_test();
    set_task(task_a);
    crate::handlers::__test_root_dir_reset();
    let _ = unmount_for_test(SUB);
    let _ = unmount_for_test(BASE);

    if b_has {
        return TestResult::Fail("sub-mount under a PRIVATE parent leaked into a peer namespace");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_under_private_does_not_propagate
);

// Silence unused-warning fence for the Vec import (used in the
// resolve smoke if it grows later; harmless today).
#[allow(dead_code)]
fn _unused_vec_witness() -> Vec<u8> {
    Vec::new()
}

#[allow(dead_code)]
fn _unused_arc_witness() -> Arc<u8> {
    Arc::new(0)
}

// Both mount ABIs must discover extensions without a syscall-specific arm.
// The constructor also re-enters fsopen: this would deadlock if fsconfig
// called it while holding its context lock, and proves fsopen does no init.
fn smoke_mount_registry_shared_by_legacy_and_fsopen() -> TestResult {
    use narf_filesystem::{FsError, FsInstance, MemFs};
    static BUILDS: AtomicU64 = AtomicU64::new(0);
    fn build(source: &str, options: &str) -> Result<Arc<dyn FsInstance>, FsError> {
        if source != "registry-source" || options != "token=ok" {
            return Err(FsError::InvalidData);
        }
        // Re-enter the registry and fs-context table from the callback.
        let mut nested = StubCtx {
            args: SyscallArgs {
                arg0: c"tmpfs".as_ptr() as u64,
                ..Default::default()
            },
            ret: None,
        };
        crate::mount_api::sys_fsopen(&mut nested);
        if !matches!(nested.ret, Some(r) if (r.value as i64) >= 0) {
            return Err(FsError::InvalidData);
        }
        BUILDS.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(MemFs::with_seeds(
            "registry-fixture",
            &[("marker", b"registered")],
        )))
    }
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_ee);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    crate::handlers::mount_types::register_mount_types();
    narf_filesystem::register_fstype("registry-fixture", build);
    BUILDS.store(0, Ordering::Relaxed);
    let result = (|| {
        let mut open = StubCtx {
            args: SyscallArgs {
                arg0: c"registry-fixture".as_ptr() as u64,
                ..Default::default()
            },
            ret: None,
        };
        crate::mount_api::sys_fsopen(&mut open);
        let fd = match open.ret {
            Some(r) if (r.value as i64) >= 0 => r.value,
            _ => return TestResult::Fail("fsopen did not discover registered extension"),
        };
        if BUILDS.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("fsopen ran a filesystem constructor");
        }
        for (key, value) in [
            (b"source\0".as_slice(), b"registry-source\0".as_slice()),
            (b"token\0", b"ok\0"),
        ] {
            let mut cfg = StubCtx {
                args: SyscallArgs {
                    arg0: fd,
                    arg1: 1,
                    arg2: key.as_ptr() as u64,
                    arg3: value.as_ptr() as u64,
                    ..Default::default()
                },
                ret: None,
            };
            crate::mount_api::sys_fsconfig(&mut cfg);
            if !matches!(cfg.ret, Some(r) if r.value == 0) {
                return TestResult::Fail("fsconfig SET_STRING failed");
            }
        }
        let mut cfg = StubCtx {
            args: SyscallArgs {
                arg0: fd,
                arg1: 6,
                ..Default::default()
            },
            ret: None,
        };
        crate::mount_api::sys_fsconfig(&mut cfg);
        if !matches!(cfg.ret, Some(r) if r.value == 0) {
            return TestResult::Fail("registered constructor failed through fsconfig");
        }
        let mut mounted = StubCtx {
            args: SyscallArgs {
                arg0: fd,
                ..Default::default()
            },
            ret: None,
        };
        crate::mount_api::sys_fsmount(&mut mounted);
        let mfd = match mounted.ret {
            Some(r) if (r.value as i64) >= 0 => r.value,
            _ => return TestResult::Fail("fsmount failed"),
        };
        ensure_target(b"/registry-new\0");
        let mut moved = StubCtx {
            args: move_mount_args(mfd, b"\0", 0, b"/registry-new\0"),
            ret: None,
        };
        crate::mount_api::sys_move_mount(&mut moved);
        if !matches!(moved.ret, Some(r) if r.value == 0) {
            return TestResult::Fail("registered detached mount could not attach");
        }
        let mut legacy = StubCtx {
            args: mount_args_with_data(
                b"registry-source\0",
                b"/registry-old\0",
                b"registry-fixture\0",
                1,
                b"token=ok\0",
            ),
            ret: None,
        };
        crate::handlers::sys_mount_for_test(&mut legacy);
        if !matches!(legacy.ret, Some(r) if r.value == 0) || BUILDS.load(Ordering::Relaxed) != 2 {
            return TestResult::Fail("legacy and new mount did not use the same constructor");
        }
        for path in ["/registry-old", "/registry-new"] {
            if narf_filesystem::registry()
                .with_mount(path, |fs| fs.root().lookup("marker").is_some())
                != Some(true)
            {
                return TestResult::Fail("registered filesystem contents missing");
            }
        }
        if narf_filesystem::registry()
            .mount_flags_exact("/registry-old")
            .unwrap_or(0)
            & narf_filesystem::mnt_flags::READONLY
            == 0
        {
            return TestResult::Fail("registered mount lost its readonly flag");
        }
        TestResult::Pass
    })();
    let _ = unmount_for_test("/registry-old");
    let _ = unmount_for_test("/registry-new");
    crate::fd::detach(0x71_ee);
    result
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_registry_shared_by_legacy_and_fsopen
);

fn smoke_mount_registry_storage_discovery_and_missing_source() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_ef);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    let result = (|| {
        for name in [
            "fat", "vfat", "fat16", "fat32", "ext2", "ext3", "ext4", "btrfs", "squashfs", "exfat",
            "minix", "iso9660", "udf",
        ] {
            let c_name = alloc::format!("{name}\0");
            let mut open = StubCtx {
                args: SyscallArgs {
                    arg0: c_name.as_ptr() as u64,
                    ..Default::default()
                },
                ret: None,
            };
            crate::mount_api::sys_fsopen(&mut open);
            let fd = match open.ret {
                Some(r) if (r.value as i64) >= 0 => r.value,
                _ => return TestResult::Fail("storage type missing from fsopen registry"),
            };
            let mut create = StubCtx {
                args: SyscallArgs {
                    arg0: fd,
                    arg1: 6,
                    ..Default::default()
                },
                ret: None,
            };
            crate::mount_api::sys_fsconfig(&mut create);
            if !matches!(create.ret, Some(r) if r.value as i64 == -crate::errno::ENOENT) {
                return TestResult::Fail("fsconfig lost missing-device errno");
            }
            let mut legacy = StubCtx {
                args: mount_args(
                    b"/dev/no-registry-device\0",
                    b"/registry-missing\0",
                    c_name.as_bytes(),
                    0,
                ),
                ret: None,
            };
            crate::handlers::sys_mount_for_test(&mut legacy);
            if !matches!(legacy.ret, Some(r) if r.value as i64 == -crate::errno::ENOENT) {
                return TestResult::Fail("legacy mount disagrees on registered storage type");
            }
        }
        for name in ["not-a-filesystem", "9p", "virtiofs", "xfs"] {
            let c_name = alloc::format!("{name}\0");
            let mut open = StubCtx {
                args: SyscallArgs {
                    arg0: c_name.as_ptr() as u64,
                    ..Default::default()
                },
                ret: None,
            };
            crate::mount_api::sys_fsopen(&mut open);
            if !matches!(open.ret, Some(r) if r.value as i64 == -crate::errno::ENODEV) {
                return TestResult::Fail("unregistered filesystem advertised by fsopen");
            }
        }
        TestResult::Pass
    })();
    crate::fd::detach(0x71_ef);
    result
}
kernel_test_in!(
    "userspace/mount",
    smoke_mount_registry_storage_discovery_and_missing_source
);

// ── Smoke: devices open writable on a read-only mount ───────────────
// A device node opened for writing writes to the device, not the
// filesystem: Linux `do_dentry_open` takes mount write access only for
// `!special_file()`, and `sb_permission` refuses only S_ISREG/S_ISDIR/
// S_ISLNK. systemd runs its generators with `/dev` read-only, and the getty
// generator's `open("/dev/ttyS0", O_RDWR)` check failed with EROFS until
// this held, so no serial getty was ever generated.
fn smoke_open_device_rdwr_on_readonly_mount() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    set_task(0x71_f3);
    crate::fd::__test_reset();
    crate::handlers::__test_root_dir_reset();
    crate::handlers::clear_current_mount_namespace_for_test();
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    const O_RDWR: u64 = 2;
    const MS_RDONLY: u64 = 1;
    let open_rdwr = |path: &[u8]| {
        let mut op = StubCtx {
            args: SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: O_RDWR,
                ..Default::default()
            },
            ret: None,
        };
        crate::handlers::sys_openat(&mut op);
        op.ret.map(|r| r.value as i64)
    };
    let mut mnt = StubCtx {
        args: mount_args(b"devtmpfs\0", b"/ro-devfs\0", b"devtmpfs\0", MS_RDONLY),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut mnt);
    if !matches!(mnt.ret, Some(r) if r.value == 0) {
        return TestResult::Fail("mount -o ro devtmpfs failed");
    }
    let null = open_rdwr(b"/ro-devfs/null\0");
    let tty = open_rdwr(b"/ro-devfs/ttyS0\0");
    let _ = unmount_for_test("/ro-devfs");
    crate::fd::detach(0x71_f3);
    match (null, tty) {
        (Some(n), Some(t)) if n >= 0 && t >= 0 => TestResult::Pass,
        (Some(-30), _) => {
            TestResult::Fail("O_RDWR open of /dev/null on a read-only mount was EROFS")
        }
        _ => TestResult::Fail("O_RDWR open of a device on a read-only mount failed"),
    }
}
kernel_test_in!("userspace/mount", smoke_open_device_rdwr_on_readonly_mount);

// ── L3 (Refs #3177): pinned-walk smokes ────────────────────────────
//
// Resolution now starts at the process pins, not at the cwd/root
// strings, so a rename under a live cwd, a `..` out of a bind mount,
// and an `openat2` scope are all decided by dentry, not by spelling.
// Each smoke below fails on the string funnel and passes on the pins.

// Small StubCtx helpers for the L3 smokes. The `_kbuf` guard in each
// smoke keeps kernel `.rodata` / stack pointers readable as user
// buffers; these helpers run inside it.
const L3_AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
const L3_O_PATH: u64 = 0o10000000;
const L3_O_CREAT: u64 = 0o100;
const L3_O_WRONLY: u64 = 0o1;

fn l3_open(path: &[u8], flags: u64) -> i64 {
    let mut op = StubCtx {
        args: SyscallArgs {
            arg0: L3_AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: flags,
            arg3: 0o644,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_openat(&mut op);
    op.ret.map(|r| r.value as i64).unwrap_or(-1)
}

fn l3_create(path: &[u8]) -> i64 {
    l3_open(path, L3_O_CREAT | L3_O_WRONLY)
}

fn l3_mkdir(path: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: 0o755,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_mkdir(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_symlink(target: &[u8], link: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: target.as_ptr() as u64,
            arg1: link.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_symlink(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_rename(old: &[u8], new: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: old.as_ptr() as u64,
            arg1: new.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_rename(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_chdir(path: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_chdir(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_chroot(path: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: path_args(path),
        ret: None,
    };
    crate::handlers::sys_chroot_for_test(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_mount_tmpfs(target: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: mount_args(b"tmpfs\0", target, b"tmpfs\0", 0),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

fn l3_bind(source: &[u8], target: &[u8]) -> bool {
    const MS_BIND: u64 = 0x1000;
    let mut ctx = StubCtx {
        args: mount_args(source, target, b"none\0", MS_BIND),
        ret: None,
    };
    crate::handlers::sys_mount_for_test(&mut ctx);
    matches!(ctx.ret, Some(r) if r.value == 0)
}

/// `openat2(dirfd, path, resolve)` through the syscall handler.
/// Returns the raw return value: a small fd on success, the negated
/// errno (`-EXDEV` = -18) on a scope refusal, as Linux returns it.
fn l3_openat2(dirfd: u64, path: &[u8], resolve: u64) -> u64 {
    let mut how = [0u8; 24];
    how[16..24].copy_from_slice(&resolve.to_ne_bytes());
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: dirfd,
            arg1: path.as_ptr() as u64,
            arg2: how.as_ptr() as u64,
            arg3: 24,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_openat2(&mut ctx);
    ctx.ret.map(|r| r.value).unwrap_or(u64::MAX)
}

// ── Smoke L3a: rename under a live cwd ─────────────────────────────
// chdir into a directory, rename that directory from its parent, then
// open a file relative to the cwd. The string funnel joins the STALE
// cwd string (`/l3a/sub`) and ENOENTs; the pinned walk starts at the
// cwd dentry, which the rename moved, and resolves to `/l3a/renamed/f`.
fn smoke_l3_rename_under_cwd() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_10;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let _ = unmount_for_test("/l3a");
    if !l3_mount_tmpfs(b"/l3a\0") {
        return TestResult::Fail("preliminary mount /l3a failed");
    }
    let ok = l3_mkdir(b"/l3a/sub\0")
        && l3_create(b"/l3a/sub/f\0") >= 0
        && l3_chdir(b"/l3a/sub\0")
        && l3_rename(b"/l3a/sub\0", b"/l3a/renamed\0");
    if !ok {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/l3a");
        return TestResult::Fail("fixture setup (mkdir/create/chdir/rename) failed");
    }
    let resolved = crate::handlers::resolve_from_pin(task, "f");
    let opened = l3_open(b"f\0", 0);

    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/l3a");

    if resolved == "/l3a/renamed/f" && opened >= 0 {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "relative open after renaming the cwd must follow the dentry to /l3a/renamed/f",
        )
    }
}
kernel_test_in!("userspace/mount", smoke_l3_rename_under_cwd);

// ── Smoke L3b: `..` at the chroot root stays at `/` ────────────────
// A chrooted task's `..` from the root is a no-op in the walk: the
// parent chain is empty at the pinned root, so `/../marker` lands on
// the jail's marker, never above it.
fn smoke_l3_dotdot_at_chroot_root() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_11;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let _ = unmount_for_test("/jail3");
    if !l3_mount_tmpfs(b"/jail3\0") {
        return TestResult::Fail("preliminary mount /jail3 failed");
    }
    let ok = l3_create(b"/jail3/marker\0") >= 0 && l3_chroot(b"/jail3\0") && l3_chdir(b"/\0");
    if !ok {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/jail3");
        return TestResult::Fail("fixture setup (create/chroot/chdir) failed");
    }
    let resolved = crate::handlers::resolve_from_pin(task, "/../marker");
    let opened = l3_open(b"/../marker\0", 0);

    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/jail3");

    if resolved == "/jail3/marker" && opened >= 0 {
        TestResult::Pass
    } else {
        TestResult::Fail("`..` at the chroot root must stay inside the jail at /jail3/marker")
    }
}
kernel_test_in!("userspace/mount", smoke_l3_dotdot_at_chroot_root);

// ── Smoke L3c: `..` out of a submount after renaming its parent ────
// Bind-mount a directory, chdir into the mount, then rename the
// directory that CONTAINS the mountpoint. Lexical collapse of the cwd
// string (`/base/outer/mnt/..` -> `/base/outer`) names a directory
// that no longer exists; the pinned walk pops the parent chain to the
// renamed parent dentry and lands on `/base/renamed/marker`.
fn smoke_l3_dotdot_out_of_submount() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_12;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let _ = unmount_for_test("/base/renamed/mnt");
    let _ = unmount_for_test("/base");
    if !l3_mount_tmpfs(b"/base\0") {
        return TestResult::Fail("preliminary mount /base failed");
    }
    let ok = l3_mkdir(b"/base/outer\0")
        && l3_mkdir(b"/base/outer/src\0")
        && l3_mkdir(b"/base/outer/mnt\0")
        && l3_create(b"/base/outer/marker\0") >= 0
        && l3_bind(b"/base/outer/src\0", b"/base/outer/mnt\0")
        && l3_chdir(b"/base/outer/mnt\0")
        && l3_rename(b"/base/outer\0", b"/base/renamed\0");
    if !ok {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/base/renamed/mnt");
        let _ = unmount_for_test("/base");
        return TestResult::Fail("fixture setup (mkdir/bind/chdir/rename) failed");
    }
    let resolved = crate::handlers::resolve_from_pin(task, "../marker");
    let opened = l3_open(b"../marker\0", 0);

    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/base/renamed/mnt");
    let _ = unmount_for_test("/base");

    if resolved == "/base/renamed/marker" && opened >= 0 {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "`..` out of a submount must land in the renamed parent at /base/renamed/marker",
        )
    }
}
kernel_test_in!("userspace/mount", smoke_l3_dotdot_out_of_submount);

// ── Smoke L3d: openat2 scopes against a pinned root ────────────────
// RESOLVE_NO_XDEV refuses a crossing into a submount (the string
// funnel measured from the path's covering mount and allowed it);
// RESOLVE_BENEATH refuses a symlink escape; RESOLVE_IN_ROOT keeps a
// `..` inside the scope root. The NO_XDEV control opens on the same
// mount. Refusals are -EXDEV, the negated errno Linux returns.
fn smoke_l3_openat2_scopes() -> TestResult {
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const EXDEV: u64 = (-18i64) as u64;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_13;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let _ = unmount_for_test("/p4/sub");
    let _ = unmount_for_test("/p4");
    if !l3_mount_tmpfs(b"/p4\0") {
        return TestResult::Fail("preliminary mount /p4 failed");
    }
    let ok = l3_create(b"/p4/f\0") >= 0
        && l3_mkdir(b"/p4/sub\0")
        && l3_mount_tmpfs(b"/p4/sub\0")
        && l3_create(b"/p4/sub/f\0") >= 0
        && l3_symlink(b"/etc/passwd\0", b"/p4/esc\0");
    if !ok {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/p4/sub");
        let _ = unmount_for_test("/p4");
        return TestResult::Fail("fixture setup (create/mkdir/mount/symlink) failed");
    }
    let dirfd = l3_open(b"/p4\0", L3_O_PATH);
    if dirfd < 0 {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/p4/sub");
        let _ = unmount_for_test("/p4");
        return TestResult::Fail("open(/p4, O_PATH) as dirfd failed");
    }
    let dirfd = dirfd as u64;
    let xdev = l3_openat2(dirfd, b"sub/f\0", RESOLVE_NO_XDEV);
    let same = l3_openat2(dirfd, b"f\0", RESOLVE_NO_XDEV);
    let esc = l3_openat2(dirfd, b"esc\0", RESOLVE_BENEATH);
    // IN_ROOT makes the dirfd the root, so `..` clamps there and
    // `../f` names the file inside it (`../p4/f` would name
    // `/p4/p4/f`, on Linux too).
    let inroot = l3_openat2(dirfd, b"../f\0", RESOLVE_IN_ROOT);

    crate::fd::detach(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let _ = unmount_for_test("/p4/sub");
    let _ = unmount_for_test("/p4");

    if xdev != EXDEV {
        TestResult::Fail("openat2 RESOLVE_NO_XDEV must refuse the submount with EXDEV")
    } else if (same as i64) < 0 {
        TestResult::Fail("openat2 RESOLVE_NO_XDEV must open a file on the dirfd's own mount")
    } else if esc != EXDEV {
        TestResult::Fail("openat2 RESOLVE_BENEATH must refuse an absolute symlink with EXDEV")
    } else if (inroot as i64) < 0 {
        TestResult::Fail("openat2 RESOLVE_IN_ROOT must keep `..` inside the dirfd")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("userspace/mount", smoke_l3_openat2_scopes);

/// `readlinkat(dirfd, path, buf, len)`: the target bytes, `None` on error.
fn l3_readlinkat<'b>(dirfd: u64, path: &[u8], buf: &'b mut [u8]) -> Option<&'b [u8]> {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: dirfd,
            arg1: path.as_ptr() as u64,
            arg2: buf.as_mut_ptr() as u64,
            arg3: buf.len() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_readlinkat(&mut ctx);
    let n = ctx.ret.map(|r| r.user_rax() as i64).unwrap_or(-1);
    usize::try_from(n).ok().map(|n| &buf[..n])
}

/// `fstatat(AT_FDCWD, path, &st, flags)` → `st_mode`, `None` on error.
fn l3_stat_mode(path: &[u8], flags: u64) -> Option<u32> {
    let mut st = crate::handlers::linux_compat::Stat::default();
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: L3_AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: &mut st as *mut _ as u64,
            arg3: flags,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_newfstatat_linux(&mut ctx);
    matches!(ctx.ret, Some(r) if r.user_rax() == 0).then_some(st.st_mode)
}

fn l3_unlink(path: &[u8]) -> bool {
    let mut ctx = StubCtx {
        args: path_args(path),
        ret: None,
    };
    crate::handlers::sys_unlink(&mut ctx);
    matches!(ctx.ret, Some(r) if r.user_rax() == 0)
}

/// `getcwd` into `buf`: the path up to its NUL.
fn l3_getcwd(buf: &mut [u8]) -> &[u8] {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: buf.as_mut_ptr() as u64,
            arg1: buf.len() as u64,
            ..Default::default()
        },
        ret: None,
    };
    crate::handlers::sys_getcwd(&mut ctx);
    let end = buf.iter().position(|&b| b == 0).unwrap_or(0);
    &buf[..end]
}

// ── Smoke L3e: the final symlink is the syscall's to follow ────────
// Linux looks a final link up WITHOUT `LOOKUP_FOLLOW` for readlinkat,
// unlinkat, rename and `fstatat(AT_SYMLINK_NOFOLLOW)`. The pinned funnel
// followed every final link, so readlink saw the target (systemd: every
// unit alias "Failed to read symlink ... No such file or directory", no
// display-manager.service, `unmerged-usr:unmerged-bin:var-run-bad`),
// lstat stat'ed it, and unlink / rename acted on it. The readlink
// smokes never caught it: with no `/` mount they take the string
// fallback. This one runs under a `/` mount, so the pinned walk is the
// one that answers. chdir still follows: getcwd names the target dir.
fn smoke_l3_final_symlink_not_followed() -> TestResult {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const S_IFMT: u32 = 0o170000;
    const S_IFLNK: u32 = 0o120000;
    const S_IFREG: u32 = 0o100000;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_14;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();

    let cleanup = || {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let _ = unmount_for_test("/l3s");
    };
    let _ = unmount_for_test("/l3s");
    if !l3_mount_tmpfs(b"/l3s\0") {
        return TestResult::Fail("preliminary mount /l3s failed");
    }
    let ok = l3_create(b"/l3s/target\0") >= 0
        && l3_mkdir(b"/l3s/d\0")
        && l3_symlink(b"target\0", b"/l3s/rel\0")
        && l3_symlink(b"/l3s/target\0", b"/l3s/abs\0")
        && l3_symlink(b"d\0", b"/l3s/dl\0")
        && l3_symlink(b"target\0", b"/l3s/gone\0");
    if !ok {
        cleanup();
        return TestResult::Fail("fixture setup (create/mkdir/symlink) failed");
    }
    let is_type = |path: &[u8], flags: u64, kind: u32| {
        l3_stat_mode(path, flags).is_some_and(|mode| mode & S_IFMT == kind)
    };
    let verdict = (|| -> Result<(), &'static str> {
        if crate::handlers::resolve_from_pin_dentry(task, "/l3s", false).is_none() {
            return Err(
                "no pinned walk (no `/` mount?): this smoke would test the string fallback",
            );
        }
        if crate::handlers::resolve_from_pin(task, "/l3s/rel") != "/l3s/rel" {
            return Err("the funnel followed the final link /l3s/rel");
        }
        let mut buf = [0u8; 64];
        if l3_readlinkat(L3_AT_FDCWD, b"/l3s/rel\0", &mut buf) != Some(&b"target"[..]) {
            return Err("readlink(/l3s/rel) must return the relative target `target`");
        }
        if l3_readlinkat(L3_AT_FDCWD, b"/l3s/dl\0", &mut buf) != Some(&b"d"[..]) {
            return Err("readlink of a link to a directory must return `d`, not EINVAL");
        }
        let dirfd = l3_open(b"/l3s\0", L3_O_PATH);
        if dirfd < 0 {
            return Err("open(/l3s, O_PATH) as dirfd failed");
        }
        if l3_readlinkat(dirfd as u64, b"abs\0", &mut buf) != Some(&b"/l3s/target"[..]) {
            return Err(
                "readlinkat(dirfd, abs) must return `/l3s/target` (systemd's unit-alias read)",
            );
        }
        if !is_type(b"/l3s/rel\0", AT_SYMLINK_NOFOLLOW, S_IFLNK) {
            return Err("fstatat(AT_SYMLINK_NOFOLLOW) on a link must report S_IFLNK");
        }
        if !is_type(b"/l3s/rel\0", 0, S_IFREG) {
            return Err("fstatat without AT_SYMLINK_NOFOLLOW must still follow to the file");
        }
        if !l3_unlink(b"/l3s/gone\0") {
            return Err("unlink of a link failed");
        }
        if l3_stat_mode(b"/l3s/gone\0", AT_SYMLINK_NOFOLLOW).is_some() {
            return Err("unlink must remove the link itself");
        }
        if !is_type(b"/l3s/target\0", 0, S_IFREG) {
            return Err("unlink of a link removed its target");
        }
        if !l3_rename(b"/l3s/abs\0", b"/l3s/abs2\0") {
            return Err("rename of a link failed");
        }
        if l3_readlinkat(L3_AT_FDCWD, b"/l3s/abs2\0", &mut buf) != Some(&b"/l3s/target"[..])
            || !is_type(b"/l3s/target\0", 0, S_IFREG)
        {
            return Err("rename must move the link, leaving its target in place");
        }
        if !l3_chdir(b"/l3s/dl\0") {
            return Err("chdir through a link to a directory failed");
        }
        if l3_getcwd(&mut buf) != b"/l3s/d" {
            return Err("getcwd after chdir(link) must name the target directory /l3s/d");
        }
        Ok(())
    })();
    cleanup();
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("userspace/mount", smoke_l3_final_symlink_not_followed);

// ── Smoke L3f: a name under `/` renders with one slash ─────────────
// The root renders as "/", and the pinned funnel appended "/" + name to
// it: a walk that stops at `/` (a leaf there, or a first component the
// root filesystem lacks, as under a mount with no mountpoint directory)
// came back as `//name/...`. The string resolvers match mounts by
// prefix, so `//p/x` missed the mount at `/p` and create, unlink,
// rename and chdir under it failed ENOENT.
fn smoke_l3_render_under_root_single_slash() -> TestResult {
    let task: u64 = 0x71_15;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let verdict = if crate::handlers::resolve_from_pin_dentry(task, "/", false).is_none() {
        Err("no pinned walk (no `/` mount?): this smoke would test the string fallback")
    } else if crate::handlers::resolve_from_pin(task, "/l3f-absent/x") != "/l3f-absent/x" {
        Err("a missing first component under `/` must render `/l3f-absent/x`, not `//l3f-absent/x`")
    } else if crate::handlers::resolve_from_pin_user(task, "/l3f-absent") != "/l3f-absent" {
        Err("the user view of a missing name under `/` must render `/l3f-absent`")
    } else {
        Ok(())
    };
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("userspace/mount", smoke_l3_render_under_root_single_slash);

// ── Smoke L3g: a dirfd inside a chroot is re-rooted once ───────────
// `resolve_at_path` anchors a relative name on the directory the pinned
// walk reaches, rendered in host coordinates, and its callers re-root what
// it returns. Returned as rendered, a chrooted task's `*at` calls looked
// under the root twice (`/mnt/mnt/etc/x`) and failed ENOENT. A native boot
// runs PID 1 chrooted at `/mnt`, a bind of the root filesystem: systemd
// could read no unit alias, so it reached graphical.target with no
// display manager and no journald. Smoke L3e missed it: it has no chroot.

/// An `*at` handler with up to five arguments → what userspace sees in rax.
fn l3_at(handler: fn(&mut dyn TrapContext), args: [u64; 5]) -> i64 {
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: args[0],
            arg1: args[1],
            arg2: args[2],
            arg3: args[3],
            arg4: args[4],
            ..Default::default()
        },
        ret: None,
    };
    handler(&mut ctx);
    ctx.ret.map(|r| r.user_rax() as i64).unwrap_or(i64::MIN)
}

/// Every `*at` shape through a dirfd on `/etc`, from inside `root`.
fn l3_dirfd_in_chroot(task: u64, root: &[u8]) -> Result<(), &'static str> {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_REMOVEDIR: u64 = 0x200;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    let name = |path: &'static [u8]| path.as_ptr() as u64;
    if !l3_chroot(root) || !l3_chdir(b"/\0") {
        return Err("chroot + chdir(/) failed");
    }
    if crate::handlers::resolve_from_pin_dentry(task, "/etc", false).is_none() {
        return Err("no pinned walk (no `/` mount?): this smoke would test the string fallback");
    }
    let opened = l3_open(b"/etc\0", L3_O_PATH);
    let Ok(dirfd) = u64::try_from(opened) else {
        return Err("open(/etc, O_PATH) inside the chroot failed");
    };
    let mut buf = [0u8; 64];
    if l3_readlinkat(dirfd, b"alias\0", &mut buf) != Some(&b"unit"[..]) {
        return Err("readlinkat(dirfd, alias) must read the link (systemd's unit aliases)");
    }
    if l3_at(
        crate::handlers::sys_openat,
        [dirfd, name(b"unit\0"), 0, 0, 0],
    ) < 0
    {
        return Err("openat(dirfd, unit) must open the file");
    }
    if l3_at(
        crate::handlers::sys_openat,
        [dirfd, name(b"new\0"), L3_O_CREAT | L3_O_WRONLY, 0o644, 0],
    ) < 0
    {
        return Err("openat(dirfd, new, O_CREAT) must create (systemd's /etc/machine-id)");
    }
    let mut st = crate::handlers::linux_compat::Stat::default();
    if l3_at(
        crate::handlers::sys_newfstatat_linux,
        [
            dirfd,
            name(b"alias\0"),
            &mut st as *mut _ as u64,
            AT_SYMLINK_NOFOLLOW,
            0,
        ],
    ) != 0
    {
        return Err("fstatat(dirfd, alias) must find the link");
    }
    if l3_at(
        crate::handlers::sys_renameat,
        [dirfd, name(b"new\0"), dirfd, name(b"moved\0"), 0],
    ) != 0
        || l3_stat_mode(b"/etc/moved\0", 0).is_none()
    {
        return Err("renameat(dirfd, new, dirfd, moved) must rename inside the root");
    }
    if l3_at(
        crate::handlers::sys_unlinkat,
        [dirfd, name(b"moved\0"), 0, 0, 0],
    ) != 0
        || l3_stat_mode(b"/etc/moved\0", 0).is_some()
    {
        return Err("unlinkat(dirfd, moved) must remove the file");
    }
    if l3_at(
        crate::handlers::sys_mkdirat,
        [dirfd, name(b"sub\0"), 0o755, 0, 0],
    ) != 0
        || l3_stat_mode(b"/etc/sub\0", 0).is_none()
    {
        return Err("mkdirat(dirfd, sub) must create inside the root");
    }
    if l3_at(
        crate::handlers::sys_unlinkat,
        [dirfd, name(b"sub\0"), AT_REMOVEDIR, 0, 0],
    ) != 0
    {
        return Err("unlinkat(dirfd, sub, AT_REMOVEDIR) must remove the directory");
    }
    // `openat2` strips the scope root from the joined path, so it must
    // compare the two in the same view.
    for (path, resolve, message) in [
        (
            &b"unit\0"[..],
            RESOLVE_IN_ROOT,
            "openat2(dirfd, unit, RESOLVE_IN_ROOT) must open the file",
        ),
        (
            &b"/unit\0"[..],
            RESOLVE_IN_ROOT,
            "openat2(dirfd, /unit, RESOLVE_IN_ROOT) must start at the dirfd",
        ),
        (
            &b"../../unit\0"[..],
            RESOLVE_IN_ROOT,
            "openat2(dirfd, ../../unit, RESOLVE_IN_ROOT) must clamp at the dirfd",
        ),
        (
            &b"unit\0"[..],
            RESOLVE_BENEATH,
            "openat2(dirfd, unit, RESOLVE_BENEATH) must open the file",
        ),
    ] {
        let how = [0u64, 0, resolve];
        if l3_at(
            crate::handlers::sys_openat2,
            [dirfd, path.as_ptr() as u64, how.as_ptr() as u64, 24, 0],
        ) < 0
        {
            return Err(message);
        }
    }
    Ok(())
}

fn smoke_l3_dirfd_in_chroot() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task: u64 = 0x71_17;
    set_task(task);
    crate::handlers::__test_root_dir_reset();
    crate::handlers::__test_cwd_reset();
    let reset = || {
        crate::fd::detach(task);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
    };
    let cleanup = || {
        reset();
        let _ = unmount_for_test("/l3g/mnt");
        let _ = unmount_for_test("/l3g");
    };
    cleanup();
    if !l3_mount_tmpfs(b"/l3g\0") {
        return TestResult::Fail("preliminary mount /l3g failed");
    }
    // `/l3g/mnt` is a bind of `/l3g`, as `/mnt` is of `/` on a native boot.
    if !(l3_mkdir(b"/l3g/mnt\0")
        && l3_mkdir(b"/l3g/etc\0")
        && l3_create(b"/l3g/etc/unit\0") >= 0
        && l3_symlink(b"unit\0", b"/l3g/etc/alias\0")
        && l3_bind(b"/l3g\0", b"/l3g/mnt\0"))
    {
        cleanup();
        return TestResult::Fail("fixture setup (mkdir/create/symlink/bind) failed");
    }
    // The root at a mount of its own, then at the bind a native boot uses.
    let mut verdict = l3_dirfd_in_chroot(task, b"/l3g\0");
    reset();
    if verdict.is_ok() {
        verdict = l3_dirfd_in_chroot(task, b"/l3g/mnt\0");
    }
    cleanup();
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("userspace/mount", smoke_l3_dirfd_in_chroot);
