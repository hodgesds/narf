// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Subsystem smokes for `narf-filesystem`.
//!
//! Migrated from `narf-verification`. Tests register under the
//! `filesystem` subsystem.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

// Tiny CPIO newc archive with a single file "hello" containing "world".
// Hand-built so the test has zero dependency on a host cpio tool;
// see filesystem/src/lib.rs for the on-the-wire format.
static SMOKE_INITRAMFS: &[u8] = b"\
070701\
00000001\
000081A4\
00000000\
00000000\
00000001\
00000064\
00000005\
00000000\
00000000\
00000000\
00000000\
00000006\
00000000\
hello\0\
world\0\0\0\
070701\
00000000\
00000000\
00000000\
00000000\
00000001\
00000000\
00000000\
00000000\
00000000\
00000000\
00000000\
0000000B\
00000000\
TRAILER!!!\0\0\0\0";

fn smoke_fs_initramfs_mount_and_stat() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, resolve, FileType, Initramfs};

    let fs = match Initramfs::from_cpio("smoke-fs-stat", SMOKE_INITRAMFS) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("CPIO parse failed at fixture build"),
    };

    let authority = bootstrap_mount_authority();
    let _handle = match registry().mount(&authority, "/smoke-stat", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() refused a live authority"),
    };

    let stat_opt = registry()
        .with_mount("/smoke-stat", |fs| {
            let root = fs.root();
            let file = resolve(root, "hello").ok()?;
            Some(file.stat())
        })
        .flatten();

    let stat = match stat_opt {
        Some(s) => s,
        None => return TestResult::Fail("resolve(hello) failed inside mounted FS"),
    };
    if stat.size != 5 {
        return TestResult::Fail("stat.size != 5");
    }
    if stat.mode.file_type != FileType::File {
        return TestResult::Fail("stat reported non-File type");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_initramfs_mount_and_stat);

fn smoke_fs_initramfs_read() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, resolve, Initramfs};
    use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static GOT_LEN: AtomicUsize = AtomicUsize::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    GOT_LEN.store(0, Ordering::Relaxed);

    let fs = match Initramfs::from_cpio("smoke-fs-read", SMOKE_INITRAMFS) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("CPIO parse failed at fixture build"),
    };
    let authority = bootstrap_mount_authority();
    let _handle = match registry().mount(&authority, "/smoke-read", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() refused a live authority"),
    };

    let file = match registry()
        .with_mount("/smoke-read", |fs| resolve(fs.root(), "hello").ok())
        .flatten()
    {
        Some(f) => f,
        None => return TestResult::Fail("resolve(hello) returned None"),
    };

    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut buf = [0u8; 16];
        let n = match file.read(0, &mut buf).await {
            Ok(n) => n,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        GOT_LEN.store(n, Ordering::Relaxed);
        if n != 5 {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        if &buf[..5] == b"world" {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(2, Ordering::Relaxed);
        }
    });
    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("read returned wrong bytes"),
        3 => TestResult::Fail("read short or errored"),
        _ => TestResult::Fail("read task never ran"),
    }
}
kernel_test_in!("filesystem", smoke_fs_initramfs_read);

/// Page-cache generation (#681): an initramfs file's bytes are a
/// slice of the immutable boot archive, so every lookup must report
/// the same constant generation and a backing identity anchored on
/// the archive span itself (each lookup rebuilds the node object,
/// so an object-address identity would never repeat — the #679
/// trap). Two lookups agreeing is what lets retained pages be
/// reserved across opens.
fn smoke_fs_initramfs_cache_generation_stable() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, resolve, Initramfs};

    let fs = match Initramfs::from_cpio("smoke-fs-gen", SMOKE_INITRAMFS) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("CPIO parse failed at fixture build"),
    };
    let authority = bootstrap_mount_authority();
    let _handle = match registry().mount(&authority, "/smoke-gen", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() refused a live authority"),
    };

    let pair = registry()
        .with_mount("/smoke-gen", |fs| {
            let root = fs.root();
            let first = resolve(root.clone(), "hello").ok()?;
            let second = resolve(root, "hello").ok()?;
            Some((
                first.mmap_cache_generation(),
                first.mmap_backing_identity(),
                second.mmap_cache_generation(),
                second.mmap_backing_identity(),
            ))
        })
        .flatten();
    let (g1, id1, g2, id2) = match pair {
        Some(p) => p,
        None => return TestResult::Fail("resolve(hello) failed inside mounted FS"),
    };
    if g1.is_none() {
        return TestResult::Fail("initramfs file reports no cache generation");
    }
    if g1 != g2 {
        return TestResult::Fail("two lookups disagree on the generation");
    }
    if id1 != id2 || id1 == 0 {
        return TestResult::Fail("two lookups disagree on the backing identity");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_initramfs_cache_generation_stable);

fn smoke_fs_lookup_missing() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, resolve, FsError, Initramfs};

    let fs = match Initramfs::from_cpio("smoke-fs-miss", SMOKE_INITRAMFS) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("CPIO parse failed at fixture build"),
    };
    let authority = bootstrap_mount_authority();
    let _handle = match registry().mount(&authority, "/smoke-miss", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() refused a live authority"),
    };

    let res = registry().with_mount("/smoke-miss", |fs| resolve(fs.root(), "does-not-exist"));
    match res {
        Some(Err(FsError::NotFound)) => TestResult::Pass,
        Some(Err(_)) => TestResult::Fail("wrong error for missing file"),
        Some(Ok(_)) => TestResult::Fail("missing file resolved to a node"),
        None => TestResult::Fail("with_mount couldn't find the mount we just made"),
    }
}
kernel_test_in!("filesystem", smoke_fs_lookup_missing);

fn smoke_fs_mount_revoked_authority() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, FsError, Initramfs};

    let fs = match Initramfs::from_cpio("smoke-fs-rev", SMOKE_INITRAMFS) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("CPIO parse failed at fixture build"),
    };
    let authority = bootstrap_mount_authority();
    authority.revoke();
    match registry().mount(&authority, "/smoke-rev", fs) {
        Err(FsError::PermissionDenied) => TestResult::Pass,
        Err(_) => TestResult::Fail("revoked authority returned wrong FsError"),
        Ok(_) => TestResult::Fail("mount() accepted a revoked authority"),
    }
}
kernel_test_in!("filesystem", smoke_fs_mount_revoked_authority);

fn smoke_fs_fuse_opcode_constants() -> TestResult {
    use crate::{FuseOpcode, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION};
    if FuseOpcode::Lookup as u32 != 1 {
        return TestResult::Fail("FuseOpcode::Lookup drifted from UAPI");
    }
    if FuseOpcode::Init as u32 != 26 {
        return TestResult::Fail("FuseOpcode::Init drifted from UAPI");
    }
    if FuseOpcode::ReadDir as u32 != 28 {
        return TestResult::Fail("FuseOpcode::ReadDir drifted from UAPI");
    }
    if FuseOpcode::Ioctl as u32 != 39 || FuseOpcode::Tmpfile as u32 != 51 {
        return TestResult::Fail("newer FuseOpcode values drifted from UAPI");
    }
    if FUSE_KERNEL_VERSION != 7 || FUSE_KERNEL_MINOR_VERSION != 45 {
        return TestResult::Fail("FUSE protocol version mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_opcode_constants);

fn smoke_fs_page_cache_dirty_drain() -> TestResult {
    use crate::{CacheFolio, PageCache, PageKey};

    let pc = PageCache::new();
    let k = PageKey {
        fs_id: 1,
        inode: 2,
        page_off: 0,
    };

    if pc.lookup_folio(k).is_some() {
        return TestResult::Fail("empty cache should lookup None");
    }
    let folio = CacheFolio::alloc_zeroed().expect("test folio");
    pc.__insert_folio_for_test(k, folio);
    if pc.len() != 1 {
        return TestResult::Fail("insert did not grow cache");
    }

    if !pc.mark_dirty(k) {
        return TestResult::Fail("mark_dirty missed a live key");
    }
    let drained = pc.take_dirty(1, 2, 0, u64::MAX);
    if drained.len() != 1 || drained[0].0 != k {
        return TestResult::Fail("take_dirty did not return the marked page");
    }
    let again = pc.take_dirty(1, 2, 0, u64::MAX);
    if !again.is_empty() {
        return TestResult::Fail("second drain without new mark should be empty");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_page_cache_dirty_drain);

// ── Mount/path resolution + memfs/devfs handler tests (relocated from verification) ──

fn smoke_filesystem_resolve_absolute_picks_longest_prefix() -> TestResult {
    // Mount two FSes — one at `/test_pa` and one nested under
    // `/test_pa/sub`. `resolve_absolute("/test_pa/sub/x")` must
    // match the nested mount and hand the FS a relative path of
    // `x`, NOT `sub/x` against the outer FS.
    use crate::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FsFuture, FsInstance,
        MountPoint, Stat,
    };
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use narf_capabilities::{Cap, Grant};

    struct OuterFs;
    struct InnerFs;
    struct DummyDir;
    struct DummyFile;
    impl FileOps for DummyFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _o: u64, _b: &'a [u8]) -> FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async { Ok(0) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: crate::Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }
    }
    impl DirOps for DummyDir {
        fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
            Some(Arc::new(DummyFile))
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    impl FsInstance for OuterFs {
        fn root(&self) -> Arc<dyn DirOps> {
            Arc::new(DummyDir)
        }
        fn name(&self) -> &str {
            "outer"
        }
    }
    impl FsInstance for InnerFs {
        fn root(&self) -> Arc<dyn DirOps> {
            Arc::new(DummyDir)
        }
        fn name(&self) -> &str {
            "inner"
        }
    }

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    if registry().mount(&auth, "/test_pa", OuterFs).is_err() {
        return TestResult::Fail("outer mount failed");
    }
    if registry().mount(&auth, "/test_pa/sub", InnerFs).is_err() {
        return TestResult::Fail("inner mount failed");
    }

    // Path under outer mount.
    let outer = registry().resolve_absolute("/test_pa/x", |fs, rel| {
        (fs.name() == "outer", alloc::string::String::from(rel))
    });
    match outer {
        Some((true, ref s)) if s == "x" => {}
        _ => return TestResult::Fail("outer mount + relative path mismatch"),
    }

    // Path under inner mount — longest-prefix wins over outer.
    let inner = registry().resolve_absolute("/test_pa/sub/y", |fs, rel| {
        (fs.name() == "inner", alloc::string::String::from(rel))
    });
    match inner {
        Some((true, ref s)) if s == "y" => {}
        _ => return TestResult::Fail("inner mount didn't win on longer prefix"),
    }

    // Unmounted prefix behavior depends on whether a root mount
    // ("/") exists in the registry. `resolve_absolute` intentionally
    // special-cases the root mount as a fallback that matches every
    // absolute path (the doc-comment on resolve_absolute spells
    // this out: "Special-case "/" so the root mount always matches
    // as the fallback option"). So `/elsewhere/z` resolves to root
    // when root is mounted, returns None otherwise. Either is
    // correct; the test pinned only the no-root case and was flaky
    // depending on whether the initramfs-mount-at-boot initcall
    // had run before this test. Assert against the actual
    // invariant: when root is mounted, every path resolves; when
    // it isn't, paths not covered by another mount don't.
    let root_present = registry().list().iter().any(|p| p == "/");
    let elsewhere_resolved =
        registry().resolve_absolute("/elsewhere/z", |_, rel| alloc::string::String::from(rel));
    match (root_present, &elsewhere_resolved) {
        (true, Some(rel)) if rel == "elsewhere/z" => {}
        (true, _) => {
            return TestResult::Fail(
                "root mount present but /elsewhere/z didn't resolve to it with rel='elsewhere/z'",
            );
        }
        (false, None) => {}
        (false, Some(_)) => {
            return TestResult::Fail(
                "no root mount yet /elsewhere/z resolved — which mount caught it?",
            );
        }
    }

    // Empty path → None regardless of root.
    if registry().resolve_absolute("", |_, _| ()).is_some() {
        return TestResult::Fail("empty path should not resolve");
    }

    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_filesystem_resolve_absolute_picks_longest_prefix
);

fn smoke_filesystem_memfs_unlink_round_trip() -> TestResult {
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
        // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
        // single-threaded test poll; the RawWaker is not used after this scope.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    // Mount a MemFs at /test_unlink seeded with one file. The first
    // resolve_parent_absolute → unlink should succeed; the second
    // should hit NotFound (file already gone).
    use crate::{bootstrap_mount_authority, registry, FsError, MemFs, MountPoint};
    use narf_capabilities::{Cap, Grant};

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-unlink", &[("doomed", b"x")]);
    let mount_handle = match registry().mount(&auth, "/test_unlink", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    // Pre-condition: lookup confirms the file exists via the open
    // path (FileOps reachable through resolve_absolute).
    let pre = registry().resolve_absolute("/test_unlink/doomed", |fs, rel| {
        crate::resolve(fs.root(), rel).is_ok()
    });
    if pre != Some(true) {
        return TestResult::Fail("seeded file not findable pre-unlink");
    }

    // First unlink: success.
    let r1 = registry().resolve_parent_absolute("/test_unlink/doomed", |_fs, parent, leaf| {
        poll_once(parent.unlink(leaf))
    });
    if !matches!(r1, Some(Some(Ok(())))) {
        return TestResult::Fail("first unlink should succeed");
    }

    // Post-condition: lookup now misses.
    let post = registry().resolve_absolute("/test_unlink/doomed", |fs, rel| {
        crate::resolve(fs.root(), rel).is_ok()
    });
    if post != Some(false) {
        return TestResult::Fail("file still findable after unlink");
    }

    // Second unlink: NotFound.
    let r2 = registry().resolve_parent_absolute("/test_unlink/doomed", |_fs, parent, leaf| {
        poll_once(parent.unlink(leaf))
    });
    if !matches!(r2, Some(Some(Err(FsError::NotFound)))) {
        return TestResult::Fail("second unlink should report NotFound");
    }

    // Free the mount + FS so a long test sequence doesn't accumulate
    // FS state (the global registry has no GC and the kernel heap is
    // bounded).
    let _ = registry().unmount(&mount_handle, "/test_unlink");
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_memfs_unlink_round_trip);

/// A pathname AF_UNIX `bind()` materialises an S_IFSOCK inode in Linux;
/// NARF does the same via `DirOps::create_socket`. This exercises the
/// memfs (tmpfs) implementation directly: create a socket node, confirm it
/// `stat`s as `FileType::Socket` (so `[ -S ]`/`ls -l` see a socket, not a
/// regular file), and that it can be unlinked. Without the socket type,
/// wayland/dbus/shell probes of the bound socket path misread it.
fn smoke_filesystem_memfs_socket_node() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, MemFs, MountPoint};
    use narf_capabilities::{Cap, Grant};

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: the vtable's clone/wake/drop are all no-ops over a null
        // data pointer, so the RawWaker upholds the Waker contract trivially.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block and is
        // never moved after being pinned here.
        let fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
        match fut.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-socknode", &[]);
    let mount_handle = match registry().mount(&auth, "/test_socknode", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    // bind() side: create the socket inode.
    let created = registry().resolve_parent_absolute("/test_socknode/sock", |_fs, parent, leaf| {
        poll_once(parent.create_socket(leaf, 0o755))
    });
    if !matches!(created, Some(Some(Ok(_)))) {
        let _ = registry().unmount(&mount_handle, "/test_socknode");
        return TestResult::Fail("create_socket failed on memfs");
    }

    // stat() must report S_IFSOCK, not S_IFREG.
    let is_sock = registry().resolve_absolute("/test_socknode/sock", |fs, rel| {
        crate::resolve(fs.root(), rel)
            .map(|f| f.stat().mode.file_type == crate::FileType::Socket)
            .unwrap_or(false)
    });
    if is_sock != Some(true) {
        let _ = registry().unmount(&mount_handle, "/test_socknode");
        return TestResult::Fail("bound socket path did not stat as S_IFSOCK");
    }

    // unlink() removes the node (dbus/wayland unlink a stale socket path).
    let unl = registry().resolve_parent_absolute("/test_socknode/sock", |_fs, parent, leaf| {
        poll_once(parent.unlink(leaf))
    });
    if !matches!(unl, Some(Some(Ok(())))) {
        let _ = registry().unmount(&mount_handle, "/test_socknode");
        return TestResult::Fail("unlink of socket node failed");
    }

    let _ = registry().unmount(&mount_handle, "/test_socknode");
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_memfs_socket_node);

/// Shared no-op-waker poll driver for the FIFO smokes below — the FIFO
/// `read`/`write`/`mknod` futures resolve synchronously (VecDeque + atomics),
/// so a single poll to completion is enough.
fn fifo_poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VT)
    }
    static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: no-op vtable over a null data pointer — trivially valid.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` outlives this block and is never moved after pinning.
    let fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
    match fut.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// `mkfifo`/`mknod(S_IFIFO)` on tmpfs must create a real FIFO inode that
/// `stat`s as `FileType::Fifo` (S_IFIFO), NOT a regular file. A fresh mknod on
/// a not-yet-existing path must SUCCEED — this is the systemd
/// `systemd-initctl.socket` "Failed to open FIFO '/run/initctl': File exists"
/// regression (the FIFO was previously created as a plain file, so the later
/// open-as-FIFO mismatched).
fn smoke_filesystem_fifo_mknod_stat() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, FileType, MemFs, MountPoint};
    use narf_capabilities::{Cap, Grant};

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-fifo-mknod", &[]);
    let mount_handle = match registry().mount(&auth, "/test_fifo_mknod", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    // Fresh mknod(S_IFIFO) on a non-existent path SUCCEEDS.
    let created = registry().resolve_parent_absolute("/test_fifo_mknod/f", |_fs, parent, leaf| {
        fifo_poll_once(parent.mknod(leaf, FileType::Fifo, 0))
    });
    if !matches!(created, Some(Some(Ok(_)))) {
        let _ = registry().unmount(&mount_handle, "/test_fifo_mknod");
        return TestResult::Fail("fresh mknod(S_IFIFO) did not succeed");
    }

    // stat() reports S_IFIFO, not S_IFREG.
    let is_fifo = registry().resolve_absolute("/test_fifo_mknod/f", |fs, rel| {
        crate::resolve(fs.root(), rel)
            .map(|f| f.stat().mode.file_type == FileType::Fifo)
            .unwrap_or(false)
    });

    let _ = registry().unmount(&mount_handle, "/test_fifo_mknod");
    if is_fifo != Some(true) {
        return TestResult::Fail("FIFO path did not stat as S_IFIFO");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_mknod_stat);

/// systemd `systemd-initctl.socket` full "File exists" regression. systemd's
/// `fifo_address_create()` `mkfifo`s `/run/initctl`, tolerates EEXIST if the
/// node is already there, then `open()`s + `fstat()`s it and REQUIRES
/// `S_ISFIFO(st_mode)`. So a re-`mknod(S_IFIFO)` on an existing FIFO must
/// report the "already exists" error (the syscall layer's -EEXIST) WITHOUT
/// clobbering the node, and the path must still `stat` as a FIFO — else
/// systemd surfaces the tolerated EEXIST as a fatal "Failed to listen".
fn smoke_filesystem_fifo_mknod_eexist_keeps_fifo() -> TestResult {
    use crate::{
        bootstrap_mount_authority, registry, FileOps, FileType, FsError, MemFs, MountPoint,
    };
    use narf_capabilities::{Cap, Grant};

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-fifo-eexist", &[]);
    let mount_handle = match registry().mount(&auth, "/test_fifo_eexist", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    let finish = |r: TestResult| {
        let _ = registry().unmount(&mount_handle, "/test_fifo_eexist");
        r
    };

    // First mknod(S_IFIFO) creates the node.
    let created = registry()
        .resolve_parent_absolute("/test_fifo_eexist/initctl", |_fs, parent, leaf| {
            fifo_poll_once(parent.mknod(leaf, FileType::Fifo, 0))
        });
    if !matches!(created, Some(Some(Ok(_)))) {
        return finish(TestResult::Fail("fresh mknod(S_IFIFO) did not succeed"));
    }

    // A SECOND mknod on the same path must fail "already exists" — memfs
    // reports `Busy`, which the syscall layer maps to -EEXIST — and must NOT
    // replace the FIFO with a fresh node.
    let again = registry()
        .resolve_parent_absolute("/test_fifo_eexist/initctl", |_fs, parent, leaf| {
            fifo_poll_once(parent.mknod(leaf, FileType::Fifo, 0))
        });
    if !matches!(again, Some(Some(Err(FsError::Busy)))) {
        return finish(TestResult::Fail(
            "re-mknod of existing FIFO did not report EEXIST",
        ));
    }

    // After the tolerated EEXIST the path must still stat as a FIFO so
    // systemd's `S_ISFIFO(st_mode)` check passes and it opens the fd.
    let is_fifo = registry().resolve_absolute("/test_fifo_eexist/initctl", |fs, rel| {
        crate::resolve(fs.root(), rel)
            .map(|f| f.stat().mode.file_type == FileType::Fifo)
            .unwrap_or(false)
    });
    if is_fifo != Some(true) {
        return finish(TestResult::Fail(
            "FIFO path did not stat as S_IFIFO after EEXIST",
        ));
    }

    // The open systemd does is O_RDWR|O_NONBLOCK: a read+write handle pair on
    // the shared buffer must be usable without blocking (both directions
    // rendezvous on one node).
    let shared = registry().resolve_absolute("/test_fifo_eexist/initctl", |fs, rel| {
        crate::resolve(fs.root(), rel)
            .ok()
            .and_then(|f| f.fifo_shared())
    });
    let shared = match shared {
        Some(Some(s)) => s,
        _ => return finish(TestResult::Fail("FIFO node did not expose a shared buffer")),
    };
    let rdwr =
        crate::fifo::FifoHandle::open(shared, 0, 0o600, 0, 0, /*r*/ true, /*w*/ true);
    let msg = b"initctl";
    if !matches!(fifo_poll_once(rdwr.write(0, msg)), Some(Ok(n)) if n == msg.len()) {
        return finish(TestResult::Fail("O_RDWR FIFO write did not complete"));
    }
    let mut buf = [0u8; 8];
    match fifo_poll_once(rdwr.read(0, &mut buf)) {
        Some(Ok(r)) if &buf[..r] == msg => finish(TestResult::Pass),
        _ => finish(TestResult::Fail("O_RDWR FIFO read-back mismatch")),
    }
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_mknod_eexist_keeps_fifo);

/// O_RDWR-style round-trip: a read/write handle pair on one shared FIFO node
/// carries bytes through the shared buffer and reads them back in order.
fn smoke_filesystem_fifo_rdwr_round_trip() -> TestResult {
    use crate::fifo::{FifoNode, FifoShared};
    use crate::FileOps;
    use alloc::sync::Arc;

    let node = FifoNode::new(0x1234, 0o666);
    let shared: Arc<FifoShared> = node.fifo_shared().expect("node exposes shared");
    // One read-capable and one write-capable handle (as O_RDWR would give,
    // modelled here as a reader handle + a writer handle over one buffer).
    let writer = crate::fifo::FifoHandle::open(
        shared.clone(),
        0x1234,
        0o666,
        0,
        0,
        /*r*/ false,
        /*w*/ true,
    );
    let reader = crate::fifo::FifoHandle::open(
        shared.clone(),
        0x1234,
        0o666,
        0,
        0,
        /*r*/ true,
        /*w*/ false,
    );

    let msg = b"fifo-hello";
    let n = match fifo_poll_once(writer.write(0, msg)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("FIFO write did not complete"),
    };
    if n != msg.len() {
        return TestResult::Fail("FIFO short write");
    }

    let mut buf = [0u8; 16];
    let r = match fifo_poll_once(reader.read(0, &mut buf)) {
        Some(Ok(r)) => r,
        _ => return TestResult::Fail("FIFO read did not complete"),
    };
    if r != msg.len() || &buf[..r] != msg {
        return TestResult::Fail("FIFO read-back mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_rdwr_round_trip);

/// EOF: once the last writer handle is dropped, a reader at an empty buffer
/// reads 0; while a writer remains, it returns `WouldBlock`.
fn smoke_filesystem_fifo_eof_on_writer_close() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, FsError};
    use alloc::sync::Arc;

    let node = FifoNode::new(0x2000, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x2000, 0o666, 0, 0, true, false);
    let writer = Arc::new(crate::fifo::FifoHandle::open(
        shared.clone(),
        0x2000,
        0o666,
        0,
        0,
        false,
        true,
    ));

    // Writer open + empty buffer ⇒ would-block, not EOF.
    let mut buf = [0u8; 8];
    if !matches!(
        fifo_poll_once(reader.read(0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("empty FIFO with open writer did not report would-block");
    }

    // Drop the last writer: now an empty read is genuine EOF.
    drop(writer);
    match fifo_poll_once(reader.read(0, &mut buf)) {
        Some(Ok(0)) => TestResult::Pass,
        _ => TestResult::Fail("closed-writer FIFO read did not report EOF (0)"),
    }
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_eof_on_writer_close);

/// Wrong-direction FIFO access is `FsError::BadFd` (→ -EBADF), never a fake
/// EOF or a SIGPIPE: Linux fails the fd-mode check in
/// `fs/read_write.c::vfs_read`/`vfs_write` (FMODE_READ/FMODE_WRITE) before
/// the pipe op runs.
fn smoke_filesystem_fifo_wrong_direction_badfd() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, FsError};

    let node = FifoNode::new(0x5000, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let writer = crate::fifo::FifoHandle::open(shared.clone(), 0x5000, 0o666, 0, 0, false, true);
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x5000, 0o666, 0, 0, true, false);

    let mut buf = [0u8; 4];
    // Reading the write-only handle: EBADF, not Ok(0) (a fake EOF).
    if !matches!(
        fifo_poll_once(writer.read(0, &mut buf)),
        Some(Err(FsError::BadFd))
    ) {
        return TestResult::Fail("read on a write-only FIFO handle was not BadFd");
    }
    // Writing the read-only handle: EBADF, not BrokenPipe (which would
    // additionally raise a bogus SIGPIPE at the syscall layer).
    if !matches!(
        fifo_poll_once(reader.write(0, b"x")),
        Some(Err(FsError::BadFd))
    ) {
        return TestResult::Fail("write on a read-only FIFO handle was not BadFd");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_wrong_direction_badfd);

/// PIPE_BUF atomicity on the FIFO ring (`fs/pipe.c::pipe_write`): a write of
/// ≤ 4096 bytes that doesn't fit writes NOTHING (0 progress → the syscall
/// layer parks or EAGAINs); a larger write may land a partial prefix. And
/// `poll_readiness` follows `pipe_poll`: POLLERR (not POLLOUT-forever) once
/// the readers are gone, POLLIN only while data is queued.
fn smoke_filesystem_fifo_pipe_buf_atomic_and_poll() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};

    let node = FifoNode::new(0x6000, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let writer = crate::fifo::FifoHandle::open(shared.clone(), 0x6000, 0o666, 0, 0, false, true);
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x6000, 0o666, 0, 0, true, false);

    // Fill to capacity − 50.
    let chunk = alloc::vec![0x5Au8; 4096];
    for _ in 0..16 {
        match fifo_poll_once(writer.write(0, &chunk)) {
            Some(Ok(n)) if n == chunk.len() => {}
            _ => return TestResult::Fail("filling the FIFO failed"),
        }
    }
    let mut drain = [0u8; 50];
    if !matches!(fifo_poll_once(reader.read(0, &mut drain)), Some(Ok(50))) {
        return TestResult::Fail("draining 50 bytes failed");
    }
    // 100 ≤ PIPE_BUF into 50 bytes of room: atomic → 0 progress.
    if !matches!(fifo_poll_once(writer.write(0, &chunk[..100])), Some(Ok(0))) {
        return TestResult::Fail("short-room ≤PIPE_BUF FIFO write was split, not atomic");
    }
    // The refusal must want the syscall layer to PARK (reader still open).
    if !writer.write_should_block() {
        return TestResult::Fail("0-progress FIFO write with a live reader should block");
    }
    // Linux counts occupied pages, not free bytes. Consuming a prefix of a
    // full page frees no buffer slot, even for a write larger than PIPE_BUF.
    let big = alloc::vec![0xA5u8; 8192];
    if !matches!(fifo_poll_once(writer.write(0, &big)), Some(Ok(0))) {
        return TestResult::Fail("FIFO reused headroom from a still-occupied page");
    }
    // Full again: writer side has no room → no POLLOUT; readers alive → no
    // POLLERR; reader side has data → POLLIN, writers alive → no POLLHUP.
    if writer.poll_readiness() & (POLL_OUT | POLL_ERR) != 0 {
        return TestResult::Fail("full FIFO with live reader reported POLLOUT/POLLERR");
    }
    if reader.poll_readiness() & (POLL_IN | POLL_HUP) != POLL_IN {
        return TestResult::Fail("FIFO with data + live writer was not bare POLLIN");
    }
    // Drop the reader: the write side must flip to POLLERR (pipe_poll:
    // "if (!pipe->readers) mask |= EPOLLERR").
    drop(reader);
    let mask = writer.poll_readiness();
    if mask & POLL_ERR == 0 {
        return TestResult::Fail("reader-less FIFO write side did not report POLLERR");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_pipe_buf_atomic_and_poll);

/// A named FIFO shares `pipe_inode_info` wake rules with anonymous pipes: a
/// blocked reader is woken by the empty→non-empty write, a same-level write
/// makes no wake call, a blocking wait does not set `poll_usage`, and a poll
/// observer (which does) sees every write.
fn smoke_filesystem_fifo_wakes_follow_pipe_rules() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, POLL_HUP, POLL_IN};
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{Poll, Waker};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let node = FifoNode::new(0x7000, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let writer = crate::fifo::FifoHandle::open(shared.clone(), 0x7000, 0o666, 0, 0, false, true);
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x7000, 0o666, 0, 0, true, false);
    let blocked = Arc::new(CountWake(AtomicU32::new(0)));
    let blocked_waker = Waker::from(blocked.clone());
    if reader.arm_readiness_exclusive(0x92_0001, POLL_IN | POLL_HUP, &blocked_waker)
        != Some(Poll::Pending)
    {
        return TestResult::Fail("empty FIFO did not park a blocking reader");
    }
    let result = 'checks: {
        if !matches!(fifo_poll_once(writer.write(0, &[1; 64])), Some(Ok(64)))
            || blocked.0.load(Ordering::Relaxed) != 1
        {
            break 'checks TestResult::Fail(
                "a write to an empty FIFO did not wake the reader once",
            );
        }
        let seq = reader.readiness_seq().expect("FIFO readiness cell");
        if !matches!(fifo_poll_once(writer.write(0, &[2; 64])), Some(Ok(64)))
            || blocked.0.load(Ordering::Relaxed) != 1
            || reader.readiness_seq() != Some(seq)
        {
            break 'checks TestResult::Fail("a write to a non-empty FIFO issued a wakeup");
        }
        let observer = Arc::new(CountWake(AtomicU32::new(0)));
        let observer_waker = Waker::from(observer.clone());
        if reader
            .arm_readiness_persistent(0x92_0002, POLL_IN, &observer_waker)
            .is_none()
        {
            break 'checks TestResult::Fail("FIFO refused an epoll registration");
        }
        if !matches!(fifo_poll_once(writer.write(0, &[3; 64])), Some(Ok(64)))
            || observer.0.load(Ordering::Relaxed) != 1
        {
            break 'checks TestResult::Fail("epoll missed a same-level FIFO write");
        }
        TestResult::Pass
    };
    reader.disarm_readiness(0x92_0001);
    reader.disarm_readiness(0x92_0002);
    result
}
kernel_test_in!(
    "filesystem/fifo",
    smoke_filesystem_fifo_wakes_follow_pipe_rules
);

/// A write with NO readers left is a broken pipe (`FsError::BrokenPipe`), which
/// the syscall layer turns into SIGPIPE + -EPIPE.
fn smoke_filesystem_fifo_broken_pipe_no_readers() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, FsError};

    let node = FifoNode::new(0x3000, 0o666);
    let shared = node.fifo_shared().expect("shared");
    // A writer with zero readers (never opened a read end).
    let writer = crate::fifo::FifoHandle::open(shared.clone(), 0x3000, 0o666, 0, 0, false, true);
    match fifo_poll_once(writer.write(0, b"x")) {
        Some(Err(FsError::BrokenPipe)) => TestResult::Pass,
        _ => TestResult::Fail("write to reader-less FIFO did not report BrokenPipe"),
    }
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_broken_pipe_no_readers);

/// Peer open-count bookkeeping — the signal the syscall layer's fifo(7)
/// rendezvous reads: O_WRONLY|O_NONBLOCK with `reader_count() == 0` is
/// -ENXIO; once a reader opens (count > 0), the writer's open would proceed.
/// Handle Drop must decrement, so a closed peer stops being observable.
fn smoke_filesystem_fifo_peer_counts() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::FileOps;

    let node = FifoNode::new(0x4000, 0o666);
    let shared = node.fifo_shared().expect("shared");

    // No openers yet: an O_WRONLY|O_NONBLOCK open would see no reader → ENXIO.
    if shared.reader_count() != 0 || shared.writer_count() != 0 {
        return TestResult::Fail("fresh FIFO reported nonzero open counts");
    }

    // A reader opens: now a writer's peer (reader) is present.
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x4000, 0o666, 0, 0, true, false);
    if shared.reader_count() != 1 {
        return TestResult::Fail("reader open did not bump reader_count");
    }

    // A writer opens: the reader's peer (writer) is now present too.
    let writer = crate::fifo::FifoHandle::open(shared.clone(), 0x4000, 0o666, 0, 0, false, true);
    if shared.writer_count() != 1 {
        return TestResult::Fail("writer open did not bump writer_count");
    }

    // Dropping the writer clears the writer count (reader would then EOF).
    drop(writer);
    if shared.writer_count() != 0 {
        return TestResult::Fail("writer close did not decrement writer_count");
    }
    // Dropping the reader clears the reader count (writer would then EPIPE).
    drop(reader);
    if shared.reader_count() != 0 {
        return TestResult::Fail("reader close did not decrement reader_count");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_fifo_peer_counts);

/// Blocking open remembers a counterpart that opened and closed before the
/// waiter ran. A level-only peer count loses this edge and can strand forever.
fn smoke_filesystem_fifo_transient_peer_is_durable() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::FileOps;

    let node = FifoNode::new(0x4001, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x4001, 0o666, 0, 0, true, false);
    if reader.peer_ready_or_seen() {
        return TestResult::Fail("reader observed a writer before one opened");
    }
    {
        let _writer =
            crate::fifo::FifoHandle::open(shared.clone(), 0x4001, 0o666, 0, 0, false, true);
    }
    if !reader.peer_ready_or_seen() {
        return TestResult::Fail("transient writer edge was lost after close");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_filesystem_fifo_transient_peer_is_durable
);

/// Linux records the writer generation in each read-only FIFO description.
/// A nonblocking reader opened before any writer must not report POLLHUP to
/// poll until a writer has actually connected and gone away.  stress-ng's
/// FIFO readers depend on this: an eager initial HUP makes all readers exit
/// before the parent gets to open the write end.
fn smoke_filesystem_fifo_initial_hup_is_suppressed() -> TestResult {
    use crate::fifo::FifoNode;
    use crate::{FileOps, POLL_HUP, POLL_IN};
    use core::task::{Poll, RawWaker, RawWakerVTable, Waker};

    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VT)
    }
    fn noop(_: *const ()) {}
    static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

    let node = FifoNode::new(0x4002, 0o666);
    let shared = node.fifo_shared().expect("shared");
    let reader = crate::fifo::FifoHandle::open(shared.clone(), 0x4002, 0o666, 0, 0, true, false);

    if reader.poll_readiness() & POLL_HUP != 0 {
        return TestResult::Fail("fresh read-only FIFO exposed HUP before any writer");
    }
    // SAFETY: the no-op vtable does not dereference its null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    if !matches!(
        reader.arm_readiness(0x4002, POLL_IN | POLL_HUP, &waker),
        Some(Poll::Pending)
    ) {
        return TestResult::Fail("fresh FIFO readiness arm did not wait for a writer");
    }

    {
        let _writer = crate::fifo::FifoHandle::open(shared, 0x4002, 0o666, 0, 0, false, true);
    }
    reader.disarm_readiness(0x4002);
    if reader.poll_readiness() & POLL_HUP == 0 {
        return TestResult::Fail("FIFO omitted HUP after an observed writer closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_filesystem_fifo_initial_hup_is_suppressed
);

/// Every in-memory directory must carry a unique, stable, nonzero inode so
/// it is distinguishable from its parent. systemd's `rm_rf` refuses to
/// descend when a directory and its parent share `(st_dev, st_ino)` (its
/// "you've hit a filesystem root" guard) — and NARF reports `st_dev = 0`
/// everywhere, so a colliding `st_ino` made every `mkdir`-created temp
/// subdir look like `/` ("Attempted to remove entire root file system").
/// Regression: mkdir a nested chain and assert all inodes differ.
fn smoke_filesystem_memfs_dir_inodes_distinct() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DirOps, MemFs, MountPoint};
    use alloc::sync::Arc;
    use narf_capabilities::{Cap, Grant};

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: no-op vtable over a null data pointer — trivially valid.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` outlives this block and is never moved after pinning.
        let fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
        match fut.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-dirino", &[]);
    let mount_handle = match registry().mount(&auth, "/test_dirino", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    // Grab the mount root, then mkdir a nested chain /a -> /a/b.
    let root: Option<Arc<dyn DirOps>> = registry()
        .resolve_absolute("/test_dirino", |fs, _rel| Some(fs.root()))
        .flatten();
    let result = (|| {
        let root = root?;
        let a = poll_once(root.mkdir("a"))?.ok()?;
        let b = poll_once(a.mkdir("b"))?.ok()?;
        Some((root.ino(), a.ino(), b.ino()))
    })();

    let _ = registry().unmount(&mount_handle, "/test_dirino");

    let (root_ino, ia, ib) = match result {
        Some(t) => t,
        None => return TestResult::Fail("mkdir chain on memfs failed"),
    };
    if root_ino == 0 || ia == 0 || ib == 0 {
        return TestResult::Fail("a MemFs directory reported inode 0");
    }
    if root_ino == ia || root_ino == ib || ia == ib {
        return TestResult::Fail("MemFs directory inodes collided (parent==child)");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_memfs_dir_inodes_distinct);

fn smoke_filesystem_devfs_null_zero() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
        // single-threaded test poll; the RawWaker is not used after this scope.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    let auth = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/dev", DevFs::new());

    // /dev/null: read returns 0; write returns the requested length.
    let null_ops = registry()
        .resolve_absolute("/dev/null", |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten();
    let null_ops = match null_ops {
        Some(o) => o,
        None => return TestResult::Fail("resolve /dev/null failed"),
    };
    let mut buf = [0xAAu8; 8];
    let r = poll_once(null_ops.read(0, &mut buf));
    if !matches!(r, Some(Ok(0))) {
        return TestResult::Fail("/dev/null read != 0");
    }
    // Write succeeds and returns the byte count.
    let w = poll_once(null_ops.write(0, b"discarded payload"));
    if !matches!(w, Some(Ok(n)) if n == 17) {
        return TestResult::Fail("/dev/null write did not consume all bytes");
    }

    // /dev/zero: read fills with zeros + returns the requested length.
    let zero_ops = registry()
        .resolve_absolute("/dev/zero", |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten();
    let zero_ops = match zero_ops {
        Some(o) => o,
        None => return TestResult::Fail("resolve /dev/zero failed"),
    };
    let mut zbuf = [0xFFu8; 16];
    let r = poll_once(zero_ops.read(0, &mut zbuf));
    if !matches!(r, Some(Ok(n)) if n == 16) {
        return TestResult::Fail("/dev/zero read != 16");
    }
    if zbuf.iter().any(|&b| b != 0) {
        return TestResult::Fail("/dev/zero did not zero-fill");
    }

    // stat reports Special.
    use crate::FileType;
    if null_ops.stat().mode.file_type != FileType::Special {
        return TestResult::Fail("/dev/null stat is not Special");
    }
    if zero_ops.stat().mode.file_type != FileType::Special {
        return TestResult::Fail("/dev/zero stat is not Special");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_devfs_null_zero);

fn smoke_filesystem_devfs_random_urandom() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
        // single-threaded test poll; the RawWaker is not used after this scope.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    let auth = bootstrap_mount_authority();
    crate::csprng::init_csprng();
    let _ = registry().mount(&auth, "/dev", DevFs::new());

    // Each of /dev/random and /dev/urandom must (a) succeed reading
    // 16 bytes and (b) produce a not-all-zero buffer.
    for path in ["/dev/random", "/dev/urandom"] {
        let ops = registry()
            .resolve_absolute(path, |fs, rel| crate::resolve(fs.root(), rel).ok())
            .flatten();
        let ops = match ops {
            Some(o) => o,
            None => return TestResult::Fail("resolve dev rng failed"),
        };
        let mut buf = [0u8; 16];
        let r = poll_once(ops.read(0, &mut buf));
        if !matches!(r, Some(Ok(n)) if n == 16) {
            return TestResult::Fail("rng read != 16");
        }
        if buf.iter().all(|&b| b == 0) {
            return TestResult::Fail("rng buffer is all zeros");
        }
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_devfs_random_urandom);

fn smoke_filesystem_devfs_console_keystrokes() -> TestResult {
    // Push a sequence of `KeyEvent`s onto `narf_input`'s global ring,
    // then read `/dev/console` and verify each press surfaces as the
    // expected ASCII byte. Exercises the full keyboard-→-VFS path
    // without depending on a live xHCI controller.
    use crate::{bootstrap_mount_authority, registry, DevFs};
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_input::{init_global_ring, push_global, InputEvent, KeyCode, KeyEvent, Modifiers};

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
        // single-threaded test poll; the RawWaker is not used after this scope.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    // Make sure the ring exists. Idempotent — production code lights
    // it up at boot via `narf_input::register_initcalls`.
    init_global_ring(64);

    // Drain anything previously queued (other smokes / boot-time
    // events) so the assert below sees only what we push here.
    while narf_input::pop_global().is_some() {}

    // The console line discipline is process-global; reset it to a clean
    // cooked state so a prior test's leftover partial line / raw-mode
    // termios can't perturb this canonical-mode assertion. Keys go to the VT
    // in the foreground: VT 1 after the reset.
    crate::vt::__reset_for_test();
    crate::console_tty::__test_reset_cooked();

    let auth = bootstrap_mount_authority();
    // /dev may already be mounted by an earlier smoke; mount_default
    // returns Busy in that case and we ignore — the existing mount
    // is what we want.
    let _ = registry().mount(&auth, "/dev/console-test-mount", DevFs::new());
    // Key presses are the VT's input (the UART feeds `ttyS0`), so read the
    // VT tty, `/dev/tty1`.
    let console = registry()
        .resolve_absolute("/dev/console-test-mount/tty1", |fs, rel| {
            crate::resolve(fs.root(), rel).ok()
        })
        .flatten();
    let console = match console {
        Some(c) => c,
        None => return TestResult::Fail("resolve /dev/tty1 failed"),
    };

    // Push: 'h', 'I' (shift held), '1', '\n', release of 'h'.
    let mods_none = Modifiers::EMPTY;
    let mods_shift = Modifiers::SHIFT;
    push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::H,
        pressed: true,
        modifiers: mods_none,
    }));
    push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::I,
        pressed: true,
        modifiers: mods_shift,
    }));
    push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::Key1,
        pressed: true,
        modifiers: mods_none,
    }));
    push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::Enter,
        pressed: true,
        modifiers: mods_none,
    }));
    push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::H,
        pressed: false,
        modifiers: mods_none,
    }));

    let mut buf = [0u8; 16];
    let n = match poll_once(console.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("/dev/tty1 read returned Pending or Err"),
    };
    if n != 4 {
        return TestResult::Fail("expected 4 translated bytes (h, I, 1, \\n)");
    }
    if &buf[..n] != b"hI1\n" {
        return TestResult::Fail("translation produced unexpected bytes");
    }

    // An empty console is an interrupt-driven blocking source, not EOF.
    // Direct FileOps callers observe the explicit WouldBlock result; the
    // syscall layer converts it to a parked read or O_NONBLOCK/EAGAIN.
    let mut buf = [0u8; 4];
    match poll_once(console.read(0, &mut buf)) {
        Some(Err(crate::FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("empty console read should return WouldBlock"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_devfs_console_keystrokes);

/// `poll` on a console tty reports POLLIN only when a read would return:
/// not for an empty console, not for a partial canonical line, yes once the
/// line completes, and not again after it is read. Always-readable consoles
/// sent plymouthd's event loop into a blocking read of /dev/tty1 forever.
fn smoke_filesystem_devfs_console_poll_matches_read() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs, POLL_IN, POLL_OUT};
    use narf_input::{init_global_ring, push_global, InputEvent, KeyCode, KeyEvent, Modifiers};
    init_global_ring(64);
    while narf_input::pop_global().is_some() {}
    crate::vt::__reset_for_test();
    crate::console_tty::__test_reset_cooked();
    let auth = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/dev/console-test-mount", DevFs::new());
    let Some(tty1) = registry()
        .resolve_absolute("/dev/console-test-mount/tty1", |fs, rel| {
            crate::resolve(fs.root(), rel).ok()
        })
        .flatten()
    else {
        return TestResult::Fail("resolve /dev/tty1 failed");
    };
    let key = |code| {
        push_global(InputEvent::Key(KeyEvent {
            code,
            pressed: true,
            modifiers: Modifiers::EMPTY,
        }))
    };
    if tty1.poll_readiness() != POLL_OUT {
        return TestResult::Fail("an empty console polled readable (or not writable)");
    }
    key(KeyCode::H);
    if tty1.poll_readiness() & POLL_IN != 0 {
        crate::console_tty::__test_reset_cooked();
        return TestResult::Fail("a partial canonical line polled readable");
    }
    key(KeyCode::Enter);
    if tty1.poll_readiness() & POLL_IN == 0 {
        crate::console_tty::__test_reset_cooked();
        return TestResult::Fail("a completed line did not poll readable");
    }
    let mut buf = [0u8; 8];
    let n = crate::console_tty::VT.read_into(&mut buf);
    if &buf[..n] != b"h\n" {
        return TestResult::Fail("the completed line read back wrong");
    }
    if tty1.poll_readiness() & POLL_IN != 0 {
        return TestResult::Fail("a drained console still polled readable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_filesystem_devfs_console_poll_matches_read
);

fn smoke_filesystem_devfs_mount_default_idempotent() -> TestResult {
    use crate::{mount_devfs_default, registry};

    // Mount via the boot helper. Twice — second call should be a
    // benign no-op (Busy-error swallowed internally).
    mount_devfs_default();
    mount_devfs_default();

    // /dev is reachable: resolve_absolute against /dev/null finds
    // a DirOps lookup hit.
    let ops = registry()
        .resolve_absolute("/dev/null", |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten();
    if ops.is_none() {
        return TestResult::Fail("mount_default did not mount /dev");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_filesystem_devfs_mount_default_idempotent
);

// ── extended filesystem coverage ───────────────────────────────────
//
// Existing surface hits the initramfs + memfs + devfs happy paths
// and one mount-prefix scenario. New smokes close invariants on:
//   - `posix_access_ok` permission algebra
//   - sync `resolve` path-shape validation
//   - PageCache edges (missing key, idempotent drain, generation bump)
//   - VfsRegistry mount/unmount round-trip
//   - Mode constants
//   - error-discriminant distinctness

fn smoke_fs_posix_access_root_bypass() -> TestResult {
    use crate::{AccessRequest, Accessor, FileOwner};
    let check = |fu, fg, fp, au, ag, r, w, x| {
        crate::posix_access_ok(
            FileOwner {
                uid: fu,
                gid: fg,
                perms: fp,
                is_dir: false,
            },
            &Accessor::new(au, ag),
            AccessRequest {
                read: r,
                write: w,
                exec: x,
            },
        )
    };
    // Root reads + writes anything regardless of perms (POSIX privileged-process rule).
    if !check(1000, 1000, 0o000, 0, 0, true, true, false) {
        return TestResult::Fail("root denied read on perms=000");
    }
    if !check(1000, 1000, 0o000, 0, 0, false, true, false) {
        return TestResult::Fail("root denied write on perms=000");
    }
    // Root exec requires at least one exec bit somewhere.
    if check(1000, 1000, 0o644, 0, 0, false, false, true) {
        return TestResult::Fail("root got exec on perms=644 (no x bit anywhere)");
    }
    if !check(1000, 1000, 0o755, 0, 0, false, false, true) {
        return TestResult::Fail("root denied exec on perms=755");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_posix_access_root_bypass);

/// A supplementary group must select the GROUP triplet, not "other".
///
/// Linux's check is `in_group_p(inode->i_gid)`, which matches the fsgid OR
/// any group installed by `setgroups(2)`. NARF compared only `gid ==
/// file.gid`, so a process holding a group supplementarily was silently
/// demoted to the "other" triplet.
///
/// This is the exact shape that kept KDE off the screen, so it is pinned
/// with those numbers: `narf` is uid 1000 / gid 1000 and is in `video`
/// (gid 39) only via /etc/group, while /dev/dri/card0 is
/// `crw-rw---- root:video`. Other is `---`, so kwin's
/// open(O_RDWR) returned EACCES; kwin logged just "Failed to open drm
/// device /dev/dri/card0" and took the whole session down with it.
///
/// setgroups/getgroups already round-tripped the list correctly — the list
/// was stored and simply never consulted, which is why the ABI tests all
/// passed while the desktop did not come up.
fn smoke_fs_posix_access_supplementary_group() -> TestResult {
    use crate::{AccessRequest, Accessor, FileOwner};
    const VIDEO: u32 = 39;
    let card0 = FileOwner {
        uid: 0,
        gid: VIDEO,
        perms: 0o660,
        is_dir: false,
    };
    let rw = AccessRequest {
        read: true,
        write: true,
        exec: false,
    };

    // No supplementary groups → "other" triplet → denied. This is the
    // pre-fix behaviour and must stay denied.
    let bare = Accessor::new(1000, 1000);
    if crate::posix_access_ok(card0, &bare, rw) {
        return TestResult::Fail("uid1000 gid1000 with no groups got rw on 0660 root:video");
    }

    // Same identity, but holding `video` supplementarily → group triplet.
    let with_video = Accessor {
        uid: 1000,
        gid: 1000,
        groups: alloc::vec![4u32, VIDEO, 105],
        dac_override: false,
        dac_read_search: false,
    };
    if !crate::posix_access_ok(card0, &with_video, rw) {
        return TestResult::Fail("supplementary video group did not grant rw on 0660 root:video");
    }

    // A non-matching supplementary list must NOT grant access — otherwise
    // the test above would pass for the wrong reason (any list working).
    let wrong = Accessor {
        uid: 1000,
        gid: 1000,
        groups: alloc::vec![4u32, 105, 1001],
        dac_override: false,
        dac_read_search: false,
    };
    if crate::posix_access_ok(card0, &wrong, rw) {
        return TestResult::Fail("unrelated supplementary groups granted rw");
    }

    // The owner triplet must still win over a group match, and the group
    // triplet must not silently widen the bits: 0640 gives group r-- only.
    let ro_group = FileOwner {
        uid: 0,
        gid: VIDEO,
        perms: 0o640,
        is_dir: false,
    };
    let w = AccessRequest {
        read: false,
        write: true,
        exec: false,
    };
    if crate::posix_access_ok(ro_group, &with_video, w) {
        return TestResult::Fail("supplementary group got write on group r-- (0640)");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_posix_access_supplementary_group);

fn smoke_fs_posix_access_owner_group_other() -> TestResult {
    use crate::{AccessRequest, Accessor, FileOwner};
    let check = |fu, fg, fp, au, ag, r, w, x| {
        crate::posix_access_ok(
            FileOwner {
                uid: fu,
                gid: fg,
                perms: fp,
                is_dir: false,
            },
            &Accessor::new(au, ag),
            AccessRequest {
                read: r,
                write: w,
                exec: x,
            },
        )
    };
    // File owned by 1000:2000 with perms=0o640 (owner rw-, group r--, other ---).
    // Owner (uid=1000): can read + write, can't exec.
    if !check(1000, 2000, 0o640, 1000, 0, true, true, false) {
        return TestResult::Fail("owner denied legitimate rw");
    }
    if check(1000, 2000, 0o640, 1000, 0, false, false, true) {
        return TestResult::Fail("owner got exec when perms had no x");
    }
    // Group member (gid=2000 but uid != owner): can read, can't write.
    if !check(1000, 2000, 0o640, 1001, 2000, true, false, false) {
        return TestResult::Fail("group member denied read");
    }
    if check(1000, 2000, 0o640, 1001, 2000, false, true, false) {
        return TestResult::Fail("group member got write when group bits forbade it");
    }
    // Other (different uid + gid): no access at all.
    if check(1000, 2000, 0o640, 1001, 2001, true, false, false) {
        return TestResult::Fail("other got read on perms=640 (other=---)");
    }
    // Other with perms=0o644 → other can read but not write.
    if !check(1000, 2000, 0o644, 1001, 2001, true, false, false) {
        return TestResult::Fail("other denied read on perms=644");
    }
    if check(1000, 2000, 0o644, 1001, 2001, false, true, false) {
        return TestResult::Fail("other got write on perms=644");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_posix_access_owner_group_other);

fn smoke_fs_resolve_rejects_empty_path() -> TestResult {
    // resolve() rejects empty paths with InvalidPath.
    use crate::{resolve, DirEntry, DirOps, FileOps, FsError};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    struct EmptyDir;
    impl DirOps for EmptyDir {
        fn lookup(&self, _: &str) -> Option<Arc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    match resolve(Arc::new(EmptyDir), "") {
        Err(FsError::InvalidPath) => TestResult::Pass,
        _ => TestResult::Fail("empty path didn't surface InvalidPath"),
    }
}
kernel_test_in!("filesystem", smoke_fs_resolve_rejects_empty_path);

fn smoke_fs_resolve_rejects_absolute_path() -> TestResult {
    // resolve() is for RELATIVE paths — leading `/` must be rejected.
    use crate::{resolve, DirEntry, DirOps, FileOps, FsError};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    struct EmptyDir;
    impl DirOps for EmptyDir {
        fn lookup(&self, _: &str) -> Option<Arc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    match resolve(Arc::new(EmptyDir), "/foo") {
        Err(FsError::InvalidPath) => TestResult::Pass,
        _ => TestResult::Fail("absolute path didn't surface InvalidPath"),
    }
}
kernel_test_in!("filesystem", smoke_fs_resolve_rejects_absolute_path);

fn smoke_fs_resolve_rejects_dot_dot() -> TestResult {
    // sync resolve() doesn't support `..` — must surface InvalidPath
    // rather than walking off the mount.
    use crate::{resolve, DirEntry, DirOps, FileOps, FsError};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    struct EmptyDir;
    impl DirOps for EmptyDir {
        fn lookup(&self, _: &str) -> Option<Arc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    match resolve(Arc::new(EmptyDir), "foo/../bar") {
        Err(FsError::InvalidPath) => TestResult::Pass,
        _ => TestResult::Fail(".. didn't surface InvalidPath"),
    }
}
kernel_test_in!("filesystem", smoke_fs_resolve_rejects_dot_dot);

fn smoke_fs_resolve_tolerates_redundant_separators_and_dot() -> TestResult {
    // `//` and `.` segments are tolerated and skipped. Confirm that
    // `foo` and `.//foo` resolve to the same node by stub instrumentation.
    use crate::{resolve, DirEntry, DirOps, FileOps, FsFuture, Mode, Stat};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    static LOOKUPS: AtomicU32 = AtomicU32::new(0);
    LOOKUPS.store(0, Ordering::Relaxed);

    struct StubFile;
    impl FileOps for StubFile {
        fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }
    }
    struct StubDir;
    impl DirOps for StubDir {
        fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
            if name == "foo" {
                LOOKUPS.fetch_add(1, Ordering::Relaxed);
                Some(Arc::new(StubFile))
            } else {
                None
            }
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }
    if resolve(Arc::new(StubDir), "foo").is_err() {
        return TestResult::Fail("plain foo didn't resolve");
    }
    if resolve(Arc::new(StubDir), "./foo").is_err() {
        return TestResult::Fail("./foo didn't resolve");
    }
    if resolve(Arc::new(StubDir), ".//foo").is_err() {
        return TestResult::Fail(".//foo didn't resolve");
    }
    if LOOKUPS.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("expected exactly 3 lookups across the three resolutions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_fs_resolve_tolerates_redundant_separators_and_dot
);

fn smoke_fs_page_cache_lookup_missing_is_none() -> TestResult {
    use crate::{PageCache, PageKey};
    let pc = PageCache::new();
    let k = PageKey {
        fs_id: 99,
        inode: 99,
        page_off: 99,
    };
    if pc.lookup_folio(k).is_some() {
        return TestResult::Fail("lookup on absent key returned Some");
    }
    if !pc.is_empty() {
        return TestResult::Fail("fresh cache reported non-empty");
    }
    if pc.mark_dirty(k) {
        return TestResult::Fail("mark_dirty on absent key returned true");
    }
    if !pc.take_dirty(99, 99, 0, u64::MAX).is_empty() {
        return TestResult::Fail("take_dirty on empty cache returned entries");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_page_cache_lookup_missing_is_none);

fn smoke_fs_page_cache_insert_overwrites() -> TestResult {
    // Insert replaces in place — second insert with same key wins.
    use crate::{CacheFolio, PageCache, PageKey};
    let pc = PageCache::new();
    let k = PageKey {
        fs_id: 1,
        inode: 1,
        page_off: 0,
    };
    pc.__insert_folio_for_test(k, CacheFolio::alloc_zeroed().expect("test folio"));
    if pc.len() != 1 {
        return TestResult::Fail("first insert didn't grow to 1");
    }
    let mut replacement = CacheFolio::alloc_zeroed().expect("replacement folio");
    replacement[0] = 42;
    pc.__insert_folio_for_test(k, replacement);
    if pc.len() != 1 {
        return TestResult::Fail("second insert grew length (should overwrite in place)");
    }
    let got = pc.lookup_folio(k).unwrap();
    if got.page_bytes()[0] != 42 {
        return TestResult::Fail("second insert didn't replace value");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_page_cache_insert_overwrites);

fn smoke_fs_page_cache_clear_invalidates_all_pages() -> TestResult {
    use crate::{CacheFolio, PageCache, PageKey};
    let pc = PageCache::new();
    let first = PageKey {
        fs_id: 1,
        inode: 1,
        page_off: 0,
    };
    let second = PageKey {
        fs_id: 1,
        inode: 2,
        page_off: 0,
    };
    pc.__insert_folio_for_test(first, CacheFolio::alloc_zeroed().expect("test folio"));
    pc.__insert_folio_for_test(second, CacheFolio::alloc_zeroed().expect("test folio"));
    pc.clear();
    if !pc.is_empty() || pc.lookup_folio(first).is_some() || pc.lookup_folio(second).is_some() {
        return TestResult::Fail("clear left a resident page behind");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_fs_page_cache_clear_invalidates_all_pages
);

fn smoke_fs_mode_constants_match_perms() -> TestResult {
    use crate::{FileType, Mode};
    if Mode::FILE_RO.file_type != FileType::File || Mode::FILE_RO.perms != 0o444 {
        return TestResult::Fail("FILE_RO drifted");
    }
    // 0644, not 0666: the default a writable node inherits must not hand the
    // `other` write bit to every task. Two world-writable-file bugs came from
    // this constant being 0666.
    if Mode::FILE_RW.file_type != FileType::File || Mode::FILE_RW.perms != 0o644 {
        return TestResult::Fail("FILE_RW drifted");
    }
    if Mode::FILE_RW_ALL.file_type != FileType::File || Mode::FILE_RW_ALL.perms != 0o666 {
        return TestResult::Fail("FILE_RW_ALL drifted");
    }
    if Mode::DIR_RO.file_type != FileType::Dir || Mode::DIR_RO.perms != 0o555 {
        return TestResult::Fail("DIR_RO drifted");
    }
    if Mode::DIR_RW.file_type != FileType::Dir || Mode::DIR_RW.perms != 0o777 {
        return TestResult::Fail("DIR_RW drifted");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_mode_constants_match_perms);

fn smoke_fs_registry_mount_unmount_round_trip() -> TestResult {
    // Mount a MemFs, observe it in list(), unmount via the handle,
    // confirm it's gone.
    use crate::{bootstrap_mount_authority, registry, MemFs};
    let auth = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("rt-mu", &[("greeting", b"hi")]);
    let path = "/smoke-mu";
    let handle = match registry().mount(&auth, path, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount failed"),
    };
    let listed = registry().list();
    if !listed.iter().any(|p| p == path) {
        return TestResult::Fail("mount didn't show up in registry.list()");
    }
    if registry().unmount(&handle, path).is_err() {
        return TestResult::Fail("unmount failed with a live handle");
    }
    let listed_after = registry().list();
    if listed_after.iter().any(|p| p == path) {
        return TestResult::Fail("mount still in registry after unmount");
    }
    // Second unmount on same path → NotFound.
    match registry().unmount(&handle, path) {
        Err(crate::FsError::NotFound) => TestResult::Pass,
        _ => TestResult::Fail("double unmount didn't surface NotFound"),
    }
}
kernel_test_in!("filesystem", smoke_fs_registry_mount_unmount_round_trip);

fn smoke_fs_registry_unmount_revoked_handle_rejected() -> TestResult {
    // A revoked handle must not be able to unmount, regardless of
    // path validity.
    use crate::{bootstrap_mount_authority, registry, FsError, MemFs};
    let auth = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("rt-rev", &[("x", b"y")]);
    let path = "/smoke-rev-mu";
    let handle = match registry().mount(&auth, path, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount failed"),
    };
    handle.revoke();
    match registry().unmount(&handle, path) {
        Err(FsError::PermissionDenied) => {
            // Restore so subsequent tests aren't sitting on a corpse:
            // mount a fresh handle to clean up.
            let auth2 = bootstrap_mount_authority();
            let h2 = registry()
                .mount(&auth2, "/smoke-rev-cleanup", MemFs::with_seeds("c", &[]))
                .ok();
            // Remove the original entry now that we have a fresh handle —
            // but we can't unmount the revoked one. Leave it; tests are
            // additive and the suite tolerates registry residue.
            let _ = h2;
            TestResult::Pass
        }
        _ => TestResult::Fail("revoked handle accepted unmount"),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_fs_registry_unmount_revoked_handle_rejected
);

fn smoke_fs_error_variants_distinct() -> TestResult {
    use crate::FsError;
    let all = [
        FsError::NotFound,
        FsError::PermissionDenied,
        FsError::InvalidPath,
        FsError::Busy,
        FsError::ReadOnly,
        FsError::NoSpace,
        FsError::QuotaExceeded,
        FsError::Unsupported,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("two FsError variants compared equal");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_error_variants_distinct);

fn smoke_fs_filetype_variants_distinct() -> TestResult {
    use crate::FileType;
    let all = [
        FileType::File,
        FileType::Dir,
        FileType::Symlink,
        FileType::Special,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("two FileType variants compared equal");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_filetype_variants_distinct);

// ── filesystem/root_mount ──────────────────────────────────────────

/// A volume whose public LUKS header and raw ext magic overlap detector
/// signatures. Root selection must classify the container, not its contents.
struct RootProbeDisk(alloc::vec::Vec<u8>);

impl narf_block::BlockDeviceSync for RootProbeDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        (self.0.len() / 512) as u64
    }
    fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        let start = usize::try_from(lba)
            .ok()
            .and_then(|lba| lba.checked_mul(512))
            .ok_or(narf_block::BlockIoError::OutOfRange)?;
        let len = usize::from(blocks) * 512;
        let end = start
            .checked_add(len)
            .ok_or(narf_block::BlockIoError::OutOfRange)?;
        let bytes = self
            .0
            .get(start..end)
            .ok_or(narf_block::BlockIoError::OutOfRange)?;
        out.get_mut(..len)
            .ok_or(narf_block::BlockIoError::BufferTooSmall)?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Err(narf_block::BlockIoError::DriverError)
    }
}

fn smoke_root_luks_header_precedes_filesystem_magic() -> TestResult {
    use crate::root_mount::{root_volume_kind, RootVolumeKind};
    use alloc::sync::Arc;
    use narf_block::fs_detect::{detect_filesystem, FsType};
    let mut bytes = alloc::vec![0; 4096];
    bytes[..6].copy_from_slice(b"LUKS\xba\xbe");
    bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
    bytes[168..204].copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
    bytes[1080..1082].copy_from_slice(&0xef53u16.to_le_bytes());
    let disk: Arc<dyn narf_block::BlockDeviceSync> = Arc::new(RootProbeDisk(bytes));
    if !matches!(detect_filesystem(&disk), Ok(Some(FsType::Ext))) {
        return TestResult::Fail("fixture does not reproduce the raw filesystem false match");
    }
    match root_volume_kind(&disk) {
        Ok(Some(RootVolumeKind::Luks)) => TestResult::Pass,
        _ => TestResult::Fail("filesystem magic hid the LUKS container"),
    }
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_root_luks_header_precedes_filesystem_magic
);

fn smoke_root_plain_filesystem_classification() -> TestResult {
    use crate::root_mount::{root_volume_kind, RootVolumeKind};
    use alloc::sync::Arc;
    let mut bytes = alloc::vec![0; 4096];
    bytes[1080..1082].copy_from_slice(&0xef53u16.to_le_bytes());
    let disk: Arc<dyn narf_block::BlockDeviceSync> = Arc::new(RootProbeDisk(bytes));
    match root_volume_kind(&disk) {
        Ok(Some(RootVolumeKind::Filesystem(narf_block::fs_detect::FsType::Ext))) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("plaintext ext volume was not classified"),
    }
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_root_plain_filesystem_classification
);

fn smoke_root_header_io_error_is_preserved() -> TestResult {
    use crate::root_mount::{root_volume_kind, RootMountError};
    use alloc::sync::Arc;
    let disk: Arc<dyn narf_block::BlockDeviceSync> =
        Arc::new(RootProbeDisk(alloc::vec::Vec::new()));
    match root_volume_kind(&disk) {
        Err(RootMountError::LuksUnlock(narf_block::encrypted::LuksOpenError::Io(
            narf_block::BlockIoError::OutOfRange,
        ))) => TestResult::Pass,
        _ => TestResult::Fail("root header I/O error was hidden"),
    }
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_root_header_io_error_is_preserved
);

fn smoke_fs_root_mount_factory_register_lookup() -> TestResult {
    use crate::root_mount::{__reset_for_test, factory_count, lookup_factory, register_fs_factory};
    use narf_block::fs_detect::FsType;
    __reset_for_test();
    if factory_count() != 0 {
        return TestResult::Fail("fresh registry must be empty");
    }
    fn dummy_ext_factory(
        _dev: alloc::sync::Arc<dyn narf_block::BlockDeviceSync>,
    ) -> Result<alloc::sync::Arc<dyn crate::FsInstance>, crate::FsError> {
        Err(crate::FsError::PermissionDenied)
    }
    register_fs_factory(FsType::Ext, dummy_ext_factory);
    if factory_count() != 1 {
        return TestResult::Fail("post-register count must be 1");
    }
    if lookup_factory(FsType::Ext).is_none() {
        return TestResult::Fail("ext factory not found");
    }
    if lookup_factory(FsType::Fat).is_some() {
        return TestResult::Fail("fat factory must not be present");
    }
    // Re-register replaces in place.
    register_fs_factory(FsType::Ext, dummy_ext_factory);
    if factory_count() != 1 {
        return TestResult::Fail("re-register must not duplicate");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_fs_root_mount_factory_register_lookup
);

fn smoke_fs_root_mount_walker_yields_no_mountable_on_empty_registry() -> TestResult {
    use crate::root_mount::{__reset_for_test, try_mount_root_with, RootMountError};
    use crate::MountPoint;
    use narf_capabilities::{Cap, Grant};
    __reset_for_test();
    // No FS factories registered → walker can't find a mount even
    // if block devices have known FS magic.
    let auth: Cap<MountPoint, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // This test covers factory exhaustion, independent of any `root=` selector
    // the QEMU harness may have supplied for its own boot disk.
    match try_mount_root_with(&auth, None) {
        Err(RootMountError::NoFactory(_))
        | Err(RootMountError::NoMountable)
        | Err(RootMountError::LuksUnlock(_)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("no factories must NOT yield a mount"),
        Err(other) => {
            let _ = other;
            TestResult::Fail("wrong error variant")
        }
    }
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_fs_root_mount_walker_yields_no_mountable_on_empty_registry
);

/// An installed distro root is immutable on disk while NARF's ext support is
/// brought up. Its session root must therefore be an overlay, not an empty
/// tmpfs overmount: the installed files remain visible and mutations do not
/// reach the lower image.
fn smoke_fs_root_tmpfs_overlay_keeps_lower_visible_and_session_writable() -> TestResult {
    use crate::root_mount::tmpfs_overlay_root;
    use crate::{FsInstance, MemFs};
    use alloc::sync::Arc;

    let lower: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds(
        "root-overlay-lower",
        &[("etc-release", b"CachyOS")],
    ));
    let lower_root = lower.root();
    lower_root.set_dir_mode(0o750);
    lower_root.set_dir_owners(1000, 100);

    let overlay = match tmpfs_overlay_root(Arc::clone(&lower)) {
        Ok(overlay) => overlay,
        Err(_) => return TestResult::Fail("tmpfs root overlay construction failed"),
    };
    let root = overlay.root();
    if root.dir_mode() != 0o750 || root.dir_owners() != (1000, 100) {
        return TestResult::Fail("tmpfs root overlay changed lower-root DAC metadata");
    }

    let release = match root.lookup("etc-release") {
        Some(file) => file,
        None => return TestResult::Fail("tmpfs root overlay hid a lower file"),
    };
    let mut bytes = [0u8; 16];
    match poll_once_overlay(release.read(0, &mut bytes)) {
        Some(Ok(len)) if &bytes[..len] == b"CachyOS" => {}
        _ => return TestResult::Fail("tmpfs root overlay lower read-through failed"),
    }

    let state = match poll_once_overlay(root.create("session-state")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("tmpfs root overlay rejected a write"),
    };
    match poll_once_overlay(state.write(0, b"ephemeral")) {
        Some(Ok(9)) => {}
        _ => return TestResult::Fail("tmpfs root overlay write did not complete"),
    }
    if lower_root.lookup("session-state").is_some() {
        return TestResult::Fail("tmpfs root overlay wrote into its immutable lower");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_mount",
    smoke_fs_root_tmpfs_overlay_keeps_lower_visible_and_session_writable
);

// ── filesystem/root_selector ───────────────────────────────────────

fn smoke_root_selector_parses_dev_path() -> TestResult {
    use crate::root_selector::RootSelector;
    match RootSelector::from_cmdline("quiet root=/dev/nvme0p1 init=/sbin/init") {
        Some(RootSelector::ByName(name)) if name == "nvme0p1" => TestResult::Pass,
        _ => TestResult::Fail("root=/dev/nvme0p1 must yield ByName(\"nvme0p1\")"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_parses_dev_path
);

fn smoke_root_selector_parses_bare_name() -> TestResult {
    use crate::root_selector::RootSelector;
    // Without /dev/ prefix — should also work.
    match RootSelector::from_cmdline("root=usb-msc0p1") {
        Some(RootSelector::ByName(name)) if name == "usb-msc0p1" => TestResult::Pass,
        _ => TestResult::Fail("bare name root= must yield ByName"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_parses_bare_name
);

fn smoke_root_selector_parses_partlabel() -> TestResult {
    use crate::root_selector::RootSelector;
    match RootSelector::from_cmdline("root=PARTLABEL=NARF_ROOT") {
        Some(RootSelector::ByPartLabel(label)) if label == "NARF_ROOT" => TestResult::Pass,
        _ => TestResult::Fail("PARTLABEL not parsed"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_parses_partlabel
);

fn smoke_root_selector_parses_uuid_variants() -> TestResult {
    use crate::root_selector::RootSelector;
    let uuid = "12345678-1234-1234-1234-123456789ABC";
    let p = alloc::format!("root=PARTUUID={}", uuid);
    match RootSelector::from_cmdline(&p) {
        Some(RootSelector::ByPartUuid(u)) if u == uuid => {}
        _ => return TestResult::Fail("PARTUUID not parsed"),
    }
    let f = alloc::format!("root=UUID={}", uuid);
    match RootSelector::from_cmdline(&f) {
        Some(RootSelector::ByFsUuid(u)) if u == uuid => TestResult::Pass,
        _ => TestResult::Fail("UUID not parsed"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_parses_uuid_variants
);

fn smoke_root_selector_returns_none_when_absent() -> TestResult {
    use crate::root_selector::RootSelector;
    match RootSelector::from_cmdline("quiet noapic init=/init") {
        None => TestResult::Pass,
        _ => TestResult::Fail("absent root= must yield None"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_returns_none_when_absent
);

fn smoke_root_selector_first_root_wins() -> TestResult {
    use crate::root_selector::RootSelector;
    // Multiple root=: parser takes the first.
    match RootSelector::from_cmdline("root=/dev/a root=/dev/b") {
        Some(RootSelector::ByName(name)) if name == "a" => TestResult::Pass,
        _ => TestResult::Fail("first root= must win"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_selector_first_root_wins
);

fn smoke_root_mount_selector_no_match_refuses() -> TestResult {
    use crate::root_mount::{__reset_for_test, try_mount_root_with, RootMountError};
    use crate::root_selector::RootSelector;
    use crate::MountPoint;
    use narf_capabilities::{Cap, Grant};
    __reset_for_test();
    let auth: Cap<MountPoint, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // No registered block device named "doesnt-exist" — walker
    // must refuse rather than fall through to a different device.
    let sel = RootSelector::ByName(alloc::string::String::from("doesnt-exist-p1"));
    match try_mount_root_with(&auth, Some(&sel)) {
        Err(RootMountError::SelectorNoMatch) | Err(RootMountError::NoMountable) => TestResult::Pass,
        _ => TestResult::Fail("name-only selector miss must refuse"),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_mount_selector_no_match_refuses
);

// ── Installed CachyOS root: root=UUID= + rootflags= + narf.disks ──────────

/// The bare-metal CachyOS command line.
const CACHYOS_CMDLINE: &str = "root=UUID=653602c3-cd42-420e-95ef-4c4033d17b56 \
     rootflags=subvol=/@ init=/usr/lib/systemd/systemd narf.disks=root-ro";

fn smoke_root_spec_parses_cachyos_cmdline() -> TestResult {
    use crate::root_selector::{BtrfsSubvol, RootAccess, RootSelector, RootSpec};
    let spec = RootSpec::from_cmdline(CACHYOS_CMDLINE);
    if spec.selector
        != Some(RootSelector::ByFsUuid(alloc::string::String::from(
            "653602c3-cd42-420e-95ef-4c4033d17b56",
        )))
    {
        return TestResult::Fail("root=UUID= not parsed as a filesystem UUID");
    }
    if spec.flags.as_deref() != Some("subvol=/@") || spec.fstype.is_some() {
        return TestResult::Fail("rootflags= not captured verbatim");
    }
    if spec.access != RootAccess::Unspecified {
        return TestResult::Fail("no ro/rw token must leave access unspecified");
    }
    if spec.btrfs_subvol() != Some(BtrfsSubvol::Path(alloc::string::String::from("@"))) {
        return TestResult::Fail("subvol=/@ must name the top-level @ subvolume");
    }
    // Linux: the last ro/rw and the last rootflags= win; `--` ends the
    // kernel's tokens.
    let spec = RootSpec::from_cmdline(
        "ro root=UUID=x rootflags=subvol=@home rw rootflags=subvolid=256 rootfstype=btrfs -- ro",
    );
    if spec.access != RootAccess::ReadWrite {
        return TestResult::Fail("last of ro/rw before -- must win");
    }
    if spec.flags.as_deref() != Some("subvolid=256")
        || spec.btrfs_subvol() != Some(BtrfsSubvol::Id(256))
    {
        return TestResult::Fail("last rootflags= must win");
    }
    if spec.fstype.as_deref() != Some("btrfs") {
        return TestResult::Fail("rootfstype= not captured");
    }
    if RootSpec::from_cmdline("root=UUID=x ro").access != RootAccess::ReadOnly {
        return TestResult::Fail("ro not recognized");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_spec_parses_cachyos_cmdline
);

fn smoke_root_btrfs_subvol_flags() -> TestResult {
    use crate::root_selector::{btrfs_subvol_option, BtrfsSubvol};
    let path = |p: &str| Some(BtrfsSubvol::Path(alloc::string::String::from(p)));
    let cases: &[(&str, Option<BtrfsSubvol>)] = &[
        ("subvol=/@", path("@")),
        ("subvol=@", path("@")),
        ("subvol=/@/", path("@")),
        ("compress=zstd:1,subvol=/@home,noatime", path("@home")),
        ("subvolid=256", Some(BtrfsSubvol::Id(256))),
        ("subvol=/@,subvolid=257", Some(BtrfsSubvol::Id(257))),
        ("subvolid=257,subvol=@log", path("@log")),
        ("compress=zstd:1", None),
        ("", None),
        ("subvolid=abc", None),
    ];
    for (data, want) in cases {
        if btrfs_subvol_option(data) != *want {
            return TestResult::Fail("subvol=/subvolid= option parsed wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/root_selector", smoke_root_btrfs_subvol_flags);

fn smoke_root_uuid_bytes() -> TestResult {
    use crate::root_selector::parse_uuid_bytes;
    let Some(bytes) = parse_uuid_bytes("653602C3-cd42-420e-95ef-4c4033d17b56") else {
        return TestResult::Fail("canonical UUID (mixed case) rejected");
    };
    if bytes[..4] != [0x65, 0x36, 0x02, 0xc3] || bytes[15] != 0x56 || bytes[8] != 0x95 {
        return TestResult::Fail("UUID bytes not in written order");
    }
    for bad in [
        "6D89-28C5",
        "653602c3-cd42-420e-95ef-4c4033d17b5",
        "653602c3cd42420e95ef4c4033d17b56",
        "653602c3-cd42-420e-95ef-4c4033d17bzz",
        "",
    ] {
        if parse_uuid_bytes(bad).is_some() {
            return TestResult::Fail("malformed UUID accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/root_selector", smoke_root_uuid_bytes);

fn smoke_root_plan_follows_disk_policy() -> TestResult {
    use crate::root_mount::plan_root;
    use crate::root_selector::RootSpec;
    use narf_block::disk_policy::DiskPolicy;
    let spec = RootSpec::from_cmdline(CACHYOS_CMDLINE);
    // root-ro: never writable; systemd gets the tmpfs overlay.
    let p = plan_root(DiskPolicy::RootRo, true, &spec);
    if !(p.read_only && p.tmpfs_overlay && p.designate) || p.flags.as_deref() != Some("subvol=/@") {
        return TestResult::Fail("root-ro must mount read-only under a tmpfs overlay");
    }
    let p = plan_root(DiskPolicy::RootRo, false, &spec);
    if !p.read_only || p.tmpfs_overlay {
        return TestResult::Fail("root-ro without a distro init: plain read-only root");
    }
    // root-rw: the real root, writable, no overlay ...
    let p = plan_root(DiskPolicy::RootRw, true, &spec);
    if p.read_only || p.tmpfs_overlay || !p.designate {
        return TestResult::Fail("root-rw must mount the real root writable without overlay");
    }
    // ... unless the command line explicitly says ro.
    let ro = RootSpec::from_cmdline("root=UUID=x ro narf.disks=root-rw");
    if !plan_root(DiskPolicy::RootRw, true, &ro).read_only {
        return TestResult::Fail("root-rw must honour an explicit ro");
    }
    // Normal installed boots persist writes without requiring a policy flag.
    let p = plan_root(DiskPolicy::All, true, &spec);
    if p.read_only || p.tmpfs_overlay || p.designate {
        return TestResult::Fail("default disk policy must mount the real root read/write");
    }
    let p = plan_root(DiskPolicy::All, true, &ro);
    if !p.read_only || p.tmpfs_overlay {
        return TestResult::Fail("explicit ro must stay read-only without a writable overlay");
    }
    let p = plan_root(DiskPolicy::BootOnly, true, &spec);
    if !p.tmpfs_overlay || p.designate {
        return TestResult::Fail("boot-only retains its removable-media overlay");
    }
    let none = RootSpec::from_cmdline("init=/usr/lib/systemd/systemd");
    let p = plan_root(DiskPolicy::RootRo, true, &none);
    if p.designate || p.flags.is_some() {
        return TestResult::Fail("no root= means nothing to designate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_plan_follows_disk_policy
);

/// `rootfstype=` restricts the root mount to the named built-in
/// root type and is carried from the command line into the plan.
/// A non-root or module name (`minix`) selects nothing — no
/// `fs-<name>` autoload, no silent mount of the detected type —
/// while no `rootfstype=` leaves detection exactly as it was.
fn smoke_rootfstype_restricts_to_builtin_root_types() -> TestResult {
    use crate::root_mount::{plan_root, rootfstype_allows, rootfstype_detect};
    use crate::root_selector::RootSpec;
    use narf_block::disk_policy::DiskPolicy;
    use narf_block::fs_detect::FsType;
    if rootfstype_detect("btrfs") != Some(FsType::Btrfs)
        || rootfstype_detect("ext2") != Some(FsType::Ext)
        || rootfstype_detect("ext3") != Some(FsType::Ext)
        || rootfstype_detect("ext4") != Some(FsType::Ext)
        || rootfstype_detect("vfat") != Some(FsType::Fat)
        || rootfstype_detect("fat") != Some(FsType::Fat)
    {
        return TestResult::Fail("a built-in root type name did not select its type");
    }
    for name in ["minix", "squashfs", "exfat", "iso9660", "tmpfs", "nope2952"] {
        if rootfstype_detect(name).is_some()
            || rootfstype_allows(Some(name), FsType::Btrfs)
            || rootfstype_allows(Some(name), FsType::Ext)
            || rootfstype_allows(Some(name), FsType::Fat)
        {
            return TestResult::Fail("a non-root rootfstype= name selected a root candidate");
        }
    }
    if !rootfstype_allows(None, FsType::Btrfs)
        || !rootfstype_allows(Some("btrfs"), FsType::Btrfs)
        || rootfstype_allows(Some("btrfs"), FsType::Ext)
        || rootfstype_allows(Some("ext4"), FsType::Fat)
    {
        return TestResult::Fail("rootfstype= match/mismatch verdict wrong");
    }
    let spec = RootSpec::from_cmdline("root=UUID=x rootfstype=minix");
    if plan_root(DiskPolicy::All, true, &spec).fstype.as_deref() != Some("minix") {
        return TestResult::Fail("plan_root dropped rootfstype=");
    }
    let spec = RootSpec::from_cmdline("root=UUID=x");
    if plan_root(DiskPolicy::All, true, &spec).fstype.is_some() {
        return TestResult::Fail("plan_root invented a rootfstype=");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_rootfstype_restricts_to_builtin_root_types
);

fn smoke_root_bootlog_defaults_and_opt_out() -> TestResult {
    for line in ["", "root=UUID=x", "narf.rootlog", "narf.rootlog=1"] {
        if !crate::root_bootlog::enabled(line) {
            return TestResult::Fail("root boot log must be enabled by default");
        }
    }
    for line in ["narf.rootlog=off", "narf.rootlog=0", "narf.rootlog=false"] {
        if crate::root_bootlog::enabled(line) {
            return TestResult::Fail("root boot log must honour an explicit opt-out");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_bootlog_defaults_and_opt_out
);

fn smoke_root_fstab_esp_detection() -> TestResult {
    use crate::root_mount::fstab_mounts_vfat;
    let cachyos = "# comment\n\
        UUID=6D89-28C5 /boot/efi vfat defaults,umask=0077 0 2\n\
        UUID=653602c3-cd42-420e-95ef-4c4033d17b56 / btrfs subvol=/@,defaults,noatime,compress=zstd:1 0 0\n\
        tmpfs /tmp tmpfs defaults,noatime,mode=1777 0 0\n";
    if !fstab_mounts_vfat(cachyos) {
        return TestResult::Fail("CachyOS fstab mounts its ESP itself");
    }
    if fstab_mounts_vfat(
        "#UUID=6D89-28C5 /boot/efi vfat defaults 0 2\nUUID=x / ext4 defaults 0 1\n",
    ) {
        return TestResult::Fail("a commented-out ESP line must not count");
    }
    if fstab_mounts_vfat("") {
        return TestResult::Fail("empty fstab");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/root_selector", smoke_root_fstab_esp_detection);

fn smoke_root_block_source_name() -> TestResult {
    use crate::fs_registry::block_source_name;
    // Unregistered names never resolve, whatever the path shape.
    for source in [
        "/dev/narf-no-such-disk",
        "narf-no-such-disk",
        "/mnt/dev/narf-no-such-disk",
        "/",
    ] {
        if block_source_name(source).is_some() {
            return TestResult::Fail("unregistered block source resolved");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/root_selector", smoke_root_block_source_name);

// ── /dev/input smoke tests ─────────────────────────────────────────────────────
//
// All smokes prefix their ROUTER-registered devices with a comment so
// readers know which global state they touch.  Each test unregisters its
// device before returning.

/// Helper: poll a future exactly once, returning `None` on Pending.
fn poll_once_devfs_input<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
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
    // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
    // single-threaded test poll; the RawWaker is not used after this scope.
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// 1. DevInputDir enumerate finds event0 after a device registers.
fn smoke_dev_input_dir_enumerate_finds_event0() -> TestResult {
    use crate::devfs_input::DevInputDir;
    use crate::DirOps;
    use narf_input::evdev::{DeviceCaps, ROUTER};

    let (id, _node) = ROUTER.register_device(DeviceCaps::new());

    let dir = DevInputDir;
    let entries = dir.enumerate(0, 32);
    let found = entries.iter().any(|(name, _)| name.starts_with("event"));
    ROUTER.unregister_device(id);

    if !found {
        return TestResult::Fail("enumerate did not find any event* entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_dir_enumerate_finds_event0
);

/// A chown/chmod on an evdev node must OUTLIVE the fd that made it.
///
/// udev applies `GROUP="input", MODE="0660"` to every `/dev/input/event*`
/// (50-udev-default.rules). `InputEventFile` implemented neither setter, so
/// the trait defaults returned `Unsupported` and udev logged, once its event
/// loop finally survived long enough to get here:
///
/// ```text
/// event1: Failed to set owner/mode of /dev/input/event1 to uid=0, gid=104,
///         mode=0660: Operation not supported
/// ```
///
/// The node then stayed root:root. That reads as cosmetic because the mode was
/// already 0660 — but 0660 root:root cannot be opened by a compositor running
/// as uid 1000, which is the same failure shape that supplementary-group DAC
/// support was added for on the DRM nodes.
///
/// The assertion is deliberately made through a SECOND, freshly-opened handle:
/// every `open()` builds a new `InputEventFile`, so state kept on the instance
/// would pass a same-handle read-back while still being useless to the next
/// opener. This is the property that forced a shared node table.
fn smoke_dev_input_chown_persists_across_reopen() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile};
    use crate::FileOps;
    use narf_input::evdev::{DeviceCaps, ROUTER};

    const GID_INPUT: u32 = 104;
    let (id, _node) = ROUTER.register_device(DeviceCaps::new());
    let first = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None for live device");
        }
    };

    // Boot default: root:root, 0660 — what Linux's evdev creates before udev.
    let mut fail: Option<&'static str> = None;
    if first.owners() != (0, 0) {
        fail = Some("a fresh evdev node did not start out root-owned");
    }
    if fail.is_none() && first.stat().mode.perms != 0o660 {
        fail = Some("a fresh evdev node did not start at mode 0660");
    }

    // What udev does.
    if fail.is_none() {
        if poll_once_devfs_input(first.set_owners(0, GID_INPUT)).is_none() {
            fail = Some("set_owners returned Pending");
        } else if poll_once_devfs_input(first.set_perms(0o660)).is_none() {
            fail = Some("set_perms returned Pending");
        }
    }
    // udev closes its fd; the compositor opens its own later.
    drop(first);

    if fail.is_none() {
        match InputEventFile::open(id, DeviceKind::Hardware) {
            Some(second) => {
                if second.owners() != (0, GID_INPUT) {
                    fail = Some("chown did not survive reopen — a later opener sees root:root");
                } else if second.stat().mode.perms != 0o660 {
                    fail = Some("mode did not survive reopen");
                }
            }
            None => fail = Some("reopen returned None for live device"),
        }
    }

    ROUTER.unregister_device(id);
    match fail {
        Some(m) => TestResult::Fail(m),
        None => TestResult::Pass,
    }
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_chown_persists_across_reopen
);

// ── Evdev durable readiness ─────────────────────────────────────────────────

static DEV_INPUT_READINESS_WAKE_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// A waker that records an IRQ-safe readiness wake without allocating.
fn dev_input_counting_waker() -> core::task::Waker {
    unsafe fn clone(_: *const ()) -> core::task::RawWaker {
        raw()
    }
    unsafe fn wake(_: *const ()) {
        DEV_INPUT_READINESS_WAKE_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    unsafe fn wake_by_ref(_: *const ()) {
        DEV_INPUT_READINESS_WAKE_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    unsafe fn drop(_: *const ()) {}
    fn raw() -> core::task::RawWaker {
        const VTABLE: core::task::RawWakerVTable =
            core::task::RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        core::task::RawWaker::new(core::ptr::null(), &VTABLE)
    }
    // SAFETY: the vtable never dereferences its null data pointer, and clone
    // produces an equivalent valid RawWaker.
    unsafe { core::task::Waker::from_raw(raw()) }
}

/// A `/dev/input/eventN` poller must use the router's durable per-device cell:
/// dispatch wakes this poller directly, and draining the final event clears the
/// level before the next arm. This prevents input activity from waking every
/// unrelated desktop I/O waiter through the old global notify bridge.
fn smoke_dev_input_dispatch_wakes_only_its_durable_poller() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::{FileOps, POLL_IN};
    use narf_input::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};

    let (id, node) = ROUTER.register_device(DeviceCaps::new());
    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(file) => file,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("could not open the newly registered evdev node");
        }
    };
    let waker = dev_input_counting_waker();
    DEV_INPUT_READINESS_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);

    let failure = match file.arm_readiness(0xE0D0, POLL_IN, &waker) {
        Some(core::task::Poll::Pending) => {
            node.dispatch(EvdevEvent {
                time: 1,
                type_: EventType::Key,
                code: 30,
                value: 1,
            });
            node.dispatch(EvdevEvent::syn_report(1));
            if DEV_INPUT_READINESS_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
                Some("evdev dispatch did not wake its armed poller")
            } else if file.poll_readiness() & POLL_IN == 0 {
                Some("evdev dispatch did not publish POLLIN")
            } else if !matches!(
                file.arm_readiness(0xE0D0, POLL_IN, &waker),
                Some(core::task::Poll::Ready(mask)) if mask & POLL_IN != 0
            ) {
                Some("armed evdev poller did not observe the dispatched event")
            } else {
                let mut buf = [0u8; 2 * LINUX_INPUT_EVENT_SIZE];
                match poll_once_devfs_input(file.read(0, &mut buf)) {
                    Some(Ok(n)) if n == buf.len() => {
                        match file.arm_readiness(0xE0D1, POLL_IN, &waker) {
                            Some(core::task::Poll::Pending) => {
                                file.disarm_readiness(0xE0D1);
                                None
                            }
                            _ => Some("evdev readiness remained set after its ring was drained"),
                        }
                    }
                    _ => Some("could not drain the dispatched evdev event"),
                }
            }
        }
        _ => Some("empty evdev node did not expose a pending durable readiness arm"),
    };

    ROUTER.unregister_device(id);
    match failure {
        Some(reason) => TestResult::Fail(reason),
        None => TestResult::Pass,
    }
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_dispatch_wakes_only_its_durable_poller
);

/// `EVDEV_NODE_META` keys an `eventN` by its device id and never removes
/// entries. That is only safe because `ROUTER.register_device` allocates ids
/// monotonically (`next_id += 1`) and never recycles them after an
/// unregister — so a replugged device gets a FRESH node rather than
/// inheriting the previous occupant's uid/gid.
///
/// That invariant lives in another crate (`narf-input`), where a future
/// free-list or id-reuse optimisation would silently hand a new device the
/// old one's permissions — a comment in this file would keep looking correct
/// while being wrong. Pin it here instead.
fn smoke_evdev_device_ids_are_never_recycled() -> TestResult {
    use narf_input::evdev::{DeviceCaps, ROUTER};

    let (first, _n1) = ROUTER.register_device(DeviceCaps::new());
    ROUTER.unregister_device(first);
    let (second, _n2) = ROUTER.register_device(DeviceCaps::new());
    ROUTER.unregister_device(second);

    if second == first {
        // Reusing the id would make a fresh device inherit the previous
        // node's ownership out of EVDEV_NODE_META.
        return TestResult::Fail(
            "device id was recycled after unregister — evdev node ownership can leak between devices",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_evdev_device_ids_are_never_recycled
);

/// 2. InputEventFile read with empty ring + zero-size buf → 0 bytes (non-blocking).
fn smoke_dev_input_read_zero_buf_non_blocking() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile};
    use crate::FileOps;
    use narf_input::evdev::{DeviceCaps, ROUTER};

    let (id, _node) = ROUTER.register_device(DeviceCaps::new());
    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None for live device");
        }
    };

    let mut buf = [];
    let result = poll_once_devfs_input(file.read(0, &mut buf));
    ROUTER.unregister_device(id);

    match result {
        Some(Ok(0)) => TestResult::Pass,
        Some(Ok(n)) => {
            let _ = n;
            TestResult::Fail("empty buf read returned non-zero byte count")
        }
        Some(Err(_)) => TestResult::Fail("empty buf read returned error"),
        None => TestResult::Fail("empty buf read returned Pending"),
    }
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_read_zero_buf_non_blocking
);

/// 3. InputEventFile read with 1 event available → exactly one 24-byte
///    Linux `input_event`, with tv_sec/tv_usec present and type/code/value
///    unpacking to the event that was dispatched.
fn smoke_dev_input_read_one_event_correct_layout() -> TestResult {
    use crate::devfs_input::evdev_tests::ioctl_into;
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::FileOps;
    use narf_input::evdev::key::KEY_A;
    use narf_input::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let (id, node) = ROUTER.register_device(caps);

    // `time` is monotonic nanoseconds; the split is sec = ns / 1e9,
    // usec = (ns % 1e9) / 1000. Pick a value giving tv_sec=2, tv_usec=500.
    let now = 2_000_500_000u64;
    let sent = EvdevEvent {
        time: now,
        type_: EventType::Key,
        code: KEY_A,
        value: 1,
    };

    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None");
        }
    };
    // EVIOCSCLOCKID(CLOCK_MONOTONIC): report the stamp as the driver made
    // it, as libinput asks for.
    if ioctl_into(&file, 0x4004_45a0, &mut 1u32.to_ne_bytes()) != Ok(0) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EVIOCSCLOCKID refused CLOCK_MONOTONIC");
    }
    node.dispatch(sent);
    node.dispatch(EvdevEvent::syn_report(now));

    let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE];
    let result = poll_once_devfs_input(file.read(0, &mut buf));
    ROUTER.unregister_device(id);

    match result {
        Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE => {}
        Some(Ok(_)) => {
            return TestResult::Fail("read did not return exactly one 24-byte record");
        }
        _ => return TestResult::Fail("read failed or returned Pending"),
    }

    // Decode the 24-byte Linux input_event: tv_sec(8) tv_usec(8) type(2)
    // code(2) value(4), all little-endian.
    let tv_sec = i64::from_le_bytes(buf[0..8].try_into().unwrap());
    let tv_usec = i64::from_le_bytes(buf[8..16].try_into().unwrap());
    let raw_type = u16::from_le_bytes(buf[16..18].try_into().unwrap());
    let code = u16::from_le_bytes(buf[18..20].try_into().unwrap());
    let value = i32::from_le_bytes(buf[20..24].try_into().unwrap());

    if tv_sec != 2 || tv_usec != 500 {
        return TestResult::Fail("tv_sec/tv_usec did not split the timestamp correctly");
    }
    if raw_type != EventType::Key as u16 {
        return TestResult::Fail("event type mismatch in serialised bytes");
    }
    if code != KEY_A {
        return TestResult::Fail("event code mismatch");
    }
    if value != 1 {
        return TestResult::Fail("event value mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_read_one_event_correct_layout
);

/// 4. InputEventFile read with 5 events available and a 10-event buffer →
///    exactly those and their SYN_REPORT returned in one call.
fn smoke_dev_input_read_five_events_in_one_call() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::FileOps;
    use narf_input::evdev::key::KEY_A;
    use narf_input::evdev::{DeviceCaps, EvdevEvent, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let (id, node) = ROUTER.register_device(caps);

    let now = narf_time::now_cycles();
    for v in 0i32..5 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: KEY_A,
            value: v,
        });
    }
    // Nothing is readable until the frame is closed.
    node.dispatch(EvdevEvent::syn_report(now));

    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None");
        }
    };

    let mut buf = [0u8; LINUX_INPUT_EVENT_SIZE * 10];
    let result = poll_once_devfs_input(file.read(0, &mut buf));
    ROUTER.unregister_device(id);

    match result {
        Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE * 6 => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("read returned wrong byte count for 5 events"),
        _ => TestResult::Fail("read failed or returned Pending"),
    }
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_read_five_events_in_one_call
);

/// 5. Write to hardware device: the blanket denial stands for
///    everything except the narrow LED-output path (issue #768).
///    Denied: any non-LED record (the original all-zeros case, and
///    EV_KEY above all — arbitrary input injection into a hardware
///    device must stay impossible); an EV_LED record for a device
///    with no LED capability; a mixed buffer (validated whole —
///    nothing from it is dispatched); an EV_LED record naming a
///    code the device does not declare; a SYN_REPORT for a device
///    that has no LED.
///    Accepted: a buffer of declared EV_LED codes on an LED-capable
///    device, with the SYN_REPORT that closes them.
fn smoke_dev_input_write_hardware_denied() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::{FileOps, FsError};
    use narf_input::evdev::key::KEY_A;
    use narf_input::evdev::{led, DeviceCaps, EventType, ROUTER};

    fn record(type_: EventType, code: u16, value: i32) -> [u8; LINUX_INPUT_EVENT_SIZE] {
        let mut r = [0u8; LINUX_INPUT_EVENT_SIZE];
        r[16..18].copy_from_slice(&(type_ as u16).to_le_bytes());
        r[18..20].copy_from_slice(&code.to_le_bytes());
        r[20..24].copy_from_slice(&value.to_le_bytes());
        r
    }
    fn denied(file: &InputEventFile, buf: &[u8]) -> bool {
        matches!(
            poll_once_devfs_input(file.write(0, buf)),
            Some(Err(FsError::PermissionDenied))
        )
    }

    // A device with no capabilities at all (the original smoke's
    // device): every write shape is denied.
    let (id, _node) = ROUTER.register_device(DeviceCaps::new());
    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None");
        }
    };
    if !denied(&file, &[0u8; LINUX_INPUT_EVENT_SIZE]) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("all-zeros (EV_SYN) hardware write was not denied");
    }
    if !denied(&file, &record(EventType::Key, KEY_A, 1)) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EV_KEY hardware write was not denied (injection hole)");
    }
    if !denied(&file, &record(EventType::Led, led::LED_CAPSL, 1)) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EV_LED write to an LED-incapable device was not denied");
    }
    ROUTER.unregister_device(id);

    // An LED-capable device: the exception is exactly the LED path.
    let mut caps = DeviceCaps::new();
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    caps.add_led(led::LED_SCROLLL);
    let (id, _node) = ROUTER.register_device(caps);
    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None for LED device");
        }
    };
    // Mixed buffer: denied whole, and its LED record is NOT
    // dispatched (state stays dark).
    let mut mixed = [0u8; LINUX_INPUT_EVENT_SIZE * 2];
    mixed[..LINUX_INPUT_EVENT_SIZE].copy_from_slice(&record(EventType::Led, led::LED_CAPSL, 1));
    mixed[LINUX_INPUT_EVENT_SIZE..].copy_from_slice(&record(EventType::Key, KEY_A, 1));
    if !denied(&file, &mixed) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("mixed LED+KEY hardware write was not denied");
    }
    if ROUTER.led_state(id) != Some(0) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("denied mixed write dispatched its LED record");
    }
    // Undeclared LED code: denied.
    if !denied(&file, &record(EventType::Led, led::LED_MAIL, 1)) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EV_LED write with undeclared code was not denied");
    }
    // Pure declared EV_LED buffer: accepted.
    match poll_once_devfs_input(file.write(0, &record(EventType::Led, led::LED_CAPSL, 1))) {
        Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("pure declared EV_LED hardware write was not accepted");
        }
    }
    let state = ROUTER.led_state(id);
    if state != Some(1 << led::LED_CAPSL) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("accepted EV_LED write did not set the LED state");
    }
    // What libevdev and libinput write: the LEDs and a SYN_REPORT, which
    // makes them readable, stamped with the time of the write.
    let other = InputEventFile::open(id, DeviceKind::Hardware);
    let mut closed = [0u8; LINUX_INPUT_EVENT_SIZE * 2];
    closed[..LINUX_INPUT_EVENT_SIZE].copy_from_slice(&record(EventType::Led, led::LED_NUML, 1));
    let wrote = poll_once_devfs_input(file.write(0, &closed));
    let mut seen = [0u8; LINUX_INPUT_EVENT_SIZE * 4];
    let read = other
        .as_ref()
        .and_then(|other| poll_once_devfs_input(other.read(0, &mut seen)));
    // The same state again is no event, and a SYN_REPORT may come alone.
    let again = poll_once_devfs_input(file.write(0, &closed));
    let alone = poll_once_devfs_input(file.write(0, &[0u8; LINUX_INPUT_EVENT_SIZE]));
    let mut more = [0u8; LINUX_INPUT_EVENT_SIZE];
    let nothing = other
        .as_ref()
        .and_then(|other| poll_once_devfs_input(other.read(0, &mut more)));
    ROUTER.unregister_device(id);
    if !matches!(again, Some(Ok(n)) if n == closed.len())
        || !matches!(alone, Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE)
        || !matches!(nothing, Some(Err(FsError::WouldBlock)))
    {
        return TestResult::Fail("an LED write that changes nothing wakes nobody");
    }
    if !matches!(wrote, Some(Ok(n)) if n == closed.len())
        || !matches!(read, Some(Ok(n)) if n == closed.len())
    {
        return TestResult::Fail("an EV_LED write with its SYN_REPORT reaches other clients");
    }
    if seen[16..24] != closed[16..24] || seen[..16] == [0; 16] {
        return TestResult::Fail("the LED event, with a time");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_write_hardware_denied
);

/// 6. Write to UserDevice → event injected; reader sees it round-trip.
fn smoke_dev_input_write_uinput_injects_event() -> TestResult {
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::FileOps;
    use narf_input::evdev::key::KEY_A;
    use narf_input::evdev::{DeviceCaps, EventType, ROUTER};

    let mut caps = DeviceCaps::new();
    caps.add_key(KEY_A);
    let (id, _node) = ROUTER.register_device(caps);

    let file = match InputEventFile::open(id, DeviceKind::UserDevice) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None");
        }
    };

    // Each open has its own queue, so the reader has to be there first.
    let reader = match ROUTER.open_reader(id) {
        Some(r) => r,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open_reader returned None");
        }
    };

    // Build a 24-byte Linux input_event (tv_sec/tv_usec zero, EV_KEY KEY_A press).
    let mut payload = [0u8; LINUX_INPUT_EVENT_SIZE];
    payload[16..18].copy_from_slice(&(EventType::Key as u16).to_le_bytes());
    payload[18..20].copy_from_slice(&KEY_A.to_le_bytes());
    payload[20..24].copy_from_slice(&1i32.to_le_bytes());

    // Write the event via the uinput path.
    let write_result = poll_once_devfs_input(file.write(0, &payload));
    match write_result {
        Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("uinput write failed or returned wrong count");
        }
    }

    let ev_got = reader.poll_event();
    ROUTER.unregister_device(id);

    match ev_got {
        Some(e) if e.type_ == EventType::Key && e.code == KEY_A && e.value == 1 => TestResult::Pass,
        Some(_) => TestResult::Fail("injected event had wrong fields"),
        None => TestResult::Fail("reader saw no event after uinput write"),
    }
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_write_uinput_injects_event
);

/// 7. `/dev/input/event0` open by path resolves through DevDir → InputEventFile.
fn smoke_dev_input_open_by_path() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs, FileType};
    use narf_input::evdev::{DeviceCaps, ROUTER};

    let (id, _node) = ROUTER.register_device(DeviceCaps::new());
    let event_num = id.0 - 1;

    let auth = bootstrap_mount_authority();
    // Mount at a test-local path to avoid colliding with earlier smokes.
    let _ = registry().mount(&auth, "/dev", DevFs::new());

    // Build the path "/dev/input/eventN" for the device we just registered.
    let abs_path = alloc::format!("/dev/input/event{}", event_num);
    let result =
        registry().resolve_absolute(&abs_path, |fs, rel| crate::resolve(fs.root(), rel).ok());

    ROUTER.unregister_device(id);

    match result {
        Some(Some(file_ops)) => {
            // Confirm stat returns FileType::Special.
            if file_ops.stat().mode.file_type != FileType::Special {
                return TestResult::Fail("event file stat is not Special");
            }
            TestResult::Pass
        }
        Some(None) => TestResult::Fail("resolve returned None for event file"),
        None => TestResult::Fail("resolve_absolute did not find /dev mount"),
    }
}
kernel_test_in!("filesystem/devfs_input", smoke_dev_input_open_by_path);

static DEVFS_LED_SINK_LAST: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
static DEVFS_LED_SINK_CALLS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn devfs_recording_led_sink(bitmap: u16) {
    DEVFS_LED_SINK_LAST.store(bitmap, core::sync::atomic::Ordering::SeqCst);
    DEVFS_LED_SINK_CALLS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
}

/// 8b. Keyboard LED path (issue #768): a `write()` of an EV_LED
///     record on a HARDWARE device file is accepted (Linux evdev
///     injection), updates the core LED state, fires the producer
///     sink, and is reported back truthfully by EVIOCGLED;
///     EVIOCGBIT(EV_LED) reflects the declared ledbit.
fn smoke_dev_input_hardware_write_drives_leds() -> TestResult {
    use crate::devfs_input::evdev_tests::ioctl_into;
    use crate::devfs_input::{DeviceKind, InputEventFile, LINUX_INPUT_EVENT_SIZE};
    use crate::FileOps;
    use core::sync::atomic::Ordering;
    use narf_input::evdev::{led, DeviceCaps, EventType, ROUTER};

    fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((b'E' as u32) << 8) | nr
    }
    const READ: u32 = 2;

    DEVFS_LED_SINK_LAST.store(0, Ordering::SeqCst);
    DEVFS_LED_SINK_CALLS.store(0, Ordering::SeqCst);
    let mut caps = DeviceCaps::new();
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    caps.add_led(led::LED_SCROLLL);
    let (id, node) = ROUTER.register_device(caps);
    node.set_led_sink(devfs_recording_led_sink);

    let file = match InputEventFile::open(id, DeviceKind::Hardware) {
        Some(f) => f,
        None => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("open returned None");
        }
    };

    // One 24-byte Linux input_event record: EV_LED / LED_CAPSL / 1.
    let mut record = [0u8; LINUX_INPUT_EVENT_SIZE];
    record[16..18].copy_from_slice(&(EventType::Led as u16).to_le_bytes());
    record[18..20].copy_from_slice(&led::LED_CAPSL.to_le_bytes());
    record[20..24].copy_from_slice(&1i32.to_le_bytes());
    match poll_once_devfs_input(file.write(0, &record)) {
        Some(Ok(n)) if n == LINUX_INPUT_EVENT_SIZE => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("hardware write of EV_LED record was not accepted in full");
        }
    }
    if ROUTER.led_state(id) != Some(1 << led::LED_CAPSL) {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EV_LED write did not update the core LED state");
    }
    if DEVFS_LED_SINK_CALLS.load(Ordering::SeqCst) != 1
        || DEVFS_LED_SINK_LAST.load(Ordering::SeqCst) != (1 << led::LED_CAPSL)
    {
        ROUTER.unregister_device(id);
        return TestResult::Fail("producer sink did not fire with the CAPSL bitmap");
    }

    // EVIOCGLED(4) → byte 0 bit LED_CAPSL (1) set, all else zero.
    let mut ledbuf = [0u8; 4];
    let cmd = ioc(READ, 0x19, ledbuf.len() as u32);
    match ioctl_into(&file, cmd, &mut ledbuf) {
        Ok(n) if n as usize == ledbuf.len() => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("EVIOCGLED returned wrong count");
        }
    }
    if ledbuf != [0x02, 0, 0, 0] {
        ROUTER.unregister_device(id);
        return TestResult::Fail("EVIOCGLED did not report LED_CAPSL in bit 1");
    }

    // EVIOCGBIT(EV_LED, 4) → ledbit byte 0 has Num/Caps/Scroll.
    let mut ledbit = [0u8; 4];
    let cmd = ioc(READ, 0x20 + EventType::Led as u32, ledbit.len() as u32);
    match ioctl_into(&file, cmd, &mut ledbit) {
        Ok(n) if n as usize == ledbit.len() => {}
        _ => {
            ROUTER.unregister_device(id);
            return TestResult::Fail("EVIOCGBIT(EV_LED) returned wrong count");
        }
    }
    ROUTER.unregister_device(id);
    if ledbit[0] != 0b111 {
        return TestResult::Fail("EVIOCGBIT(EV_LED) did not reflect the declared lock LEDs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs_input",
    smoke_dev_input_hardware_write_drives_leds
);

/// MemFs hard links: `DirOps::link` must alias the SAME backing node
/// (a write through one name is visible through the other — the
/// Arc-clone-as-inode-refcount model), refuse to replace an existing
/// destination (EEXIST shape, unlike rename's atomic replace), refuse
/// a directory source, and report NotFound for a missing source.
fn smoke_filesystem_memfs_link_aliases_node() -> TestResult {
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
        // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
        // single-threaded test poll; the RawWaker is not used after this scope.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    use crate::{bootstrap_mount_authority, registry, FsError, MemFs, MountPoint};
    use narf_capabilities::{Cap, Grant};

    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("test-link", &[("orig", b"aa"), ("taken", b"x")]);
    let mount_handle = match registry().mount(&auth, "/test_link", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };

    // link orig → alias: success.
    let r = registry().resolve_parent_absolute("/test_link/orig", |_fs, parent, leaf| {
        poll_once(parent.link(leaf, "alias"))
    });
    if !matches!(r, Some(Some(Ok(())))) {
        let _ = registry().unmount(&mount_handle, "/test_link");
        return TestResult::Fail("link(orig, alias) should succeed");
    }

    // Write through `orig`, read through `alias` — one backing node.
    let wrote = registry().resolve_absolute("/test_link/orig", |fs, rel| {
        crate::resolve(fs.root(), rel)
            .ok()
            .and_then(|ops| poll_once(ops.write(0, b"zz")))
            .is_some_and(|r| r.is_ok())
    });
    if wrote != Some(true) {
        let _ = registry().unmount(&mount_handle, "/test_link");
        return TestResult::Fail("write through orig failed");
    }
    let read_back = registry().resolve_absolute("/test_link/alias", |fs, rel| {
        let mut buf = [0u8; 2];
        crate::resolve(fs.root(), rel)
            .ok()
            .and_then(|ops| poll_once(ops.read(0, &mut buf)))
            .is_some_and(|r| r.is_ok())
            .then_some(buf)
    });
    if read_back != Some(Some(*b"zz")) {
        let _ = registry().unmount(&mount_handle, "/test_link");
        return TestResult::Fail("write via orig not visible via alias (not one node)");
    }

    // Existing destination → Busy (EEXIST shape).
    let r = registry().resolve_parent_absolute("/test_link/orig", |_fs, parent, leaf| {
        poll_once(parent.link(leaf, "taken"))
    });
    if !matches!(r, Some(Some(Err(FsError::Busy)))) {
        let _ = registry().unmount(&mount_handle, "/test_link");
        return TestResult::Fail("link onto an existing name must be Busy");
    }

    // Missing source → NotFound.
    let r = registry().resolve_parent_absolute("/test_link/ghost", |_fs, parent, leaf| {
        poll_once(parent.link(leaf, "whatever"))
    });
    if !matches!(r, Some(Some(Err(FsError::NotFound)))) {
        let _ = registry().unmount(&mount_handle, "/test_link");
        return TestResult::Fail("link from a missing source must be NotFound");
    }

    let _ = registry().unmount(&mount_handle, "/test_link");
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_memfs_link_aliases_node);

/// O_TMPFILE end-to-end at the VFS layer: mint an anonymous (nameless)
/// inode with `new_anon_memfile`, write bytes, read them back, stat the
/// size — the fd-facing operations the open handler installs — then
/// materialise it via `DirOps::link_node` (the `linkat(AT_EMPTY_PATH)`
/// step) and confirm the named path now resolves to the SAME inode with
/// the written contents. Also checks `supports_tmpfile()` is true for
/// memfs and false (with `link_node` → Unsupported) for a directory whose
/// filesystem can't hold an externally-minted node, which is the
/// EOPNOTSUPP fall-back the open handler reports.
fn smoke_filesystem_o_tmpfile_link_node() -> TestResult {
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
        // SAFETY: the no-op/no-clone waker vtable is sound for a single
        // synchronous poll; the RawWaker does not escape this scope.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: `fut` is a local mut binding that outlives this block and
        // is never moved after being pinned.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    use crate::{
        bootstrap_mount_authority, new_anon_memfile, registry, DirEntry, DirOps, FileOps, FsError,
        FsInstance, MemFs, MountPoint,
    };
    use alloc::sync::Arc;
    use narf_capabilities::{Cap, Grant};

    // The anonymous inode the open handler mints for O_TMPFILE.
    let node = new_anon_memfile();

    // Directory backing memfs must advertise tmpfile support.
    let dir_fs = MemFs::new("tmpfile-support-probe");
    if !dir_fs.root().supports_tmpfile() {
        return TestResult::Fail("memfs directory must support O_TMPFILE");
    }

    // Write + read-back + stat through the nameless inode (the fd path).
    if !matches!(poll_once(node.write(0, b"tmpfile-bytes")), Some(Ok(13))) {
        return TestResult::Fail("write to anon O_TMPFILE inode failed");
    }
    let mut rb = [0u8; 13];
    if !matches!(poll_once(node.read(0, &mut rb)), Some(Ok(13))) || &rb != b"tmpfile-bytes" {
        return TestResult::Fail("read-back from anon O_TMPFILE inode wrong");
    }
    if node.stat().size != 13 {
        return TestResult::Fail("stat size on anon O_TMPFILE inode wrong");
    }
    // ftruncate then re-stat (fstat/ftruncate ride the same FileOps).
    if poll_once(node.truncate(5)).is_none() || node.stat().size != 5 {
        return TestResult::Fail("ftruncate on anon O_TMPFILE inode wrong");
    }

    // Materialise: linkat(AT_EMPTY_PATH) → link_node into a mounted dir.
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = MemFs::new("tmpfile-mat");
    let mount_handle = match registry().mount(&auth, "/tmpfile_mat", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("memfs mount failed"),
    };
    let r = registry().resolve_absolute("/tmpfile_mat", |fs, _rel| {
        poll_once(fs.root().link_node("published", Arc::clone(&node)))
    });
    if !matches!(r, Some(Some(Ok(())))) {
        let _ = registry().unmount(&mount_handle, "/tmpfile_mat");
        return TestResult::Fail("link_node materialisation should succeed");
    }

    // The named path now resolves to the SAME inode: it reads the exact
    // (truncated) bytes and any subsequent write through the fd is visible.
    let read_named = registry().resolve_absolute("/tmpfile_mat/published", |fs, rel| {
        let mut buf = [0u8; 5];
        crate::resolve(fs.root(), rel)
            .ok()
            .and_then(|ops| poll_once(ops.read(0, &mut buf)))
            .is_some_and(|r| r.is_ok())
            .then_some(buf)
    });
    if read_named != Some(Some(*b"tmpfi")) {
        let _ = registry().unmount(&mount_handle, "/tmpfile_mat");
        return TestResult::Fail("materialised name doesn't read the inode's bytes");
    }
    // Aliasing: write through the original fd handle, see it under the name.
    if !matches!(poll_once(node.write(0, b"ALIAS")), Some(Ok(5))) {
        let _ = registry().unmount(&mount_handle, "/tmpfile_mat");
        return TestResult::Fail("write via fd after link failed");
    }
    let alias_seen = registry().resolve_absolute("/tmpfile_mat/published", |fs, rel| {
        let mut buf = [0u8; 5];
        crate::resolve(fs.root(), rel)
            .ok()
            .and_then(|ops| poll_once(ops.read(0, &mut buf)))
            .is_some_and(|r| r.is_ok())
            .then_some(buf)
    });
    if alias_seen != Some(Some(*b"ALIAS")) {
        let _ = registry().unmount(&mount_handle, "/tmpfile_mat");
        return TestResult::Fail("fd write not visible via materialised name (not one inode)");
    }

    // link_node onto an existing name → Busy (linkat never replaces).
    let again = registry().resolve_absolute("/tmpfile_mat", |fs, _rel| {
        poll_once(fs.root().link_node("published", new_anon_memfile()))
    });
    if !matches!(again, Some(Some(Err(FsError::Busy)))) {
        let _ = registry().unmount(&mount_handle, "/tmpfile_mat");
        return TestResult::Fail("link_node onto an existing name must be Busy");
    }
    let _ = registry().unmount(&mount_handle, "/tmpfile_mat");

    // EOPNOTSUPP fall-back: a directory whose FS can't hold an
    // externally-minted node reports it unsupported and rejects link_node.
    struct RoDir;
    impl DirOps for RoDir {
        fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> alloc::boxed::Box<dyn Iterator<Item = DirEntry> + 'a> {
            alloc::boxed::Box::new(core::iter::empty())
        }
    }
    let ro = RoDir;
    if ro.supports_tmpfile() {
        return TestResult::Fail("a non-tmpfs directory must report no O_TMPFILE support");
    }
    if !matches!(
        poll_once(ro.link_node("x", new_anon_memfile())),
        Some(Err(FsError::Unsupported))
    ) {
        return TestResult::Fail("link_node on a non-supporting dir must be Unsupported");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_filesystem_o_tmpfile_link_node);

// ── resolve_async NoFollow (readlink / lstat) semantics ────────────
//
// These exercise the `follow_final` param threaded through the VFS
// walker: readlink / lstat / *_NOFOLLOW must operate on a final
// symlink itself, while intermediate symlinks are always followed and
// the FOLLOW path keeps resolving the target.

fn poll_once_resolve<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::pin::pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    unsafe fn no_clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    unsafe fn no_op(_: *const ()) {}
    const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
    // SAFETY: `VTAB`'s callbacks are all no-ops over a null data pointer,
    // satisfying the Waker::from_raw contract.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTAB)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

// Build a MemFs shaped like:
//   /link    -> "target"   (final symlink under test)
//   /target  = regular file "hello"
//   /dir     = directory containing /dir/leaf = "inside"
//   /dsym    -> "dir"       (symlink-to-directory, an intermediate hop)
fn build_symlink_fs() -> alloc::sync::Arc<crate::MemFs> {
    use crate::FsInstance;
    let fs = alloc::sync::Arc::new(crate::MemFs::new("symlink-resolve-test"));
    let root = fs.root();
    poll_once_resolve(root.symlink("link", "target"))
        .and_then(|r| r.ok())
        .expect("mint /link");
    let target = poll_once_resolve(root.create("target"))
        .and_then(|r| r.ok())
        .expect("mint /target");
    poll_once_resolve(target.write(0, b"hello"))
        .and_then(|r| r.ok())
        .expect("write /target");
    let dir = poll_once_resolve(root.mkdir("dir"))
        .and_then(|r| r.ok())
        .expect("mkdir /dir");
    let leaf = poll_once_resolve(dir.create("leaf"))
        .and_then(|r| r.ok())
        .expect("mint /dir/leaf");
    poll_once_resolve(leaf.write(0, b"inside"))
        .and_then(|r| r.ok())
        .expect("write /dir/leaf");
    poll_once_resolve(root.symlink("dsym", "dir"))
        .and_then(|r| r.ok())
        .expect("mint /dsym");
    fs
}

fn ftype_of(f: &alloc::sync::Arc<dyn crate::FileOps>) -> crate::FileType {
    poll_once_resolve(f.stat_async())
        .and_then(|r| r.ok())
        .map(|s| s.mode.file_type)
        .unwrap_or(crate::FileType::File)
}

// (1) NoFollow of a final symlink returns the Symlink node itself; its
//     read yields the target string ("target") — this is what readlink
//     copies to the user buffer.
fn smoke_fs_resolve_nofollow_returns_symlink() -> TestResult {
    let fs = build_symlink_fs();
    let node = match poll_once_resolve(crate::resolve_async_nofollow(
        crate::FsInstance::root(&*fs),
        "link",
    )) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("resolve_async_nofollow(link) failed"),
    };
    if ftype_of(&node) != crate::FileType::Symlink {
        return TestResult::Fail("NoFollow final symlink did not return a Symlink node");
    }
    let mut buf = [0u8; 32];
    match poll_once_resolve(node.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"target" => TestResult::Pass,
        _ => TestResult::Fail("symlink node did not read back its target bytes"),
    }
}
kernel_test_in!("filesystem", smoke_fs_resolve_nofollow_returns_symlink);

// (2) Follow of the same final symlink resolves to the TARGET's node
//     (a regular file whose contents are "hello").
fn smoke_fs_resolve_follow_reaches_target() -> TestResult {
    let fs = build_symlink_fs();
    let node = match poll_once_resolve(crate::resolve_async(crate::FsInstance::root(&*fs), "link"))
    {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("resolve_async(link) failed"),
    };
    if ftype_of(&node) != crate::FileType::File {
        return TestResult::Fail("Follow of final symlink did not reach the target file");
    }
    let mut buf = [0u8; 32];
    match poll_once_resolve(node.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"hello" => TestResult::Pass,
        _ => TestResult::Fail("followed target did not read back its file contents"),
    }
}
kernel_test_in!("filesystem", smoke_fs_resolve_follow_reaches_target);

// (3) Under NoFollow, an INTERMEDIATE symlink-to-directory is still
//     followed: /dsym/leaf (dsym -> dir) resolves to /dir/leaf.
fn smoke_fs_resolve_nofollow_follows_intermediate_symlink() -> TestResult {
    let fs = build_symlink_fs();
    let node = match poll_once_resolve(crate::resolve_async_nofollow(
        crate::FsInstance::root(&*fs),
        "dsym/leaf",
    )) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("resolve_async_nofollow(dsym/leaf) failed"),
    };
    if ftype_of(&node) != crate::FileType::File {
        return TestResult::Fail("intermediate symlink-to-dir was not followed under NoFollow");
    }
    let mut buf = [0u8; 32];
    match poll_once_resolve(node.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"inside" => TestResult::Pass,
        _ => TestResult::Fail("dsym/leaf did not read back /dir/leaf contents"),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_fs_resolve_nofollow_follows_intermediate_symlink
);
// ── fstype registry (fs_registry) ──────────────────────────────────
//
// A third-party crate can register a mountable fstype via
// `register_fstype`, after which `sys_mount` builds it through
// `lookup_fstype`. We can't drive the full `sys_mount` syscall from a
// kernel test, so exercise the registry API directly: register a
// trivial custom fstype (returns a seeded `MemFs`), look it up, build,
// `mount_arc` it, and resolve the seeded file through the mount.
fn smoke_fs_registry_custom_fstype_mounts() -> TestResult {
    use crate::{
        bootstrap_mount_authority, lookup_fstype, register_fstype, registry, resolve, FsError,
        FsInstance, MemFs,
    };
    use alloc::sync::Arc;

    // A builder for a custom "smokefs" type. Seeds one file so a
    // resolve() through the mount can confirm a working FsInstance.
    fn build_smokefs(_source: &str, _data: &str) -> Result<Arc<dyn FsInstance>, FsError> {
        let fs = MemFs::with_seeds("smokefs", &[("greeting", b"hi")]);
        Ok(Arc::new(fs) as Arc<dyn FsInstance>)
    }

    register_fstype("smokefs", build_smokefs);

    // An unregistered type must not resolve.
    if lookup_fstype("definitely-not-registered").is_some() {
        return TestResult::Fail("lookup_fstype returned Some for an unregistered type");
    }

    let builder = match lookup_fstype("smokefs") {
        Some(b) => b,
        None => return TestResult::Fail("lookup_fstype(smokefs) returned None after register"),
    };

    let fs = match builder.init(&crate::MountRequest {
        fs_type: "smokefs",
        source: "some-source",
        options: "some-data",
        uid: 0,
        gid: 0,
        umask: 0o022,
        initial_namespace: true,
        read_only: false,
    }) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("smokefs builder returned Err"),
    };

    let authority = bootstrap_mount_authority();
    let _handle = match registry().mount_arc(&authority, "/smoke-registry", fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount_arc refused a live authority"),
    };

    let stat_opt = registry()
        .with_mount("/smoke-registry", |fs| {
            let file = resolve(fs.root(), "greeting").ok()?;
            Some(file.stat())
        })
        .flatten();

    match stat_opt {
        Some(s) if s.size == 2 => TestResult::Pass,
        Some(_) => TestResult::Fail("seeded file resolved with wrong size"),
        None => TestResult::Fail("resolve(greeting) failed through the registered mount"),
    }
}
kernel_test_in!("filesystem", smoke_fs_registry_custom_fstype_mounts);
// ── FUSE subsystem smokes ──────────────────────────────────────────
//
// These exercise the full FUSE client path — connection transport,
// `/dev/fuse` device, `FuseFs` VFS bridge — against a tiny in-kernel
// emulated daemon (no real userspace program). The daemon and the VFS
// client run as two cooperative tasks on the test scheduler; the client's
// reply-futures self-wake so `run_until_empty` interleaves both until the
// exchange completes.

/// Assert the wire-struct sizes match Linux `include/uapi/linux/fuse.h`
/// so ABI drift against a real virtiofsd/libfuse daemon is caught.
fn smoke_fs_fuse_struct_sizes() -> TestResult {
    use crate::fuse::*;
    use core::mem::size_of;
    if size_of::<FuseInHeader>() != 40 {
        return TestResult::Fail("fuse_in_header != 40");
    }
    if size_of::<FuseOutHeader>() != 16 {
        return TestResult::Fail("fuse_out_header != 16");
    }
    if size_of::<FuseInitIn>() != 64 {
        return TestResult::Fail("fuse_init_in != 64");
    }
    if size_of::<FuseInitOut>() != 64 {
        return TestResult::Fail("fuse_init_out != 64");
    }
    if size_of::<FuseAttr>() != 88 {
        return TestResult::Fail("fuse_attr != 88");
    }
    if size_of::<FuseEntryOut>() != 128 {
        return TestResult::Fail("fuse_entry_out != 128");
    }
    if size_of::<FuseAttrOut>() != 104 {
        return TestResult::Fail("fuse_attr_out != 104");
    }
    if size_of::<FuseGetattrIn>() != 16 {
        return TestResult::Fail("fuse_getattr_in != 16");
    }
    if size_of::<FuseOpenIn>() != 8 {
        return TestResult::Fail("fuse_open_in != 8");
    }
    if size_of::<FuseOpenOut>() != 16 {
        return TestResult::Fail("fuse_open_out != 16");
    }
    if size_of::<FuseReadIn>() != 40 {
        return TestResult::Fail("fuse_read_in != 40");
    }
    if size_of::<FuseWriteIn>() != 40 {
        return TestResult::Fail("fuse_write_in != 40");
    }
    if size_of::<FuseWriteOut>() != 8 {
        return TestResult::Fail("fuse_write_out != 8");
    }
    if size_of::<FuseMknodIn>() != 16 {
        return TestResult::Fail("fuse_mknod_in != 16");
    }
    if size_of::<FuseMkdirIn>() != 8 {
        return TestResult::Fail("fuse_mkdir_in != 8");
    }
    if size_of::<FuseRenameIn>() != 8 {
        return TestResult::Fail("fuse_rename_in != 8");
    }
    if size_of::<FuseLinkIn>() != 8 {
        return TestResult::Fail("fuse_link_in != 8");
    }
    if size_of::<FuseCreateIn>() != 16 {
        return TestResult::Fail("fuse_create_in != 16");
    }
    if size_of::<FuseSetattrIn>() != 88 {
        return TestResult::Fail("fuse_setattr_in != 88");
    }
    if size_of::<FuseReleaseIn>() != 24 {
        return TestResult::Fail("fuse_release_in != 24");
    }
    if size_of::<FuseForgetIn>() != 8 {
        return TestResult::Fail("fuse_forget_in != 8");
    }
    if size_of::<FuseDirent>() != 24 {
        return TestResult::Fail("fuse_dirent header != 24");
    }
    if size_of::<FuseDirentPlus>() != 152 {
        return TestResult::Fail("fuse_direntplus header != 152");
    }
    if size_of::<FuseForgetOne>() != 16 || size_of::<FuseBatchForgetIn>() != 8 {
        return TestResult::Fail("fuse batch-forget layouts drifted");
    }
    if size_of::<FuseSyncfsIn>() != 8 {
        return TestResult::Fail("fuse_syncfs_in != 8");
    }
    if size_of::<FuseIoctlIn>() != 32
        || size_of::<FuseIoctlOut>() != 16
        || size_of::<FuseIoctlIovec>() != 16
    {
        return TestResult::Fail("FUSE ioctl wire layouts drifted");
    }
    if size_of::<FuseStatxIn>() != 24
        || size_of::<FuseStatx>() != 256
        || size_of::<FuseStatxOut>() != 288
        || size_of::<FuseCopyFileRangeOut>() != 8
    {
        return TestResult::Fail("FUSE 7.45 wire layouts drifted");
    }
    if size_of::<FuseBmapIn>() != 16
        || size_of::<FuseBmapOut>() != 8
        || size_of::<FuseSetupMappingIn>() != 40
        || size_of::<FuseRemoveMappingIn>() != 4
        || size_of::<FuseRemoveMappingOne>() != 16
    {
        return TestResult::Fail("FUSE mapping wire layouts drifted");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_struct_sizes);

fn smoke_fs_fuse_syncfs_enosys_is_cached() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::FuseConnection;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static REQUESTS: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    REQUESTS.store(0, Ordering::Relaxed);
    narf_scheduler::__reset_queues_for_test();

    let conn = Arc::new(FuseConnection::new());
    let daemon_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        for _ in 0..1024 {
            if let Some(request) = daemon_conn.dequeue_request() {
                let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
                    OUTCOME.store(3, Ordering::Relaxed);
                    return;
                };
                if header.opcode != FuseOpcode::Syncfs as u32 {
                    OUTCOME.store(4, Ordering::Relaxed);
                    return;
                }
                REQUESTS.fetch_add(1, Ordering::Relaxed);
                let reply = fuse_reply(header.unique, -38, &[]);
                let _ = daemon_conn.complete_reply(&reply);
            } else if OUTCOME.load(Ordering::Relaxed) != 0 {
                return;
            } else {
                narf_scheduler::yield_now().await;
            }
        }
        OUTCOME.store(5, Ordering::Relaxed);
    });

    let client_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        let result = client_conn.request_syncfs().await;
        let cached = client_conn.request_syncfs().await;
        OUTCOME.store(
            if result.is_ok() && cached.is_ok() {
                1
            } else {
                2
            },
            Ordering::Relaxed,
        );
    });
    narf_scheduler::run_until_empty();

    match (
        OUTCOME.load(Ordering::Relaxed),
        REQUESTS.load(Ordering::Relaxed),
    ) {
        (1, 1) if conn.dequeue_request().is_none() => TestResult::Pass,
        (1, _) => TestResult::Fail("FUSE_SYNCFS ENOSYS was not cached"),
        (2, _) => TestResult::Fail("FUSE_SYNCFS ENOSYS did not succeed"),
        (3, _) => TestResult::Fail("FUSE_SYNCFS request header malformed"),
        (4, _) => TestResult::Fail("unexpected opcode in syncfs fallback"),
        _ => TestResult::Fail("FUSE_SYNCFS fallback tasks did not complete"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_syncfs_enosys_is_cached);

/// A FUSE superblock's shutdown does not wait on its daemon. Linux's
/// `fuse_kill_sb_anon` aborts the connection (`fuse_sb_destroy`) before
/// `kill_anon_super` syncs, so the sync's FUSE_SYNCFS fails at once. Nobody
/// serves this connection, as with a daemon that has stopped answering: the
/// shutdown waited for a reply forever and held the deferred worker, with
/// every superblock queued behind it.
fn smoke_fs_fuse_shutdown_does_not_wait_on_the_daemon() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;

    let auth = crate::bootstrap_mount_authority();
    let conn = Arc::new(FuseConnection::new());
    let fs: Arc<dyn FsInstance> = Arc::new(FuseFs::new("fuse", Arc::clone(&conn)));
    let path = "/__narf_fuse_shutdown";
    let Ok(handle) = crate::registry().mount_arc(&auth, path, Arc::clone(&fs)) else {
        return TestResult::Fail("mounting the FUSE superblock failed");
    };
    // An open file holds the superblock past the unmount; dropping it
    // queues the shutdown for the deferred worker (`delayed_mntput`).
    let pin = crate::super_active::activate(&fs, None);
    let _ = crate::registry().unmount(&handle, path);
    drop(fs);
    drop(pin);
    if !crate::__test_flush_deactivations() {
        return TestResult::Fail("the FUSE superblock's shutdown waited on its daemon");
    }
    if conn.is_connected() {
        return TestResult::Fail("the last FUSE superblock's shutdown left its connection up");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_shutdown_does_not_wait_on_the_daemon
);

/// A daemon's `-errno` reply becomes the `FsError` the syscall layer turns
/// back into that same errno: Linux FUSE hands `out.h.error` to the caller
/// unchanged (`fuse_simple_request`). E2BIG (7) once fell into the
/// catch-all and came back as `Unsupported`; EINVAL is the control.
fn smoke_fs_fuse_reply_errno_e2big_round_trips() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader};
    use crate::fuse_conn::FuseConnection;
    use crate::FsError;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    for (errno, expected) in [
        (-7, FsError::ArgumentListTooLong),
        (-22, FsError::InvalidData),
    ] {
        let conn = Arc::new(FuseConnection::new());
        let mut future = alloc::boxed::Box::pin(conn.request_syncfs());
        let mut cx = Context::from_waker(Waker::noop());
        if !matches!(future.as_mut().poll(&mut cx), Poll::Pending) {
            return TestResult::Fail("FUSE_SYNCFS completed before the daemon replied");
        }
        let Some(request) = conn.dequeue_request() else {
            return TestResult::Fail("FUSE_SYNCFS request was not queued");
        };
        let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
            return TestResult::Fail("FUSE_SYNCFS request header malformed");
        };
        if conn
            .complete_reply(&fuse_reply(header.unique, errno, &[]))
            .is_err()
        {
            return TestResult::Fail("FUSE error reply was not accepted");
        }
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(Err(error)) if error == expected => {}
            Poll::Ready(_) => {
                return TestResult::Fail("a daemon -errno reply did not map to its FsError")
            }
            Poll::Pending => return TestResult::Fail("completed FUSE reply stayed pending"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_reply_errno_e2big_round_trips);

/// The node of a pathname Unix socket is made with FUSE_MKNOD, which has the
/// type and the permissions (`fuse_mknod`).
fn smoke_fs_fuse_makes_socket_nodes() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseEntryOut, FuseInHeader, FuseMknodIn, S_IFSOCK,
    };
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FileType, FsInstance};
    use alloc::sync::Arc;
    use core::mem::size_of;
    use core::task::{Context, Poll, Waker};

    const FUSE_MKNOD: u32 = 8;
    let conn = Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-socket", Arc::clone(&conn));
    let root = fs.root();
    let mut made = root.create_socket_with_attrs("s", 0o750, 1000, 1000);
    let mut cx = Context::from_waker(Waker::noop());
    if made.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("a socket node was made without the server");
    }
    let Some(request) = conn.dequeue_request() else {
        return TestResult::Fail("FUSE_MKNOD was not queued");
    };
    let body = request.get(size_of::<FuseInHeader>()..).unwrap_or(&[]);
    let name = body.get(size_of::<FuseMknodIn>()..).unwrap_or(&[]);
    let (Some(header), Some(input)) = (
        pod_from_bytes::<FuseInHeader>(&request),
        pod_from_bytes::<FuseMknodIn>(body),
    ) else {
        return TestResult::Fail("the FUSE_MKNOD request is malformed");
    };
    if header.opcode != FUSE_MKNOD || input.mode != S_IFSOCK | 0o750 || !name.starts_with(b"s\0") {
        return TestResult::Fail("the server was not asked for a socket node");
    }
    let entry = FuseEntryOut {
        nodeid: 2,
        attr: FuseAttr {
            ino: 2,
            mode: input.mode,
            nlink: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let reply = fuse_reply(header.unique, 0, &pod_as_bytes(&entry));
    if conn.complete_reply(&reply).is_err() {
        return TestResult::Fail("the FUSE_MKNOD reply was not accepted");
    }
    match made.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(file)) => {
            let mode = file.stat().mode;
            if mode.file_type != FileType::Socket || mode.perms != 0o750 {
                return TestResult::Fail("the node is not the socket that the server made");
            }
            TestResult::Pass
        }
        Poll::Ready(Err(_)) => TestResult::Fail("the server's node was not taken"),
        Poll::Pending => TestResult::Fail("completed FUSE reply stayed pending"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_makes_socket_nodes);

/// `create_new_entry`: a reply without a node of its own, or with one of another
/// type than was asked for, is EIO.
fn smoke_fs_fuse_checks_the_node_it_is_given() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseEntryOut, FuseInHeader, FUSE_ROOT_ID, S_IFREG,
        S_IFSOCK,
    };
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::sync::Arc;
    use core::task::{Context, Poll, Waker};

    for (nodeid, node_type) in [(0, S_IFSOCK), (FUSE_ROOT_ID, S_IFSOCK), (2, S_IFREG)] {
        let conn = Arc::new(FuseConnection::new());
        let fs = FuseFs::new("fuse-node", Arc::clone(&conn));
        let root = fs.root();
        let mut made = root.create_socket("s", 0o755);
        let mut cx = Context::from_waker(Waker::noop());
        if made.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("a socket node was made without the server");
        }
        let request = conn.dequeue_request();
        let header = request.and_then(|request| pod_from_bytes::<FuseInHeader>(&request));
        let Some(header) = header else {
            return TestResult::Fail("FUSE_MKNOD was not queued");
        };
        let entry = FuseEntryOut {
            nodeid,
            attr: FuseAttr {
                ino: 2,
                mode: node_type | 0o755,
                nlink: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let reply = fuse_reply(header.unique, 0, &pod_as_bytes(&entry));
        if conn.complete_reply(&reply).is_err() {
            return TestResult::Fail("the FUSE_MKNOD reply was not accepted");
        }
        match made.as_mut().poll(&mut cx) {
            Poll::Ready(Err(FsError::Io(_))) => {}
            Poll::Ready(_) => return TestResult::Fail("a node that is not one was not EIO"),
            Poll::Pending => return TestResult::Fail("completed FUSE reply stayed pending"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_checks_the_node_it_is_given);

fn smoke_fs_fuse_reply_wakes_exact_waiter() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    #[derive(Debug)]
    struct CountWake(&'static AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    static WAKES: AtomicUsize = AtomicUsize::new(0);
    WAKES.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-waker", Arc::clone(&conn));
    let mut future = alloc::boxed::Box::pin(fs.init());
    let waker = Waker::from(Arc::new(CountWake(&WAKES)));
    let mut cx = Context::from_waker(&waker);

    if !matches!(future.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("FUSE_INIT unexpectedly completed before daemon reply");
    }
    if WAKES.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("pending FUSE reply future self-woke");
    }
    let request = match conn.dequeue_request() {
        Some(request) => request,
        None => return TestResult::Fail("FUSE_INIT request was not queued"),
    };
    let reply = match fuse_daemon_answer(&request) {
        Some(reply) => reply,
        None => return TestResult::Fail("test daemon did not answer FUSE_INIT"),
    };
    if conn.complete_reply(&reply) != Ok(reply.len()) {
        return TestResult::Fail("FUSE_INIT reply was not accepted");
    }
    if WAKES.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("FUSE completion did not wake exactly one waiter");
    }
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(_)) => TestResult::Pass,
        Poll::Ready(Err(_)) => TestResult::Fail("woken FUSE_INIT returned an error"),
        Poll::Pending => TestResult::Fail("woken FUSE reply remained pending"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_reply_wakes_exact_waiter);

/// `fuse_send_init`: a mount queues FUSE_INIT itself, so the daemon reads it
/// before any request of the mount's users, whenever the task that waits for
/// the answer gets to run.
fn smoke_fs_fuse_init_is_the_first_request() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;

    let conn = Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-init-first", Arc::clone(&conn));
    let Ok(unique) = fs.send_init() else {
        return TestResult::Fail("a live connection refused FUSE_INIT");
    };
    conn.submit_noreply(FuseOpcode::Forget, 1, &[0; 8]);
    let Some(header) = conn
        .dequeue_request()
        .and_then(|request| pod_from_bytes::<FuseInHeader>(&request))
    else {
        return TestResult::Fail("no request was queued");
    };
    if header.opcode != FuseOpcode::Init as u32 || header.unique != unique {
        return TestResult::Fail("FUSE_INIT is not the first request");
    }
    if (header.nodeid, header.uid, header.gid, header.pid) != (0, 0, 0, 0) {
        return TestResult::Fail("FUSE_INIT names a node or a caller");
    }
    conn.disconnect();
    if fs.send_init().is_ok() {
        return TestResult::Fail("a dead connection took FUSE_INIT");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_init_is_the_first_request);

fn smoke_fs_fuse_request_timeout_aborts_connection() -> TestResult {
    use crate::fuse_conn::FuseConnection;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    conn.__test_set_request_timeout_secs(1);
    narf_scheduler::__reset_queues_for_test();
    let client = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        OUTCOME.store(
            if client.request_syncfs().await.is_err() && !client.is_connected() {
                1
            } else {
                2
            },
            Ordering::Relaxed,
        );
    });
    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 if conn.waiting_requests() == 0 => TestResult::Pass,
        1 => TestResult::Fail("timed-out FUSE request was not retired"),
        2 => TestResult::Fail("FUSE request timeout did not abort connection"),
        _ => TestResult::Fail("FUSE request timeout task did not complete"),
    }
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_request_timeout_aborts_connection
);

fn smoke_fs_fuse_background_delivery_is_bounded() -> TestResult {
    use crate::fuse::{pod_as_bytes, pod_from_bytes, FuseInHeader, FuseOpcode, FuseReleaseIn};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;

    let conn = Arc::new(FuseConnection::new());
    let _fs = FuseFs::new("fuse-background", Arc::clone(&conn));
    conn.__test_set_background_limits(1, 2);

    let body = pod_as_bytes(&FuseReleaseIn::default());
    for nodeid in 2..=4 {
        conn.submit_background_noreply(FuseOpcode::Release, nodeid, &body);
    }
    if conn.background_requests() != 3 || !conn.is_congested() {
        return TestResult::Fail("FUSE background accounting or congestion was wrong");
    }

    for remaining in (0..3).rev() {
        let Some(request) = conn.dequeue_request() else {
            return TestResult::Fail("FUSE background request was not promoted");
        };
        if conn.dequeue_request().is_some() {
            return TestResult::Fail("FUSE exceeded max_background delivery");
        }
        let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
            return TestResult::Fail("FUSE background request header malformed");
        };
        let reply = fuse_reply(header.unique, 0, &[]);
        if conn.complete_reply(&reply).is_err() || conn.background_requests() != remaining {
            return TestResult::Fail("FUSE background completion accounting was wrong");
        }
    }

    if conn.waiting_requests() == 0 && !conn.is_congested() {
        TestResult::Pass
    } else {
        TestResult::Fail("FUSE background queue did not drain")
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_background_delivery_is_bounded);

/// `fuse_dev_do_write`: what the daemon gets for an answer that fits no request,
/// and for a malformed one.
fn smoke_fs_fuse_rejects_stray_answers() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::FuseConnection;
    use crate::FsError;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    const EIO: i32 = 5;
    const INTERRUPT: u64 = 1;

    let conn = alloc::sync::Arc::new(FuseConnection::new());
    let mut cx = Context::from_waker(Waker::noop());
    // A request that the daemon has, and its id.
    let read = |conn: &FuseConnection| {
        let request = conn.dequeue_request()?;
        pod_from_bytes::<FuseInHeader>(&request).map(|header| header.unique)
    };
    let answer = |unique: u64, error: i32, body: &[u8]| {
        conn.complete_reply(&fuse_reply(unique, error, body))
            .map(|_| ())
    };
    let unknown = Err(FsError::NotFound);
    let malformed = Err(FsError::InvalidData);

    let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
    if wait.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("a request was done before its answer");
    }
    if answer(0x1000, 0, &[]) != unknown || answer(0x1000 | INTERRUPT, 0, &[]) != unknown {
        return TestResult::Fail("an answer to no request must be ENOENT");
    }
    let Some(unique) = read(&conn) else {
        return TestResult::Fail("no request");
    };
    let mut long = fuse_reply(unique, 0, &[]);
    long.push(0);
    if answer(unique, 1, &[]) != malformed
        || answer(unique, -512, &[]) != malformed
        || conn.complete_reply(&long) != Err(FsError::InvalidData)
        || conn.complete_reply(&long[..8]) != Err(FsError::InvalidData)
        || wait.as_mut().poll(&mut cx).is_ready()
    {
        return TestResult::Fail("a malformed header must be EINVAL and answer nothing");
    }
    if answer(unique, 0, &[]) != Ok(())
        || wait.as_mut().poll(&mut cx) != Poll::Ready(Ok(()))
        || answer(unique, 0, &[]) != unknown
    {
        return TestResult::Fail("a second answer must be ENOENT");
    }

    // An error with something after it.
    let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
    let _ = wait.as_mut().poll(&mut cx);
    let Some(unique) = read(&conn) else {
        return TestResult::Fail("no second request");
    };
    if answer(unique, -1, b"more") != malformed
        || wait.as_mut().poll(&mut cx)
            != Poll::Ready(Err(FsError::Io(narf_block::BlockError::IOError)))
    {
        return TestResult::Fail("an error with a body must be EINVAL, and EIO to the caller");
    }

    // The server's own errors reach the caller as they are.
    for (errno, expected) in [
        (34, FsError::OutOfRange),
        (36, FsError::NameTooLong),
        (61, FsError::NoData),
    ] {
        let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
        let _ = wait.as_mut().poll(&mut cx);
        let Some(unique) = read(&conn) else {
            return TestResult::Fail("no request to fail");
        };
        if answer(unique, -errno, &[]) != Ok(())
            || wait.as_mut().poll(&mut cx) != Poll::Ready(Err(expected))
        {
            return TestResult::Fail("a server's error became another");
        }
    }

    // One that nobody waits for is known all the same, once.
    conn.submit_noreply(FuseOpcode::Destroy, 0, &[]);
    let Some(unique) = read(&conn) else {
        return TestResult::Fail("no third request");
    };
    if answer(unique, -EIO, &[]) != Ok(()) || answer(unique, 0, &[]) != unknown {
        return TestResult::Fail("the answer to a FUSE_DESTROY was refused");
    }

    // After the connection is gone there are no requests.
    let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
    let _ = wait.as_mut().poll(&mut cx);
    let Some(unique) = read(&conn) else {
        return TestResult::Fail("no fourth request");
    };
    conn.disconnect();
    if answer(unique, 0, &[]) != unknown {
        return TestResult::Fail("an answer to an aborted connection must be ENOENT");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_rejects_stray_answers);

fn smoke_fs_fuse_request_context() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::{
        __test_reset_request_context_provider, install_request_context_provider, FuseConnection,
        FuseRequestContext,
    };

    fn context() -> FuseRequestContext {
        FuseRequestContext {
            uid: 1001,
            gid: 1002,
            pid: 1003,
            umask: 0o22,
        }
    }

    install_request_context_provider(context);
    let conn = FuseConnection::new();
    conn.submit_noreply(FuseOpcode::Destroy, 0, &[]);
    let request = conn.dequeue_request();
    __test_reset_request_context_provider();

    let Some(header) = request.as_deref().and_then(pod_from_bytes::<FuseInHeader>) else {
        return TestResult::Fail("FUSE request header missing");
    };
    if (header.uid, header.gid, header.pid) == (1001, 1002, 1003) {
        TestResult::Pass
    } else {
        TestResult::Fail("FUSE request context not propagated")
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_request_context);

/// The encoded FUSE_NOTIFY_STORE of `data`.
fn fuse_store(nodeid: u64, offset: u64, data: &[u8]) -> alloc::vec::Vec<u8> {
    use crate::fuse::*;
    let mut body = pod_as_bytes(&FuseNotifyStoreOut {
        nodeid,
        offset,
        size: data.len() as u32,
        padding: 0,
    });
    body.extend_from_slice(data);
    fuse_reply(0, FUSE_NOTIFY_STORE, &body)
}

/// The encoded FUSE_NOTIFY_RETRIEVE number 77.
fn fuse_retrieve(nodeid: u64, offset: u64, size: u32) -> alloc::vec::Vec<u8> {
    use crate::fuse::*;
    let body = pod_as_bytes(&FuseNotifyRetrieveOut {
        notify_unique: 77,
        nodeid,
        offset,
        size,
        padding: 0,
    });
    fuse_reply(0, FUSE_NOTIFY_RETRIEVE, &body)
}

/// The encoded FUSE_NOTIFY_INVAL_INODE.
fn fuse_inval_inode(ino: u64, offset: i64, len: i64) -> alloc::vec::Vec<u8> {
    use crate::fuse::*;
    let body = pod_as_bytes(&FuseNotifyInvalInodeOut { ino, offset, len });
    fuse_reply(0, FUSE_NOTIFY_INVAL_INODE, &body)
}

/// What the page cache has of a node, as its server gets it back.
fn fuse_retrieved(
    conn: &crate::fuse_conn::FuseConnection,
    nodeid: u64,
    offset: u64,
    size: u32,
) -> Result<alloc::vec::Vec<u8>, &'static str> {
    use crate::fuse::*;
    if conn
        .complete_reply(&fuse_retrieve(nodeid, offset, size))
        .is_err()
    {
        return Err("FUSE_NOTIFY_RETRIEVE refused");
    }
    let fixed = core::mem::size_of::<FuseInHeader>();
    while let Some(request) = conn.dequeue_request() {
        let header: FuseInHeader = pod_from_bytes(&request).ok_or("malformed request")?;
        if header.opcode != FuseOpcode::NotifyReply as u32 {
            continue;
        }
        let input: FuseNotifyRetrieveIn =
            pod_from_bytes(&request[fixed..]).ok_or("NOTIFY_REPLY body malformed")?;
        let data = &request[fixed + core::mem::size_of::<FuseNotifyRetrieveIn>()..];
        if header.unique != 77
            || header.nodeid != nodeid
            || input.offset != offset
            || input.size as usize != data.len()
        {
            return Err("NOTIFY_REPLY does not say what it answers");
        }
        return Ok(data.to_vec());
    }
    Err("FUSE_NOTIFY_RETRIEVE not answered")
}

/// Run `future` to its end, with `answer` for the server.
fn fuse_served<T>(
    conn: &crate::fuse_conn::FuseConnection,
    mut future: crate::FsFuture<'_, T>,
    answer: &dyn Fn(&[u8]) -> Option<alloc::vec::Vec<u8>>,
) -> Result<T, &'static str> {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
            return result.map_err(|_| "a served request failed");
        }
        while let Some(request) = conn.dequeue_request() {
            if let Some(reply) = answer(&request) {
                let _ = conn.complete_reply(&reply);
            }
        }
    }
    Err("a served request did not end")
}

/// A server's notifications are checked as `fuse_notify` checks them, and one
/// about a node that nothing here refers to is ENOENT.
fn smoke_fs_fuse_cache_notifications() -> TestResult {
    use crate::fuse::*;
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsError;

    let conn = alloc::sync::Arc::new(FuseConnection::new());
    let send = |message: &[u8]| conn.complete_reply(message).map(|_| ());
    let entry = |parent: u64, name: &[u8], namelen: u32| {
        let mut body = pod_as_bytes(&FuseNotifyInvalEntryOut {
            parent,
            namelen,
            flags: 0,
        });
        body.extend_from_slice(name);
        fuse_reply(0, FUSE_NOTIFY_INVAL_ENTRY, &body)
    };
    let delete = |parent: u64, name: &[u8]| {
        let mut body = pod_as_bytes(&FuseNotifyDeleteOut {
            parent,
            child: 2,
            namelen: name.len() as u32 - 1,
            padding: 0,
        });
        body.extend_from_slice(name);
        fuse_reply(0, FUSE_NOTIFY_DELETE, &body)
    };
    let prune = |count: u32| {
        let mut body = pod_as_bytes(&FuseNotifyPruneOut {
            count,
            ..Default::default()
        });
        body.extend_from_slice(&5u64.to_ne_bytes());
        fuse_reply(0, FUSE_NOTIFY_PRUNE, &body)
    };

    // Before there is a filesystem not even the root is known.
    if send(&fuse_store(FUSE_ROOT_ID, 0, b"data")) != Err(FsError::NotFound) {
        return TestResult::Fail("a store for a node of no filesystem was not ENOENT");
    }
    let fs = FuseFs::new("fuse-notify", alloc::sync::Arc::clone(&conn));
    for (message, expected, why) in [
        (
            fuse_store(3, 0, b"data"),
            Err(FsError::NotFound),
            "a store for an unknown node was not ENOENT",
        ),
        (
            fuse_retrieve(3, 0, 4),
            Err(FsError::NotFound),
            "a retrieve for an unknown node was not ENOENT",
        ),
        (
            fuse_retrieve(0, 0, 4),
            Err(FsError::NotFound),
            "a retrieve for node 0 was not ENOENT",
        ),
        (
            fuse_inval_inode(3, 0, 0),
            Err(FsError::NotFound),
            "an unknown node was invalidated",
        ),
        (
            entry(3, b"hello\0", 5),
            Err(FsError::NotFound),
            "an entry of an unknown directory was invalidated",
        ),
        (
            entry(FUSE_ROOT_ID, b"hello\0", 5),
            Err(FsError::NotFound),
            "an entry that is not kept was invalidated",
        ),
        (
            delete(FUSE_ROOT_ID, b"hello\0"),
            Err(FsError::NotFound),
            "an entry that is not kept was deleted",
        ),
        (
            entry(FUSE_ROOT_ID, b"hello", 5),
            Err(FsError::InvalidData),
            "a name without its NUL was accepted",
        ),
        (
            entry(FUSE_ROOT_ID, b"hello\0", 5000),
            Err(FsError::NameTooLong),
            "an overlong name was not ENAMETOOLONG",
        ),
        (
            fuse_store(FUSE_ROOT_ID, u64::MAX, b"data"),
            Err(FsError::InvalidData),
            "a store past the largest file was accepted",
        ),
        (
            fuse_inval_inode(FUSE_ROOT_ID, 0, 0),
            Ok(()),
            "the root was not invalidated",
        ),
        (
            fuse_reply(0, FUSE_NOTIFY_POLL, &[0; 12]),
            Err(FsError::InvalidData),
            "a poll wakeup with more after it was accepted",
        ),
        (prune(1), Ok(()), "a prune of an unknown node failed"),
        (
            prune(2),
            Err(FsError::InvalidData),
            "a prune of more nodes than it names was accepted",
        ),
    ] {
        if send(&message) != expected {
            return TestResult::Fail(why);
        }
    }
    let queued = conn.has_request();
    drop(fs);
    if queued {
        TestResult::Fail("a refused notification was answered")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_cache_notifications);

/// What a server stores is in the page cache of the file, beside what was read:
/// reads take it from there, until it is invalidated or the file changes, and so
/// does FUSE_NOTIFY_RETRIEVE.
fn smoke_fs_fuse_store_fills_the_page_cache() -> TestResult {
    use crate::fuse::*;
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell};
    use core::task::{Context, Waker};

    const NODE: u64 = 3;
    const PAGE: usize = 4096;
    /// Two pages and a bit.
    const SIZE: usize = 2 * PAGE + 100;
    const STORED: u8 = 0x5a;
    const SERVED: u8 = 0xa5;

    fn run() -> Result<(), &'static str> {
        let conn = Arc::new(FuseConnection::new());
        let fs = FuseFs::new("fuse-store", Arc::clone(&conn));
        // The server's file, which holds `SERVED` bytes, and the READ requests
        // it got: offset and size.
        let size = Cell::new(SIZE);
        let open_flags = Cell::new(FOPEN_KEEP_CACHE);
        let reads: RefCell<Vec<(usize, usize)>> = RefCell::new(Vec::new());
        let answer = |request: &[u8]| -> Option<Vec<u8>> {
            let header: FuseInHeader = pod_from_bytes(request)?;
            let body = &request[core::mem::size_of::<FuseInHeader>()..];
            let attr = FuseAttr {
                ino: NODE,
                size: size.get() as u64,
                mode: S_IFREG | 0o644,
                nlink: 1,
                ..Default::default()
            };
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            let reply = if is(FuseOpcode::Lookup) {
                pod_as_bytes(&FuseEntryOut {
                    nodeid: NODE,
                    generation: 1,
                    attr,
                    ..Default::default()
                })
            } else if is(FuseOpcode::Getattr) {
                pod_as_bytes(&FuseAttrOut {
                    attr,
                    ..Default::default()
                })
            } else if is(FuseOpcode::Open) {
                pod_as_bytes(&FuseOpenOut {
                    fh: 1,
                    open_flags: open_flags.get(),
                    padding: 0,
                })
            } else if is(FuseOpcode::Read) {
                let input: FuseReadIn = pod_from_bytes(body)?;
                let (offset, asked) = (input.offset as usize, input.size as usize);
                reads.borrow_mut().push((offset, asked));
                alloc::vec![SERVED; asked.min(size.get().saturating_sub(offset))]
            } else if is(FuseOpcode::Write) {
                let input: FuseWriteIn = pod_from_bytes(body)?;
                pod_as_bytes(&FuseWriteOut {
                    size: input.size,
                    padding: 0,
                })
            } else {
                return None;
            };
            Some(fuse_reply(header.unique, 0, &reply))
        };
        let store = |offset: usize, len: usize| {
            conn.complete_reply(&fuse_store(NODE, offset as u64, &alloc::vec![STORED; len]))
                .map(|_| ())
                .map_err(|_| "FUSE_NOTIFY_STORE refused")
        };
        let retrieved = |offset: usize, len: u32| {
            fuse_retrieved(&conn, NODE, offset as u64, len).map(|data| {
                if data.iter().all(|&byte| byte == STORED) {
                    data.len()
                } else {
                    usize::MAX
                }
            })
        };
        // Read the whole file. `expected` is what the server is asked for, in
        // pages, and `bytes` where the file has `SERVED` ones.
        let read = |file: &dyn crate::FileOps,
                    expected: &[(usize, usize)],
                    bytes: &[(usize, usize)]|
         -> Result<(), &'static str> {
            reads.borrow_mut().clear();
            let mut data = alloc::vec![0u8; SIZE];
            let n = fuse_served(&conn, file.read(0, &mut data), &answer)?;
            let asked = reads.borrow();
            let whole = |&(at, len): &(usize, usize)| (at * PAGE, len * PAGE);
            if !asked.iter().copied().eq(expected.iter().map(whole)) {
                return Err("a read asked the server for other bytes than are missing");
            }
            let served = |at: usize| {
                bytes
                    .iter()
                    .any(|&(from, len)| (from..from + len).contains(&at))
            };
            let right = (0..SIZE).all(|at| data[at] == if served(at) { SERVED } else { STORED });
            if n != SIZE || !right {
                return Err("a read did not put stored and served bytes together");
            }
            Ok(())
        };
        let root = fs.root();
        let lookup = || fuse_served(&conn, root.lookup_async("file"), &answer);

        let inval = |offset: usize, len: i64| {
            conn.complete_reply(&fuse_inval_inode(NODE, offset as i64, len))
                .map(|_| ())
                .map_err(|_| "FUSE_NOTIFY_INVAL_INODE refused")
        };
        let whole = (0, SIZE);

        let file = lookup()?;
        read(&*file, &[(0, 3)], &[whole])?;
        read(&*file, &[], &[whole])?;
        inval(0, 0)?;
        if retrieved(0, SIZE as u32)? != 0 {
            return Err("an invalidated page is still there");
        }
        // The second page, then the first. The part of a page that is not
        // there does not get there.
        store(PAGE, PAGE)?;
        store(10, 20)?;
        if retrieved(PAGE + 5, 10)? != 10 || retrieved(PAGE, SIZE as u32)? != PAGE {
            return Err("FUSE_NOTIFY_RETRIEVE did not find what was stored");
        }
        if retrieved(10, 20)? != 0 || retrieved(SIZE + 1, 10)? != 0 {
            return Err("FUSE_NOTIFY_RETRIEVE found what was not stored");
        }
        read(&*file, &[(0, 1), (2, 1)], &[(0, PAGE), (2 * PAGE, 100)])?;
        store(0, PAGE)?;
        // The end of the file, where no page is whole.
        store(2 * PAGE, 100)?;
        read(&*file, &[], &[])?;

        // The server says that some of it is out of date, or somebody writes.
        inval(PAGE + 7, 1)?;
        read(&*file, &[(1, 1)], &[(PAGE, PAGE)])?;
        if fuse_served(&conn, file.write(3, b"new"), &answer)? != 3 {
            return Err("a write failed");
        }
        reads.borrow_mut().clear();
        let mut start = [0u8; 7];
        let n = fuse_served(&conn, file.read(0, &mut start), &answer)?;
        if n != 7 || start != *b"ZZZnewZ" || !reads.borrow().is_empty() {
            return Err("a write did not go through the page cache");
        }
        inval(0, 1)?;
        read(&*file, &[(0, 1)], &[(0, 2 * PAGE)])?;
        // The file is as long as before, and then it is not.
        let stat = || fuse_served(&conn, file.stat_async(), &answer).map(|_| ());
        stat()?;
        if retrieved(2 * PAGE, 100)? != 100 {
            return Err("the same attributes emptied the page cache");
        }
        size.set(SIZE - 1);
        stat()?;
        size.set(SIZE);
        stat()?;
        read(&*file, &[(0, 3)], &[whole])?;

        // An answer from before a change does not undo it, a later one counts.
        let mut cx = Context::from_waker(Waker::noop());
        let mut early = file.stat_async();
        if early.as_mut().poll(&mut cx).is_ready() {
            return Err("FUSE_GETATTR was done before its answer");
        }
        let request = conn.dequeue_request().ok_or("no FUSE_GETATTR")?;
        let late = answer(&request).ok_or("FUSE_GETATTR not answered")?;
        store(0, SIZE + PAGE)?;
        if conn.complete_reply(&late).is_err() || early.as_mut().poll(&mut cx).is_pending() {
            return Err("FUSE_GETATTR did not end");
        }
        drop(early);
        if retrieved(0, PAGE as u32)? != PAGE || retrieved(3 * PAGE, 100)? != 100 {
            return Err("an answer from before a store undid it");
        }
        stat()?;
        if retrieved(0, PAGE as u32)? != 0 {
            return Err("another size did not empty the page cache");
        }

        // An open that does not ask for FOPEN_KEEP_CACHE starts afresh, and one
        // with FOPEN_DIRECT_IO does not look.
        store(0, PAGE)?;
        open_flags.set(0);
        let second = lookup()?;
        read(&*second, &[(0, 3)], &[whole])?;
        store(0, PAGE)?;
        open_flags.set(FOPEN_KEEP_CACHE | FOPEN_DIRECT_IO);
        let third = lookup()?;
        reads.borrow_mut().clear();
        let mut data = alloc::vec![0u8; SIZE];
        let n = fuse_served(&conn, third.read(0, &mut data), &answer)?;
        if n != SIZE || data.iter().any(|&byte| byte != SERVED) || *reads.borrow() != [whole] {
            return Err("FOPEN_DIRECT_IO did not go to the server");
        }
        read(&*file, &[], &[(PAGE, PAGE + 100)])?;

        // The pages are the inode's: they stay while something refers to it.
        drop((file, second));
        if retrieved(0, PAGE as u32)? != PAGE {
            return Err("the page cache did not outlast one of two opens");
        }
        drop(third);
        let late = conn.complete_reply(&fuse_store(NODE, 0, &[STORED; 8]));
        if late != Err(FsError::NotFound) {
            return Err("a store for a node that was forgotten is not ENOENT");
        }
        let again = lookup()?;
        if retrieved(0, PAGE as u32)? != 0 {
            return Err("a forgotten node kept its pages");
        }
        drop(again);
        Ok(())
    }
    match run() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_store_fills_the_page_cache);

/// `fuse_change_attributes`: another size empties the page cache of a file, and
/// with FUSE_AUTO_INVAL_DATA another time of change does. With
/// FUSE_EXPLICIT_INVAL_DATA only the page with the end goes, and what is behind.
/// Another file with the same node id has none of it.
fn smoke_fs_fuse_attributes_and_the_page_cache() -> TestResult {
    use crate::fuse::*;
    use crate::fuse_conn::{DevFuse, FuseConnection, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use alloc::vec::Vec;
    use core::cell::Cell;
    use core::task::{Context, Poll, Waker};

    const NODE: u64 = 3;
    const PAGE: usize = 4096;

    /// Invalidates the node when its server is woken for a request.
    struct Server {
        conn: Arc<FuseConnection>,
        said: IrqSafeSpinLock<Option<Result<usize, FsError>>>,
    }
    impl Wake for Server {
        fn wake(self: Arc<Self>) {
            let said = self.conn.complete_reply(&fuse_inval_inode(NODE, 0, 0));
            *self.said.lock() = Some(said);
        }
    }

    // What is left of the first page after another time, and another size.
    fn run(flag: u32, after_time: usize, after_size: usize) -> Result<(), &'static str> {
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("no connection")?;
        let fs = FuseFs::new("fuse-attr", Arc::clone(&conn));
        let node = Cell::new(NODE);
        let generation = Cell::new(1);
        let size = Cell::new(2 * PAGE);
        let mtime = Cell::new(1);
        let answer = |request: &[u8]| -> Option<Vec<u8>> {
            let header: FuseInHeader = pod_from_bytes(request)?;
            let attr = FuseAttr {
                ino: NODE,
                size: size.get() as u64,
                mtime: mtime.get(),
                mode: S_IFREG | 0o644,
                nlink: 1,
                ..Default::default()
            };
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            let reply = if is(FuseOpcode::Init) {
                pod_as_bytes(&FuseInitOut {
                    major: FUSE_KERNEL_VERSION,
                    minor: FUSE_KERNEL_MINOR_VERSION,
                    max_readahead: 0,
                    flags: flag,
                    max_background: 0,
                    congestion_threshold: 0,
                    max_write: 4096,
                    time_gran: 1,
                    max_pages: 0,
                    map_alignment: 0,
                    flags2: 0,
                    max_stack_depth: 0,
                    request_timeout: 0,
                    unused: [0; 11],
                })
            } else if is(FuseOpcode::Lookup) {
                pod_as_bytes(&FuseEntryOut {
                    nodeid: node.get(),
                    generation: generation.get(),
                    attr,
                    ..Default::default()
                })
            } else if is(FuseOpcode::Getattr) {
                pod_as_bytes(&FuseAttrOut {
                    attr,
                    ..Default::default()
                })
            } else {
                return None;
            };
            Some(fuse_reply(header.unique, 0, &reply))
        };
        fuse_served(&conn, Box::pin(fs.init()), &answer)?;
        let root = fs.root();
        let lookup = || fuse_served(&conn, root.lookup_async("file"), &answer);
        let file = lookup()?;
        let stat = || fuse_served(&conn, file.stat_async(), &answer).map(|_| ());
        let store = || {
            conn.complete_reply(&fuse_store(NODE, 0, &[0x5a; 2 * PAGE]))
                .map(|_| ())
                .map_err(|_| "FUSE_NOTIFY_STORE refused")
        };
        let kept = |page: usize| {
            fuse_retrieved(&conn, NODE, (page * PAGE) as u64, PAGE as u32).map(|data| data.len())
        };

        store()?;
        mtime.set(2);
        stat()?;
        if kept(0)? != after_time {
            return Err("another time of change did the wrong thing to the page cache");
        }
        store()?;
        size.set(PAGE + 1);
        stat()?;
        if kept(0)? != after_size || kept(1)? != 0 {
            return Err("another size did the wrong thing to the page cache");
        }

        // COLLAPSE_RANGE is not for the server to see.
        let mut cx = Context::from_waker(Waker::noop());
        let collapsed = file.fallocate(0x08, 0, PAGE as u64).as_mut().poll(&mut cx);
        if collapsed != Poll::Ready(Err(FsError::Unsupported)) {
            return Err("FALLOC_FL_COLLAPSE_RANGE was not refused");
        }

        // The id names another file now, and then none.
        size.set(2 * PAGE);
        stat()?;
        store()?;
        generation.set(2);
        let other = lookup()?;
        if kept(0)? != 0 {
            return Err("a file has the pages of an earlier one with its node id");
        }
        node.set(0);
        if lookup().is_ok() {
            return Err("a lookup answered with no node found a file");
        }

        // The inode is gone by the time that the server hears of it.
        drop(file);
        while conn.dequeue_request().is_some() {}
        let server = Arc::new(Server {
            conn: Arc::clone(&conn),
            said: IrqSafeSpinLock::new(None),
        });
        let waker = Waker::from(Arc::clone(&server));
        let armed = dev.arm_readiness(1, crate::POLL_IN, &waker);
        drop(other);
        dev.disarm_readiness(1);
        if armed != Some(Poll::Pending) || *server.said.lock() != Some(Err(FsError::NotFound)) {
            return Err("the server was told to forget an inode that is still there");
        }
        Ok(())
    }
    for (flag, after_time, after_size) in [
        (0, PAGE, 0),
        (FuseInitFlag::AutoInvalData as u32, 0, 0),
        (FuseInitFlag::ExplicitInvalData as u32, PAGE, PAGE),
    ] {
        if let Err(why) = run(flag, after_time, after_size) {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_attributes_and_the_page_cache);

/// A connection keeps a bounded amount of the answers that its server does not
/// read. Its /dev/fuse is EPERM before the mount, and ENODEV once the
/// connection is gone.
fn smoke_fs_fuse_notifications_are_bounded() -> TestResult {
    use crate::fuse::*;
    use crate::fuse_conn::{DevFuse, FuseConnection, FuseFs};
    use crate::{FsError, POLL_ERR, POLL_IN, POLL_OUT};

    let page = alloc::vec![0x5au8; 4096];
    let store = fuse_store(FUSE_ROOT_ID, 0, &page);
    let retrieve = fuse_retrieve(FUSE_ROOT_ID, 0, 4096);
    let conn = alloc::sync::Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-notify", alloc::sync::Arc::clone(&conn));
    if conn.complete_reply(&store).is_err()
        || fuse_retrieved(&conn, FUSE_ROOT_ID, 0, 4096).as_deref() != Ok(&page[..])
    {
        return TestResult::Fail("wrong data from FUSE_NOTIFY_RETRIEVE");
    }

    // Unread answers: refused at some point, and taken again after a read.
    let mut queued = 0;
    let refused = loop {
        match conn.complete_reply(&retrieve) {
            Ok(_) if queued < 1000 => queued += 1,
            Ok(_) => return TestResult::Fail("unread answers have no limit"),
            Err(error) => break error,
        }
    };
    if refused != FsError::OutOfMemory || queued == 0 || conn.waiting_requests() != queued {
        return TestResult::Fail("an answer past the limit was not ENOMEM");
    }
    while conn.dequeue_request().is_some() {}
    if conn.complete_reply(&retrieve).is_err() {
        return TestResult::Fail("the limit counts answers that were read");
    }
    conn.disconnect();
    if conn.complete_reply(&retrieve) != Err(FsError::NoDevice) || conn.has_request() {
        return TestResult::Fail("a dead connection queued an answer");
    }
    drop(fs);

    let dev = DevFuse::open_new();
    let write = || narf_scheduler::block_on_spin(dev.write(0, &store));
    let read = || {
        let mut buf = alloc::vec![0u8; 8192];
        narf_scheduler::block_on_spin(dev.read(0, &mut buf))
    };
    if write() != Err(FsError::OperationNotPermitted)
        || read() != Err(FsError::OperationNotPermitted)
        || dev.poll_readiness() != POLL_ERR
    {
        return TestResult::Fail("/dev/fuse before the mount was not EPERM");
    }
    let Some(mounted) = DevFuse::connection_of(&dev) else {
        return TestResult::Fail("/dev/fuse has no connection");
    };
    let fs = FuseFs::new("fuse-notify", alloc::sync::Arc::clone(&mounted));
    if write() != Ok(store.len())
        || read() != Err(FsError::WouldBlock)
        || dev.poll_readiness() != POLL_OUT
    {
        return TestResult::Fail("a mounted /dev/fuse did not take a message");
    }
    if mounted.complete_reply(&retrieve).is_err()
        || dev.poll_readiness() != POLL_IN | POLL_OUT
        || !read().is_ok_and(|n| n > page.len())
    {
        return TestResult::Fail("a mounted /dev/fuse did not hand out an answer");
    }
    mounted.disconnect();
    if read() != Err(FsError::NoDevice) || dev.poll_readiness() != POLL_ERR {
        return TestResult::Fail("/dev/fuse of a dead connection was not ENODEV");
    }
    drop(fs);
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_notifications_are_bounded);

fn smoke_fs_fuse_batches_forgets() -> TestResult {
    use crate::fuse::*;
    use crate::fuse_conn::FuseConnection;

    let conn = FuseConnection::new();
    conn.submit_noreply(
        FuseOpcode::Forget,
        11,
        &pod_as_bytes(&FuseForgetIn { nlookup: 2 }),
    );
    conn.submit_noreply(
        FuseOpcode::Forget,
        12,
        &pod_as_bytes(&FuseForgetIn { nlookup: 3 }),
    );
    let Some(request) = conn.dequeue_request() else {
        return TestResult::Fail("batched forget missing");
    };
    let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
        return TestResult::Fail("batched forget header malformed");
    };
    let offset = core::mem::size_of::<FuseInHeader>();
    let Some(batch) = pod_from_bytes::<FuseBatchForgetIn>(&request[offset..]) else {
        return TestResult::Fail("batched forget body malformed");
    };
    let entries = offset + core::mem::size_of::<FuseBatchForgetIn>();
    let first = pod_from_bytes::<FuseForgetOne>(&request[entries..]);
    let second = pod_from_bytes::<FuseForgetOne>(
        &request[entries + core::mem::size_of::<FuseForgetOne>()..],
    );
    if header.opcode == FuseOpcode::BatchForget as u32
        && batch.count == 2
        && first.map(|entry| (entry.nodeid, entry.nlookup)) == Some((11, 2))
        && second.map(|entry| (entry.nodeid, entry.nlookup)) == Some((12, 3))
        && conn.dequeue_request().is_none()
    {
        TestResult::Pass
    } else {
        TestResult::Fail("forget requests not coalesced")
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_batches_forgets);

/// Encode a `fuse_out_header` + `body` reply for `unique`.
pub(crate) fn fuse_reply(unique: u64, error: i32, body: &[u8]) -> alloc::vec::Vec<u8> {
    use crate::fuse::*;
    let total = core::mem::size_of::<FuseOutHeader>() + body.len();
    let hdr = FuseOutHeader {
        len: total as u32,
        error,
        unique,
    };
    let mut msg = pod_as_bytes(&hdr);
    msg.extend_from_slice(body);
    msg
}

/// Service a single FUSE request the emulated daemon dequeued. Models a
/// filesystem with one regular file "hello" (nodeid 2, contents "world")
/// directly under the root (nodeid 1). Returns the encoded reply, or
/// `None` for an opcode it doesn't model (which fails the request).
static FUSE_FSYNCDIR_COUNT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static FUSE_FSYNCDIR_FLAGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static FUSE_SYNCFS_COUNT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static FUSE_OPEN_ENOSYS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static FUSE_OPEN_ENOSYS_COUNT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static FUSE_OPENDIR_ENOSYS_COUNT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);

/// Node `FUSE_BACKED_NODE + id` is a file the emulated daemon opens onto the
/// passthrough backing `id`.
const FUSE_BACKED_NODE: u64 = 0x1000;

fn fuse_daemon_answer(req: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    use crate::fuse::*;
    let hdr: FuseInHeader = pod_from_bytes(req)?;
    let unique = hdr.unique;
    let body = &req[core::mem::size_of::<FuseInHeader>()..hdr.len as usize];
    let opcode = hdr.opcode;

    // Attributes for the file "hello": regular, 0644, 5 bytes.
    let file_attr = FuseAttr {
        ino: 2,
        size: 5,
        blocks: 1,
        mode: S_IFREG | 0o644,
        nlink: 1,
        blksize: 512,
        ..Default::default()
    };
    // Attributes for the root dir.
    let dir_attr = FuseAttr {
        ino: FUSE_ROOT_ID,
        size: 0,
        blocks: 0,
        mode: S_IFDIR | 0o755,
        nlink: 2,
        blksize: 512,
        ..Default::default()
    };

    // Nodes 1 and 3 are the directories, and 5 is a symlink.
    let node_attr = |nodeid: u64| match nodeid {
        FUSE_ROOT_ID | 3 => dir_attr,
        5 => FuseAttr {
            mode: S_IFLNK | 0o777,
            ..file_attr
        },
        _ => file_attr,
    };

    match opcode {
        // FUSE_INIT (26): echo version + a plausible negotiated reply.
        26 => {
            let init: FuseInitIn = pod_from_bytes(body)?;
            let out = FuseInitOut {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_KERNEL_MINOR_VERSION,
                max_readahead: 0,
                // Its writes are counted when they are made.
                flags: init.flags & !(FuseInitFlag::WritebackCache as u32),
                max_background: 0,
                congestion_threshold: 0,
                max_write: 256 * 1024,
                time_gran: 1,
                max_pages: 32,
                map_alignment: 0,
                flags2: init.flags2,
                max_stack_depth: 1,
                request_timeout: 1,
                unused: [0; 11],
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_LOOKUP (1): resolve a name under `hdr.nodeid`.
        1 => {
            let name_len = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            let name = core::str::from_utf8(&body[..name_len]).unwrap_or("");
            // `backed-1` and `backed-2` open onto the backing with that id.
            let nodeid = match name {
                "hello" => Some(2),
                "sym" => Some(5),
                "backed-1" => Some(FUSE_BACKED_NODE + 1),
                "backed-2" => Some(FUSE_BACKED_NODE + 2),
                _ => None,
            };
            if let (FUSE_ROOT_ID, Some(nodeid)) = (hdr.nodeid, nodeid) {
                let mut attr = file_attr;
                if name == "sym" {
                    attr.mode = S_IFLNK | 0o777;
                    attr.size = 5;
                }
                let out = FuseEntryOut {
                    nodeid,
                    generation: 1,
                    attr,
                    ..Default::default()
                };
                Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
            } else {
                // -ENOENT
                Some(fuse_reply(unique, -2, &[]))
            }
        }
        // FUSE_GETATTR (3).
        3 => {
            let out = FuseAttrOut {
                attr_valid: 0,
                attr_valid_nsec: 0,
                dummy: 0,
                attr: node_attr(hdr.nodeid),
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_OPEN (14) / FUSE_OPENDIR (27): hand back a fixed handle.
        14 | 27 => {
            if FUSE_OPEN_ENOSYS.load(core::sync::atomic::Ordering::Relaxed) {
                if opcode == 14 {
                    FUSE_OPEN_ENOSYS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                } else {
                    FUSE_OPENDIR_ENOSYS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                return Some(fuse_reply(unique, -38, &[]));
            }
            let backing = hdr.nodeid.saturating_sub(FUSE_BACKED_NODE);
            let out = FuseOpenOut {
                fh: if hdr.nodeid == 4 { 0x44 } else { 0x42 },
                open_flags: if backing != 0 { FOPEN_PASSTHROUGH } else { 0 },
                padding: backing as u32,
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_READ (15): return the file bytes at the requested range.
        15 => {
            let rin: FuseReadIn = pod_from_bytes(body)?;
            if rin.size > 128 * 1024 {
                return Some(fuse_reply(unique, -22, &[]));
            }
            let contents = b"world";
            let off = rin.offset as usize;
            let end = core::cmp::min(contents.len(), off + rin.size as usize);
            let slice = if off < contents.len() {
                &contents[off..end]
            } else {
                &[][..]
            };
            Some(fuse_reply(unique, 0, slice))
        }
        // FUSE_READLINK (5): target bytes, with no trailing NUL.
        5 => Some(fuse_reply(unique, 0, b"hello")),
        // FUSE_STATFS (17): filesystem-wide capacity.
        17 => {
            let out = FuseStatfsOut {
                st: FuseKstatfs {
                    blocks: 1024,
                    bfree: 512,
                    bavail: 500,
                    files: 100,
                    ffree: 75,
                    bsize: 4096,
                    namelen: 255,
                    frsize: 4096,
                    ..Default::default()
                },
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_SETXATTR / REMOVEXATTR.
        21 | 24 => Some(fuse_reply(unique, 0, &[])),
        // FUSE_GETXATTR: size probe then value.
        22 => {
            let input: FuseGetxattrIn = pod_from_bytes(body)?;
            if input.size == 0 {
                Some(fuse_reply(
                    unique,
                    0,
                    &pod_as_bytes(&FuseGetxattrOut {
                        size: 3,
                        padding: 0,
                    }),
                ))
            } else {
                Some(fuse_reply(unique, 0, b"bar"))
            }
        }
        // FUSE_LISTXATTR: size probe then NUL-separated names.
        23 => {
            let input: FuseGetxattrIn = pod_from_bytes(body)?;
            if input.size == 0 {
                Some(fuse_reply(
                    unique,
                    0,
                    &pod_as_bytes(&FuseGetxattrOut {
                        size: 9,
                        padding: 0,
                    }),
                ))
            } else {
                Some(fuse_reply(unique, 0, b"user.foo\0"))
            }
        }
        // FUSE_ACCESS.
        34 => Some(fuse_reply(unique, 0, &[])),
        // FUSE_GETLK reports unlocked; SETLK/SETLKW acknowledge.
        31 => Some(fuse_reply(
            unique,
            0,
            &pod_as_bytes(&FuseLkOut {
                lk: FuseFileLock {
                    type_: 2, // F_UNLCK
                    ..Default::default()
                },
            }),
        )),
        32 | 33 => Some(fuse_reply(unique, 0, &[])),
        43 => Some(fuse_reply(unique, 0, &[])),
        46 => {
            let input: FuseLseekIn = pod_from_bytes(body)?;
            Some(fuse_reply(
                unique,
                0,
                &pod_as_bytes(&FuseLseekOut {
                    offset: input.offset + 4,
                }),
            ))
        }
        47 | 53 => {
            let input: FuseCopyFileRangeIn = pod_from_bytes(body)?;
            if opcode == 53 {
                Some(fuse_reply(
                    unique,
                    0,
                    &pod_as_bytes(&FuseCopyFileRangeOut {
                        bytes_copied: input.len,
                    }),
                ))
            } else {
                Some(fuse_reply(
                    unique,
                    0,
                    &pod_as_bytes(&FuseWriteOut {
                        size: input.len as u32,
                        padding: 0,
                    }),
                ))
            }
        }
        52 => {
            let input: FuseStatxIn = pod_from_bytes(body)?;
            if input.getattr_flags != 1 || input.fh != 0x44 || input.sx_mask != 0x0fff {
                return Some(fuse_reply(unique, -22, &[]));
            }
            Some(fuse_reply(
                unique,
                0,
                &pod_as_bytes(&FuseStatxOut {
                    stat: FuseStatx {
                        mask: 0x0fff,
                        blksize: 4096,
                        nlink: 1,
                        uid: 1000,
                        gid: 1000,
                        mode: (S_IFREG | 0o600) as u16,
                        ino: 4,
                        size: 5,
                        blocks: 1,
                        btime: FuseSxTime {
                            tv_sec: 123,
                            tv_nsec: 456,
                            reserved: 0,
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            ))
        }
        39 => {
            let input: FuseIoctlIn = pod_from_bytes(body)?;
            let payload = body.get(core::mem::size_of::<FuseIoctlIn>()..)?;
            if input.cmd == 0xc004_7801
                && input.arg == 0x1234
                && input.in_size == 4
                && input.out_size == 4
                && payload == [1, 2, 3, 4]
            {
                let mut out = pod_as_bytes(&FuseIoctlOut {
                    result: 7,
                    ..Default::default()
                });
                out.extend_from_slice(&[4, 3, 2, 1]);
                Some(fuse_reply(unique, 0, &out))
            } else if input.cmd == 0xc004_7802 {
                Some(fuse_reply(
                    unique,
                    0,
                    &pod_as_bytes(&FuseIoctlOut {
                        flags: FUSE_IOCTL_RETRY,
                        in_iovs: 1,
                        out_iovs: 1,
                        ..Default::default()
                    }),
                ))
            } else if matches!(
                (input.cmd, input.in_size, input.out_size),
                (0x8008_6601, 0, 4)
                    | (0x4008_6602, 4, 0)
                    | (0x801c_581f, 0, 28)
                    | (0x401c_5820, 28, 0)
            ) {
                // `chattr`'s four, on a file or a directory. The flags are
                // kept, xflags are only looked at.
                let dir = u32::from(hdr.nodeid == 1) * FUSE_IOCTL_DIR;
                if input.flags != dir {
                    return Some(fuse_reply(unique, -22, &[]));
                }
                let mut out = pod_as_bytes(&FuseIoctlOut::default());
                match input.cmd {
                    0x8008_6601 => out.extend_from_slice(
                        &FUSE_CHATTR_FLAGS
                            .load(core::sync::atomic::Ordering::Relaxed)
                            .to_ne_bytes(),
                    ),
                    0x4008_6602 => FUSE_CHATTR_FLAGS.store(
                        u32::from_ne_bytes(payload.try_into().ok()?),
                        core::sync::atomic::Ordering::Relaxed,
                    ),
                    // FS_XFLAG_NODUMP, 1, 2, 3 and 4.
                    0x801c_581f => {
                        for word in [0x80u32, 1, 2, 3, 4, 0, 0] {
                            out.extend_from_slice(&word.to_ne_bytes());
                        }
                    }
                    _ if payload[..4] == 0x80u32.to_ne_bytes() && payload[12] == 9 => {}
                    _ => return Some(fuse_reply(unique, -22, &[])),
                }
                Some(fuse_reply(unique, 0, &out))
            } else {
                Some(fuse_reply(unique, -22, &[]))
            }
        }
        37 => {
            let input: FuseBmapIn = pod_from_bytes(body)?;
            Some(fuse_reply(
                unique,
                0,
                &pod_as_bytes(&FuseBmapOut {
                    block: input.block + 100,
                }),
            ))
        }
        48 => {
            let input: FuseSetupMappingIn = pod_from_bytes(body)?;
            if input.fh == 0x44
                && input.file_offset == 0
                && input.len == 4096
                && input.flags == FUSE_SETUPMAPPING_FLAG_READ
                && input.memory_offset == 8192
            {
                Some(fuse_reply(unique, 0, &[]))
            } else {
                Some(fuse_reply(unique, -22, &[]))
            }
        }
        49 => {
            let input: FuseRemoveMappingIn = pod_from_bytes(body)?;
            let range: FuseRemoveMappingOne =
                pod_from_bytes(body.get(core::mem::size_of::<FuseRemoveMappingIn>()..)?)?;
            if input.count == 1 && range.memory_offset == 8192 && range.len == 4096 {
                Some(fuse_reply(unique, 0, &[]))
            } else {
                Some(fuse_reply(unique, -22, &[]))
            }
        }
        40 => Some(fuse_reply(
            unique,
            0,
            &pod_as_bytes(&FusePollOut {
                revents: crate::POLL_IN,
                padding: 0,
            }),
        )),
        // FUSE_WRITE (16): report the requested payload size.
        16 => {
            let win: FuseWriteIn = pod_from_bytes(body)?;
            if win.size > 128 * 1024 {
                return Some(fuse_reply(unique, -22, &[]));
            }
            let out = FuseWriteOut {
                size: win.size,
                padding: 0,
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_READDIR / FUSE_READDIRPLUS: one entry, "hello", at offset 0;
        // its cookie 1 is the end, where a server answers with no entries.
        28 | 44 => {
            let input: FuseReadIn = pod_from_bytes(body)?;
            if input.offset != 0 {
                return Some(fuse_reply(unique, 0, &[]));
            }
            let mut out = alloc::vec::Vec::new();
            let de = FuseDirent {
                ino: 2,
                off: 1,
                namelen: 5,
                type_: 8, // DT_REG
            };
            if opcode == 44 {
                out.extend_from_slice(&pod_as_bytes(&FuseDirentPlus {
                    entry_out: FuseEntryOut {
                        nodeid: 2,
                        generation: 1,
                        attr: file_attr,
                        ..Default::default()
                    },
                    dirent: de,
                }));
            } else {
                out.extend_from_slice(&pod_as_bytes(&de));
            }
            out.extend_from_slice(b"hello");
            while out.len() % FUSE_DIRENT_ALIGN != 0 {
                out.push(0);
            }
            Some(fuse_reply(unique, 0, &out))
        }
        // FUSE_SETATTR (4): return refreshed attributes.
        4 => {
            let input: FuseSetattrIn = pod_from_bytes(body)?;
            let mut attr = node_attr(hdr.nodeid);
            if input.valid & FATTR_SIZE != 0 {
                attr.size = input.size;
            }
            if input.valid & FATTR_MODE != 0 {
                attr.mode = input.mode;
            }
            let out = FuseAttrOut {
                attr,
                ..Default::default()
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_CREATE (35) / FUSE_TMPFILE (51): entry followed by open result.
        35 | 51 => {
            if opcode == 51 {
                let input: FuseCreateIn = pod_from_bytes(body)?;
                let read_write = input.flags & 3 == 2;
                if hdr.nodeid != FUSE_ROOT_ID || !read_write || input.mode != (S_IFREG | 0o600) {
                    return Some(fuse_reply(unique, -22, &[]));
                }
            }
            let entry = FuseEntryOut {
                nodeid: if opcode == 51 { 6 } else { 4 },
                generation: 1,
                attr: file_attr,
                ..Default::default()
            };
            let open = FuseOpenOut {
                fh: 0x44,
                ..Default::default()
            };
            let mut out = pod_as_bytes(&entry);
            out.extend_from_slice(&pod_as_bytes(&open));
            Some(fuse_reply(unique, 0, &out))
        }
        // FUSE_MKNOD / MKDIR / SYMLINK / LINK return an entry.
        6 | 8 | 9 | 13 => {
            let is_dir = opcode == 9;
            let mut attr = if is_dir { dir_attr } else { file_attr };
            if opcode == 8 {
                // The node is of the type that was asked for.
                attr.mode = pod_from_bytes::<FuseMknodIn>(body)?.mode;
            } else if opcode == 6 {
                attr.mode = S_IFLNK | 0o777;
            }
            let entry = FuseEntryOut {
                nodeid: match opcode {
                    9 => 3,
                    6 => 5,
                    _ => 4,
                },
                generation: 1,
                attr,
                ..Default::default()
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&entry)))
        }
        30 => {
            let input: FuseFsyncIn = pod_from_bytes(body)?;
            FUSE_FSYNCDIR_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            FUSE_FSYNCDIR_FLAGS.fetch_or(input.fsync_flags, core::sync::atomic::Ordering::Relaxed);
            Some(fuse_reply(unique, 0, &[]))
        }
        50 => {
            let input: FuseSyncfsIn = pod_from_bytes(body)?;
            if hdr.nodeid != FUSE_ROOT_ID || input.padding != 0 {
                return Some(fuse_reply(unique, -22, &[]));
            }
            FUSE_SYNCFS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Some(fuse_reply(unique, 0, &[]))
        }
        // The only flush here closes with record-lock owner 7.
        25 => {
            let input: crate::fuse::FuseFlushIn = pod_from_bytes(body)?;
            let error = if input.lock_owner == 7 { 0 } else { -22 };
            Some(fuse_reply(unique, error, &[]))
        }
        // Namespace mutations, durability, and handle releases acknowledge empty.
        10 | 11 | 12 | 18 | 20 | 29 | 45 => Some(fuse_reply(unique, 0, &[])),
        // FUSE_FORGET (2): has no reply; drop it.
        2 => None,
        // Anything else → -ENOSYS.
        _ => Some(fuse_reply(unique, -38, &[])),
    }
}

/// Spawn the emulated FUSE daemon: drain + answer requests until the
/// client sets `done != 0` or a generous iteration cap is hit (bounding
/// `run_until_empty`).
fn spawn_fuse_daemon(
    conn: alloc::sync::Arc<crate::fuse_conn::FuseConnection>,
    done: &'static core::sync::atomic::AtomicU8,
) {
    spawn_fuse_daemon_with(conn, done, fuse_daemon_answer);
}

/// [`spawn_fuse_daemon`] answering with `answer`.
fn spawn_fuse_daemon_with(
    conn: alloc::sync::Arc<crate::fuse_conn::FuseConnection>,
    done: &'static core::sync::atomic::AtomicU8,
    answer: fn(&[u8]) -> Option<alloc::vec::Vec<u8>>,
) {
    use core::sync::atomic::Ordering;
    narf_scheduler::spawn(async move {
        for _ in 0..100_000usize {
            if let Some(req) = conn.dequeue_request() {
                if let Some(reply) = answer(&req) {
                    let _ = conn.complete_reply(&reply);
                }
                continue;
            }
            if done.load(Ordering::Relaxed) != 0 {
                break;
            }
            narf_scheduler::yield_now().await;
        }
    });
}

/// End-to-end: mount a `FuseFs` over an emulated daemon, resolve
/// "hello" through the mount registry, and read it back.
fn smoke_fs_fuse_end_to_end() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{bootstrap_mount_authority, registry, FsInstance};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static GOT: AtomicUsize = AtomicUsize::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    GOT.store(0, Ordering::Relaxed);

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-test", Arc::clone(&conn)));

    // Mount the FuseFs so resolution goes through the real registry path.
    let auth = bootstrap_mount_authority();
    let fs_dyn: Arc<dyn FsInstance> = Arc::clone(&fs) as Arc<dyn FsInstance>;
    let _handle = match registry().mount_arc(&auth, "/fuse_e2e", fs_dyn) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("FuseFs mount failed"),
    };

    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);

    // Client task: INIT handshake, then resolve+read "hello".
    let cfs = Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        if cfs.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let root = cfs.root();
        let file = match root.lookup_async("hello").await {
            Ok(f) => f,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        let mut buf = alloc::vec![0u8; 128 * 1024 + 17];
        let n = match file.read(0, &mut buf).await {
            Ok(n) => n,
            Err(_) => {
                OUTCOME.store(4, Ordering::Relaxed);
                return;
            }
        };
        GOT.store(n, Ordering::Relaxed);
        if n == 5 && &buf[..5] == b"world" {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(5, Ordering::Relaxed);
        }
    });

    narf_scheduler::run_until_empty();

    let _ = unmount_for_test_fuse("/fuse_e2e");

    match OUTCOME.load(Ordering::Relaxed) {
        1 if conn.negotiated_minor() == crate::fuse::FUSE_KERNEL_MINOR_VERSION
            && conn.max_write() == 256 * 1024
            && conn.max_pages() == 32
            && conn.request_timeout_secs() == 15
            && conn.negotiated_flags() & crate::fuse::FuseInitFlag::PosixLocks as u64 != 0 =>
        {
            TestResult::Pass
        }
        1 => TestResult::Fail("FUSE_INIT limits or flags not negotiated"),
        2 => TestResult::Fail("FUSE_INIT handshake failed"),
        3 => TestResult::Fail("FUSE_LOOKUP hello failed"),
        4 => TestResult::Fail("FUSE_READ hello failed"),
        5 => TestResult::Fail("read returned wrong bytes"),
        _ => TestResult::Fail("client task never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_end_to_end);

fn smoke_fs_fuse_caches_no_open_support() -> TestResult {
    use crate::fuse::{FuseInitFlag, FUSE_SUPPORTED_INIT_FLAGS};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    FUSE_OPEN_ENOSYS.store(true, Ordering::Relaxed);
    FUSE_OPEN_ENOSYS_COUNT.store(0, Ordering::Relaxed);
    FUSE_OPENDIR_ENOSYS_COUNT.store(0, Ordering::Relaxed);

    if FUSE_SUPPORTED_INIT_FLAGS & FuseInitFlag::NoOpenSupport as u64 == 0
        || FUSE_SUPPORTED_INIT_FLAGS & FuseInitFlag::NoOpenDirSupport as u64 == 0
    {
        FUSE_OPEN_ENOSYS.store(false, Ordering::Relaxed);
        return TestResult::Fail("FUSE_INIT did not advertise no-open support");
    }

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-no-open", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);

    let client = Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        if client.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let root = client.root();
        for _ in 0..2 {
            let Ok(file) = root.lookup_async("hello").await else {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            };
            let mut buf = [0u8; 5];
            if !matches!(file.read(0, &mut buf).await, Ok(5)) || &buf != b"world" {
                OUTCOME.store(4, Ordering::Relaxed);
                return;
            }
        }
        for _ in 0..2 {
            let Ok(entries) = root.enumerate_async(0, 8).await else {
                OUTCOME.store(5, Ordering::Relaxed);
                return;
            };
            if entries.len() != 1 || entries[0].0 != "hello" {
                OUTCOME.store(6, Ordering::Relaxed);
                return;
            }
        }
        OUTCOME.store(1, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    FUSE_OPEN_ENOSYS.store(false, Ordering::Relaxed);

    match (
        OUTCOME.load(Ordering::Relaxed),
        FUSE_OPEN_ENOSYS_COUNT.load(Ordering::Relaxed),
        FUSE_OPENDIR_ENOSYS_COUNT.load(Ordering::Relaxed),
    ) {
        (1, 1, 1) => TestResult::Pass,
        (1, _, _) => TestResult::Fail("FUSE did not cache ENOSYS for OPEN/OPENDIR"),
        (2, _, _) => TestResult::Fail("FUSE_INIT failed in no-open test"),
        (3, _, _) => TestResult::Fail("FUSE_LOOKUP failed in no-open test"),
        (4, _, _) => TestResult::Fail("implicit fh=0 file read failed"),
        (5, _, _) => TestResult::Fail("implicit fh=0 readdir failed"),
        (6, _, _) => TestResult::Fail("no-open readdir returned wrong entries"),
        _ => TestResult::Fail("no-open client task did not finish"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_caches_no_open_support);

static FUSE_FLUSH_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// A server that has no FLUSH (`-ENOSYS`), and counts how often it is asked.
fn fuse_daemon_without_flush(req: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    use crate::fuse::pod_from_bytes;
    let hdr: crate::fuse::FuseInHeader = pod_from_bytes(req)?;
    if hdr.opcode != crate::fuse::FuseOpcode::Flush as u32 {
        return fuse_daemon_answer(req);
    }
    FUSE_FLUSH_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Some(fuse_reply(hdr.unique, -38, &[]))
}

/// A server that opens files with `FOPEN_NOFLUSH`, and counts FLUSH requests.
fn fuse_daemon_open_noflush(req: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    use crate::fuse::{pod_as_bytes, pod_from_bytes, FuseOpcode, FuseOpenOut, FOPEN_NOFLUSH};
    let hdr: crate::fuse::FuseInHeader = pod_from_bytes(req)?;
    if hdr.opcode == FuseOpcode::Flush as u32 {
        FUSE_FLUSH_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if hdr.opcode != FuseOpcode::Open as u32 {
        return fuse_daemon_answer(req);
    }
    let out = FuseOpenOut {
        fh: 0x44,
        open_flags: FOPEN_NOFLUSH,
        ..Default::default()
    };
    Some(fuse_reply(hdr.unique, 0, &pod_as_bytes(&out)))
}

/// Flush two files twice each through `answer`; how many requests that took, or
/// None if a flush failed.
fn fuse_flush_requests(answer: fn(&[u8]) -> Option<alloc::vec::Vec<u8>>) -> Option<usize> {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    FUSE_FLUSH_COUNT.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-flush", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(Arc::clone(&conn), &OUTCOME, answer);
    narf_scheduler::spawn(async move {
        let mut ok = fs.init().await.is_ok();
        for _ in 0..2 {
            let Ok(file) = fs.root().lookup_async("hello").await else {
                ok = false;
                break;
            };
            let mut buf = [0u8; 5];
            ok &= matches!(file.read(0, &mut buf).await, Ok(5));
            for _ in 0..2 {
                ok &= file.flush(7).await.is_ok();
            }
            ok &= !file.has_flush();
        }
        OUTCOME.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    (OUTCOME.load(Ordering::Relaxed) == 1).then(|| FUSE_FLUSH_COUNT.load(Ordering::Relaxed))
}

/// `fuse_flush`: "if (err == -ENOSYS) { fm->fc->no_flush = 1; err = 0; }", and
/// no request at all for a file opened with FOPEN_NOFLUSH.
fn smoke_fs_fuse_flush_is_optional() -> TestResult {
    match fuse_flush_requests(fuse_daemon_without_flush) {
        Some(1) => {}
        Some(_) => return TestResult::Fail("FUSE did not cache ENOSYS for FLUSH"),
        None => return TestResult::Fail("a server without FLUSH made close fail"),
    }
    match fuse_flush_requests(fuse_daemon_open_noflush) {
        Some(0) => TestResult::Pass,
        Some(_) => TestResult::Fail("FOPEN_NOFLUSH did not suppress FLUSH"),
        None => TestResult::Fail("flushing a FOPEN_NOFLUSH file failed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_flush_is_optional);

/// Readdir + getattr through the FUSE bridge.
fn smoke_fs_fuse_readdir_getattr() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FileType, FsInstance};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-rd", Arc::clone(&conn)));

    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);

    let cfs = Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        if cfs.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let root = cfs.root();
        // readdir should list exactly ["hello" (File)].
        let entries = match root.enumerate_async(0, 32).await {
            Ok(e) => e,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        if entries.len() != 1 || entries[0].0 != "hello" || entries[0].1 != FileType::File {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        // getattr on the file via stat_async → size 5.
        let file = match root.lookup_async("hello").await {
            Ok(f) => f,
            Err(_) => {
                OUTCOME.store(5, Ordering::Relaxed);
                return;
            }
        };
        let st = match file.stat_async().await {
            Ok(s) => s,
            Err(_) => {
                OUTCOME.store(6, Ordering::Relaxed);
                return;
            }
        };
        if st.size == 5 && st.mode.file_type == FileType::File {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(7, Ordering::Relaxed);
        }
    });

    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("FUSE_INIT failed"),
        3 => TestResult::Fail("readdir failed"),
        4 => TestResult::Fail("readdir wrong entries"),
        5 => TestResult::Fail("lookup failed"),
        6 => TestResult::Fail("getattr failed"),
        7 => TestResult::Fail("getattr wrong attrs"),
        _ => TestResult::Fail("client never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_readdir_getattr);

/// The directory [`fuse_offset_daemon_answer`] serves: `n00`..`n19`, name
/// `i` at cookie `(i + 1) * 1000`, minus the names whose bit is set here.
static FUSE_OFFSET_REMOVED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// FUSE_OPENDIR requests the daemon answered.
static FUSE_OFFSET_OPENDIRS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set when a FUSE_READDIR came with a handle other than the open's.
static FUSE_OFFSET_WRONG_FH: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set when the open's handle came back in FUSE_RELEASEDIR.
static FUSE_OFFSET_RELEASED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const FUSE_OFFSET_FH: u64 = 0x77;

/// A daemon whose directory stream keeps the cookies it hands out, as
/// libfuse's does per handle: READDIR at an offset returns (at most three)
/// names whose cookie is past it, whatever was removed in between.
fn fuse_offset_daemon_answer(req: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    use crate::fuse::*;
    use core::sync::atomic::Ordering;
    let hdr: FuseInHeader = pod_from_bytes(req)?;
    let unique = hdr.unique;
    let body = &req[core::mem::size_of::<FuseInHeader>()..hdr.len as usize];
    match hdr.opcode {
        // FUSE_OPENDIR
        27 => {
            FUSE_OFFSET_OPENDIRS.fetch_add(1, Ordering::Relaxed);
            let out = FuseOpenOut {
                fh: FUSE_OFFSET_FH,
                ..Default::default()
            };
            Some(fuse_reply(unique, 0, &pod_as_bytes(&out)))
        }
        // FUSE_READDIR / FUSE_READDIRPLUS
        28 | 44 => {
            let input: FuseReadIn = pod_from_bytes(body)?;
            if input.fh != FUSE_OFFSET_FH {
                FUSE_OFFSET_WRONG_FH.store(1, Ordering::Relaxed);
            }
            let removed = FUSE_OFFSET_REMOVED.load(Ordering::Relaxed);
            let mut out = alloc::vec::Vec::new();
            for i in (0..20u32)
                .filter(|i| removed & (1 << i) == 0)
                .filter(|i| u64::from(i + 1) * 1000 > input.offset)
                .take(3)
            {
                let name = alloc::format!("n{i:02}");
                let de = FuseDirent {
                    ino: u64::from(i) + 10,
                    off: u64::from(i + 1) * 1000,
                    namelen: name.len() as u32,
                    type_: 8, // DT_REG
                };
                if hdr.opcode == 44 {
                    // nodeid 0: no entry was looked up, nothing to forget.
                    out.extend_from_slice(&pod_as_bytes(&FuseDirentPlus {
                        entry_out: FuseEntryOut::default(),
                        dirent: de,
                    }));
                } else {
                    out.extend_from_slice(&pod_as_bytes(&de));
                }
                out.extend_from_slice(name.as_bytes());
                while out.len() % FUSE_DIRENT_ALIGN != 0 {
                    out.push(0);
                }
            }
            Some(fuse_reply(unique, 0, &out))
        }
        // FUSE_RELEASEDIR
        29 => {
            let input: FuseReleaseIn = pod_from_bytes(body)?;
            if input.fh == FUSE_OFFSET_FH {
                FUSE_OFFSET_RELEASED.store(1, Ordering::Relaxed);
            }
            Some(fuse_reply(unique, 0, &[]))
        }
        _ => fuse_daemon_answer(req),
    }
}

/// `fuse_readdir`: an open directory reads with the one handle FUSE_OPENDIR
/// gave it, sends the position as the server's offset and resumes at the
/// cookie the server gave the last entry (`ctx->pos = dirent->off`), so
/// names the server removed between two reads hide none that remain. The
/// handle is released (FUSE_RELEASEDIR) when the open goes.
fn smoke_fs_fuse_readdir_passes_server_offsets() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    for counter in [
        &FUSE_OFFSET_REMOVED,
        &FUSE_OFFSET_OPENDIRS,
        &FUSE_OFFSET_WRONG_FH,
        &FUSE_OFFSET_RELEASED,
    ] {
        counter.store(0, Ordering::Relaxed);
    }

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-offsets", Arc::clone(&conn)));

    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(Arc::clone(&conn), &OUTCOME, fuse_offset_daemon_answer);

    let cfs = Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        if cfs.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let root = cfs.root();
        let stream = crate::DirStream::new();
        let Ok(first) = root
            .readdir_stream_async(&stream, crate::DIR_POS_FIRST, 5)
            .await
        else {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        };
        let expected: alloc::vec::Vec<(alloc::string::String, u64)> = (0..5u64)
            .map(|i| {
                (
                    alloc::format!("n{i:02}"),
                    (i + 1) * 1000 + crate::DIR_POS_FIRST,
                )
            })
            .collect();
        let got: alloc::vec::Vec<(alloc::string::String, u64)> =
            first.iter().map(|e| (e.name.clone(), e.next)).collect();
        if got != expected {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        // The server unlinks the five names just listed.
        FUSE_OFFSET_REMOVED.store(0b1_1111, Ordering::Relaxed);
        let Ok(rest) = root.readdir_stream_async(&stream, first[4].next, 64).await else {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        };
        let names: alloc::vec::Vec<alloc::string::String> =
            rest.into_iter().map(|e| e.name).collect();
        let expected: alloc::vec::Vec<alloc::string::String> =
            (5..20).map(|i| alloc::format!("n{i:02}")).collect();
        if names != expected {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }
        drop(stream);
        for _ in 0..10_000 {
            if FUSE_OFFSET_RELEASED.load(Ordering::Relaxed) != 0 {
                break;
            }
            narf_scheduler::yield_now().await;
        }
        OUTCOME.store(1, Ordering::Relaxed);
    });

    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 if FUSE_OFFSET_OPENDIRS.load(Ordering::Relaxed) != 1 => {
            TestResult::Fail("the open directory did not read with one FUSE_OPENDIR handle")
        }
        1 if FUSE_OFFSET_WRONG_FH.load(Ordering::Relaxed) != 0 => {
            TestResult::Fail("a FUSE_READDIR did not carry the open's handle")
        }
        1 if FUSE_OFFSET_RELEASED.load(Ordering::Relaxed) == 0 => {
            TestResult::Fail("closing the directory did not send FUSE_RELEASEDIR")
        }
        1 => TestResult::Pass,
        2 => TestResult::Fail("FUSE_INIT failed"),
        3 => TestResult::Fail("readdir failed"),
        4 => TestResult::Fail("the first read did not report the server's cookies"),
        5 => TestResult::Fail("resuming at a cookie did not list exactly the remaining names"),
        _ => TestResult::Fail("client never completed"),
    }
}
kernel_test_in!(
    "filesystem/fuse-readdir",
    smoke_fs_fuse_readdir_passes_server_offsets
);

/// READLINK and STATFS use their dedicated Linux FUSE operations.
fn smoke_fs_fuse_metadata_queries() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-meta", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);

    narf_scheduler::spawn(async move {
        if fs.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let link = match fs.root().lookup_async("sym").await {
            Ok(link) => link,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        let mut target = [0u8; 16];
        if link.read(0, &mut target).await != Ok(5) || &target[..5] != b"hello" {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        let stat = match fs.statfs().await {
            Ok(stat) => stat,
            Err(_) => {
                OUTCOME.store(5, Ordering::Relaxed);
                return;
            }
        };
        if stat.blocks == 1024
            && stat.blocks_free == 512
            && stat.blocks_available == 500
            && stat.files == 100
            && stat.files_free == 75
            && stat.block_size == 4096
            && stat.name_len == 255
        {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(6, Ordering::Relaxed);
        }
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("FUSE_INIT failed"),
        3 => TestResult::Fail("FUSE symlink lookup failed"),
        4 => TestResult::Fail("FUSE_READLINK returned wrong target"),
        5 => TestResult::Fail("FUSE_STATFS failed"),
        6 => TestResult::Fail("FUSE_STATFS returned wrong capacity"),
        _ => TestResult::Fail("FUSE metadata client never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_metadata_queries);

/// The flags that the FUSE test server has been given.
static FUSE_CHATTR_FLAGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `fuse_fileattr_get` and `fuse_fileattr_set`: the server is asked, with an
/// `unsigned int` or a `struct fsxattr`, on a file and on a directory.
fn smoke_fs_fuse_chattr_asks_the_server() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FileAttr, FsInstance, FS_IMMUTABLE_FL, FS_NODUMP_FL};
    use alloc::sync::Arc;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-chattr", Arc::clone(&conn)));
    let mut asks = core::pin::pin!(async {
        if fs.init().await.is_err() {
            return Err("FUSE_INIT failed");
        }
        let dir = fs.root();
        let Ok(file) = dir.lookup_async("hello").await else {
            return Err("FUSE_LOOKUP failed");
        };
        let nodump = FileAttr::from_flags(FS_NODUMP_FL);
        let immutable = FileAttr::from_flags(FS_IMMUTABLE_FL);
        let fsx = FileAttr {
            extsize: 1,
            nextents: 2,
            projid: 3,
            cowextsize: 4,
            ..FileAttr::from_xflags(0x80)
        };
        let project = FileAttr { projid: 9, ..fsx };
        if file.fileattr_set(nodump).await != Ok(()) || file.fileattr_get(false).await != Ok(nodump)
        {
            return Err("FS_IOC_SETFLAGS and FS_IOC_GETFLAGS on a file failed");
        }
        if file.fileattr_get(true).await != Ok(fsx) || file.fileattr_set(project).await != Ok(()) {
            return Err("FS_IOC_FSGETXATTR and FS_IOC_FSSETXATTR on a file failed");
        }
        if file.fileattr_set(fsx).await != Err(crate::FsError::InvalidData) {
            return Err("the server's error was lost");
        }
        if dir.dir_fileattr_set(immutable).await != Ok(())
            || dir.dir_fileattr_get(false).await != Ok(immutable)
            || dir.dir_fileattr_get(true).await != Ok(fsx)
        {
            return Err("chattr on a directory failed");
        }
        Ok(())
    });
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(done) = asks.as_mut().poll(&mut cx) {
            return match done {
                Ok(()) => TestResult::Pass,
                Err(why) => TestResult::Fail(why),
            };
        }
        while let Some(request) = conn.dequeue_request() {
            if let Some(reply) = fuse_daemon_answer(&request) {
                let _ = conn.complete_reply(&reply);
            }
        }
    }
    TestResult::Fail("a FUSE request was not answered")
}
kernel_test_in!("filesystem", smoke_fs_fuse_chattr_asks_the_server);

/// Linux mutation operations traverse the real VFS trait surface and
/// produce replies with the expected entry/open shapes.
fn smoke_fs_fuse_mutations() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FileType, FsInstance};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    FUSE_FSYNCDIR_COUNT.store(0, Ordering::Relaxed);
    FUSE_FSYNCDIR_FLAGS.store(0, Ordering::Relaxed);
    FUSE_SYNCFS_COUNT.store(0, Ordering::Relaxed);

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-rw", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);

    narf_scheduler::spawn(async move {
        if fs.init().await.is_err() {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let root = fs.root();
        let file = match root.create("new").await {
            Ok(file) => file,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        let tmpfile = match root.tmpfile(0o600, 0, 0).await {
            Ok(file) => file,
            Err(_) => {
                OUTCOME.store(6, Ordering::Relaxed);
                return;
            }
        };
        if root.link_node("published", tmpfile).await.is_err() {
            OUTCOME.store(6, Ordering::Relaxed);
            return;
        }
        let large_write = alloc::vec![0x5a; 128 * 1024 + 17];
        if root.fsync(false).await.is_err()
            || root.fsync(true).await.is_err()
            || root.syncfs().await.is_err()
            || file.write(0, b"payload").await != Ok(7)
            || file.syncfs().await.is_err()
            || file.write(7, &large_write).await != Ok(large_write.len())
            || file.truncate(3).await.is_err()
            || file.set_perms(0o600).await.is_err()
            || file.set_owners(1000, 1000).await.is_err()
            || file.flush(7).await.is_err()
            || file.fsync(false).await.is_err()
            || file.fsync(true).await.is_err()
            || file.set_xattr("user.foo", b"bar", 0).await.is_err()
            || file.get_xattr("user.foo").await != Ok(b"bar".to_vec())
            || file.list_xattr().await != Ok(b"user.foo\0".to_vec())
            || file.remove_xattr("user.foo").await.is_err()
            || root.set_xattr("user.foo", b"bar", 0).await.is_err()
            || root.get_xattr("user.foo").await != Ok(b"bar".to_vec())
            || root.list_xattr().await != Ok(b"user.foo\0".to_vec())
            || root.remove_xattr("user.foo").await.is_err()
            || file.access(6, false).await != Err(crate::FsError::Unsupported)
            || file
                .set_lock(
                    7,
                    crate::FileLock {
                        start: 0,
                        end: 99,
                        type_: 1,
                        pid: 7,
                    },
                    false,
                )
                .await
                .is_err()
            || file
                .set_lock(
                    7,
                    crate::FileLock {
                        start: 0,
                        end: 99,
                        type_: 1,
                        pid: 7,
                    },
                    true,
                )
                .await
                .is_err()
            || file
                .get_lock(
                    7,
                    crate::FileLock {
                        start: 0,
                        end: 99,
                        type_: 1,
                        pid: 7,
                    },
                )
                .await
                .map(|lock| lock.type_)
                != Ok(2)
            || file.fallocate(0, 0, 4096).await.is_err()
            || file.seek(4, 3).await != Ok(8)
            || file.copy_file_range_to(0, &*file, 8, 16, 0).await != Ok(16)
            || file
                .ioctl_async(0xc004_7801, 0x1234, &[1, 2, 3, 4], 4)
                .await
                != Ok(crate::FsIoctlReply {
                    result: 7,
                    output: alloc::vec![4, 3, 2, 1],
                })
            || file
                .ioctl_async(0xc004_7802, 0x1234, &[1, 2, 3, 4], 4)
                .await
                != Err(crate::FsError::InvalidData)
            || file
                .statx_async(0, 0x0fff)
                .await
                .map(|stat| (stat.mask, stat.ino, stat.btime.seconds))
                != Ok((0x0fff, 4, 123))
            || file.bmap(7, 4096).await != Ok(107)
            || file
                .setup_mapping(0, 4096, crate::fuse::FUSE_SETUPMAPPING_FLAG_READ, 8192)
                .await
                .is_err()
            || file
                .remove_mappings(&[crate::FsMappingRange {
                    memory_offset: 8192,
                    len: 4096,
                }])
                .await
                .is_err()
        {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        let _ = file.poll_readiness();
        narf_scheduler::yield_now().await;
        if file.poll_readiness() != crate::POLL_IN {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        let dir = match root.mkdir("dir").await {
            Ok(dir) => dir,
            Err(_) => {
                OUTCOME.store(5, Ordering::Relaxed);
                return;
            }
        };
        if root.mknod("fifo", FileType::Fifo, 0).await.is_err()
            || root.symlink("sym", "new").await.is_err()
            || root.link("hello", "hard").await.is_err()
            || root.link_to("hello", &*dir, "cross-hard").await.is_err()
            || root
                .rename_to("new", &*dir, "cross-renamed", 1)
                .await
                .is_err()
            || root.rename("new", "renamed").await.is_err()
            || root.unlink("renamed").await.is_err()
            || root.rmdir("dir").await.is_err()
        {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 if FUSE_FSYNCDIR_COUNT.load(Ordering::Relaxed) == 2
            && FUSE_FSYNCDIR_FLAGS.load(Ordering::Relaxed) == crate::fuse::FUSE_FSYNC_FDATASYNC =>
        {
            if FUSE_SYNCFS_COUNT.load(Ordering::Relaxed) == 2 {
                TestResult::Pass
            } else {
                TestResult::Fail("FUSE_SYNCFS requests were not observed")
            }
        }
        1 => TestResult::Fail("FUSE_FSYNCDIR requests were not observed"),
        2 => TestResult::Fail("FUSE_INIT failed"),
        3 => TestResult::Fail("FUSE_CREATE failed"),
        4 => TestResult::Fail("FUSE file mutation failed"),
        5 => TestResult::Fail("FUSE namespace mutation failed"),
        6 => TestResult::Fail("FUSE_TMPFILE materialisation failed"),
        _ => TestResult::Fail("FUSE mutation client never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_mutations);

/// `fuse_create_open`: FUSE_CREATE carries the mode of the new file and flags
/// that make it, and no FUSE_SETATTR follows it. The owner is the server's to
/// give.
fn smoke_fs_fuse_create_sends_the_mode() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseCreateIn, FuseEntryOut, FuseInHeader,
        FuseOpcode, FuseOpenOut,
    };
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static SETATTRS: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    SETATTRS.store(0, Ordering::Relaxed);

    fn answer(request: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        let header: FuseInHeader = pod_from_bytes(request)?;
        if header.opcode != FuseOpcode::Create as u32 {
            if header.opcode == FuseOpcode::Setattr as u32 {
                SETATTRS.fetch_add(1, Ordering::Relaxed);
            }
            // -EPERM
            return Some(fuse_reply(header.unique, -1, &[]));
        }
        let body = request.get(core::mem::size_of::<FuseInHeader>()..)?;
        let input: FuseCreateIn = pod_from_bytes(body)?;
        // O_RDWR | O_CREAT | O_EXCL
        if input.flags != 0o302 {
            return Some(fuse_reply(header.unique, -22, &[]));
        }
        let mut out = pod_as_bytes(&FuseEntryOut {
            nodeid: 4,
            generation: 1,
            attr: FuseAttr {
                ino: 4,
                mode: input.mode,
                nlink: 1,
                uid: 77,
                gid: 78,
                ..Default::default()
            },
            ..Default::default()
        });
        out.extend_from_slice(&pod_as_bytes(&FuseOpenOut {
            fh: 1,
            ..Default::default()
        }));
        Some(fuse_reply(header.unique, 0, &out))
    }

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-create", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(conn, &OUTCOME, answer);
    narf_scheduler::spawn(async move {
        let root = fs.root();
        let what = crate::ServedCreate::Open {
            name: "new",
            flags: 0o302,
        };
        let made = match root.create_served(what, 0o600) {
            Some(made) => made.await,
            None => Err(crate::FsError::Unsupported),
        };
        let right = matches!(
            made,
            Ok(file) if file.owners() == (77, 78) && file.stat().mode.perms == 0o600
        );
        OUTCOME.store(if right { 1 } else { 2 }, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the new file has another mode than FUSE_CREATE was to ask for");
    }
    if SETATTRS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a FUSE_SETATTR followed the FUSE_CREATE");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_create_sends_the_mode);

/// `fuse_atomic_open`: a server without FUSE_CREATE is asked for one once, and
/// makes its files with FUSE_MKNOD.
fn smoke_fs_fuse_server_without_create_gets_mknod() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseEntryOut, FuseInHeader, FuseMknodIn, FuseOpcode,
    };
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::FsInstance;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static CREATES: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    CREATES.store(0, Ordering::Relaxed);

    fn answer(request: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        let header: FuseInHeader = pod_from_bytes(request)?;
        if header.opcode == FuseOpcode::Create as u32 {
            CREATES.fetch_add(1, Ordering::Relaxed);
        }
        if header.opcode != FuseOpcode::Mknod as u32 {
            // -ENOSYS
            return Some(fuse_reply(header.unique, -38, &[]));
        }
        let body = request.get(core::mem::size_of::<FuseInHeader>()..)?;
        let input: FuseMknodIn = pod_from_bytes(body)?;
        let out = pod_as_bytes(&FuseEntryOut {
            nodeid: 4,
            generation: 1,
            attr: FuseAttr {
                ino: 4,
                mode: input.mode,
                nlink: 1,
                ..Default::default()
            },
            ..Default::default()
        });
        Some(fuse_reply(header.unique, 0, &out))
    }

    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-mknod", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(conn, &OUTCOME, answer);
    narf_scheduler::spawn(async move {
        let mut right = true;
        for name in ["first", "second"] {
            let root = fs.root();
            let what = crate::ServedCreate::Open { name, flags: 0o302 };
            let made = match root.create_served(what, 0o4640) {
                Some(made) => made.await,
                None => Err(crate::FsError::Unsupported),
            };
            right &= matches!(made, Ok(file) if file.stat().mode.perms == 0o4640);
        }
        OUTCOME.store(if right { 1 } else { 2 }, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a server without FUSE_CREATE made no file");
    }
    if CREATES.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("FUSE_CREATE was sent again after ENOSYS");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_server_without_create_gets_mknod);

/// A too-small `/dev/fuse` daemon buffer returns EINVAL-shaped
/// `InvalidData` without consuming or truncating the queued request.
fn smoke_fs_fuse_short_read_preserves_request() -> TestResult {
    use crate::fuse_conn::{DevFuse, FuseFs};
    use crate::{FileOps, FsError};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);

    let dev: Arc<dyn FileOps> = DevFuse::open_new();
    let conn = DevFuse::connection_of(&dev).unwrap();
    let fs = Arc::new(FuseFs::new("fuse-short", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();

    let daemon_dev = Arc::clone(&dev);
    let daemon_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        while !daemon_conn.has_request() {
            narf_scheduler::yield_now().await;
        }
        let mut short = alloc::vec![0u8; crate::fuse::FUSE_MIN_READ_BUFFER - 1];
        if daemon_dev.read(0, &mut short).await != Err(FsError::InvalidData)
            || !daemon_conn.has_request()
        {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let mut full = alloc::vec![0u8; crate::fuse::FUSE_MIN_READ_BUFFER];
        let n = match daemon_dev.read(0, &mut full).await {
            Ok(n) => n,
            Err(_) => {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        };
        let Some(reply) = fuse_daemon_answer(&full[..n]) else {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        };
        let _ = daemon_conn.complete_reply(&reply);
    });

    narf_scheduler::spawn(async move {
        if fs.init().await.is_ok() {
            OUTCOME.store(1, Ordering::Relaxed);
        } else {
            OUTCOME.store(5, Ordering::Relaxed);
        }
    });
    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("short read consumed or accepted request"),
        3 => TestResult::Fail("full retry failed"),
        4 => TestResult::Fail("preserved request was malformed"),
        5 => TestResult::Fail("FUSE_INIT retry failed"),
        _ => TestResult::Fail("short-read tasks never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_short_read_preserves_request);

/// `fuse_dev_do_read`: a request that does not fit the server's buffer fails for
/// its caller, and so does one that could not be copied there. The server gets
/// the next one.
fn smoke_fs_fuse_undeliverable_requests_end() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode, FUSE_MIN_READ_BUFFER};
    use crate::fuse_conn::{DevFuse, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    let dev = DevFuse::open_new();
    let Some(conn) = DevFuse::connection_of(&dev) else {
        return TestResult::Fail("/dev/fuse has no connection");
    };
    let Some(device) = dev.message_ops() else {
        return TestResult::Fail("/dev/fuse does not pass whole messages");
    };
    let fs = FuseFs::new("fuse-undeliverable", Arc::clone(&conn));
    let root = fs.root();
    let mut cx = Context::from_waker(Waker::noop());

    let value = alloc::vec![1u8; 64 * 1024];
    let mut long = root.set_xattr("user.narf", &value, 0);
    let mut next = Box::pin(conn.request_syncfs());
    if long.as_mut().poll(&mut cx).is_ready() || next.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("a request was done before its answer");
    }
    let mut opcode = 0;
    let read = device.read_message(FUSE_MIN_READ_BUFFER, &mut |_, message| {
        opcode = pod_from_bytes::<FuseInHeader>(message).map_or(0, |header| header.opcode);
        Err(FsError::BadAddress)
    });
    if read != Err(FsError::BadAddress) || opcode != FuseOpcode::Syncfs as u32 {
        return TestResult::Fail("a request that is too long kept the one behind it");
    }
    if long.as_mut().poll(&mut cx) != Poll::Ready(Err(FsError::ArgumentListTooLong)) {
        return TestResult::Fail("an attribute value too long for the server was not E2BIG");
    }
    if next.as_mut().poll(&mut cx) != Poll::Ready(Err(FsError::Io(narf_block::BlockError::IOError)))
    {
        return TestResult::Fail("a request that could not be copied was not EIO");
    }
    let empty = device.read_message(FUSE_MIN_READ_BUFFER, &mut |_, _| Ok(()));
    if empty != Err(FsError::WouldBlock) {
        return TestResult::Fail("a request that ended is still queued");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_undeliverable_requests_end);

/// `fuse_copy_out_args`: an answer is as long as the request asked for. Any
/// other is EINVAL to the server and EIO to the caller, and so ends one that
/// could not be copied from the server.
fn smoke_fs_fuse_answers_are_as_long_as_asked() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseGetxattrIn, FuseGetxattrOut, FuseInHeader, FuseOutHeader,
    };
    use crate::fuse_conn::{DevFuse, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::sync::Arc;
    use core::task::{Context, Poll, Waker};
    const EIO: Result<alloc::vec::Vec<u8>, FsError> =
        Err(FsError::Io(narf_block::BlockError::IOError));

    let dev = DevFuse::open_new();
    let Some(conn) = DevFuse::connection_of(&dev) else {
        return TestResult::Fail("/dev/fuse has no connection");
    };
    let Some(device) = dev.message_ops() else {
        return TestResult::Fail("/dev/fuse does not pass whole messages");
    };
    let fs = FuseFs::new("fuse-answers", Arc::clone(&conn));
    let root = fs.root();
    let mut cx = Context::from_waker(Waker::noop());
    let next = || {
        let request = conn.dequeue_request()?;
        let header: FuseInHeader = pod_from_bytes(&request)?;
        let body = &request[core::mem::size_of::<FuseInHeader>()..];
        Some((header.unique, pod_from_bytes::<FuseGetxattrIn>(body)?.size))
    };

    let size = pod_as_bytes(&FuseGetxattrOut {
        size: 3,
        padding: 0,
    });
    // An answer to the question for the size and one with the value, what the
    // server is told about the second, and what the caller gets.
    let cases: [(&[u8], Result<(), FsError>, _); 3] = [
        (b"bar", Ok(()), Ok(b"bar".to_vec())),
        (b"ba", Ok(()), Ok(b"ba".to_vec())),
        (b"barn", Err(FsError::InvalidData), EIO),
    ];
    for (value, told, got) in cases {
        let mut get = root.get_xattr("user.narf");
        let mut pending = get.as_mut().poll(&mut cx).is_pending();
        let Some((unique, 0)) = next() else {
            return TestResult::Fail("the size of an attribute was not asked for");
        };
        pending &= conn.complete_reply(&fuse_reply(unique, 0, &size)).is_ok()
            && get.as_mut().poll(&mut cx).is_pending();
        let Some((unique, 3)) = next() else {
            return TestResult::Fail("the value of an attribute was not asked for");
        };
        let said = conn.complete_reply(&fuse_reply(unique, 0, value));
        if !pending || said.map(|_| ()) != told || get.as_mut().poll(&mut cx) != Poll::Ready(got) {
            return TestResult::Fail("the length of an answer was not judged by its request");
        }
    }

    // A structure has one length.
    let mut get = root.get_xattr("user.narf");
    let _ = get.as_mut().poll(&mut cx);
    let Some((unique, 0)) = next() else {
        return TestResult::Fail("no request for a structure");
    };
    if conn.complete_reply(&fuse_reply(unique, 0, &size[..4])) != Err(FsError::InvalidData)
        || get.as_mut().poll(&mut cx) != Poll::Ready(EIO)
    {
        return TestResult::Fail("half a structure was taken for an answer");
    }

    // The body is copied once the header is known to answer something.
    let fetched = core::cell::Cell::new(0);
    let write = |unique: u64, len: usize| {
        let header = pod_as_bytes(&FuseOutHeader {
            len: len as u32,
            error: 0,
            unique,
        });
        fetched.set(0);
        device.write_message(len, &mut |at, part| {
            fetched.set(fetched.get() + 1);
            match header.get(at..at + part.len()) {
                Some(bytes) => {
                    part.copy_from_slice(bytes);
                    Ok(())
                }
                None => Err(FsError::BadAddress),
            }
        })
    };
    let mut get = root.get_xattr("user.narf");
    let _ = get.as_mut().poll(&mut cx);
    let Some((unique, 0)) = next() else {
        return TestResult::Fail("no request for an answer that faults");
    };
    if write(0x1000, 1 << 30) != Err(FsError::NotFound) {
        return TestResult::Fail("a long answer to no request must be ENOENT");
    }
    if write(unique, 24) != Err(FsError::BadAddress)
        || get.as_mut().poll(&mut cx) != Poll::Ready(EIO)
        || write(unique, 24) != Err(FsError::NotFound)
    {
        return TestResult::Fail("an answer that could not be copied did not end its request");
    }
    if fetched.get() != 1 {
        return TestResult::Fail("more than the header of an answer to no request was copied");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_answers_are_as_long_as_asked);

/// One read takes 4096 forgets at most, however long its buffer is.
fn smoke_fs_fuse_one_read_takes_a_bounded_batch() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseBatchForgetIn, FuseForgetIn, FuseInHeader, FuseOpcode,
    };
    use crate::fuse_conn::FuseConnection;

    let conn = FuseConnection::new();
    let forget = pod_as_bytes(&FuseForgetIn { nlookup: 1 });
    for nodeid in 0..5000 {
        conn.submit_noreply(FuseOpcode::Forget, nodeid + 2, &forget);
    }
    for expected in [4096, 904] {
        let request = conn.dequeue_request().unwrap_or_default();
        let batch = request
            .get(core::mem::size_of::<FuseInHeader>()..)
            .and_then(pod_from_bytes::<FuseBatchForgetIn>);
        if batch.map(|batch| batch.count) != Some(expected) {
            return TestResult::Fail("a read took more or fewer forgets than one batch");
        }
    }
    if conn.has_request() {
        return TestResult::Fail("a forget was left over");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_one_read_takes_a_bounded_batch);

/// Cancelling an operation already read by the daemon emits FUSE_INTERRUPT
/// naming the original request unique ID.
fn smoke_fs_fuse_delivered_cancel_interrupts() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseInterruptIn, FuseOpcode};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VT)
    }
    fn noop(_: *const ()) {}
    static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

    let conn = Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-cancel", Arc::clone(&conn));
    let mut future = alloc::boxed::Box::pin(fs.init());
    // SAFETY: the static vtable never dereferences its null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let mut cx = Context::from_waker(&waker);
    if !matches!(Pin::new(&mut future).poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("FUSE_INIT unexpectedly completed without daemon");
    }
    let original = match conn.dequeue_request() {
        Some(request) => request,
        None => return TestResult::Fail("FUSE_INIT was not queued"),
    };
    let original_header: FuseInHeader = match pod_from_bytes(&original) {
        Some(header) => header,
        None => return TestResult::Fail("FUSE_INIT header malformed"),
    };
    drop(future);
    let interrupt = match conn.dequeue_request() {
        Some(request) => request,
        None => return TestResult::Fail("delivered cancellation did not queue interrupt"),
    };
    let header: FuseInHeader = match pod_from_bytes(&interrupt) {
        Some(header) => header,
        None => return TestResult::Fail("FUSE_INTERRUPT header malformed"),
    };
    let body = &interrupt[core::mem::size_of::<FuseInHeader>()..];
    let input: FuseInterruptIn = match pod_from_bytes(body) {
        Some(input) => input,
        None => return TestResult::Fail("FUSE_INTERRUPT body malformed"),
    };
    if header.opcode == FuseOpcode::Interrupt as u32 && input.unique == original_header.unique {
        TestResult::Pass
    } else {
        TestResult::Fail("FUSE_INTERRUPT named wrong request")
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_delivered_cancel_interrupts);

/// `request_wait_answer`: a signal tells the daemon that the caller would
/// rather stop, once, and not before it has the request; the request goes on
/// until the daemon answers it. SIGKILL takes back what the daemon has not
/// read.
fn smoke_fs_fuse_signals_interrupt_requests() -> TestResult {
    use crate::fuse::FuseOutHeader;
    use crate::fuse::{pod_as_bytes, pod_from_bytes, FuseInHeader, FuseInterruptIn, FuseOpcode};
    use crate::fuse_conn::FuseConnection;
    use crate::killable::{replace_kill_hooks, KillHooks};
    use crate::FsError;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering::SeqCst};
    use core::task::{Context, Poll, Waker};

    const TASK: u64 = 0x5164;
    const EINTR: i32 = 4;
    const EAGAIN: i32 = 11;
    const ENOSYS: i32 = 38;
    /// 1: a signal, 2: a fatal one.
    static SIGNAL: AtomicU8 = AtomicU8::new(0);
    static ARMED: AtomicU32 = AtomicU32::new(0);
    static SLEEPS: AtomicU32 = AtomicU32::new(0);
    static HOOKS: KillHooks = KillHooks {
        current: || TASK,
        pending: |task| task == TASK && SIGNAL.load(SeqCst) == 2,
        interrupted: |task| task == TASK && SIGNAL.load(SeqCst) != 0,
        freezing: || false,
        interruptible: |_| {
            SLEEPS.fetch_add(1, SeqCst);
        },
        arm: |_, _| {
            ARMED.fetch_add(1, SeqCst);
        },
        disarm: |_| ARMED.store(0, SeqCst),
        owner: || 0,
    };

    /// The next message for the daemon: opcode, id, and the id it names.
    fn read(conn: &FuseConnection) -> Option<(u32, u64, u64)> {
        let message = conn.dequeue_request()?;
        let header: FuseInHeader = pod_from_bytes(&message)?;
        let body = message.get(core::mem::size_of::<FuseInHeader>()..)?;
        let named = match header.opcode == FuseOpcode::Interrupt as u32 {
            true => pod_from_bytes::<FuseInterruptIn>(body)?.unique,
            false => 0,
        };
        Some((header.opcode, header.unique, named))
    }
    fn answer(conn: &FuseConnection, unique: u64, error: i32) -> bool {
        let len = core::mem::size_of::<FuseOutHeader>();
        let header = FuseOutHeader {
            len: len as u32,
            error: -error,
            unique,
        };
        conn.complete_reply(&pod_as_bytes(&header)) == Ok(len)
    }

    let interrupt = FuseOpcode::Interrupt as u32;
    let syncfs = FuseOpcode::Syncfs as u32;
    let mut cx = Context::from_waker(Waker::noop());
    SIGNAL.store(0, SeqCst);
    ARMED.store(0, SeqCst);
    SLEEPS.store(0, SeqCst);
    let previous = replace_kill_hooks(Some(&HOOKS));
    let result = (|| -> Result<(), &'static str> {
        let check = |ok: bool, msg: &'static str| ok.then_some(()).ok_or(msg);
        let conn = Arc::new(FuseConnection::new());
        // The daemon has the request when the signal comes.
        let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
        check(
            wait.as_mut().poll(&mut cx).is_pending()
                && ARMED.load(SeqCst) == 1
                && SLEEPS.load(SeqCst) == 1,
            "a wait for the daemon does not watch for signals",
        )?;
        let (opcode, unique, _) = read(&conn).ok_or("no request")?;
        check(
            opcode == syncfs && unique & 1 == 0,
            "the low bit of a request's id is for its interrupt",
        )?;
        SIGNAL.store(1, SeqCst);
        check(
            wait.as_mut().poll(&mut cx).is_pending() && SLEEPS.load(SeqCst) == 1,
            "a signal ended a request that the daemon still works on",
        )?;
        check(
            conn.has_request() && read(&conn) == Some((interrupt, unique | 1, unique)),
            "the daemon was not told of the signal",
        )?;
        check(
            wait.as_mut().poll(&mut cx).is_pending() && !conn.has_request(),
            "the daemon was told of one signal twice",
        )?;
        // It did not know the request yet, and asks to be told again.
        check(
            answer(&conn, unique | 1, EAGAIN)
                && read(&conn) == Some((interrupt, unique | 1, unique)),
            "EAGAIN did not queue the interrupt again",
        )?;
        check(
            answer(&conn, unique, EINTR)
                && wait.as_mut().poll(&mut cx) == Poll::Ready(Err(FsError::Interrupted))
                && ARMED.load(SeqCst) == 0,
            "the daemon's EINTR did not end the wait",
        )?;
        drop(wait);

        // The signal is there first: the request goes out, then the interrupt.
        let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
        check(
            wait.as_mut().poll(&mut cx).is_pending(),
            "a pending signal kept a request from the daemon",
        )?;
        let (opcode, unique, _) = read(&conn).ok_or("no second request")?;
        check(
            opcode == syncfs && read(&conn) == Some((interrupt, unique | 1, unique)),
            "the interrupt did not follow its request",
        )?;
        // An answer makes an interrupt that is still queued pointless.
        check(
            answer(&conn, unique | 1, EAGAIN)
                && answer(&conn, unique, 0)
                && !conn.has_request()
                && wait.as_mut().poll(&mut cx) == Poll::Ready(Ok(())),
            "an answered request was still interrupted",
        )?;
        drop(wait);

        // SIGKILL: what the daemon has is waited for, the rest taken back.
        SIGNAL.store(2, SeqCst);
        let mut unread = alloc::boxed::Box::pin(conn.request_syncfs());
        check(
            unread.as_mut().poll(&mut cx) == Poll::Ready(Err(FsError::Interrupted))
                && !conn.has_request(),
            "a killed task waits for a daemon that has not read its request",
        )?;
        drop(unread);
        SIGNAL.store(0, SeqCst);
        let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
        check(wait.as_mut().poll(&mut cx).is_pending(), "no third request")?;
        let (_, unique, _) = read(&conn).ok_or("the third request is gone")?;
        SIGNAL.store(2, SeqCst);
        check(
            wait.as_mut().poll(&mut cx).is_pending()
                && read(&conn) == Some((interrupt, unique | 1, unique)),
            "a killed task left a request that the daemon works on",
        )?;
        // This daemon has no FUSE_INTERRUPT, and is spared it from now on.
        check(
            answer(&conn, unique | 1, ENOSYS)
                && answer(&conn, unique, 0)
                && wait.as_mut().poll(&mut cx) == Poll::Ready(Ok(())),
            "the request did not finish",
        )?;
        drop(wait);
        SIGNAL.store(1, SeqCst);
        let mut wait = alloc::boxed::Box::pin(conn.request_syncfs());
        check(
            wait.as_mut().poll(&mut cx).is_pending()
                && read(&conn).is_some_and(|(opcode, ..)| opcode == syncfs)
                && !conn.has_request(),
            "a daemon without FUSE_INTERRUPT was sent one",
        )
    })();
    replace_kill_hooks(previous);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_signals_interrupt_requests);

/// `/dev/fuse` device wiring: opening the node yields a DevFuse whose
/// connection is recoverable (the mount path's `fd=N` → connection step).
fn smoke_fs_fuse_dev_node() -> TestResult {
    use crate::fuse_conn::DevFuse;
    use crate::{FileOps, FsInstance};
    use alloc::sync::Arc;

    // The devfs root must expose "fuse".
    let devfs = crate::devfs::DevFs::new();
    let root = devfs.root();
    let node: Arc<dyn FileOps> = match root.lookup("fuse") {
        Some(n) => n,
        None => return TestResult::Fail("/dev/fuse not found in devfs"),
    };
    // Merely looking up/statting the path must not allocate a connection.
    if DevFuse::connection_of(&node).is_some() {
        return TestResult::Fail("/dev/fuse lookup allocated a connection");
    }
    let opened = match node.open_instance() {
        Some(opened) => opened,
        None => return TestResult::Fail("/dev/fuse is not clone-on-open"),
    };
    let conn = match DevFuse::connection_of(&opened) {
        Some(c) => c,
        None => return TestResult::Fail("opened /dev/fuse is not a DevFuse"),
    };
    if !conn.is_connected() {
        return TestResult::Fail("fresh connection reports disconnected");
    }
    // Each open() mints a *distinct* connection (Linux clones per-open).
    let node2 = node.open_instance().unwrap();
    let conn2 = DevFuse::connection_of(&node2).unwrap();
    if Arc::ptr_eq(&conn, &conn2) {
        return TestResult::Fail("two opens shared one connection");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_dev_node);

fn smoke_fs_fuse_dev_clone_endpoint() -> TestResult {
    use crate::fuse_conn::DevFuse;
    use crate::FileOps;
    use alloc::sync::Arc;

    let source: Arc<dyn FileOps> = DevFuse::open_new();
    let target: Arc<dyn FileOps> = DevFuse::open_new();
    let source_conn = DevFuse::connection_of(&source).unwrap();
    let target_conn = DevFuse::connection_of(&target).unwrap();
    let cloned = match DevFuse::clone_endpoint(&target, &source) {
        Ok(cloned) => cloned,
        Err(_) => return TestResult::Fail("fresh FUSE endpoint clone failed"),
    };
    let cloned_conn = DevFuse::connection_of(&cloned).unwrap();
    if !Arc::ptr_eq(&source_conn, &cloned_conn) {
        return TestResult::Fail("cloned endpoint did not share source connection");
    }
    if Arc::ptr_eq(&target_conn, &cloned_conn) {
        return TestResult::Fail("clone retained the target's fresh connection");
    }
    drop(target);
    if target_conn.is_connected() {
        return TestResult::Fail("replaced fresh connection was not retired");
    }
    if DevFuse::clone_endpoint(&cloned, &source).is_ok() {
        return TestResult::Fail("already attached endpoint cloned twice");
    }
    drop(source);
    if !cloned_conn.is_connected() {
        return TestResult::Fail("closing one endpoint disconnected its clone");
    }
    drop(cloned);
    if cloned_conn.is_connected() {
        return TestResult::Fail("last endpoint close left connection live");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_dev_clone_endpoint);

/// `file` as the server's descriptor for it, open for writing or not.
pub(crate) fn opened(
    file: alloc::sync::Arc<dyn crate::FileOps>,
    writable: bool,
) -> crate::OpenedFile {
    crate::OpenedFile {
        file,
        writable,
        description: None,
    }
}

fn smoke_fs_fuse_passthrough_backing_registry() -> TestResult {
    use crate::fuse::{FuseOpenOut, FOPEN_PASSTHROUGH};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    #[derive(Debug)]
    struct Backing;
    impl FileOps for Backing {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            }
        }
    }

    static DONE: AtomicU8 = AtomicU8::new(0);
    DONE.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-passthrough", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &DONE);

    let client_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        if fs.init().await.is_err() {
            DONE.store(2, Ordering::Relaxed);
            return;
        }
        let backing: Arc<dyn FileOps> = Arc::new(Backing);
        let id = match client_conn.register_backing(opened(Arc::clone(&backing), true), true) {
            Ok(id) => id,
            Err(_) => {
                DONE.store(3, Ordering::Relaxed);
                return;
            }
        };
        let open = FuseOpenOut {
            fh: 9,
            open_flags: FOPEN_PASSTHROUGH,
            padding: id as u32,
        };
        match client_conn.backing_for_open(&open) {
            Ok(Some(found)) if Arc::ptr_eq(&found.file, &backing) => {}
            _ => {
                DONE.store(4, Ordering::Relaxed);
                return;
            }
        }
        if client_conn.unregister_backing(id).is_err()
            || !matches!(
                client_conn.backing_for_open(&open),
                Err(FsError::InvalidData)
            )
        {
            DONE.store(5, Ordering::Relaxed);
            return;
        }
        DONE.store(1, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();

    match DONE.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("FUSE_INIT failed"),
        3 => TestResult::Fail("passthrough backing registration failed"),
        4 => TestResult::Fail("FOPEN_PASSTHROUGH did not resolve backing id"),
        5 => TestResult::Fail("passthrough backing close did not invalidate id"),
        _ => TestResult::Fail("passthrough backing tasks never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_passthrough_backing_registry);

/// A passthrough file gives no more access than the descriptor its server
/// registered had, and no file is stacked on itself: a connection's own files
/// are too deep to back it.
fn smoke_fs_fuse_passthrough_access_and_depth() -> TestResult {
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::overlayfs::OverlayFs;
    use crate::{FileOps, FsError, FsInstance, MemFs};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static DONE: AtomicU8 = AtomicU8::new(0);

    async fn check(conn: &FuseConnection, fs: &FuseFs) -> Result<(), u8> {
        let store = MemFs::with_seeds("fuse-backing", &[("f", b"back")]);
        let backing: Arc<dyn FileOps> = store.root().lookup("f").ok_or(2)?;
        // No connection may be a backing's before its depth is known.
        let early = FuseFs::new("fuse-early", Arc::new(FuseConnection::new()));
        if early.root().fs_stack_depth() != 2 {
            return Err(3);
        }
        fs.init().await.map_err(|_| 4)?;
        // The server of these tests opens `backed-<id>` onto backing `id`.
        for (id, writable) in [(1, false), (2, true)] {
            if conn.register_backing(opened(Arc::clone(&backing), writable), true) != Ok(id) {
                return Err(5);
            }
        }
        let root = fs.root();
        let read_only = root.lookup_async("backed-1").await.map_err(|_| 6)?;
        let mut buf = [0u8; 8];
        if read_only.read(0, &mut buf).await != Ok(4) || &buf[..4] != b"back" {
            return Err(7);
        }
        if read_only.write(0, b"BACK").await != Err(FsError::PermissionDenied) {
            return Err(8);
        }
        let read_write = root.lookup_async("backed-2").await.map_err(|_| 6)?;
        if read_write.write(0, b"BA").await != Ok(2)
            || read_only.read(0, &mut buf).await != Ok(4)
            || &buf[..4] != b"BAck"
        {
            return Err(9);
        }
        if conn.register_backing(opened(read_write, true), true) != Err(FsError::SymlinkLoop) {
            return Err(10);
        }
        let overlay = OverlayFs::new_read_only("fuse-overlay", alloc::vec![store.root()]);
        let second = OverlayFs::new_read_only("fuse-overlay", alloc::vec![overlay.root()]);
        if overlay.root().fs_stack_depth() != 1 || second.root().fs_stack_depth() != 2 {
            return Err(11);
        }
        // Only a depth within the kernel's limit gives passthrough.
        for depth in [0, 3] {
            let other = FuseConnection::new();
            other.__test_negotiate_passthrough(depth);
            if other.passthrough() {
                return Err(12);
            }
        }
        Ok(())
    }

    DONE.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-passthrough", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon(Arc::clone(&conn), &DONE);
    narf_scheduler::spawn(async move {
        let outcome = check(&conn, &fs).await.err().unwrap_or(1);
        DONE.store(outcome, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();

    match DONE.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("no backing file"),
        3 => TestResult::Fail("a connection without FUSE_INIT must count as deepest"),
        4 => TestResult::Fail("FUSE_INIT failed"),
        5 => TestResult::Fail("a stored regular file could not be registered"),
        6 => TestResult::Fail("lookup of a passthrough file failed"),
        7 => TestResult::Fail("a passthrough read did not reach the backing file"),
        8 => TestResult::Fail("a write went through a backing registered read-only"),
        9 => TestResult::Fail("a write through a writable backing was lost"),
        10 => TestResult::Fail("a connection's own file was accepted as its backing"),
        11 => TestResult::Fail("an overlay is not one deeper than its layers"),
        12 => TestResult::Fail("passthrough was negotiated without a valid depth"),
        _ => TestResult::Fail("passthrough tasks never completed"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_passthrough_access_and_depth);

fn smoke_fs_fuse_destroy_after_init() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-destroy", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();

    let daemon_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        for _ in 0..100_000usize {
            if let Some(request) = daemon_conn.dequeue_request() {
                let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
                    OUTCOME.store(2, Ordering::Relaxed);
                    return;
                };
                if header.opcode == FuseOpcode::Init as u32 {
                    let Some(reply) = fuse_daemon_answer(&request) else {
                        OUTCOME.store(3, Ordering::Relaxed);
                        return;
                    };
                    let _ = daemon_conn.complete_reply(&reply);
                } else if header.opcode == FuseOpcode::Destroy as u32
                    && header.nodeid == 0
                    && request.len() == core::mem::size_of::<FuseInHeader>()
                {
                    OUTCOME.store(1, Ordering::Relaxed);
                    return;
                } else {
                    OUTCOME.store(4, Ordering::Relaxed);
                    return;
                }
            }
            narf_scheduler::yield_now().await;
        }
    });

    narf_scheduler::spawn(async move {
        if fs.init().await.is_err() {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }
        drop(fs);
    });
    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("FUSE teardown request header malformed"),
        3 => TestResult::Fail("FUSE_INIT reply construction failed"),
        4 => TestResult::Fail("unexpected request before FUSE_DESTROY"),
        5 => TestResult::Fail("FUSE_INIT failed"),
        _ => TestResult::Fail("FUSE_DESTROY was not delivered"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_destroy_after_init);

/// xdg-document-portal's `/run/user/1000/doc` answered `statfs` with EINVAL
/// on the hardware. The portal's FUSE session had already ended: libfuse
/// (3.16+) refuses a filesystem `want` the kernel did not offer — the
/// portal wants FUSE_CAP_ATOMIC_O_TRUNC ("fuse: unknown connection 'want'
/// flags: 0x00000008" in its journal) — replies EPROTO to FUSE_INIT and
/// exits the session, closing /dev/fuse. Linux's `fuse_new_init` offers
/// FUSE_ATOMIC_O_TRUNC, and a request on a connection with no daemon left
/// fails `fuse_get_req`'s `!fc->connected` test with -ENOTCONN; a daemon's
/// own error reaches the caller as it sent it.
fn smoke_fs_fuse_init_offers_atomic_o_trunc() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseInitIn, FuseOpcode};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

    const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
    static FLAGS: AtomicU32 = AtomicU32::new(0);
    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    FLAGS.store(0, Ordering::Relaxed);
    OUTCOME.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-init-flags", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();

    let daemon_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        for _ in 0..100_000usize {
            if let Some(request) = daemon_conn.dequeue_request() {
                let header: Option<FuseInHeader> = pod_from_bytes(&request);
                if header.map(|h| h.opcode) == Some(FuseOpcode::Init as u32) {
                    let body = &request[core::mem::size_of::<FuseInHeader>()..];
                    if let Some(init) = pod_from_bytes::<FuseInitIn>(body) {
                        FLAGS.store(init.flags, Ordering::Relaxed);
                    }
                    if let Some(reply) = fuse_daemon_answer(&request) {
                        let _ = daemon_conn.complete_reply(&reply);
                    }
                    return;
                }
            }
            narf_scheduler::yield_now().await;
        }
    });
    narf_scheduler::spawn(async move {
        OUTCOME.store(
            if fs.init().await.is_ok() { 1 } else { 2 },
            Ordering::Relaxed,
        );
    });
    narf_scheduler::run_until_empty();

    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("FUSE_INIT did not complete");
    }
    if FLAGS.load(Ordering::Relaxed) & FUSE_ATOMIC_O_TRUNC == 0 {
        return TestResult::Fail("FUSE_INIT does not offer FUSE_ATOMIC_O_TRUNC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_init_offers_atomic_o_trunc
);

fn smoke_fs_fuse_statfs_errors_are_the_daemons_or_enotconn() -> TestResult {
    use crate::fuse::{pod_from_bytes, FuseInHeader, FuseOpcode};
    use crate::fuse_conn::{FuseConnection, FuseFs};
    use crate::{FsError, FsInstance};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    // A daemon that fails STATFS with ENOTCONN, then with ENOMEM.
    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    OUTCOME.store(0, Ordering::Relaxed);
    let conn = Arc::new(FuseConnection::new());
    let fs = Arc::new(FuseFs::new("fuse-statfs-errors", Arc::clone(&conn)));
    narf_scheduler::__reset_queues_for_test();

    let daemon_conn = Arc::clone(&conn);
    narf_scheduler::spawn(async move {
        let mut errors = [-107i32, -12].into_iter();
        for _ in 0..100_000usize {
            if let Some(request) = daemon_conn.dequeue_request() {
                let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
                    return;
                };
                if header.opcode == FuseOpcode::Statfs as u32 {
                    let Some(error) = errors.next() else {
                        return;
                    };
                    let _ = daemon_conn.complete_reply(&fuse_reply(header.unique, error, &[]));
                }
            }
            narf_scheduler::yield_now().await;
        }
    });
    let client = Arc::clone(&fs);
    narf_scheduler::spawn(async move {
        let first = client.statfs().await;
        let second = client.statfs().await;
        let ok = matches!(first, Err(FsError::NotConnected))
            && matches!(second, Err(FsError::OutOfMemory));
        OUTCOME.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a daemon's STATFS error did not reach the caller as sent");
    }

    // With the daemon gone, the connection answers ENOTCONN by itself.
    conn.disconnect();
    match crate::procfs::poll_once(fs.statfs()) {
        Some(Err(FsError::NotConnected)) => TestResult::Pass,
        _ => TestResult::Fail("statfs on a disconnected FUSE connection is not ENOTCONN"),
    }
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_statfs_errors_are_the_daemons_or_enotconn
);

fn smoke_fs_fuse_mount_options() -> TestResult {
    use crate::fuse_conn::FuseMountOptions;
    use crate::FsError;

    let all = "rw,fd=7,rootmode=40000,user_id=1000,group_id=0x64,max_read=131072";
    let expected = FuseMountOptions {
        fd: 7,
        user_id: 1000,
        group_id: 100,
        default_permissions: false,
        allow_other: false,
        max_read: Some(131_072),
    };
    if FuseMountOptions::parse(all) != Ok(expected) {
        return TestResult::Fail("the options of an ordinary mount were misread");
    }
    let shared = alloc::format!("{all},default_permissions,allow_other,user_id=5");
    if FuseMountOptions::parse(&shared)
        != Ok(FuseMountOptions {
            user_id: 5,
            default_permissions: true,
            allow_other: true,
            ..expected
        })
    {
        return TestResult::Fail("allow_other or a repeated option was misread");
    }
    for bad in [
        "",
        "rootmode=40000,user_id=0,group_id=0",
        "fd=7,user_id=0,group_id=0",
        "fd=7,rootmode=40000,group_id=0",
        "fd=7,rootmode=40000,user_id=0",
        // Not octal, and not a file type.
        "fd=7,rootmode=48000,user_id=0,group_id=0",
        "fd=7,rootmode=755,user_id=0,group_id=0",
        "fd=7,rootmode=40000,user_id=-1,group_id=0",
        "fd=7,rootmode=40000,user_id,group_id=0",
        "fd=7,rootmode=40000,user_id=0,group_id=0,max_read=lots",
        "fd=7,rootmode=40000,user_id=0,group_id=0,blksize=512",
        "fd=7,rootmode=40000,user_id=0,group_id=0,allow_other=1",
        "fd=7,rootmode=40000,user_id=0,group_id=0,default_permissions=1",
    ] {
        if FuseMountOptions::parse(bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("a missing or malformed option was accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/fuse-portal", smoke_fs_fuse_mount_options);

/// `fuse_allow_current_process`, by the ids and the user namespace of the
/// caller, and that a refused walk does not reach the daemon.
fn smoke_fs_fuse_admits_the_mounter_or_allow_other() -> TestResult {
    use crate::fuse_conn::{
        FuseAccess, FuseCaller, FuseCallerProvider, FuseConnection, FuseFs, FuseMountOptions,
        __test_swap_caller_provider,
    };
    use crate::{FsError, FsInstance, FsStat, NsOwner};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

    static UID: AtomicU32 = AtomicU32::new(0);
    static SUID: AtomicU32 = AtomicU32::new(0);
    static GID: AtomicU32 = AtomicU32::new(0);
    static IN_USER_NS: AtomicU8 = AtomicU8::new(1);
    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    static CALLER: FuseCallerProvider = FuseCallerProvider {
        ids,
        in_user_ns,
        keeps_suidgid: || true,
        lock_owner: || 0,
        in_group: |_| false,
    };

    fn ids() -> FuseCaller {
        let uid = UID.load(Ordering::Relaxed);
        FuseCaller {
            uids: [uid, uid, SUID.load(Ordering::Relaxed)],
            gids: [GID.load(Ordering::Relaxed); 3],
        }
    }
    fn in_user_ns(_: Option<&dyn NsOwner>) -> bool {
        IN_USER_NS.load(Ordering::Relaxed) != 0
    }
    fn become_ids(uid: u32, suid: u32, gid: u32) {
        UID.store(uid, Ordering::Relaxed);
        SUID.store(suid, Ordering::Relaxed);
        GID.store(gid, Ordering::Relaxed);
    }
    let mounted = |allow_other| {
        let conn = Arc::new(FuseConnection::new());
        let fs = FuseFs::new("fuse-access", Arc::clone(&conn)).with_access(FuseAccess {
            user_id: 1000,
            group_id: 100,
            options: FuseMountOptions {
                fd: 7,
                user_id: 1000,
                group_id: 100,
                default_permissions: false,
                allow_other,
                max_read: None,
            },
            user_ns: None,
        });
        (conn, Arc::new(fs))
    };
    let run = || -> Result<(), &'static str> {
        IN_USER_NS.store(1, Ordering::Relaxed);
        OUTCOME.store(0, Ordering::Relaxed);
        let (conn, fs) = mounted(false);
        for (uid, suid, gid, admitted) in [
            (0, 0, 0, false),
            (2000, 2000, 100, false),
            (1000, 0, 100, false),
            (1000, 1000, 0, false),
            (1000, 1000, 100, true),
        ] {
            become_ids(uid, suid, gid);
            if fs.root().admits_caller() != admitted {
                return Err("the wrong caller was admitted without allow_other");
            }
        }

        // Root, refused: a walk does not ask the daemon, nor does statfs.
        become_ids(0, 0, 0);
        if !matches!(
            crate::procfs::poll_once(crate::resolve_async(fs.root(), "hello")),
            Some(Err(FsError::PermissionDenied))
        ) || !matches!(
            crate::resolve(fs.root(), "hello"),
            Err(FsError::PermissionDenied)
        ) {
            return Err("a walk into the filesystem was not refused");
        }
        if !matches!(
            crate::procfs::poll_once(fs.statfs()),
            Some(Ok(stat)) if stat == FsStat::default()
        ) {
            return Err("statfs by a stranger does not succeed with zeroes");
        }
        if conn.dequeue_request().is_some() {
            return Err("a refused call reached the daemon");
        }

        // The mounter gets through.
        become_ids(1000, 1000, 100);
        narf_scheduler::__reset_queues_for_test();
        spawn_fuse_daemon(Arc::clone(&conn), &OUTCOME);
        let client = Arc::clone(&fs);
        narf_scheduler::spawn(async move {
            let found = client.init().await.is_ok()
                && matches!(
                    crate::resolve_async(client.root(), "hello").await,
                    Ok(file) if file.admits_caller()
                );
            OUTCOME.store(if found { 1 } else { 2 }, Ordering::Relaxed);
        });
        narf_scheduler::run_until_empty();
        if OUTCOME.load(Ordering::Relaxed) != 1 {
            return Err("the mounter's walk failed");
        }

        // An ID-mapped mount shows the same filesystem.
        let fs_dyn: Arc<dyn FsInstance> = fs;
        let map = crate::idmap::IdMap::new(alloc::vec::Vec::new(), alloc::vec::Vec::new());
        let mapped = crate::idmap::IdmappedFs::mapped(&fs_dyn, map);
        if !mapped.root().admits_caller() {
            return Err("an ID-mapped mount refused the mounter");
        }
        become_ids(0, 0, 0);
        if mapped.root().admits_caller() {
            return Err("an ID-mapped mount admitted a stranger");
        }

        let (_conn, fs) = mounted(true);
        if !fs.root().admits_caller() {
            return Err("allow_other refused somebody in the mounter's user namespace");
        }
        IN_USER_NS.store(0, Ordering::Relaxed);
        become_ids(1000, 1000, 100);
        if fs.root().admits_caller() {
            return Err("allow_other admitted a caller from outside the user namespace");
        }
        Ok(())
    };
    let saved = __test_swap_caller_provider(Some(&CALLER));
    let outcome = run();
    __test_swap_caller_provider(saved);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_admits_the_mounter_or_allow_other
);

/// `fuse_permission`: whose check it is with and without
/// `default_permissions`, what a directory's attributes are then, and
/// `fuse_show_options`.
fn smoke_fs_fuse_default_permissions() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseAttrOut, FuseInHeader, FuseOpcode,
        FuseSetattrIn, FATTR_GID, FATTR_MODE, FATTR_UID, S_IFDIR,
    };
    use crate::fuse_conn::{FuseAccess, FuseConnection, FuseFs, FuseMountOptions};
    use crate::{FsError, FsInstance, ModeCheck};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    /// The root is 1000:100's with mode 1770, for as long as anybody may care,
    /// but for what a FUSE_SETATTR changes. There is no FUSE_ACCESS.
    fn answer(request: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        let header: FuseInHeader = pod_from_bytes(request)?;
        let mut attr = FuseAttr {
            ino: 1,
            mode: S_IFDIR | 0o1770,
            nlink: 2,
            uid: 1000,
            gid: 100,
            ..Default::default()
        };
        if header.opcode == FuseOpcode::Setattr as u32 {
            let body = request.get(core::mem::size_of::<FuseInHeader>()..)?;
            let change: FuseSetattrIn = pod_from_bytes(body)?;
            if change.valid & FATTR_MODE != 0 {
                attr.mode = change.mode;
            }
            if change.valid & FATTR_UID != 0 {
                attr.uid = change.uid;
            }
            if change.valid & FATTR_GID != 0 {
                attr.gid = change.gid;
            }
        } else if header.opcode != FuseOpcode::Getattr as u32 {
            return Some(fuse_reply(header.unique, -38, &[]));
        }
        let out = FuseAttrOut {
            attr_valid: u64::MAX,
            attr,
            ..Default::default()
        };
        Some(fuse_reply(header.unique, 0, &pod_as_bytes(&out)))
    }
    let mounted = |options: FuseMountOptions| {
        let conn = Arc::new(FuseConnection::new());
        let fs = FuseFs::new("fuse-modes", Arc::clone(&conn)).with_access(FuseAccess {
            user_id: 1000,
            group_id: 100,
            options,
            user_ns: None,
        });
        (conn, fs)
    };

    let plain = FuseMountOptions {
        fd: 7,
        user_id: 1000,
        group_id: 100,
        default_permissions: false,
        allow_other: false,
        max_read: None,
    };
    let bare = FuseFs::new("fuse-modes", Arc::new(FuseConnection::new()));
    if bare.root().mode_check() != ModeCheck::Vfs || !bare.show_options().is_empty() {
        return TestResult::Fail("a filesystem that nobody mounted has the options of one");
    }

    let (conn, fs) = mounted(plain);
    if fs.show_options() != ",user_id=1000,group_id=100" {
        return TestResult::Fail("the options of a plain mount are not fuse_show_options'");
    }
    let root = fs.root();
    if root.mode_check() != ModeCheck::Server {
        return TestResult::Fail("the VFS checks modes without default_permissions");
    }
    // Shown through an ID mapping, it is the same server that decides.
    let fs: Arc<dyn FsInstance> = Arc::new(fs);
    let map = crate::idmap::IdMap::new(alloc::vec::Vec::new(), alloc::vec::Vec::new());
    let mapped = crate::idmap::IdmappedFs::mapped(&fs, map);
    if mapped.root().mode_check() != ModeCheck::Server {
        return TestResult::Fail("the VFS checks modes on an ID-mapped mount");
    }
    // A server without FUSE_ACCESS allows everything, and is asked once.
    OUTCOME.store(0, Ordering::Relaxed);
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(Arc::clone(&conn), &OUTCOME, answer);
    let dir = Arc::clone(&root);
    narf_scheduler::spawn(async move {
        let allowed = dir.dir_access(2, true).await == Ok(());
        OUTCOME.store(if allowed { 1 } else { 2 }, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a server without FUSE_ACCESS refused an access");
    }
    if !matches!(
        crate::procfs::poll_once(root.dir_access(2, true)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("FUSE_ACCESS was sent again to a server without it");
    }

    let (conn, fs) = mounted(FuseMountOptions {
        default_permissions: true,
        allow_other: true,
        max_read: Some(512),
        ..plain
    });
    if fs.show_options()
        != ",user_id=1000,group_id=100,default_permissions,allow_other,max_read=4096"
    {
        return TestResult::Fail("the options shown are not fuse_show_options'");
    }
    let root = fs.root();
    if root.mode_check() != ModeCheck::Refresh {
        return TestResult::Fail("default_permissions goes by attributes that nobody fetched");
    }
    if !matches!(
        crate::procfs::poll_once(root.dir_access(2, true)),
        Some(Err(FsError::Unsupported))
    ) {
        return TestResult::Fail("the server was to be asked for access with default_permissions");
    }
    OUTCOME.store(0, Ordering::Relaxed);
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(Arc::clone(&conn), &OUTCOME, answer);
    let dir = Arc::clone(&root);
    narf_scheduler::spawn(async move {
        let fetched = dir.refresh_mode().await == Ok(())
            && dir.mode_check() == ModeCheck::Cached
            && dir.dir_mode() == 0o1770
            && dir.dir_owners() == (1000, 100);
        // chmod and chown go to the server, and what it answers is shown.
        let changed = dir.set_dir_mode_async(0o700).await == Ok(())
            && dir.dir_mode() == 0o700
            && dir.set_dir_owners_async(5, 6).await == Ok(())
            && dir.dir_owners() == (5, 6);
        let outcome = match (fetched, changed) {
            (true, true) => 1,
            (true, false) => 3,
            (false, _) => 2,
        };
        OUTCOME.store(outcome, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => {}
        3 => return TestResult::Fail("a change of the root's owner or mode was not the server's"),
        _ => return TestResult::Fail("default_permissions does not go by the server's attributes"),
    }
    // The server says that they changed.
    let inval = fuse_inval_inode(crate::fuse::FUSE_ROOT_ID, -1, 0);
    if root.mode_check() != ModeCheck::Cached
        || conn.complete_reply(&inval).is_err()
        || root.mode_check() != ModeCheck::Refresh
    {
        return TestResult::Fail("invalidated attributes are still gone by");
    }
    // Without a server there is nothing to go by.
    conn.disconnect();
    match crate::procfs::poll_once(root.refresh_mode()) {
        Some(Err(FsError::NotConnected)) => TestResult::Pass,
        _ => TestResult::Fail("the attributes of a disconnected filesystem were fetched"),
    }
}
kernel_test_in!("filesystem/fuse-portal", smoke_fs_fuse_default_permissions);

/// A walk goes through the directories of a FUSE mount, and each is there for
/// the search check: `lookup_async` leaves a directory to `lookup_dir_async`. A
/// remount takes the options it is shown, and syncing asks nothing.
fn smoke_fs_fuse_walks_through_directories() -> TestResult {
    use crate::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseEntryOut, FuseInHeader, FuseOpcode, S_IFDIR,
        S_IFREG,
    };
    use crate::fuse_conn::{FuseAccess, FuseConnection, FuseFs, FuseMountOptions};
    use crate::{FsError, FsInstance};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    /// `/sub` is node 2, `/sub/f` node 3, and FUSE_LOOKUP all there is.
    fn answer(request: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        let header: FuseInHeader = pod_from_bytes(request)?;
        if header.opcode != FuseOpcode::Lookup as u32 {
            return Some(fuse_reply(header.unique, -38, &[]));
        }
        let name = request.get(core::mem::size_of::<FuseInHeader>()..)?;
        let (nodeid, mode) = match (header.nodeid, name) {
            (1, b"sub\0") => (2, S_IFDIR | 0o700),
            (2, b"f\0") => (3, S_IFREG | 0o644),
            _ => return Some(fuse_reply(header.unique, -2, &[])),
        };
        let entry = FuseEntryOut {
            nodeid,
            generation: 1,
            attr: FuseAttr {
                ino: nodeid,
                mode,
                nlink: 1,
                uid: 1000,
                gid: 100,
                ..Default::default()
            },
            ..Default::default()
        };
        Some(fuse_reply(header.unique, 0, &pod_as_bytes(&entry)))
    }

    let conn = Arc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-nested", Arc::clone(&conn)).with_access(FuseAccess {
        user_id: 1000,
        group_id: 100,
        options: FuseMountOptions {
            fd: 7,
            user_id: 1000,
            group_id: 100,
            default_permissions: true,
            allow_other: true,
            max_read: None,
        },
        user_ns: None,
    });
    if fs.reconfigure(&fs.show_options()) != Ok(()) {
        return TestResult::Fail("a remount refused the options that the mount shows");
    }
    OUTCOME.store(0, Ordering::Relaxed);
    narf_scheduler::__reset_queues_for_test();
    spawn_fuse_daemon_with(Arc::clone(&conn), &OUTCOME, answer);
    let root = fs.root();
    narf_scheduler::spawn(async move {
        let as_file = matches!(root.lookup_async("sub").await, Err(FsError::NotFound));
        let owners = root
            .lookup_dir_async("sub")
            .await
            .map(|dir| dir.dir_owners());
        let start = crate::Dentry::root(Arc::clone(&root));
        let below = crate::resolve_async_dentry_ext(start, "sub/f", true).await;
        let outcome = match (as_file, owners, below.map(|file| file.ino())) {
            (true, Ok((1000, 100)), Ok(3)) => 1,
            (true, Ok((1000, 100)), _) => 3,
            _ => 2,
        };
        OUTCOME.store(outcome, Ordering::Relaxed);
    });
    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => {}
        3 => return TestResult::Fail("a file below a directory of a FUSE mount was not found"),
        _ => return TestResult::Fail("a directory of a FUSE mount was not found as one"),
    }
    if !matches!(
        crate::procfs::poll_once(conn.request_syncfs()),
        Some(Ok(()))
    ) {
        return TestResult::Fail("syncing a mount from user space waits for its server");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_walks_through_directories
);

fn smoke_fs_fuse_sysfs_connection_controls() -> TestResult {
    use crate::fuse_conn::DevFuse;

    let dev = DevFuse::open_new();
    let conn = DevFuse::connection_of(&dev).unwrap();
    let id = alloc::format!("{}", conn.connection_id());
    let root = crate::sysfs::get_root();
    let node = root
        .get_child("fs")
        .and_then(|fs| fs.get_child("fuse"))
        .and_then(|fuse| fuse.get_child("connections"))
        .and_then(|connections| connections.get_child(&id));
    let Some(node) = node else {
        return TestResult::Fail("FUSE connection missing from sysfs");
    };
    if node.attr_show("waiting").as_deref() != Some("0\n") {
        return TestResult::Fail("FUSE sysfs waiting count was not zero");
    }
    if !node.attr_is_writable("abort") {
        return TestResult::Fail("FUSE sysfs abort was not writable");
    }
    if node.attr_show("max_background").as_deref() != Some("12\n")
        || node.attr_show("congestion_threshold").as_deref() != Some("9\n")
    {
        return TestResult::Fail("FUSE sysfs limits did not use Linux defaults");
    }
    if !matches!(node.attr_store("max_background", b"64\n"), Some(Ok(())))
        || !matches!(
            node.attr_store("congestion_threshold", b"48\n"),
            Some(Ok(()))
        )
        || conn.max_background() != 64
        || conn.congestion_threshold() != 48
    {
        return TestResult::Fail("FUSE sysfs limits were not writable");
    }
    if !matches!(
        node.attr_store("max_background", b"65536\n"),
        Some(Err(crate::FsError::InvalidData))
    ) {
        return TestResult::Fail("FUSE sysfs accepted an out-of-range limit");
    }
    match node.attr_store("abort", b"1\n") {
        Some(Ok(())) if !conn.is_connected() => TestResult::Pass,
        _ => TestResult::Fail("FUSE sysfs abort did not disconnect"),
    }
}
kernel_test_in!("filesystem", smoke_fs_fuse_sysfs_connection_controls);

/// Test-only unmount helper for the FUSE e2e mounts.
fn unmount_for_test_fuse(path: &str) -> Result<(), crate::FsError> {
    use narf_capabilities::Cap;
    let handle: Cap<crate::MountPoint, narf_capabilities::Write> =
        Cap::<crate::MountPoint, narf_capabilities::Write>::bootstrap_with(
            &crate::creator::creator(),
        )
        .expect("creator-gated mint (#1538)");
    crate::registry().unmount(&handle, path)
}

// ── overlayfs (union filesystem) smokes ─────────────────────────────

/// Synchronously drive a single-poll future to completion for the
/// overlay tests. Every overlay op resolves in one poll (all the
/// backing MemFs ops are ready immediately), so a no-op waker suffices.
/// Duplicated per convention with the other tests in this module.
fn poll_once_overlay<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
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
    // SAFETY: the no-op vtable is sound for a single-threaded test poll;
    // the RawWaker is not used after this scope.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local mut binding that outlives this block and
    // is never moved out.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Build a two-layer overlay (lower: `a`,`shared`; upper: `b`,`shared`)
/// and assert union + shadowing semantics on lookup and enumerate.
fn smoke_overlay_union_shadow() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds(
        "ov-lower",
        &[("a", b"lower-a"), ("shared", b"LOWER-shared")],
    ));
    let upper = Arc::new(MemFs::with_seeds(
        "ov-upper",
        &[("b", b"upper-b"), ("shared", b"UPPER-shared")],
    ));

    let ov = OverlayFs::new("ov", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();

    // lookup `a` → present only in lower.
    let fa = match root.lookup("a") {
        Some(f) => f,
        None => return TestResult::Fail("overlay lookup(a) missed the lower-only file"),
    };
    let mut buf = [0u8; 32];
    let n = match poll_once_overlay(fa.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read(a) did not complete"),
    };
    if &buf[..n] != b"lower-a" {
        return TestResult::Fail("lookup(a) returned wrong (non-lower) content");
    }

    // lookup `b` → present only in upper.
    let fb = match root.lookup("b") {
        Some(f) => f,
        None => return TestResult::Fail("overlay lookup(b) missed the upper-only file"),
    };
    let n = match poll_once_overlay(fb.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read(b) did not complete"),
    };
    if &buf[..n] != b"upper-b" {
        return TestResult::Fail("lookup(b) returned wrong (non-upper) content");
    }

    // lookup `shared` → upper shadows lower.
    let fs = match root.lookup("shared") {
        Some(f) => f,
        None => return TestResult::Fail("overlay lookup(shared) missed"),
    };
    let n = match poll_once_overlay(fs.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read(shared) did not complete"),
    };
    if &buf[..n] != b"UPPER-shared" {
        return TestResult::Fail("lookup(shared) did not shadow lower with upper");
    }

    // enumerate → deduped union {a, b, shared}.
    let names = root.enumerate(0, 64);
    let has = |n: &str| names.iter().any(|(name, _)| name == n);
    if names.len() != 3 || !has("a") || !has("b") || !has("shared") {
        return TestResult::Fail("enumerate did not produce the deduped union {a,b,shared}");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_union_shadow);

/// A layer produced by Linux (docker overlay2 diff dir, extracted image
/// layer) carries whiteouts as character devices 0/0 (`ovl_is_whiteout`),
/// not NARF's `.wh.` markers. Such a whiteout in the upper — or in a
/// higher lower — hides the name below it and is itself unlisted, while a
/// real character device (non-zero rdev) stays visible.
fn smoke_overlay_linux_whiteout_hides_lower() -> TestResult {
    use crate::{DirOps, FileType, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let bottom = Arc::new(MemFs::with_seeds(
        "ovw-bottom",
        &[("gone", b"x"), ("masked", b"y"), ("kept", b"z")],
    ));
    let middle = Arc::new(MemFs::new("ovw-middle"));
    if !matches!(
        poll_once_overlay(middle.root().mknod("masked", FileType::Special, 0)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("could not plant middle-layer whiteout");
    }
    let upper = Arc::new(MemFs::new("ovw-upper"));
    if !matches!(
        poll_once_overlay(upper.root().mknod("gone", FileType::Special, 0)),
        Some(Ok(_))
    ) || !matches!(
        poll_once_overlay(upper.root().mknod("nullish", FileType::Special, 0x0103)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("could not plant upper whiteout/device");
    }
    let ov = OverlayFs::new(
        "ovw",
        upper.root(),
        vec![
            middle.root() as Arc<dyn DirOps>,
            bottom.root() as Arc<dyn DirOps>,
        ],
    );
    let root = ov.root();
    if root.lookup("gone").is_some() {
        return TestResult::Fail("upper char-dev whiteout did not hide lower file");
    }
    if root.lookup("masked").is_some() {
        return TestResult::Fail("lower char-dev whiteout did not hide bottom file");
    }
    if root.lookup("kept").is_none() || root.lookup("nullish").is_none() {
        return TestResult::Fail("kept file or real char device went missing");
    }
    let names = root.enumerate(0, 64);
    let has = |n: &str| names.iter().any(|(name, _)| name == n);
    if has("gone") || has("masked") || !has("kept") || !has("nullish") {
        return TestResult::Fail("merged listing mishandled Linux whiteouts");
    }
    // Recreating a whited-out name clears the Linux whiteout in upper.
    if !matches!(poll_once_overlay(root.create("gone")), Some(Ok(_))) {
        return TestResult::Fail("create over Linux whiteout failed");
    }
    if root.lookup("gone").is_none() {
        return TestResult::Fail("recreated file not visible");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_linux_whiteout_hides_lower);

/// A layer produced by Linux marks an opaque directory with the
/// `trusted.overlay.opaque=y` xattr (or `user.overlay.opaque=y` from a
/// rootless `userxattr` mount), not NARF's `.wh..wh..opq` marker. Names
/// below such a directory must not leak into the merged view — neither
/// through lookup nor through the merged listing.
fn smoke_overlay_linux_opaque_xattr_hides_lower() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::new("ovo-lower"));
    let upper = Arc::new(MemFs::new("ovo-upper"));
    for (root, xattr) in [
        (lower.root(), None),
        (upper.root(), Some("trusted.overlay.opaque")),
    ] {
        let Some(Some(dir)) = poll_once_overlay(root.mkdir("dir")).map(|r| r.ok()) else {
            return TestResult::Fail("could not plant opaque-test directory");
        };
        let name = if xattr.is_some() { "kept" } else { "secret" };
        if !matches!(poll_once_overlay(dir.create(name)), Some(Ok(_))) {
            return TestResult::Fail("could not plant opaque-test file");
        }
        if let Some(xattr) = xattr {
            if !matches!(
                poll_once_overlay(dir.set_xattr(xattr, b"y", 0)),
                Some(Ok(()))
            ) {
                return TestResult::Fail("could not plant opaque xattr");
            }
        }
    }
    // The userxattr form on a second directory, upper-only.
    let Some(Some(dir2)) = poll_once_overlay(upper.root().mkdir("dir2")).map(|r| r.ok()) else {
        return TestResult::Fail("could not plant userxattr directory");
    };
    if !matches!(
        poll_once_overlay(dir2.set_xattr("user.overlay.opaque", b"y", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("could not plant user opaque xattr");
    }
    let Some(Some(lower_dir2)) = poll_once_overlay(lower.root().mkdir("dir2")).map(|r| r.ok())
    else {
        return TestResult::Fail("could not plant lower dir2");
    };
    if !matches!(poll_once_overlay(lower_dir2.create("secret2")), Some(Ok(_))) {
        return TestResult::Fail("could not plant lower secret2");
    }

    let ov = OverlayFs::new("ovo", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();
    for (dir_name, kept, secret) in [("dir", Some("kept"), "secret"), ("dir2", None, "secret2")] {
        let Some(Some(dir)) = poll_once_overlay(root.lookup_dir_async(dir_name)).map(|r| r.ok())
        else {
            return TestResult::Fail("merged opaque directory did not resolve");
        };
        if poll_once_overlay(dir.lookup_async(secret)).is_some_and(|r| r.is_ok()) {
            return TestResult::Fail("opaque xattr did not hide the lower name from lookup");
        }
        if let Some(kept) = kept {
            if poll_once_overlay(dir.lookup_async(kept)).is_none_or(|r| r.is_err()) {
                return TestResult::Fail("upper name in opaque directory went missing");
            }
        }
        let Some(Some(entries)) = poll_once_overlay(dir.enumerate_async(0, 64)).map(|r| r.ok())
        else {
            return TestResult::Fail("merged opaque directory did not enumerate");
        };
        if entries.iter().any(|(name, _)| name == secret) {
            return TestResult::Fail("opaque xattr did not hide the lower name from listing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_linux_opaque_xattr_hides_lower);

/// A file created through the overlay lands in the upper layer and is
/// invisible in the lower layer.
fn smoke_overlay_create_lands_in_upper() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov2-lower", &[("base", b"x")]));
    let upper = Arc::new(MemFs::new("ov2-upper"));
    let lower_root = lower.root();
    let upper_root = upper.root();

    let ov = OverlayFs::new("ov2", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();

    // Create `fresh` via the overlay.
    let created = poll_once_overlay(root.create("fresh"));
    if !matches!(created, Some(Ok(_))) {
        return TestResult::Fail("overlay create(fresh) failed");
    }
    // Write into it and read back through the union.
    if let Some(Ok(f)) = created {
        let w = poll_once_overlay(f.write(0, b"hello"));
        if !matches!(w, Some(Ok(5))) {
            return TestResult::Fail("write to created file failed");
        }
    }

    // Visible in the union.
    if root.lookup("fresh").is_none() {
        return TestResult::Fail("created file not visible in the union");
    }
    // Present in the raw upper layer.
    if upper_root.lookup("fresh").is_none() {
        return TestResult::Fail("created file did not land in upper layer");
    }
    // Absent from the raw lower layer.
    if lower_root.lookup("fresh").is_some() {
        return TestResult::Fail("created file leaked into the read-only lower layer");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_create_lands_in_upper);

/// A `DirOps` whose SYNCHRONOUS probes always miss, modelling a block-backed
/// filesystem (ext4) that only resolves entries through the async path. The
/// overlay must resolve such a lower via `lookup_async`/`lookup_dir_async`/
/// `enumerate_async`; the previous impl wrapped the sync probes, so an ext4
/// lower's files were invisible through the overlay (an ext4 home's ~/.config
/// vanished, black-screening the Plasma user session).
struct AsyncOnlyDir(alloc::sync::Arc<dyn crate::DirOps>);
impl crate::DirOps for AsyncOnlyDir {
    fn ino(&self) -> u64 {
        self.0.ino()
    }
    fn lookup(&self, _name: &str) -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
        None
    }
    fn lookup_dir(&self, _name: &str) -> Option<alloc::sync::Arc<dyn crate::DirOps>> {
        None
    }
    fn iter<'a>(&'a self) -> alloc::boxed::Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        alloc::boxed::Box::new(core::iter::empty())
    }
    fn enumerate(
        &self,
        _cursor: usize,
        _max: usize,
    ) -> alloc::vec::Vec<(alloc::string::String, crate::FileType)> {
        alloc::vec::Vec::new()
    }
    fn lookup_async<'a>(
        &'a self,
        name: &'a str,
    ) -> crate::FsFuture<'a, alloc::sync::Arc<dyn crate::FileOps>> {
        self.0.lookup_async(name)
    }
    fn lookup_dir_async<'a>(
        &'a self,
        name: &'a str,
    ) -> crate::FsFuture<'a, alloc::sync::Arc<dyn crate::DirOps>> {
        alloc::boxed::Box::pin(async move {
            let d = self.0.lookup_dir_async(name).await?;
            Ok(alloc::sync::Arc::new(AsyncOnlyDir(d)) as alloc::sync::Arc<dyn crate::DirOps>)
        })
    }
    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> crate::FsFuture<'a, alloc::vec::Vec<(alloc::string::String, crate::FileType)>> {
        self.0.enumerate_async(cursor, max)
    }
    fn dir_mode(&self) -> u16 {
        self.0.dir_mode()
    }
    fn dir_owners(&self) -> (u32, u32) {
        self.0.dir_owners()
    }
}

/// Regression: an overlay over an ASYNC-ONLY (ext4-like) lower must expose the
/// lower's files through `lookup_async` and list them through `enumerate_async`.
/// Fails on the old sync-wrapping impl; passes once the async paths resolve
/// lowers via the async probes.
fn smoke_overlay_async_only_lower_visible() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let backing = Arc::new(MemFs::with_seeds(
        "ao-lower",
        &[("kdeglobals", b"REAL-CFG")],
    ));
    let lower = Arc::new(AsyncOnlyDir(backing.root())) as Arc<dyn DirOps>;
    let upper = Arc::new(MemFs::new("ao-upper"));
    let ov = OverlayFs::new("ao-ov", upper.root(), vec![lower]);
    let root = ov.root();

    // Sync lookup misses (async-only lower) — this WAS the failure mode.
    if root.lookup("kdeglobals").is_some() {
        return TestResult::Fail("sync lookup unexpectedly resolved an async-only lower");
    }
    // Async lookup must resolve the lower file and read its content.
    let f = match poll_once_overlay(root.lookup_async("kdeglobals")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("async lookup did not resolve the async-only lower file"),
    };
    let mut buf = [0u8; 16];
    match poll_once_overlay(f.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"REAL-CFG" => {}
        _ => return TestResult::Fail("async read-through content mismatch"),
    }
    // Async enumerate must list the lower entry.
    let entries = match poll_once_overlay(root.enumerate_async(0, usize::MAX)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("enumerate_async failed"),
    };
    if !entries.iter().any(|(n, _)| n == "kdeglobals") {
        return TestResult::Fail("async enumerate did not list the async-only lower entry");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_async_only_lower_visible);

/// Unlinking a lower-only file records a whiteout in upper: the file
/// vanishes from the union while the lower layer itself is untouched.
fn smoke_overlay_whiteout_unlink() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs, WHITEOUT_PREFIX};
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds(
        "ov3-lower",
        &[("keep", b"k"), ("gone", b"g")],
    ));
    let upper = Arc::new(MemFs::new("ov3-upper"));
    let lower_root = lower.root();
    let upper_root = upper.root();

    let ov = OverlayFs::new("ov3", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();

    // Precondition: both visible in the union.
    if root.lookup("gone").is_none() || root.lookup("keep").is_none() {
        return TestResult::Fail("lower files not visible in the union pre-unlink");
    }

    // Unlink the lower-only file `gone`.
    let r = poll_once_overlay(root.unlink("gone"));
    if !matches!(r, Some(Ok(()))) {
        return TestResult::Fail("overlay unlink(gone) failed");
    }

    // `gone` now invisible in the union; `keep` still visible.
    if root.lookup("gone").is_some() {
        return TestResult::Fail("whited-out file still visible in the union");
    }
    if root.lookup("keep").is_none() {
        return TestResult::Fail("unrelated lower file vanished from the union");
    }

    // The whiteout marker exists in upper; it is itself never enumerated.
    let wh = {
        let mut s = String::from(WHITEOUT_PREFIX);
        s.push_str("gone");
        s
    };
    if upper_root.lookup(&wh).is_none() {
        return TestResult::Fail("no whiteout marker recorded in upper");
    }
    let names = root.enumerate(0, 64);
    if names
        .iter()
        .any(|(n, _)| n == "gone" || n.starts_with(WHITEOUT_PREFIX))
    {
        return TestResult::Fail("enumerate surfaced a whited-out entry or the marker itself");
    }

    // The lower layer itself is untouched — `gone` still there raw.
    if lower_root.lookup("gone").is_none() {
        return TestResult::Fail("read-only lower layer was mutated by the whiteout");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_whiteout_unlink);

/// A refused `link_node` leaves a removed lower file removed, and an accepted
/// one takes its name.
fn smoke_overlay_refused_link_keeps_whiteout() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-link-lower", &[("gone", b"g")]));
    let upper = Arc::new(MemFs::new("ov-link-upper"));
    let ov = OverlayFs::new(
        "ov-link",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let root = ov.root();
    if !matches!(poll_once_overlay(root.unlink("gone")), Some(Ok(()))) {
        return TestResult::Fail("overlay unlink(gone) failed");
    }
    let Some(Ok(exclusive)) = poll_once_overlay(root.tmpfile(0o600, 0, 0)) else {
        return TestResult::Fail("overlay tmpfile failed");
    };
    exclusive.forbid_first_link();
    if !matches!(
        poll_once_overlay(root.link_node("gone", exclusive)),
        Some(Err(crate::FsError::NotFound))
    ) {
        return TestResult::Fail("an O_EXCL tmpfile was not refused with NotFound");
    }
    if root.lookup("gone").is_some() {
        return TestResult::Fail("a refused link brought a removed lower file back");
    }
    let Some(Ok(node)) = poll_once_overlay(root.tmpfile(0o600, 0, 0)) else {
        return TestResult::Fail("overlay tmpfile failed");
    };
    if !matches!(
        poll_once_overlay(root.link_node("gone", node)),
        Some(Ok(()))
    ) || root.lookup("gone").is_none()
    {
        return TestResult::Fail("a tmpfile could not take a removed file's name");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_refused_link_keeps_whiteout);

/// Copy-up on write: writing to a lower-only file copies it into upper
/// and directs the write there; the lower stays unmodified.
fn smoke_overlay_copy_up_on_write() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov4-lower", &[("doc", b"original")]));
    let upper = Arc::new(MemFs::new("ov4-upper"));
    let lower_root = lower.root();
    let upper_root = upper.root();

    let ov = OverlayFs::new("ov4", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();

    // Open the lower-only file through the overlay and overwrite byte 0.
    let f = match root.lookup("doc") {
        Some(f) => f,
        None => return TestResult::Fail("lookup(doc) missed the lower file"),
    };
    let w = poll_once_overlay(f.write(0, b"X"));
    if !matches!(w, Some(Ok(1))) {
        return TestResult::Fail("write to lower-only file did not complete");
    }

    // The union now sees the modified content ("Xriginal").
    let mut buf = [0u8; 16];
    let n = match poll_once_overlay(f.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read-back after copy-up did not complete"),
    };
    if &buf[..n] != b"Xriginal" {
        return TestResult::Fail("copy-up write not reflected on read-back");
    }

    // The copy landed in upper.
    let uf = match upper_root.lookup("doc") {
        Some(f) => f,
        None => return TestResult::Fail("copy-up did not create the upper copy"),
    };
    let n = match poll_once_overlay(uf.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read of upper copy did not complete"),
    };
    if &buf[..n] != b"Xriginal" {
        return TestResult::Fail("upper copy has wrong content after copy-up");
    }

    // The lower layer is untouched — still "original".
    let lf = match lower_root.lookup("doc") {
        Some(f) => f,
        None => return TestResult::Fail("lower file vanished"),
    };
    let n = match poll_once_overlay(lf.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read of lower did not complete"),
    };
    if &buf[..n] != b"original" {
        return TestResult::Fail("copy-up mutated the read-only lower file");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_copy_up_on_write);

/// Mutating below a lower-only directory creates the complete missing upper
/// parent chain and preserves the lower directory's merged contents.
fn smoke_overlay_lower_only_parent_copy_up() -> TestResult {
    use crate::{FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::new("ov-parent-lower"));
    let upper = Arc::new(MemFs::new("ov-parent-upper"));
    let lower_root = lower.root();
    let etc = match poll_once_overlay(lower_root.mkdir("etc")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed lower etc directory"),
    };
    let conf = match poll_once_overlay(etc.mkdir("conf")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed lower conf directory"),
    };
    conf.set_dir_mode(0o710);
    conf.set_dir_owners(10, 20);
    if !matches!(poll_once_overlay(conf.create("base")), Some(Ok(_))) {
        return TestResult::Fail("could not seed lower base file");
    }

    let ov = OverlayFs::new("ov-parent", upper.root(), vec![lower_root]);
    let root = ov.root();
    let etc = match root.lookup_dir("etc") {
        Some(dir) => dir,
        None => return TestResult::Fail("lower-only etc missing from overlay"),
    };
    let conf = match etc.lookup_dir("conf") {
        Some(dir) => dir,
        None => return TestResult::Fail("lower-only conf missing from overlay"),
    };
    if !matches!(
        poll_once_overlay(conf.set_dir_mode_async(0o2770)),
        Some(Ok(()))
    ) || !matches!(
        poll_once_overlay(conf.set_dir_owners_async(30, 40)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("lower-only directory metadata did not copy up");
    }
    if !matches!(poll_once_overlay(conf.create("local")), Some(Ok(_))) {
        return TestResult::Fail("create below lower-only parent did not copy parents up");
    }
    if conf.lookup("base").is_none() || conf.lookup("local").is_none() {
        return TestResult::Fail("copied-up directory stopped merging lower contents");
    }
    let raw_upper_conf = match upper
        .root()
        .lookup_dir("etc")
        .and_then(|dir| dir.lookup_dir("conf"))
    {
        Some(dir) => dir,
        None => return TestResult::Fail("missing upper parent chain after copy-up"),
    };
    if raw_upper_conf.lookup("local").is_none() {
        return TestResult::Fail("nested create did not land in upper");
    }
    if raw_upper_conf.dir_mode() != 0o2770 || raw_upper_conf.dir_owners() != (30, 40) {
        return TestResult::Fail("copied-up directory metadata update was not retained");
    }
    let raw_lower_conf = lower
        .root()
        .lookup_dir("etc")
        .and_then(|dir| dir.lookup_dir("conf"))
        .expect("seeded lower conf disappeared");
    if raw_lower_conf.dir_mode() != 0o710 || raw_lower_conf.dir_owners() != (10, 20) {
        return TestResult::Fail("directory metadata copy-up mutated the lower layer");
    }
    if lower
        .root()
        .lookup_dir("etc")
        .and_then(|dir| dir.lookup_dir("conf"))
        .and_then(|dir| dir.lookup("local"))
        .is_some()
    {
        return TestResult::Fail("nested create mutated lower");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_lower_only_parent_copy_up);

/// Whiteouts in a higher lower layer hide lower-priority entries just as
/// upper whiteouts do.
fn smoke_overlay_lower_layer_whiteout() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let top = Arc::new(MemFs::with_seeds("ov-wh-top", &[(".wh.hidden", b"")]));
    let bottom = Arc::new(MemFs::with_seeds(
        "ov-wh-bottom",
        &[("hidden", b"old"), ("visible", b"yes")],
    ));
    let upper = Arc::new(MemFs::new("ov-wh-upper"));
    let ov = OverlayFs::new(
        "ov-wh-lower",
        upper.root(),
        vec![top.root() as Arc<dyn DirOps>, bottom.root()],
    );
    let root = ov.root();
    if root.lookup("hidden").is_some() {
        return TestResult::Fail("lower-layer whiteout did not mask deeper file");
    }
    let names = root.enumerate(0, 16);
    if names.iter().any(|(name, _)| name == "hidden")
        || !names.iter().any(|(name, _)| name == "visible")
    {
        return TestResult::Fail("lower-layer whiteout merge result is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_lower_layer_whiteout);

/// An opaque upper directory suppresses every matching lower directory while
/// still exposing its own entries; its marker remains internal.
fn smoke_overlay_opaque_directory() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs, OPAQUE_MARKER};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::new("ov-opq-lower"));
    let lower_dir = match poll_once_overlay(lower.root().mkdir("merged")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed opaque lower directory"),
    };
    if !matches!(poll_once_overlay(lower_dir.create("lower")), Some(Ok(_))) {
        return TestResult::Fail("could not seed opaque lower file");
    }
    let upper = Arc::new(MemFs::new("ov-opq-upper"));
    let upper_dir = match poll_once_overlay(upper.root().mkdir("merged")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed opaque upper directory"),
    };
    if !matches!(poll_once_overlay(upper_dir.create("upper")), Some(Ok(_)))
        || !matches!(
            poll_once_overlay(upper_dir.create(OPAQUE_MARKER)),
            Some(Ok(_))
        )
    {
        return TestResult::Fail("could not seed opaque upper entries");
    }

    let ov = OverlayFs::new(
        "ov-opq",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let merged = match ov.root().lookup_dir("merged") {
        Some(dir) => dir,
        None => return TestResult::Fail("opaque directory lookup failed"),
    };
    if merged.lookup("lower").is_some() || merged.lookup("upper").is_none() {
        return TestResult::Fail("opaque directory did not suppress lower contents");
    }
    if merged
        .enumerate(0, 16)
        .iter()
        .any(|(name, _)| name.starts_with(".wh."))
    {
        return TestResult::Fail("opaque marker escaped into merged readdir");
    }

    let opaque_root = Arc::new(MemFs::with_seeds(
        "ov-opq-root-high",
        &[(OPAQUE_MARKER, b"")],
    ));
    let deep_root = Arc::new(MemFs::with_seeds(
        "ov-opq-root-low",
        &[("hidden", b"lower")],
    ));
    let root_opaque = OverlayFs::new_read_only(
        "ov-opq-root",
        vec![opaque_root.root() as Arc<dyn DirOps>, deep_root.root()],
    );
    if root_opaque.root().lookup("hidden").is_some()
        || root_opaque
            .root()
            .enumerate(0, 16)
            .iter()
            .any(|(name, _)| name == "hidden" || name.starts_with(".wh."))
    {
        return TestResult::Fail("opaque lower root did not suppress deeper layers");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_opaque_directory);

/// A higher-priority object masks a different-type object in every deeper
/// layer instead of allowing lookup and lookup_dir to disagree.
fn smoke_overlay_cross_layer_type_masking() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let high = Arc::new(MemFs::new("ov-type-high"));
    if !matches!(poll_once_overlay(high.root().mkdir("node")), Some(Ok(_))) {
        return TestResult::Fail("could not seed high directory");
    }
    let low = Arc::new(MemFs::with_seeds("ov-type-low", &[("node", b"file")]));
    let ov = OverlayFs::new(
        "ov-type",
        Arc::new(MemFs::new("ov-type-upper")).root(),
        vec![high.root() as Arc<dyn DirOps>, low.root()],
    );
    if ov.root().lookup_dir("node").is_none() || ov.root().lookup("node").is_some() {
        return TestResult::Fail("high directory did not mask low file");
    }

    let high_file = Arc::new(MemFs::with_seeds("ov-type-high-file", &[("node", b"file")]));
    let low_dir = Arc::new(MemFs::new("ov-type-low-dir"));
    if !matches!(poll_once_overlay(low_dir.root().mkdir("node")), Some(Ok(_))) {
        return TestResult::Fail("could not seed low directory");
    }
    let ov = OverlayFs::new(
        "ov-type-2",
        Arc::new(MemFs::new("ov-type-upper-2")).root(),
        vec![high_file.root() as Arc<dyn DirOps>, low_dir.root()],
    );
    if ov.root().lookup("node").is_none() || ov.root().lookup_dir("node").is_some() {
        return TestResult::Fail("high file did not mask low directory");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_cross_layer_type_masking);

/// Removing an upper entry that shadows a lower entry must leave a whiteout;
/// otherwise the lower object incorrectly reappears.
fn smoke_overlay_unlink_upper_with_lower_origin() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-rm-lower", &[("same", b"low")]));
    let upper = Arc::new(MemFs::with_seeds("ov-rm-upper", &[("same", b"up")]));
    let ov = OverlayFs::new("ov-rm", upper.root(), vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();
    if !matches!(poll_once_overlay(root.unlink("same")), Some(Ok(()))) {
        return TestResult::Fail("unlink of upper-over-lower failed");
    }
    if root.lookup("same").is_some() || upper.root().lookup(".wh.same").is_none() {
        return TestResult::Fail("lower entry reappeared after upper unlink");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_unlink_upper_with_lower_origin);

/// A merged directory is non-empty when any visible layer has children.
fn smoke_overlay_rmdir_checks_merged_contents() -> TestResult {
    use crate::{DirOps, FsError, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::new("ov-rmdir-lower"));
    let child = match poll_once_overlay(lower.root().mkdir("dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed rmdir lower directory"),
    };
    if !matches!(poll_once_overlay(child.create("child")), Some(Ok(_))) {
        return TestResult::Fail("could not seed rmdir lower child");
    }
    let upper = Arc::new(MemFs::new("ov-rmdir-upper"));
    if !matches!(poll_once_overlay(upper.root().mkdir("dir")), Some(Ok(_))) {
        return TestResult::Fail("could not seed rmdir upper directory");
    }
    let ov = OverlayFs::new(
        "ov-rmdir",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    if !matches!(
        poll_once_overlay(ov.root().rmdir("dir")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("rmdir accepted a non-empty merged directory");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_rmdir_checks_merged_contents);

/// The lower-only mount form remains readable and consistently rejects every
/// mutation with EROFS at the filesystem boundary.
fn smoke_overlay_read_only_layers() -> TestResult {
    use crate::{DirOps, FsError, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-ro-lower", &[("base", b"read")])) as Arc<MemFs>;
    if !matches!(poll_once_overlay(lower.root().mkdir("dir")), Some(Ok(_))) {
        return TestResult::Fail("could not seed read-only lower directory");
    }
    let ov = OverlayFs::new_read_only("ov-ro", vec![lower.root() as Arc<dyn DirOps>]);
    let root = ov.root();
    if root.lookup("base").is_none() {
        return TestResult::Fail("read-only overlay hid lower content");
    }
    if !matches!(
        poll_once_overlay(root.create("new")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("read-only overlay create did not return ReadOnly");
    }
    let base = match root.lookup("base") {
        Some(file) => file,
        None => return TestResult::Fail("read-only lower file disappeared"),
    };
    if !matches!(
        poll_once_overlay(base.write(0, b"x")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("read-only overlay write did not return ReadOnly");
    }
    if !matches!(
        poll_once_overlay(root.rename("dir", "renamed")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("read-only directory rename did not return ReadOnly");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_read_only_layers);

/// Renaming a lower regular file performs copy-up, moves the upper copy, and
/// whiteouts the old lower name.
fn smoke_overlay_rename_lower_file() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-ren-lower", &[("old", b"payload")]));
    let upper = Arc::new(MemFs::new("ov-ren-upper"));
    let ov = OverlayFs::new(
        "ov-ren",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let root = ov.root();
    if !matches!(poll_once_overlay(root.rename("old", "new")), Some(Ok(()))) {
        return TestResult::Fail("lower-file rename failed");
    }
    if root.lookup("old").is_some()
        || root.lookup("new").is_none()
        || upper.root().lookup(".wh.old").is_none()
    {
        return TestResult::Fail("lower-file rename did not move-and-whiteout");
    }
    let file = root.lookup("new").expect("checked above");
    let mut bytes = [0u8; 16];
    if !matches!(poll_once_overlay(file.read(0, &mut bytes)), Some(Ok(7)))
        || &bytes[..7] != b"payload"
    {
        return TestResult::Fail("renamed copy-up lost file data");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_rename_lower_file);

/// Cross-parent rename uses the two-directory VFS primitive, materializes both
/// missing upper parents, and honors RENAME_NOREPLACE against lower targets.
fn smoke_overlay_cross_parent_rename() -> TestResult {
    use crate::{DirOps, FsError, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::new("ov-cross-ren-lower"));
    let from_raw = match poll_once_overlay(lower.root().mkdir("from")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed cross-rename source directory"),
    };
    let to_raw = match poll_once_overlay(lower.root().mkdir("to")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("could not seed cross-rename target directory"),
    };
    if !matches!(poll_once_overlay(from_raw.create("old")), Some(Ok(_)))
        || !matches!(poll_once_overlay(from_raw.create("blocked")), Some(Ok(_)))
        || !matches!(poll_once_overlay(to_raw.create("exists")), Some(Ok(_)))
    {
        return TestResult::Fail("could not seed cross-rename files");
    }
    let upper = Arc::new(MemFs::new("ov-cross-ren-upper"));
    let ov = OverlayFs::new(
        "ov-cross-ren",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let root = ov.root();
    let from = root.lookup_dir("from").expect("overlay source dir missing");
    let to = root.lookup_dir("to").expect("overlay target dir missing");
    if !matches!(
        poll_once_overlay(from.rename_to("old", to.as_ref(), "moved", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("cross-parent lower-file rename failed");
    }
    if from.lookup("old").is_some()
        || to.lookup("moved").is_none()
        || upper
            .root()
            .lookup_dir("from")
            .and_then(|dir| dir.lookup(".wh.old"))
            .is_none()
    {
        return TestResult::Fail("cross-parent rename did not move-and-whiteout");
    }
    if !matches!(
        poll_once_overlay(from.rename_to("blocked", to.as_ref(), "exists", 1)),
        Some(Err(FsError::Busy))
    ) || from.lookup("blocked").is_none()
    {
        return TestResult::Fail("RENAME_NOREPLACE ignored a lower destination");
    }
    let other = OverlayFs::new(
        "ov-cross-ren-other",
        Arc::new(MemFs::new("ov-cross-ren-other-upper")).root(),
        vec![],
    );
    if !matches!(
        poll_once_overlay(from.rename_to("blocked", other.root().as_ref(), "elsewhere", 0)),
        Some(Err(FsError::CrossDevice))
    ) {
        return TestResult::Fail("cross-mount rename did not return CrossDevice");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_cross_parent_rename);

/// Hard-linking a lower file first copies it up; both upper names then alias
/// the same inode and the lower remains unchanged.
fn smoke_overlay_link_lower_file() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-link-lower", &[("old", b"abc")]));
    let upper = Arc::new(MemFs::new("ov-link-upper"));
    let ov = OverlayFs::new(
        "ov-link",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let root = ov.root();
    if !matches!(poll_once_overlay(root.link("old", "alias")), Some(Ok(()))) {
        return TestResult::Fail("hard link of lower file failed");
    }
    let alias = match root.lookup("alias") {
        Some(file) => file,
        None => return TestResult::Fail("hard-link alias missing"),
    };
    if !matches!(poll_once_overlay(alias.write(0, b"X")), Some(Ok(1))) {
        return TestResult::Fail("write through hard-link alias failed");
    }
    let original = root.lookup("old").expect("hard-link source disappeared");
    let mut bytes = [0u8; 4];
    if !matches!(poll_once_overlay(original.read(0, &mut bytes)), Some(Ok(3)))
        || &bytes[..3] != b"Xbc"
    {
        return TestResult::Fail("hard-link names do not alias one upper inode");
    }
    let lower_file = lower
        .root()
        .lookup("old")
        .expect("lower source disappeared");
    if !matches!(
        poll_once_overlay(lower_file.read(0, &mut bytes)),
        Some(Ok(3))
    ) || &bytes[..3] != b"abc"
    {
        return TestResult::Fail("hard-link copy-up mutated lower inode");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_link_lower_file);

/// Copy-up carries mode, owners, times, and ordinary xattrs with file data.
fn smoke_overlay_copy_up_metadata() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let lower = Arc::new(MemFs::with_seeds("ov-meta-lower", &[("file", b"data")]));
    let lower_file = lower
        .root()
        .lookup("file")
        .expect("seeded lower file missing");
    if !matches!(
        poll_once_overlay(lower_file.set_owners(12, 34)),
        Some(Ok(()))
    ) || !matches!(poll_once_overlay(lower_file.set_perms(0o640)), Some(Ok(())))
        || lower_file.set_times(Some(-7), Some(123_456)).is_err()
        || !matches!(
            poll_once_overlay(lower_file.set_xattr("user.test", b"value", 0)),
            Some(Ok(()))
        )
    {
        return TestResult::Fail("could not seed lower metadata");
    }
    let upper = Arc::new(MemFs::new("ov-meta-upper"));
    let ov = OverlayFs::new(
        "ov-meta",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    if !matches!(
        poll_once_overlay(ov.root().link("file", "linked")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("metadata copy-up link failed");
    }
    let copied = upper.root().lookup("file").expect("upper copy missing");
    if copied.owners() != (12, 34)
        || copied.stat().mode.perms != 0o640
        || copied.inode_attrs().atime_ns != -7
        || copied.inode_attrs().mtime_ns != 123_456
    {
        return TestResult::Fail("copy-up lost ownership, mode, or times");
    }
    if !matches!(
        poll_once_overlay(copied.get_xattr("user.test")),
        Some(Ok(value)) if value == b"value"
    ) {
        return TestResult::Fail("copy-up lost xattr");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_copy_up_metadata);

/// `touch` on an overlay sets the times of the copy in the upper layer, and
/// the overlay shows them. Copying up shows on neither the directories above
/// nor the ones it copies (`ovl_copy_up_one`).
fn smoke_overlay_set_times() -> TestResult {
    use crate::{DirOps, FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    fn done(future: crate::FsFuture<'_, ()>) -> bool {
        matches!(poll_once_overlay(future), Some(Ok(())))
    }

    let lower = Arc::new(MemFs::with_seeds("ov-times-lower", &[]));
    let lower_root = lower.root();
    let Some(Ok(lower_dir)) = poll_once_overlay(lower_root.mkdir("dir")) else {
        return TestResult::Fail("could not seed the lower directory");
    };
    if !matches!(poll_once_overlay(lower_dir.create("file")), Some(Ok(_)))
        || !done(lower_dir.set_dir_times_async(Some(10), Some(20)))
    {
        return TestResult::Fail("could not seed the lower times");
    }
    let upper = Arc::new(MemFs::new("ov-times-upper"));
    let ov = OverlayFs::new(
        "ov-times",
        upper.root(),
        vec![lower.root() as Arc<dyn DirOps>],
    );
    let (Some(Ok(dir)), true) = (
        poll_once_overlay(ov.root().lookup_dir_async("dir")),
        done(ov.root().set_dir_times_async(Some(30), Some(40))),
    ) else {
        return TestResult::Fail("overlay setup failed");
    };
    let Some(Ok(file)) = poll_once_overlay(dir.lookup_async("file")) else {
        return TestResult::Fail("overlay file missing");
    };
    let mtime = file.inode_attrs().mtime_ns;
    if !done(file.set_times_async(Some(-5), None)) {
        return TestResult::Fail("the overlay refused to set a file's times");
    }
    let attrs = file.inode_attrs();
    if (attrs.atime_ns, attrs.mtime_ns) != (-5, mtime) {
        return TestResult::Fail("the overlay does not show the file's times");
    }
    for (dir, want) in [(&dir, (10, 20)), (&ov.root(), (30, 40))] {
        let attrs = dir.inode_attrs();
        if (attrs.atime_ns, attrs.mtime_ns) != want || dir.dir_mtime_ns() != want.1 {
            return TestResult::Fail("copying a file up changed the times of a directory");
        }
    }
    if !done(dir.set_dir_times_async(None, Some(50))) || dir.dir_mtime_ns() != 50 {
        return TestResult::Fail("the overlay did not set a directory's mtime");
    }
    if lower_dir.dir_mtime_ns() != 20 {
        return TestResult::Fail("setting times reached the lower layer");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_set_times);

// ── /dev/console + /dev/tty1 terminal ioctls (getty/agetty path) ────────
//
// A distro getty/agetty on the console opens `/dev/tty1` (or /dev/console),
// probes it with a battery of tty/VT/keyboard ioctls, then sets the fg
// pgrp. These smokes pin the DevConsole ioctl surface those probes hit:
// the winsize + fg-pgrp round-trips, and — crucially — that the VT/KD
// probes return a *sane* result (0 or ENOTTY) rather than a bare failure
// that would abort getty. All args are stack pointers accessed through the
// same `write_user_*` helpers the syscall path uses (kernel stack pages are
// supervisor memory, so the SMAP bracket permits access here).

/// Resolve a fresh `/dev/tty1` FileOps (a `DevConsole`) for ioctl tests.
fn open_dev_tty1_for_test() -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
    open_dev_node_for_test("tty1")
}

fn open_dev_node_for_test(name: &str) -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    let auth = bootstrap_mount_authority();
    // Idempotent: a prior smoke may already own this mountpoint.
    let _ = registry().mount(&auth, "/dev/tty-ioctl-test-mount", DevFs::new());
    registry()
        .resolve_absolute(
            &alloc::format!("/dev/tty-ioctl-test-mount/{name}"),
            |fs, rel| crate::resolve(fs.root(), rel).ok(),
        )
        .flatten()
}

/// No VT has a text for as long as the value is there.
struct NoTextConsole(Option<&'static narf_console::VtTextOps>);

impl NoTextConsole {
    fn new() -> Self {
        Self(narf_console::__test_swap_vt_text_ops(None))
    }
}

impl Drop for NoTextConsole {
    fn drop(&mut self) {
        let _ = narf_console::__test_swap_vt_text_ops(self.0);
    }
}

// /dev/tty1 exists and is VT 1's tty — getty@tty1 opens it. Also exercises TIOCGWINSZ + the
// TIOCSWINSZ→TIOCGWINSZ round-trip glibc's `TIOCGWINSZ`/`resize` use.
fn smoke_devfs_tty1_is_console_and_winsize_roundtrip() -> TestResult {
    use crate::devfs_pty::{TIOCGWINSZ, TIOCSWINSZ};
    crate::console_tty::__test_reset_cooked();
    // Without a text console any size will do.
    let _console = NoTextConsole::new();
    let tty1 = match open_dev_tty1_for_test() {
        Some(t) => t,
        None => return TestResult::Fail("resolve /dev/tty1 failed"),
    };
    if tty1.tty_id() != Some(crate::TTY_ID_CONSOLE) {
        return TestResult::Fail("/dev/tty1 is not VT 1's tty");
    }
    // Default TIOCGWINSZ is plausible (non-zero rows/cols).
    let mut ws: [u16; 4] = [0; 4];
    if tty1.ioctl(TIOCGWINSZ, ws.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("TIOCGWINSZ failed");
    }
    if ws[0] == 0 || ws[1] == 0 {
        return TestResult::Fail("TIOCGWINSZ returned an implausible 0x0 winsize");
    }
    // Set → get round-trip.
    let mut set_ws: [u16; 4] = [40, 100, 0, 0];
    if tty1.ioctl(TIOCSWINSZ, set_ws.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("TIOCSWINSZ failed");
    }
    let mut got: [u16; 4] = [0; 4];
    if tty1.ioctl(TIOCGWINSZ, got.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("TIOCGWINSZ (post-set) failed");
    }
    if got[0] != 40 || got[1] != 100 {
        return TestResult::Fail("winsize did not round-trip on /dev/tty1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_devfs_tty1_is_console_and_winsize_roundtrip
);

// The framebuffer console's text grid is the console tty's winsize, on
// /dev/console and /dev/tty1 alike (Linux: `vc_do_resize` sets the tty's
// winsize from `vc_cols` / `vc_rows`). A 3840x2160 screen of 8x8 glyphs is
// 480 columns: reporting 80 makes systemd cut its status lines short.
fn smoke_console_winsize_follows_fb_text_grid() -> TestResult {
    use crate::devfs_pty::TIOCGWINSZ;
    crate::console_tty::__test_reset_cooked();
    let saved_grid = narf_console::text_grid();
    narf_console::set_text_grid_hook(crate::console_tty::grid_changed);
    narf_console::set_text_grid(480, 266);
    let seen: alloc::vec::Vec<Option<(u16, u16)>> = ["tty1", "tty0", "tty7", "ttyS0"]
        .into_iter()
        .map(|name| {
            let node = open_dev_node_for_test(name)?;
            let mut ws: [u16; 4] = [0; 4];
            (node.ioctl(TIOCGWINSZ, ws.as_mut_ptr() as usize) == Ok(0)).then_some((ws[0], ws[1]))
        })
        .collect();
    let (cols, rows) = saved_grid.unwrap_or((0, 0));
    narf_console::set_text_grid(cols.into(), rows.into());
    crate::console_tty::__test_reset_cooked();
    if seen.iter().any(Option::is_none) {
        return TestResult::Fail("TIOCGWINSZ on a console node failed");
    }
    if seen[..3].iter().any(|ws| *ws != Some((266, 480))) {
        return TestResult::Fail("VT winsize does not follow the fb text grid");
    }
    // The serial line is not the framebuffer console: its size is its own.
    if seen[3] != Some((24, 80)) {
        return TestResult::Fail("the fb text grid resized ttyS0");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_console_winsize_follows_fb_text_grid);

// A console resize raises SIGWINCH on the foreground process group, once:
// an unchanged size is not a resize (`tty_do_resize`'s early return), and
// TIOCSWINSZ resizes the same way the grid does.
fn smoke_console_resize_raises_sigwinch_once() -> TestResult {
    use crate::devfs_pty::{install_pty_signal_hook, TIOCSWINSZ};
    use core::sync::atomic::{AtomicU64, Ordering};

    static CALLS: AtomicU64 = AtomicU64::new(0);
    static LAST: AtomicU64 = AtomicU64::new(0);
    fn hook(pgrp: u64, signum: u32) -> bool {
        CALLS.fetch_add(1, Ordering::AcqRel);
        LAST.store(pgrp << 8 | signum as u64, Ordering::Release);
        true
    }

    crate::console_tty::__test_reset_cooked();
    let _console = NoTextConsole::new();
    CALLS.store(0, Ordering::Release);
    LAST.store(0, Ordering::Release);
    install_pty_signal_hook(hook);
    crate::console_tty::VT.set_fg_pgrp(4242);

    crate::console_tty::grid_changed(160, 50);
    let after_grid = CALLS.load(Ordering::Acquire);
    crate::console_tty::grid_changed(160, 50);
    let after_same = CALLS.load(Ordering::Acquire);
    let last = LAST.load(Ordering::Acquire);
    let tiocs_ok = match open_dev_tty1_for_test() {
        Some(tty1) => {
            let mut ws: [u16; 4] = [30, 90, 0, 0];
            tty1.ioctl(TIOCSWINSZ, ws.as_mut_ptr() as usize) == Ok(0)
        }
        None => false,
    };
    let after_tiocs = CALLS.load(Ordering::Acquire);
    crate::console_tty::__test_reset_cooked();

    if after_grid != 1 || last != (4242 << 8 | 28) {
        return TestResult::Fail("grid change did not SIGWINCH the fg pgrp");
    }
    if after_same != 1 {
        return TestResult::Fail("unchanged size raised SIGWINCH");
    }
    if !tiocs_ok || after_tiocs != 2 {
        return TestResult::Fail("TIOCSWINSZ resize did not raise SIGWINCH");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_console_resize_raises_sigwinch_once);

// TIOCSPGRP → TIOCGPGRP round-trip on /dev/console: getty sets the
// foreground pgrp for the login session; login reads it back.
fn smoke_devfs_console_fg_pgrp_roundtrip() -> TestResult {
    use crate::devfs_pty::{TIOCGPGRP, TIOCSPGRP};
    crate::console_tty::__test_reset_cooked();
    let tty1 = match open_dev_tty1_for_test() {
        Some(t) => t,
        None => return TestResult::Fail("resolve /dev/tty1 failed"),
    };
    let mut set_pgrp: i32 = 4242;
    if tty1.ioctl(TIOCSPGRP, &mut set_pgrp as *mut i32 as usize) != Ok(0) {
        return TestResult::Fail("TIOCSPGRP failed");
    }
    let mut got: i32 = 0;
    if tty1.ioctl(TIOCGPGRP, &mut got as *mut i32 as usize) != Ok(0) {
        return TestResult::Fail("TIOCGPGRP failed");
    }
    if got != 4242 {
        return TestResult::Fail("fg pgrp did not round-trip on /dev/console");
    }
    // A negative pgrp is rejected with EINVAL, not stored.
    let mut bad: i32 = -1;
    if tty1.ioctl(TIOCSPGRP, &mut bad as *mut i32 as usize).is_ok() {
        return TestResult::Fail("TIOCSPGRP accepted a negative pgrp");
    }
    crate::console_tty::__test_reset_cooked();
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_devfs_console_fg_pgrp_roundtrip);

// The VT / keyboard probes agetty and logind fire must behave like a usable
// logical console: KD queries report text mode, VT queries expose the active
// terminal and default switch mode, activation is synchronous, and terminal
// flush/break operations succeed as no-ops.
fn smoke_devfs_console_vt_kd_probes_degrade() -> TestResult {
    use crate::devfs_pty::{
        KDGETMODE, KDGKBMODE, TCFLSH, TCSBRK, VT_ACTIVATE, VT_GETMODE, VT_GETSTATE, VT_OPENQRY,
        VT_WAITACTIVE,
    };
    crate::console_tty::__test_reset_cooked();
    crate::vt::__reset_for_test();
    let tty1 = match open_dev_tty1_for_test() {
        Some(t) => t,
        None => return TestResult::Fail("resolve /dev/tty1 failed"),
    };
    // KDGKBMODE / KDGETMODE succeed and report Linux's boot defaults:
    // `K_UNICODE` (3, `vt.default_utf8=1`) and `KD_TEXT` (0). This used to
    // expect 0 from both, which for KDGKBMODE is `K_RAW` — the mode an X
    // server leaves a VT in, and what made systemd-vconsole-setup refuse it.
    for &(cmd, name, want) in &[(KDGKBMODE, "KDGKBMODE", 3), (KDGETMODE, "KDGETMODE", 0)] {
        let mut mode: i32 = -7;
        if tty1.ioctl(cmd, &mut mode as *mut i32 as usize) != Ok(0) {
            return TestResult::Fail(name);
        }
        if mode != want {
            return TestResult::Fail("KD probe did not report Linux's boot default mode");
        }
    }
    // VT_OPENQRY returns the first VT that nobody has open through `int *`.
    let mut open_vt: i32 = 0;
    if tty1.ioctl(VT_OPENQRY, &mut open_vt as *mut i32 as usize) != Ok(0)
        || crate::vt::openqry() != u32::try_from(open_vt).ok()
    {
        return TestResult::Fail("VT_OPENQRY");
    }
    // A fresh VT reports the zeroed VT_AUTO mode.
    let mut mode = [0xFFu8; 8];
    if tty1.ioctl(VT_GETMODE, mode.as_mut_ptr() as usize) != Ok(0) || mode != [0; 8] {
        return TestResult::Fail("VT_GETMODE");
    }
    // Activation is synchronous; VT_GETSTATE must immediately report VT 2.
    if tty1.ioctl(VT_ACTIVATE, 2) != Ok(0) || tty1.ioctl(VT_WAITACTIVE, 2) != Ok(0) {
        return TestResult::Fail("VT_ACTIVATE/VT_WAITACTIVE");
    }
    let mut state = [0u8; 6];
    if tty1.ioctl(VT_GETSTATE, state.as_mut_ptr() as usize) != Ok(0)
        || u16::from_le_bytes([state[0], state[1]]) != 2
    {
        return TestResult::Fail("VT_GETSTATE");
    }
    // TCFLSH / TCSBRK succeed as no-ops.
    if tty1.ioctl(TCFLSH, 0) != Ok(0) || tty1.ioctl(TCSBRK, 0) != Ok(0) {
        return TestResult::Fail("TCFLSH/TCSBRK did not succeed as no-ops");
    }
    crate::vt::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_devfs_console_vt_kd_probes_degrade);

// `VT_ACTIVATE` on /dev/console must reach the VT layer even when the
// console is the serial line (#2137): /dev/console is an alias of "the
// current console", not the UART's own tty, and the switch is a logical
// VT-layer operation. The UART's own tty (/dev/ttyS0) still answers
// -ENOTTY, out-of-range targets are still -EINVAL, and the KD ioctls stay
// rejected on a serial-backed console.
fn smoke_devfs_console_vt_activate_forwards() -> TestResult {
    use crate::devfs_pty::{KDGETMODE, VT_ACTIVATE, VT_GETSTATE, VT_OPENQRY, VT_WAITACTIVE};
    use crate::FsError;
    struct ContextStub;
    impl crate::IoctlContext for ContextStub {
        fn read(&self, _: u64, _: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn nonblocking(&self) -> bool {
            false
        }
    }
    crate::console_tty::__test_reset_cooked();
    crate::vt::__reset_for_test();
    // Pin /dev/console to the serial port so the test exercises the
    // guard path even if the boot cmdline ever prefers the VT.
    let saved =
        crate::console_tty::__test_swap_config(Some(crate::console_tty::parse_console_config("")));
    let result = (|| {
        let console = open_dev_node_for_test("console").ok_or("resolve /dev/console failed")?;
        // Activation is synchronous and visible to the VT layer at once.
        if console.ioctl(VT_ACTIVATE, 2) != Ok(0) {
            return Err("VT_ACTIVATE(2) on /dev/console failed");
        }
        if crate::vt::active_vt() != 2 {
            return Err("active VT did not follow VT_ACTIVATE on /dev/console");
        }
        let mut state = [0u8; 6];
        if console.ioctl(VT_GETSTATE, state.as_mut_ptr() as usize) != Ok(0)
            || u16::from_le_bytes([state[0], state[1]]) != 2
        {
            return Err("VT_GETSTATE on /dev/console did not report VT 2");
        }
        // Synchronous VT_WAITACTIVE: Ok when already active, WouldBlock
        // when not.
        if console.ioctl(VT_WAITACTIVE, 2) != Ok(0) {
            return Err("VT_WAITACTIVE(2) on /dev/console failed");
        }
        if console.ioctl(VT_WAITACTIVE, 1) != Err(FsError::WouldBlock) {
            return Err("VT_WAITACTIVE(1) on /dev/console was not WouldBlock");
        }
        // The async path must take the VT wait, not the sync fallback: a
        // wait for the inactive VT pends instead of answering WouldBlock
        // at once.
        let mut wait = console.ioctl_user(VT_WAITACTIVE, 1, &ContextStub);
        if poll_once_devfs_input(wait.as_mut()).is_some() {
            return Err("async VT_WAITACTIVE on /dev/console did not pend");
        }
        drop(wait);
        // The /dev/tty alias forwards too: switch back through it.
        let devtty = open_dev_node_for_test("tty").ok_or("resolve /dev/tty failed")?;
        if devtty.ioctl(VT_ACTIVATE, 1) != Ok(0) || crate::vt::active_vt() != 1 {
            return Err("VT_ACTIVATE(1) on /dev/tty failed");
        }
        // Out-of-range targets are -EINVAL and leave the active VT alone.
        if console.ioctl(VT_ACTIVATE, 0).is_ok()
            || console
                .ioctl(VT_ACTIVATE, crate::vt::MAX_VT as usize + 1)
                .is_ok()
        {
            return Err("VT_ACTIVATE accepted an out-of-range target");
        }
        if crate::vt::active_vt() != 1 {
            return Err("a rejected VT_ACTIVATE moved the active VT");
        }
        // The UART's own tty still answers the VT ioctls -ENOTTY, as on
        // Linux — only the console aliases forward.
        let tty_s0 = open_dev_node_for_test("ttyS0").ok_or("resolve /dev/ttyS0 failed")?;
        if tty_s0.ioctl(VT_ACTIVATE, 2) != Err(FsError::Unsupported) {
            return Err("VT_ACTIVATE on /dev/ttyS0 was not ENOTTY");
        }
        // And the KD ioctls stay rejected on a serial-backed console.
        let mut mode: i32 = -7;
        if console.ioctl(KDGETMODE, &mut mode as *mut i32 as usize) != Err(FsError::Unsupported) {
            return Err("KDGETMODE on the serial /dev/console was not ENOTTY");
        }
        // VT_OPENQRY through the console alias returns the first free VT.
        let mut open_vt: i32 = 0;
        if console.ioctl(VT_OPENQRY, &mut open_vt as *mut i32 as usize) != Ok(0) || open_vt != 1 {
            return Err("VT_OPENQRY on /dev/console");
        }
        Ok(())
    })();
    let _ = crate::console_tty::__test_swap_config(saved);
    crate::vt::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("filesystem", smoke_devfs_console_vt_activate_forwards);

/// `fs_inode_can_poll` follows the inode's type, not the filesystem.
///
/// Linux installs `file_operations` at open time, and which set it picks
/// depends on what the inode IS. `ext4_file_operations` and
/// `ext4_dir_operations` set no `.poll`, so stored data and directories are
/// unpollable; a FIFO in that same filesystem is opened through
/// `pipefifo_fops`, a device node through its driver, and a socket inode
/// through the socket — all of which have one. The filesystem the inode
/// happens to live in never gets a say.
///
/// This is the rule every on-disk backend's `can_poll` defers to, and it is
/// pinned here because the syscall-level epoll test cannot reach it: MemFs
/// uses a separate type per kind, so its FIFO exercises a plain default
/// rather than this. A blanket "this backend is unpollable" passes that test
/// and fails this one — which is exactly the mistake it exists to catch,
/// because it would refuse an epoll on a FIFO that Linux polls happily.
fn smoke_filesystem_fs_inode_can_poll() -> TestResult {
    use crate::{fs_inode_can_poll, FileType};

    // No `.poll` in the filesystem's own file/dir operations.
    for ty in [FileType::File, FileType::Dir] {
        if fs_inode_can_poll(ty) {
            return TestResult::Fail("stored file data and directories must not be pollable");
        }
    }
    // Everything else dispatches away from the filesystem on open, to
    // something that does have `.poll`.
    for ty in [
        FileType::Fifo,
        FileType::Special,
        FileType::Block,
        FileType::Socket,
    ] {
        if !fs_inode_can_poll(ty) {
            return TestResult::Fail("a FIFO, device or socket inode must stay pollable");
        }
    }
    TestResult::Pass
}

kernel_test_in!("filesystem", smoke_filesystem_fs_inode_can_poll);

/// A file in a lower layer's SUBDIRECTORY must resolve through the overlay
/// when the upper does not have that directory at all.
///
/// The flat case (a file at the overlay root) is covered by
/// `smoke_overlay_union_shadow`. This is the nested one, which is what a
/// real lower layer looks like: the mount-target fixture puts a MemFs upper
/// over the read-only boot initramfs, and `/lib/modules/narf_test_module.ko`
/// stopped resolving — the module smokes began skipping — even though the
/// lower layer was attached.
fn smoke_overlay_lower_nested_path_resolves() -> TestResult {
    use crate::{FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    // lower: /lib/modules/mod.ko ; upper: empty.
    let lower = Arc::new(MemFs::new("ovn-lower"));
    let lower_root = FsInstance::root(&*lower);
    let lib = match poll_once_overlay(lower_root.mkdir("lib")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lower mkdir lib failed"),
    };
    let modules = match poll_once_overlay(lib.mkdir("modules")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lower mkdir lib/modules failed"),
    };
    if poll_once_overlay(modules.create("mod.ko")).is_none() {
        return TestResult::Fail("lower create lib/modules/mod.ko did not complete");
    }
    // Sanity: the path resolves in the lower filesystem on its own.
    if poll_once_overlay(crate::resolve_async(
        lower_root.clone(),
        "lib/modules/mod.ko",
    ))
    .and_then(|r| r.ok())
    .is_none()
    {
        return TestResult::Fail("precondition: lower cannot resolve its own nested path");
    }

    let upper = Arc::new(MemFs::new("ovn-upper"));
    let ov = OverlayFs::new("ovn", FsInstance::root(&*upper), vec![lower_root]);
    let ov_root = FsInstance::root(&ov);

    // The directory must be visible...
    if poll_once_overlay(ov_root.lookup_dir_async("lib"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("overlay did not expose the lower's `lib` directory");
    }
    // ...and so must the file two levels down.
    if poll_once_overlay(crate::resolve_async(ov_root, "lib/modules/mod.ko"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("overlay did not resolve lower's lib/modules/mod.ko");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_overlay_lower_nested_path_resolves);

/// A regular file in an initramfs must not answer `lookup_dir`, and must
/// stay visible when that initramfs is an overlay's lower layer.
///
/// `InitramfsDir::lookup_dir` matched any entry whose canonical name equalled
/// the target, without checking the CPIO mode — so a plain file reported
/// itself as a directory. Path walking never noticed, because it asks for a
/// FILE at the last component. An overlay does notice: `lower_file_async`
/// reads "the lower has a directory by this name" as "therefore not a file"
/// and stops, so a file in an initramfs lower was invisible through an
/// overlay while resolving perfectly well directly.
///
/// Uses the live boot initramfs, which is what the mount-target fixture puts
/// an overlay over — that is where this surfaced, as /lib/modules/*.ko
/// disappearing and the module smokes silently starting to skip.
fn smoke_overlay_initramfs_lower_file_is_not_a_dir() -> TestResult {
    use crate::{FsInstance, MemFs, OverlayFs};
    use alloc::sync::Arc;
    use alloc::vec;

    let Some(rootfs) = crate::registry().fs_arc_at("/") else {
        return TestResult::Skip("no / mounted in this image");
    };
    let lower = rootfs.root();
    // The path the boot image actually ships, and the one this defect hid.
    // Two levels down, which matters: the bug is in a directory's own
    // `lookup_dir`, not the root's.
    const DIR_A: &str = "lib";
    const DIR_B: &str = "modules";
    const FILE: &str = "narf_test_module.ko";

    let Some(a) = poll_once_overlay(lower.lookup_dir_async(DIR_A)).and_then(|r| r.ok()) else {
        return TestResult::Skip("boot rootfs has no /lib");
    };
    let Some(sub) = poll_once_overlay(a.lookup_dir_async(DIR_B)).and_then(|r| r.ok()) else {
        return TestResult::Skip("boot rootfs has no /lib/modules");
    };
    if poll_once_overlay(sub.lookup_async(FILE))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Skip("image built without the test module");
    }
    let file_name = alloc::string::String::from(FILE);
    let dirname = DIR_A;

    // The defect, directly: a file must not answer lookup_dir.
    if poll_once_overlay(sub.lookup_dir_async(&file_name))
        .and_then(|r| r.ok())
        .is_some()
    {
        return TestResult::Fail("initramfs reported a regular file as a directory");
    }

    // And the consequence it caused: that file stays reachable under an
    // overlay whose upper does not contain it.
    let upper = Arc::new(MemFs::new("ovi-upper"));
    let ov = OverlayFs::new("ovi", FsInstance::root(&*upper), vec![lower]);
    let ov_root = FsInstance::root(&ov);
    let Some(ov_a) = poll_once_overlay(ov_root.lookup_dir_async(dirname)).and_then(|r| r.ok())
    else {
        return TestResult::Fail("overlay did not expose the lower's directory");
    };
    let Some(ov_sub) = poll_once_overlay(ov_a.lookup_dir_async(DIR_B)).and_then(|r| r.ok()) else {
        return TestResult::Fail("overlay did not expose the lower's nested directory");
    };
    if poll_once_overlay(ov_sub.lookup_async(&file_name))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("overlay hid a regular file present in its initramfs lower");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_overlay_initramfs_lower_file_is_not_a_dir
);

fn smoke_devfs_provider_live_lookup_and_both_listings() -> TestResult {
    use crate::{devfs, DevFs, FsInstance};
    use alloc::sync::Arc;
    fn lookup(name: &str) -> Option<Arc<dyn crate::FileOps>> {
        if name == "provider-device" {
            DevFs::new().root().lookup("null")
        } else {
            None
        }
    }
    fn enumerate() -> alloc::vec::Vec<(alloc::string::String, crate::FileType)> {
        alloc::vec![("provider-device".into(), crate::FileType::Special)]
    }
    let roots = [DevFs::new().root(), DevFs::new().root()];
    devfs::register_provider(devfs::DeviceProvider {
        name: "fixture",
        lookup_dir: |_| None,
        lookup,
        enumerate,
    });
    // Re-registration must not duplicate directory entries.
    devfs::register_provider(devfs::DeviceProvider {
        name: "fixture",
        lookup_dir: |_| None,
        lookup,
        enumerate,
    });
    let result = roots.iter().all(|root| {
        root.lookup("provider-device").is_some()
            && root
                .enumerate(0, usize::MAX)
                .iter()
                .filter(|(name, _)| name == "provider-device")
                .count()
                == 1
            && root
                .iter()
                .filter(|entry| entry.name == "provider-device")
                .count()
                == 1
            && root
                .enumerate(0, usize::MAX)
                .iter()
                .any(|(name, _)| name == "tty2")
    });
    devfs::unregister_provider("fixture");
    if result
        && roots
            .iter()
            .all(|root| root.lookup("provider-device").is_none())
    {
        TestResult::Pass
    } else {
        TestResult::Fail("devfs provider lookup/listing/hot-unregister disagree")
    }
}
kernel_test_in!(
    "filesystem",
    smoke_devfs_provider_live_lookup_and_both_listings
);

// ── narf.disks=boot-only gating of the boot-time mount walks ───────

/// Under `narf.disks=boot-only` the boot-time walks (root-mount-auto's
/// `try_mount_root`, efi-system-partition-mount, mnt-mount-ext2's
/// `automount_devices`) never consider an unidentified disk — not even one
/// named by an explicit `root=` or carrying the ESP type GUID — and do once
/// the disk is identified as the boot medium.
fn smoke_root_mount_boot_only_skips_unidentified_disks() -> TestResult {
    use crate::root_mount::{
        automount_devices, try_mount_efi_system_partition, try_mount_root_with, RootMountError,
    };
    use crate::root_selector::RootSelector;
    use crate::MountPoint;
    use alloc::sync::Arc;
    use narf_block::disk_policy::{self, DiskPolicy};
    use narf_capabilities::{Cap, Grant};

    struct Zeros;
    impl narf_block::BlockDeviceSync for Zeros {
        fn lba_size(&self) -> u32 {
            512
        }
        fn capacity(&self) -> u64 {
            64
        }
        fn read(&self, _: u64, n: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
            out[..n as usize * 512].fill(0);
            Ok(())
        }
        fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
            Ok(())
        }
    }
    let esp_meta = narf_block::registry::PartitionMetadata {
        gpt_type_guid: alloc::string::String::from(
            narf_block::registry::GPT_EFI_SYSTEM_PARTITION_TYPE_GUID,
        ),
        ..Default::default()
    };
    narf_block::register_block_device("dp-fs-disk0", Arc::new(Zeros));
    narf_block::register_partition_device(
        "dp-fs-disk0p1",
        "dp-fs-disk0",
        Arc::new(Zeros),
        Some(esp_meta),
    );
    let auth: Cap<MountPoint, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let selector = RootSelector::ByName(alloc::string::String::from("dp-fs-disk0p1"));

    let result = (|| {
        disk_policy::__set_policy_for_test(Some(DiskPolicy::BootOnly));
        let (candidates, skipped) = automount_devices();
        if candidates.iter().any(|e| e.name.starts_with("dp-fs-disk0")) || skipped < 2 {
            return Err("automount_devices offered an unidentified disk");
        }
        if try_mount_root_with(&auth, Some(&selector)) != Err(RootMountError::BootOnly) {
            return Err("root= on an unidentified disk must be refused as BootOnly");
        }
        match try_mount_efi_system_partition(&auth) {
            Err(RootMountError::BootOnly) | Err(RootMountError::NoMountable) => {}
            _ => return Err("an unidentified ESP must never be mounted"),
        }
        let disk = narf_block::disk_of("dp-fs-disk0p1").ok_or("test disk missing")?;
        disk_policy::trust_boot_medium("dp-fs-disk0p1", disk);
        let (candidates, _) = automount_devices();
        if candidates
            .iter()
            .filter(|e| e.name.starts_with("dp-fs-disk0"))
            .count()
            != 2
        {
            return Err("the identified boot medium must be offered for mounting");
        }
        // Considered now (all zeros: no filesystem), so not BootOnly.
        if try_mount_root_with(&auth, Some(&selector)) == Err(RootMountError::BootOnly) {
            return Err("root= on the identified boot medium must be considered");
        }
        Ok(())
    })();

    disk_policy::__set_policy_for_test(None);
    narf_block::unregister_block_device("dp-fs-disk0p1");
    narf_block::unregister_block_device("dp-fs-disk0");
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_mount_boot_only_skips_unidentified_disks
);

/// With `root=UUID=` / `PARTUUID=` / `PARTLABEL=` naming an identity that
/// built-in and removable disks carry, the walk tries the built-in ones first
/// although they were registered last, and the removable ones after them. A
/// removable disk that alone carries the identity, or is selected by name,
/// gives way to none.
fn smoke_root_mount_built_in_disk_before_removable_copy() -> TestResult {
    use crate::root_mount::{passed_over, walk_order};
    use crate::root_selector::RootSelector;
    use alloc::string::String;
    use alloc::sync::Arc;
    use narf_block::disk_policy::{self, DiskPolicy};
    use narf_block::registry::PartitionMetadata;

    struct Zeros;
    impl narf_block::BlockDeviceSync for Zeros {
        fn lba_size(&self) -> u32 {
            512
        }
        fn capacity(&self) -> u64 {
            64
        }
        fn read(&self, _: u64, n: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
            out[..n as usize * 512].fill(0);
            Ok(())
        }
        fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), narf_block::BlockIoError> {
            Ok(())
        }
    }
    const SHARED: &str = "5f1c7a52-9d0e-4b7e-8c55-aa0c1b2d3e4f";
    const CARD_ONLY: &str = "5f1c7a52-9d0e-4b7e-8c55-aa0c1b2d3e50";
    let meta = |fs_uuid: &str, partuuid: &str| {
        Some(PartitionMetadata {
            fs_uuid: String::from(fs_uuid),
            partuuid: String::from(partuuid),
            partlabel: String::from("narf-root-copy"),
            ..Default::default()
        })
    };
    const REMOVABLE: [(&str, &str); 4] = [
        ("usb-msc93", "usb-msc93p1"),
        ("sdhci93", "sdhci93p1"),
        ("mmcblk93", "mmcblk93p1"),
        ("sd93", "sd93p1"),
    ];
    const BUILT_IN: [(&str, &str); 2] = [("emmc93", "emmc93p1"), ("rootcopy0", "rootcopy0p1")];
    const CARD: &str = "sdhci93p2";
    for (disk, partition) in REMOVABLE.into_iter().chain(BUILT_IN) {
        narf_block::register_block_device(disk, Arc::new(Zeros));
        let meta = meta(SHARED, SHARED);
        narf_block::register_partition_device(partition, disk, Arc::new(Zeros), meta);
    }
    let card_only = meta(CARD_ONLY, CARD_ONLY);
    narf_block::register_partition_device(CARD, "sdhci93", Arc::new(Zeros), card_only);

    let result = (|| {
        disk_policy::__set_policy_for_test(Some(DiskPolicy::All));
        let position = |devices: &[narf_block::RegisteredBlockDevice], name: &str| {
            devices
                .iter()
                .position(|entry| entry.name == name)
                .ok_or("test disk missing")
        };
        for selector in [
            RootSelector::ByFsUuid(String::from(SHARED)),
            RootSelector::ByPartUuid(SHARED.to_ascii_uppercase()),
            RootSelector::ByPartLabel(String::from("narf-root-copy")),
        ] {
            let devices = walk_order(Some(&selector));
            for (_, built_in) in BUILT_IN {
                let at = position(&devices, built_in)?;
                let over = passed_over(&devices[at], &devices, &selector);
                for (_, removable) in REMOVABLE {
                    if position(&devices, removable)? < at {
                        return Err("a removable copy came before a built-in disk");
                    }
                    if !over.contains(&removable) {
                        return Err("a removable copy was passed over without a word");
                    }
                }
                if BUILT_IN.iter().any(|(_, name)| over.contains(name)) {
                    return Err("a built-in disk was counted as removable");
                }
            }
            for (_, removable) in REMOVABLE {
                let at = position(&devices, removable)?;
                if !passed_over(&devices[at], &devices, &selector).is_empty() {
                    return Err("a removable root was reported as passed over");
                }
            }
        }
        let only = RootSelector::ByFsUuid(String::from(CARD_ONLY));
        let devices = walk_order(Some(&only));
        position(&devices, CARD)?;
        let built_in = position(&devices, BUILT_IN[1].1)?;
        if passed_over(&devices[built_in], &devices, &only) != [CARD] {
            return Err("disks without the identity were taken for copies");
        }
        let named = RootSelector::ByName(String::from("usb-msc93p1"));
        for selector in [None, Some(&named)] {
            let devices = walk_order(selector);
            if position(&devices, "usb-msc93p1")? > position(&devices, "rootcopy0p1")? {
                return Err("a walk without an identity left registration order");
            }
        }
        Ok(())
    })();
    disk_policy::__set_policy_for_test(None);
    narf_block::unregister_block_device(CARD);
    for (disk, partition) in REMOVABLE.into_iter().chain(BUILT_IN) {
        narf_block::unregister_block_device(partition);
        narf_block::unregister_block_device(disk);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/root_selector",
    smoke_root_mount_built_in_disk_before_removable_copy
);

// ── #3177 L1b: Mount mountpoint + parent id ─────────────────────────────
// Refs #3177. The mountpoint dentry and covering-mount id recorded on
// `Mount` at attach time, and the `mount_at_dentry` / `mount_by_id`
// lookups the pinned walk uses for follow-down / follow-up.
//
// The fixture is a fresh, empty mount namespace (`from_mounts(&[], None, None)`)
// so no boot-time mount can cover the test paths: the first attach in it
// is a genuine root attach (no mountpoint, no parent), and a second
// attach at the same path stacks exactly on the first — its mountpoint is
// the first mount's root dentry and its parent the first mount's id, with
// an empty relative part, so no dcache walk is needed and the expectation
// does not depend on cache warmth.

/// A stacked-mount fixture: `(namespace, parent_id, parent_root_dentry,
/// child_id, child_root_dentry)`.
type StackedMounts = (
    alloc::sync::Arc<crate::MountNamespace>,
    u64,
    alloc::sync::Arc<crate::Dentry>,
    u64,
    alloc::sync::Arc<crate::Dentry>,
);

/// Build a fresh, empty mount namespace with a MemFs at `/l1b-a` and a
/// second MemFs stacked on the same path. Returns `(namespace, parent_id,
/// parent_root_dentry, child_id, child_root_dentry)`. `None` on any setup
/// failure, so the smokes fail loudly instead of asserting on a half-built
/// fixture.
fn l1b_stacked_mounts() -> Option<StackedMounts> {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace};
    use alloc::sync::Arc;
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    let parent_fs: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("l1b-parent", &[]));
    ns.mount_arc(&auth, "/l1b-a", parent_fs).ok()?;
    let parent_id = ns.mount_id_at("/l1b-a")?;
    let parent_root = ns.resolve_absolute_with_root("/l1b-a", |_, root, _| root)?;
    let child_fs: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("l1b-child", &[]));
    ns.mount_arc(&auth, "/l1b-a", child_fs).ok()?;
    let child_id = ns.mount_id_at("/l1b-a")?;
    let child_root = ns.resolve_absolute_with_root("/l1b-a", |_, root, _| root)?;
    Some((ns, parent_id, parent_root, child_id, child_root))
}

fn smoke_mount_records_mountpoint_and_parent() -> TestResult {
    use alloc::sync::Arc;
    let Some((ns, parent_id, parent_root, child_id, _child_root)) = l1b_stacked_mounts() else {
        return TestResult::Fail("stacked-mount fixture failed to build");
    };
    if child_id == parent_id {
        return TestResult::Fail("stacked child reused the parent mount id");
    }
    // The first mount in an empty namespace is a root attach: no covering
    // mount, so no mountpoint and no parent.
    let Some(parent_link) = ns.mount_by_id(parent_id) else {
        return TestResult::Fail("mount_by_id missed the parent mount");
    };
    if parent_link.mountpoint.is_some() || parent_link.parent.is_some() {
        return TestResult::Fail("first mount in an empty namespace must record None/None");
    }
    // The stacked child grafts onto the parent mount's root dentry.
    let Some(child_link) = ns.mount_by_id(child_id) else {
        return TestResult::Fail("mount_by_id missed the child mount");
    };
    if child_link.parent != Some(parent_id) {
        return TestResult::Fail("child mount did not record the covering mount as parent");
    }
    if !child_link
        .mountpoint
        .as_ref()
        .is_some_and(|mp| Arc::ptr_eq(mp, &parent_root))
    {
        return TestResult::Fail("child mount did not record the parent root as mountpoint");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_mount_records_mountpoint_and_parent);

fn smoke_mount_initial_root_has_no_mountpoint_or_parent() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace};
    use alloc::sync::Arc;
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    let fs: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("l1b-root", &[]));
    if ns.mount_arc(&auth, "/", fs).is_err() {
        return TestResult::Fail("root mount failed");
    }
    let Some(id) = ns.mount_id_at("/") else {
        return TestResult::Fail("no mount id for the root mount");
    };
    let Some(link) = ns.mount_by_id(id) else {
        return TestResult::Fail("mount_by_id missed the root mount");
    };
    if link.mountpoint.is_some() || link.parent.is_some() {
        return TestResult::Fail("initial root mount must record None/None");
    }
    // Nothing is grafted at the root mount's own root dentry.
    let Some(root) = ns.resolve_absolute_with_root("/", |_, root, _| root) else {
        return TestResult::Fail("no root dentry for the root mount");
    };
    if ns.mount_at_dentry(&root).is_some() {
        return TestResult::Fail("mount_at_dentry found a mount at the root's own root");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_mount_initial_root_has_no_mountpoint_or_parent
);

fn smoke_mount_snapshot_preserves_mountpoint_and_remaps_parent() -> TestResult {
    use alloc::sync::Arc;
    let Some((ns, parent_id, parent_root, child_id, _child_root)) = l1b_stacked_mounts() else {
        return TestResult::Fail("stacked-mount fixture failed to build");
    };
    let snap = ns.snapshot();
    // The snapshot's topmost mount at `/l1b-a` is the child's copy: a
    // fresh id, the mountpoint dentry preserved, and the parent id
    // remapped to the covering mount's copy in the snapshot.
    let Some(copy_id) = snap.mount_id_at("/l1b-a") else {
        return TestResult::Fail("snapshot has no mount at /l1b-a");
    };
    if copy_id == child_id {
        return TestResult::Fail("snapshot reused the source mount id");
    }
    let Some(copy) = snap.mount_by_id(copy_id) else {
        return TestResult::Fail("mount_by_id missed the snapshot copy");
    };
    let Some(copy_parent) = copy.parent else {
        return TestResult::Fail("snapshot copy lost its parent");
    };
    if copy_parent == parent_id {
        return TestResult::Fail("snapshot copy kept the source namespace's parent id");
    }
    match snap.mount_by_id(copy_parent) {
        Some(parent_copy) if parent_copy.path == "/l1b-a" => {}
        _ => return TestResult::Fail("snapshot copy's parent is not the covering copy"),
    }
    if !copy
        .mountpoint
        .as_ref()
        .is_some_and(|mp| Arc::ptr_eq(mp, &parent_root))
    {
        return TestResult::Fail("snapshot copy did not preserve the mountpoint dentry");
    }
    // The follow-down lookup in the snapshot finds the copy by the same
    // mountpoint dentry.
    let Some(found) = snap.mount_at_dentry(&parent_root) else {
        return TestResult::Fail("mount_at_dentry missed the snapshot copy");
    };
    if found.id != copy_id {
        return TestResult::Fail("mount_at_dentry found the wrong mount in the snapshot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_mount_snapshot_preserves_mountpoint_and_remaps_parent
);

/// A namespace with a MemFs root holding the file `marker` and the
/// directory `dir`: `(namespace, root mount)`. Mounts made on it after
/// `dir` exists record `dir`'s dentry as their mountpoint, as `mount(2)`
/// does for an existing target.
fn pinned_walk_ns(
    name: &'static str,
) -> Option<(alloc::sync::Arc<crate::MountNamespace>, crate::MountLink)> {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace};
    use alloc::sync::Arc;
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    let root_fs: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds(name, &[("marker", b"")]));
    poll_once_resolve(root_fs.root().mkdir("dir"))?.ok()?;
    ns.mount_arc(&auth, "/", root_fs).ok()?;
    let root = ns.mount_by_id(ns.mount_id_at("/")?)?;
    Some((ns, root))
}

/// Walk `path` from `start` in `ns`, bounded at `root`.
fn pinned_walk(
    ns: &crate::MountNamespace,
    start: &crate::MountLink,
    start_dentry: alloc::sync::Arc<crate::Dentry>,
    root: &crate::MountLink,
    path: &str,
) -> Option<crate::PinnedWalk> {
    pinned_walk_scoped(
        ns,
        start,
        start_dentry,
        root,
        path,
        crate::PinnedScope::default(),
    )
}

/// [`pinned_walk`] under `scope`.
fn pinned_walk_scoped(
    ns: &crate::MountNamespace,
    start: &crate::MountLink,
    start_dentry: alloc::sync::Arc<crate::Dentry>,
    root: &crate::MountLink,
    path: &str,
    scope: crate::PinnedScope,
) -> Option<crate::PinnedWalk> {
    let start = crate::PinnedStart {
        dentry: start_dentry,
        mount: start.clone(),
    };
    let pinned_root = crate::PinnedStart {
        dentry: root.root.clone(),
        mount: root.clone(),
    };
    poll_once_resolve(crate::resolve_pinned_async(
        start,
        pinned_root,
        path,
        true,
        scope,
        ns,
        None,
    ))?
    .ok()
}

fn smoke_pinned_walk_follows_down_to_the_topmost_overmount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("overmount-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let lower: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("overmount-lower", &[]));
    let upper: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("overmount-upper", &[("upper", b"")]));
    if ns.mount_arc(&auth, "/dir", lower).is_err() || ns.mount_arc(&auth, "/dir", upper).is_err() {
        return TestResult::Fail("mounting the lower and upper filesystems failed");
    }
    let Some(upper_id) = ns.mount_id_at("/dir") else {
        return TestResult::Fail("no mount at /dir");
    };
    // Linux `follow_managed` repeats follow-down while the dentry it
    // reached is mounted on: the walk ends in the topmost mount. The
    // upper mount is grafted on the lower mount's root, so one hop
    // stopped in the lower one, where `upper` does not exist.
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "dir/upper") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != upper_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "upper")
    {
        return TestResult::Fail("the walk did not reach the topmost mount at /dir");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_follows_down_to_the_topmost_overmount
);

/// Bubblewrap stacks a temporary root over an already-mounted tmpfs and
/// pivots into it. The old tmpfs remains under put_old with its own files.
fn smoke_pinned_walk_pivot_preserves_the_covered_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, _)) = pinned_walk_ns("pivot-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let lower = Arc::new(MemFs::with_seeds("pivot-lower", &[("original", b"")]));
    let upper = Arc::new(MemFs::with_seeds("pivot-upper", &[]));
    if !matches!(
        poll_once_resolve(upper.root().mkdir("oldroot")),
        Some(Ok(_))
    ) || ns.mount_arc(&auth, "/dir", lower).is_err()
        || ns.mount_arc(&auth, "/dir", upper).is_err()
        || ns.attach_old_root("/", "/dir", "/dir/oldroot").is_err()
    {
        return TestResult::Fail("could not set up the pivot over a mounted directory");
    }
    let Some(root) = ns.mount_id_at("/dir").and_then(|id| ns.mount_by_id(id)) else {
        return TestResult::Fail("new root disappeared");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "oldroot/dir/original")
    else {
        return TestResult::Fail("walk into the old mount did not complete");
    };
    if ns.mount_id_at("/dir/oldroot/dir") != Some(walk.mount.id)
        || !matches!(walk.target, Some(PinnedTarget::Leaf { ref name, .. }) if name == "original")
    {
        return TestResult::Fail("old root's directory crossed into the new root's overmount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_pivot_preserves_the_covered_mount
);

fn smoke_pinned_walk_dotdot_from_a_mount_root_lands_beside_its_mountpoint() -> TestResult {
    use crate::{bootstrap_mount_authority, Dentry, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("dotdot-up-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("dotdot-up-sub", &[]));
    if ns.mount_arc(&auth, "/dir", sub).is_err() {
        return TestResult::Fail("mounting at /dir failed");
    }
    let Some(sub) = ns.mount_id_at("/dir").and_then(|id| ns.mount_by_id(id)) else {
        return TestResult::Fail("no mount at /dir");
    };
    // A walk that STARTS on the mount's root (a cwd there) has no chain
    // to pop: `..` follows up onto the dentry the mount is attached at —
    // its own `mnt_mountpoint`, in the covering mount — and climbs from
    // there (Linux `follow_dotdot`). The covering mount's mountpoint
    // (none, for the root mount) is not where `..` goes.
    let Some(walk) = pinned_walk(&ns, &sub, sub.root.clone(), &root, "../marker") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != root.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "marker")
        || Dentry::d_path(&walk.dir, &root.root).as_deref() != Some("/")
    {
        return TestResult::Fail("`..` from the mount root did not land beside its mountpoint");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_dotdot_from_a_mount_root_lands_beside_its_mountpoint
);

/// `RESOLVE_NO_XDEV` against a dirfd on a nested mount. Linux starts the
/// walk at the dirfd (`path_init`) and refuses any crossing after it; the
/// pinned walk descends the dirfd's own path from the root first, crossing
/// `/dir` and `/dir/inner` on the way. Those crossings are the dirfd's
/// path, not the caller's: measuring every crossing against the dirfd's
/// mount refused the first of them. Past the dirfd's mount, a crossing is
/// still refused.
fn smoke_pinned_walk_no_xdev_measures_from_a_nested_dirfd_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedScope, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("noxdev-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let outer: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("noxdev-outer", &[]));
    let inner: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("noxdev-inner", &[("f", b"")]));
    let below: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("noxdev-below", &[("g", b"")]));
    if poll_once_resolve(outer.root().mkdir("inner")).is_none()
        || poll_once_resolve(inner.root().mkdir("sub")).is_none()
    {
        return TestResult::Fail("making the mountpoints failed");
    }
    if ns.mount_arc(&auth, "/dir", outer).is_err()
        || ns.mount_arc(&auth, "/dir/inner", inner).is_err()
        || ns.mount_arc(&auth, "/dir/inner/sub", below).is_err()
    {
        return TestResult::Fail("mounting the nested filesystems failed");
    }
    let Some(inner_id) = ns.mount_id_at("/dir/inner") else {
        return TestResult::Fail("no mount at /dir/inner");
    };
    let scope = PinnedScope {
        no_xdev: true,
        xdev_mount: Some(inner_id),
        ..PinnedScope::default()
    };
    let on_dirfd_mount =
        pinned_walk_scoped(&ns, &root, root.root.clone(), &root, "dir/inner/f", scope);
    match on_dirfd_mount {
        Some(walk)
            if walk.error.is_none()
                && walk.mount.id == inner_id
                && matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "f") => {
        }
        _ => return TestResult::Fail("NO_XDEV refused a path on the dirfd's own mount"),
    }
    let past_it = pinned_walk_scoped(
        &ns,
        &root,
        root.root.clone(),
        &root,
        "dir/inner/sub/g",
        scope,
    );
    match past_it {
        Some(walk) if matches!(walk.error, Some(FsError::CrossDevice)) => {}
        _ => return TestResult::Fail("NO_XDEV let the walk leave the dirfd's mount"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_no_xdev_measures_from_a_nested_dirfd_mount
);

fn smoke_mount_at_dentry_lookup() -> TestResult {
    use crate::{Dentry, FsInstance, MemFs};
    use alloc::sync::Arc;
    let Some((ns, _parent_id, parent_root, child_id, child_root)) = l1b_stacked_mounts() else {
        return TestResult::Fail("stacked-mount fixture failed to build");
    };
    // Positive: the parent's root dentry is the child's mountpoint, and
    // the lookup returns the child's root dentry alongside its id.
    let Some(found) = ns.mount_at_dentry(&parent_root) else {
        return TestResult::Fail("mount_at_dentry missed the stacked child");
    };
    if found.id != child_id {
        return TestResult::Fail("mount_at_dentry found the wrong mount");
    }
    if !Arc::ptr_eq(&found.root, &child_root) {
        return TestResult::Fail("mount_at_dentry returned the wrong root dentry");
    }
    // Negative: the child's own root is no mount's mountpoint.
    if ns.mount_at_dentry(&child_root).is_some() {
        return TestResult::Fail("mount_at_dentry matched the child's own root");
    }
    // Negative: a dentry from a filesystem that is not mounted anywhere.
    let other: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("l1b-other", &[]));
    let other_root = Dentry::root(other.root());
    if ns.mount_at_dentry(&other_root).is_some() {
        return TestResult::Fail("mount_at_dentry matched an unmounted dentry");
    }
    // Negative: an id no mount carries.
    if ns.mount_by_id(u64::MAX).is_some() {
        return TestResult::Fail("mount_by_id matched an unknown id");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_mount_at_dentry_lookup);

// ── #3271: fresh mountpoints and the pinned walk ────────────────────────
// A mount made at a path the covering filesystem does not hold (the
// shape every fixture that mounts without first creating the target
// makes) records a synthesised placeholder mountpoint and the covering
// mount as parent, and the pinned walk crosses it by consulting the
// mount table — including over a negative dentry published before the
// attach. The placeholder is marked, so a namespace without the mount
// does not see it.

fn smoke_pinned_walk_crosses_fresh_mountpoint() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-sub", &[("file", b"")]));
    // `fresh` does not exist in the root filesystem.
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let Some(sub_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("no mount at /fresh");
    };
    let Some(link) = ns.mount_by_id(sub_id) else {
        return TestResult::Fail("mount_by_id missed the fresh mount");
    };
    if link.parent != Some(root.id) {
        return TestResult::Fail("fresh mount did not record the covering mount as parent");
    }
    if !link
        .mountpoint
        .as_ref()
        .is_some_and(|mp| mp.is_mountpoint_placeholder())
    {
        return TestResult::Fail("fresh mount did not record a placeholder mountpoint");
    }
    // Intermediate crossing into the mounted filesystem.
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh/file") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != sub_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the walk did not cross the fresh mountpoint");
    }
    // The mountpoint itself as the final component.
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh") else {
        return TestResult::Fail("the final-component walk did not complete");
    };
    if walk.mount.id != sub_id || !matches!(&walk.target, Some(PinnedTarget::Directory)) {
        return TestResult::Fail("the mountpoint itself did not resolve to the mount root");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_crosses_fresh_mountpoint
);

fn smoke_pinned_walk_negative_dentry_does_not_shadow_fresh_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-negative-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    // Walk the name before the mount exists: both the intermediate and
    // final shapes miss and publish a negative dentry for `fresh`.
    for path in ["fresh/file", "fresh"] {
        let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, path) else {
            return TestResult::Fail("the pre-mount walk did not complete");
        };
        if !matches!(walk.error, Some(FsError::NotFound)) {
            return TestResult::Fail("the pre-mount walk did not report NotFound");
        }
    }
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-negative-sub", &[("file", b"")]));
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let Some(sub_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("no mount at /fresh");
    };
    // The negative dentry must not shadow the mount, intermediate or
    // final — and a table-less walk of the covering filesystem, which
    // misses and tries to publish a negative over the placeholder,
    // must not re-poison it either.
    if crate::resolve_dentry(root.root.clone(), "fresh/file").is_ok() {
        return TestResult::Fail("a table-less walk saw through the placeholder");
    }
    for (path, leaf) in [("fresh/file", true), ("fresh", false)] {
        let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, path) else {
            return TestResult::Fail("the post-mount walk did not complete");
        };
        let target_ok = if leaf {
            matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
        } else {
            matches!(&walk.target, Some(PinnedTarget::Directory))
        };
        if walk.mount.id != sub_id || !target_ok {
            return TestResult::Fail("a negative dentry shadowed the fresh mount");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_negative_dentry_does_not_shadow_fresh_mount
);

fn smoke_pinned_walk_fresh_mountpoint_namespace_isolation() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-iso-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    // Snapshot BEFORE the fresh mount: the snapshot shares the root
    // filesystem and its dcache, but not the mount.
    let snap = ns.snapshot();
    let Some(snap_root) = snap.mount_id_at("/").and_then(|id| snap.mount_by_id(id)) else {
        return TestResult::Fail("snapshot has no root mount");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-iso-sub", &[("file", b"")]));
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let Some(sub_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("no mount at /fresh");
    };
    // The placeholder is in the shared dcache, but the snapshot's
    // table has no mount there: the name is absent for it.
    let Some(walk) = pinned_walk(
        &snap,
        &snap_root,
        snap_root.root.clone(),
        &snap_root,
        "fresh/file",
    ) else {
        return TestResult::Fail("the snapshot walk did not complete");
    };
    if !matches!(walk.error, Some(FsError::NotFound)) {
        return TestResult::Fail("the fresh mount leaked into the snapshot namespace");
    }
    // Creating the name in the shared covering filesystem (what a
    // mkdir in the snapshot does) invalidates the placeholder; the
    // owning namespace still crosses by its table, and the snapshot
    // now sees the real directory.
    let Some(root_dir) = root.root.directory() else {
        return TestResult::Fail("root mount has no directory");
    };
    match poll_once_resolve(root_dir.mkdir("fresh")) {
        Some(Ok(_)) => {}
        _ => return TestResult::Fail("creating the underlying directory failed"),
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh/file") else {
        return TestResult::Fail("the owning walk did not complete");
    };
    if walk.mount.id != sub_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the owning namespace stopped crossing after mkdir");
    }
    let Some(walk) = pinned_walk(
        &snap,
        &snap_root,
        snap_root.root.clone(),
        &snap_root,
        "fresh",
    ) else {
        return TestResult::Fail("the snapshot walk did not complete");
    };
    if walk.mount.id != snap_root.id || !matches!(&walk.target, Some(PinnedTarget::Directory)) {
        return TestResult::Fail("the snapshot did not see the real directory");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_fresh_mountpoint_namespace_isolation
);

fn smoke_pinned_walk_deep_fresh_mountpoint() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-deep-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-deep-sub", &[("file", b"")]));
    // Neither `a` nor `a/b` exists in the root filesystem.
    if ns.mount_arc(&auth, "/a/b/c", sub).is_err() {
        return TestResult::Fail("mounting at a deep fresh mountpoint failed");
    }
    let Some(sub_id) = ns.mount_id_at("/a/b/c") else {
        return TestResult::Fail("no mount at /a/b/c");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "a/b/c/file") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != sub_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the walk did not reach the deep fresh mount");
    }
    // An absent ancestor of the mount stands as a directory on the
    // covering mount (stat, a mkdir parent).
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "a/b") else {
        return TestResult::Fail("the ancestor walk did not complete");
    };
    if walk.mount.id != root.id || !matches!(&walk.target, Some(PinnedTarget::Directory)) {
        return TestResult::Fail("the absent ancestor did not stand as a directory");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_deep_fresh_mountpoint
);

fn smoke_pinned_walk_stacked_fresh_mounts_and_unmount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-stack-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let lower: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-stack-lower", &[("lower", b"")]));
    let upper: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-stack-upper", &[("upper", b"")]));
    if ns.mount_arc(&auth, "/fresh", lower).is_err()
        || ns.mount_arc(&auth, "/fresh", upper).is_err()
    {
        return TestResult::Fail("stacking fresh mounts failed");
    }
    let Some(upper_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("no mount at /fresh");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh/upper") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != upper_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "upper")
    {
        return TestResult::Fail("the walk did not reach the topmost fresh mount");
    }
    // Unmounting the top reveals the lower fresh mount.
    if ns.unmount("/fresh").is_err() {
        return TestResult::Fail("unmounting the top fresh mount failed");
    }
    let Some(lower_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("the lower fresh mount vanished");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh/lower") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != lower_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "lower")
    {
        return TestResult::Fail("the walk did not reach the revealed fresh mount");
    }
    // Unmounting the last one removes the placeholder: the name is
    // absent again, not a fake empty directory.
    if ns.unmount("/fresh").is_err() {
        return TestResult::Fail("unmounting the last fresh mount failed");
    }
    for path in ["fresh/lower", "fresh"] {
        let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, path) else {
            return TestResult::Fail("the post-unmount walk did not complete");
        };
        if !matches!(walk.error, Some(FsError::NotFound)) {
            return TestResult::Fail("the placeholder outlived the last fresh mount");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_stacked_fresh_mounts_and_unmount
);

fn smoke_pinned_walk_dotdot_and_no_xdev_at_fresh_mountpoint() -> TestResult {
    use crate::{
        bootstrap_mount_authority, Dentry, FsError, FsInstance, MemFs, PinnedScope, PinnedTarget,
    };
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-dotdot-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-dotdot-sub", &[]));
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let Some(sub) = ns.mount_id_at("/fresh").and_then(|id| ns.mount_by_id(id)) else {
        return TestResult::Fail("no mount at /fresh");
    };
    // `..` from the fresh mount's root lands beside its mountpoint.
    let Some(walk) = pinned_walk(&ns, &sub, sub.root.clone(), &root, "../marker") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != root.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "marker")
        || Dentry::d_path(&walk.dir, &root.root).as_deref() != Some("/")
    {
        return TestResult::Fail("`..` from a fresh mount root did not land beside it");
    }
    // NO_XDEV refuses the fresh crossing like any other.
    let scope = PinnedScope {
        no_xdev: true,
        xdev_mount: Some(root.id),
        ..PinnedScope::default()
    };
    let Some(walk) = pinned_walk_scoped(&ns, &root, root.root.clone(), &root, "fresh", scope)
    else {
        return TestResult::Fail("the NO_XDEV walk did not complete");
    };
    if !matches!(walk.error, Some(FsError::CrossDevice)) {
        return TestResult::Fail("NO_XDEV let the walk cross a fresh mountpoint");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_dotdot_and_no_xdev_at_fresh_mountpoint
);

fn smoke_pinned_walk_moved_fresh_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-move-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-move-sub", &[("file", b"")]));
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let Some(sub_id) = ns.mount_id_at("/fresh") else {
        return TestResult::Fail("no mount at /fresh");
    };
    // Move fresh -> fresh: the target name does not exist either.
    if ns.move_mount("/fresh", "/moved").is_err() {
        return TestResult::Fail("moving the fresh mount failed");
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "moved/file") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != sub_id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the walk did not reach the moved fresh mount");
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "fresh/file") else {
        return TestResult::Fail("the source walk did not complete");
    };
    if !matches!(walk.error, Some(FsError::NotFound)) {
        return TestResult::Fail("the moved mount still answered at its source");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_moved_fresh_mount
);

fn smoke_pinned_walk_snapshot_of_fresh_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-snap-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let sub: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-snap-sub", &[("file", b"")]));
    if ns.mount_arc(&auth, "/fresh", sub).is_err() {
        return TestResult::Fail("mounting at a fresh mountpoint failed");
    }
    let snap = ns.snapshot();
    let Some(snap_root) = snap.mount_id_at("/").and_then(|id| snap.mount_by_id(id)) else {
        return TestResult::Fail("snapshot has no root mount");
    };
    let Some(snap_sub) = snap
        .mount_id_at("/fresh")
        .and_then(|id| snap.mount_by_id(id))
    else {
        return TestResult::Fail("snapshot has no mount at /fresh");
    };
    if snap_sub.parent != Some(snap_root.id) {
        return TestResult::Fail("snapshot fresh mount's parent is not the snapshot root");
    }
    let Some(walk) = pinned_walk(
        &snap,
        &snap_root,
        snap_root.root.clone(),
        &snap_root,
        "fresh/file",
    ) else {
        return TestResult::Fail("the snapshot walk did not complete");
    };
    if walk.mount.id != snap_sub.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the snapshot walk did not cross the fresh mountpoint");
    }
    // `..` from the snapshot copy's root lands beside the mountpoint
    // in the snapshot.
    let Some(walk) = pinned_walk(
        &snap,
        &snap_sub,
        snap_sub.root.clone(),
        &snap_root,
        "../marker",
    ) else {
        return TestResult::Fail("the snapshot `..` walk did not complete");
    };
    if walk.mount.id != snap_root.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "marker")
    {
        return TestResult::Fail("snapshot `..` did not land beside the fresh mountpoint");
    }
    let _ = root;
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_snapshot_of_fresh_mount
);

fn smoke_pinned_walk_fresh_file_bind_mount() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, PinnedTarget};
    let Some((ns, root)) = pinned_walk_ns("fresh-filebind-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    // Bind the root's `marker` file onto a name that does not exist.
    if ns.bind_mount(&auth, "/marker", "/freshfile").is_err() {
        return TestResult::Fail("binding a file onto a fresh name failed");
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "freshfile") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != root.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "freshfile")
    {
        return TestResult::Fail("the fresh file bind did not classify as a leaf");
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "freshfile/x") else {
        return TestResult::Fail("the intermediate walk did not complete");
    };
    if !matches!(walk.error, Some(FsError::NotFound)) {
        return TestResult::Fail("the walk descended into a file mount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_fresh_file_bind_mount
);

fn smoke_pinned_walk_covered_fresh_mount_stays_covered() -> TestResult {
    use crate::{bootstrap_mount_authority, FsError, FsInstance, MemFs, PinnedTarget};
    use alloc::sync::Arc;
    let Some((ns, root)) = pinned_walk_ns("fresh-covered-root") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let deep: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-covered-deep", &[("file", b"")]));
    let upper: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("fresh-covered-upper", &[]));
    if ns.mount_arc(&auth, "/a/b", deep).is_err() {
        return TestResult::Fail("mounting the deep fresh mount failed");
    }
    // Overmount the ancestor: the deep mount is covered and must not
    // be reached through the overmount by path equality.
    if ns.mount_arc_on_top(&auth, "/a", upper, 0, None).is_err() {
        return TestResult::Fail("overmounting the ancestor failed");
    }
    let Some(upper_id) = ns.mount_id_at("/a") else {
        return TestResult::Fail("no mount at /a");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "a") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != upper_id || !matches!(&walk.target, Some(PinnedTarget::Directory)) {
        return TestResult::Fail("the walk did not reach the overmount");
    }
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "a/b/file") else {
        return TestResult::Fail("the covered walk did not complete");
    };
    if !matches!(walk.error, Some(FsError::NotFound)) {
        return TestResult::Fail("the walk crossed into a covered fresh mount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_covered_fresh_mount_stays_covered
);

fn smoke_pinned_walk_mount_attached_before_covering_root() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace, PinnedTarget};
    use alloc::sync::Arc;
    // Boot assembly order: /dev before /, so the /dev mount records
    // no mountpoint, and a parent only once the root is there.
    let ns = MountNamespace::from_mounts(&[], None, None);
    let auth = bootstrap_mount_authority();
    let dev: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-orphan-dev", &[("file", b"")]));
    if ns.mount_arc(&auth, "/dev", dev).is_err() {
        return TestResult::Fail("mounting /dev first failed");
    }
    let root_fs: Arc<dyn FsInstance> =
        Arc::new(MemFs::with_seeds("fresh-orphan-root", &[("marker", b"")]));
    if ns.mount_arc(&auth, "/", root_fs).is_err() {
        return TestResult::Fail("mounting the root second failed");
    }
    let Some(root) = ns.mount_id_at("/").and_then(|id| ns.mount_by_id(id)) else {
        return TestResult::Fail("no root mount");
    };
    let Some(dev) = ns.mount_id_at("/dev").and_then(|id| ns.mount_by_id(id)) else {
        return TestResult::Fail("no mount at /dev");
    };
    let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "dev/file") else {
        return TestResult::Fail("the walk did not complete");
    };
    if walk.mount.id != dev.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "file")
    {
        return TestResult::Fail("the walk did not cross into the orphan mount");
    }
    let Some(walk) = pinned_walk(&ns, &dev, dev.root.clone(), &root, "../marker") else {
        return TestResult::Fail("the `..` walk did not complete");
    };
    if walk.mount.id != root.id
        || !matches!(&walk.target, Some(PinnedTarget::Leaf { name, .. }) if name == "marker")
    {
        return TestResult::Fail("`..` from the orphan mount did not land beside it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_mount_attached_before_covering_root
);

/// A directory of a disk or network filesystem: it answers no synchronous
/// lookup, and says so.
struct DiskDir {
    inner: alloc::sync::Arc<dyn crate::DirOps>,
    /// Whether the dcache holds its entries, as those of a disk filesystem; a
    /// network filesystem makes a new handle for each lookup.
    cached: bool,
}
impl crate::DirOps for DiskDir {
    fn ino(&self) -> u64 {
        self.inner.ino()
    }
    fn rcu_walkable(&self) -> bool {
        self.cached
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        if self.cached {
            self.inner.dcache_identity()
        } else {
            (core::ptr::from_ref(self).addr(), 0, 0)
        }
    }
    fn lookup(&self, _name: &str) -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
        None
    }
    fn lookup_dir(&self, _name: &str) -> Option<alloc::sync::Arc<dyn crate::DirOps>> {
        None
    }
    fn try_lookup(
        &self,
        _name: &str,
    ) -> Result<alloc::sync::Arc<dyn crate::FileOps>, crate::FsError> {
        Err(crate::FsError::Unsupported)
    }
    fn try_lookup_dir(
        &self,
        _name: &str,
    ) -> Result<alloc::sync::Arc<dyn crate::DirOps>, crate::FsError> {
        Err(crate::FsError::Unsupported)
    }
    fn iter<'a>(&'a self) -> alloc::boxed::Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        alloc::boxed::Box::new(core::iter::empty())
    }
    fn lookup_async<'a>(
        &'a self,
        name: &'a str,
    ) -> crate::FsFuture<'a, alloc::sync::Arc<dyn crate::FileOps>> {
        self.inner.lookup_async(name)
    }
    fn lookup_dir_async<'a>(
        &'a self,
        name: &'a str,
    ) -> crate::FsFuture<'a, alloc::sync::Arc<dyn crate::DirOps>> {
        alloc::boxed::Box::pin(async move {
            let inner = match self.inner.lookup_dir_async(name).await {
                // What several filesystems say of a name that is no directory.
                Err(crate::FsError::NotFound) if self.inner.lookup(name).is_some() => {
                    return Err(crate::FsError::InvalidPath);
                }
                found => found?,
            };
            let cached = self.cached;
            Ok(alloc::sync::Arc::new(DiskDir { inner, cached })
                as alloc::sync::Arc<dyn crate::DirOps>)
        })
    }
}

struct DiskFs {
    inner: crate::MemFs,
    cached: bool,
}
impl crate::FsInstance for DiskFs {
    fn root(&self) -> alloc::sync::Arc<dyn crate::DirOps> {
        alloc::sync::Arc::new(DiskDir {
            inner: crate::FsInstance::root(&self.inner),
            cached: self.cached,
        })
    }
    fn name(&self) -> &str {
        "disk"
    }
}

/// The way up from a mount leads through the filesystem it is on, also when that
/// answers no synchronous lookup: from `/dev`, mounted before a root on a disk
/// was, and from mounts on a file and below a directory of that root.
fn smoke_mounts_on_a_disk_root_can_be_left() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace, PinnedTarget};
    use alloc::sync::Arc;
    for cached in [true, false] {
        let ns = MountNamespace::from_mounts(&[], None, None);
        let auth = bootstrap_mount_authority();
        let disk = MemFs::with_seeds("disk-root", &[("file", b"")]);
        let Some(Ok(sub)) = poll_once_resolve(disk.root().mkdir("sub")) else {
            return TestResult::Fail("mkdir failed");
        };
        let disk = Arc::new(DiskFs {
            inner: disk,
            cached,
        });
        // The kernel's own mounts, which go beneath those made before.
        let table = ns.store();
        let memfs = |name| Arc::new(MemFs::with_seeds(name, &[])) as Arc<dyn FsInstance>;
        if table.mount_arc(&auth, "/dev", memfs("disk-dev")).is_err()
            || table.mount_arc(&auth, "/", disk).is_err()
            || table.mount_arc(&auth, "/file", memfs("disk-file")).is_err()
            || table
                .mount_arc(&auth, "/sub/deep", memfs("disk-deep"))
                .is_err()
        {
            return TestResult::Fail("mounting failed");
        }
        let mount_at = |path| ns.mount_id_at(path).and_then(|id| ns.mount_by_id(id));
        let Some(root) = mount_at("/") else {
            return TestResult::Fail("no root mount");
        };
        let ways = [("/dev", None), ("/file", None), ("/sub/deep", Some(&sub))];
        for (path, between) in ways {
            let Some(mount) = mount_at(path).filter(|mount| mount.path == path) else {
                return TestResult::Fail("a mount is not there");
            };
            let walk = crate::ancestors_async(mount.root.clone(), mount.clone(), &*ns);
            let Some(Ok(above)) = poll_once_resolve(walk) else {
                return TestResult::Fail("no way up from a mount on a disk root");
            };
            let [first, middle @ .., last] = above.as_slice() else {
                return TestResult::Fail("the way up ended on the mount itself");
            };
            if first.1.id != mount.id || last.1.id != root.id || !Arc::ptr_eq(&last.0, &root.root) {
                return TestResult::Fail("the way up does not end at the root");
            }
            // Without the mountpoint itself, which the mount hides.
            let middle = middle
                .iter()
                .map(|(dir, _)| dir.directory().map(|dir| dir.ino()));
            if !middle.eq(between.map(|dir| Some(dir.ino()))) {
                return TestResult::Fail("wrong directories on the way up");
            }
        }

        let Some(dev) = mount_at("/dev") else {
            return TestResult::Fail("no mount at /dev");
        };
        let Some(walk) = pinned_walk(&ns, &dev, dev.root.clone(), &root, "../sub") else {
            return TestResult::Fail("the walk did not complete");
        };
        if walk.mount.id != root.id || !matches!(walk.target, Some(PinnedTarget::Directory)) {
            return TestResult::Fail(".. from /dev did not lead into the root filesystem");
        }
        // A name that the filesystem does have is no placeholder afterwards.
        let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, "sub/none") else {
            return TestResult::Fail("the walk back did not complete");
        };
        let reached = walk.dir.directory().map(|dir| dir.ino());
        if reached != Some(sub.ino()) || walk.dir.is_mountpoint_placeholder() {
            return TestResult::Fail("a directory of the disk was replaced by a placeholder");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_mounts_on_a_disk_root_can_be_left
);

/// `..` stops at the root of the task (`path_equal(&nd->path, &nd->root)`), also
/// where the filesystem gives each walk another dentry for that directory: from
/// a directory below it, and from the root of a mount below it.
fn smoke_dotdot_stops_at_a_root_with_another_dentry() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace, PinnedStart};
    use alloc::sync::Arc;
    for cached in [true, false] {
        let ns = MountNamespace::from_mounts(&[], None, None);
        let auth = bootstrap_mount_authority();
        let disk = MemFs::with_seeds("jail-disk", &[]);
        let Some(Ok(jail)) = poll_once_resolve(disk.root().mkdir("jail")) else {
            return TestResult::Fail("mkdir failed");
        };
        let Some(Ok(_)) = poll_once_resolve(jail.mkdir("dir")) else {
            return TestResult::Fail("mkdir failed");
        };
        let disk = Arc::new(DiskFs {
            inner: disk,
            cached,
        });
        let deep: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds("jail-deep", &[]));
        let table = ns.store();
        if table.mount_arc(&auth, "/", disk).is_err()
            || table.mount_arc(&auth, "/jail/dir/deep", deep).is_err()
        {
            return TestResult::Fail("mounting failed");
        }
        let mount_at = |path| ns.mount_id_at(path).and_then(|id| ns.mount_by_id(id));
        let (Some(root), Some(deep)) = (mount_at("/"), mount_at("/jail/dir/deep")) else {
            return TestResult::Fail("a mount is not there");
        };
        let from_top = |path| {
            pinned_walk(&ns, &root, root.root.clone(), &root, path)
                .filter(|walk| walk.remaining.is_empty())
                .map(|walk| PinnedStart {
                    dentry: walk.dir,
                    mount: walk.mount,
                })
        };
        let (Some(pin), Some(dir)) = (from_top("jail"), from_top("jail/dir")) else {
            return TestResult::Fail("a directory was not found");
        };
        if cached {
            // For want of room, or because the name changed for a while.
            let Some(top) = root.root.directory() else {
                return TestResult::Fail("the root is no directory");
            };
            drop(crate::pathwalk::begin_path_mutation(&*top, &["jail"]));
        }
        let deep = PinnedStart {
            dentry: deep.root.clone(),
            mount: deep,
        };
        for (start, path) in [
            (&dir, ".."),
            (&dir, "../.."),
            (&deep, "../.."),
            (&deep, "../../.."),
            (&deep, "../../../dir/../.."),
        ] {
            let walk = crate::resolve_pinned_async(
                start.clone(),
                pin.clone(),
                path,
                true,
                crate::PinnedScope::default(),
                &*ns,
                None,
            );
            let Some(Ok(walk)) = poll_once_resolve(walk) else {
                return TestResult::Fail("the walk did not complete");
            };
            let reached = walk.dir.directory().map(|dir| dir.ino());
            if walk.mount.id != root.id || reached != Some(jail.ino()) {
                return TestResult::Fail(".. did not stop at the root of the task");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_dotdot_stops_at_a_root_with_another_dentry
);

/// The root that a pivot put in the place of the namespace's is the root of the
/// namespace, and no `..` leads out of it, also not for a task whose own root is
/// further down.
fn smoke_dotdot_ends_at_the_root_of_the_namespace() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedStart};
    use alloc::sync::Arc;
    let Some((ns, _)) = pinned_walk_ns("ns-root-old") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    if ns.store().namespace_root() != "/" {
        return TestResult::Fail("the root of a new namespace is not at /");
    }
    let new = Arc::new(MemFs::with_seeds("ns-root-new", &[]));
    let auth = bootstrap_mount_authority();
    if ["old", "sub"]
        .iter()
        .any(|dir| !matches!(poll_once_resolve(new.root().mkdir(dir)), Some(Ok(_))))
        || ns.mount_arc(&auth, "/dir", new).is_err()
        || ns.attach_old_root("/", "/dir", "/dir/old").is_err()
        || ns.unmount_tree("/dir/old").is_err()
    {
        return TestResult::Fail("could not pivot");
    }
    // A copy of the namespace has the copy of its root.
    for ns in [&ns, &ns.snapshot()] {
        let Some(root) = ns.store().namespace_root_mount() else {
            return TestResult::Fail("nothing is mounted at the root of the namespace");
        };
        if root.path != "/dir" || ns.mount_id_at("/dir") != Some(root.id) {
            return TestResult::Fail("the new root is not the root of the namespace");
        }
        let Some(sub) = pinned_walk(ns, &root, root.root.clone(), &root, "sub") else {
            return TestResult::Fail("the walk down did not complete");
        };
        let start = PinnedStart {
            dentry: root.root.clone(),
            mount: root.clone(),
        };
        let bound = PinnedStart {
            dentry: sub.dir,
            mount: sub.mount,
        };
        for path in ["..", "../..", "old/../../..", "../../marker", "../dir"] {
            let walk = crate::resolve_pinned_async(
                start.clone(),
                bound.clone(),
                path,
                true,
                crate::PinnedScope::default(),
                &**ns,
                None,
            );
            let Some(Ok(walk)) = poll_once_resolve(walk) else {
                return TestResult::Fail("the walk up did not complete");
            };
            if walk.mount.id != root.id || !Arc::ptr_eq(&walk.dir, &root.root) {
                return TestResult::Fail(".. led out of the root of the namespace");
            }
        }
        let way = crate::ancestors_async(root.root.clone(), root.clone(), &**ns);
        if !matches!(poll_once_resolve(way), Some(Ok(way)) if way.len() == 1) {
            return TestResult::Fail("there is something above the root of the namespace");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_dotdot_ends_at_the_root_of_the_namespace
);

/// `step_into` after a `..`: where something is mounted on the directory, the
/// walk goes on to that. So a root that was moved over the old one stays the
/// root for everybody.
fn smoke_dotdot_goes_on_to_what_is_mounted_there() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, PinnedStart};
    use alloc::sync::Arc;
    let Some((ns, lower)) = pinned_walk_ns("dotdot-lower") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let upper = Arc::new(MemFs::with_seeds("dotdot-upper", &[]));
    let auth = bootstrap_mount_authority();
    if !matches!(poll_once_resolve(upper.root().mkdir("sub")), Some(Ok(_)))
        || ns.mount_arc(&auth, "/dir", upper).is_err()
        || ns.move_mount("/dir", "/").is_err()
    {
        return TestResult::Fail("could not move a mount over the root");
    }
    let Some(upper) = (ns.store().namespace_root_mount()).filter(|top| top.id != lower.id) else {
        return TestResult::Fail("the moved mount is not on top at the root");
    };
    let Some(sub) = pinned_walk(&ns, &upper, upper.root.clone(), &upper, "sub") else {
        return TestResult::Fail("the walk down did not complete");
    };
    let bound = PinnedStart {
        dentry: sub.dir,
        mount: sub.mount,
    };
    let covered = PinnedStart {
        dentry: lower.root.clone(),
        mount: lower,
    };
    let top = PinnedStart {
        dentry: upper.root.clone(),
        mount: upper.clone(),
    };
    for (start, bound, path) in [
        (&top, &bound, ".."),
        (&top, &bound, "../../.."),
        (&covered, &covered, "dir/.."),
        (&covered, &covered, ".."),
        (&covered, &covered, "../.."),
    ] {
        let walk = crate::resolve_pinned_async(
            start.clone(),
            bound.clone(),
            path,
            true,
            crate::PinnedScope::default(),
            &*ns,
            None,
        );
        let Some(Ok(walk)) = poll_once_resolve(walk) else {
            return TestResult::Fail("the walk up did not complete");
        };
        if walk.mount.id != upper.id || !Arc::ptr_eq(&walk.dir, &upper.root) {
            return TestResult::Fail(".. ended below what is mounted on the directory");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_dotdot_goes_on_to_what_is_mounted_there
);

/// The root that a pivot left is still the end for who stands in it or comes
/// through it, also the one of the first process.
fn smoke_dotdot_ends_at_a_root_that_was_left() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs};
    use alloc::sync::Arc;
    let Some((ns, bottom)) = pinned_walk_ns("left-bottom") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let first = Arc::new(MemFs::with_seeds("left-first", &[]));
    let second = Arc::new(MemFs::with_seeds("left-second", &[]));
    if !matches!(poll_once_resolve(first.root().mkdir("next")), Some(Ok(_)))
        || !matches!(poll_once_resolve(second.root().mkdir("old")), Some(Ok(_)))
        || ns.mount_arc(&auth, "/dir", first).is_err()
    {
        return TestResult::Fail("could not mount the first root");
    }
    ns.store().leave_outside("/dir");
    let Some(first) = ns.store().namespace_root_mount() else {
        return TestResult::Fail("the first root is not the root of the namespace");
    };
    if ns.mount_arc(&auth, "/dir/next", second).is_err()
        || ns
            .attach_old_root("/dir", "/dir/next", "/dir/next/old")
            .is_err()
        || ns.unmount_tree("/dir/next/old").is_err()
    {
        return TestResult::Fail("could not pivot");
    }
    let Some(root) = ns.store().namespace_root_mount() else {
        return TestResult::Fail("the new root is not the root of the namespace");
    };
    for (start, path) in [(&first, ".."), (&first, "../.."), (&bottom, "dir/..")] {
        let Some(walk) = pinned_walk(&ns, start, start.root.clone(), &root, path) else {
            return TestResult::Fail("the walk up did not complete");
        };
        if walk.mount.id != first.id || !Arc::ptr_eq(&walk.dir, &first.root) {
            return TestResult::Fail(".. led out of a root that a pivot left");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_dotdot_ends_at_a_root_that_was_left
);

/// `attach_mnt(root_mnt, ..)`: the old root goes to `put_old` with what is on it.
/// What it was moved over is not on it.
fn smoke_pivot_leaves_what_the_old_root_covers() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs};
    use alloc::sync::Arc;
    let Some((ns, _)) = pinned_walk_ns("covers-bottom") else {
        return TestResult::Fail("fixture namespace failed to build");
    };
    let auth = bootstrap_mount_authority();
    let covered = Arc::new(MemFs::with_seeds("covers-covered", &[]));
    let over = Arc::new(MemFs::with_seeds("covers-over", &[]));
    let next = Arc::new(MemFs::with_seeds("covers-next", &[]));
    if ["dir", "next"]
        .iter()
        .any(|dir| !matches!(poll_once_resolve(over.root().mkdir(dir)), Some(Ok(_))))
        || !matches!(poll_once_resolve(next.root().mkdir("old")), Some(Ok(_)))
        || ns.mount_arc(&auth, "/dir", covered).is_err()
        || ns.mount_arc(&auth, "/up", over).is_err()
        || ns.move_mount("/up", "/").is_err()
    {
        return TestResult::Fail("could not move a mount over the root");
    }
    if ns.child_mounts("/").iter().any(|(name, _)| name == "dir") {
        return TestResult::Fail("a directory lists a mount that is covered");
    }
    if ns.mount_arc(&auth, "/next", next).is_err()
        || ns.attach_old_root("/", "/next", "/next/old").is_err()
    {
        return TestResult::Fail("could not pivot from a root moved over another");
    }
    if ns.list().iter().any(|path| path == "/next/old/dir") {
        return TestResult::Fail("the old root brought along what it covers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pivot_leaves_what_the_old_root_covers
);

/// The kernel mounts `/tmp` and the like before the root. A mount on top of one
/// of those is found by a walk, and led out of, whether or not the root has a
/// directory there.
fn smoke_pinned_walk_mount_stacked_on_one_made_before_the_root() -> TestResult {
    use crate::{bootstrap_mount_authority, FsInstance, MemFs, MountNamespace};
    use alloc::sync::Arc;
    for with_dirs in [false, true] {
        let ns = MountNamespace::from_mounts(&[], None, None);
        let auth = bootstrap_mount_authority();
        let disk = MemFs::with_seeds("stack-root", &[("marker", b"")]);
        if with_dirs {
            let Some(Ok(_)) = poll_once_resolve(disk.root().mkdir("tmp")) else {
                return TestResult::Fail("mkdir failed");
            };
        }
        let table = ns.store();
        let memfs = |name| Arc::new(MemFs::with_seeds(name, &[])) as Arc<dyn FsInstance>;
        if table
            .mount_arc(&auth, "/tmp", memfs("stack-first"))
            .is_err()
            || table
                .mount_arc(&auth, "/mnt/boot", memfs("stack-boot"))
                .is_err()
            || table.mount_arc(&auth, "/", Arc::new(disk)).is_err()
            || table.mount_arc(&auth, "/mnt", memfs("stack-mnt")).is_err()
            || table
                .mount_arc(&auth, "/tmp", memfs("stack-second"))
                .is_err()
        {
            return TestResult::Fail("mounting failed");
        }
        let mount_at = |path| ns.mount_id_at(path).and_then(|id| ns.mount_by_id(id));
        let Some(root) = mount_at("/") else {
            return TestResult::Fail("no root mount");
        };
        for (path, missing, up) in [
            ("/tmp", "tmp/missing", "../marker"),
            ("/mnt/boot", "mnt/boot/missing", "../../marker"),
        ] {
            let Some(mount) = mount_at(path).filter(|mount| mount.path == path) else {
                return TestResult::Fail("a mount is not there");
            };
            let Some(walk) = pinned_walk(&ns, &root, root.root.clone(), &root, missing) else {
                return TestResult::Fail("the walk down did not complete");
            };
            if walk.mount.id != mount.id || walk.remaining != ["missing"] {
                return TestResult::Fail("the walk did not reach the mount on top");
            }
            let Some(walk) = pinned_walk(&ns, &mount, mount.root.clone(), &root, up) else {
                return TestResult::Fail("the walk up did not complete");
            };
            if walk.mount.id != root.id || !walk.remaining.is_empty() {
                return TestResult::Fail("the walk up did not reach the root");
            }
            let way = crate::ancestors_async(mount.root.clone(), mount, &*ns);
            let Some(Ok(above)) = poll_once_resolve(way) else {
                return TestResult::Fail("no way up from the mount");
            };
            if above.last().is_none_or(|(_, on)| on.id != root.id) {
                return TestResult::Fail("the way up does not end at the root");
            }
        }

        // They outlive the mount that was slid in beneath them.
        let Some(second) = mount_at("/tmp") else {
            return TestResult::Fail("no mount at /tmp");
        };
        if table.mount_arc(&auth, "/", memfs("stack-over")).is_err() || ns.unmount("/").is_err() {
            return TestResult::Fail("mounting another root for a while failed");
        }
        let walk = pinned_walk(&ns, &root, root.root.clone(), &root, "tmp/missing");
        if walk.is_none_or(|walk| walk.mount.id != second.id) {
            return TestResult::Fail("the mount on top was lost with the other root");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pinned_walk",
    smoke_pinned_walk_mount_stacked_on_one_made_before_the_root
);

// Fd-install primitive (`IoctlContext::reserve_fd` +
// `ReservedFd::install`, the `get_unused_fd_flags`/`fd_install`/
// `put_unused_fd` trio), exercised in the `KVM_CREATE_VM` shape:
// reserve first so `EMFILE` precedes creation, create the object,
// install it `O_RDWR | O_CLOEXEC`. The model context implements only
// `reserve_fd`, so the one-step `install_file_flags` default
// composition is what runs. The real table is `userspace/src/fd.rs`;
// this pins the trait contract a bridge driver codes against.
fn smoke_ioctl_reserve_fd_create_vm_shape() -> TestResult {
    use crate::{
        FileOps, FsError, FsFuture, IoctlContext, ReservedFd, Stat, INSTALL_O_ACCMODE,
        INSTALL_O_RDWR,
    };
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use narf_lib::sync::IrqSafeSpinLock;

    struct VmFile;
    impl FileOps for VmFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::InvalidData) })
        }
        fn write<'a>(&'a self, _o: u64, _b: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::InvalidData) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: crate::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn anon_name(&self) -> Option<&'static str> {
            Some("kvm-vm")
        }
    }

    #[derive(Default)]
    struct Table {
        // (cloexec, status_flags) per installed descriptor.
        slots: Vec<Option<(bool, u32)>>,
        reserved: Vec<bool>,
        limit: usize,
        created: usize,
    }
    struct Model {
        table: Arc<IrqSafeSpinLock<Table>>,
    }
    struct ModelReservation {
        table: Arc<IrqSafeSpinLock<Table>>,
        fd: usize,
        cloexec: bool,
        active: bool,
    }
    impl core::fmt::Debug for ModelReservation {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ModelReservation")
                .field("fd", &self.fd)
                .finish_non_exhaustive()
        }
    }
    impl ReservedFd for ModelReservation {
        fn fd(&self) -> i32 {
            self.fd as i32
        }
        fn install(
            mut self: Box<Self>,
            _file: Arc<dyn FileOps>,
            status_flags: u32,
        ) -> Result<i32, FsError> {
            crate::validate_install_status_flags(status_flags)?;
            let mut table = self.table.lock();
            if table.slots.get(self.fd).is_some_and(Option::is_some) {
                return Err(FsError::TooManyOpenFiles);
            }
            while table.slots.len() <= self.fd {
                table.slots.push(None);
            }
            table.slots[self.fd] = Some((self.cloexec, status_flags));
            table.reserved[self.fd] = false;
            self.active = false;
            Ok(self.fd as i32)
        }
    }
    impl Drop for ModelReservation {
        fn drop(&mut self) {
            if self.active {
                self.table.lock().reserved[self.fd] = false;
            }
        }
    }
    impl IoctlContext for Model {
        fn read(&self, _: u64, _: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Err(FsError::BadAddress)
        }
        fn nonblocking(&self) -> bool {
            false
        }
        fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn ReservedFd>, FsError> {
            let mut table = self.table.lock();
            let fd = (0..table.limit)
                .find(|&fd| {
                    table.slots.get(fd).is_none_or(Option::is_none)
                        && !table.reserved.get(fd).copied().unwrap_or(false)
                })
                .ok_or(FsError::TooManyOpenFiles)?;
            while table.reserved.len() <= fd {
                table.reserved.push(false);
            }
            table.reserved[fd] = true;
            Ok(Box::new(ModelReservation {
                table: self.table.clone(),
                fd,
                cloexec,
                active: true,
            }))
        }
    }

    // stdio occupies 0..=2; the limit leaves exactly one descriptor.
    let table = Arc::new(IrqSafeSpinLock::new(Table {
        slots: alloc::vec![Some((false, 0)), Some((false, 0)), Some((false, 0))],
        reserved: Vec::new(),
        limit: 4,
        created: 0,
    }));
    let ctx = Model {
        table: table.clone(),
    };

    // CREATE_VM shape: reserve, create, install O_RDWR|O_CLOEXEC.
    let create_vm = |ctx: &Model| -> Result<i32, FsError> {
        let reservation = ctx.reserve_fd(true)?;
        ctx.table.lock().created += 1;
        reservation.install(Arc::new(VmFile), INSTALL_O_RDWR)
    };
    if create_vm(&ctx) != Ok(3) {
        return TestResult::Fail("CREATE_VM shape did not install at lowest free fd 3");
    }
    {
        let table = table.lock();
        if table.slots[3] != Some((true, INSTALL_O_RDWR)) || table.created != 1 {
            return TestResult::Fail("installed VM fd lost cloexec/O_RDWR");
        }
    }
    // Table full: EMFILE, and reserve-first means no VM was created
    // behind the failed ioctl (no orphan to roll back).
    if create_vm(&ctx) != Err(FsError::TooManyOpenFiles) {
        return TestResult::Fail("full table was not EMFILE");
    }
    if table.lock().created != 1 {
        return TestResult::Fail("EMFILE created an orphan VM");
    }
    // One-step form agrees, and invalid status flags are EINVAL
    // before any number is consumed: O_PATH and access mode 3.
    table.lock().limit = 6;
    if ctx.install_file_flags(Arc::new(VmFile), true, 0o10000000) != Err(FsError::InvalidData)
        || ctx.install_file_flags(Arc::new(VmFile), true, INSTALL_O_ACCMODE)
            != Err(FsError::InvalidData)
    {
        return TestResult::Fail("invalid install status flags were not EINVAL");
    }
    if ctx.install_file_flags(Arc::new(VmFile), false, INSTALL_O_RDWR) != Ok(4) {
        return TestResult::Fail("install_file_flags did not reuse lowest free fd 4");
    }
    // Rollback: a dropped reservation (put_unused_fd) releases its
    // number for lowest-free reuse.
    let reservation = match ctx.reserve_fd(true) {
        Ok(reservation) => reservation,
        Err(_) => return TestResult::Fail("reserve after install failed"),
    };
    if reservation.fd() != 5 {
        return TestResult::Fail("reservation was not lowest free fd 5");
    }
    drop(reservation);
    match ctx.reserve_fd(true) {
        Ok(reservation) if reservation.fd() == 5 => {}
        _ => return TestResult::Fail("put_unused_fd did not release fd 5 for reuse"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fd-install",
    smoke_ioctl_reserve_fd_create_vm_shape
);
