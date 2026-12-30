// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! File-bind/clone regression reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! fs/namespace.c::clone_mnt/__do_loopback. Synthetic NARF filesystems
//! exercise retained file-root identity; no Linux C or hardware is used.
//! Coherent lookup fixtures also follow include/linux/path.h::path and
//! fs/namei.c::path_get at that HEAD: a retained inode and mount identity
//! remain paired when a later attachment covers the same pathname.
//!
//! End-to-end filesystem mount → traverse → read → unmount smokes.
//!
//! ## Scope
//!
//! These smokes walk the **full VFS path** that per-FS unit tests do not:
//!
//!   synthesised image → `Initramfs` / `MemFs` (`FsInstance`) →
//!   `VfsRegistry::mount` → `resolve` / `enumerate` →
//!   `FileOps::read` → `FileOps::stat` → `VfsRegistry::unmount` →
//!   re-resolve → `FsError::NotFound`
//!
//! The per-FS drivers (ext2/ext4, exfat, fat, iso9660, minix, udf, 9p)
//! each have their own on-disk-parser unit smokes in
//! `drivers/fs/*/src/tests.rs`. Those smokes test the FS-specific
//! byte-layout decoding. The smokes here test the **VFS plumbing** —
//! mount table locking, path resolution, enumerate, stat, and unmount
//! bookkeeping — using `Initramfs` (CPIO newc, already in this crate)
//! and `MemFs` as the backing `FsInstance`.
//!
//! Adding the per-FS driver crates as `[dependencies]` of
//! `narf-filesystem` would introduce a circular dependency (every FS
//! driver crate lists `narf-filesystem` as a dependency). The VFS
//! coverage matrix comment at the bottom of this file records which
//! FS types are covered at the VFS layer versus the parser layer.
//!
//! ## Image synthesis
//!
//! All images are built inline in Rust using `build_cpio_archive` below.
//! No binary fixtures are committed. To regenerate an equivalent
//! external image for manual inspection:
//!
//!   # Flat archive with "hello.txt":
//!   echo -n "hello from narf" | cpio -o -H newc > flat.cpio
//!   # Nested: dir1/dir2/nested.txt
//!   install -D /dev/stdin dir1/dir2/nested.txt <<< "nested content"
//!   find dir1 | cpio -o -H newc > nested.cpio
//!
//! ## Smoke inventory
//!
//!   1. `smoke_vfs_mount_read_unmount`        — mount → resolve → read → unmount → NotFound
//!   2. `smoke_vfs_dir_listing`               — mount → enumerate root → expected entries
//!   3. `smoke_vfs_nested_dir_traverse`       — mount → traverse dir1/dir2 → read nested.txt
//!   4. `smoke_vfs_bad_superblock`            — MemFs with junk content returns expected behaviour
//!   5. `smoke_vfs_iso_shaped_readonly`       — read-only FS via Initramfs; write returns ReadOnly
//!   6. `smoke_vfs_writable_fs`               — MemFs as writable FS: create + read back
//!   7. `smoke_vfs_fat_shaped_flat_read`      — flat CPIO image with FAT-like single level
//!   8. `smoke_vfs_multi_mount`               — two mounts; unmount one; other still live
//!   9. `smoke_vfs_busy_on_dup_mountpoint`    — double mount on same path → FsError::Busy
//!  10. `smoke_vfs_stat_size_and_mode`        — stat reports correct size + FileType::File
//!  11. `smoke_mount_pin_hooks_pin_and_release` — mount pins the FS/disk owner; unmount releases it
//!
//! GPL-2.0-or-later — NARF is GPL-2.0-or-later as of 2026-05-20.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use crate::{
    bootstrap_mount_authority, registry, resolve, DirOps, FileType, FsError, FsInstance, Initramfs,
    MemFs,
};

static MOUNT_CHANGE_HOOK_HITS: AtomicUsize = AtomicUsize::new(0);

fn count_mount_change() {
    MOUNT_CHANGE_HOOK_HITS.fetch_add(1, Ordering::Relaxed);
}

fn ignore_mount_change() {}

// ── poll_once helper ──────────────────────────────────────────────────
//
// The VFS `FileOps::read` returns a `Pin<Box<dyn Future>>`. For
// Initramfs / MemFs the future is always immediately ready (no real
// I/O), so `poll_once` completes synchronously. Tests that need the
// real async scheduler use `narf_scheduler::spawn` + `run_until_empty`
// as in `filesystem/src/tests.rs`.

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

// ── CPIO newc builder ─────────────────────────────────────────────────
//
// CPIO newc (magic "070701") on-wire format per the CPIO specification
// (also documented in Linux `Documentation/driver-api/early-userspace/
// buffer-format.rst`):
//
//   [110-byte fixed header][namesize bytes including NUL][pad to 4B]
//   [filesize bytes][pad to 4B]
//   ...
//   sentinel entry "TRAILER!!!" with filesize=0.
//
// Each header field is 8 ASCII hex digits. The 13 fields (at byte
// offsets from the start of the header, after the 6-byte magic) are:
//   0:  c_ino        6:  c_mtime    12: c_rdevmajor
//   1:  c_mode       7:  c_filesize 13: c_rdevminor
//   2:  c_uid        8:  c_devmajor 14: c_namesize
//   3:  c_gid        9:  c_devminor 15: c_check  (namesize at idx 13)
//   4:  c_nlink      10: unused
//   5:  (spare)
//
// Reference: Linux `Documentation/driver-api/early-userspace/
// buffer-format.rst`, section "newc format".

/// Write an 8-digit ASCII-hex field into `out` at `pos`.
fn write_hex8(out: &mut Vec<u8>, v: u32) {
    let s = alloc::format!("{:08X}", v);
    out.extend_from_slice(s.as_bytes());
}

/// Pad `out` to the next 4-byte boundary.
fn pad4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// One file entry for `build_cpio_archive`.
struct CpioEntry<'a> {
    /// Archive path, e.g. `"hello.txt"` or `"dir1/dir2/nested.txt"`.
    name: &'a str,
    /// `0o100644` for regular files; `0o040755` for directories.
    mode: u32,
    /// File content (empty for directory entries).
    data: &'a [u8],
}

/// Build a valid CPIO newc archive from a list of `CpioEntry` records.
/// The archive is self-contained and can be parsed by `Initramfs::from_cpio`.
///
/// Inode numbers are assigned sequentially starting from 1. mtime is
/// set to 0x64 (=100 decimal) for all entries, giving a stable, easily
/// checkable value.
fn build_cpio_archive(entries: &[CpioEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();

    for (i, e) in entries.iter().enumerate() {
        let ino = (i + 1) as u32;
        let name_bytes = e.name.as_bytes();
        let namesize = name_bytes.len() + 1; // +1 for the NUL terminator

        // Magic.
        out.extend_from_slice(b"070701");
        // c_ino
        write_hex8(&mut out, ino);
        // c_mode
        write_hex8(&mut out, e.mode);
        // c_uid
        write_hex8(&mut out, 0);
        // c_gid
        write_hex8(&mut out, 0);
        // c_nlink
        write_hex8(&mut out, 1);
        // c_mtime
        write_hex8(&mut out, 0x64);
        // c_filesize
        write_hex8(&mut out, e.data.len() as u32);
        // c_devmajor
        write_hex8(&mut out, 0);
        // c_devminor
        write_hex8(&mut out, 0);
        // c_rdevmajor
        write_hex8(&mut out, 0);
        // c_rdevminor
        write_hex8(&mut out, 0);
        // c_namesize
        write_hex8(&mut out, namesize as u32);
        // c_check (reserved, always 0)
        write_hex8(&mut out, 0);

        // Name bytes + NUL.
        out.extend_from_slice(name_bytes);
        out.push(0);
        pad4(&mut out);

        // File data.
        out.extend_from_slice(e.data);
        pad4(&mut out);
    }

    // TRAILER!!! sentinel.
    // CPIO newc header has 13 fields after the magic:
    //   1:  c_ino       2:  c_mode     3:  c_uid      4:  c_gid
    //   5:  c_nlink     6:  c_mtime    7:  c_filesize  8:  c_devmajor
    //   9:  c_devminor  10: c_rdevmajor 11: c_rdevminor
    //   12: c_namesize  13: c_check
    // Write fields 1–11 as zero, then the real namesize, then check.
    let trailer = b"TRAILER!!!";
    let namesize = trailer.len() + 1;
    out.extend_from_slice(b"070701");
    for _ in 0..11 {
        write_hex8(&mut out, 0);
    }
    write_hex8(&mut out, namesize as u32);
    // c_check
    write_hex8(&mut out, 0);
    out.extend_from_slice(trailer);
    out.push(0);
    pad4(&mut out);

    out
}

/// Parse a dynamically-built CPIO archive and return an `Initramfs`.
/// The archive is leaked to `'static` so the Initramfs can borrow it.
/// Each test that calls this mints a new leak — acceptable in a
/// single-run test harness where the process terminates afterward.
fn make_initramfs(name: &'static str, entries: &[CpioEntry<'_>]) -> Option<Initramfs> {
    let archive: Vec<u8> = build_cpio_archive(entries);
    // Leak to 'static — necessary because Initramfs::from_cpio requires
    // `&'static [u8]`. The test harness runs in a single boot-smoke
    // invocation so the leaked bytes are reclaimed on process exit.
    let leaked: &'static [u8] = Vec::leak(archive);
    Initramfs::from_cpio(name, leaked).ok()
}

// ── Smoke 1: mount + read + unmount → NotFound ────────────────────────
//
// 1. Build a CPIO archive with one file "hello.txt" → "hello from narf".
// 2. Wrap in Initramfs; mount on "/fme1".
// 3. resolve("hello.txt") → FileOps; read → verify content.
// 4. unmount; resolve → NotFound (no mount covers the path).
//
// This is the canonical end-to-end path. All other smokes assume this
// path works and focus on a specific slice of functionality.

// ── Mount-held module references ────────────────────────────────────
//
// Linux `fs/super.c:875` / `fs/filesystems.c:388` / `block/bdev.c:994`:
// a mount pins the module owning its filesystem or its block device.
// The hooks are stubs here (this crate cannot depend on the modules
// crate); the modules crate installs the real ones at boot and covers
// the end-to-end refusal in its own e2e smoke.

static STUB_PINNED_OWNER: AtomicUsize = AtomicUsize::new(0);
static STUB_UNPINNED_OWNER: AtomicUsize = AtomicUsize::new(0);

fn stub_resolve_disk_owner(devname: &str) -> Option<u64> {
    if devname == "/dev/stub_disk" {
        Some(7)
    } else {
        None
    }
}

fn stub_pin(owner: u64) -> bool {
    STUB_PINNED_OWNER.store(owner as usize, Ordering::Release);
    true
}

fn stub_unpin(owner: u64) {
    STUB_UNPINNED_OWNER.store(owner as usize, Ordering::Release);
}

/// `FsInstance` wrapper reporting a module owner, standing in for a
/// module filesystem (G13) until one exists.
struct OwnerFs {
    inner: MemFs,
    owner: u64,
}

impl FsInstance for OwnerFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.inner.root()
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn owner_module(&self) -> Option<u64> {
        Some(self.owner)
    }
}

fn smoke_mount_pin_hooks_pin_and_release() -> TestResult {
    let result = smoke_mount_pin_hooks_pin_and_release_inner();
    crate::__reset_module_mount_pin_hooks_for_test();
    result
}

fn smoke_mount_pin_hooks_pin_and_release_inner() -> TestResult {
    crate::set_module_mount_pin_hooks(stub_resolve_disk_owner, stub_pin, stub_unpin);
    STUB_PINNED_OWNER.store(0, Ordering::Release);
    STUB_UNPINNED_OWNER.store(0, Ordering::Release);

    let auth = bootstrap_mount_authority();

    // Disk-owner half: the mount source resolves to module 7.
    let handle = match registry().mount_arc_with_source(
        &auth,
        "/fme-pin-disk",
        TcbArc::new(MemFs::new("pin-disk-fs")),
        0,
        Some("/dev/stub_disk"),
    ) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount over stub disk failed"),
    };
    if STUB_PINNED_OWNER.load(Ordering::Acquire) != 7 {
        return TestResult::Fail("mount did not pin the disk owner");
    }
    if registry().unmount(&handle, "/fme-pin-disk").is_err() {
        return TestResult::Fail("unmount of stub-disk mount failed");
    }
    if STUB_UNPINNED_OWNER.load(Ordering::Acquire) != 7 {
        return TestResult::Fail("unmount did not release the disk owner");
    }

    // Filesystem-owner half: the instance reports module 9.
    let handle = match registry().mount(
        &auth,
        "/fme-pin-fs",
        OwnerFs {
            inner: MemFs::new("pin-owner-fs"),
            owner: 9,
        },
    ) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount of owner FS failed"),
    };
    if STUB_PINNED_OWNER.load(Ordering::Acquire) != 9 {
        return TestResult::Fail("mount did not pin the FS owner");
    }
    if registry().unmount(&handle, "/fme-pin-fs").is_err() {
        return TestResult::Fail("unmount of owner FS failed");
    }
    if STUB_UNPINNED_OWNER.load(Ordering::Acquire) != 9 {
        return TestResult::Fail("unmount did not release the FS owner");
    }

    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_mount_pin_hooks_pin_and_release
);

fn smoke_vfs_mount_read_unmount() -> TestResult {
    const CONTENT: &[u8] = b"hello from narf";
    const PATH: &str = "/fme1";

    let fs = match make_initramfs(
        "fme1",
        &[CpioEntry {
            name: "hello.txt",
            mode: 0o100644,
            data: CONTENT,
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    // Resolve and read.
    let file = match registry().with_mount(PATH, |fs| resolve(fs.root(), "hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("resolve hello.txt failed"),
    };

    let mut buf = vec![0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read failed"),
    };
    if n != CONTENT.len() || &buf[..n] != CONTENT {
        return TestResult::Fail("read content mismatch");
    }

    // Unmount.
    if registry().unmount(&handle, PATH).is_err() {
        return TestResult::Fail("unmount failed");
    }

    // After unmount, with_mount returns None (no matching path).
    if registry().with_mount(PATH, |_| ()).is_some() {
        return TestResult::Fail("mount still visible after unmount");
    }

    // After unmount the `/fme1` mount is gone. A covering `/` mount
    // (installed during boot) may still match the path, but resolving
    // the fme1 file through the root FS must fail — only a successful
    // resolve would mean the unmounted FS is still live.
    let post = registry().resolve_absolute(PATH, |fs, rel| resolve(fs.root(), rel));
    if matches!(post, Some(Ok(_))) {
        return TestResult::Fail("resolve_absolute found path after unmount");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_mount_read_unmount);

/// `registry().mount_overlay()`: a writable overlay mounted OVER a populated
/// directory must (1) still expose the lower layer's files through full path
/// resolution — the fix for the empty-tmpfs-overmount that hid the distro user's
/// ~/.config and black-screened the Plasma session — and (2) accept writes into
/// the tmpfs upper, visible through the same path. The existing OverlayFs unit
/// smokes call `overlay.root()` directly; this exercises the registry-mount +
/// resolve_absolute (topmost-mount) path the runtime actually uses.
fn smoke_vfs_mount_overlay_lower_visible_and_writable() -> TestResult {
    use crate::TmpFs;
    use alloc::format;
    const BASE: &str = "/ovmnt";

    // Lower: a populated dir standing in for a read-only home's ~/.config.
    let lower = MemFs::with_seeds("ovmnt-lower", &[("kdeglobals", b"REAL-CONFIG")]);
    let lower_root = lower.root();
    lower_root.set_dir_mode(0o700);
    lower_root.set_dir_owners(1000, 1000);
    let lower_file = match lower_root.lookup("kdeglobals") {
        Some(file) => file,
        None => return TestResult::Fail("lower metadata setup could not find seeded file"),
    };
    if !matches!(poll_once(lower_file.set_owners(1000, 1000)), Some(Ok(())))
        || !matches!(poll_once(lower_file.set_perms(0o640)), Some(Ok(())))
    {
        return TestResult::Fail("lower metadata setup failed");
    }
    let auth = bootstrap_mount_authority();
    let base_handle = match registry().mount(&auth, BASE, lower) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount base failed"),
    };

    // Overlay a fresh writable tmpfs upper over the populated dir.
    let upper = match TmpFs::from_options("mode=0700", 1000, 1000) {
        Ok(fs) => fs,
        Err(_) => return TestResult::Fail("tmpfs upper build failed"),
    };
    let ov_handle = match registry().mount_overlay(&auth, BASE, "ovmnt-ov", upper) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount_overlay failed"),
    };

    // (1) The lower file resolves through the overmounted overlay (topmost).
    let f = match registry().resolve_absolute(&format!("{BASE}/kdeglobals"), |fs, rel| {
        resolve(fs.root(), rel)
    }) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lower file hidden by the overlay (regression)"),
    };
    if f.owners() != (1000, 1000) || f.stat().mode.perms != 0o640 {
        return TestResult::Fail("overlay lost lower file ownership or mode metadata");
    }
    let overlay_root = match registry().with_mount(BASE, |fs| fs.root()) {
        Some(root) => root,
        None => return TestResult::Fail("overlay root disappeared before metadata check"),
    };
    if overlay_root.dir_owners() != (1000, 1000) || overlay_root.dir_mode() != 0o700 {
        return TestResult::Fail("overlay mount root lost ownership or mode metadata");
    }
    let mut buf = vec![0u8; 32];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"REAL-CONFIG" => {}
        _ => return TestResult::Fail("lower read-through content mismatch"),
    }

    // (2) A file created through the mount lands in the tmpfs upper (it is NOT in
    //     the lower seed) and is visible via the same path — proving resolution
    //     goes through the overlay and writes are accepted.
    let created = registry().with_mount(BASE, |fs| poll_once(fs.root().create("onlyupper")));
    match created {
        Some(Some(Ok(nf))) => match poll_once(nf.write(0, b"UP")) {
            Some(Ok(2)) => {}
            _ => return TestResult::Fail("write to overlay-created file failed"),
        },
        _ => return TestResult::Fail("create through overlay failed"),
    }
    if !matches!(
        registry().resolve_absolute(&format!("{BASE}/onlyupper"), |fs, rel| resolve(
            fs.root(),
            rel
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("upper-written file not visible through the overlay");
    }

    let _ = registry().unmount(&ov_handle, BASE);
    let _ = registry().unmount(&base_handle, BASE);
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_mount_overlay_lower_visible_and_writable
);

/// Mount stacking (Linux overmount): a mount onto an already-occupied path
/// succeeds and shadows the one below; resolution sees the topmost; unmount
/// pops it and reveals the mount underneath. systemd's ProtectHostname= binds
/// a read-only /proc/sys/kernel/domainname over the live one — rejecting the
/// overmount with EBUSY broke service namespace setup (226/EXIT_NAMESPACE).
fn smoke_registry_overmount_stacks() -> TestResult {
    let auth = bootstrap_mount_authority();
    const PATH: &str = "/fme-stack";

    // Bottom mount is visible.
    let h1 = match registry().mount(&auth, PATH, MemFs::new("stack-bottom")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("bottom mount failed"),
    };
    let id_bottom = registry().mount_id_at(PATH);
    if registry().resolve_absolute(PATH, |fs, _| fs.name() == "stack-bottom") != Some(true) {
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("bottom mount not visible");
    }

    // Overmount onto the SAME path must succeed (stacking), not EBUSY.
    let h2 = match registry().mount(&auth, PATH, MemFs::new("stack-top")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&h1, PATH);
            return TestResult::Fail("overmount rejected — registry lacks stacking");
        }
    };
    // Topmost is now visible, with a distinct mount id.
    let id_top = registry().mount_id_at(PATH);
    let top_visible = registry().resolve_absolute(PATH, |fs, _| fs.name() == "stack-top");
    if top_visible != Some(true) {
        let _ = registry().unmount(&h2, PATH);
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("top of stack not visible after overmount");
    }
    if id_top.is_none() || id_top == id_bottom {
        let _ = registry().unmount(&h2, PATH);
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("stacked mounts must have distinct mount ids");
    }

    // Pop the top: the bottom mount is revealed again (both fs identity and id).
    if registry().unmount(&h2, PATH).is_err() {
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("unmount top of stack failed");
    }
    if registry().resolve_absolute(PATH, |fs, _| fs.name() == "stack-bottom") != Some(true) {
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("popping top did not reveal the lower mount");
    }
    if registry().mount_id_at(PATH) != id_bottom {
        let _ = registry().unmount(&h1, PATH);
        return TestResult::Fail("revealed mount is not the original bottom");
    }

    // Popping the last mount leaves the path unmounted.
    if registry().unmount(&h1, PATH).is_err() {
        return TestResult::Fail("unmount bottom failed");
    }
    if registry().with_mount(PATH, |_| ()).is_some() {
        return TestResult::Fail("path still mounted after popping the whole stack");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_registry_overmount_stacks);

/// A pathname lookup must not re-read mount identity after running the caller:
/// an overmount during that callback can change the visible attachment. Both
/// registry and namespace APIs must retain the original FS/root/identity tuple.
fn smoke_mount_lookup_identity_survives_callback_overmount() -> TestResult {
    const BASE: &str = "/fme-lookup-identity";
    const FILE: &str = "/fme-lookup-identity/image";
    let auth = bootstrap_mount_authority();
    let fs = MemFs::with_seeds("identity-bottom", &[("image", b"old-image")]);
    let old_file = match fs.root().lookup("image") {
        Some(file) => file,
        None => return TestResult::Fail("seeded image missing"),
    };
    let bottom = match registry().mount(&auth, BASE, fs) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("identity bottom mount failed"),
    };
    let result = (|| {
        let ns = crate::MountNamespace::snapshot_global();
        let old_id = registry()
            .mount_id_at(BASE)
            .ok_or("bottom mount has no identity")?;
        let ns_old_id = ns
            .mount_id_at(BASE)
            .ok_or("namespace bottom mount has no identity")?;
        let mut top = None;
        let selected =
            registry().resolve_absolute_with_root_identity(FILE, |fs, root, rel, identity| {
                top = registry()
                    .mount(&auth, BASE, MemFs::new("identity-registry-top"))
                    .ok();
                let inode = crate::resolve_dentry(root, rel).ok();
                fs.name() == "identity-bottom"
                    && rel == "image"
                    && identity == (old_id, false)
                    && inode.is_some_and(|file| file.ino() == old_file.ino())
            });
        let registry_replaced =
            registry().resolve_absolute_with_root_identity(BASE, |fs, _, rel, identity| {
                fs.name() == "identity-registry-top"
                    && rel.is_empty()
                    && identity.0 != old_id
                    && identity.1
            }) == Some(true);
        let registry_unmounted = top
            .as_ref()
            .is_some_and(|handle| registry().unmount(handle, BASE).is_ok());
        if selected != Some(true) || !registry_replaced || !registry_unmounted {
            return Err("registry inode and mount identity changed during callback");
        }
        let selected = ns.resolve_absolute_with_root_identity(FILE, |fs, root, rel, identity| {
            let mounted = ns
                .mount_arc(
                    &auth,
                    BASE,
                    TcbArc::new(MemFs::new("identity-namespace-top")),
                )
                .is_ok();
            let inode = crate::resolve_dentry(root, rel).ok();
            mounted
                && fs.name() == "identity-bottom"
                && rel == "image"
                && identity == (ns_old_id, false)
                && inode.is_some_and(|file| file.ino() == old_file.ino())
        });
        let namespace_replaced =
            ns.resolve_absolute_with_root_identity(BASE, |fs, _, rel, identity| {
                fs.name() == "identity-namespace-top"
                    && rel.is_empty()
                    && identity.0 != ns_old_id
                    && identity.1
            }) == Some(true);
        if selected != Some(true) || !namespace_replaced {
            return Err("namespace inode and mount identity changed during callback");
        }
        Ok(())
    })();
    let unmounted = registry().unmount(&bottom, BASE).is_ok();
    match result {
        Ok(()) if unmounted => TestResult::Pass,
        Ok(()) => TestResult::Fail("identity bottom cleanup failed"),
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_mount_lookup_identity_survives_callback_overmount
);

/// A deep (3-layer) stack pops strictly LIFO: each unmount reveals exactly the
/// layer beneath, in reverse mount order.
fn smoke_registry_overmount_deep_lifo() -> TestResult {
    let auth = bootstrap_mount_authority();
    const PATH: &str = "/fme-deep";

    let hb = match registry().mount(&auth, PATH, MemFs::new("deep-bottom")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("bottom mount failed"),
    };
    let hm = match registry().mount(&auth, PATH, MemFs::new("deep-middle")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&hb, PATH);
            return TestResult::Fail("middle overmount failed");
        }
    };
    let ht = match registry().mount(&auth, PATH, MemFs::new("deep-top")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&hm, PATH);
            let _ = registry().unmount(&hb, PATH);
            return TestResult::Fail("top overmount failed");
        }
    };

    let visible = |want: &str| {
        registry().resolve_absolute(PATH, |fs, _| if fs.name() == want { 1u8 } else { 0 })
            == Some(1)
    };

    let mut fail: Option<&'static str> = None;
    if !visible("deep-top") {
        fail = Some("top of a 3-deep stack not visible");
    }
    if fail.is_none() && registry().unmount(&ht, PATH).is_err() {
        fail = Some("pop top failed");
    }
    if fail.is_none() && !visible("deep-middle") {
        fail = Some("pop top must reveal the middle mount");
    }
    if fail.is_none() && registry().unmount(&hm, PATH).is_err() {
        fail = Some("pop middle failed");
    }
    if fail.is_none() && !visible("deep-bottom") {
        fail = Some("pop middle must reveal the bottom mount");
    }
    // Always drain to keep the global registry clean for later tests.
    let _ = registry().unmount(&ht, PATH);
    let _ = registry().unmount(&hm, PATH);
    let _ = registry().unmount(&hb, PATH);
    match fail {
        Some(m) => TestResult::Fail(m),
        None => TestResult::Pass,
    }
}
kernel_test_in!("filesystem/e2e/mount", smoke_registry_overmount_deep_lifo);

/// A same-path stack coexists with a DEEPER nested mount: longest-prefix
/// resolution still selects the nested mount for paths under it, while the
/// stack's topmost wins for paths at the stacked level.
fn smoke_registry_stack_under_nested_mount() -> TestResult {
    let auth = bootstrap_mount_authority();
    const BASE: &str = "/nst";
    const SUB: &str = "/nst/sub";

    let hb = match registry().mount(&auth, BASE, MemFs::new("nst-bottom")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("base bottom mount failed"),
    };
    let ht = match registry().mount(&auth, BASE, MemFs::new("nst-top")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&hb, BASE);
            return TestResult::Fail("base overmount failed");
        }
    };
    let hs = match registry().mount(&auth, SUB, MemFs::new("nst-sub")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&ht, BASE);
            let _ = registry().unmount(&hb, BASE);
            return TestResult::Fail("nested mount failed");
        }
    };

    // A path at the stacked level resolves to the stack's TOP.
    let at_base =
        registry().resolve_absolute("/nst/x", |fs, _| fs.name() == "nst-top") == Some(true);
    // A path under the deeper mount resolves to the NESTED fs (longest prefix
    // beats the stack), not to either /nst layer.
    let at_sub =
        registry().resolve_absolute("/nst/sub/y", |fs, _| fs.name() == "nst-sub") == Some(true);

    let _ = registry().unmount(&hs, SUB);
    let _ = registry().unmount(&ht, BASE);
    let _ = registry().unmount(&hb, BASE);

    if at_base && at_sub {
        TestResult::Pass
    } else {
        TestResult::Fail("longest-prefix must beat a same-path stack for deeper mounts")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_registry_stack_under_nested_mount
);

/// A mount-table change wakes blocked poll/epoll waiters after advancing the
/// mountinfo generation. systemd relies on that wake to drain libmount before
/// it reaps a successful mount(8) child; polling the generation alone is too
/// late because SIGCHLD may otherwise win the event-loop race.
fn smoke_global_mount_change_fires_wake_hook() -> TestResult {
    const PATH: &str = "/mount-change-wake";
    let auth = bootstrap_mount_authority();
    MOUNT_CHANGE_HOOK_HITS.store(0, Ordering::Relaxed);
    crate::install_mount_change_hook(count_mount_change);

    let handle = match registry().mount(&auth, PATH, MemFs::new("mount-change-wake")) {
        Ok(handle) => handle,
        Err(_) => {
            crate::install_mount_change_hook(ignore_mount_change);
            return TestResult::Fail("mount change setup failed");
        }
    };
    let woke_after_mount = MOUNT_CHANGE_HOOK_HITS.load(Ordering::Acquire) == 1;
    let unmounted = registry().unmount(&handle, PATH).is_ok();
    crate::install_mount_change_hook(ignore_mount_change);

    if woke_after_mount && unmounted {
        TestResult::Pass
    } else {
        TestResult::Fail("a successful global mount must fire exactly one wake hook")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_global_mount_change_fires_wake_hook
);

static MOUNTINFO_WAKES: AtomicUsize = AtomicUsize::new(0);
fn mountinfo_counting_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable};
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {
        MOUNTINFO_WAKES.fetch_add(1, Ordering::SeqCst);
    }
    unsafe fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, drop);
    // SAFETY: the vtable functions never dereference the null data pointer.
    unsafe { core::task::Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

/// `mounts_poll`: a `/proc/<pid>/mountinfo` poller (GLib's mount monitor,
/// libmount) sleeps on the namespace's poll wait queue, and a mount-table
/// change wakes it. The file used to have no wait queue at all, so every
/// GLib program's main-loop poll carried a 10 ms rescan timer for it.
fn smoke_mountinfo_poller_woken_by_mount_change() -> TestResult {
    use crate::FileOps;
    const PATH: &str = "/mountinfo-wait-wake";
    let auth = bootstrap_mount_authority();
    let file =
        crate::procfs::pid_ext::PidExtFile::new(1, crate::procfs::pid_ext::PidExtField::Mountinfo);
    let waker = mountinfo_counting_waker();
    MOUNTINFO_WAKES.store(0, Ordering::SeqCst);
    let interest = crate::POLL_PRI | crate::POLL_ERR;
    let armed = file.arm_readiness(0x6d01, interest, &waker);
    let persistent = file.arm_readiness_persistent((1 << 63) | 0x6d02, interest, &waker);
    let mounted = registry()
        .mount(&auth, PATH, MemFs::new("mountinfo-wait-wake"))
        .ok();
    let after_mount = MOUNTINFO_WAKES.load(Ordering::SeqCst);
    let unmounted = mounted
        .as_ref()
        .is_some_and(|handle| registry().unmount(handle, PATH).is_ok());
    let after_unmount = MOUNTINFO_WAKES.load(Ordering::SeqCst);
    file.disarm_readiness(0x6d01);
    file.disarm_readiness((1 << 63) | 0x6d02);
    if !matches!(armed, Some(core::task::Poll::Pending)) || persistent.is_none() {
        return TestResult::Fail("mountinfo has no poll wait queue");
    }
    if mounted.is_none() || !unmounted {
        return TestResult::Fail("mount change setup failed");
    }
    if after_mount < 2 {
        return TestResult::Fail("a mount did not wake both mountinfo waiters");
    }
    if after_unmount <= after_mount {
        return TestResult::Fail("an unmount did not wake the persistent mountinfo waiter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_mountinfo_poller_woken_by_mount_change
);

/// A private `MountNamespace` (the path a service takes after
/// `unshare(CLONE_NEWNS)`) supports the same overmount stacking as the global
/// registry: overmount succeeds, topmost is visible, unmount reveals the lower.
/// This is the exact path systemd's ProtectHostname= domainname bind takes.
fn smoke_ns_overmount_stacks() -> TestResult {
    let auth = bootstrap_mount_authority();
    let ns = crate::MountNamespace::snapshot_global();
    const PATH: &str = "/ns-stack";

    if ns
        .mount_arc(&auth, PATH, TcbArc::new(MemFs::new("ns-bottom")))
        .is_err()
    {
        return TestResult::Fail("ns bottom mount failed");
    }
    if ns
        .mount_arc(&auth, PATH, TcbArc::new(MemFs::new("ns-top")))
        .is_err()
    {
        return TestResult::Fail("ns overmount rejected — namespace lacks stacking");
    }
    let top_visible = ns.resolve_absolute(PATH, |fs, _| fs.name() == "ns-top") == Some(true);
    if !top_visible {
        return TestResult::Fail("ns top of stack not visible");
    }
    if ns.unmount(PATH).is_err() {
        return TestResult::Fail("ns unmount top failed");
    }
    let bottom_revealed = ns.resolve_absolute(PATH, |fs, _| fs.name() == "ns-bottom") == Some(true);
    if !bottom_revealed {
        return TestResult::Fail("ns unmount did not reveal the lower mount");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_ns_overmount_stacks);

/// A FILE can be bind-mounted (mount --bind of a file), producing a
/// file-rooted mount: it appears as a mount entry (so /proc/self/mountinfo
/// lists it — what systemd's read-only procfs-control-file protection needs)
/// and resolving its path returns the bound file's content. Without this the
/// self-bind was a no-op, the path never showed up as a mount, and systemd's
/// recursive read-only remount looped 32× then failed EBUSY / 226.
fn smoke_registry_file_bind_resolves_to_file() -> TestResult {
    let auth = bootstrap_mount_authority();
    let src = match make_initramfs(
        "fb-src",
        &[CpioEntry {
            name: "f.txt",
            mode: 0o100644,
            data: b"filedata",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };
    let h_src = match registry().mount(&auth, "/fb_src", src) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("source mount failed"),
    };

    // Bind the FILE /fb_src/f.txt onto /fb_dst.
    let h_dst = match registry().bind_mount(&auth, "/fb_src/f.txt", "/fb_dst") {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&h_src, "/fb_src");
            return TestResult::Fail("file bind_mount failed (a file source must bind)");
        }
    };

    // The target is a file-rooted mount: root_file() is the bound file and it
    // reads back the source content.
    let content_ok = registry().with_mount("/fb_dst", |fs| match fs.root_file() {
        Some(file) => {
            let mut buf = vec![0u8; 16];
            matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if &buf[..n] == b"filedata")
        }
        None => false,
    }) == Some(true);

    // It is a real mount entry (this is what makes it appear in mountinfo).
    let listed = registry().list().iter().any(|p| p == "/fb_dst");

    let _ = registry().unmount(&h_dst, "/fb_dst");
    let _ = registry().unmount(&h_src, "/fb_src");

    if content_ok && listed {
        TestResult::Pass
    } else {
        TestResult::Fail("a file bind mount must be listed and resolve to the file's content")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_registry_file_bind_resolves_to_file
);

/// systemd may bind an API file over itself more than once while assembling
/// and remounting a private service tree. Cloning the first FileMount must
/// retain its inode; FileMount::root() is only an empty compatibility directory.
fn smoke_file_mount_rebind_and_detached_clone_keep_inode() -> TestResult {
    const BASE: &str = "/file-mount-rebind-source";
    const FILE: &str = "/file-mount-rebind-source/memory.pressure";
    const CLONE: &str = "/file-mount-rebind-clone";
    let auth = bootstrap_mount_authority();
    let source = match registry().mount(
        &auth,
        BASE,
        MemFs::with_seeds(
            "file-mount-rebind",
            &[("memory.pressure", b"some total=7\n")],
        ),
    ) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("source mount failed"),
    };
    let result = (|| {
        let ns = crate::MountNamespace::snapshot_global();
        let original = ns
            .resolve_absolute(FILE, |fs, rel| {
                resolve(fs.root(), rel)
                    .ok()
                    .map(|file| (fs.backing_identity(), file))
            })
            .flatten()
            .ok_or("source file did not resolve")?;
        let dotted = ns
            .clone_tree_at("/file-mount-rebind-source/.")
            .ok_or("directory dot-component clone regressed")?;
        if dotted.root().ino() != registry().fs_arc_at(BASE).unwrap().root().ino() {
            return Err("directory clone changed cached inode identity");
        }
        for _ in 0..3 {
            ns.bind_mount_on_top(&auth, FILE, FILE)
                .map_err(|_| "repeated file self-bind failed")?;
            let bound = ns
                .resolve_absolute(FILE, |fs, rel| {
                    if !rel.is_empty() {
                        return None;
                    }
                    fs.root_file().map(|file| (fs.backing_identity(), file))
                })
                .flatten()
                .ok_or("file self-bind became a directory")?;
            if bound.0 != original.0 || bound.1.ino() != original.1.ino() {
                return Err("file self-bind changed backing inode");
            }
        }
        if ns
            .clone_tree_at("/file-mount-rebind-source/memory.pressure/.")
            .is_some()
        {
            return Err("file mount was traversed as a directory");
        }
        {
            let cloned = ns.clone_tree_at(FILE).ok_or("detached file clone failed")?;
            if cloned.backing_identity() != original.0
                || cloned.show_root() != "/memory.pressure"
                || cloned
                    .root_file()
                    .is_none_or(|file| file.ino() != original.1.ino())
            {
                return Err("detached file clone lost inode or root path");
            }
            ns.mount_arc(&auth, CLONE, cloned)
                .map_err(|_| "detached clone attach failed")?;
            let read_ok = ns.resolve_absolute(CLONE, |fs, rel| {
                if !rel.is_empty() { return false; }
                let Some(file) = fs.root_file() else { return false; };
                let mut buf = [0u8; 32];
                matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if &buf[..n] == b"some total=7\n")
            }) == Some(true);
            ns.unmount(CLONE)
                .map_err(|_| "detached clone detach failed")?;
            if !read_ok {
                return Err("detached file clone was not readable");
            }
        }
        // Also exercise cloning an ordinary file that has no file bind yet.
        let ordinary = registry()
            .clone_tree_at(FILE)
            .ok_or("ordinary file clone failed")?;
        if ordinary
            .root_file()
            .is_none_or(|file| file.ino() != original.1.ino())
        {
            return Err("ordinary file clone lost its inode");
        }
        Ok(())
    })();
    let _ = registry().unmount(&source, BASE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_file_mount_rebind_and_detached_clone_keep_inode
);

/// Bind mounts and detached `clone_tree_at` roots are alternate paths into
/// the same backing filesystem, not newly-created filesystems.  Consumers
/// that key VFS objects by `(backing filesystem, inode)` (notably pathname
/// AF_UNIX) rely on this identity surviving each adapter boundary.
fn smoke_bind_and_clone_tree_preserve_backing_identity() -> TestResult {
    let auth = bootstrap_mount_authority();
    let source = match registry().mount(&auth, "/bind-id-src", MemFs::new("bind-id-src")) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("source mount for backing-identity test failed"),
    };
    let expected = registry().resolve_absolute("/bind-id-src", |fs, _| fs.backing_identity());
    let alias = match registry().bind_mount(&auth, "/bind-id-src", "/bind-id-alias") {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&source, "/bind-id-src");
            return TestResult::Fail("bind mount for backing-identity test failed");
        }
    };
    let alias_identity =
        registry().resolve_absolute("/bind-id-alias", |fs, _| fs.backing_identity());
    let clone_identity = registry()
        .clone_tree_at("/bind-id-src")
        .map(|fs| fs.backing_identity());

    let _ = registry().unmount(&alias, "/bind-id-alias");
    let _ = registry().unmount(&source, "/bind-id-src");

    if expected.is_some() && expected == alias_identity && expected == clone_identity {
        TestResult::Pass
    } else {
        TestResult::Fail("bind/clone adapters changed the backing filesystem identity")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_bind_and_clone_tree_preserve_backing_identity
);

/// Stacking works for FILES too: overmounting one bound file with another
/// shadows it, and unmounting reveals the file underneath — the file analogue
/// of smoke_registry_overmount_stacks.
fn smoke_registry_file_overmount_stacks() -> TestResult {
    let auth = bootstrap_mount_authority();
    let a = match make_initramfs(
        "fov-a",
        &[CpioEntry {
            name: "a.txt",
            mode: 0o100644,
            data: b"aaa",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build a failed"),
    };
    let b = match make_initramfs(
        "fov-b",
        &[CpioEntry {
            name: "b.txt",
            mode: 0o100644,
            data: b"bbb",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build b failed"),
    };
    let ha = match registry().mount(&auth, "/fova", a) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount a failed"),
    };
    let hb = match registry().mount(&auth, "/fovb", b) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&ha, "/fova");
            return TestResult::Fail("mount b failed");
        }
    };

    let reads = |want: &[u8]| {
        registry().with_mount("/fovstk", |fs| match fs.root_file() {
            Some(file) => {
                let mut buf = vec![0u8; 8];
                matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if &buf[..n] == want)
            }
            None => false,
        }) == Some(true)
    };

    // Bottom file, then overmount with the top file.
    let hbot = match registry().bind_mount(&auth, "/fova/a.txt", "/fovstk") {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&hb, "/fovb");
            let _ = registry().unmount(&ha, "/fova");
            return TestResult::Fail("bottom file bind failed");
        }
    };
    let htop = match registry().bind_mount(&auth, "/fovb/b.txt", "/fovstk") {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&hbot, "/fovstk");
            let _ = registry().unmount(&hb, "/fovb");
            let _ = registry().unmount(&ha, "/fova");
            return TestResult::Fail("file overmount failed");
        }
    };

    let top_wins = reads(b"bbb");
    let popped = registry().unmount(&htop, "/fovstk").is_ok();
    let bottom_revealed = reads(b"aaa");

    let _ = registry().unmount(&hbot, "/fovstk");
    let _ = registry().unmount(&hb, "/fovb");
    let _ = registry().unmount(&ha, "/fova");

    if top_wins && popped && bottom_revealed {
        TestResult::Pass
    } else {
        TestResult::Fail("file overmount must shadow the lower file and reveal it on unmount")
    }
}
kernel_test_in!("filesystem/e2e/mount", smoke_registry_file_overmount_stacks);

// ── Smoke 2: directory listing ────────────────────────────────────────
//
// Mount a CPIO archive with:
//   hello.txt  (regular file)
//   world.bin  (regular file)
//
// enumerate(root, 0, 64) must return at least "hello.txt" and "world.bin"
// as FileType::File entries.
//
// Rationale: `DirOps::enumerate` is the VFS readdir surface; verifying
// it works through the mount layer is separate from the per-FS parser
// test that checks raw dirent decoding.

fn smoke_vfs_dir_listing() -> TestResult {
    const PATH: &str = "/fme2";

    let fs = match make_initramfs(
        "fme2",
        &[
            CpioEntry {
                name: "hello.txt",
                mode: 0o100644,
                data: b"h",
            },
            CpioEntry {
                name: "world.bin",
                mode: 0o100644,
                data: b"w",
            },
        ],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let entries: Vec<(String, FileType)> =
        match registry().with_mount(PATH, |fs| fs.root().enumerate(0, 64)) {
            Some(e) => e,
            None => return TestResult::Fail("with_mount returned None"),
        };

    let has_hello = entries
        .iter()
        .any(|(n, t)| n == "hello.txt" && *t == FileType::File);
    let has_world = entries
        .iter()
        .any(|(n, t)| n == "world.bin" && *t == FileType::File);

    // Cleanup regardless of assertions.
    let _ = registry().unmount(&handle, PATH);

    if !has_hello {
        return TestResult::Fail("enumerate missing hello.txt");
    }
    if !has_world {
        return TestResult::Fail("enumerate missing world.bin");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_dir_listing);

// ── Smoke 3: nested directory traversal ──────────────────────────────
//
// Image contains "dir1/dir2/nested.txt" → "deep content".
// `resolve(root, "dir1/dir2/nested.txt")` must return the file and
// `read` must yield "deep content".
//
// This exercises `DirOps::lookup_dir` through the resolve() walker:
// the VFS splits the path into segments, calls `lookup_dir("dir1")`,
// then `lookup_dir("dir2")`, then `lookup("nested.txt")`.
//
// References:
//   Linux `fs/namei.c::walk_component` — segment-by-segment descent.

fn smoke_vfs_nested_dir_traverse() -> TestResult {
    const CONTENT: &[u8] = b"deep content";
    const PATH: &str = "/fme3";

    let fs = match make_initramfs(
        "fme3",
        &[CpioEntry {
            name: "dir1/dir2/nested.txt",
            mode: 0o100644,
            data: CONTENT,
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let file = match registry().with_mount(PATH, |fs| resolve(fs.root(), "dir1/dir2/nested.txt")) {
        Some(Ok(f)) => f,
        Some(Err(e)) => {
            let _ = registry().unmount(&handle, PATH);
            let _ = e;
            return TestResult::Fail("resolve nested path failed");
        }
        None => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("with_mount returned None");
        }
    };

    let mut buf = vec![0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("read failed");
        }
    };

    let _ = registry().unmount(&handle, PATH);

    if n != CONTENT.len() || &buf[..n] != CONTENT {
        return TestResult::Fail("nested file content mismatch");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_nested_dir_traverse);

// ── Smoke 4: invalid/junk backing → graceful error ────────────────────
//
// A MemFs starts empty. `resolve("nonexistent")` must return
// `FsError::NotFound`, not a panic or UB. This tests that the VFS
// mount machinery handles a legitimately mountable but empty FS, and
// that NotFound propagates correctly through `with_mount`.
//
// Background: per the task spec, "FakeBlockDevice with junk bytes →
// mount → returns FsError::InvalidFormat". The per-FS drivers' unit
// tests cover the format-validation path (e.g. ext2's superblock magic
// check). At the VFS layer, a successfully-mounted FS that has no
// matching file returns `NotFound` — the correct error for a
// "successfully mounted but file absent" case.
//
// A CPIO archive built from zero bytes would fail Initramfs::from_cpio
// with BadMagic — that's the "bad superblock" case at this layer.

fn smoke_vfs_empty_fs_lookup_returns_not_found() -> TestResult {
    const PATH: &str = "/fme4";

    // Mount an empty MemFs — it's "valid" but has no files.
    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, MemFs::new("fme4-empty")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let result = registry().with_mount(PATH, |fs| resolve(fs.root(), "no-such-file"));

    let _ = registry().unmount(&handle, PATH);

    match result {
        Some(Err(FsError::NotFound)) => TestResult::Pass,
        Some(Err(_)) => TestResult::Fail("wrong error for missing file in empty FS"),
        Some(Ok(_)) => TestResult::Fail("resolved a file that does not exist"),
        None => TestResult::Fail("with_mount returned None for live mount"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_empty_fs_lookup_returns_not_found
);

// ── Smoke 4b: bad CPIO magic → Initramfs::from_cpio rejects ──────────
//
// The "bad superblock" case for CPIO-backed mounts. Attempting to parse
// junk bytes with `Initramfs::from_cpio` must return `CpioError::BadMagic`
// (or similar), and the returned `Err` prevents any mount from occurring.

fn smoke_vfs_bad_cpio_magic_rejects_mount() -> TestResult {
    // Feed pure junk — not a valid CPIO header.
    let junk: &'static [u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03];
    match Initramfs::from_cpio("bad", junk) {
        Err(_) => TestResult::Pass,
        Ok(_) => TestResult::Fail("from_cpio accepted junk bytes — should reject"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_bad_cpio_magic_rejects_mount
);

// ── Smoke 5: read-only FS — write returns ReadOnly ────────────────────
//
// Initramfs is read-only. `FileOps::write` on any Initramfs file must
// return `FsError::ReadOnly`. This mirrors the behaviour of every
// read-only block-backed FS (iso9660, CD-ROM FAT, squashfs).
//
// References:
//   Linux `fs/romfs/mmap-nommu.c` — `romfs_readpage`; write path
//   returns `EROFS` (= read-only filesystem).

fn smoke_vfs_readonly_fs_write_returns_error() -> TestResult {
    const PATH: &str = "/fme5";
    const CONTENT: &[u8] = b"read only data";

    let fs = match make_initramfs(
        "fme5",
        &[CpioEntry {
            name: "ro.txt",
            mode: 0o100444,
            data: CONTENT,
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let file = match registry().with_mount(PATH, |fs| resolve(fs.root(), "ro.txt")) {
        Some(Ok(f)) => f,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("resolve ro.txt failed");
        }
    };

    // Verify read works.
    let mut buf = vec![0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("read failed on read-only file");
        }
    };
    if n != CONTENT.len() || &buf[..n] != CONTENT {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("read content mismatch on ro file");
    }

    // Verify write returns ReadOnly.
    let write_result = poll_once(file.write(0, b"attempt"));
    let _ = registry().unmount(&handle, PATH);

    match write_result {
        Some(Err(FsError::ReadOnly)) => TestResult::Pass,
        Some(Err(_)) => TestResult::Fail("write on initramfs returned wrong error (not ReadOnly)"),
        Some(Ok(_)) => TestResult::Fail("write on read-only initramfs succeeded — should fail"),
        None => TestResult::Fail("write future returned Pending (should be Ready)"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_readonly_fs_write_returns_error
);

// ── Smoke 6: writable FS — create + write + read back ────────────────
//
// MemFs is the writable in-memory FS used for /tmp and /dev/shm.
// This smoke mounts a MemFs, creates a file, writes content, reads
// it back, and verifies the round-trip — the write-path analogue of
// smoke 1.
//
// This covers the MemFs-backed VFS path that FAT/exfat/ext4 (all
// writable block FSes) go through at the VFS layer.

fn smoke_vfs_writable_fs_create_write_read() -> TestResult {
    const PATH: &str = "/fme6";
    const PAYLOAD: &[u8] = b"writable fs content";

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, MemFs::new("fme6")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    // Create "test.txt" in the root dir.
    let root = match registry().with_mount(PATH, |fs| fs.root()) {
        Some(r) => r,
        None => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("with_mount returned None");
        }
    };

    let file = match poll_once(root.create("test.txt")) {
        Some(Ok(f)) => f,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("create test.txt failed");
        }
    };

    // Write.
    let written = match poll_once(file.write(0, PAYLOAD)) {
        Some(Ok(n)) => n,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("write failed");
        }
    };
    if written != PAYLOAD.len() {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("write returned wrong byte count");
    }

    // Read back from the same FileOps handle.
    let mut buf = vec![0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("read after write failed");
        }
    };

    let _ = registry().unmount(&handle, PATH);

    if n != PAYLOAD.len() || &buf[..n] != PAYLOAD {
        return TestResult::Fail("readback content mismatch after write");
    }

    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_writable_fs_create_write_read
);

// ── Smoke 6b: MemFs unlink of a missing name → NotFound ──────────────
//
// A writable MemFs (the /run, /tmp, /dev/shm backing) must report
// `FsError::NotFound` when unlinking a name that doesn't exist — that
// is what `sys_unlink` maps to ENOENT. Returning any other error would
// surface to userspace as EPERM (systemd's `rm` of an absent /run path).

fn smoke_vfs_memfs_unlink_missing_returns_not_found() -> TestResult {
    const PATH: &str = "/fme6b";

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, MemFs::new("fme6b")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let root = match registry().with_mount(PATH, |fs| fs.root()) {
        Some(r) => r,
        None => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("with_mount returned None");
        }
    };

    let result = poll_once(root.unlink("does-not-exist"));
    let _ = registry().unmount(&handle, PATH);

    match result {
        Some(Err(FsError::NotFound)) => TestResult::Pass,
        Some(Err(_)) => TestResult::Fail("unlink of missing name returned wrong error"),
        Some(Ok(())) => TestResult::Fail("unlink of missing name unexpectedly succeeded"),
        None => TestResult::Fail("unlink future returned Pending (should be Ready)"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_memfs_unlink_missing_returns_not_found
);

// ── Smoke 7: flat FS with multiple files ─────────────────────────────
//
// Image has three files at the root level: a.txt, b.txt, c.txt.
// Verify resolve + read works for each. This tests that the Initramfs
// directory walker correctly disambiguates multiple entries at the same
// directory level — the regression for flat "FAT-like" directory scans.
//
// References:
//   Linux `fs/fat/dir.c::fat_readdir` — flat directory iteration.

fn smoke_vfs_flat_multi_file_read() -> TestResult {
    const PATH: &str = "/fme7";

    let fs = match make_initramfs(
        "fme7",
        &[
            CpioEntry {
                name: "a.txt",
                mode: 0o100644,
                data: b"aaa",
            },
            CpioEntry {
                name: "b.txt",
                mode: 0o100644,
                data: b"bbb",
            },
            CpioEntry {
                name: "c.txt",
                mode: 0o100644,
                data: b"ccc",
            },
        ],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let pairs: &[(&str, &[u8])] = &[("a.txt", b"aaa"), ("b.txt", b"bbb"), ("c.txt", b"ccc")];
    for &(name, expected) in pairs {
        let file = match registry().with_mount(PATH, |fs| resolve(fs.root(), name)) {
            Some(Ok(f)) => f,
            _ => {
                let _ = registry().unmount(&handle, PATH);
                return TestResult::Fail("resolve failed for one of the flat files");
            }
        };
        let mut buf = vec![0u8; 8];
        let n = match poll_once(file.read(0, &mut buf)) {
            Some(Ok(n)) => n,
            _ => {
                let _ = registry().unmount(&handle, PATH);
                return TestResult::Fail("read failed for flat file");
            }
        };
        if n != expected.len() || &buf[..n] != expected {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("flat file content mismatch");
        }
    }

    let _ = registry().unmount(&handle, PATH);
    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_flat_multi_file_read);

// ── Smoke 7b: symlinks of an archive ─────────────────────────────────
//
// `bin/uname` -> `busybox` and `sbin` -> `bin`, as BusyBox images have them.
// They used to be regular files that held their target's name: execve of
// `/bin/uname` was ENOEXEC, and a shell then ran the text "busybox" as a
// script, which printed BusyBox's list of programs.
//
// References:
//   Linux v7.4 `init/initramfs.c::do_symlink`.

fn smoke_vfs_initramfs_symlinks() -> TestResult {
    let entry = |name, mode, data| CpioEntry { name, mode, data };
    let Some(fs) = make_initramfs(
        "fme7b",
        &[
            entry("bin", 0o040755, b"".as_slice()),
            entry("bin/busybox", 0o100755, b"the program"),
            entry("bin/uname", 0o120777, b"busybox"),
            entry("sbin", 0o120777, b"bin"),
        ],
    ) else {
        return TestResult::Fail("CPIO build failed");
    };

    let Some(Ok(link)) = poll_once(crate::resolve_async_nofollow(fs.root(), "bin/uname")) else {
        return TestResult::Fail("the link was not found");
    };
    if link.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("a symlink of the archive is not a symlink");
    }
    let mut buf = [0u8; 32];
    if poll_once(link.read(0, &mut buf)) != Some(Ok(7)) || &buf[..7] != b"busybox" {
        return TestResult::Fail("the link does not hold its target");
    }

    for path in ["bin/uname", "sbin/busybox", "sbin/uname"] {
        let Some(Ok(file)) = poll_once(crate::resolve_async(fs.root(), path)) else {
            return TestResult::Fail("a path through a symlink was not found");
        };
        if file.stat().mode.file_type != FileType::File
            || poll_once(file.read(0, &mut buf)) != Some(Ok(11))
            || &buf[..11] != b"the program"
        {
            return TestResult::Fail("a path through a symlink led to the wrong file");
        }
    }

    // `d_type` of getdents64, in the root and below it.
    let kind_of = |list: Vec<(alloc::string::String, FileType)>, name: &str| {
        list.into_iter().find(|(n, _)| n == name).map(|(_, k)| k)
    };
    let Some(bin) = fs.root().lookup_dir("bin") else {
        return TestResult::Fail("no bin directory");
    };
    if kind_of(fs.root().enumerate(0, 16), "sbin") != Some(FileType::Symlink)
        || kind_of(fs.root().enumerate(0, 16), "bin") != Some(FileType::Dir)
        || kind_of(bin.enumerate(0, 16), "uname") != Some(FileType::Symlink)
        || kind_of(bin.enumerate(0, 16), "busybox") != Some(FileType::File)
    {
        return TestResult::Fail("a directory lists an entry with the wrong type");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_initramfs_symlinks);

/// `do_name` makes a device node, a FIFO or a socket with `init_mknod`.
/// `do_header` passes over an entry of another kind than a file that has
/// data, and over a symlink with a target longer than PATH_MAX.
fn smoke_vfs_initramfs_special_files() -> TestResult {
    let entry = |name, mode, data| CpioEntry { name, mode, data };
    let long = [b'a'; 4097];
    let mut archive = build_cpio_archive(&[
        entry("null", 0o020666, b"".as_slice()),
        entry("disk", 0o060660, b""),
        entry("pipe", 0o010600, b""),
        entry("sock", 0o140700, b""),
        entry("odd", 0o020600, b"data"),
        entry("long", 0o120777, &long),
        entry("last", 0o100644, b"end"),
    ]);
    // c_rdevmajor and c_rdevminor of the first entry: /dev/null is 1:3.
    archive[78..94].copy_from_slice(b"0000000100000003");
    let Ok(fs) = Initramfs::from_cpio("fme7c", Vec::leak(archive)) else {
        return TestResult::Fail("the archive was refused");
    };
    let root = fs.root();
    for (name, kind) in [
        ("null", FileType::Special),
        ("disk", FileType::Block),
        ("pipe", FileType::Fifo),
        ("sock", FileType::Socket),
        ("last", FileType::File),
    ] {
        let Some(file) = root.lookup(name) else {
            return TestResult::Fail("an entry is missing");
        };
        if file.stat().mode.file_type != kind {
            return TestResult::Fail("an entry has the wrong type");
        }
        let opens = !matches!(
            file.open_instance_checked(false),
            Err(FsError::NoDeviceAddress)
        );
        if opens != matches!(kind, FileType::Fifo | FileType::File) {
            return TestResult::Fail("a node with no driver opened, or another did not");
        }
    }
    if root.lookup("null").map(|f| f.rdev()) != Some(crate::devfs::linux_makedev(1, 3)) {
        return TestResult::Fail("the device number is wrong");
    }
    let pipe = || root.lookup("pipe").and_then(|f| f.fifo_shared());
    if !matches!((pipe(), pipe()), (Some(a), Some(b)) if Arc::ptr_eq(&a, &b)) {
        return TestResult::Fail("two opens of a FIFO do not meet");
    }
    if root.lookup("odd").is_some() || root.lookup("long").is_some() {
        return TestResult::Fail("an entry that Linux passes over was made");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_initramfs_special_files);

// ── Smoke 8: multiple simultaneous mounts ────────────────────────────
//
// Mount two independent FSes on "/fme8a" and "/fme8b".
//   - "/fme8a" has "file_a.txt" → "from a"
//   - "/fme8b" has "file_b.txt" → "from b"
//
// 1. Verify both resolve independently.
// 2. Unmount "/fme8a".
// 3. Verify "/fme8a" resolves None; "/fme8b" still resolves.
//
// References:
//   Linux `fs/namespace.c::do_mount` — independent mountpoints.

fn smoke_vfs_multi_mount_independent() -> TestResult {
    const PATH_A: &str = "/fme8a";
    const PATH_B: &str = "/fme8b";

    let fs_a = match make_initramfs(
        "fme8a",
        &[CpioEntry {
            name: "file_a.txt",
            mode: 0o100644,
            data: b"from a",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build A failed"),
    };

    let fs_b = match make_initramfs(
        "fme8b",
        &[CpioEntry {
            name: "file_b.txt",
            mode: 0o100644,
            data: b"from b",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build B failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle_a = match registry().mount(&auth, PATH_A, fs_a) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount A failed"),
    };
    let handle_b = match registry().mount(&auth, PATH_B, fs_b) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_a, PATH_A);
            return TestResult::Fail("mount B failed");
        }
    };

    // Both must resolve independently.
    let a_ok = registry()
        .with_mount(PATH_A, |fs| resolve(fs.root(), "file_a.txt"))
        .map(|r| r.is_ok())
        .unwrap_or(false);
    let b_ok = registry()
        .with_mount(PATH_B, |fs| resolve(fs.root(), "file_b.txt"))
        .map(|r| r.is_ok())
        .unwrap_or(false);

    if !a_ok || !b_ok {
        let _ = registry().unmount(&handle_a, PATH_A);
        let _ = registry().unmount(&handle_b, PATH_B);
        return TestResult::Fail("one of the two mounts failed to resolve its file");
    }

    // Unmount A.
    if registry().unmount(&handle_a, PATH_A).is_err() {
        let _ = registry().unmount(&handle_b, PATH_B);
        return TestResult::Fail("unmount A failed");
    }

    // A is gone; B must still work.
    if registry().with_mount(PATH_A, |_| ()).is_some() {
        let _ = registry().unmount(&handle_b, PATH_B);
        return TestResult::Fail("mount A still visible after unmount");
    }
    let b_still_ok = registry()
        .with_mount(PATH_B, |fs| resolve(fs.root(), "file_b.txt"))
        .map(|r| r.is_ok())
        .unwrap_or(false);

    let _ = registry().unmount(&handle_b, PATH_B);

    if !b_still_ok {
        return TestResult::Fail("mount B broken after unrelated mount A was removed");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_multi_mount_independent);

// ── Smoke 9: mount on occupied mountpoint → stacks (overmount) ────────
//
// Mounting a second FS on a path that is already mounted STACKS it: the new
// mount shadows the first (Linux overmount), so the topmost FS's contents are
// what resolve, and unmounting pops it to reveal the original underneath.
// NARF previously returned `FsError::Busy` here, which broke systemd service
// namespace setup (ProtectHostname= binds a read-only view over
// /proc/sys/kernel/domainname) with 226/EXIT_NAMESPACE.
//
// References:
//   Linux `fs/namespace.c::do_add_mount` stacks on an occupied mountpoint;
//   the topmost mount is the visible one.

fn smoke_vfs_stack_on_duplicate_mountpoint() -> TestResult {
    const PATH: &str = "/fme9";

    let fs1 = match make_initramfs(
        "fme9-first",
        &[CpioEntry {
            name: "f.txt",
            mode: 0o100644,
            data: b"first",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };
    let fs2 = match make_initramfs(
        "fme9-second",
        &[CpioEntry {
            name: "g.txt",
            mode: 0o100644,
            data: b"second",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build 2 failed"),
    };

    let auth = bootstrap_mount_authority();
    let h1 = match registry().mount(&auth, PATH, fs1) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("first mount failed"),
    };

    // Overmount the same path: must succeed (stack), not Busy.
    let h2 = match registry().mount(&auth, PATH, fs2) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&h1, PATH);
            return TestResult::Fail("overmount rejected — should stack, not Busy");
        }
    };

    // The topmost FS (fs2) is visible: its g.txt resolves and fs1's f.txt is
    // shadowed.
    let top_sees_g = matches!(
        registry().with_mount(PATH, |fs| resolve(fs.root(), "g.txt").is_ok()),
        Some(true)
    );
    let top_hides_f = matches!(
        registry().with_mount(PATH, |fs| resolve(fs.root(), "f.txt").is_err()),
        Some(true)
    );

    // Pop the top: fs1's f.txt is revealed again.
    let popped = registry().unmount(&h2, PATH).is_ok();
    let bottom_sees_f = matches!(
        registry().with_mount(PATH, |fs| resolve(fs.root(), "f.txt").is_ok()),
        Some(true)
    );

    let _ = registry().unmount(&h1, PATH);

    if top_sees_g && top_hides_f && popped && bottom_sees_f {
        TestResult::Pass
    } else {
        TestResult::Fail("duplicate mount must stack: top shadows bottom, unmount reveals it")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_stack_on_duplicate_mountpoint
);

// ── Smoke 10: stat reports correct size and mode ─────────────────────
//
// `FileOps::stat()` must reflect the file's true byte size and
// `FileType::File`. This pins the VFS stat surface that all
// disk-backed FSes (ext4, FAT, exfat, iso9660) go through.
//
// Check:
//   - stat.size == content length (precise byte count)
//   - stat.mode.file_type == FileType::File
//   - stat.blocks == ceil(size / 512)  (POSIX block accounting)
//   - stat.mode.perms matches the inode mode bits stored in the CPIO header
//
// References:
//   POSIX-2017 `struct stat`; Linux `fs/stat.c::vfs_getattr`.

fn smoke_vfs_stat_correct_size_mode_blocks() -> TestResult {
    const PATH: &str = "/fme10";
    const CONTENT: &[u8] = b"stat test payload with known length";
    // CONTENT.len() = 35, blocks = ceil(35/512) = 1

    let fs = match make_initramfs(
        "fme10",
        &[CpioEntry {
            name: "stat_me.txt",
            mode: 0o100644,
            data: CONTENT,
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount() failed"),
    };

    let file = match registry().with_mount(PATH, |fs| resolve(fs.root(), "stat_me.txt")) {
        Some(Ok(f)) => f,
        _ => {
            let _ = registry().unmount(&handle, PATH);
            return TestResult::Fail("resolve stat_me.txt failed");
        }
    };

    let stat = file.stat();
    let _ = registry().unmount(&handle, PATH);

    if stat.size != CONTENT.len() as u64 {
        return TestResult::Fail("stat.size does not match file content length");
    }
    if stat.mode.file_type != FileType::File {
        return TestResult::Fail("stat.mode.file_type is not FileType::File");
    }
    let expected_blocks = CONTENT.len().div_ceil(512) as u64;
    if stat.blocks != expected_blocks {
        return TestResult::Fail("stat.blocks does not match ceil(size/512)");
    }
    // The CPIO mode 0o100644 → perms == 0o644. The Initramfs strips the
    // file-type bits (0o100000) and keeps the low 9: 0o644.
    let expected_perms: u16 = 0o644;
    if stat.mode.perms != expected_perms {
        return TestResult::Fail("stat.mode.perms does not match CPIO inode mode");
    }

    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_stat_correct_size_mode_blocks
);

// ── Smoke 11: lock released across resolve_absolute closure ──────────
//
// REGRESSION GUARD for the SMP mount-table deadlock fixed in lib.rs.
//
// `VfsRegistry::{resolve_absolute, with_mount, resolve_parent_absolute}`
// used to run their user closure WHILE HOLDING the `inner` IrqSafeSpinLock.
// Callers pass BLOCKING closures (block-I/O resolvers busy-spin in
// `poll_blocking`), so holding the IRQ-disabling lock across the closure
// deadlocked the box under an SMP statx storm. The fix clones the
// `TcbArc<dyn FsInstance>` + relative path out, DROPS the lock, THEN runs the
// closure.
//
// To prove the lock is no longer held across the closure, we perform a
// NESTED call back into the SAME registry FROM INSIDE the closure — a call
// that itself acquires the `inner` lock (`mount_id_at`, and another
// `resolve_absolute`). If the outer lock were still held, this nested
// acquisition of the same non-reentrant `IrqSafeSpinLock` would deadlock
// (hang the test forever). A test that RETURNS AT ALL therefore proves the
// lock was released; we additionally assert the nested lookup returns the
// correct value for a DIFFERENT mount.

fn smoke_vfs_resolve_absolute_lock_released_in_closure() -> TestResult {
    const PATH_A: &str = "/fme11a";
    const PATH_B: &str = "/fme11b";

    let fs_a = match make_initramfs(
        "fme11a",
        &[CpioEntry {
            name: "a.txt",
            mode: 0o100644,
            data: b"aa",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build A failed"),
    };
    let fs_b = match make_initramfs(
        "fme11b",
        &[CpioEntry {
            name: "b.txt",
            mode: 0o100644,
            data: b"bb",
        }],
    ) {
        Some(f) => f,
        None => return TestResult::Fail("CPIO build B failed"),
    };

    let auth = bootstrap_mount_authority();
    let handle_a = match registry().mount(&auth, PATH_A, fs_a) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount A failed"),
    };
    let handle_b = match registry().mount(&auth, PATH_B, fs_b) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_a, PATH_A);
            return TestResult::Fail("mount B failed");
        }
    };

    // The id of mount B, obtained WITHOUT any nesting, for comparison.
    let expected_b_id = registry().mount_id_at(PATH_B);

    // Resolve against mount A. INSIDE the closure — which now runs with
    // the `inner` lock RELEASED — make two nested re-entrant calls that
    // both re-acquire the `inner` lock. If the lock were still held these
    // would deadlock. Return the nested results so we can assert on them.
    let nested = registry().resolve_absolute(PATH_A, |_fs, _rel| {
        // Nested lock-taking call #1: mount_id_at re-locks `inner`.
        let nested_id = registry().mount_id_at(PATH_B);
        // Nested lock-taking call #2: another resolve_absolute (different
        // mount) re-locks `inner` and runs its own closure.
        let nested_resolve = registry().resolve_absolute(PATH_B, |fs, rel| {
            (String::from(rel), resolve(fs.root(), "b.txt").is_ok())
        });
        (nested_id, nested_resolve)
    });

    let _ = registry().unmount(&handle_a, PATH_A);
    let _ = registry().unmount(&handle_b, PATH_B);

    match nested {
        Some((nested_id, Some((rel, b_ok)))) => {
            if nested_id != expected_b_id || nested_id.is_none() {
                return TestResult::Fail("nested mount_id_at returned wrong id");
            }
            if !rel.is_empty() {
                return TestResult::Fail("nested resolve_absolute rel not empty for mount root");
            }
            if !b_ok {
                return TestResult::Fail("nested resolve failed to read b.txt");
            }
            TestResult::Pass
        }
        Some((_, None)) => TestResult::Fail("nested resolve_absolute returned None"),
        None => TestResult::Fail("outer resolve_absolute returned None for live mount"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_resolve_absolute_lock_released_in_closure
);

// ── Smoke 11b: lock released across with_mount closure ───────────────
//
// Same regression guard as smoke 11, for `with_mount`. A nested
// `mount_id_at` (which re-locks `inner`) inside the `with_mount` closure
// would deadlock if `with_mount` still held the lock across the closure.

fn smoke_vfs_with_mount_lock_released_in_closure() -> TestResult {
    const PATH_A: &str = "/fme11ba";
    const PATH_B: &str = "/fme11bb";

    let auth = bootstrap_mount_authority();
    let handle_a = match registry().mount(&auth, PATH_A, MemFs::new("fme11ba")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount A failed"),
    };
    let handle_b = match registry().mount(&auth, PATH_B, MemFs::new("fme11bb")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_a, PATH_A);
            return TestResult::Fail("mount B failed");
        }
    };

    let expected_b_id = registry().mount_id_at(PATH_B);

    // Inside with_mount(A): nested lock-taking calls targeting mount B.
    let nested = registry().with_mount(PATH_A, |_fs| {
        let id = registry().mount_id_at(PATH_B);
        let also = registry().with_mount(PATH_B, |fs| String::from(fs.name()));
        (id, also)
    });

    let _ = registry().unmount(&handle_a, PATH_A);
    let _ = registry().unmount(&handle_b, PATH_B);

    match nested {
        Some((id, Some(name))) => {
            if id != expected_b_id || id.is_none() {
                return TestResult::Fail("nested mount_id_at returned wrong id under with_mount");
            }
            if name != "fme11bb" {
                return TestResult::Fail("nested with_mount saw wrong FS name");
            }
            TestResult::Pass
        }
        Some((_, None)) => TestResult::Fail("nested with_mount returned None"),
        None => TestResult::Fail("outer with_mount returned None for live mount"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_with_mount_lock_released_in_closure
);

// ── Smoke 11c: lock released across resolve_parent_absolute closure ──
//
// Same regression guard, for `resolve_parent_absolute`. The nested
// `mount_id_at` + `resolve_absolute` re-lock `inner`; a lock still held
// across the closure would deadlock.

fn smoke_vfs_resolve_parent_absolute_lock_released_in_closure() -> TestResult {
    const PATH_A: &str = "/fme11ca";
    const PATH_B: &str = "/fme11cb";

    let auth = bootstrap_mount_authority();
    let handle_a = match registry().mount(&auth, PATH_A, MemFs::new("fme11ca")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount A failed"),
    };
    let handle_b = match registry().mount(&auth, PATH_B, MemFs::new("fme11cb")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_a, PATH_A);
            return TestResult::Fail("mount B failed");
        }
    };

    let expected_b_id = registry().mount_id_at(PATH_B);

    // resolve_parent_absolute of "/fme11ca/leaf": parent is the A mount
    // root, leaf == "leaf". Inside the closure (lock released) re-enter.
    let nested = registry().resolve_parent_absolute("/fme11ca/leaf", |_fs, _dir, leaf| {
        let id = registry().mount_id_at(PATH_B);
        let also = registry().resolve_absolute(PATH_B, |fs, rel| {
            (String::from(rel), String::from(fs.name()))
        });
        (String::from(leaf), id, also)
    });

    let _ = registry().unmount(&handle_a, PATH_A);
    let _ = registry().unmount(&handle_b, PATH_B);

    match nested {
        Some((leaf, id, Some((rel, name)))) => {
            if leaf != "leaf" {
                return TestResult::Fail("resolve_parent_absolute produced wrong leaf");
            }
            if id != expected_b_id || id.is_none() {
                return TestResult::Fail("nested mount_id_at wrong under resolve_parent_absolute");
            }
            if !rel.is_empty() || name != "fme11cb" {
                return TestResult::Fail("nested resolve_absolute wrong under parent closure");
            }
            TestResult::Pass
        }
        Some((_, _, None)) => TestResult::Fail("nested resolve_absolute returned None"),
        None => TestResult::Fail("outer resolve_parent_absolute returned None for live mount"),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_resolve_parent_absolute_lock_released_in_closure
);

// `root()` and `lookup_dir()` are filesystem callbacks too. In particular,
// ext2's synchronous lookup enters `block_on_spin`, whose nested pumps may run
// unrelated work. Keeping the registry's IRQ-safe lock across either callback
// can strand its owner and leave every CPU spinning in path resolution. These
// wrappers deliberately re-enter the registry from both callback sites.
struct ReentrantLookupDir {
    inner: TcbArc<dyn DirOps>,
}

impl DirOps for ReentrantLookupDir {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn crate::FileOps>> {
        self.inner.lookup(name)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let _ = registry().len();
        self.inner.lookup_dir(name)
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        self.inner.iter()
    }
}

struct ReentrantRootFs {
    root: TcbArc<dyn DirOps>,
}

impl FsInstance for ReentrantRootFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        let _ = registry().len();
        self.root.clone()
    }

    fn name(&self) -> &str {
        "reentrant-root"
    }
}

fn smoke_vfs_mount_and_parent_callbacks_run_unlocked() -> TestResult {
    const PATH: &str = "/fme11-root";
    let backing = MemFs::new("fme11-root-backing");
    let backing_root = FsInstance::root(&backing);
    if !matches!(poll_once(backing_root.mkdir("dir")), Some(Ok(_))) {
        return TestResult::Fail("mkdir failed");
    }
    let fs = ReentrantRootFs {
        root: TcbArc::new(ReentrantLookupDir {
            inner: backing_root,
        }),
    };
    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("mount failed"),
    };

    let resolved = registry()
        .resolve_parent_absolute("/fme11-root/dir/child", |_fs, _parent, leaf| {
            leaf == "child"
        });
    let _ = registry().unmount(&handle, PATH);

    if resolved == Some(true) {
        TestResult::Pass
    } else {
        TestResult::Fail("mount/root or parent walk callback ran under the table lock")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_mount_and_parent_callbacks_run_unlocked
);

static REENTRANT_DROP_RAN: AtomicUsize = AtomicUsize::new(0);

struct ReentrantDropFs {
    root: TcbArc<dyn DirOps>,
}

impl FsInstance for ReentrantDropFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.root.clone()
    }

    fn name(&self) -> &str {
        "reentrant-drop"
    }
}

impl Drop for ReentrantDropFs {
    fn drop(&mut self) {
        let _ = registry().len();
        REENTRANT_DROP_RAN.fetch_add(1, Ordering::Relaxed);
    }
}

struct CountingDir {
    inner: TcbArc<dyn DirOps>,
    callbacks: Arc<AtomicUsize>,
}

impl DirOps for CountingDir {
    fn dcache_identity(&self) -> (usize, u64, u64) {
        self.inner.dcache_identity()
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn crate::FileOps>> {
        self.callbacks.fetch_add(1, Ordering::Relaxed);
        self.inner.lookup(name)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.callbacks.fetch_add(1, Ordering::Relaxed);
        self.inner.lookup_dir(name).map(|inner| {
            TcbArc::new(Self {
                inner,
                callbacks: self.callbacks.clone(),
            }) as TcbArc<dyn DirOps>
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        self.inner.iter()
    }

    fn create<'a>(&'a self, name: &'a str) -> crate::FsFuture<'a, TcbArc<dyn crate::FileOps>> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[name]);
            self.inner.create(name).await
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> crate::FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = crate::begin_path_mutation(self, &[old_name, new_name]);
            self.inner.rename(old_name, new_name).await
        })
    }
}

struct CountingFs {
    root: TcbArc<dyn DirOps>,
}

impl FsInstance for CountingFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.root.clone()
    }

    fn name(&self) -> &str {
        "counting-rcu"
    }
}

fn smoke_mount_namespace_unmount_drops_after_unlock() -> TestResult {
    const PATH: &str = "/fme11-drop";
    REENTRANT_DROP_RAN.store(0, Ordering::Relaxed);
    let backing = MemFs::new("fme11-drop-backing");
    let fs = TcbArc::new(ReentrantDropFs {
        root: FsInstance::root(&backing),
    }) as TcbArc<dyn FsInstance>;
    let auth = bootstrap_mount_authority();
    let ns = crate::initial_mount_ns();
    if ns.mount_arc(&auth, PATH, fs).is_err() {
        return TestResult::Fail("namespace mount failed");
    }
    if ns.unmount(PATH).is_err() {
        return TestResult::Fail("namespace unmount failed");
    }
    if REENTRANT_DROP_RAN.load(Ordering::Relaxed) == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("filesystem destructor did not run after detach")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_mount_namespace_unmount_drops_after_unlock
);

fn smoke_vfs_rcu_walk_hits_and_invalidates_on_rename() -> TestResult {
    const PATH: &str = "/fme11-rcu";
    let fs = MemFs::new("fme11-rcu");
    let root = FsInstance::root(&fs);
    let dir = match poll_once(root.mkdir("dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if !matches!(poll_once(dir.create("old")), Some(Ok(_))) {
        return TestResult::Fail("create failed");
    }
    let callbacks = Arc::new(AtomicUsize::new(0));
    let fs = CountingFs {
        root: TcbArc::new(CountingDir {
            inner: root,
            callbacks: callbacks.clone(),
        }),
    };

    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, PATH, fs) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("mount failed"),
    };
    let resolves = |name: &str| {
        registry().resolve_absolute_with_root(PATH, |_fs, root, _| {
            crate::resolve_dentry(root, name).is_ok()
        }) == Some(true)
    };

    if !resolves("dir/old") {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("reference walk did not warm the dentry cache");
    }
    let callbacks_after_warm = callbacks.load(Ordering::Relaxed);
    if !resolves("dir/old") || callbacks.load(Ordering::Relaxed) != callbacks_after_warm {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("second lookup did not complete through RCU walk");
    }

    // Mutate through a freshly manufactured wrapper for the same directory,
    // not through the canonical dentry's DirOps. Stable filesystem/inode
    // identity must still invalidate every alias of `old`.
    let renamed = registry().resolve_absolute_with_root(PATH, |_fs, root, _| {
        let parent = root.directory()?.lookup_dir("dir")?;
        poll_once(parent.rename("old", "new"))
    });
    if !matches!(renamed, Some(Some(Ok(())))) {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("rename failed");
    }
    if resolves("dir/old") || !resolves("dir/new") {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("rename did not invalidate cached dentries");
    }
    let callbacks_before_unrelated = callbacks.load(Ordering::Relaxed);
    let created = registry().resolve_parent_absolute(
        &alloc::format!("{PATH}/dir/sibling"),
        |_fs, parent, name| poll_once(parent.create(name)),
    );
    if !matches!(created, Some(Some(Ok(_))))
        || !resolves("dir/new")
        || callbacks.load(Ordering::Relaxed) != callbacks_before_unrelated
    {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("unrelated mutation flushed a cached dentry");
    }
    // The first miss installs a negative dentry; the second miss must be
    // answered without invoking the backing directory.
    let callbacks_after_negative = callbacks.load(Ordering::Relaxed);
    if resolves("dir/old") || callbacks.load(Ordering::Relaxed) != callbacks_after_negative {
        let _ = registry().unmount(&handle, PATH);
        return TestResult::Fail("negative dentry did not hit through RCU walk");
    }

    let _ = registry().unmount(&handle, PATH);
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_vfs_rcu_walk_hits_and_invalidates_on_rename
);

// ── Smoke 12: longest-prefix mount matching ──────────────────────────
//
// With `/fme12` and `/fme12/sub` BOTH mounted, `resolve_absolute` must
// pick the LONGEST matching mount prefix:
//   `/fme12/sub/bar` → resolves against the `/fme12/sub` mount, rel="bar"
//   `/fme12/foo`     → resolves against the `/fme12`     mount, rel="foo"
//
// The relative path handed to the closure is what proves which mount was
// chosen: a "bar" rel means the `/fme12/sub` mount matched (had the shorter
// mount matched, rel would be "sub/bar").
//
// References: Linux `fs/namespace.c` — the mount hash picks the deepest
// mount covering a dentry.

fn smoke_vfs_longest_prefix_mount_match() -> TestResult {
    const PATH_TOP: &str = "/fme12";
    const PATH_SUB: &str = "/fme12/sub";

    let auth = bootstrap_mount_authority();
    let handle_top = match registry().mount(&auth, PATH_TOP, MemFs::new("fme12-top")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount top failed"),
    };
    let handle_sub = match registry().mount(&auth, PATH_SUB, MemFs::new("fme12-sub")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_top, PATH_TOP);
            return TestResult::Fail("mount sub failed");
        }
    };

    // `/fme12/sub/bar` must select the deeper `/fme12/sub` mount → rel "bar"
    // and the FS name of the sub mount.
    let deep = registry().resolve_absolute("/fme12/sub/bar", |fs, rel| {
        (String::from(rel), String::from(fs.name()))
    });
    // `/fme12/foo` must select the `/fme12` mount → rel "foo".
    let shallow = registry().resolve_absolute("/fme12/foo", |fs, rel| {
        (String::from(rel), String::from(fs.name()))
    });

    let _ = registry().unmount(&handle_sub, PATH_SUB);
    let _ = registry().unmount(&handle_top, PATH_TOP);

    match (deep, shallow) {
        (Some((deep_rel, deep_name)), Some((shallow_rel, shallow_name))) => {
            if deep_rel != "bar" {
                return TestResult::Fail("deep path did not select /fme12/sub mount (rel != bar)");
            }
            if deep_name != "fme12-sub" {
                return TestResult::Fail("deep path resolved against wrong FS");
            }
            if shallow_rel != "foo" {
                return TestResult::Fail("shallow path did not select /fme12 mount (rel != foo)");
            }
            if shallow_name != "fme12-top" {
                return TestResult::Fail("shallow path resolved against wrong FS");
            }
            TestResult::Pass
        }
        _ => TestResult::Fail("resolve_absolute returned None for a covered path"),
    }
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_longest_prefix_mount_match);

/// Warm the single-mount per-CPU cache, then exercise every global mutation
/// that can change its answer. Nested mounts must also suppress the cached
/// shortcut when a path is their synthetic ancestor.
fn smoke_single_mount_cache_tracks_mutations() -> TestResult {
    const BASE: &str = "/fme-single-cache";
    const CHILD: &str = "/fme-single-cache/child";
    const MOVED: &str = "/fme-single-cache-moved";

    let auth = bootstrap_mount_authority();
    let bottom = match registry().mount(&auth, BASE, MemFs::new("single-cache-bottom")) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("bottom cache-test mount failed"),
    };
    let warm = registry().resolve_absolute_single_mount("/fme-single-cache/file", |fs, rel, _| {
        fs.name() == "single-cache-bottom" && rel == "file"
    }) == Some(true);

    let top = match registry().mount(&auth, BASE, MemFs::new("single-cache-top")) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&bottom, BASE);
            return TestResult::Fail("top cache-test mount failed");
        }
    };
    let overmount_visible =
        registry().resolve_absolute_single_mount("/fme-single-cache/file", |fs, _, _| {
            fs.name() == "single-cache-top"
        }) == Some(true);

    let child = match registry().mount(&auth, CHILD, MemFs::new("single-cache-child")) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&top, BASE);
            let _ = registry().unmount(&bottom, BASE);
            return TestResult::Fail("nested cache-test mount failed");
        }
    };
    let ancestor_rejected = registry()
        .resolve_absolute_single_mount(BASE, |_, _, _| ())
        .is_none();
    let sibling_visible =
        registry().resolve_absolute_single_mount("/fme-single-cache/sibling/file", |fs, rel, _| {
            fs.name() == "single-cache-top" && rel == "sibling/file"
        }) == Some(true);
    let child_visible =
        registry().resolve_absolute_single_mount("/fme-single-cache/child/file", |fs, rel, _| {
            fs.name() == "single-cache-child" && rel == "file"
        }) == Some(true);

    let child_unmounted = registry().unmount(&child, CHILD).is_ok();
    let parent_restored = registry().resolve_absolute_single_mount(BASE, |fs, rel, _| {
        fs.name() == "single-cache-top" && rel.is_empty()
    }) == Some(true);
    let moved = registry().move_mount(&auth, BASE, MOVED).is_ok();
    let bottom_restored =
        registry().resolve_absolute_single_mount("/fme-single-cache/file", |fs, _, _| {
            fs.name() == "single-cache-bottom"
        }) == Some(true);
    let moved_visible =
        registry().resolve_absolute_single_mount("/fme-single-cache-moved/file", |fs, _, _| {
            fs.name() == "single-cache-top"
        }) == Some(true);

    let top_unmounted = registry().unmount(&top, MOVED).is_ok();
    let bottom_unmounted = registry().unmount(&bottom, BASE).is_ok();

    if warm
        && overmount_visible
        && ancestor_rejected
        && sibling_visible
        && child_visible
        && child_unmounted
        && parent_restored
        && moved
        && bottom_restored
        && moved_visible
        && top_unmounted
        && bottom_unmounted
    {
        TestResult::Pass
    } else {
        TestResult::Fail("single-mount cache failed mutation or nested-mount semantics")
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_single_mount_cache_tracks_mutations
);

// ── Smoke 13: mount_id_at correctness ────────────────────────────────
//
// `mount_id_at` returns the id of the longest-prefix mount covering a
// path. Assertions:
//   - Two distinct mounts have DISTINCT ids.
//   - A path under a mount returns THAT mount's id (id at mount path ==
//     id at a file below it).
//   - With nested `/fme13` + `/fme13/sub`, a path under `/fme13/sub`
//     returns the SUB mount id (longest prefix), while a path under
//     `/fme13` but not `/fme13/sub` returns the TOP mount id.
//   - A file under `/` (an uncovered top-level path) returns the root
//     mount id when a `/` mount exists (installed at boot).

fn smoke_vfs_mount_id_at_correctness() -> TestResult {
    const PATH_TOP: &str = "/fme13";
    const PATH_SUB: &str = "/fme13/sub";
    const PATH_OTHER: &str = "/fme13other";

    let auth = bootstrap_mount_authority();
    let handle_top = match registry().mount(&auth, PATH_TOP, MemFs::new("fme13-top")) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("mount top failed"),
    };
    let handle_sub = match registry().mount(&auth, PATH_SUB, MemFs::new("fme13-sub")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_top, PATH_TOP);
            return TestResult::Fail("mount sub failed");
        }
    };
    let handle_other = match registry().mount(&auth, PATH_OTHER, MemFs::new("fme13-other")) {
        Ok(h) => h,
        Err(_) => {
            let _ = registry().unmount(&handle_sub, PATH_SUB);
            let _ = registry().unmount(&handle_top, PATH_TOP);
            return TestResult::Fail("mount other failed");
        }
    };

    let id_top = registry().mount_id_at(PATH_TOP);
    let id_sub = registry().mount_id_at(PATH_SUB);
    let id_other = registry().mount_id_at(PATH_OTHER);
    // A file below the top mount but NOT under /fme13/sub.
    let id_top_file = registry().mount_id_at("/fme13/foo.txt");
    // A file below the sub mount → longest prefix is /fme13/sub.
    let id_sub_file = registry().mount_id_at("/fme13/sub/bar.txt");
    // A top-level path with no explicit mount → the boot `/` mount (if any).
    let id_root_file = registry().mount_id_at("/fme13-not-mounted-anywhere");

    let _ = registry().unmount(&handle_other, PATH_OTHER);
    let _ = registry().unmount(&handle_sub, PATH_SUB);
    let _ = registry().unmount(&handle_top, PATH_TOP);

    // All three mounts must have resolved to some id.
    let (id_top, id_sub, id_other) = match (id_top, id_sub, id_other) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return TestResult::Fail("mount_id_at returned None for a live mount"),
    };

    // Distinct mounts → distinct ids.
    if id_top == id_sub || id_top == id_other || id_sub == id_other {
        return TestResult::Fail("distinct mounts returned duplicate ids");
    }

    // A file under the top mount (not under /sub) maps to the top id.
    if id_top_file != Some(id_top) {
        return TestResult::Fail("file under /fme13 did not map to top mount id");
    }

    // A file under the sub mount maps to the sub (longest-prefix) id.
    if id_sub_file != Some(id_sub) {
        return TestResult::Fail("file under /fme13/sub did not map to sub mount id");
    }

    // An uncovered top-level path falls back to the root mount when a `/`
    // mount exists. It must NOT match any of our /fme13 mounts. If the boot
    // `/` mount is present it returns that root id; if not, None. Either way
    // it must differ from the three /fme13 mount ids.
    if matches!(id_root_file, Some(x) if x == id_top || x == id_sub || x == id_other) {
        return TestResult::Fail("uncovered path incorrectly matched a /fme13 mount");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/e2e/mount", smoke_vfs_mount_id_at_correctness);

/// `VfsRegistry::child_mounts` lists the immediate child mounts of a
/// directory — the mount points a directory listing must merge after
/// the covering filesystem's own entries (Linux shows them because
/// they are dentries in the parent; NARF keeps mounts in a separate
/// table).
///
/// Regression pin for #2133 (related): `ls /` showed only the
/// initramfs's own `NARF.TXT` — the `proc`, `sys`, `dev`, … mounts
/// were invisible to readdir.
fn smoke_registry_child_mounts_lists_immediate_children() -> TestResult {
    let auth = bootstrap_mount_authority();
    let parent = match registry().mount(&auth, "/cm2133", MemFs::new("cm2133-parent")) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("parent mount for child-mounts test failed"),
    };
    let kid = match registry().mount(&auth, "/cm2133/kid", MemFs::new("cm2133-kid")) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&parent, "/cm2133");
            return TestResult::Fail("child mount for child-mounts test failed");
        }
    };
    let grand = match registry().mount(&auth, "/cm2133/kid/grand", MemFs::new("cm2133-grand")) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&kid, "/cm2133/kid");
            let _ = registry().unmount(&parent, "/cm2133");
            return TestResult::Fail("grandchild mount for child-mounts test failed");
        }
    };
    let alpha = match registry().mount(&auth, "/cm2133/alpha", MemFs::new("cm2133-alpha")) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&grand, "/cm2133/kid/grand");
            let _ = registry().unmount(&kid, "/cm2133/kid");
            let _ = registry().unmount(&parent, "/cm2133");
            return TestResult::Fail("second child mount for child-mounts test failed");
        }
    };
    // A file bind under the parent: the child entry reports the bound
    // file's type, not Dir.
    let fsrc = match registry().mount(
        &auth,
        "/cm2133-fsrc",
        MemFs::with_seeds("cm2133-fsrc", &[("f.txt", b"filedata")]),
    ) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&alpha, "/cm2133/alpha");
            let _ = registry().unmount(&grand, "/cm2133/kid/grand");
            let _ = registry().unmount(&kid, "/cm2133/kid");
            let _ = registry().unmount(&parent, "/cm2133");
            return TestResult::Fail("file-bind source mount for child-mounts test failed");
        }
    };
    let fbind = match registry().bind_mount(&auth, "/cm2133-fsrc/f.txt", "/cm2133/fbind") {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&fsrc, "/cm2133-fsrc");
            let _ = registry().unmount(&alpha, "/cm2133/alpha");
            let _ = registry().unmount(&grand, "/cm2133/kid/grand");
            let _ = registry().unmount(&kid, "/cm2133/kid");
            let _ = registry().unmount(&parent, "/cm2133");
            return TestResult::Fail("file bind for child-mounts test failed");
        }
    };

    let outcome = (|| {
        // Sorted by name; the grandchild is a child of /kid, not /.
        let expected: Vec<(String, FileType)> = vec![
            (String::from("alpha"), FileType::Dir),
            (String::from("fbind"), FileType::File),
            (String::from("kid"), FileType::Dir),
        ];
        if registry().child_mounts("/cm2133") != expected {
            return Err("child_mounts(/cm2133) is not [alpha, fbind, kid]");
        }
        // A trailing slash names the same directory.
        if registry().child_mounts("/cm2133/") != expected {
            return Err("child_mounts(/cm2133/) differs from child_mounts(/cm2133)");
        }
        if registry().child_mounts("/cm2133/kid") != vec![(String::from("grand"), FileType::Dir)] {
            return Err("child_mounts(/cm2133/kid) is not [grand]");
        }
        if !registry().child_mounts("/cm2133/kid/grand").is_empty() {
            return Err("child_mounts of a leaf mount is not empty");
        }
        if !registry().child_mounts("/cm2133/nope").is_empty() {
            return Err("child_mounts of a missing directory is not empty");
        }
        // A stacked mount at the same child path lists the name once.
        let kid2 = registry()
            .mount(&auth, "/cm2133/kid", MemFs::new("cm2133-kid2"))
            .map_err(|_| "stacked mount for child-mounts test failed")?;
        let stacked = registry().child_mounts("/cm2133");
        let _ = registry().unmount(&kid2, "/cm2133/kid");
        if stacked != expected {
            return Err("a stacked mount lists its child path twice");
        }
        Ok(())
    })();

    // Reverse attachment order: a parent with a live child is EBUSY.
    let _ = registry().unmount(&fbind, "/cm2133/fbind");
    let _ = registry().unmount(&fsrc, "/cm2133-fsrc");
    let _ = registry().unmount(&alpha, "/cm2133/alpha");
    let _ = registry().unmount(&grand, "/cm2133/kid/grand");
    let _ = registry().unmount(&kid, "/cm2133/kid");
    let _ = registry().unmount(&parent, "/cm2133");

    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/e2e/mount",
    smoke_registry_child_mounts_lists_immediate_children
);

// ── FS coverage matrix ────────────────────────────────────────────────
//
// The VFS layer is FS-agnostic: every FsInstance goes through the same
// `VfsRegistry::mount` / `resolve` / `FileOps::read` / `unmount` path.
// The smokes above exercise that path using `Initramfs` (CPIO newc,
// read-only) and `MemFs` (writable in-memory), which are the two
// FsInstance implementations shipped by this crate.
//
// Per-FS parser coverage lives in each driver's own test suite:
//
// | FS      | VFS mount/resolve/read | On-disk format parser          |
// |---------|------------------------|--------------------------------|
// | ext2    | via Initramfs proxy    | drivers/fs/ext2/src/tests.rs   |
// | ext4    | via Initramfs proxy    | drivers/fs/ext4/src/tests.rs   |
// | exfat   | via Initramfs proxy    | drivers/fs/exfat/src/tests.rs  |
// | FAT     | via Initramfs proxy    | drivers/fs/fat/src/tests.rs    |
// | iso9660 | via Initramfs proxy    | drivers/fs/iso9660/src/tests.rs|
// | minix   | via Initramfs proxy    | drivers/fs/minix/src/tests.rs  |
// | udf     | via Initramfs proxy    | drivers/fs/udf/src/tests.rs    |
// | 9p      | via Initramfs proxy    | drivers/fs/9p/src/tests.rs     |
//
// "via Initramfs proxy" means: the VFS plumbing (mount, resolve, read,
// unmount, stat, enumerate) is verified here using Initramfs. When a
// per-FS driver is mounted via the same VfsRegistry::mount + resolve
// path in a real boot or in its own e2e test, it goes through the
// identical VFS code path proven here.
//
// A true per-FS VFS-layer smoke (e.g., Ext2Volume mounted in THIS file)
// would require adding `narf-drivers-fs-ext2` as a dependency of
// `narf-filesystem`, which is impossible without a dependency cycle
// (ext2 depends on narf-filesystem). Those tests live in
// `drivers/fs/ext2/src/tests.rs::smoke_ext2_mount_ramblock_round_trip`
// and similar, which already verify `FsInstance::root()`,
// `DirOps::enumerate_async`, `lookup_async`, and `FileOps::read` end-
// to-end against a real synthesised ext2 image.
//
// Deferred:
//   - FS write tests (journal replay, dir mutation) — Stage 4.
//   - FUSE session mount path — Stage 4 (virtiofs DAX protocol).
//   - per-NS mount isolation (unshare CLONE_NEWNS) — Stage 4.
