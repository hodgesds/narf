// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wave-70 Linux-compat surface: signalfd4(2) + memfd_create(2) with
//! file sealing. Gated behind the `linux-compat` feature so a strictly-
//! NARF-native build can opt out.
//!
//! Both types are independent `FileOps` impls and live in the per-task
//! fd table like every other event-style fd (eventfd, timerfd, epoll).
//!
//! `SignalFdFile` reads from the existing Wave-51 per-task pending-
//! signal bitmap (`signal_pending_of` / `clear_signal_pending`).
//! Each `read` drains one pending signal in mask, fills a 128-byte
//! `signalfd_siginfo`, and returns. Multiple signals: caller loops.
//! `poll_readiness(POLL_IN)` reports any in-mask pending → epoll-
//! integrated.
//!
//! `MemFdFile` is a file on the kernel's own tmpfs mount with a Linux-
//! shaped seal word (F_SEAL_SHRINK / GROW / WRITE / SEAL). Seals are
//! one-way: once set they never clear; `F_SEAL_SEAL` itself blocks
//! adding more seals. fcntl(F_ADD_SEALS / F_GET_SEALS) routes through
//! the FileOps `ioctl` slot using sentinel cmd numbers that don't
//! collide with the Linux ioctl space (the fcntl handler dispatches
//! by fd type explicitly, not by cmd-word decode).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, MmapLifetime, Mode, Stat, POLL_IN};
use narf_lib::mutex::Mutex;

// ── signalfd4 ──────────────────────────────────────────────────────

/// `SFD_CLOEXEC` — install fd with FD_CLOEXEC bit set.
pub const SFD_CLOEXEC: u32 = 0o2000000;
/// `SFD_NONBLOCK` — set O_NONBLOCK on the new fd. We model the bit
/// but `read` is already non-blocking (returns 0 when empty).
pub const SFD_NONBLOCK: u32 = 0o4000;

/// `signalfd_siginfo` size — Linux ABI.
pub const SIGNALFD_SIGINFO_LEN: usize = 128;

/// Wave-70 signalfd4 backing. Reads `signalfd_siginfo` records by
/// draining the lowest in-mask pending signum for `owner_task`.
#[derive(Debug)]
pub struct SignalFdFile {
    mask: AtomicU64,
    owner_task: u64,
    /// Durable readiness cell (Linux signalfd wait queue). Fired by
    /// [`crate::io_mux::wake_signalfds`] on every signal raised for `owner_task`,
    /// so an EPOLLET consumer re-fires on a drain→re-raise refill where the
    /// readiness mask stays POLL_IN.
    readiness: Arc<narf_lib::readiness::Readiness>,
}

impl SignalFdFile {
    pub fn new(mask: u64, owner: u64) -> TcbArc<Self> {
        let readiness = Arc::new(narf_lib::readiness::Readiness::new(0));
        crate::io_mux::register_signalfd_cell(owner, &readiness);
        TcbArc::new(Self {
            mask: AtomicU64::new(mask),
            owner_task: owner,
            readiness,
        })
    }

    /// Replace the watched signal mask. Used by `signalfd4(fd, ...)`
    /// when the caller passes a non-`-1` fd.
    pub fn set_mask(&self, mask: u64) {
        self.mask.store(mask, Ordering::Release);
    }

    pub fn mask(&self) -> u64 {
        self.mask.load(Ordering::Acquire)
    }

    pub fn owner(&self) -> u64 {
        self.owner_task
    }

    /// In-mask pending bitmap for the owner.
    fn pending(&self) -> u64 {
        let m = self.mask.load(Ordering::Acquire);
        crate::handlers::signal_pending_of(crate::handlers::signalfd_reader(self.owner_task)) & m
    }
}

impl FileOps for SignalFdFile {
    /// Explicit FRAME declaration: syscall-object state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// Linux `signalfd4` uses `anon_inode_getfile_fmode("[signalfd]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[signalfd]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// A signalfd with nothing pending must WAIT, never report end-of-file.
    ///
    /// The old comment below called `Ok(0)` an "EAGAIN shape" — but a bare
    /// 0 is NOT EAGAIN at the syscall boundary, it is EOF, and userspace
    /// reads it as the signal channel having hung up. These opt-ins are what
    /// make `sys_read` actually produce EAGAIN (O_NONBLOCK) or a park
    /// (blocking) from that same return.
    ///
    /// Same class as pipe / PtyMaster / uinput / EventFd / TimerFd.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let pending = self.pending();
            if pending == 0 {
                // Linux fs/signalfd.c::signalfd_read — no pending signal is
                // -EAGAIN, never 0.
                return Err(FsError::WouldBlock);
            }
            if buf.len() < SIGNALFD_SIGINFO_LEN {
                return Err(FsError::InvalidData);
            }
            // Dequeue for the reading thread: its private set first, then its
            // group's shared set (`signalfd_dequeue` -> `dequeue_signal`).
            let reader = crate::handlers::signalfd_reader(self.owner_task);
            let mask = self.mask.load(Ordering::Acquire);
            let Some((signum, queued)) = crate::handlers::sigwait_take(reader, mask) else {
                return Err(FsError::WouldBlock);
            };
            // Selection, payload ownership and the pending-bit update share
            // one queue transaction. Another consumer winning the race must
            // produce WouldBlock, never a fabricated payload-less SI_USER.
            let ssi =
                crate::handlers::QueuedSiginfo::delivery(signum, queued).signalfd_siginfo_bytes();
            buf[..SIGNALFD_SIGINFO_LEN].copy_from_slice(&ssi);
            Ok(SIGNALFD_SIGINFO_LEN)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o400,
            },
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        if self.pending() != 0 {
            POLL_IN
        } else {
            0
        }
    }

    /// `signalfd_show_fdinfo`: `render_sigset_t(m, "sigmask:\t", ..)`. The
    /// internal mask is the user `sigset_t` layout (signal N is bit N-1).
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        let _ = writeln!(
            out,
            "sigmask:\t{:016x}",
            self.mask.load(core::sync::atomic::Ordering::Acquire)
        );
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.readiness);
        true
    }

    /// Publish the waiter before reconciling the cell to the live pending level.
    /// This both clears a stale POLL_IN after a drain and makes a signal racing
    /// the external-state sample durable through the already-installed waker;
    /// `wake_signalfds` re-latches + notifies on every raise.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.readiness.arm_persistent(task_id, interest, waker);
        let readable = self.pending() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        let ready = self.readiness.mask() & interest;
        if ready != 0 {
            self.readiness.disarm(task_id);
            Some(core::task::Poll::Ready(ready))
        } else {
            Some(core::task::Poll::Pending)
        }
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.readiness.arm_persistent(id, interest, waker);
        let readable = self.pending() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        Some(self.readiness.mask() & interest)
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.readiness.arm_persistent_exclusive(id, interest, waker);
        let readable = self.pending() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        Some(self.readiness.mask() & interest)
    }
}

// ── memfd_create + file sealing ────────────────────────────────────

/// `MFD_CLOEXEC` — install fd with FD_CLOEXEC bit set.
pub const MFD_CLOEXEC: u32 = 0x0001;
/// `MFD_ALLOW_SEALING` — sealing operations are permitted via fcntl.
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
/// `MFD_NOEXEC_SEAL` — the file is made without its execute bits.
pub const MFD_NOEXEC_SEAL: u32 = 0x0008;

/// `F_SEAL_SEAL` — no more seals can be added.
pub const F_SEAL_SEAL: u32 = 0x0001;
/// `F_SEAL_SHRINK` — no truncate-shorter.
pub const F_SEAL_SHRINK: u32 = 0x0002;
/// `F_SEAL_GROW` — no truncate-longer + no write past EOF.
pub const F_SEAL_GROW: u32 = 0x0004;
/// `F_SEAL_WRITE` — no writes at all.
pub const F_SEAL_WRITE: u32 = 0x0008;
/// `F_SEAL_FUTURE_WRITE` — no new write access (write(2), new shared
/// writable mmap) while mappings that already exist stay writable. Firefox
/// seals its IPC shared memory this way before handing a read-only view to
/// child processes.
pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
/// `F_SEAL_EXEC` — the file's exec mode bits may no longer change.
pub const F_SEAL_EXEC: u32 = 0x0020;
/// Mask of all valid seal bits: Linux `mm/memfd.c::F_ALL_SEALS`.
pub const F_SEAL_ALL: u32 =
    F_SEAL_SEAL | F_SEAL_EXEC | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
/// Seals that forbid new write access: Linux `mm/memfd.c::is_write_sealed`.
const F_SEAL_ANY_WRITE: u32 = F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;

/// Why `MemFdFile::add_seals` refused. `fcntl(F_ADD_SEALS)` reports the
/// cases with different errnos — an undefined seal bit is -EINVAL, while a
/// file that may not be sealed any further is -EPERM — and a caller that
/// retries with a corrected seal set depends on telling them apart.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// A seal bit outside [`F_SEAL_ALL`]. Linux: -EINVAL.
    Invalid,
    /// The file is already sealed against further sealing. Linux: -EPERM.
    Denied,
    /// `F_SEAL_WRITE` while a shared mapping may write the file. Linux: -EBUSY.
    Busy,
}

/// `i_mmap_writable`: how many shared mappings may write the file, or
/// [`WRITES_DENIED`].
type WritableMappings = Arc<AtomicI32>;

/// `mapping_deny_writable`: no such mapping can be made any more.
const WRITES_DENIED: i32 = -1;

/// One mapping in [`WritableMappings`], with its parts and forked copies.
struct WritableMapping(WritableMappings);

impl Drop for WritableMapping {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wave-70 memfd_create backing: a tmpfs file (`shmem_file_setup`), and in
/// front of it a Linux-shaped seal word that write, truncate, fallocate and
/// mmap respect. As in any tmpfs file a page exists from the first store,
/// fault or `fallocate` of it on, every mapping and `read`/`write` share that
/// one page (a Wayland client and the compositor sharing a wl_shm pool), and
/// an access past the end is SIGBUS.
pub struct MemFdFile {
    file: TcbArc<dyn FileOps>,
    /// Held by whatever looks at the seals and then changes the file, and by
    /// whoever adds a seal (Linux: `inode_lock`): once a seal is set, no change
    /// that it forbids is still under way.
    change: Mutex<()>,
    seals: AtomicU32,
    writable_mappings: WritableMappings,
    /// Whether sealing is allowed (MFD_ALLOW_SEALING, MFD_NOEXEC_SEAL). When false,
    /// every F_ADD_SEALS returns -EPERM and F_GET_SEALS returns
    /// F_SEAL_SEAL — matching Linux's fixed default.
    allow_sealing: bool,
    /// This memfd's own inode: `memfd_create` -> `shmem_file_setup` gets a
    /// fresh inode on `shm_mnt`; `memfd_secret` one on `secretmem`.
    inode: narf_filesystem::inode_id::InodeId,
    /// Dentry name on the internal mount: `memfd:<name>` (`mm/memfd.c::
    /// memfd_alloc_file`) or `secretmem` (`mm/secretmem.c`).
    name: alloc::string::String,
    /// Its permission bits, which decide whether it may be executed.
    perms: u16,
    /// The filesystem ids of its creator (`inode_init_owner`).
    owners: (u32, u32),
    /// Its extended attributes (`shmem_xattr_handlers`). `None` for a file of
    /// `secretmem`, which has no handler for any.
    xattrs: Option<MemFdXattrs>,
}

type MemFdXattrs = narf_lib::sync::IrqSafeSpinLock<narf_filesystem::simple_xattr::Attrs>;

impl core::fmt::Debug for MemFdFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemFdFile")
            .field("len", &self.file.stat().size)
            .field("seals", &self.seals.load(Ordering::Relaxed))
            .field("allow_sealing", &self.allow_sealing)
            .finish()
    }
}

impl MemFdFile {
    /// `memfd_create(2)`: an inode on `shm_mnt` (`mm/memfd.c::
    /// memfd_alloc_file` -> `shmem_file_setup`).
    // LINUX-GAP: MFD_HUGETLB memfds live on the internal hugetlbfs mount
    // (`hugetlb_file_setup`), a different st_dev; NARF puts them on shm_mnt.
    ///
    /// `shmem_file_setup` gives it S_IRWXUGO, and MFD_NOEXEC_SEAL takes the
    /// execute bits away.
    pub fn new(flags: u32, name: &str) -> TcbArc<Self> {
        let noexec = flags & MFD_NOEXEC_SEAL != 0;
        Self::with_inode(
            flags,
            if noexec { 0o666 } else { 0o777 },
            narf_filesystem::inode_id::shmem_kernel_inode(),
            alloc::format!("memfd:{name}"),
            Some(MemFdXattrs::new(Default::default())),
            narf_filesystem::memfs::new_shmem_file(),
        )
    }

    /// `memfd_secret(2)`: an inode on the `secretmem` kern_mount
    /// (`mm/secretmem.c::secretmem_file_create`).
    pub fn new_secret() -> TcbArc<Self> {
        Self::with_inode(
            0,
            Mode::FILE_RW.perms,
            narf_filesystem::inode_id::PseudoFs::SecretMem.new_inode(),
            "secretmem".into(),
            None,
            narf_filesystem::memfs::new_secret_file(),
        )
    }

    fn with_inode(
        flags: u32,
        perms: u16,
        inode: narf_filesystem::inode_id::InodeId,
        name: alloc::string::String,
        xattrs: Option<MemFdXattrs>,
        file: TcbArc<dyn FileOps>,
    ) -> TcbArc<Self> {
        // `memfd_alloc_file`: MFD_NOEXEC_SEAL allows sealing too, and its first
        // seal keeps the execute bits away.
        let noexec = flags & MFD_NOEXEC_SEAL != 0;
        let allow = noexec || flags & MFD_ALLOW_SEALING != 0;
        // When sealing is not allowed, the read-side F_GET_SEALS
        // must return F_SEAL_SEAL per Linux man-page semantics.
        let initial_seals = if noexec {
            F_SEAL_EXEC
        } else if allow {
            0
        } else {
            F_SEAL_SEAL
        };
        TcbArc::new(Self {
            file,
            change: Mutex::new(()),
            seals: AtomicU32::new(initial_seals),
            writable_mappings: Arc::new(AtomicI32::new(0)),
            allow_sealing: allow,
            inode,
            name,
            perms,
            owners: crate::handlers::current_fs_ids(),
            xattrs,
        })
    }

    pub fn seals(&self) -> u32 {
        self.seals.load(Ordering::Acquire)
    }

    /// Whether it is a file of `secretmem`, not of tmpfs.
    fn is_secret(&self) -> bool {
        self.xattrs.is_none()
    }

    fn xattrs(&self) -> Result<&MemFdXattrs, FsError> {
        self.xattrs.as_ref().ok_or(FsError::Unsupported)
    }

    /// Add `new_seals` to the seal word. Returns Ok(()) on success,
    /// Err(()) when sealing is forbidden, F_SEAL_SEAL already set, or
    /// new_seals is out of range.
    pub fn add_seals(&self, new_seals: u32) -> Result<(), SealError> {
        // `mm/memfd.c::memfd_add_seals` validates the requested set BEFORE
        // it looks at what the file already carries:
        //
        //   if (seals & ~(unsigned int)F_ALL_SEALS) return -EINVAL;
        //   ...
        //   if (*file_seals & F_SEAL_SEAL) { error = -EPERM; }
        //
        // so an undefined seal bit is -EINVAL even on a file that could not
        // have been sealed anyway. A separate `allow_sealing` early-return
        // used to pre-empt this and answer -EPERM; it was also redundant,
        // because a memfd created without MFD_ALLOW_SEALING already starts
        // with F_SEAL_SEAL set and so fails the check below on its own.
        if (new_seals & !F_SEAL_ALL) != 0 {
            return Err(SealError::Invalid);
        }
        // Wait out a write or resize that began before the seal. That fails only
        // where the caller cannot wait at all.
        let Some(_change) = crate::handlers::poll_blocking(self.change.lock()) else {
            return Err(SealError::Denied);
        };
        let seals = self.seals();
        if seals & F_SEAL_SEAL != 0 {
            return Err(SealError::Denied);
        }
        // An executable file sealed against `chmod` is sealed against changes.
        let new_seals = if new_seals & F_SEAL_EXEC != 0 && self.perms & 0o111 != 0 {
            new_seals | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE
        } else {
            new_seals
        };
        // LINUX-GAP: `memfd_wait_for_pins` also waits, and then fails with EBUSY,
        // for pages that a transfer still under way has pinned.
        if new_seals & !seals & F_SEAL_WRITE != 0
            && self
                .writable_mappings
                .compare_exchange(0, WRITES_DENIED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(SealError::Busy);
        }
        self.seals.fetch_or(new_seals, Ordering::AcqRel);
        Ok(())
    }
}

impl FileOps for MemFdFile {
    /// Explicit FRAME declaration: shmem/page-cache state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    fn ino(&self) -> u64 {
        self.inode.ino
    }

    fn internal_name(&self) -> Option<alloc::string::String> {
        Some(self.name.clone())
    }

    fn owners(&self) -> (u32, u32) {
        self.owners
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let file = self.file.inode_attrs();
        narf_filesystem::InodeAttrs {
            atime_ns: file.atime_ns,
            ctime_ns: file.ctime_ns,
            mtime_ns: file.mtime_ns,
            has_times: file.has_times,
            flags: file.flags.filter(|_| !self.is_secret()),
            statx_flags: if self.is_secret() {
                0
            } else {
                file.statx_flags
            },
            ..self.inode.attrs()
        }
    }

    fn inode_flags(&self) -> u32 {
        self.file.inode_flags()
    }

    /// A file of `secretmem` is only mapped, and that keeps no access time.
    fn atime_needs_update(&self, relatime: bool) -> bool {
        !self.is_secret() && self.file.atime_needs_update(relatime)
    }

    fn update_atime(&self) {
        self.file.update_atime();
    }

    /// `shmem_fileattr_set`, which a file of `secretmem` does not have.
    fn fileattr_set<'a>(&'a self, attr: narf_filesystem::FileAttr) -> FsFuture<'a, ()> {
        if self.is_secret() {
            return Box::pin(async { Err(FsError::Unsupported) });
        }
        self.file.fileattr_set(attr)
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        self.file.set_times_async(atime_ns, mtime_ns)
    }

    // LINUX-GAP: Linux charges a memfd's attributes to the memory cgroup, which
    // counts no kernel memory here, so what limits those of a cgroup holds.
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let xattrs = self.xattrs()?;
            let value = value.to_vec();
            let old = narf_filesystem::simple_xattr::set(&mut xattrs.lock(), name, value, flags)?;
            drop(old);
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, alloc::vec::Vec<u8>> {
        Box::pin(async move {
            let value = self.xattrs()?.lock().get(name).cloned();
            value.map(alloc::vec::Vec::from).ok_or(FsError::NotFound)
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, alloc::vec::Vec<u8>> {
        Box::pin(async move { Ok(narf_filesystem::simple_xattr::names(&self.xattrs()?.lock())) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let old = self.xattrs()?.lock().remove(name);
            old.map(drop).ok_or(FsError::NotFound)
        })
    }

    fn splice_read_page(
        &self,
        offset: u64,
        max: usize,
    ) -> Result<Option<narf_filesystem::pipe_buffer::SplicePage>, FsError> {
        self.file.splice_read_page(offset, max)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.file.read(offset, buf)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let _change = self.change.lock().await;
            let seals = self.seals();
            // `mm/shmem.c::shmem_write_begin`: either write seal is EPERM.
            if (seals & F_SEAL_ANY_WRITE) != 0 {
                return Err(FsError::OperationNotPermitted);
            }
            let size = self.file.stat().size;
            // F_SEAL_GROW: only fill existing space.
            let buf =
                if (seals & F_SEAL_GROW) != 0 && offset.saturating_add(buf.len() as u64) > size {
                    if offset >= size {
                        return Err(FsError::OperationNotPermitted);
                    }
                    &buf[..(size - offset) as usize]
                } else {
                    buf
                };
            self.file.write(offset, buf).await
        })
    }

    fn stat(&self) -> Stat {
        let mut stat = self.file.stat();
        stat.mode.perms = self.perms;
        stat.mtime_cycles = 0;
        stat
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _change = self.change.lock().await;
            let seals = self.seals();
            let cur = self.file.stat().size;
            if len < cur && (seals & F_SEAL_SHRINK) != 0 {
                return Err(FsError::OperationNotPermitted);
            }
            if len > cur && (seals & F_SEAL_GROW) != 0 {
                return Err(FsError::OperationNotPermitted);
            }
            self.file.truncate(len).await
        })
    }

    fn fallocate_modes(&self) -> u32 {
        self.file.fallocate_modes()
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            const KEEP_SIZE: u32 = 0x01;
            const PUNCH_HOLE: u32 = 0x02;
            let _change = self.change.lock().await;
            let seals = self.seals();
            // `mm/shmem.c::shmem_fallocate`: a mode tmpfs does not have is
            // refused as that, whatever the seals.
            let sealed = match mode & !KEEP_SIZE {
                PUNCH_HOLE => (seals & F_SEAL_ANY_WRITE) != 0,
                0 => {
                    (seals & F_SEAL_GROW) != 0 && offset.saturating_add(len) > self.file.stat().size
                }
                _ => false,
            };
            if sealed {
                return Err(FsError::OperationNotPermitted);
            }
            self.file.fallocate(mode, offset, len).await
        })
    }

    fn seek<'a>(&'a self, offset: u64, whence: u32) -> FsFuture<'a, u64> {
        self.file.seek(offset, whence)
    }

    fn read_ahead<'a>(&'a self, offset: u64, len: u64, needed: u64) -> FsFuture<'a, ()> {
        self.file.read_ahead(offset, len, needed)
    }

    fn cachestat_range(&self, first: u64, last: u64) -> Option<narf_filesystem::CacheStat> {
        self.file.cachestat_range(first, last)
    }

    /// `MAP_SHARED` backing: the file's own page, made on the first fault, so
    /// that all mappers alias the same memory. This is what makes wl_shm work:
    /// the compositor sees the client's pixels.
    fn mmap_is_ram(&self) -> bool {
        true
    }

    fn is_shmem(&self) -> bool {
        true
    }

    /// The tmpfs file's. `secretmem_vm_ops` has no `set_policy`: there a policy
    /// belongs to the mapping.
    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        self.xattrs.is_some() && self.file.with_shared_policy(f)
    }

    fn supports_mmap_fault(&self) -> bool {
        true
    }

    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError> {
        self.file.mmap_fault(offset)
    }

    /// The tmpfs file takes its pages out of the mappings when it shrinks or
    /// gets a hole, and finds those of this memfd by its own identity.
    fn mmap_backing_identity(&self) -> usize {
        self.file.mmap_backing_identity()
    }

    /// `mm/memfd.c::check_write_seal`, reached from `do_mmap` after the
    /// file-mode checks: under either write seal a new `MAP_SHARED` mapping
    /// with `PROT_WRITE` is EPERM. Private mappings are copy-on-write, so
    /// their writability is irrelevant to the seal.
    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        const PROT_WRITE: u32 = 0x2;
        const MAP_TYPE: u32 = 0x0f;
        const MAP_PRIVATE: u32 = 0x02;
        let shared = flags & MAP_TYPE != MAP_PRIVATE;
        if shared && prot & PROT_WRITE != 0 && self.seals() & F_SEAL_ANY_WRITE != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(prot)
    }

    fn mmap_map_writable(&self) -> Result<Option<Arc<dyn MmapLifetime>>, FsError> {
        self.writable_mappings
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |mappings| {
                (mappings >= 0).then_some(mappings + 1)
            })
            .map_err(|_| FsError::OperationNotPermitted)?;
        Ok(Some(Arc::new(WritableMapping(Arc::clone(
            &self.writable_mappings,
        )))))
    }

    /// The read-only shared mapping that a write seal still allows loses
    /// `VM_MAYWRITE` (`check_write_seal` again), so a later
    /// `mprotect(PROT_WRITE)` is EACCES.
    fn mmap_shared_max_prot(&self, _offset: u64, _prot: u32) -> u32 {
        const PROT_READ: u32 = 0x1;
        const PROT_EXEC: u32 = 0x4;
        if self.seals() & F_SEAL_ANY_WRITE != 0 {
            PROT_READ | PROT_EXEC
        } else {
            7
        }
    }
}
