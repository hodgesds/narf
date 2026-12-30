// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Time namespaces (`CLONE_NEWTIME`), as `kernel/time/namespace.c` has them.
//!
//! A time namespace shifts CLOCK_MONOTONIC and CLOCK_BOOTTIME, with the
//! clocks derived from them, by a constant each. A restored container uses it
//! to find these clocks where they were on the machine it came from.
//!
//! A task has two: the one whose clocks it reads (`nsproxy->time_ns`), and the
//! one its next child or program gets (`time_ns_for_children`).
//! `unshare(CLONE_NEWTIME)` and `clone3` make the second. A task goes from one
//! to the other when it is forked without CLONE_VM, or at execve, and
//! `setns(2)` changes both. The offsets are written to
//! `/proc/<pid>/timens_offsets` before the first task goes in, and are fixed
//! from then on.
//!
//! The kernel itself runs on the host's clocks. A time that a program reads
//! has the offset added ([`shifted`]), and an absolute time that it gives has
//! it taken off ([`ktime_to_host`]). Relative times need neither. The vDSO
//! reads the offsets from a page of the namespace's own
//! ([`crate::vdso::join_time_ns`]).

use narf_scheduler::narf_time::hrtimer::ClockId;

#[cfg(feature = "container")]
pub use imp::*;

/// `KTIME_MAX`: Linux's `ktime_t` is signed.
const KTIME_MAX: u64 = i64::MAX as u64;

/// How far the current task's time namespace moves `clock`, in ns: 0 for a
/// clock that no namespace moves (`timens_add_monotonic`,
/// `timens_add_boottime`).
pub(crate) fn current_offset_ns(clock: ClockId) -> i64 {
    #[cfg(feature = "container")]
    if matches!(clock, ClockId::Monotonic | ClockId::Boottime) {
        return imp::offset_ns_of(crate::handlers::current_task_id(), clock);
    }
    let _ = clock;
    0
}

/// `ns` on the host's `clock` as the current task sees it. The sum is signed
/// in Linux: a time from before the namespace's zero is negative, which this
/// returns as `timens_add_boottime_ns` does, wrapped.
pub(crate) fn shifted(clock: ClockId, ns: u64) -> u64 {
    ns.wrapping_add_signed(current_offset_ns(clock))
}

/// `timens_ktime_to_host`: the absolute time `value` that the current task
/// gave for `clock`, on the host's clock. 0 is in the past.
pub(crate) fn ktime_to_host(clock: ClockId, value: u64) -> u64 {
    to_host(value, current_offset_ns(clock))
}

/// `do_timens_ktime_to_host`.
fn to_host(value: u64, offset: i64) -> u64 {
    if offset == 0 {
        return value;
    }
    let value = value.min(KTIME_MAX) as i64;
    if value < offset {
        // Before the namespace's own zero: it has passed.
        return 0;
    }
    value.checked_sub(offset).map_or(KTIME_MAX, |ns| ns as u64)
}

/// A clock value in ns, as a `timespec64`'s normalised halves.
pub(crate) fn timespec_of(ns: u64) -> (i64, i64) {
    let ns = ns as i64;
    (ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000))
}

#[cfg(feature = "container")]
mod imp {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

    use narf_filesystem::{FileOps, FileType, FsError, FsFuture, InodeAttrs, Mode, Stat};
    use narf_lib::errno::{EINVAL, ENOMEM};
    use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
    use narf_lib::tcb_arena::TcbArc;
    use narf_memory::frame::PhysFrame;
    use narf_memory::{alloc_frame, free_frame, AddressSpace, PhysAddr};
    use narf_scheduler::narf_time::hrtimer::{clock_now, ClockId};

    use crate::handlers::{self, OpenerCred, CAP_SYS_TIME};
    use crate::namespaces::{
        alloc_ns_id, init_ns_id, ns_tree_remove, ns_type, register_ns, NsId, UserNamespace,
    };
    use crate::ns_ucount::NsKind;

    /// `CLONE_NEWTIME`. In CSIGNAL, so clone(2) cannot pass it, only clone3
    /// and unshare.
    pub const CLONE_NEWTIME: u64 = 0x0000_0080;
    const CLONE_VM: u64 = 0x0000_0100;

    const NSEC_PER_SEC: i64 = 1_000_000_000;
    /// `KTIME_SEC_MAX`.
    const KTIME_SEC_MAX: i64 = i64::MAX / NSEC_PER_SEC;

    /// One offset, a `timespec64`: `nsec` is in `0..NSEC_PER_SEC`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Offset {
        pub sec: i64,
        pub nsec: i64,
    }

    impl Offset {
        fn ns(self) -> i64 {
            self.sec
                .saturating_mul(NSEC_PER_SEC)
                .saturating_add(self.nsec)
        }
    }

    /// `struct timens_offsets`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Offsets {
        pub monotonic: Offset,
        pub boottime: Offset,
    }

    #[derive(Debug)]
    struct State {
        offsets: Offsets,
        /// `frozen_offsets`: a task has gone in, or it is the initial
        /// namespace.
        frozen: bool,
    }

    /// `struct time_namespace`.
    #[derive(Debug)]
    pub struct TimeNamespace {
        pub(crate) id: NsId,
        /// The user namespace that owns it (`None` = the initial one).
        owner: Option<Arc<UserNamespace>>,
        state: IrqSafeSpinLock<State>,
        /// The offsets of a frozen namespace, for the tasks in it. A task goes
        /// in only after they are stored.
        monotonic_ns: AtomicI64,
        boottime_ns: AtomicI64,
        /// What the vDSO reads the offsets from (`vvar_page`), which the
        /// initial namespace has no need of.
        page: Option<PhysAddr>,
        /// Whose count of time namespaces it is in.
        charged_to: Option<u32>,
        /// `clone_time_ns` allocates it with GFP_KERNEL_ACCOUNT.
        _memory: narf_memory::KernelCharge,
    }

    impl TimeNamespace {
        fn new(
            id: NsId,
            owner: Option<Arc<UserNamespace>>,
            state: State,
            page: Option<PhysAddr>,
            charged_to: Option<u32>,
        ) -> Arc<Self> {
            let owner_id = owner.as_ref().map_or(0, |ns| ns.id());
            let ns = Arc::new(Self {
                id,
                owner,
                state: IrqSafeSpinLock::new(state),
                monotonic_ns: AtomicI64::new(0),
                boottime_ns: AtomicI64::new(0),
                page,
                charged_to,
                _memory: narf_memory::KernelCharge::current_anyway(size_of::<Self>() as u64),
            });
            register_ns(&ns, ns_type::TIME, owner_id);
            ns
        }

        /// `clone_time_ns`: a namespace that starts with the offsets of `from`
        /// (`None` = the initial namespace). `uid` has been charged for it,
        /// and is no longer once it is gone, also if this fails with -ENOMEM.
        pub(crate) fn clone_from(
            from: Option<&Arc<Self>>,
            owner: Option<Arc<UserNamespace>>,
            uid: u32,
        ) -> Result<Arc<Self>, i64> {
            let Ok(page) = alloc_frame() else {
                crate::ns_ucount::release_global(uid, NsKind::Time);
                return Err(ENOMEM);
            };
            let page = page.start_address();
            crate::vdso::clear_time_ns_page(page);
            let state = State {
                offsets: from.map(|ns| ns.offsets()).unwrap_or_default(),
                frozen: false,
            };
            Ok(Self::new(
                alloc_ns_id(),
                owner,
                state,
                Some(page),
                Some(uid),
            ))
        }

        pub fn id(&self) -> NsId {
            self.id
        }

        /// The user namespace that owns this one, the initial one if it was
        /// not made inside another.
        pub fn owner_user_ns(&self) -> Arc<UserNamespace> {
            self.owner
                .clone()
                .unwrap_or_else(crate::namespaces::global_user)
        }

        pub fn offsets(&self) -> Offsets {
            self.state.lock().offsets
        }

        fn offset_ns(&self, clock: ClockId) -> i64 {
            match clock {
                ClockId::Monotonic => self.monotonic_ns.load(Ordering::Acquire),
                ClockId::Boottime => self.boottime_ns.load(Ordering::Acquire),
                _ => 0,
            }
        }

        /// `timens_set_vvar_page`: a task goes in, so the offsets are final.
        fn freeze(&self) {
            let mut state = self.state.lock();
            if state.frozen {
                return;
            }
            let monotonic = state.offsets.monotonic.ns();
            let boottime = state.offsets.boottime.ns();
            if let Some(page) = self.page {
                crate::vdso::write_time_ns_page(page, monotonic, boottime);
            }
            self.monotonic_ns.store(monotonic, Ordering::Release);
            self.boottime_ns.store(boottime, Ordering::Release);
            state.frozen = true;
        }

        /// The rest of `proc_timens_set_offset`, once the writer is known to
        /// have CAP_SYS_TIME.
        fn set_offsets(&self, new: &[(ClockId, Offset)]) -> Result<(), FsError> {
            for &(clock, offset) in new {
                if !(-KTIME_SEC_MAX..=KTIME_SEC_MAX).contains(&offset.sec) {
                    return Err(FsError::OutOfRange);
                }
                let (now_sec, now_nsec) = super::timespec_of(clock_now(clock));
                let carry = i64::from(now_nsec + offset.nsec >= NSEC_PER_SEC);
                // Halved, so that KTIME_MAX stays out of reach.
                if !(0..=KTIME_SEC_MAX / 2).contains(&(now_sec + offset.sec + carry)) {
                    return Err(FsError::OutOfRange);
                }
            }
            let mut state = self.state.lock();
            if state.frozen {
                return Err(FsError::PermissionDenied);
            }
            for &(clock, offset) in new {
                match clock {
                    ClockId::Monotonic => state.offsets.monotonic = offset,
                    _ => state.offsets.boottime = offset,
                }
            }
            Ok(())
        }
    }

    impl Drop for TimeNamespace {
        fn drop(&mut self) {
            ns_tree_remove(self.id);
            if let Some(uid) = self.charged_to {
                crate::ns_ucount::release_global(uid, NsKind::Time);
            }
            if let Some(page) = self.page {
                // An address space that still has the page mapped holds a
                // reference of its own.
                free_frame(PhysFrame::new(page));
            }
        }
    }

    /// `init_time_ns`: no offsets, and none can be set.
    static INITIAL: OnceLock<Arc<TimeNamespace>> = OnceLock::new();

    pub fn initial() -> &'static Arc<TimeNamespace> {
        INITIAL.get_or_init(|| {
            let state = State {
                offsets: Offsets::default(),
                frozen: true,
            };
            TimeNamespace::new(init_ns_id::TIME, None, state, None, None)
        })
    }

    /// Put the initial namespace into the namespace tree, again after a test
    /// emptied it.
    pub(crate) fn register_initial() {
        register_ns(initial(), ns_type::TIME, 0);
    }

    /// A task's `nsproxy->time_ns` and `nsproxy->time_ns_for_children`. `None`
    /// is the initial namespace.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct Slots {
        own: Option<Arc<TimeNamespace>>,
        for_children: Option<Arc<TimeNamespace>>,
    }

    fn id_of(ns: &Option<Arc<TimeNamespace>>) -> NsId {
        ns.as_ref().map_or(init_ns_id::TIME, |ns| ns.id())
    }

    impl Slots {
        /// `timens_on_fork`: the task that is to run in `space` goes into the
        /// namespace meant for children. `space` still has the clock page of
        /// the one it leaves.
        fn enter(&mut self, space: &AddressSpace) -> Result<(), i64> {
            if id_of(&self.own) != id_of(&self.for_children) {
                commit(&self.for_children, space)?;
                self.own = self.for_children.clone();
            }
            Ok(())
        }
    }

    /// `timens_commit`: a task that runs in `space` goes into `ns`.
    fn commit(ns: &Option<Arc<TimeNamespace>>, space: &AddressSpace) -> Result<(), i64> {
        if let Some(ns) = ns {
            ns.freeze();
        }
        let page = ns.as_ref().and_then(|ns| ns.page);
        crate::vdso::join_time_ns(space, page).map_err(|_| ENOMEM)
    }

    /// The tasks that are not all in the initial namespace.
    static BY_TASK: IrqSafeSpinLock<BTreeMap<u64, Slots>> = IrqSafeSpinLock::new(BTreeMap::new());
    /// How many those are, so that a clock read need not take the lock while
    /// there are none.
    static TASKS: AtomicUsize = AtomicUsize::new(0);

    fn slots_of(task: u64) -> Option<Slots> {
        if TASKS.load(Ordering::Acquire) == 0 {
            return None;
        }
        BY_TASK.lock().get(&task).cloned()
    }

    /// Give `task` the namespaces `slots`.
    pub(crate) fn install(task: u64, slots: Slots) {
        let mut tasks = BY_TASK.lock();
        let old = if slots.own.is_none() && slots.for_children.is_none() {
            tasks.remove(&task)
        } else {
            tasks.insert(task, slots)
        };
        TASKS.store(tasks.len(), Ordering::Release);
        // Dropping the last reference takes other locks.
        drop(tasks);
        drop(old);
    }

    pub(super) fn offset_ns_of(task: u64, clock: ClockId) -> i64 {
        if TASKS.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let tasks = BY_TASK.lock();
        tasks
            .get(&task)
            .and_then(|slots| slots.own.as_ref())
            .map_or(0, |ns| ns.offset_ns(clock))
    }

    /// The namespace whose clocks `task` reads.
    pub fn ns_of(task: u64) -> Arc<TimeNamespace> {
        slots_of(task)
            .and_then(|slots| slots.own)
            .unwrap_or_else(|| initial().clone())
    }

    /// The namespace that the next child or program of `task` gets.
    pub fn ns_for_children_of(task: u64) -> Arc<TimeNamespace> {
        slots_of(task)
            .and_then(|slots| slots.for_children)
            .unwrap_or_else(|| initial().clone())
    }

    /// `unshare(CLONE_NEWTIME)`, whose namespace is ready: for children.
    pub(crate) fn set_for_children(task: u64, ns: Arc<TimeNamespace>) {
        let mut slots = slots_of(task).unwrap_or_default();
        slots.for_children = Some(ns);
        install(task, slots);
    }

    /// A namespace for `unshare(CLONE_NEWTIME)` in `task`, as
    /// [`TimeNamespace::clone_from`] makes it.
    pub(crate) fn unshared(
        task: u64,
        owner: Option<Arc<UserNamespace>>,
        uid: u32,
    ) -> Result<Arc<TimeNamespace>, i64> {
        let from = slots_of(task).and_then(|slots| slots.for_children);
        TimeNamespace::clone_from(from.as_ref(), owner, uid)
    }

    /// The part of `copy_namespaces` that can fail, before the child exists:
    /// what the child that `parent` makes with `flags` starts with, or `None`
    /// where it shares what the parent has. `owner` and `uid` are for a
    /// namespace that CLONE_NEWTIME makes. `child_as` is the child's address
    /// space, not yet in use unless it is the parent's own (CLONE_VM).
    pub(crate) fn prepare_child(
        parent: u64,
        flags: u64,
        owner: Option<Arc<UserNamespace>>,
        uid: u32,
        child_as: &AddressSpace,
    ) -> Result<Option<Slots>, i64> {
        let mut slots = match slots_of(parent) {
            Some(slots) => slots,
            None if flags & CLONE_NEWTIME == 0 => return Ok(None),
            None => Slots::default(),
        };
        if flags & CLONE_NEWTIME != 0 {
            let ns = TimeNamespace::clone_from(slots.for_children.as_ref(), owner, uid)?;
            slots.for_children = Some(ns);
        }
        // A child in its parent's memory reads the same clock page, so it
        // stays in the same namespace.
        if flags & CLONE_VM == 0 {
            slots.enter(child_as)?;
        }
        Ok(Some(slots))
    }

    /// `exec_task_namespaces`: `task` gets the new image `space`, which starts
    /// with the clocks of the initial namespace.
    pub(crate) fn exec(task: u64, space: &AddressSpace) -> Result<(), i64> {
        let Some(mut slots) = slots_of(task) else {
            return Ok(());
        };
        if id_of(&slots.own) == id_of(&slots.for_children) {
            return commit(&slots.own, space);
        }
        slots.enter(space)?;
        install(task, slots);
        Ok(())
    }

    /// `current_is_single_threaded`, for the current task `task`: it is the
    /// only thread, and nobody else runs in the same memory.
    pub(crate) fn single_threaded(task: u64) -> bool {
        if !handlers::thread_group_empty(task) {
            return false;
        }
        let Some(space) = handlers::current_address_space() else {
            return true;
        };
        if space.scheduler_user_tasks() <= 1 {
            return true;
        }
        // The count also has those that only look at the memory, such as a
        // reader of `/proc/<pid>/mem`.
        let mut shared = false;
        crate::task::for_each_identity(|other, _| {
            shared = other != task
                && handlers::address_space_of_task(other)
                    .is_some_and(|theirs| theirs.identity() == space.identity());
            !shared
        });
        !shared
    }

    /// The rest of `timens_install`, after its checks, and `commit_nsset`: the
    /// current task `task` goes into `ns`, and so will its children.
    pub(crate) fn join(task: u64, ns: &Arc<TimeNamespace>) -> Result<(), i64> {
        let ns = (ns.id() != init_ns_id::TIME).then(|| ns.clone());
        if let Some(space) = handlers::current_address_space() {
            commit(&ns, &space)?;
        } else if let Some(ns) = &ns {
            ns.freeze();
        }
        install(
            task,
            Slots {
                own: ns.clone(),
                for_children: ns,
            },
        );
        Ok(())
    }

    /// `child` has the namespaces of `parent`, whatever it had.
    pub(crate) fn inherit(parent: u64, child: u64) {
        if TASKS.load(Ordering::Acquire) != 0 {
            install(child, slots_of(parent).unwrap_or_default());
        }
    }

    /// Drop the references of a task that is gone.
    pub(crate) fn release_task(task: u64) {
        if TASKS.load(Ordering::Acquire) != 0 {
            install(task, Slots::default());
        }
    }

    #[doc(hidden)]
    pub(crate) fn __test_reset() {
        let old = core::mem::take(&mut *BY_TASK.lock());
        TASKS.store(0, Ordering::Release);
        drop(old);
    }

    /// Put `task`, and its children, into a new time namespace that moves the
    /// clocks by these many ns.
    #[doc(hidden)]
    pub(crate) fn __test_enter(task: u64, monotonic: i64, boottime: i64) -> Result<(), i64> {
        let ns = TimeNamespace::clone_from(None, None, u32::MAX)?;
        let offset = |ns: i64| Offset {
            sec: ns.div_euclid(NSEC_PER_SEC),
            nsec: ns.rem_euclid(NSEC_PER_SEC),
        };
        ns.state.lock().offsets = Offsets {
            monotonic: offset(monotonic),
            boottime: offset(boottime),
        };
        join(task, &ns)
    }

    // ── /proc/<pid>/timens_offsets ──────────────────────────────────

    /// An open `/proc/<pid>/timens_offsets`. Reads and writes look the
    /// process up each time, and a write needs the capability of who opened
    /// the file (`file_ns_capable`).
    struct TimensOffsets {
        pid: u64,
        ino: u64,
        owners: (u32, u32),
        opener: OpenerCred,
        /// Where the last write(2) left the file position. Linux's does not
        /// move it.
        written: AtomicU64,
    }

    /// Open `/proc/<pid>/timens_offsets`, with the inode number and the owners
    /// the path has.
    pub fn proc_offsets_open(pid: u64, ino: u64, owners: (u32, u32)) -> TcbArc<dyn FileOps> {
        TcbArc::new(TimensOffsets {
            pid,
            ino,
            owners,
            opener: OpenerCred::current(),
            written: AtomicU64::new(0),
        })
    }

    /// CLOCK_BOOTTIME's offset for the current task, for the `/proc` files
    /// that show the time since boot.
    pub fn proc_boottime_offset() -> i64 {
        super::current_offset_ns(ClockId::Boottime)
    }

    impl TimensOffsets {
        /// Where the file position `offset` is in Linux, which a write to this
        /// file leaves alone. Below the last write it is that of a pread(2).
        fn position(&self, offset: u64) -> u64 {
            let written = self.written.load(Ordering::Relaxed);
            offset.checked_sub(written).unwrap_or(offset)
        }

        /// The namespace that the process's children get
        /// (`timens_for_children_get`): -ESRCH without a process, `None` for
        /// one that has exited (`exit_task_namespaces`).
        fn target(&self) -> Result<Option<Arc<TimeNamespace>>, FsError> {
            let task = handlers::pid_to_task_raw(self.pid).ok_or(FsError::NoSuchProcess)?;
            let task_ref = crate::task::task_get(task).ok_or(FsError::NoSuchProcess)?;
            let exited = task_ref.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE;
            Ok((!exited).then(|| ns_for_children_of(task)))
        }

        /// `timens_offsets_show`.
        fn show(&self) -> Result<String, FsError> {
            let mut text = String::new();
            if let Some(ns) = self.target()? {
                let offsets = ns.offsets();
                for (name, offset) in [
                    ("monotonic", offsets.monotonic),
                    ("boottime", offsets.boottime),
                ] {
                    let _ = writeln!(text, "{name:<10} {:>10} {:>9}", offset.sec, offset.nsec);
                }
            }
            Ok(text)
        }

        /// `timens_offsets_write`.
        fn store(&self, bytes: &[u8]) -> Result<usize, FsError> {
            let (offsets, used) = parse_offsets(bytes).ok_or(FsError::InvalidData)?;
            let ns = self.target()?.ok_or(FsError::NoSuchProcess)?;
            if !self.opener.capable(&ns.owner_user_ns(), CAP_SYS_TIME) {
                return Err(FsError::OperationNotPermitted);
            }
            ns.set_offsets(&offsets)?;
            Ok(used)
        }
    }

    impl FileOps for TimensOffsets {
        fn ino(&self) -> u64 {
            self.ino
        }
        fn inode_attrs(&self) -> InodeAttrs {
            InodeAttrs {
                dev: narf_filesystem::procfs::proc_dev(),
                ..Default::default()
            }
        }
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move {
                let text = self.show()?;
                let start = usize::try_from(self.position(offset))
                    .unwrap_or(usize::MAX)
                    .min(text.len());
                let count = buf.len().min(text.len() - start);
                buf[..count].copy_from_slice(&text.as_bytes()[start..start + count]);
                Ok(count)
            })
        }
        fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move {
                if self.position(offset) != 0 || buf.len() >= 4096 {
                    return Err(FsError::InvalidData);
                }
                let used = self.store(buf)?;
                self.written.store(offset + used as u64, Ordering::Relaxed);
                Ok(used)
            })
        }
        /// `seq_lseek`.
        fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
            let from = match whence {
                0 => 0,
                1 => self.position(pos),
                _ => return Some(Err(EINVAL)),
            };
            Some(match from.checked_add_signed(offset) {
                Some(to) => {
                    self.written.store(0, Ordering::Relaxed);
                    Ok(to)
                }
                None => Err(EINVAL),
            })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mtime_cycles: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o644,
                },
            }
        }
        fn owners(&self) -> (u32, u32) {
            self.owners
        }
    }

    /// `sscanf`'s way over a line.
    struct Scan<'a>(&'a [u8]);

    /// `isspace`.
    fn is_space(b: &u8) -> bool {
        matches!(b, b' ' | b'\t'..=b'\r')
    }

    impl<'a> Scan<'a> {
        fn skip_spaces(&mut self) {
            let spaces = self.0.iter().take_while(|b| is_space(b));
            self.0 = &self.0[spaces.count()..];
        }

        /// `%<max>s`.
        fn word(&mut self, max: usize) -> Option<&'a [u8]> {
            self.skip_spaces();
            let len = self.0.iter().take(max).take_while(|b| !is_space(b)).count();
            let (word, rest) = self.0.split_at(len);
            self.0 = rest;
            (len != 0).then_some(word)
        }

        /// `%lu`, or `%lld` when `signed`. Too many digits wrap.
        fn number(&mut self, signed: bool) -> Option<u64> {
            self.skip_spaces();
            let negative = signed && self.0.first() == Some(&b'-');
            if negative {
                self.0 = &self.0[1..];
            }
            let digits = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
            let (number, rest) = self.0.split_at(digits);
            self.0 = rest;
            let value = number.iter().fold(0u64, |value, b| {
                value.wrapping_mul(10).wrapping_add(u64::from(b - b'0'))
            });
            (digits != 0).then_some(if negative {
                value.wrapping_neg()
            } else {
                value
            })
        }
    }

    /// The lines of a write to `timens_offsets`, at most two, and how many of
    /// its bytes they take up. `None` is -EINVAL.
    fn parse_offsets(bytes: &[u8]) -> Option<(alloc::vec::Vec<(ClockId, Offset)>, usize)> {
        const MAX: usize = 2;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let text = &bytes[..end];
        let mut offsets = alloc::vec::Vec::with_capacity(MAX);
        let mut at = 0;
        loop {
            let line = &text[at..];
            let newline = line.iter().position(|&b| b == b'\n');
            let mut scan = Scan(&line[..newline.unwrap_or(line.len())]);
            let name = scan.word(9)?;
            let sec = scan.number(true)? as i64;
            let nsec = scan.number(false)?;
            if nsec >= NSEC_PER_SEC as u64 {
                return None;
            }
            let clock = match name {
                b"monotonic" | b"1" => ClockId::Monotonic,
                b"boottime" | b"7" => ClockId::Boottime,
                _ => return None,
            };
            let nsec = nsec as i64;
            offsets.push((clock, Offset { sec, nsec }));
            match newline {
                Some(newline) if at + newline + 1 < text.len() => at += newline + 1,
                _ => return Some((offsets, bytes.len())),
            }
            if offsets.len() == MAX {
                return Some((offsets, at));
            }
        }
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `do_timens_ktime_to_host`: off comes the offset, and what that takes out
    /// of `ktime_t`'s range is in the past or never.
    fn smoke_time_ns_ktime_to_host() -> TestResult {
        for (value, offset, want) in [
            (5, 0, 5),
            (u64::MAX, 0, u64::MAX),
            (100, 40, 60),
            (40, 40, 0),
            (39, 40, 0),
            (0, 40, 0),
            (100, -40, 140),
            (0, -40, 40),
            (KTIME_MAX - 10, -40, KTIME_MAX),
            (u64::MAX, 40, KTIME_MAX - 40),
        ] {
            if to_host(value, offset) != want {
                return TestResult::Fail("an absolute time is not moved as Linux moves it");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/time-ns", smoke_time_ns_ktime_to_host);

    /// A time before the clock's zero has a negative `tv_sec`, and never a
    /// negative `tv_nsec`.
    fn smoke_time_ns_timespec_is_normalised() -> TestResult {
        for (ns, want) in [
            (1_500_000_000i64, (1, 500_000_000)),
            (0, (0, 0)),
            (-1, (-1, 999_999_999)),
            (-1_500_000_000, (-2, 500_000_000)),
        ] {
            if timespec_of(ns as u64) != want {
                return TestResult::Fail("timespec_of is not normalised");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/time-ns", smoke_time_ns_timespec_is_normalised);
}
