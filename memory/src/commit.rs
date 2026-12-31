// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How much memory programs may ask for: `vm.overcommit_memory` and
//! `vm_committed_as` (Linux `mm/util.c`, `__vm_enough_memory`).
//!
//! `vm_committed_as` is how many pages all programs could still fill: their
//! private writable mappings, and shared memory. Every part of it is held by a
//! [`Committed`], which gives it back when it goes away: that of an address space
//! by its table of mappings, that of shared memory by the object. So no path that
//! fails, and no exit, can leave a part of the count behind.
//!
//! The count is kept in batches for each CPU, like Linux's `percpu_counter`: a
//! mapping made or removed touches a shared cache line only now and then.

use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU64, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::OnceLock;

use crate::reclaim::{overcommit_mode, OvercommitMode};

/// Kilobytes to pages.
const KB_SHIFT: u32 = 2;

#[repr(align(64))]
struct CpuCell(AtomicI64);

/// `vm_committed_as`, but for what the CPUs have not added yet.
static COMMITTED: AtomicI64 = AtomicI64::new(0);
static CPU_COMMITTED: [CpuCell; MAX_CPUS] = [const { CpuCell(AtomicI64::new(0)) }; MAX_CPUS];

/// `sysctl_overcommit_ratio`, in hundredths.
static RATIO: AtomicI32 = AtomicI32::new(50);
/// `sysctl_overcommit_kbytes`; 0 uses the ratio.
static KBYTES: AtomicU64 = AtomicU64::new(0);

const UNSET: u64 = u64::MAX;
/// `sysctl_admin_reserve_kbytes` and `sysctl_user_reserve_kbytes`.
static ADMIN_RESERVE: AtomicU64 = AtomicU64::new(UNSET);
static USER_RESERVE: AtomicU64 = AtomicU64::new(UNSET);

/// `vm.overcommit_ratio`.
pub fn overcommit_ratio() -> i32 {
    RATIO.load(Ordering::Relaxed)
}

/// `overcommit_ratio_handler`: the ratio counts from now on. It can be any int
/// (`proc_dointvec`).
pub fn set_overcommit_ratio(percent: i32) {
    RATIO.store(percent, Ordering::Relaxed);
    KBYTES.store(0, Ordering::Relaxed);
}

/// `vm.overcommit_kbytes`.
pub fn overcommit_kbytes() -> u64 {
    KBYTES.load(Ordering::Relaxed)
}

/// `overcommit_kbytes_handler`: the size counts from now on, and the ratio reads 0.
pub fn set_overcommit_kbytes(kbytes: u64) {
    KBYTES.store(kbytes, Ordering::Relaxed);
    RATIO.store(0, Ordering::Relaxed);
}

/// The most that the kernel takes for each reserve by itself, in kilobytes.
const ADMIN_RESERVE_MAX: u64 = 8 * 1024;
const USER_RESERVE_MAX: u64 = 128 * 1024;

fn free_kbytes() -> u64 {
    (crate::frame::stats().free as u64) << KB_SHIFT
}

/// A reserve in kilobytes: what was set, or else a 32nd of the free memory, `most`
/// at most (`init_admin_reserve`, `init_user_reserve`).
fn reserve(set: &AtomicU64, most: u64) -> u64 {
    match set.load(Ordering::Relaxed) {
        UNSET => {
            let kbytes = (free_kbytes() / 32).min(most);
            // As it was at the first look, like Linux's at boot.
            match set.compare_exchange(UNSET, kbytes, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => kbytes,
                Err(other) => other,
            }
        }
        kbytes => kbytes,
    }
}

/// `vm.admin_reserve_kbytes`: what mode 2 keeps for tasks with `CAP_SYS_ADMIN`.
pub fn admin_reserve_kbytes() -> u64 {
    reserve(&ADMIN_RESERVE, ADMIN_RESERVE_MAX)
}

pub fn set_admin_reserve_kbytes(kbytes: u64) {
    ADMIN_RESERVE.store(kbytes.min(UNSET - 1), Ordering::Relaxed);
}

/// `vm.user_reserve_kbytes`: what mode 2 keeps from a single large process, so that
/// its user can still run another program.
pub fn user_reserve_kbytes() -> u64 {
    reserve(&USER_RESERVE, USER_RESERVE_MAX)
}

pub fn set_user_reserve_kbytes(kbytes: u64) {
    USER_RESERVE.store(kbytes.min(UNSET - 1), Ordering::Relaxed);
}

/// Settle both reserves while the memory is still free. Called once at boot.
pub fn init() {
    let _ = (admin_reserve_kbytes(), user_reserve_kbytes());
}

/// What a reserve of `kbytes` is once memory came, with `free` kilobytes free: one
/// below its default maximum `most` is taken anew, and what an operator set to more,
/// or to 0, stays.
fn reserve_with_more(kbytes: u64, most: u64, free: u64) -> u64 {
    if kbytes > 0 && kbytes < most {
        (free / 32).min(most)
    } else {
        kbytes
    }
}

/// The same once memory went: a reserve of more than is `free` is taken anew.
fn reserve_with_less(kbytes: u64, most: u64, free: u64) -> u64 {
    if kbytes > free {
        (free / 32).min(most)
    } else {
        kbytes
    }
}

/// `reserve_mem_notifier` (`mm/mmap.c`): memory was added to the machine or, unless
/// `came`, taken from it.
pub(crate) fn memory_changed(came: bool) {
    let free = free_kbytes();
    for (name, set, most) in [
        ("vm.user_reserve_kbytes", &USER_RESERVE, USER_RESERVE_MAX),
        ("vm.admin_reserve_kbytes", &ADMIN_RESERVE, ADMIN_RESERVE_MAX),
    ] {
        let was = reserve(set, most);
        let kbytes = if came {
            reserve_with_more(was, most, free)
        } else {
            reserve_with_less(was, most, free)
        };
        if kbytes != was {
            set.store(kbytes, Ordering::Relaxed);
            if !came {
                log(Message::ReserveReset { name, kbytes });
            }
        }
    }
}

/// `vm_committed_as_batch`: how many pages a CPU may keep to itself. Smaller where
/// the count is compared with a limit.
pub fn batch() -> i64 {
    batch_in(overcommit_mode())
}

fn batch_in(mode: OvercommitMode) -> i64 {
    let cpus = u64::from(narf_lib::smp::cpu_count().max(1));
    let share = if mode == OvercommitMode::Never {
        256
    } else {
        4
    };
    let of_memory = crate::frame::managed_pages() / cpus / share;
    of_memory.max(cpus * 2).clamp(32, i32::MAX as u64) as i64
}

/// `vm_acct_memory`: `pages` more; fewer if negative (`vm_unacct_memory`).
fn acct(pages: i64) {
    if pages == 0 {
        return;
    }
    let cell = &CPU_COMMITTED[current_cpu().min(MAX_CPUS - 1)].0;
    let now = cell.fetch_add(pages, Ordering::Relaxed) + pages;
    // Most calls end at the first test and need not know the batch.
    if now.unsigned_abs() >= 32 && now.unsigned_abs() >= batch().unsigned_abs() {
        COMMITTED.fetch_add(cell.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }
}

/// Add what each CPU has kept (`sync_overcommit_as`), when mode 2 begins to go by
/// the count.
pub(crate) fn sync() {
    for cell in &CPU_COMMITTED {
        COMMITTED.fetch_add(cell.0.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }
}

/// `vm_memory_committed`: the count in pages, exactly.
pub fn memory_committed() -> u64 {
    let kept: i64 = (CPU_COMMITTED.iter())
        .map(|cell| cell.0.load(Ordering::Relaxed))
        .sum();
    (COMMITTED.load(Ordering::Relaxed) + kept).max(0) as u64
}

/// `vm_commit_limit`: how many pages mode 2 lets programs ask for.
pub fn commit_limit() -> u64 {
    let allowed = match overcommit_kbytes() {
        0 => {
            let huge = crate::hugetlb::hugetlb_total_bytes() / crate::PAGE_SIZE;
            let ram = (crate::frame::managed_pages()).saturating_sub(huge);
            // An int among unsigned longs: one below 0 is no limit in
            // effect. Spell that out rather than relying on the
            // wrapping product, which is 0 when no RAM is managed yet.
            match overcommit_ratio() {
                ratio if ratio < 0 => u64::MAX / 100,
                ratio => ram.wrapping_mul(ratio as u64) / 100,
            }
        }
        kbytes => kbytes >> KB_SHIFT,
    };
    allowed.saturating_add(crate::swap::total_swap_pages())
}

/// A line for the kernel log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The current task was refused memory.
    Refused { bytes: u64 },
    /// A reserve was more than the free memory, and was taken anew.
    ReserveReset { name: &'static str, kbytes: u64 },
    /// The current task wrote `what` to `vm.drop_caches`.
    DroppedCaches { what: u64 },
}

/// What this crate, which knows no tasks, has to ask about the current one. All are
/// called with an address space's lock held, or with one of a file: they take
/// spinlocks at most, none that a page fault holds.
#[derive(Copy, Clone, Debug)]
pub struct CurrentTask {
    /// Whether it has `CAP_SYS_ADMIN` in the first user namespace
    /// (`cap_vm_enough_memory`).
    pub is_admin: fn() -> bool,
    /// The size of its address space in pages (`current->mm->total_vm`); `None` for a
    /// kernel task.
    pub total_vm: fn() -> Option<u64>,
    /// Write a line to the kernel log, now or as soon as that is possible.
    pub log: fn(Message),
}

static CURRENT_TASK: OnceLock<CurrentTask> = OnceLock::new();

/// Install what answers for the current task. The first one stays.
pub fn install_current_task(current: CurrentTask) {
    let _ = CURRENT_TASK.set(current);
}

fn is_admin() -> bool {
    CURRENT_TASK
        .get()
        .is_some_and(|current| (current.is_admin)())
}

/// The size of the current task's address space, where the mode looks at it.
fn current_total_vm() -> Option<u64> {
    if overcommit_mode() != OvercommitMode::Never {
        return None;
    }
    CURRENT_TASK.get().and_then(|current| (current.total_vm)())
}

pub(crate) fn log(message: Message) {
    if let Some(current) = CURRENT_TASK.get() {
        (current.log)(message);
    }
}

/// More pages than `vm.overcommit_memory` allows: `ENOMEM`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NotEnough;

/// `__vm_enough_memory` for `pages` that were added already. `total_vm`: the size of
/// the address space they are for, in pages.
fn is_enough(pages: u64, total_vm: Option<u64>) -> bool {
    match overcommit_mode() {
        OvercommitMode::Always => true,
        // Only what can never fit is refused.
        OvercommitMode::Heuristic => {
            let ram = crate::frame::managed_pages();
            pages <= ram.saturating_add(crate::swap::total_swap_pages())
        }
        OvercommitMode::Never => {
            let mut allowed = commit_limit();
            if let Some(total_vm) = total_vm {
                let reserve = user_reserve_kbytes() >> KB_SHIFT;
                allowed = allowed.saturating_sub((total_vm / 32).min(reserve));
            }
            let committed = COMMITTED.load(Ordering::Relaxed).max(0) as u64;
            let for_admins = admin_reserve_kbytes() >> KB_SHIFT;
            committed < allowed.saturating_sub(for_admins) || (committed < allowed && is_admin())
        }
    }
}

/// Whether what programs were promised is still allowed now that `gone` pages of swap
/// do not count any more, for a task whose address space has `total_vm` pages. A
/// refusal is logged.
pub fn still_enough(gone: u64, total_vm: Option<u64>) -> bool {
    let enough = is_enough(0, total_vm);
    if !enough {
        log(Message::Refused {
            bytes: gone * crate::PAGE_SIZE,
        });
    }
    enough
}

/// A holder's part of `vm_committed_as`. It goes when the holder does.
#[derive(Debug, Default)]
pub struct Committed {
    pages: u64,
}

impl Committed {
    pub const fn new() -> Self {
        Self { pages: 0 }
    }

    /// The pages held.
    pub const fn pages(&self) -> u64 {
        self.pages
    }

    /// `security_vm_enough_memory_mm`: hold `pages` more, unless that is more than
    /// `vm.overcommit_memory` allows. `total_vm`: the size of the address space they
    /// are for, in pages. The kernel log gets a line for a refusal.
    pub fn charge(&mut self, pages: u64, total_vm: Option<u64>) -> Result<(), NotEnough> {
        let charged = self.try_charge(pages, total_vm);
        if charged.is_err() {
            log(Message::Refused {
                bytes: pages.saturating_mul(crate::PAGE_SIZE),
            });
        }
        charged
    }

    /// [`Self::charge`] for a caller that has another way if it is refused.
    pub fn try_charge(&mut self, pages: u64, total_vm: Option<u64>) -> Result<(), NotEnough> {
        if pages == 0 {
            return Ok(());
        }
        // Counted first, so that of two at the same time one sees the other.
        acct(pages as i64);
        if is_enough(pages, total_vm) {
            self.pages += pages;
            Ok(())
        } else {
            acct(-(pages as i64));
            Err(NotEnough)
        }
    }

    /// Hold `pages` of shared memory without a reservation (`VM_NORESERVE`), which an
    /// object gets at once for the current task: they are allowed if the last one is
    /// (`shmem_acct_blocks`, which asks for each).
    pub fn of_shared_pages(pages: u64) -> Result<Self, NotEnough> {
        let mut held = Self::new();
        if pages == 0 {
            return Ok(held);
        }
        acct(pages as i64);
        held.pages = pages;
        if is_enough(1, current_total_vm()) {
            return Ok(held);
        }
        drop(held);
        log(Message::Refused {
            bytes: crate::PAGE_SIZE,
        });
        Err(NotEnough)
    }

    /// Hold what `other` does, too.
    pub fn join(&mut self, mut other: Self) {
        self.pages += core::mem::take(&mut other.pages);
    }

    /// Hold `pages` in all, without asking.
    #[inline]
    pub fn settle(&mut self, pages: u64) {
        if pages != self.pages {
            acct(pages as i64 - self.pages as i64);
            self.pages = pages;
        }
    }
}

/// One page of a tmpfs file or a memfd, which counts from when the file gets it
/// (`shmem_acct_blocks` with `VM_NORESERVE`) until it goes with the page.
#[derive(Debug)]
pub struct CommittedPage(());

impl CommittedPage {
    /// For the current task, whatever address space the file is mapped in.
    pub fn new() -> Result<Self, NotEnough> {
        Self::new_for(current_total_vm())
    }

    fn new_for(total_vm: Option<u64>) -> Result<Self, NotEnough> {
        let mut page = Committed::new();
        page.charge(1, total_vm)?;
        page.pages = 0;
        Ok(Self(()))
    }
}

impl Drop for CommittedPage {
    fn drop(&mut self) {
        acct(-1);
    }
}

/// What an object of shared memory holds: all of its size from the start
/// (`shmem_acct_size`), or with `VM_NORESERVE` its pages one by one as it gets them
/// (`shmem_acct_blocks`).
#[derive(Debug)]
pub struct SharedCommit {
    by_page: bool,
    pages: AtomicU64,
}

impl SharedCommit {
    /// For `bytes` of shared memory that a task with an address space of `total_vm`
    /// pages makes.
    pub fn of_size(bytes: u64, total_vm: Option<u64>) -> Result<Self, NotEnough> {
        let mut size = Committed::new();
        size.charge(bytes.div_ceil(crate::PAGE_SIZE), total_vm)?;
        Ok(Self {
            by_page: false,
            pages: AtomicU64::new(core::mem::take(&mut size.pages)),
        })
    }

    pub const fn by_page() -> Self {
        Self {
            by_page: true,
            pages: AtomicU64::new(0),
        }
    }

    /// The object is to get a page.
    pub fn add_page(&self) -> Result<(), NotEnough> {
        if self.by_page {
            core::mem::forget(CommittedPage::new()?);
            self.pages.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// The object did not keep the page.
    pub fn remove_page(&self) {
        if self.by_page {
            self.pages.fetch_sub(1, Ordering::Relaxed);
            acct(-1);
        }
    }
}

impl Drop for SharedCommit {
    fn drop(&mut self) {
        acct(-(*self.pages.get_mut() as i64));
    }
}

impl Clone for Committed {
    /// Who copies a holder has committed nothing yet.
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl Drop for Committed {
    fn drop(&mut self) {
        self.settle(0);
    }
}

#[cfg(feature = "kernel-test")]
pub(crate) mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Puts the settings of `vm.overcommit_*` back.
    pub(crate) struct Settings {
        mode: OvercommitMode,
        ratio: i32,
        kbytes: u64,
    }

    impl Settings {
        /// Mode 2 with a limit of `pages` for a task without rights.
        pub(crate) fn never(pages: u64) -> Self {
            let was = Self::save();
            let swap = crate::swap::total_swap_pages();
            let kbytes = (pages << KB_SHIFT) + admin_reserve_kbytes();
            set_overcommit_kbytes(kbytes.saturating_sub(swap << KB_SHIFT).max(1 << KB_SHIFT));
            crate::reclaim::set_overcommit_mode(OvercommitMode::Never as u8);
            was
        }

        pub(crate) fn save() -> Self {
            Self {
                mode: overcommit_mode(),
                ratio: overcommit_ratio(),
                kbytes: overcommit_kbytes(),
            }
        }
    }

    impl Drop for Settings {
        fn drop(&mut self) {
            RATIO.store(self.ratio, Ordering::Relaxed);
            KBYTES.store(self.kbytes, Ordering::Relaxed);
            crate::reclaim::set_overcommit_mode(self.mode as u8);
        }
    }

    /// So many pages that mode 2 sees a quarter of them at once, on any CPU, and that
    /// it is more than what it keeps for administrators.
    pub(crate) fn room_for_test() -> u64 {
        (batch_in(OvercommitMode::Never) as u64 * 8).max(4096)
    }

    /// What each mode of `vm.overcommit_memory` refuses, and that a refusal leaves
    /// nothing behind.
    fn smoke_commit_modes_refuse_as_linux_does() -> TestResult {
        let too_much = crate::frame::managed_pages() + crate::swap::total_swap_pages() + 1;
        let _settings = Settings::save();
        let mut held = Committed::new();
        crate::reclaim::set_overcommit_mode(OvercommitMode::Always as u8);
        if held.charge(too_much, None).is_err() || held.pages() != too_much {
            return TestResult::Fail("mode 1 refused something");
        }
        held.settle(0);
        crate::reclaim::set_overcommit_mode(OvercommitMode::Heuristic as u8);
        if held.charge(too_much, None).is_ok() || held.pages() != 0 {
            return TestResult::Fail("mode 0 took more than there is");
        }
        if held.charge(too_much - 1, None).is_err() {
            return TestResult::Fail("mode 0 refused what there is");
        }
        held.settle(0);

        // More than what a CPU keeps to itself for a time.
        let room = room_for_test();
        let settings = Settings::never(memory_committed() + room);
        if held.charge(room * 2, None).is_ok() || held.pages() != 0 {
            return TestResult::Fail("mode 2 went over its limit");
        }
        if held.charge(room / 2, None).is_err() || held.pages() != room / 2 {
            return TestResult::Fail("mode 2 refused what is below its limit");
        }
        // A large process leaves a part of it to others.
        if user_reserve_kbytes() >= room << KB_SHIFT
            && held.charge(room / 4, Some(room * 32)).is_ok()
        {
            return TestResult::Fail("mode 2 kept nothing from a large process");
        }
        // Nor does one get the last of it page by page, as shared memory.
        let last = room / 4 - 1;
        if user_reserve_kbytes() >= room << KB_SHIFT && held.charge(last, None).is_ok() {
            let small = CommittedPage::new_for(Some(32));
            let large = CommittedPage::new_for(Some(room * 32));
            if small.is_err() || large.is_ok() {
                return TestResult::Fail("a page of shared memory asks without its task");
            }
        }
        if held.clone().pages() != 0 {
            return TestResult::Fail("a copy holds pages that nobody counted");
        }
        drop(settings);
        TestResult::Pass
    }
    kernel_test_in!("memory/commit", smoke_commit_modes_refuse_as_linux_does);

    /// What an address space holds follows its mappings, a fork asks for as much
    /// again, and it all goes with them.
    fn smoke_commit_follows_an_address_space() -> TestResult {
        use crate::{AddressSpace, AddressSpaceError, Region, RegionPerms, VirtAddr};

        let before = memory_committed();
        let room = room_for_test();
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        let lazy = RegionPerms::READ | RegionPerms::ANON_MERGEABLE;
        let base = VirtAddr::new(0x0000_0080_0000_0000);
        let map = |at: u64, pages: u64, perms: RegionPerms| {
            space.map_region(Region {
                base: VirtAddr::new(base.as_u64() + at * crate::PAGE_SIZE),
                len: pages * crate::PAGE_SIZE,
                perms,
                phys: alloc::vec::Vec::new().into(),
            })
        };
        if map(0, room, lazy | RegionPerms::WRITE).is_err()
            || map(room, 8, lazy).is_err()
            || map(
                room + 8,
                8,
                lazy | RegionPerms::WRITE | RegionPerms::NORESERVE,
            )
            .is_err()
        {
            return TestResult::Fail("the fixture was not mapped");
        }
        if space.committed_pages() != room || memory_committed() != before + room {
            return TestResult::Fail("not just the private writable mapping counts");
        }
        if space.total_vm() != room + 16 || space.total_vm_hint() != room + 16 {
            return TestResult::Fail("the size of the address space is not that of its mappings");
        }
        {
            let _settings = Settings::never(memory_committed() + room / 4);
            // SAFETY: the space is live and nothing runs in it.
            let refused = unsafe { space.clone_for_fork() };
            if !matches!(refused, Err(AddressSpaceError::AllocationFailed)) {
                return TestResult::Fail("a fork went over the limit");
            }
        }
        if memory_committed() != before + room {
            return TestResult::Fail("a refused fork left something behind");
        }
        // SAFETY: as above.
        let Ok(child) = (unsafe { space.clone_for_fork() }) else {
            return TestResult::Fail("the fork failed");
        };
        if child.committed_pages() != room || memory_committed() != before + 2 * room {
            return TestResult::Fail("the child's mappings do not count");
        }
        drop(child);
        if space.unmap_region(base).is_err()
            || space.committed_pages() != 0
            || space.total_vm_hint() != 16
        {
            return TestResult::Fail("an unmapped region counts");
        }
        // `munmap` of one whole mapping goes another way.
        if map(0, 4, lazy | RegionPerms::WRITE).is_err() || space.committed_pages() != 4 {
            return TestResult::Fail("the range was not mapped again");
        }
        if space.punch_fixed(base, 4 * crate::PAGE_SIZE).is_err()
            || space.committed_pages() != 0
            || memory_committed() != before
        {
            return TestResult::Fail("a mapping that was taken out counts");
        }
        if map(0, 4, lazy | RegionPerms::WRITE).is_err() {
            return TestResult::Fail("the range was not mapped a third time");
        }
        drop(space);
        if memory_committed() != before {
            return TestResult::Fail("an address space that is gone counts");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/commit", smoke_commit_follows_an_address_space);

    /// Shared memory holds its size, or its pages, until it goes.
    fn smoke_commit_of_shared_memory_goes_with_it() -> TestResult {
        let before = memory_committed();
        let held = || memory_committed().wrapping_sub(before);
        let Ok(whole) = SharedCommit::of_size(3 * crate::PAGE_SIZE + 1, None) else {
            return TestResult::Fail("four pages were refused");
        };
        if held() != 4 || whole.add_page().is_err() || held() != 4 {
            return TestResult::Fail("a page counts in addition to the size");
        }
        let pages = SharedCommit::by_page();
        if pages.add_page().is_err() || pages.add_page().is_err() || held() != 6 {
            return TestResult::Fail("two pages were not counted");
        }
        pages.remove_page();
        let Ok(page) = CommittedPage::new() else {
            return TestResult::Fail("a page was refused");
        };
        if held() != 6 {
            return TestResult::Fail("a page that is not kept counts");
        }
        drop((whole, pages, page));
        let too_much = (crate::frame::managed_pages() + crate::swap::total_swap_pages() + 1)
            .saturating_mul(crate::PAGE_SIZE);
        let settings = Settings::save();
        crate::reclaim::set_overcommit_mode(OvercommitMode::Heuristic as u8);
        let refused = SharedCommit::of_size(too_much, None).is_err();
        drop(settings);
        if !refused || held() != 0 {
            return TestResult::Fail("shared memory that is gone counts");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/commit", smoke_commit_of_shared_memory_goes_with_it);

    /// Pages that an object without a reservation gets at once are allowed as if it got
    /// them one by one.
    fn smoke_commit_of_shared_pages_goes_by_the_last_one() -> TestResult {
        let _settings = Settings::save();
        let before = memory_committed();
        // Together they could never fit, which mode 0 does not ask of single pages.
        crate::reclaim::set_overcommit_mode(OvercommitMode::Heuristic as u8);
        let more_than_fits = crate::frame::managed_pages() + crate::swap::total_swap_pages() + 1;
        let held = Committed::of_shared_pages(more_than_fits);
        if held.is_err() || memory_committed() != before + more_than_fits {
            return TestResult::Fail("mode 0 refused pages that come one by one");
        }
        drop(held);
        let room = room_for_test();
        let _never = Settings::never(before + room);
        let some = Committed::of_shared_pages(room / 2);
        if some.as_ref().map(Committed::pages) != Ok(room / 2)
            || memory_committed() != before + room / 2
        {
            return TestResult::Fail("mode 2 refused pages that are allowed");
        }
        if Committed::of_shared_pages(room * 2).is_ok() || memory_committed() != before + room / 2 {
            return TestResult::Fail("mode 2 allowed more pages than its limit");
        }
        drop(some);
        if memory_committed() != before {
            return TestResult::Fail("pages count that nobody holds");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/commit",
        smoke_commit_of_shared_pages_goes_by_the_last_one
    );

    /// `reserve_mem_notifier`: a reserve that the kernel took follows the memory, one
    /// that an operator set stays as long as there is so much.
    fn smoke_commit_reserves_follow_the_memory() -> TestResult {
        const MOST: u64 = 8 * 1024;
        let more = |kbytes, free| reserve_with_more(kbytes, MOST, free);
        if [more(100, 6400), more(100, 1 << 30)] != [200, MOST]
            || [more(0, 6400), more(2 * MOST, 6400)] != [0, 2 * MOST]
        {
            return TestResult::Fail("memory that came did not raise the kernel's reserve alone");
        }
        let less = |kbytes, free| reserve_with_less(kbytes, MOST, free);
        if [less(6400, 6400), less(2 * MOST, 6400)] != [6400, 200] {
            return TestResult::Fail("a reserve is more than the memory that is left");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/commit", smoke_commit_reserves_follow_the_memory);

    /// Setting the ratio or the size turns the other one off.
    fn smoke_commit_limit_follows_the_last_setting() -> TestResult {
        let _settings = Settings::save();
        let swap = crate::swap::total_swap_pages();
        set_overcommit_kbytes(4000);
        if commit_limit() != 1000 + swap || overcommit_ratio() != 0 {
            return TestResult::Fail("the limit is not overcommit_kbytes and swap");
        }
        set_overcommit_ratio(50);
        let huge = crate::hugetlb::hugetlb_total_bytes() / crate::PAGE_SIZE;
        let half = crate::frame::managed_pages().saturating_sub(huge) / 2;
        if commit_limit() != half + swap || overcommit_kbytes() != 0 {
            return TestResult::Fail("the limit is not half of the memory and swap");
        }
        // More than there can be, and no less than that for a task without rights.
        set_overcommit_ratio(-1);
        if overcommit_ratio() != -1
            || commit_limit() < (i64::MAX / 100) as u64
            || commit_limit() > i64::MAX as u64
        {
            return TestResult::Fail("a ratio below 0 does not lift the limit");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/commit", smoke_commit_limit_follows_the_last_setting);
}
