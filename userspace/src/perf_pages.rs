// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the page tables say of a sample's addresses when it is taken:
//! `perf_virt_to_phys` and `perf_get_page_size` of Linux
//! `kernel/events/core.c`.

use narf_linux_perf_uapi::{
    PERF_SAMPLE_CODE_PAGE_SIZE, PERF_SAMPLE_DATA_PAGE_SIZE, PERF_SAMPLE_PHYS_ADDR,
};
use narf_memory::AddressSpace;

/// The sample bits that ask for something of [`SampledPages`].
pub(super) const SAMPLED: u64 =
    PERF_SAMPLE_PHYS_ADDR | PERF_SAMPLE_DATA_PAGE_SIZE | PERF_SAMPLE_CODE_PAGE_SIZE;

/// Of the instruction and the address of one sample; 0 for what is not known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SampledPages {
    /// `perf_sample_data::phys_addr`
    pub(super) phys_addr: u64,
    /// `perf_sample_data::data_page_size`
    pub(super) data_page_size: u64,
    /// `perf_sample_data::code_page_size`
    pub(super) code_page_size: u64,
}

impl SampledPages {
    /// For a staged sample.
    pub(super) fn words(self) -> [u64; 3] {
        [self.phys_addr, self.data_page_size, self.code_page_size]
    }

    /// The inverse of [`Self::words`].
    pub(super) fn of_words([phys_addr, data_page_size, code_page_size]: [u64; 3]) -> Self {
        Self {
            phys_addr,
            data_page_size,
            code_page_size,
        }
    }

    /// For a sample of the running task at `ip` that is about `addr`, 0 for
    /// none. For any context: a lock that is not free leaves what it guards 0.
    pub(super) fn of(ip: u64, addr: u64) -> Self {
        narf_lib::sync::without_interrupts(|| {
            let space = narf_scheduler::try_current_address_space();
            Self::in_space(ip, addr, space.as_deref())
        })
    }

    /// The same with `space` as the program's memory, with interrupts masked.
    fn in_space(ip: u64, addr: u64, space: Option<&AddressSpace>) -> Self {
        let is_user = |address: u64| address != 0 && address >> 63 == 0;
        let mut reader = if is_user(ip) || is_user(addr) {
            space.and_then(AddressSpace::nofault_reader)
        } else {
            None
        };
        let mut size_at = |address: u64| {
            if is_user(address) {
                reader
                    .as_mut()
                    .map_or(0, |reader| reader.page_size(address))
            } else {
                // SAFETY: interrupts are masked. 0 is no kernel address.
                unsafe { narf_memory::kernel_page_size(address) }
            }
        };
        let (data_page_size, code_page_size) = (size_at(addr), size_at(ip));
        let phys_addr = if is_user(addr) {
            reader.as_mut().and_then(|reader| reader.phys_addr(addr))
        } else {
            narf_memory::kernel_phys_addr(addr)
        };
        Self {
            phys_addr: phys_addr.map_or(0, narf_memory::PhysAddr::raw),
            data_page_size,
            code_page_size,
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────

/// A page of the program and one of the kernel are told with their size and
/// frame; what is not mapped, or not to be looked at now, is 0.
#[cfg(feature = "kernel-test")]
fn smoke_perf_sampled_pages() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_memory::{Region, RegionPerms, VirtAddr};
    const BASE: u64 = 0x0000_0071_4500_0000;
    let Ok(frame) = narf_memory::alloc_frame() else {
        return TestResult::Skip("no memory for the fixture");
    };
    let phys = frame.start_address();
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("no memory for the fixture");
    };
    // The region owns the frame from here on and frees it.
    let mapped = space.map_region(Region {
        base: VirtAddr::new(BASE),
        len: 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
        phys: alloc::vec![phys].into(),
    });
    if mapped.is_err() {
        return TestResult::Skip("no memory for the fixture");
    }
    let sample = |ip, addr| {
        narf_lib::sync::without_interrupts(|| SampledPages::in_space(ip, addr, Some(&space)))
    };
    let user = sample(BASE + 8, BASE + 0x123);
    let expected = SampledPages {
        phys_addr: phys.raw() + 0x123,
        data_page_size: 4096,
        code_page_size: 4096,
    };
    if user != expected {
        return TestResult::Fail("a page of the program was not looked up");
    }
    if sample(BASE + 4096, 0) != SampledPages::default() {
        return TestResult::Fail("a page that is not mapped was found");
    }
    let direct = phys.kernel_ptr::<u8>() as u64 + 0x10;
    let kernel = sample(0, direct);
    if kernel.phys_addr != phys.raw() + 0x10
        || !matches!(kernel.data_page_size, 0x1000 | 0x20_0000 | 0x4000_0000)
        || kernel.code_page_size != 0
    {
        return TestResult::Fail("an address of the direct map was not looked up");
    }
    let locked = space.nofault_reader();
    if locked.is_none() || sample(BASE, BASE) != SampledPages::default() {
        return TestResult::Fail("a sample waited for the region tables");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_sampled_pages);
