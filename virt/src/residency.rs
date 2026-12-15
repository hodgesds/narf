// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! vCPU residency wiring for `KVM_RUN` (tracker #3436,
//! residency slice): the honest run gate, the production
//! HSAVE allocator, and the checkout contract that lets the
//! chardev bridge drop its lock across guest dispatch.
//!
//! Linux parity (arch/x86/kvm/x86.c, arch/x86/kvm/svm/svm.c):
//! a vCPU is *loaded* on a CPU before entry
//! (`kvm_arch_vcpu_load` → `svm_vcpu_load`, which enables
//! SVM on that CPU via the per-CPU usage count in
//! `svm_hardware_enable`) and *unloaded* when it leaves
//! (`svm_vcpu_put` → `svm_hardware_disable` at the last
//! user). Load/unload are driven by the scheduler preempt
//! notifier, so they always execute on the CPU whose
//! `EFER.SVME`/`MSR_VM_HSAVE_PA` they program, and the
//! vCPU thread cannot migrate between load and `VMRUN`
//! without an unload/load pair in between.
//!
//! NARF has no preempt notifier yet, so this slice takes
//! the sound subset: residency is acquired per `KVM_RUN`
//! checkout and released at checkin, with the caller
//! pinned to one CPU (preemption disabled) from checkout
//! through checkin. That makes enable, entry and disable
//! execute on the same CPU by construction — the property
//! Linux gets from the notifier — at the cost of toggling
//! `EFER.SVME` and allocating/freeing the HSAVE page per
//! run when a CPU has no other resident vCPU. The
//! refcount in [`crate::svm_cpu`] already supports the
//! loaded-residency model; when a preempt notifier exists,
//! checkout/checkin become load/unload and the per-run
//! toggle disappears without an ABI change. Holding a
//! residency across runs *without* the notifier would be
//! unsound: a vCPU thread that migrates between runs
//! cannot disable SVM on the CPU it left from the CPU it
//! landed on (`HardwareSvmOps::disable` acts on the
//! executing CPU), so the old CPU would keep a stale
//! HSAVE/`SVME` pair owned by nobody.
//!
//! The run gate ([`RunGate`]) is the other half: a
//! constructed backend is necessary, not sufficient, to
//! enter a guest. Entry additionally requires the memory
//! manager's pin authority (memslots backed by real pins,
//! so NPT leaves cannot point at pages the VMM has
//! unmapped — #3701, wired) and XSAVE areas (without
//! them guest vector state is neither saved nor
//! isolated from the host's; wired by the XSAVE bridge
//! slice, which derives the flag from the boot host
//! mask at bridge construction). Until both are wired
//! — on a host with no usable XSAVE mask, the XSAVE
//! flag alone — checkout refuses with
//! `ENOSYS` before allocating or enabling anything, and
//! `KVM_RUN` keeps answering `ENOSYS` + `FAIL_ENTRY`
//! exactly as it did when `run_backend` returned `None`.
//! The gate is explicit state set by the bridge owner, not
//! a cfg or a comment, so flipping it is a one-line,
//! reviewable change in the slice that lands each
//! precondition — and fixtures can open it against fake
//! enablement ops to prove the residency path without
//! touching MSRs or entering a guest.

use alloc::vec::Vec;

use crate::abi::Errno;
use crate::backend::{BridgePageSource, BridgePages};
use crate::svm_cpu::HsaveAllocator;

/// Why `KVM_RUN` checkout is refused even though a backend
/// is constructed. Ordered by the critical path: pin
/// authority first (#3701), XSAVE areas second.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RunGateClosed {
    /// Memslots are not backed by real MM pins. Entering
    /// would run a guest whose RAM the host cannot prove
    /// pinned. (Wired on main by #3701; the production
    /// bridge sets this flag, fixtures may clear it.)
    PinAuthorityMissing,
    /// The backend was constructed without XSAVE areas
    /// (`xsave: None`, a host with no usable XSAVE mask):
    /// guest XMM/YMM/ZMM state would alias the host
    /// thread's, an isolation hole, not a performance
    /// detail.
    XsaveAreasMissing,
}

impl RunGateClosed {
    /// Linux-shaped errno for the `KVM_RUN` path. `ENOSYS`
    /// matches the dispatch layer's no-backend answer, so a
    /// VMM sees no ABI change when the gate flips.
    pub fn errno(self) -> Errno {
        Errno::Enosys
    }
}

/// The preconditions for guest entry beyond a constructed
/// backend. Default is fully closed; the bridge owner
/// (devfs adapter) sets each flag only in the slice that
/// wires that precondition end to end.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RunGate {
    /// Real MM pin authority backs memslots (#3701 merged
    /// and wired through the bridge).
    pub pin_authority: bool,
    /// Backends are constructed with XSAVE areas, so guest
    /// vector state is saved/restored around entry. Set by
    /// the production bridge constructor from the boot
    /// host mask, never by hand.
    pub xsave_areas: bool,
}

impl RunGate {
    /// Fully closed: the default/fixture state.
    /// Production on main today is `{pin_authority:
    /// true, xsave_areas: <host mask usable>}` — both
    /// preconditions wired (#3701 pin authority, XSAVE
    /// bridge slice).
    pub const CLOSED: Self = Self {
        pin_authority: false,
        xsave_areas: false,
    };

    /// Fully open: every entry precondition wired. Used by
    /// fixtures against fake enablement ops; production
    /// opens the gate flag by flag as slices land.
    pub const OPEN: Self = Self {
        pin_authority: true,
        xsave_areas: true,
    };

    /// `None` when entry may proceed, else the first
    /// missing precondition on the critical path.
    pub fn closed_reason(self) -> Option<RunGateClosed> {
        if !self.pin_authority {
            Some(RunGateClosed::PinAuthorityMissing)
        } else if !self.xsave_areas {
            Some(RunGateClosed::XsaveAreasMissing)
        } else {
            None
        }
    }

    pub fn is_open(self) -> bool {
        self.closed_reason().is_none()
    }
}

/// Production [`HsaveAllocator`] over the bridge's page
/// source: one zeroed, pinned 4 KiB page per enabled CPU,
/// allocated lazily at first residency on that CPU and
/// returned to the source only after SVM is disabled there
/// (the [`crate::svm_cpu`] manager calls `free_hsave`
/// strictly after disable, or after a failed enable, so
/// the CPU can no longer write host state into the page).
///
/// The allocator owns a second page-source instance rather
/// than borrowing the bridge's: the enablement manager
/// lives inside the bridge, and a self-borrow would make
/// every checkout fight the borrow checker for no gain —
/// the production source is the stateless frame allocator,
/// so two instances name the same allocator. Fixtures give
/// it a scripted source with its own PA range.
#[derive(Debug)]
pub struct BridgeHsaveAllocator<S: BridgePageSource> {
    source: S,
    /// Live HSAVE blocks, retained so `free_hsave` can
    /// return the exact block by physical address. At most
    /// one per enabled CPU.
    live: Vec<BridgePages>,
}

impl<S: BridgePageSource> BridgeHsaveAllocator<S> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            live: Vec::new(),
        }
    }

    /// HSAVE pages currently allocated (one per enabled
    /// CPU), for fixtures and diagnostics.
    pub fn live_pages(&self) -> usize {
        self.live.len()
    }
}

impl<S: BridgePageSource> HsaveAllocator for BridgeHsaveAllocator<S> {
    fn alloc_hsave(&mut self, _cpu: u32) -> Option<u64> {
        let mut block = self.source.alloc_pages(1)?;
        // The HSAVE area is host state the CPU writes on
        // VMRUN; hand it over zeroed, never with a previous
        // owner's bytes in it.
        block.zero();
        let pa = block.pa();
        self.live.push(block);
        Some(pa)
    }

    fn free_hsave(&mut self, _cpu: u32, hsave_pa: u64) {
        // The manager frees exactly the pages it allocated,
        // once each. A miss is a bridge bug, not guest
        // input; leaking the block (never returning it to
        // the source) is the safe failure — freeing a page
        // the CPU might still write host state into is not.
        if let Some(pos) = self.live.iter().position(|b| b.pa() == hsave_pa) {
            let block = self.live.remove(pos);
            self.source.free_pages(block);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    #[test]
    fn gate_reports_first_missing_precondition() {
        assert_eq!(
            RunGate::CLOSED.closed_reason(),
            Some(RunGateClosed::PinAuthorityMissing)
        );
        assert_eq!(
            RunGate {
                pin_authority: true,
                xsave_areas: false,
            }
            .closed_reason(),
            Some(RunGateClosed::XsaveAreasMissing)
        );
        assert_eq!(RunGate::OPEN.closed_reason(), None);
        assert!(RunGate::OPEN.is_open());
        assert!(!RunGate::default().is_open());
        assert_eq!(RunGateClosed::PinAuthorityMissing.errno(), Errno::Enosys);
        assert_eq!(RunGateClosed::XsaveAreasMissing.errno(), Errno::Enosys);
    }

    /// Scripted page source: boxed buffers, invented PAs,
    /// alloc/free accounting (mirrors the backend fixture).
    #[derive(Debug, Default)]
    struct FixtureSource {
        next_pa: u64,
        live_pages: usize,
        fail: bool,
    }

    impl BridgePageSource for FixtureSource {
        fn alloc_pages(&mut self, pages: usize) -> Option<BridgePages> {
            if self.fail {
                return None;
            }
            if self.next_pa == 0 {
                self.next_pa = 0x2000_0000;
            }
            let pa = self.next_pa;
            self.next_pa += (pages as u64) * 4096;
            self.live_pages += pages;
            // Poisoned contents: the allocator must zero.
            let buf = alloc::vec![0xa5u64; pages * 512].into_boxed_slice();
            let ptr = Box::leak(buf).as_mut_ptr().cast::<u8>();
            // SAFETY: leaked boxed buffer of `pages * 4096`
            // bytes, exclusively owned until `free_pages`
            // reconstructs it; PA is invented but no guest
            // ever enters in fixtures.
            Some(unsafe { BridgePages::new(ptr, pa, pages) })
        }

        fn free_pages(&mut self, pages: BridgePages) {
            self.live_pages -= pages.pages();
            // SAFETY: reconstructs the exact boxed slice
            // leaked in `alloc_pages`, once.
            drop(unsafe {
                Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                    pages.ptr().cast::<u64>(),
                    pages.pages() * 512,
                ))
            });
        }
    }

    #[test]
    fn hsave_allocator_zeroes_retains_and_returns_pages() {
        let mut alloc = BridgeHsaveAllocator::new(FixtureSource::default());
        let pa0 = alloc.alloc_hsave(0).unwrap();
        let pa1 = alloc.alloc_hsave(1).unwrap();
        assert_eq!(pa0, 0x2000_0000);
        assert_eq!(pa1, 0x2000_1000);
        assert_eq!(alloc.live_pages(), 2);
        // Zeroed on the way out, poison gone.
        for block in &alloc.live {
            // SAFETY: fixture blocks are live boxed buffers
            // of one page each, exclusively owned here.
            let bytes = unsafe { core::slice::from_raw_parts(block.ptr(), 4096) };
            assert!(bytes.iter().all(|&b| b == 0));
        }
        // Free returns exactly that block to the source.
        alloc.free_hsave(0, pa0);
        assert_eq!(alloc.live_pages(), 1);
        assert_eq!(alloc.source.live_pages, 1);
        // Unknown PA: leak-safe no-op, never a wild free.
        alloc.free_hsave(0, 0xdead_0000);
        assert_eq!(alloc.live_pages(), 1);
        alloc.free_hsave(1, pa1);
        assert_eq!(alloc.live_pages(), 0);
        assert_eq!(alloc.source.live_pages, 0);
        // Exhaustion is None (manager maps it to ENOMEM).
        alloc.source.fail = true;
        assert_eq!(alloc.alloc_hsave(0), None);
    }
}
