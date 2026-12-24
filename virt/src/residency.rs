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

/// Steal-time accounting decision (#4171 items 2/6; Linux
/// `kvm_steal_time` + steal_time struct, arch/x86/kvm/x86.c): the
/// steal page carries cumulative stolen ns, a version, flags, and
/// the preempted byte. Accounting brackets schedule-out/in; a second
/// schedule-out without schedule-in must not move the timestamp and
/// lose stolen time (the merged idempotence slice), and host
/// preemption mid-run is charged only with a preempt notifier.
pub const KVM_STEAL_VALID: u32 = 1 << 0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StealAccount {
    pub steal_ns: u64,
    pub version: u32,
    /// Host timestamp of schedule-out; `None` while running.
    pub scheduled_out_at: Option<u64>,
    pub preempted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StealTransition {
    ScheduledOut,
    AlreadyOut,
    ScheduledIn { charged_ns: u64 },
    AlreadyIn,
}

impl StealAccount {
    pub fn schedule_out(&mut self, now_ns: u64) -> StealTransition {
        if self.scheduled_out_at.is_some() {
            return StealTransition::AlreadyOut;
        }
        self.scheduled_out_at = Some(now_ns);
        self.preempted = true;
        StealTransition::ScheduledOut
    }

    pub fn schedule_in(&mut self, now_ns: u64) -> StealTransition {
        let Some(out_at) = self.scheduled_out_at.take() else {
            return StealTransition::AlreadyIn;
        };
        let charged = now_ns.saturating_sub(out_at);
        self.steal_ns = self.steal_ns.saturating_add(charged);
        self.preempted = false;
        self.version = self.version.wrapping_add(2);
        StealTransition::ScheduledIn {
            charged_ns: charged,
        }
    }
}

/// Page publication plan: version odd while writing, even when
/// stable — same dance as pvclock, because the guest reads the
/// steal page locklessly.
pub fn steal_publish_versions(current: u32) -> (u32, u32) {
    let odd = current.wrapping_add(1) | 1;
    (odd, odd.wrapping_add(1))
}

/// PV feature-bit claim decision (#4171 item 6): a feature bit is
/// claimed only when dispatch honours it. PV_EOI needs LAPIC EOI
/// handling, PV_UNHALT needs the halt-poll path, PV_SEND_IPI needs
/// the hypercall, PV_TLB_FLUSH needs the guest CAS honoured.
#[derive(Clone, Copy, Debug, Default)]
pub struct PvFeatureFacts {
    pub pv_eoi_dispatch: bool,
    pub pv_unhalt_dispatch: bool,
    pub pv_send_ipi_dispatch: bool,
    pub pv_tlb_flush_cas: bool,
    pub poll_control_dispatch: bool,
}

pub const KVM_FEATURE_PV_UNHALT: u32 = 7;
pub const KVM_FEATURE_PV_TLB_FLUSH: u32 = 9;
pub const KVM_FEATURE_PV_SEND_IPI: u32 = 11;
pub const KVM_FEATURE_POLL_CONTROL: u32 = 12;
pub const KVM_FEATURE_PV_EOI: u32 = 6;

pub fn pv_feature_mask(facts: PvFeatureFacts) -> u32 {
    let mut mask = 0u32;
    if facts.pv_eoi_dispatch {
        mask |= 1 << KVM_FEATURE_PV_EOI;
    }
    if facts.pv_unhalt_dispatch {
        mask |= 1 << KVM_FEATURE_PV_UNHALT;
    }
    if facts.pv_tlb_flush_cas {
        mask |= 1 << KVM_FEATURE_PV_TLB_FLUSH;
    }
    if facts.pv_send_ipi_dispatch {
        mask |= 1 << KVM_FEATURE_PV_SEND_IPI;
    }
    if facts.poll_control_dispatch {
        mask |= 1 << KVM_FEATURE_POLL_CONTROL;
    }
    mask
}

/// Hypercall number table (KVM hypercalls, linux/kvm_para.h):
/// unknown numbers return -KVM_ENOSYS to the guest, never trap.
pub const KVM_HC_VAPIC_POLL_IRQ: u64 = 1;
pub const KVM_HC_MMU_OP: u64 = 2;
pub const KVM_HC_FEATURES: u64 = 3;
pub const KVM_HC_PPC_MAP_MAGIC_PAGE: u64 = 4;
pub const KVM_HC_KICK_CPU: u64 = 5;
pub const KVM_HC_CLOCK_PAIRING: u64 = 9;
pub const KVM_HC_SEND_IPI: u64 = 10;
pub const KVM_HC_SCHED_YIELD: u64 = 11;
pub const KVM_HC_MAP_GPA_RANGE: u64 = 12;
pub const KVM_ENOSYS: u64 = 1000;

pub const fn kvm_hypercall_known(number: u64) -> bool {
    matches!(
        number,
        KVM_HC_VAPIC_POLL_IRQ
            | KVM_HC_MMU_OP
            | KVM_HC_FEATURES
            | KVM_HC_KICK_CPU
            | KVM_HC_CLOCK_PAIRING
            | KVM_HC_SEND_IPI
            | KVM_HC_SCHED_YIELD
            | KVM_HC_MAP_GPA_RANGE
    )
}

#[cfg(test)]
mod wave3_kvm_steal_tests {
    use super::*;

    #[test]
    fn schedule_out_in_charges_once() {
        let mut account = StealAccount::default();
        assert_eq!(account.schedule_out(1000), StealTransition::ScheduledOut);
        assert!(account.preempted);
        // Idempotent: second out does not move the timestamp.
        assert_eq!(account.schedule_out(2000), StealTransition::AlreadyOut);
        assert_eq!(
            account.schedule_in(6000),
            StealTransition::ScheduledIn { charged_ns: 5000 }
        );
        assert_eq!(account.steal_ns, 5000);
        assert!(!account.preempted);
        assert_eq!(account.schedule_in(7000), StealTransition::AlreadyIn);
    }

    #[test]
    fn publish_versions_odd_even() {
        assert_eq!(steal_publish_versions(2), (3, 4));
    }

    #[test]
    fn feature_mask_only_claims_honoured() {
        let facts = PvFeatureFacts {
            pv_tlb_flush_cas: true,
            poll_control_dispatch: true,
            ..Default::default()
        };
        let mask = pv_feature_mask(facts);
        assert_ne!(mask & (1 << KVM_FEATURE_PV_TLB_FLUSH), 0);
        assert_ne!(mask & (1 << KVM_FEATURE_POLL_CONTROL), 0);
        assert_eq!(mask & (1 << KVM_FEATURE_PV_EOI), 0);
    }

    #[test]
    fn hypercall_table() {
        assert!(kvm_hypercall_known(KVM_HC_SEND_IPI));
        assert!(!kvm_hypercall_known(999));
    }
}
