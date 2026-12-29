// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/kvm` devfs registration: the `FileOps` adapter between
//! devtmpfs/syscalls and the transport-free KVM dispatch in
//! `narf-virt` (`virt/src/host.rs`, #3544), following the bridge
//! contract modelled in `virt/src/chardev.rs` (#3552) and
//! `virt/specification/chardev-bridge.md`. Programme tracker
//! #3436. Hardware untested; no guest has run through this node.
//!
//! What is wired here:
//!
//! - The node itself: misc 10:232, mode 0o600, registered in
//!   `devfs/entries.rs` and visible only when a vendor backend
//!   is selectable (`select_backend` over the SVM/VMX capability
//!   snapshots, #3551). No backend, no node — absence is the
//!   honest `CONFIG_KVM=n` answer, not an `ENOSYS` stub node.
//! - Capability-gated open (programme decision D5, lane lean):
//!   absence answers `ENODEV` before permission answers
//!   `EACCES`, per `chardev::open_gate`. The token is
//!   `CAP_SYS_ADMIN` in the initial user namespace, asked
//!   through the filesystem layer's `caller_capable` hook
//!   (fail-closed when uninstalled). If Daniel decides D5 the
//!   other way, this gate and the node mode are the two places
//!   that change.
//! - Ioctl marshalling per `chardev::marshal_plan`: scalar,
//!   struct copy-in/out, variable-length header-then-entries
//!   (count capped before allocation), fd-creating, and
//!   `KVM_RUN`. `KVM_CREATE_VM`/`KVM_CREATE_VCPU` reserve the
//!   descriptor first (`IoctlContext::reserve_fd`, Linux
//!   `get_unused_fd_flags`), so a full fd table answers
//!   `EMFILE` (`FsError::TooManyOpenFiles`) before dispatch
//!   creates anything; the new anon-inode fd
//!   (`kvm-vm`/`kvm-vcpu`) is then published at the reserved
//!   number with `INSTALL_O_RDWR` + `O_CLOEXEC` (Linux
//!   `anon_inode_getfd`). The modelled rollback covers the
//!   reserve-to-install window: if install fails, the
//!   just-created VM/vCPU is destroyed, so no orphan VM
//!   leaks behind a failed ioctl.
//! - `read`/`write` refuse with `EINVAL` (Linux defines
//!   neither on any KVM fd); run-area mmap validation and the
//!   RW-never-exec `mmap_max_prot` cap follow the model.
//! - The vCPU run area is frame-backed: the first mmap of a
//!   vCPU fd allocates the full `KVM_GET_VCPU_MMAP_SIZE`
//!   (12288, three frames — `kvm_run`, PIO, coalesced) lazily,
//!   seeds it from the dispatch layer's run-area image, and
//!   hands the frames to `sys_mmap` as a borrowed `MAP_SHARED`
//!   mapping with the frame owner as its lifetime token, so
//!   munmap frees nothing and the frames retire only when the
//!   fd and every mapping are gone. `KVM_RUN` syncs the shared
//!   page in before dispatch (VMM-written `immediate_exit` /
//!   PIO data) and back out after, on success and on error, so
//!   the exit reason and union fields the dispatch layer
//!   marshalled are what the VMM reads from its mapping. The
//!   fields only the VMM writes are not copied back. The
//!   sync is around the whole ioctl, not a live alias during
//!   guest entry: a signal-handler `immediate_exit` store
//!   mid-run is seen at the next `KVM_RUN`, not by a running
//!   backend — that needs the run area itself frame-backed in
//!   `narf-virt`, which the per-VM locking seam should fold in.
//!
//! Honest seams that remain, by design:
//!
//! - `KVM_CREATE_VCPU` constructs a real vendor backend
//!   through the bridge for the vendor `select_backend`
//!   picks (seam 1/5): on AMD `narf_virt::backend::SvmBridge`
//!   (VMCB pages/ASID from the frame allocator, bitmaps
//!   deny-all), on Intel `narf_virt::vmx_backend::VmxBridge`
//!   (VMCS, EPT pages and VPID, plus a direct-map accessor for
//!   MMIO decode and PAE PDPTEs); no backend is `ENODEV`,
//!   rolling the vCPU back. Each bridge owns its per-CPU
//!   enablement manager (HSAVE or VMXON pages from the frame
//!   allocator, lazy per CPU) and `KVM_RUN` checks the
//!   backend out under a preemption pin, acquiring the
//!   residency on the pinned CPU and releasing it at
//!   checkin — but guest entry is gated
//!   (`narf_virt::residency::RunGate`): pin authority is
//!   wired (see `KVM_SET_USER_MEMORY_REGION` below) and
//!   XSAVE areas are wired (the bridge derives that flag
//!   from the boot host mask), so the gate is open on a
//!   host with a usable XSAVE mask and `KVM_RUN` checkout
//!   proceeds past the gate to residency acquire; on a
//!   host without one it still answers `ENOSYS` +
//!   `FAIL_ENTRY` from the gate. Locking is per-VM
//!   (seam 2/5): the global lock below is only the VM
//!   registry (lookup/create/destroy, held briefly, never
//!   across dispatch), system-fd queries are stateless
//!   and lock-free, and VM/vCPU dispatch runs under the
//!   target VM's own lock — a plain spinlock, IRQs
//!   enabled, so holding it across guest entry masks
//!   nothing — and one VM cannot serialize another's
//!   ioctls or runs. The bridge lock (global ASID space +
//!   enablement record) is taken inside the per-VM
//!   lock only briefly: construct/destroy a backend,
//!   check one out, check it back in. Never across
//!   dispatch. The remaining half for a parking run loop
//!   is dropping the per-VM lock around guest entry,
//!   which needs RCU-style memslot snapshots so a
//!   concurrent `SET_USER_MEMORY_REGION` cannot unpin
//!   pages under a running guest; until then same-VM
//!   ioctls serialize against the run, as Linux's
//!   `slots_lock` serializes memslot updates.
//! - `KVM_SET_USER_MEMORY_REGION` pins for real: the bridge
//!   registers an `mmu_interval_notifier` over the slot range
//!   in the caller's address space, pins every page through
//!   `IoctlContext::pin_user_pages` (fault-in, COW resolve,
//!   writable unless `KVM_MEM_READONLY`, all-or-nothing), and
//!   hands dispatch a one-shot validator yielding exactly
//!   that token — pins, per-page HPAs and the invalidation
//!   flag — so the EPT/NPT builder installs leaves only from
//!   the pinned set. Pinning happens before any registry or
//!   per-VM lock is taken (it faults and may block); a slot
//!   dispatch then refuses drops the token and unpins. A
//!   context with no address space (the trait defaults)
//!   answers `ENOSYS`, never a fake pin. Divergence from
//!   Linux, which faults memslot pages in on guest entry
//!   against the VM's mm: NARF pins at set time, so an
//!   unmapped or downgraded backing range invalidates the
//!   slot (notifier) and entry is refused with `EFAULT`
//!   until the slot is re-set, instead of re-faulting. Slot
//!   delete/replace and VM-fd close unpin (close destroys
//!   the VM/vCPU via the owned file's `Drop`; ids are never
//!   reused).
//! - A vCPU fd naming a vCPU the host no longer has answers
//!   mmap with `ENODEV` (never `Unsupported`, which would fall
//!   through to the generic file-copy mmap and silently break
//!   exit-state sharing). Validation still runs first, so
//!   malformed mappings get their modelled errno, not `ENODEV`.
//! - A host interrupt that ends the guest's turn is not an exit
//!   for the VMM: `KVM_RUN` drops every lock and the pin, lets
//!   other tasks run and enters the guest again, and answers
//!   `EINTR` only when a signal waits or the system freezes its
//!   tasks (Linux `vcpu_run`). Other ioctls on the same vCPU fd
//!   wait until it ends.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(all(target_arch = "x86_64", not(test)))]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::mutex::Mutex;
use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock, SpinLockGuard};
use narf_memory::kmem::KernelItem;
use narf_memory::KernelCharge;
use narf_virt::abi::{
    get_u32, get_u64, Errno, KvmResult, KVM_CHECK_EXTENSION as KVM_CHECK_EXTENSION_IOCTL,
    KVM_CREATE_VCPU as KVM_CREATE_VCPU_IOCTL, KVM_MEM_GUEST_MEMFD, KVM_MEM_LOG_DIRTY_PAGES,
    KVM_MEM_READONLY, KVM_RUN as KVM_RUN_IOCTL,
    KVM_SET_USER_MEMORY_REGION as KVM_SET_USER_MEMORY_REGION_IOCTL,
    KVM_USERSPACE_MEMORY_REGION_SIZE,
};
use narf_virt::chardev::{
    check_user_ptr, marshal_plan, open_gate, run_mmap_max_prot, validate_run_mmap, variable_len,
    FdKind, MarshalPlan, KVM_NODE, PAGE_SIZE, VCPU_MMAP_SIZE,
};
use narf_virt::host::{KvmHost, Vm, KVM_RUN_AGAIN};
use narf_virt::memslot::{
    NoPinValidator, PinToken, PinValidator, MAX_MEMSLOTS, PAGE_SIZE as MEMSLOT_PAGE_SIZE,
};
use narf_virt::vcpu::{NoBackend, Vcpu, VcpuBackend};

use crate::killable::{killable, SignalWatch};
use crate::{
    caller_capable, FileOps, FileType, FsError, FsFuture, IoctlContext, MmapBacking, Mode, Stat,
    INSTALL_O_RDWR,
};

/// Linux `CAP_SYS_ADMIN` (`include/linux/capability.h`), the
/// D5 access token for opening `/dev/kvm`. See module docs.
const CAP_SYS_ADMIN: u32 = 21;

/// Backend-presence cache: 0 = unprobed, 1 = selectable,
/// 2 = absent. Capability snapshots do not change after boot
/// (firmware locks are reset-scoped), so probe once.
#[cfg(all(target_arch = "x86_64", not(test)))]
static BACKEND_PRESENT: AtomicU8 = AtomicU8::new(0);

/// Whether a VMX/SVM execution backend is selectable on this
/// CPU — the devfs `visible` predicate and the first half of
/// the open gate. aarch64 has no backend yet (EL2 is a later
/// programme), and unit tests never probe: `caps()` reads
/// MSRs, which is a kernel-context operation, so the test
/// build answers absent rather than faulting in ring 3.
pub fn backend_present() -> bool {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        match BACKEND_PRESENT.load(Ordering::Acquire) {
            1 => true,
            2 => false,
            _ => {
                use narf_arch::x86_64::{kvm_backend::select_backend, svm, vmx};
                let present = select_backend(Some(&svm::caps()), Some(&vmx::caps())).is_ok();
                BACKEND_PRESENT.store(if present { 1 } else { 2 }, Ordering::Release);
                present
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        false
    }
}

/// What the pages of a vCPU take at most: the page tables of
/// its guest, the control blocks and the permission maps,
/// and two areas for the extended state.
const VCPU_CHARGE: u64 = 48 * PAGE_SIZE as u64;

/// Frame-allocator page source for the bridge (production).
/// Pages are contiguous buddy allocations, exclusively owned
/// until the bridge returns them; the kernel pointer goes
/// through the direct map, never an identity assumption.
/// They are charged to the memory cgroup of the task that
/// makes the vCPU (Linux `GFP_KERNEL_ACCOUNT`). The bridge
/// allocates with its lock held, so the room is made before,
/// with [`VCPU_CHARGE`].
#[cfg(all(target_arch = "x86_64", not(test)))]
#[derive(Debug, Default)]
pub(crate) struct KernelPageSource;

#[cfg(all(target_arch = "x86_64", not(test)))]
impl narf_virt::backend::BridgePageSource for KernelPageSource {
    fn alloc_pages(&mut self, pages: usize) -> Option<narf_virt::backend::BridgePages> {
        let order = pages.next_power_of_two().trailing_zeros() as u8;
        let frame = narf_memory::alloc_pages(order).ok()?;
        let mut item = KernelItem::Other;
        if pages == narf_virt::backend::BRIDGE_SLAT_PAGES {
            // The one block of this size has the page tables of a guest.
            narf_memory::vmstat::count_secondary_tables(frame.start_address(), 1 << order, false);
            item = KernelItem::SecPageTables;
        }
        narf_memory::kmem::charge_block_anyway(frame, order, item);
        let pa = frame.start_address().raw();
        let ptr = narf_memory::PhysAddr::new(pa).kernel_mut_ptr::<u8>();
        // SAFETY: buddy allocation of `1 << order >= pages`
        // contiguous frames, exclusively owned until
        // `free_pages`; direct-map pointer is writable.
        Some(unsafe { narf_virt::backend::BridgePages::new(ptr, pa, pages) })
    }

    fn free_pages(&mut self, pages: narf_virt::backend::BridgePages) {
        let order = pages.pages().next_power_of_two().trailing_zeros() as u8;
        let phys = narf_memory::PhysAddr::new(pages.pa());
        if pages.pages() == narf_virt::backend::BRIDGE_SLAT_PAGES {
            narf_memory::vmstat::count_secondary_tables(phys, -(1 << order), false);
        }
        narf_memory::free_pages(narf_memory::PhysFrame::new(phys), order);
    }
}

/// Fixture page source for unit tests: boxed buffers with
/// invented physical addresses. Construction never executes
/// `VMRUN`, so this proves the wiring without probing MSRs
/// or the frame allocator in ring 3.
#[cfg(all(target_arch = "x86_64", test))]
#[derive(Debug, Default)]
struct KernelPageSource {
    next_pa: u64,
}

#[cfg(all(target_arch = "x86_64", test))]
impl narf_virt::backend::BridgePageSource for KernelPageSource {
    fn alloc_pages(&mut self, pages: usize) -> Option<narf_virt::backend::BridgePages> {
        if self.next_pa == 0 {
            self.next_pa = 0x1000_0000;
        }
        let pa = self.next_pa;
        self.next_pa += (pages as u64) * 4096;
        let buf = alloc::vec![0u64; pages * 512].into_boxed_slice();
        let ptr = Box::leak(buf).as_mut_ptr().cast::<u8>();
        // SAFETY: leaked boxed buffer, exclusively owned
        // until `free_pages` reconstructs it; invented PA is
        // sound because tests never enter a guest.
        Some(unsafe { narf_virt::backend::BridgePages::new(ptr, pa, pages) })
    }

    fn free_pages(&mut self, pages: narf_virt::backend::BridgePages) {
        // SAFETY: reconstructs the exact boxed slice leaked
        // in `alloc_pages`, once.
        drop(unsafe {
            Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                pages.ptr().cast::<u64>(),
                pages.pages() * 512,
            ))
        });
    }
}

/// Direct-map accessor for the backends' guest-memory
/// access: VMX MMIO instruction decode / PAE PDPTE reads,
/// and PV page production writes on both vendors (#4155).
/// The HPAs it is asked for come from installed SLAT
/// leaves / pin tokens, i.e. pinned memslot pages, never
/// VMM- or guest-chosen addresses.
#[cfg(all(target_arch = "x86_64", not(test)))]
#[derive(Debug)]
struct DirectMapPhysAccess;

#[cfg(all(target_arch = "x86_64", not(test)))]
impl narf_virt::backend::HostPhysAccess for DirectMapPhysAccess {
    fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool {
        if (pa & 0xfff) as usize + buf.len() > 4096 {
            return false;
        }
        let src = narf_memory::PhysAddr::new(pa).kernel_ptr::<u8>();
        // SAFETY: `pa..pa + len` stays inside one page (checked
        // above) of a pinned memslot frame, which the direct
        // map covers and the pin keeps allocated for the read.
        unsafe { core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len()) };
        true
    }

    fn write_phys(&self, pa: u64, buf: &[u8]) -> bool {
        if (pa & 0xfff) as usize + buf.len() > 4096 {
            return false;
        }
        let dst = narf_memory::PhysAddr::new(pa).kernel_mut_ptr::<u8>();
        // SAFETY: as the read half; the page is a pinned,
        // writable memslot frame (production resolves it
        // through the pin token with writable_only), so the
        // write lands in guest RAM the VMM owns.
        unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), dst, buf.len()) };
        true
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
static DIRECT_MAP_PHYS_ACCESS: DirectMapPhysAccess = DirectMapPhysAccess;

/// A backend checked out for one `KVM_RUN` dispatch. On
/// arches with no backend the type is an uninhabited-by-
/// construction stub: checkout answers `None` there and
/// dispatch uses `NoBackend`, exactly as before.
#[cfg(target_arch = "x86_64")]
#[derive(Debug)]
// The SVM variant holds its backend inline, as before this
// enum existed; boxing it would add a heap allocation to every
// KVM_RUN. The VMX bridge already keeps its backend boxed.
#[allow(clippy::large_enum_variant)]
enum CheckedOut {
    Svm(narf_virt::backend::CheckedOutBackend),
    // Unit tests drive only the SVM fixture.
    #[cfg_attr(test, allow(dead_code))]
    Vmx(narf_virt::vmx_backend::CheckedOutVmxBackend),
}
#[cfg(target_arch = "x86_64")]
impl VcpuBackend for CheckedOut {
    fn owes_completion(&self) -> bool {
        match self {
            CheckedOut::Svm(backend) => backend.owes_completion(),
            CheckedOut::Vmx(backend) => backend.owes_completion(),
        }
    }

    fn run(
        &mut self,
        vcpu: &mut narf_virt::vcpu::Vcpu,
        memslots: &narf_virt::memslot::MemslotRegistry,
    ) -> KvmResult<narf_virt::vcpu::Exit> {
        match self {
            CheckedOut::Svm(backend) => backend.run(vcpu, memslots),
            CheckedOut::Vmx(backend) => backend.run(vcpu, memslots),
        }
    }
}
#[cfg(not(target_arch = "x86_64"))]
#[derive(Debug)]
struct CheckedOut;
#[cfg(not(target_arch = "x86_64"))]
impl VcpuBackend for CheckedOut {
    fn run(
        &mut self,
        _vcpu: &mut narf_virt::vcpu::Vcpu,
        _memslots: &narf_virt::memslot::MemslotRegistry,
    ) -> KvmResult<narf_virt::vcpu::Exit> {
        Err(Errno::Enosys)
    }
}

/// Entry refused before dispatch (run gate closed,
/// residency refused, concurrent run): dispatch still runs
/// so the `FAIL_ENTRY` image is marshalled into the run
/// page with the real errno, as Linux reports entry
/// failure, instead of leaving a stale exit image behind.
#[derive(Debug)]
struct RefusedBackend(Errno);

impl VcpuBackend for RefusedBackend {
    fn run(
        &mut self,
        _vcpu: &mut narf_virt::vcpu::Vcpu,
        _memslots: &narf_virt::memslot::MemslotRegistry,
    ) -> KvmResult<narf_virt::vcpu::Exit> {
        Err(self.0)
    }
}

/// The bridge behind the node. On x86_64 it owns one real
/// run backend per vCPU: `SvmRunBackend` through `inner` on
/// AMD, `VmxRunBackend` through `vmx` on Intel (whichever
/// vendor `select_backend` picks; a host has one). Other
/// arches have no backend yet and creation is the honest
/// `ENODEV` (the node is not visible there either).
#[derive(Debug, Default)]
struct KvmBridge {
    #[cfg(target_arch = "x86_64")]
    inner: Option<narf_virt::backend::SvmBridge<KernelPageSource>>,
    #[cfg(target_arch = "x86_64")]
    vmx: Option<narf_virt::vmx_backend::VmxBridge<KernelPageSource>>,
    /// Host VMX capability MSRs, read once at the first
    /// Intel vCPU (they do not change after boot).
    #[cfg(all(target_arch = "x86_64", not(test)))]
    vmx_host: Option<narf_virt::vmx_backend::VmxHostCaps>,
}

impl KvmBridge {
    fn create_vcpu(&mut self, vm: u32, vcpu: u32) -> KvmResult<()> {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            use narf_arch::x86_64::{kvm_backend::select_backend, svm, vmx};
            let (svm_caps, vmx_caps) = (svm::caps(), vmx::caps());
            if matches!(
                select_backend(Some(&svm_caps), Some(&vmx_caps)),
                Ok(c) if c.vendor == narf_arch::x86_64::kvm_backend::Vendor::Vmx
            ) {
                return self.create_vmx_vcpu(vm, vcpu, &vmx_caps);
            }
            let bridge = self.inner.get_or_insert_with(|| {
                // SAFETY: checkout/checkin run pinned to the
                // named CPU in `dispatch_routed` (preemption
                // disabled across the pair), and page-source
                // blocks are pinned frame-allocator pages
                // owned for their whole life.
                let mut bridge = unsafe {
                    narf_virt::backend::SvmBridge::new(KernelPageSource, KernelPageSource)
                };
                // SAFETY: the direct-map accessor only ever
                // receives pinned-memslot HPAs (PV production
                // resolves through the pin token).
                unsafe { bridge.set_phys_access(&DIRECT_MAP_PHYS_ACCESS) };
                bridge
            });
            bridge.create_vcpu(vm, vcpu, Some(&svm_caps), Some(&vmx_caps))
        }
        #[cfg(all(target_arch = "x86_64", test))]
        {
            // Fixture caps: unit tests never probe MSRs.
            let caps = narf_arch::x86_64::svm::SvmCaps {
                supported: true,
                np: true,
                n_asids: 512,
                nrip_save: true,
                decode_assists: true,
                ..Default::default()
            };
            let bridge = self.inner.get_or_insert_with(|| {
                // SAFETY: fixtures never enter a guest (the
                // run gate is closed below and caps are
                // scripted); the pin contract is exercised in
                // `dispatch_routed` exactly as in production.
                // The production constructor now opens the
                // gate (pin authority wired, XSAVE flag from
                // the host mask), so the fixture closes it
                // explicitly — checkout must stay `ENOSYS`
                // here, never probe enablement MSRs.
                let mut bridge = unsafe {
                    narf_virt::backend::SvmBridge::new(
                        KernelPageSource::default(),
                        KernelPageSource::default(),
                    )
                };
                bridge.set_run_gate(narf_virt::residency::RunGate::CLOSED);
                bridge
            });
            bridge.create_vcpu(vm, vcpu, Some(&caps), None)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (vm, vcpu);
            Err(Errno::Enodev)
        }
    }

    /// Intel half of `create_vcpu`: construct a
    /// `VmxRunBackend` through the VMX bridge, which owns
    /// the VPID space and the per-CPU VMXON records.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    fn create_vmx_vcpu(
        &mut self,
        vm: u32,
        vcpu: u32,
        vmx_caps: &narf_arch::x86_64::vmx::VmxCaps,
    ) -> KvmResult<()> {
        use narf_virt::vmx_backend::{VmxBridge, VmxHostCaps};
        // SAFETY: CPL 0, and selection just found VMX
        // supported (CPUID.1:ECX.VMX), which is what makes the
        // IA32_VMX_* capability MSRs readable (SDM Vol. 3
        // Appendix A.1). The IA32_FEATURE_CONTROL lock gates
        // VMXON, which the per-CPU enable sequence handles.
        let host = *self
            .vmx_host
            .get_or_insert_with(|| unsafe { VmxHostCaps::read() });
        let bridge = self.vmx.get_or_insert_with(|| {
            // SAFETY: as for `SvmBridge::new` above:
            // checkout/checkin are pinned to the named CPU in
            // `dispatch_routed`, page-source blocks are pinned
            // frame-allocator pages owned for their life, and
            // the direct-map accessor only touches pinned memslot
            // pages the EPT leaves name.
            let mut bridge = unsafe { VmxBridge::new(KernelPageSource, KernelPageSource) };
            // SAFETY: the direct-map accessor only touches the
            // pinned memslot pages that EPT leaves name.
            unsafe { bridge.set_phys_access(&DIRECT_MAP_PHYS_ACCESS) };
            bridge
        });
        bridge.create_vcpu(vm, vcpu, None, Some(vmx_caps), &host)
    }

    fn remove_vcpu(&mut self, vm: u32, vcpu: u32) {
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.inner {
            bridge.remove_vcpu(vm, vcpu);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.vmx {
            bridge.remove_vcpu(vm, vcpu);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (vm, vcpu);
    }

    fn remove_vm(&mut self, vm: u32) {
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.inner {
            bridge.remove_vm(vm);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.vmx {
            bridge.remove_vm(vm);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = vm;
    }

    /// Check the vCPU's backend out for one `KVM_RUN` on
    /// `cpu`, acquiring the SVM residency there. The caller
    /// holds the pin (preemption disabled) across checkout,
    /// dispatch and checkin. `ENOSYS` while the run gate is
    /// closed (both preconditions wired; closed only where
    /// the host XSAVE mask is unusable), and on arches with
    /// no backend at all.
    fn checkout_run(&mut self, vm: u32, vcpu: u32, cpu: u32) -> KvmResult<Option<CheckedOut>> {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            use narf_arch::x86_64::{svm, vmx};
            if let Some(bridge) = self.vmx.as_mut().filter(|b| b.contains(vm, vcpu)) {
                return bridge
                    .checkout_run(vm, vcpu, cpu, &vmx::caps())
                    .map(|b| Some(CheckedOut::Vmx(b)));
            }
            match self.inner.as_mut() {
                Some(bridge) => bridge
                    .checkout_run(vm, vcpu, cpu, &svm::caps())
                    .map(|b| Some(CheckedOut::Svm(b))),
                None => Err(Errno::Enosys),
            }
        }
        #[cfg(all(target_arch = "x86_64", test))]
        {
            // Fixture caps: unit tests never probe MSRs.
            let caps = narf_arch::x86_64::svm::SvmCaps {
                supported: true,
                np: true,
                n_asids: 512,
                nrip_save: true,
                decode_assists: true,
                ..Default::default()
            };
            match self.inner.as_mut() {
                Some(bridge) => bridge
                    .checkout_run(vm, vcpu, cpu, &caps)
                    .map(|b| Some(CheckedOut::Svm(b))),
                None => Err(Errno::Enosys),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (vm, vcpu, cpu);
            Ok(None)
        }
    }

    fn checkin_run(&mut self, checked: CheckedOut) {
        // A checkin error is a bridge bug (residency release
        // on the checkout CPU cannot fail in production); the
        // backend is back in the entry or retired either way,
        // so there is no errno left to report to the VMM after
        // dispatch.
        #[cfg(target_arch = "x86_64")]
        match checked {
            CheckedOut::Svm(checked) => {
                if let Some(bridge) = &mut self.inner {
                    let _ = bridge.checkin_run(checked);
                }
            }
            CheckedOut::Vmx(checked) => {
                if let Some(bridge) = &mut self.vmx {
                    let _ = bridge.checkin_run(checked);
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = checked;
    }
}

/// One VM behind its own lock. The `Arc` is the reference a
/// dispatch holds after the registry lock drops: destroying
/// (unregistering) a VM while a dispatch is in flight keeps
/// the object alive until that dispatch finishes, exactly
/// like an fd reference in Linux, and the stale id then
/// answers the unknown-VM `EINVAL` for new ioctls.
type VmHandle = Arc<SpinLock<Vm>>;

/// Take a VM's lock. The per-VM lock is a plain spinlock,
/// not IRQ-masking: `KVM_RUN` dispatch runs under it (the
/// memslot registry and vCPU state it hands the backend
/// must not change mid-run — see `dispatch_routed`), and
/// masking IRQs across guest entry would stall the timer
/// and every IRQ-driven wake on that CPU for the whole
/// run. Contention spins with IRQs enabled, so a same-VM
/// ioctl waiting out a run can still be preempted; the
/// running thread itself is pinned (preemption disabled)
/// for the residency. Callers are syscall/task context
/// with IRQs enabled — no IRQ handler ever names a VM.
fn lock_vm(handle: &VmHandle) -> SpinLockGuard<'_, Vm, IrqsEnabled> {
    handle.lock(IrqsEnabled)
}

/// The one bridge behind the node, behind its own lock: it
/// owns the global ASID space and every constructed backend,
/// so unlike the VMs it cannot be split per-VM. The `Arc`
/// lets a dispatch clone the handle under the brief registry
/// lock and take the bridge lock only inside the per-VM lock.
type BridgeHandle = Arc<IrqSafeSpinLock<KvmBridge>>;

/// The VM registry: the only state the global lock protects.
/// It maps ids to per-VM handles, allocates ids (never
/// reused), and holds the bridge handle. It is held only to
/// look up, create, or destroy a VM — never across dispatch,
/// user copies, or fd install.
///
/// Lock order: registry -> (drop) -> per-VM -> bridge.
/// Lookup clones the handles under the registry lock and
/// releases it before the per-VM lock is taken, so registry
/// and per-VM are never held at once; the bridge lock is
/// taken only inside a per-VM lock, briefly (backend
/// construction/destruction, `KVM_RUN` checkout/checkin —
/// never across dispatch), never the reverse, so no
/// inversion is possible. System-fd queries take no lock
/// (stateless in `narf-virt`), and backend enablement is
/// the `BACKEND_PRESENT` atomic above. That is the whole
/// global surface: registry + bridge + enable.
#[derive(Debug)]
struct KvmRegistry {
    vms: narf_lib::tcb_arena::TcbVec<(u32, VmHandle)>,
    next_vm_id: u32,
    bridge: BridgeHandle,
}

impl Default for KvmRegistry {
    fn default() -> Self {
        Self {
            vms: narf_lib::tcb_arena::TcbVec::new(),
            next_vm_id: 0,
            bridge: Arc::new(IrqSafeSpinLock::new(KvmBridge::default())),
        }
    }
}

impl KvmRegistry {
    fn create_vm(&mut self) -> (u32, VmHandle) {
        let id = self.next_vm_id;
        self.next_vm_id += 1;
        let mut vm = Vm::new(id);
        // Anchor the kvmclock at creation so KVM_GET_CLOCK
        // before any SET ticks from here, as in Linux.
        vm.clock.anchor(narf_time::monotonic_ns());
        // Hand the VM the platform TSC frequency when
        // calibration has produced one, so pvclock
        // production and GET_CLOCK's host_tsc field use
        // the platform value instead of the backend's
        // calibrated fallback (#4171). 0 = uncalibrated:
        // both stay honestly unclaimed/fallback.
        #[cfg(all(target_arch = "x86_64", not(test)))]
        vm.set_host_tsc_khz((narf_arch::x86_64::tsc::frequency_hz() / 1000) as u32);
        let handle: VmHandle = Arc::new(SpinLock::new(vm));
        self.vms.push((id, Arc::clone(&handle)));
        (id, handle)
    }

    fn lookup(&self, id: u32) -> Option<VmHandle> {
        self.vms
            .iter()
            .find(|(vm_id, _)| *vm_id == id)
            .map(|(_, handle)| Arc::clone(handle))
    }

    fn destroy_vm(&mut self, id: u32) -> Option<VmHandle> {
        let pos = self.vms.iter().position(|(vm_id, _)| *vm_id == id)?;
        Some(self.vms.remove(pos).1)
    }
}

/// The one registry behind the node. Lazily constructed on
/// first use (lazy-use rule: nothing allocates at boot or at
/// node registration).
static KVM_REGISTRY: IrqSafeSpinLock<Option<KvmRegistry>> = IrqSafeSpinLock::new(None);

fn with_registry<R>(
    registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
    f: impl FnOnce(&mut KvmRegistry) -> R,
) -> R {
    let mut guard = registry.lock();
    f(guard.get_or_insert_with(KvmRegistry::default))
}

/// Brief registry lookup: clone the VM's handle, drop the
/// global lock, then dispatch under the per-VM lock alone.
fn lookup_vm(registry: &IrqSafeSpinLock<Option<KvmRegistry>>, id: u32) -> Option<VmHandle> {
    with_registry(registry, |r| r.lookup(id))
}

fn bridge_handle(registry: &IrqSafeSpinLock<Option<KvmRegistry>>) -> BridgeHandle {
    with_registry(registry, |r| Arc::clone(&r.bridge))
}

fn destroy_vm(registry: &IrqSafeSpinLock<Option<KvmRegistry>>, id: u32) -> bool {
    // Extract under the registry lock, drop after it: the
    // last handle's drop destroys the VM and unpins its
    // memslots, which must not run under the global lock.
    // An in-flight dispatch holding a handle keeps the VM
    // alive until it finishes, as an fd reference would.
    // Its backends are destroyed first, under the per-VM
    // lock (waiting out any dispatch in flight), in lock
    // order, so no backend outlives the VM it names and
    // unpinning runs only after the bridge has removed
    // every backend (and its SLAT) for the VM.
    let handle = with_registry(registry, |r| r.destroy_vm(id));
    let existed = handle.is_some();
    if let Some(handle) = handle {
        let bridge = bridge_handle(registry);
        {
            let _vm_guard = lock_vm(&handle);
            bridge.lock().remove_vm(id);
        }
        drop(handle);
    }
    existed
}

fn destroy_vcpu(registry: &IrqSafeSpinLock<Option<KvmRegistry>>, vm: u32, vcpu: u32) -> bool {
    match lookup_vm(registry, vm) {
        Some(handle) => {
            let bridge = bridge_handle(registry);
            let mut vm_guard = lock_vm(&handle);
            bridge.lock().remove_vcpu(vm, vcpu);
            vm_guard.destroy_vcpu(vcpu)
        }
        None => false,
    }
}

/// Route one ioctl to its lock granularity: system queries
/// lock-free, VM/vCPU ioctls under the target VM's lock.
/// `KVM_CREATE_VM` never reaches here (the fd-creating path
/// allocates through the registry); `KVM_CHECK_EXTENSION`
/// on a VM fd is answered before lookup, preserving the
/// dispatch layer's unknown-VM behaviour.
fn dispatch_routed(
    registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
    file: &KvmFile,
    cmd: u32,
    arg: u64,
    buf: Option<&mut [u8]>,
    pins: &dyn PinValidator,
) -> Result<i64, Errno> {
    match file.kind {
        FdKind::System => {
            KvmHost::dispatch_system_query(cmd, arg, buf).unwrap_or(Err(Errno::Einval))
        }
        FdKind::Vm => {
            if cmd == KVM_CHECK_EXTENSION_IOCTL {
                return Ok(KvmHost::check_extension_for(arg as u32, Some(file.vm)));
            }
            let handle = lookup_vm(registry, file.vm).ok_or(Errno::Einval)?;
            let bridge = bridge_handle(registry);
            if cmd == KVM_CREATE_VCPU_IOCTL && !narf_memory::kmem::charge_first(VCPU_CHARGE) {
                return Err(Errno::Enomem);
            }
            let mut vm = lock_vm(&handle);
            let result = vm.dispatch_at(cmd, arg, buf, pins, narf_time::monotonic_ns());
            if cmd == KVM_CREATE_VCPU_IOCTL {
                if let Ok(id) = result {
                    // Construct the real vendor backend on the
                    // CREATE_VCPU path (seam 1/5), still under
                    // this VM's lock so construction and the
                    // vCPU it names are atomic against other
                    // ioctls on this VM. Refusal (no backend
                    // ENODEV, a VMX part missing a required
                    // control ENODEV, ENOMEM, ENOSPC) rolls
                    // the vCPU back: no fd, no orphan vCPU the
                    // VMM can never name.
                    let id = id as u32;
                    let created = bridge.lock().create_vcpu(file.vm, id);
                    if let Err(e) = created {
                        vm.destroy_vcpu(id);
                        return Err(e);
                    }
                }
            }
            result
        }
        FdKind::Vcpu => {
            let handle = lookup_vm(registry, file.vm).ok_or(Errno::Einval)?;
            let bridge = bridge_handle(registry);
            let mut vm = lock_vm(&handle);
            if cmd == KVM_RUN_IOCTL {
                // Residency wiring: pin this thread to its
                // CPU (preemption disabled) from checkout
                // through checkin, so SVM enable, guest
                // entry and disable execute on the one CPU
                // whose EFER.SVME/MSR_VM_HSAVE_PA they
                // program — Linux's preempt-notifier
                // load/unload pair, in the sound subset
                // available without a notifier. The bridge
                // lock is taken only briefly to check the
                // backend out and back in; dispatch itself
                // runs under this VM's lock alone (plain
                // spinlock, IRQs enabled — see `lock_vm`),
                // so other VMs' runs and ioctls proceed
                // concurrently and no IRQ-masking lock is
                // held across guest entry. The per-VM lock
                // still spans dispatch: the memslot registry
                // and vCPU state handed to the backend must
                // not change mid-run (a concurrent
                // SET_USER_MEMORY_REGION must not unpin
                // pages under a running guest); dropping it
                // needs RCU-style memslot snapshots, which
                // is follow-up work, not this slice.
                let _pin = narf_scheduler::preempt_disable();
                #[cfg(target_arch = "x86_64")]
                let cpu = narf_arch::x86_64::cpu::current_cpu();
                #[cfg(not(target_arch = "x86_64"))]
                let cpu = 0;
                // Unknown vCPU keeps dispatch's EINVAL,
                // answered before checkout can mask it.
                if vm.vcpu_mut(file.vcpu).is_none() {
                    return vm.dispatch_vcpu(
                        file.vcpu,
                        cmd,
                        arg,
                        buf,
                        &mut NoBackend,
                        narf_time::monotonic_ns(),
                    );
                }
                // A statement of its own: a `match` on the call
                // would hold the bridge lock, and mask interrupts
                // with it, until the last arm is done.
                let checkout = bridge.lock().checkout_run(file.vm, file.vcpu, cpu);
                let result = match checkout {
                    Ok(Some(mut checked)) => {
                        // The backend swaps the FPU registers
                        // around every guest entry, so this
                        // task's image has to be in them, and
                        // CR0.TS clear, before the first. Both
                        // hold until the pin is dropped: only
                        // a task switch arms the bit again
                        // (Linux `vcpu_enter_guest`,
                        // `switch_fpu_return`).
                        #[cfg(target_arch = "x86_64")]
                        let _ = narf_scheduler::stackful::materialize_current_user_fpu();
                        // Asked with interrupts masked right
                        // before each entry: the task may have
                        // been evicted from its core, have to make
                        // room for another, or have been sent a
                        // signal, since the dispatch.
                        if let Some(vcpu) = vm.vcpu_mut(file.vcpu) {
                            vcpu.host_wants_cpu = host_wants_cpu;
                        }
                        let result = vm.dispatch_vcpu(
                            file.vcpu,
                            cmd,
                            arg,
                            buf,
                            &mut checked,
                            narf_time::monotonic_ns(),
                        );
                        bridge.lock().checkin_run(checked);
                        result
                    }
                    Ok(None) => vm.dispatch_vcpu(
                        file.vcpu,
                        cmd,
                        arg,
                        buf,
                        &mut NoBackend,
                        narf_time::monotonic_ns(),
                    ),
                    Err(e) => vm.dispatch_vcpu(
                        file.vcpu,
                        cmd,
                        arg,
                        buf,
                        &mut RefusedBackend(e),
                        narf_time::monotonic_ns(),
                    ),
                };
                // Before the pin, so that nobody waits for the
                // lock of a thread that was switched away.
                drop(vm);
                result
            } else {
                vm.dispatch_vcpu(
                    file.vcpu,
                    cmd,
                    arg,
                    buf,
                    &mut NoBackend,
                    narf_time::monotonic_ns(),
                )
            }
        }
    }
}

/// Whether the task in `KVM_RUN` has to go back to user mode, for
/// a signal or to freeze there for a sleep state. `EINTR` then ends
/// the run.
pub(crate) fn has_to_leave_kernel() -> bool {
    let signals = SignalWatch::new();
    signals.interrupted() || signals.freezing()
}

/// Linux `kvm_vcpu_exit_request`, asked with interrupts masked
/// right before each guest entry: a signal that arrived since the
/// last turn began would otherwise wait for the next interrupt, as
/// the one that announced it is over.
pub(crate) fn host_wants_cpu() -> bool {
    narf_scheduler::stackful::guest_entry_must_wait() || has_to_leave_kernel()
}

/// Dispatch a `KVM_RUN` until it ends for the VMM (Linux
/// `vcpu_run`): each time it ends for the host alone
/// ([`KVM_RUN_AGAIN`]) other tasks get the CPU and the VM's lock,
/// and `turn` runs again. `interrupted` is asked before every
/// turn. When it says that the caller has to leave the kernel,
/// `turn` is told to finish what waits for an answer without
/// entering the guest, and the run ends with `EINTR`.
pub(crate) async fn run_until_exit(
    mut turn: impl FnMut(bool) -> Result<i64, Errno>,
    mut interrupted: impl FnMut() -> bool,
) -> Result<i64, Errno> {
    loop {
        let stop = interrupted();
        match turn(stop) {
            Ok(KVM_RUN_AGAIN) if stop => return Err(Errno::Eintr),
            Ok(KVM_RUN_AGAIN) => {}
            ended => return ended,
        }
        narf_scheduler::stackful::resched_requests_served();
        narf_scheduler::yield_now().await;
        narf_scheduler::stackful::settle_wakes_before_guest();
    }
}

/// `narf-virt` errno to the filesystem layer's error, 1:1 by
/// Linux errno value (see the `FsError` variant docs).
fn map_errno(errno: Errno) -> FsError {
    match errno {
        Errno::Eperm => FsError::OperationNotPermitted,
        Errno::Eintr => FsError::Interrupted,
        // No plain-EIO FsError exists; RemoteIo (EREMOTEIO)
        // is the closest device-failure shape. Dispatch does
        // not return Eio today, so this arm is unreachable
        // until a backend reports hardware failure.
        Errno::Eio => FsError::RemoteIo,
        Errno::Enxio => FsError::NoDeviceAddress,
        Errno::E2big => FsError::ArgumentListTooLong,
        Errno::Enomem => FsError::OutOfMemory,
        Errno::Eacces => FsError::PermissionDenied,
        Errno::Efault => FsError::BadAddress,
        Errno::Eexist => FsError::AlreadyExists,
        Errno::Enodev => FsError::NoDevice,
        Errno::Einval => FsError::InvalidData,
        Errno::Enotty => FsError::NotATty,
        Errno::Enospc => FsError::NoSpace,
        Errno::Ebusy => FsError::Busy,
        Errno::Enosys => FsError::NotImplemented,
    }
}

/// Where the fields of `struct kvm_run` begin that the kernel
/// writes (`exit_reason`). `request_interrupt_window` and
/// `immediate_exit` are before them and only the VMM's, so a store
/// to them while the guest runs is there for the next `KVM_RUN`.
const RUN_AREA_KERNEL_FIELDS: usize = 8;

/// The frame-backed `kvm_run` area of one vCPU fd: the full
/// `VCPU_MMAP_SIZE` in real allocator frames, allocated lazily
/// on first mmap (nothing at `KVM_CREATE_VCPU`, per the
/// lazy-use rule) and freed only when the fd and every mapping
/// holding the lifetime token are gone — Linux frees the run
/// pages with the vCPU, and a mapping that outlives the fd
/// must never alias a recycled frame.
struct RunFrames {
    /// Physical frame addresses, in mapping order.
    addrs: Vec<u64>,
    #[cfg(not(test))]
    frames: Vec<narf_memory::PhysFrame>,
    /// Unit-test double: the frame allocator is uninitialised
    /// in ring-3 fixtures, so the bytes live on the heap and
    /// `addrs` are synthetic page-aligned addresses no test
    /// dereferences. The alloc/free path itself is kernel-only
    /// and CI-judged.
    #[cfg(test)]
    heap: IrqSafeSpinLock<Vec<u8>>,
}

impl RunFrames {
    /// Allocate the whole area, zeroed, and charge it to the
    /// memory cgroup of the current task. `ENOMEM` on any frame
    /// failure, with the frames already taken freed again.
    fn allocate() -> Result<Self, FsError> {
        #[cfg(not(test))]
        {
            let mut frames = Vec::new();
            for _ in 0..VCPU_MMAP_SIZE / PAGE_SIZE {
                let charged = narf_memory::alloc_frame().is_ok_and(|frame| {
                    frames.push(frame);
                    narf_memory::kmem::charge_frame(frame, KernelItem::Other)
                });
                if !charged {
                    for frame in frames {
                        narf_memory::free_frame(frame);
                    }
                    return Err(FsError::OutOfMemory);
                }
            }
            let addrs = frames
                .iter()
                .map(|frame| frame.start_address().raw())
                .collect();
            let area = Self { addrs, frames };
            area.write_all(&alloc::vec![0u8; VCPU_MMAP_SIZE]);
            Ok(area)
        }
        #[cfg(test)]
        {
            Ok(Self {
                addrs: (0..VCPU_MMAP_SIZE / PAGE_SIZE)
                    .map(|i| 0x1000_0000 + (i as u64) * PAGE_SIZE as u64)
                    .collect(),
                heap: IrqSafeSpinLock::new(alloc::vec![0u8; VCPU_MMAP_SIZE]),
            })
        }
    }

    /// Copy `src` over the area (the dispatch layer's run-area
    /// image, `VCPU_MMAP_SIZE` bytes).
    fn write_all(&self, src: &[u8]) {
        self.write_from(0, src);
    }

    /// [`Self::write_all`] without the first `skip` bytes, which
    /// are in the first page and stay as they are.
    fn write_from(&self, skip: usize, src: &[u8]) {
        #[cfg(not(test))]
        {
            for (i, frame) in self.frames.iter().enumerate() {
                let start = i * PAGE_SIZE;
                let skip = if i == 0 { skip } else { 0 };
                let Some(chunk) = src.get(start + skip..start + PAGE_SIZE) else {
                    break;
                };
                // SAFETY: the frame is ours for the whole life
                // of `self` (freed only in `Drop`), the chunk is
                // the page without its first `skip` bytes, so it
                // ends with the page at the destination too, and
                // `kernel_mut_ptr` is the direct-map alias every
                // frame owner writes through. A concurrent VMM
                // store through its mapping races this copy
                // exactly as it races Linux's exit marshalling;
                // the bytes are plain data, never pointers the
                // kernel dereferences.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        chunk.as_ptr(),
                        frame.start_address().kernel_mut_ptr::<u8>().add(skip),
                        chunk.len(),
                    );
                }
            }
        }
        #[cfg(test)]
        {
            let mut heap = self.heap.lock();
            let n = src.len().min(heap.len());
            heap[skip..n].copy_from_slice(&src[skip..n]);
        }
    }

    /// Copy the area into `dst` (the VMM-written fields, taken
    /// in before `KVM_RUN` dispatch).
    fn read_all(&self, dst: &mut [u8]) {
        #[cfg(not(test))]
        {
            for (i, frame) in self.frames.iter().enumerate() {
                let start = i * PAGE_SIZE;
                let Some(chunk) = dst.get_mut(start..start + PAGE_SIZE) else {
                    break;
                };
                // SAFETY: as `write_all` — our frame, one page,
                // direct-map alias, plain-data bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.start_address().kernel_ptr::<u8>(),
                        chunk.as_mut_ptr(),
                        PAGE_SIZE,
                    );
                }
            }
        }
        #[cfg(test)]
        {
            let heap = self.heap.lock();
            let n = dst.len().min(heap.len());
            dst[..n].copy_from_slice(&heap[..n]);
        }
    }
}

#[cfg(not(test))]
impl Drop for RunFrames {
    fn drop(&mut self) {
        for frame in self.frames.drain(..) {
            narf_memory::free_frame(frame);
        }
    }
}

/// Notifier ops for one memslot: any invalidation of the
/// backing range sets the flag the slot's [`PinToken`]
/// carries. The callback runs under the address space's
/// mapping locks with interrupts masked, so it only stores
/// to an atomic — no allocation, no host lock, no unpinning
/// (the backend unmaps and refuses entry at next sync; the
/// pins keep the frames alive until then).
#[derive(Debug)]
struct MemslotInvalidation {
    invalidated: Arc<AtomicBool>,
}

impl narf_memory::mmu_notifier::MmuIntervalNotifierOps for MemslotInvalidation {
    fn invalidate(
        &self,
        _interval: &narf_memory::mmu_notifier::MmuInterval,
        _range: &narf_memory::mmu_notifier::MmuNotifierRange,
        _cur_seq: u64,
    ) {
        self.invalidated.store(true, Ordering::Release);
    }
}

/// The pin hold inside a production [`PinToken`]: the GUP
/// pins and the notifier registration, dropped (unpin +
/// unregister) with the token's last reference.
struct MemslotPinHold {
    _pins: Vec<narf_memory::address_space::UserPagePin>,
    _notifier: narf_memory::mmu_notifier::MmuIntervalNotifier,
    /// The lists of the slot's pages are charged to the memory
    /// cgroup of the task that sets it.
    _memory: KernelCharge,
}

impl core::fmt::Debug for MemslotPinHold {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemslotPinHold")
            .field("pages", &self._pins.len())
            .finish_non_exhaustive()
    }
}

/// One-shot [`PinValidator`] yielding the token the bridge
/// pre-pinned for exactly one region. Dispatch asks for the
/// region it decoded from the same struct; anything else —
/// a different range, a second ask — is refused rather than
/// pinning (or pretending to pin) under a dispatch lock.
struct PrePinned {
    userspace_addr: u64,
    memory_size: u64,
    readonly: bool,
    token: IrqSafeSpinLock<Option<PinToken>>,
}

impl core::fmt::Debug for PrePinned {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrePinned")
            .field("userspace_addr", &self.userspace_addr)
            .field("memory_size", &self.memory_size)
            .field("readonly", &self.readonly)
            .finish_non_exhaustive()
    }
}

impl PinValidator for PrePinned {
    fn validate_and_pin(
        &self,
        userspace_addr: u64,
        memory_size: u64,
        readonly: bool,
    ) -> KvmResult<PinToken> {
        if userspace_addr != self.userspace_addr
            || memory_size != self.memory_size
            || readonly != self.readonly
        {
            return Err(Errno::Einval);
        }
        self.token.lock().take().ok_or(Errno::Enosys)
    }
}

/// Pin one memslot range in the caller's address space:
/// notifier first (so no invalidation can slip between pin
/// and watch), then the GUP pin. If the range was invalidated
/// while pinning — including by our own COW resolution,
/// which fires `Clear` — drop everything and retry, bounded;
/// a range being actively unmapped fails the pin itself or
/// exhausts the retries with `EFAULT`. A context without an
/// address space answers `ENOSYS` (the trait defaults):
/// honest absence, never a fake pin.
fn pin_memslot(
    context: &dyn IoctlContext,
    userspace_addr: u64,
    memory_size: u64,
    readonly: bool,
) -> Result<PrePinned, FsError> {
    let pages = memory_size / MEMSLOT_PAGE_SIZE;
    for _attempt in 0..3 {
        let invalidated = Arc::new(AtomicBool::new(false));
        let ops = Arc::new(MemslotInvalidation {
            invalidated: Arc::clone(&invalidated),
        });
        let notifier = context
            .mmu_interval_notifier(userspace_addr, memory_size, ops)
            .map_err(|error| match error {
                FsError::Unsupported => FsError::NotImplemented,
                other => other,
            })?;
        let pins = context
            .pin_user_pages(userspace_addr, pages, !readonly)
            .map_err(|error| match error {
                FsError::Unsupported => FsError::NotImplemented,
                other => other,
            })?;
        if invalidated.load(Ordering::Acquire) {
            // Stale before it was ever installed: unpin,
            // unregister, and collect again.
            drop(pins);
            drop(notifier);
            continue;
        }
        if pins.len() as u64 != pages {
            return Err(FsError::BadAddress);
        }
        let size = core::mem::size_of_val(&*pins) + pins.len() * core::mem::size_of::<u64>();
        let memory = KernelCharge::waiting(KernelItem::SlabUnreclaimable, size as u64)
            .ok_or(FsError::OutOfMemory)?;
        let hpas: Vec<u64> = pins.iter().map(|pin| pin.phys().raw()).collect();
        let hold = Box::new(MemslotPinHold {
            _pins: pins,
            _notifier: notifier,
            _memory: memory,
        });
        let token = PinToken::from_pinned(hpas, hold, invalidated).map_err(map_errno)?;
        return Ok(PrePinned {
            userspace_addr,
            memory_size,
            readonly,
            token: IrqSafeSpinLock::new(Some(token)),
        });
    }
    Err(FsError::BadAddress)
}

/// Decide whether a decoded `kvm_userspace_memory_region`
/// needs pre-pinning, and pin it. `None` is the delete
/// encoding (`memory_size == 0`), which dispatch handles
/// without pins. Malformed regions are refused here with
/// the registry's errno before any page is pinned, so a
/// bogus size cannot make the bridge pin first and ask
/// later; the registry re-validates everything under the
/// per-VM lock regardless.
fn prepare_memslot_pins(
    context: &dyn IoctlContext,
    buf: &[u8],
) -> Result<Option<PrePinned>, FsError> {
    if buf.len() < KVM_USERSPACE_MEMORY_REGION_SIZE {
        return Err(FsError::BadAddress);
    }
    let slot = get_u32(buf, 0);
    let flags = get_u32(buf, 4);
    let guest_phys_addr = get_u64(buf, 8);
    let memory_size = get_u64(buf, 16);
    let userspace_addr = get_u64(buf, 24);
    if slot >= MAX_MEMSLOTS || flags & KVM_MEM_GUEST_MEMFD != 0 {
        return Err(FsError::InvalidData);
    }
    if flags & !(KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY) != 0 {
        return Err(FsError::InvalidData);
    }
    if memory_size == 0 {
        return Ok(None);
    }
    if guest_phys_addr % MEMSLOT_PAGE_SIZE != 0
        || memory_size % MEMSLOT_PAGE_SIZE != 0
        || userspace_addr % MEMSLOT_PAGE_SIZE != 0
        || userspace_addr == 0
        || guest_phys_addr.checked_add(memory_size).is_none()
        || userspace_addr.checked_add(memory_size).is_none()
    {
        return Err(FsError::InvalidData);
    }
    pin_memslot(
        context,
        userspace_addr,
        memory_size,
        flags & KVM_MEM_READONLY != 0,
    )
    .map(Some)
}

/// One open KVM file description: the system node, a VM, or a
/// vCPU. The IDs name objects in the global registry; the
/// fd itself is the only handle a VMM gets, exactly as in
/// Linux where the anon-inode fd owns the reference. A vCPU
/// file also owns its frame-backed run area once mmap'd.
///
/// `owned` marks the file installed as a VM/vCPU fd: its last
/// drop is fd close and destroys the object (unpinning the
/// VM's memslots). The node object and fixture handles are
/// not owned and drop inertly. Not `Copy` or `Clone`: a copied
/// owned file would destroy the VM twice-named (ids are never
/// reused, so it could not destroy a successor, but the
/// ownership must stay singular and obvious); dispatch names
/// the object with a non-owned handle sharing the run area.
pub struct KvmFile {
    kind: FdKind,
    vm: u32,
    vcpu: u32,
    run: Arc<IrqSafeSpinLock<Option<Arc<RunFrames>>>>,
    /// Held for each ioctl on a vCPU fd, so that none sees or
    /// changes the vCPU between two turns of a `KVM_RUN` (Linux
    /// `vcpu->mutex`).
    busy: Arc<Mutex<()>>,
    owned: bool,
    /// An owned file has its VM or vCPU charged to the memory
    /// cgroup of the task that made it.
    _memory: KernelCharge,
}

impl core::fmt::Debug for KvmFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KvmFile")
            .field("kind", &self.kind)
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("run_mapped", &self.run.lock().is_some())
            .field("owned", &self.owned)
            .finish()
    }
}

impl Drop for KvmFile {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        // Last fd reference closed (dup/fork share the Arc,
        // so this is Linux's file release): destroy the
        // object. For a VM that drops its memslot registry,
        // unpinning every slot whose leaves the backend has
        // already removed; applied-set token clones keep any
        // still-installed leaves' pages pinned until sync
        // unmaps them. Never called under the registry or
        // per-VM lock: install/rollback drop outside them,
        // and close comes from the fd table.
        match self.kind {
            FdKind::Vm => {
                destroy_vm(&KVM_REGISTRY, self.vm);
            }
            FdKind::Vcpu => {
                destroy_vcpu(&KVM_REGISTRY, self.vm, self.vcpu);
            }
            FdKind::System => {}
        }
    }
}

impl KvmFile {
    /// The `/dev/kvm` node as lookup returns it. Opening it
    /// goes through the gate in `open_instance_checked`; the
    /// node object itself answers stat/rdev for path walks.
    pub fn system() -> Self {
        Self {
            kind: FdKind::System,
            vm: 0,
            vcpu: 0,
            run: Arc::new(IrqSafeSpinLock::new(None)),
            busy: Arc::new(Mutex::new(())),
            owned: false,
            _memory: KernelCharge::NONE,
        }
    }

    #[cfg(test)]
    fn vm(id: u32) -> Self {
        Self {
            kind: FdKind::Vm,
            vm: id,
            vcpu: 0,
            run: Arc::new(IrqSafeSpinLock::new(None)),
            busy: Arc::new(Mutex::new(())),
            owned: false,
            _memory: KernelCharge::NONE,
        }
    }

    #[cfg(test)]
    fn vcpu(vm: u32, id: u32) -> Self {
        Self {
            kind: FdKind::Vcpu,
            vm,
            vcpu: id,
            run: Arc::new(IrqSafeSpinLock::new(None)),
            busy: Arc::new(Mutex::new(())),
            owned: false,
            _memory: KernelCharge::NONE,
        }
    }

    /// The file as installed in the caller's fd table: close
    /// destroys the object.
    fn vm_owned(id: u32) -> Self {
        Self {
            kind: FdKind::Vm,
            vm: id,
            vcpu: 0,
            run: Arc::new(IrqSafeSpinLock::new(None)),
            busy: Arc::new(Mutex::new(())),
            owned: true,
            _memory: KernelCharge::NONE,
        }
    }

    fn vcpu_owned(vm: u32, id: u32) -> Self {
        Self {
            kind: FdKind::Vcpu,
            vm,
            vcpu: id,
            run: Arc::new(IrqSafeSpinLock::new(None)),
            busy: Arc::new(Mutex::new(())),
            owned: true,
            _memory: KernelCharge::NONE,
        }
    }

    /// The fd's frame-backed run area, allocating and seeding
    /// it on first use. `ENODEV` for a non-vCPU fd or a vCPU
    /// the registry no longer has (no page for a dead vCPU);
    /// `ENOMEM` when the frames cannot be allocated. Repeat
    /// mmaps of one fd share the same frames, as Linux's do.
    fn ensure_run_frames(
        &self,
        registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
    ) -> Result<Arc<RunFrames>, FsError> {
        if self.kind != FdKind::Vcpu {
            return Err(FsError::NoDevice);
        }
        if let Some(area) = self.run.lock().as_ref() {
            return Ok(Arc::clone(area));
        }
        // Seed from the dispatch layer's image first: a vCPU
        // that already ran (or was written by an earlier
        // mapping) keeps its exit state, and an unknown vCPU
        // fails before any frame is taken.
        let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
        let known = match lookup_vm(registry, self.vm) {
            Some(handle) => lock_vm(&handle).copy_run_area_out(self.vcpu, &mut image),
            None => false,
        };
        if !known {
            return Err(FsError::NoDevice);
        }
        let area = Arc::new(RunFrames::allocate()?);
        area.write_all(&image);
        let mut slot = self.run.lock();
        // A racing first mmap wins; both callers must share one
        // area or their mappings would diverge.
        Ok(Arc::clone(slot.get_or_insert(area)))
    }

    /// `mmap_backing` against an explicit registry, so
    /// fixtures can drive it against an isolated one. Length/offset
    /// rules mirror `validate_run_mmap` (which `sys_mmap` has
    /// already run with prot/flags); a short mapping gets the
    /// leading frames of the one area.
    fn run_backing(
        &self,
        registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
        offset: u64,
        len: usize,
    ) -> Result<MmapBacking, FsError> {
        if offset != 0 || len == 0 || len % PAGE_SIZE != 0 || len > VCPU_MMAP_SIZE {
            return Err(FsError::InvalidData);
        }
        let area = self.ensure_run_frames(registry)?;
        Ok(MmapBacking {
            frames: area.addrs[..len / PAGE_SIZE].to_vec(),
            lifetime: Some(area as Arc<dyn crate::MmapLifetime>),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }

    /// `KVM_RUN` on this vCPU fd. Its argument has to be 0, as
    /// in Linux.
    ///
    /// With a mapped run area the VMM-written fields are taken in
    /// first, and the marshalled exit is published to the shared
    /// page at the end — on error too, since EINTR/ENOSYS still
    /// carry an exit image (INTR / FAIL_ENTRY) the VMM reads from
    /// its mapping. The copies take the per-VM lock separately
    /// from dispatch, so no lock is held across the two.
    async fn run_vcpu(
        &self,
        registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
        arg: u64,
    ) -> Result<u64, FsError> {
        if arg != 0 {
            return Err(FsError::InvalidData);
        }
        let area = self.run.lock().clone();
        if let Some(area) = &area {
            let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
            area.read_all(&mut image);
            if let Some(handle) = lookup_vm(registry, self.vm) {
                lock_vm(&handle).copy_run_area_in(self.vcpu, &image);
            }
        }
        let result = run_until_exit(
            |stop| {
                if stop {
                    if let Some(handle) = lookup_vm(registry, self.vm) {
                        let mut vm = lock_vm(&handle);
                        if let Some(vcpu) = vm.vcpu_mut(self.vcpu) {
                            vcpu.forced_exit = true;
                        }
                    }
                }
                dispatch_routed(registry, self, KVM_RUN_IOCTL, 0, None, &NoPinValidator)
            },
            has_to_leave_kernel,
        )
        .await;
        if let Some(area) = &area {
            let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
            let known = match lookup_vm(registry, self.vm) {
                Some(handle) => lock_vm(&handle).copy_run_area_out(self.vcpu, &mut image),
                None => false,
            };
            if known {
                area.write_from(RUN_AREA_KERNEL_FIELDS, &image);
            }
        }
        let result = result.map_err(map_errno)?;
        u64::try_from(result).map_err(|_| FsError::InvalidData)
    }

    /// Synchronous ioctl body; `ioctl_user` boxes it. Split
    /// out (with the registry as a parameter) so fixtures can
    /// drive marshalling against an isolated registry.
    fn dispatch_ioctl(
        &self,
        registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
        cmd: u32,
        arg: u64,
        context: &dyn IoctlContext,
    ) -> Result<u64, FsError> {
        let plan = marshal_plan(cmd).map_err(map_errno)?;
        check_user_ptr(arg, plan).map_err(map_errno)?;
        match plan {
            MarshalPlan::CreatesFd(new_kind) => {
                // Reserve first (Linux `get_unused_fd_flags`
                // before `kvm_create_vm`): a full fd table is
                // EMFILE with nothing created. Dropping the
                // reservation on any error below is
                // `put_unused_fd`.
                let reservation = context.reserve_fd(true)?;
                let size = match new_kind {
                    FdKind::Vm => core::mem::size_of::<Vm>(),
                    FdKind::Vcpu => core::mem::size_of::<Vcpu>(),
                    FdKind::System => 0,
                };
                let memory = KernelCharge::waiting(KernelItem::SlabUnreclaimable, size as u64)
                    .ok_or(FsError::OutOfMemory)?;
                let destroy = |registry: &IrqSafeSpinLock<Option<KvmRegistry>>, id: u32| {
                    match new_kind {
                        FdKind::Vm => destroy_vm(registry, id),
                        FdKind::Vcpu => destroy_vcpu(registry, self.vm, id),
                        FdKind::System => false,
                    };
                };
                // KVM_CREATE_VM is the one registry-mutating
                // ioctl: allocate + insert under the brief
                // global lock. Only on the system fd — on a
                // VM/vCPU fd it is the wrong-kind EINVAL the
                // per-VM dispatch answers. KVM_CREATE_VCPU
                // dispatches under the target VM's own lock.
                let id = if new_kind == FdKind::Vm && self.kind == FdKind::System {
                    if arg != 0 {
                        return Err(map_errno(Errno::Einval));
                    }
                    with_registry(registry, |r| r.create_vm().0 as i64)
                } else {
                    dispatch_routed(registry, self, cmd, arg, None, &NoPinValidator)
                        .map_err(map_errno)?
                };
                let id = u32::try_from(id).map_err(|_| FsError::InvalidData)?;
                let mut file = match new_kind {
                    FdKind::Vm => KvmFile::vm_owned(id),
                    FdKind::Vcpu => KvmFile::vcpu_owned(self.vm, id),
                    // marshal_plan only creates VM/vCPU fds.
                    FdKind::System => {
                        destroy(registry, id);
                        return Err(FsError::InvalidData);
                    }
                };
                file._memory = memory;
                // Linux installs both anon fds O_RDWR|O_CLOEXEC
                // (`anon_inode_getfd`); cloexec was captured at
                // reserve time.
                match reservation.install(Arc::new(file), INSTALL_O_RDWR) {
                    Ok(fd) => u64::try_from(fd).map_err(|_| FsError::InvalidData),
                    Err(error) => {
                        // Rollback contract (#3552): a failed
                        // install destroys the object, so the
                        // VMM's fd limit cannot leak VMs it
                        // can never name.
                        destroy(registry, id);
                        Err(error)
                    }
                }
            }
            MarshalPlan::Scalar | MarshalPlan::Run => {
                // KVM_RUN on a vCPU fd is `run_vcpu`; on any
                // other this is its EINVAL.
                let result = dispatch_routed(registry, self, cmd, arg, None, &NoPinValidator);
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
            MarshalPlan::Struct { size, copy_out } => {
                let mut buf = alloc::vec![0u8; size];
                context.read(arg, &mut buf)?;
                // Memslot registration pins the caller's pages
                // before any lock: pinning faults pages in and
                // resolves COW, which must never run under the
                // registry or per-VM dispatch lock. Dispatch
                // then records the slot against exactly this
                // token; if it refuses (overlap, unknown VM),
                // the token drops here and unpins.
                let pre_pinned =
                    if cmd == KVM_SET_USER_MEMORY_REGION_IOCTL && self.kind == FdKind::Vm {
                        prepare_memslot_pins(context, &buf)?
                    } else {
                        None
                    };
                let result = match &pre_pinned {
                    Some(pins) => dispatch_routed(registry, self, cmd, arg, Some(&mut buf), pins),
                    None => {
                        dispatch_routed(registry, self, cmd, arg, Some(&mut buf), &NoPinValidator)
                    }
                };
                if copy_out {
                    // Copy out even on dispatch error: the
                    // E2BIG list ioctls report the needed count
                    // in the header they just wrote.
                    context.write(arg, &buf)?;
                }
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
            MarshalPlan::Variable {
                header,
                entry_size,
                copy_out,
            } => {
                let mut head = alloc::vec![0u8; header];
                context.read(arg, &mut head)?;
                // Every variable KVM struct carries its count
                // as the first u32 (chardev bridge spec).
                let count = get_u32(&head, 0);
                let total = variable_len(header, entry_size, count).map_err(map_errno)?;
                let mut buf = alloc::vec![0u8; total];
                buf[..header].copy_from_slice(&head);
                if total > header {
                    let entries_addr = arg.checked_add(header as u64).ok_or(FsError::BadAddress)?;
                    context.read(entries_addr, &mut buf[header..])?;
                }
                let result =
                    dispatch_routed(registry, self, cmd, arg, Some(&mut buf), &NoPinValidator);
                if copy_out {
                    context.write(arg, &buf)?;
                }
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
        }
    }
}

impl FileOps for KvmFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Linux defines no read on any KVM fd: EINVAL.
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: KVM_NODE.perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        match self.kind {
            FdKind::System => crate::devfs::linux_makedev(KVM_NODE.major, KVM_NODE.minor),
            // Anon-inode fds have no device number.
            FdKind::Vm | FdKind::Vcpu => 0,
        }
    }

    fn ino(&self) -> u64 {
        match self.kind {
            FdKind::System => crate::devfs::char_device_inode(self.rdev()),
            FdKind::Vm | FdKind::Vcpu => 0,
        }
    }

    fn anon_name(&self) -> Option<&'static str> {
        self.kind.anon_name()
    }

    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        // Only the system node is opened by path; VM/vCPU fds
        // come from ioctls and are never re-opened.
        if self.kind != FdKind::System {
            return Ok(None);
        }
        open_gate(backend_present(), caller_capable(CAP_SYS_ADMIN)).map_err(map_errno)?;
        Ok(Some(Arc::new(KvmFile::system())))
    }

    /// Explicit FRAME declaration: VM/vCPU state is shared FRAME core (scheduler, memory manager, trap path). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        // Name the object by value, not by an owned file:
        // dispatching must not look like close. The run-area
        // handle is shared so KVM_RUN syncs the mapped page.
        let file = KvmFile {
            kind: self.kind,
            vm: self.vm,
            vcpu: self.vcpu,
            run: Arc::clone(&self.run),
            busy: Arc::clone(&self.busy),
            owned: false,
            _memory: KernelCharge::NONE,
        };
        Box::pin(async move {
            if file.kind != FdKind::Vcpu {
                return file.dispatch_ioctl(&KVM_REGISTRY, cmd, arg, context);
            }
            // Linux `mutex_lock_killable(&vcpu->mutex)`.
            let Some(_busy) = killable(file.busy.lock()).await else {
                return Err(FsError::Interrupted);
            };
            if cmd == KVM_RUN_IOCTL {
                file.run_vcpu(&KVM_REGISTRY, arg).await
            } else {
                file.dispatch_ioctl(&KVM_REGISTRY, cmd, arg, context)
            }
        })
    }

    fn validate_mmap(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        validate_run_mmap(self.kind, offset, len, prot, flags)
            .map(|_frames| prot)
            .map_err(map_errno)
    }

    fn mmap_max_prot(&self, _offset: u64) -> u32 {
        run_mmap_max_prot()
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        // The fd retains the frame owner, so frames handed out
        // here stay live for the mapping's whole life even
        // without the lifetime token `mmap_backing` adds.
        Ok(self.run_backing(&KVM_REGISTRY, offset, len)?.frames)
    }

    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        self.run_backing(&KVM_REGISTRY, offset, len)
    }

    fn mmap_is_ram(&self) -> bool {
        // Ordinary allocator frames, retired via `free_frame`
        // when the owner drops.
        self.kind == FdKind::Vcpu
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use narf_virt::abi::{
        KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_GET_API_VERSION, KVM_GET_MSR_INDEX_LIST, KVM_GET_REGS,
        KVM_GET_VCPU_MMAP_SIZE, KVM_RUN, KVM_SET_USER_MEMORY_REGION,
    };
    use narf_virt::chardev::{
        MAP_PRIVATE, MAP_SHARED, PAGE_SIZE, PROT_EXEC, PROT_READ, PROT_WRITE,
    };

    type InstalledFds = Arc<IrqSafeSpinLock<Vec<(Option<&'static str>, bool, u32)>>>;

    /// Fake user memory + fd reservation for marshalling
    /// fixtures. `user` is the byte window at `arg` base 0.
    /// `installed` records `(anon_name, cloexec, status_flags)`
    /// per published fd.
    struct TestContext {
        user: IrqSafeSpinLock<Vec<u8>>,
        reserve_fails: bool,
        install_fails: bool,
        installed: InstalledFds,
    }

    impl TestContext {
        fn new(user_len: usize, install_fails: bool) -> Self {
            Self {
                user: IrqSafeSpinLock::new(alloc::vec![0u8; user_len]),
                reserve_fails: false,
                install_fails,
                installed: Arc::new(IrqSafeSpinLock::new(Vec::new())),
            }
        }

        fn reserve_fails(user_len: usize) -> Self {
            Self {
                reserve_fails: true,
                ..Self::new(user_len, false)
            }
        }
    }

    struct TestReserved {
        cloexec: bool,
        install_fails: bool,
        installed: InstalledFds,
    }

    impl core::fmt::Debug for TestReserved {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("TestReserved")
                .field("cloexec", &self.cloexec)
                .finish()
        }
    }

    impl crate::ReservedFd for TestReserved {
        fn fd(&self) -> i32 {
            42
        }

        fn install(
            self: Box<Self>,
            file: Arc<dyn FileOps>,
            status_flags: u32,
        ) -> Result<i32, FsError> {
            if self.install_fails {
                return Err(FsError::OutOfMemory);
            }
            self.installed
                .lock()
                .push((file.anon_name(), self.cloexec, status_flags));
            Ok(42)
        }
    }

    impl IoctlContext for TestContext {
        fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            let user = self.user.lock();
            let start = usize::try_from(address).map_err(|_| FsError::BadAddress)?;
            let end = start
                .checked_add(destination.len())
                .ok_or(FsError::BadAddress)?;
            let source = user.get(start..end).ok_or(FsError::BadAddress)?;
            destination.copy_from_slice(source);
            Ok(())
        }

        fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
            let mut user = self.user.lock();
            let start = usize::try_from(address).map_err(|_| FsError::BadAddress)?;
            let end = start.checked_add(source.len()).ok_or(FsError::BadAddress)?;
            let destination = user.get_mut(start..end).ok_or(FsError::BadAddress)?;
            destination.copy_from_slice(source);
            Ok(())
        }

        fn nonblocking(&self) -> bool {
            false
        }

        fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn crate::ReservedFd>, FsError> {
            if self.reserve_fails {
                return Err(FsError::TooManyOpenFiles);
            }
            Ok(Box::new(TestReserved {
                cloexec,
                install_fails: self.install_fails,
                installed: Arc::clone(&self.installed),
            }))
        }
    }

    fn isolated_registry() -> IrqSafeSpinLock<Option<KvmRegistry>> {
        IrqSafeSpinLock::new(None)
    }

    /// A `KVM_RUN` that ends in its first turn.
    fn run_now(
        vcpu: &KvmFile,
        registry: &IrqSafeSpinLock<Option<KvmRegistry>>,
    ) -> Result<u64, FsError> {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(vcpu.run_vcpu(registry, 0)).poll(&mut cx) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("KVM_RUN asked for another turn"),
        }
    }

    #[test]
    fn errno_mapping_is_one_to_one() {
        assert_eq!(map_errno(Errno::Eperm), FsError::OperationNotPermitted);
        assert_eq!(map_errno(Errno::Eintr), FsError::Interrupted);
        assert_eq!(map_errno(Errno::E2big), FsError::ArgumentListTooLong);
        assert_eq!(map_errno(Errno::Enomem), FsError::OutOfMemory);
        assert_eq!(map_errno(Errno::Eacces), FsError::PermissionDenied);
        assert_eq!(map_errno(Errno::Efault), FsError::BadAddress);
        assert_eq!(map_errno(Errno::Eexist), FsError::AlreadyExists);
        assert_eq!(map_errno(Errno::Enodev), FsError::NoDevice);
        assert_eq!(map_errno(Errno::Einval), FsError::InvalidData);
        assert_eq!(map_errno(Errno::Enotty), FsError::NotATty);
        assert_eq!(map_errno(Errno::Enospc), FsError::NoSpace);
        assert_eq!(map_errno(Errno::Ebusy), FsError::Busy);
        assert_eq!(map_errno(Errno::Enosys), FsError::NotImplemented);
    }

    #[test]
    fn node_identity_is_misc_10_232_owner_only() {
        let node = KvmFile::system();
        assert_eq!(node.rdev(), crate::devfs::linux_makedev(10, 232));
        assert_eq!(node.stat().mode.perms, 0o600);
        assert_eq!(node.stat().mode.file_type, FileType::Special);
        assert_eq!(node.anon_name(), None);
        assert_eq!(KvmFile::vm(0).anon_name(), Some("kvm-vm"));
        assert_eq!(KvmFile::vcpu(0, 0).anon_name(), Some("kvm-vcpu"));
        assert_eq!(KvmFile::vm(0).rdev(), 0);
    }

    #[test]
    fn open_gate_absent_backend_is_enodev() {
        // Unit tests never probe hardware (see
        // `backend_present`), so absence is reported first,
        // before any capability answer.
        assert!(!backend_present());
        assert!(matches!(
            KvmFile::system().open_instance_checked(true),
            Err(FsError::NoDevice)
        ));
    }

    #[test]
    fn run_mmap_validation_delegates_to_model() {
        let rw = PROT_READ | PROT_WRITE;
        let vcpu = KvmFile::vcpu(0, 0);
        assert_eq!(vcpu.validate_mmap(0, PAGE_SIZE, rw, MAP_SHARED), Ok(rw));
        assert_eq!(
            vcpu.validate_mmap(0, PAGE_SIZE, rw, MAP_PRIVATE),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            vcpu.validate_mmap(0, PAGE_SIZE, rw | PROT_EXEC, MAP_SHARED),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            KvmFile::system().validate_mmap(0, PAGE_SIZE, rw, MAP_SHARED),
            Err(FsError::NoDevice)
        );
        assert_eq!(vcpu.mmap_max_prot(0) & PROT_EXEC, 0);
        // A vCPU the (global) host does not have: explicit
        // ENODEV, never a silent private copy.
        assert_eq!(vcpu.mmap_frames(0, PAGE_SIZE), Err(FsError::NoDevice));
    }

    #[test]
    fn scalar_and_fd_creating_ioctls_marshal() {
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_GET_API_VERSION, 0, &ctx),
            Ok(12)
        );
        // CREATE_VM installs a kvm-vm anon fd and returns its
        // number, not the internal VM id.
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Ok(42)
        );
        // Reserve-first install: O_CLOEXEC captured at reserve,
        // O_RDWR status flags at install (Linux anon-inode fd).
        assert_eq!(
            *ctx.installed.lock(),
            alloc::vec![(Some("kvm-vm"), true, INSTALL_O_RDWR)]
        );
        // The VM is id 0 in a fresh host; CREATE_VCPU on it
        // installs kvm-vcpu, and RUN is honest ENOSYS with no
        // execution backend wired.
        let vm = KvmFile::vm(0);
        // CREATE_VCPU constructs the real backend on x86_64
        // (fixture caps/pages in tests); other arches have
        // no backend and refuse ENODEV, rolling the vCPU
        // back. RUN is honest ENOSYS until SVM enablement.
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                vm.dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
                Ok(42)
            );
            assert_eq!(
                run_now(&KvmFile::vcpu(0, 0), &registry),
                Err(FsError::NotImplemented)
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            assert_eq!(
                vm.dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
                Err(FsError::NoDevice)
            );
        }
        // Wrong kind and unknown ioctl keep dispatch errnos.
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            system.dispatch_ioctl(&registry, 0xAEFF, 0, &ctx),
            Err(FsError::NotATty)
        );
    }

    #[test]
    fn fd_install_failure_rolls_back_vm() {
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, true);
        assert_eq!(
            KvmFile::system().dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Err(FsError::OutOfMemory)
        );
        // The created VM (id 0) was destroyed: naming it now
        // is the dispatch layer's unknown-VM EINVAL.
        let ok_ctx = TestContext::new(4096, false);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ok_ctx),
            Err(FsError::InvalidData)
        );
    }

    #[test]
    fn fd_reserve_failure_is_emfile_and_creates_nothing() {
        let registry = isolated_registry();
        let ctx = TestContext::reserve_fails(4096);
        // EMFILE is reported before dispatch: no VM exists
        // afterwards, so naming VM id 0 is unknown-VM EINVAL
        // and nothing was installed.
        assert_eq!(
            KvmFile::system().dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Err(FsError::TooManyOpenFiles)
        );
        assert!(ctx.installed.lock().is_empty());
        let ok_ctx = TestContext::new(4096, false);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ok_ctx),
            Err(FsError::InvalidData)
        );
    }

    #[test]
    fn struct_and_variable_ioctls_copy_through() {
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        system
            .dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx)
            .unwrap();
        #[cfg(target_arch = "x86_64")]
        KvmFile::vm(0)
            .dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx)
            .unwrap();
        // GET_REGS: struct copy-out lands in user memory
        // (arg is an offset into the fixture window; 0 would
        // be the null pointer the bridge refuses).
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&registry, KVM_GET_REGS, 16, &ctx),
            Ok(0)
        );
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&registry, KVM_GET_REGS, 0, &ctx),
            Err(FsError::BadAddress)
        );
        // Dispatch at an out-of-window address faults.
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&registry, KVM_GET_REGS, 8192, &ctx),
            Err(FsError::BadAddress)
        );
        // Variable list with zero capacity: E2BIG, and the
        // needed count is copied back in the header.
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_GET_MSR_INDEX_LIST, 512, &ctx),
            Err(FsError::ArgumentListTooLong)
        );
        let needed = get_u32(&ctx.user.lock(), 512);
        assert!(needed > 0);
    }

    #[test]
    fn run_area_mmap_is_frame_backed_and_run_syncs_exit() {
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        // Size parity: the ioctl answer is exactly the area a
        // vCPU fd mmaps (Linux x86 three pages).
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_GET_VCPU_MMAP_SIZE, 0, &ctx),
            Ok(VCPU_MMAP_SIZE as u64)
        );
        assert_eq!(VCPU_MMAP_SIZE, 12288);
        system
            .dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx)
            .unwrap();
        KvmFile::vm(0)
            .dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx)
            .unwrap();
        let vcpu = KvmFile::vcpu(0, 0);

        // Full-area mmap: three distinct page-aligned frames
        // with a lifetime owner; a repeat mmap and a one-page
        // mmap share the same leading frames.
        let backing = vcpu.run_backing(&registry, 0, VCPU_MMAP_SIZE).unwrap();
        assert_eq!(backing.frames.len(), 3);
        assert!(backing.lifetime.is_some());
        for (i, frame) in backing.frames.iter().enumerate() {
            assert_eq!(frame % PAGE_SIZE as u64, 0);
            assert!(!backing.frames[..i].contains(frame));
        }
        assert_eq!(
            vcpu.run_backing(&registry, 0, VCPU_MMAP_SIZE)
                .unwrap()
                .frames,
            backing.frames
        );
        assert_eq!(
            vcpu.run_backing(&registry, 0, PAGE_SIZE).unwrap().frames,
            backing.frames[..1]
        );
        // Malformed and wrong-kind mappings keep honest errnos.
        assert_eq!(
            vcpu.run_backing(&registry, 0, VCPU_MMAP_SIZE + PAGE_SIZE)
                .err(),
            Some(FsError::InvalidData)
        );
        assert_eq!(
            vcpu.run_backing(&registry, PAGE_SIZE as u64, PAGE_SIZE)
                .err(),
            Some(FsError::InvalidData)
        );
        assert_eq!(
            KvmFile::vm(0).run_backing(&registry, 0, PAGE_SIZE).err(),
            Some(FsError::NoDevice)
        );
        assert_eq!(
            KvmFile::vcpu(0, 99)
                .run_backing(&registry, 0, PAGE_SIZE)
                .err(),
            Some(FsError::NoDevice)
        );

        // KVM_RUN with no backend: ENOSYS, and the FAIL_ENTRY
        // exit image (reason 9 at kvm_run offset 8, hardware
        // failure reason = ENOSYS at union offset 32) is in
        // the shared page afterwards.
        let area = vcpu.ensure_run_frames(&registry).unwrap();
        assert_eq!(run_now(&vcpu, &registry), Err(FsError::NotImplemented));
        let mut page = alloc::vec![0u8; VCPU_MMAP_SIZE];
        area.read_all(&mut page);
        assert_eq!(get_u32(&page, 8), 9); // KVM_EXIT_FAIL_ENTRY
        assert_eq!(get_u32(&page, 32), 38); // ENOSYS, low half

        // VMM-written immediate_exit (offset 1) is taken in:
        // KVM_RUN answers EINTR and the shared page carries
        // KVM_EXIT_INTR (10).
        page[1] = 1;
        area.write_all(&page);
        assert_eq!(run_now(&vcpu, &registry), Err(FsError::Interrupted));
        area.read_all(&mut page);
        assert_eq!(get_u32(&page, 8), 10); // KVM_EXIT_INTR

        // The end of a run leaves the VMM's own two fields alone.
        area.write_from(RUN_AREA_KERNEL_FIELDS, &alloc::vec![0u8; VCPU_MMAP_SIZE]);
        area.read_all(&mut page);
        assert_eq!(page[1], 1);
        assert_eq!(get_u32(&page, 8), 0);
    }

    #[test]
    fn per_vm_lock_does_not_block_other_vm_or_registry() {
        // Seam 2/5 concurrency fixture: with VM 0's lock held
        // (as a long KVM_RUN would hold it), another VM's
        // ioctls, system queries, and registry creation all
        // proceed; only same-VM dispatch contends.
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Ok(42)
        );
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Ok(42)
        );
        let vm0 = lookup_vm(&registry, 0).expect("vm 0 registered");
        let _held = lock_vm(&vm0);
        // Same VM contends...
        assert!(vm0.try_lock(IrqsEnabled).is_none());
        // ...but VM 1 dispatches under its own lock (on
        // x86_64, where CREATE_VCPU constructs its backend
        // through the bridge; other arches refuse ENODEV —
        // either way it does not wait on VM 0's lock).
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                KvmFile::vm(1).dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
                Ok(42)
            );
            assert_eq!(
                run_now(&KvmFile::vcpu(1, 0), &registry),
                Err(FsError::NotImplemented)
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(
            KvmFile::vm(1).dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
            Err(FsError::NoDevice)
        );
        // Registry and stateless system queries proceed too.
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx),
            Ok(42)
        );
        assert_eq!(
            system.dispatch_ioctl(&registry, KVM_GET_API_VERSION, 0, &ctx),
            Ok(12)
        );
        // Unknown VM is still the dispatch EINVAL, answered
        // from the registry without touching VM 0's lock.
        assert_eq!(
            KvmFile::vm(99).dispatch_ioctl(&registry, KVM_CREATE_VCPU, 0, &ctx),
            Err(FsError::InvalidData)
        );
    }

    fn write_region(
        ctx: &TestContext,
        at: usize,
        slot: u32,
        flags: u32,
        gpa: u64,
        size: u64,
        hva: u64,
    ) {
        let mut user = ctx.user.lock();
        user[at..at + 4].copy_from_slice(&slot.to_le_bytes());
        user[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
        user[at + 8..at + 16].copy_from_slice(&gpa.to_le_bytes());
        user[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
        user[at + 24..at + 32].copy_from_slice(&hva.to_le_bytes());
    }

    #[test]
    fn memslot_without_mm_is_enosys_and_delete_needs_no_pin() {
        let registry = isolated_registry();
        let ctx = TestContext::new(4096, false);
        KvmFile::system()
            .dispatch_ioctl(&registry, KVM_CREATE_VM, 0, &ctx)
            .unwrap();
        // The fixture context has no address space (trait
        // defaults): registration is honest ENOSYS, never a
        // recorded slot with fake pins.
        write_region(&ctx, 64, 0, 0, 0, 0x2000, 0x1000_0000);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_SET_USER_MEMORY_REGION, 64, &ctx),
            Err(FsError::NotImplemented)
        );
        // Malformed regions are refused before pinning.
        write_region(&ctx, 64, 0, 0, 0, 0x1800, 0x1000_0000);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_SET_USER_MEMORY_REGION, 64, &ctx),
            Err(FsError::InvalidData)
        );
        write_region(&ctx, 64, 0, KVM_MEM_GUEST_MEMFD, 0, 0x1000, 0x1000_0000);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_SET_USER_MEMORY_REGION, 64, &ctx),
            Err(FsError::InvalidData)
        );
        // Delete encoding needs no pin path and succeeds
        // whether or not the slot existed.
        write_region(&ctx, 64, 0, 0, 0, 0, 0);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&registry, KVM_SET_USER_MEMORY_REGION, 64, &ctx),
            Ok(0)
        );
    }

    #[test]
    fn pre_pinned_validator_is_exact_and_one_shot() {
        let token = PinToken::from_pinned(
            alloc::vec![0x80_0000],
            Box::new(()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let pins = PrePinned {
            userspace_addr: 0x1000_0000,
            memory_size: 0x1000,
            readonly: false,
            token: IrqSafeSpinLock::new(Some(token)),
        };
        // A different range or writability never receives
        // the token.
        assert_eq!(
            pins.validate_and_pin(0x1000_1000, 0x1000, false).err(),
            Some(Errno::Einval)
        );
        assert_eq!(
            pins.validate_and_pin(0x1000_0000, 0x1000, true).err(),
            Some(Errno::Einval)
        );
        let token = pins.validate_and_pin(0x1000_0000, 0x1000, false).unwrap();
        assert_eq!(token.hpas(), &[0x80_0000]);
        // One shot: the second ask has nothing to give.
        assert_eq!(
            pins.validate_and_pin(0x1000_0000, 0x1000, false).err(),
            Some(Errno::Enosys)
        );
    }

    #[test]
    fn owned_vm_file_drop_destroys_vm() {
        // Global registry: ids are never reused, so this
        // cannot disturb the isolated-registry fixtures.
        let id = with_registry(&KVM_REGISTRY, |r| r.create_vm().0);
        let file = KvmFile::vm_owned(id);
        drop(file);
        let ctx = TestContext::new(4096, false);
        assert_eq!(
            KvmFile::vm(id).dispatch_ioctl(&KVM_REGISTRY, KVM_CREATE_VCPU, 0, &ctx),
            Err(FsError::InvalidData)
        );
    }
}

/// /dev/kvm ioctl-number decode (#3436; Linux KVM ioctls,
/// include/uapi/linux/kvm.h): KVM ioctls are _IO/_IOR/_IOW/_IOWR
/// with type 0xAE. Decoding the number (direction, size, nr) before
/// dispatch catches a VMM passing a struct of the wrong size, which
/// otherwise corrupts the run page silently.
pub const KVM_IOCTL_TYPE: u32 = 0xAE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoctlDirection {
    None,
    Write,
    Read,
    ReadWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoctlNumber {
    pub direction: IoctlDirection,
    pub size: u32,
    pub ty: u32,
    pub nr: u32,
}

/// Generic _IOC decode (asm-generic/ioctl.h): dir bits 30-31,
/// size bits 16-29, type bits 8-15, nr bits 0-7.
pub const fn ioctl_decode(number: u32) -> IoctlNumber {
    let direction = match number >> 30 {
        0 => IoctlDirection::None,
        1 => IoctlDirection::Write,
        2 => IoctlDirection::Read,
        _ => IoctlDirection::ReadWrite,
    };
    IoctlNumber {
        direction,
        size: (number >> 16) & 0x3FFF,
        ty: (number >> 8) & 0xFF,
        nr: number & 0xFF,
    }
}

pub const fn ioctl_encode(direction: IoctlDirection, size: u32, ty: u32, nr: u32) -> u32 {
    let dir: u32 = match direction {
        IoctlDirection::None => 0,
        IoctlDirection::Write => 1,
        IoctlDirection::Read => 2,
        IoctlDirection::ReadWrite => 3,
    };
    (dir << 30) | ((size & 0x3FFF) << 16) | ((ty & 0xFF) << 8) | (nr & 0xFF)
}

/// KVM ioctl numbers (nr field) by scope.
pub const KVM_GET_API_VERSION: u32 = 0x00;
pub const KVM_CREATE_VM: u32 = 0x01;
pub const KVM_CHECK_EXTENSION: u32 = 0x03;
pub const KVM_GET_VCPU_MMAP_SIZE: u32 = 0x04;
pub const KVM_GET_SUPPORTED_CPUID: u32 = 0x05;
pub const KVM_CREATE_VCPU: u32 = 0x41;
pub const KVM_SET_USER_MEMORY_REGION: u32 = 0x46;
pub const KVM_SET_TSS_ADDR: u32 = 0x47;
pub const KVM_SET_IDENTITY_MAP_ADDR: u32 = 0x48;
pub const KVM_CREATE_IRQCHIP: u32 = 0x60;
pub const KVM_IRQ_LINE: u32 = 0x61;
pub const KVM_GET_IRQCHIP: u32 = 0x62;
pub const KVM_SET_IRQCHIP: u32 = 0x63;
pub const KVM_CREATE_PIT: u32 = 0x64;
pub const KVM_SET_CLOCK: u32 = 0x7b;
pub const KVM_GET_CLOCK: u32 = 0x7c;
pub const KVM_SET_SIGNAL_MASK: u32 = 0x8b;
pub const KVM_RUN: u32 = 0x80;
pub const KVM_GET_REGS: u32 = 0x81;
pub const KVM_SET_REGS: u32 = 0x82;
pub const KVM_GET_SREGS: u32 = 0x83;
pub const KVM_SET_SREGS: u32 = 0x84;
pub const KVM_GET_MSRS: u32 = 0x88;
pub const KVM_SET_MSRS: u32 = 0x89;
pub const KVM_SET_CPUID2: u32 = 0x90;
pub const KVM_GET_CPUID2: u32 = 0x91;
pub const KVM_GET_LAPIC: u32 = 0x8e;
pub const KVM_SET_LAPIC: u32 = 0x8f;
pub const KVM_INTERRUPT: u32 = 0x86;
pub const KVM_GET_MP_STATE: u32 = 0x98;
pub const KVM_SET_MP_STATE: u32 = 0x99;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmIoctlScope {
    System,
    Vm,
    Vcpu,
    Unknown,
}

pub const fn kvm_ioctl_scope(nr: u32) -> KvmIoctlScope {
    match nr {
        KVM_GET_API_VERSION
        | KVM_CREATE_VM
        | KVM_CHECK_EXTENSION
        | KVM_GET_VCPU_MMAP_SIZE
        | KVM_GET_SUPPORTED_CPUID => KvmIoctlScope::System,
        KVM_CREATE_VCPU
        | KVM_SET_USER_MEMORY_REGION
        | KVM_SET_TSS_ADDR
        | KVM_SET_IDENTITY_MAP_ADDR
        | KVM_CREATE_IRQCHIP
        | KVM_IRQ_LINE
        | KVM_GET_IRQCHIP
        | KVM_SET_IRQCHIP
        | KVM_CREATE_PIT
        | KVM_SET_CLOCK
        | KVM_GET_CLOCK => KvmIoctlScope::Vm,
        KVM_RUN | KVM_GET_REGS | KVM_SET_REGS | KVM_GET_SREGS | KVM_SET_SREGS | KVM_GET_MSRS
        | KVM_SET_MSRS | KVM_SET_CPUID2 | KVM_GET_CPUID2 | KVM_GET_LAPIC | KVM_SET_LAPIC
        | KVM_INTERRUPT | KVM_GET_MP_STATE | KVM_SET_MP_STATE | KVM_SET_SIGNAL_MASK => {
            KvmIoctlScope::Vcpu
        }
        _ => KvmIoctlScope::Unknown,
    }
}

/// Dispatch admission: type must be 0xAE, nr must be known, and the
/// fd scope must match the ioctl scope (a vCPU ioctl on the VM fd
/// is `-EINVAL`/`-ENOTTY` in Linux, never a guess).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmIoctlVerdict {
    Admit { nr: u32 },
    RefuseBadType(u32),
    RefuseUnknownNr(u32),
    RefuseScopeMismatch,
}

pub fn kvm_ioctl_verdict(number: u32, fd_scope: KvmIoctlScope) -> KvmIoctlVerdict {
    let decoded = ioctl_decode(number);
    if decoded.ty != KVM_IOCTL_TYPE {
        return KvmIoctlVerdict::RefuseBadType(decoded.ty);
    }
    let scope = kvm_ioctl_scope(decoded.nr);
    if scope == KvmIoctlScope::Unknown {
        return KvmIoctlVerdict::RefuseUnknownNr(decoded.nr);
    }
    // CHECK_EXTENSION is valid at system and VM scope in Linux.
    if scope != fd_scope && !(decoded.nr == KVM_CHECK_EXTENSION && fd_scope == KvmIoctlScope::Vm) {
        return KvmIoctlVerdict::RefuseScopeMismatch;
    }
    KvmIoctlVerdict::Admit { nr: decoded.nr }
}

/// KVM API version: VMMs refuse to run against anything but 12.
pub const KVM_API_VERSION: u32 = 12;

#[cfg(test)]
mod wave3_kvm_ioctl_decode_tests {
    use super::*;

    #[test]
    fn ioc_round_trip() {
        let number = ioctl_encode(IoctlDirection::ReadWrite, 32, KVM_IOCTL_TYPE, KVM_RUN);
        let decoded = ioctl_decode(number);
        assert_eq!(decoded.direction, IoctlDirection::ReadWrite);
        assert_eq!(decoded.size, 32);
        assert_eq!(decoded.ty, KVM_IOCTL_TYPE);
        assert_eq!(decoded.nr, KVM_RUN);
    }

    #[test]
    fn dispatch_matrix() {
        let run = ioctl_encode(IoctlDirection::None, 0, KVM_IOCTL_TYPE, KVM_RUN);
        assert_eq!(
            kvm_ioctl_verdict(run, KvmIoctlScope::Vcpu),
            KvmIoctlVerdict::Admit { nr: KVM_RUN }
        );
        assert_eq!(
            kvm_ioctl_verdict(run, KvmIoctlScope::Vm),
            KvmIoctlVerdict::RefuseScopeMismatch
        );
        let wrong_type = ioctl_encode(IoctlDirection::None, 0, 0x42, KVM_RUN);
        assert!(matches!(
            kvm_ioctl_verdict(wrong_type, KvmIoctlScope::Vcpu),
            KvmIoctlVerdict::RefuseBadType(_)
        ));
        let check = ioctl_encode(IoctlDirection::None, 0, KVM_IOCTL_TYPE, KVM_CHECK_EXTENSION);
        assert!(matches!(
            kvm_ioctl_verdict(check, KvmIoctlScope::Vm),
            KvmIoctlVerdict::Admit { .. }
        ));
    }
}
