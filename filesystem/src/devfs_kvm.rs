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
//!   sync is around the dispatch call, not a live alias during
//!   guest entry: a signal-handler `immediate_exit` store
//!   mid-run is seen at the next `KVM_RUN`, not by a running
//!   backend — that needs the run area itself frame-backed in
//!   `narf-virt`, which the per-VM locking seam should fold in.
//!
//! Honest seams that remain, by design:
//!
//! - `KVM_CREATE_VCPU` constructs a real vendor backend
//!   through the bridge (`narf_virt::backend::SvmBridge`,
//!   seam 1/5): SVM pages/ASID allocated from the frame
//!   allocator, bitmaps deny-all; a VMX-only host refuses
//!   creation with `ENOSYS` and no backend with `ENODEV`,
//!   rolling the vCPU back. The bridge owns the per-CPU
//!   SVM enablement manager (HSAVE allocator over the frame
//!   allocator, lazy per CPU) and `KVM_RUN` checks the
//!   backend out under a preemption pin, acquiring the
//!   residency on the pinned CPU and releasing it at
//!   checkin — but guest entry is gated
//!   (`narf_virt::residency::RunGate`) until pin authority
//!   (#3701) lands (XSAVE areas are wired; the bridge
//!   derives that flag from the boot host mask), so
//!   `KVM_RUN` still answers `ENOSYS` + `FAIL_ENTRY`,
//!   now from the gate rather than a missing backend.
//!   Locking is per-VM (seam 2/5): the global lock below
//!   is only the VM registry (lookup/create/destroy, held
//!   briefly, never across dispatch), system-fd queries
//!   are stateless and lock-free, and VM/vCPU dispatch
//!   runs under the target VM's own lock — a plain
//!   spinlock, IRQs enabled, so holding it across guest
//!   entry masks nothing — and one VM cannot serialize
//!   another's ioctls or runs. The bridge lock (global
//!   ASID space + enablement record) is taken inside the
//!   per-VM lock only briefly: construct/destroy a
//!   backend, check one out, check it back in. Never
//!   across dispatch. The remaining half for a parking
//!   run loop is dropping the per-VM lock around guest
//!   entry, which needs RCU-style memslot snapshots so a
//!   concurrent `SET_USER_MEMORY_REGION` cannot unpin
//!   pages under a running guest; until then same-VM
//!   ioctls serialize against the run, as Linux's
//!   `slots_lock` serializes memslot updates.
//! - `KVM_SET_USER_MEMORY_REGION` answers `ENOSYS`: dispatch
//!   uses `NoPinValidator` until the pin path holds real pins
//!   (`PinToken` carries no pin yet, so succeeding would be a
//!   false assertion to the EPT/NPT builder).
//! - A vCPU fd naming a vCPU the host no longer has answers
//!   mmap with `ENODEV` (never `Unsupported`, which would fall
//!   through to the generic file-copy mmap and silently break
//!   exit-state sharing). Validation still runs first, so
//!   malformed mappings get their modelled errno, not `ENODEV`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(all(target_arch = "x86_64", not(test)))]
use core::sync::atomic::{AtomicU8, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock, SpinLockGuard};
use narf_virt::abi::{get_u32, Errno, KvmResult, KVM_CHECK_EXTENSION, KVM_CREATE_VCPU, KVM_RUN};
use narf_virt::chardev::{
    check_user_ptr, marshal_plan, open_gate, run_mmap_max_prot, validate_run_mmap, variable_len,
    FdKind, MarshalPlan, KVM_NODE, PAGE_SIZE, VCPU_MMAP_SIZE,
};
use narf_virt::host::{KvmHost, Vm};
use narf_virt::memslot::NoPinValidator;
use narf_virt::vcpu::{NoBackend, VcpuBackend};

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

/// Frame-allocator page source for the bridge (production).
/// Pages are contiguous buddy allocations, exclusively owned
/// until the bridge returns them; the kernel pointer goes
/// through the direct map, never an identity assumption.
#[cfg(all(target_arch = "x86_64", not(test)))]
#[derive(Debug, Default)]
struct KernelPageSource;

#[cfg(all(target_arch = "x86_64", not(test)))]
impl narf_virt::backend::BridgePageSource for KernelPageSource {
    fn alloc_pages(&mut self, pages: usize) -> Option<narf_virt::backend::BridgePages> {
        let order = pages.next_power_of_two().trailing_zeros() as u8;
        let frame = narf_memory::alloc_pages(order).ok()?;
        let pa = frame.start_address().raw();
        let ptr = narf_memory::PhysAddr::new(pa).kernel_mut_ptr::<u8>();
        // SAFETY: buddy allocation of `1 << order >= pages`
        // contiguous frames, exclusively owned until
        // `free_pages`; direct-map pointer is writable.
        Some(unsafe { narf_virt::backend::BridgePages::new(ptr, pa, pages) })
    }

    fn free_pages(&mut self, pages: narf_virt::backend::BridgePages) {
        let order = pages.pages().next_power_of_two().trailing_zeros() as u8;
        narf_memory::free_pages(
            narf_memory::PhysFrame::new(narf_memory::PhysAddr::new(pages.pa())),
            order,
        );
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

/// A backend checked out for one `KVM_RUN` dispatch. On
/// arches with no backend the type is an uninhabited-by-
/// construction stub: checkout answers `None` there and
/// dispatch uses `NoBackend`, exactly as before.
#[cfg(target_arch = "x86_64")]
type CheckedOut = narf_virt::backend::CheckedOutBackend;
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
/// `SvmRunBackend` per vCPU; other arches have no backend
/// yet and creation is the honest `ENODEV` (the node is not
/// visible there either).
#[derive(Debug, Default)]
struct KvmBridge {
    #[cfg(target_arch = "x86_64")]
    inner: Option<narf_virt::backend::SvmBridge<KernelPageSource>>,
}

impl KvmBridge {
    fn create_vcpu(&mut self, vm: u32, vcpu: u32) -> KvmResult<()> {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            use narf_arch::x86_64::{svm, vmx};
            let bridge = self.inner.get_or_insert_with(|| {
                // SAFETY: checkout/checkin run pinned to the
                // named CPU in `dispatch_routed` (preemption
                // disabled across the pair), and page-source
                // blocks are pinned frame-allocator pages
                // owned for their whole life.
                unsafe { narf_virt::backend::SvmBridge::new(KernelPageSource, KernelPageSource) }
            });
            bridge.create_vcpu(vm, vcpu, Some(&svm::caps()), Some(&vmx::caps()))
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
                // run gate is closed and caps are scripted);
                // the pin contract is exercised in
                // `dispatch_routed` exactly as in production.
                unsafe {
                    narf_virt::backend::SvmBridge::new(
                        KernelPageSource::default(),
                        KernelPageSource::default(),
                    )
                }
            });
            bridge.create_vcpu(vm, vcpu, Some(&caps), None)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (vm, vcpu);
            Err(Errno::Enodev)
        }
    }

    fn remove_vcpu(&mut self, vm: u32, vcpu: u32) {
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.inner {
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
        #[cfg(not(target_arch = "x86_64"))]
        let _ = vm;
    }

    /// Check the vCPU's backend out for one `KVM_RUN` on
    /// `cpu`, acquiring the SVM residency there. The caller
    /// holds the pin (preemption disabled) across checkout,
    /// dispatch and checkin. `ENOSYS` while the run gate is
    /// closed (pin authority / XSAVE areas not wired), and
    /// on arches with no backend at all.
    fn checkout_run(&mut self, vm: u32, vcpu: u32, cpu: u32) -> KvmResult<Option<CheckedOut>> {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            use narf_arch::x86_64::svm;
            match self.inner.as_mut() {
                Some(bridge) => bridge.checkout_run(vm, vcpu, cpu, &svm::caps()).map(Some),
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
                Some(bridge) => bridge.checkout_run(vm, vcpu, cpu, &caps).map(Some),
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
        #[cfg(target_arch = "x86_64")]
        if let Some(bridge) = &mut self.inner {
            // A checkin error is a bridge bug (residency
            // release on the checkout CPU cannot fail in
            // production); the backend is back in the entry
            // or retired either way, so there is no errno
            // left to report to the VMM after dispatch.
            let _ = bridge.checkin_run(checked);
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
    vms: Vec<(u32, VmHandle)>,
    next_vm_id: u32,
    bridge: BridgeHandle,
}

impl Default for KvmRegistry {
    fn default() -> Self {
        Self {
            vms: Vec::new(),
            next_vm_id: 0,
            bridge: Arc::new(IrqSafeSpinLock::new(KvmBridge::default())),
        }
    }
}

impl KvmRegistry {
    fn create_vm(&mut self) -> (u32, VmHandle) {
        let id = self.next_vm_id;
        self.next_vm_id += 1;
        let handle: VmHandle = Arc::new(SpinLock::new(Vm::new(id)));
        self.vms.push((id, Arc::clone(&handle)));
        (id, handle)
    }

    fn lookup(&self, id: u32) -> Option<VmHandle> {
        self.vms
            .iter()
            .find(|(vm_id, _)| *vm_id == id)
            .map(|(_, handle)| Arc::clone(handle))
    }

    fn destroy_vm(&mut self, id: u32) -> bool {
        let before = self.vms.len();
        self.vms.retain(|(vm_id, _)| *vm_id != id);
        self.vms.len() != before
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
    // Clone the handle before unregistering: afterwards the
    // registry no longer names it, but its backends must
    // still be destroyed under the per-VM lock (waiting out
    // any dispatch in flight), in lock order.
    let handle = lookup_vm(registry, id);
    let existed = with_registry(registry, |r| r.destroy_vm(id));
    if let (true, Some(handle)) = (existed, handle) {
        let bridge = bridge_handle(registry);
        let _vm_guard = lock_vm(&handle);
        bridge.lock().remove_vm(id);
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
) -> Result<i64, Errno> {
    match file.kind {
        FdKind::System => {
            KvmHost::dispatch_system_query(cmd, arg, buf).unwrap_or(Err(Errno::Einval))
        }
        FdKind::Vm => {
            if cmd == KVM_CHECK_EXTENSION {
                return Ok(KvmHost::check_extension_for(arg as u32, Some(file.vm)));
            }
            let handle = lookup_vm(registry, file.vm).ok_or(Errno::Einval)?;
            let bridge = bridge_handle(registry);
            let mut vm = lock_vm(&handle);
            let result = vm.dispatch(cmd, arg, buf, &NoPinValidator);
            if cmd == KVM_CREATE_VCPU {
                if let Ok(id) = result {
                    // Construct the real vendor backend on the
                    // CREATE_VCPU path (seam 1/5), still under
                    // this VM's lock so construction and the
                    // vCPU it names are atomic against other
                    // ioctls on this VM. Refusal (VMX-only
                    // ENOSYS, no backend ENODEV, ENOMEM) rolls
                    // the vCPU back: no fd, no orphan vCPU the
                    // VMM can never name.
                    let id = id as u32;
                    if let Err(e) = bridge.lock().create_vcpu(file.vm, id) {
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
            if cmd == KVM_RUN {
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
                    return vm.dispatch_vcpu(file.vcpu, cmd, arg, buf, &mut NoBackend, 0);
                }
                match bridge.lock().checkout_run(file.vm, file.vcpu, cpu) {
                    Ok(Some(mut checked)) => {
                        let result = vm.dispatch_vcpu(file.vcpu, cmd, arg, buf, &mut checked, 0);
                        bridge.lock().checkin_run(checked);
                        result
                    }
                    Ok(None) => vm.dispatch_vcpu(file.vcpu, cmd, arg, buf, &mut NoBackend, 0),
                    Err(e) => vm.dispatch_vcpu(file.vcpu, cmd, arg, buf, &mut RefusedBackend(e), 0),
                }
            } else {
                vm.dispatch_vcpu(file.vcpu, cmd, arg, buf, &mut NoBackend, 0)
            }
        }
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
    /// Allocate the whole area, zeroed. `ENOMEM` on any frame
    /// failure, with the frames already taken freed again.
    fn allocate() -> Result<Self, FsError> {
        #[cfg(not(test))]
        {
            let mut frames = Vec::new();
            for _ in 0..VCPU_MMAP_SIZE / PAGE_SIZE {
                match narf_memory::alloc_frame() {
                    Ok(frame) => frames.push(frame),
                    Err(_) => {
                        for frame in frames {
                            narf_memory::free_frame(frame);
                        }
                        return Err(FsError::OutOfMemory);
                    }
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

    /// Copy `src` over the start of the area (the dispatch
    /// layer's run-area image, `VCPU_MMAP_SIZE` bytes).
    fn write_all(&self, src: &[u8]) {
        #[cfg(not(test))]
        {
            for (i, frame) in self.frames.iter().enumerate() {
                let start = i * PAGE_SIZE;
                let Some(chunk) = src.get(start..start + PAGE_SIZE) else {
                    break;
                };
                // SAFETY: the frame is ours for the whole life
                // of `self` (freed only in `Drop`), the chunk is
                // exactly one page, and `kernel_mut_ptr` is the
                // direct-map alias every frame owner writes
                // through. A concurrent VMM store through its
                // mapping races this copy exactly as it races
                // Linux's exit marshalling; the bytes are plain
                // data, never pointers the kernel dereferences.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        chunk.as_ptr(),
                        frame.start_address().kernel_mut_ptr::<u8>(),
                        PAGE_SIZE,
                    );
                }
            }
        }
        #[cfg(test)]
        {
            let mut heap = self.heap.lock();
            let n = src.len().min(heap.len());
            heap[..n].copy_from_slice(&src[..n]);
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

/// One open KVM file description: the system node, a VM, or a
/// vCPU. The IDs name objects in the global registry; the
/// fd itself is the only handle a VMM gets, exactly as in
/// Linux where the anon-inode fd owns the reference. A vCPU
/// file also owns its frame-backed run area once mmap'd.
#[derive(Clone)]
pub struct KvmFile {
    kind: FdKind,
    vm: u32,
    vcpu: u32,
    run: Arc<IrqSafeSpinLock<Option<Arc<RunFrames>>>>,
}

impl core::fmt::Debug for KvmFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KvmFile")
            .field("kind", &self.kind)
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("run_mapped", &self.run.lock().is_some())
            .finish()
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
        }
    }

    fn vm(id: u32) -> Self {
        Self {
            kind: FdKind::Vm,
            vm: id,
            vcpu: 0,
            run: Arc::new(IrqSafeSpinLock::new(None)),
        }
    }

    fn vcpu(vm: u32, id: u32) -> Self {
        Self {
            kind: FdKind::Vcpu,
            vm,
            vcpu: id,
            run: Arc::new(IrqSafeSpinLock::new(None)),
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
                    dispatch_routed(registry, self, cmd, arg, None).map_err(map_errno)?
                };
                let id = u32::try_from(id).map_err(|_| FsError::InvalidData)?;
                let file = match new_kind {
                    FdKind::Vm => KvmFile::vm(id),
                    FdKind::Vcpu => KvmFile::vcpu(self.vm, id),
                    // marshal_plan only creates VM/vCPU fds.
                    FdKind::System => {
                        destroy(registry, id);
                        return Err(FsError::InvalidData);
                    }
                };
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
                // KVM_RUN against a mapped run area: take the
                // VMM-written fields in first, and publish the
                // marshalled exit back to the shared page after
                // dispatch — on error too, since EINTR/ENOSYS
                // still carry an exit image (INTR / FAIL_ENTRY)
                // the VMM reads from its mapping. The copies
                // take the per-VM lock separately from dispatch,
                // so no lock is held across the two.
                let area = if cmd == KVM_RUN {
                    self.run.lock().clone()
                } else {
                    None
                };
                if let Some(area) = &area {
                    let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
                    area.read_all(&mut image);
                    if let Some(handle) = lookup_vm(registry, self.vm) {
                        lock_vm(&handle).copy_run_area_in(self.vcpu, &image);
                    }
                }
                let result = dispatch_routed(registry, self, cmd, arg, None);
                if let Some(area) = &area {
                    let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
                    let known = match lookup_vm(registry, self.vm) {
                        Some(handle) => lock_vm(&handle).copy_run_area_out(self.vcpu, &mut image),
                        None => false,
                    };
                    if known {
                        area.write_all(&image);
                    }
                }
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
            MarshalPlan::Struct { size, copy_out } => {
                let mut buf = alloc::vec![0u8; size];
                context.read(arg, &mut buf)?;
                let result = dispatch_routed(registry, self, cmd, arg, Some(&mut buf));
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
                let result = dispatch_routed(registry, self, cmd, arg, Some(&mut buf));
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

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        let file = self.clone();
        Box::pin(async move { file.dispatch_ioctl(&KVM_REGISTRY, cmd, arg, context) })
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
    use narf_virt::abi::{
        KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_GET_API_VERSION, KVM_GET_MSR_INDEX_LIST, KVM_GET_REGS,
        KVM_GET_VCPU_MMAP_SIZE, KVM_RUN,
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
                KvmFile::vcpu(0, 0).dispatch_ioctl(&registry, KVM_RUN, 0, &ctx),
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
        assert_eq!(
            vcpu.dispatch_ioctl(&registry, KVM_RUN, 0, &ctx),
            Err(FsError::NotImplemented)
        );
        let mut page = alloc::vec![0u8; VCPU_MMAP_SIZE];
        area.read_all(&mut page);
        assert_eq!(get_u32(&page, 8), 9); // KVM_EXIT_FAIL_ENTRY
        assert_eq!(get_u32(&page, 32), 38); // ENOSYS, low half

        // VMM-written immediate_exit (offset 1) is taken in:
        // KVM_RUN answers EINTR and the shared page carries
        // KVM_EXIT_INTR (10).
        page[1] = 1;
        area.write_all(&page);
        assert_eq!(
            vcpu.dispatch_ioctl(&registry, KVM_RUN, 0, &ctx),
            Err(FsError::Interrupted)
        );
        area.read_all(&mut page);
        assert_eq!(get_u32(&page, 8), 10); // KVM_EXIT_INTR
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
                KvmFile::vcpu(1, 0).dispatch_ioctl(&registry, KVM_RUN, 0, &ctx),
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
}
