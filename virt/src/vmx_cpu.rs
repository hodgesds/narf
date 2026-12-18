// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-CPU VMX operation record (tracker #3436, the Intel
//! half of KVM seam 3/5; the AMD half is
//! [`crate::svm_cpu`]).
//!
//! The arch layer executes the SDM "Enabling and Entering
//! VMX Operation" sequence
//! (`narf_arch::x86_64::vmx_run::VmxCpu::enable` /
//! `disable`: CPUID, `IA32_FEATURE_CONTROL`, the CR0/CR4
//! fixed-bit envelope, the VMXON region header, `VMXON`,
//! and `VMXOFF` plus CR restore on the way out). This module
//! is the virt-layer ownership record around it: which
//! CPUs are in VMX operation, with which VMXON region,
//! held by how many vCPU residencies, and what happens on
//! teardown and CPU hotplug.
//!
//! Linux parity (arch/x86/kvm/vmx/vmx.c): one VMXON region
//! per CPU (`vmxarea`), `vmx_hardware_enable` sets
//! `CR4.VMXE` and executes `VMXON`, `vmx_hardware_disable`
//! `VMCLEAR`s the loaded VMCSs and executes `VMXOFF`, and
//! KVM's usage count keeps VMX on while any VM exists.
//! Same NARF deviation as SVM, per the lazy-use rule:
//! nothing is allocated or enabled at boot or VM creation;
//! the first vCPU residency on a CPU allocates that CPU's
//! VMXON region and enters VMX operation, and the last
//! release leaves it and frees the page.
//!
//! Caller contract: identical to [`crate::svm_cpu`]. The
//! bridge acquires before the vCPU's VMCS is made current
//! on the CPU and releases only after it has been
//! `VMCLEAR`ed there (`VMXOFF` with a current VMCS leaves
//! it in an undefined state, SDM 25.11.3). Enable and
//! disable execute on the named CPU, so the caller is
//! pinned to it for both.

use alloc::vec::Vec;

use narf_arch::x86_64::vmx::VmxCaps;
use narf_arch::x86_64::vmx_run::{PinnedPage, VmxCpu, VmxError};

use crate::abi::Errno;
use crate::backend::{BridgePageSource, BridgePages};

/// One VMXON region: kernel mapping and physical address
/// of a pinned, exclusively-owned 4 KiB page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmxonPage {
    pub virt: *mut u8,
    pub pa: u64,
}

/// Why a per-CPU VMX acquire/release was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmxCpuError {
    /// Arch enable refused (see [`VmxError`]).
    Enable(VmxError),
    /// No VMXON region could be allocated.
    RegionMissing,
    /// Release named a CPU with no enabled record.
    NotEnabled(u32),
    /// Acquire named a CPU recorded offline (hotplug).
    CpuOffline(u32),
    /// User count would overflow.
    UsersOverflow(u32),
}

impl VmxCpuError {
    /// Linux-shaped errno for the `KVM_RUN`/bridge path,
    /// matching [`crate::svm_cpu::SvmCpuError::errno`] case
    /// for case.
    pub fn errno(self) -> Errno {
        match self {
            VmxCpuError::Enable(VmxError::NotSupported) => Errno::Enodev,
            VmxCpuError::Enable(VmxError::FirmwareDisabled | VmxError::AlreadyEnabled) => {
                Errno::Eperm
            }
            // A required control or EPT feature is missing:
            // this CPU cannot run the guest at all.
            VmxCpuError::Enable(VmxError::MissingControl(_)) => Errno::Enodev,
            VmxCpuError::Enable(VmxError::IncompatibleHostCr) => Errno::Eperm,
            VmxCpuError::Enable(VmxError::BadRegion(_)) => Errno::Einval,
            VmxCpuError::Enable(_) => Errno::Eio,
            VmxCpuError::RegionMissing => Errno::Enomem,
            VmxCpuError::NotEnabled(_) | VmxCpuError::CpuOffline(_) => Errno::Einval,
            VmxCpuError::UsersOverflow(_) => Errno::Eexist,
        }
    }
}

/// Why VMX was last left on a CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmxDisableReason {
    LastRelease,
    Teardown,
    HotplugOffline,
}

/// The hardware enable/disable operations, injected so
/// fixtures pin the record logic without touching CRs or
/// MSRs. Production is [`HardwareVmxOps`].
pub trait VmxCpuOps: core::fmt::Debug {
    /// Undo state for one enabled CPU (arch [`VmxCpu`] in
    /// production).
    type State: core::fmt::Debug;

    /// Enter VMX operation on `cpu` with `region` as the
    /// VMXON region. Runs on `cpu`.
    fn enable(&mut self, cpu: u32, region: VmxonPage) -> Result<Self::State, VmxError>;

    /// Leave VMX operation on `cpu`. Runs on `cpu`, no VMCS
    /// current there. An error means the CPU is still in
    /// VMX operation; the record keeps the region rather
    /// than freeing a page the CPU may still own.
    fn disable(&mut self, cpu: u32, state: &mut Self::State) -> Result<(), VmxError>;
}

/// Production ops: the arch enable/disable sequence.
#[derive(Copy, Clone, Debug, Default)]
pub struct HardwareVmxOps {
    _sealed: (),
}

impl HardwareVmxOps {
    /// # Safety
    /// Every `enable`/`disable` call through the manager
    /// runs at CPL 0 on the named CPU, pinned there, with
    /// the VMXON region exclusively owned, pinned and
    /// mapped writable while VMX operation lasts, and no
    /// VMCS current on that CPU at disable.
    pub unsafe fn new() -> Self {
        Self { _sealed: () }
    }
}

impl VmxCpuOps for HardwareVmxOps {
    type State = VmxCpu;

    fn enable(&mut self, _cpu: u32, region: VmxonPage) -> Result<VmxCpu, VmxError> {
        // SAFETY: constructor contract — CPL 0, pinned to
        // this CPU, region owned and mapped for the
        // residency. The arch layer refuses an already-set
        // CR4.VMXE and restores CRs on any failure.
        unsafe {
            VmxCpu::enable(PinnedPage {
                virt: region.virt,
                phys: region.pa,
            })
        }
    }

    fn disable(&mut self, _cpu: u32, state: &mut VmxCpu) -> Result<(), VmxError> {
        // SAFETY: constructor contract — same CPU as the
        // enable, no VMCS current.
        unsafe { state.disable() }
    }
}

/// Per-CPU VMXON region source.
pub trait VmxonAllocator: core::fmt::Debug {
    fn alloc_vmxon(&mut self, cpu: u32) -> Option<VmxonPage>;
    /// Called only after VMX operation ended on `cpu` (or
    /// enable failed).
    fn free_vmxon(&mut self, cpu: u32, region: VmxonPage);
}

/// Production VMXON allocator over a bridge page source:
/// one zeroed page per enabled CPU, returned on disable.
#[derive(Debug)]
pub struct BridgeVmxonAllocator<S: BridgePageSource> {
    source: S,
    live: Vec<BridgePages>,
}

impl<S: BridgePageSource> BridgeVmxonAllocator<S> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            live: Vec::new(),
        }
    }

    pub fn live_pages(&self) -> usize {
        self.live.len()
    }
}

impl<S: BridgePageSource> VmxonAllocator for BridgeVmxonAllocator<S> {
    fn alloc_vmxon(&mut self, _cpu: u32) -> Option<VmxonPage> {
        let mut block = self.source.alloc_pages(1)?;
        block.zero();
        let page = VmxonPage {
            virt: block.ptr(),
            pa: block.pa(),
        };
        self.live.push(block);
        Some(page)
    }

    fn free_vmxon(&mut self, _cpu: u32, region: VmxonPage) {
        // A miss is a bridge bug; leaking is the safe
        // failure (see `BridgeHsaveAllocator::free_hsave`).
        if let Some(pos) = self.live.iter().position(|b| b.pa() == region.pa) {
            let block = self.live.remove(pos);
            self.source.free_pages(block);
        }
    }
}

#[derive(Debug)]
struct CpuRecord<S> {
    cpu: u32,
    region: Option<VmxonPage>,
    state: Option<S>,
    users: u32,
    offline: bool,
    enables: u64,
    disables: u64,
    last_disable: Option<VmxDisableReason>,
    last_error: Option<VmxError>,
}

impl<S> CpuRecord<S> {
    fn new(cpu: u32) -> Self {
        Self {
            cpu,
            region: None,
            state: None,
            users: 0,
            offline: false,
            enables: 0,
            disables: 0,
            last_disable: None,
            last_error: None,
        }
    }

    fn enabled(&self) -> bool {
        self.state.is_some()
    }
}

/// Point-in-time view of one CPU's record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmxCpuSnapshot {
    pub cpu: u32,
    pub enabled: bool,
    pub users: u32,
    /// Live VMXON region physical address.
    pub vmxon_pa: Option<u64>,
    pub offline: bool,
    pub enables: u64,
    pub disables: u64,
    pub last_disable: Option<VmxDisableReason>,
    pub last_error: Option<VmxError>,
}

/// The per-CPU VMX enablement manager, one per host, owned
/// by the bridge.
#[derive(Debug)]
pub struct VmxCpuEnablement<O: VmxCpuOps, A: VmxonAllocator> {
    ops: O,
    alloc: A,
    cpus: Vec<CpuRecord<O::State>>,
}

// SAFETY: the only raw pointers are VMXON region mappings
// owned by the allocator for as long as the record holds
// them; moving the manager moves that ownership. All
// mutation is `&mut self`. Stays `!Sync`.
unsafe impl<O: VmxCpuOps + Send, A: VmxonAllocator + Send> Send for VmxCpuEnablement<O, A> where
    O::State: Send
{
}

impl<O: VmxCpuOps, A: VmxonAllocator> VmxCpuEnablement<O, A> {
    /// Empty manager: no records, no pages, no CR writes.
    pub fn new(ops: O, alloc: A) -> Self {
        Self {
            ops,
            alloc,
            cpus: Vec::new(),
        }
    }

    pub fn record_count(&self) -> usize {
        self.cpus.len()
    }

    pub fn enabled_count(&self) -> usize {
        self.cpus.iter().filter(|r| r.enabled()).count()
    }

    pub fn snapshot(&self, cpu: u32) -> Option<VmxCpuSnapshot> {
        self.cpus
            .iter()
            .find(|r| r.cpu == cpu)
            .map(|r| VmxCpuSnapshot {
                cpu: r.cpu,
                enabled: r.enabled(),
                users: r.users,
                vmxon_pa: r.region.map(|p| p.pa),
                offline: r.offline,
                enables: r.enables,
                disables: r.disables,
                last_disable: r.last_disable,
                last_error: r.last_error,
            })
    }

    fn record_mut(&mut self, cpu: u32) -> &mut CpuRecord<O::State> {
        if let Some(i) = self.cpus.iter().position(|r| r.cpu == cpu) {
            return &mut self.cpus[i];
        }
        self.cpus.push(CpuRecord::new(cpu));
        self.cpus.last_mut().expect("just pushed")
    }

    fn refuse(&mut self, cpu: u32, e: VmxError) -> VmxCpuError {
        self.record_mut(cpu).last_error = Some(e);
        VmxCpuError::Enable(e)
    }

    /// Acquire a VMX residency on `cpu` for a vCPU about to
    /// run there. First residency enters VMX operation
    /// (VMXON region alloc + arch sequence); later ones
    /// only bump the count.
    ///
    /// Refuses, allocating nothing, when `caps` say VMX is
    /// absent or firmware-locked off. `IA32_FEATURE_CONTROL`
    /// unlocked is not a refusal: the arch sequence locks
    /// it with VMXON-outside-SMX on, as Linux does. A
    /// failed enable frees the region and records the
    /// error, so a retry starts clean.
    pub fn acquire_for_vcpu_run(&mut self, cpu: u32, caps: &VmxCaps) -> Result<(), VmxCpuError> {
        if let Some(r) = self.cpus.iter_mut().find(|r| r.cpu == cpu) {
            if r.offline {
                return Err(VmxCpuError::CpuOffline(cpu));
            }
            if r.enabled() {
                r.users = r
                    .users
                    .checked_add(1)
                    .ok_or(VmxCpuError::UsersOverflow(cpu))?;
                return Ok(());
            }
        }
        if !caps.supported {
            return Err(self.refuse(cpu, VmxError::NotSupported));
        }
        if caps.feature_locked && !caps.vmxon_outside_smx {
            return Err(self.refuse(cpu, VmxError::FirmwareDisabled));
        }
        let Some(region) = self.alloc.alloc_vmxon(cpu) else {
            self.record_mut(cpu);
            return Err(VmxCpuError::RegionMissing);
        };
        if region.pa == 0 || region.pa & 0xfff != 0 || region.virt.is_null() {
            self.alloc.free_vmxon(cpu, region);
            return Err(self.refuse(cpu, VmxError::InvalidConfig("VMXON region misaligned")));
        }
        match self.ops.enable(cpu, region) {
            Ok(state) => {
                let r = self.record_mut(cpu);
                r.region = Some(region);
                r.state = Some(state);
                r.users = 1;
                r.enables += 1;
                r.last_error = None;
                Ok(())
            }
            Err(e) => {
                self.alloc.free_vmxon(cpu, region);
                Err(self.refuse(cpu, e))
            }
        }
    }

    /// Release one residency on `cpu`; `true` when VMX
    /// operation ended there (region freed).
    pub fn release(&mut self, cpu: u32) -> Result<bool, VmxCpuError> {
        let Some(i) = self.cpus.iter().position(|r| r.cpu == cpu) else {
            return Err(VmxCpuError::NotEnabled(cpu));
        };
        if !self.cpus[i].enabled() || self.cpus[i].users == 0 {
            return Err(VmxCpuError::NotEnabled(cpu));
        }
        self.cpus[i].users -= 1;
        if self.cpus[i].users > 0 {
            return Ok(false);
        }
        let reason = if self.cpus[i].offline {
            VmxDisableReason::HotplugOffline
        } else {
            VmxDisableReason::LastRelease
        };
        self.disable_at(i, reason)?;
        Ok(true)
    }

    fn disable_at(&mut self, i: usize, reason: VmxDisableReason) -> Result<(), VmxCpuError> {
        let cpu = self.cpus[i].cpu;
        if let Some(state) = self.cpus[i].state.as_mut() {
            if let Err(e) = self.ops.disable(cpu, state) {
                // Still in VMX operation: keep state and
                // region (the CPU owns the region until
                // VMXOFF succeeds) and report.
                let r = &mut self.cpus[i];
                r.users = 0;
                r.last_error = Some(e);
                return Err(VmxCpuError::Enable(e));
            }
        }
        self.cpus[i].state = None;
        if let Some(region) = self.cpus[i].region.take() {
            self.alloc.free_vmxon(cpu, region);
        }
        let r = &mut self.cpus[i];
        r.users = 0;
        r.disables += 1;
        r.last_disable = Some(reason);
        Ok(())
    }

    /// Record `cpu` offline; still-held residencies drain
    /// before VMX operation ends there. Returns whether VMX
    /// is still on.
    pub fn cpu_offline(&mut self, cpu: u32) -> bool {
        let r = self.record_mut(cpu);
        r.offline = true;
        r.enabled()
    }

    pub fn cpu_online(&mut self, cpu: u32) {
        self.record_mut(cpu).offline = false;
    }

    /// Host teardown: leave VMX operation on every enabled
    /// CPU (caller contract: no vCPU running, every VMCS
    /// cleared). Returns how many CPUs left VMX operation.
    pub fn teardown_all(&mut self) -> usize {
        let mut disabled = 0;
        for i in 0..self.cpus.len() {
            if self.cpus[i].enabled() && self.disable_at(i, VmxDisableReason::Teardown).is_ok() {
                disabled += 1;
            }
        }
        disabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[derive(Debug, Default)]
    struct FakeOps {
        enables: Vec<(u32, u64)>,
        disables: Vec<u32>,
        fail_next: Option<VmxError>,
        fail_disable: bool,
    }

    impl VmxCpuOps for FakeOps {
        type State = u64;

        fn enable(&mut self, cpu: u32, region: VmxonPage) -> Result<u64, VmxError> {
            if let Some(e) = self.fail_next.take() {
                return Err(e);
            }
            self.enables.push((cpu, region.pa));
            Ok(region.pa)
        }

        fn disable(&mut self, cpu: u32, _state: &mut u64) -> Result<(), VmxError> {
            if self.fail_disable {
                return Err(VmxError::InstructionFailed {
                    op: "VMXOFF",
                    rflags: 1,
                });
            }
            self.disables.push(cpu);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct FakeAlloc {
        next: u64,
        live: Vec<(u32, u64)>,
        exhausted: bool,
    }

    impl Default for FakeAlloc {
        fn default() -> Self {
            Self {
                next: 0x20_0000,
                live: Vec::new(),
                exhausted: false,
            }
        }
    }

    impl VmxonAllocator for FakeAlloc {
        fn alloc_vmxon(&mut self, cpu: u32) -> Option<VmxonPage> {
            if self.exhausted {
                return None;
            }
            let pa = self.next;
            self.next += 0x1000;
            self.live.push((cpu, pa));
            Some(VmxonPage {
                virt: core::ptr::NonNull::dangling().as_ptr(),
                pa,
            })
        }

        fn free_vmxon(&mut self, cpu: u32, region: VmxonPage) {
            let i = self
                .live
                .iter()
                .position(|&x| x == (cpu, region.pa))
                .expect("free of a live VMXON region");
            self.live.remove(i);
        }
    }

    fn caps() -> VmxCaps {
        VmxCaps {
            supported: true,
            feature_locked: true,
            vmxon_outside_smx: true,
            ept_supported: true,
            ..VmxCaps::default()
        }
    }

    fn manager() -> VmxCpuEnablement<FakeOps, FakeAlloc> {
        VmxCpuEnablement::new(FakeOps::default(), FakeAlloc::default())
    }

    #[test]
    fn lazy_first_run_enters_vmx_once_refcounted() {
        let mut m = manager();
        assert_eq!(m.record_count(), 0);
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        let s = m.snapshot(1).unwrap();
        assert!(s.enabled && s.users == 2 && s.enables == 1);
        assert_eq!(s.vmxon_pa, Some(0x20_0000));
        assert_eq!(m.ops.enables, vec![(1, 0x20_0000)]);
        m.acquire_for_vcpu_run(2, &caps()).unwrap();
        assert_eq!(m.snapshot(2).unwrap().vmxon_pa, Some(0x20_1000));
        assert_eq!(m.release(1), Ok(false));
        assert_eq!(m.release(1), Ok(true));
        let s = m.snapshot(1).unwrap();
        assert!(!s.enabled && s.vmxon_pa.is_none());
        assert_eq!(s.last_disable, Some(VmxDisableReason::LastRelease));
        assert_eq!(m.alloc.live, vec![(2, 0x20_1000)]);
        assert_eq!(m.release(1), Err(VmxCpuError::NotEnabled(1)));
    }

    #[test]
    fn refusals_allocate_nothing_and_map_errno() {
        let mut m = manager();
        let e = m.acquire_for_vcpu_run(0, &VmxCaps::default()).unwrap_err();
        assert_eq!(e, VmxCpuError::Enable(VmxError::NotSupported));
        assert_eq!(e.errno(), Errno::Enodev);
        let mut c = caps();
        c.vmxon_outside_smx = false;
        let e = m.acquire_for_vcpu_run(0, &c).unwrap_err();
        assert_eq!(e, VmxCpuError::Enable(VmxError::FirmwareDisabled));
        assert_eq!(e.errno(), Errno::Eperm);
        assert!(m.alloc.live.is_empty() && m.ops.enables.is_empty());
        // Unlocked FEATURE_CONTROL is not a refusal.
        let mut c = caps();
        c.feature_locked = false;
        c.vmxon_outside_smx = false;
        m.acquire_for_vcpu_run(0, &c).unwrap();
        assert!(m.snapshot(0).unwrap().enabled);

        assert_eq!(
            VmxCpuError::Enable(VmxError::AlreadyEnabled).errno(),
            Errno::Eperm
        );
        assert_eq!(
            VmxCpuError::Enable(VmxError::MissingControl("EPT")).errno(),
            Errno::Enodev
        );
        assert_eq!(VmxCpuError::RegionMissing.errno(), Errno::Enomem);
    }

    #[test]
    fn enable_failure_and_exhaustion_roll_back() {
        let mut m = manager();
        m.alloc.exhausted = true;
        assert_eq!(
            m.acquire_for_vcpu_run(3, &caps()),
            Err(VmxCpuError::RegionMissing)
        );
        m.alloc.exhausted = false;
        m.ops.fail_next = Some(VmxError::AlreadyEnabled);
        assert_eq!(
            m.acquire_for_vcpu_run(3, &caps()),
            Err(VmxCpuError::Enable(VmxError::AlreadyEnabled))
        );
        assert!(m.alloc.live.is_empty());
        let s = m.snapshot(3).unwrap();
        assert!(!s.enabled);
        assert_eq!(s.last_error, Some(VmxError::AlreadyEnabled));
        m.acquire_for_vcpu_run(3, &caps()).unwrap();
        assert!(m.snapshot(3).unwrap().enabled);
    }

    #[test]
    fn failed_vmxoff_keeps_the_region() {
        let mut m = manager();
        m.acquire_for_vcpu_run(0, &caps()).unwrap();
        m.ops.fail_disable = true;
        assert!(matches!(m.release(0), Err(VmxCpuError::Enable(_))));
        // Still in VMX operation: region not freed.
        assert_eq!(m.alloc.live.len(), 1);
        assert!(m.snapshot(0).unwrap().enabled);
        m.ops.fail_disable = false;
        assert_eq!(m.teardown_all(), 1);
        assert!(m.alloc.live.is_empty());
        assert_eq!(
            m.snapshot(0).unwrap().last_disable,
            Some(VmxDisableReason::Teardown)
        );
    }

    #[test]
    fn hotplug_offline_drains_then_disables() {
        let mut m = manager();
        m.acquire_for_vcpu_run(4, &caps()).unwrap();
        assert!(m.cpu_offline(4));
        assert_eq!(
            m.acquire_for_vcpu_run(4, &caps()),
            Err(VmxCpuError::CpuOffline(4))
        );
        assert_eq!(m.release(4), Ok(true));
        assert_eq!(
            m.snapshot(4).unwrap().last_disable,
            Some(VmxDisableReason::HotplugOffline)
        );
        m.cpu_online(4);
        m.acquire_for_vcpu_run(4, &caps()).unwrap();
        assert_eq!(m.snapshot(4).unwrap().enables, 2);
    }
}

/// VMCS field-encoding decode (#3436; Intel SDM Vol.3 §24.2 VMCS
/// field encoding): a field encoding packs access type (bit 0),
/// index (bits 1-9), type (bits 10-11: control, read-only, guest,
/// host), and width (bits 13-14: 16/32/64/natural). VMREAD/VMWRITE
/// with a reserved encoding faults; the VMM sync code must only ever
/// touch encodings that decode cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmcsFieldType {
    Control,
    ReadOnly,
    GuestState,
    HostState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmcsFieldWidth {
    Bits16,
    Bits32,
    Bits64,
    Natural,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmcsField {
    pub high_access: bool,
    pub index: u32,
    pub field_type: VmcsFieldType,
    pub width: VmcsFieldWidth,
}

pub fn vmcs_field_decode(encoding: u32) -> Option<VmcsField> {
    if encoding & !0x7FFF != 0 {
        return None;
    }
    let field_type = match (encoding >> 10) & 0x3 {
        0 => VmcsFieldType::Control,
        1 => VmcsFieldType::ReadOnly,
        2 => VmcsFieldType::GuestState,
        _ => VmcsFieldType::HostState,
    };
    let width = match (encoding >> 13) & 0x3 {
        0 => VmcsFieldWidth::Bits16,
        1 => VmcsFieldWidth::Bits64,
        2 => VmcsFieldWidth::Bits32,
        _ => VmcsFieldWidth::Natural,
    };
    Some(VmcsField {
        high_access: encoding & 1 != 0,
        index: (encoding >> 1) & 0x1FF,
        field_type,
        width,
    })
}

pub fn vmcs_field_encode(field: VmcsField) -> u32 {
    let type_bits = match field.field_type {
        VmcsFieldType::Control => 0,
        VmcsFieldType::ReadOnly => 1,
        VmcsFieldType::GuestState => 2,
        VmcsFieldType::HostState => 3,
    };
    let width_bits = match field.width {
        VmcsFieldWidth::Bits16 => 0,
        VmcsFieldWidth::Bits64 => 1,
        VmcsFieldWidth::Bits32 => 2,
        VmcsFieldWidth::Natural => 3,
    };
    (field.high_access as u32)
        | ((field.index & 0x1FF) << 1)
        | (type_bits << 10)
        | (width_bits << 13)
}

/// Well-known encodings the sync path uses (SDM Appendix B):
/// guest RIP/RSP/RFLAGS, host RIP/RSP, VM-exit reason, entry/exit
/// controls, EPT pointer.
pub const VMCS_GUEST_RIP: u32 = 0x681E;
pub const VMCS_GUEST_RSP: u32 = 0x681C;
pub const VMCS_GUEST_RFLAGS: u32 = 0x6820;
pub const VMCS_HOST_RIP: u32 = 0x6C16;
pub const VMCS_HOST_RSP: u32 = 0x6C14;
pub const VMCS_EXIT_REASON: u32 = 0x4402;
pub const VMCS_EXIT_QUALIFICATION: u32 = 0x6400;
pub const VMCS_GUEST_PHYSICAL_ADDRESS: u32 = 0x2400;
pub const VMCS_EPT_POINTER: u32 = 0x201A;
pub const VMCS_VPID: u32 = 0x0000;
pub const VMCS_PIN_BASED_CONTROLS: u32 = 0x4000;
pub const VMCS_PRIMARY_CONTROLS: u32 = 0x4002;
pub const VMCS_SECONDARY_CONTROLS: u32 = 0x401E;
pub const VMCS_ENTRY_CONTROLS: u32 = 0x4012;
pub const VMCS_EXIT_CONTROLS: u32 = 0x400C;

/// VMWRITE admission: read-only fields refuse, high-access is only
/// meaningful for 64-bit fields, and reserved encodings refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmcsWriteVerdict {
    Admit,
    RefuseReadOnly,
    RefuseHighAccessNon64,
    RefuseReservedEncoding,
}

pub fn vmcs_write_verdict(encoding: u32) -> VmcsWriteVerdict {
    match vmcs_field_decode(encoding) {
        None => VmcsWriteVerdict::RefuseReservedEncoding,
        Some(field) => {
            if field.field_type == VmcsFieldType::ReadOnly {
                VmcsWriteVerdict::RefuseReadOnly
            } else if field.high_access && field.width != VmcsFieldWidth::Bits64 {
                VmcsWriteVerdict::RefuseHighAccessNon64
            } else {
                VmcsWriteVerdict::Admit
            }
        }
    }
}

/// VM-exit reason decode: low 16 bits are the reason, bit 31 marks
/// VM-entry failure. Reasons the run loop must handle by name.
pub const VMX_EXIT_EXCEPTION_NMI: u32 = 0;
pub const VMX_EXIT_EXTERNAL_INTERRUPT: u32 = 1;
pub const VMX_EXIT_TRIPLE_FAULT: u32 = 2;
pub const VMX_EXIT_CPUID: u32 = 10;
pub const VMX_EXIT_HLT: u32 = 12;
pub const VMX_EXIT_INVLPG: u32 = 14;
pub const VMX_EXIT_RDTSC: u32 = 16;
pub const VMX_EXIT_VMCALL: u32 = 18;
pub const VMX_EXIT_CR_ACCESS: u32 = 28;
pub const VMX_EXIT_IO_INSTRUCTION: u32 = 30;
pub const VMX_EXIT_MSR_READ: u32 = 31;
pub const VMX_EXIT_MSR_WRITE: u32 = 32;
pub const VMX_EXIT_EPT_VIOLATION: u32 = 48;
pub const VMX_EXIT_EPT_MISCONFIG: u32 = 49;
pub const VMX_EXIT_PAUSE: u32 = 40;
pub const VMX_EXIT_ENTRY_FAILURE: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmxExitReason {
    pub reason: u32,
    pub entry_failure: bool,
}

pub const fn vmx_exit_reason_decode(raw: u32) -> VmxExitReason {
    VmxExitReason {
        reason: raw & 0xFFFF,
        entry_failure: raw & VMX_EXIT_ENTRY_FAILURE != 0,
    }
}

#[cfg(test)]
mod wave3_kvm_vmcs_field_tests {
    use super::*;

    #[test]
    fn known_encodings_decode() {
        let rip = vmcs_field_decode(VMCS_GUEST_RIP).unwrap();
        assert_eq!(rip.field_type, VmcsFieldType::GuestState);
        assert_eq!(rip.width, VmcsFieldWidth::Natural);
        let reason = vmcs_field_decode(VMCS_EXIT_REASON).unwrap();
        assert_eq!(reason.field_type, VmcsFieldType::ReadOnly);
        assert_eq!(reason.width, VmcsFieldWidth::Bits32);
        assert_eq!(vmcs_field_encode(rip), VMCS_GUEST_RIP);
    }

    #[test]
    fn write_admission() {
        assert_eq!(vmcs_write_verdict(VMCS_GUEST_RIP), VmcsWriteVerdict::Admit);
        assert_eq!(
            vmcs_write_verdict(VMCS_EXIT_REASON),
            VmcsWriteVerdict::RefuseReadOnly
        );
        assert_eq!(
            vmcs_write_verdict(0xFFFF_FFFF),
            VmcsWriteVerdict::RefuseReservedEncoding
        );
    }

    #[test]
    fn exit_reason_decode() {
        let exit = vmx_exit_reason_decode(VMX_EXIT_EPT_VIOLATION);
        assert_eq!(exit.reason, 48);
        assert!(!exit.entry_failure);
        let failed = vmx_exit_reason_decode(VMX_EXIT_ENTRY_FAILURE | 33);
        assert!(failed.entry_failure);
        assert_eq!(failed.reason, 33);
    }
}
