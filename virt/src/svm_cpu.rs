// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-CPU SVM enable/disable record (tracker #3436, KVM
//! seam 3/5).
//!
//! The arch layer already executes the APM Vol. 2 §15.4
//! sequence (`narf_arch::x86_64::svm::enable_svm_on_this_cpu`
//! / `disable_svm_on_this_cpu`: clear an unlocked
//! `VM_CR.SVMDIS`, program `MSR_VM_HSAVE_PA`, set
//! `EFER.SVME`, verify the readback, and undo in reverse).
//! What was missing is the virt-layer ownership record:
//! which CPUs have SVM enabled, with which HSAVE page, held
//! by how many vCPU residencies, and what happens on
//! teardown and CPU hotplug. The backend used to simply
//! assume "SVM stays enabled on the calling CPU".
//!
//! Linux parity (arch/x86/kvm/svm/svm.c): one HSAVE area
//! per CPU (`svm_data`), `svm_hardware_enable` programs
//! `MSR_VM_HSAVE_PA` then sets `EFER.SVME`,
//! `svm_hardware_disable` clears `EFER.SVME`, and a usage
//! count keeps SVM enabled while any vCPU is loaded.
//! Deliberate NARF deviation, per the lazy-use rule: Linux
//! enables on every online CPU at module load; here
//! nothing is allocated or enabled at boot or VM creation —
//! the first vCPU run residency on a CPU allocates that
//! CPU's HSAVE page and enables SVM, and the last release
//! (vCPU teardown/migration, host teardown, or a drained
//! hotplug-offline) disables it and frees the page.
//!
//! Caller contract (the bridge, once it constructs
//! backends): acquire once per (vCPU, CPU) residency —
//! before the first `KVM_RUN` entry on that CPU — and
//! release when the vCPU leaves that CPU for good
//! (migration, teardown), not on every exit to the VMM.
//! Enable/disable execute on the named CPU, so the caller
//! must be running on it (or rendezvous with it) for both
//! calls, exactly as Linux's cpuhp callbacks run on the
//! target CPU. This module records state; it does not
//! rendezvous, migrate vCPUs, or lock — the bridge owns
//! those, and wraps one manager in whatever lock its
//! threading model needs.

use alloc::vec::Vec;

use narf_arch::x86_64::svm::{
    disable_svm_on_this_cpu, enable_svm_on_this_cpu, plan_enable, EnableError, SvmCaps,
    SvmEnableState,
};

use crate::abi::Errno;

/// Why a per-CPU SVM acquire/release was refused. Hardware
/// refusals reuse the arch [`EnableError`] verbatim so no
/// MSR fact is re-invented at this layer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SvmCpuError {
    /// Arch enable refused: no SVM, `SVMDIS`+`SVM_LOCK`,
    /// HSAVE missing/misaligned, `EFER.SVME` already owned
    /// by firmware/an outer hypervisor, or SVME did not
    /// stick.
    Enable(EnableError),
    /// Release/disable named a CPU with no enabled record.
    NotEnabled(u32),
    /// Acquire named a CPU recorded offline (hotplug).
    CpuOffline(u32),
    /// User count would overflow; refused rather than wrap
    /// into a premature disable.
    UsersOverflow(u32),
}

impl SvmCpuError {
    /// Linux-shaped errno for the `KVM_RUN`/bridge path.
    pub fn errno(self) -> Errno {
        match self {
            // No SVM on this CPU at all.
            SvmCpuError::Enable(EnableError::NotSupported) => Errno::Enodev,
            // Firmware veto / someone else owns SVM.
            SvmCpuError::Enable(EnableError::DisabledAndLocked | EnableError::AlreadyEnabled) => {
                Errno::Eperm
            }
            SvmCpuError::Enable(EnableError::HsaveMissing) => Errno::Enomem,
            SvmCpuError::Enable(EnableError::HsaveMisaligned(_)) => Errno::Einval,
            // SVME write did not stick: hardware did not do
            // what was asked, rolled back by the arch layer.
            SvmCpuError::Enable(EnableError::SvmeNotSet) => Errno::Eio,
            SvmCpuError::NotEnabled(_) | SvmCpuError::CpuOffline(_) => Errno::Einval,
            SvmCpuError::UsersOverflow(_) => Errno::Eexist,
        }
    }
}

/// Why SVM was last disabled on a CPU. Retained in the
/// record after disable so teardown/hotplug state stays
/// inspectable instead of vanishing with the HSAVE page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SvmDisableReason {
    /// Last residency released (vCPU teardown/migration).
    LastRelease,
    /// Host/VM teardown forced disable after vCPUs stopped.
    Teardown,
    /// CPU went offline; disable ran when residencies
    /// drained (or immediately if none were held).
    HotplugOffline,
}

/// The hardware enable/disable operations, injected so
/// fixtures pin the record logic without touching MSRs.
/// Production is [`HardwareSvmOps`].
pub trait SvmCpuOps: core::fmt::Debug {
    /// Undo state for one enabled CPU (arch
    /// [`SvmEnableState`] in production).
    type State: core::fmt::Debug;

    /// Enable SVM on `cpu` with the HSAVE page at
    /// `hsave_pa`. Runs on `cpu` per the module contract.
    fn enable(&mut self, cpu: u32, hsave_pa: u64) -> Result<Self::State, EnableError>;

    /// Undo `enable` on `cpu`. Runs on `cpu`, no guest
    /// executing there.
    fn disable(&mut self, cpu: u32, state: &mut Self::State);
}

/// Production ops: the arch §15.4 sequence verbatim.
#[derive(Copy, Clone, Debug, Default)]
pub struct HardwareSvmOps {
    _sealed: (),
}

impl HardwareSvmOps {
    /// # Safety
    /// The caller guarantees every `enable`/`disable` call
    /// through the manager runs at CPL 0 on the named CPU,
    /// with the HSAVE page exclusively owned, pinned and
    /// identity-mapped writable while SVM is enabled there,
    /// and no guest executing on that CPU at disable.
    pub unsafe fn new() -> Self {
        Self { _sealed: () }
    }
}

impl SvmCpuOps for HardwareSvmOps {
    type State = SvmEnableState;

    fn enable(&mut self, _cpu: u32, hsave_pa: u64) -> Result<Self::State, EnableError> {
        // SAFETY: constructor contract — CPL 0 on this CPU,
        // HSAVE page owned/pinned/mapped for the residency.
        // The arch layer re-probes caps, refuses an
        // already-set SVME, and rolls back a vetoed write.
        unsafe { enable_svm_on_this_cpu(hsave_pa) }
    }

    fn disable(&mut self, _cpu: u32, state: &mut Self::State) {
        // SAFETY: constructor contract — same CPU as the
        // matching enable, no guest running there.
        unsafe { disable_svm_on_this_cpu(state) }
    }
}

/// Per-CPU HSAVE page source, injected: the bridge's page
/// allocator in production (one pinned, zeroed 4 KiB page
/// per enabled CPU), a script in fixtures. Allocation is
/// lazy — first acquire on a CPU — and the page is freed
/// on disable, so an idle host holds no HSAVE pages.
pub trait HsaveAllocator: core::fmt::Debug {
    /// Allocate the HSAVE page for `cpu`; returns its
    /// physical address, or `None` on exhaustion.
    fn alloc_hsave(&mut self, cpu: u32) -> Option<u64>;
    /// Free a page previously returned for `cpu`. Called
    /// only after SVM is disabled there (or enable failed),
    /// so the CPU can no longer write host state into it.
    fn free_hsave(&mut self, cpu: u32, hsave_pa: u64);
}

#[derive(Debug)]
struct CpuRecord<S> {
    cpu: u32,
    /// Live HSAVE page while enabled; `None` when disabled
    /// (freed) — never a stale address presented as live.
    hsave_pa: Option<u64>,
    state: Option<S>,
    users: u32,
    /// Recorded offline by hotplug: acquires refuse, and a
    /// still-enabled CPU disables when users drain to zero.
    offline: bool,
    enables: u64,
    disables: u64,
    last_disable: Option<SvmDisableReason>,
    last_error: Option<EnableError>,
}

impl<S> CpuRecord<S> {
    fn new(cpu: u32) -> Self {
        Self {
            cpu,
            hsave_pa: None,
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

/// Point-in-time view of one CPU's record, for fixtures,
/// diagnostics and the bridge's hotplug bookkeeping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SvmCpuSnapshot {
    pub cpu: u32,
    pub enabled: bool,
    pub users: u32,
    /// Live HSAVE physical address; `None` when disabled.
    pub hsave_pa: Option<u64>,
    pub offline: bool,
    pub enables: u64,
    pub disables: u64,
    pub last_disable: Option<SvmDisableReason>,
    pub last_error: Option<EnableError>,
}

/// The per-CPU SVM enablement manager. One per host,
/// owned by the bridge; records are created lazily on
/// first acquire/online/offline mention of a CPU and
/// retained after disable (the teardown/hotplug record).
#[derive(Debug)]
pub struct SvmCpuEnablement<O: SvmCpuOps, A: HsaveAllocator> {
    ops: O,
    alloc: A,
    cpus: Vec<CpuRecord<O::State>>,
}

impl<O: SvmCpuOps, A: HsaveAllocator> SvmCpuEnablement<O, A> {
    /// Empty manager: no records, no HSAVE pages, no MSR
    /// writes. SVM turns on at first vCPU residency only.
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

    pub fn snapshot(&self, cpu: u32) -> Option<SvmCpuSnapshot> {
        self.cpus
            .iter()
            .find(|r| r.cpu == cpu)
            .map(|r| SvmCpuSnapshot {
                cpu: r.cpu,
                enabled: r.enabled(),
                users: r.users,
                hsave_pa: r.hsave_pa,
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

    /// Acquire an SVM residency on `cpu` for a vCPU about
    /// to run there. First residency enables SVM (HSAVE
    /// alloc + arch sequence); later residencies only bump
    /// the user count — no second HSAVE, no re-enable.
    ///
    /// Refuses honestly, allocating nothing, when `caps`
    /// say SVM is absent, firmware-disabled-and-locked
    /// (`VM_CR.SVMDIS` + `SVM_LOCK`), or already enabled by
    /// someone else (`EFER.SVME` set — their HSAVE area is
    /// not ours to replace). `SVMDIS` set but unlocked is
    /// not a refusal: the arch sequence clears it, as
    /// Linux does. A failed enable frees the HSAVE page
    /// and leaves the record disabled with `last_error`
    /// set, so a retry starts clean.
    pub fn acquire_for_vcpu_run(&mut self, cpu: u32, caps: &SvmCaps) -> Result<(), SvmCpuError> {
        // Already enabled: pure refcount, caps not
        // re-litigated (the CPU proved enableable).
        if let Some(r) = self.cpus.iter_mut().find(|r| r.cpu == cpu) {
            if r.offline {
                return Err(SvmCpuError::CpuOffline(cpu));
            }
            if r.enabled() {
                r.users = r
                    .users
                    .checked_add(1)
                    .ok_or(SvmCpuError::UsersOverflow(cpu))?;
                return Ok(());
            }
        }
        // Validate before allocating: plan_enable is the
        // arch decision procedure; a placeholder aligned
        // address exercises every caps refusal without
        // touching the allocator. AlreadyEnabled is not in
        // the plan (it is an executor refusal), so check
        // the caps bit here to keep the no-alloc promise.
        if caps.efer_svme && caps.supported {
            let r = self.record_mut(cpu);
            r.last_error = Some(EnableError::AlreadyEnabled);
            return Err(SvmCpuError::Enable(EnableError::AlreadyEnabled));
        }
        if let Err(e) = plan_enable(caps, Some(0x1000)) {
            let r = self.record_mut(cpu);
            r.last_error = Some(e);
            return Err(SvmCpuError::Enable(e));
        }
        let Some(hsave_pa) = self.alloc.alloc_hsave(cpu) else {
            let r = self.record_mut(cpu);
            r.last_error = Some(EnableError::HsaveMissing);
            return Err(SvmCpuError::Enable(EnableError::HsaveMissing));
        };
        // Re-validate the real address (alignment) through
        // the same arch procedure before any MSR write.
        if let Err(e) = plan_enable(caps, Some(hsave_pa)) {
            self.alloc.free_hsave(cpu, hsave_pa);
            let r = self.record_mut(cpu);
            r.last_error = Some(e);
            return Err(SvmCpuError::Enable(e));
        }
        match self.ops.enable(cpu, hsave_pa) {
            Ok(state) => {
                let r = self.record_mut(cpu);
                r.hsave_pa = Some(hsave_pa);
                r.state = Some(state);
                r.users = 1;
                r.enables += 1;
                r.last_error = None;
                Ok(())
            }
            Err(e) => {
                self.alloc.free_hsave(cpu, hsave_pa);
                let r = self.record_mut(cpu);
                r.last_error = Some(e);
                Err(SvmCpuError::Enable(e))
            }
        }
    }

    /// Release one residency on `cpu`. Returns `true` when
    /// that was the last user and SVM was disabled (HSAVE
    /// freed, reason recorded — `HotplugOffline` if the CPU
    /// is draining for hotplug, else `LastRelease`).
    pub fn release(&mut self, cpu: u32) -> Result<bool, SvmCpuError> {
        let Some(i) = self.cpus.iter().position(|r| r.cpu == cpu) else {
            return Err(SvmCpuError::NotEnabled(cpu));
        };
        if !self.cpus[i].enabled() || self.cpus[i].users == 0 {
            return Err(SvmCpuError::NotEnabled(cpu));
        }
        self.cpus[i].users -= 1;
        if self.cpus[i].users > 0 {
            return Ok(false);
        }
        let reason = if self.cpus[i].offline {
            SvmDisableReason::HotplugOffline
        } else {
            SvmDisableReason::LastRelease
        };
        self.disable_at(i, reason);
        Ok(true)
    }

    fn disable_at(&mut self, i: usize, reason: SvmDisableReason) {
        let cpu = self.cpus[i].cpu;
        if let Some(mut state) = self.cpus[i].state.take() {
            self.ops.disable(cpu, &mut state);
        }
        if let Some(pa) = self.cpus[i].hsave_pa.take() {
            self.alloc.free_hsave(cpu, pa);
        }
        let r = &mut self.cpus[i];
        r.users = 0;
        r.disables += 1;
        r.last_disable = Some(reason);
    }

    /// Record `cpu` offline (hotplug). New acquires refuse
    /// from here on. If SVM is enabled with residencies
    /// held, it stays enabled until they drain — yanking
    /// `EFER.SVME`/HSAVE under a loaded vCPU is never the
    /// hotplug path; the bridge migrates vCPUs off, their
    /// releases drain the count, and the last one disables
    /// with reason `HotplugOffline`. Returns whether SVM
    /// is still enabled on the CPU after this call.
    pub fn cpu_offline(&mut self, cpu: u32) -> bool {
        let r = self.record_mut(cpu);
        r.offline = true;
        // Enabled implies users >= 1 by construction, so an
        // enabled CPU always drains via release/teardown.
        r.enabled()
    }

    /// Record `cpu` online again. No eager enable: SVM
    /// turns back on at the next vCPU residency, HSAVE
    /// re-allocated then.
    pub fn cpu_online(&mut self, cpu: u32) {
        self.record_mut(cpu).offline = false;
    }

    /// Host/VM teardown: disable SVM on every enabled CPU
    /// and free every HSAVE page, returning how many CPUs
    /// were disabled. Records (with reason `Teardown`)
    /// remain for inspection; a later acquire re-enables
    /// from clean state.
    ///
    /// Caller contract: every vCPU has stopped and none
    /// will enter on these CPUs — this forces the user
    /// counts to zero rather than draining them.
    pub fn teardown_all(&mut self) -> usize {
        let mut disabled = 0;
        for i in 0..self.cpus.len() {
            if self.cpus[i].enabled() {
                self.disable_at(i, SvmDisableReason::Teardown);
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
        fail_next: Option<EnableError>,
    }

    impl SvmCpuOps for FakeOps {
        type State = u64; // the HSAVE pa, as undo token

        fn enable(&mut self, cpu: u32, hsave_pa: u64) -> Result<u64, EnableError> {
            if let Some(e) = self.fail_next.take() {
                return Err(e);
            }
            self.enables.push((cpu, hsave_pa));
            Ok(hsave_pa)
        }

        fn disable(&mut self, cpu: u32, _state: &mut u64) {
            self.disables.push(cpu);
        }
    }

    #[derive(Debug)]
    struct FakeAlloc {
        next: u64,
        live: Vec<(u32, u64)>,
        exhausted: bool,
        misalign: bool,
    }

    impl Default for FakeAlloc {
        fn default() -> Self {
            Self {
                next: 0x10_0000,
                live: Vec::new(),
                exhausted: false,
                misalign: false,
            }
        }
    }

    impl HsaveAllocator for FakeAlloc {
        fn alloc_hsave(&mut self, cpu: u32) -> Option<u64> {
            if self.exhausted {
                return None;
            }
            let pa = if self.misalign {
                self.next + 0x800
            } else {
                self.next
            };
            self.next += 0x1000;
            self.live.push((cpu, pa));
            Some(pa)
        }

        fn free_hsave(&mut self, cpu: u32, hsave_pa: u64) {
            let i = self
                .live
                .iter()
                .position(|&x| x == (cpu, hsave_pa))
                .expect("free of a live HSAVE page");
            self.live.remove(i);
        }
    }

    fn caps() -> SvmCaps {
        SvmCaps {
            supported: true,
            np: true,
            n_asids: 64,
            ..SvmCaps::default()
        }
    }

    fn manager() -> SvmCpuEnablement<FakeOps, FakeAlloc> {
        SvmCpuEnablement::new(FakeOps::default(), FakeAlloc::default())
    }

    #[test]
    fn lazy_first_run_enables_once_refcounted() {
        let mut m = manager();
        // Nothing at construction: no record, no page.
        assert_eq!(m.record_count(), 0);
        assert_eq!(m.enabled_count(), 0);

        m.acquire_for_vcpu_run(2, &caps()).unwrap();
        let s = m.snapshot(2).unwrap();
        assert!(s.enabled && s.users == 1 && s.enables == 1);
        assert_eq!(s.hsave_pa, Some(0x10_0000));
        assert_eq!(m.ops.enables, vec![(2, 0x10_0000)]);

        // Second residency on the same CPU: refcount only,
        // same HSAVE, no second enable.
        m.acquire_for_vcpu_run(2, &caps()).unwrap();
        let s = m.snapshot(2).unwrap();
        assert_eq!(s.users, 2);
        assert_eq!(s.hsave_pa, Some(0x10_0000));
        assert_eq!(m.ops.enables.len(), 1);
        assert_eq!(m.alloc.live.len(), 1);

        // A different CPU gets its own HSAVE page.
        m.acquire_for_vcpu_run(3, &caps()).unwrap();
        assert_eq!(m.snapshot(3).unwrap().hsave_pa, Some(0x10_1000));
        assert_eq!(m.enabled_count(), 2);

        // Release down: disable only at the last user.
        assert_eq!(m.release(2), Ok(false));
        assert!(m.snapshot(2).unwrap().enabled);
        assert_eq!(m.release(2), Ok(true));
        let s = m.snapshot(2).unwrap();
        assert!(!s.enabled && s.users == 0 && s.hsave_pa.is_none());
        assert_eq!(s.disables, 1);
        assert_eq!(s.last_disable, Some(SvmDisableReason::LastRelease));
        assert_eq!(m.ops.disables, vec![2]);
        // HSAVE freed; CPU 3's page untouched.
        assert_eq!(m.alloc.live, vec![(3, 0x10_1000)]);
        // Double release is an honest error, not a no-op.
        assert_eq!(m.release(2), Err(SvmCpuError::NotEnabled(2)));
        assert_eq!(m.release(9), Err(SvmCpuError::NotEnabled(9)));
    }

    #[test]
    fn honest_refusals_allocate_nothing() {
        let mut m = manager();

        // No SVM.
        let e = m.acquire_for_vcpu_run(0, &SvmCaps::default());
        assert_eq!(e, Err(SvmCpuError::Enable(EnableError::NotSupported)));
        assert_eq!(e.unwrap_err().errno(), Errno::Enodev);

        // SVMDIS + SVM_LOCK: firmware veto.
        let mut c = caps();
        c.disabled = true;
        c.locked = true;
        let e = m.acquire_for_vcpu_run(0, &c);
        assert_eq!(e, Err(SvmCpuError::Enable(EnableError::DisabledAndLocked)));
        assert_eq!(e.unwrap_err().errno(), Errno::Eperm);

        // SVME already set: not ours to steal.
        let mut c = caps();
        c.efer_svme = true;
        let e = m.acquire_for_vcpu_run(0, &c);
        assert_eq!(e, Err(SvmCpuError::Enable(EnableError::AlreadyEnabled)));
        assert_eq!(e.unwrap_err().errno(), Errno::Eperm);

        // No allocation, no enable attempt, record disabled
        // with the last error retained.
        assert!(m.alloc.live.is_empty());
        assert!(m.ops.enables.is_empty());
        let s = m.snapshot(0).unwrap();
        assert!(!s.enabled && s.enables == 0);
        assert_eq!(s.last_error, Some(EnableError::AlreadyEnabled));

        // SVMDIS set but unlocked is NOT a refusal: the
        // arch sequence clears it (Linux parity).
        let mut c = caps();
        c.disabled = true;
        m.acquire_for_vcpu_run(0, &c).unwrap();
        assert!(m.snapshot(0).unwrap().enabled);
        assert_eq!(m.snapshot(0).unwrap().last_error, None);
    }

    #[test]
    fn hsave_failure_and_enable_failure_roll_back() {
        let mut m = manager();

        // Allocator exhaustion.
        m.alloc.exhausted = true;
        let e = m.acquire_for_vcpu_run(1, &caps());
        assert_eq!(e, Err(SvmCpuError::Enable(EnableError::HsaveMissing)));
        assert_eq!(e.unwrap_err().errno(), Errno::Enomem);
        m.alloc.exhausted = false;

        // Misaligned HSAVE: refused before enable, freed.
        m.alloc.misalign = true;
        let e = m.acquire_for_vcpu_run(1, &caps());
        assert!(matches!(
            e,
            Err(SvmCpuError::Enable(EnableError::HsaveMisaligned(_)))
        ));
        assert!(m.alloc.live.is_empty());
        assert!(m.ops.enables.is_empty());
        m.alloc.misalign = false;

        // Hardware enable failure (SVME did not stick):
        // page freed, record disabled, retry succeeds.
        m.ops.fail_next = Some(EnableError::SvmeNotSet);
        let e = m.acquire_for_vcpu_run(1, &caps());
        assert_eq!(e, Err(SvmCpuError::Enable(EnableError::SvmeNotSet)));
        assert_eq!(e.unwrap_err().errno(), Errno::Eio);
        assert!(m.alloc.live.is_empty());
        assert!(!m.snapshot(1).unwrap().enabled);
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        assert!(m.snapshot(1).unwrap().enabled);
    }

    #[test]
    fn hotplug_offline_drains_then_disables() {
        let mut m = manager();
        m.acquire_for_vcpu_run(4, &caps()).unwrap();
        m.acquire_for_vcpu_run(4, &caps()).unwrap();

        // Offline with residencies held: still enabled,
        // new acquires refuse.
        assert!(m.cpu_offline(4));
        assert_eq!(
            m.acquire_for_vcpu_run(4, &caps()),
            Err(SvmCpuError::CpuOffline(4))
        );
        // Drain: disable at the last release, hotplug reason.
        assert_eq!(m.release(4), Ok(false));
        assert!(m.snapshot(4).unwrap().enabled);
        assert_eq!(m.release(4), Ok(true));
        let s = m.snapshot(4).unwrap();
        assert!(!s.enabled && s.offline && s.hsave_pa.is_none());
        assert_eq!(s.last_disable, Some(SvmDisableReason::HotplugOffline));
        assert!(m.alloc.live.is_empty());

        // Back online: no eager enable; next residency
        // re-enables with a fresh HSAVE page.
        m.cpu_online(4);
        assert!(!m.snapshot(4).unwrap().enabled);
        m.acquire_for_vcpu_run(4, &caps()).unwrap();
        let s = m.snapshot(4).unwrap();
        assert!(s.enabled && s.enables == 2 && s.disables == 1);

        // Offline for a never-enabled CPU records state and
        // refuses acquires until online.
        assert!(!m.cpu_offline(7));
        assert_eq!(
            m.acquire_for_vcpu_run(7, &caps()),
            Err(SvmCpuError::CpuOffline(7))
        );
        m.cpu_online(7);
        m.acquire_for_vcpu_run(7, &caps()).unwrap();
        assert!(m.snapshot(7).unwrap().enabled);
    }

    #[test]
    fn teardown_all_disables_every_cpu_and_reacquire_works() {
        let mut m = manager();
        m.acquire_for_vcpu_run(0, &caps()).unwrap();
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        assert_eq!(m.teardown_all(), 2);
        assert_eq!(m.enabled_count(), 0);
        assert!(m.alloc.live.is_empty());
        for cpu in [0, 1] {
            let s = m.snapshot(cpu).unwrap();
            assert!(!s.enabled && s.users == 0 && s.hsave_pa.is_none());
            assert_eq!(s.last_disable, Some(SvmDisableReason::Teardown));
        }
        // Idempotent, and records survive for inspection.
        assert_eq!(m.teardown_all(), 0);
        assert_eq!(m.record_count(), 2);
        // Re-acquire after teardown is a clean enable.
        m.acquire_for_vcpu_run(1, &caps()).unwrap();
        assert!(m.snapshot(1).unwrap().enabled);
        assert_eq!(m.snapshot(1).unwrap().enables, 2);
    }
}

/// SVM VMCB clean-bits decision (#3542; AMD APM Vol.2 §15.5.1
/// VMCB clean bits + Linux `svm_vcpu_run` vmcb sync): clean bits tell
/// hardware which VMCB fields are unchanged since the last VMRUN, so
/// it can skip reloading them. Claiming a field clean after changing
/// it runs the guest with stale state; the decision tracks dirty
/// fields and produces the exact clean mask.
pub const VMCB_CLEAN_INTERCEPTS: u32 = 1 << 0;
pub const VMCB_CLEAN_IOPM: u32 = 1 << 1;
pub const VMCB_CLEAN_ASID: u32 = 1 << 2;
pub const VMCB_CLEAN_TPR: u32 = 1 << 3;
pub const VMCB_CLEAN_NP: u32 = 1 << 4;
pub const VMCB_CLEAN_CR: u32 = 1 << 5;
pub const VMCB_CLEAN_DR: u32 = 1 << 6;
pub const VMCB_CLEAN_DT: u32 = 1 << 7;
pub const VMCB_CLEAN_SEG: u32 = 1 << 8;
pub const VMCB_CLEAN_CR2: u32 = 1 << 9;
pub const VMCB_CLEAN_LBR: u32 = 1 << 10;
pub const VMCB_CLEAN_AVIC: u32 = 1 << 11;
pub const VMCB_CLEAN_CET: u32 = 1 << 12;

pub const VMCB_CLEAN_ALL: u32 = (1 << 13) - 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmcbDirty {
    pub intercepts: bool,
    pub iopm: bool,
    pub asid: bool,
    pub tpr: bool,
    pub nested_paging: bool,
    pub cr: bool,
    pub dr: bool,
    pub descriptor_tables: bool,
    pub segments: bool,
    pub cr2: bool,
    pub lbr: bool,
    pub avic: bool,
    pub cet: bool,
}

/// Clean mask to write into the VMCB: a bit is set only when the
/// field group is unchanged *and* the CPU supports VMCB clean bits
/// (Fn8000_000A EDX bit 5). Without support the mask must be 0.
pub fn vmcb_clean_mask(dirty: VmcbDirty, clean_bits_supported: bool) -> u32 {
    if !clean_bits_supported {
        return 0;
    }
    let mut mask = VMCB_CLEAN_ALL;
    let clear = |mask: &mut u32, is_dirty: bool, bit: u32| {
        if is_dirty {
            *mask &= !bit;
        }
    };
    clear(&mut mask, dirty.intercepts, VMCB_CLEAN_INTERCEPTS);
    clear(&mut mask, dirty.iopm, VMCB_CLEAN_IOPM);
    clear(&mut mask, dirty.asid, VMCB_CLEAN_ASID);
    clear(&mut mask, dirty.tpr, VMCB_CLEAN_TPR);
    clear(&mut mask, dirty.nested_paging, VMCB_CLEAN_NP);
    clear(&mut mask, dirty.cr, VMCB_CLEAN_CR);
    clear(&mut mask, dirty.dr, VMCB_CLEAN_DR);
    clear(&mut mask, dirty.descriptor_tables, VMCB_CLEAN_DT);
    clear(&mut mask, dirty.segments, VMCB_CLEAN_SEG);
    clear(&mut mask, dirty.cr2, VMCB_CLEAN_CR2);
    clear(&mut mask, dirty.lbr, VMCB_CLEAN_LBR);
    clear(&mut mask, dirty.avic, VMCB_CLEAN_AVIC);
    clear(&mut mask, dirty.cet, VMCB_CLEAN_CET);
    mask
}

/// First VMRUN after VMCB creation: nothing is clean, because
/// hardware has never seen this VMCB. Migration restore is the same.
pub const fn vmcb_first_run_clean_mask() -> u32 {
    0
}

/// TLB control values for VMRUN (APM §15.5): do nothing, flush all,
/// flush this ASID, flush this ASID's guest mappings. A recycled
/// ASID needs at least flush-by-ASID (the merged ASID policy slice
/// decides which; this is the encoding).
pub const SVM_TLB_CTL_NONE: u32 = 0;
pub const SVM_TLB_CTL_FLUSH_ALL: u32 = 1;
pub const SVM_TLB_CTL_FLUSH_ASID: u32 = 3;
pub const SVM_TLB_CTL_FLUSH_ASID_GUEST: u32 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvmTlbFlush {
    None,
    All,
    ByAsid,
    ByAsidGuest,
}

pub const fn svm_tlb_ctl(flush: SvmTlbFlush) -> u32 {
    match flush {
        SvmTlbFlush::None => SVM_TLB_CTL_NONE,
        SvmTlbFlush::All => SVM_TLB_CTL_FLUSH_ALL,
        SvmTlbFlush::ByAsid => SVM_TLB_CTL_FLUSH_ASID,
        SvmTlbFlush::ByAsidGuest => SVM_TLB_CTL_FLUSH_ASID_GUEST,
    }
}

/// ASID validity: ASID 0 is the host; guest ASIDs are
/// 1..=max_asid (Fn8000_000A EBX). Assigning 0 to a guest would run
/// it in the host TLB namespace.
pub const fn svm_asid_valid(asid: u32, max_asid: u32) -> bool {
    asid >= 1 && asid <= max_asid
}

/// VMCB save-area segment validity for entry: selector, attrib,
/// limit, base per segment; a null CS or a non-present CS fails
/// VMRUN with VMEXIT_INVALID. The check names the failing segment.
#[derive(Clone, Copy, Debug, Default)]
pub struct SvmSegment {
    pub selector: u16,
    pub attrib: u16,
    pub limit: u32,
    pub base: u64,
}

pub const SVM_SEG_ATTRIB_PRESENT: u16 = 1 << 7;
pub const SVM_SEG_ATTRIB_LONG: u16 = 1 << 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvmEntrySegmentVerdict {
    Admit,
    RefuseCsNotPresent,
    RefuseCsNull,
}

pub fn svm_entry_cs_verdict(cs: SvmSegment) -> SvmEntrySegmentVerdict {
    if cs.selector == 0 {
        SvmEntrySegmentVerdict::RefuseCsNull
    } else if cs.attrib & SVM_SEG_ATTRIB_PRESENT == 0 {
        SvmEntrySegmentVerdict::RefuseCsNotPresent
    } else {
        SvmEntrySegmentVerdict::Admit
    }
}

#[cfg(test)]
mod wave3_svm_vmcb_clean_tests {
    use super::*;

    #[test]
    fn clean_mask_tracks_dirty() {
        let clean = vmcb_clean_mask(VmcbDirty::default(), true);
        assert_eq!(clean, VMCB_CLEAN_ALL);
        let dirty = VmcbDirty {
            cr: true,
            segments: true,
            ..Default::default()
        };
        let mask = vmcb_clean_mask(dirty, true);
        assert_eq!(mask & VMCB_CLEAN_CR, 0);
        assert_eq!(mask & VMCB_CLEAN_SEG, 0);
        assert_ne!(mask & VMCB_CLEAN_ASID, 0);
        // No hardware support: mask is always 0.
        assert_eq!(vmcb_clean_mask(VmcbDirty::default(), false), 0);
        assert_eq!(vmcb_first_run_clean_mask(), 0);
    }

    #[test]
    fn tlb_ctl_and_asid() {
        assert_eq!(svm_tlb_ctl(SvmTlbFlush::ByAsid), 3);
        assert!(svm_asid_valid(1, 256));
        assert!(!svm_asid_valid(0, 256));
        assert!(!svm_asid_valid(257, 256));
    }

    #[test]
    fn cs_entry_verdict() {
        let cs = SvmSegment {
            selector: 0x10,
            attrib: SVM_SEG_ATTRIB_PRESENT | SVM_SEG_ATTRIB_LONG,
            limit: 0xFFFF_FFFF,
            base: 0,
        };
        assert_eq!(svm_entry_cs_verdict(cs), SvmEntrySegmentVerdict::Admit);
        assert_eq!(
            svm_entry_cs_verdict(SvmSegment::default()),
            SvmEntrySegmentVerdict::RefuseCsNull
        );
    }
}

/// SVM entry speculation/preemption decision (#3542): the controls a
/// VMRUN entry must apply, decided from host capability facts already
/// decoded in-tree (V_SPEC_CTRL swap, PRED_CMD/IBPB on exit, PAUSE
/// filter). No control is claimed the host cannot perform: without
/// V_SPEC_CTRL the guest SPEC_CTRL is not swapped and entry is refused
/// for a guest that programmed IBRS/STIBP/SSBD, rather than running it
/// with host speculation settings. Preemption bound: a run slice is
/// bounded so a spinning guest cannot hold a CPU past the slice; the
/// bound is a decision input, the timer is the scheduler's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SvmEntryControls {
    pub v_spec_ctrl: bool,
    pub ibpb_on_exit: bool,
    pub pause_filter: bool,
    /// Max guest run slice before a forced exit, ns; 0 = unbounded
    /// (refused for untrusted guests by the verdict below).
    pub run_slice_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvmEntryVerdict {
    Admit {
        swap_spec_ctrl: bool,
        ibpb_after_exit: bool,
    },
    RefuseSpecCtrlUnswappable,
    RefuseUnboundedRun,
}

pub fn svm_entry_verdict(
    controls: SvmEntryControls,
    guest_spec_ctrl: u64,
    untrusted: bool,
) -> SvmEntryVerdict {
    // SPEC_CTRL IBRS/STIBP/SSBD are bits 0..=2 (vcpu.rs allowlist).
    if guest_spec_ctrl & 0b111 != 0 && !controls.v_spec_ctrl {
        return SvmEntryVerdict::RefuseSpecCtrlUnswappable;
    }
    if untrusted && controls.run_slice_ns == 0 {
        return SvmEntryVerdict::RefuseUnboundedRun;
    }
    SvmEntryVerdict::Admit {
        swap_spec_ctrl: controls.v_spec_ctrl,
        ibpb_after_exit: controls.ibpb_on_exit,
    }
}

/// Word-5 feature-intercept gate (#3542): an intercept the host has
/// not decoded a handler for must not be enabled, and a feature the
/// guest can observe must be intercepted or honestly absent from
/// guest CPUID. `decoded`/`guest_visible` are bit masks over the
/// caller's feature numbering; the verdict names the offending bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureInterceptVerdict {
    Admit,
    RefuseUndecodedEnabled(u64),
    RefuseVisibleUnintercepted(u64),
}

pub const fn feature_intercept_verdict(
    enabled: u64,
    decoded: u64,
    guest_visible: u64,
) -> FeatureInterceptVerdict {
    let undecoded = enabled & !decoded;
    if undecoded != 0 {
        return FeatureInterceptVerdict::RefuseUndecodedEnabled(undecoded);
    }
    let visible = guest_visible & !enabled;
    if visible != 0 {
        return FeatureInterceptVerdict::RefuseVisibleUnintercepted(visible);
    }
    FeatureInterceptVerdict::Admit
}

#[cfg(test)]
mod lane8_svm_tests {
    use super::*;
    #[test]
    fn entry_controls_matrix() {
        let full = SvmEntryControls {
            v_spec_ctrl: true,
            ibpb_on_exit: true,
            pause_filter: true,
            run_slice_ns: 10_000_000,
        };
        assert_eq!(
            svm_entry_verdict(full, 0b101, true),
            SvmEntryVerdict::Admit {
                swap_spec_ctrl: true,
                ibpb_after_exit: true
            }
        );
        let no_swap = SvmEntryControls {
            v_spec_ctrl: false,
            ..full
        };
        assert_eq!(
            svm_entry_verdict(no_swap, 1, false),
            SvmEntryVerdict::RefuseSpecCtrlUnswappable
        );
        assert!(matches!(
            svm_entry_verdict(no_swap, 0, false),
            SvmEntryVerdict::Admit { .. }
        ));
        let unbounded = SvmEntryControls {
            run_slice_ns: 0,
            ..full
        };
        assert_eq!(
            svm_entry_verdict(unbounded, 0, true),
            SvmEntryVerdict::RefuseUnboundedRun
        );
        assert!(matches!(
            svm_entry_verdict(unbounded, 0, false),
            SvmEntryVerdict::Admit { .. }
        ));
    }
    #[test]
    fn feature_intercept_gate() {
        assert_eq!(
            feature_intercept_verdict(0b101, 0b111, 0b101),
            FeatureInterceptVerdict::Admit
        );
        assert_eq!(
            feature_intercept_verdict(0b1000, 0b111, 0),
            FeatureInterceptVerdict::RefuseUndecodedEnabled(0b1000)
        );
        assert_eq!(
            feature_intercept_verdict(0b001, 0b111, 0b101),
            FeatureInterceptVerdict::RefuseVisibleUnintercepted(0b100)
        );
    }
}

/// ASID allocation with generation flush-on-wrap (#3542):
/// ASIDs are handed out monotonically within a generation;
/// wrapping forces a full TLB flush decision before reuse, so
/// a recycled ASID never aliases a live translation. AVIC is
/// claimed only with AVIC delivery wired -- the capability
/// decode alone never advertises it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidAllocator {
    pub max_asid: u32,
    next: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsidAlloc {
    /// ASID ready to use.
    Ready(u32),
    /// Wrapped: flush all ASID translations, then use this.
    FlushThenUse(u32),
    /// No ASIDs on this CPU (max 0): refuse entry.
    Unavailable,
}

impl AsidAllocator {
    pub const fn new(max_asid: u32) -> Self {
        Self {
            max_asid,
            next: 1,
            generation: 0,
        }
    }
    pub fn alloc(&mut self) -> AsidAlloc {
        if self.max_asid == 0 {
            return AsidAlloc::Unavailable;
        }
        if self.next > self.max_asid {
            self.next = 1;
            self.generation = self.generation.wrapping_add(1);
            let asid = self.next;
            self.next += 1;
            return AsidAlloc::FlushThenUse(asid);
        }
        let asid = self.next;
        self.next += 1;
        AsidAlloc::Ready(asid)
    }
}

pub const fn avic_claimable(cap_decoded: bool, delivery_wired: bool) -> bool {
    cap_decoded && delivery_wired
}

#[cfg(test)]
mod asid_tests {
    use super::*;
    #[test]
    fn wrap_flushes_before_reuse() {
        let mut a = AsidAllocator::new(2);
        assert_eq!(a.alloc(), AsidAlloc::Ready(1));
        assert_eq!(a.alloc(), AsidAlloc::Ready(2));
        assert_eq!(a.alloc(), AsidAlloc::FlushThenUse(1));
        assert_eq!(a.generation, 1);
        assert_eq!(AsidAllocator::new(0).alloc(), AsidAlloc::Unavailable);
        assert!(!avic_claimable(true, false));
        assert!(avic_claimable(true, true));
    }
}
