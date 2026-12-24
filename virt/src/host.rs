// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/kvm` chardev model: fd hierarchy and ioctl dispatch.
//!
//! Three fd kinds, as in Linux: the system fd (open of
//! `/dev/kvm`), VM fds (`KVM_CREATE_VM`) and vCPU fds
//! (`KVM_CREATE_VCPU`). An ioctl on the wrong kind is `EINVAL`;
//! an unknown KVM ioctl is `EINVAL`, matching Linux
//! `kvm_dev_ioctl`/`kvm_vm_ioctl`/`kvm_vcpu_ioctl` defaults
//! (a non-KVM type byte is not ours and stays `ENOTTY`); a
//! known ioctl whose backend does not exist yet is `ENOSYS`.
//! Nothing returns success for work that did not happen.
//!
//! Open is capability-gated (programme decision D5, lane lean):
//! the caller must present a [`KvmAccess`] token the security
//! layer minted. There is no world-rw fallback. If Daniel
//! decides D5 the other way, the gate is this one check.
//!
//! This layer is transport-free: dispatch takes the ioctl
//! number, the scalar argument and an optional byte buffer
//! standing in for the user pointer. The devfs/chardev bridge
//! (copy_from_user, fd allocation, mmap of the run area) wires
//! it to real syscalls in a follow-up; keeping dispatch pure is
//! what makes the ABI fixture-testable without a booted kernel.
//!
//! Locking granularity (seam 2/5, tracker #3436): dispatch is
//! split so the bridge never needs one lock for the whole
//! host. System-fd queries are stateless
//! ([`KvmHost::dispatch_system_query`]), VM creation is the
//! registry's job, and every VM/vCPU ioctl dispatches on a
//! single [`Vm`] ([`Vm::dispatch`] / [`Vm::dispatch_vcpu`])
//! under that VM's own lock in the bridge. [`KvmHost`] remains
//! the single-threaded composition fixtures drive; the wired
//! bridge (`filesystem/src/devfs_kvm.rs`) holds only a brief
//! registry lock for lookup/create/destroy and a per-VM lock
//! for dispatch, so one VM's `KVM_RUN` cannot serialize
//! another VM's ioctls behind it.

use alloc::vec::Vec;

use crate::abi::*;
use crate::clock::VmClock;
use crate::irq::{validate_vector, IrqState, MsiDelivery, MsiDest, PendingIrq, RoutingEntry};
use crate::memslot::{Memslot, MemslotRegistry, NoPinValidator, PinValidator, MAX_MEMSLOTS};
#[cfg(target_arch = "x86_64")]
use crate::vcpu::supported_cpuid_entries;
use crate::vcpu::{
    filter_cpuid, ExitReason, NoBackend, Regs, Sregs, Vcpu, VcpuBackend, MAX_CPUID_ENTRIES,
    VCPU_MMAP_SIZE,
};

/// NARF vCPU limit, advertised via `KVM_CAP_NR_VCPUS` /
/// `KVM_CAP_MAX_VCPUS`. Honest and bounded; SMP bring-up does
/// not need more, and the limit can rise without ABI breakage.
pub const MAX_VCPUS: u32 = 128;

/// PV hypercalls serviced in-kernel before `KVM_RUN` answers
/// [`KVM_RUN_AGAIN`] (#4171): bounds how long a guest
/// hypercall loop holds the CPU and the VM's lock.
pub const MAX_PV_HYPERCALLS_PER_RUN: usize = 1024;

/// What [`Vm::dispatch_vcpu`] answers to a `KVM_RUN` that ended
/// for the host's own reasons (a host interrupt, a bound on the
/// work done at once) with nothing for the VMM to do. The caller
/// lets other tasks run and dispatches it again, unless a signal
/// waits for the thread; only then does the VMM see `EINTR`
/// (Linux `vcpu_run`, where a positive `vcpu_enter_guest` means
/// the same).
pub const KVM_RUN_AGAIN: i64 = 1;

/// Capability token for opening `/dev/kvm`. Minted by the
/// security layer for processes granted VM-host authority;
/// this crate only checks possession, it cannot mint one
/// outside tests (the constructor is crate-private in spirit —
/// the field is private and only `grant_for_test` /
/// the future security hookup construct it).
#[derive(Copy, Clone, Debug)]
pub struct KvmAccess {
    _sealed: (),
}

impl KvmAccess {
    /// Test/fixture constructor. Production construction is the
    /// security layer's job when the chardev bridge lands.
    pub fn grant_for_test() -> Self {
        Self { _sealed: () }
    }
}

/// The chardev itself. One per system; `open` is the gate.
#[derive(Debug, Default)]
pub struct KvmChardev {
    pub path: &'static str,
}

impl KvmChardev {
    pub fn new() -> Self {
        Self { path: "/dev/kvm" }
    }

    pub fn open(&self, access: Option<KvmAccess>) -> KvmResult<SystemFd> {
        match access {
            Some(_) => Ok(SystemFd { id: 0 }),
            None => Err(Errno::Eacces),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemFd {
    pub id: u32,
}

/// Which fd an ioctl arrived on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Fd {
    System,
    Vm(u32),
    Vcpu { vm: u32, vcpu: u32 },
}

/// One VM: memslots, vCPUs, irq state, clock.
#[derive(Debug)]
pub struct Vm {
    pub id: u32,
    pub memslots: MemslotRegistry,
    pub vcpus: Vec<Vcpu>,
    pub irq: IrqState,
    pub clock: VmClock,
    /// Host TSC frequency supplied by the platform layer;
    /// 0 = unknown, clock ioctls then report 0 rather than
    /// inventing a frequency.
    pub host_tsc_khz: u32,
}

impl Vm {
    /// Construct a VM for a registry to own. The id is the
    /// registry's allocation; ids are never reused, so a stale
    /// fd naming a destroyed VM keeps answering the
    /// unknown-VM `EINVAL`.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            memslots: MemslotRegistry::new(),
            vcpus: Vec::new(),
            irq: IrqState::new(),
            clock: VmClock::default(),
            host_tsc_khz: 0,
        }
    }

    pub fn vcpu_mut(&mut self, id: u32) -> Option<&mut Vcpu> {
        self.vcpus.iter_mut().find(|v| v.id == id)
    }

    /// Supply the platform TSC frequency (kHz; 0 =
    /// unknown). This is what lets pvclock production and
    /// `KVM_GET_CLOCK`'s host_tsc field run off the
    /// platform value instead of the backend's calibrated
    /// fallback; the bridge sets it at VM creation from
    /// the arch TSC calibration when one exists.
    pub fn set_host_tsc_khz(&mut self, khz: u32) {
        self.host_tsc_khz = khz;
    }

    /// Copy a vCPU's `kvm_run` area out to `dst` (truncated to
    /// the shorter length). The chardev bridge uses this to
    /// seed and refresh the frame-backed shared page a VMM
    /// mmaps; `false` when the VM/vCPU does not exist, so a
    /// stale fd answers `ENODEV` instead of mapping a page for
    /// a vCPU that is gone.
    pub fn copy_run_area_out(&mut self, vcpu_id: u32, dst: &mut [u8]) -> bool {
        let Some(vcpu) = self.vcpu_mut(vcpu_id) else {
            return false;
        };
        let n = dst.len().min(vcpu.run_area.len());
        dst[..n].copy_from_slice(&vcpu.run_area[..n]);
        true
    }

    /// Copy `src` into a vCPU's `kvm_run` area (truncated to
    /// the shorter length): the VMM-written fields
    /// (`immediate_exit`, `request_interrupt_window`, PIO data
    /// on an IO-in completion) from the shared page, taken in
    /// before `KVM_RUN` dispatch. `false` when the vCPU
    /// does not exist.
    pub fn copy_run_area_in(&mut self, vcpu_id: u32, src: &[u8]) -> bool {
        let Some(vcpu) = self.vcpu_mut(vcpu_id) else {
            return false;
        };
        let n = src.len().min(vcpu.run_area.len());
        vcpu.run_area[..n].copy_from_slice(&src[..n]);
        true
    }

    /// Destroy one vCPU, the `KVM_CREATE_VCPU` install-failure
    /// rollback. Returns whether it existed.
    pub fn destroy_vcpu(&mut self, vcpu_id: u32) -> bool {
        let before = self.vcpus.len();
        self.vcpus.retain(|v| v.id != vcpu_id);
        self.vcpus.len() != before
    }
}

impl Vm {
    /// Dispatch one VM-fd ioctl on this VM alone. The bridge
    /// calls this under the VM's own lock; no other VM's state
    /// is reachable from here, which is what makes the
    /// per-VM lock granularity sound. `KVM_CHECK_EXTENSION`
    /// is answered statelessly (the bridge may also answer it
    /// before lookup, preserving the unknown-VM behaviour).
    /// Memslot pinning is injected per dispatch via `pins`:
    /// the devfs bridge pre-pins the caller's pages and
    /// supplies the token; the honest [`NoPinValidator`]
    /// answers registration `ENOSYS`.
    pub fn dispatch(
        &mut self,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        pins: &dyn PinValidator,
    ) -> KvmResult<i64> {
        self.dispatch_at(cmd, arg, buf, pins, 0)
    }

    /// [`Self::dispatch`] with the host monotonic instant
    /// (ns) the ioctl ran at, for the clock ioctls:
    /// `KVM_GET_CLOCK` ticks from the SET/creation anchor
    /// instead of returning the frozen SET value. `now_ns`
    /// 0 means the caller supplied no time (fixtures); the
    /// clock then reads back exactly what was stored.
    pub fn dispatch_at(
        &mut self,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        pins: &dyn PinValidator,
        now_ns: u64,
    ) -> KvmResult<i64> {
        // CHECK_EXTENSION is valid on VM fds too.
        if cmd == KVM_CHECK_EXTENSION {
            return Ok(KvmHost::check_extension_for(arg as u32, Some(self.id)));
        }
        match cmd {
            KVM_CREATE_VCPU => {
                let id = arg as u32;
                if id >= MAX_VCPUS {
                    return Err(Errno::Einval);
                }
                if self.vcpus.iter().any(|v| v.id == id) {
                    return Err(Errno::Eexist);
                }
                self.vcpus.push(Vcpu::new(id));
                Ok(id as i64)
            }
            KVM_SET_USER_MEMORY_REGION => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_USERSPACE_MEMORY_REGION_SIZE {
                    return Err(Errno::Efault);
                }
                let region = Memslot {
                    slot: get_u32(buf, 0),
                    flags: get_u32(buf, 4),
                    guest_phys_addr: get_u64(buf, 8),
                    memory_size: get_u64(buf, 16),
                    userspace_addr: get_u64(buf, 24),
                };
                self.memslots.set(region, pins)?;
                Ok(0)
            }
            KVM_CREATE_IRQCHIP => {
                // Userspace irqchip is the P3a model; an
                // in-kernel irqchip is P3b. Honest ENOSYS, and
                // KVM_CAP_IRQCHIP answers 0 so a well-behaved
                // VMM never calls this.
                Err(Errno::Enosys)
            }
            KVM_GET_IRQCHIP | KVM_SET_IRQCHIP | KVM_GET_PIT | KVM_SET_PIT | KVM_GET_PIT2
            | KVM_SET_PIT2 | KVM_REINJECT_CONTROL => {
                // State of an in-kernel irqchip/PIT that does
                // not exist: ENXIO, as Linux answers when no
                // irqchip was created — not a zeroed state
                // image a VMM could mistake for a real chip,
                // and not the unknown-ioctl EINVAL.
                Err(Errno::Enxio)
            }
            KVM_CREATE_PIT | KVM_CREATE_PIT2 => {
                // Same honesty as CREATE_IRQCHIP: the PIT is
                // the VMM's to emulate in this model, and
                // KVM_CAP_PIT answers 0.
                Err(Errno::Enosys)
            }
            KVM_IRQ_LINE => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 8 {
                    return Err(Errno::Efault);
                }
                let level = KvmIrqLevel {
                    irq: get_u32(buf, 0),
                    level: get_u32(buf, 4),
                };
                // Userspace irqchip: only an MSI route can
                // deliver, to the vCPU its address word
                // names. Unrouted/irqchip GSIs are ENXIO
                // (set_gsi_level), never recorded success.
                if let Some(delivery) = self.irq.set_gsi_level(level.irq, level.level != 0)? {
                    queue_msi(self, delivery)?;
                }
                Ok(0)
            }
            KVM_SET_GSI_ROUTING => {
                let buf = buf.ok_or(Errno::Efault)?;
                let entries = read_routing(buf)?;
                self.irq.set_routing(entries)?;
                Ok(0)
            }
            KVM_IRQFD => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 32 {
                    return Err(Errno::Efault);
                }
                let req = KvmIrqfd {
                    fd: get_u32(buf, 0),
                    gsi: get_u32(buf, 4),
                    flags: get_u32(buf, 8),
                    resamplefd: get_u32(buf, 12),
                    pad: [0; 16],
                };
                IrqState::validate_irqfd(&req)?;
                if req.flags & KVM_IRQFD_FLAG_DEASSIGN != 0 {
                    // Nothing can have been assigned through
                    // this ioctl (assigns are refused below),
                    // so the model's answer is ENODEV.
                    self.irq.irqfd(&req)?;
                    return Ok(0);
                }
                // No eventfd wiring exists yet: nothing polls
                // the VMM's eventfd or calls signal_irqfd, so
                // a recorded binding could never assert its
                // GSI. KVM_CAP_IRQFD answers 0; an assign that
                // ignores the cap gets honest ENOSYS (the
                // CREATE_IRQCHIP precedent), never a fake
                // success for a dead binding.
                Err(Errno::Enosys)
            }
            KVM_IOEVENTFD => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 64 {
                    return Err(Errno::Efault);
                }
                let req = KvmIoeventfd {
                    datamatch: get_u64(buf, 0),
                    addr: get_u64(buf, 8),
                    len: get_u32(buf, 16),
                    fd: get_u32(buf, 20) as i32,
                    flags: get_u32(buf, 24),
                    pad: [0; 36],
                };
                IrqState::validate_ioeventfd(&req)?;
                if req.flags & KVM_IOEVENTFD_FLAG_DEASSIGN != 0 {
                    self.irq.ioeventfd(&req)?;
                    return Ok(0);
                }
                // Same honesty as KVM_IRQFD above: the exit
                // path never calls match_ioeventfd and nothing
                // signals the eventfd, so KVM_CAP_IOEVENTFD
                // answers 0 and an assign is ENOSYS, not a
                // silently dead binding.
                Err(Errno::Enosys)
            }
            KVM_SIGNAL_MSI => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 32 {
                    return Err(Errno::Efault);
                }
                let msi = KvmMsi {
                    address_lo: get_u32(buf, 0),
                    address_hi: get_u32(buf, 4),
                    data: get_u32(buf, 8),
                    flags: get_u32(buf, 12),
                    devid: get_u32(buf, 16),
                    pad: [0; 12],
                };
                if let Some(delivery) = self.irq.signal_msi(&msi)? {
                    queue_msi(self, delivery)?;
                }
                Ok(0)
            }
            KVM_SET_CLOCK => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 48 {
                    return Err(Errno::Efault);
                }
                let clock = get_u64(buf, 0);
                let flags = get_u32(buf, 8);
                if flags & !(KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC) != 0 {
                    return Err(Errno::Einval);
                }
                // kvm_clock_data.host_tsc is at offset 24
                // (clock 0, flags 8, pad 12, realtime 16,
                // host_tsc 24); it is only meaningful with
                // KVM_CLOCK_HOST_TSC, and only then recorded
                // as the TSC anchor for the pvclock page.
                let host_tsc = if flags & KVM_CLOCK_HOST_TSC != 0 {
                    get_u64(buf, 24)
                } else {
                    0
                };
                self.clock
                    .set_clock_at(clock, host_tsc, (now_ns != 0).then_some(now_ns));
                self.clock.host_tsc_valid = flags & KVM_CLOCK_HOST_TSC != 0;
                self.clock.tsc_stable = flags & KVM_CLOCK_TSC_STABLE != 0;
                // realtime (offset 16) anchors the pvclock
                // wall-clock page when the VMM supplies it.
                if flags & KVM_CLOCK_REALTIME != 0 {
                    self.clock.set_realtime(get_u64(buf, 16));
                }
                Ok(0)
            }
            KVM_GET_CLOCK => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 48 {
                    return Err(Errno::Efault);
                }
                for b in buf[..48].iter_mut() {
                    *b = 0;
                }
                // Tick from the SET/creation anchor. A VM
                // nobody anchored (fixture-created, no time
                // supplied at creation) anchors at its first
                // timed observation, so later reads still
                // advance. realtime/host_tsc are reported
                // only when the VMM anchored them at SET
                // (KVM_CLOCK_REALTIME / KVM_CLOCK_HOST_TSC)
                // — and host_tsc only when the platform
                // supplied a TSC frequency to advance the
                // anchor with; otherwise the fields stay
                // zero with their flags clear, never a
                // fabricated epoch or tick count.
                if now_ns != 0 {
                    self.clock.anchor(now_ns);
                }
                put_u64(buf, 0, self.clock.clock_at_ns(now_ns));
                let mut flags = 0;
                if self.clock.tsc_stable {
                    flags |= KVM_CLOCK_TSC_STABLE;
                }
                if let Some(realtime) = self.clock.realtime_at_ns(now_ns) {
                    put_u64(buf, 16, realtime);
                    flags |= KVM_CLOCK_REALTIME;
                }
                if let Some(host_tsc) = self.clock.host_tsc_at_ns(now_ns, self.host_tsc_khz) {
                    put_u64(buf, 24, host_tsc);
                    flags |= KVM_CLOCK_HOST_TSC;
                }
                put_u32(buf, 8, flags);
                Ok(0)
            }
            KVM_SET_TSC_KHZ | KVM_GET_TSC_KHZ => {
                // VM-fd form sets the default for vCPUs created
                // later; recorded on existing vCPUs too. Applied
                // scaling needs a backend, so the capability
                // stays 0 while the value is stored honestly.
                if cmd == KVM_GET_TSC_KHZ {
                    Ok(self.host_tsc_khz as i64)
                } else {
                    if arg == 0 || arg > u32::MAX as u64 {
                        return Err(Errno::Einval);
                    }
                    for vcpu in self.vcpus.iter_mut() {
                        vcpu.tsc.guest_tsc_khz = arg as u32;
                    }
                    Ok(0)
                }
            }
            KVM_GET_API_VERSION | KVM_CREATE_VM | KVM_RUN | KVM_GET_REGS | KVM_SET_REGS
            | KVM_GET_SREGS | KVM_SET_SREGS | KVM_GET_FPU | KVM_SET_FPU | KVM_GET_XSAVE
            | KVM_SET_XSAVE | KVM_GET_XCRS | KVM_SET_XCRS | KVM_GET_DEBUGREGS
            | KVM_SET_DEBUGREGS => Err(Errno::Einval),
            _ => Err(Errno::Einval),
        }
    }
}

impl Vm {
    /// One `KVM_RUN`: enter the guest, answering its hypercalls
    /// in-kernel ([`Self::service_pv_hypercall`]) and re-entering,
    /// as Linux never exits to the VMM for them. Any other exit
    /// returns to the VMM with the exit image marshalled. The
    /// backend takes `hypercall.ret` from the run page on the next
    /// entry. The re-entry loop is bounded: after
    /// [`MAX_PV_HYPERCALLS_PER_RUN`] services a forced exit
    /// finishes the last one and the answer is [`KVM_RUN_AGAIN`],
    /// as after a host interrupt. `immediate_exit` is re-checked
    /// by `run_once` on every iteration.
    fn run_vcpu(
        &mut self,
        vcpu_id: u32,
        backend: &mut dyn VcpuBackend,
        now_ns: u64,
    ) -> KvmResult<i64> {
        // kvm_run hypercall union offsets (union at 32:
        // nr 0, args 8, ret 56 — see vcpu::marshal_exit).
        const HC_NR: usize = 32;
        const HC_ARGS: usize = 40;
        const HC_RET: usize = 88;
        let mut serviced = 0usize;
        loop {
            let reason = {
                let Vm {
                    memslots, vcpus, ..
                } = self;
                let vcpu = vcpus
                    .iter_mut()
                    .find(|v| v.id == vcpu_id)
                    .ok_or(Errno::Einval)?;
                vcpu.run_once(backend, memslots, now_ns)?
            };
            match reason {
                ExitReason::Hypercall => {}
                ExitReason::Intr => return Ok(KVM_RUN_AGAIN),
                _ => return Ok(0),
            }
            let (nr, args) = {
                let vcpu = self.vcpu_mut(vcpu_id).ok_or(Errno::Einval)?;
                let mut args = [0u64; 4];
                for (i, arg) in args.iter_mut().enumerate() {
                    *arg = get_u64(&vcpu.run_area, HC_ARGS + i * 8);
                }
                (get_u64(&vcpu.run_area, HC_NR), args)
            };
            let ret = self.service_pv_hypercall(nr, args);
            let vcpu = self.vcpu_mut(vcpu_id).ok_or(Errno::Einval)?;
            put_u64(&mut vcpu.run_area, HC_RET, ret as u64);
            serviced += 1;
            if serviced >= MAX_PV_HYPERCALLS_PER_RUN {
                // The next `run_once` puts the answer in RAX and
                // ends, so the registers are whole.
                vcpu.forced_exit = true;
            }
        }
    }

    /// Service one PV hypercall, returning the guest return
    /// value (negative = -errno; `-KVM_ENOSYS` for a number this
    /// host does not know, as Linux). Targets are named by
    /// APIC id, resolved against vCPU id — the convention a
    /// VMM creates vCPUs under (QEMU: vCPU id == APIC id for
    /// the dense topologies this host advertises); a bit
    /// naming no vCPU is skipped, never delivered to vCPU 0.
    fn service_pv_hypercall(&mut self, nr: u64, args: [u64; 4]) -> i64 {
        match nr {
            KVM_HC_SEND_IPI => {
                // args: bitmap low, bitmap high, min APIC id,
                // ICR low word. Only a fixed-delivery vector
                // ICR is honoured — the shape Linux guests
                // send (`__send_ipi_mask`); any other ICR bit
                // (delivery mode, shorthand, level, …) is
                // -EINVAL, not a silently different IPI.
                let icr = args[3];
                if icr & !0xff != 0 || args[2] > u64::from(u32::MAX) {
                    return -i64::from(Errno::Einval.code());
                }
                let vector = icr as u8;
                let min = args[2] as u32;
                let bitmap = u128::from(args[0]) | (u128::from(args[1]) << 64);
                let mut delivered = 0i64;
                for bit in 0..128u32 {
                    if bitmap & (1u128 << bit) == 0 {
                        continue;
                    }
                    let Some(target) = min.checked_add(bit) else {
                        continue;
                    };
                    if let Some(vcpu) = self.vcpus.iter_mut().find(|v| v.id == target) {
                        // Vectors below 16 are exceptions. A
                        // local APIC takes such an interrupt
                        // but never delivers it, so Linux
                        // counts it and the guest sees none.
                        if vector >= 16 {
                            vcpu.inject(PendingIrq::Vector(vector));
                        }
                        delivered += 1;
                    }
                }
                delivered
            }
            KVM_HC_KICK_CPU => {
                // PV_UNHALT: wake the named vCPU if it is
                // halted. State only, like `inject` — waking
                // a bridge thread parked on the wait queue is
                // the chardev wiring remainder (#4171).
                let target = args[0];
                let Some(vcpu) = self.vcpus.iter_mut().find(|v| u64::from(v.id) == target) else {
                    return -i64::from(Errno::Einval.code());
                };
                if vcpu.thread_state == crate::vcpu::VcpuThreadState::BlockedHlt {
                    vcpu.thread_state = crate::vcpu::VcpuThreadState::Runnable;
                }
                0
            }
            // There is no VAPIC to poll.
            KVM_HC_VAPIC_POLL_IRQ => 0,
            _ => -KVM_ENOSYS,
        }
    }

    /// Dispatch one vCPU-fd ioctl on this VM alone, under the
    /// VM's own lock in the bridge. `KVM_RUN` therefore holds
    /// only this VM's lock: other VMs' vCPUs and ioctls
    /// proceed concurrently, while same-VM ioctls serialize
    /// against the run exactly as they did under the old
    /// global host lock. A run loop that parks must still
    /// drop or sleepably hold this lock around guest entry —
    /// that is the KVM_RUN wiring lane's half; the granularity
    /// it needs is this one.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_vcpu(
        &mut self,
        vcpu_id: u32,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        backend: &mut dyn VcpuBackend,
        now_ns: u64,
    ) -> KvmResult<i64> {
        // PV production anchor for this run (#4155).
        if cmd == KVM_RUN {
            // Linux `kvm_vcpu_ioctl`: the argument has to be 0.
            if arg != 0 {
                return Err(Errno::Einval);
            }
            backend.set_run_clock(self.clock, now_ns, self.host_tsc_khz);
            return self.run_vcpu(vcpu_id, backend, now_ns);
        }
        // Split borrow: `clock` stays bound for the
        // MP_STATE resume path below (guest-stopped marking);
        // `memslots` is only needed by `run_vcpu` above.
        let Vm { vcpus, clock, .. } = self;
        let vcpu = vcpus
            .iter_mut()
            .find(|v| v.id == vcpu_id)
            .ok_or(Errno::Einval)?;
        match cmd {
            // Handled above, before the split borrow: the PV
            // hypercall service needs every vCPU, not just the
            // running one.
            KVM_RUN => unreachable!("KVM_RUN returns via run_vcpu"),
            KVM_GET_REGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_REGS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.regs.write_to(buf);
                Ok(0)
            }
            KVM_SET_REGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_REGS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.regs = Regs::read_from(buf);
                Ok(0)
            }
            KVM_GET_SREGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_SREGS_SIZE {
                    return Err(Errno::Efault);
                }
                buf[..KVM_SREGS_SIZE].copy_from_slice(&vcpu.sregs.image);
                Ok(0)
            }
            KVM_SET_SREGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_SREGS_SIZE {
                    return Err(Errno::Efault);
                }
                let mut sregs = Sregs::default();
                sregs.image.copy_from_slice(&buf[..KVM_SREGS_SIZE]);
                sregs.validate()?;
                vcpu.sregs = sregs;
                Ok(0)
            }
            // vCPU state save/restore (slice 3, #3436):
            // storage-model GET/SET like REGS/SREGS above.
            // FPU is a view of the XSAVE legacy area, so the
            // two pairs stay coherent. The backend applies
            // XSAVE/XCRS on entry; caps still answer 0 until
            // the cap path is host-aware (see vcpu.rs).
            KVM_GET_FPU => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_FPU_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.xsave.write_fpu(buf);
                Ok(0)
            }
            KVM_SET_FPU => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_FPU_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.xsave.set_fpu(buf);
                Ok(0)
            }
            KVM_GET_XSAVE => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_XSAVE_SIZE {
                    return Err(Errno::Efault);
                }
                // Fixed 4096-byte region only; the XSAVE2
                // extra[] tail is not implemented (cap 0),
                // so nothing past 4096 is written.
                vcpu.xsave.write_to(buf);
                Ok(0)
            }
            KVM_SET_XSAVE => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_XSAVE_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.xsave.set_from(buf)?;
                Ok(0)
            }
            KVM_GET_XCRS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_XCRS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.xcrs.write_to(buf);
                Ok(0)
            }
            KVM_SET_XCRS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_XCRS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.xcrs.set_from(buf)?;
                Ok(0)
            }
            KVM_GET_DEBUGREGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_DEBUGREGS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.debugregs.write_to(buf);
                Ok(0)
            }
            KVM_SET_DEBUGREGS => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < KVM_DEBUGREGS_SIZE {
                    return Err(Errno::Efault);
                }
                vcpu.debugregs.set_from(buf)?;
                Ok(0)
            }
            KVM_GET_MSRS | KVM_SET_MSRS => {
                let buf = buf.ok_or(Errno::Efault)?;
                let mut entries = read_msr_entries(buf)?;
                let done = vcpu.msrs.apply_batch(&mut entries, cmd == KVM_SET_MSRS);
                if cmd == KVM_GET_MSRS {
                    write_msr_entries(buf, &entries);
                }
                Ok(done as i64)
            }
            KVM_SET_CPUID2 => {
                let buf = buf.ok_or(Errno::Efault)?;
                let mut entries = read_cpuid_entries(buf)?;
                filter_cpuid(&mut entries);
                vcpu.cpuid = entries;
                Ok(0)
            }
            KVM_GET_CPUID2 => {
                let buf = buf.ok_or(Errno::Efault)?;
                write_cpuid_entries(buf, &vcpu.cpuid)
            }
            KVM_GET_LAPIC | KVM_SET_LAPIC => {
                // No in-kernel LAPIC exists to read or write;
                // the VMM owns LAPIC state in the userspace
                // irqchip model. ENXIO, as Linux without an
                // irqchip — never a fabricated register image.
                Err(Errno::Enxio)
            }
            KVM_INTERRUPT => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 4 {
                    return Err(Errno::Efault);
                }
                let vector = validate_vector(get_u32(buf, 0))?;
                vcpu.inject(PendingIrq::External(vector));
                Ok(0)
            }
            KVM_NMI => {
                vcpu.inject(PendingIrq::Nmi);
                Ok(0)
            }
            KVM_GET_MP_STATE => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 4 {
                    return Err(Errno::Efault);
                }
                let state = match vcpu.thread_state {
                    crate::vcpu::VcpuThreadState::BlockedHlt => KVM_MP_STATE_HALTED,
                    crate::vcpu::VcpuThreadState::Stopped => KVM_MP_STATE_STOPPED,
                    _ => KVM_MP_STATE_RUNNABLE,
                };
                put_u32(buf, 0, state);
                Ok(0)
            }
            KVM_SET_MP_STATE => {
                let buf = buf.ok_or(Errno::Efault)?;
                if buf.len() < 4 {
                    return Err(Errno::Efault);
                }
                match get_u32(buf, 0) {
                    KVM_MP_STATE_RUNNABLE => {
                        if vcpu.thread_state == crate::vcpu::VcpuThreadState::Stopped {
                            // Resume from suspend: pvclock
                            // production must warn the guest
                            // (PVCLOCK_GUEST_STOPPED) until
                            // the VMM re-anchors the clock.
                            clock.mark_guest_stopped();
                        }
                        if matches!(
                            vcpu.thread_state,
                            crate::vcpu::VcpuThreadState::BlockedHlt
                                | crate::vcpu::VcpuThreadState::Stopped
                        ) {
                            vcpu.thread_state = crate::vcpu::VcpuThreadState::Runnable;
                        }
                        Ok(0)
                    }
                    KVM_MP_STATE_HALTED => {
                        vcpu.thread_state = crate::vcpu::VcpuThreadState::BlockedHlt;
                        Ok(0)
                    }
                    KVM_MP_STATE_STOPPED => {
                        vcpu.thread_state = crate::vcpu::VcpuThreadState::Stopped;
                        Ok(0)
                    }
                    // INIT/SIPI need the LAPIC/reset model;
                    // refuse rather than fake the state.
                    _ => Err(Errno::Einval),
                }
            }
            KVM_SET_TSC_KHZ => {
                if arg == 0 || arg > u32::MAX as u64 {
                    return Err(Errno::Einval);
                }
                vcpu.tsc.guest_tsc_khz = arg as u32;
                Ok(0)
            }
            KVM_GET_TSC_KHZ => Ok(vcpu.tsc.guest_tsc_khz as i64),
            KVM_GET_API_VERSION | KVM_CREATE_VM | KVM_CREATE_VCPU | KVM_SET_USER_MEMORY_REGION => {
                Err(Errno::Einval)
            }
            _ => Err(Errno::Einval),
        }
    }
}

/// The host: all VMs created through one system fd. In the
/// kernel this hangs off the chardev; here it is a plain value
/// so fixtures can drive the whole ABI.
#[derive(Debug, Default)]
pub struct KvmHost {
    vms: Vec<Vm>,
    next_vm_id: u32,
    /// Platform TSC frequency (kHz; 0 = unknown) handed to
    /// every VM at creation; see [`Vm::set_host_tsc_khz`].
    host_tsc_khz: u32,
}

impl KvmHost {
    pub fn new() -> Self {
        Self::default()
    }

    /// Supply the platform TSC frequency: existing VMs
    /// adopt it and VMs created later inherit it, so the
    /// value does not depend on whether calibration
    /// finished before the first `KVM_CREATE_VM`.
    pub fn set_host_tsc_khz(&mut self, khz: u32) {
        self.host_tsc_khz = khz;
        for vm in self.vms.iter_mut() {
            vm.set_host_tsc_khz(khz);
        }
    }

    pub fn vm_mut(&mut self, id: u32) -> Option<&mut Vm> {
        self.vms.iter_mut().find(|v| v.id == id)
    }

    /// [`Vm::copy_run_area_out`] by VM id, for fixtures
    /// driving the composed host.
    pub fn copy_run_area_out(&mut self, vm_id: u32, vcpu_id: u32, dst: &mut [u8]) -> bool {
        match self.vm_mut(vm_id) {
            Some(vm) => vm.copy_run_area_out(vcpu_id, dst),
            None => false,
        }
    }

    /// [`Vm::copy_run_area_in`] by VM id, for fixtures
    /// driving the composed host.
    pub fn copy_run_area_in(&mut self, vm_id: u32, vcpu_id: u32, src: &[u8]) -> bool {
        match self.vm_mut(vm_id) {
            Some(vm) => vm.copy_run_area_in(vcpu_id, src),
            None => false,
        }
    }

    /// Destroy a VM and its vCPUs: VM-fd close (the bridge's
    /// owned file drop) and `KVM_CREATE_VM` install-failure
    /// rollback. Dropping the VM drops its memslot registry,
    /// unpinning every slot (applied-set token clones keep
    /// still-installed leaves' pages pinned until the backend
    /// unmaps them). Returns whether the VM existed; ids are
    /// never reused, so a stale fd naming a destroyed VM
    /// keeps answering the unknown-VM `EINVAL`.
    pub fn destroy_vm(&mut self, id: u32) -> bool {
        let before = self.vms.len();
        self.vms.retain(|v| v.id != id);
        self.vms.len() != before
    }

    /// Destroy one vCPU, the `KVM_CREATE_VCPU` install-failure
    /// rollback. Returns whether it existed.
    pub fn destroy_vcpu(&mut self, vm_id: u32, vcpu_id: u32) -> bool {
        match self.vm_mut(vm_id) {
            Some(vm) => vm.destroy_vcpu(vcpu_id),
            None => false,
        }
    }

    /// `KVM_CHECK_EXTENSION` answers. Only implemented surface
    /// is advertised; see the spec for the full table and the
    /// reasoning per capability. `vm` is `Some` for the VM-fd
    /// form (KVM_CAP_CHECK_EXTENSION_VM).
    pub fn check_extension(&self, cap: u32, vm: Option<u32>) -> i64 {
        Self::check_extension_for(cap, vm)
    }

    /// Stateless form of [`Self::check_extension`]: the answer
    /// depends on no host or VM state, so the bridge answers
    /// it without taking any lock.
    pub fn check_extension_for(cap: u32, _vm: Option<u32>) -> i64 {
        match cap {
            KVM_CAP_USER_MEMORY => 1,
            KVM_CAP_EXT_CPUID => 1,
            KVM_CAP_CLOCKSOURCE => 1,
            KVM_CAP_ADJUST_CLOCK => 1,
            KVM_CAP_MP_STATE => 1,
            KVM_CAP_USER_NMI => 1,
            KVM_CAP_DESTROY_MEMORY_REGION_WORKS => 1,
            KVM_CAP_READONLY_MEM => 1,
            KVM_CAP_CHECK_EXTENSION_VM => 1,
            // immediate_exit is implemented: run_once answers
            // EINTR before guest entry (vcpu.rs), so advertise.
            KVM_CAP_IMMEDIATE_EXIT => 1,
            KVM_CAP_NR_VCPUS => MAX_VCPUS as i64,
            KVM_CAP_MAX_VCPUS => MAX_VCPUS as i64,
            KVM_CAP_NR_MEMSLOTS => MAX_MEMSLOTS as i64,
            // Not advertised, however close the foundations
            // are: in-kernel irqchip/PIT, irqfd/ioeventfd eventfd
            // wiring, coalesced MMIO, TSC scaling applied by a
            // backend, HLT exit delivery (needs the execution
            // loop). GSI routing / SIGNAL_MSI deliver decoded
            // fixed/NMI MSIs to the addressed vCPU, but irqchip
            // routes and the other delivery modes are refused,
            // so the routing/signal-MSI caps stay 0 until the
            // full Linux surface delivers.
            // XSAVE/XCRS ioctls round-trip stored state
            // that the SVM backend now applies on guest
            // entry (guest XSAVE area sync), and DEBUGREGS
            // applies DR6/DR7 through the VMCB save area
            // while DR0..DR3 stay stored-only; XSAVE2's
            // extra[] tail is not stored at all. The caps
            // still answer 0: this answer is stateless and
            // cannot know whether the host has a usable
            // XSAVE mask / the run gate is open, so
            // advertising XSAVE/XCRS here would claim
            // delivery on hosts where entry stays ENOSYS.
            // They flip with a host-aware cap path, exactly
            // the honesty TSC_CONTROL keeps above.
            KVM_CAP_IRQCHIP
            | KVM_CAP_HLT
            | KVM_CAP_PIT
            | KVM_CAP_COALESCED_MMIO
            | KVM_CAP_IRQ_ROUTING
            | KVM_CAP_IRQFD
            | KVM_CAP_IOEVENTFD
            | KVM_CAP_IOEVENTFD_NO_LENGTH
            | KVM_CAP_IRQFD_RESAMPLE
            | KVM_CAP_DEBUGREGS
            | KVM_CAP_XSAVE
            | KVM_CAP_XCRS
            | KVM_CAP_XSAVE2
            | KVM_CAP_TSC_CONTROL
            | KVM_CAP_GET_TSC_KHZ
            | KVM_CAP_SIGNAL_MSI => 0,
            _ => 0,
        }
    }

    fn create_vm(&mut self) -> u32 {
        let id = self.next_vm_id;
        self.next_vm_id += 1;
        let mut vm = Vm::new(id);
        vm.set_host_tsc_khz(self.host_tsc_khz);
        self.vms.push(vm);
        id
    }

    /// Dispatch one ioctl. `arg` is the scalar argument;
    /// `buf` stands in for the user pointer for struct ioctls
    /// (in, out, or both, per the ioctl). Returns the Linux
    /// return value (fd number, count, version, ...) or an
    /// errno. Memslot pinning is injected per dispatch: the
    /// plain entry passes the honest [`NoPinValidator`]
    /// (registration answers `ENOSYS`), while the devfs
    /// bridge pre-pins the caller's pages and supplies the
    /// token via [`Self::dispatch_with_pins`].
    pub fn dispatch(
        &mut self,
        fd: Fd,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
    ) -> KvmResult<i64> {
        self.dispatch_with_pins(fd, cmd, arg, buf, &NoPinValidator, &mut NoBackend, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_with_pins(
        &mut self,
        fd: Fd,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        pins: &dyn PinValidator,
        backend: &mut dyn VcpuBackend,
        now_ns: u64,
    ) -> KvmResult<i64> {
        // Wrong type byte: not a KVM ioctl at all.
        if (cmd >> 8) & 0xff != KVMIO {
            return Err(Errno::Enotty);
        }
        match fd {
            Fd::System => self.dispatch_system(cmd, arg, buf),
            Fd::Vm(vm) => self.dispatch_vm(vm, cmd, arg, buf, pins, now_ns),
            Fd::Vcpu { vm, vcpu } => self.dispatch_vcpu(vm, vcpu, cmd, arg, buf, backend, now_ns),
        }
    }

    fn dispatch_system(&mut self, cmd: u32, arg: u64, buf: Option<&mut [u8]>) -> KvmResult<i64> {
        if cmd == KVM_CREATE_VM {
            // arg is the VM type; only type 0 exists on x86.
            if arg != 0 {
                return Err(Errno::Einval);
            }
            return Ok(self.create_vm() as i64);
        }
        // Only KVM_CREATE_VM is stateful on the system fd.
        Self::dispatch_system_query(cmd, arg, buf).unwrap_or(Err(Errno::Einval))
    }

    /// Stateless system-fd dispatch: every system ioctl except
    /// `KVM_CREATE_VM`, which returns `None` because creating a
    /// VM is the caller's registry operation (id allocation +
    /// insertion under the brief registry lock in the bridge).
    /// Everything else — API version, extension answers, MSR /
    /// CPUID lists, mmap size, wrong-kind refusals — touches
    /// no host state and needs no lock at all.
    pub fn dispatch_system_query(
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
    ) -> Option<KvmResult<i64>> {
        let result = match cmd {
            KVM_CREATE_VM => return None,
            // Linux ignores the argument for both queries.
            KVM_GET_API_VERSION => Ok(KVM_API_VERSION as i64),
            KVM_CHECK_EXTENSION => Ok(Self::check_extension_for(arg as u32, None)),
            KVM_GET_VCPU_MMAP_SIZE => Ok(VCPU_MMAP_SIZE as i64),
            KVM_GET_MSR_INDEX_LIST | KVM_GET_MSR_FEATURE_INDEX_LIST => match buf {
                Some(buf) => write_msr_list(buf),
                None => Err(Errno::Efault),
            },
            KVM_GET_SUPPORTED_CPUID => match buf {
                Some(buf) => write_supported_cpuid(buf),
                None => Err(Errno::Efault),
            },
            // Linux lists the leaves KVM emulates in software
            // (for nested guests). Nothing is emulated here —
            // nested is off and every answered leaf is the
            // dispatch policy — so the honest list is empty,
            // not a copy of the supported template.
            KVM_GET_EMULATED_CPUID => match buf {
                Some(buf) => write_cpuid_entries(buf, &[]),
                None => Err(Errno::Efault),
            },
            // Known VM/vCPU ioctls on the system fd: wrong kind.
            KVM_CREATE_VCPU
            | KVM_SET_USER_MEMORY_REGION
            | KVM_RUN
            | KVM_GET_REGS
            | KVM_SET_REGS
            | KVM_GET_SREGS
            | KVM_SET_SREGS
            | KVM_GET_FPU
            | KVM_SET_FPU
            | KVM_GET_XSAVE
            | KVM_SET_XSAVE
            | KVM_GET_XCRS
            | KVM_SET_XCRS
            | KVM_GET_DEBUGREGS
            | KVM_SET_DEBUGREGS
            | KVM_INTERRUPT
            | KVM_GET_MSRS
            | KVM_SET_MSRS
            | KVM_SET_CPUID2
            | KVM_GET_CPUID2 => Err(Errno::Einval),
            _ => Err(Errno::Einval),
        };
        Some(result)
    }

    fn dispatch_vm(
        &mut self,
        vm_id: u32,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        pins: &dyn PinValidator,
        now_ns: u64,
    ) -> KvmResult<i64> {
        // CHECK_EXTENSION is answered before the existence
        // check, as before the per-VM split: it is stateless.
        if cmd == KVM_CHECK_EXTENSION {
            return Ok(Self::check_extension_for(arg as u32, Some(vm_id)));
        }
        let vm = self.vm_mut(vm_id).ok_or(Errno::Einval)?;
        vm.dispatch_at(cmd, arg, buf, pins, now_ns)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_vcpu(
        &mut self,
        vm_id: u32,
        vcpu_id: u32,
        cmd: u32,
        arg: u64,
        buf: Option<&mut [u8]>,
        backend: &mut dyn VcpuBackend,
        now_ns: u64,
    ) -> KvmResult<i64> {
        let vm = self.vm_mut(vm_id).ok_or(Errno::Einval)?;
        vm.dispatch_vcpu(vcpu_id, cmd, arg, buf, backend, now_ns)
    }
}
/// Queue a decoded MSI on the vCPU(s) it addresses. A
/// destination naming no existing vCPU is `ENXIO` — the
/// message is refused, not dropped under a success return
/// and never delivered to vCPU 0 by default.
fn queue_msi(vm: &mut Vm, delivery: MsiDelivery) -> KvmResult<()> {
    match delivery.dest {
        MsiDest::Vcpu(id) => {
            let vcpu = vm.vcpu_mut(id).ok_or(Errno::Enxio)?;
            vcpu.inject(delivery.irq);
            Ok(())
        }
        MsiDest::Broadcast => {
            if vm.vcpus.is_empty() {
                return Err(Errno::Enxio);
            }
            for vcpu in vm.vcpus.iter_mut() {
                vcpu.inject(delivery.irq);
            }
            Ok(())
        }
    }
}

/// `kvm_msr_list`: nmsrs u32, then indices. Linux semantics:
/// if the buffer holds fewer than the full list, the call
/// fails with E2BIG and nmsrs reports the needed count. We
/// model the buffer as the whole user allocation: header plus
/// capacity derived from its length.
fn write_msr_list(buf: &mut [u8]) -> KvmResult<i64> {
    if buf.len() < 4 {
        return Err(Errno::Efault);
    }
    let list = crate::vcpu::MSR_ALLOWLIST;
    let capacity = (buf.len() - 4) / 4;
    put_u32(buf, 0, list.len() as u32);
    if capacity < list.len() {
        return Err(Errno::E2big);
    }
    for (i, index) in list.iter().enumerate() {
        put_u32(buf, 4 + i * 4, *index);
    }
    Ok(0)
}

/// `kvm_cpuid2` header (nent, padding) + 40-byte entries.
/// Supported-CPUID template: the dispatch-policy leaves with
/// feature bits masked from this host's CPUID
/// ([`supported_cpuid_entries`]), so a VMM can install the
/// template verbatim with SET_CPUID2 and the guest sees
/// exactly what dispatch answers. Off x86_64 there is no
/// backend (aarch64 EL2 absent), so only the hypervisor
/// leaves are claimed there.
fn write_supported_cpuid(buf: &mut [u8]) -> KvmResult<i64> {
    #[cfg(target_arch = "x86_64")]
    let entries = supported_cpuid_entries(&|leaf, subleaf| {
        // SAFETY: CPUID is unprivileged and defined for
        // every leaf (unknown leaves return zeros/max).
        unsafe { narf_arch::x86_64::cpuid::cpuid(leaf, subleaf) }
    });
    #[cfg(not(target_arch = "x86_64"))]
    let entries = {
        let mut entries = Vec::new();
        filter_cpuid(&mut entries);
        entries
    };
    write_cpuid_entries(buf, &entries)
}

fn write_cpuid_entries(buf: &mut [u8], entries: &[KvmCpuidEntry2]) -> KvmResult<i64> {
    if buf.len() < 8 {
        return Err(Errno::Efault);
    }
    let capacity = (buf.len() - 8) / 40;
    put_u32(buf, 0, entries.len() as u32);
    put_u32(buf, 4, 0);
    if capacity < entries.len() {
        return Err(Errno::E2big);
    }
    for (i, e) in entries.iter().enumerate() {
        let off = 8 + i * 40;
        put_u32(buf, off, e.function);
        put_u32(buf, off + 4, e.index);
        put_u32(buf, off + 8, e.flags);
        put_u32(buf, off + 12, e.eax);
        put_u32(buf, off + 16, e.ebx);
        put_u32(buf, off + 20, e.ecx);
        put_u32(buf, off + 24, e.edx);
        put_u32(buf, off + 28, e.padding[0]);
        put_u32(buf, off + 32, e.padding[1]);
        put_u32(buf, off + 36, e.padding[2]);
    }
    Ok(0)
}

fn read_cpuid_entries(buf: &[u8]) -> KvmResult<Vec<KvmCpuidEntry2>> {
    if buf.len() < 8 {
        return Err(Errno::Efault);
    }
    let nent = get_u32(buf, 0) as usize;
    if nent > MAX_CPUID_ENTRIES {
        return Err(Errno::Einval);
    }
    if buf.len() < 8 + nent * 40 {
        return Err(Errno::Efault);
    }
    let mut entries = Vec::new();
    for i in 0..nent {
        let off = 8 + i * 40;
        entries.push(KvmCpuidEntry2 {
            function: get_u32(buf, off),
            index: get_u32(buf, off + 4),
            flags: get_u32(buf, off + 8),
            eax: get_u32(buf, off + 12),
            ebx: get_u32(buf, off + 16),
            ecx: get_u32(buf, off + 20),
            edx: get_u32(buf, off + 24),
            padding: [
                get_u32(buf, off + 28),
                get_u32(buf, off + 32),
                get_u32(buf, off + 36),
            ],
        });
    }
    Ok(entries)
}

fn read_msr_entries(buf: &[u8]) -> KvmResult<Vec<KvmMsrEntry>> {
    if buf.len() < 8 {
        return Err(Errno::Efault);
    }
    let nmsrs = get_u32(buf, 0) as usize;
    // Bound the batch: a VMM has no reason to batch more MSRs
    // than the allowlist holds; cap allocation from guest input.
    if nmsrs > 256 {
        return Err(Errno::Einval);
    }
    if buf.len() < 8 + nmsrs * 16 {
        return Err(Errno::Efault);
    }
    let mut entries = Vec::new();
    for i in 0..nmsrs {
        let off = 8 + i * 16;
        entries.push(KvmMsrEntry {
            index: get_u32(buf, off),
            reserved: get_u32(buf, off + 4),
            data: get_u64(buf, off + 8),
        });
    }
    Ok(entries)
}

fn write_msr_entries(buf: &mut [u8], entries: &[KvmMsrEntry]) {
    for (i, e) in entries.iter().enumerate() {
        let off = 8 + i * 16;
        put_u32(buf, off, e.index);
        put_u32(buf, off + 4, e.reserved);
        put_u64(buf, off + 8, e.data);
    }
}

fn read_routing(buf: &[u8]) -> KvmResult<Vec<RoutingEntry>> {
    if buf.len() < 8 {
        return Err(Errno::Efault);
    }
    let nr = get_u32(buf, 0) as usize;
    let flags = get_u32(buf, 4);
    if flags != 0 {
        return Err(Errno::Einval);
    }
    if nr > 4096 {
        return Err(Errno::Einval);
    }
    if buf.len() < 8 + nr * 48 {
        return Err(Errno::Efault);
    }
    let mut entries = Vec::new();
    for i in 0..nr {
        let off = 8 + i * 48;
        let mut u = [0u32; 8];
        for (j, word) in u.iter_mut().enumerate() {
            *word = get_u32(buf, off + 16 + j * 4);
        }
        let wire = KvmIrqRoutingEntry {
            gsi: get_u32(buf, off),
            type_: get_u32(buf, off + 4),
            flags: get_u32(buf, off + 8),
            pad: get_u32(buf, off + 12),
            u,
        };
        entries.push(RoutingEntry::from_wire(&wire)?);
    }
    Ok(entries)
}

/// Exit reason re-export for the bridge's run loop.
pub type RunExit = ExitReason;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memslot::RangePinValidator;
    use alloc::vec;

    fn host_with_vm_vcpu() -> (KvmHost, u32, u32) {
        let mut host = KvmHost::new();
        let vm = host.dispatch(Fd::System, KVM_CREATE_VM, 0, None).unwrap() as u32;
        let vcpu = host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, 0, None).unwrap() as u32;
        (host, vm, vcpu)
    }

    #[test]
    fn open_is_capability_gated() {
        let dev = KvmChardev::new();
        assert_eq!(dev.path, "/dev/kvm");
        assert_eq!(dev.open(None), Err(Errno::Eacces));
        assert!(dev.open(Some(KvmAccess::grant_for_test())).is_ok());
    }

    #[test]
    fn api_version_and_mmap_size() {
        let mut host = KvmHost::new();
        assert_eq!(
            host.dispatch(Fd::System, KVM_GET_API_VERSION, 0, None),
            Ok(12)
        );
        // Linux ignores the argument for both queries.
        assert_eq!(
            host.dispatch(Fd::System, KVM_GET_API_VERSION, 1, None),
            Ok(12)
        );
        assert_eq!(
            host.dispatch(Fd::System, KVM_GET_VCPU_MMAP_SIZE, 0, None),
            Ok(VCPU_MMAP_SIZE as i64)
        );
        assert_eq!(
            host.dispatch(Fd::System, KVM_GET_VCPU_MMAP_SIZE, 1, None),
            Ok(VCPU_MMAP_SIZE as i64)
        );
    }

    #[test]
    fn check_extension_is_honest() {
        let host = KvmHost::new();
        assert_eq!(host.check_extension(KVM_CAP_USER_MEMORY, None), 1);
        assert_eq!(host.check_extension(KVM_CAP_IMMEDIATE_EXIT, None), 1);
        assert_eq!(host.check_extension(KVM_CAP_EXT_CPUID, None), 1);
        assert_eq!(
            host.check_extension(KVM_CAP_NR_MEMSLOTS, None),
            MAX_MEMSLOTS as i64
        );
        assert_eq!(
            host.check_extension(KVM_CAP_MAX_VCPUS, None),
            MAX_VCPUS as i64
        );
        // Foundations exist but delivery does not: not advertised.
        assert_eq!(host.check_extension(KVM_CAP_IRQCHIP, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_IRQFD, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_IOEVENTFD, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_IRQ_ROUTING, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_HLT, None), 0);
        assert_eq!(host.check_extension(9999, None), 0);
    }

    #[test]
    fn fd_hierarchy_and_wrong_kind() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        // Duplicate vCPU id, out-of-range id.
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, 0, None),
            Err(Errno::Eexist)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, MAX_VCPUS as u64, None),
            Err(Errno::Einval)
        );
        // VM ioctl on system fd, vCPU ioctl on VM fd, unknown ioctl.
        assert_eq!(
            host.dispatch(Fd::System, KVM_CREATE_VCPU, 0, None),
            Err(Errno::Einval)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_RUN, 0, None),
            Err(Errno::Einval)
        );
        // Unknown KVM ioctl on any fd kind: EINVAL, as Linux.
        assert_eq!(
            host.dispatch(Fd::Vcpu { vm, vcpu }, 0xAEFF, 0, None),
            Err(Errno::Einval)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), 0xAEFF, 0, None),
            Err(Errno::Einval)
        );
        assert_eq!(
            host.dispatch(Fd::System, 0xAEFF, 0, None),
            Err(Errno::Einval)
        );
        // A non-KVM type byte is not ours: ENOTTY.
        assert_eq!(
            host.dispatch(Fd::System, 0x1234, 0, None),
            Err(Errno::Enotty)
        );
        // RUN with no backend: ENOSYS, not fake success; an
        // argument is EINVAL, as in Linux.
        assert_eq!(
            host.dispatch(Fd::Vcpu { vm, vcpu }, KVM_RUN, 0, None),
            Err(Errno::Enosys)
        );
        assert_eq!(
            host.dispatch(Fd::Vcpu { vm, vcpu }, KVM_RUN, 1, None),
            Err(Errno::Einval)
        );
        // CREATE_IRQCHIP: honest ENOSYS (userspace irqchip).
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_CREATE_IRQCHIP, 0, None),
            Err(Errno::Enosys)
        );
        // In-kernel irqchip/PIT/LAPIC state ioctls: ENXIO (no
        // such chip), PIT creation ENOSYS like CREATE_IRQCHIP.
        for cmd in [
            KVM_GET_IRQCHIP,
            KVM_SET_IRQCHIP,
            KVM_GET_PIT,
            KVM_SET_PIT,
            KVM_GET_PIT2,
            KVM_SET_PIT2,
            KVM_REINJECT_CONTROL,
        ] {
            assert_eq!(host.dispatch(Fd::Vm(vm), cmd, 0, None), Err(Errno::Enxio));
        }
        for cmd in [KVM_CREATE_PIT, KVM_CREATE_PIT2] {
            assert_eq!(host.dispatch(Fd::Vm(vm), cmd, 0, None), Err(Errno::Enosys));
        }
        for cmd in [KVM_GET_LAPIC, KVM_SET_LAPIC] {
            assert_eq!(
                host.dispatch(Fd::Vcpu { vm, vcpu }, cmd, 0, None),
                Err(Errno::Enxio)
            );
        }
        // IRQFD/IOEVENTFD assign: caps answer 0 and no
        // eventfd wiring exists, so an assign is honest
        // ENOSYS — never a recorded binding that cannot
        // fire. Malformed requests keep EINVAL, and a
        // deassign of a never-assigned binding is ENODEV.
        let mut irqfd = [0u8; 32];
        put_u32(&mut irqfd, 0, 7); // fd
        put_u32(&mut irqfd, 4, 24); // gsi
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQFD, 0, Some(&mut irqfd)),
            Err(Errno::Enosys)
        );
        put_u32(&mut irqfd, 8, KVM_IRQFD_FLAG_DEASSIGN);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQFD, 0, Some(&mut irqfd)),
            Err(Errno::Enodev)
        );
        put_u32(&mut irqfd, 8, 1 << 9);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQFD, 0, Some(&mut irqfd)),
            Err(Errno::Einval)
        );
        let mut ioeventfd = [0u8; 64];
        put_u64(&mut ioeventfd, 8, 0xfed0_0000); // addr
        put_u32(&mut ioeventfd, 16, 4); // len
        put_u32(&mut ioeventfd, 20, 9); // fd
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IOEVENTFD, 0, Some(&mut ioeventfd)),
            Err(Errno::Enosys)
        );
        put_u32(&mut ioeventfd, 24, KVM_IOEVENTFD_FLAG_DEASSIGN);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IOEVENTFD, 0, Some(&mut ioeventfd)),
            Err(Errno::Enodev)
        );
        put_u32(&mut ioeventfd, 16, 3); // len not a power-of-two size
        put_u32(&mut ioeventfd, 24, 0);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IOEVENTFD, 0, Some(&mut ioeventfd)),
            Err(Errno::Einval)
        );
    }

    /// What waits on a vCPU that was sent `irq` alone.
    fn waiting(irq: PendingIrq) -> crate::irq::PendingIrqs {
        let mut pending = crate::irq::PendingIrqs::default();
        pending.push(irq);
        pending
    }

    #[test]
    fn userspace_irqchip_msi_delivery() {
        let (mut host, vm, _vcpu) = host_with_vm_vcpu();
        // Second vCPU so destination decoding is observable.
        assert_eq!(host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, 1, None), Ok(1));
        let pending = |host: &mut KvmHost, id: u32| {
            host.vm_mut(vm)
                .unwrap()
                .vcpus
                .iter()
                .find(|v| v.id == id)
                .unwrap()
                .pending
                .clone()
        };
        // SIGNAL_MSI addressed to vCPU 1 queues there only.
        let mut msi = [0u8; 32];
        put_u32(&mut msi, 0, 0xfee0_1000);
        put_u32(&mut msi, 8, 0x41);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SIGNAL_MSI, 0, Some(&mut msi)),
            Ok(0)
        );
        assert!(pending(&mut host, 0).is_empty());
        assert_eq!(pending(&mut host, 1), waiting(PendingIrq::Vector(0x41)));
        // Destination naming no vCPU: ENXIO, nothing queued.
        put_u32(&mut msi, 0, 0xfee0_7000);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SIGNAL_MSI, 0, Some(&mut msi)),
            Err(Errno::Enxio)
        );
        // Broadcast reaches both.
        put_u32(&mut msi, 0, 0xfee0_ff00);
        put_u32(&mut msi, 8, 0x42);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SIGNAL_MSI, 0, Some(&mut msi)),
            Ok(0)
        );
        assert_eq!(pending(&mut host, 0), waiting(PendingIrq::Vector(0x42)));
        assert_eq!(pending(&mut host, 1).len(), 2);
        // IRQ_LINE on an unrouted GSI: ENXIO, not fake success.
        let mut line = [0u8; 8];
        put_u32(&mut line, 0, 24);
        put_u32(&mut line, 4, 1);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQ_LINE, 0, Some(&mut line)),
            Err(Errno::Enxio)
        );
        // MSI route for GSI 24 -> vCPU 0, then IRQ_LINE delivers.
        let mut routing = [0u8; 8 + 48];
        put_u32(&mut routing, 0, 1);
        put_u32(&mut routing, 8, 24); // gsi
        put_u32(&mut routing, 12, KVM_IRQ_ROUTING_MSI);
        put_u32(&mut routing, 24, 0xfee0_0000); // address_lo
        put_u32(&mut routing, 32, 0x43); // data
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SET_GSI_ROUTING, 0, Some(&mut routing)),
            Ok(0)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQ_LINE, 0, Some(&mut line)),
            Ok(0)
        );
        assert_eq!(pending(&mut host, 0).len(), 2);
        // Irqchip-pin route: ENXIO at install, old table kept.
        put_u32(&mut routing, 12, KVM_IRQ_ROUTING_IRQCHIP);
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SET_GSI_ROUTING, 0, Some(&mut routing)),
            Err(Errno::Enxio)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_IRQ_LINE, 0, Some(&mut line)),
            Ok(0)
        );
    }

    #[test]
    fn run_area_copy_in_out_round_trips() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        // VMM-written image in (immediate_exit at offset 1),
        // then KVM_RUN answers EINTR and the exit image copies
        // back out with KVM_EXIT_INTR (10) at offset 8.
        let mut image = alloc::vec![0u8; VCPU_MMAP_SIZE];
        image[1] = 1;
        assert!(host.copy_run_area_in(vm, vcpu, &image));
        assert_eq!(
            host.dispatch(Fd::Vcpu { vm, vcpu }, KVM_RUN, 0, None),
            Err(Errno::Eintr)
        );
        let mut out = alloc::vec![0u8; VCPU_MMAP_SIZE];
        assert!(host.copy_run_area_out(vm, vcpu, &mut out));
        assert_eq!(get_u32(&out, 8), 10);
        // Unknown VM/vCPU: false, never a panic or a stale page.
        assert!(!host.copy_run_area_in(vm, 99, &image));
        assert!(!host.copy_run_area_out(99, vcpu, &mut out));
    }

    #[test]
    fn destroy_rolls_back_creation() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        assert!(host.destroy_vcpu(vm, vcpu));
        assert!(!host.destroy_vcpu(vm, vcpu));
        // The id is free to create again after rollback.
        assert_eq!(host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, 0, None), Ok(0));
        assert!(host.destroy_vm(vm));
        assert!(!host.destroy_vm(vm));
        // A stale fd naming the destroyed VM is EINVAL, and
        // the next VM gets a fresh id, never the recycled one.
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_CREATE_VCPU, 0, None),
            Err(Errno::Einval)
        );
        let next = host.dispatch(Fd::System, KVM_CREATE_VM, 0, None).unwrap();
        assert_ne!(next, vm as i64);
    }

    #[test]
    fn memslot_ioctl_round_trip_with_pins() {
        let (mut host, vm, _vcpu) = host_with_vm_vcpu();
        let pins = RangePinValidator {
            allowed: vec![(0x1000_0000, 0x2000_0000)],
            forbidden: vec![],
        };
        let mut buf = [0u8; 32];
        put_u32(&mut buf, 0, 0);
        put_u64(&mut buf, 8, 0);
        put_u64(&mut buf, 16, 0x10_0000);
        put_u64(&mut buf, 24, 0x1000_0000);
        assert_eq!(
            host.dispatch_with_pins(
                Fd::Vm(vm),
                KVM_SET_USER_MEMORY_REGION,
                0,
                Some(&mut buf),
                &pins,
                &mut NoBackend,
                0,
            ),
            Ok(0)
        );
        assert_eq!(host.vm_mut(vm).unwrap().memslots.len(), 1);
        // Without a pin validator the same call is ENOSYS.
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_SET_USER_MEMORY_REGION, 0, Some(&mut buf)),
            Err(Errno::Enosys)
        );
    }

    #[test]
    fn regs_sregs_msrs_cpuid_dispatch() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        let fd = Fd::Vcpu { vm, vcpu };
        // SET_REGS / GET_REGS round trip.
        let mut regs = [0u8; KVM_REGS_SIZE];
        put_u64(&mut regs, 128, 0x7c00); // rip
        host.dispatch(fd, KVM_SET_REGS, 0, Some(&mut regs)).unwrap();
        let mut out = [0u8; KVM_REGS_SIZE];
        host.dispatch(fd, KVM_GET_REGS, 0, Some(&mut out)).unwrap();
        assert_eq!(get_u64(&out, 128), 0x7c00);
        // Short buffer is EFAULT, not a panic.
        let mut short = [0u8; 8];
        assert_eq!(
            host.dispatch(fd, KVM_GET_REGS, 0, Some(&mut short)),
            Err(Errno::Efault)
        );
        // SET_MSRS batch count semantics through dispatch.
        let mut msrs = [0u8; 8 + 2 * 16];
        put_u32(&mut msrs, 0, 2);
        put_u32(&mut msrs, 8, MSR_KVM_STEAL_TIME);
        put_u64(&mut msrs, 16, 0x2000 | KVM_MSR_ENABLED);
        put_u32(&mut msrs, 24, 0x19c);
        assert_eq!(host.dispatch(fd, KVM_SET_MSRS, 0, Some(&mut msrs)), Ok(1));
        // SET_CPUID2 filters VMX out.
        let mut cpuid = [0u8; 8 + 40];
        put_u32(&mut cpuid, 0, 1);
        put_u32(&mut cpuid, 8, 1);
        put_u32(&mut cpuid, 8 + 20, 1 << 5);
        host.dispatch(fd, KVM_SET_CPUID2, 0, Some(&mut cpuid))
            .unwrap();
        let mut cpuid_out = [0u8; 8 + 3 * 40];
        host.dispatch(fd, KVM_GET_CPUID2, 0, Some(&mut cpuid_out))
            .unwrap();
        assert_eq!(get_u32(&cpuid_out, 8 + 20) & (1 << 5), 0);
        // INTERRUPT vector validation.
        let mut irq = [0u8; 4];
        put_u32(&mut irq, 0, 300);
        assert_eq!(
            host.dispatch(fd, KVM_INTERRUPT, 0, Some(&mut irq)),
            Err(Errno::Einval)
        );
        put_u32(&mut irq, 0, 0x41);
        assert_eq!(host.dispatch(fd, KVM_INTERRUPT, 0, Some(&mut irq)), Ok(0));
    }

    #[test]
    fn vcpu_state_ioctls_round_trip() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        let fd = Fd::Vcpu { vm, vcpu };

        // Fresh vCPU: architectural reset images.
        let mut regs = alloc::vec![0u8; KVM_REGS_SIZE];
        host.dispatch(fd, KVM_GET_REGS, 0, Some(&mut regs)).unwrap();
        assert_eq!(get_u64(&regs, 16 * 8), 0xfff0); // rip
        assert_eq!(get_u64(&regs, 17 * 8), 0x2); // rflags
        let mut sregs = alloc::vec![0u8; KVM_SREGS_SIZE];
        host.dispatch(fd, KVM_GET_SREGS, 0, Some(&mut sregs))
            .unwrap();
        assert_eq!(get_u64(&sregs, 0), 0xffff_0000); // cs base
        assert_eq!(u16::from_le_bytes([sregs[12], sregs[13]]), 0xf000);
        assert_eq!(get_u64(&sregs, 224), 0x6000_0010); // cr0
        assert_eq!(get_u64(&sregs, 272), 0xfee0_0900); // apic_base, BSP
        let mut fpu = alloc::vec![0u8; KVM_FPU_SIZE];
        host.dispatch(fd, KVM_GET_FPU, 0, Some(&mut fpu)).unwrap();
        assert_eq!(u16::from_le_bytes([fpu[128], fpu[129]]), 0x037f); // fcw
        assert_eq!(get_u32(&fpu, 408), 0x1f80); // mxcsr
        let mut xcrs = alloc::vec![0u8; KVM_XCRS_SIZE];
        host.dispatch(fd, KVM_GET_XCRS, 0, Some(&mut xcrs)).unwrap();
        assert_eq!(get_u32(&xcrs, 0), 1); // nr_xcrs
        assert_eq!(get_u32(&xcrs, 8), 0); // XCR0 index
        assert_eq!(get_u64(&xcrs, 16), 1); // XCR0 reset value
        let mut dbg = alloc::vec![0u8; KVM_DEBUGREGS_SIZE];
        host.dispatch(fd, KVM_GET_DEBUGREGS, 0, Some(&mut dbg))
            .unwrap();
        assert_eq!(get_u64(&dbg, 32), 0xffff_0ff0); // dr6 reset
        assert_eq!(get_u64(&dbg, 40), 0x400); // dr7 reset

        // XSAVE round trip: pattern everywhere except the
        // XSAVE header reserved bytes (528..576), which must
        // stay zero. Bytes past the 4096 region are untouched
        // (no XSAVE2 extra[] tail).
        let mut xsave = alloc::vec![0u8; KVM_XSAVE_SIZE + 64];
        for (i, b) in xsave[..KVM_XSAVE_SIZE].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        for b in &mut xsave[528..576] {
            *b = 0;
        }
        for b in &mut xsave[KVM_XSAVE_SIZE..] {
            *b = 0xa5;
        }
        host.dispatch(fd, KVM_SET_XSAVE, 0, Some(&mut xsave))
            .unwrap();
        let mut xsave_out = alloc::vec![0xa5u8; KVM_XSAVE_SIZE + 64];
        host.dispatch(fd, KVM_GET_XSAVE, 0, Some(&mut xsave_out))
            .unwrap();
        assert_eq!(xsave_out[..KVM_XSAVE_SIZE], xsave[..KVM_XSAVE_SIZE]);
        assert!(xsave_out[KVM_XSAVE_SIZE..].iter().all(|&b| b == 0xa5));
        // Nonzero header reserved bytes are EINVAL, and the
        // stored image is unchanged by the refused SET.
        xsave[528] = 1;
        assert_eq!(
            host.dispatch(fd, KVM_SET_XSAVE, 0, Some(&mut xsave)),
            Err(Errno::Einval)
        );
        xsave[528] = 0;

        // FPU is a view of the XSAVE legacy area: SET_FPU
        // lands in the image, GET_FPU reads it back, and
        // extended state past 512 survives SET_FPU.
        let mut fpu_in = alloc::vec![0u8; KVM_FPU_SIZE];
        for (i, b) in fpu_in.iter_mut().enumerate() {
            *b = (i % 239) as u8;
        }
        fpu_in[133] = 0xff; // pad1 ignored
        put_u32(&mut fpu_in, 412, 0xffff_ffff); // pad2 ignored
        host.dispatch(fd, KVM_SET_FPU, 0, Some(&mut fpu_in))
            .unwrap();
        let mut fpu_out = alloc::vec![0u8; KVM_FPU_SIZE];
        host.dispatch(fd, KVM_GET_FPU, 0, Some(&mut fpu_out))
            .unwrap();
        fpu_in[133] = 0;
        put_u32(&mut fpu_in, 412, 0);
        assert_eq!(fpu_out, fpu_in);
        let mut xsave_out2 = alloc::vec![0u8; KVM_XSAVE_SIZE];
        host.dispatch(fd, KVM_GET_XSAVE, 0, Some(&mut xsave_out2))
            .unwrap();
        assert_eq!(xsave_out2[512..], xsave[512..KVM_XSAVE_SIZE]);
        // Legacy coherence: fcw/mxcsr/st/xmm in the image are
        // the FPU values just installed.
        assert_eq!(xsave_out2[0..2], fpu_in[128..130]);
        assert_eq!(xsave_out2[24..28], fpu_in[408..412]);
        assert_eq!(xsave_out2[32..160], fpu_in[0..128]);
        assert_eq!(xsave_out2[160..416], fpu_in[152..408]);

        // XCRS round trip at the 16-entry bound; 17 is
        // EINVAL, nonzero flags are EINVAL, and a refused
        // SET leaves the stored entries unchanged.
        let mut xcrs_in = alloc::vec![0u8; KVM_XCRS_SIZE];
        put_u32(&mut xcrs_in, 0, 16);
        for i in 0..16 {
            put_u32(&mut xcrs_in, 8 + i * 16, i as u32);
            put_u64(&mut xcrs_in, 16 + i * 16, 0x1000 + i as u64);
        }
        host.dispatch(fd, KVM_SET_XCRS, 0, Some(&mut xcrs_in))
            .unwrap();
        let mut xcrs_out = alloc::vec![0u8; KVM_XCRS_SIZE];
        host.dispatch(fd, KVM_GET_XCRS, 0, Some(&mut xcrs_out))
            .unwrap();
        assert_eq!(xcrs_out, xcrs_in);
        put_u32(&mut xcrs_in, 0, 17);
        assert_eq!(
            host.dispatch(fd, KVM_SET_XCRS, 0, Some(&mut xcrs_in)),
            Err(Errno::Einval)
        );
        put_u32(&mut xcrs_in, 0, 1);
        put_u32(&mut xcrs_in, 4, 1); // flags
        assert_eq!(
            host.dispatch(fd, KVM_SET_XCRS, 0, Some(&mut xcrs_in)),
            Err(Errno::Einval)
        );
        let mut xcrs_out2 = alloc::vec![0u8; KVM_XCRS_SIZE];
        host.dispatch(fd, KVM_GET_XCRS, 0, Some(&mut xcrs_out2))
            .unwrap();
        assert_eq!(get_u32(&xcrs_out2, 0), 16);

        // DEBUGREGS round trip; flags nonzero and dr6/dr7
        // past 32 bits are EINVAL (Linux), reserved marshals
        // back as zero.
        let mut dbg_in = alloc::vec![0u8; KVM_DEBUGREGS_SIZE];
        for i in 0..4 {
            put_u64(&mut dbg_in, i * 8, 0xdead_0000 + i as u64);
        }
        put_u64(&mut dbg_in, 32, 0xffff_0ff1);
        put_u64(&mut dbg_in, 40, 0x400 | 0x1);
        put_u64(&mut dbg_in, 56, 0xffff_ffff); // reserved ignored
        host.dispatch(fd, KVM_SET_DEBUGREGS, 0, Some(&mut dbg_in))
            .unwrap();
        let mut dbg_out = alloc::vec![0u8; KVM_DEBUGREGS_SIZE];
        host.dispatch(fd, KVM_GET_DEBUGREGS, 0, Some(&mut dbg_out))
            .unwrap();
        put_u64(&mut dbg_in, 56, 0);
        assert_eq!(dbg_out, dbg_in);
        put_u64(&mut dbg_in, 48, 1); // flags must be cleared
        assert_eq!(
            host.dispatch(fd, KVM_SET_DEBUGREGS, 0, Some(&mut dbg_in)),
            Err(Errno::Einval)
        );
        put_u64(&mut dbg_in, 48, 0);
        put_u64(&mut dbg_in, 40, 1 << 32); // dr7 past 32 bits
        assert_eq!(
            host.dispatch(fd, KVM_SET_DEBUGREGS, 0, Some(&mut dbg_in)),
            Err(Errno::Einval)
        );

        // Short buffers are EFAULT; wrong fd kind is EINVAL.
        let mut short = [0u8; 8];
        assert_eq!(
            host.dispatch(fd, KVM_GET_XSAVE, 0, Some(&mut short)),
            Err(Errno::Efault)
        );
        assert_eq!(
            host.dispatch(Fd::Vm(vm), KVM_GET_XSAVE, 0, Some(&mut xsave_out)),
            Err(Errno::Einval)
        );
        assert_eq!(
            host.dispatch(Fd::System, KVM_GET_FPU, 0, Some(&mut fpu_out)),
            Err(Errno::Einval)
        );

        // Stored-but-not-applied: caps answer 0 until the
        // backend applies this state on guest entry.
        assert_eq!(host.check_extension(KVM_CAP_XSAVE, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_XCRS, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_DEBUGREGS, None), 0);
        assert_eq!(host.check_extension(KVM_CAP_XSAVE2, None), 0);
    }

    #[test]
    fn msr_index_list_and_supported_cpuid() {
        let mut host = KvmHost::new();
        let mut buf = alloc::vec![0u8; 4 + 64 * 4];
        host.dispatch(Fd::System, KVM_GET_MSR_INDEX_LIST, 0, Some(&mut buf))
            .unwrap();
        assert_eq!(get_u32(&buf, 0) as usize, crate::vcpu::MSR_ALLOWLIST.len());
        let mut cpuid = [0u8; 8 + 16 * 40];
        host.dispatch(Fd::System, KVM_GET_SUPPORTED_CPUID, 0, Some(&mut cpuid))
            .unwrap();
        if cfg!(target_arch = "x86_64") {
            // Dispatch-policy leaves + hypervisor leaves.
            assert_eq!(get_u32(&cpuid, 0), 8);
            assert_eq!(get_u32(&cpuid, 8), 0); // leaf 0 first
            assert_eq!(get_u32(&cpuid, 8 + 40), 1); // then leaf 1
                                                    // Leaf 1 ECX (entry offset 20): VMX hidden,
                                                    // hypervisor bit set, whatever the host has.
            let ecx = get_u32(&cpuid, 8 + 40 + 20);
            assert_eq!(ecx & (1 << 5), 0);
            assert_ne!(ecx & (1 << 31), 0);
        } else {
            assert_eq!(get_u32(&cpuid, 0), 2); // hypervisor leaves only
        }
        // Nothing is software-emulated for nested guests.
        host.dispatch(Fd::System, KVM_GET_EMULATED_CPUID, 0, Some(&mut cpuid))
            .unwrap();
        assert_eq!(get_u32(&cpuid, 0), 0);
    }

    #[test]
    fn clock_and_mp_state_dispatch() {
        let (mut host, vm, vcpu) = host_with_vm_vcpu();
        let mut clock = [0u8; 48];
        put_u64(&mut clock, 0, 5_000_000);
        put_u32(&mut clock, 8, KVM_CLOCK_TSC_STABLE);
        host.dispatch(Fd::Vm(vm), KVM_SET_CLOCK, 0, Some(&mut clock))
            .unwrap();
        let mut out = [0u8; 48];
        host.dispatch(Fd::Vm(vm), KVM_GET_CLOCK, 0, Some(&mut out))
            .unwrap();
        assert_eq!(get_u64(&out, 0), 5_000_000);
        assert_eq!(get_u32(&out, 8), KVM_CLOCK_TSC_STABLE);
        // Timed dispatch: SET at t=10ms, GET at t=12.5ms
        // reads the SET value plus 2.5ms — the clock ticks
        // instead of returning the frozen SET image.
        // host_tsc is read from offset 24, and only with
        // KVM_CLOCK_HOST_TSC.
        let mut timed = [0u8; 48];
        put_u64(&mut timed, 0, 7_000_000);
        put_u32(&mut timed, 8, KVM_CLOCK_HOST_TSC);
        put_u64(&mut timed, 24, 0x1122_3344);
        put_u64(&mut timed, 32, 0xdead); // pad: must be ignored
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_SET_CLOCK,
                0,
                Some(&mut timed),
                &NoPinValidator,
                10_000_000,
            )
            .unwrap();
        assert_eq!(host.vm_mut(vm).unwrap().clock.host_tsc_at_set, 0x1122_3344);
        let mut out = [0u8; 48];
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_GET_CLOCK,
                0,
                Some(&mut out),
                &NoPinValidator,
                12_500_000,
            )
            .unwrap();
        assert_eq!(get_u64(&out, 0), 9_500_000);
        // host_tsc was anchored but the platform frequency
        // is unknown, so the field stays unclaimed.
        assert_eq!(get_u32(&out, 8), 0);
        assert_eq!(get_u64(&out, 24), 0);
        // With a platform frequency and a realtime anchor,
        // GET_CLOCK reports both fields advanced by the
        // elapsed 2.5ms (7.5M ticks at 3 GHz).
        host.set_host_tsc_khz(3_000_000);
        let mut full = [0u8; 48];
        put_u64(&mut full, 0, 7_000_000);
        put_u32(
            &mut full,
            8,
            KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC,
        );
        put_u64(&mut full, 16, 1_700_000_000_007_000_000);
        put_u64(&mut full, 24, 9_000_000_000);
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_SET_CLOCK,
                0,
                Some(&mut full),
                &NoPinValidator,
                10_000_000,
            )
            .unwrap();
        let mut out = [0u8; 48];
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_GET_CLOCK,
                0,
                Some(&mut out),
                &NoPinValidator,
                12_500_000,
            )
            .unwrap();
        assert_eq!(get_u64(&out, 0), 9_500_000);
        assert_eq!(
            get_u32(&out, 8),
            KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC
        );
        assert_eq!(get_u64(&out, 16), 1_700_000_000_009_500_000);
        assert_eq!(get_u64(&out, 24), 9_007_500_000);
        // A later SET without the anchor flags clears both
        // claims again — no stale realtime/host_tsc.
        let mut bare = [0u8; 48];
        put_u64(&mut bare, 0, 0);
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_SET_CLOCK,
                0,
                Some(&mut bare),
                &NoPinValidator,
                20_000_000,
            )
            .unwrap();
        let mut out = [0u8; 48];
        host.vm_mut(vm)
            .unwrap()
            .dispatch_at(
                KVM_GET_CLOCK,
                0,
                Some(&mut out),
                &NoPinValidator,
                21_000_000,
            )
            .unwrap();
        assert_eq!(get_u32(&out, 8), 0);
        assert_eq!(get_u64(&out, 16), 0);
        assert_eq!(get_u64(&out, 24), 0);
        let fd = Fd::Vcpu { vm, vcpu };
        let mut mp = [0u8; 4];
        put_u32(&mut mp, 0, KVM_MP_STATE_HALTED);
        host.dispatch(fd, KVM_SET_MP_STATE, 0, Some(&mut mp))
            .unwrap();
        let mut mp_out = [0u8; 4];
        host.dispatch(fd, KVM_GET_MP_STATE, 0, Some(&mut mp_out))
            .unwrap();
        assert_eq!(get_u32(&mp_out, 0), KVM_MP_STATE_HALTED);
        put_u32(&mut mp, 0, KVM_MP_STATE_SIPI_RECEIVED);
        assert_eq!(
            host.dispatch(fd, KVM_SET_MP_STATE, 0, Some(&mut mp)),
            Err(Errno::Einval)
        );
        // STOPPED (suspend) round-trips, and resuming marks
        // the VM clock guest-stopped so pvclock production
        // carries PVCLOCK_GUEST_STOPPED until SET_CLOCK.
        assert!(!host.vm_mut(vm).unwrap().clock.guest_stopped);
        put_u32(&mut mp, 0, KVM_MP_STATE_STOPPED);
        host.dispatch(fd, KVM_SET_MP_STATE, 0, Some(&mut mp))
            .unwrap();
        host.dispatch(fd, KVM_GET_MP_STATE, 0, Some(&mut mp_out))
            .unwrap();
        assert_eq!(get_u32(&mp_out, 0), KVM_MP_STATE_STOPPED);
        put_u32(&mut mp, 0, KVM_MP_STATE_RUNNABLE);
        host.dispatch(fd, KVM_SET_MP_STATE, 0, Some(&mut mp))
            .unwrap();
        host.dispatch(fd, KVM_GET_MP_STATE, 0, Some(&mut mp_out))
            .unwrap();
        assert_eq!(get_u32(&mp_out, 0), KVM_MP_STATE_RUNNABLE);
        assert!(host.vm_mut(vm).unwrap().clock.guest_stopped);
        // SET_CLOCK re-anchor clears the stopped warning.
        let mut bare = [0u8; 48];
        host.dispatch(Fd::Vm(vm), KVM_SET_CLOCK, 0, Some(&mut bare))
            .unwrap();
        assert!(!host.vm_mut(vm).unwrap().clock.guest_stopped);
    }

    #[test]
    fn per_vm_dispatch_needs_no_host() {
        // Seam 2/5: VM/vCPU dispatch is a method on the VM
        // alone, so the bridge can lock per VM. Two VMs driven
        // independently share nothing.
        let mut a = Vm::new(0);
        let mut b = Vm::new(1);
        assert_eq!(a.dispatch(KVM_CREATE_VCPU, 0, None, &NoPinValidator), Ok(0));
        assert_eq!(b.dispatch(KVM_CREATE_VCPU, 0, None, &NoPinValidator), Ok(0));
        // Destroying a's vCPU leaves b's intact.
        assert!(a.destroy_vcpu(0));
        let mut regs = alloc::vec![0u8; KVM_REGS_SIZE];
        assert_eq!(
            a.dispatch_vcpu(0, KVM_GET_REGS, 0, Some(&mut regs), &mut NoBackend, 0),
            Err(Errno::Einval)
        );
        assert_eq!(
            b.dispatch_vcpu(0, KVM_GET_REGS, 0, Some(&mut regs), &mut NoBackend, 0),
            Ok(0)
        );
        // System queries are stateless; only CREATE_VM is the
        // registry's (None), everything else answers lock-free.
        assert_eq!(KvmHost::dispatch_system_query(KVM_CREATE_VM, 0, None), None);
        assert_eq!(
            KvmHost::dispatch_system_query(KVM_GET_API_VERSION, 0, None),
            Some(Ok(KVM_API_VERSION as i64))
        );
        assert_eq!(
            KvmHost::dispatch_system_query(KVM_RUN, 0, None),
            Some(Err(Errno::Einval))
        );
    }

    /// Backend replaying a scripted exit sequence, recording
    /// the `hypercall.ret` word visible at each entry. Told to
    /// stop, it takes the answer it waits for and enters no more.
    struct ScriptBackend {
        exits: alloc::vec::Vec<crate::vcpu::Exit>,
        rets_seen: alloc::vec::Vec<u64>,
        owed: bool,
    }

    impl ScriptBackend {
        fn new(exits: alloc::vec::Vec<crate::vcpu::Exit>) -> Self {
            Self {
                exits,
                rets_seen: alloc::vec::Vec::new(),
                owed: false,
            }
        }
    }

    impl VcpuBackend for ScriptBackend {
        fn run(
            &mut self,
            vcpu: &mut Vcpu,
            _memslots: &MemslotRegistry,
        ) -> KvmResult<crate::vcpu::Exit> {
            self.rets_seen.push(get_u64(&vcpu.run_area, 88));
            if vcpu.stop_before_entry() {
                self.owed = false;
                return Ok(crate::vcpu::Exit::Intr);
            }
            let exit = self.exits.remove(0);
            self.owed = matches!(exit, crate::vcpu::Exit::Hypercall { .. });
            Ok(exit)
        }

        fn owes_completion(&self) -> bool {
            self.owed
        }
    }

    fn hypercall_exit(nr: u64, args: [u64; 4]) -> crate::vcpu::Exit {
        crate::vcpu::Exit::Hypercall {
            nr,
            args: [args[0], args[1], args[2], args[3], 0, 0],
            longmode: true,
        }
    }

    #[test]
    fn pv_send_ipi_and_kick_cpu_serviced_in_kernel() {
        let mut vm = Vm::new(0);
        for id in 0..3u32 {
            assert_eq!(
                vm.dispatch(KVM_CREATE_VCPU, u64::from(id), None, &NoPinValidator),
                Ok(i64::from(id))
            );
        }
        vm.vcpus[2].thread_state = crate::vcpu::VcpuThreadState::BlockedHlt;
        let mut backend = ScriptBackend::new(alloc::vec![
            // SEND_IPI: bitmap bits 1,2 from min 0, vector
            // 0x41 — vCPUs 1 and 2, not the sender.
            hypercall_exit(KVM_HC_SEND_IPI, [0b110, 0, 0, 0x41]),
            // KICK_CPU vCPU 2 (halted), then an ICR with a
            // delivery-mode bit: -EINVAL, nothing injected.
            hypercall_exit(KVM_HC_KICK_CPU, [2, 0, 0, 0]),
            hypercall_exit(KVM_HC_SEND_IPI, [0b010, 0, 0, 0x41 | (1 << 8)]),
            // An exception's vector: counted, never delivered.
            hypercall_exit(KVM_HC_SEND_IPI, [0b010, 0, 0, 14]),
            crate::vcpu::Exit::Hlt,
        ]);
        assert_eq!(
            vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut backend, 0),
            Ok(0)
        );
        // One KVM_RUN consumed all four hypercalls plus the
        // HLT; each re-entry saw the previous return value.
        assert_eq!(backend.rets_seen, alloc::vec![0, 2, 0, (-22i64) as u64, 1]);
        assert!(vm.vcpus[0].pending.is_empty());
        assert_eq!(vm.vcpus[1].pending, waiting(PendingIrq::Vector(0x41)));
        assert_eq!(vm.vcpus[2].pending, waiting(PendingIrq::Vector(0x41)));
        // KICK woke the halted vCPU; the later HLT exit was
        // the sender's, not vCPU 2's.
        assert_eq!(
            vm.vcpus[2].thread_state,
            crate::vcpu::VcpuThreadState::Runnable
        );
    }

    /// What only the host has to do is not an exit for the VMM,
    /// and every hypercall is finished when the run ends for it.
    #[test]
    fn host_side_ends_of_a_run_ask_for_another() {
        let mut vm = Vm::new(0);
        assert_eq!(
            vm.dispatch(KVM_CREATE_VCPU, 0, None, &NoPinValidator),
            Ok(0)
        );
        let mut exits = alloc::vec![crate::vcpu::Exit::Intr];
        for _ in 0..=MAX_PV_HYPERCALLS_PER_RUN {
            exits.push(hypercall_exit(KVM_HC_SEND_IPI, [1, 0, 0, 0x41]));
        }
        exits.push(crate::vcpu::Exit::Hlt);
        let mut backend = ScriptBackend::new(exits);
        let mut run = || vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut backend, 0);
        assert_eq!(run(), Ok(KVM_RUN_AGAIN));
        assert_eq!(run(), Ok(KVM_RUN_AGAIN));
        assert!(!backend.owes_completion());
        assert_eq!(backend.rets_seen[1 + MAX_PV_HYPERCALLS_PER_RUN], 1);
        assert_eq!(get_u32(&vm.vcpus[0].run_area, 8), 10); // KVM_EXIT_INTR
        assert_eq!(
            vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut backend, 0),
            Ok(0)
        );
    }

    #[test]
    fn unknown_hypercall_is_enosys_for_the_guest() {
        let mut vm = Vm::new(0);
        assert_eq!(
            vm.dispatch(KVM_CREATE_VCPU, 0, None, &NoPinValidator),
            Ok(0)
        );
        let mut backend = ScriptBackend::new(alloc::vec![
            hypercall_exit(999, [1, 2, 3, 4]),
            hypercall_exit(KVM_HC_VAPIC_POLL_IRQ, [0; 4]),
            crate::vcpu::Exit::Hlt,
        ]);
        assert_eq!(
            vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut backend, 0),
            Ok(0)
        );
        // The guest goes on with the answer; the VMM sees the HLT.
        assert_eq!(backend.rets_seen, alloc::vec![0, (-1000i64) as u64, 0]);
        assert_eq!(get_u32(&vm.vcpus[0].run_area, 8), 5); // KVM_EXIT_HLT
    }
}

/// KVM GET/SET_MSRS allowlist decision (#3436; Linux
/// `kvm_get_msr` / msr-based feature reporting, arch/x86/kvm/x86.c):
/// a VMM may save/restore only MSRs on the allowlist; unknown MSRs
/// fail the whole ioctl with the index of the first bad entry
/// (nmsrs returns entries processed). Reserved-bit validation per
/// MSR keeps a crafted restore from programming impossible state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmMsrRule {
    pub index: u32,
    /// Bits that must be zero on SET.
    pub reserved_mask: u64,
    /// Read-only MSRs refuse SET.
    pub read_only: bool,
}

pub const MSR_IA32_TSC: u32 = 0x10;
pub const MSR_IA32_APICBASE: u32 = 0x1B;
pub const MSR_IA32_FEATURE_CONTROL: u32 = 0x3A;
pub const MSR_IA32_SPEC_CTRL: u32 = 0x48;
pub const MSR_IA32_PRED_CMD: u32 = 0x49;
pub const MSR_IA32_TSC_AUX: u32 = 0xC000_0103;
pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_CSTAR: u32 = 0xC000_0083;
pub const MSR_SYSCALL_MASK: u32 = 0xC000_0084;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
pub const MSR_GS_BASE: u32 = 0xC000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const MSR_IA32_SYSENTER_CS: u32 = 0x174;
pub const MSR_IA32_SYSENTER_ESP: u32 = 0x175;
pub const MSR_IA32_SYSENTER_EIP: u32 = 0x176;
pub const MSR_KVM_WALL_CLOCK_NEW: u32 = 0x4B56_4D00;
pub const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
pub const MSR_KVM_ASYNC_PF_EN: u32 = 0x4B56_4D02;
pub const MSR_KVM_STEAL_TIME: u32 = 0x4B56_4D03;
pub const MSR_KVM_PV_EOI_EN: u32 = 0x4B56_4D04;
pub const MSR_KVM_POLL_CONTROL: u32 = 0x4B56_4D05;

pub const KVM_MSR_ALLOWLIST: &[KvmMsrRule] = &[
    KvmMsrRule {
        index: MSR_IA32_TSC,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_APICBASE,
        reserved_mask: !0xFFFF_F000,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_FEATURE_CONTROL,
        reserved_mask: !0xFF,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_SPEC_CTRL,
        reserved_mask: !0x3,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_PRED_CMD,
        reserved_mask: !0x1,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_TSC_AUX,
        reserved_mask: !0xFFFF_FFFF,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_EFER,
        reserved_mask: !0xD01,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_STAR,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_LSTAR,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_CSTAR,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_SYSCALL_MASK,
        reserved_mask: !0xFFFF_FFFF,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_FS_BASE,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_GS_BASE,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_KERNEL_GS_BASE,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_SYSENTER_CS,
        reserved_mask: !0xFFFF,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_SYSENTER_ESP,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_IA32_SYSENTER_EIP,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_KVM_WALL_CLOCK_NEW,
        reserved_mask: !0xFFFF_FFFF,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_KVM_SYSTEM_TIME_NEW,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_KVM_STEAL_TIME,
        reserved_mask: 0,
        read_only: false,
    },
    KvmMsrRule {
        index: MSR_KVM_POLL_CONTROL,
        reserved_mask: !0x1,
        read_only: false,
    },
];

pub fn kvm_msr_rule(index: u32) -> Option<&'static KvmMsrRule> {
    KVM_MSR_ALLOWLIST.iter().find(|rule| rule.index == index)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmMsrVerdict {
    Admit,
    RefuseUnknownMsr,
    RefuseReadOnly,
    RefuseReservedBits(u64),
}

pub fn kvm_msr_set_verdict(index: u32, value: u64) -> KvmMsrVerdict {
    match kvm_msr_rule(index) {
        None => KvmMsrVerdict::RefuseUnknownMsr,
        Some(rule) => {
            if rule.read_only {
                KvmMsrVerdict::RefuseReadOnly
            } else if value & rule.reserved_mask != 0 {
                KvmMsrVerdict::RefuseReservedBits(value & rule.reserved_mask)
            } else {
                KvmMsrVerdict::Admit
            }
        }
    }
}

pub fn kvm_msr_get_verdict(index: u32) -> KvmMsrVerdict {
    if kvm_msr_rule(index).is_some() {
        KvmMsrVerdict::Admit
    } else {
        KvmMsrVerdict::RefuseUnknownMsr
    }
}

/// Batch semantics: entries are processed in order; the return
/// value is the count processed before the first failure, so a VMM
/// can tell exactly which entry was refused.
pub fn kvm_msrs_batch_processed(entries: &[(u32, u64)]) -> usize {
    let mut processed = 0;
    for (index, value) in entries {
        if kvm_msr_set_verdict(*index, *value) != KvmMsrVerdict::Admit {
            break;
        }
        processed += 1;
    }
    processed
}

/// Canonical-address check for base MSRs (FS/GS/LSTAR): a
/// non-canonical value #GPs on WRMSR in the guest and must be
/// refused on restore.
pub const fn msr_value_canonical(value: u64, linear_bits: u32) -> bool {
    msr_value_sign_extended(value, linear_bits) == value
}

/// `value` with its bits above `linear_bits` made copies of the
/// highest one below them (Linux `__canonical_address`).
pub const fn msr_value_sign_extended(value: u64, linear_bits: u32) -> u64 {
    let shift = 64 - linear_bits;
    (((value << shift) as i64) >> shift) as u64
}

#[cfg(test)]
mod wave3_kvm_msr_allowlist_tests {
    use super::*;

    #[test]
    fn allowlist_and_reserved_bits() {
        assert_eq!(
            kvm_msr_set_verdict(MSR_IA32_TSC, 12345),
            KvmMsrVerdict::Admit
        );
        assert_eq!(
            kvm_msr_set_verdict(MSR_IA32_SPEC_CTRL, 0x4),
            KvmMsrVerdict::RefuseReservedBits(0x4)
        );
        assert_eq!(
            kvm_msr_set_verdict(0xDEAD, 0),
            KvmMsrVerdict::RefuseUnknownMsr
        );
        assert_eq!(kvm_msr_get_verdict(MSR_EFER), KvmMsrVerdict::Admit);
    }

    #[test]
    fn batch_stops_at_first_failure() {
        let entries = [(MSR_IA32_TSC, 1), (0xDEAD, 2), (MSR_EFER, 0x500)];
        assert_eq!(kvm_msrs_batch_processed(&entries), 1);
        let entries = [(MSR_IA32_TSC, 1), (MSR_EFER, 0x500)];
        assert_eq!(kvm_msrs_batch_processed(&entries), 2);
    }

    #[test]
    fn canonical_check() {
        assert!(msr_value_canonical(0xFFFF_8000_0000_0000, 48));
        assert!(msr_value_canonical(0x0000_7FFF_FFFF_FFFF, 48));
        assert!(!msr_value_canonical(0x0000_8000_0000_0000, 48));
        assert!(msr_value_canonical(0x0000_8000_0000_0000, 57));
        assert_eq!(
            msr_value_sign_extended(0x1234_8000_0000_0000, 48),
            0xFFFF_8000_0000_0000
        );
    }
}

/// In-kernel irqchip creation admission (#3436 P3b): `KVM_CREATE_IRQCHIP`
/// may succeed only when LAPIC, IOAPIC and PIC delivery are all wired
/// into the run loop; the register models in `irqchip.rs` alone do not
/// deliver. Until then the honest answer stays ENOSYS and
/// `KVM_CAP_IRQCHIP` stays 0 — this verdict is the single gate both
/// the cap report and the ioctl consult, so they cannot diverge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqchipWiring {
    pub lapic_delivery: bool,
    pub ioapic_delivery: bool,
    pub pic_delivery: bool,
    pub pit_delivery: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqchipVerdict {
    Admit,
    RefuseUnwired {
        lapic: bool,
        ioapic: bool,
        pic: bool,
    },
}

pub const fn irqchip_create_verdict(w: IrqchipWiring) -> IrqchipVerdict {
    if w.lapic_delivery && w.ioapic_delivery && w.pic_delivery {
        IrqchipVerdict::Admit
    } else {
        IrqchipVerdict::RefuseUnwired {
            lapic: !w.lapic_delivery,
            ioapic: !w.ioapic_delivery,
            pic: !w.pic_delivery,
        }
    }
}

/// `KVM_CAP_IRQCHIP` / `KVM_CAP_PIT` values from the same wiring:
/// PIT cap additionally needs PIT delivery, not just the irqchip.
pub const fn irqchip_cap_value(w: IrqchipWiring) -> u32 {
    matches!(irqchip_create_verdict(w), IrqchipVerdict::Admit) as u32
}
pub const fn pit_cap_value(w: IrqchipWiring) -> u32 {
    (irqchip_cap_value(w) == 1 && w.pit_delivery) as u32
}

/// Migration completeness decision (#3436 P5): a VM state snapshot is
/// migration-complete only when every named state class is captured;
/// a partial snapshot must be refused by name, never restored as if
/// whole. Classes mirror the Linux save/restore surface this crate
/// models (regs/sregs/MSRs/CPUID/clock/irqchip/memslot dirty log).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationState {
    pub regs: bool,
    pub sregs: bool,
    pub msrs: bool,
    pub cpuid: bool,
    pub clock: bool,
    pub irqchip: bool,
    pub dirty_log: bool,
    pub vcpus_stopped: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationVerdict {
    Complete,
    RefuseRunning,
    RefuseIncomplete(MigrationState),
}

pub const fn migration_verdict(s: MigrationState) -> MigrationVerdict {
    if !s.vcpus_stopped {
        return MigrationVerdict::RefuseRunning;
    }
    let missing = MigrationState {
        regs: !s.regs,
        sregs: !s.sregs,
        msrs: !s.msrs,
        cpuid: !s.cpuid,
        clock: !s.clock,
        irqchip: !s.irqchip,
        dirty_log: !s.dirty_log,
        vcpus_stopped: false,
    };
    if missing.regs
        || missing.sregs
        || missing.msrs
        || missing.cpuid
        || missing.clock
        || missing.irqchip
        || missing.dirty_log
    {
        MigrationVerdict::RefuseIncomplete(missing)
    } else {
        MigrationVerdict::Complete
    }
}

#[cfg(test)]
mod lane8_host_tests {
    use super::*;
    #[test]
    fn irqchip_gate_and_caps_agree() {
        let none = IrqchipWiring::default();
        assert!(matches!(
            irqchip_create_verdict(none),
            IrqchipVerdict::RefuseUnwired { .. }
        ));
        assert_eq!(irqchip_cap_value(none), 0);
        assert_eq!(pit_cap_value(none), 0);
        let full = IrqchipWiring {
            lapic_delivery: true,
            ioapic_delivery: true,
            pic_delivery: true,
            pit_delivery: false,
        };
        assert_eq!(irqchip_create_verdict(full), IrqchipVerdict::Admit);
        assert_eq!(irqchip_cap_value(full), 1);
        assert_eq!(pit_cap_value(full), 0);
    }
    #[test]
    fn migration_completeness() {
        let full = MigrationState {
            regs: true,
            sregs: true,
            msrs: true,
            cpuid: true,
            clock: true,
            irqchip: true,
            dirty_log: true,
            vcpus_stopped: true,
        };
        assert_eq!(migration_verdict(full), MigrationVerdict::Complete);
        assert_eq!(
            migration_verdict(MigrationState {
                vcpus_stopped: false,
                ..full
            }),
            MigrationVerdict::RefuseRunning
        );
        match migration_verdict(MigrationState {
            clock: false,
            dirty_log: false,
            ..full
        }) {
            MigrationVerdict::RefuseIncomplete(m) => {
                assert!(m.clock && m.dirty_log && !m.regs);
            }
            other => panic!("{other:?}"),
        }
    }
}
