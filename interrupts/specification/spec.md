# interrupts — Specification

> Status: **v1.0** (Stage 3 design lock). v0.1 covered routing
> + UIPI; v1.0 locks the `wait_for_irq` async surface, the
> `Cap<IrqVector, _>` mint flow, the missed-wake protocol the
> drivers framework relies on, and the per-vector quota.

## 1. Purpose & scope

**Owns:** IRQ routing table, UIPI enable / delivery setup, GICv3 ITS
programming, kernel fallback trap path when UIPI isn't available or for
drivers not opted in to it.

**Does NOT own:** Trap entry (`frame/` provides it), driver-specific
handling (drivers do that after the dispatch).

## 2. Assumptions

- `frame/` provides the vector table; we install handlers into it.
- `memory/` has allocated per-CPU APIC / GIC MMIO regions.
- `capabilities/` will gate IRQ registration (`Cap<Irq(n), Own>`) in Stage 3.

## 3. Public interface

Every x86 CPU's LAPIC timer is its own one-shot clockevent (Linux
`setup_APIC_timer`): TSC-deadline when CPUID.01H:ECX[24] is set
(`lapic_next_deadline`), otherwise the LVT one-shot mode loading `TMICT`
(`lapic_next_event`, divide 16). The TMICT rate is measured once on the boot
CPU in `init_bsp`, before any AP starts, against the TSC
(`calibrate_APIC_clock`; `apic::lapic_timer_scale()` returns the
`narf_lib::clockevent_scale::ClockEventScale`), and shared by every CPU.
Conversion clamps to Linux's LAPIC range (`0xF..=0x7FFF_FFFF` ticks) and is
biased so the timer never fires before the requested deadline; the armed time
recorded for re-arm decisions is the latest the countdown can expire, so a
re-arm never cancels an imminent interrupt. `apic::start_timer(vector,
initial_count)` starts the TMICT one-shot with a software tick every
`initial_count` divide-16 ticks; only a timer that failed calibration falls back
to the hardware periodic InitialCount mode. `apic::local_timer_mode(cpu)`
reports `Stopped | Periodic | TscDeadline | Oneshot`. LAPIC bring-up
(`init_bsp`/`init_ap`, x2APIC and xAPIC alike) parks inherited state
before anything unmasks: every LVT entry not routed at bring-up
(CMCI/Thermal/PMC/LINT0/LINT1, timer until armed) is masked and TPR is
cleared, so a kexec source kernel's (Linux's or an earlier NARF's) LVT
vectors cannot deliver into this kernel (#4268); owners reprogram their
entry whole when they route it.

Both one-shot modes implement local tickless idle through
`ClockEvent::set_idle_tick`. Periodic, hrtimer and scheduler budget deadlines
are tracked independently; an earlier hrtimer IRQ cannot discard a later budget
expiry/replenishment. With no pending deadline, IA32_TSC_DEADLINE (or TMICT) is
disarmed with zero. Restarting execution restores a future periodic deadline.
The uncalibrated InitialCount fallback retains its periodic tick and runs the
low-resolution `hrtimer_run_queues` from it. Every CPU's clockevent carries its own hrtimer
base's next event (`time/` §3.2.1): the timer interrupt calls
`narf_time::hrtimer::hrtimer_interrupt()`, and `arm_hrtimer_event` is the
`tick_program_event` behind the base's arm callback. The reschedule IPI
(`VECTOR_RESCHED`; aarch64 has no tickless idle and needs none) runs
`hrtimer::retrigger_next_event`, which re-programs the local clockevent when a
remote CPU queued an earlier timer on this CPU's base. It (and the aarch64
resched SGI) is also rcu §3.3's expedite kick: `install_resched_ipi` /
`sgi::install_defaults` register it with `narf_rcu::set_expedite_kick`, and
the handler's `rcu_expedite_ipi()` turns a pending request into
`resched_current()`. The HPET fallback pump
expires every CPU's base (`hrtimer_run_all_bases`) and is armed for the
earliest event of any base. It is the tick-broadcast device and is armed only
when `timer_pump::update_broadcast()` (run by `timer_pump::init` after
`clockevent::select_primary`) finds that some CPU cannot rely on its own LAPIC:
no one-shot LAPIC primary, or no ARAT (the LAPIC timer stops in deep C-states,
Linux `CLOCK_EVT_FEAT_C3STOP`). ARAT follows CPUID.06H:EAX[2] plus Linux's
vendor rule (AMD family 12h+, every Hygon part). Choosing the earliest event
and programming the comparator happen under one lock (`tick_broadcast_lock`),
so a CPU never replaces an earlier event with one it chose before.
`timer_pump::resume()` brings the HPET back after S3 or a restored hibernation
image: `hpet::resume()` (`hpet_resume_counter`: comparators off, the counter
from zero), the periodic tick when the HPET is the primary clock event, then
the broadcast (`tick_resume_broadcast`). Around a wait in suspend-to-idle
`timer_pump::tick_suspend_local()` and `tick_resume_local()` stop and restart the
calling CPU's LAPIC timer. `tick_suspend_broadcast()` and
`tick_resume_broadcast()`, by the CPU that stops and starts CLOCK_MONOTONIC, do
the same for the HPET's periodic tick and the broadcast: an event that is due
while the clock stands still could never expire and would raise its interrupt for
ever. `kick_hrtimer(cpu)`, the interrupt for a timer queued at another CPU, spares
a CPU whose tick is suspended, which looks at its timers when it resumes. With a
one-shot ARAT LAPIC,
`uses_hpet_fallback()` is false and HPET takes no interrupts. The aarch64 generic timer runs
`hrtimer_interrupt` each tick and re-arms for `min(period, next event)`. Local
timer transitions serialize against their ISR with IRQ masking and restore the
caller's original IRQ state.

HPET comparator 0 prefers FSB-MSI delivery to the boot CPU's mapped APIC ID;
it claims an IOAPIC GSI only when the comparator lacks FSB capability. Both
routes use checked one-shot programming and bounded minimum-delta retries.
The installed handler is named `hpet-timer` in `/proc/interrupts`, and boot logs
identify the selected route and vector. Failed IOAPIC routing removes the
handler before releasing its vector.

On x86, `speculation::apply_all(policy)` applies a kernel-authorized baseline
to a fully online CPU set, including every SMT sibling. The caller owns the
workload isolation required by `arch::speculation::Policy::Disabled`.
Requests run on each target under IRQ exclusion, acknowledge their own
register readback and serialize against competing system policy writes. An
undelivered request can be cancelled. A failed transaction attempts to restore
each touched CPU, including a CPU that returned a register error. Any failure
to restore is reported to the caller. `speculation::reapply_protected()`
only accepts an already protected CPU set and verifies that baseline again.
`speculation::apply_to_mask(policy, mask)` and
`speculation::reapply_protected_mask(mask)` are the per-domain forms: they
move only the CPUs in `mask`, require every CPU in the mask to be online,
and consult no state outside it. Re-applying the policy a CPU already runs
is a no-op success, so enable/disable may repeat without limit.

On aarch64 `sgi::install_defaults` installs the console's panic-stop hook:
`SGI_PANIC_HALT` to every other online CPU, each of which masks interrupts,
acknowledges and halts, with a wait of at most 1 s (Linux `smp_send_stop`,
`IPI_CPU_STOP`). A CPU that spins on a lock with interrupts masked stops in
the spin (`lib/` §3.16). LINUX-GAP: no pseudo-NMI follows for a CPU that loops
with interrupts masked for another reason, so it is reported as still running.
x86_64 stops them all by NMI (`x86_64::panic_stop`). Both read the clock for
the wait before they stop the CPU that may be updating it.

CPU masks handed to `apic::send_fixed_ipi` (reschedule, TLB shootdown,
membarrier) and the panic-stop / stall NMIs name **logical** CPUs; each
target is resolved to its APIC ID through `narf_acpi::apic_id_of_cpu`
before the ICR write or the KVM `PV_SEND_IPI` bitmap (identity before the
MADT is parsed). Drivers do not steer device interrupts: the interrupt
core chooses the logical CPU (`affinity::irq_startup`) and the MSI / MSI-X /
IO-APIC chip writes `apic_id_of_cpu(c)` for it; `cpu_of_apic_id(apic)` is
the inverse. There is no MADT-index lookup in
this crate's interface: firmware order is not CPU order (the Ryzen 7600X
MADT lists APIC IDs 0,2,4,..,1,3,..).

**Device-interrupt reach (x86_64).** A compatibility-format MSI or IOAPIC
entry names an 8-bit destination (`MSI_MAX_APIC_ID = 255`). With
x2APIC-mode interrupt remapping any APIC ID is reachable:
`msi_max_apic_id()` is `u32::MAX` then, else 255;
`msi_target_reachable(target)` (true off x86_64) replaces `target > 255`
checks; `msi_target_apic_id(cpu)` / `current_cpu_target_id()` fall back to
the boot CPU's APIC ID for a CPU a device interrupt cannot name (chip
helpers, not driver API), and `msi_reaches_cpu(cpu)` filters the online
mask device-interrupt placement uses (`affinity::irq_online_mask`).

**Interrupt remapping (`x86_64::remap`).** The vendor-neutral half; the
VT-d and AMD-Vi chips live in `narf_io::irq_remap` (`io/` §3), which
registers one at boot:

```rust
pub enum IrSource { Pci { segment: u16, rid: u16, exact: bool }, Ioapic(u8), Hpet(u8) }
pub struct IrteRef { pub unit: u32, pub index: u32 }
pub struct IrTarget { pub vector: u8, pub dest: u32, pub level: bool }
pub enum IrError { NoUnit, NoSpace, Unreachable, Hardware, BadCount, Disabled }
pub trait IrChip: Sync {
    fn name(&self) -> &'static str;
    fn x2apic(&self) -> bool;                 // 32-bit destinations
    fn ioapic_index(&self, pin: u32) -> Option<u32>; // AMD-Vi: Some(pin)
    fn covers(&self, source: IrSource) -> bool;
    fn alloc(&self, source, count: u32, index: Option<u32>) -> Result<IrteRef, IrError>;
    fn free(&self, source, first: IrteRef, count: u32);
    fn write(&self, source, at: IrteRef, target: &IrTarget) -> Result<(), IrError>;
    fn msi_message(&self, first: IrteRef) -> (u64, u32);
    fn ioapic_rte(&self, first: IrteRef, vector: u8, flags: u32) -> (u32, u32);
    fn resume(&self) -> Result<(), IrError>;
    fn disable(&self);                        // irq_remapping_disable
    fn faults(&self) -> u64;
}
pub fn register(chip: &'static dyn IrChip) -> bool;  // once; converts IOAPIC entries
pub fn enabled() -> bool;
pub fn x2apic() -> bool;
pub fn covers(source: IrSource) -> bool;             // true without remapping
pub fn compat_msi(dest: u32, vector: u8) -> Result<(u64, u32), IrError>;
pub fn compose_msi(source, slot: u32, count: u32, dest: u32, vector: u8)
    -> Result<(u64, u32), IrError>;
pub fn retarget(source, slot: u32, dest: u32, vector: u8) -> Result<(), IrError>;
pub fn release(source, slot: u32);
pub fn release_source(source);
pub fn entry(source, slot: u32) -> Option<IrteRef>;
pub fn resume() -> Result<(), IrError>;
pub fn disable();                                     // restoring kernel, before the image
pub fn faults() -> u64;
pub struct Registry;                                  // the (source, slot) map; tests
```

Every interrupt message is composed here: `narf_bus` MSI (slot
`IR_MSI_SLOT`, a power-of-two block, entry `i` delivering `vector + i`) and
MSI-X (slot = table index), the HPET FSB messages (`Hpet(0)`, slot =
comparator), and IOAPIC entries through the `narf_acpi::ioapic` remap hook
(`Ioapic(id)`, slot = pin). Without a chip `compose_msi` is `compat_msi`
(destinations above 255 refused). With one, a slot keeps its entry for its
life: composing it again rewrites the entry in place (the device's
message is unchanged), and `retarget` is the remapping `irq_set_affinity`
(MSI-X registers `msix_retarget_ir`). A block of a different size, or one
overlapping another block of the source, releases the old entries first.
An IOAPIC redirection entry keeps the real vector in bits 7:0 so the local
APIC's EOI broadcast still matches a level-triggered line. `resume` runs
from the S3 resume hook and the hibernation restore before IOAPICs and
devices come back.

```rust
pub fn register_irq(n: IrqNum, target: IrqTarget, domain: DomainId);
pub enum IrqTarget {
    Kernel(fn(&TrapFrame)),     // fallback: kernel-mode handler
    Uipi { uitt_entry: u32 },   // UIPI direct delivery to user/driver
}
pub fn end_of_interrupt(n: IrqNum);
pub fn trigger_sw(n: IrqNum, target_cpu: CpuId);

#[cfg(target_arch = "x86_64")]
pub unsafe fn apic::program_current_lvt_pc(vector: u8, masked: bool) -> bool;
// Requires CPL0, completed APIC bring-up and ownership of the current CPU's
// LVT-PC. Uses the x2APIC MSR or the permanent device-typed xAPIC mapping;
// returns false when that mapping is absent, never using a physical pointer.
// setup_APIC_eilvt: AMD's extended LVT entry `offset` of this CPU as an NMI, for
// a device whose firmware assigned it. False if there is none or it is in use.
#[cfg(target_arch = "x86_64")]
pub unsafe fn apic::program_current_eilvt_nmi(offset: u8) -> bool;
// intel_init_thermal: this CPU's thermal LVT entry becomes `VECTOR_THERMAL`, masked
// until `mask_thermal_lvt(false)`. False where firmware takes thermal events in SMIs:
// then the entry has again what firmware had there (therm_lvt_init). After an INIT
// both are due again. `narf_power::therm_throt` owns the entry.
#[cfg(target_arch = "x86_64")]
pub unsafe fn apic::take_thermal_lvt() -> bool;
#[cfg(target_arch = "x86_64")]
pub unsafe fn apic::mask_thermal_lvt(masked: bool);

pub struct InterruptedUserState {
    // Native trap layout: x86 AX..SS, R8..R15 packed into the first 20 slots;
    // aarch64 X0..X30, SP, PC, PSTATE. abi=1 marks native 64-bit capture.
    // Consumers translate this layout before exporting a userspace ABI.
    pub user: bool,
    pub abi: u64,
    pub ip: u64,
    pub sp: u64,
    pub regs: [u64; 34],
}
pub fn on_irq_with_user_state(
    vector: u8,
    interrupted_ip: u64,
    state: Option<&InterruptedUserState>,
);
pub fn with_interrupted_state<R>(
    interrupted_ip: u64,
    state: Option<&InterruptedUserState>,
    body: impl FnOnce() -> R,
) -> R;
/// The registers the handler interrupted, of user mode or of the kernel
/// (`user` says which; `sp` is the interrupted mode's own).
pub fn interrupted_state() -> Option<InterruptedUserState>;
/// The same, `None` when it interrupted the kernel.
pub fn interrupted_user_state() -> Option<InterruptedUserState>;

#[cfg(target_arch = "x86_64")]
pub fn uses_hpet_fallback() -> bool; // x86_64::timer_pump diagnostic
#[cfg(target_arch = "x86_64")]
pub fn update_broadcast() -> bool; // x86_64::timer_pump; re-evaluate after the primary changes
#[cfg(target_arch = "x86_64")]
pub fn apic::lapic_timer_scale() -> Option<&'static ClockEventScale>;
#[cfg(target_arch = "x86_64")]
pub fn apic::local_timer_mode(cpu: usize) -> apic::LocalTimerMode;
#[cfg(target_arch = "x86_64")]
pub fn apic::local_oneshot_active() -> bool; // this CPU: TSC-deadline or TMICT

#[cfg(target_arch = "x86_64")]
pub fn install_tlb_shootdown_bridge(); // aarch64 TLBI is broadcast in hardware

#[cfg(target_arch = "x86_64")]
pub fn install_resched_ipi(); // notification-only; no queue work in hard IRQ
pub fn rcu_expedite_ipi();     // expedited-RCU request -> resched_current()
pub fn interrupt_self() -> bool; // resched IPI/SGI to this CPU, pending on return; call with IRQs off

/// `pages` 4 KiB pages from `va`. No address is special, 0 included; only a
/// range of no pages sends nothing.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ipi::shoot_range_mask(
    va: u64,
    pages: u64,
    tag: u16,
    target_cpus: u64,
);
/// Single-context (INVPCID type 1) flush of `tag` on every target. Tag 0, the
/// flushing fallback, is delivered as `shoot_full_mask`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ipi::shoot_tag_only_mask(tag: u16, target_cpus: u64);
#[cfg(target_arch = "x86_64")]
pub unsafe fn ipi::shoot_full_mask(target_cpus: u64);
/// Per-CPU shootdown accounting: untagged (kernel) and tagged requests this
/// CPU published, the peers they named, IPIs actually sent (a target already
/// pending is not re-sent), and requests applied for other CPUs. An untagged
/// request's handler runs INVLPG plus an all-PCID non-global flush (memory §3).
#[cfg(target_arch = "x86_64")]
pub struct ipi::ShootdownCpuStats { pub kernel_requests: u64, pub tagged_requests: u64,
                                    pub request_targets: u64, pub ipis_sent: u64,
                                    pub received: u64 }
#[cfg(target_arch = "x86_64")]
pub fn ipi::cpu_stats(cpu: u32) -> ipi::ShootdownCpuStats;

#[cfg(target_arch = "aarch64")]
pub fn gic::set_pmu_irq(cpu: usize, intid: u32) -> Result<(), ()>; // per_cpu(cpu_irq)
#[cfg(target_arch = "aarch64")]
pub fn gic::pmu_irq(cpu: usize) -> Option<u32>;
#[cfg(target_arch = "aarch64")]
pub fn gic::enable_pmu_irq();                    // this CPU's, after its PMU's reset
#[cfg(target_arch = "aarch64")]
pub unsafe fn pmu_probe::probe(dtb: Option<u64>) -> usize; // registers the PMUs
#[cfg(target_arch = "aarch64")]
pub fn gic::gicd_typer() -> u32;

// GIC discovery + backend selection (aarch64; GICv2 and GICv3).
pub mod gic_dt {                       // arch-neutral, allocation-free
    pub enum GicVersion { V2, V3 }
    pub struct MmioWindow { pub base: u64, pub len: u64 }
    pub struct GicDescription {
        pub version: GicVersion,
        pub dist: MmioWindow,          // reg[0]: GICD
        pub cpu: MmioWindow,           // reg[1]: GICC (v2) / GICR region (v3)
        pub redist_stride: Option<u64>, // v3 `redistributor-stride`
    }
    pub enum GicDetectError { BadBlob, NotFound, MissingReg(GicVersion) }
    pub fn detect(blob: &[u8]) -> Result<GicDescription, GicDetectError>;
    pub fn version_for_compatible(value: &[u8]) -> Option<GicVersion>;
}
#[cfg(target_arch = "aarch64")]
pub unsafe fn gic::probe(dtb_phys: Option<u64>, gicv3_sysreg: bool)
    -> Result<(GicDescription, gic::ProbeSource), gic::ProbeError>;
pub enum gic::ProbeSource { Devicetree, QemuVirtDefault }
pub enum gic::ProbeError { Devicetree(GicDetectError), NoSysregInterface, NotFound }
#[cfg(target_arch = "aarch64")]
pub fn gic::version() -> Option<GicVersion>;  // None before probe
#[cfg(target_arch = "aarch64")]
pub fn gic::is_v2() -> bool;                  // boot constant after probe
#[cfg(target_arch = "aarch64")]
pub unsafe fn gic::{init_bsp, init_ap(cpu_index: u32)}; // after probe
#[cfg(target_arch = "aarch64")]
pub fn gic::remap_mmio(cpu_index: u32);
#[cfg(target_arch = "aarch64")]
pub fn gic::lacks_rdist(cpu_index: u32) -> bool;  // no GICR in ACPI: stays offline (broken_rdists)

// Trap-path CPU-interface primitives (called by frame/'s IRQ vector).
#[cfg(target_arch = "aarch64")]
pub unsafe fn ack_irq() -> u64;        // ICC_IAR1_EL1 (v3) | GICC_IAR (v2)
#[cfg(target_arch = "aarch64")]
pub fn iar_intid(iar: u64) -> u32;     // bits [23:0] (v3) | [9:0] (v2)
#[cfg(target_arch = "aarch64")]
pub unsafe fn eoi_for(iar: u64);       // ICC_EOIR1_EL1 (v3) | GICC_EOIR (v2)
#[cfg(target_arch = "aarch64")]
pub const SPURIOUS_INTID: u32 = 1023;

// GICv3 ITS (aarch64). Pure model + firmware parsers are arch-neutral.
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::discover_firmware(dtb: Option<PhysAddr>) -> its_fw::Source;
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::init_bsp() -> Result<(), its::ItsError>;
#[cfg(target_arch = "aarch64")]
pub fn its::doorbell_pa() -> u64;          // GITS_TRANSLATER of the discovered ITS
#[cfg(target_arch = "aarch64")]
pub fn its::pci_device_id(segment: u16, rid: u16) -> Option<u32>;
#[cfg(target_arch = "aarch64")]
pub const fn its::lpi_for_vector(v: u8) -> u32; // LPI_BASE + v
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::create_device(device_id: u32, nvecs: u32) -> Result<its::DeviceInfo, its::ItsError>;
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::map_event(device_id: u32, event: u32, lpi: u32, cpu: usize) -> Result<(), its::ItsError>;
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::unmap_event(device_id: u32, event: u32) -> Result<(), its::ItsError>;
#[cfg(target_arch = "aarch64")]
pub unsafe fn its::free_device(device_id: u32) -> Result<(), its::ItsError>;
#[cfg(target_arch = "aarch64")]
pub fn its::status() -> Option<its::Status>;
pub mod its_core; // GITS_BASER / CBASER / PROPBASER / PENDBASER negotiation,
                  // ITT sizing, command encodings, queue wrap + stall
pub mod its_fw;   // FDT / MADT / IORT parsing, RID → DeviceID

// GIC SPIs (aarch64, GICv2 + GICv3): devicetree platform devices
// (Qualcomm SoCs).
#[cfg(target_arch = "aarch64")]
pub fn gic::activate_spi(intid: u32, trigger: gic::SpiTrigger, enable: bool)
    -> Result<(), gic::SpiError>;            // a device's: the core places and moves it
#[cfg(target_arch = "aarch64")]
pub fn gic::configure_spi(intid: u32, trigger: gic::SpiTrigger) -> Result<(), gic::SpiError>;
                                             // one that belongs to the calling CPU
#[cfg(target_arch = "aarch64")]
pub fn gic::spi_cpu(intid: u32) -> Option<usize>; // where the distributor sends it
#[cfg(target_arch = "aarch64")]
pub fn gic::{mask_spi, unmask_spi, pend_spi}(intid: u32) -> Result<(), gic::SpiError>;
#[cfg(target_arch = "aarch64")]
pub fn gic::spi_limit() -> u32;              // 32 * (ITLinesNumber + 1), <= 1020
#[cfg(target_arch = "aarch64")]
pub const fn gic::spi_vector(intid: u32) -> u8; // intid & 0xFF (the trap's dispatch slot)
pub enum gic::SpiTrigger { Level, Edge }
pub enum gic::SpiError { OutOfRange(u32), NoTarget(u32) }
#[cfg(target_arch = "aarch64")]
pub unsafe fn gic::cpu_dying();              // on a CPU about to go off: timer, PMU, SGIs

pub fn vector::reserve(vector: u8) -> Result<(), VectorError>; // claim one fixed slot
pub fn vector::alloc() -> Result<u8, VectorError>;
pub fn vector::alloc_for_cpus() -> Result<u8, VectorError>; // no device's: runs during a system sleep
pub fn vector::alloc_block(n: u8) -> Result<u8, VectorError>;
pub fn vector::alloc_block_aligned(n: u8, align: u8) -> Result<u8, VectorError>;
pub fn vector::free(vector: u8) -> Result<(), VectorError>;

/// Interrupt placement (Linux kernel/irq/{manage,chip,matrix,cpuhotplug,
/// irqdesc}.c, arch/x86/kernel/apic/vector.c, irq-gic-v3-its.c). Masks are
/// narf_lib::cpumask::CpuMask. Drivers never choose a CPU: the bus calls
/// irq_domain_alloc_desc (dev_to_node + optional managed affinity) and then
/// irq_startup, whose chip closure writes the message for the CPU the core
/// chose (irq_setup_affinity: IRQD_AFFINITY_SET mask with an online CPU,
/// else irq_default_affinity; ∩ online; narrowed to the node; x86
/// matrix_find_best_cpu with the assign_irq_vector_any_locked fallbacks /
/// ITS least-loaded / GIC SPI the first; managed:
/// matrix_find_best_cpu_managed within its mask,
/// IRQ_STARTUP_ABORT → masked "managed shutdown" without an online CPU).
pub struct affinity::IrqAffinityDesc { pub mask: CpuMask, pub is_managed: bool }
pub enum affinity::AffinityError { NoVector, NotSettable, NoOnlineCpu, Chip, NoSpace }
pub struct affinity::Retarget { kind: &'static str,
    retarget: fn(cookie: u64, vector: u8, cpu: usize) -> bool, cookie: u64 }
pub fn affinity::irq_domain_alloc_desc(vector: u8, node: Option<u32>,
    affinity: Option<&IrqAffinityDesc>) -> Result<(), AffinityError>;
pub enum affinity::Startup { Cpu(usize), ManagedShutdown }
pub type affinity::StartupChip<'a> =
    &'a mut dyn FnMut(usize /*cpu*/, bool /*masked*/) -> Result<Option<Retarget>, AffinityError>;
pub fn affinity::irq_startup(vector: u8, chip: StartupChip<'_>) -> Result<Startup, AffinityError>;
pub fn affinity::irq_startup_fixed(vector: u8, cpu: usize); // multi-MSI followers w/o IR
pub fn affinity::irq_shutdown(vector: u8);           // keeps affinity + IRQD_AFFINITY_SET
/// Fixtures / chips the core does not compose: the vector counts as started on `cpu`.
pub fn affinity::set_retarget(vector: u8, r: Retarget, cpu: usize);
pub fn affinity::clear_retarget(vector: u8);
/// irq_set_affinity: started → chip hook (assign_vector_locked keeps a CPU in
/// the mask; managed searches mask ∩ its managed mask); allocated but not
/// started → stored for startup (irq_set_affinity_deactivated). Sets
/// IRQD_AFFINITY_SET. -EINVAL / -ENOSPC / -EIO as Linux.
pub fn affinity::irq_set_affinity(vector: u8, mask: &CpuMask) -> Result<(), AffinityError>;
pub fn affinity::irq_update_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError>;
pub fn affinity::affinity_hint(vector: u8) -> Option<CpuMask>;
pub fn affinity::irq_set_affinity_and_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError>;
pub fn affinity::irq_set_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError>;
pub fn affinity::irq_get_affinity(vector: u8) -> CpuMask;  // FULL for a free vector
pub fn affinity::irq_effective_cpu(vector: u8) -> Option<usize>;
pub fn affinity::irq_desc_get_node(vector: u8) -> Option<u32>; // None = NUMA_NO_NODE (-1)
pub fn affinity::irqd_affinity_is_managed(vector: u8) -> bool;
pub fn affinity::irqd_affinity_was_set(vector: u8) -> bool;
pub fn affinity::irqd_is_managed_and_shutdown(vector: u8) -> bool;
pub fn affinity::irqd_is_started(vector: u8) -> bool;
/// Linux irq_matrix (kernel/irq/matrix.c) per-CPU counts (vectors are global
/// on NARF): allocated, managed reservations, managed allocated.
pub struct affinity::CpuMap { pub allocated: u16, pub managed: u16, pub managed_allocated: u16 }
pub const affinity::MATRIX_ALLOC_SIZE: u16;
pub fn affinity::irq_matrix_allocated(cpu: usize) -> u16; // unmanaged
pub fn affinity::irq_matrix_cpu(cpu: usize) -> CpuMap;
pub fn affinity::cpumask_of_node(node: u32) -> CpuMask;
/// cpu_online_mask as device vectors see it (x86: CPUs an MSI can name).
pub fn affinity::irq_online_mask() -> CpuMask;
/// irq_default_affinity: every CPU, or `irqaffinity=<cpulist>` with the boot
/// CPU added (irq_affinity_setup); /proc/irq/default_smp_affinity's write
/// (-EINVAL without an online CPU).
pub fn affinity::irq_affinity_setup(value: Option<&str>) -> CpuMask;
pub fn affinity::irq_default_affinity() -> CpuMask;
pub fn affinity::set_irq_default_affinity(mask: &CpuMask) -> Result<(), AffinityError>;
/// irq_can_set_affinity_usr: settable and not managed (/proc 0644 vs 0444, -EPERM).
pub fn affinity::irq_can_set_affinity_usr(vector: u8) -> bool;
/// CPU hotplug (kernel/irq/cpuhotplug.c), called by the architecture's
/// `PhysicalHooks` and by power/ hibernation
/// around stopping / restarting a secondary CPU: migrate_one_irq for every
/// vector on `cpu` (managed with no online CPU left → masked shutdown), and
/// irq_restore_affinity_of_irq for managed vectors of a returning CPU.
pub struct affinity::Migrated { pub vector: u8, pub cpu: Option<usize>, pub broken: bool,
    pub error: Option<AffinityError> }
pub fn affinity::irq_migrate_all_off_cpu(cpu: usize) -> Vec<Migrated>;
pub fn affinity::irq_affinity_online_cpu(cpu: usize) -> Vec<u8>;
/// IRQTF_AFFINITY: bumped on every placement change of the vector.
pub fn affinity::thread_affinity_generation(vector: u8) -> u32;
/// Multiqueue spreading (lib/group_cpus.c, kernel/irq/affinity.c).
pub struct group_cpus::IrqAffinity { pub pre_vectors: u32, pub post_vectors: u32,
    pub nr_sets: u32, pub set_size: [u32; 4], pub calc_sets: Option<fn(&mut IrqAffinity, u32)> }
pub struct group_cpus::CpuTopology<'a> { present, possible, nr_node_ids, node_of, sibling, cluster }
pub fn group_cpus::group_cpus_evenly(numgrps: usize) -> Option<Vec<CpuMask>>;
pub fn group_cpus::group_cpus_evenly_on(topo: &CpuTopology<'_>, numgrps: usize) -> Option<Vec<CpuMask>>;
pub fn group_cpus::irq_create_affinity_masks(nvecs: u32, affd: &mut IrqAffinity)
    -> Option<Vec<IrqAffinityDesc>>;
pub fn group_cpus::irq_calc_affinity_vectors(minvec: u32, maxvec: u32, affd: &IrqAffinity) -> u32;
pub fn group_cpus::cpu_to_node(cpu: usize) -> u32;
/// Threaded handlers (setup_irq_thread / irq_thread_check_affinity): the
/// task starts pinned to the vector's effective CPU and re-pins itself on
/// each poll after the vector moved; hotplug re-pins it directly. Uses only
/// narf_scheduler::{spawn_with_spec, set_task_affinity}.
pub fn irq_thread::spawn_irq_thread<F: Future<Output = ()> + Send + 'static>(vector: u8, f: F) -> TaskId;
pub fn irq_thread::irq_threads(vector: u8) -> Vec<TaskId>;
pub fn irq_thread::follow_vectors(vectors: &[u8]);
/// IO-APIC lines are activated through the core too (shared_intx /
/// oneshot): ioapic_set_affinity rewrites the redirection entry.
/// init_irq_proc: procfs's register_irq_proc / unregister_irq_proc, called
/// for every allocated vector now and by vector alloc / free from then on.
pub fn affinity::set_irq_proc_hooks(register: fn(u8), unregister: fn(u8));
/// The irq_desc facts /sys/kernel/irq/N and /proc/interrupts show: chip
/// name, hwirq, level/edge, flow name, actions, wakeup. Wired lines come
/// from shared_intx (IO-APIC pin / GICv3 INTID); MSI vectors are recorded
/// by the bus (`PCI-MSI[X]-<pci_name>`, `ITS-` prefixed on aarch64, hwirq =
/// MSI index) and forgotten when the vector is freed.
pub fn irq_desc::describe(vector: u8) -> irq_desc::IrqDescInfo;
pub fn irq_desc::set_msi_chip(vector: u8, domain: &str, dev_name: &str, index: u64);
pub fn irq_desc::per_cpu_count(vector: u8) -> String; // per possible CPU, ","-joined
/// /proc/irq/N/spurious: irq_count, irqs_unhandled, last_unhandled (cycles).
pub fn dispatch::spurious_stats(vector: u8) -> dispatch::SpuriousStats;
pub fn its_core::cmd_movi(devid: u32, event: u32, icid: u16) -> Cmd;
pub unsafe fn aarch64::its::move_event(device_id: u32, event_id: u32, cpu: usize) -> Result<(), ItsError>;
pub fn aarch64::gic::gicr_phys(cpu_index: u32) -> u64; // the populate_rdist frame
/// gic_iterate_rdists(__gic_populate_rdist): the frame whose GICR_TYPER
/// affinity is `aff`, over regions (or, without any, the ACPI GICC frames).
pub fn its_fw::populate_rdist(regions: &[(u64, u64)], stride: Option<u64>,
    gicc_rd: &[(u32, u64)], aff: u32, read_typer: impl FnMut(u64) -> Option<u64>)
    -> Option<(u64, u64)>;
```

A hint only records the driver's preference, as Linux's does
(`irq_update_affinity_hint`). `irq_set_affinity` is `__irq_set_affinity(irq,
mask, false)`: `-EINVAL` for a free vector, one without a `Retarget` chip
(`!irq_can_set_affinity`) or a mask with no online CPU; otherwise the CPU
comes from the vector matrix, which counts every vector with a chip hook
against its effective CPU: x86_64 `assign_vector_locked` keeps a vector whose
CPU is online and in the mask, else `irq_matrix_alloc` /
`matrix_find_best_cpu` picks the CPU with the most free vectors (lowest on a
tie, `-ENOSPC` when none has one); aarch64 `its_set_affinity` uncounts the
event and picks the least-loaded CPU (`cpumask_pick_least_loaded`, lowest on
a tie), moving only when that differs. An SPI goes to the first CPU of the mask
that is online and counts in no matrix (`gic_set_affinity`). The chip moves the
vector there under the descriptor lock, `-EIO` if it cannot, and the mask becomes
the affinity. `irq_set_affinity_and_hint` (and the deprecated
`irq_set_affinity_hint`) records the hint and applies a non-`None` mask,
ignoring its result as `__irq_apply_affinity_hint` does. `vector::free`
drops the descriptor (hint, affinity, chip). The MSI-X chip
(`narf_bus::msix`) rewrites the entry's x2APIC destination on x86_64
(entry masked around the write) and issues ITS `MOVI` + `SYNC` on aarch64;
the first move to an AP brings that CPU's redistributor up for LPIs (shared
property table, own pending table) and maps collection `cpu` to it (MAPC,
INVALL, SYNC). A CPU that was off and starts again has that collection mapped
once more, and its redistributor kept the tables (`its_cpu_init`). User space
drives it through `/proc/irq/<n>/smp_affinity{,_list}`
(`filesystem/` §3.16): a vector's directory comes with its allocation
(Linux creates it at `__setup_irq`, but NARF drivers wait on vectors without
an `irqaction`) and goes at `vector::free`, which also restores
`irq_default_affinity` for the next owner.

`shared_intx::SharedLine` is a shared legacy line's descriptor (Linux
`request_irq(.., IRQF_SHARED)` without `IRQF_ONESHOT`, `__setup_irq`'s shared
path): `SharedLine::get_gsi(gsi, Trigger { level, active_low })` (x86_64) /
`get_spi(intid, Trigger)` (aarch64) joins the descriptor another holder has
(same trigger and polarity, else `Error::Mismatch`; an exclusive
`oneshot::Line` owner or a live route outside the registry is `Error::Busy`,
both -EBUSY) or allocates the vector and routes the line masked.
`request_irq(IrqAction { name, cookie, handler, domain })` (Linux `struct
irqaction`, and the handler's protection domain, below) adds it to the vector's
chain (the first one unmasks the line, `irq_startup`); each action checks its
own device, quiesces it and returns `Handled`, or returns `None`, which the
dispatcher's `note_interrupt` judges. `free_irq(name, cookie)` removes it and
synchronizes (the last one masks the line); the last `SharedLine` dropped
frees the vector.

**Handler protection domains** (`dispatch`, #4011 S5): every request call
takes an `IrqAction`, whose `domain` has no default (`SharedLine::request_irq`
/ `request_irq_no_autoen`, `of_irq::request_of_gic_spi`,
`bcm2835_intc::request_child`, `bcm2835_aux_intc::request_child`), and
`IrqAction::install(vector)` / `remove(vector)` put one on a vector the caller
owns; `oneshot::Line`'s constructors take the domain of `notify`.
`install_handler_named_domain(vector, name, cookie, handler, domain)`
declares the protection domain a hard-IRQ handler runs in; the
undeclared `install_handler_named` and `install_handler` are FRAME, for the
kernel core's own handlers. On PKS, real trap
dispatch runs each handler scoped to FRAME + FRAME_TCB + its
declared domain (`arch::DomainPrimitive::enter_irq_scope`) and
wakes futures in FRAME scope; a handler touching its device
domain's keyed memory must declare that domain. Backends without
a per-handler rights state (PCID, MTE) run handlers with
trap-entry rights, and synchronous `on_irq` keeps the caller's
rights. On every backend the handler reports its declared domain
and allocates that domain's memory: the trap body sets the
interrupted code's domain and shared-allocation windows aside
(`arch::NeutralRouting`), and dispatch enters the declared domain
around each handler. What a handler hands to another domain is
therefore shared memory only where it asks for it
(`lib::sync::with_shared_alloc`). `installed_handler_domains(vector)` snapshots the chain's
declarations for diagnostics. `oneshot::Line` claims its source exclusively in the same
registry; `shared_intx::is_exclusive(source)` tells such a claim from a route
outside the registry.

`of_irq::pci_intx(blob, domain, bus, devfn, pin) -> Option<OfIrq>` is
Linux `of_irq_parse_pci` for a root-bus function (the caller swizzles a
function behind bridges to its root port): a devicetree node of the function
(a host-bridge child whose `reg` devfn matches) is parsed with
`of_irq_parse_one(dn, 0)` first; otherwise the function's own
`interrupt-map` (pin swizzled by its slot) or the host bridge's is entered
with `<bus << 16 | devfn << 8, 0, 0>` and `<pin>`.
`of_irq::of_irq_parse_one(blob, NodeId, index)` (with
`of_irq::NodeId::by_path(blob, &[segments])`) takes `interrupts-extended`
entry `index`, else `interrupts` sized by the `#interrupt-cells` of
`of_irq_find_parent` (`interrupt-parent`, else the DT parent, climbed to a
node with `#interrupt-cells`, the root included), and runs
`of_irq_parse_raw`: the cursor's `#address-cells` comes from it or the
nearest ancestor (2 without); an `interrupt-controller` without a map (or an
`of_irq_imap_abusers` one) ends the walk, a map-less node climbs
`of_irq_find_parent`, map entries match `!((match ^ entry) & mask)` and need
an available parent with `#interrupt-cells` (its `#address-cells` defaults
to 0), an entry to self ends the walk, at most 16 hops.
`OfIrq { controller, args, count }`, `controller` being the final node's
phandle (0 if it has none). `interrupt-map-pass-thru` is not part of Linux's
interrupt-map parsing and is ignored. `narf_firmware_fdt::root_props(blob)`
gives the root node's properties.
`of_irq::is_gic(blob, phandle)` checks the controller's compatible,
`of_irq::gic_spi(&OfIrq) -> Option<(intid, level)>` decodes a GIC SPI
specifier (flags 1 edge, 4 level). `oneshot::Line::bind_spi_trigger(intid,
level, ..)` binds an edge or level SPI (a masked edge SPI stays pending);
`oneshot::Line::bind_exclusive_polarity(gsi, active_low, ..)` binds a level
IOAPIC GSI with the firmware's polarity (`bind_spi` / `bind_exclusive` keep
level / active-low).

SPI contract (aarch64). `activate_spi` binds a device's SPI through the
interrupt core (`irq_startup`), which chooses its CPU: it disables the INTID,
clears its pending state, sets priority 0xA0, programs `GICD_ICFGR`
(edge/level), routes it and, unless it is to stay masked, enables it. INTIDs
outside `32..spi_limit()` are refused (`spi_limit` is
`GICD_TYPER.ITLinesNumber` on both versions). GICv3 routes with `GICD_IROUTER`
= the CPU's affinity (IRM = 0) and puts the INTID in Group 1 NS; GICv2 writes
the CPU's interface bit into `GICD_ITARGETSR` and leaves the group as
firmware configured it (Linux `irq-gic.c` behaviour). To move one,
`gic_set_affinity` disables it, waits for the distributor to have done so
(`GICD_CTLR.RWP`), and enables it again if it was; a lock keeps a mask from an
interrupt handler out of that. `configure_spi` does the same for good for the
calling CPU, for a PMU's SPI, which no hotplug moves. The API is identical
on both backends. The trap dispatches SPIs on
`intid & 0xFF`, so a driver binding a fixed SPI first claims that slot
with `vector::reserve` (refused with `Exhausted` when an MSI/LPI or
another SPI owns it, `OutOfRange` above `ALLOC_MAX`). `pend_spi`
(`GICD_ISPENDR`) is a self-test aid.

GIC discovery (aarch64). `gic::probe` runs once on the BSP, IRQs masked,
before `init_bsp`. It reads the devicetree through `gic_dt::detect`:
`arm,gic-400`, `arm,cortex-a15-gic` and `qcom,msm-qgic2` select GICv2,
`arm,gic-v3` selects GICv3, and `reg[0]` / `reg[1]` give the distributor
and the CPU interface (v2) or redistributor region (v3). A described GIC
with a missing or short `reg` is refused (`ProbeError::Devicetree`); a
DT-described v3 without `ID_AA64PFR0_EL1.GIC` is refused
(`NoSysregInterface`). Only when the devicetree has no GIC node does probe
fall back to the QEMU `virt` GICv3 bases, and only with the v3 sysreg
interface present — the pre-discovery behaviour. Parent `ranges` are
assumed identity (QEMU `virt`, Qualcomm `soc@0`). GICv2 SGIs use
`GICD_SGIR` with the CPU-interface bits each CPU reads from its banked
`GICD_ITARGETSR0..7`; the ITS refuses to initialise under GICv2
(`ItsError::NotGicV3`), so PCI MSI-X falls back as for any ITS-less
system.

`alloc_block_aligned` returns a contiguous run whose base is a multiple of
`align` (a power of two). Multi-message MSI requires it: the function writes
the vector index into the low `log2(n)` bits of Message Data, so the base's
low bits must be zero.

The x86 shootdown mask is a logical-CPU bitmap. Implementations intersect it
with the online set and remove the sender, publish pending state only for the
remaining CPUs, send fixed-destination x2APIC IPIs only to those CPUs, and
wait only for the corresponding per-request completion bits. While it waits,
the sender serves the shootdowns, `membarrier` rendezvous and single-CPU
calls that other CPUs ask of it, since a target may be waiting for the sender
with interrupts masked. Concurrent senders own disjoint source lanes; a
target-side pending-source bitmap coalesces only the IPI while preserving
every request, and each source serializes reuse of its lane until all
requested targets complete. The cumulative ACK, ever-received, and
INVPCID-path counters live in one cache-line-isolated record per CPU. The
receiver updates only its local record, and readers aggregate across CPUs
only when a total is requested. The unmasked `shoot_range`, `shoot_tag_only`,
and `shoot_full` helpers remain all-online-peer compatibility wrappers.

A sender must have flushed its own CPU and kept interrupts masked since. The
sender is left out of the targets, so a task that moved to another CPU after
its local flush would leave that CPU unflushed. `narf-memory`'s callers do this
(`memory/specification/asid-pcid-isolation.md` §4.1).

A receiver of an untagged range runs `narf_memory`'s
`flush_kernel_range_local`, as the sender did. It flushes everything when the
range is longer than Linux's page ceiling.

On aarch64, memory requests use Inner Shareable TLBI operations. There is no
SGI bridge, and SGI 1 is reserved and never sent. SGI 3 (`SGI_MEMBARRIER`) carries barriers
and `smp_call`; its handler also turns CnP on for a CPU that did not answer the call for it
(`memory/specification/asid-pcid-isolation.md` §2.4).

ITS contract (aarch64). `narf_bus::init` calls `discover_firmware` before the
boot path runs `init_bsp`; ACPI (MADT GIC ITS / GICR / GICC + IORT) wins when
an RSDP is cached, then the devicetree (`arm,gic-v3`, `arm,gic-v3-its`,
`msi-map`), else the QEMU `virt` layout is assumed and logged. `init_bsp`
provisions flat device / collection tables from each `GITS_BASER<n>`'s Type
and Entry_Size with a read-back page size and shareability (tables, command
queue and property table are cleaned to PoC when the GIC reports
non-shareable), sizes the property table for the configured IDbits, gives the
BSP redistributor (found by `GICR_TYPER` affinity) a 64 KiB-aligned pending
table, and maps collection 0 to it. `map_event` creates a device's ITT on
first use (`DEFAULT_DEVICE_EVENTS` entries; `create_device` picks the size),
sets the LPI's enable bit, and issues MAPD / MAPTI / INV / SYNC; a second map
for the same DeviceID reuses its ITT. The MAPTI targets the collection of the
CPU the core chose (`its_irq_domain_activate`; `collection_for` brings that
CPU's redistributor up for LPIs on first use), and re-mapping an event to the
same LPI only moves it (MOVI). Each event records its collection's
redistributor, and the SYNC after a MOVI, DISCARD or INT names it
(`dev_event_to_col`). `vector::free` releases the ITS side of the vector
(`irq_shutdown` + `its_irq_domain_deactivate` + `its_irq_domain_free`): every
event still translated to its LPI is invalidated with the LPI disabled, then
DISCARDed, and a device left with no events is unmapped (MAPD V=0) and its ITT
freed; a later `map_event` maps it again. Command
submission is bounded (~1 s per wait) and reports `GITS_CREADR.Stalled` as
`ItsError::CmdStalled`. MSI-X (`narf_bus::msix`) and the Navi48 MSI route
translate the PCI RID through `pci_device_id` before mapping.

**PMU interrupts (aarch64).** Once the secondary CPUs are up,
`pmu_probe::probe` registers the PMUs that firmware describes and enables their
interrupts. With ACPI (`arm_pmu_acpi_probe`) the CPUs of one `MIDR_EL1` make one
PMU, `armv8_pmuv3_N`, and the interrupt of each is its GICC's performance
interrupt, where 0 is none. In a devicetree (`arm_pmu_platform.c`) each enabled
node with a `compatible` of `armv8_pmu_of_device_ids` is one, named as there;
its interrupt is a PPI of all CPUs or of a GIC partition, or one SPI for each
CPU in `interrupt-affinity`. A node with several PPIs, with PPIs and SPIs, or
with two SPIs for one CPU registers nothing. A PMU whose node has no interrupt
counts and cannot sample; no default is assumed. Every CPU resets its PMU in
its GIC initialisation and then enables its interrupt (`arm_perf_starting_cpu`),
level-triggered, and one that goes off disables it (`arm_perf_teardown_cpu`). perf installs one handler per interrupt number, once.

**Oneshot level INTx** (`oneshot::Line`, x86_64). For a device whose
interrupt source only its owning task can clear (Linux
`request_threaded_irq(.., NULL, thread_fn, IRQF_ONESHOT)` through
`handle_fasteoi_irq`). `unsafe Line::bind_exclusive(gsi, name, domain, notify)`
refuses a live (unmasked) route with `Error::Shared`, allocates a vector,
installs the hard half, and routes the GSI level/active-low to the current
CPU **masked**. The hard half never touches the device: it masks the GSI
(`acpi::ioapic::set_gsi_masked`), counts the delivery and calls `notify`
(wake only) in `domain`, where the closure was allocated. The trap's EOI then retires Remote IRR with the line masked.
The owner services the device, clears the source and calls `unmask()`; a
still-asserted line is delivered again. Mask transitions are serialized
under an IRQ-safe lock, so an unmask cannot race a fresh delivery. `Drop`
masks the route, removes and synchronizes the handler and frees the vector.
Only exclusive GSIs are supported (masking a line shared with synchronous
handlers would stall them). On aarch64, `unsafe Line::bind_spi(intid, name,
domain, notify)` is the GIC backend: SPI INTIDs below 256 only (dispatch slots are
`INTID & 0xff`), a reserved slot refuses with `Error::Shared`, the SPI is
configured level-triggered and masked before the handler is installed, and
the hard half masks it with ICENABLER. EOI also deactivates
(EOImode 0), so a level SPI masked before EOI stays pending and is delivered
on unmask. Each constructor returns `Error::Unsupported` on the other
architecture.

**System wake arming** (`wake`, Linux `enable_irq_wake`/`disable_irq_wake`,
`kernel/irq/manage.c::irq_set_irq_wake`, `kernel/irq/pm.c`).
`wake::enable_irq_wake(vector)` / `disable_irq_wake(vector)` keep a per-vector
wake depth (`Err(InvalidVector)` for an x86_64 exception vector below 32;
every aarch64 slot, LPI or SPI, is an interrupt; `Err(Unbalanced)` for a disable
without an enable, `Err(Unsupported)` on an architecture without a backend).
Both in-tree controllers are `IRQCHIP_SKIP_SET_WAKE` in Linux (IO-APIC,
GICv3), so arming programs no controller state.

The system-PM owner calls `suspend_device_irqs()` before the devices' noirq
suspend and `resume_device_irqs()` after their noirq resume. In between no
device line (a vector `vector::allocatable` admits) runs a handler or a waker;
the CPUs' own interrupts, the local timer, the IPIs and the vectors of
`vector::alloc_for_cpus()` (calls to another CPU, the PMU's overflow), always do,
and so does a line marked with `set_no_suspend(vector, true)`
(`IRQF_NO_SUSPEND`: the HPET broadcast; a new owner of the vector starts without
it). The first call returns once every handler that ran already is done:
`on_irq` counts a delivery in `in_flight` before it looks at the line's state. A
delivery in that time is
remembered (`IRQS_PENDING`) and the line masked at its source (the vector's
`HwMask`, else its IO-APIC entries or GIC SPI), again on each delivery. On an
armed line the first one also records the vector and calls the
`set_wakeup_hook` function (`irq_pm_handle_wakeup`, `pm_system_irq_wakeup`;
`narf-bus` installs `pm_system_wakeup`), whether or not the driver soft-masked
it. `is_wakeup_armed(vector)` is then false until `rearm_wake_irq(vector)`, for an
owner that goes back to sleep. That and `resume_device_irqs` unmask a line that
was delivered and send its edge once more (`check_irq_resend`), so the handlers
run after the resume; a level line still asserted is delivered by itself. The
edge is sent also when the vector has no handler or waker at that moment: it
moves the fire count, which `WaitForIrq` compares. One
lock per line, Linux's `desc->lock`, covers its state and its mask at the source.
On aarch64 the GIC makes an edge SPI pending again (`gic_retrigger`), and the
ITS sends an MSI again (`its_irq_retrigger`). `last_wakeup()` is Linux `pm_wakeup_irq`,
and `pm_wakeup_clear(irq)` forgets it. `oneshot::Line::set_wake(on)` is the
per-owner,
idempotent wrapper (one wake user per line); `Drop` disarms it. Whether a
given sleep state then resumes on that vector is the platform's: the
`narf-power` s2idle loop does (x86_64), ACPI S3 wake is
firmware-owned GPE/PME routing (`narf-power` `pci_wake`), and an aarch64
system-PM owner must keep armed SPIs enabled the same way before it offers a
wake-capable sleep state.

**Soft-mask arrivals** (`dispatch`, for the stall watchdog's hard-IRQ share).

```rust
pub fn masked_fire_count(vector: u8) -> u64;
pub fn masked_arrivals_on_cpu(cpu: usize) -> u64;
pub fn handler_name_try(vector: u8) -> Option<&'static str>;
```

A soft-masked (`disable_irq`) delivery still runs no handler and moves no
fire count, but is counted in `masked_fire_count(vector)` and
`masked_arrivals_on_cpu(cpu)`: the soft mask does not reach the hardware,
and an interrupt it drops still costs its CPU the entry. `handler_name_try`
names a vector's first handler without waiting for its lock, for a dump
that may run while a wedged CPU holds it.

**Unhandled-IRQ detector** (`dispatch`, Linux `kernel/irq/spurious.c`
`note_interrupt` / `__report_bad_irq`).

```rust
pub const SPURIOUS_WINDOW: u32 = 100_000;
pub const SPURIOUS_THRESHOLD: u32 = 99_900;
pub const UNHANDLED_GAP_NS: u64 = 100_000_000;     // Linux HZ/10
pub struct SpuriousState;
impl SpuriousState { pub fn note(&self, handled: bool, now: u64, gap: u64) -> Option<u32>; }
pub fn set_irqdebug(enabled: bool);                // `noirqdebug` clears it
pub struct HwMask { pub kind: &'static str, pub mask: fn(u64, bool), pub cookie: u64 }
pub fn set_hw_mask(vector: u8, mask: HwMask);
pub fn clear_hw_mask(vector: u8);
pub fn hw_mask(vector: u8) -> Option<HwMask>;
pub fn spurious_disabled(vector: u8) -> bool;
```

Every delivery to a device vector (`vector::allocatable`) with at least one
handler runs `note_interrupt` under the vector's handler lock, as Linux runs
it under `desc->lock`. An unhandled delivery more than `UNHANDLED_GAP_NS`
after the previous one restarts the unhandled count at 1; once a vector has
an unhandled delivery, every delivery counts toward a window of
`SPURIOUS_WINDOW`, and a window ending with more than `SPURIOUS_THRESHOLD`
unhandled disables the vector: it is soft-masked, its source is masked in
hardware (its registered `HwMask` — `bus/` registers the MSI-X entry's
Vector Control word when it programs an entry and the MSI Mask Bits bit when
the capability has per-vector masking — else every IOAPIC pin routed to the
vector, `narf_acpi::ioapic::mask_entries_for_vector`), and one report is
printed: `irq V: nobody cared (U of the last 100000 interrupts unhandled;
"noirqdebug" disables this check)`, `handlers:`, one `[<fn>] name
cookie=C` line per handler, `Disabling IRQ #V (how)`. A healthy vector pays
one load per delivery. `enable_irq` on a disabled vector unmasks its source
again; `vector::alloc`/`reserve` reset the detector state and the hardware
mask for the new owner and `vector::free` forgets the hardware mask. The
local timer, IPIs and the other fixed vectors are never judged.

`with_interrupted_state` publishes the interrupted PC and optional user register
snapshot for a bounded local IRQ body, including local timer expiry before the
registered handler walk. It masks local IRQs, restores the previous snapshot
(including across nested scopes), then restores the caller's IRQ mask. The
body must not schedule, migrate or enable IRQs; NMI handlers do not use this
context. A kernel snapshot hides any enclosing user registers. `on_irq` inherits
the enclosing snapshot; the explicit-context dispatch wrappers establish their
own scope. Outside all scopes the PC is zero and user state is absent. Generic
soft masking still suppresses registered handlers, wakers and fire counts;
local clockevent service remains independent of that mask.


aarch64 ACPI GIC probe (#3222): `aarch64::gic::probe_acpi` installs
the MADT-described GIC (GICD version/base, GICR range or boot-GICC
frame on v3, boot-GICC CPU interface on v2) when discovery
published a usable controller; `None` leaves the devicetree
`probe` as the wholesale fallback. `aarch64::timer_ppi()` is the
live generic-timer PPI — GTDT-described on ACPI boots via
`set_timer_ppi_from_gtdt`, else the architectural 30.

## 4. Invariants & safety properties

- Every IRQ has exactly one `target` at any time.
- A CPU's timer interrupt expires only that CPU's hrtimer base (the HPET
  fallback, a global comparator, expires all). Expiry callbacks run in this
  IRQ context with no base lock held and wake by reference: no allocation and
  no free happen in the timer interrupt. The reschedule-IPI handler only
  re-programs the local clockevent, and only when a remote enqueue set the
  base's retrigger flag before sending it.
- **An interrupt allocates nothing from the domain it interrupted.** The
  whole interrupt body (timer expiry, IPIs, handlers, wakes) starts in FRAME
  with no shared-allocation window open, and the interrupted routing is back
  before the exit path can switch tasks. `interrupts/routing` tests both.
- UIPI targets carry a domain id; kernel programs UITT so hardware
  delivers only inside that domain.
- EOI is always issued, even on spurious; missed EOI panics with a
  domain-scoped containment.
- **The aarch64 GIC backend is a boot constant.** `gic::probe` selects
  GICv2 or GICv3 exactly once, on the BSP, before any CPU unmasks IRQs;
  `ack_irq` / `iar_intid` / `eoi_for` branch on that one static and
  nothing changes it afterwards. `eoi_for` is handed the unmodified
  `ack_irq` value (GICv2 SGIs carry the source CPU in IAR bits [12:10],
  which `GICC_EOIR` must echo); the spurious INTID 1023 is never EOI'd.
  Every GIC MMIO / system-register access uses the `narf_arch`
  accessors, which carry `compiler_fence(SeqCst)` on both sides. The
  GICv2 `GICC` window is an `ioremap` Device-nGnRE mapping in TTBR1:
  present in every address space and untagged, so the trap path reaches
  it from `DomainId::FRAME` whichever task was interrupted.
- **PKRS / TCF are saved to the trap frame by `frame/`'s vector
  prologue before `dispatch_trap` runs.** `interrupts/` code executes
  under the Frame's domain (0), not the interrupted task's domain.
  This means an IRQ handler must not assume it can access the
  interrupted task's domain-private memory; it must either marshal
  through the task (wake a waker) or enter the task's domain
  explicitly.
- **UIPI delivery bypasses `frame/` trap entry.** The UIPI receiver
  runs directly in its configured domain — the hardware delivery path
  writes `IA32_PKRS` atomically as part of the UIPI transition. UITT
  entries are populated by `interrupts/` with the receiver's domain
  id encoded alongside the target address.
- **NMI does not participate in UIPI.** NMIs always take the IST
  path in `frame/` and run under the Frame's domain regardless of
  which task was interrupted. Drivers that rely on low-latency
  interrupt delivery use UIPI; NMI is reserved for the kernel's own
  rare-event needs (panic IPI, watchdog, profiling overflow).
- **An xAPIC IPI is sent with interrupts masked.** Under x2APIC the ICR
  is one MSR write. Under xAPIC it is two memory-mapped writes — ICR_HI
  latches the destination, ICR_LO sends — and interrupt handlers send
  IPIs themselves (the scheduler tick's reschedule and idle-balance
  kicks, the stall watchdog's NMI probe). A handler that sends between a
  task-level sender's two writes redirects that sender's IPI to its own
  destination. Every xAPIC sender in `x86_64/apic.rs` therefore goes
  through one routine that masks interrupts, waits for Delivery Status to
  clear, writes ICR_HI then ICR_LO, and restores the caller's interrupt
  state (Linux: `default_send_IPI_single` →
  `__default_send_IPI_dest_field` under `local_irq_save`). NMIs are not
  masked by this; NMI-context code must not send through the xAPIC ICR.

## 5. Architecture notes

### x86_64
- Controllers: x2APIC for local, I/O APIC legacy path for devices that
  predate MSI/MSI-X. Prefer MSI-X where the device supports it.
- Timer-wheel deadlines use the successfully probed one-shot LAPIC
  clockevent (TSC-deadline, or TMICT one-shot without TSC-deadline)
  exclusively. The HPET comparator path remains armed as the broadcast only
  when that primary is unavailable or its timer stops in idle (no ARAT); the
  two sources do not intentionally deliver the same deadline.
- The timer wheel is global, but exactly one logical CPU owns its LAPIC
  one-shot clockevent at a time. Publishing a new earliest deadline
  transfers ownership to the publishing CPU. A previous owner's already-armed
  one-shot may fire once, but it must not mirror or re-arm the global minimum;
  this keeps wheel delivery O(1) rather than O(online CPUs). On expiry, the
  owner removes due slots into a fixed per-CPU deferred-wake queue before
  re-arming; it must not repeatedly floor and re-arm an already-due minimum.
- UIPI: `WRMSR IA32_UINTR_*` MSRs; UITT entries per driver; `SENDUIPI`
  instruction for driver-to-driver signalling.

### aarch64
- Controllers: GICv3 with ITS for MSI-like delivery (LPIs per device),
  or GICv2 (QEMU `virt,gic-version=2`; Qualcomm IPQ8074 / IPQ6018 /
  IPQ5018 `qcom,msm-qgic2`) with SPIs/PPIs/SGIs only. The GICv2 backend
  follows Linux `irq-gic.c` (`gic_dist_init`, `gic_cpu_init`,
  `gic_cpu_if_up`, `gic_ipi_send_mask`, `gic_handle_irq`): SPIs routed
  to the boot CPU, level, priority 0xA0, disabled at distributor init;
  `GICC_PMR` = 0xFF, `GICC_BPR` = 0, `GICC_CTLR` enable with firmware's
  bypass-disable bits kept; EOImode 0. GICv2m MSI frames are not
  implemented. `cargo narf test test --arch=aarch64` boots v2 with
  `NARF_GIC_VERSION=2`.
- ITS bring-up follows Linux `irq-gic-v3-its.c` (`its_alloc_tables`,
  `its_setup_baser`, `its_cpu_init_lpis`, `its_create_device`); DeviceIDs
  follow `iort_node_map_id` / `of_map_id`. Indirect (two-level) tables,
  multiple ITSes and vLPIs are not implemented. Each CPU's redistributor
  frame is found by `GICR_TYPER` affinity (`gic::populate_rdist`, Linux
  `gic_populate_rdist` / `gic_iterate_rdists`, through
  `its_fw::populate_rdist`): every firmware region (ACPI MADT GICR
  structures, else the GICC frames; devicetree `reg[1..]` with
  `#redistributor-regions` and `redistributor-stride`) once the ITS
  discovery has read them, the devicetree's first region before that (the
  BSP at `init_bsp`, read physically). The BSP resolves an AP with the MPIDR
  it hands PSCI `CPU_ON`; the AP re-resolves with its own `MPIDR_EL1` when
  that differs. No match keeps `reg[1] + cpu * stride`. Validated on QEMU and
  against register models only.
- User-mode delivery: no direct UIPI equivalent; closest is FIQ or
  explicit event-register polling by the driver task.

## 6. Dependencies

- **Consumes:** `arch/`, `frame/`, `memory/`, `rcu/` (QSBR for IRQ
  routing table + UITT reads on the hot delivery path).
- **Provides to:** every driver in `drivers/`, `scheduler/` (preemption IRQ).

## 7. Stage assignment

Stage 2.

## 8. Async-IRQ surface (`wait_for_irq`)

Drivers and other in-kernel async code consume IRQs through:

```rust
pub fn fire_count(vector: u8) -> u64;
pub fn wait_for_irq(vector: u8) -> WaitForIrq;

pub struct WaitForIrq { /* baseline: u64, vector: u8 */ }
impl Future for WaitForIrq { type Output = u64; /* post-IRQ count */ }
```

`wait_for_irq` snapshots the per-vector `fire_count` at
construction (the *baseline*). `poll()` returns Ready when the
counter has advanced past baseline. The IRQ-handler-side path
(`on_irq`) increments the counter atomically and wakes the
installed waker (if any).

### 8.1 Missed-wake protocol

`Future::poll`'s implementation is the canonical Linux-pattern
double-check:

```text
1. read fire_count → if > baseline, return Ready.
2. install waker (replaces any prior waker for this vector).
3. read fire_count again → if > baseline, return Ready;
                            else, return Pending.
```

This is sufficient for callers that wake through the scheduler
(real Waker integrated with task awakening). Callers using a
**noop waker** in a tight halt-then-poll loop (the in-kernel
test pattern, e.g. `verification/`'s blk_pci async smokes) must
additionally use the `arch::idle_halt_then_disable` primitive
to close the check-halt window — see `arch/spec` and the
canonical `cli; while !done { idle_halt_then_disable() } sti`
pattern.

### 8.2 IRQ delivery + dispatch

The in-kernel trap entry (`frame/`) calls
`narf_interrupts::on_irq_with_user_state(vector, state)` followed by `eoi()`.
The state contains the architecture's native register image, of userspace or of
the kernel, whichever the IRQ interrupted. Synthetic/test callers may use
`on_irq(vector)`, which supplies no state. A synchronous handler can read the
contextual value through `interrupted_state()` or, when only userspace matters,
`interrupted_user_state()` (or its IP through `interrupted_ip()`) only
during its handler walk. Dispatch otherwise preserves the `on_irq` contract:

```rust
pub fn on_irq(vector: u8) {
    narf_lib::context::enter_irq();                // 1. depth++
    let s = &SLOTS[vector as usize];
    s.fired.fetch_add(1, Release);                 // 2. count++
    if let Some(h) = HANDLERS[vector].load() { h(); }  // 3. sync handler
    if let Some(w) = s.waker.lock().take() { w.wake(); } // 4. async wake
    narf_lib::context::exit_irq();                 // 5. depth--
}
```

The order — increment first, sync handler second, waker third
— is the contract every consumer relies on. A waker observing
the wake call is guaranteed that any subsequent `fire_count`
read sees the increment (release-acquire ordering).

The reschedule IPI is notification-only: receipt interrupts or un-halts the
target, but its handler does not mutate scheduler queues or invoke policy
callbacks. The scheduler drains any staged cross-CPU wake inbox at its next
executor round boundary, where ready-queue growth may allocate safely.

The `enter_irq` / `exit_irq` brackets give every handler-side
caller (drivers, allocators, locks) a true `in_irq()` answer
via `narf_lib::context::in_irq()`. `narf-memory`'s
`AllocContext::Sleepable` debug-asserts on this in slab::alloc
so a driver that accidentally calls `Box::new` from its ISR
panics in dev builds. Verified end-to-end by
`smoke_dispatch_in_irq_observed_inside_handler` (interrupts).

## 9. Capability surface

```rust
pub struct IrqVector;     // CapKind::BusDevice (badged with vector number)
pub struct MsiXTable;     // Cap minted on enable_msix
```

Drivers do not allocate vectors directly; the `bus/` layer
mints `Cap<IrqVector, _>` as part of the `enable_msix_for_probed`
flow, which:

1. Allocates an IDT vector via `interrupts::vector::alloc()`.
2. Programs the device's MSI-X table[N] to fire on that vector
   targeting **the current CPU's APIC ID** (not hardcoded 0 —
   see `drivers/spec` §3 for the wider-SMP correctness story).
3. Mints `Cap<IrqVector, Read>` for the driver instance, bound
   to the loaded module's lifetime.

Vector revocation on unload (the `drivers/spec` §7.3 REVOKED
step) clears the MSI-X table entry, releases the IDT vector,
and bumps the cap's epoch — any subsequent `wait_for_irq()`
on a revoked cap returns `Err(Revoked)` rather than blocking
forever.

## 10. ABI versioning

The `wait_for_irq` future and `fire_count` accessor are SDK
exports tagged at `@v0` in `narf-driver-sdk`. The wire-format
contract is:

- `fire_count` returns a monotonically-non-decreasing `u64`.
  Wraparound is permitted but undefined-behaviour-equivalent
  (it would take ~600 years at 1 GHz IRQ rate to wrap).
- `WaitForIrq` poll semantics in §8.1 are part of the ABI; the
  three-step double-check is observable via the `set_waker`
  call pattern.
- `IrqVector` cap badge encodes the vector number; reading a
  cap's badge is part of the SDK at `@v0`.

A future v1 of `wait_for_irq` (e.g. multi-vector wait, deadline
support) would ship as `@v1` exports alongside `@v0`. The v0
behaviour is locked indefinitely.

## 11. Per-vector quota

To prevent a misbehaving driver from monopolising the IDT:

- The IDT has 256 vectors total; 32 reserved for CPU exceptions,
  12 reserved for kernel-internal IPIs (timer, TLB shootdown,
  panic IPI, RESCHED, profiling overflow, debugger), leaving
  212 allocatable vectors.
- The `bus/` layer charges each `Cap<IrqVector, _>` mint
  against the requesting driver's `Cap<Quota, Spend>` (drivers
  spec §17.2). Quota exhaustion → `Err(QuotaExceeded)`.
- Vectors are not freed on driver unload immediately — they
  enter a reuse pool with a one-RCU-epoch quarantine to ensure
  no in-flight on_irq references the stale vector. After
  quarantine, the vector is available for re-allocation.

## 12. Resolved decisions

### 12.1 Trap-fallback latency ceiling (resolved)

**Decision (was open):** the kernel-trap fallback path is the
**default**, not a fallback. UIPI is an opt-in optimisation for
user-mode drivers (`drivers/spec` §12). In-kernel drivers always
go through the trap path; the optimisation is to keep the trap
handler short.

Measured cost on contemporary x86_64 (Cascade Lake, KVM): ~250
cycles entry, ~120 cycles `on_irq` body, ~80 cycles EOI, ~200
cycles iretq. Total ~650 cycles ≈ 200 ns at 3 GHz. This is the
performance floor for in-kernel IRQ-driven drivers and is
acceptable for hundreds-of-thousands-IRQs/sec workloads.

### 12.2 GIC ITS LPI cost (resolved)

**Decision (was open):** aarch64 GIC ITS LPI delivery is on
the equivalent path; programming costs are absorbed at MSI-X
enable time. Per-LPI delivery is comparable to x86_64 MSI-X
trap on contemporary cores. No spec-level treatment needed
beyond noting that the trap-path floor applies symmetrically.

### 12.3 UIPI receiver multiplexing (resolved)

**Decision (was open):** **1:1 — one UITT entry per driver
instance**, not multiplexed across the domain. UITT depth is
ample (256+ entries on Sapphire Rapids+) and per-driver
isolation is the load-bearing security property.

A user-mode-domain driver that hosts multiple device instances
(e.g. one virtio-net driver crate handling 4 NICs) gets one
UITT entry per **instance**, not one per crate. The loader
mints them at BIND time (drivers/spec §7.2 step 6) along with
the rest of the cap bundle.

## 13. Open questions

- **GIC discovery residue (aarch64).** Resolved for the common case:
  the GIC version and windows come from the devicetree and GICv2 is a
  full backend (§3, §5). Still open: `ranges` translation for a GIC
  behind a non-identity bus, ACPI MADT GICD/GICC-driven selection of the
  distributor and the BSP's redistributor (APs already use the MADT), and
  GICv2m MSI frames for PCIe on IPQ parts.

- **aarch64 PCI INTx behind bridges.** `firmware/fdt::pci::intx_route`
  resolves root-bus functions only; bridge swizzle and nested
  `interrupt-map` nexus nodes remain open.
- **Shared oneshot lines.** A per-GSI registry with a mask refcount would
  let oneshot owners share a level line with each other (Linux requires
  matching `IRQF_ONESHOT` across sharers).

(all v0.1 questions resolved in §12)
